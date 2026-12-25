use anyhow::{anyhow, bail, Result};
use serde_yaml::{Mapping, Value};
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TRIE_NODE_ID: AtomicU64 = AtomicU64::new(1);

fn next_trie_node_id() -> u64 {
    NEXT_TRIE_NODE_ID.fetch_add(1, Ordering::Relaxed)
}

pub(crate) const BUILTIN_LOCAL_APEXES: [&str; 6] = [
    "lan",
    "local",
    "localhost",
    "home.arpa",
    "msftconnecttest.com",
    "msftncsi.com",
];

pub(crate) const GEOSITE_PRIVATE_SINGLE_LABEL_REGEX: &str =
    "^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$";

/// Cap per-query `CN` subdomain overrides so a very broad suffix exemption (e.g. `+.com`)
/// cannot explode `nameserver-policy`. `PRIVATE` entries are never capped because they
/// protect LAN/RFC1918/link-local reverse DNS and internal hostnames from leaking overseas.
const MAX_CN_SUB_OVERRIDES_PER_QUERY: usize = 512;

/// Sentinel label substituted for `*` when probing `MihomoDomainTrie` so the probe
/// only matches wildcard (`*`) or dot-wildcard (`+`) edges, never literal domain labels.
const TRIE_PROBE_WILDCARD_LABEL: &str = "\x01";

/// Internal child key for dot-wildcard (`.suffix` / `+.suffix` subdomain half) matching
/// 1 or more remaining labels, mirroring Mihomo v1.19.35 `component/trie/domain.go`.
const TRIE_DOT_WILDCARD_KEY: &str = "+";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum AtomicDomainMatcher {
    ExactLike(Vec<String>),
    Suffix(Vec<String>),
}

impl AtomicDomainMatcher {
    pub(crate) fn to_policy_token(&self) -> String {
        match self {
            Self::ExactLike(labels) => labels.join("."),
            Self::Suffix(labels) => format!(".{}", labels.join(".")),
        }
    }
}

#[derive(Debug, Clone)]
struct TrieNode<T> {
    node_id: u64,
    dirty_subtree: bool,
    data: Option<T>,
    children: HashMap<String, TrieNode<T>>,
}

impl<T> Default for TrieNode<T> {
    fn default() -> Self {
        Self {
            node_id: next_trie_node_id(),
            dirty_subtree: false,
            data: None,
            children: HashMap::new(),
        }
    }
}

impl<T> TrieNode<T> {
    fn clear_dirty(&mut self) {
        if !self.dirty_subtree {
            return;
        }
        self.dirty_subtree = false;
        for child in self.children.values_mut() {
            child.clear_dirty();
        }
    }
}

/// Mirror of Mihomo v1.19.35 `component/trie/domain.go` insert & search precedence:
/// labels are traversed right-to-left (TLD first), checking exact child -> `*` -> `+`.
#[derive(Debug, Clone)]
pub(crate) struct MihomoDomainTrie<T> {
    root: TrieNode<T>,
}

impl<T> Default for MihomoDomainTrie<T> {
    fn default() -> Self {
        Self {
            root: TrieNode::default(),
        }
    }
}

impl<T: Clone> MihomoDomainTrie<T> {
    pub(crate) fn new() -> Self {
        Self {
            root: TrieNode::default(),
        }
    }

    pub(crate) fn clear(&mut self) {
        self.root = TrieNode::default();
    }

    /// Clears `dirty_subtree` flags on `self` and returns a structural clone sharing the
    /// same `node_id`s so `repair_trie_precedence()` can prune untouched subtrees in O(1).
    pub(crate) fn snapshot_clean(&mut self) -> Self {
        self.root.clear_dirty();
        self.clone()
    }

    pub(crate) fn insert_atomic(&mut self, atomic: &AtomicDomainMatcher, value: T) {
        match atomic {
            AtomicDomainMatcher::ExactLike(labels) => {
                if labels.is_empty() {
                    return;
                }
                let mut node = &mut self.root;
                node.dirty_subtree = true;
                for lbl in labels.iter().rev() {
                    node = node.children.entry(lbl.clone()).or_default();
                    node.dirty_subtree = true;
                }
                node.data = Some(value);
            }
            AtomicDomainMatcher::Suffix(labels) => {
                let mut node = &mut self.root;
                node.dirty_subtree = true;
                for lbl in labels.iter().rev() {
                    node = node.children.entry(lbl.clone()).or_default();
                    node.dirty_subtree = true;
                }
                node = node
                    .children
                    .entry(TRIE_DOT_WILDCARD_KEY.to_string())
                    .or_default();
                node.dirty_subtree = true;
                node.data = Some(value);
            }
        }
    }

    pub(crate) fn insert_token(&mut self, token_lower: &str, value: T) {
        let atomics = parse_atomic_domain_matchers(token_lower);
        for atomic in &atomics {
            self.insert_atomic(atomic, value.clone());
        }
    }

    #[cfg(test)]
    pub(crate) fn search_parts<'a>(&'a self, parts: &[&str]) -> Option<&'a T> {
        Self::search_node(&self.root, parts)
    }

    #[cfg(test)]
    fn search_node<'a>(node: &'a TrieNode<T>, parts: &[&str]) -> Option<&'a T> {
        if parts.is_empty() {
            return node.data.as_ref();
        }
        let last = parts[parts.len() - 1];
        let rest = &parts[..parts.len() - 1];
        if let Some(child) = node.children.get(last) {
            if let Some(hit) = Self::search_node(child, rest) {
                return Some(hit);
            }
        }
        if let Some(child) = node.children.get("*") {
            if let Some(hit) = Self::search_node(child, rest) {
                return Some(hit);
            }
        }
        if let Some(child) = node.children.get(TRIE_DOT_WILDCARD_KEY) {
            if child.data.is_some() {
                return child.data.as_ref();
            }
        }
        None
    }
}

pub(crate) fn parse_domain_labels(raw_lower: &str) -> Vec<String> {
    raw_lower
        .trim_end_matches('.')
        .split('.')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub(crate) fn parse_atomic_domain_matchers(token_lower: &str) -> Vec<AtomicDomainMatcher> {
    if let Some(apex) = token_lower.strip_prefix("+.") {
        let labels = parse_domain_labels(apex);
        if labels.is_empty() {
            vec![AtomicDomainMatcher::Suffix(Vec::new())]
        } else {
            vec![
                AtomicDomainMatcher::ExactLike(labels.clone()),
                AtomicDomainMatcher::Suffix(labels),
            ]
        }
    } else if let Some(apex) = token_lower.strip_prefix('.') {
        vec![AtomicDomainMatcher::Suffix(parse_domain_labels(apex))]
    } else {
        let labels = parse_domain_labels(token_lower);
        if labels.is_empty() {
            Vec::new()
        } else {
            vec![AtomicDomainMatcher::ExactLike(labels)]
        }
    }
}

fn label_covers(higher: &str, lower: &str) -> bool {
    higher == "*" || higher == lower
}

pub(crate) fn atomic_covers(higher: &AtomicDomainMatcher, lower: &AtomicDomainMatcher) -> bool {
    match (higher, lower) {
        (AtomicDomainMatcher::ExactLike(h), AtomicDomainMatcher::ExactLike(l)) => {
            h.len() == l.len() && h.iter().zip(l.iter()).all(|(a, b)| label_covers(a, b))
        }
        (AtomicDomainMatcher::Suffix(h), AtomicDomainMatcher::ExactLike(l)) => {
            l.len() > h.len()
                && h.iter()
                    .zip(&l[l.len() - h.len()..])
                    .all(|(a, b)| label_covers(a, b))
        }
        (AtomicDomainMatcher::Suffix(h), AtomicDomainMatcher::Suffix(l)) => {
            l.len() >= h.len()
                && h.iter()
                    .zip(&l[l.len() - h.len()..])
                    .all(|(a, b)| label_covers(a, b))
        }
        (AtomicDomainMatcher::ExactLike(_), AtomicDomainMatcher::Suffix(_)) => false,
    }
}

pub(crate) fn is_atomic_covered(
    lower: &AtomicDomainMatcher,
    higher: &[AtomicDomainMatcher],
) -> bool {
    higher.iter().any(|h| atomic_covers(h, lower))
}

pub(crate) fn is_exact_covered_by_matchers(
    domain_lower: &str,
    higher: &[AtomicDomainMatcher],
) -> bool {
    let labels = parse_domain_labels(domain_lower);
    !labels.is_empty() && is_atomic_covered(&AtomicDomainMatcher::ExactLike(labels), higher)
}

pub(crate) fn is_subdomains_covered_by_matchers(
    apex_lower: &str,
    higher: &[AtomicDomainMatcher],
) -> bool {
    is_atomic_covered(
        &AtomicDomainMatcher::Suffix(parse_domain_labels(apex_lower)),
        higher,
    )
}

pub(crate) fn is_token_covered_by_matchers(
    token_lower: &str,
    higher: &[AtomicDomainMatcher],
) -> bool {
    let atomics = parse_atomic_domain_matchers(token_lower);
    !atomics.is_empty() && atomics.iter().all(|a| is_atomic_covered(a, higher))
}

/// Generous safety guard on total synthetic pin rules emitted during product-automaton repair.
/// If ever exceeded, return an error instead of silently applying an un-converged configuration.
const MAX_REPAIR_PINS: usize = 2048;

/// Independent safety guard on visited product-automaton states during precedence repair so
/// pathological wildcard combinations fail fast instead of stalling config save/reload.
const MAX_REPAIR_VISITED_NODES: usize = 65_536;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum StateKey {
    Node(u64),
    Plus(usize),
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RepairStats {
    visited_nodes: usize,
    emitted_pins: usize,
}

#[cfg(not(test))]
#[derive(Debug, Clone, Copy)]
struct RepairStats;

enum SearchState<'a, T> {
    Node(&'a TrieNode<T>),
    Plus(&'a T),
}

fn state_keys(states: &[SearchState<'_, Value>]) -> Vec<StateKey> {
    states
        .iter()
        .map(|s| match s {
            SearchState::Node(node) => StateKey::Node(node.node_id),
            SearchState::Plus(v) => StateKey::Plus((*v as *const Value) as usize),
        })
        .collect()
}

fn states_c_preserves_states_h(
    states_h: &[SearchState<'_, Value>],
    states_c: &[SearchState<'_, Value>],
) -> bool {
    if states_c.len() < states_h.len() {
        return false;
    }
    states_h
        .iter()
        .zip(states_c.iter())
        .all(|(sh, sc)| match (sh, sc) {
            (SearchState::Node(nh), SearchState::Node(nc)) => {
                !nc.dirty_subtree && nc.node_id == nh.node_id
            }
            (SearchState::Plus(vh), SearchState::Plus(vc)) => vh == vc,
            _ => false,
        })
}

fn advance_states<'a, T>(states: &[SearchState<'a, T>], lbl: &str) -> Vec<SearchState<'a, T>> {
    let mut next = Vec::new();
    let mut seen_nodes: Vec<u64> = Vec::new();
    for state in states {
        match state {
            SearchState::Plus(v) => {
                next.push(SearchState::Plus(*v));
                break;
            }
            SearchState::Node(node) => {
                if lbl != TRIE_PROBE_WILDCARD_LABEL {
                    if let Some(child) = node.children.get(lbl) {
                        if !seen_nodes.contains(&child.node_id) {
                            seen_nodes.push(child.node_id);
                            next.push(SearchState::Node(child));
                        }
                    }
                }
                if let Some(child) = node.children.get("*") {
                    if !seen_nodes.contains(&child.node_id) {
                        seen_nodes.push(child.node_id);
                        next.push(SearchState::Node(child));
                    }
                }
                if let Some(child) = node.children.get(TRIE_DOT_WILDCARD_KEY) {
                    if let Some(ref v) = child.data {
                        next.push(SearchState::Plus(v));
                        break;
                    }
                }
            }
        }
    }
    next
}

fn eval_at_end<'a, T>(states: &[SearchState<'a, T>]) -> Option<&'a T> {
    for state in states {
        match state {
            SearchState::Plus(v) => return Some(v),
            SearchState::Node(node) => {
                if let Some(ref v) = node.data {
                    return Some(v);
                }
            }
        }
    }
    None
}

fn has_immediate_plus<T>(states: &[SearchState<'_, T>]) -> bool {
    advance_states(states, TRIE_PROBE_WILDCARD_LABEL)
        .iter()
        .any(|s| matches!(s, SearchState::Plus(_)))
}

fn eval_deep_suffix<'a, T>(states: &[SearchState<'a, T>]) -> Option<&'a T> {
    let mut cur = advance_states(states, TRIE_PROBE_WILDCARD_LABEL);
    while cur.iter().any(|s| matches!(s, SearchState::Node(_))) {
        cur = advance_states(&cur, TRIE_PROBE_WILDCARD_LABEL);
    }
    eval_at_end(&cur)
}

fn states_for_path<'a, T>(
    trie: &'a MihomoDomainTrie<T>,
    path: &[String],
) -> Vec<SearchState<'a, T>> {
    let mut cur = vec![SearchState::Node(&trie.root)];
    for lbl in path {
        cur = advance_states(&cur, lbl);
        if cur.is_empty() {
            break;
        }
    }
    cur
}

fn path_to_labels(path: &[String]) -> Vec<String> {
    path.iter()
        .rev()
        .map(|l| {
            if l == TRIE_PROBE_WILDCARD_LABEL {
                "*".to_string()
            } else {
                l.clone()
            }
        })
        .collect()
}

struct RepairContext<'a> {
    max_pins: usize,
    max_visited_nodes: usize,
    visited_nodes: usize,
    clean_memo: HashSet<(Vec<StateKey>, Vec<StateKey>)>,
    emitted_pins: &'a mut Vec<(AtomicDomainMatcher, Value)>,
}

fn repair_node(
    path: &mut Vec<String>,
    states_h: &[SearchState<'_, Value>],
    combined_trie: &mut MihomoDomainTrie<Value>,
    ctx: &mut RepairContext<'_>,
) -> Result<()> {
    if states_h.is_empty() {
        return Ok(());
    }
    let memo_key = {
        let states_c = states_for_path(combined_trie, path);
        if states_c_preserves_states_h(states_h, &states_c) {
            return Ok(());
        }
        (state_keys(states_h), state_keys(&states_c))
    };
    if ctx.visited_nodes >= ctx.max_visited_nodes {
        bail!(
            "DNS 分流策略 (nameserver-policy) 通配符交叉分析节点数超过安全上限 ({})",
            ctx.max_visited_nodes
        );
    }
    ctx.visited_nodes += 1;
    if ctx.clean_memo.contains(&memo_key) {
        return Ok(());
    }
    let pins_before = ctx.emitted_pins.len();

    if !path.is_empty() {
        let h_exact = eval_at_end(states_h).cloned();
        let c_exact = {
            let sc = states_for_path(combined_trie, path);
            eval_at_end(&sc).cloned()
        };
        if let Some(v) = h_exact {
            if c_exact.as_ref() != Some(&v) {
                if ctx.emitted_pins.len() >= ctx.max_pins {
                    bail!(
                        "DNS 分流策略 (nameserver-policy) 通配符交叉修复规则数超过安全上限 ({})",
                        ctx.max_pins
                    );
                }
                let atomic = AtomicDomainMatcher::ExactLike(path_to_labels(path));
                combined_trie.insert_atomic(&atomic, v.clone());
                ctx.clean_memo.clear();
                ctx.emitted_pins.push((atomic, v));
            }
        }
        if has_immediate_plus(states_h) {
            let deep_h = eval_deep_suffix(states_h).cloned();
            let deep_c = {
                let sc = states_for_path(combined_trie, path);
                eval_deep_suffix(&sc).cloned()
            };
            if let Some(v) = deep_h {
                if deep_c.as_ref() != Some(&v) {
                    if ctx.emitted_pins.len() >= ctx.max_pins {
                        bail!(
                            "DNS 分流策略 (nameserver-policy) 通配符交叉修复规则数超过安全上限 ({})",
                            ctx.max_pins
                        );
                    }
                    let atomic = AtomicDomainMatcher::Suffix(path_to_labels(path));
                    combined_trie.insert_atomic(&atomic, v.clone());
                    ctx.clean_memo.clear();
                    ctx.emitted_pins.push((atomic, v));
                }
            }
        }
    }

    let mut has_star_child = false;
    let mut concrete_labels: BTreeSet<String> = BTreeSet::new();
    for state in states_h {
        if let SearchState::Node(node) = state {
            for k in node.children.keys() {
                if k == "*" {
                    has_star_child = true;
                } else if k != TRIE_DOT_WILDCARD_KEY {
                    concrete_labels.insert(k.clone());
                }
            }
        }
    }
    {
        let sc = states_for_path(combined_trie, path);
        for state in sc {
            if let SearchState::Node(node) = state {
                for k in node.children.keys() {
                    if k == "*" {
                        has_star_child = true;
                    } else if k != TRIE_DOT_WILDCARD_KEY {
                        concrete_labels.insert(k.clone());
                    }
                }
            }
        }
    }

    if has_star_child {
        let next_h = advance_states(states_h, TRIE_PROBE_WILDCARD_LABEL);
        if !next_h.is_empty() {
            path.push(TRIE_PROBE_WILDCARD_LABEL.to_string());
            repair_node(path, &next_h, combined_trie, ctx)?;
            path.pop();
        }
    }
    for lbl in concrete_labels {
        let next_h = advance_states(states_h, &lbl);
        if !next_h.is_empty() {
            path.push(lbl);
            repair_node(path, &next_h, combined_trie, ctx)?;
            path.pop();
        }
    }
    if ctx.emitted_pins.len() == pins_before {
        ctx.clean_memo.insert(memo_key);
    }
    Ok(())
}

/// Exact product-automaton precedence repair mirroring Mihomo v1.19.35 `component/trie/domain.go`.
/// Guarantees that for every domain matched by `higher_trie`, `combined_trie` resolves to the
/// exact same upstream value, while never altering domains where `higher_trie` returns `None`.
/// Paired `(ExactLike(labels), v)` + `(Suffix(labels), v)` pins collapse into `+.apex`.
pub(crate) fn repair_trie_precedence(
    higher_trie: &MihomoDomainTrie<Value>,
    combined_trie: &mut MihomoDomainTrie<Value>,
    policy_map: &mut Mapping,
    covered_trie_keys: &mut HashSet<String>,
) -> Result<()> {
    let _ = repair_trie_precedence_with_limits(
        higher_trie,
        combined_trie,
        policy_map,
        covered_trie_keys,
        MAX_REPAIR_PINS,
        MAX_REPAIR_VISITED_NODES,
    )?;
    Ok(())
}

fn repair_trie_precedence_with_limits(
    higher_trie: &MihomoDomainTrie<Value>,
    combined_trie: &mut MihomoDomainTrie<Value>,
    policy_map: &mut Mapping,
    covered_trie_keys: &mut HashSet<String>,
    max_pins: usize,
    max_visited_nodes: usize,
) -> Result<RepairStats> {
    let mut emitted_pins: Vec<(AtomicDomainMatcher, Value)> = Vec::new();
    let initial_h = vec![SearchState::Node(&higher_trie.root)];
    let mut path = Vec::new();
    let mut ctx = RepairContext {
        max_pins,
        max_visited_nodes,
        visited_nodes: 0,
        clean_memo: HashSet::new(),
        emitted_pins: &mut emitted_pins,
    };
    repair_node(&mut path, &initial_h, combined_trie, &mut ctx)?;
    let visited_nodes = ctx.visited_nodes;
    if emitted_pins.is_empty() {
        #[cfg(test)]
        return Ok(RepairStats {
            visited_nodes,
            emitted_pins: 0,
        });
        #[cfg(not(test))]
        return Ok(RepairStats);
    }
    let emitted_count = emitted_pins.len();

    let mut exact_index: HashMap<Vec<String>, usize> = HashMap::new();
    let mut suffix_index: HashMap<Vec<String>, usize> = HashMap::new();
    for (idx, (cand, _)) in emitted_pins.iter().enumerate() {
        match cand {
            AtomicDomainMatcher::ExactLike(labels) => {
                exact_index.entry(labels.clone()).or_insert(idx);
            }
            AtomicDomainMatcher::Suffix(labels) => {
                suffix_index.entry(labels.clone()).or_insert(idx);
            }
        }
    }
    let mut skip = vec![false; emitted_pins.len()];
    for (idx, (cand, val)) in emitted_pins.iter().enumerate() {
        if skip[idx] {
            continue;
        }
        match cand {
            AtomicDomainMatcher::ExactLike(labels) => {
                if let Some(&s_idx) = suffix_index.get(labels) {
                    if !skip[s_idx] && emitted_pins[s_idx].1 == *val {
                        let apex = labels.join(".");
                        let dot_sub = format!(".{apex}");
                        if !covered_trie_keys.contains(&apex)
                            && !covered_trie_keys.contains(&dot_sub)
                        {
                            let plus_key = format!("+.{apex}");
                            policy_map.insert(Value::String(plus_key.clone()), val.clone());
                            covered_trie_keys.insert(plus_key);
                            covered_trie_keys.insert(apex);
                            covered_trie_keys.insert(dot_sub);
                            skip[idx] = true;
                            skip[s_idx] = true;
                            continue;
                        }
                    }
                }
            }
            AtomicDomainMatcher::Suffix(labels) => {
                if let Some(&e_idx) = exact_index.get(labels) {
                    if !skip[e_idx] && emitted_pins[e_idx].1 == *val {
                        let apex = labels.join(".");
                        let dot_sub = format!(".{apex}");
                        if !covered_trie_keys.contains(&apex)
                            && !covered_trie_keys.contains(&dot_sub)
                        {
                            let plus_key = format!("+.{apex}");
                            policy_map.insert(Value::String(plus_key.clone()), val.clone());
                            covered_trie_keys.insert(plus_key);
                            covered_trie_keys.insert(apex);
                            covered_trie_keys.insert(dot_sub);
                            skip[idx] = true;
                            skip[e_idx] = true;
                            continue;
                        }
                    }
                }
            }
        }
        let key = cand.to_policy_token();
        policy_map.insert(Value::String(key.clone()), val.clone());
        covered_trie_keys.insert(key);
    }
    #[cfg(test)]
    return Ok(RepairStats {
        visited_nodes,
        emitted_pins: emitted_count,
    });
    #[cfg(not(test))]
    {
        let _ = (visited_nodes, emitted_count);
        Ok(RepairStats)
    }
}

pub(crate) fn is_strict_subdomain_of(domain_lower: &str, ancestor_lower: &str) -> bool {
    domain_lower.len() > ancestor_lower.len()
        && domain_lower.ends_with(ancestor_lower)
        && domain_lower.as_bytes()[domain_lower.len() - ancestor_lower.len() - 1] == b'.'
}

pub(crate) fn is_direct_child_of(domain_lower: &str, parent_lower: &str) -> bool {
    is_strict_subdomain_of(domain_lower, parent_lower)
        && !domain_lower[..domain_lower.len() - parent_lower.len() - 1].contains('.')
}

pub(crate) fn is_builtin_local_apex_match(bare_lower: &str, include_cn_fallback: bool) -> bool {
    let bare = bare_lower.trim_end_matches('.');
    let matches_apex = |apex: &str| bare == apex || is_strict_subdomain_of(bare, apex);
    BUILTIN_LOCAL_APEXES.iter().any(|apex| matches_apex(apex))
        || (include_cn_fallback && matches_apex("cn"))
}

fn is_single_label_private_hostname(host_lower: &str) -> bool {
    let s = host_lower.trim_end_matches('.');
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 || s.contains('.') {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    let last = bytes[bytes.len() - 1];
    if !last.is_ascii_lowercase() && !last.is_ascii_digit() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn pb_read_varint(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let Some(&b) = buf.get(*pos) else {
            bail!("unexpected EOF reading protobuf varint");
        };
        *pos += 1;
        if shift == 63 && b > 1 {
            bail!("protobuf varint overflow");
        }
        result |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift > 63 {
            bail!("protobuf varint exceeded 10 bytes");
        }
    }
}

fn pb_read_len_delimited<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let len = usize::try_from(pb_read_varint(buf, pos)?)
        .map_err(|_| anyhow!("protobuf length overflow"))?;
    let end = pos
        .checked_add(len)
        .filter(|&e| e <= buf.len())
        .ok_or_else(|| anyhow!("unexpected EOF reading protobuf bytes"))?;
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn pb_skip_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Result<()> {
    match wire_type {
        0 => {
            let _ = pb_read_varint(buf, pos)?;
            Ok(())
        }
        1 => {
            let end = pos
                .checked_add(8)
                .filter(|&e| e <= buf.len())
                .ok_or_else(|| anyhow!("unexpected EOF skipping 64-bit field"))?;
            *pos = end;
            Ok(())
        }
        2 => {
            let _ = pb_read_len_delimited(buf, pos)?;
            Ok(())
        }
        5 => {
            let end = pos
                .checked_add(4)
                .filter(|&e| e <= buf.len())
                .ok_or_else(|| anyhow!("unexpected EOF skipping 32-bit field"))?;
            *pos = end;
            Ok(())
        }
        _ => bail!("unsupported protobuf wire type: {wire_type}"),
    }
}

#[derive(Debug, Clone)]
pub(crate) struct GeositeQuery {
    pub(crate) domain_lower: String,
    pub(crate) is_suffix: bool,
    pub(crate) direct_child_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GeositeSubOverride {
    RootDomain(String),
    Full(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GeositeQueryResult {
    pub(crate) matched: bool,
    pub(crate) sub_overrides: Vec<GeositeSubOverride>,
}

fn prune_sub_overrides(raw: Vec<GeositeSubOverride>) -> Vec<GeositeSubOverride> {
    let mut roots: Vec<String> = Vec::new();
    let mut fulls: Vec<String> = Vec::new();
    for item in raw {
        match item {
            GeositeSubOverride::RootDomain(d) => roots.push(d),
            GeositeSubOverride::Full(d) => fulls.push(d),
        }
    }
    roots.sort_by(|a, b| a.matches('.').count().cmp(&b.matches('.').count()).then_with(|| a.cmp(b)));
    roots.dedup();
    let mut kept_roots: Vec<String> = Vec::with_capacity(roots.len());
    for r in roots {
        if !kept_roots.iter().any(|k| is_strict_subdomain_of(&r, k)) {
            kept_roots.push(r);
        }
    }
    fulls.sort();
    fulls.dedup();
    let mut out: Vec<GeositeSubOverride> = kept_roots
        .iter()
        .cloned()
        .map(GeositeSubOverride::RootDomain)
        .collect();
    for f in fulls {
        if !kept_roots
            .iter()
            .any(|k| f == *k || is_strict_subdomain_of(&f, k))
        {
            out.push(GeositeSubOverride::Full(f));
        }
    }
    out
}

pub(crate) fn match_geosite_cn_private_bytes(
    data: &[u8],
    queries: &[GeositeQuery],
) -> Result<Vec<GeositeQueryResult>> {
    if queries.is_empty() {
        return Ok(Vec::new());
    }
    let mut results = vec![GeositeQueryResult::default(); queries.len()];
    let mut cn_sub_counts = vec![0usize; queries.len()];
    let mut remaining_unmatched = queries.len();
    let mut pos = 0usize;
    while pos < data.len() {
        let tag = pb_read_varint(data, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 7;
        if field_num != 1 || wire_type != 2 {
            pb_skip_field(data, &mut pos, wire_type)?;
            continue;
        }
        let entry = pb_read_len_delimited(data, &mut pos)?;
        // First pass: identify country_code (field 1) to skip non-CN/non-PRIVATE entries cheaply.
        let mut epos = 0usize;
        let mut is_cn = false;
        let mut is_private = false;
        while epos < entry.len() {
            let etag = pb_read_varint(entry, &mut epos)?;
            let efn = etag >> 3;
            let ewt = etag & 7;
            if efn == 1 && ewt == 2 {
                let cc_bytes = pb_read_len_delimited(entry, &mut epos)?;
                if let Ok(cc) = std::str::from_utf8(cc_bytes) {
                    if cc.eq_ignore_ascii_case("cn") {
                        is_cn = true;
                        break;
                    } else if cc.eq_ignore_ascii_case("private") {
                        is_private = true;
                        break;
                    }
                }
            } else {
                pb_skip_field(entry, &mut epos, ewt)?;
            }
        }
        if !is_cn && !is_private {
            continue;
        }
        // Second pass: evaluate Domain entries (field 2).
        let mut dpos = 0usize;
        while dpos < entry.len() {
            let etag = pb_read_varint(entry, &mut dpos)?;
            let efn = etag >> 3;
            let ewt = etag & 7;
            if efn != 2 || ewt != 2 {
                pb_skip_field(entry, &mut dpos, ewt)?;
                continue;
            }
            let dom_msg = pb_read_len_delimited(entry, &mut dpos)?;
            let mut mpos = 0usize;
            let mut dom_type = 0u64;
            let mut value_bytes: &[u8] = &[];
            while mpos < dom_msg.len() {
                let mtag = pb_read_varint(dom_msg, &mut mpos)?;
                let mfn = mtag >> 3;
                let mwt = mtag & 7;
                match (mfn, mwt) {
                    (1, 0) => dom_type = pb_read_varint(dom_msg, &mut mpos)?,
                    (2, 2) => value_bytes = pb_read_len_delimited(dom_msg, &mut mpos)?,
                    _ => pb_skip_field(dom_msg, &mut mpos, mwt)?,
                }
            }
            if value_bytes.is_empty() {
                continue;
            }
            let Ok(value) = std::str::from_utf8(value_bytes) else {
                continue;
            };
            let val_lower: Cow<'_, str> = if value.bytes().any(|b| b.is_ascii_uppercase()) {
                Cow::Owned(value.to_ascii_lowercase())
            } else {
                Cow::Borrowed(value)
            };
            for (idx, q) in queries.iter().enumerate() {
                if results[idx].matched {
                    continue;
                }
                let hit = match dom_type {
                    // Plain (keyword substring)
                    0 => q.domain_lower.contains(val_lower.as_ref()),
                    // Regex (handle the known single-label private hostname pattern)
                    1 => {
                        !q.is_suffix
                            && value == GEOSITE_PRIVATE_SINGLE_LABEL_REGEX
                            && is_single_label_private_hostname(&q.domain_lower)
                    }
                    // RootDomain
                    2 => {
                        let v = val_lower.trim_end_matches('.');
                        !v.is_empty()
                            && (q.domain_lower == v || is_strict_subdomain_of(&q.domain_lower, v))
                    }
                    // Full
                    3 => !q.is_suffix && q.domain_lower == val_lower.trim_end_matches('.'),
                    _ => false,
                };
                if hit {
                    results[idx].matched = true;
                    results[idx].sub_overrides.clear();
                    remaining_unmatched -= 1;
                    if remaining_unmatched == 0 {
                        return Ok(results);
                    }
                    continue;
                }
                if q.is_suffix && !q.domain_lower.is_empty() {
                    let v = val_lower.trim_end_matches('.');
                    if v.is_empty() || !is_strict_subdomain_of(v, &q.domain_lower) {
                        continue;
                    }
                    if !is_private && cn_sub_counts[idx] >= MAX_CN_SUB_OVERRIDES_PER_QUERY {
                        continue;
                    }
                    let override_opt = match dom_type {
                        2 => {
                            if q.direct_child_only {
                                is_direct_child_of(v, &q.domain_lower)
                                    .then(|| GeositeSubOverride::Full(v.to_string()))
                            } else {
                                Some(GeositeSubOverride::RootDomain(v.to_string()))
                            }
                        }
                        3 => {
                            if !q.direct_child_only || is_direct_child_of(v, &q.domain_lower) {
                                Some(GeositeSubOverride::Full(v.to_string()))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    if let Some(ov) = override_opt {
                        if !is_private {
                            cn_sub_counts[idx] += 1;
                        }
                        results[idx].sub_overrides.push(ov);
                    }
                }
            }
        }
    }
    for res in &mut results {
        if !res.matched && !res.sub_overrides.is_empty() {
            let raw = std::mem::take(&mut res.sub_overrides);
            res.sub_overrides = prune_sub_overrides(raw);
        }
    }
    Ok(results)
}

pub(crate) fn match_geosite_cn_private_file(
    path: &Path,
    queries: &[GeositeQuery],
) -> Vec<GeositeQueryResult> {
    if queries.is_empty() {
        return Vec::new();
    }
    let data = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::warn!("读取 geosite.dat 失败 ({}): {err}", path.display());
            return vec![GeositeQueryResult::default(); queries.len()];
        }
    };
    match match_geosite_cn_private_bytes(&data, queries) {
        Ok(hits) => hits,
        Err(err) => {
            tracing::warn!("解析 geosite.dat 失败 ({}): {err:#}", path.display());
            vec![GeositeQueryResult::default(); queries.len()]
        }
    }
}

#[cfg(test)]
pub(crate) const REAL_GEOSITE_CN_SUB_CANDIDATE_PARENTS: [&str; 4] = [
    "microsoft.com",
    "bing.com",
    "windowsupdate.com",
    "live.com",
];

#[cfg(test)]
pub(crate) fn find_real_geosite_cn_root_override(
    geosite_path: &Path,
    mut accept_sub: impl FnMut(&str, &str) -> bool,
) -> Option<(String, String)> {
    let queries: Vec<GeositeQuery> = REAL_GEOSITE_CN_SUB_CANDIDATE_PARENTS
        .iter()
        .map(|parent| GeositeQuery {
            domain_lower: parent.to_ascii_lowercase(),
            is_suffix: true,
            direct_child_only: false,
        })
        .collect();
    let results = match_geosite_cn_private_file(geosite_path, &queries);
    for (q, res) in queries.iter().zip(results.into_iter()) {
        if res.matched {
            continue;
        }
        for ov in res.sub_overrides {
            if let GeositeSubOverride::RootDomain(sub) = ov {
                if is_strict_subdomain_of(&sub, &q.domain_lower)
                    && accept_sub(&q.domain_lower, &sub)
                {
                    return Some((q.domain_lower.clone(), sub));
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn mihomo_domain_trie_matches_precedence_and_suppresses_false_pins() {
        let mut higher = MihomoDomainTrie::new();
        let v1 = Value::String("10.0.0.1".into());
        let v2 = Value::String("10.0.0.2".into());
        let dom = Value::String("domestic".into());
        higher.insert_token("api.*.arpa", v1.clone());
        higher.insert_token("*.home.arpa", v2.clone());

        let mut combined = higher.snapshot_clean();
        combined.insert_token("+.home.arpa", dom);

        let mut policy_map = Mapping::new();
        let mut covered = HashSet::new();
        repair_trie_precedence(&higher, &mut combined, &mut policy_map, &mut covered).unwrap();
        // `*.home.arpa` already beats `api.*.arpa` in both `higher` and `combined`, so no pin is emitted.
        assert!(policy_map.is_empty(), "unexpected pins: {policy_map:?}");
        assert_eq!(
            combined.search_parts(&["api", "home", "arpa"]),
            Some(&v2)
        );
        assert_eq!(
            combined.search_parts(&["api", "other", "arpa"]),
            Some(&v1)
        );
    }

    #[test]
    fn suffix_wildcard_unification_collapses_to_plus_pin() {
        let mut higher = MihomoDomainTrie::new();
        let user_v = Value::String("10.77.0.1".into());
        let nrpt_v = Value::String("10.66.0.1".into());
        higher.insert_token("+.api.*.corp.org", user_v.clone());

        let mut combined = higher.snapshot_clean();
        combined.insert_token("+.dev.corp.org", nrpt_v.clone());

        let mut policy_map = Mapping::new();
        let mut covered = HashSet::new();
        repair_trie_precedence(&higher, &mut combined, &mut policy_map, &mut covered).unwrap();
        assert_eq!(
            policy_map.get(Value::String("+.api.dev.corp.org".into())),
            Some(&user_v)
        );
        assert_eq!(policy_map.len(), 1);
        assert_eq!(
            combined.search_parts(&["api", "dev", "corp", "org"]),
            Some(&user_v)
        );
        assert_eq!(
            combined.search_parts(&["web", "api", "dev", "corp", "org"]),
            Some(&user_v)
        );
        assert_eq!(
            combined.search_parts(&["node", "dev", "corp", "org"]),
            Some(&nrpt_v)
        );
    }

    #[test]
    fn single_level_wildcard_does_not_mask_deeper_suffix_pin() {
        // Case A: NRPT scenario (`+.api.*.corp.org` + `*.api.dev.corp.org` vs NRPT `+.dev.corp.org`)
        let v1 = Value::String("10.0.0.1".into());
        let v2 = Value::String("10.0.0.2".into());
        let v3 = Value::String("10.0.0.3".into());
        let nrpt = Value::String("10.0.0.5".into());
        let dom = Value::String("domestic".into());

        let mut higher = MihomoDomainTrie::new();
        higher.insert_token("+.api.*.corp.org", v1.clone());
        higher.insert_token("*.api.dev.corp.org", v2.clone());
        let mut combined = higher.snapshot_clean();
        combined.insert_token("+.dev.corp.org", nrpt.clone());

        let mut policy_map = Mapping::new();
        let mut covered = HashSet::new();
        repair_trie_precedence(&higher, &mut combined, &mut policy_map, &mut covered).unwrap();
        assert_eq!(
            combined.search_parts(&["api", "dev", "corp", "org"]),
            Some(&v1)
        );
        assert_eq!(
            combined.search_parts(&["one", "api", "dev", "corp", "org"]),
            Some(&v2)
        );
        assert_eq!(
            combined.search_parts(&["two", "one", "api", "dev", "corp", "org"]),
            Some(&v1)
        );
        assert_eq!(
            combined.search_parts(&["three", "two", "one", "api", "dev", "corp", "org"]),
            Some(&v1)
        );
        assert_eq!(
            combined.search_parts(&["node", "dev", "corp", "org"]),
            Some(&nrpt)
        );

        // Case B: Built-in / NRPT OFF scenario with both 1-level and 2-level wildcards
        let mut higher_b = MihomoDomainTrie::new();
        higher_b.insert_token("+.api.*.arpa", v1.clone());
        higher_b.insert_token("*.api.home.arpa", v2.clone());
        higher_b.insert_token("*.*.api.home.arpa", v3.clone());
        let mut combined_b = higher_b.snapshot_clean();
        combined_b.insert_token("+.home.arpa", dom.clone());

        let mut policy_map_b = Mapping::new();
        let mut covered_b = HashSet::new();
        repair_trie_precedence(&higher_b, &mut combined_b, &mut policy_map_b, &mut covered_b)
            .unwrap();
        assert_eq!(
            combined_b.search_parts(&["api", "home", "arpa"]),
            Some(&v1)
        );
        assert_eq!(
            combined_b.search_parts(&["one", "api", "home", "arpa"]),
            Some(&v2)
        );
        assert_eq!(
            combined_b.search_parts(&["two", "one", "api", "home", "arpa"]),
            Some(&v3)
        );
        assert_eq!(
            combined_b.search_parts(&["three", "two", "one", "api", "home", "arpa"]),
            Some(&v1)
        );
        assert_eq!(
            combined_b.search_parts(&["other", "home", "arpa"]),
            Some(&dom)
        );
    }

    #[test]
    fn suffix_pin_rechecks_and_pins_shadowed_double_wildcard() {
        let v1 = Value::String("10.0.0.1".into());
        let v2 = Value::String("10.0.0.2".into());
        let v3 = Value::String("10.0.0.3".into());
        let nrpt = Value::String("10.0.0.5".into());
        let dom = Value::String("domestic".into());

        // Case A: NRPT (`+.api.*.corp.org` + `*.*.dev.corp.org` vs NRPT `+.dev.corp.org`)
        let mut higher = MihomoDomainTrie::new();
        higher.insert_token("+.api.*.corp.org", v1.clone());
        higher.insert_token("*.*.dev.corp.org", v2.clone());
        let mut combined = higher.snapshot_clean();
        combined.insert_token("+.dev.corp.org", nrpt.clone());
        let mut policy_map = Mapping::new();
        let mut covered = HashSet::new();
        repair_trie_precedence(&higher, &mut combined, &mut policy_map, &mut covered).unwrap();
        assert_eq!(
            policy_map.get(Value::String("+.api.dev.corp.org".into())),
            Some(&v1)
        );
        assert_eq!(
            policy_map.get(Value::String("*.api.dev.corp.org".into())),
            Some(&v2)
        );
        assert_eq!(
            combined.search_parts(&["api", "dev", "corp", "org"]),
            Some(&v1)
        );
        assert_eq!(
            combined.search_parts(&["one", "api", "dev", "corp", "org"]),
            Some(&v2)
        );
        assert_eq!(
            combined.search_parts(&["two", "one", "api", "dev", "corp", "org"]),
            Some(&v1)
        );
        assert_eq!(
            combined.search_parts(&["three", "two", "one", "api", "dev", "corp", "org"]),
            Some(&v1)
        );
        assert_eq!(
            combined.search_parts(&["node", "dev", "corp", "org"]),
            Some(&nrpt)
        );

        // Case B: Built-in (`+.api.*.arpa` + `*.*.home.arpa` vs `+.home.arpa`, NRPT OFF)
        let mut higher_b = MihomoDomainTrie::new();
        higher_b.insert_token("+.api.*.arpa", v1.clone());
        higher_b.insert_token("*.*.home.arpa", v2.clone());
        let mut combined_b = higher_b.snapshot_clean();
        combined_b.insert_token("+.home.arpa", dom.clone());
        let mut policy_map_b = Mapping::new();
        let mut covered_b = HashSet::new();
        repair_trie_precedence(&higher_b, &mut combined_b, &mut policy_map_b, &mut covered_b)
            .unwrap();
        assert_eq!(
            policy_map_b.get(Value::String("+.api.home.arpa".into())),
            Some(&v1)
        );
        assert_eq!(
            policy_map_b.get(Value::String("*.api.home.arpa".into())),
            Some(&v2)
        );
        assert_eq!(
            combined_b.search_parts(&["api", "home", "arpa"]),
            Some(&v1)
        );
        assert_eq!(
            combined_b.search_parts(&["one", "api", "home", "arpa"]),
            Some(&v2)
        );
        assert_eq!(
            combined_b.search_parts(&["two", "one", "api", "home", "arpa"]),
            Some(&v1)
        );
        assert_eq!(
            combined_b.search_parts(&["other", "home", "arpa"]),
            Some(&dom)
        );

        // Case C: Multi-step chain (`+.api.*.corp.org` + `foo.*.dev.corp.org` + `+.sub.*.dev.corp.org`)
        let mut higher_c = MihomoDomainTrie::new();
        higher_c.insert_token("+.api.*.corp.org", v1.clone());
        higher_c.insert_token("foo.*.dev.corp.org", v2.clone());
        higher_c.insert_token("+.sub.*.dev.corp.org", v3.clone());
        let mut combined_c = higher_c.snapshot_clean();
        combined_c.insert_token("+.dev.corp.org", nrpt.clone());
        let mut policy_map_c = Mapping::new();
        let mut covered_c = HashSet::new();
        repair_trie_precedence(&higher_c, &mut combined_c, &mut policy_map_c, &mut covered_c)
            .unwrap();
        assert_eq!(
            combined_c.search_parts(&["api", "dev", "corp", "org"]),
            Some(&v1)
        );
        assert_eq!(
            combined_c.search_parts(&["foo", "api", "dev", "corp", "org"]),
            Some(&v2)
        );
        assert_eq!(
            combined_c.search_parts(&["sub", "api", "dev", "corp", "org"]),
            Some(&v3)
        );
        assert_eq!(
            combined_c.search_parts(&["deep", "sub", "api", "dev", "corp", "org"]),
            Some(&v3)
        );
        assert_eq!(
            combined_c.search_parts(&["deep", "bar", "api", "dev", "corp", "org"]),
            Some(&v1)
        );
        assert_eq!(
            combined_c.search_parts(&["node", "dev", "corp", "org"]),
            Some(&nrpt)
        );
    }

    #[test]
    fn intermediate_depth_masked_by_deeper_suffix_and_chained_20_wildcards() {
        let v1 = Value::String("10.0.0.1".into());
        let v2 = Value::String("10.0.0.2".into());
        let nrpt = Value::String("10.0.0.5".into());

        // Reviewer P1 case: `+.api.*.corp.org` + `+.*.*.api.dev.corp.org` vs NRPT `+.dev.corp.org`
        let mut higher = MihomoDomainTrie::new();
        higher.insert_token("+.api.*.corp.org", v1.clone());
        higher.insert_token("+.*.*.api.dev.corp.org", v2.clone());
        let mut combined = higher.snapshot_clean();
        combined.insert_token("+.dev.corp.org", nrpt.clone());
        let mut policy_map = Mapping::new();
        let mut covered = HashSet::new();
        repair_trie_precedence(&higher, &mut combined, &mut policy_map, &mut covered).unwrap();
        assert_eq!(
            combined.search_parts(&["api", "dev", "corp", "org"]),
            Some(&v1)
        );
        assert_eq!(
            combined.search_parts(&["one", "api", "dev", "corp", "org"]),
            Some(&v1)
        );
        assert_eq!(
            combined.search_parts(&["two", "one", "api", "dev", "corp", "org"]),
            Some(&v2)
        );
        assert_eq!(
            combined.search_parts(&["three", "two", "one", "api", "dev", "corp", "org"]),
            Some(&v2)
        );
        assert_eq!(
            combined.search_parts(&["node", "dev", "corp", "org"]),
            Some(&nrpt)
        );

        // Deep wildcard suffix alone must NEVER steal shallower NRPT subdomains.
        let mut higher_deep = MihomoDomainTrie::new();
        higher_deep.insert_token("+.*.*.api.*.corp.org", v2.clone());
        let mut combined_deep = higher_deep.snapshot_clean();
        combined_deep.insert_token("+.dev.corp.org", nrpt.clone());
        let mut policy_map_deep = Mapping::new();
        let mut covered_deep = HashSet::new();
        repair_trie_precedence(
            &higher_deep,
            &mut combined_deep,
            &mut policy_map_deep,
            &mut covered_deep,
        )
        .unwrap();
        assert_eq!(
            combined_deep.search_parts(&["api", "dev", "corp", "org"]),
            Some(&nrpt)
        );
        assert_eq!(
            combined_deep.search_parts(&["one", "api", "dev", "corp", "org"]),
            Some(&nrpt)
        );
        assert_eq!(
            combined_deep.search_parts(&["two", "one", "api", "dev", "corp", "org"]),
            Some(&v2)
        );
        assert_eq!(
            combined_deep.search_parts(&["three", "two", "one", "api", "dev", "corp", "org"]),
            Some(&v2)
        );

        // Reviewer P2 case: 20 cascading overlapping wildcards (beyond the old 16-pass limit).
        let mut higher_chain = MihomoDomainTrie::new();
        let mut labels_rev: Vec<String> = vec!["org".into(), "corp".into()];
        let mut chain_rules: Vec<(String, Value)> = Vec::new();
        for i in 0..20usize {
            let val = if i % 2 == 0 { v1.clone() } else { v2.clone() };
            let mut pat_labels = vec![format!("k{i}"), "*".to_string()];
            for l in labels_rev.iter().rev() {
                pat_labels.push(l.clone());
            }
            let pat = format!("+.{}", pat_labels.join("."));
            higher_chain.insert_token(&pat, val.clone());
            chain_rules.push((pat, val));
            if i == 0 {
                labels_rev.push("dev".into());
            }
            labels_rev.push(format!("k{i}"));
        }
        let mut combined_chain = higher_chain.snapshot_clean();
        combined_chain.insert_token("+.dev.corp.org", nrpt.clone());
        let mut policy_map_chain = Mapping::new();
        let mut covered_chain = HashSet::new();
        repair_trie_precedence(
            &higher_chain,
            &mut combined_chain,
            &mut policy_map_chain,
            &mut covered_chain,
        )
        .unwrap();
        // Verify every single layer 0..=19 matches `higher_chain` exactly at root and deep levels.
        let mut probe_suffix = vec!["org".to_string(), "corp".to_string(), "dev".to_string()];
        for i in 0..20usize {
            let k = format!("k{i}");
            let mut root_parts: Vec<&str> = vec![k.as_str()];
            root_parts.extend(probe_suffix.iter().rev().map(String::as_str));
            let expected = higher_chain.search_parts(&root_parts);
            assert!(expected.is_some(), "layer {i} root must match higher_chain");
            assert_eq!(
                combined_chain.search_parts(&root_parts),
                expected,
                "layer {i} root diverged"
            );
            let mut deep_parts = vec!["deep", "sub"];
            deep_parts.extend_from_slice(&root_parts);
            assert_eq!(
                combined_chain.search_parts(&deep_parts),
                higher_chain.search_parts(&deep_parts),
                "layer {i} deep diverged"
            );
            probe_suffix.push(k);
        }
        assert_eq!(
            combined_chain.search_parts(&["other", "dev", "corp", "org"]),
            Some(&nrpt)
        );
    }

    #[test]
    fn combinatorial_wildcard_differential_equivalence() {
        let u1 = Value::String("u1".into());
        let u2 = Value::String("u2".into());
        let u3 = Value::String("u3".into());
        let lower_val = Value::String("lower".into());

        // Dense grid of domain probes across depths 0..=4 covering every label used below.
        let base_domains: &[&str] = &["dev.corp.org", "prod.corp.org"];
        let l1: &[&str] = &["api", "foo", "sub", "node"];
        let l2: &[&str] = &["one", "foo", "sub"];
        let l3: &[&str] = &["two", "deep"];
        let l4: &[&str] = &["three"];
        let mut probe_domains: Vec<Vec<&str>> = Vec::new();
        for base in base_domains {
            let b: Vec<&str> = base.split('.').collect();
            probe_domains.push(b.clone());
            for a in l1 {
                let mut d1 = vec![*a];
                d1.extend_from_slice(&b);
                probe_domains.push(d1);
                for x in l2 {
                    let mut d2 = vec![*x, *a];
                    d2.extend_from_slice(&b);
                    probe_domains.push(d2);
                }
            }
            for a in ["api", "node"] {
                for x in ["one", "sub"] {
                    for y in l3 {
                        let mut d3 = vec![y, x, a];
                        d3.extend_from_slice(&b);
                        probe_domains.push(d3.clone());
                        for z in l4 {
                            let mut d4 = vec![z, y, x, a];
                            d4.extend_from_slice(&b);
                            probe_domains.push(d4);
                        }
                    }
                }
            }
        }

        // Automated combinatorial generator: all 2-rule & sampled 3-rule wildcard sets × 3 lower rules.
        let pool: &[&str] = &[
            "+.api.*.corp.org",
            "+.*.*.api.dev.corp.org",
            "+.*.*.api.*.corp.org",
            "*.api.dev.corp.org",
            "*.api.*.corp.org",
            "*.*.dev.corp.org",
            "*.*.corp.org",
            "*.dev.corp.org",
            "api.*.corp.org",
            "foo.*.dev.corp.org",
            "+.sub.*.dev.corp.org",
            "api.dev.corp.org",
            ".api.dev.corp.org",
            "+.api.dev.corp.org",
            "*.*.*.corp.org",
            "foo.api.*.corp.org",
            "+.*.dev.corp.org",
            "+.dev.corp.org",
        ];
        let lower_rules: &[&str] = &["+.dev.corp.org", "*.dev.corp.org", "api.dev.corp.org"];

        let mut cases_checked = 0usize;
        let run_case = |user_rules: &[(&str, &Value)], lower_rule: &str| {
            let mut higher_trie = MihomoDomainTrie::new();
            let mut user_matchers: Vec<AtomicDomainMatcher> = Vec::new();
            let mut covered: HashSet<String> = HashSet::new();
            let mut policy_map = Mapping::new();
            for (pat, val) in user_rules {
                higher_trie.insert_token(pat, (*val).clone());
                policy_map.insert(Value::String((*pat).to_string()), (*val).clone());
                covered.insert((*pat).to_string());
                if let Some(apex) = pat.strip_prefix("+.") {
                    covered.insert(apex.to_string());
                    covered.insert(format!(".{apex}"));
                }
                user_matchers.extend(parse_atomic_domain_matchers(pat));
            }
            let mut combined_trie = higher_trie.snapshot_clean();
            let emitted_opt = if let Some(apex) = lower_rule.strip_prefix("+.") {
                let dot_sub = format!(".{apex}");
                let apex_cov =
                    is_exact_covered_by_matchers(apex, &user_matchers) || covered.contains(apex);
                let sub_cov = is_subdomains_covered_by_matchers(apex, &user_matchers)
                    || covered.contains(&dot_sub);
                match (apex_cov, sub_cov) {
                    (false, false) => Some(format!("+.{apex}")),
                    (true, true) => None,
                    (true, false) => Some(dot_sub),
                    (false, true) => Some(apex.to_string()),
                }
            } else if !is_token_covered_by_matchers(lower_rule, &user_matchers)
                && !covered.contains(lower_rule)
            {
                Some(lower_rule.to_string())
            } else {
                None
            };
            if let Some(emitted) = emitted_opt {
                policy_map.insert(Value::String(emitted.clone()), lower_val.clone());
                covered.insert(emitted.clone());
                if let Some(apex) = emitted.strip_prefix("+.") {
                    covered.insert(apex.to_string());
                    covered.insert(format!(".{apex}"));
                }
                combined_trie.insert_token(&emitted, lower_val.clone());
                repair_trie_precedence(
                    &higher_trie,
                    &mut combined_trie,
                    &mut policy_map,
                    &mut covered,
                )
                .expect("repair_trie_precedence must succeed");
            }
            let mut lower_only_trie = MihomoDomainTrie::new();
            lower_only_trie.insert_token(lower_rule, lower_val.clone());
            for domain in &probe_domains {
                let expected_user = higher_trie.search_parts(domain);
                let actual = combined_trie.search_parts(domain);
                if let Some(exp) = expected_user {
                    assert_eq!(
                        actual,
                        Some(exp),
                        "user={user_rules:?} lower={lower_rule} domain={}",
                        domain.join(".")
                    );
                } else {
                    assert_eq!(
                        actual,
                        lower_only_trie.search_parts(domain),
                        "lower fallback user={user_rules:?} lower={lower_rule} domain={}",
                        domain.join(".")
                    );
                }
            }
        };

        // All ordered 2-rule pairs × 3 lower rules (18 * 17 * 3 = 918)
        for i in 0..pool.len() {
            for j in 0..pool.len() {
                if i == j {
                    continue;
                }
                let rules = [(pool[i], &u1), (pool[j], &u2)];
                for lower in lower_rules {
                    run_case(&rules, lower);
                    cases_checked += 1;
                }
            }
        }
        // Systematic 3-rule triples covering every i < j < k with fixed stride = 1 for high coverage
        for i in 0..pool.len() {
            for j in (i + 1)..pool.len() {
                for k in ((j + 1)..pool.len()).step_by(2) {
                    let rules = [(pool[i], &u1), (pool[j], &u2), (pool[k], &u3)];
                    for lower in lower_rules {
                        run_case(&rules, lower);
                        cases_checked += 1;
                    }
                }
            }
        }
        assert!(
            cases_checked >= 2000,
            "expected >= 2000 combinatorial cases, ran {cases_checked}"
        );
    }

    #[test]
    fn overlapping_16_wildcards_prune_subtrees_and_enforce_visit_budget() {
        let mut higher = MihomoDomainTrie::new();
        for i in 0..16usize {
            let mut labels: Vec<String> = vec!["*".to_string(); 16];
            labels[i] = format!("a{i}");
            let pat = format!("{}.corp.org", labels.join("."));
            higher.insert_token(&pat, Value::String(format!("10.77.0.{}", i + 1)));
        }
        let mut combined = higher.snapshot_clean();
        for local_apex in BUILTIN_LOCAL_APEXES {
            combined.insert_token(&format!("+.{local_apex}"), Value::String("domestic".into()));
        }
        let mut policy_map = Mapping::new();
        let mut covered = HashSet::new();
        let stats = repair_trie_precedence_with_limits(
            &higher,
            &mut combined,
            &mut policy_map,
            &mut covered,
            MAX_REPAIR_PINS,
            MAX_REPAIR_VISITED_NODES,
        )
        .unwrap();
        assert_eq!(stats.emitted_pins, 0);
        assert!(
            stats.visited_nodes < 64,
            "expected O(1) subtree pruning under corp.org, visited {} nodes",
            stats.visited_nodes
        );

        // Same 16 equal-length overlapping wildcards placed directly under `home.arpa`
        // (which built-in `+.home.arpa` mutates directly at the parent node).
        let mut higher_home = MihomoDomainTrie::new();
        for i in 0..16usize {
            let mut labels: Vec<String> = vec!["*".to_string(); 16];
            labels[i] = format!("a{i}");
            let pat = format!("{}.home.arpa", labels.join("."));
            higher_home.insert_token(&pat, Value::String(format!("10.77.1.{}", i + 1)));
        }
        let mut combined_home = higher_home.snapshot_clean();
        combined_home.insert_token("+.home.arpa", Value::String("domestic".into()));
        let mut policy_map_home = Mapping::new();
        let mut covered_home = HashSet::new();
        let stats_home = repair_trie_precedence_with_limits(
            &higher_home,
            &mut combined_home,
            &mut policy_map_home,
            &mut covered_home,
            MAX_REPAIR_PINS,
            MAX_REPAIR_VISITED_NODES,
        )
        .unwrap();
        assert_eq!(stats_home.emitted_pins, 0);
        assert!(
            stats_home.visited_nodes < 128,
            "expected O(1) subtree pruning under home.arpa, visited {} nodes",
            stats_home.visited_nodes
        );

        // Tight visited-node budget must fail loudly instead of silently returning incomplete repair.
        let mut budget_h = MihomoDomainTrie::new();
        budget_h.insert_token("+.api.*.corp.org", Value::String("10.0.0.1".into()));
        budget_h.insert_token("*.*.dev.corp.org", Value::String("10.0.0.2".into()));
        let mut budget_c = budget_h.snapshot_clean();
        budget_c.insert_token("+.dev.corp.org", Value::String("10.0.0.5".into()));
        let mut budget_map = Mapping::new();
        let mut budget_cov = HashSet::new();
        let err = repair_trie_precedence_with_limits(
            &budget_h,
            &mut budget_c,
            &mut budget_map,
            &mut budget_cov,
            MAX_REPAIR_PINS,
            2,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("节点数超过安全上限"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn geosite_protobuf_matcher_collects_subdomain_overrides_and_prunes_duplicates() {
        fn pb_varint(mut v: u64, out: &mut Vec<u8>) {
            while v >= 0x80 {
                out.push(((v as u8) & 0x7f) | 0x80);
                v >>= 7;
            }
            out.push(v as u8);
        }
        fn pb_bytes(field: u64, bytes: &[u8], out: &mut Vec<u8>) {
            pb_varint((field << 3) | 2, out);
            pb_varint(bytes.len() as u64, out);
            out.extend_from_slice(bytes);
        }
        fn pb_domain(dom_type: u64, val: &str) -> Vec<u8> {
            let mut m = Vec::new();
            pb_varint((1 << 3) | 0, &mut m);
            pb_varint(dom_type, &mut m);
            pb_bytes(2, val.as_bytes(), &mut m);
            m
        }
        fn pb_site(cc: &str, domains: &[(u64, &str)]) -> Vec<u8> {
            let mut e = Vec::new();
            pb_bytes(1, cc.as_bytes(), &mut e);
            for (t, v) in domains {
                pb_bytes(2, &pb_domain(*t, v), &mut e);
            }
            e
        }

        let mut pb = Vec::new();
        pb_bytes(1, &pb_site("OTHER", &[(2, "ignored.example")]), &mut pb);
        pb_bytes(
            1,
            &pb_site(
                "CN",
                &[
                    (0, "kwcn"),
                    (2, "example.cn"),
                    (3, "exact.test"),
                    (2, "sub.parent.org"),
                    (2, "deep.sub.parent.org"),
                    (3, "www.sub.parent.org"),
                    (3, "only.parent.org"),
                ],
            ),
            &mut pb,
        );
        pb_bytes(
            1,
            &pb_site(
                "PRIVATE",
                &[
                    (1, GEOSITE_PRIVATE_SINGLE_LABEL_REGEX),
                    (2, "10.in-addr.arpa"),
                ],
            ),
            &mut pb,
        );
        let qs = vec![
            GeositeQuery {
                domain_lower: "ignored.example".into(),
                is_suffix: false,
                direct_child_only: false,
            },
            GeositeQuery {
                domain_lower: "my-kwcn.org".into(),
                is_suffix: false,
                direct_child_only: false,
            },
            GeositeQuery {
                domain_lower: "a.example.cn".into(),
                is_suffix: false,
                direct_child_only: false,
            },
            GeositeQuery {
                domain_lower: "exact.test".into(),
                is_suffix: false,
                direct_child_only: false,
            },
            GeositeQuery {
                domain_lower: "exact.test".into(),
                is_suffix: true,
                direct_child_only: false,
            },
            GeositeQuery {
                domain_lower: "myhost".into(),
                is_suffix: false,
                direct_child_only: false,
            },
            GeositeQuery {
                domain_lower: "myhost".into(),
                is_suffix: true,
                direct_child_only: false,
            },
            GeositeQuery {
                domain_lower: "parent.org".into(),
                is_suffix: true,
                direct_child_only: false,
            },
            GeositeQuery {
                domain_lower: "parent.org".into(),
                is_suffix: true,
                direct_child_only: true,
            },
            GeositeQuery {
                domain_lower: "in-addr.arpa".into(),
                is_suffix: true,
                direct_child_only: false,
            },
        ];
        let res = match_geosite_cn_private_bytes(&pb, &qs).unwrap();
        assert_eq!(
            res.iter().map(|r| r.matched).collect::<Vec<_>>(),
            vec![false, true, true, true, false, true, false, false, false, false]
        );
        assert_eq!(
            res[7].sub_overrides,
            vec![
                GeositeSubOverride::RootDomain("sub.parent.org".into()),
                GeositeSubOverride::Full("only.parent.org".into()),
            ]
        );
        assert_eq!(
            res[8].sub_overrides,
            vec![
                GeositeSubOverride::Full("only.parent.org".into()),
                GeositeSubOverride::Full("sub.parent.org".into()),
            ]
        );
        assert_eq!(
            res[9].sub_overrides,
            vec![GeositeSubOverride::RootDomain("10.in-addr.arpa".into())]
        );

        let geosite_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("runtime")
            .join("mihomo")
            .join("x64")
            .join("geosite.dat");
        if geosite_path.is_file() {
            let mut real_queries: Vec<GeositeQuery> = REAL_GEOSITE_CN_SUB_CANDIDATE_PARENTS
                .iter()
                .map(|parent| GeositeQuery {
                    domain_lower: parent.to_ascii_lowercase(),
                    is_suffix: true,
                    direct_child_only: false,
                })
                .collect();
            real_queries.push(GeositeQuery {
                domain_lower: "in-addr.arpa".into(),
                is_suffix: true,
                direct_child_only: false,
            });
            let real_res = match_geosite_cn_private_file(&geosite_path, &real_queries);
            let (in_addr_res, parent_res) = real_res.split_last().unwrap();
            let mut found_cn_root_override = false;
            for (parent, res) in REAL_GEOSITE_CN_SUB_CANDIDATE_PARENTS
                .iter()
                .zip(parent_res.iter())
            {
                if !res.matched && !res.sub_overrides.is_empty() {
                    assert!(res.sub_overrides.iter().all(|ov| match ov {
                        GeositeSubOverride::RootDomain(d) | GeositeSubOverride::Full(d) => {
                            is_strict_subdomain_of(d, parent)
                        }
                    }));
                    if res
                        .sub_overrides
                        .iter()
                        .any(|ov| matches!(ov, GeositeSubOverride::RootDomain(_)))
                    {
                        found_cn_root_override = true;
                    }
                }
            }
            assert!(
                found_cn_root_override,
                "real geosite.dat must contain a CN subdomain override under a foreign .com parent"
            );
            assert!(!in_addr_res.matched);
            assert!(in_addr_res
                .sub_overrides
                .contains(&GeositeSubOverride::RootDomain("10.in-addr.arpa".into())));
        }
    }
}
