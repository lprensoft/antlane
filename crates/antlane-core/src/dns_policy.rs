use anyhow::{anyhow, bail, Result};
use serde_yaml::{Mapping, Value};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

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
    pub(crate) fn has_wildcard(&self) -> bool {
        let labels = match self {
            Self::ExactLike(l) | Self::Suffix(l) => l,
        };
        labels.iter().any(|lbl| lbl == "*")
    }

    pub(crate) fn to_policy_token(&self) -> String {
        match self {
            Self::ExactLike(labels) => labels.join("."),
            Self::Suffix(labels) => format!(".{}", labels.join(".")),
        }
    }
}

#[derive(Debug, Clone)]
struct TrieNode<T> {
    data: Option<T>,
    children: HashMap<String, TrieNode<T>>,
}

impl<T> Default for TrieNode<T> {
    fn default() -> Self {
        Self {
            data: None,
            children: HashMap::new(),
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

    pub(crate) fn insert_atomic(&mut self, atomic: &AtomicDomainMatcher, value: T) {
        match atomic {
            AtomicDomainMatcher::ExactLike(labels) => {
                if labels.is_empty() {
                    return;
                }
                let mut node = &mut self.root;
                for lbl in labels.iter().rev() {
                    node = node.children.entry(lbl.clone()).or_default();
                }
                node.data = Some(value);
            }
            AtomicDomainMatcher::Suffix(labels) => {
                let mut node = &mut self.root;
                for lbl in labels.iter().rev() {
                    node = node.children.entry(lbl.clone()).or_default();
                }
                node = node
                    .children
                    .entry(TRIE_DOT_WILDCARD_KEY.to_string())
                    .or_default();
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

    pub(crate) fn search_parts<'a>(&'a self, parts: &[&str]) -> Option<&'a T> {
        Self::search_node(&self.root, parts)
    }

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

    pub(crate) fn max_depth(&self) -> usize {
        Self::node_max_depth(&self.root)
    }

    fn node_max_depth(node: &TrieNode<T>) -> usize {
        let mut best = 0usize;
        for (k, child) in &node.children {
            if k == TRIE_DOT_WILDCARD_KEY {
                continue;
            }
            best = best.max(1 + Self::node_max_depth(child));
        }
        best
    }

    pub(crate) fn search_atomic_probe_with_suffix_depth<'a>(
        &'a self,
        atomic: &AtomicDomainMatcher,
        suffix_extra_labels: usize,
    ) -> Option<&'a T> {
        match atomic {
            AtomicDomainMatcher::ExactLike(labels) => {
                let parts: Vec<&str> = labels
                    .iter()
                    .map(|l| {
                        if l == "*" {
                            TRIE_PROBE_WILDCARD_LABEL
                        } else {
                            l.as_str()
                        }
                    })
                    .collect();
                self.search_parts(&parts)
            }
            AtomicDomainMatcher::Suffix(labels) => {
                let extra = suffix_extra_labels.max(1);
                let mut parts: Vec<&str> = Vec::with_capacity(labels.len() + extra);
                for _ in 0..extra {
                    parts.push(TRIE_PROBE_WILDCARD_LABEL);
                }
                for l in labels {
                    parts.push(if l == "*" {
                        TRIE_PROBE_WILDCARD_LABEL
                    } else {
                        l.as_str()
                    });
                }
                self.search_parts(&parts)
            }
        }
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

fn unify_label_tails(
    prefix: &[String],
    h_tail: &[String],
    l_tail: &[String],
) -> Option<(Vec<String>, bool)> {
    let mut had_star_vs_concrete = false;
    let mut unified = Vec::with_capacity(prefix.len() + h_tail.len());
    for lbl in prefix {
        unified.push(lbl.clone());
    }
    for (hl, ll) in h_tail.iter().zip(l_tail.iter()) {
        if hl == ll {
            unified.push(hl.clone());
        } else if hl == "*" {
            had_star_vs_concrete = true;
            unified.push(ll.clone());
        } else if ll == "*" {
            unified.push(hl.clone());
        } else {
            return None;
        }
    }
    Some((unified, had_star_vs_concrete))
}

pub(crate) fn unify_higher_wildcard_with_lower(
    higher: &AtomicDomainMatcher,
    lower: &AtomicDomainMatcher,
) -> Option<AtomicDomainMatcher> {
    if atomic_covers(higher, lower) || !higher.has_wildcard() {
        return None;
    }
    match (higher, lower) {
        (AtomicDomainMatcher::ExactLike(h), AtomicDomainMatcher::ExactLike(l))
            if h.len() == l.len() =>
        {
            let (unified, had_svc) = unify_label_tails(&[], h, l)?;
            had_svc.then_some(AtomicDomainMatcher::ExactLike(unified))
        }
        (AtomicDomainMatcher::ExactLike(h), AtomicDomainMatcher::Suffix(l))
            if h.len() > l.len() =>
        {
            let p = h.len() - l.len();
            let (unified, had_svc) = unify_label_tails(&h[..p], &h[p..], l)?;
            had_svc.then_some(AtomicDomainMatcher::ExactLike(unified))
        }
        (AtomicDomainMatcher::Suffix(h), AtomicDomainMatcher::ExactLike(l))
            if l.len() > h.len() =>
        {
            let p = l.len() - h.len();
            let (unified, had_svc) = unify_label_tails(&l[..p], h, &l[p..])?;
            had_svc.then_some(AtomicDomainMatcher::ExactLike(unified))
        }
        (AtomicDomainMatcher::Suffix(h), AtomicDomainMatcher::Suffix(l)) => {
            if h.len() >= l.len() {
                let p = h.len() - l.len();
                let (unified, had_svc) = unify_label_tails(&h[..p], &h[p..], l)?;
                had_svc.then_some(AtomicDomainMatcher::Suffix(unified))
            } else {
                let p = l.len() - h.len();
                let (unified, had_svc) = unify_label_tails(&l[..p], h, &l[p..])?;
                had_svc.then_some(AtomicDomainMatcher::Suffix(unified))
            }
        }
        _ => None,
    }
}

/// Safety bound for the fixed-point intersection-pinning worklist loop.
const MAX_INTERSECTION_PIN_PASSES: usize = 16;

/// Pins only those wildcard intersections where `combined_trie` would diverge from
/// `higher_trie`'s actual winner, using `higher_trie`'s winner as the pinned value.
/// Paired `ExactLike(labels)` + `Suffix(labels)` pins with equal values collapse to `+.apex`.
/// Newly emitted pins are fed back into a fixed-point worklist so a pinned suffix rule
/// (e.g. `+.api.dev.corp.org`) cannot shadow another higher-tier finite-depth wildcard
/// (e.g. `*.*.dev.corp.org`).
pub(crate) fn pin_higher_wildcard_intersections(
    lower_emitted_lower: &str,
    higher_trie: &MihomoDomainTrie<Value>,
    higher_wildcards: &[AtomicDomainMatcher],
    combined_trie: &mut MihomoDomainTrie<Value>,
    policy_map: &mut Mapping,
    covered_trie_keys: &mut HashSet<String>,
) {
    if higher_wildcards.is_empty() {
        return;
    }
    let mut worklist: Vec<String> = vec![lower_emitted_lower.to_string()];
    let mut processed: HashSet<String> = HashSet::new();

    for _ in 0..MAX_INTERSECTION_PIN_PASSES {
        let triggers: Vec<String> = std::mem::take(&mut worklist)
            .into_iter()
            .filter(|t| processed.insert(t.clone()))
            .collect();
        if triggers.is_empty() {
            break;
        }
        // Probe deeper than any non-`+` wildcard chain in either trie so single-level
        // or finite multi-level wildcards (e.g. `*.api.dev.corp.org`) never mask an
        // underlying suffix precedence conflict at deeper subdomain depths.
        let suffix_probe_depth = higher_trie.max_depth().max(combined_trie.max_depth()) + 1;
        let mut seen_candidates: HashSet<AtomicDomainMatcher> = HashSet::new();
        let mut pins: Vec<(AtomicDomainMatcher, Value)> = Vec::new();
        for trigger in &triggers {
            for l_atomic in parse_atomic_domain_matchers(trigger) {
                for h_matcher in higher_wildcards {
                    let Some(cand) = unify_higher_wildcard_with_lower(h_matcher, &l_atomic) else {
                        continue;
                    };
                    if !seen_candidates.insert(cand.clone()) {
                        continue;
                    }
                    let key = cand.to_policy_token();
                    if covered_trie_keys.contains(&key) {
                        continue;
                    }
                    let Some(expected) = higher_trie
                        .search_atomic_probe_with_suffix_depth(&cand, suffix_probe_depth)
                        .cloned()
                    else {
                        continue;
                    };
                    if combined_trie
                        .search_atomic_probe_with_suffix_depth(&cand, suffix_probe_depth)
                        == Some(&expected)
                    {
                        continue;
                    }
                    pins.push((cand, expected));
                }
            }
        }
        if pins.is_empty() {
            break;
        }

        // Track which indices have been collapsed into a `+.apex` entry.
        let mut exact_index: HashMap<Vec<String>, usize> = HashMap::new();
        let mut suffix_index: HashMap<Vec<String>, usize> = HashMap::new();
        for (idx, (cand, _)) in pins.iter().enumerate() {
            match cand {
                AtomicDomainMatcher::ExactLike(labels) => {
                    exact_index.entry(labels.clone()).or_insert(idx);
                }
                AtomicDomainMatcher::Suffix(labels) => {
                    suffix_index.entry(labels.clone()).or_insert(idx);
                }
            }
        }
        let mut skip = vec![false; pins.len()];
        let mut emitted_any = false;
        for (idx, (cand, val)) in pins.iter().enumerate() {
            if skip[idx] {
                continue;
            }
            match cand {
                AtomicDomainMatcher::ExactLike(labels) => {
                    if let Some(&s_idx) = suffix_index.get(labels) {
                        if !skip[s_idx] && pins[s_idx].1 == *val {
                            let apex = labels.join(".");
                            let dot_sub = format!(".{apex}");
                            if !covered_trie_keys.contains(&apex)
                                && !covered_trie_keys.contains(&dot_sub)
                            {
                                let plus_key = format!("+.{apex}");
                                policy_map.insert(Value::String(plus_key.clone()), val.clone());
                                covered_trie_keys.insert(plus_key.clone());
                                covered_trie_keys.insert(apex);
                                covered_trie_keys.insert(dot_sub);
                                combined_trie.insert_token(&plus_key, val.clone());
                                worklist.push(plus_key);
                                skip[idx] = true;
                                skip[s_idx] = true;
                                emitted_any = true;
                                continue;
                            }
                        }
                    }
                }
                AtomicDomainMatcher::Suffix(labels) => {
                    if let Some(&e_idx) = exact_index.get(labels) {
                        if !skip[e_idx] && pins[e_idx].1 == *val {
                            let apex = labels.join(".");
                            let dot_sub = format!(".{apex}");
                            if !covered_trie_keys.contains(&apex)
                                && !covered_trie_keys.contains(&dot_sub)
                            {
                                let plus_key = format!("+.{apex}");
                                policy_map.insert(Value::String(plus_key.clone()), val.clone());
                                covered_trie_keys.insert(plus_key.clone());
                                covered_trie_keys.insert(apex);
                                covered_trie_keys.insert(dot_sub);
                                combined_trie.insert_token(&plus_key, val.clone());
                                worklist.push(plus_key);
                                skip[idx] = true;
                                skip[e_idx] = true;
                                emitted_any = true;
                                continue;
                            }
                        }
                    }
                }
            }
            let key = cand.to_policy_token();
            if covered_trie_keys.insert(key.clone()) {
                policy_map.insert(Value::String(key.clone()), val.clone());
                combined_trie.insert_token(&key, val.clone());
                worklist.push(key);
                emitted_any = true;
            }
        }
        if !emitted_any {
            break;
        }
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

        let mut combined = higher.clone();
        combined.insert_token("+.home.arpa", dom);

        let mut policy_map = Mapping::new();
        let mut covered = HashSet::new();
        let wildcards = vec![
            AtomicDomainMatcher::ExactLike(vec!["api".into(), "*".into(), "arpa".into()]),
            AtomicDomainMatcher::ExactLike(vec!["*".into(), "home".into(), "arpa".into()]),
        ];
        pin_higher_wildcard_intersections(
            "+.home.arpa",
            &higher,
            &wildcards,
            &mut combined,
            &mut policy_map,
            &mut covered,
        );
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

        let mut combined = higher.clone();
        combined.insert_token("+.dev.corp.org", nrpt_v.clone());

        let wildcards = parse_atomic_domain_matchers("+.api.*.corp.org");
        assert_eq!(wildcards.len(), 2);
        assert!(wildcards.iter().all(AtomicDomainMatcher::has_wildcard));

        let mut policy_map = Mapping::new();
        let mut covered = HashSet::new();
        pin_higher_wildcard_intersections(
            "+.dev.corp.org",
            &higher,
            &wildcards,
            &mut combined,
            &mut policy_map,
            &mut covered,
        );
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
        let mut combined = higher.clone();
        combined.insert_token("+.dev.corp.org", nrpt.clone());

        let mut wildcards = parse_atomic_domain_matchers("+.api.*.corp.org");
        wildcards.extend(parse_atomic_domain_matchers("*.api.dev.corp.org"));
        let mut policy_map = Mapping::new();
        let mut covered = HashSet::new();
        pin_higher_wildcard_intersections(
            "+.dev.corp.org",
            &higher,
            &wildcards,
            &mut combined,
            &mut policy_map,
            &mut covered,
        );
        assert_eq!(
            policy_map.get(Value::String("+.api.dev.corp.org".into())),
            Some(&v1)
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

        // Case B: Built-in / NRPT OFF scenario with both 1-level and 2-level wildcards
        let mut higher_b = MihomoDomainTrie::new();
        higher_b.insert_token("+.api.*.arpa", v1.clone());
        higher_b.insert_token("*.api.home.arpa", v2.clone());
        higher_b.insert_token("*.*.api.home.arpa", v3.clone());
        let mut combined_b = higher_b.clone();
        combined_b.insert_token("+.home.arpa", dom.clone());

        let mut wildcards_b = parse_atomic_domain_matchers("+.api.*.arpa");
        wildcards_b.extend(parse_atomic_domain_matchers("*.api.home.arpa"));
        wildcards_b.extend(parse_atomic_domain_matchers("*.*.api.home.arpa"));
        let mut policy_map_b = Mapping::new();
        let mut covered_b = HashSet::new();
        pin_higher_wildcard_intersections(
            "+.home.arpa",
            &higher_b,
            &wildcards_b,
            &mut combined_b,
            &mut policy_map_b,
            &mut covered_b,
        );
        assert_eq!(
            policy_map_b.get(Value::String("+.api.home.arpa".into())),
            Some(&v1)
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
        let mut combined = higher.clone();
        combined.insert_token("+.dev.corp.org", nrpt.clone());
        let mut wildcards = parse_atomic_domain_matchers("+.api.*.corp.org");
        wildcards.extend(parse_atomic_domain_matchers("*.*.dev.corp.org"));
        let mut policy_map = Mapping::new();
        let mut covered = HashSet::new();
        pin_higher_wildcard_intersections(
            "+.dev.corp.org",
            &higher,
            &wildcards,
            &mut combined,
            &mut policy_map,
            &mut covered,
        );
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
        let mut combined_b = higher_b.clone();
        combined_b.insert_token("+.home.arpa", dom.clone());
        let mut wildcards_b = parse_atomic_domain_matchers("+.api.*.arpa");
        wildcards_b.extend(parse_atomic_domain_matchers("*.*.home.arpa"));
        let mut policy_map_b = Mapping::new();
        let mut covered_b = HashSet::new();
        pin_higher_wildcard_intersections(
            "+.home.arpa",
            &higher_b,
            &wildcards_b,
            &mut combined_b,
            &mut policy_map_b,
            &mut covered_b,
        );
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
        let mut combined_c = higher_c.clone();
        combined_c.insert_token("+.dev.corp.org", nrpt.clone());
        let mut wildcards_c = parse_atomic_domain_matchers("+.api.*.corp.org");
        wildcards_c.extend(parse_atomic_domain_matchers("foo.*.dev.corp.org"));
        wildcards_c.extend(parse_atomic_domain_matchers("+.sub.*.dev.corp.org"));
        let mut policy_map_c = Mapping::new();
        let mut covered_c = HashSet::new();
        pin_higher_wildcard_intersections(
            "+.dev.corp.org",
            &higher_c,
            &wildcards_c,
            &mut combined_c,
            &mut policy_map_c,
            &mut covered_c,
        );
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
    fn combinatorial_wildcard_differential_equivalence() {
        let u1 = Value::String("u1".into());
        let u2 = Value::String("u2".into());
        let u3 = Value::String("u3".into());
        let lower_val = Value::String("lower".into());

        // Dense grid of domain probes across depths 0..=4 covering every label used below.
        let base_domains: &[&str] = &["dev.corp.org", "prod.corp.org", "home.arpa", "other.arpa"];
        let l1: &[&str] = &["api", "svc", "node", "web", "foo", "sub"];
        let l2: &[&str] = &["one", "foo", "sub", "bar"];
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
            for a in ["api", "svc", "node"] {
                for x in ["one", "foo", "sub"] {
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

        let cases: Vec<(Vec<(&str, &Value)>, &str)> = vec![
            (vec![("+.api.*.corp.org", &u1), ("*.*.dev.corp.org", &u2)], "+.dev.corp.org"),
            (vec![("+.api.*.corp.org", &u1), ("*.api.dev.corp.org", &u2)], "+.dev.corp.org"),
            (vec![("+.api.*.corp.org", &u1), ("*.api.dev.corp.org", &u2), ("*.*.dev.corp.org", &u3)], "+.dev.corp.org"),
            (vec![("+.api.*.corp.org", &u1), ("foo.*.dev.corp.org", &u2)], "+.dev.corp.org"),
            (vec![("+.api.*.corp.org", &u1), ("+.sub.*.dev.corp.org", &u2)], "+.dev.corp.org"),
            (vec![("+.api.*.corp.org", &u1), ("foo.*.dev.corp.org", &u2), ("+.sub.*.dev.corp.org", &u3)], "+.dev.corp.org"),
            (vec![("+.api.*.corp.org", &u1), ("*.*.corp.org", &u2)], "+.dev.corp.org"),
            (vec![("+.api.*.corp.org", &u1), ("*.dev.corp.org", &u2)], "+.dev.corp.org"),
            (vec![("+.api.*.corp.org", &u1), ("api.*.corp.org", &u2)], "+.dev.corp.org"),
            (vec![("*.api.*.corp.org", &u1), ("*.*.dev.corp.org", &u2)], "+.dev.corp.org"),
            (vec![("+.api.*.corp.org", &u1), ("*.*.dev.corp.org", &u2), ("api.dev.corp.org", &u3)], "+.dev.corp.org"),
            (vec![("+.api.*.corp.org", &u1), ("+.svc.*.corp.org", &u2), ("*.*.dev.corp.org", &u3)], "+.dev.corp.org"),
            (vec![("+.api.*.corp.org", &u1), ("*.*.dev.corp.org", &u2), ("*.api.dev.corp.org", &u3)], "+.dev.corp.org"),
            (vec![("+.api.*.corp.org", &u1), ("*.*.dev.corp.org", &u2)], "*.dev.corp.org"),
            (vec![("+.api.*.corp.org", &u1), ("*.*.dev.corp.org", &u2)], "api.dev.corp.org"),
            (vec![("+.api.*.corp.org", &u1), ("foo.*.dev.corp.org", &u2), ("*.api.dev.corp.org", &u3)], "+.dev.corp.org"),
            (vec![("api.*.corp.org", &u1), ("*.*.corp.org", &u2), ("+.sub.*.dev.corp.org", &u3)], "+.dev.corp.org"),
            (vec![("+.api.*.arpa", &u1), ("*.*.home.arpa", &u2)], "+.home.arpa"),
            (vec![("+.api.*.arpa", &u1), ("*.api.home.arpa", &u2), ("*.*.home.arpa", &u3)], "+.home.arpa"),
            (vec![("api.*.arpa", &u1), ("*.home.arpa", &u2)], "+.home.arpa"),
            (vec![("+.api.*.arpa", &u1), ("foo.*.home.arpa", &u2), ("+.sub.*.home.arpa", &u3)], "+.home.arpa"),
            (vec![("+.api.*.arpa", &u1), ("*.*.arpa", &u2), ("*.api.home.arpa", &u3)], "+.home.arpa"),
        ];

        for (case_idx, (user_rules, lower_rule)) in cases.into_iter().enumerate() {
            let mut higher_trie = MihomoDomainTrie::new();
            let mut user_matchers: Vec<AtomicDomainMatcher> = Vec::new();
            let mut user_wildcards: Vec<AtomicDomainMatcher> = Vec::new();
            let mut covered: HashSet<String> = HashSet::new();
            let mut policy_map = Mapping::new();
            for (pat, val) in &user_rules {
                higher_trie.insert_token(pat, (*val).clone());
                policy_map.insert(Value::String((*pat).to_string()), (*val).clone());
                covered.insert((*pat).to_string());
                if let Some(apex) = pat.strip_prefix("+.") {
                    covered.insert(apex.to_string());
                    covered.insert(format!(".{apex}"));
                }
                for atomic in parse_atomic_domain_matchers(pat) {
                    if atomic.has_wildcard() {
                        user_wildcards.push(atomic.clone());
                    }
                    user_matchers.push(atomic);
                }
            }

            let mut combined_trie = higher_trie.clone();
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
                pin_higher_wildcard_intersections(
                    &emitted,
                    &higher_trie,
                    &user_wildcards,
                    &mut combined_trie,
                    &mut policy_map,
                    &mut covered,
                );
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
                        "case {case_idx} user={user_rules:?} lower={lower_rule} domain={}",
                        domain.join(".")
                    );
                } else {
                    assert_eq!(
                        actual,
                        lower_only_trie.search_parts(domain),
                        "case {case_idx} lower fallback user={user_rules:?} lower={lower_rule} domain={}",
                        domain.join(".")
                    );
                }
            }
        }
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
            let real_res = match_geosite_cn_private_file(
                &geosite_path,
                &[
                    GeositeQuery {
                        domain_lower: "microsoft.com".into(),
                        is_suffix: true,
                        direct_child_only: false,
                    },
                    GeositeQuery {
                        domain_lower: "in-addr.arpa".into(),
                        is_suffix: true,
                        direct_child_only: false,
                    },
                ],
            );
            assert!(!real_res[0].matched);
            assert!(real_res[0]
                .sub_overrides
                .contains(&GeositeSubOverride::RootDomain("update.microsoft.com".into())));
            assert!(!real_res[1].matched);
            assert!(real_res[1]
                .sub_overrides
                .contains(&GeositeSubOverride::RootDomain("10.in-addr.arpa".into())));
        }
    }
}
