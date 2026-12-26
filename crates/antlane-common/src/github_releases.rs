use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedExpandedAsset {
    pub name: String,
    pub download_url: String,
    pub size: u64,
    pub digest: Option<String>,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAtomRelease {
    pub tag_name: String,
    pub title: String,
    pub html_url: String,
    pub published_at: Option<String>,
    pub body_markdown: String,
}

/// Validates and extracts `{tag}` from `https://github.com/{owner}/{repo}/releases/tag/{tag}`.
pub fn extract_release_tag_from_url(raw_url: &str, owner: &str, repo: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }

    let after_scheme = trimmed.strip_prefix("https://")?;
    // Strip query / fragment before parsing authority/path so `?a=b` cannot smuggle `@` or `/`.
    let no_frag = after_scheme.split('#').next().unwrap_or(after_scheme);
    let no_query = no_frag.split('?').next().unwrap_or(no_frag);
    let (authority, path) = no_query.split_once('/')?;

    // Reject userinfo (`user:pass@host`) and any non-443 port.
    if authority.contains('@') || authority.contains('\\') {
        return None;
    }
    let host = if let Some((h, port)) = authority.rsplit_once(':') {
        if port != "443" {
            return None;
        }
        h
    } else {
        authority
    };
    if !host.eq_ignore_ascii_case("github.com") {
        return None;
    }

    let full_path = format!("/{path}");
    let lower_path = full_path.to_ascii_lowercase();
    if lower_path.contains("%2f") || lower_path.contains("%5c") || full_path.contains('\\') {
        return None;
    }

    let expected_prefix = format!(
        "/{}/{}/releases/tag/",
        owner.to_ascii_lowercase(),
        repo.to_ascii_lowercase()
    );
    if !lower_path.starts_with(&expected_prefix) {
        return None;
    }

    let raw_tag = &full_path[expected_prefix.len()..];
    if raw_tag.is_empty() || raw_tag.contains('/') || raw_tag.contains('\\') {
        return None;
    }
    if raw_tag == "." || raw_tag == ".." || raw_tag.contains("..") {
        return None;
    }

    let decoded = percent_decode_ascii(raw_tag)?;
    if decoded.is_empty()
        || decoded == "."
        || decoded == ".."
        || decoded.contains("..")
        || decoded.contains('/')
        || decoded.contains('\\')
        || decoded.contains('\0')
        || decoded.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return None;
    }

    Some(decoded)
}

/// Parses GitHub's `https://github.com/{owner}/{repo}/releases/expanded_assets/{tag}` HTML fragment.
pub fn parse_github_expanded_assets_html(
    html: &str,
    owner: &str,
    repo: &str,
) -> Vec<ParsedExpandedAsset> {
    let mut results = Vec::new();
    let mut seen_names = HashSet::new();
    let prefix_lower = format!(
        "/{}/{}/releases/download/",
        owner.to_ascii_lowercase(),
        repo.to_ascii_lowercase()
    );

    let bytes = html.as_bytes();
    let mut pos = 0usize;
    while pos < html.len() {
        let Some(li_open) = find_ascii_ci_tag_open(html, pos, "li") else {
            break;
        };
        let Some(tag_end) = find_tag_end(html, li_open) else {
            break;
        };
        let inner_start = tag_end + 1;

        // Close at the first `</li>`, but guard against malformed nested/unclosed `<li>`.
        let next_close = find_ascii_ci_tag_close(html, inner_start, "li");
        let next_open = find_ascii_ci_tag_open(html, inner_start, "li");
        let (inner_end, next_pos) = match (next_close, next_open) {
            (Some(close_pos), Some(open_pos)) if open_pos < close_pos => (open_pos, open_pos),
            (Some(close_pos), _) => {
                let after_close = find_tag_end(html, close_pos)
                    .map(|e| e + 1)
                    .unwrap_or(bytes.len());
                (close_pos, after_close)
            }
            (None, Some(open_pos)) => (open_pos, open_pos),
            (None, None) => (html.len(), html.len()),
        };

        let block = &html[inner_start..inner_end];
        pos = next_pos;

        let Some((href_path, asset_name)) = extract_release_asset_href(block, &prefix_lower) else {
            continue;
        };
        let name_key = asset_name.to_ascii_lowercase();
        if !seen_names.insert(name_key) {
            continue;
        }

        let download_url = format!("https://github.com{href_path}");
        let digest = extract_sha256_digest_from_li(block);
        let updated_at = extract_relative_time_datetime(block);
        let size = extract_human_size_from_li(block);

        results.push(ParsedExpandedAsset {
            name: asset_name,
            download_url,
            size,
            digest,
            updated_at,
        });
    }

    results
}

/// Parses GitHub's `https://github.com/{owner}/{repo}/releases.atom` Atom XML feed.
pub fn parse_github_releases_atom(xml: &str, owner: &str, repo: &str) -> Vec<ParsedAtomRelease> {
    let mut results = Vec::new();
    let mut pos = 0usize;

    while pos < xml.len() {
        let Some(entry_open) = find_ascii_ci_tag_open(xml, pos, "entry") else {
            break;
        };
        let Some(entry_tag_end) = find_tag_end(xml, entry_open) else {
            break;
        };
        let inner_start = entry_tag_end + 1;
        let Some(entry_close) = find_ascii_ci_tag_close(xml, inner_start, "entry") else {
            break;
        };
        let after_close = find_tag_end(xml, entry_close)
            .map(|e| e + 1)
            .unwrap_or(xml.len());

        let block = &xml[inner_start..entry_close];
        pos = after_close;

        let Some((html_url, tag_name)) = extract_atom_release_link(block, owner, repo) else {
            continue;
        };

        let title = extract_xml_element_text(block, "title")
            .map(|t| decode_entities(&t).trim().to_string())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| tag_name.clone());

        let published_at = extract_xml_element_text(block, "updated")
            .or_else(|| extract_xml_element_text(block, "published"))
            .map(|t| decode_entities(&t).trim().to_string())
            .filter(|t| !t.is_empty());

        let body_markdown = match extract_xml_element_with_attrs(block, "content") {
            Some((attrs, raw_content)) => {
                let unescaped = decode_entities(raw_content);
                let content_type = get_attr_value(attrs, "type").unwrap_or_default();
                if content_type.eq_ignore_ascii_case("text") {
                    unescaped.replace("\r\n", "\n").trim().to_string()
                } else {
                    html_release_notes_to_markdown(&unescaped)
                }
            }
            None => String::new(),
        };

        results.push(ParsedAtomRelease {
            tag_name,
            title,
            html_url,
            published_at,
            body_markdown,
        });
    }

    results
}

/// Converts GitHub release HTML notes into clean Markdown while decoding HTML entities only on
/// text runs and link destinations (never before tag tokenization).
pub fn html_release_notes_to_markdown(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut pos = 0usize;
    let mut in_pre = false;
    let mut in_code = false;
    let mut in_heading: Option<u8> = None;
    let mut in_ignored: Option<&'static str> = None;
    let mut link_stack: Vec<Option<String>> = Vec::new();
    let mut code_fence_open = false;

    while pos < html.len() {
        let Some(rel_lt) = html[pos..].find('<') else {
            if in_ignored.is_none() {
                let decoded = decode_entities(&html[pos..]);
                out.push_str(&decoded);
            }
            break;
        };

        let text_end = pos + rel_lt;
        if text_end > pos && in_ignored.is_none() {
            let decoded = decode_entities(&html[pos..text_end]);
            out.push_str(&decoded);
        }

        // Handle HTML comments `<!-- ... -->`.
        if html[text_end..].starts_with("<!--") {
            if let Some(rel_end) = html[text_end + 4..].find("-->") {
                pos = text_end + 4 + rel_end + 3;
                continue;
            } else {
                break;
            }
        }

        let Some(gt_pos) = find_tag_end(html, text_end) else {
            if in_ignored.is_none() {
                let decoded = decode_entities(&html[text_end..]);
                out.push_str(&decoded);
            }
            break;
        };

        let raw_tag = &html[text_end + 1..gt_pos];
        pos = gt_pos + 1;

        let trimmed = raw_tag.trim();
        if trimmed.is_empty() {
            continue;
        }
        let is_closing = trimmed.starts_with('/');
        let name_slice = if is_closing {
            trimmed[1..].trim_start()
        } else {
            trimmed
        };
        let is_self_closing = !is_closing && name_slice.ends_with('/');
        let content_slice = if is_self_closing {
            name_slice[..name_slice.len() - 1].trim_end()
        } else {
            name_slice
        };

        let name_end = content_slice
            .find(|c: char| c.is_ascii_whitespace() || c == '/')
            .unwrap_or(content_slice.len());
        let tag_name = content_slice[..name_end].to_ascii_lowercase();
        let attrs = &content_slice[name_end..];

        if let Some(ignored) = in_ignored {
            if is_closing && tag_name == ignored {
                in_ignored = None;
            }
            continue;
        }

        if !is_closing && (tag_name == "script" || tag_name == "style") && !is_self_closing {
            in_ignored = Some(if tag_name == "script" {
                "script"
            } else {
                "style"
            });
            continue;
        }

        match (is_closing, tag_name.as_str()) {
            (false, "h1" | "h2" | "h3" | "h4" | "h5" | "h6") => {
                let level = tag_name.as_bytes()[1] - b'0';
                ensure_blank_line(&mut out);
                for _ in 0..level {
                    out.push('#');
                }
                out.push(' ');
                in_heading = Some(level);
            }
            (true, "h1" | "h2" | "h3" | "h4" | "h5" | "h6") => {
                let _ = in_heading.take();
                ensure_blank_line(&mut out);
            }
            (false, "hr") => {
                ensure_blank_line(&mut out);
                out.push_str("---\n\n");
            }
            (false, "br") => {
                out.push('\n');
            }
            (false, "li") => {
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str("- ");
            }
            (true, "li") => {
                if !out.ends_with('\n') {
                    out.push('\n');
                }
            }
            (false, "ul" | "ol") => {
                ensure_newline(&mut out);
            }
            (true, "ul" | "ol" | "p" | "div" | "blockquote") => {
                ensure_blank_line(&mut out);
            }
            (false, "p") => {
                if !out.is_empty() {
                    ensure_blank_line(&mut out);
                }
            }
            (false, "strong" | "b") if !in_pre && !in_code => {
                out.push_str("**");
            }
            (true, "strong" | "b") if !in_pre && !in_code => {
                out.push_str("**");
            }
            (false, "em" | "i") if !in_pre && !in_code => {
                out.push('*');
            }
            (true, "em" | "i") if !in_pre && !in_code => {
                out.push('*');
            }
            (false, "pre") => {
                ensure_blank_line(&mut out);
                out.push_str("```\n");
                in_pre = true;
                code_fence_open = true;
            }
            (true, "pre") => {
                if code_fence_open {
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str("```\n\n");
                    code_fence_open = false;
                }
                in_pre = false;
                in_code = false;
            }
            (false, "code") => {
                in_code = true;
                if !in_pre {
                    out.push('`');
                }
            }
            (true, "code") => {
                if !in_pre && in_code {
                    out.push('`');
                }
                in_code = false;
            }
            (false, "a") if !in_pre => {
                let href = get_attr_value(attrs, "href")
                    .map(|raw| decode_entities(&raw).trim().to_string())
                    .filter(|u| is_safe_markdown_link_url(u));
                if href.is_some() {
                    out.push('[');
                }
                link_stack.push(href);
            }
            (true, "a") if !in_pre => {
                if let Some(Some(href)) = link_stack.pop() {
                    out.push_str("](");
                    out.push_str(&href);
                    out.push(')');
                }
            }
            _ => {}
        }
    }

    if code_fence_open {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("```");
    }

    normalize_markdown_whitespace(&out)
}

/// Parses a GitHub `x-ratelimit-reset` Unix epoch header into ceiling minutes remaining (1..=180).
pub fn parse_ratelimit_reset_minutes(reset_header: Option<&str>, now_unix_secs: u64) -> Option<u64> {
    let raw = reset_header?.trim();
    if raw.is_empty() {
        return None;
    }
    let reset_epoch: u64 = raw.parse().ok()?;
    if reset_epoch <= now_unix_secs {
        return None;
    }
    let wait_secs = reset_epoch - now_unix_secs;
    let mins = wait_secs.saturating_add(59) / 60;
    Some(mins.clamp(1, 180))
}

/// Returns `true` when an HTTP status/header/body indicates a GitHub API rate limit error.
pub fn is_github_rate_limit_status(
    status_code: u16,
    remaining_header: Option<&str>,
    body_snippet: Option<&str>,
) -> bool {
    if status_code == 429 {
        return true;
    }
    if status_code == 403 {
        if remaining_header.map(str::trim) == Some("0") {
            return true;
        }
        if body_snippet.is_some_and(|b| b.to_ascii_lowercase().contains("rate limit")) {
            return true;
        }
    }
    false
}

fn is_safe_markdown_link_url(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.starts_with("https://")
        && !raw.bytes().any(|b| b <= 0x20 || b == 0x7f)
        && !raw.contains(')')
        && !raw.contains('(')
}

fn ensure_newline(out: &mut String) {
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
}

fn ensure_blank_line(out: &mut String) {
    if out.is_empty() {
        return;
    }
    while out.ends_with(' ') || out.ends_with('\t') {
        out.pop();
    }
    if out.ends_with("\n\n") {
        return;
    }
    if out.ends_with('\n') {
        out.push('\n');
    } else {
        out.push_str("\n\n");
    }
}

fn normalize_markdown_whitespace(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n");
    let mut lines = Vec::new();
    let mut in_fence = false;
    let mut blank_run = 0usize;

    for line in normalized.lines() {
        let trimmed_start = line.trim_start();
        if trimmed_start.starts_with("```") {
            in_fence = !in_fence;
            blank_run = 0;
            lines.push(line.trim_end().to_string());
            continue;
        }
        if in_fence {
            lines.push(line.to_string());
            continue;
        }
        let cleaned = line.trim_end();
        if cleaned.trim().is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !lines.is_empty() {
                lines.push(String::new());
            }
        } else {
            blank_run = 0;
            lines.push(cleaned.to_string());
        }
    }

    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }

    lines.join("\n")
}

fn extract_release_asset_href(li_block: &str, prefix_lower: &str) -> Option<(String, String)> {
    let mut search_from = 0usize;
    while search_from < li_block.len() {
        let rel_a = find_ascii_ci_tag_open(li_block, search_from, "a")?;
        let tag_end = find_tag_end(li_block, rel_a)?;
        let attrs = &li_block[rel_a + 2..tag_end];
        search_from = tag_end + 1;

        let Some(raw_href) = get_attr_value(attrs, "href") else {
            continue;
        };
        let href = decode_entities(&raw_href).trim().to_string();
        if href.is_empty()
            || href.contains('?')
            || href.contains('#')
            || href.contains('\\')
            || href.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            continue;
        }

        let path_part = if let Some(rest) = href.strip_prefix("https://github.com") {
            rest
        } else if href.starts_with('/') {
            href.as_str()
        } else {
            continue;
        };

        let lower_path = path_part.to_ascii_lowercase();
        if lower_path.contains("%2f") || lower_path.contains("%5c") {
            continue;
        }
        if !lower_path.starts_with(prefix_lower) {
            continue;
        }
        let remainder = &path_part[prefix_lower.len()..];
        let Some((tag_seg, file_seg)) = remainder.split_once('/') else {
            continue;
        };
        if tag_seg.is_empty()
            || file_seg.is_empty()
            || file_seg.contains('/')
            || tag_seg == "."
            || tag_seg == ".."
            || tag_seg.contains("..")
        {
            continue;
        }
        let Some(decoded_name) = percent_decode_ascii(file_seg) else {
            continue;
        };
        if decoded_name.is_empty()
            || decoded_name == "."
            || decoded_name == ".."
            || decoded_name.contains("..")
            || decoded_name.contains('/')
            || decoded_name.contains('\\')
            || decoded_name.contains('\0')
        {
            continue;
        }

        return Some((path_part.to_string(), decoded_name));
    }
    None
}

fn extract_sha256_digest_from_li(li_block: &str) -> Option<String> {
    // Prefer `value="sha256:<64-hex>"` from `<clipboard-copy>` inside the same `<li>`.
    let mut pos = 0usize;
    while let Some(rel) = find_ascii_ci_substr(li_block, pos, "value=") {
        let after_eq = rel + 6;
        let rest = li_block[after_eq..].trim_start();
        if let Some(val) = parse_quoted_or_unquoted_value(rest) {
            if let Some(hex) = parse_exact_sha256_token(&val) {
                return Some(format!("sha256:{hex}"));
            }
        }
        pos = after_eq;
    }

    // Fallback: `>sha256:<64-hex><` text node inside the same `<li>`.
    pos = 0;
    while let Some(rel) = find_ascii_ci_substr(li_block, pos, "sha256:") {
        let hex_start = rel + 7;
        let before_ok = rel == 0
            || !li_block.as_bytes()[rel - 1].is_ascii_alphanumeric();
        if before_ok && hex_start + 64 <= li_block.len() {
            let candidate = &li_block[hex_start..hex_start + 64];
            let after_ok = li_block
                .as_bytes()
                .get(hex_start + 64)
                .is_none_or(|b| !b.is_ascii_hexdigit());
            if after_ok && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(format!("sha256:{}", candidate.to_ascii_lowercase()));
            }
        }
        pos = hex_start;
    }

    None
}

fn parse_exact_sha256_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex = if trimmed.len() == 71 && trimmed[..7].eq_ignore_ascii_case("sha256:") {
        &trimmed[7..]
    } else {
        return None;
    };
    if hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

fn extract_relative_time_datetime(li_block: &str) -> Option<String> {
    let start = find_ascii_ci_tag_open(li_block, 0, "relative-time")?;
    let end = find_tag_end(li_block, start)?;
    let attrs = &li_block[start + "relative-time".len() + 1..end];
    get_attr_value(attrs, "datetime")
        .map(|v| decode_entities(&v).trim().to_string())
        .filter(|v| !v.is_empty())
}

fn extract_human_size_from_li(li_block: &str) -> u64 {
    let mut pos = 0usize;
    while pos < li_block.len() {
        let Some(rel_lt) = li_block[pos..].find('<') else {
            let text = decode_entities(&li_block[pos..]);
            if let Some(sz) = parse_human_byte_size(text.trim()) {
                return sz;
            }
            break;
        };
        let text_end = pos + rel_lt;
        if text_end > pos {
            let text = decode_entities(&li_block[pos..text_end]);
            if let Some(sz) = parse_human_byte_size(text.trim()) {
                return sz;
            }
        }
        let Some(gt_pos) = find_tag_end(li_block, text_end) else {
            break;
        };
        pos = gt_pos + 1;
    }
    0
}

fn parse_human_byte_size(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 24 {
        return None;
    }
    let mut parts = trimmed.split_whitespace();
    let num_str = parts.next()?;
    let unit_str = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if !num_str
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'.' || b == b',')
    {
        return None;
    }
    let clean_num = num_str.replace(',', "");
    let value: f64 = clean_num.parse().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }

    let multiplier: f64 = match unit_str.to_ascii_lowercase().as_str() {
        "b" | "byte" | "bytes" => 1.0,
        "kb" => 1_000.0,
        "kib" => 1_024.0,
        "mb" => 1_024.0 * 1_024.0,
        "mib" => 1_024.0 * 1_024.0,
        "gb" => 1_024.0 * 1_024.0 * 1_024.0,
        "gib" => 1_024.0 * 1_024.0 * 1_024.0,
        "tb" => 1_024.0 * 1_024.0 * 1_024.0 * 1_024.0,
        "tib" => 1_024.0 * 1_024.0 * 1_024.0 * 1_024.0,
        _ => return None,
    };

    let bytes = value * multiplier;
    if !bytes.is_finite() || bytes > u64::MAX as f64 {
        return None;
    }
    Some(bytes.round() as u64)
}

fn extract_atom_release_link(entry_block: &str, owner: &str, repo: &str) -> Option<(String, String)> {
    let mut pos = 0usize;
    while let Some(rel) = find_ascii_ci_tag_open(entry_block, pos, "link") {
        let tag_end = find_tag_end(entry_block, rel)?;
        let attrs = &entry_block[rel + 5..tag_end];
        pos = tag_end + 1;
        let Some(raw_href) = get_attr_value(attrs, "href") else {
            continue;
        };
        let href = decode_entities(&raw_href).trim().to_string();
        if let Some(tag) = extract_release_tag_from_url(&href, owner, repo) {
            return Some((href, tag));
        }
    }
    None
}

fn extract_xml_element_text<'a>(block: &'a str, tag_name: &str) -> Option<&'a str> {
    extract_xml_element_with_attrs(block, tag_name).map(|(_, inner)| inner)
}

fn extract_xml_element_with_attrs<'a>(block: &'a str, tag_name: &str) -> Option<(&'a str, &'a str)> {
    let start = find_ascii_ci_tag_open(block, 0, tag_name)?;
    let tag_end = find_tag_end(block, start)?;
    let raw_attrs = &block[start + 1 + tag_name.len()..tag_end];
    if raw_attrs.trim_end().ends_with('/') {
        return Some((raw_attrs.trim_end().trim_end_matches('/'), ""));
    }
    let inner_start = tag_end + 1;
    let close = find_ascii_ci_tag_close(block, inner_start, tag_name)?;
    Some((raw_attrs, &block[inner_start..close]))
}

fn find_ascii_ci_tag_open(s: &str, from: usize, tag_name: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let needle = tag_name.as_bytes();
    let mut pos = from;
    while pos < bytes.len() {
        let rel = s[pos..].find('<')?;
        let idx = pos + rel;
        let name_start = idx + 1;
        let name_end = name_start + needle.len();
        if name_end <= bytes.len()
            && bytes[name_start..name_end].eq_ignore_ascii_case(needle)
        {
            let next_ok = bytes.get(name_end).is_some_and(|b| {
                b.is_ascii_whitespace() || *b == b'>' || *b == b'/'
            });
            if next_ok {
                return Some(idx);
            }
        }
        pos = idx + 1;
    }
    None
}

fn find_ascii_ci_tag_close(s: &str, from: usize, tag_name: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let needle = tag_name.as_bytes();
    let mut pos = from;
    while pos < bytes.len() {
        let rel = s[pos..].find("</")?;
        let idx = pos + rel;
        let name_start = idx + 2;
        let name_end = name_start + needle.len();
        if name_end <= bytes.len()
            && bytes[name_start..name_end].eq_ignore_ascii_case(needle)
        {
            let next_ok = bytes
                .get(name_end)
                .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>');
            if next_ok {
                return Some(idx);
            }
        }
        pos = idx + 2;
    }
    None
}

fn find_ascii_ci_substr(haystack: &str, from: usize, needle: &str) -> Option<usize> {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || from + nb.len() > hb.len() {
        return None;
    }
    (from..=hb.len() - nb.len()).find(|&i| hb[i..i + nb.len()].eq_ignore_ascii_case(nb))
}

fn find_tag_end(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    for (offset, &b) in bytes[start..].iter().enumerate() {
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    return Some(start + offset);
                }
            }
        }
    }
    None
}

fn get_attr_value(attrs: &str, target_name: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'/' {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = &attrs[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // skip '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val_start = i;
        let val = if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
            let q = bytes[i];
            i += 1;
            let content_start = i;
            while i < bytes.len() && bytes[i] != q {
                i += 1;
            }
            let content = &attrs[content_start..i];
            if i < bytes.len() {
                i += 1;
            }
            content
        } else {
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                i += 1;
            }
            &attrs[val_start..i]
        };
        if name.eq_ignore_ascii_case(target_name) {
            return Some(val.to_string());
        }
    }
    None
}

fn parse_quoted_or_unquoted_value(rest: &str) -> Option<String> {
    let bytes = rest.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] == b'"' || bytes[0] == b'\'' {
        let q = bytes[0];
        let end = rest[1..].find(q as char)?;
        Some(rest[1..1 + end].to_string())
    } else {
        let end = rest
            .find(|c: char| c.is_ascii_whitespace() || c == '>')
            .unwrap_or(rest.len());
        Some(rest[..end].to_string())
    }
}

fn decode_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while pos < input.len() {
        let Some(rel_amp) = input[pos..].find('&') else {
            out.push_str(&input[pos..]);
            break;
        };
        let amp = pos + rel_amp;
        out.push_str(&input[pos..amp]);

        let rest = &input[amp + 1..];
        if let Some(semi) = rest.find(';').filter(|&idx| idx > 0 && idx <= 12) {
            let entity = &rest[..semi];
            if let Some(decoded) = resolve_entity(entity) {
                out.push_str(&decoded);
                pos = amp + 1 + semi + 1;
                continue;
            }
        }
        out.push('&');
        pos = amp + 1;
    }
    out
}

fn resolve_entity(entity: &str) -> Option<String> {
    match entity {
        "amp" => Some("&".to_string()),
        "lt" => Some("<".to_string()),
        "gt" => Some(">".to_string()),
        "quot" => Some("\"".to_string()),
        "apos" => Some("'".to_string()),
        "nbsp" => Some(" ".to_string()),
        _ => {
            if let Some(hex) = entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
            {
                let code = u32::from_str_radix(hex, 16).ok()?;
                char::from_u32(code).map(|c| c.to_string())
            } else if let Some(dec) = entity.strip_prefix('#') {
                let code = dec.parse::<u32>().ok()?;
                char::from_u32(code).map(|c| c.to_string())
            } else {
                None
            }
        }
    }
}

fn percent_decode_ascii(input: &str) -> Option<String> {
    if !input.contains('%') {
        return Some(input.to_string());
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_release_tag_from_url_validates_strictly() {
        assert_eq!(
            extract_release_tag_from_url(
                "https://github.com/lprensoft/antlane/releases/tag/v1.6.1",
                "lprensoft",
                "antlane"
            )
            .as_deref(),
            Some("v1.6.1")
        );
        assert_eq!(
            extract_release_tag_from_url(
                "https://github.com/MetaCubeX/mihomo/releases/tag/Prerelease-Alpha?ref=test#top",
                "metacubex",
                "mihomo"
            )
            .as_deref(),
            Some("Prerelease-Alpha")
        );
        assert_eq!(
            extract_release_tag_from_url(
                "https://github.com:443/lprensoft/antlane/releases/tag/v1.6.2-beta.1",
                "lprensoft",
                "antlane"
            )
            .as_deref(),
            Some("v1.6.2-beta.1")
        );

        // Reject unsafe / wrong-repo URLs
        assert!(extract_release_tag_from_url(
            "http://github.com/lprensoft/antlane/releases/tag/v1.6.1",
            "lprensoft",
            "antlane"
        )
        .is_none());
        assert!(extract_release_tag_from_url(
            "https://user:pass@github.com/lprensoft/antlane/releases/tag/v1.6.1",
            "lprensoft",
            "antlane"
        )
        .is_none());
        assert!(extract_release_tag_from_url(
            "https://github.com:8443/lprensoft/antlane/releases/tag/v1.6.1",
            "lprensoft",
            "antlane"
        )
        .is_none());
        assert!(extract_release_tag_from_url(
            "https://github.com/evil/antlane/releases/tag/v1.6.1",
            "lprensoft",
            "antlane"
        )
        .is_none());
        assert!(extract_release_tag_from_url(
            "https://github.com/lprensoft/antlane/releases/tag/v1%2f..%2fevil",
            "lprensoft",
            "antlane"
        )
        .is_none());
        assert!(extract_release_tag_from_url(
            "https://github.com/lprensoft/antlane/releases/tag/..",
            "lprensoft",
            "antlane"
        )
        .is_none());
        assert!(extract_release_tag_from_url(
            "https://github.com/lprensoft/antlane/releases/tag/a/b",
            "lprensoft",
            "antlane"
        )
        .is_none());
    }

    #[test]
    fn parse_expanded_assets_scopes_digests_and_sizes_per_li() {
        let sha1 = "db4f54de11ebc2e8dcfeb1fe5bee722a4cdcafe66c5f79fc652a55ad98911609";
        let html = format!(
            r#"<div class="Box"><ul>
<li class="Box-row">
  <a href="/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-windows-amd64-compatible-v1.19.36.zip">
    <span>mihomo-windows-amd64-compatible-v1.19.36.zip</span>
  </a>
  <span class="Truncate-text">sha256:{sha1}</span>
  <clipboard-copy value="sha256:{sha1}"></clipboard-copy>
  <span>23.7 MB</span>
  <relative-time datetime="2026-12-24T13:45:29Z">2026-12-24</relative-time>
</li>
<li class="Box-row">
  <a href="/MetaCubeX/mihomo/releases/download/v1.19.36/version.txt">version.txt</a>
  <span>9 Bytes</span>
  <relative-time datetime="2026-12-24T13:46:01Z">2026-12-24</relative-time>
</li>
<li class="Box-row">
  <a href="/other/repo/releases/download/v1.0.0/evil.zip">evil.zip</a>
</li>
<li class="Box-row">
  <a href="/MetaCubeX/mihomo/releases/download/v1.19.36/%2f..%2fevil.zip">evil2.zip</a>
</li>
</ul></div>"#
        );

        let assets = parse_github_expanded_assets_html(&html, "MetaCubeX", "mihomo");
        assert_eq!(assets.len(), 2);

        assert_eq!(assets[0].name, "mihomo-windows-amd64-compatible-v1.19.36.zip");
        assert_eq!(
            assets[0].download_url,
            "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-windows-amd64-compatible-v1.19.36.zip"
        );
        assert_eq!(
            assets[0].digest.as_deref(),
            Some(format!("sha256:{sha1}").as_str())
        );
        assert_eq!(assets[0].updated_at.as_deref(), Some("2026-12-24T13:45:29Z"));
        assert!(assets[0].size > 23 * 1024 * 1024 && assets[0].size < 25 * 1024 * 1024);

        // Digest from first <li> must NOT bleed into second <li>.
        assert_eq!(assets[1].name, "version.txt");
        assert!(assets[1].digest.is_none());
        assert_eq!(assets[1].size, 9);
    }

    #[test]
    fn parse_releases_atom_preserves_bilingual_notes_and_escaped_code_tokens() {
        let atom = r#"<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>tag:github.com,2008:Repository/1/v1.6.1</id>
    <updated>2026-12-25T15:17:48Z</updated>
    <link rel="alternate" type="text/html" href="https://github.com/lprensoft/antlane/releases/tag/v1.6.1"/>
    <title>Antlane v1.6.1</title>
    <content type="html">&lt;h3&gt;中文说明&lt;/h3&gt;
&lt;h4&gt;修复&lt;/h4&gt;
&lt;ul&gt;
&lt;li&gt;&lt;strong&gt;YAML 合并键展开&lt;/strong&gt;：支持 &lt;code&gt;&amp;lt;&amp;lt;&lt;/code&gt; 递归展开。&lt;/li&gt;
&lt;/ul&gt;
&lt;hr&gt;
&lt;h3&gt;English&lt;/h3&gt;
&lt;h4&gt;Fixed&lt;/h4&gt;
&lt;ul&gt;
&lt;li&gt;&lt;strong&gt;YAML Merge Keys&lt;/strong&gt;: Supports recursive &lt;code&gt;&amp;lt;&amp;lt;&lt;/code&gt; expansion (&lt;a href="https://github.com/lprensoft/antlane/issues/1"&gt;#1&lt;/a&gt;).&lt;/li&gt;
&lt;/ul&gt;</content>
  </entry>
</feed>"#;

        let releases = parse_github_releases_atom(atom, "lprensoft", "antlane");
        assert_eq!(releases.len(), 1);
        let rel = &releases[0];
        assert_eq!(rel.tag_name, "v1.6.1");
        assert_eq!(rel.title, "Antlane v1.6.1");
        assert_eq!(rel.published_at.as_deref(), Some("2026-12-25T15:17:48Z"));
        assert!(rel.body_markdown.contains("### 中文说明"));
        assert!(rel.body_markdown.contains("#### 修复"));
        assert!(rel.body_markdown.contains("**YAML 合并键展开**"));
        assert!(rel.body_markdown.contains("`<<`"));
        assert!(rel.body_markdown.contains("---"));
        assert!(rel.body_markdown.contains("### English"));
        assert!(rel
            .body_markdown
            .contains("[#1](https://github.com/lprensoft/antlane/issues/1)"));
    }

    #[test]
    fn html_notes_to_markdown_drops_unsafe_links_and_preserves_pre_blocks() {
        let html = r#"<p>See <a href="javascript:alert(1)">bad</a> and <a href="https://github.com/a/b">good</a></p><pre><code>a &lt; b</code></pre>"#;
        let md = html_release_notes_to_markdown(html);
        assert!(md.contains("See bad and [good](https://github.com/a/b)"));
        assert!(!md.contains("javascript:"));
        assert!(md.contains("```\na < b\n```"));
    }

    #[test]
    fn human_byte_sizes_and_rate_limit_helpers_behave_accurately() {
        assert_eq!(parse_human_byte_size("9 Bytes"), Some(9));
        assert_eq!(parse_human_byte_size("512 KB"), Some(512_000));
        assert_eq!(parse_human_byte_size("1024 B"), Some(1024));
        assert_eq!(parse_human_byte_size("23.7 MB"), Some(24_851_251));
        assert_eq!(parse_human_byte_size("not a size"), None);

        assert!(is_github_rate_limit_status(429, None, None));
        assert!(is_github_rate_limit_status(403, Some("0"), None));
        assert!(is_github_rate_limit_status(
            403,
            None,
            Some("API rate limit exceeded for 1.2.3.4")
        ));
        assert!(!is_github_rate_limit_status(403, Some("59"), Some("Forbidden")));
        assert!(!is_github_rate_limit_status(404, Some("0"), None));

        assert_eq!(parse_ratelimit_reset_minutes(Some("1061"), 1000), Some(2));
        assert_eq!(parse_ratelimit_reset_minutes(Some("1060"), 1000), Some(1));
        assert_eq!(parse_ratelimit_reset_minutes(Some("999"), 1000), None);
        assert_eq!(parse_ratelimit_reset_minutes(None, 1000), None);
        assert_eq!(parse_ratelimit_reset_minutes(Some("999999"), 1000), Some(180));
    }
}
