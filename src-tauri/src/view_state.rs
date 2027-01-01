use serde::{Deserialize, Serialize};

pub const RESTORE_VIEW_ARG_PREFIX: &str = "--restore-view=";
pub const MAX_RESTORE_SCROLL_TOP: u32 = 100_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaunchViewState {
    pub page: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_sub_tab: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules_sub_tab: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_sub_tab: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logs_sub_tab: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connections_sub_tab: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_tab: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_range: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scroll_top: Option<u32>,
}

fn is_allowed_page(page: &str) -> bool {
    matches!(
        page,
        "dashboard"
            | "proxies"
            | "rules"
            | "routing"
            | "profiles"
            | "presets"
            | "automation"
            | "connections"
            | "traffic"
            | "logs"
            | "settings"
    )
}

fn is_allowed_proxy_sub_tab(tab: &str) -> bool {
    matches!(tab, "mihomo" | "groups" | "providers" | "external")
}

fn is_allowed_rules_sub_tab(tab: &str) -> bool {
    matches!(tab, "apps" | "shims" | "inbounds")
}

fn is_allowed_routing_sub_tab(tab: &str) -> bool {
    matches!(tab, "active" | "providers" | "templates" | "custom")
}

fn is_allowed_logs_sub_tab(tab: &str) -> bool {
    matches!(tab, "antlane" | "mihomo")
}

fn is_allowed_connections_sub_tab(tab: &str) -> bool {
    matches!(tab, "logs" | "lineage")
}

fn is_allowed_traffic_tab(tab: &str) -> bool {
    matches!(tab, "rules" | "proxies" | "apps")
}

fn is_allowed_traffic_range(range: &str) -> bool {
    matches!(
        range,
        "today" | "yesterday" | "last_24h" | "this_month" | "last_month" | "last_30d"
    )
}

fn normalize_scroll_top(scroll_top: Option<u32>) -> Option<u32> {
    scroll_top
        .filter(|&px| px > 0)
        .map(|px| px.min(MAX_RESTORE_SCROLL_TOP))
}

impl RelaunchViewState {
    pub fn page_only(page: &str) -> Option<Self> {
        let trimmed = page.trim();
        if !is_allowed_page(trimmed) {
            return None;
        }
        Some(Self {
            page: trimmed.to_string(),
            proxy_sub_tab: None,
            rules_sub_tab: None,
            routing_sub_tab: None,
            logs_sub_tab: None,
            connections_sub_tab: None,
            traffic_tab: None,
            traffic_range: None,
            scroll_top: None,
        })
    }

    pub fn sanitize(self) -> Option<Self> {
        let page = self.page.trim().to_string();
        if !is_allowed_page(&page) {
            return None;
        }

        let proxy_sub_tab = if page == "proxies" {
            self.proxy_sub_tab
                .map(|s| s.trim().to_string())
                .filter(|s| is_allowed_proxy_sub_tab(s))
        } else {
            None
        };

        let rules_sub_tab = if page == "rules" {
            self.rules_sub_tab
                .map(|s| s.trim().to_string())
                .filter(|s| is_allowed_rules_sub_tab(s))
        } else {
            None
        };

        let routing_sub_tab = if page == "routing" {
            self.routing_sub_tab
                .map(|s| s.trim().to_string())
                .filter(|s| is_allowed_routing_sub_tab(s))
        } else {
            None
        };

        let logs_sub_tab = if page == "logs" {
            self.logs_sub_tab
                .map(|s| s.trim().to_string())
                .filter(|s| is_allowed_logs_sub_tab(s))
        } else {
            None
        };

        let connections_sub_tab = if page == "connections" {
            self.connections_sub_tab
                .map(|s| s.trim().to_string())
                .filter(|s| is_allowed_connections_sub_tab(s))
        } else {
            None
        };

        let traffic_tab = if page == "traffic" {
            self.traffic_tab
                .map(|s| s.trim().to_string())
                .filter(|s| is_allowed_traffic_tab(s))
        } else {
            None
        };

        let traffic_range = if page == "traffic" {
            self.traffic_range
                .map(|s| s.trim().to_string())
                .filter(|s| is_allowed_traffic_range(s))
        } else {
            None
        };

        let scroll_top = normalize_scroll_top(self.scroll_top);

        Some(Self {
            page,
            proxy_sub_tab,
            rules_sub_tab,
            routing_sub_tab,
            logs_sub_tab,
            connections_sub_tab,
            traffic_tab,
            traffic_range,
            scroll_top,
        })
    }

    pub fn to_cli_arg(&self) -> Option<String> {
        let clean = self.clone().sanitize()?;
        if clean.page == "dashboard" && clean.scroll_top.is_none() {
            return None;
        }

        let mut parts = Vec::with_capacity(4);
        parts.push(format!("page={}", clean.page));

        let sub = match clean.page.as_str() {
            "proxies" => clean.proxy_sub_tab.as_deref(),
            "rules" => clean.rules_sub_tab.as_deref(),
            "routing" => clean.routing_sub_tab.as_deref(),
            "logs" => clean.logs_sub_tab.as_deref(),
            "connections" => clean.connections_sub_tab.as_deref(),
            "traffic" => clean.traffic_tab.as_deref(),
            _ => None,
        };
        if let Some(sub_val) = sub {
            parts.push(format!("sub={sub_val}"));
        }
        if clean.page == "traffic" {
            if let Some(range_val) = clean.traffic_range.as_deref() {
                parts.push(format!("range={range_val}"));
            }
        }
        if let Some(scroll) = clean.scroll_top {
            parts.push(format!("scroll={scroll}"));
        }

        Some(format!("{RESTORE_VIEW_ARG_PREFIX}{}", parts.join(",")))
    }

    pub fn parse_cli_value(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }

        let mut page: Option<String> = None;
        let mut sub: Option<String> = None;
        let mut range: Option<String> = None;
        let mut scroll_top: Option<u32> = None;

        for pair in trimmed.split(',') {
            let (key, val) = pair.split_once('=')?;
            let val = val.trim();
            if val.is_empty() {
                return None;
            }
            match key.trim() {
                "page" => {
                    if !is_allowed_page(val) {
                        return None;
                    }
                    page = Some(val.to_string());
                }
                "sub" => {
                    sub = Some(val.to_string());
                }
                "range" => {
                    if !is_allowed_traffic_range(val) {
                        return None;
                    }
                    range = Some(val.to_string());
                }
                "scroll" => {
                    let parsed = val.parse::<u32>().ok()?;
                    scroll_top = Some(parsed);
                }
                _ => return None,
            }
        }

        let page = page?;
        if let Some(ref sub_val) = sub {
            let sub_ok = match page.as_str() {
                "proxies" => is_allowed_proxy_sub_tab(sub_val),
                "rules" => is_allowed_rules_sub_tab(sub_val),
                "routing" => is_allowed_routing_sub_tab(sub_val),
                "logs" => is_allowed_logs_sub_tab(sub_val),
                "connections" => is_allowed_connections_sub_tab(sub_val),
                "traffic" => is_allowed_traffic_tab(sub_val),
                _ => false,
            };
            if !sub_ok {
                return None;
            }
        }
        if range.is_some() && page != "traffic" {
            return None;
        }

        Self {
            proxy_sub_tab: if page == "proxies" { sub.clone() } else { None },
            rules_sub_tab: if page == "rules" { sub.clone() } else { None },
            routing_sub_tab: if page == "routing" { sub.clone() } else { None },
            logs_sub_tab: if page == "logs" { sub.clone() } else { None },
            connections_sub_tab: if page == "connections" { sub.clone() } else { None },
            traffic_tab: if page == "traffic" { sub } else { None },
            traffic_range: range,
            scroll_top,
            page,
        }
        .sanitize()
    }
}

pub fn parse_restore_view_from_args<I, S>(args: I) -> Option<RelaunchViewState>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut has_takeover = false;
    let mut restore_raw: Option<String> = None;

    for arg in args {
        let s = arg.as_ref();
        if s == "--takeover-instance" {
            has_takeover = true;
        } else if let Some(val) = s.strip_prefix(RESTORE_VIEW_ARG_PREFIX) {
            restore_raw = Some(val.to_string());
        }
    }

    if !has_takeover {
        return None;
    }

    restore_raw.and_then(|raw| RelaunchViewState::parse_cli_value(&raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_accepts_all_pages_and_strips_mismatched_fields() {
        let pages = [
            "dashboard",
            "proxies",
            "rules",
            "routing",
            "profiles",
            "presets",
            "automation",
            "connections",
            "traffic",
            "logs",
            "settings",
        ];
        for page in pages {
            let state = RelaunchViewState {
                page: page.to_string(),
                proxy_sub_tab: Some("providers".to_string()),
                rules_sub_tab: Some("inbounds".to_string()),
                routing_sub_tab: Some("templates".to_string()),
                logs_sub_tab: Some("mihomo".to_string()),
                connections_sub_tab: Some("lineage".to_string()),
                traffic_tab: Some("apps".to_string()),
                traffic_range: Some("last_30d".to_string()),
                scroll_top: Some(250),
            };
            let clean = state.sanitize().expect("page should be allowed");
            assert_eq!(clean.page, page);
            assert_eq!(clean.scroll_top, Some(250));
            assert_eq!(
                clean.proxy_sub_tab.as_deref(),
                if page == "proxies" { Some("providers") } else { None }
            );
            assert_eq!(
                clean.rules_sub_tab.as_deref(),
                if page == "rules" { Some("inbounds") } else { None }
            );
            assert_eq!(
                clean.routing_sub_tab.as_deref(),
                if page == "routing" { Some("templates") } else { None }
            );
            assert_eq!(
                clean.logs_sub_tab.as_deref(),
                if page == "logs" { Some("mihomo") } else { None }
            );
            assert_eq!(
                clean.connections_sub_tab.as_deref(),
                if page == "connections" { Some("lineage") } else { None }
            );
            assert_eq!(
                clean.traffic_tab.as_deref(),
                if page == "traffic" { Some("apps") } else { None }
            );
            assert_eq!(
                clean.traffic_range.as_deref(),
                if page == "traffic" { Some("last_30d") } else { None }
            );
        }

        assert!(RelaunchViewState::page_only("unknown").is_none());
        assert!(RelaunchViewState::page_only("").is_none());
    }

    #[test]
    fn sanitize_clamps_scroll_and_omits_zero() {
        let zero = RelaunchViewState {
            page: "settings".to_string(),
            proxy_sub_tab: None,
            rules_sub_tab: None,
            routing_sub_tab: None,
            logs_sub_tab: None,
            connections_sub_tab: None,
            traffic_tab: None,
            traffic_range: None,
            scroll_top: Some(0),
        }
        .sanitize()
        .unwrap();
        assert_eq!(zero.scroll_top, None);

        let huge = RelaunchViewState {
            page: "settings".to_string(),
            proxy_sub_tab: None,
            rules_sub_tab: None,
            routing_sub_tab: None,
            logs_sub_tab: None,
            connections_sub_tab: None,
            traffic_tab: None,
            traffic_range: None,
            scroll_top: Some(999_999),
        }
        .sanitize()
        .unwrap();
        assert_eq!(huge.scroll_top, Some(MAX_RESTORE_SCROLL_TOP));
    }

    #[test]
    fn cli_arg_round_trips_for_sub_tabs_and_traffic() {
        let cases = [
            RelaunchViewState {
                page: "proxies".to_string(),
                proxy_sub_tab: Some("groups".to_string()),
                rules_sub_tab: None,
                routing_sub_tab: None,
                logs_sub_tab: None,
                connections_sub_tab: None,
                traffic_tab: None,
                traffic_range: None,
                scroll_top: Some(240),
            },
            RelaunchViewState {
                page: "proxies".to_string(),
                proxy_sub_tab: Some("external".to_string()),
                rules_sub_tab: None,
                routing_sub_tab: None,
                logs_sub_tab: None,
                connections_sub_tab: None,
                traffic_tab: None,
                traffic_range: None,
                scroll_top: Some(120),
            },
            RelaunchViewState {
                page: "rules".to_string(),
                proxy_sub_tab: None,
                rules_sub_tab: Some("inbounds".to_string()),
                routing_sub_tab: None,
                logs_sub_tab: None,
                connections_sub_tab: None,
                traffic_tab: None,
                traffic_range: None,
                scroll_top: None,
            },
            RelaunchViewState {
                page: "routing".to_string(),
                proxy_sub_tab: None,
                rules_sub_tab: None,
                routing_sub_tab: Some("custom".to_string()),
                logs_sub_tab: None,
                connections_sub_tab: None,
                traffic_tab: None,
                traffic_range: None,
                scroll_top: None,
            },
            RelaunchViewState {
                page: "logs".to_string(),
                proxy_sub_tab: None,
                rules_sub_tab: None,
                routing_sub_tab: None,
                logs_sub_tab: Some("mihomo".to_string()),
                connections_sub_tab: None,
                traffic_tab: None,
                traffic_range: None,
                scroll_top: None,
            },
            RelaunchViewState {
                page: "connections".to_string(),
                proxy_sub_tab: None,
                rules_sub_tab: None,
                routing_sub_tab: None,
                logs_sub_tab: None,
                connections_sub_tab: Some("lineage".to_string()),
                traffic_tab: None,
                traffic_range: None,
                scroll_top: Some(200),
            },
            RelaunchViewState {
                page: "traffic".to_string(),
                proxy_sub_tab: None,
                rules_sub_tab: None,
                routing_sub_tab: None,
                logs_sub_tab: None,
                connections_sub_tab: None,
                traffic_tab: Some("proxies".to_string()),
                traffic_range: Some("last_month".to_string()),
                scroll_top: Some(360),
            },
            RelaunchViewState {
                page: "dashboard".to_string(),
                proxy_sub_tab: None,
                rules_sub_tab: None,
                routing_sub_tab: None,
                logs_sub_tab: None,
                connections_sub_tab: None,
                traffic_tab: None,
                traffic_range: None,
                scroll_top: Some(480),
            },
        ];

        for case in cases {
            let arg = case.to_cli_arg().expect("non-default view emits CLI arg");
            assert!(arg.is_ascii());
            assert!(!arg.contains(' '));
            assert!(!arg.contains('"'));
            let parsed =
                parse_restore_view_from_args(["antlane.exe", "--takeover-instance", &arg])
                    .expect("round-trip parse should succeed");
            assert_eq!(parsed, case);
        }

        // Default dashboard with no scroll produces no CLI arg
        let default_dash = RelaunchViewState::page_only("dashboard").unwrap();
        assert_eq!(default_dash.to_cli_arg(), None);
    }

    #[test]
    fn parse_cli_rejects_invalid_values_and_requires_takeover_flag() {
        assert!(parse_restore_view_from_args([
            "antlane.exe",
            "--restore-view=page=settings,scroll=420"
        ])
        .is_none());

        assert!(parse_restore_view_from_args([
            "antlane.exe",
            "--takeover-instance",
            "--restore-view=page=settings;calc.exe"
        ])
        .is_none());

        assert!(parse_restore_view_from_args([
            "antlane.exe",
            "--takeover-instance",
            "--restore-view=page=settings,sub=providers"
        ])
        .is_none());

        assert!(parse_restore_view_from_args([
            "antlane.exe",
            "--takeover-instance",
            "--restore-view=page=traffic,range=last_7d"
        ])
        .is_none());

        assert!(parse_restore_view_from_args([
            "antlane.exe",
            "--takeover-instance",
            "--restore-view=page=settings,unknown=1"
        ])
        .is_none());

        assert!(parse_restore_view_from_args([
            "antlane.exe",
            "--takeover-instance",
            "--restore-view=page=settings,scroll=-10"
        ])
        .is_none());

        assert!(parse_restore_view_from_args([
            "antlane.exe",
            "--takeover-instance",
            "--restore-view=page=connections,sub=invalid"
        ])
        .is_none());
    }
}
