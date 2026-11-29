use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_APP_LOG_BYTES: u64 = 2 * 1024 * 1024;
const MAX_APP_LOG_LINES: usize = 1000;
const SEED_TAIL_BYTES: u64 = 64 * 1024;
const SEED_TAIL_MAX_LINES: usize = 200;
const MAX_STORED_LINE_BYTES: usize = 4096;
const MAX_RETURN_BYTES: usize = 2 * 1024 * 1024;
const ROTATE_RETRY_BACKOFF_BYTES: u64 = 64 * 1024;

static APP_LOG_STORE: OnceLock<Mutex<AppLogSink>> = OnceLock::new();

struct AppLogSink {
    path: PathBuf,
    max_bytes: u64,
    lines: VecDeque<String>,
    file: Option<File>,
    current_bytes: u64,
    next_rotate_at: u64,
}

impl AppLogSink {
    fn open(path: PathBuf, max_bytes: u64) -> Self {
        let mut lines = VecDeque::with_capacity(MAX_APP_LOG_LINES);
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        if let Ok(meta) = fs::metadata(&path) {
            if let Some(seeded) = read_tail_lines(&path, SEED_TAIL_BYTES, SEED_TAIL_MAX_LINES) {
                for line in seeded {
                    if lines.len() >= MAX_APP_LOG_LINES {
                        lines.pop_front();
                    }
                    lines.push_back(truncate_line_utf8(&line, MAX_STORED_LINE_BYTES));
                }
            }
            if meta.len() > max_bytes {
                let old = path.with_extension("log.old");
                let _ = fs::remove_file(&old);
                let _ = fs::rename(&path, &old);
            }
        }

        let file = OpenOptions::new().create(true).append(true).open(&path).ok();
        let current_bytes = file
            .as_ref()
            .and_then(|f| f.metadata().ok())
            .map(|m| m.len())
            .unwrap_or(0);

        Self {
            path,
            max_bytes,
            lines,
            file,
            current_bytes,
            next_rotate_at: max_bytes.max(current_bytes),
        }
    }

    fn log(&mut self, level: &str, message: &str) {
        let ts = format_utc_timestamp(SystemTime::now());
        let cleaned = message.replace(['\r', '\n'], " ");
        let formatted = truncate_line_utf8(
            &format!("{ts}  {level:>5} [app] {}", cleaned.trim()),
            MAX_STORED_LINE_BYTES,
        );

        if self.lines.len() >= MAX_APP_LOG_LINES {
            self.lines.pop_front();
        }
        self.lines.push_back(formatted.clone());

        if self.current_bytes >= self.next_rotate_at && self.path.exists() {
            if let Some(mut f) = self.file.take() {
                let _ = f.flush();
            }
            let old = self.path.with_extension("log.old");
            let _ = fs::remove_file(&old);
            if fs::rename(&self.path, &old).is_ok() {
                self.current_bytes = 0;
                self.next_rotate_at = self.max_bytes;
            } else {
                self.current_bytes = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(self.current_bytes);
                self.next_rotate_at = self.current_bytes.saturating_add(ROTATE_RETRY_BACKOFF_BYTES);
            }
        }

        if self.file.is_none() {
            if let Some(parent) = self.path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(file) = OpenOptions::new().create(true).append(true).open(&self.path) {
                self.current_bytes = file.metadata().map(|m| m.len()).unwrap_or(self.current_bytes);
                self.file = Some(file);
            }
        }

        if let Some(file) = self.file.as_mut() {
            let line_bytes = format!("{formatted}\n");
            if file.write_all(line_bytes.as_bytes()).is_ok() {
                self.current_bytes = self.current_bytes.saturating_add(line_bytes.len() as u64);
                let _ = file.flush();
            } else {
                self.file = None;
            }
        }
    }

    fn recent_lines(&self, limit: usize) -> Vec<String> {
        let mut out = Vec::new();
        let mut total_bytes = 0usize;
        for line in self.lines.iter().rev().take(limit) {
            let next_bytes = total_bytes.saturating_add(line.len());
            if !out.is_empty() && next_bytes > MAX_RETURN_BYTES {
                break;
            }
            total_bytes = next_bytes;
            out.push(line.clone());
        }
        out.reverse();
        out
    }

    fn clear_memory(&mut self) {
        self.lines.clear();
    }
}

fn truncate_line_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    const SUFFIX: &str = "... [truncated]";
    let budget = max_bytes.saturating_sub(SUFFIX.len());
    let mut end = budget.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{SUFFIX}", &s[..end])
}

fn default_app_log_path() -> PathBuf {
    if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
        let trimmed = local_app_data.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed)
                .join("Antlane")
                .join("logs")
                .join("antlane-app.log");
        }
    }
    std::env::temp_dir().join("Antlane").join("antlane-app.log")
}

fn store() -> &'static Mutex<AppLogSink> {
    APP_LOG_STORE.get_or_init(|| {
        Mutex::new(AppLogSink::open(default_app_log_path(), MAX_APP_LOG_BYTES))
    })
}

pub fn init() {
    let _ = store();
}

pub fn info(message: &str) {
    if let Ok(mut guard) = store().lock() {
        guard.log("INFO", message);
    }
}

pub fn warn(message: &str) {
    if let Ok(mut guard) = store().lock() {
        guard.log("WARN", message);
    }
}

pub fn error(message: &str) {
    if let Ok(mut guard) = store().lock() {
        guard.log("ERROR", message);
    }
}

pub fn recent_lines(limit: usize) -> Vec<String> {
    store()
        .lock()
        .map(|guard| guard.recent_lines(limit))
        .unwrap_or_default()
}

pub fn clear_memory() {
    if let Ok(mut guard) = store().lock() {
        guard.clear_memory();
    }
}

fn read_tail_lines(path: &Path, tail_bytes: u64, max_lines: usize) -> Option<Vec<String>> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let seeked = len > tail_bytes;
    if seeked {
        file.seek(SeekFrom::Start(len - tail_bytes)).ok()?;
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    let slice = if seeked {
        match text.find('\n') {
            Some(idx) => &text[idx + 1..],
            None => "",
        }
    } else {
        text.as_ref()
    };
    let mut out: Vec<String> = slice
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    if out.len() > max_lines {
        out.drain(0..(out.len() - max_lines));
    }
    Some(out)
}

fn format_utc_timestamp(now: SystemTime) -> String {
    let dur = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();
    format_utc_millis(total_secs, millis)
}

fn format_utc_millis(total_secs: u64, millis: u32) -> String {
    let days = (total_secs / 86_400) as i64;
    let rem = total_secs % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn utc_timestamp_formatting_matches_expected_iso8601() {
        assert_eq!(format_utc_millis(0, 0), "1970-01-01T00:00:00.000Z");
        // 2026-11-29T08:45:12.345Z -> days since 1970-01-01 = 20786
        let secs = 20_786 * 86_400 + 8 * 3600 + 45 * 60 + 12;
        assert_eq!(format_utc_millis(secs, 345), "2026-11-29T08:45:12.345Z");
    }

    #[test]
    fn app_log_sink_rotates_and_seeds_on_reopen() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_app_log_sink_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        let log_path = dir.join("antlane-app.log");

        {
            let mut sink = AppLogSink::open(log_path.clone(), 160);
            for idx in 0..8 {
                sink.log("INFO", &format!("boot-step-{idx}-0123456789abcdef"));
            }
            assert!(log_path.exists());
            assert!(log_path.with_extension("log.old").exists());
            assert_eq!(sink.recent_lines(3).len(), 3);
            assert!(sink.recent_lines(1)[0].contains("[app] boot-step-7"));

            sink.clear_memory();
            assert!(sink.recent_lines(10).is_empty());
            assert!(log_path.exists());
        }

        let reopened = AppLogSink::open(log_path.clone(), 160);
        let seeded = reopened.recent_lines(20);
        assert!(!seeded.is_empty());
        assert!(seeded.last().unwrap().contains("boot-step-7"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn app_log_truncates_multibyte_utf8_safely_and_caps_return_bytes() {
        let cjk_heavy = "日志".repeat(3000);
        let truncated = truncate_line_utf8(&cjk_heavy, MAX_STORED_LINE_BYTES);
        assert!(truncated.len() <= MAX_STORED_LINE_BYTES);
        assert!(truncated.ends_with("... [truncated]"));

        let dir = std::env::temp_dir().join(format!(
            "antlane_app_log_cap_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        let log_path = dir.join("antlane-app.log");
        let mut sink = AppLogSink::open(log_path, 64 * 1024);
        let big_msg = "x".repeat(5000);
        for _ in 0..600 {
            sink.log("INFO", &big_msg);
        }
        let fetched = sink.recent_lines(1000);
        let total: usize = fetched.iter().map(String::len).sum();
        assert!(total <= MAX_RETURN_BYTES);
        assert!(fetched.len() < 600);
        let _ = fs::remove_dir_all(&dir);
    }
}
