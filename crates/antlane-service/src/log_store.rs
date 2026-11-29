use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

const MAX_SERVICE_LOG_BYTES: u64 = 5 * 1024 * 1024;
const MAX_SERVICE_LOG_LINES: usize = 2000;
const SEED_TAIL_BYTES: u64 = 64 * 1024;
const SEED_TAIL_MAX_LINES: usize = 300;
const MAX_PENDING_LINE_BYTES: usize = 16 * 1024;
const MAX_STORED_LINE_BYTES: usize = 4096;
const MAX_RETURN_BYTES: usize = 2 * 1024 * 1024;
const ROTATE_RETRY_BACKOFF_BYTES: u64 = 64 * 1024;

static GLOBAL_LOG_STORE: OnceLock<ServiceLogStore> = OnceLock::new();

struct ServiceLogInner {
    path: PathBuf,
    max_bytes: u64,
    lines: VecDeque<String>,
    file: Option<File>,
    current_bytes: u64,
    next_rotate_at: u64,
}

impl ServiceLogInner {
    fn open(path: PathBuf, max_bytes: u64) -> (Self, bool) {
        let mut lines = VecDeque::with_capacity(MAX_SERVICE_LOG_LINES);
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
            antlane_core::engine::harden_program_data_dir(parent);
        }

        if let Ok(meta) = fs::metadata(&path) {
            if let Some(seeded) = read_tail_lines(&path, SEED_TAIL_BYTES, SEED_TAIL_MAX_LINES) {
                for line in seeded {
                    if lines.len() >= MAX_SERVICE_LOG_LINES {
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
        let needs_harden = file.is_some();

        (
            Self {
                path,
                max_bytes,
                lines,
                file,
                current_bytes,
                next_rotate_at: max_bytes.max(current_bytes),
            },
            needs_harden,
        )
    }

    fn write_complete_line(&mut self, line_bytes: &[u8]) -> Option<PathBuf> {
        let raw_text = String::from_utf8_lossy(line_bytes);
        let trimmed = raw_text.trim_end_matches(['\r', '\n']).trim();
        if !trimmed.is_empty() {
            let bounded = truncate_line_utf8(trimmed, MAX_STORED_LINE_BYTES);
            if self.lines.len() >= MAX_SERVICE_LOG_LINES {
                self.lines.pop_front();
            }
            self.lines.push_back(bounded);
        }

        let mut rotated_path = None;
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
                self.current_bytes = fs::metadata(&self.path)
                    .map(|m| m.len())
                    .unwrap_or(self.current_bytes);
                self.next_rotate_at = self.current_bytes.saturating_add(ROTATE_RETRY_BACKOFF_BYTES);
            }
        }

        if self.file.is_none() {
            if let Some(parent) = self.path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(new_file) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
            {
                self.current_bytes = new_file
                    .metadata()
                    .map(|m| m.len())
                    .unwrap_or(self.current_bytes);
                self.file = Some(new_file);
                rotated_path = Some(self.path.clone());
            }
        }

        if let Some(file) = self.file.as_mut() {
            if file.write_all(line_bytes).is_ok() {
                self.current_bytes = self.current_bytes.saturating_add(line_bytes.len() as u64);
            } else {
                self.file = None;
            }
        }

        rotated_path
    }

    fn flush_file(&mut self) {
        if let Some(file) = self.file.as_mut() {
            let _ = file.flush();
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

#[derive(Clone)]
pub struct ServiceLogStore {
    inner: Arc<Mutex<ServiceLogInner>>,
}

impl ServiceLogStore {
    pub fn open(path: PathBuf) -> Self {
        Self::open_with_max_bytes(path, MAX_SERVICE_LOG_BYTES)
    }

    fn open_with_max_bytes(path: PathBuf, max_bytes: u64) -> Self {
        let (inner, needs_harden) = ServiceLogInner::open(path.clone(), max_bytes);
        if needs_harden {
            antlane_core::engine::harden_program_data_path(&path);
        }
        Self {
            inner: Arc::new(Mutex::new(inner)),
        }
    }

    pub fn make_writer(&self) -> DualLogWriter {
        DualLogWriter {
            store: self.clone(),
            pending_line: Vec::new(),
        }
    }

    pub fn recent_lines(&self, limit: usize) -> Vec<String> {
        let guard = self.inner.lock().unwrap();
        guard.recent_lines(limit)
    }

    pub fn clear_memory(&self) {
        let mut guard = self.inner.lock().unwrap();
        guard.clear_memory();
    }
}

pub struct DualLogWriter {
    store: ServiceLogStore,
    pending_line: Vec<u8>,
}

impl Clone for DualLogWriter {
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
            pending_line: Vec::new(),
        }
    }
}

impl DualLogWriter {
    fn commit_line(&mut self, line_bytes: &[u8]) {
        let _ = std::io::stderr().write_all(line_bytes);
        let rotated_path = {
            let mut guard = self.store.inner.lock().unwrap();
            guard.write_complete_line(line_bytes)
        };
        if let Some(path) = rotated_path {
            antlane_core::engine::harden_program_data_path(&path);
        }
    }
}

impl Write for DualLogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        for &b in buf {
            if b == b'\n' {
                let mut line = std::mem::take(&mut self.pending_line);
                line.push(b'\n');
                self.commit_line(&line);
            } else if self.pending_line.len() < MAX_PENDING_LINE_BYTES {
                self.pending_line.push(b);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let _ = std::io::stderr().flush();
        let mut guard = self.store.inner.lock().unwrap();
        guard.flush_file();
        Ok(())
    }
}

impl Drop for DualLogWriter {
    fn drop(&mut self) {
        if !self.pending_line.is_empty() {
            let mut line = std::mem::take(&mut self.pending_line);
            line.push(b'\n');
            self.commit_line(&line);
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for DualLogWriter {
    type Writer = DualLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        Self {
            store: self.store.clone(),
            pending_line: Vec::new(),
        }
    }
}

pub fn init_global_log_store(path: PathBuf) -> ServiceLogStore {
    GLOBAL_LOG_STORE
        .get_or_init(|| ServiceLogStore::open(path))
        .clone()
}

pub fn recent_service_logs(limit: usize) -> Vec<String> {
    GLOBAL_LOG_STORE
        .get()
        .map(|s| s.recent_lines(limit))
        .unwrap_or_default()
}

pub fn clear_service_logs() {
    if let Some(s) = GLOBAL_LOG_STORE.get() {
        s.clear_memory();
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

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn service_log_store_handles_partial_writes_rotation_and_reopen_seed() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_svc_log_store_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        let log_path = dir.join("antlane-service.log");

        {
            let store = ServiceLogStore::open_with_max_bytes(log_path.clone(), 120);
            let mut writer = store.make_writer();
            writer.write_all(b"2026-11-29T00:00:01Z  INFO partial-").unwrap();
            assert!(
                store.recent_lines(10).is_empty(),
                "incomplete line without newline should stay buffered"
            );
            writer.write_all(b"line-00\r\n").unwrap();
            assert_eq!(
                store.recent_lines(10),
                vec!["2026-11-29T00:00:01Z  INFO partial-line-00"]
            );

            for idx in 1..10 {
                let msg = format!(
                    "2026-11-29T00:00:0{idx}Z  INFO service-event-{idx}-0123456789abcdef\n"
                );
                writer.write_all(msg.as_bytes()).unwrap();
            }
            writer.flush().unwrap();

            assert!(log_path.exists());
            assert!(
                log_path.with_extension("log.old").exists(),
                "expected rotated .log.old during live writes"
            );
            assert_eq!(store.recent_lines(3).len(), 3);

            store.clear_memory();
            assert!(store.recent_lines(10).is_empty());
            assert!(log_path.exists());
        }

        let reopened = ServiceLogStore::open_with_max_bytes(log_path.clone(), 120);
        let seeded = reopened.recent_lines(20);
        assert!(!seeded.is_empty(), "reopen should seed trailing lines from disk");
        assert!(seeded.last().unwrap().contains("service-event-9"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn interleaved_partial_writes_from_separate_writers_do_not_corrupt_lines() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_svc_interleave_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        let log_path = dir.join("antlane-service.log");
        let store = ServiceLogStore::open_with_max_bytes(log_path.clone(), 1024 * 1024);

        let mut w1 = store.make_writer();
        let mut w2 = store.make_writer();
        w1.write_all(b"writer1-partA-").unwrap();
        w2.write_all(b"writer2-partA-").unwrap();
        w1.write_all(b"partB\n").unwrap();
        w2.write_all(b"partB\n").unwrap();

        let lines = store.recent_lines(10);
        assert_eq!(lines, vec!["writer1-partA-partB", "writer2-partA-partB"]);
        drop(w1);
        drop(w2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn service_log_truncates_oversized_utf8_lines_safely() {
        let dir = std::env::temp_dir().join(format!(
            "antlane_svc_trunc_{}_{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&dir);
        let log_path = dir.join("antlane-service.log");
        let store = ServiceLogStore::open_with_max_bytes(log_path.clone(), 1024 * 1024);

        let mut w = store.make_writer();
        let payload = format!("{}\n", "中文".repeat(3000));
        w.write_all(payload.as_bytes()).unwrap();
        let lines = store.recent_lines(10);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].len() <= MAX_STORED_LINE_BYTES);
        assert!(lines[0].ends_with("... [truncated]"));

        drop(w);
        let _ = fs::remove_dir_all(&dir);
    }
}
