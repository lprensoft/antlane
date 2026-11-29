use antlane_common::{AppConfig, AppRule, MatchMode, RunningProcessInfo};
use dashmap::DashMap;
use std::collections::HashMap;
use std::ffi::{c_void, CString};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{debug, warn};
use uuid::Uuid;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, SetInformationJobObject,
    JobObjectExtendedLimitInformation, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_BREAKAWAY_OK,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress, LoadLibraryA};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SET_QUOTA, PROCESS_TERMINATE,
};

#[repr(C)]
#[allow(non_snake_case)]
struct ProcessBasicInformation {
    ExitStatus: i32,
    PebBaseAddress: *mut c_void,
    AffinityMask: usize,
    BasePriority: i32,
    UniqueProcessId: usize,
    InheritedFromUniqueProcessId: usize,
}

type FnNtQueryInformationProcess = unsafe extern "system" fn(
    process_handle: HANDLE,
    process_information_class: u32,
    process_information: *mut c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> i32;

fn get_nt_query_info_process() -> Option<FnNtQueryInformationProcess> {
    static FN_PTR: std::sync::OnceLock<Option<FnNtQueryInformationProcess>> =
        std::sync::OnceLock::new();
    *FN_PTR.get_or_init(|| unsafe {
        let mut h = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
        if h.is_null() {
            h = LoadLibraryA(b"ntdll.dll\0".as_ptr());
        }
        if h.is_null() {
            return None;
        }
        let name = CString::new("NtQueryInformationProcess").ok()?;
        let p = GetProcAddress(h, name.as_ptr() as *const u8)?;
        Some(std::mem::transmute_copy(&p))
    })
}

struct OwnedJobHandle(HANDLE);

unsafe impl Send for OwnedJobHandle {}
unsafe impl Sync for OwnedJobHandle {}

impl Drop for OwnedJobHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProcessRecord {
    pub pid: u32,
    pub creation_time: u64,
    pub parent_pid: u32,
    pub exe_path: String,
    pub exe_name: String,
    pub matched_rule_id: Option<Uuid>,
    pub root_process_name: Option<String>,
    pub evaluated_epoch: u64,
    pub last_seen: Instant,
    pub exited: bool,
}

#[derive(Debug, Clone)]
pub struct ResolvedProcess {
    pub pid: u32,
    pub exe_path: String,
    pub exe_name: String,
    pub rule: AppRule,
    pub root_process_name: Option<String>,
}

pub struct ProcessTreeTracker {
    records: DashMap<u32, ProcessRecord>,
    tombstones: DashMap<(u32, u64), ProcessRecord>,
    rules: Mutex<Vec<AppRule>>,
    rules_epoch: AtomicU64,
    jobs: DashMap<Uuid, Arc<OwnedJobHandle>>,
}

impl Default for ProcessTreeTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessTreeTracker {
    pub fn new() -> Self {
        let tracker = Self {
            records: DashMap::new(),
            tombstones: DashMap::new(),
            rules: Mutex::new(Vec::new()),
            rules_epoch: AtomicU64::new(1),
            jobs: DashMap::new(),
        };
        tracker.refresh_snapshot();
        tracker
    }

    pub fn update_rules(&self, rules: &[AppRule]) {
        let enabled_rules: Vec<AppRule> = rules.iter().filter(|r| r.enabled).cloned().collect();
        let old_targets: HashMap<Uuid, (MatchMode, String)> = {
            let guard = self.rules.lock().unwrap();
            guard
                .iter()
                .map(|r| {
                    (
                        r.id,
                        (
                            r.match_mode,
                            AppConfig::normalize_pattern(r.match_mode, &r.pattern),
                        ),
                    )
                })
                .collect()
        };
        let keep_job_ids: std::collections::HashSet<Uuid> = enabled_rules
            .iter()
            .filter(|r| {
                r.include_children
                    && old_targets.get(&r.id)
                        == Some(&(
                            r.match_mode,
                            AppConfig::normalize_pattern(r.match_mode, &r.pattern),
                        ))
            })
            .map(|r| r.id)
            .collect();

        self.jobs.retain(|id, _| keep_job_ids.contains(id));

        for rule in &enabled_rules {
            if rule.include_children && !self.jobs.contains_key(&rule.id) {
                if let Some(job) = create_nested_job() {
                    self.jobs.insert(rule.id, Arc::new(job));
                }
            }
        }

        {
            let mut guard = self.rules.lock().unwrap();
            *guard = enabled_rules;
        }
        self.rules_epoch.fetch_add(1, Ordering::SeqCst);

        // Clear cached rule decisions so new rules apply immediately
        for mut rec in self.records.iter_mut() {
            rec.matched_rule_id = None;
            rec.root_process_name = None;
            rec.evaluated_epoch = 0;
        }
        self.tombstones.clear();
        self.refresh_snapshot();
        self.attach_matching_running_roots();
    }

    pub fn tracked_count(&self) -> usize {
        self.records.len()
    }

    pub fn active_job_count(&self) -> usize {
        self.jobs.len()
    }

    pub fn refresh_snapshot(&self) {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return;
        }

        let mut seen = std::collections::HashMap::<u32, (u32, String)>::new();
        let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        unsafe {
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let pid = entry.th32ProcessID;
                    let ppid = entry.th32ParentProcessID;
                    let end = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let exe_name = String::from_utf16_lossy(&entry.szExeFile[..end])
                        .to_ascii_lowercase();
                    if pid > 4 {
                        seen.insert(pid, (ppid, exe_name));
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }

        let now = Instant::now();

        // Retire dead processes into tombstone cache
        let dead_pids: Vec<u32> = self
            .records
            .iter()
            .filter(|kv| !seen.contains_key(kv.key()))
            .map(|kv| *kv.key())
            .collect();
        for pid in dead_pids {
            if let Some((_, mut rec)) = self.records.remove(&pid) {
                rec.exited = true;
                rec.last_seen = now;
                if rec.creation_time != 0 {
                    self.tombstones.insert((rec.pid, rec.creation_time), rec);
                }
            }
        }

        // Prune tombstones older than 10 minutes
        self.tombstones
            .retain(|_, v| now.duration_since(v.last_seen) < Duration::from_secs(600));

        // Insert or update active processes
        for (pid, (ppid, name_from_snap)) in seen {
            if let Some(mut existing) = self.records.get_mut(&pid) {
                existing.last_seen = now;
                if existing.parent_pid == 0 {
                    existing.parent_pid = ppid;
                }
                continue;
            }
            if let Some(mut info) = query_live_process(pid) {
                if info.parent_pid == 0 {
                    info.parent_pid = ppid;
                }
                if info.exe_name.is_empty() {
                    info.exe_name = name_from_snap;
                }
                self.records.insert(pid, info);
            }
        }
    }

    pub fn attach_matching_running_roots(&self) {
        let rules = self.rules.lock().unwrap().clone();
        if rules.is_empty() {
            return;
        }
        let pids: Vec<(u32, String, String)> = self
            .records
            .iter()
            .map(|r| (*r.key(), r.exe_path.clone(), r.exe_name.clone()))
            .collect();

        for (pid, path, name) in pids {
            if let Some(rule) = find_direct_rule(&rules, &path, &name) {
                if rule.include_children {
                    self.assign_pid_to_rule_job(pid, rule.id);
                }
            }
        }
    }

    /// Resolve a PID synchronously at `connect()` / `bind()` time.
    /// Guarantees zero-race matching by checking:
    /// 1) Cached `(PID, CreationTime)`
    /// 2) Kernel Nested Job Object membership (`IsProcessInJob`)
    /// 3) Direct path/name rule match
    /// 4) Ancestor chain walk with `parent.creation_time <= child.creation_time` validation + tombstone cache
    pub fn resolve_pid(&self, pid: u32) -> Option<ResolvedProcess> {
        if pid <= 4 {
            return None;
        }
        let live = query_live_process(pid)?;
        self.resolve_record(live)
    }

    pub(crate) fn resolve_record(&self, live: ProcessRecord) -> Option<ResolvedProcess> {
        let pid = live.pid;
        if pid <= 4 {
            return None;
        }

        let rules = self.rules.lock().unwrap().clone();
        if rules.is_empty() {
            return None;
        }
        let epoch = self.rules_epoch.load(Ordering::Acquire);
        let rule_map: HashMap<Uuid, AppRule> = rules.iter().cloned().map(|r| (r.id, r)).collect();
        let creation_time = live.creation_time;

        // 1. Fast cache check ensuring no PID reuse mismatch
        if let Some(cached) = self.records.get(&pid) {
            if cached.creation_time == creation_time && cached.evaluated_epoch == epoch {
                if let Some(rule_id) = cached.matched_rule_id {
                    if let Some(rule) = rule_map.get(&rule_id) {
                        return Some(ResolvedProcess {
                            pid,
                            exe_path: cached.exe_path.clone(),
                            exe_name: cached.exe_name.clone(),
                            rule: rule.clone(),
                            root_process_name: cached.root_process_name.clone(),
                        });
                    }
                } else {
                    return None;
                }
            }
        }

        // 2. Kernel Job Object check (~1us)
        if let Some(rule_id) = self.find_job_for_pid(pid) {
            if let Some(rule) = rule_map.get(&rule_id) {
                let root_name = self
                    .find_root_name_for_pid(&live)
                    .or_else(|| Some(rule.name.clone()));
                self.save_matched_record(live.clone(), rule.id, root_name.clone(), epoch);
                return Some(ResolvedProcess {
                    pid,
                    exe_path: live.exe_path,
                    exe_name: live.exe_name,
                    rule: rule.clone(),
                    root_process_name: root_name,
                });
            }
        }

        // 3. Direct rule match on this executable itself
        if let Some(rule) = find_direct_rule(&rules, &live.exe_path, &live.exe_name) {
            if rule.include_children {
                self.assign_pid_to_rule_job(pid, rule.id);
            }
            self.save_matched_record(live.clone(), rule.id, None, epoch);
            return Some(ResolvedProcess {
                pid,
                exe_path: live.exe_path,
                exe_name: live.exe_name,
                rule,
                root_process_name: None,
            });
        }

        // 4. Ancestor chain walk (handles race where child launched before snapshot)
        let mut cursor_pid = live.parent_pid;
        let mut child_creation = live.creation_time;
        let mut visited = Vec::with_capacity(16);
        visited.push(pid);

        for _ in 0..16 {
            if cursor_pid <= 4 || visited.contains(&cursor_pid) {
                break;
            }
            visited.push(cursor_pid);

            let parent = self.lookup_process_for_parent(cursor_pid, child_creation);
            let Some(parent_rec) = parent else {
                break;
            };

            // Check if parent is already assigned to a rule job
            if let Some(rule_id) = parent_rec
                .matched_rule_id
                .or_else(|| self.find_job_for_pid(parent_rec.pid))
            {
                if let Some(rule) = rule_map.get(&rule_id).filter(|r| r.include_children) {
                    let root_name = parent_rec
                        .root_process_name
                        .clone()
                        .or_else(|| Some(parent_rec.exe_name.clone()));
                    self.assign_pid_to_rule_job(pid, rule.id);
                    self.save_matched_record(live.clone(), rule.id, root_name.clone(), epoch);
                    return Some(ResolvedProcess {
                        pid,
                        exe_path: live.exe_path,
                        exe_name: live.exe_name,
                        rule: rule.clone(),
                        root_process_name: root_name,
                    });
                }
            }

            if let Some(rule) =
                find_direct_rule(&rules, &parent_rec.exe_path, &parent_rec.exe_name)
                    .filter(|r| r.include_children)
            {
                let root_name = Some(parent_rec.exe_name.clone());
                self.assign_pid_to_rule_job(parent_rec.pid, rule.id);
                self.assign_pid_to_rule_job(pid, rule.id);
                self.save_matched_record(parent_rec.clone(), rule.id, None, epoch);
                self.save_matched_record(live.clone(), rule.id, root_name.clone(), epoch);
                return Some(ResolvedProcess {
                    pid,
                    exe_path: live.exe_path,
                    exe_name: live.exe_name,
                    rule,
                    root_process_name: root_name,
                });
            }

            child_creation = parent_rec.creation_time;
            cursor_pid = parent_rec.parent_pid;
        }

        // Memoize negative match at current epoch so unmanaged processes resolve in O(1)
        let mut unmatched = live;
        unmatched.evaluated_epoch = epoch;
        self.records.insert(pid, unmatched);
        None
    }

    fn save_matched_record(
        &self,
        mut rec: ProcessRecord,
        rule_id: Uuid,
        root_process_name: Option<String>,
        epoch: u64,
    ) {
        rec.matched_rule_id = Some(rule_id);
        rec.root_process_name = root_process_name;
        rec.evaluated_epoch = epoch;
        rec.last_seen = Instant::now();
        self.records.insert(rec.pid, rec);
    }

    fn lookup_process_for_parent(&self, ppid: u32, child_creation: u64) -> Option<ProcessRecord> {
        // Prefer live process query if PID still exists and started before child (require valid creation_time)
        if let Some(live) = query_live_process(ppid) {
            if live.creation_time != 0
                && (child_creation == 0 || live.creation_time <= child_creation)
            {
                return Some(live);
            }
        }
        // Check active cache
        if let Some(cached) = self.records.get(&ppid) {
            if cached.creation_time == 0
                || child_creation == 0
                || cached.creation_time <= child_creation
            {
                return Some(cached.clone());
            }
        }
        // Check tombstone cache for exited intermediate parent (pick most recent <= child_creation)
        let mut best: Option<ProcessRecord> = None;
        for entry in self.tombstones.iter() {
            let rec = entry.value();
            if rec.pid == ppid && (child_creation == 0 || rec.creation_time <= child_creation) {
                match &best {
                    None => best = Some(rec.clone()),
                    Some(prev) if rec.creation_time > prev.creation_time => {
                        best = Some(rec.clone())
                    }
                    _ => {}
                }
            }
        }
        best
    }

    fn find_root_name_for_pid(&self, rec: &ProcessRecord) -> Option<String> {
        let mut cursor = rec.parent_pid;
        let mut child_ct = rec.creation_time;
        for _ in 0..8 {
            if cursor <= 4 {
                break;
            }
            if let Some(p) = self.lookup_process_for_parent(cursor, child_ct) {
                if let Some(root) = p.root_process_name {
                    return Some(root);
                }
                if p.matched_rule_id.is_some() {
                    return Some(p.exe_name);
                }
                child_ct = p.creation_time;
                cursor = p.parent_pid;
            } else {
                break;
            }
        }
        None
    }

    pub fn assign_pid_to_rule_job(&self, pid: u32, rule_id: Uuid) -> bool {
        let Some(job) = self.jobs.get(&rule_id) else {
            return false;
        };
        unsafe {
            let proc_handle = OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA | PROCESS_TERMINATE,
                0,
                pid,
            );
            if proc_handle.is_null() {
                return false;
            }
            let mut in_job: i32 = 0;
            if IsProcessInJob(proc_handle, job.0, &mut in_job) != 0 && in_job != 0 {
                CloseHandle(proc_handle);
                return true;
            }
            let ok = AssignProcessToJobObject(job.0, proc_handle) != 0;
            CloseHandle(proc_handle);
            if ok {
                debug!("Assigned pid {} to nested JobObject for rule {}", pid, rule_id);
            }
            ok
        }
    }

    pub fn find_job_for_pid(&self, pid: u32) -> Option<Uuid> {
        if self.jobs.is_empty() {
            return None;
        }
        unsafe {
            let proc_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if proc_handle.is_null() {
                return None;
            }
            let mut matched = None;
            for entry in self.jobs.iter() {
                let mut in_job: i32 = 0;
                if IsProcessInJob(proc_handle, entry.value().0, &mut in_job) != 0 && in_job != 0 {
                    matched = Some(*entry.key());
                    break;
                }
            }
            CloseHandle(proc_handle);
            matched
        }
    }

    #[cfg(test)]
    pub fn insert_tombstone_for_test(&self, rec: ProcessRecord) {
        self.tombstones.insert((rec.pid, rec.creation_time), rec);
    }
}

fn create_nested_job() -> Option<OwnedJobHandle> {
    unsafe {
        let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if handle.is_null() {
            warn!("CreateJobObjectW failed");
            return None;
        }
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_BREAKAWAY_OK;
        let ok = SetInformationJobObject(
            handle,
            JobObjectExtendedLimitInformation,
            &limits as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            warn!("SetInformationJobObject(BREAKAWAY_OK) failed");
        }
        Some(OwnedJobHandle(handle))
    }
}

pub fn find_direct_rule(rules: &[AppRule], exe_path: &str, exe_name: &str) -> Option<AppRule> {
    let norm_path = exe_path.to_ascii_lowercase();
    let norm_name = exe_name.to_ascii_lowercase();
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        let pattern = AppConfig::normalize_pattern(rule.match_mode, &rule.pattern);
        if pattern.is_empty() {
            continue;
        }
        let matched = match rule.match_mode {
            MatchMode::ExecutablePath => norm_path == pattern,
            MatchMode::DirectoryPrefix => norm_path.starts_with(&pattern),
            MatchMode::ProcessName => norm_name == pattern,
        };
        if matched {
            return Some(rule.clone());
        }
    }
    None
}

pub fn query_live_process(pid: u32) -> Option<ProcessRecord> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }

        // Creation time
        let mut create_ft: FILETIME = std::mem::zeroed();
        let mut exit_ft: FILETIME = std::mem::zeroed();
        let mut kernel_ft: FILETIME = std::mem::zeroed();
        let mut user_ft: FILETIME = std::mem::zeroed();
        let creation_time =
            if GetProcessTimes(handle, &mut create_ft, &mut exit_ft, &mut kernel_ft, &mut user_ft)
                != 0
            {
                ((create_ft.dwHighDateTime as u64) << 32) | (create_ft.dwLowDateTime as u64)
            } else {
                0
            };

        // Full image path
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let exe_path = if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) != 0 {
            String::from_utf16_lossy(&buf[..size as usize]).to_ascii_lowercase()
        } else {
            String::new()
        };

        // Parent PID via NtQueryInformationProcess
        let mut parent_pid = 0u32;
        if let Some(nt_query) = get_nt_query_info_process() {
            let mut pbi: ProcessBasicInformation = std::mem::zeroed();
            let mut ret_len = 0u32;
            let status = nt_query(
                handle,
                0, // ProcessBasicInformation
                &mut pbi as *mut _ as *mut c_void,
                std::mem::size_of::<ProcessBasicInformation>() as u32,
                &mut ret_len,
            );
            if status >= 0 {
                parent_pid = pbi.InheritedFromUniqueProcessId as u32;
            }
        }

        CloseHandle(handle);

        if exe_path.is_empty() && creation_time == 0 {
            return None;
        }
        let exe_name = Path::new(&exe_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        Some(ProcessRecord {
            pid,
            creation_time,
            parent_pid,
            exe_path,
            exe_name,
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
        })
    }
}

fn is_windows_system_exe(path: &str) -> bool {
    let norm = crate::wfp::normalize_win_path(Path::new(path));
    if let Some((_, rest)) = norm.split_once(':') {
        if rest == "\\windows" || rest.starts_with("\\windows\\") {
            return true;
        }
    }
    if let Some(sr) = std::env::var_os("SystemRoot") {
        let sr_norm = crate::wfp::normalize_win_path(Path::new(&sr));
        if !sr_norm.is_empty() && (norm == sr_norm || norm.starts_with(&format!("{sr_norm}\\"))) {
            return true;
        }
    }
    false
}

fn strip_verbatim_prefix(path: &str) -> String {
    if let Some(rest) = path
        .strip_prefix("\\\\?\\UNC\\")
        .or_else(|| path.strip_prefix("\\\\?\\unc\\"))
    {
        format!("\\\\{rest}")
    } else if let Some(rest) = path.strip_prefix("\\\\?\\") {
        rest.to_string()
    } else {
        path.to_string()
    }
}

fn query_full_image_name(handle: HANDLE) -> Option<String> {
    let mut stack_buf = [0u16; 1024];
    let mut size = stack_buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, stack_buf.as_mut_ptr(), &mut size) };
    if ok != 0 && size > 0 {
        let raw = String::from_utf16_lossy(&stack_buf[..size as usize]);
        return Some(strip_verbatim_prefix(&raw));
    }
    if unsafe { GetLastError() } == ERROR_INSUFFICIENT_BUFFER {
        let mut heap_buf = vec![0u16; 32768];
        let mut heap_size = heap_buf.len() as u32;
        let ok2 =
            unsafe { QueryFullProcessImageNameW(handle, 0, heap_buf.as_mut_ptr(), &mut heap_size) };
        if ok2 != 0 && heap_size > 0 {
            let raw = String::from_utf16_lossy(&heap_buf[..heap_size as usize]);
            return Some(strip_verbatim_prefix(&raw));
        }
    }
    None
}

pub fn list_running_processes() -> Vec<RunningProcessInfo> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return Vec::new();
    }

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut by_exe: HashMap<String, RunningProcessInfo> = HashMap::new();

    unsafe {
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let pid = entry.th32ProcessID;
                if pid > 4 {
                    let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                    if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
                        let image_opt = query_full_image_name(handle);
                        CloseHandle(handle);

                        if let Some(exe_path) = image_opt {
                            let path_obj = Path::new(&exe_path);
                            if !exe_path.is_empty()
                                && crate::wfp::is_absolute_win_path(path_obj)
                                && !crate::wfp::has_parent_traversal(path_obj)
                            {
                                let key = crate::wfp::normalize_win_path(path_obj);
                                let name = path_obj
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("")
                                    .to_string();
                                if !name.is_empty() {
                                    by_exe
                                        .entry(key)
                                        .and_modify(|info| {
                                            info.pids.push(pid);
                                        })
                                        .or_insert_with(|| RunningProcessInfo {
                                            pid,
                                            pids: vec![pid],
                                            name,
                                            exe_path,
                                            instance_count: 1,
                                        });
                                }
                            }
                        }
                    }
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }

    let mut items: Vec<RunningProcessInfo> = by_exe
        .into_values()
        .filter(|info| !crate::wfp::is_protected_executable(Path::new(&info.exe_path)))
        .map(|mut info| {
            info.pids.sort_unstable();
            info.pids.dedup();
            info.pid = info.pids[0];
            info.instance_count = info.pids.len();
            info
        })
        .collect();
    items.sort_by(|a, b| {
        let a_sys = is_windows_system_exe(&a.exe_path);
        let b_sys = is_windows_system_exe(&b.exe_path);
        a_sys
            .cmp(&b_sys)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            .then_with(|| {
                a.exe_path
                    .to_ascii_lowercase()
                    .cmp(&b.exe_path.to_ascii_lowercase())
            })
    });
    items
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;
    use uuid::Uuid;

    pub(crate) struct IsolatedTestExe {
        path: PathBuf,
        child: Child,
    }

    impl IsolatedTestExe {
        pub(crate) fn spawn(label: &str, sleep_ms: u64) -> Self {
            let comspec = std::env::var_os("COMSPEC")
                .map(PathBuf::from)
                .filter(|p| p.is_file())
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"));
            let path = std::env::temp_dir().join(format!(
                "antlane_test_{label}_{}_{}.exe",
                std::process::id(),
                Uuid::new_v4().simple()
            ));
            std::fs::copy(&comspec, &path).expect("copy COMSPEC to isolated temp exe");
            let child = Command::new(&path)
                .args([
                    "/c",
                    &format!("powershell.exe -NoProfile -Command Start-Sleep -Milliseconds {sleep_ms}"),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn isolated test exe child");
            Self { path, child }
        }

        pub(crate) fn pid(&self) -> u32 {
            self.child.id()
        }

        pub(crate) fn normalized_path(&self) -> String {
            crate::wfp::normalize_win_path(&self.path)
        }

        pub(crate) fn file_name(&self) -> String {
            self.path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase()
        }
    }

    impl Drop for IsolatedTestExe {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            for _ in 0..10 {
                if std::fs::remove_file(&self.path).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antlane_common::RuleAction;

    #[test]
    fn nested_job_object_and_parent_chain_resolution() {
        // Spawn an isolated per-test executable chain so parallel tests never contend on cmd.exe
        let root = test_support::IsolatedTestExe::spawn("nested_job", 1500);
        let root_pid = root.pid();
        let rule_id = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "TestCmd".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: root.normalized_path(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: Uuid::new_v4(),
            },
            mihomo_target: None,
        };

        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(&[rule]);
        assert!(tracker.assign_pid_to_rule_job(root_pid, rule_id));

        // Wait briefly for powershell.exe child to spawn
        let mut child_pid = None;
        for _ in 0..20 {
            std::thread::sleep(Duration::from_millis(60));
            tracker.refresh_snapshot();
            for rec in tracker.records.iter() {
                if rec.parent_pid == root_pid {
                    child_pid = Some(rec.pid);
                    break;
                }
            }
            if child_pid.is_some() {
                break;
            }
        }

        if let Some(cpid) = child_pid {
            // Child spawned inside nested JobObject must resolve to TestCmd rule!
            let resolved = tracker.resolve_pid(cpid).expect("resolve child pid");
            assert_eq!(resolved.rule.id, rule_id);
        }
    }

    #[test]
    fn tombstone_resolves_orphaned_grandchild() {
        let tracker = ProcessTreeTracker::new();
        let rule_id = Uuid::new_v4();
        let fake_proxy = Uuid::new_v4();
        let rule = AppRule {
            id: rule_id,
            name: "Cursor".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "cursor.exe".into(),
            include_children: true,
            kill_switch: true,
            action: RuleAction::Proxy {
                proxy_id: fake_proxy,
            },
            mihomo_target: None,
        };
        tracker.update_rules(&[rule]);

        // Simulate exited intermediate cmd.exe (PID 999990) whose parent was cursor.exe (PID 999991)
        tracker.insert_tombstone_for_test(ProcessRecord {
            pid: 999990,
            creation_time: 100,
            parent_pid: 999991,
            exe_path: "c:\\windows\\system32\\cmd.exe".into(),
            exe_name: "cmd.exe".into(),
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            last_seen: Instant::now(),
            exited: true,
        });
        tracker.insert_tombstone_for_test(ProcessRecord {
            pid: 999991,
            creation_time: 50,
            parent_pid: 4,
            exe_path: "c:\\users\\test\\appdata\\local\\programs\\cursor\\cursor.exe".into(),
            exe_name: "cursor.exe".into(),
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            last_seen: Instant::now(),
            exited: true,
        });

        let orphaned_child = ProcessRecord {
            pid: 999992,
            creation_time: 200,
            parent_pid: 999990,
            exe_path: "c:\\windows\\system32\\curl.exe".into(),
            exe_name: "curl.exe".into(),
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
        };

        let resolved = tracker.resolve_record(orphaned_child);
        assert!(resolved.is_some());
        let resolved = resolved.unwrap();
        assert_eq!(resolved.rule.id, rule_id);
        assert_eq!(resolved.root_process_name.as_deref(), Some("cursor.exe"));
    }

    #[test]
    fn negative_match_memoized_and_invalidated_by_update_rules() {
        let tracker = ProcessTreeTracker::new();
        let initial_rule = AppRule {
            id: Uuid::new_v4(),
            name: "Other".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "other.exe".into(),
            include_children: false,
            kill_switch: false,
            action: RuleAction::Direct,
            mihomo_target: None,
        };
        tracker.update_rules(std::slice::from_ref(&initial_rule));

        let rec = ProcessRecord {
            pid: 888801,
            creation_time: 777,
            parent_pid: 4,
            exe_path: "c:\\tools\\curl.exe".into(),
            exe_name: "curl.exe".into(),
            matched_rule_id: None,
            root_process_name: None,
            evaluated_epoch: 0,
            last_seen: Instant::now(),
            exited: false,
        };
        assert!(tracker.resolve_record(rec.clone()).is_none());

        // Same (pid, creation_time) at same epoch hits O(1) negative cache even if dummy input changed
        let mut spoofed = rec.clone();
        spoofed.exe_name = "other.exe".into();
        assert!(tracker.resolve_record(spoofed).is_none());

        // Updating rules increments epoch and clears negative cache
        let curl_rule_id = Uuid::new_v4();
        let curl_rule = AppRule {
            id: curl_rule_id,
            name: "Curl".into(),
            enabled: true,
            match_mode: MatchMode::ProcessName,
            pattern: "curl.exe".into(),
            include_children: false,
            kill_switch: true,
            action: RuleAction::Block,
            mihomo_target: None,
        };
        tracker.update_rules(&[initial_rule, curl_rule]);

        let resolved = tracker
            .resolve_record(rec)
            .expect("rule update must invalidate negative cache");
        assert_eq!(resolved.rule.id, curl_rule_id);
    }

    #[test]
    fn list_running_processes_returns_unique_absolute_paths_without_protected_exes() {
        let items = list_running_processes();
        let mut seen = std::collections::HashSet::new();
        for item in &items {
            let p = Path::new(&item.exe_path);
            assert!(crate::wfp::is_absolute_win_path(p));
            assert!(!crate::wfp::has_parent_traversal(p));
            assert!(!crate::wfp::is_protected_executable(p));
            assert!(!item.pids.is_empty());
            assert_eq!(item.pids.len(), item.instance_count);
            assert_eq!(item.pids[0], item.pid);
            assert!(seen.insert(crate::wfp::normalize_win_path(p)));
        }
    }

    #[test]
    fn changing_rule_target_rebuilds_job_and_detaches_old_process() {
        let child = test_support::IsolatedTestExe::spawn("retarget_job", 3000);
        let pid = child.pid();
        let rule_id = Uuid::new_v4();
        let proxy_id = Uuid::new_v4();
        let initial_rule = AppRule {
            id: rule_id,
            name: "RuleA".into(),
            enabled: true,
            match_mode: MatchMode::ExecutablePath,
            pattern: child.normalized_path(),
            include_children: true,
            kill_switch: false,
            mihomo_target: None,
            action: RuleAction::Proxy { proxy_id },
        };

        let tracker = ProcessTreeTracker::new();
        tracker.update_rules(std::slice::from_ref(&initial_rule));
        assert_eq!(tracker.find_job_for_pid(pid), Some(rule_id));
        assert!(tracker.resolve_pid(pid).is_some());

        // Non-target edit (name) preserves job membership
        let mut renamed_rule = initial_rule.clone();
        renamed_rule.name = "RuleARenamed".into();
        tracker.update_rules(&[renamed_rule]);
        assert_eq!(tracker.find_job_for_pid(pid), Some(rule_id));

        // Target edit (pattern changed to another exe) rebuilds job so old isolated helper is no longer matched
        let mut retargeted_rule = initial_rule;
        retargeted_rule.pattern = r"c:\nonexistent\other-app.exe".into();
        tracker.update_rules(&[retargeted_rule]);
        assert_eq!(tracker.find_job_for_pid(pid), None);
        assert!(tracker.resolve_pid(pid).is_none());
    }
}
