use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, GetCurrentProcess, OpenEventW, OpenProcessToken, SetEvent,
    WaitForSingleObject, EVENT_MODIFY_STATE, INFINITE,
};

const MUTEX_NAME: &str = r"Local\AntlaneGuiSingleInstance";
const EVENT_NAME: &str = r"Local\AntlaneGuiShowWindow";

pub struct SingleInstanceGuard {
    mutex_raw: AtomicIsize,
    event_raw: AtomicIsize,
    listener_active: AtomicBool,
    closing: Arc<AtomicBool>,
    listener_thread: Mutex<Option<JoinHandle<()>>>,
}

struct LocalFreeGuard(*mut c_void);

impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

fn current_process_user_sid_string() -> Option<String> {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return None;
        }
        struct TokenGuard(HANDLE);
        impl Drop for TokenGuard {
            fn drop(&mut self) {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
        let _tg = TokenGuard(token);

        let mut needed: u32 = 0;
        let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        if GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        ) == 0
        {
            return None;
        }
        let token_user = &*(buf.as_ptr() as *const TOKEN_USER);
        if token_user.User.Sid.is_null() {
            return None;
        }
        let mut wide_ptr: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(token_user.User.Sid, &mut wide_ptr) == 0 || wide_ptr.is_null() {
            return None;
        }
        let _sg = LocalFreeGuard(wide_ptr as *mut c_void);
        let mut len = 0usize;
        while *wide_ptr.add(len) != 0 {
            len += 1;
        }
        Some(String::from_utf16_lossy(std::slice::from_raw_parts(
            wide_ptr, len,
        )))
    }
}

fn mutex_sddl_for_user(user_sid: &str) -> String {
    // Grant full control to SYSTEM/Admins, and ONLY SYNCHRONIZE (0x00100000) to the same user
    // so non-elevated instances detect the mutex without WRITE_DAC/WRITE_OWNER/DELETE rights.
    format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100000;;;{user_sid})")
}

fn event_sddl_for_user(user_sid: &str) -> String {
    // Grant full control to SYSTEM/Admins, and ONLY EVENT_MODIFY_STATE | SYNCHRONIZE (0x00100002)
    // to the same user so non-elevated instances can wake the elevated window.
    format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100002;;;{user_sid})")
}

fn build_sd_from_sddl(sddl: &str) -> Option<PSECURITY_DESCRIPTOR> {
    let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            1, // SDDL_REVISION_1
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 && !sd.is_null() {
        Some(sd)
    } else {
        None
    }
}

fn signal_existing_instance_event(event_w: &[u16]) {
    unsafe {
        let ev = OpenEventW(EVENT_MODIFY_STATE, 0, event_w.as_ptr());
        if !ev.is_null() {
            let _ = SetEvent(ev);
            CloseHandle(ev);
        }
    }
}

impl SingleInstanceGuard {
    pub fn try_acquire() -> Option<Self> {
        Self::try_acquire_with_names(MUTEX_NAME, EVENT_NAME, true)
    }

    pub fn try_acquire_with_takeover(wait_timeout: Duration) -> Option<Self> {
        Self::try_acquire_with_takeover_names(MUTEX_NAME, EVENT_NAME, wait_timeout)
    }

    fn try_acquire_with_takeover_names(
        mutex_name: &str,
        event_name: &str,
        wait_timeout: Duration,
    ) -> Option<Self> {
        let deadline = Instant::now() + wait_timeout;
        loop {
            if let Some(guard) = Self::try_acquire_with_names(mutex_name, event_name, false) {
                return Some(guard);
            }
            if Instant::now() >= deadline {
                return Self::try_acquire_with_names(mutex_name, event_name, true);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn try_acquire_with_names(
        mutex_name: &str,
        event_name: &str,
        signal_on_existing: bool,
    ) -> Option<Self> {
        let mutex_w: Vec<u16> = mutex_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let event_w: Vec<u16> = event_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let user_sid = current_process_user_sid_string();
        let mutex_sd = user_sid
            .as_deref()
            .and_then(|sid| build_sd_from_sddl(&mutex_sddl_for_user(sid)));
        let _mutex_sd_guard = mutex_sd.map(|sd| LocalFreeGuard(sd as *mut c_void));
        let mut mutex_sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: mutex_sd.unwrap_or(std::ptr::null_mut()),
            bInheritHandle: 0,
        };
        let mutex_sa_ptr = if mutex_sd.is_some() {
            &mut mutex_sa as *mut SECURITY_ATTRIBUTES as *const SECURITY_ATTRIBUTES
        } else {
            std::ptr::null()
        };

        let mutex = unsafe { CreateMutexW(mutex_sa_ptr, 0, mutex_w.as_ptr()) };
        if mutex.is_null() {
            let err = unsafe { GetLastError() };
            if err == ERROR_ACCESS_DENIED {
                if signal_on_existing {
                    signal_existing_instance_event(&event_w);
                }
                return None;
            }
            // Fail open if Win32 mutex creation fails unexpectedly so the GUI still launches
            return Some(Self {
                mutex_raw: AtomicIsize::new(0),
                event_raw: AtomicIsize::new(0),
                listener_active: AtomicBool::new(false),
                closing: Arc::new(AtomicBool::new(false)),
                listener_thread: Mutex::new(None),
            });
        }

        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe {
                CloseHandle(mutex);
            }
            if signal_on_existing {
                signal_existing_instance_event(&event_w);
            }
            return None;
        }

        let event_sd = user_sid
            .as_deref()
            .and_then(|sid| build_sd_from_sddl(&event_sddl_for_user(sid)));
        let _event_sd_guard = event_sd.map(|sd| LocalFreeGuard(sd as *mut c_void));
        let mut event_sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: event_sd.unwrap_or(std::ptr::null_mut()),
            bInheritHandle: 0,
        };
        let event_sa_ptr = if event_sd.is_some() {
            &mut event_sa as *mut SECURITY_ATTRIBUTES as *const SECURITY_ATTRIBUTES
        } else {
            std::ptr::null()
        };

        let event = unsafe { CreateEventW(event_sa_ptr, 0, 0, event_w.as_ptr()) };
        Some(Self {
            mutex_raw: AtomicIsize::new(mutex as isize),
            event_raw: AtomicIsize::new(event as isize),
            listener_active: AtomicBool::new(false),
            closing: Arc::new(AtomicBool::new(false)),
            listener_thread: Mutex::new(None),
        })
    }

    pub fn spawn_activation_listener(&self, app: AppHandle) {
        let event_raw = self.event_raw.load(Ordering::SeqCst);
        if event_raw == 0 {
            return;
        }
        if self
            .listener_active
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let closing = Arc::clone(&self.closing);
        let handle = std::thread::spawn(move || loop {
            let res = unsafe { WaitForSingleObject(event_raw as HANDLE, INFINITE) };
            if res != WAIT_OBJECT_0 {
                break;
            }
            if closing.load(Ordering::SeqCst)
                || app.state::<crate::tray::AppLifecycleState>().is_quitting()
            {
                break;
            }
            crate::tray::show_main_window(&app);
        });
        if let Ok(mut guard) = self.listener_thread.lock() {
            *guard = Some(handle);
        }
    }

    pub fn signal_shutdown(&self) {
        self.closing.store(true, Ordering::SeqCst);
        let event_raw = self.event_raw.load(Ordering::SeqCst);
        if event_raw != 0 {
            unsafe {
                let _ = SetEvent(event_raw as HANDLE);
            }
        }
    }

    pub fn release(&self) {
        self.closing.store(true, Ordering::SeqCst);

        let mutex_raw = self.mutex_raw.swap(0, Ordering::SeqCst);
        if mutex_raw != 0 {
            unsafe {
                CloseHandle(mutex_raw as HANDLE);
            }
        }

        // Signal event BEFORE joining listener thread and closing event handle so WaitForSingleObject
        // wakes up cleanly without racing against CloseHandle on an actively waited handle.
        let event_raw = self.event_raw.load(Ordering::SeqCst);
        if event_raw != 0 {
            unsafe {
                let _ = SetEvent(event_raw as HANDLE);
            }
        }

        if let Ok(mut guard) = self.listener_thread.lock() {
            if let Some(handle) = guard.take() {
                if std::thread::current().id() != handle.thread().id() {
                    let _ = handle.join();
                }
            }
        }

        let closed_event = self.event_raw.swap(0, Ordering::SeqCst);
        if closed_event != 0 {
            unsafe {
                CloseHandle(closed_event as HANDLE);
            }
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn single_instance_sddls_grant_least_privilege_to_user_and_parse_cleanly() {
        let sid = "S-1-5-21-1000-2000-3000-1001";
        let m_sddl = mutex_sddl_for_user(sid);
        let e_sddl = event_sddl_for_user(sid);

        assert!(m_sddl.contains("(A;;0x00100000;;;S-1-5-21-1000-2000-3000-1001)"));
        assert!(!m_sddl.contains(&format!("GA;;;{sid}")));
        assert!(e_sddl.contains("(A;;0x00100002;;;S-1-5-21-1000-2000-3000-1001)"));
        assert!(!e_sddl.contains(&format!("GA;;;{sid}")));

        for sddl in [m_sddl, e_sddl] {
            let sd = build_sd_from_sddl(&sddl).expect("SDDL must parse cleanly");
            unsafe {
                LocalFree(sd as *mut c_void);
            }
        }
    }

    #[test]
    fn single_instance_blocks_second_instance_and_signals_first() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let mutex_name = format!(r"Local\AntlaneTestMutex_{}_{}", std::process::id(), nonce);
        let event_name = format!(r"Local\AntlaneTestEvent_{}_{}", std::process::id(), nonce);

        let guard1 = SingleInstanceGuard::try_acquire_with_names(&mutex_name, &event_name, true)
            .expect("first acquire should succeed");
        assert_ne!(guard1.mutex_raw.load(Ordering::SeqCst), 0);
        assert_ne!(guard1.event_raw.load(Ordering::SeqCst), 0);

        let guard2 = SingleInstanceGuard::try_acquire_with_names(&mutex_name, &event_name, true);
        assert!(guard2.is_none(), "second acquire should return None");

        let wait_res = unsafe {
            WaitForSingleObject(guard1.event_raw.load(Ordering::SeqCst) as HANDLE, 1000)
        };
        assert_eq!(
            wait_res, WAIT_OBJECT_0,
            "second instance should signal first instance event"
        );

        drop(guard1);

        let guard3 = SingleInstanceGuard::try_acquire_with_names(&mutex_name, &event_name, true)
            .expect("acquire after drop should succeed");
        drop(guard3);
    }

    #[test]
    fn release_wakes_and_joins_waiter_thread_before_closing_event_handle() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let mutex_name = format!(r"Local\AntlaneTestJoinMutex_{}_{}", std::process::id(), nonce);
        let event_name = format!(r"Local\AntlaneTestJoinEvent_{}_{}", std::process::id(), nonce);

        let guard = SingleInstanceGuard::try_acquire_with_names(&mutex_name, &event_name, false)
            .expect("acquire should succeed");
        let ev_handle = guard.event_raw.load(Ordering::SeqCst);
        let closing = Arc::clone(&guard.closing);
        let join_handle = std::thread::spawn(move || loop {
            let res = unsafe { WaitForSingleObject(ev_handle as HANDLE, INFINITE) };
            assert_eq!(res, WAIT_OBJECT_0);
            if closing.load(Ordering::SeqCst) {
                break;
            }
        });
        *guard.listener_thread.lock().unwrap() = Some(join_handle);

        guard.release();
        assert_eq!(guard.mutex_raw.load(Ordering::SeqCst), 0);
        assert_eq!(guard.event_raw.load(Ordering::SeqCst), 0);
        assert!(guard.listener_thread.lock().unwrap().is_none());
    }

    #[test]
    fn release_and_takeover_acquire_succeeds_after_prior_guard_releases() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let mutex_name = format!(
            r"Local\AntlaneTestTakeoverMutex_{}_{}",
            std::process::id(),
            nonce
        );
        let event_name = format!(
            r"Local\AntlaneTestTakeoverEvent_{}_{}",
            std::process::id(),
            nonce
        );

        let guard1 = std::sync::Arc::new(
            SingleInstanceGuard::try_acquire_with_names(&mutex_name, &event_name, false)
                .expect("initial acquire should succeed"),
        );
        let guard1_bg = std::sync::Arc::clone(&guard1);
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            guard1_bg.release();
        });

        let guard2 = SingleInstanceGuard::try_acquire_with_takeover_names(
            &mutex_name,
            &event_name,
            Duration::from_secs(2),
        )
        .expect("takeover should succeed after release");
        releaser.join().unwrap();

        assert_eq!(guard1.mutex_raw.load(Ordering::SeqCst), 0);
        assert_ne!(guard2.mutex_raw.load(Ordering::SeqCst), 0);
        drop(guard2);
    }
}
