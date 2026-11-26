use std::sync::atomic::{AtomicBool, Ordering};
use tauri::{AppHandle, Manager};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE,
    INFINITE,
};

const MUTEX_NAME: &str = r"Local\AgentWallGuiSingleInstance";
const EVENT_NAME: &str = r"Local\AgentWallGuiShowWindow";

pub struct SingleInstanceGuard {
    mutex_raw: isize,
    event_raw: isize,
    listener_active: AtomicBool,
}

impl SingleInstanceGuard {
    pub fn try_acquire() -> Option<Self> {
        Self::try_acquire_with_names(MUTEX_NAME, EVENT_NAME)
    }

    fn try_acquire_with_names(mutex_name: &str, event_name: &str) -> Option<Self> {
        let mutex_w: Vec<u16> = mutex_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let event_w: Vec<u16> = event_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mutex = unsafe { CreateMutexW(std::ptr::null(), 0, mutex_w.as_ptr()) };
        if mutex.is_null() {
            // Fail open if Win32 mutex creation fails unexpectedly so the GUI still launches
            return Some(Self {
                mutex_raw: 0,
                event_raw: 0,
                listener_active: AtomicBool::new(false),
            });
        }

        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe {
                CloseHandle(mutex);
                let ev = OpenEventW(EVENT_MODIFY_STATE, 0, event_w.as_ptr());
                if !ev.is_null() {
                    let _ = SetEvent(ev);
                    CloseHandle(ev);
                }
            }
            return None;
        }

        let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, event_w.as_ptr()) };
        Some(Self {
            mutex_raw: mutex as isize,
            event_raw: event as isize,
            listener_active: AtomicBool::new(false),
        })
    }

    pub fn spawn_activation_listener(&self, app: AppHandle) {
        if self.event_raw == 0 {
            return;
        }
        if self
            .listener_active
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let event_raw = self.event_raw;
        std::thread::spawn(move || loop {
            let res = unsafe { WaitForSingleObject(event_raw as HANDLE, INFINITE) };
            if res != WAIT_OBJECT_0 {
                break;
            }
            if app.state::<crate::tray::AppLifecycleState>().is_quitting() {
                break;
            }
            crate::tray::show_main_window(&app);
        });
    }

    pub fn signal_shutdown(&self) {
        if self.event_raw != 0 {
            unsafe {
                let _ = SetEvent(self.event_raw as HANDLE);
            }
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        unsafe {
            if self.event_raw != 0 {
                CloseHandle(self.event_raw as HANDLE);
            }
            if self.mutex_raw != 0 {
                CloseHandle(self.mutex_raw as HANDLE);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn single_instance_blocks_second_instance_and_signals_first() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let mutex_name = format!(r"Local\AgentWallTestMutex_{}_{}", std::process::id(), nonce);
        let event_name = format!(r"Local\AgentWallTestEvent_{}_{}", std::process::id(), nonce);

        let guard1 = SingleInstanceGuard::try_acquire_with_names(&mutex_name, &event_name)
            .expect("first acquire should succeed");
        assert_ne!(guard1.mutex_raw, 0);
        assert_ne!(guard1.event_raw, 0);

        let guard2 = SingleInstanceGuard::try_acquire_with_names(&mutex_name, &event_name);
        assert!(guard2.is_none(), "second acquire should return None");

        let wait_res = unsafe { WaitForSingleObject(guard1.event_raw as HANDLE, 1000) };
        assert_eq!(
            wait_res, WAIT_OBJECT_0,
            "second instance should signal first instance event"
        );

        drop(guard1);

        let guard3 = SingleInstanceGuard::try_acquire_with_names(&mutex_name, &event_name)
            .expect("acquire after drop should succeed");
        drop(guard3);
    }
}
