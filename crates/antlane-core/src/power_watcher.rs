use anyhow::{anyhow, Result};
use std::ffi::c_void;
use std::future::Future;
use std::ptr;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, error, info};
use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, ERROR_SUCCESS, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

pub const POWER_RESUME_DEBOUNCE: Duration = Duration::from_millis(500);
pub const POWER_RESUME_COOLDOWN: Duration = Duration::from_secs(10);

pub const PBT_APMSUSPEND: u32 = 0x0004;
pub const PBT_APMRESUMECRITICAL: u32 = 0x0006;
pub const PBT_APMRESUMESUSPEND: u32 = 0x0007;
pub const PBT_APMRESUMEAUTOMATIC: u32 = 0x0012;
const DEVICE_NOTIFY_CALLBACK: u32 = 2;
const DEFAULT_POWER_CHANNEL_CAPACITY: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemPowerEvent {
    Suspend,
    ResumeAutomatic,
    ResumeSuspend,
    ResumeCritical,
}

/// Maps a Win32 `PBT_*` power broadcast event type into [`SystemPowerEvent`].
pub fn map_pbt_event_type(event_type: u32) -> Option<SystemPowerEvent> {
    match event_type {
        PBT_APMSUSPEND => Some(SystemPowerEvent::Suspend),
        PBT_APMRESUMEAUTOMATIC => Some(SystemPowerEvent::ResumeAutomatic),
        PBT_APMRESUMESUSPEND => Some(SystemPowerEvent::ResumeSuspend),
        PBT_APMRESUMECRITICAL => Some(SystemPowerEvent::ResumeCritical),
        _ => None,
    }
}

type DeviceNotifyCallbackRoutine =
    unsafe extern "system" fn(*const c_void, u32, *mut c_void) -> u32;

#[repr(C)]
struct DeviceNotifySubscribeParameters {
    callback: Option<DeviceNotifyCallbackRoutine>,
    context: *const c_void,
}

type FnPowerRegisterSuspendResumeNotification =
    unsafe extern "system" fn(u32, *const c_void, *mut *mut c_void) -> u32;
type FnPowerUnregisterSuspendResumeNotification = unsafe extern "system" fn(*mut c_void) -> u32;

struct PowerNotificationContext {
    tx: mpsc::Sender<SystemPowerEvent>,
}

/// Subscribes to Windows suspend/resume notifications (covering S3/S4 and Modern Standby S0ix)
/// via `powrprof.dll!PowerRegisterSuspendResumeNotification`.
pub struct PowerWatcher {
    module: HMODULE,
    unregister_fn: FnPowerUnregisterSuspendResumeNotification,
    reg_handle: *mut c_void,
    ctx_ptr: *mut PowerNotificationContext,
}

// `PowerNotificationContext` only contains a `tokio::sync::mpsc::Sender` (Send + Sync), and
// `reg_handle` is a process-wide opaque registration handle unregistered before freeing `ctx_ptr`.
unsafe impl Send for PowerWatcher {}
unsafe impl Sync for PowerWatcher {}

impl PowerWatcher {
    /// Registers the power notification callback and forwards events into `tx`.
    pub fn start_into(tx: mpsc::Sender<SystemPowerEvent>) -> Result<Self> {
        let dll_name: Vec<u16> = "powrprof.dll\0".encode_utf16().collect();
        let module = unsafe { LoadLibraryW(dll_name.as_ptr()) };
        if module.is_null() {
            return Err(anyhow!(
                "Failed loading powrprof.dll (win32 error {})",
                unsafe { GetLastError() }
            ));
        }

        let register_proc =
            unsafe { GetProcAddress(module, c"PowerRegisterSuspendResumeNotification".as_ptr().cast()) };
        let unregister_proc = unsafe {
            GetProcAddress(
                module,
                c"PowerUnregisterSuspendResumeNotification".as_ptr().cast(),
            )
        };
        let (Some(register_proc), Some(unregister_proc)) = (register_proc, unregister_proc) else {
            unsafe {
                FreeLibrary(module);
            }
            return Err(anyhow!(
                "powrprof.dll missing PowerRegisterSuspendResumeNotification exports"
            ));
        };

        let register_fn: FnPowerRegisterSuspendResumeNotification =
            unsafe { std::mem::transmute(register_proc) };
        let unregister_fn: FnPowerUnregisterSuspendResumeNotification =
            unsafe { std::mem::transmute(unregister_proc) };

        let ctx_ptr = Box::into_raw(Box::new(PowerNotificationContext { tx }));
        let params = DeviceNotifySubscribeParameters {
            callback: Some(power_suspend_resume_callback),
            context: ctx_ptr as *const c_void,
        };
        let mut reg_handle: *mut c_void = ptr::null_mut();
        let err = unsafe {
            register_fn(
                DEVICE_NOTIFY_CALLBACK,
                (&params as *const DeviceNotifySubscribeParameters).cast(),
                &mut reg_handle,
            )
        };
        if err != ERROR_SUCCESS || reg_handle.is_null() {
            unsafe {
                drop(Box::from_raw(ctx_ptr));
                FreeLibrary(module);
            }
            return Err(anyhow!(
                "PowerRegisterSuspendResumeNotification failed (win32 error {})",
                err
            ));
        }

        Ok(Self {
            module,
            unregister_fn,
            reg_handle,
            ctx_ptr,
        })
    }

    /// Registers a new [`PowerWatcher`] and returns an event receiver channel.
    pub fn start() -> Result<(Self, mpsc::Receiver<SystemPowerEvent>)> {
        let (tx, rx) = mpsc::channel(DEFAULT_POWER_CHANNEL_CAPACITY);
        let watcher = Self::start_into(tx)?;
        Ok((watcher, rx))
    }
}

/// Unregisters the power notification handle and releases associated resources.
///
/// When unregistration fails, Windows may still invoke the registered callback asynchronously,
/// so the context allocation and module reference are intentionally retained to prevent UAF.
unsafe fn cleanup_power_watcher_resources(
    reg_handle: &mut *mut c_void,
    unregister_fn: FnPowerUnregisterSuspendResumeNotification,
    ctx_ptr: &mut *mut PowerNotificationContext,
    module: &mut HMODULE,
    free_module_fn: impl FnOnce(HMODULE),
) {
    if !reg_handle.is_null() {
        let err = unsafe { unregister_fn(*reg_handle) };
        *reg_handle = ptr::null_mut();
        if err != ERROR_SUCCESS {
            error!(
                "PowerUnregisterSuspendResumeNotification failed (win32 error {}); retaining callback context and module reference",
                err
            );
            return;
        }
    }
    if !ctx_ptr.is_null() {
        unsafe {
            drop(Box::from_raw(*ctx_ptr));
        }
        *ctx_ptr = ptr::null_mut();
    }
    if !module.is_null() {
        let handle = *module;
        *module = ptr::null_mut();
        free_module_fn(handle);
    }
}

impl Drop for PowerWatcher {
    fn drop(&mut self) {
        unsafe {
            cleanup_power_watcher_resources(
                &mut self.reg_handle,
                self.unregister_fn,
                &mut self.ctx_ptr,
                &mut self.module,
                |handle| {
                    FreeLibrary(handle);
                },
            );
        }
    }
}

unsafe extern "system" fn power_suspend_resume_callback(
    context: *const c_void,
    event_type: u32,
    _setting: *mut c_void,
) -> u32 {
    if !context.is_null() {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Some(ev) = map_pbt_event_type(event_type) {
                let ctx = &*(context as *const PowerNotificationContext);
                let _ = ctx.tx.try_send(ev);
            }
        }));
    }
    ERROR_SUCCESS
}

/// Coalesces Windows suspend/resume bursts and invokes `on_resume` with debouncing and cooldown,
/// notifying `on_suspend` whenever a new suspend boundary begins.
pub async fn run_power_resume_worker_loop_with_suspend<S, F, Fut>(
    mut power_rx: mpsc::Receiver<SystemPowerEvent>,
    mut on_suspend: S,
    mut on_resume: F,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    debounce: Duration,
    cooldown: Duration,
) where
    S: FnMut(),
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
{
    let mut last_recovery_at: Option<tokio::time::Instant> = None;
    let mut pending_resume_deadline: Option<tokio::time::Instant> = None;
    let mut recovered_this_cycle = false;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let timer_fut = async {
            match pending_resume_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            maybe_ev = power_rx.recv() => {
                match maybe_ev {
                    None => break,
                    Some(SystemPowerEvent::Suspend) => {
                        info!("System power suspend detected");
                        on_suspend();
                        last_recovery_at = None;
                        pending_resume_deadline = None;
                        recovered_this_cycle = false;
                    }
                    Some(
                        ev @ (SystemPowerEvent::ResumeAutomatic
                        | SystemPowerEvent::ResumeSuspend
                        | SystemPowerEvent::ResumeCritical),
                    ) => {
                        let is_user_resume_after_auto =
                            matches!(ev, SystemPowerEvent::ResumeSuspend) && recovered_this_cycle;
                        let within_cooldown = last_recovery_at
                            .is_some_and(|t| t.elapsed() < cooldown);
                        if is_user_resume_after_auto {
                            debug!("Ignoring delayed PBT_APMRESUMESUSPEND within already-recovered wake cycle");
                        } else if within_cooldown && pending_resume_deadline.is_none() {
                            debug!("Ignoring duplicate system resume notification within cooldown");
                        } else if pending_resume_deadline.is_none() {
                            pending_resume_deadline = Some(tokio::time::Instant::now() + debounce);
                        }
                    }
                }
            }
            _ = timer_fut, if pending_resume_deadline.is_some() => {
                pending_resume_deadline = None;
                if *shutdown_rx.borrow() {
                    break;
                }
                last_recovery_at = Some(tokio::time::Instant::now());
                recovered_this_cycle = true;
                on_resume().await;

                // Drain notifications queued while `on_resume` was running.
                // Duplicate resume events without a new `Suspend` are absorbed; if a fresh
                // `Suspend` occurred in the meantime, clear cooldown/cycle and re-arm on trailing resume.
                let mut channel_closed = false;
                let mut saw_suspend_while_running = false;
                loop {
                    match power_rx.try_recv() {
                        Ok(SystemPowerEvent::Suspend) => {
                            info!("System power suspend detected during resume recovery");
                            on_suspend();
                            last_recovery_at = None;
                            pending_resume_deadline = None;
                            recovered_this_cycle = false;
                            saw_suspend_while_running = true;
                        }
                        Ok(
                            SystemPowerEvent::ResumeAutomatic
                            | SystemPowerEvent::ResumeSuspend
                            | SystemPowerEvent::ResumeCritical,
                        ) => {
                            if saw_suspend_while_running && pending_resume_deadline.is_none() {
                                pending_resume_deadline =
                                    Some(tokio::time::Instant::now() + debounce);
                            }
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            channel_closed = true;
                            break;
                        }
                    }
                }
                if channel_closed {
                    break;
                }
            }
        }
    }
}

/// Coalesces Windows suspend/resume bursts and invokes `on_resume` with debouncing and cooldown.
pub async fn run_power_resume_worker_loop<F, Fut>(
    power_rx: mpsc::Receiver<SystemPowerEvent>,
    on_resume: F,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    debounce: Duration,
    cooldown: Duration,
) where
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
{
    run_power_resume_worker_loop_with_suspend(
        power_rx,
        || {},
        on_resume,
        shutdown_rx,
        debounce,
        cooldown,
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn map_pbt_event_type_maps_suspend_and_resume_codes_only() {
        assert_eq!(map_pbt_event_type(PBT_APMSUSPEND), Some(SystemPowerEvent::Suspend));
        assert_eq!(
            map_pbt_event_type(PBT_APMRESUMEAUTOMATIC),
            Some(SystemPowerEvent::ResumeAutomatic)
        );
        assert_eq!(
            map_pbt_event_type(PBT_APMRESUMESUSPEND),
            Some(SystemPowerEvent::ResumeSuspend)
        );
        assert_eq!(
            map_pbt_event_type(PBT_APMRESUMECRITICAL),
            Some(SystemPowerEvent::ResumeCritical)
        );
        // Unrelated power broadcast codes (e.g. PBT_APMPOWERSTATUSCHANGE = 0x000A, PBT_POWERSETTINGCHANGE = 0x8013)
        assert_eq!(map_pbt_event_type(0x000A), None);
        assert_eq!(map_pbt_event_type(0x8013), None);
        assert_eq!(map_pbt_event_type(0), None);
    }

    #[test]
    fn drop_cleanup_retains_context_and_module_when_unregister_fails() {
        unsafe extern "system" fn unregister_fail(_handle: *mut c_void) -> u32 {
            5 // ERROR_ACCESS_DENIED
        }
        unsafe extern "system" fn unregister_ok(_handle: *mut c_void) -> u32 {
            ERROR_SUCCESS
        }

        let (tx, _rx) = mpsc::channel(4);
        let mut reg_handle: *mut c_void = 0x1234usize as *mut c_void;
        let mut ctx_ptr = Box::into_raw(Box::new(PowerNotificationContext { tx }));
        let mut module: HMODULE = 0x5678usize as HMODULE;
        let mut freed = false;

        unsafe {
            cleanup_power_watcher_resources(
                &mut reg_handle,
                unregister_fail,
                &mut ctx_ptr,
                &mut module,
                |_| {
                    freed = true;
                },
            );
        }

        assert!(reg_handle.is_null(), "registration handle should be cleared");
        assert!(
            !ctx_ptr.is_null(),
            "context must be retained when unregister fails to prevent UAF"
        );
        assert!(
            !module.is_null(),
            "module handle must be retained when unregister fails to prevent UAF"
        );
        assert!(!freed, "FreeLibrary must not be called when unregister fails");

        // Now verify normal cleanup frees both when unregister succeeds
        reg_handle = 0x1234usize as *mut c_void;
        unsafe {
            cleanup_power_watcher_resources(
                &mut reg_handle,
                unregister_ok,
                &mut ctx_ptr,
                &mut module,
                |_| {
                    freed = true;
                },
            );
        }
        assert!(ctx_ptr.is_null());
        assert!(module.is_null());
        assert!(freed);
    }

    #[tokio::test]
    async fn worker_coalesces_duplicate_resume_burst_into_single_recovery() {
        let (tx, rx) = mpsc::channel(16);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);

        let handle = tokio::spawn(run_power_resume_worker_loop(
            rx,
            move || {
                let c = Arc::clone(&calls_clone);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                }
            },
            shutdown_rx,
            Duration::from_millis(60),
            Duration::from_secs(5),
        ));

        tx.send(SystemPowerEvent::ResumeAutomatic).await.unwrap();
        tx.send(SystemPowerEvent::ResumeSuspend).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        tx.send(SystemPowerEvent::ResumeCritical).await.unwrap();

        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let _ = shutdown_tx.send(true);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn worker_deduplicates_late_resume_within_cooldown_and_resets_cooldown_on_suspend() {
        let (tx, rx) = mpsc::channel(16);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);

        let handle = tokio::spawn(run_power_resume_worker_loop(
            rx,
            move || {
                let c = Arc::clone(&calls_clone);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                }
            },
            shutdown_rx,
            Duration::from_millis(40),
            Duration::from_secs(5),
        ));

        tx.send(SystemPowerEvent::ResumeAutomatic).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Late Resume within 5s cooldown must be deduplicated
        tx.send(SystemPowerEvent::ResumeAutomatic).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Suspend clears cooldown so the next Resume triggers a new recovery
        tx.send(SystemPowerEvent::Suspend).await.unwrap();
        tx.send(SystemPowerEvent::ResumeAutomatic).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        let _ = shutdown_tx.send(true);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn worker_ignores_delayed_resume_suspend_after_cooldown_within_same_wake_cycle() {
        let (tx, rx) = mpsc::channel(16);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);

        let handle = tokio::spawn(run_power_resume_worker_loop(
            rx,
            move || {
                let c = Arc::clone(&calls_clone);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                }
            },
            shutdown_rx,
            Duration::from_millis(20),
            Duration::from_millis(40),
        ));

        tx.send(SystemPowerEvent::ResumeAutomatic).await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Even after cooldown (40ms) elapses, a delayed PBT_APMRESUMESUSPEND without a new
        // Suspend must not trigger a second recovery in the same wake cycle.
        tx.send(SystemPowerEvent::ResumeSuspend).await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Once a new Suspend occurs, ResumeSuspend in the next cycle triggers recovery again.
        tx.send(SystemPowerEvent::Suspend).await.unwrap();
        tx.send(SystemPowerEvent::ResumeSuspend).await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        let _ = shutdown_tx.send(true);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn worker_cancels_pending_resume_when_suspend_arrives_before_debounce() {
        let (tx, rx) = mpsc::channel(16);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_clone = Arc::clone(&calls);

        let handle = tokio::spawn(run_power_resume_worker_loop(
            rx,
            move || {
                let c = Arc::clone(&calls_clone);
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                }
            },
            shutdown_rx,
            Duration::from_millis(80),
            Duration::from_secs(5),
        ));

        tx.send(SystemPowerEvent::ResumeAutomatic).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        tx.send(SystemPowerEvent::Suspend).await.unwrap();

        tokio::time::sleep(Duration::from_millis(130)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let _ = shutdown_tx.send(true);
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn worker_exits_cleanly_on_shutdown() {
        let (_tx, rx) = mpsc::channel(4);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handle = tokio::spawn(run_power_resume_worker_loop(
            rx,
            || async {},
            shutdown_rx,
            Duration::from_millis(50),
            Duration::from_secs(5),
        ));

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), handle)
            .await
            .expect("worker should exit promptly on shutdown")
            .unwrap();
    }
}
