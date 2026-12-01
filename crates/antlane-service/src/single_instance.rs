use anyhow::{anyhow, Result};
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE,
};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::System::Threading::CreateMutexW;

const SERVICE_MUTEX_NAME: &str = r"Global\AntlaneServiceSingleInstance";
pub const FILE_MUTATION_MUTEX_NAME: &str = r"Global\AntlaneFileMutationLock";
const MUTEX_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)";

fn acquire_named_mutex(mutex_name: &str, use_sddl: bool, contention_msg: &str) -> Result<isize> {
    let wide_name: Vec<u16> = mutex_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 0,
    };

    let sa_ptr = if use_sddl {
        let wide_sddl: Vec<u16> = MUTEX_SDDL
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(anyhow!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {err}"
            ));
        }
        sa.lpSecurityDescriptor = sd;
        &mut sa as *mut SECURITY_ATTRIBUTES
    } else {
        std::ptr::null_mut()
    };

    let handle = unsafe { CreateMutexW(sa_ptr, 0, wide_name.as_ptr()) };
    let last_err = unsafe { GetLastError() };

    if !sd.is_null() {
        unsafe {
            LocalFree(sd);
        }
    }

    if handle.is_null() {
        if last_err == ERROR_ACCESS_DENIED {
            return Err(anyhow!("{contention_msg}"));
        }
        return Err(anyhow!(
            "CreateMutexW({mutex_name}) failed with Win32 error {last_err}"
        ));
    }

    if last_err == ERROR_ALREADY_EXISTS {
        unsafe {
            CloseHandle(handle);
        }
        return Err(anyhow!("{contention_msg}"));
    }

    Ok(handle as isize)
}

pub struct ServiceInstanceGuard {
    mutex_raw: isize,
}

impl ServiceInstanceGuard {
    pub fn try_acquire() -> Result<Self> {
        Self::try_acquire_with_name(SERVICE_MUTEX_NAME, true)
    }

    pub fn try_acquire_with_retry(attempts: usize, delay: Duration) -> Result<Self> {
        let total = attempts.max(1);
        for idx in 0..total {
            match Self::try_acquire() {
                Ok(guard) => return Ok(guard),
                Err(err) if idx + 1 < total => {
                    let _ = err;
                    std::thread::sleep(delay);
                }
                Err(err) => return Err(err),
            }
        }
        unreachable!()
    }

    fn try_acquire_with_name(mutex_name: &str, use_sddl: bool) -> Result<Self> {
        let mutex_raw = acquire_named_mutex(
            mutex_name,
            use_sddl,
            "Another Antlane service/daemon instance is already running",
        )?;
        Ok(Self { mutex_raw })
    }
}

impl Drop for ServiceInstanceGuard {
    fn drop(&mut self) {
        if self.mutex_raw != 0 {
            unsafe {
                CloseHandle(self.mutex_raw as HANDLE);
            }
            self.mutex_raw = 0;
        }
    }
}

/// Cross-process mutex guard coordinating installer, uninstaller, and in-app `apply-update`.
pub struct FileMutationGuard {
    mutex_raw: isize,
}

impl FileMutationGuard {
    pub fn try_acquire() -> Result<Self> {
        Self::try_acquire_with_name(FILE_MUTATION_MUTEX_NAME, true)
    }

    fn try_acquire_with_name(mutex_name: &str, use_sddl: bool) -> Result<Self> {
        let mutex_raw = acquire_named_mutex(
            mutex_name,
            use_sddl,
            "Another Antlane installation, uninstallation, or update is already in progress; please wait and retry.",
        )?;
        Ok(Self { mutex_raw })
    }
}

impl Drop for FileMutationGuard {
    fn drop(&mut self) {
        if self.mutex_raw != 0 {
            unsafe {
                CloseHandle(self.mutex_raw as HANDLE);
            }
            self.mutex_raw = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn service_single_instance_blocks_second_acquire_until_dropped() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let mutex_name = format!(
            r"Local\AntlaneServiceTestMutex_{}_{}",
            std::process::id(),
            nonce
        );

        let guard1 = ServiceInstanceGuard::try_acquire_with_name(&mutex_name, false)
            .expect("first acquire should succeed");
        let second = ServiceInstanceGuard::try_acquire_with_name(&mutex_name, false);
        assert!(second.is_err(), "second acquire should fail while guard1 is held");

        drop(guard1);

        let guard3 = ServiceInstanceGuard::try_acquire_with_name(&mutex_name, false)
            .expect("acquire after drop should succeed");
        drop(guard3);
    }

    #[test]
    fn file_mutation_guard_blocks_second_acquire_until_dropped() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let mutex_name = format!(
            r"Local\AntlaneFileMutationTestMutex_{}_{}",
            std::process::id(),
            nonce
        );

        let guard1 = FileMutationGuard::try_acquire_with_name(&mutex_name, false)
            .expect("first acquire should succeed");
        let second = FileMutationGuard::try_acquire_with_name(&mutex_name, false);
        assert!(second.is_err(), "second acquire should fail while guard1 is held");

        drop(guard1);

        let guard3 = FileMutationGuard::try_acquire_with_name(&mutex_name, false)
            .expect("acquire after drop should succeed");
        drop(guard3);
    }
}
