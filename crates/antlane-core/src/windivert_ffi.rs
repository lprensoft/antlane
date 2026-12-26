use anyhow::{anyhow, Context, Result};
use sha2::{Digest, Sha256};
use std::ffi::{c_char, c_void, CStr, CString};

const WINDIVERT_DLL_SHA256: &str =
    "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2";
#[cfg_attr(test, allow(dead_code))]
const WINDIVERT64_SYS_SHA256: &str =
    "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2";
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, HMODULE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
    LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
};

pub const WINDIVERT_MTU_MAX: usize = 40 + 0xFFFF;
pub const WINDIVERT_BATCH_MAX: usize = 0xFF;

pub const WINDIVERT_LAYER_NETWORK: u32 = 0;
pub const WINDIVERT_LAYER_NETWORK_FORWARD: u32 = 1;
pub const WINDIVERT_LAYER_FLOW: u32 = 2;
pub const WINDIVERT_LAYER_SOCKET: u32 = 3;
pub const WINDIVERT_LAYER_REFLECT: u32 = 4;

pub const WINDIVERT_EVENT_NETWORK_PACKET: u8 = 0;
pub const WINDIVERT_EVENT_FLOW_ESTABLISHED: u8 = 1;
pub const WINDIVERT_EVENT_FLOW_DELETED: u8 = 2;
pub const WINDIVERT_EVENT_SOCKET_BIND: u8 = 3;
pub const WINDIVERT_EVENT_SOCKET_CONNECT: u8 = 4;
pub const WINDIVERT_EVENT_SOCKET_LISTEN: u8 = 5;
pub const WINDIVERT_EVENT_SOCKET_ACCEPT: u8 = 6;
pub const WINDIVERT_EVENT_SOCKET_CLOSE: u8 = 7;

pub const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
pub const WINDIVERT_FLAG_DROP: u64 = 0x0002;
pub const WINDIVERT_FLAG_RECV_ONLY: u64 = 0x0004;
pub const WINDIVERT_FLAG_SEND_ONLY: u64 = 0x0008;
pub const WINDIVERT_FLAG_NO_INSTALL: u64 = 0x0010;
pub const WINDIVERT_FLAG_FRAGMENTS: u64 = 0x0020;

pub const WINDIVERT_SHUTDOWN_RECV: u32 = 0x1;
pub const WINDIVERT_SHUTDOWN_SEND: u32 = 0x2;
pub const WINDIVERT_SHUTDOWN_BOTH: u32 = 0x3;

pub const WINDIVERT_PARAM_QUEUE_LENGTH: u32 = 0;
pub const WINDIVERT_PARAM_QUEUE_TIME: u32 = 1;
pub const WINDIVERT_PARAM_QUEUE_SIZE: u32 = 2;

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct WinDivertDataNetwork {
    pub if_idx: u32,
    pub sub_if_idx: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct WinDivertDataFlow {
    pub endpoint_id: u64,
    pub parent_endpoint_id: u64,
    pub process_id: u32,
    pub local_addr: [u32; 4],
    pub remote_addr: [u32; 4],
    pub local_port: u16,
    pub remote_port: u16,
    pub protocol: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct WinDivertDataSocket {
    pub endpoint_id: u64,
    pub parent_endpoint_id: u64,
    pub process_id: u32,
    pub local_addr: [u32; 4],
    pub remote_addr: [u32; 4],
    pub local_port: u16,
    pub remote_port: u16,
    pub protocol: u8,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union WinDivertAddressData {
    pub network: WinDivertDataNetwork,
    pub flow: WinDivertDataFlow,
    pub socket: WinDivertDataSocket,
    pub reserved3: [u8; 64],
}

impl Default for WinDivertAddressData {
    fn default() -> Self {
        Self { reserved3: [0u8; 64] }
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    pub bitfield: u32,
    pub reserved2: u32,
    pub data: WinDivertAddressData,
}

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self {
            timestamp: 0,
            bitfield: 0,
            reserved2: 0,
            data: WinDivertAddressData::default(),
        }
    }
}

const _: () = {
    assert!(std::mem::size_of::<WinDivertDataFlow>() == 64);
    assert!(std::mem::size_of::<WinDivertDataSocket>() == 64);
    assert!(std::mem::size_of::<WinDivertAddress>() == 80);
    assert!(std::mem::align_of::<WinDivertAddress>() == 8);
};

impl WinDivertAddress {
    #[inline]
    pub fn layer(&self) -> u8 {
        (self.bitfield & 0xFF) as u8
    }

    #[inline]
    pub fn event(&self) -> u8 {
        ((self.bitfield >> 8) & 0xFF) as u8
    }

    #[inline]
    pub fn sniffed(&self) -> bool {
        ((self.bitfield >> 16) & 1) != 0
    }

    #[inline]
    pub fn outbound(&self) -> bool {
        ((self.bitfield >> 17) & 1) != 0
    }

    #[inline]
    pub fn set_outbound(&mut self, val: bool) {
        if val {
            self.bitfield |= 1 << 17;
        } else {
            self.bitfield &= !(1 << 17);
        }
    }

    #[inline]
    pub fn loopback(&self) -> bool {
        ((self.bitfield >> 18) & 1) != 0
    }

    #[inline]
    pub fn impostor(&self) -> bool {
        ((self.bitfield >> 19) & 1) != 0
    }

    #[inline]
    pub fn set_impostor(&mut self, val: bool) {
        if val {
            self.bitfield |= 1 << 19;
        } else {
            self.bitfield &= !(1 << 19);
        }
    }

    #[inline]
    pub fn ipv6(&self) -> bool {
        ((self.bitfield >> 20) & 1) != 0
    }

    #[inline]
    pub fn set_ip_checksum(&mut self, val: bool) {
        if val {
            self.bitfield |= 1 << 21;
        } else {
            self.bitfield &= !(1 << 21);
        }
    }

    #[inline]
    pub fn set_tcp_checksum(&mut self, val: bool) {
        if val {
            self.bitfield |= 1 << 22;
        } else {
            self.bitfield &= !(1 << 22);
        }
    }

    #[inline]
    pub fn set_udp_checksum(&mut self, val: bool) {
        if val {
            self.bitfield |= 1 << 23;
        } else {
            self.bitfield &= !(1 << 23);
        }
    }

    #[inline]
    pub fn flow(&self) -> &WinDivertDataFlow {
        unsafe { &self.data.flow }
    }

    #[inline]
    pub fn socket(&self) -> &WinDivertDataSocket {
        unsafe { &self.data.socket }
    }

    #[inline]
    pub fn network(&self) -> &WinDivertDataNetwork {
        unsafe { &self.data.network }
    }

    #[inline]
    pub fn network_mut(&mut self) -> &mut WinDivertDataNetwork {
        unsafe { &mut self.data.network }
    }
}

/// Convert WinDivert host-byte-order `UINT32[4]` address (as returned in `WINDIVERT_DATA_SOCKET`
/// and `WINDIVERT_DATA_FLOW`) into a standard `IpAddr`.
///
/// In WinDivert, host-order IPv6 addresses store words in little-endian word order from least
/// significant (`words[0]`) to most significant (`words[3]`), so IPv4-mapped `::ffff:a.b.c.d`
/// has `words[0] = u32::from(Ipv4Addr)`, `words[1] = 0x0000FFFF`, `words[2] = 0`, `words[3] = 0`.
pub fn host_u32x4_to_ip(words: [u32; 4], is_ipv6: bool) -> IpAddr {
    if !is_ipv6 || (words[3] == 0 && words[2] == 0 && words[1] == 0x0000_FFFF) {
        return IpAddr::V4(Ipv4Addr::from(words[0]));
    }
    let mut bytes = [0u8; 16];
    // words[3] is the most significant 32-bit segment (prefix), words[0] is least significant.
    bytes[0..4].copy_from_slice(&words[3].to_be_bytes());
    bytes[4..8].copy_from_slice(&words[2].to_be_bytes());
    bytes[8..12].copy_from_slice(&words[1].to_be_bytes());
    bytes[12..16].copy_from_slice(&words[0].to_be_bytes());
    let v6 = Ipv6Addr::from(bytes);
    if let Some(v4) = v6.to_ipv4_mapped() {
        IpAddr::V4(v4)
    } else {
        IpAddr::V6(v6)
    }
}

type FnWinDivertOpen = unsafe extern "system" fn(*const c_char, u32, i16, u64) -> *mut c_void;
type FnWinDivertRecv =
    unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut u32, *mut WinDivertAddress) -> i32;
type FnWinDivertRecvEx = unsafe extern "system" fn(
    *mut c_void,
    *mut c_void,
    u32,
    *mut u32,
    u64,
    *mut WinDivertAddress,
    *mut u32,
    *mut c_void,
) -> i32;
type FnWinDivertSend =
    unsafe extern "system" fn(*mut c_void, *const c_void, u32, *mut u32, *const WinDivertAddress) -> i32;
type FnWinDivertSendEx = unsafe extern "system" fn(
    *mut c_void,
    *const c_void,
    u32,
    *mut u32,
    u64,
    *const WinDivertAddress,
    u32,
    *mut c_void,
) -> i32;
type FnWinDivertShutdown = unsafe extern "system" fn(*mut c_void, u32) -> i32;
type FnWinDivertClose = unsafe extern "system" fn(*mut c_void) -> i32;
type FnWinDivertSetParam = unsafe extern "system" fn(*mut c_void, u32, u64) -> i32;
type FnWinDivertHelperCalcChecksums =
    unsafe extern "system" fn(*mut c_void, u32, *mut WinDivertAddress, u64) -> i32;
type FnWinDivertHelperParseIPv6Address =
    unsafe extern "system" fn(*const c_char, *mut u32) -> i32;
type FnWinDivertHelperFormatIPv6Address =
    unsafe extern "system" fn(*const u32, *mut c_char, u32) -> i32;
type FnWinDivertHelperCompileFilter = unsafe extern "system" fn(
    *const c_char,
    u32,
    *mut c_char,
    u32,
    *mut *const c_char,
    *mut u32,
) -> i32;

pub struct WinDivertApi {
    module: HMODULE,
    loaded_path: PathBuf,
    open_fn: FnWinDivertOpen,
    recv_fn: FnWinDivertRecv,
    recv_ex_fn: FnWinDivertRecvEx,
    send_fn: FnWinDivertSend,
    send_ex_fn: FnWinDivertSendEx,
    shutdown_fn: FnWinDivertShutdown,
    close_fn: FnWinDivertClose,
    set_param_fn: FnWinDivertSetParam,
    calc_checksums_fn: FnWinDivertHelperCalcChecksums,
    parse_ipv6_fn: FnWinDivertHelperParseIPv6Address,
    format_ipv6_fn: FnWinDivertHelperFormatIPv6Address,
    compile_filter_fn: FnWinDivertHelperCompileFilter,
}

unsafe impl Send for WinDivertApi {}
unsafe impl Sync for WinDivertApi {}

impl Drop for WinDivertApi {
    fn drop(&mut self) {
        if !self.module.is_null() {
            unsafe {
                FreeLibrary(self.module);
            }
        }
    }
}

/// Returns `true` only for transient Win32 errors caused by an in-flight kernel driver unload or
/// sharing race (`ERROR_SHARING_VIOLATION`, `ERROR_SERVICE_DISABLED`,
/// `ERROR_SERVICE_MARKED_FOR_DELETE`), deliberately excluding policy/resource blocks such as
/// `1450`, `5`, `577`, and `1275` so antivirus interception prompts are never spammed by retries.
pub fn is_transient_windivert_open_error(err: u32) -> bool {
    matches!(err, 32 | 1058 | 1072)
}

impl WinDivertApi {
    pub fn load() -> Result<Arc<Self>> {
        let candidates = Self::candidate_dll_paths();
        let mut last_err = None;
        for path in candidates {
            if !path.exists() {
                continue;
            }
            match Self::load_from_path(&path) {
                Ok(api) => return Ok(Arc::new(api)),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            anyhow!("WinDivert.dll not found next to executable (never loaded from CWD or PATH)")
        }))
    }

    pub fn candidate_dll_paths() -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                out.push(dir.join("WinDivert.dll"));
            }
        }
        #[cfg(test)]
        {
            let manifest_candidate = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("runtime")
                .join("windivert")
                .join("x64")
                .join("WinDivert.dll");
            out.push(manifest_candidate);
        }
        out
    }

    pub fn load_from_path(path: &Path) -> Result<Self> {
        verify_file_sha256(path, WINDIVERT_DLL_SHA256)?;
        #[cfg(not(test))]
        {
            let sys_path = path
                .parent()
                .map(|p| p.join("WinDivert64.sys"))
                .ok_or_else(|| anyhow!("Missing WinDivert.dll parent directory"))?;
            if !sys_path.exists() {
                return Err(anyhow!(
                    "Missing sibling WinDivert64.sys at {}",
                    sys_path.display()
                ));
            }
            verify_file_sha256(&sys_path, WINDIVERT64_SYS_SHA256)?;
        }

        let wide: Vec<u16> = path
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let flags = if path.is_absolute() {
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
        } else {
            LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
        };

        let module = unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), flags) };
        if module.is_null() {
            let err = unsafe { GetLastError() };
            return Err(anyhow!(
                "LoadLibraryExW failed for {} (win32 error {})",
                path.display(),
                err
            ));
        }

        unsafe {
            let open_fn: FnWinDivertOpen = load_proc(module, b"WinDivertOpen\0")?;
            let recv_fn: FnWinDivertRecv = load_proc(module, b"WinDivertRecv\0")?;
            let recv_ex_fn: FnWinDivertRecvEx = load_proc(module, b"WinDivertRecvEx\0")?;
            let send_fn: FnWinDivertSend = load_proc(module, b"WinDivertSend\0")?;
            let send_ex_fn: FnWinDivertSendEx = load_proc(module, b"WinDivertSendEx\0")?;
            let shutdown_fn: FnWinDivertShutdown = load_proc(module, b"WinDivertShutdown\0")?;
            let close_fn: FnWinDivertClose = load_proc(module, b"WinDivertClose\0")?;
            let set_param_fn: FnWinDivertSetParam = load_proc(module, b"WinDivertSetParam\0")?;
            let calc_checksums_fn: FnWinDivertHelperCalcChecksums =
                load_proc(module, b"WinDivertHelperCalcChecksums\0")?;
            let parse_ipv6_fn: FnWinDivertHelperParseIPv6Address =
                load_proc(module, b"WinDivertHelperParseIPv6Address\0")?;
            let format_ipv6_fn: FnWinDivertHelperFormatIPv6Address =
                load_proc(module, b"WinDivertHelperFormatIPv6Address\0")?;
            let compile_filter_fn: FnWinDivertHelperCompileFilter =
                load_proc(module, b"WinDivertHelperCompileFilter\0")?;

            Ok(Self {
                module,
                loaded_path: path.to_path_buf(),
                open_fn,
                recv_fn,
                recv_ex_fn,
                send_fn,
                send_ex_fn,
                shutdown_fn,
                close_fn,
                set_param_fn,
                calc_checksums_fn,
                parse_ipv6_fn,
                format_ipv6_fn,
                compile_filter_fn,
            })
        }
    }

    pub fn loaded_path(&self) -> &Path {
        &self.loaded_path
    }

    pub fn open_with_win32_error(
        self: &Arc<Self>,
        filter: &str,
        layer: u32,
        priority: i16,
        flags: u64,
    ) -> std::result::Result<WinDivertHandle, (u32, anyhow::Error)> {
        let c_filter = CString::new(filter)
            .context("Invalid WinDivert filter string")
            .map_err(|e| (0, e))?;
        let raw = unsafe { (self.open_fn)(c_filter.as_ptr(), layer, priority, flags) };
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            let err = unsafe { GetLastError() };
            return Err((
                err,
                anyhow!(
                    "WinDivertOpen failed (layer={}, filter='{}', win32 error={})",
                    layer,
                    filter,
                    err
                ),
            ));
        }
        Ok(WinDivertHandle {
            api: Arc::clone(self),
            raw,
        })
    }

    pub fn open(
        self: &Arc<Self>,
        filter: &str,
        layer: u32,
        priority: i16,
        flags: u64,
    ) -> Result<WinDivertHandle> {
        self.open_with_win32_error(filter, layer, priority, flags)
            .map_err(|(_, e)| e)
    }

    pub fn calc_checksums(
        &self,
        packet: &mut [u8],
        addr: Option<&mut WinDivertAddress>,
        flags: u64,
    ) -> bool {
        let addr_ptr = match addr {
            Some(a) => a as *mut WinDivertAddress,
            None => std::ptr::null_mut(),
        };
        unsafe {
            (self.calc_checksums_fn)(
                packet.as_mut_ptr() as *mut c_void,
                packet.len() as u32,
                addr_ptr,
                flags,
            ) != 0
        }
    }

    pub fn parse_ipv6_host_words(&self, addr_str: &str) -> Result<[u32; 4]> {
        let c_str = CString::new(addr_str)?;
        let mut words = [0u32; 4];
        let ok = unsafe { (self.parse_ipv6_fn)(c_str.as_ptr(), words.as_mut_ptr()) };
        if ok == 0 {
            return Err(anyhow!("WinDivertHelperParseIPv6Address failed"));
        }
        Ok(words)
    }

    pub fn format_ipv6_host_words(&self, words: &[u32; 4]) -> Result<String> {
        let mut buf = [0u8; 64];
        let ok = unsafe {
            (self.format_ipv6_fn)(words.as_ptr(), buf.as_mut_ptr() as *mut c_char, buf.len() as u32)
        };
        if ok == 0 {
            return Err(anyhow!("WinDivertHelperFormatIPv6Address failed"));
        }
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        Ok(String::from_utf8_lossy(&buf[..end]).into_owned())
    }

    pub fn compile_filter(&self, filter: &str, layer: u32) -> Result<()> {
        let c_filter = CString::new(filter).context("Invalid WinDivert filter CString")?;
        let mut obj = vec![0i8; 4096];
        let mut err_str: *const c_char = std::ptr::null();
        let mut err_pos: u32 = 0;
        let ok = unsafe {
            (self.compile_filter_fn)(
                c_filter.as_ptr(),
                layer,
                obj.as_mut_ptr() as *mut c_char,
                obj.len() as u32,
                &mut err_str,
                &mut err_pos,
            )
        };
        if ok == 0 {
            let reason = if !err_str.is_null() {
                unsafe { CStr::from_ptr(err_str) }
                    .to_string_lossy()
                    .into_owned()
            } else {
                "unknown filter compile error".to_string()
            };
            return Err(anyhow!(
                "WinDivertHelperCompileFilter failed (layer={}, pos={}, err={}): '{}'",
                layer,
                err_pos,
                reason,
                filter
            ));
        }
        Ok(())
    }
}

fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<()> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("Failed reading {} for SHA-256 verification", path.display()))?;
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{:02x}", b);
    }
    if hex != expected_hex {
        return Err(anyhow!(
            "SHA-256 verification failed for {}: expected {}, got {}",
            path.display(),
            expected_hex,
            hex
        ));
    }
    Ok(())
}

unsafe fn load_proc<T>(module: HMODULE, name: &[u8]) -> Result<T> {
    let ptr = GetProcAddress(module, name.as_ptr());
    let Some(proc_fn) = ptr else {
        return Err(anyhow!(
            "Missing WinDivert export {}",
            String::from_utf8_lossy(&name[..name.len().saturating_sub(1)])
        ));
    };
    Ok(std::mem::transmute_copy(&proc_fn))
}

pub struct WinDivertHandle {
    api: Arc<WinDivertApi>,
    raw: *mut c_void,
}

unsafe impl Send for WinDivertHandle {}
unsafe impl Sync for WinDivertHandle {}

impl WinDivertHandle {
    pub fn set_param(&self, param: u32, value: u64) -> Result<()> {
        let ok = unsafe { (self.api.set_param_fn)(self.raw, param, value) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(anyhow!("WinDivertSetParam failed: win32 error {}", err));
        }
        Ok(())
    }

    pub fn recv(&self, buf: &mut [u8], addr: &mut WinDivertAddress) -> Result<usize> {
        let mut recv_len: u32 = 0;
        let ptr = if buf.is_empty() {
            std::ptr::null_mut()
        } else {
            buf.as_mut_ptr() as *mut c_void
        };
        let ok = unsafe {
            (self.api.recv_fn)(
                self.raw,
                ptr,
                buf.len() as u32,
                &mut recv_len,
                addr as *mut WinDivertAddress,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(anyhow!("WinDivertRecv failed: win32 error {}", err));
        }
        Ok(recv_len as usize)
    }

    /// Receives up to `addrs.len().min(WINDIVERT_BATCH_MAX)` packets in a single syscall.
    /// Returns `Ok((recv_bytes, addr_count))` or `Err(win32_error)`.
    pub fn recv_ex(
        &self,
        buf: &mut [u8],
        addrs: &mut [WinDivertAddress],
    ) -> std::result::Result<(usize, usize), u32> {
        let cap = addrs.len().min(WINDIVERT_BATCH_MAX);
        if cap == 0 {
            return Err(87); // ERROR_INVALID_PARAMETER
        }
        let addr_size = std::mem::size_of::<WinDivertAddress>();
        let mut recv_len: u32 = 0;
        let mut addr_len: u32 = (cap * addr_size) as u32;
        let buf_ptr = if buf.is_empty() {
            std::ptr::null_mut()
        } else {
            buf.as_mut_ptr() as *mut c_void
        };
        let ok = unsafe {
            (self.api.recv_ex_fn)(
                self.raw,
                buf_ptr,
                buf.len() as u32,
                &mut recv_len,
                0,
                addrs.as_mut_ptr(),
                &mut addr_len,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(unsafe { GetLastError() });
        }
        let addr_len_usize = addr_len as usize;
        let recv_len_usize = recv_len as usize;
        if addr_len_usize % addr_size != 0 || recv_len_usize > buf.len() {
            return Err(13); // ERROR_INVALID_DATA
        }
        let addr_count = addr_len_usize / addr_size;
        if addr_count > cap {
            return Err(13); // ERROR_INVALID_DATA
        }
        Ok((recv_len_usize, addr_count))
    }

    /// Receives up to `addrs.len().min(WINDIVERT_BATCH_MAX)` metadata events (SOCKET/FLOW layers).
    /// Returns `Ok(addr_count)` or `Err(win32_error)`.
    pub fn recv_addrs_ex(
        &self,
        addrs: &mut [WinDivertAddress],
    ) -> std::result::Result<usize, u32> {
        let cap = addrs.len().min(WINDIVERT_BATCH_MAX);
        if cap == 0 {
            return Err(87); // ERROR_INVALID_PARAMETER
        }
        let addr_size = std::mem::size_of::<WinDivertAddress>();
        let mut addr_len: u32 = (cap * addr_size) as u32;
        let ok = unsafe {
            (self.api.recv_ex_fn)(
                self.raw,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                0,
                addrs.as_mut_ptr(),
                &mut addr_len,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(unsafe { GetLastError() });
        }
        let addr_len_usize = addr_len as usize;
        if addr_len_usize % addr_size != 0 {
            return Err(13); // ERROR_INVALID_DATA
        }
        let addr_count = addr_len_usize / addr_size;
        if addr_count > cap {
            return Err(13); // ERROR_INVALID_DATA
        }
        Ok(addr_count)
    }

    pub fn send(&self, packet: &[u8], addr: &WinDivertAddress) -> Result<usize> {
        let mut send_len: u32 = 0;
        let ptr = if packet.is_empty() {
            std::ptr::null()
        } else {
            packet.as_ptr() as *const c_void
        };
        let ok = unsafe {
            (self.api.send_fn)(
                self.raw,
                ptr,
                packet.len() as u32,
                &mut send_len,
                addr as *const WinDivertAddress,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(anyhow!("WinDivertSend failed: win32 error {}", err));
        }
        Ok(send_len as usize)
    }

    /// Sends a contiguous batch of packets corresponding to `addrs` in a single syscall.
    /// Returns `Ok(sent_bytes)` or `Err(win32_error)`.
    pub fn send_ex(
        &self,
        packets: &[u8],
        addrs: &[WinDivertAddress],
    ) -> std::result::Result<usize, u32> {
        if addrs.is_empty() {
            return Ok(0);
        }
        if addrs.len() > WINDIVERT_BATCH_MAX || packets.is_empty() {
            return Err(87); // ERROR_INVALID_PARAMETER
        }
        let mut send_len: u32 = 0;
        let addr_len = (addrs.len() * std::mem::size_of::<WinDivertAddress>()) as u32;
        let ok = unsafe {
            (self.api.send_ex_fn)(
                self.raw,
                packets.as_ptr() as *const c_void,
                packets.len() as u32,
                &mut send_len,
                0,
                addrs.as_ptr(),
                addr_len,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(unsafe { GetLastError() });
        }
        Ok(send_len as usize)
    }

    pub fn shutdown_both(&self) {
        unsafe {
            (self.api.shutdown_fn)(self.raw, WINDIVERT_SHUTDOWN_BOTH);
        }
    }
}

impl Drop for WinDivertHandle {
    fn drop(&mut self) {
        if !self.raw.is_null() && self.raw != INVALID_HANDLE_VALUE {
            unsafe {
                (self.api.shutdown_fn)(self.raw, WINDIVERT_SHUTDOWN_BOTH);
                (self.api.close_fn)(self.raw);
            }
            self.raw = std::ptr::null_mut();
        }
    }
}

/// Splits a contiguous packet buffer returned by `WinDivertRecvEx` into `(offset, len)` ranges
/// corresponding to the `addr_count` entries written into `addrs`.
///
/// Returns `true` when all `addr_count` packets cleanly partition `buf`. On malformed framing,
/// `out` retains any valid prefix parsed before the bad boundary and `false` is returned.
pub fn split_windivert_packet_ranges(
    buf: &[u8],
    addr_count: usize,
    out: &mut Vec<(usize, usize)>,
) -> bool {
    out.clear();
    if addr_count == 0 {
        return buf.is_empty();
    }
    if buf.is_empty() {
        return false;
    }
    if addr_count == 1 {
        out.push((0, buf.len()));
        return true;
    }

    let mut offset = 0usize;
    for i in 0..addr_count {
        if offset >= buf.len() {
            return false;
        }
        if i + 1 == addr_count {
            out.push((offset, buf.len() - offset));
            offset = buf.len();
            break;
        }
        let version = buf[offset] >> 4;
        let pkt_len = match version {
            4 => {
                if offset + 20 > buf.len() {
                    return false;
                }
                let total_len = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize;
                if total_len < 20 || offset + total_len > buf.len() {
                    return false;
                }
                total_len
            }
            6 => {
                if offset + 40 > buf.len() {
                    return false;
                }
                let payload_len = u16::from_be_bytes([buf[offset + 4], buf[offset + 5]]) as usize;
                let total_len = 40 + payload_len;
                if offset + total_len > buf.len() {
                    return false;
                }
                total_len
            }
            _ => return false,
        };
        out.push((offset, pkt_len));
        offset += pkt_len;
    }
    offset == buf.len() && out.len() == addr_count
}

/// Pure-Rust RFC 1071 IPv4 + TCP/UDP checksum recalculation (usable in unit tests without WinDivert.dll).
pub fn recalc_ipv4_checksums_in_place(packet: &mut [u8]) -> bool {
    if packet.len() < 20 || (packet[0] >> 4) != 4 {
        return false;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || packet.len() < ihl {
        return false;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < ihl || packet.len() < total_len {
        return false;
    }
    let proto = packet[9];

    // IPv4 header checksum
    packet[10] = 0;
    packet[11] = 0;
    let ip_sum = internet_checksum(&packet[..ihl]);
    packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    let (ip_hdr, l4) = packet[..total_len].split_at_mut(ihl);
    match proto {
        6 if l4.len() >= 20 => {
            l4[16] = 0;
            l4[17] = 0;
            let sum = pseudo_header_checksum_v4(&ip_hdr[12..16], &ip_hdr[16..20], 6, l4);
            l4[16..18].copy_from_slice(&sum.to_be_bytes());
            true
        }
        17 if l4.len() >= 8 => {
            l4[6] = 0;
            l4[7] = 0;
            let mut sum = pseudo_header_checksum_v4(&ip_hdr[12..16], &ip_hdr[16..20], 17, l4);
            if sum == 0 {
                sum = 0xFFFF;
            }
            l4[6..8].copy_from_slice(&sum.to_be_bytes());
            true
        }
        _ => true,
    }
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = sum_words(data);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_header_checksum_v4(src: &[u8], dst: &[u8], proto: u8, l4: &[u8]) -> u16 {
    let mut sum = sum_words(src);
    sum += sum_words(dst);
    sum += proto as u32;
    sum += l4.len() as u32;
    sum += sum_words(l4);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn sum_words(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    sum
}

/// Pure-Rust RFC 8200 / RFC 1071 IPv6 TCP checksum recalculation (for injected packets & unit tests).
pub fn recalc_ipv6_tcp_checksum_in_place(packet: &mut [u8]) -> bool {
    if packet.len() < 60 || (packet[0] >> 4) != 6 || packet[6] != 6 {
        return false;
    }
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    if payload_len < 20 || packet.len() < 40 + payload_len {
        return false;
    }
    let (ip_hdr, tcp) = packet[..40 + payload_len].split_at_mut(40);
    tcp[16] = 0;
    tcp[17] = 0;
    let mut sum = sum_words(&ip_hdr[8..24]);
    sum += sum_words(&ip_hdr[24..40]);
    sum += 6u32;
    sum += tcp.len() as u32;
    sum += sum_words(tcp);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let csum = !(sum as u16);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_windivert_address_layout_and_bitfields() {
        assert_eq!(std::mem::size_of::<WinDivertAddress>(), 80);
        assert_eq!(std::mem::align_of::<WinDivertAddress>(), 8);
        let mut addr = WinDivertAddress::default();
        addr.set_outbound(true);
        assert!(addr.outbound());
        addr.set_outbound(false);
        assert!(!addr.outbound());
        addr.set_impostor(true);
        assert!(addr.impostor());
        addr.set_impostor(false);
        assert!(!addr.impostor());
    }

    #[test]
    fn verify_windivert_dll_ipv6_host_word_order_matches_host_u32x4_to_ip() {
        let Ok(api) = WinDivertApi::load() else {
            // Skip DLL test if WinDivert.dll wasn't extracted in this environment
            return;
        };
        let words_v4_mapped = api.parse_ipv6_host_words("::ffff:192.168.10.25").unwrap();
        assert_eq!(
            host_u32x4_to_ip(words_v4_mapped, true),
            IpAddr::V4(Ipv4Addr::new(192, 168, 10, 25))
        );
        let words_v6 = api.parse_ipv6_host_words("2001:4860:4860::8888").unwrap();
        assert_eq!(
            host_u32x4_to_ip(words_v6, true),
            IpAddr::V6("2001:4860:4860::8888".parse().unwrap())
        );
        assert_eq!(
            api.format_ipv6_host_words(&words_v6).unwrap(),
            "2001:4860:4860::8888"
        );
    }

    #[test]
    fn transient_windivert_open_error_matches_only_unload_and_sharing_races() {
        for transient in [32, 1058, 1072] {
            assert!(
                is_transient_windivert_open_error(transient),
                "expected win32 error {transient} to be transient"
            );
        }
        for non_transient in [0, 2, 5, 577, 1275, 1450, 1753] {
            assert!(
                !is_transient_windivert_open_error(non_transient),
                "expected win32 error {non_transient} NOT to be retried automatically"
            );
        }
    }

    #[test]
    fn split_windivert_packet_ranges_handles_mixed_and_malformed_batches() {
        let mut ranges = Vec::new();

        // Empty batch
        assert!(split_windivert_packet_ranges(&[], 0, &mut ranges));
        assert!(ranges.is_empty());
        assert!(!split_windivert_packet_ranges(&[1, 2], 0, &mut ranges));
        assert!(!split_windivert_packet_ranges(&[], 1, &mut ranges));

        // Single malformed/short packet preserves full slice unconditionally
        let short = [0x00u8, 0x01, 0x02];
        assert!(split_windivert_packet_ranges(&short, 1, &mut ranges));
        assert_eq!(ranges, vec![(0, 3)]);

        // Mixed IPv4 (40B) + IPv6 (60B) + IPv4 (28B)
        let mut buf = Vec::new();
        let mut v4_a = vec![0u8; 40];
        v4_a[0] = 0x45;
        v4_a[2..4].copy_from_slice(&40u16.to_be_bytes());
        let mut v6 = vec![0u8; 60];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&20u16.to_be_bytes());
        let mut v4_b = vec![0u8; 28];
        v4_b[0] = 0x45;
        v4_b[2..4].copy_from_slice(&28u16.to_be_bytes());
        buf.extend_from_slice(&v4_a);
        buf.extend_from_slice(&v6);
        buf.extend_from_slice(&v4_b);
        assert!(split_windivert_packet_ranges(&buf, 3, &mut ranges));
        assert_eq!(ranges, vec![(0, 40), (40, 60), (100, 28)]);

        // Large 64KB IPv4 packet + normal IPv4 packet
        let mut large_buf = Vec::new();
        let mut jumbo = vec![0u8; 65535];
        jumbo[0] = 0x45;
        jumbo[2..4].copy_from_slice(&65535u16.to_be_bytes());
        large_buf.extend_from_slice(&jumbo);
        large_buf.extend_from_slice(&v4_a);
        assert!(split_windivert_packet_ranges(&large_buf, 2, &mut ranges));
        assert_eq!(ranges, vec![(0, 65535), (65535, 40)]);

        // Invalid IP version mid-batch fails cleanly while retaining valid prefix
        let mut bad_buf = Vec::new();
        bad_buf.extend_from_slice(&v4_a);
        bad_buf.extend_from_slice(&[0x30u8; 20]);
        bad_buf.extend_from_slice(&v4_b);
        assert!(!split_windivert_packet_ranges(&bad_buf, 3, &mut ranges));
        assert_eq!(ranges, vec![(0, 40)]);

        // Truncated IPv4 length fails cleanly without panicking
        let mut trunc_buf = Vec::new();
        trunc_buf.extend_from_slice(&v4_a);
        let mut bad_v4 = vec![0u8; 20];
        bad_v4[0] = 0x45;
        bad_v4[2..4].copy_from_slice(&120u16.to_be_bytes());
        trunc_buf.extend_from_slice(&bad_v4);
        assert!(!split_windivert_packet_ranges(&trunc_buf, 3, &mut ranges));
        assert_eq!(ranges, vec![(0, 40)]);
    }

    #[test]
    fn windivert_dll_exports_recv_ex_and_send_ex() {
        let Some(dll_path) = WinDivertApi::candidate_dll_paths()
            .into_iter()
            .find(|p| p.exists())
        else {
            // Skip DLL export check only when WinDivert.dll is not present in this environment
            return;
        };
        let api = WinDivertApi::load_from_path(&dll_path).expect(
            "WinDivert.dll exists on disk, so loading WinDivertRecvEx/WinDivertSendEx must succeed",
        );
        assert_eq!(api.loaded_path(), dll_path.as_path());
    }
}
