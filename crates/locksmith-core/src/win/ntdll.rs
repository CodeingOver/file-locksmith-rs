//! Low-level `ntdll.dll` FFI bindings, NT kernel structures, and RAII Win32 handle wrappers.

use crate::{LocksmithError, Result};
use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, GetFileType, GetFinalPathNameByHandleW,
    OPEN_EXISTING, VOLUME_NAME_NT,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

pub const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
pub const SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS: u32 = 64;

pub const OBJECT_NAME_INFORMATION_CLASS: u32 = 1;
pub const OBJECT_TYPE_INFORMATION_CLASS: u32 = 2;

pub const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = 0xC000_0004u32 as NTSTATUS;

pub type NtQuerySystemInformationFn = unsafe extern "system" fn(
    system_information_class: u32,
    system_information: *mut c_void,
    system_information_length: u32,
    return_length: *mut u32,
) -> NTSTATUS;

pub type NtQueryObjectFn = unsafe extern "system" fn(
    handle: HANDLE,
    object_information_class: u32,
    object_information: *mut c_void,
    object_information_length: u32,
    return_length: *mut u32,
) -> NTSTATUS;

#[inline]
pub fn nt_success(status: NTSTATUS) -> bool {
    status >= 0
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct UnicodeString {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *mut u16,
}

impl UnicodeString {
    /// Converts a valid `UNICODE_STRING` into a Rust `String`.
    ///
    /// # Safety
    /// Caller must ensure `self.buffer` is either null or points to at least `self.length / 2` valid `u16` elements.
    pub unsafe fn to_string_lossy(self) -> String {
        if self.buffer.is_null() || self.length == 0 {
            return String::new();
        }
        let len = (self.length as usize) / std::mem::size_of::<u16>();
        let slice = unsafe { std::slice::from_raw_parts(self.buffer, len) };
        String::from_utf16_lossy(slice)
    }

    /// Checks whether this `UNICODE_STRING` equals an ASCII string without allocating.
    ///
    /// # Safety
    /// Caller must ensure `self.buffer` is valid for `self.length / 2` `u16` values.
    pub unsafe fn eq_ascii(&self, expected: &str) -> bool {
        let expected_bytes = expected.as_bytes();
        let len = (self.length as usize) / std::mem::size_of::<u16>();
        if self.buffer.is_null() || len != expected_bytes.len() {
            return false;
        }
        let slice = unsafe { std::slice::from_raw_parts(self.buffer, len) };
        slice
            .iter()
            .zip(expected_bytes.iter())
            .all(|(&w, &b)| w == b as u16)
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct SystemHandleTableEntryInfoEx {
    pub object: *mut c_void,
    pub unique_process_id: usize,
    pub handle_value: usize,
    pub granted_access: u32,
    pub creator_back_trace_index: u16,
    pub object_type_index: u16,
    pub handle_attributes: u32,
    pub reserved: u32,
}

#[repr(C)]
pub struct SystemHandleInformationEx {
    pub number_of_handles: usize,
    pub reserved: usize,
    pub handles: [SystemHandleTableEntryInfoEx; 1],
}

#[repr(C)]
pub struct ObjectTypeInformation {
    pub type_name: UnicodeString,
}

#[repr(C)]
pub struct ObjectNameInformation {
    pub name: UnicodeString,
}

#[repr(C)]
pub struct SystemProcessInformation {
    pub next_entry_offset: u32,
    pub number_of_threads: u32,
    pub reserved1: [u8; 48],
    pub image_name: UnicodeString,
    pub base_priority: i32,
    pub unique_process_id: *mut c_void,
    pub inherited_from_unique_process_id: *mut c_void,
    pub handle_count: u32,
    pub session_id: u32,
}

/// RAII wrapper for Win32 `HANDLE`s that closes automatically on drop.
pub struct OwnedHandle(HANDLE);

// Win32 kernel handles are process-global tokens and safe to move between threads.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    pub fn from_raw(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(Self(raw))
        }
    }

    pub fn raw(&self) -> HANDLE {
        self.0
    }

    pub fn into_raw(self) -> HANDLE {
        let raw = self.0;
        std::mem::forget(self);
        raw
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub fn to_wide_null(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

pub fn wide_buf_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

pub fn last_os_error_message() -> String {
    let code = unsafe { GetLastError() };
    let io_err = std::io::Error::from_raw_os_error(code as i32);
    format!("{io_err} (Win32 error {code})")
}

pub struct NtdllApi {
    pub nt_query_system_information: NtQuerySystemInformationFn,
    pub nt_query_object: NtQueryObjectFn,
}

static NTDLL_API: OnceLock<std::result::Result<NtdllApi, String>> = OnceLock::new();

pub fn ntdll() -> Result<&'static NtdllApi> {
    let res = NTDLL_API.get_or_init(|| unsafe {
        let module_name = to_wide_null("ntdll.dll");
        let hmod = GetModuleHandleW(module_name.as_ptr());
        if hmod.is_null() {
            return Err(format!(
                "GetModuleHandleW(ntdll.dll) failed: {}",
                last_os_error_message()
            ));
        }

        let qsi = GetProcAddress(hmod, c"NtQuerySystemInformation".as_ptr().cast());
        let qo = GetProcAddress(hmod, c"NtQueryObject".as_ptr().cast());

        match (qsi, qo) {
            (Some(qsi_fn), Some(qo_fn)) => Ok(NtdllApi {
                nt_query_system_information: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    NtQuerySystemInformationFn,
                >(qsi_fn),
                nt_query_object: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    NtQueryObjectFn,
                >(qo_fn),
            }),
            _ => Err(
                "Failed to resolve NtQuerySystemInformation or NtQueryObject from ntdll.dll".into(),
            ),
        }
    });

    res.as_ref().map_err(|e| LocksmithError::WinApi(e.clone()))
}

/// Calls `NtQuerySystemInformation` with exponentially growing 8-byte-aligned buffers on `STATUS_INFO_LENGTH_MISMATCH`.
pub fn nt_query_system_information_loop(info_class: u32, initial_size: usize) -> Result<Vec<u64>> {
    const MAX_BUFFER_SIZE: usize = 256 * 1024 * 1024;
    let api = ntdll()?;
    let mut size = initial_size.max(64 * 1024);
    let mut buf = vec![0u64; size.div_ceil(std::mem::size_of::<u64>())];

    while size <= MAX_BUFFER_SIZE {
        let mut return_length: u32 = 0;
        let byte_len = buf.len() * std::mem::size_of::<u64>();
        let status = unsafe {
            (api.nt_query_system_information)(
                info_class,
                buf.as_mut_ptr().cast(),
                byte_len as u32,
                &mut return_length,
            )
        };

        if status == STATUS_INFO_LENGTH_MISMATCH {
            let next_size = (return_length as usize)
                .saturating_add(64 * 1024)
                .max(size.saturating_mul(2));
            size = next_size;
            if size > MAX_BUFFER_SIZE {
                break;
            }
            buf.resize(size.div_ceil(std::mem::size_of::<u64>()), 0);
            continue;
        }

        if nt_success(status) {
            return Ok(buf);
        }

        return Err(LocksmithError::WinApi(format!(
            "NtQuerySystemInformation({info_class}) failed with NTSTATUS 0x{:08X}",
            status as u32
        )));
    }

    Err(LocksmithError::WinApi(format!(
        "NtQuerySystemInformation({info_class}) exceeded maximum buffer limit"
    )))
}

/// Opens a target file or directory with zero access rights (read-attributes/backup semantics)
/// and resolves its canonical normalized NT kernel object name (e.g. `\Device\HarddiskVolume3\...`),
/// automatically expanding 8.3 short paths, symlinks, junctions, and `subst` drives.
pub fn path_to_kernel_name(path: &Path) -> Option<String> {
    let wide = to_wide_null(path.as_os_str());
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    let handle = OwnedHandle::from_raw(raw)?;
    file_handle_to_kernel_name_sync(handle.raw())
}

/// Resolves the normalized NT kernel object name for a known-safe disk handle synchronously.
pub fn file_handle_to_kernel_name_sync(handle: HANDLE) -> Option<String> {
    let file_type = unsafe { GetFileType(handle) };
    if file_type != FILE_TYPE_DISK {
        return None;
    }

    if let Some(normalized) = final_nt_path_by_handle(handle) {
        return Some(normalized);
    }

    let api = ntdll().ok()?;
    let mut buf = vec![0u64; (64 * 1024) / std::mem::size_of::<u64>()];
    let byte_len = (buf.len() * std::mem::size_of::<u64>()) as u32;
    let mut return_length: u32 = 0;
    let status = unsafe {
        (api.nt_query_object)(
            handle,
            OBJECT_NAME_INFORMATION_CLASS,
            buf.as_mut_ptr().cast(),
            byte_len,
            &mut return_length,
        )
    };
    if !nt_success(status) {
        return None;
    }

    let info = unsafe { &*(buf.as_ptr().cast::<ObjectNameInformation>()) };
    let name = unsafe { info.name.to_string_lossy() };
    if name.is_empty() { None } else { Some(name) }
}

/// Calls `GetFinalPathNameByHandleW` with `FILE_NAME_NORMALIZED | VOLUME_NAME_NT` to return a
/// fully normalized NT device path (expanding 8.3 short names such as `RUNNER~1` and symlinks).
pub fn final_nt_path_by_handle(handle: HANDLE) -> Option<String> {
    let mut wide = vec![0u16; 1024];
    let flags = FILE_NAME_NORMALIZED | VOLUME_NAME_NT;

    let mut len = unsafe {
        GetFinalPathNameByHandleW(handle, wide.as_mut_ptr(), wide.len() as u32, flags) as usize
    };
    if len == 0 {
        return None;
    }
    if len >= wide.len() {
        wide.resize(len + 1, 0);
        len = unsafe {
            GetFinalPathNameByHandleW(handle, wide.as_mut_ptr(), wide.len() as u32, flags) as usize
        };
        if len == 0 || len >= wide.len() {
            return None;
        }
    }

    let name = String::from_utf16_lossy(&wide[..len]);
    if name.is_empty() { None } else { Some(name) }
}
