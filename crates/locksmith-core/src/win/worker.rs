//! Anti-deadlock worker thread for querying NT object names on arbitrary duplicated file handles.
//!
//! On Windows, both `GetFileType` and `NtQueryObject(ObjectNameInformation)` can hang indefinitely
//! on synchronous pipe/device handles with pending I/O. Following Microsoft PowerToys'
//! `FileNameQueryWorker` design, queries run on a reusable helper thread synchronized via Win32
//! events and an atomic state machine. If a query stalls past the timeout, the worker thread is
//! cleanly abandoned (never terminated via `TerminateThread`) and takes ownership of the stalled
//! handle so it can close it safely if it ever wakes up.

use super::ntdll::{
    NtQueryObjectFn, OBJECT_NAME_INFORMATION_CLASS, ObjectNameInformation, OwnedHandle, nt_success,
};
use std::cell::UnsafeCell;
use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, AtomicPtr, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_NAME_NORMALIZED, FILE_TYPE_DISK, GetFileType, GetFinalPathNameByHandleW, VOLUME_NAME_NT,
};
use windows_sys::Win32::System::IO::CancelSynchronousIo;
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForSingleObject,
};

const STATE_IDLE: i32 = 0;
const STATE_BUSY: i32 = 1;
const STATE_DONE: i32 = 2;
const STATE_ABANDONED: i32 = 3;

const QUERY_BUFFER_BYTES: usize = 64 * 1024;
const CANCEL_GRACE_MS: u32 = 15;
const MAX_ABANDONED_WORKERS: usize = 16;

pub enum QueryOutcome {
    /// Query completed normally; `Some(kernel_path)` if it was a named disk file/dir, `None` otherwise.
    Resolved(Option<String>),
    /// Query exceeded the timeout and was cancelled or abandoned safely.
    Stalled,
}

struct NameQueryBlock {
    state: AtomicI32,
    request_event: OwnedHandle,
    done_event: OwnedHandle,
    nt_query_object: NtQueryObjectFn,
    file_handle: AtomicPtr<c_void>,
    result: UnsafeCell<Option<String>>,
}

// Safety: `result` is only mutated by the worker while `state == STATE_BUSY` and only read by the
// caller after observing `STATE_DONE` (via `done_event` or atomic Acquire load).
unsafe impl Send for NameQueryBlock {}
unsafe impl Sync for NameQueryBlock {}

pub struct FileNameQueryWorker {
    nt_query_object: NtQueryObjectFn,
    timeout_ms: u32,
    block: Option<Arc<NameQueryBlock>>,
    thread_handle: Option<JoinHandle<()>>,
    abandoned_workers: usize,
}

impl FileNameQueryWorker {
    pub fn new(nt_query_object: NtQueryObjectFn, timeout: Duration) -> Self {
        let timeout_ms = timeout.as_millis().clamp(10, u32::MAX as u128) as u32;
        Self {
            nt_query_object,
            timeout_ms,
            block: None,
            thread_handle: None,
            abandoned_workers: 0,
        }
    }

    fn ensure_worker(&mut self) -> Option<Arc<NameQueryBlock>> {
        if let Some(existing) = &self.block {
            return Some(Arc::clone(existing));
        }

        if self.abandoned_workers >= MAX_ABANDONED_WORKERS {
            return None;
        }

        let req_raw = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
        let done_raw = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
        let (Some(request_event), Some(done_event)) = (
            OwnedHandle::from_raw(req_raw),
            OwnedHandle::from_raw(done_raw),
        ) else {
            return None;
        };

        let block = Arc::new(NameQueryBlock {
            state: AtomicI32::new(STATE_IDLE),
            request_event,
            done_event,
            nt_query_object: self.nt_query_object,
            file_handle: AtomicPtr::new(ptr::null_mut()),
            result: UnsafeCell::new(None),
        });

        let thread_block = Arc::clone(&block);
        let Ok(join_handle) = std::thread::Builder::new()
            .name("locksmith-name-query".into())
            .spawn(move || worker_loop(thread_block))
        else {
            return None;
        };

        self.block = Some(Arc::clone(&block));
        self.thread_handle = Some(join_handle);
        Some(block)
    }

    /// Takes ownership of `file_handle` and queries its NT kernel name with stall protection.
    pub fn query(&mut self, file_handle: OwnedHandle) -> QueryOutcome {
        if self.block.is_none() && self.abandoned_workers >= MAX_ABANDONED_WORKERS {
            return QueryOutcome::Stalled;
        }

        let Some(block) = self.ensure_worker() else {
            return QueryOutcome::Resolved(None);
        };

        let raw_handle = file_handle.into_raw();
        block.file_handle.store(raw_handle, Ordering::Relaxed);
        block.state.store(STATE_BUSY, Ordering::Release);
        unsafe {
            SetEvent(block.request_event.raw());
        }

        let wait_res = unsafe { WaitForSingleObject(block.done_event.raw(), self.timeout_ms) };
        if wait_res == WAIT_OBJECT_0 {
            let name = unsafe { (*block.result.get()).take() };
            unsafe {
                CloseHandle(raw_handle);
            }
            return QueryOutcome::Resolved(name);
        }

        // Timed out: first try CancelSynchronousIo so blocked pipe/device queries unwind cleanly
        // without leaking the worker thread.
        if let Some(join_handle) = &self.thread_handle {
            let raw_thread = join_handle.as_raw_handle() as HANDLE;
            unsafe {
                CancelSynchronousIo(raw_thread);
            }
            let cancel_wait =
                unsafe { WaitForSingleObject(block.done_event.raw(), CANCEL_GRACE_MS) };
            if cancel_wait == WAIT_OBJECT_0 {
                let name = unsafe { (*block.result.get()).take() };
                unsafe {
                    CloseHandle(raw_handle);
                }
                return match name {
                    Some(resolved) => QueryOutcome::Resolved(Some(resolved)),
                    None => QueryOutcome::Stalled,
                };
            }
        }

        // Still stalled: atomically abandon this worker and transfer handle ownership.
        match block.state.compare_exchange(
            STATE_BUSY,
            STATE_ABANDONED,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                // Worker now owns `raw_handle` and will close it & exit if it ever unblocks.
                self.block = None;
                self.thread_handle = None;
                self.abandoned_workers += 1;
                QueryOutcome::Stalled
            }
            Err(_) => {
                // Worker transitioned to STATE_DONE right before we abandoned it.
                // Drain done_event to keep auto-reset event clean before reusing worker.
                unsafe {
                    WaitForSingleObject(block.done_event.raw(), INFINITE);
                }
                let name = unsafe { (*block.result.get()).take() };
                unsafe {
                    CloseHandle(raw_handle);
                }
                QueryOutcome::Resolved(name)
            }
        }
    }
}

impl Drop for FileNameQueryWorker {
    fn drop(&mut self) {
        if let Some(block) = self.block.take() {
            block.file_handle.store(ptr::null_mut(), Ordering::Release);
            unsafe {
                SetEvent(block.request_event.raw());
            }
        }
        if let Some(handle) = self.thread_handle.take() {
            let _ = handle.join();
        }
    }
}

fn worker_loop(block: Arc<NameQueryBlock>) {
    let mut wide_buf = vec![0u16; 1024];
    let mut nt_buf = vec![0u64; QUERY_BUFFER_BYTES / std::mem::size_of::<u64>()];

    loop {
        let wait_res = unsafe { WaitForSingleObject(block.request_event.raw(), INFINITE) };
        if wait_res != WAIT_OBJECT_0 {
            break;
        }

        let raw_handle: HANDLE = block.file_handle.load(Ordering::Acquire);
        if raw_handle.is_null() {
            // Shutdown sentinel received from Drop.
            break;
        }

        let queried_name = unsafe {
            query_disk_handle_name(
                block.nt_query_object,
                raw_handle,
                &mut wide_buf,
                &mut nt_buf,
            )
        };
        unsafe {
            *block.result.get() = queried_name;
        }

        if block
            .state
            .compare_exchange(STATE_BUSY, STATE_DONE, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            // Caller abandoned this stalled request; we now own `raw_handle`.
            unsafe {
                CloseHandle(raw_handle);
            }
            break;
        }

        unsafe {
            SetEvent(block.done_event.raw());
        }
    }
}

unsafe fn query_disk_handle_name(
    nt_query_object: NtQueryObjectFn,
    handle: HANDLE,
    wide_buf: &mut Vec<u16>,
    nt_buf: &mut [u64],
) -> Option<String> {
    let file_type = unsafe { GetFileType(handle) };
    if file_type != FILE_TYPE_DISK {
        return None;
    }

    // Prefer GetFinalPathNameByHandleW(FILE_NAME_NORMALIZED | VOLUME_NAME_NT) because
    // NtQueryObject(ObjectNameInformation) preserves 8.3 short names (e.g. `RUNNER~1`) as opened.
    let flags = FILE_NAME_NORMALIZED | VOLUME_NAME_NT;
    let mut len = unsafe {
        GetFinalPathNameByHandleW(handle, wide_buf.as_mut_ptr(), wide_buf.len() as u32, flags)
            as usize
    };
    if len >= wide_buf.len() {
        wide_buf.resize(len + 1, 0);
        len = unsafe {
            GetFinalPathNameByHandleW(handle, wide_buf.as_mut_ptr(), wide_buf.len() as u32, flags)
                as usize
        };
    }
    if len > 0 && len < wide_buf.len() {
        let name = String::from_utf16_lossy(&wide_buf[..len]);
        if !name.is_empty() {
            return Some(name);
        }
    }

    // Fallback to NtQueryObject(ObjectNameInformation) if GetFinalPathNameByHandleW fails.
    let byte_len = std::mem::size_of_val(nt_buf) as u32;
    let mut return_length: u32 = 0;
    let status = unsafe {
        nt_query_object(
            handle,
            OBJECT_NAME_INFORMATION_CLASS,
            nt_buf.as_mut_ptr().cast(),
            byte_len,
            &mut return_length,
        )
    };

    if !nt_success(status) {
        return None;
    }

    let info = unsafe { &*(nt_buf.as_ptr().cast::<ObjectNameInformation>()) };
    let name = unsafe { info.name.to_string_lossy() };
    if name.is_empty() { None } else { Some(name) }
}
