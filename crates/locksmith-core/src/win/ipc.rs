//! Short-lived single-instance Named Pipe IPC to merge multi-selected Windows Explorer launches
//! into one GUI window without running any background service.

use super::ntdll::{OwnedHandle, last_os_error_message, to_wide_null};
use crate::{IpcServerGuard, IpcStartup, LocksmithError, Result};
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use windows_sys::Win32::Foundation::{
    ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_WRITE, GetLastError, HANDLE, WAIT_ABANDONED,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, OPEN_EXISTING, PIPE_ACCESS_INBOUND, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::CancelSynchronousIo;
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    WaitNamedPipeW,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    CreateMutexW, GetCurrentProcessId, ReleaseMutex, WaitForSingleObject,
};

const PIPE_BUFFER_SIZE: u32 = 64 * 1024;
const MAX_IPC_PAYLOAD_BYTES: usize = 1024 * 1024;

pub struct IpcServerInner {
    pipe_name: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for IpcServerInner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);

        // Cancel any blocking ConnectNamedPipe / ReadFile call on the listener thread first
        // so exit cannot hang even if a misbehaving client keeps a pipe open.
        if let Some(h) = &self.handle {
            unsafe {
                CancelSynchronousIo(h.as_raw_handle() as HANDLE);
            }
        }

        // Also send a wake-up connection in case the listener is transitioning into ConnectNamedPipe.
        let wide = to_wide_null(&self.pipe_name);
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        let _wake = OwnedHandle::from_raw(raw);

        if let Some(h) = self.handle.take() {
            // Bounded wait (up to 300ms) so shutdown is always crisp.
            for _ in 0..15 {
                if h.is_finished() {
                    let _ = h.join();
                    return;
                }
                unsafe {
                    CancelSynchronousIo(h.as_raw_handle() as HANDLE);
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
    }
}

struct MutexLockGuard(OwnedHandle);

impl Drop for MutexLockGuard {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.0.raw());
        }
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn default_pipe_id() -> String {
    let user = std::env::var("USERNAME")
        .unwrap_or_else(|_| "user".into())
        .to_ascii_lowercase();
    let mut session_id: u32 = 0;
    unsafe {
        let _ = ProcessIdToSessionId(GetCurrentProcessId(), &mut session_id);
    }
    let key = format!("{session_id}:{user}");
    format!(
        "FileLocksmithRs_s{session_id}_{:016x}",
        fnv1a_64(key.as_bytes())
    )
}

pub fn init_single_instance_ipc(
    initial_paths: &[PathBuf],
    pipe_override: Option<&str>,
) -> Result<IpcStartup> {
    let pipe_id = pipe_override
        .map(ToOwned::to_owned)
        .unwrap_or_else(default_pipe_id);
    let pipe_name = format!(r"\\.\pipe\{pipe_id}");
    let mutex_name = format!(r"Local\{pipe_id}_InitMutex");

    // Serialize initial election across simultaneous Explorer multi-select launches.
    let _mutex_guard = acquire_init_mutex(&mutex_name)?;

    if try_send_to_existing_pipe(&pipe_name, initial_paths) {
        return Ok(IpcStartup::ForwardedToExisting);
    }

    // Create the first pipe instance while still holding the init mutex so any sibling
    // Explorer process arriving milliseconds later connects immediately.
    let first_pipe = create_pipe_instance(&pipe_name)?;
    let (tx, rx) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread_pipe_name = pipe_name.clone();

    let join = std::thread::Builder::new()
        .name("locksmith-ipc-server".into())
        .spawn(move || server_loop(thread_pipe_name, first_pipe, tx, thread_stop))
        .map_err(|e| LocksmithError::Ipc(format!("Failed to spawn IPC listener: {e}")))?;

    Ok(IpcStartup::Primary {
        receiver: rx,
        server: IpcServerGuard {
            _inner: IpcServerInner {
                pipe_name,
                stop,
                handle: Some(join),
            },
        },
    })
}

fn acquire_init_mutex(mutex_name: &str) -> Result<MutexLockGuard> {
    let wide = to_wide_null(mutex_name);
    let raw = unsafe { CreateMutexW(ptr::null(), 0, wide.as_ptr()) };
    let handle = OwnedHandle::from_raw(raw).ok_or_else(|| {
        LocksmithError::Ipc(format!("CreateMutexW failed: {}", last_os_error_message()))
    })?;

    let wait = unsafe { WaitForSingleObject(handle.raw(), 3000) };
    if wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED {
        return Err(LocksmithError::Ipc(
            "Timed out waiting for single-instance init mutex".into(),
        ));
    }
    Ok(MutexLockGuard(handle))
}

fn create_pipe_instance(pipe_name: &str) -> Result<OwnedHandle> {
    let wide = to_wide_null(pipe_name);
    let raw = unsafe {
        CreateNamedPipeW(
            wide.as_ptr(),
            PIPE_ACCESS_INBOUND,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_SIZE,
            PIPE_BUFFER_SIZE,
            0,
            ptr::null(),
        )
    };
    OwnedHandle::from_raw(raw).ok_or_else(|| {
        LocksmithError::Ipc(format!(
            "CreateNamedPipeW({pipe_name}) failed: {}",
            last_os_error_message()
        ))
    })
}

fn try_send_to_existing_pipe(pipe_name: &str, paths: &[PathBuf]) -> bool {
    let wide = to_wide_null(pipe_name);
    for _ in 0..5 {
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if let Some(handle) = OwnedHandle::from_raw(raw) {
            let payload = paths
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("\n");
            let bytes = payload.as_bytes();
            let to_write = &bytes[..bytes.len().min(MAX_IPC_PAYLOAD_BYTES)];
            let mut written = 0u32;
            unsafe {
                let _ = WriteFile(
                    handle.raw(),
                    to_write.as_ptr(),
                    to_write.len() as u32,
                    &mut written,
                    ptr::null_mut(),
                );
                let _ = FlushFileBuffers(handle.raw());
            }
            return true;
        }

        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_BUSY {
            unsafe {
                WaitNamedPipeW(wide.as_ptr(), 400);
            }
            continue;
        }
        return false;
    }
    false
}

fn server_loop(
    pipe_name: String,
    first_pipe: OwnedHandle,
    tx: mpsc::Sender<Vec<PathBuf>>,
    stop: Arc<AtomicBool>,
) {
    let mut current_pipe = Some(first_pipe);

    while !stop.load(Ordering::SeqCst) {
        let pipe = match current_pipe.take() {
            Some(p) => p,
            None => match create_pipe_instance(&pipe_name) {
                Ok(p) => p,
                Err(_) => break,
            },
        };

        let connected = unsafe { ConnectNamedPipe(pipe.raw(), ptr::null_mut()) };
        let ok = connected != 0 || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
        if stop.load(Ordering::SeqCst) {
            unsafe {
                DisconnectNamedPipe(pipe.raw());
            }
            break;
        }

        if ok {
            let mut data = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                if data.len() >= MAX_IPC_PAYLOAD_BYTES {
                    break;
                }
                let mut read = 0u32;
                let res = unsafe {
                    ReadFile(
                        pipe.raw(),
                        chunk.as_mut_ptr(),
                        chunk.len() as u32,
                        &mut read,
                        ptr::null_mut(),
                    )
                };
                if res == 0 || read == 0 {
                    break;
                }
                let remaining = MAX_IPC_PAYLOAD_BYTES - data.len();
                let take = (read as usize).min(remaining);
                data.extend_from_slice(&chunk[..take]);
            }

            let text = String::from_utf8_lossy(&data);
            let paths: Vec<PathBuf> = text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(PathBuf::from)
                .collect();

            if !paths.is_empty() && tx.send(paths).is_err() {
                unsafe {
                    DisconnectNamedPipe(pipe.raw());
                }
                break;
            }
        }

        unsafe {
            DisconnectNamedPipe(pipe.raw());
        }
    }
}
