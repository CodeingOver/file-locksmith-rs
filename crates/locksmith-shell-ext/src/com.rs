//! COM `IExplorerCommand`, `IObjectWithSite`, `IClassFactory`, and DLL exports for Windows 11.

use crate::MENU_TITLE;
use std::ffi::{OsStr, c_void};
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use windows::Win32::Foundation::{
    CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_INVALIDARG, E_NOINTERFACE, E_NOTIMPL,
    E_POINTER, ERROR_CANCELLED, HINSTANCE, HMODULE, S_FALSE, S_OK,
};
use windows::Win32::System::Com::{IBindCtx, IClassFactory, IClassFactory_Impl, IServiceProvider};
use windows::Win32::System::LibraryLoader::{DisableThreadLibraryCalls, GetModuleFileNameW};
use windows::Win32::System::Ole::{IObjectWithSite, IObjectWithSite_Impl};
use windows::Win32::System::SystemServices::{DLL_PROCESS_ATTACH, SFGAO_FILESYSTEM};
use windows::Win32::UI::Shell::{
    ECF_DEFAULT, ECS_ENABLED, ECS_HIDDEN, IEnumExplorerCommand, IExplorerCommand,
    IExplorerCommand_Impl, IFolderView, IShellBrowser, IShellItem, IShellItemArray,
    SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, SHStrDupW, SID_STopLevelBrowser,
    SIGDN_FILESYSPATH, ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    MB_ICONERROR, MB_OK, MB_SETFOREGROUND, MessageBoxW, SW_SHOWNORMAL,
};
use windows_core::{
    BOOL, GUID, HRESULT, IUnknown, Interface, PCWSTR, PWSTR, Ref, Result as WinResult, implement,
};

/// `7C4D8E21-9A6B-4F3D-B210-5E8F3C1A6D42`
pub const CLSID_FILE_LOCKSMITH_COMMAND: GUID =
    GUID::from_u128(0x7C4D8E21_9A6B_4F3D_B210_5E8F3C1A6D42);

static MODULE_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static LIVE_OBJECTS: AtomicUsize = AtomicUsize::new(0);
static SERVER_LOCKS: AtomicUsize = AtomicUsize::new(0);

/// Standard Win32 DLL entry point called by the OS loader.
///
/// # Safety
/// Must only be invoked by the Windows loader according to `DllMain` calling conventions.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllMain(
    hinst_dll: HINSTANCE,
    fdw_reason: u32,
    _lpv_reserved: *mut c_void,
) -> BOOL {
    if fdw_reason == DLL_PROCESS_ATTACH {
        MODULE_HANDLE.store(hinst_dll.0, Ordering::SeqCst);
        let _ = unsafe { DisableThreadLibraryCalls(HMODULE(hinst_dll.0)) };
    }
    BOOL(1)
}

/// Reports to COM whether this in-proc / surrogate DLL can be unloaded safely.
///
/// # Safety
/// Exported COM entry point with standard `extern "system"` ABI.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllCanUnloadNow() -> HRESULT {
    if LIVE_OBJECTS.load(Ordering::SeqCst) == 0 && SERVER_LOCKS.load(Ordering::SeqCst) == 0 {
        S_OK
    } else {
        S_FALSE
    }
}

/// Returns the COM `IClassFactory` for `CLSID_FILE_LOCKSMITH_COMMAND`.
///
/// # Safety
/// `rclsid`, `riid`, and `ppv` must either be null (handled gracefully with COM error codes)
/// or point to valid memory per the Win32 `DllGetClassObject` contract.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetClassObject(
    rclsid: *const GUID,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() {
        return E_POINTER;
    }
    unsafe {
        *ppv = std::ptr::null_mut();
    }
    if rclsid.is_null() || riid.is_null() {
        return E_INVALIDARG;
    }

    let clsid = unsafe { *rclsid };
    if clsid != CLSID_FILE_LOCKSMITH_COMMAND {
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    let factory: IClassFactory = FileLocksmithClassFactory::new().into();
    unsafe { factory.query(riid, ppv) }
}

/// Returns the directory containing this DLL (or current executable dir in tests).
pub fn module_directory() -> Option<PathBuf> {
    let raw = MODULE_HANDLE.load(Ordering::SeqCst);
    let hmod = if raw.is_null() {
        None
    } else {
        Some(HMODULE(raw))
    };

    let mut buf = vec![0u16; 4096];
    let len = unsafe { GetModuleFileNameW(hmod, &mut buf) } as usize;
    if len == 0 || len >= buf.len() {
        return None;
    }
    let path = PathBuf::from(String::from_utf16_lossy(&buf[..len]));
    path.parent().map(Path::to_path_buf)
}

fn to_wide_null(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}

fn dup_com_string(text: &str) -> WinResult<PWSTR> {
    let wide = to_wide_null(text);
    unsafe { SHStrDupW(PCWSTR(wide.as_ptr())) }
}

#[implement(IClassFactory)]
struct FileLocksmithClassFactory;

impl FileLocksmithClassFactory {
    fn new() -> Self {
        LIVE_OBJECTS.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for FileLocksmithClassFactory {
    fn drop(&mut self) {
        LIVE_OBJECTS.fetch_sub(1, Ordering::SeqCst);
    }
}

impl IClassFactory_Impl for FileLocksmithClassFactory_Impl {
    fn CreateInstance(
        &self,
        punkouter: Ref<'_, IUnknown>,
        riid: *const GUID,
        ppvobject: *mut *mut c_void,
    ) -> WinResult<()> {
        if ppvobject.is_null() {
            return Err(E_POINTER.into());
        }
        unsafe {
            *ppvobject = std::ptr::null_mut();
        }
        if !punkouter.is_null() {
            return Err(CLASS_E_NOAGGREGATION.into());
        }
        if riid.is_null() {
            return Err(E_INVALIDARG.into());
        }

        let cmd: IExplorerCommand = FileLocksmithCommand::new().into();
        let hr = unsafe { cmd.query(riid, ppvobject) };
        hr.ok()
    }

    fn LockServer(&self, flock: BOOL) -> WinResult<()> {
        if flock.as_bool() {
            SERVER_LOCKS.fetch_add(1, Ordering::SeqCst);
        } else {
            SERVER_LOCKS.fetch_sub(1, Ordering::SeqCst);
        }
        Ok(())
    }
}

/// STA-only site pointer wrapper. COM guarantees `FileLocksmithCommand` (registered as
/// `ThreadingModel="STA"`) is accessed on its apartment thread; `Mutex` serializes access.
struct SiteSlot(Option<IUnknown>);
unsafe impl Send for SiteSlot {}

#[implement(IExplorerCommand, IObjectWithSite)]
struct FileLocksmithCommand {
    site: Mutex<SiteSlot>,
}

impl FileLocksmithCommand {
    fn new() -> Self {
        LIVE_OBJECTS.fetch_add(1, Ordering::SeqCst);
        Self {
            site: Mutex::new(SiteSlot(None)),
        }
    }

    fn current_folder_from_site(&self) -> Option<PathBuf> {
        let site = self.site.lock().ok()?.0.clone()?;
        let sp: IServiceProvider = site.cast().ok()?;
        let browser: IShellBrowser = unsafe { sp.QueryService(&SID_STopLevelBrowser).ok()? };
        let shell_view = unsafe { browser.QueryActiveShellView().ok()? };
        let folder_view: IFolderView = shell_view.cast().ok()?;
        let item: IShellItem = unsafe { folder_view.GetFolder().ok()? };
        shell_item_to_path(&item)
    }

    fn collect_target_paths(&self, selection: Option<&IShellItemArray>) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        if let Some(items) = selection
            && let Ok(count) = unsafe { items.GetCount() }
        {
            for idx in 0..count {
                if let Ok(item) = unsafe { items.GetItemAt(idx) }
                    && let Some(path) = shell_item_to_path(&item)
                {
                    paths.push(path);
                }
            }
        }

        // Folder background right-click (`Directory\Background`) passes an empty or null selection;
        // fall back to querying the active Explorer folder via `IObjectWithSite`.
        if paths.is_empty()
            && let Some(dir_path) = self.current_folder_from_site()
        {
            paths.push(dir_path);
        }

        paths
    }
}

impl Drop for FileLocksmithCommand {
    fn drop(&mut self) {
        LIVE_OBJECTS.fetch_sub(1, Ordering::SeqCst);
    }
}

impl IObjectWithSite_Impl for FileLocksmithCommand_Impl {
    fn SetSite(&self, punksite: Ref<'_, IUnknown>) -> WinResult<()> {
        if let Ok(mut guard) = self.site.lock() {
            guard.0 = punksite.cloned();
        }
        Ok(())
    }

    fn GetSite(&self, riid: *const GUID, ppvsite: *mut *mut c_void) -> WinResult<()> {
        if ppvsite.is_null() {
            return Err(E_POINTER.into());
        }
        unsafe {
            *ppvsite = std::ptr::null_mut();
        }
        if riid.is_null() {
            return Err(E_INVALIDARG.into());
        }
        let guard = self
            .site
            .lock()
            .map_err(|_| windows_core::Error::from(E_NOINTERFACE))?;
        match guard.0.as_ref() {
            Some(site) => unsafe { site.query(riid, ppvsite).ok() },
            None => Err(E_NOINTERFACE.into()),
        }
    }
}

impl IExplorerCommand_Impl for FileLocksmithCommand_Impl {
    fn GetTitle(&self, _psiitemarray: Ref<'_, IShellItemArray>) -> WinResult<PWSTR> {
        dup_com_string(MENU_TITLE)
    }

    fn GetIcon(&self, _psiitemarray: Ref<'_, IShellItemArray>) -> WinResult<PWSTR> {
        let icon_spec = if let Some(dir) = module_directory() {
            let ico = dir.join("Assets").join("app.ico");
            if ico.exists() {
                ico.to_string_lossy().into_owned()
            } else {
                format!("{},0", dir.join("file-locksmith.exe").to_string_lossy())
            }
        } else {
            "file-locksmith.exe,0".to_string()
        };
        dup_com_string(&icon_spec)
    }

    fn GetToolTip(&self, _psiitemarray: Ref<'_, IShellItemArray>) -> WinResult<PWSTR> {
        Err(E_NOTIMPL.into())
    }

    fn GetCanonicalName(&self) -> WinResult<GUID> {
        Ok(CLSID_FILE_LOCKSMITH_COMMAND)
    }

    fn GetState(
        &self,
        psiitemarray: Ref<'_, IShellItemArray>,
        _foktobeslow: BOOL,
    ) -> WinResult<u32> {
        // Show command on all filesystem files, folders, and folder backgrounds; hide on virtual
        // non-filesystem shell namespaces (e.g. Control Panel, Recycle Bin root, This PC).
        if let Some(items) = psiitemarray.as_ref()
            && let Ok(count) = unsafe { items.GetCount() }
            && count > 0
        {
            if let Ok(first) = unsafe { items.GetItemAt(0) }
                && let Ok(attrs) = unsafe { first.GetAttributes(SFGAO_FILESYSTEM) }
                && (attrs & SFGAO_FILESYSTEM).0 == 0
            {
                return Ok(ECS_HIDDEN.0 as u32);
            }
            return Ok(ECS_ENABLED.0 as u32);
        }

        // Background context menu: verify active folder is a real filesystem directory if site is set.
        if self.site.lock().ok().and_then(|g| g.0.clone()).is_some()
            && self.current_folder_from_site().is_none()
        {
            return Ok(ECS_HIDDEN.0 as u32);
        }

        Ok(ECS_ENABLED.0 as u32)
    }

    fn Invoke(
        &self,
        psiitemarray: Ref<'_, IShellItemArray>,
        _pbc: Ref<'_, IBindCtx>,
    ) -> WinResult<()> {
        let paths = self.collect_target_paths(psiitemarray.as_ref());
        if paths.is_empty() {
            return Ok(());
        }

        let Some(dir) = module_directory() else {
            show_error_box(
                "File Locksmith",
                "Could not locate the File Locksmith installation directory.",
            );
            return Ok(());
        };
        let gui_exe = dir.join("file-locksmith.exe");
        if !gui_exe.is_file() {
            show_error_box(
                "File Locksmith — Missing File",
                &format!(
                    "Could not find file-locksmith.exe in:\n{}\n\n\
                     This usually happens if Windows Security (Defender) quarantined the file or the folder was moved.\n\n\
                     How to fix:\n\
                     1. Check Windows Security -> Protection history to restore file-locksmith.exe (or add an exclusion for this folder).\n\
                     2. Or run .\\update.ps1 / re-extract the release package into this folder.",
                    dir.display()
                ),
            );
            return Ok(());
        }

        let paths_file =
            write_temp_paths_file(&paths).map_err(|_| windows_core::Error::from(E_INVALIDARG))?;

        if let Err(err) = launch_elevated_gui(&gui_exe, &paths_file) {
            let _ = std::fs::remove_file(&paths_file);
            // Stay silent if the user intentionally clicked "No" on the UAC prompt.
            if err.code() != ERROR_CANCELLED.to_hresult() {
                show_error_box(
                    "File Locksmith — Launch Failed",
                    &format!(
                        "Failed to start {}:\n{}\n\n\
                         Check Windows Security / Protection history or run .\\locksmith.exe status.",
                        gui_exe.display(),
                        err
                    ),
                );
            }
        }

        Ok(())
    }

    fn GetFlags(&self) -> WinResult<u32> {
        Ok(ECF_DEFAULT.0 as u32)
    }

    fn EnumSubCommands(&self) -> WinResult<IEnumExplorerCommand> {
        Err(E_NOTIMPL.into())
    }
}

fn launch_elevated_gui(gui_exe: &Path, paths_file: &Path) -> WinResult<()> {
    let verb = to_wide_null("runas");
    let file = to_wide_null(gui_exe.as_os_str());
    let params = to_wide_null(format!("--paths-file \"{}\"", paths_file.to_string_lossy()));
    let work_dir = gui_exe.parent().map(|p| to_wide_null(p.as_os_str()));

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        lpDirectory: work_dir
            .as_ref()
            .map_or(PCWSTR::null(), |d| PCWSTR(d.as_ptr())),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };

    unsafe { ShellExecuteExW(&mut sei) }
}

fn show_error_box(title: &str, body: &str) {
    let wide_title = to_wide_null(title);
    let wide_body = to_wide_null(body);
    unsafe {
        let _ = MessageBoxW(
            None,
            PCWSTR(wide_body.as_ptr()),
            PCWSTR(wide_title.as_ptr()),
            MB_OK | MB_ICONERROR | MB_SETFOREGROUND,
        );
    }
}

fn shell_item_to_path(item: &IShellItem) -> Option<PathBuf> {
    let pwstr = unsafe { item.GetDisplayName(SIGDN_FILESYSPATH).ok()? };
    let text = unsafe { pwstr.to_string().ok() };
    unsafe {
        windows::Win32::System::Com::CoTaskMemFree(Some(pwstr.0.cast()));
    }
    text.filter(|s| !s.is_empty()).map(PathBuf::from)
}

fn write_temp_paths_file(paths: &[PathBuf]) -> std::io::Result<PathBuf> {
    static SEQ: AtomicU64 = AtomicU64::new(0);

    let body = paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("\n");
    let pid = std::process::id();
    let temp_dir = std::env::temp_dir();

    for _ in 0..32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let file_path = temp_dir.join(format!("file-locksmith-shell-{pid}-{nanos}-{seq}.txt"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&file_path)
        {
            Ok(mut f) => {
                f.write_all(body.as_bytes())?;
                return Ok(file_path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "Failed to allocate unique temporary paths file",
    ))
}
