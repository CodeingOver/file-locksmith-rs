//! Windows 11 Modern File Explorer Context Menu COM extension (`IExplorerCommand`).
//!
//! Registered via a Sparse MSIX package (`AppxManifest.xml`) using `com:SurrogateServer`
//! so Explorer activates the verb on demand in `dllhost.exe` and unloads it cleanly
//! when `DllCanUnloadNow` returns `S_OK` (0 MB resident background RAM).

/// Unique COM CLSID for `CodeingOver.FileLocksmithRs.ContextMenu`.
/// Must match `<com:Class Id="...">` and `<desktop5:Verb Clsid="...">` in `AppxManifest.xml`.
pub const CLSID_STR: &str = "7C4D8E21-9A6B-4F3D-B210-5E8F3C1A6D42";

/// Menu caption displayed in Windows 11 File Explorer right-click menu.
pub const MENU_TITLE: &str = "Unlock with File Locksmith";

#[cfg(windows)]
mod com;

#[cfg(windows)]
pub use com::*;
