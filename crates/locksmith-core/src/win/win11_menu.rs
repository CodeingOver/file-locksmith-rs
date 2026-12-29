//! Windows 11 Modern File Explorer context menu (Sparse MSIX + COM `IExplorerCommand`)
//! registration, detection, and removal helpers.

use super::ntdll::{OwnedHandle, to_wide_null, wide_buf_to_string};
use crate::{LocksmithError, Result, Win11InstallMethod};
use std::path::Path;
use std::process::Command;
use std::ptr;
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_DWORD, RRF_RT_REG_SZ,
    RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

pub const WIN11_PACKAGE_NAME: &str = "CodeingOver.FileLocksmithRs.ContextMenu";
pub const WIN11_MANIFEST_NAME: &str = "AppxManifest.xml";
pub const WIN11_MSIX_NAME: &str = "FileLocksmithContextMenu.msix";
pub const WIN11_CERT_NAME: &str = "FileLocksmithContextMenu.cer";

const REPO_PACKAGES_KEY: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
const DEV_MODE_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock";
const CURRENT_VERSION_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

/// Returns `true` when running on Windows 11 (OS build >= 22000).
pub fn is_windows_11() -> bool {
    let Some(build_str) = read_hklm_sz(CURRENT_VERSION_KEY, "CurrentBuildNumber") else {
        return false;
    };
    build_str.trim().parse::<u32>().is_ok_and(|b| b >= 22000)
}

/// Returns `true` if Windows Developer Mode is enabled on this machine.
pub fn is_developer_mode_enabled() -> bool {
    read_hklm_dword(DEV_MODE_KEY, "AllowDevelopmentWithoutDevLicense") == Some(1)
}

/// Fast registry check (~0.5 ms, no subprocess) for whether our Sparse MSIX package is registered.
pub fn is_win11_context_menu_installed() -> bool {
    let wide_key = to_wide_null(REPO_PACKAGES_KEY);
    let mut hkey: HKEY = ptr::null_mut();
    let status =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide_key.as_ptr(), 0, KEY_READ, &mut hkey) };
    if status != ERROR_SUCCESS {
        return false;
    }
    let _guard = RegKeyGuard(hkey);

    let prefix = format!("{WIN11_PACKAGE_NAME}_").to_ascii_lowercase();
    let mut index: u32 = 0;
    let mut name_buf = [0u16; 256];

    loop {
        let mut name_len = name_buf.len() as u32;
        let res = unsafe {
            RegEnumKeyExW(
                hkey,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if res == ERROR_NO_MORE_ITEMS {
            return false;
        }
        if res != ERROR_SUCCESS {
            return false;
        }
        let key_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        if key_name.to_ascii_lowercase().starts_with(&prefix) {
            return true;
        }
        index += 1;
    }
}

/// Registers the Windows 11 top-level File Explorer context menu (`IExplorerCommand` + Sparse MSIX).
///
/// Strategy:
/// 1. If Windows Developer Mode is ON and `AppxManifest.xml` is present, registers the loose
///    manifest directly (no Admin, no certificate needed).
/// 2. Otherwise, if the signed `FileLocksmithContextMenu.msix` is present, ensures its public
///    certificate `FileLocksmithContextMenu.cer` is trusted (requesting UAC once if needed) and
///    registers the signed Sparse MSIX package.
pub fn install_win11_context_menu(install_dir: &Path) -> Result<Win11InstallMethod> {
    let abs_dir = std::fs::canonicalize(install_dir).unwrap_or_else(|_| install_dir.to_path_buf());
    let clean_dir = crate::matcher::normalize_windows_path(&abs_dir.to_string_lossy());
    let dir_path = Path::new(&clean_dir);

    let health = crate::check_install_files(dir_path);
    let missing = health.all_missing();
    if !missing.is_empty() {
        return Err(LocksmithError::WinApi(format!(
            "Missing required file(s) in {clean_dir}: {}. Re-extract the full release package or check Windows Security Quarantine.",
            missing.join(", ")
        )));
    }

    // Remove any previous version cleanly so re-installing after moving folders succeeds.
    let _ = uninstall_win11_context_menu();

    let manifest_path = dir_path.join(WIN11_MANIFEST_NAME);
    let msix_path = dir_path.join(WIN11_MSIX_NAME);
    let cert_path = dir_path.join(WIN11_CERT_NAME);

    // Path 1: Developer Mode loose registration (zero Admin, zero cert).
    if is_developer_mode_enabled() && manifest_path.exists() {
        let script = format!(
            "$ErrorActionPreference='Stop'; Add-AppxPackage -Path '{}' -ExternalLocation '{}' -Register",
            ps_escape(&manifest_path.to_string_lossy()),
            ps_escape(&clean_dir),
        );
        run_powershell(&script)?;
        return Ok(Win11InstallMethod::DeveloperModeManifest);
    }

    // Path 2: Signed Sparse MSIX (works even with Developer Mode OFF).
    if msix_path.exists() {
        if cert_path.exists() && !is_cert_trusted(&cert_path) {
            import_trusted_certificate(&cert_path)?;
        }

        let script = format!(
            "$ErrorActionPreference='Stop'; Add-AppxPackage -Path '{}' -ExternalLocation '{}'",
            ps_escape(&msix_path.to_string_lossy()),
            ps_escape(&clean_dir),
        );
        run_powershell(&script)?;
        return Ok(Win11InstallMethod::SignedSparseMsix);
    }

    // Fallback: try loose manifest registration anyway and report clear instructions on failure.
    if manifest_path.exists() {
        let script = format!(
            "$ErrorActionPreference='Stop'; Add-AppxPackage -Path '{}' -ExternalLocation '{}' -Register",
            ps_escape(&manifest_path.to_string_lossy()),
            ps_escape(&clean_dir),
        );
        return match run_powershell(&script) {
            Ok(()) => Ok(Win11InstallMethod::DeveloperModeManifest),
            Err(err) => Err(LocksmithError::WinApi(format!(
                "Windows 11 menu registration failed ({err}). Enable Windows Developer Mode (Settings -> System -> For developers) or include {WIN11_MSIX_NAME} + {WIN11_CERT_NAME} in {clean_dir}."
            ))),
        };
    }

    Err(LocksmithError::WinApi(format!(
        "Neither {WIN11_MANIFEST_NAME} nor {WIN11_MSIX_NAME} was found in {clean_dir}."
    )))
}

/// Removes the Windows 11 Sparse MSIX context menu package for the current user.
pub fn uninstall_win11_context_menu() -> Result<()> {
    let script = format!(
        "$ErrorActionPreference='Stop'; Get-AppxPackage -Name '{}' | Remove-AppxPackage",
        ps_escape(WIN11_PACKAGE_NAME)
    );
    run_powershell(&script)
}

fn powershell_exe_path() -> std::path::PathBuf {
    let windir = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    std::path::PathBuf::from(windir)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

fn is_cert_trusted(cert_path: &Path) -> bool {
    let script = format!(
        "$c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2('{}'); \
         $tp = Test-Path ('Cert:\\LocalMachine\\TrustedPeople\\' + $c.Thumbprint); \
         $rt = Test-Path ('Cert:\\LocalMachine\\Root\\' + $c.Thumbprint); \
         if ($tp -and $rt) {{ exit 0 }} else {{ exit 1 }}",
        ps_escape(&cert_path.to_string_lossy())
    );
    let encoded = crate::encode_powershell_command(&script);
    Command::new(powershell_exe_path())
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encoded,
        ])
        .status()
        .is_ok_and(|s| s.success())
}

fn import_trusted_certificate(cert_path: &Path) -> Result<()> {
    let cert_escaped = ps_escape(&cert_path.to_string_lossy());
    let script = format!(
        "$ErrorActionPreference='Stop'; \
         Import-Certificate -FilePath '{cert_escaped}' -CertStoreLocation 'Cert:\\LocalMachine\\Root' | Out-Null; \
         Import-Certificate -FilePath '{cert_escaped}' -CertStoreLocation 'Cert:\\LocalMachine\\TrustedPeople' | Out-Null"
    );

    if super::process::is_elevated() {
        return run_powershell(&script);
    }

    // Prompt UAC once to trust the public signing certificate in LocalMachine stores.
    // Using -EncodedCommand eliminates any command-line quoting or `$`/backtick injection.
    let encoded = crate::encode_powershell_command(&script);
    let verb = to_wide_null("runas");
    let ps_exe = powershell_exe_path();
    let file = to_wide_null(ps_exe.as_os_str());
    let args = to_wide_null(format!(
        "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}"
    ));

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = args.as_ptr();
    sei.nShow = SW_HIDE;

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        return Err(LocksmithError::WinApi(
            "UAC elevation was canceled while trusting FileLocksmithContextMenu.cer. Alternatively, turn on Windows Developer Mode to install without Admin."
                .into(),
        ));
    }

    if let Some(proc_handle) = OwnedHandle::from_raw(sei.hProcess) {
        unsafe {
            WaitForSingleObject(proc_handle.raw(), INFINITE);
        }
        let mut exit_code: u32 = 1;
        unsafe {
            GetExitCodeProcess(proc_handle.raw(), &mut exit_code);
        }
        if exit_code != 0 {
            return Err(LocksmithError::WinApi(format!(
                "Importing signing certificate failed with exit code {exit_code}"
            )));
        }
    }

    Ok(())
}

fn run_powershell(script: &str) -> Result<()> {
    let encoded = crate::encode_powershell_command(script);
    let output = Command::new(powershell_exe_path())
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encoded,
        ])
        .output()?;

    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let detail = if !stderr.is_empty() {
        stderr
    } else if !stdout.is_empty() {
        stdout
    } else {
        format!("PowerShell exited with {}", output.status)
    };
    Err(LocksmithError::WinApi(detail))
}

fn ps_escape(s: &str) -> String {
    s.replace('\'', "''")
}

fn read_hklm_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let wide_key = to_wide_null(subkey);
    let mut hkey: HKEY = ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_key.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let _guard = RegKeyGuard(hkey);

    let wide_val = to_wide_null(value_name);
    let mut data: u32 = 0;
    let mut data_size = std::mem::size_of::<u32>() as u32;
    let res = unsafe {
        RegGetValueW(
            hkey,
            ptr::null(),
            wide_val.as_ptr(),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            ptr::addr_of_mut!(data).cast(),
            &mut data_size,
        )
    };
    if res == ERROR_SUCCESS {
        Some(data)
    } else {
        None
    }
}

fn read_hklm_sz(subkey: &str, value_name: &str) -> Option<String> {
    let wide_key = to_wide_null(subkey);
    let mut hkey: HKEY = ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_key.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    let _guard = RegKeyGuard(hkey);

    let wide_val = to_wide_null(value_name);
    let mut buf = [0u16; 128];
    let mut byte_size = (buf.len() * std::mem::size_of::<u16>()) as u32;
    let res = unsafe {
        RegGetValueW(
            hkey,
            ptr::null(),
            wide_val.as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut byte_size,
        )
    };
    if res == ERROR_SUCCESS {
        Some(wide_buf_to_string(&buf))
    } else {
        None
    }
}
