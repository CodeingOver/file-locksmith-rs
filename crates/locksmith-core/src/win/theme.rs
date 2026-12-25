//! Reads Windows 10/11 system app theme preference (`AppsUseLightTheme`).

use super::ntdll::to_wide_null;
use std::ptr;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, RRF_RT_REG_DWORD, RegCloseKey, RegGetValueW, RegOpenKeyExW,
};

const PERSONALIZE_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";

/// Returns `true` when Windows apps are configured to use Dark Mode.
pub fn is_windows_dark_mode() -> bool {
    let wide_key = to_wide_null(PERSONALIZE_KEY);
    let mut hkey: HKEY = ptr::null_mut();
    let status =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, wide_key.as_ptr(), 0, KEY_READ, &mut hkey) };
    if status != ERROR_SUCCESS {
        return true;
    }

    let wide_val = to_wide_null("AppsUseLightTheme");
    let mut data: u32 = 0;
    let mut data_size = std::mem::size_of::<u32>() as u32;
    let get_status = unsafe {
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
    unsafe {
        RegCloseKey(hkey);
    }

    if get_status != ERROR_SUCCESS {
        true
    } else {
        data == 0
    }
}
