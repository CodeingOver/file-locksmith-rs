//! Extracts a 32x32 RGBA process icon from a Windows executable path using `SHGetFileInfoW` and GDI.

use super::ntdll::to_wide_null;
use crate::RgbaIcon;
use std::path::Path;
use std::ptr;
use windows_sys::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, DeleteObject, GetDC, GetDIBits, ReleaseDC,
};
use windows_sys::Win32::UI::Shell::{SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGetFileInfoW};
use windows_sys::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO};

const ICON_SIZE: u32 = 32;

/// Extracts the primary shell icon for `exe_path` as a 32x32 RGBA pixel buffer.
pub fn extract_process_icon(exe_path: &Path) -> Option<RgbaIcon> {
    let wide = to_wide_null(exe_path.as_os_str());
    let mut shfi: SHFILEINFOW = unsafe { std::mem::zeroed() };
    let res = unsafe {
        SHGetFileInfoW(
            wide.as_ptr(),
            0,
            &mut shfi,
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        )
    };
    if res == 0 || shfi.hIcon.is_null() {
        return None;
    }

    let hicon = shfi.hIcon;
    let icon = unsafe { hicon_to_rgba(hicon) };
    unsafe {
        DestroyIcon(hicon);
    }
    icon
}

unsafe fn hicon_to_rgba(
    hicon: windows_sys::Win32::UI::WindowsAndMessaging::HICON,
) -> Option<RgbaIcon> {
    let mut icon_info: ICONINFO = unsafe { std::mem::zeroed() };
    if unsafe { GetIconInfo(hicon, &mut icon_info) } == 0 {
        return None;
    }

    let result = (|| {
        if icon_info.hbmColor.is_null() {
            return None;
        }

        let hdc = unsafe { GetDC(ptr::null_mut()) };
        if hdc.is_null() {
            return None;
        }

        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: ICON_SIZE as i32,
                biHeight: -(ICON_SIZE as i32), // top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB,
                biSizeImage: 0,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            },
            bmiColors: [unsafe { std::mem::zeroed() }],
        };

        let pixel_bytes = (ICON_SIZE * ICON_SIZE * 4) as usize;
        let mut color_pixels = vec![0u8; pixel_bytes];
        let lines = unsafe {
            GetDIBits(
                hdc,
                icon_info.hbmColor,
                0,
                ICON_SIZE,
                color_pixels.as_mut_ptr().cast(),
                &mut bmi,
                DIB_RGB_COLORS,
            )
        };

        if lines == 0 {
            unsafe {
                ReleaseDC(ptr::null_mut(), hdc);
            }
            return None;
        }

        // Convert BGRA -> RGBA and check whether the alpha channel is populated.
        let mut has_alpha = false;
        for px in color_pixels.as_chunks_mut::<4>().0 {
            px.swap(0, 2);
            if px[3] != 0 {
                has_alpha = true;
            }
        }

        // Legacy icons without an embedded alpha channel rely on the monochrome AND mask bitmap.
        if !has_alpha && !icon_info.hbmMask.is_null() {
            let mut mask_pixels = vec![0u8; pixel_bytes];
            let mask_lines = unsafe {
                GetDIBits(
                    hdc,
                    icon_info.hbmMask,
                    0,
                    ICON_SIZE,
                    mask_pixels.as_mut_ptr().cast(),
                    &mut bmi,
                    DIB_RGB_COLORS,
                )
            };
            if mask_lines > 0 {
                for (c, m) in color_pixels
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(mask_pixels.as_chunks::<4>().0.iter())
                {
                    // In Windows icon masks, 0 (black) = opaque, 255 (white) = transparent.
                    c[3] = if m[0] == 0 { 255 } else { 0 };
                }
            } else {
                for px in color_pixels.as_chunks_mut::<4>().0 {
                    px[3] = 255;
                }
            }
        }

        unsafe {
            ReleaseDC(ptr::null_mut(), hdc);
        }

        Some(RgbaIcon {
            width: ICON_SIZE,
            height: ICON_SIZE,
            rgba: color_pixels,
        })
    })();

    unsafe {
        if !icon_info.hbmColor.is_null() {
            DeleteObject(icon_info.hbmColor);
        }
        if !icon_info.hbmMask.is_null() {
            DeleteObject(icon_info.hbmMask);
        }
    }

    result
}
