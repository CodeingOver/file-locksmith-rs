#![cfg(windows)]

use locksmith_shell_ext::{
    CLSID_FILE_LOCKSMITH_COMMAND, DllCanUnloadNow, DllGetClassObject, MENU_TITLE,
};
use std::ffi::c_void;
use windows::Win32::Foundation::{CLASS_E_CLASSNOTAVAILABLE, S_FALSE, S_OK};
use windows::Win32::System::Com::{CoTaskMemFree, IClassFactory};
use windows::Win32::System::Ole::IObjectWithSite;
use windows::Win32::UI::Shell::{ECF_DEFAULT, ECS_ENABLED, IExplorerCommand};
use windows_core::{GUID, Interface};

#[test]
fn rejects_unknown_clsid() {
    let fake_clsid = GUID::from_u128(0x11111111_2222_3333_4444_555555555555);
    let mut ptr: *mut c_void = std::ptr::null_mut();
    let hr = unsafe { DllGetClassObject(&fake_clsid, &IClassFactory::IID, &mut ptr) };
    assert_eq!(hr, CLASS_E_CLASSNOTAVAILABLE);
    assert!(ptr.is_null());
}

#[test]
fn activates_iexplorer_command_and_unloads_cleanly() {
    assert_eq!(unsafe { DllCanUnloadNow() }, S_OK);

    {
        let mut raw_factory: *mut c_void = std::ptr::null_mut();
        let hr = unsafe {
            DllGetClassObject(
                &CLSID_FILE_LOCKSMITH_COMMAND,
                &IClassFactory::IID,
                &mut raw_factory,
            )
        };
        assert_eq!(hr, S_OK);
        assert!(!raw_factory.is_null());

        let factory: IClassFactory = unsafe { IClassFactory::from_raw(raw_factory) };
        assert_eq!(unsafe { DllCanUnloadNow() }, S_FALSE);

        let cmd: IExplorerCommand = unsafe {
            factory
                .CreateInstance(None)
                .expect("CreateInstance(IExplorerCommand)")
        };

        let title_pwstr = unsafe { cmd.GetTitle(None).expect("GetTitle") };
        let title = unsafe { title_pwstr.to_string().expect("UTF-16 title") };
        unsafe { CoTaskMemFree(Some(title_pwstr.0.cast())) };
        assert_eq!(title, MENU_TITLE);

        let icon_pwstr = unsafe { cmd.GetIcon(None).expect("GetIcon") };
        let icon = unsafe { icon_pwstr.to_string().expect("UTF-16 icon") };
        unsafe { CoTaskMemFree(Some(icon_pwstr.0.cast())) };
        assert!(
            icon.ends_with(".ico") || icon.ends_with(",0"),
            "unexpected icon spec: {icon}"
        );

        let canonical = unsafe { cmd.GetCanonicalName().expect("GetCanonicalName") };
        assert_eq!(canonical, CLSID_FILE_LOCKSMITH_COMMAND);

        let flags = unsafe { cmd.GetFlags().expect("GetFlags") };
        assert_eq!(flags, ECF_DEFAULT.0 as u32);

        let state = unsafe { cmd.GetState(None, false).expect("GetState") };
        assert_eq!(state, ECS_ENABLED.0 as u32);

        let site_iface: IObjectWithSite = cmd.cast().expect("IObjectWithSite QueryInterface");
        unsafe { site_iface.SetSite(None).expect("SetSite(None)") };
    }

    assert_eq!(
        unsafe { DllCanUnloadNow() },
        S_OK,
        "DllCanUnloadNow must return S_OK once all COM objects are released"
    );
}
