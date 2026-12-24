//! Native Windows registry helpers for system theme detection and Run-at-Startup.

#[cfg(target_os = "windows")]
mod imp {
    use std::ffi::c_void;
    use std::ptr;

    const HKEY_CURRENT_USER: isize = -2147483647; // 0x80000001
    const RRF_RT_REG_DWORD: u32 = 0x0000_0010;
    const KEY_READ: u32 = 0x0002_0019;
    const KEY_SET_VALUE: u32 = 0x0000_0002;
    const REG_SZ: u32 = 1;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_FILE_NOT_FOUND: u32 = 2;

    const RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const RUN_VALUE_NAME: &str = "PasskeyVault";
    const THEME_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize";
    const THEME_VALUE_NAME: &str = "AppsUseLightTheme";

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn RegGetValueW(
            hkey: isize,
            lp_sub_key: *const u16,
            lp_value: *const u16,
            dw_flags: u32,
            pdw_type: *mut u32,
            pv_data: *mut c_void,
            pcb_data: *mut u32,
        ) -> u32;
        fn RegOpenKeyExW(
            hkey: isize,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut isize,
        ) -> u32;
        fn RegSetValueExW(
            hkey: isize,
            lp_value_name: *const u16,
            reserved: u32,
            dw_type: u32,
            lp_data: *const u8,
            cb_data: u32,
        ) -> u32;
        fn RegDeleteValueW(hkey: isize, lp_value_name: *const u16) -> u32;
        fn RegCloseKey(hkey: isize) -> u32;
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn system_uses_dark_theme() -> bool {
        let sub = wide(THEME_SUBKEY);
        let val = wide(THEME_VALUE_NAME);
        let mut dword: u32 = 0;
        let mut size: u32 = core::mem::size_of::<u32>() as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                sub.as_ptr(),
                val.as_ptr(),
                RRF_RT_REG_DWORD,
                ptr::null_mut(),
                (&mut dword as *mut u32).cast::<c_void>(),
                &mut size,
            )
        };
        if status != ERROR_SUCCESS {
            return true;
        }
        dword == 0
    }

    pub fn is_run_at_startup_enabled() -> bool {
        let sub = wide(RUN_SUBKEY);
        let name = wide(RUN_VALUE_NAME);
        let mut hkey: isize = 0;
        let open = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_READ, &mut hkey) };
        if open != ERROR_SUCCESS {
            return false;
        }
        let mut size: u32 = 0;
        let status = unsafe {
            RegGetValueW(
                hkey,
                ptr::null(),
                name.as_ptr(),
                0x0000_FFFF, // RRF_RT_ANY
                ptr::null_mut(),
                ptr::null_mut(),
                &mut size,
            )
        };
        unsafe { RegCloseKey(hkey) };
        status == ERROR_SUCCESS
    }

    pub fn set_run_at_startup(enabled: bool, start_minimized: bool) -> Result<(), String> {
        let sub = wide(RUN_SUBKEY);
        let name = wide(RUN_VALUE_NAME);
        let mut hkey: isize = 0;
        let open =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
        if open != ERROR_SUCCESS {
            return Err(format!("Could not open Windows Startup registry key (error {open})."));
        }

        let status = if enabled {
            let exe = std::env::current_exe().map_err(|e| {
                unsafe { RegCloseKey(hkey) };
                format!("Could not locate executable path: {e}")
            })?;
            let cmd = super::format_startup_command(&exe.to_string_lossy(), start_minimized);
            let cmd_w = wide(&cmd);
            let bytes = (cmd_w.len() * 2) as u32;
            unsafe { RegSetValueExW(hkey, name.as_ptr(), 0, REG_SZ, cmd_w.as_ptr().cast(), bytes) }
        } else {
            let del = unsafe { RegDeleteValueW(hkey, name.as_ptr()) };
            if del == ERROR_FILE_NOT_FOUND {
                ERROR_SUCCESS
            } else {
                del
            }
        };

        unsafe { RegCloseKey(hkey) };
        if status != ERROR_SUCCESS {
            return Err(format!("Could not update Windows Startup entry (error {status})."));
        }
        Ok(())
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    pub fn system_uses_dark_theme() -> bool {
        true
    }
    pub fn is_run_at_startup_enabled() -> bool {
        false
    }
    pub fn set_run_at_startup(_enabled: bool, _start_minimized: bool) -> Result<(), String> {
        Err("Windows startup integration is only supported on Windows.".to_string())
    }
}

pub use imp::{is_run_at_startup_enabled, set_run_at_startup, system_uses_dark_theme};

pub fn format_startup_command(exe_path: &str, start_minimized: bool) -> String {
    if start_minimized {
        format!("\"{exe_path}\" --minimized")
    } else {
        format!("\"{exe_path}\"")
    }
}

#[cfg(test)]
mod tests {
    use super::format_startup_command;

    #[test]
    fn startup_command_formats_normal_and_minimized() {
        assert_eq!(
            format_startup_command("C:\\Apps\\passkey-vault.exe", false),
            "\"C:\\Apps\\passkey-vault.exe\""
        );
        assert_eq!(
            format_startup_command("C:\\Apps\\passkey-vault.exe", true),
            "\"C:\\Apps\\passkey-vault.exe\" --minimized"
        );
    }
}
