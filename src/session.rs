//! Windows session lock / sleep watcher (`Win + L`, lock screen, suspend).

use std::sync::mpsc;

use rune::Waker;

use crate::state::BgEvent;

#[cfg(target_os = "windows")]
pub fn start_session_lock_watcher(tx: mpsc::Sender<BgEvent>, waker: Waker) {
    use std::ffi::c_void;
    use std::ptr;

    const HWND_MESSAGE: isize = -3;
    const NOTIFY_FOR_THIS_SESSION: u32 = 0;
    const WM_SETTINGCHANGE: u32 = 0x001A;
    const WM_POWERBROADCAST: u32 = 0x0218;
    const PBT_APMSUSPEND: usize = 4;
    const WM_WTSSESSION_CHANGE: u32 = 0x02B1;
    const WTS_SESSION_LOCK: usize = 7;

    #[repr(C)]
    struct WndClassExW {
        cb_size: u32,
        style: u32,
        lpfn_wnd_proc: unsafe extern "system" fn(isize, u32, usize, isize) -> isize,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: isize,
        h_icon: isize,
        h_cursor: isize,
        hbr_background: isize,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
        h_icon_sm: isize,
    }

    #[repr(C)]
    struct Msg {
        hwnd: isize,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt_x: i32,
        pt_y: i32,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
        fn CreateWindowExW(
            dw_ex_style: u32,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: u32,
            x: i32,
            y: i32,
            n_width: i32,
            n_height: i32,
            h_wnd_parent: isize,
            h_menu: isize,
            h_instance: isize,
            lp_param: *const c_void,
        ) -> isize;
        fn DefWindowProcW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
        fn GetMessageW(lp_msg: *mut Msg, hwnd: isize, min: u32, max: u32) -> i32;
        fn TranslateMessage(lp_msg: *const Msg) -> i32;
        fn DispatchMessageW(lp_msg: *const Msg) -> isize;
        fn GetWindowLongPtrW(hwnd: isize, n_index: i32) -> isize;
        fn SetWindowLongPtrW(hwnd: isize, n_index: i32, dw_new_long: isize) -> isize;
    }

    #[link(name = "wtsapi32")]
    unsafe extern "system" {
        fn WTSRegisterSessionNotification(hwnd: isize, dw_flags: u32) -> i32;
    }

    struct WatcherCtx {
        tx: mpsc::Sender<BgEvent>,
        waker: Waker,
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: isize,
        msg: u32,
        w_param: usize,
        l_param: isize,
    ) -> isize {
        const GWLP_USERDATA: i32 = -21;
        let is_lock = (msg == WM_WTSSESSION_CHANGE && w_param == WTS_SESSION_LOCK)
            || (msg == WM_POWERBROADCAST && w_param == PBT_APMSUSPEND);
        if is_lock || msg == WM_SETTINGCHANGE {
            let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const WatcherCtx;
            if !ptr.is_null() {
                let ctx = unsafe { &*ptr };
                let ev = if is_lock {
                    BgEvent::SessionLocked
                } else {
                    BgEvent::SystemThemeChanged(crate::win_sys::system_uses_dark_theme())
                };
                let _ = ctx.tx.send(ev);
                (ctx.waker)();
            }
        }
        unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
    }

    std::thread::spawn(move || {
        const GWLP_USERDATA: i32 = -21;
        let class_name: Vec<u16> = "PasskeyVaultSessionWatcher\0".encode_utf16().collect();
        let wc = WndClassExW {
            cb_size: core::mem::size_of::<WndClassExW>() as u32,
            style: 0,
            lpfn_wnd_proc: wnd_proc,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: 0,
            h_icon: 0,
            h_cursor: 0,
            hbr_background: 0,
            lpsz_menu_name: ptr::null(),
            lpsz_class_name: class_name.as_ptr(),
            h_icon_sm: 0,
        };
        unsafe { RegisterClassExW(&wc) };

        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                0,
                0,
                ptr::null(),
            )
        };
        if hwnd == 0 {
            return;
        }

        let ctx = Box::into_raw(Box::new(WatcherCtx { tx, waker }));
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, ctx as isize);
            WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
        }

        let mut msg = Msg {
            hwnd: 0,
            message: 0,
            w_param: 0,
            l_param: 0,
            time: 0,
            pt_x: 0,
            pt_y: 0,
        };
        while unsafe { GetMessageW(&mut msg, 0, 0, 0) } > 0 {
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    });
}

#[cfg(not(target_os = "windows"))]
pub fn start_session_lock_watcher(_tx: mpsc::Sender<BgEvent>, _waker: Waker) {}
