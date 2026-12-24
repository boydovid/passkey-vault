//! Passkey Vault — Native Windows desktop passkey viewer built with Rune and Win32 WebAuthn.
#![windows_subsystem = "windows"]

mod backend;
mod icons;
mod lock;
mod prefs;
mod session;
mod state;
mod theme;
mod updater;
mod win_sys;

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rune::tok::{radius, type_};
use rune::{
    App, AppSpec, ChromeInsets, ClipboardOffer, CloseResponse, Color, Cx, El, Key, KeyEvent,
    ScrollSpec, TextEdit, Titlebar, Tray, TrayEvent, TrayIcon, TrayItem, TraySpec, Tx, col, el,
    row, text, text_input,
};

use crate::lock::BiometricStatus;
use backend::{DemoStore, Passkey, PasskeyStore, WindowsHelloStore, domain_monogram};
use icons::ui_icon;
use state::{
    AppState, BannerKind, CopiedField, EncodingKind, FilterKind, PendingDelete, ThemeMode, Toast,
};
use theme::{Palette, space};

static LAST_COMPACT: AtomicBool = AtomicBool::new(false);
static LAST_WIN_W: AtomicU32 = AtomicU32::new(1040);
static LAST_WIN_H: AtomicU32 = AtomicU32::new(700);
static APP_HANDLE: OnceLock<rune::AppHandle<AppState>> = OnceLock::new();
/// One-shot request to focus the lock screen passcode field once it renders.
static LOCK_FOCUS_PENDING: AtomicBool = AtomicBool::new(false);
const TITLEBAR_HEIGHT: f32 = 42.0;

fn init_live() -> AppState {
    AppState::new(Arc::new(WindowsHelloStore::new()))
}

fn init_demo_interactive() -> AppState {
    AppState::new(Arc::new(DemoStore::with_delay(Duration::from_millis(350))))
}

fn init_demo_instant() -> AppState {
    AppState::new(Arc::new(DemoStore::new()))
}

/// Named UI states, shared by `AppSpec.scenes` (framework tooling) and the
/// `--scene <name>` flag, which applies one at startup for screenshots.
const SCENES: &[(&str, fn(&mut AppState))] = &[
    ("default", |_| {}),
    ("light", |s| s.dark_mode = false),
    ("grouped", |s| s.group_by_domain = true),
    ("search", |s| {
        s.search = TextEdit::new("github");
        s.ensure_valid_selection();
    }),
    ("filter-synced", |s| {
        s.filter = FilterKind::Synced;
        s.ensure_valid_selection();
    }),
    ("delete-confirm", |s| s.request_delete()),
    ("loading", |s| s.loading = true),
    ("bulk", |s| s.bulk_mode = true),
    ("shortcuts", |s| s.show_shortcuts = true),
    ("compact-drawer", |s| s.drawer_open = true),
    ("app-menu", |s| s.app_menu_open = true),
    ("lock", |s| s.locked = true),
    ("lock-setup", |s| s.show_settings = true),
];

/// AppSpec.setup hook: install the waker, then check for a stored passcode.
/// Headless runs (--snap / scene listing) never touch the Credential Manager,
/// so unit tests and snapshot tooling can't be locked out. `--scene` likewise
/// skips the passcode check and applies the named state directly, which keeps
/// screenshot runs free of Windows Hello prompts.
fn app_setup(s: &mut AppState, w: rune::Waker) {
    s.set_waker(w.clone());
    let args: Vec<String> = std::env::args().collect();
    let headless = args.iter().any(|a| {
        a == "--snap" || a == "--list-scenes" || a == "--list-stories"
    });
    let scene = args
        .iter()
        .position(|a| a == "--scene")
        .and_then(|i| args.get(i + 1));
    if !headless && scene.is_none() {
        s.load_user_prefs();
        s.init_lock();
        if s.locked {
            LOCK_FOCUS_PENDING.store(true, Ordering::Relaxed);
        }
        s.start_quiet_update_check();
        session::start_session_lock_watcher(s.bg_sender(), w.clone());
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_secs(10));
            w();
        });
    }
    if let Some(name) = scene {
        if let Some((_, apply)) = SCENES.iter().find(|(n, _)| n == name) {
            apply(s);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let demo = args.iter().any(|a| a == "--demo");
    let headless = args
        .iter()
        .any(|a| a == "--snap" || a == "--list-scenes" || a == "--list-stories");
    let scene = args.iter().position(|a| a == "--scene").is_some();
    let start_minimized = args.iter().any(|a| a == "--minimized");

    if args.iter().any(|a| a == "--list-count") {
        let store: Box<dyn PasskeyStore> = if demo {
            Box::new(DemoStore::new())
        } else {
            Box::new(WindowsHelloStore::new())
        };
        let label = if demo {
            "Demo passkeys"
        } else {
            "Windows Hello platform passkeys"
        };
        match store.list() {
            Ok(list) => println!("{label}: {}", list.len()),
            Err(err) => {
                eprintln!("Error: {err}");
                std::process::exit(1);
            }
        }
        return;
    }

    let _ = rune::set_app_icon(include_bytes!("../assets/app-icon.png"));

    let init_fn: fn() -> AppState = if demo {
        if headless || scene {
            init_demo_instant
        } else {
            init_demo_interactive
        }
    } else {
        init_live
    };

    let (init_w, init_h) = if !headless && !scene {
        let p = prefs::load_prefs();
        LAST_WIN_W.store(p.window_w, Ordering::Relaxed);
        LAST_WIN_H.store(p.window_h, Ordering::Relaxed);
        (p.window_w as f32, p.window_h as f32)
    } else {
        (1040.0, 700.0)
    };

    let app = App::new(AppSpec::<AppState> {
        min_size: Some((440.0, 480.0)),
        setup: Some(app_setup),
        poll: Some(|s, _now, tx| {
            let was_locked = s.locked;
            let mut changed = s.poll_background();
            if s.take_due_clipboard_clear() {
                let _ = rune::clipboard::clipboard_write_formats(ClipboardOffer::new().text(""));
                changed = true;
            }
            if s.locked && (!was_locked || LOCK_FOCUS_PENDING.swap(false, Ordering::Relaxed)) {
                tx.focus_when_shown("lock-passcode", false);
            }
            changed
        }),
        on_key: Some(on_global_key),
        scenes: SCENES,
        ..AppSpec::new("Passkey Vault", (init_w, init_h), init_fn, view)
    })
    .titlebar(Titlebar::new(TITLEBAR_HEIGHT));

    let handle = app.handle();
    let _ = APP_HANDLE.set(handle.clone());
    let app = app
        .on_close_request(|s, _tx| {
            s.set_window_size(
                LAST_WIN_W.load(Ordering::Relaxed),
                LAST_WIN_H.load(Ordering::Relaxed),
            );
            if s.minimize_to_tray {
                if s.lock_enabled && !s.locked && !s.verifying {
                    s.lock_now();
                    LOCK_FOCUS_PENDING.store(true, Ordering::Relaxed);
                }
                if let Some(h) = APP_HANDLE.get() {
                    h.hide();
                }
                CloseResponse::Defer
            } else {
                CloseResponse::Close
            }
        })
        .on_close(|s, _| {
            s.set_window_size(
                LAST_WIN_W.load(Ordering::Relaxed),
                LAST_WIN_H.load(Ordering::Relaxed),
            );
        });

    let _tray = if !headless && !scene {
        let icon = TrayIcon::from_png_resized(include_bytes!("../assets/app-icon.png"), 32)
            .unwrap_or_else(|_| TrayIcon::rgba(16, 16, vec![255; 16 * 16 * 4]));
        let spec = TraySpec::new("dev.passkeyvault.app", "Passkey Vault", icon).menu(vec![
            TrayItem::Action {
                id: "show".to_string(),
                label: "Show Passkey Vault".to_string(),
                enabled: true,
            },
            TrayItem::Action {
                id: "lock".to_string(),
                label: "Lock vault".to_string(),
                enabled: true,
            },
            TrayItem::Separator,
            TrayItem::Action {
                id: "quit".to_string(),
                label: "Quit".to_string(),
                enabled: true,
            },
        ]);
        Tray::new(spec, move |ev| match ev {
            TrayEvent::Activate { .. } => {
                handle.show();
                handle.focus();
            }
            TrayEvent::Menu(id) => match id.as_str() {
                "show" => {
                    handle.show();
                    handle.focus();
                }
                "lock" => {
                    handle.update(|s, _| {
                        if s.lock_enabled {
                            s.lock_now();
                            LOCK_FOCUS_PENDING.store(true, Ordering::Relaxed);
                        }
                    });
                }
                "quit" => {
                    rune::tray::remove_all();
                    std::process::exit(0);
                }
                _ => {}
            },
            _ => {}
        })
        .ok()
    } else {
        None
    };

    let handle_for_min = APP_HANDLE.get().cloned();
    if start_minimized && !headless && !scene {
        if let Some(h) = handle_for_min {
            h.hide();
        }
    }

    app.run();
}

fn copy_text(s: &mut AppState, field: CopiedField, value: String) {
    if value == "—" || value.is_empty() {
        return;
    }
    match rune::clipboard::clipboard_write_formats(ClipboardOffer::new().text(value)) {
        Ok(()) => {
            s.mark_copied(field);
        }
        Err(err) => {
            s.set_toast(BannerKind::Error, format!("Clipboard unavailable: {err}"));
        }
    }
}

fn on_global_key(s: &mut AppState, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if s.locked {
        // The lock screen owns Enter; every other key falls through to the
        // focused passcode field.
        if ev.key == Key::Enter {
            s.submit_passcode();
            return true;
        }
        return false;
    }
    s.touch_activity();
    if ev.key == Key::Command('l') && s.lock_enabled && !s.verifying && !s.installing_update {
        s.app_menu_open = false;
        s.show_shortcuts = false;
        s.pending_delete = None;
        s.lock_now();
        LOCK_FOCUS_PENDING.store(true, Ordering::Relaxed);
        return true;
    }
    if ev.key == Key::Command(',') && !s.verifying && !s.installing_update {
        if s.show_settings {
            s.close_settings();
        } else {
            s.app_menu_open = false;
            s.show_shortcuts = false;
            s.open_settings();
        }
        return true;
    }
    if s.app_menu_open {
        if ev.key == Key::Escape {
            s.app_menu_open = false;
            return true;
        }
        return false;
    }
    if s.available_update.is_some() {
        if ev.key == Key::Escape {
            s.dismiss_update();
            return true;
        }
        return false;
    }
    if s.show_shortcuts {
        if ev.key == Key::Escape {
            s.show_shortcuts = false;
            return true;
        }
        return false;
    }
    if s.pending_delete.is_some() {
        if ev.key == Key::Escape {
            s.cancel_delete();
            return true;
        }
        if ev.key == Key::Enter {
            s.confirm_delete();
            return true;
        }
        return false;
    }
    if s.show_settings {
        if ev.key == Key::Escape {
            s.close_settings();
            return true;
        }
        if ev.key == Key::Command('b') {
            if LAST_COMPACT.load(Ordering::Relaxed) {
                s.drawer_open = !s.drawer_open;
            } else {
                s.sidebar_open = !s.sidebar_open;
            }
            return true;
        }
        return false;
    }
    match ev.key {
        Key::Command('f') => {
            if LAST_COMPACT.load(Ordering::Relaxed) {
                s.drawer_open = true;
            } else {
                s.sidebar_open = true;
            }
            tx.focus("search-input", true);
            true
        }
        Key::Command('b') => {
            if LAST_COMPACT.load(Ordering::Relaxed) {
                s.drawer_open = !s.drawer_open;
            } else {
                s.sidebar_open = !s.sidebar_open;
            }
            true
        }
        Key::Command('c') if ev.mods.shift => {
            if let Some(pk) = s.selected_passkey() {
                let formatted = s.format_bytes(&pk.credential_id);
                copy_text(s, CopiedField::CredentialId, formatted);
                return true;
            }
            false
        }
        Key::Function(5) => {
            s.start_refresh();
            true
        }
        Key::Down => {
            s.select_next();
            true
        }
        Key::Up => {
            s.select_prev();
            true
        }
        Key::Delete if tx.focused() != Some("search-input") => {
            if s.bulk_mode && !s.bulk_selected.is_empty() {
                s.request_bulk_delete();
                return true;
            }
            s.request_delete();
            true
        }
        Key::Text(ref t) if t == "?" && tx.focused() != Some("search-input") => {
            s.show_shortcuts = !s.show_shortcuts;
            true
        }
        Key::Escape => {
            if s.drawer_open {
                s.drawer_open = false;
                return true;
            }
            if s.bulk_mode {
                s.toggle_bulk_mode();
                return true;
            }
            if !s.search.text.is_empty() {
                s.search = TextEdit::new("");
                s.ensure_valid_selection();
                return true;
            }
            false
        }
        _ => false,
    }
}

fn view(s: &AppState, cx: &mut Cx<AppState>) -> El {
    let p = Palette::for_mode(s.dark_mode);
    cx.caption_color(p.fg);
    cx.titlebar_height(TITLEBAR_HEIGHT);
    let insets = cx.chrome_insets();
    let visible = s.visible_passkeys();
    let [_, _, vw, vh] = cx.visible_viewport();
    if vw >= 440.0 && vh >= 480.0 {
        LAST_WIN_W.store(vw.round() as u32, Ordering::Relaxed);
        LAST_WIN_H.store(vh.round() as u32, Ordering::Relaxed);
    }
    let is_compact = vw < 760.0;
    LAST_COMPACT.store(is_compact, Ordering::Relaxed);

    if s.locked {
        return lock_screen(s, p, vw);
    }

    let mut workspace = row()
        .key("workspace")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .fill(p.bg);

    let right_panel = if s.show_settings {
        settings_page(s, p, is_compact)
    } else {
        inspector(s, p, is_compact)
    };

    if is_compact {
        workspace = workspace.child(
            el().grow(1.0)
                .h_full()
                .min_h(0.0)
                .px(space::SM)
                .pb(space::SM)
                .child(right_panel),
        );
        if s.drawer_open {
            let drawer_w = (vw - 44.0).clamp(260.0, 320.0);
            workspace = workspace
                .child(
                    el().key("drawer-scrim")
                        .absolute(drawer_w, 0.0)
                        .w((vw - drawer_w).max(0.0))
                        .h_full()
                        .fill(Color::BLACK.alpha(0.55))
                        .on_press(|s: &mut AppState| s.drawer_open = false),
                )
                .child(
                    row()
                        .key("drawer-panel")
                        .absolute(0.0, 0.0)
                        .h_full()
                        .on_press(|_: &mut AppState| {})
                        .child(sidebar(s, p, &visible, true, drawer_w))
                        .child(el().w(1.0).h_full().fill(p.border_strong)),
                );
        }
    } else if s.sidebar_open {
        workspace = workspace
            .child(sidebar(s, p, &visible, false, 296.0))
            .child(
                el().grow(1.0)
                    .h_full()
                    .min_h(0.0)
                    .pr(space::SM)
                    .pb(space::SM)
                    .child(right_panel),
            );
    } else {
        workspace = workspace.child(
            el().grow(1.0)
                .h_full()
                .min_h(0.0)
                .px(space::SM)
                .pb(space::SM)
                .child(right_panel),
        );
    }

    let mut root = col()
        .key("root")
        .w_full()
        .h_full()
        .fill(p.bg)
        .child(top_bar(s, p, insets, vw, is_compact))
        .child(workspace);

    if let Some(toast) = &s.toast {
        root = root.child(floating_toast(toast, p, vw, vh));
    }

    if s.app_menu_open {
        root = root
            .child(
                el().key("app-menu-scrim")
                    .absolute(0.0, 0.0)
                    .w_full()
                    .h_full()
                    .fill(Color::TRANSPARENT)
                    .on_press(|s: &mut AppState| s.app_menu_open = false),
            )
            .child(app_menu_popover(s, p, insets, is_compact));
    }

    if s.pending_delete.is_some() {
        root = root.child(delete_modal(s, p, vw));
    } else if let Some(info) = &s.available_update {
        root = root.child(update_modal(info, s.installing_update, p, vw));
    } else if s.show_shortcuts {
        root = root.child(shortcuts_modal(p, vw));
    }

    root
}

fn top_bar(
    s: &AppState,
    p: Palette,
    insets: ChromeInsets,
    vw: f32,
    is_compact: bool,
) -> El {
    let mut btn_row = row()
        .gap(4.0)
        .center_y()
        .child(ui_icon(&icons::VAULT_LOGO, 16.0, p.fg));
    if s.quiet_update.is_some() {
        btn_row = btn_row.child(el().size(6.0, 6.0).radius(3.0).fill(p.primary));
    }
    btn_row = btn_row.child(ui_icon(&icons::CHEVRON_DOWN, 12.0, p.muted_fg));

    let app_menu_btn = el()
        .key("app-menu-btn")
        .h(28.0)
        .px(space::XS)
        .radius(6.0)
        .fill(if s.app_menu_open {
            p.row_selected
        } else {
            Color::TRANSPARENT
        })
        .hover(p.row_hover)
        .center_y()
        .child(btn_row)
        .on_press(|s: &mut AppState| s.app_menu_open = !s.app_menu_open);

    let sidebar_icon = if is_compact {
        &icons::MENU
    } else {
        &icons::PANEL_LEFT
    };
    let sidebar_active = if is_compact {
        s.drawer_open
    } else {
        s.sidebar_open
    };
    let sidebar_btn = el()
        .key("sidebar-toggle-btn")
        .size(28.0, 28.0)
        .radius(6.0)
        .fill(Color::TRANSPARENT)
        .hover(p.row_hover)
        .center()
        .child(ui_icon(
            sidebar_icon,
            15.0,
            if sidebar_active { p.fg } else { p.muted_fg },
        ))
        .on_press(move |s: &mut AppState| {
            if is_compact {
                s.drawer_open = !s.drawer_open;
            } else {
                s.sidebar_open = !s.sidebar_open;
            }
        });

    let mut left = row()
        .gap(space::XS)
        .center_y()
        .child(app_menu_btn)
        .child(sidebar_btn);

    if s.store.is_demo() && vw >= 480.0 {
        left = left.child(
            el().px(6.0)
                .py(2.0)
                .radius(5.0)
                .fill(p.warning_soft)
                .child(text("Demo").font(type_::LABEL).color(p.warning_fg)),
        );
    }

    if s.loading {
        left = left.child(
            row()
                .px(6.0)
                .py(2.0)
                .gap(space::XS)
                .radius(5.0)
                .fill(p.muted_surface)
                .center_y()
                .child(ui_icon(&icons::REFRESH, 12.0, p.primary))
                .child(text("Refreshing…").font(type_::LABEL).color(p.muted_fg)),
        );
    }

    let breadcrumb = if !is_compact && vw >= 640.0 {
        if s.show_settings {
            row()
                .grow(1.0)
                .min_w(0.0)
                .pl(space::MD)
                .center_y()
                .child(text("Settings").font(type_::LABEL).color(p.fg))
        } else if let Some(pk) = s.selected_passkey() {
            let domain = if pk.rp_id.is_empty() {
                "Unknown domain"
            } else {
                &pk.rp_id
            };
            row()
                .grow(1.0)
                .min_w(0.0)
                .gap(6.0)
                .center_y()
                .pl(space::MD)
                .child(text(domain.to_string()).font(type_::LABEL).color(p.muted_fg))
                .child(text("/").font(type_::LABEL).color(p.muted_fg.alpha(0.5)))
                .child(
                    text(pk.account_label().to_string())
                        .min_w(0.0)
                        .truncate()
                        .font(type_::LABEL)
                        .color(p.fg),
                )
        } else {
            row()
                .grow(1.0)
                .min_w(0.0)
                .pl(space::MD)
                .center_y()
                .child(text("Passkey Vault").font(type_::LABEL).color(p.muted_fg))
        }
    } else {
        el().grow(1.0)
    };

    let pad_x = if is_compact { space::SM } else { space::MD };
    row().key("titlebar")
        .w_full()
        .h(TITLEBAR_HEIGHT)
        .pl(insets.leading + pad_x)
        .pr(insets.trailing + pad_x)
        .gap(space::SM)
        .center_y()
        .fill(p.bg)
        .window_drag()
        .child(left)
        .child(breadcrumb)
}

fn app_menu_popover(s: &AppState, p: Palette, insets: ChromeInsets, is_compact: bool) -> El {
    let pad_x = if is_compact { space::SM } else { space::MD };
    let x = insets.leading + pad_x;
    let y = TITLEBAR_HEIGHT + 2.0;

    let version_str = concat!("v", env!("CARGO_PKG_VERSION"));
    let mode_label = if s.store.is_demo() {
        "Demo Mode"
    } else {
        "Windows Hello"
    };

    let header = row()
        .w_full()
        .px(space::MD)
        .py(space::SM)
        .gap(space::SM)
        .center_y()
        .child(
            el().size(28.0, 28.0)
                .radius(7.0)
                .fill(p.primary)
                .center()
                .child(ui_icon(&icons::VAULT_LOGO, 15.0, p.on_primary)),
        )
        .child(
            col()
                .grow(1.0)
                .gap(2.0)
                .child(text("Passkey Vault").font(type_::LABEL).color(p.fg))
                .child(
                    row()
                        .gap(space::XS)
                        .center_y()
                        .child(
                            text(version_str)
                                .font(
                                    type_::MONO_CAPTION
                                        .family(rune::Family::Named("Consolas, ui-monospace")),
                                )
                                .color(p.muted_fg),
                        )
                        .child(text("·").font(type_::LABEL).color(p.muted_fg))
                        .child(text(mode_label).font(type_::LABEL).color(p.muted_fg)),
                ),
        );

    let refresh_item = menu_row(
        "menu-refresh",
        &icons::REFRESH,
        if s.loading {
            "Refreshing passkeys…"
        } else {
            "Refresh passkeys"
        },
        Some("F5"),
        p,
    )
    .on_press(|s: &mut AppState| {
        s.app_menu_open = false;
        s.start_refresh();
    });

    let theme_item = menu_row(
        "menu-theme",
        if s.dark_mode {
            &icons::SUN
        } else {
            &icons::MOON
        },
        if s.dark_mode {
            "Switch to Light mode"
        } else {
            "Switch to Dark mode"
        },
        None,
        p,
    )
    .on_press(|s: &mut AppState| {
        s.toggle_dark_mode();
        s.app_menu_open = false;
    });

    let shortcuts_item = menu_row(
        "menu-shortcuts",
        &icons::KEYBOARD,
        "Keyboard shortcuts",
        Some("?"),
        p,
    )
    .on_press(|s: &mut AppState| {
        s.app_menu_open = false;
        s.show_shortcuts = true;
    });

    let update_item = if let Some(info) = &s.quiet_update {
        row()
            .key("menu-check-updates")
            .w_full()
            .px(space::MD)
            .py(space::SM)
            .gap(space::SM)
            .radius(8.0)
            .hover(p.row_hover)
            .center_y()
            .child(ui_icon(&icons::UPDATE_CHECK, 14.0, p.primary))
            .child(text("Update available").grow(1.0).font(type_::LABEL).color(p.fg))
            .child(
                text(info.tag.clone())
                    .font(
                        type_::MONO_CAPTION
                            .family(rune::Family::Named("Consolas, ui-monospace")),
                    )
                    .color(p.primary),
            )
            .on_press(|s: &mut AppState| {
                s.app_menu_open = false;
                s.open_quiet_update();
            })
    } else {
        menu_row(
            "menu-check-updates",
            &icons::UPDATE_CHECK,
            if s.checking_updates {
                "Checking for updates…"
            } else {
                "Check for Updates"
            },
            Some(version_str),
            p,
        )
        .on_press(|s: &mut AppState| {
            s.app_menu_open = false;
            s.start_check_updates();
        })
    };

    let mut menu = col()
        .key("app-menu-popover")
        .absolute(x, y)
        .w(272.0)
        .padding(space::XS)
        .gap(2.0)
        .radius(12.0)
        .fill(p.surface_elevated)
        .border(1.0, p.border_strong)
        .on_press(|_: &mut AppState| {})
        .child(header)
        .child(el().w_full().h(1.0).fill(p.border))
        .child(refresh_item)
        .child(theme_item)
        .child(shortcuts_item)
        .child(el().w_full().h(1.0).fill(p.border))
        .child(update_item);

    if s.lock_enabled {
        menu = menu
            .child(el().w_full().h(1.0).fill(p.border))
            .child(
                menu_row("menu-lock", &icons::LOCK, "Lock vault", Some("Ctrl + L"), p).on_press(
                    |s: &mut AppState| {
                        s.app_menu_open = false;
                        s.lock_now();
                        LOCK_FOCUS_PENDING.store(true, Ordering::Relaxed);
                    },
                ),
            );
    }

    menu
}

fn menu_row(
    key: &'static str,
    ic: &'static rune::Icon,
    label: &'static str,
    hint: Option<&'static str>,
    p: Palette,
) -> El {
    let mut r = row()
        .key(key)
        .w_full()
        .px(space::MD)
        .py(space::SM)
        .gap(space::SM)
        .radius(8.0)
        .hover(p.row_hover)
        .center_y()
        .child(ui_icon(ic, 14.0, p.muted_fg))
        .child(text(label).grow(1.0).font(type_::LABEL).color(p.fg));

    if let Some(h) = hint {
        r = r.child(
            text(h)
                .font(
                    type_::MONO_CAPTION
                        .family(rune::Family::Named("Consolas, ui-monospace")),
                )
                .color(p.muted_fg),
        );
    }

    r
}

fn floating_toast(toast: &Toast, p: Palette, vw: f32, vh: f32) -> El {
    let (bg, fg, ic) = match toast.kind {
        BannerKind::Success => (p.surface_elevated, p.accent, &icons::CHECK),
        BannerKind::Error => (p.surface_elevated, p.destructive, &icons::ALERT_TRIANGLE),
    };
    let border_col = match toast.kind {
        BannerKind::Success => p.accent.alpha(0.45),
        BannerKind::Error => p.destructive.alpha(0.55),
    };
    let w = (vw - 32.0).clamp(240.0, 360.0);
    let x = (vw - w - 16.0).max(16.0);
    let y = (vh - 72.0).max(72.0);

    row()
        .key("floating-toast")
        .absolute(x, y)
        .w(w)
        .px(space::MD)
        .py(space::SM)
        .gap(space::SM)
        .radius(radius::MD)
        .fill(bg)
        .border(1.0, border_col)
        .center_y()
        .justify_between()
        .child(
            row()
                .grow(1.0)
                .min_w(0.0)
                .gap(space::SM)
                .center_y()
                .child(ui_icon(ic, 15.0, fg))
                .child(
                    text(toast.message.clone())
                        .grow(1.0)
                        .wrap()
                        .font(type_::LABEL)
                        .color(p.fg),
                ),
        )
        .child(
            el().key("toast-dismiss")
                .size(24.0, 24.0)
                .radius(radius::SM)
                .hover(p.row_hover)
                .center()
                .child(ui_icon(&icons::X_CLOSE, 13.0, p.muted_fg))
                .on_press(|s: &mut AppState| s.toast = None),
        )
}

fn sidebar(
    s: &AppState,
    p: Palette,
    visible: &[&Passkey],
    is_drawer: bool,
    width: f32,
) -> El {
    let mut search_box = row()
        .w_full()
        .h(32.0)
        .px(space::SM)
        .gap(space::SM)
        .radius(8.0)
        .fill(p.muted_surface)
        .border(1.0, p.border)
        .center_y()
        .child(ui_icon(&icons::SEARCH, 13.0, p.muted_fg))
        .child(
            text_input(&s.search, type_::BODY)
                .key("search-input")
                .label("Search passkeys")
                .single_line()
                .grow(1.0)
                .color(p.fg)
                .placeholder("Search domain, user, or ID", p.muted_fg)
                .on_edit(|s: &mut AppState| &mut s.search)
                .on_input_change(|s: &mut AppState, _| s.ensure_valid_selection()),
        );

    if !s.search.text.is_empty() {
        search_box = search_box.child(
            el().key("clear-search-btn")
                .size(20.0, 20.0)
                .radius(5.0)
                .hover(p.row_hover)
                .center()
                .child(ui_icon(&icons::X_CLOSE, 12.0, p.muted_fg))
                .on_press(|s: &mut AppState| {
                    s.search = TextEdit::new("");
                    s.ensure_valid_selection();
                }),
        );
    }

    let (all_n, synced_n, device_n) = s.filter_counts();
    let filters = row()
        .w_full()
        .padding(2.0)
        .gap(2.0)
        .radius(8.0)
        .fill(p.muted_surface)
        .child(filter_pill("All", all_n, FilterKind::All, s.filter, p))
        .child(filter_pill(
            "Synced",
            synced_n,
            FilterKind::Synced,
            s.filter,
            p,
        ))
        .child(filter_pill(
            "Device",
            device_n,
            FilterKind::DeviceOnly,
            s.filter,
            p,
        ));

    let sort_btn = row()
        .key("sort-btn")
        .px(space::SM)
        .py(4.0)
        .gap(space::XS)
        .radius(6.0)
        .fill(Color::TRANSPARENT)
        .hover(p.row_hover)
        .center_y()
        .child(ui_icon(&icons::ARROW_UP_DOWN, 12.0, p.muted_fg))
        .child(text(s.sort.label()).font(type_::LABEL).color(p.muted_fg))
        .on_press(|s: &mut AppState| s.cycle_sort());

    let group_pill = el()
        .key("group-toggle")
        .px(space::SM)
        .py(4.0)
        .radius(6.0)
        .fill(if s.group_by_domain {
            p.row_selected
        } else {
            Color::TRANSPARENT
        })
        .hover(if s.group_by_domain {
            p.row_selected
        } else {
            p.row_hover
        })
        .child(
            text("Group")
                .font(type_::LABEL)
                .color(if s.group_by_domain {
                    p.on_row_selected
                } else {
                    p.muted_fg
                }),
        )
        .on_press(|s: &mut AppState| s.toggle_group_by_domain());

    let select_btn = row()
        .key("bulk-mode-btn")
        .px(space::SM)
        .py(4.0)
        .gap(space::XS)
        .radius(6.0)
        .fill(if s.bulk_mode {
            p.row_selected
        } else {
            Color::TRANSPARENT
        })
        .hover(if s.bulk_mode {
            p.row_selected
        } else {
            p.row_hover
        })
        .center_y()
        .child(ui_icon(
            if s.bulk_mode {
                &icons::CHECK_SQUARE
            } else {
                &icons::SQUARE
            },
            12.0,
            if s.bulk_mode {
                p.on_row_selected
            } else {
                p.muted_fg
            },
        ))
        .child(
            text(if s.bulk_mode { "Done" } else { "Select" })
                .font(type_::LABEL)
                .color(if s.bulk_mode {
                    p.on_row_selected
                } else {
                    p.muted_fg
                }),
        )
        .on_press(|s: &mut AppState| s.toggle_bulk_mode());

    let utility_row = row()
        .w_full()
        .justify_between()
        .center_y()
        .child(sort_btn)
        .child(row().gap(2.0).center_y().child(group_pill).child(select_btn));

    let dup_keys = s.duplicate_keys();
    let dup_count = s.duplicate_count();

    let mut list = col().key("passkey-list").w_full().gap(2.0);

    if dup_count > 0 {
        let dup_active = s.filter == FilterKind::Duplicates;
        list = list.child(
            row()
                .key("duplicates-filter-chip")
                .w_full()
                .px(space::SM)
                .py(6.0)
                .gap(space::SM)
                .radius(8.0)
                .fill(if dup_active {
                    p.warning_soft
                } else {
                    p.muted_surface
                })
                .border(1.0, p.border)
                .hover(p.row_hover)
                .center_y()
                .justify_between()
                .child(
                    row()
                        .gap(space::XS)
                        .center_y()
                        .child(ui_icon(&icons::ALERT_TRIANGLE, 13.0, p.warning_fg))
                        .child(
                            text(format!("{dup_count} duplicate passkeys"))
                                .font(type_::LABEL)
                                .color(p.warning_fg),
                        ),
                )
                .child(
                    text(if dup_active { "Show all" } else { "Filter" })
                        .font(type_::LABEL)
                        .color(p.muted_fg),
                )
                .on_press(move |s: &mut AppState| {
                    s.filter = if s.filter == FilterKind::Duplicates {
                        FilterKind::All
                    } else {
                        FilterKind::Duplicates
                    };
                    s.ensure_valid_selection();
                }),
        );
    }

    if visible.is_empty() && !s.loading {
        let is_filtered = !s.passkeys.is_empty();
        let empty_msg = if is_filtered {
            "No passkeys match your search or filter."
        } else {
            "No passkeys registered on this device."
        };
        let mut empty_col = col()
            .w_full()
            .py(space::XL)
            .px(space::MD)
            .center()
            .gap(space::MD)
            .child(
                text(empty_msg)
                    .w_full()
                    .wrap()
                    .font(type_::BODY)
                    .color(p.muted_fg),
            );
        if is_filtered {
            empty_col = empty_col.child(
                el().key("clear-filters-btn")
                    .px(space::MD)
                    .py(6.0)
                    .radius(8.0)
                    .fill(p.muted_surface)
                    .border(1.0, p.border)
                    .hover(p.row_hover)
                    .child(text("Clear filters").font(type_::LABEL).color(p.fg))
                    .on_press(|s: &mut AppState| s.clear_filters()),
            );
        }
        list = list.child(empty_col);
    } else if s.group_by_domain {
        for (domain, items) in AppState::grouped_passkeys(visible) {
            list = list.child(
                row()
                    .w_full()
                    .px(space::SM)
                    .pt(space::SM)
                    .pb(2.0)
                    .justify_between()
                    .child(text(domain).font(type_::LABEL).color(p.muted_fg))
                    .child(
                        text(format!("{}", items.len()))
                            .font(type_::LABEL)
                            .color(p.muted_fg),
                    ),
            );
            for pk in items {
                let is_dup = dup_keys.contains(&(
                    pk.rp_id.to_ascii_lowercase(),
                    pk.account_label().to_ascii_lowercase(),
                ));
                list = list.child(passkey_row(s, pk, p, is_drawer, is_dup));
            }
        }
    } else {
        for pk in visible {
            let is_dup = dup_keys.contains(&(
                pk.rp_id.to_ascii_lowercase(),
                pk.account_label().to_ascii_lowercase(),
            ));
            list = list.child(passkey_row(s, pk, p, is_drawer, is_dup));
        }
    }

    let mut panel = col()
        .key("sidebar")
        .w(width)
        .h_full()
        .fill(p.bg)
        .child(
            col()
                .w_full()
                .px(space::MD)
                .pt(space::XS)
                .pb(space::SM)
                .gap(space::SM)
                .child(search_box)
                .child(filters)
                .child(utility_row),
        )
        .child(
            list.px(space::SM)
                .pb(space::SM)
                .grow(1.0)
                .min_h(0.0)
                .scroll(ScrollSpec::default()),
        );

    if s.bulk_mode {
        let sel_count = s.bulk_selected.len();
        let can_del = sel_count > 0 && !s.loading;
        let mut left_bulk = row()
            .gap(space::XS)
            .center_y()
            .child(
                text(format!("{sel_count} selected"))
                    .font(type_::LABEL)
                    .color(p.muted_fg),
            )
            .child(
                el().key("bulk-select-all")
                    .px(6.0)
                    .py(3.0)
                    .radius(5.0)
                    .fill(p.muted_surface)
                    .border(1.0, p.border)
                    .hover(p.row_hover)
                    .child(text("All").font(type_::LABEL).color(p.fg))
                    .on_press(|s: &mut AppState| s.select_all_visible_removable()),
            );
        if dup_count > 0 {
            left_bulk = left_bulk.child(
                el().key("bulk-select-dups")
                    .px(6.0)
                    .py(3.0)
                    .radius(5.0)
                    .fill(p.warning_soft)
                    .border(1.0, p.border)
                    .hover(p.row_hover)
                    .child(text("Dups").font(type_::LABEL).color(p.warning_fg))
                    .on_press(|s: &mut AppState| s.select_duplicate_removable()),
            );
        }
        panel = panel
            .child(el().w_full().h(1.0).fill(p.border))
            .child(
                row()
                    .key("bulk-footer")
                    .w_full()
                    .px(space::MD)
                    .py(space::SM)
                    .justify_between()
                    .center_y()
                    .child(left_bulk)
                    .child(
                        el().key("bulk-delete-btn")
                            .px(space::MD)
                            .py(6.0)
                            .radius(8.0)
                            .fill(if can_del {
                                p.destructive
                            } else {
                                p.muted_surface
                            })
                            .child(
                                text("Delete selected")
                                    .font(type_::LABEL)
                                    .color(if can_del {
                                        p.on_destructive
                                    } else {
                                        p.muted_fg
                                    }),
                            )
                            .on_press(move |s: &mut AppState| {
                                if can_del {
                                    s.request_bulk_delete();
                                }
                            }),
                    ),
            );
    } else if !s.passkeys.is_empty() {
        let (synced_n, device_n, locked_n, _) = s.vault_summary();
        let mut summary = format!("{synced_n} synced · {device_n} device-only");
        if locked_n > 0 {
            summary.push_str(&format!(" · {locked_n} locked"));
        }
        panel = panel
            .child(el().w_full().h(1.0).fill(p.border))
            .child(
                row()
                    .key("vault-risk-summary")
                    .w_full()
                    .px(space::MD)
                    .py(6.0)
                    .child(
                        text(summary)
                            .w_full()
                            .truncate()
                            .font(type_::LABEL)
                            .color(p.muted_fg),
                    ),
            );
    }

    let settings_active = s.show_settings;
    let settings_btn = row()
        .key("sidebar-settings-btn")
        .w_full()
        .px(space::SM)
        .py(7.0)
        .gap(space::SM)
        .radius(8.0)
        .center_y()
        .fill(if settings_active {
            p.row_selected
        } else {
            Color::TRANSPARENT
        })
        .hover(if settings_active {
            p.row_selected
        } else {
            p.row_hover
        })
        .child(ui_icon(
            &icons::SETTINGS,
            14.0,
            if settings_active {
                p.on_row_selected
            } else {
                p.muted_fg
            },
        ))
        .child(
            text("Settings")
                .grow(1.0)
                .font(type_::LABEL)
                .color(if settings_active {
                    p.on_row_selected
                } else {
                    p.fg
                }),
        )
        .child(
            text("Ctrl + ,")
                .font(
                    type_::MONO_CAPTION
                        .family(rune::Family::Named("Consolas, ui-monospace")),
                )
                .color(p.muted_fg),
        )
        .on_press(move |s: &mut AppState| {
            if !s.show_settings {
                s.open_settings();
            }
            if is_drawer {
                s.drawer_open = false;
            }
        });

    panel
        .child(el().w_full().h(1.0).fill(p.border))
        .child(
            el().w_full()
                .px(space::SM)
                .py(space::XS)
                .child(settings_btn),
        )
}

fn filter_pill(
    label: &'static str,
    count: usize,
    kind: FilterKind,
    active: FilterKind,
    p: Palette,
) -> El {
    let is_on = kind == active;
    el().key(format!("filter-{label}"))
        .grow(1.0)
        .py(4.0)
        .radius(6.0)
        .fill(if is_on {
            p.row_selected
        } else {
            Color::TRANSPARENT
        })
        .hover(if is_on { p.row_selected } else { p.row_hover })
        .center()
        .child(
            text(format!("{label} ({count})"))
                .font(type_::LABEL)
                .color(if is_on {
                    p.on_row_selected
                } else {
                    p.muted_fg
                }),
        )
        .on_press(move |s: &mut AppState| {
            s.filter = kind;
            s.ensure_valid_selection();
        })
}

fn passkey_row(
    s: &AppState,
    pk: &Passkey,
    p: Palette,
    close_drawer: bool,
    is_dup: bool,
) -> El {
    let is_selected = !s.show_settings && s.selected_id.as_deref() == Some(pk.credential_id.as_slice());
    let is_bulk_checked = s.is_bulk_selected(&pk.credential_id);
    let id_clone = pk.credential_id.clone();
    let removable = pk.removable;
    let bulk_mode = s.bulk_mode;
    let monogram = domain_monogram(&pk.rp_id);

    let badge = el()
        .size(30.0, 30.0)
        .radius(7.0)
        .fill(if is_selected {
            p.surface
        } else {
            p.muted_surface
        })
        .border(1.0, p.border)
        .center()
        .child(
            text(monogram)
                .font(type_::LABEL)
                .color(if is_selected { p.on_row_selected } else { p.fg }),
        );

    let info = col()
        .grow(1.0)
        .min_w(0.0)
        .gap(1.0)
        .child(
            text(pk.rp_id.clone())
                .w_full()
                .truncate()
                .font(type_::LABEL)
                .color(if is_selected { p.on_row_selected } else { p.fg }),
        )
        .child(
            text(pk.account_label().to_string())
                .w_full()
                .truncate()
                .font(type_::LABEL)
                .color(p.muted_fg),
        );

    let mut trailing = row().gap(space::XS).center_y();
    if is_dup {
        trailing = trailing.child(
            el().px(5.0)
                .py(1.0)
                .radius(4.0)
                .fill(p.warning_soft)
                .child(text("Dup").font(type_::LABEL).color(p.warning_fg)),
        );
    }
    if !pk.removable {
        trailing = trailing.child(ui_icon(&icons::LOCK, 12.0, p.muted_fg));
    }
    trailing = trailing.child(ui_icon(
        if pk.backed_up {
            &icons::CLOUD_CHECK
        } else {
            &icons::LAPTOP
        },
        13.0,
        if pk.backed_up { p.accent } else { p.muted_fg },
    ));

    let mut r = row()
        .key(format!("pk-{}", backend::encode_hex(&pk.credential_id)))
        .w_full()
        .px(space::SM)
        .py(7.0)
        .gap(space::SM)
        .radius(8.0)
        .center_y()
        .fill(if is_selected {
            p.row_selected
        } else {
            Color::TRANSPARENT
        })
        .hover(if is_selected {
            p.row_selected
        } else {
            p.row_hover
        });

    if bulk_mode {
        let check_ic = if is_bulk_checked {
            &icons::CHECK_SQUARE
        } else {
            &icons::SQUARE
        };
        let check_col = if !removable {
            p.muted_fg.alpha(0.35)
        } else if is_bulk_checked {
            p.primary
        } else {
            p.muted_fg
        };
        r = r.child(ui_icon(check_ic, 15.0, check_col));
    }

    r.child(badge)
        .child(info)
        .child(trailing)
        .on_press(move |s: &mut AppState| {
            if bulk_mode {
                if removable {
                    s.toggle_bulk_item(id_clone.clone());
                }
            } else {
                if s.show_settings {
                    s.close_settings();
                }
                if !s.show_settings {
                    s.select(id_clone.clone());
                    if close_drawer {
                        s.drawer_open = false;
                    }
                }
            }
        })
}

fn inspector(s: &AppState, p: Palette, is_compact: bool) -> El {
    let Some(pk) = s.selected_passkey() else {
        return col()
            .key("inspector-empty")
            .grow(1.0)
            .h_full()
            .padding(space::XL)
            .center()
            .gap(space::SM)
            .radius(14.0)
            .fill(p.surface)
            .border(1.0, p.border)
            .child(
                text("Select a passkey to inspect")
                    .font(type_::TITLE)
                    .color(p.fg),
            )
            .child(
                text("Choose an entry from the list or press Refresh to reload Windows Hello.")
                    .w_full()
                    .wrap()
                    .font(type_::BODY)
                    .color(p.muted_fg),
            );
    };

    let mut header_actions = row().gap(space::XS).center_y();
    if let Some((site_url, is_direct)) = backend::manage_passkey_url(&pk.rp_id) {
        header_actions = header_actions.child(
            row()
                .key("open-site-btn")
                .px(space::SM)
                .py(6.0)
                .gap(space::XS)
                .radius(radius::SM)
                .fill(p.muted_surface)
                .border(1.0, p.border)
                .hover(p.row_hover)
                .center_y()
                .child(ui_icon(&icons::EXTERNAL_LINK, 13.0, p.fg))
                .child(
                    text(if is_direct {
                        "Manage passkeys"
                    } else {
                        "Open site"
                    })
                    .font(type_::LABEL)
                    .color(p.fg),
                )
                .on_press(move |s: &mut AppState| {
                    if let Err(err) = backend::open_https_url(&site_url) {
                        s.set_toast(BannerKind::Error, err);
                    }
                }),
        );
    }

    let header = row()
        .w_full()
        .gap(space::LG)
        .center_y()
        .child(
            el().size(48.0, 48.0)
                .radius(radius::MD)
                .fill(p.primary)
                .center()
                .child(
                    text(domain_monogram(&pk.rp_id))
                        .font(type_::TITLE)
                        .color(p.on_primary),
                ),
        )
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(4.0)
                .child(
                    text(pk.rp_label().to_string())
                        .w_full()
                        .truncate()
                        .font(type_::TITLE)
                        .color(p.fg),
                )
                .child(
                    text(pk.rp_id.clone())
                        .w_full()
                        .truncate()
                        .font(type_::BODY)
                        .color(p.muted_fg),
                ),
        )
        .child(header_actions);

    let is_dup = s.duplicate_keys().contains(&(
        pk.rp_id.to_ascii_lowercase(),
        pk.account_label().to_ascii_lowercase(),
    ));
    let mut status_pills = row()
        .gap(space::SM)
        .child(status_pill(
            if pk.backed_up {
                &icons::CLOUD_CHECK
            } else {
                &icons::LAPTOP
            },
            if pk.backed_up {
                "Synced"
            } else {
                "Device-only"
            },
            if pk.backed_up {
                p.accent_soft
            } else {
                p.muted_surface
            },
            if pk.backed_up { p.accent } else { p.muted_fg },
            p,
        ))
        .child(status_pill(
            if pk.removable {
                &icons::UNLOCK
            } else {
                &icons::LOCK
            },
            if pk.removable {
                "Removable"
            } else {
                "Non-removable"
            },
            p.muted_surface,
            p.muted_fg,
            p,
        ));
    if is_dup {
        status_pills = status_pills.child(status_pill(
            &icons::ALERT_TRIANGLE,
            "Duplicate",
            p.warning_soft,
            p.warning_fg,
            p,
        ));
    }

    let display_val = if pk.user_display_name.is_empty() {
        "—"
    } else {
        &pk.user_display_name
    };

    let account_card = col()
        .w_full()
        .padding(space::LG)
        .gap(space::MD)
        .radius(10.0)
        .fill(p.surface_elevated)
        .border(1.0, p.border)
        .child(copyable_field(
            "Domain",
            if pk.rp_id.is_empty() { "—" } else { &pk.rp_id },
            CopiedField::Domain,
            s.copied_field == Some(CopiedField::Domain),
            false,
            p,
        ))
        .child(el().w_full().h(1.0).fill(p.border))
        .child(copyable_field(
            "Username",
            pk.account_label(),
            CopiedField::Username,
            s.copied_field == Some(CopiedField::Username),
            false,
            p,
        ))
        .child(el().w_full().h(1.0).fill(p.border))
        .child(copyable_field(
            "Display name",
            display_val,
            CopiedField::DisplayName,
            s.copied_field == Some(CopiedField::DisplayName),
            false,
            p,
        ));

    let encoding_bar = row()
        .w_full()
        .justify_between()
        .center_y()
        .child(
            text("Cryptographic identifiers")
                .font(type_::LABEL)
                .color(p.fg),
        )
        .child(
            row()
                .gap(space::XS)
                .child(encoding_pill(
                    "Base64URL",
                    EncodingKind::Base64Url,
                    s.encoding,
                    p,
                ))
                .child(encoding_pill("Hex", EncodingKind::Hex, s.encoding, p)),
        );

    let cred_str = s.format_bytes(&pk.credential_id);
    let handle_str = s.format_bytes(&pk.user_handle);

    let crypto_card = col()
        .w_full()
        .padding(space::LG)
        .gap(space::MD)
        .radius(10.0)
        .fill(p.surface_elevated)
        .border(1.0, p.border)
        .child(encoding_bar)
        .child(el().w_full().h(1.0).fill(p.border))
        .child(copyable_field(
            "Credential ID",
            &cred_str,
            CopiedField::CredentialId,
            s.copied_field == Some(CopiedField::CredentialId),
            true,
            p,
        ))
        .child(el().w_full().h(1.0).fill(p.border))
        .child(copyable_field(
            "User handle",
            &handle_str,
            CopiedField::UserHandle,
            s.copied_field == Some(CopiedField::UserHandle),
            true,
            p,
        ));

    let action_card = build_action_card(pk.removable, s.loading, is_compact, p);

    el().key("inspector")
        .grow(1.0)
        .h_full()
        .min_h(0.0)
        .radius(12.0)
        .fill(p.surface)
        .border(1.0, p.border)
        .child(
            col()
                .w_full()
                .h_full()
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .padding(if is_compact { space::LG } else { space::XL })
                .gap(space::LG)
                .child(header)
                .child(status_pills)
                .child(account_card)
                .child(crypto_card)
                .child(action_card),
        )
}

fn build_action_card(removable: bool, loading: bool, is_compact: bool, p: Palette) -> El {
    let text_col = if removable {
        col()
            .grow(1.0)
            .min_w(0.0)
            .gap(4.0)
            .child(text("Remove passkey").font(type_::LABEL).color(p.fg))
            .child(
                text("Permanently deletes this credential from Windows Hello on this device.")
                    .w_full()
                    .wrap()
                    .font(type_::LABEL)
                    .color(p.muted_fg),
            )
    } else {
        col()
            .grow(1.0)
            .min_w(0.0)
            .gap(4.0)
            .child(
                row()
                    .gap(space::XS)
                    .center_y()
                    .child(ui_icon(&icons::INFO, 14.0, p.info))
                    .child(text("Protected credential").font(type_::LABEL).color(p.fg)),
            )
            .child(
                text("This credential is marked non-removable by Windows Hello and cannot be deleted here.")
                    .w_full()
                    .wrap()
                    .font(type_::LABEL)
                    .color(p.muted_fg),
            )
    };

    let action_el = if removable {
        el().key("delete-btn")
            .px(space::LG)
            .py(space::SM)
            .radius(radius::SM)
            .fill(if loading {
                p.muted_surface
            } else {
                p.destructive
            })
            .hover(if loading {
                p.muted_surface
            } else {
                p.destructive.alpha(0.85)
            })
            .child(
                row()
                    .gap(space::XS)
                    .center_y()
                    .child(ui_icon(
                        &icons::TRASH,
                        14.0,
                        if loading { p.muted_fg } else { p.on_destructive },
                    ))
                    .child(
                        text("Delete passkey")
                            .font(type_::LABEL)
                            .color(if loading { p.muted_fg } else { p.on_destructive }),
                    ),
            )
            .on_press(move |s: &mut AppState| {
                if !loading {
                    s.request_delete();
                }
            })
    } else {
        el().key("delete-disabled")
            .px(space::MD)
            .py(space::XS)
            .radius(radius::SM)
            .fill(p.info_soft)
            .border(1.0, p.border)
            .child(
                row()
                    .gap(space::XS)
                    .center_y()
                    .child(ui_icon(&icons::LOCK, 13.0, p.info))
                    .child(text("Not removable").font(type_::LABEL).color(p.info)),
            )
    };

    let border_col = if removable {
        p.destructive.alpha(0.35)
    } else {
        p.border
    };

    if is_compact {
        col().w_full()
            .padding(space::LG)
            .gap(space::MD)
            .radius(10.0)
            .fill(p.surface_elevated)
            .border(1.0, border_col)
            .child(text_col)
            .child(row().w_full().justify_end().child(action_el))
    } else {
        row().w_full()
            .padding(space::LG)
            .gap(space::LG)
            .radius(10.0)
            .fill(p.surface_elevated)
            .border(1.0, border_col)
            .justify_between()
            .center_y()
            .child(text_col)
            .child(action_el)
    }
}

fn status_pill(
    ic: &'static rune::Icon,
    label: &'static str,
    bg: Color,
    fg: Color,
    p: Palette,
) -> El {
    row()
        .px(space::MD)
        .py(space::XS)
        .gap(space::XS)
        .radius(radius::SM)
        .fill(bg)
        .border(1.0, p.border)
        .center_y()
        .child(ui_icon(ic, 13.0, fg))
        .child(text(label).font(type_::LABEL).color(fg))
}

fn encoding_pill(
    label: &'static str,
    kind: EncodingKind,
    active: EncodingKind,
    p: Palette,
) -> El {
    let is_on = kind == active;
    el().px(space::SM)
        .py(space::XS)
        .radius(radius::SM)
        .fill(if is_on { p.primary } else { p.muted_surface })
        .border(1.0, if is_on { p.primary } else { p.border })
        .child(
            text(label)
                .font(type_::LABEL)
                .color(if is_on { p.on_primary } else { p.muted_fg }),
        )
        .on_press(move |s: &mut AppState| {
            s.set_encoding(kind);
        })
}

fn copyable_field(
    label: &'static str,
    value: &str,
    field: CopiedField,
    is_copied: bool,
    mono: bool,
    p: Palette,
) -> El {
    let val_owned = value.to_string();
    let can_copy = !value.is_empty() && value != "—";

    let value_text = if mono {
        text(value.to_string())
            .w_full()
            .wrap()
            .font(
                type_::MONO_CAPTION
                    .family(rune::Family::Named("Consolas, ui-monospace")),
            )
            .color(p.fg)
    } else {
        text(value.to_string())
            .w_full()
            .wrap()
            .font(type_::BODY)
            .color(p.fg)
    };

    let mut r = row()
        .w_full()
        .justify_between()
        .center_y()
        .gap(space::MD)
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(4.0)
                .child(text(label).font(type_::LABEL).color(p.muted_fg))
                .child(value_text),
        );

    if can_copy {
        r = r.child(
            el().key(format!("copy-{label}"))
                .px(space::MD)
                .py(6.0)
                .radius(radius::SM)
                .fill(if is_copied {
                    p.accent_soft
                } else {
                    p.muted_surface
                })
                .border(1.0, p.border)
                .hover(p.row_hover)
                .child(
                    row()
                        .gap(space::XS)
                        .center_y()
                        .child(ui_icon(
                            if is_copied {
                                &icons::CHECK
                            } else {
                                &icons::COPY
                            },
                            13.0,
                            if is_copied { p.accent } else { p.fg },
                        ))
                        .child(
                            text(if is_copied { "Copied" } else { "Copy" })
                                .font(type_::LABEL)
                                .color(if is_copied { p.accent } else { p.fg }),
                        ),
                )
                .on_press(move |s: &mut AppState| copy_text(s, field, val_owned.clone())),
        );
    }

    r
}

fn action_button(key: &'static str, label: &'static str, p: Palette) -> El {
    el().key(key)
        .px(space::MD)
        .py(6.0)
        .radius(radius::SM)
        .fill(p.muted_surface)
        .border(1.0, p.border)
        .hover(p.row_hover)
        .child(text(label).font(type_::LABEL).color(p.fg))
}

fn passcode_input_box(
    key: &'static str,
    label: &'static str,
    placeholder: &'static str,
    value: &TextEdit,
    on_edit: fn(&mut AppState) -> &mut TextEdit,
    on_submit: fn(&mut AppState, &mut Tx),
    p: Palette,
) -> El {
    row()
        .w_full()
        .h(36.0)
        .px(space::MD)
        .radius(8.0)
        .fill(p.muted_surface)
        .border(1.0, p.border_strong)
        .center_y()
        .child(
            text_input(value, type_::BODY)
                .key(key)
                .label(label)
                .secure()
                .single_line()
                .grow(1.0)
                .color(p.fg)
                .placeholder(placeholder, p.muted_fg)
                .on_edit(on_edit)
                .on_submit(on_submit),
        )
}

fn windows_hello_toggle(s: &AppState, p: Palette) -> El {
    let hello_on = s.windows_hello_enabled;
    let verifying = s.verifying;
    let switch = row()
        .w(34.0)
        .h(20.0)
        .padding(3.0)
        .radius(10.0)
        .fill(if hello_on { p.primary } else { p.muted_surface })
        .border(1.0, if hello_on { p.primary } else { p.border_strong })
        .center_y()
        .child(if hello_on { el().grow(1.0) } else { el() })
        .child(
            el().size(12.0, 12.0)
                .radius(6.0)
                .fill(if hello_on { p.on_primary } else { p.muted_fg }),
        );
    row()
        .key("lock-hello-toggle")
        .w_full()
        .px(space::MD)
        .py(space::SM)
        .gap(space::MD)
        .radius(8.0)
        .fill(p.surface)
        .border(1.0, p.border)
        .hover(if verifying { p.surface } else { p.row_hover })
        .center_y()
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text("Unlock with Windows Hello")
                        .font(type_::LABEL)
                        .color(p.fg),
                )
                .child(
                    text("Auto-prompt biometrics with passcode fallback")
                        .w_full()
                        .wrap()
                        .font(type_::LABEL)
                        .color(p.muted_fg),
                ),
        )
        .child(switch)
        .on_press(move |s: &mut AppState| {
            if !verifying {
                s.toggle_windows_hello();
            }
        })
}

fn settings_page(s: &AppState, p: Palette, is_compact: bool) -> El {
    let verifying = s.verifying;
    let header = row()
        .w_full()
        .justify_between()
        .center_y()
        .child(
            row()
                .gap(space::MD)
                .center_y()
                .child(
                    row()
                        .key("settings-back-btn")
                        .px(space::MD)
                        .py(6.0)
                        .gap(space::XS)
                        .radius(radius::SM)
                        .fill(p.muted_surface)
                        .border(1.0, p.border)
                        .hover(if verifying { p.muted_surface } else { p.row_hover })
                        .center_y()
                        .child(ui_icon(
                            &icons::ARROW_LEFT,
                            14.0,
                            if verifying { p.muted_fg } else { p.fg },
                        ))
                        .child(
                            text("Back")
                                .font(type_::LABEL)
                                .color(if verifying { p.muted_fg } else { p.fg }),
                        )
                        .on_press(move |s: &mut AppState| {
                            if !verifying {
                                s.close_settings();
                            }
                        }),
                )
                .child(text("Settings").font(type_::TITLE).color(p.fg)),
        );

    let status_pill = el()
        .px(space::SM)
        .py(3.0)
        .radius(radius::SM)
        .fill(if s.lock_enabled {
            p.accent_soft
        } else {
            p.muted_surface
        })
        .border(1.0, p.border)
        .child(
            text(if s.lock_enabled { "Enabled" } else { "Off" })
                .font(type_::LABEL)
                .color(if s.lock_enabled { p.accent } else { p.muted_fg }),
        );

    let mut card_header_right = row().gap(space::SM).center_y().child(status_pill);
    if s.lock_enabled {
        card_header_right = card_header_right.child(
            row()
                .key("settings-lock-now-btn")
                .px(space::MD)
                .py(6.0)
                .gap(space::XS)
                .radius(radius::SM)
                .fill(p.muted_surface)
                .border(1.0, p.border)
                .hover(p.row_hover)
                .center_y()
                .child(ui_icon(&icons::LOCK, 13.0, p.fg))
                .child(text("Lock vault").font(type_::LABEL).color(p.fg))
                .on_press(|s: &mut AppState| {
                    s.lock_now();
                    LOCK_FOCUS_PENDING.store(true, Ordering::Relaxed);
                }),
        );
    }

    let mut lock_card = col()
        .w_full()
        .padding(space::LG)
        .gap(space::MD)
        .radius(10.0)
        .fill(p.surface_elevated)
        .border(1.0, p.border)
        .child(
            row()
                .w_full()
                .justify_between()
                .center_y()
                .child(
                    row()
                        .gap(space::SM)
                        .center_y()
                        .child(ui_icon(&icons::LOCK, 16.0, p.primary))
                        .child(text("Passcode lock").font(type_::LABEL).color(p.fg)),
                )
                .child(card_header_right),
        );

    if !s.lock_enabled {
        lock_card = lock_card
            .child(
                text(format!(
                    "Choose a passcode of at least {} characters. It locks the app each time it starts.",
                    crate::lock::MIN_PASSCODE_LEN
                ))
                .w_full()
                .wrap()
                .font(type_::BODY)
                .color(p.muted_fg),
            )
            .child(passcode_input_box(
                "settings-passcode",
                "New passcode",
                "New passcode",
                &s.passcode_input,
                |s| &mut s.passcode_input,
                |s, tx| {
                    if s.passcode_confirm.text.is_empty() {
                        tx.focus("settings-passcode-confirm", false);
                    } else {
                        s.submit_set_passcode();
                    }
                },
                p,
            ))
            .child(passcode_input_box(
                "settings-passcode-confirm",
                "Confirm passcode",
                "Repeat passcode",
                &s.passcode_confirm,
                |s| &mut s.passcode_confirm,
                |s, _| s.submit_set_passcode(),
                p,
            ))
            .child(windows_hello_toggle(s, p));

        if let Some(err) = &s.lock_error {
            lock_card = lock_card.child(
                text(err.clone())
                    .w_full()
                    .wrap()
                    .font(type_::LABEL)
                    .color(p.destructive),
            );
        }

        lock_card = lock_card.child(
            row().w_full().justify_end().child(
                el().key("settings-save-passcode")
                    .px(space::LG)
                    .py(6.0)
                    .radius(radius::SM)
                    .fill(if verifying { p.muted_surface } else { p.primary })
                    .hover(if verifying {
                        p.muted_surface
                    } else {
                        p.primary.alpha(0.85)
                    })
                    .child(
                        text(if verifying { "Saving…" } else { "Save passcode" })
                            .font(type_::LABEL)
                            .color(if verifying { p.muted_fg } else { p.on_primary }),
                    )
                    .on_press(|s: &mut AppState| s.submit_set_passcode()),
            ),
        );
    } else {
        let mut timeout_pills = row().gap(space::XS).center_y();
        for (mins, label) in [(0u32, "Off"), (1, "1m"), (5, "5m"), (15, "15m")] {
            let active = s.auto_lock_mins == mins;
            timeout_pills = timeout_pills.child(
                el().key(format!("auto-lock-{mins}"))
                    .px(space::SM)
                    .py(4.0)
                    .radius(radius::SM)
                    .fill(if active { p.primary } else { p.muted_surface })
                    .border(1.0, if active { p.primary } else { p.border })
                    .hover(if active { p.primary } else { p.row_hover })
                    .child(
                        text(label)
                            .font(type_::LABEL)
                            .color(if active { p.on_primary } else { p.muted_fg }),
                    )
                    .on_press(move |s: &mut AppState| s.set_auto_lock_mins(mins)),
            );
        }
        let auto_lock_row = row()
            .w_full()
            .px(space::MD)
            .py(space::SM)
            .gap(space::MD)
            .radius(8.0)
            .fill(p.surface)
            .border(1.0, p.border)
            .justify_between()
            .center_y()
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(2.0)
                    .child(text("Auto-lock after inactivity").font(type_::LABEL).color(p.fg))
                    .child(
                        text("Lock automatically when idle")
                            .font(type_::LABEL)
                            .color(p.muted_fg),
                    ),
            )
            .child(timeout_pills);

        lock_card = lock_card
            .child(windows_hello_toggle(s, p))
            .child(auto_lock_row)
            .child(el().w_full().h(1.0).fill(p.border))
            .child(text("Change passcode").font(type_::LABEL).color(p.fg))
            .child(passcode_input_box(
                "settings-change-current",
                "Current passcode",
                "Current passcode",
                &s.passcode_current,
                |s| &mut s.passcode_current,
                |s, tx| {
                    if s.passcode_input.text.is_empty() {
                        tx.focus("settings-change-new", false);
                    } else {
                        s.submit_change_passcode();
                    }
                },
                p,
            ))
            .child(passcode_input_box(
                "settings-change-new",
                "New passcode",
                "New passcode",
                &s.passcode_input,
                |s| &mut s.passcode_input,
                |s, tx| {
                    if s.passcode_confirm.text.is_empty() {
                        tx.focus("settings-change-confirm", false);
                    } else {
                        s.submit_change_passcode();
                    }
                },
                p,
            ))
            .child(passcode_input_box(
                "settings-change-confirm",
                "Confirm new passcode",
                "Repeat new passcode",
                &s.passcode_confirm,
                |s| &mut s.passcode_confirm,
                |s, _| s.submit_change_passcode(),
                p,
            ));

        if let Some(err) = &s.change_error {
            lock_card = lock_card.child(
                text(err.clone())
                    .w_full()
                    .wrap()
                    .font(type_::LABEL)
                    .color(p.destructive),
            );
        }

        lock_card = lock_card
            .child(
                row().w_full().justify_end().child(
                    el().key("settings-change-passcode-btn")
                        .px(space::LG)
                        .py(6.0)
                        .radius(radius::SM)
                        .fill(if verifying { p.muted_surface } else { p.primary })
                        .hover(if verifying {
                            p.muted_surface
                        } else {
                            p.primary.alpha(0.85)
                        })
                        .child(
                            text(if verifying {
                                "Updating…"
                            } else {
                                "Update passcode"
                            })
                            .font(type_::LABEL)
                            .color(if verifying { p.muted_fg } else { p.on_primary }),
                        )
                        .on_press(|s: &mut AppState| s.submit_change_passcode()),
                ),
            )
            .child(el().w_full().h(1.0).fill(p.border))
            .child(text("Remove passcode").font(type_::LABEL).color(p.fg))
            .child(
                text("Enter your current passcode to remove the vault lock.")
                    .w_full()
                    .wrap()
                    .font(type_::BODY)
                    .color(p.muted_fg),
            )
            .child(passcode_input_box(
                "settings-remove-passcode",
                "Current passcode",
                "Current passcode",
                &s.remove_passcode_input,
                |s| &mut s.remove_passcode_input,
                |s, _| s.submit_remove_passcode(),
                p,
            ));

        if let Some(err) = &s.lock_error {
            lock_card = lock_card.child(
                text(err.clone())
                    .w_full()
                    .wrap()
                    .font(type_::LABEL)
                    .color(p.destructive),
            );
        }

        lock_card = lock_card.child(
            row().w_full().justify_end().child(
                el().key("settings-remove-passcode-btn")
                    .px(space::LG)
                    .py(6.0)
                    .radius(radius::SM)
                    .fill(if verifying {
                        p.muted_surface
                    } else {
                        p.destructive
                    })
                    .hover(if verifying {
                        p.muted_surface
                    } else {
                        p.destructive.alpha(0.85)
                    })
                    .child(
                        text(if verifying {
                            "Removing…"
                        } else {
                            "Remove passcode"
                        })
                        .font(type_::LABEL)
                        .color(if verifying {
                            p.muted_fg
                        } else {
                            p.on_destructive
                        }),
                    )
                    .on_press(|s: &mut AppState| s.submit_remove_passcode()),
            ),
        );
    }

    let toggle_switch = |on: bool| -> El {
        row()
            .w(34.0)
            .h(20.0)
            .padding(3.0)
            .radius(10.0)
            .fill(if on { p.primary } else { p.muted_surface })
            .border(1.0, if on { p.primary } else { p.border_strong })
            .center_y()
            .child(if on { el().grow(1.0) } else { el() })
            .child(
                el().size(12.0, 12.0)
                    .radius(6.0)
                    .fill(if on { p.on_primary } else { p.muted_fg }),
            )
    };

    let mut theme_pills = row().gap(space::XS).center_y();
    for (mode, label) in [
        (ThemeMode::System, "System"),
        (ThemeMode::Dark, "Dark"),
        (ThemeMode::Light, "Light"),
    ] {
        let active = s.theme_mode == mode;
        theme_pills = theme_pills.child(
            el().key(format!("theme-mode-{label}"))
                .px(space::SM)
                .py(4.0)
                .radius(radius::SM)
                .fill(if active { p.primary } else { p.muted_surface })
                .border(1.0, if active { p.primary } else { p.border })
                .hover(if active { p.primary } else { p.row_hover })
                .child(
                    text(label)
                        .font(type_::LABEL)
                        .color(if active { p.on_primary } else { p.muted_fg }),
                )
                .on_press(move |s: &mut AppState| s.set_theme_mode(mode)),
        );
    }

    let mut clip_card = col()
        .w_full()
        .padding(space::LG)
        .gap(space::MD)
        .radius(10.0)
        .fill(p.surface_elevated)
        .border(1.0, p.border)
        .child(text("Security & preferences").font(type_::LABEL).color(p.fg))
        .child(
            row()
                .w_full()
                .px(space::MD)
                .py(space::SM)
                .gap(space::MD)
                .radius(8.0)
                .fill(p.surface)
                .border(1.0, p.border)
                .justify_between()
                .center_y()
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(text("Appearance").font(type_::LABEL).color(p.fg))
                        .child(
                            text("Follow Windows Dark/Light mode or override")
                                .font(type_::LABEL)
                                .color(p.muted_fg),
                        ),
                )
                .child(theme_pills),
        )
        .child(
            row()
                .key("settings-clipboard-clear-toggle")
                .w_full()
                .px(space::MD)
                .py(space::SM)
                .gap(space::MD)
                .radius(8.0)
                .fill(p.surface)
                .border(1.0, p.border)
                .hover(p.row_hover)
                .center_y()
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("Auto-clear clipboard after 30s")
                                .font(type_::LABEL)
                                .color(p.fg),
                        )
                        .child(
                            text("Clears copied credential details automatically")
                                .w_full()
                                .wrap()
                                .font(type_::LABEL)
                                .color(p.muted_fg),
                        ),
                )
                .child(toggle_switch(s.clipboard_auto_clear))
                .on_press(|s: &mut AppState| s.toggle_clipboard_auto_clear()),
        )
        .child(
            row()
                .key("settings-tray-toggle")
                .w_full()
                .px(space::MD)
                .py(space::SM)
                .gap(space::MD)
                .radius(8.0)
                .fill(p.surface)
                .border(1.0, p.border)
                .hover(p.row_hover)
                .center_y()
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("Minimize to system tray on close")
                                .font(type_::LABEL)
                                .color(p.fg),
                        )
                        .child(
                            text("Keeps Passkey Vault in the tray and locks when hidden")
                                .w_full()
                                .wrap()
                                .font(type_::LABEL)
                                .color(p.muted_fg),
                        ),
                )
                .child(toggle_switch(s.minimize_to_tray))
                .on_press(|s: &mut AppState| s.toggle_minimize_to_tray()),
        )
        .child(
            row()
                .key("settings-startup-toggle")
                .w_full()
                .px(space::MD)
                .py(space::SM)
                .gap(space::MD)
                .radius(8.0)
                .fill(p.surface)
                .border(1.0, p.border)
                .hover(p.row_hover)
                .center_y()
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("Start with Windows")
                                .font(type_::LABEL)
                                .color(p.fg),
                        )
                        .child(
                            text("Launch automatically when you sign in")
                                .w_full()
                                .wrap()
                                .font(type_::LABEL)
                                .color(p.muted_fg),
                        ),
                )
                .child(toggle_switch(s.run_at_startup))
                .on_press(|s: &mut AppState| s.toggle_run_at_startup()),
        );

    if s.run_at_startup {
        clip_card = clip_card.child(
            row()
                .key("settings-start-minimized-toggle")
                .w_full()
                .px(space::MD)
                .py(space::SM)
                .gap(space::MD)
                .radius(8.0)
                .fill(p.surface)
                .border(1.0, p.border)
                .hover(p.row_hover)
                .center_y()
                .child(
                    col()
                        .grow(1.0)
                        .min_w(0.0)
                        .gap(2.0)
                        .child(
                            text("Start minimized to tray")
                                .font(type_::LABEL)
                                .color(p.fg),
                        )
                        .child(
                            text("Launch quietly in the notification area")
                                .w_full()
                                .wrap()
                                .font(type_::LABEL)
                                .color(p.muted_fg),
                        ),
                )
                .child(toggle_switch(s.start_minimized))
                .on_press(|s: &mut AppState| s.toggle_start_minimized()),
        );
    }

    clip_card = clip_card.child(
        row()
            .w_full()
            .px(space::MD)
            .py(space::SM)
            .gap(space::MD)
            .radius(8.0)
            .fill(p.surface)
            .border(1.0, p.border)
            .justify_between()
            .center_y()
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(2.0)
                    .child(text("Windows Settings").font(type_::LABEL).color(p.fg))
                    .child(
                        text("Open built-in Windows Passkeys or Windows Hello settings")
                            .font(type_::LABEL)
                            .color(p.muted_fg),
                    ),
            )
            .child(
                row()
                    .gap(space::XS)
                    .center_y()
                    .child(
                        action_button("open-win-passkeys", "Passkeys", p).on_press(
                            |s: &mut AppState| {
                                if let Err(err) =
                                    backend::open_windows_settings("ms-settings:savedpasskeys")
                                {
                                    s.set_toast(BannerKind::Error, err);
                                }
                            },
                        ),
                    )
                    .child(
                        action_button("open-win-hello", "Windows Hello", p).on_press(
                            |s: &mut AppState| {
                                if let Err(err) =
                                    backend::open_windows_settings("ms-settings:signinoptions")
                                {
                                    s.set_toast(BannerKind::Error, err);
                                }
                            },
                        ),
                    ),
            ),
    );

    el().key("settings-page")
        .grow(1.0)
        .h_full()
        .min_h(0.0)
        .radius(12.0)
        .fill(p.surface)
        .border(1.0, p.border)
        .child(
            col()
                .w_full()
                .h_full()
                .min_h(0.0)
                .scroll(ScrollSpec::default())
                .padding(if is_compact { space::LG } else { space::XL })
                .gap(space::LG)
                .child(header)
                .child(lock_card)
                .child(clip_card),
        )
}

fn lock_screen(s: &AppState, p: Palette, vw: f32) -> El {
    let verifying = s.verifying;
    let primary_label = if verifying { "Checking…" } else { "Unlock" };

    let mut actions = row().w_full().justify_end().gap(space::SM);

    if s.windows_hello_enabled && s.biometric == BiometricStatus::Available {
        let bio_label = if s.biometric_prompting {
            "Waiting…"
        } else {
            "Biometric unlock"
        };
        actions = actions.child(
            el().key("lock-biometric")
                .px(space::LG)
                .py(6.0)
                .radius(radius::SM)
                .fill(p.surface_elevated)
                .border(1.0, p.border_strong)
                .hover(p.row_hover)
                .center_y()
                .gap(space::SM)
                .child(ui_icon(&icons::LOCK, 13.0, p.muted_fg))
                .child(text(bio_label).font(type_::LABEL).color(p.fg))
                .on_press(|s: &mut AppState| s.maybe_prompt_biometric()),
        );
    }

    actions = actions.child(
        el().key("lock-submit")
            .px(space::LG)
            .py(6.0)
            .radius(radius::SM)
            .fill(if verifying { p.muted_surface } else { p.primary })
            .hover(if verifying {
                p.muted_surface
            } else {
                p.primary.alpha(0.85)
            })
            .child(
                text(primary_label)
                    .font(type_::LABEL)
                    .color(if verifying { p.muted_fg } else { p.on_primary }),
            )
            .on_press(|s: &mut AppState| s.submit_passcode()),
    );

    let mut dialog = col()
        .key("lock-dialog")
        .role("dialog")
        .label("Vault locked")
        .w((vw - 32.0).clamp(300.0, 380.0))
        .padding(space::XL)
        .gap(space::LG)
        .radius(radius::MD)
        .fill(p.surface)
        .border(1.0, p.border_strong);

    dialog = dialog.child(
        row()
            .gap(space::SM)
            .center_y()
            .child(ui_icon(&icons::LOCK, 18.0, p.primary))
            .child(text("Vault locked").font(type_::TITLE).color(p.fg)),
    );

    dialog = dialog.child(
        text("Enter your passcode to unlock the vault.")
            .w_full()
            .wrap()
            .font(type_::BODY)
            .color(p.muted_fg),
    );

    dialog = dialog.child(passcode_input_box(
        "lock-passcode",
        "Passcode",
        "Passcode",
        &s.passcode_input,
        |s| &mut s.passcode_input,
        |s, _| s.submit_passcode(),
        p,
    ));

    if let Some(err) = &s.lock_error {
        dialog = dialog.child(
            text(err.clone())
                .w_full()
                .wrap()
                .font(type_::LABEL)
                .color(p.destructive),
        );
    }

    dialog = dialog.child(actions);

    col().key("lock-scrim")
        .w_full()
        .h_full()
        .fill(p.bg)
        .child(el().w_full().h(TITLEBAR_HEIGHT).window_drag())
        .child(el().w_full().grow(1.0).center().child(dialog))
}

fn delete_modal(s: &AppState, p: Palette, vw: f32) -> El {
    let (title, body) = match &s.pending_delete {
        Some(PendingDelete::Single(_)) => {
            if let Some(pk) = s.pending_delete_passkey() {
                (
                    "Delete passkey?".to_string(),
                    format!(
                        "This permanently removes the passkey for {} ({}) from Windows Hello on this device. You may not be able to sign in with it again.",
                        pk.rp_id,
                        pk.account_label()
                    ),
                )
            } else {
                (
                    "Delete passkey?".to_string(),
                    "This permanently removes the selected passkey from Windows Hello on this device."
                        .to_string(),
                )
            }
        }
        Some(PendingDelete::Bulk(ids)) => {
            let n = ids.len();
            (
                format!("Delete {n} passkey{}?", if n == 1 { "" } else { "s" }),
                format!(
                    "This permanently removes {n} selected passkey{} from Windows Hello on this device. You may not be able to sign in with them again.",
                    if n == 1 { "" } else { "s" }
                ),
            )
        }
        None => return el(),
    };

    let dialog = col()
        .key("delete-modal")
        .role("dialog")
        .label("Delete passkey?")
        .modal(true, |s: &mut AppState| s.cancel_delete())
        .w((vw - 32.0).clamp(300.0, 440.0))
        .padding(space::XL)
        .gap(space::LG)
        .radius(radius::MD)
        .fill(p.surface)
        .border(1.0, p.border_strong)
        .child(
            row()
                .gap(space::SM)
                .center_y()
                .child(ui_icon(&icons::ALERT_TRIANGLE, 18.0, p.destructive))
                .child(text(title).font(type_::TITLE).color(p.fg)),
        )
        .child(text(body).w_full().wrap().font(type_::BODY).color(p.muted_fg))
        .child(
            row()
                .w_full()
                .justify_end()
                .gap(space::SM)
                .child(
                    action_button("cancel-delete-btn", "Cancel", p)
                        .on_press(|s: &mut AppState| s.cancel_delete()),
                )
                .child(
                    el().key("confirm-delete-btn")
                        .px(space::LG)
                        .py(6.0)
                        .radius(radius::SM)
                        .fill(p.destructive)
                        .hover(p.destructive.alpha(0.85))
                        .child(
                            text(if s.pending_delete_count() > 1 {
                                "Delete selected"
                            } else {
                                "Delete passkey"
                            })
                            .font(type_::LABEL)
                            .color(p.on_destructive),
                        )
                        .on_press(|s: &mut AppState| s.confirm_delete()),
                ),
        );

    el().key("modal-scrim")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .fill(Color::BLACK.alpha(0.60))
        .center()
        .child(dialog)
}

fn shortcuts_modal(p: Palette, vw: f32) -> El {
    let entries = [
        ("Ctrl + F", "Focus search"),
        ("Ctrl + B", "Toggle sidebar / drawer"),
        ("Up / Down", "Select previous / next passkey"),
        ("Ctrl + Shift + C", "Copy Credential ID"),
        ("F5", "Refresh passkeys"),
        ("Delete", "Delete selected passkey(s)"),
        ("Ctrl + L", "Lock vault"),
        ("Ctrl + ,", "Open settings"),
        ("?", "Show keyboard shortcuts"),
        ("Escape", "Close modal, drawer, or search"),
    ];

    let mut rows = col().w_full().gap(space::SM);
    for (keys, desc) in entries {
        rows = rows.child(
            row()
                .w_full()
                .justify_between()
                .center_y()
                .py(2.0)
                .child(text(desc).font(type_::BODY).color(p.muted_fg))
                .child(
                    el().px(space::SM)
                        .py(2.0)
                        .radius(radius::SM)
                        .fill(p.muted_surface)
                        .border(1.0, p.border)
                        .child(
                            text(keys)
                                .font(
                                    type_::MONO_CAPTION
                                        .family(rune::Family::Named("Consolas, ui-monospace")),
                                )
                                .color(p.fg),
                        ),
                ),
        );
    }

    let dialog = col()
        .key("shortcuts-modal")
        .role("dialog")
        .label("Keyboard shortcuts")
        .modal(true, |s: &mut AppState| s.show_shortcuts = false)
        .w((vw - 32.0).clamp(300.0, 420.0))
        .padding(space::XL)
        .gap(space::LG)
        .radius(radius::MD)
        .fill(p.surface)
        .border(1.0, p.border_strong)
        .child(
            row()
                .w_full()
                .justify_between()
                .center_y()
                .child(
                    row()
                        .gap(space::SM)
                        .center_y()
                        .child(ui_icon(&icons::KEYBOARD, 18.0, p.primary))
                        .child(text("Keyboard shortcuts").font(type_::TITLE).color(p.fg)),
                )
                .child(
                    el().key("close-shortcuts-btn")
                        .size(26.0, 26.0)
                        .radius(radius::SM)
                        .hover(p.row_hover)
                        .center()
                        .child(ui_icon(&icons::X_CLOSE, 14.0, p.muted_fg))
                        .on_press(|s: &mut AppState| s.show_shortcuts = false),
                ),
        )
        .child(rows);

    el().key("shortcuts-scrim")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .fill(Color::BLACK.alpha(0.60))
        .center()
        .child(dialog)
}

fn update_modal(info: &updater::UpdateInfo, installing: bool, p: Palette, vw: f32) -> El {
    let current = concat!("v", env!("CARGO_PKG_VERSION"));
    let notes_preview = if info.notes.trim().is_empty() {
        "Includes the latest improvements and fixes.".to_string()
    } else {
        info.notes.trim().chars().take(280).collect()
    };

    let dialog = col()
        .key("update-modal")
        .role("dialog")
        .label("Update available")
        .modal(true, |s: &mut AppState| s.dismiss_update())
        .w((vw - 32.0).clamp(300.0, 440.0))
        .padding(space::XL)
        .gap(space::LG)
        .radius(radius::MD)
        .fill(p.surface_elevated)
        .border(1.0, p.border_strong)
        .child(
            row()
                .gap(space::SM)
                .center_y()
                .child(ui_icon(&icons::UPDATE_CHECK, 18.0, p.primary))
                .child(text("Update available").font(type_::TITLE).color(p.fg)),
        )
        .child(
            col()
                .w_full()
                .gap(space::SM)
                .child(
                    text(format!(
                        "Passkey Vault {} is available (you have {current}).",
                        info.tag
                    ))
                    .w_full()
                    .wrap()
                    .font(type_::BODY)
                    .color(p.fg),
                )
                .child(
                    text(notes_preview)
                        .w_full()
                        .wrap()
                        .font(type_::LABEL)
                        .color(p.muted_fg),
                ),
        )
        .child(
            row()
                .w_full()
                .justify_end()
                .gap(space::SM)
                .child(
                    action_button("later-update-btn", "Later", p).on_press(move |s: &mut AppState| {
                        if !installing {
                            s.dismiss_update();
                        }
                    }),
                )
                .child(
                    el().key("install-update-btn")
                        .px(space::LG)
                        .py(6.0)
                        .radius(radius::SM)
                        .fill(if installing {
                            p.muted_surface
                        } else {
                            p.primary
                        })
                        .hover(if installing {
                            p.muted_surface
                        } else {
                            p.primary.alpha(0.88)
                        })
                        .child(
                            text(if installing {
                                "Downloading installer…"
                            } else {
                                "Download & Install"
                            })
                            .font(type_::LABEL)
                            .color(if installing { p.muted_fg } else { p.on_primary }),
                        )
                        .on_press(move |s: &mut AppState| {
                            if !installing {
                                s.start_install_update();
                            }
                        }),
                ),
        );

    el().key("update-scrim")
        .absolute(0.0, 0.0)
        .w_full()
        .h_full()
        .fill(Color::BLACK.alpha(0.60))
        .center()
        .child(dialog)
}
