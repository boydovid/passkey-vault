//! Persisted user preferences stored in `%LOCALAPPDATA%\Passkey Vault\settings.ini`.

use std::path::PathBuf;

use crate::state::{EncodingKind, SortKind, ThemeMode};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserPrefs {
    pub theme_mode: ThemeMode,
    pub sort: SortKind,
    pub group_by_domain: bool,
    pub encoding: EncodingKind,
    pub auto_lock_mins: u32,
    pub clipboard_auto_clear: bool,
    pub minimize_to_tray: bool,
    pub start_minimized: bool,
    pub window_w: u32,
    pub window_h: u32,
}

impl Default for UserPrefs {
    fn default() -> Self {
        Self {
            theme_mode: ThemeMode::System,
            sort: SortKind::DomainAsc,
            group_by_domain: false,
            encoding: EncodingKind::Base64Url,
            auto_lock_mins: 0,
            clipboard_auto_clear: false,
            minimize_to_tray: false,
            start_minimized: false,
            window_w: 1040,
            window_h: 700,
        }
    }
}

pub fn encode_prefs(p: &UserPrefs) -> String {
    let theme_str = match p.theme_mode {
        ThemeMode::System => "system",
        ThemeMode::Dark => "dark",
        ThemeMode::Light => "light",
    };
    let sort_str = match p.sort {
        SortKind::DomainAsc => "domain_asc",
        SortKind::DomainDesc => "domain_desc",
        SortKind::AccountAsc => "account_asc",
        SortKind::SyncedFirst => "synced_first",
    };
    let enc_str = match p.encoding {
        EncodingKind::Base64Url => "base64url",
        EncodingKind::Hex => "hex",
    };
    format!(
        "theme_mode={theme_str}\nsort={sort_str}\ngroup_by_domain={}\nencoding={enc_str}\nauto_lock_mins={}\nclipboard_auto_clear={}\nminimize_to_tray={}\nstart_minimized={}\nwindow_w={}\nwindow_h={}\n",
        p.group_by_domain,
        p.auto_lock_mins,
        p.clipboard_auto_clear,
        p.minimize_to_tray,
        p.start_minimized,
        p.window_w,
        p.window_h
    )
}

pub fn decode_prefs(raw: &str) -> UserPrefs {
    let mut prefs = UserPrefs::default();
    let mut saw_theme_mode = false;
    for line in raw.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "theme_mode" => {
                match val {
                    "system" => {
                        prefs.theme_mode = ThemeMode::System;
                        saw_theme_mode = true;
                    }
                    "dark" => {
                        prefs.theme_mode = ThemeMode::Dark;
                        saw_theme_mode = true;
                    }
                    "light" => {
                        prefs.theme_mode = ThemeMode::Light;
                        saw_theme_mode = true;
                    }
                    _ => {}
                }
            }
            "dark_mode" if !saw_theme_mode => {
                if let Ok(b) = val.parse::<bool>() {
                    prefs.theme_mode = if b { ThemeMode::Dark } else { ThemeMode::Light };
                }
            }
            "sort" => {
                prefs.sort = match val {
                    "domain_asc" => SortKind::DomainAsc,
                    "domain_desc" => SortKind::DomainDesc,
                    "account_asc" => SortKind::AccountAsc,
                    "synced_first" => SortKind::SyncedFirst,
                    _ => prefs.sort,
                };
            }
            "group_by_domain" => {
                if let Ok(b) = val.parse::<bool>() {
                    prefs.group_by_domain = b;
                }
            }
            "encoding" => {
                prefs.encoding = match val {
                    "base64url" => EncodingKind::Base64Url,
                    "hex" => EncodingKind::Hex,
                    _ => prefs.encoding,
                };
            }
            "auto_lock_mins" => {
                if let Ok(m) = val.parse::<u32>()
                    && matches!(m, 0 | 1 | 5 | 15)
                {
                    prefs.auto_lock_mins = m;
                }
            }
            "clipboard_auto_clear" => {
                if let Ok(b) = val.parse::<bool>() {
                    prefs.clipboard_auto_clear = b;
                }
            }
            "minimize_to_tray" => {
                if let Ok(b) = val.parse::<bool>() {
                    prefs.minimize_to_tray = b;
                }
            }
            "start_minimized" => {
                if let Ok(b) = val.parse::<bool>() {
                    prefs.start_minimized = b;
                }
            }
            "window_w" => {
                if let Ok(w) = val.parse::<u32>() {
                    prefs.window_w = w.clamp(440, 3840);
                }
            }
            "window_h" => {
                if let Ok(h) = val.parse::<u32>() {
                    prefs.window_h = h.clamp(480, 2160);
                }
            }
            _ => {}
        }
    }
    prefs
}

pub fn prefs_path() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .map(|base| base.join("Passkey Vault").join("settings.ini"))
}

pub fn load_prefs() -> UserPrefs {
    let Some(path) = prefs_path() else {
        return UserPrefs::default();
    };
    let Ok(raw) = std::fs::read_to_string(path) else {
        return UserPrefs::default();
    };
    decode_prefs(&raw)
}

pub fn save_prefs(prefs: &UserPrefs) {
    let Some(path) = prefs_path() else {
        return;
    };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(path, encode_prefs(prefs));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefs_round_trip_and_invalid_values() {
        let custom = UserPrefs {
            theme_mode: ThemeMode::Light,
            sort: SortKind::SyncedFirst,
            group_by_domain: true,
            encoding: EncodingKind::Hex,
            auto_lock_mins: 5,
            clipboard_auto_clear: true,
            minimize_to_tray: true,
            start_minimized: true,
            window_w: 1280,
            window_h: 820,
        };
        let encoded = encode_prefs(&custom);
        assert_eq!(decode_prefs(&encoded), custom);

        assert_eq!(decode_prefs(""), UserPrefs::default());
        assert_eq!(
            decode_prefs("auto_lock_mins=99\nsort=unknown\ntheme_mode=invalid\n"),
            UserPrefs::default()
        );
        // Legacy dark_mode=false still maps to ThemeMode::Light.
        assert_eq!(decode_prefs("dark_mode=false\n").theme_mode, ThemeMode::Light);
    }
}
