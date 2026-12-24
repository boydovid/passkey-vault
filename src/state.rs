//! Application state, async background dispatch, sorting, bulk selection, and 2-step delete.

use std::collections::BTreeMap;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use rune::{TextEdit, Waker};

use crate::backend::{Passkey, PasskeyStore, encode_base64url, encode_hex};
use crate::lock::BiometricStatus;
use crate::updater::{UpdateCheckOutcome, UpdateInfo};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterKind {
    All,
    Synced,
    DeviceOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKind {
    DomainAsc,
    DomainDesc,
    AccountAsc,
    SyncedFirst,
}

impl SortKind {
    pub fn label(self) -> &'static str {
        match self {
            SortKind::DomainAsc => "Domain A–Z",
            SortKind::DomainDesc => "Domain Z–A",
            SortKind::AccountAsc => "Account A–Z",
            SortKind::SyncedFirst => "Synced first",
        }
    }

    pub fn next(self) -> Self {
        match self {
            SortKind::DomainAsc => SortKind::DomainDesc,
            SortKind::DomainDesc => SortKind::AccountAsc,
            SortKind::AccountAsc => SortKind::SyncedFirst,
            SortKind::SyncedFirst => SortKind::DomainAsc,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncodingKind {
    Base64Url,
    Hex,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BannerKind {
    Success,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopiedField {
    Domain,
    Username,
    DisplayName,
    CredentialId,
    UserHandle,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingDelete {
    Single(Vec<u8>),
    Bulk(Vec<Vec<u8>>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Toast {
    pub kind: BannerKind,
    pub message: String,
    pub expires_at: Option<Instant>,
}

pub enum BgEvent {
    Refreshed {
        result: Result<Vec<Passkey>, String>,
        post_success_toast: Option<String>,
    },
    DeleteFailed {
        error: String,
        refreshed: Option<Result<Vec<Passkey>, String>>,
    },
    UpdateChecked(Result<UpdateCheckOutcome, String>),
    UpdateInstallResult(Result<(), String>),
    LockInfo(crate::lock::BiometricStatus),
    LockUnlock(crate::lock::BiometricOutcome),
    LockVerify(Result<bool, String>),
    LockSave(Result<(), String>),
    LockRemove(Result<bool, String>),
    LockHelloSaved(Result<bool, String>),
}

pub struct AppState {
    pub store: Arc<dyn PasskeyStore>,
    pub passkeys: Vec<Passkey>,
    pub search: TextEdit,
    pub filter: FilterKind,
    pub sort: SortKind,
    pub group_by_domain: bool,
    pub sidebar_open: bool,
    pub drawer_open: bool,
    pub loading: bool,
    pub bulk_mode: bool,
    pub bulk_selected: Vec<Vec<u8>>,
    pub app_menu_open: bool,
    pub checking_updates: bool,
    pub available_update: Option<UpdateInfo>,
    pub installing_update: bool,
    pub show_shortcuts: bool,
    pub selected_id: Option<Vec<u8>>,
    pub encoding: EncodingKind,
    pub pending_delete: Option<PendingDelete>,
    pub dark_mode: bool,
    pub toast: Option<Toast>,
    pub copied_field: Option<CopiedField>,
    pub copied_until: Option<Instant>,
    /// True when the Settings page is open.
    pub show_settings: bool,
    // ---- app lock (Windows Hello / passcode) ----
    /// True when the vault is currently locked (lock screen visible).
    pub locked: bool,
    /// True once a passcode exists in Credential Manager (lock available).
    pub lock_enabled: bool,
    /// True when Windows Hello biometric unlock should be used.
    pub windows_hello_enabled: bool,
    /// Biometric capability on this machine.
    pub biometric: BiometricStatus,
    /// Passcode field while unlocking / setting / removing.
    pub passcode_input: TextEdit,
    /// Confirmation field while setting a passcode.
    pub passcode_confirm: TextEdit,
    /// Lock-screen or Settings error message (wrong passcode, mismatch, etc).
    pub lock_error: Option<String>,
    /// True while a biometric prompt is pending.
    pub biometric_prompting: bool,
    /// True while a passcode verify/save is in flight.
    pub verifying: bool,
    waker: Option<Waker>,
    bg_tx: mpsc::Sender<BgEvent>,
    bg_rx: mpsc::Receiver<BgEvent>,
}

impl AppState {
    pub fn new(store: Arc<dyn PasskeyStore>) -> Self {
        let (bg_tx, bg_rx) = mpsc::channel();
        let mut state = Self {
            store,
            passkeys: Vec::new(),
            search: TextEdit::new(""),
            filter: FilterKind::All,
            sort: SortKind::DomainAsc,
            group_by_domain: false,
            sidebar_open: true,
            drawer_open: false,
            loading: false,
            bulk_mode: false,
            bulk_selected: Vec::new(),
            app_menu_open: false,
            checking_updates: false,
            available_update: None,
            installing_update: false,
            show_shortcuts: false,
            show_settings: false,
            selected_id: None,
            encoding: EncodingKind::Base64Url,
            pending_delete: None,
            dark_mode: true,
            toast: None,
            copied_field: None,
            copied_until: None,
            locked: false,
            lock_enabled: false,
            windows_hello_enabled: true,
            biometric: BiometricStatus::Unavailable,
            passcode_input: TextEdit::new(""),
            passcode_confirm: TextEdit::new(""),
            lock_error: None,
            biometric_prompting: false,
            verifying: false,
            waker: None,
            bg_tx,
            bg_rx,
        };
        state.refresh();
        state
    }

    pub fn set_waker(&mut self, waker: Waker) {
        self.waker = Some(waker);
    }

    pub fn start_refresh(&mut self) {
        if self.loading {
            return;
        }
        let Some(waker) = self.waker.clone() else {
            self.refresh();
            return;
        };
        self.loading = true;
        self.pending_delete = None;
        self.copied_field = None;
        self.copied_until = None;
        let store = Arc::clone(&self.store);
        let tx = self.bg_tx.clone();
        std::thread::spawn(move || {
            let result = store.list();
            let _ = tx.send(BgEvent::Refreshed {
                result,
                post_success_toast: None,
            });
            waker();
        });
    }

    pub fn refresh(&mut self) -> bool {
        self.pending_delete = None;
        self.copied_field = None;
        self.copied_until = None;
        let res = self.store.list();
        self.apply_refresh_result(res, None)
    }

    fn apply_refresh_result(
        &mut self,
        result: Result<Vec<Passkey>, String>,
        post_success_toast: Option<String>,
    ) -> bool {
        self.loading = false;
        match result {
            Ok(list) => {
                self.passkeys = list;
                self.apply_sort();
                self.bulk_selected.retain(|id| {
                    self.passkeys
                        .iter()
                        .any(|p| &p.credential_id == id && p.removable)
                });
                if let Some(msg) = post_success_toast {
                    self.set_toast(BannerKind::Success, msg);
                } else {
                    self.toast = None;
                }
                self.ensure_valid_selection();
                true
            }
            Err(err) => {
                self.passkeys.clear();
                self.bulk_selected.clear();
                self.selected_id = None;
                self.set_toast(BannerKind::Error, err);
                false
            }
        }
    }

    pub fn poll_background(&mut self) -> bool {
        let mut changed = false;
        while let Ok(ev) = self.bg_rx.try_recv() {
            changed = true;
            match ev {
                BgEvent::Refreshed {
                    result,
                    post_success_toast,
                } => {
                    self.apply_refresh_result(result, post_success_toast);
                }
                BgEvent::DeleteFailed { error, refreshed } => {
                    self.loading = false;
                    if let Some(res) = refreshed {
                        self.apply_refresh_result(res, None);
                    }
                    self.set_toast(BannerKind::Error, error);
                }
                BgEvent::UpdateChecked(res) => {
                    self.checking_updates = false;
                    match res {
                        Ok(UpdateCheckOutcome::UpToDate(v)) => {
                            self.set_toast(
                                BannerKind::Success,
                                format!("Passkey Vault v{v} is up to date."),
                            );
                        }
                        Ok(UpdateCheckOutcome::Available(info)) => {
                            self.available_update = Some(info);
                        }
                        Err(err) => {
                            self.set_toast(BannerKind::Error, err);
                        }
                    }
                }
                BgEvent::UpdateInstallResult(res) => {
                    self.installing_update = false;
                    match res {
                        Ok(()) => std::process::exit(0),
                        Err(err) => self.set_toast(BannerKind::Error, err),
                    }
                }
                BgEvent::LockInfo(status) => {
                    self.biometric = status;
                    // The lock screen auto-prompts once we know biometrics exist.
                    self.maybe_prompt_biometric();
                }
                BgEvent::LockUnlock(outcome) => {
                    self.biometric_prompting = false;
                    match outcome {
                        crate::lock::BiometricOutcome::Verified => {
                            self.unlock();
                        }
                        crate::lock::BiometricOutcome::Canceled => {
                            // Leave the prompt closed; user can retry manually.
                        }
                        crate::lock::BiometricOutcome::Failed => {
                            self.lock_error = Some(
                                "Biometric check failed. Use your passcode below.".to_string(),
                            );
                            changed = true;
                        }
                    }
                }
                BgEvent::LockVerify(res) => {
                    self.verifying = false;
                    match res {
                        Ok(true) => self.unlock(),
                        Ok(false) => {
                            self.passcode_input = TextEdit::new("");
                            self.lock_error =
                                Some("Incorrect passcode.".to_string());
                        }
                        Err(err) => {
                            self.lock_error = Some(err);
                        }
                    }
                }
                BgEvent::LockSave(res) => {
                    self.verifying = false;
                    match res {
                        Ok(()) => {
                            self.lock_enabled = true;
                            self.passcode_input = TextEdit::new("");
                            self.passcode_confirm = TextEdit::new("");
                            self.lock_error = None;
                            self.set_toast(BannerKind::Success, "Passcode saved.".to_string());
                        }
                        Err(err) => {
                            self.lock_error = Some(err);
                        }
                    }
                }
                BgEvent::LockRemove(res) => {
                    self.verifying = false;
                    match res {
                        Ok(true) => {
                            self.lock_enabled = false;
                            self.biometric = BiometricStatus::Unavailable;
                            self.reset_lock_form();
                            self.set_toast(
                                BannerKind::Success,
                                "Passcode removed.".to_string(),
                            );
                        }
                        Ok(false) => {
                            self.passcode_input = TextEdit::new("");
                            self.lock_error = Some("Incorrect passcode.".to_string());
                        }
                        Err(err) => {
                            self.lock_error = Some(err);
                        }
                    }
                }
                BgEvent::LockHelloSaved(res) => {
                    self.verifying = false;
                    match res {
                        Ok(enabled) => {
                            self.windows_hello_enabled = enabled;
                            self.set_toast(
                                BannerKind::Success,
                                if enabled {
                                    "Windows Hello unlock enabled.".to_string()
                                } else {
                                    "Windows Hello unlock disabled.".to_string()
                                },
                            );
                        }
                        Err(err) => {
                            self.windows_hello_enabled = !self.windows_hello_enabled;
                            self.set_toast(BannerKind::Error, err);
                        }
                    }
                }
            }
        }

        let now = Instant::now();
        if let Some(until) = self.copied_until
            && now >= until
        {
            self.copied_field = None;
            self.copied_until = None;
            changed = true;
        }
        if let Some(toast) = &self.toast
            && let Some(exp) = toast.expires_at
            && now >= exp
        {
            self.toast = None;
            changed = true;
        }
        changed
    }

    pub fn start_check_updates(&mut self) {
        if self.checking_updates || self.installing_update {
            return;
        }
        let Some(waker) = self.waker.clone() else {
            self.set_toast(
                BannerKind::Success,
                format!("Passkey Vault v{} is up to date.", env!("CARGO_PKG_VERSION")),
            );
            return;
        };
        self.checking_updates = true;
        let tx = self.bg_tx.clone();
        std::thread::spawn(move || {
            let res = crate::updater::check_for_updates(env!("CARGO_PKG_VERSION"));
            let _ = tx.send(BgEvent::UpdateChecked(res));
            waker();
        });
    }

    pub fn start_install_update(&mut self) {
        if self.installing_update {
            return;
        }
        let Some(info) = self.available_update.clone() else {
            return;
        };
        let Some(waker) = self.waker.clone() else {
            return;
        };
        self.installing_update = true;
        let tx = self.bg_tx.clone();
        std::thread::spawn(move || {
            let res = crate::updater::download_setup_and_install(&info);
            let _ = tx.send(BgEvent::UpdateInstallResult(res));
            waker();
        });
    }

    pub fn dismiss_update(&mut self) {
        if !self.installing_update {
            self.available_update = None;
        }
    }

    // ---- app lock (Windows Hello / passcode) ----

    /// Startup entry point — called from the setup hook, deliberately not from
    /// `new()`, so unit tests never touch the real Credential Manager. Locks
    /// the UI when a passcode exists and resolves biometric availability.
    pub fn init_lock(&mut self) {
        if let Some(cfg) = crate::lock::read_lock_config() {
            self.lock_enabled = true;
            self.windows_hello_enabled = cfg.windows_hello;
            self.locked = true;
            if self.windows_hello_enabled {
                self.start_lock_check();
            } else {
                self.biometric = BiometricStatus::Unavailable;
            }
        } else {
            self.lock_enabled = false;
        }
    }

    /// Menu action: lock the vault right away.
    pub fn lock_now(&mut self) {
        if self.locked || !self.lock_enabled {
            return;
        }
        self.reset_lock_form();
        self.show_settings = false;
        self.locked = true;
        if self.windows_hello_enabled {
            self.start_lock_check();
        } else {
            self.biometric = BiometricStatus::Unavailable;
        }
    }

    /// Open the Settings page.
    pub fn open_settings(&mut self) {
        self.reset_lock_form();
        self.show_settings = true;
    }

    /// Leave the Settings page and return to the passkey list.
    pub fn close_settings(&mut self) {
        if self.verifying {
            return;
        }
        self.reset_lock_form();
        self.show_settings = false;
    }

    /// Toggle whether Windows Hello biometric unlock is enabled.
    /// When a passcode is already stored, persists the change immediately.
    pub fn toggle_windows_hello(&mut self) {
        if self.verifying {
            return;
        }
        self.windows_hello_enabled = !self.windows_hello_enabled;
        if self.lock_enabled {
            self.verifying = true;
            crate::lock::start_update_windows_hello(
                self.bg_tx.clone(),
                self.lock_waker(),
                self.windows_hello_enabled,
            );
        }
    }

    /// Clear the lock screen after a successful unlock.
    pub fn unlock(&mut self) {
        self.reset_lock_form();
        self.locked = false;
    }

    fn reset_lock_form(&mut self) {
        self.passcode_input = TextEdit::new("");
        self.passcode_confirm = TextEdit::new("");
        self.lock_error = None;
        self.biometric_prompting = false;
        self.verifying = false;
    }

    /// Unlock the vault with the entered passcode.
    pub fn submit_passcode(&mut self) {
        if self.verifying {
            return;
        }
        let pass = self.passcode_input.text.clone();
        if pass.is_empty() {
            self.lock_error = Some("Enter your passcode.".to_string());
            return;
        }
        self.verifying = true;
        self.lock_error = None;
        crate::lock::start_verify_passcode(self.bg_tx.clone(), self.lock_waker(), pass);
    }

    /// Validate and save a new passcode from the Settings page.
    pub fn submit_set_passcode(&mut self) {
        if self.verifying || self.lock_enabled {
            return;
        }
        let pass = self.passcode_input.text.clone();
        let confirm = self.passcode_confirm.text.clone();
        if pass.trim().is_empty() {
            self.lock_error = Some("Passcode cannot be blank.".to_string());
            return;
        }
        if pass.chars().count() < crate::lock::MIN_PASSCODE_LEN {
            self.lock_error = Some(format!(
                "Passcode must be at least {} characters.",
                crate::lock::MIN_PASSCODE_LEN
            ));
            return;
        }
        if pass != confirm {
            self.passcode_confirm = TextEdit::new("");
            self.lock_error = Some("Passcodes do not match.".to_string());
            return;
        }
        self.verifying = true;
        self.lock_error = None;
        crate::lock::start_save_passcode(
            self.bg_tx.clone(),
            self.lock_waker(),
            pass,
            self.windows_hello_enabled,
        );
    }

    /// Verify the current passcode and remove the vault lock from Settings.
    pub fn submit_remove_passcode(&mut self) {
        if self.verifying || !self.lock_enabled {
            return;
        }
        let pass = self.passcode_input.text.clone();
        if pass.is_empty() {
            self.lock_error = Some("Enter your current passcode.".to_string());
            return;
        }
        self.verifying = true;
        self.lock_error = None;
        crate::lock::start_verify_and_remove_passcode(
            self.bg_tx.clone(),
            self.lock_waker(),
            pass,
        );
    }

    /// Auto-show the consent prompt once when the lock screen appears and
    /// Windows Hello is available on this device.
    pub fn maybe_prompt_biometric(&mut self) {
        if !self.locked
            || !self.windows_hello_enabled
            || self.biometric_prompting
            || self.verifying
            || self.biometric != BiometricStatus::Available
        {
            return;
        }
        self.biometric_prompting = true;
        crate::lock::start_biometric_unlock(self.bg_tx.clone(), self.lock_waker());
    }

    fn start_lock_check(&mut self) {
        crate::lock::start_lock_check(self.bg_tx.clone(), self.lock_waker());
    }

    fn lock_waker(&self) -> Waker {
        self.waker
            .clone()
            .unwrap_or_else(|| Arc::new(|| {}))
    }

    pub fn set_toast(&mut self, kind: BannerKind, msg: String) {
        let expires_at = if kind == BannerKind::Success {
            Some(Instant::now() + Duration::from_millis(3500))
        } else {
            None
        };
        self.toast = Some(Toast {
            kind,
            message: msg,
            expires_at,
        });
        if expires_at.is_some()
            && let Some(waker) = self.waker.clone()
        {
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(3550));
                waker();
            });
        }
    }

    pub fn mark_copied(&mut self, field: CopiedField) {
        self.copied_field = Some(field);
        self.copied_until = Some(Instant::now() + Duration::from_secs(2));
        if let Some(waker) = self.waker.clone() {
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(2050));
                waker();
            });
        }
    }

    pub fn apply_sort(&mut self) {
        let sort = self.sort;
        self.passkeys.sort_by(|a, b| {
            let empty_cmp = a.rp_id.is_empty().cmp(&b.rp_id.is_empty());
            match sort {
                SortKind::DomainAsc => empty_cmp
                    .then_with(|| {
                        a.rp_id
                            .to_ascii_lowercase()
                            .cmp(&b.rp_id.to_ascii_lowercase())
                    })
                    .then_with(|| {
                        a.account_label()
                            .to_ascii_lowercase()
                            .cmp(&b.account_label().to_ascii_lowercase())
                    }),
                SortKind::DomainDesc => empty_cmp
                    .then_with(|| {
                        b.rp_id
                            .to_ascii_lowercase()
                            .cmp(&a.rp_id.to_ascii_lowercase())
                    })
                    .then_with(|| {
                        a.account_label()
                            .to_ascii_lowercase()
                            .cmp(&b.account_label().to_ascii_lowercase())
                    }),
                SortKind::AccountAsc => a
                    .account_label()
                    .to_ascii_lowercase()
                    .cmp(&b.account_label().to_ascii_lowercase())
                    .then(empty_cmp)
                    .then_with(|| {
                        a.rp_id
                            .to_ascii_lowercase()
                            .cmp(&b.rp_id.to_ascii_lowercase())
                    }),
                SortKind::SyncedFirst => b
                    .backed_up
                    .cmp(&a.backed_up)
                    .then(empty_cmp)
                    .then_with(|| {
                        a.rp_id
                            .to_ascii_lowercase()
                            .cmp(&b.rp_id.to_ascii_lowercase())
                    })
                    .then_with(|| {
                        a.account_label()
                            .to_ascii_lowercase()
                            .cmp(&b.account_label().to_ascii_lowercase())
                    }),
            }
        });
    }

    pub fn cycle_sort(&mut self) {
        self.sort = self.sort.next();
        self.apply_sort();
    }

    pub fn filter_counts(&self) -> (usize, usize, usize) {
        let total = self.passkeys.len();
        let synced = self.passkeys.iter().filter(|p| p.backed_up).count();
        let device_only = total.saturating_sub(synced);
        (total, synced, device_only)
    }

    pub fn clear_filters(&mut self) {
        self.search = TextEdit::new("");
        self.filter = FilterKind::All;
        self.ensure_valid_selection();
    }

    pub fn visible_passkeys(&self) -> Vec<&Passkey> {
        let q = self.search.text.trim().to_ascii_lowercase();
        self.passkeys
            .iter()
            .filter(|p| match self.filter {
                FilterKind::All => true,
                FilterKind::Synced => p.backed_up,
                FilterKind::DeviceOnly => !p.backed_up,
            })
            .filter(|p| {
                if q.is_empty() {
                    return true;
                }
                p.rp_id.to_ascii_lowercase().contains(&q)
                    || p.rp_name.to_ascii_lowercase().contains(&q)
                    || p.user_name.to_ascii_lowercase().contains(&q)
                    || p.user_display_name.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    pub fn grouped_passkeys<'a>(visible: &[&'a Passkey]) -> Vec<(String, Vec<&'a Passkey>)> {
        let mut groups: BTreeMap<(bool, String), Vec<&'a Passkey>> = BTreeMap::new();
        for &p in visible {
            let key = (p.rp_id.is_empty(), p.rp_id.to_ascii_lowercase());
            groups.entry(key).or_default().push(p);
        }
        groups
            .into_iter()
            .map(|((is_empty, key), items)| {
                let header = if is_empty {
                    "Unknown domain".to_string()
                } else {
                    key
                };
                (header, items)
            })
            .collect()
    }

    pub fn selected_passkey(&self) -> Option<&Passkey> {
        let id = self.selected_id.as_ref()?;
        self.passkeys.iter().find(|p| &p.credential_id == id)
    }

    pub fn pending_delete_passkey(&self) -> Option<&Passkey> {
        let Some(PendingDelete::Single(id)) = &self.pending_delete else {
            return None;
        };
        self.passkeys.iter().find(|p| &p.credential_id == id)
    }

    pub fn pending_delete_count(&self) -> usize {
        match &self.pending_delete {
            Some(PendingDelete::Single(_)) => 1,
            Some(PendingDelete::Bulk(ids)) => ids.len(),
            None => 0,
        }
    }

    pub fn select(&mut self, credential_id: Vec<u8>) {
        if self.selected_id.as_ref() != Some(&credential_id) {
            self.selected_id = Some(credential_id);
            self.pending_delete = None;
            self.copied_field = None;
            self.copied_until = None;
        }
    }

    pub fn ensure_valid_selection(&mut self) {
        let visible = self.visible_passkeys();
        if let Some(sel) = &self.selected_id
            && visible.iter().any(|p| &p.credential_id == sel)
        {
            return;
        }
        self.selected_id = visible.first().map(|p| p.credential_id.clone());
        self.pending_delete = None;
        self.copied_field = None;
        self.copied_until = None;
    }

    fn displayed_ids(&self) -> Vec<Vec<u8>> {
        let visible = self.visible_passkeys();
        if self.group_by_domain {
            Self::grouped_passkeys(&visible)
                .into_iter()
                .flat_map(|(_, items)| items.into_iter().map(|p| p.credential_id.clone()))
                .collect()
        } else {
            visible
                .into_iter()
                .map(|p| p.credential_id.clone())
                .collect()
        }
    }

    pub fn select_next(&mut self) {
        let ids = self.displayed_ids();
        if ids.is_empty() {
            self.selected_id = None;
            return;
        }
        let next_idx = match &self.selected_id {
            Some(sel) => ids
                .iter()
                .position(|id| id == sel)
                .map(|i| (i + 1).min(ids.len() - 1))
                .unwrap_or(0),
            None => 0,
        };
        self.select(ids[next_idx].clone());
    }

    pub fn select_prev(&mut self) {
        let ids = self.displayed_ids();
        if ids.is_empty() {
            self.selected_id = None;
            return;
        }
        let prev_idx = match &self.selected_id {
            Some(sel) => ids
                .iter()
                .position(|id| id == sel)
                .map(|i| i.saturating_sub(1))
                .unwrap_or(0),
            None => 0,
        };
        self.select(ids[prev_idx].clone());
    }

    pub fn toggle_bulk_mode(&mut self) {
        self.bulk_mode = !self.bulk_mode;
        self.bulk_selected.clear();
        self.pending_delete = None;
    }

    pub fn is_bulk_selected(&self, id: &[u8]) -> bool {
        self.bulk_selected.iter().any(|x| x.as_slice() == id)
    }

    pub fn toggle_bulk_item(&mut self, id: Vec<u8>) {
        if !self
            .passkeys
            .iter()
            .any(|p| p.credential_id == id && p.removable)
        {
            return;
        }
        if let Some(pos) = self.bulk_selected.iter().position(|x| x == &id) {
            self.bulk_selected.remove(pos);
        } else {
            self.bulk_selected.push(id);
        }
    }

    pub fn request_delete(&mut self) {
        if self.selected_passkey().is_some_and(|pk| pk.removable)
            && let Some(sel) = &self.selected_id
        {
            self.pending_delete = Some(PendingDelete::Single(sel.clone()));
        }
    }

    pub fn request_bulk_delete(&mut self) {
        if !self.bulk_selected.is_empty() {
            self.pending_delete = Some(PendingDelete::Bulk(self.bulk_selected.clone()));
        }
    }

    pub fn cancel_delete(&mut self) {
        self.pending_delete = None;
    }

    pub fn confirm_delete(&mut self) {
        if self.loading {
            return;
        }
        let Some(target) = self.pending_delete.take() else {
            return;
        };

        let (ids, success_msg) = match target {
            PendingDelete::Single(id) => {
                let label = self
                    .passkeys
                    .iter()
                    .find(|p| p.credential_id == id)
                    .map(|p| format!("{} ({})", p.rp_id, p.account_label()))
                    .unwrap_or_else(|| "passkey".to_string());
                (vec![id], format!("Deleted passkey for {label}"))
            }
            PendingDelete::Bulk(ids) => {
                let count = ids.len();
                (
                    ids,
                    format!("Deleted {count} passkey{}", if count == 1 { "" } else { "s" }),
                )
            }
        };

        if let Some(waker) = self.waker.clone() {
            self.loading = true;
            let store = Arc::clone(&self.store);
            let tx = self.bg_tx.clone();
            std::thread::spawn(move || {
                let mut deleted_any = false;
                for id in &ids {
                    match store.delete(id) {
                        Ok(()) => deleted_any = true,
                        Err(err) => {
                            let refreshed = if deleted_any { Some(store.list()) } else { None };
                            let _ = tx.send(BgEvent::DeleteFailed {
                                error: err,
                                refreshed,
                            });
                            waker();
                            return;
                        }
                    }
                }
                let result = store.list();
                let _ = tx.send(BgEvent::Refreshed {
                    result,
                    post_success_toast: Some(success_msg),
                });
                waker();
            });
            return;
        }

        let mut deleted_any = false;
        for id in &ids {
            match self.store.delete(id) {
                Ok(()) => deleted_any = true,
                Err(err) => {
                    if deleted_any {
                        let res = self.store.list();
                        self.apply_refresh_result(res, None);
                    }
                    self.set_toast(BannerKind::Error, err);
                    return;
                }
            }
        }
        let res = self.store.list();
        self.apply_refresh_result(res, Some(success_msg));
    }

    pub fn format_bytes(&self, bytes: &[u8]) -> String {
        if bytes.is_empty() {
            return "—".to_string();
        }
        match self.encoding {
            EncodingKind::Base64Url => encode_base64url(bytes),
            EncodingKind::Hex => encode_hex(bytes),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{DemoStore, domain_monogram};

    #[test]
    fn base64url_and_hex_encoding_work() {
        assert_eq!(encode_base64url(b"hello"), "aGVsbG8");
        assert_eq!(encode_hex(&[0x0f, 0xa0, 0xff]), "0fa0ff");
        assert_eq!(domain_monogram("www.github.com"), "G");
        assert_eq!(domain_monogram(""), "?");
    }

    #[test]
    fn search_and_filter_narrow_passkeys() {
        let mut s = AppState::new(Arc::new(DemoStore::new()));
        assert_eq!(s.passkeys.len(), 6);
        assert_eq!(s.visible_passkeys().len(), 6);
        assert_eq!(s.filter_counts(), (6, 4, 2));

        s.filter = FilterKind::DeviceOnly;
        assert_eq!(s.visible_passkeys().len(), 2);

        s.filter = FilterKind::All;
        s.search = TextEdit::new("github");
        assert_eq!(s.visible_passkeys().len(), 2);

        s.search = TextEdit::new("octocat");
        assert_eq!(s.visible_passkeys().len(), 1);

        s.clear_filters();
        assert_eq!(s.visible_passkeys().len(), 6);
    }

    #[test]
    fn grouping_clusters_same_domain() {
        let s = AppState::new(Arc::new(DemoStore::new()));
        let groups = AppState::grouped_passkeys(&s.visible_passkeys());
        let github = groups.iter().find(|(k, _)| k == "github.com").unwrap();
        assert_eq!(github.1.len(), 2);
    }

    #[test]
    fn delete_confirmation_binds_to_selected_and_updates_selection() {
        let mut s = AppState::new(Arc::new(DemoStore::new()));
        let first_id = s.selected_id.clone().unwrap();
        s.request_delete();
        assert_eq!(s.pending_delete, Some(PendingDelete::Single(first_id.clone())));

        // Changing selection cancels any stale delete confirmation.
        s.select_next();
        assert!(s.pending_delete.is_none());
        let second_id = s.selected_id.clone().unwrap();
        assert_ne!(first_id, second_id);

        s.request_delete();
        s.confirm_delete();
        assert_eq!(s.passkeys.len(), 5);
        assert!(!s.passkeys.iter().any(|p| p.credential_id == second_id));
    }

    struct MockStore {
        list_results: std::sync::Mutex<Vec<Result<Vec<Passkey>, String>>>,
        delete_result: Result<(), String>,
    }

    impl PasskeyStore for MockStore {
        fn list(&self) -> Result<Vec<Passkey>, String> {
            let mut guard = self.list_results.lock().unwrap();
            if guard.len() > 1 {
                guard.remove(0)
            } else {
                guard[0].clone()
            }
        }
        fn delete(&self, _credential_id: &[u8]) -> Result<(), String> {
            self.delete_result.clone()
        }
        fn is_demo(&self) -> bool {
            false
        }
    }

    fn pk(id: u8, rp_id: &str, user_name: &str, backed_up: bool, removable: bool) -> Passkey {
        Passkey {
            credential_id: vec![id],
            rp_id: rp_id.to_string(),
            rp_name: rp_id.to_string(),
            user_handle: vec![id],
            user_name: user_name.to_string(),
            user_display_name: String::new(),
            backed_up,
            removable,
        }
    }

    #[test]
    fn refresh_failure_clears_state_and_sets_error_toast() {
        let store = Arc::new(MockStore {
            list_results: std::sync::Mutex::new(vec![Err("win32 failed".into())]),
            delete_result: Ok(()),
        });
        let s = AppState::new(store);
        assert!(s.passkeys.is_empty());
        assert!(s.selected_id.is_none());
        assert_eq!(
            s.toast.as_ref().map(|t| (t.kind, t.message.as_str())),
            Some((BannerKind::Error, "win32 failed"))
        );
    }

    #[test]
    fn confirm_delete_preserves_error_on_delete_or_refresh_failure() {
        let store_del_fail = Arc::new(MockStore {
            list_results: std::sync::Mutex::new(vec![Ok(vec![pk(1, "a.com", "u", true, true)])]),
            delete_result: Err("delete denied".into()),
        });
        let mut s = AppState::new(store_del_fail);
        s.request_delete();
        s.confirm_delete();
        assert_eq!(
            s.toast.as_ref().map(|t| (t.kind, t.message.as_str())),
            Some((BannerKind::Error, "delete denied"))
        );

        let store_refresh_fail = Arc::new(MockStore {
            list_results: std::sync::Mutex::new(vec![
                Ok(vec![pk(1, "a.com", "u", true, true)]),
                Err("reload failed".into()),
            ]),
            delete_result: Ok(()),
        });
        let mut s2 = AppState::new(store_refresh_fail);
        s2.request_delete();
        s2.confirm_delete();
        assert_eq!(
            s2.toast.as_ref().map(|t| (t.kind, t.message.as_str())),
            Some((BannerKind::Error, "reload failed"))
        );
    }

    #[test]
    fn non_removable_passkey_ignores_request_delete_and_bulk_toggle() {
        let store = Arc::new(MockStore {
            list_results: std::sync::Mutex::new(vec![Ok(vec![pk(1, "a.com", "u", true, false)])]),
            delete_result: Ok(()),
        });
        let mut s = AppState::new(store);
        s.request_delete();
        assert!(s.pending_delete.is_none());

        s.toggle_bulk_mode();
        s.toggle_bulk_item(vec![1]);
        assert!(s.bulk_selected.is_empty());
    }

    #[test]
    fn empty_rp_id_sorts_last_and_does_not_collide_with_unknown_domain() {
        let store = Arc::new(MockStore {
            list_results: std::sync::Mutex::new(vec![Ok(vec![
                pk(1, "", "u1", true, true),
                pk(2, "unknown", "u2", true, true),
                pk(3, "alpha.com", "u3", true, true),
            ])]),
            delete_result: Ok(()),
        });
        let s = AppState::new(store);
        let visible = s.visible_passkeys();
        let flat_ids: Vec<u8> = visible.iter().map(|p| p.credential_id[0]).collect();
        assert_eq!(flat_ids, vec![3, 2, 1]);

        let groups = AppState::grouped_passkeys(&visible);
        let group_headers: Vec<&str> = groups.iter().map(|(h, _)| h.as_str()).collect();
        assert_eq!(group_headers, vec!["alpha.com", "unknown", "Unknown domain"]);
    }

    #[test]
    fn sorting_cycles_and_orders_correctly() {
        let store = Arc::new(MockStore {
            list_results: std::sync::Mutex::new(vec![Ok(vec![
                pk(1, "b.com", "zoe", false, true),
                pk(2, "a.com", "amy", true, true),
            ])]),
            delete_result: Ok(()),
        });
        let mut s = AppState::new(store);
        assert_eq!(s.passkeys[0].rp_id, "a.com");

        s.cycle_sort(); // DomainDesc
        assert_eq!(s.sort, SortKind::DomainDesc);
        assert_eq!(s.passkeys[0].rp_id, "b.com");

        s.cycle_sort(); // AccountAsc
        assert_eq!(s.sort, SortKind::AccountAsc);
        assert_eq!(s.passkeys[0].user_name, "amy");

        s.cycle_sort(); // SyncedFirst
        assert_eq!(s.sort, SortKind::SyncedFirst);
        assert!(s.passkeys[0].backed_up);
    }

    #[test]
    fn bulk_delete_removes_selected_removable_items() {
        let mut s = AppState::new(Arc::new(DemoStore::new()));
        s.toggle_bulk_mode();
        let first_id = s.passkeys[0].credential_id.clone();
        let third_id = s.passkeys[2].credential_id.clone();
        s.toggle_bulk_item(first_id.clone());
        s.toggle_bulk_item(third_id.clone());
        assert_eq!(s.bulk_selected.len(), 2);

        s.request_bulk_delete();
        assert_eq!(s.pending_delete_count(), 2);
        s.confirm_delete();
        assert_eq!(s.passkeys.len(), 4);
        assert!(!s.passkeys.iter().any(|p| p.credential_id == first_id || p.credential_id == third_id));
    }

    #[test]
    fn poll_background_processes_refreshed_event_and_clears_loading() {
        let mut s = AppState::new(Arc::new(DemoStore::new()));
        s.loading = true;
        s.bg_tx
            .send(BgEvent::Refreshed {
                result: Ok(vec![pk(9, "example.org", "neo", true, true)]),
                post_success_toast: Some("Reloaded".into()),
            })
            .unwrap();
        assert!(s.poll_background());
        assert!(!s.loading);
        assert_eq!(s.passkeys.len(), 1);
        assert_eq!(
            s.toast.as_ref().map(|t| (t.kind, t.message.as_str())),
            Some((BannerKind::Success, "Reloaded"))
        );
    }

    #[test]
    fn check_updates_handles_up_to_date_available_and_error() {
        let mut s = AppState::new(Arc::new(DemoStore::new()));
        s.checking_updates = true;
        s.bg_tx
            .send(BgEvent::UpdateChecked(Ok(UpdateCheckOutcome::UpToDate(
                "0.1.0".into(),
            ))))
            .unwrap();
        assert!(s.poll_background());
        assert!(!s.checking_updates);
        assert_eq!(
            s.toast.as_ref().map(|t| (t.kind, t.message.as_str())),
            Some((BannerKind::Success, "Passkey Vault v0.1.0 is up to date."))
        );

        let info = UpdateInfo {
            tag: "v0.2.0".into(),
            setup_url: "https://example.com/PasskeyVault-0.2.0-Setup.exe".into(),
            notes: "New release".into(),
        };
        s.checking_updates = true;
        s.bg_tx
            .send(BgEvent::UpdateChecked(Ok(UpdateCheckOutcome::Available(
                info.clone(),
            ))))
            .unwrap();
        assert!(s.poll_background());
        assert!(!s.checking_updates);
        assert_eq!(s.available_update, Some(info));

        s.checking_updates = true;
        s.bg_tx
            .send(BgEvent::UpdateChecked(Err("network error".into())))
            .unwrap();
        assert!(s.poll_background());
        assert_eq!(
            s.toast.as_ref().map(|t| (t.kind, t.message.as_str())),
            Some((BannerKind::Error, "network error"))
        );
    }

    #[test]
    fn confirm_delete_ignored_while_loading() {
        let mut s = AppState::new(Arc::new(DemoStore::new()));
        s.request_delete();
        s.loading = true;
        s.confirm_delete();
        assert_eq!(s.passkeys.len(), 6);
        assert!(s.pending_delete.is_some());
    }

    struct PartialFailStore {
        items: std::sync::Mutex<Vec<Passkey>>,
        fail_id: Vec<u8>,
    }

    impl PasskeyStore for PartialFailStore {
        fn list(&self) -> Result<Vec<Passkey>, String> {
            Ok(self.items.lock().unwrap().clone())
        }
        fn delete(&self, credential_id: &[u8]) -> Result<(), String> {
            if credential_id == self.fail_id.as_slice() {
                return Err("second delete failed".into());
            }
            self.items
                .lock()
                .unwrap()
                .retain(|p| p.credential_id.as_slice() != credential_id);
            Ok(())
        }
        fn is_demo(&self) -> bool {
            false
        }
    }

    #[test]
    fn partial_bulk_delete_failure_refreshes_remaining_items_and_shows_error() {
        let store = Arc::new(PartialFailStore {
            items: std::sync::Mutex::new(vec![
                pk(1, "a.com", "u1", true, true),
                pk(2, "b.com", "u2", true, true),
            ]),
            fail_id: vec![2],
        });
        let mut s = AppState::new(store);
        s.toggle_bulk_mode();
        s.toggle_bulk_item(vec![1]);
        s.toggle_bulk_item(vec![2]);
        s.request_bulk_delete();
        s.confirm_delete();

        assert_eq!(s.passkeys.len(), 1);
        assert_eq!(s.passkeys[0].credential_id, vec![2]);
        assert_eq!(s.bulk_selected, vec![vec![2]]);
        assert_eq!(
            s.toast.as_ref().map(|t| (t.kind, t.message.as_str())),
            Some((BannerKind::Error, "second delete failed"))
        );
    }

    #[test]
    fn grouped_navigation_matches_displayed_order_with_domain_desc() {
        let store = Arc::new(MockStore {
            list_results: std::sync::Mutex::new(vec![Ok(vec![
                pk(1, "a.com", "u1", true, true),
                pk(2, "b.com", "u2", true, true),
            ])]),
            delete_result: Ok(()),
        });
        let mut s = AppState::new(store);
        s.cycle_sort(); // DomainDesc: b.com first in flat, but grouped is always A-Z (a.com then b.com)
        s.group_by_domain = true;
        s.select(vec![1]); // a.com
        s.select_next();
        assert_eq!(s.selected_id, Some(vec![2]));
        s.select_prev();
        assert_eq!(s.selected_id, Some(vec![1]));
    }

    #[test]
    fn set_passcode_validates_blank_short_mismatch_and_settings_close_guard() {
        let mut s = AppState::new(Arc::new(DemoStore::new()));
        s.open_settings();
        assert!(s.show_settings);

        s.passcode_input = TextEdit::new("    ");
        s.passcode_confirm = TextEdit::new("    ");
        s.submit_set_passcode();
        assert_eq!(s.lock_error.as_deref(), Some("Passcode cannot be blank."));

        s.passcode_input = TextEdit::new("123");
        s.passcode_confirm = TextEdit::new("123");
        s.submit_set_passcode();
        assert!(s.lock_error.as_deref().unwrap().contains("at least"));

        s.passcode_input = TextEdit::new("1234");
        s.passcode_confirm = TextEdit::new("5678");
        s.submit_set_passcode();
        assert_eq!(s.lock_error.as_deref(), Some("Passcodes do not match."));
        assert!(s.passcode_confirm.text.is_empty());

        // Closing settings is ignored while a save is already in flight.
        s.verifying = true;
        s.close_settings();
        assert!(s.show_settings);

        s.verifying = false;
        s.close_settings();
        assert!(!s.show_settings);
    }

    #[test]
    fn poll_background_handles_lock_events() {
        let mut s = AppState::new(Arc::new(DemoStore::new()));
        s.locked = true;
        s.biometric_prompting = true;
        s.bg_tx
            .send(BgEvent::LockUnlock(crate::lock::BiometricOutcome::Canceled))
            .unwrap();
        assert!(s.poll_background());
        assert!(s.locked);
        assert!(!s.biometric_prompting);
        assert!(s.lock_error.is_none());

        s.biometric_prompting = true;
        s.bg_tx
            .send(BgEvent::LockUnlock(crate::lock::BiometricOutcome::Failed))
            .unwrap();
        assert!(s.poll_background());
        assert!(s.locked);
        assert!(s.lock_error.is_some());

        s.biometric_prompting = true;
        s.bg_tx
            .send(BgEvent::LockUnlock(crate::lock::BiometricOutcome::Verified))
            .unwrap();
        assert!(s.poll_background());
        assert!(!s.locked);
        assert!(s.lock_error.is_none());

        s.locked = true;
        s.verifying = true;
        s.passcode_input = TextEdit::new("wrong");
        s.bg_tx.send(BgEvent::LockVerify(Ok(false))).unwrap();
        assert!(s.poll_background());
        assert!(s.locked);
        assert!(!s.verifying);
        assert!(s.passcode_input.text.is_empty());
        assert_eq!(s.lock_error.as_deref(), Some("Incorrect passcode."));

        s.verifying = true;
        s.bg_tx.send(BgEvent::LockVerify(Ok(true))).unwrap();
        assert!(s.poll_background());
        assert!(!s.locked);

        s.open_settings();
        s.verifying = true;
        s.bg_tx.send(BgEvent::LockSave(Ok(()))).unwrap();
        assert!(s.poll_background());
        assert!(!s.locked);
        assert!(s.show_settings);
        assert!(s.lock_enabled);
        assert_eq!(
            s.toast.as_ref().map(|t| (t.kind, t.message.as_str())),
            Some((BannerKind::Success, "Passcode saved."))
        );
    }

    #[test]
    fn windows_hello_toggle_and_disabled_lock_behavior() {
        let mut s = AppState::new(Arc::new(DemoStore::new()));
        assert!(s.windows_hello_enabled);

        s.verifying = true;
        s.toggle_windows_hello();
        assert!(s.windows_hello_enabled);

        s.verifying = false;
        s.toggle_windows_hello();
        assert!(!s.windows_hello_enabled);

        // Background persistence of LockHelloSaved updates state and reverts on error.
        s.lock_enabled = true;
        s.verifying = true;
        s.bg_tx.send(BgEvent::LockHelloSaved(Ok(true))).unwrap();
        assert!(s.poll_background());
        assert!(!s.verifying);
        assert!(s.windows_hello_enabled);
        assert_eq!(
            s.toast.as_ref().map(|t| (t.kind, t.message.as_str())),
            Some((BannerKind::Success, "Windows Hello unlock enabled."))
        );

        s.verifying = true;
        s.windows_hello_enabled = false;
        s.bg_tx
            .send(BgEvent::LockHelloSaved(Err("cred write failed".into())))
            .unwrap();
        assert!(s.poll_background());
        assert!(s.windows_hello_enabled);
        assert_eq!(
            s.toast.as_ref().map(|t| (t.kind, t.message.as_str())),
            Some((BannerKind::Error, "cred write failed"))
        );

        s.windows_hello_enabled = false;
        s.biometric = BiometricStatus::Available;
        s.lock_now();
        assert!(s.locked);
        assert_eq!(s.biometric, BiometricStatus::Unavailable);

        // Even if biometric capability is marked Available, disabled preference
        // prevents prompting.
        s.biometric = BiometricStatus::Available;
        s.maybe_prompt_biometric();
        assert!(!s.biometric_prompting);
    }

    #[test]
    fn poll_background_handles_lock_remove() {
        let mut s = AppState::new(Arc::new(DemoStore::new()));
        s.lock_enabled = true;
        s.open_settings();
        s.biometric = BiometricStatus::Available;

        // Empty passcode fails immediately on UI thread.
        s.submit_remove_passcode();
        assert_eq!(
            s.lock_error.as_deref(),
            Some("Enter your current passcode.")
        );
        assert!(!s.verifying);

        // Wrong passcode clears input and keeps lock enabled.
        s.verifying = true;
        s.passcode_input = TextEdit::new("wrong");
        s.bg_tx.send(BgEvent::LockRemove(Ok(false))).unwrap();
        assert!(s.poll_background());
        assert!(!s.verifying);
        assert!(s.lock_enabled);
        assert!(s.passcode_input.text.is_empty());
        assert_eq!(s.lock_error.as_deref(), Some("Incorrect passcode."));

        // Error keeps lock enabled with the error message.
        s.verifying = true;
        s.bg_tx
            .send(BgEvent::LockRemove(Err("delete failed".into())))
            .unwrap();
        assert!(s.poll_background());
        assert!(!s.verifying);
        assert!(s.lock_enabled);
        assert_eq!(s.lock_error.as_deref(), Some("delete failed"));

        // Matching passcode removes lock and stays in Settings with toast.
        s.verifying = true;
        s.bg_tx.send(BgEvent::LockRemove(Ok(true))).unwrap();
        assert!(s.poll_background());
        assert!(!s.verifying);
        assert!(!s.lock_enabled);
        assert!(!s.locked);
        assert!(s.show_settings);
        assert_eq!(s.biometric, BiometricStatus::Unavailable);
        assert_eq!(
            s.toast.as_ref().map(|t| (t.kind, t.message.as_str())),
            Some((BannerKind::Success, "Passcode removed."))
        );
    }
}
