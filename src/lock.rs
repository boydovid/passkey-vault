//! Optional app lock: Windows Hello biometric unlock with a passcode fallback.
//!
//! The passcode is stored as an Argon2 PHC string in the Windows Credential
//! Manager (target `PasskeyVault.Lock.v1`). Biometric unlock goes through the
//! WinRT `UserConsentVerifier`, which must run on an STA thread that pumps
//! COM messages while the async operation is in flight — hence the dedicated
//! worker threads here.

use std::sync::mpsc;

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use rune::Waker;
use windows::core::Error;
use windows::Security::Credentials::UI::{
    UserConsentVerifier, UserConsentVerificationResult, UserConsentVerifierAvailability,
};
use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED};
use windows::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CredFree, CredReadW, CredWriteW, CREDENTIALW,
};
use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPTGENRANDOM_FLAGS};
use windows::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COWAIT_DISPATCH_CALLS, COWAIT_DISPATCH_WINDOW_MESSAGES,
    CoInitializeEx, CoUninitialize, CoWaitForMultipleHandles,
};
use windows::Win32::System::Threading::CreateEventW;
use windows_future::{AsyncStatus, IAsyncOperation};

use crate::state::BgEvent;

/// Credential Manager target name holding the hashed passcode.
const CRED_TARGET: &str = "PasskeyVault.Lock.v1";
/// Prompt text shown in the Windows Hello consent dialog.
const CONSENT_MESSAGE: &str = "Unlock Passkey Vault";
/// Minimum passcode length accepted by the set-passcode flow.
pub const MIN_PASSCODE_LEN: usize = 4;

/// What the lock screen can do about biometrics, resolved on a worker thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BiometricStatus {
    /// Windows Hello consent verification is available on this device.
    Available,
    /// No biometric device / not configured / disabled by policy.
    Unavailable,
}

/// Outcome of a biometric unlock request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BiometricOutcome {
    /// User verified successfully.
    Verified,
    /// User cancelled the consent prompt.
    Canceled,
    /// Prompt failed or the device could not verify (busy, retries exhausted…).
    Failed,
}

// ---------------------------------------------------------------------------
// Passcode storage (Credential Manager + Argon2)
// ---------------------------------------------------------------------------

/// True when a passcode has been stored for this app.
pub fn passcode_set() -> bool {
    read_stored_hash().is_some()
}

/// Hash `pass` with Argon2 (random salt from BCryptGenRandom) and store the
/// PHC string in the Credential Manager. Returns an error string on failure.
pub fn save_passcode(pass: &str) -> Result<(), String> {
    if pass.trim().is_empty() {
        return Err("Passcode cannot be empty.".to_string());
    }
    let salt = random_salt_string()?;
    let hash = Argon2::default()
        .hash_password(pass.as_bytes(), &salt)
        .map_err(|e| format!("Could not hash passcode: {e}"))?
        .to_string();
    write_stored_hash(&hash)
}

/// Verify `pass` against the stored hash. `Ok(true)`/`Ok(false)` for a
/// mismatch, `Err` when nothing is stored or the stored value is corrupt.
pub fn verify_passcode(pass: &str) -> Result<bool, String> {
    let stored = read_stored_hash().ok_or("No passcode is set.")?;
    let parsed =
        PasswordHash::new(&stored).map_err(|e| format!("Stored passcode is corrupt: {e}"))?;
    Ok(Argon2::default()
        .verify_password(pass.as_bytes(), &parsed)
        .is_ok())
}

fn random_salt_string() -> Result<SaltString, String> {
    let mut buf = [0u8; 16];
    let status = unsafe { BCryptGenRandom(None, &mut buf, BCRYPTGENRANDOM_FLAGS(0)) };
    if !status.is_ok() {
        return Err(format!(
            "Could not generate a salt (BCryptGenRandom HRESULT {:#X}).",
            status.0 as u32
        ));
    }
    SaltString::encode_b64(&buf).map_err(|e| format!("Could not encode salt: {e}"))
}

fn write_stored_hash(hash: &str) -> Result<(), String> {
    let mut blob: Vec<u8> = hash.as_bytes().to_vec();
    let target = windows::core::HSTRING::from(CRED_TARGET);
    let mut cred = CREDENTIALW::default();
    cred.Type = CRED_TYPE_GENERIC;
    cred.TargetName = windows::core::PWSTR(target.as_ptr() as *mut u16);
    cred.CredentialBlobSize = blob.len() as u32;
    cred.CredentialBlob = blob.as_mut_ptr();
    cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
    let result = unsafe { CredWriteW(&cred, 0u32) };
    if let Err(err) = result {
        return Err(format!(
            "Could not store the passcode in Credential Manager (HRESULT {:#X}).",
            err.code().0 as u32
        ));
    }
    Ok(())
}

fn read_stored_hash() -> Option<String> {
    let target = windows::core::HSTRING::from(CRED_TARGET);
    let mut cred: *mut CREDENTIALW = std::ptr::null_mut();
    let result = unsafe { CredReadW(&target, CRED_TYPE_GENERIC, None, &mut cred) };
    if result.is_err() || cred.is_null() {
        return None;
    }
    let stored = unsafe {
        let c = &*cred;
        let bytes = std::slice::from_raw_parts(
            c.CredentialBlob as *const u8,
            c.CredentialBlobSize as usize,
        );
        String::from_utf8(bytes.to_vec()).ok()
    };
    unsafe { CredFree(cred.cast::<core::ffi::c_void>()) };
    stored
}

// ---------------------------------------------------------------------------
// Background workers
// ---------------------------------------------------------------------------

/// Run `work` on a dedicated STA thread. The Windows Hello consent prompt is
/// marshalled back to this thread, so COM must be initialised here and the
/// message pump below must run while the async operation is in flight.
fn spawn_sta_worker<F>(work: F)
where
    F: FnOnce() + Send + 'static,
{
    std::thread::spawn(move || {
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        work();
        if hr.is_ok() {
            unsafe { CoUninitialize() };
        }
    });
}

/// Wait for `op` to finish, pumping COM messages the whole time. Without the
/// pump the completion callback can never marshal back to this thread and the
/// call would deadlock. `CoWaitForMultipleHandles` rejects an empty handle
/// list, so a never-signaled event stands in for "nothing to wait on".
fn wait_async<T: windows::core::RuntimeType>(op: &IAsyncOperation<T>) -> Result<T, Error> {
    let event = unsafe { CreateEventW(None, false, false, windows::core::PCWSTR::null()) }?;
    let result = loop {
        if op.Status()? == AsyncStatus::Started {
            let flags = (COWAIT_DISPATCH_CALLS | COWAIT_DISPATCH_WINDOW_MESSAGES).0 as u32;
            unsafe { CoWaitForMultipleHandles(flags, 50, &[event])? };
        } else {
            break op.GetResults();
        }
    };
    unsafe {
        let _ = CloseHandle(event);
    }
    result
}

fn check_biometric_available() -> Result<bool, Error> {
    let op = UserConsentVerifier::CheckAvailabilityAsync()?;
    Ok(wait_async(&op)? == UserConsentVerifierAvailability::Available)
}

fn request_biometric_unlock() -> BiometricOutcome {
    let message = windows::core::HSTRING::from(CONSENT_MESSAGE);
    let op = match UserConsentVerifier::RequestVerificationAsync(&message) {
        Ok(op) => op,
        Err(_) => return BiometricOutcome::Failed,
    };
    match wait_async(&op) {
        Ok(result) if result == UserConsentVerificationResult::Verified => {
            BiometricOutcome::Verified
        }
        Ok(_) => BiometricOutcome::Failed,
        Err(err) if err.code().0 as u32 == ERROR_CANCELLED.0 => BiometricOutcome::Canceled,
        Err(_) => BiometricOutcome::Failed,
    }
}

// ---------------------------------------------------------------------------
// Public entry points (all results arrive as BgEvent on the app's bg channel)
// ---------------------------------------------------------------------------

/// Resolve whether Windows Hello unlock is usable on this device.
pub fn start_lock_check(tx: mpsc::Sender<BgEvent>, waker: Waker) {
    let tx = tx.clone();
    spawn_sta_worker(move || {
        let status = match check_biometric_available() {
            Ok(true) => BiometricStatus::Available,
            _ => BiometricStatus::Unavailable,
        };
        let _ = tx.send(BgEvent::LockInfo(status));
        waker();
    });
}

/// Show the Windows Hello consent prompt; delivers `LockUnlock` when done.
pub fn start_biometric_unlock(tx: mpsc::Sender<BgEvent>, waker: Waker) {
    let tx = tx.clone();
    spawn_sta_worker(move || {
        let outcome = request_biometric_unlock();
        let _ = tx.send(BgEvent::LockUnlock(outcome));
        waker();
    });
}

/// Verify `pass` against the stored hash on a plain worker thread (no COM
/// needed); delivers `LockVerify`.
pub fn start_verify_passcode(tx: mpsc::Sender<BgEvent>, waker: Waker, pass: String) {
    let tx = tx.clone();
    std::thread::spawn(move || {
        let result = verify_passcode(&pass);
        let _ = tx.send(BgEvent::LockVerify(result));
        waker();
    });
}

/// Hash and store `pass` on a plain worker thread; delivers `LockSave`.
pub fn start_save_passcode(tx: mpsc::Sender<BgEvent>, waker: Waker, pass: String) {
    let tx = tx.clone();
    std::thread::spawn(move || {
        let result = save_passcode(&pass);
        let _ = tx.send(BgEvent::LockSave(result));
        waker();
    });
}