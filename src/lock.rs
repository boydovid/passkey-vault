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
use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, ERROR_NOT_FOUND};
use windows::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CredDeleteW, CredFree, CredReadW, CredWriteW,
    CREDENTIALW,
};
use windows::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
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

/// Stored lock configuration in Credential Manager.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockConfig {
    pub hash: String,
    pub windows_hello: bool,
}

/// Encode `hash` and `windows_hello` preference for Credential Manager storage.
pub fn encode_lock_config(hash: &str, windows_hello: bool) -> String {
    format!("hello={}\n{hash}", if windows_hello { "1" } else { "0" })
}

/// Decode a stored Credential Manager blob, defaulting legacy bare Argon2 PHC
/// strings to `windows_hello = true`.
pub fn decode_lock_config(raw: &str) -> LockConfig {
    if let Some(rest) = raw.strip_prefix("hello=1\n") {
        LockConfig {
            hash: rest.trim().to_string(),
            windows_hello: true,
        }
    } else if let Some(rest) = raw.strip_prefix("hello=0\n") {
        LockConfig {
            hash: rest.trim().to_string(),
            windows_hello: false,
        }
    } else {
        LockConfig {
            hash: raw.trim().to_string(),
            windows_hello: true,
        }
    }
}

/// Read the stored lock configuration from Credential Manager, if present.
pub fn read_lock_config() -> Option<LockConfig> {
    read_stored_hash().map(|raw| decode_lock_config(&raw))
}

/// Hash `pass` with Argon2 (random salt from BCryptGenRandom) and return the
/// PHC string.
pub fn hash_passcode(pass: &str) -> Result<String, String> {
    if pass.trim().is_empty() {
        return Err("Passcode cannot be empty.".to_string());
    }
    let salt = random_salt_string()?;
    Argon2::default()
        .hash_password(pass.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("Could not hash passcode: {e}"))
}

/// Verify `pass` against a stored Argon2 PHC string.
pub fn verify_passcode_hash(pass: &str, stored_hash: &str) -> Result<bool, String> {
    let parsed =
        PasswordHash::new(stored_hash).map_err(|e| format!("Stored passcode is corrupt: {e}"))?;
    Ok(Argon2::default()
        .verify_password(pass.as_bytes(), &parsed)
        .is_ok())
}

/// Hash `pass` with Argon2 (random salt from BCryptGenRandom) and store the
/// encoded `LockConfig` in Credential Manager. Returns an error string on failure.
pub fn save_passcode(pass: &str, windows_hello: bool) -> Result<(), String> {
    let hash = hash_passcode(pass)?;
    let encoded = encode_lock_config(&hash, windows_hello);
    write_stored_hash(&encoded)
}

/// Verify `pass` against the stored hash. `Ok(true)`/`Ok(false)` for a
/// mismatch, `Err` when nothing is stored or the stored value is corrupt.
pub fn verify_passcode(pass: &str) -> Result<bool, String> {
    let cfg = read_lock_config().ok_or("No passcode is set.")?;
    verify_passcode_hash(pass, &cfg.hash)
}

fn random_salt_string() -> Result<SaltString, String> {
    let mut buf = [0u8; 16];
    let status = unsafe { BCryptGenRandom(None, &mut buf, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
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

const RPC_S_CALLPENDING: windows::core::HRESULT =
    windows::core::HRESULT(0x8001_0115_u32 as i32);

/// Wait for `op` to finish, pumping COM messages the whole time. Without the
/// pump the completion callback can never marshal back to this thread and the
/// call would deadlock. `CoWaitForMultipleHandles` rejects an empty handle
/// list, so a never-signaled event stands in for "nothing to wait on".
fn wait_async<T: windows::core::RuntimeType>(op: &IAsyncOperation<T>) -> Result<T, Error> {
    let event = unsafe { CreateEventW(None, false, false, windows::core::PCWSTR::null()) }?;
    let result = loop {
        if op.Status()? == AsyncStatus::Started {
            let flags = (COWAIT_DISPATCH_CALLS | COWAIT_DISPATCH_WINDOW_MESSAGES).0 as u32;
            if let Err(err) = unsafe { CoWaitForMultipleHandles(flags, 50, &[event]) } {
                if err.code() != RPC_S_CALLPENDING {
                    break Err(err);
                }
            }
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
        Ok(result) if result == UserConsentVerificationResult::Canceled => {
            BiometricOutcome::Canceled
        }
        Ok(_) => BiometricOutcome::Failed,
        Err(err) if err.code() == ERROR_CANCELLED.to_hresult() => BiometricOutcome::Canceled,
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

/// Delete the stored passcode from Credential Manager. Treats `ERROR_NOT_FOUND`
/// as success so removing an already-absent passcode is idempotent.
pub fn remove_passcode() -> Result<(), String> {
    let target = windows::core::HSTRING::from(CRED_TARGET);
    match unsafe { CredDeleteW(&target, CRED_TYPE_GENERIC, None) } {
        Ok(()) => Ok(()),
        Err(err) if err.code() == ERROR_NOT_FOUND.to_hresult() => Ok(()),
        Err(err) => Err(format!(
            "Could not remove the passcode from Credential Manager (HRESULT {:#X}).",
            err.code().0 as u32
        )),
    }
}

/// Verify `pass` against the stored hash; if it matches, delete the stored
/// passcode from Credential Manager. Returns `Ok(false)` on a mismatch.
pub fn verify_and_remove_passcode(pass: &str) -> Result<bool, String> {
    if !verify_passcode(pass)? {
        return Ok(false);
    }
    remove_passcode()?;
    Ok(true)
}

/// Verify `pass` and remove the stored passcode on a plain worker thread;
/// delivers `LockRemove`.
pub fn start_verify_and_remove_passcode(
    tx: mpsc::Sender<BgEvent>,
    waker: Waker,
    pass: String,
) {
    let tx = tx.clone();
    std::thread::spawn(move || {
        let result = verify_and_remove_passcode(&pass);
        let _ = tx.send(BgEvent::LockRemove(result));
        waker();
    });
}

/// Update the stored `windows_hello` preference without changing the passcode.
pub fn update_windows_hello(windows_hello: bool) -> Result<bool, String> {
    let cfg = read_lock_config().ok_or("No passcode is set.")?;
    let encoded = encode_lock_config(&cfg.hash, windows_hello);
    write_stored_hash(&encoded)?;
    Ok(windows_hello)
}

/// Persist the `windows_hello` preference on a plain worker thread; delivers
/// `LockHelloSaved`.
pub fn start_update_windows_hello(
    tx: mpsc::Sender<BgEvent>,
    waker: Waker,
    windows_hello: bool,
) {
    let tx = tx.clone();
    std::thread::spawn(move || {
        let result = update_windows_hello(windows_hello);
        let _ = tx.send(BgEvent::LockHelloSaved(result));
        waker();
    });
}

/// Verify `current` against the stored hash; if it matches, replace it with
/// `new_pass` (preserving `windows_hello`). Returns `Ok(false)` on mismatch.
pub fn verify_and_change_passcode(
    current: &str,
    new_pass: &str,
    windows_hello: bool,
) -> Result<bool, String> {
    if !verify_passcode(current)? {
        return Ok(false);
    }
    save_passcode(new_pass, windows_hello)?;
    Ok(true)
}

/// Verify `current` and save `new_pass` on a plain worker thread; delivers
/// `LockChange`.
pub fn start_verify_and_change_passcode(
    tx: mpsc::Sender<BgEvent>,
    waker: Waker,
    current: String,
    new_pass: String,
    windows_hello: bool,
) {
    let tx = tx.clone();
    std::thread::spawn(move || {
        let result = verify_and_change_passcode(&current, &new_pass, windows_hello);
        let _ = tx.send(BgEvent::LockChange(result));
        waker();
    });
}

/// Hash and store `pass` (and the Windows Hello preference) on a plain worker
/// thread; delivers `LockSave`.
pub fn start_save_passcode(
    tx: mpsc::Sender<BgEvent>,
    waker: Waker,
    pass: String,
    windows_hello: bool,
) {
    let tx = tx.clone();
    std::thread::spawn(move || {
        let result = save_passcode(&pass, windows_hello);
        let _ = tx.send(BgEvent::LockSave(result));
        waker();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passcode_hash_and_verify_round_trip() {
        let hash = hash_passcode("correct-horse-1234").unwrap();
        assert_eq!(verify_passcode_hash("correct-horse-1234", &hash), Ok(true));
        assert_eq!(verify_passcode_hash("wrong-passcode", &hash), Ok(false));
    }

    #[test]
    fn passcode_hash_rejects_empty_and_corrupt_hash() {
        assert!(hash_passcode("").is_err());
        assert!(hash_passcode("   ").is_err());
        assert!(verify_passcode_hash("1234", "not-a-valid-phc-string").is_err());
    }

    #[test]
    fn lock_config_encode_decode_round_trip_and_legacy() {
        let hash = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA";
        let enc_on = encode_lock_config(hash, true);
        assert_eq!(
            decode_lock_config(&enc_on),
            LockConfig {
                hash: hash.to_string(),
                windows_hello: true,
            }
        );

        let enc_off = encode_lock_config(hash, false);
        assert_eq!(
            decode_lock_config(&enc_off),
            LockConfig {
                hash: hash.to_string(),
                windows_hello: false,
            }
        );

        assert_eq!(
            decode_lock_config(hash),
            LockConfig {
                hash: hash.to_string(),
                windows_hello: true,
            }
        );
    }
}