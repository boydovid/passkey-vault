//! Passkey data model, encoding helpers, Win32 Windows Hello backend, and opt-in demo store.

use std::sync::Mutex;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Passkey {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub backed_up: bool,
    pub removable: bool,
}

impl Passkey {
    /// Human-friendly account label, preferring username over display name.
    pub fn account_label(&self) -> &str {
        if !self.user_name.is_empty() {
            &self.user_name
        } else if !self.user_display_name.is_empty() {
            &self.user_display_name
        } else {
            "Unnamed account"
        }
    }

    pub fn rp_label(&self) -> &str {
        if !self.rp_name.is_empty() {
            &self.rp_name
        } else if !self.rp_id.is_empty() {
            &self.rp_id
        } else {
            "Unknown service"
        }
    }
}

pub trait PasskeyStore: Send + Sync {
    fn list(&self) -> Result<Vec<Passkey>, String>;
    fn delete(&self, credential_id: &[u8]) -> Result<(), String>;
    fn is_demo(&self) -> bool;
}

/// Encodes bytes as unpadded Base64URL (RFC 4648 §5).
pub fn encode_base64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        out.push(TABLE[b0 >> 2] as char);
        out.push(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((b1 & 0x0F) << 2) | (b2 >> 6)] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[b2 & 0x3F] as char);
        }
    }
    out
}

/// Encodes bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Returns a 1-2 character uppercase monogram for a relying party domain.
pub fn domain_monogram(rp_id: &str) -> String {
    let trimmed = rp_id.trim().trim_start_matches("www.");
    let first = trimmed.chars().find(|c| c.is_ascii_alphanumeric());
    first
        .map(|c| c.to_ascii_uppercase().to_string())
        .unwrap_or_else(|| "?".to_string())
}

pub fn build_site_url(rp_id: &str) -> Option<String> {
    let trimmed = rp_id.trim();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
        || trimmed.contains('/')
        || trimmed.contains(':')
    {
        return None;
    }
    Some(format!("https://{trimmed}"))
}

/// Returns `(url, is_direct_passkey_settings)` for `rp_id`, mapping popular
/// providers directly to their passkey/security management page.
pub fn manage_passkey_url(rp_id: &str) -> Option<(String, bool)> {
    let normalized = rp_id.trim().to_ascii_lowercase();
    let domain = normalized.strip_prefix("www.").unwrap_or(&normalized);
    let direct = match domain {
        "github.com" => Some("https://github.com/settings/security"),
        "accounts.google.com" | "google.com" => {
            Some("https://myaccount.google.com/signinoptions/passkeys")
        }
        "login.microsoftonline.com" | "login.live.com" | "microsoft.com" => {
            Some("https://account.microsoft.com/security")
        }
        "apple.com" | "idmsa.apple.com" | "appleid.apple.com" => {
            Some("https://account.apple.com/account/manage")
        }
        "amazon.com" => Some("https://www.amazon.com/a/settings/approval"),
        "discord.com" => Some("https://discord.com/settings/account"),
        "1password.com" => Some("https://my.1password.com/profile"),
        "dashboard.stripe.com" | "stripe.com" => {
            Some("https://dashboard.stripe.com/settings/user")
        }
        "dash.cloudflare.com" | "cloudflare.com" => {
            Some("https://dash.cloudflare.com/profile/authentication")
        }
        "paypal.com" => Some("https://www.paypal.com/myaccount/security/"),
        "dropbox.com" => Some("https://www.dropbox.com/account/security"),
        "linkedin.com" => Some("https://www.linkedin.com/mypreferences/d/categories/sign-in-and-security"),
        "x.com" | "twitter.com" => Some("https://x.com/settings/security"),
        "npmjs.com" => Some("https://www.npmjs.com/settings/tfa"),
        "ebay.com" => Some("https://accountsettings.ebay.com/uas"),
        "shopify.com" => Some("https://accounts.shopify.com/security"),
        _ => None,
    };
    if let Some(url) = direct {
        return Some((url.to_string(), true));
    }
    build_site_url(rp_id).map(|u| (u, false))
}

#[cfg(target_os = "windows")]
fn shell_open(target: &str) -> Result<(), String> {
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            hwnd: *mut core::ffi::c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }
    let op: Vec<u16> = "open\0".encode_utf16().collect();
    let file: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
    let res = unsafe {
        ShellExecuteW(
            core::ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            1, // SW_SHOWNORMAL
        )
    };
    if res <= 32 {
        return Err(format!("Could not open '{target}' (code {res})."));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn open_https_url(url: &str) -> Result<(), String> {
    if !url.starts_with("https://") {
        return Err("Only HTTPS URLs can be opened.".to_string());
    }
    shell_open(url)
}

#[cfg(target_os = "windows")]
pub fn open_windows_settings(uri: &str) -> Result<(), String> {
    if !uri.starts_with("ms-settings:")
        || uri.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("Invalid Windows Settings URI.".to_string());
    }
    shell_open(uri)
}

#[cfg(not(target_os = "windows"))]
pub fn open_https_url(_url: &str) -> Result<(), String> {
    Err("Opening URLs is only supported on Windows.".to_string())
}

#[cfg(not(target_os = "windows"))]
pub fn open_windows_settings(_uri: &str) -> Result<(), String> {
    Err("Windows Settings links are only supported on Windows.".to_string())
}

/// Opt-in demo store used only when `--demo` is passed on the CLI.
pub struct DemoStore {
    items: Mutex<Vec<Passkey>>,
    delay: Duration,
}

impl DemoStore {
    pub fn new() -> Self {
        Self::with_delay(Duration::ZERO)
    }

    pub fn with_delay(delay: Duration) -> Self {
        Self {
            items: Mutex::new(sample_passkeys()),
            delay,
        }
    }
}

impl PasskeyStore for DemoStore {
    fn list(&self) -> Result<Vec<Passkey>, String> {
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        let guard = self.items.lock().map_err(|_| "Demo store lock poisoned".to_string())?;
        Ok(guard.clone())
    }

    fn delete(&self, credential_id: &[u8]) -> Result<(), String> {
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        let mut guard = self.items.lock().map_err(|_| "Demo store lock poisoned".to_string())?;
        let before = guard.len();
        guard.retain(|p| p.credential_id.as_slice() != credential_id);
        if guard.len() == before {
            return Err("Passkey not found in demo store".to_string());
        }
        Ok(())
    }

    fn is_demo(&self) -> bool {
        true
    }
}

fn sample_passkeys() -> Vec<Passkey> {
    vec![
        Passkey {
            credential_id: vec![0x4f, 0x9a, 0x18, 0xc3, 0x77, 0x2b, 0x01, 0x8e, 0xd4, 0x55, 0x6a, 0x90, 0x11, 0xfe, 0x3b, 0xc1],
            rp_id: "github.com".into(),
            rp_name: "GitHub".into(),
            user_handle: vec![0x9b, 0x21, 0x04, 0x88, 0x4a, 0x0e, 0x8a, 0x12],
            user_name: "octocat@example.com".into(),
            user_display_name: "The Octocat".into(),
            backed_up: true,
            removable: true,
        },
        Passkey {
            credential_id: vec![0xa1, 0x02, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x10],
            rp_id: "github.com".into(),
            rp_name: "GitHub".into(),
            user_handle: vec![0x12, 0x34, 0x56, 0x78],
            user_name: "work-admin@acme-corp.example".into(),
            user_display_name: "ACME Release Bot".into(),
            backed_up: false,
            removable: false,
        },
        Passkey {
            credential_id: vec![0x19, 0x82, 0x73, 0x64, 0x55, 0x46, 0x37, 0x28, 0x91, 0x02, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45],
            rp_id: "login.microsoftonline.com".into(),
            rp_name: "Microsoft Entra ID".into(),
            user_handle: vec![0x7c, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77],
            user_name: "alex.rivera@contoso-enterprise.onmicrosoft.com".into(),
            user_display_name: "Alex Rivera (Engineering)".into(),
            backed_up: true,
            removable: true,
        },
        Passkey {
            credential_id: vec![0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10],
            rp_id: "accounts.google.com".into(),
            rp_name: "Google".into(),
            user_handle: vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06],
            user_name: "alex.rivera@gmail.com".into(),
            user_display_name: "Alex Rivera".into(),
            backed_up: true,
            removable: true,
        },
        Passkey {
            credential_id: vec![0x5e, 0x4d, 0x3c, 0x2b, 0x1a, 0x0f, 0x9e, 0x8d, 0x7c, 0x6b, 0x5a, 0x49, 0x38, 0x27, 0x16, 0x05],
            rp_id: "dashboard.stripe.com".into(),
            rp_name: "Stripe".into(),
            user_handle: vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
            user_name: "finance@acme-corp.example".into(),
            user_display_name: "ACME Finance".into(),
            backed_up: false,
            removable: true,
        },
        Passkey {
            credential_id: vec![0x22, 0x44, 0x66, 0x88, 0xaa, 0xcc, 0xee, 0x00, 0x11, 0x33, 0x55, 0x77, 0x99, 0xbb, 0xdd, 0xff],
            rp_id: "1password.com".into(),
            rp_name: "1Password".into(),
            user_handle: vec![0x55, 0xaa, 0x55, 0xaa],
            user_name: "alex@rivera.dev".into(),
            user_display_name: "Alex".into(),
            backed_up: true,
            removable: true,
        },
    ]
}

#[cfg(target_os = "windows")]
mod win {
    use super::Passkey;
    use std::ffi::c_void;
    use std::ptr;

    type Hresult = i32;
    type Hmodule = *mut c_void;
    type Farproc = *const c_void;

    const S_OK: Hresult = 0;
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
    // NTE_NOT_FOUND (0x80090011) is returned when no platform credentials exist.
    const NTE_NOT_FOUND: Hresult = -2146893807;
    const WEBAUTHN_GET_CREDENTIALS_OPTIONS_VERSION_1: u32 = 1;
    // Defensive upper bound to prevent runaway allocation from malformed FFI counts.
    const MAX_FFI_CREDENTIAL_COUNT: usize = 10_000;
    const MAX_FFI_BYTES: usize = 64 * 1024;
    const MAX_FFI_WSTR_LEN: usize = 4096;

    #[repr(C)]
    struct WebAuthnGetCredentialsOptions {
        dw_version: u32,
        pwsz_rp_id: *const u16,
        b_browser_in_private_mode: i32,
    }

    #[repr(C)]
    struct WebAuthnRpEntityInformation {
        dw_version: u32,
        pwsz_id: *const u16,
        pwsz_name: *const u16,
        pwsz_icon: *const u16,
    }

    #[repr(C)]
    struct WebAuthnUserEntityInformation {
        dw_version: u32,
        cb_id: u32,
        pb_id: *const u8,
        pwsz_name: *const u16,
        pwsz_icon: *const u16,
        pwsz_display_name: *const u16,
    }

    #[repr(C)]
    struct WebAuthnCredentialDetails {
        dw_version: u32,
        cb_credential_id: u32,
        pb_credential_id: *const u8,
        p_rp_information: *const WebAuthnRpEntityInformation,
        p_user_information: *const WebAuthnUserEntityInformation,
        b_removable: i32,
        b_backed_up: i32,
    }

    #[repr(C)]
    struct WebAuthnCredentialDetailsList {
        c_credential_details: u32,
        pp_credential_details: *const *const WebAuthnCredentialDetails,
    }

    type FnGetPlatformCredentialList = unsafe extern "system" fn(
        *const WebAuthnGetCredentialsOptions,
        *mut *mut WebAuthnCredentialDetailsList,
    ) -> Hresult;

    type FnFreePlatformCredentialList =
        unsafe extern "system" fn(*mut WebAuthnCredentialDetailsList);

    type FnDeletePlatformCredential =
        unsafe extern "system" fn(u32, *const u8) -> Hresult;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(
            lp_lib_file_name: *const u16,
            h_file: *mut c_void,
            dw_flags: u32,
        ) -> Hmodule;
        fn FreeLibrary(h_lib_module: Hmodule) -> i32;
        fn GetProcAddress(h_module: Hmodule, lp_proc_name: *const u8) -> Farproc;
    }

    struct DllHandle(Hmodule);
    impl Drop for DllHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    FreeLibrary(self.0);
                }
            }
        }
    }

    struct CredentialListGuard {
        list: *mut WebAuthnCredentialDetailsList,
        free_fn: FnFreePlatformCredentialList,
    }

    impl Drop for CredentialListGuard {
        fn drop(&mut self) {
            if !self.list.is_null() {
                unsafe {
                    (self.free_fn)(self.list);
                }
            }
        }
    }

    fn load_webauthn() -> Result<DllHandle, String> {
        let name: Vec<u16> = "webauthn.dll\0".encode_utf16().collect();
        // Restrict lookup to System32 to prevent DLL search-order hijacking.
        let handle =
            unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if handle.is_null() {
            return Err("Could not load webauthn.dll from System32.".to_string());
        }
        Ok(DllHandle(handle))
    }

    unsafe fn get_proc<T>(dll: &DllHandle, symbol: &[u8]) -> Result<T, String> {
        let ptr = unsafe { GetProcAddress(dll.0, symbol.as_ptr()) };
        if ptr.is_null() {
            let name = String::from_utf8_lossy(symbol).trim_end_matches('\0').to_string();
            return Err(format!(
                "Windows WebAuthn API '{name}' is not available on this Windows version."
            ));
        }
        Ok(unsafe { std::mem::transmute_copy(&ptr) })
    }

    unsafe fn read_wide_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while len < MAX_FFI_WSTR_LEN {
            if unsafe { *ptr.add(len) } == 0 {
                break;
            }
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        String::from_utf16_lossy(slice)
    }

    unsafe fn read_bytes(ptr: *const u8, len: u32) -> Result<Vec<u8>, String> {
        let n = len as usize;
        if n == 0 {
            return Ok(Vec::new());
        }
        if ptr.is_null() {
            return Err("Win32 WebAuthn returned a null byte buffer.".to_string());
        }
        if n > MAX_FFI_BYTES {
            return Err("Win32 WebAuthn returned an oversized byte buffer.".to_string());
        }
        Ok(unsafe { std::slice::from_raw_parts(ptr, n) }.to_vec())
    }

    pub struct WindowsHelloStore;

    impl WindowsHelloStore {
        pub fn new() -> Self {
            Self
        }
    }

    impl super::PasskeyStore for WindowsHelloStore {
        fn list(&self) -> Result<Vec<Passkey>, String> {
            let dll = load_webauthn()?;
            let get_list: FnGetPlatformCredentialList =
                unsafe { get_proc(&dll, b"WebAuthNGetPlatformCredentialList\0")? };
            let free_list: FnFreePlatformCredentialList =
                unsafe { get_proc(&dll, b"WebAuthNFreePlatformCredentialList\0")? };

            let options = WebAuthnGetCredentialsOptions {
                dw_version: WEBAUTHN_GET_CREDENTIALS_OPTIONS_VERSION_1,
                pwsz_rp_id: ptr::null(),
                b_browser_in_private_mode: 0,
            };

            let mut list_ptr: *mut WebAuthnCredentialDetailsList = ptr::null_mut();
            let hr = unsafe { get_list(&options, &mut list_ptr) };

            if hr == NTE_NOT_FOUND {
                return Ok(Vec::new());
            }
            if hr != S_OK {
                return Err(format!(
                    "Windows Hello returned error 0x{:08X} while listing passkeys.",
                    hr as u32
                ));
            }
            if list_ptr.is_null() {
                return Ok(Vec::new());
            }

            let _guard = CredentialListGuard {
                list: list_ptr,
                free_fn: free_list,
            };

            let list = unsafe { &*list_ptr };
            let count = (list.c_credential_details as usize).min(MAX_FFI_CREDENTIAL_COUNT);
            if count == 0 || list.pp_credential_details.is_null() {
                return Ok(Vec::new());
            }

            let ptrs = unsafe { std::slice::from_raw_parts(list.pp_credential_details, count) };
            let mut out = Vec::with_capacity(count);

            for &detail_ptr in ptrs {
                if detail_ptr.is_null() {
                    continue;
                }
                // Read fields via raw pointers so V1 structs (without b_backed_up) never form
                // a Rust reference over out-of-bounds or uninitialized trailing memory.
                let dw_version = unsafe { ptr::addr_of!((*detail_ptr).dw_version).read() };
                let cb_credential_id =
                    unsafe { ptr::addr_of!((*detail_ptr).cb_credential_id).read() };
                let pb_credential_id =
                    unsafe { ptr::addr_of!((*detail_ptr).pb_credential_id).read() };
                let p_rp_information =
                    unsafe { ptr::addr_of!((*detail_ptr).p_rp_information).read() };
                let p_user_information =
                    unsafe { ptr::addr_of!((*detail_ptr).p_user_information).read() };
                let b_removable = unsafe { ptr::addr_of!((*detail_ptr).b_removable).read() };

                let credential_id = unsafe { read_bytes(pb_credential_id, cb_credential_id)? };

                let (rp_id, rp_name) = if !p_rp_information.is_null() {
                    let rp = unsafe { &*p_rp_information };
                    unsafe {
                        (
                            read_wide_string(rp.pwsz_id),
                            read_wide_string(rp.pwsz_name),
                        )
                    }
                } else {
                    (String::new(), String::new())
                };

                let (user_handle, user_name, user_display_name) =
                    if !p_user_information.is_null() {
                        let user = unsafe { &*p_user_information };
                        let handle = unsafe { read_bytes(user.pb_id, user.cb_id)? };
                        unsafe {
                            (
                                handle,
                                read_wide_string(user.pwsz_name),
                                read_wide_string(user.pwsz_display_name),
                            )
                        }
                    } else {
                        (Vec::new(), String::new(), String::new())
                    };

                // bBackedUp was introduced in WEBAUTHN_CREDENTIAL_DETAILS_VERSION_2.
                let backed_up = if dw_version >= 2 {
                    unsafe { ptr::addr_of!((*detail_ptr).b_backed_up).read() != 0 }
                } else {
                    false
                };
                let removable = b_removable != 0;

                out.push(Passkey {
                    credential_id,
                    rp_id,
                    rp_name,
                    user_handle,
                    user_name,
                    user_display_name,
                    backed_up,
                    removable,
                });
            }

            Ok(out)
        }

        fn delete(&self, credential_id: &[u8]) -> Result<(), String> {
            if credential_id.is_empty() {
                return Err("Cannot delete an empty credential ID.".to_string());
            }
            let len = u32::try_from(credential_id.len())
                .map_err(|_| "Credential ID exceeds maximum length.".to_string())?;
            let dll = load_webauthn()?;
            let delete_fn: FnDeletePlatformCredential =
                unsafe { get_proc(&dll, b"WebAuthNDeletePlatformCredential\0")? };

            let hr = unsafe { delete_fn(len, credential_id.as_ptr()) };
            if hr != S_OK {
                return Err(format!(
                    "Windows Hello could not delete passkey (0x{:08X}).",
                    hr as u32
                ));
            }
            Ok(())
        }

        fn is_demo(&self) -> bool {
            false
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn read_wide_string_handles_null_normal_and_unterminated() {
            assert_eq!(unsafe { read_wide_string(ptr::null()) }, "");

            let hello: Vec<u16> = "hello\0".encode_utf16().collect();
            assert_eq!(unsafe { read_wide_string(hello.as_ptr()) }, "hello");

            let unterminated = vec![b'A' as u16; MAX_FFI_WSTR_LEN + 32];
            let s = unsafe { read_wide_string(unterminated.as_ptr()) };
            assert_eq!(s.len(), MAX_FFI_WSTR_LEN);
        }

        #[test]
        fn read_bytes_validates_null_and_bounds() {
            assert_eq!(unsafe { read_bytes(ptr::null(), 0) }, Ok(Vec::new()));
            assert!(unsafe { read_bytes(ptr::null(), 4) }.is_err());

            let data = [1u8, 2, 3, 4];
            assert_eq!(
                unsafe { read_bytes(data.as_ptr(), 4) },
                Ok(vec![1, 2, 3, 4])
            );
            assert!(unsafe { read_bytes(data.as_ptr(), (MAX_FFI_BYTES + 1) as u32) }.is_err());
        }
    }
}

#[cfg(target_os = "windows")]
pub use win::WindowsHelloStore;

#[cfg(not(target_os = "windows"))]
pub struct WindowsHelloStore;

#[cfg(not(target_os = "windows"))]
impl WindowsHelloStore {
    pub fn new() -> Self {
        Self
    }
}

#[cfg(not(target_os = "windows"))]
impl PasskeyStore for WindowsHelloStore {
    fn list(&self) -> Result<Vec<Passkey>, String> {
        Err("Windows Hello passkey enumeration is only supported on Windows.".to_string())
    }
    fn delete(&self, _credential_id: &[u8]) -> Result<(), String> {
        Err("Windows Hello passkey deletion is only supported on Windows.".to_string())
    }
    fn is_demo(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::{build_site_url, encode_base64url, manage_passkey_url};

    #[test]
    fn base64url_handles_all_padding_lengths_and_url_safe_chars() {
        assert_eq!(encode_base64url(b""), "");
        assert_eq!(encode_base64url(b"f"), "Zg");
        assert_eq!(encode_base64url(b"fo"), "Zm8");
        assert_eq!(encode_base64url(b"foo"), "Zm9v");
        assert_eq!(encode_base64url(&[0xfb, 0xff, 0xfe]), "-__-");
    }

    #[test]
    fn build_site_url_validates_rp_id() {
        assert_eq!(
            build_site_url("github.com"),
            Some("https://github.com".to_string())
        );
        assert_eq!(build_site_url("bad/path"), None);
        assert_eq!(build_site_url(""), None);
    }

    #[test]
    fn manage_passkey_url_maps_known_providers_and_falls_back() {
        assert_eq!(
            manage_passkey_url("github.com"),
            Some(("https://github.com/settings/security".to_string(), true))
        );
        assert_eq!(
            manage_passkey_url("accounts.google.com"),
            Some((
                "https://myaccount.google.com/signinoptions/passkeys".to_string(),
                true
            ))
        );
        assert_eq!(
            manage_passkey_url("example.org"),
            Some(("https://example.org".to_string(), false))
        );
        assert_eq!(manage_passkey_url(""), None);
    }
}
