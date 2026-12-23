//! GitHub Releases update checker and Windows self-updater.
//!
//! Releases ship a single Inno Setup installer (`PasskeyVault-<version>-Setup.exe`).
//! Self-update downloads that installer, drops a relaunch flag, and re-runs it
//! silently; the installer relaunches the app afterwards.

use std::path::PathBuf;

pub const GITHUB_REPO: &str = "boydovid/passkey-vault";
pub const ASSET_SETUP_PREFIX: &str = "PasskeyVault-";
pub const ASSET_SETUP_SUFFIX: &str = "-Setup.exe";

const MAX_METADATA_BYTES: usize = 2 * 1024 * 1024;
const MAX_SETUP_BYTES: usize = 128 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateInfo {
    pub tag: String,
    pub setup_url: String,
    pub notes: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateCheckOutcome {
    UpToDate(String),
    Available(UpdateInfo),
}

/// Parses a `vMAJOR.MINOR.PATCH` or `MAJOR.MINOR.PATCH` tag into `(major, minor, patch)`.
pub fn parse_semver(tag: &str) -> Option<(u64, u64, u64)> {
    let clean = tag.trim().trim_start_matches(['v', 'V']);
    let mut parts = clean.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch_raw = parts.next()?;
    let patch_digits = patch_raw.split(['-', '+']).next()?;
    let patch = patch_digits.parse::<u64>().ok()?;
    Some((major, minor, patch))
}

/// Returns `true` when `latest_tag` is strictly newer than `current`.
pub fn is_newer_version(current: &str, latest_tag: &str) -> bool {
    match (parse_semver(current), parse_semver(latest_tag)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

/// Parses a GitHub `/releases/latest` JSON payload into [`UpdateInfo`].
pub fn parse_release_json(json: &str) -> Result<UpdateInfo, String> {
    let tag = extract_top_string(json, "tag_name")
        .ok_or_else(|| "Release metadata is missing 'tag_name'.".to_string())?;
    let notes = extract_top_string(json, "body").unwrap_or_default();

    let assets_slice = extract_top_array(json, "assets")
        .ok_or_else(|| "Release metadata is missing 'assets'.".to_string())?;

    let mut setup_url: Option<String> = None;

    for obj in iter_json_objects(assets_slice) {
        let Some(name) = extract_top_string(obj, "name") else {
            continue;
        };
        let Some(url) = extract_top_string(obj, "browser_download_url") else {
            continue;
        };
        if !url.starts_with("https://") {
            continue;
        }
        if name.starts_with(ASSET_SETUP_PREFIX) && name.ends_with(ASSET_SETUP_SUFFIX) {
            setup_url = Some(url);
            break;
        }
    }

    let setup_url = setup_url.ok_or_else(|| {
        format!(
            "Latest release ({tag}) does not include a '{ASSET_SETUP_PREFIX}<version>{ASSET_SETUP_SUFFIX}' installer."
        )
    })?;

    Ok(UpdateInfo {
        tag,
        setup_url,
        notes,
    })
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn parse_json_string(bytes: &[u8], start: usize) -> Option<(String, usize)> {
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut i = start + 1;
    let mut out = String::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Some((out, i + 1));
        }
        if b == b'\\' {
            i += 1;
            let esc = *bytes.get(i)?;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000C}'),
                b'u' => {
                    let hex_str = std::str::from_utf8(bytes.get(i + 1..i + 5)?).ok()?;
                    let code = u32::from_str_radix(hex_str, 16).ok()?;
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                    }
                    i += 4;
                }
                other => out.push(other as char),
            }
            i += 1;
            continue;
        }
        let ch = std::str::from_utf8(&bytes[i..])
            .ok()?
            .chars()
            .next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    None
}

fn skip_json_value(bytes: &[u8], start: usize) -> Option<usize> {
    let i = skip_ws(bytes, start);
    let b = *bytes.get(i)?;
    match b {
        b'"' => parse_json_string(bytes, i).map(|(_, next)| next),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut idx = i;
            while idx < bytes.len() {
                match bytes[idx] {
                    b'"' => {
                        let (_, next) = parse_json_string(bytes, idx)?;
                        idx = next;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            return Some(idx + 1);
                        }
                    }
                    _ => {}
                }
                idx += 1;
            }
            None
        }
        _ => {
            let mut idx = i;
            while idx < bytes.len()
                && !matches!(bytes[idx], b',' | b'}' | b']')
                && !bytes[idx].is_ascii_whitespace()
            {
                idx += 1;
            }
            Some(idx)
        }
    }
}

fn find_top_field(json: &str, target_key: &str) -> Option<usize> {
    let bytes = json.as_bytes();
    let mut i = skip_ws(bytes, 0);
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    loop {
        i = skip_ws(bytes, i);
        if i >= bytes.len() || bytes[i] == b'}' {
            return None;
        }
        if bytes[i] == b',' {
            i += 1;
            continue;
        }
        let (key, after_key) = parse_json_string(bytes, i)?;
        let colon = skip_ws(bytes, after_key);
        if bytes.get(colon) != Some(&b':') {
            return None;
        }
        let val_start = skip_ws(bytes, colon + 1);
        if key == target_key {
            return Some(val_start);
        }
        i = skip_json_value(bytes, val_start)?;
    }
}

fn extract_top_string(json: &str, target_key: &str) -> Option<String> {
    let val_start = find_top_field(json, target_key)?;
    parse_json_string(json.as_bytes(), val_start).map(|(s, _)| s)
}

fn extract_top_array<'a>(json: &'a str, target_key: &str) -> Option<&'a str> {
    let val_start = find_top_field(json, target_key)?;
    let bytes = json.as_bytes();
    if bytes.get(val_start) != Some(&b'[') {
        return None;
    }
    let end = skip_json_value(bytes, val_start)?;
    json.get(val_start..end)
}

fn iter_json_objects(array_json: &str) -> Vec<&str> {
    let bytes = array_json.as_bytes();
    let mut out = Vec::new();
    let mut i = skip_ws(bytes, 0);
    if bytes.get(i) != Some(&b'[') {
        return out;
    }
    i += 1;
    loop {
        i = skip_ws(bytes, i);
        if i >= bytes.len() || bytes[i] == b']' {
            break;
        }
        if bytes[i] == b',' {
            i += 1;
            continue;
        }
        if bytes[i] == b'{'
            && let Some(end) = skip_json_value(bytes, i)
            && let Some(slice) = array_json.get(i..end)
        {
            out.push(slice);
            i = end;
            continue;
        }
        let Some(next) = skip_json_value(bytes, i) else {
            break;
        };
        i = next;
    }
    out
}

/// Removes leftover `.old` / `.new` update staging files from a previous self-update.
pub fn cleanup_old_binary() {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::fs::remove_file(suffixed_path(&exe, ".old"));
        let _ = std::fs::remove_file(suffixed_path(&exe, ".new"));
    }
}

fn suffixed_path(base: &std::path::Path, suffix: &str) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Queries GitHub Releases for the latest release of [`GITHUB_REPO`].
pub fn check_for_updates(current_version: &str) -> Result<UpdateCheckOutcome, String> {
    let url = format!("https://api.github.com/repos/{GITHUB_REPO}/releases/latest");
    let body = http_get_bytes(&url, MAX_METADATA_BYTES, true)?;
    let json =
        String::from_utf8(body).map_err(|_| "GitHub API returned invalid UTF-8.".to_string())?;
    let info = parse_release_json(&json)?;
    if is_newer_version(current_version, &info.tag) {
        Ok(UpdateCheckOutcome::Available(info))
    } else {
        Ok(UpdateCheckOutcome::UpToDate(current_version.to_string()))
    }
}

/// Path of the relaunch flag consumed by the installer's `[Run]` entry
/// (see `installer/windows.iss`). Must match the script exactly.
fn relaunch_flag_path() -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or_else(|| "LOCALAPPDATA is not set; cannot stage the self-update.".to_string())?;
    Ok(base.join("Passkey Vault").join("relaunch.flag"))
}

/// Downloads the release installer, drops the relaunch flag, and runs it
/// silently with `/VERYSILENT`.
///
/// The caller is expected to exit the process once this returns `Ok` (the
/// update modal's background poll does so); the installer replaces the app
/// and then relaunches it using the flag written here.
pub fn download_setup_and_install(info: &UpdateInfo) -> Result<(), String> {
    let setup_bytes = http_get_bytes(&info.setup_url, MAX_SETUP_BYTES, false)?;

    let setup_path = std::env::temp_dir().join(format!(
        "passkey-vault-setup-{}-{}.exe",
        info.tag.trim_start_matches(['v', 'V']),
        std::process::id()
    ));
    std::fs::write(&setup_path, &setup_bytes)
        .map_err(|e| format!("Could not stage the installer in temp: {e}"))?;

    let flag = relaunch_flag_path()?;
    if let Some(dir) = flag.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("Could not create the app-data folder: {e}"))?;
    }
    std::fs::write(&flag, b"1")
        .map_err(|e| format!("Could not write the relaunch flag: {e}"))?;

    std::process::Command::new(&setup_path)
        .args(["/VERYSILENT", "/NORESTART"])
        .spawn()
        .map_err(|e| {
            let _ = std::fs::remove_file(&setup_path);
            let _ = std::fs::remove_file(&flag);
            format!("Could not start the installer: {e}")
        })?;

    Ok(())
}

#[cfg(target_os = "windows")]
fn http_get_bytes(url: &str, max_bytes: usize, github_api: bool) -> Result<Vec<u8>, String> {
    winhttp::get_bytes(url, max_bytes, github_api)
}

#[cfg(not(target_os = "windows"))]
fn http_get_bytes(_url: &str, _max_bytes: usize, _github_api: bool) -> Result<Vec<u8>, String> {
    Err("Self-update over WinHTTP is only supported on Windows.".to_string())
}

#[cfg(target_os = "windows")]
mod winhttp {
    use std::ffi::c_void;
    use std::ptr;

    type Hinternet = *mut c_void;

    const WINHTTP_ACCESS_TYPE_DEFAULT_PROXY: u32 = 0;
    const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
    const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
    const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
    const WINHTTP_ADDREQ_FLAG_ADD: u32 = 0x2000_0000;

    #[link(name = "winhttp")]
    unsafe extern "system" {
        fn WinHttpOpen(
            psz_agent_w: *const u16,
            dw_access_type: u32,
            psz_proxy_w: *const u16,
            psz_proxy_bypass_w: *const u16,
            dw_flags: u32,
        ) -> Hinternet;
        fn WinHttpConnect(
            h_session: Hinternet,
            pswz_server_name: *const u16,
            n_server_port: u16,
            dw_reserved: u32,
        ) -> Hinternet;
        fn WinHttpOpenRequest(
            h_connect: Hinternet,
            pwsz_verb: *const u16,
            pwsz_object_name: *const u16,
            pwsz_version: *const u16,
            pwsz_referrer: *const u16,
            ppwsz_accept_types: *const *const u16,
            dw_flags: u32,
        ) -> Hinternet;
        fn WinHttpAddRequestHeaders(
            h_request: Hinternet,
            lpsz_headers: *const u16,
            dw_headers_length: u32,
            dw_modifiers: u32,
        ) -> i32;
        fn WinHttpSendRequest(
            h_request: Hinternet,
            lpsz_headers: *const u16,
            dw_headers_length: u32,
            lp_optional: *mut c_void,
            dw_optional_length: u32,
            dw_total_length: u32,
            dw_context: usize,
        ) -> i32;
        fn WinHttpReceiveResponse(h_request: Hinternet, lp_reserved: *mut c_void) -> i32;
        fn WinHttpQueryHeaders(
            h_request: Hinternet,
            dw_info_level: u32,
            pwsz_name: *const u16,
            lp_buffer: *mut c_void,
            lpdw_buffer_length: *mut u32,
            lpdw_index: *mut u32,
        ) -> i32;
        fn WinHttpQueryDataAvailable(
            h_request: Hinternet,
            lpdw_number_of_bytes_available: *mut u32,
        ) -> i32;
        fn WinHttpReadData(
            h_request: Hinternet,
            lp_buffer: *mut c_void,
            dw_number_of_bytes_to_read: u32,
            lpdw_number_of_bytes_read: *mut u32,
        ) -> i32;
        fn WinHttpCloseHandle(h_internet: Hinternet) -> i32;
    }

    struct HandleGuard(Hinternet);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn parse_https_url(url: &str) -> Result<(&str, u16, &str), String> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| "Only HTTPS URLs are permitted for updates.".to_string())?;
        let (host_port, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (host, port) = match host_port.rsplit_once(':') {
            Some((h, p)) => (
                h,
                p.parse::<u16>()
                    .map_err(|_| "Invalid port in update URL.".to_string())?,
            ),
            None => (host_port, 443),
        };
        if host.is_empty() {
            return Err("Empty host in update URL.".to_string());
        }
        Ok((host, port, path))
    }

    pub fn get_bytes(url: &str, max_bytes: usize, github_api: bool) -> Result<Vec<u8>, String> {
        let (host, port, path) = parse_https_url(url)?;

        let agent = wide(&format!("passkey-vault/{}", env!("CARGO_PKG_VERSION")));
        let session = unsafe {
            WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                ptr::null(),
                ptr::null(),
                0,
            )
        };
        if session.is_null() {
            return Err("Could not initialize WinHTTP session.".to_string());
        }
        let _session_guard = HandleGuard(session);

        let host_w = wide(host);
        let connect = unsafe { WinHttpConnect(session, host_w.as_ptr(), port, 0) };
        if connect.is_null() {
            return Err(format!("Could not connect to {host}."));
        }
        let _connect_guard = HandleGuard(connect);

        let verb_w = wide("GET");
        let path_w = wide(path);
        let request = unsafe {
            WinHttpOpenRequest(
                connect,
                verb_w.as_ptr(),
                path_w.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        };
        if request.is_null() {
            return Err("Could not open HTTPS request.".to_string());
        }
        let _request_guard = HandleGuard(request);

        if github_api {
            let hdrs = wide("Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2022-11-28\r\n");
            unsafe {
                WinHttpAddRequestHeaders(
                    request,
                    hdrs.as_ptr(),
                    u32::MAX,
                    WINHTTP_ADDREQ_FLAG_ADD,
                );
            }
        }

        if unsafe {
            WinHttpSendRequest(request, ptr::null(), 0, ptr::null_mut(), 0, 0, 0)
        } == 0
        {
            return Err("Network error while contacting GitHub.".to_string());
        }

        if unsafe { WinHttpReceiveResponse(request, ptr::null_mut()) } == 0 {
            return Err("Did not receive a response from GitHub.".to_string());
        }

        let mut status: u32 = 0;
        let mut status_len: u32 = std::mem::size_of::<u32>() as u32;
        if unsafe {
            WinHttpQueryHeaders(
                request,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                ptr::null(),
                (&mut status as *mut u32).cast::<c_void>(),
                &mut status_len,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err("Could not read HTTP status code.".to_string());
        }

        if status == 404 {
            return Err("No published releases found on GitHub yet.".to_string());
        }
        if !(200..300).contains(&status) {
            return Err(format!("GitHub returned HTTP {status}."));
        }

        let mut out = Vec::new();
        loop {
            let mut avail: u32 = 0;
            if unsafe { WinHttpQueryDataAvailable(request, &mut avail) } == 0 {
                return Err("Error while reading download stream.".to_string());
            }
            if avail == 0 {
                break;
            }
            if out.len().saturating_add(avail as usize) > max_bytes {
                return Err("Downloaded payload exceeded safety size limit.".to_string());
            }
            let start = out.len();
            out.resize(start + avail as usize, 0);
            let mut read: u32 = 0;
            if unsafe {
                WinHttpReadData(
                    request,
                    out[start..].as_mut_ptr().cast::<c_void>(),
                    avail,
                    &mut read,
                )
            } == 0
            {
                return Err("Error while reading response bytes.".to_string());
            }
            out.truncate(start + read as usize);
        }

        Ok(out)
    }

    #[cfg(test)]
    mod tests {
        use super::parse_https_url;

        #[test]
        fn parse_https_url_validates_scheme_host_port_and_path() {
            assert_eq!(
                parse_https_url("https://api.github.com/repos/a/b"),
                Ok(("api.github.com", 443, "/repos/a/b"))
            );
            assert_eq!(
                parse_https_url("https://example.com:8443"),
                Ok(("example.com", 8443, "/"))
            );
            assert!(parse_https_url("http://example.com/a").is_err());
            assert!(parse_https_url("https:///a").is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_and_comparison_work() {
        assert_eq!(parse_semver("v0.1.0"), Some((0, 1, 0)));
        assert_eq!(parse_semver("1.2.3-beta.1"), Some((1, 2, 3)));
        assert!(is_newer_version("0.1.0", "v0.1.1"));
        assert!(is_newer_version("0.1.0", "v0.2.0"));
        assert!(!is_newer_version("0.2.0", "v0.2.0"));
        assert!(!is_newer_version("0.2.0", "v0.1.9"));
    }

    #[test]
    fn parse_release_json_extracts_setup_url_and_rejects_insecure_or_incomplete() {
        let sample = r#"{
            "tag_name": "v1.1.0",
            "html_url": "https://github.com/boydovid/passkey-vault/releases/tag/v1.1.0",
            "body": "Fixed bugs\nand added \"updates\".",
            "assets": [
                {
                    "name": "PasskeyVault-1.1.0-Setup.exe",
                    "browser_download_url": "https://github.com/boydovid/passkey-vault/releases/download/v1.1.0/PasskeyVault-1.1.0-Setup.exe"
                }
            ]
        }"#;

        let info = parse_release_json(sample).unwrap();
        assert_eq!(info.tag, "v1.1.0");
        assert!(info.notes.contains("\"updates\""));
        assert!(info.setup_url.ends_with("/PasskeyVault-1.1.0-Setup.exe"));

        let insecure = sample.replace("https://github.com/boydovid/passkey-vault/releases/download", "http://github.com/boydovid/passkey-vault/releases/download");
        assert!(parse_release_json(&insecure).is_err());

        let no_installer = r#"{
            "tag_name": "v1.1.0",
            "assets": [{ "name": "passkey-vault.exe", "browser_download_url": "https://example.com/a.exe" }]
        }"#;
        assert!(parse_release_json(no_installer).is_err());
    }
}
