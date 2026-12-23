//! GitHub Releases update checker, SHA-256 verifier, and Windows self-updater.

use std::path::PathBuf;

pub const GITHUB_REPO: &str = "boydovid/passkey-vault";
pub const ASSET_EXE_NAME: &str = "passkey-vault.exe";
pub const ASSET_CHECKSUMS_NAME: &str = "SHA256SUMS.txt";

const MAX_METADATA_BYTES: usize = 2 * 1024 * 1024;
const MAX_EXE_BYTES: usize = 128 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateInfo {
    pub tag: String,
    pub exe_url: String,
    pub checksums_url: String,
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

/// Computes the lowercase hex SHA-256 digest (FIPS 180-4) of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() + 8) % 64 != 0 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(out, "{word:08x}");
    }
    out
}

/// Extracts the 64-character lowercase SHA-256 hex digest for `asset_name` from `SHA256SUMS.txt`.
pub fn parse_sha256sums(content: &str, asset_name: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let file = parts.next()?.trim_start_matches('*');
        if file == asset_name
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Parses a GitHub `/releases/latest` JSON payload into [`UpdateInfo`].
pub fn parse_release_json(json: &str) -> Result<UpdateInfo, String> {
    let tag = extract_top_string(json, "tag_name")
        .ok_or_else(|| "Release metadata is missing 'tag_name'.".to_string())?;
    let notes = extract_top_string(json, "body").unwrap_or_default();

    let assets_slice = extract_top_array(json, "assets")
        .ok_or_else(|| "Release metadata is missing 'assets'.".to_string())?;

    let mut exe_url: Option<String> = None;
    let mut checksums_url: Option<String> = None;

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
        if name == ASSET_EXE_NAME {
            exe_url = Some(url);
        } else if name == ASSET_CHECKSUMS_NAME {
            checksums_url = Some(url);
        }
    }

    let exe_url = exe_url.ok_or_else(|| {
        format!("Latest release ({tag}) does not include '{ASSET_EXE_NAME}'.")
    })?;
    let checksums_url = checksums_url.ok_or_else(|| {
        format!("Latest release ({tag}) does not include '{ASSET_CHECKSUMS_NAME}'.")
    })?;

    Ok(UpdateInfo {
        tag,
        exe_url,
        checksums_url,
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

/// Downloads the release `.exe` and `SHA256SUMS.txt`, verifies SHA-256, swaps binaries, and relaunches.
pub fn download_verify_and_install(info: &UpdateInfo) -> Result<(), String> {
    let checksum_bytes = http_get_bytes(&info.checksums_url, MAX_METADATA_BYTES, false)?;
    let checksum_text = String::from_utf8(checksum_bytes)
        .map_err(|_| "SHA256SUMS.txt is not valid UTF-8.".to_string())?;
    let expected_hash = parse_sha256sums(&checksum_text, ASSET_EXE_NAME)
        .ok_or_else(|| format!("Checksum for '{ASSET_EXE_NAME}' not found in SHA256SUMS.txt."))?;

    let exe_bytes = http_get_bytes(&info.exe_url, MAX_EXE_BYTES, false)?;
    let actual_hash = sha256_hex(&exe_bytes);
    if actual_hash != expected_hash {
        return Err(format!(
            "SHA-256 verification failed (expected {expected_hash}, got {actual_hash}). Update aborted."
        ));
    }

    let current_exe = std::env::current_exe()
        .map_err(|e| format!("Could not locate current executable: {e}"))?;
    swap_binary_files(&current_exe, &exe_bytes)?;

    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::Command::new(&current_exe)
        .args(&args)
        .spawn()
        .map_err(|e| format!("Update installed, but relaunch failed: {e}"))?;

    Ok(())
}

fn swap_binary_files(current_exe: &std::path::Path, new_bytes: &[u8]) -> Result<(), String> {
    let new_path = suffixed_path(current_exe, ".new");
    let old_path = suffixed_path(current_exe, ".old");

    std::fs::write(&new_path, new_bytes)
        .map_err(|e| format!("Could not write staged update: {e}"))?;
    let _ = std::fs::remove_file(&old_path);

    if let Err(e) = std::fs::rename(current_exe, &old_path) {
        let _ = std::fs::remove_file(&new_path);
        return Err(format!("Could not prepare current executable for swap: {e}"));
    }

    if let Err(e) = std::fs::rename(&new_path, current_exe) {
        let _ = std::fs::rename(&old_path, current_exe);
        let _ = std::fs::remove_file(&new_path);
        return Err(format!("Could not install new executable: {e}"));
    }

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
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn parse_sha256sums_extracts_matching_asset_digest() {
        let txt = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  other.exe\n\
                   ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789 *passkey-vault.exe\n";
        assert_eq!(
            parse_sha256sums(txt, "passkey-vault.exe").as_deref(),
            Some("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
        );
        assert_eq!(parse_sha256sums("badhash passkey-vault.exe", "passkey-vault.exe"), None);
    }

    #[test]
    fn parse_release_json_extracts_urls_and_rejects_insecure_or_incomplete() {
        let sample = r#"{
            "tag_name": "v0.2.0",
            "html_url": "https://github.com/boydovid/passkey-vault/releases/tag/v0.2.0",
            "body": "Fixed bugs\nand added \"updates\".",
            "assets": [
                {
                    "name": "passkey-vault.exe",
                    "browser_download_url": "https://github.com/boydovid/passkey-vault/releases/download/v0.2.0/passkey-vault.exe"
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": "https://github.com/boydovid/passkey-vault/releases/download/v0.2.0/SHA256SUMS.txt"
                }
            ]
        }"#;

        let info = parse_release_json(sample).unwrap();
        assert_eq!(info.tag, "v0.2.0");
        assert!(info.notes.contains("\"updates\""));
        assert!(info.exe_url.ends_with("/passkey-vault.exe"));
        assert!(info.checksums_url.ends_with("/SHA256SUMS.txt"));

        let insecure = sample.replace("https://github.com/boydovid/passkey-vault/releases/download", "http://github.com/boydovid/passkey-vault/releases/download");
        assert!(parse_release_json(&insecure).is_err());

        let missing_sums = r#"{
            "tag_name": "v0.2.0",
            "html_url": "https://github.com/boydovid/passkey-vault/releases/tag/v0.2.0",
            "assets": [{ "name": "passkey-vault.exe", "browser_download_url": "https://example.com/a.exe" }]
        }"#;
        assert!(parse_release_json(missing_sums).is_err());
    }

    #[test]
    fn swap_binary_files_replaces_and_preserves_old() {
        let dir = std::env::temp_dir().join(format!("passkey_vault_swap_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("passkey-vault.exe");
        std::fs::write(&exe, b"old-binary").unwrap();

        swap_binary_files(&exe, b"new-binary").unwrap();

        assert_eq!(std::fs::read(&exe).unwrap(), b"new-binary");
        assert_eq!(
            std::fs::read(suffixed_path(&exe, ".old")).unwrap(),
            b"old-binary"
        );
        assert!(!suffixed_path(&exe, ".new").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
