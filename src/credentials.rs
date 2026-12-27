//! Credential discovery from the desktop app's local state.
//!
//! The Windows client writes a Sentry scope file under %APPDATA%, which
//! holds the value used to derive the AES wrapping key (`device_id`) plus the
//! account index that names the library folder (`_user.id`). Newer builds no
//! longer always put `device_id` there, so a bounded scan of the other small
//! JSON files under the app's %APPDATA% folder runs as a fallback.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::core::{Error, Result};

/// Folder the desktop app writes under %APPDATA% (must match the client).
const APP_DIR_NAME: &str = "Ridibooks";

/// Values pulled out of the desktop app's local state.
#[derive(Clone, Debug, Default)]
pub struct Credentials {
    pub device_id: Option<String>,
    pub user_idx: Option<String>,
}

impl Credentials {
    pub fn is_complete(&self) -> bool {
        self.device_id.is_some() && self.user_idx.is_some()
    }

    fn merge(&mut self, other: Credentials) {
        if self.device_id.is_none() {
            self.device_id = other.device_id;
        }
        if self.user_idx.is_none() {
            self.user_idx = other.user_idx;
        }
    }
}

/// `%APPDATA%\<app>\sentry\scope_v2.json`.
pub fn scope_path() -> Result<PathBuf> {
    let appdata = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .ok_or(Error::NoAppData)?;
    Ok(appdata
        .join(APP_DIR_NAME)
        .join("sentry")
        .join("scope_v2.json"))
}

/// Read whatever credentials the local app install exposes.
///
/// Order: remembered settings → the Sentry scope file → a bounded scan of the
/// app's own data folder. A missing file is not an error; the GUI falls back to
/// manual entry.
pub fn load() -> Credentials {
    let mut credentials = cache_path()
        .map(|path| read_cache(&path))
        .unwrap_or_default();
    if credentials.is_complete() {
        return credentials;
    }

    if let Ok(path) = scope_path() {
        if let Ok(text) = fs::read_to_string(&path) {
            credentials.merge(parse(&text));
            if credentials.is_complete() {
                return credentials;
            }
        }
    }

    if let Some(dir) = app_dir() {
        for path in candidate_files(&dir) {
            credentials.merge(scan_file(&path));
            if credentials.is_complete() {
                break;
            }
        }
    }
    credentials
}

/// `%APPDATA%\ilk\settings.json` — credentials remembered between runs.
pub fn cache_path() -> Option<PathBuf> {
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from)?;
    Some(appdata.join("ilk").join("settings.json"))
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct Stored {
    device_id: Option<String>,
    user_idx: Option<String>,
}

fn read_cache(path: &Path) -> Credentials {
    let Ok(text) = fs::read_to_string(path) else {
        return Credentials::default();
    };
    let stored: Stored = serde_json::from_str(&text).unwrap_or_default();
    Credentials {
        device_id: stored.device_id.filter(|value| is_uuid(value)),
        user_idx: stored.user_idx.filter(|value| {
            let trimmed = value.trim();
            !trimmed.is_empty()
                && trimmed.len() <= 12
                && trimmed.bytes().all(|byte| byte.is_ascii_digit())
        }),
    }
}

/// Persist credentials so later launches survive breadcrumb rotation.
pub fn remember(credentials: &Credentials) {
    let Some(path) = cache_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let stored = Stored {
        device_id: credentials.device_id.clone(),
        user_idx: credentials.user_idx.clone(),
    };
    if let Ok(json) = serde_json::to_string_pretty(&stored) {
        let _ = fs::write(path, json);
    }
}

/// Pull credentials out of one file of the app's profile. Handles both text
/// (JSON, logs) and binary caches by scanning the raw bytes lossily.
fn scan_file(path: &Path) -> Credentials {
    const MAX_SCAN_BYTES: u64 = 2 * 1024 * 1024;
    let Ok(metadata) = fs::metadata(path) else {
        return Credentials::default();
    };
    if metadata.len() == 0 || metadata.len() > MAX_SCAN_BYTES {
        return Credentials::default();
    }
    let Ok(bytes) = fs::read(path) else {
        return Credentials::default();
    };
    if bytes.len() as u64 > MAX_SCAN_BYTES {
        return Credentials::default();
    }
    let text = String::from_utf8_lossy(&bytes);

    let mut credentials = Credentials::default();
    if let Ok(value) = serde_json::from_str::<Value>(&text) {
        walk_for_keys(&value, &mut credentials, 0);
    }
    if credentials.device_id.is_none() {
        credentials.device_id = find_query_device_id(&text)
            .or_else(|| find_json_string(&text, "device_id").filter(|value| is_uuid(value)));
    }
    if credentials.user_idx.is_none() {
        credentials.user_idx = find_user_idx(&text);
    }
    credentials
}

/// `%APPDATA%\<app>`, when it exists.
fn app_dir() -> Option<PathBuf> {
    let appdata = std::env::var_os("APPDATA").map(PathBuf::from)?;
    let dir = appdata.join(APP_DIR_NAME);
    dir.is_dir().then_some(dir)
}

/// Small files at most three levels deep, scope file first, then logs and JSON.
fn candidate_files(root: &Path) -> Vec<PathBuf> {
    const MAX_FILES: usize = 200;
    const MAX_BYTES: u64 = 2 * 1024 * 1024;

    let mut found = Vec::new();
    let mut queue = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = queue.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_symlink() {
                continue;
            }
            if path.is_dir() {
                if depth < 3 {
                    queue.push((path, depth + 1));
                }
                continue;
            }
            let size = entry.metadata().map(|meta| meta.len()).unwrap_or(u64::MAX);
            if size > 0 && size <= MAX_BYTES {
                found.push(path);
            }
            if found.len() >= MAX_FILES {
                return found;
            }
        }
    }
    found.sort_by_key(|path| {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if name == "scope_v2.json" {
            0
        } else if name.ends_with(".log") {
            1
        } else if name.ends_with(".json") {
            2
        } else {
            3
        }
    });
    found
}

/// Tolerant parser: prefer real JSON, fall back to scanning the raw text.
pub fn parse(text: &str) -> Credentials {
    let mut credentials = Credentials::default();
    if let Ok(value) = serde_json::from_str::<Value>(text) {
        walk_for_keys(&value, &mut credentials, 0);
    }
    if !credentials.is_complete() {
        credentials.merge(scan_text(text));
    }
    credentials
}

/// Strict RFC 4122 shape check; the profile also contains staging/session ids
/// that must not be mistaken for the device id.
fn is_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// The device id as it appears in recorded HTTP queries, e.g. Sentry
/// breadcrumbs holding `?device_id=<uuid>&platform=desktop`.
fn find_query_device_id(text: &str) -> Option<String> {
    const PATTERNS: [&str; 2] = ["device_id=", "device_id%3d"];
    let lowered: Vec<u8> = text.bytes().map(|byte| byte.to_ascii_lowercase()).collect();

    for pattern in PATTERNS {
        let needle = pattern.as_bytes();
        let mut from = 0usize;
        while let Some(offset) = find_bytes(&lowered[from..], needle) {
            let start = from + offset + needle.len();
            let end = start + 36;
            if end <= text.len() {
                if let Some(candidate) = text.get(start..end) {
                    if is_uuid(candidate) {
                        return Some(candidate.to_string());
                    }
                }
            }
            from = start;
        }
    }
    None
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Deep search for `device_id` and `_user.id`, including Sentry's habit of
/// storing context blobs as stringified JSON.
fn walk_for_keys(value: &Value, out: &mut Credentials, depth: usize) {
    if depth > 8 || out.is_complete() {
        return;
    }
    match value {
        Value::Object(map) => {
            if out.device_id.is_none() {
                if let Some(Value::String(device_id)) = map.get("device_id") {
                    if is_uuid(device_id) {
                        out.device_id = Some(device_id.clone());
                    }
                }
            }
            if out.user_idx.is_none() {
                if let Some(idx) = map.get("_user").and_then(|user| user.get("id")) {
                    if let Some(idx) = value_to_id(idx) {
                        out.user_idx = Some(idx);
                    }
                }
            }
            for child in map.values() {
                walk_for_keys(child, out, depth + 1);
            }
        }
        Value::Array(items) => {
            for item in items {
                walk_for_keys(item, out, depth + 1);
            }
        }
        Value::String(text) => {
            let trimmed = text.trim();
            if (trimmed.starts_with('{') || trimmed.starts_with('[')) && trimmed.len() < 512 * 1024
            {
                if let Ok(nested) = serde_json::from_str::<Value>(trimmed) {
                    walk_for_keys(&nested, out, depth + 1);
                }
            }
        }
        _ => {}
    }
}

fn value_to_id(value: &Value) -> Option<String> {
    match value {
        Value::Number(number) => Some(number.to_string()),
        Value::String(text) => {
            let trimmed = text.trim();
            if !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit()) {
                Some(trimmed.to_string())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Last-resort textual scan for files that are not strict JSON.
fn scan_text(text: &str) -> Credentials {
    let device_id = find_json_string(text, "device_id")
        .filter(|value| is_uuid(value))
        .or_else(|| find_query_device_id(text));
    Credentials {
        device_id,
        user_idx: find_user_idx(text),
    }
}

/// Account index from a `_user` object or a recorded `uid=` query parameter.
fn find_user_idx(text: &str) -> Option<String> {
    if let Some(anchor) = text.find("\"_user\"") {
        let tail = &text[anchor..];
        if let Some(id_at) = tail.find("\"id\"") {
            let rest = &tail[id_at + 4..];
            let digits: String = rest
                .chars()
                .skip_while(|c| !c.is_ascii_digit() && *c != '"')
                .skip_while(|c| *c == '"' || c.is_whitespace() || *c == ':')
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if !digits.is_empty() && digits.len() <= 12 {
                return Some(digits);
            }
        }
    }
    find_query_user_idx(text)
}

/// `uid=<digits>` inside a recorded URL, e.g. `?uid=4242&sid=…`.
fn find_query_user_idx(text: &str) -> Option<String> {
    let lowered: Vec<u8> = text.bytes().map(|byte| byte.to_ascii_lowercase()).collect();
    let needle = b"uid=";
    let mut from = 0usize;
    while let Some(offset) = find_bytes(&lowered[from..], needle) {
        let start = from + offset;
        // Reject lookalikes such as `guid=` or `uuid=`.
        let boundary = start == 0 || !lowered[start - 1].is_ascii_alphanumeric();
        let digits_start = start + needle.len();
        let digits: String = text
            .get(digits_start..)
            .unwrap_or_default()
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if boundary && !digits.is_empty() && digits.len() <= 12 {
            return Some(digits);
        }
        from = digits_start;
    }
    None
}

fn find_json_string(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut from = 0usize;
    while let Some(at) = text[from..].find(&needle) {
        let after = &text[from + at + needle.len()..];
        let mut chars = after.char_indices().peekable();
        // Skip separators up to the opening quote.
        while let Some((_, ch)) = chars.peek() {
            if *ch == '"' {
                break;
            }
            if !(*ch == ':' || ch.is_whitespace()) {
                break;
            }
            chars.next();
        }
        let collected: String = chars
            .skip_while(|(_, ch)| *ch != '"')
            .skip(1)
            .take_while(|(_, ch)| *ch != '"')
            .map(|(_, ch)| ch)
            .collect();
        if !collected.is_empty() {
            return Some(collected);
        }
        from += at + needle.len();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_scope_json() {
        let text = r#"{
            "user": { "_user": { "id": 4242, "nickname": "reader" } },
            "device_id": "b7c2ad4e-6f31-4a55-9d0e-5c1f2b7a9d33",
            "release": "1.2.3"
        }"#;
        let credentials = parse(text);
        assert_eq!(
            credentials.device_id.as_deref(),
            Some("b7c2ad4e-6f31-4a55-9d0e-5c1f2b7a9d33")
        );
        assert_eq!(credentials.user_idx.as_deref(), Some("4242"));
    }

    #[test]
    fn parses_string_user_id() {
        let text =
            r#"{"device_id":"b7c2ad4e-6f31-4a55-9d0e-5c1f2b7a9d33","a":{"_user":{"id":"777"}}}"#;
        let credentials = parse(text);
        assert_eq!(credentials.user_idx.as_deref(), Some("777"));
    }

    #[test]
    fn parses_stringified_context_blob() {
        let text = r#"{"contexts":{"device":{"extra":"{\"device_id\":\"b7c2ad4e-6f31-4a55-9d0e-5c1f2b7a9d33\",\"_user\":{\"id\":31337}}"}}}"#;
        let credentials = parse(text);
        assert_eq!(
            credentials.device_id.as_deref(),
            Some("b7c2ad4e-6f31-4a55-9d0e-5c1f2b7a9d33")
        );
        assert_eq!(credentials.user_idx.as_deref(), Some("31337"));
    }

    #[test]
    fn handles_truncated_json() {
        let text = r#"{"device_id": "b7c2ad4e-6f31-4a55-9d0e-5c1f2b7a9d33", "_user": {"id": 99"#;
        let credentials = parse(text);
        assert_eq!(
            credentials.device_id.as_deref(),
            Some("b7c2ad4e-6f31-4a55-9d0e-5c1f2b7a9d33")
        );
        assert_eq!(credentials.user_idx.as_deref(), Some("99"));
    }

    #[test]
    fn ignores_short_device_ids() {
        let credentials = parse(r#"{"device_id": "abc"}"#);
        assert!(credentials.device_id.is_none());
    }

    /// Current builds only leak the device id through Sentry
    /// breadcrumbs that recorded the download query string.
    #[test]
    fn finds_device_id_in_breadcrumb_query() {
        let text = r#"{"breadcrumbs":{"values":[
            {"timestamp":"2026-01-01T00:00:00Z","data":{"url":"https://example.com/books/1234567890",
             "http.query":"device_id=b7c2ad4e-6f31-4a55-9d0e-5c1f2b7a9d33&platform=desktop"},
             "type":"http"}]},"_user":{"id":4242}}"#;
        let credentials = parse(text);
        assert_eq!(
            credentials.device_id.as_deref(),
            Some("b7c2ad4e-6f31-4a55-9d0e-5c1f2b7a9d33")
        );
        assert_eq!(credentials.user_idx.as_deref(), Some("4242"));
    }

    #[test]
    fn ignores_unrelated_uuids() {
        let text = r#"{"log":"Generated new staging user ID: aaaaaaaa-1111-4222-8333-944444444444",
            "url":"http://localhost:56941/bbbbbbbb-1111-4222-8333-944444444445-files"}"#;
        let credentials = parse(text);
        assert!(credentials.device_id.is_none());
    }

    #[test]
    fn merge_prefers_existing_values() {
        let mut base = Credentials {
            device_id: Some("aaaaaaaa-1111-2222-3333-444444444444".into()),
            user_idx: None,
        };
        base.merge(Credentials {
            device_id: Some("bbbbbbbb-1111-2222-3333-444444444444".into()),
            user_idx: Some("42".into()),
        });
        assert_eq!(
            base.device_id.as_deref(),
            Some("aaaaaaaa-1111-2222-3333-444444444444")
        );
        assert_eq!(base.user_idx.as_deref(), Some("42"));
    }

    #[test]
    fn cache_roundtrip_and_validation() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("settings.json");

        fs::write(
            &path,
            r#"{"device_id":"b7c2ad4e-6f31-4a55-9d0e-5c1f2b7a9d33","user_idx":"4242"}"#,
        )
        .unwrap();
        let credentials = read_cache(&path);
        assert_eq!(
            credentials.device_id.as_deref(),
            Some("b7c2ad4e-6f31-4a55-9d0e-5c1f2b7a9d33")
        );
        assert_eq!(credentials.user_idx.as_deref(), Some("4242"));

        // A corrupted/partial file must not poison the cache.
        fs::write(&path, r#"{"device_id":"not-a-uuid","user_idx":""}"#).unwrap();
        let credentials = read_cache(&path);
        assert!(credentials.device_id.is_none());
        assert!(credentials.user_idx.is_none());

        // Missing file is fine.
        assert!(read_cache(&root.path().join("absent.json"))
            .device_id
            .is_none());
    }

    #[test]
    fn finds_uid_in_query_string() {
        let credentials = parse(r#"{"url":"http://localhost/x?uid=4242&sid=1"}"#);
        assert_eq!(credentials.user_idx.as_deref(), Some("4242"));
        // guid= is not a user index
        assert!(parse(r#"{"url":"http://x/?guid=999"}"#).user_idx.is_none());
    }
}
