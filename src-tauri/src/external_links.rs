//! Opening web links clicked in rendered agent replies.
//!
//! Model output is untrusted, so only absolute http(s) URLs without
//! whitespace or control characters are passed to the system opener; every
//! other scheme or malformed target is rejected.

/// Check and trim a link target before handing it to the system opener.
pub(crate) fn validate_external_url(url: &str) -> Result<&str, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err("Only web links can be opened.".into());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("Only web links can be opened.".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err("Only web links can be opened.".into());
    }
    let rest = &trimmed[trimmed
        .find("://")
        .map(|index| index + 3)
        .unwrap_or(trimmed.len())..];
    if rest.is_empty() || rest.starts_with('/') || rest.starts_with('?') {
        return Err("Only web links can be opened.".into());
    }
    Ok(trimmed)
}

#[tauri::command]
pub(crate) fn open_external_url(url: String) -> Result<(), String> {
    let url = validate_external_url(&url)?;
    tauri_plugin_opener::open_url(url, None::<&str>)
        .map_err(|_| "The link could not be opened.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_http_and_https_urls_and_trims_whitespace() {
        assert_eq!(
            validate_external_url("  https://docs.sungrazer.dev/agent  ").unwrap(),
            "https://docs.sungrazer.dev/agent"
        );
        assert_eq!(
            validate_external_url("http://127.0.0.1:8080/page?x=1").unwrap(),
            "http://127.0.0.1:8080/page?x=1"
        );
    }

    #[test]
    fn rejects_other_schemes_and_malformed_targets() {
        for bad in [
            "",
            "   ",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,hi",
            "mailto:someone@example.com",
            "https://example.com/a b",
            "https://example.com/\nevil",
            "https://",
            "https:///path",
            "relative/path",
            "ftp://example.com/file",
        ] {
            assert!(validate_external_url(bad).is_err(), "{bad:?}");
        }
        let too_long = format!("https://example.com/{}", "a".repeat(2048));
        assert!(validate_external_url(&too_long).is_err());
    }
}
