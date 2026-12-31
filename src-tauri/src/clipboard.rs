//! Reading the operating-system clipboard from the backend.
//!
//! The Windows webview serves Shift+Insert from its own accelerator table,
//! which can paste into the terminal without exposing the text on the DOM paste
//! event. Reading the clipboard here keeps the multiline paste confirmation
//! working no matter how the webview delivered the paste, and it does not
//! depend on the webview's focus or clipboard permissions.

/// Read the clipboard's text content, or an empty string when it holds no text.
#[tauri::command]
pub(crate) fn read_clipboard_text() -> Result<String, String> {
    let text = read_text()?;
    // Length only: clipboard text may be a password or other secret.
    crate::diagnostics::debug(
        "clipboard",
        format!("clipboard read: {} character(s)", text.chars().count()),
    );
    Ok(text)
}

#[cfg(windows)]
fn read_text() -> Result<String, String> {
    use windows_sys::Win32::Foundation::HGLOBAL;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    };
    // CF_UNICODETEXT = 13 (Win32 clipboard format id).
    const CF_UNICODETEXT: u32 = 13;
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};

    // SAFETY: every handle is only used inside the clipboard lock, the scan is
    // bounded by the allocation size, GlobalLock always has a matching
    // GlobalUnlock, and the clipboard is always closed.
    unsafe {
        if IsClipboardFormatAvailable(CF_UNICODETEXT) == 0 {
            return Ok(String::new());
        }
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return Err("The clipboard is in use by another application.".to_string());
        }
        let text = (|| {
            let handle = GetClipboardData(CF_UNICODETEXT);
            if handle.is_null() {
                return Ok(String::new());
            }
            let handle = handle as HGLOBAL;
            let pointer = GlobalLock(handle) as *const u16;
            if pointer.is_null() {
                return Err("Could not read the clipboard.".to_string());
            }
            // The block length, not the terminator, bounds the scan: a clipboard
            // owner that publishes CF_UNICODETEXT without a trailing NUL must not
            // send this read past the allocation.
            let units = GlobalSize(handle) / std::mem::size_of::<u16>();
            let contents = std::slice::from_raw_parts(pointer, units);
            let length = utf16_length(contents);
            GlobalUnlock(handle);
            Ok(String::from_utf16_lossy(&contents[..length]))
        })();
        CloseClipboard();
        text
    }
}

/// Length of a NUL-terminated UTF-16 string, never beyond what was read.
fn utf16_length(contents: &[u16]) -> usize {
    contents
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(contents.len())
}

#[cfg(test)]
mod tests {
    use super::utf16_length;

    #[test]
    fn the_terminator_ends_the_string() {
        let block = [b'h' as u16, b'i' as u16, 0, b'x' as u16];
        assert_eq!(utf16_length(&block), 2);
    }

    #[test]
    fn a_missing_terminator_stays_inside_the_block() {
        let block = [b'a' as u16, b'b' as u16, b'c' as u16];
        assert_eq!(utf16_length(&block), 3);
    }
}

#[cfg(not(windows))]
fn read_text() -> Result<String, String> {
    Err("Reading the clipboard is not supported on this platform.".to_string())
}
