//! Applies the resolved app appearance to the native window: its title-bar
//! theme (dark/light) and its background colour, so the frame around the
//! webview matches the theme instead of staying dark behind a light shell.

use tauri::Manager;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NativeTheme {
    Dark,
    Light,
}

/// Parse `#rrggbb` into an opaque RGBA colour.
fn parse_hex(value: &str) -> Result<tauri::window::Color, String> {
    let bytes = value.strip_prefix('#').unwrap_or("");
    if bytes.len() != 6 || !bytes.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("Invalid window background colour \"{value}\"."));
    }
    let channel = |index: usize| u8::from_str_radix(&bytes[index..index + 2], 16).unwrap_or(0);
    Ok(tauri::window::Color(channel(0), channel(2), channel(4), 255))
}

/// Follow the app's resolved appearance in the native window frame.
#[tauri::command]
pub async fn set_window_appearance(
    app: tauri::AppHandle,
    theme: NativeTheme,
    background: String,
    translucent: bool,
) -> Result<(), String> {
    let parsed = parse_hex(&background)?;
    // A zero alpha lets the webview show the desktop while a translucent
    // terminal background is active; any other alpha is opaque on Windows.
    let colour = if translucent {
        tauri::window::Color(0, 0, 0, 0)
    } else {
        parsed
    };
    let window = app
        .get_webview_window("main")
        .ok_or("The main window is not open.")?;
    let native_theme = match theme {
        NativeTheme::Dark => tauri::Theme::Dark,
        NativeTheme::Light => tauri::Theme::Light,
    };
    window
        .set_theme(Some(native_theme))
        .map_err(|err| err.to_string())?;
    window
        .set_background_color(Some(colour))
        .map_err(|err| err.to_string())?;
    // Mode and presence only; the background colour value is not logged.
    crate::diagnostics::debug(
        "window",
        format!(
            "window appearance applied: theme {theme:?}, background supplied: {}, translucent: {}",
            !background.trim().is_empty(),
            translucent
        ),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_colours_as_opaque_rgba() {
        assert_eq!(parse_hex("#0b111a").unwrap(), tauri::window::Color(11, 17, 26, 255));
        assert_eq!(parse_hex("#F4F7FB").unwrap(), tauri::window::Color(244, 247, 251, 255));
        assert!(parse_hex("#fff").is_err());
        assert!(parse_hex("#zzzzzz").is_err());
        assert!(parse_hex("0b111a").is_err());
    }
}
