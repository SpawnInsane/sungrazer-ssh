//! Host facts the terminal front end needs to match the local PTY backend.

/// Windows build number reported by the kernel (for example 26300), or
/// `None` on other platforms.
///
/// The front end passes this to xterm.js as its `windowsPty` option so the
/// terminal knows a ConPTY host is resizing and repainting the screen itself.
#[tauri::command]
pub fn windows_build_number() -> Option<u32> {
    os_build_number()
}

#[cfg(windows)]
fn os_build_number() -> Option<u32> {
    use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
    use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;

    let mut info = OSVERSIONINFOW {
        dwOSVersionInfoSize: std::mem::size_of::<OSVERSIONINFOW>() as u32,
        ..Default::default()
    };
    // SAFETY: `info` is a correctly sized OSVERSIONINFOW that outlives the call.
    let status = unsafe { RtlGetVersion(&mut info) };
    (status == 0).then_some(info.dwBuildNumber)
}

#[cfg(not(windows))]
fn os_build_number() -> Option<u32> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_the_running_windows_build() {
        let build = os_build_number();
        if cfg!(windows) {
            let build = build.expect("Windows should report a build number");
            assert!(build >= 10_240, "unexpected Windows build {build}");
        } else {
            assert_eq!(build, None);
        }
    }
}
