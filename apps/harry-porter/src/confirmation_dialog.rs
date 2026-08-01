use harry_porter_core::{StopConfirmation, TerminationKind};

/// Returns `Some(true)` when confirmed, `Some(false)` when cancelled, and
/// `None` on platforms where the tray menu remains the confirmation surface.
#[cfg(windows)]
pub fn confirm_stop(confirmation: &StopConfirmation) -> Option<bool> {
    use std::iter;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, IDYES, MB_DEFBUTTON2, MB_ICONWARNING, MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO,
    };

    let (verb, title) = match confirmation.token.kind() {
        TerminationKind::Graceful => ("Stop", "Harry Porter — Confirm stop"),
        TerminationKind::Force => ("Force stop", "Harry Porter — Confirm FORCE STOP"),
    };
    let message = format!(
        "{verb} {}?\r\n\r\nPort: {}\r\nAddress: {}\r\n\r\n{}\r\n\r\nHarry Porter will verify the process and port again before acting.",
        confirmation.server_label,
        confirmation.endpoint.port,
        confirmation.endpoint.bind_address,
        confirmation.consequence
    );
    let wide = |value: &str| {
        std::ffi::OsStr::new(value)
            .encode_wide()
            .chain(iter::once(0))
            .collect::<Vec<_>>()
    };
    let message = wide(&message);
    let title = wide(title);
    let result = unsafe {
        MessageBoxW(
            ptr::null_mut(),
            message.as_ptr(),
            title.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_SETFOREGROUND | MB_TOPMOST,
        )
    };
    Some(result == IDYES)
}

#[cfg(not(windows))]
pub fn confirm_stop(_confirmation: &StopConfirmation) -> Option<bool> {
    None
}
