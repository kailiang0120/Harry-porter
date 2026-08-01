#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod confirmation_dialog;
mod icon;
mod menu;

fn main() {
    let _ = tracing_subscriber::fmt()
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::ERROR)
        .try_init();

    if app::run().is_err() {
        // Native error strings can contain local paths or process metadata.
        tracing::error!(
            code = "APP_START_FAILED",
            "Harry Porter could not start its native tray process"
        );
    }
}
