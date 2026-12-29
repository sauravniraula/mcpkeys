//! "Always running" on macOS: MCPKeys opens at login without a window, and
//! closing the window keeps it in the menu bar, so connected apps can reach
//! the MCP server.
use anyhow::{anyhow, bail, Context, Result};
use std::path::Path;
use std::sync::mpsc;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{ActivationPolicy, AppHandle, Builder, Manager, Wry};
use tauri_plugin_autostart::ManagerExt;

const TRAY: &str = "always-running";
const LOGIN_ARGS: [&str; 2] = ["app", "--background"];
/// The mark from `ui/icons.svg` at twice the 18 points macOS shows it at.
const ICON: Image<'_> = tauri::include_image!("assets/menu-bar.png");

pub fn plugins(builder: Builder<Wry>, identifier: &str) -> Builder<Wry> {
    builder
        // A second start only brings up the window of the first.
        .plugin(tauri_plugin_single_instance::init(|app, args, _| {
            if !args.iter().any(|arg| arg == LOGIN_ARGS[1]) {
                show(app);
            }
        }))
        .plugin(
            tauri_plugin_autostart::Builder::new()
                .app_name(identifier)
                .args(LOGIN_ARGS)
                .build(),
        )
}

/// This program, as the login item names it.
pub fn program() -> Result<String> {
    let path = std::env::current_exe()?.canonicalize()?;
    Ok(path.to_string_lossy().into_owned())
}

/// Why a login item for this program would stop working sooner or later.
fn refusal(program: &str) -> Option<&'static str> {
    if !program.contains(".app/Contents/MacOS/") {
        return Some("This only works in the installed app.");
    }
    // Disk images, and the random place macOS runs a fresh download from.
    if program.starts_with("/Volumes/") || program.contains("/AppTranslocation/") {
        return Some("Move MCPKeys to your Applications folder and open it from there first.");
    }
    None
}

pub fn turn_on(app: &AppHandle) -> Result<()> {
    if let Some(reason) = refusal(&program()?) {
        bail!(reason);
    }
    add_tray(app)?;
    if let Err(err) = app.autolaunch().enable() {
        app.remove_tray_by_id(TRAY);
        bail!("The login item could not be added: {err}");
    }
    Ok(())
}

pub fn turn_off(app: &AppHandle) -> Result<()> {
    app.autolaunch()
        .disable()
        .map_err(|err| anyhow!("The login item could not be removed: {err}"))?;
    app.remove_tray_by_id(TRAY);
    Ok(())
}

/// Restore the option at start. `registered` is the program the login item was
/// made for. Returns the new one if the app has moved since.
pub fn restore(app: &AppHandle, registered: &str) -> Option<String> {
    if let Err(err) = add_tray(app) {
        // Never run without a way to reach the window.
        eprintln!("{err}");
        show(app);
    }
    let program = program().ok()?;
    // A login item that the user removed stays removed.
    let renew = program != registered
        && !Path::new(registered).exists()
        && refusal(&program).is_none()
        && app.autolaunch().is_enabled().unwrap_or(false);
    (renew && app.autolaunch().enable().is_ok()).then_some(program)
}

fn add_tray(app: &AppHandle) -> Result<()> {
    if app.tray_by_id(TRAY).is_some() {
        return Ok(());
    }
    // macOS only allows this on the main thread. Runs at once when already there.
    let (sender, result) = mpsc::channel();
    let handle = app.clone();
    app.run_on_main_thread(move || {
        let _ = sender.send(build_tray(&handle));
    })?;
    result
        .recv()?
        .context("The menu bar icon could not be added")
}

fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let item = |id: &str, text: &str| MenuItem::with_id(app, id, text, true, None::<&str>);
    let menu = Menu::with_items(
        app,
        &[
            &item("open", "Open MCPKeys")?,
            &item("lock", "Lock")?,
            &PredefinedMenuItem::separator(app)?,
            &item("quit", "Quit MCPKeys")?,
        ],
    )?;
    TrayIconBuilder::with_id(TRAY)
        .icon(ICON)
        .icon_as_template(true)
        .tooltip("MCPKeys")
        .menu(&menu)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "open" => show(app),
            "lock" => crate::app::lock_from_menu(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .build(app)?;
    Ok(())
}

pub fn is_on(app: &AppHandle) -> bool {
    app.tray_by_id(TRAY).is_some()
}

/// Close the window and leave the Dock. The menu bar icon opens it again.
pub fn hide(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        if window.is_fullscreen().unwrap_or(false) {
            // Hiding a full screen window leaves a black screen behind.
            let _ = window.set_fullscreen(false);
            return;
        }
        let _ = window.hide();
    }
    // Gives the focus back to the previous app.
    let _ = app.hide();
    let _ = app.set_activation_policy(ActivationPolicy::Accessory);
}

pub fn show(app: &AppHandle) {
    let _ = app.set_activation_policy(ActivationPolicy::Regular);
    let _ = app.show();
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_items_that_would_break_are_refused() {
        assert_eq!(
            refusal("/Applications/MCPKeys.app/Contents/MacOS/mcpkeys"),
            None
        );
        for program in [
            "/Users/me/mcpkeys/target/release/mcpkeys",
            "/Volumes/MCPKeys/MCPKeys.app/Contents/MacOS/mcpkeys",
            "/private/var/AppTranslocation/1/d/MCPKeys.app/Contents/MacOS/mcpkeys",
        ] {
            assert!(refusal(program).is_some(), "{program}");
        }
    }

    #[test]
    fn menu_bar_icon_is_a_shape_on_a_clear_background() {
        let alpha = |x: usize, y: usize| ICON.rgba()[(y * 36 + x) * 4 + 3];
        assert_eq!((ICON.width(), ICON.height()), (36, 36));
        // Corner, tag and keyhole.
        assert_eq!((alpha(0, 0), alpha(9, 30), alpha(18, 12)), (0, 255, 0));
    }
}
