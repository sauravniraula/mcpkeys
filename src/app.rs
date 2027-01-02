//! Tauri desktop app. The web UI in `ui/` sends every action through
//! [`vault_request`]; the unlocked vault and file paths stay on the Rust side.
#[cfg(target_os = "macos")]
use crate::background;
use crate::biometric;
use crate::connections::{check_permissions, expiry_after, Permissions};
use crate::mcp::{McpServer, DEFAULT_PORT};
use crate::storage::{write_private_file, LiveVault, UnlockedVault, VaultStore};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
#[cfg(target_os = "macos")]
use tauri::AppHandle;
use tauri::{
    Manager, RunEvent, Theme, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent,
};
use tauri_plugin_dialog::DialogExt;

const APP_DIR: &str = "rust_keystore";
const WINDOW_SETTINGS_FILE: &str = "window.json";
const SETTINGS_FILE: &str = "settings.json";
const APP_TITLE: &str = concat!("MCPKeys ", env!("CARGO_PKG_VERSION"));
const DEFAULT_WINDOW_SIZE: [f64; 2] = [1120.0, 720.0];
const MIN_WINDOW_SIZE: [f64; 2] = [900.0, 600.0];

struct AppState {
    store: VaultStore,
    vault: LiveVault,
    server: Mutex<Option<McpServer>>,
    /// Why the MCP server could not start.
    server_error: Mutex<Option<String>>,
    server_port: u16,
    settings: Mutex<Settings>,
    /// Import or export file chosen in the native dialog.
    chosen_file: Mutex<Option<PathBuf>>,
    // Linux drops copied text when its clipboard owner goes away.
    clipboard: Mutex<Option<arboard::Clipboard>>,
    window_size: Mutex<[f64; 2]>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Settings {
    /// Whether the MCP server runs while the app does, even when locked.
    mcp_server: bool,
    appearance: Appearance,
    /// The user answered "Not now" to the Touch ID offer.
    touch_id_declined: bool,
    /// Set while "Always running" is on: the program its login item starts.
    always_running: Option<String>,
}

#[derive(Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

impl Appearance {
    fn theme(self) -> Option<Theme> {
        match self {
            Self::System => None,
            Self::Light => Some(Theme::Light),
            Self::Dark => Some(Theme::Dark),
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum VaultRequest {
    State,
    Create {
        password: String,
        confirm: String,
    },
    Unlock {
        password: String,
    },
    UnlockBiometric,
    SetBiometric {
        enabled: bool,
    },
    DeclineBiometric,
    SetAppearance {
        appearance: Appearance,
    },
    SetMcpServer {
        enabled: bool,
    },
    SetAlwaysRunning {
        enabled: bool,
    },
    Lock,
    SwitchGroup {
        name: String,
    },
    CreateGroup {
        name: String,
    },
    RenameGroup {
        name: String,
        new_name: String,
    },
    DeleteGroup {
        name: String,
        password: String,
    },
    GetSecret {
        group: String,
        key: String,
    },
    CopySecret {
        group: String,
        key: String,
    },
    AddSecret {
        group: String,
        key: String,
        value: String,
    },
    UpdateSecret {
        group: String,
        key: String,
        new_group: String,
        new_key: String,
        value: String,
    },
    DeleteSecret {
        group: String,
        key: String,
    },
    Copy {
        text: String,
    },
    ChangePassword {
        current: String,
        new: String,
        confirm: String,
    },
    Export {
        password: String,
    },
    Import {
        password: String,
    },
    ChangeAccess {
        id: String,
        permissions: Permissions,
        lasts: Lasts,
    },
    Disconnect {
        id: String,
    },
    DeleteApiKey {
        id: String,
    },
}

/// How long an app keeps its access.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Lasts {
    Unchanged,
    UntilRemoved,
    Days(u32),
}

/// `at_login` starts without a window, for "Always running".
pub fn run(at_login: bool) -> Result<()> {
    let window_size = load_window_size().unwrap_or(DEFAULT_WINDOW_SIZE);
    let state = AppState::new(VaultStore::new()?, window_size, DEFAULT_PORT);
    let theme = lock(&state.settings).appearance.theme();
    let context = tauri::generate_context!();

    let builder = tauri::Builder::default();
    #[cfg(target_os = "macos")]
    let builder = background::plugins(builder, &context.config().identifier)
        .activate_ignoring_other_apps(!at_login);
    let app = builder
        .plugin(tauri_plugin_dialog::init())
        .manage(state)
        .invoke_handler(tauri::generate_handler![vault_request, choose_file])
        .setup(move |app| {
            #[cfg(target_os = "macos")]
            if at_login {
                app.set_activation_policy(tauri::ActivationPolicy::Accessory);
            }
            WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
                .title(APP_TITLE)
                .inner_size(window_size[0], window_size[1])
                .min_inner_size(MIN_WINDOW_SIZE[0], MIN_WINDOW_SIZE[1])
                .incognito(true)
                .theme(theme)
                .visible(!at_login)
                .build()?;
            #[cfg(target_os = "macos")]
            restore_always_running(app.handle(), at_login);
            app.state::<AppState>().restore_server();
            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::Resized(size) => {
                let size = size.to_logical::<f64>(window.scale_factor().unwrap_or(1.0));
                if size.width > 0.0 && size.height > 0.0 {
                    *lock(&window.state::<AppState>().window_size) =
                        clamp_window_size([size.width.round(), size.height.round()]);
                }
            }
            #[cfg(target_os = "macos")]
            WindowEvent::CloseRequested { api, .. } if background::is_on(window.app_handle()) => {
                api.prevent_close();
                background::hide(window.app_handle());
            }
            _ => {}
        })
        .build(context)
        .context("failed to launch desktop app")?;

    app.run(|app, event| match event {
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => background::show(app),
        RunEvent::Exit => {
            let size = *lock(&app.state::<AppState>().window_size);
            if let Err(err) = save_window_size(size) {
                eprintln!("Failed to save window size: {err}");
            }
        }
        _ => {}
    });
    Ok(())
}

#[cfg(target_os = "macos")]
fn restore_always_running(app: &AppHandle, at_login: bool) {
    let state = app.state::<AppState>();
    let registered = lock(&state.settings).always_running.clone();
    match registered {
        Some(registered) => {
            if let Some(program) = background::restore(app, &registered) {
                let _ = state.change_settings(|settings| settings.always_running = Some(program));
            }
        }
        None if at_login => {
            // A login item left over from before the option was turned off.
            let _ = background::turn_off(app);
            app.exit(0);
        }
        None => {}
    }
}

/// Lock from the menu bar, where the page does not know about it.
#[cfg(target_os = "macos")]
pub fn lock_from_menu(app: &AppHandle) {
    app.state::<AppState>().lock_vault();
    // Reloading drops every secret held by the page.
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.reload();
    }
}

/// Runs off the main thread: key derivation is slow and Touch ID blocks.
#[tauri::command(async)]
fn vault_request(
    window: WebviewWindow,
    state: tauri::State<'_, AppState>,
    request: VaultRequest,
) -> Result<Value, String> {
    match request {
        // Also applies to the title bar and native dialogs.
        VaultRequest::SetAppearance { appearance } => {
            let _ = window.set_theme(appearance.theme());
        }
        #[cfg(target_os = "macos")]
        VaultRequest::SetAlwaysRunning { enabled } => {
            let app = window.app_handle();
            if enabled {
                background::turn_on(app)
            } else {
                background::turn_off(app)
            }
            .map_err(|err| err.to_string())?;
        }
        _ => {}
    }
    state.handle(request).map_err(|err| err.to_string())
}

/// Ask for an import or export file. Returns its path for display only.
#[tauri::command(async)]
fn choose_file(
    window: WebviewWindow,
    state: tauri::State<'_, AppState>,
    export: bool,
) -> Result<Option<String>, String> {
    let dialog = window
        .dialog()
        .file()
        .set_parent(&window)
        .add_filter("MCPKeys vault export", &["json"]);
    let chosen = if export {
        dialog
            .set_title("Export encrypted vault")
            .set_file_name("mcpkeys-export.json")
            .blocking_save_file()
    } else {
        dialog
            .set_title("Import encrypted vault")
            .blocking_pick_file()
    };
    let path = chosen
        .map(|file| file.into_path())
        .transpose()
        .map_err(|err| err.to_string())?;
    let display = path.as_ref().map(|path| path.display().to_string());
    *lock(&state.chosen_file) = path;
    Ok(display)
}

impl AppState {
    fn new(store: VaultStore, window_size: [f64; 2], server_port: u16) -> Self {
        let settings = fs::read_to_string(store.sibling(SETTINGS_FILE))
            .ok()
            .and_then(|content| serde_json::from_str(&content).ok())
            .unwrap_or_default();
        Self {
            vault: LiveVault::locked(store.clone()),
            store,
            server: Mutex::new(None),
            server_error: Mutex::new(None),
            server_port,
            settings: Mutex::new(settings),
            chosen_file: Mutex::new(None),
            clipboard: Mutex::new(None),
            window_size: Mutex::new(window_size),
        }
    }

    fn update<T>(&self, change: impl FnOnce(&mut UnlockedVault) -> Result<T>) -> Result<T> {
        self.vault.update(change)
    }

    fn change_settings(&self, change: impl FnOnce(&mut Settings)) -> Result<()> {
        let mut settings = lock(&self.settings);
        let mut changed = settings.clone();
        change(&mut changed);
        let content = serde_json::to_string_pretty(&changed)?;
        write_private_file(&self.store.sibling(SETTINGS_FILE), content.as_bytes())
            .context("failed to save settings")?;
        *settings = changed;
        Ok(())
    }

    fn open(&self, vault: &UnlockedVault) {
        self.vault.open(vault);
        // Try again if it could not start before.
        self.restore_server();
    }

    /// The server shares the vault, so it loses the key too. It keeps running
    /// and tells apps that the vault is locked.
    fn lock_vault(&self) {
        self.vault.lock();
        *lock(&self.chosen_file) = None;
    }

    fn restore_server(&self) {
        if lock(&self.settings).mcp_server {
            self.start_server();
        }
    }

    fn start_server(&self) {
        let mut server = lock(&self.server);
        if server.is_some() {
            return;
        }
        let started =
            McpServer::start(self.vault.clone(), self.server_port, Arc::new(|_: &str| {}));
        *lock(&self.server_error) = match started {
            Ok(started) => {
                *server = Some(started);
                None
            }
            Err(err) => Some(err.to_string()),
        };
    }

    fn chosen_file(&self) -> Result<PathBuf> {
        lock(&self.chosen_file)
            .clone()
            .ok_or_else(|| anyhow!("no file selected"))
    }

    fn copy(&self, text: String) -> Result<()> {
        let mut clipboard = lock(&self.clipboard);
        if clipboard.is_none() {
            *clipboard = Some(arboard::Clipboard::new().context("failed to open clipboard")?);
        }
        if let Some(clipboard) = clipboard.as_mut() {
            clipboard.set_text(text).context("failed to copy")?;
        }
        Ok(())
    }

    fn secret(&self, group: &str, key: &str) -> Result<String> {
        self.vault
            .read()?
            .get_in_group(group, key)?
            .map(str::to_string)
            .ok_or_else(|| anyhow!("secret '{key}' does not exist"))
    }

    /// Returns data for `State` and `GetSecret`, and sometimes a message.
    fn handle(&self, request: VaultRequest) -> Result<Value> {
        use VaultRequest as Request;

        match request {
            Request::State => return Ok(self.view()),
            Request::GetSecret { group, key } => return Ok(json!(self.secret(&group, &key)?)),
            Request::CopySecret { group, key } => self.copy(self.secret(&group, &key)?)?,
            Request::Copy { text } => self.copy(text)?,
            Request::Create { password, confirm } => {
                if password.is_empty() {
                    bail!("Choose a password.");
                }
                if password != confirm {
                    bail!("The two passwords don’t match.");
                }
                self.open(&self.store.create(&password)?);
            }
            Request::Unlock { password } => {
                let vault = self.store.unlock(&password)?;
                self.open(&vault);
            }
            Request::UnlockBiometric => self.open(&biometric::unlock(&self.store)?),
            Request::SetBiometric { enabled: true } => {
                biometric::enable(&self.store, self.vault.read()?.key())?;
            }
            Request::SetBiometric { enabled: false } => {
                biometric::disable(&self.store)?;
            }
            Request::DeclineBiometric => {
                self.change_settings(|settings| settings.touch_id_declined = true)?;
            }
            Request::SetAppearance { appearance } => {
                self.change_settings(|settings| settings.appearance = appearance)?;
            }
            Request::SetMcpServer { enabled } => {
                self.vault.read()?;
                self.change_settings(|settings| settings.mcp_server = enabled)?;
                if enabled {
                    self.start_server();
                } else {
                    *lock(&self.server) = None;
                    *lock(&self.server_error) = None;
                }
            }
            #[cfg(target_os = "macos")]
            Request::SetAlwaysRunning { enabled } => {
                let program = enabled.then(background::program).transpose()?;
                self.change_settings(|settings| settings.always_running = program)?;
            }
            #[cfg(not(target_os = "macos"))]
            Request::SetAlwaysRunning { .. } => bail!("This is only available on macOS."),
            Request::Lock => self.lock_vault(),
            Request::SwitchGroup { name } => self.update(|vault| vault.switch_group(&name))?,
            Request::CreateGroup { name } => self.update(|vault| vault.create_group(&name))?,
            Request::RenameGroup { name, new_name } => {
                self.update(|vault| vault.rename_group(&name, &new_name))?;
            }
            Request::DeleteGroup { name, password } => {
                self.check_password(&password)?;
                self.update(|vault| vault.delete_group(&name))?;
            }
            Request::AddSecret { group, key, value } => {
                self.update(|vault| vault.add_secret(&group, &key, &value))?;
            }
            Request::UpdateSecret {
                group,
                key,
                new_group,
                new_key,
                value,
            } => self.update(|vault| {
                vault.update_secret((&group, &key), (&new_group, &new_key), &value)
            })?,
            Request::DeleteSecret { group, key } => {
                self.update(|vault| vault.delete_in_group(&group, &key))?;
            }
            Request::ChangePassword {
                current,
                new,
                confirm,
            } => {
                if new.is_empty() {
                    bail!("Choose a new password.");
                }
                if new != confirm {
                    bail!("The two new passwords don’t match.");
                }
                self.check_password(&current)?;
                let touch_id = self.update(|vault| {
                    let old_key = *vault.key();
                    vault.change_password(&new)?;
                    Ok(biometric::update_vault_key(
                        &self.store,
                        &old_key,
                        vault.key(),
                    ))
                })?;
                return Ok(json!(match touch_id {
                    Ok(()) => "Password changed",
                    Err(_) => "Password changed. Turn Touch ID on again to keep using it.",
                }));
            }
            Request::Export { password } => {
                let path = self.chosen_file()?;
                self.vault.read()?.export_to_path(&path, &password)?;
                return Ok(json!(format!("Exported to {}", path.display())));
            }
            Request::Import { password } => {
                let path = self.chosen_file()?;
                self.update(|vault| vault.import_from_path(&path, &password))?;
                return Ok(json!("Vault replaced"));
            }
            Request::ChangeAccess {
                id,
                permissions,
                lasts,
            } => self.update(|vault| {
                check_permissions(&permissions, vault.data())?;
                let expires_at = match lasts {
                    Lasts::Unchanged => None,
                    Lasts::UntilRemoved => Some(None),
                    Lasts::Days(days) => Some(expiry_after(Some(days))?),
                };
                vault.change_connection(&id, |connection| {
                    connection.permissions = permissions;
                    if let Some(expires_at) = expires_at {
                        connection.expires_at = expires_at;
                    }
                })
            })?,
            Request::Disconnect { id } => self.update(|vault| vault.remove_connection(&id))?,
            Request::DeleteApiKey { id } => self.update(|vault| vault.delete_api_key(&id))?,
        }
        Ok(Value::Null)
    }

    fn check_password(&self, password: &str) -> Result<()> {
        self.store
            .unlock(password)
            .map(|_| ())
            .map_err(|_| anyhow!("That password is not right."))
    }

    /// Everything the UI lists. Secret values are only sent by `GetSecret`.
    fn view(&self) -> Value {
        // Someone else may have changed the password or removed the vault.
        let vault = self.vault.read().ok();
        if vault.is_none() && !self.vault.is_locked() {
            self.lock_vault();
        }
        let vault = vault.map(|vault| {
            let data = vault.data();
            let groups: Vec<_> = data
                .groups
                .iter()
                .map(|(name, group)| {
                    json!({ "name": name, "secrets": group.secrets.keys().collect::<Vec<_>>() })
                })
                .collect();
            let connections: Vec<_> = data
                .connections
                .values()
                .map(|connection| {
                    json!({
                        "id": connection.id,
                        "name": connection.name,
                        "permissions": connection.permissions,
                        "expires_at": connection.expires_at,
                        "connected_at": connection.connected_at,
                        "last_used_at": connection.last_used_at,
                    })
                })
                .collect();
            json!({
                "active_group": data.active_group,
                "groups": groups,
                "connections": connections,
                "api_keys": data.api_keys.values().collect::<Vec<_>>(),
            })
        });
        let touch_id = if !biometric::available() {
            "unavailable"
        } else if !biometric::enabled(&self.store) {
            "off"
        } else if biometric::fingerprints_changed(&self.store) {
            "changed"
        } else {
            "on"
        };
        let settings = lock(&self.settings).clone();
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "mac": cfg!(target_os = "macos"),
            "vault_exists": self.store.exists(),
            "touch_id": touch_id,
            "touch_id_declined": settings.touch_id_declined,
            "appearance": settings.appearance,
            "always_running": settings.always_running.is_some(),
            "server": {
                "on": lock(&self.server).is_some(),
                "error": lock(&self.server_error).clone(),
                "address": format!("http://127.0.0.1:{}/mcp", self.server_port),
            },
            "vault": vault,
        })
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct WindowSettings {
    width: f64,
    height: f64,
}

fn load_window_size() -> Result<[f64; 2]> {
    let content = fs::read_to_string(window_settings_path()?)?;
    let settings: WindowSettings = serde_json::from_str(&content)?;
    Ok(clamp_window_size([settings.width, settings.height]))
}

fn save_window_size(size: [f64; 2]) -> Result<()> {
    let settings = WindowSettings {
        width: size[0],
        height: size[1],
    };
    let content =
        serde_json::to_string_pretty(&settings).context("failed to encode window settings")?;
    write_private_file(&window_settings_path()?, content.as_bytes())
}

fn window_settings_path() -> Result<PathBuf> {
    let mut path = dirs::config_dir().context("could not find config directory")?;
    path.push(APP_DIR);
    path.push(WINDOW_SETTINGS_FILE);
    Ok(path)
}

fn clamp_window_size(size: [f64; 2]) -> [f64; 2] {
    [
        size[0].clamp(MIN_WINDOW_SIZE[0], 4096.0),
        size[1].clamp(MIN_WINDOW_SIZE[1], 3072.0),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_keys::{self, Access};
    use crate::connections::Connection;

    struct TestApp {
        directory: PathBuf,
        state: AppState,
    }

    impl TestApp {
        fn new() -> Self {
            let directory =
                std::env::temp_dir().join(format!("ks-app-test-{}", api_keys::new_id()));
            fs::create_dir_all(&directory).unwrap();
            let app = Self {
                state: Self::start(&directory),
                directory,
            };
            app.ok(json!({ "action": "create", "password": "pw", "confirm": "pw" }));
            app
        }

        /// Port 0 lets every test have its own server.
        fn start(directory: &std::path::Path) -> AppState {
            let store = VaultStore::for_test(directory.join("vault.json"));
            AppState::new(store, DEFAULT_WINDOW_SIZE, 0)
        }

        /// Send the same JSON the web UI sends.
        fn send(&self, request: Value) -> Result<Value> {
            self.state.handle(serde_json::from_value(request)?)
        }

        fn ok(&self, request: Value) -> Value {
            self.send(request).unwrap()
        }

        fn error(&self, request: Value) -> String {
            self.send(request).unwrap_err().to_string()
        }

        fn state(&self) -> Value {
            self.ok(json!({ "action": "state" }))
        }

        fn add(&self, group: &str, key: &str, value: &str) {
            self.ok(json!({ "action": "add_secret", "group": group, "key": key, "value": value }));
        }

        fn get(&self, group: &str, key: &str) -> Result<Value> {
            self.send(json!({ "action": "get_secret", "group": group, "key": key }))
        }
    }

    impl Drop for TestApp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    #[test]
    fn locking_blocks_access_until_the_right_password_is_given() {
        let app = TestApp::new();
        app.add("default", "TOKEN", "hidden");
        let state = app.state();
        assert_eq!(state["vault"]["groups"][0]["secrets"], json!(["TOKEN"]));
        assert!(!state.to_string().contains("hidden"));

        app.ok(json!({ "action": "lock" }));
        assert!(app.state()["vault"].is_null());
        let error = app.get("default", "TOKEN").unwrap_err().to_string();
        assert_eq!(error, "vault is locked");
        app.error(json!({ "action": "unlock", "password": "wrong" }));
        assert!(app.state()["vault"].is_null());
        app.ok(json!({ "action": "unlock", "password": "pw" }));
        assert_eq!(app.get("default", "TOKEN").unwrap(), "hidden");
    }

    #[test]
    fn groups_and_secrets_can_be_managed() {
        let app = TestApp::new();
        app.ok(json!({ "action": "create_group", "name": "work" }));
        app.add("default", "A", "1");
        app.ok(json!({
            "action": "update_secret",
            "group": "default", "key": "A",
            "new_group": "work", "new_key": "B", "value": "2",
        }));
        assert_eq!(app.get("work", "B").unwrap(), "2");
        assert!(app.get("default", "A").is_err());
        app.ok(json!({ "action": "delete_secret", "group": "work", "key": "B" }));
        assert!(app.get("work", "B").is_err());

        app.ok(json!({ "action": "rename_group", "name": "work", "new_name": "jobs" }));
        app.ok(json!({ "action": "switch_group", "name": "default" }));
        assert_eq!(app.state()["vault"]["active_group"], "default");
        let delete = |password: &str| json!({ "action": "delete_group", "name": "jobs", "password": password });
        assert_eq!(app.error(delete("x")), "That password is not right.");
        app.ok(delete("pw"));
        assert_eq!(app.state()["vault"]["groups"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn changes_from_another_process_are_picked_up() {
        let app = TestApp::new();
        let mut terminal = app.state.store.unlock("pw").unwrap();
        terminal.set("FROM_TERMINAL", "1").unwrap();
        app.add("default", "FROM_APP", "2");
        assert_eq!(
            app.state()["vault"]["groups"][0]["secrets"],
            json!(["FROM_APP", "FROM_TERMINAL"])
        );
        let mut terminal = app.state.store.unlock("pw").unwrap();
        terminal.change_password("changed").unwrap();
        assert!(app.state()["vault"].is_null());
    }

    #[test]
    fn password_change_export_and_import_work() {
        let app = TestApp::new();
        app.add("default", "A", "1");
        assert_eq!(
            app.error(json!({ "action": "export", "password": "export" })),
            "no file selected"
        );
        *lock(&app.state.chosen_file) = Some(app.directory.join("export.json"));
        app.ok(json!({ "action": "export", "password": "export" }));
        app.ok(json!({ "action": "delete_secret", "group": "default", "key": "A" }));
        app.ok(json!({ "action": "import", "password": "export" }));
        assert_eq!(app.get("default", "A").unwrap(), "1");

        let change = |current: &str| json!({ "action": "change_password", "current": current, "new": "n", "confirm": "n" });
        app.error(change("wrong"));
        assert_eq!(app.ok(change("pw")), "Password changed");
        assert_eq!(app.get("default", "A").unwrap(), "1");
        app.ok(json!({ "action": "lock" }));
        app.error(json!({ "action": "unlock", "password": "pw" }));
        app.ok(json!({ "action": "unlock", "password": "n" }));
    }

    #[test]
    fn the_server_keeps_running_while_the_vault_is_locked() {
        let app = TestApp::new();
        let port = || lock(&app.state.server).as_ref().map(|server| server.port);
        let listening = |port| std::net::TcpStream::connect(("127.0.0.1", port)).is_ok();
        assert_eq!(app.state()["server"]["on"], false);
        app.ok(json!({ "action": "set_mcp_server", "enabled": true }));
        let first = port().unwrap();
        assert!(listening(first));
        app.ok(json!({ "action": "lock" }));
        assert!(app.state()["vault"].is_null());
        assert_eq!(app.state()["server"]["on"], true);
        assert!(listening(first));
        app.ok(json!({ "action": "unlock", "password": "pw" }));
        assert_eq!(port(), Some(first));

        // The choice and the appearance survive a restart.
        app.ok(json!({ "action": "set_appearance", "appearance": "dark" }));
        let restarted = TestApp::start(&app.directory);
        assert!(lock(&restarted.settings).mcp_server);
        assert_eq!(restarted.view()["appearance"], "dark");

        // After a restart it runs before the vault is unlocked.
        restarted.restore_server();
        assert!(restarted.view()["vault"].is_null());
        let second = lock(&restarted.server).as_ref().unwrap().port;
        assert!(listening(second));

        app.ok(json!({ "action": "set_mcp_server", "enabled": false }));
        assert!(port().is_none());
        for _ in 0..50 {
            if !listening(first) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!listening(first));
        let restarted = TestApp::start(&app.directory);
        restarted.restore_server();
        assert!(lock(&restarted.server).is_none());
    }

    #[test]
    fn access_of_a_connected_app_can_be_changed_and_removed() {
        let app = TestApp::new();
        app.ok(json!({ "action": "create_group", "name": "work" }));
        app.state
            .update(|vault| {
                vault.add_connection(Connection {
                    id: "id".into(),
                    name: "Claude Code".into(),
                    permissions: [("default".into(), Access::ReadOnly)].into(),
                    expires_at: Some(i64::MAX),
                    connected_at: 1,
                    last_used_at: None,
                    client_hash: "client-hash".into(),
                    token_hash: "token-hash".into(),
                })
            })
            .unwrap();
        let change = |group: &str, lasts: Value| {
            json!({
                "action": "change_access",
                "id": "id",
                "permissions": { group: "read_write" },
                "lasts": lasts,
            })
        };
        let connection = || app.state()["vault"]["connections"][0].clone();
        app.ok(change("work", json!("unchanged")));
        assert_eq!(connection()["permissions"], json!({ "work": "read_write" }));
        assert_eq!(connection()["expires_at"], i64::MAX);
        app.ok(change("work", json!({ "days": 7 })));
        assert!(connection()["expires_at"].as_i64().unwrap() < i64::MAX);
        app.ok(change("work", json!("until_removed")));
        assert!(connection()["expires_at"].is_null());
        app.error(change("missing", json!("unchanged")));
        assert!(!app.state().to_string().contains("token-hash"));

        // A renamed group stays connected; a deleted one does not.
        app.ok(json!({ "action": "rename_group", "name": "work", "new_name": "jobs" }));
        assert_eq!(connection()["permissions"], json!({ "jobs": "read_write" }));
        app.ok(json!({ "action": "delete_group", "name": "jobs", "password": "pw" }));
        assert_eq!(connection()["permissions"], json!({}));
        app.ok(json!({ "action": "disconnect", "id": "id" }));
        assert_eq!(app.state()["vault"]["connections"], json!([]));
    }
}
