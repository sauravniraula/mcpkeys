# MCPKeys

MCPKeys is an encrypted key store with both a desktop app and a terminal CLI.

Secrets are stored locally in an encrypted vault. Running `mcpkeys` with no command opens the desktop app; running CLI commands lets you manage the same vault from a terminal.

## Desktop App

```sh
mcpkeys
```

or:

```sh
mcpkeys app
```

The desktop app can create or unlock the vault, manage groups, search all secrets, add, edit, move and delete them, and connect AI agents. It follows the light or dark appearance of your system unless you choose one under Settings.

On macOS, turn on **Always running** under Settings to open MCPKeys at login and keep it in the menu bar when you close the window, so connected apps can reach it. The vault stays open while the app runs in the background; lock it from the menu bar. MCPKeys always starts locked: the MCP server is already running, but apps can use secrets only after you unlock it once.

### Desktop View

![MCPKeys desktop app showing groups, secrets, and the editor](desktop-view.png)

## Install From Source

Build and install both the desktop app and the `mcpkeys` terminal command:

```sh
./scripts/install-local.sh
```

On macOS this installs `MCPKeys.app` to `~/Applications/MCPKeys.app` and links `mcpkeys` into `~/.local/bin`. On Linux it installs the binary, desktop entry, and icon under the usual per-user locations.

Build requirements besides Rust:

- macOS: Xcode command line tools (`xcode-select --install`).
- Linux: the GTK 3, WebKitGTK 4.1 and xdo development packages (`libgtk-3-dev libwebkit2gtk-4.1-dev libxdo-dev` on Debian and Ubuntu). Prebuilt binaries need the matching runtime libraries.
- Windows: the WebView2 runtime, which Windows 11 includes.

The desktop app uses [Tauri](https://tauri.app). Its UI is plain HTML, CSS and JavaScript in `ui/`, embedded into the `mcpkeys` binary, so there is no separate frontend build step.

To install only the terminal command:

```sh
./scripts/install-local.sh --cli-only
```

Make sure the chosen bin directory is on your `PATH`. By default that is `~/.local/bin`; you can override it:

```sh
MCPKEYS_BIN_DIR="$HOME/bin" ./scripts/install-local.sh --cli-only
```

### Upgrading from KS

MCPKeys was called KS up to version 0.1.5. It opens the same vault. The installer replaces the old app, and on macOS and Linux the `ks` command keeps working. `KS_PASSWORD` still works too; `KS_BIN_DIR`, `KS_APP_DIR` and `KS_INSTALL_DIR` are now `MCPKEYS_BIN_DIR`, `MCPKEYS_APP_DIR` and `MCPKEYS_INSTALL_DIR`.

## CLI Quick Start

Create or unlock the vault for terminal commands:

```sh
mcpkeys login
```

Set a secret:

```sh
mcpkeys set github_token ghp_example
```

List secret keys:

```sh
mcpkeys list
```

Search secret keys (case-insensitive):

```sh
mcpkeys search token
```

Read a secret value:

```sh
mcpkeys get github_token
```

Delete a secret:

```sh
mcpkeys delete github_token
```

End the terminal session:

```sh
mcpkeys logout
```

## Login And Sessions

Most CLI commands use a terminal login session, so run `mcpkeys login` first. If no vault exists yet, `mcpkeys login` creates one and prompts for a new password.

You can provide the password through `MCPKEYS_PASSWORD`:

```sh
MCPKEYS_PASSWORD='your-password' mcpkeys login
```

Or specify another environment variable:

```sh
MCPKEYS_VAULT_PASSWORD='your-password' mcpkeys login --password-env MCPKEYS_VAULT_PASSWORD
```

## Touch ID

On a Mac with Touch ID, unlock the vault with your fingerprint instead of typing the password:

```sh
mcpkeys biometric enable
mcpkeys biometric status
mcpkeys biometric disable
```

You can also turn it on under Settings in the desktop app. Once enabled, the desktop app offers "Unlock with Touch ID", and `mcpkeys login` and `mcpkeys start-mcp-server` ask for a fingerprint first and fall back to the password. Touch ID is skipped when `MCPKEYS_PASSWORD` or `--password-env` is used, and over SSH.

The vault key is encrypted with a key that stays in this Mac's Secure Enclave and only works after a fingerprint match. Your password always works, and is still required to delete a group or change the password. Adding or removing a fingerprint in macOS turns Touch ID unlock off until you enable it again.

Touch ID protects unlocking, not an open terminal session: `mcpkeys login` still stores a session file that only your user account can read, for up to 12 hours or until `mcpkeys logout`.

## Groups

Show status and secret counts:

```sh
mcpkeys status
```

List all groups:

```sh
mcpkeys groups
```

Create a group and switch to it:

```sh
mcpkeys group create work
```

Switch active group:

```sh
mcpkeys switch work
```

List or search another group without switching the active group:

```sh
mcpkeys -g work list
mcpkeys -g work search token
```

Both commands print keys only by default; add `--values` to print matching values. `-g` (or `--group`) also works after the command.

Delete a group:

```sh
mcpkeys group delete work
```

Deleting a group always asks for the vault password, even if you are already logged in for terminal commands.

Login and switch group immediately:

```sh
mcpkeys login --group work
```

## Commands

```text
mcpkeys app                  Open the desktop application
mcpkeys login                Unlock or create the vault for terminal commands
mcpkeys logout               Remove the terminal login session
mcpkeys status               Show active group and secret counts
mcpkeys switch <group>       Switch the active group
mcpkeys list                 List keys in the active group
mcpkeys list --values        List keys and values
mcpkeys search <query>       Search keys in the active group (case-insensitive)
mcpkeys search <query> -v    Search keys and print values
mcpkeys -g <group> list      List keys in a group without switching
mcpkeys -g <group> search <query>  Search keys in a group without switching
mcpkeys get <key>            Print a value from the active group
mcpkeys set <key> <value>    Set a key/value in the active group
mcpkeys delete <key>         Delete a key from the active group
mcpkeys groups               List all groups
mcpkeys biometric enable     Unlock with Touch ID on this Mac
mcpkeys biometric disable    Stop unlocking with Touch ID
mcpkeys biometric status     Show whether Touch ID is enabled
mcpkeys group create <name>  Create a group and switch to it
mcpkeys group delete <name>  Delete a group after verifying the vault password
mcpkeys start-mcp-server     Start the local MCP server for AI agents on port 8765
```

Use `mcpkeys --help` or `mcpkeys <command> --help` for the latest command help.

## Connecting AI Agents

MCPKeys has a local MCP server, so an AI agent such as Claude Code or Cursor can use the secrets you choose. Turn it on under Connections in the desktop app. It runs for as long as the app does, and MCPKeys remembers the choice. While the vault is locked, apps stay connected but every tool answers that MCPKeys is locked; unlock it and they can go on. Connecting a new app needs an unlocked vault. You can also run it from a terminal without the app:

```sh
mcpkeys start-mcp-server
mcpkeys start-mcp-server --port 8989
```

Give the agent the address. In Claude Code:

```sh
claude mcp add --transport http mcpkeys http://127.0.0.1:8765/mcp
```

In Cursor, add this to `mcp.json`:

```json
{ "mcpServers": { "mcpkeys": { "url": "http://127.0.0.1:8765/mcp" } } }
```

When the agent connects, it opens a page in your browser. Choose None, Read, or Read and write for each group and how long access lasts, then approve with Touch ID or your vault password. The agent signs in with OAuth, so there is no key to copy. Change or remove its access at any time under Connections; that counts from its next request. Renaming a group keeps access to it, deleting the group ends it, and importing a vault disconnects every app.

The server provides `list_groups`, `list_keys`, `search_keys`, `get_secret`, `set_secret`, and `delete_secret`.

What to know about security:

- The server listens on `127.0.0.1` only, checks the token and the group on every request, and stores only a hash of each token.
- An app chooses its own name, so only approve a request that you just started. The Touch ID prompt repeats the name and the access.
- Locking the vault removes its key from the server, so nothing can be read or changed until you unlock it.
- While the vault is unlocked and the server is on, a program on this computer can open the permission page and see your group names and how many secrets each has. It cannot see secret names or values without your approval.
- `mcpkeys start-mcp-server` keeps the vault key in memory. Restart it after changing the vault password.

API keys created with KS 0.1.5 or older keep working until they expire or you delete them under Connections. New ones cannot be created.

## Website

The website is plain HTML and CSS in `website/`. It has no build step; publish the folder as it is.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
