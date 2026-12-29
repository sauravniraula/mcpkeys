# KS

KS is an encrypted key store with both a desktop app and a terminal CLI.

Secrets are stored locally in an encrypted vault. Running `ks` with no command opens the desktop app; running CLI commands lets you manage the same vault from a terminal.

## Desktop App

```sh
ks
```

or:

```sh
ks app
```

The desktop app can create or unlock the vault, manage groups, search all secrets, add, edit, move and delete them, and connect AI agents. It follows the light or dark appearance of your system unless you choose one under Settings.

### Desktop View

![KS desktop app showing groups, secrets, and the editor](desktop-view.png)

## Install From Source

Build and install both the desktop app and the `ks` terminal command:

```sh
./scripts/install-local.sh
```

On macOS this installs `KS.app` to `~/Applications/KS.app` and links `ks` into `~/.local/bin`. On Linux it installs the binary, desktop entry, and icon under the usual per-user locations.

Build requirements besides Rust:

- macOS: Xcode command line tools (`xcode-select --install`).
- Linux: the GTK 3, WebKitGTK 4.1 and xdo development packages (`libgtk-3-dev libwebkit2gtk-4.1-dev libxdo-dev` on Debian and Ubuntu). Prebuilt binaries need the matching runtime libraries.
- Windows: the WebView2 runtime, which Windows 11 includes.

The desktop app uses [Tauri](https://tauri.app). Its UI is plain HTML, CSS and JavaScript in `ui/`, embedded into the `ks` binary, so there is no separate frontend build step.

To install only the terminal command:

```sh
./scripts/install-local.sh --cli-only
```

Make sure the chosen bin directory is on your `PATH`. By default that is `~/.local/bin`; you can override it:

```sh
KS_BIN_DIR="$HOME/bin" ./scripts/install-local.sh --cli-only
```

## CLI Quick Start

Create or unlock the vault for terminal commands:

```sh
ks login
```

Set a secret:

```sh
ks set github_token ghp_example
```

List secret keys:

```sh
ks list
```

Search secret keys (case-insensitive):

```sh
ks search token
```

Read a secret value:

```sh
ks get github_token
```

Delete a secret:

```sh
ks delete github_token
```

End the terminal session:

```sh
ks logout
```

## Login And Sessions

Most CLI commands use a terminal login session, so run `ks login` first. If no vault exists yet, `ks login` creates one and prompts for a new password.

You can provide the password through `KS_PASSWORD`:

```sh
KS_PASSWORD='your-password' ks login
```

Or specify another environment variable:

```sh
KS_VAULT_PASSWORD='your-password' ks login --password-env KS_VAULT_PASSWORD
```

## Touch ID

On a Mac with Touch ID, unlock the vault with your fingerprint instead of typing the password:

```sh
ks biometric enable
ks biometric status
ks biometric disable
```

You can also turn it on under Settings in the desktop app. Once enabled, the desktop app offers "Unlock with Touch ID", and `ks login` and `ks start-mcp-server` ask for a fingerprint first and fall back to the password. Touch ID is skipped when `KS_PASSWORD` or `--password-env` is used, and over SSH.

The vault key is encrypted with a key that stays in this Mac's Secure Enclave and only works after a fingerprint match. Your password always works, and is still required to delete a group or change the password. Adding or removing a fingerprint in macOS turns Touch ID unlock off until you enable it again.

Touch ID protects unlocking, not an open terminal session: `ks login` still stores a session file that only your user account can read, for up to 12 hours or until `ks logout`.

## Groups

Show status and secret counts:

```sh
ks status
```

List all groups:

```sh
ks groups
```

Create a group and switch to it:

```sh
ks group create work
```

Switch active group:

```sh
ks switch work
```

List or search another group without switching the active group:

```sh
ks -g work list
ks -g work search token
```

Both commands print keys only by default; add `--values` to print matching values. `-g` (or `--group`) also works after the command.

Delete a group:

```sh
ks group delete work
```

Deleting a group always asks for the vault password, even if you are already logged in for terminal commands.

Login and switch group immediately:

```sh
ks login --group work
```

## Commands

```text
ks app                  Open the desktop application
ks login                Unlock or create the vault for terminal commands
ks logout               Remove the terminal login session
ks status               Show active group and secret counts
ks switch <group>       Switch the active group
ks list                 List keys in the active group
ks list --values        List keys and values
ks search <query>       Search keys in the active group (case-insensitive)
ks search <query> -v    Search keys and print values
ks -g <group> list      List keys in a group without switching
ks -g <group> search <query>  Search keys in a group without switching
ks get <key>            Print a value from the active group
ks set <key> <value>    Set a key/value in the active group
ks delete <key>         Delete a key from the active group
ks groups               List all groups
ks biometric enable     Unlock with Touch ID on this Mac
ks biometric disable    Stop unlocking with Touch ID
ks biometric status     Show whether Touch ID is enabled
ks group create <name>  Create a group and switch to it
ks group delete <name>  Delete a group after verifying the vault password
ks start-mcp-server     Start the local MCP server for AI agents on port 8765
```

Use `ks --help` or `ks <command> --help` for the latest command help.

## Connecting AI Agents

KS has a local MCP server, so an AI agent such as Claude Code or Cursor can use the secrets you choose. Turn it on under Connections in the desktop app. It runs while the vault is unlocked, and KS remembers the choice. You can also run it from a terminal without the app:

```sh
ks start-mcp-server
ks start-mcp-server --port 8989
```

Give the agent the address. In Claude Code:

```sh
claude mcp add --transport http ks http://127.0.0.1:8765/mcp
```

In Cursor, add this to `mcp.json`:

```json
{ "mcpServers": { "ks": { "url": "http://127.0.0.1:8765/mcp" } } }
```

When the agent connects, it opens a page in your browser. Choose None, Read, or Read and write for each group and how long access lasts, then approve with Touch ID or your vault password. The agent signs in with OAuth, so there is no key to copy. Change or remove its access at any time under Connections; that counts from its next request. Renaming a group keeps access to it, deleting the group ends it, and importing a vault disconnects every app.

The server provides `list_groups`, `list_keys`, `search_keys`, `get_secret`, `set_secret`, and `delete_secret`.

What to know about security:

- The server listens on `127.0.0.1` only, checks the token and the group on every request, and stores only a hash of each token.
- An app chooses its own name, so only approve a request that you just started. The Touch ID prompt repeats the name and the access.
- While the server is on, a program on this computer can open the permission page and see your group names and how many secrets each has. It cannot see secret names or values without your approval.
- `ks start-mcp-server` keeps the vault key in memory. Restart it after changing the vault password.

API keys created with KS 0.1.5 or older keep working until they expire or you delete them under Connections. New ones cannot be created.

## Website

The website is plain HTML and CSS in `website/`. It has no build step; publish the folder as it is.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
