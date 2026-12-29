#!/usr/bin/env bash
set -euo pipefail

APP_NAME="MCPKeys"
APP_ID="mcpkeys"
BIN_NAME="mcpkeys"

fail() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

# The `ks` command is left over from when MCPKeys was called KS.
remove_commands() {
    local bin_dir="$1" binary="$2"

    if [ -L "$bin_dir/$BIN_NAME" ]; then
        rm -f "$bin_dir/$BIN_NAME"
    fi
    if [ -L "$bin_dir/ks" ] && [ "$(readlink "$bin_dir/ks")" = "$binary" ]; then
        rm -f "$bin_dir/ks"
    fi
}

uninstall_linux() {
    local xdg_data="${XDG_DATA_HOME:-$HOME/.local/share}"
    local install_dir="${MCPKEYS_INSTALL_DIR:-$xdg_data/$APP_ID}"
    local bin_dir="${MCPKEYS_BIN_DIR:-$HOME/.local/bin}"
    local desktop_file="$xdg_data/applications/$APP_ID.desktop"
    local icon_file="$xdg_data/icons/hicolor/256x256/apps/$APP_ID.png"

    rm -f "$desktop_file" "$icon_file"
    remove_commands "$bin_dir" "$install_dir/$BIN_NAME"
    if [ -d "$install_dir" ]; then
        rm -f "$install_dir/$BIN_NAME" "$install_dir/uninstall.sh"
        rmdir "$install_dir" 2>/dev/null || true
    fi

    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database "$xdg_data/applications" >/dev/null 2>&1 || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        gtk-update-icon-cache -q "$xdg_data/icons/hicolor" >/dev/null 2>&1 || true
    fi

    printf '%s uninstalled.\n' "$APP_NAME"
}

uninstall_macos() {
    local app_dir="${MCPKEYS_APP_DIR:-$HOME/Applications/$APP_NAME.app}"
    local bin_dir="${MCPKEYS_BIN_DIR:-$HOME/.local/bin}"

    case "$app_dir" in
        ""|"/"|"$HOME") fail "refusing to remove unsafe app path: $app_dir" ;;
    esac

    remove_commands "$bin_dir" "$app_dir/Contents/MacOS/$BIN_NAME"
    # Made by "Always running".
    rm -f "$HOME/Library/LaunchAgents/com.sauravniraula.mcpkeys.plist"
    if [ -d "$app_dir" ]; then
        rm -rf "$app_dir"
    fi

    printf '%s uninstalled.\n' "$APP_NAME"
}

case "$(uname -s)" in
    Linux*) uninstall_linux ;;
    Darwin*) uninstall_macos ;;
    *) fail "uninstall.sh supports Linux and macOS. Use uninstall.ps1 on Windows." ;;
esac
