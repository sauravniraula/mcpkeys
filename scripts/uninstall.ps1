$ErrorActionPreference = "Stop"

$AppName = "MCPKeys"
$InstallRoot = if ($env:MCPKEYS_INSTALL_DIR) { $env:MCPKEYS_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\MCPKeys" }
$StartMenuShortcut = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\MCPKeys.lnk"
$DesktopShortcut = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::DesktopDirectory)) "MCPKeys.lnk"

Remove-Item -LiteralPath $StartMenuShortcut -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $DesktopShortcut -Force -ErrorAction SilentlyContinue

if (Test-Path -LiteralPath $InstallRoot) {
    Remove-Item -LiteralPath $InstallRoot -Recurse -Force
}

Write-Host "$AppName uninstalled."
