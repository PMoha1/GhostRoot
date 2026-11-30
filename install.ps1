# ==============================================================================
# GhostRoot — Windows AI Agent Skill & ADB Root-Stealth CLI Installer
# Developed by Mohammed Yaqeen (PMoha1)
# ==============================================================================
$ErrorActionPreference = "Stop"

$RepoUrl = "https://github.com/PMoha1/GhostRoot.git"
$InstallDir = "$HOME\.gemini\config\skills\ghostroot"

Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "GhostRoot — Zero-Trust Android Root Stealth Installer (Windows)" -ForegroundColor Yellow
Write-Host "Developed by PMoha1 | Offensive AI & Mobile Security Engineering" -ForegroundColor Green
Write-Host "==================================================================" -ForegroundColor Cyan

if (-not (Test-Path "$HOME\.gemini\config\skills")) {
    New-Item -ItemType Directory -Force -Path "$HOME\.gemini\config\skills" | Out-Null
}

if (Test-Path "$InstallDir\.git") {
    Write-Host "[*] Updating existing GhostRoot..." -ForegroundColor Cyan
    Set-Location $InstallDir
    git pull --quiet origin main
} else {
    Write-Host "[*] Cloning GhostRoot..." -ForegroundColor Cyan
    if (Test-Path $InstallDir) { Remove-Item -Recurse -Force $InstallDir }
    git clone --quiet $RepoUrl $InstallDir
}

$BinDir = "$InstallDir\bin"
$CurrentPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($CurrentPath -notlike "*$BinDir*") {
    Write-Host "[*] Adding $BinDir to User PATH..." -ForegroundColor Cyan
    [Environment]::SetEnvironmentVariable("Path", "$CurrentPath;$BinDir", "User")
    $env:Path += ";$BinDir"
}

Write-Host "[+] GhostRoot installed! Run: ghostroot audit" -ForegroundColor Green
