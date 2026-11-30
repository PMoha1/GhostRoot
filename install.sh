#!/usr/bin/env bash
# ==============================================================================
# GhostRoot — Universal AI Agent Skill & ADB Root-Stealth CLI Installer
# Developed by Mohammed Yaqeen (PMoha1)
# ==============================================================================
set -e

REPO_URL="https://github.com/PMoha1/GhostRoot.git"
INSTALL_DIR="$HOME/.gemini/config/skills/ghostroot"
BIN_DIR="$HOME/.local/bin"

echo "=================================================================="
echo "GhostRoot — Zero-Trust Android Root Stealth & Selective Access"
echo "Developed by PMoha1 | Offensive AI & Mobile Security Engineering"
echo "=================================================================="

mkdir -p "$BIN_DIR" "$HOME/.gemini/config/skills"

if [ -d "$INSTALL_DIR/.git" ]; then
    echo "[*] Updating existing GhostRoot installation..."
    cd "$INSTALL_DIR" && git pull --quiet origin main
else
    echo "[*] Cloning GhostRoot into AI skills directory..."
    rm -rf "$INSTALL_DIR"
    git clone --quiet "$REPO_URL" "$INSTALL_DIR"
fi

cd "$INSTALL_DIR"
chmod +x bin/ghostroot scripts/*.py

echo "[*] Linking CLI command into $BIN_DIR/ghostroot..."
ln -sf "$INSTALL_DIR/bin/ghostroot" "$BIN_DIR/ghostroot"

if [ -d "$HOME/.hermes" ]; then
    mkdir -p "$HOME/.hermes/skills"
    ln -sfn "$INSTALL_DIR" "$HOME/.hermes/skills/ghostroot"
    echo "[+] Linked skill to Hermes Agent (~/.hermes/skills/ghostroot)"
fi

if [ -d "$HOME/.claude" ]; then
    mkdir -p "$HOME/.claude/skills"
    ln -sfn "$INSTALL_DIR" "$HOME/.claude/skills/ghostroot"
    echo "[+] Linked skill to Claude Agent (~/.claude/skills/ghostroot)"
fi

echo "=================================================================="
echo "[+] Installation complete!"
echo "    Run: ghostroot audit"
echo "    Or enforce global stealth for Termux only:"
echo "         ghostroot stealth-all --only com.termux"
echo "=================================================================="
