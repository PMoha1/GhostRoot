#!/usr/bin/env python3
"""APK capability & root-requirement discovery classifier for GhostRoot."""

from __future__ import annotations

import shlex
from typing import Any

# Curated packages known to legitimately host or consume root execution frameworks.
KNOWN_ROOT_UTILITIES: dict[str, str] = {
    "com.termux": "Terminal emulator & Linux shell (invokes su directly)",
    "com.termux.api": "Termux:API hardware bridge",
    "com.termux.boot": "Termux:Boot startup runner",
    "com.termux.tasker": "Termux:Tasker plugin",
    "com.topjohnwu.magisk": "Magisk Manager",
    "io.github.huskydg.magisk": "Kitsune Mask / Magisk Delta",
    "io.github.vvb2060.magisk": "Magisk Alpha",
    "me.weishu.kernelsu": "KernelSU Manager",
    "me.bmax.apatch": "APatch Manager",
    "org.lsposed.manager": "LSPosed Framework Manager",
    "io.github.lsposed.manager": "LSPosed Manager",
    "io.github.a13e300.ksuwebui": "KSU WebUI Standalone",
    "com.dergoogler.mmrl": "MMRL Module Manager",
    "com.dergoogler.mmrl.wx": "WebUI X Manager",
    "com.fox2code.mmm": "Fox's Magisk Module Manager",
    "bin.mt.plus": "MT Manager (Root file & APK editor)",
    "bin.mt.plus.canary": "MT Manager Canary",
    "com.ace.ex.file.manager": "Root-capable File Manager",
    "pl.solidexplorer2": "Solid Explorer",
    "com.mixplorer": "MiXplorer",
    "com.mixplorer.silver": "MiXplorer Silver",
    "com.speedsoftware.rootexplorer": "Root Explorer",
    "moe.shizuku.privileged.api": "Shizuku Server (optional root backend)",
    "dev.ukanth.ufirewall": "AFWall+ (iptables root firewall)",
    "org.swiftbackup": "Swift Backup",
    "com.keramidas.TitaniumBackup": "Titanium Backup",
    "eu.thedarken.sdm": "SD Maid (system cleaner)",
    "eu.thedarken.sdmse": "SD Maid SE",
    "com.arlosoft.macrodroid": "MacroDroid (optional root actions)",
    "net.dinglisch.android.taskerm": "Tasker (optional root actions)",
    "ru.meefik.busybox": "BusyBox Installer",
    "stericson.busybox": "BusyBox",
    "com.franco.kernel": "Franco Kernel Manager",
    "flar2.exkernelmanager": "EX Kernel Manager",
    "com.smartpack.kernelmanager": "SmartPack Kernel Manager",
    "com.oasisfeng.greenify": "Greenify (optional root boost)",
    "com.p0ison.kernelsu": "KernelSU utility",
    "com.pmoha1.ghostroot_app": "GhostRoot Zero-Trust Controller",
}

STRICT_PROTECTED_HINTS: set[str] = {
    "com.whatsapp",
    "com.whatsapp.w4b",
    "com.ahd.jaib",
    "com.ama.wecashmobileapp",
    "com.binance.dev",
    "com.binance.us",
    "sohailmobily.s2d.com",
    "gr.nikolasspyr.integritycheck",
    "com.henrikherzig.playintegritychecker",
    "io.github.vvb2060.keyattestation",
    "com.google.android.apps.walletnfcrel",
    "com.google.android.apps.nbu.paisa.user",
    "com.azure.authenticator",
}


def scan_installed_root_capabilities(
    adb: Any,
    packages: list[str],
    deep_dex: bool = False,
    allowlist: set[str] | None = None,
    su_uids: set[int] | None = None,
    pkg_uids: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Classify installed third-party APKs into allowlisted, root-capable candidates, and stealth-strict."""
    allow = allowlist or set()
    granted_uids = su_uids or set()
    uids = pkg_uids or {}

    dex_clause = (
        'dex=$(timeout 2 unzip -p "$apk" classes.dex classes2.dex 2>/dev/null '
        '| tr "\\0" "\\n" '
        '| grep -a -F -o '
        '-e "Lcom/topjohnwu/superuser/" '
        '-e "Leu/chainfire/libsuperuser/" '
        '-e "Lcom/stericson/RootTools/" '
        '-e "Lcom/stericson/RootShell/" '
        '-e "Lcom/scottyab/rootbeer/" '
        '| sort -u | tr "\\n" ",");'
        if deep_dex
        else 'dex="";'
    )

    pkg_list_quoted = " ".join(shlex.quote(p) for p in packages)
    skip_deep = set(STRICT_PROTECTED_HINTS) | set(KNOWN_ROOT_UTILITIES) | allow
    protected_case = "|".join(shlex.quote(p) for p in sorted(skip_deep))
    deep_guard = (
        f'case "$p" in {protected_case}|org.chromium.webapk.*) dex="" ;; *) {dex_clause} ;; esac'
        if deep_dex
        else dex_clause
    )
    scan_script = f"""
for p in {pkg_list_quoted}; do
  apk=$(pm path "$p" 2>/dev/null | head -n1 | cut -d: -f2)
  [ -n "$apk" ] || continue
  mf=$(timeout 3 unzip -p "$apk" AndroidManifest.xml 2>/dev/null | tr -d "\\0" | grep -a -F -o -e "ACCESS_SUPERUSER" -e "xposedmodule" -e "shizuku" | sort -u | tr "\\n" ",")
  {deep_guard}
  echo "$p|$mf|$dex"
done
"""
    raw = adb.su(scan_script)
    parsed: dict[str, tuple[set[str], set[str]]] = {}
    for line in raw.splitlines():
        parts = line.split("|", 2)
        if len(parts) != 3:
            continue
        pkg = parts[0].strip()
        mf_tags = {t for t in parts[1].split(",") if t}
        dex_tags = {t for t in parts[2].split(",") if t}
        parsed[pkg] = (mf_tags, dex_tags)

    active_allowed: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    shizuku_clients: list[dict[str, Any]] = []
    xposed_modules: list[dict[str, Any]] = []
    stealth_apps: list[str] = []

    for pkg in packages:
        mf_tags, dex_tags = parsed.get(pkg, (set(), set()))
        uid = uids.get(pkg)
        has_su_policy = uid is not None and uid in granted_uids
        is_allowed = pkg in allow

        has_anti_root_dex = any("rootbeer" in t for t in dex_tags)
        has_exec_dex = any(
            sig in t
            for t in dex_tags
            for sig in ("topjohnwu/superuser", "libsuperuser", "RootTools", "RootShell")
        )
        known_desc = KNOWN_ROOT_UTILITIES.get(pkg, "")

        if is_allowed or has_su_policy:
            active_allowed.append({
                "package": pkg,
                "uid": uid,
                "in_allowlist": is_allowed,
                "su_policy_granted": has_su_policy,
                "reason": known_desc or "Explicit allowlist / Magisk SU granted",
            })
            continue

        if "xposedmodule" in mf_tags:
            xposed_modules.append({
                "package": pkg,
                "reason": "LSPosed/Xposed module metadata in AndroidManifest.xml",
            })
            continue

        if (pkg not in STRICT_PROTECTED_HINTS) and not has_anti_root_dex and (
            "ACCESS_SUPERUSER" in mf_tags or has_exec_dex or known_desc
        ):
            reasons: list[str] = []
            if "ACCESS_SUPERUSER" in mf_tags:
                reasons.append("Manifest: ACCESS_SUPERUSER")
            if has_exec_dex:
                reasons.append("DEX: root execution library")
            if known_desc:
                reasons.append(f"Registry: {known_desc}")
            candidates.append({
                "package": pkg,
                "uid": uid,
                "confidence": "high" if ("ACCESS_SUPERUSER" in mf_tags or has_exec_dex or pkg == "com.termux") else "medium",
                "reasons": reasons,
            })
            continue

        if "shizuku" in mf_tags and pkg != "moe.shizuku.privileged.api":
            shizuku_clients.append({
                "package": pkg,
                "reason": "Uses Shizuku Binder API (does NOT require direct Magisk su access)",
            })
            stealth_apps.append(pkg)
            continue

        stealth_apps.append(pkg)

    return {
        "active_allowed": active_allowed,
        "root_candidates": candidates,
        "xposed_modules": xposed_modules,
        "shizuku_clients": shizuku_clients,
        "stealth_apps_count": len(stealth_apps),
        "stealth_apps": stealth_apps,
    }


def render_guard_script() -> str:
    """Return Magisk service.d boot guard script that enforces Default-Deny for newly installed apps."""
    return r"""#!/system/bin/sh
# GhostRoot Zero-Trust Boot Guard (/data/adb/service.d/ghostroot_guard.sh)
# Automatically isolates any newly installed 3rd-party app not in /data/adb/ghostroot/allowlist.txt

ALLOWLIST="/data/adb/ghostroot/allowlist.txt"
TARGET="/data/adb/tricky_store/target.txt"

until [ "$(getprop sys.boot_completed)" = "1" ]; do
    sleep 2
done
sleep 3

command -v magisk >/dev/null 2>&1 || exit 0
mkdir -p /data/adb/ghostroot
[ -f "$ALLOWLIST" ] || printf "com.termux\n" > "$ALLOWLIST"

# Keep Enforce DenyList OFF so Zygisk Assistant + PIF operate cleanly
if magisk --denylist status >/dev/null 2>&1; then
    magisk --denylist disable >/dev/null 2>&1 || true
fi

ALLOW_SET=$(grep -vE '^\s*(#|$)' "$ALLOWLIST" | tr '\r\n' ' ')
is_allowed() {
    case " $ALLOW_SET " in
        *" $1 "*) return 0 ;;
        *) return 1 ;;
    esac
}

HAVE_DL=$(magisk --denylist ls 2>/dev/null)
HAVE_TS=""
[ -f "$TARGET" ] && HAVE_TS=$(cat "$TARGET")

for pkg in $(pm list packages -3 2>/dev/null | sed 's/^package://'); do
    if [ "$pkg" = "com.pmoha1.ghostroot_app" ] || is_allowed "$pkg"; then
        continue
    fi
    case "$HAVE_DL" in
        *"$pkg|$pkg"*) : ;;
        *) magisk --denylist add "$pkg" "$pkg" >/dev/null 2>&1 || true ;;
    esac
    if [ -d /data/adb/tricky_store ]; then
        if ! printf '%s\n' "$HAVE_TS" | grep -qxE "${pkg}[!?]?"; then
            echo "$pkg" >> "$TARGET"
        fi
    fi
done
"""
