#!/usr/bin/env python3
"""GhostRoot — Autonomous Android Zero-Trust Root Stealth & Selective Access Orchestrator."""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from typing import Any

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from pif_keybox_lib import (  # noqa: E402
    audit_pif_props,
    fetch_pixel_canary_pif,
    format_pif_prop,
    validate_keybox_xml,
)
from root_discovery import (  # noqa: E402
    render_guard_script,
    scan_installed_root_capabilities,
)

PKG_RE = re.compile(r"^[A-Za-z0-9._:]+$")
ALLOWLIST_PATH = "/data/adb/ghostroot/allowlist.txt"
GUARD_PATH = "/data/adb/service.d/ghostroot_guard.sh"

DEFAULT_ALLOWLIST = [
    "com.termux",
    "org.lsposed.manager",
    "es.chiteroman.bootloaderspoofer",
    "moe.shizuku.privileged.api",
]

PLAY_DENYLIST_PAIRS: list[tuple[str, str]] = [
    ("com.google.android.gms", "com.google.android.gms"),
    ("com.google.android.gms", "com.google.android.gms.unstable"),
    ("com.google.android.gms", "com.google.android.gms.persistent"),
    ("com.google.android.gms", "com.google.android.gms.ui"),
    ("com.google.android.gms", "com.google.android.gms:snet"),
    ("com.google.android.gsf", "com.google.android.gsf"),
    ("com.android.vending", "com.android.vending"),
    ("com.android.vending", "com.android.vending:background"),
]

DEFAULT_FORCED_TARGETS = [
    "com.android.vending",
    "com.google.android.gsf",
    "com.google.android.gms",
    "com.google.android.ims",
    "gr.nikolasspyr.integritycheck",
    "com.henrikherzig.playintegritychecker",
    "io.github.vvb2060.keyattestation",
    "icu.nullptr.nativetest",
    "com.reveny.nativecheck",
    "com.zhenxi.hunter",
    "io.liankong.riskdetector",
    "luna.safe.luna",
    "com.whatsapp",
    "com.whatsapp.w4b",
]

DEFAULT_SENSITIVE_HINTS = [
    "com.ahd.jaib",
    "com.ama.wecashmobileapp",
    "com.binance.dev",
    "com.binance.us",
    "sohailmobily.s2d.com",
    "com.google.android.apps.walletnfcrel",
    "com.google.android.apps.nbu.paisa.user",
]

HIGH_RISK_LSPOSED_TARGETS = {
    "com.whatsapp",
    "com.whatsapp.w4b",
    "gr.nikolasspyr.integritycheck",
    "com.henrikherzig.playintegritychecker",
    "com.google.android.gms",
    "com.android.vending",
}

LEAK_MAP_RE = re.compile(r"(magisk|zygisk|lsposed|xposed|shamiko|tricky|bootloaderspoofer|riru)", re.I)
LEAK_MOUNT_RE = re.compile(r"(magisk|/data/adb|/debug_ramdisk|lsposed|KSU|APatch)", re.I)


def validate_identifier(name: str) -> str:
    """Validate Android package or process identifier before shell usage."""
    if not name or not PKG_RE.match(name):
        raise ValueError(f"Invalid Android package/process identifier: {name!r}")
    return name


class AdbClient:
    """Minimal safe ADB + Magisk root wrapper."""

    def __init__(self, serial: str | None = None) -> None:
        self.serial = serial or self._resolve_serial()

    @staticmethod
    def _resolve_serial() -> str:
        res = subprocess.run(["adb", "devices"], text=True, capture_output=True, check=False)
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip() or "adb devices failed")
        online = [
            line.split()[0]
            for line in res.stdout.splitlines()[1:]
            if line.strip() and "\tdevice" in line
        ]
        if not online:
            raise RuntimeError("No authorized ADB device connected")
        if len(online) > 1:
            raise RuntimeError(f"Multiple ADB devices found ({', '.join(online)}); pass --serial")
        return online[0]

    def run(self, cmd_args: list[str], input_text: str | None = None, check: bool = False) -> subprocess.CompletedProcess[str]:
        """Run raw adb subcommand targeting the selected device."""
        proc = subprocess.run(
            ["adb", "-s", self.serial, *cmd_args],
            input=input_text,
            text=True,
            capture_output=True,
            check=False,
        )
        if check and proc.returncode != 0:
            raise RuntimeError(f"adb {' '.join(cmd_args)} failed: {proc.stderr.strip() or proc.stdout.strip()}")
        return proc

    def shell(self, script: str, check: bool = False) -> str:
        """Run a non-root ADB shell script."""
        proc = self.run(["shell", script], check=check)
        return proc.stdout

    def su(self, script: str, check: bool = False) -> str:
        """Run a root command through su -c safely quoted."""
        proc = self.run(["shell", f"su -c {shlex.quote(script)}"], check=check)
        if check and "Permission denied" in proc.stderr:
            raise RuntimeError("su root access denied on device")
        return proc.stdout

    def su_ok(self, script: str) -> tuple[int, str, str]:
        """Run root command and return exit code, stdout, stderr."""
        proc = self.run(["shell", f"su -c {shlex.quote(script)}"], check=False)
        return proc.returncode, proc.stdout, proc.stderr

    def read_root_file(self, remote_path: str) -> str | None:
        """Read a root-owned text file safely via base64 if needed."""
        quoted = shlex.quote(remote_path)
        rc, out, _ = self.su_ok(f"[ -f {quoted} ] && cat {quoted}")
        if rc != 0:
            return None
        return out

    def write_root_file(self, remote_path: str, content: str, mode: str = "0644") -> None:
        """Write file atomically on Android via push to /data/local/tmp then su mv."""
        parent = os.path.dirname(remote_path)
        tmp_remote = f"/data/local/tmp/.gr_tmp_{os.getpid()}_{int(time.time() * 1000)}"
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", delete=False) as tf:
            tf.write(content)
            local_path = tf.name
        try:
            self.run(["push", local_path, tmp_remote], check=True)
            cmd = (
                f"mkdir -p {shlex.quote(parent)} && "
                f"mv -f {shlex.quote(tmp_remote)} {shlex.quote(remote_path)} && "
                f"chmod {shlex.quote(mode)} {shlex.quote(remote_path)}"
            )
            rc, _, err = self.su_ok(cmd)
            if rc != 0:
                raise RuntimeError(f"Failed writing {remote_path}: {err.strip()}")
        finally:
            if os.path.exists(local_path):
                os.unlink(local_path)
            self.su_ok(f"rm -f {shlex.quote(tmp_remote)}")


def detect_hidden_magisk_pkg(adb: AdbClient) -> str | None:
    """Detect installed or repackaged Magisk Manager package name without hardcoding."""
    rc, out, _ = adb.su_ok("pm path com.topjohnwu.magisk 2>/dev/null")
    if rc == 0 and out.strip():
        return "com.topjohnwu.magisk"

    rc, out, _ = adb.su_ok("magisk --sqlite \"SELECT value FROM strings WHERE key='requester';\" 2>/dev/null")
    if rc == 0 and "value=" in out:
        pkg = out.strip().split("=", 1)[1].strip()
        if PKG_RE.match(pkg):
            return pkg
    return None


def get_third_party_packages(adb: AdbClient) -> list[str]:
    """Return sorted list of third-party installed packages (`pm list packages -3`)."""
    out = adb.su("pm list packages -3 2>/dev/null | sed 's/^package://'")
    pkgs = sorted({line.strip() for line in out.splitlines() if PKG_RE.match(line.strip())})
    return pkgs


def get_all_package_uids(adb: AdbClient) -> dict[str, int]:
    """Resolve package -> UID mapping in a single ADB read of packages.list."""
    raw = adb.su("cat /data/system/packages.list 2>/dev/null")
    mapping: dict[str, int] = {}
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) >= 2 and PKG_RE.match(parts[0]) and parts[1].isdigit():
            mapping[parts[0]] = int(parts[1])
    return mapping


def get_package_uid(adb: AdbClient, pkg: str) -> int | None:
    """Resolve Android app UID for package name."""
    validate_identifier(pkg)
    uid = get_all_package_uids(adb).get(pkg)
    if uid is not None:
        return uid
    out2 = adb.su(f"pm list packages -3 -U {shlex.quote(pkg)} 2>/dev/null")
    match = re.search(r"\buid:(\d+)\b", out2)
    return int(match.group(1)) if match else None


def get_magisk_state(adb: AdbClient) -> dict[str, Any]:
    """Collect Magisk version, settings, policies, and denylist."""
    ver = adb.su("magisk -v 2>/dev/null; magisk -V 2>/dev/null").splitlines()
    settings_raw = adb.su("magisk --sqlite \"SELECT key, value FROM settings;\" 2>/dev/null")
    settings: dict[str, str] = {}
    for line in settings_raw.splitlines():
        m = re.match(r"key=([^|]+)\|value=(.+)$", line.strip())
        if m:
            settings[m.group(1)] = m.group(2)

    policies_raw = adb.su("magisk --sqlite \"SELECT uid, policy, until, logging, notification FROM policies;\" 2>/dev/null")
    policies: list[dict[str, int]] = []
    for line in policies_raw.splitlines():
        row: dict[str, int] = {}
        for part in line.strip().split("|"):
            if "=" in part:
                k, v = part.split("=", 1)
                if v.lstrip("-").isdigit():
                    row[k] = int(v)
        if "uid" in row:
            policies.append(row)

    dl_status_rc, _, _ = adb.su_ok("magisk --denylist status >/dev/null 2>&1")
    dl_ls = [l.strip() for l in adb.su("magisk --denylist ls 2>/dev/null").splitlines() if "|" in l]
    return {
        "version_name": ver[0].strip() if len(ver) >= 1 else "unknown",
        "version_code": ver[1].strip() if len(ver) >= 2 else "unknown",
        "denylist_enforced": dl_status_rc == 0,
        "settings": settings,
        "policies": policies,
        "denylist_entries": dl_ls,
        "denylist_packages": sorted({entry.split("|", 1)[0] for entry in dl_ls}),
    }


def inspect_lsposed_scope(adb: AdbClient) -> dict[str, Any]:
    """Inspect LSPosed enabled modules and scoped packages via safe read-only WAL pull."""
    info: dict[str, Any] = {"running": False, "modules": [], "warnings": []}
    pids = adb.su("pidof lspd 2>/dev/null").strip()
    info["running"] = bool(pids)

    rc, _, _ = adb.su_ok("[ -f /data/adb/lspd/config/modules_config.db ]")
    if rc != 0:
        return info

    remote_dir = f"/data/local/tmp/.gr_lsp_{os.getpid()}"
    with tempfile.TemporaryDirectory(prefix="ghostroot_lsp_") as tmpdir:
        adb.su_ok(
            f"mkdir -p {shlex.quote(remote_dir)} && "
            f"cp /data/adb/lspd/config/modules_config.db* {shlex.quote(remote_dir)}/ && "
            f"chmod 644 {shlex.quote(remote_dir)}/*"
        )
        try:
            for suffix in ("", "-wal", "-shm"):
                rfile = f"{remote_dir}/modules_config.db{suffix}"
                adb.run(["pull", rfile, os.path.join(tmpdir, f"modules_config.db{suffix}")])
            db_path = os.path.join(tmpdir, "modules_config.db")
            if not os.path.exists(db_path):
                return info
            conn = sqlite3.connect(db_path)
            cur = conn.cursor()
            state_map = {
                (pkg, uid): bool(en)
                for pkg, uid, en in cur.execute("SELECT module_pkg_name, user_id, enabled FROM modules_state")
            }
            scope_rows = list(cur.execute("SELECT module_pkg_name, app_pkg_name, user_id FROM scope"))
            modules = list(cur.execute("SELECT module_pkg_name, apk_path FROM modules"))
            conn.close()

            for mod_pkg, apk_path in modules:
                enabled = state_map.get((mod_pkg, 0), False)
                apps = sorted({app for m, app, _ in scope_rows if m == mod_pkg})
                info["modules"].append({
                    "module": mod_pkg,
                    "apk_path": apk_path,
                    "enabled": enabled,
                    "scope": apps,
                })
                if enabled:
                    risky = sorted(set(apps) & HIGH_RISK_LSPOSED_TARGETS)
                    if risky:
                        info["warnings"].append(
                            f"LSPosed module {mod_pkg} is hooked into {risky}; if TrickyStore/TEESimulator is active, "
                            "disable that scope in LSPosed Manager to prevent ART Xposed detection"
                        )
        finally:
            adb.su_ok(f"rm -rf {shlex.quote(remote_dir)}")
    return info


def check_process_leaks(adb: AdbClient, packages: list[str]) -> dict[str, Any]:
    """Check running process maps & mountinfo for root, Magisk, Zygisk, or LSPosed leaks."""
    results: dict[str, Any] = {}
    for pkg in packages:
        validate_identifier(pkg)
        pids_raw = adb.su(f"pidof {shlex.quote(pkg)} 2>/dev/null").strip()
        if not pids_raw:
            results[pkg] = {"running": False, "clean": None, "map_hits": [], "mount_hits": []}
            continue
        pid = pids_raw.split()[0]
        maps_txt = adb.su(f"cat /proc/{pid}/maps 2>/dev/null")
        mounts_txt = adb.su(f"cat /proc/{pid}/mountinfo 2>/dev/null")
        map_hits = [line.strip() for line in maps_txt.splitlines() if LEAK_MAP_RE.search(line)]
        mount_hits = [line.strip() for line in mounts_txt.splitlines() if LEAK_MOUNT_RE.search(line)]
        results[pkg] = {
            "running": True,
            "pid": int(pid),
            "clean": len(map_hits) == 0 and len(mount_hits) == 0,
            "map_hits": map_hits[:15],
            "mount_hits": mount_hits[:15],
        }
    return results


def parse_target_txt(raw: str) -> dict[str, str]:
    """Parse /data/adb/tricky_store/target.txt preserving mode suffix ('', '!', '?')."""
    entries: dict[str, str] = {}
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.endswith(("!", "?")):
            pkg, mode = s[:-1], s[-1]
        else:
            pkg, mode = s, ""
        if PKG_RE.match(pkg):
            entries[pkg] = mode
    return entries


def cmd_audit(adb: AdbClient, args: argparse.Namespace) -> int:
    """Run full Zero-Trust root stealth, integrity, and attestation audit."""
    props_out = adb.su(
        "getprop ro.product.model; getprop ro.product.device; "
        "getprop ro.build.version.release; getprop ro.build.version.sdk; "
        "getprop ro.boot.vbmeta.digest; getenforce"
    ).splitlines()
    model, device, release, sdk_str, vbmeta, selinux = (props_out + [""] * 6)[:6]
    device_sdk = int(sdk_str) if sdk_str.isdigit() else None

    magisk = get_magisk_state(adb)
    hidden_magisk = detect_hidden_magisk_pkg(adb)
    user_pkgs = get_third_party_packages(adb)

    modules_out = adb.su(
        "for m in /data/adb/modules/*; do "
        "[ -d \"$m\" ] || continue; "
        "dis=0; [ -f \"$m/disable\" ] && dis=1; "
        "name=$(sed -n 's/^name=//p' \"$m/module.prop\" 2>/dev/null | head -n1); "
        "ver=$(sed -n 's/^version=//p' \"$m/module.prop\" 2>/dev/null | head -n1); "
        "echo \"$(basename \"$m\")|$dis|$name|$ver\"; done"
    )
    modules = []
    for line in modules_out.splitlines():
        parts = line.split("|", 3)
        if len(parts) == 4:
            modules.append({
                "id": parts[0],
                "disabled": parts[1] == "1",
                "name": parts[2],
                "version": parts[3],
            })

    ts_pids = adb.su("pidof TrickyStoreOSS TEESimulator 2>/dev/null").strip()
    tee_status = (adb.read_root_file("/data/adb/tricky_store/tee_status") or "").strip()
    boot_hash = (adb.read_root_file("/data/adb/boot_hash") or "").strip()
    sec_patch_txt = (adb.read_root_file("/data/adb/tricky_store/security_patch.txt") or "").strip()
    target_raw = adb.read_root_file("/data/adb/tricky_store/target.txt") or ""
    target_map = parse_target_txt(target_raw)

    pif_content = (
        adb.read_root_file("/data/adb/modules/playintegrityfix/pif.prop")
        or adb.read_root_file("/data/adb/modules/playintegrityfix/custom.pif.prop")
        or adb.read_root_file("/data/adb/pif.prop")
        or ""
    )
    pif_audit = audit_pif_props(pif_content, device_sdk=device_sdk) if pif_content else {"issues": ["No pif.prop found"], "warnings": [], "healthy": False}

    kb_xml = adb.read_root_file("/data/adb/tricky_store/keybox.xml")
    kb_audit = validate_keybox_xml(kb_xml, check_crl=not args.no_crl) if kb_xml else {"valid_overall": False, "warnings": ["No /data/adb/tricky_store/keybox.xml"]}

    lsposed = inspect_lsposed_scope(adb)
    pkg_uids = get_all_package_uids(adb)
    uid_to_pkg = {uid: pkg for pkg, uid in pkg_uids.items()}
    granted_pkgs = [
        {"uid": pol["uid"], "pkg": uid_to_pkg.get(pol["uid"], "shell/system" if pol["uid"] == 2000 else f"uid:{pol['uid']}")}
        for pol in magisk["policies"]
        if pol.get("policy") == 2
    ]

    allow_set = load_allowlist(adb, fallback_to_default=True)
    if hidden_magisk:
        allow_set.add(hidden_magisk)
    allow_set.add("com.pmoha1.ghostroot_app")
    unhidden_user_apps = [p for p in user_pkgs if p not in allow_set and p not in magisk["denylist_packages"]]

    leaks = check_process_leaks(adb, ["com.whatsapp", "com.android.vending", "com.google.android.gms.unstable", "com.ahd.jaib", "sohailmobily.s2d.com"])

    critical_warnings: list[str] = []
    if any(m["id"] == "zygisk_shamiko" and not m["disabled"] for m in modules) and str(magisk["version_code"]).isdigit() and int(magisk["version_code"]) >= 30000:
        critical_warnings.append("Shamiko is enabled on Magisk 30+/31+; it commonly fails with Unsupported environment — replace with Zygisk Assistant")
    if magisk["denylist_enforced"]:
        critical_warnings.append("Magisk Enforce DenyList is ON; turn it OFF (denylist=0) when using Zygisk Assistant so PIF continues injecting")
    if vbmeta and boot_hash.lower() != vbmeta.lower():
        critical_warnings.append(f"/data/adb/boot_hash mismatch (file={boot_hash or 'missing'}, live={vbmeta})")
    if pif_audit.get("security_patch") and pif_audit["security_patch"] not in sec_patch_txt:
        critical_warnings.append(f"security_patch.txt does not match PIF SECURITY_PATCH={pif_audit['security_patch']}")

    report = {
        "device": {"serial": adb.serial, "model": model, "codename": device, "android": release, "sdk": device_sdk, "selinux": selinux, "vbmeta_digest": vbmeta},
        "magisk": {
            "version": f"{magisk['version_name']} ({magisk['version_code']})",
            "hidden_manager_pkg": hidden_magisk,
            "denylist_enforced": magisk["denylist_enforced"],
            "denylist_count": len(magisk["denylist_entries"]),
            "su_granted": granted_pkgs,
            "unhidden_user_apps": unhidden_user_apps,
        },
        "modules": modules,
        "keystore_daemon": {"pids": ts_pids, "tee_status": tee_status, "target_count": len(target_map), "boot_hash_synced": bool(vbmeta and boot_hash.lower() == vbmeta.lower()), "security_patch_txt": sec_patch_txt},
        "pif": pif_audit,
        "keybox": kb_audit,
        "lsposed": lsposed,
        "live_leaks": leaks,
        "critical_warnings": critical_warnings,
    }

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    print(f"=== GhostRoot Security Audit [{model} ({device}) | Android {release} (SDK {device_sdk}) | SELinux: {selinux}] ===")
    print(f"Magisk: {report['magisk']['version']} | Enforce DenyList: {magisk['denylist_enforced']} | DenyList entries: {len(magisk['denylist_entries'])}")
    print(f"SU Granted Apps: {', '.join(f'{g['pkg']}({g['uid']})' for g in granted_pkgs) or 'none'}")
    if unhidden_user_apps:
        print(f"[!] Unhidden user apps NOT on DenyList ({len(unhidden_user_apps)}): {', '.join(unhidden_user_apps[:12])}{' ...' if len(unhidden_user_apps) > 12 else ''}")
    else:
        print("[+] All non-exempt user apps are isolated on DenyList")

    print(f"Keystore Daemon PIDs: {ts_pids or 'NONE'} | {tee_status or 'unknown'} | targets: {len(target_map)} | boot_hash synced: {report['keystore_daemon']['boot_hash_synced']}")
    print(f"Keybox valid={kb_audit.get('valid_overall')} algs={kb_audit.get('algorithms')} expired={kb_audit.get('expired_keys')} revoked={kb_audit.get('revoked_serials')}")
    if pif_audit.get("parsed"):
        kv = pif_audit["parsed"]
        print(f"PIF: {kv.get('PRODUCT', '?')} ({kv.get('MODEL', '?')}) | INIT_SDK={kv.get('DEVICE_INITIAL_SDK_INT', '?')} | PATCH={kv.get('SECURITY_PATCH', '?')} | healthy={pif_audit['healthy']}")
    for w in critical_warnings + pif_audit.get("issues", []) + pif_audit.get("warnings", []) + lsposed.get("warnings", []) + kb_audit.get("warnings", []):
        print(f"[!] {w}")
    for pkg, st in leaks.items():
        if st["running"]:
            status_lbl = "CLEAN" if st["clean"] else f"LEAK maps={len(st['map_hits'])} mounts={len(st['mount_hits'])}"
            print(f"Process {pkg} (PID {st['pid']}): {status_lbl}")
    return 0


def load_allowlist(adb: AdbClient, fallback_to_default: bool = True) -> set[str]:
    """Read persistent allowlist from /data/adb/ghostroot/allowlist.txt."""
    raw = adb.read_root_file(ALLOWLIST_PATH)
    if raw is not None:
        pkgs = {
            validate_identifier(line.strip())
            for line in raw.splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        return pkgs or ({"com.termux"} if fallback_to_default else set())
    return set(DEFAULT_ALLOWLIST) if fallback_to_default else {"com.termux"}


def save_allowlist(adb: AdbClient, allow: set[str]) -> None:
    """Persist allowlist sorted cleanly to /data/adb/ghostroot/allowlist.txt."""
    lines = ["# GhostRoot persistent allowlist (apps allowed to see & use root)"] + sorted(
        validate_identifier(p) for p in allow if p
    )
    adb.write_root_file(ALLOWLIST_PATH, "\n".join(lines) + "\n")


def sync_isolation(
    adb: AdbClient,
    allow: set[str],
    sensitive: set[str] | None = None,
    enforce_denylist: bool = False,
    prune_su_policies: bool = False,
    sync_su: bool = False,
) -> dict[str, Any]:
    """Enforce Default-Deny root stealth across all non-allowlisted apps and Play stack."""
    effective_allow = set(allow)
    hidden_magisk = detect_hidden_magisk_pkg(adb)
    if hidden_magisk:
        effective_allow.add(hidden_magisk)
    if "com.pmoha1.ghostroot_app" in get_third_party_packages(adb):
        effective_allow.add("com.pmoha1.ghostroot_app")

    sens = set(DEFAULT_SENSITIVE_HINTS)
    if sensitive:
        sens.update(sensitive)

    if not enforce_denylist:
        adb.su_ok("magisk --denylist disable >/dev/null 2>&1 || magisk --sqlite \"REPLACE INTO settings (key,value) VALUES ('denylist',0);\"")

    user_pkgs = get_third_party_packages(adb)
    installed_set = set(user_pkgs)
    existing_dl = set(l.strip() for l in adb.su("magisk --denylist ls 2>/dev/null").splitlines() if "|" in l)
    dl_cmds: list[str] = []

    for pkg, proc in PLAY_DENYLIST_PAIRS:
        if f"{pkg}|{proc}" not in existing_dl:
            dl_cmds.append(f"magisk --denylist add {shlex.quote(pkg)} {shlex.quote(proc)} 2>/dev/null || true")

    hidden_count = 0
    for pkg in user_pkgs:
        if pkg in effective_allow:
            continue
        hidden_count += 1
        if f"{pkg}|{pkg}" not in existing_dl:
            dl_cmds.append(f"magisk --denylist add {shlex.quote(pkg)} {shlex.quote(pkg)} 2>/dev/null || true")

    for allowed_pkg in sorted(effective_allow):
        validate_identifier(allowed_pkg)
        dl_cmds.append(f"magisk --denylist rm {shlex.quote(allowed_pkg)} 2>/dev/null || true")

    if dl_cmds:
        adb.su("\n".join(dl_cmds))

    pkg_uids = get_all_package_uids(adb)
    if sync_su:
        for pkg in sorted(effective_allow):
            uid = pkg_uids.get(pkg)
            if uid is not None:
                adb.su_ok(
                    f"magisk --sqlite \"INSERT OR REPLACE INTO policies (uid, policy, until, logging, notification) "
                    f"VALUES ({uid}, 2, 0, 1, 1);\""
                )

    if prune_su_policies:
        allowed_uids = {2000, 0}
        for pkg in effective_allow:
            uid = pkg_uids.get(pkg)
            if uid is not None:
                allowed_uids.add(uid)
        magisk = get_magisk_state(adb)
        for pol in magisk["policies"]:
            if pol["uid"] not in allowed_uids:
                adb.su_ok(f"magisk --sqlite \"DELETE FROM policies WHERE uid={pol['uid']};\"")

    existing_target = adb.read_root_file("/data/adb/tricky_store/target.txt") or ""
    if existing_target and adb.su_ok("[ -f /data/adb/tricky_store/target.txt.ghostroot.bak ]")[0] != 0:
        adb.write_root_file("/data/adb/tricky_store/target.txt.ghostroot.bak", existing_target)

    lines: list[str] = []
    seen: set[str] = set()
    for pkg in DEFAULT_FORCED_TARGETS:
        if pkg not in effective_allow and (pkg.startswith(("com.android.", "com.google.android.")) or pkg in installed_set):
            lines.append(f"{pkg}!")
            seen.add(pkg)
    for pkg in sorted(sens):
        if pkg not in effective_allow and pkg not in seen and pkg in installed_set:
            lines.append(f"{pkg}!")
            seen.add(pkg)
    for pkg in user_pkgs:
        if pkg in effective_allow or pkg in seen:
            continue
        lines.append(pkg)
        seen.add(pkg)

    adb.write_root_file("/data/adb/tricky_store/target.txt", "\n".join(lines) + "\n")

    vbmeta = adb.su("getprop ro.boot.vbmeta.digest 2>/dev/null").strip()
    if re.fullmatch(r"[0-9a-fA-F]{64}", vbmeta):
        adb.write_root_file("/data/adb/boot_hash", vbmeta.lower() + "\n")

    return {
        "allowlist": sorted(effective_allow),
        "hidden_count": hidden_count,
        "target_count": len(lines),
    }


def cmd_stealth_all(adb: AdbClient, args: argparse.Namespace) -> int:
    """Apply Default-Deny root stealth across all apps while keeping only explicit allowlist apps visible."""
    if args.only:
        allow = {validate_identifier(p.strip()) for p in args.only.split(",") if p.strip()}
    else:
        allow = load_allowlist(adb, fallback_to_default=True)
        if args.allow:
            allow.update(validate_identifier(p.strip()) for p in args.allow.split(",") if p.strip())

    save_allowlist(adb, allow)
    sensitive = {validate_identifier(p.strip()) for p in args.sensitive.split(",") if p.strip()} if args.sensitive else set()
    res = sync_isolation(
        adb,
        allow=allow,
        sensitive=sensitive,
        enforce_denylist=args.enforce_denylist,
        prune_su_policies=args.prune_su_policies,
        sync_su=getattr(args, "sync_su", False),
    )

    print(f"[+] Default-Deny Stealth Active (denylist=0 / Zygisk Assistant mode)")
    print(f"    Allowlist (root visible, saved to {ALLOWLIST_PATH}): {', '.join(res['allowlist'])}")
    print(f"    Isolated user apps: {res['hidden_count']} (+ Play Services / Store processes)")
    print(f"    TrickyStore targets written: {res['target_count']}")
    return 0


def cmd_grant(adb: AdbClient, args: argparse.Namespace) -> int:
    """Add package(s) to persistent allowlist alongside Termux with full root access while keeping all other apps isolated."""
    pkgs = [validate_identifier(p) for p in args.packages]
    pkg_uids = get_all_package_uids(adb)
    allow = load_allowlist(adb, fallback_to_default=False)
    allow.add("com.termux")
    for pkg in pkgs:
        if pkg not in pkg_uids:
            uid_fallback = get_package_uid(adb, pkg)
            if uid_fallback is None:
                raise RuntimeError(f"Package {pkg} is not installed (no UID found)")
            pkg_uids[pkg] = uid_fallback
        allow.add(pkg)

    save_allowlist(adb, allow)

    full_su = not getattr(args, "prompt_only", False)
    if args.cmd == "grant" and not getattr(args, "auto_su", True) and getattr(args, "prompt_only", False):
        full_su = False

    if getattr(args, "sync", True):
        sync_isolation(adb, allow=allow, sync_su=False)
    else:
        for pkg in pkgs:
            adb.su_ok(f"magisk --denylist rm {shlex.quote(pkg)} 2>/dev/null || true")
            if not getattr(args, "keep_tricky", False):
                raw = adb.read_root_file("/data/adb/tricky_store/target.txt") or ""
                kept = [l for l in raw.splitlines() if l.strip() and l.strip().rstrip("!?") != pkg]
                adb.write_root_file("/data/adb/tricky_store/target.txt", ("\n".join(kept) + "\n") if kept else "")

    for pkg in pkgs:
        uid = pkg_uids[pkg]
        if full_su:
            adb.su_ok(
                f"magisk --sqlite \"INSERT OR REPLACE INTO policies (uid, policy, until, logging, notification) "
                f"VALUES ({uid}, 2, 0, 1, 1);\""
            )
            su_msg = f"policy=2 (FULL ROOT) written for uid={uid}"
        else:
            su_msg = f"uid={uid} set to Magisk prompt mode (--prompt-only)"
        if getattr(args, "restart", True):
            adb.su_ok(f"am force-stop {shlex.quote(pkg)}")
        print(f"[+] Allowed {pkg} alongside com.termux | {su_msg}")

    print(f"[+] Active Allowlist: {', '.join(sorted(allow))} (all other apps strictly isolated)")
    return 0


def cmd_isolate(adb: AdbClient, args: argparse.Namespace) -> int:
    """Re-hide root from package(s), remove from allowlist, and revoke SU policy if requested."""
    pkgs = [validate_identifier(p) for p in args.packages]
    allow = load_allowlist(adb, fallback_to_default=False)
    for pkg in pkgs:
        allow.discard(pkg)
    save_allowlist(adb, allow)

    pkg_uids = get_all_package_uids(adb)
    raw = adb.read_root_file("/data/adb/tricky_store/target.txt") or ""
    entries = parse_target_txt(raw)

    revoke_su = args.cmd == "revoke" or getattr(args, "revoke_su", False)
    for pkg in pkgs:
        adb.su_ok(f"magisk --denylist add {shlex.quote(pkg)} {shlex.quote(pkg)} 2>/dev/null || true")
        entries[pkg] = "!" if getattr(args, "generate", False) else entries.get(pkg, "")
        if revoke_su:
            uid = pkg_uids.get(pkg)
            if uid is not None:
                adb.su_ok(f"magisk --sqlite \"DELETE FROM policies WHERE uid={uid};\"")
        adb.su_ok(f"am force-stop {shlex.quote(pkg)}")
        mode_lbl = "GENERATE !" if entries[pkg] == "!" else "AUTO"
        print(f"[+] Isolated {pkg} (DenyList + TrickyStore {mode_lbl}{' + SU revoked' if revoke_su else ''})")

    serialized = "\n".join(f"{p}{m}" for p, m in entries.items()) + "\n"
    adb.write_root_file("/data/adb/tricky_store/target.txt", serialized)
    return 0


def cmd_allowlist(adb: AdbClient, args: argparse.Namespace) -> int:
    """Display persistent GhostRoot allowlist and live Magisk SU policies."""
    allow = sorted(load_allowlist(adb, fallback_to_default=True))
    magisk = get_magisk_state(adb)
    pkg_uids = get_all_package_uids(adb)
    uid_to_pkg = {uid: pkg for pkg, uid in pkg_uids.items()}
    print(f"Persistent Allowlist ({ALLOWLIST_PATH}): {', '.join(allow)}")
    granted = [
        f"{uid_to_pkg.get(p['uid'], 'shell' if p['uid'] == 2000 else 'uid:' + str(p['uid']))}({p['uid']})"
        for p in magisk["policies"]
        if p.get("policy") == 2
    ]
    print(f"Magisk SU policies (ALLOW=2): {', '.join(granted) or 'none'}")
    return 0


def cmd_discover_root(adb: AdbClient, args: argparse.Namespace) -> int:
    """Scan installed apps to detect which genuinely require/support root vs strict stealth apps."""
    user_pkgs = get_third_party_packages(adb)
    allow = load_allowlist(adb, fallback_to_default=True)
    magisk = get_magisk_state(adb)
    pkg_uids = get_all_package_uids(adb)
    su_uids = {p["uid"] for p in magisk["policies"] if p.get("policy") == 2}

    result = scan_installed_root_capabilities(
        adb,
        packages=user_pkgs,
        deep_dex=args.deep,
        allowlist=allow,
        su_uids=su_uids,
        pkg_uids=pkg_uids,
    )

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    print("=== GhostRoot App Root-Capability Discovery ===")
    print(f"[Allowlisted / Root Active ({len(result['active_allowed'])})]")
    for item in result["active_allowed"]:
        print(f"  + {item['package']} (uid={item['uid']}, su_policy={item['su_policy_granted']}) — {item['reason']}")

    print(f"\n[Detected Root-Capable Candidates ({len(result['root_candidates'])})]")
    if not result["root_candidates"]:
        print("  (none outside current allowlist)")
    for cand in result["root_candidates"]:
        print(f"  ? {cand['package']} [{cand['confidence']}] — {'; '.join(cand['reasons'])}")
        print(f"      -> To allow with Termux: ghostroot allow {cand['package']}")

    if result["shizuku_clients"]:
        print(f"\n[Shizuku Binder Clients ({len(result['shizuku_clients'])}) — keep hidden, no direct su needed]")
        for sc in result["shizuku_clients"]:
            print(f"  i {sc['package']} — {sc['reason']}")

    print(f"\n[Strict Stealth Isolated Apps]: {result['stealth_apps_count']} apps")
    return 0


def cmd_guard(adb: AdbClient, args: argparse.Namespace) -> int:
    """Manage Magisk service.d boot guard that auto-isolates newly installed non-allowlisted apps."""
    if args.action == "enable":
        adb.write_root_file(GUARD_PATH, render_guard_script(), mode="0755")
        print(f"[+] Enabled Zero-Trust Boot Guard at {GUARD_PATH}")
        return 0
    if args.action == "disable":
        adb.su_ok(f"rm -f {shlex.quote(GUARD_PATH)}")
        print(f"[+] Disabled Boot Guard (removed {GUARD_PATH})")
        return 0
    rc, _, _ = adb.su_ok(f"[ -x {shlex.quote(GUARD_PATH)} ]")
    print(f"Boot Guard ({GUARD_PATH}): {'ENABLED' if rc == 0 else 'DISABLED'}")
    return 0


def cmd_keybox_check(adb: AdbClient | None, args: argparse.Namespace) -> int:
    """Validate a local keybox XML file or the active one on the connected device."""
    if args.file:
        with open(args.file, "r", encoding="utf-8") as fh:
            xml_text = fh.read()
        source = args.file
    else:
        assert adb is not None
        xml_text = adb.read_root_file("/data/adb/tricky_store/keybox.xml") or ""
        if not xml_text:
            raise RuntimeError("No /data/adb/tricky_store/keybox.xml on device")
        source = f"{adb.serial}:/data/adb/tricky_store/keybox.xml"

    report = validate_keybox_xml(xml_text, check_crl=not args.no_crl)
    if args.json:
        print(json.dumps({"source": source, **report}, indent=2))
        return 0 if report["valid_overall"] else 1

    print(f"Keybox Source: {source}")
    print(f"Valid Overall: {report['valid_overall']} | Algorithms: {report['algorithms']} | CRL Checked: {report['crl_checked']}")
    for k in report["keys"]:
        print(f"  - Key({k['algorithm']}): certs={k['cert_count']} chain_ok={k['chain_verified']} priv_match={k['privkey_match']} expired={k['expired']} revoked={k['revoked']} min_hours_left={k['min_hours_left']}")
        for idx, c in enumerate(k["certs"]):
            print(f"      [{idx}] {c.get('subject', '?')} | serial={c.get('serial', '?')} | CRL={c.get('crl_status', 'N/A')} | notAfter={c.get('not_after', '?')}")
    for w in report["warnings"]:
        print(f"[!] {w}")
    return 0 if report["valid_overall"] else 1


def cmd_keybox_push(adb: AdbClient, args: argparse.Namespace) -> int:
    """Validate a local keybox XML, back up old device keybox, and push safely."""
    with open(args.file, "r", encoding="utf-8") as fh:
        xml_text = fh.read()
    report = validate_keybox_xml(xml_text, check_crl=not args.no_crl)
    if not report["valid_overall"] and not args.force:
        raise RuntimeError(f"Keybox validation failed ({report['warnings']}, expired={report['expired_keys']}, revoked={report['revoked_serials']}). Pass --force to override.")

    old = adb.read_root_file("/data/adb/tricky_store/keybox.xml")
    if old:
        adb.write_root_file("/data/adb/tricky_store/keybox.xml.bak", old)
    adb.write_root_file("/data/adb/tricky_store/keybox.xml", xml_text)
    adb.su_ok("rm -rf /data/adb/tricky_store/keys/* 2>/dev/null || true")
    adb.su_ok("am kill com.android.vending; am kill com.google.android.gms; killall com.google.android.gms.unstable com.android.vending 2>/dev/null || true")
    print(f"[+] Keybox pushed cleanly to /data/adb/tricky_store/keybox.xml (valid={report['valid_overall']})")
    return 0


def cmd_pif_apply(adb: AdbClient, args: argparse.Namespace) -> int:
    """Fetch a clean Pixel Canary identity (default: bluejay_beta) and sync patch levels."""
    if args.prop_file:
        with open(args.prop_file, "r", encoding="utf-8") as fh:
            content = fh.read()
        audit = audit_pif_props(content)
        kv = audit["parsed"]
    else:
        kv = fetch_pixel_canary_pif(args.device, track=args.track)
        if args.security_patch:
            kv["SECURITY_PATCH"] = args.security_patch
        content = format_pif_prop(kv)

    is_fork = adb.su_ok("[ -f /data/adb/modules/playintegrityfix/migrate.sh ] || [ -f /data/adb/modules/playintegrityfix/custom.pif.prop ]")[0] == 0
    if is_fork:
        fork_kv = dict(kv)
        fork_kv.update({
            "spoofBuild": "1",
            "spoofProps": "1",
            "spoofProvider": "0",
            "spoofSignature": "0",
            "spoofVendingFinger": "1",
            "spoofVendingSdk": "0",
            "verboseLogs": "0",
        })
        fork_kv.pop("spoofVendingBuild", None)
        fork_kv.pop("DEBUG", None)
        adb.write_root_file("/data/adb/modules/playintegrityfix/custom.pif.prop", format_pif_prop(fork_kv))
        adb.write_root_file("/data/adb/custom.pif.prop", format_pif_prop(fork_kv))
    else:
        adb.write_root_file("/data/adb/modules/playintegrityfix/pif.prop", content)
        adb.write_root_file("/data/adb/pif.prop", content)

    patch = kv.get("SECURITY_PATCH", "")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", patch):
        sec_txt = f"system=prop\nboot={patch}\nvendor={patch}\n"
        adb.write_root_file("/data/adb/tricky_store/security_patch.txt", sec_txt)
        sys_prop = f"ro.build.version.security_patch={patch}\nro.vendor.build.security_patch={patch}\n"
        adb.write_root_file("/data/adb/modules/playintegrityfix/system.prop", sys_prop)

    adb.su_ok("rm -rf /data/adb/tricky_store/keys/* 2>/dev/null || true")
    adb.su_ok("am kill com.android.vending; am kill com.google.android.gms; killall com.google.android.gms.unstable com.android.vending 2>/dev/null || true")
    print(f"[+] Applied PIF ({kv.get('PRODUCT')} | {kv.get('MODEL')} | patch={patch} | INIT_SDK={kv.get('DEVICE_INITIAL_SDK_INT')})")
    return 0


def cmd_verify(adb: AdbClient, args: argparse.Namespace) -> int:
    """Verify runtime maps/mounts hygiene and optionally run Play Integrity & KeyAttestation UI checks."""
    pkgs = [validate_identifier(p.strip()) for p in args.packages.split(",")] if args.packages else [
        "com.whatsapp", "com.android.vending", "com.google.android.gms.unstable", "com.ahd.jaib", "sohailmobily.s2d.com"
    ]
    leaks = check_process_leaks(adb, pkgs)
    all_clean = True
    for pkg, st in leaks.items():
        if not st["running"]:
            print(f"[ ] {pkg}: not running")
            continue
        if st["clean"]:
            print(f"[+] {pkg} (PID {st['pid']}): CLEAN (0 map leaks, 0 mount leaks)")
        else:
            all_clean = False
            print(f"[!] {pkg} (PID {st['pid']}): LEAKS maps={st['map_hits'][:3]} mounts={st['mount_hits'][:3]}")

    if args.ui_check:
        adb.su_ok("am force-stop io.github.vvb2060.keyattestation && am start -n io.github.vvb2060.keyattestation/.home.HomeActivity >/dev/null 2>&1")
        time.sleep(2.5)
        ka_xml = adb.su("uiautomator dump /data/local/tmp/.gr_ka.xml >/dev/null 2>&1 && cat /data/local/tmp/.gr_ka.xml; rm -f /data/local/tmp/.gr_ka.xml")
        bl_locked = "Bootloader is locked" in ka_xml
        print(f"[{'+' if bl_locked else '!'}] KeyAttestation: {'Bootloader is locked' if bl_locked else 'Locked state NOT found'}")

        adb.su_ok("am force-stop gr.nikolasspyr.integritycheck && am start -n gr.nikolasspyr.integritycheck/.MainActivity >/dev/null 2>&1")
        time.sleep(2.0)
        pi_pre = adb.su("uiautomator dump /data/local/tmp/.gr_pi1.xml >/dev/null 2>&1 && cat /data/local/tmp/.gr_pi1.xml; rm -f /data/local/tmp/.gr_pi1.xml")
        tap_xy = _find_node_center(pi_pre, resource_id="gr.nikolasspyr.integritycheck:id/check_btn") or (720, 2048)
        adb.su_ok(f"input tap {tap_xy[0]} {tap_xy[1]}")
        verdicts: dict[str, str] = {}
        err_msg: str | None = None
        for _ in range(6):
            time.sleep(2.0)
            pi_post = adb.su("uiautomator dump /data/local/tmp/.gr_pi2.xml >/dev/null 2>&1 && cat /data/local/tmp/.gr_pi2.xml; rm -f /data/local/tmp/.gr_pi2.xml")
            err_msg = _parse_dialog_error(pi_post)
            verdicts = _parse_integrity_ui(pi_post)
            if err_msg or verdicts.get("MEETS_BASIC_INTEGRITY") in ("Pass", "Fail"):
                break
        if err_msg:
            print(f"[!] Integrity UI Alert: {err_msg}")
            all_clean = False
        for label, status in verdicts.items():
            print(f"[{'+' if status == 'Pass' else '!'}] {label}: {status}")
        if verdicts.get("MEETS_DEVICE_INTEGRITY") != "Pass":
            all_clean = False

    return 0 if all_clean else 1


def _parse_dialog_error(xml_str: str) -> str | None:
    """Extract error alert text if Play Integrity UI displayed a dialog (e.g. NETWORK_ERROR)."""
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return None
    title = ""
    msg = ""
    for node in root.iter("node"):
        rid = node.attrib.get("resource-id", "")
        if rid == "gr.nikolasspyr.integritycheck:id/alertTitle":
            title = node.attrib.get("text", "").strip()
        elif rid == "android:id/message":
            msg = node.attrib.get("text", "").strip().replace("\n", " | ")
    if title == "Raw JSON response":
        return None
    if msg:
        return f"{title}: {msg}" if title else msg
    return None


def _find_node_center(xml_str: str, resource_id: str) -> tuple[int, int] | None:
    """Find UIAutomator node center coordinates by resource-id."""
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return None
    for node in root.iter("node"):
        if node.attrib.get("resource-id") == resource_id:
            m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node.attrib.get("bounds", ""))
            if m:
                x1, y1, x2, y2 = map(int, m.groups())
                return ((x1 + x2) // 2, (y1 + y2) // 2)
    return None


def _parse_integrity_ui(xml_str: str) -> dict[str, str]:
    """Parse Pass/Fail statuses from gr.nikolasspyr.integritycheck UI hierarchy."""
    mapping = {
        "gr.nikolasspyr.integritycheck:id/basic_integrity_icon": "MEETS_BASIC_INTEGRITY",
        "gr.nikolasspyr.integritycheck:id/device_integrity_icon": "MEETS_DEVICE_INTEGRITY",
        "gr.nikolasspyr.integritycheck:id/strong_integrity_icon": "MEETS_STRONG_INTEGRITY",
    }
    res = {v: "Unknown" for v in mapping.values()}
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return res
    for node in root.iter("node"):
        rid = node.attrib.get("resource-id", "")
        if rid in mapping:
            res[mapping[rid]] = node.attrib.get("content-desc", "Unknown")
    return res


def cmd_whatsapp_prep(adb: AdbClient, args: argparse.Namespace) -> int:
    """Check WhatsApp stealth readiness and optionally freeze/unfreeze Meta SSO siblings."""
    if args.freeze_meta and args.unfreeze_meta:
        raise ValueError("Cannot pass both --freeze-meta and --unfreeze-meta")

    if args.freeze_meta:
        adb.su_ok("pm disable-user --user 0 com.facebook.lite 2>/dev/null || true; pm disable-user --user 0 com.instagram.android 2>/dev/null || true")
        print("[+] Temporarily disabled com.facebook.lite and com.instagram.android during WhatsApp OTP")
        return 0
    if args.unfreeze_meta:
        adb.su_ok("pm enable com.facebook.lite 2>/dev/null || true; pm enable com.instagram.android 2>/dev/null || true")
        print("[+] Re-enabled com.facebook.lite and com.instagram.android")
        return 0

    magisk = get_magisk_state(adb)
    lsposed = inspect_lsposed_scope(adb)
    target_map = parse_target_txt(adb.read_root_file("/data/adb/tricky_store/target.txt") or "")
    wa_dl = "com.whatsapp" in magisk["denylist_packages"]
    wa_ts = target_map.get("com.whatsapp")
    wa_lsp = [m["module"] for m in lsposed["modules"] if m["enabled"] and "com.whatsapp" in m["scope"]]
    leaks = check_process_leaks(adb, ["com.whatsapp"])["com.whatsapp"]

    print(f"WhatsApp on DenyList: {wa_dl} | TrickyStore mode: {repr(wa_ts) if wa_ts is not None else 'MISSING'} | LSPosed hooks: {wa_lsp or 'NONE'}")
    print(f"WhatsApp running={leaks['running']} clean={leaks['clean']}")
    if wa_lsp:
        print("[!] Disable LSPosed module scope for com.whatsapp in LSPosed Manager before OTP verification.")
    return 0 if (wa_dl and wa_ts == "!" and not wa_lsp) else 1


def build_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for GhostRoot."""
    p = argparse.ArgumentParser(
        prog="ghostroot",
        description="GhostRoot — Android Zero-Trust Root Stealth, Strong Integrity & Selective Grant CLI",
    )
    p.add_argument("-s", "--serial", help="Target ADB device serial")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Full device root-stealth, PIF, keybox, and LSPosed audit")
    p_audit.add_argument("--json", action="store_true", help="Output structured JSON")
    p_audit.add_argument("--no-crl", action="store_true", help="Skip online Google Attestation CRL check")

    p_sa = sub.add_parser("stealth-all", help="Hide root globally (Default-Deny) except explicit allowlist")
    p_sa.add_argument("--allow", help="Comma-separated packages to KEEP exposed (added to persistent allowlist)")
    p_sa.add_argument("--only", help="Comma-separated EXCLUSIVE root allowlist (e.g. com.termux)")
    p_sa.add_argument("--sensitive", help="Extra comma-separated packages to enforce TrickyStore '!' mode")
    p_sa.add_argument("--enforce-denylist", action="store_true", help="Force Magisk Enforce DenyList ON (disables Zygisk modules on GMS!)")
    p_sa.add_argument("--prune-su-policies", action="store_true", help="Delete Magisk su policies for apps not in allowlist")
    p_sa.add_argument("--sync-su", action="store_true", help="Ensure all allowlisted apps have full SU policy=2 in magisk.db")

    for cmd_name, cmd_help in (
        ("allow", "Add package(s) alongside Termux with FULL root access while keeping other apps isolated"),
        ("grant", "Alias for allow — expose root + SU policy=2 to package(s)"),
    ):
        p_allow = sub.add_parser(cmd_name, help=cmd_help)
        p_allow.add_argument("packages", nargs="+", help="Package name(s) (e.g. bin.mt.plus)")
        p_allow.add_argument("--auto-su", action="store_true", default=True, help="Pre-authorize full su policy=2 (default)")
        p_allow.add_argument("--prompt-only", action="store_true", help="Only expose root without setting policy=2")
        p_allow.add_argument("--keep-tricky", action="store_true", help="Keep package in TrickyStore target.txt")
        p_allow.add_argument("--no-sync", dest="sync", action="store_false", help="Skip full re-isolation pass of other apps")
        p_allow.add_argument("--no-restart", dest="restart", action="store_false", help="Do not force-stop target package")

    for cmd_name, cmd_help in (
        ("revoke", "Remove package(s) from allowlist, revoke SU policy, and re-isolate"),
        ("isolate", "Re-hide root from package(s) via DenyList + TrickyStore"),
    ):
        p_iso = sub.add_parser(cmd_name, help=cmd_help)
        p_iso.add_argument("packages", nargs="+", help="Package name(s) to isolate")
        p_iso.add_argument("--generate", action="store_true", help="Use TrickyStore '!' generate mode")
        p_iso.add_argument("--revoke-su", action="store_true", help="Remove package UID from magisk.db su policies")

    sub.add_parser("allowlist", help="Show persistent GhostRoot allowlist and Magisk SU policies")

    p_disc = sub.add_parser("discover-root", help="Scan installed APKs to detect apps that genuinely need root")
    p_disc.add_argument("--deep", action="store_true", help="Also scan classes*.dex for libsu/RootTools vs RootBeer")
    p_disc.add_argument("--json", action="store_true", help="Output structured JSON")

    p_guard = sub.add_parser("guard", help="Manage boot-time Magisk service.d auto-isolation guard")
    p_guard.add_argument("action", choices=("enable", "disable", "status"), help="Guard action")

    p_kc = sub.add_parser("keybox-check", help="Validate keybox.xml chain, expiry, and Google CRL")
    p_kc.add_argument("file", nargs="?", help="Optional local keybox.xml path (defaults to device keybox)")
    p_kc.add_argument("--no-crl", action="store_true", help="Skip Google CRL lookup")
    p_kc.add_argument("--json", action="store_true", help="Output JSON")

    p_kp = sub.add_parser("keybox-push", help="Validate and atomically deploy keybox.xml to device")
    p_kp.add_argument("file", help="Local keybox.xml path")
    p_kp.add_argument("--no-crl", action="store_true", help="Skip Google CRL lookup")
    p_kp.add_argument("--force", action="store_true", help="Push even if CRL/expiry validation fails")

    p_pif = sub.add_parser("pif-apply", help="Fetch clean Pixel Beta/Canary PIF (default: panther daifuku) and sync patches")
    p_pif.add_argument("--device", default="panther", help="Pixel codename (default: panther / Pixel 7 daifuku)")
    p_pif.add_argument("--track", choices=("auto", "daifuku", "canary", "cinnamonbun"), default="auto", help="Release track preference")
    p_pif.add_argument("--prop-file", help="Use local pif.prop file instead of fetching online")
    p_pif.add_argument("--security-patch", help="Override YYYY-MM-DD security patch")

    p_ver = sub.add_parser("verify", help="Verify runtime maps/mounts cleanliness and optional Integrity/Attestation UI")
    p_ver.add_argument("--packages", help="Comma-separated packages to inspect /proc/<pid>")
    p_ver.add_argument("--ui-check", action="store_true", help="Launch KeyAttestation & Play Integrity API Checker on device")

    p_wa = sub.add_parser("whatsapp-prep", help="Verify WhatsApp standalone readiness and manage Meta SSO siblings")
    p_wa.add_argument("--freeze-meta", action="store_true", help="Temporarily disable com.facebook.lite & com.instagram.android")
    p_wa.add_argument("--unfreeze-meta", action="store_true", help="Re-enable com.facebook.lite & com.instagram.android")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        needs_adb = not (args.cmd == "keybox-check" and args.file)
        adb = AdbClient(serial=args.serial) if needs_adb else None
        if args.cmd == "audit":
            return cmd_audit(adb, args)  # type: ignore[arg-type]
        if args.cmd == "stealth-all":
            return cmd_stealth_all(adb, args)  # type: ignore[arg-type]
        if args.cmd in ("allow", "grant"):
            return cmd_grant(adb, args)  # type: ignore[arg-type]
        if args.cmd in ("revoke", "isolate"):
            return cmd_isolate(adb, args)  # type: ignore[arg-type]
        if args.cmd == "allowlist":
            return cmd_allowlist(adb, args)  # type: ignore[arg-type]
        if args.cmd == "discover-root":
            return cmd_discover_root(adb, args)  # type: ignore[arg-type]
        if args.cmd == "guard":
            return cmd_guard(adb, args)  # type: ignore[arg-type]
        if args.cmd == "keybox-check":
            return cmd_keybox_check(adb, args)
        if args.cmd == "keybox-push":
            return cmd_keybox_push(adb, args)  # type: ignore[arg-type]
        if args.cmd == "pif-apply":
            return cmd_pif_apply(adb, args)  # type: ignore[arg-type]
        if args.cmd == "verify":
            return cmd_verify(adb, args)  # type: ignore[arg-type]
        if args.cmd == "whatsapp-prep":
            return cmd_whatsapp_prep(adb, args)  # type: ignore[arg-type]
    except Exception as exc:
        print(f"[ERR] {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
