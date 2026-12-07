---
name: ghostroot
description: >-
  Autonomous Android Zero-Trust Root Stealth, Play Integrity STRONG, APK Root-Need
  Discovery, and Selective Superuser Isolation skill. Trigger whenever the user asks
  to hide root globally, identify which installed apps genuinely need root, grant
  full root exclusively to selected apps alongside Termux (via persistent allowlist),
  fix Play Integrity DEVICE/STRONG or WhatsApp registration blocks, deploy Keybox/PIF
  (`daifuku` panther_beta / bluejay_beta), or enable boot-time auto-isolation guards.
---

# GhostRoot — Zero-Trust Android Root Stealth & Selective Access

Autonomous ADB + Root runbook, CLI (`ghostroot`), and companion Flutter Android app (`android-app/`, `com.pmoha1.ghostroot_app`) for isolating root from the entire Android userland and Google Play stack (**Default-Deny**) across Magisk, KernelSU, and APatch while granting Superuser access strictly on demand to explicitly allowlisted apps (e.g., `com.termux` only) via the shared `/data/adb/ghostroot/allowlist.txt` policy.

## When to Trigger

Activate this skill when the user requests any of:
- Hiding root globally across all apps (`"اخفاء الروت من كل الجوال"`, `"اخفاء الروت من النظام بالكامل"`)
- Exclusive allowlist root access (`"منح الصلاحية لتطبيق معين فقط مثل Termux"`, `"ghostroot grant"`)
- Fixing Play Integrity (`MEETS_DEVICE_INTEGRITY` / `MEETS_STRONG_INTEGRITY`), WhatsApp root/bootloader bans, or banking/wallet root detection
- Auditing Magisk/Zygisk Assistant, TrickyStoreOSS/TEESimulator-RS, `keybox.xml`, `pif.prop`, or LSPosed leaks

## Core Architecture (Verified Field Rules)

1. **Magisk `Enforce DenyList = OFF` (`denylist=0`) + `Zygisk Assistant` + Boot Guard:**
   - Do **NOT** enable `Enforce DenyList` when using `PlayIntegrityFix` + `Zygisk Assistant` (`Shamiko` fails on Magisk `30+/31+` with `Unsupported environment`).
   - With `denylist=0`, `Zygisk Assistant` strips Magisk/overlay/module mounts and hides Zygisk maps for all DenyListed apps—including Google Play Services processes (`com.google.android.gms`, `.unstable`, `.persistent`, `.ui`, `:snet`), `com.google.android.gsf`, and `com.android.vending`—while allowing `PlayIntegrityFix` to keep injecting cleanly.
   - Persist root-visible apps in `/data/adb/ghostroot/allowlist.txt` (`com.termux` baseline) and enable `/data/adb/service.d/ghostroot_guard.sh` (`ghostroot guard enable`) so newly installed third-party APKs are automatically added to DenyList and TrickyStore on reboot.
2. **Hardware Keystore Spoofing (`TrickyStoreOSS` / `TEESimulator-RS`) + Valid Keybox + `boot_hash`:**
   - Place Play Store, GMS, GSF, WhatsApp, wallets, and integrity checkers in `/data/adb/tricky_store/target.txt` with **`!`** (Certificate Generate mode), and remaining non-root `-3` user apps in plain `AUTO` mode.
   - Sync `/data/adb/boot_hash` with `getprop ro.boot.vbmeta.digest` and sync `/data/adb/tricky_store/security_patch.txt` (`system=prop`, `boot=YYYY-MM-DD`, `vendor=YYYY-MM-DD`) to match `pif.prop`.
3. **PIF Fingerprint Consistency (`DEVICE_INITIAL_SDK_INT <= 33`, `daifuku` track):**
   - Spoofing Pixel 8–11 fingerprints (`comet_beta`, etc.) with `DEVICE_INITIAL_SDK_INT > 33` frequently drops `MEETS_DEVICE_INTEGRITY` / `MEETS_STRONG_INTEGRITY` to `BASIC` only.
   - Use **`panther_beta` (`Pixel 7`, `daifuku` track, `DEVICE_INITIAL_SDK_INT=33`)** or **`bluejay_beta` (`Pixel 6a`, `DEVICE_INITIAL_SDK_INT=32`)** with `spoofBuild=true`, `spoofProps=true`, `spoofProvider=false`, `spoofSignature=false`, `spoofVendingBuild=true`, `spoofVendingSdk=false`, `DEBUG=false`.
4. **Automated APK Root-Need Discovery & Allowlist Isolation:**
   - Run `ghostroot discover-root --deep` to classify third-party APKs via `AndroidManifest.xml` (`ACCESS_SUPERUSER`, `xposedmodule`, `shizuku`) and `classes*.dex` (`libsu` / `RootTools` / `RootShell` vs anti-root `RootBeer`).
   - Add approved root apps alongside `com.termux` with `ghostroot allow <pkg> [<pkg2> ...]` (writes `/data/adb/ghostroot/allowlist.txt`, sets Magisk `policy=2`, and isolates every other app), and distinguish Shizuku Binder clients from genuine root consumers.
5. **Eliminate Unnecessary LSPosed Injection:**
   - Remove `com.whatsapp` and Play Integrity checkers from `es.chiteroman.bootloaderspoofer` (or similar Xposed hooks) once `TrickyStoreOSS` / `TEESimulator-RS` handles Keystore2 natively. Injecting LSPosed into WhatsApp exposes ART Xposed frames.
6. **Non-Destructive Guardrails (CRITICAL):**
   - **NEVER** run `pm clear com.google.android.gms` or remove the user's Google accounts without explicit permission.
   - **NEVER** run `pm clear com.whatsapp` automatically—validate WhatsApp stealth first and coordinate OTP cutover with the user (and warn against virtual/VoIP numbers such as `+1 229` that trigger Meta server-side `ERROR_BLOCKED`).
   - Always preserve the hidden Magisk Manager stub app (never add it to DenyList) and exempt `com.pmoha1.ghostroot_app` when installed.
7. **On-Device Companion APK & Root Engine Matrix:**
   - The repository includes the standalone **GhostRoot Android App** (`android-app/`, downloadable via GitHub Releases) that shares `/data/adb/ghostroot/allowlist.txt` and `/data/adb/service.d/ghostroot_guard.sh` with the CLI skill.
   - Module flashing works across Magisk (`magisk --install-module`), KernelSU (`ksud module install`), and APatch (`apd module install`); on KernelSU, note to the user that kernel-level SU allowlist toggles are controlled inside `KernelSU Manager` rather than a `ksud` CLI command.

## Standard Execution Workflow

```bash
# 1. Full multi-layer audit (Magisk, Zygisk, PIF, Keybox CRL, LSPosed scope, /proc leaks)
ghostroot audit

# 2. Discover which installed APKs genuinely request/require root (Manifest + DEX inspection)
ghostroot discover-root --deep

# 3. Enforce Default-Deny stealth across ALL third-party apps + Play stack,
#    keeping ONLY com.termux (+ hidden Magisk if present) visible to root:
ghostroot stealth-all --only com.termux --prune-su-policies

# 4. Grant FULL persistent root (policy=2 + /data/adb/ghostroot/allowlist.txt)
#    to user-approved apps alongside com.termux while isolating all other apps:
ghostroot allow bin.mt.plus
ghostroot allowlist

# 5. Revoke & re-isolate a package when no longer needed:
ghostroot revoke bin.mt.plus

# 6. Enable Zero-Trust Boot Guard (/data/adb/service.d/ghostroot_guard.sh) for new installs:
ghostroot guard enable
ghostroot guard status

# 7. Validate or deploy a new keybox.xml BEFORE trusting it (checks OpenSSL chain + expiry + Google CRL)
ghostroot keybox-check
ghostroot keybox-push /path/to/new_keybox.xml

# 8. Refresh Pixel 7 (panther_beta daifuku) or Pixel 6a Canary PIF & sync security_patch.txt
ghostroot pif-apply --device panther --track auto

# 9. Check WhatsApp standalone readiness & Meta SSO interference helpers
ghostroot whatsapp-prep
# Optional during OTP registration only:
ghostroot whatsapp-prep --freeze-meta
ghostroot whatsapp-prep --unfreeze-meta

# 10. Live verification (/proc/<pid>/maps + mountinfo + KeyAttestation + Play Integrity UI)
ghostroot verify --ui-check
```

## Success Criteria

Verify ALL of the following after final edits:
- `ghostroot audit` reports `0` critical warnings, synced `boot_hash` & `security_patch.txt`, non-revoked/unexpired `keybox.xml`, and zero risky LSPosed hooks on `com.whatsapp` / Play apps.
- `ghostroot verify --ui-check` confirms:
  - Target banking/WhatsApp/Play processes report `CLEAN (0 map leaks, 0 mount leaks)`
  - `KeyAttestation` displays `Bootloader is locked`
  - `Play Integrity API Checker` passes `MEETS_BASIC_INTEGRITY`, `MEETS_DEVICE_INTEGRITY`, and (with valid RKP keybox) `MEETS_STRONG_INTEGRITY`.
