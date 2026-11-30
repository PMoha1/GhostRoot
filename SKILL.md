---
name: ghostroot
description: >-
  Autonomous Android Zero-Trust Root Stealth, Play Integrity STRONG, and Selective
  Superuser Isolation skill. Trigger whenever the user asks to hide root across the
  system or from specific apps (banking, wallets, WhatsApp, Play Integrity), grant
  root exclusively to selected apps (e.g. Termux only), fix DEVICE/STRONG verdicts,
  validate/deploy Keybox/PIF configs, or audit LSPosed/Zygisk leaks via ADB.
---

# GhostRoot — Zero-Trust Android Root Stealth & Selective Access

Autonomous ADB + Root runbook and CLI (`ghostroot`) for isolating root from the entire Android userland and Google Play stack (**Default-Deny**) while granting Superuser access strictly on demand to explicitly allowlisted apps (e.g., `com.termux` only).

## When to Trigger

Activate this skill when the user requests any of:
- Hiding root globally across all apps (`"اخفاء الروت من كل الجوال"`, `"اخفاء الروت من النظام بالكامل"`)
- Exclusive allowlist root access (`"منح الصلاحية لتطبيق معين فقط مثل Termux"`, `"ghostroot grant"`)
- Fixing Play Integrity (`MEETS_DEVICE_INTEGRITY` / `MEETS_STRONG_INTEGRITY`), WhatsApp root/bootloader bans, or banking/wallet root detection
- Auditing Magisk/Zygisk Assistant, TrickyStoreOSS/TEESimulator-RS, `keybox.xml`, `pif.prop`, or LSPosed leaks

## Core Architecture (Verified Field Rules)

1. **Magisk `Enforce DenyList = OFF` (`denylist=0`) + `Zygisk Assistant`:**
   - Do **NOT** enable `Enforce DenyList` when using `PlayIntegrityFix` + `Zygisk Assistant` (`Shamiko` fails on Magisk `30+/31+` with `Unsupported environment`).
   - With `denylist=0`, `Zygisk Assistant` strips Magisk/overlay/module mounts and hides Zygisk maps for all DenyListed apps—including Google Play Services processes (`com.google.android.gms`, `.unstable`, `.persistent`, `.ui`, `:snet`), `com.google.android.gsf`, and `com.android.vending`—while allowing `PlayIntegrityFix` to keep injecting cleanly.
2. **Hardware Keystore Spoofing (`TrickyStoreOSS` / `TEESimulator-RS`) + Valid Keybox + `boot_hash`:**
   - Place Play Store, GMS, GSF, WhatsApp, wallets, and integrity checkers in `/data/adb/tricky_store/target.txt` with **`!`** (Certificate Generate mode), and remaining non-root `-3` user apps in plain `AUTO` mode.
   - Sync `/data/adb/boot_hash` with `getprop ro.boot.vbmeta.digest` and sync `/data/adb/tricky_store/security_patch.txt` (`system=prop`, `boot=YYYY-MM-DD`, `vendor=YYYY-MM-DD`) to match `pif.prop`.
3. **PIF Fingerprint Consistency (`DEVICE_INITIAL_SDK_INT=32`):**
   - Spoofing Pixel 7–10 fingerprints (`comet_beta`, etc.) with `DEVICE_INITIAL_SDK_INT > 32` frequently drops `MEETS_DEVICE_INTEGRITY` / `MEETS_STRONG_INTEGRITY` to `BASIC` only.
   - Use **`bluejay_beta` (Pixel 6a, `DEVICE_INITIAL_SDK_INT=32`)** with `spoofBuild=true`, `spoofProps=true`, `spoofProvider=false`, `spoofSignature=false`, `spoofVendingBuild=true`, `spoofVendingSdk=false`, `DEBUG=false`.
4. **Eliminate Unnecessary LSPosed Injection:**
   - Remove `com.whatsapp` and Play Integrity checkers from `es.chiteroman.bootloaderspoofer` (or similar Xposed hooks) once `TrickyStoreOSS` / `TEESimulator-RS` handles Keystore2 natively. Injecting LSPosed into WhatsApp exposes ART Xposed frames.
5. **Non-Destructive Guardrails (CRITICAL):**
   - **NEVER** run `pm clear com.google.android.gms` or remove the user's Google accounts without explicit permission.
   - **NEVER** run `pm clear com.whatsapp` automatically—validate WhatsApp stealth first and coordinate OTP cutover with the user.
   - Always preserve the hidden Magisk Manager stub app (never add it to DenyList).

## Standard Execution Workflow

```bash
# 1. Full multi-layer audit (Magisk, Zygisk, PIF, Keybox CRL, LSPosed scope, /proc leaks)
ghostroot audit

# 2. Enforce Default-Deny stealth across ALL third-party apps + Play stack,
#    keeping ONLY com.termux (+ hidden Magisk if present) visible to root:
ghostroot stealth-all --only com.termux --prune-su-policies

#    (Or keep standard admin stack: Termux + LSPosed + Shizuku)
ghostroot stealth-all --allow com.termux

# 3. Validate or deploy a new keybox.xml BEFORE trusting it (checks OpenSSL chain + expiry + Google CRL)
ghostroot keybox-check
ghostroot keybox-push /path/to/new_keybox.xml

# 4. Refresh Pixel 6a (bluejay_beta) Canary PIF & sync security_patch.txt from host (saves phone mobile data)
ghostroot pif-apply --device bluejay

# 5. Grant root temporarily or permanently to ONE specific app without exposing other apps
ghostroot grant bin.mt.plus --auto-su --restart

# 6. Re-isolate that app immediately after task completion
ghostroot isolate bin.mt.plus --revoke-su

# 7. Check WhatsApp standalone readiness & Meta SSO interference helpers
ghostroot whatsapp-prep
# Optional during OTP registration only:
ghostroot whatsapp-prep --freeze-meta
ghostroot whatsapp-prep --unfreeze-meta

# 8. Live verification (/proc/<pid>/maps + mountinfo + KeyAttestation + Play Integrity UI)
ghostroot verify --ui-check
```

## Success Criteria

Verify ALL of the following after final edits:
- `ghostroot audit` reports `0` critical warnings, synced `boot_hash` & `security_patch.txt`, non-revoked/unexpired `keybox.xml`, and zero risky LSPosed hooks on `com.whatsapp` / Play apps.
- `ghostroot verify --ui-check` confirms:
  - Target banking/WhatsApp/Play processes report `CLEAN (0 map leaks, 0 mount leaks)`
  - `KeyAttestation` displays `Bootloader is locked`
  - `Play Integrity API Checker` passes `MEETS_BASIC_INTEGRITY`, `MEETS_DEVICE_INTEGRITY`, and (with valid RKP keybox) `MEETS_STRONG_INTEGRITY`.
