# GhostRoot Android Companion App

Native **Flutter + Kotlin SU Engine** companion app for **GhostRoot** (`PMoha1/GhostRoot`).

## Features
- **Universal Root Support:** Detects and integrates with **Magisk**, **KernelSU**, and **APatch**.
- **Shared Zero-Trust Allowlist:** Reads and writes `/data/adb/ghostroot/allowlist.txt` and `/data/adb/service.d/ghostroot_guard.sh` seamlessly alongside the `ghostroot` CLI skill.
- **Native APK Root Discovery:** Fast streaming `ZipFile` scanner checking `AndroidManifest.xml` (`ACCESS_SUPERUSER`, `xposedmodule`, `shizuku`) and `classes*.dex` (`superuser`, `libsuperuser`, `RootTools`, `RootShell`, vs `RootBeer`).
- **Auto-Provisioner:** Installs missing stealth modules (`Zygisk Assistant`, `TrickyStoreOSS`, `PlayIntegrityFork`, `ReZygisk`) directly on-device via `magisk --install-module`, `ksud module install`, or `apd module install`.
- **Diagnostics:** On-device Keybox X.509 + Google CRL check, PIF `panther_beta` (`daifuku`) / `bluejay_beta` (`canary`) apply, and live `/proc/<pid>` leak scan.

## Install Prebuilt APK
Download `GhostRoot-v2.1.0.apk` (or latest) directly from [GitHub Releases](https://github.com/PMoha1/GhostRoot/releases/latest) and install on any rooted Android device (Magisk, KernelSU, or APatch).

## Build from Source
```bash
flutter pub get
flutter test
flutter build apk --release
```
