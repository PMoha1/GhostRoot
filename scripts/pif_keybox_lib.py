#!/usr/bin/env python3
"""Cryptographic keybox verification and Pixel Canary PIF utilities for GhostRoot."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

GOOGLE_CRL_URL = "https://android.googleapis.com/attestation/status"
FLASH_HTML_URL = "https://flash.android.com"
FLASH_BUILDS_URL = "https://content-flashstation-pa.googleapis.com/v1/builds"
SECURITY_BULLETIN_URL = "https://source.android.com/docs/security/bulletin/pixel"
CANARY_MINER_RAW = "https://raw.githubusercontent.com/Vagelis1608/get_the_canary_miner/main/devices"
CANARY_MINER_CDN = "https://cdn.jsdelivr.net/gh/Vagelis1608/get_the_canary_miner@main/devices"
BETA_MINER_RAW = "https://raw.githubusercontent.com/Vagelis1608/get_the_canary_miner/main/betas"
BETA_MINER_CDN = "https://cdn.jsdelivr.net/gh/Vagelis1608/get_the_canary_miner@main/betas"


def clean_pem(pem_text: str) -> str:
    """Normalize indented XML PEM blocks so OpenSSL parses them reliably."""
    lines = [line.strip() for line in pem_text.replace("\r\n", "\n").splitlines() if line.strip()]
    return ("\n".join(lines) + "\n") if lines else ""

FIRST_API_LEVELS: dict[str, int] = {
    "oriole": 31,
    "raven": 31,
    "bluejay": 32,
    "panther": 33,
    "cheetah": 33,
    "lynx": 33,
    "felix": 33,
    "tangorpro": 33,
    "shiba": 34,
    "husky": 34,
    "akita": 34,
    "tokay": 34,
    "caiman": 34,
    "komodo": 34,
    "comet": 34,
    "tegu": 35,
    "stallion": 35,
    "frankel": 36,
    "blazer": 36,
    "mustang": 36,
    "rango": 36,
    "cubs": 37,
    "grizzly": 37,
    "kodiak": 37,
    "yogi": 37,
}

PIXEL_MODELS: dict[str, str] = {
    "bluejay": "Pixel 6a",
    "oriole": "Pixel 6",
    "raven": "Pixel 6 Pro",
    "panther": "Pixel 7",
    "cheetah": "Pixel 7 Pro",
    "lynx": "Pixel 7a",
}


def http_get_text(url: str, headers: dict[str, str] | None = None, timeout: int = 15) -> str:
    """Perform a simple HTTP GET and decode UTF-8 response text."""
    req_headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64)"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def normalize_serial(serial_hex: str) -> str:
    """Normalize certificate serial hex to lowercase without colons or leading zeros."""
    cleaned = re.sub(r"[^0-9a-fA-F]", "", serial_hex).lower().lstrip("0")
    return cleaned or "0"


def _parse_openssl_date(raw: str) -> datetime | None:
    """Parse OpenSSL ASN.1 time string into an aware UTC datetime."""
    cleaned = " ".join(raw.strip().split())
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            dt = datetime.strptime(cleaned, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _run_openssl(args: list[str], stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run openssl subprocess cleanly."""
    return subprocess.run(
        ["openssl", *args],
        input=stdin_text,
        text=True,
        capture_output=True,
        check=False,
    )


def _inspect_cert_pem(cert_pem: str) -> dict[str, Any]:
    """Extract subject, issuer, serial, validity, and public key via openssl."""
    res = _run_openssl(
        ["x509", "-noout", "-subject", "-issuer", "-serial", "-dates", "-pubkey"],
        stdin_text=cert_pem,
    )
    info: dict[str, Any] = {
        "subject": "",
        "issuer": "",
        "serial_raw": "",
        "serial": "",
        "not_before": None,
        "not_after": None,
        "pubkey_pem": "",
    }
    if res.returncode != 0:
        info["error"] = res.stderr.strip() or "openssl x509 failed"
        return info

    pub_lines: list[str] = []
    in_pub = False
    for line in res.stdout.splitlines():
        if line.startswith("-----BEGIN PUBLIC KEY-----"):
            in_pub = True
        if in_pub:
            pub_lines.append(line)
            if line.startswith("-----END PUBLIC KEY-----"):
                in_pub = False
            continue
        if line.startswith("subject="):
            info["subject"] = line.split("=", 1)[1].strip()
        elif line.startswith("issuer="):
            info["issuer"] = line.split("=", 1)[1].strip()
        elif line.startswith("serial="):
            raw = line.split("=", 1)[1].strip()
            info["serial_raw"] = raw
            info["serial"] = normalize_serial(raw)
        elif line.startswith("notBefore="):
            dt = _parse_openssl_date(line.split("=", 1)[1])
            info["not_before"] = dt.isoformat() if dt else line.split("=", 1)[1].strip()
        elif line.startswith("notAfter="):
            dt = _parse_openssl_date(line.split("=", 1)[1])
            info["not_after"] = dt.isoformat() if dt else line.split("=", 1)[1].strip()
    info["pubkey_pem"] = "\n".join(pub_lines).strip()
    return info


def _verify_cert_chain_and_key(certs: list[str], priv_pem: str) -> dict[str, Any]:
    """Verify private-to-leaf pubkey match and certificate chain linkage."""
    result: dict[str, Any] = {
        "chain_verified": None,
        "privkey_match": None,
        "verify_detail": "",
    }
    if not certs:
        result["verify_detail"] = "no certificates in chain"
        return result

    leaf = certs[0]
    if priv_pem:
        priv_res = _run_openssl(["pkey", "-pubout"], stdin_text=priv_pem)
        leaf_pub = _inspect_cert_pem(leaf).get("pubkey_pem", "")
        if priv_res.returncode == 0 and leaf_pub:
            result["privkey_match"] = priv_res.stdout.strip() == leaf_pub
        else:
            result["privkey_match"] = False

    with tempfile.TemporaryDirectory(prefix="ghostroot_kb_") as tmpdir:
        leaf_path = os.path.join(tmpdir, "leaf.pem")
        root_path = os.path.join(tmpdir, "root.pem")
        interm_path = os.path.join(tmpdir, "interm.pem")
        with open(leaf_path, "w", encoding="utf-8") as fh:
            fh.write(leaf + "\n")
        with open(root_path, "w", encoding="utf-8") as fh:
            fh.write(certs[-1] + "\n")

        cmd = ["verify", "-CAfile", root_path]
        if len(certs) > 2:
            with open(interm_path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(certs[1:-1]) + "\n")
            cmd.extend(["-untrusted", interm_path])
        cmd.append(leaf_path)
        vres = _run_openssl(cmd)
        result["chain_verified"] = vres.returncode == 0
        result["verify_detail"] = (vres.stdout or vres.stderr).strip()
    return result


def fetch_google_crl() -> dict[str, Any] | None:
    """Download Google's official Android Key Attestation CRL JSON."""
    try:
        raw = http_get_text(
            GOOGLE_CRL_URL,
            headers={"Cache-Control": "no-cache", "Accept": "application/json"},
            timeout=12,
        )
        data = json.loads(raw)
        entries = data.get("entries", {})
        if isinstance(entries, dict):
            return {normalize_serial(k): v for k, v in entries.items()}
    except Exception:
        return None
    return None


def validate_keybox_xml(xml_text: str, check_crl: bool = True) -> dict[str, Any]:
    """Validate structure, expiry, cryptographic chain, and Google CRL status of keybox.xml."""
    report: dict[str, Any] = {
        "valid_xml": False,
        "has_openssl": shutil.which("openssl") is not None,
        "device_id": "",
        "key_count": 0,
        "algorithms": [],
        "keys": [],
        "crl_checked": False,
        "revoked_serials": [],
        "expired_keys": [],
        "valid_overall": False,
        "warnings": [],
    }
    try:
        root = ET.fromstring(xml_text.strip())
    except ET.ParseError as exc:
        report["warnings"].append(f"XML parse error: {exc}")
        return report

    report["valid_xml"] = True
    keybox_el = root.find(".//Keybox")
    if keybox_el is not None:
        report["device_id"] = keybox_el.attrib.get("DeviceID", "")

    key_elems = root.findall(".//Key")
    if not key_elems:
        report["warnings"].append("No <Key> elements found in keybox XML")
        return report

    crl_entries = fetch_google_crl() if check_crl else None
    report["crl_checked"] = crl_entries is not None
    if check_crl and crl_entries is None:
        report["warnings"].append("Could not reach Google attestation CRL")

    now = datetime.now(timezone.utc)
    all_keys_ok = True

    for key_el in key_elems:
        alg = key_el.attrib.get("algorithm", "unknown").lower()
        report["algorithms"].append(alg)
        priv_el = key_el.find("PrivateKey")
        priv_pem = clean_pem(priv_el.text or "") if priv_el is not None else ""
        cert_els = key_el.findall("./CertificateChain/Certificate")
        cert_pems = [clean_pem(el.text or "") for el in cert_els if (el.text or "").strip()]

        key_info: dict[str, Any] = {
            "algorithm": alg,
            "cert_count": len(cert_pems),
            "certs": [],
            "privkey_match": None,
            "chain_verified": None,
            "revoked": False,
            "expired": False,
            "min_hours_left": None,
        }

        if not report["has_openssl"]:
            report["warnings"].append("openssl binary not found on host; skipping X.509 crypto validation")
            all_keys_ok = False
        else:
            crypto_check = _verify_cert_chain_and_key(cert_pems, priv_pem)
            key_info["privkey_match"] = crypto_check["privkey_match"]
            key_info["chain_verified"] = crypto_check["chain_verified"]
            key_info["verify_detail"] = crypto_check["verify_detail"]
            if crypto_check["privkey_match"] is False or crypto_check["chain_verified"] is False:
                all_keys_ok = False

            for idx, pem in enumerate(cert_pems):
                cinfo = _inspect_cert_pem(pem)
                serial = cinfo.get("serial", "")
                if crl_entries is not None and serial and serial in crl_entries:
                    cinfo["crl_status"] = crl_entries[serial]
                    key_info["revoked"] = True
                    report["revoked_serials"].append({"serial": serial, "detail": crl_entries[serial]})
                    all_keys_ok = False
                elif crl_entries is not None:
                    cinfo["crl_status"] = "NOT_IN_CRL"

                na = cinfo.get("not_after")
                if isinstance(na, str):
                    try:
                        na_dt = datetime.fromisoformat(na)
                        hours_left = (na_dt - now).total_seconds() / 3600.0
                        cinfo["hours_left"] = round(hours_left, 1)
                        if key_info["min_hours_left"] is None or hours_left < key_info["min_hours_left"]:
                            key_info["min_hours_left"] = round(hours_left, 1)
                        if hours_left <= 0:
                            key_info["expired"] = True
                            report["expired_keys"].append(f"{alg}[{idx}] ({serial})")
                            all_keys_ok = False
                        elif hours_left < 48:
                            report["warnings"].append(
                                f"{alg} cert[{idx}] ({serial}) expires in {hours_left:.1f}h"
                            )
                    except ValueError:
                        pass
                cinfo.pop("pubkey_pem", None)
                key_info["certs"].append(cinfo)

        report["keys"].append(key_info)

    report["key_count"] = len(key_elems)
    if "ecdsa" not in report["algorithms"]:
        report["warnings"].append("Keybox has no ECDSA key block")
    if "rsa" not in report["algorithms"]:
        report["warnings"].append("ECDSA-only RKP keybox (normal for modern RKP keyboxes)")

    report["valid_overall"] = bool(report["has_openssl"] and all_keys_ok and report["key_count"] > 0)
    return report


def parse_kv_file(text: str) -> dict[str, str]:
    """Parse key=value lines (ignoring blank lines and # comments)."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        out[key.strip()] = val.strip().strip('"').strip("'")
    return out


def audit_pif_props(pif_text: str, device_sdk: int | None = None) -> dict[str, Any]:
    """Inspect PIF properties for known Android 13-17 STRONG integrity pitfalls."""
    kv = parse_kv_file(pif_text)
    fp = kv.get("FINGERPRINT", "")
    model = kv.get("MODEL", "")
    patch = kv.get("SECURITY_PATCH", "")
    init_sdk_raw = kv.get("DEVICE_INITIAL_SDK_INT", "")
    issues: list[str] = []
    warnings: list[str] = []

    if not fp:
        issues.append("Missing FINGERPRINT in PIF config")

    fp_product = ""
    fp_device = ""
    if "/" in fp:
        parts = fp.split("/")
        if len(parts) >= 3:
            fp_product = parts[1]
            fp_device = parts[2].split(":")[0]

    init_sdk: int | None = int(init_sdk_raw) if init_sdk_raw.isdigit() else None
    if init_sdk is None:
        warnings.append("DEVICE_INITIAL_SDK_INT is missing or non-numeric")
    elif init_sdk > 33:
        issues.append(
            f"DEVICE_INITIAL_SDK_INT={init_sdk} (>33) frequently drops MEETS_STRONG_INTEGRITY "
            "with RKP/modern attestation; prefer Pixel 7 (panther_beta daifuku, INIT_SDK=33) or Pixel 6a (bluejay_beta, INIT_SDK=32)"
        )

    modern_non_a13 = {"comet", "tokay", "caiman", "komodo", "mustang", "blazer", "rango", "frankel", "tegu", "shiba", "husky", "akita", "stallion", "cubs", "grizzly", "kodiak", "yogi"}
    if fp_device in modern_non_a13:
        issues.append(
            f"Fingerprint device '{fp_device}' ({model or 'unknown'}) shipped on Android 14+; "
            "Google often rejects DEVICE/STRONG on spoofed Pixel 8-11 fingerprints. Recommend panther_beta (Pixel 7) or bluejay_beta."
        )

    if kv.get("spoofProvider", "false").lower() in ("true", "1"):
        issues.append("spoofProvider=true overrides Keystore and breaks TrickyStore/TEESimulator STRONG verdict")

    if device_sdk is not None and device_sdk >= 33:
        svb = kv.get("spoofVendingBuild", kv.get("spoofVendingFinger", "false")).lower()
        if svb not in ("true", "1"):
            warnings.append("spoofVendingBuild is disabled on Android 13+; Play Integrity usually expects true with PIF+TrickyStore")

    if kv.get("DEBUG", "false").lower() in ("true", "1"):
        warnings.append("DEBUG=true logs verbose PIF traces to logcat; set DEBUG=false for stealth")

    return {
        "parsed": kv,
        "fp_product": fp_product,
        "fp_device": fp_device,
        "security_patch": patch,
        "device_initial_sdk_int": init_sdk,
        "issues": issues,
        "warnings": warnings,
        "healthy": len(issues) == 0,
    }


def fetch_pixel_canary_pif(device: str = "panther", track: str = "auto") -> dict[str, str]:
    """Fetch a live Pixel Beta/Canary identity (daifuku first, then Canary, then Flashstation)."""
    device = device.replace("_beta", "").strip().lower()
    if device == "auto":
        device = "panther"
    product = f"{device}_beta"

    candidate_urls: list[str] = []
    if track in ("auto", "daifuku"):
        candidate_urls.extend([f"{BETA_MINER_RAW}/daifuku/{device}.pif.prop", f"{BETA_MINER_CDN}/daifuku/{device}.pif.prop"])
    if track in ("auto", "canary"):
        candidate_urls.extend([f"{CANARY_MINER_RAW}/{device}.pif.prop", f"{CANARY_MINER_CDN}/{device}.pif.prop"])
    if track in ("auto", "cinnamonbun"):
        candidate_urls.extend([f"{BETA_MINER_RAW}/cinnamonbun/{device}.pif.prop", f"{BETA_MINER_CDN}/cinnamonbun/{device}.pif.prop"])

    for url in candidate_urls:
        try:
            raw_prop = http_get_text(url, timeout=12)
            kv = parse_kv_file(raw_prop)
            if kv.get("FINGERPRINT"):
                return {
                    "MANUFACTURER": kv.get("MANUFACTURER", "Google"),
                    "MODEL": kv.get("MODEL", PIXEL_MODELS.get(device, "Pixel 7")),
                    "BRAND": kv.get("BRAND", "google"),
                    "PRODUCT": kv.get("PRODUCT", product),
                    "DEVICE": kv.get("DEVICE", device),
                    "FINGERPRINT": kv["FINGERPRINT"],
                    "SECURITY_PATCH": kv.get("SECURITY_PATCH", datetime.now(timezone.utc).strftime("%Y-%m-05")),
                    "DEVICE_INITIAL_SDK_INT": kv.get("DEVICE_INITIAL_SDK_INT", str(FIRST_API_LEVELS.get(device, 33))),
                    "spoofBuild": "true",
                    "spoofProps": "true",
                    "spoofProvider": "false",
                    "spoofSignature": "false",
                    "spoofVendingBuild": "true",
                    "spoofVendingSdk": "false",
                    "DEBUG": "false",
                }
        except Exception:
            continue

    flash_html = http_get_text(FLASH_HTML_URL, timeout=15)
    key_match = re.search(r"data-client-config=['\"][^'\"]*?;([^;&'\"]+)", flash_html)
    if not key_match:
        raise RuntimeError("Could not extract Flashstation API key from flash.android.com")
    api_key = key_match.group(1)

    builds_raw = http_get_text(
        f"{FLASH_BUILDS_URL}?product={product}&key={api_key}",
        headers={"Referer": FLASH_HTML_URL},
        timeout=15,
    )
    builds_json = json.loads(builds_raw)
    canary_entries = [
        b for b in builds_json.get("builds", [])
        if isinstance(b, dict) and b.get("previewMetadata", {}).get("canary") is True
    ]
    if not canary_entries:
        raise RuntimeError(f"No Canary builds returned for product={product}")

    latest = canary_entries[-1]
    build_id = str(latest.get("releaseCandidateName") or "").strip()
    incremental = str(latest.get("buildId") or "").strip()
    if not build_id or not incremental:
        raise RuntimeError(f"Malformed Canary build entry for {product}: {latest}")

    canary_ym = ""
    ym_match = re.search(r"canary-(\d{4})(\d{2})", str(latest.get("id") or ""))
    if ym_match:
        canary_ym = f"{ym_match.group(1)}-{ym_match.group(2)}"

    sec_patch = ""
    if canary_ym:
        try:
            bull_html = http_get_text(SECURITY_BULLETIN_URL, timeout=15)
            patch_match = re.search(rf"<td>({re.escape(canary_ym)}-\d{{2}})</td>", bull_html)
            if patch_match:
                sec_patch = patch_match.group(1)
        except Exception:
            sec_patch = ""
        if not sec_patch:
            sec_patch = f"{canary_ym}-05"
    else:
        seg_match = re.search(r"\.(\d{2})(\d{2})\d{2}\.", build_id)
        if seg_match:
            sec_patch = f"20{seg_match.group(1)}-{seg_match.group(2)}-05"
        else:
            sec_patch = datetime.now(timezone.utc).strftime("%Y-%m-05")

    return {
        "MANUFACTURER": "Google",
        "MODEL": PIXEL_MODELS.get(device, "Pixel 6a"),
        "BRAND": "google",
        "PRODUCT": product,
        "DEVICE": device,
        "FINGERPRINT": f"google/{product}/{device}:CANARY/{build_id}/{incremental}:user/release-keys",
        "SECURITY_PATCH": sec_patch,
        "DEVICE_INITIAL_SDK_INT": str(FIRST_API_LEVELS.get(device, 32)),
        "spoofBuild": "true",
        "spoofProps": "true",
        "spoofProvider": "false",
        "spoofSignature": "false",
        "spoofVendingBuild": "true",
        "spoofVendingSdk": "false",
        "DEBUG": "false",
    }


def format_pif_prop(kv: dict[str, str]) -> str:
    """Serialize PIF dictionary into canonical pif.prop format."""
    ordered = [
        "MANUFACTURER",
        "MODEL",
        "BRAND",
        "PRODUCT",
        "DEVICE",
        "FINGERPRINT",
        "SECURITY_PATCH",
        "DEVICE_INITIAL_SDK_INT",
        "spoofBuild",
        "spoofProps",
        "spoofProvider",
        "spoofSignature",
        "spoofVendingBuild",
        "spoofVendingSdk",
        "DEBUG",
    ]
    lines = [f"{k}={kv[k]}" for k in ordered if k in kv]
    extras = [f"{k}={v}" for k, v in kv.items() if k not in ordered]
    return "\n".join(lines + extras) + "\n"
