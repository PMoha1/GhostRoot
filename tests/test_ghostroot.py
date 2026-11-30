#!/usr/bin/env python3
"""Unit tests for GhostRoot validators, parsers, and safety guards."""

import argparse
import os
import sys
import unittest

SCRIPTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
sys.path.insert(0, SCRIPTS)

from ghostroot import cmd_stealth_all, parse_target_txt, validate_identifier  # noqa: E402
from pif_keybox_lib import audit_pif_props, clean_pem, normalize_serial, validate_keybox_xml  # noqa: E402


class _MockAdb:
    def __init__(self) -> None:
        self.serial = "MOCK_SERIAL"
        self.su_cmds: list[str] = []
        self.written_files: dict[str, str] = {}

    def su(self, script: str, check: bool = False) -> str:
        self.su_cmds.append(script)
        if "pm list packages -3" in script:
            return "com.termux\ncom.whatsapp\ncom.ahd.jaib\nbin.mt.plus\norg.lsposed.manager\n"
        if "magisk --denylist ls" in script:
            return ""
        if "cat /data/system/packages.list" in script:
            return "com.termux 10341 0\ncom.whatsapp 10352 0\nbin.mt.plus 10311 0\n"
        if "magisk --sqlite" in script and "policies" in script:
            return "uid=10341|policy=2|until=0|logging=1|notification=1\nuid=10311|policy=2|until=0|logging=1|notification=1\n"
        if "getprop ro.boot.vbmeta.digest" in script:
            return "a" * 64
        return ""

    def su_ok(self, script: str) -> tuple[int, str, str]:
        self.su_cmds.append(script)
        if "magisk --sqlite" in script and "requester" in script:
            return 1, "", ""
        if "[ -f /data/adb/tricky_store/target.txt.ghostroot.bak ]" in script:
            return 1, "", ""
        return 0, "", ""

    def read_root_file(self, remote_path: str) -> str | None:
        return None

    def write_root_file(self, remote_path: str, content: str, mode: str = "0644") -> None:
        self.written_files[remote_path] = content


class TestGhostRootParsers(unittest.TestCase):
    def test_clean_pem_strips_indentation(self) -> None:
        raw = "\n    -----BEGIN CERTIFICATE-----\n        MIIB123=\n    -----END CERTIFICATE-----\n"
        self.assertEqual(
            clean_pem(raw),
            "-----BEGIN CERTIFICATE-----\nMIIB123=\n-----END CERTIFICATE-----\n",
        )

    def test_normalize_serial(self) -> None:
        self.assertEqual(normalize_serial("00:DA:99:3D"), "da993d")
        self.assertEqual(normalize_serial("0000"), "0")

    def test_identifier_validation_blocks_shell_injection(self) -> None:
        self.assertEqual(validate_identifier("com.termux"), "com.termux")
        self.assertEqual(validate_identifier("com.google.android.gms:snet"), "com.google.android.gms:snet")
        for bad in ("com.termux; id", "$(whoami)", "pkg | rm", "../etc/passwd", ""):
            with self.assertRaises(ValueError):
                validate_identifier(bad)

    def test_parse_target_txt(self) -> None:
        raw = "# comment\ncom.android.vending!\ncom.whatsapp!\ncom.example.auto\napp.test?\n"
        self.assertEqual(
            parse_target_txt(raw),
            {
                "com.android.vending": "!",
                "com.whatsapp": "!",
                "com.example.auto": "",
                "app.test": "?",
            },
        )

    def test_audit_pif_flags_comet_and_passes_bluejay(self) -> None:
        bad = (
            "MODEL=Pixel 9 Pro Fold\n"
            "FINGERPRINT=google/comet_beta/comet:CANARY/ZP11.261016.008/16754936:user/release-keys\n"
            "DEVICE_INITIAL_SDK_INT=34\n"
            "spoofProvider=true\n"
        )
        res_bad = audit_pif_props(bad, device_sdk=37)
        self.assertFalse(res_bad["healthy"])
        self.assertGreaterEqual(len(res_bad["issues"]), 3)

        good = (
            "MODEL=Pixel 6a\n"
            "FINGERPRINT=google/bluejay_beta/bluejay:CANARY/ZP11.261016.008/16754936:user/release-keys\n"
            "SECURITY_PATCH=2026-11-05\n"
            "DEVICE_INITIAL_SDK_INT=32\n"
            "spoofBuild=true\nspoofProps=true\nspoofProvider=false\nspoofVendingBuild=true\nDEBUG=false\n"
        )
        res_good = audit_pif_props(good, device_sdk=37)
        self.assertTrue(res_good["healthy"])
        self.assertEqual(res_good["issues"], [])

    def test_invalid_keybox_xml_rejected(self) -> None:
        report = validate_keybox_xml("<not-valid", check_crl=False)
        self.assertFalse(report["valid_xml"])
        self.assertFalse(report["valid_overall"])

    def test_stealth_all_only_termux_prunes_others(self) -> None:
        mock = _MockAdb()
        args = argparse.Namespace(
            allow=None,
            only="com.termux",
            sensitive=None,
            enforce_denylist=False,
            prune_su_policies=True,
        )
        rc = cmd_stealth_all(mock, args)  # type: ignore[arg-type]
        self.assertEqual(rc, 0)
        joined = "\n".join(mock.su_cmds)
        self.assertIn("magisk --denylist rm com.termux", joined)
        self.assertIn("magisk --denylist add com.whatsapp com.whatsapp", joined)
        self.assertIn("magisk --denylist add bin.mt.plus bin.mt.plus", joined)
        self.assertIn("magisk --denylist add org.lsposed.manager org.lsposed.manager", joined)
        self.assertIn("DELETE FROM policies WHERE uid=10311;", joined)
        self.assertNotIn("DELETE FROM policies WHERE uid=10341;", joined)
        target_txt = mock.written_files.get("/data/adb/tricky_store/target.txt", "")
        self.assertIn("com.whatsapp!", target_txt)
        self.assertNotIn("com.termux", target_txt)


if __name__ == "__main__":
    unittest.main()
