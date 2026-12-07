#!/usr/bin/env python3
"""Unit tests for GhostRoot validators, parsers, and safety guards."""

import argparse
import os
import sys
import unittest

SCRIPTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts")
sys.path.insert(0, SCRIPTS)

from ghostroot import cmd_grant, cmd_isolate, cmd_stealth_all, parse_target_txt, validate_identifier  # noqa: E402
from pif_keybox_lib import audit_pif_props, clean_pem, normalize_serial, validate_keybox_xml  # noqa: E402
from root_discovery import render_guard_script, scan_installed_root_capabilities  # noqa: E402


class _MockAdb:
    def __init__(self) -> None:
        self.serial = "MOCK_SERIAL"
        self.su_cmds: list[str] = []
        self.written_files: dict[str, str] = {}

    def su(self, script: str, check: bool = False) -> str:
        self.su_cmds.append(script)
        if "unzip -p" in script and "AndroidManifest.xml" in script:
            return (
                "com.termux||\n"
                "com.whatsapp||\n"
                "com.binance.dev||Lcom/scottyab/rootbeer/,\n"
                "bin.mt.plus|ACCESS_SUPERUSER,|Lcom/topjohnwu/superuser/,\n"
                "dev.bluehouse.enablevolte|shizuku,|\n"
                "es.chiteroman.bootloaderspoofer|xposedmodule,|\n"
            )
        if "pm list packages -3" in script:
            return "com.termux\ncom.whatsapp\ncom.binance.dev\nbin.mt.plus\ndev.bluehouse.enablevolte\norg.lsposed.manager\n"
        if "magisk --denylist ls" in script:
            return ""
        if "cat /data/system/packages.list" in script:
            return "com.termux 10341 0\ncom.whatsapp 10352 0\ncom.binance.dev 10355 0\nbin.mt.plus 10311 0\ndev.bluehouse.enablevolte 10360 0\n"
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
        return self.written_files.get(remote_path)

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
            "MODEL=Pixel 7\n"
            "FINGERPRINT=google/panther_beta/panther:DEV/DP21.261120.006/17058340:user/release-keys\n"
            "SECURITY_PATCH=2026-11-05\n"
            "DEVICE_INITIAL_SDK_INT=33\n"
            "spoofBuild=true\nspoofProps=true\nspoofProvider=false\nspoofVendingBuild=true\nDEBUG=false\n"
        )
        res_good = audit_pif_props(good, device_sdk=37)
        self.assertTrue(res_good["healthy"])
        self.assertEqual(res_good["issues"], [])

        good_a13 = (
            "MODEL=Pixel 6a\n"
            "FINGERPRINT=google/bluejay_beta/bluejay:CANARY/ZP11.261016.008/16754936:user/release-keys\n"
            "SECURITY_PATCH=2026-11-05\n"
            "DEVICE_INITIAL_SDK_INT=32\n"
            "spoofBuild=true\nspoofProps=true\nspoofProvider=false\nspoofVendingBuild=true\nDEBUG=false\n"
        )
        self.assertTrue(audit_pif_props(good_a13, device_sdk=37)["healthy"])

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
        allow_txt = mock.written_files.get("/data/adb/ghostroot/allowlist.txt", "")
        self.assertIn("com.termux", allow_txt)

    def test_discover_root_separates_su_shizuku_xposed_and_rootbeer(self) -> None:
        mock = _MockAdb()
        res = scan_installed_root_capabilities(
            mock,
            packages=[
                "com.termux",
                "com.whatsapp",
                "com.binance.dev",
                "bin.mt.plus",
                "dev.bluehouse.enablevolte",
                "es.chiteroman.bootloaderspoofer",
            ],
            deep_dex=True,
            allowlist={"com.termux"},
            su_uids={10341},
            pkg_uids={"com.termux": 10341, "bin.mt.plus": 10311},
        )
        self.assertEqual([x["package"] for x in res["active_allowed"]], ["com.termux"])
        self.assertEqual([x["package"] for x in res["root_candidates"]], ["bin.mt.plus"])
        self.assertEqual([x["package"] for x in res["shizuku_clients"]], ["dev.bluehouse.enablevolte"])
        self.assertEqual([x["package"] for x in res["xposed_modules"]], ["es.chiteroman.bootloaderspoofer"])
        self.assertIn("com.whatsapp", res["stealth_apps"])
        self.assertIn("com.binance.dev", res["stealth_apps"])
        self.assertNotIn("bin.mt.plus", res["stealth_apps"])

    def test_allow_and_revoke_persist_allowlist_and_su_policy(self) -> None:
        mock = _MockAdb()
        allow_args = argparse.Namespace(
            cmd="allow",
            packages=["bin.mt.plus"],
            auto_su=True,
            prompt_only=False,
            keep_tricky=False,
            sync=True,
            restart=True,
        )
        self.assertEqual(cmd_grant(mock, allow_args), 0)  # type: ignore[arg-type]
        allow_txt = mock.written_files.get("/data/adb/ghostroot/allowlist.txt", "")
        self.assertIn("com.termux", allow_txt)
        self.assertIn("bin.mt.plus", allow_txt)
        joined = "\n".join(mock.su_cmds)
        self.assertIn("VALUES (10311, 2, 0, 1, 1);", joined)
        self.assertIn("magisk --denylist add com.whatsapp com.whatsapp", joined)
        self.assertNotIn("bin.mt.plus", mock.written_files.get("/data/adb/tricky_store/target.txt", ""))

        revoke_args = argparse.Namespace(
            cmd="revoke",
            packages=["bin.mt.plus"],
            generate=False,
            revoke_su=True,
        )
        self.assertEqual(cmd_isolate(mock, revoke_args), 0)  # type: ignore[arg-type]
        allow_after = mock.written_files.get("/data/adb/ghostroot/allowlist.txt", "")
        self.assertIn("com.termux", allow_after)
        self.assertNotIn("bin.mt.plus", allow_after)
        self.assertIn("DELETE FROM policies WHERE uid=10311;", "\n".join(mock.su_cmds))

    def test_render_guard_script_structure(self) -> None:
        script = render_guard_script()
        self.assertTrue(script.startswith("#!/system/bin/sh"))
        self.assertIn('ALLOWLIST="/data/adb/ghostroot/allowlist.txt"', script)
        self.assertIn("magisk --denylist add", script)
        self.assertIn("pm list packages -3", script)


if __name__ == "__main__":
    unittest.main()
