"""Offline regression tests for ipwhich-benchmark.py (no network, mihomo, or paid calls)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import yaml

SPEC = importlib.util.spec_from_file_location("ipwhich_benchmark", Path(__file__).resolve().parent.parent / "scripts" / "benchmark.py")
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class RegionAndLabelTests(unittest.TestCase):
    def test_region_resolution_covers_flags_chinese_english_and_rejects_conflicts(self):
        self.assertEqual(MOD.region_of("🇭🇰 香港 IPLC 01"), "HK")
        self.assertEqual(MOD.region_of("日本 东京 家宽"), "JP")
        self.assertEqual(MOD.region_of("Singapore-02"), "SG")
        self.assertEqual(MOD.region_of("US-LosAngeles-01"), "US")
        self.assertEqual(MOD.region_of("迪拜 01"), "AE")
        self.assertEqual(MOD.region_of("巴西 圣保罗"), "BR")
        self.assertEqual(MOD.region_of("🇧🇹 不丹住宅丨5x BT"), "BT")
        self.assertEqual(MOD.region_of("🇬🇪 格鲁吉亚丨1x GE"), "GE")
        self.assertEqual(MOD.region_of("🇷🇪 法属留尼汪丨2x RE"), "RE")
        self.assertEqual(MOD.region_of("日本 新加坡 中转"), "unknown")
        self.assertEqual(MOD.region_of("自动选择"), "unknown")

    def test_label_type_conflicts_stay_unknown(self):
        self.assertEqual(MOD.label_type("香港 家宽 01"), "residential")
        self.assertEqual(MOD.label_type("美国 原生住宅 ISP"), "residential")
        self.assertEqual(MOD.label_type("日本 机房 01"), "hosting")
        self.assertEqual(MOD.label_type("韩国 5G 移动"), "mobile")
        self.assertEqual(MOD.label_type("家宽 5G 混合"), "unknown")
        self.assertEqual(MOD.label_type("普通线路 01"), "unknown")

    def test_evening_peak_window_uses_shanghai_timezone(self):
        self.assertFalse(MOD.is_evening_peak(datetime.fromisoformat("2026-12-05T19:59:00+08:00")))
        self.assertTrue(MOD.is_evening_peak(datetime.fromisoformat("2026-12-05T20:00:00+08:00")))
        self.assertTrue(MOD.is_evening_peak(datetime.fromisoformat("2026-12-05T22:59:59+08:00")))
        self.assertFalse(MOD.is_evening_peak(datetime.fromisoformat("2026-12-05T23:00:00+08:00")))


class PrepareAndBudgetTests(unittest.TestCase):
    def test_prepare_subscription_dedups_and_binds_loopback_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sub_file = tmp_path / "sub.yaml"
            sub_payload = {
                "dns": {
                    "enable": True,
                    "listen": "0.0.0.0:5335",
                    "enhanced-mode": "fake-ip",
                    "default-nameserver": ["223.5.5.5"],
                    "nameserver": ["https://223.5.5.5/dns-query"],
                    "nameserver-policy": {"+.example-priv.test": ["https://doh.example/dns-query/secret-id"]},
                },
                "proxies": [
                    {"name": "剩余流量：120GB", "type": "ss", "server": "1.1.1.1", "port": 443},
                    {"name": "香港 01", "type": "ss", "server": "hk1.example", "port": 443, "password": "secret"},
                    {"name": "香港 01 别名", "type": "ss", "server": "hk1.example", "port": 443, "password": "secret"},
                    {"name": "日本 家宽 01", "type": "vmess", "server": "jp1.example", "port": 443, "uuid": "u1"},
                    {"name": "美国 01", "type": "vless", "server": "us1.example", "port": 443, "uuid": "u2"},
                ],
            }
            sub_file.write_text(yaml.safe_dump(sub_payload, allow_unicode=True), encoding="utf-8")

            root = tmp_path / "round-doggygo"
            args = MOD.build_parser().parse_args(
                [
                    "prepare",
                    "--root",
                    str(root),
                    "--merchant",
                    "doggygo",
                    "--mode",
                    "subscription",
                    "--sample-plan",
                    "标准套餐（月付 160GB）",
                    "--subscription-file",
                    str(sub_file),
                ]
            )
            MOD.prepare(args)

            manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["inventoryEntries"], 4)
            self.assertEqual(manifest["uniqueConfigurations"], 3)
            self.assertEqual(manifest["duplicateAliases"], 1)
            self.assertNotIn("secret", json.dumps(manifest))

            pool_cfg = yaml.safe_load((root / "pool" / "config.yaml").read_text(encoding="utf-8"))
            self.assertEqual(len(pool_cfg["listeners"]), 3)
            self.assertTrue(all(item["listen"] == "127.0.0.1" for item in pool_cfg["listeners"]))
            self.assertEqual(os.stat(root / "pool" / "config.yaml").st_mode & 0o777, 0o600)
            self.assertIn("dns", pool_cfg)
            self.assertEqual(pool_cfg["dns"]["enhanced-mode"], "redir-host")
            self.assertNotIn("listen", pool_cfg["dns"])
            self.assertIn("+.example-priv.test", pool_cfg["dns"]["nameserver-policy"])
            self.assertNotIn("secret-id", json.dumps(manifest))

    def test_prepare_proxy_mode_keeps_credentials_out_of_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env_file = tmp_path / "ipequal.env"
            env_file.write_text("PROXY_US_01='socks5h://demoUser:demoPass99@198.51.100.9:1080'\n", encoding="utf-8")
            root = tmp_path / "round-ipequal"
            args = MOD.build_parser().parse_args(
                [
                    "prepare",
                    "--root",
                    str(root),
                    "--merchant",
                    "ipequal",
                    "--mode",
                    "proxy",
                    "--sample-plan",
                    "Max +（月付 1 人独享）",
                    "--proxy-env-file",
                    str(env_file),
                ]
            )
            MOD.prepare(args)
            manifest_raw = (root / "manifest.json").read_text(encoding="utf-8")
            self.assertNotIn("demoUser", manifest_raw)
            self.assertNotIn("demoPass99", manifest_raw)
            self.assertNotIn("198.51.100.9", manifest_raw)
            manifest = json.loads(manifest_raw)
            self.assertEqual(manifest["productType"], "residential")
            self.assertEqual(manifest["fixedRegionLabel"], "美国固定")
            self.assertEqual(os.stat(root / "pool" / "proxies.local.json").st_mode & 0o777, 0o600)

    def test_ledger_budget_and_restart_idempotency(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.sqlite"
            ledger = MOD.Ledger(path, lookup_budget=2, download_budget_bytes=1024)
            self.assertTrue(ledger.reserve("t1", "inventory", "lookup", "n1", lookup=2))
            with self.assertRaisesRegex(RuntimeError, "budget_exhausted"):
                ledger.reserve("t2", "inventory", "lookup", "n2", lookup=1)
            self.assertFalse(ledger.reserve("t1", "inventory", "lookup", "n1", lookup=1))
            self.assertTrue(ledger.reserve("s1", "evening", "speed", "n1", transfer=1024))
            with self.assertRaisesRegex(RuntimeError, "budget_exhausted"):
                ledger.reserve("s2", "evening", "speed", "n1", transfer=1)
            ledger.close()

    def test_measure_download_rejects_html_and_mismatched_sha256(self):
        payload = b"\x00" * 100_000
        asset_no_sha = {"url": "https://speed.example/down", "bytes": len(payload), "sha256": None}
        fake_ok = {
            "status": "pass",
            "httpStatus": 200,
            "bytes": len(payload),
            "totalSec": 0.5,
            "ttfbSec": 0.1,
            "contentType": "text/html",
        }
        with patch.object(MOD, "curl_request", return_value=(fake_ok.copy(), b"<html>" + b"x" * (len(payload) - 6))):
            res = MOD.measure_download(asset_no_sha, "http://127.0.0.1:53000")
            self.assertEqual(res["status"], "fail")
            self.assertNotIn("mbps", res)

        fake_bin = {**fake_ok, "contentType": "application/octet-stream"}
        with patch.object(MOD, "curl_request", return_value=(fake_bin.copy(), payload)):
            res = MOD.measure_download(asset_no_sha, "http://127.0.0.1:53000")
            self.assertEqual(res["status"], "pass")
            self.assertEqual(res["mbps"], 1.6)

        asset_with_sha = {
            "url": "https://speed.example/bin",
            "bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }
        with patch.object(MOD, "curl_request", return_value=(fake_bin.copy(), b"\x01" * len(payload))):
            res = MOD.measure_download(asset_with_sha, "http://127.0.0.1:53000")
            self.assertEqual(res["status"], "fail")
            self.assertEqual(res["reason"], "sha256_mismatch")


class SummaryAndSanitizationTests(unittest.TestCase):
    def test_summary_deduplicates_exits_separates_evening_speed_and_blocks_leaks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = {
                "schemaVersion": "ipwhich.benchmark/1",
                "createdAt": "2026-12-05T12:00:00+00:00",
                "merchant": "doggygo",
                "productType": "airport",
                "mode": "subscription",
                "sourceKind": "local_subscription_snapshot",
                "samplePlan": "标准套餐（月付 160GB）",
                "origin": "家庭宽带",
                "baseUrl": "https://purity-api.example.com",
                "fixedRegionLabel": None,
                "inventoryEntries": 3,
                "uniqueConfigurations": 3,
                "duplicateAliases": 0,
                "nodes": [
                    {"id": "doggygo-001", "port": 53000, "region": "HK", "labelType": "unknown"},
                    {"id": "doggygo-002", "port": 53001, "region": "HK", "labelType": "unknown"},
                    {"id": "doggygo-003", "port": 53002, "region": "JP", "labelType": "residential"},
                ],
                "lookupTargets": ["doggygo-001", "doggygo-002", "doggygo-003"],
                "speedTargets": ["doggygo-001", "doggygo-003"],
                "speedRepeats": 2,
                "asset": MOD.SPEED_PRESETS["cloudflare-25m"],
                "lookupBudget": 40,
                "lookupIntervalSec": 15.0,
                "downloadBudgetBytes": 600 * 1024**2,
            }
            MOD.save_json(root / "manifest.json", manifest)
            ledger = MOD.Ledger(root / "state.sqlite")

            # Two HK nodes share the SAME exit IP (203.0.113.10 -> purity 88); JP has 203.0.113.20 -> purity 42
            for nid, ip in (("doggygo-001", "203.0.113.10"), ("doggygo-002", "203.0.113.10"), ("doggygo-003", "203.0.113.20")):
                ledger.reserve(f"inventory:discover:{nid}:0", "inventory", "discover", nid)
                ledger.finish(f"inventory:discover:{nid}:0", {"status": "pass", "ip": ip})

            reports = {
                "doggygo-001": {"ip": "203.0.113.10", "risk": {"purity": 88}, "geo": {"country": "HK"}, "usageType": "business"},
                "doggygo-002": {"ip": "203.0.113.10", "risk": {"purity": 88}, "geo": {"country": "HK"}, "usageType": "business"},
                "doggygo-003": {"ip": "203.0.113.20", "risk": {"purity": 42}, "geo": {"country": "JP"}, "usageType": "hosting"},
            }
            for nid, body in reports.items():
                ledger.reserve(f"inventory:lookup:{nid}:0", "inventory", "lookup", nid, lookup=1)
                ledger.finish(f"inventory:lookup:{nid}:0", {"status": "pass", "body": body})

            # Evening speed samples: HK=120, 140 (median 130); JP=80, 100 (median 90) -> overall median 110
            for idx, mbps in enumerate((120.0, 140.0)):
                ledger.reserve(f"evening:speed:doggygo-001:{idx}", "evening", "speed", "doggygo-001")
                ledger.finish(f"evening:speed:doggygo-001:{idx}", {"status": "pass", "mbps": mbps, "eveningPeak": True})
            for idx, mbps in enumerate((80.0, 100.0)):
                ledger.reserve(f"evening:speed:doggygo-003:{idx}", "evening", "speed", "doggygo-003")
                ledger.finish(f"evening:speed:doggygo-003:{idx}", {"status": "pass", "mbps": mbps, "eveningPeak": True})
            ledger.close()

            audit, export = MOD.summary(root)
            self.assertEqual(audit["purity"]["sampleExitCount"], 2)  # deduplicated from 3 nodes to 2 unique exits
            self.assertEqual(audit["purity"]["cleanIpCount"], 1)  # only 203.0.113.10 >= 80
            self.assertEqual(audit["purity"]["medianPurity"], 65)  # median(88, 42)
            self.assertEqual(audit["inventory"]["verifiedReachableRegions"], 2)
            self.assertEqual(audit["speed"]["eveningMedianMbps"], 110)

            bench = export["benchmark"]
            self.assertFalse(bench["provisional"])
            self.assertEqual(bench["cleanIpCount"], 1)
            self.assertEqual(bench["sampleExitCount"], 2)
            self.assertEqual(bench["medianPurity"], 65)
            self.assertEqual(bench["regionCount"], 2)
            self.assertEqual(bench["speedMbps"], 110)

            # Verify zero IPv4, zero forbidden terms in public export
            export_raw = (root / "ipwhich-benchmark.json").read_text(encoding="utf-8")
            self.assertNotIn("203.0.113.10", export_raw)
            self.assertNotIn("203.0.113.20", export_raw)
            self.assertNotRegex(export_raw, MOD.FORBIDDEN_PUBLIC_TERMS)

    def test_off_peak_speed_does_not_populate_evening_speed_mbps(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = {
                "schemaVersion": "ipwhich.benchmark/1",
                "createdAt": "2026-12-05T06:00:00+00:00",
                "merchant": "ipequal",
                "productType": "residential",
                "mode": "proxy",
                "sourceKind": "local_proxy_env",
                "samplePlan": "Max +（月付 1 人独享）",
                "origin": "家庭宽带",
                "baseUrl": "https://purity-api.example.com",
                "fixedRegionLabel": "美国固定",
                "inventoryEntries": 1,
                "uniqueConfigurations": 1,
                "duplicateAliases": 0,
                "nodes": [{"id": "ipequal-001", "port": None, "region": "US", "labelType": "residential"}],
                "lookupTargets": ["ipequal-001"],
                "speedTargets": ["ipequal-001"],
                "speedRepeats": 1,
                "asset": MOD.SPEED_PRESETS["cloudflare-25m"],
                "lookupBudget": 10,
                "lookupIntervalSec": 15.0,
                "downloadBudgetBytes": 600 * 1024**2,
            }
            MOD.save_json(root / "manifest.json", manifest)
            ledger = MOD.Ledger(root / "state.sqlite")
            ledger.reserve("day:speed:ipequal-001:0", "day", "speed", "ipequal-001")
            ledger.finish("day:speed:ipequal-001:0", {"status": "pass", "mbps": 180.0, "eveningPeak": False})
            ledger.close()

            _audit, export = MOD.summary(root)
            self.assertIsNone(export["benchmark"]["speedMbps"])
            self.assertEqual(export["meta"]["offPeakMedianMbps"], 180)
            self.assertEqual(export["benchmark"]["fixedRegionLabel"], "美国固定")
            self.assertIsNone(export["benchmark"]["cleanIpCount"])


if __name__ == "__main__":
    unittest.main()
