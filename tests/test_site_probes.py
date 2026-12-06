import importlib.util
import json
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "site_probes.py"
SPEC = importlib.util.spec_from_file_location("ipwhich_site_probes", SCRIPT_PATH)
MOD = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MOD)


class SiteProbesClassificationTests(unittest.TestCase):
    def test_netflix_unavailable_marker_rejects_http_200_false_positive(self):
        restricted_html = "<html><title>Watch Breaking Bad | Netflix</title><body>Oh no! This title currently isn't available to watch in your country.</body></html>"
        unlocked_html = "<html><title>Watch Breaking Bad | Netflix</title><body>Season 1 · Watch now</body></html>"
        self.assertFalse(MOD.is_netflix_title_available(200, restricted_html))
        self.assertTrue(MOD.is_netflix_title_available(200, unlocked_html))
        self.assertFalse(MOD.is_netflix_title_available(403, unlocked_html))

    def test_ai_trace_detects_smart_routing_and_never_keeps_exit_ip(self):
        hk_routed_body = "fl=123\nh=chatgpt.com\nip=203.0.113.42\nloc=JP\ncolo=NRT\n"
        res = MOD.classify_ai_trace(200, 319, hk_routed_body, "HK")
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["exitLoc"], "JP")
        self.assertTrue(res["routed"])
        self.assertNotIn("203.0.113.42", json.dumps(res))

    def test_ai_trace_marks_direct_hk_as_region_blocked(self):
        hk_direct_body = "fl=123\nh=claude.ai\nip=198.51.100.7\nloc=HK\ncolo=HKG\n"
        res = MOD.classify_ai_trace(200, 410, hk_direct_body, "HK")
        self.assertEqual(res["status"], "region_blocked")
        self.assertEqual(res["exitLoc"], "HK")
        self.assertNotIn("198.51.100.7", json.dumps(res))

    def test_ai_trace_same_region_not_flagged_routed(self):
        jp_direct_body = "fl=123\nh=claude.ai\nip=198.51.100.8\nloc=JP\ncolo=NRT\n"
        res = MOD.classify_ai_trace(200, 497, jp_direct_body, "JP")
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["exitLoc"], "JP")
        self.assertNotIn("routed", res)


if __name__ == "__main__":
    unittest.main()
