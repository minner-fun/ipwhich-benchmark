#!/usr/bin/env python3
"""Sanitized 5-site reachability, Netflix unlock & AI exit-region probe runner for IPWhich.

Probes frozen speed-target nodes from `ipwhich-benchmark.py` runs:
  - github: HTTPS reachability + TTFB
  - youtube: HTTPS reachability + TTFB
  - netflix: Verifies HTML unavailable marker (not just HTTP 200) to distinguish
             full unlock vs originals-only vs blocked
  - chatgpt: Official Cloudflare edge `cdn-cgi/trace` exit region (`loc=XX`, zero IP saved)
  - claude: Official Cloudflare edge `cdn-cgi/trace` exit region (`loc=XX`, zero IP saved)

Never writes or prints raw exit IPs, subscription URLs, or credentials.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

DEFAULT_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

UNSUPPORTED_AI_REGIONS = frozenset({"CN", "HK", "MO", "RU", "BY", "IR", "KP", "SY", "CU"})
NF_UNAVAIL_RE = re.compile(
    r"oh no!|not available to watch|currently isn['’]t available|is not available",
    re.I,
)
NETFLIX_NON_ORIGINAL_URLS = (
    "https://www.netflix.com/title/70143836",
    "https://www.netflix.com/title/81280792",
)
NETFLIX_ORIGINAL_URL = "https://www.netflix.com/title/80018499"


def wait_port(port: int, timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.25)
    return False


def curl_get(port: int, url: str, timeout: int = 12, retries: int = 1, ua: str = DEFAULT_UA) -> tuple[int, str, int, str]:
    for attempt in range(retries + 1):
        t0 = time.monotonic()
        proc = subprocess.run(
            [
                "curl", "-sSL", "-m", str(timeout),
                "-A", ua,
                "-x", f"http://127.0.0.1:{port}",
                "-w", "\n__META__%{http_code}|%{url_effective}|%{time_starttransfer}",
                url,
            ],
            capture_output=True,
            text=True,
        )
        elapsed_ms = round((time.monotonic() - t0) * 1000)
        if "__META__" in proc.stdout:
            body, meta = proc.stdout.rsplit("\n__META__", 1)
            parts = meta.strip().split("|")
            code = int(parts[0]) if parts[0].isdigit() else 0
            final_url = parts[1] if len(parts) > 1 else ""
            ttfb_ms = round(float(parts[2]) * 1000) if len(parts) > 2 else elapsed_ms
            if code > 0:
                return code, final_url, ttfb_ms, body
        if attempt < retries:
            time.sleep(0.8)
    return 0, "", 0, ""


def classify_basic_response(code: int, ttfb_ms: int) -> dict[str, Any]:
    if code == 0:
        return {"status": "fail", "reason": "timeout"}
    if 200 <= code < 400:
        return {"status": "ok", "http": code, "ttfbMs": ttfb_ms}
    if code in (403, 429):
        return {"status": "blocked", "http": code, "ttfbMs": ttfb_ms}
    return {"status": "fail", "http": code, "ttfbMs": ttfb_ms}


def is_netflix_title_available(code: int, body: str) -> bool:
    return code == 200 and bool(body) and not NF_UNAVAIL_RE.search(body)


def classify_ai_trace(code: int, ttfb_ms: int, body: str, node_region: str) -> dict[str, Any]:
    """Classify OpenAI/Anthropic Cloudflare edge trace without retaining exit IP."""
    if code == 0:
        return {"status": "fail", "reason": "timeout"}
    loc = ""
    for line in body.splitlines():
        if line.startswith("loc="):
            loc = line.split("=", 1)[1].strip().upper()
            break
    if code == 200 and loc:
        if loc in UNSUPPORTED_AI_REGIONS:
            return {"status": "region_blocked", "http": 200, "ttfbMs": ttfb_ms, "exitLoc": loc}
        result: dict[str, Any] = {"status": "ok", "http": 200, "ttfbMs": ttfb_ms, "exitLoc": loc}
        if node_region and loc != node_region.upper():
            result["routed"] = True
        return result
    return {"status": "blocked", "http": code, "ttfbMs": ttfb_ms}


def probe_basic(port: int, url: str) -> dict[str, Any]:
    code, _, ms, _ = curl_get(port, url, timeout=12, retries=1)
    return classify_basic_response(code, ms)


def probe_netflix(port: int) -> dict[str, Any]:
    for url in NETFLIX_NON_ORIGINAL_URLS:
        code, _, ms, body = curl_get(port, url, timeout=12, retries=1)
        if is_netflix_title_available(code, body):
            return {"status": "ok", "tier": "full", "http": 200, "ttfbMs": ms}
        if code == 403:
            return {"status": "blocked", "http": 403, "ttfbMs": ms}

    code0, _, ms0, body0 = curl_get(port, NETFLIX_ORIGINAL_URL, timeout=12, retries=1)
    if is_netflix_title_available(code0, body0):
        return {"status": "partial", "tier": "originals", "http": 200, "ttfbMs": ms0}
    if code0 == 0:
        return {"status": "fail", "reason": "timeout"}
    return {"status": "blocked", "http": code0, "ttfbMs": ms0}


def probe_ai_region(port: int, url: str, node_region: str) -> dict[str, Any]:
    code, _, ms, body = curl_get(port, url, timeout=12, retries=1)
    return classify_ai_trace(code, ms, body, node_region)


def probe_run_dir(
    run_dir: Path,
    mihomo_bin: Path,
    tested_at: str,
    origin: str = "家庭宽带",
    warmup_sec: float = 2.0,
) -> dict[str, Any]:
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    merchant_key = manifest["merchant"]
    nodes_by_id = {n["id"]: n for n in manifest["nodes"]}
    targets = [nodes_by_id[nid] for nid in manifest["speedTargets"] if nid in nodes_by_id]
    pool_dir = run_dir / "pool"
    pool_cfg = pool_dir / "config.yaml"

    proc = subprocess.Popen(
        [str(mihomo_bin), "-d", str(pool_dir), "-f", str(pool_cfg)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    regions_out: list[dict[str, Any]] = []
    try:
        if not targets or not wait_port(targets[0]["port"], timeout=20.0):
            raise RuntimeError(f"mihomo pool failed to open port for {merchant_key}")
        time.sleep(warmup_sec)

        for node in targets:
            region = node["region"]
            port = node["port"]
            sites = {
                "github": probe_basic(port, "https://github.com/"),
                "youtube": probe_basic(port, "https://www.youtube.com/"),
                "netflix": probe_netflix(port),
                "chatgpt": probe_ai_region(port, "https://chatgpt.com/cdn-cgi/trace", region),
                "claude": probe_ai_region(port, "https://claude.ai/cdn-cgi/trace", region),
            }
            regions_out.append({"region": region, "sites": sites})
            nf = sites["netflix"]
            oa = sites["chatgpt"]
            cl = sites["claude"]
            nf_s = f"{nf['status']}:{nf.get('tier', nf.get('http', ''))}"
            oa_s = f"{oa['status']}({oa.get('exitLoc', '')}{'*' if oa.get('routed') else ''})"
            cl_s = f"{cl['status']}({cl.get('exitLoc', '')}{'*' if cl.get('routed') else ''})"
            print(
                f"  {merchant_key:8s} {region:2s} | GH={sites['github']['status']:4s}"
                f" | YT={sites['youtube']['status']:4s} | NF={nf_s:17s}"
                f" | ChatGPT={oa_s:19s} | Claude={cl_s}",
                flush=True,
            )
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        time.sleep(0.8)

    doc = {
        "merchant": merchant_key,
        "testedAt": tested_at,
        "origin": origin,
        "regions": regions_out,
    }
    (run_dir / "site-probes.json").write_text(
        json.dumps(doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return doc


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run sanitized 5-site probes for IPWhich benchmark runs.")
    parser.add_argument("--run-dir", action="append", required=True, help="Merchant run directory containing manifest.json & pool/")
    parser.add_argument("--mihomo", default=str(Path.home() / ".local" / "bin" / "mihomo"), help="Path to mihomo binary")
    parser.add_argument("--tested-at", default=dt.date.today().isoformat(), help="ISO date string (YYYY-MM-DD)")
    parser.add_argument("--origin", default="家庭宽带", help="Origin environment label")
    parser.add_argument("--sanitized-out", help="Optional path to all-details-sanitized.json to update in place")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    mihomo_bin = Path(args.mihomo)
    sanitized_path = Path(args.sanitized_out) if args.sanitized_out else None
    all_sanitized = (
        json.loads(sanitized_path.read_text(encoding="utf-8"))
        if sanitized_path and sanitized_path.exists()
        else None
    )

    for raw_dir in args.run_dir:
        run_dir = Path(raw_dir)
        doc = probe_run_dir(run_dir, mihomo_bin, args.tested_at, origin=args.origin)
        if all_sanitized is not None and doc["merchant"] in all_sanitized:
            all_sanitized[doc["merchant"]]["siteProbes"] = doc["regions"]
            sanitized_path.write_text(
                json.dumps(all_sanitized, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
