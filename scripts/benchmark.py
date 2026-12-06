#!/usr/bin/env python3
"""Home-broadband 3-dimension merchant benchmark runner for ipwhich.

Focuses on the 3 core public metrics required by ipwhich:
1. High-purity unique exit IP count (purity >= 80) & median purity
2. Verified reachable country/region count (or fixed region for residential)
3. Evening-peak (20:00-23:00 Asia/Shanghai) median download speed (Mbps)

Supports both:
- mode=subscription: Clash/Mihomo YAML subscription via local 127.0.0.1 mihomo pool
- mode=proxy: direct HTTP/SOCKS5 proxy entrypoints (e.g. static residential IP)

Security & methodology invariants:
- SQLite WAL ledger reserves lookup/download budgets before any network I/O.
- Loopback listeners bind strictly to 127.0.0.1.
- Credentials and API keys are never passed in argv, logs, manifest, or exports.
- Raw exit IPs remain strictly inside state.sqlite (mode 0600); exports are
  checked against IPv4, credential, and public-wording leak guards.
"""

from __future__ import annotations

import argparse
import fcntl
import getpass
import hashlib
import ipaddress
import json
import math
import os
import re
import shutil
import socket
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SHANGHAI_TZ = timezone(timedelta(hours=8))
DEFAULT_BASE = os.environ.get("PURITY_API_URL", "https://purity-api.example.com")
DEFAULT_UA = "IPWhich-Benchmark/1.0"
SUBSCRIPTION_UA = "mihomo/1.19"
API_KEY_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{16,256}$")
IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
FORBIDDEN_PUBLIC_TERMS = re.compile(
    r"机场|梯子|翻墙|科学上网|Clash Verge|v2rayN|Shadowrocket|FlClash",
    re.I,
)
CREDENTIAL_LEAK_PATTERNS = (
    re.compile(r"(?:token|auth|key)=[A-Za-z0-9_-]{12,}", re.I),
    re.compile(r"authorization.{0,8}:", re.I),
    re.compile(r'"(?:password|username)"\s*:', re.I),
    re.compile(r"(?:https?|socks5h?)://[^/\s:@]+:[^/\s@]+@", re.I),
)

SKIP_KEYWORDS = (
    "剩余流量",
    "套餐到期",
    "过滤掉",
    "官网",
    "重置",
    "订阅",
    "到期",
    "客服",
    "网址",
    "通知",
    "公告",
    "更新",
    "防失联",
    "使用说明",
    "群组",
    "流量重置",
)

DEFAULT_SPEED_REGIONS = ("HK", "JP", "SG", "US", "GB")
PRIORITY_LOOKUP_REGIONS = ("HK", "JP", "SG", "US", "TW", "GB", "DE", "KR", "FR", "NL", "CA", "AU")

SPEED_PRESETS: dict[str, dict[str, Any]] = {
    "cloudflare-25m": {
        "name": "cloudflare-25m",
        "url": "https://speed.cloudflare.com/__down?bytes=25000000",
        "bytes": 25_000_000,
        "sha256": None,
        "description": "Cloudflare Anycast 25MB",
    },
    "cloudflare-10m": {
        "name": "cloudflare-10m",
        "url": "https://speed.cloudflare.com/__down?bytes=10000000",
        "bytes": 10_000_000,
        "sha256": None,
        "description": "Cloudflare Anycast 10MB",
    },
    "curl-archive": {
        "name": "curl-archive",
        "url": "https://curl.se/download/curl-8.11.0.tar.xz",
        "bytes": 2_750_684,
        "sha256": "db59cf0d671ca6e7f5c2c5ec177084a33a79e04c97e71cf183a5cdea235054eb",
        "description": "curl-8.11.0.tar.xz 2.75MiB",
    },
}

# ISO-3166 alpha-2 -> (Chinese display name, extra keyword aliases)
REGION_CATALOG: dict[str, tuple[str, tuple[str, ...]]] = {
    "HK": ("香港", ("香港", "🇭🇰", "hong kong", "hongkong")),
    "TW": ("台湾", ("台湾", "台灣", "🇹🇼", "taiwan", "台北", "高雄")),
    "MO": ("澳门", ("澳门", "澳門", "🇲🇴", "macau", "macao")),
    "JP": ("日本", ("日本", "🇯🇵", "japan", "东京", "大阪", "tokyo", "osaka")),
    "SG": ("新加坡", ("新加坡", "狮城", "獅城", "🇸🇬", "singapore")),
    "US": ("美国", ("美国", "美國", "🇺🇸", "united states", "usa", "洛杉矶", "硅谷", "圣何塞", "西雅图", "纽约", "芝加哥", "达拉斯")),
    "KR": ("韩国", ("韩国", "韓國", "🇰🇷", "korea", "首尔", "seoul")),
    "GB": ("英国", ("英国", "英國", "🇬🇧", "united kingdom", "britain", "伦敦", "london")),
    "DE": ("德国", ("德国", "德國", "🇩🇪", "germany", "法兰克福", "frankfurt")),
    "FR": ("法国", ("法国", "法國", "🇫🇷", "france", "巴黎", "paris")),
    "NL": ("荷兰", ("荷兰", "荷蘭", "🇳🇱", "netherlands", "阿姆斯特丹", "amsterdam")),
    "CA": ("加拿大", ("加拿大", "🇨🇦", "canada", "多伦多", "温哥华")),
    "AU": ("澳大利亚", ("澳大利亚", "澳洲", "澳大利亞", "🇦🇺", "australia", "悉尼", "墨尔本")),
    "IN": ("印度", ("印度", "🇮🇳", "india", "孟买", "班加罗尔")),
    "AE": ("阿联酋", ("阿联酋", "迪拜", "🇦🇪", "uae", "dubai")),
    "BR": ("巴西", ("巴西", "🇧🇷", "brazil", "圣保罗")),
    "MX": ("墨西哥", ("墨西哥", "🇲🇽", "mexico")),
    "CL": ("智利", ("智利", "🇨🇱", "chile")),
    "ZA": ("南非", ("南非", "🇿🇦", "south africa")),
    "TR": ("土耳其", ("土耳其", "🇹🇷", "turkey", "türkiye", "伊斯坦布尔")),
    "RU": ("俄罗斯", ("俄罗斯", "俄羅斯", "🇷🇺", "russia", "莫斯科")),
    "IT": ("意大利", ("意大利", "義大利", "🇮🇹", "italy", "米兰")),
    "ES": ("西班牙", ("西班牙", "🇪🇸", "spain", "马德里")),
    "CH": ("瑞士", ("瑞士", "🇨🇭", "switzerland", "苏黎世")),
    "SE": ("瑞典", ("瑞典", "🇸🇪", "sweden")),
    "NO": ("挪威", ("挪威", "🇳🇴", "norway")),
    "FI": ("芬兰", ("芬兰", "芬蘭", "🇫🇮", "finland")),
    "DK": ("丹麦", ("丹麦", "丹麥", "🇩🇰", "denmark")),
    "IE": ("爱尔兰", ("爱尔兰", "愛爾蘭", "🇮🇪", "ireland")),
    "PT": ("葡萄牙", ("葡萄牙", "🇵🇹", "portugal")),
    "AT": ("奥地利", ("奥地利", "奧地利", "🇦🇹", "austria")),
    "BE": ("比利时", ("比利时", "比利時", "🇧🇪", "belgium")),
    "PL": ("波兰", ("波兰", "波蘭", "🇵🇱", "poland")),
    "CZ": ("捷克", ("捷克", "🇨🇿", "czech")),
    "GR": ("希腊", ("希腊", "希臘", "🇬🇷", "greece")),
    "HU": ("匈牙利", ("匈牙利", "🇭🇺", "hungary")),
    "RO": ("罗马尼亚", ("罗马尼亚", "羅馬尼亞", "🇷🇴", "romania")),
    "UA": ("乌克兰", ("乌克兰", "烏克蘭", "🇺🇦", "ukraine")),
    "IL": ("以色列", ("以色列", "🇮🇱", "israel")),
    "SA": ("沙特", ("沙特", "🇸🇦", "saudi")),
    "TH": ("泰国", ("泰国", "泰國", "🇹🇭", "thailand", "曼谷")),
    "VN": ("越南", ("越南", "🇻🇳", "vietnam", "胡志明")),
    "MY": ("马来西亚", ("马来西亚", "馬來西亞", "马来", "🇲🇾", "malaysia", "吉隆坡")),
    "ID": ("印度尼西亚", ("印度尼西亚", "印尼", "🇮🇩", "indonesia", "雅加达")),
    "PH": ("菲律宾", ("菲律宾", "菲律賓", "🇵🇭", "philippines", "马尼拉")),
    "PK": ("巴基斯坦", ("巴基斯坦", "🇵🇰", "pakistan")),
    "BD": ("孟加拉", ("孟加拉", "🇧🇩", "bangladesh")),
    "NZ": ("新西兰", ("新西兰", "新西蘭", "🇳🇿", "new zealand")),
    "AR": ("阿根廷", ("阿根廷", "🇦🇷", "argentina")),
    "CO": ("哥伦比亚", ("哥伦比亚", "哥倫比亞", "🇨🇴", "colombia")),
    "PE": ("秘鲁", ("秘鲁", "秘魯", "🇵🇪", "peru")),
    "EG": ("埃及", ("埃及", "🇪🇬", "egypt")),
    "NG": ("尼日利亚", ("尼日利亚", "尼日利亞", "🇳🇬", "nigeria")),
    "KE": ("肯尼亚", ("肯尼亚", "肯尼亞", "🇰🇪", "kenya")),
    "LU": ("卢森堡", ("卢森堡", "盧森堡", "🇱🇺", "luxembourg")),
    "IS": ("冰岛", ("冰岛", "冰島", "🇮🇸", "iceland")),
    "BG": ("保加利亚", ("保加利亚", "保加利亞", "🇧🇬", "bulgaria")),
    "HR": ("克罗地亚", ("克罗地亚", "克羅地亞", "🇭🇷", "croatia")),
    "RS": ("塞尔维亚", ("塞尔维亚", "塞爾維亞", "🇷🇸", "serbia")),
    "SK": ("斯洛伐克", ("斯洛伐克", "🇸🇰", "slovakia")),
    "SI": ("斯洛文尼亚", ("斯洛文尼亚", "斯洛文尼亞", "🇸🇮", "slovenia")),
    "LT": ("立陶宛", ("立陶宛", "🇱🇹", "lithuania")),
    "LV": ("拉脱维亚", ("拉脱维亚", "拉脫維亞", "🇱🇻", "latvia")),
    "EE": ("爱沙尼亚", ("爱沙尼亚", "愛沙尼亞", "🇪🇪", "estonia")),
    "CY": ("塞浦路斯", ("塞浦路斯", "🇨🇾", "cyprus")),
    "MT": ("马耳他", ("马耳他", "馬耳他", "🇲🇹", "malta")),
    "KZ": ("哈萨克斯坦", ("哈萨克斯坦", "哈薩克斯坦", "🇰🇿", "kazakhstan")),
    "UZ": ("乌兹别克斯坦", ("乌兹别克斯坦", "🇺🇿", "uzbekistan")),
    "MM": ("缅甸", ("缅甸", "緬甸", "🇲🇲", "myanmar")),
    "KH": ("柬埔寨", ("柬埔寨", "🇰🇭", "cambodia")),
    "LA": ("老挝", ("老挝", "老撾", "🇱🇦", "laos")),
    "NP": ("尼泊尔", ("尼泊尔", "尼泊爾", "🇳🇵", "nepal")),
    "LK": ("斯里兰卡", ("斯里兰卡", "斯里蘭卡", "🇱🇰", "sri lanka")),
    "MN": ("蒙古", ("蒙古", "🇲🇳", "mongolia")),
    "BH": ("巴林", ("巴林", "🇧🇭", "bahrain")),
    "QA": ("卡塔尔", ("卡塔尔", "卡塔爾", "🇶🇦", "qatar")),
    "KW": ("科威特", ("科威特", "🇰🇼", "kuwait")),
    "OM": ("阿曼", ("阿曼", "🇴🇲", "oman")),
    "JO": ("约旦", ("约旦", "約旦", "🇯🇴", "jordan")),
    "MA": ("摩洛哥", ("摩洛哥", "🇲🇦", "morocco")),
    "PA": ("巴拿马", ("巴拿马", "巴拿馬", "🇵🇦", "panama")),
    "CR": ("哥斯达黎加", ("哥斯达黎加", "🇨🇷", "costa rica")),
    "UY": ("乌拉圭", ("乌拉圭", "烏拉圭", "🇺🇾", "uruguay")),
    "EC": ("厄瓜多尔", ("厄瓜多尔", "厄瓜多爾", "🇪🇨", "ecuador")),
    "PR": ("波多黎各", ("波多黎各", "🇵🇷", "puerto rico")),
}

# Precompile safe code token patterns (avoid matching common words like IN/IS/IT/LA/NO/US unless delimited)
_SHORT_CODE_ALIASES: dict[str, tuple[str, ...]] = {
    "HK": ("HK",),
    "TW": ("TW",),
    "MO": ("MO",),
    "JP": ("JP",),
    "SG": ("SG",),
    "US": ("US", "USA"),
    "KR": ("KR",),
    "GB": ("UK", "GB"),
    "DE": ("DE",),
    "FR": ("FR",),
    "NL": ("NL",),
    "CA": ("CA",),
    "AU": ("AU",),
    "AE": ("AE", "UAE"),
    "BR": ("BR",),
    "MX": ("MX",),
    "CL": ("CL",),
    "ZA": ("ZA",),
    "TR": ("TR",),
    "RU": ("RU",),
    "CH": ("CH",),
    "SE": ("SE",),
    "FI": ("FI",),
    "DK": ("DK",),
    "IE": ("IE",),
    "PT": ("PT",),
    "PL": ("PL",),
    "CZ": ("CZ",),
    "TH": ("TH",),
    "VN": ("VN",),
    "MY": ("MY",),
    "ID": ("ID",),
    "PH": ("PH",),
    "NZ": ("NZ",),
    "AR": ("AR",),
    "UA": ("UA",),
    "IL": ("IL",),
    "LU": ("LU",),
    "KZ": ("KZ",),
}


def now_utc() -> str:
    return datetime.now(UTC).isoformat()


def now_shanghai() -> datetime:
    return datetime.now(SHANGHAI_TZ)


def is_evening_peak(dt: datetime | None = None) -> bool:
    current = (dt or now_shanghai()).astimezone(SHANGHAI_TZ)
    return 20 <= current.hour < 23


def percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(p * len(ordered)) - 1))
    return ordered[index]


def save_json(path: Path, value: Any, mode: int = 0o600) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
        temporary = handle.name
    os.chmod(temporary, mode)
    os.replace(temporary, path)


def region_name(code: str) -> str:
    upper = (code or "").upper()
    if upper in REGION_CATALOG:
        return REGION_CATALOG[upper][0]
    return upper or "未知"


def extract_flag_codes(text: str) -> set[str]:
    """Decode Unicode Regional Indicator flag pairs into ISO-3166 alpha-2 codes."""
    codes: set[str] = set()
    chars = list(text or "")
    idx = 0
    while idx + 1 < len(chars):
        a, b = ord(chars[idx]), ord(chars[idx + 1])
        if 0x1F1E6 <= a <= 0x1F1FF and 0x1F1E6 <= b <= 0x1F1FF:
            codes.add(chr(a - 0x1F1E6 + ord("A")) + chr(b - 0x1F1E6 + ord("A")))
            idx += 2
        else:
            idx += 1
    return codes


def region_of(name: str) -> str:
    """Resolve ISO-2 region code from a node label; conflicting labels stay 'unknown'."""
    text = (name or "").strip()
    if not text:
        return "unknown"
    lowered = text.lower()
    matched: set[str] = set()
    for code, (_, aliases) in REGION_CATALOG.items():
        for alias in aliases:
            if alias.isascii():
                if re.search(rf"(?<![a-z0-9]){re.escape(alias)}(?![a-z0-9])", lowered):
                    matched.add(code)
                    break
            elif alias in text:
                matched.add(code)
                break
    matched |= extract_flag_codes(text)
    if not matched:
        for code, tokens in _SHORT_CODE_ALIASES.items():
            for token in tokens:
                if re.search(rf"(?<![A-Za-z0-9]){token}(?![A-Za-z0-9])", text):
                    matched.add(code)
                    break
    return next(iter(matched)) if len(matched) == 1 else "unknown"


def label_type(name: str) -> str:
    """Classify vendor-declared line type; conflicting labels stay 'unknown'."""
    matches = [
        kind
        for kind, pattern in (
            ("residential", r"家宽|家寬|住宅|ISP|原生住宅|双ISP|雙ISP"),
            ("hosting", r"机房|機房|数据中心|數據中心"),
            ("mobile", r"5G|移动|移動|手机|手機|蜂窝|蜂窩"),
        )
        if re.search(pattern, name or "", re.I)
    ]
    return matches[0] if len(matches) == 1 else "unknown"


def is_skip_node(name: str) -> bool:
    return any(word in (name or "") for word in SKIP_KEYWORDS)


def assert_clean_export(payload: Any, *, public_ipwhich: bool = False) -> None:
    """Ensure exported JSON never leaks exit IPs, credentials, or forbidden public terms."""
    text = json.dumps(payload, ensure_ascii=False)
    if IPV4_PATTERN.search(text):
        raise RuntimeError("export_guard_failed:ipv4_detected")
    for pattern in CREDENTIAL_LEAK_PATTERNS:
        if pattern.search(text):
            raise RuntimeError("export_guard_failed:credential_pattern_detected")
    if public_ipwhich and FORBIDDEN_PUBLIC_TERMS.search(text):
        raise RuntimeError("export_guard_failed:forbidden_public_term_detected")


class Ledger:
    """Persistent SQLite WAL budget & task ledger (reserve before I/O)."""

    def __init__(self, path: Path, lookup_budget: int = 40, download_budget_bytes: int = 600 * 1024**2):
        self.lookup_budget = lookup_budget
        self.download_budget_bytes = download_budget_bytes
        self.db = sqlite3.connect(path, timeout=30, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS tasks (
                id TEXT PRIMARY KEY,
                phase TEXT,
                kind TEXT,
                node TEXT,
                started TEXT,
                finished TEXT,
                result TEXT,
                reserved_lookup INTEGER,
                reserved_bytes INTEGER
            );
            CREATE TABLE IF NOT EXISTS reports (
                ip TEXT,
                day TEXT,
                sampled TEXT,
                body TEXT,
                PRIMARY KEY(ip, day)
            );
            """
        )

    def reserve(
        self,
        task_id: str,
        phase: str,
        kind: str,
        node: str,
        lookup: int = 0,
        transfer: int = 0,
    ) -> bool:
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if self.db.execute("SELECT 1 FROM tasks WHERE id=?", (task_id,)).fetchone():
                self.db.rollback()
                return False
            used = self.db.execute(
                "SELECT COALESCE(SUM(reserved_lookup),0), COALESCE(SUM(reserved_bytes),0) FROM tasks"
            ).fetchone()
            if used[0] + lookup > self.lookup_budget or used[1] + transfer > self.download_budget_bytes:
                raise RuntimeError("budget_exhausted")
            self.db.execute(
                "INSERT INTO tasks VALUES (?,?,?,?,?,NULL,NULL,?,?)",
                (task_id, phase, kind, node, now_utc(), lookup, transfer),
            )
            self.db.commit()
            return True
        except Exception:
            self.db.rollback()
            raise

    def finish(self, task_id: str, result: dict[str, Any]) -> None:
        self.db.execute(
            "UPDATE tasks SET finished=?, result=? WHERE id=?",
            (now_utc(), json.dumps(result, ensure_ascii=False), task_id),
        )

    def result(self, task_id: str) -> dict[str, Any] | None:
        row = self.db.execute("SELECT result FROM tasks WHERE id=?", (task_id,)).fetchone()
        return json.loads(row[0]) if row and row[0] else None

    def cached(self, ip: str) -> dict[str, Any] | None:
        row = self.db.execute(
            "SELECT sampled, body FROM reports WHERE ip=? AND day=?",
            (ip, now_utc()[:10]),
        ).fetchone()
        return {"sampledAt": row[0], "body": json.loads(row[1]), "reused": True} if row else None

    def cache(self, ip: str, body: dict[str, Any]) -> None:
        self.db.execute(
            "INSERT OR IGNORE INTO reports VALUES (?,?,?,?)",
            (ip, now_utc()[:10], now_utc(), json.dumps(body, ensure_ascii=False)),
        )

    def usage(self) -> tuple[int, int]:
        row = self.db.execute(
            "SELECT COALESCE(SUM(reserved_lookup),0), COALESCE(SUM(reserved_bytes),0) FROM tasks"
        ).fetchone()
        return int(row[0]), int(row[1])

    def close(self) -> None:
        self.db.close()


def _escape_curl_config(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def curl_request(
    url: str,
    *,
    proxy_url: str | None = None,
    api_key: str | None = None,
    max_bytes: int = 2 * 1024 * 1024,
    timeout: int = 30,
    connect_timeout: int = 12,
    user_agent: str = DEFAULT_UA,
) -> tuple[dict[str, Any], bytes]:
    """Execute HTTPS curl passing proxy URL and API key strictly via stdin config."""
    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "body"
        args = [
            "curl",
            "--silent",
            "--show-error",
            "--max-time",
            str(timeout),
            "--connect-timeout",
            str(connect_timeout),
            "--max-filesize",
            str(max_bytes),
            "--proto",
            "=https",
            "--output",
            str(output),
            "--user-agent",
            user_agent,
            "--header",
            "Cache-Control: no-cache",
            "--header",
            "Accept-Encoding: identity",
            "--write-out",
            "%{http_code}|%{time_starttransfer}|%{time_total}|%{content_type}",
        ]
        config_lines: list[str] = []
        if proxy_url:
            config_lines.append(f'proxy = "{_escape_curl_config(proxy_url)}"')
        if api_key:
            if not API_KEY_PATTERN.fullmatch(api_key):
                raise RuntimeError("invalid_key_format")
            config_lines.append(f'header = "Authorization: Bearer {_escape_curl_config(api_key)}"')
        stdin_text = None
        if config_lines:
            args += ["--config", "-"]
            stdin_text = "\n".join(config_lines) + "\n"
        try:
            process = subprocess.run(
                args + [url],
                input=stdin_text,
                text=True,
                capture_output=True,
                timeout=timeout + 10,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {"status": "fail", "reason": "process_timeout"}, b""
        body = output.read_bytes() if output.exists() else b""
        parts = process.stdout.strip().split("|")
        status = int(parts[0]) if parts and parts[0].isdigit() else 0
        ttfb = float(parts[1]) if len(parts) >= 3 and parts[1] else None
        total = float(parts[2]) if len(parts) >= 3 and parts[2] else None
        content_type = parts[3].strip().lower() if len(parts) >= 4 else ""
        result: dict[str, Any] = {
            "status": "pass" if process.returncode == 0 and status == 200 else "fail",
            "httpStatus": status,
            "bytes": len(body),
            "curlCode": process.returncode,
            "ttfbSec": ttfb,
            "totalSec": total,
            "contentType": content_type,
        }
        if result["status"] != "pass":
            if process.returncode == 28:
                result["reason"] = "timeout"
            elif process.returncode:
                result["reason"] = f"curl_{process.returncode}"
            else:
                result["reason"] = f"http_{status}"
        return result, body


def discover_exit(base: str, proxy_url: str | None) -> dict[str, Any]:
    result, body = curl_request(f"{base.rstrip('/')}/api/myip", proxy_url=proxy_url, timeout=18, connect_timeout=10)
    if result["status"] != "pass":
        return result
    try:
        ip = json.loads(body)["ip"]
        if not ipaddress.ip_address(ip).is_global:
            raise ValueError("non_global_ip")
        result["ip"] = ip
    except (ValueError, KeyError, TypeError):
        result.update(status="fail", reason="invalid_ip_response")
    return result


def measure_download(asset: dict[str, Any], proxy_url: str | None, timeout: int = 45) -> dict[str, Any]:
    expected_bytes = int(asset["bytes"])
    expected_sha = asset.get("sha256")
    result, body = curl_request(
        asset["url"],
        proxy_url=proxy_url,
        max_bytes=expected_bytes,
        timeout=timeout,
        connect_timeout=12,
    )
    if result["status"] != "pass":
        return result
    if len(body) != expected_bytes:
        result.update(status="fail", reason="byte_count_mismatch")
        return result
    if expected_sha:
        if hashlib.sha256(body).hexdigest() != expected_sha:
            result.update(status="fail", reason="sha256_mismatch")
            return result
    else:
        ct = str(result.get("contentType") or "")
        head = body[:64].lstrip()
        if "text/html" in ct or head.startswith((b"<", b"{")):
            result.update(status="fail", reason="unexpected_html_or_json_body")
            return result
    total_sec = result.get("totalSec")
    ttfb_sec = result.get("ttfbSec")
    if total_sec and total_sec > 0:
        result["mbps"] = round(8 * len(body) / total_sec / 1_000_000, 2)
        if ttfb_sec is not None and total_sec > ttfb_sec:
            result["transferMbps"] = round(8 * len(body) / (total_sec - ttfb_sec) / 1_000_000, 2)
    else:
        result.update(status="unknown", reason="invalid_timing")
    return result


def select_lookup_targets(nodes: list[dict[str, Any]], max_targets: int) -> list[str]:
    """Deterministically freeze a stratified node order across regions before any measurement."""
    if not nodes or max_targets <= 0:
        return []
    by_region: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for node in nodes:
        by_region[node["region"]].append(node)

    # Order within each region: put residential-labelled nodes ahead so mixed plans sample both
    for region_nodes in by_region.values():
        region_nodes.sort(key=lambda n: (0 if n["labelType"] == "residential" else 1, n["id"]))

    ordered_regions: list[str] = []
    for code in PRIORITY_LOOKUP_REGIONS:
        if code in by_region:
            ordered_regions.append(code)
    for code in sorted(by_region):
        if code not in ordered_regions and code != "unknown":
            ordered_regions.append(code)
    if "unknown" in by_region:
        ordered_regions.append("unknown")

    selected: list[str] = []
    depth = 0
    while len(selected) < max_targets:
        added_this_pass = False
        for code in ordered_regions:
            bucket = by_region[code]
            if depth < len(bucket):
                selected.append(bucket[depth]["id"])
                added_this_pass = True
                if len(selected) >= max_targets:
                    break
        if not added_this_pass:
            break
        depth += 1
    return selected


def select_speed_targets(
    nodes: list[dict[str, Any]],
    preferred_regions: tuple[str, ...],
    max_regions: int = 5,
) -> list[str]:
    """Deterministically select 1 node per target region (3-5 main regions)."""
    if not nodes or max_regions <= 0:
        return []
    by_region: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for node in nodes:
        by_region[node["region"]].append(node)

    selected: list[str] = []
    used_regions: set[str] = set()
    for code in preferred_regions:
        if code in by_region and code not in used_regions:
            selected.append(by_region[code][0]["id"])
            used_regions.add(code)
            if len(selected) >= max_regions:
                return selected
    for code in sorted(by_region):
        if code == "unknown" or code in used_regions:
            continue
        selected.append(by_region[code][0]["id"])
        used_regions.add(code)
        if len(selected) >= max_regions:
            return selected
    if not selected and "unknown" in by_region:
        selected.append(by_region["unknown"][0]["id"])
    return selected


def parse_proxy_env_file(path: Path) -> list[tuple[str, str]]:
    """Parse KEY=VALUE proxy URLs from a mode-0600 env file."""
    entries: list[tuple[str, str]] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if not key.startswith("PROXY") or not value:
            continue
        if not re.match(r"^(?:https?|socks5h?)://", value, re.I):
            raise RuntimeError(f"unsupported_proxy_scheme:{key}")
        entries.append((key, value))
    return entries


def prepare(args: argparse.Namespace) -> None:
    root: Path = args.root
    if root.exists():
        raise RuntimeError("round_directory_exists")

    product_type = args.product_type or ("residential" if args.mode == "proxy" else "airport")
    preferred_regions = tuple(
        part.strip().upper() for part in args.speed_regions.split(",") if part.strip()
    ) or DEFAULT_SPEED_REGIONS

    if args.speed_url:
        if int(args.speed_bytes) <= 0:
            raise RuntimeError("speed_bytes_required_for_custom_url")
        asset = {
            "name": "custom",
            "url": args.speed_url,
            "bytes": int(args.speed_bytes),
            "sha256": args.speed_sha256 or None,
            "description": f"custom {args.speed_bytes}B",
        }
    else:
        asset = dict(SPEED_PRESETS[args.speed_preset])

    root.mkdir(mode=0o700, parents=True)
    (root / "pool").mkdir(mode=0o700)

    nodes: list[dict[str, Any]] = []
    inventory_entries = 0
    duplicate_aliases = 0
    source_kind = ""

    if args.mode == "subscription":
        import yaml

        if args.subscription_file:
            raw_bytes = Path(args.subscription_file).read_bytes()
            source_kind = "local_subscription_snapshot"
        elif args.subscription_json:
            subs = json.loads(Path(args.subscription_json).read_text(encoding="utf-8"))
            if not args.subscription_key or args.subscription_key not in subs:
                raise RuntimeError("subscription_key_not_found")
            sub_url = subs[args.subscription_key]
            res, raw_bytes = curl_request(sub_url, max_bytes=12 * 1024 * 1024, timeout=45, user_agent=SUBSCRIPTION_UA)
            if res["status"] != "pass":
                raise RuntimeError(f"subscription_fetch_failed:{res.get('reason')}")
            source_kind = "fetched_subscription"
        elif args.subscription_prompt:
            sub_url = getpass.getpass("Subscription URL (hidden): ").strip()
            res, raw_bytes = curl_request(sub_url, max_bytes=12 * 1024 * 1024, timeout=45, user_agent=SUBSCRIPTION_UA)
            if res["status"] != "pass":
                raise RuntimeError(f"subscription_fetch_failed:{res.get('reason')}")
            source_kind = "fetched_subscription"
        else:
            raise RuntimeError("subscription_input_required")

        parsed = yaml.safe_load(raw_bytes)
        if not isinstance(parsed, dict) or not isinstance(parsed.get("proxies"), list):
            raise RuntimeError("invalid_subscription_format")
        entries = [
            p
            for p in parsed["proxies"]
            if isinstance(p, dict) and p.get("server") and not is_skip_node(str(p.get("name") or ""))
        ]
        if not entries or len(entries) > args.max_nodes:
            raise RuntimeError(f"unexpected_inventory_size:{len(entries)}")
        inventory_entries = len(entries)

        unique_proxies: list[dict[str, Any]] = []
        seen: set[str] = set()
        for proxy in entries:
            identity = json.dumps({k: v for k, v in proxy.items() if k != "name"}, sort_keys=True)
            if identity not in seen:
                seen.add(identity)
                unique_proxies.append(proxy)
        duplicate_aliases = inventory_entries - len(unique_proxies)

        mihomo_proxies = []
        listeners = []
        for idx, original in enumerate(unique_proxies):
            label = str(original.get("name") or "")
            node_id = f"{args.merchant}-{idx + 1:03d}"
            port = args.base_port + idx
            nodes.append(
                {
                    "id": node_id,
                    "port": port,
                    "region": region_of(label),
                    "labelType": label_type(label),
                }
            )
            mihomo_proxies.append({**original, "name": node_id})
            listeners.append(
                {
                    "name": node_id,
                    "type": "mixed",
                    "port": port,
                    "listen": "127.0.0.1",
                    "proxy": node_id,
                }
            )

        config: dict[str, Any] = {
            "log-level": "silent",
            "ipv6": True,
            "mode": "rule",
            "proxies": mihomo_proxies,
            "listeners": listeners,
            "rules": ["MATCH,DIRECT"],
        }
        src_dns = parsed.get("dns")
        if isinstance(src_dns, dict) and any(
            k in src_dns
            for k in ("nameserver-policy", "proxy-server-nameserver", "proxy-server-nameserver-policy", "nameserver")
        ):
            dns_cfg: dict[str, Any] = {
                "enable": True,
                "ipv6": bool(src_dns.get("ipv6", True)),
                "enhanced-mode": "redir-host",
            }
            for key in (
                "prefer-h3",
                "default-nameserver",
                "nameserver",
                "nameserver-policy",
                "proxy-server-nameserver",
                "proxy-server-nameserver-policy",
            ):
                if key in src_dns:
                    dns_cfg[key] = src_dns[key]
            config["dns"] = dns_cfg
        cfg_path = root / "pool" / "config.yaml"
        cfg_path.write_text(yaml.safe_dump(config, sort_keys=False, allow_unicode=True), encoding="utf-8")
        os.chmod(cfg_path, 0o600)

        max_candidates = args.lookup_candidates if args.lookup_candidates is not None else len(nodes)
        lookup_targets = select_lookup_targets(nodes, max_targets=max_candidates)
        speed_targets = select_speed_targets(nodes, preferred_regions=preferred_regions, max_regions=args.speed_region_count)
    else:
        # mode == "proxy" (direct HTTP/SOCKS5 residential or ISP proxies)
        proxy_entries: list[tuple[str, str]] = []
        if args.proxy_env_file:
            proxy_entries = parse_proxy_env_file(Path(args.proxy_env_file))
            source_kind = "local_proxy_env"
        elif args.proxy_prompt:
            raw_url = getpass.getpass("Proxy URL (http/socks5h, hidden): ").strip()
            if not re.match(r"^(?:https?|socks5h?)://", raw_url, re.I):
                raise RuntimeError("unsupported_proxy_scheme")
            proxy_entries = [("PROXY_01", raw_url)]
            source_kind = "prompted_proxy"
        else:
            raise RuntimeError("proxy_input_required")

        if not proxy_entries:
            raise RuntimeError("no_proxy_entries_found")

        fixed_code = (args.fixed_region_code or "US").upper()
        inventory_entries = len(proxy_entries)
        private_map: dict[str, str] = {}
        for idx, (env_key, proxy_url) in enumerate(proxy_entries):
            node_id = f"{args.merchant}-{idx + 1:03d}"
            inferred = region_of(env_key)
            region = inferred if inferred != "unknown" else fixed_code
            nodes.append(
                {
                    "id": node_id,
                    "port": None,
                    "region": region,
                    "labelType": "residential" if product_type == "residential" else "unknown",
                }
            )
            private_map[node_id] = proxy_url
        save_json(root / "pool" / "proxies.local.json", private_map, mode=0o600)
        lookup_targets = [n["id"] for n in nodes]
        speed_targets = [n["id"] for n in nodes[: args.speed_region_count]]

    manifest = {
        "schemaVersion": "ipwhich.benchmark/1",
        "createdAt": now_utc(),
        "merchant": args.merchant,
        "productType": product_type,
        "mode": args.mode,
        "sourceKind": source_kind,
        "samplePlan": args.sample_plan,
        "origin": args.origin,
        "baseUrl": args.base_url,
        "fixedRegionLabel": args.fixed_region_label or (f"{region_name(args.fixed_region_code or 'US')}固定" if product_type == "residential" else None),
        "inventoryEntries": inventory_entries,
        "uniqueConfigurations": len(nodes),
        "duplicateAliases": duplicate_aliases,
        "nodes": nodes,
        "lookupTargets": lookup_targets,
        "speedTargets": speed_targets,
        "speedRepeats": int(args.speed_repeats),
        "asset": asset,
        "lookupBudget": int(args.lookup_budget),
        "lookupIntervalSec": float(args.lookup_interval),
        "downloadBudgetBytes": int(args.download_budget_mb) * 1024 * 1024,
    }
    assert_clean_export(manifest)
    save_json(root / "manifest.json", manifest, mode=0o600)
    print(
        json.dumps(
            {
                "prepared": True,
                "merchant": args.merchant,
                "mode": args.mode,
                "entries": inventory_entries,
                "uniqueConfigurations": len(nodes),
                "lookupTargets": len(lookup_targets),
                "speedTargets": len(speed_targets),
                "labelledRegions": len({n["region"] for n in nodes if n["region"] != "unknown"}),
            },
            ensure_ascii=False,
        )
    )


def find_mihomo_binary(explicit: str | None) -> str:
    candidates = [explicit] if explicit else [
        str(Path.home() / ".local" / "bin" / "mihomo"),
        shutil.which("mihomo"),
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
            return candidate
    raise RuntimeError("mihomo_binary_not_found")


def wait_for_port(port: int, timeout_sec: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"mihomo_port_not_ready:{port}")


def run(args: argparse.Namespace) -> int:
    root: Path = args.root
    lock = (root / "run.lock").open("w")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    ledger = Ledger(
        root / "state.sqlite",
        lookup_budget=int(manifest["lookupBudget"]),
        download_budget_bytes=int(manifest["downloadBudgetBytes"]),
    )
    os.chmod(root / "state.sqlite", 0o600)

    steps = set(args.steps.split(","))
    if "all" in steps:
        steps = {"discover", "lookup", "speed"}
    phase = args.phase

    if "speed" in steps and phase == "evening" and not args.allow_outside_window and not is_evening_peak():
        ledger.close()
        raise RuntimeError(
            f"outside_evening_peak_window:current_shanghai={now_shanghai().strftime('%H:%M')} (expected 20:00-23:00; pass --allow-outside-window or --phase day to test off-peak)"
        )

    api_key = os.environ.get("PURITY_API_KEY")
    if "lookup" in steps and not api_key:
        ledger.close()
        raise RuntimeError("missing_PURITY_API_KEY")

    private_proxies: dict[str, str] = {}
    if manifest["mode"] == "proxy":
        private_proxies = json.loads((root / "pool" / "proxies.local.json").read_text(encoding="utf-8"))

    def proxy_for(node: dict[str, Any]) -> str | None:
        if node["id"] == "control":
            return None
        if manifest["mode"] == "proxy":
            return private_proxies[node["id"]]
        return f"http://127.0.0.1:{node['port']}"

    mihomo_proc: subprocess.Popen[bytes] | None = None
    try:
        if manifest["mode"] == "subscription" and not args.no_manage_mihomo:
            mihomo_bin = find_mihomo_binary(args.mihomo_bin)
            mihomo_proc = subprocess.Popen(
                [mihomo_bin, "-d", str(root / "pool"), "-f", str(root / "pool" / "config.yaml")],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            wait_for_port(int(manifest["nodes"][0]["port"]), timeout_sec=15.0)

        base_url = manifest.get("baseUrl", DEFAULT_BASE)
        nodes_by_id = {n["id"]: n for n in manifest["nodes"]}
        last_lookup_at = 0.0

        def execute_task(
            task_phase: str,
            kind: str,
            node: dict[str, Any],
            index: int,
            action,
            *,
            lookup: int = 0,
            transfer: int = 0,
        ) -> dict[str, Any]:
            task_id = f"{task_phase}:{kind}:{node['id']}:{index}"
            if not ledger.reserve(task_id, task_phase, kind, node["id"], lookup=lookup, transfer=transfer):
                return ledger.result(task_id) or {"status": "unknown", "reason": "previous_interruption"}
            try:
                result = action()
            except Exception as exc:
                result = {"status": "unknown", "reason": type(exc).__name__}
            ledger.finish(task_id, result)
            print(
                json.dumps(
                    {
                        "phase": task_phase,
                        "kind": kind,
                        "node": node["id"],
                        "region": node.get("region"),
                        "status": result.get("status"),
                        "reason": result.get("reason"),
                        "mbps": result.get("mbps"),
                    },
                    ensure_ascii=False,
                ),
                flush=True,
            )
            return result

        # Step 1: Exit discovery (/api/myip — free, runs on all unique nodes)
        if "discover" in steps:
            for node in manifest["nodes"]:
                execute_task(
                    "inventory",
                    "discover",
                    node,
                    0,
                    lambda n=node: discover_exit(base_url, proxy_for(n)),
                )
                if args.discover_pause > 0:
                    time.sleep(args.discover_pause)

        # Step 2: Deduplicated purity lookup (/api/lookup?refresh=1)
        if "lookup" in steps:
            lookup_interval = float(manifest.get("lookupIntervalSec", 15.0))
            for node_id in manifest["lookupTargets"]:
                node = nodes_by_id[node_id]
                found = ledger.result(f"inventory:discover:{node_id}:0")
                if not found:
                    found = execute_task(
                        "inventory",
                        "discover",
                        node,
                        0,
                        lambda n=node: discover_exit(base_url, proxy_for(n)),
                    )
                ip = found.get("ip") if found and found.get("status") == "pass" else None
                if not ip:
                    execute_task(
                        "inventory",
                        "lookup",
                        node,
                        0,
                        lambda: {"status": "not_tested", "reason": "exit_discovery_failed"},
                    )
                    continue
                cached = ledger.cached(ip)
                if cached:
                    execute_task(
                        "inventory",
                        "lookup",
                        node,
                        0,
                        lambda c=cached: {"status": "pass", **c},
                    )
                    continue

                def do_lookup(address: str = ip) -> dict[str, Any]:
                    nonlocal last_lookup_at
                    wait_sec = max(0.0, lookup_interval - (time.monotonic() - last_lookup_at))
                    if wait_sec > 0:
                        time.sleep(wait_sec)
                    last_lookup_at = time.monotonic()
                    res, raw = curl_request(
                        f"{base_url.rstrip('/')}/api/lookup?ip={address}&refresh=1",
                        api_key=api_key,
                        timeout=60,
                        connect_timeout=20,
                        max_bytes=2 * 1024 * 1024,
                    )
                    if res["status"] != "pass":
                        return res
                    try:
                        body = json.loads(raw)
                    except ValueError:
                        return {**res, "status": "fail", "reason": "invalid_json"}
                    if body.get("ip") == address and isinstance(body.get("risk"), dict):
                        ledger.cache(address, body)
                        return {**res, "body": body, "sampledAt": now_utc(), "reused": False}
                    return {**res, "status": "fail", "reason": res.get("reason", "invalid_report")}

                try:
                    execute_task("inventory", "lookup", node, 0, do_lookup, lookup=1)
                except RuntimeError as exc:
                    if str(exc) == "budget_exhausted":
                        print(json.dumps({"event": "lookup_budget_exhausted", "stoppedAt": node_id}), flush=True)
                        break
                    raise

        # Step 3: Download speed measurement across frozen main regions
        if "speed" in steps:
            asset = manifest["asset"]
            asset_bytes = int(asset["bytes"])
            control_node = {"id": "control", "region": "CONTROL"}
            control_res = execute_task(
                phase,
                "speed-control",
                control_node,
                0,
                lambda: {
                    **measure_download(asset, None),
                    "shanghaiTime": now_shanghai().isoformat(),
                    "eveningPeak": is_evening_peak(),
                },
                transfer=asset_bytes,
            )
            repeats = int(manifest.get("speedRepeats", 3))
            for node_id in manifest["speedTargets"]:
                node = nodes_by_id[node_id]
                for idx in range(repeats):
                    try:
                        execute_task(
                            phase,
                            "speed",
                            node,
                            idx,
                            lambda n=node: {
                                **measure_download(asset, proxy_for(n)),
                                "shanghaiTime": now_shanghai().isoformat(),
                                "eveningPeak": is_evening_peak(),
                                "directControlStatus": control_res.get("status", "unknown"),
                            },
                            transfer=asset_bytes,
                        )
                    except RuntimeError as exc:
                        if str(exc) == "budget_exhausted":
                            print(json.dumps({"event": "download_budget_exhausted", "stoppedAt": node_id}), flush=True)
                            break
                        raise
                    time.sleep(1.5)
    finally:
        if mihomo_proc is not None:
            mihomo_proc.terminate()
            try:
                mihomo_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                mihomo_proc.kill()
        ledger.close()

    summary(root)
    return 0


def _build_exit_summary(
    *,
    is_residential: bool,
    origin: str,
    reachable_nodes: int,
    total_nodes: int,
    region_count: int | None,
    fixed_region_label: str | None,
    sample_exit_count: int | None,
    clean_ip_count: int | None,
    median_purity: int | None,
    usage_types: dict[str, int],
    speed_mbps: int | None,
    speed_regions: list[str],
) -> str:
    parts: list[str] = []
    if is_residential:
        label = fixed_region_label or "固定地区"
        if median_purity is not None:
            parts.append(f"{label}单出口实测纯净度 {median_purity}/100")
        else:
            parts.append(f"{label}出口纯净度待实测")
        if usage_types:
            top_type = max(usage_types.items(), key=lambda kv: kv[1])[0]
            type_labels = {
                "residential": "住宅属性",
                "business": "商业宽带属性",
                "hosting": "机房属性",
                "mobile": "移动网络属性",
            }
            if top_type in type_labels:
                parts.append(f"实测归类偏{type_labels[top_type]}")
    else:
        if region_count is not None:
            parts.append(f"盘点 {total_nodes} 节点（{reachable_nodes} 连通 / {region_count} 实测地区）")
        if sample_exit_count is not None and clean_ip_count is not None and median_purity is not None:
            parts.append(
                f"抽样 {sample_exit_count} 个去重出口中 {clean_ip_count} 个纯净度 ≥ 80 分，中位 {median_purity}"
            )
    if speed_mbps is not None:
        region_desc = "/".join(speed_regions[:5]) if speed_regions else "主力节点"
        parts.append(f"晚高峰（{origin}）{region_desc}中位下载 {speed_mbps} Mbps")
    elif not parts:
        parts.append("尚未完成核心实测项")
    return "；".join(parts) + "。"


def summary(root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    ledger = Ledger(
        root / "state.sqlite",
        lookup_budget=int(manifest.get("lookupBudget", 40)),
        download_budget_bytes=int(manifest.get("downloadBudgetBytes", 600 * 1024**2)),
    )
    rows = ledger.db.execute(
        "SELECT id, phase, kind, node, started, finished, result, reserved_lookup, reserved_bytes FROM tasks"
    ).fetchall()
    used_lookups, used_bytes = ledger.usage()
    ledger.close()

    nodes = manifest["nodes"]
    nodes_by_id = {n["id"]: n for n in nodes}
    is_residential = manifest.get("productType") == "residential"

    discover_results: dict[str, dict[str, Any]] = {}
    lookup_results: dict[str, dict[str, Any]] = {}
    speed_rows: list[tuple[str, str, dict[str, Any]]] = []
    control_speeds: list[dict[str, Any]] = []
    latest_ts: list[str] = []

    for _tid, phase, kind, node_id, started, finished, raw_result, _rl, _rb in rows:
        if finished:
            latest_ts.append(finished)
        elif started:
            latest_ts.append(started)
        parsed = json.loads(raw_result) if raw_result else {"status": "interrupted_or_running"}
        if kind == "discover":
            discover_results[node_id] = parsed
        elif kind == "lookup":
            lookup_results[node_id] = parsed
        elif kind == "speed":
            speed_rows.append((phase, node_id, parsed))
        elif kind == "speed-control":
            control_speeds.append({"phase": phase, **parsed})

    # Inventory & verified reachable regions
    reachable_node_ids = {nid for nid, res in discover_results.items() if res.get("status") == "pass" and res.get("ip")}
    reachable_exit_ips = {discover_results[nid]["ip"] for nid in reachable_node_ids}
    labelled_regions = {n["region"] for n in nodes if n["region"] != "unknown"}

    # Deduplicated purity across unique exit IPs
    unique_reports: dict[str, dict[str, Any]] = {}
    lookup_outcomes = Counter()
    lookup_reused = 0
    geo_comparable = 0
    geo_matched = 0
    observed_countries: set[str] = set()
    verified_node_regions: dict[str, str] = {}

    for nid, res in lookup_results.items():
        status = str(res.get("status") or "unknown")
        lookup_outcomes[status] += 1
        if res.get("reused"):
            lookup_reused += 1
        body = res.get("body") if status == "pass" and isinstance(res.get("body"), dict) else None
        if not body or not body.get("ip"):
            continue
        ip = str(body["ip"])
        unique_reports.setdefault(ip, body)
        actual_cc = str((body.get("geo") or {}).get("country") or "").upper()
        if actual_cc and len(actual_cc) == 2:
            observed_countries.add(actual_cc)
            verified_node_regions[nid] = actual_cc
            claimed = nodes_by_id.get(nid, {}).get("region", "unknown")
            if claimed != "unknown":
                geo_comparable += 1
                geo_matched += int(claimed == actual_cc)

    reachable_regions: set[str] = set()
    for nid in reachable_node_ids:
        region_code = verified_node_regions.get(nid) or nodes_by_id.get(nid, {}).get("region", "unknown")
        if region_code != "unknown":
            reachable_regions.add(region_code)

    unique_purities = [
        float(body["risk"]["purity"])
        for body in unique_reports.values()
        if isinstance((body.get("risk") or {}).get("purity"), (int, float))
    ]
    sample_exit_count = len(unique_purities) if unique_purities else None
    clean_ip_count = sum(score >= 80 for score in unique_purities) if unique_purities else None
    below50_count = sum(score < 50 for score in unique_purities) if unique_purities else None
    median_purity = round(statistics.median(unique_purities)) if unique_purities else None
    usage_types = dict(Counter(str(body.get("usageType") or "unknown") for body in unique_reports.values()))
    source_failures = dict(
        Counter(
            str(src.get("name") or "unknown")
            for body in unique_reports.values()
            for src in (body.get("sources") or [])
            if isinstance(src, dict) and not src.get("ok")
        )
    )

    # Speed summary: separate evening-peak verified speeds from off-peak observations
    evening_by_region: dict[str, list[float]] = defaultdict(list)
    all_by_region: dict[str, list[float]] = defaultdict(list)
    speed_outcomes = Counter()
    speed_reasons = Counter()
    all_speed_values: list[float] = []

    for phase, nid, res in speed_rows:
        status = str(res.get("status") or "unknown")
        speed_outcomes[status] += 1
        if res.get("reason"):
            speed_reasons[str(res["reason"])] += 1
        if status == "pass" and isinstance(res.get("mbps"), (int, float)):
            mbps = float(res["mbps"])
            code = verified_node_regions.get(nid) or nodes_by_id.get(nid, {}).get("region", "unknown")
            all_by_region[code].append(mbps)
            all_speed_values.append(mbps)
            if phase == "evening" and res.get("eveningPeak") is True:
                evening_by_region[code].append(mbps)

    evening_region_medians = {
        code: round(statistics.median(vals), 2) for code, vals in sorted(evening_by_region.items()) if vals
    }
    all_region_medians = {
        code: round(statistics.median(vals), 2) for code, vals in sorted(all_by_region.items()) if vals
    }
    evening_speed_mbps = (
        round(statistics.median(evening_region_medians.values())) if evening_region_medians else None
    )
    any_speed_mbps = round(statistics.median(all_region_medians.values())) if all_region_medians else None

    # Per-region sanitized breakdown
    all_region_codes = sorted(
        {n["region"] for n in nodes} | reachable_regions | set(all_by_region.keys())
    )
    per_region: list[dict[str, Any]] = []
    for code in all_region_codes:
        r_nodes = [n for n in nodes if n["region"] == code]
        r_ids = {n["id"] for n in r_nodes}
        r_reachable = r_ids & reachable_node_ids
        r_unique_reports: dict[str, dict[str, Any]] = {}
        for nid in r_ids:
            res = lookup_results.get(nid) or {}
            body = res.get("body") if res.get("status") == "pass" and isinstance(res.get("body"), dict) else None
            if body and body.get("ip"):
                r_unique_reports.setdefault(str(body["ip"]), body)
        r_purities = [
            float(b["risk"]["purity"])
            for b in r_unique_reports.values()
            if isinstance((b.get("risk") or {}).get("purity"), (int, float))
        ]
        per_region.append(
            {
                "code": code,
                "name": region_name(code),
                "totalNodes": len(r_nodes),
                "reachableNodes": len(r_reachable),
                "sampleExitCount": len(r_purities),
                "cleanIpCount": sum(s >= 80 for s in r_purities),
                "medianPurity": round(statistics.median(r_purities)) if r_purities else None,
                "eveningMedianMbps": evening_region_medians.get(code),
                "allMedianMbps": all_region_medians.get(code),
                "usageTypes": dict(Counter(str(b.get("usageType") or "unknown") for b in r_unique_reports.values())),
            }
        )

    if latest_ts:
        tested_date = datetime.fromisoformat(max(latest_ts)).astimezone(SHANGHAI_TZ).strftime("%Y-%m-%d")
    else:
        tested_date = now_shanghai().strftime("%Y-%m-%d")

    region_count: int | None
    if is_residential:
        region_count = 1
    elif discover_results:
        region_count = len(reachable_regions)
    else:
        region_count = None

    speed_region_names = [region_name(c) for c in evening_region_medians.keys() if c != "unknown"]
    origin = manifest.get("origin") or "家庭宽带"
    speed_note = (
        f"晚高峰（{origin}）{'/'.join(speed_region_names[:5]) or '主力节点'}中位下载"
        if evening_speed_mbps is not None
        else (
            f"仅有非晚高峰测速（中位 {any_speed_mbps} Mbps），待晚高峰 20:00-23:00 实测"
            if any_speed_mbps is not None
            else "晚高峰网速待实测"
        )
    )

    audit_summary = {
        "schemaVersion": "ipwhich.benchmark.summary/1",
        "generatedAt": now_utc(),
        "testedAt": tested_date,
        "merchant": manifest["merchant"],
        "productType": manifest["productType"],
        "mode": manifest["mode"],
        "samplePlan": manifest["samplePlan"],
        "origin": origin,
        "asset": manifest["asset"],
        "budgetUsed": {
            "lookups": used_lookups,
            "lookupLimit": manifest["lookupBudget"],
            "downloadBytes": used_bytes,
            "downloadLimitBytes": manifest["downloadBudgetBytes"],
        },
        "inventory": {
            "entries": manifest["inventoryEntries"],
            "uniqueConfigurations": manifest["uniqueConfigurations"],
            "duplicateAliases": manifest["duplicateAliases"],
            "discoverAttempted": len(discover_results),
            "reachableNodes": len(reachable_node_ids),
            "reachableUniqueExits": len(reachable_exit_ips),
            "labelledRegions": len(labelled_regions),
            "verifiedReachableRegions": region_count,
            "observedCountries": sorted(observed_countries),
        },
        "purity": {
            "sampleExitCount": sample_exit_count,
            "cleanIpCount": clean_ip_count,
            "below50Count": below50_count,
            "medianPurity": median_purity,
            "p25Purity": percentile(unique_purities, 0.25),
            "p75Purity": percentile(unique_purities, 0.75),
            "usageTypes": usage_types,
            "geo": {"comparable": geo_comparable, "matched": geo_matched},
            "lookupOutcomes": dict(lookup_outcomes),
            "lookupReused": lookup_reused,
            "sourceFailures": source_failures,
        },
        "speed": {
            "attempts": len(speed_rows),
            "outcomes": dict(speed_outcomes),
            "reasons": dict(speed_reasons),
            "eveningPeakVerified": bool(evening_region_medians),
            "eveningMedianMbps": evening_speed_mbps,
            "eveningRegionMediansMbps": evening_region_medians,
            "allMedianMbps": any_speed_mbps,
            "allRegionMediansMbps": all_region_medians,
            "minMbps": min(all_speed_values) if all_speed_values else None,
            "maxMbps": max(all_speed_values) if all_speed_values else None,
            "controls": [
                {
                    "phase": c.get("phase"),
                    "status": c.get("status"),
                    "mbps": c.get("mbps"),
                    "reason": c.get("reason"),
                    "eveningPeak": c.get("eveningPeak"),
                }
                for c in control_speeds
            ],
        },
        "regions": per_region,
    }

    has_any_real_metric = any(
        val is not None
        for val in (clean_ip_count, median_purity, region_count if discover_results else None, evening_speed_mbps)
    )
    benchmark_block: dict[str, Any] = {
        "provisional": not has_any_real_metric,
        "testedAt": tested_date,
        "samplePlan": manifest["samplePlan"],
        "cleanIpCount": None if is_residential else clean_ip_count,
        "sampleExitCount": sample_exit_count,
        "medianPurity": median_purity,
        "regionCount": region_count,
        "speedMbps": evening_speed_mbps,
        "speedNote": speed_note,
        "exitSummary": _build_exit_summary(
            is_residential=is_residential,
            origin=origin,
            reachable_nodes=len(reachable_node_ids),
            total_nodes=manifest["uniqueConfigurations"],
            region_count=region_count,
            fixed_region_label=manifest.get("fixedRegionLabel"),
            sample_exit_count=sample_exit_count,
            clean_ip_count=clean_ip_count,
            median_purity=median_purity,
            usage_types=usage_types,
            speed_mbps=evening_speed_mbps,
            speed_regions=speed_region_names,
        ),
        "pros": [],
        "warnings": [],
    }
    if is_residential:
        benchmark_block["fixedRegionLabel"] = manifest.get("fixedRegionLabel") or "固定地区"

    ipwhich_export = {
        "schemaVersion": "ipwhich.merchant-benchmark-export/1",
        "merchant": manifest["merchant"],
        "productType": manifest["productType"],
        "origin": origin,
        "benchmark": benchmark_block,
        "meta": {
            "eveningPeakVerified": bool(evening_region_medians),
            "offPeakMedianMbps": any_speed_mbps if evening_speed_mbps is None else None,
            "reachableNodes": len(reachable_node_ids),
            "totalNodes": manifest["uniqueConfigurations"],
            "usageTypes": usage_types,
            "geoMatch": f"{geo_matched}/{geo_comparable}" if geo_comparable else None,
        },
    }

    assert_clean_export(audit_summary, public_ipwhich=False)
    assert_clean_export(ipwhich_export, public_ipwhich=True)
    save_json(root / "summary.json", audit_summary, mode=0o644)
    save_json(root / "ipwhich-benchmark.json", ipwhich_export, mode=0o644)
    return audit_summary, ipwhich_export


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    p_prep = subparsers.add_parser("prepare", help="Freeze inventory, loopback pool, and manifest")
    p_prep.add_argument("--root", type=Path, required=True)
    p_prep.add_argument("--merchant", required=True, help="Merchant ID (e.g. doggygo, damoplane, ipequal, tag, okyun, mojie)")
    p_prep.add_argument("--mode", choices=["subscription", "proxy"], required=True)
    p_prep.add_argument("--product-type", choices=["airport", "residential"], default=None)
    p_prep.add_argument("--sample-plan", required=True, help="Tested plan label shown in report")
    p_prep.add_argument("--origin", default="家庭宽带")
    p_prep.add_argument("--base-url", default=DEFAULT_BASE)
    p_prep.add_argument("--subscription-file", type=Path, default=None)
    p_prep.add_argument("--subscription-json", type=Path, default=None)
    p_prep.add_argument("--subscription-key", default=None)
    p_prep.add_argument("--subscription-prompt", action="store_true")
    p_prep.add_argument("--proxy-env-file", type=Path, default=None)
    p_prep.add_argument("--proxy-prompt", action="store_true")
    p_prep.add_argument("--fixed-region-code", default="US")
    p_prep.add_argument("--fixed-region-label", default=None)
    p_prep.add_argument("--base-port", type=int, default=53000)
    p_prep.add_argument("--max-nodes", type=int, default=600)
    p_prep.add_argument("--lookup-candidates", type=int, default=None, help="Cap frozen lookup candidate queue (default: all unique nodes in stratified order, bounded by --lookup-budget)")
    p_prep.add_argument("--lookup-budget", type=int, default=40)
    p_prep.add_argument("--lookup-interval", type=float, default=15.0)
    p_prep.add_argument("--speed-regions", default=",".join(DEFAULT_SPEED_REGIONS))
    p_prep.add_argument("--speed-region-count", type=int, default=5)
    p_prep.add_argument("--speed-repeats", type=int, default=3)
    p_prep.add_argument("--speed-preset", choices=sorted(SPEED_PRESETS), default="cloudflare-25m")
    p_prep.add_argument("--speed-url", default=None)
    p_prep.add_argument("--speed-bytes", type=int, default=0)
    p_prep.add_argument("--speed-sha256", default=None)
    p_prep.add_argument("--download-budget-mb", type=int, default=600)

    p_run = subparsers.add_parser("run", help="Run frozen discover/lookup/speed steps")
    p_run.add_argument("--root", type=Path, required=True)
    p_run.add_argument("--phase", choices=["evening", "day"], default="evening")
    p_run.add_argument("--steps", default="all", help="Comma-separated: all,discover,lookup,speed")
    p_run.add_argument("--allow-outside-window", action="store_true")
    p_run.add_argument("--discover-pause", type=float, default=0.3)
    p_run.add_argument("--mihomo-bin", default=None)
    p_run.add_argument("--no-manage-mihomo", action="store_true")

    p_sum = subparsers.add_parser("summary", help="Regenerate sanitized summary.json and ipwhich-benchmark.json")
    p_sum.add_argument("--root", type=Path, required=True)

    return parser


def main() -> int:
    os.umask(0o077)
    args = build_parser().parse_args()
    if args.command == "prepare":
        prepare(args)
        return 0
    if args.command == "run":
        return run(args)
    if args.command == "summary":
        _audit, export = summary(args.root)
        print(json.dumps(export, ensure_ascii=False, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(json.dumps({"status": "failed", "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        raise SystemExit(1)
