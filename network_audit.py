#!/usr/bin/env python3
"""Unified read-only network security & group threat audit (offline-first, no SQLite).

Merges network-security-audit (audit_attacks.py) and group-threat-audit (audit_group.py).
- Mode 'attack' (default when neither --mode nor --group is given): WAN attack/scan forensics.
- Mode 'group' (auto-selected when --group is passed): dynamic iKuai group behavior/threat audit.

Offline-first local threat intelligence (zero SQLite dependency):
  - IP2LOCATION-LITE-DB11.MMDB : offline GeoIP (country / city).
  - IP2LOCATION-LITE-ASN.MMDB  : offline ASN & organization (supports plain ::/96 IPv4).
  - IP2PROXY-LITE-PX10.MMDB    : offline anonymous IP (VPN / Tor / Proxy / Hosting).
  - ipsum.txt                  : local daily threat-level consensus feed (loaded into memory dict).
  - scamalytics_cache.json     : lightweight JSON cache ONLY for Scamalytics v3 API (saves credits).

Live/real-time sources (iKuai CLI, Pi-hole queries, local syslog) are ALWAYS read live and NEVER cached.
Never sends private IPs, own WAN IPs, or log contents to external APIs. Never prints tokens/passwords/sid.
"""

from __future__ import annotations

import argparse
import datetime
import glob
import gzip
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

from geo_tables import get_country_zh, lookup_tw_asn, lookup_tw_ipv4
from mmdb_reader import OfflineIntelDB
from syslog_fmt import SyslogLogger, add_log_level_arg

LOG = SyslogLogger("network_audit")

def _load_tz() -> datetime.timezone:
    raw = os.environ.get("TZ_OFFSET_HOURS", "").strip()
    if raw:
        try:
            hrs = float(raw)
            if -12.0 <= hrs <= 14.0:
                return datetime.timezone(datetime.timedelta(hours=hrs))
        except ValueError:
            pass
    return datetime.timezone(datetime.timedelta(hours=8))


def _env_path_or(key: str, fallback: Path) -> Path:
    val = os.environ.get(key, "").strip()
    return Path(val).expanduser() if val else fallback


def _get_router_check_ips() -> tuple[str, ...]:
    raw = os.environ.get("ROUTER_CHECK_IPS", "").strip()
    if raw:
        return tuple(p.strip() for p in raw.split(",") if p.strip())
    return DEFAULT_ROUTER_CHECK_IPS


TZ = _load_tz()
DEFAULT_BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DATA_DIR = _env_path_or("NETWORK_AUDIT_DATA_DIR", DEFAULT_BASE_DIR / "data")
DEFAULT_IPSUM_PATH = DEFAULT_DATA_DIR / "ipsum.txt"
DEFAULT_SCAM_CACHE_PATH = DEFAULT_DATA_DIR / "scamalytics_cache.json"
DEFAULT_REPORTS_DIR = _env_path_or("REPORTS_DIR", DEFAULT_BASE_DIR / "reports")
DEFAULT_SYSLOG_DIR = _env_path_or("SYSLOG_DIR", Path("/var/log"))
DEFAULT_ENV_FILE = _env_path_or("NETWORK_AUDIT_ENV", DEFAULT_BASE_DIR / ".env")
DEFAULT_PIHOLE_ENV = DEFAULT_ENV_FILE
DEFAULT_IKUAI_CLI = ""
DEFAULT_IKUAI_HOME = ""

IP2LOC_TARGETS = (
    ("DB11LITEMMDB", "IP2LOCATION-LITE-DB11.MMDB.zip", "IP2LOCATION-LITE-DB11.MMDB"),
    ("PX10LITEMMDB", "IP2PROXY-LITE-PX10.MMDB.zip", "IP2PROXY-LITE-PX10.MMDB"),
    ("DBASNLITEMMDB", "IP2LOCATION-LITE-ASN.MMDB.zip", "IP2LOCATION-LITE-ASN.MMDB"),
)

DEFAULT_IPSUM_URL = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"
DEFAULT_IPSUM_TTL_HOURS = 24
DEFAULT_IPSUM_MIN_LEVEL = 3
DEFAULT_SCAMALYTICS_BASE = "https://api11.scamalytics.com/v3"
DEFAULT_SCAMALYTICS_TOP = 20
DEFAULT_RISK_TTL_DAYS = 30
DEFAULT_RISK_FAIL_TTL_DAYS = 1
SCANNER_ORG_RE = re.compile(
    r"(censys|shodan|palo\s*alto|cortex|xpanse|modat|shadowserver|binaryedge|"
    r"rapid7|project\s*discovery|stretchoid|internet\s*census|onyphe|driftnet|"
    r"leakix|alpha\s*strike|fofa|zoomeye|netcraft)",
    re.I,
)

TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})")
IKUAI_BACKUP_TS_RE = re.compile(r"^ikuai\.log-(\d{8})-(\d{6})\.gz$")
TAG_RE = re.compile(r"iKuai\s+([a-zA-Z0-9_-]+):")
PROTO_RE = re.compile(r'协议="?([^\s"]+)"?')
REQ_SRC_RE = re.compile(r'请求源IP端口="?([^"\s]+)')
REQ_DST_RE = re.compile(r'请求目的IP端口="?([^"\s]+)')
REP_DST_RE = re.compile(r'应答目的IP端口="?([^"\s]+)')
DNS_SRC_RE = re.compile(r'(?:源IP|客户端IP|请求源IP|src_ip)="?([^"\s,]+)')
DNS_DOM_RE = re.compile(r'请求域名="?([^"\s#]+)')
URL_SRC_RE = re.compile(r'(?:源IP|客户端IP|src_ip)="?([^"\s,]+)')
URL_RE = re.compile(r'(?:URL|网址|请求地址)="?([^"\s#]+)')
DNS_KW_RE = re.compile(
    r"(\.onion$|miner|mining|xmrig|stratum|monero|coinhive|cryptonight|"
    r"exploit|ddos|botnet|ransom|malware|\bc2\b|keylog|trojan|phish|pool\.)",
    re.I,
)

HIGH_RISK_PORTS = {
    "22", "23", "25", "53", "80", "110", "135", "139", "143", "443", "445",
    "1433", "1521", "1701", "1723", "3306", "3389", "5000", "5060", "5432",
    "5555", "5900", "6379", "6888", "8080", "8081", "8291", "8443", "8766",
    "9200", "9443", "11510", "19999", "27017",
}

GOOGLE_V6_PREFIXES = ("2001:4860:", "2404:6800:", "2607:f8b0:", "2a00:1450:")

PUBLIC_DNS_IPS = {
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "168.95.1.1", "168.95.192.1",
    "223.5.5.5", "223.6.6.6", "114.114.114.114", "119.29.29.29",
    "2001:4860:4860::8888", "2001:4860:4860::8844",
    "2606:4700:4700::1111", "2606:4700:4700::1001", "2620:fe::fe",
}

P2P_TAG_RE = re.compile(r"(bt|p2p|aria2|torrent|bitcomet|qbittorrent)", re.I)

PUBLIC_DNS_PROVIDERS: dict[str, str] = {
    "8.8.8.8": "Google Public DNS",
    "8.8.4.4": "Google Public DNS",
    "2001:4860:4860::8888": "Google Public DNS",
    "2001:4860:4860::8844": "Google Public DNS",
    "1.1.1.1": "Cloudflare DNS",
    "1.0.0.1": "Cloudflare DNS",
    "2606:4700:4700::1111": "Cloudflare DNS",
    "2606:4700:4700::1001": "Cloudflare DNS",
    "9.9.9.9": "Quad9 DNS",
    "149.112.112.112": "Quad9 DNS",
    "2620:fe::fe": "Quad9 DNS",
    "208.67.222.222": "OpenDNS",
    "208.67.220.220": "OpenDNS",
    "168.95.1.1": "中華電信 HiNet DNS",
    "168.95.192.1": "中華電信 HiNet DNS",
    "223.5.5.5": "AliDNS (CN)",
    "223.6.6.6": "AliDNS (CN)",
    "114.114.114.114": "114DNS (CN)",
    "119.29.29.29": "DNSPod (CN)",
}

KNOWN_VENDOR_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(google|youtube|1e100)\b", re.I), "Google Cloud / Push"),
    (re.compile(r"\b(apple|icloud|akamai)\b", re.I), "Apple / CDN"),
    (re.compile(r"\b(microsoft|azure|msn)\b", re.I), "Microsoft / Azure"),
    (re.compile(r"\b(meta|facebook|instagram|whatsapp)\b", re.I), "Meta / Social"),
    (re.compile(r"\bcloudflare\b", re.I), "Cloudflare"),
    (re.compile(r"\b(amazon|aws|cloudfront)\b", re.I), "AWS / CloudFront"),
    (re.compile(r"\bfastly\b", re.I), "Fastly CDN"),
    (re.compile(r"\b(line|ly\s*corp(?:oration)?|naver)\b", re.I), "LINE"),
    (re.compile(r"\b(tencent|qq|wechat|dnspod)\b", re.I), "Tencent"),
]


def detect_known_vendor(org: str | None, as_name: str | None) -> str | None:
    blob = f"{org or ''} {as_name or ''}".strip()
    if not blob:
        return None
    for pat, label in KNOWN_VENDOR_PATTERNS:
        if pat.search(blob):
            return label
    return None


def extract_p2p_dnat_ports(dnat_data: object) -> tuple[set[str], bool]:
    ports: set[str] = {"6888"}
    matched = False
    rows = dnat_data.get("data", []) if isinstance(dnat_data, dict) else []
    if isinstance(rows, list):
        for r in rows:
            if not isinstance(r, dict):
                continue
            if str(r.get("enabled") or "").lower() not in ("yes", "1", "true"):
                continue
            tag = f"{r.get('tagname') or ''} {r.get('comment') or ''}"
            wp = str(r.get("wan_port") or "").strip()
            if P2P_TAG_RE.search(tag) and wp:
                for tok in re.split(r"[,;\s]+", wp):
                    if tok.isdigit():
                        ports.add(tok)
                        matched = True
            elif wp == "6888":
                matched = True
    return ports, matched


DEFAULT_SYNC_SCRIPT_NAME = os.environ.get("SYSLOG_SYNC_SCRIPT", "").strip()
DEFAULT_SYNC_CRON_FILE = Path(os.environ.get("SYSLOG_SYNC_CRON_FILE", "").strip()).expanduser() if os.environ.get("SYSLOG_SYNC_CRON_FILE", "").strip() else None
DEFAULT_SYNC_LOG_PATH = Path(os.environ.get("SYSLOG_SYNC_LOG", "").strip()).expanduser() if os.environ.get("SYSLOG_SYNC_LOG", "").strip() else None
DEFAULT_SYNC_GRACE_MINS = 30
_SYNC_LOG_DONE_RE = re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]\s+done\s+\(rc=(\d+)\)")


def _parse_cron_field(expr: str, lo: int, hi: int) -> set[int] | None:
    vals: set[int] = set()
    for part in expr.strip().split(","):
        part = part.strip()
        if not part:
            return None
        step = 1
        if "/" in part:
            base, st = part.split("/", 1)
            if not st.isdigit() or int(st) <= 0:
                return None
            step = int(st)
        else:
            base = part
        if base == "*":
            a, b = lo, hi
        elif "-" in base:
            sa, sb = base.split("-", 1)
            if not (sa.isdigit() and sb.isdigit()):
                return None
            a, b = int(sa), int(sb)
        elif base.isdigit():
            a = b = int(base)
        else:
            return None
        if a < lo or b > hi or a > b:
            return None
        vals.update(range(a, b + 1, step))
    return vals or None


DEFAULT_ROUTER_CHECK_IPS: tuple[str, ...] = ()
_CRON_MACROS: dict[str, str] = {
    "@yearly": "0 0 1 1 *",
    "@annually": "0 0 1 1 *",
    "@monthly": "0 0 1 * *",
    "@weekly": "0 0 * * 0",
    "@daily": "0 0 * * *",
    "@midnight": "0 0 * * *",
    "@hourly": "0 * * * *",
}


def prev_next_cron_times(
    cron_expr: str, ref_dt: datetime.datetime
) -> tuple[datetime.datetime | None, datetime.datetime | None]:
    """Compute previous and next execution datetimes for a 5-field cron expression or @macro."""
    raw_expr = str(cron_expr or "").strip()
    if raw_expr.lower() in _CRON_MACROS:
        raw_expr = _CRON_MACROS[raw_expr.lower()]
    fields = raw_expr.split()
    if len(fields) != 5:
        return None, None
    mins = _parse_cron_field(fields[0], 0, 59)
    hours = _parse_cron_field(fields[1], 0, 23)
    doms = _parse_cron_field(fields[2], 1, 31)
    mons = _parse_cron_field(fields[3], 1, 12)
    dows = _parse_cron_field(fields[4], 0, 7)
    if not (mins and hours and doms and mons and dows):
        return None, None
    # Normalize cron dow 7 -> 0 (Sunday); Python weekday(): Mon=0..Sun=6
    norm_dows = {0 if d == 7 else d for d in dows}
    dom_wild = fields[2].strip() == "*"
    dow_wild = fields[4].strip() == "*"
    sorted_hours = sorted(hours)
    sorted_mins = sorted(mins)

    def _day_matches(d: datetime.date) -> bool:
        if d.month not in mons:
            return False
        cron_dow = (d.weekday() + 1) % 7
        if dom_wild and dow_wild:
            return True
        if dom_wild:
            return cron_dow in norm_dows
        if dow_wild:
            return d.day in doms
        return (d.day in doms) or (cron_dow in norm_dows)

    base = ref_dt.replace(second=0, microsecond=0)
    prev_dt: datetime.datetime | None = None
    for day_off in range(0, 367):
        d = base.date() - datetime.timedelta(days=day_off)
        if not _day_matches(d):
            continue
        for h in reversed(sorted_hours):
            if day_off == 0 and h > base.hour:
                continue
            for m in reversed(sorted_mins):
                if day_off == 0 and h == base.hour and m > base.minute:
                    continue
                prev_dt = datetime.datetime(d.year, d.month, d.day, h, m, tzinfo=base.tzinfo)
                break
            if prev_dt is not None:
                break
        if prev_dt is not None:
            break

    next_dt: datetime.datetime | None = None
    start_next = base + datetime.timedelta(minutes=1)
    for day_off in range(0, 367):
        d = start_next.date() + datetime.timedelta(days=day_off)
        if not _day_matches(d):
            continue
        for h in sorted_hours:
            if day_off == 0 and h < start_next.hour:
                continue
            for m in sorted_mins:
                if day_off == 0 and h == start_next.hour and m < start_next.minute:
                    continue
                next_dt = datetime.datetime(d.year, d.month, d.day, h, m, tzinfo=base.tzinfo)
                break
            if next_dt is not None:
                break
        if next_dt is not None:
            break
    return prev_dt, next_dt


def detect_syslog_sync_cron(
    cli_cron: str | None = None,
    env_path: Path = DEFAULT_PIHOLE_ENV,
) -> tuple[str | None, str | None]:
    """Detect rsync cron expression: CLI -> env -> .env -> optional crontab/cron.d (when SYSLOG_SYNC_SCRIPT is set)."""
    if cli_cron and str(cli_cron).strip():
        return str(cli_cron).strip(), "cli"
    os_cron = os.environ.get("SYSLOG_SYNC_CRON", "").strip()
    if os_cron:
        return os_cron, "env"
    env_vals, _ = parse_env_file(env_path)
    env_cron = str(env_vals.get("SYSLOG_SYNC_CRON") or "").strip()
    if env_cron:
        return env_cron, env_path.name
    sync_script = os.environ.get("SYSLOG_SYNC_SCRIPT", "").strip() or DEFAULT_SYNC_SCRIPT_NAME
    if not sync_script:
        return None, None
    # Optional live crontab -l when SYSLOG_SYNC_SCRIPT is configured
    try:
        res = subprocess.run(
            ["crontab", "-l"], capture_output=True, text=True, timeout=5, check=False
        )
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if sync_script in s:
                    parts = s.split()
                    if parts and parts[0].lower() in _CRON_MACROS:
                        return parts[0].lower(), "crontab"
                    if len(parts) >= 6:
                        return " ".join(parts[:5]), "crontab"
    except (OSError, subprocess.TimeoutExpired) as exc:
        LOG.debug(f"無法讀取 crontab -l：{type(exc).__name__}", msgid="CRON_READ_ERR")
    # Optional cron.d file fallback when SYSLOG_SYNC_CRON_FILE is configured
    cron_file_raw = os.environ.get("SYSLOG_SYNC_CRON_FILE", "").strip()
    cron_file = Path(cron_file_raw).expanduser() if cron_file_raw else DEFAULT_SYNC_CRON_FILE
    if cron_file and cron_file.is_file():
        try:
            for line in cron_file.read_text(encoding="utf-8", errors="replace").splitlines():
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if sync_script in s:
                    parts = s.split()
                    if parts and parts[0].lower() in _CRON_MACROS:
                        return parts[0].lower(), str(cron_file)
                    if len(parts) >= 7:
                        return " ".join(parts[:5]), str(cron_file)
        except OSError as exc:
            LOG.debug(f"無法讀取 {cron_file}：{type(exc).__name__}", msgid="CRON_READ_ERR")
    return None, None


def read_last_sync_log(log_path: Path | None = None) -> dict | None:
    if log_path is None:
        raw_log = os.environ.get("SYSLOG_SYNC_LOG", "").strip()
        log_path = Path(raw_log).expanduser() if raw_log else DEFAULT_SYNC_LOG_PATH
    if log_path is None or not log_path.is_file():
        return None
    try:
        size = log_path.stat().st_size
        with log_path.open("rb") as fh:
            if size > 32768:
                fh.seek(size - 32768)
            raw_tail = fh.read().decode("utf-8", errors="replace")
        lines = raw_tail.splitlines()
    except OSError:
        return None
    for line in reversed(lines[-50:]):
        m = _SYNC_LOG_DONE_RE.match(line.strip())
        if m:
            try:
                dt = datetime.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=TZ)
                return {"ts": dt.isoformat(), "rc": int(m.group(2))}
            except ValueError:
                continue
    return None


def build_gaps_with_edges(
    sorted_spans: list[dict],
    window_start: datetime.datetime | None,
    window_end: datetime.datetime | None,
    threshold_secs: int = 900,
    *,
    sync_cron: str | None = None,
    sync_source: str | None = None,
    sync_grace_mins: int = DEFAULT_SYNC_GRACE_MINS,
    last_sync_info: dict | None = None,
) -> list[dict]:
    gaps: list[dict] = []
    if not sorted_spans:
        if window_start and window_end and (window_end - window_start).total_seconds() > threshold_secs:
            gaps.append({
                "type": "head",
                "status": "missing",
                "from": str(window_start),
                "to": str(window_end),
                "gap_minutes": round((window_end - window_start).total_seconds() / 60, 1),
            })
        return gaps

    first_dt = datetime.datetime.fromisoformat(sorted_spans[0]["from"])
    last_dt = datetime.datetime.fromisoformat(sorted_spans[-1]["to"])
    if window_start and (first_dt - window_start).total_seconds() > threshold_secs:
        gaps.append({
            "type": "head",
            "status": "missing",
            "from": str(window_start),
            "to": sorted_spans[0]["from"],
            "gap_minutes": round((first_dt - window_start).total_seconds() / 60, 1),
        })
    for a, b in zip(sorted_spans, sorted_spans[1:]):
        t_a = datetime.datetime.fromisoformat(a["to"])
        t_b = datetime.datetime.fromisoformat(b["from"])
        if (t_b - t_a).total_seconds() > threshold_secs:
            gaps.append({
                "type": "internal",
                "status": "missing",
                "from": a["to"],
                "to": b["from"],
                "gap_minutes": round((t_b - t_a).total_seconds() / 60, 1),
            })
    if window_end and (window_end - last_dt).total_seconds() > threshold_secs:
        tail_gap: dict = {
            "type": "tail",
            "status": "missing",
            "from": sorted_spans[-1]["to"],
            "to": str(window_end),
            "gap_minutes": round((window_end - last_dt).total_seconds() / 60, 1),
        }
        if sync_cron:
            prev_sync, next_sync = prev_next_cron_times(sync_cron, window_end)
            if prev_sync:
                grace = datetime.timedelta(minutes=max(0, int(sync_grace_mins)))
                tail_gap["sync_cron"] = sync_cron
                if sync_source:
                    tail_gap["sync_source"] = sync_source
                tail_gap["expected_last_sync"] = prev_sync.isoformat()
                if next_sync:
                    tail_gap["next_sync_at"] = next_sync.isoformat()
                log_ok = True
                if last_sync_info:
                    tail_gap["last_sync_at"] = last_sync_info["ts"]
                    tail_gap["last_sync_rc"] = last_sync_info["rc"]
                    try:
                        ls_dt = datetime.datetime.fromisoformat(last_sync_info["ts"])
                        if ls_dt >= prev_sync - grace and int(last_sync_info["rc"]) != 0:
                            log_ok = False
                    except ValueError:
                        pass
                if last_dt >= prev_sync - grace and log_ok:
                    tail_gap["status"] = "pending_sync"
                else:
                    tail_gap["status"] = "overdue"
        gaps.append(tail_gap)
    return gaps


def _safe_group_slug(group: str) -> str:
    return re.sub(r"[^A-Za-z0-9_\-\u4e00-\u9fff]+", "_", str(group or "").strip()).strip("_") or "group"


def load_prev_report(
    mode: str,
    group: str | None = None,
    reports_dir: Path = DEFAULT_REPORTS_DIR,
    exclude_path: Path | None = None,
) -> dict | None:
    if not reports_dir.is_dir():
        return None
    if mode == "group" and group:
        safe_g = _safe_group_slug(group)
        pattern = f"network_audit_group_{safe_g}_*.json"
    else:
        pattern = "network_audit_attack_*.json"
    excl_resolved: Path | None = None
    if exclude_path is not None:
        try:
            excl_resolved = exclude_path.resolve()
        except OSError:
            excl_resolved = exclude_path
    files = sorted(reports_dir.glob(pattern), key=lambda p: p.name, reverse=True)
    for fp in files:
        if excl_resolved is not None:
            try:
                if fp.resolve() == excl_resolved:
                    continue
            except OSError:
                pass
        try:
            data = json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("mode") == mode:
                return data
        except (OSError, json.JSONDecodeError, ValueError):
            continue
    return None

# ---------------------------------------------------------------------------
# Time & lightweight Scamalytics JSON cache helpers (no SQLite)
# ---------------------------------------------------------------------------

def now_dt() -> datetime.datetime:
    return datetime.datetime.now(TZ)


def iso_now() -> str:
    return now_dt().strftime("%Y-%m-%d %H:%M:%S")


def iso_after(seconds: int) -> str:
    return (now_dt() + datetime.timedelta(seconds=seconds)).strftime("%Y-%m-%d %H:%M:%S")


def _atomic_write_json(path: Path, data: dict, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_path = Path(tf.name)
            tf.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
        os.replace(tmp_path, path)
        tmp_path = None
        try:
            os.chmod(path, mode)
        except OSError as exc:
            LOG.debug(f"無法設定 {path.name} 權限：{exc}", msgid="CHMOD_ERR")
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def load_scam_cache(cache_path: Path = DEFAULT_SCAM_CACHE_PATH) -> dict:
    if not cache_path.is_file():
        return {"credits": {}, "ips": {}}
    try:
        d = json.loads(cache_path.read_text(encoding="utf-8"))
        if isinstance(d, dict):
            d.setdefault("credits", {})
            d.setdefault("ips", {})
            return d
    except (OSError, json.JSONDecodeError) as exc:
        LOG.debug(f"讀取 Scamalytics 快取失敗，使用空快取：{type(exc).__name__}", msgid="SCAM_CACHE_ERR")
    return {"credits": {}, "ips": {}}


def _with_cache_lock(cache_path: Path, fn) -> None:
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    if fcntl is None:
        fn()
        return
    lock_path = cache_path.parent / f".{cache_path.name}.lock"
    with lock_path.open("a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            fn()
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def save_scam_cache(
    cache_obj: dict,
    cache_path: Path = DEFAULT_SCAM_CACHE_PATH,
    *,
    replace_all: bool = False,
) -> None:
    def _do_write() -> None:
        if replace_all:
            merged = cache_obj
        else:
            disk = load_scam_cache(cache_path)
            merged_ips = dict(disk.get("ips") or {})
            for ip, row in (cache_obj.get("ips") or {}).items():
                cur = merged_ips.get(ip)
                if not isinstance(cur, dict) or str((row or {}).get("fetched_at") or "") >= str(cur.get("fetched_at") or ""):
                    merged_ips[ip] = row
            disk_cred = disk.get("credits") or {}
            new_cred = cache_obj.get("credits") or {}
            if str(new_cred.get("recorded_at") or "") >= str(disk_cred.get("recorded_at") or ""):
                merged_cred = new_cred or disk_cred
            else:
                merged_cred = disk_cred
            merged = {"credits": merged_cred, "ips": merged_ips}
        _atomic_write_json(cache_path, merged, mode=0o600)

    _with_cache_lock(cache_path, _do_write)


def prune_scam_cache(cache_path: Path = DEFAULT_SCAM_CACHE_PATH) -> dict[str, int]:
    now_s = iso_now()
    stats = {"pruned_risk": 0, "remaining_risk": 0}

    def _do_prune() -> None:
        cache = load_scam_cache(cache_path)
        ips = cache.get("ips") or {}
        kept = {k: v for k, v in ips.items() if isinstance(v, dict) and str(v.get("expires_at") or "") > now_s}
        pruned = len(ips) - len(kept)
        stats["pruned_risk"] = pruned
        stats["remaining_risk"] = len(kept)
        if pruned > 0:
            cache["ips"] = kept
            _atomic_write_json(cache_path, cache, mode=0o600)

    _with_cache_lock(cache_path, _do_prune)
    return stats


def offline_stats(
    base_dir: Path = DEFAULT_BASE_DIR,
    ipsum_path: Path = DEFAULT_IPSUM_PATH,
    scam_cache_path: Path = DEFAULT_SCAM_CACHE_PATH,
) -> dict:
    now_s = iso_now()
    intel = OfflineIntelDB(base_dir)
    mmdb_info = {}
    for label, path in (
        ("city_db11", intel.city_path),
        ("asn", intel.asn_path),
        ("proxy_px10", intel.proxy_path),
    ):
        if path.is_file():
            st = path.stat()
            mmdb_info[label] = {
                "exists": True,
                "path": str(path),
                "size_bytes": st.st_size,
                "updated_at": datetime.datetime.fromtimestamp(st.st_mtime, tz=TZ).strftime("%Y-%m-%d %H:%M:%S"),
            }
        else:
            mmdb_info[label] = {"exists": False, "path": str(path)}

    ipsum_info: dict = {"exists": ipsum_path.is_file(), "path": str(ipsum_path)}
    if ipsum_path.is_file():
        st = ipsum_path.stat()
        age_h = (time.time() - st.st_mtime) / 3600.0
        cnt = 0
        with ipsum_path.open("r", encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                s = ln.strip()
                if s and not s.startswith("#"):
                    cnt += 1
        ipsum_info.update({
            "entries": cnt,
            "size_bytes": st.st_size,
            "updated_at": datetime.datetime.fromtimestamp(st.st_mtime, tz=TZ).strftime("%Y-%m-%d %H:%M:%S"),
            "age_hours": round(age_h, 1),
        })

    scam = load_scam_cache(scam_cache_path)
    ips = scam.get("ips") or {}
    valid = sum(1 for v in ips.values() if isinstance(v, dict) and str(v.get("expires_at") or "") > now_s)
    return {
        "mmdb": mmdb_info,
        "ipsum_file": ipsum_info,
        "scamalytics_cache": {
            "path": str(scam_cache_path),
            "total": len(ips),
            "valid": valid,
            "credits": scam.get("credits") or {},
        },
    }


def update_offline_dbs(
    env_path: Path = DEFAULT_PIHOLE_ENV,
    base_dir: Path = DEFAULT_BASE_DIR,
    ipsum_path: Path = DEFAULT_IPSUM_PATH,
) -> dict:
    """Download/refresh IP2Location/IP2Proxy MMDBs and stamparm/ipsum.txt."""
    vals, _ = parse_env_file(env_path)
    token = os.environ.get("IP2LOCATION_DOWNLOAD_TOKEN", "").strip() or vals.get("IP2LOCATION_DOWNLOAD_TOKEN", "").strip()
    token_variants: list[str] = []
    if token:
        for variant in (token, urllib.parse.quote(token, safe=""), urllib.parse.quote_plus(token)):
            if variant and variant not in token_variants:
                token_variants.append(variant)
                LOG.register_secret(variant)

    results: dict = {"mmdb": {}, "ipsum": {}}
    if not token:
        LOG.warning("未設定 IP2LOCATION_DOWNLOAD_TOKEN，略過更新 MMDB 資料庫", msgid="MMDB_NO_TOKEN")
        results["mmdb"] = {"skipped": True, "reason": "missing IP2LOCATION_DOWNLOAD_TOKEN"}
    else:
        base_dir.mkdir(parents=True, exist_ok=True)
        for code, zip_name, mmdb_name in IP2LOC_TARGETS:
            qs = urllib.parse.urlencode({"token": token, "file": code})
            url = "https://www.ip2location.com/download?" + qs
            req = urllib.request.Request(url, headers={"User-Agent": "network-audit/1.0"})
            tmp_zip: Path | None = None
            tmp_mmdb: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(dir=str(base_dir), suffix=".zip.tmp", delete=False) as tf:
                    tmp_zip = Path(tf.name)
                with urllib.request.urlopen(req, timeout=90) as resp:
                    with tmp_zip.open("wb") as out_fh:
                        while True:
                            chunk = resp.read(1048576)
                            if not chunk:
                                break
                            out_fh.write(chunk)
                size = tmp_zip.stat().st_size
                if size < 1024 or not zipfile.is_zipfile(tmp_zip):
                    LOG.error(f"更新 {code} 失敗：下載內容不是有效 ZIP（size={size}）", msgid="MMDB_BAD_ZIP")
                    results["mmdb"][code] = {"ok": False, "error": "not a valid zip"}
                    continue
                with zipfile.ZipFile(tmp_zip, "r") as zf:
                    members = [n for n in zf.namelist() if n.upper().endswith(".MMDB")]
                    if not members:
                        LOG.error(f"更新 {code} 失敗：ZIP 內找不到 .MMDB 檔", msgid="MMDB_MISSING")
                        results["mmdb"][code] = {"ok": False, "error": "no mmdb in zip"}
                        continue
                    with tempfile.NamedTemporaryFile(dir=str(base_dir), prefix=f".{mmdb_name}.", suffix=".tmp", delete=False) as tf_m:
                        tmp_mmdb = Path(tf_m.name)
                    with zf.open(members[0]) as src_f, tmp_mmdb.open("wb") as dst_f:
                        while True:
                            chunk = src_f.read(1048576)
                            if not chunk:
                                break
                            dst_f.write(chunk)
                mmdb_size = tmp_mmdb.stat().st_size
                os.replace(tmp_mmdb, base_dir / mmdb_name)
                os.replace(tmp_zip, base_dir / zip_name)
                tmp_mmdb = tmp_zip = None
                LOG.notice(f"已更新離線資料庫：{mmdb_name}（{mmdb_size:,} B）", msgid="MMDB_OK", sd={"code": code})
                results["mmdb"][code] = {"ok": True, "mmdb": mmdb_name, "size_bytes": mmdb_size}
            except Exception as exc:
                err_msg = str(exc)
                for tv in token_variants:
                    err_msg = err_msg.replace(tv, "<REDACTED>")
                LOG.error(f"更新 {code} 失敗：{type(exc).__name__}: {err_msg}", msgid="MMDB_ERR")
                results["mmdb"][code] = {"ok": False, "error": f"{type(exc).__name__}: {err_msg}"}
            finally:
                for leftover in (tmp_zip, tmp_mmdb):
                    if leftover is not None and leftover.exists():
                        try:
                            leftover.unlink()
                        except OSError:
                            pass

    results["ipsum"] = download_ipsum_file(ipsum_path)
    return results


# ---------------------------------------------------------------------------
# Shared utilities (IP, .env, iKuai CLI, Syslog discovery, Pi-hole v6)
# ---------------------------------------------------------------------------

_PORTED_PROTOS = frozenset({"tcp", "udp", "sctp", "dccp", "udplite"})


def split_ip_port(value: str, *, expect_port: bool = True) -> tuple[str, str]:
    s = str(value or "").strip()
    if not s or ":" not in s:
        return s, ""
    if s.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d*))?$", s)
        return (m.group(1), m.group(2) or "") if m else (s, "")
    if s.count(":") > 1:
        if not expect_port:
            if s.endswith(":"):
                cand = s[:-1]
                try:
                    ipaddress.ip_address(cand)
                    return cand, ""
                except ValueError:
                    pass
            return s, ""
        ip_part, port_part = s.rsplit(":", 1)
        if port_part == "":
            try:
                ipaddress.ip_address(ip_part)
                return ip_part, ""
            except ValueError:
                return s, ""
        if port_part.isdigit() and 0 <= int(port_part) <= 65535:
            try:
                ipaddress.ip_address(ip_part)
                return ip_part, port_part
            except ValueError:
                pass
        return s, ""
    ip_part, port_part = s.rsplit(":", 1)
    if not expect_port:
        return (ip_part, "") if port_part == "" else (s, "")
    return ip_part, port_part


def _norm_ip(ip_str: str) -> str:
    s = str(ip_str or "").strip()
    if not s:
        return ""
    if ":" in s:
        try:
            return ipaddress.ip_address(s).compressed
        except ValueError:
            return s.lower()
    return s.lower()


def _ipv6_slash64(ip_str: str) -> str | None:
    s = str(ip_str or "").strip()
    if ":" not in s:
        return None
    try:
        addr = ipaddress.ip_address(s)
        if addr.version != 6:
            return None
        return str(ipaddress.IPv6Network(f"{addr.compressed}/64", strict=False))
    except ValueError:
        return None


def is_private_or_special(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return True


def fmt_ts(ts: object) -> str:
    try:
        t = int(str(ts))
        if t > 1_000_000_000:
            return datetime.datetime.fromtimestamp(t, TZ).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        pass
    return str(ts)


def parse_env_file(env_path: Path) -> tuple[dict[str, str], str | None]:
    """Parse a KEY=VALUE .env file safely without shell execution."""
    values: dict[str, str] = {}
    if not env_path.is_file():
        return values, "not_found"
    try:
        with env_path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("export "):
                    line = line[len("export "):].strip()
                if "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key, val = key.strip(), val.strip()
                if not key:
                    continue
                if val and val[0] in ("'", '"'):
                    if val[0] == "'":
                        end = val.find("'", 1)
                        val = val[1:end] if end != -1 else val[1:]
                    else:
                        buf: list[str] = []
                        esc = False
                        for ch in val[1:]:
                            if esc:
                                buf.append(ch)
                                esc = False
                            elif ch == "\\":
                                esc = True
                            elif ch == '"':
                                break
                            else:
                                buf.append(ch)
                        val = "".join(buf)
                else:
                    m = re.search(r"\s+#", val)
                    if m:
                        val = val[: m.start()].rstrip()
                values[key] = val
    except OSError as exc:
        return {}, type(exc).__name__
    return values, None


def load_pihole_config(env_path: Path) -> tuple[str, str, dict]:
    """Load PIHOLE_API_URL & PIHOLE_API_TOKEN (env vars take precedence over env_path)."""
    url = os.environ.get("PIHOLE_API_URL", "").strip()
    token = os.environ.get("PIHOLE_API_TOKEN", "").strip()
    url_src = "env" if url else "missing"
    tok_src = "env" if token else "missing"
    file_err: str | None = None
    file_checked = False
    if not url or not token:
        vals, file_err = parse_env_file(env_path)
        file_checked = True
        if not url and vals.get("PIHOLE_API_URL", "").strip():
            url = vals["PIHOLE_API_URL"].strip()
            url_src = "file"
        if not token and vals.get("PIHOLE_API_TOKEN", "").strip():
            token = vals["PIHOLE_API_TOKEN"].strip()
            tok_src = "file"
    if token:
        LOG.register_secret(token)
    meta = {
        "url_source": url_src,
        "token_source": tok_src,
        "env_file": str(env_path),
        "env_file_checked": file_checked,
    }
    if file_err and (url_src == "missing" or tok_src == "missing"):
        meta["env_file_status"] = file_err
    return url.rstrip("/"), token, meta


def load_scamalytics_config(env_path: Path) -> tuple[str, str, str]:
    """Load SCAMALYTICS_USER, SCAMALYTICS_API_KEY, SCAMALYTICS_API_BASE (env > .env)."""
    user = os.environ.get("SCAMALYTICS_USER", "").strip()
    key = os.environ.get("SCAMALYTICS_API_KEY", "").strip()
    base = os.environ.get("SCAMALYTICS_API_BASE", "").strip()
    if not user or not key or not base:
        vals, _ = parse_env_file(env_path)
        if not user:
            user = vals.get("SCAMALYTICS_USER", "").strip()
        if not key:
            key = vals.get("SCAMALYTICS_API_KEY", "").strip()
        if not base:
            base = vals.get("SCAMALYTICS_API_BASE", "").strip()
    if key:
        LOG.register_secret(key)
    return user, key, (base or DEFAULT_SCAMALYTICS_BASE).rstrip("/")


def is_known_scanner_org(org: str | None, as_name: str | None) -> bool:
    return bool(SCANNER_ORG_RE.search(f"{org or ''} {as_name or ''}"))


def download_ipsum_file(ipsum_path: Path = DEFAULT_IPSUM_PATH, url: str = DEFAULT_IPSUM_URL) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "network-audit/1.0"}, method="GET")
    tmp = ipsum_path.parent / f".{ipsum_path.name}.tmp"
    try:
        ipsum_path.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        valid_lines = 0
        for ln in raw.splitlines():
            s = ln.strip()
            if s and not s.startswith("#") and len(s.split()) >= 2:
                valid_lines += 1
        if valid_lines < 1000:
            LOG.warning(f"下載的威脅情資清單筆數異常（{valid_lines}），保留既有檔案", msgid="IPSUM_SMALL")
            return {"ok": False, "error": f"too few entries: {valid_lines}"}
        tmp.write_text(raw, encoding="utf-8")
        os.replace(tmp, ipsum_path)
        LOG.notice(f"已更新威脅情資清單：{ipsum_path}（{valid_lines:,} 筆 IPv4）", msgid="IPSUM_OK", sd={"entries": valid_lines})
        return {"ok": True, "path": str(ipsum_path), "entries": valid_lines}
    except Exception as exc:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        LOG.warning(f"下載威脅情資清單失敗（{type(exc).__name__}）", msgid="IPSUM_ERR")
        return {"ok": False, "error": type(exc).__name__}


def load_ipsum_map(
    ipsum_path: Path = DEFAULT_IPSUM_PATH,
    *,
    auto_download_if_missing: bool = True,
    max_age_hours: int = DEFAULT_IPSUM_TTL_HOURS,
) -> tuple[dict[str, int], dict]:
    """Load local ipsum.txt into memory dict (auto-downloads if missing/stale)."""
    if not ipsum_path.is_file():
        if not auto_download_if_missing:
            return {}, {"skipped": True, "error": "ipsum.txt not found", "entries": 0}
        download_ipsum_file(ipsum_path)
        if not ipsum_path.is_file():
            return {}, {"skipped": True, "error": "download failed", "entries": 0}
    else:
        age_h = (time.time() - ipsum_path.stat().st_mtime) / 3600.0
        if auto_download_if_missing and max_age_hours > 0 and age_h > max_age_hours:
            LOG.info(f"威脅情資清單已逾 {age_h:.1f} 小時，嘗試更新", msgid="IPSUM_STALE")
            download_ipsum_file(ipsum_path)

    scores: dict[str, int] = {}
    with ipsum_path.open("r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split()
            if len(parts) < 2:
                continue
            ip_s, sc_s = parts[0], parts[1]
            if ":" in ip_s or not sc_s.isdigit():
                continue
            scores[ip_s] = int(sc_s)
    st = ipsum_path.stat()
    updated = datetime.datetime.fromtimestamp(st.st_mtime, tz=TZ).strftime("%Y-%m-%d %H:%M:%S")
    return scores, {"skipped": False, "entries": len(scores), "path": str(ipsum_path), "fetched_at": updated}


def _as_bool_int(val: object) -> int:
    if isinstance(val, bool):
        return 1 if val else 0
    if isinstance(val, (int, float)):
        return 1 if val else 0
    return 1 if str(val or "").strip().lower() in ("true", "1", "yes") else 0


def _parse_scamalytics_response(data: dict) -> dict | None:
    if not isinstance(data, dict):
        return None
    root = data.get("scamalytics") if isinstance(data.get("scamalytics"), dict) else data
    if str(root.get("status") or data.get("status") or "").strip().lower() == "error":
        return None
    raw_score = root.get("score")
    if raw_score is None:
        raw_score = root.get("scamalytics_score")
    try:
        score = int(float(raw_score)) if raw_score is not None and str(raw_score).strip() != "" else None
    except (TypeError, ValueError):
        score = None
    risk = str(root.get("risk") or root.get("scamalytics_risk") or "").strip().lower()
    proxy_obj = root.get("scamalytics_proxy") if isinstance(root.get("scamalytics_proxy"), dict) else {}
    if not proxy_obj and isinstance(root.get("proxy"), dict):
        proxy_obj = root.get("proxy")
    is_vpn = _as_bool_int(proxy_obj.get("is_vpn") or root.get("is_vpn"))
    is_tor = _as_bool_int(proxy_obj.get("is_tor") or root.get("is_tor"))
    is_server = _as_bool_int(proxy_obj.get("is_datacenter") or proxy_obj.get("is_server") or root.get("is_server") or root.get("is_datacenter"))
    is_proxy = _as_bool_int(
        proxy_obj.get("is_public_proxy")
        or proxy_obj.get("is_web_proxy")
        or proxy_obj.get("is_anonymous_proxy")
        or root.get("is_public_proxy")
        or (root.get("proxy") if not isinstance(root.get("proxy"), dict) else False)
    )
    credits_left: int | None = None
    cred_raw = root.get("credits")
    if isinstance(cred_raw, dict):
        cred_val = cred_raw.get("remaining")
        if cred_val is None and cred_raw.get("max") is not None and cred_raw.get("used") is not None:
            try:
                cred_val = int(cred_raw["max"]) - int(cred_raw["used"])
            except (TypeError, ValueError):
                cred_val = None
        if cred_val is not None:
            try:
                credits_left = int(cred_val)
            except (TypeError, ValueError):
                credits_left = None
    elif cred_raw is not None:
        try:
            credits_left = int(cred_raw)
        except (TypeError, ValueError):
            credits_left = None
    return {
        "score": score,
        "risk": risk,
        "is_proxy": is_proxy,
        "is_vpn": is_vpn,
        "is_tor": is_tor,
        "is_datacenter": is_server,
        "credits_left": credits_left,
    }


def lookup_scamalytics_cached(
    ips: list[str],
    *,
    env_path: Path,
    cache_path: Path = DEFAULT_SCAM_CACHE_PATH,
    exclude_ips: set[str] | None = None,
    ttl_days: int = DEFAULT_RISK_TTL_DAYS,
    use_cache: bool = True,
) -> tuple[dict[str, dict], dict]:
    """Query Scamalytics v3 API for public external IPv4s using lightweight JSON cache."""
    blocked = exclude_ips or set()
    ordered: list[str] = []
    seen: set[str] = set()
    for ip in ips:
        s = str(ip or "").strip()
        if not s or ":" in s or s in seen or s in blocked or is_private_or_special(s):
            continue
        seen.add(s)
        ordered.append(s)

    if not ordered:
        return {}, {"skipped": False, "requested_ips": 0, "cache_hits": 0, "api_queried": 0, "partial": False}

    user, api_key, api_base = load_scamalytics_config(env_path)
    cache = load_scam_cache(cache_path)
    ips_cache = cache.setdefault("ips", {})
    now_s = iso_now()
    result: dict[str, dict] = {}
    to_fetch: list[str] = []
    cache_hits = 0

    for ip in ordered:
        row = ips_cache.get(ip) if use_cache else None
        if isinstance(row, dict) and str(row.get("expires_at") or "") > now_s:
            cache_hits += 1
            if row.get("status") == "success":
                result[ip] = {
                    "status": "ok",
                    "score": row.get("score"),
                    "risk": str(row.get("risk") or "") or None,
                    "is_proxy": bool(row.get("is_proxy")),
                    "is_vpn": bool(row.get("is_vpn")),
                    "is_tor": bool(row.get("is_tor")),
                    "is_datacenter": bool(row.get("is_datacenter")),
                }
            else:
                result[ip] = {
                    "status": "not_found",
                    "score": None,
                    "risk": None,
                    "is_proxy": False,
                    "is_vpn": False,
                    "is_tor": False,
                    "is_datacenter": False,
                }
        else:
            to_fetch.append(ip)

    if not to_fetch:
        return result, {
            "skipped": False,
            "requested_ips": len(ordered),
            "cache_hits": cache_hits,
            "api_queried": 0,
            "partial": False,
        }

    if not user or not api_key:
        LOG.warning("未設定 SCAMALYTICS_USER / SCAMALYTICS_API_KEY，僅使用既有 JSON 快取", msgid="SCAM_NO_KEY")
        return result, {
            "skipped": True,
            "reason": "missing SCAMALYTICS_USER or SCAMALYTICS_API_KEY",
            "requested_ips": len(ordered),
            "cache_hits": cache_hits,
            "api_queried": 0,
            "partial": bool(to_fetch),
        }

    api_queried = 0
    partial = False
    dirty = False
    credits_left: int | None = None
    for ip in to_fetch:
        q = urllib.parse.urlencode({"key": api_key, "ip": ip})
        url = f"{api_base}/{urllib.parse.quote(user, safe='')}/?{q}"
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "network-audit/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                raw_text = resp.read().decode("utf-8", errors="replace")
            api_queried += 1
            data = json.loads(raw_text)
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403, 429):
                LOG.warning(f"Scamalytics API 回傳 HTTP {exc.code}，提前停止後續查詢以保護配額", msgid="SCAM_STOP")
                partial = True
                break
            LOG.warning(f"Scamalytics 查詢 {ip} 失敗（HTTP {exc.code}）", msgid="SCAM_ERR")
            partial = True
            continue
        except Exception as exc:
            LOG.warning(f"Scamalytics 查詢 {ip} 失敗（{type(exc).__name__}）", msgid="SCAM_ERR")
            partial = True
            break

        parsed = _parse_scamalytics_response(data)
        ts_now = iso_now()
        if parsed is None:
            err_text = str(data.get("error") or "").lower() if isinstance(data, dict) else ""
            if "credit" in err_text or "quota" in err_text or "limit" in err_text:
                LOG.warning("Scamalytics 配額已耗盡，提前停止後續查詢", msgid="SCAM_QUOTA")
                partial = True
                break
            ips_cache[ip] = {"status": "fail", "fetched_at": ts_now, "expires_at": iso_after(DEFAULT_RISK_FAIL_TTL_DAYS * 86400)}
            dirty = True
            continue

        if parsed.get("credits_left") is not None:
            credits_left = parsed["credits_left"]
            cache["credits"] = {"remaining": credits_left, "recorded_at": ts_now}
        ips_cache[ip] = {
            "status": "success",
            "score": parsed["score"],
            "risk": parsed["risk"],
            "is_proxy": bool(parsed["is_proxy"]),
            "is_vpn": bool(parsed["is_vpn"]),
            "is_tor": bool(parsed["is_tor"]),
            "is_datacenter": bool(parsed["is_datacenter"]),
            "fetched_at": ts_now,
            "expires_at": iso_after(ttl_days * 86400),
        }
        dirty = True
        result[ip] = {
            "status": "ok",
            "score": parsed["score"],
            "risk": parsed["risk"] or None,
            "is_proxy": bool(parsed["is_proxy"]),
            "is_vpn": bool(parsed["is_vpn"]),
            "is_tor": bool(parsed["is_tor"]),
            "is_datacenter": bool(parsed["is_datacenter"]),
        }

    if dirty:
        save_scam_cache(cache, cache_path)

    LOG.info(
        f"Scamalytics 查詢完成：請求 {len(ordered)}｜快取命中 {cache_hits}｜外連 {api_queried}",
        msgid="SCAM_OK",
        sd={"req": len(ordered), "hits": cache_hits, "api": api_queried, "partial": int(partial)},
    )
    return result, {
        "skipped": False,
        "requested_ips": len(ordered),
        "cache_hits": cache_hits,
        "api_queried": api_queried,
        "partial": partial,
        "credits_left": credits_left,
    }


def annotate_dns_domain(domain: str) -> str | None:
    """Return a concise Traditional Chinese note for common false-positive DNS keyword hits."""
    d = str(domain or "").strip().lower().rstrip(".")
    if not d:
        return None
    if d.endswith(".pool.ntp.org") or d == "pool.ntp.org":
        return "NTP 網路校時服務（非挖礦池）"
    if d.endswith(".onion"):
        return "常見為瀏覽器、安全軟體或 DNS 探測行為"
    return None


def resolve_ikuai_cli() -> str:
    env_cli = os.environ.get("IKUAI_CLI", "").strip()
    if env_cli:
        return env_cli
    found = shutil.which("ikuai-cli")
    if found:
        return found
    home_bin = Path.home() / ".local" / "bin" / "ikuai-cli"
    if home_bin.is_file():
        return str(home_bin)
    env_home = os.environ.get("IKUAI_HOME", "").strip()
    if env_home:
        alt_bin = Path(env_home).expanduser() / ".local" / "bin" / "ikuai-cli"
        if alt_bin.is_file():
            return str(alt_bin)
    if DEFAULT_IKUAI_CLI and Path(DEFAULT_IKUAI_CLI).is_file():
        return DEFAULT_IKUAI_CLI
    return "ikuai-cli"


def _ikuai_env() -> dict[str, str]:
    env = os.environ.copy()
    env_home = os.environ.get("IKUAI_HOME", "").strip() or DEFAULT_IKUAI_HOME
    cur_home = Path(env.get("HOME") or str(Path.home()))
    if env_home:
        alt_home = Path(env_home).expanduser()
        if not (cur_home / ".ikuai-cli").is_dir() and (alt_home / ".ikuai-cli").is_dir():
            env["HOME"] = str(alt_home)
    return env


def run_ikuai_json(args: list[str], timeout: int = 25) -> dict:
    cli = resolve_ikuai_cli()
    try:
        res = subprocess.run([cli] + args, capture_output=True, text=True, timeout=timeout, check=False, env=_ikuai_env())
        if res.returncode != 0:
            return {"error": res.stderr.strip() or f"exit {res.returncode}"}
        return json.loads(res.stdout)
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        return {"error": str(exc)}


def extract_known_wans(interfaces_data: object) -> set[str]:
    """Extract only interface ip_addr values (never gateway/DNS) as known public WAN IPv4s."""
    wans: set[str] = set()
    if isinstance(interfaces_data, dict):
        for section in ("iface_check", "iface_stream"):
            items = interfaces_data.get(section)
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                ip_val = str(item.get("ip_addr") or "").strip()
                if ip_val and ":" not in ip_val and not is_private_or_special(ip_val):
                    wans.add(ip_val)
    elif isinstance(interfaces_data, str):
        for m in re.finditer(r'"ip_addr"\s*:\s*"(\d{1,3}(?:\.\d{1,3}){3})"', interfaces_data):
            if not is_private_or_special(m.group(1)):
                wans.add(m.group(1))
        if not wans:
            # Plain-text table fallback from `ikuai-cli monitor interfaces`
            for raw_ln in interfaces_data.splitlines():
                low = raw_ln.lower()
                if any(skip in low for skip in ("gateway", "gw", "dns", "nameserver", "route")):
                    continue
                if not re.search(r"\b(?:wan\d*|adsl\d*|pppoe\d*|vwan\d*|eth\d+)\b", low):
                    continue
                for m in re.finditer(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", raw_ln):
                    cand = m.group(1)
                    if not is_private_or_special(cand):
                        wans.add(cand)
                        break
    return wans


def extract_router_local_ips(interfaces_data: object) -> set[str]:
    """Extract private IPv4 addresses configured on router interfaces (fallback: DEFAULT_ROUTER_CHECK_IPS)."""
    locals_v4: set[str] = set()
    if isinstance(interfaces_data, dict):
        for section in ("iface_check", "iface_stream"):
            items = interfaces_data.get(section)
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                ip_val = str(item.get("ip_addr") or "").strip()
                if ip_val and ":" not in ip_val and is_private_or_special(ip_val):
                    try:
                        addr = ipaddress.IPv4Address(ip_val)
                        if addr.is_private:
                            locals_v4.add(ip_val)
                    except ValueError:
                        pass
    elif isinstance(interfaces_data, str):
        for m in re.finditer(r'"ip_addr"\s*:\s*"(\d{1,3}(?:\.\d{1,3}){3})"', interfaces_data):
            try:
                addr = ipaddress.IPv4Address(m.group(1))
                if addr.is_private:
                    locals_v4.add(m.group(1))
            except ValueError:
                pass
        if not locals_v4:
            for raw_ln in interfaces_data.splitlines():
                low = raw_ln.lower()
                if any(skip in low for skip in ("gateway", "gw", "dns", "mask", "netmask")):
                    continue
                if not re.search(r"\b(?:lan\d*|wan\d*|vwan\d*|br\d*|eth\d+)\b", low):
                    continue
                for m in re.finditer(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", raw_ln):
                    try:
                        addr = ipaddress.IPv4Address(m.group(1))
                        if addr.is_private:
                            locals_v4.add(m.group(1))
                            break
                    except ValueError:
                        pass
    return locals_v4 or set(_get_router_check_ips())


def extract_own_v6_prefixes(
    interfaces_data: object,
    clients_ip6_data: object = None,
) -> set[str]:
    """Extract canonical public IPv6 /64 prefixes owned by this LAN/WAN from iKuai CLI outputs."""
    prefixes: set[str] = set()

    def _add_v6(raw_ip: object) -> None:
        s = str(raw_ip or "").strip().split("/", 1)[0]
        if not s or ":" not in s or is_private_or_special(s):
            return
        p64 = _ipv6_slash64(s)
        if p64:
            prefixes.add(p64)

    if isinstance(clients_ip6_data, dict):
        for row in (clients_ip6_data.get("data") or []):
            if isinstance(row, dict):
                _add_v6(row.get("ip_addr"))
                _add_v6(row.get("ip6_addr"))
    if isinstance(interfaces_data, dict):
        for section in ("iface_check", "iface_stream"):
            items = interfaces_data.get(section)
            if not isinstance(items, list):
                continue
            for item in items:
                if not isinstance(item, dict):
                    continue
                for k in ("ip_addr", "ip6_addr", "ipv6_addr", "ip6", "ipv6"):
                    _add_v6(item.get(k))
    elif isinstance(interfaces_data, str):
        for m in re.finditer(r"\b([0-9a-fA-F:]{4,39})\b", interfaces_data):
            if m.group(1).count(":") >= 2:
                _add_v6(m.group(1))
    return prefixes


class _CrossFileDedup:
    """Deduplicate only overlapping lines across consecutive log files (preserving genuine same-second bursts)."""

    def __init__(self, tail_window_secs: int = 3600) -> None:
        self.tail_window_secs = tail_window_secs
        self._prev_by_sec: dict[int, Counter[int]] = {}
        self._prev_max_ts: int | None = None
        self._cur_by_sec: dict[int, Counter[int]] = {}
        self._cur_max_ts: int | None = None

    def start_file(self) -> None:
        self._cur_by_sec = {}
        self._cur_max_ts = None

    def is_cross_file_dup(self, ts_sec: int, line_hash: int) -> bool:
        bucket = self._cur_by_sec.get(ts_sec)
        if bucket is None:
            bucket = Counter()
            self._cur_by_sec[ts_sec] = bucket
        bucket[line_hash] += 1
        if self._cur_max_ts is None or ts_sec > self._cur_max_ts:
            self._cur_max_ts = ts_sec
            cutoff_ts = ts_sec - self.tail_window_secs
            if len(self._cur_by_sec) > self.tail_window_secs + 120:
                self._cur_by_sec = {k: v for k, v in self._cur_by_sec.items() if k >= cutoff_ts}
        if self._prev_max_ts is not None and ts_sec <= self._prev_max_ts:
            prev_bucket = self._prev_by_sec.get(ts_sec)
            if prev_bucket and prev_bucket.get(line_hash, 0) > 0:
                prev_bucket[line_hash] -= 1
                return True
        return False

    def end_file(self) -> None:
        if self._cur_max_ts is not None:
            cutoff_ts = self._cur_max_ts - self.tail_window_secs
            self._prev_by_sec = {k: v for k, v in self._cur_by_sec.items() if k >= cutoff_ts}
            self._prev_max_ts = self._cur_max_ts
        self._cur_by_sec = {}
        self._cur_max_ts = None


def discover_ikuai_logs(
    syslog_dir: Path,
    cutoff: datetime.datetime | None = None,
) -> list[Path]:
    """Return converged iKuai logs in chronological order, skipping old rotated .gz outside cutoff."""
    patterns = [
        str(syslog_dir / "ikuai" / "Backup" / "ikuai.log-*.gz"),
        str(syslog_dir / "ikuai" / "ikuai.log"),
    ]
    cutoff_limit = (cutoff - datetime.timedelta(hours=1)) if cutoff is not None else None
    found: list[Path] = []
    seen: set[Path] = set()
    for pat in patterns:
        for p in sorted(glob.glob(pat)):
            path = Path(p)
            if not path.is_file() or path in seen:
                continue
            if cutoff_limit is not None:
                m = IKUAI_BACKUP_TS_RE.match(path.name)
                if m:
                    try:
                        file_dt = datetime.datetime.strptime(
                            m.group(1) + m.group(2), "%Y%m%d%H%M%S"
                        ).replace(tzinfo=TZ)
                        if file_dt < cutoff_limit:
                            continue
                    except ValueError:
                        pass
            seen.add(path)
            found.append(path)
    return found


def lookup_asns_offline(
    intel_db: OfflineIntelDB,
    ips: list[str],
    *,
    exclude_ips: set[str] | None = None,
) -> tuple[dict[str, dict], dict]:
    """Resolve public external IPs offline via local IP2Location DB11 + ASN MMDBs."""
    blocked = exclude_ips or set()
    ordered: list[str] = []
    seen: set[str] = set()
    for ip in ips:
        s = str(ip or "").strip()
        if not s or s in seen or s in blocked or is_private_or_special(s):
            continue
        seen.add(s)
        ordered.append(s)

    geo_map: dict[str, dict] = {}
    matched = 0
    for ip in ordered:
        info = intel_db.lookup_geo_asn(ip)
        if not info:
            continue
        cc = info.get("countryCode") or ""
        info["country_zh"] = get_country_zh(cc, info.get("country"))
        if cc == "TW":
            tw4 = lookup_tw_ipv4(ip)
            if tw4:
                info["單位名稱"] = tw4["單位名稱"]
                info["ID"] = tw4["ID"]
            twas = lookup_tw_asn(info.get("as"))
            if twas:
                info["Netname"] = twas["Netname"]
                info["ASN單位"] = twas["ASN單位"]
        geo_map[ip] = info
        matched += 1

    meta = {
        "source": "offline_mmdb",
        "requested_ips": len(ordered),
        "matched_ips": matched,
        "cache_hits": matched,
        "api_queried": 0,
    }
    LOG.info(f"離線 MMDB GeoIP/ASN 查詢完成：命中 {matched}/{len(ordered)}", msgid="MMDB_LOOKUP", sd={"matched": matched, "req": len(ordered)})
    return geo_map, meta


# ---------------------------------------------------------------------------
# Mode: attack (from network-security-audit / audit_attacks.py)
# ---------------------------------------------------------------------------

def run_ikuai_attack_snapshot() -> dict:
    cli = resolve_ikuai_cli()
    out: dict = {}
    for key, cmd in {
        "dnat": [cli, "network", "dnat", "list", "--wide", "-f", "json"],
        "acl": [cli, "security", "acl", "list", "--wide", "-f", "json"],
        "interfaces": [cli, "monitor", "interfaces"],
        "clients_ip6": [cli, "monitor", "clients-ip6-online", "--format", "json"],
    }.items():
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=False, env=_ikuai_env())
            if res.returncode == 0:
                try:
                    out[key] = json.loads(res.stdout)
                except json.JSONDecodeError:
                    if key == "interfaces":
                        out[key] = res.stdout.strip()
                    else:
                        raise
            else:
                out[key] = {"error": res.stderr.strip() or f"exit {res.returncode}"}
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            out[key] = {"error": str(exc)}
    return out


_SYSLOG_LINE_TS_RE = re.compile(
    r"^(?:(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)|([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))"
)


def _parse_local_log_ts(
    line: str,
    ref_year: int,
    window_end: datetime.datetime | None = None,
) -> datetime.datetime | None:
    m = _SYSLOG_LINE_TS_RE.match(line)
    if not m:
        return None
    if m.group(1):
        try:
            return datetime.datetime.strptime(
                m.group(1)[:19].replace("T", " "), "%Y-%m-%d %H:%M:%S"
            ).replace(tzinfo=TZ)
        except ValueError:
            return None
    try:
        dt = datetime.datetime.strptime(f"{ref_year} {m.group(2)}", "%Y %b %d %H:%M:%S").replace(tzinfo=TZ)
    except ValueError:
        # Handle Feb 29 when ref_year is not a leap year (e.g. checking a leap-year Dec/Feb tail)
        try:
            dt = datetime.datetime.strptime(f"{ref_year - 1} {m.group(2)}", "%Y %b %d %H:%M:%S").replace(tzinfo=TZ)
        except ValueError:
            return None
    if window_end is not None and dt > window_end + datetime.timedelta(days=1):
        try:
            dt = dt.replace(year=dt.year - 1)
        except ValueError:
            pass
    return dt


def _normalize_local_log_msg_key(stripped: str) -> str:
    """Strip timestamp (ISO or BSD) and hostname token so cross-format dedup produces identical keys."""
    m = _SYSLOG_LINE_TS_RE.match(stripped)
    rest = stripped[m.end() :].lstrip() if m else stripped
    # Drop leading hostname token (e.g. "host " or "router ") so "sshd[1]: ..." matches across formats
    rest = re.sub(r"^\S+\s+", "", rest, count=1)
    return rest[:120]


def scan_local_logs(
    syslog_dir: Path,
    window_start: datetime.datetime | None = None,
    window_end: datetime.datetime | None = None,
) -> dict:
    targets = {
        "share_auth": syslog_dir / "auth.log",
        "var_auth": Path("/var/log/auth.log"),
        "share_kern": syslog_dir / "kern.log",
        "var_kern": Path("/var/log/kern.log"),
        "share_syslog": syslog_dir / "syslog",
        "var_syslog": Path("/var/log/syslog"),
    }
    keywords = (
        "failed password", "invalid user", "authentication failure", "failed publickey",
        "sudo", "permission denied", "oom-killer", "segfault", "call trace",
        "hardware error", "syn flood",
    )
    alert_kws = set(keywords) - {"sudo"}
    ref_end = window_end or now_dt()
    ref_year = ref_end.year
    seen_alert_keys: set[tuple[str, str]] = set()
    in_win_by_kw: Counter[str] = Counter()
    out_win_by_kw: Counter[str] = Counter()
    report: dict = {}

    for label, path in targets.items():
        if not path.is_file():
            report[label] = {"exists": False}
            continue
        counts: Counter[str] = Counter()
        counts_in_win: Counter[str] = Counter()
        samples_in: deque[str] = deque(maxlen=5)
        samples_out: deque[str] = deque(maxlen=5)
        sbk_in: dict[str, deque[dict]] = defaultdict(lambda: deque(maxlen=5))
        sbk_out: dict[str, deque[dict]] = defaultdict(lambda: deque(maxlen=5))
        pending_trace: list[tuple[dict, int]] = []
        try:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if pending_trace:
                        ctx_s = line.strip()
                        next_pending: list[tuple[dict, int]] = []
                        for ent, rem in pending_trace:
                            if ctx_s:
                                ent.setdefault("context_after", []).append(ctx_s[:180])
                            if rem > 1:
                                next_pending.append((ent, rem - 1))
                        pending_trace = next_pending

                    low = line.lower()
                    matched_kws = [kw for kw in keywords if kw in low]
                    if not matched_kws:
                        continue
                    stripped = line.strip()
                    dt = _parse_local_log_ts(stripped, ref_year, window_end=ref_end)
                    in_win = True
                    if dt is not None and window_start is not None:
                        in_win = dt >= window_start and (window_end is None or dt <= window_end)
                    ts_key = dt.isoformat() if dt else stripped[:24]
                    msg_key = _normalize_local_log_msg_key(stripped)
                    for kw in matched_kws:
                        counts[kw] += 1
                        if in_win:
                            counts_in_win[kw] += 1
                        if kw in alert_kws:
                            dkey = (ts_key, f"{kw}:{msg_key}")
                            if dkey not in seen_alert_keys:
                                seen_alert_keys.add(dkey)
                                if in_win:
                                    in_win_by_kw[kw] += 1
                                else:
                                    out_win_by_kw[kw] += 1
                        if kw not in ("sudo", "permission denied"):
                            (samples_in if in_win else samples_out).append(stripped[:180])
                        if kw != "sudo":
                            entry: dict = {
                                "ts": dt.isoformat() if dt else None,
                                "in_window": in_win,
                                "line": stripped[:220],
                            }
                            (sbk_in if in_win else sbk_out)[kw].append(entry)
                            if kw == "call trace":
                                pending_trace.append((entry, 5))

            samples = list(samples_in) + list(samples_out)[: max(0, 5 - len(samples_in))]
            samples_by_kw: dict[str, list[dict]] = {}
            for kw in sorted(set(sbk_in.keys()) | set(sbk_out.keys())):
                in_list = list(sbk_in.get(kw) or ())
                out_list = list(sbk_out.get(kw) or ())
                samples_by_kw[kw] = in_list + out_list[: max(0, 5 - len(in_list))]

            report[label] = {
                "exists": True,
                "size_bytes": path.stat().st_size,
                "counts": dict(counts.most_common()),
                "counts_in_window": dict(counts_in_win.most_common()),
                "samples": samples,
                "samples_by_keyword": samples_by_kw,
            }
        except OSError as exc:
            report[label] = {"exists": True, "error": str(exc)}

    report["dedup_summary"] = {
        "in_window_alerts": sum(in_win_by_kw.values()),
        "out_of_window_alerts": sum(out_win_by_kw.values()),
        "in_window_by_keyword": dict(in_win_by_kw.most_common()),
        "out_of_window_by_keyword": dict(out_win_by_kw.most_common()),
    }
    return report


def scan_pihole_keywords(hours: int, env_path: Path) -> dict:
    api_url, api_token, config_source = load_pihole_config(env_path)
    if not api_url or not api_token:
        return {
            "skipped": True,
            "reason": f"PIHOLE_API_URL or PIHOLE_API_TOKEN not set in env or {env_path.name}",
            "config_source": config_source,
        }

    def call(path: str, method: str = "GET", payload: dict | None = None, sid: str | None = None) -> dict:
        headers = {"Accept": "application/json"}
        if sid:
            headers["sid"] = sid
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        if data:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(f"{api_url}{path}", data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=25) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return json.loads(body) if body.strip() else {}

    sid = None
    try:
        auth = call("/auth", method="POST", payload={"password": api_token})
        sess = auth.get("session") or {}
        if not sess.get("valid") or not sess.get("sid"):
            return {"skipped": True, "reason": "Pi-hole auth failed", "config_source": config_source}
        sid = sess["sid"]

        now = int(time.time())
        start_ts = now - hours * 3600
        cursor = None
        scanned = 0
        truncated = False
        hits: Counter[str] = Counter()
        clients: dict[str, Counter[str]] = defaultdict(Counter)

        for page in range(15):
            params = {"from": str(start_ts), "until": str(now), "length": "10000"}
            if cursor is not None:
                params["cursor"] = str(cursor)
            res = call("/queries?" + urllib.parse.urlencode(params), sid=sid)
            batch = res.get("queries") or []
            scanned += len(batch)
            for q in batch:
                dom = q.get("domain") or ""
                if DNS_KW_RE.search(dom):
                    hits[dom] += 1
                    cip = (q.get("client") or {}).get("ip", "")
                    if cip:
                        clients[dom][cip] += 1
            nxt = res.get("cursor")
            if not batch or len(batch) < 10000 or nxt is None or nxt == cursor:
                break
            cursor = nxt
            if page == 14:
                truncated = True

        return {
            "skipped": False,
            "config_source": config_source,
            "scanned": scanned,
            "truncated": truncated,
            "keyword_hits": [
                {
                    "domain": d,
                    "count": c,
                    "top_clients": dict(clients[d].most_common(3)),
                    "false_positive": bool(d.lower().rstrip(".").endswith("pool.ntp.org")),
                    **({"note": note} if (note := annotate_dns_domain(d)) else {}),
                }
                for d, c in hits.most_common(25)
            ],
        }
    except urllib.error.HTTPError as exc:
        return {"skipped": True, "reason": f"Pi-hole HTTP {exc.code}", "config_source": config_source}
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return {"skipped": True, "reason": f"Pi-hole error: {type(exc).__name__}", "config_source": config_source}
    finally:
        if sid:
            try:
                call("/auth", method="DELETE", sid=sid)
            except Exception as exc:
                LOG.debug(f"釋放 Pi-hole session 失敗：{type(exc).__name__}", msgid="PIHOLE_LOGOUT_ERR")


def analyze_syslog_attack(
    files: list[Path],
    cutoff: datetime.datetime,
    known_wans: set[str],
    *,
    window_end: datetime.datetime | None = None,
    p2p_ports: set[str] | None = None,
    p2p_dnat_matched: bool = False,
    dnat_ports: set[str] | None = None,
    own_v6_prefixes: set[str] | None = None,
    router_local_ips: set[str] | None = None,
    sync_cron: str | None = None,
    sync_source: str | None = None,
    sync_grace_mins: int = DEFAULT_SYNC_GRACE_MINS,
    last_sync_info: dict | None = None,
) -> dict:
    tag_counts: Counter[str] = Counter()
    wan_candidates: Counter[str] = Counter()
    v6_prefixes: Counter[str] = Counter()
    outbound_dsts: set[tuple[str, str, str]] = set()
    router_check_dsts: set[str] = set()
    dns_hits: Counter[str] = Counter()
    raw_inbound: list[tuple[float, str, str, str, str, str]] = []
    deferred_v6_pub: list[tuple[float, str, str, str, str, str, str | None, str | None]] = []
    dedup = _CrossFileDedup()
    dedup_dropped = 0
    file_spans: list[dict] = []
    min_dt: datetime.datetime | None = None
    max_dt: datetime.datetime | None = None

    own_v6: set[str] = {p for p in (own_v6_prefixes or set()) if p}
    router_ips: set[str] = set(router_local_ips) if router_local_ips else set(_get_router_check_ips())

    for fp in files:
        fmin: datetime.datetime | None = None
        fmax: datetime.datetime | None = None
        fcnt = 0
        dedup.start_file()
        opener = gzip.open if fp.suffix == ".gz" else open
        with opener(fp, "rt", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                tm = TS_RE.match(raw)
                if not tm:
                    continue
                try:
                    dt = datetime.datetime.strptime(
                        tm.group(1).replace("T", " "), "%Y-%m-%d %H:%M:%S"
                    ).replace(tzinfo=TZ)
                except ValueError:
                    continue
                if dt < cutoff:
                    continue
                line = raw.rstrip("\r\n")
                if line.endswith("#000"):
                    line = line[:-4].rstrip()
                if dedup.is_cross_file_dup(int(dt.timestamp()), hash(line)):
                    dedup_dropped += 1
                    continue
                fcnt += 1
                fmin = dt if fmin is None or dt < fmin else fmin
                fmax = dt if fmax is None or dt > fmax else fmax
                min_dt = dt if min_dt is None or dt < min_dt else min_dt
                max_dt = dt if max_dt is None or dt > max_dt else max_dt

                tmatch = TAG_RE.search(line)
                tag = tmatch.group(1).lower() if tmatch else "other"
                tag_counts[tag] += 1

                if tag == "dns":
                    dm = DNS_DOM_RE.search(line)
                    dom = dm.group(1).rstrip(".") if dm else ""
                    if dom and DNS_KW_RE.search(dom):
                        dns_hits[dom] += 1
                    continue
                if tag != "nat":
                    continue

                pm = PROTO_RE.search(line)
                sm = REQ_SRC_RE.search(line)
                dm = REQ_DST_RE.search(line)
                rdm = REP_DST_RE.search(line)
                if not (pm and sm and dm):
                    continue
                proto = pm.group(1).lower()
                has_port = proto in _PORTED_PROTOS
                src_ip, src_port = split_ip_port(sm.group(1), expect_port=has_port)
                dst_ip, dst_port = split_ip_port(dm.group(1), expect_port=has_port)
                rep_dst_ip, _ = split_ip_port(rdm.group(1), expect_port=has_port) if rdm else ("", "")
                src_ip = _norm_ip(src_ip)
                dst_ip = _norm_ip(dst_ip)
                rep_dst_ip = _norm_ip(rep_dst_ip)
                if not src_ip or not dst_ip:
                    continue

                src_priv = is_private_or_special(src_ip)
                dst_priv = is_private_or_special(dst_ip)
                if src_priv and not dst_priv:
                    if rep_dst_ip and not is_private_or_special(rep_dst_ip) and ":" not in rep_dst_ip:
                        wan_candidates[rep_dst_ip] += 1
                    if src_ip in router_ips and dst_port == "80":
                        router_check_dsts.add(dst_ip)
                    outbound_dsts.add((proto, dst_ip, dst_port))
                elif ":" in src_ip and not src_priv and not dst_priv and ":" in dst_ip:
                    src_p64 = _ipv6_slash64(src_ip)
                    dst_p64 = _ipv6_slash64(dst_ip)
                    if own_v6:
                        if src_p64 and src_p64 in own_v6:
                            v6_prefixes[src_p64] += 1
                            outbound_dsts.add((proto, dst_ip, dst_port))
                        elif dst_p64 and dst_p64 in own_v6:
                            raw_inbound.append((dt.timestamp(), proto, src_ip, src_port, dst_ip, dst_port))
                        else:
                            outbound_dsts.add((proto, dst_ip, dst_port))
                    else:
                        deferred_v6_pub.append((dt.timestamp(), proto, src_ip, src_port, dst_ip, dst_port, src_p64, dst_p64))
                elif not src_priv and not dst_priv and ":" not in src_ip and ":" not in dst_ip:
                    if src_ip in known_wans or wan_candidates.get(src_ip, 0) > 10:
                        wan_candidates[src_ip] += 1
                        outbound_dsts.add((proto, dst_ip, dst_port))
                    else:
                        raw_inbound.append((dt.timestamp(), proto, src_ip, src_port, dst_ip, dst_port))
                elif not src_priv and dst_priv:
                    raw_inbound.append((dt.timestamp(), proto, src_ip, src_port, dst_ip, dst_port))

        dedup.end_file()
        if fcnt > 0:
            file_spans.append({"file": str(fp), "lines": fcnt, "from": str(fmin), "to": str(fmax)})

    # If live iKuai CLI did not supply own IPv6 /64 prefixes, infer LAN /64 from outbound-like IPv6 traffic
    if deferred_v6_pub:
        inferred_own_v6: set[str] = set()
        v6_out_peers: dict[str, set[str]] = defaultdict(set)
        v6_out_svc: Counter[str] = Counter()
        for _, _, _, src_port, _, dst_port, src_p64, dst_p64 in deferred_v6_pub:
            if not src_p64:
                continue
            if dst_p64 and dst_p64 != src_p64:
                v6_out_peers[src_p64].add(dst_p64)
            if dst_port in ("53", "80", "443", "853", "123", "5228") and src_port.isdigit() and int(src_port) >= 1024:
                v6_out_svc[src_p64] += 1
        for p64, peers in v6_out_peers.items():
            if len(peers) >= 3 or v6_out_svc.get(p64, 0) >= 2:
                inferred_own_v6.add(p64)
        own_v6 |= inferred_own_v6
        for ts_v, proto, src_ip, src_port, dst_ip, dst_port, src_p64, dst_p64 in deferred_v6_pub:
            if own_v6:
                if src_p64 and src_p64 in own_v6:
                    v6_prefixes[src_p64] += 1
                    outbound_dsts.add((proto, dst_ip, dst_port))
                elif dst_p64 and dst_p64 in own_v6:
                    raw_inbound.append((ts_v, proto, src_ip, src_port, dst_ip, dst_port))
                else:
                    outbound_dsts.add((proto, dst_ip, dst_port))
            elif src_port.isdigit() and int(src_port) >= 1024 and dst_port in HIGH_RISK_PORTS and dst_port not in ("53", "80", "443"):
                # Heuristic fallback when no own /64 could be inferred (e.g. sparse log with inbound SSH/RDP probe)
                raw_inbound.append((ts_v, proto, src_ip, src_port, dst_ip, dst_port))
            else:
                if src_p64:
                    v6_prefixes[src_p64] += 1
                outbound_dsts.add((proto, dst_ip, dst_port))

    main_wans = {ip for ip, cnt in wan_candidates.most_common(5) if cnt >= 50} | known_wans
    main_wans = {ip for ip in main_wans if ip and not is_private_or_special(ip)}

    unsolicited = []
    excl: Counter[str] = Counter()
    for ts, proto, src_ip, src_port, dst_ip, dst_port in raw_inbound:
        if src_ip in main_wans:
            excl["self_out"] += 1
            continue
        if src_ip in router_check_dsts and src_port == "80":
            excl["router_check"] += 1
            continue
        if (proto, src_ip, src_port) in outbound_dsts:
            excl["outbound_reply"] += 1
            continue
        if ":" in src_ip and proto == "udp" and src_port == "443" and src_ip.startswith(GOOGLE_V6_PREFIXES):
            excl["google_quic_v6"] += 1
            continue
        if is_private_or_special(dst_ip) or dst_ip in main_wans or (
            ":" in dst_ip and (not own_v6 or _ipv6_slash64(dst_ip) in own_v6)
        ):
            unsolicited.append((ts, proto, src_ip, src_port, dst_ip, dst_port))
        else:
            excl["self_out"] += 1

    p2p_port_set = p2p_ports if p2p_ports is not None else {"6888"}
    dnat_port_set = dnat_ports if dnat_ports is not None else set()
    dnat_hit_stats: dict[str, list] = defaultdict(lambda: [0, Counter()])

    src_ips: Counter[str] = Counter()
    non_p2p_src_ips: Counter[str] = Counter()
    p2p_src_ips: Counter[str] = Counter()
    p2p_total = 0
    src_ports_by_ip: dict[str, Counter[str]] = defaultdict(Counter)
    src_port_to_ips: dict[str, set[str]] = defaultdict(set)
    dst_ports_atk: Counter[str] = Counter()
    protos: Counter[str] = Counter()
    per_min_atk: Counter[str] = Counter()
    per_min_records: dict[str, list[tuple[str, str, str, bool]]] = defaultdict(list)
    bucket_10m_total: Counter[str] = Counter()
    bucket_10m_atk: Counter[str] = Counter()
    bucket_10m_p2p: Counter[str] = Counter()
    bucket_10m_ips: dict[str, set[str]] = defaultdict(set)
    bucket_10m_ports: dict[str, Counter[str]] = defaultdict(Counter)
    slash24_atk: Counter[str] = Counter()
    slash24_ips_atk: dict[str, set[str]] = defaultdict(set)
    port_tiers: Counter[str] = Counter()
    hr_hits: dict[str, list] = defaultdict(lambda: [0, Counter()])
    src_dst_ports_atk: dict[str, set[int]] = defaultdict(set)

    for ts, proto, src_ip, src_port, dst_ip, dst_port in unsolicited:
        is_p2p = dst_port in p2p_port_set
        protos[proto] += 1
        src_ips[src_ip] += 1
        if is_p2p:
            p2p_total += 1
            p2p_src_ips[src_ip] += 1
        else:
            non_p2p_src_ips[src_ip] += 1
            if src_port:
                src_ports_by_ip[src_ip][src_port] += 1
                src_port_to_ips[src_port].add(src_ip)
        if dst_port in dnat_port_set:
            dnat_hit_stats[dst_port][0] += 1
            dnat_hit_stats[dst_port][1][src_ip] += 1
        if dst_port.isdigit() and not is_p2p:
            dp = int(dst_port)
            dst_ports_atk[dst_port] += 1
            src_dst_ports_atk[src_ip].add(dp)
            if dp < 1024:
                port_tiers["<1024"] += 1
            elif dp < 32768:
                port_tiers["1024-32767"] += 1
            else:
                port_tiers[">=32768"] += 1
            if dst_port in HIGH_RISK_PORTS:
                hr_hits[dst_port][0] += 1
                hr_hits[dst_port][1][src_ip] += 1
        dt = datetime.datetime.fromtimestamp(ts, TZ)
        min_key = dt.strftime("%Y-%m-%d %H:%M")
        if not is_p2p:
            per_min_atk[min_key] += 1
        per_min_records[min_key].append((src_ip, dst_port, proto, is_p2p))
        b10_min = (dt.minute // 10) * 10
        b10_key = f"{dt.strftime('%Y-%m-%d %H')}:{b10_min:02d}"
        bucket_10m_total[b10_key] += 1
        if is_p2p:
            bucket_10m_p2p[b10_key] += 1
        else:
            bucket_10m_atk[b10_key] += 1
            bucket_10m_ips[b10_key].add(src_ip)
            if dst_port:
                bucket_10m_ports[b10_key][dst_port] += 1
            if ":" not in src_ip:
                p24 = ".".join(src_ip.split(".")[:3]) + ".0/24"
                slash24_atk[p24] += 1
                slash24_ips_atk[p24].add(src_ip)

    attack_only_total = len(unsolicited) - p2p_total
    multi_hit = [ip for ip, c in non_p2p_src_ips.items() if c >= 2]
    fixed_sp = [ip for ip in multi_hit if len(src_ports_by_ip[ip]) == 1]
    mult16 = [
        ip
        for ip in multi_hit
        if (sps := sorted({int(p) for p in src_ports_by_ip[ip] if p.isdigit()}))
        and len(sps) >= 2
        and all((sps[i + 1] - sps[i]) % 16 == 0 for i in range(len(sps) - 1))
    ]
    shared_sp = sorted(
        ((sp, len(ips)) for sp, ips in src_port_to_ips.items() if len(ips) >= 3),
        key=lambda x: -x[1],
    )
    peak_min, peak_cnt = per_min_atk.most_common(1)[0] if per_min_atk else ("", 0)
    span_mins = max(1.0, (max_dt - min_dt).total_seconds() / 60.0) if (min_dt and max_dt) else 1.0

    # Continuous 10-minute timeline (J-01)
    timeline_10m: list[dict] = []
    peak_b10_key = ""
    if peak_min:
        pm_dt = datetime.datetime.strptime(peak_min, "%Y-%m-%d %H:%M").replace(tzinfo=TZ)
        peak_b10_key = f"{pm_dt.strftime('%Y-%m-%d %H')}:{(pm_dt.minute // 10) * 10:02d}"
    tl_start_dt = cutoff.replace(minute=(cutoff.minute // 10) * 10, second=0, microsecond=0)
    tl_end_ref = window_end or max_dt or cutoff
    tl_end_dt = tl_end_ref.replace(minute=(tl_end_ref.minute // 10) * 10, second=0, microsecond=0)
    cur_dt = tl_start_dt
    while cur_dt <= tl_end_dt:
        bk = cur_dt.strftime("%Y-%m-%d %H:%M")
        tp = bucket_10m_ports[bk].most_common(1)[0][0] if bucket_10m_ports.get(bk) else ""
        timeline_10m.append({
            "bucket": bk,
            "total": int(bucket_10m_total.get(bk, 0)),
            "attack_count": int(bucket_10m_atk.get(bk, 0)),
            "p2p_count": int(bucket_10m_p2p.get(bk, 0)),
            "uniq_ips": len(bucket_10m_ips.get(bk) or ()),
            "top_port": tp,
            "is_peak_bucket": bk == peak_b10_key,
        })
        cur_dt += datetime.timedelta(minutes=10)

    # Peak context (±1 minute window around attack-only peak_min) (J-01)
    peak_context: dict = {}
    if peak_min:
        pm_dt = datetime.datetime.strptime(peak_min, "%Y-%m-%d %H:%M").replace(tzinfo=TZ)
        w_keys = [
            (pm_dt + datetime.timedelta(minutes=delta)).strftime("%Y-%m-%d %H:%M")
            for delta in (-1, 0, 1)
        ]
        pc_srcs: Counter[str] = Counter()
        pc_ports: Counter[str] = Counter()
        pc_protos: Counter[str] = Counter()
        pc_atk = 0
        pc_p2p = 0
        for wk in w_keys:
            for sip, dport, pr, is_p2p_r in per_min_records.get(wk, ()):
                if is_p2p_r:
                    pc_p2p += 1
                    continue
                pc_atk += 1
                pc_srcs[sip] += 1
                if dport:
                    pc_ports[dport] += 1
                pc_protos[pr] += 1
        peak_context = {
            "minute": peak_min,
            "window": f"{w_keys[0]} ~ {w_keys[-1]}",
            "count": pc_atk,
            "attack_count": pc_atk,
            "p2p_count": pc_p2p,
            "total_with_p2p": pc_atk + pc_p2p,
            "top_srcs_raw": pc_srcs.most_common(5),
            "top_dst_ports": pc_ports.most_common(5),
            "protos": dict(pc_protos),
        }

    sorted_spans = sorted(file_spans, key=lambda x: x["from"])
    gaps = build_gaps_with_edges(
        sorted_spans,
        cutoff,
        window_end or now_dt(),
        sync_cron=sync_cron,
        sync_source=sync_source,
        sync_grace_mins=sync_grace_mins,
        last_sync_info=last_sync_info,
    )

    return {
        "span": [str(min_dt), str(max_dt)],
        "file_spans": sorted_spans,
        "gaps": gaps,
        "dedup_dropped": dedup_dropped,
        "tag_counts": dict(tag_counts.most_common()),
        "detected_wan_ipv4": sorted(main_wans),
        "wan_candidates": wan_candidates.most_common(5),
        "ipv6_prefixes": v6_prefixes.most_common(5),
        "excluded": dict(excl),
        "unsolicited_total": len(unsolicited),
        "attack_only_total": attack_only_total,
        "p2p_bt_summary": {
            "ports": sorted(p2p_port_set),
            "dnat_matched": p2p_dnat_matched,
            "total_conns": p2p_total,
            "unique_src_ips": len(p2p_src_ips),
            "top_srcs": p2p_src_ips.most_common(5),
        },
        "dnat_hit_stats": {
            p: {"window_hits": v[0], "top_srcs": v[1].most_common(5)}
            for p, v in dnat_hit_stats.items()
        },
        "timeline_10m": timeline_10m,
        "peak_context": peak_context,
        "unique_src_ips": len(non_p2p_src_ips),
        "unique_src_ips_all": len(src_ips),
        "protos": dict(protos),
        "avg_per_min": round(attack_only_total / span_mins, 2),
        "peak_min": [peak_min, peak_cnt],
        "port_tiers": dict(port_tiers),
        "top25_dst_ports": dst_ports_atk.most_common(25),
        "high_risk_ports": {
            p: {"count": v[0], "top_srcs": v[1].most_common(3)}
            for p, v in sorted(hr_hits.items(), key=lambda x: -x[1][0])
        },
        "top20_src_ips": [
            {
                "ip": ip,
                "count": c,
                "sample_ports": sorted(src_dst_ports_atk[ip])[:6],
                "uniq_dst_ports": len(src_dst_ports_atk[ip]),
                "uniq_src_ports": len(src_ports_by_ip[ip]),
            }
            for ip, c in non_p2p_src_ips.most_common(20)
        ],
        "top_ips_for_asn": [(ip, c) for ip, c in non_p2p_src_ips.most_common(500) if not is_private_or_special(ip)],
        "all_src_ipv4_counts": {ip: c for ip, c in src_ips.items() if ":" not in ip and not is_private_or_special(ip)},
        "non_p2p_src_ipv4_counts": {ip: c for ip, c in non_p2p_src_ips.items() if ":" not in ip and not is_private_or_special(ip)},
        "non_p2p_src_all_counts": {ip: c for ip, c in non_p2p_src_ips.items() if not is_private_or_special(ip)},
        "top15_slash24": [
            {
                "cidr": p,
                "count": c,
                "uniq_ips": len(slash24_ips_atk[p]),
                "sample_ip": max(slash24_ips_atk[p], key=lambda ip: (non_p2p_src_ips[ip], ip)),
            }
            for p, c in slash24_atk.most_common(15)
        ],
        "fingerprints": {
            "multi_hit_ips": len(multi_hit),
            "fixed_src_port_ips": len(fixed_sp),
            "mult16_spacing_ips": len(mult16),
            "shared_src_ports_top10": shared_sp[:10],
        },
        "dns_keyword_hits": [
            {
                "domain": d,
                "count": c,
                "false_positive": bool(d.lower().rstrip(".").endswith("pool.ntp.org")),
                **({"note": note} if (note := annotate_dns_domain(d)) else {}),
            }
            for d, c in dns_hits.most_common(20)
        ],
    }


def run_attack_mode(
    args: argparse.Namespace,
    intel_db: OfflineIntelDB,
    *,
    reports_dir: Path = DEFAULT_REPORTS_DIR,
    exclude_prev_path: Path | None = None,
) -> dict:
    t0 = time.monotonic()
    top_asn = args.top_asn if args.top_asn is not None else 200
    use_cache = not args.no_cache
    window_end = now_dt()
    cutoff = window_end - datetime.timedelta(hours=args.hours)
    LOG.info("開始執行攻擊稽核", msgid="START", sd={"mode": "attack", "hours": args.hours, "cache": use_cache})
    ikuai = run_ikuai_attack_snapshot()
    known_wans = extract_known_wans(ikuai.get("interfaces"))
    router_local_ips = extract_router_local_ips(ikuai.get("interfaces"))
    own_v6_prefixes = extract_own_v6_prefixes(ikuai.get("interfaces"), ikuai.get("clients_ip6"))
    p2p_ports, p2p_dnat_matched = extract_p2p_dnat_ports(ikuai.get("dnat"))
    dnat_rows = (ikuai.get("dnat") or {}).get("data") if isinstance(ikuai.get("dnat"), dict) else []
    dnat_ports: set[str] = set()
    if isinstance(dnat_rows, list):
        for r in dnat_rows:
            if isinstance(r, dict) and str(r.get("enabled") or "").lower() in ("yes", "1", "true"):
                for tok in re.split(r"[,;\s]+", str(r.get("wan_port") or "").strip()):
                    if tok.isdigit():
                        dnat_ports.add(tok)

    sync_cron, sync_source = detect_syslog_sync_cron(getattr(args, "sync_cron", None), args.pihole_env)
    sync_grace_mins = int(getattr(args, "sync_grace_mins", DEFAULT_SYNC_GRACE_MINS))
    last_sync_info = read_last_sync_log()
    files = discover_ikuai_logs(args.syslog_dir, cutoff=cutoff)
    LOG.info(f"掃描 iKuai 日誌檔共 {len(files)} 個", msgid="SYSLOG_SCAN", sd={"files": len(files)})
    syslog_res = analyze_syslog_attack(
        files,
        cutoff,
        known_wans,
        window_end=window_end,
        p2p_ports=p2p_ports,
        p2p_dnat_matched=p2p_dnat_matched,
        dnat_ports=dnat_ports,
        own_v6_prefixes=own_v6_prefixes,
        router_local_ips=router_local_ips,
        sync_cron=sync_cron,
        sync_source=sync_source,
        sync_grace_mins=sync_grace_mins,
        last_sync_info=last_sync_info,
    )
    local_res = scan_local_logs(args.syslog_dir, window_start=cutoff, window_end=window_end)
    pihole_res = scan_pihole_keywords(args.hours, args.pihole_env)
    if pihole_res.get("skipped"):
        LOG.warning(f"已略過 Pi-hole 掃描：{pihole_res.get('reason', '')}", msgid="PIHOLE_SKIP")
    else:
        LOG.info("已完成 Pi-hole 關鍵字掃描", msgid="PIHOLE_OK")

    # Attach DNAT window hit stats to each enabled rule (J-11)
    dnat_hit_stats = syslog_res.pop("dnat_hit_stats", {}) or {}
    if isinstance(dnat_rows, list):
        for r in dnat_rows:
            if not isinstance(r, dict):
                continue
            w_hits = 0
            src_agg: Counter[str] = Counter()
            for tok in re.split(r"[,;\s]+", str(r.get("wan_port") or "").strip()):
                st = dnat_hit_stats.get(tok)
                if st:
                    w_hits += int(st.get("window_hits") or 0)
                    for sip, scnt in st.get("top_srcs") or []:
                        src_agg[sip] += scnt
            r["window_hits"] = w_hits
            r["top_srcs"] = src_agg.most_common(5)

    all_src_ipv4: dict[str, int] = syslog_res.pop("all_src_ipv4_counts", None) or {}
    non_p2p_ipv4: dict[str, int] = syslog_res.pop("non_p2p_src_ipv4_counts", None) or {}
    non_p2p_all: dict[str, int] = syslog_res.pop("non_p2p_src_all_counts", None) or {}
    top_ips_for_asn: list[tuple[str, int]] = syslog_res.pop("top_ips_for_asn", None) or []

    # Threat intelligence: IPsum (full zero-quota match) + Scamalytics (top targeted enrichment)
    min_lv = max(1, int(args.ipsum_min_level))
    ipsum_meta: dict = {"skipped": True, "min_level": min_lv}
    ipsum_scores: dict[str, int] = {}
    if not args.no_ipsum:
        full_ipsum, sync_meta = load_ipsum_map(args.ipsum_file)
        if not sync_meta.get("skipped"):
            ipsum_scores = {ip: full_ipsum[ip] for ip in all_src_ipv4 if ip in full_ipsum}
            high_ips = {ip: sc for ip, sc in ipsum_scores.items() if sc >= min_lv and ip in non_p2p_ipv4}
            extreme_ips = {ip: sc for ip, sc in ipsum_scores.items() if sc >= 5 and ip in non_p2p_ipv4}
            high_conns = sum(non_p2p_ipv4.get(ip, 0) for ip in high_ips)
            total_atk_v = max(1, int(syslog_res["attack_only_total"] or 0))
            unlisted_high_freq = [
                {"ip": ip, "count": cnt}
                for ip, cnt in sorted(non_p2p_ipv4.items(), key=lambda kv: -kv[1])
                if ip not in ipsum_scores and cnt >= 5
            ][:15]
            ipsum_meta = {
                **sync_meta,
                "min_level": min_lv,
                "checked_ips": len(non_p2p_ipv4),
                "matched_ips": sum(1 for ip in non_p2p_ipv4 if ip in ipsum_scores),
                "high_conf_ips": len(high_ips),
                "high_conf_conns": high_conns,
                "high_conf_pct": round(high_conns / total_atk_v * 100, 2) if syslog_res["attack_only_total"] else 0.0,
                "extreme_ips": len(extreme_ips),
                "unlisted_high_freq": unlisted_high_freq,
            }
        else:
            ipsum_meta = {**sync_meta, "min_level": min_lv}

    # Full offline MMDB GeoIP/ASN lookup across ALL non-P2P external IPs (IPv4 + IPv6) + top/sample/peak IPs
    asn_res: dict = {"skipped": True}
    asn_cache_meta: dict = {"cache_hits": 0, "api_queried": 0, "cache_enabled": use_cache}
    geo_map: dict[str, dict] = {}
    if not args.no_asn:
        top_slice = top_ips_for_asn[:top_asn]
        rep_ips = [r["sample_ip"] for r in syslog_res["top15_slash24"]]
        peak_raw_srcs = ((syslog_res.get("peak_context") or {}).get("top_srcs_raw") or [])
        mmdb_pool = (
            list(non_p2p_all.keys())
            + [x[0] for x in top_slice]
            + [x["ip"] for x in syslog_res["top20_src_ips"]]
            + rep_ips
            + [x[0] for x in peak_raw_srcs]
        )
        geo_map, asn_cache_meta = lookup_asns_offline(
            intel_db,
            mmdb_pool,
            exclude_ips=set(syslog_res["detected_wan_ipv4"]),
        )
        # Enrich peak_context.top_srcs with offline MMDB metadata (J-01)
        pc = syslog_res.get("peak_context")
        if isinstance(pc, dict):
            raw_srcs = pc.pop("top_srcs_raw", [])
            pc["top_srcs"] = [
                {
                    "ip": sip,
                    "count": scnt,
                    "org": (geo_map.get(sip) or {}).get("org") or (geo_map.get(sip) or {}).get("as") or "",
                    "country_code": (geo_map.get(sip) or {}).get("countryCode") or "",
                    "country_zh": (geo_map.get(sip) or {}).get("country_zh") or "",
                }
                for sip, scnt in raw_srcs
            ]

        by_cc: Counter[str] = Counter()
        by_cc_ips: dict[str, set[str]] = defaultdict(set)
        by_cc_hconf: dict[str, set[str]] = defaultdict(set)
        by_cc_orgs: dict[str, Counter[str]] = defaultdict(Counter)
        covered = 0
        for ip, cnt in non_p2p_all.items():
            info = geo_map.get(ip)
            if not info:
                continue
            cc = info.get("countryCode") or ""
            if not cc:
                continue
            by_cc[cc] += cnt
            by_cc_ips[cc].add(ip)
            if ipsum_scores.get(ip, 0) >= min_lv:
                by_cc_hconf[cc].add(ip)
            org_name = (info.get("org") or info.get("as") or "").strip()
            if org_name and org_name.lower() not in ("new", "unknown"):
                by_cc_orgs[cc][org_name] += cnt
            covered += cnt

        total_atk = syslog_res["attack_only_total"]
        country_share = [
            {
                "country_code": cc,
                "country_zh": get_country_zh(cc),
                "count": cnt,
                "uniq_ips": len(by_cc_ips[cc]),
                "high_conf_ips": len(by_cc_hconf[cc]),
                "top_org": by_cc_orgs[cc].most_common(1)[0][0] if by_cc_orgs.get(cc) else "",
                "pct_of_sampled": round(cnt / covered * 100, 2) if covered else 0.0,
                "pct_of_total": round(cnt / total_atk * 100, 2) if total_atk else 0.0,
            }
            for cc, cnt in by_cc.most_common(40)
        ]
        org_links: dict[str, set[tuple[str, str]]] = defaultdict(set)
        for ip, _ in top_slice:
            info = geo_map.get(ip)
            if not info:
                continue
            org = (info.get("org") or "").strip()
            if org and org.lower() not in ("new", "unknown"):
                org_links[org].add((info.get("country_zh", ""), info.get("as", "")))
        cross_org = {
            org: sorted(list(v))
            for org, v in org_links.items()
            if len({c for c, _ in v}) >= 2 or len({a for _, a in v}) >= 2
        }
        asn_res = {
            "skipped": False,
            "sampled_ips": len(non_p2p_all),
            "covered_connections": covered,
            "coverage_pct": round(covered / total_atk * 100, 2) if total_atk else 0.0,
            "target_geo": {
                "country_code": os.environ.get("TARGET_COUNTRY_CODE", "").strip() or "TW",
                "country_zh": os.environ.get("TARGET_COUNTRY_NAME", "").strip() or "台灣",
                "city": os.environ.get("TARGET_CITY", "").strip() or "Taipei",
                "lat": float(os.environ.get("TARGET_LAT", "").strip() or "25.03"),
                "lon": float(os.environ.get("TARGET_LON", "").strip() or "121.56"),
            },
            "country_share": country_share,
            "cross_country_or_asn_orgs": cross_org,
            "cache": asn_cache_meta,
        }
    else:
        pc = syslog_res.get("peak_context")
        if isinstance(pc, dict):
            raw_srcs = pc.pop("top_srcs_raw", [])
            pc["top_srcs"] = [{"ip": sip, "count": scnt, "org": "", "country_code": "", "country_zh": ""} for sip, scnt in raw_srcs]

    scam_meta: dict = {"skipped": True}
    scam_map: dict[str, dict] = {}
    if not args.no_scamalytics and args.scamalytics_top > 0:
        wan_set = set(syslog_res["detected_wan_ipv4"])
        candidates: list[str] = []
        seen_c: set[str] = set()
        # Priority 1: top20_src_ips (skip known passive scanners)
        for item in syslog_res["top20_src_ips"]:
            ip = item["ip"]
            g = geo_map.get(ip) or {}
            if ip in seen_c or ip in wan_set or ":" in ip or is_known_scanner_org(g.get("org"), g.get("as")):
                continue
            seen_c.add(ip)
            candidates.append(ip)
        # Priority 2: highest-volume IPsum >= min_level hits
        for ip, _ in sorted(
            ((ip, non_p2p_ipv4.get(ip, 0)) for ip, sc in ipsum_scores.items() if sc >= min_lv and ip in non_p2p_ipv4),
            key=lambda kv: -kv[1],
        ):
            g = geo_map.get(ip) or {}
            if ip in seen_c or ip in wan_set or ":" in ip or is_known_scanner_org(g.get("org"), g.get("as")):
                continue
            seen_c.add(ip)
            candidates.append(ip)
            if len(candidates) >= args.scamalytics_top:
                break
        candidates = candidates[:args.scamalytics_top]
        scam_map, scam_meta = lookup_scamalytics_cached(
            candidates,
            env_path=args.pihole_env,
            cache_path=args.scam_cache,
            exclude_ips=wan_set,
            ttl_days=args.risk_ttl_days,
            use_cache=use_cache,
        )

    for item in syslog_res["top20_src_ips"]:
        ip = item["ip"]
        if is_private_or_special(ip):
            continue
        pinfo = intel_db.lookup_proxy(ip)
        if pinfo:
            if ip in scam_map:
                for fk in ("is_vpn", "is_proxy", "is_tor", "is_datacenter"):
                    scam_map[ip][fk] = bool(scam_map[ip].get(fk) or pinfo.get(fk))
            else:
                scam_map[ip] = {"status": "not_queried", "score": None, "risk": None, **pinfo}
    high_risk_ips = [ip for ip, d in scam_map.items() if (d.get("score") or 0) >= 60]
    anon_counts = {
        "vpn": sum(1 for d in scam_map.values() if d.get("is_vpn")),
        "proxy": sum(1 for d in scam_map.values() if d.get("is_proxy")),
        "tor": sum(1 for d in scam_map.values() if d.get("is_tor")),
        "datacenter": sum(1 for d in scam_map.values() if d.get("is_datacenter")),
    }
    if not scam_meta.get("skipped"):
        scam_meta["high_risk_count"] = len(high_risk_ips)
        scam_meta["anonymizer_counts"] = anon_counts

    # Recommended blocklist (exclude known scanner platforms, P2P-only peers & WAN IPs) (J-04, J-08)
    rec_ips_scored: list[tuple[float, dict]] = []
    block_pool = set(ip for ip, sc in ipsum_scores.items() if sc >= min_lv and ip in non_p2p_ipv4) | set(high_risk_ips)
    # Ensure all block_pool candidates have offline MMDB metadata before scanner exclusion
    missing_block_geo = [ip for ip in block_pool if ip not in geo_map]
    if missing_block_geo and not args.no_asn:
        extra_geo, _ = lookup_asns_offline(intel_db, missing_block_geo, exclude_ips=set(syslog_res["detected_wan_ipv4"]))
        geo_map.update(extra_geo)

    for ip in block_pool:
        g = geo_map.get(ip) or {}
        if is_known_scanner_org(g.get("org"), g.get("as")):
            continue
        cnt = non_p2p_ipv4.get(ip, all_src_ipv4.get(ip, 0))
        isc = ipsum_scores.get(ip, 0)
        sd = scam_map.get(ip) or {}
        ssc = sd.get("score")
        weight = 1.0 + (0.6 if isc >= 5 else 0.3 if isc >= min_lv else 0.0) + (0.6 if (ssc or 0) >= 75 else 0.3 if (ssc or 0) >= 60 else 0.0)
        entry: dict = {
            "ip": ip,
            "count": cnt,
            "ipsum_score": isc,
            "scamalytics_score": ssc,
            "risk": sd.get("risk") or None,
            "org": g.get("org") or g.get("as") or "",
            "country_zh": g.get("country_zh") or "",
        }
        if g.get("單位名稱"):
            entry["單位名稱"] = g["單位名稱"]
            entry["ID"] = g.get("ID", "")
        if g.get("Netname"):
            entry["Netname"] = g["Netname"]
            entry["ASN單位"] = g.get("ASN單位", "")
        rec_ips_scored.append((cnt * weight, entry))
    rec_ips_scored.sort(key=lambda x: (-x[0], -x[1]["count"]))
    rec_cidrs: list[str] = []
    for s24 in syslog_res["top15_slash24"]:
        g = geo_map.get(s24["sample_ip"]) or {}
        if not is_known_scanner_org(g.get("org"), g.get("as")):
            sc_s = ipsum_scores.get(s24["sample_ip"], 0)
            if sc_s >= min_lv or s24["count"] >= 200:
                rec_cidrs.append(s24["cidr"])

    # Keep only scores for top20, /24 samples, and recommended blocklist in JSON
    export_ipsum_scores = {
        ip: ipsum_scores[ip]
        for ip in (
            {x["ip"] for x in syslog_res["top20_src_ips"]}
            | {x["sample_ip"] for x in syslog_res["top15_slash24"]}
            | {x[1]["ip"] for x in rec_ips_scored[:30]}
        )
        if ip in ipsum_scores
    }
    threat_intel = {
        "ipsum": {**ipsum_meta, "scores": export_ipsum_scores},
        "scamalytics": {**scam_meta, "map": scam_map},
        "recommended_blocklist": {
            "ips": [x[1] for x in rec_ips_scored[:25]],
            "cidrs": rec_cidrs[:10],
        },
    }

    # P2: delta_vs_prev & index_summary
    prev = load_prev_report("attack", reports_dir=reports_dir, exclude_path=exclude_prev_path)
    delta_vs_prev: dict | None = None
    if prev:
        prev_sl = prev.get("syslog") or {}
        prev_total = int(prev_sl.get("unsolicited_total") or 0)
        cur_total = int(syslog_res["unsolicited_total"])
        prev_atk = int(prev_sl.get("attack_only_total") if prev_sl.get("attack_only_total") is not None else prev_total)
        cur_atk = int(syslog_res["attack_only_total"])
        prev_cidrs = {x.get("cidr") for x in (prev_sl.get("top15_slash24") or []) if x.get("cidr")}
        cur_cidrs = {x.get("cidr") for x in syslog_res["top15_slash24"] if x.get("cidr")}
        delta_vs_prev = {
            "prev_generated_at": prev.get("generated_at"),
            "total_delta": cur_total - prev_total,
            "total_delta_pct": round((cur_total - prev_total) / prev_total * 100, 1) if prev_total else None,
            "attack_only_delta": cur_atk - prev_atk,
            "attack_only_delta_pct": round((cur_atk - prev_atk) / prev_atk * 100, 1) if prev_atk else None,
            "new_top_cidrs": sorted(cur_cidrs - prev_cidrs),
        }

    in_win_alerts = int(((local_res.get("dedup_summary") or {}).get("in_window_alerts") or 0))
    alert_gaps = [g for g in syslog_res["gaps"] if g.get("status") != "pending_sync"]
    pending_gaps = [g for g in syslog_res["gaps"] if g.get("status") == "pending_sync"]
    gap_cnt = len(alert_gaps)
    red_count = (1 if len(high_risk_ips) > 0 else 0) + (1 if in_win_alerts > 0 else 0)
    yellow_count = (1 if gap_cnt > 0 else 0) + (1 if ipsum_meta.get("extreme_ips", 0) > 0 else 0)
    light = "red" if red_count > 0 else ("yellow" if yellow_count > 0 else "green")
    index_summary = {
        "traffic_light": light,
        "red_count": red_count,
        "yellow_count": yellow_count,
        "headline": f"攻擊探測 {syslog_res['attack_only_total']:,} 次｜威脅等級≥{min_lv} {ipsum_meta.get('high_conf_ips', 0)} IP｜Scamalytics 高風險 {len(high_risk_ips)} IP｜缺口 {gap_cnt}",
    }

    dur_ms = int((time.monotonic() - t0) * 1000)
    LOG.notice(
        f"攻擊稽核完成（耗時 {dur_ms / 1000:.1f}s，總探測 {syslog_res['unsolicited_total']}，威脅等級≥{min_lv} {ipsum_meta.get('high_conf_ips', 0)} IP，Scamalytics 高風險 {len(high_risk_ips)} IP）",
        msgid="DONE",
        sd={"mode": "attack", "dur_ms": dur_ms, "gaps": gap_cnt, "pending_gaps": len(pending_gaps)},
    )

    return {
        "mode": "attack",
        "generated_at": window_end.isoformat(),
        "hours": args.hours,
        "index_summary": index_summary,
        "delta_vs_prev": delta_vs_prev,
        "ikuai_cli": ikuai,
        "syslog": syslog_res,
        "local_logs": local_res,
        "pihole": pihole_res,
        "asn": asn_res,
        "threat_intel": threat_intel,
        "top20_geo": (
            {x["ip"]: geo_map.get(x["ip"]) for x in syslog_res["top20_src_ips"]}
            if not args.no_asn
            else {}
        ),
        "top15_slash24_geo": (
            {x["cidr"]: geo_map.get(x["sample_ip"]) for x in syslog_res["top15_slash24"]}
            if not args.no_asn
            else {}
        ),
    }


# ---------------------------------------------------------------------------
# Mode: group (from group-threat-audit / audit_group.py)
# ---------------------------------------------------------------------------

def list_ikuai_groups() -> list[str]:
    """Return all non-empty IP group names configured on iKuai."""
    groups = run_ikuai_json(["objects", "ip", "list", "--page", "1", "--page-size", "100", "--format", "json"])
    if "error" in groups:
        raise RuntimeError(f"Failed to query IP groups: {groups['error']}")
    names: list[str] = []
    seen: set[str] = set()
    for g in groups.get("ip_data", []):
        name = str(g.get("group_name") or "").strip()
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        names.append(name)
    return names


def build_inventory(group_name: str) -> tuple[list[dict], dict[str, str], dict]:
    all_ip_groups: list[dict] = []
    for page in range(1, 21):
        groups = run_ikuai_json(
            ["objects", "ip", "list", "--page", str(page), "--page-size", "100", "--format", "json"]
        )
        if "error" in groups:
            if page == 1:
                raise RuntimeError(f"Failed to query IP groups: {groups['error']}")
            break
        batch = groups.get("ip_data") or []
        all_ip_groups.extend(batch)
        if len(batch) < 100:
            break

    dhcp_resp = run_ikuai_json(["network", "dhcp", "static", "list", "--format", "json"])
    dhcp = dhcp_resp.get("static_data") or []

    # Live calls — NEVER cached
    online = run_ikuai_json(["monitor", "clients-online", "--format", "json"]).get("data") or []
    offline = run_ikuai_json(["monitor", "clients-offline", "--format", "json"]).get("offline_data") or []
    ip6 = run_ikuai_json(["monitor", "clients-ip6-online", "--format", "json"]).get("data") or []

    target_ips: list[str] = []
    for g in all_ip_groups:
        if str(g.get("group_name") or "").strip().lower() == group_name.strip().lower():
            for item in g.get("group_value", []):
                ip = _norm_ip(str(item.get("ip") or ""))
                if ip and ip not in target_ips:
                    target_ips.append(ip)
    if not target_ips:
        raise RuntimeError(f"Group '{group_name}' not found or has no IPs")

    inventory: list[dict] = []
    ip_to_owner: dict[str, str] = {}
    for ip in target_ips:
        ip_to_owner[ip] = ip
        rec: dict = {"ip": ip, "online": None, "offline": [], "dhcp": None, "ipv6": []}

        def _unq(val: object) -> object:
            if isinstance(val, str) and "%" in val and re.search(r"%[0-9A-Fa-f]{2}", val):
                return urllib.parse.unquote(val)
            return val

        for r in dhcp:
            if _norm_ip(str(r.get("ip_addr") or "")) == ip:
                rec["dhcp"] = {
                    k: (_unq(r.get(k)) if k in ("hostname", "termname", "comment") else r.get(k))
                    for k in ("mac", "hostname", "termname", "comment", "enabled", "tagname")
                }
        for r in online:
            if _norm_ip(str(r.get("ip_addr") or "")) == ip:
                rec["online"] = {
                    "mac": r.get("mac"),
                    "hostname": _unq(r.get("hostname")),
                    "termname": _unq(r.get("termname")),
                    "client_vendor": r.get("client_vendor"),
                    "ssid": _unq(r.get("ssid")),
                    "apname": _unq(r.get("apname")),
                    "signal": r.get("signal"),
                    "frequencies": r.get("frequencies"),
                    "uptime": fmt_ts(r.get("uptime")),
                    "connect_num": r.get("connect_num"),
                    "total_up": r.get("total_up"),
                    "total_down": r.get("total_down"),
                }
        mac = ((rec["online"] or rec["dhcp"] or {}).get("mac") or "").lower()
        for r in offline:
            if _norm_ip(str(r.get("ip_addr") or "")) == ip or (mac and (r.get("mac") or "").lower() == mac):
                rec["offline"].append({
                    "ip_addr": r.get("ip_addr"),
                    "mac": r.get("mac"),
                    "hostname": _unq(r.get("hostname")),
                    "termname": _unq(r.get("termname")),
                    "logout_time": fmt_ts(r.get("logout_time")),
                })
        for r in ip6:
            if mac and (r.get("mac") or "").lower() == mac:
                raw_v6 = str(r.get("ip_addr") or "").strip()
                v6ip = _norm_ip(raw_v6)
                if v6ip:
                    ip_to_owner[v6ip] = ip
                    if raw_v6.lower() != v6ip:
                        ip_to_owner[raw_v6.lower()] = ip
                    rec["ipv6"].append({
                        "ip_addr": v6ip,
                        "link_addr": r.get("link_addr"),
                        "uptime": fmt_ts(r.get("uptime")),
                        "connect_num": r.get("connect_num"),
                        "total_up": r.get("total_up"),
                        "total_down": r.get("total_down"),
                    })
        inventory.append(rec)

    static_meta = {
        "ttl_mins": 0,
        "cache_enabled": False,
        "hits": 0,
        "objects_ip_list_cached": False,
        "dhcp_static_list_cached": False,
    }
    return inventory, ip_to_owner, static_meta


def collect_ikuai_protocols(inventory: list[dict]) -> dict:
    per_ip: dict = {}
    cat_raw: Counter[str] = Counter()
    cat_excl: Counter[str] = Counter()
    anomalies: list[dict] = []

    def _fetch_device_cli(ip: str, mac: str) -> tuple[dict, dict, dict]:
        cp = run_ikuai_json(["monitor", "client-protocols", "--ip", ip, "--mac", mac, "--format", "json"])
        hist = run_ikuai_json(["monitor", "client-protocols-history", "--ip", ip, "--mac", mac, "--format", "json"])
        apps = run_ikuai_json(["monitor", "client-app-protocols", "--ip", ip, "--mac", mac, "--format", "json"])
        return cp, hist, apps

    fetch_targets: list[tuple[str, str]] = []
    for rec in inventory:
        ip = rec["ip"]
        mac = ((rec.get("online") or {}).get("mac") or (rec.get("dhcp") or {}).get("mac") or "").lower()
        if not mac:
            per_ip[ip] = {"skipped": True, "reason": "unknown_mac"}
        else:
            fetch_targets.append((ip, mac))

    fetched: dict[str, tuple[str, dict, dict, dict]] = {}
    if fetch_targets:
        workers = min(4, len(fetch_targets))
        if workers <= 1:
            ip, mac = fetch_targets[0]
            cp, hist, apps = _fetch_device_cli(ip, mac)
            fetched[ip] = (mac, cp, hist, apps)
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                fut_map = {pool.submit(_fetch_device_cli, ip, mac): (ip, mac) for ip, mac in fetch_targets}
                for fut in as_completed(fut_map):
                    ip, mac = fut_map[fut]
                    try:
                        cp, hist, apps = fut.result()
                    except Exception as exc:
                        err = {"error": str(exc)}
                        cp, hist, apps = err, err, err
                    fetched[ip] = (mac, cp, hist, apps)

    for ip, _ in fetch_targets:
        mac, cp, hist, apps = fetched[ip]

        cp_rows = cp.get("data", []) if isinstance(cp, dict) else []
        app_rows = apps.get("data", []) if isinstance(apps, dict) else []
        hist_rows = hist.get("data", []) if isinstance(hist, dict) else []

        by_hr: Counter[str] = Counter()
        by_hr_proto: dict[str, Counter[str]] = defaultdict(Counter)
        ts_vals: list[int] = []
        for r in hist_rows:
            val = int(r.get("download") or 0) + int(r.get("upload") or 0)
            ts = int(r.get("timestamp") or 0)
            if ts:
                ts_vals.append(ts)
            if val > 0 and ts:
                hr = datetime.datetime.fromtimestamp(ts, TZ).strftime("%Y-%m-%d %H:00")
                by_hr[hr] += val
                by_hr_proto[hr][str(r.get("proto_name") or "未知")] += val
        hist_rate_sum = sum(by_hr.values())

        top_app_bytes = max((int(r.get("total") or 0) for r in app_rows), default=0)
        flagged_cats: set[str] = set()
        for r in cp_rows:
            cat = str(r.get("proto_name") or "未知")
            val = int(r.get("total") or 0)
            cat_raw[cat] += val
            if val > 50 * 1024**3 and top_app_bytes < val * 0.10:
                flagged_cats.add(cat)
                anomalies.append({
                    "ip": ip,
                    "category": cat,
                    "category_bytes": val,
                    "max_app_bytes": top_app_bytes,
                    "history_rate_sum_24h": hist_rate_sum,
                    "note": "suspected iKuai cumulative counter anomaly (category >> returned apps)",
                })
            else:
                cat_excl[cat] += val

        per_ip[ip] = {
            "mac": mac,
            "protocols": sorted(cp_rows, key=lambda x: -(int(x.get("total") or 0))),
            "protocols_total_bytes": sum(int(x.get("total") or 0) for x in cp_rows),
            "flagged_categories": sorted(flagged_cats),
            "history_span": [fmt_ts(min(ts_vals)), fmt_ts(max(ts_vals))] if ts_vals else None,
            "history_sample_rows": len(hist_rows),
            "history_by_hour": [
                {"hour": hr, "rate_sum": tot, "top_protos": dict(by_hr_proto[hr].most_common(3))}
                for hr, tot in sorted(by_hr.items())
            ],
            "apps_top20": sorted(app_rows, key=lambda x: -(int(x.get("total") or 0)))[:20],
            "active_apps": [r for r in app_rows if int(r.get("conn_cnt") or 0) > 0],
            "notes": {
                "history": "分段可能重複計入跨時段長連線，僅適合看趨勢，不可直接相加",
                "apps": "client-app-protocols 無時間篩選功能，為設備累計值",
            },
        }

    raw_sum = sum(cat_raw.values())
    excl_sum = sum(cat_excl.values())
    return {
        "totals_raw": [
            {"category": k, "bytes": v, "pct": round(v / raw_sum * 100, 2) if raw_sum else 0.0}
            for k, v in cat_raw.most_common()
        ],
        "totals_excl_anomalies": [
            {"category": k, "bytes": v, "pct": round(v / excl_sum * 100, 2) if excl_sum else 0.0}
            for k, v in cat_excl.most_common()
        ],
        "protocol_anomalies": anomalies,
        "per_ip": per_ip,
    }


def query_pihole_group(hours: int, ip_to_owner: dict[str, str], env_path: Path) -> dict:
    api_url, api_token, meta = load_pihole_config(env_path)
    if not api_url or not api_token:
        return {"skipped": True, "reason": "Pi-hole credentials missing", "config_source": meta}

    def call(path: str, method: str = "GET", payload: dict | None = None, sid: str | None = None) -> dict:
        headers = {"Accept": "application/json"}
        if sid:
            headers["sid"] = sid
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        if data:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(f"{api_url}{path}", data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return json.loads(body) if body.strip() else {}

    sid = None
    try:
        auth = call("/auth", method="POST", payload={"password": api_token})
        sess = auth.get("session") or {}
        if not sess.get("valid") or not sess.get("sid"):
            return {"skipped": True, "reason": "Pi-hole auth failed", "config_source": meta}
        sid = sess["sid"]

        now = int(time.time())
        start_ts = now - hours * 3600
        per_owner: dict[str, dict] = {}
        norm_targets: dict[str, str] = {}
        for raw_t, owner in ip_to_owner.items():
            nt = _norm_ip(raw_t)
            if nt and nt not in norm_targets:
                norm_targets[nt] = owner
        for target in sorted(norm_targets.keys()):
            owner = norm_targets[target]
            e = per_owner.setdefault(owner, {
                "by_ip": {}, "total": 0, "blocked": 0, "statuses": Counter(),
                "domains": Counter(), "blocked_domains": Counter(),
                "earliest": None, "latest": None, "truncated": False,
            })
            cursor = None
            cnt = 0
            for page in range(10):
                params = {"from": str(start_ts), "until": str(now), "client_ip": target, "length": "10000"}
                if cursor is not None:
                    params["cursor"] = str(cursor)
                res = call("/queries?" + urllib.parse.urlencode(params), sid=sid)
                batch = res.get("queries") or []
                cnt += len(batch)
                for q in batch:
                    st = str(q.get("status") or "")
                    dom = (q.get("domain") or "").lower()
                    e["total"] += 1
                    e["statuses"][st] += 1
                    if "GRAVITY" in st.upper() or "BLOCK" in st.upper() or st.upper() in ("REGEX", "DENYLIST"):
                        e["blocked"] += 1
                        if dom:
                            e["blocked_domains"][dom] += 1
                    if dom:
                        e["domains"][dom] += 1
                    ts = q.get("time")
                    if ts:
                        iso = datetime.datetime.fromtimestamp(float(ts), TZ).strftime("%Y-%m-%d %H:%M:%S")
                        e["earliest"] = iso if e["earliest"] is None or iso < e["earliest"] else e["earliest"]
                        e["latest"] = iso if e["latest"] is None or iso > e["latest"] else e["latest"]
                nxt = res.get("cursor")
                if not batch or len(batch) < 10000 or nxt is None or nxt == cursor:
                    break
                cursor = nxt
                if page == 9:
                    e["truncated"] = True
            e["by_ip"][target] = cnt

        return {
            "skipped": False,
            "config_source": meta,
            "per_owner": {
                o: {
                    "by_ip": v["by_ip"],
                    "total": v["total"],
                    "blocked": v["blocked"],
                    "blocked_pct": round(v["blocked"] / v["total"] * 100, 2) if v["total"] else 0.0,
                    "statuses": dict(v["statuses"].most_common()),
                    "top_domains": v["domains"].most_common(25),
                    "top_blocked": v["blocked_domains"].most_common(15),
                    "earliest": v["earliest"],
                    "latest": v["latest"],
                    "truncated": v["truncated"],
                }
                for o, v in per_owner.items()
            },
        }
    except urllib.error.HTTPError as exc:
        return {"skipped": True, "reason": f"Pi-hole HTTP {exc.code}", "config_source": meta}
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        return {"skipped": True, "reason": f"Pi-hole error: {type(exc).__name__}", "config_source": meta}
    finally:
        if sid:
            try:
                call("/auth", method="DELETE", sid=sid)
            except Exception as exc:
                LOG.debug(f"釋放 Pi-hole session 失敗：{type(exc).__name__}", msgid="PIHOLE_LOGOUT_ERR")


def analyze_syslog_group(
    syslog_dir: Path,
    hours: int,
    owners: list[str],
    ip_to_owner: dict[str, str],
    *,
    sync_cron: str | None = None,
    sync_source: str | None = None,
    sync_grace_mins: int = DEFAULT_SYNC_GRACE_MINS,
    last_sync_info: dict | None = None,
) -> tuple[dict, list[str]]:
    window_end = now_dt()
    cutoff = window_end - datetime.timedelta(hours=hours)
    files = discover_ikuai_logs(syslog_dir, cutoff=cutoff)
    dedup = _CrossFileDedup()
    dedup_dropped = 0
    file_spans: list[dict] = []
    min_dt = max_dt = None

    # Normalize lookup table so compressed/expanded IPv6 map cleanly to owner
    norm_ip_to_owner: dict[str, str] = {}
    prefilter_tokens: set[str] = set()
    has_v6_targets = False
    for k, v in ip_to_owner.items():
        nk = _norm_ip(k)
        if nk:
            norm_ip_to_owner[nk] = v
            if ":" in nk:
                has_v6_targets = True
                try:
                    addr6 = ipaddress.IPv6Address(nk)
                    hex_parts = [f"{int(h, 16):x}" for h in addr6.exploded.split(":")[:7] if int(h, 16) != 0]
                    anchor = f"{max(hex_parts, key=len)}:" if hex_parts else ":"
                    prefilter_tokens.add(anchor)
                except ValueError:
                    prefilter_tokens.add(nk)
            else:
                prefilter_tokens.add(nk)
        if k.lower() != nk:
            norm_ip_to_owner[k.lower()] = v
    target_keys = sorted(norm_ip_to_owner.keys(), key=len, reverse=True)
    prefilter_list = sorted(prefilter_tokens)
    # Boundary-safe fallback regexes prevent IPv4 prefix collisions (e.g. =192.0.2.1 vs =192.0.2.11)
    fallback_res: list[tuple[str, re.Pattern[str]]] = [
        (tk, re.compile(rf'(?:["=\s]){re.escape(tk)}(?![0-9a-fA-F.:])'))
        for tk in target_keys
        if ":" not in tk
    ]
    v6_token_re = re.compile(r'(?:["=\s])([0-9a-f:]{3,39})(?![0-9a-f.:])') if has_v6_targets else None

    data = {
        o: {
            "dns_count": 0, "dns_by_ip": Counter(), "dns_domains": Counter(),
            "nat_count": 0, "nat_by_ip": Counter(), "nat_protos": Counter(),
            "nat_by_hour": Counter(), "nat_dst_ip_port": Counter(),
            "dns_bypass": Counter(),
            "dns_bypass_classified": {"plaintext_53": Counter(), "dot_853": Counter(), "doh_443": Counter()},
            "dst_times": defaultdict(list),
            "dst_ports": defaultdict(Counter),
            "dst_hours": defaultdict(Counter),
            "url_count": 0, "url_hosts": Counter(),
        }
        for o in owners
    }

    for fp in files:
        fmin = fmax = None
        fcnt = 0
        dedup.start_file()
        opener = gzip.open if fp.suffix == ".gz" else open
        with opener(fp, "rt", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                tm = TS_RE.match(raw)
                if not tm:
                    continue
                try:
                    dt = datetime.datetime.strptime(
                        tm.group(1).replace("T", " "), "%Y-%m-%d %H:%M:%S"
                    ).replace(tzinfo=TZ)
                except ValueError:
                    continue
                if dt < cutoff:
                    continue
                line = raw.rstrip("\r\n")
                if line.endswith("#000"):
                    line = line[:-4].rstrip()
                if dedup.is_cross_file_dup(int(dt.timestamp()), hash(line)):
                    dedup_dropped += 1
                    continue
                fcnt += 1
                fmin = dt if fmin is None or dt < fmin else fmin
                fmax = dt if fmax is None or dt > fmax else fmax
                min_dt = dt if min_dt is None or dt < min_dt else min_dt
                max_dt = dt if max_dt is None or dt > max_dt else max_dt

                low = line.lower()
                if not any(tk in low for tk in prefilter_list):
                    continue
                tmatch = TAG_RE.search(line)
                tag = tmatch.group(1).lower() if tmatch else "other"

                if tag == "dns":
                    sm = DNS_SRC_RE.search(line)
                    src = _norm_ip(sm.group(1)) if sm else ""
                    if src not in norm_ip_to_owner:
                        src = ""
                        for tk, pat in fallback_res:
                            if tk in low and pat.search(low):
                                src = _norm_ip(tk)
                                break
                        if not src and v6_token_re is not None and ":" in low:
                            for m6 in v6_token_re.finditer(low):
                                cand = m6.group(1)
                                if cand.count(":") >= 2:
                                    n6 = _norm_ip(cand)
                                    if n6 in norm_ip_to_owner:
                                        src = n6
                                        break
                    if src not in norm_ip_to_owner:
                        continue
                    d = data[norm_ip_to_owner[src]]
                    d["dns_count"] += 1
                    d["dns_by_ip"][src] += 1
                    dm = DNS_DOM_RE.search(line)
                    if dm:
                        d["dns_domains"][dm.group(1).rstrip(".").lower()] += 1
                elif tag == "nat":
                    sm = REQ_SRC_RE.search(line)
                    dm = REQ_DST_RE.search(line)
                    pm = PROTO_RE.search(line)
                    if not (sm and dm):
                        continue
                    proto = pm.group(1).lower() if pm else "?"
                    has_port = (proto in _PORTED_PROTOS) if proto != "?" else True
                    src, _ = split_ip_port(sm.group(1), expect_port=has_port)
                    src = _norm_ip(src)
                    if src not in norm_ip_to_owner:
                        continue
                    dst_ip, dst_port = split_ip_port(dm.group(1), expect_port=has_port)
                    dst_ip = _norm_ip(dst_ip)
                    d = data[norm_ip_to_owner[src]]
                    d["nat_count"] += 1
                    d["nat_by_ip"][src] += 1
                    d["nat_protos"][proto] += 1
                    hr_key = dt.strftime("%Y-%m-%d %H")
                    d["nat_by_hour"][hr_key] += 1
                    d["nat_dst_ip_port"][f"{dst_ip}:{dst_port} ({proto})"] += 1
                    # J-06: strictly exclude ICMP/ICMPv6; only TCP/UDP 53/853/443
                    if proto in ("tcp", "udp"):
                        if dst_port == "53":
                            d["dns_bypass"][f"{dst_ip}:{dst_port} ({proto})"] += 1
                            d["dns_bypass_classified"]["plaintext_53"][(dst_ip, 53, proto)] += 1
                        elif dst_port == "853":
                            d["dns_bypass"][f"{dst_ip}:{dst_port} ({proto})"] += 1
                            d["dns_bypass_classified"]["dot_853"][(dst_ip, 853, proto)] += 1
                        elif dst_port == "443" and dst_ip in PUBLIC_DNS_IPS:
                            d["dns_bypass"][f"{dst_ip}:{dst_port} ({proto})"] += 1
                            d["dns_bypass_classified"]["doh_443"][(dst_ip, 443, proto)] += 1
                    if not is_private_or_special(dst_ip):
                        d["dst_times"][dst_ip].append(dt.timestamp())
                        d["dst_ports"][dst_ip][f"{dst_port}/{proto}"] += 1
                        d["dst_hours"][dst_ip][hr_key] += 1
                elif tag == "url":
                    sm = URL_SRC_RE.search(line)
                    src = _norm_ip(sm.group(1)) if sm else ""
                    if src in norm_ip_to_owner:
                        d = data[norm_ip_to_owner[src]]
                        d["url_count"] += 1
                        um = URL_RE.search(line)
                        if um:
                            host = urllib.parse.urlparse(um.group(1)).netloc or um.group(1)[:60]
                            d["url_hosts"][host] += 1
        dedup.end_file()
        if fcnt > 0:
            file_spans.append({"file": str(fp), "lines": fcnt, "from": str(fmin), "to": str(fmax)})

    sorted_spans = sorted(file_spans, key=lambda x: x["from"])
    gaps = build_gaps_with_edges(
        sorted_spans,
        cutoff,
        window_end,
        sync_cron=sync_cron,
        sync_source=sync_source,
        sync_grace_mins=sync_grace_mins,
        last_sync_info=last_sync_info,
    )

    asn_candidates: Counter[str] = Counter()
    beacon_dst_ips: set[str] = set()
    dns_bypass_ips: set[str] = set()
    per_owner: dict = {}
    for o, d in data.items():
        beacons = []
        for dip, ts_list in d["dst_times"].items():
            if len(ts_list) < 7:
                continue
            ts_sorted = sorted(ts_list)
            # Extend upper bound to 12h (43200s) to catch slow C2 beacons while guarding against sleep-gap illusions
            intervals = [
                ts_sorted[i + 1] - ts_sorted[i]
                for i in range(len(ts_sorted) - 1)
                if 20 <= ts_sorted[i + 1] - ts_sorted[i] <= 43200
            ]
            if len(intervals) >= 6:
                avg = sum(intervals) / len(intervals)
                std = (sum((g - avg) ** 2 for g in intervals) / len(intervals)) ** 0.5
                cv = std / avg if avg > 0 else 9.9
                total_span_s = max(1.0, ts_sorted[-1] - ts_sorted[0])
                span_h = total_span_s / 3600.0
                covered_ratio = sum(intervals) / total_span_s
                hc = dict(sorted(d["dst_hours"][dip].items()))
                # Reject brief bursts separated by huge dropped gaps (fake low CV across long span)
                if span_h >= 6.0 and covered_ratio < 0.4 and len(hc) < 3:
                    continue
                # J-05: tighten — drop cv > 1.0 irregular noise, add tier/ports/hourly_counts
                if cv <= 1.0 and (cv <= 0.5 or (len(intervals) >= 15 and span_h >= 6)):
                    tier = "strict_beacon" if cv <= 0.5 else "moderate_periodic"
                    beacons.append({
                        "dst_ip": dip,
                        "dst_ports": [p for p, _ in d["dst_ports"][dip].most_common(4)],
                        "total_conns": len(ts_sorted),
                        "avg_interval_s": round(avg, 1),
                        "std_s": round(std, 1),
                        "cv": round(cv, 3),
                        "tier": tier,
                        "known_vendor": None,
                        "span_hours": round(span_h, 1),
                        "active_hours": len(hc),
                        "hourly_counts": hc,
                        "first": datetime.datetime.fromtimestamp(ts_sorted[0], TZ).strftime("%Y-%m-%d %H:%M"),
                        "last": datetime.datetime.fromtimestamp(ts_sorted[-1], TZ).strftime("%Y-%m-%d %H:%M"),
                    })
                    asn_candidates[dip] += len(ts_sorted)
                    beacon_dst_ips.add(dip)
        beacons.sort(key=lambda x: (x["cv"], -x["total_conns"]))

        # J-06: structured dns_bypass_classified (not truncated to top 5)
        dns_bypass_classified: dict[str, list[dict]] = {}
        for bucket_name in ("plaintext_53", "dot_853", "doh_443"):
            rows_cls: list[dict] = []
            for (bip, bport, bproto), bcnt in d["dns_bypass_classified"][bucket_name].most_common():
                prov = PUBLIC_DNS_PROVIDERS.get(bip.lower(), "")
                if not prov and bucket_name == "doh_443":
                    prov = "Public DoH"
                rows_cls.append({
                    "ip": bip,
                    "port": bport,
                    "proto": bproto,
                    "count": bcnt,
                    "provider": prov,
                })
                if not is_private_or_special(bip):
                    dns_bypass_ips.add(bip)
            dns_bypass_classified[bucket_name] = rows_cls

        top_dsts = []
        for item, cnt in d["nat_dst_ip_port"].most_common(20):
            host_port = item.rsplit(" (", 1)[0]
            dip, _ = split_ip_port(host_port)
            dip = _norm_ip(dip)
            if not is_private_or_special(dip) and dip not in PUBLIC_DNS_IPS:
                asn_candidates[dip] += cnt
            ts_list = sorted(d["dst_times"].get(dip, []))
            span = (
                f"{datetime.datetime.fromtimestamp(ts_list[0], TZ).strftime('%m-%d %H:%M')} ~ "
                f"{datetime.datetime.fromtimestamp(ts_list[-1], TZ).strftime('%m-%d %H:%M')}"
                if ts_list
                else ""
            )
            top_dsts.append({"target": item, "count": cnt, "span": span})

        mid_nat = sorted(
            ((k, v) for k, v in d["nat_by_hour"].items() if k.endswith((" 00", " 01", " 02", " 03", " 04", " 05"))),
            key=lambda x: -x[1],
        )[:8]

        per_owner[o] = {
            "dns_count": d["dns_count"],
            "dns_by_ip": dict(d["dns_by_ip"]),
            "dns_top_domains": d["dns_domains"].most_common(25),
            "nat_count": d["nat_count"],
            "nat_by_ip": dict(d["nat_by_ip"]),
            "nat_protos": dict(d["nat_protos"]),
            "hourly_nat_counts": dict(sorted(d["nat_by_hour"].items())),
            "nat_top_dst_ip_port": top_dsts,
            "dns_bypass_hits": d["dns_bypass"].most_common(20),
            "dns_bypass_classified": dns_bypass_classified,
            "bypass_suspected": bool(d["dns_bypass"]),
            # Retain broad candidate pool so run_group_mode can annotate known_vendor BEFORE truncating
            "beacons": beacons[:80],
            "midnight_nat_top": mid_nat,
            "url_count": d["url_count"],
            "url_top_hosts": d["url_hosts"].most_common(15),
            "external_dst_counts": {dip: len(ts_list) for dip, ts_list in d["dst_times"].items() if ":" not in dip},
            "external_dst_spans": {
                dip: (
                    f"{datetime.datetime.fromtimestamp(min(ts_list), TZ).strftime('%m-%d %H:%M')} ~ "
                    f"{datetime.datetime.fromtimestamp(max(ts_list), TZ).strftime('%m-%d %H:%M')}"
                )
                for dip, ts_list in d["dst_times"].items()
                if ":" not in dip and ts_list
            },
            "external_v6_counts": {dip: len(ts_list) for dip, ts_list in d["dst_times"].items() if ":" in dip},
            "external_v6_spans": {
                dip: (
                    f"{datetime.datetime.fromtimestamp(min(ts_list), TZ).strftime('%m-%d %H:%M')} ~ "
                    f"{datetime.datetime.fromtimestamp(max(ts_list), TZ).strftime('%m-%d %H:%M')}"
                )
                for dip, ts_list in d["dst_times"].items()
                if ":" in dip and ts_list
            },
        }

    return {
        "span": [str(min_dt), str(max_dt)],
        "file_spans": sorted_spans,
        "gaps": gaps,
        "dedup_dropped": dedup_dropped,
        "per_owner": per_owner,
    }, [ip for ip, _ in asn_candidates.most_common()] + sorted(beacon_dst_ips | dns_bypass_ips)


def run_group_mode(
    args: argparse.Namespace,
    intel_db: OfflineIntelDB,
    *,
    reports_dir: Path = DEFAULT_REPORTS_DIR,
    exclude_prev_path: Path | None = None,
    group_name: str | None = None,
) -> dict:
    t0 = time.monotonic()
    grp = (group_name if group_name is not None else args.group) or ""
    if not grp:
        raise RuntimeError("Missing group name for group audit mode")
    top_asn = args.top_asn if args.top_asn is not None else 40
    use_cache = not args.no_cache
    LOG.info(f"開始執行分組稽核：{grp}", msgid="START", sd={"mode": "group", "group": grp, "hours": args.hours})
    inventory, ip_to_owner, static_cache_meta = build_inventory(grp)
    owners = [r["ip"] for r in inventory]
    LOG.info(f"分組設備盤點完成：共 {len(inventory)} 台", msgid="INVENTORY", sd={"devices": len(inventory)})
    ikuai_proto = collect_ikuai_protocols(inventory)
    pihole = query_pihole_group(args.hours, ip_to_owner, args.pihole_env)
    if pihole.get("skipped"):
        LOG.warning(f"已略過 Pi-hole 查詢：{pihole.get('reason', '')}", msgid="PIHOLE_SKIP")
    sync_cron, sync_source = detect_syslog_sync_cron(getattr(args, "sync_cron", None), args.pihole_env)
    sync_grace_mins = int(getattr(args, "sync_grace_mins", DEFAULT_SYNC_GRACE_MINS))
    last_sync_info = read_last_sync_log()
    syslog, asn_ips = analyze_syslog_group(
        args.syslog_dir,
        args.hours,
        owners,
        ip_to_owner,
        sync_cron=sync_cron,
        sync_source=sync_source,
        sync_grace_mins=sync_grace_mins,
        last_sync_info=last_sync_info,
    )

    v6_blindspots = []
    if not pihole.get("skipped"):
        for rec in inventory:
            owner = rec["ip"]
            by_ip = (pihole["per_owner"].get(owner) or {}).get("by_ip", {})
            nat_by_ip = (syslog["per_owner"].get(owner) or {}).get("nat_by_ip", {})
            for v6 in rec.get("ipv6", []):
                v6ip = _norm_ip(v6["ip_addr"])
                if by_ip.get(v6ip, 0) == 0 and nat_by_ip.get(v6ip, 0) > 0:
                    v6_blindspots.append({"owner": owner, "ipv6": v6ip, "syslog_nat": nat_by_ip[v6ip]})

    # Threat intelligence for ALL external destinations across the group (IPv4 for IPsum/Scamalytics; IPv4+IPv6 for PX10)
    min_lv = max(1, int(args.ipsum_min_level))
    owner_ext_counts: dict[str, dict[str, int]] = {}
    owner_ext_spans: dict[str, dict[str, str]] = {}
    owner_v6_counts: dict[str, dict[str, int]] = {}
    owner_v6_spans: dict[str, dict[str, str]] = {}
    all_ext_ips: set[str] = set()
    all_ext_v6_ips: set[str] = set()
    for owner in owners:
        po = syslog["per_owner"].get(owner) or {}
        ec = po.pop("external_dst_counts", None) or {}
        es = po.pop("external_dst_spans", None) or {}
        v6c = po.pop("external_v6_counts", None) or {}
        v6s = po.pop("external_v6_spans", None) or {}
        owner_ext_counts[owner] = ec
        owner_ext_spans[owner] = es
        owner_v6_counts[owner] = v6c
        owner_v6_spans[owner] = v6s
        all_ext_ips.update(ec.keys())
        all_ext_v6_ips.update(v6c.keys())

    ipsum_meta: dict = {"skipped": True, "min_level": min_lv}
    ipsum_scores: dict[str, int] = {}
    if not args.no_ipsum:
        full_ipsum, sync_meta = load_ipsum_map(args.ipsum_file)
        if not sync_meta.get("skipped"):
            ipsum_scores = {ip: full_ipsum[ip] for ip in all_ext_ips if ip in full_ipsum}
            high_cnt = sum(1 for sc in ipsum_scores.values() if sc >= min_lv)
            ipsum_meta = {
                **sync_meta,
                "min_level": min_lv,
                "checked_ips": len(all_ext_ips),
                "matched_ips": len(ipsum_scores),
                "high_conf_ips": high_cnt,
            }
        else:
            ipsum_meta = {**sync_meta, "min_level": min_lv}

    # Step 1: Offline MMDB GeoIP/ASN lookup BEFORE truncating beacons so known_vendor never evicts real C2
    asn_cache_meta: dict = {"cache_hits": 0, "api_queried": 0, "cache_enabled": use_cache}
    geo_map: dict[str, dict] = {}
    if not args.no_asn:
        beacon_ips_all: list[str] = []
        dns_bp_ips_all: list[str] = []
        for owner in owners:
            po = syslog["per_owner"].get(owner) or {}
            for b in po.get("beacons") or []:
                if b.get("dst_ip"):
                    beacon_ips_all.append(b["dst_ip"])
            for rows_cls in (po.get("dns_bypass_classified") or {}).values():
                for item in rows_cls:
                    if item.get("ip"):
                        dns_bp_ips_all.append(item["ip"])
        ipsum_high_list = [ip for ip, sc in ipsum_scores.items() if sc >= min_lv]
        mmdb_union = list(asn_ips[:top_asn]) + beacon_ips_all + dns_bp_ips_all + ipsum_high_list
        geo_map, asn_cache_meta = lookup_asns_offline(intel_db, mmdb_union)
        # Annotate known_vendor first, then prioritize non-vendor beacons over known cloud vendors
        for owner in owners:
            po = syslog["per_owner"].get(owner) or {}
            raw_beacons = po.get("beacons") or []
            for b in raw_beacons:
                g = geo_map.get(b.get("dst_ip", "")) or {}
                b["known_vendor"] = detect_known_vendor(g.get("org"), g.get("as"))
            non_v_strict = [b for b in raw_beacons if not b.get("known_vendor") and b.get("tier") == "strict_beacon"]
            non_v_mod = [b for b in raw_beacons if not b.get("known_vendor") and b.get("tier") != "strict_beacon"]
            vendor_b = [b for b in raw_beacons if b.get("known_vendor")]
            po["beacons"] = non_v_strict[:25] + non_v_mod[:15] + vendor_b[:15]
    else:
        for owner in owners:
            po = syslog["per_owner"].get(owner) or {}
            po["beacons"] = (po.get("beacons") or [])[:25]

    scam_meta: dict = {"skipped": True}
    scam_map: dict[str, dict] = {}
    if not args.no_scamalytics and args.scamalytics_top > 0:
        cand_ips: list[str] = []
        seen_c: set[str] = set()
        # Priority 1: IPsum >= min_level destinations
        for ip, _ in sorted(
            ((ip, sc) for ip, sc in ipsum_scores.items() if sc >= min_lv),
            key=lambda kv: -kv[1],
        ):
            if ip not in seen_c and ip not in PUBLIC_DNS_IPS:
                seen_c.add(ip)
                cand_ips.append(ip)
        # Priority 2: non-vendor beacon destinations first, then remaining beacons
        for want_vendor in (False, True):
            for owner in owners:
                for b in ((syslog["per_owner"].get(owner) or {}).get("beacons") or []):
                    if bool(b.get("known_vendor")) != want_vendor:
                        continue
                    dip = b.get("dst_ip", "")
                    if dip and ":" not in dip and dip not in seen_c and dip not in PUBLIC_DNS_IPS:
                        seen_c.add(dip)
                        cand_ips.append(dip)
        cand_ips = cand_ips[:args.scamalytics_top]
        scam_map, scam_meta = lookup_scamalytics_cached(
            cand_ips,
            env_path=args.pihole_env,
            cache_path=args.scam_cache,
            ttl_days=args.risk_ttl_days,
            use_cache=use_cache,
        )

    # Zero-quota local IP2PROXY-LITE-PX10.MMDB check for all external IPv4 + IPv6 destinations in group mode
    proxy_map: dict[str, dict[str, bool]] = {}
    for dip in (all_ext_ips | all_ext_v6_ips):
        if is_private_or_special(dip):
            continue
        pinfo = intel_db.lookup_proxy(dip)
        if pinfo and any(pinfo.values()):
            proxy_map[dip] = pinfo
            if dip in scam_map:
                for fk in ("is_vpn", "is_proxy", "is_tor", "is_datacenter"):
                    scam_map[dip][fk] = bool(scam_map[dip].get(fk) or pinfo.get(fk))
            elif pinfo.get("is_tor") or pinfo.get("is_vpn") or pinfo.get("is_proxy"):
                scam_map[dip] = {"status": "not_queried", "score": None, "risk": None, **pinfo}

    per_owner_hits: dict[str, list[dict]] = {}
    total_high_hits = 0
    threat_hit_ips: set[str] = set()
    for owner in owners:
        hits: list[dict] = []
        combined_counts: dict[str, int] = {**(owner_ext_counts.get(owner) or {}), **(owner_v6_counts.get(owner) or {})}
        combined_spans: dict[str, str] = {**(owner_ext_spans.get(owner) or {}), **(owner_v6_spans.get(owner) or {})}
        for dip, cnt in combined_counts.items():
            isc = ipsum_scores.get(dip, 0)
            sd = scam_map.get(dip) or {}
            pinfo = proxy_map.get(dip) or {}
            ssc = sd.get("score")
            is_tor_hit = bool(sd.get("is_tor") or pinfo.get("is_tor"))
            if isc >= min_lv or (ssc is not None and ssc >= 60) or is_tor_hit:
                flags = [
                    lbl for k, lbl in (("is_vpn", "VPN"), ("is_proxy", "Proxy"), ("is_tor", "Tor"), ("is_datacenter", "DC"))
                    if sd.get(k) or pinfo.get(k)
                ]
                hits.append({
                    "dst_ip": dip,
                    "count": cnt,
                    "ipsum_score": isc,
                    "scamalytics_score": ssc,
                    "risk": sd.get("risk") or ("tor_exit" if is_tor_hit else None),
                    "flags": flags,
                    "span": combined_spans.get(dip, ""),
                })
                threat_hit_ips.add(dip)
        hits.sort(key=lambda h: (-(h["ipsum_score"] or 0), -(h["scamalytics_score"] or 0), -(1 if "Tor" in (h.get("flags") or []) else 0), -h["count"]))
        if hits:
            per_owner_hits[owner] = hits
            total_high_hits += len(hits)

    # Ensure any newly-flagged Tor/Scamalytics hit IPs also have offline GeoIP/ASN entries
    if args.no_asn:
        asn = {"skipped": True}
    else:
        missing_hit_geo = [ip for ip in sorted(threat_hit_ips) if ip not in geo_map]
        if missing_hit_geo:
            extra_geo, _ = lookup_asns_offline(intel_db, missing_hit_geo)
            geo_map.update(extra_geo)
        asn = {"skipped": False, "count": len(geo_map), "map": geo_map, "cache": asn_cache_meta}

    high_risk_scam = sum(1 for d in scam_map.values() if (d.get("score") or 0) >= 60)
    anon_counts = {
        "vpn": sum(1 for d in proxy_map.values() if d.get("is_vpn")),
        "proxy": sum(1 for d in proxy_map.values() if d.get("is_proxy")),
        "tor": sum(1 for d in proxy_map.values() if d.get("is_tor")),
        "datacenter": sum(1 for d in proxy_map.values() if d.get("is_datacenter")),
    }
    if not scam_meta.get("skipped"):
        scam_meta["high_risk_count"] = high_risk_scam
    scam_meta["anonymizer_counts"] = anon_counts
    threat_intel = {
        "ipsum": {**ipsum_meta, "scores": ipsum_scores},
        "scamalytics": {**scam_meta, "map": scam_map},
        "per_owner_hits": per_owner_hits,
        "total_high_risk_hits": total_high_hits,
    }

    # P2: delta_vs_prev & index_summary
    bypass_owners = [o for o in owners if (syslog["per_owner"].get(o) or {}).get("bypass_suspected")]
    prev = load_prev_report("group", group=grp, reports_dir=reports_dir, exclude_path=exclude_prev_path)
    delta_vs_prev: dict | None = None
    if prev:
        prev_po = ((prev.get("syslog") or {}).get("per_owner") or {})
        prev_bypass = {o for o, d in prev_po.items() if isinstance(d, dict) and d.get("bypass_suspected")}
        prev_hits = int(((prev.get("threat_intel") or {}).get("total_high_risk_hits") or 0))
        delta_vs_prev = {
            "prev_generated_at": prev.get("generated_at"),
            "high_risk_hits_delta": total_high_hits - prev_hits,
            "new_bypass_devices": sorted(set(bypass_owners) - prev_bypass),
        }

    alert_gaps = [g for g in syslog["gaps"] if g.get("status") != "pending_sync"]
    pending_gaps = [g for g in syslog["gaps"] if g.get("status") == "pending_sync"]
    gap_cnt = len(alert_gaps)
    red_count = (1 if total_high_hits > 0 else 0)
    yellow_count = (1 if bypass_owners else 0) + (1 if gap_cnt > 0 else 0) + (1 if v6_blindspots else 0)
    light = "red" if red_count > 0 else ("yellow" if yellow_count > 0 else "green")
    index_summary = {
        "traffic_light": light,
        "red_count": red_count,
        "yellow_count": yellow_count,
        "headline": f"設備 {len(inventory)} 台｜威脅命中 {total_high_hits} 筆｜疑似繞過 DNS {len(bypass_owners)} 台｜缺口 {gap_cnt}",
    }

    dur_ms = int((time.monotonic() - t0) * 1000)
    LOG.notice(
        f"分組稽核完成：{grp}（耗時 {dur_ms / 1000:.1f}s，設備 {len(inventory)} 台，威脅命中 {total_high_hits} 筆）",
        msgid="DONE",
        sd={"mode": "group", "group": grp, "dur_ms": dur_ms, "gaps": gap_cnt, "pending_gaps": len(pending_gaps)},
    )

    return {
        "mode": "group",
        "generated_at": now_dt().isoformat(),
        "group": grp,
        "hours": args.hours,
        "index_summary": index_summary,
        "delta_vs_prev": delta_vs_prev,
        "static_cache": static_cache_meta,
        "inventory": inventory,
        "ikuai_protocols": ikuai_proto,
        "pihole": pihole,
        "syslog": syslog,
        "threat_intel": threat_intel,
        "ipv6_pihole_blindspots": v6_blindspots,
        "dst_asn": asn,
    }


def _bootstrap_env_from_file(env_path: Path) -> None:
    """Populate os.environ with KEY=VALUE pairs from env_path without overriding existing env vars."""
    vals, err = parse_env_file(env_path)
    if err or not vals:
        return
    for key, val in vals.items():
        if key not in os.environ:
            os.environ[key] = val


def main() -> int:
    global TZ
    pre_parser = argparse.ArgumentParser(add_help=False)
    pre_parser.add_argument("--env-file", "--pihole-env", dest="env_file", type=Path, default=None)
    pre_args, _ = pre_parser.parse_known_args()
    resolved_env_file = (
        pre_args.env_file.expanduser()
        if pre_args.env_file is not None
        else _env_path_or("NETWORK_AUDIT_ENV", DEFAULT_ENV_FILE)
    )
    _bootstrap_env_from_file(resolved_env_file)
    TZ = _load_tz()

    resolved_data_dir = _env_path_or("NETWORK_AUDIT_DATA_DIR", DEFAULT_BASE_DIR / "data")
    resolved_reports_dir = _env_path_or("REPORTS_DIR", DEFAULT_BASE_DIR / "reports")
    resolved_syslog_dir = _env_path_or("SYSLOG_DIR", Path("/var/log"))
    resolved_ipsum_path = _env_path_or("IPSUM_FILE", resolved_data_dir / "ipsum.txt")
    resolved_scam_cache = _env_path_or("SCAM_CACHE_FILE", resolved_data_dir / "scamalytics_cache.json")

    parser = argparse.ArgumentParser(
        description="Unified read-only network security & group threat audit (offline-first MMDB + ipsum.txt, no SQLite)."
    )
    parser.add_argument(
        "--mode",
        choices=("attack", "group"),
        default=None,
        help="Audit mode: 'attack' (default) or 'group' (auto-selected when --group is provided; omit --group to audit all iKuai groups).",
    )
    parser.add_argument("--group", default=None, help="iKuai IP group name for group mode (e.g. family). Omit with --mode group to audit all groups.")
    parser.add_argument("--hours", type=int, default=72, help="Lookback window in hours (default: 72).")
    parser.add_argument("--syslog-dir", type=Path, default=resolved_syslog_dir)
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help=f"Directory containing MMDB files, ipsum.txt, and cache (default: {resolved_data_dir}).",
    )
    parser.add_argument(
        "--reports-dir",
        type=Path,
        default=resolved_reports_dir,
        help=f"Default directory for output JSON/HTML reports (default: {resolved_reports_dir}).",
    )
    parser.add_argument(
        "--sync-cron",
        default=None,
        help="Optional 5-field cron expression for rsync syslog sync (auto-detects env / .env, or crontab when SYSLOG_SYNC_SCRIPT is set).",
    )
    parser.add_argument(
        "--sync-grace-mins",
        type=int,
        default=DEFAULT_SYNC_GRACE_MINS,
        help=f"Grace minutes when judging pending_sync vs overdue tail gaps (default: {DEFAULT_SYNC_GRACE_MINS}).",
    )
    parser.add_argument(
        "--env-file",
        "--pihole-env",
        dest="env_file",
        type=Path,
        default=resolved_env_file,
        help=f"Path to .env file (env NETWORK_AUDIT_ENV overrides default; default: {DEFAULT_ENV_FILE}).",
    )
    parser.add_argument(
        "--top-asn",
        type=int,
        default=None,
        help="Max public IPs for ASN lookup (default: 200 in attack mode, 40 in group mode).",
    )
    parser.add_argument("--no-asn", action="store_true", help="Skip offline MMDB GeoIP/ASN lookups.")
    parser.add_argument("--no-ipsum", action="store_true", help="Skip stamparm/ipsum blacklist check.")
    parser.add_argument(
        "--ipsum-min-level",
        type=int,
        default=DEFAULT_IPSUM_MIN_LEVEL,
        help=f"Minimum IPsum consensus count to flag as high-confidence malicious (default: {DEFAULT_IPSUM_MIN_LEVEL}).",
    )
    parser.add_argument("--no-scamalytics", action="store_true", help="Skip Scamalytics v3 API enrichment.")
    parser.add_argument(
        "--scamalytics-top",
        type=int,
        default=DEFAULT_SCAMALYTICS_TOP,
        help=f"Max external IPv4s to query via Scamalytics per run (default: {DEFAULT_SCAMALYTICS_TOP}).",
    )
    parser.add_argument(
        "--risk-ttl-days",
        type=int,
        default=DEFAULT_RISK_TTL_DAYS,
        help=f"TTL in days for cached Scamalytics risk scores (default: {DEFAULT_RISK_TTL_DAYS}).",
    )
    parser.add_argument("--ipsum-file", type=Path, default=None, help=f"Local ipsum.txt path (default: {resolved_ipsum_path}).")
    parser.add_argument("--scam-cache", type=Path, default=None, help=f"Lightweight Scamalytics JSON cache (default: {resolved_scam_cache}).")
    parser.add_argument("--update-db", action="store_true", help="Download/refresh local MMDB databases and ipsum.txt, then exit.")
    parser.add_argument("--no-cache", action="store_true", help="Bypass Scamalytics JSON cache reads.")
    parser.add_argument("--cache-stats", action="store_true", help="Show offline MMDB / ipsum.txt / Scamalytics cache status, then exit.")
    parser.add_argument("--prune-cache", action="store_true", help="Remove expired rows from scamalytics_cache.json, then exit.")
    parser.add_argument(
        "--json-out",
        type=Path,
        default=None,
        help=f"Output JSON file or directory path (default: auto timestamped under {resolved_reports_dir}).",
    )
    parser.add_argument(
        "--html-out",
        type=Path,
        default=None,
        help=(
            "Optional HTML file or directory path passed to network_audit_html.py "
            "(default: same directory as JSON, no index.html; when specified, also updates index.html)."
        ),
    )
    parser.add_argument("--no-html", action="store_true", help="Skip calling network_audit_html.py after writing JSON.")
    parser.add_argument("--stdout-json", action="store_true", help="Print JSON payload to stdout (for skill/script piping).")
    add_log_level_arg(parser)
    args = parser.parse_args()
    args.pihole_env = args.env_file.expanduser()
    args.data_dir = (args.data_dir.expanduser() if args.data_dir is not None else resolved_data_dir)
    args.reports_dir = args.reports_dir.expanduser()
    args.syslog_dir = args.syslog_dir.expanduser()
    if args.ipsum_file is None:
        args.ipsum_file = args.data_dir / "ipsum.txt" if args.data_dir != resolved_data_dir else resolved_ipsum_path
    else:
        args.ipsum_file = args.ipsum_file.expanduser()
    if args.scam_cache is None:
        args.scam_cache = args.data_dir / "scamalytics_cache.json" if args.data_dir != resolved_data_dir else resolved_scam_cache
    else:
        args.scam_cache = args.scam_cache.expanduser()
    LOG.set_level(args.log_level)

    def _default_base_filename(payload_obj: dict) -> str:
        mode_tag = str(payload_obj.get("mode") or ("group" if payload_obj.get("group") else "attack")).lower()
        stamp = now_dt().strftime("%Y%m%d_%H%M%S")
        if mode_tag == "group" and payload_obj.get("group"):
            safe_grp = _safe_group_slug(str(payload_obj["group"]))
            return f"network_audit_group_{safe_grp}_{stamp}"
        return f"network_audit_attack_{stamp}"

    def _resolve_json_target(payload_obj: dict) -> Path:
        if args.json_out is None:
            return args.reports_dir / f"{_default_base_filename(payload_obj)}.json"
        raw_out = str(args.json_out)
        is_dir_target = (
            (args.json_out.exists() and args.json_out.is_dir())
            or raw_out.endswith(("/", "\\"))
            or args.json_out.suffix.lower() != ".json"
        )
        if is_dir_target:
            return args.json_out / f"{_default_base_filename(payload_obj)}.json"
        return args.json_out

    def _resolve_reports_dir_and_exclude() -> tuple[Path, Path | None]:
        if args.json_out is None:
            return args.reports_dir, None
        raw_out = str(args.json_out)
        is_dir_target = (
            (args.json_out.exists() and args.json_out.is_dir())
            or raw_out.endswith(("/", "\\"))
            or args.json_out.suffix.lower() != ".json"
        )
        if is_dir_target:
            return args.json_out, None
        return args.json_out.parent, args.json_out

    def _invoke_html_renderer(json_path: Path) -> tuple[list[str], int]:
        html_script = Path(__file__).resolve().parent / "network_audit_html.py"
        if not html_script.is_file():
            LOG.error(f"找不到 HTML 轉檔程式：{html_script}", msgid="HTML_SCRIPT_MISSING")
            return [], 1
        cmd = [sys.executable, str(html_script), "--json", str(json_path), "--log-level", args.log_level]
        if args.html_out is not None:
            cmd.extend(["--html-out", str(args.html_out)])
        try:
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=120)
        except subprocess.TimeoutExpired:
            LOG.error("HTML 轉檔逾時（>120s），已中止子行程", msgid="HTML_TIMEOUT")
            return [], 124
        if res.returncode != 0:
            err_tail = (res.stderr or "").strip().splitlines()[-3:]
            LOG.error(
                f"HTML 轉檔失敗（rc={res.returncode}）：{' | '.join(err_tail) if err_tail else '無 stderr'}",
                msgid="HTML_ERR",
            )
        out_paths = [ln.strip() for ln in (res.stdout or "").splitlines() if ln.strip()]
        return out_paths, res.returncode

    if args.update_db:
        res = update_offline_dbs(env_path=args.pihole_env, base_dir=args.data_dir, ipsum_path=args.ipsum_file)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.prune_cache or args.cache_stats:
        out: dict = {}
        if args.prune_cache:
            out["pruned"] = prune_scam_cache(args.scam_cache)
        if args.cache_stats:
            out["stats"] = offline_stats(args.data_dir, args.ipsum_file, args.scam_cache)
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    mode = args.mode
    if mode is None:
        mode = "group" if args.group else "attack"

    reports_dir, exclude_prev_path = _resolve_reports_dir_and_exclude()
    if mode == "group" and not args.group:
        try:
            target_groups = list_ikuai_groups()
        except RuntimeError as exc:
            LOG.error(f"查詢 iKuai 全部分組失敗：{exc}", msgid="GROUP_LIST_ERR")
            return 2
        if not target_groups:
            LOG.error("iKuai 目前沒有任何 IP 分組可供稽核", msgid="NO_GROUPS")
            return 2
        if len(target_groups) > 1 and exclude_prev_path is not None:
            LOG.error("多分組模式不支援 --json-out 指定單一 .json 檔案，請改指定目錄或省略 --json-out", msgid="BAD_ARGS")
            return 2
        LOG.info(f"未指定 --group，將依序稽核 iKuai 全部 {len(target_groups)} 個分組：{', '.join(target_groups)}", msgid="GROUPS_ALL")
    elif mode == "group":
        target_groups = [args.group]
    else:
        target_groups = []

    payloads: list[dict] = []
    all_out_paths: list[str] = []
    final_rc = 0
    with OfflineIntelDB(args.data_dir) as intel_db:
        if mode == "group":
            for grp in target_groups:
                try:
                    payload = run_group_mode(
                        args,
                        intel_db,
                        reports_dir=reports_dir,
                        exclude_prev_path=exclude_prev_path,
                        group_name=grp,
                    )
                except Exception as exc:
                    LOG.error(f"分組稽核失敗（{grp}）：{exc}", msgid="GROUP_ERR", sd={"group": grp})
                    final_rc = 1
                    continue
                json_path = _resolve_json_target(payload)
                _atomic_write_json(json_path, payload, mode=0o644)
                LOG.info(f"已產出 JSON 資料：{json_path}", msgid="JSON_SAVED")
                all_out_paths.append(str(json_path))
                if not args.no_html:
                    html_out_paths, render_rc = _invoke_html_renderer(json_path)
                    all_out_paths.extend(html_out_paths)
                    if render_rc != 0 and final_rc == 0:
                        final_rc = render_rc
                payloads.append(payload)
        else:
            payload = run_attack_mode(args, intel_db, reports_dir=reports_dir, exclude_prev_path=exclude_prev_path)
            json_path = _resolve_json_target(payload)
            _atomic_write_json(json_path, payload, mode=0o644)
            LOG.info(f"已產出 JSON 資料：{json_path}", msgid="JSON_SAVED")
            all_out_paths.append(str(json_path))
            if not args.no_html:
                html_out_paths, render_rc = _invoke_html_renderer(json_path)
                all_out_paths.extend(html_out_paths)
                if render_rc != 0:
                    final_rc = render_rc
            payloads.append(payload)

    if args.stdout_json:
        out_obj: object = payloads[0] if (len(payloads) == 1 and (mode != "group" or args.group)) else payloads
        print(json.dumps(out_obj, ensure_ascii=False, indent=2))
    else:
        for p in all_out_paths:
            print(p)
    return final_rc

if __name__ == "__main__":
    raise SystemExit(main())
