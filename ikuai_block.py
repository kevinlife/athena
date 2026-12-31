#!/usr/bin/env python3
"""Athena — Automated iKuai IPv4 temporary blocklist manager (via ikuai-cli v4.0 API).

Reads `network_audit.py` attack JSON reports (`threat_intel.recommended_blocklist.ips`),
selects high-risk frequent attackers (default: ipsum >= 7 AND count >= 50), and manages
a single dedicated iKuai ACL drop rule (`AthenaAutoBlock`, default dir=`forward`)
using `src_addr.custom` with automatic TTL expiration (default: 72h) and re-offender
TTL renewal.

Safety guarantees:
- Strictly separate from read-only `network_audit.py`.
- Mutating commands (`sync`, `expire`, `unblock`) default to DRY-RUN; pass `--apply`
  to actually write to iKuai and update local state.
- Never modifies any ACL rule not owned by Athena.
- Never blocks non-global IPs (private/loopback/reserved/RFC5737), own WAN IPv4s,
  common public DNS servers, or entries in `BLOCK_ALLOWLIST` / `--allowlist`.
- When active blocked IP count drops to 0, disables the ACL rule and clears
  `src_addr.custom` atomically so an empty rule can never stay enabled.
- Pure Python 3.10+ standard library (zero pip dependencies).
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None  # type: ignore[assignment]

DEFAULT_BASE_DIR = Path(__file__).resolve().parent
DEFAULT_ENV_FILE = DEFAULT_BASE_DIR / ".env"
DEFAULT_ACL_NAME = "AthenaAutoBlock"
DEFAULT_ACL_DIR = "forward"
DEFAULT_ACL_IN_IFACE = "any"
DEFAULT_ACL_PRIO = 50
DEFAULT_MIN_IPSUM = 7
DEFAULT_MIN_COUNT = 50
DEFAULT_TTL_HOURS = 72.0
DEFAULT_MAX_ADD = 20
DEFAULT_MAX_TOTAL = 100
DEFAULT_HISTORY_KEEP = 200

DEFAULT_PUBLIC_DNS_ALLOWLIST: tuple[str, ...] = (
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "168.95.1.1",
    "168.95.192.1",
)

SCANNER_ORG_RE = re.compile(
    r"(censys|shodan|palo\s*alto|cortex|xpanse|modat|shadowserver|binaryedge|"
    r"rapid7|project\s*discovery|stretchoid|internet\s*census|onyphe|driftnet|"
    r"leakix|alpha\s*strike|fofa|zoomeye|netcraft)",
    re.I,
)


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


TZ = _load_tz()


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or not str(raw).strip():
        return default
    val = str(raw).strip().lower()
    if val in ("1", "true", "yes", "on"):
        return True
    if val in ("0", "false", "no", "off"):
        return False
    return default


def _parse_int(raw: str | None, default: int, *, min_val: int | None = None) -> int:
    if raw is None or not str(raw).strip():
        return default
    try:
        v = int(str(raw).strip())
        if min_val is not None:
            v = max(min_val, v)
        return v
    except ValueError:
        return default


def _parse_float(raw: str | None, default: float, *, min_val: float | None = None) -> float:
    if raw is None or not str(raw).strip():
        return default
    try:
        v = float(str(raw).strip())
        if min_val is not None:
            v = max(min_val, v)
        return v
    except ValueError:
        return default


def _env_path_or(key: str, fallback: Path) -> Path:
    val = os.environ.get(key, "").strip()
    return Path(val).expanduser() if val else fallback


def parse_env_file(env_path: Path) -> tuple[dict[str, str], str | None]:
    """Parse KEY=VALUE .env file safely without shell execution."""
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
                    line = line[len("export ") :].strip()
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


def _bootstrap_env_from_file(env_path: Path) -> None:
    vals, err = parse_env_file(env_path)
    if err or not vals:
        return
    for key, val in vals.items():
        if key not in os.environ:
            os.environ[key] = val


# ============================================================================
# Human-readable Traditional Chinese logger (stdout + optional --logfile, no RFC 5424)
# ============================================================================
_HL_LEVEL_ORDER = {
    "debug": 10, "info": 20, "ok": 20, "skip": 20, "notice": 20, "summary": 20,
    "warning": 30, "warn": 30, "error": 40, "err": 40, "crit": 50, "critical": 50,
}
LEVEL_CHOICES: tuple[str, ...] = ("debug", "info", "notice", "warning", "error", "crit")
_HL_TAG_MAP = {
    "debug": "[DEBUG]", "info": "[INFO]", "notice": "[INFO]", "ok": "[OK]", "skip": "[SKIP]",
    "warning": "[WARNING]", "warn": "[WARNING]", "error": "[ERROR]", "err": "[ERROR]",
    "crit": "[ERROR]", "critical": "[ERROR]", "summary": "[SUMMARY]",
}
_CTRL_NL_RE = re.compile(r"[\r\n\x00]+")


def _hl_now_ts() -> str:
    return datetime.datetime.now(TZ).strftime("%Y-%m-%d %H:%M:%S")


def _hl_file_stamp() -> str:
    return datetime.datetime.now(TZ).strftime("%Y%m%d_%H%M%S")


class HumanLogger:
    """Plain-text Traditional Chinese logger mirroring stdout and optional --logfile."""

    def __init__(
        self,
        app_name: str,
        *,
        min_level: str = "info",
        secrets: Iterable[str] = (),
        stream: Any = None,
    ) -> None:
        self.app_name = str(app_name or Path(sys.argv[0]).stem or "app")
        self.min_level = _HL_LEVEL_ORDER.get(str(min_level).strip().lower(), 20)
        self._secrets: list[str] = []
        self._stream = stream
        self._console_enabled = True
        self._log_file: Any = None
        self.log_path: Path | None = None
        self._start_stamp = _hl_file_stamp()
        for sec in secrets:
            self.register_secret(sec)

    def set_level(self, level: str) -> None:
        key = str(level).strip().lower()
        if key not in _HL_LEVEL_ORDER:
            raise ValueError(f"不支援的日誌等級：{level!r}")
        self.min_level = _HL_LEVEL_ORDER[key]

    def set_console_enabled(self, enabled: bool) -> None:
        self._console_enabled = bool(enabled)

    def register_secret(self, secret: str | None) -> None:
        if not secret:
            return
        s = str(secret).strip()
        if len(s) >= 4 and s not in self._secrets:
            self._secrets.append(s)

    def _redact(self, text: str) -> str:
        out = text
        for sec in self._secrets:
            if sec in out:
                out = out.replace(sec, "<REDACTED>")
        return out

    def _resolve_log_path(self, template: str) -> Path:
        prog = Path(sys.argv[0]).stem or self.app_name
        expanded = str(template).replace("{program}", prog).replace("{timestamp}", self._start_stamp)
        return Path(expanded).expanduser()

    def configure_logfile(self, template: str | Path | None) -> Path | None:
        if not template or not str(template).strip():
            return None
        path = self._resolve_log_path(str(template))
        try:
            if path.parent and str(path.parent) not in ("", "."):
                path.parent.mkdir(parents=True, exist_ok=True)
            self._log_file = path.open("a", encoding="utf-8", buffering=1)
            self.log_path = path
            return path
        except OSError as exc:
            err_line = f"{_hl_now_ts()} [ERROR] 無法建立或寫入日誌檔：{path}（{exc}）"
            target = self._stream if self._stream is not None else sys.stdout
            target.write(err_line + "\n")
            if hasattr(target, "flush"):
                target.flush()
            raise SystemExit(2)

    def close(self) -> None:
        if self._log_file is not None:
            try:
                self._log_file.close()
            except OSError:
                pass
            self._log_file = None

    def _write_block(self, text: str) -> None:
        payload = text + "\n"
        if self._console_enabled:
            target = self._stream if self._stream is not None else sys.stdout
            target.write(payload)
            if hasattr(target, "flush"):
                target.flush()
        if self._log_file is not None:
            try:
                self._log_file.write(payload)
                self._log_file.flush()
            except OSError:
                pass

    def emit(self, level: str, message: str, *, msgid: str = "-", sd: Mapping[str, Any] | None = None) -> None:
        key = str(level).strip().lower()
        if _HL_LEVEL_ORDER.get(key, 20) < self.min_level:
            return
        tag = _HL_TAG_MAP.get(key, "[INFO]")
        clean_msg = self._redact(_CTRL_NL_RE.sub(" ", str(message)).strip())
        self._write_block(f"{_hl_now_ts()} {tag} {clean_msg}")

    def summary(self, title: str, lines: Iterable[str], *, level: str = "summary") -> None:
        key = str(level).strip().lower()
        if _HL_LEVEL_ORDER.get(key, 20) < self.min_level:
            return
        tag = _HL_TAG_MAP.get(key, "[SUMMARY]")
        clean_title = self._redact(_CTRL_NL_RE.sub(" ", str(title)).strip())
        body = [f"  {self._redact(_CTRL_NL_RE.sub(' ', str(ln)).rstrip())}" for ln in lines if str(ln).strip()]
        self._write_block("\n".join([f"{_hl_now_ts()} {tag} {clean_title}"] + body))

    def debug(self, message: str, *, msgid: str = "-", sd: Mapping[str, Any] | None = None) -> None:
        self.emit("debug", message)

    def info(self, message: str, *, msgid: str = "-", sd: Mapping[str, Any] | None = None) -> None:
        self.emit("info", message)

    def ok(self, message: str, *, msgid: str = "-", sd: Mapping[str, Any] | None = None) -> None:
        self.emit("ok", message)

    def skip(self, message: str, *, msgid: str = "-", sd: Mapping[str, Any] | None = None) -> None:
        self.emit("skip", message)

    def notice(self, message: str, *, msgid: str = "-", sd: Mapping[str, Any] | None = None) -> None:
        self.emit("notice", message)

    def warning(self, message: str, *, msgid: str = "-", sd: Mapping[str, Any] | None = None) -> None:
        self.emit("warning", message)

    def error(self, message: str, *, msgid: str = "-", sd: Mapping[str, Any] | None = None) -> None:
        self.emit("error", message)

    def critical(self, message: str, *, msgid: str = "-", sd: Mapping[str, Any] | None = None) -> None:
        self.emit("critical", message)


def add_log_level_arg(parser: Any, default: str = "info") -> None:
    """註冊繁體中文 --log-level 與 --logfile 參數（--help 絕不寫入日誌檔）。"""
    parser.add_argument(
        "--log-level",
        choices=LEVEL_CHOICES,
        default=default,
        help=f"主控台與日誌檔輸出等級（預設：{default}）。",
    )
    parser.add_argument(
        "--logfile",
        default=None,
        help="選填日誌檔路徑，支援 {program} 與 {timestamp}（例：logs/{program}_{timestamp}.log）；未指定則不寫檔。",
    )


LOG = HumanLogger("ikuai_block")


def now_dt() -> datetime.datetime:
    return datetime.datetime.now(TZ)


def parse_iso_dt(raw: str | None) -> datetime.datetime | None:
    if not raw:
        return None
    s = str(raw).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=TZ)


def fmt_dt(dt: datetime.datetime | None) -> str:
    if dt is None:
        return "-"
    return dt.astimezone(TZ).strftime("%Y-%m-%d %H:%M:%S")


def fmt_remaining(expires_at: datetime.datetime | None, ref: datetime.datetime) -> str:
    if expires_at is None:
        return "-"
    secs = int((expires_at - ref).total_seconds())
    if secs <= 0:
        return "已到期"
    hrs, rem = divmod(secs, 3600)
    mins = rem // 60
    if hrs >= 24:
        days, h2 = divmod(hrs, 24)
        return f"{days}d {h2}h {mins}m"
    return f"{hrs}h {mins}m"


# ----------------------------------------------------------------------------
# State file (locked atomic JSON)
# ----------------------------------------------------------------------------
def _with_state_lock(state_path: Path, fn: Callable[[], Any]) -> Any:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    if fcntl is None:
        return fn()
    lock_path = state_path.parent / f".{state_path.name}.lock"
    with lock_path.open("a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            return fn()
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def load_state(state_path: Path) -> dict[str, Any]:
    if not state_path.is_file():
        return {"version": 1, "active": {}, "history": []}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {"version": 1, "active": {}, "history": []}
        data.setdefault("version", 1)
        if not isinstance(data.get("active"), dict):
            data["active"] = {}
        if not isinstance(data.get("history"), list):
            data["history"] = []
        return data
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"無法讀取狀態檔 {state_path}: {exc}") from exc


def save_state(state_path: Path, state: dict[str, Any]) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state["updated_at"] = now_dt().isoformat(timespec="seconds")
    if len(state.get("history", [])) > DEFAULT_HISTORY_KEEP:
        state["history"] = state["history"][-DEFAULT_HISTORY_KEEP:]
    fd, tmp_name = tempfile.mkstemp(dir=str(state_path.parent), prefix=f".{state_path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.write("\n")
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, state_path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


# ----------------------------------------------------------------------------
# Allowlist & IP validation
# ----------------------------------------------------------------------------
def parse_ipv4(ip_str: str) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(str(ip_str).strip())
    except ValueError:
        return None


def load_allowlist(
    env_allowlist: str,
    allowlist_file: Path | None,
    own_wans: set[str],
) -> tuple[set[str], list[ipaddress.IPv4Network]]:
    ips: set[str] = set(DEFAULT_PUBLIC_DNS_ALLOWLIST)
    ips.update(ip for ip in own_wans if parse_ipv4(ip) is not None)
    nets: list[ipaddress.IPv4Network] = []

    tokens: list[str] = []
    if env_allowlist.strip():
        tokens.extend(re.split(r"[,;\s]+", env_allowlist.strip()))
    if allowlist_file is not None and allowlist_file.is_file():
        for raw in allowlist_file.read_text(encoding="utf-8", errors="replace").splitlines():
            s = raw.split("#", 1)[0].strip()
            if s:
                tokens.append(s)

    for tok in tokens:
        t = tok.strip()
        if not t:
            continue
        if "/" in t:
            try:
                nets.append(ipaddress.IPv4Network(t, strict=False))
            except ValueError:
                LOG.warning(f"略過無效 CIDR 白名單項目：{t}")
        else:
            addr = parse_ipv4(t)
            if addr is not None:
                ips.add(str(addr))
            else:
                LOG.warning(f"略過無效 IP 白名單項目：{t}")
    return ips, nets


def check_ip_allowed(
    ip_str: str,
    allow_ips: set[str],
    allow_nets: list[ipaddress.IPv4Network],
    own_wans: set[str],
) -> str | None:
    """Return skip reason if IP must NOT be blocked; None if eligible."""
    try:
        obj = ipaddress.ip_address(str(ip_str).strip())
    except ValueError:
        return "invalid_ip"
    if not isinstance(obj, ipaddress.IPv4Address):
        return "ipv6_not_supported"
    if not obj.is_global:
        return "non_global_ip"
    norm = str(obj)
    if norm in own_wans:
        return "own_wan_ip"
    if norm in allow_ips:
        return "allowlist"
    for net in allow_nets:
        if obj in net:
            return f"allowlist:{net}"
    return None


# ----------------------------------------------------------------------------
# iKuai CLI wrapper (v4.0 API)
# ----------------------------------------------------------------------------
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
    return "ikuai-cli"


def _ikuai_env() -> dict[str, str]:
    env = os.environ.copy()
    env_home = os.environ.get("IKUAI_HOME", "").strip()
    cur_home = Path(env.get("HOME") or str(Path.home()))
    if env_home:
        alt_home = Path(env_home).expanduser()
        if not (cur_home / ".ikuai-cli").is_dir() and (alt_home / ".ikuai-cli").is_dir():
            env["HOME"] = str(alt_home)
    return env


def run_ikuai_cmd(args: list[str], *, expect_json: bool = True, timeout: int = 25) -> tuple[bool, Any, str]:
    cli = resolve_ikuai_cli()
    cmd = [cli] + args
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False, env=_ikuai_env())
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, None, str(exc)
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "").strip() or f"exit {res.returncode}"
        return False, None, err
    if not expect_json:
        return True, res.stdout.strip(), ""
    raw = (res.stdout or "").strip()
    if not raw:
        return True, {}, ""
    try:
        return True, json.loads(raw), ""
    except json.JSONDecodeError as exc:
        return False, None, f"invalid json: {exc}"


def extract_live_wan_ipv4s() -> tuple[set[str], str | None]:
    ok, data, err = run_ikuai_cmd(["monitor", "interfaces", "--format", "json"])
    if not ok or not isinstance(data, dict):
        return set(), err or "interfaces query failed"
    wans: set[str] = set()
    for section in ("iface_check", "iface_stream"):
        rows = data.get(section)
        if not isinstance(rows, list):
            continue
        for r in rows:
            if not isinstance(r, dict):
                continue
            addr = parse_ipv4(str(r.get("ip_addr") or ""))
            if addr is not None and addr.is_global:
                wans.add(str(addr))
    return wans, None


def extract_acl_custom_ips(acl: dict[str, Any] | None) -> list[str]:
    if not isinstance(acl, dict):
        return []
    src_addr = acl.get("src_addr")
    if not isinstance(src_addr, dict):
        return []
    custom = src_addr.get("custom")
    if not isinstance(custom, list):
        return []
    return [str(x).strip() for x in custom if str(x).strip()]


def get_ikuai_acl_rule(name: str) -> tuple[dict[str, Any] | None, str | None]:
    ok, data, err = run_ikuai_cmd(["security", "acl", "list", "--format", "json"])
    if not ok:
        return None, err
    rows = data.get("data") if isinstance(data, dict) else (data if isinstance(data, list) else [])
    if not isinstance(rows, list):
        return None, f"unexpected acl list response: {type(rows).__name__}"
    for row in rows:
        if isinstance(row, dict) and str(row.get("tagname") or "").strip() == name:
            return row, None
    return None, None


def _build_acl_payload(
    *,
    acl_name: str,
    acl_dir: str,
    acl_in_iface: str,
    acl_prio: int,
    ips: list[str],
    enabled: str,
) -> dict[str, Any]:
    # iKuai v4.0 rejects spaces/symbols in ACL comment fields (API error 2005).
    comment = f"AthenaBlock{len(ips)}" if ips else "AthenaBlock0"
    return {
        "action": "drop",
        "comment": comment,
        "ctdir": 0,
        "dir": acl_dir,
        "dst6_addr": {"custom": [], "object": []},
        "dst6_mode": 0,
        "dst6_suffix": "",
        "dst_addr": {"custom": [], "object": []},
        "dst_addr_inv": 0,
        "dst_area_code": "",
        "dst_port": {"custom": [], "object": []},
        "dst_type": 0,
        "enabled": enabled,
        "iinterface": acl_in_iface,
        "ip_type": "4",
        "ointerface": "any",
        "prio": acl_prio,
        "protocol": "any",
        "src6_addr": {"custom": [], "object": []},
        "src6_mode": 0,
        "src6_suffix": "",
        "src_addr": {"custom": ips, "object": []},
        "src_addr_inv": 0,
        "src_area_code": "",
        "src_port": {"custom": [], "object": []},
        "src_type": 0,
        "tagname": acl_name,
        "time": {
            "custom": [{"comment": "", "end_time": "23:59", "start_time": "00:00", "type": "weekly", "weekdays": "1234567"}],
            "object": [],
        },
    }


def apply_ikuai_blocklist(
    *,
    acl_name: str,
    acl_dir: str,
    acl_in_iface: str,
    acl_prio: int,
    ips: list[str],
) -> None:
    """Safely synchronize the Athena-owned ACL drop rule in iKuai (single atomic rule).

    - When `ips` is non-empty: create/update `acl_name` with `src_addr.custom = sorted_ips`
      and `enabled = "yes"`.
    - When `ips` is empty: update `acl_name` with `enabled = "no"` and empty `src_addr.custom`
      so an enabled DROP rule never matches an empty source list.
    """
    sorted_ips = sorted(set(ips), key=lambda s: ipaddress.IPv4Address(s))
    acl, acl_err = get_ikuai_acl_rule(acl_name)
    if acl_err:
        raise RuntimeError(f"查詢 iKuai ACL 規則失敗：{acl_err}")

    enabled = "yes" if sorted_ips else "no"
    payload = _build_acl_payload(
        acl_name=acl_name,
        acl_dir=acl_dir,
        acl_in_iface=acl_in_iface,
        acl_prio=acl_prio,
        ips=sorted_ips,
        enabled=enabled,
    )
    data_str = json.dumps(payload, ensure_ascii=False)

    if acl is None:
        if not sorted_ips:
            return
        ok, _, err = run_ikuai_cmd(
            ["security", "acl", "create", "--data", data_str],
            expect_json=False,
        )
        if not ok:
            raise RuntimeError(f"建立 ACL 規則 {acl_name} 失敗：{err}")
        LOG.ok(f"已建立並啟用 ACL 規則 {acl_name}（dir={acl_dir}, {len(sorted_ips)} 個 IP）")
    else:
        acl_id = str(acl.get("id"))
        ok, _, err = run_ikuai_cmd(
            ["security", "acl", "update", acl_id, "--data", data_str],
            expect_json=False,
        )
        if not ok:
            raise RuntimeError(f"更新 ACL 規則 {acl_name} (id={acl_id}) 失敗：{err}")
        if sorted_ips:
            LOG.ok(f"已更新並啟用 ACL 規則 {acl_name} (id={acl_id}, dir={acl_dir}, {len(sorted_ips)} 個 IP)")
        else:
            LOG.ok(f"封鎖清單為空，已停用並清空 ACL 規則 {acl_name} (id={acl_id})")


# ----------------------------------------------------------------------------
# Report JSON loading & candidate selection
# ----------------------------------------------------------------------------
_REPORT_TS_RE = re.compile(r"(?<!\d)(\d{8})_(\d{6})(?!\d)")


def parse_report_filename_ts(filename: str) -> datetime.datetime | None:
    """Extract and validate a YYYYMMDD_HHMMSS timestamp from a report filename."""
    matches = list(_REPORT_TS_RE.finditer(str(filename or "")))
    if not matches:
        return None
    d_part, t_part = matches[-1].group(1), matches[-1].group(2)
    try:
        return datetime.datetime.strptime(f"{d_part}_{t_part}", "%Y%m%d_%H%M%S").replace(tzinfo=TZ)
    except ValueError:
        return None


def find_latest_attack_json(reports_dir: Path) -> Path | None:
    if not reports_dir.is_dir():
        return None
    dated: list[tuple[datetime.datetime, Path]] = []
    for p in reports_dir.glob("network_audit_attack_*.json"):
        ts = parse_report_filename_ts(p.name)
        if ts is not None:
            dated.append((ts, p))
    if not dated:
        return None
    dated.sort(key=lambda item: (item[0], item[1].name))
    return dated[-1][1]


def load_candidates_from_json(json_path: Path) -> tuple[list[dict[str, Any]], set[str], str]:
    data = json.loads(json_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Invalid report JSON: {json_path}")
    rb = ((data.get("threat_intel") or {}).get("recommended_blocklist") or {}).get("ips") or []
    candidates = [r for r in rb if isinstance(r, dict) and r.get("ip")]

    json_wans: set[str] = set()
    sl = data.get("syslog") or {}
    for key in ("detected_wan_ipv4", "wan_candidates"):
        val = sl.get(key)
        if isinstance(val, str):
            a = parse_ipv4(val)
            if a is not None:
                json_wans.add(str(a))
        elif isinstance(val, list):
            for x in val:
                s = x.get("ip") if isinstance(x, dict) else x
                a = parse_ipv4(str(s or ""))
                if a is not None:
                    json_wans.add(str(a))

    gen_at = str(data.get("generated_at") or "")
    return candidates, json_wans, gen_at


# ----------------------------------------------------------------------------
# Command handlers
# ----------------------------------------------------------------------------
def _print_table(headers: list[str], rows: list[list[str]]) -> None:
    if not rows:
        return
    widths = [len(h) for h in headers]
    for r in rows:
        for i, cell in enumerate(r):
            widths[i] = max(widths[i], len(cell))
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    lines = [fmt.format(*headers), "  ".join("-" * w for w in widths)]
    for r in rows:
        lines.append(fmt.format(*r))
    LOG._write_block("\n".join(lines))


def cmd_sync(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    json_path = args.from_json.expanduser() if args.from_json else find_latest_attack_json(cfg["reports_dir"])
    if json_path is None or not json_path.is_file():
        LOG.error(f"找不到含時間戳記的攻擊稽核 JSON 檔案（目錄：{cfg['reports_dir']}）")
        return 2

    report_ts = parse_report_filename_ts(json_path.name)
    if report_ts is None:
        LOG.error(f"拒絕處理：JSON 檔名必須包含有效時間戳記（YYYYMMDD_HHMMSS）：{json_path.name}")
        return 2

    # Fast pre-check against last synced report timestamp before hitting router API
    pre_state = load_state(cfg["state_file"])
    pre_last_ts = parse_iso_dt(pre_state.get("last_synced_report_ts"))
    if pre_last_ts is not None and report_ts <= pre_last_ts:
        LOG.error(
            f"拒絕處理：JSON 時間戳記（{fmt_dt(report_ts)}）未新於已同步紀錄（{fmt_dt(pre_last_ts)}，{pre_state.get('last_synced_report') or '-'}）"
        )
        return 2

    candidates, json_wans, gen_at = load_candidates_from_json(json_path)
    live_wans, wan_err = extract_live_wan_ipv4s()
    if wan_err:
        if args.apply:
            LOG.error(f"無法從 iKuai 取得我方 WAN IP，為安全起見中止 --apply：{wan_err}")
            return 2
        LOG.warning(f"無法從 iKuai 取得即時 WAN IP（改用 JSON 偵測值）：{wan_err}")
    own_wans = json_wans | live_wans
    allow_ips, allow_nets = load_allowlist(cfg["allowlist_env"], cfg["allowlist_file"], own_wans)

    min_ipsum = args.min_ipsum if args.min_ipsum is not None else cfg["min_ipsum"]
    min_count = args.min_count if args.min_count is not None else cfg["min_count"]
    ttl_hours = args.ttl_hours if args.ttl_hours is not None else cfg["ttl_hours"]
    extend_on_hit = cfg["extend_on_hit"] if args.extend_on_hit is None else args.extend_on_hit
    exclude_scanners = cfg["exclude_scanners"] if args.exclude_scanners is None else args.exclude_scanners
    max_add = args.max_add if args.max_add is not None else cfg["max_add"]
    max_total = args.max_total if args.max_total is not None else cfg["max_total"]

    ref_now = now_dt()
    new_expiry = ref_now + datetime.timedelta(hours=ttl_hours)

    def _run_sync() -> dict[str, Any] | None:
        state = load_state(cfg["state_file"])
        last_ts = parse_iso_dt(state.get("last_synced_report_ts"))
        if last_ts is not None and report_ts <= last_ts:
            LOG.error(
                f"拒絕處理：JSON 時間戳記（{fmt_dt(report_ts)}）未新於已同步紀錄（{fmt_dt(last_ts)}，{state.get('last_synced_report') or '-'}）"
            )
            return None
        active: dict[str, dict[str, Any]] = dict(state.get("active") or {})
        history: list[dict[str, Any]] = list(state.get("history") or [])

        expired: list[dict[str, Any]] = []
        for ip in sorted(list(active.keys())):
            rec = active[ip]
            exp = parse_iso_dt(rec.get("expires_at"))
            if exp is not None and exp <= ref_now:
                expired.append({"ip": ip, "blocked_at": rec.get("blocked_at"), "expires_at": rec.get("expires_at"), "reason": "ttl_expired"})
                history.append({**rec, "ip": ip, "unblocked_at": ref_now.isoformat(timespec="seconds"), "unblock_reason": "ttl_expired"})
                del active[ip]

        added: list[dict[str, Any]] = []
        renewed: list[dict[str, Any]] = []
        skipped: list[dict[str, Any]] = []

        for row in candidates:
            ip = str(row.get("ip") or "").strip()
            ipsum_score = int(row.get("ipsum_score") or 0)
            count = int(row.get("count") or 0)
            org = str(row.get("org") or "")
            country_zh = str(row.get("country_zh") or "")
            scam_score = row.get("scamalytics_score")
            risk = row.get("risk")

            if ipsum_score < min_ipsum or count < min_count:
                continue

            allow_reason = check_ip_allowed(ip, allow_ips, allow_nets, own_wans)
            if allow_reason:
                skipped.append({"ip": ip, "ipsum": ipsum_score, "count": count, "reason": allow_reason})
                continue

            is_sc = bool(row["is_scanner"]) if "is_scanner" in row else bool(SCANNER_ORG_RE.search(org))
            if exclude_scanners and is_sc:
                skipped.append({"ip": ip, "ipsum": ipsum_score, "count": count, "reason": f"scanner_org:{org}"})
                continue

            reason = f"ipsum={ipsum_score}, count={count}"
            if scam_score is not None:
                reason += f", scam={scam_score}"

            if ip in active:
                rec = dict(active[ip])
                if rec.get("last_report") == json_path.name:
                    skipped.append({"ip": ip, "ipsum": ipsum_score, "count": count, "reason": "same_report_no_extend"})
                    continue
                rec["last_seen_at"] = ref_now.isoformat(timespec="seconds")
                rec["last_report"] = json_path.name
                rec["last_report_ts"] = report_ts.isoformat(timespec="seconds")
                rec["ipsum_score"] = max(int(rec.get("ipsum_score") or 0), ipsum_score)
                rec["count"] = count
                if scam_score is not None:
                    rec["scamalytics_score"] = scam_score
                if org:
                    rec["org"] = org
                if country_zh:
                    rec["country_zh"] = country_zh
                if extend_on_hit:
                    old_exp = rec.get("expires_at")
                    rec["expires_at"] = new_expiry.isoformat(timespec="seconds")
                    rec["hit_extensions"] = int(rec.get("hit_extensions") or 0) + 1
                    rec["reason"] = reason
                    active[ip] = rec
                    renewed.append({"ip": ip, "old_expires_at": old_exp, "new_expires_at": rec["expires_at"], "ipsum": ipsum_score, "count": count, "hit_extensions": rec["hit_extensions"]})
                else:
                    active[ip] = rec
                    skipped.append({"ip": ip, "ipsum": ipsum_score, "count": count, "reason": "already_blocked_no_extend"})
                continue

            if len(added) >= max_add:
                skipped.append({"ip": ip, "ipsum": ipsum_score, "count": count, "reason": f"max_add_reached({max_add})"})
                continue
            if len(active) >= max_total:
                skipped.append({"ip": ip, "ipsum": ipsum_score, "count": count, "reason": f"max_total_reached({max_total})"})
                continue

            new_rec = {
                "blocked_at": ref_now.isoformat(timespec="seconds"),
                "expires_at": new_expiry.isoformat(timespec="seconds"),
                "last_seen_at": ref_now.isoformat(timespec="seconds"),
                "reason": reason,
                "ipsum_score": ipsum_score,
                "count": count,
                "scamalytics_score": scam_score,
                "risk": risk,
                "org": org,
                "country_zh": country_zh,
                "source_report": json_path.name,
                "last_report": json_path.name,
                "last_report_ts": report_ts.isoformat(timespec="seconds"),
                "hit_extensions": 0,
            }
            active[ip] = new_rec
            added.append({"ip": ip, "ipsum": ipsum_score, "count": count, "org": org, "country_zh": country_zh, "expires_at": new_rec["expires_at"]})

        summary = {
            "mode": "apply" if args.apply else "dry-run",
            "report": str(json_path),
            "report_filename_ts": report_ts.isoformat(timespec="seconds"),
            "report_generated_at": gen_at,
            "criteria": {
                "min_ipsum": min_ipsum,
                "min_count": min_count,
                "ttl_hours": ttl_hours,
                "extend_on_hit": extend_on_hit,
                "exclude_scanners": exclude_scanners,
                "acl_dir": cfg["acl_dir"],
            },
            "added": added,
            "renewed": renewed,
            "expired": expired,
            "skipped": skipped,
            "active_total": len(active),
        }

        if args.apply:
            changed = bool(added or expired)
            if changed:
                apply_ikuai_blocklist(
                    acl_name=cfg["acl_name"],
                    acl_dir=cfg["acl_dir"],
                    acl_in_iface=cfg["acl_in_iface"],
                    acl_prio=cfg["acl_prio"],
                    ips=list(active.keys()),
                )
            state["active"] = active
            state["history"] = history
            state["last_synced_report"] = json_path.name
            state["last_synced_report_ts"] = report_ts.isoformat(timespec="seconds")
            save_state(cfg["state_file"], state)
        return summary

    if args.apply:
        summary = _with_state_lock(cfg["state_file"], _run_sync)
    else:
        summary = _run_sync()
    if summary is None:
        return 2

    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0

    mode_tag = "已套用" if args.apply else "預覽模式，未修改 iKuai，請加 --apply 實際套用"
    LOG.summary(
        f"Athena iKuai 封鎖同步完成（{mode_tag}）",
        [
            f"報表來源：{json_path.name}（{gen_at or '-'}）",
            f"篩選條件：ipsum >= {min_ipsum} 且 count >= {min_count}｜TTL={ttl_hours:g}h｜自動續期={extend_on_hit}｜排除測繪={exclude_scanners}",
            f"目標規則：{cfg['acl_name']}（dir={cfg['acl_dir']}，src_addr.custom）",
            f"異動摘要：新增 {len(summary['added'])}｜續期 {len(summary['renewed'])}｜到期解封 {len(summary['expired'])}｜略過 {len(summary['skipped'])}｜目前封鎖 {summary['active_total']}",
        ],
    )
    if summary["added"]:
        LOG.info("新增封鎖清單：")
        _print_table(
            ["IP", "IPsum", "Count", "預計解封", "國家", "機構"],
            [[r["ip"], str(r["ipsum"]), str(r["count"]), fmt_dt(parse_iso_dt(r["expires_at"])), r["country_zh"] or "-", r["org"][:36] or "-"] for r in summary["added"]],
        )
    if summary["renewed"]:
        LOG.info("累犯自動續期清單：")
        _print_table(
            ["IP", "IPsum", "Count", "續期次數", "原到期", "新到期"],
            [[r["ip"], str(r["ipsum"]), str(r["count"]), str(r["hit_extensions"]), fmt_dt(parse_iso_dt(r["old_expires_at"])), fmt_dt(parse_iso_dt(r["new_expires_at"]))] for r in summary["renewed"]],
        )
    if summary["expired"]:
        LOG.info("到期解封清單：")
        _print_table(
            ["IP", "開始封鎖", "原到期"],
            [[r["ip"], fmt_dt(parse_iso_dt(r["blocked_at"])), fmt_dt(parse_iso_dt(r["expires_at"]))] for r in summary["expired"]],
        )
    if summary["skipped"]:
        LOG.skip(f"安全略過 {len(summary['skipped'])} 個項目：")
        _print_table(
            ["IP", "IPsum", "Count", "原因"],
            [[r["ip"], str(r["ipsum"]), str(r["count"]), r["reason"]] for r in summary["skipped"]],
        )
    return 0


def cmd_status(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    ref_now = now_dt()
    state = load_state(cfg["state_file"])
    active = state.get("active") or {}

    acl, acl_err = get_ikuai_acl_rule(cfg["acl_name"])
    ikuai_ips = set(extract_acl_custom_ips(acl))
    state_ips = set(active.keys())
    in_state_only = sorted(state_ips - ikuai_ips)
    in_ikuai_only = sorted(ikuai_ips - state_ips)

    rows_data = []
    for ip, rec in sorted(active.items(), key=lambda kv: str(kv[1].get("expires_at") or "")):
        exp = parse_iso_dt(rec.get("expires_at"))
        rows_data.append({
            "ip": ip,
            "blocked_at": rec.get("blocked_at"),
            "expires_at": rec.get("expires_at"),
            "remaining": fmt_remaining(exp, ref_now),
            "ipsum_score": rec.get("ipsum_score"),
            "count": rec.get("count"),
            "hit_extensions": int(rec.get("hit_extensions") or 0),
            "country_zh": rec.get("country_zh") or "-",
            "org": rec.get("org") or "-",
            "in_ikuai": ip in ikuai_ips,
        })

    acl_info = None
    if acl is not None:
        acl_info = {
            "id": acl.get("id"),
            "tagname": acl.get("tagname"),
            "enabled": acl.get("enabled"),
            "dir": acl.get("dir"),
            "action": acl.get("action"),
            "ip_count": len(ikuai_ips),
        }

    out = {
        "state_file": str(cfg["state_file"]),
        "last_synced_report": state.get("last_synced_report"),
        "last_synced_report_ts": state.get("last_synced_report_ts"),
        "active_count": len(rows_data),
        "active": rows_data,
        "ikuai": {
            "acl_rule": acl_info,
            "acl_error": acl_err,
            "drift_in_state_only": in_state_only,
            "drift_in_ikuai_only": in_ikuai_only,
        },
    }

    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    status_lines = [f"狀態檔案：{cfg['state_file']}"]
    if state.get("last_synced_report_ts"):
        status_lines.append(f"上次報表：{state.get('last_synced_report')}（{fmt_dt(parse_iso_dt(state.get('last_synced_report_ts')))}）")
    if acl_err:
        status_lines.append(f"iKuai ACL：查詢失敗（{acl_err}）")
    elif acl_info:
        status_lines.append(f"iKuai ACL：{acl_info['tagname']}（id={acl_info['id']}, enabled={acl_info['enabled']}, dir={acl_info['dir']}, action={acl_info['action']}, ips={acl_info['ip_count']}）")
    else:
        status_lines.append(f"iKuai ACL：{cfg['acl_name']}（尚未建立）")
    LOG.summary(f"Athena iKuai 封鎖狀態（目前封鎖 {len(rows_data)} 個 IP）", status_lines)

    if not acl_err and (in_state_only or in_ikuai_only):
        LOG.warning(f"偵測到狀態漂移：state-only={in_state_only or '-'}｜ikuai-only={in_ikuai_only or '-'}")

    if rows_data:
        _print_table(
            ["IP", "開始封鎖", "預計解封", "剩餘", "IPsum", "Count", "續期", "國家", "機構"],
            [
                [
                    r["ip"],
                    fmt_dt(parse_iso_dt(r["blocked_at"])),
                    fmt_dt(parse_iso_dt(r["expires_at"])),
                    r["remaining"],
                    str(r["ipsum_score"] if r["ipsum_score"] is not None else "-"),
                    str(r["count"] if r["count"] is not None else "-"),
                    str(r["hit_extensions"]),
                    r["country_zh"],
                    r["org"][:32],
                ]
                for r in rows_data
            ],
        )
    else:
        LOG.info("目前無封鎖中的 IP。")
    return 0


def cmd_expire(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    ref_now = now_dt()

    def _run_expire() -> dict[str, Any]:
        state = load_state(cfg["state_file"])
        active: dict[str, dict[str, Any]] = dict(state.get("active") or {})
        history: list[dict[str, Any]] = list(state.get("history") or [])
        expired = []
        for ip in sorted(list(active.keys())):
            rec = active[ip]
            exp = parse_iso_dt(rec.get("expires_at"))
            if exp is not None and exp <= ref_now:
                expired.append({"ip": ip, "blocked_at": rec.get("blocked_at"), "expires_at": rec.get("expires_at")})
                history.append({**rec, "ip": ip, "unblocked_at": ref_now.isoformat(timespec="seconds"), "unblock_reason": "ttl_expired"})
                del active[ip]
        if args.apply and expired:
            apply_ikuai_blocklist(
                acl_name=cfg["acl_name"],
                acl_dir=cfg["acl_dir"],
                acl_in_iface=cfg["acl_in_iface"],
                acl_prio=cfg["acl_prio"],
                ips=list(active.keys()),
            )
            state["active"] = active
            state["history"] = history
            save_state(cfg["state_file"], state)
        return {"mode": "apply" if args.apply else "dry-run", "expired": expired, "active_total": len(active)}

    res = _with_state_lock(cfg["state_file"], _run_expire) if args.apply else _run_expire()
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    tag = "已套用" if args.apply else "預覽模式"
    LOG.summary(f"Athena iKuai 到期解封（{tag}）", [f"到期解封 {len(res['expired'])} 個，剩餘 {res['active_total']} 個"])
    if res["expired"]:
        _print_table(
            ["IP", "開始封鎖", "原到期"],
            [[r["ip"], fmt_dt(parse_iso_dt(r["blocked_at"])), fmt_dt(parse_iso_dt(r["expires_at"]))] for r in res["expired"]],
        )
    return 0


def cmd_unblock(args: argparse.Namespace, cfg: dict[str, Any]) -> int:
    if not args.all and not args.ips:
        LOG.error("請指定至少一個 IP，或加上 --all")
        return 2
    ref_now = now_dt()

    def _run_unblock() -> dict[str, Any]:
        state = load_state(cfg["state_file"])
        active: dict[str, dict[str, Any]] = dict(state.get("active") or {})
        history: list[dict[str, Any]] = list(state.get("history") or [])
        targets = sorted(active.keys()) if args.all else [s.strip() for s in args.ips if s.strip()]
        removed = []
        not_found = []
        for ip in targets:
            if ip in active:
                rec = active.pop(ip)
                removed.append({"ip": ip, "blocked_at": rec.get("blocked_at"), "expires_at": rec.get("expires_at")})
                history.append({**rec, "ip": ip, "unblocked_at": ref_now.isoformat(timespec="seconds"), "unblock_reason": "manual_unblock"})
            else:
                not_found.append(ip)
        if args.apply and removed:
            apply_ikuai_blocklist(
                acl_name=cfg["acl_name"],
                acl_dir=cfg["acl_dir"],
                acl_in_iface=cfg["acl_in_iface"],
                acl_prio=cfg["acl_prio"],
                ips=list(active.keys()),
            )
            state["active"] = active
            state["history"] = history
            save_state(cfg["state_file"], state)
        return {"mode": "apply" if args.apply else "dry-run", "removed": removed, "not_found": not_found, "active_total": len(active)}

    res = _with_state_lock(cfg["state_file"], _run_unblock) if args.apply else _run_unblock()
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0
    tag = "已套用" if args.apply else "預覽模式"
    lines = [f"移除 {len(res['removed'])} 個，剩餘 {res['active_total']} 個"]
    if res["not_found"]:
        lines.append(f"不在目前狀態清單中：{', '.join(res['not_found'])}")
    LOG.summary(f"Athena iKuai 手動解封（{tag}）", lines)
    return 0


def _load_cfg() -> dict[str, Any]:
    data_dir = _env_path_or("NETWORK_AUDIT_DATA_DIR", DEFAULT_BASE_DIR / "data")
    reports_dir = _env_path_or("REPORTS_DIR", DEFAULT_BASE_DIR / "reports")
    allowlist_file_raw = os.environ.get("BLOCK_ALLOWLIST_FILE", "").strip()
    return {
        "data_dir": data_dir,
        "reports_dir": reports_dir,
        "state_file": _env_path_or("BLOCK_STATE_FILE", data_dir / "ikuai_block_state.json"),
        "acl_name": os.environ.get("BLOCK_ACL_NAME", "").strip() or DEFAULT_ACL_NAME,
        "acl_dir": os.environ.get("BLOCK_ACL_DIR", "").strip() or DEFAULT_ACL_DIR,
        "acl_in_iface": os.environ.get("BLOCK_ACL_IN_IFACE", "").strip() or DEFAULT_ACL_IN_IFACE,
        "acl_prio": _parse_int(os.environ.get("BLOCK_ACL_PRIO"), DEFAULT_ACL_PRIO, min_val=1),
        "min_ipsum": _parse_int(os.environ.get("BLOCK_MIN_IPSUM"), DEFAULT_MIN_IPSUM, min_val=1),
        "min_count": _parse_int(os.environ.get("BLOCK_MIN_COUNT"), DEFAULT_MIN_COUNT, min_val=1),
        "ttl_hours": _parse_float(os.environ.get("BLOCK_TTL_HOURS"), DEFAULT_TTL_HOURS, min_val=0.1),
        "extend_on_hit": _parse_bool(os.environ.get("BLOCK_EXTEND_ON_HIT"), True),
        "exclude_scanners": _parse_bool(os.environ.get("BLOCK_EXCLUDE_SCANNERS"), False),
        "allowlist_env": os.environ.get("BLOCK_ALLOWLIST", ""),
        "allowlist_file": Path(allowlist_file_raw).expanduser() if allowlist_file_raw else None,
        "max_add": _parse_int(os.environ.get("BLOCK_MAX_ADD"), DEFAULT_MAX_ADD, min_val=1),
        "max_total": _parse_int(os.environ.get("BLOCK_MAX_TOTAL"), DEFAULT_MAX_TOTAL, min_val=1),
    }


def main() -> int:
    global TZ
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--env-file", type=Path, default=None)
    pre_args, _ = pre.parse_known_args()
    env_file = (
        pre_args.env_file.expanduser()
        if pre_args.env_file is not None
        else _env_path_or("NETWORK_AUDIT_ENV", DEFAULT_ENV_FILE)
    )
    _bootstrap_env_from_file(env_file)
    TZ = _load_tz()
    cfg = _load_cfg()

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--env-file", type=Path, default=argparse.SUPPRESS, help=f".env 環境變數檔路徑（預設：{env_file}）。")
    common.add_argument("--log-level", choices=LEVEL_CHOICES, default=argparse.SUPPRESS, help="主控台與日誌檔輸出等級（預設：info）。")
    common.add_argument(
        "--logfile",
        default=argparse.SUPPRESS,
        help="選填日誌檔路徑，支援 {program} 與 {timestamp}（例：logs/{program}_{timestamp}.log）；未指定則不寫檔。",
    )

    parser = argparse.ArgumentParser(
        description="根據 network_audit.py 攻擊稽核 JSON 報表自動管理 iKuai IPv4 臨時封鎖清單（預設預覽模式）。"
    )
    parser.add_argument("--env-file", type=Path, default=env_file, help=f".env 環境變數檔路徑（預設：{env_file}）。")
    add_log_level_arg(parser)
    sub = parser.add_subparsers(dest="command", title="可用子指令", required=True)

    p_sync = sub.add_parser("sync", parents=[common], help="讀取報表 JSON，封鎖新高風險 IP、自動續期累犯並解除到期封鎖。")
    p_sync.add_argument("--from-json", type=Path, default=None, help="攻擊稽核 JSON 報表路徑（檔名須含時間戳記 YYYYMMDD_HHMMSS；預設自動挑選 REPORTS_DIR 最新報表）。")
    p_sync.add_argument("--min-ipsum", type=int, default=None, help=f"IPsum 最低威脅等級門檻（預設：{cfg['min_ipsum']}）。")
    p_sync.add_argument("--min-count", type=int, default=None, help=f"最低連線次數門檻（預設：{cfg['min_count']}）。")
    p_sync.add_argument("--ttl-hours", type=float, default=None, help=f"封鎖期限小時數（預設：{cfg['ttl_hours']:g}）。")
    p_sync.add_argument("--max-add", type=int, default=None, help=f"單次執行最多新增封鎖 IP 數（預設：{cfg['max_add']}）。")
    p_sync.add_argument("--max-total", type=int, default=None, help=f"總封鎖 IP 數上限（預設：{cfg['max_total']}）。")
    grp_sc = p_sync.add_mutually_exclusive_group()
    grp_sc.add_argument("--exclude-scanners", dest="exclude_scanners", action="store_true", default=None, help="略過已知商業測繪機構（Shodan / Censys 等）。")
    grp_sc.add_argument("--include-scanners", dest="exclude_scanners", action="store_false", default=None, help="不略過已知商業測繪機構。")
    p_sync.add_argument("--no-extend", dest="extend_on_hit", action="store_false", default=None, help="累犯再次出現時不自動延長封鎖期限。")
    p_sync.add_argument("--apply", action="store_true", help="實際寫入 iKuai 與狀態檔（預設僅預覽，不修改）。")
    p_sync.add_argument("--json", action="store_true", help="以 JSON 格式輸出結果至 stdout（日誌仍可寫入 --logfile）。")

    p_status = sub.add_parser("status", parents=[common], help="顯示目前封鎖中的 IP、開始與預計解封時間，以及與 iKuai 的同步狀態。")
    p_status.add_argument("--json", action="store_true", help="以 JSON 格式輸出狀態至 stdout。")

    p_expire = sub.add_parser("expire", parents=[common], help="僅清理已超過封鎖期限（TTL 到期）的 IP。")
    p_expire.add_argument("--apply", action="store_true", help="實際寫入 iKuai 與狀態檔（預設僅預覽，不修改）。")
    p_expire.add_argument("--json", action="store_true", help="以 JSON 格式輸出結果至 stdout（日誌仍可寫入 --logfile）。")

    p_unblock = sub.add_parser("unblock", parents=[common], help="手動解除指定 IP 或全部封鎖（--all）。")
    p_unblock.add_argument("ips", nargs="*", help="欲解除封鎖的 IPv4 位址。")
    p_unblock.add_argument("--all", action="store_true", help="解除目前管理中的所有封鎖 IP。")
    p_unblock.add_argument("--apply", action="store_true", help="實際寫入 iKuai 與狀態檔（預設僅預覽，不修改）。")
    p_unblock.add_argument("--json", action="store_true", help="以 JSON 格式輸出結果至 stdout（日誌仍可寫入 --logfile）。")

    args = parser.parse_args()
    LOG.set_level(args.log_level)
    if args.json:
        LOG.set_console_enabled(False)
    if args.logfile:
        LOG.configure_logfile(args.logfile)
    try:
        if args.command == "sync":
            return cmd_sync(args, cfg)
        if args.command == "status":
            return cmd_status(args, cfg)
        if args.command == "expire":
            return cmd_expire(args, cfg)
        if args.command == "unblock":
            return cmd_unblock(args, cfg)
    except RuntimeError as exc:
        LOG.error(str(exc))
        return 1
    finally:
        LOG.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
