#!/usr/bin/env python3
"""RFC 5424 console logger (stderr-only, zero log files, stdlib-only).

Format:
  <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA SEVERITY MSG

Example:
  <134>1 2026-12-27T13:18:30.123+08:00 host network_audit 24180 START [ctx@32473 mode="attack"] INFO 開始執行稽核
"""

from __future__ import annotations

import datetime
import os
import re
import socket
import sys
from typing import Any, Iterable, Mapping

TZ_TAIPEI = datetime.timezone(datetime.timedelta(hours=8))

# RFC 5424 severity numbers
SEV_EMERG = 0
SEV_ALERT = 1
SEV_CRIT = 2
SEV_ERR = 3
SEV_WARNING = 4
SEV_NOTICE = 5
SEV_INFO = 6
SEV_DEBUG = 7

SEV_NAMES: dict[int, str] = {
    SEV_EMERG: "EMERG",
    SEV_ALERT: "ALERT",
    SEV_CRIT: "CRIT",
    SEV_ERR: "ERR",
    SEV_WARNING: "WARNING",
    SEV_NOTICE: "NOTICE",
    SEV_INFO: "INFO",
    SEV_DEBUG: "DEBUG",
}

LEVEL_CHOICES: tuple[str, ...] = ("debug", "info", "notice", "warning", "error", "crit")

_LEVEL_MAP: dict[str, int] = {
    "debug": SEV_DEBUG,
    "info": SEV_INFO,
    "notice": SEV_NOTICE,
    "warning": SEV_WARNING,
    "warn": SEV_WARNING,
    "error": SEV_ERR,
    "err": SEV_ERR,
    "crit": SEV_CRIT,
    "critical": SEV_CRIT,
    "alert": SEV_ALERT,
    "emerg": SEV_EMERG,
}

_PRINTUSASCII_BAD_RE = re.compile(r"[^\x21-\x7e]")
_SD_NAME_BAD_RE = re.compile(r"[^\x21-\x7e]|[=\s\]\"]")
_CTRL_NL_RE = re.compile(r"[\r\n\x00]+")


def parse_level(level: str | int) -> int:
    if isinstance(level, int):
        return max(SEV_EMERG, min(SEV_DEBUG, level))
    key = str(level).strip().lower()
    if key in _LEVEL_MAP:
        return _LEVEL_MAP[key]
    raise ValueError(f"Unsupported log level: {level!r}")


def _sanitize_header_token(val: str, max_len: int) -> str:
    cleaned = _PRINTUSASCII_BAD_RE.sub("_", str(val or "").strip())
    if not cleaned:
        return "-"
    return cleaned[:max_len]


def _escape_sd_value(val: Any) -> str:
    s = _CTRL_NL_RE.sub(" ", str(val))
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def _format_sd(sd: Mapping[str, Any] | None, sd_id: str = "ctx@32473") -> str:
    if not sd:
        return "-"
    safe_id = _SD_NAME_BAD_RE.sub("_", str(sd_id))[:32] or "ctx@32473"
    parts: list[str] = []
    for k, v in sd.items():
        if v is None:
            continue
        safe_k = _SD_NAME_BAD_RE.sub("_", str(k))[:32]
        if not safe_k:
            continue
        parts.append(f'{safe_k}="{_escape_sd_value(v)}"')
    if not parts:
        return "-"
    return f"[{safe_id} {' '.join(parts)}]"


class SyslogLogger:
    """Emit RFC 5424 formatted single-line logs strictly to stderr (no files)."""

    def __init__(
        self,
        app_name: str,
        *,
        facility: int = 16,  # local0
        min_level: str | int = SEV_INFO,
        hostname: str | None = None,
        secrets: Iterable[str] = (),
        stream: Any = None,
    ) -> None:
        self.app_name = _sanitize_header_token(app_name, 48)
        self.facility = max(0, min(23, int(facility)))
        self.min_level = parse_level(min_level)
        if hostname is None:
            try:
                hostname = socket.gethostname()
            except OSError:
                hostname = "-"
        self.hostname = _sanitize_header_token(hostname, 255)
        self.procid = _sanitize_header_token(str(os.getpid()), 128)
        self._secrets: list[str] = []
        self._stream = stream
        for sec in secrets:
            self.register_secret(sec)

    def set_level(self, level: str | int) -> None:
        self.min_level = parse_level(level)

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

    def format_line(
        self,
        severity: int,
        message: str,
        *,
        msgid: str = "-",
        sd: Mapping[str, Any] | None = None,
    ) -> str:
        sev = max(SEV_EMERG, min(SEV_DEBUG, int(severity)))
        pri = self.facility * 8 + sev
        now = datetime.datetime.now(TZ_TAIPEI)
        ts = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}+08:00"
        safe_msgid = _sanitize_header_token(msgid, 32)
        redacted_sd: dict[str, Any] | None = None
        if sd:
            redacted_sd = {
                k: (self._redact(str(v)) if v is not None else None)
                for k, v in sd.items()
            }
        sd_str = _format_sd(redacted_sd)
        clean_msg = self._redact(_CTRL_NL_RE.sub(" ", str(message)).strip())
        sev_label = SEV_NAMES.get(sev, "INFO")
        return f"<{pri}>1 {ts} {self.hostname} {self.app_name} {self.procid} {safe_msgid} {sd_str} {sev_label} {clean_msg}"

    def emit(
        self,
        severity: int,
        message: str,
        *,
        msgid: str = "-",
        sd: Mapping[str, Any] | None = None,
    ) -> None:
        sev = max(SEV_EMERG, min(SEV_DEBUG, int(severity)))
        if sev > self.min_level:
            return
        line = self.format_line(sev, message, msgid=msgid, sd=sd)
        target = self._stream if self._stream is not None else sys.stderr
        target.write(line + "\n")
        if hasattr(target, "flush"):
            target.flush()

    def debug(self, message: str, *, msgid: str = "-", sd: Mapping[str, Any] | None = None) -> None:
        self.emit(SEV_DEBUG, message, msgid=msgid, sd=sd)

    def info(self, message: str, *, msgid: str = "-", sd: Mapping[str, Any] | None = None) -> None:
        self.emit(SEV_INFO, message, msgid=msgid, sd=sd)

    def notice(self, message: str, *, msgid: str = "-", sd: Mapping[str, Any] | None = None) -> None:
        self.emit(SEV_NOTICE, message, msgid=msgid, sd=sd)

    def warning(self, message: str, *, msgid: str = "-", sd: Mapping[str, Any] | None = None) -> None:
        self.emit(SEV_WARNING, message, msgid=msgid, sd=sd)

    def error(self, message: str, *, msgid: str = "-", sd: Mapping[str, Any] | None = None) -> None:
        self.emit(SEV_ERR, message, msgid=msgid, sd=sd)

    def critical(self, message: str, *, msgid: str = "-", sd: Mapping[str, Any] | None = None) -> None:
        self.emit(SEV_CRIT, message, msgid=msgid, sd=sd)


def add_log_level_arg(parser: Any, default: str = "info") -> None:
    """Register standard --log-level argument on an argparse.ArgumentParser."""
    parser.add_argument(
        "--log-level",
        choices=LEVEL_CHOICES,
        default=default,
        help=f"RFC 5424 console 日誌等級（輸出至 stderr，不寫檔；預設：{default}）。",
    )
