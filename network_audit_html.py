#!/usr/bin/env python3
"""Offline self-contained SOC-style HTML report renderer for network_audit.py.

Design architecture:
- Option C Split-Pane Triage Command layout (left sticky traffic-light triage rail + right Bento canvas)
- Built-in Option A Dark (SOC Midnight Ops) & Option B Light (Swiss Clinical Brief) dual theme switch
- Attack report: 48h 10-minute SVG trend chart with every-1-hour vertical dashed lines, peak context card,
  separated P2P/BT (6888) & DNAT hits, deduplicated expandable local logs, folded NTP false positives,
  fixed Scamalytics N/A vs 0/low, TWNIC org attribution, and delta_vs_prev badges.
- Group report: Beacon noise-reduction before/after comparison chart with every-1-hour vertical dashed lines,
  strict CV <= 0.5 + known vendor whitelisting (with defensive LY Corporation fallback),
  3-tier DNS bypass classification (Plaintext :53 / DoT :853 / DoH :443) + iKuai/OpenWrt guide,
  per-device hourly_nat_counts charts, and Simplified->Traditional iKuai category mapping.
- Index page: Offline SVG World Threat Map powered by latest Attack report (bubbles + arcs + Top 10 sync)
  and traffic-light report directory cards.

Zero external CDN calls — all CSS, SVG charts, world map, and vanilla JS are embedded inline.
All untrusted strings (domains, hostnames, orgs, log lines, CIDRs) are HTML-escaped.
"""

from __future__ import annotations

import argparse
import datetime
import html
import json
import logging
import math
import os
import re
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any

# --- Inlined human-readable Traditional Chinese logger (stdout + optional --logfile, no RFC 5424) ---
import datetime as _hl_dt

_HL_LEVEL_ORDER = {
    "debug": 10, "info": 20, "ok": 20, "skip": 20, "notice": 20, "summary": 20,
    "warning": 30, "warn": 30, "error": 40, "err": 40, "crit": 50, "critical": 50,
}
_LEVEL_CHOICES: tuple[str, ...] = ("debug", "info", "notice", "warning", "error", "crit")
_HL_TAG_MAP = {
    "debug": "[DEBUG]", "info": "[INFO]", "notice": "[INFO]", "ok": "[OK]", "skip": "[SKIP]",
    "warning": "[WARNING]", "warn": "[WARNING]", "error": "[ERROR]", "err": "[ERROR]",
    "crit": "[ERROR]", "critical": "[ERROR]", "summary": "[SUMMARY]",
}
_HL_NL_RE = re.compile(r"[\r\n\x00]+")


def _hl_now_ts() -> str:
    return _hl_dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")


def _hl_file_stamp() -> str:
    return _hl_dt.datetime.now().astimezone().strftime("%Y%m%d_%H%M%S")


class HumanLogger:
    """Plain-text Traditional Chinese logger mirroring stdout and optional --logfile."""

    def __init__(self, name: str) -> None:
        self.app_name = str(name or Path(sys.argv[0]).stem or "network_audit_html")
        self.min_level = 20
        self._log_file: Any = None
        self.log_path: Path | None = None
        self._start_stamp = _hl_file_stamp()

    def set_level(self, level: str) -> None:
        self.min_level = _HL_LEVEL_ORDER.get(str(level or "info").strip().lower(), 20)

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
            sys.stdout.write(f"{_hl_now_ts()} [ERROR] 無法建立或寫入日誌檔：{path}（{exc}）\n")
            sys.stdout.flush()
            raise SystemExit(2)

    def close(self) -> None:
        if self._log_file is not None:
            try:
                self._log_file.close()
            except OSError:
                pass
            self._log_file = None

    def _emit(self, level: str, msg: str) -> None:
        key = str(level).strip().lower()
        if _HL_LEVEL_ORDER.get(key, 20) < self.min_level:
            return
        tag = _HL_TAG_MAP.get(key, "[INFO]")
        clean_msg = _HL_NL_RE.sub(" ", str(msg)).strip()
        payload = f"{_hl_now_ts()} {tag} {clean_msg}\n"
        sys.stdout.write(payload)
        sys.stdout.flush()
        if self._log_file is not None:
            try:
                self._log_file.write(payload)
                self._log_file.flush()
            except OSError:
                pass

    def debug(self, msg: str, **_: Any) -> None:
        self._emit("debug", msg)

    def info(self, msg: str, **_: Any) -> None:
        self._emit("info", msg)

    def ok(self, msg: str, **_: Any) -> None:
        self._emit("ok", msg)

    def skip(self, msg: str, **_: Any) -> None:
        self._emit("skip", msg)

    def notice(self, msg: str, **_: Any) -> None:
        self._emit("notice", msg)

    def warning(self, msg: str, **_: Any) -> None:
        self._emit("warning", msg)

    def error(self, msg: str, **_: Any) -> None:
        self._emit("error", msg)

    def critical(self, msg: str, **_: Any) -> None:
        self._emit("critical", msg)


def add_log_level_arg(parser: argparse.ArgumentParser, default: str = "info") -> None:
    parser.add_argument(
        "--log-level",
        choices=_LEVEL_CHOICES,
        default=default,
        help=f"主控台與日誌檔輸出等級（預設：{default}）。",
    )
    parser.add_argument(
        "--logfile",
        default=None,
        help="選填日誌檔路徑，支援 {program} 與 {timestamp}（例：logs/{program}_{timestamp}.log）；未指定則不寫檔。",
    )


SyslogLogger = HumanLogger
# --- End inlined human-readable logger ---


# ISO-3166-1 alpha-2 (zh-TW) lookup table (source: Wikipedia)
_GEO_CC_ZH: dict[str, str] = {
    'AD': '安道爾', 'AE': '阿聯酋', 'AF': '阿富汗', 'AG': '安地卡及巴布達',
    'AI': '安圭拉', 'AL': '阿爾巴尼亞', 'AM': '亞美尼亞', 'AO': '安哥拉',
    'AQ': '南極洲', 'AR': '阿根廷', 'AS': '美屬薩摩亞', 'AT': '奧地利',
    'AU': '澳洲', 'AW': '荷屬阿魯巴', 'AX': '奧蘭', 'AZ': '亞塞拜然',
    'BA': '波士尼亞與赫塞哥維納', 'BB': '巴貝多', 'BD': '孟加拉', 'BE': '比利時',
    'BF': '布吉納法索', 'BG': '保加利亞', 'BH': '巴林', 'BI': '蒲隆地',
    'BJ': '貝南', 'BL': '聖巴瑟米', 'BM': '百慕達', 'BN': '汶萊',
    'BO': '玻利維亞', 'BQ': '荷蘭加勒比區', 'BR': '巴西', 'BS': '巴哈馬',
    'BT': '不丹', 'BV': '布韋島', 'BW': '波札那', 'BY': '白俄羅斯',
    'BZ': '貝里斯', 'CA': '加拿大', 'CC': '科科斯（基林）群島', 'CD': '剛果民主共和國',
    'CF': '中非共和國', 'CG': '剛果共和國', 'CH': '瑞士', 'CI': '象牙海岸',
    'CK': '庫克群島', 'CL': '智利', 'CM': '喀麥隆', 'CN': '中國',
    'CO': '哥倫比亞', 'CR': '哥斯大黎加', 'CU': '古巴', 'CV': '維德角',
    'CW': '庫拉索', 'CX': '聖誕島', 'CY': '賽普勒斯', 'CZ': '捷克',
    'DE': '德國', 'DJ': '吉布地', 'DK': '丹麥', 'DM': '多米尼克',
    'DO': '多明尼加', 'DZ': '阿爾及利亞', 'EC': '厄瓜多', 'EE': '愛沙尼亞',
    'EG': '埃及', 'EH': '西撒哈拉', 'ER': '厄利垂亞', 'ES': '西班牙',
    'ET': '衣索比亞', 'FI': '芬蘭', 'FJ': '斐濟', 'FK': '福克蘭群島',
    'FM': '密克羅尼西亞聯邦', 'FO': '法羅群島', 'FR': '法國', 'GA': '加彭',
    'GB': '英國', 'GD': '格瑞那達', 'GE': '喬治亞', 'GF': '法屬圭亞那',
    'GG': '根西', 'GH': '迦納', 'GI': '直布羅陀', 'GL': '格陵蘭',
    'GM': '甘比亞', 'GN': '幾內亞', 'GP': '瓜地洛普', 'GQ': '赤道幾內亞',
    'GR': '希臘', 'GS': '南喬治亞與南三明治群島', 'GT': '瓜地馬拉', 'GU': '關島',
    'GW': '幾內亞比索', 'GY': '蓋亞那', 'HK': '香港', 'HM': '赫德島和麥克唐納群島',
    'HN': '宏都拉斯', 'HR': '克羅埃西亞', 'HT': '海地', 'HU': '匈牙利',
    'ID': '印尼', 'IE': '愛爾蘭', 'IL': '以色列', 'IM': '曼島',
    'IN': '印度', 'IO': '英屬印度洋領地', 'IQ': '伊拉克', 'IR': '伊朗',
    'IS': '冰島', 'IT': '義大利', 'JE': '澤西', 'JM': '牙買加',
    'JO': '約旦', 'JP': '日本', 'KE': '肯亞', 'KG': '吉爾吉斯',
    'KH': '柬埔寨', 'KI': '吉里巴斯', 'KM': '葛摩', 'KN': '聖克里斯多福及尼維斯',
    'KP': '北韓', 'KR': '韓國', 'KW': '科威特', 'KY': '開曼群島',
    'KZ': '哈薩克', 'LA': '寮國', 'LB': '黎巴嫩', 'LC': '聖露西亞',
    'LI': '列支敦斯登', 'LK': '斯里蘭卡', 'LR': '賴比瑞亞', 'LS': '賴索托',
    'LT': '立陶宛', 'LU': '盧森堡', 'LV': '拉脫維亞', 'LY': '利比亞',
    'MA': '摩洛哥', 'MC': '摩納哥', 'MD': '摩爾多瓦', 'ME': '蒙特內哥羅',
    'MF': '法屬聖馬丁', 'MG': '馬達加斯加', 'MH': '馬紹爾群島', 'MK': '北馬其頓',
    'ML': '馬利', 'MM': '緬甸', 'MN': '蒙古', 'MO': '澳門',
    'MP': '北馬利安納群島', 'MQ': '馬丁尼克', 'MR': '茅利塔尼亞', 'MS': '蒙特塞拉特',
    'MT': '馬爾他', 'MU': '模里西斯', 'MV': '馬爾地夫', 'MW': '馬拉威',
    'MX': '墨西哥', 'MY': '馬來西亞', 'MZ': '莫三比克', 'NA': '納米比亞',
    'NC': '新喀里多尼亞', 'NE': '尼日', 'NF': '諾福克島', 'NG': '奈及利亞',
    'NI': '尼加拉瓜', 'NL': '荷蘭', 'NO': '挪威', 'NP': '尼泊爾',
    'NR': '諾魯', 'NU': '紐埃', 'NZ': '紐西蘭', 'OM': '阿曼',
    'PA': '巴拿馬', 'PE': '秘魯', 'PF': '法屬玻里尼西亞', 'PG': '巴布亞紐幾內亞',
    'PH': '菲律賓', 'PK': '巴基斯坦', 'PL': '波蘭', 'PM': '聖皮埃與密克隆',
    'PN': '皮特凱恩群島', 'PR': '波多黎各', 'PS': '巴勒斯坦', 'PT': '葡萄牙',
    'PW': '帛琉', 'PY': '巴拉圭', 'QA': '卡達', 'RE': '留尼旺',
    'RO': '羅馬尼亞', 'RS': '塞爾維亞', 'RU': '俄羅斯', 'RW': '盧安達',
    'SA': '沙烏地阿拉伯', 'SB': '索羅門群島', 'SC': '塞席爾', 'SD': '蘇丹',
    'SE': '瑞典', 'SG': '新加坡', 'SH': '聖赫倫那、阿森松與特里斯坦-達庫尼亞', 'SI': '斯洛維尼亞',
    'SJ': '斯瓦爾巴和揚馬延', 'SK': '斯洛伐克', 'SL': '獅子山', 'SM': '聖馬利諾',
    'SN': '塞內加爾', 'SO': '索馬利亞', 'SR': '蘇利南', 'SS': '南蘇丹',
    'ST': '聖多美普林西比', 'SV': '薩爾瓦多', 'SX': '荷屬聖馬丁', 'SY': '敘利亞',
    'SZ': '史瓦帝尼', 'TC': '土克斯及開科斯群島', 'TD': '查德', 'TF': '法屬南部和南極領地',
    'TG': '多哥', 'TH': '泰國', 'TJ': '塔吉克', 'TK': '托克勞',
    'TL': '東帝汶', 'TM': '土庫曼', 'TN': '突尼西亞', 'TO': '東加',
    'TR': '土耳其', 'TT': '千里達及托巴哥', 'TV': '吐瓦魯', 'TW': '台灣',
    'TZ': '坦尚尼亞', 'UA': '烏克蘭', 'UG': '烏干達', 'UM': '美國本土外小島嶼',
    'US': '美國', 'UY': '烏拉圭', 'UZ': '烏茲別克', 'VA': '梵蒂岡',
    'VC': '聖文森及格瑞那丁', 'VE': '委內瑞拉', 'VG': '英屬維京群島', 'VI': '美屬維京群島',
    'VN': '越南', 'VU': '萬那杜', 'WF': '瓦利斯和富圖納', 'WS': '薩摩亞',
    'YE': '葉門', 'YT': '馬約特', 'ZA': '南非', 'ZM': '尚比亞',
    'ZW': '辛巴威',
}


def _geo_country_zh(cc: str | None, fallback: str | None = None) -> str:
    code = (cc or "").strip().upper()
    if code in _GEO_CC_ZH:
        return _GEO_CC_ZH[code]
    return (fallback or code or "-").strip()


TZ_TAIPEI = datetime.timezone(datetime.timedelta(hours=8))
LOG = SyslogLogger("network_audit_html")

_PALETTE = [
    "#38bdf8",  # cyan
    "#818cf8",  # indigo
    "#34d399",  # emerald
    "#fbbf24",  # amber
    "#fb7185",  # rose
    "#a78bfa",  # violet
    "#2dd4bf",  # teal
    "#f97316",  # orange
    "#60a5fa",  # blue
    "#e879f9",  # fuchsia
]

_PORT_LABELS: dict[str, str] = {
    "21": "FTP", "22": "SSH", "23": "Telnet", "25": "SMTP", "53": "DNS",
    "80": "HTTP", "110": "POP3", "123": "NTP", "135": "RPC", "139": "NetBIOS",
    "143": "IMAP", "161": "SNMP", "443": "HTTPS", "445": "SMB", "500": "IPsec/IKE",
    "853": "DoT", "1433": "MSSQL", "1521": "Oracle", "1701": "L2TP", "1723": "PPTP",
    "2222": "SSH-Alt", "3306": "MySQL", "3389": "RDP", "5000": "UPnP/Web",
    "5060": "SIP", "5432": "PostgreSQL", "5555": "ADB", "5900": "VNC",
    "6036": "Media/NVR", "6379": "Redis", "6888": "BT/Aria2", "8000": "HTTP-Alt",
    "8080": "HTTP-Alt", "8081": "HTTP-Alt", "8291": "Winbox", "8443": "HTTPS-Alt",
    "8766": "JAV-Pilot", "8888": "HTTP-Alt", "9200": "Elasticsearch", "9443": "HTTPS-Alt",
    "11510": "115Lite", "17000": "Game/VPN", "17001": "Game/VPN", "19999": "Netdata",
    "27017": "MongoDB", "34567": "DVR/NVR",
}

_HIGH_RISK_DNAT_PORTS = {
    "21", "22", "23", "135", "139", "445", "1433", "1521", "3306", "3389",
    "5432", "5555", "5900", "6379", "8291", "9200", "27017",
}

_IKUAI_ZH_TW: dict[str, str] = {
    "网络协议": "網路協定", "社交通讯": "社交通訊", "传输下载": "傳輸下載",
    "办公协作": "辦公協作", "未知应用": "未知應用", "生活服务": "生活服務",
    "效率工具": "效率工具", "休闲娱乐": "休閒娛樂", "网络游戏": "網路遊戲",
    "学习教育": "學習教育", "视频音频": "影音串流", "购物消费": "購物消費",
    "网页浏览": "網頁瀏覽", "系统更新": "系統更新", "安全防护": "安全防護",
    "金融财经": "金融財經", "云服务": "雲端服務", "邮件服务": "郵件服務",
    "影音播放": "影音播放", "新闻资讯": "新聞資訊", "远程控制": "遠端控制",
    "杀毒安全": "防毒安全", "即时通讯": "即時通訊", "网盘存储": "雲端硬碟",
}

_SCANNER_ORGS = re.compile(
    r"(censys|shodan|palo\s*alto|cortex|xpanse|modat|shadowserver|binaryedge|"
    r"rapid7|project\s*discovery|stretchoid|internet\s*census|onyphe|driftnet|"
    r"leakix|alpha\s*strike|fofa|zoomeye|netcraft)",
    re.I,
)

# Defensive fallback matching (fixes upstream `\bly\s*corp\b` missing "LY Corporation")
_KNOWN_VENDOR_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(google|youtube|1e100)\b", re.I), "Google Cloud / Push"),
    (re.compile(r"\b(apple|icloud|akamai)\b", re.I), "Apple / CDN"),
    (re.compile(r"\b(microsoft|azure|msn)\b", re.I), "Microsoft / Azure"),
    (re.compile(r"\b(meta|facebook|instagram|whatsapp)\b", re.I), "Meta / Social"),
    (re.compile(r"\bcloudflare\b", re.I), "Cloudflare"),
    (re.compile(r"\b(amazon|aws|cloudfront)\b", re.I), "AWS / CloudFront"),
    (re.compile(r"\bfastly\b", re.I), "Fastly CDN"),
    (re.compile(r"\b(line|ly\s*corp(?:oration)?|naver)\b", re.I), "LINE"),
    (re.compile(r"\b(tencent|qq|wechat|dnspod)\b", re.I), "Tencent"),
    (re.compile(r"\b(alibaba|aliyun|alicloud|taobao|alipay)\b", re.I), "Alibaba Cloud"),
]

_CN_OR_NONMAIN_DNS_RE = re.compile(r"(114dns|alidns|dnspod|\(cn\)|114\.114\.114|223\.[56]\.)", re.I)

# Simplified Equirectangular world landmass polygons [lon, lat] for offline SVG world map
_WORLD_LAND_POLYS: list[list[tuple[float, float]]] = [
    [(-168, 66), (-162, 70), (-140, 70), (-125, 71), (-105, 69), (-94, 63), (-82, 64), (-76, 61),
     (-65, 60), (-56, 52), (-60, 46), (-67, 45), (-70, 41), (-75, 35), (-81, 25), (-83, 29),
     (-90, 29), (-97, 26), (-97, 19), (-87, 21), (-83, 10), (-78, 8), (-84, 10), (-92, 15),
     (-105, 20), (-112, 24), (-117, 32), (-124, 40), (-124, 49), (-135, 57), (-152, 60), (-165, 61)],
    [(-52, 60), (-42, 60), (-34, 68), (-20, 76), (-22, 82), (-42, 83), (-60, 78), (-56, 68)],
    [(-78, 9), (-72, 11), (-62, 10), (-50, 0), (-35, -6), (-38, -14), (-42, -23), (-52, -33),
     (-65, -42), (-67, -55), (-74, -52), (-73, -40), (-71, -18), (-81, -5), (-79, 3)],
    [(-9, 37), (-9, 43), (-2, 44), (-4, 48), (2, 51), (8, 54), (10, 58), (5, 61), (14, 68),
     (28, 71), (32, 69), (28, 60), (22, 60), (24, 57), (18, 54), (14, 54), (22, 50), (28, 46),
     (29, 41), (24, 37), (19, 40), (15, 38), (12, 44), (6, 43), (0, 39), (-5, 36)],
    [(-6, 50), (1, 51), (0, 54), (-2, 58), (-6, 57), (-5, 52)],
    [(-24, 64), (-14, 64), (-15, 66), (-23, 66)],
    [(-17, 15), (-13, 27), (-6, 35), (10, 37), (11, 33), (25, 31), (33, 31), (43, 12), (51, 11),
     (41, -2), (40, -15), (35, -25), (28, -33), (18, -34), (14, -22), (12, -6), (9, 4), (-8, 5), (-16, 11)],
    [(44, -25), (47, -25), (50, -15), (47, -13), (44, -20)],
    [(29, 41), (36, 37), (35, 31), (40, 20), (44, 13), (59, 22), (56, 26), (50, 29), (62, 25),
     (68, 23), (73, 19), (77, 8), (81, 16), (88, 22), (92, 21), (98, 16), (101, 8), (104, 1),
     (103, 6), (100, 13), (105, 10), (109, 13), (108, 21), (114, 22), (121, 25), (122, 31),
     (120, 36), (122, 40), (126, 35), (129, 35), (130, 42), (141, 53), (160, 60), (170, 66),
     (178, 66), (165, 70), (135, 72), (105, 76), (80, 73), (62, 69), (44, 67), (32, 69), (35, 55), (40, 46), (38, 44)],
    [(130, 31), (136, 34), (141, 38), (145, 44), (140, 42), (136, 37), (131, 34)],
    [(120.2, 22.0), (121.6, 22.5), (122.0, 25.1), (121.0, 25.2), (120.1, 23.5)],
    [(120, 18), (123, 14), (126, 7), (122, 7), (120, 14)],
    [(95, 5), (104, -5), (106, -6), (102, -1)],
    [(105, -6), (115, -8), (114, -7), (106, -5.8)],
    [(109, 1), (118, 5), (119, -3), (112, -3)],
    [(114, -22), (122, -17), (131, -12), (136, -12), (142, -11), (146, -19), (153, -28),
     (150, -37), (140, -38), (135, -34), (125, -33), (115, -34), (113, -26)],
    [(167, -46), (172, -42), (178, -37), (174, -35), (172, -40), (166, -45)],
]

# Country centroids (lat, lon) covering all major & long-tail ISO-2 codes
_COUNTRY_COORDS: dict[str, tuple[float, float]] = {
    "AD": (42.5, 1.5), "AE": (24.0, 54.0), "AF": (33.9, 67.7), "AL": (41.2, 20.2), "AM": (40.1, 45.0),
    "AO": (-11.2, 17.9), "AR": (-38.4, -63.6), "AT": (47.5, 14.6), "AU": (-25.3, 133.8), "AZ": (40.1, 47.6),
    "BA": (43.9, 17.7), "BD": (23.7, 90.4), "BE": (50.8, 4.5), "BG": (42.7, 25.5), "BH": (26.0, 50.6),
    "BN": (4.5, 114.7), "BO": (-16.3, -63.6), "BR": (-14.2, -51.9), "BS": (25.0, -77.4), "BT": (27.5, 90.4),
    "BY": (53.7, 27.9), "BZ": (17.2, -88.5), "CA": (56.1, -106.3), "CD": (-4.0, 21.8), "CH": (46.8, 8.2),
    "CI": (7.5, -5.5), "CL": (-35.7, -71.5), "CM": (7.4, 12.4), "CN": (35.9, 104.2), "CO": (4.6, -74.3),
    "CR": (9.7, -83.8), "CU": (21.5, -77.8), "CY": (35.1, 33.4), "CZ": (49.8, 15.5), "DE": (51.2, 10.4),
    "DK": (56.3, 9.5), "DO": (18.7, -70.2), "DZ": (28.0, 1.7), "EC": (-1.8, -78.2), "EE": (58.6, 25.0),
    "EG": (26.8, 30.8), "ES": (40.5, -3.7), "ET": (9.1, 40.5), "FI": (64.0, 26.0), "FJ": (-17.7, 178.0),
    "FR": (46.6, 2.2), "GB": (54.0, -2.0), "GE": (42.3, 43.4), "GH": (7.9, -1.0), "GI": (36.1, -5.3),
    "GR": (39.1, 21.8), "GT": (15.8, -90.2), "GU": (13.4, 144.8), "HK": (22.3, 114.2), "HN": (15.2, -86.2),
    "HR": (45.1, 15.2), "HU": (47.2, 19.5), "ID": (-2.5, 118.0), "IE": (53.4, -8.2), "IL": (31.5, 34.8),
    "IN": (20.6, 78.9), "IQ": (33.2, 43.7), "IR": (32.4, 53.7), "IS": (64.9, -19.0), "IT": (41.9, 12.6),
    "JM": (18.1, -77.3), "JO": (30.6, 36.2), "JP": (36.2, 138.3), "KE": (-0.0, 37.9), "KG": (41.2, 74.8),
    "KH": (12.6, 105.0), "KR": (36.5, 127.8), "KW": (29.3, 47.5), "KY": (19.3, -81.3), "KZ": (48.0, 67.0),
    "LA": (19.9, 102.5), "LB": (33.9, 35.9), "LI": (47.2, 9.6), "LK": (7.9, 80.8), "LT": (55.2, 23.9),
    "LU": (49.8, 6.1), "LV": (56.9, 24.6), "LY": (26.3, 17.2), "MA": (31.8, -7.1), "MC": (43.7, 7.4),
    "MD": (47.4, 28.4), "ME": (42.7, 19.4), "MK": (41.6, 21.7), "MM": (21.9, 95.9), "MN": (46.9, 103.8),
    "MO": (22.2, 113.5), "MT": (35.9, 14.4), "MU": (-20.3, 57.6), "MV": (3.2, 73.2), "MX": (23.6, -102.6),
    "MY": (4.2, 101.9), "NG": (9.1, 8.7), "NI": (12.9, -85.2), "NL": (52.1, 5.3), "NO": (60.5, 8.5),
    "NP": (28.4, 84.1), "NZ": (-40.9, 174.9), "OM": (21.5, 55.9), "PA": (8.5, -80.8), "PE": (-9.2, -75.0),
    "PG": (-6.3, 143.9), "PH": (12.9, 121.8), "PK": (30.4, 69.3), "PL": (51.9, 19.1), "PR": (18.2, -66.6),
    "PS": (31.9, 35.2), "PT": (39.4, -8.2), "PY": (-23.4, -58.4), "QA": (25.4, 51.2), "RO": (45.9, 25.0),
    "RS": (44.0, 21.0), "RU": (61.5, 95.0), "SA": (23.9, 45.1), "SC": (-4.7, 55.5), "SE": (60.1, 18.6),
    "SG": (1.35, 103.8), "SI": (46.2, 14.9), "SK": (48.7, 19.7), "SN": (14.5, -14.5), "SV": (13.8, -88.9),
    "SY": (34.8, 39.0), "TH": (15.9, 100.9), "TJ": (38.9, 71.3), "TM": (39.0, 59.6), "TN": (33.9, 9.5),
    "TR": (39.0, 35.2), "TT": (10.7, -61.2), "TW": (23.7, 121.0), "TZ": (-6.4, 34.9), "UA": (48.4, 31.2),
    "UG": (1.4, 32.3), "US": (39.8, -98.6), "UY": (-32.5, -55.8), "UZ": (41.4, 64.6), "VE": (6.4, -66.6),
    "VG": (18.4, -64.6), "VN": (16.0, 106.7), "VU": (-15.4, 167.0), "YE": (15.6, 48.5), "ZA": (-30.6, 22.9),
    "ZM": (-13.1, 27.8), "ZW": (-19.0, 29.2),
}

# Label offsets (dx, dy) for crowded Europe / East Asia clusters
_MAP_LABEL_OFFSETS: dict[str, tuple[float, float] | None] = {
    "TW": None,  # Labeled by target WAN callout
    "GB": (-30.0, -8.0), "NL": (-16.0, -14.0), "BE": (-24.0, 4.0),
    "DE": (15.0, -8.0), "FR": (-20.0, 14.0), "AD": (-16.0, 22.0),
    "BG": (14.0, 10.0), "KZ": (14.0, 4.0), "HK": (-26.0, 6.0),
    "SG": (14.0, 6.0), "VU": (12.0, 4.0), "US": (-26.0, -12.0), "CA": (-22.0, -12.0),
}


# ---------------------------------------------------------------------------
# Basic formatting, localization & safe JSON helpers
# ---------------------------------------------------------------------------

def _e(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def _safe_json_script(obj: Any) -> str:
    """Serialize JSON safely for embedding inside <script type='application/json'>."""
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")


def _decode_name(val: Any) -> str:
    s = "" if val is None else str(val)
    if "%" in s and re.search(r"%[0-9A-Fa-f]{2}", s):
        try:
            return urllib.parse.unquote(s)
        except Exception:
            return s
    return s


def _zh_cat(name: Any) -> str:
    s = "" if name is None else str(name)
    return _IKUAI_ZH_TW.get(s, s)


def _zh_country(cc: str | None, existing: str | None = None) -> str:
    code = (cc or "").strip().upper()
    if existing and not str(existing).isascii():
        return str(existing)
    if code:
        return _geo_country_zh(code, existing)
    return str(existing or "-")


def _fmt_int(val: Any) -> str:
    try:
        return f"{int(val):,}"
    except (TypeError, ValueError):
        return "0"


def _fmt_bytes(val: Any) -> str:
    try:
        n = float(val or 0)
    except (TypeError, ValueError):
        return "0 B"
    if n <= 0:
        return "0 B"
    for unit, div in (("TiB", 1024**4), ("GiB", 1024**3), ("MiB", 1024**2), ("KiB", 1024)):
        if n >= div:
            return f"{n / div:.2f} {unit}"
    return f"{int(n)} B"


def _parse_dt(ts: Any) -> datetime.datetime | None:
    if not ts:
        return None
    s = str(ts).strip()
    if not s:
        return None
    try:
        dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=TZ_TAIPEI)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d %H"):
        try:
            return datetime.datetime.strptime(s[:len(fmt) + 2], fmt).replace(tzinfo=TZ_TAIPEI)
        except ValueError:
            continue
    return None


def _fmt_ts(ts: Any, short: bool = False) -> str:
    dt = _parse_dt(ts)
    if not dt:
        return str(ts or "-")
    dt_tw = dt.astimezone(TZ_TAIPEI)
    return dt_tw.strftime("%m-%d %H:%M") if short else dt_tw.strftime("%Y-%m-%d %H:%M:%S")


def _fmt_twnic(geo: dict | None) -> str:
    if not geo:
        return ""
    parts: list[str] = []
    u1 = str(geo.get("單位名稱") or "").strip()
    u2 = str(geo.get("ASN單位") or "").strip()
    if u1:
        parts.append(u1)
    if u2 and u2 != u1:
        parts.append(u2)
    return " / ".join(parts)


def _detect_vendor(existing: Any, org: str = "", as_name: str = "") -> str | None:
    if existing:
        return str(existing)
    blob = f"{org} {as_name}".strip()
    if not blob:
        return None
    for pat, label in _KNOWN_VENDOR_PATTERNS:
        if pat.search(blob):
            return label
    return None


def _classify_org(org: str, as_name: str) -> tuple[str, str]:
    txt = f"{org} {as_name}"
    if _SCANNER_ORGS.search(txt):
        return "商業測繪平台", "tag-scanner"
    if txt.strip():
        return "機房 / VPS / ISP", "tag-vps"
    return "未知", "tag-na"


def _copy_btn(val: str) -> str:
    esc = _e(val)
    return (
        f'<button type="button" class="copy-btn" data-copy="{esc}" title="複製">'
        f'<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2">'
        f'<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>'
        f'</svg></button>'
    )


def _ipsum_badge(score: int | None) -> str:
    sc = int(score or 0)
    if sc <= 0:
        return '<span class="muted">-</span>'
    if sc >= 5:
        return f'<span class="tag tag-danger nowrap">威脅等級 {sc}</span>'
    if sc >= 3:
        return f'<span class="tag tag-warn nowrap">威脅等級 {sc}</span>'
    return f'<span class="tag tag-neutral nowrap">威脅等級 {sc}</span>'


def _scam_sort_val(info: dict | None) -> int:
    if not info:
        return -1
    status = info.get("status")
    if status is not None and status != "ok":
        return -1
    raw = info.get("score")
    if raw is None:
        return -1
    try:
        iv = int(raw)
    except (TypeError, ValueError):
        return -1
    return iv if iv >= 0 else -1


def _scam_score_cell(info: dict | None) -> str:
    sc = _scam_sort_val(info)
    if sc < 0:
        return '<span class="tag tag-na nowrap" title="未查詢或查無 Scamalytics 資料">N/A</span>'
    sc = min(100, sc)
    risk = str((info or {}).get("risk") or "")
    color = "var(--danger)" if sc >= 75 else "var(--warn)" if sc >= 60 else "var(--accent)" if sc >= 20 else "var(--ok)"
    return (
        f'<div class="scam-cell">'
        f'<div class="scam-head"><b style="color:{color}">{sc}</b><span class="muted">{_e(risk)}</span></div>'
        f'<div class="hbar-track" style="height:5px"><div class="hbar-fill" style="width:{sc}%;background:{color}"></div></div>'
        f'</div>'
    )


def _anon_tags(info: dict | None) -> str:
    if not info:
        return '<span class="muted">-</span>'
    tags: list[str] = []
    if info.get("is_tor"):
        tags.append('<span class="tag tag-danger nowrap">Tor</span>')
    if info.get("is_vpn"):
        tags.append('<span class="tag tag-warn nowrap">VPN</span>')
    if info.get("is_proxy"):
        tags.append('<span class="tag tag-warn nowrap">Proxy</span>')
    if info.get("is_datacenter"):
        tags.append('<span class="tag tag-vps nowrap">DC</span>')
    return " ".join(tags) or '<span class="muted">-</span>'


def _signal_bars(sig: Any) -> str:
    try:
        dbm = int(str(sig).replace("dBm", "").strip())
    except ValueError:
        return ""
    if dbm >= -55:
        lvl, cls = 4, "on"
    elif dbm >= -67:
        lvl, cls = 3, "on"
    elif dbm >= -75:
        lvl, cls = 2, "mid"
    else:
        lvl, cls = 1, "low"
    heights = (5, 8, 11, 14)
    bars = "".join(f'<i class="{cls if i < lvl else ""}" style="height:{heights[i]}px"></i>' for i in range(4))
    return f'<span class="sig-bar" title="{_e(dbm)} dBm">{bars}</span>'


def _traffic_light_html(light: str, label: str, large: bool = False) -> str:
    cls = "tl-red" if light == "red" else "tl-yellow" if light == "yellow" else "tl-green"
    sz = " tl-lg" if large else ""
    return (
        f'<span class="tl-badge {cls}{sz}">'
        f'<span class="tl-dots">'
        f'<i class="tl-d-r{" on" if light == "red" else ""}"></i>'
        f'<i class="tl-d-y{" on" if light == "yellow" else ""}"></i>'
        f'<i class="tl-d-g{" on" if light == "green" else ""}"></i>'
        f'</span>'
        f'<span>{_e(label)}</span>'
        f'</span>'
    )


# ---------------------------------------------------------------------------
# Reusable inline SVG & HTML chart renderers
# ---------------------------------------------------------------------------

def _svg_donut(items: list[tuple[str, float, str]], center_top: str, center_sub: str, size: int = 186) -> str:
    total = sum(max(0.0, v) for _, v, _ in items)
    r = size * 0.36
    cx = cy = size / 2
    circ = 2 * math.pi * r
    stroke_w = size * 0.13
    if total <= 0:
        return (
            f'<div class="donut-wrap"><svg viewBox="0 0 {size} {size}" width="{size}" height="{size}">'
            f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="var(--track)" stroke-width="{stroke_w}"/>'
            f'<text x="{cx}" y="{cy}" text-anchor="middle" dominant-baseline="middle" fill="var(--muted)" font-size="12">無資料</text>'
            f'</svg></div>'
        )
    parts = [f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="var(--track)" stroke-width="{stroke_w}"/>']
    offset = 0.0
    for idx, (label, val, detail) in enumerate(items):
        if val <= 0:
            continue
        frac = val / total
        seg = frac * circ
        color = _PALETTE[idx % len(_PALETTE)]
        tip = _e(f"{label}: {detail} ({frac * 100:.1f}%)")
        parts.append(
            f'<circle class="donut-seg" cx="{cx}" cy="{cy}" r="{r}" fill="none" '
            f'stroke="{color}" stroke-width="{stroke_w}" '
            f'stroke-dasharray="{seg:.2f} {circ:.2f}" stroke-dashoffset="{-offset:.2f}" '
            f'transform="rotate(-90 {cx} {cy})" data-tip="{tip}"/>'
        )
        offset += seg
    parts.append(
        f'<text x="{cx}" y="{cy - 6}" text-anchor="middle" class="donut-val">{_e(center_top)}</text>'
        f'<text x="{cx}" y="{cy + 14}" text-anchor="middle" class="donut-sub">{_e(center_sub)}</text>'
    )
    return f'<div class="donut-wrap"><svg viewBox="0 0 {size} {size}" width="{size}" height="{size}">{"".join(parts)}</svg></div>'


def _html_hbar_list(items: list[tuple[str, float, str, str, str]], max_val: float | None = None) -> str:
    """items: [(label, numeric_val, right_text, color_override, sub_text)]"""
    if not items:
        return '<div class="empty">暫無資料</div>'
    top = max_val if (max_val and max_val > 0) else max((v for _, v, _, _, _ in items), default=1.0) or 1.0
    rows = []
    for idx, (label, val, right_txt, color_override, sub_txt) in enumerate(items):
        pct = max(0.0, min(100.0, val / top * 100.0))
        color = color_override or _PALETTE[idx % len(_PALETTE)]
        tip = _e(f"{label} — {right_txt}" + (f" · {sub_txt}" if sub_txt else ""))
        sub_html = f'<div class="hbar-sub">{_e(sub_txt)}</div>' if sub_txt else ""
        rows.append(
            f'<div class="hbar-row" data-tip="{tip}">'
            f'<div class="hbar-head"><span class="hbar-label">'
            f'<span class="dot" style="background:{color}"></span>{_e(label)}</span>'
            f'<span class="hbar-val">{_e(right_txt)}</span></div>'
            f'<div class="hbar-track"><div class="hbar-fill" style="width:{pct:.2f}%;background:{color}"></div></div>'
            f'{sub_html}</div>'
        )
    return f'<div class="hbar-list">{"".join(rows)}</div>'


def _html_stacked_bar(items: list[tuple[str, float, str]]) -> str:
    total = sum(max(0.0, v) for _, v, _ in items)
    if total <= 0:
        return '<div class="empty">暫無資料</div>'
    segs, legend = [], []
    for idx, (label, val, disp) in enumerate(items):
        if val <= 0:
            continue
        pct = val / total * 100.0
        color = _PALETTE[idx % len(_PALETTE)]
        tip = _e(f"{label}: {disp} ({pct:.1f}%)")
        segs.append(f'<div class="stk-seg" style="width:{pct:.2f}%;background:{color}" data-tip="{tip}"></div>')
        legend.append(
            f'<span class="stk-leg"><span class="dot" style="background:{color}"></span>'
            f'{_e(label)} <b>{_e(disp)}</b> <span class="muted">({pct:.1f}%)</span></span>'
        )
    return f'<div class="stk-bar">{"".join(segs)}</div><div class="stk-legend">{"".join(legend)}</div>'


def _html_hourly_bars(history_by_hour: list[dict]) -> str:
    if not history_by_hour:
        return '<div class="empty">無 iKuai 分時段紀錄</div>'
    max_v = max((int(h.get("rate_sum") or 0) for h in history_by_hour), default=1) or 1
    bars = []
    for h in history_by_hour:
        hr = str(h.get("hour") or "")
        short_hr = hr[5:13] if len(hr) >= 13 else hr
        val = int(h.get("rate_sum") or 0)
        pct = max(3.0, val / max_v * 100.0) if val > 0 else 0.0
        top_p = ", ".join(f"{_zh_cat(k)}:{_fmt_bytes(v)}" for k, v in (h.get("top_protos") or {}).items())
        tip = _e(f"{hr} | 速率合計: {_fmt_bytes(val)}" + (f" | {top_p}" if top_p else ""))
        bars.append(
            f'<div class="spark-col" data-tip="{tip}">'
            f'<div class="spark-bar-wrap"><div class="spark-bar" style="height:{pct:.1f}%"></div></div>'
            f'<span class="spark-lbl">{_e(short_hr)}</span></div>'
        )
    return f'<div class="spark-chart">{"".join(bars)}</div>'


def _time_axis_grid(
    start_dt: datetime.datetime,
    end_dt: datetime.datetime,
    pad_l: float,
    plot_w: float,
    pad_t: float,
    plot_h: float,
    svg_h: float,
) -> tuple[str, str]:
    """Build midnight 00:00-06:00 bands + EVERY 1-HOUR vertical dashed lines & 6h labels."""
    total_sec = max(3600.0, (end_dt - start_dt).total_seconds())
    x_of = lambda dt: pad_l + max(0.0, min(1.0, (dt - start_dt).total_seconds() / total_sec)) * plot_w

    # Midnight shaded bands (00:00 - 06:00 local time)
    bands: list[str] = []
    day_cursor = start_dt.replace(hour=0, minute=0, second=0, microsecond=0)
    while day_cursor <= end_dt:
        m_start = max(start_dt, day_cursor)
        m_end = min(end_dt, day_cursor + datetime.timedelta(hours=6))
        if m_end > m_start:
            x1, x2 = x_of(m_start), x_of(m_end)
            if x2 - x1 > 10:
                bands.append(f'<rect x="{x1:.1f}" y="{pad_t}" width="{(x2 - x1):.1f}" height="{plot_h}" class="svg-midnight"/>')
                if x2 - x1 >= 52:
                    bands.append(
                        f'<text x="{(x1 + x2) / 2:.1f}" y="{pad_t + 12}" text-anchor="middle" '
                        f'fill="var(--muted)" font-size="9.5">深夜 00–06h</text>'
                    )
        day_cursor += datetime.timedelta(days=1)

    # Every 1-hour vertical dashed line
    lines: list[str] = []
    hr_cur = start_dt.replace(minute=0, second=0, microsecond=0)
    if hr_cur < start_dt:
        hr_cur += datetime.timedelta(hours=1)
    total_hours = total_sec / 3600.0
    label_step = 6 if total_hours <= 60 else 12
    last_label_x = -999.0
    while hr_cur <= end_dt:
        x = x_of(hr_cur)
        is_day = hr_cur.hour == 0
        is_major = (hr_cur.hour % label_step == 0)
        if is_day:
            cls, sw = "svg-grid-day", "1.35"
        elif is_major:
            cls, sw = "svg-grid-6h", "1.0"
        else:
            cls, sw = "svg-grid-1h", "0.8"
        lines.append(f'<line x1="{x:.1f}" y1="{pad_t}" x2="{x:.1f}" y2="{pad_t + plot_h}" class="{cls}" stroke-width="{sw}"/>')
        if (is_day or is_major) and (x - last_label_x) >= 64:
            lbl = hr_cur.strftime("%m-%d %H:00")
            fill = "var(--accent)" if is_day else "var(--muted)"
            fw = "700" if is_day else "400"
            lines.append(
                f'<text x="{x:.1f}" y="{svg_h - 10}" text-anchor="middle" fill="{fill}" '
                f'font-size="10" font-weight="{fw}" class="mono">{lbl}</text>'
            )
            last_label_x = x
        hr_cur += datetime.timedelta(hours=1)

    return "".join(bands), "".join(lines)


def _svg_attack_timeline(
    timeline_10m: list[dict],
    gaps: list[dict],
    peak_min: list[Any],
    span: list[Any],
    generated_at: str,
    tips: dict[str, str],
) -> str:
    if not timeline_10m:
        return '<div class="empty">無每 10 分鐘時間序列資料</div>'

    parsed: list[tuple[datetime.datetime, dict]] = []
    for row in timeline_10m:
        dt = _parse_dt(row.get("bucket"))
        if dt:
            parsed.append((dt, row))
    if not parsed:
        return '<div class="empty">無有效時間軸資料</div>'
    parsed.sort(key=lambda x: x[0])

    start_dt = _parse_dt(span[0]) or parsed[0][0]
    end_dt = _parse_dt(generated_at) or (parsed[-1][0] + datetime.timedelta(minutes=10))
    if parsed[0][0] < start_dt:
        start_dt = parsed[0][0]
    if parsed[-1][0] + datetime.timedelta(minutes=10) > end_dt:
        end_dt = parsed[-1][0] + datetime.timedelta(minutes=10)

    W, H = 840.0, 232.0
    pad_l, pad_r, pad_t, pad_b = 46.0, 34.0, 32.0, 34.0
    plot_w, plot_h = W - pad_l - pad_r, H - pad_t - pad_b
    total_sec = max(3600.0, (end_dt - start_dt).total_seconds())
    x_of = lambda dt: pad_l + max(0.0, min(1.0, (dt - start_dt).total_seconds() / total_sec)) * plot_w

    max_v = max((int(r.get("attack_count") or r.get("total") or 0) for _, r in parsed), default=10) or 10
    y_max = max(10, int(math.ceil(max_v * 1.15 / 10.0) * 10))
    y_of = lambda v: pad_t + plot_h * (1.0 - max(0.0, float(v)) / y_max)

    mid_bands, v_grid = _time_axis_grid(start_dt, end_dt, pad_l, plot_w, pad_t, plot_h, H)

    # Horizontal grid lines
    h_grid: list[str] = []
    for frac in (0.0, 0.33, 0.66, 1.0):
        val = int(round(y_max * frac))
        y = y_of(val)
        h_grid.append(f'<line x1="{pad_l}" y1="{y:.1f}" x2="{W - pad_r}" y2="{y:.1f}" class="svg-grid-h"/>')
        h_grid.append(f'<text x="{pad_l - 6}" y="{y + 3.5:.1f}" text-anchor="end" fill="var(--muted)" font-size="10" class="mono">{val:,}</text>')

    # Gap overlays
    gap_svg: list[str] = []
    for g in gaps:
        gd1, gd2 = _parse_dt(g.get("from")), _parse_dt(g.get("to"))
        if not gd1 or not gd2:
            continue
        gx1, gx2 = x_of(gd1), x_of(gd2)
        gw = max(8.0, gx2 - gx1)
        is_pending = str(g.get("status") or "") == "pending_sync"
        gtype = "待同步" if is_pending else {"head": "頭斷層", "tail": "尾斷層", "internal": "斷層"}.get(str(g.get("type") or ""), "斷層")
        gmin = g.get("gap_minutes") or 0
        gkey = f"atk-gap-{len(tips)}"
        if is_pending:
            nxt_txt = _fmt_ts(g.get("next_sync_at"), True) if g.get("next_sync_at") else "下次排程"
            tips[gkey] = f"<b>Syslog 待同步（{gmin} 分鐘）</b><br>{_e(_fmt_ts(gd1, True))} → {_e(_fmt_ts(gd2, True))}<br>預計下次同步：{_e(nxt_txt)}"
            fill_c, stroke_c, text_c = "rgba(148,163,184,0.12)", "var(--muted)", "var(--muted)"
        else:
            tips[gkey] = f"<b>Syslog {gtype}（{gmin} 分鐘）</b><br>{_e(_fmt_ts(gd1, True))} → {_e(_fmt_ts(gd2, True))}"
            fill_c, stroke_c, text_c = "rgba(251,191,36,0.16)", "var(--warn)", "var(--warn)"
        gap_svg.append(
            f'<rect x="{gx1:.1f}" y="{pad_t}" width="{gw:.1f}" height="{plot_h}" rx="3" '
            f'fill="{fill_c}" stroke="{stroke_c}" stroke-dasharray="4 3" data-tip-key="{gkey}"/>'
        )
        if gw >= 36:
            cx = gx1 + gw / 2
            gap_svg.append(f'<text x="{cx:.1f}" y="{pad_t + 36}" text-anchor="middle" fill="{text_c}" font-size="10" font-weight="700">{gtype}</text>')
            gap_svg.append(f'<text x="{cx:.1f}" y="{pad_t + 50}" text-anchor="middle" fill="{text_c}" font-size="9.5" class="mono">{gmin}m</text>')
        else:
            tx_lbl = max(pad_l + 60, gx1 - 6.0)
            gap_svg.append(f'<text x="{tx_lbl:.1f}" y="{pad_t + 30}" text-anchor="end" fill="{text_c}" font-size="10" font-weight="700" class="mono">{gtype} {gmin}m →</text>')

    # Curves + interactive hover slices
    atk_pts: list[str] = []
    p2p_pts: list[str] = []
    hover_rects: list[str] = []
    peak_xy: tuple[float, float, dict] | None = None
    max10m_xy: tuple[float, float, dict] | None = None
    has_p2p = any(int(r.get("p2p_count") or 0) > 0 for _, r in parsed)

    slice_w = max(2.2, plot_w / max(1, len(parsed)))
    for idx, (dt, r) in enumerate(parsed):
        x = x_of(dt + datetime.timedelta(minutes=5))
        ac = int(r.get("attack_count") if r.get("attack_count") is not None else (r.get("total") or 0))
        pc = int(r.get("p2p_count") or 0)
        ya = y_of(ac)
        yp = y_of(pc)
        cmd = "M" if idx == 0 else "L"
        atk_pts.append(f"{cmd}{x:.1f},{ya:.1f}")
        if has_p2p:
            p2p_pts.append(f"{cmd}{x:.1f},{yp:.1f}")
        if r.get("is_peak_bucket"):
            peak_xy = (x, ya, r)
        if max10m_xy is None or ac > int(max10m_xy[2].get("attack_count") if max10m_xy[2].get("attack_count") is not None else (max10m_xy[2].get("total") or 0)):
            max10m_xy = (x, ya, r)
        tkey = f"atk-b-{idx}"
        tp = str(r.get("top_port") or "-")
        tp_lbl = f" ({_PORT_LABELS[tp]})" if tp in _PORT_LABELS else ""
        tips[tkey] = (
            f"<div class='mono'><b>{_e(r.get('bucket'))}（10 分鐘）</b></div>"
            f"<div>攻擊探測：<b>{ac:,}</b> 次 · 獨立 IP：<b>{int(r.get('uniq_ips') or 0):,}</b></div>"
            f"<div>P2P/BT 6888：{pc:,} 次 · 熱門埠：<code>{_e(tp)}{_e(tp_lbl)}</code></div>"
        )
        hover_rects.append(
            f'<rect x="{x - slice_w / 2:.1f}" y="{pad_t}" width="{slice_w:.1f}" height="{plot_h}" '
            f'fill="transparent" class="svg-hit" data-tip-key="{tkey}"/>'
        )

    d_atk = " ".join(atk_pts)
    x_first = x_of(parsed[0][0] + datetime.timedelta(minutes=5))
    x_last = x_of(parsed[-1][0] + datetime.timedelta(minutes=5))
    d_area = f"{d_atk} L{x_last:.1f},{pad_t + plot_h:.1f} L{x_first:.1f},{pad_t + plot_h:.1f} Z"
    p2p_path = (
        f'<path d="{" ".join(p2p_pts)}" fill="none" stroke="var(--accent2)" stroke-width="1.6" stroke-dasharray="4 3"/>'
        if has_p2p
        else ""
    )

    peak_marker = ""
    peak_box_rect: tuple[float, float, float, float] | None = None
    if peak_xy:
        px, py, pr = peak_xy
        p_label = f"峰值 {int(peak_min[1] or 0):,}/分 · {str(peak_min[0] or pr.get('bucket'))[5:]}"
        box_w = 188.0
        bx = px + 10.0 if px + 10.0 + box_w < W - pad_r else px - box_w - 10.0
        by = max(pad_t + 2.0, py - 11.0)
        peak_box_rect = (bx, by, bx + box_w, by + 21.0)
        peak_marker = (
            f'<circle cx="{px:.1f}" cy="{py:.1f}" r="4.8" fill="var(--danger)" stroke="var(--card-solid)" stroke-width="2"/>'
            f'<rect x="{bx:.1f}" y="{by:.1f}" width="{box_w:.0f}" height="21" rx="6" fill="var(--tip-bg)" opacity="0.94"/>'
            f'<text x="{bx + 8:.1f}" y="{by + 14:.1f}" fill="#f8fafc" font-size="10.5" font-weight="600" class="mono">{_e(p_label)}</text>'
        )

    # Secondary grey marker for highest 10-minute bucket when distinct from 1-minute peak bucket
    max10m_marker = ""
    if max10m_xy:
        mx, my, mr = max10m_xy
        m_ac = int(mr.get("attack_count") if mr.get("attack_count") is not None else (mr.get("total") or 0))
        same_bucket = bool(peak_xy and str(mr.get("bucket")) == str(peak_xy[2].get("bucket")))
        if m_ac > 0 and not same_bucket:
            m_label = f"10m 最高 {m_ac:,} · {str(mr.get('bucket') or '')[5:]}"
            m_w = 198.0
            prefer_left = bool(peak_xy and mx < peak_xy[0]) or (mx + 10.0 + m_w > W - pad_r)
            mbx = (mx - m_w - 12.0) if (prefer_left and mx - m_w - 12.0 >= pad_l + 4.0) else min(W - pad_r - m_w, mx + 12.0)
            mby = max(pad_t + 2.0, my - 10.0)
            if peak_box_rect:
                px1, py1, px2, py2 = peak_box_rect
                if not (mbx + m_w < px1 or mbx > px2 or mby + 20.0 < py1 or mby > py2):
                    mby = max(pad_t + 2.0, py1 - 24.0)
            max10m_marker = (
                f'<circle cx="{mx:.1f}" cy="{my:.1f}" r="4.3" fill="var(--muted)" stroke="var(--card-solid)" stroke-width="2"/>'
                f'<rect x="{mbx:.1f}" y="{mby:.1f}" width="{m_w:.0f}" height="20" rx="6" fill="var(--card-solid)" stroke="var(--muted)" stroke-width="1" opacity="0.95"/>'
                f'<text x="{mbx + 8:.1f}" y="{mby + 13.5:.1f}" fill="var(--text)" font-size="10" font-weight="600" class="mono">{_e(m_label)}</text>'
            )

    return (
        f'<svg viewBox="0 0 {W:.0f} {H:.0f}" class="svg-chart">'
        f'<text x="{pad_l}" y="14" fill="var(--muted)" font-size="10">每 10 分鐘探測數（每條細虛線 ＝ 1 小時 · 藍色粗線 ＝ 跨日 00:00）</text>'
        f'{mid_bands}{v_grid}{"".join(h_grid)}{"".join(gap_svg)}'
        f'<path d="{d_area}" fill="var(--accent)" opacity="0.14"/>'
        f'<path d="{d_atk}" fill="none" stroke="var(--accent)" stroke-width="2" stroke-linejoin="round"/>'
        f'{p2p_path}{max10m_marker}{peak_marker}{"".join(hover_rects)}'
        f'</svg>'
    )


def _svg_beacon_1h_comparison(
    all_beacons: list[dict],
    gaps: list[dict],
    span: list[Any],
    generated_at: str,
    tips: dict[str, str],
) -> str:
    """Group report: Beacon noise-reduction before/after comparison with EVERY 1-HOUR vertical dashed lines."""
    start_dt = _parse_dt(span[0])
    end_dt = _parse_dt(generated_at) or _parse_dt(span[1])
    if not start_dt or not end_dt or end_dt <= start_dt:
        return '<div class="empty">無有效時間窗資料可供繪製心跳對比圖</div>'

    start_hr = start_dt.replace(minute=0, second=0, microsecond=0)
    end_hr = end_dt.replace(minute=0, second=0, microsecond=0) + datetime.timedelta(hours=1)
    hour_keys: list[tuple[str, datetime.datetime]] = []
    cur = start_hr
    while cur < end_hr:
        hour_keys.append((cur.strftime("%Y-%m-%d %H"), cur))
        cur += datetime.timedelta(hours=1)
    if not hour_keys:
        return '<div class="empty">無分時資料</div>'

    raw_by_hr: dict[str, int] = {k: 0 for k, _ in hour_keys}
    clean_by_hr: dict[str, int] = {k: 0 for k, _ in hour_keys}
    vendor_by_hr: dict[str, int] = {k: 0 for k, _ in hour_keys}
    clean_details: dict[str, list[str]] = {k: [] for k, _ in hour_keys}

    for b in all_beacons:
        hc = b.get("hourly_counts") or {}
        is_clean = bool(b.get("_is_actionable"))
        is_vendor_strict = bool(b.get("_is_vendor_strict"))
        for hk, cnt in hc.items():
            if hk not in raw_by_hr:
                continue
            iv = int(cnt or 0)
            raw_by_hr[hk] += iv
            if is_clean:
                clean_by_hr[hk] += iv
                if iv > 0:
                    clean_details[hk].append(f"{b['_owner_name']} → {b['dst_ip']} ({iv})")
            elif is_vendor_strict:
                vendor_by_hr[hk] += iv

    max_v = max(max(raw_by_hr.values(), default=0), 5)
    y_max = int(math.ceil(max_v * 1.18 / 5.0) * 5)

    W, H = 840.0, 246.0
    pad_l, pad_r, pad_t, pad_b = 44.0, 34.0, 32.0, 34.0
    plot_w, plot_h = W - pad_l - pad_r, H - pad_t - pad_b
    total_sec = max(3600.0, (end_hr - start_hr).total_seconds())
    x_of = lambda dt: pad_l + max(0.0, min(1.0, (dt - start_hr).total_seconds() / total_sec)) * plot_w
    y_of = lambda v: pad_t + plot_h * (1.0 - max(0.0, float(v)) / y_max)

    mid_bands, v_grid = _time_axis_grid(start_hr, end_hr, pad_l, plot_w, pad_t, plot_h, H)

    h_grid: list[str] = []
    for frac in (0.0, 0.33, 0.66, 1.0):
        val = int(round(y_max * frac))
        y = y_of(val)
        h_grid.append(f'<line x1="{pad_l}" y1="{y:.1f}" x2="{W - pad_r}" y2="{y:.1f}" class="svg-grid-h"/>')
        h_grid.append(f'<text x="{pad_l - 6}" y="{y + 3.5:.1f}" text-anchor="end" fill="var(--muted)" font-size="10" class="mono">{val:,}</text>')

    gap_svg: list[str] = []
    for g in gaps:
        gd1, gd2 = _parse_dt(g.get("from")), _parse_dt(g.get("to"))
        if not gd1 or not gd2:
            continue
        gx1, gx2 = x_of(gd1), x_of(gd2)
        gw = max(8.0, gx2 - gx1)
        is_pending = str(g.get("status") or "") == "pending_sync"
        gtype = "待同步" if is_pending else {"head": "頭斷層", "tail": "尾斷層", "internal": "斷層"}.get(str(g.get("type") or ""), "斷層")
        gmin = g.get("gap_minutes") or 0
        gkey = f"grp-gap-{len(tips)}"
        if is_pending:
            nxt_txt = _fmt_ts(g.get("next_sync_at"), True) if g.get("next_sync_at") else "下次排程"
            tips[gkey] = f"<b>Syslog 待同步（{gmin} 分鐘）</b><br>{_e(_fmt_ts(gd1, True))} → {_e(_fmt_ts(gd2, True))}<br>預計下次同步：{_e(nxt_txt)}"
            fill_c, stroke_c, text_c = "rgba(148,163,184,0.12)", "var(--muted)", "var(--muted)"
        else:
            tips[gkey] = f"<b>Syslog {gtype}（{gmin} 分鐘）</b><br>{_e(_fmt_ts(gd1, True))} → {_e(_fmt_ts(gd2, True))}"
            fill_c, stroke_c, text_c = "rgba(251,191,36,0.15)", "var(--warn)", "var(--warn)"
        gap_svg.append(
            f'<rect x="{gx1:.1f}" y="{pad_t}" width="{gw:.1f}" height="{plot_h}" rx="3" '
            f'fill="{fill_c}" stroke="{stroke_c}" stroke-dasharray="4 3" data-tip-key="{gkey}"/>'
        )
        if gw >= 36:
            cx = gx1 + gw / 2
            gap_svg.append(f'<text x="{cx:.1f}" y="{pad_t + 54}" text-anchor="middle" fill="{text_c}" font-size="10" font-weight="700">{gtype}</text>')
            gap_svg.append(f'<text x="{cx:.1f}" y="{pad_t + 68}" text-anchor="middle" fill="{text_c}" font-size="9.5" class="mono">{gmin}m</text>')
        else:
            tx_lbl = max(pad_l + 60, gx1 - 6.0)
            gap_svg.append(f'<text x="{tx_lbl:.1f}" y="{pad_t + 30}" text-anchor="end" fill="{text_c}" font-size="10" font-weight="700" class="mono">{gtype} {gmin}m →</text>')

    slot_w = plot_w / len(hour_keys)
    raw_bars, vendor_bars, clean_bars, hits = [], [], [], []
    for idx, (hk, hdt) in enumerate(hour_keys):
        x = x_of(hdt)
        rv, vv, cv = raw_by_hr[hk], vendor_by_hr[hk], clean_by_hr[hk]
        if rv > 0:
            rh = max(2.0, (rv / y_max) * plot_h)
            raw_bars.append(
                f'<rect x="{x + 1.5:.1f}" y="{pad_t + plot_h - rh:.1f}" '
                f'width="{max(2.5, slot_w - 3.0):.1f}" height="{rh:.1f}" rx="2" class="bcn-raw"/>'
            )
        if vv > 0:
            vh = max(2.0, (vv / y_max) * plot_h)
            vendor_bars.append(
                f'<rect x="{x + 2.5:.1f}" y="{pad_t + plot_h - vh:.1f}" '
                f'width="{max(2.5, slot_w - 5.0):.1f}" height="{vh:.1f}" rx="2" class="bcn-vendor"/>'
            )
        if cv > 0:
            ch = max(3.0, (cv / y_max) * plot_h)
            ccls = "bcn-clean-hi" if cv >= 5 else "bcn-clean"
            clean_bars.append(
                f'<rect x="{x + 3.0:.1f}" y="{pad_t + plot_h - ch:.1f}" '
                f'width="{max(2.5, slot_w - 6.0):.1f}" height="{ch:.1f}" rx="2" class="{ccls}"/>'
            )
        tkey = f"bcn-h-{idx}"
        next_h = (hdt + datetime.timedelta(hours=1)).strftime("%H:00")
        det_str = "<br>".join(_e(d) for d in clean_details[hk][:4])
        tips[tkey] = (
            f"<div class='mono'><b>{hdt.strftime('%m-%d %H:00')} ~ {next_h}</b></div>"
            f"<div>降噪前（全部心跳）：<b>{rv:,}</b> 次</div>"
            f"<div>已知雲端／推播 (CV≤0.5)：<b>{vv:,}</b> 次</div>"
            f"<div style='color:#fbbf24'>降噪後（非大廠 CV≤0.5）：<b>{cv:,}</b> 次</div>"
            + (f"<div style='margin-top:4px;opacity:.9'>{det_str}</div>" if det_str else "")
        )
        hits.append(
            f'<rect x="{x:.1f}" y="{pad_t}" width="{slot_w:.1f}" height="{plot_h}" '
            f'fill="transparent" class="svg-hit" data-tip-key="{tkey}"/>'
        )

    return (
        f'<svg viewBox="0 0 {W:.0f} {H:.0f}" class="svg-chart" id="beaconCmpSvg" data-layer="both">'
        f'<text x="{pad_l}" y="14" fill="var(--muted)" font-size="10">每小時心跳連線數（每條細虛線 ＝ 1 小時 · 藍色粗線 ＝ 跨日 00:00）</text>'
        f'{mid_bands}{v_grid}{"".join(h_grid)}{"".join(gap_svg)}'
        f'<g class="layer-raw">{"".join(raw_bars)}</g>'
        f'<g class="layer-vendor">{"".join(vendor_bars)}</g>'
        f'<g class="layer-clean">{"".join(clean_bars)}</g>'
        f'{"".join(hits)}'
        f'</svg>'
    )


def _svg_device_hourly_nat(
    hourly_nat: dict[str, int],
    span: list[Any],
    generated_at: str,
    dev_id: str,
    tips: dict[str, str],
) -> str:
    """Per-device 48h Syslog NAT hourly chart with every-1-hour vertical dashed lines."""
    if not hourly_nat:
        return '<div class="empty">無逐時 Syslog NAT 連線資料</div>'
    start_dt = _parse_dt(span[0])
    end_dt = _parse_dt(generated_at) or _parse_dt(span[1])
    if not start_dt or not end_dt or end_dt <= start_dt:
        return '<div class="empty">無有效時間窗</div>'

    start_hr = start_dt.replace(minute=0, second=0, microsecond=0)
    end_hr = end_dt.replace(minute=0, second=0, microsecond=0) + datetime.timedelta(hours=1)
    hour_keys: list[tuple[str, datetime.datetime]] = []
    cur = start_hr
    while cur < end_hr:
        hour_keys.append((cur.strftime("%Y-%m-%d %H"), cur))
        cur += datetime.timedelta(hours=1)

    max_v = max((int(hourly_nat.get(k, 0)) for k, _ in hour_keys), default=1) or 1
    y_max = max(5, int(math.ceil(max_v * 1.15 / 10.0) * 10))

    W, H = 760.0, 150.0
    pad_l, pad_r, pad_t, pad_b = 40.0, 28.0, 18.0, 28.0
    plot_w, plot_h = W - pad_l - pad_r, H - pad_t - pad_b
    total_sec = max(3600.0, (end_hr - start_hr).total_seconds())
    x_of = lambda dt: pad_l + max(0.0, min(1.0, (dt - start_hr).total_seconds() / total_sec)) * plot_w
    mid_bands, v_grid = _time_axis_grid(start_hr, end_hr, pad_l, plot_w, pad_t, plot_h, H)

    slot_w = plot_w / max(1, len(hour_keys))
    bars, hits = [], []
    for idx, (hk, hdt) in enumerate(hour_keys):
        x = x_of(hdt)
        v = int(hourly_nat.get(hk, 0))
        if v > 0:
            bh = max(2.0, (v / y_max) * plot_h)
            fill = "var(--accent2)" if hdt.hour < 6 else "var(--accent)"
            bars.append(
                f'<rect x="{x + 1.5:.1f}" y="{pad_t + plot_h - bh:.1f}" '
                f'width="{max(2.0, slot_w - 3.0):.1f}" height="{bh:.1f}" rx="2" fill="{fill}" opacity="0.85"/>'
            )
        tkey = f"nat-{dev_id}-{idx}"
        tips[tkey] = f"<span class='mono'>{hdt.strftime('%m-%d %H:00')}</span> · NAT 連線 <b>{v:,}</b> 次"
        hits.append(
            f'<rect x="{x:.1f}" y="{pad_t}" width="{slot_w:.1f}" height="{plot_h}" '
            f'fill="transparent" class="svg-hit" data-tip-key="{tkey}"/>'
        )

    h_grid = "".join(
        f'<line x1="{pad_l}" y1="{pad_t + plot_h * (1 - f):.1f}" x2="{W - pad_r}" y2="{pad_t + plot_h * (1 - f):.1f}" class="svg-grid-h"/>'
        f'<text x="{pad_l - 5}" y="{pad_t + plot_h * (1 - f) + 3:.1f}" text-anchor="end" fill="var(--muted)" font-size="9.5" class="mono">{int(y_max * f):,}</text>'
        for f in (0.0, 0.5, 1.0)
    )
    return (
        f'<svg viewBox="0 0 {W:.0f} {H:.0f}" class="svg-chart">'
        f'{mid_bands}{v_grid}{h_grid}{"".join(bars)}{"".join(hits)}'
        f'</svg>'
    )


def _proj_world(lon: float, lat: float) -> tuple[float, float]:
    return ((lon + 180.0) / 360.0) * 1000.0, ((82.0 - lat) / 140.0) * 440.0 + 10.0


def _svg_world_threat_map(attack_geo: dict, tips: dict[str, str]) -> str:
    """Offline interactive SVG world attack map (proportional bubbles + animated arcs to target)."""
    countries = attack_geo.get("countries") or []
    tgt = attack_geo.get("target") or {"cc": "TW", "lat": 25.03, "lon": 121.56, "zh": "台灣"}
    tx, ty = _proj_world(float(tgt.get("lon", 121.56)), float(tgt.get("lat", 25.03)))
    tgt_cc = str(tgt.get("cc") or "TW").upper()
    wan_lbl = str(attack_geo.get("wan") or "WAN")

    # Graticule
    grat: list[str] = []
    for lon in range(-150, 180, 30):
        x, _ = _proj_world(float(lon), 0.0)
        grat.append(f'<line x1="{x:.1f}" y1="10" x2="{x:.1f}" y2="450" class="map-grat"/>')
    for lat in (-30, 0, 30, 60):
        _, y = _proj_world(0.0, float(lat))
        grat.append(f'<line x1="0" y1="{y:.1f}" x2="1000" y2="{y:.1f}" class="map-grat"/>')

    # Land polygons
    lands = []
    for poly in _WORLD_LAND_POLYS:
        pts = []
        for idx, (lon, lat) in enumerate(poly):
            x, y = _proj_world(lon, lat)
            pts.append(f"{'M' if idx == 0 else 'L'}{x:.1f},{y:.1f}")
        lands.append(f'<path d="{" ".join(pts)} Z" class="map-land"/>')

    max_cnt = max((int(c.get("cnt") or 0) for c in countries), default=1) or 1
    arcs_top: list[str] = []
    arcs_rest: list[str] = []
    bubbles: list[str] = []

    for rank, c in enumerate(countries):
        cc = str(c.get("cc") or "").upper()
        coords = _COUNTRY_COORDS.get(cc)
        if not coords:
            continue
        lat, lon = coords
        cx, cy = _proj_world(lon, lat)
        cnt = int(c.get("cnt") or 0)
        zh = _zh_country(cc, c.get("zh"))
        pct = float(c.get("pct") or 0.0)
        ips = int(c.get("ips") or 0)
        hc = int(c.get("hc") or 0)
        org = str(c.get("org") or "-")

        ratio = cnt / max_cnt
        r = max(4.2, min(17.5, math.sqrt(ratio) * 16.5))
        col = "var(--accent)" if cc == tgt_cc else ("var(--danger)" if ratio >= 0.35 else "var(--warn)" if ratio >= 0.12 else "var(--accent)")

        if cc != tgt_cc:
            mx = (cx + tx) / 2.0
            dist = math.hypot(tx - cx, ty - cy)
            my = min(cy, ty) - min(96.0, dist * 0.27)
            arc_el = (
                f'<path class="map-arc arc-anim" data-map-cc="{_e(cc)}" '
                f'd="M{cx:.1f},{cy:.1f} Q{mx:.1f},{my:.1f} {tx:.1f},{ty:.1f}" '
                f'fill="none" stroke="{col}" stroke-width="1.35" opacity="0.65"/>'
            )
            if rank < 10:
                arcs_top.append(arc_el)
            else:
                arcs_rest.append(arc_el)

        tkey = f"map-{cc}"
        tips[tkey] = (
            f"<div><b>{_e(zh)} ({_e(cc)})</b></div>"
            f"<div>探測數：<b class='mono'>{cnt:,}</b> 次（{pct:.2f}%）</div>"
            + (f"<div>獨立 IP：<b class='mono'>{ips:,}</b> · 高危 IP：<b class='mono'>{hc:,}</b></div>" if ips else "")
            + f"<div style='opacity:.85'>主要來源：{_e(org)}</div>"
        )
        lbl_html = ""
        if rank < 10 and _MAP_LABEL_OFFSETS.get(cc, (0, 0)) is not None:
            dx, dy = _MAP_LABEL_OFFSETS.get(cc) or (r + 3.0, 3.5)
            lbl_html = f'<text x="{cx + dx:.1f}" y="{cy + dy:.1f}" class="map-lbl">{_e(cc)}</text>'

        bubbles.append(
            f'<g class="map-node" data-map-cc="{_e(cc)}" data-tip-key="{tkey}">'
            f'<circle class="map-halo" data-map-cc="{_e(cc)}" cx="{cx:.1f}" cy="{cy:.1f}" r="{r:.1f}" '
            f'fill="{col}" fill-opacity="0.32" stroke="{col}" stroke-width="1.5"/>'
            f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="2.4" fill="{col}"/>'
            f'{lbl_html}</g>'
        )

    wan_w = max(112, len(wan_lbl) * 7.6 + 44)
    target_marker = (
        f'<circle cx="{tx:.1f}" cy="{ty:.1f}" r="8" fill="none" stroke="var(--accent)" stroke-width="2" class="tw-ring"/>'
        f'<circle cx="{tx:.1f}" cy="{ty:.1f}" r="3.8" fill="#ffffff" stroke="var(--accent)" stroke-width="2"/>'
        f'<rect x="{tx + 10:.1f}" y="{ty - 10:.1f}" width="{wan_w:.0f}" height="20" rx="5" fill="var(--tip-bg)" opacity="0.92"/>'
        f'<text x="{tx + 17:.1f}" y="{ty + 3.5:.1f}" fill="#38bdf8" font-size="10" font-weight="700" class="mono">WAN {_e(wan_lbl)}</text>'
    )

    return (
        f'<svg viewBox="0 0 1000 460" class="svg-world" id="worldMapSvg" data-arc-scope="top10">'
        f'{"".join(grat)}{"".join(lands)}'
        f'<g class="arcs-top">{"".join(arcs_top)}</g>'
        f'<g class="arcs-rest">{"".join(arcs_rest)}</g>'
        f'{"".join(bubbles)}{target_marker}</svg>'
    )


# ---------------------------------------------------------------------------
# Unified CSS & HTML Shell (Option C Split-Pane Triage + A Dark / B Light)
# ---------------------------------------------------------------------------

_COMMON_CSS = """
:root, html[data-theme="dark"] {
  --bg: #0b0f19;
  --card: #111827;
  --card-solid: #111827;
  --sub: #161f32;
  --card-hover: #1b253a;
  --border: rgba(148, 163, 184, 0.16);
  --text: #e2e8f0;
  --text-strong: #f8fafc;
  --muted: #94a3b8;
  --track: rgba(148, 163, 184, 0.15);
  --accent: #38bdf8;
  --accent-fg: #04121f;
  --accent2: #a78bfa;
  --ok: #34d399;
  --warn: #fbbf24;
  --danger: #fb7185;
  --tip-bg: #020617;
  --shadow: 0 12px 28px -18px rgba(0, 0, 0, 0.72);
  --land: #1e293b;
  --land-stroke: rgba(148, 163, 184, 0.28);
  --grid-h: rgba(148, 163, 184, 0.10);
  --grid-1h: rgba(148, 163, 184, 0.16);
  --grid-6h: rgba(148, 163, 184, 0.30);
  --midnight: rgba(99, 102, 241, 0.11);
}
html[data-theme="light"] {
  --bg: #f4f6f9;
  --card: #ffffff;
  --card-solid: #ffffff;
  --sub: #f8fafc;
  --card-hover: #f1f5f9;
  --border: #e2e8f0;
  --text: #1e293b;
  --text-strong: #0f172a;
  --muted: #64748b;
  --track: #e2e8f0;
  --accent: #0284c7;
  --accent-fg: #ffffff;
  --accent2: #7c3aed;
  --ok: #059669;
  --warn: #d97706;
  --danger: #e11d48;
  --tip-bg: #0f172a;
  --shadow: 0 10px 24px -18px rgba(15, 23, 42, 0.22);
  --land: #dce4ee;
  --land-stroke: #cbd5e1;
  --grid-h: rgba(15, 23, 42, 0.08);
  --grid-1h: rgba(15, 23, 42, 0.11);
  --grid-6h: rgba(15, 23, 42, 0.22);
  --midnight: rgba(99, 102, 241, 0.07);
}
* { box-sizing: border-box; }
html { scroll-behavior: smooth; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans TC", "PingFang TC", "Microsoft JhengHei", sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
  font-size: 13.5px;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; font-size: 12px; font-variant-numeric: tabular-nums; }
.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
.muted { color: var(--muted); }
.nowrap { white-space: nowrap; }
.hidden { display: none !important; }

/* Traffic light pill */
.tl-badge {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 5px 12px; border-radius: 999px; font-size: 12px; font-weight: 700;
  border: 1px solid var(--border); white-space: nowrap;
}
.tl-lg { padding: 7px 14px; font-size: 13px; }
.tl-red { background: rgba(251, 113, 133, 0.14); border-color: rgba(251, 113, 133, 0.44); color: var(--danger); }
.tl-yellow { background: rgba(251, 191, 36, 0.14); border-color: rgba(251, 191, 36, 0.42); color: var(--warn); }
.tl-green { background: rgba(52, 211, 153, 0.14); border-color: rgba(52, 211, 153, 0.40); color: var(--ok); }
.tl-dots {
  display: inline-flex; align-items: center; gap: 4px;
  padding: 3px 6px; border-radius: 999px; background: rgba(0, 0, 0, 0.24);
}
html[data-theme="light"] .tl-dots { background: rgba(15, 23, 42, 0.08); }
.tl-dots i { display: inline-block; width: 8px; height: 8px; border-radius: 50%; background: rgba(148, 163, 184, 0.35); }
.tl-d-r.on { background: #fb7185; box-shadow: 0 0 8px #fb7185; }
.tl-d-y.on { background: #f59e0b; box-shadow: 0 0 8px #f59e0b; }
.tl-d-g.on { background: #10b981; box-shadow: 0 0 8px #10b981; }

/* Option C Split-Pane Triage Layout */
.app-shell { display: flex; min-height: 100vh; }
.triage-rail {
  width: 300px; flex-shrink: 0; position: sticky; top: 0; height: 100vh; overflow-y: auto;
  background: var(--card); border-right: 1px solid var(--border);
  padding: 18px 16px 24px; display: flex; flex-direction: column; gap: 14px; z-index: 30;
}
.rail-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.brand { font-weight: 800; color: var(--text-strong); display: inline-flex; align-items: center; gap: 7px; font-size: 13.5px; }
.brand-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--accent); box-shadow: 0 0 10px var(--accent); }
.rail-verdict { margin: 8px 0 0; font-size: 12.2px; color: var(--muted); line-height: 1.5; }
.focus-btn {
  width: 100%; cursor: pointer; padding: 8px 12px; border-radius: 11px;
  border: 1px solid var(--border); background: var(--sub); color: var(--text);
  font-size: 12.5px; font-weight: 600; display: flex; align-items: center; justify-content: space-between;
  transition: all .15s ease;
}
.focus-btn:hover { border-color: var(--accent); }
.focus-btn.active { background: rgba(251, 191, 36, 0.14); border-color: var(--warn); color: var(--warn); }
.rail-sec-lbl {
  font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .5px;
  color: var(--muted); display: flex; align-items: center; justify-content: space-between;
}
.issue-list { display: flex; flex-direction: column; gap: 8px; }
.issue-card {
  width: 100%; text-align: left; cursor: pointer; padding: 10px 11px; border-radius: 12px;
  border: 1px solid var(--border); background: var(--sub); color: var(--text);
  transition: transform .15s ease, border-color .15s ease;
}
.issue-card:hover { transform: translateX(2px); }
.issue-card.sev-red { background: rgba(251, 113, 133, 0.10); border-color: rgba(251, 113, 133, 0.36); }
.issue-card.sev-yellow { background: rgba(251, 191, 36, 0.09); border-color: rgba(251, 191, 36, 0.34); }
.issue-head { display: flex; align-items: center; justify-content: space-between; gap: 6px; font-size: 12.2px; font-weight: 700; margin-bottom: 3px; }
.sev-red .issue-head { color: var(--danger); }
.sev-yellow .issue-head { color: var(--warn); }
.issue-desc { font-size: 11.5px; color: var(--muted); line-height: 1.4; }
.rail-ok {
  padding: 10px 12px; border-radius: 11px; border: 1px solid rgba(52, 211, 153, 0.35);
  background: rgba(52, 211, 153, 0.10); color: var(--ok); font-size: 12px; font-weight: 600;
}
.rail-nav { display: flex; flex-direction: column; gap: 3px; border-top: 1px solid var(--border); padding-top: 12px; }
.rail-nav a {
  padding: 6px 10px; border-radius: 8px; color: var(--muted); font-size: 12.5px; text-decoration: none;
  display: flex; align-items: center; gap: 8px; transition: all .15s;
}
.rail-nav a:hover { background: var(--card-hover); color: var(--text-strong); text-decoration: none; }
.rail-meta {
  margin-top: auto; border-top: 1px solid var(--border); padding-top: 12px;
  font-size: 11.5px; color: var(--muted); display: flex; flex-direction: column; gap: 4px;
}

/* Main Fluid Bento Canvas */
.main-pane { flex: 1; min-width: 0; padding: 18px 24px 56px; max-width: 1240px; }
.top-header {
  display: flex; align-items: flex-start; justify-content: space-between; gap: 14px; flex-wrap: wrap;
  padding-bottom: 16px; margin-bottom: 18px; border-bottom: 1px solid var(--border);
}
.top-header h1 { margin: 0 0 6px; font-size: 21px; color: var(--text-strong); letter-spacing: -.2px; }
.pills { display: flex; flex-wrap: wrap; gap: 6px; }
.pill {
  font-size: 11.8px; padding: 3px 9px; border-radius: 999px;
  border: 1px solid var(--border); background: var(--card); color: var(--text); white-space: nowrap;
}
.theme-switch {
  display: inline-flex; padding: 3px; border-radius: 10px;
  border: 1px solid var(--border); background: var(--card); gap: 2px; flex-shrink: 0;
}
.theme-opt {
  cursor: pointer; border: none; background: transparent; color: var(--muted);
  padding: 5px 10px; border-radius: 7px; font-size: 12px; font-weight: 600; transition: all .15s;
}
.theme-opt.active { background: var(--accent); color: var(--accent-fg); }
.btn {
  cursor: pointer; border: 1px solid var(--border); background: var(--card); color: var(--text);
  padding: 5px 11px; border-radius: 8px; font-size: 12px; font-weight: 500; transition: all .15s;
  white-space: nowrap;
}
.btn:hover { border-color: var(--accent); color: var(--text-strong); }
.btn.active { background: var(--accent); color: var(--accent-fg); border-color: var(--accent); font-weight: 700; }
.btn-cta { border-color: var(--accent); color: var(--accent); font-weight: 600; background: rgba(56, 189, 248, 0.08); }
.btn-cta:hover { background: var(--accent); color: var(--accent-fg); text-decoration: none; }

/* Mobile Triage Bar (hidden on desktop) */
.mobile-bar {
  display: none; position: sticky; top: 0; z-index: 45;
  background: var(--card); border-bottom: 1px solid var(--border);
  padding: 10px 14px; align-items: center; justify-content: space-between; gap: 8px;
}

/* KPI Grids (Symmetrical 4-col for Attack, 3-col for Group) */
.kpi-grid-4 { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 18px; }
.kpi-grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; margin-bottom: 18px; }
.kpi {
  background: var(--card); border: 1px solid var(--border); border-radius: 14px;
  padding: 14px 16px; box-shadow: var(--shadow);
}
.kpi-label { font-size: 11.8px; color: var(--muted); margin-bottom: 5px; display: flex; justify-content: space-between; gap: 6px; }
.kpi-val { font-size: 22px; font-weight: 800; color: var(--text-strong); line-height: 1.15; font-variant-numeric: tabular-nums; }
.kpi-foot { font-size: 11.5px; color: var(--muted); margin-top: 6px; }
.delta-pill { font-size: 11px; padding: 1px 6px; border-radius: 999px; font-weight: 600; white-space: nowrap; }
.delta-up { background: rgba(251, 191, 36, 0.14); color: var(--warn); }
.delta-down { background: rgba(52, 211, 153, 0.14); color: var(--ok); }
.delta-flat { background: var(--track); color: var(--muted); }

/* Sections & Cards */
.section { margin-top: 22px; scroll-margin-top: 24px; }
.sec-title {
  display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap;
  margin-bottom: 10px;
}
.sec-title h2 { margin: 0; font-size: 16px; color: var(--text-strong); display: flex; align-items: center; gap: 8px; }
.sec-num {
  display: inline-flex; width: 22px; height: 22px; align-items: center; justify-content: center;
  border-radius: 7px; font-size: 11.5px; font-weight: 700;
  background: rgba(56, 189, 248, 0.15); color: var(--accent);
}
.grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
.grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; }
.grid-8-4 { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 1fr); gap: 14px; }
.card {
  background: var(--card); border: 1px solid var(--border); border-radius: 14px;
  padding: 16px 18px; box-shadow: var(--shadow); min-width: 0;
}
.card h3 { margin: 0 0 10px; font-size: 14px; color: var(--text-strong); }

/* Charts */
.svg-box { background: var(--sub); border: 1px solid var(--border); border-radius: 11px; padding: 8px; overflow-x: auto; }
.svg-chart { width: 100%; min-width: 520px; height: auto; display: block; }
.svg-world { width: 100%; height: auto; display: block; user-select: none; }
.svg-midnight { fill: var(--midnight); }
.svg-grid-h { stroke: var(--grid-h); stroke-width: 0.9; }
.svg-grid-1h { stroke: var(--grid-1h); stroke-dasharray: 2 3; }
.svg-grid-6h { stroke: var(--grid-6h); stroke-dasharray: 3 2; }
.svg-grid-day { stroke: var(--accent); stroke-dasharray: 4 2; opacity: 0.72; }
.svg-hit { cursor: crosshair; }
.svg-hit:hover { fill: rgba(56, 189, 248, 0.10); }
.bcn-raw { fill: var(--muted); opacity: 0.28; }
.bcn-vendor { fill: var(--accent); opacity: 0.48; }
.bcn-clean { fill: var(--warn); }
.bcn-clean-hi { fill: var(--danger); }
#beaconCmpSvg[data-layer="after"] .layer-raw,
#beaconCmpSvg[data-layer="after"] .layer-vendor { display: none; }
#beaconCmpSvg[data-layer="before"] .layer-clean,
#beaconCmpSvg[data-layer="before"] .layer-vendor { display: none; }
#beaconCmpSvg[data-layer="before"] .bcn-raw { opacity: 0.72; }
.chart-legend { display: flex; flex-wrap: wrap; gap: 14px; margin-top: 9px; font-size: 11.8px; color: var(--muted); }
.chart-split { display: flex; align-items: center; gap: 20px; flex-wrap: wrap; }
.chart-split > .hbar-list { flex: 1; min-width: 220px; }
.donut-wrap { flex-shrink: 0; display: flex; align-items: center; justify-content: center; }
.donut-seg { transition: opacity .15s; cursor: pointer; }
.donut-seg:hover { opacity: .82; }
.donut-val { fill: var(--text-strong); font-size: 19px; font-weight: 800; }
.donut-sub { fill: var(--muted); font-size: 11px; }
.hbar-list { display: flex; flex-direction: column; gap: 9px; }
.hbar-head { display: flex; justify-content: space-between; gap: 8px; font-size: 12.2px; margin-bottom: 3px; }
.hbar-label { display: inline-flex; align-items: center; gap: 6px; color: var(--text); }
.hbar-val { color: var(--muted); font-variant-numeric: tabular-nums; white-space: nowrap; }
.hbar-sub { font-size: 11px; color: var(--muted); margin-top: 2px; }
.hbar-track { height: 7px; border-radius: 999px; background: var(--track); overflow: hidden; }
.hbar-fill { height: 100%; border-radius: 999px; }
.dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; flex-shrink: 0; }
.stk-bar { height: 15px; border-radius: 999px; overflow: hidden; display: flex; background: var(--track); margin: 6px 0 10px; }
.stk-seg { height: 100%; cursor: pointer; }
.stk-legend { display: flex; flex-wrap: wrap; gap: 10px; font-size: 12px; }
.stk-leg { display: inline-flex; align-items: center; gap: 5px; }
.spark-chart {
  display: flex; align-items: flex-end; gap: 5px; height: 116px; padding: 10px 6px 2px;
  overflow-x: auto; border-radius: 10px; background: var(--sub); border: 1px solid var(--border);
}
.spark-col { display: flex; flex-direction: column; align-items: center; min-width: 30px; flex: 1; height: 100%; cursor: pointer; }
.spark-bar-wrap { flex: 1; width: 100%; display: flex; align-items: flex-end; justify-content: center; }
.spark-bar { width: 66%; min-height: 2px; border-radius: 4px 4px 0 0; background: linear-gradient(180deg, var(--accent), var(--accent2)); }
.spark-lbl { font-size: 9.5px; color: var(--muted); margin-top: 4px; white-space: nowrap; }

/* World Map */
.map-grat { stroke: var(--grid-h); stroke-dasharray: 2 4; }
.map-land { fill: var(--land); stroke: var(--land-stroke); stroke-width: 0.9; stroke-linejoin: round; }
.map-lbl { fill: var(--text-strong); font-size: 10px; font-weight: 700; pointer-events: none; }
.map-node { cursor: pointer; }
.map-halo, .map-arc { transition: opacity .15s ease, stroke-width .15s ease; }
@keyframes dashFlow { to { stroke-dashoffset: -28; } }
@keyframes twPulse { 0%,100% { r: 6; opacity: .8; } 50% { r: 15; opacity: .08; } }
.arc-anim { stroke-dasharray: 5 5; animation: dashFlow 2s linear infinite; }
.tw-ring { animation: twPulse 2.2s ease-out infinite; }
#worldMapSvg[data-arc-scope="top10"] .arcs-rest { display: none; }
.rank-row { padding: 6px 8px; border-radius: 8px; cursor: pointer; transition: background .15s; }
.rank-row.hi, .rank-row:hover { background: var(--card-hover); }

/* Tables & Tags */
.table-tools { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-bottom: 10px; }
.search-input {
  background: var(--sub); border: 1px solid var(--border); color: var(--text);
  border-radius: 8px; padding: 6px 11px; font-size: 12.5px; min-width: 210px; outline: none;
}
.search-input:focus { border-color: var(--accent); }
.table-wrap { overflow-x: auto; border-radius: 10px; border: 1px solid var(--border); }
table { width: 100%; border-collapse: collapse; font-size: 12.6px; }
thead th {
  background: var(--sub); color: var(--muted); font-weight: 600; text-align: left;
  padding: 9px 11px; border-bottom: 1px solid var(--border); white-space: nowrap; cursor: pointer; user-select: none;
}
thead th:hover { color: var(--text-strong); }
tbody td { padding: 8px 11px; border-bottom: 1px solid var(--border); vertical-align: top; }
tbody tr:last-child td { border-bottom: none; }
tbody tr:hover { background: var(--card-hover); }
.scam-cell { min-width: 86px; }
.scam-head { display: flex; justify-content: space-between; font-size: 11px; margin-bottom: 2px; }
.copy-btn {
  margin-left: 5px; padding: 2px 4px; border: none; background: transparent;
  color: var(--muted); cursor: pointer; vertical-align: middle; border-radius: 4px;
}
.copy-btn:hover { color: var(--accent); background: var(--track); }

/* Strict Semantic Tags (NO red noise for ordinary VPS/DC!) */
.tag {
  display: inline-block; font-size: 11px; padding: 2px 7px; border-radius: 999px;
  border: 1px solid var(--border); background: var(--sub); color: var(--text);
  margin: 1px 3px 1px 0; line-height: 1.4;
}
.tag-scanner { background: rgba(56, 189, 248, 0.14); color: var(--accent); border-color: rgba(56, 189, 248, 0.34); }
.tag-vps { background: rgba(148, 163, 184, 0.12); color: var(--text); border-color: rgba(148, 163, 184, 0.30); }
.tag-cloud { background: rgba(167, 139, 250, 0.14); color: var(--accent2); border-color: rgba(167, 139, 250, 0.34); }
.tag-na { background: var(--sub); color: var(--muted); border-color: var(--border); }
.tag-neutral { background: var(--track); color: var(--text); border-color: var(--border); }
.tag-ok { background: rgba(52, 211, 153, 0.14); color: var(--ok); border-color: rgba(52, 211, 153, 0.34); }
.tag-warn { background: rgba(251, 191, 36, 0.15); color: var(--warn); border-color: rgba(251, 191, 36, 0.38); }
.tag-danger { background: rgba(251, 113, 133, 0.16); color: var(--danger); border-color: rgba(251, 113, 133, 0.42); font-weight: 600; }

/* Accordions, Boxes, Logs */
.acc {
  border: 1px solid var(--border); border-radius: 13px; background: var(--card);
  margin-bottom: 10px; overflow: hidden; box-shadow: var(--shadow);
}
.acc summary {
  list-style: none; cursor: pointer; padding: 12px 16px;
  display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; user-select: none;
}
.acc summary::-webkit-details-marker { display: none; }
.acc summary:hover { background: var(--card-hover); }
.acc-body { padding: 6px 16px 16px; border-top: 1px solid var(--border); }
.fp-box {
  margin-top: 12px; border: 1px dashed var(--border); border-radius: 11px;
  background: var(--sub); padding: 9px 13px;
}
.fp-box summary { cursor: pointer; font-size: 12.2px; font-weight: 600; color: var(--muted); user-select: none; }
.fp-box[open] summary { margin-bottom: 10px; color: var(--text); }
.log-entry {
  border: 1px solid var(--border); border-radius: 9px; background: var(--sub);
  padding: 8px 11px; margin-bottom: 7px; font-size: 12px;
}
.log-meta { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; margin-bottom: 4px; }
.log-line { word-break: break-all; color: var(--text); }
.log-ctx {
  margin: 6px 0 0; padding: 7px 9px; border-radius: 7px;
  background: var(--card); border: 1px solid var(--border);
  font-size: 11.2px; color: var(--muted); overflow-x: auto; white-space: pre;
}
.note-box {
  border-left: 3px solid var(--warn); background: rgba(251, 191, 36, 0.08);
  padding: 9px 13px; border-radius: 0 9px 9px 0; font-size: 12.3px; margin: 10px 0;
}
.info-box {
  border-left: 3px solid var(--accent); background: rgba(56, 189, 248, 0.08);
  padding: 9px 13px; border-radius: 0 9px 9px 0; font-size: 12.3px; margin: 10px 0;
}
.ok-box {
  border-left: 3px solid var(--ok); background: rgba(52, 211, 153, 0.09);
  padding: 9px 13px; border-radius: 0 9px 9px 0; font-size: 12.3px; margin: 10px 0;
}
.wan-box {
  display: flex; align-items: center; gap: 10px; flex-wrap: wrap;
  padding: 12px 16px; border-radius: 12px; border: 1px dashed var(--accent);
  background: rgba(56, 189, 248, 0.07);
}
.wan-ip { font-size: 19px; font-weight: 800; color: var(--accent); }
.funnel-strip {
  display: flex; flex-wrap: wrap; align-items: center; gap: 8px;
  padding: 10px 13px; border-radius: 10px; background: var(--sub); border: 1px solid var(--border);
  font-size: 12px; margin-bottom: 10px;
}
.sig-bar { display: inline-flex; gap: 2px; vertical-align: middle; margin-left: 5px; }
.sig-bar i { display: inline-block; width: 3px; border-radius: 1px; background: var(--track); }
.sig-bar i.on { background: var(--ok); }
.sig-bar i.mid { background: var(--warn); }
.sig-bar i.low { background: var(--danger); }
.empty { color: var(--muted); font-size: 12.5px; padding: 10px 0; }
.footer { margin-top: 32px; text-align: center; font-size: 11.8px; color: var(--muted); }

/* Focus highlight & Focus Mode */
@keyframes pulseFocus {
  0% { box-shadow: 0 0 0 0 rgba(245, 158, 11, 0.55); }
  70% { box-shadow: 0 0 0 10px rgba(245, 158, 11, 0); }
  100% { box-shadow: 0 0 0 0 rgba(245, 158, 11, 0); }
}
.flash-focus {
  animation: pulseFocus 0.9s ease-out 2;
  outline: 2px solid var(--warn) !important;
  outline-offset: 2px;
}
body.focus-mode [data-non-alert="1"] { display: none !important; }

/* Tooltip */
.tooltip {
  position: fixed; z-index: 99; pointer-events: none; opacity: 0;
  background: var(--tip-bg); color: #f8fafc; border: 1px solid rgba(56, 189, 248, 0.45);
  padding: 7px 11px; border-radius: 9px; font-size: 12px; max-width: 340px; line-height: 1.45;
  box-shadow: 0 12px 28px rgba(0, 0, 0, 0.5); transition: opacity .1s ease;
}

/* Index page full-width shell */
.idx-wrap { max-width: 1380px; margin: 0 auto; padding: 20px 22px 56px; }
.grp-pulse-bar {
  display: flex; align-items: center; gap: 10px; flex-wrap: wrap;
}
.grp-pill {
  display: inline-flex; align-items: center; gap: 8px; padding: 7px 13px; border-radius: 999px;
  border: 1px solid var(--border); background: var(--sub); color: var(--text-strong);
  font-size: 12.5px; font-weight: 600; text-decoration: none; transition: transform .15s ease, border-color .15s ease;
}
.grp-pill:hover { transform: translateY(-1px); text-decoration: none; }
.grp-pill.grp-red { background: rgba(251, 113, 133, 0.12); border-color: rgba(251, 113, 133, 0.42); }
.grp-pill.grp-yellow { background: rgba(251, 191, 36, 0.12); border-color: rgba(251, 191, 36, 0.40); }
.grp-pill.grp-green { background: rgba(52, 211, 153, 0.11); border-color: rgba(52, 211, 153, 0.36); }
.grp-led { width: 9px; height: 9px; border-radius: 50%; flex-shrink: 0; }
.grp-red .grp-led { background: #fb7185; box-shadow: 0 0 8px #fb7185; }
.grp-yellow .grp-led { background: #f59e0b; box-shadow: 0 0 8px #f59e0b; }
.grp-green .grp-led { background: #10b981; box-shadow: 0 0 8px #10b981; }
.grp-pill-st { font-size: 11.5px; font-weight: 600; }
.grp-red .grp-pill-st { color: var(--danger); }
.grp-yellow .grp-pill-st { color: var(--warn); }
.grp-green .grp-pill-st { color: var(--ok); }
.grp-pill-ts { font-size: 11px; color: var(--muted); font-weight: 400; }
.idx-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(340px, 1fr)); gap: 14px; }
.idx-card {
  text-decoration: none; color: inherit; display: flex; flex-direction: column; gap: 9px;
  transition: transform .15s ease, border-color .15s ease;
}
.idx-card:hover { transform: translateY(-2px); border-color: var(--accent); text-decoration: none; }
.idx-toolbar { display: flex; gap: 10px; align-items: center; justify-content: space-between; flex-wrap: wrap; margin-bottom: 14px; }
.idx-filters { display: flex; gap: 6px; flex-wrap: wrap; }

/* Responsive */
@media (max-width: 1080px) {
  .app-shell { flex-direction: column; }
  .mobile-bar { display: flex; }
  .triage-rail {
    display: none; width: 100%; height: auto; position: static;
    border-right: none; border-bottom: 1px solid var(--border);
  }
  .triage-rail.open { display: flex; }
  .main-pane { padding: 14px 14px 48px; }
  .kpi-grid-4 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .kpi-grid-3 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .grid-2, .grid-3, .grid-8-4 { grid-template-columns: 1fr; }
}
@media (max-width: 560px) {
  .kpi-grid-4, .kpi-grid-3 { grid-template-columns: 1fr; }
  .search-input { min-width: 100%; }
}
@media print {
  .mobile-bar, .theme-switch, .copy-btn, .search-input, .focus-btn, .no-print { display: none !important; }
  .app-shell { display: block; }
  .triage-rail { width: 100%; height: auto; position: static; border: 1px solid #cbd5e1; border-radius: 10px; margin-bottom: 14px; }
  body { background: #fff !important; color: #111 !important; }
  .card, .kpi, .acc { box-shadow: none !important; break-inside: avoid; background: #fff !important; border-color: #cbd5e1 !important; }
}
"""

_COMMON_JS = """
(function(){
  const root = document.documentElement;
  const saved = localStorage.getItem("na_theme");
  if (saved === "light" || saved === "dark") root.setAttribute("data-theme", saved);

  function syncThemeBtns() {
    const cur = root.getAttribute("data-theme") || "dark";
    document.querySelectorAll("[data-set-theme]").forEach(function(b){
      b.classList.toggle("active", b.getAttribute("data-set-theme") === cur);
    });
  }
  syncThemeBtns();
  document.querySelectorAll("[data-set-theme]").forEach(function(b){
    b.addEventListener("click", function(){
      const next = b.getAttribute("data-set-theme");
      root.setAttribute("data-theme", next);
      localStorage.setItem("na_theme", next);
      syncThemeBtns();
    });
  });

  // Mobile triage drawer toggle
  const mobBtn = document.getElementById("mobTriageBtn");
  const rail = document.getElementById("triageRail");
  if (mobBtn && rail) {
    mobBtn.addEventListener("click", function(){
      const open = rail.classList.toggle("open");
      mobBtn.setAttribute("aria-expanded", open ? "true" : "false");
    });
  }

  // Focus Mode toggle
  const focusBtn = document.getElementById("focusModeBtn");
  if (focusBtn) {
    focusBtn.addEventListener("click", function(){
      const on = document.body.classList.toggle("focus-mode");
      focusBtn.classList.toggle("active", on);
      const lbl = focusBtn.querySelector(".focus-lbl");
      if (lbl) lbl.textContent = on ? "● 只看需處理異常（已開啟）" : "○ 只看需處理異常";
    });
  }

  // One-click triage jump + auto-expand + highlight
  document.querySelectorAll("[data-jump-target]").forEach(function(btn){
    btn.addEventListener("click", function(){
      const targetId = btn.getAttribute("data-jump-target");
      const openId = btn.getAttribute("data-open-details");
      if (rail && rail.classList.contains("open")) rail.classList.remove("open");
      if (openId) {
        const det = document.getElementById(openId);
        if (det && det.tagName === "DETAILS") det.open = true;
      }
      const el = document.getElementById(targetId);
      if (!el) return;
      let p = el.parentElement;
      while (p) {
        if (p.tagName === "DETAILS") p.open = true;
        p = p.parentElement;
      }
      if (el.tagName === "DETAILS") el.open = true;
      el.scrollIntoView({ behavior: "smooth", block: "center" });
      el.classList.remove("flash-focus");
      void el.offsetWidth;
      el.classList.add("flash-focus");
    });
  });

  // Safe JSON Tooltip dictionary + plain data-tip
  let tipMap = {};
  const tipNode = document.getElementById("na-tips");
  if (tipNode) {
    try { tipMap = JSON.parse(tipNode.textContent || "{}"); } catch(e) { tipMap = {}; }
  }
  const tip = document.getElementById("tip");
  document.addEventListener("mousemove", function(e){
    const el = e.target.closest("[data-tip-key], [data-tip]");
    if (!el) { tip.style.opacity = "0"; return; }
    const key = el.getAttribute("data-tip-key");
    if (key && tipMap[key]) {
      tip.innerHTML = tipMap[key];
    } else {
      tip.textContent = el.getAttribute("data-tip") || "";
    }
    tip.style.opacity = "1";
    const x = Math.min(window.innerWidth - tip.offsetWidth - 14, e.clientX + 14);
    const y = Math.min(window.innerHeight - tip.offsetHeight - 14, e.clientY + 14);
    tip.style.left = Math.max(8, x) + "px";
    tip.style.top = Math.max(8, y) + "px";
  });

  // Copy buttons
  document.addEventListener("click", function(e){
    const btn = e.target.closest(".copy-btn");
    if (!btn) return;
    const val = btn.getAttribute("data-copy") || "";
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(val);
    }
    const old = btn.style.color;
    btn.style.color = "var(--ok)";
    setTimeout(function(){ btn.style.color = old; }, 750);
  });

  // Live table search
  document.querySelectorAll("[data-filter-table]").forEach(function(inp){
    const tbl = document.getElementById(inp.getAttribute("data-filter-table"));
    if (!tbl) return;
    inp.addEventListener("input", function(){
      const q = inp.value.trim().toLowerCase();
      tbl.querySelectorAll("tbody tr").forEach(function(tr){
        tr.classList.toggle("hidden", !!(q && tr.textContent.toLowerCase().indexOf(q) === -1));
      });
    });
  });

  // Click-to-sort tables
  document.querySelectorAll("table.sortable").forEach(function(tbl){
    tbl.querySelectorAll("thead th").forEach(function(th, col){
      let asc = false;
      th.addEventListener("click", function(){
        asc = !asc;
        const tbody = tbl.querySelector("tbody");
        const rows = Array.from(tbody.querySelectorAll("tr"));
        rows.sort(function(a, b){
          const av = (a.children[col] && (a.children[col].getAttribute("data-sort") || a.children[col].textContent) || "").trim();
          const bv = (b.children[col] && (b.children[col].getAttribute("data-sort") || b.children[col].textContent) || "").trim();
          const an = parseFloat(av.replace(/,/g, ""));
          const bn = parseFloat(bv.replace(/,/g, ""));
          if (!isNaN(an) && !isNaN(bn) && /^-?[\\d.,]+%?$/.test(av) && /^-?[\\d.,]+%?$/.test(bv)) {
            return asc ? an - bn : bn - an;
          }
          return asc ? av.localeCompare(bv, "zh-Hant") : bv.localeCompare(av, "zh-Hant");
        });
        rows.forEach(function(r){ tbody.appendChild(r); });
      });
    });
  });

  // Hide scanners toggle (Attack)
  const hideScanBtn = document.getElementById("hideScannerBtn");
  if (hideScanBtn) {
    hideScanBtn.addEventListener("click", function(){
      const on = hideScanBtn.classList.toggle("active");
      document.querySelectorAll("tr[data-scanner='1']").forEach(function(tr){
        tr.classList.toggle("hidden", on);
      });
    });
  }

  // Accordion expand/collapse all
  const expAll = document.getElementById("expandAllBtn");
  const colAll = document.getElementById("collapseAllBtn");
  if (expAll) expAll.addEventListener("click", function(){
    document.querySelectorAll("details.acc").forEach(function(d){ d.open = true; });
  });
  if (colAll) colAll.addEventListener("click", function(){
    document.querySelectorAll("details.acc").forEach(function(d){ d.open = false; });
  });

  // Beacon comparison layer switch (Group)
  const bcnSvg = document.getElementById("beaconCmpSvg");
  document.querySelectorAll("[data-bcn-layer]").forEach(function(btn){
    btn.addEventListener("click", function(){
      const layer = btn.getAttribute("data-bcn-layer");
      document.querySelectorAll("[data-bcn-layer]").forEach(function(b){ b.classList.toggle("active", b === btn); });
      if (bcnSvg) bcnSvg.setAttribute("data-layer", layer);
    });
  });

  // Proto anomaly toggle (Group)
  document.querySelectorAll("[data-proto-toggle]").forEach(function(btn){
    btn.addEventListener("click", function(){
      const target = btn.getAttribute("data-proto-toggle");
      document.querySelectorAll("[data-proto-toggle]").forEach(function(b){ b.classList.toggle("active", b === btn); });
      const ex = document.getElementById("protoExcl");
      const rw = document.getElementById("protoRaw");
      if (ex) ex.classList.toggle("hidden", target !== "excl");
      if (rw) rw.classList.toggle("hidden", target !== "raw");
    });
  });

  // Suspicious filter pills (Group)
  const sTbl = document.getElementById("tblSuspect");
  document.querySelectorAll("[data-suspect-kind]").forEach(function(btn){
    btn.addEventListener("click", function(){
      const k = btn.getAttribute("data-suspect-kind");
      document.querySelectorAll("[data-suspect-kind]").forEach(function(b){ b.classList.toggle("active", b === btn); });
      if (!sTbl) return;
      sTbl.querySelectorAll("tbody tr[data-kind]").forEach(function(tr){
        tr.style.display = (k === "all" || tr.getAttribute("data-kind") === k) ? "" : "none";
      });
    });
  });

  // World map bidirectional highlight + arc scope switch (Index)
  const worldSvg = document.getElementById("worldMapSvg");
  if (worldSvg) {
    document.querySelectorAll("[data-arc-btn]").forEach(function(btn){
      btn.addEventListener("click", function(){
        const sc = btn.getAttribute("data-arc-btn");
        document.querySelectorAll("[data-arc-btn]").forEach(function(b){ b.classList.toggle("active", b === btn); });
        worldSvg.setAttribute("data-arc-scope", sc);
      });
    });
    function hiCC(cc) {
      document.querySelectorAll(".map-halo").forEach(function(el){
        const m = el.getAttribute("data-map-cc") === cc;
        el.style.opacity = cc ? (m ? "1" : "0.25") : "0.9";
        el.style.strokeWidth = m ? "2.8" : "1.5";
      });
      document.querySelectorAll(".map-arc").forEach(function(el){
        const m = el.getAttribute("data-map-cc") === cc;
        el.style.opacity = cc ? (m ? "1" : "0.10") : "0.65";
        el.style.strokeWidth = m ? "2.5" : "1.35";
      });
      document.querySelectorAll(".rank-row").forEach(function(el){
        el.classList.toggle("hi", !!(cc && el.getAttribute("data-map-cc") === cc));
      });
    }
    document.querySelectorAll("[data-map-cc]").forEach(function(el){
      el.addEventListener("mouseenter", function(){ hiCC(el.getAttribute("data-map-cc")); });
      el.addEventListener("mouseleave", function(){ hiCC(null); });
    });
  }
})();
"""


def _html_shell_triage(
    title: str,
    verdict: str,
    light: str,
    light_label: str,
    issues: list[dict],
    nav_items: list[tuple[str, str]],
    body_html: str,
    meta_pills: list[str],
    rail_meta_lines: list[str],
    tips: dict[str, str],
    extra_meta_tags: list[tuple[str, str]],
) -> str:
    metas = "\n".join(f'<meta name="{_e(k)}" content="{_e(v)}">' for k, v in extra_meta_tags if v)
    pills_html = "".join(f'<span class="pill">{p}</span>' for p in meta_pills)
    nav_html = "".join(f'<a href="#{_e(sid)}">▸ {_e(lbl)}</a>' for sid, lbl in nav_items)
    meta_lines_html = "".join(f"<div>{ln}</div>" for ln in rail_meta_lines)

    if issues:
        issue_cards = []
        for it in issues:
            sev = "sev-red" if it["sev"] == "red" else "sev-yellow"
            dot = "●"
            open_attr = f' data-open-details="{_e(it["open_id"])}"' if it.get("open_id") else ""
            issue_cards.append(
                f'<button type="button" class="issue-card {sev}" data-jump-target="{_e(it["target"])}"{open_attr}>'
                f'<div class="issue-head"><span>{dot} {_e(it["title"])}</span><span>→</span></div>'
                f'<div class="issue-desc">{_e(it["desc"])}</div>'
                f'</button>'
            )
        issues_html = f'<div class="issue-list">{"".join(issue_cards)}</div>'
    else:
        issues_html = '<div class="rail-ok">✓ 目前無紅燈或黃燈異常項目，系統運作安全穩定。</div>'

    return f"""<!DOCTYPE html>
<html lang="zh-Hant" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
{metas}
<title>{_e(title)}</title>
<style>{_COMMON_CSS}</style>
</head>
<body>
<div class="tooltip" id="tip"></div>
<script type="application/json" id="na-tips">{_safe_json_script(tips)}</script>

<div class="mobile-bar no-print">
  {_traffic_light_html(light, light_label)}
  <button type="button" class="btn" id="mobTriageBtn" aria-expanded="false">異常清單 ({len(issues)})</button>
</div>

<div class="app-shell">
  <aside class="triage-rail" id="triageRail">
    <div class="rail-top">
      <a href="index.html" class="nowrap" style="font-size:12px">← 總覽地圖</a>
    </div>
    <div>
      {_traffic_light_html(light, light_label, large=True)}
      <p class="rail-verdict">{_e(verdict)}</p>
    </div>
    <button type="button" class="focus-btn no-print" id="focusModeBtn">
      <span class="focus-lbl">○ 只看需處理異常</span>
      <span class="mono">{len(issues)} 項</span>
    </button>
    <div class="rail-sec-lbl">
      <span>異常快速定位</span>
      <span>點選展開高亮</span>
    </div>
    {issues_html}
    <nav class="rail-nav no-print">{nav_html}</nav>
    <div class="rail-meta">{meta_lines_html}</div>
  </aside>

  <main class="main-pane">
    <header class="top-header">
      <div>
        <h1>{_e(title)}</h1>
        <div class="pills">{pills_html}</div>
      </div>
      <div class="theme-switch no-print" title="切換方案 A 深色 SOC ／ 方案 B 淺色簡報">
        <button type="button" class="theme-opt" data-set-theme="dark">A · 深色 SOC</button>
        <button type="button" class="theme-opt" data-set-theme="light">B · 淺色簡報</button>
      </div>
    </header>
    {body_html}
    <div class="footer">network_audit_html.py · 方案 C 雙欄分診架構 ＋ A/B 雙主題 · 離線單檔 HTML（零外部 CDN · 全欄位 XSS 跳脫）</div>
  </main>
</div>
<script>{_COMMON_JS}</script>
</body>
</html>"""


# ---------------------------------------------------------------------------
# Attack Report Renderer (20261230+ JSON Schema)
# ---------------------------------------------------------------------------

def render_attack_html(payload: dict) -> str:
    sl = payload.get("syslog") or {}
    asn = payload.get("asn") or {}
    ph = payload.get("pihole") or {}
    local_logs = payload.get("local_logs") or {}
    top20_geo = payload.get("top20_geo") or {}
    s24_geo = payload.get("top15_slash24_geo") or {}
    dnat_items = ((payload.get("ikuai_cli") or {}).get("dnat") or {}).get("data") or []
    ti = payload.get("threat_intel") or {}
    ipsum = ti.get("ipsum") or {}
    ipsum_scores = ipsum.get("scores") or {}
    scam = ti.get("scamalytics") or {}
    scam_map = scam.get("map") or {}
    rec_bl = ti.get("recommended_blocklist") or {}
    delta = payload.get("delta_vs_prev") or {}

    wan_ips = sl.get("detected_wan_ipv4") or []
    span = sl.get("span") or ["-", "-"]
    peak = sl.get("peak_min") or ["-", 0]
    peak_cnt = int(peak[1] or 0)
    peak_ctx = sl.get("peak_context") or {}
    gaps = sl.get("gaps") or []
    p2p_sum = sl.get("p2p_bt_summary") or {}
    p2p_total = int(p2p_sum.get("total_conns") or 0)
    unsol = int(sl.get("unsolicited_total") or 0)
    atk_total = int(sl.get("attack_only_total") if sl.get("attack_only_total") is not None else max(0, unsol - p2p_total))
    uniq_ips = int(sl.get("unique_src_ips") or 0)
    cache_meta = asn.get("cache") or {}
    gen_at = str(payload.get("generated_at") or "")

    ipsum_min_lv = int(ipsum.get("min_level") or 3)
    ipsum_pct = float(ipsum.get("high_conf_pct") or 0.0)
    ipsum_hc_ips = int(ipsum.get("high_conf_ips") or 0)
    ipsum_ext_ips = int(ipsum.get("extreme_ips") or 0)
    scam_skipped = bool(scam.get("skipped"))
    scam_hr_cnt = int(scam.get("high_risk_count") or 0) if not scam_skipped else 0

    # Local logs dedup summary
    dedup_sum = local_logs.get("dedup_summary") or {}
    in_win_alerts = int(dedup_sum.get("in_window_alerts") or 0)
    out_win_alerts = int(dedup_sum.get("out_of_window_alerts") or 0)
    in_win_kw = dedup_sum.get("in_window_by_keyword") or {}

    # DNS keyword hits (merge Pi-hole + Syslog DNS, split FP vs real)
    dns_real: list[dict] = []
    dns_fp: list[dict] = []
    for h in (ph.get("keyword_hits") or []):
        item = {
            "source": "Pi-hole", "domain": h.get("domain", ""), "count": int(h.get("count") or 0),
            "clients": h.get("top_clients") or {}, "note": h.get("note") or "",
            "fp": bool(h.get("false_positive")),
        }
        (dns_fp if item["fp"] else dns_real).append(item)
    for h in (sl.get("dns_keyword_hits") or []):
        item = {
            "source": "Syslog DNS", "domain": h.get("domain", ""), "count": int(h.get("count") or 0),
            "clients": {}, "note": h.get("note") or "", "fp": bool(h.get("false_positive")),
        }
        (dns_fp if item["fp"] else dns_real).append(item)

    # Exposed high-risk DNAT check
    exposed_dnat: list[dict] = []
    for r in dnat_items:
        if str(r.get("enabled") or "").lower() not in ("yes", "1", "true"):
            continue
        wp = str(r.get("wan_port") or "").strip()
        if any(tok in _HIGH_RISK_DNAT_PORTS for tok in re.split(r"[,;\s]+", wp)):
            exposed_dnat.append(r)

    # --- Unified Triage Engine ---
    issues: list[dict] = []
    severe_kws = {"failed password", "invalid user", "oom-killer", "segfault", "call trace", "syn flood"}
    if "in_window_severe_by_keyword" in dedup_sum:
        sev_kw_map = dedup_sum.get("in_window_severe_by_keyword") or {}
        low_risk_in_win = int(dedup_sum.get("in_window_low_risk_alerts") or 0)
        severe_in_win = sum(int(v) for k, v in sev_kw_map.items() if k in severe_kws)
        auth_fail_in_win = int(sev_kw_map.get("authentication failure") or 0)
    else:
        # Backward-compatible classification for older JSON reports
        _sudo_auth_re = re.compile(r"\bsudo\b.*authentication failure", re.I)
        _rhost_re = re.compile(r"\brhost=(\S*)", re.I)
        _samba_us_re = re.compile(r"/var/lib/samba/usershares/|\bprocess_usershare_file\b", re.I)
        low_seen: set[tuple[str, str, str]] = set()
        low_auth = 0
        low_perm = 0
        for lbl, linfo in local_logs.items():
            if lbl == "dedup_summary" or not isinstance(linfo, dict):
                continue
            sbk = linfo.get("samples_by_keyword") or {}
            for kw_name, items in sbk.items():
                if kw_name not in ("authentication failure", "permission denied"):
                    continue
                for it in (items or []):
                    if not isinstance(it, dict) or not it.get("in_window"):
                        continue
                    ln = str(it.get("line") or "")
                    is_low = False
                    if kw_name == "authentication failure" and _sudo_auth_re.search(ln):
                        rm = _rhost_re.search(ln)
                        if rm is not None and not rm.group(1):
                            is_low = True
                    elif kw_name == "permission denied" and _samba_us_re.search(ln):
                        is_low = True
                    if not is_low:
                        continue
                    norm_ln = re.sub(r"^\S+\s+\S+\s+", "", ln)[:100]
                    dkey = (str(it.get("ts") or ""), kw_name, norm_ln)
                    if dkey in low_seen:
                        continue
                    low_seen.add(dkey)
                    if kw_name == "authentication failure":
                        low_auth += 1
                    else:
                        low_perm += 1
        low_risk_in_win = low_auth + low_perm
        severe_in_win = sum(int(v) for k, v in in_win_kw.items() if k in severe_kws)
        auth_fail_in_win = max(0, int(in_win_kw.get("authentication failure") or 0) - low_auth)

    if severe_in_win > 0 or auth_fail_in_win >= 5:
        issues.append({
            "sev": "red", "title": f"本機窗內嚴重告警 {in_win_alerts} 筆",
            "desc": "偵測到分析區間內核心／暴力認證事件，請立即展開日誌核對",
            "target": "sec-logs",
        })
    elif in_win_alerts > 0:
        if low_risk_in_win > 0:
            desc_txt = f"其中 {low_risk_in_win} 筆屬本機 sudo（rhost= 空白）或 Samba usershares 權限訊息，已降為黃燈，可展開原行確認"
        else:
            desc_txt = "含少量本機認證失敗或權限提示，可展開原行確認"
        issues.append({
            "sev": "yellow", "title": f"本機窗內紀錄 {in_win_alerts} 筆",
            "desc": desc_txt,
            "target": "sec-logs",
        })

    if exposed_dnat:
        ports_txt = ", ".join(str(r.get("wan_port")) for r in exposed_dnat)
        issues.append({
            "sev": "red", "title": f"DNAT 暴露高風險埠（{ports_txt}）",
            "desc": "啟用中的端口轉發含高風險服務埠，建議立即限縮來源或關閉",
            "target": "sec-p2p",
        })

    if scam_hr_cnt > 0:
        issues.append({
            "sev": "red", "title": f"Scamalytics 高風險來源 {scam_hr_cnt} IP",
            "desc": "詐欺分數 ≥ 60 之高風險來源，請優先檢視來源表與封鎖清單",
            "target": "sec-sources",
        })

    if peak_cnt > 1500:
        issues.append({
            "sev": "red", "title": f"異常攻擊峰值 {peak_cnt:,} 次／分",
            "desc": f"發生於 {_fmt_ts(peak[0], True)}，請檢視峰值來源拆解卡",
            "target": "sec-trend",
        })
    elif peak_cnt >= 600:
        top_src0 = (peak_ctx.get("top_srcs") or [{}])[0]
        src_desc = f"主來源 {top_src0.get('ip')}（{top_src0.get('country_zh') or '-'} · {top_src0.get('count', 0)} 次）" if top_src0.get("ip") else f"發生於 {_fmt_ts(peak[0], True)}"
        issues.append({
            "sev": "yellow", "title": f"短時高頻掃描峰值 {peak_cnt:,} 次／分",
            "desc": src_desc,
            "target": "sec-trend",
        })

    if dns_real:
        is_probe_only = all("探測" in (d.get("note") or "") or d["domain"].endswith(".onion") for d in dns_real)
        d0 = dns_real[0]
        cl_txt = ", ".join(f"{k}×{v}" for k, v in (d0.get("clients") or {}).items())
        issues.append({
            "sev": "yellow" if is_probe_only else "red",
            "title": f"DNS 可疑關鍵字命中 {len(dns_real)} 筆（{d0['domain']}）",
            "desc": (f"來源裝置：{cl_txt} · " if cl_txt else "") + (d0.get("note") or "建議核查內網裝置"),
            "target": "sec-dns",
        })

    alert_gaps = [g for g in gaps if str(g.get("status") or "") != "pending_sync"]
    pending_gaps = [g for g in gaps if str(g.get("status") or "") == "pending_sync"]
    if alert_gaps:
        g0 = alert_gaps[-1]
        gtype = {"head": "頭部", "tail": "尾部", "internal": "區間"}.get(str(g0.get("type") or ""), "")
        st_lbl = "逾期未同步" if str(g0.get("status") or "") == "overdue" else f"{gtype}斷層"
        issues.append({
            "sev": "yellow", "title": f"Syslog {st_lbl} {len(alert_gaps)} 處（最長 {max(float(g.get('gap_minutes') or 0) for g in alert_gaps):.1f}m）",
            "desc": f"最新紀錄停在 {_fmt_ts(g0.get('from'), True)}，建議確認 Syslog 同步排程或傳輸服務",
            "target": "sec-trend",
        })

    bl_ips = _filter_blocklist_for_html(rec_bl.get("ips") or [])
    if bl_ips or ipsum_ext_ips > 0:
        issues.append({
            "sev": "yellow", "title": f"建議封鎖清單 {len(bl_ips)} IP / {len(rec_bl.get('cidrs') or [])} 網段",
            "desc": f"威脅等級 ≥{ipsum_min_lv} 命中 {ipsum_hc_ips:,} IP（極高危 {ipsum_ext_ips:,} IP），已排除商業測繪",
            "target": "sec-blocklist",
        })

    red_cnt = sum(1 for i in issues if i["sev"] == "red")
    yellow_cnt = sum(1 for i in issues if i["sev"] == "yellow")
    if red_cnt > 0:
        light, light_label = "red", f"紅燈 · 需馬上注意（{red_cnt} 項）"
        verdict = "偵測到高風險本機事件、暴露埠或惡意命中，請立即點擊下方紅燈項目核查處置。"
    elif yellow_cnt > 0:
        light, light_label = "yellow", f"黃燈 · 有時間再看看（{yellow_cnt} 項）"
        verdict = "無明確入侵或窗內本機安全告警；整體以公網掃描為主，建議有空檢視下方黃燈項目與封鎖清單。"
    else:
        light, light_label = "green", "綠燈 · 目前很安全"
        verdict = "無本機異常、無資料斷層、無高危暴露，屬低度常態公網背景探測。"

    tips: dict[str, str] = {}

    # Delta pill for Attack KPI (prefer pure attack_only_delta_pct to match KPI card value)
    delta_pill = ""
    raw_dpct = None
    if delta:
        raw_dpct = delta.get("attack_only_delta_pct")
        if raw_dpct is None:
            raw_dpct = delta.get("total_delta_pct")
    if raw_dpct is not None:
        dpct = float(raw_dpct)
        dcls = "delta-up" if dpct > 5 else "delta-down" if dpct < -5 else "delta-flat"
        arrow = "↑" if dpct > 0 else "↓" if dpct < 0 else "→"
        delta_pill = f'<span class="delta-pill {dcls}">較前期 {dpct:+.1f}% {arrow}</span>'

    # Symmetrical 4x2 KPI Grid
    kpis = f"""
    <section class="kpi-grid-4">
      <div class="kpi"><div class="kpi-label"><span>實質外部攻擊探測</span>{delta_pill}</div><div class="kpi-val">{_fmt_int(atk_total)}</div><div class="kpi-foot">已抽離 {_fmt_int(p2p_total)} 筆 P2P/6888 · 平均 {sl.get('avg_per_min', 0)} 次／分</div></div>
      <div class="kpi"><div class="kpi-label"><span>獨立外部來源 IP</span></div><div class="kpi-val">{_fmt_int(uniq_ips)}</div><div class="kpi-foot">100% 離線 MMDB 全量歸屬</div></div>
      <div class="kpi"><div class="kpi-label"><span>每分鐘攻擊峰值</span></div><div class="kpi-val" style="color:{'var(--danger)' if peak_cnt > 1500 else 'var(--warn)' if peak_cnt >= 600 else 'var(--accent)'}">{_fmt_int(peak_cnt)}</div><div class="kpi-foot mono">{_e(_fmt_ts(peak[0], True))}</div></div>
      <div class="kpi"><div class="kpi-label"><span>Syslog 資料缺口</span></div><div class="kpi-val" style="color:{'var(--warn)' if alert_gaps else 'var(--ok)'}">{len(alert_gaps)} 處</div><div class="kpi-foot">{f'尾斷層 {alert_gaps[-1].get("gap_minutes")} 分鐘' if alert_gaps else (f'待同步 {pending_gaps[-1].get("gap_minutes")} 分鐘（下次 {_fmt_ts(pending_gaps[-1].get("next_sync_at"), False)[11:16] or "排程"}）' if pending_gaps else '頭／中／尾皆無斷層')}</div></div>
      <div class="kpi"><div class="kpi-label"><span>威脅等級 ≥{ipsum_min_lv} 命中率</span></div><div class="kpi-val" style="color:{'var(--warn)' if ipsum_hc_ips else 'var(--ok)'}">{f'{ipsum_pct:.1f}%' if ipsum and not ipsum.get('skipped') else '未查詢'}</div><div class="kpi-foot">{_fmt_int(ipsum_hc_ips)} 高信度 IP（極高危 {_fmt_int(ipsum_ext_ips)}）</div></div>
      <div class="kpi"><div class="kpi-label"><span>Scamalytics 高風險</span></div><div class="kpi-val" style="color:{'var(--muted)' if scam_skipped else 'var(--danger)' if scam_hr_cnt else 'var(--ok)'}">{'未查詢' if scam_skipped else f'{_fmt_int(scam_hr_cnt)} IP'}</div><div class="kpi-foot">{'已略過（仍保留 IP2Proxy 標籤）' if scam_skipped else '詐欺分數 ≥ 60'}</div></div>
      <div class="kpi"><div class="kpi-label"><span>本機窗內安全事件</span></div><div class="kpi-val" style="color:{'var(--danger)' if severe_in_win else 'var(--warn)' if in_win_alerts else 'var(--ok)'}">{_fmt_int(in_win_alerts)} 筆</div><div class="kpi-foot">已去重 · 另排除 {out_win_alerts} 筆窗外舊紀錄</div></div>
      <div class="kpi"><div class="kpi-label"><span>DNS 實質可疑網域</span></div><div class="kpi-val" style="color:{'var(--warn)' if dns_real else 'var(--ok)'}">{len(dns_real)} 筆</div><div class="kpi-foot">已自動摺疊 {len(dns_fp)} 筆 NTP 誤報</div></div>
    </section>"""

    # Section 1: 48h 10-minute Trend SVG + Peak Context Breakdown Card
    trend_svg = _svg_attack_timeline(sl.get("timeline_10m") or [], gaps, peak, span, gen_at, tips)
    peak_srcs_html = ""
    if peak_ctx:
        p_tot = max(1, int(peak_ctx.get("count") or 1))
        psrc_items = [
            (
                f"{s.get('ip')} ({_zh_country(s.get('country_code'), s.get('country_zh'))})",
                float(s.get("count") or 0),
                f"{_fmt_int(s.get('count'))} 次 · {int(s.get('count') or 0) / p_tot * 100:.1f}%",
                "var(--danger)" if (int(s.get("count") or 0) / p_tot) >= 0.5 else "var(--warn)",
                str(s.get("org") or "-"),
            )
            for s in (peak_ctx.get("top_srcs") or [])[:5]
        ]
        pports = " ".join(
            f'<span class="tag mono nowrap">{_e(p)}{(" " + _PORT_LABELS[str(p)]) if str(p) in _PORT_LABELS else ""} × {c}</span>'
            for p, c in (peak_ctx.get("top_dst_ports") or [])[:5]
        )
        pprotos = " · ".join(f"{k.upper()} {v:,}" for k, v in (peak_ctx.get("protos") or {}).items())
        peak_srcs_html = (
            f'<div class="muted mono" style="font-size:11.5px;margin-bottom:8px">'
            f'視窗：{_e(peak_ctx.get("window"))} · 共 <b>{_fmt_int(peak_ctx.get("count"))}</b> 次（{_e(pprotos)}）</div>'
            f'{_html_hbar_list(psrc_items, max_val=float(p_tot))}'
            f'<div style="margin-top:12px"><div class="muted" style="font-size:11.5px;margin-bottom:5px">峰值熱門目的埠：</div>{pports or "<span class=muted>-</span>"}</div>'
        )
    else:
        peak_srcs_html = '<div class="empty">無峰值上下文資料</div>'

    # Section 2: Country Share (100% full coverage + uniq_ips / high_conf / top_org) & Protocols
    cshare = asn.get("country_share") or []
    donut_items = [(_zh_country(c.get("country_code"), c.get("country_zh")), float(c["count"]), _fmt_int(c["count"])) for c in cshare[:8]]
    if len(cshare) > 8:
        rest = sum(int(c["count"]) for c in cshare[8:])
        donut_items.append(("其他國家", float(rest), _fmt_int(rest)))
    country_bars = _html_hbar_list([
        (
            f"{_zh_country(c.get('country_code'), c.get('country_zh'))} ({c.get('country_code')})",
            float(c["count"]),
            f"{_fmt_int(c['count'])} 次 · {c.get('pct_of_sampled', 0)}%",
            "",
            f"{_fmt_int(c.get('uniq_ips'))} IP（高危 {_fmt_int(c.get('high_conf_ips'))}）· 主來源：{c.get('top_org') or '-'}",
        )
        for c in cshare[:10]
    ])
    country_note = (
        f'<div class="info-box">離線 MMDB 國家覆蓋率：<b>{asn.get("coverage_pct", 0)}%</b>'
        f'（已歸屬 {_fmt_int(asn.get("covered_connections"))} 次連線、{_fmt_int(asn.get("sampled_ips"))} 個獨立 IP、共 {len(cshare)} 國）。</div>'
        if not asn.get("skipped")
        else '<div class="note-box">本次以 <code>--no-asn</code> 略過 GeoIP / ASN 查詢。</div>'
    )

    protos = [(k.upper(), float(v), _fmt_int(v)) for k, v in sorted((sl.get("protos") or {}).items(), key=lambda x: -x[1])]
    ptiers = [(k, float(v), _fmt_int(v)) for k, v in (sl.get("port_tiers") or {}).items()]
    fp = sl.get("fingerprints") or {}
    shared_sp = fp.get("shared_src_ports_top10") or []
    shared_html = " ".join(f'<span class="tag mono nowrap">SP {p} × {n} IP</span>' for p, n in shared_sp) or '<span class="muted">無明顯共用來源埠</span>'

    # Section 3: High-risk ports (clean, no 6888) + Dedicated P2P/BT & DNAT Card
    hr = sl.get("high_risk_ports") or {}
    hr_bars = _html_hbar_list([
        (
            f"Port {p}（{_PORT_LABELS.get(str(p), 'Service')}）",
            float(info["count"]),
            f"{_fmt_int(info['count'])} 次",
            "#fb7185" if int(info["count"]) >= 500 else "#fbbf24" if int(info["count"]) >= 150 else "#38bdf8",
            "Top: " + ", ".join(f"{sip} ({sc})" for sip, sc in (info.get("top_srcs") or [])[:2]),
        )
        for p, info in list(hr.items())[:12]
    ])

    dnat_rows = []
    for r in dnat_items:
        en = str(r.get("enabled") or "").lower() in ("yes", "1", "true")
        wp = str(r.get("wan_port") or "-")
        is_hr = en and any(tok in _HIGH_RISK_DNAT_PORTS for tok in re.split(r"[,;\s]+", wp))
        r_tag = (
            '<span class="tag tag-danger nowrap">高危暴露</span>'
            if is_hr
            else '<span class="tag tag-cloud nowrap">已知 BT/P2P</span>'
            if wp in (p2p_sum.get("ports") or [])
            else '<span class="tag tag-ok nowrap">正常轉發</span>'
        )
        tsrcs = ", ".join(f"{ip} ({c})" for ip, c in (r.get("top_srcs") or [])[:3]) or "-"
        dnat_rows.append(
            f'<tr>'
            f'<td><b>{_e(r.get("tagname") or "-")}</b> {r_tag}</td>'
            f'<td class="mono nowrap">{_e(wp)} → {_e(r.get("lan_addr"))}:{_e(r.get("lan_port"))}</td>'
            f'<td class="mono">{_e(r.get("protocol") or "-")}</td>'
            f'<td class="num">{_fmt_int(r.get("window_hits"))}</td>'
            f'<td class="mono muted">{_e(tsrcs)}</td>'
            f'</tr>'
        )
    p2p_ports_txt = ", ".join(str(p) for p in (p2p_sum.get("ports") or ["6888"]))
    p2p_srcs_txt = " ".join(f'<span class="tag mono nowrap">{_e(ip)} × {c}</span>' for ip, c in (p2p_sum.get("top_srcs") or [])[:6]) or '<span class="muted">本區間無紀錄</span>'

    # Section 4: Top 20 Src IPs & Top 15 /24
    src_rows = []
    for x in (sl.get("top20_src_ips") or []):
        ip = x["ip"]
        g = top20_geo.get(ip) or {}
        org = str(g.get("org") or "")
        as_name = str(g.get("as") or "")
        cc_zh = _zh_country(g.get("countryCode"), g.get("country_zh"))
        twnic_str = _fmt_twnic(g)
        cls_lbl, cls_tag = _classify_org(org, as_name)
        is_scanner = cls_tag == "tag-scanner"
        ports_str = ", ".join(str(p) for p in (x.get("sample_ports") or []))
        isc = int(ipsum_scores.get(ip, 0) or 0)
        sinfo = scam_map.get(ip)
        ssc_sort = _scam_sort_val(sinfo)
        is_alert_row = (not is_scanner) and (isc >= ipsum_min_lv or ssc_sort >= 60 or int(x.get("count") or 0) >= 400)
        org_disp = _e(org or as_name or "-") + (f'<div class="muted" style="font-size:11px">TWNIC: {_e(twnic_str)}</div>' if twnic_str else "")
        src_rows.append(
            f'<tr data-scanner="{"1" if is_scanner else "0"}" data-non-alert="{"0" if is_alert_row else "1"}">'
            f'<td class="mono nowrap">{_e(ip)}{_copy_btn(ip)}</td>'
            f'<td class="num" data-sort="{x["count"]}">{_fmt_int(x["count"])}</td>'
            f'<td class="num" data-sort="{x["uniq_dst_ports"]}">{_fmt_int(x["uniq_dst_ports"])}</td>'
            f'<td class="num" data-sort="{x["uniq_src_ports"]}">{_fmt_int(x["uniq_src_ports"])}</td>'
            f'<td class="mono muted">{_e(ports_str)}</td>'
            f'<td class="nowrap">{_e(cc_zh)}</td>'
            f'<td data-sort="{isc}">{_ipsum_badge(isc)}</td>'
            f'<td data-sort="{ssc_sort}">{_scam_score_cell(sinfo)}</td>'
            f'<td class="nowrap">{_anon_tags(sinfo)}</td>'
            f'<td><span class="tag {cls_tag} nowrap">{_e(cls_lbl)}</span> {org_disp}</td>'
            f'</tr>'
        )

    s24_rows = []
    for x in (sl.get("top15_slash24") or []):
        cidr = x["cidr"]
        g = s24_geo.get(cidr) or {}
        org = str(g.get("org") or "")
        as_name = str(g.get("as") or "")
        cc_zh = _zh_country(g.get("countryCode"), g.get("country_zh"))
        cls_lbl, cls_tag = _classify_org(org, as_name)
        pct = (int(x["count"]) / max(1, atk_total) * 100.0)
        is_new = cidr in (delta.get("new_top_cidrs") or [])
        new_badge = ' <span class="tag tag-warn nowrap">新進</span>' if is_new else ""
        s24_rows.append(
            f'<tr data-scanner="{"1" if cls_tag == "tag-scanner" else "0"}">'
            f'<td class="mono nowrap">{_e(cidr)}{_copy_btn(cidr)}{new_badge}</td>'
            f'<td class="num" data-sort="{x["count"]}">{_fmt_int(x["count"])}</td>'
            f'<td class="num" data-sort="{pct:.2f}">{pct:.2f}%</td>'
            f'<td class="num" data-sort="{x["uniq_ips"]}">{_fmt_int(x["uniq_ips"])}</td>'
            f'<td class="nowrap">{_e(cc_zh)}</td>'
            f'<td><span class="tag {cls_tag} nowrap">{_e(cls_lbl)}</span> {_e(as_name or org or "-")}</td>'
            f'</tr>'
        )

    cross_org = asn.get("cross_country_or_asn_orgs") or {}
    cross_html = "".join(
        f'<div style="margin-bottom:8px"><b>{_e(org)}</b>：'
        + " ".join(f'<span class="tag tag-neutral nowrap">{_e(c)} · {_e(a)}</span>' for c, a in pairs)
        + "</div>"
        for org, pairs in list(cross_org.items())[:12]
    ) or '<div class="muted">未發現跨國或跨 ASN 同營運機構關聯。</div>'

    # Section 5: Expandable Local Logs (with timestamps + context_after) & DNS Keyword Check
    local_blocks = []
    for label, info in local_logs.items():
        if label == "dedup_summary" or not isinstance(info, dict) or not info.get("exists"):
            continue
        cnt_in = info.get("counts_in_window") or {}
        cnt_all = info.get("counts") or {}
        sbk = info.get("samples_by_keyword") or {}
        in_tot = sum(int(v) for k, v in cnt_in.items() if k != "sudo")
        all_samples: list[tuple[str, dict]] = []
        for kw, slist in sbk.items():
            for s in (slist or []):
                all_samples.append((kw, s))

        kw_tags = []
        for k, v in cnt_all.items():
            vin = int(cnt_in.get(k) or 0)
            if k == "sudo":
                kw_tags.append(f'<span class="tag tag-na nowrap">sudo: {_fmt_int(v)}</span>')
            elif vin > 0:
                kw_tags.append(f'<span class="tag tag-warn nowrap">{_e(k)}: 窗內 {vin} / 全部 {v}</span>')
            else:
                kw_tags.append(f'<span class="tag tag-na nowrap">{_e(k)}: 窗內 0（歷史 {v}）</span>')
        if not kw_tags:
            kw_tags.append('<span class="tag tag-ok nowrap">無異常關鍵字</span>')

        sample_html = ""
        if all_samples:
            entries = []
            for kw, s in all_samples:
                inw = bool(s.get("in_window"))
                w_tag = '<span class="tag tag-warn nowrap">分析窗內</span>' if inw else '<span class="tag tag-na nowrap">窗外歷史</span>'
                ctx = s.get("context_after") or []
                ctx_html = f'<pre class="log-ctx mono">{_e(chr(10).join(ctx))}</pre>' if ctx else ""
                entries.append(
                    f'<div class="log-entry">'
                    f'<div class="log-meta">{w_tag}<span class="tag tag-neutral nowrap">{_e(kw)}</span>'
                    f'<span class="mono muted">{_e(_fmt_ts(s.get("ts")))}</span></div>'
                    f'<div class="log-line mono">{_e(s.get("line"))}</div>{ctx_html}</div>'
                )
            sample_html = "".join(entries)
        else:
            sample_html = '<div class="muted" style="font-size:12px">無符合關鍵字之原始日誌樣本。</div>'

        local_blocks.append(
            f'<details class="acc"{" open" if in_tot > 0 else ""}>'
            f'<summary>'
            f'<div><b>{_e(label)}</b> <span class="muted mono">({_fmt_bytes(info.get("size_bytes"))})</span></div>'
            f'<div style="display:flex;gap:5px;flex-wrap:wrap;align-items:center">{"".join(kw_tags)}'
            f'<span class="muted" style="font-size:11.5px;margin-left:4px">{len(all_samples)} 筆原行 ▾</span></div>'
            f'</summary>'
            f'<div class="acc-body">{sample_html}</div></details>'
        )

    out_kw_desc = "、".join(f"{k} × {v}" for k, v in (dedup_sum.get("out_of_window_by_keyword") or {}).items())
    local_sum_box = (
        f'<div class="{"ok-box" if in_win_alerts == 0 else "note-box"}">'
        f'<b>本機日誌跨檔去重摘要（share_* / var_*）：</b>分析窗內告警 <b>{in_win_alerts} 筆</b>；'
        f'窗外歷史紀錄 <b>{out_win_alerts} 筆</b>'
        + (f'（{_e(out_kw_desc)}，不計入本次紅燈）' if out_kw_desc else '')
        + '。點開下方任一日誌卡即可直接檢視時間戳與 Call Trace 堆疊，免 SSH 登入主機。</div>'
    )

    # DNS real table + folded FP
    if dns_real:
        dns_rows = "".join(
            f'<tr>'
            f'<td><span class="tag tag-warn nowrap">{_e(d["source"])}</span></td>'
            f'<td class="mono nowrap">{_e(d["domain"])}{_copy_btn(d["domain"])}</td>'
            f'<td class="num">{_fmt_int(d["count"])}</td>'
            f'<td class="mono">{_e(", ".join(f"{k} ({v})" for k, v in d["clients"].items()) or "-")}</td>'
            f'<td>{_e(d["note"] or "-")}</td></tr>'
            for d in dns_real
        )
        dns_main_html = (
            f'<div class="table-wrap"><table><thead><tr><th>來源</th><th>網域</th><th class="num">次數</th><th>查詢裝置</th><th>判讀備註</th></tr></thead>'
            f'<tbody>{dns_rows}</tbody></table></div>'
        )
    else:
        dns_main_html = f'<div class="ok-box">✓ Pi-hole 已掃描 <b>{_fmt_int(ph.get("scanned"))}</b> 筆查詢，無實質惡意關鍵字命中。</div>'

    dns_fp_html = ""
    if dns_fp:
        fp_rows = "".join(
            f'<tr><td><span class="tag tag-na nowrap">{_e(d["source"])}</span></td>'
            f'<td class="mono">{_e(d["domain"])}</td><td class="num">{_fmt_int(d["count"])}</td>'
            f'<td class="muted">{_e(d["note"] or "已知誤報")}</td></tr>'
            for d in dns_fp
        )
        dns_fp_html = (
            f'<details class="fp-box">'
            f'<summary>▸ 已排除的誤報（{len(dns_fp)} 筆 NTP 網路校時服務 · 預設收合，點此展開）</summary>'
            f'<div class="table-wrap"><table><thead><tr><th>來源</th><th>網域</th><th class="num">次數</th><th>排除原因</th></tr></thead>'
            f'<tbody>{fp_rows}</tbody></table></div></details>'
        )

    # Section 6: WAN & Full Blocklist Card
    wan_boxes = "".join(f'<span class="wan-ip mono">{_e(ip)}</span>{_copy_btn(ip)}' for ip in wan_ips) or '<span class="muted">未偵測到公網 IPv4</span>'
    blocklist_html = _build_blocklist_card(rec_bl, ipsum)

    body = f"""
    {kpis}

    <section class="section" id="sec-trend">
      <div class="sec-title">
        <h2><span class="sec-num">1</span>{payload.get('hours')} 小時流量趨勢圖與峰值來源拆解</h2>
        <div class="chart-legend" style="margin:0">
          <span><span class="dot" style="background:var(--accent)"></span>實質攻擊探測（10m）</span>
          <span><span class="dot" style="background:var(--danger)"></span>1 分鐘峰值</span>
          <span><span class="dot" style="background:var(--muted)"></span>10 分鐘最高量</span>
          <span><span class="dot" style="background:var(--accent2)"></span>P2P/BT 6888</span>
          <span><span class="dot" style="background:var(--warn)"></span>Syslog 斷層</span>
        </div>
      </div>
      <div class="grid-8-4">
        <div class="card">
          <h3>每 10 分鐘趨勢（每 1 小時垂直虛線）</h3>
          <div class="svg-box">{trend_svg}</div>
        </div>
        <div class="card">
          <h3>峰值當下 Top 來源與目的埠</h3>
          {peak_srcs_html}
        </div>
      </div>
    </section>

    <section class="section" id="sec-country">
      <div class="sec-title"><h2><span class="sec-num">2</span>國家連線占比（全量歸屬）與協定指紋</h2></div>
      <div class="grid-2">
        <div class="card">
          <h3>國家來源占比（前 10 大 · 繁體中文）</h3>
          <div class="chart-split">
            {_svg_donut(donut_items, _fmt_int(asn.get("covered_connections") if not asn.get("skipped") else 0), f"{len(cshare)} 國歸屬")}
            {country_bars}
          </div>
          {country_note}
        </div>
        <div class="card">
          <h3>協定比例</h3>
          {_html_stacked_bar(protos)}
          <h3 style="margin-top:18px">目的埠分層</h3>
          {_html_stacked_bar(ptiers)}
          <h3 style="margin-top:18px">掃描器指紋統計</h3>
          <div class="grid-3">
            <div class="kpi" style="padding:10px 12px"><div class="kpi-label">出現 ≥2 次 IP</div><div class="kpi-val" style="font-size:18px">{_fmt_int(fp.get('multi_hit_ips'))}</div></div>
            <div class="kpi" style="padding:10px 12px"><div class="kpi-label">固定來源埠 IP</div><div class="kpi-val" style="font-size:18px">{_fmt_int(fp.get('fixed_src_port_ips'))}</div></div>
            <div class="kpi" style="padding:10px 12px"><div class="kpi-label">16 倍數間距 IP</div><div class="kpi-val" style="font-size:18px">{_fmt_int(fp.get('mult16_spacing_ips'))}</div></div>
          </div>
          <div style="margin-top:10px">{shared_html}</div>
        </div>
      </div>
    </section>

    <section class="section" id="sec-ports">
      <div class="sec-title"><h2><span class="sec-num">3</span>高風險服務埠與獨立 P2P / DNAT 分類</h2></div>
      <div class="grid-2" style="margin-bottom:14px">
        <div class="card">
          <h3>高風險服務埠探測排行（已排除 P2P/6888）</h3>
          {hr_bars}
        </div>
        <div class="card">
          <h3>前 25 名目的連接埠</h3>
          <div class="table-wrap" style="max-height:430px;overflow-y:auto">
            <table class="sortable">
              <thead><tr><th>目的埠</th><th>常見服務</th><th class="num">次數</th></tr></thead>
              <tbody>
                {"".join(f'<tr><td class="mono">{_e(p)}</td><td>{_e(_PORT_LABELS.get(str(p), "-"))}</td><td class="num" data-sort="{c}">{_fmt_int(c)}</td></tr>' for p, c in (sl.get("top25_dst_ports") or []))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
      <div class="card" id="sec-p2p">
        <h3>獨立分類：P2P / BT（Port {_e(p2p_ports_txt)}）與 iKuai DNAT 規則命中明細</h3>
        <div class="info-box" style="margin-top:0">
          <b>P2P / BT 獨立統計：</b>本區間共 <b>{_fmt_int(p2p_total)}</b> 次（獨立 Peer <b>{_fmt_int(p2p_sum.get("unique_src_ips"))}</b> IP，已自高風險埠與未收錄掃描器清單抽離）。
          <div style="margin-top:6px">Top Peer：{p2p_srcs_txt}</div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>DNAT 規則標籤</th><th>WAN → LAN 轉發</th><th>協定</th><th class="num">窗內命中</th><th>前 3 來源 IP</th></tr></thead>
            <tbody>{"".join(dnat_rows) or '<tr><td colspan="5" class="muted">目前無啟用中的 iKuai DNAT 轉發規則</td></tr>'}</tbody>
          </table>
        </div>
      </div>
    </section>

    <section class="section" id="sec-sources">
      <div class="sec-title"><h2><span class="sec-num">4</span>前 20 大來源 IP 與 /24 網段聚類</h2></div>
      <div class="card" style="margin-bottom:14px">
        <div class="table-tools">
          <h3 style="margin:0;margin-right:auto">高頻來源 IP 明細</h3>
          <button type="button" class="btn no-print" id="hideScannerBtn">隱藏商業測繪平台</button>
          <input class="search-input" type="search" placeholder="搜尋 IP、國家、機構..." data-filter-table="tblSrc">
        </div>
        <div class="table-wrap">
          <table class="sortable" id="tblSrc">
            <thead><tr><th>來源 IP</th><th class="num">次數</th><th class="num">目的埠數</th><th class="num">來源埠數</th><th>抽樣目的埠</th><th>國家</th><th>威脅等級</th><th>詐欺分數</th><th>匿名標籤</th><th>分類 / ASN 機構</th></tr></thead>
            <tbody>{"".join(src_rows)}</tbody>
          </table>
        </div>
      </div>
      <div class="grid-2">
        <div class="card">
          <div class="table-tools">
            <h3 style="margin:0;margin-right:auto">/24 網段集中度（Top 15）</h3>
            <input class="search-input" style="min-width:170px" type="search" placeholder="篩選網段 / ASN..." data-filter-table="tblS24">
          </div>
          <div class="table-wrap">
            <table class="sortable" id="tblS24">
              <thead><tr><th>/24 網段</th><th class="num">次數</th><th class="num">佔比</th><th class="num">IP 數</th><th>國家</th><th>分類 / AS</th></tr></thead>
              <tbody>{"".join(s24_rows)}</tbody>
            </table>
          </div>
        </div>
        <div class="card">
          <h3>跨國／跨 ASN 同營運者關聯</h3>
          {cross_html}
        </div>
      </div>
    </section>

    <section class="section" id="sec-logs">
      <div class="sec-title"><h2><span class="sec-num">5</span>本機日誌原行檢查與 DNS 關鍵字</h2></div>
      {local_sum_box}
      {"".join(local_blocks) or '<div class="card empty">未發現本機日誌檔</div>'}
      <div class="card" id="sec-dns" style="margin-top:14px">
        <h3>Pi-hole 與 Syslog DNS 關鍵字檢查（已掃描 {_fmt_int(ph.get("scanned"))} 筆）</h3>
        {dns_main_html}
        {dns_fp_html}
      </div>
    </section>

    <section class="section" id="sec-wan">
      <div class="sec-title"><h2><span class="sec-num">6</span>WAN IPv4 與建議封鎖清單</h2></div>
      <div class="grid-2">
        <div class="card">
          <h3>我方公網 IPv4（WAN IP）</h3>
          <div class="wan-box">{wan_boxes}</div>
          <div class="info-box" style="margin-top:12px">目前 iKuai DNAT 規則共 <b>{len(dnat_items)}</b> 筆（高危暴露 <b>{len(exposed_dnat)}</b> 筆）。建議持續確認未將 22 / 445 / 3389 / 8291 / 6379 暴露至公網。</div>
        </div>
        <div class="card">
          <h3>降噪與處置原則</h3>
          <ul style="margin:0;padding-left:18px;line-height:1.85">
            <li>標記為 <span class="tag tag-scanner">商業測繪平台</span> 的來源多屬被動研究掃描，已自封鎖清單排除。</li>
            <li>一般 <span class="tag tag-vps">機房 / VPS / ISP</span> 採中性標記避免紅色疲勞，欲降噪可優先匯入下方「建議封鎖清單」。</li>
            <li>本報表全程唯讀產出，未對路由器、Pi-hole 或本機系統進行任何設定修改。</li>
          </ul>
        </div>
      </div>
      {blocklist_html}
    </section>"""

    # Compact geo payload embedded in <head> for index.html offline World Threat Map
    target_geo = asn.get("target_geo") or {"country_code": "TW", "country_zh": "台灣", "lat": 25.03, "lon": 121.56}
    geo_meta_obj = {
        "ts": _fmt_ts(gen_at),
        "hours": payload.get("hours"),
        "light": light,
        "red": red_cnt,
        "yellow": yellow_cnt,
        "total": atk_total,
        "p2p": p2p_total,
        "cov": asn.get("coverage_pct", 0),
        "wan": wan_ips[0] if wan_ips else "",
        "delta_pct": delta.get("total_delta_pct"),
        "target": {
            "cc": target_geo.get("country_code", "TW"),
            "zh": target_geo.get("country_zh", "台灣"),
            "lat": target_geo.get("lat", 25.03),
            "lon": target_geo.get("lon", 121.56),
        },
        "countries": [
            {
                "cc": c.get("country_code"),
                "zh": _zh_country(c.get("country_code"), c.get("country_zh")),
                "cnt": int(c.get("count") or 0),
                "pct": float(c.get("pct_of_sampled") or 0.0),
                "ips": int(c.get("uniq_ips") or 0),
                "hc": int(c.get("high_conf_ips") or 0),
                "org": str(c.get("top_org") or ""),
            }
            for c in cshare[:40]
        ],
    }

    triage_summary = f"攻擊 {_fmt_int(atk_total)} 次 · 峰值 {_fmt_int(peak_cnt)}/分" + (f" · 缺口 {len(alert_gaps)}" if alert_gaps else "") + f" · 建議封鎖 {len(bl_ips)} IP"
    threat_meta = f"威脅等級≥{ipsum_min_lv}: {ipsum_hc_ips}" + (f" · 高風險 {scam_hr_cnt} IP" if scam_hr_cnt else "")

    return _html_shell_triage(
        title=f"網路攻擊與掃描安全稽核報告（{payload.get('hours')}h）",
        verdict=verdict,
        light=light,
        light_label=light_label,
        issues=issues,
        nav_items=[
            ("sec-trend", "48h 趨勢與峰值"),
            ("sec-country", "國家與協定"),
            ("sec-ports", "高風險埠與 P2P"),
            ("sec-sources", "來源 IP 與 /24"),
            ("sec-logs", "本機日誌與 DNS"),
            ("sec-wan", "WAN 與封鎖清單"),
        ],
        body_html=body,
        meta_pills=[
            f'分析區間：<b>{_e(payload.get("hours"))} 小時</b>',
            f'時間窗：<span class="mono">{_e(_fmt_ts(span[0], True))} ~ {_e(_fmt_ts(span[1], True))}</span>',
            f'WAN：<span class="mono">{_e(", ".join(wan_ips) or "未偵測")}</span>',
            f'去重略過：<b>{_fmt_int(sl.get("dedup_dropped"))}</b>',
        ],
        rail_meta_lines=[
            f'產出時間：<span class="mono">{_e(_fmt_ts(gen_at))}</span>',
            f'時間窗：<span class="mono">{_e(_fmt_ts(span[0], True))} ~ {_e(_fmt_ts(span[1], True))}</span>',
            f'離線 MMDB：命中 <b>{_fmt_int(cache_meta.get("cache_hits"))}/{_fmt_int(cache_meta.get("requested_ips"))}</b>（外連 {cache_meta.get("api_queried", 0)}）',
        ],
        tips=tips,
        extra_meta_tags=[
            ("na-traffic-light", f"{light}|{red_cnt}|{yellow_cnt}"),
            ("na-triage-summary", triage_summary),
            ("na-threat-summary", threat_meta),
            ("na-attack-geo", json.dumps(geo_meta_obj, ensure_ascii=False, separators=(",", ":"))),
        ],
    )


def _filter_blocklist_for_html(raw_ips: list) -> list:
    """Return only entries marked out_html=True (backward-compatible with older JSONs)."""
    if not raw_ips:
        return []
    if any(isinstance(x, dict) and "out_html" in x for x in raw_ips):
        return [x for x in raw_ips if isinstance(x, dict) and x.get("out_html") is True]
    return [x for x in raw_ips if isinstance(x, dict) and not x.get("is_scanner")][:25]


def _build_blocklist_card(rec_bl: dict, ipsum: dict) -> str:
    ips = _filter_blocklist_for_html(rec_bl.get("ips") or [])
    cidrs = rec_bl.get("cidrs") or []
    unlisted = ipsum.get("unlisted_high_freq") or []
    if not ips and not cidrs and not unlisted:
        return ""
    plain_lines = [str(x["ip"]) for x in ips] + [str(c) for c in cidrs]
    plain_text = "\n".join(plain_lines)
    na_tag = '<span class="tag tag-na nowrap">N/A</span>'
    rows_html = "".join(
        f'<tr>'
        f'<td class="mono nowrap">{_e(x["ip"])}{_copy_btn(str(x["ip"]))}</td>'
        f'<td class="num" data-sort="{x.get("count", 0)}">{_fmt_int(x.get("count"))}</td>'
        f'<td data-sort="{x.get("ipsum_score", 0)}">{_ipsum_badge(x.get("ipsum_score"))}</td>'
        f'<td class="num" data-sort="{x.get("scamalytics_score") if x.get("scamalytics_score") is not None else -1}">'
        f'{_e(x.get("scamalytics_score")) if x.get("scamalytics_score") is not None else na_tag}</td>'
        f'<td class="nowrap">{_e(_zh_country(None, x.get("country_zh")))}</td>'
        f'<td>{_e(x.get("org") or "-")}</td></tr>'
        for x in ips
    )
    unlisted_html = (
        '<div class="note-box" style="margin-top:12px"><b>威脅情資未收錄但高頻掃描的新來源 IP（已排除 P2P/6888）：</b>'
        + " ".join(f'<span class="tag mono nowrap">{_e(u["ip"])} ({_fmt_int(u["count"])})</span>' for u in unlisted[:12])
        + "</div>"
        if unlisted
        else ""
    )
    copy_all_btn = (
        f'<button type="button" class="btn copy-btn" data-copy="{_e(plain_text)}" style="margin-left:auto">一鍵複製全部封鎖清單 ({len(plain_lines)})</button>'
        if plain_lines
        else ""
    )
    cidr_tags = " ".join(f'<span class="tag mono nowrap">{_e(c)}</span>' for c in cidrs) or "無"
    return (
        f'<div class="card" id="sec-blocklist" style="margin-top:14px">'
        f'<div class="table-tools"><h3 style="margin:0">建議優先封鎖清單（完整 {len(ips)} IP ＋ {len(cidrs)} 網段 · 已排除合法測繪與 P2P）</h3>{copy_all_btn}</div>'
        f'<div class="muted" style="font-size:12px;margin-bottom:10px">建議 /24 網段：{cidr_tags}</div>'
        f'<div class="table-wrap"><table class="sortable"><thead><tr><th>IP</th><th class="num">探測數</th><th>威脅等級</th><th class="num">詐欺分數</th><th>國家</th><th>機構</th></tr></thead>'
        f'<tbody>{rows_html or "<tr><td colspan=6 class=muted>無符合高風險門檻的單一 IP</td></tr>"}</tbody></table></div>'
        f'{unlisted_html}</div>'
    )


# ---------------------------------------------------------------------------
# Group Report Renderer (20261230+ JSON Schema)
# ---------------------------------------------------------------------------

def render_group_html(payload: dict) -> str:
    group = str(payload.get("group") or "-")
    hours = payload.get("hours")
    inv = payload.get("inventory") or []
    proto = payload.get("ikuai_protocols") or {}
    ph = payload.get("pihole") or {}
    sl = payload.get("syslog") or {}
    v6_blinds = payload.get("ipv6_pihole_blindspots") or []
    dst_asn = payload.get("dst_asn") or {}
    asn_map = dst_asn.get("map") or {}
    scache = payload.get("static_cache") or {}
    acache = dst_asn.get("cache") or {}
    anomalies = proto.get("protocol_anomalies") or []
    totals_raw = proto.get("totals_raw") or []
    totals_excl = proto.get("totals_excl_anomalies") or []
    delta = payload.get("delta_vs_prev") or {}
    ti_grp = payload.get("threat_intel") or {}
    ti_owner_hits = ti_grp.get("per_owner_hits") or {}
    ti_total_hits = int(ti_grp.get("total_high_risk_hits") or 0)
    ti_scam_map = (ti_grp.get("scamalytics") or {}).get("map") or {}

    span = sl.get("span") or ["-", "-"]
    gaps = sl.get("gaps") or []
    gen_at = str(payload.get("generated_at") or "")
    ph_per_owner = ph.get("per_owner") or {}
    sl_per_owner = sl.get("per_owner") or {}

    online_cnt = sum(1 for r in inv if r.get("online"))
    active_cnt = sum(1 for r in inv if int((sl_per_owner.get(r["ip"]) or {}).get("nat_count") or 0) > 0 or r.get("online"))
    ph_total_q = sum(int(v.get("total") or 0) for v in ph_per_owner.values())
    ph_total_blk = sum(int(v.get("blocked") or 0) for v in ph_per_owner.values())
    total_bytes_excl = sum(int(x.get("bytes") or 0) for x in totals_excl)

    # Pre-scan all beacons & structured DNS bypasses across owners
    all_beacons: list[dict] = []
    actionable_beacons: list[dict] = []
    vendor_strict_beacons: list[dict] = []
    moderate_beacons: list[dict] = []
    dns_plain_tot = dns_dot_tot = dns_doh_tot = 0
    cn_dns_hits: list[tuple[str, dict]] = []
    bypass_owners: list[str] = []

    owner_names: dict[str, str] = {}
    for rec in inv:
        ip = rec["ip"]
        on = rec.get("online")
        dh = rec.get("dhcp") or {}
        off = rec.get("offline") or []
        name = _decode_name(
            (on or {}).get("termname") or (on or {}).get("hostname")
            or dh.get("termname") or dh.get("hostname") or dh.get("comment")
            or (off[0].get("termname") or off[0].get("hostname") if off else "") or "未命名設備"
        )
        owner_names[ip] = name
        sl_info = sl_per_owner.get(ip) or {}

        dbc = sl_info.get("dns_bypass_classified") or {}
        p53 = dbc.get("plaintext_53") or []
        d853 = dbc.get("dot_853") or []
        d443 = dbc.get("doh_443") or []
        if p53 or d853 or d443:
            bypass_owners.append(name)
        dns_plain_tot += sum(int(x.get("count") or 0) for x in p53)
        dns_dot_tot += sum(int(x.get("count") or 0) for x in d853)
        dns_doh_tot += sum(int(x.get("count") or 0) for x in d443)
        for item in (*p53, *d853, *d443):
            if _CN_OR_NONMAIN_DNS_RE.search(f"{item.get('provider', '')} {item.get('ip', '')}"):
                cn_dns_hits.append((name, item))

        for b in (sl_info.get("beacons") or []):
            raw_cv = b.get("cv")
            cv = float(raw_cv) if raw_cv is not None else 9.9
            if cv > 1.0:
                continue
            dip = b["dst_ip"]
            g = asn_map.get(dip) or {}
            org = str(g.get("org") or "")
            as_name = str(g.get("as") or "")
            vendor = _detect_vendor(b.get("known_vendor"), org, as_name)
            tier = str(b.get("tier") or ("strict_beacon" if cv <= 0.5 else "moderate_periodic"))
            act_h = int(b.get("active_hours") or len(b.get("hourly_counts") or {}) or 1)
            enriched = dict(b)
            enriched["_owner_ip"] = ip
            enriched["_owner_name"] = name
            enriched["_cv"] = cv
            enriched["_vendor"] = vendor
            enriched["_org"] = org or as_name or "未知"
            enriched["_cc_zh"] = _zh_country(g.get("countryCode"), g.get("country_zh"))
            enriched["_twnic"] = _fmt_twnic(g)
            enriched["_active_hours"] = act_h
            enriched["_is_actionable"] = (cv <= 0.5 and not vendor)
            enriched["_is_vendor_strict"] = (cv <= 0.5 and bool(vendor))
            all_beacons.append(enriched)
            if cv <= 0.5:
                if vendor:
                    vendor_strict_beacons.append(enriched)
                else:
                    actionable_beacons.append(enriched)
            else:
                moderate_beacons.append(enriched)

    # --- Unified Triage Engine (Group) ---
    issues: list[dict] = []
    if ti_total_hits > 0:
        issues.append({
            "sev": "red", "title": f"裝置外連命中威脅情報 {ti_total_hits} 筆",
            "desc": "命中 IPsum / Scamalytics 高危清單，請立即核對來源裝置與目標",
            "target": "sec-suspect",
        })

    multi_hr_act = [b for b in actionable_beacons if b["_active_hours"] >= 2]
    single_hr_act = [b for b in actionable_beacons if b["_active_hours"] < 2]
    if multi_hr_act:
        b0 = multi_hr_act[0]
        issues.append({
            "sev": "red", "title": f"非大廠多小時定時心跳 {len(multi_hr_act)} 筆",
            "desc": f"{b0['_owner_name']} → {b0['dst_ip']}（CV={b0['_cv']:.3f} · 活躍 {b0['_active_hours']}h）",
            "target": "sec-suspect",
        })
    if single_hr_act:
        b0 = single_hr_act[0]
        issues.append({
            "sev": "yellow", "title": f"非大廠單小時短突發心跳 {len(single_hr_act)} 筆",
            "desc": f"{b0['_owner_name']} → {b0['dst_ip']}（CV={b0['_cv']:.3f} · 僅活躍 1h）",
            "target": "sec-suspect",
        })

    if cn_dns_hits:
        dn, di = cn_dns_hits[0]
        issues.append({
            "sev": "yellow", "title": f"非主流外部 DNS 繞過（{di.get('provider') or di.get('ip')}）",
            "desc": f"{dn} 連線 {di.get('ip')}:{di.get('port')} × {di.get('count')} 次，建議於防火牆阻擋",
            "target": "sec-suspect",
        })

    if dns_plain_tot > 0:
        issues.append({
            "sev": "yellow", "title": f"直連外部明文 DNS (:53) 共 {dns_plain_tot:,} 次",
            "desc": f"涉及 {len(bypass_owners)} 台裝置，可於 iKuai / OpenWrt 強制劫持 Port 53 至 Pi-hole",
            "target": "sec-dns-guide",
        })
    if (dns_dot_tot + dns_doh_tot) > 0:
        issues.append({
            "sev": "yellow", "title": f"加密 DoT/DoH 繞過（:853/:443）共 {dns_dot_tot + dns_doh_tot:,} 次",
            "desc": "裝置疑似啟用私人 DNS 或瀏覽器 DoH，可參考下方阻擋指引",
            "target": "sec-suspect",
        })
    if v6_blinds:
        issues.append({
            "sev": "yellow", "title": f"IPv6 Pi-hole 查詢盲區 {len(v6_blinds)} 台",
            "desc": "裝置有 IPv6 NAT 外連但無 Pi-hole 查詢紀錄，請檢查 RDNSS 通告",
            "target": "sec-suspect",
        })
    alert_gaps = [g for g in gaps if str(g.get("status") or "") != "pending_sync"]
    if alert_gaps:
        g0 = alert_gaps[-1]
        gtype = {"head": "頭部", "tail": "尾部", "internal": "區間"}.get(str(g0.get("type") or ""), "")
        st_lbl = "逾期未同步" if str(g0.get("status") or "") == "overdue" else f"{gtype}斷層"
        issues.append({
            "sev": "yellow", "title": f"Syslog {st_lbl} {len(alert_gaps)} 處（{g0.get('gap_minutes')}m）",
            "desc": f"最後紀錄時間 {_fmt_ts(g0.get('from'), True)}",
            "target": "sec-beacons",
        })
    if anomalies:
        issues.append({
            "sev": "yellow", "title": f"iKuai 流量計數異常 {len(anomalies)} 筆",
            "desc": "已自動切換至「排除異常值」檢視",
            "target": "sec-traffic",
        })

    red_cnt = sum(1 for i in issues if i["sev"] == "red")
    yellow_cnt = sum(1 for i in issues if i["sev"] == "yellow")
    if red_cnt > 0:
        light, light_label = "red", f"紅燈 · 需馬上注意（{red_cnt} 項）"
        verdict = f"分組 {group} 偵測到威脅情資命中或非大廠多小時規律心跳，請立即點選下方紅燈項目排查。"
    elif yellow_cnt > 0:
        light, light_label = "yellow", f"黃燈 · 有時間再看看（{yellow_cnt} 項）"
        verdict = f"分組 {group} 無威脅情報命中與可疑非大廠心跳（{len(all_beacons)} 筆原始心跳已降噪至 {len(actionable_beacons)} 筆）；僅有 DNS 繞過或斷層建議檢視。"
    else:
        light, light_label = "green", "綠燈 · 目前很安全"
        verdict = f"分組 {group} 共 {len(inv)} 台設備完成盤點，無威脅命中、無可疑心跳、無 DNS 繞過與斷層。"

    tips: dict[str, str] = {}

    # KPI 3x2 Symmetrical Grid
    new_byp = delta.get("new_bypass_devices") or []
    byp_delta = f'<span class="delta-pill delta-up">新增 {len(new_byp)} 台</span>' if new_byp else ""
    ti_ip_matched = int(((ti_grp.get("ipsum") or {}).get("matched_ips") or 0))
    ti_scam_skip = bool((ti_grp.get("scamalytics") or {}).get("skipped"))
    ti_scam_hr = int(((ti_grp.get("scamalytics") or {}).get("high_risk_count") or 0))
    ti_foot = f"IPsum 命中 {ti_ip_matched} · Scamalytics {'未查詢' if ti_scam_skip else f'高危 {ti_scam_hr}'}"
    ph_blk_foot = (
        "Pi-hole 已略過"
        if ph.get("skipped")
        else (f"封鎖 {(ph_total_blk / ph_total_q * 100):.1f}%" if ph_total_q else "封鎖 0.0%")
    )
    kpis = f"""
    <section class="kpi-grid-3">
      <div class="kpi"><div class="kpi-label"><span>分組設備（在線 / 活躍 / 總數）</span></div><div class="kpi-val">{online_cnt} / {active_cnt} / {len(inv)}</div><div class="kpi-foot">48h 內有 NAT 連線計為活躍</div></div>
      <div class="kpi"><div class="kpi-label"><span>分類總流量（繁體中文）</span></div><div class="kpi-val" style="color:var(--accent)">{_fmt_bytes(total_bytes_excl)}</div><div class="kpi-foot">{f'已排除 {len(anomalies)} 筆異常計數' if anomalies else '無計數異常'}</div></div>
      <div class="kpi"><div class="kpi-label"><span>威脅情報命中</span></div><div class="kpi-val" style="color:{'var(--danger)' if ti_total_hits else 'var(--ok)'}">{_fmt_int(ti_total_hits)} 筆</div><div class="kpi-foot">{ti_foot}</div></div>
      <div class="kpi"><div class="kpi-label"><span>非大廠真・定時心跳（CV ≤ 0.5）</span></div><div class="kpi-val" style="color:{'var(--danger)' if multi_hr_act else 'var(--warn)' if single_hr_act else 'var(--ok)'}">{len(actionable_beacons)} 筆</div><div class="kpi-foot">原 {len(all_beacons)} 筆（已降級 {len(vendor_strict_beacons)} 雲端 ＋ {len(moderate_beacons)} 中度）</div></div>
      <div class="kpi"><div class="kpi-label"><span>DNS 繞過裝置（排除 ICMP）</span>{byp_delta}</div><div class="kpi-val" style="color:{'var(--warn)' if bypass_owners else 'var(--ok)'}">{len(bypass_owners)} 台</div><div class="kpi-foot">明文 :53 ({dns_plain_tot:,}) · DoT/DoH ({dns_dot_tot + dns_doh_tot:,})</div></div>
      <div class="kpi"><div class="kpi-label"><span>Pi-hole 查詢 / IPv6 盲區</span></div><div class="kpi-val" style="color:{'var(--warn)' if v6_blinds else 'var(--text-strong)'}">{_fmt_int(ph_total_q)} / {len(v6_blinds)}</div><div class="kpi-foot">{ph_blk_foot} · IPv6 盲區 {len(v6_blinds)} 台</div></div>
    </section>"""

    # Section 1: Beacon Noise-Reduction Before/After Comparison Chart (EVERY 1-HOUR vertical dashed lines)
    beacon_svg = _svg_beacon_1h_comparison(all_beacons, gaps, span, gen_at, tips)
    funnel_html = (
        f'<div class="funnel-strip">'
        f'<span><b>心跳降噪漏斗：</b></span>'
        f'<span class="tag tag-neutral nowrap">候選總數 {len(all_beacons)} 筆（已剔除 CV&gt;1.0）</span><span>→</span>'
        f'<span class="tag tag-na nowrap">移出中度規律 (0.5&lt;CV≤1.0)：{len(moderate_beacons)} 筆</span><span>→</span>'
        f'<span class="tag tag-cloud nowrap">降級已知雲端／推播：{len(vendor_strict_beacons)} 筆</span><span>→</span>'
        f'<span class="tag {"tag-danger" if multi_hr_act else "tag-warn" if single_hr_act else "tag-ok"} nowrap"><b>實質待查：{len(actionable_beacons)} 筆</b></span>'
        f'</div>'
    )

    # Section 2: Protocol Category Donut + Bars (Traditional Chinese)
    def _build_proto_block(rows: list[dict], center_sub: str) -> str:
        tot = sum(int(r.get("bytes") or 0) for r in rows)
        d_items = [(_zh_cat(r["category"]), float(r["bytes"]), _fmt_bytes(r["bytes"])) for r in rows[:8]]
        bars = _html_hbar_list([
            (_zh_cat(r["category"]), float(r["bytes"]), f"{_fmt_bytes(r['bytes'])} · {r['pct']}%", "", "")
            for r in rows[:12]
        ])
        return f'<div class="chart-split">{_svg_donut(d_items, _fmt_bytes(tot), center_sub)}{bars}</div>'

    proto_toggle_btn = (
        '<div class="no-print" style="display:flex;gap:6px">'
        '<button type="button" class="btn active" data-proto-toggle="excl">排除異常值</button>'
        '<button type="button" class="btn" data-proto-toggle="raw">原始值</button></div>'
        if anomalies
        else ""
    )
    anomaly_note = (
        '<div class="note-box">偵測到疑似 iKuai 累計計數異常：'
        + "；".join(f'<span class="mono">{_e(a["ip"])}</span> <b>{_e(_zh_cat(a["category"]))}</b>={_fmt_bytes(a["category_bytes"])}' for a in anomalies)
        + "</div>"
        if anomalies
        else ""
    )

    # Section 3 & 4: Device overview, accordions (with hourly_nat_counts & TWNIC), and Suspicious rows
    ov_rows, acc_cards, suspect_rows = [], [], []
    for rec in inv:
        ip = rec["ip"]
        name = owner_names[ip]
        on = rec.get("online")
        dh = rec.get("dhcp") or {}
        off = rec.get("offline") or []
        mac = (on or {}).get("mac") or dh.get("mac") or (off[0].get("mac") if off else "") or "-"
        pinfo = (proto.get("per_ip") or {}).get(ip) or {}
        tot_b = int(pinfo.get("protocols_total_bytes") or 0)
        ph_info = ph_per_owner.get(ip) or {}
        sl_info = sl_per_owner.get(ip) or {}
        dbc = sl_info.get("dns_bypass_classified") or {}
        byp_tot = sum(int(x.get("count") or 0) for k in ("plaintext_53", "dot_853", "doh_443") for x in (dbc.get(k) or []))
        ti_hits = ti_owner_hits.get(ip) or []

        if on:
            status_pill = f'<span class="tag tag-ok nowrap">在線</span> <span class="muted">{_e(_decode_name(on.get("ssid") or ""))}</span> {_signal_bars(on.get("signal"))}'
        else:
            last_out = _fmt_ts(off[0].get("logout_time"), True) if (off and off[0].get("logout_time")) else ""
            status_pill = f'<span class="tag tag-na nowrap">離線{(" · " + _e(last_out)) if last_out else ""}</span>'

        byp_tag = f' <span class="tag tag-warn nowrap">DNS 繞過 ({byp_tot:,})</span>' if byp_tot > 0 else ""
        ti_tag = f' <span class="tag tag-danger nowrap">威脅命中 {len(ti_hits)}</span>' if ti_hits else ""
        dev_dom_id = "dev-" + ip.replace(".", "-")

        ov_rows.append(
            f'<tr data-non-alert="{"0" if (byp_tot > 0 or ti_hits) else "1"}">'
            f'<td class="mono nowrap">{_e(ip)}{_copy_btn(ip)}</td>'
            f'<td><b>{_e(name)}</b><div class="mono muted">{_e(mac)}</div></td>'
            f'<td>{status_pill}{byp_tag}{ti_tag}</td>'
            f'<td class="num" data-sort="{tot_b}">{_fmt_bytes(tot_b)}</td>'
            f'<td class="num" data-sort="{ph_info.get("total", 0)}">{_fmt_int(ph_info.get("total", 0))}</td>'
            f'<td class="num" data-sort="{sl_info.get("dns_count", 0)}">{_fmt_int(sl_info.get("dns_count", 0))}</td>'
            f'<td class="num" data-sort="{sl_info.get("nat_count", 0)}">{_fmt_int(sl_info.get("nat_count", 0))}</td>'
            f'</tr>'
        )

        # Device detail accordion
        active_apps = pinfo.get("active_apps") or []
        active_html = " ".join(
            f'<span class="tag tag-ok nowrap">{_e(_zh_cat(a.get("proto_name") or a.get("app_name") or "?"))} ({a.get("conn_cnt")})</span>'
            for a in active_apps[:12]
        ) or '<span class="muted">目前無即時活躍連線</span>'

        app_bars = _html_hbar_list([
            (_zh_cat(a.get("proto_name") or a.get("app_name") or "未知"), float(a.get("total") or 0), _fmt_bytes(a.get("total") or 0), "", "")
            for a in (pinfo.get("apps_top20") or [])[:8]
        ])
        ph_dom_html = "".join(
            f'<tr><td class="mono">{_e(d)}{_copy_btn(d)}</td><td class="num">{_fmt_int(c)}</td></tr>'
            for d, c in (ph_info.get("top_domains") or [])[:10]
        ) or '<tr><td colspan="2" class="muted">無 Pi-hole 查詢紀錄</td></tr>'
        ph_blk_html = "".join(
            f'<tr><td class="mono">{_e(d)}{_copy_btn(d)}</td><td class="num">{_fmt_int(c)}</td></tr>'
            for d, c in (ph_info.get("top_blocked") or [])[:8]
        ) or '<tr><td colspan="2" class="muted">無封鎖紀錄</td></tr>'
        sl_dom_html = "".join(
            f'<tr><td class="mono">{_e(d)}{_copy_btn(d)}</td><td class="num">{_fmt_int(c)}</td></tr>'
            for d, c in (sl_info.get("dns_top_domains") or [])[:10]
        ) or '<tr><td colspan="2" class="muted">無 Syslog DNS 紀錄</td></tr>'

        dst_rows = []
        for item in (sl_info.get("nat_top_dst_ip_port") or [])[:12]:
            tgt = str(item.get("target") or "")
            dip = tgt.rsplit(" (", 1)[0].rsplit(":", 1)[0]
            g = asn_map.get(dip) or {}
            org = str(g.get("org") or g.get("as") or "-")
            cc = _zh_country(g.get("countryCode"), g.get("country_zh"))
            twnic_s = _fmt_twnic(g)
            org_cell = f"{_e(cc)} · {_e(org)}" + (f'<div class="muted" style="font-size:11px">TWNIC: {_e(twnic_s)}</div>' if twnic_s else "")
            dst_rows.append(
                f'<tr><td class="mono nowrap">{_e(tgt)}</td><td class="num">{_fmt_int(item.get("count"))}</td>'
                f'<td class="muted mono nowrap">{_e(item.get("span") or "-")}</td><td>{org_cell}</td></tr>'
            )

        nat_svg = _svg_device_hourly_nat(sl_info.get("hourly_nat_counts") or {}, span, gen_at, dev_dom_id, tips)
        v6_list = ", ".join(x.get("ip_addr", "") for x in (rec.get("ipv6") or [])) or "無"
        acc_cards.append(
            f'<details class="acc" id="{dev_dom_id}">'
            f'<summary>'
            f'<div><span class="mono" style="color:var(--accent)">{_e(ip)}</span> · <b>{_e(name)}</b> <span class="muted mono">({_e(mac)})</span>{byp_tag}{ti_tag}</div>'
            f'<div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap">{status_pill}<span class="tag tag-neutral nowrap">總流量 {_fmt_bytes(tot_b)}</span></div>'
            f'</summary>'
            f'<div class="acc-body">'
            f'<div class="muted" style="font-size:12px;margin:6px 0">IPv6：<span class="mono">{_e(v6_list)}</span></div>'
            f'<div style="margin-bottom:10px"><b style="font-size:12.2px">當下即時活躍應用：</b>{active_html}</div>'
            f'<h3 style="font-size:13px;margin:10px 0 6px">48h Syslog NAT 逐時連線分布（每 1 小時虛線 · 紫色為深夜 00–06h）</h3>'
            f'<div class="svg-box">{nat_svg}</div>'
            f'<h3 style="font-size:13px;margin:12px 0 6px">iKuai 分時段流量趨勢 <span class="muted" style="font-weight:400;font-size:11px">（跨時段長連線僅供看趨勢）</span></h3>'
            f'{_html_hourly_bars(pinfo.get("history_by_hour") or [])}'
            f'<div class="grid-2" style="margin-top:12px">'
            f'<div><h3 style="font-size:13px;margin:0 0 8px">主要 App / 協定（累計）</h3>{app_bars}</div>'
            f'<div><h3 style="font-size:13px;margin:0 0 8px">Top NAT 目的地（含 TWNIC 中文單位）</h3>'
            f'<div class="table-wrap"><table><thead><tr><th>目的 IP:埠</th><th class="num">次數</th><th>時段</th><th>國家 / ASN / TWNIC</th></tr></thead>'
            f'<tbody>{"".join(dst_rows) or "<tr><td colspan=4 class=muted>無 NAT 外連紀錄</td></tr>"}</tbody></table></div></div>'
            f'</div>'
            f'<div class="grid-3" style="margin-top:12px">'
            f'<div><h3 style="font-size:13px;margin:0 0 6px">Pi-hole 熱門網域</h3><div class="table-wrap"><table><thead><tr><th>網域</th><th class="num">次數</th></tr></thead><tbody>{ph_dom_html}</tbody></table></div></div>'
            f'<div><h3 style="font-size:13px;margin:0 0 6px">Pi-hole 熱門封鎖</h3><div class="table-wrap"><table><thead><tr><th>已封鎖網域</th><th class="num">次數</th></tr></thead><tbody>{ph_blk_html}</tbody></table></div></div>'
            f'<div><h3 style="font-size:13px;margin:0 0 6px">Syslog DNS 熱門網域</h3><div class="table-wrap"><table><thead><tr><th>網域</th><th class="num">次數</th></tr></thead><tbody>{sl_dom_html}</tbody></table></div></div>'
            f'</div></div></details>'
        )

        # Threat intel hits -> main suspect table
        for th in ti_hits:
            dip = th["dst_ip"]
            g = asn_map.get(dip) or {}
            org = str(g.get("org") or g.get("as") or "未知")
            sc_part = f' · Scamalytics={th["scamalytics_score"]}' if th.get("scamalytics_score") is not None else ""
            fl_part = " ".join(f'<span class="tag tag-danger nowrap">{_e(fl)}</span>' for fl in (th.get("flags") or []))
            suspect_rows.append(
                f'<tr data-kind="threat"><td class="mono nowrap">{_e(ip)}</td><td class="nowrap"><b>{_e(name)}</b></td>'
                f'<td class="nowrap">{_ipsum_badge(th.get("ipsum_score"))} <span class="tag tag-danger nowrap">威脅情報</span></td>'
                f'<td class="mono">{_e(dip)}{_copy_btn(dip)}<div class="muted">{_e(org)} {fl_part}</div></td>'
                f'<td class="num" data-sort="{th.get("count", 0)}">{_fmt_int(th.get("count"))}</td>'
                f'<td>命中威脅情資{sc_part}（{_e(th.get("span") or "-")}；留意共用 CDN 誤報）</td></tr>'
            )

        # Structured 3-tier DNS bypass -> main suspect table (ZERO truncation, ZERO ICMP)
        for tier_key, badge_lbl, badge_cls, advice in (
            ("plaintext_53", "直連明文 DNS :53", "tag-warn", "可於 iKuai / OpenWrt 強制劫持 Port 53 導回 Pi-hole"),
            ("dot_853", "DoT 加密 :853", "tag-warn", "私人 DNS（TLS 853），建議阻擋外部 853 埠"),
            ("doh_443", "DoH 加密 :443", "tag-warn", "加密 DoH（443 TCP/UDP），建議封鎖已知 DoH IP 群組"),
        ):
            for item in (dbc.get(tier_key) or []):
                prov = str(item.get("provider") or "外部 DNS")
                is_cn = bool(_CN_OR_NONMAIN_DNS_RE.search(f"{prov} {item.get('ip', '')}"))
                b_cls = "tag-danger" if is_cn else badge_cls
                tgt_disp = f"{item.get('ip')}:{item.get('port')} ({item.get('proto')})"
                suspect_rows.append(
                    f'<tr data-kind="dns"><td class="mono nowrap">{_e(ip)}</td><td class="nowrap"><b>{_e(name)}</b></td>'
                    f'<td class="nowrap"><span class="tag {b_cls} nowrap">{badge_lbl}</span></td>'
                    f'<td class="mono nowrap">{_e(tgt_disp)}{_copy_btn(str(item.get("ip") or ""))}<div class="muted">{_e(prov)}</div></td>'
                    f'<td class="num" data-sort="{item.get("count", 0)}">{_fmt_int(item.get("count"))}</td>'
                    f'<td>{"<b>非主流外部 DNS，建議優先檢視／封鎖</b> · " if is_cn else ""}{advice}</td></tr>'
                )

    # Actionable non-vendor strict beacons -> main suspect table
    for b in actionable_beacons:
        is_multi = b["_active_hours"] >= 2
        b_tag = '<span class="tag tag-danger nowrap">非大廠定時心跳</span>' if is_multi else '<span class="tag tag-warn nowrap">單小時突發心跳</span>'
        ports_txt = ", ".join(b.get("dst_ports") or []) or "-"
        sinfo = ti_scam_map.get(b["dst_ip"])
        sc_note = f' · Scamalytics={sinfo["score"]}' if _scam_sort_val(sinfo) >= 0 else ""
        twnic_note = f'（{_e(b["_twnic"])}）' if b["_twnic"] else ""
        suspect_rows.append(
            f'<tr data-kind="beacon"><td class="mono nowrap">{_e(b["_owner_ip"])}</td><td class="nowrap"><b>{_e(b["_owner_name"])}</b></td>'
            f'<td class="nowrap">{b_tag}</td>'
            f'<td class="mono">{_e(b["dst_ip"])}{_copy_btn(b["dst_ip"])}<div class="muted">{_e(b["_cc_zh"])} · {_e(b["_org"])}{twnic_note}</div></td>'
            f'<td class="num" data-sort="{b["total_conns"]}">{_fmt_int(b["total_conns"])}</td>'
            f'<td>CV=<b>{b["_cv"]:.3f}</b> · 平均 {b["avg_interval_s"]}s · 埠 <code>{_e(ports_txt)}</code> · 活躍 {b["_active_hours"]}h（{_e(b["first"])} ~ {_e(b["last"])}）{sc_note}</td></tr>'
        )

    # IPv6 blindspots -> main suspect table
    for v6b in v6_blinds:
        oip = str(v6b.get("owner") or "")
        suspect_rows.append(
            f'<tr data-kind="v6"><td class="mono nowrap">{_e(oip)}</td><td class="nowrap">{_e(owner_names.get(oip, "-"))}</td>'
            f'<td class="nowrap"><span class="tag tag-scanner nowrap">IPv6 盲區</span></td>'
            f'<td class="mono">{_e(v6b.get("ipv6"))}</td>'
            f'<td class="num" data-sort="{v6b.get("syslog_nat", 0)}">{_fmt_int(v6b.get("syslog_nat"))}</td>'
            f'<td>Syslog 有 IPv6 NAT 連線但 Pi-hole 無查詢紀錄，請檢查 IPv6 RDNSS 設定</td></tr>'
        )

    # Collapsed known-vendor strict beacons & moderate periodic beacons
    def _beacon_collapse_table(blist: list[dict]) -> str:
        rows = "".join(
            f'<tr><td class="mono nowrap">{_e(b["_owner_ip"])}</td><td class="nowrap">{_e(b["_owner_name"])}</td>'
            f'<td class="nowrap"><span class="tag tag-cloud nowrap">{_e(b["_vendor"] or "已知服務")}</span></td>'
            f'<td class="mono nowrap">{_e(b["dst_ip"])}<div class="muted">{_e(b["_cc_zh"])} · {_e(b["_org"])}</div></td>'
            f'<td class="mono nowrap">{_e(", ".join(b.get("dst_ports") or []) or "-")}</td>'
            f'<td class="num">{_fmt_int(b["total_conns"])}</td>'
            f'<td class="mono">CV={b["_cv"]:.3f} · avg {b["avg_interval_s"]}s · 活躍 {b["_active_hours"]}h</td></tr>'
            for b in blist
        )
        return (
            '<div class="table-wrap"><table><thead><tr><th>設備 IP</th><th>設備名</th><th>雲端／分類</th>'
            '<th>目標 IP / ASN</th><th>連線埠</th><th class="num">次數</th><th>週期統計</th></tr></thead>'
            f'<tbody>{rows}</tbody></table></div>'
        )

    collapsed_vendor_html = (
        f'<details class="fp-box">'
        f'<summary>▸ 已降級的已知雲端／推播定時心跳（CV ≤ 0.5 · {len(vendor_strict_beacons)} 筆 · 預設收合，點此展開）</summary>'
        f'{_beacon_collapse_table(vendor_strict_beacons)}</details>'
        if vendor_strict_beacons
        else ""
    )
    collapsed_mod_html = (
        f'<details class="fp-box">'
        f'<summary>▸ 已排除的中度規律外連（0.5 &lt; CV ≤ 1.0 · {len(moderate_beacons)} 筆 · 不計入紅警，點此展開）</summary>'
        f'{_beacon_collapse_table(moderate_beacons)}</details>'
        if moderate_beacons
        else ""
    )

    dns_guide_html = (
        '<div class="card" id="sec-dns-guide" style="margin-top:14px">'
        '<h3>DNS 繞過收斂實作提示（iKuai / OpenWrt）</h3>'
        '<div class="grid-2">'
        '<div class="note-box" style="margin:0"><b>1. 處理直連外部明文 DNS（Port 53）：</b><br>'
        '於 iKuai「流控分流 → 端口映射 / 進階防火牆」或 OpenWrt「防火牆 → 流量轉發」，將 LAN 往外部 <code>TCP/UDP 53</code>（排除 Pi-hole 主機 IP）強制 DNAT 劫持導向 Pi-hole，即可無痛納管所有硬編碼 <code>8.8.8.8:53</code> 裝置。</div>'
        '<div class="info-box" style="margin:0"><b>2. 處理加密 DoT / DoH（Port 853 / 443）：</b><br>'
        '建立外部公共 DNS IP 群組（如 <code>8.8.8.8</code>、<code>8.8.4.4</code>、<code>1.1.1.1</code>、<code>114.114.114.114</code>），在 ACL 封鎖往該群組之 <code>TCP/UDP 853 &amp; 443</code>，即可迫使系統與瀏覽器退回本機 Pi-hole 解析。</div>'
        '</div></div>'
        if (dns_plain_tot + dns_dot_tot + dns_doh_tot) > 0
        else ""
    )

    dns_row_cnt = sum(1 for r in suspect_rows if 'data-kind="dns"' in r)
    body = f"""
    {kpis}

    <section class="section" id="sec-beacons">
      <div class="sec-title">
        <h2><span class="sec-num">1</span>心跳規律性降噪前後對比（CV ≤ 0.5 ＋ 大廠白名單 · 每 1h 虛線）</h2>
        <div class="no-print" style="display:flex;gap:5px">
          <button type="button" class="btn active" data-bcn-layer="both">前後對比</button>
          <button type="button" class="btn" data-bcn-layer="after">僅降噪後 ({len(actionable_beacons)})</button>
          <button type="button" class="btn" data-bcn-layer="before">僅原始全部 ({len(all_beacons)})</button>
        </div>
      </div>
      <div class="card">
        {funnel_html}
        <div class="svg-box">{beacon_svg}</div>
        <div class="chart-legend">
          <span><span class="dot" style="background:var(--muted);opacity:.45"></span>降噪前全部心跳（{len(all_beacons)} 目標）</span>
          <span><span class="dot" style="background:var(--accent);opacity:.65"></span>已知雲端／推播 (CV≤0.5 · {len(vendor_strict_beacons)} 目標)</span>
          <span><span class="dot" style="background:var(--warn)"></span>降噪後待查（1–4 次/h）</span>
          <span><span class="dot" style="background:var(--danger)"></span>降噪後密集（≥5 次/h）</span>
        </div>
      </div>
    </section>

    <section class="section" id="sec-suspect">
      <div class="sec-title">
        <h2><span class="sec-num">2</span>實質需關注網路行為（已降噪與分層）</h2>
        <div class="no-print" style="display:flex;gap:5px;flex-wrap:wrap">
          <button type="button" class="btn active" data-suspect-kind="all">全部 ({len(suspect_rows)})</button>
          <button type="button" class="btn" data-suspect-kind="threat">威脅情報 ({ti_total_hits})</button>
          <button type="button" class="btn" data-suspect-kind="beacon">非大廠心跳 ({len(actionable_beacons)})</button>
          <button type="button" class="btn" data-suspect-kind="dns">DNS 繞過 ({dns_row_cnt})</button>
          <button type="button" class="btn" data-suspect-kind="v6">IPv6 盲區 ({len(v6_blinds)})</button>
        </div>
      </div>
      <div class="card">
        <div class="table-wrap">
          <table class="sortable" id="tblSuspect">
            <thead><tr><th>設備 IP</th><th>設備名</th><th>類型</th><th>目標 / 服務商</th><th class="num">次數</th><th>判讀與處置說明</th></tr></thead>
            <tbody>{"".join(suspect_rows) or '<tr><td colspan="6" class="muted">✓ 降噪後無威脅情報、非大廠心跳、DNS 繞過或 IPv6 盲區項目。</td></tr>'}</tbody>
          </table>
        </div>
        {collapsed_vendor_html}
        {collapsed_mod_html}
      </div>
      {dns_guide_html}
    </section>

    <section class="section" id="sec-traffic">
      <div class="sec-title">
        <h2><span class="sec-num">3</span>分組分類流量總表（繁體中文）</h2>
        {proto_toggle_btn}
      </div>
      <div class="card">
        <div id="protoExcl">{_build_proto_block(totals_excl, "排除異常後")}</div>
        <div id="protoRaw" class="hidden">{_build_proto_block(totals_raw, "原始累計")}</div>
        {anomaly_note}
      </div>
    </section>

    <section class="section" id="sec-overview">
      <div class="sec-title"><h2><span class="sec-num">4</span>分組設備總覽表</h2></div>
      <div class="card">
        <div class="table-tools">
          <input class="search-input" type="search" placeholder="搜尋 IP、設備名、MAC..." data-filter-table="tblGrp">
        </div>
        <div class="table-wrap">
          <table class="sortable" id="tblGrp">
            <thead><tr><th>IP</th><th>設備名稱 / MAC</th><th>狀態與異常標記</th><th class="num">總流量</th><th class="num">Pi-hole 查詢</th><th class="num">Syslog DNS</th><th class="num">Syslog NAT</th></tr></thead>
            <tbody>{"".join(ov_rows)}</tbody>
          </table>
        </div>
      </div>
    </section>

    <section class="section" id="sec-devices">
      <div class="sec-title">
        <h2><span class="sec-num">5</span>各設備詳細明細（含 48h NAT 每 1h 虛線圖）</h2>
        <div class="no-print" style="display:flex;gap:6px">
          <button type="button" class="btn" id="expandAllBtn">全部展開</button>
          <button type="button" class="btn" id="collapseAllBtn">全部收合</button>
        </div>
      </div>
      {"".join(acc_cards)}
      <div class="card" style="margin-top:12px">
        <div class="info-box" style="margin:0"><b>統計口徑說明：</b>iKuai <code>client-protocols-history</code> 分段可能重複計入跨時段長連線，僅供看趨勢；新增的「48h Syslog NAT 逐時連線圖」取自實際 NAT 連線紀錄，與深夜行為相互印證。</div>
      </div>
    </section>"""

    triage_summary = (
        f"設備 {len(inv)} 台 · 非大廠心跳 {len(actionable_beacons)} 筆（原 {len(all_beacons)} 降噪）"
        f" · DNS 繞過 {len(bypass_owners)} 台" + (f" · 缺口 {len(alert_gaps)}" if alert_gaps else "")
    )
    return _html_shell_triage(
        title=f"分組行為與威脅稽核報告：{group}（{hours}h）",
        verdict=verdict,
        light=light,
        light_label=light_label,
        issues=issues,
        nav_items=[
            ("sec-beacons", "心跳降噪對比 (1h)"),
            ("sec-suspect", "可疑行為與處置"),
            ("sec-traffic", "分類流量總表"),
            ("sec-overview", "設備總覽"),
            ("sec-devices", "設備明細"),
        ],
        body_html=body,
        meta_pills=[
            f'分組：<b>{_e(group)}</b>',
            f'分析區間：<b>{_e(hours)} 小時</b>',
            f'時間窗：<span class="mono">{_e(_fmt_ts(span[0], True))} ~ {_e(_fmt_ts(span[1], True))}</span>',
            f'離線 MMDB：<b>{acache.get("cache_hits", 0)}/{acache.get("requested_ips", 0)}</b>',
        ],
        rail_meta_lines=[
            f'產出時間：<span class="mono">{_e(_fmt_ts(gen_at))}</span>',
            f'時間窗：<span class="mono">{_e(_fmt_ts(span[0], True))} ~ {_e(_fmt_ts(span[1], True))}</span>',
            f'靜態快取：命中 <b>{scache.get("hits", 0)}/2</b> · 去重 <b>{_fmt_int(sl.get("dedup_dropped"))}</b>',
        ],
        tips=tips,
        extra_meta_tags=[
            ("na-traffic-light", f"{light}|{red_cnt}|{yellow_cnt}"),
            ("na-triage-summary", triage_summary),
            ("na-threat-summary", f"威脅命中 {ti_total_hits}" if ti_total_hits else ""),
        ],
    )


def render_report_html(payload: dict) -> str:
    mode = str(payload.get("mode") or ("group" if payload.get("group") else "attack")).lower()
    if mode == "group":
        return render_group_html(payload)
    return render_attack_html(payload)


# ---------------------------------------------------------------------------
# Index Page Renderer (with Offline World Threat Map + Traffic-Light Cards)
# ---------------------------------------------------------------------------

def render_index_html(entries: list[dict], generated_at: str) -> str:
    total = len(entries)
    attack_cnt = sum(1 for e in entries if e.get("mode") == "attack")
    group_cnt = sum(1 for e in entries if e.get("mode") == "group")
    red_cards = sum(1 for e in entries if e.get("light") == "red")
    yellow_cards = sum(1 for e in entries if e.get("light") == "yellow")

    overall_light = "red" if red_cards else ("yellow" if yellow_cards else "green")
    overall_lbl = (
        f"全站狀態：紅燈（{red_cards} 份需立即處置）"
        if red_cards
        else f"全站狀態：黃燈（{yellow_cards} 份有空檢視）"
        if yellow_cards
        else "全站狀態：綠燈（全數安全）"
    )

    tips: dict[str, str] = {}

    # Latest attack report for World Threat Map
    latest_atk = next((e for e in entries if e.get("mode") == "attack" and e.get("attack_geo")), None)
    map_section = ""
    if latest_atk:
        ag = latest_atk["attack_geo"]
        countries = ag.get("countries") or []
        max_c = max((int(c.get("cnt") or 0) for c in countries[:10]), default=1) or 1
        rank_rows = []
        for idx, c in enumerate(countries[:10], 1):
            cc = str(c.get("cc") or "").upper()
            zh = _zh_country(cc, c.get("zh"))
            cnt = int(c.get("cnt") or 0)
            pct = float(c.get("pct") or 0.0)
            ratio = cnt / max_c
            col = "var(--danger)" if ratio >= 0.35 else "var(--warn)" if ratio >= 0.12 else "var(--accent)"
            rank_rows.append(
                f'<div class="rank-row" data-map-cc="{_e(cc)}">'
                f'<div class="hbar-head">'
                f'<span><span class="mono muted" style="margin-right:6px">{idx:02d}</span><b>{_e(zh)}</b> <span class="mono muted">({_e(cc)})</span></span>'
                f'<span class="mono"><b>{cnt:,}</b> <span class="muted">{pct:.1f}%</span></span></div>'
                f'<div class="hbar-track" style="height:5px"><div class="hbar-fill" style="width:{max(5.0, ratio * 100):.1f}%;background:{col}"></div></div>'
                f'</div>'
            )
        dpct = ag.get("delta_pct")
        d_html = f' · 較前期 {float(dpct):+.1f}%' if dpct is not None else ""
        map_section = f"""
        <section class="section" style="margin-top:0">
          <div class="grid-8-4">
            <div class="card">
              <div class="table-tools" style="margin-bottom:8px">
                <div style="margin-right:auto">
                  <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                    <h3 style="margin:0">全球最新外部攻擊來源態勢（Attack · {_e(ag.get("hours"))}h）</h3>
                    {_traffic_light_html(str(ag.get("light") or "yellow"), "紅燈" if ag.get("light")=="red" else "黃燈" if ag.get("light")=="yellow" else "綠燈")}
                  </div>
                  <div class="muted mono" style="font-size:11.5px;margin-top:3px">
                    最新報表：{_e(ag.get("ts"))} · 實質探測 {_fmt_int(ag.get("total"))} 次（已抽離 {_fmt_int(ag.get("p2p"))} P2P）{d_html} · 共 {len(countries)} 國
                  </div>
                </div>
                <div class="no-print" style="display:flex;gap:5px;flex-wrap:wrap">
                  <button type="button" class="btn active" data-arc-btn="top10">Top 10 飛線</button>
                  <button type="button" class="btn" data-arc-btn="all">全部 {len(countries)} 國</button>
                  <a href="{_e(latest_atk['href'])}" class="btn btn-cta" style="text-decoration:none">開啟攻擊報告 ↗</a>
                </div>
              </div>
              <div class="svg-box" style="padding:4px">{_svg_world_threat_map(ag, tips)}</div>
              <div class="chart-legend" style="justify-content:space-between">
                <div style="display:flex;gap:12px;flex-wrap:wrap">
                  <span><span class="dot" style="background:var(--danger)"></span>高頻來源（≥35% Top1）</span>
                  <span><span class="dot" style="background:var(--warn)"></span>中頻來源（12–35%）</span>
                  <span><span class="dot" style="background:var(--accent)"></span>一般來源 ／ 我方 WAN</span>
                </div>
                <span>滑鼠移入氣泡或右側榜單可雙向連動高亮</span>
              </div>
            </div>
            <div class="card" style="display:flex;flex-direction:column">
              <div class="table-tools" style="margin-bottom:8px">
                <h3 style="margin:0;margin-right:auto">Top 10 攻擊來源國家</h3>
                <span class="tag tag-ok mono nowrap">覆蓋 {ag.get("cov", 0)}%</span>
              </div>
              <div style="display:flex;flex-direction:column;gap:2px;flex:1">{"".join(rank_rows)}</div>
              <div class="muted" style="font-size:11px;margin-top:8px;padding-top:8px;border-top:1px solid var(--border)">
                小面積高頻來源（SG / AD / HK / VU 等）以等比氣泡呈現，避免國土填色漏看。
              </div>
            </div>
          </div>
        </section>"""

    # Latest status capsule strip per family/device group (1-second patrol bar below World Map)
    latest_by_group: dict[str, dict] = {}
    for item in entries:
        if item.get("mode") != "group":
            continue
        gname = str(item.get("group") or "").strip()
        if gname and gname not in latest_by_group:
            latest_by_group[gname] = item

    group_strip_section = ""
    if latest_by_group:
        sev_ord = {"red": 0, "yellow": 1, "green": 2}
        ordered_groups = sorted(
            latest_by_group.values(),
            key=lambda it: (sev_ord.get(str(it.get("light") or "green"), 2), str(it.get("group") or "").lower()),
        )
        g_red = sum(1 for it in ordered_groups if it.get("light") == "red")
        g_yel = sum(1 for it in ordered_groups if it.get("light") == "yellow")
        g_grn = len(ordered_groups) - g_red - g_yel
        g_pills: list[str] = []
        for it in ordered_groups:
            gl = str(it.get("light") or "green")
            rc = int(it.get("red_count") or 0)
            yc = int(it.get("yellow_count") or 0)
            st_lbl = f"紅燈 · {rc} 項" if gl == "red" else (f"黃燈 · {yc} 項" if gl == "yellow" else "綠燈 · 安全")
            ts_short = str(it.get("timestamp_label") or "")[5:16]
            g_tip = _e(f"{it.get('group')} ({st_lbl}) — {it.get('triage_summary') or ''}")
            g_pills.append(
                f'<a href="{_e(it["href"])}" class="grp-pill grp-{_e(gl)}" data-tip="{g_tip}">'
                f'<span class="grp-led"></span>'
                f'<span>{_e(it["group"])}</span>'
                f'<span class="grp-pill-st">{_e(st_lbl)}</span>'
                f'<span class="grp-pill-ts mono">{_e(ts_short)} ↗</span>'
                f'</a>'
            )
        group_strip_section = f"""
        <section class="section" style="margin-top:14px">
          <div class="card" style="padding:13px 16px">
            <div class="table-tools" style="margin-bottom:9px">
              <h3 style="margin:0;margin-right:auto">各分組最新狀態巡檢（共 {len(ordered_groups)} 組 · 點選膠囊直達報告）</h3>
              <div style="display:flex;gap:6px;flex-wrap:wrap">
                <span class="tag tag-danger nowrap">紅燈 {g_red}</span>
                <span class="tag tag-warn nowrap">黃燈 {g_yel}</span>
                <span class="tag tag-ok nowrap">綠燈 {g_grn}</span>
              </div>
            </div>
            <div class="grp-pulse-bar">{"".join(g_pills)}</div>
          </div>
        </section>"""

    # Directory report cards
    cards: list[str] = []
    for item in entries:
        mode = str(item.get("mode") or "other")
        light = str(item.get("light") or "green")
        rc = int(item.get("red_count") or 0)
        yc = int(item.get("yellow_count") or 0)
        light_txt = f"紅燈 · {rc} 項" if light == "red" else (f"黃燈 · {yc} 項" if light == "yellow" else "綠燈 · 安全")
        mode_tag = (
            '<span class="tag tag-scanner nowrap">攻擊稽核</span>'
            if mode == "attack"
            else f'<span class="tag tag-cloud nowrap">分組 · {_e(item.get("group") or "")}</span>'
            if mode == "group"
            else '<span class="tag tag-neutral nowrap">報表</span>'
        )
        latest_tag = '<span class="tag tag-ok nowrap">最新</span>' if item.get("is_latest") else ""
        triage_sum = str(item.get("triage_summary") or item.get("subtitle") or "").strip()
        href = _e(str(item.get("href") or ""))
        name = _e(str(item.get("name") or ""))
        title = _e(str(item.get("title") or item.get("name") or ""))
        ts_lbl = _e(str(item.get("timestamp_label") or ""))
        size_lbl = _e(_fmt_bytes(item.get("size_bytes") or 0))
        search_blob = _e(" ".join([
            str(item.get("name") or ""), str(item.get("title") or ""),
            triage_sum, str(item.get("group") or ""), mode, light, ts_lbl,
        ]).lower())

        cards.append(
            f'<a href="{href}" class="card idx-card" data-mode="{_e(mode)}" data-light="{_e(light)}" data-search="{search_blob}">'
            f'<div style="display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap">'
            f'{_traffic_light_html(light, light_txt)}'
            f'<div style="display:flex;align-items:center;gap:5px">{mode_tag}{latest_tag}</div>'
            f'</div>'
            f'<div style="font-size:15px;font-weight:700;color:var(--text-strong);line-height:1.35">{title}</div>'
            f'<div class="muted" style="font-size:12.2px;line-height:1.45">{_e(triage_sum)}</div>'
            f'<div class="muted mono" style="margin-top:auto;padding-top:8px;border-top:1px solid var(--border);display:flex;justify-content:space-between;gap:8px;font-size:11.2px">'
            f'<span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{name}</span>'
            f'<span class="nowrap">{ts_lbl[5:16]} · {size_lbl} ↗</span>'
            f'</div></a>'
        )

    grid_html = f'<div class="idx-grid" id="idxGrid">{"".join(cards)}</div>' if cards else '<div class="card empty" style="text-align:center;padding:30px">目前目錄尚無可瀏覽的稽核 HTML 報表。</div>'

    idx_js = """
    (function(){
      let curMode = "all", curLight = "all";
      const searchInp = document.getElementById("idxSearch");
      const cards = Array.from(document.querySelectorAll(".idx-card"));
      function apply() {
        const q = (searchInp && searchInp.value || "").trim().toLowerCase();
        cards.forEach(function(c){
          const okM = (curMode === "all" || c.getAttribute("data-mode") === curMode);
          const okL = (curLight === "all" || c.getAttribute("data-light") === curLight);
          const okQ = (!q || (c.getAttribute("data-search") || "").indexOf(q) !== -1);
          c.style.display = (okM && okL && okQ) ? "flex" : "none";
        });
      }
      document.querySelectorAll("[data-filter-mode]").forEach(function(btn){
        btn.addEventListener("click", function(){
          curMode = btn.getAttribute("data-filter-mode");
          document.querySelectorAll("[data-filter-mode]").forEach(function(b){ b.classList.toggle("active", b === btn); });
          apply();
        });
      });
      document.querySelectorAll("[data-filter-light]").forEach(function(btn){
        btn.addEventListener("click", function(){
          curLight = btn.getAttribute("data-filter-light");
          document.querySelectorAll("[data-filter-light]").forEach(function(b){ b.classList.toggle("active", b === btn); });
          apply();
        });
      });
      if (searchInp) searchInp.addEventListener("input", apply);
    })();
    """

    return f"""<!DOCTYPE html>
<html lang="zh-Hant" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>網路安全稽核戰情總覽</title>
<style>{_COMMON_CSS}</style>
</head>
<body>
<div class="tooltip" id="tip"></div>
<script type="application/json" id="na-tips">{_safe_json_script(tips)}</script>
<div class="idx-wrap">
  <header class="top-header">
    <div>
      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:6px">
        {_traffic_light_html(overall_light, overall_lbl)}
      </div>
      <h1>網路安全稽核戰情總覽</h1>
      <div class="pills">
        <span class="pill">報表總數：<b>{_fmt_int(total)}</b></span>
        <span class="pill">攻擊稽核：<b>{_fmt_int(attack_cnt)}</b></span>
        <span class="pill">分組稽核：<b>{_fmt_int(group_cnt)}</b></span>
        <span class="pill">索引更新：<span class="mono">{_e(generated_at)}</span></span>
      </div>
    </div>
    <div class="theme-switch no-print">
      <button type="button" class="theme-opt" data-set-theme="dark">A · 深色 SOC</button>
      <button type="button" class="theme-opt" data-set-theme="light">B · 淺色簡報</button>
    </div>
  </header>

  {map_section}
  {group_strip_section}

  <section class="section">
    <div class="sec-title"><h2><span class="sec-num">1</span>稽核報表列表（依產出時間由新到舊）</h2></div>
    <div class="idx-toolbar no-print">
      <div class="idx-filters">
        <button type="button" class="btn active" data-filter-mode="all">全部 ({total})</button>
        <button type="button" class="btn" data-filter-mode="attack">攻擊稽核 ({attack_cnt})</button>
        <button type="button" class="btn" data-filter-mode="group">分組稽核 ({group_cnt})</button>
      </div>
      <div class="idx-filters">
        <button type="button" class="btn active" data-filter-light="all">全部燈號</button>
        <button type="button" class="btn" data-filter-light="red">紅燈 ({red_cards})</button>
        <button type="button" class="btn" data-filter-light="yellow">黃燈 ({yellow_cards})</button>
        <button type="button" class="btn" data-filter-light="green">綠燈 ({total - red_cards - yellow_cards})</button>
      </div>
      <input class="search-input" type="search" id="idxSearch" placeholder="搜尋檔名、標題、分組或異常摘要...">
    </div>
    {grid_html}
  </section>

  <div class="footer">network_audit_html.py · 離線靜態首頁與世界攻擊地圖（零外部 CDN · A/B 雙主題）</div>
</div>
<script>{_COMMON_JS}{idx_js}</script>
</body>
</html>"""


# ---------------------------------------------------------------------------
# File I/O, Index Metadata Collector & CLI Entrypoint
# ---------------------------------------------------------------------------

def _safe_chmod_readable(path: Path) -> None:
    try:
        os.chmod(path, 0o644)
    except OSError as exc:
        LOG.debug(f"無法設定 {path.name} 權限：{exc}", msgid="CHMOD_ERR")


def _atomic_write_text(path: Path, text: str) -> None:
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
            tf.write(text)
        os.replace(tmp_path, path)
        tmp_path = None
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError as exc:
                LOG.debug(f"清理暫存檔失敗：{exc}", msgid="TMP_CLEAN_ERR")
        raise
    _safe_chmod_readable(path)


def _collect_index_entries(target_dir: Path, latest_file: Path) -> list[dict]:
    title_re = re.compile(r"<title>(.*?)</title>", re.I | re.S)
    sub_re = re.compile(r'<p\s+class="(?:rail-verdict|hero-sub)">(.*?)</p>', re.I | re.S)
    light_re = re.compile(r'<meta\s+name="na-traffic-light"\s+content="([^"]*)"', re.I)
    tsum_re = re.compile(r'<meta\s+name="na-triage-summary"\s+content="([^"]*)"', re.I)
    threat_re = re.compile(r'<meta\s+name="na-threat-summary"\s+content="([^"]*)"', re.I)
    geo_re = re.compile(r'<meta\s+name="na-attack-geo"\s+content="([^"]*)"', re.I)
    fname_re = re.compile(r"^network_audit_(attack|group)(?:_(.+?))?_(\d{8})_(\d{6})\.html?$", re.I)

    entries: list[tuple[float, dict]] = []
    try:
        latest_resolved = latest_file.resolve()
    except OSError:
        latest_resolved = latest_file

    for child in target_dir.iterdir():
        if not child.is_file() or child.suffix.lower() not in (".html", ".htm") or child.name.lower() == "index.html":
            continue
        try:
            st = child.stat()
            with child.open("r", encoding="utf-8", errors="replace") as fh:
                head = fh.read(32768)
        except OSError:
            continue

        tm = title_re.search(head)
        title = html.unescape(tm.group(1)).strip() if tm else child.stem
        sm = sub_re.search(head)
        subtitle = html.unescape(re.sub(r"<[^>]+>", "", sm.group(1))).strip() if sm else ""
        triage_summary = html.unescape(tsum_re.search(head).group(1)).strip() if tsum_re.search(head) else ""
        threat_summary = html.unescape(threat_re.search(head).group(1)).strip() if threat_re.search(head) else ""

        light, red_cnt, yellow_cnt = "green", 0, 0
        lm = light_re.search(head)
        if lm:
            parts = html.unescape(lm.group(1)).split("|")
            if parts and parts[0] in ("red", "yellow", "green"):
                light = parts[0]
            if len(parts) >= 3:
                try:
                    red_cnt, yellow_cnt = int(parts[1]), int(parts[2])
                except ValueError:
                    LOG.debug(f"略過無效燈號計數 meta：{child.name}", msgid="META_PARSE_ERR")

        attack_geo: dict | None = None
        gm = geo_re.search(head)
        if gm:
            try:
                attack_geo = json.loads(html.unescape(gm.group(1)))
            except (json.JSONDecodeError, ValueError):
                attack_geo = None

        mode, group = "other", ""
        sort_ts = st.st_mtime
        ts_label = datetime.datetime.fromtimestamp(st.st_mtime, tz=TZ_TAIPEI).strftime("%Y-%m-%d %H:%M:%S")
        fm = fname_re.match(child.name)
        if fm:
            mode = fm.group(1).lower()
            group = (fm.group(2) or "").replace("_", " ").strip()
            try:
                fdt = datetime.datetime.strptime(fm.group(3) + fm.group(4), "%Y%m%d%H%M%S").replace(tzinfo=TZ_TAIPEI)
                sort_ts = fdt.timestamp()
                ts_label = fdt.strftime("%Y-%m-%d %H:%M:%S")
            except ValueError:
                LOG.debug(f"略過無效檔名時間戳：{child.name}", msgid="FNAME_TS_ERR")
        elif "攻擊" in title or "attack" in child.name.lower():
            mode = "attack"
        elif "分組" in title or "group" in child.name.lower():
            mode = "group"

        try:
            is_latest = child.resolve() == latest_resolved
        except OSError:
            is_latest = False

        entries.append((
            sort_ts,
            {
                "name": child.name,
                "href": urllib.parse.quote(child.name),
                "title": title,
                "subtitle": subtitle,
                "triage_summary": triage_summary or subtitle,
                "threat_summary": threat_summary,
                "light": light,
                "red_count": red_cnt,
                "yellow_count": yellow_cnt,
                "attack_geo": attack_geo,
                "mode": mode,
                "group": group,
                "timestamp_label": ts_label,
                "size_bytes": st.st_size,
                "is_latest": is_latest,
            },
        ))
    entries.sort(key=lambda x: (x[0], x[1]["name"]), reverse=True)
    return [item for _, item in entries]


def _resolve_html_target(json_path: Path, html_out: Path | None) -> tuple[Path, bool]:
    if html_out is None:
        return json_path.with_suffix(".html"), False
    raw_out = str(html_out)
    is_dir_target = (
        (html_out.exists() and html_out.is_dir())
        or raw_out.endswith(("/", "\\"))
        or html_out.suffix.lower() not in (".html", ".htm")
    )
    target = (html_out / f"{json_path.stem}.html") if is_dir_target else html_out
    return target, target.name.lower() != "index.html"


def render_file(json_path: Path, html_out: Path | None = None) -> tuple[Path, Path | None]:
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("JSON root must be an object")

    target_path, want_index = _resolve_html_target(json_path, html_out)
    _atomic_write_text(target_path, render_report_html(payload))
    LOG.info(f"已產出 HTML 報表：{target_path}", msgid="HTML_SAVED")

    index_path: Path | None = None
    if want_index:
        index_entries = _collect_index_entries(target_path.parent, target_path)
        index_path = target_path.parent / "index.html"
        gen_ts = datetime.datetime.now(TZ_TAIPEI).strftime("%Y-%m-%d %H:%M:%S")
        _atomic_write_text(index_path, render_index_html(index_entries, generated_at=gen_ts))
        LOG.info(f"已更新首頁索引：{index_path}", msgid="INDEX_SAVED")
    return target_path, index_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description="將 network_audit.py 產出的 JSON 轉成離線 SOC 互動式 HTML 報表。"
    )
    parser.add_argument(
        "--json",
        type=Path,
        required=True,
        help="輸入稽核 JSON 檔案路徑（預設於同目錄輸出 .html）。",
    )
    parser.add_argument(
        "--html-out",
        type=Path,
        default=None,
        help="選填 HTML 檔案或目錄路徑；指定時同步建立／更新該目錄的 index.html。",
    )
    add_log_level_arg(parser)
    args = parser.parse_args()
    LOG.set_level(args.log_level)
    if args.logfile:
        LOG.configure_logfile(args.logfile)

    try:
        if not args.json.is_file():
            LOG.error(f"找不到 JSON 檔案：{args.json}")
            return 1

        try:
            hp, idx_p = render_file(args.json, args.html_out)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            LOG.error(f"轉檔 HTML 失敗：{exc}")
            return 1

        print(str(hp))
        if idx_p is not None:
            print(str(idx_p))
        return 0
    finally:
        LOG.close()


if __name__ == "__main__":
    raise SystemExit(main())
