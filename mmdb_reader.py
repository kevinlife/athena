#!/usr/bin/env python3
"""Minimal pure-stdlib MaxMind DB (MMDB) reader for IP2Location / IP2Proxy LITE.

Supports:
- record_size 24, 28, 32
- IPv4 lookups under BOTH plain (::0.0.0.0/96) and mapped (::ffff:0:0/96) IPv6 trees
- Zero external dependencies (no maxminddb package required)
"""

from __future__ import annotations

import ipaddress
import mmap
import struct
from pathlib import Path
from typing import Any

_MARKER = b"\xab\xcd\xefMaxMind.com"


class MMDBReader:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._fh = None
        self._mm: mmap.mmap | None = None
        self.buf: bytes | mmap.mmap
        fh = self.path.open("rb")
        try:
            self._mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
            self._fh = fh
            self.buf = self._mm
        except (OSError, ValueError):
            fh.close()
            self.buf = self.path.read_bytes()
        idx = self.buf.rfind(_MARKER)
        if idx < 0:
            self.close()
            raise ValueError(f"Invalid MMDB file (metadata marker missing): {self.path}")
        meta, _ = self._decode(idx + len(_MARKER), base=idx + len(_MARKER))
        self.meta: dict[str, Any] = meta if isinstance(meta, dict) else {}
        self.node_count = int(self.meta["node_count"])
        self.record_size = int(self.meta["record_size"])
        self.ip_version = int(self.meta.get("ip_version") or 6)
        self.node_byte_size = (self.record_size * 2) // 8
        self.data_section_start = self.node_count * self.node_byte_size + 16
        # Detect IPv4 subtree convention lazily on first lookup
        self._v4_mapped_root: int | None = None
        self._v4_plain_root: int | None = None

    def close(self) -> None:
        mm = getattr(self, "_mm", None)
        if mm is not None:
            try:
                mm.close()
            except (OSError, ValueError):
                pass
            self._mm = None
        fh = getattr(self, "_fh", None)
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass
            self._fh = None

    def __enter__(self) -> MMDBReader:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def _read_node(self, node_num: int, index: int) -> int:
        off = node_num * self.node_byte_size
        rs = self.record_size
        if rs == 28:
            mid = self.buf[off + 3]
            if index == 0:
                return ((mid >> 4) << 24) | int.from_bytes(self.buf[off : off + 3], "big")
            return ((mid & 0x0F) << 24) | int.from_bytes(self.buf[off + 4 : off + 7], "big")
        if rs == 24:
            o = off + index * 3
            return int.from_bytes(self.buf[o : o + 3], "big")
        if rs == 32:
            o = off + index * 4
            return int.from_bytes(self.buf[o : o + 4], "big")
        raise ValueError(f"Unsupported MMDB record_size: {rs}")

    def _decode(self, offset: int, base: int | None = None) -> tuple[Any, int]:
        if base is None:
            base = self.data_section_start
        ctrl = self.buf[offset]
        offset += 1
        typ = ctrl >> 5
        if typ == 1:  # pointer
            psize = ((ctrl >> 3) & 0x3) + 1
            if psize == 1:
                ptr = ((ctrl & 0x7) << 8) | self.buf[offset]
                offset += 1
            elif psize == 2:
                ptr = (((ctrl & 0x7) << 16) | int.from_bytes(self.buf[offset : offset + 2], "big")) + 2048
                offset += 2
            elif psize == 3:
                ptr = (((ctrl & 0x7) << 24) | int.from_bytes(self.buf[offset : offset + 3], "big")) + 526336
                offset += 3
            else:
                ptr = int.from_bytes(self.buf[offset : offset + 4], "big")
                offset += 4
            val, _ = self._decode(base + ptr, base=base)
            return val, offset
        if typ == 0:  # extended type
            typ = self.buf[offset] + 7
            offset += 1
        size = ctrl & 0x1F
        if size == 29:
            size = 29 + self.buf[offset]
            offset += 1
        elif size == 30:
            size = 285 + int.from_bytes(self.buf[offset : offset + 2], "big")
            offset += 2
        elif size == 31:
            size = 65821 + int.from_bytes(self.buf[offset : offset + 3], "big")
            offset += 3

        if typ == 2:  # utf8 string
            return self.buf[offset : offset + size].decode("utf-8", "replace"), offset + size
        if typ == 3:  # double
            return struct.unpack(">d", self.buf[offset : offset + 8])[0], offset + 8
        if typ == 4:  # bytes
            return self.buf[offset : offset + size], offset + size
        if typ in (5, 6, 9, 10):  # uint16, uint32, uint64, uint128
            return int.from_bytes(self.buf[offset : offset + size], "big"), offset + size
        if typ == 8:  # int32 (MaxMind spec: negative values are always 4 bytes; 0..3 bytes are unsigned)
            return int.from_bytes(self.buf[offset : offset + size], "big", signed=(size == 4)), offset + size
        if typ == 7:  # map
            out: dict[str, Any] = {}
            for _ in range(size):
                k, offset = self._decode(offset, base=base)
                v, offset = self._decode(offset, base=base)
                out[str(k)] = v
            return out, offset
        if typ == 11:  # array
            arr: list[Any] = []
            for _ in range(size):
                v, offset = self._decode(offset, base=base)
                arr.append(v)
            return arr, offset
        if typ == 14:  # bool
            return bool(size), offset
        if typ == 15:  # float
            return struct.unpack(">f", self.buf[offset : offset + 4])[0], offset + 4
        raise ValueError(f"Unsupported MMDB data type: {typ}")

    def _walk(self, addr_int: int, nbits: int, start_node: int = 0) -> Any | None:
        node = start_node
        for i in range(nbits - 1, -1, -1):
            if node >= self.node_count:
                break
            node = self._read_node(node, (addr_int >> i) & 1)
        if node > self.node_count:
            off = (node - self.node_count) - 16
            val, _ = self._decode(self.data_section_start + off)
            return val
        return None

    def _ensure_v4_roots(self) -> None:
        if self._v4_mapped_root is not None:
            return
        # ::ffff:0:0/96
        m_node = 0
        for i in range(96):
            if m_node >= self.node_count:
                break
            m_node = self._read_node(m_node, 1 if i >= 80 else 0)
        self._v4_mapped_root = m_node
        # ::0.0.0.0/96
        p_node = 0
        for _ in range(96):
            if p_node >= self.node_count:
                break
            p_node = self._read_node(p_node, 0)
        self._v4_plain_root = p_node

    def _lookup_from_root(self, root: int | None, addr_int: int, nbits: int) -> Any | None:
        if root is None or root <= 0 or root == self.node_count:
            return None
        if root > self.node_count:
            off = (root - self.node_count) - 16
            val, _ = self._decode(self.data_section_start + off)
            return val
        return self._walk(addr_int, nbits, root)

    def lookup(self, ip_str: str) -> Any | None:
        try:
            addr = ipaddress.ip_address(str(ip_str).strip())
        except ValueError:
            return None
        if self.ip_version == 4 and addr.version == 6:
            return None
        if self.ip_version == 6 and addr.version == 4:
            self._ensure_v4_roots()
            v4_int = int(addr)
            val = self._lookup_from_root(self._v4_mapped_root, v4_int, 32)
            if val is not None:
                return val
            return self._lookup_from_root(self._v4_plain_root, v4_int, 32)
        return self._walk(int(addr), addr.max_prefixlen, 0)


class OfflineIntelDB:
    """Facade over local IP2Location DB11, IP2Location ASN, and IP2Proxy PX10 MMDBs."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = Path(base_dir)
        self.city_path = self.base_dir / "IP2LOCATION-LITE-DB11.MMDB"
        self.asn_path = self.base_dir / "IP2LOCATION-LITE-ASN.MMDB"
        self.proxy_path = self.base_dir / "IP2PROXY-LITE-PX10.MMDB"
        self._city: MMDBReader | None = None
        self._asn: MMDBReader | None = None
        self._proxy: MMDBReader | None = None
        self._city_checked = False
        self._asn_checked = False
        self._proxy_checked = False

    def _get_city(self) -> MMDBReader | None:
        if not self._city_checked:
            self._city_checked = True
            if self.city_path.is_file():
                self._city = MMDBReader(self.city_path)
        return self._city

    def _get_asn(self) -> MMDBReader | None:
        if not self._asn_checked:
            self._asn_checked = True
            if self.asn_path.is_file():
                self._asn = MMDBReader(self.asn_path)
        return self._asn

    def _get_proxy(self) -> MMDBReader | None:
        if not self._proxy_checked:
            self._proxy_checked = True
            if self.proxy_path.is_file():
                self._proxy = MMDBReader(self.proxy_path)
        return self._proxy

    def close(self) -> None:
        for reader in (self._city, self._asn, self._proxy):
            if reader is not None:
                reader.close()
        self._city = self._asn = self._proxy = None
        self._city_checked = self._asn_checked = self._proxy_checked = False

    def __enter__(self) -> OfflineIntelDB:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def available(self) -> dict[str, bool]:
        return {
            "city": self.city_path.is_file(),
            "asn": self.asn_path.is_file(),
            "proxy": self.proxy_path.is_file(),
        }

    def lookup_geo_asn(self, ip_str: str) -> dict[str, str] | None:
        cc = ""
        country_en = ""
        city_en = ""
        asn_num = ""
        org = ""

        city_db = self._get_city()
        if city_db is not None:
            c = city_db.lookup(ip_str)
            if isinstance(c, dict):
                country_obj = c.get("country") or {}
                cc = str(country_obj.get("iso_code") or "").strip().upper()
                names = country_obj.get("names") or {}
                country_en = str(names.get("en") or "").strip()
                city_obj = c.get("city") or {}
                city_en = str((city_obj.get("names") or {}).get("en") or "").strip()

        asn_db = self._get_asn()
        if asn_db is not None:
            a = asn_db.lookup(ip_str)
            if isinstance(a, dict):
                num = a.get("autonomous_system_number")
                if num is not None:
                    asn_num = f"AS{num}"
                org = str(a.get("autonomous_system_organization") or "").strip()

        if not (cc or asn_num or org):
            return None
        return {
            "country": country_en,
            "countryCode": cc,
            "city": city_en,
            "org": org,
            "isp": org,
            "as": f"{asn_num} {org}".strip() if asn_num else org,
        }

    def lookup_proxy(self, ip_str: str) -> dict[str, bool] | None:
        proxy_db = self._get_proxy()
        if proxy_db is None:
            return None
        p = proxy_db.lookup(ip_str)
        if not isinstance(p, dict):
            return None
        return {
            "is_vpn": bool(p.get("is_anonymous_vpn") or p.get("is_vpn")),
            "is_tor": bool(p.get("is_tor_exit_node") or p.get("is_tor")),
            "is_proxy": bool(p.get("is_public_proxy") or p.get("is_anonymous_proxy") or p.get("is_proxy")),
            "is_datacenter": bool(p.get("is_hosting_provider") or p.get("is_datacenter")),
        }
