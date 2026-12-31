# Athena — Network Audit

**English** | [繁體中文](README.zh-TW.md) | [简体中文](README.zh-CN.md)

Read-only network security forensics and device-group threat audit toolkit (offline-first, pure Python standard library, zero SQLite dependency).

---

## Features

### 1. Attack Forensics (`--mode attack`, default)
- Scans iKuai syslog (`ikuai.log` and rotated `Backup/ikuai.log-*.gz`) within the `--hours` lookback window (automatically skips older archives outside the window).
- Detects WAN scans/probes, high-risk port targeting, `/24` source concentration, protocol distributions, and cross-country/cross-ASN scanner organizations.
- Enriches external IPs offline via IP2Location DB11 (country/city), IP2Location ASN, IP2Proxy PX10 (VPN/Tor/Proxy/Hosting), and `stamparm/ipsum` consensus feed.
- Optional Scamalytics v3 API enrichment with persistent TTL JSON cache to preserve API credits.
- Optional Pi-hole v6 keyword scan for suspicious DNS queries.
- Optional local system log check (`/var/log/auth.log`, `kern.log`, `syslog`, and equivalents under `--syslog-dir`).

### 2. Group Threat Audit (`--mode group` / `--group <name>`)
- Dynamically queries iKuai IP groups, online clients (IPv4 & IPv6), protocols, and app traffic (`--mode group` without `--group` audits all groups sequentially).
- Correlates Pi-hole v6 DNS queries with iKuai syslog DNS/NAT records.
- Highlights IPv6 Pi-hole blindspots, suspected private DNS bypasses (DoT/DoH), periodic beacon patterns, non-standard long-lived connections, and anomalous hosting destinations.

### 3. Offline Interactive HTML Reports (`network_audit_html.py`)
- Generates self-contained, single-file SOC-style HTML reports with **zero external CDN dependencies** and full XSS escaping.
- Standalone CLI can re-render HTML from any existing JSON report.
- When `--html-out <file-or-dir>` is passed, automatically builds/updates an `index.html` overview page in the HTML output directory (keeping raw `.json` reports in your private `--reports-dir`).

### 4. Pure Standard Library & Built-in Privacy Guards
- **Zero `pip` dependencies** (Python 3.10+ stdlib only, with built-in MMDB reader, human-readable Traditional Chinese logger, and GeoIP/TWNIC lookup tables).
- **Strictly read-only**: never modifies router, Pi-hole, firewall, ACL, or system settings.
- **Human-readable Traditional Chinese logging** to `stdout` and optional `--logfile` (`YYYY-MM-DD HH:MM:SS [LEVEL] ...`, no RFC 5424, no JSON; supports `{program}` and `{timestamp}`, auto-creates parent directories, aborts with `[ERROR]` on permission failure; default writes no log file), with built-in secret redaction for tokens and keys.

---

## Repository Structure

| File | Description |
| --- | --- |
| `network_audit.py` | Standalone main CLI for attack/group audit, cache management, and offline DB updates (includes built-in human-readable logger, MMDB reader, and ISO-3166-1 / TWNIC tables) |
| `network_audit_html.py` | Standalone offline HTML report renderer (`--json`, includes full 249-country ISO-3166-1 zh-TW map) |
| `ikuai_block.py` | Optional standalone iKuai IPv4 temporary blocklist manager driven by `network_audit.py` JSON reports (`sync` / `status` / `expire` / `unblock`, default dry-run) |
| `.env.example` | Environment variable template |

Runtime directories (excluded via `.gitignore`):
- `data/` — local MMDB files, `ipsum.txt`, and `scamalytics_cache.json`
- `reports/` — generated `.json` and `.html` reports

---

## Requirements

- **Python 3.10+** (standard library only; no `pip install` needed)
- **Optional**: `ikuai-cli` (for live iKuai router queries and interface/group discovery)
- **Optional**: Pi-hole v6 API credentials (for DNS correlation)
- **Optional**: Scamalytics v3 API credentials (for IP risk score enrichment)
- **Optional**: IP2Location LITE free download token (for `--update-db`)

---

## Quick Start

### 1. Configure Environment Variables

Copy `.env.example` to `.env`, or place your env file outside the repository and point to it using `NETWORK_AUDIT_ENV` or `--env-file`:

```bash
cp .env.example .env
chmod 600 .env
```

Configuration precedence (highest to lowest):

**CLI flags > environment variables > `.env` file > built-in safe defaults**

| Variable | Default | Description |
| --- | --- | --- |
| `NETWORK_AUDIT_ENV` | `./.env` | Path to `.env` file (can also pass `--env-file`) |
| `NETWORK_AUDIT_DATA_DIR` | `./data` | Directory for MMDB files, `ipsum.txt`, and Scamalytics cache |
| `REPORTS_DIR` | `./reports` | Default output directory for JSON and HTML reports |
| `SYSLOG_DIR` | `/var/log` | Directory containing `ikuai/ikuai.log` (and optional local logs) |
| `IPSUM_FILE` | `<DATA_DIR>/ipsum.txt` | Override path to local `ipsum.txt` |
| `SCAM_CACHE_FILE` | `<DATA_DIR>/scamalytics_cache.json` | Override path to Scamalytics JSON cache |
| `TZ_OFFSET_HOURS` | `8` | Timezone UTC offset in hours (default `8` = Taiwan / UTC+8) |
| `TARGET_COUNTRY_CODE` | `TW` | Target country code for attack map SVG |
| `TARGET_COUNTRY_NAME` | `台灣` | Target country display label |
| `TARGET_CITY` | `Taipei` | Target city label |
| `TARGET_LAT` / `TARGET_LON` | `25.03` / `121.56` | Target latitude/longitude for attack map SVG |
| `IKUAI_CLI` | Auto-detect | Explicit path to `ikuai-cli` binary |
| `IKUAI_HOME` | `$HOME` | Home directory holding `.ikuai-cli/` config if different from `$HOME` |
| `ROUTER_CHECK_IPS` | *(empty)* | Comma-separated fallback router LAN IPv4s if interface query is unavailable |
| `SYSLOG_SYNC_SCRIPT` | *(disabled)* | Script name to match when scanning `crontab` / cron files for sync gaps |
| `SYSLOG_SYNC_CRON` | *(empty)* | Optional 5-field cron expression for rsync syslog gap classification |
| `SYSLOG_SYNC_CRON_FILE` | *(empty)* | Optional cron file path fallback (only used if `SYSLOG_SYNC_SCRIPT` is set) |
| `SYSLOG_SYNC_LOG` | *(empty)* | Optional sync log file path for checking last sync status/return code |
| `PIHOLE_API_URL` | *(empty)* | Pi-hole v6 API base URL |
| `PIHOLE_API_TOKEN` | *(empty)* | Pi-hole v6 API app password/token |
| `SCAMALYTICS_USER` | *(empty)* | Scamalytics v3 API username |
| `SCAMALYTICS_API_KEY` | *(empty)* | Scamalytics v3 API key |
| `SCAMALYTICS_API_BASE` | `https://api11.scamalytics.com/v3` | Scamalytics v3 API base URL |
| `IP2LOCATION_DOWNLOAD_TOKEN` | *(empty)* | Free download token for `--update-db` |

### 2. Download Offline Threat-Intelligence Databases

```bash
python3 network_audit.py --update-db

# Using an external env file:
NETWORK_AUDIT_ENV=/path/to/.env python3 network_audit.py --update-db
```

This downloads `IP2LOCATION-LITE-DB11.MMDB`, `IP2PROXY-LITE-PX10.MMDB`, `IP2LOCATION-LITE-ASN.MMDB` (if `IP2LOCATION_DOWNLOAD_TOKEN` is set), and `ipsum.txt` into `NETWORK_AUDIT_DATA_DIR`.

---

## Usage Examples

### Attack Audit (Default Mode)

```bash
# Default: last 72h, saves JSON + HTML into ./reports/
python3 network_audit.py --hours 72

# Skip Scamalytics API calls (preserves API credits, still uses local MMDB + IPsum)
NETWORK_AUDIT_ENV=/path/to/.env python3 network_audit.py --hours 24 --no-scamalytics

# Publish HTML + index.html to a separate directory (JSON stays in private --reports-dir)
python3 network_audit.py --hours 72 --html-out /path/to/public_html

# Custom paths via CLI
python3 network_audit.py \
  --env-file /path/to/.env \
  --data-dir ./data \
  --syslog-dir /var/log \
  --reports-dir ./reports \
  --hours 24
```

### Group Threat Audit

```bash
# Audit a single iKuai IP group (--group auto-selects group mode)
python3 network_audit.py --group family --hours 72

# Audit all iKuai IP groups sequentially
python3 network_audit.py --mode group --hours 72

# Skip Scamalytics API calls in group mode
NETWORK_AUDIT_ENV=/path/to/.env python3 network_audit.py --group family --hours 24 --no-scamalytics
```

### Re-render HTML from Existing JSON

```bash
# Output HTML next to the JSON file (no index.html)
python3 network_audit_html.py --json reports/<report>.json

# Output HTML to a target directory and generate/update index.html
python3 network_audit_html.py --json reports/<report>.json --html-out /path/to/public_html
```

### Cache & Database Maintenance

```bash
# Show MMDB / ipsum.txt / Scamalytics cache status
python3 network_audit.py --cache-stats

# Remove expired entries from scamalytics_cache.json
python3 network_audit.py --prune-cache

# Refresh MMDB databases and ipsum.txt
python3 network_audit.py --update-db
```

---

## CLI Reference

### `network_audit.py`

| Flag | Default | Description |
| --- | --- | --- |
| `--mode {attack,group}` | `attack` | Audit mode (auto-set to `group` when `--group` is given) |
| `--group <name>` | *(none)* | iKuai IP group name for `group` mode; omit with `--mode group` to audit all groups |
| `--hours <N>` | `72` | Lookback window in hours |
| `--env-file`, `--pihole-env <path>` | `./.env` | Path to `.env` file (`--pihole-env` kept as compatibility alias) |
| `--data-dir <path>` | `./data` | Directory holding MMDB files, `ipsum.txt`, and cache |
| `--reports-dir <path>` | `./reports` | Default output directory for JSON/HTML reports |
| `--syslog-dir <path>` | `/var/log` | Syslog root directory |
| `--sync-cron <expr>` | *(auto)* | Optional 5-field cron expression for rsync syslog sync gap detection |
| `--sync-grace-mins <N>` | `30` | Grace window (minutes) for `pending_sync` vs overdue tail gaps |
| `--top-asn <N>` | `200` / `40` | Max public IPs for ASN lookup (`200` in `attack`, `40` in `group`) |
| `--no-asn` | `false` | Skip offline MMDB GeoIP/ASN lookups |
| `--no-ipsum` | `false` | Skip `stamparm/ipsum` blacklist check |
| `--ipsum-min-level <N>` | `3` | Minimum IPsum consensus score to flag as high-confidence malicious |
| `--no-scamalytics` | `false` | Skip Scamalytics v3 API enrichment |
| `--scamalytics-top <N>` | `20` | Max external IPv4s queried via Scamalytics per run |
| `--risk-ttl-days <N>` | `30` | Cache TTL (days) for Scamalytics risk scores |
| `--ipsum-file <path>` | `<data-dir>/ipsum.txt` | Override local `ipsum.txt` path |
| `--scam-cache <path>` | `<data-dir>/scamalytics_cache.json` | Override Scamalytics JSON cache path |
| `--no-cache` | `false` | Bypass Scamalytics JSON cache reads |
| `--update-db` | `false` | Download/refresh MMDB databases and `ipsum.txt`, then exit |
| `--cache-stats` | `false` | Print offline DB & cache status JSON, then exit |
| `--prune-cache` | `false` | Prune expired entries from `scamalytics_cache.json`, then exit |
| `--json-out <file\|dir>` | *(auto)* | Custom JSON output file or directory (single file disallowed for multi-group) |
| `--html-out <file\|dir>` | *(none)* | Pass target HTML path/dir to `network_audit_html.py` (also updates `index.html`) |
| `--no-html` | `false` | Skip invoking `network_audit_html.py` after writing JSON |
| `--stdout-json` | `false` | Print JSON payload to `stdout` instead of output file paths |
| `--log-level <level>` | `info` | Log verbosity on `stdout` and `--logfile` (`debug`, `info`, `notice`, `warning`, `error`, `crit`) |
| `--logfile <path>` | *(none)* | Optional log file path supporting `{program}` and `{timestamp}` (e.g. `logs/{program}_{timestamp}.log`); auto-creates parent directories. Omitted = no log file written. |

### `network_audit_html.py`

| Flag | Default | Description |
| --- | --- | --- |
| `--json <path>` | *(required)* | Input JSON report generated by `network_audit.py` |
| `--html-out <file\|dir>` | *(same dir)* | Optional HTML output file or directory (also generates/updates `index.html`) |
| `--log-level <level>` | `info` | Log verbosity on `stdout` and `--logfile` |
| `--logfile <path>` | *(none)* | Optional log file path supporting `{program}` and `{timestamp}` |

### `ikuai_block.py` (Optional iKuai Auto-Blocker)

Strictly separate from read-only `network_audit.py`. Reads attack audit JSON files (`threat_intel.recommended_blocklist.ips`) and manages a single dedicated iKuai ACL drop rule (`AthenaAutoBlock`, default `dir=forward`, `src_addr.custom`) with automatic TTL expiration and re-offender renewal.

- **Defaults**: `ipsum >= 7` AND `count >= 50`, `TTL = 72h`, auto-renew `+72h` on newer reports, Shodan/Censys **not** excluded (`BLOCK_EXCLUDE_SCANNERS=false`).
- **Safety guards**: defaults to **dry-run** (pass `--apply` to write); requires a valid `YYYYMMDD_HHMMSS` timestamp in the JSON filename strictly newer than `last_synced_report_ts`; blocks non-global IPs, own WAN IPv4s, common public DNS, and `BLOCK_ALLOWLIST`; disables the ACL rule and clears `src_addr.custom` when active count drops to 0.
- **Global flags** (before subcommand): `--env-file <path>`, `--log-level <level>`, `--logfile <path>` (supports `{program}` and `{timestamp}`).
- **Optional env vars** (see `.env.example`): `BLOCK_ACL_NAME`, `BLOCK_ACL_DIR`, `BLOCK_ACL_IN_IFACE`, `BLOCK_ACL_PRIO`, `BLOCK_MIN_IPSUM`, `BLOCK_MIN_COUNT`, `BLOCK_TTL_HOURS`, `BLOCK_EXTEND_ON_HIT`, `BLOCK_EXCLUDE_SCANNERS`, `BLOCK_ALLOWLIST`, `BLOCK_ALLOWLIST_FILE`, `BLOCK_MAX_ADD`, `BLOCK_MAX_TOTAL`, `BLOCK_STATE_FILE`.

```bash
# Preview changes (dry-run, no router mutations)
python3 ikuai_block.py --env-file /path/to/.env --logfile logs/{program}_{timestamp}.log sync

# Apply blocklist updates to iKuai
python3 ikuai_block.py --env-file /path/to/.env sync --apply

# Show active blocked IPs, start/expiry times, remaining TTL, and drift status
python3 ikuai_block.py --env-file /path/to/.env status

# Remove only TTL-expired IPs (suitable for hourly cron)
python3 ikuai_block.py --env-file /path/to/.env expire --apply

# Manual rollback (single IP or all)
python3 ikuai_block.py --env-file /path/to/.env unblock 198.51.100.10 --apply
python3 ikuai_block.py --env-file /path/to/.env unblock --all --apply
```

---

## Privacy & Output Behavior

- Plain-text Traditional Chinese logs and `[SUMMARY]` blocks go to `stdout` and are mirrored identically to `--logfile` when specified (unless `--stdout-json` is passed, which suppresses console logs so stdout stays valid JSON). `--update-db`, `--cache-stats`, and `--prune-cache` output `[SUMMARY]` plain-text blocks. `--help` is in Traditional Chinese and never creates or writes a log file.
- Never sends private IPs, your own WAN IP, or log contents to external APIs.
- Always keep `.env`, `data/`, `*.MMDB`, `ipsum.txt`, `scamalytics_cache.json`, and `reports/` excluded from version control.

---

## Third-Party Data Licenses & Attribution

No third-party threat-intelligence databases are redistributed in this repository. Download them yourself and comply with each provider's license:

- **IP2Location LITE & IP2Proxy LITE**: Free registration required at <https://lite.ip2location.com/> to obtain a download token. Redistribution of `.MMDB` files is prohibited.
  This product can use IP2Location LITE data available from <https://lite.ip2location.com/>.
- **IPsum**: Daily malicious IP consensus feed from <https://github.com/stamparm/ipsum>.
- **Built-in lookup table reference sources**:
  - ISO-3166-1 alpha-2 (zh-TW): Wikipedia
  - TWNIC IPv4 / ASN assignments: <https://rms.twnic.tw/help_ipv4_assign.php> and <https://rms.twnic.tw/help_asn_assign.php>
