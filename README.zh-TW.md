# Athena — 網路安全稽核工具（Network Audit）

[English](README.md) | **繁體中文** | [简体中文](README.zh-CN.md)

唯讀的網路安全鑑識與設備分組威脅稽核工具（離線優先、純 Python 標準函式庫、無 SQLite 依賴）。

---

## 功能總覽

### 1. 攻擊鑑識模式（`--mode attack`，預設）
- 掃描 `--hours` 窗口內的 iKuai syslog（`ikuai.log` 與 `Backup/ikuai.log-*.gz`，自動略過早於窗口的舊封存檔）。
- 分析公網探測／掃描行為、高風險服務埠、`/24` 來源集中度、協定占比，以及跨國／跨 ASN 的掃描器營運者關聯。
- 透過本機離線資料庫查詢外部 IP：IP2Location DB11（國家／城市）、IP2Location ASN、IP2Proxy PX10（VPN／Tor／Proxy／Hosting）與 `stamparm/ipsum` 威脅共識清單。
- 選配 Scamalytics v3 API 風險評分強化，內建 TTL JSON 快取以節省配額。
- 選配 Pi-hole v6 可疑 DNS 關鍵字掃描。
- 選配本機系統日誌檢查（`/var/log/auth.log`、`kern.log`、`syslog` 與 `--syslog-dir` 下對應檔案）。

### 2. 分組威脅稽核模式（`--mode group` / `--group <名稱>`）
- 動態查詢 iKuai IP 分組、即時線上設備（IPv4／IPv6）、協定與應用流量（只帶 `--mode group` 省略 `--group` 會依序稽核全部分組）。
- 關聯 Pi-hole v6 DNS 查詢與 iKuai syslog DNS／NAT 紀錄。
- 標註 IPv6 Pi-hole 盲區、疑似私人 DNS 繞過（DoT／DoH）、定時心跳（beacon）、非標埠長連線與異常機房目的地。

### 3. 完全離線互動式 HTML 報表（`network_audit_html.py`）
- 產出單檔 SOC 風格互動式 HTML，**零外部 CDN 依賴**、全欄位 XSS 跳脫。
- 可獨立執行，由既有 `.json` 重新產生 HTML。
- 特別指定 `--html-out <檔案或目錄>` 時，會同步於 HTML 目標目錄建立／更新 `index.html` 總覽頁（原始 `.json` 仍保留在私有的 `--reports-dir`）。

### 4. 純標準函式庫與隱私保護
- **零 `pip` 依賴**（純 Python 3.10+ 標準函式庫，內建 MMDB 讀取器、RFC 5424 日誌器與 Geo／TWNIC 查詢表）。
- **全程唯讀**：絕不修改路由器、Pi-hole、防火牆、ACL 或任何系統設定。
- **可讀繁體中文日誌**：輸出純文字 `YYYY-MM-DD HH:MM:SS [LEVEL] ...` 至 `stdout` 與選填 `--logfile`（支援 `{program}` 與 `{timestamp}`，預設不寫檔），內建 Token／金鑰遮蔽。

---

## 專案結構

| 檔案 | 說明 |
| --- | --- |
| `network_audit.py` | 獨立單檔主程式 CLI（attack／group 稽核、快取管理、離線資料庫更新，內建繁體中文日誌器、MMDB 讀取器與 ISO-3166-1／TWNIC 查詢表） |
| `network_audit_html.py` | 獨立單檔離線 HTML 報表轉檔工具（`--json`，內建完整 249 國 ISO-3166-1 繁中對照表） |
| `ikuai_block.py` | 選配獨立單檔 iKuai IPv4 臨時封鎖管理工具，依 `network_audit.py` 報表 JSON 執行 `sync` / `status` / `expire` / `unblock`（預設預覽模式） |
| `.env.example` | 環境變數範本檔 |

執行期目錄（已由 `.gitignore` 排除）：
- `data/`：離線 MMDB、`ipsum.txt`、`scamalytics_cache.json`
- `reports/`：產出的 `.json` 與 `.html` 報表

---

## 系統需求

- **Python 3.10+**（僅使用標準函式庫，無需 `pip install`）
- **選配**：`ikuai-cli`（即時查詢 iKuai 介面與分組）
- **選配**：Pi-hole v6 API 憑證（DNS 關聯分析）
- **選配**：Scamalytics v3 API 憑證（外部 IP 風險評分）
- **選配**：IP2Location LITE 免費下載 Token（`--update-db` 用）

---

## 快速開始

### 1. 設定環境變數

將 `.env.example` 複製為 `.env`，或將機密檔放在 repo 外部並透過 `NETWORK_AUDIT_ENV` / `--env-file` 指定：

```bash
cp .env.example .env
chmod 600 .env
```

設定優先順序（由高至低）：

**CLI 參數 > 系統環境變數 > `.env` 檔案 > 內建安全預設值**

| 變數名稱 | 預設值 | 說明 |
| --- | --- | --- |
| `NETWORK_AUDIT_ENV` | `./.env` | `.env` 檔案路徑（亦可用 `--env-file` 覆寫） |
| `NETWORK_AUDIT_DATA_DIR` | `./data` | 離線 MMDB、`ipsum.txt` 與快取存放目錄 |
| `REPORTS_DIR` | `./reports` | 預設 JSON／HTML 報表輸出目錄 |
| `SYSLOG_DIR` | `/var/log` | 含 `ikuai/ikuai.log`（及選配本機日誌）的目錄 |
| `IPSUM_FILE` | `<DATA_DIR>/ipsum.txt` | 覆寫 `ipsum.txt` 路徑 |
| `SCAM_CACHE_FILE` | `<DATA_DIR>/scamalytics_cache.json` | 覆寫 Scamalytics 快取路徑 |
| `TZ_OFFSET_HOURS` | `8` | 時區 UTC 偏移小時數（預設 `8` = 台灣 UTC+8） |
| `TARGET_COUNTRY_CODE` | `TW` | 攻擊地圖目標國家代碼 |
| `TARGET_COUNTRY_NAME` | `台灣` | 攻擊地圖目標國家顯示名稱 |
| `TARGET_CITY` | `Taipei` | 攻擊地圖目標城市 |
| `TARGET_LAT` / `TARGET_LON` | `25.03` / `121.56` | 攻擊地圖目標經緯度 |
| `IKUAI_CLI` | 自動偵測 | 指定 `ikuai-cli` 執行檔路徑 |
| `IKUAI_HOME` | `$HOME` | 若 `.ikuai-cli/` 不在目前 `$HOME`，可用此項指定 |
| `ROUTER_CHECK_IPS` | *(空)* | 逗號分隔的路由器內網備援 IPv4 清單 |
| `SYSLOG_SYNC_SCRIPT` | *(停用)* | 掃描 `crontab`／cron 檔判別同步缺口時比對的腳本名稱 |
| `SYSLOG_SYNC_CRON` | *(空)* | 選配 5 欄 cron 表達式（用於判別 `pending_sync` 缺口） |
| `SYSLOG_SYNC_CRON_FILE` | *(空)* | 選配 cron 檔備援路徑（有設 `SYSLOG_SYNC_SCRIPT` 才會讀取） |
| `SYSLOG_SYNC_LOG` | *(空)* | 選配同步日誌路徑，檢查最近一次同步狀態與 `rc` |
| `PIHOLE_API_URL` | *(空)* | Pi-hole v6 API 位址 |
| `PIHOLE_API_TOKEN` | *(空)* | Pi-hole v6 API 密碼／Token |
| `SCAMALYTICS_USER` | *(空)* | Scamalytics v3 API 使用者名稱 |
| `SCAMALYTICS_API_KEY` | *(空)* | Scamalytics v3 API 金鑰 |
| `SCAMALYTICS_API_BASE` | `https://api11.scamalytics.com/v3` | Scamalytics v3 API 基礎網址 |
| `IP2LOCATION_DOWNLOAD_TOKEN` | *(空)* | `--update-db` 專用的免費下載 Token |

### 2. 下載離線情資資料庫

```bash
python3 network_audit.py --update-db

# 若環境檔位於 repo 外部：
NETWORK_AUDIT_ENV=/path/to/.env python3 network_audit.py --update-db
```

會下載 `IP2LOCATION-LITE-DB11.MMDB`、`IP2PROXY-LITE-PX10.MMDB`、`IP2LOCATION-LITE-ASN.MMDB`（需設定 `IP2LOCATION_DOWNLOAD_TOKEN`）與 `ipsum.txt` 至 `NETWORK_AUDIT_DATA_DIR`。

---

## 使用範例

### 攻擊鑑識模式（預設）

```bash
# 預設回溯 72 小時，產出 JSON + HTML 至 ./reports/
python3 network_audit.py --hours 72

# 略過 Scamalytics API（保留配額，仍使用本機 MMDB + IPsum）
NETWORK_AUDIT_ENV=/path/to/.env python3 network_audit.py --hours 24 --no-scamalytics

# 將 HTML 與 index.html 發佈至獨立目錄（JSON 仍留在私有 --reports-dir）
python3 network_audit.py --hours 72 --html-out /path/to/public_html

# 透過 CLI 自訂各項路徑
python3 network_audit.py \
  --env-file /path/to/.env \
  --data-dir ./data \
  --syslog-dir /var/log \
  --reports-dir ./reports \
  --hours 24
```

### 分組威脅稽核模式

```bash
# 稽核單一 iKuai 分組（帶 --group 會自動切換為 group 模式）
python3 network_audit.py --group family --hours 72

# 依序稽核 iKuai 全部分組
python3 network_audit.py --mode group --hours 72

# 分組模式略過 Scamalytics API
NETWORK_AUDIT_ENV=/path/to/.env python3 network_audit.py --group family --hours 24 --no-scamalytics
```

### 由既有 JSON 重新產生 HTML

```bash
# 輸出 HTML 於 JSON 同目錄（不產生 index.html）
python3 network_audit_html.py --json reports/<report>.json

# 輸出至指定目錄並產生／更新 index.html
python3 network_audit_html.py --json reports/<report>.json --html-out /path/to/public_html
```

### 快取與離線資料庫維護

```bash
# 檢視 MMDB / ipsum.txt / Scamalytics 快取狀態
python3 network_audit.py --cache-stats

# 清除 scamalytics_cache.json 內的過期項目
python3 network_audit.py --prune-cache

# 更新 MMDB 資料庫與 ipsum.txt
python3 network_audit.py --update-db
```

---

## CLI 參數一覽

### `network_audit.py`

| 參數 | 預設值 | 說明 |
| --- | --- | --- |
| `--mode {attack,group}` | `attack` | 稽核模式（帶 `--group` 時自動切換為 `group`） |
| `--group <名稱>` | *(無)* | `group` 模式指定的 iKuai IP 分組；省略則稽核全部分組 |
| `--hours <N>` | `72` | 回溯時數窗口 |
| `--env-file`, `--pihole-env <路徑>` | `./.env` | `.env` 檔案路徑（保留 `--pihole-env` 相容別名） |
| `--data-dir <路徑>` | `./data` | 離線 MMDB、`ipsum.txt` 與快取目錄 |
| `--reports-dir <路徑>` | `./reports` | 預設 JSON／HTML 輸出目錄 |
| `--syslog-dir <路徑>` | `/var/log` | Syslog 根目錄 |
| `--sync-cron <表達式>` | *(自動)* | 選配 5 欄 cron 表達式（rsync 同步缺口判別） |
| `--sync-grace-mins <N>` | `30` | 判定 `pending_sync` 與逾期缺口的寬限分鐘數 |
| `--top-asn <N>` | `200` / `40` | ASN 查詢上限（`attack` 預設 `200`、`group` 預設 `40`） |
| `--no-asn` | `false` | 略過離線 MMDB GeoIP／ASN 查詢 |
| `--no-ipsum` | `false` | 略過 `stamparm/ipsum` 黑名單比對 |
| `--ipsum-min-level <N>` | `3` | 認定為高信心惡意 IP 的 IPsum 最低共識數 |
| `--no-scamalytics` | `false` | 略過 Scamalytics v3 API 查詢 |
| `--scamalytics-top <N>` | `20` | 每次執行透過 Scamalytics 查詢的外部 IPv4 上限 |
| `--risk-ttl-days <N>` | `30` | Scamalytics 風險評分快取有效天數 |
| `--ipsum-file <路徑>` | `<data-dir>/ipsum.txt` | 覆寫本機 `ipsum.txt` 路徑 |
| `--scam-cache <路徑>` | `<data-dir>/scamalytics_cache.json` | 覆寫 Scamalytics 快取路徑 |
| `--no-cache` | `false` | 忽略 Scamalytics JSON 快取讀取 |
| `--update-db` | `false` | 下載／更新 MMDB 與 `ipsum.txt` 後結束 |
| `--cache-stats` | `false` | 輸出離線資料庫與快取狀態 JSON 後結束 |
| `--prune-cache` | `false` | 清理 `scamalytics_cache.json` 過期項目後結束 |
| `--json-out <檔案\|目錄>` | *(自動)* | 自訂 JSON 輸出位置（多分組模式僅支援目錄） |
| `--html-out <檔案\|目錄>` | *(無)* | 傳遞給 `network_audit_html.py` 的目標路徑（同時更新 `index.html`） |
| `--no-html` | `false` | 產出 JSON 後略過呼叫 `network_audit_html.py` |
| `--stdout-json` | `false` | 改將 JSON 內容輸出至 `stdout`（方便管線整合） |
| `--log-level <等級>` | `info` | `stdout` 與 `--logfile` 日誌等級（`debug`、`info`、`notice`、`warning`、`error`、`crit`） |
| `--logfile <路徑>` | *(無)* | 選填日誌檔路徑，支援 `{program}` 與 `{timestamp}`（例：`logs/{program}_{timestamp}.log`）；未指定不寫檔 |

### `network_audit_html.py`

| 參數 | 預設值 | 說明 |
| --- | --- | --- |
| `--json <路徑>` | *(必填)* | `network_audit.py` 產出的輸入 JSON 檔 |
| `--html-out <檔案\|目錄>` | *(同目錄)* | 選配 HTML 輸出檔或目錄（同時產生／更新 `index.html`） |
| `--log-level <等級>` | `info` | `stdout` 與 `--logfile` 日誌等級 |
| `--logfile <路徑>` | *(無)* | 選填日誌檔路徑，支援 `{program}` 與 `{timestamp}` |

### `ikuai_block.py`（選配 iKuai 自動封鎖工具）

與唯讀的 `network_audit.py` 完全分離。讀取攻擊稽核 JSON 報表（`threat_intel.recommended_blocklist.ips`），維護單一專用 iKuai ACL 丟包規則（`AthenaAutoBlock`，預設 `dir=forward`、`src_addr.custom`），支援 TTL 到期解封與累犯自動續期。

- **預設條件**：`ipsum >= 7` 且 `count >= 50`、`TTL = 72h`、新報表再次出現自動續期 `+72h`、預設**不排除** Shodan／Censys（`BLOCK_EXCLUDE_SCANNERS=false`）。
- **安全防護**：預設皆為**預覽模式**（需加 `--apply` 才寫入）；JSON 檔名須含合法 `YYYYMMDD_HHMMSS` 時間戳記且**嚴格新於**上次已同步紀錄（防止同一份或舊報表重複續期）；強制排除非公網 IP、我方 WAN IP、常見公開 DNS 與 `BLOCK_ALLOWLIST`；封鎖清單為空時自動停用 ACL 並清空 `src_addr.custom`。
- **全域參數**（置於子指令前）：`--env-file <路徑>`、`--log-level <等級>`、`--logfile <路徑>`（支援 `{program}` 與 `{timestamp}`）。
- **選填環境變數**（詳見 `.env.example`）：`BLOCK_ACL_NAME`、`BLOCK_ACL_DIR`、`BLOCK_ACL_IN_IFACE`、`BLOCK_ACL_PRIO`、`BLOCK_MIN_IPSUM`、`BLOCK_MIN_COUNT`、`BLOCK_TTL_HOURS`、`BLOCK_EXTEND_ON_HIT`、`BLOCK_EXCLUDE_SCANNERS`、`BLOCK_ALLOWLIST`、`BLOCK_ALLOWLIST_FILE`、`BLOCK_MAX_ADD`、`BLOCK_MAX_TOTAL`、`BLOCK_STATE_FILE`。

```bash
# 預覽（不修改路由器，同步寫入日誌檔）
python3 ikuai_block.py --env-file /path/to/.env --logfile logs/{program}_{timestamp}.log sync

# 實際寫入 iKuai
python3 ikuai_block.py --env-file /path/to/.env sync --apply

# 查詢目前封鎖清單、開始／預計解封時間、剩餘時間與同步狀態
python3 ikuai_block.py --env-file /path/to/.env status

# 僅解除到期 IP（適合每小時 cron 排程）
python3 ikuai_block.py --env-file /path/to/.env expire --apply

# 手動解封（單一 IP 或全部清空）
python3 ikuai_block.py --env-file /path/to/.env unblock 198.51.100.10 --apply
python3 ikuai_block.py --env-file /path/to/.env unblock --all --apply
```

---

## 隱私與輸出規則

- 直接執行 CLI 時，預設**只在 `stdout` 印出產出檔案路徑**（除非指定 `--stdout-json`），診斷日誌皆輸出至 `stderr`。
- 絕不將內網 IP、我方 WAN IP 或日誌內容送往外部 API。
- 請務必將 `.env`、`data/`、`*.MMDB`、`ipsum.txt`、`scamalytics_cache.json` 與 `reports/` 排除於版本控制之外。

---

## 第三方資料授權與歸屬聲明

本 repository **不**重新散布任何第三方情資資料庫。請自行下載並遵守各來源授權條款：

- **IP2Location LITE 與 IP2Proxy LITE**：需至 <https://lite.ip2location.com/> 免費註冊取得下載 Token，禁止再散布 `.MMDB` 檔案。
  本產品可使用來自 <https://lite.ip2location.com/> 的 IP2Location LITE 資料。
- **IPsum**：每日更新的惡意 IP 共識清單，來源為 <https://github.com/stamparm/ipsum>。
- **內建查詢表參考來源**：
  - ISO-3166-1 alpha-2（繁中）：Wikipedia
  - TWNIC IPv4 / ASN 核發清單：<https://rms.twnic.tw/help_ipv4_assign.php> 與 <https://rms.twnic.tw/help_asn_assign.php>
