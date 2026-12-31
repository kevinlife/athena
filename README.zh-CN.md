# Athena — 网络安全审计工具（Network Audit）

[English](README.md) | [繁體中文](README.zh-TW.md) | **简体中文**

只读的网络安全取证与设备分组威胁审计工具（离线优先、纯 Python 标准库、无 SQLite 依赖）。

---

## 功能总览

### 1. 攻击取证模式（`--mode attack`，默认）
- 扫描 `--hours` 时间窗口内的 iKuai syslog（`ikuai.log` 与 `Backup/ikuai.log-*.gz`，自动跳过早于窗口的旧归档）。
- 分析公网探测／扫描行为、高风险服务端口、`/24` 来源集中度、协议占比，以及跨国／跨 ASN 的扫描器运营者关联。
- 通过本地离线数据库查询外部 IP：IP2Location DB11（国家／城市）、IP2Location ASN、IP2Proxy PX10（VPN／Tor／Proxy／Hosting）与 `stamparm/ipsum` 威胁共识清单。
- 可选 Scamalytics v3 API 风险评分增强，内置 TTL JSON 缓存以节省配额。
- 可选 Pi-hole v6 可疑 DNS 关键字扫描。
- 可选本机系统日志检查（`/var/log/auth.log`、`kern.log`、`syslog` 与 `--syslog-dir` 下对应文件）。

### 2. 分组威胁审计模式（`--mode group` / `--group <名称>`）
- 动态查询 iKuai IP 分组、实时在线设备（IPv4／IPv6）、协议与应用流量（仅带 `--mode group` 省略 `--group` 会依次审计全部分组）。
- 关联 Pi-hole v6 DNS 查询与 iKuai syslog DNS／NAT 记录。
- 标注 IPv6 Pi-hole 盲区、疑似私人 DNS 绕过（DoT／DoH）、定时心跳（beacon）、非标端口长连接与异常机房目的地。

### 3. 完全离线交互式 HTML 报告（`network_audit_html.py`）
- 生成单文件 SOC 风格交互式 HTML，**零外部 CDN 依赖**、全字段 XSS 转义。
- 可独立运行，由既有 `.json` 重新生成 HTML。
- 显式指定 `--html-out <文件或目录>` 时，会同步在 HTML 目标目录生成／更新 `index.html` 总览页（原始 `.json` 仍保留在私有的 `--reports-dir`）。

### 4. 纯标准库与隐私保护
- **零 `pip` 依赖**（纯 Python 3.10+ 标准库，内置 MMDB 读取器、RFC 5424 日志器与 Geo／TWNIC 查询表）。
- **全程只读**：绝不修改路由器、Pi-hole、防火墙、ACL 或任何系统配置。
- **可读繁体中文日志**：输出纯文本 `YYYY-MM-DD HH:MM:SS [LEVEL] ...` 至 `stdout` 与可选 `--logfile`（支持 `{program}` 与 `{timestamp}`，默认不写文件），内置 Token／密钥脱敏。

---

## 项目结构

| 文件 | 说明 |
| --- | --- |
| `network_audit.py` | 独立单文件主程序 CLI（attack／group 审计、缓存管理、离线数据库更新，内置繁体中文日志器、MMDB 读取器与 ISO-3166-1／TWNIC 查询表） |
| `network_audit_html.py` | 独立单文件离线 HTML 报告转换工具（`--json`，内置完整 249 国 ISO-3166-1 繁体中文对照表） |
| `ikuai_block.py` | 可选独立单文件 iKuai IPv4 临时封锁管理工具，按 `network_audit.py` 报告 JSON 执行 `sync` / `status` / `expire` / `unblock`（默认预览模式） |
| `.env.example` | 环境变量模板文件 |

运行期目录（已由 `.gitignore` 排除）：
- `data/`：离线 MMDB、`ipsum.txt`、`scamalytics_cache.json`
- `reports/`：生成的 `.json` 与 `.html` 报告

---

## 环境要求

- **Python 3.10+**（仅使用标准库，无需 `pip install`）
- **可选**：`ikuai-cli`（实时查询 iKuai 接口与分组）
- **可选**：Pi-hole v6 API 凭据（DNS 关联分析）
- **可选**：Scamalytics v3 API 凭据（外部 IP 风险评分）
- **可选**：IP2Location LITE 免费下载 Token（`--update-db` 用）

---

## 快速开始

### 1. 配置环境变量

将 `.env.example` 复制为 `.env`，或将机密文件放在仓库外部并通过 `NETWORK_AUDIT_ENV` / `--env-file` 指定：

```bash
cp .env.example .env
chmod 600 .env
```

配置优先级（由高至低）：

**CLI 参数 > 系统环境变量 > `.env` 文件 > 内置安全默认值**

| 变量名称 | 默认值 | 说明 |
| --- | --- | --- |
| `NETWORK_AUDIT_ENV` | `./.env` | `.env` 文件路径（也可用 `--env-file` 覆盖） |
| `NETWORK_AUDIT_DATA_DIR` | `./data` | 离线 MMDB、`ipsum.txt` 与缓存存放目录 |
| `REPORTS_DIR` | `./reports` | 默认 JSON／HTML 报告输出目录 |
| `SYSLOG_DIR` | `/var/log` | 含 `ikuai/ikuai.log`（及可选本机日志）的目录 |
| `IPSUM_FILE` | `<DATA_DIR>/ipsum.txt` | 覆盖 `ipsum.txt` 路径 |
| `SCAM_CACHE_FILE` | `<DATA_DIR>/scamalytics_cache.json` | 覆盖 Scamalytics 缓存路径 |
| `TZ_OFFSET_HOURS` | `8` | 时区 UTC 偏移小时数（默认 `8` = 台湾 UTC+8） |
| `TARGET_COUNTRY_CODE` | `TW` | 攻击地图目标国家代码 |
| `TARGET_COUNTRY_NAME` | `台灣` | 攻击地图目标国家显示名称 |
| `TARGET_CITY` | `Taipei` | 攻击地图目标城市 |
| `TARGET_LAT` / `TARGET_LON` | `25.03` / `121.56` | 攻击地图目标经纬度 |
| `IKUAI_CLI` | 自动检测 | 指定 `ikuai-cli` 可执行文件路径 |
| `IKUAI_HOME` | `$HOME` | 若 `.ikuai-cli/` 不在当前 `$HOME`，可用此项指定 |
| `ROUTER_CHECK_IPS` | *(空)* | 逗号分隔的路由器内网备用 IPv4 列表 |
| `SYSLOG_SYNC_SCRIPT` | *(停用)* | 扫描 `crontab`／cron 文件判别同步缺口时比对的脚本名 |
| `SYSLOG_SYNC_CRON` | *(空)* | 可选 5 字段 cron 表达式（用于判别 `pending_sync` 缺口） |
| `SYSLOG_SYNC_CRON_FILE` | *(空)* | 可选 cron 文件备用路径（仅在设置 `SYSLOG_SYNC_SCRIPT` 时读取） |
| `SYSLOG_SYNC_LOG` | *(空)* | 可选同步日志路径，检查最近一次同步状态与 `rc` |
| `PIHOLE_API_URL` | *(空)* | Pi-hole v6 API 地址 |
| `PIHOLE_API_TOKEN` | *(空)* | Pi-hole v6 API 密码／Token |
| `SCAMALYTICS_USER` | *(空)* | Scamalytics v3 API 用户名 |
| `SCAMALYTICS_API_KEY` | *(空)* | Scamalytics v3 API 密钥 |
| `SCAMALYTICS_API_BASE` | `https://api11.scamalytics.com/v3` | Scamalytics v3 API 基础 URL |
| `IP2LOCATION_DOWNLOAD_TOKEN` | *(空)* | `--update-db` 专用的免费下载 Token |

### 2. 下载离线情报数据库

```bash
python3 network_audit.py --update-db

# 若环境文件位于仓库外部：
NETWORK_AUDIT_ENV=/path/to/.env python3 network_audit.py --update-db
```

会下载 `IP2LOCATION-LITE-DB11.MMDB`、`IP2PROXY-LITE-PX10.MMDB`、`IP2LOCATION-LITE-ASN.MMDB`（需配置 `IP2LOCATION_DOWNLOAD_TOKEN`）与 `ipsum.txt` 至 `NETWORK_AUDIT_DATA_DIR`。

---

## 使用示例

### 攻击取证模式（默认）

```bash
# 默认回溯 72 小时，生成 JSON + HTML 至 ./reports/
python3 network_audit.py --hours 72

# 跳过 Scamalytics API（保留配额，仍使用本地 MMDB + IPsum）
NETWORK_AUDIT_ENV=/path/to/.env python3 network_audit.py --hours 24 --no-scamalytics

# 将 HTML 与 index.html 发布至独立目录（JSON 仍留在私有 --reports-dir）
python3 network_audit.py --hours 72 --html-out /path/to/public_html

# 通过 CLI 自定义各项路径
python3 network_audit.py \
  --env-file /path/to/.env \
  --data-dir ./data \
  --syslog-dir /var/log \
  --reports-dir ./reports \
  --hours 24
```

### 分组威胁审计模式

```bash
# 审计单个 iKuai 分组（带 --group 会自动切换为 group 模式）
python3 network_audit.py --group family --hours 72

# 依次审计 iKuai 全部分组
python3 network_audit.py --mode group --hours 72

# 分组模式跳过 Scamalytics API
NETWORK_AUDIT_ENV=/path/to/.env python3 network_audit.py --group family --hours 24 --no-scamalytics
```

### 由既有 JSON 重新生成 HTML

```bash
# 输出 HTML 到 JSON 同目录（不生成 index.html）
python3 network_audit_html.py --json reports/<report>.json

# 输出至指定目录并生成／更新 index.html
python3 network_audit_html.py --json reports/<report>.json --html-out /path/to/public_html
```

### 缓存与离线数据库维护

```bash
# 查看 MMDB / ipsum.txt / Scamalytics 缓存状态
python3 network_audit.py --cache-stats

# 清理 scamalytics_cache.json 中的过期条目
python3 network_audit.py --prune-cache

# 更新 MMDB 数据库与 ipsum.txt
python3 network_audit.py --update-db
```

---

## CLI 参数一览

### `network_audit.py`

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--mode {attack,group}` | `attack` | 审计模式（带 `--group` 时自动切换为 `group`） |
| `--group <名称>` | *(无)* | `group` 模式指定的 iKuai IP 分组；省略则审计全部分组 |
| `--hours <N>` | `72` | 回溯小时窗口 |
| `--env-file`, `--pihole-env <路径>` | `./.env` | `.env` 文件路径（保留 `--pihole-env` 兼容别名） |
| `--data-dir <路径>` | `./data` | 离线 MMDB、`ipsum.txt` 与缓存目录 |
| `--reports-dir <路径>` | `./reports` | 默认 JSON／HTML 输出目录 |
| `--syslog-dir <路径>` | `/var/log` | Syslog 根目录 |
| `--sync-cron <表达式>` | *(自动)* | 可选 5 字段 cron 表达式（rsync 同步缺口判别） |
| `--sync-grace-mins <N>` | `30` | 判定 `pending_sync` 与逾期缺口的宽限分钟数 |
| `--top-asn <N>` | `200` / `40` | ASN 查询上限（`attack` 默认 `200`、`group` 默认 `40`） |
| `--no-asn` | `false` | 跳过离线 MMDB GeoIP／ASN 查询 |
| `--no-ipsum` | `false` | 跳过 `stamparm/ipsum` 黑名单比对 |
| `--ipsum-min-level <N>` | `3` | 认定为高置信恶意 IP 的 IPsum 最低共识数 |
| `--no-scamalytics` | `false` | 跳过 Scamalytics v3 API 查询 |
| `--scamalytics-top <N>` | `20` | 每次运行通过 Scamalytics 查询的外部 IPv4 上限 |
| `--risk-ttl-days <N>` | `30` | Scamalytics 风险评分缓存有效天数 |
| `--ipsum-file <路径>` | `<data-dir>/ipsum.txt` | 覆盖本地 `ipsum.txt` 路径 |
| `--scam-cache <路径>` | `<data-dir>/scamalytics_cache.json` | 覆盖 Scamalytics 缓存路径 |
| `--no-cache` | `false` | 忽略 Scamalytics JSON 缓存读取 |
| `--update-db` | `false` | 下载／更新 MMDB 与 `ipsum.txt` 后退出 |
| `--cache-stats` | `false` | 输出离线数据库与缓存状态 JSON 后退出 |
| `--prune-cache` | `false` | 清理 `scamalytics_cache.json` 过期条目后退出 |
| `--json-out <文件\|目录>` | *(自动)* | 自定义 JSON 输出位置（多分组模式仅支持目录） |
| `--html-out <文件\|目录>` | *(无)* | 传递给 `network_audit_html.py` 的目标路径（同时更新 `index.html`） |
| `--no-html` | `false` | 生成 JSON 后跳过调用 `network_audit_html.py` |
| `--stdout-json` | `false` | 改为将 JSON 内容输出至 `stdout`（方便管道集成） |
| `--log-level <等级>` | `info` | `stdout` 与 `--logfile` 日志等级（`debug`、`info`、`notice`、`warning`、`error`、`crit`） |
| `--logfile <路径>` | *(无)* | 可选日志文件路径，支持 `{program}` 与 `{timestamp}`（例：`logs/{program}_{timestamp}.log`）；未指定不写文件 |

### `network_audit_html.py`

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--json <路径>` | *(必填)* | `network_audit.py` 生成的输入 JSON 文件 |
| `--html-out <文件\|目录>` | *(同目录)* | 可选 HTML 输出文件或目录（同时生成／更新 `index.html`） |
| `--log-level <等级>` | `info` | `stdout` 与 `--logfile` 日志等级 |
| `--logfile <路径>` | *(无)* | 可选日志文件路径，支持 `{program}` 与 `{timestamp}` |

### `ikuai_block.py`（可选 iKuai 自动封锁工具）

与只读的 `network_audit.py` 完全分离。读取攻击审计 JSON 报告（`threat_intel.recommended_blocklist.ips`），维护单一专用 iKuai ACL 丢包规则（`AthenaAutoBlock`，默认 `dir=forward`、`src_addr.custom`），支持 TTL 到期解封与累犯自动续期。

- **默认条件**：`ipsum >= 7` 且 `count >= 50`、`TTL = 72h`、新报告再次出现自动续期 `+72h`、默认**不排除** Shodan／Censys（`BLOCK_EXCLUDE_SCANNERS=false`）。
- **安全防护**：默认均为**预览模式**（需加 `--apply` 才写入）；JSON 文件名须含合法 `YYYYMMDD_HHMMSS` 时间戳且**严格新于**上次已同步记录（防止同一份或旧报告重复续期）；强制排除非公网 IP、我方 WAN IP、常见公开 DNS 与 `BLOCK_ALLOWLIST`；封锁列表为空时自动停用 ACL 并清空 `src_addr.custom`。
- **全局参数**（置于子命令前）：`--env-file <路径>`、`--log-level <等级>`、`--logfile <路径>`（支持 `{program}` 与 `{timestamp}`）。
- **可选环境变量**（详见 `.env.example`）：`BLOCK_ACL_NAME`、`BLOCK_ACL_DIR`、`BLOCK_ACL_IN_IFACE`、`BLOCK_ACL_PRIO`、`BLOCK_MIN_IPSUM`、`BLOCK_MIN_COUNT`、`BLOCK_TTL_HOURS`、`BLOCK_EXTEND_ON_HIT`、`BLOCK_EXCLUDE_SCANNERS`、`BLOCK_ALLOWLIST`、`BLOCK_ALLOWLIST_FILE`、`BLOCK_MAX_ADD`、`BLOCK_MAX_TOTAL`、`BLOCK_STATE_FILE`。

```bash
# 预览（不修改路由器，同步写入日志文件）
python3 ikuai_block.py --env-file /path/to/.env --logfile logs/{program}_{timestamp}.log sync

# 实际写入 iKuai
python3 ikuai_block.py --env-file /path/to/.env sync --apply

# 查询当前封锁列表、开始／预计解封时间、剩余时间与同步状态
python3 ikuai_block.py --env-file /path/to/.env status

# 仅解除到期 IP（适合每小时 cron 调度）
python3 ikuai_block.py --env-file /path/to/.env expire --apply

# 手动解封（单个 IP 或全部清空）
python3 ikuai_block.py --env-file /path/to/.env unblock 198.51.100.10 --apply
python3 ikuai_block.py --env-file /path/to/.env unblock --all --apply
```

---

## 隐私与输出规则

- 直接运行 CLI 时，默认**仅在 `stdout` 打印输出文件路径**（除非指定 `--stdout-json`），诊断日志均输出至 `stderr`。
- 绝不将内网 IP、我方 WAN IP 或日志内容发送至外部 API。
- 请务必将 `.env`、`data/`、`*.MMDB`、`ipsum.txt`、`scamalytics_cache.json` 与 `reports/` 排除在版本控制之外。

---

## 第三方数据授权与归属声明

本仓库**不**重新分发任何第三方情报数据库。请自行下载并遵守各来源许可协议：

- **IP2Location LITE 与 IP2Proxy LITE**：需前往 <https://lite.ip2location.com/> 免费注册获取下载 Token，禁止再分发 `.MMDB` 文件。
  本产品可使用来自 <https://lite.ip2location.com/> 的 IP2Location LITE 数据。
- **IPsum**：每日更新的恶意 IP 共识清单，来源为 <https://github.com/stamparm/ipsum>。
- **内置查询表参考来源**：
  - ISO-3166-1 alpha-2（繁体中文）：Wikipedia
  - TWNIC IPv4 / ASN 分配清单：<https://rms.twnic.tw/help_ipv4_assign.php> 与 <https://rms.twnic.tw/help_asn_assign.php>
