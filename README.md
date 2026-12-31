# 代理节点聚合器

定时抓取多个公开 GitHub 订阅源，统一解析、去重、统计，并生成可搜索的可视化报告。基于 GitHub Actions 自动运行，零第三方依赖。当前以 mihomo + xray 双内核 HTTP 真连接测速，另保留 TCPing 与下载速度测速作为可切换模式。

> **测速开关（当前：HTTP 真连接延迟测速开、下载测速关）**：`sources.json` 顶层 `enable_latency` / `enable_speedtest` 控制两项测速，`latency_mode` 选择延迟口径（当前 `http`，可选 `tcping`）。当前 `enable_latency=true`、`latency_mode=http`、`enable_speedtest=false`：经 mihomo + xray 双内核访问 `https://www.google.com/generate_204` 实测延迟，`nodes.txt` 与 `nodes_v2rayn.txt` **仅保留真连接可连通节点**（剔除超时/不可达节点）；下载速度测速停用，`nodes.json` 不含 `speed` 字段，`stats.json` 的 `speedtest` 段标记 `disabled: true`，报告标注「已停用」。将 `latency_mode` 改为 `tcping` 可切换为直连 TCP 握手测速（速度快，但纯 UDP 节点不可达）；将 `enable_speedtest` 改回 `true` 可恢复速度测速；将 `enable_latency` 改为 `false` 则回到全量输出。

## 工作原理

```
sources.json 配置的多个源
        │
        ▼
逐个下载（每次运行全部重新抓取，不读任何订阅缓存；GitHub 文件经 gh-proxy.com 代理；失败自动切 mirror / curl 回退）
        │
        ▼
格式自动识别（明文 / base64 / clash YAML / JSON / sing-box JSON）→ 协议解析
vmess / vless / trojan / ss / ssr / hysteria2(hy2) / anytls / https
/ hysteria(v1) / socks / socks5 / tuic / wireguard（sing-box）
        │
        ▼
全局去重（协议+地址+端口）
        │
        ▼
合并上一轮延迟测试成功的节点（keep_prev_successful=true，本轮优先、上轮独有带入）
        │
        ▼
延迟测速（mihomo + xray 双内核，对本轮+上轮合并集合统一复测）：
  · xhttp/kcp/xdrive 传输及 sing-box 中 xray 可承载的节点 → Xray 内核
  · 其余协议（含 hysteria2/tuic/wireguard/hysteria 等 UDP 协议）→ mihomo 内核
  · 并发访问 https://www.google.com/generate_204（超时 3000ms）；latency_mode=tcping 可切为直连 TCP 握手
        │
        ▼
下载速度测速：对延迟可连通节点，经 mihomo 下载 512KB 分段实测速率（KB/s）
        │
        ▼
统计 → 输出（enable_latency=true 时 nodes.txt 仅含延迟可连通节点，false 时输出全部去重节点；报告标注需 Xray 核心的节点；其余产物保留全量）
```

## 输出文件（output/）

| 文件 | 说明 |
|---|---|
| `nodes.txt` | 通用标准格式，可直接导入 v2rayNG / NekoBox / Clash / sing-box 等客户端；`enable_latency=true` 时仅含延迟可连通节点（`delay` 非空），`false` 时输出全部有 URI 的去重节点；无 URI 链接的记录（Clash YAML / sing-box 来源）不写入，避免出现空行 |
| `nodes_v2rayn.txt` | **V2RayN 专用订阅**：内容与 `nodes.txt` 相同，但两类节点改写为 V2RayN 内部链接（`v2rayn://`，携带 `CoreType`）：① `xhttp/kcp/xdrive/splithttp` 预设 Xray；② 命中 V2RayN 8.0.6 不安全检查的节点（VLESS/Trojan + 公网 + 无 TLS/REALITY/加密）预设 sing_box，避免「运行 Core 失败」。导入后节点配置项的「核心」直接显示对应内核。V2RayN 支持该格式与普通链接混合导入；其他客户端请继续用 `nodes.txt` |
| `nodes.json` | 完整结构化数据（含来源、地区、传输、安全层、`delay`、`speed` 等字段） |
| `nodes.csv` | 表格版（含“延迟(ms)”“速度(KB/s)”列），Excel 可直接打开 |
| `stats.json` | 每次抓取的统计、数据源健康状态与 `latency`、`speedtest` 测速汇总 |
| `sources_summary.md` | 订阅源汇总表：每个订阅的名称、状态、格式、节点数、本次实际使用的订阅源地址、备注/项目页（动态订阅附发现页） |
| `report.html` | 可视化报告：协议/地区/传输/TLS 图表 + 含延迟与速度列的可搜索筛选节点表 |

### V2RayN 专用订阅与核心预设

V2RayN 8.x 的节点配置项顶部有「核心」下拉框（可选 `Xray` / `sing_box`）。**标准分享链接（vmess://、vless:// 等）不携带核心字段，导入后该选项为空白**；只有 V2RayN 私有的 `v2rayn://` 内部链接能在 JSON 中通过 `CoreType` 预设核心（`ECoreType.Xray = 2`、`sing_box = 24`）。`v2raynlink.py` 把需预设核心的节点标准链接解析为 V2RayN `ProfileItem` 结构（`ConfigVersion=4`、指定 `CoreType`、完整的 `ProtoExtra` / `TransportExtra` 字段），再以 url-safe Base64 编码成 `v2rayn://{type}/{base64}`。依据 V2RayN 8.0.6 源码（`InnerFmt.cs` / `ConfigDbHandler.cs`），其支持标准链接与内部链接**混合导入**。

预设核心分两类：

1. **预设 Xray（`CoreType=2`）**：`xhttp` / `kcp` / `xdrive`（含 `splithttp`，Xray 中以 xhttp 承载）传输，sing-box 不支持，必须走 Xray。
2. **预设 sing_box（`CoreType=24`）**：命中 V2RayN 8.0.6 `InsecureNodeChecker` 的节点。源码 `InsecureNodeChecker.cs` 规定：走 Xray 核心且为 VLESS/Trojan、连接公网地址、未启用 TLS/REALITY 且 VLESS 加密为 none/空时，判定为不安全配置并拒绝启动（界面显示「运行 Core 失败」）。**该检查仅对 Xray 核心生效**，故此类节点（本订阅中多为 vless/ws、vless/httpupgrade）改用 sing_box 核心即可正常启动，且 sing-box 支持其协议与传输。

- **`nodes_v2rayn.txt`**：V2RayN 用户使用。上述两类节点为内部链接、导入即显示对应核心；其余节点保持标准链接。
- **`nodes.txt`**：保持通用标准格式，v2rayNG / NekoBox / Clash / sing-box 等其他客户端继续使用（它们会跳过不支持的 `v2rayn://` 链接，故两者不可互换）。

两者行数一一对应（`enable_latency=true` 时仅含延迟可连通节点，`false` 时为全部去重节点）；报告 `report.html` 的「兼容性」列对需 Xray 核心的节点作了标注。

### 解析容错（vmess 尾部粘连修复）

部分公开订阅会把下一行的协议前缀粘在 vmess base64 末尾（如 `...In0=vless`、`...In0=ss`），这类链接在 v2rayN 等客户端导入时会因 Base64 解码失败被静默跳过。`fetch.py` 的 `_b64json_clean()` 会对解码失败的 vmess 链接从尾部逐字符回退重试，并用 `json.JSONDecoder.raw_decode()` 只取其中第一个完整 JSON 对象，再重新编码为标准 Base64 作为该节点的 `link` 输出（`nodes.txt` / `nodes.json` / `nodes.csv` 均为修复后的链接；本就规范的链接不做改动）。

### 延迟字段（delay）

- 含义（当前 `latency_mode=http`）：经 mihomo(Clash.Meta) 或 Xray 内核访问 `https://www.google.com/generate_204` 的端到端实测延迟，单位毫秒（整数）。xhttp/kcp/xdrive 传输及 sing-box 中 xray 可承载的节点由 Xray 内核测速，其余由 mihomo 内核测速；UDP/QUIC 协议（hysteria2、tuic、wireguard、hysteria）也经 mihomo 的 UDP 出口发起真实 HTTP 请求，不依赖 TCP 握手。
- `nodes.json`：`delay` 为整数毫秒；超时、连接被拒或无法转换为测速配置的节点为 `null`。
- `nodes.csv`：“延迟(ms)”列，超时/不可测为空白；订阅 `nodes.txt` / `nodes_v2rayn.txt` 仅输出 `delay` 非空的节点。
- `stats.json` 的 `latency` 汇总字段：`url`、`timeout_ms`、`concurrency`、`total`、`tested`、`ok`、`failed`、`skipped`、`ok_rate`、`min_ms`、`median_ms`、`avg_ms`、`p90_ms`、`max_ms`、`elapsed_s`，以及 `engines.mihomo` / `engines.xray` 分内核统计、`carry_over` 与 `testing.latency_mode`。
- mihomo 部分由 `latency.py` 完成：把所有节点一次性写入 mihomo 的 `proxies` 配置，启动本地内核（随机控制端口，仅监听 127.0.0.1），通过 REST API `/proxies/{name}/delay` 并发（256）测速；配置校验（`mihomo -t`）若报个别 proxy 非法，会自动按索引剔除后重试。
- Xray 部分由 `xray.py` 完成：把节点转成 Xray outbound（支持 xhttp/kcp/xdrive 传输及 sing-box 的 vmess/vless/ss/trojan），为每个节点分配一个本地 socks5 入站端口并按 routing 绑定到对应出站，用本地 socks5 客户端并发访问 `generate_204` 测延迟。Xray 内核固定 v25.10.15（同时支持 xhttp 与 `allowInsecure`），经 gh-proxy.com 下载并缓存到 `.xray/`。
- **REALITY 的 uTLS 指纹**：Xray 要求 `security=reality` 的 outbound 必须带 `realitySettings.fingerprint`，否则内核启动即 `FATAL: uTLS is required by reality client`（该 FATAL 报 `outbound[0]` 数组下标，会让整批 Xray 测速失败）。`xray.py` 的 `_ensure_reality_utls()` 对缺 `fp` 或 `fp` 非法的 REALITY 节点统一兜底为 `chrome`（`v2raynlink.py` 的 `build_profile()` 同步兜底，避免 V2RayN 导入后同样启动失败）。坏节点剔除逻辑同时支持按 `outbound[N]` 下标定位。
- **UDP 协议 URI 解析器**：`latency.py` 的 `PARSERS` 已支持 `tuic` / `wireguard` / `hysteria`(v1) 链接转 mihomo 配置，覆盖 `congestion-control`、`udp-relay-mode`、`reserved`、`preshared-key`、`auth-str`、`up`/`down` 等字段。wireguard 链接缺少服务端 `publickey` 时无法构造可用配置，会被跳过；Clash YAML 源的节点会把原始映射存于 `_yaml_proxy`，sing-box 源存于 `_singbox`（xray 可承载）或转成 `_yaml_proxy`（hysteria2/tuic/wireguard 交 mihomo）；写出 `nodes.json` 前剔除所有下划线开头的内部字段。

#### 可切换模式：`latency_mode=tcping`（直连 TCP 握手）

将 `sources.json` 顶层 `latency_mode` 设为 `tcping` 即切换为 `tcping.py` 的直连 TCP 握手测速：对节点 `address:port` 发起三次握手并记录建连耗时（毫秒），IPv4 优先、域名解析进程内缓存、并发 512、超时 3000ms。不启动代理内核，速度更快，但只验证 TCP 端口可达性，不验证代理协议握手、认证或 HTTP 可用性；纯 UDP 监听节点会被判为不可达。该模式下 `latency` 段含 `method="tcping"` 与握手耗时分布，`tcping_timeout_ms` / `tcping_concurrency` 控制超时与并发，且下载测速关闭时不会下载内核。

### 上轮成功节点保留与合并复测（`keep_prev_successful`）

- 每轮全量重抓后，会把**本轮去重节点**与**上一轮延迟测试成功的节点**按同一 `dedup_key`（默认 `(protocol, address, port)`）合并，本轮优先；上轮独有的节点带入后与本轮节点**一起按当前 `latency_mode` 重新测速**（当前 `http`），不是沿用旧延迟值。
- 复测成功（本轮 `delay` 有效）的上轮节点并入 `nodes.json` / `nodes.csv` / `report.html` 与订阅 `nodes.txt` / `nodes_v2rayn.txt`；复测失败的上轮节点剔除，不写入任何产物。这样源站临时下线或偶发波动不会立即误删稳定节点，且带出的节点始终经过本轮实测验证。
- 上轮成功节点快照保存在 `output/.prev_ok.json`（含 `_yaml_proxy` 等内部字段，使 Clash YAML 来源节点也能在下轮复测；该文件不计入内容指纹 `DATA_FILES`）。快照缺失时兼容回退到 `output/nodes.json` 中 `delay` 有效且带 URI 链接的记录。
- 开关：`sources.json` 顶层 `keep_prev_successful`（默认 `true`），可用环境变量 `KEEP_PREV_SUCCESSFUL=0` 关闭；关闭后行为与旧版一致（仅测本轮节点）。`stats.json` 的 `latency.carry_over` 记录 `previous_ok` / `carried_into_test` / `carried_ok` / `carried_failed` / `saved_ok`。

### 下载速度字段（speed）

> **当前状态：下载速度测速已停用**（与顶层 `enable_speedtest=false` 一致；`stats.json` 的 `speedtest` 段标记 `disabled: true`）。恢复启用后 `fetch.py` 主流程调用 `speedtest.measure_speed`，仅对延迟可连通节点测速，`stats.json` 的 `speedtest` 段含 `eligible`/`tested`/`ok`/失败统计与速度分布。

- 含义：仅对延迟可连通（`delay` 非空）的节点，经 mihomo 内核从 `https://cachefly.cachefly.net/50mb.test` 下载 512KB 分段（HTTP Range `0-524287`）测得的下载速率，单位 KB/s（整数）。
- 口径：`下载字节数 / (总耗时 - 首字节时间)`，排除建连、TLS 握手与首字节等待；curl `-r` 限定 512KB、`--max-filesize 4MB` 防止服务端忽略 Range 时下载整个大文件。
- 成功条件：HTTP 200/206 且收到了数据；若 10 秒内未下完 512KB（curl `--max-time 10` 超时），只要有至少 0.5 秒的稳定传输，就按已传输字节计算速度（记为“部分下载”，仍算成功）；连接失败/无数据/非 200/206 则为 `null`。
- `nodes.json`：`speed` 为整数 KB/s；未进入速度测速（延迟未通过）或测速失败为 `null`。
- `nodes.csv`：“速度(KB/s)”列，未测/失败为空白。
- `stats.json` 的 `speedtest` 汇总字段：`url`、`range_bytes`、`timeout_s`、`concurrency`、`total`、`eligible`（延迟可连通、进入速度测速的节点数）、`tested`（成功转换为测速配置的数量）、`ok`、`failed`、`skipped`、`ok_rate`（%）、`min_kbps`、`median_kbps`、`avg_kbps`、`p90_kbps`、`max_kbps`；失败时含 `error` 字段。
- 测速由 `speedtest.py` 完成：每批（默认 512 个节点）单独启动一次 mihomo，为每个节点建立一个监听 `127.0.0.1:<随机端口>` 的 mixed listener 并绑定其 proxy（`listeners[].proxy`），再用 curl 经 `-x http://127.0.0.1:<端口>` 下载分段；每批结束即关闭内核并清理临时目录，避免同时开上万个端口。默认并发 32、单节点超时 10s。批次启动失败会自动重试一次（重新分配端口）。

## 本地运行

需要 Python 3.8+ 与 `curl`，无需安装任何第三方库：

```bash
python fetch.py
```

产物写入 `output/` 目录。当前 HTTP 真连接延迟测速需要 mihomo 与 xray 两个内核，脚本会经 `gh-proxy.com` 下载并缓存对应平台的官方发布并校验 SHA256（mihomo → `.mihomo/`、xray → `.xray/`）；切换到 `latency_mode=tcping` 且下载测速关闭时不需要内核。也可指定本地已有内核跳过下载：

```bash
# Windows 示例：使用本机 v2rayN 自带的内核
set MIHOMO_BIN=D:\path\to\mihomo.exe
set XRAY_BIN=D:\path\to\xray.exe
python fetch.py
```

可调整的环境变量：
- `MIHOMO_BIN` / `XRAY_BIN`：指定现成的可执行文件（最高优先级）；
- `MIHOMO_VERSION`：mihomo 版本（默认查询最新 release，workflow 中固定为 `1.19.35`）；
- `XRAY_VERSION`：xray 版本（默认 `25.10.15`，兼顾 xhttp/kcp 支持与 `allowInsecure`；v26+ 移除了 `allowInsecure`，不建议使用）；
- `latency.py` 可单独运行抽样验证：`python latency.py [节点数上限]`（读取 `output/nodes.json` 的前 N 条并打印测速汇总）；
- `speedtest.py` 可单独运行抽样验证：`python speedtest.py [节点数上限] [每节点字节数] [超时秒]`（优先取 `delay` 非空的节点测下载速度并打印汇总）。

说明：延迟测速结果取决于运行环境的网络（GitHub Actions 的 ubuntu runner 位于境外数据中心，与国内家庭网络的可达性/延迟可能存在差异）。

## 数据源

`sources.json` 中的源由两部分组成：
- 初始的公开 GitHub 配置仓库；
- 从本机 v2rayN 订阅列表（`guiNDB.db` 的 `SubItem` 表）提取并通过连通性验证的订阅源。

每个源都带 `note` 字段，记录其对应的 GitHub 项目页面网址。添加时已剔除连接失败的源。**注意**：若订阅链接含私人 key/token，加入公开仓库意味着该链接会被公开，请自行评估风险。部分订阅可能含时效性参数，失效后从配置中移除即可。

### 下载通道（gh-proxy.com）

GitHub 文件统一通过 `gh-proxy.com` 代理下载：
- 主地址：`https://gh-proxy.com/https://raw.githubusercontent.com/<owner>/<repo>/<ref>/<path>`
- 镜像 `mirror`：`https://gh-proxy.com/https://github.com/<owner>/<repo>/raw/<ref>/<path>`
- `github_latest` 处理器调用 GitHub API 与下载文件时同样经 `via_gh_proxy()` 走该通道（contents API 失败回退 git trees API，均经 gh-proxy.com）。

### TLS 证书校验与内核完整性

- 订阅抓取与内核下载**默认严格校验证书链与主机名**（urllib 使用 `ssl.create_default_context()`，curl 去掉 `-k`；Windows 仅追加 `--ssl-no-revoke` 以规避本机无 CA 吊销列表，仍校验证书链）。
- 仅在源站证书确已失效且人工确认时，可通过 `sources.json` 单源 `"insecure_tls": true` 或环境变量 `TLS_INSECURE_HOSTS="host1,host2"` 对该源放宽；该例外不作用于内核下载。
- mihomo / Xray 官方发布解压后的二进制与 `kernel_sha256.json` 中固定的 SHA256 比对（亦可用 `MIHOMO_SHA256` / `XRAY_SHA256` 覆盖），不匹配即拒绝写入缓存与执行；未收录的平台/版本仍受严格 TLS 与文件魔数校验保护。

两个保留的例外（无法走 gh-proxy.com）：
- `735754647`：订阅由 GitHub Actions 构建后发布在 GitHub Pages（`https://735754647.github.io/Free-Nodes/v2ray.txt`，内容不在仓库分支中），gh-proxy.com 不支持 `github.io` 域名（返回 404），保持直连；
- `Jsnzkpg`：仓库里的 `Jsnzkpg` 文件本身是加密十六进制串，raw 通道（含 gh-proxy.com 代理）返回的均为密文，仅 jsDelivr 缓存返回明文 clash YAML，保持 jsDelivr 地址（16 个节点）。

### 每次运行重新抓取（防缓存）

程序本身不对订阅内容做任何本地持久化缓存：`fetch.py` 每次运行都会重新发起 HTTP 请求，逐个源抓取（不落盘缓存、不跳过未变化的源）。仅在同一轮运行内，多个源解析到相同下游 URL 时会通过 `SharedUrlCache` 共享一次成功正文（不跨运行、不跳过回源，避免重复下载同一批地址）。为避开中间 CDN / 反向代理的旧副本，所有订阅抓取请求（含发现页、`mirror`、`fallback`、`handler` 内部请求）都统一：

- 在 URL 上附加每次请求唯一的 `_ts=<毫秒时间戳+pid>` 查询参数（`bust_cache()`），保留原有 query（如 `sub.proxygo.org/v2ray.php?key=...` 变为 `...?key=...&_ts=...`）；gh-proxy.com 包装地址的 `_ts` 位于最外层 query，缓存键随每次运行变化；
- 通过 `download(..., fresh=True)` 发送 `Cache-Control: no-cache, no-store, max-age=0` 与 `Pragma: no-cache` 请求头（urllib 与 curl 回退一致；`r.jina.ai` 回退沿用已加 `_ts` 的地址）。

说明与边界：
- gh-proxy.com 为 Cloudflare + Fastly 的 60 秒短缓存，`_ts` 变化后实测 `CF-Cache-Status: MISS`、内层回源；
- `stymei`（`max-age=900`）、`735754647`（GitHub Pages）、动态站点的发现页均随 `_ts` 变化绕开缓存；
- `Jsnzkpg` 的 jsDelivr 地址响应头为 `Cache-Control: immutable, max-age=31536000` 且 jsDelivr 不按 query 区分缓存（实测带 `_ts` 仍返回同一边缘副本，`Age` 较大），每次运行仍会真实请求 jsDelivr，但内容刷新取决于 jsDelivr 自身的分支缓存周期，不受本程序控制；
- 仅 `.mihomo/`（测速内核二进制）由 `actions/cache` 缓存，与订阅内容无关。

部分源站的原始订阅地址在某些网络环境下 SSL 握手失败，但其节点内容实际托管在关联 GitHub 仓库中，因此改由 GitHub raw / CDN 抓取（本地 Windows 环境受限，由云端 Actions 完成）：
- `Jsnzkpg`：抓取仓库 `Jsnzkpg/Jsnzkpg` 的 `Jsnzkpg` 文件（clash YAML，注意默认分支名即 `Jsnzkpg`）。由于 raw 通道返回的是加密串、仅 jsDelivr 通道为明文，故直接使用 jsDelivr 地址，得 16 个 vless 节点；
- `Jsnzkpg-stymei`：同一项目的源站 `https://stymei.445569.xyz/`，base64 订阅，得 237 个节点（含 15 个 anytls、12 条带 `sni` 或用户名的 `https://` 链接）。与 `Jsnzkpg` 的 16 个节点零重复，故两源并存；
- `xrayfree`：源站 `www.xrayvip.com/free.txt` 在本地 SSL 失败，云端可直连，返回 base64 订阅；
- `openrunner d`：`https://free.datiya.com/` 每日发布订阅。归档页与文章页均只给相对路径，故配置两跳动态发现，从 `/post/` 归档页找到最新文章，再从文章页提取当日 `.../uploads/YYYYMMDD-clash.yaml`。项目页见 `note`：`https://github.com/OpenRunner/clash-freenode`。

以下源同样经 GitHub / 动态发现方式接入（本地以代理验证通过，云端 Actions 已核验 5 个成功，`crashgfw-v2raya.net-d` 因订阅主机 `ndxy.fn0821.xyz` 双栈（含 AAAA）在无 IPv6 出口的 runner 上不可达，已加 IPv4 强制 + `reader_fallback` 读代理回退）：
- `crashgfw-v2raya.net-d`：`v2raya.net` 文章页 `/free-nodes/free-v2ray-node-subscriptions.html` 的订阅列表由前端脚本请求 JSON 接口 `/free-node-store/free-subscriptions.json` 渲染，页面 HTML 源码里并没有订阅地址（且读代理回退得到的 Markdown 也不含该脚本与列表）。因此 `resolve_from` 直接指向该 JSON 接口，用 `resolve_pattern` 匹配其中当日全部 17 条 `ndxy.fn0821.xyz/nodes/<hash>` 订阅地址，并配合 `resolve_all: true` 逐条抓取、合并。这 17 份订阅内容为同一批 43 个节点（仅顺序/密码字段不同），全局去重后仍为 43 个节点，但 `stats.json` 的 `used_url` 与 `sources_summary.md` 会完整列出全部 17 个订阅源地址；
- `clash-meta d`、`clashnode-d`：仓库 `README.md` 列出当日 `uploads/YYYY/MM/0..4-YYYYMMDD.txt` 共 5 个订阅文件，使用 `resolve_pattern` + `resolve_all: true` 抓取全部文件并合并（两仓库内容相同）；
- `junjun266`：从仓库 `README.md`（经 gh-proxy.com）提取最新 `sub.proxygo.org/v2ray.php?key=...` 订阅地址，`mirror` 设为 README 原文中的节点列表页做兜底；
- `crossxx-labs d`：`freeclash.top/ui/free_clash` 有算术验证码（Cookie challenge）且订阅链接按日期轮换，由专用处理器 `handler: freeclash` 自动答题、取 `/ui/api/clash_subscriptions` 的三个订阅（Hysteria2 / V2Ray / SSR）并合并；
- `ZYFXS`：仓库 `ZYFXS/ZYFXS001` 根目录平铺 11V~17V 等文件，由 `handler: github_latest` 通过 GitHub contents API（经 gh-proxy.com，失败时回退 git trees API）选出编号最大的 `V` 文件（当前 `18V---youtube@ZYFXS`）抓取；
- `youneed.win`：每日在 `/category/nodeshare` 发布节点文章，正文受 4 位数字图形验证码保护（黑色数字 + 彩色干扰线），由 `handler: youneed_captcha`（`youneed.py`）自动发现最近文章、带 Cookie 会话强制回源、多阈值去彩线预处理 + `tesseract` / `ddddocr` 双引擎识别候选码，再调用 `admin-ajax.php` 的 `verify_captcha` 取回正文并 `html.unescape` 还原被转义的 `=` 后解析节点。仅在启用该 handler 时由 workflow 安装 `tesseract-ocr` 与 `ddddocr`。
- `freenode.openrunner.net`：`OpenRunner/clash-freenode` 的新版站点，`/tag/v2ray/` 每日文章指向 `free.datiya.com/uploads/YYYYMMDD-clash.yaml`（与 `openrunner d` 同源）；由 `handler: freenode_tag`（`freenode_tag.py`）按日期倒序发现最近 `max_posts` 篇（默认 3）文章并合并对应多日 YAML，补齐当日之外的历史节点，忽略文章中拼写错误的 `free.datiy.com` 链接。

### 同一项目的多个订阅文件（extra_urls）

不少项目同时发布多个订阅文件（全量/分类、不同协议、不同格式），且各文件的节点集并不完全重合。对这类源在 `sources.json` 中用 `extra_urls` 列出其余文件，主流程把主 `url` 与所有 `extra_urls` 逐个重新抓取后合并，再进入全局去重；单个地址失败只告警，不影响其余地址：

| 源 | 主订阅 | 追加订阅 | 说明 |
|---|---|---|---|
| `kooker` | `base64.txt` | `kooker.jp.txt`、`byxiaoxi.txt`、`all.yaml` | 仓库同时发布全量 Clash 配置与两个分发订阅 |
| `shaoyouvip` | `base64.txt` | `all.yaml` | YAML 中含 base64 订阅未覆盖的协议节点 |
| `zhuhaiuk` | `nodes.txt` | `clash_config.yaml` | README 明示的两个订阅地址 |
| `ts-sf` | `v2` | `addition/v2_1` … `v2_8` | 主文件 + 8 个分片，README 只列主文件 |
| `dongchengjie` | `subs/merged/tested_within.yaml`（原为 `tested_within_hysteria2.yaml`） | — | 改用合并总集，覆盖按协议拆分的所有文件 |
| `735754647` | `v2ray.txt` | `clash.yaml` | 项目页列出三份订阅；`v2ray.txt` 与 `v2ray-raw.txt` 内容相同，`clash.yaml` 另含 Hysteria2/TUIC 等节点 |
| `Barabama` | `nodes/merged.txt` | `nodes/merged.yaml` | 同批发布，YAML 版含 http/socks5 等额外节点 |
| `lemonnova` | `sub/v2rayn.b64` | `sub/nodes.yaml` | README 列出多个订阅，`nodes.yaml` 是完整实测清单 |
| `cbusifabcap` | `Z.txt` | `sub/mihomo.yml` | README 列出多个客户端订阅 |
| `ermaozi` / `ermaozi01` | `subscribe/v2ray.txt` | `subscribe/clash.yml` | YAML 版含 v2ray 订阅未收录的节点 |
| `peasoft` / `chengaopan` | `list.txt` | `list.meta.yml` | README 列出的 Clash Meta 订阅 |
| `awesome-vpn` | `all` | `clash.yaml` | README 列出的 Clash 订阅 |
| `Au1rxx` | `output/v2ray-base64.txt` | `output/clash.yaml`、`output/all-verified/v2ray-base64-0001..0011.txt`、`output/singbox.json` | 主订阅是全量已验证库的 top 子集；11 个分片合计 4,338 个唯一节点。`singbox.json` 经 `xray.py` 的 sing-box 解析器接入（1988 个 outbound + 15 个 wireguard endpoint），其中 vmess/vless/ss/trojan 走 xray 内核测速，hysteria2/tuic/wireguard 转 mihomo dict 测速 |
| `Leon406` | `sub/share/hysteria2` | `sub/share/vless`、`sub/share/a11` | README 项目生成内容列出的三份订阅，当前原配置只取 hysteria2 5 个节点 |

未纳入的候选：纯子集或同一批节点的不同格式（如 `ZYFXS` 的 `18C`、`xituimao` 的 `clash_all.yaml`、`v2raynnodes` 的 `nodes/*` 旧静态文件、`0xRadikal` / `ishalumi` / `DaBao-Lee` / `snakem982` 等的其它格式文件）、非节点文件（`ripaojiedian` 的 `dy.json` 等）。

### 非常规协议与换核心解析

此前解析器不识别的协议现已支持：`hysteria://`(v1)、`socks://`/`socks5://`、`tuic://`、`wireguard://`，以及 sing-box JSON 配置（`outbounds`/`endpoints`）。测速按内核能力分流：

- **Xray 内核**（v25.10.15）：xhttp / kcp / xdrive 传输（mihomo 对这些传输可连通率极低，如 xhttp 仅约 2%），以及 sing-box 的 vmess/vless/shadowsocks/trojan。
- **mihomo 内核**：hysteria(v1) / hysteria2 / tuic / wireguard / ssr 等 Xray 原生不支持的协议（sing-box 的这三类会转成 mihomo proxy dict）。Xray 原生仅支持 vmess/vless/trojan/shadowsocks/socks/http，已由本地内核实测确认。
- 无 URI 链接的来源（Clash YAML / sing-box）只进入 `nodes.json` / `nodes.csv` / 报告，**不写入 `nodes.txt`**（订阅文本仅收可导入的 URI）。

`Re0XIAOPA` 原 `url` 固定在 2026-12-14 的 gh-pages 提交（299 节点），现改为持续更新的 `gh-pages/api/nodes.json`（302 节点，较旧快照多 78 个新节点）；`main/public/api/nodes.json` 反而停留在 2026-09-11，未采用。

## 自定义数据源

编辑 `sources.json`，每个源字段：

- `name`：显示名称
- `url`：原始地址（优先尝试）
- `mirror`：镜像地址（url 失败时兜底，可选）
- `extra_urls`（可选，字符串数组）：同一项目的其它订阅文件地址，与主 `url` 逐个抓取后合并、全局去重；单个地址失败只告警
- `format`：`auto`（自动识别，推荐）、`raw`、`base64`、`yaml`、`json`
- `note`：该订阅对应的 GitHub 项目页面网址（备注用，不参与抓取）
- `resolve_from` + `resolve_pattern`（可选，单跳动态订阅）：先抓 `resolve_from` 发现页，用正则提取当前有效订阅链接再抓取。适用于订阅链接周期性失效的源（如 deezertidal/yfamilys：`https://yfamilys.com/subscribe` 每次给出新的动态链接）
- `resolve_from` + `resolve_patterns`（可选，多跳动态订阅）：按列表顺序逐跳抓取发现页并提取下一跳链接，最后一跳为实际订阅地址。支持相对路径（自动按当前页面补全域名），用于 `openrunner d` 这类"归档页 → 文章页 → 订阅文件"的站点
- `resolve_all`（可选，布尔值）：配合 `resolve_pattern` / `resolve_patterns` 使用，收集最后一跳的所有去重链接逐个抓取并合并（如 clash-meta 的 0..4 号每日订阅）
- `handler`（可选）：特殊抓取处理器。`freeclash` 处理算术验证 + 订阅 API；`github_latest` 按 `repo` / `branch` / `file_pattern` 选仓库中编号最大的文件；`youneed_captcha` 处理图形验证码识别 + 会话校验（需 `tesseract-ocr` 与 `ddddocr`）；`freenode_tag` 从标签页发现多日文章并合并对应 YAML
- `fallback`（可选）：`handler` 失败时直接下载的兜底地址
- `reader_fallback`（可选，布尔值）：直连（IPv4）与 curl 都失败时，再通过 `r.jina.ai` 读代理抓取一次；用于目标站点无 IPv6 出口或本网络不可达的源（如 `crashgfw-v2raya.net-d`）
- `repo` / `branch` / `file_pattern`（`github_latest` 专用）：仓库、分支、文件名正则（第一个捕获组为版本号）

`sources.json` 顶层还可配置：
- `enable_latency` / `enable_speedtest`：延迟与下载测速开关（当前 `enable_latency=true`、`enable_speedtest=false`）
- `latency_mode`：延迟测速口径，`http`（当前，mihomo + xray 双内核 `generate_204`）或 `tcping`（直连 TCP 握手）；`tcping_timeout_ms` / `tcping_concurrency` 控制 TCPing 超时与并发
- `keep_prev_successful`：是否把上一轮延迟成功的节点并入本轮一起复测（默认 `true`；亦可用 `KEEP_PREV_SUCCESSFUL=0` 临时关闭）
- `dedup_mode`：默认 `server`（协议+地址+端口去重，保留首次出现）；设为 `exact` 时把完整链接纳入去重键，可区分同主机同端口但凭证/传输不同的节点（会显著增加节点数，按需开启）。亦可用环境变量 `DEDUP_MODE=exact` 临时覆盖
- `SOURCE_WORKERS`：源级抓取并发数（默认 8）
- `fetch_timeout_s` / `fetch_retries`：单地址源的下载超时（默认 60s）与重试次数（默认 2），可在单个源条目用 `timeout` / `retries` 覆盖
- `multi_url_timeout_s` / `multi_url_retries` / `multi_url_concurrency`：多地址源（`resolve_all` 或 `extra_urls`）中每个地址的超时（默认 20s）、重试次数（默认 0）与并发数（默认 8）；curl 回退受 `--retry-max-time` 约束，不会超过设定超时。多地址按原始顺序汇总，保证去重确定

保存后即可生效。GitHub Actions 会在下次运行时使用新配置。

## 自动更新

`.github/workflows/update.yml` 配置：

- **定时**：每天 UTC 02:00 / 08:00 / 14:00 / 20:00（北京时间 10 / 16 / 22 / 04 点）自动运行
- **手动**：在仓库 Actions 页面点击 "Run workflow" 即可立即触发
- **路径触发**：`fetch.py`、`latency.py`、`speedtest.py`、`tcping.py`、`youneed.py`、`freenode_tag.py`、`sources.json`、workflow 自身变更推送时触发
- **测速内核缓存**：仅当 `enable_speedtest=true` 或（`enable_latency=true` 且 `latency_mode=http`）时才执行 `actions/cache`（`.mihomo/` 约 22MB、`.xray/` 约 20MB）；TCPing 模式下不下载/缓存内核，订阅内容每次运行全部重新抓取
- **抓取并发与重试**：源级并发 8（可用 `SOURCE_WORKERS` 覆盖），多地址源内部再并发 8（默认单地址 20s / 0 重试），两路均按 `sources.json` 原始顺序汇总结果以保证去重确定性；同轮内跨源共享相同下游 URL 的成功正文，避免重复抓取。对 SSL EOF / 5xx / 连接中断等瞬时错误按 1s、2s 退避重试（单地址源最多 2 次，curl 单次受 `--retry-max-time` 限时），证书校验失败不重试
- **超时**：job `timeout-minutes: 90`（抓取 + 内核下载 + 双内核全量真连接延迟测速；切到 `tcping` 模式时无需内核，速度更快）
- 每次运行自动提交 `output/` 下的结果到仓库（`enable_latency=true` 时 `nodes.txt` 仅含延迟可连通节点，否则输出全部去重节点；`stats.json` 的 `latency` 在 `http` 模式含 `engines.mihomo` / `engines.xray` 分内核汇总，TCPing 模式含 `method="tcping"` 与握手耗时分布）
- **内容指纹跳过空提交**：`fetch.data_fingerprint()` 对 `output/` 各产物计算忽略 `generated_at` 的 SHA256，与已提交的 `output/.data_hash` 对比；仅生成时间不同而不涉及真实数据变化时，还原 `output/` 并跳过提交，避免每轮产生约 43MB 的重复历史

如需修改频率，编辑 workflow 中的 `cron` 表达式。

## 免责声明

本项目仅对互联网上**公开可访问**的配置文件做技术性聚合与统计，不提供、不运营任何代理服务。抓取到的节点为第三方公开资源，其可用性、真实性与安全性未经本项目验证，可能存在隐私与法律风险。请使用合法合规的网络服务。
