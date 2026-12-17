# 代理节点聚合器

定时抓取多个公开 GitHub 订阅源，统一解析、去重、统计、真实测速，并生成可搜索的可视化报告。基于 GitHub Actions 自动运行，零第三方依赖（测速使用 mihomo 内核，由脚本自动下载）。

## 工作原理

```
sources.json 配置的多个源
        │
        ▼
逐个下载（GitHub 文件经 gh-proxy.com 代理；失败自动切 mirror / curl 回退）
        │
        ▼
格式自动识别（明文 / base64 / clash YAML / JSON）→ 协议解析
vmess / vless / trojan / ss / ssr / hysteria2(hy2) / anytls / https
        │
        ▼
全局去重（协议+地址+端口）
        │
        ▼
延迟测速：mihomo 内核并发访问 https://www.google.com/generate_204（超时 3000ms）
        │
        ▼
统计 → 输出
```

## 输出文件（output/）

| 文件 | 说明 |
|---|---|
| `nodes.txt` | 去重后的节点链接，可直接导入 v2rayNG / NekoBox 等客户端 |
| `nodes.json` | 完整结构化数据（含来源、地区、传输、安全层、`delay` 等字段） |
| `nodes.csv` | 表格版（含“延迟(ms)”列），Excel 可直接打开 |
| `stats.json` | 每次抓取的统计、数据源健康状态与 `latency` 测速汇总 |
| `report.html` | 可视化报告：协议/地区/传输/TLS 图表 + 含延迟列的可搜索筛选节点表 |

### 延迟字段（delay）

- 含义：经 mihomo(Clash.Meta) 内核访问 `https://www.google.com/generate_204` 的实测延迟，单位毫秒（整数）。
- `nodes.json`：`delay` 为整数毫秒；无法连通（超时/握手失败）或无法转换为测速配置的节点为 `null`。
- `nodes.csv`：新增“延迟(ms)”列，超时/不可测为空白。
- `stats.json` 的 `latency` 汇总字段：`url`、`timeout_ms`、`concurrency`、`total`、`tested`（成功转换为测速配置的数量）、`ok`（可连通数量）、`failed`、`skipped`（无法转换/缺少必要信息，如不支持的 vless 后量子加密、非法密码、无主机信息的遗留链接）、`ok_rate`（%）、`min_ms`、`median_ms`、`avg_ms`、`p90_ms`、`max_ms`；下载或启动 mihomo 失败时含 `error` 字段，`delay` 全为 `null`。
- 测速由 `latency.py` 完成：把所有节点一次性写入 mihomo 的 `proxies` 配置，启动本地内核（随机控制端口，仅监听 127.0.0.1），通过 REST API `/proxies/{name}/delay` 并发（256）测速；配置校验（`mihomo -t`）若报个别 proxy 非法，会自动按索引剔除后重试。
- Clash YAML 源的节点会把原始 YAML 映射保存在内部字段 `_yaml_proxy` 中供测速转换，写出 `nodes.json` 前剔除所有下划线开头的内部字段。

## 本地运行

需要 Python 3.8+ 与 `curl`，无需安装任何第三方库：

```bash
python fetch.py
```

产物写入 `output/` 目录。测速需要 mihomo 内核，脚本会自动经 `gh-proxy.com` 下载对应平台的官方发布（Linux/macOS `.gz`、Windows `.zip`）到 `.mihomo/` 并缓存；也可以指定本地已有内核跳过下载：

```bash
# Windows 示例：使用本机 v2rayN 自带的 mihomo
set MIHOMO_BIN=D:\path\to\mihomo.exe
python fetch.py
```

可调整的环境变量：
- `MIHOMO_BIN`：指定现成的 mihomo 可执行文件（最高优先级）；
- `MIHOMO_VERSION`：指定版本（默认查询最新 release，workflow 中固定为 `1.19.35` 以命中缓存）；
- `latency.py` 可单独运行抽样验证：`python latency.py [节点数上限]`（读取 `output/nodes.json` 的前 N 条并打印测速汇总）。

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

两个保留的例外（无法走 gh-proxy.com）：
- `735754647`：订阅由 GitHub Actions 构建后发布在 GitHub Pages（`https://735754647.github.io/Free-Nodes/v2ray.txt`，内容不在仓库分支中），gh-proxy.com 不支持 `github.io` 域名（返回 404），保持直连；
- `Jsnzkpg`：仓库里的 `Jsnzkpg` 文件本身是加密十六进制串，raw 通道（含 gh-proxy.com 代理）返回的均为密文，仅 jsDelivr 缓存返回明文 clash YAML，保持 jsDelivr 地址（16 个节点）。

部分源站的原始订阅地址在某些网络环境下 SSL 握手失败，但其节点内容实际托管在关联 GitHub 仓库中，因此改由 GitHub raw / CDN 抓取（本地 Windows 环境受限，由云端 Actions 完成）：
- `Jsnzkpg`：抓取仓库 `Jsnzkpg/Jsnzkpg` 的 `Jsnzkpg` 文件（clash YAML，注意默认分支名即 `Jsnzkpg`）。由于 raw 通道返回的是加密串、仅 jsDelivr 通道为明文，故直接使用 jsDelivr 地址，得 16 个 vless 节点；
- `Jsnzkpg-stymei`：同一项目的源站 `https://stymei.445569.xyz/`，base64 订阅，得 237 个节点（含 15 个 anytls、12 条带 `sni` 或用户名的 `https://` 链接）。与 `Jsnzkpg` 的 16 个节点零重复，故两源并存；
- `xrayfree`：源站 `www.xrayvip.com/free.txt` 在本地 SSL 失败，云端可直连，返回 base64 订阅；
- `openrunner d`：`https://free.datiya.com/` 每日发布订阅。归档页与文章页均只给相对路径，故配置两跳动态发现，从 `/post/` 归档页找到最新文章，再从文章页提取当日 `.../uploads/YYYYMMDD-clash.yaml`。项目页见 `note`：`https://github.com/OpenRunner/clash-freenode`。

以下源同样经 GitHub / 动态发现方式接入（本地以代理验证通过，云端 Actions 已核验 5 个成功，`crashgfw-v2raya.net-d` 因订阅主机 `ndxy.fn0821.xyz` 双栈（含 AAAA）在无 IPv6 出口的 runner 上不可达，已加 IPv4 强制 + `reader_fallback` 读代理回退）：
- `crashgfw-v2raya.net-d`：`v2raya.net` 文章页内嵌 JSON 接口 `/free-node-store/free-subscriptions.json`，再从中取 `ndxy.fn0821.xyz/nodes/<hash>` 订阅，配置两跳 `resolve_patterns`。注意该源每次取到的是当日 17 条链接中的**第一条**（每条内容都是同一批 43 个节点，仅顺序/密码字段不同）；
- `clash-meta d`、`clashnode-d`：仓库 `README.md` 列出当日 `uploads/YYYY/MM/0..4-YYYYMMDD.txt` 共 5 个订阅文件，使用 `resolve_pattern` + `resolve_all: true` 抓取全部文件并合并（两仓库内容相同）；
- `junjun266`：从仓库 `README.md`（经 gh-proxy.com）提取最新 `sub.proxygo.org/v2ray.php?key=...` 订阅地址，`mirror` 设为 README 原文中的节点列表页做兜底；
- `crossxx-labs d`：`freeclash.top/ui/free_clash` 有算术验证码（Cookie challenge）且订阅链接按日期轮换，由专用处理器 `handler: freeclash` 自动答题、取 `/ui/api/clash_subscriptions` 的三个订阅（Hysteria2 / V2Ray / SSR）并合并；
- `ZYFXS`：仓库 `ZYFXS/ZYFXS001` 根目录平铺 11V~17V 等文件，由 `handler: github_latest` 通过 GitHub contents API（经 gh-proxy.com，失败时回退 git trees API）选出编号最大的 `17V` 文件抓取。

## 自定义数据源

编辑 `sources.json`，每个源字段：

- `name`：显示名称
- `url`：原始地址（优先尝试）
- `mirror`：镜像地址（url 失败时兜底，可选）
- `format`：`auto`（自动识别，推荐）、`raw`、`base64`、`yaml`、`json`
- `note`：该订阅对应的 GitHub 项目页面网址（备注用，不参与抓取）
- `resolve_from` + `resolve_pattern`（可选，单跳动态订阅）：先抓 `resolve_from` 发现页，用正则提取当前有效订阅链接再抓取。适用于订阅链接周期性失效的源（如 deezertidal/yfamilys：`https://yfamilys.com/subscribe` 每次给出新的动态链接）
- `resolve_from` + `resolve_patterns`（可选，多跳动态订阅）：按列表顺序逐跳抓取发现页并提取下一跳链接，最后一跳为实际订阅地址。支持相对路径（自动按当前页面补全域名），用于 `openrunner d` 这类"归档页 → 文章页 → 订阅文件"的站点
- `resolve_all`（可选，布尔值）：配合 `resolve_pattern` / `resolve_patterns` 使用，收集最后一跳的所有去重链接逐个抓取并合并（如 clash-meta 的 0..4 号每日订阅）
- `handler`（可选）：特殊抓取处理器。`freeclash` 处理算术验证 + 订阅 API；`github_latest` 按 `repo` / `branch` / `file_pattern` 选仓库中编号最大的文件
- `fallback`（可选）：`handler` 失败时直接下载的兜底地址
- `reader_fallback`（可选，布尔值）：直连（IPv4）与 curl 都失败时，再通过 `r.jina.ai` 读代理抓取一次；用于目标站点无 IPv6 出口或本网络不可达的源（如 `crashgfw-v2raya.net-d`）
- `repo` / `branch` / `file_pattern`（`github_latest` 专用）：仓库、分支、文件名正则（第一个捕获组为版本号）

保存后即可生效。GitHub Actions 会在下次运行时使用新配置。

## 自动更新

`.github/workflows/update.yml` 配置：

- **定时**：每天 UTC 02:00 / 08:00 / 14:00 / 20:00（北京时间 10 / 16 / 22 / 04 点）自动运行
- **手动**：在仓库 Actions 页面点击 "Run workflow" 即可立即触发
- **路径触发**：`fetch.py`、`latency.py`、`sources.json`、workflow 自身变更推送时触发
- **mihomo 缓存**：通过 `actions/cache` 缓存 `.mihomo/`，首次运行经 gh-proxy.com 下载约 22MB 的 mihomo v1.19.35 Linux 内核（curl 断点续传 + 重试），后续命中缓存直接复用
- **超时**：job `timeout-minutes: 40`（抓取 + 首次下载内核 + 全量测速）
- 每次运行自动提交 `output/` 下的结果到仓库（含测速延迟与 `stats.json` 的 `latency` 汇总）

如需修改频率，编辑 workflow 中的 `cron` 表达式。

## 免责声明

本项目仅对互联网上**公开可访问**的配置文件做技术性聚合与统计，不提供、不运营任何代理服务。抓取到的节点为第三方公开资源，其可用性、真实性与安全性未经本项目验证，可能存在隐私与法律风险。请使用合法合规的网络服务。
