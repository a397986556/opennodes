# 代理节点聚合器

定时抓取多个公开 GitHub 订阅源，统一解析、去重、统计，并生成可搜索的可视化报告。基于 GitHub Actions 自动运行，零第三方依赖。

## 工作原理

```
sources.json 配置的多个源
        │
        ▼
逐个下载（raw 失败自动切 CDN 镜像）
        │
        ▼
格式自动识别（明文 / base64 / clash YAML / JSON）→ 协议解析
vmess / vless / trojan / ss / ssr / hysteria2(hy2)
        │
        ▼
全局去重（协议+地址+端口）→ 统计 → 输出
```

## 输出文件（output/）

| 文件 | 说明 |
|---|---|
| `nodes.txt` | 去重后的节点链接，可直接导入 v2rayNG / NekoBox 等客户端 |
| `nodes.json` | 完整结构化数据（含来源、地区、传输、安全层等字段） |
| `nodes.csv` | 表格版，Excel 可直接打开 |
| `stats.json` | 每次抓取的统计与数据源健康状态 |
| `report.html` | 可视化报告：协议/地区/传输/TLS 图表 + 可搜索筛选的节点表 |

## 本地运行

需要 Python 3.8+，无需安装任何第三方库：

```bash
python fetch.py
```

产物写入 `output/` 目录。

## 数据源

`sources.json` 中的源由两部分组成：
- 初始的公开 GitHub 配置仓库；
- 从本机 v2rayN 订阅列表（`guiNDB.db` 的 `SubItem` 表）提取并通过连通性验证的订阅源（名称以 `local:` 开头）。

添加时已剔除连接失败的源。**注意**：若订阅链接含私人 key/token，加入公开仓库意味着该链接会被公开，请自行评估风险。部分订阅可能含时效性参数，失效后从配置中移除即可。

部分源站的原始订阅地址在某些网络环境下 SSL 握手失败，但其节点内容实际托管在关联 GitHub 仓库中，因此改由 GitHub raw / CDN 抓取（本地 Windows 环境受限，由云端 Actions 完成）：
- `local:Jsnzkpg`：源站 `stymei.445569.xyz` 失效，改抓仓库 `Jsnzkpg/Jsnzkpg` 的 `Jsnzkpg` 文件（clash YAML，注意默认分支名即 `Jsnzkpg`）。由于该地址 raw 通道返回的是加密串、仅 jsDelivr 通道为明文，故直接使用 jsDelivr 地址；
- `local:xrayfree`：源站 `www.xrayvip.com/free.txt` 在本地 SSL 失败，云端可直连，返回 base64 订阅。

## 自定义数据源

编辑 `sources.json`，每个源字段：

- `name`：显示名称
- `url`：原始地址（优先尝试）
- `mirror`：镜像地址（url 失败时兜底，可选）
- `format`：`auto`（自动识别，推荐）、`raw`、`base64`、`yaml`、`json`
- `resolve_from` + `resolve_pattern`（可选，动态订阅）：先抓 `resolve_from` 发现页，用正则提取当前有效订阅链接再抓取。适用于订阅链接周期性失效的源（如 deezertidal/yfamilys：`https://yfamilys.com/subscribe` 每次给出新的动态链接）

保存后即可生效。GitHub Actions 会在下次运行时使用新配置。

## 自动更新

`.github/workflows/update.yml` 配置：

- **定时**：每天 UTC 02:00 / 08:00 / 14:00 / 20:00（北京时间 10 / 16 / 22 / 04 点）自动运行
- **手动**：在仓库 Actions 页面点击 "Run workflow" 即可立即触发
- 每次运行自动提交 `output/` 下的结果到仓库

如需修改频率，编辑 workflow 中的 `cron` 表达式。

## 免责声明

本项目仅对互联网上**公开可访问**的配置文件做技术性聚合与统计，不提供、不运营任何代理服务。抓取到的节点为第三方公开资源，其可用性、真实性与安全性未经本项目验证，可能存在隐私与法律风险。请使用合法合规的网络服务。
