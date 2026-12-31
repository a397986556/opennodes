#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
多源代理节点聚合器
==================
从 sources.json 配置的多个公开源抓取代理节点，统一解析、去重、统计，
输出 nodes.json / nodes.csv / report.html。

设计目标：
  - 零第三方依赖（仅 Python 标准库），便于 GitHub Actions 直接运行
  - 下载通道：GitHub 文件统一经 gh-proxy 代理（gh-proxy.com 主 / gh-proxy.org 备，均形如 https://gh-proxy.com/https://raw.githubusercontent.com/...）
  - 下载容错：url 失败自动切换 mirror，再回退 curl -4（必要时 r.jina.ai 读代理），gh-proxy 主域名失败自动切备用域名
  - 多格式：raw 明文订阅 / base64 整文件订阅
  - 多协议：vmess / vless / trojan / ss / ssr / hysteria2 / hy2 / anytls / https
  - 健壮解析：处理行尾粘连协议名等脏数据
"""

import base64
import csv
import hashlib
import http.cookiejar
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import ssl
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse, parse_qs, unquote, urljoin, quote, urlencode

import latency
import speedtest
import tcping
import xray
import v2raynlink

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCES_FILE = os.path.join(HERE, "sources.json")
OUT_DIR = os.path.join(HERE, "output")

UA = "Mozilla/5.0 (compatible; ProxyAggregator/1.0; +https://github.com)"

# GitHub 文件统一经 gh-proxy 代理下载（sources.json 中的 GitHub 类地址均已写成该形式）。
# 主域名 gh-proxy.com；主域名全部回退仍失败时，自动切换备用域名 gh-proxy.org 重试。
GH_PROXY = "https://gh-proxy.com/"
GH_PROXY_ALT = "https://gh-proxy.org/"
GH_PROXIES = (GH_PROXY, GH_PROXY_ALT)


def _switch_gh_proxy(url):
    """在 gh-proxy.com / gh-proxy.org 之间切换域名；非 gh-proxy 地址原样返回。"""
    if "gh-proxy.com/" in url:
        return url.replace("gh-proxy.com/", "gh-proxy.org/", 1)
    if "gh-proxy.org/" in url:
        return url.replace("gh-proxy.org/", "gh-proxy.com/", 1)
    return url


def via_gh_proxy(url):
    """把 GitHub 文件地址包装为 gh-proxy 代理地址；已包装或非 GitHub 地址原样返回。"""
    if not url or url.startswith(GH_PROXIES):
        return url
    if url.startswith(("https://raw.githubusercontent.com/",
                       "https://github.com/",
                       "https://api.github.com/")):
        return GH_PROXY + url
    return url


def _cache_buster():
    """每次请求唯一的缓存击破值（毫秒时间戳 + 进程号后三位）。"""
    return f"{int(time.time() * 1000)}{os.getpid() % 1000:03d}"


def bust_cache(url):
    """给抓取 URL 追加/替换每次请求唯一的 _ts 参数，迫使 CDN/反代缓存未命中并回源。
    保留原 URL 已有的 query 参数；gh-proxy.com 包装地址的 _ts 位于最外层 query，
    同样会使包装地址的缓存键变化并透传给内层地址。"""
    if not url:
        return url
    parsed = urlparse(url)
    params = [p for p in parsed.query.split("&") if p and not p.startswith("_ts=")]
    params.append("_ts=" + _cache_buster())
    return parsed._replace(query="&".join(params)).geturl()

# ---------------- TLS 策略 ----------------
# 默认严格校验证书链与主机名；仅对经人工确认证书不可验证的源站才放宽。
# 可通过环境变量 TLS_INSECURE_HOSTS="a.example.com,b.example.com" 临时追加，
# 或在 sources.json 单个源上设置 "insecure_tls": true（均不用于内核下载）。
TLS_INSECURE_HOSTS = frozenset(
    h.strip().lower() for h in os.environ.get("TLS_INSECURE_HOSTS", "").split(",") if h.strip()
)


def _tls_insecure(url, insecure_tls=False):
    """判断某个 URL 是否允许跳过证书校验（默认否，白名单/显式开关例外）。"""
    if insecure_tls:
        return True
    try:
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return False
    return host in TLS_INSECURE_HOSTS


def _ssl_context(insecure=False):
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _curl_tls_args(insecure):
    """curl 的 TLS 参数：默认严格校验；Windows Schannel 另加 --ssl-no-revoke
    以解决本机无 CA 吊销列表时的 CRYPT_E_REVOCATION_OFFLINE，但仍校验证书链。"""
    args = []
    if insecure:
        args.append("-k")
    elif os.name == "nt":
        args.append("--ssl-no-revoke")
    return args


# ---------------- 下载 ----------------

def _decode_bytes(data):
    """常见编码兜底。"""
    for enc in ("utf-8", "utf-8-sig", "latin-1"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


# 进程级强制 IPv4 DNS（线程安全）：无 IPv6 出口的机器上双栈域名解析到 AAAA 会报
# Errno 101 Network is unreachable。原实现在每次下载时临时替换 socket.getaddrinfo，
# 并发抓取下会互相覆盖/提前还原；改为一次性安装包装，并按线程局部开关决定是否放行 IPv6。
_ORIG_GETADDRINFO = socket.getaddrinfo
_IPV4_LOCAL = threading.local()


def _ipv4_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    if getattr(_IPV4_LOCAL, "allow_ipv6", False):
        return _ORIG_GETADDRINFO(host, port, family, type, proto, flags)
    return _ORIG_GETADDRINFO(host, port, socket.AF_INET, type, proto, flags)


socket.getaddrinfo = _ipv4_getaddrinfo


def _download_urllib_ipv4(url, timeout=40, insecure=False):
    """强制 IPv4 下载。请求同时声明 no-cache，禁止中间缓存直接回放旧副本；
    默认严格校验 TLS 证书。"""
    ctx = _ssl_context(insecure)
    req = urllib.request.Request(url, headers={
        "User-Agent": UA,
        "Cache-Control": "no-cache, no-store, max-age=0",
        "Pragma": "no-cache",
    })
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        return _decode_bytes(resp.read())


def _strip_reader_wrapper(text):
    """读代理（r.jina.ai）返回 "Title/URL Source/Markdown Content:" 前缀，
    仅取正文；若正文里 Markdown 对 _ 做了反斜杠转义则还原。"""
    marker = "Markdown Content:"
    if marker in text:
        body = text.split(marker, 1)[1]
    elif text.lstrip().startswith(("Title:", "URL Source:")):
        body = text
    else:
        return text
    body = body.lstrip("\r\n").replace("\\_", "_").replace("\\*", "*")
    return body


def _download_reader(url, timeout=60, insecure=False):
    """通过 r.jina.ai 读代理抓取（仅用于直连失败的源做回退）。"""
    reader = "https://r.jina.ai/" + url
    raw = _download_urllib_ipv4(reader, timeout=timeout, insecure=insecure)
    return _strip_reader_wrapper(raw)


_RETRYABLE_PATTERNS = (
    "UNEXPECTED_EOF_WHILE_READING", "EOF occurred in violation of protocol",
    "IncompleteRead", "ConnectionReset", "ConnectionAborted", "RemoteDisconnected",
    "Bad Gateway", "502", "503", "504", "timed out", "exited status 35",
    "exited status 52", "exited status 56", "SSL", "ssl",
)


def _is_retryable(err_text):
    """瞬时 TLS/网络错误才退避重试；证书校验失败等永久性错误不重试。"""
    if "CERTIFICATE_VERIFY_FAILED" in err_text or "certificate verify failed" in err_text:
        return False
    return any(p in err_text for p in _RETRYABLE_PATTERNS)


# 抓取时间预算：单地址默认 60s / 2 次重试（大文件源需要）；多地址源单地址收紧到 20s / 0 重试并并发，
# 避免个别死地址把整轮抓取拖到数十分钟。均可在 sources.json 顶层或源级覆盖。
DEFAULT_FETCH_TIMEOUT_S = 60
DEFAULT_FETCH_RETRIES = 2
DEFAULT_MULTI_URL_TIMEOUT_S = 20
DEFAULT_MULTI_URL_RETRIES = 0
DEFAULT_MULTI_URL_CONCURRENCY = 8


def _download_once(url, timeout, reader_fallback, insecure, insecure_tls, _proxy_switched):
    """单次下载尝试：urllib(ipv4) -> curl -4 -> r.jina.ai -> gh-proxy 主/备域名切换。"""
    errors = []
    try:
        return _download_urllib_ipv4(url, timeout=timeout, insecure=insecure)
    except Exception as first:
        errors.append(f"urllib(ipv4): {first}")
    curl = shutil.which("curl")
    if curl:
        try:
            result = subprocess.run(
                [curl, "-4", *_curl_tls_args(insecure), "-L", "--connect-timeout", "15",
                 "--max-time", str(int(timeout)),
                 "--retry", "1", "--retry-delay", "1",
                 "--retry-max-time", str(int(timeout)), "-sS", "-A", UA,
                 "-H", "Cache-Control: no-cache, no-store, max-age=0",
                 "-H", "Pragma: no-cache", url],
                check=True, capture_output=True, timeout=timeout + 10,
            )
            if result.stdout:
                return _decode_bytes(result.stdout)
            errors.append("curl: 空内容")
        except Exception as second:
            errors.append(f"curl: {second}")
    else:
        errors.append("无 curl 可回退")
    if reader_fallback:
        try:
            text = _download_reader(url, timeout=timeout, insecure=insecure)
            if text and text.strip():
                return text
            errors.append("reader: 空内容")
        except Exception as third:
            errors.append(f"reader: {third}")
    alt = _switch_gh_proxy(url)
    if not _proxy_switched and alt != url:
        try:
            return download(alt, timeout=timeout, reader_fallback=reader_fallback,
                            insecure_tls=insecure_tls, fresh=False, retries=0, _proxy_switched=True)
        except Exception as switched_err:
            errors.append(f"备用域名重试: {switched_err}")
    raise RuntimeError(" | ".join(errors))


def download(url, timeout=60, reader_fallback=False, fresh=False, insecure_tls=None,
             retries=2, _proxy_switched=False):
    """下载文本：优先 IPv4 直连（urllib），失败回退 curl -4，
    仍失败且 reader_fallback 为真时走 r.jina.ai 读代理。
    经 gh-proxy 的大文件（xiaoji235 约 15MB）响应较慢，默认超时放宽到 60s。
    fresh=True 用于订阅抓取：每次请求都在 URL 上附加唯一 _ts 并发送 no-cache 头，
    确保不使用 CDN/反代/中间层的旧缓存，真正回源重新抓取。
    默认严格校验 TLS 证书；insecure_tls / TLS_INSECURE_HOSTS 仅作为已确认源站的例外。
    对瞬时 SSL EOF / 5xx / 连接中断等错误，按 1s、2s 退避重试（默认最多 2 次）；
    证书校验失败不重试。所有回退失败且 URL 为 gh-proxy 地址时切换主/备域名。"""
    if fresh:
        url = bust_cache(url)
    insecure = _tls_insecure(url, bool(insecure_tls))
    errors = []
    for attempt in range(max(0, retries) + 1):
        try:
            return _download_once(url, timeout, reader_fallback, insecure,
                                  insecure_tls, _proxy_switched)
        except Exception as e:
            errors.append(f"尝试{attempt + 1}: {e}")
            if attempt < retries and _is_retryable(str(e)):
                time.sleep(1.0 * (attempt + 1))
                continue
            break
    raise RuntimeError(" | ".join(errors))


def fetch_source(src, timeout=None, retries=None):
    """按 url -> mirror 顺序尝试，返回 (text, used_url) 或 (None, error)。"""
    errors = []
    reader = bool(src.get("reader_fallback"))
    insecure_tls = bool(src.get("insecure_tls"))
    kw = {}
    if timeout is not None:
        kw["timeout"] = timeout
    if retries is not None:
        kw["retries"] = retries
    for key in ("url", "mirror"):
        url = src.get(key)
        if not url:
            continue
        try:
            text = download(url, reader_fallback=reader, fresh=True,
                            insecure_tls=insecure_tls, **kw)
            if text and len(text.strip()) > 0:
                return text, url
            errors.append(f"{key}:空内容")
        except Exception as e:
            errors.append(f"{key}:{type(e).__name__}:{e}")
    return None, " | ".join(errors)


# ---------------- 特殊抓取处理器 ----------------
# 个别源需要会话/多步发现，无法用单个 url + 正则表达；用 handler 名在 sources.json 指定。

def handler_freeclash(src):
    """freeclash.top：GET 落地页 → 解算术验证题 → 带 Cookie 取订阅 API → 抓取全部订阅。

    站点会对 /ui/free_clash 做 302 到 /verify，并要求提交算术题答案和
    clash_ui_challenge Cookie 才发放 clash_ui_verified Cookie；订阅链接本身
    随时间轮换，只能从 /ui/api/clash_subscriptions 动态取得。
    """
    page_url = src.get("url") or "https://www.freeclash.top/ui/free_clash"
    parsed = urlparse(page_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    ctx = _ssl_context(_tls_insecure(page_url, bool(src.get("insecure_tls"))))
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar),
        urllib.request.HTTPSHandler(context=ctx),
    )
    opener.addheaders = [("User-Agent", UA), ("Accept", "*/*"),
                         ("Cache-Control", "no-cache, no-store, max-age=0"),
                         ("Pragma", "no-cache")]

    with opener.open(bust_cache(page_url), timeout=40) as resp:
        page = _decode_bytes(resp.read())
    m = re.search(r"(\d+)\s*([+\-*])\s*(\d+)\s*=\s*\?", page)
    if not m:
        raise RuntimeError("freeclash 未找到算术验证题")
    a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
    answer = {"+": a + b, "-": a - b, "*": a * b}[op]
    action = re.search(r'action="([^"]+)"', page)
    verify_url = urljoin(origin + "/", action.group(1)) if action else origin + "/ui/free_clash/verify"
    body = urlencode({"answer": str(answer)}).encode("utf-8")
    req = urllib.request.Request(
        verify_url, data=body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": UA,
            "Referer": page_url,
        },
    )
    with opener.open(req, timeout=40) as resp:
        resp.read()

    api = bust_cache(origin + "/ui/api/clash_subscriptions")
    with opener.open(api, timeout=40) as resp:
        payload = json.loads(_decode_bytes(resp.read()))
    subs = payload.get("subscriptions", []) if isinstance(payload, dict) else []
    urls = [s.get("subscription_url") for s in subs if isinstance(s, dict) and s.get("subscription_url")]
    if not urls:
        raise RuntimeError("freeclash 订阅 API 未返回链接")

    texts, used = [], []
    for u in urls:
        try:
            with opener.open(bust_cache(u), timeout=40) as r:
                texts.append(_decode_bytes(r.read()))
        except Exception:
            texts.append(download(u, fresh=True, insecure_tls=bool(src.get("insecure_tls"))))
        used.append(u)
    return texts, used


def handler_github_latest(src):
    """GitHub 仓库按文件版本号选择最新文件。

    用于 ZYFXS/ZYFXS001 这类根目录平铺 11V/12V/.../17V 文件的仓库：
    先尝试 GitHub contents API（经 gh-proxy.com），失败时改用 git trees API，
    按 file_pattern 第一个捕获组取最大整数，经 gh-proxy.com 下载对应文件。
    """
    repo = src["repo"]
    branch = src.get("branch", "main")
    file_pattern = re.compile(src.get("file_pattern", r"^(\d+)V-"))

    entries = []
    api = via_gh_proxy(f"https://api.github.com/repos/{repo}/contents/?ref={branch}")
    try:
        data = json.loads(download(api, timeout=30, fresh=True))
        if isinstance(data, list):
            entries = [(it.get("name", ""), it.get("download_url")) for it in data if it.get("type") == "file"]
    except Exception:
        entries = []

    if not entries:
        # contents API 失败时改用 git trees API 列出根目录文件
        tree_api = via_gh_proxy(f"https://api.github.com/repos/{repo}/git/trees/{branch}")
        try:
            data = json.loads(download(tree_api, timeout=30, fresh=True))
            for it in data.get("tree", []):
                if it.get("type") == "blob":
                    entries.append((it.get("path", ""), None))
        except Exception:
            entries = []

    candidates = []
    for fname, dl_url in entries:
        m = file_pattern.match(fname)
        if m:
            try:
                ver = int(m.group(1))
            except (ValueError, IndexError):
                ver = 0
            candidates.append((ver, fname, dl_url))
    if not candidates:
        raise RuntimeError(f"{repo} 未找到匹配 {file_pattern.pattern} 的文件")
    _, best_name, best_url = max(candidates, key=lambda x: x[0])
    url = via_gh_proxy(best_url) or via_gh_proxy(
        f"https://raw.githubusercontent.com/{repo}/{branch}/{quote(best_name, safe='@-._~')}")
    return [download(url, fresh=True)], [url]


def run_source_handler(src):
    """执行 sources.json 中 handler 字段指定的处理器，返回 (texts, used_urls)。"""
    name = src.get("handler")
    if name == "freeclash":
        return handler_freeclash(src)
    if name == "github_latest":
        return handler_github_latest(src)
    if name == "youneed_captcha":
        import youneed
        return youneed.fetch_youneed(src)
    if name == "freenode_tag":
        import freenode_tag
        return freenode_tag.fetch_freenode(src)
    raise RuntimeError(f"未知的 handler: {name}")


def _join_url(base, rel):
    """补全相对链接；若 base 是 gh-proxy 包装地址，先在原始地址上补全再重新包装，
    避免 urljoin 把 https://gh-proxy.com/https://raw... 里的双斜杠折叠成 https:/raw...。"""
    for proxy in GH_PROXIES:
        if base.startswith(proxy):
            inner = base[len(proxy):]
            if inner.startswith("http://") or inner.startswith("https://"):
                return via_gh_proxy(urljoin(inner, rel))
    return urljoin(base, rel)


def _collect_matches(page, base, pattern):
    """按出现顺序收集所有不重复的匹配链接（支持相对路径，按 base 补全）。"""
    found = []
    for m in re.finditer(pattern, page):
        u = _join_url(base, m.group(0))
        if u not in found:
            found.append(u)
    return found


def resolve_dynamic_sub(src):
    """动态订阅支持：当源配置 resolve_from 时，先抓发现页提取真实订阅链接。

    单跳：resolve_pattern 直接从发现页匹配订阅链接（如 deezertidal/yfamilys）。
    多跳：resolve_patterns 依次匹配下一页，最后一步得到订阅链接（如 datiya
    的 归档页 -> 最新文章页 -> uploads/日期-clash.yaml）。
    resolve_all：对最后一跳收集全部去重后的链接，第一个放入 url，其余放入
    _extra_urls，由主流程逐个抓取并合并（如 clash-meta 的 0..4 号订阅文件）。
    返回 (最终源字典, 解析到的首个链接, 错误)。
    """
    discover = src.get("resolve_from")
    if not discover:
        return src, None, None
    collect_all = bool(src.get("resolve_all"))

    def finalize(urls):
        resolved = dict(src)
        resolved["url"] = urls[0]
        for key in ("resolve_from", "resolve_pattern", "resolve_patterns"):
            resolved.pop(key, None)
        if collect_all and len(urls) > 1:
            resolved["_extra_urls"] = urls[1:]
        resolved["_resolved_via"] = discover
        return resolved

    patterns = src.get("resolve_patterns")
    if patterns:
        page_url = discover
        real_url = None
        all_urls = []
        for idx, pat in enumerate(patterns, 1):
            page, err = fetch_source({"url": page_url,
                                      "reader_fallback": src.get("reader_fallback")})
            if page is None:
                return None, None, f"发现页抓取失败(步骤{idx}): {err}"
            last = idx == len(patterns)
            if last and collect_all:
                all_urls = _collect_matches(page, page_url, pat)
                if not all_urls:
                    return None, None, f"发现页未匹配(步骤{idx}): {page[:120]}"
                real_url = all_urls[0]
            else:
                m = re.search(pat, page)
                if not m:
                    return None, None, f"发现页未匹配(步骤{idx}): {page[:120]}"
                real_url = _join_url(page_url, m.group(0))
                all_urls = [real_url]
            page_url = real_url
        resolved = finalize(all_urls)
        return resolved, resolved["url"], None

    pattern = src.get("resolve_pattern", r"https?://[^\s<>\"']+/subscribe/[A-Za-z0-9_-]{16,}")
    # 抓取发现页（仅用 discover 地址，不沿用原 url）
    page, err = fetch_source({"url": discover,
                              "reader_fallback": src.get("reader_fallback")})
    if page is None:
        return None, None, f"发现页抓取失败: {err}"
    if collect_all:
        all_urls = _collect_matches(page, discover, pattern)
        if not all_urls:
            return None, None, f"发现页未匹配到订阅链接: {page[:120]}"
        resolved = finalize(all_urls)
        return resolved, resolved["url"], None
    m = re.search(pattern, page)
    if not m:
        return None, None, f"发现页未匹配到订阅链接: {page[:120]}"
    real_url = _join_url(discover, m.group(0))
    resolved = finalize([real_url])
    return resolved, real_url, None


def maybe_base64_decode(text):
    """若是 base64 订阅则解码；否则原样返回。"""
    stripped = text.strip()
    if not stripped:
        return text
    # 若已含明文协议头，直接返回
    if re.search(r"(vmess|vless|trojan|ss|ssr|hysteria2|hy2|anytls|https|hysteria|socks|socks5|tuic|tuic5|wireguard)://", stripped[:500]):
        return text
    # 去掉 URL-safe 与空白后尝试 base64 解码
    compact = re.sub(r"\s+", "", stripped)
    compact = compact.replace("-", "+").replace("_", "/")
    try:
        pad = "=" * (-len(compact) % 4)
        decoded = base64.b64decode(compact + pad).decode("utf-8", "replace")
        if re.search(r"(vmess|vless|trojan|ss|ssr|hysteria2|hy2|anytls|https|hysteria|socks|socks5|tuic|tuic5|wireguard)://", decoded[:3000]):
            return decoded
    except Exception:
        pass
    return text


# ---------------- 解析 ----------------

def _b64json_clean(s):
    """解码 vmess 的 base64 JSON，并修复尾部的行粘连（如 `...In0=vless`、`...In0=ss`）。

    部分公开订阅把下一行的协议名粘在 vmess base64 末尾：多出来的字符会破坏
    base64 的 4 字符分组或 padding，导致严格解码失败（v2rayN 等客户端会直接
    跳过该节点）。这里从尾部逐字符回退尝试解码，再只取其中第一个完整 JSON
    对象，并把该对象重新编码为规范 base64，用于修正输出链接。

    返回 (obj, clean_b64)；无法解析时返回 (None, None)。
    """
    s = (s or "").strip().replace("-", "+").replace("_", "/").replace(" ", "")
    if not s:
        return None, None
    max_cut = min(len(s) - 1, 24)
    for cut in range(0, max_cut + 1):
        cand = s[: len(s) - cut] if cut else s
        cand = cand.rstrip("=")
        if not cand:
            continue
        pad = "=" * (-len(cand) % 4)
        raw = None
        try:
            raw = base64.b64decode(cand + pad, validate=True)
        except Exception:
            try:
                raw = base64.b64decode(cand + pad)
            except Exception:
                raw = None
        if not raw:
            continue
        try:
            text = raw.decode("utf-8").lstrip()
            obj, end = json.JSONDecoder().raw_decode(text)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        clean = base64.b64encode(text[:end].encode("utf-8")).decode("ascii")
        return obj, clean
    return None, None


def b64json(s):
    """vmess 的 base64 JSON 解码，带尾部粘连容错。返回 dict 或 None。"""
    return _b64json_clean(s)[0]


FLAG_MAP = {
    "🇺🇸":"美国","🇮🇷":"伊朗","🇷🇺":"俄罗斯","🇯🇵":"日本","🇩🇪":"德国","🇫🇷":"法国",
    "🇬🇧":"英国","🇨🇦":"加拿大","🇸🇬":"新加坡","🇭🇰":"中国香港","🇹🇼":"中国台湾",
    "🇰🇷":"韩国","🇳🇱":"荷兰","🇦🇺":"澳大利亚","🇧🇷":"巴西","🇮🇳":"印度","🇹🇷":"土耳其",
    "🇻🇳":"越南","🇹🇭":"泰国","🇲🇾":"马来西亚","🇮🇩":"印尼","🇵🇭":"菲律宾","🇦🇪":"阿联酋",
    "🇸🇦":"沙特","🇪🇬":"埃及","🇿🇦":"南非","🇦🇷":"阿根廷","🇲🇽":"墨西哥","🇨🇱":"智利",
    "🇨🇴":"哥伦比亚","🇵🇪":"秘鲁","🇪🇸":"西班牙","🇮🇹":"意大利","🇸🇪":"瑞典","🇳🇴":"挪威",
    "🇩🇰":"丹麦","🇫🇮":"芬兰","🇨🇭":"瑞士","🇦🇹":"奥地利","🇧🇪":"比利时","🇵🇱":"波兰",
    "🇨🇿":"捷克","🇺🇦":"乌克兰","🇷🇴":"罗马尼亚","🇬🇷":"希腊","🇵🇹":"葡萄牙","🇮🇪":"爱尔兰",
    "🇳🇿":"新西兰","🇳🇬":"尼日利亚","🇵🇰":"巴基斯坦","🇧🇩":"孟加拉","🇱🇰":"斯里兰卡",
    "🇰🇭":"柬埔寨","🇱🇦":"老挝","🇲🇲":"缅甸","🇲🇳":"蒙古","🇰🇿":"哈萨克斯坦","🇺🇿":"乌兹别克斯坦",
    "🇮🇱":"以色列","🇶🇦":"卡塔尔","🇰🇼":"科威特","🇧🇭":"巴林","🇴🇲":"阿曼","🇯🇴":"约旦",
    "🇮🇶":"伊拉克","🇪🇹":"埃塞俄比亚","🇰🇪":"肯尼亚","🇹🇿":"坦桑尼亚","🇺🇬":"乌干达",
    "🇬🇭":"加纳","🇲🇦":"摩洛哥","🇩🇿":"阿尔及利亚","🇹🇳":"突尼斯","🇪🇨":"厄瓜多尔",
    "🇻🇪":"委内瑞拉","🇺🇾":"乌拉圭","🇵🇾":"巴拉圭","🇧🇴":"玻利维亚","🇨🇷":"哥斯达黎加",
    "🇵🇦":"巴拿马","🇩🇴":"多米尼加","🇨🇺":"古巴","🇯🇲":"牙买加",
}

def detect_region(text):
    for ch in text or "":
        if "\U0001F1E6" <= ch <= "\U0001F1FF":
            i = text.index(ch)
            if i + 1 < len(text) and "\U0001F1E6" <= text[i + 1] <= "\U0001F1FF":
                flag = ch + text[i + 1]
                return FLAG_MAP.get(flag, "其他/未知")
    return "其他/未知"


def parse_line(line, source_name):
    """解析单行节点 URI，返回结构化 dict 或 None。"""
    line = line.strip()
    if not line:
        return None
    rec = {
        "protocol": "", "remark": "", "address": "", "port": "",
        "network": "", "tls": "", "region": "", "source": source_name,
        "link": line,
    }
    try:
        if line.startswith("vmess://"):
            body = line[len("vmess://"):]
            obj, clean_b64 = _b64json_clean(body)
            if not obj:
                return None
            # 尾部粘连修复后重新生成规范 base64 链接（客户端可正常导入）
            if clean_b64 and clean_b64 != body.strip():
                line = "vmess://" + clean_b64
                rec["link"] = line
            rec["protocol"] = "vmess"
            rec["remark"]  = str(obj.get("ps", ""))
            rec["address"] = str(obj.get("add", ""))
            rec["port"]    = str(obj.get("port", ""))
            rec["network"] = str(obj.get("net", "") or "")
            rec["tls"]     = str(obj.get("tls", "") or "")
        elif line.startswith(("vless://", "trojan://", "ss://", "ssr://", "hysteria2://", "hy2://", "anytls://", "https://",
                              "hysteria://", "socks://", "socks5://", "socks4://", "tuic://", "tuic5://", "wireguard://")):
            proto = line.split("://", 1)[0]
            rec["protocol"] = {"hy2": "hysteria2", "socks5": "socks5", "socks4": "socks",
                               "tuic5": "tuic"}.get(proto, proto)
            u = urlparse(line)
            rec["address"] = u.hostname or ""
            rec["port"]    = str(u.port or "")
            q = parse_qs(u.query)
            # https:// 订阅链接只有在带 sni 或用户名时才视为代理节点，避免误抓普通网页链接
            if proto == "https" and "sni" not in q and not u.username:
                return None
            if proto == "https":
                if not rec["port"]:
                    rec["port"] = "443"
                rec["tls"] = "tls"
            net = q.get("type", [""])[0]
            rec["network"] = net or (rec["protocol"] if rec["protocol"] in
                                     ("hysteria", "socks", "socks5", "tuic", "wireguard") else "")
            sec = q.get("security", [""])[0]
            rec["tls"] = sec or rec["tls"] or ("tls" if "tls" in u.query else "")
            rec["remark"] = unquote(u.fragment or "")
            # 这些协议 mihomo 内核不支持，标记走 xray
            if rec["protocol"] in ("hysteria", "socks", "socks5", "tuic", "wireguard"):
                rec["_xray"] = True
            # xhttp/kcp/xdrive 传输 mihomo 支持不佳，标记走 xray
            if str(net).lower() in ("xhttp", "splithttp", "xdrive", "kcp"):
                rec["_xray"] = True
        else:
            return None
    except Exception:
        return None

    if not rec["address"]:
        return None
    rec["region"] = detect_region(rec["remark"])
    rec["remark"] = re.sub(r"[\x00-\x1f<>]", "", rec["remark"])
    return rec


def extract_links(text):
    """从文本中抽取所有节点 URI（支持粘连、逗号、空白分隔）。"""
    pattern = re.compile(r"(?:vmess|vless|trojan|ss|ssr|hysteria2|hy2|anytls|https|hysteria|socks5|socks|tuic5|tuic|wireguard)://[^\s,]+")
    return pattern.findall(text)


def make_record(protocol, remark, address, port, network, tls, source, link=""):
    """构造统一节点记录。"""
    remark = re.sub(r"[\x00-\x1f<>]", "", str(remark or ""))
    if not address or not str(address).strip():
        return None
    return {
        "protocol": protocol, "remark": remark, "address": str(address),
        "port": str(port or ""), "network": network or "", "tls": tls or "",
        "region": detect_region(remark), "source": source, "link": link,
    }


def _yaml_scalar(v):
    """解析 YAML 标量/内联集合（仅覆盖 Clash 配置常见写法）。"""
    v = v.strip()
    if v == "" or v.lower() in ("null", "~"):
        return None
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        inner = v[1:-1]
        if v[0] == "'":
            return inner.replace("''", "'")
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    low = v.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if re.fullmatch(r"-?\d+", v):
        try:
            return int(v)
        except Exception:
            return v
    if v.startswith("{") and v.endswith("}"):
        return _yaml_flow_map(v[1:-1])
    if v.startswith("[") and v.endswith("]"):
        return [_yaml_scalar(x) for x in _yaml_split_flow(v[1:-1])]
    return v


def _yaml_split_flow(s):
    """按顶层逗号拆分内联 YAML 集合，忽略引号与嵌套括号内的逗号。"""
    parts, buf = [], []
    quote = None
    depth = 0
    for ch in s:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
        elif ch in ("'", '"'):
            quote = ch
            buf.append(ch)
        elif ch in "{[":
            depth += 1
            buf.append(ch)
        elif ch in "}]":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _yaml_flow_map(s):
    d = {}
    for part in _yaml_split_flow(s):
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        d[k.strip().strip("'\"")] = _yaml_scalar(v)
    return d


def _yaml_parse_map(lines, idx, indent):
    """解析缩进映射，lines 为 [(indent, text)]。返回 (dict, next_idx)。"""
    d = {}
    n = len(lines)
    while idx < n:
        ind, txt = lines[idx]
        if ind < indent:
            break
        if ind > indent:
            idx += 1
            continue
        if txt.startswith("- ") or txt == "-":
            break
        k, sep, v = txt.partition(":")
        if not sep:
            idx += 1
            continue
        k = k.strip().strip("'\"")
        v = v.strip()
        if v == "":
            nxt = idx + 1
            if nxt < n and lines[nxt][0] > indent:
                nind, ntxt = lines[nxt]
                if ntxt.startswith("- ") or ntxt == "-":
                    val, idx = _yaml_parse_list(lines, nxt, nind)
                else:
                    val, idx = _yaml_parse_map(lines, nxt, nind)
            else:
                val, idx = None, idx + 1
            d[k] = val
        elif v in ("|", "|-", "|+", ">", ">-", ">+"):
            # YAML 块标量（如 OpenVPN 的 ca: |- 多行 PEM 证书）：
            # 收集后续缩进更深的行并按字面/折叠语义合并，避免把 "|-" 当成值本身
            chunk = []
            j = idx + 1
            while j < n and lines[j][0] > indent:
                chunk.append(lines[j][1])
                j += 1
            if v.startswith(">"):
                d[k] = " ".join(x.strip() for x in chunk).strip()
            else:
                body = "\n".join(chunk)
                d[k] = body.rstrip("\n") if v.endswith("-") else body.rstrip("\n") + "\n"
            idx = j
        else:
            d[k] = _yaml_scalar(v)
            idx += 1
    return d, idx


def _yaml_parse_list(lines, idx, indent):
    """解析缩进列表，lines 为 [(indent, text)]。返回 (list, next_idx)。"""
    arr = []
    n = len(lines)
    while idx < n:
        ind, txt = lines[idx]
        if ind < indent:
            break
        if ind > indent:
            idx += 1
            continue
        if not (txt.startswith("- ") or txt == "-"):
            break
        rest = txt[1:].strip()
        if rest == "":
            nxt = idx + 1
            if nxt < n and lines[nxt][0] > indent:
                nind, ntxt = lines[nxt]
                if ntxt.startswith("- ") or ntxt == "-":
                    val, idx = _yaml_parse_list(lines, nxt, nind)
                else:
                    val, idx = _yaml_parse_map(lines, nxt, nind)
            else:
                val, idx = None, idx + 1
            arr.append(val)
            continue
        if rest.startswith("{") and rest.endswith("}"):
            arr.append(_yaml_flow_map(rest[1:-1]))
            idx += 1
            continue
        if rest.startswith("[") and rest.endswith("]"):
            arr.append(_yaml_scalar(rest))
            idx += 1
            continue
        # 普通列表项，或 "- key: value" 形式的列表内映射
        sub = [(indent + 2, rest)]
        j = idx + 1
        while j < n and lines[j][0] > indent:
            sub.append(lines[j])
            j += 1
        if re.match(r"""^(?:'[^']*'|"[^"]*"|[^\s:]+):\s""", rest):
            val, _ = _yaml_parse_map(sub, 0, sub[0][0])
            arr.append(val)
        else:
            arr.append(_yaml_scalar(rest))
        idx = j
    return arr, idx


def _parse_yaml_proxy_dicts(text):
    """抽取 clash YAML 顶层 proxies: 段的每个节点为 dict（支持嵌套映射/列表/内联写法）。"""
    lines = text.splitlines()
    section = []
    in_proxies = False
    for raw in lines:
        if not in_proxies:
            m = re.match(r"^proxies:\s*(.*)$", raw)
            if m:
                rest = m.group(1).strip()
                if rest.startswith("[") and rest.endswith("]"):
                    val = _yaml_scalar(rest)
                    return [x for x in val if isinstance(x, dict)] if isinstance(val, list) else []
                in_proxies = True
            continue
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if raw[0] not in (" ", "\t", "-"):
            break  # 遇到下一个顶层键
        indent = len(raw) - len(raw.lstrip(" \t"))
        section.append((indent, raw.strip()))
    if not section:
        return []
    first = next((ind for ind, txt in section if txt.startswith("- ") or txt == "-"), None)
    if first is None:
        return []
    items = []
    cur = None
    for ind, txt in section:
        if ind == first and (txt.startswith("- ") or txt == "-"):
            if cur:
                items.append(cur)
            rest = txt[1:].strip()
            cur = [(first + 2, rest)] if rest else []
        elif cur is not None and ind > first:
            cur.append((ind, txt))
    if cur:
        items.append(cur)
    out = []
    for item in items:
        if not item:
            continue
        head = item[0][1]
        if head.startswith("{") and head.endswith("}"):
            d = _yaml_flow_map(head[1:-1])
        else:
            d, _ = _yaml_parse_map(item, 0, item[0][0])
        if isinstance(d, dict) and d:
            out.append(d)
    return out


def _field_str(v):
    if isinstance(v, bool):
        return "true" if v else ""
    return "" if v is None else str(v)


def parse_clash_yaml(text, source):
    """解析 clash YAML 的 proxies 段（支持嵌套 ws-opts/reality-opts 等）。
    原始节点 dict 保存在记录 _yaml_proxy 字段，供延迟测速转换为 mihomo 配置。"""
    out = []
    for raw in _parse_yaml_proxy_dicts(text):
        proto = _field_str(raw.get("type")).strip().lower()
        proto = {"hysteria2": "hysteria2", "hy2": "hysteria2"}.get(proto, proto)
        if not proto or not raw.get("server"):
            continue
        tls = _field_str(raw.get("tls"))
        if not tls and "skip-cert-verify" in raw:
            tls = "tls"
        rec = make_record(proto, raw.get("name", ""), raw.get("server"),
                          raw.get("port", ""), _field_str(raw.get("network")) or proto,
                          tls, source)
        if rec:
            rec["_yaml_proxy"] = raw
            out.append(rec)
    return out


def parse_json_nodes(text, source):
    """解析 JSON 节点数组（如 nodes.json）。"""
    out = []
    try:
        data = json.loads(text)
    except Exception:
        return out
    items = data if isinstance(data, list) else (data.get("nodes") or data.get("proxies") or [])
    for it in items if isinstance(items, list) else []:
        if not isinstance(it, dict):
            continue
        proto = str(it.get("protocol") or it.get("type") or "").lower()
        out_rec = make_record(proto, it.get("remark") or it.get("name") or it.get("ps", ""),
                              it.get("address") or it.get("add") or it.get("server", ""),
                              it.get("port", ""), it.get("network") or it.get("net", ""),
                              it.get("tls", ""), source, it.get("link", ""))
        if out_rec:
            out.append(out_rec)
    return out


_SINGBOX_TYPES = {"vmess", "vless", "shadowsocks", "trojan", "hysteria2", "tuic", "wireguard"}


def is_singbox_json(text):
    """识别 sing-box 配置：顶层含 outbounds/endpoints，元素为带 type+server_port 的 dict。"""
    try:
        obj = json.loads(text)
    except Exception:
        return False
    if not isinstance(obj, dict):
        return False
    items = (obj.get("outbounds") or []) + (obj.get("endpoints") or [])
    for it in items:
        if isinstance(it, dict) and it.get("type") in _SINGBOX_TYPES:
            return True
    return False


# singbox 里这些协议 Xray 内核不支持，转成 mihomo dict 交 mihomo 内核测速
_SINGBOX_TO_MIHOMO = {"hysteria2", "tuic", "wireguard"}


def _singbox_to_mihomo(raw, name):
    """把 sing-box 的 hysteria2/tuic/wireguard outbound 转成 mihomo proxy dict。"""
    typ = str(raw.get("type") or "").lower()
    server = str(raw.get("server") or "").strip()
    port = raw.get("server_port", "")
    tls = raw.get("tls") or {}
    p = {"name": name, "type": typ, "server": server, "port": port}
    try:
        p["port"] = int(port)
    except Exception:
        return None
    if typ == "hysteria2":
        if not raw.get("password"):
            return None
        p["password"] = str(raw["password"])
        if isinstance(tls, dict):
            p["skip-cert-verify"] = bool(tls.get("insecure"))
            if tls.get("server_name"):
                p["sni"] = str(tls["server_name"])
            if tls.get("alpn"):
                p["alpn"] = list(tls["alpn"])
    elif typ == "tuic":
        if not raw.get("uuid"):
            return None
        p["uuid"] = str(raw["uuid"])
        if raw.get("password"):
            p["password"] = str(raw["password"])
        if isinstance(tls, dict):
            p["alpn"] = list(tls.get("alpn") or ["h3"])
            if tls.get("server_name"):
                p["sni"] = str(tls["server_name"])
    elif typ == "wireguard":
        peers = raw.get("peers") or []
        peer = peers[0] if isinstance(peers, list) and peers else {}
        addr = raw.get("address") or []
        p["ip"] = str(addr[0]).split("/")[0] if addr else "10.0.0.2"
        if raw.get("private_key"):
            p["private-key"] = str(raw["private_key"])
        p["public-key"] = str(peer.get("public_key") or "")
        # wireguard 的实际服务器是 peer.address
        p["server"] = str(peer.get("address") or server)
        try:
            p["port"] = int(peer.get("port") or port)
        except Exception:
            pass
    else:
        return None
    return p


def parse_singbox_json(text, source):
    """解析 sing-box 配置（outbounds + endpoints）为统一节点记录。
    Xray 支持的协议走 xray；hysteria2/tuic/wireguard 转 mihomo dict 走 mihomo。"""
    out = []
    try:
        obj = json.loads(text)
    except Exception:
        return out
    proto_map = {"shadowsocks": "ss"}
    for key in ("outbounds", "endpoints"):
        for raw in (obj.get(key) or []):
            if not isinstance(raw, dict):
                continue
            typ = str(raw.get("type") or "").lower()
            if typ not in _SINGBOX_TYPES:
                continue
            if typ == "wireguard":
                peers = raw.get("peers") or []
                peer = peers[0] if isinstance(peers, list) and peers else (peers if isinstance(peers, dict) else {})
                server = str(peer.get("address") or "").strip()
                port = peer.get("port", "")
            else:
                server = str(raw.get("server") or "").strip()
                port = raw.get("server_port", "")
            if not server:
                continue
            proto = proto_map.get(typ, typ)
            tls = raw.get("tls") or {}
            tls_flag = "tls" if isinstance(tls, dict) and tls.get("enabled") else ""
            rec = make_record(proto, raw.get("tag", ""), server, port, typ, tls_flag, source)
            if not rec:
                continue
            if typ in _SINGBOX_TO_MIHOMO:
                mihomo = _singbox_to_mihomo(raw, f"sb-{raw.get('tag', '')}")
                if mihomo:
                    rec["_yaml_proxy"] = mihomo
                else:
                    continue
            else:
                rec["_singbox"] = raw
                rec["_xray"] = True
            out.append(rec)
    return out


def extract_all(text, source, fmt="auto"):
    """统一抽取：返回 (records, used_format)。自动识别 URI/base64/yaml/json/singbox。"""
    if fmt == "base64":
        text = maybe_base64_decode(text)
    elif fmt == "auto":
        head = text[:3000]
        if not NODE_RE.search(head):
            # 尝试 base64
            decoded = maybe_base64_decode(text)
            if decoded is not None and decoded != text and NODE_RE.search(decoded[:3000]):
                text = decoded
                fmt = "base64"
            elif re.search(r"^\s*(port|mixed-port|proxies|proxy-groups):", text, re.M):
                fmt = "yaml"
            elif head.lstrip().startswith(("[", "{")):
                fmt = "singbox" if is_singbox_json(text) else "json"
            else:
                fmt = "raw"
        else:
            fmt = "raw"

    records = []
    if fmt == "yaml":
        records = parse_clash_yaml(text, source)
        # YAML 中也可能夹带 URI
        for link in extract_links(text):
            rec = parse_line(link, source)
            if rec:
                # parse_line 返回的 link 已包含 vmess 尾部粘连修复，不能再用原始 link 覆盖
                records.append(rec)
    elif fmt == "json":
        if is_singbox_json(text):
            records = parse_singbox_json(text, source)
        else:
            records = parse_json_nodes(text, source)
        for link in extract_links(text):
            rec = parse_line(link, source)
            if rec:
                records.append(rec)
    elif fmt == "singbox":
        records = parse_singbox_json(text, source)
        for link in extract_links(text):
            rec = parse_line(link, source)
            if rec:
                records.append(rec)
    else:
        for link in extract_links(text):
            rec = parse_line(link, source)
            if rec:
                records.append(rec)
    return records, fmt


NODE_RE = re.compile(r"(?:vmess|vless|trojan|ss|ssr|hysteria2|hy2|anytls|hysteria|socks5|socks|tuic5|tuic|wireguard)://|https://[^\s]+[?&]sni=")


# ---------------- 报告 ----------------

def build_sources_summary(sources_cfg, stats, generated_at):
    """生成“订阅源汇总”Markdown：每个订阅的名称、状态、节点数、本次实际订阅源地址与备注。"""
    cfg_by_name = {}
    for src in sources_cfg or []:
        cfg_by_name[src.get("name") or src.get("url", "unknown")] = src

    def esc(v):
        return str(v or "").replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()

    st_list = stats.get("sources") or []
    ok = sum(1 for s in st_list if s.get("status") == "成功")
    lines = [
        "# 订阅源汇总",
        "",
        f"- 生成时间：{generated_at}",
        f"- 订阅数量：{len(st_list)}（成功 {ok} / 失败 {len(st_list) - ok}）",
        "- 说明：每行对应一个订阅；“订阅源地址”为本次运行实际抓取使用的地址（动态订阅为解析后的实时链接，多个地址以 `<br>` 分隔）。",
        "",
        "| # | 订阅名称 | 状态 | 格式 | 节点数 | 订阅源地址 | 备注 / 项目页 |",
        "|---:|---|---|---|---:|---|---|",
    ]
    for i, s in enumerate(st_list, 1):
        name = s.get("name", "")
        cfg = cfg_by_name.get(name, {})
        used = s.get("used_url") or cfg.get("url", "")
        used_md = "<br>".join(esc(u) for u in str(used).split("; ") if u.strip())
        remark_parts = []
        note = cfg.get("note", "")
        if note:
            remark_parts.append(esc(note))
        if cfg.get("resolve_from"):
            remark_parts.append("发现页：" + esc(cfg.get("resolve_from")))
        if s.get("status") == "失败" and s.get("error"):
            remark_parts.append("错误：" + esc(s.get("error")))
        lines.append(
            f"| {i} | {esc(name)} | {esc(s.get('status', ''))} | {esc(s.get('format', ''))} | "
            f"{s.get('count', 0)} | {used_md} | {'<br>'.join(remark_parts)} |"
        )
    return "\n".join(lines) + "\n"


def build_report(rows, stats, generated_at):
    """生成自包含 HTML 报告（数据内嵌，无外部数据请求；Chart.js 走 CDN）。"""
    def js(obj):
        return json.dumps(obj, ensure_ascii=False)

    # 这些传输由 Xray 内核测速；V2RayN 无法为单个节点切换核心，客户端可能连不上。
    xray_only_nets = {"xhttp", "splithttp", "xdrive", "kcp"}
    slim = []
    for r in rows:
        item = {k: r.get(k) for k in ("protocol", "region", "remark", "address", "port", "network", "tls", "source", "delay", "speed")}
        net = str(r.get("network") or "").lower()
        item["compat"] = ("需 Xray 核心" if net in xray_only_nets else "")
        slim.append(item)
    lat = stats.get("latency") or {}
    lat_ok = lat.get("ok", 0)
    lat_tested = lat.get("tested", 0)
    if lat.get("disabled"):
        lat_info = "延迟测速：已停用（enable_latency=false）；订阅输出全部去重节点"
    elif lat.get("error"):
        lat_info = f"延迟测速未完成：{lat['error']}"
    elif lat.get("method") == "tcping":
        med = lat.get("median_ms")
        med_txt = f"，中位 {med}ms" if med is not None else ""
        lat_info = (f"延迟测速：TCPing（直连节点 address:port 的 TCP 三次握手，超时 {lat.get('timeout_ms', 0)}ms），"
                    f"可连通 {lat_ok}/{lat_tested}，平均 {lat.get('avg_ms', '-')}ms{med_txt}，P90 {lat.get('p90_ms', '-')}ms")
    elif lat_tested or (lat.get("engines") or {}).get("xray", {}).get("total"):
        med = lat.get("median_ms")
        med_txt = f"，中位 {med}ms" if med is not None else ""
        engines = lat.get("engines") or {}
        mih = engines.get("mihomo") or {}
        xry = engines.get("xray") or {}
        eng_txt = (f"（mihomo {mih.get('ok', 0)}/{mih.get('total', 0)}"
                   f"，xray {xry.get('ok', 0)}/{xry.get('total', 0)}）") if engines else ""
        lat_info = (f"延迟测速：经 mihomo + xray 双内核访问 {lat.get('url', '')}（超时 {lat.get('timeout_ms', 0)}ms），"
                    f"可连通 {lat_ok}/{lat_tested}{eng_txt}，平均 {lat.get('avg_ms', '-')}ms{med_txt}，P90 {lat.get('p90_ms', '-')}ms")
    else:
        lat_info = "延迟测速：无可用测试节点"
    co = lat.get("carry_over") or {}
    if co.get("enabled"):
        lat_info += (f"；上轮成功节点合并复测：带入 {co.get('carried_into_test', 0)} 条，"
                     f"复测保留 {co.get('carried_ok', 0)} 条，剔除 {co.get('carried_failed', 0)} 条")
    spd = stats.get("speedtest") or {}
    spd_ok = spd.get("ok", 0)
    spd_tested = spd.get("tested", 0)
    if spd.get("disabled"):
        spd_info = "下载速度测速：已停用（enable_speedtest=false）"
    elif spd.get("error"):
        spd_info = f"下载速度测速未完成：{spd['error']}"
    elif spd_tested:
        med = spd.get("median_kbps")
        med_txt = f"，中位 {med} KB/s" if med is not None else ""
        spd_info = (f"下载速度测速：经 mihomo 从 {spd.get('url', '')} 下载 {int(spd.get('range_bytes', 0)) // 1024}KB 分段"
                    f"（超时 {spd.get('timeout_s', 0)}s），成功 {spd_ok}/{spd_tested}（{spd.get('ok_rate', 0)}%），"
                    f"平均 {spd.get('avg_kbps', '-')} KB/s{med_txt}，P90 {spd.get('p90_kbps', '-')} KB/s")
    elif not lat_ok:
        spd_info = "下载速度测速：无可连通节点"
    else:
        spd_info = "下载速度测速：未执行"
    info_line = lat_info + "<br>" + spd_info
    lat_card = "可连通节点（延迟已停用）" if lat.get("disabled") else "可连通节点（延迟实测）"
    spd_card = "速度实测成功（已停用）" if spd.get("disabled") else "速度实测成功（下载测速）"
    prefix = "默认展示前 300 条，可用搜索筛选全部。"
    lat_note = (
        "延迟测速已停用，延迟列显示“—”，订阅输出全部去重节点。"
        if lat.get("disabled") else
        "延迟为 TCPing 直连节点 address:port 的 TCP 三次握手耗时（毫秒），仅验证 TCP 端口可达、不验证代理协议与 HTTP 可用性；"
        "“—”表示超时/不可达，订阅仅输出 TCPing 可连通节点。"
        if lat.get("method") == "tcping" else
        "延迟为经 mihomo / Xray 双内核访问 https://www.google.com/generate_204 的实测毫秒数，"
        "“—”表示超时或无法用于测速，订阅仅输出延迟可连通节点。"
    )
    spd_note = (
        "下载速度测速已停用，速度列显示“—”。"
        if spd.get("disabled") else
        "速度为经 mihomo 从 https://cachefly.cachefly.net/50mb.test 下载 512KB 分段的实测下载速率（KB/s），"
        "“—”表示未测或失败。"
    )
    detail_note = prefix + lat_note + spd_note
    detail_note += ("兼容性列标注<span class=\"warn\">需 Xray 核心</span>的节点（xhttp/kcp/xdrive/splithttp 传输）"
                    "由 Xray 内核测速；V2RayN 用户请改用 <b>nodes_v2rayn.txt</b> 订阅，"
                    "这些节点已预设 Xray 核心（导入后配置项核心显示 Xray），其余客户端继续使用 nodes.txt。"
                    "完整数据见 nodes.csv / nodes.json。")
    src_rows = "".join(
        f"<tr><td>{s['name']}</td><td>{s.get('format','raw')}</td>"
        f"<td>{s['status']}</td><td>{s.get('count',0)}</td>"
        f"<td class='url'>{s.get('used_url','')}</td></tr>"
        for s in stats["sources"]
    )
    region_rows = "".join(
        f"<tr><td>{i+1}</td><td>{name}</td><td>{cnt}</td></tr>"
        for i, (name, cnt) in enumerate(stats["regions"])
    )

    html = HTML_TEMPLATE
    html = html.replace("__GENERATED__", generated_at)
    html = html.replace("__TOTAL__", str(stats["total"]))
    html = html.replace("__UNIQUE__", str(stats["unique"]))
    html = html.replace("__SRCNUM__", str(len(stats["sources"])))
    html = html.replace("__REGIONNUM__", str(len(stats["regions"])))
    html = html.replace("__LATOK__", str(lat_ok))
    html = html.replace("__SPEEDOK__", str(spd_ok))
    html = html.replace("__LATINFO__", info_line)
    html = html.replace("__LATCARD__", lat_card)
    html = html.replace("__SPDCARD__", spd_card)
    html = html.replace("__DETAILNOTE__", detail_note)
    html = html.replace("__DATA__", js(slim))
    html = html.replace("__PROTO__", js(stats["protocols"]))
    html = html.replace("__REGIONS__", js(stats["regions"][:10]))
    html = html.replace("__NETWORKS__", js(stats["networks"]))
    html = html.replace("__TLS__", js(stats["tls"]))
    html = html.replace("__SRCROWS__", src_rows)
    html = html.replace("__REGIONROWS__", region_rows)
    return html


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>代理节点聚合报告</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
<style>
  :root{--bg:#0f1419;--card:#1a2129;--fg:#e6edf3;--sub:#8b98a5;--line:#2a333d;--accent:#3fb950;--accent2:#58a6ff}
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--bg);color:var(--fg);font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;padding:30px;line-height:1.5}
  .wrap{max-width:1200px;margin:0 auto}
  h1{font-size:26px;margin-bottom:6px}
  .sub{color:var(--sub);font-size:13px;margin-bottom:26px}
  .cards{display:grid;grid-template-columns:repeat(6,1fr);gap:16px;margin-bottom:24px}
  .card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 20px}
  .card .num{font-size:30px;font-weight:700;color:var(--accent)}
  .card .lbl{color:var(--sub);font-size:12px;margin-top:6px}
  .grid{display:grid;grid-template-columns:1fr 1fr;gap:20px;margin-bottom:24px}
  .panel{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px;margin-bottom:24px}
  .panel h2{font-size:15px;margin-bottom:16px}
  canvas{max-height:300px}
  table{width:100%;border-collapse:collapse;font-size:12.5px}
  th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line)}
  th{color:var(--sub);position:sticky;top:0;background:var(--card)}
  td.url{color:var(--sub);word-break:break-all;max-width:420px}
  .ok{color:var(--accent)}.err{color:#ff7b72}
  .warn{color:#d29922}
  .toolbar{display:flex;gap:10px;margin-bottom:12px;flex-wrap:wrap}
  .toolbar input,.toolbar select{background:#0d1117;color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:8px 12px;font-size:13px}
  .toolbar input{flex:1;min-width:180px}
  .scroll{max-height:460px;overflow:auto;border:1px solid var(--line);border-radius:8px}
  .note{color:var(--sub);font-size:12px;margin-top:8px}
  .two{display:grid;grid-template-columns:1.4fr 1fr;gap:20px}
  @media(max-width:900px){.cards{grid-template-columns:repeat(2,1fr)}.grid,.two{grid-template-columns:1fr}}
</style>
</head>
<body>
<div class="wrap">
  <h1>代理节点聚合报告</h1>
  <div class="sub">生成时间：__GENERATED__ ｜ 数据源：公开 GitHub 仓库订阅 ｜ 本项目仅做公开数据聚合与统计<br>__LATINFO__</div>

  <div class="cards">
    <div class="card"><div class="num" id="c1">__TOTAL__</div><div class="lbl">抓取节点总数</div></div>
    <div class="card"><div class="num" id="c2">__UNIQUE__</div><div class="lbl">去重后节点</div></div>
    <div class="card"><div class="num" id="c3">__SRCNUM__</div><div class="lbl">数据源数量</div></div>
    <div class="card"><div class="num" id="c4">__REGIONNUM__</div><div class="lbl">覆盖国家/地区</div></div>
    <div class="card"><div class="num" id="c5">__LATOK__</div><div class="lbl">__LATCARD__</div></div>
    <div class="card"><div class="num" id="c6">__SPEEDOK__</div><div class="lbl">__SPDCARD__</div></div>
  </div>

  <div class="grid">
    <div class="panel"><h2>协议分布</h2><canvas id="protoChart"></canvas></div>
    <div class="panel"><h2>地区分布（TOP 10）</h2><canvas id="regionChart"></canvas></div>
    <div class="panel"><h2>传输方式分布</h2><canvas id="netChart"></canvas></div>
    <div class="panel"><h2>安全层 / TLS 分布</h2><canvas id="tlsChart"></canvas></div>
  </div>

  <div class="panel">
    <h2>数据源抓取状态</h2>
    <table><thead><tr><th>源</th><th>格式</th><th>状态</th><th>贡献节点</th><th>实际使用地址</th></tr></thead>
    <tbody>__SRCROWS__</tbody></table>
  </div>

  <div class="two">
    <div class="panel">
      <h2>节点明细</h2>
      <div class="toolbar">
        <input id="q" placeholder="搜索地址 / 端口 / 备注 / 来源…">
        <select id="fp"><option value="">全部协议</option></select>
        <select id="fr"><option value="">全部地区</option></select>
        <span id="cnt" class="note"></span>
      </div>
      <div class="scroll">
        <table><thead><tr><th>#</th><th>协议</th><th>地区</th><th>地址</th><th>端口</th><th>传输</th><th>安全层</th><th>延迟(ms)</th><th>速度(KB/s)</th><th>兼容性</th><th>来源</th></tr></thead>
        <tbody id="tbody"></tbody></table>
      </div>
      <div class="note">__DETAILNOTE__</div>
    </div>
    <div class="panel">
      <h2>地区分布（全部）</h2>
      <div class="scroll">
        <table><thead><tr><th>#</th><th>地区</th><th>节点数</th></tr></thead><tbody>__REGIONROWS__</tbody></table>
      </div>
    </div>
  </div>
</div>

<script>
const DATA=__DATA__,PROTO=__PROTO__,REGIONS=__REGIONS__,NETWORKS=__NETWORKS__,TLS=__TLS__;
const colors=['#3fb950','#58a6ff','#d29922','#f778ba','#a371f7','#39c5cf','#ff7b72','#7ee787','#79c0ff','#ffa657'];
function pie(id,l,v){new Chart(document.getElementById(id),{type:'doughnut',data:{labels:l,datasets:[{data:v,backgroundColor:colors,borderColor:'#1a2129',borderWidth:2}]},options:{plugins:{legend:{position:'right',labels:{color:'#e6edf3',boxWidth:12,font:{size:11}}}},cutout:'55%',maintainAspectRatio:false}})}
function bar(id,l,v){new Chart(document.getElementById(id),{type:'bar',data:{labels:l,datasets:[{data:v,backgroundColor:'#58a6ff',borderRadius:4}]},options:{plugins:{legend:{display:false}},scales:{x:{ticks:{color:'#8b98a5'},grid:{display:false}},y:{ticks:{color:'#8b98a5'},grid:{color:'#2a333d'}}},maintainAspectRatio:false}})}
pie('protoChart',Object.keys(PROTO),Object.values(PROTO));
bar('regionChart',REGIONS.map(x=>x[0]),REGIONS.map(x=>x[1]));
const net=Object.entries(NETWORKS).sort((a,b)=>b[1]-a[1]).slice(0,8);bar('netChart',net.map(x=>x[0]||'未标注'),net.map(x=>x[1]));
const tls=Object.entries(TLS).sort((a,b)=>b[1]-a[1]);pie('tlsChart',tls.map(x=>x[0]||'无/未标注'),tls.map(x=>x[1]));
const prots=[...new Set(DATA.map(r=>r.protocol))].sort();prots.forEach(p=>{const o=document.createElement('option');o.textContent=p;document.getElementById('fp').appendChild(o)});
const regs=[...new Set(DATA.map(r=>r.region))].sort();regs.forEach(r=>{const o=document.createElement('option');o.textContent=r;document.getElementById('fr').appendChild(o)});
const tbody=document.getElementById('tbody');
function render(limit=300){
  const q=document.getElementById('q').value.toLowerCase(),fp=document.getElementById('fp').value,fr=document.getElementById('fr').value;
  const list=DATA.filter(r=>(!q||[r.address,r.port,r.remark,r.network,r.source].join(' ').toLowerCase().includes(q))&&(!fp||r.protocol===fp)&&(!fr||r.region===fr));
  document.getElementById('cnt').textContent=`匹配 ${list.length}，显示 ${Math.min(limit,list.length)}`;
  tbody.innerHTML=list.slice(0,limit).map((r,i)=>`<tr><td>${i+1}</td><td>${r.protocol}</td><td>${r.region}</td><td>${r.address}</td><td>${r.port}</td><td>${r.network}</td><td>${r.tls}</td><td>${r.delay==null?'—':r.delay}</td><td>${r.speed==null?'—':r.speed}</td><td>${r.compat?`<span class="warn" title="需 Xray 核心；用 nodes_v2rayn.txt 导入 V2RayN 会自动预设 Xray">${r.compat}</span>`:''}</td><td>${r.source}</td></tr>`).join('');
}
['q','fp','fr'].forEach(id=>document.getElementById(id).addEventListener(id==='q'?'input':'change',()=>render()));
render();
</script>
</body>
</html>
"""


def dedup_key(r, mode="server"):
    """去重键：默认 server = (协议, 地址, 端口)，保留首次出现；
    exact = 再加上完整链接，区分同主机同端口但凭证/传输参数不同的节点。"""
    if mode == "exact":
        return (r["protocol"], r["address"], r["port"], r.get("link", ""))
    return (r["protocol"], r["address"], r["port"])


# ---------------- 上轮成功节点保留与合并复测 ----------------

PREV_OK_FILE = ".prev_ok.json"


def _is_delay_ok(r):
    """判断记录是否为本轮真连接延迟测试成功的节点。"""
    d = r.get("delay")
    return isinstance(d, (int, float)) and not isinstance(d, bool)


def load_previous_ok(out_dir=None, max_records=20000):
    """读取上一轮延迟测试成功的节点快照，供本轮合并后重新做真连接延迟测试。

    优先使用 .prev_ok.json（保留 _yaml_proxy 等内部字段，使 YAML 来源节点也能复测）；
    若快照不存在则兼容回退到上一轮 nodes.json 中 delay 有效且带 URI 链接的记录。
    """
    out_dir = out_dir or OUT_DIR
    snap = os.path.join(out_dir, PREV_OK_FILE)
    records = []
    if os.path.isfile(snap):
        try:
            with open(snap, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                records = [r for r in data if isinstance(r, dict) and _is_delay_ok(r)
                           and all(k in r for k in ("protocol", "address", "port"))]
        except (OSError, ValueError):
            records = []
    if not records:
        nj = os.path.join(out_dir, "nodes.json")
        if os.path.isfile(nj):
            try:
                with open(nj, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, list):
                    records = [r for r in data if isinstance(r, dict) and _is_delay_ok(r)
                               and r.get("link")
                               and all(k in r for k in ("protocol", "address", "port"))]
            except (OSError, ValueError):
                pass
    return records[:max_records]


def merge_previous_ok(current, previous, dedup_mode="server"):
    """把上轮成功节点合并到本轮去重节点中，按同一 dedup_key 去重，本轮优先。

    返回 (merged, carried_count)；上轮带入的记录标记 _from_prev=True，
    便于本轮复测失败时剔除、成功时统计。
    """
    seen = {dedup_key(r, dedup_mode) for r in current
            if all(k in r for k in ("protocol", "address", "port"))}
    merged = list(current)
    carried = 0
    for r in previous:
        if not all(k in r for k in ("protocol", "address", "port")):
            continue
        key = dedup_key(r, dedup_mode)
        if key in seen:
            continue
        seen.add(key)
        item = dict(r)
        item["_from_prev"] = True
        merged.append(item)
        carried += 1
    return merged, carried


def save_previous_ok(rows, out_dir=None):
    out_dir = out_dir or OUT_DIR
    """保存本轮真连接延迟测试成功的节点快照（含内部字段，供下轮合并复测）。"""
    ok = [r for r in rows if _is_delay_ok(r)]
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, PREV_OK_FILE), "w", encoding="utf-8") as f:
        json.dump(ok, f, ensure_ascii=False, separators=(",", ":"))
    return len(ok)


# ---------------- 数据内容指纹 ----------------

DATA_FILES = ("nodes.txt", "nodes_v2rayn.txt", "nodes.json", "nodes.csv",
              "report.html", "sources_summary.md", "stats.json")


def data_fingerprint(out_dir=OUT_DIR):
    """计算 output/ 中各产物的数据内容指纹，忽略生成时间 generated_at。

    用途：GitHub Actions 每轮重新抓取后，即使节点与统计完全一致，stats.json /
    report.html / sources_summary.md 的 generated_at 也会变化，导致每轮都产生一次
    约 43MB 的数据提交。工作流把本指纹与已提交的 output/.data_hash 对比，
    一致时还原 output/ 并跳过提交；仅当真实数据变化时提交新产物与新指纹。
    """
    # 忽略所有 "YYYY-MM-DD HH:MM:SS UTC+8" 形式的时间戳，避免因生成时间不同
    # 而把完全一致的节点数据误判为变化（各产物时间戳可能来自不同轮次）
    ts_re = re.compile(rb"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC[+-]\d{1,2}")
    stats_path = os.path.join(out_dir, "stats.json")
    ts = ""
    if os.path.isfile(stats_path):
        try:
            with open(stats_path, "r", encoding="utf-8") as f:
                ts = json.load(f).get("generated_at", "")
        except Exception:
            ts = ""
    h = hashlib.sha256()
    for fn in DATA_FILES:
        p = os.path.join(out_dir, fn)
        if not os.path.isfile(p):
            continue
        with open(p, "rb") as f:
            data = f.read()
        data = ts_re.sub(b"", data)
        if ts:
            data = data.replace(ts.encode("utf-8"), b"")
        h.update(fn.encode("utf-8"))
        h.update(b"\0")
        h.update(data)
        h.update(b"\0")
    return h.hexdigest()


# ---------------- 主流程 ----------------

class SharedUrlCache:
    """同轮运行内跨源共享成功订阅正文，避免不同源解析到同一批下游地址时重复抓取。
    仅缓存成功且非空的正文；失败不缓存，以免偶发抖动影响其他源。"""

    def __init__(self):
        self._lock = threading.Lock()
        self._data = {}

    def get(self, url):
        with self._lock:
            return self._data.get(url)

    def put(self, url, text):
        with self._lock:
            self._data[url] = text


def _fetch_extra_url(u, rf, insecure_tls, timeout, retries, url_cache):
    """抓取单个多地址订阅链接，返回 (url, text|None, error)。"""
    if url_cache is not None:
        cached = url_cache.get(u)
        if cached is not None:
            return u, cached, ""
    try:
        t = download(u, reader_fallback=rf, fresh=True, insecure_tls=insecure_tls,
                     timeout=timeout, retries=retries)
        if t and t.strip():
            if url_cache is not None:
                url_cache.put(u, t)
            return u, t, ""
        return u, None, f"{u}:空内容"
    except Exception as e:
        return u, None, f"{u}: {type(e).__name__}: {e}"


def process_source(src, fetch_opts=None, url_cache=None):
    """处理单个数据源，返回 (records, status_dict)。供并发抓取调用。"""
    name = src.get("name", src.get("url", "unknown"))
    print(f"[抓取] {name} ...", flush=True)
    fmt_cfg = src.get("format", "auto")
    src_timeout = src.get("timeout")
    src_retries = src.get("retries")
    opts = fetch_opts or {}
    texts = []
    used_urls = []
    err = None

    if src.get("handler"):
        try:
            texts, used_urls = run_source_handler(src)
        except Exception as e:
            err = f"处理器 {src.get('handler')} 失败: {type(e).__name__}: {e}"
            fb = src.get("fallback")
            if fb:
                try:
                    texts = [download(fb, reader_fallback=bool(src.get("reader_fallback")),
                                      fresh=True, insecure_tls=bool(src.get("insecure_tls")))]
                    used_urls = [fb]
                    err = None
                except Exception as e2:
                    err = f"{err} | 回退失败: {type(e2).__name__}: {e2}"
    else:
        # 动态订阅：先解析发现页，拿到当前有效链接
        if src.get("resolve_from"):
            resolved, real_url, rerr = resolve_dynamic_sub(src)
            if rerr:
                err = rerr
            else:
                print(f"  [动态] {name} 发现页解析到链接: {real_url[:100]}", flush=True)
                src = resolved
        if not err:
            # 多订阅地址：动态解析的 _extra_urls + 配置里静态声明的 extra_urls（如仓库内多个独立订阅文件）
            extra = list(src.get("_extra_urls") or [])
            for u in src.get("extra_urls") or []:
                if u and u not in extra:
                    extra.append(u)
            rf = bool(src.get("reader_fallback"))
            # 源级 timeout/retries 优先，否则按单地址 / 多地址两档预算
            if extra:
                t_o = int(src_timeout if src_timeout is not None else
                          opts.get("multi_url_timeout_s", DEFAULT_MULTI_URL_TIMEOUT_S))
                r_o = int(src_retries if src_retries is not None else
                          opts.get("multi_url_retries", DEFAULT_MULTI_URL_RETRIES))
                urls = [src["url"]] + [u for u in extra if u != src["url"]]
                # 去重同源代码内重复地址
                seen = set()
                urls = [u for u in urls if not (u in seen or seen.add(u))]
                c_o = max(1, int(opts.get("multi_url_concurrency", DEFAULT_MULTI_URL_CONCURRENCY)))
                print(f"  [多地址] {name} 共 {len(urls)} 个链接待抓取（并发 {c_o}，超时 {t_o}s，重试 {r_o}）", flush=True)
                with ThreadPoolExecutor(max_workers=min(c_o, len(urls))) as ex:
                    fetched = list(ex.map(
                        lambda u: _fetch_extra_url(u, rf, bool(src.get("insecure_tls")),
                                                   t_o, r_o, url_cache), urls))
                errors = []
                # 按 urls 原始顺序汇总，保证解析与去重结果确定
                for u, t, e in fetched:
                    if t:
                        texts.append(t)
                        used_urls.append(u)
                    elif e:
                        errors.append(e)
                if errors:
                    print(f"  [警告] {name} {len(errors)} 个地址抓取失败", flush=True)
                    for e in errors[:5]:
                        print(f"    - {e[:240]}", flush=True)
                    if len(errors) > 5:
                        print(f"    - ... 其余 {len(errors) - 5} 条省略", flush=True)
                if not texts:
                    err = " | ".join(errors)
            else:
                t_o = int(src_timeout if src_timeout is not None else
                          opts.get("fetch_timeout_s", DEFAULT_FETCH_TIMEOUT_S))
                r_o = int(src_retries if src_retries is not None else
                          opts.get("fetch_retries", DEFAULT_FETCH_RETRIES))
                text, info = fetch_source(src, timeout=t_o, retries=r_o)
                if text is None:
                    err = info
                else:
                    texts = [text]
                    used_urls = [info]

    if err or not texts:
        print(f"  [失败] {name}: {err or '无内容'}", flush=True)
        return [], {"name": name, "format": src.get("format", "raw"),
                    "status": "失败", "count": 0, "used_url": "", "error": err or "无内容"}

    records = []
    fmts = []
    for t in texts:
        recs, used_fmt = extract_all(t, name, fmt_cfg)
        records.extend(recs)
        fmts.append(used_fmt)
    cnt = len(records)
    fmt_label = "+".join(sorted(set(fmts)))
    used_url = "; ".join(used_urls)
    print(f"  [成功] {name}: 格式={fmt_label}，有效 {cnt} 节点", flush=True)
    return records, {"name": name, "format": fmt_label,
                     "status": "成功", "count": cnt, "used_url": used_url}


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(SOURCES_FILE, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    sources = cfg.get("sources", [])
    # 测速开关（sources.json 顶层 enable_latency / enable_speedtest，缺省为 True 保持原行为）
    enable_latency = cfg.get("enable_latency", True)
    enable_speedtest = cfg.get("enable_speedtest", True)
    # 是否合并上轮延迟测试成功的节点一起做真连接复测（默认开启，可用环境变量覆盖）
    env_keep = os.environ.get("KEEP_PREV_SUCCESSFUL")
    if env_keep is None:
        keep_prev = bool(cfg.get("keep_prev_successful", True))
    else:
        keep_prev = env_keep.strip().lower() in ("1", "true", "yes", "on")
    workers = max(1, min(int(os.environ.get("SOURCE_WORKERS", "8")), len(sources) or 1))
    fetch_opts = {
        "fetch_timeout_s": int(cfg.get("fetch_timeout_s", DEFAULT_FETCH_TIMEOUT_S)),
        "fetch_retries": int(cfg.get("fetch_retries", DEFAULT_FETCH_RETRIES)),
        "multi_url_timeout_s": int(cfg.get("multi_url_timeout_s", DEFAULT_MULTI_URL_TIMEOUT_S)),
        "multi_url_retries": int(cfg.get("multi_url_retries", DEFAULT_MULTI_URL_RETRIES)),
        "multi_url_concurrency": int(cfg.get("multi_url_concurrency", DEFAULT_MULTI_URL_CONCURRENCY)),
    }
    print(f"[抓取] 共 {len(sources)} 个源，并发 {workers}；多地址并发 "
          f"{fetch_opts['multi_url_concurrency']}，单地址超时 {fetch_opts['multi_url_timeout_s']}s / "
          f"重试 {fetch_opts['multi_url_retries']}", flush=True)

    # 源级并发抓取，但按 sources.json 原始顺序汇总结果，保证去重时“保留首次出现”的确定性
    url_cache = SharedUrlCache()
    results = [None] * len(sources)
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(process_source, src, fetch_opts, url_cache): i for i, src in enumerate(sources)}
        for fut in as_completed(futs):
            i = futs[fut]
            try:
                results[i] = fut.result()
            except Exception as e:
                nm = sources[i].get("name", "unknown")
                results[i] = ([], {"name": nm, "format": sources[i].get("format", "raw"),
                                   "status": "失败", "count": 0, "used_url": "",
                                   "error": f"未捕获异常: {type(e).__name__}: {e}"})
    all_rows = []
    source_status = []
    for recs, status in results:
        all_rows.extend(recs)
        source_status.append(status)

    if not all_rows:
        print("[错误] 未抓取到任何有效节点。", file=sys.stderr)
        sys.exit(1)

    # 全局去重，保留首次出现（含来源信息）；默认 server 模式，可用 sources.json 顶层
    # dedup_mode="exact" 或环境变量 DEDUP_MODE=exact 区分同主机同端口的不同链接
    dedup_mode = os.environ.get("DEDUP_MODE") or cfg.get("dedup_mode", "server")
    seen = set()
    unique = []
    for r in all_rows:
        key = dedup_key(r, dedup_mode)
        if key in seen:
            continue
        seen.add(key)
        unique.append(r)
    fetched_unique = len(unique)

    # 合并上一轮延迟测试成功的节点：与本轮节点一起做真连接延迟复测，
    # 避免源站临时下线导致稳定节点被误删。上轮独有节点在复测成功后并入输出。
    prev_ok = load_previous_ok() if (enable_latency and keep_prev) else []
    carried_into_test = 0
    if prev_ok:
        unique, carried_into_test = merge_previous_ok(unique, prev_ok, dedup_mode)
        print(f"[合并] 上轮延迟成功 {len(prev_ok)} 条 → 补充带入 {carried_into_test} 条，"
              f"合并待测 {len(unique)} 条", flush=True)

    print(f"\n[测速开关] 延迟测速={'开' if enable_latency else '关'}，下载测速={'开' if enable_speedtest else '关'}", flush=True)

    # 延迟口径（sources.json 顶层 latency_mode，默认 http）：
    #   http  ：mihomo + xray 双内核访问 generate_204 的真连接测速（含 UDP/QUIC 协议）；
    #   tcping：直连节点 address:port 做 TCP 三次握手，不经代理内核、不发起 HTTP 请求。
    # 两个 measure 均直接写回同一 rec 对象的 delay 字段。
    latency_mode = str(cfg.get("latency_mode", "http")).lower()
    if latency_mode not in ("tcping", "http"):
        raise ValueError(f"未知 latency_mode: {latency_mode}")
    if enable_latency:
        if latency_mode == "tcping":
            print("\n[测速] 开始 TCPing 延迟测速（直连节点 address:port 的 TCP 握手）...", flush=True)
            t_o = int(cfg.get("tcping_timeout_ms", tcping.DEFAULT_TIMEOUT_MS))
            c_o = int(cfg.get("tcping_concurrency", tcping.DEFAULT_CONCURRENCY))
            latency_combined = tcping.measure(unique, timeout_ms=t_o, concurrency=c_o,
                                              log=lambda msg, **kw: print(msg, flush=True))
            total_lat = latency_combined.get("total", 0)
            ok_lat = latency_combined.get("ok", 0)
        else:
            print("\n[测速] 开始延迟测速（mihomo + xray 双内核访问 generate_204）...", flush=True)
            xray_idx = {i for i, r in enumerate(unique) if xray.needs_xray(r) and xray.xray_supported(r)}
            xray_rows = [unique[i] for i in sorted(xray_idx)]
            mihomo_rows = [r for i, r in enumerate(unique) if i not in xray_idx]
            print(f"  [分工] xray {len(xray_rows)} 个 / mihomo {len(mihomo_rows)} 个", flush=True)
            latency_summary = latency.measure(mihomo_rows, download, log=lambda msg, **kw: print(msg, flush=True))
            xray_summary = {"engine": "xray", "total": 0, "tested": 0, "ok": 0, "skipped": 0}
            if xray_rows:
                xray_summary = xray.measure(xray_rows, download, log=lambda msg, **kw: print(msg, flush=True))
            total_lat = latency_summary.get("total", 0) + xray_summary.get("total", 0)
            ok_lat = latency_summary.get("ok", 0) + xray_summary.get("ok", 0)
            latency_combined = dict(latency_summary)
            latency_combined["total"] = total_lat
            latency_combined["ok"] = ok_lat
            latency_combined["engines"] = {"mihomo": latency_summary, "xray": xray_summary}
    else:
        print("[测速] 延迟测速已停用，跳过。", flush=True)
        latency_summary = {"engine": "mihomo", "total": 0, "tested": 0, "ok": 0, "skipped": 0, "disabled": True}
        xray_summary = {"engine": "xray", "total": 0, "tested": 0, "ok": 0, "skipped": 0, "disabled": True}
        total_lat = 0
        ok_lat = 0
        latency_combined = dict(latency_summary)
        latency_combined["total"] = 0
        latency_combined["ok"] = 0
        latency_combined["engines"] = {"mihomo": latency_summary, "xray": xray_summary}

    # 下载速度测速：仅对延迟可连通的节点测速（结果写回每条记录的 speed 字段）。
    if enable_speedtest:
        speed_summary = speedtest.measure_speed(unique, download, log=lambda msg, **kw: print(msg, flush=True))
    else:
        print("[测速] 下载速度测速已停用，跳过。", flush=True)
        speed_summary = {"total": 0, "eligible": 0, "tested": 0, "ok": 0, "failed": 0, "disabled": True}

    # 上轮带入但本轮真连接复测失败的节点不写入输出；复测成功的节点合并保留
    carried_failed = 0
    if carried_into_test:
        carried_failed = sum(1 for r in unique if r.get("_from_prev") and not _is_delay_ok(r))
        if carried_failed:
            unique = [r for r in unique if not r.get("_from_prev") or _is_delay_ok(r)]
    carried_ok = carried_into_test - carried_failed
    # 保存本轮真连接延迟成功的节点快照（含内部字段，供下轮合并复测）
    prev_ok_saved = save_previous_ok(unique) if enable_latency else 0
    carry_over = {
        "enabled": bool(enable_latency and keep_prev),
        "previous_ok": len(prev_ok),
        "carried_into_test": carried_into_test,
        "carried_ok": carried_ok,
        "carried_failed": carried_failed,
        "saved_ok": prev_ok_saved,
    }
    if enable_latency:
        latency_combined["carry_over"] = carry_over
    # 统计基于最终输出集合（已剔除带入但复测失败的上轮节点）
    protocols = Counter(r["protocol"] for r in unique)
    regions = Counter(r["region"] for r in unique)
    networks = Counter((r["network"] or "未标注") for r in unique)
    tlsmap = Counter((r["tls"] or "无/未标注") for r in unique)
    # 剔除内部字段（_yaml_proxy / _singbox / _xray / _delay_err / _xray_err 等），保留 delay
    public_rows = [{k: v for k, v in r.items() if not k.startswith("_")} for r in unique]

    tz = timezone(timedelta(hours=8))
    generated_at = datetime.now(tz).strftime("%Y-%m-%d %H:%M:%S UTC+8")

    stats = {
        "generated_at": generated_at,
        "total": len(all_rows),
        "unique": len(unique),
        "sources": source_status,
        "protocols": dict(protocols.most_common()),
        "regions": regions.most_common(),
        "networks": {str(k): v for k, v in networks.items()},
        "tls": {str(k): v for k, v in tlsmap.items()},
        "latency": latency_combined,
        "speedtest": speed_summary,
        "testing": {"latency_enabled": enable_latency, "latency_mode": latency_mode,
                    "speedtest_enabled": enable_speedtest},
    }

    # 输出 JSON（紧凑序列化，保留 link、delay、speed，供导入/测速结果使用）
    with open(os.path.join(OUT_DIR, "nodes.json"), "w", encoding="utf-8") as f:
        json.dump(public_rows, f, ensure_ascii=False, separators=(",", ":"))
    # 输出订阅文本：有 URI 链接的记录全部写入；延迟测速开启时仅保留可连通节点（原行为），
    # 关闭时输出全部去重节点。无 URI 链接的记录（Clash YAML 来源）无法写入订阅文本，跳过。
    def _subscribable(r):
        if not r.get("link"):
            return False
        if enable_latency and not isinstance(r.get("delay"), (int, float)):
            return False
        return True

    with open(os.path.join(OUT_DIR, "nodes.txt"), "w", encoding="utf-8") as f:
        for r in public_rows:
            if _subscribable(r):
                f.write(r["link"] + "\n")
    # 输出 V2RayN 专用订阅：需预设核心的节点改写为 v2rayn:// 内部链接，其余保持标准链接。
    #   (1) xhttp/kcp/xdrive/splithttp：sing-box 不支持，预设 Xray(CoreType=2)；
    #   (2) 命中 InsecureNodeChecker 的节点（VLESS/Trojan + 公网 + 无 TLS/REALITY/加密）：
    #       V2RayN 8.0.6 会拒绝此类节点走 Xray（"运行 Core 失败"），改预设
    #       sing_box(CoreType=24) 即可正常启动。该检查仅对 Xray 生效。
    # V2RayN 支持标准链接与内部链接混合导入；其他客户端请继续使用 nodes.txt。
    v2rayn_count = 0
    singbox_count = 0
    with open(os.path.join(OUT_DIR, "nodes_v2rayn.txt"), "w", encoding="utf-8") as f:
        for r in public_rows:
            if not _subscribable(r):
                continue
            link = r["link"]
            if v2raynlink.needs_xray_link(r.get("network")):
                inner = v2raynlink.to_v2rayn_link(link, core_type=v2raynlink.CORE_XRAY)
                if inner:
                    link = inner
                    v2rayn_count += 1
            elif v2raynlink.needs_singbox_protocol_link(link):
                # anytls/tuic：sing-box 专用协议，Xray 不支持，预设 sing_box 核心
                inner = v2raynlink.to_v2rayn_link(link, core_type=v2raynlink.CORE_SINGBOX)
                if inner:
                    link = inner
                    singbox_count += 1
            elif v2raynlink.needs_singbox_link(r):
                inner = v2raynlink.to_v2rayn_link(link, core_type=v2raynlink.CORE_SINGBOX)
                if inner:
                    link = inner
                    singbox_count += 1
            f.write(link + "\n")
    # 输出 CSV
    with open(os.path.join(OUT_DIR, "nodes.csv"), "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["协议", "地区", "备注", "地址", "端口", "传输", "安全层", "延迟(ms)", "速度(KB/s)", "来源", "链接"])
        for r in public_rows:
            w.writerow([r["protocol"], r["region"], r["remark"], r["address"], r["port"],
                        r["network"], r["tls"], r.get("delay") if r.get("delay") is not None else "",
                        r.get("speed") if r.get("speed") is not None else "",
                        r["source"], r["link"]])
    # 统计
    with open(os.path.join(OUT_DIR, "stats.json"), "w", encoding="utf-8") as f:
        json.dump(stats, f, ensure_ascii=False, indent=2)
    # 报告
    with open(os.path.join(OUT_DIR, "report.html"), "w", encoding="utf-8") as f:
        f.write(build_report(public_rows, stats, generated_at))
    # 订阅源汇总（每个订阅的订阅源地址一览）
    with open(os.path.join(OUT_DIR, "sources_summary.md"), "w", encoding="utf-8") as f:
        f.write(build_sources_summary(sources, stats, generated_at))

    print("\n=== 完成 ===")
    print(f"抓取 {len(all_rows)} 条 → 本轮去重 {fetched_unique} 条 → 合并后 {len(unique)} 条")
    print(f"协议: {stats['protocols']}")
    print(f"地区 TOP5: {stats['regions'][:5]}")
    if enable_latency:
        if latency_mode == "tcping":
            print(f"TCPing 延迟测速: 可连通 {ok_lat}/{total_lat}")
        else:
            print(f"延迟测速: 可连通 {ok_lat}/{total_lat}（mihomo {latency_summary.get('ok', 0)}"
                  f"+ xray {xray_summary.get('ok', 0)}）")
        print(f"上轮成功保留: 带回 {carried_into_test} 条 → 复测保留 {carried_ok} 条，"
              f"剔除 {carried_failed} 条，快照保存 {prev_ok_saved} 条")
    else:
        print("延迟测速: 已停用（enable_latency=false）")
    if enable_speedtest:
        print(f"下载测速: 成功 {speed_summary.get('ok', 0)}/{speed_summary.get('tested', 0)}"
              f"（可测 {speed_summary.get('eligible', 0)}，失败 {speed_summary.get('failed', 0)}）"
              f"{'；错误: ' + speed_summary['error'] if speed_summary.get('error') else ''}")
    else:
        print("下载测速: 已停用（enable_speedtest=false）")
    print(f"nodes.txt 节点数: {sum(1 for r in public_rows if _subscribable(r))}")
    print(f"nodes_v2rayn.txt 预设 Xray 核心的 Xray-only 节点: {v2rayn_count}")
    print(f"nodes_v2rayn.txt 预设 sing_box 核心（避开不安全检查）的节点: {singbox_count}")
    print(f"输出目录: {OUT_DIR}")


if __name__ == "__main__":
    main()
