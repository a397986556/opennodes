#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
节点延迟测速（mihomo 内核）
==========================
把聚合得到的节点转换成 mihomo(Clash.Meta) 的 proxies 配置，启动本地 mihomo 内核，
逐个节点经 https://www.google.com/generate_204 真实访问并测量延迟（毫秒）。
无法转换/无法访问的节点延迟记为 None。

设计要点：
  - 只依赖 Python 标准库 + 单个 mihomo 可执行文件（Linux 由脚本自行下载，Windows 可用环境变量 MIHOMO_BIN 指定）
  - 所有节点一次性写入配置；若 mihomo 校验报某个 proxy 非法，自动剔除后重试
  - 通过 mihomo 的 REST API /proxies/{name}/delay 并发测速
"""

import base64
import json
import os
import platform
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit, parse_qs, unquote, quote

import kernel_integrity

DEFAULT_TARGET = "https://www.google.com/generate_204"
DEFAULT_TIMEOUT_MS = 3000
DEFAULT_CONCURRENCY = 256
MIHOMO_REPO = "MetaCubeX/mihomo"
GH_PROXY = "https://gh-proxy.com/"
GH_PROXY_ALT = "https://gh-proxy.org/"


def _switch_gh_proxy(url):
    """在 gh-proxy.com / gh-proxy.org 之间切换；非 gh-proxy 地址原样返回。"""
    if "gh-proxy.com/" in url:
        return url.replace("gh-proxy.com/", "gh-proxy.org/", 1)
    if "gh-proxy.org/" in url:
        return url.replace("gh-proxy.org/", "gh-proxy.com/", 1)
    return url

FINGERPRINTS = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random"}

SS_CIPHERS = {
    "none", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
    "rc4-md5", "chacha20-ietf", "xchacha20", "aes-128-ccm", "aes-256-ccm",
    "aes-128-gcm-siv", "aes-256-gcm-siv",
}

SSR_PROTOCOLS = {"origin", "auth_sha1_v4", "auth_aes128_md5", "auth_aes128_sha1", "auth_chain_a", "auth_chain_b"}
SSR_OBFS = {"plain", "http_simple", "http_post", "random_head", "tls1.2_ticket_auth", "tls1.2_ticket_fastauth"}

VMESS_CIPHERS = {"auto", "aes-128-gcm", "chacha20-poly1305", "none"}


# ---------------- 基础工具 ----------------

def _b64decode(s):
    """urlsafe/base64 容错解码，返回 bytes 或 None。"""
    if not s:
        return None
    s = s.strip().replace("-", "+").replace("_", "/").replace("\n", "").replace("\r", "")
    s = s.rstrip("=")
    pad = "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s + pad)
    except Exception:
        return None


def _b64json(s):
    """vmess base64 json 解码，带行尾粘连容错（与 fetch.b64json 一致，最多裁掉尾部 9 个粘连字符）。"""
    if not s:
        return None
    s = s.strip().replace("-", "+").replace("_", "/")
    for cut in range(0, 10):
        cand = s[: len(s) - cut] if cut else s
        raw = _b64decode(cand)
        if not raw:
            continue
        try:
            obj = json.loads(raw.decode("utf-8", "replace"))
            if isinstance(obj, dict):
                return obj
        except Exception:
            continue
    return None


def _q1(q, key, default=""):
    v = q.get(key)
    if not v:
        return default
    return (v[0] or "").strip()


def _truthy(v):
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _to_port(v):
    try:
        p = int(str(v).strip())
        return p if 1 <= p <= 65535 else None
    except Exception:
        return None


def _to_int(v, default=0):
    try:
        return int(str(v).strip())
    except Exception:
        return default


def _valid_host(host):
    if not host:
        return False
    if " " in host or "/" in host:
        return False
    return True


def _split_hostport(hp):
    """拆分 host:port / [v6]:port。返回 (host, port) 或 (None, None)。"""
    hp = hp.strip().strip("/")
    if hp.startswith("["):
        m = re.match(r"^\[([0-9a-fA-F:]+)\]:(\d+)$", hp)
        if m:
            return m.group(1), _to_port(m.group(2))
        return None, None
    if ":" not in hp:
        return None, None
    host, _, port = hp.rpartition(":")
    return host or None, _to_port(port)


def _split_auth_hostport(link):
    """手工拆分 scheme://userinfo@host:port?query#frag。
    密码里含未编码的 "/" 或 "://" 时 urlsplit 会把 hostname 解析错，这里按最后一个 @ 切分。"""
    body = link.split("://", 1)[1] if "://" in link else link
    body = body.split("#", 1)[0]
    main, _, query = body.partition("?")
    userinfo, sep, hostport = main.rpartition("@")
    if not sep:
        return "", main.split("/", 1)[0], query
    hostport = hostport.strip().split("/", 1)[0]
    return userinfo, hostport, query


def _parse_authority(hp, default_port=None):
    """解析 host:port，缺少端口且提供 default_port 时使用默认端口。"""
    host, port = _split_hostport(hp)
    if host and port:
        return host, port
    h = hp.strip().strip("/")
    if h and ":" not in h and _valid_host(h) and default_port:
        return h, default_port
    return None, None


def _alpn(v):
    if not v:
        return None
    items = [x.strip() for x in str(v).split(",") if x.strip()]
    return items or None


def _split_list(v):
    """逗号分隔的 query 值（如 alpn=h2,http/1.1）在 parse_qs 里会被拆成多个元素。"""
    if isinstance(v, list):
        out = []
        for x in v:
            out.extend(_alpn(x) or [])
        return out or None
    return _alpn(v)


# ---------------- URI -> mihomo proxy ----------------

def _apply_tls(p, sni, skip_cert, fp, alpn):
    if sni and _valid_host(str(sni)):
        p["servername"] = str(sni)
    if skip_cert:
        p["skip-cert-verify"] = True
    if fp and str(fp).lower() in FINGERPRINTS:
        p["client-fingerprint"] = str(fp).lower()
    a = _split_list(alpn)
    if a:
        p["alpn"] = a


def _apply_network_opts(p, net, path="", host="", service="", header_type=""):
    """按传输层写入 mihomo 所需 network 与 *-opts 字段。返回 False 表示不支持的传输。"""
    net = (net or "tcp").strip().lower()
    typ = (header_type or "").strip().lower()
    if net in ("tcp", "raw", "", "none"):
        if typ == "http" and path:
            p["network"] = "http"
            ho = {"path": [path]}
            if host:
                ho["headers"] = {"Host": [h.strip() for h in str(host).split(",") if h.strip()]}
            p["http-opts"] = ho
        # 其余 tcp 保持默认（不写 network 字段）
        return True
    if net in ("ws", "websocket"):
        p["network"] = "ws"
        wo = {}
        if path:
            wo["path"] = path
        if host:
            wo["headers"] = {"Host": host}
        if wo:
            p["ws-opts"] = wo
        return True
    if net == "httpupgrade":
        p["network"] = "ws"
        wo = {"v2ray-http-upgrade": True}
        if path:
            wo["path"] = path
        if host:
            wo["headers"] = {"Host": host}
        p["ws-opts"] = wo
        return True
    if net == "grpc":
        p["network"] = "grpc"
        svc = str(service or path or "").strip("/")
        if svc and svc.lower() not in ("gun", "multi"):
            p["grpc-opts"] = {"grpc-service-name": svc}
        return True
    if net == "h2":
        p["network"] = "h2"
        ho = {}
        if path:
            ho["path"] = path
        if host:
            ho["host"] = [h.strip() for h in str(host).split(",") if h.strip()]
        if ho:
            p["h2-opts"] = ho
        return True
    if net == "xhttp":
        p["network"] = "xhttp"
        xo = {}
        if path:
            xo["path"] = path
        if host:
            xo["host"] = host
        if xo:
            p["xhttp-opts"] = xo
        return True
    if net == "http":
        p["network"] = "http"
        ho = {"path": [path] if path else ["/"]}
        if host:
            ho["headers"] = {"Host": [h.strip() for h in str(host).split(",") if h.strip()]}
        p["http-opts"] = ho
        return True
    return False


def _valid_reality_pbk(pbk):
    if not pbk:
        return False
    raw = _b64decode(pbk)
    return bool(raw) and len(raw) == 32


def parse_vmess(rec, name):
    raw = (rec.get("link") or "")[len("vmess://"):].split("#")[0].strip()
    obj = _b64json(raw)
    if not obj:
        return None
    server = str(obj.get("add") or "").strip()
    port = _to_port(obj.get("port"))
    uid = str(obj.get("id") or "").strip()
    if not _valid_host(server) or not port or not uid:
        return None
    cipher = str(obj.get("scy") or "auto").strip().lower()
    if cipher not in VMESS_CIPHERS:
        cipher = "auto"
    p = {
        "name": name, "type": "vmess", "server": server, "port": port,
        "uuid": uid, "alterId": _to_int(obj.get("aid"), 0), "cipher": cipher, "udp": True,
    }
    tls = str(obj.get("tls") or "").strip().lower()
    if tls in ("tls", "reality", "true", "1", "xtls"):
        p["tls"] = True
        sni = obj.get("sni") or obj.get("host") or server
        skip = _truthy(obj.get("skip-cert-verify")) or _truthy(obj.get("allowInsecure")) or _truthy(obj.get("insecure"))
        _apply_tls(p, sni, skip, obj.get("fp"), obj.get("alpn"))
    net = str(obj.get("net") or "tcp").strip().lower()
    typ = str(obj.get("type") or "none")
    if not _apply_network_opts(p, net, str(obj.get("path") or ""), str(obj.get("host") or ""),
                               str(obj.get("serviceName") or ""), typ):
        return None
    return p


def parse_vless(rec, name):
    u = urlsplit(rec.get("link") or "")
    q = parse_qs(u.query, keep_blank_values=True)
    server = u.hostname or ""
    port = u.port or 443
    uid = unquote(u.username or "")
    if not _valid_host(server) or not _to_port(port) or not uid:
        return None
    enc = _q1(q, "encryption").lower()
    if enc and enc != "none":
        return None  # 后量子加密(vless encryption) mihomo 不支持，跳过
    sec = _q1(q, "security").lower()
    if sec == "false":
        sec = ""
    p = {"name": name, "type": "vless", "server": server, "port": _to_port(port), "uuid": uid, "udp": True}
    if sec in ("tls", "reality", "xtls"):
        p["tls"] = True
        sni = _q1(q, "sni") or _q1(q, "peer") or server
        skip = _truthy(_q1(q, "allowInsecure")) or _truthy(_q1(q, "insecure")) or _truthy(_q1(q, "skip-cert-verify"))
        _apply_tls(p, sni, skip, _q1(q, "fp"), q.get("alpn"))
        if sec == "reality":
            pbk = _q1(q, "pbk")
            sid = _q1(q, "sid")
            if not _valid_reality_pbk(pbk):
                return None
            p["reality-opts"] = {"public-key": pbk}
            if sid:
                p["reality-opts"]["short-id"] = sid
            if "client-fingerprint" not in p:
                p["client-fingerprint"] = "chrome"
    flow = _q1(q, "flow")
    if flow and flow.startswith("xtls-rprx"):
        p["flow"] = flow
    net = _q1(q, "type") or "tcp"
    if not _apply_network_opts(p, net, _q1(q, "path"), _q1(q, "host"),
                               _q1(q, "serviceName"), _q1(q, "headerType")):
        return None
    return p


def parse_trojan(rec, name):
    ui, hp, qs = _split_auth_hostport(rec.get("link") or "")
    q = parse_qs(qs, keep_blank_values=True)
    server, port = _parse_authority(hp, 443)
    pw = unquote(ui)
    if not _valid_host(server) or not port or not pw:
        return None
    p = {
        "name": name, "type": "trojan", "server": server, "port": port,
        "password": pw, "udp": True,
        "sni": _q1(q, "sni") or _q1(q, "peer") or server,
    }
    pbk = _q1(q, "pbk")
    if _q1(q, "security").lower() == "reality" or pbk:
        if not _valid_reality_pbk(pbk):
            return None
        p["reality-opts"] = {"public-key": pbk}
        sid = _q1(q, "sid")
        if sid:
            p["reality-opts"]["short-id"] = sid
        fp = _q1(q, "fp")
        p["client-fingerprint"] = fp.lower() if fp.lower() in FINGERPRINTS else "chrome"
        p.pop("sni", None)
        if _q1(q, "sni"):
            p["servername"] = _q1(q, "sni")
    else:
        if _truthy(_q1(q, "allowInsecure")) or _truthy(_q1(q, "insecure")):
            p["skip-cert-verify"] = True
        fp = _q1(q, "fp")
        if fp.lower() in FINGERPRINTS:
            p["client-fingerprint"] = fp.lower()
        a = _split_list(q.get("alpn"))
        if a:
            p["alpn"] = a
    net = _q1(q, "type") or "tcp"
    if not _apply_network_opts(p, net, _q1(q, "path"), _q1(q, "host"),
                               _q1(q, "serviceName"), _q1(q, "headerType")):
        return None
    return p


def parse_ss(rec, name):
    body = (rec.get("link") or "")[len("ss://"):]
    body = body.split("#", 1)[0]
    main, _, _query = body.partition("?")
    userinfo, sep, hostport = main.rpartition("@")
    if not sep:
        dec = (_b64decode(main) or b"").decode("utf-8", "replace")
        if "@" in dec:
            userinfo, hostport = dec.rsplit("@", 1)
        else:
            method, _, pwd = dec.partition(":")
            # legacy: method:password (无主机信息时无法测速)
            return None
    ui = unquote(userinfo)
    if ":" in ui:
        method, pwd = ui.split(":", 1)
    else:
        dec = (_b64decode(ui) or b"").decode("utf-8", "replace")
        if ":" not in dec:
            return None
        method, pwd = dec.split(":", 1)
    host, port = _split_hostport(hostport)
    method = method.strip().lower()
    if not host or not port or method not in SS_CIPHERS or not pwd:
        return None
    if method.startswith("2022-"):
        raw = _b64decode(pwd)
        want = {"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32,
                "2022-blake3-chacha20-poly1305": 32}.get(method)
        if not raw or (want and len(raw) % want != 0):
            return None
    if not _valid_host(host):
        return None
    return {"name": name, "type": "ss", "server": host, "port": port,
            "cipher": method, "password": pwd, "udp": True}


def parse_ssr(rec, name):
    raw = (rec.get("link") or "")[len("ssr://"):].split("#", 1)[0].strip()
    dec = _b64decode(raw)
    if not dec:
        return None
    text = dec.decode("utf-8", "replace")
    main, _, qs = text.partition("/?")
    if "?" not in text:
        main, _, qs = text.partition("?")
    parts = main.split(":")
    if len(parts) < 6:
        return None
    host = parts[0]
    port = _to_port(parts[1])
    protocol, method, obfs = parts[2], parts[3], parts[4]
    pwd_b64 = ":".join(parts[5:])
    pwd = (_b64decode(pwd_b64) or b"").decode("utf-8", "replace")
    if not host or not port or not pwd:
        return None
    if protocol not in SSR_PROTOCOLS or obfs not in SSR_OBFS or method not in SS_CIPHERS:
        return None
    q = {}
    for item in qs.split("&"):
        if "=" in item:
            k, v = item.split("=", 1)
            d = (_b64decode(v) or b"").decode("utf-8", "replace") if v else ""
            q[k] = d
    p = {"name": name, "type": "ssr", "server": host, "port": port, "cipher": method,
         "password": pwd, "protocol": protocol, "obfs": obfs, "udp": True}
    if q.get("obfsparam"):
        p["obfs-param"] = q["obfsparam"]
    if q.get("protoparam"):
        p["protocol-param"] = q["protoparam"]
    return p


def parse_hysteria2(rec, name):
    ui, hp, qs = _split_auth_hostport(rec.get("link") or "")
    q = parse_qs(qs, keep_blank_values=True)
    server, port = _parse_authority(hp, 443)
    if not _valid_host(server) or not port:
        return None
    pw = unquote(ui) or _q1(q, "password")
    if not pw:
        return None
    p = {
        "name": name, "type": "hysteria2", "server": server, "port": port,
        "password": pw, "sni": _q1(q, "sni") or _q1(q, "peer") or server,
    }
    if _truthy(_q1(q, "insecure")) or _truthy(_q1(q, "allowInsecure")) or _truthy(_q1(q, "skip-cert-verify")):
        p["skip-cert-verify"] = True
    obfs = _q1(q, "obfs")
    if obfs:
        p["obfs"] = obfs
        obfs_pw = _q1(q, "obfs-password")
        if obfs_pw:
            p["obfs-password"] = obfs_pw
    a = _split_list(q.get("alpn"))
    if a:
        p["alpn"] = a
    return p


def parse_anytls(rec, name):
    ui, hp, qs = _split_auth_hostport(rec.get("link") or "")
    q = parse_qs(qs, keep_blank_values=True)
    server, port = _parse_authority(hp, 443)
    pw = unquote(ui) or _q1(q, "username") or _q1(q, "password")
    if not _valid_host(server) or not port or not pw:
        return None
    p = {
        "name": name, "type": "anytls", "server": server, "port": port, "password": pw,
        "sni": _q1(q, "sni") or _q1(q, "peer") or server, "udp": True,
    }
    if _truthy(_q1(q, "insecure")) or _truthy(_q1(q, "allowInsecure")) or _truthy(_q1(q, "skip-cert-verify")):
        p["skip-cert-verify"] = True
    fp = _q1(q, "fp")
    if fp.lower() in FINGERPRINTS:
        p["client-fingerprint"] = fp.lower()
    a = _split_list(q.get("alpn"))
    if a:
        p["alpn"] = a
    return p


def parse_https(rec, name):
    """https:// 形式的 HTTP 代理（TLS）。"""
    u = urlsplit(rec.get("link") or "")
    q = parse_qs(u.query, keep_blank_values=True)
    server = u.hostname or ""
    port = _to_port(u.port or 443)
    if not _valid_host(server) or not port:
        return None
    p = {"name": name, "type": "http", "server": server, "port": port, "tls": True}
    if u.username:
        p["username"] = unquote(u.username)
        if u.password is not None:
            p["password"] = unquote(u.password)
    sni = _q1(q, "sni")
    if sni:
        p["sni"] = sni
    if _truthy(_q1(q, "allowInsecure")) or _truthy(_q1(q, "insecure")):
        p["skip-cert-verify"] = True
    return p


def _parse_reserved(v):
    """把 wireguard 的 reserved 参数转成 mihomo 可接受的 [int,int,int]。
    支持逗号分隔 1~3 字节（如 "187,5,232"、"0"）与 3 字节 base64 字符串。"""
    s = str(v or "").strip()
    if not s:
        return None
    if re.fullmatch(r"\d+(?:,\d+){0,2}", s):
        parts = [int(x) for x in s.split(",")]
        if any(x > 255 for x in parts):
            return None
        return (parts + [0, 0, 0])[:3]
    raw = _b64decode(s)
    if raw and len(raw) == 3:
        return list(raw)
    return None


def parse_tuic(rec, name):
    """tuic://uuid:password@host:port?... -> mihomo tuic proxy。"""
    ui, hp, qs = _split_auth_hostport(rec.get("link") or "")
    q = parse_qs(qs, keep_blank_values=True)
    server, port = _parse_authority(hp, 443)
    uuid, _, password = unquote(ui).partition(":")
    uuid, password = uuid.strip(), password.strip()
    if not _valid_host(server) or not port or not uuid or not password:
        return None
    p = {
        "name": name, "type": "tuic", "server": server, "port": port,
        "uuid": uuid, "password": password,
        "sni": _q1(q, "sni") or _q1(q, "servername") or _q1(q, "peer") or server,
    }
    a = _split_list(q.get("alpn"))
    if a:
        p["alpn"] = a
    cc = (_q1(q, "congestion_control") or _q1(q, "congestion_controller")).lower()
    if cc in ("cubic", "bbr", "new-reno"):
        p["congestion-control"] = cc
    relay = _q1(q, "udp_relay_mode").lower()
    if relay in ("native", "quic"):
        p["udp-relay-mode"] = relay
    if any(_truthy(_q1(q, k)) for k in ("allow_insecure", "insecure", "allowInsecure")):
        p["skip-cert-verify"] = True
    if _truthy(_q1(q, "reduce_rtt")):
        p["reduce-rtt"] = True
    return p


def parse_wireguard(rec, name):
    """wireguard://private-key@host:port?publickey=...&address=... -> mihomo wireguard proxy。"""
    ui, hp, qs = _split_auth_hostport(rec.get("link") or "")
    q = parse_qs(qs, keep_blank_values=True)
    server, port = _parse_authority(hp)
    private_key = unquote(ui).strip()
    public_key = unquote(_q1(q, "publickey") or _q1(q, "public_key")).strip()
    address = unquote(_q1(q, "address") or _q1(q, "addre")).strip()
    # mihomo 的 wireguard 必须有服务端公钥与客户端地址，缺失则无法建连
    if not _valid_host(server) or not port or not private_key or not public_key or not address:
        return None
    client_ip = address.split(",")[0].strip().split("/")[0].strip()
    if not client_ip:
        return None
    p = {
        "name": name, "type": "wireguard", "server": server, "port": port,
        "ip": client_ip, "private-key": private_key, "public-key": public_key,
    }
    mtu = _to_int(_q1(q, "mtu"), 0)
    if 576 <= mtu <= 65535:
        p["mtu"] = mtu
    reserved = _parse_reserved(_q1(q, "reserved"))
    if reserved is not None:
        p["reserved"] = reserved
    psk = unquote(_q1(q, "presharedkey") or _q1(q, "preshared_key")).strip()
    if psk:
        p["preshared-key"] = psk
    ka = _to_int(_q1(q, "keepalive") or _q1(q, "persistent_keepalive"), 0)
    if ka > 0:
        p["persistent-keepalive"] = ka
    return p


def parse_hysteria(rec, name):
    """hysteria (v1)://auth@host:port?upmbps=...&downmbps=... -> mihomo hysteria proxy。"""
    ui, hp, qs = _split_auth_hostport(rec.get("link") or "")
    q = parse_qs(qs, keep_blank_values=True)
    server, port = _parse_authority(hp, 443)
    if not _valid_host(server) or not port:
        return None
    up_v = _q1(q, "upmbps") or _q1(q, "up")
    down_v = _q1(q, "downmbps") or _q1(q, "down")
    up = up_v if (" " in up_v or "bps" in up_v.lower()) else (f"{up_v} Mbps" if up_v else "20 Mbps")
    down = down_v if (" " in down_v or "bps" in down_v.lower()) else (f"{down_v} Mbps" if down_v else "20 Mbps")
    p = {
        "name": name, "type": "hysteria", "server": server, "port": port,
        "up": up, "down": down,
        "sni": _q1(q, "sni") or _q1(q, "servername") or _q1(q, "peer") or server,
    }
    # mihomo 的 auth 字段要求 base64，明文口令须放 auth-str
    auth = unquote(ui) or _q1(q, "auth_str") or _q1(q, "auth") or _q1(q, "password")
    if auth:
        p["auth-str"] = auth
    proto = _q1(q, "protocol").lower()
    if proto in ("udp", "wechat-video", "faketcp"):
        p["protocol"] = proto
    a = _split_list(q.get("alpn"))
    if a:
        p["alpn"] = a
    if any(_truthy(_q1(q, k)) for k in ("insecure", "allowInsecure", "skip-cert-verify")):
        p["skip-cert-verify"] = True
    return p


PARSERS = {
    "vmess": parse_vmess, "vless": parse_vless, "trojan": parse_trojan, "ss": parse_ss,
    "ssr": parse_ssr, "hysteria2": parse_hysteria2, "hy2": parse_hysteria2,
    "anytls": parse_anytls, "https": parse_https,
    "tuic": parse_tuic, "wireguard": parse_wireguard, "hysteria": parse_hysteria,
}


# ---------------- clash YAML proxy dict -> mihomo proxy ----------------

_BOOL_KEYS = ("tls", "udp", "skip-cert-verify", "tfo", "mptcp", "udp-over-tcp", "fast-open", "reality-opts")
_BOOL_REAL = ("tls", "udp", "skip-cert-verify", "tfo", "mptcp", "udp-over-tcp", "fast-open")


def _as_bool(v, default=False):
    if isinstance(v, bool):
        return v
    if v is None:
        return default
    return str(v).strip().lower() in ("true", "1", "yes", "on")


def from_yaml_proxy(raw, name):
    """把 clash YAML 里的 proxy 映射规范化为 mihomo(JSON) 可接受的 dict。"""
    if not isinstance(raw, dict):
        return None
    p = {}
    for k, v in raw.items():
        if k == "name":
            continue
        p[k] = v
    p["name"] = name
    ptype = str(p.get("type") or "").strip().lower()
    if not ptype:
        return None
    p["type"] = ptype
    server = str(p.get("server") or "").strip()
    port = _to_port(p.get("port"))
    if not _valid_host(server) or not port:
        return None
    p["server"] = server
    p["port"] = port
    for k in _BOOL_REAL:
        if k in p:
            p[k] = _as_bool(p[k])
    if "alterId" in p:
        p["alterId"] = _to_int(p["alterId"], 0)
    if "alterid" in p:
        p["alterId"] = _to_int(p.pop("alterid"), 0)
    if isinstance(p.get("alpn"), str):
        a = _split_list(p["alpn"])
        if a:
            p["alpn"] = a
        else:
            p.pop("alpn", None)
    ws = p.get("ws-opts")
    if isinstance(ws, dict) and isinstance(ws.get("headers"), dict):
        hd = {}
        for hk, hv in ws["headers"].items():
            hd["Host" if hk.lower() == "host" else hk] = hv
        ws["headers"] = hd
    # 去掉空串值（如 sni: ""），避免个别字段被 mihomo 当作非法
    for k in list(p.keys()):
        if p[k] == "" and k not in ("password", "username"):
            p.pop(k)
    # 非 PEM 的 ca / ca-str 会让 mihomo 报 "inline <ca> block is not PEM"，
    # 剔除该字段改用系统 CA，避免单个畸形证书字段导致整份配置无法校验。
    for k in ("ca", "ca-str"):
        v = p.get(k)
        if isinstance(v, str) and ("-----BEGIN CERTIFICATE-----" not in v or "-----END CERTIFICATE-----" not in v):
            p.pop(k, None)
    if ptype == "ss" and str(p.get("cipher", "")).lower() not in SS_CIPHERS:
        return None
    return p


_UNSUPPORTED_YAML_TYPES = {"openvpn"}


def to_proxy(rec, name):
    """把一条节点记录转换为 mihomo proxy dict；无法转换返回 None。"""
    raw = rec.get("_yaml_proxy")
    if isinstance(raw, dict):
        if str(raw.get("type") or "").strip().lower() in _UNSUPPORTED_YAML_TYPES:
            return None
        return from_yaml_proxy(raw, name)
    link = rec.get("link") or ""
    proto = (rec.get("protocol") or "").lower()
    fn = PARSERS.get(proto)
    if not fn or "://" not in link:
        return None
    try:
        return fn(rec, name)
    except Exception:
        return None


# ---------------- mihomo 二进制 ----------------

def _platform_asset(version):
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    if not arch:
        return None
    if system == "linux":
        return f"mihomo-linux-{arch}-v1-v{version}.gz"
    if system == "darwin":
        return f"mihomo-darwin-{arch}-v{version}.gz"
    if system == "windows":
        return f"mihomo-windows-{arch}-v1-v{version}.zip"
    return None


def _latest_mihomo_version(download, log=print):
    api = GH_PROXY + f"https://api.github.com/repos/{MIHOMO_REPO}/releases/latest"
    try:
        data = json.loads(download(api, timeout=30))
        tag = str(data.get("tag_name") or "").lstrip("v")
        if tag:
            return tag
    except Exception as e:
        log(f"  [测速] 查询 mihomo 最新版本失败: {type(e).__name__}: {e}")
    return "1.19.35"


def ensure_mihomo(workdir, download, log=print):
    """返回可执行的 mihomo 路径。优先环境变量 MIHOMO_BIN；否则下载官方发布（经 gh-proxy.com）到 workdir。"""
    env_bin = os.environ.get("MIHOMO_BIN")
    if env_bin and os.path.isfile(env_bin):
        return env_bin
    exe = "mihomo.exe" if platform.system().lower() == "windows" else "mihomo"
    cached = os.path.join(workdir, exe)
    ver_file = os.path.join(workdir, "version.txt")
    want = os.environ.get("MIHOMO_VERSION", "").strip().lstrip("v")
    version = want or _latest_mihomo_version(download, log)
    asset = _platform_asset(version)
    if not asset:
        raise RuntimeError(f"不支持的平台: {platform.system()} {platform.machine()}")
    if os.path.isfile(cached) and os.path.getsize(cached) > 5_000_000 and os.path.isfile(ver_file):
        try:
            have = open(ver_file, "r", encoding="utf-8").read().strip()
        except Exception:
            have = ""
        if not want or want == have:
            try:
                with open(cached, "rb") as f:
                    kernel_integrity.verify_binary("mihomo", version, asset, f.read(), "MIHOMO_SHA256")
            except RuntimeError as e:
                log(f"  [测速] 缓存 mihomo 校验失败，重新下载: {e}", flush=True)
            else:
                return cached
    os.makedirs(workdir, exist_ok=True)
    url = f"https://github.com/{MIHOMO_REPO}/releases/download/v{version}/{asset}"
    # 只走 gh-proxy（主域名失败自动切备用域名），不再直连 github.com
    urls = [GH_PROXY + url, GH_PROXY_ALT + url]
    last_err = None
    system = platform.system().lower()
    for u in urls:
        try:
            log(f"  [测速] 下载 mihomo v{version}: {u[:100]} ...", flush=True)
            t0 = time.time()
            data = _download_bytes(download, u, timeout=480)
            if asset.endswith(".gz"):
                import gzip
                raw = gzip.decompress(data)
            elif asset.endswith(".zip"):
                import io
                import zipfile
                z = zipfile.ZipFile(io.BytesIO(data))
                names = [n for n in z.namelist() if n.lower().endswith(".exe")]
                if not names:
                    raise RuntimeError("zip 中无 exe")
                raw = z.read(names[0])
            else:
                raw = data
            kernel_integrity.verify_binary("mihomo", version, asset, raw, "MIHOMO_SHA256")
            if system == "linux" and raw[:4] != b"\x7fELF":
                raise RuntimeError(f"下载内容不是 ELF 可执行文件（{len(data)} 字节）")
            if system == "windows" and raw[:2] != b"MZ":
                raise RuntimeError(f"下载内容不是 Windows 可执行文件（{len(data)} 字节）")
            tmp = cached + ".tmp"
            with open(tmp, "wb") as ff:
                ff.write(raw)
            try:
                os.chmod(tmp, 0o755)
            except Exception:
                pass
            os.replace(tmp, cached)
            with open(ver_file, "w", encoding="utf-8") as f:
                f.write(version)
            log(f"  [测速] mihomo v{version} 就绪（{len(raw) / 1048576:.1f} MB，用时 {time.time() - t0:.0f}s）", flush=True)
            return cached
        except Exception as e:
            last_err = e
            log(f"  [测速] 下载失败（{u.split('/')[2]}）: {type(e).__name__}: {e}", flush=True)
    raise RuntimeError(f"mihomo 下载失败: {type(last_err).__name__}: {last_err}")


def _download_bytes(download, url, timeout=480):
    """下载二进制。download() 返回 str（按文本解码会破坏二进制），所以这里用 curl/urllib 取 bytes。
    curl 支持断点续传与自动重试，适合 gh-proxy.com 下载 20MB+ 的 Release 文件。"""
    errors = []
    curl = shutil.which("curl")
    tmpdir = tempfile.mkdtemp(prefix="mihomo-dl-")
    part = os.path.join(tmpdir, "payload.bin")
    try:
        if curl:
            for attempt in range(3):
                try:
                    if attempt == 2 and os.path.isfile(part):
                        os.remove(part)  # 第三次尝试放弃续传，重新完整下载
                    cmd = [curl, "-4", *(["--ssl-no-revoke"] if os.name == "nt" else []),
                           "-L", "--connect-timeout", "20",
                           "--max-time", str(int(timeout)),
                           "--retry", "2", "--retry-delay", "3",
                           "-C", "-", "-sS", "-A", "Mozilla/5.0 (ProxyAggregator latency)",
                           "-o", part, url]
                    res = subprocess.run(cmd, capture_output=True, timeout=timeout + 60)
                    if res.returncode == 0 and os.path.isfile(part) and os.path.getsize(part) > 0:
                        with open(part, "rb") as pf:
                            return pf.read()
                    err = (res.stderr or b"").decode("utf-8", "replace").strip()
                    errors.append(f"curl#{attempt + 1} rc={res.returncode}: {err[-160:]}")
                except Exception as e:
                    errors.append(f"curl#{attempt + 1}: {type(e).__name__}: {e}")
        ctx = ssl.create_default_context()
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (ProxyAggregator latency)"})
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                return r.read()
        except Exception as e:
            errors.append(f"urllib: {type(e).__name__}: {e}")
        raise RuntimeError(" | ".join(errors))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# ---------------- 启动内核 & 测速 ----------------

def _free_port():
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _validate_config(binary, rundir, cfg_path, cwd):
    """调用 mihomo -t 校验配置。返回 (ok, bad_indices, message)。"""
    res = subprocess.run([binary, "-t", "-d", rundir, "-f", cfg_path],
                         capture_output=True, text=True, timeout=180, cwd=cwd)
    out = (res.stdout or "") + "\n" + (res.stderr or "")
    if res.returncode == 0 and "test is successful" in out:
        return True, [], ""
    bad = [int(i) for i in re.findall(r"proxy (\d+):", out)]
    msg = ""
    for line in out.splitlines():
        if "level=error" in line or "level=fatal" in line:
            msg = line.strip()[-300:]
            break
    return False, bad, msg or out.strip()[-300:]


_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _proxy_delay(port, name, target, timeout_ms, http_timeout):
    url = (f"http://127.0.0.1:{port}/proxies/{quote(name, safe='')}/delay"
           f"?timeout={int(timeout_ms)}&url={quote(target, safe='')}")
    try:
        with _LOCAL_OPENER.open(url, timeout=http_timeout) as r:
            body = r.read().decode("utf-8", "replace")
            data = json.loads(body)
            delay = data.get("delay")
            if isinstance(delay, (int, float)) and delay > 0:
                return int(delay), ""
            return None, "无延迟数据"
    except urllib.error.HTTPError as e:
        try:
            detail = e.read().decode("utf-8", "replace")
            msg = json.loads(detail).get("message") or detail
        except Exception:
            msg = str(e)
        return None, f"HTTP {e.code}: {str(msg)[:120]}"
    except Exception as e:
        return None, f"{type(e).__name__}: {str(e)[:100]}"


def _sanitize_proxy(obj):
    """递归剔除字段值中的 C0/C1 控制字符。

    部分订阅把中文 path/host 双重 URL 编码，解码后会出现 0x81/0x90 等 C1 字节；
    mihomo 以 YAML 解析配置时会直接报 "yaml: control characters are not allowed"
    并拒绝整份配置（不属于逐 proxy 校验错误，无法按索引剔除）。在生成配置前
    统一清洗，保证单个节点的脏字符不会拖垮全量测速。
    """
    if isinstance(obj, str):
        return "".join(c for c in obj if ord(c) >= 0x20 and not (0x7f <= ord(c) <= 0x9f))
    if isinstance(obj, dict):
        return {k: _sanitize_proxy(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_proxy(v) for v in obj]
    return obj


def run_probe(binary, proxies, records_idx, target, timeout_ms, concurrency, log=print):
    """启动 mihomo 并并发测速。proxies: [(rec_idx, proxy_dict)]（proxy_dict 的 name 已按索引命名）。
    返回 {rec_idx: (delay_ms|None, error)}，或抛出 RuntimeError（内核无法启动）。"""
    proxies = [(i, _sanitize_proxy(p)) for i, p in proxies]
    rundir = tempfile.mkdtemp(prefix="mihomo-run-")
    ctrl_port = _free_port()
    cfg = {
        "mixed-port": 0,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "warning",
        "ipv6": False,
        "external-controller": f"127.0.0.1:{ctrl_port}",
        "secret": "",
        "proxies": [p for _, p in proxies],
        "rules": ["MATCH,DIRECT"],
    }
    cfg_path = os.path.join(rundir, "config.json")
    # 配置校验：若个别 proxy 非法，mihomo 会报 "proxy <i>: ..."，剔除后重试
    active = list(proxies)
    dropped_records = []
    last_msg = ""
    for attempt in range(120):
        with open(cfg_path, "w", encoding="utf-8") as f:
            cfg["proxies"] = [p for _, p in active]
            json.dump(cfg, f, ensure_ascii=False)
        ok, bad, msg = _validate_config(binary, rundir, cfg_path, rundir)
        if ok:
            break
        if not bad:
            raise RuntimeError(f"mihomo 配置校验失败: {msg}")
        badset = set(bad)
        if any(i >= len(active) for i in badset):
            raise RuntimeError(f"mihomo 配置校验失败: {msg}")
        dropped = 0
        for i in sorted(badset, reverse=True):
            rec_idx, _p = active.pop(i)
            dropped_records.append(rec_idx)
            dropped += 1
        last_msg = msg
        log(f"  [测速] 配置校验剔除 {dropped} 个非法 proxy: {msg[:160]}")
    else:
        raise RuntimeError(f"mihomo 配置多次校验仍未通过: {last_msg[:160]}")

    log_file = open(os.path.join(rundir, "mihomo.log"), "wb")
    proc = subprocess.Popen([binary, "-d", rundir, "-f", cfg_path], stdout=log_file, stderr=subprocess.STDOUT, cwd=rundir)
    try:
        # 等待控制器就绪
        ready = False
        deadline = time.time() + 90
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            try:
                with _LOCAL_OPENER.open(f"http://127.0.0.1:{ctrl_port}/version", timeout=2) as r:
                    if r.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.3)
        if not ready:
            log_file.flush()
            tail = ""
            try:
                tail = open(os.path.join(rundir, "mihomo.log"), "rb").read()[-500:].decode("utf-8", "replace")
            except Exception:
                pass
            raise RuntimeError(f"mihomo 内核未能启动: {tail.strip()[-300:]}")

        names = [(rec_idx, p["name"]) for rec_idx, p in active]
        total = len(names)
        results = {rec_idx: (None, f"配置校验未通过: {last_msg[:100]}") for rec_idx in dropped_records}
        if dropped_records:
            log(f"  [测速] 配置校验共剔除 {len(dropped_records)} 个非法节点，不参与测速")
        http_timeout = timeout_ms / 1000.0 + 8
        log(f"  [测速] 开始测速 {total} 个节点（并发 {concurrency}，超时 {timeout_ms}ms，目标 {target}）...", flush=True)
        t0 = time.time()
        last_report = 0
        done = 0
        with ThreadPoolExecutor(max_workers=concurrency) as ex:
            futs = {ex.submit(_proxy_delay, ctrl_port, nm, target, timeout_ms, http_timeout): rec_idx
                    for rec_idx, nm in names}
            for fut in __import__("concurrent.futures").futures.as_completed(futs):
                rec_idx = futs[fut]
                try:
                    results[rec_idx] = fut.result()
                except Exception as e:
                    results[rec_idx] = (None, f"{type(e).__name__}: {e}")
                done += 1
                if done - last_report >= 1000 or done == total:
                    last_report = done
                    ok_n = sum(1 for d, _ in results.values() if d is not None)
                    log(f"  [测速] 进度 {done}/{total}，可连通 {ok_n}，用时 {time.time()-t0:.1f}s", flush=True)
        return results
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        log_file.close()
        # 保留日志便于排障，其余目录清掉
        shutil.rmtree(rundir, ignore_errors=True)


def measure(records, download, target=DEFAULT_TARGET, timeout_ms=DEFAULT_TIMEOUT_MS,
            concurrency=DEFAULT_CONCURRENCY, cache_dir=None, log=print):
    """对节点列表测延迟，给每条记录写入 delay(ms|None) 与 _delay_err。
    返回可写入 stats.json 的汇总字典。异常时返回带 error 的字典并保持 delay=None。"""
    for r in records:
        r["delay"] = None
        r["_delay_err"] = ""
    summary = {
        "url": target, "timeout_ms": timeout_ms, "concurrency": concurrency,
        "total": len(records), "tested": 0, "ok": 0, "failed": 0, "skipped": 0,
    }
    if not records:
        return summary
    cache_dir = cache_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), ".mihomo")
    try:
        binary = ensure_mihomo(cache_dir, download, log=log)
    except Exception as e:
        msg = f"mihomo 准备失败: {type(e).__name__}: {e}"
        log(f"  [测速] {msg}")
        summary["error"] = msg
        return summary

    proxies = []
    skipped = []
    for i, r in enumerate(records):
        p = to_proxy(r, f"n{i:05d}")
        if p is None:
            skipped.append(i)
            r["_delay_err"] = "无法转换为 mihomo 节点配置"
            continue
        proxies.append((i, p))
    summary["skipped"] = len(skipped)
    summary["tested"] = len(proxies)
    log(f"  [测速] 可测 {len(proxies)} 个，跳过 {len(skipped)} 个（无法转换/缺少必要信息）")

    t_start = time.time()
    try:
        results = run_probe(binary, proxies, None, target, timeout_ms, concurrency, log=log)
    except Exception as e:
        msg = f"{type(e).__name__}: {e}"
        log(f"  [测速] 内核运行失败: {msg}")
        summary["error"] = msg
        return summary

    delays = []
    for rec_idx, (delay, err) in results.items():
        records[rec_idx]["delay"] = delay
        records[rec_idx]["_delay_err"] = err or ""
        if delay is not None:
            delays.append(delay)
        else:
            records[rec_idx]["_delay_err"] = err or "超时/不可达"
    delays.sort()
    ok = len(delays)
    summary["ok"] = ok
    summary["failed"] = len(proxies) - ok
    if ok:
        summary["ok_rate"] = round(ok / len(proxies) * 100, 1)
        summary["min_ms"] = delays[0]
        summary["median_ms"] = delays[len(delays) // 2]
        summary["avg_ms"] = int(sum(delays) / len(delays))
        summary["p90_ms"] = delays[min(len(delays) - 1, int(len(delays) * 0.9))]
        summary["max_ms"] = delays[-1]
        log(f"  [测速] 完成：可连通 {ok}/{len(proxies)}（{summary['ok_rate']}%），"
            f"中位 {summary['median_ms']}ms，最小 {summary['min_ms']}ms，平均 {summary['avg_ms']}ms，"
            f"P90 {summary['p90_ms']}ms，耗时 {time.time() - t_start:.1f}s", flush=True)
    else:
        summary["ok_rate"] = 0.0
        log(f"  [测速] 完成：可连通 0/{len(proxies)}，耗时 {time.time() - t_start:.1f}s", flush=True)
    return summary


if __name__ == "__main__":
    # 本地手工测试：python latency.py [节点数上限]
    HERE = os.path.dirname(os.path.abspath(__file__))
    nodes_file = os.path.join(HERE, "output", "nodes.json")
    limit = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 0
    recs = json.load(open(nodes_file, encoding="utf-8"))
    if limit:
        recs = recs[:limit]
    # 简单下载器：与 fetch.download 等价的独立实现
    import fetch as _fetch  # noqa
    s = measure(recs, _fetch.download, log=print)
    print(json.dumps(s, ensure_ascii=False, indent=2))
