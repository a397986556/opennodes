#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
节点延迟测速（Xray 内核）与非常规订阅/协议解析
================================================
两个职责：
  1) 把 mihomo 支持不佳或不支持的协议/传输（xhttp / kcp / xdrive / hysteria v1 /
     socks / tuic / wireguard / sing-box 端点 等）转成 Xray outbound，用 Xray 内核
     逐节点测延迟（每节点一个本地 socks5 入站端口 + routing + 本地并发探测）。
  2) 解析 sing-box JSON（outbounds / endpoints）为统一节点记录，补上此前解析器
     完全读不出的订阅。

设计要点：
  - 零第三方依赖（Python 标准库 + 单个 xray 可执行文件）。
  - Xray 版本固定为 v25.10.15：同时支持 xhttp / kcp / xdrive 传输与 allowInsecure，
    经 gh-proxy.com 下载并缓存到 .xray 目录。
  - 单进程承载所有待测节点；某个 outbound 非法会被 Xray 跳过（不中断整体）。
"""

import base64
import json
import os
import platform
import re
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlsplit, parse_qs, unquote

import kernel_integrity

DEFAULT_TARGET_HOST = "www.google.com"
DEFAULT_TARGET_PORT = 443
DEFAULT_TIMEOUT_MS = 3000
DEFAULT_CONCURRENCY = 256
XRAY_VERSION = "25.10.15"
XRAY_REPO = "XTLS/Xray-core"
GH_PROXY = "https://gh-proxy.com/"
GH_PROXY_ALT = "https://gh-proxy.org/"
BASE_PORT = 21000


def _switch_gh_proxy(url):
    """在 gh-proxy.com / gh-proxy.org 之间切换；非 gh-proxy 地址原样返回。"""
    if "gh-proxy.com/" in url:
        return url.replace("gh-proxy.com/", "gh-proxy.org/", 1)
    if "gh-proxy.org/" in url:
        return url.replace("gh-proxy.org/", "gh-proxy.com/", 1)
    return url

_FINGERPRINTS = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random"}
_SS_CIPHERS = {
    "none", "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    "aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
    "rc4-md5", "chacha20-ietf", "xchacha20", "aes-128-ccm", "aes-256-ccm",
    "aes-128-gcm-siv", "aes-256-gcm-siv",
}


# ---------------- 基础工具 ----------------

def _b64decode(s):
    if not s:
        return None
    s = str(s).strip()
    s += "=" * (-len(s) % 4)
    try:
        return base64.urlsafe_b64decode(s.encode("ascii"))
    except Exception:
        try:
            return base64.b64decode(s)
        except Exception:
            return None


def _b64json(s):
    raw = _b64decode(s)
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        return None


def _q1(q, key, default=""):
    v = q.get(key)
    return v[0] if isinstance(v, list) and v else default


def _truthy(v):
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def _to_port(v, default=0):
    try:
        p = int(str(v).strip())
        return p if 0 < p < 65536 else default
    except Exception:
        return default


def _valid_host(h):
    h = str(h or "").strip()
    if not h or len(h) > 253 or any(c in h for c in " \t\r\n/@"):
        return False
    return bool(re.fullmatch(r"[A-Za-z0-9._\-:\[\]]+", h))


def _split_list(v):
    if isinstance(v, list):
        return [str(x) for x in v if str(x).strip()]
    if not v:
        return []
    return [x.strip() for x in re.split(r"[,; ]+", str(v)) if x.strip()]


def _clean(s):
    """剔除控制字符，避免 Xray 解析 JSON 时报错。"""
    return "".join(c for c in str(s or "") if ord(c) >= 0x20 and not (0x7f <= ord(c) <= 0x9f))


_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _valid_uuid(v):
    """校验标准 UUID；非法（如被畸形 URL 编码污染的超长串）会被 Xray 拒绝并拖垮整个配置。"""
    return bool(v) and len(str(v)) <= 64 and bool(_UUID_RE.match(str(v).strip()))


def _clean_field(v, maxlen=512):
    """限制字段长度并剔除控制字符，防止单个畸形节点导致 Xray 启动失败。"""
    s = _clean(v)
    return s[:maxlen]


# ---------------- 传输层 -> Xray streamSettings ----------------

def _apply_tls(ob, sni, insecure=True, alpn=None, fp=None):
    ss = ob.get("streamSettings") or {}
    if sni and _valid_host(sni):
        ss["security"] = "tls"
        ts = {"serverName": _clean(sni), "allowInsecure": True}
        a = _split_list(alpn)
        if a:
            ts["alpn"] = a
        ss["tlsSettings"] = ts
        if fp and str(fp).lower() in _FINGERPRINTS:
            ss["tlsSettings"]["fingerprint"] = str(fp).lower()
    ob["streamSettings"] = ss


def _apply_network(ob, net, path="", host="", service="", header_type=""):
    net = (net or "raw").strip().lower()
    ss = ob.get("streamSettings") or {}
    ss["network"] = "raw"
    if net in ("tcp", "raw", "", "none"):
        if (header_type or "").lower() == "http" and path:
            ss["network"] = "http"
            ho = {"path": path}
            if host:
                ho["headers"] = {"Host": [h.strip() for h in str(host).split(",") if h.strip()]}
            ss["httpSettings"] = ho
        return True
    if net in ("ws", "websocket", "httpupgrade"):
        ss["network"] = "ws"
        wso = {}
        if path:
            wso["path"] = path
        if host:
            wso["headers"] = {"Host": host}
        if net == "httpupgrade":
            wso["host"] = host or ""
            wso["path"] = path or "/"
        ss["wsSettings"] = wso
        return True
    if net == "grpc":
        ss["network"] = "grpc"
        svc = str(service or path or "").strip("/")
        ss["grpcSettings"] = {"serviceName": svc} if svc else {"serviceName": ""}
        return True
    if net in ("xhttp", "splithttp", "xdrive"):
        ss["network"] = "xhttp"  # xray 统一用 xhttp 承载 xhttp/splithttp/xdrive
        xo = {"path": path or "/"}
        if host:
            xo["host"] = host
        xo["mode"] = "auto"
        ss["xhttpSettings"] = xo
        return True
    if net == "kcp":
        ss["network"] = "kcp"
        ss["kcpSettings"] = {
            "mtu": 1350, "tti": 50, "uplinkCapacity": 12, "downlinkCapacity": 100,
            "congestion": False, "readBufferSize": 2, "writeBufferSize": 2,
            "header": {"type": "none"},
        }
        return True
    if net == "h2":
        ss["network"] = "h2"
        ho = {"path": [path] if path else ["/"]}
        if host:
            ho["host"] = [h.strip() for h in str(host).split(",") if h.strip()]
        ss["httpSettings"] = ho
        return True
    # 未知传输按 raw 处理，不判失败（尽量让节点参与测速）
    ss["network"] = "raw"
    return True


def _b64url(s):
    raw = _b64decode(s) or b""
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


# ---------------- URI -> Xray outbound ----------------

def outbound_from_uri(rec, name):
    """把一条节点的分享链接转成 Xray outbound dict；不支持返回 None。"""
    link = _clean(rec.get("link") or "")
    proto = (rec.get("protocol") or "").lower()
    try:
        if link.startswith("vmess://"):
            obj = _b64json(link[8:].split("#")[0])
            if not obj:
                return None
            server = str(obj.get("add") or "").strip()
            port = _to_port(obj.get("port"))
            uid = str(obj.get("id") or "").strip()
            if not _valid_host(server) or not port or not _valid_uuid(uid):
                return None
            ob = {"tag": name, "protocol": "vmess", "settings": {"vnext": [{
                "address": server, "port": port, "users": [{
                    "id": uid, "alterId": _to_port(obj.get("aid"), 0),
                    "security": str(obj.get("scy") or "auto").lower() if str(obj.get("scy") or "auto").lower() in _SS_CIPHERS else "auto",
                }]}]}}
            tls = str(obj.get("tls") or "").lower()
            if tls in ("tls", "reality", "true", "1", "xtls"):
                _apply_tls(ob, obj.get("sni") or obj.get("host") or server,
                           alpn=obj.get("alpn"), fp=obj.get("fp"))
            _apply_network(ob, obj.get("net"), str(obj.get("path") or ""),
                           str(obj.get("host") or ""), str(obj.get("serviceName") or ""),
                           str(obj.get("type") or ""))
            return ob

        if link.startswith("vless://"):
            u = urlsplit(link)
            q = parse_qs(u.query, keep_blank_values=True)
            server = u.hostname or ""
            port = _to_port(u.port, 443)
            uid = unquote(u.username or "")
            if not _valid_host(server) or not port or not _valid_uuid(uid):
                return None
            ob = {"tag": name, "protocol": "vless", "settings": {"vnext": [{
                "address": server, "port": port, "users": [{
                    "id": uid, "encryption": _q1(q, "encryption") or "none",
                    "flow": _q1(q, "flow"),
                }]}]}}
            sec = _q1(q, "security").lower()
            if sec in ("tls", "reality", "xtls"):
                _apply_tls(ob, _q1(q, "sni") or _q1(q, "peer") or server,
                           alpn=q.get("alpn"), fp=_q1(q, "fp"))
                if sec == "reality":
                    pbk = _q1(q, "pbk")
                    if pbk:
                        rs = ob["streamSettings"].get("tlsSettings", {})
                        rs["publicKey"] = pbk
                        if _q1(q, "sid"):
                            rs["shortId"] = _q1(q, "sid")
                        ob["streamSettings"]["security"] = "reality"
                        ob["streamSettings"]["realitySettings"] = rs
                        ob["streamSettings"].pop("tlsSettings", None)
            _apply_network(ob, _q1(q, "type") or "raw", _q1(q, "path"), _q1(q, "host"),
                           _q1(q, "serviceName"), _q1(q, "headerType"))
            return ob

        if link.startswith("trojan://"):
            u = urlsplit(link)
            q = parse_qs(u.query, keep_blank_values=True)
            server = u.hostname or ""
            port = _to_port(u.port, 443)
            pw = unquote(u.username or "")
            if not _valid_host(server) or not port or not pw:
                return None
            ob = {"tag": name, "protocol": "trojan", "settings": {
                "servers": [{"address": server, "port": port, "password": pw}]}}
            _apply_tls(ob, _q1(q, "sni") or _q1(q, "peer") or server,
                       alpn=q.get("alpn"), fp=_q1(q, "fp"))
            _apply_network(ob, _q1(q, "type") or "raw", _q1(q, "path"), _q1(q, "host"),
                           _q1(q, "serviceName"), _q1(q, "headerType"))
            return ob

        if link.startswith("ss://"):
            body = link[5:].split("#", 1)[0].split("?", 1)[0]
            ui, sep, hostport = body.rpartition("@")
            if not sep:
                dec = (_b64decode(body) or b"").decode("utf-8", "replace")
                if "@" not in dec:
                    return None
                ui, hostport = dec.rsplit("@", 1)
            ui = unquote(ui)
            if ":" in ui:
                method, pwd = ui.split(":", 1)
            else:
                dec = (_b64decode(ui) or b"").decode("utf-8", "replace")
                if ":" not in dec:
                    return None
                method, pwd = dec.split(":", 1)
            host, _, p = hostport.rpartition(":")
            port = _to_port(p)
            if not _valid_host(host) or not port or method.lower() not in _SS_CIPHERS or not pwd:
                return None
            return {"tag": name, "protocol": "shadowsocks", "settings": {"servers": [{
                "address": host, "port": port, "method": method.lower(), "password": pwd,
                "ota": False}]}}

        if link.startswith("ssr://"):
            obj = _b64decode(link[6:].split("#")[0])
            if not obj:
                return None
            text = obj.decode("utf-8", "replace")
            main, _, qs = text.partition("?")
            parts = main.split(":")
            if len(parts) < 6:
                return None
            host = parts[0]; port = _to_port(parts[1])
            pmethod, obfs = parts[3], parts[4]
            pwd = (_b64decode(parts[5]) or b"").decode("utf-8", "replace")
            if not _valid_host(host) or not port or not pwd:
                return None
            svr = {"address": host, "port": port, "method": pmethod.lower(),
                   "password": pwd, "protocol": parts[2], "obfs": obfs, "ota": "auto"}
            for item in qs.split("&"):
                if "=" not in item:
                    continue
                k, v = item.split("=", 1)
                dv = (_b64decode(v) or b"").decode("utf-8", "replace") if v else ""
                if k == "obfsparam": svr["obfsParam"] = dv
                elif k == "protoparam": svr["protocolParam"] = dv
            return {"tag": name, "protocol": "shadowsocksr", "settings": {"servers": [svr]}}

        if link.startswith(("hysteria2://", "hy2://")):
            u = urlsplit(link)
            q = parse_qs(u.query, keep_blank_values=True)
            server = u.hostname or ""; port = _to_port(u.port, 443)
            pw = unquote(u.username or "") or _q1(q, "password")
            if not _valid_host(server) or not port or not pw:
                return None
            ob = {"tag": name, "protocol": "hysteria2", "settings": {
                "servers": [{"address": server, "port": port, "password": pw}]}}
            _apply_tls(ob, _q1(q, "sni") or _q1(q, "peer") or server, alpn=q.get("alpn"))
            return ob

        if link.startswith("hysteria://"):
            u = urlsplit(link)
            q = parse_qs(u.query, keep_blank_values=True)
            server = u.hostname or ""; port = _to_port(u.port, 443)
            if not _valid_host(server) or not port:
                return None
            auth = _q1(q, "auth") or unquote(u.username or "")
            svr = {"address": server, "port": port, "protocol": "udp",
                   "up": _q1(q, "up") or "100 Mbps", "down": _q1(q, "down") or "100 Mbps"}
            if auth:
                svr["auth_str"] = auth
            if _q1(q, "obfs"):
                svr["obfs"] = _q1(q, "obfs")
            ob = {"tag": name, "protocol": "hysteria", "settings": {"servers": [svr]}}
            _apply_tls(ob, _q1(q, "peer") or _q1(q, "sni") or server, alpn=q.get("alpn"))
            return ob

        if link.startswith(("tuic://", "tuic5://")):
            u = urlsplit(link)
            q = parse_qs(u.query, keep_blank_values=True)
            server = u.hostname or ""; port = _to_port(u.port, 443)
            uid = unquote(u.username or "") or _q1(q, "uuid")
            pw = unquote(u.password or "") or _q1(q, "password")
            if not _valid_host(server) or not port or not _valid_uuid(uid):
                return None
            svr = {"uuid": uid, "address": server, "port": port}
            if pw:
                svr["password"] = _clean_field(pw)
            if _q1(q, "congestion_control"):
                svr["congestion_control"] = _q1(q, "congestion_control")
            ob = {"tag": name, "protocol": "tuic", "settings": {"servers": [svr]}}
            _apply_tls(ob, _q1(q, "sni") or server, alpn=q.get("alpn") or ["h3"])
            return ob

        if link.startswith(("socks://", "socks5://", "socks4://")):
            u = urlsplit(link)
            server = u.hostname or ""; port = _to_port(u.port, 1080)
            if not _valid_host(server) or not port:
                return None
            svr = {"address": server, "port": port}
            if u.username:
                svr["users"] = [{"user": unquote(u.username),
                                 "pass": unquote(u.password or "")}]
            return {"tag": name, "protocol": "socks", "settings": {"servers": [svr]}}

        if link.startswith("wireguard://"):
            return None  # wireguard 走 sing-box 端点转换路径
    except Exception:
        return None
    return None


# ---------------- sing-box outbound -> Xray outbound ----------------

def outbound_from_singbox(raw, name):
    """把 sing-box 的 outbound/endpoint dict 转成 Xray outbound。"""
    if not isinstance(raw, dict):
        return None
    typ = str(raw.get("type") or "").lower()
    server = str(raw.get("server") or "").strip()
    port = _to_port(raw.get("server_port"))
    try:
        if typ in ("vmess", "vless"):
            if not _valid_host(server) or not port or not _valid_uuid(raw.get("uuid")):
                return None
            users = [{"id": str(raw["uuid"])}]
            if typ == "vless":
                users[0]["encryption"] = "none"
            ob = {"tag": name, "protocol": typ, "settings": {"vnext": [
                {"address": server, "port": port, "users": users}]}}
            tls = raw.get("tls") or {}
            if isinstance(tls, dict) and tls.get("enabled"):
                _apply_tls(ob, tls.get("server_name") or server,
                           alpn=tls.get("alpn"))
            transport = raw.get("transport") or {}
            _apply_network(ob, transport.get("type") if isinstance(transport, dict) else "raw",
                           str(transport.get("path") or "") if isinstance(transport, dict) else "",
                           str(transport.get("host") or "") if isinstance(transport, dict) else "")
            return ob
        if typ in ("trojan", "shadowsocks", "hysteria2", "tuic"):
            if not _valid_host(server) or not port:
                return None
            if typ == "trojan":
                if not raw.get("password"):
                    return None
                ob = {"tag": name, "protocol": "trojan", "settings": {"servers": [
                    {"address": server, "port": port, "password": str(raw["password"])}]}}
                tls = raw.get("tls") or {}
                if isinstance(tls, dict) and tls.get("enabled"):
                    _apply_tls(ob, tls.get("server_name") or server, alpn=tls.get("alpn"))
                return ob
            if typ == "shadowsocks":
                if not raw.get("method") or not raw.get("password"):
                    return None
                return {"tag": name, "protocol": "shadowsocks", "settings": {"servers": [
                    {"address": server, "port": port, "method": str(raw["method"]).lower(),
                     "password": str(raw["password"])}]}}
            if typ == "hysteria2":
                if not raw.get("password"):
                    return None
                ob = {"tag": name, "protocol": "hysteria2", "settings": {"servers": [
                    {"address": server, "port": port, "password": str(raw["password"])}]}}
                tls = raw.get("tls") or {}
                if isinstance(tls, dict) and tls.get("enabled"):
                    _apply_tls(ob, tls.get("server_name") or server, alpn=tls.get("alpn"))
                return ob
            if typ == "tuic":
                if not _valid_uuid(raw.get("uuid")):
                    return None
                svr = {"uuid": str(raw["uuid"]), "address": server, "port": port}
                if raw.get("password"):
                    svr["password"] = _clean_field(raw["password"])
                ob = {"tag": name, "protocol": "tuic", "settings": {"servers": [svr]}}
                tls = raw.get("tls") or {}
                if isinstance(tls, dict) and tls.get("enabled"):
                    _apply_tls(ob, tls.get("server_name") or server, alpn=tls.get("alpn") or ["h3"])
                return ob
        if typ == "wireguard":
            peers = raw.get("peers") or []
            if not peers or not raw.get("private_key"):
                return None
            peer = peers[0] if isinstance(peers, list) else peers
            pserver = str(peer.get("address") or "").strip()
            pport = _to_port(peer.get("port"))
            if not _valid_host(pserver) or not pport:
                return None
            addr = raw.get("address") or []
            addr4 = str(addr[0]).split("/")[0] if isinstance(addr, list) and addr else "10.0.0.2"
            svr = {
                "address": pserver, "port": pport,
                "privateKey": str(raw["private_key"]),
                "publicKey": str(peer.get("public_key") or ""),
                "address": addr4,
                "mtu": 1420,
            }
            if peer.get("reserved"):
                try:
                    svr["reserved"] = [ord(c) for c in str(peer["reserved"])]
                except Exception:
                    pass
            # Xray wireguard 用 address 字段表示本地 IP，peer 地址用 address/port
            svr["localAddress"] = addr4
            svr.pop("address", None)
            svr["address"] = pserver
            return {"tag": name, "protocol": "wireguard", "settings": {
                "address": [addr4], "port": pport,
                "privateKey": str(raw["private_key"]),
                "peers": [{
                    "publicKey": str(peer.get("public_key") or ""),
                    "endpoint": f"{pserver}:{pport}",
                    "allowedIPs": ["0.0.0.0/0", "::/0"],
                }],
                "mtu": 1420,
                **({"reserved": svr["reserved"]} if svr.get("reserved") else {}),
            }}
    except Exception:
        return None
    return None


# Xray 原生支持的协议（经本地内核实测确认）。其余协议（hysteria/hysteria2/
# tuic/ssr/wireguard）Xray 不支持，须交回 mihomo 内核测速。
_XRAY_PROTOCOLS = {"vmess", "vless", "trojan", "ss", "socks", "socks5", "http"}
# 必须由 Xray 测速的传输（mihomo 对这些传输支持不佳）
_XRAY_NETWORKS = {"xhttp", "splithttp", "xdrive", "kcp"}


def needs_xray(rec):
    """判断节点是否应走 xray 内核测速。"""
    if rec.get("_xray"):
        return True
    proto = str(rec.get("protocol") or "").lower()
    net = str(rec.get("network") or "").lower()
    if net in _XRAY_NETWORKS:
        return True
    if proto in ("hysteria", "socks", "socks5"):
        return True
    return False


def xray_supported(rec):
    """节点底层协议是否为 xray 可承载。"""
    proto = str(rec.get("protocol") or "").lower()
    return proto in _XRAY_PROTOCOLS


def _ensure_reality_utls(ob):
    """确保 REALITY 客户端 outbound 携带合法 uTLS 指纹。

    Xray 内核要求 security=reality 的 outbound 必须设置
    realitySettings.fingerprint，否则启动即 FATAL:
    "uTLS is required by reality client"，并导致整批 Xray 测速全部失败。
    分享链接常省略 fp 参数或给出非法值，这里统一兜底为 chrome。
    """
    ss = ob.get("streamSettings")
    if not isinstance(ss, dict) or ss.get("security") != "reality":
        return
    rs = ss.get("realitySettings")
    if not isinstance(rs, dict):
        return
    fp = str(rs.get("fingerprint") or "").strip().lower()
    if fp not in _FINGERPRINTS:
        rs["fingerprint"] = "chrome"


def to_outbound(rec, name):
    """统一入口：优先 sing-box 原始 dict，其次 URI。
    对 xray 不支持的协议返回 None（交回 mihomo）。"""
    if not xray_supported(rec):
        return None
    raw = rec.get("_singbox")
    if isinstance(raw, dict):
        ob = outbound_from_singbox(raw, name)
        if ob:
            _ensure_reality_utls(ob)
            return ob
    ob = outbound_from_uri(rec, name)
    if ob:
        _ensure_reality_utls(ob)
    return ob


# ---------------- Xray 二进制 ----------------

def _platform_asset(version):
    """Xray 官方 release 资产命名（与 mihomo 不同）：统一用 64 / arm64-v8a 后缀。"""
    system = platform.system().lower()
    machine = platform.machine().lower()
    is_arm = machine in ("aarch64", "arm64")
    suffix = "arm64-v8a" if is_arm else "64"
    if system == "linux":
        return f"Xray-linux-{suffix}.zip"
    if system == "darwin":
        return f"Xray-macos-{suffix}.zip"
    if system == "windows":
        return f"Xray-windows-{suffix}.zip"
    return None


def ensure_xray(workdir, download, log=print):
    """返回可执行的 xray 路径。优先环境变量 XRAY_BIN，否则下载官方发布（经 gh-proxy）。"""
    env_bin = os.environ.get("XRAY_BIN")
    if env_bin and os.path.isfile(env_bin):
        return env_bin
    exe = "xray.exe" if platform.system().lower() == "windows" else "xray"
    cached = os.path.join(workdir, exe)
    ver_file = os.path.join(workdir, "version.txt")
    want = os.environ.get("XRAY_VERSION", XRAY_VERSION).strip().lstrip("v")
    asset = _platform_asset(want)
    if not asset:
        raise RuntimeError(f"不支持的平台: {platform.system()} {platform.machine()}")
    if os.path.isfile(cached) and os.path.getsize(cached) > 5_000_000 and os.path.isfile(ver_file):
        try:
            have = open(ver_file, "r", encoding="utf-8").read().strip()
        except Exception:
            have = ""
        if have == want:
            try:
                with open(cached, "rb") as f:
                    kernel_integrity.verify_binary("xray", want, asset, f.read(), "XRAY_SHA256")
            except RuntimeError as e:
                log(f"  [xray] 缓存内核校验失败，重新下载: {e}", flush=True)
            else:
                return cached
    raw_url = f"https://github.com/{XRAY_REPO}/releases/download/v{want}/{asset}"
    # 主域名失败自动切备用域名（只走 gh-proxy，不直连 github.com）
    last_err = None
    for proxy in (GH_PROXY, GH_PROXY_ALT):
        url = proxy + raw_url
        try:
            _download_bytes(download, url, workdir, log)
            last_err = None
            break
        except Exception as e:
            last_err = e
            log(f"  [xray] {proxy.split('/')[2]} 下载失败: {type(e).__name__}: {e}", flush=True)
    if last_err is not None:
        raise RuntimeError(f"xray 下载失败（主/备域名均失败）: {type(last_err).__name__}: {last_err}")
    target = os.path.join(workdir, exe)
    if not os.path.isfile(target) or os.path.getsize(target) < 5_000_000:
        raise RuntimeError("xray 解压失败或文件异常")
    with open(target, "rb") as f:
        kernel_integrity.verify_binary("xray", want, asset, f.read(), "XRAY_SHA256")
    if platform.system().lower() != "windows":
        try:
            os.chmod(target, 0o755)
        except Exception:
            pass
    with open(ver_file, "w", encoding="utf-8") as f:
        f.write(want)
    log(f"  [xray] Xray v{want} 就绪（{os.path.getsize(target)//1048576} MB）", flush=True)
    return target


def _download_bytes(download, url, workdir, log):
    """下载二进制 zip。不能用文本 download()（它按 utf-8/latin-1 解码会破坏二进制），
    改用 curl/urllib 直接取 bytes（与 latency.py 的 mihomo 下载一致）。"""
    import zipfile
    import io
    import shutil
    os.makedirs(workdir, exist_ok=True)
    errors = []
    payload = None
    curl = shutil.which("curl")
    tmpdir = tempfile.mkdtemp(prefix="xray-dl-")
    part = os.path.join(tmpdir, "payload.bin")
    try:
        if curl:
            for attempt in range(3):
                try:
                    if os.path.isfile(part):
                        os.remove(part)
                    cmd = [curl, "-4", *(["--ssl-no-revoke"] if os.name == "nt" else []),
                           "-L", "--connect-timeout", "20",
                           "--max-time", "240", "--retry", "2", "--retry-delay", "3",
                           "-sS", "-A", "Mozilla/5.0 (ProxyAggregator xray)",
                           "-o", part, url]
                    res = subprocess.run(cmd, capture_output=True, timeout=300)
                    if res.returncode == 0 and os.path.isfile(part) and os.path.getsize(part) > 1000000:
                        payload = open(part, "rb").read()
                        if payload[:2] == b"PK":
                            break
                        errors.append(f"curl#{attempt+1}: 响应非 zip（head={payload[:20]!r}）")
                        payload = None
                    else:
                        err = (res.stderr or b"").decode("utf-8", "replace").strip()
                        sz = os.path.getsize(part) if os.path.isfile(part) else -1
                        errors.append(f"curl#{attempt+1} rc={res.returncode} size={sz}: {err[-160:]}")
                except Exception as e:
                    errors.append(f"curl#{attempt+1}: {type(e).__name__}: {e}")
        if payload is None:
            ctx = ssl.create_default_context()
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (ProxyAggregator xray)"})
            try:
                with urllib.request.urlopen(req, timeout=240, context=ctx) as r:
                    data = r.read()
                if data[:2] == b"PK":
                    payload = data
                else:
                    errors.append(f"urllib: 响应非 zip（head={data[:20]!r}）")
            except Exception as e:
                errors.append(f"urllib: {type(e).__name__}: {e}")
        if not payload:
            raise RuntimeError(" | ".join(errors) or "空响应")
        zf = zipfile.ZipFile(io.BytesIO(payload))
        zf.extractall(workdir)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ---------------- socks5 本地探测 ----------------

_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _socks5_connect(port, host, target_port, timeout):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    rep = s.recv(2)
    if len(rep) < 2 or rep[1] != 0:
        s.close()
        raise RuntimeError(f"socks 握手失败: {rep!r}")
    hb = host.encode("idna")
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", target_port))
    rep = s.recv(4)
    if len(rep) < 4 or rep[1] != 0:
        s.close()
        raise RuntimeError(f"socks 连接失败: {rep!r}")
    atyp = rep[3]
    if atyp == 1:
        n = 4
    elif atyp == 4:
        n = 16
    else:
        n = s.recv(1)[0]
    s.recv(n + 2)
    return s


def _probe_port(port, target_host, target_port, timeout_s):
    t0 = time.time()
    s = _socks5_connect(port, target_host, target_port, timeout_s)
    try:
        ctx = ssl.create_default_context()
        ss = ctx.wrap_socket(s, server_hostname=target_host)
        ss.sendall(f"GET /generate_204 HTTP/1.1\r\nHost: {target_host}\r\nConnection: close\r\n\r\n".encode())
        ss.recv(32)
        ss.close()
        return int((time.time() - t0) * 1000), ""
    finally:
        try:
            s.close()
        except Exception:
            pass


# ---------------- 测速引擎 ----------------

def _build_config(proxy_map, rundir):
    """生成 xray 配置：每个节点一个本地 socks5 入站端口，routing 绑定到对应出站。
    返回 (cfg, cfg_path, port_of)。"""
    port_of = {}
    used_ports = set()
    inbounds = []
    rules = []
    for j, idx in enumerate(sorted(proxy_map)):
        p = _free_port()
        while p in used_ports:
            p = _free_port()
        used_ports.add(p)
        port_of[idx] = p
        ob = proxy_map[idx]
        inbounds.append({"tag": f"in{j}", "protocol": "socks", "listen": "127.0.0.1",
                         "port": p, "settings": {"auth": "noauth", "udp": False}})
        rules.append({"type": "field", "inboundTag": [f"in{j}"], "outboundTag": ob["tag"]})
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": [proxy_map[i] for i in sorted(proxy_map)] + [
            {"tag": "direct", "protocol": "freedom", "settings": {}}],
        "routing": {"rules": rules},
    }
    cfg_path = os.path.join(rundir, "config.json")
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(_clean_obj(cfg), f, ensure_ascii=False)
    return cfg, cfg_path, port_of


def run_probe(binary, proxy_map, target_host, target_port, timeout_ms, concurrency, log=print):
    """proxy_map: {index: outbound_dict}（outbound.tag 已设为 n{index}）。
    返回 {index: (delay_ms|None, error)}。"""
    if not proxy_map:
        return {}
    rundir = tempfile.mkdtemp(prefix="xray-run-")
    active = dict(proxy_map)  # 可能被逐个剔除坏节点
    dropped = {}
    log_path = os.path.join(rundir, "xray.log")
    proc = None
    log_file = None
    port_of = {}
    cfg_path = os.path.join(rundir, "config.json")
    results = {}
    # 启动校验：若某个 outbound 非法导致内核退出，从日志提取 tag 剔除后重试。
    for attempt in range(40):
        _cfg, cfg_path, port_of = _build_config(active, rundir)
        if log_file:
            try: log_file.close()
            except Exception: pass
        log_file = open(log_path, "wb")
        proc = subprocess.Popen([binary, "-c", cfg_path], stdout=log_file,
                                stderr=subprocess.STDOUT, cwd=rundir)
        # 等待最多 6 秒确认内核是否稳定运行（大配置加载稍慢）
        stable = False
        for _w in range(12):
            time.sleep(0.5)
            if proc.poll() is None:
                stable = True
                # 再观察一次，确保不是延迟退出
                continue
            else:
                stable = False
                break
        if stable and proc.poll() is None:
            break  # 启动成功
        # 启动失败：解析坏 outbound tag
        log_file.flush()
        tail = open(log_path, "rb").read()[-4000:].decode("utf-8", "replace")
        m = re.search(r"(?:outbound config with tag|build outbound handler[^\n]*?tag)\s+(n\d{5})", tail)
        if not m:
            m = re.search(r"\b(n\d{5})\b", tail)
        tag = m.group(1) if m else None
        # 部分启动期 FATAL 只给出 outbound 数组下标（如
        # "initialize outbound[0]: uTLS is required by reality client"），不含 tag。
        # outbounds 顺序为 sorted(proxy_map) 后追加 direct，据此把下标映射回 tag。
        if not tag:
            mi = re.search(r"initialize outbound\[(\d+)\]", tail)
            if mi:
                pos = int(mi.group(1))
                order = sorted(active)
                if pos < len(order):
                    cand = active[order[pos]]["tag"]
                    if cand not in [ob["tag"] for ob in list(active.values())[-1:]]:
                        tag = cand
        if tag and tag in [ob["tag"] for ob in active.values()]:
            bad_idx = next(i for i, ob in active.items() if ob["tag"] == tag)
            dropped[bad_idx] = f"配置校验失败: {tag}"
            del active[bad_idx]
            log(f"  [xray] 剔除非法节点 {tag}（累计 {len(dropped)}）", flush=True)
            try: proc.wait(timeout=3)
            except Exception:
                try: proc.kill()
                except Exception: pass
            continue
        # 无法定位坏节点，整体失败
        try:
            proc.wait(timeout=3)
        except Exception:
            try: proc.kill()
            except Exception: pass
        raise RuntimeError(f"xray 未能启动: {tail.strip()[-400:]}")
    else:
        raise RuntimeError("xray 配置多次校验仍未通过")
    if not active:
        return {i: (None, "全部节点配置非法") for i in proxy_map}
    try:
        timeout_s = timeout_ms / 1000.0 + 4
        total = len(active)
        if dropped:
            log(f"  [xray] 配置校验共剔除 {len(dropped)} 个非法节点，不参与测速", flush=True)
        log(f"  [xray] 开始测速 {total} 个节点（并发 {concurrency}，超时 {timeout_ms}ms）...", flush=True)
        t0 = time.time()
        done = 0
        last_report = 0
        with ThreadPoolExecutor(max_workers=concurrency) as ex:
            futs = {ex.submit(_probe_port, port_of[idx], target_host, target_port, timeout_s): idx
                    for idx in active}
            for fut in as_completed(futs):
                idx = futs[fut]
                try:
                    results[idx] = fut.result()
                except Exception as e:
                    results[idx] = (None, f"{type(e).__name__}: {str(e)[:100]}")
                done += 1
                if done - last_report >= 500 or done == total:
                    last_report = done
                    ok_n = sum(1 for d, _ in results.values() if d is not None)
                    log(f"  [xray] 进度 {done}/{total}，可连通 {ok_n}，用时 {time.time()-t0:.1f}s", flush=True)
        for idx, err in dropped.items():
            results[idx] = (None, err)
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
        shutil.rmtree(rundir, ignore_errors=True)


def _clean_obj(obj):
    if isinstance(obj, str):
        return _clean(obj)
    if isinstance(obj, dict):
        return {k: _clean_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_clean_obj(v) for v in obj]
    return obj


def measure(records, download, target_host=DEFAULT_TARGET_HOST, target_port=DEFAULT_TARGET_PORT,
            timeout_ms=DEFAULT_TIMEOUT_MS, concurrency=DEFAULT_CONCURRENCY,
            cache_dir=None, log=print):
    """对记录列表用 Xray 内核测延迟，写入 rec['delay'] 与 rec['_xray_err']。
    records 应为待 xray 测速的节点（通常含 xhttp/kcp/xdrive/singbox/非常规协议）。
    返回可写 stats 的汇总 dict。"""
    for r in records:
        r["delay"] = None
        r["_xray_err"] = ""
    summary = {"engine": "xray", "target": f"https://{target_host}/generate_204",
               "timeout_ms": timeout_ms, "total": len(records),
               "tested": 0, "ok": 0, "failed": 0, "skipped": 0}
    if not records:
        return summary
    cache_dir = cache_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), ".xray")
    try:
        binary = ensure_xray(cache_dir, download, log=log)
    except Exception as e:
        msg = f"xray 准备失败: {type(e).__name__}: {e}"
        log(f"  [xray] {msg}")
        summary["error"] = msg
        return summary

    proxy_map = {}
    skipped = []
    for i, r in enumerate(records):
        ob = to_outbound(r, f"n{i:05d}")
        if ob is None:
            skipped.append((i, r))
            r["_xray_err"] = "无法转换为 xray 节点配置"
            continue
        proxy_map[i] = ob
    summary["skipped"] = len(skipped)
    summary["tested"] = len(proxy_map)
    log(f"  [xray] 可测 {len(proxy_map)} 个，跳过 {len(skipped)} 个", flush=True)

    t_start = time.time()
    try:
        results = run_probe(binary, proxy_map, target_host, target_port, timeout_ms, concurrency, log=log)
    except Exception as e:
        msg = f"{type(e).__name__}: {e}"
        log(f"  [xray] 内核运行失败: {msg}")
        summary["error"] = msg
        return summary

    delays = []
    for idx, (delay, err) in results.items():
        records[idx]["delay"] = delay
        records[idx]["_xray_err"] = err or ""
        if delay is not None:
            delays.append(delay)
    summary["ok"] = len(delays)
    summary["failed"] = len(proxy_map) - len(delays)
    delays.sort()
    if delays:
        summary.update({
            "ok_rate": round(len(delays) / len(proxy_map) * 100, 1),
            "min_ms": delays[0], "median_ms": delays[len(delays) // 2],
            "avg_ms": int(sum(delays) / len(delays)),
            "p90_ms": delays[min(len(delays) - 1, int(len(delays) * 0.9))],
            "max_ms": delays[-1],
        })
        log(f"  [xray] 完成：可连通 {len(delays)}/{len(proxy_map)}"
            f"（{summary['ok_rate']}%），中位 {summary['median_ms']}ms，耗时 {time.time()-t_start:.1f}s",
            flush=True)
    else:
        summary["ok_rate"] = 0.0
        log(f"  [xray] 完成：可连通 0/{len(proxy_map)}，耗时 {time.time()-t_start:.1f}s", flush=True)
    return summary


if __name__ == "__main__":
    print("xray 模块：供 fetch.py 调用；单独运行仅做自检。")
    print("ensure_xray 将使用版本:", os.environ.get("XRAY_VERSION", XRAY_VERSION))
