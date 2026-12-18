#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
V2RayN 内部链接生成器
====================
把节点分享链接转换为 V2RayN 8.0.6 的内部链接（v2rayn://），以便在节点配置项中
预设「核心」为 Xray。仅标准分享链接无法指定核心（导入后核心选项为空白），
V2RayN 内部链接的 JSON 中携带 CoreType 字段才是官方支持的方式。

源码依据（2dust/v2rayN @ 8.0.6, sha c7d4106）：
  - ServiceLib/Global.cs        : CoreTypes=[Xray,sing_box]; ECoreType.Xray=2; InternalUriProtocol="v2rayn://"
  - ServiceLib/Enums/ECoreType.cs / EConfigType.cs
  - Handler/Fmt/InnerFmt.cs     : v2rayn://{configType小写}/{url-safe base64(json)}
                                  ResolveSingle 要求 ConfigVersion==4、ConfigType 已定义、
                                  CoreType ∈ {null, Xray, sing_box}
  - Common/JsonUtils.cs         : PropertyNameCaseInsensitive=true（字段名大小写不敏感）
  - Models/Entities/ProfileItem.cs / ProtoExtraItem.cs / TransportExtraItem.cs
  - Handler/Data/ConfigDbHandler.cs : AddBatchServers 支持「标准链接 + 内部链接」混合订阅

传输映射（Global.Networks = raw/xhttp/kcp/grpc/ws/httpupgrade/xdrive）：
  - splithttp -> xhttp（V2RayN 无 splithttp 枚举，Xray 中以 xhttp 承载）
  - 其他非特殊传输不转换（保持标准链接）
"""

import base64
import json
import re
from urllib.parse import urlsplit, parse_qs, unquote

# 需要走 Xray 内部链接的传输
XRAY_TRANSPORTS = {"xhttp", "splithttp", "kcp", "xdrive"}

# EConfigType
CONFIG_TYPE = {"vmess": 1, "vless": 5, "trojan": 6}
# ECoreType.Xray
CORE_XRAY = 2

# Global.VmessSecurities / Global.Flows / Global.XhttpMode / Global.Networks
VMESS_SECURITIES = {"aes-128-gcm", "chacha20-poly1305", "auto", "none", "zero"}
FLOWS = {"", "xtls-rprx-vision", "xtls-rprx-vision-udp443"}
XHTTP_MODES = {"auto", "packet-up", "stream-up", "stream-one"}
NETWORKS = {"raw", "xhttp", "kcp", "grpc", "ws", "httpupgrade", "xdrive"}
KCP_HEADER_TYPES = {"srtp", "utp", "wechat-video", "dtls", "wireguard", "dns"}


def _q1(q, key, default=""):
    vals = q.get(key)
    if not vals:
        return default
    return vals[0]


def _b64json(s):
    s = (s or "").strip()
    pad = "=" * (-len(s) % 4)
    try:
        return json.loads(base64.b64decode(s + pad).decode("utf-8", "replace"))
    except Exception:
        return None


def _int(v, default=0):
    try:
        return int(str(v).strip())
    except Exception:
        return default


def _norm_net(net):
    net = (net or "").strip().lower()
    if net == "splithttp":
        return "xhttp"
    if net in ("tcp", ""):
        return "raw"
    return net if net in NETWORKS else "raw"


def _norm_sec(sec):
    sec = (sec or "").strip().lower()
    if sec in ("tls", "reality"):
        return sec
    if sec in ("xtls", "true", "1"):
        return "tls"
    return ""


def _clean_text(s):
    return re.sub(r"[\x00-\x1f<>]", "", str(s or ""))


def build_profile(link):
    """解析分享链接 -> V2RayN ProfileItem dict；失败返回 None。"""
    link = (link or "").strip()
    proto_extra = {}
    transport = {}
    rec = {
        "ConfigVersion": 4,
        "CoreType": CORE_XRAY,
        "Remarks": "",
        "Address": "",
        "Port": 0,
        "Password": "",
        "Username": "",
        "Network": "raw",
        "StreamSecurity": "",
        "AllowInsecure": "",
        "Sni": "",
        "Alpn": "",
        "Fingerprint": "",
        "PublicKey": "",
        "ShortId": "",
        "SpiderX": "",
    }

    if link.startswith("vmess://"):
        obj = _b64json(link[len("vmess://"):].split("#", 1)[0])
        if not obj:
            return None
        addr = str(obj.get("add") or "").strip()
        port = _int(obj.get("port"))
        uid = str(obj.get("id") or "").strip()
        if not addr or not port or not uid:
            return None
        rec["ConfigType"] = CONFIG_TYPE["vmess"]
        rec["Address"], rec["Port"], rec["Password"] = addr, port, uid
        rec["Remarks"] = _clean_text(obj.get("ps"))
        scy = str(obj.get("scy") or "auto").lower()
        proto_extra = {
            "AlterId": str(obj.get("aid") or "0"),
            "VmessSecurity": scy if scy in VMESS_SECURITIES else "auto",
        }
        rec["Network"] = _norm_net(obj.get("net"))
        rec["StreamSecurity"] = _norm_sec(obj.get("tls"))
        rec["Sni"] = _clean_text(obj.get("sni"))
        rec["Alpn"] = _clean_text(obj.get("alpn"))
        rec["Fingerprint"] = _clean_text(obj.get("fp"))
        if str(obj.get("insecure") or "") == "1":
            rec["AllowInsecure"] = "true"
        net = rec["Network"]
        typ = _clean_text(obj.get("type"))
        host = _clean_text(obj.get("host"))
        path = obj.get("path") or ""
        if net == "xhttp":
            transport = {
                "Host": host,
                "Path": str(path),
                "XhttpMode": typ if typ in XHTTP_MODES else "auto",
            }
        elif net == "kcp":
            transport = {"KcpHeaderType": typ if typ in KCP_HEADER_TYPES else "none",
                         "KcpSeed": str(path)}
        elif net == "ws" or net == "httpupgrade":
            transport = {"Host": host, "Path": str(path or "/")}
        elif net == "grpc":
            transport = {"GrpcAuthority": host, "GrpcServiceName": str(path)}
        # reality 扩展字段（vmess 链接里也偶见 pbk/sid/spx）
        if obj.get("pbk"):
            rec["PublicKey"] = _clean_text(obj.get("pbk"))
        if obj.get("sid"):
            rec["ShortId"] = _clean_text(obj.get("sid"))
        if obj.get("spx"):
            rec["SpiderX"] = _clean_text(obj.get("spx"))

    elif link.startswith(("vless://", "trojan://")):
        u = urlsplit(link)
        q = parse_qs(u.query, keep_blank_values=True)
        addr = u.hostname or ""
        port = _int(u.port, 443)
        user = unquote(u.username or "")
        if not addr or not port or not user:
            return None
        is_vless = link.startswith("vless://")
        rec["ConfigType"] = CONFIG_TYPE["vless"] if is_vless else CONFIG_TYPE["trojan"]
        rec["Address"], rec["Port"], rec["Password"] = addr, port, user
        rec["Remarks"] = _clean_text(unquote(u.fragment or ""))
        rec["Network"] = _norm_net(_q1(q, "type"))
        sec = _q1(q, "security")
        if not sec and not is_vless:
            sec = "tls"  # trojan 默认 tls
        rec["StreamSecurity"] = _norm_sec(sec)
        rec["Sni"] = _clean_text(_q1(q, "sni") or _q1(q, "peer"))
        rec["Alpn"] = _clean_text(_q1(q, "alpn"))
        rec["Fingerprint"] = _clean_text(_q1(q, "fp"))
        rec["PublicKey"] = _clean_text(_q1(q, "pbk"))
        rec["ShortId"] = _clean_text(_q1(q, "sid"))
        rec["SpiderX"] = _clean_text(_q1(q, "spx"))
        if _q1(q, "allowInsecure").lower() in ("1", "true"):
            rec["AllowInsecure"] = "true"

        if is_vless:
            flow = _q1(q, "flow")
            proto_extra = {
                "Flow": flow if flow in FLOWS else "",
                "VlessEncryption": _q1(q, "encryption") or "none",
            }
        else:
            proto_extra = {}

        net = rec["Network"]
        host = _clean_text(_q1(q, "host"))
        path = _q1(q, "path")
        if net == "xhttp":
            mode = _q1(q, "mode") or _q1(q, "headerType")
            transport = {"Host": host, "Path": path or "/",
                         "XhttpMode": mode if mode in XHTTP_MODES else "auto"}
            extra = _q1(q, "extra")
            if extra:
                transport["XhttpExtra"] = _clean_text(extra)
        elif net == "kcp":
            ht = _q1(q, "headerType")
            transport = {"KcpHeaderType": ht if ht in KCP_HEADER_TYPES else "none",
                         "KcpSeed": _q1(q, "seed")}
            mtu = _int(_q1(q, "mtu"), 0)
            if mtu > 0:
                transport["KcpMtu"] = mtu
        elif net == "xdrive":
            transport = {
                "XdriveService": _q1(q, "service"),
                "XdriveRemoteFolder": _q1(q, "remoteFolder"),
                "XdriveSecrets": _q1(q, "secrets"),
            }
        elif net in ("ws", "httpupgrade"):
            transport = {"Host": host, "Path": path or "/"}
        elif net == "grpc":
            transport = {"GrpcAuthority": _q1(q, "authority"),
                         "GrpcServiceName": _q1(q, "serviceName"),
                         "GrpcMode": _q1(q, "mode") or "gun"}
    else:
        return None

    # V2RayN 的 ProtoExtra / TransportExtra 是 JSON 字符串字段
    rec["ProtoExtra"] = json.dumps(proto_extra, ensure_ascii=False, separators=(",", ":"))
    rec["TransportExtra"] = json.dumps(transport, ensure_ascii=False, separators=(",", ":"))
    return rec


def to_v2rayn_link(link):
    """分享链接 -> v2rayn:// 内部链接（预设 Xray 核心）；失败返回 None。"""
    rec = build_profile(link)
    if not rec:
        return None
    try:
        json_str = json.dumps(rec, ensure_ascii=False, separators=(",", ":"))
        encoded = base64.urlsafe_b64encode(json_str.encode("utf-8")).decode("ascii").rstrip("=")
        ct = {1: "vmess", 5: "vless", 6: "trojan"}.get(rec["ConfigType"], "vless")
        return f"v2rayn://{ct}/{encoded}"
    except Exception:
        return None


def needs_xray_link(network):
    return str(network or "").lower() in XRAY_TRANSPORTS
