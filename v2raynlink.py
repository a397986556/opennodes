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
import ipaddress
import json
import re
from urllib.parse import urlsplit, parse_qs, unquote

# 需要走 Xray 内部链接的传输（sing-box 不支持这些传输）
XRAY_TRANSPORTS = {"xhttp", "splithttp", "kcp", "xdrive"}

# EConfigType（2dust/v2rayN Enums/EConfigType.cs @ 8.0.6）
# 注意：Hysteria(v1) 与 SSR 在该版本无对应枚举，V2RayN 不支持，无法生成内部链接。
CONFIG_TYPE = {"vmess": 1, "vless": 5, "trojan": 6, "tuic": 8, "anytls": 11}
# ECoreType：Xray=2, sing_box=24（见 2dust/v2rayN Enums/ECoreType.cs @ 8.0.6）
CORE_XRAY = 2
CORE_SINGBOX = 24

# InsecureNodeChecker.IsInsecure 的私有域名后缀私白名单
PRIVATE_DOMAINS = ["lan", "localdomain", "example", "invalid", "localhost", "test",
                   "local", "home.arpa", "internal"]
# sing-box 支持非 raw 传输的协议（NodeValidator.ValidateSingboxTransport）
SINGBOX_TRANSPORT_PROTOCOLS = {"vmess", "vless", "trojan", "ss"}

# Global.VmessSecurities / Global.Flows / Global.XhttpMode / Global.Networks
VMESS_SECURITIES = {"aes-128-gcm", "chacha20-poly1305", "auto", "none", "zero"}
FLOWS = {"", "xtls-rprx-vision", "xtls-rprx-vision-udp443"}
XHTTP_MODES = {"auto", "packet-up", "stream-up", "stream-one"}
NETWORKS = {"raw", "xhttp", "kcp", "grpc", "ws", "httpupgrade", "xdrive"}
KCP_HEADER_TYPES = {"srtp", "utp", "wechat-video", "dtls", "wireguard", "dns"}
# Xray / V2RayN 认可的 uTLS 指纹（REALITY 客户端必填）
FINGERPRINTS = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random"}


def _q1(q, key, default=""):
    vals = q.get(key)
    if not vals:
        return default
    return vals[0]


def _b64json(s):
    s = str(s or "").strip()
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
    # vmess JSON 的 net 偶见布尔/数字等脏值，统一转字符串再处理
    net = str(net or "").strip().lower()
    if net == "splithttp":
        return "xhttp"
    if net in ("tcp", ""):
        return "raw"
    return net if net in NETWORKS else "raw"


def _norm_sec(sec):
    # vmess JSON 的 tls 常为布尔 true/false（旧格式），统一转字符串；
    # str(True).lower()=="true" 命中下面的映射 -> tls，str(False)=="false" -> 空。
    sec = str(sec or "").strip().lower()
    if sec in ("tls", "reality"):
        return sec
    if sec in ("xtls", "true", "1"):
        return "tls"
    return ""


def _clean_text(s):
    return re.sub(r"[\x00-\x1f<>]", "", str(s or ""))


def build_profile(link, core_type=CORE_XRAY):
    """解析分享链接 -> V2RayN ProfileItem dict；失败返回 None。

    core_type: 预设的核心（默认 Xray=2）；对命中不安全检查的节点传 CORE_SINGBOX=24。
    """
    link = str(link or "").strip()
    proto_extra = {}
    transport = {}
    rec = {
        "ConfigVersion": 4,
        "CoreType": core_type,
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

    elif link.startswith(("anytls://", "tuic://")):
        # sing-box 专用协议：Xray 不支持（Global.XraySupportConfigType 不含二者），
        # 必须预设 sing_box(CoreType=24) 才能启动。两种核心均只接受 raw 传输。
        u = urlsplit(link)
        q = parse_qs(u.query, keep_blank_values=True)
        addr = u.hostname or ""
        port = _int(u.port, 443)
        raw_user = unquote(u.username or "")
        if not addr or not port:
            return None
        is_anytls = link.startswith("anytls://")
        rec["ConfigType"] = CONFIG_TYPE["anytls"] if is_anytls else CONFIG_TYPE["tuic"]
        rec["Address"], rec["Port"] = addr, port
        rec["Remarks"] = _clean_text(unquote(u.fragment or ""))
        rec["Network"] = "raw"
        rec["StreamSecurity"] = _norm_sec(_q1(q, "security") or "tls")
        rec["Sni"] = _clean_text(_q1(q, "sni") or _q1(q, "peer"))
        rec["Alpn"] = _clean_text(_q1(q, "alpn"))
        rec["Fingerprint"] = _clean_text(_q1(q, "fp"))
        rec["PublicKey"] = _clean_text(_q1(q, "pbk"))
        rec["ShortId"] = _clean_text(_q1(q, "sid"))
        rec["SpiderX"] = _clean_text(_q1(q, "spx"))
        if is_anytls:
            rec["Password"] = raw_user
            if _q1(q, "insecure").lower() in ("1", "true"):
                rec["AllowInsecure"] = "true"
        else:
            # tuic 的 userinfo 为 uuid:password；urlsplit 已按首个 ':' 拆成 username/password，
            # password 里若还有 ':' 会完整保留在 u.password 中（与 V2RayN Split(':',2) 一致）。
            rec["Username"] = raw_user
            rec["Password"] = unquote(u.password or "")
            if _q1(q, "allow_insecure").lower() in ("1", "true"):
                rec["AllowInsecure"] = "true"
            proto_extra = {"CongestionControl": _q1(q, "congestion_control")}
        if not rec["Password"]:
            return None
    else:
        return None

    # REALITY 客户端必须携带合法 uTLS 指纹，否则 Xray 内核启动即 FATAL:
    # "uTLS is required by reality client"。分享链接常省略 fp 参数或给出非法值，
    # 统一兜底为 chrome（与测速端 _ensure_reality_utls 保持一致）。
    if rec.get("StreamSecurity") == "reality" or rec.get("PublicKey"):
        fp = str(rec.get("Fingerprint") or "").strip().lower()
        if fp not in FINGERPRINTS:
            rec["Fingerprint"] = "chrome"

    # V2RayN 的 ProtoExtra / TransportExtra 是 JSON 字符串字段
    rec["ProtoExtra"] = json.dumps(proto_extra, ensure_ascii=False, separators=(",", ":"))
    rec["TransportExtra"] = json.dumps(transport, ensure_ascii=False, separators=(",", ":"))
    return rec


def to_v2rayn_link(link, core_type=CORE_XRAY):
    """分享链接 -> v2rayn:// 内部链接（可指定核心）；失败返回 None。"""
    rec = build_profile(link, core_type=core_type)
    if not rec:
        return None
    try:
        json_str = json.dumps(rec, ensure_ascii=False, separators=(",", ":"))
        encoded = base64.urlsafe_b64encode(json_str.encode("utf-8")).decode("ascii").rstrip("=")
        ct = {1: "vmess", 5: "vless", 6: "trojan", 8: "tuic", 11: "anytls"}.get(rec["ConfigType"], "vless")
        return f"v2rayn://{ct}/{encoded}"
    except Exception:
        return None


def needs_xray_link(network):
    return str(network or "").lower() in XRAY_TRANSPORTS


def needs_singbox_protocol_link(link):
    """anytls/tuic 是 sing-box 专用协议：Xray 的 XraySupportConfigType 不含二者，
    标准链接导入后默认走 Xray 会「运行 core 失败」。必须转 sing_box 内部链接。"""
    s = str(link or "").lower()
    return s.startswith(("anytls://", "tuic://"))


def _is_public_address(host):
    """复现 InsecureNodeChecker 对「公网地址」的判定。"""
    if not host:
        return False
    host = str(host).strip().strip("[]")
    try:
        addr = ipaddress.ip_address(host)
        # 169.254.x.x 亦视为非公网
        if addr.version == 4:
            b = addr.packed
            if b[0] == 169 and b[1] == 254:
                return False
        return not addr.is_private and not addr.is_loopback and not addr.is_link_local
    except ValueError:
        domain = host.rstrip(".").lower()
        if "." not in domain:
            return False
        return not any(domain == s or domain.endswith("." + s) for s in PRIVATE_DOMAINS)


def needs_singbox_link(node):
    """判定节点是否被 V2RayN 8.0.6 的 InsecureNodeChecker 视为不安全。

    当节点走 Xray 核心且满足：ConfigType ∈ {VLESS, Trojan}、非 TLS/REALITY、
    VLESS 加密为 none/空、地址为公网时，V2RayN 拒绝启动内核。
    该检查仅对 Xray 核心生效，故此类节点改用 sing_box 核心（CoreType=24）
    即可正常启动（前提：sing-box 支持其协议与传输）。

    严格复现源码：ServiceLib/Handler/Builder/InsecureNodeChecker.cs @ 8.0.6。
    """
    link = node.get("link") if isinstance(node, dict) else node
    if not link or str(link).startswith("v2rayn://"):
        return False
    rec = build_profile(link)
    if not rec:
        return False
    ct = rec.get("ConfigType")
    # 仅 VLESS(5) / Trojan(6) 受检查
    if ct not in (CONFIG_TYPE["vless"], CONFIG_TYPE["trojan"]):
        return False
    # 有 TLS / REALITY 则安全，不受检查
    if rec.get("StreamSecurity") in ("tls", "reality"):
        return False
    # VLESS 有非空且非 none 的加密则安全
    if ct == CONFIG_TYPE["vless"]:
        try:
            pe = json.loads(rec.get("ProtoExtra") or "{}")
        except Exception:
            pe = {}
        enc = str(pe.get("VlessEncryption") or "").strip().lower()
        if enc and enc != "none":
            return False
    # 地址必须是公网
    if not _is_public_address(rec.get("Address")):
        return False
    # 必须 sing-box 支持该协议与传输，否则预设 sing_box 也无意义
    net = rec.get("Network")
    if net in ("xhttp", "kcp", "xdrive"):
        return False
    proto = {1: "vmess", 5: "vless", 6: "trojan"}.get(ct)
    if proto not in SINGBOX_TRANSPORT_PROTOCOLS and net != "raw":
        return False
    return True
