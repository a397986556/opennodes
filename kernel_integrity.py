#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""内核二进制 SHA256 固定与校验。

kernel_sha256.json 记录官方发布资产解压后可执行文件的 SHA256
（键格式: "mihomo:1.19.35:mihomo-linux-amd64-v1-v1.19.35.gz"）。
下载 mihomo / Xray 内核时，除严格 TLS 校验外，再对照固定哈希校验实际执行的文件；
未收录的平台/版本可用 MIHOMO_SHA256 / XRAY_SHA256 环境变量注入期望值，
否则跳过哈希比对（仍保留严格 TLS 与魔数/大小校验）。
"""

import hashlib
import hmac
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
PIN_FILE = os.path.join(HERE, "kernel_sha256.json")


def expected_sha256(kind, version, asset, env_var=""):
    """返回期望的二进制 SHA256（小写），无记录时返回空串。"""
    env_val = os.environ.get(env_var, "").strip().lower() if env_var else ""
    if env_val:
        return env_val
    try:
        with open(PIN_FILE, "r", encoding="utf-8") as f:
            pins = json.load(f)
    except (OSError, ValueError):
        return ""
    key = f"{kind}:{version}:{asset}"
    entry = pins.get(key)
    if isinstance(entry, dict):
        return str(entry.get("binary_sha256") or "").lower()
    return str(entry or "").lower()


def verify_binary(kind, version, asset, data, env_var=""):
    """校验内核二进制 SHA256；不匹配时抛错，阻止可执行文件或缓存落盘。"""
    want = expected_sha256(kind, version, asset, env_var)
    if not want:
        return
    got = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(got, want):
        raise RuntimeError(
            f"{kind} v{version} 二进制 SHA256 校验失败（{asset}）: "
            f"期望 {want[:16]}…，实际 {got[:16]}…；已拒绝写入/执行"
        )
