#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""聚合器核心逻辑回归测试（仅标准库、无网络依赖）。

运行：python -m unittest discover -s tests -v
"""

import base64
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import fetch
import kernel_integrity
import latency
import v2raynlink


class FingerprintTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="agg-fp-")
        for fn in fetch.DATA_FILES:
            with open(os.path.join(self.tmp, fn), "w", encoding="utf-8") as f:
                f.write(f"data:{fn}\n")
        with open(os.path.join(self.tmp, "stats.json"), "w", encoding="utf-8") as f:
            json.dump({"generated_at": "2026-12-23 12:00:00 UTC+8"}, f)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_timestamp_insensitive(self):
        d1 = fetch.data_fingerprint(self.tmp)
        p = os.path.join(self.tmp, "stats.json")
        with open(p, "r", encoding="utf-8") as f:
            s = json.load(f)
        s["generated_at"] = "2099-01-01 00:00:00 UTC+8"
        with open(p, "w", encoding="utf-8") as f:
            json.dump(s, f)
        self.assertEqual(d1, fetch.data_fingerprint(self.tmp))

    def test_content_sensitive(self):
        d1 = fetch.data_fingerprint(self.tmp)
        with open(os.path.join(self.tmp, "nodes.txt"), "a", encoding="utf-8") as f:
            f.write("vless://new\n")
        self.assertNotEqual(d1, fetch.data_fingerprint(self.tmp))


class TlsPolicyTests(unittest.TestCase):
    def test_default_strict(self):
        self.assertFalse(fetch._tls_insecure("https://gh-proxy.com/https://raw.githubusercontent.com/a/b/main/c"))
        self.assertEqual(fetch._ssl_context(False).verify_mode.name, "CERT_REQUIRED")
        self.assertNotIn("-k", fetch._curl_tls_args(False))

    def test_explicit_exception(self):
        self.assertTrue(fetch._tls_insecure("https://example.com/sub", insecure_tls=True))
        self.assertEqual(fetch._ssl_context(True).verify_mode.name, "CERT_NONE")
        self.assertIn("-k", fetch._curl_tls_args(True))

    def test_retryable_classification(self):
        self.assertTrue(fetch._is_retryable("SSL: UNEXPECTED_EOF_WHILE_READING"))
        self.assertTrue(fetch._is_retryable("502 Bad Gateway"))
        self.assertFalse(fetch._is_retryable("CERTIFICATE_VERIFY_FAILED"))


class DedupTests(unittest.TestCase):
    def test_server_vs_exact(self):
        a = {"protocol": "vless", "address": "1.2.3.4", "port": 443, "link": "vless://a@1.2.3.4:443"}
        b = {"protocol": "vless", "address": "1.2.3.4", "port": 443, "link": "vless://b@1.2.3.4:443"}
        self.assertEqual(fetch.dedup_key(a), fetch.dedup_key(b))
        self.assertNotEqual(fetch.dedup_key(a, "exact"), fetch.dedup_key(b, "exact"))


class ParseTests(unittest.TestCase):
    def test_b64json_trailing_glue(self):
        obj = {"v": "2", "ps": "demo", "add": "1.2.3.4", "port": 443, "id": "u"}
        b64 = base64.b64encode(json.dumps(obj).encode()).decode()
        rec = fetch.parse_line("vmess://" + b64 + "vless", "t")
        self.assertIsNotNone(rec)
        self.assertEqual(rec["address"], "1.2.3.4")

    def test_vless_parse(self):
        link = "vless://uuid@1.2.3.4:443?encryption=none&security=reality&fp=chrome&type=ws#demo"
        rec = fetch.parse_line(link, "t")
        self.assertIsNotNone(rec)
        self.assertEqual(rec["protocol"], "vless")
        self.assertEqual(rec["tls"], "reality")


class KernelIntegrityTests(unittest.TestCase):
    def test_pin_match_and_mismatch(self):
        pins = {"mihomo:1.19.35:test.bin": {"binary_sha256": hashlib.sha256(b"ok").hexdigest()}}
        tmp = tempfile.mkdtemp(prefix="agg-pin-")
        old = kernel_integrity.PIN_FILE
        try:
            kernel_integrity.PIN_FILE = os.path.join(tmp, "kernel_sha256.json")
            with open(kernel_integrity.PIN_FILE, "w", encoding="utf-8") as f:
                json.dump(pins, f)
            kernel_integrity.verify_binary("mihomo", "1.19.35", "test.bin", b"ok")
            with self.assertRaises(RuntimeError):
                kernel_integrity.verify_binary("mihomo", "1.19.35", "test.bin", b"tampered")
        finally:
            kernel_integrity.PIN_FILE = old
            shutil.rmtree(tmp, ignore_errors=True)


class V2RayNLinkTests(unittest.TestCase):
    def test_core_presets(self):
        self.assertTrue(v2raynlink.needs_xray_link("xhttp"))
        self.assertTrue(v2raynlink.needs_singbox_protocol_link("anytls://u:p@1.2.3.4:443"))
        self.assertTrue(v2raynlink.needs_singbox_protocol_link("tuic://u:p@1.2.3.4:443"))
        self.assertTrue(v2raynlink.needs_singbox_link({
            "link": "vless://uuid@1.2.3.4:80?encryption=none&security=none&type=ws"}))

    def test_reality_fingerprint_fallback(self):
        link = "vless://uuid@1.2.3.4:443?security=reality&pbk=aaaa&sid=bbbb&type=tcp"
        out = v2raynlink.to_v2rayn_link(link, core_type=v2raynlink.CORE_XRAY)
        self.assertTrue(out.startswith("v2rayn://vless/"))
        payload = out.split("/", 3)[3]
        payload += "=" * (-len(payload) % 4)
        rec = json.loads(base64.urlsafe_b64decode(payload))
        self.assertEqual(rec["ConfigType"], 5)
        self.assertEqual(rec["CoreType"], v2raynlink.CORE_XRAY)
        self.assertEqual(rec["Fingerprint"], "chrome")

    def test_anytls_presets_singbox(self):
        link = "anytls://uuid:pass@1.2.3.4:443?sni=example.com"
        out = v2raynlink.to_v2rayn_link(link, core_type=v2raynlink.CORE_SINGBOX)
        self.assertTrue(out.startswith("v2rayn://anytls/"))
        payload = out.split("/", 3)[3]
        payload += "=" * (-len(payload) % 4)
        rec = json.loads(base64.urlsafe_b64decode(payload))
        self.assertEqual(rec["ConfigType"], 11)
        self.assertEqual(rec["CoreType"], v2raynlink.CORE_SINGBOX)


class YamlBlockScalarAndCaTests(unittest.TestCase):
    def test_block_scalar_pem_ca(self):
        yaml_text = (
            "proxies:\n"
            "- name: ovpn\n"
            "  type: openvpn\n"
            "  server: 1.2.3.4\n"
            "  port: 443\n"
            "  ca: |-\n"
            "    -----BEGIN CERTIFICATE-----\n"
            "    MIIB\n"
            "    -----END CERTIFICATE-----\n"
            "  proto: tcp\n"
        )
        recs = fetch.parse_clash_yaml(yaml_text, "unit")
        self.assertEqual(len(recs), 1)
        ca = recs[0]["_yaml_proxy"]["ca"]
        self.assertIn("-----BEGIN CERTIFICATE-----", ca)
        self.assertIn("-----END CERTIFICATE-----", ca)
        self.assertNotIn("|-", ca)
        # mihomo 不支持 openvpn，转换阶段应跳过
        self.assertIsNone(latency.to_proxy(recs[0], "n0"))

    def test_invalid_ca_dropped(self):
        raw = {"type": "vless", "server": "1.2.3.4", "port": 443, "uuid": "u", "ca": "|-"}
        p = latency.from_yaml_proxy(raw, "n0")
        self.assertNotIn("ca", p)
        raw["ca"] = "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----"
        self.assertIn("ca", latency.from_yaml_proxy(raw, "n0"))


if __name__ == "__main__":
    unittest.main()
