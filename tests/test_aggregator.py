#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""聚合器核心逻辑回归测试（仅标准库、无网络依赖）。

运行：python -m unittest discover -s tests -v
"""

import base64
import hashlib
import html
import json
import os
import shutil
import socket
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


class CarryOverTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="agg-carry-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_merge_previous_ok_prefers_current(self):
        cur = [
            {"protocol": "vless", "address": "1.2.3.4", "port": 443,
             "link": "vless://new@1.2.3.4:443", "delay": None},
        ]
        prev = [
            {"protocol": "vless", "address": "1.2.3.4", "port": 443,
             "link": "vless://old@1.2.3.4:443", "delay": 320},
            {"protocol": "ss", "address": "5.6.7.8", "port": 8388,
             "link": "ss://old@5.6.7.8:8388", "delay": 180},
        ]
        merged, carried = fetch.merge_previous_ok(cur, prev)
        self.assertEqual(carried, 1)
        self.assertEqual(len(merged), 2)
        self.assertEqual(merged[0]["link"], "vless://new@1.2.3.4:443")
        self.assertNotIn("_from_prev", merged[0])
        self.assertTrue(merged[1]["_from_prev"])
        self.assertEqual(merged[1]["address"], "5.6.7.8")

    def test_load_previous_ok_snapshot_and_fallback(self):
        # 回退：从 nodes.json 仅取 delay 有效且 link 非空者
        with open(os.path.join(self.tmp, "nodes.json"), "w", encoding="utf-8") as f:
            json.dump([
                {"protocol": "vless", "address": "1.1.1.1", "port": 443,
                 "link": "vless://a@1.1.1.1:443", "delay": 200},
                {"protocol": "vless", "address": "2.2.2.2", "port": 443,
                 "link": "vless://b@2.2.2.2:443", "delay": None},
                {"protocol": "vless", "address": "3.3.3.3", "port": 443,
                 "link": "", "delay": 150},
            ], f)
        fb = fetch.load_previous_ok(self.tmp)
        self.assertEqual(len(fb), 1)
        self.assertEqual(fb[0]["address"], "1.1.1.1")

        # 快照优先：保留 _yaml_proxy，使 YAML 来源节点也能在下轮复测
        snap = [
            {"protocol": "vless", "address": "4.4.4.4", "port": 443,
             "link": "", "delay": 260, "_yaml_proxy": {"type": "vless", "server": "4.4.4.4", "port": 443}},
            {"protocol": "vless", "address": "5.5.5.5", "port": 443, "link": "", "delay": None},
        ]
        with open(os.path.join(self.tmp, fetch.PREV_OK_FILE), "w", encoding="utf-8") as f:
            json.dump(snap, f)
        got = fetch.load_previous_ok(self.tmp)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["_yaml_proxy"]["server"], "4.4.4.4")

    def test_save_previous_ok_keeps_internal_fields(self):
        rows = [
            {"protocol": "vless", "address": "1.2.3.4", "port": 443,
             "delay": 120, "_yaml_proxy": {"type": "vless"}},
            {"protocol": "vless", "address": "2.3.4.5", "port": 443, "delay": None},
        ]
        n = fetch.save_previous_ok(rows, self.tmp)
        self.assertEqual(n, 1)
        with open(os.path.join(self.tmp, fetch.PREV_OK_FILE), encoding="utf-8") as f:
            data = json.load(f)
        self.assertEqual(len(data), 1)
        self.assertEqual(data[0]["_yaml_proxy"]["type"], "vless")


class YouneedHandlerTests(unittest.TestCase):
    def test_handler_dispatch(self):
        import youneed
        orig = youneed.fetch_youneed
        try:
            youneed.fetch_youneed = lambda src: (["ss://a@1.1.1.1:8080"], ["https://www.youneed.win/x.html"])
            texts, urls = fetch.run_source_handler({"handler": "youneed_captcha"})
            self.assertEqual(texts, ["ss://a@1.1.1.1:8080"])
            self.assertEqual(urls, ["https://www.youneed.win/x.html"])
        finally:
            youneed.fetch_youneed = orig

    def test_discover_articles_sorted_by_date(self):
        import youneed
        page = ('<a href="https://www.youneed.win/2026-12-29-old.html">old</a>'
                '<a href="https://www.youneed.win/2026-12-30-new.html">new</a>'
                '<a href="https://www.youneed.win/2026-12-28-older.html">older</a>')
        youneed.get_text = lambda opener, url, bust=True: page
        got = youneed.discover_articles("https://www.youneed.win/category/nodeshare", limit=2)
        self.assertEqual(got[:2], ["https://www.youneed.win/2026-12-30-new.html",
                                   "https://www.youneed.win/2026-12-29-old.html"])

    def test_html_entity_unescape_for_ss_nodes(self):
        # 站点正文把 base64 的 '=' 转义为 &#x3D;，必须在解析前还原
        raw = "ss://cmM0LW1kNToxNGZGUHJiZXpFM0hEWnpzTU9yNg&#x3D;&#x3D;@1.2.3.4:8080#youneed.win"
        recs, _ = fetch.extract_all(html.unescape(raw), "youneed", "auto")
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]["protocol"], "ss")
        self.assertEqual(recs[0]["address"], "1.2.3.4")


class FreenodeTagHandlerTests(unittest.TestCase):
    def test_handler_dispatch(self):
        import freenode_tag
        orig = freenode_tag.fetch_freenode
        try:
            freenode_tag.fetch_freenode = lambda src: (["proxies: []"], ["https://free.datiya.com/uploads/x.yaml"])
            texts, urls = fetch.run_source_handler({"handler": "freenode_tag"})
            self.assertEqual(texts, ["proxies: []"])
            self.assertEqual(urls, ["https://free.datiya.com/uploads/x.yaml"])
        finally:
            freenode_tag.fetch_freenode = orig

    def test_discover_posts_sorted_and_limited(self):
        import freenode_tag
        page = ('<a href="https://freenode.openrunner.net/post/20261228/">28</a>'
                '<a href="https://freenode.openrunner.net/post/20261230/">30</a>'
                '<a href="https://freenode.openrunner.net/post/20261229/">29</a>')
        orig = fetch.download
        try:
            fetch.download = lambda url, **kw: page
            self.assertEqual(freenode_tag.discover_posts({"max_posts": 2}), ["20261230", "20261229"])
        finally:
            fetch.download = orig

    def test_extract_yaml_urls_ignores_typo_domain(self):
        import freenode_tag
        page = ('<a href="https://free.datiya.com/uploads/20261230-clash.yaml">clash</a>'
                '<a href="https://free.datiy.com/uploads/20261230-v2ray.txt">typo</a>')
        self.assertEqual(freenode_tag.extract_yaml_urls(page, "20261230"),
                         ["https://free.datiya.com/uploads/20261230-clash.yaml"])
        self.assertEqual(freenode_tag.extract_yaml_urls("<html></html>", "20261230"),
                         ["https://free.datiya.com/uploads/20261230-clash.yaml"])


class TcpingTests(unittest.TestCase):
    def setUp(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]

    def tearDown(self):
        self.sock.close()

    def test_loopback_success_and_stats(self):
        import tcping
        closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed.bind(("127.0.0.1", 0))
        closed_port = closed.getsockname()[1]
        closed.close()
        recs = [
            {"address": "127.0.0.1", "port": self.port},
            {"address": "127.0.0.1", "port": closed_port},
            {"address": "", "port": None},
        ]
        s = tcping.measure(recs, timeout_ms=800, concurrency=4, log=lambda *a, **kw: None)
        self.assertEqual(s["method"], "tcping")
        self.assertEqual(s["total"], 3)
        self.assertEqual(s["tested"], 2)
        self.assertEqual(s["skipped"], 1)
        self.assertEqual(s["ok"], 1)
        self.assertEqual(s["failed"], 1)
        self.assertIsInstance(recs[0]["delay"], int)
        self.assertGreaterEqual(recs[0]["delay"], 1)
        self.assertEqual(recs[0]["_delay_err"], "")
        self.assertIsNone(recs[1]["delay"])
        self.assertTrue(recs[1]["_delay_err"])
        self.assertIsNone(recs[2]["delay"])
        for k in ("min_ms", "median_ms", "avg_ms", "p90_ms", "max_ms", "ok_rate", "elapsed_s"):
            self.assertIn(k, s)

    def test_target_validation(self):
        import tcping
        self.assertEqual(tcping._target({"address": "1.2.3.4", "port": "443"}), ("1.2.3.4", 443))
        self.assertIsNone(tcping._target({"address": "1.2.3.4", "port": 0}))
        self.assertIsNone(tcping._target({"address": "1.2.3.4", "port": 70000}))
        self.assertIsNone(tcping._target({"address": "", "port": 443}))

    def test_report_reflects_tcping_mode(self):
        stats = {"total": 20, "unique": 20, "sources": [], "regions": [], "protocols": {},
                 "networks": {}, "tls": {},
                 "latency": {"method": "tcping", "timeout_ms": 3000, "ok": 10, "tested": 20,
                             "avg_ms": 100, "median_ms": 80, "p90_ms": 200,
                             "carry_over": {"enabled": True, "carried_into_test": 2,
                                            "carried_ok": 1, "carried_failed": 1}},
                 "speedtest": {"disabled": True}}
        rep = fetch.build_report([], stats, "2026-12-31 00:00:00 UTC+8")
        self.assertIn("TCPing", rep)
        self.assertNotIn("generate_204", rep)
        self.assertIn("TCP 三次握手", rep)


class UdpParserTests(unittest.TestCase):
    def test_parse_tuic(self):
        link = ("tuic://4aa8b639-21ab-45df-acf3-1b9f9a605e35:pw@1.2.3.4:33556"
                "?alpn=h3&congestion_control=bbr&sni=sub.example.com"
                "&udp_relay_mode=native&allow_insecure=1#demo")
        p = latency.to_proxy({"protocol": "tuic", "link": link}, "t1")
        self.assertIsNotNone(p)
        self.assertEqual(p["type"], "tuic")
        self.assertEqual(p["uuid"], "4aa8b639-21ab-45df-acf3-1b9f9a605e35")
        self.assertEqual(p["password"], "pw")
        self.assertEqual(p["congestion-control"], "bbr")
        self.assertEqual(p["udp-relay-mode"], "native")
        self.assertEqual(p["alpn"], ["h3"])
        self.assertTrue(p["skip-cert-verify"])

    def test_parse_wireguard(self):
        link = ("wireguard://eGpcqvonUvA7%2Fm1lcaERbf2opGESbp375ieSliLc3WU%3D@8.6.112.100:878"
                "?publickey=bmXOC%2BF1FxEMF9dyiK2H5%2F1SUtzH0JuVo51h2wPfgyo%3D"
                "&address=172.16.0.2%2F32%2C2606%3A4700%3A110%3A8af2%2F128"
                "&mtu=1420&reserved=187%2C5%2C232&keepalive=25")
        p = latency.to_proxy({"protocol": "wireguard", "link": link}, "w1")
        self.assertIsNotNone(p)
        self.assertEqual(p["type"], "wireguard")
        self.assertEqual(p["ip"], "172.16.0.2")
        self.assertEqual(p["reserved"], [187, 5, 232])
        self.assertEqual(p["mtu"], 1420)
        self.assertEqual(p["persistent-keepalive"], 25)
        self.assertEqual(p["public-key"], "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=")

    def test_parse_wireguard_requires_public_key(self):
        link = ("wireguard://eGpcqvonUvA7%2Fm1lcaERbf2opGESbp375ieSliLc3WU%3D@8.6.112.100:878"
                "?address=172.16.0.2%2F32")
        self.assertIsNone(latency.to_proxy({"protocol": "wireguard", "link": link}, "w2"))

    def test_parse_reserved_variants(self):
        self.assertEqual(latency._parse_reserved("0"), [0, 0, 0])
        self.assertEqual(latency._parse_reserved("187,5,232"), [187, 5, 232])
        import base64
        self.assertEqual(latency._parse_reserved(base64.b64encode(b"\x01\x02\x03").decode()), [1, 2, 3])
        self.assertIsNone(latency._parse_reserved("187,5,232,9"))

    def test_parse_hysteria(self):
        link = ("hysteria://dongtaiwang.com@38.174.184.195:25674"
                "?upmbps=20&downmbps=55&security=tls&sni=bing.com"
                "&insecure=1&alpn=h3&protocol=udp#demo")
        p = latency.to_proxy({"protocol": "hysteria", "link": link}, "h1")
        self.assertIsNotNone(p)
        self.assertEqual(p["type"], "hysteria")
        self.assertEqual(p["auth-str"], "dongtaiwang.com")
        self.assertEqual(p["up"], "20 Mbps")
        self.assertEqual(p["down"], "55 Mbps")
        self.assertEqual(p["protocol"], "udp")
        self.assertEqual(p["alpn"], ["h3"])
        self.assertTrue(p["skip-cert-verify"])


class FetchBudgetTests(unittest.TestCase):
    def test_shared_url_cache_only_success(self):
        cache = fetch.SharedUrlCache()
        cache.put("u1", "vmess://abc")
        self.assertEqual(cache.get("u1"), "vmess://abc")
        self.assertIsNone(cache.get("u2"))

    def test_fetch_extra_url_uses_cache(self):
        cache = fetch.SharedUrlCache()
        cache.put("u1", "vmess://cached")
        calls = []
        orig = fetch.download
        fetch.download = lambda *a, **k: calls.append((a, k)) or "vmess://fresh"
        try:
            u, text, err = fetch._fetch_extra_url("u1", False, False, 20, 0, cache)
            self.assertEqual((u, text, err), ("u1", "vmess://cached", ""))
            self.assertEqual(calls, [])
            u, text, err = fetch._fetch_extra_url("u2", False, False, 20, 0, cache)
            self.assertEqual((u, text, err), ("u2", "vmess://fresh", ""))
            self.assertEqual(cache.get("u2"), "vmess://fresh")
            self.assertEqual(calls[0][1]["timeout"], 20)
            self.assertEqual(calls[0][1]["retries"], 0)
        finally:
            fetch.download = orig

    def test_process_source_multi_url_concurrent_and_ordered(self):
        import time
        orig = fetch.download
        calls = []

        def fake_download(url, **kw):
            calls.append(url)
            time.sleep(0.15 if url.endswith("slow") else 0.01)
            return "ss://" + url.rsplit("/", 1)[-1]

        fetch.download = fake_download
        try:
            src = {
                "name": "multi-demo", "url": "https://x/first",
                "extra_urls": ["https://x/slow", "https://x/last", "https://x/first"],
                "format": "raw",
            }
            recs, status = fetch.process_source(
                src, {"multi_url_timeout_s": 20, "multi_url_retries": 0,
                      "multi_url_concurrency": 8}, fetch.SharedUrlCache())
            self.assertEqual(status["status"], "成功")
            self.assertEqual(len(recs), 3)
            self.assertIn("first", status["used_url"])
            self.assertIn("slow", status["used_url"])
            self.assertIn("last", status["used_url"])
            self.assertEqual(len(calls), 3)  # 重复地址已去重
        finally:
            fetch.download = orig

    def test_process_source_source_level_timeout_override(self):
        orig = fetch.download
        seen = []
        fetch.download = lambda url, **kw: seen.append(kw) or "vless://ok"
        try:
            src = {"name": "slow-src", "url": "https://x/a",
                   "format": "raw", "timeout": 12, "retries": 1}
            fetch.process_source(src, {"fetch_timeout_s": 60, "fetch_retries": 2})
            self.assertEqual(seen[0]["timeout"], 12)
            self.assertEqual(seen[0]["retries"], 1)
        finally:
            fetch.download = orig

    def test_curl_retry_max_time_bounded(self):
        import subprocess
        orig_run = subprocess.run
        seen = []

        def fake_run(cmd, **kw):
            seen.append(cmd)
            raise RuntimeError("stop")

        subprocess.run = fake_run
        try:
            fetch._download_once("https://example.invalid/x", 20, False, False, False, True)
        except RuntimeError:
            pass
        finally:
            subprocess.run = orig_run
        curl_cmds = [c for c in seen if isinstance(c, list) and c and "curl" in c[0]]
        self.assertEqual(len(curl_cmds), 1)
        self.assertIn("--retry-max-time", curl_cmds[0])
        self.assertEqual(curl_cmds[0][curl_cmds[0].index("--retry-max-time") + 1], "20")


if __name__ == "__main__":
    unittest.main()
