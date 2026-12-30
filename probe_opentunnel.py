#!/usr/bin/env python3
"""opentunnel.net 只读云端探测：sitemap 路径分析与公开 API/静态端点验证。"""
import collections
import html
import json
import os
import re
import urllib.parse

import fetch

HOST = "https://opentunnel.net"
TARGET = HOST + "/zh/v2ray-servers"
NODE_RE = re.compile(
    r"(?:vmess|vless|trojan|ss|ssr|hysteria2|hy2|anytls|hysteria|tuic)://[^\s\"'<>`)\]}]+", re.I)
B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>")


def short_err(e):
    return f"{type(e).__name__}: {e}"[:250]


def get_text(url, reader=False):
    return fetch.download(url, reader_fallback=reader, fresh=True, retries=1)


def parse_text(text, name):
    plain = html.unescape(text)
    nodes = list(dict.fromkeys(NODE_RE.findall(plain)))
    b64 = list(dict.fromkeys(m.group(0) for m in B64_RE.finditer(plain)))
    recs, fmt = fetch.extract_all(plain, name, "auto")
    return {
        "bytes": len(text),
        "node_urls": len(nodes),
        "b64": len(b64),
        "parsed_nodes": len(recs),
        "format": fmt,
        "protocols": dict(collections.Counter(r.get("protocol") for r in recs)),
        "preview": re.sub(r"\s+", " ", plain)[:220],
        "sample": [r.get("link", "")[:120] for r in recs[:2]],
    }


def main():
    report = {"sitemap": {}, "endpoints": []}
    # 1) sitemap 路径分布
    try:
        sm = get_text(HOST + "/sitemap.xml")
        urls = [u.strip() for u in LOC_RE.findall(sm)]
        report["sitemap"]["total_urls"] = len(urls)
        paths = [urllib.parse.urlparse(u).path for u in urls]
        report["sitemap"]["top_segments"] = dict(collections.Counter(
            p.strip("/").split("/")[0] or "(root)" for p in paths).most_common(20))
        kw = ("api", "sub", "json", "txt", "yaml", "yml", "export", "raw", "download", "node", "server")
        hits = [u for u in urls if any(k in u.lower() for k in kw)]
        report["sitemap"]["keyword_urls"] = len(hits)
        report["sitemap"]["keyword_samples"] = hits[:60]
        print("sitemap urls:", len(urls), "keyword hits:", len(hits), flush=True)
        print("top segments:", report["sitemap"]["top_segments"], flush=True)
        print("keyword samples:", hits[:25], flush=True)
    except Exception as e:
        report["sitemap"]["error"] = short_err(e)
        print("sitemap ERR:", report["sitemap"]["error"], flush=True)

    # 2) 候选公开端点
    endpoints = [
        HOST + "/api/v2ray-servers",
        HOST + "/api/nodes",
        HOST + "/v2ray-servers.json",
        HOST + "/v2ray-servers.txt",
        HOST + "/status",
        HOST + "/v2ray-servers/protocol/ss",
        HOST + "/zh/v2ray-servers/protocol/ss",
    ]
    for u in endpoints:
        item = {"url": u}
        try:
            t = get_text(u)
            item.update(parse_text(t, "opentunnel"))
        except Exception as e:
            item["error"] = short_err(e)
        report["endpoints"].append(item)
        print(f"[EP] {u} bytes={item.get('bytes', 0)} parsed={item.get('parsed_nodes', 0)} "
              f"node_urls={item.get('node_urls', 0)} preview={item.get('preview', '')[:90]} "
              f"err={item.get('error', '')}", flush=True)

    os.makedirs("output", exist_ok=True)
    with open("output/probe_opentunnel.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
