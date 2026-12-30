#!/usr/bin/env python3
"""opentunnel.net 只读云端探测：验证 /api/nodes 参数与 Public V2Ray LIVE 入口。"""
import collections
import html
import json
import os
import re
import urllib.request

import fetch

HOST = "https://opentunnel.net"
HREF_RE = re.compile(r"""<a[^>]*\bhref\s*=\s*["']([^"']+)["']""", re.I)
NODE_RE = re.compile(r"(?:vmess|vless|trojan|ss|ssr|hysteria2|hy2|anytls|tuic)://[^\s\"'<>`)\]}]+", re.I)
B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")


def short_err(e):
    return f"{type(e).__name__}: {e}"[:250]


def inspect(text, name):
    plain = html.unescape(text)
    nodes = list(dict.fromkeys(NODE_RE.findall(plain)))
    b64 = list(dict.fromkeys(m.group(0) for m in B64_RE.finditer(plain)))
    recs, fmt = fetch.extract_all(plain, name, "auto")
    return {"bytes": len(text), "node_urls": len(nodes), "b64": len(b64),
            "parsed_nodes": len(recs), "format": fmt,
            "protocols": dict(collections.Counter(r.get("protocol") for r in recs)),
            "title": (re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S).group(1).strip()[:100]
                      if re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S) else ""),
            "preview": re.sub(r"\s+", " ", plain)[:260],
            "sample": [r.get("link", "")[:120] for r in recs[:2]]}


def main():
    report = {"links": [], "endpoints": []}
    # 1) 从可访问页面提取与 Public V2Ray / LIVE / 订阅相关链接
    for page in (HOST + "/status", HOST + "/api/nodes?ot_lang=en"):
        try:
            t = fetch.download(page, fresh=True, retries=1)
            hrefs = list(dict.fromkeys(html.unescape(u) for u in HREF_RE.findall(t)))
            hits = [u for u in hrefs if any(k in u.lower() for k in
                    ("v2ray", "live", "public", "sub", "api", "clash", "nodes"))]
            report["links"].append({"page": page, "hits": hits[:60]})
            print("LINKS from", page, ":", hits[:30], flush=True)
        except Exception as e:
            print("LINKS ERR", page, short_err(e), flush=True)

    # 2) 候选接口
    targets = [
        (HOST + "/api/nodes?ot_lang=en", {}),
        (HOST + "/api/nodes?ot_lang=zh", {}),
        (HOST + "/api/nodes?ot_lang=en", {"HX-Request": "true"}),
        (HOST + "/v2ray-servers/live", {}),
    ]
    for u, extra in targets:
        item = {"url": u, "headers": extra}
        try:
            req = urllib.request.Request(u, headers={
                "User-Agent": "Mozilla/5.0", "Cache-Control": "no-cache, no-store, max-age=0",
                "Pragma": "no-cache", **extra})
            with urllib.request.urlopen(req, timeout=40) as r:
                t = r.read().decode("utf-8", "replace")
            item.update(inspect(t, "opentunnel"))
        except Exception as e:
            item["error"] = short_err(e)
        report["endpoints"].append(item)
        print(f"[EP] {u} extra={extra} bytes={item.get('bytes', 0)} "
              f"title={item.get('title', '')} parsed={item.get('parsed_nodes', 0)} "
              f"node_urls={item.get('node_urls', 0)} err={item.get('error', '')} "
              f"preview={item.get('preview', '')[:120]}", flush=True)

    os.makedirs("output", exist_ok=True)
    with open("output/probe_opentunnel.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
