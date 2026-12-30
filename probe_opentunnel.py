#!/usr/bin/env python3
"""opentunnel.net/zh/v2ray-servers 只读云端探测（不改动生产 sources.json 与 output 数据）。"""
import collections
import html
import json
import os
import re

import fetch

URL = "https://opentunnel.net/zh/v2ray-servers"
NODE_RE = re.compile(
    r"(?:vmess|vless|trojan|ss|ssr|hysteria2|hy2|anytls|hysteria|tuic)://[^\s\"'<>`)\]}]+",
    re.I,
)
B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
HREF_RE = re.compile(r"""(?:href|src)\s*=\s*["']([^"']+)["']""", re.I)
SUB_HINT_RE = re.compile(r"(sub|clash|v2ray|subscribe|api|json|yaml|yml|txt|nodes|servers)", re.I)


def short_err(e):
    return f"{type(e).__name__}: {e}"[:300]


def probe_one(url, reader):
    out = {"url": url, "reader": reader, "ok": False}
    try:
        text = fetch.download(url, reader_fallback=reader, fresh=True, retries=1)
    except Exception as e:
        out["error"] = short_err(e)
        return out
    out["ok"] = True
    out["bytes"] = len(text)
    title = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    out["title"] = html.unescape(title.group(1)).strip()[:200] if title else ""
    plain = re.sub(r"<script[\s\S]*?</script>|<style[\s\S]*?</style>", " ", text, flags=re.I)
    plain = html.unescape(re.sub(r"<[^>]+>", " ", plain))
    out["text_preview"] = re.sub(r"\s+", " ", plain).strip()[:1000]
    links = [html.unescape(u) for u in HREF_RE.findall(text)]
    out["hrefs"] = list(dict.fromkeys(links))[:80]
    out["sub_hints"] = [u for u in out["hrefs"] if SUB_HINT_RE.search(u)][:30]
    nodes = list(dict.fromkeys(NODE_RE.findall(html.unescape(text))))
    out["node_urls"] = nodes[:20]
    out["node_url_count"] = len(nodes)
    b64 = list(dict.fromkeys(m.group(0) for m in B64_RE.finditer(text)))
    out["b64_count"] = len(b64)
    out["b64_samples"] = [b[:120] for b in b64[:5]]
    # 用现有解析器验证候选文本
    recs, fmt = fetch.extract_all(html.unescape(text), "opentunnel", "auto")
    out["format"] = fmt
    out["parsed_nodes"] = len(recs)
    out["protocols"] = dict(collections.Counter(r.get("protocol") for r in recs))
    out["sample"] = [r.get("link", "")[:140] for r in recs[:3]]
    return out


def main():
    report = {"target": URL, "attempts": [], "subpages": []}
    for reader in (False, True):
        r = probe_one(URL, reader)
        report["attempts"].append(r)
        print(f"=== reader={reader} ok={r['ok']} bytes={r.get('bytes', 0)} "
              f"title={r.get('title', '')[:60]} parsed={r.get('parsed_nodes', 0)} "
              f"node_urls={r.get('node_url_count', 0)} b64={r.get('b64_count', 0)} ===", flush=True)
        if r.get("error"):
            print("  ERR:", r["error"], flush=True)
        if r.get("text_preview"):
            print("  TEXT:", r["text_preview"][:300], flush=True)
        if r.get("sub_hints"):
            print("  SUB_HINTS:", r["sub_hints"][:10], flush=True)
        if r["ok"] and not r.get("parsed_nodes"):
            # 探测站内相关子页（最多 3 个），判断是否把节点放在子页
            cand = [u for u in r.get("sub_hints", [])
                    if "opentunnel.net" in u and not any(x in u.lower() for x in (".css", ".js", ".png", ".jpg", ".svg", ".ico"))]
            if URL in cand:
                cand.remove(URL)
            for u in list(dict.fromkeys(cand))[:3]:
                if u.startswith("/"):
                    u = "https://opentunnel.net" + u
                sub = probe_one(u, reader)
                report["subpages"].append(sub)
                print(f"  [SUB] {u} ok={sub['ok']} bytes={sub.get('bytes', 0)} "
                      f"parsed={sub.get('parsed_nodes', 0)} node_urls={sub.get('node_url_count', 0)}", flush=True)
        if r.get("parsed_nodes"):
            break

    # 补充探测常见入口（英文路径、sitemap、robots）与 r.jina.ai 读代理
    extras = [
        ("https://opentunnel.net/v2ray-servers", False),
        ("https://opentunnel.net/sitemap.xml", False),
        ("https://opentunnel.net/robots.txt", False),
        ("https://opentunnel.net/zh/v2ray-servers", True),
    ]
    for u, reader in extras:
        r = probe_one(u, reader)
        report["subpages"].append(r)
        print(f"  [EXTRA] {u} reader={reader} ok={r['ok']} bytes={r.get('bytes', 0)} "
              f"title={r.get('title', '')[:50]} parsed={r.get('parsed_nodes', 0)} "
              f"node_urls={r.get('node_url_count', 0)} err={r.get('error', '')[:100]}", flush=True)
        if r.get("text_preview"):
            print("    TEXT:", r["text_preview"][:220], flush=True)

    os.makedirs("output", exist_ok=True)
    with open("output/probe_opentunnel.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    lines = ["## opentunnel.net/zh/v2ray-servers 云端探测", "",
             "| 地址 | 模式 | 字节 | 标题 | 节点URL | base64块 | 解析节点 | 格式 | 备注 |",
             "| --- | --- | ---: | --- | ---: | ---: | ---: | --- | --- |"]
    for item in report["attempts"] + report["subpages"]:
        lines.append(f"| {item['url']} | {'reader' if item['reader'] else 'direct'} | {item.get('bytes', 0)} | "
                     f"{str(item.get('title', ''))[:60]} | {item.get('node_url_count', 0)} | "
                     f"{item.get('b64_count', 0)} | {item.get('parsed_nodes', 0)} | {item.get('format', '—')} | "
                     f"{item.get('error', '')[:140]} |")
    summary = "\n".join(lines)
    print(summary, flush=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(summary + "\n")


if __name__ == "__main__":
    main()
