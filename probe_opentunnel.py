#!/usr/bin/env python3
"""opentunnel.net 只读云端探测：分析可访问页面中的真实数据接口。"""
import collections
import html
import json
import os
import re

import fetch

HOST = "https://opentunnel.net"
API_RE = re.compile(r"""(?:["'`(/])(/(?:api|v1|v2|data|cdn|assets)/[A-Za-z0-9_./?=&%-]{2,120})""", re.I)
FETCH_RE = re.compile(r"(?:fetch|axios\.(?:get|post))\s*\(\s*[\"'`]([^\"'`]+)[\"'`]", re.I)
SCRIPT_RE = re.compile(r"""<script[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.I)


def short_err(e):
    return f"{type(e).__name__}: {e}"[:250]


def get_text(url):
    return fetch.download(url, fresh=True, retries=1)


def analyze(url):
    out = {"url": url}
    try:
        t = get_text(url)
    except Exception as e:
        out["error"] = short_err(e)
        return out
    out["bytes"] = len(t)
    title = re.search(r"<title[^>]*>(.*?)</title>", t, re.I | re.S)
    out["title"] = html.unescape(title.group(1)).strip()[:120] if title else ""
    plain = re.sub(r"<script[\s\S]*?</script>|<style[\s\S]*?</style>", " ", t, flags=re.I)
    plain = html.unescape(re.sub(r"<[^>]+>", " ", plain))
    out["text_preview"] = re.sub(r"\s+", " ", plain).strip()[:800]
    out["api_paths"] = list(dict.fromkeys(API_RE.findall(t)))[:60]
    out["fetch_calls"] = list(dict.fromkeys(FETCH_RE.findall(t)))[:40]
    out["scripts"] = list(dict.fromkeys(SCRIPT_RE.findall(t)))[:30]
    return out


def main():
    report = {"pages": []}
    urls = [HOST + "/api/nodes", HOST + "/status", HOST + "/zh/v2ray-servers"]
    for u in urls:
        r = analyze(u)
        report["pages"].append(r)
        print(f"=== {u} bytes={r.get('bytes', 0)} title={r.get('title', '')} err={r.get('error', '')}", flush=True)
        print("  TEXT:", r.get("text_preview", "")[:350], flush=True)
        print("  API:", r.get("api_paths", [])[:20], flush=True)
        print("  FETCH:", r.get("fetch_calls", [])[:20], flush=True)
        print("  SCRIPTS:", r.get("scripts", [])[:10], flush=True)

    os.makedirs("output", exist_ok=True)
    with open("output/probe_opentunnel.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
