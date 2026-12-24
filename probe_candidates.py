#!/usr/bin/env python3
"""候选数据源云端抓取验证（只读探测，不改动生产 sources.json 与 output 数据）。

用法（GitHub Actions ubuntu-latest）：python probe_candidates.py
输出：output/probe_candidates.json + $GITHUB_STEP_SUMMARY 表格
"""
import collections
import json
import os
import re
import sys

import fetch

README_BQ = "https://gh-proxy.com/https://raw.githubusercontent.com/bq2015/FreeProxies/main/README.md"
README_AB = "https://gh-proxy.com/https://raw.githubusercontent.com/abshare/abshare.github.io/main/README.md"

CANDIDATES = [
    {
        "name": "bq2015/FreeProxies",
        "note": "https://github.com/bq2015/FreeProxies",
        "readme": README_BQ,
        "urls": [
            "https://blue2sea.com/clash/e2d12cd3001fba0fe72aca57c3b6c",
            "https://blue2sea.com/order/querySubscriptionLink?coupon=BQK26H",
        ],
    },
    {
        "name": "abshare/abshare.github.io",
        "note": "https://github.com/abshare/abshare.github.io",
        "readme": README_AB,
        "urls": [
            "https://23jiou.absik.xyz/ff98d02bb8243d93a9effc1af39aca",
        ],
    },
    {
        "name": "clashv2ray-hub/clashv2ray-hub.github.io",
        "note": "https://github.com/clashv2ray-hub/clashv2ray-hub.github.io",
        "homepage": "https://clashv2ray-hub.github.io/",
    },
    {
        "name": "clashnodev2ray/clashnodev2ray.github.io",
        "note": "https://github.com/clashnodev2ray/clashnodev2ray.github.io",
        "homepage": "https://clashnodev2ray.github.io/",
    },
]

URL_RE = re.compile(r"https?://[^\s\"'`<>)\]]+")
SUB_HINT_RE = re.compile(
    r"(sub|clash|v2ray|subscribe|token|link|/order/|[0-9a-f]{24,})", re.I
)
ASSET_RE = re.compile(
    r"\.(png|jpe?g|gif|svg|webp|css|js|ico|woff2?|ttf|json|xml|txt)(\?|$)|"
    r"github\.com|githubusercontent|jsdelivr|cdn\.|fonts\.|w3\.org|"
    r"twitter\.com|t\.me|telegram|bill\.github|ko-fi|afdian|patreon",
    re.I,
)


def _short_err(e):
    return f"{type(e).__name__}: {e}"[:400]


def probe_url(url, name):
    """探测单个订阅地址：直连优先，失败时追加 r.jina.ai 读代理对比。"""
    item = {"url": url, "attempts": []}
    for reader in (False, True):
        label = "reader" if reader else "direct"
        try:
            text = fetch.download(url, reader_fallback=reader, fresh=True, retries=1)
            recs, fmt = fetch.extract_all(text, name, "auto")
            protos = dict(collections.Counter(r.get("protocol") for r in recs))
            item["attempts"].append({
                "mode": label,
                "ok": True,
                "bytes": len(text),
                "format": fmt,
                "nodes": len(recs),
                "protocols": protos,
                "preview": text[:160].replace("\n", " "),
                "sample": [r.get("link", "")[:120] for r in recs[:2]],
            })
            if recs:
                break
        except Exception as e:
            item["attempts"].append({"mode": label, "ok": False, "error": _short_err(e)})
    best = next((a for a in item["attempts"] if a.get("ok") and a.get("nodes")), None)
    item["status"] = "成功" if best else "无有效节点"
    item["best"] = best
    return item


def readme_links(readme_url):
    """从项目 README 提取可能的订阅链接（含 gh-proxy 失败回退）。"""
    try:
        text = fetch.download(readme_url, fresh=True, retries=1)
    except Exception as e:
        return [], _short_err(e)
    found = []
    for u in URL_RE.findall(text):
        u = u.rstrip(".,;:！。，；")
        if ASSET_RE.search(u) or not SUB_HINT_RE.search(u):
            continue
        if u not in found:
            found.append(u)
    return found[:10], None


def homepage_probe(homepage):
    """抓取 GitHub Pages 首页，提取文本线索与可能的订阅链接。"""
    out = {"homepage": homepage, "attempts": [], "links": [], "text_preview": ""}
    for reader in (False, True):
        label = "reader" if reader else "direct"
        try:
            text = fetch.download(homepage, reader_fallback=reader, fresh=True, retries=1)
            plain = re.sub(r"<[^>]+>", " ", text)
            plain = re.sub(r"\s+", " ", plain).strip()
            out["attempts"].append({"mode": label, "ok": True, "bytes": len(text)})
            out["text_preview"] = plain[:600]
            urls = []
            for u in URL_RE.findall(text):
                u = u.rstrip(".,;:！。，；").replace("&amp;", "&")
                if ASSET_RE.search(u) or not SUB_HINT_RE.search(u):
                    continue
                if u not in urls:
                    urls.append(u)
            out["links"] = urls[:10]
            break
        except Exception as e:
            out["attempts"].append({"mode": label, "ok": False, "error": _short_err(e)})
    return out


def main():
    report = []
    for cand in CANDIDATES:
        name = cand["name"]
        entry = {"name": name, "note": cand["note"], "urls": [], "errors": []}
        print(f"=== 探测 {name} ===", flush=True)

        urls = list(cand.get("urls", []))
        if cand.get("readme"):
            found, err = readme_links(cand["readme"])
            if err:
                entry["errors"].append(f"README 抓取失败: {err}")
            else:
                print(f"  README 提取到 {len(found)} 个候选链接", flush=True)
                for u in found:
                    if u not in urls:
                        urls.append(u)
        if cand.get("homepage"):
            entry["homepage"] = homepage_probe(cand["homepage"])
            hp = entry["homepage"]
            print(f"  首页尝试: {hp['attempts']}，提取 {len(hp['links'])} 个候选链接", flush=True)
            for u in hp["links"]:
                if u not in urls:
                    urls.append(u)

        # 限制单个源的探测数，避免无意义耗时
        for u in urls[:10]:
            print(f"  [URL] {u}", flush=True)
            item = probe_url(u, name)
            print(f"    -> {item['status']} | "
                  + (f"{item['best']['nodes']} 节点 / {item['best']['format']}"
                     if item.get("best") else
                     "; ".join(a.get("error", "无有效节点") for a in item["attempts"])),
                  flush=True)
            entry["urls"].append(item)
        report.append(entry)

    os.makedirs("output", exist_ok=True)
    with open("output/probe_candidates.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    lines = ["## 候选源云端抓取验证", "",
             "| 来源 | 探测地址 | 结果 | 节点数 | 格式 | 备注 |",
             "| --- | --- | --- | ---: | --- | --- |"]
    for e in report:
        if not e["urls"]:
            lines.append(f"| {e['name']} | — | 无候选订阅链接 | 0 | — | "
                         f"{(e.get('homepage') or {}).get('text_preview', '')[:120]} |")
        for u in e["urls"]:
            best = u.get("best") or {}
            note = "；".join(e["errors"] + [a.get("error", "") for a in u["attempts"]])[:180]
            lines.append(f"| {e['name']} | {u['url']} | {u['status']} | "
                         f"{best.get('nodes', 0)} | {best.get('format', '—')} | {note} |")
    summary = "\n".join(lines)
    print(summary, flush=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(summary + "\n")


if __name__ == "__main__":
    main()
