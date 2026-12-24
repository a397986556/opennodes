#!/usr/bin/env python3
"""候选数据源云端抓取验证（只读探测，不改动生产 sources.json 与 output 数据）。

用法（GitHub Actions ubuntu-latest）：python probe_candidates.py
输出：output/probe_candidates.json + $GITHUB_STEP_SUMMARY 表格
"""
import collections
import html as html_mod
import json
import os
import re
from urllib.parse import urljoin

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
            "https://blue2sea.com/order/querySubscriptionLink?coupon=e07fd",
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
HREF_RE = re.compile(r"<a\b[^>]*href=[\"']([^\"']+)[\"']", re.I)
ARTICLE_RE = re.compile(r"/(?:20\d\d/\d\d/\d\d/|post/|archives/|p/)", re.I)
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def _short_err(e):
    return f"{type(e).__name__}: {e}"[:400]


def html_info(text):
    """提取 HTML 标题与去标签正文片段，用于识别拦截/验证页面。"""
    if not text.lstrip().lower().startswith(("<!doctype", "<html")):
        return None
    m = TITLE_RE.search(text)
    title = html_mod.unescape(re.sub(r"\s+", " ", m.group(1))).strip() if m else ""
    plain = html_mod.unescape(re.sub(r"<[^>]+>", " ", text))
    plain = re.sub(r"\s+", " ", plain).strip()
    return {"title": title[:160], "text": plain[:300]}


def probe_url(url, name):
    """探测单个订阅地址：直连优先，失败或无节点时追加 r.jina.ai 读代理对比。"""
    item = {"url": url, "attempts": []}
    for reader in (False, True):
        label = "reader" if reader else "direct"
        try:
            text = fetch.download(url, reader_fallback=reader, fresh=True, retries=1)
            recs, fmt = fetch.extract_all(text, name, "auto")
            protos = dict(collections.Counter(r.get("protocol") for r in recs))
            info = html_info(text) if not recs else None
            item["attempts"].append({
                "mode": label,
                "ok": True,
                "bytes": len(text),
                "format": fmt,
                "nodes": len(recs),
                "protocols": protos,
                "preview": text[:160].replace("\n", " "),
                "html_info": info,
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
    """从项目 README 提取可能的订阅链接。"""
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
    """抓取 GitHub Pages 首页，提取文本线索、文章链接与订阅候选链接。"""
    out = {"homepage": homepage, "attempts": [], "links": [],
           "articles": [], "text_preview": ""}
    for reader in (False, True):
        label = "reader" if reader else "direct"
        try:
            text = fetch.download(homepage, reader_fallback=reader, fresh=True, retries=1)
            plain = re.sub(r"\s+", " ", html_mod.unescape(re.sub(r"<[^>]+>", " ", text))).strip()
            out["attempts"].append({"mode": label, "ok": True, "bytes": len(text)})
            out["text_preview"] = plain[:600]
            links, articles = [], []
            for raw in HREF_RE.findall(text):
                u = urljoin(homepage, html_mod.unescape(raw)).rstrip(".,;:！。，；")
                if ARTICLE_RE.search(u) and u not in articles:
                    articles.append(u)
                if not ASSET_RE.search(u) and SUB_HINT_RE.search(u) and u not in links:
                    links.append(u)
            out["links"] = links[:10]
            out["articles"] = articles[:6]
            break
        except Exception as e:
            out["attempts"].append({"mode": label, "ok": False, "error": _short_err(e)})
    return out


def article_sub_links(article_url):
    """从博客文章页提取可能的订阅链接。"""
    try:
        text = fetch.download(article_url, fresh=True, retries=1)
    except Exception as e:
        return [], _short_err(e)
    plain = html_mod.unescape(re.sub(r"<[^>]+>", " ", text))
    plain = re.sub(r"\s+", " ", plain)
    found = []
    for u in URL_RE.findall(plain):
        u = u.rstrip(".,;:！。，；").replace("&amp;", "&")
        if ASSET_RE.search(u) or u.startswith(("https://clashv2ray-hub.github.io",
                                               "https://clashnodev2ray.github.io")):
            continue
        if u not in found:
            found.append(u)
    return found[:8], None


def main():
    report = []
    for cand in CANDIDATES:
        name = cand["name"]
        entry = {"name": name, "note": cand["note"], "urls": [], "errors": [],
                 "articles": []}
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
            print(f"  首页尝试: {hp['attempts']}，文章 {len(hp['articles'])} 篇，"
                  f"链接 {len(hp['links'])} 个", flush=True)
            for u in hp["links"]:
                if u not in urls:
                    urls.append(u)
            for art in hp["articles"][:4]:
                subs, aerr = article_sub_links(art)
                print(f"  文章 {art}: 候选订阅 {len(subs)} 个", flush=True)
                entry["articles"].append({"url": art, "links": subs, "error": aerr})
                for u in subs:
                    if u not in urls:
                        urls.append(u)

        for u in urls[:14]:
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

    lines = ["## 候选源云端抓取验证（第二轮）", "",
             "| 来源 | 探测地址 | 结果 | 节点数 | 格式 | 备注 |",
             "| --- | --- | --- | ---: | --- | --- |"]
    for e in report:
        for u in e["urls"]:
            best = u.get("best") or {}
            info = next((a.get("html_info") for a in u["attempts"] if a.get("html_info")), None)
            note = "；".join(
                e["errors"] + [a.get("error", "") for a in u["attempts"]]
                + ([f"页面标题: {info['title']}"] if info else [])
            )[:180]
            lines.append(f"| {e['name']} | {u['url']} | {u['status']} | "
                         f"{best.get('nodes', 0)} | {best.get('format', '—')} | {note} |")
    summary = "\n".join(lines)
    print(summary, flush=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(summary + "\n")


if __name__ == "__main__":
    main()
