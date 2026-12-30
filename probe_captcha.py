#!/usr/bin/env python3
"""youneed.win 验证码保护机制只读探测（不改动生产 sources.json 与 output 数据）。"""
import base64
import html
import json
import os
import re

import fetch

ARTICLE = ("https://www.youneed.win/2026-12-30%e6%9c%80%e6%96%b0%e5%85%8d%e8%b4%b9%e5%85%ac%e7%9b%8a"
           "ss-vmess-vless-trojan-hysteria2%e8%8a%82%e7%82%b9%e5%88%86%e4%ba%ab.html")
API = "https://www.youneed.win/wp-json/wp/v2/posts?search=2026-12-30&per_page=1&_fields=id,content"


def _err(e):
    return f"{type(e).__name__}: {e}"[:300]


def main():
    report = {"article": ARTICLE, "api": API}
    text = ""
    for label, url in (("article", ARTICLE), ("api", API)):
        try:
            t = fetch.download(url, fresh=True, retries=1)
            report[label + "_bytes"] = len(t)
            if not text:
                text = t
            print(f"=== {label} {len(t)} bytes ===", flush=True)
        except Exception as e:
            report[label + "_error"] = _err(e)
            print(f"=== {label} ERR {_err(e)} ===", flush=True)

    # 提取验证码关键参数
    if text:
        m_img = re.search(r'id="captcha_\d+"\s+src="data:image/png;base64,([A-Za-z0-9+/=]+)"', text)
        m_id = re.search(r'data-content-id="([^"]+)"', text)
        m_target = re.search(r'data-target="([^"]+)"', text)
        report["captcha"] = {
            "image_b64_len": len(m_img.group(1)) if m_img else 0,
            "content_id": m_id.group(1) if m_id else "",
            "target": m_target.group(1) if m_target else "",
        }
        if m_img:
            os.makedirs("output", exist_ok=True)
            with open("output/probe_captcha.png", "wb") as f:
                f.write(base64.b64decode(m_img.group(1)))
            print("saved output/probe_captcha.png", flush=True)
        # 提取脚本 src
        srcs = []
        for s in re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', text, re.I):
            s = html.unescape(s)
            if s not in srcs:
                srcs.append(s)
        report["script_srcs"] = srcs
        print("scripts:", len(srcs), flush=True)
        for s in srcs:
            print("  ", s[:160], flush=True)

        # 下载与 captcha/protected 相关的 JS，提取关键片段
        js_hits = []
        for s in srcs:
            if not any(k in s.lower() for k in ("captcha", "protect", "plugin", "theme")):
                continue
            try:
                js = fetch.download(s, fresh=True, retries=0)
                if "submit-captcha" in js or "admin-ajax" in js or "captcha" in js.lower():
                    idx = js.find("submit-captcha")
                    if idx < 0:
                        idx = js.find("admin-ajax")
                    snippet = js[max(0, idx - 1500): idx + 2500] if idx >= 0 else js[:1500]
                    js_hits.append({"url": s, "len": len(js), "snippet": snippet})
                    print(f"=== JS HIT {s[:140]} len={len(js)} ===", flush=True)
                    print(snippet[:2500], flush=True)
            except Exception as e:
                js_hits.append({"url": s, "error": _err(e)})
        report["js_hits"] = js_hits

    os.makedirs("output", exist_ok=True)
    with open("output/probe_captcha.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    lines = ["## youneed.win 验证码机制探测", "",
             "| 项目 | 结果 |", "| --- | --- |",
             f"| 文章页字节 | {report.get('article_bytes', '-')} |",
             f"| API 字节 | {report.get('api_bytes', '-')} |",
             f"| 验证码图片 base64 长度 | {report.get('captcha', {}).get('image_b64_len', '-')} |",
             f"| content_id | {report.get('captcha', {}).get('content_id', '-')} |",
             f"| JS 文件数 | {len(report.get('script_srcs', []))} |",
             f"| 命中验证码逻辑的 JS | {len(report.get('js_hits', []))} |"]
    summary = "\n".join(lines)
    print(summary, flush=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(summary + "\n")


if __name__ == "__main__":
    main()
