#!/usr/bin/env python3
"""Telegram 公开频道只读探测（不改动生产 sources.json 与 output 数据）。

用法（GitHub Actions ubuntu-latest）：python probe_tg.py
输出：output/probe_tg.json + $GITHUB_STEP_SUMMARY
"""
import html
import json
import os
import re

import fetch

CHANNEL = "youneedproxy"
URLS = [
    f"https://t.me/s/{CHANNEL}",
    f"https://t.me/{CHANNEL}",
]
NODE_RE = re.compile(
    r"(?:ss|ssr|vmess|vless|trojan|hysteria2|hy2|anytls|tuic|wireguard|http|https)://[^\s<>\"'\\]+",
    re.I,
)
SUB_HINT_RE = re.compile(r"(sub|clash|yaml|yml|nodes?|v2ray|subscribe|txt)", re.I)
ASSET_RE = re.compile(r"(t\.me|telegram|core\.telegram|fonts\.|jsdelivr|\.css|\.js|\.png|\.svg|\.ico)", re.I)


def _short_err(e):
    return f"{type(e).__name__}: {e}"[:300]


def strip_tags(s):
    s = re.sub(r"<br\s*/?>", "\n", s, flags=re.I)
    s = re.sub(r"<[^>]+>", "", s)
    return html.unescape(s).strip()


def probe(url):
    out = {"url": url, "attempts": []}
    for reader in (False, True):
        label = "reader" if reader else "direct"
        try:
            text = fetch.download(url, reader_fallback=reader, fresh=True, retries=1)
            plain = strip_tags(text)
            messages = [strip_tags(m) for m in re.findall(
                r'class="tgme_widget_message_text[^"]*"[^>]*>(.*?)</div>', text, re.S | re.I)]
            title_m = re.search(r'class="tgme_channel_info_header_title"[^>]*>(.*?)</div>', text, re.S | re.I)
            counter_m = re.search(r'class="tgme_channel_info_counter"[^>]*>(.*?)</div>', text, re.S | re.I)
            links = []
            for m in NODE_RE.findall(plain):
                u = m.rstrip(".,;:！。，；")
                if u not in links:
                    links.append(u)
            recs, fmt = fetch.extract_all("\n".join(messages) if messages else plain, f"tg-{CHANNEL}", "auto")
            subs = [u for u in links if not u.lower().startswith(("ss://", "ssr://", "vmess://", "vless://",
                                                                 "trojan://", "hysteria2://", "hy2://",
                                                                 "anytls://", "tuic://", "wireguard://"))
                    and SUB_HINT_RE.search(u) and not ASSET_RE.search(u)]
            out["attempts"].append({
                "mode": label,
                "ok": True,
                "bytes": len(text),
                "title": strip_tags(title_m.group(1)) if title_m else "",
                "subscribers": strip_tags(counter_m.group(1)) if counter_m else "",
                "message_blocks": text.count("tgme_widget_message_wrap"),
                "messages": len(messages),
                "message_preview": [m[:200] for m in messages[:5]],
                "text_preview": plain[:400],
                "node_links": len([u for u in links if "://" in u and u.split("://")[0].lower() in
                                   ("ss", "ssr", "vmess", "vless", "trojan", "hysteria2", "hy2", "anytls", "tuic")]),
                "sub_links": subs[:10],
                "extracted_nodes": len(recs),
                "format": fmt,
                "sample": [r.get("link", "")[:120] for r in recs[:3]],
            })
            if text:
                break
        except Exception as e:
            out["attempts"].append({"mode": label, "ok": False, "error": _short_err(e)})
    best = next((a for a in out["attempts"] if a.get("ok")), None)
    out["best"] = best
    return out


def main():
    report = {"channel": CHANNEL, "urls": []}
    for u in URLS:
        print(f"=== 探测 {u} ===", flush=True)
        item = probe(u)
        report["urls"].append(item)
        print(json.dumps(item, ensure_ascii=False, indent=2)[:2500], flush=True)

    os.makedirs("output", exist_ok=True)
    with open("output/probe_tg.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    lines = ["## Telegram 公开频道探测", "",
             "| 地址 | 模式 | 字节 | 消息块 | 节点链接 | 可解析节点 | 订阅链接 | 错误 |",
             "| --- | --- | ---: | ---: | ---: | ---: | --- | --- |"]
    for item in report["urls"]:
        for a in item["attempts"]:
            lines.append(f"| {item['url']} | {a['mode']} | {a.get('bytes', '-')} | "
                         f"{a.get('message_blocks', '-')} | {a.get('node_links', '-')} | "
                         f"{a.get('extracted_nodes', '-')} | {', '.join(a.get('sub_links', [])[:3]) or '—'} | "
                         f"{a.get('error', '')} |")
    summary = "\n".join(lines)
    print(summary, flush=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(summary + "\n")


if __name__ == "__main__":
    main()
