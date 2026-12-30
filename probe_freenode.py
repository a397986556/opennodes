#!/usr/bin/env python3
"""freenode.openrunner.net/tag/v2ray/ 只读云端探测（含与现有 openrunner d 源对比）。"""
import collections
import html
import json
import os
import re

import fetch

TAG = "https://freenode.openrunner.net/tag/v2ray/"
POST_RE = re.compile(r"(?:https://freenode\.openrunner\.net)?/post/(\d{8})/", re.I)
YAML_RE = re.compile(r"(?:https?://[^\s\"'<>`)\]]+)?/uploads/\d{8}-[^\s\"'<>`)\]]+", re.I)
NODE_RE = re.compile(r"(?:vmess|vless|trojan|ss|ssr|hysteria2|hy2|anytls|tuic)://[^\s\"'<>`)\]}]+", re.I)


def err(e):
    return f"{type(e).__name__}: {e}"[:250]


def get(url, reader=False):
    return fetch.download(url, reader_fallback=reader, fresh=True, retries=1)


def inspect(text, name):
    plain = html.unescape(text)
    title = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    recs, fmt = fetch.extract_all(plain, name, "auto")
    return {
        "bytes": len(text),
        "title": html.unescape(title.group(1)).strip()[:120] if title else "",
        "format": fmt,
        "parsed_nodes": len(recs),
        "protocols": dict(collections.Counter(r.get("protocol") for r in recs)),
        "node_urls": len(set(NODE_RE.findall(plain))),
        "yaml_links": list(dict.fromkeys(YAML_RE.findall(plain)))[:10],
        "preview": re.sub(r"\s+", " ", plain)[:300],
        "keys": [fetch.dedup_key(r) for r in recs],
    }


def main():
    report = {"tag": TAG, "tag_attempts": [], "posts": [], "compare": {}}
    tag_text = None
    for reader in (False, True):
        item = {"reader": reader}
        try:
            t = get(TAG, reader)
            tag_text = t
            item.update(inspect(t, "freenode"))
            posts = list(dict.fromkeys(POST_RE.findall(html.unescape(t))))
            item["post_dates"] = posts[:10]
            print(f"TAG reader={reader} bytes={item['bytes']} title={item['title']} posts={posts[:5]}", flush=True)
        except Exception as e:
            item["error"] = err(e)
            print("TAG ERR", reader, item["error"], flush=True)
        report["tag_attempts"].append(item)
        if tag_text:
            break

    if not tag_text:
        os.makedirs("output", exist_ok=True)
        with open("output/probe_freenode.json", "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        return

    dates = list(dict.fromkeys(POST_RE.findall(html.unescape(tag_text))))[:3]
    all_keys = set()
    for d in dates:
        for host in ("https://freenode.openrunner.net", "https://free.datiya.com"):
            u = f"{host}/post/{d}/"
            item = {"url": u}
            try:
                t = get(u)
                item.update(inspect(t, "freenode"))
                all_keys.update(item["keys"])
            except Exception as e:
                item["error"] = err(e)
            report["posts"].append(item)
            print(f"POST {u} bytes={item.get('bytes',0)} title={item.get('title','')} "
                  f"parsed={item.get('parsed_nodes',0)} fmt={item.get('format','-')} "
                  f"yaml={item.get('yaml_links',[])[:3]} err={item.get('error','')}", flush=True)
            if item.get("yaml_links"):
                for y in item["yaml_links"][:3]:
                    if y.startswith("/"):
                        y = host + y
                    yi = {"url": y}
                    try:
                        yi.update(inspect(get(y), "freenode"))
                        all_keys.update(yi["keys"])
                    except Exception as e:
                        yi["error"] = err(e)
                    report["posts"].append(yi)
                    print(f"  YAML {y} bytes={yi.get('bytes',0)} parsed={yi.get('parsed_nodes',0)} "
                          f"protos={yi.get('protocols',{})} err={yi.get('error','')}", flush=True)

    # 与现有 openrunner d 源对比（同一天 YAML）
    today = dates[0] if dates else ""
    ref = f"https://free.datiya.com/uploads/{today}-clash.yaml"
    ci = {"url": ref}
    try:
        ci.update(inspect(get(ref), "openrunner_d"))
    except Exception as e:
        ci["error"] = err(e)
    report["compare"]["existing_openrunner_d"] = ci
    ref_keys = set(ci.get("keys", []))
    report["compare"]["candidate_keys"] = len(all_keys)
    report["compare"]["existing_keys"] = len(ref_keys)
    report["compare"]["intersection"] = len(all_keys & ref_keys)
    report["compare"]["candidate_only"] = len(all_keys - ref_keys)
    print("COMPARE candidate=", len(all_keys), "existing=", len(ref_keys),
          "intersection=", len(all_keys & ref_keys), "candidate_only=", len(all_keys - ref_keys), flush=True)

    # 与全局 output/nodes.json 比对真实净新增
    try:
        data = json.load(open("output/nodes.json", encoding="utf-8"))
        rows = data if isinstance(data, list) else data.get("nodes", [])
        global_keys = set(fetch.dedup_key(r) for r in rows)
        fresh = all_keys - global_keys
        report["compare"]["global_nodes"] = len(rows)
        report["compare"]["candidate_only_vs_global"] = len(fresh)
        report["compare"]["fresh_samples"] = [list(k) for k in list(fresh)[:15]]
        print("GLOBAL COMPARE global=", len(rows), "candidate_only_vs_global=", len(fresh), flush=True)
    except Exception as e:
        report["compare"]["global_error"] = err(e)
        print("GLOBAL ERR", err(e), flush=True)

    # 序列化前移除内部键集合
    for item in report["posts"] + [ci]:
        item.pop("keys", None)

    os.makedirs("output", exist_ok=True)
    with open("output/probe_freenode.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
