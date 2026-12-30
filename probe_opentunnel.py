#!/usr/bin/env python3
"""opentunnel.net 只读云端探测：验证 /v2ray-servers/live JSON 接口的可达性与字段。"""
import collections
import json
import os
import subprocess
import urllib.request

URL = "https://opentunnel.net/v2ray-servers/live?view=all&page=1"
HEADERS = {
    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
    "Accept": "application/json, text/plain, */*",
    "X-Requested-With": "XMLHttpRequest",
    "Referer": "https://opentunnel.net/zh/v2ray-servers",
    "Cache-Control": "no-cache, no-store, max-age=0",
    "Pragma": "no-cache",
}


def summarize(text, name, err=None):
    item = {"mode": name, "bytes": len(text), "error": err}
    if text:
        try:
            d = json.loads(text)
            cat = d.get("catalog") or {}
            items = cat.get("items") or []
            protos = dict(collections.Counter(x.get("protocol_slug") for x in items))
            uris = [x.get("raw_uri", "") for x in items if x.get("raw_uri")]
            item.update({
                "ok": bool(d.get("ok")),
                "filters": d.get("filters"),
                "total": cat.get("total"),
                "online_count": cat.get("online_count"),
                "all_count": cat.get("all_count"),
                "items": len(items),
                "raw_uris": len(uris),
                "protocols": protos,
                "sample_uri": uris[0][:140] if uris else "",
            })
        except Exception as e:
            item["json_error"] = f"{type(e).__name__}: {e}"[:200]
            item["preview"] = text[:200]
    return item


def main():
    report = {"url": URL, "attempts": []}

    # 1) urllib
    try:
        req = urllib.request.Request(URL, headers=HEADERS)
        with urllib.request.urlopen(req, timeout=40) as r:
            text = r.read().decode("utf-8", "replace")
        report["attempts"].append(summarize(text, "urllib"))
    except Exception as e:
        report["attempts"].append(summarize("", "urllib", f"{type(e).__name__}: {e}"[:250]))

    # 2) curl -4 --http1.1
    cmd = ["curl", "-4", "--http1.1", "-fLsS", "--max-time", "40"]
    for k, v in HEADERS.items():
        cmd += ["-H", f"{k}: {v}"]
    cmd.append(URL)
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=50)
        text = p.stdout.decode("utf-8", "replace")
        err = p.stderr.decode("utf-8", "replace").strip()[:250] if p.returncode else None
        report["attempts"].append(summarize(text, "curl", err))
    except Exception as e:
        report["attempts"].append(summarize("", "curl", f"{type(e).__name__}: {e}"[:250]))

    # 3) r.jina.ai 读代理
    try:
        u = "https://r.jina.ai/" + URL
        req = urllib.request.Request(u, headers={"Accept": "text/plain", "User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=45) as r:
            text = r.read().decode("utf-8", "replace")
        report["attempts"].append(summarize(text, "reader"))
    except Exception as e:
        report["attempts"].append(summarize("", "reader", f"{type(e).__name__}: {e}"[:250]))

    for a in report["attempts"]:
        print(json.dumps(a, ensure_ascii=False)[:600], flush=True)

    os.makedirs("output", exist_ok=True)
    with open("output/probe_opentunnel.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
