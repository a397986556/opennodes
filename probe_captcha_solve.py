#!/usr/bin/env python3
"""youneed.win 验证码识别端到端只读验证（不改动生产 sources.json 与 output 数据）。"""
import base64
import hashlib
import http.cookiejar
import io
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse
import urllib.request
import uuid

import fetch

ARTICLE = ("https://www.youneed.win/2026-12-30%e6%9c%80%e6%96%b0%e5%85%8d%e8%b4%b9%e5%85%ac%e7%9b%8a"
           "ss-vmess-vless-trojan-hysteria2%e8%8a%82%e7%82%b9%e5%88%86%e4%ba%ab.html")
UA = "Mozilla/5.0 (compatible; ProxyAggregator/1.0; +https://github.com)"


def preprocess(png_bytes):
    """去除彩色干扰线，仅保留黑色数字并放大，返回 PNG bytes。"""
    import numpy as np
    from PIL import Image
    img = Image.open(io.BytesIO(png_bytes)).convert("RGB")
    arr = np.asarray(img).astype(int)
    sat = arr.max(axis=2) - arr.min(axis=2)
    gray = arr.mean(axis=2)
    mask = (sat < 55) & (gray < 175)
    out = np.where(mask, 0, 255).astype(np.uint8)
    big = Image.fromarray(out).resize((img.width * 4, img.height * 4), Image.Resampling.NEAREST)
    buf = io.BytesIO()
    big.save(buf, format="PNG")
    return buf.getvalue()


def get_ocr():
    try:
        import ddddocr
    except ImportError:
        subprocess.run([sys.executable, "-m", "pip", "install", "-q", "--no-cache-dir", "ddddocr"],
                       check=True)
        import ddddocr
    return ddddocr.DdddOcr(show_ad=False)


def make_opener():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def get_text(opener, url):
    # 强制回源，避免 CDN 缓存导致验证码图片与服务端会话不一致
    sep = "&" if "?" in url else "?"
    url = f"{url}{sep}_ts={uuid.uuid4().hex}"
    req = urllib.request.Request(url, headers={
        "User-Agent": UA,
        "Cache-Control": "no-cache, no-store, max-age=0",
        "Pragma": "no-cache",
    })
    with opener.open(req, timeout=60) as resp:
        return resp.read().decode("utf-8", "replace")


def post_form(opener, url, data):
    body = urllib.parse.urlencode(data).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={
        "User-Agent": UA,
        "Content-Type": "application/x-www-form-urlencoded",
        "Referer": ARTICLE,
        "X-Requested-With": "XMLHttpRequest",
    })
    with opener.open(req, timeout=60) as resp:
        return resp.read().decode("utf-8", "replace")


def main():
    ocr = get_ocr()
    print("OCR ready: ddddocr", flush=True)
    report = {"article": ARTICLE, "attempts": [], "success": False}

    for i in range(1, 11):
        opener = make_opener()
        try:
            page = get_text(opener, ARTICLE)
            m_ajax = re.search(r'captcha_ajax\s*=\s*(\{[^}]+\})', page)
            m_img = re.search(r'id="captcha_\d+"\s+src="data:image/png;base64,([A-Za-z0-9+/=]+)"', page)
            m_id = re.search(r'data-content-id="([^"]+)"', page)
            if not (m_ajax and m_img and m_id):
                report["attempts"].append({"i": i, "error": "页面缺少验证码参数",
                                           "ajax": bool(m_ajax), "img": bool(m_img), "id": bool(m_id)})
                print(f"[{i}] 缺少参数 ajax={bool(m_ajax)} img={bool(m_img)} id={bool(m_id)}", flush=True)
                continue
            cfg = json.loads(m_ajax.group(1))
            ajax_url = urllib.parse.urljoin(ARTICLE, cfg.get("ajax_url", "/wp-admin/admin-ajax.php"))
            nonce = cfg.get("nonce", "")
            png = base64.b64decode(m_img.group(1))
            clean = preprocess(png)
            code = ocr.classification(clean).strip()
            content_id = m_id.group(1)
            print(f"[{i}] OCR='{code}' content_id={content_id} nonce={nonce[:8]}... png_md5={hashlib.md5(png).hexdigest()[:10]}", flush=True)
            if len(code) != 4:
                report["attempts"].append({"i": i, "ocr": code, "error": "识别长度非4"})
                continue
            resp = post_form(opener, ajax_url, {
                "action": "verify_captcha", "nonce": nonce,
                "captcha": code, "content_id": content_id,
            })
            try:
                j = json.loads(resp)
            except ValueError:
                report["attempts"].append({"i": i, "ocr": code, "error": "非JSON响应", "resp": resp[:200]})
                print(f"[{i}] 非JSON响应: {resp[:200]}", flush=True)
                continue
            ok = bool(j.get("success"))
            content = ((j.get("data") or {}).get("content") or "") if ok else ""
            msg = (j.get("data") or {}).get("message", "") if not ok else ""
            recs, fmt = fetch.extract_all(content, "youneed", "auto") if content else ([], "")
            print(f"[{i}] success={ok} msg={msg} content_bytes={len(content)} nodes={len(recs)} fmt={fmt}", flush=True)
            report["attempts"].append({"i": i, "ocr": code, "success": ok, "message": msg,
                                       "content_bytes": len(content), "nodes": len(recs), "format": fmt})
            if ok and recs:
                report["success"] = True
                report["sample"] = [r.get("link", "")[:120] for r in recs[:3]]
                report["protocols"] = dict(__import__("collections").Counter(r.get("protocol") for r in recs))
                break
        except Exception as e:
            print(f"[{i}] ERR {type(e).__name__}: {str(e)[:200]}", flush=True)
            report["attempts"].append({"i": i, "error": f"{type(e).__name__}: {str(e)[:200]}"})
        time.sleep(1)

    os.makedirs("output", exist_ok=True)
    with open("output/probe_captcha_solve.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print("## 验证码识别验证:", json.dumps({k: v for k, v in report.items() if k != "attempts"},
                                      ensure_ascii=False), flush=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write("## 验证码识别验证\n\n```json\n" + json.dumps(report, ensure_ascii=False, indent=2) + "\n```\n")


if __name__ == "__main__":
    main()
