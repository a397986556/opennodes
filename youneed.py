#!/usr/bin/env python3
"""youneed.win 节点分享抓取器（验证码识别 + 会话校验）。

站点每日在 /category/nodeshare 发布一篇含 ss/vmess/vless/trojan/hysteria2 节点的文章，
正文受 4 位数字图形验证码保护（黑色数字 + 彩色干扰线），需带 Cookie 会话调用
admin-ajax.php 的 verify_captcha 接口获取正文。

依赖（仅启用该 handler 时安装）：tesseract-ocr、ddddocr、Pillow、numpy。
"""
import base64
import html
import http.cookiejar
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import uuid

CATEGORY = "https://www.youneed.win/category/nodeshare"
UA = "Mozilla/5.0 (compatible; ProxyAggregator/1.0; +https://github.com)"
ARTICLE_RE = re.compile(
    r'https?://(?:www\.)?youneed\.win/(\d{4}-\d{2}-\d{2})[^"\'<>\s]*?\.html', re.I
)
MAX_ROUNDS = 8
MAX_CANDIDATES = 5

_OCR = None


def variants(png_bytes):
    """去除彩色干扰线并生成多阈值/放大变体（PNG bytes 列表）。"""
    import numpy as np
    from PIL import Image
    img = Image.open(io.BytesIO(png_bytes)).convert("RGB")
    arr = np.asarray(img).astype(int)
    sat = arr.max(axis=2) - arr.min(axis=2)
    gray = arr.mean(axis=2)
    outs = []
    for smax, gmax, scale, resample in (
        (55, 175, 4, Image.Resampling.NEAREST),
        (90, 195, 6, Image.Resampling.LANCZOS),
        (999, 145, 4, Image.Resampling.NEAREST),
    ):
        mask = (sat < smax) & (gray < gmax)
        out = np.where(mask, 0, 255).astype(np.uint8)
        big = Image.fromarray(out).resize((img.width * scale, img.height * scale), resample)
        buf = io.BytesIO()
        big.save(buf, format="PNG")
        outs.append(buf.getvalue())
    return outs


def tess_digits(png_bytes):
    """Tesseract 数字白名单识别，返回 0~4 位数字串。"""
    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as f:
        f.write(png_bytes)
        path = f.name
    try:
        r = subprocess.run(
            ["tesseract", path, "stdout", "--psm", "7", "-c", "tessedit_char_whitelist=0123456789"],
            capture_output=True, text=True, timeout=20)
        return re.sub(r"\D", "", r.stdout).strip()[:4]
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def get_ocr():
    """懒加载 ddddocr，模块内复用模型。"""
    global _OCR
    if _OCR is None:
        import ddddocr
        _OCR = ddddocr.DdddOcr(show_ad=False)
    return _OCR


def make_opener():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def get_text(opener, url, bust=True):
    # 强制回源，避免 CDN 缓存导致验证码图片与服务端会话不一致
    if bust:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}_ts={uuid.uuid4().hex}"
    req = urllib.request.Request(url, headers={
        "User-Agent": UA,
        "Cache-Control": "no-cache, no-store, max-age=0",
        "Pragma": "no-cache",
    })
    with opener.open(req, timeout=60) as resp:
        return resp.read().decode("utf-8", "replace")


def post_form(opener, url, data, referer):
    body = urllib.parse.urlencode(data).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={
        "User-Agent": UA,
        "Content-Type": "application/x-www-form-urlencoded",
        "Referer": referer,
        "X-Requested-With": "XMLHttpRequest",
    })
    with opener.open(req, timeout=60) as resp:
        return resp.read().decode("utf-8", "replace")


def discover_articles(category_url, limit=2):
    """从分类页提取最近 articles 篇日期文章链接（按日期倒序）。"""
    opener = make_opener()
    page = get_text(opener, category_url)
    found = {}
    for m in ARTICLE_RE.finditer(page):
        url = m.group(0).replace("&amp;", "&")
        date = m.group(1)
        if url not in found or date > found[url]:
            found[url] = date
    # 同一天可能有多条，按日期倒序 +  URL 中出现顺序
    ordered = sorted(found.items(), key=lambda kv: (-int(kv[1].replace("-", "")), ))
    return [u for u, _ in ordered[:limit]]


def solve_article(article_url, rounds=MAX_ROUNDS):
    """识别验证码并通过会话校验，返回文章正文 HTML（已 unescape）。"""
    ocr = get_ocr()
    last_err = ""
    for i in range(1, rounds + 1):
        opener = make_opener()
        try:
            page = get_text(opener, article_url)
            m_ajax = re.search(r'captcha_ajax\s*=\s*(\{[^}]+\})', page)
            m_img = re.search(r'id="captcha_\d+"\s+src="data:image/png;base64,([A-Za-z0-9+/=]+)"', page)
            m_id = re.search(r'data-content-id="([^"]+)"', page)
            if not (m_ajax and m_img and m_id):
                last_err = "页面缺少验证码参数"
                continue
            cfg = json.loads(m_ajax.group(1))
            ajax_url = urllib.parse.urljoin(article_url, cfg.get("ajax_url", "/wp-admin/admin-ajax.php"))
            nonce = cfg.get("nonce", "")
            png = base64.b64decode(m_img.group(1))
            content_id = m_id.group(1)

            cands = []
            for v in variants(png):
                for code in (tess_digits(v), re.sub(r"\D", "", ocr.classification(v))):
                    if len(code) == 4 and code not in cands:
                        cands.append(code)
            print(f"[youneed] 第 {i} 轮验证码候选: {cands}", flush=True)
            for code in cands[:MAX_CANDIDATES]:
                resp = post_form(opener, ajax_url, {
                    "action": "verify_captcha", "nonce": nonce,
                    "captcha": code, "content_id": content_id,
                }, referer=article_url)
                try:
                    j = json.loads(resp)
                except ValueError:
                    last_err = "verify_captcha 返回非 JSON"
                    break
                if j.get("success"):
                    content = ((j.get("data") or {}).get("content") or "")
                    if content:
                        return html.unescape(content)
                    last_err = "verify_captcha 返回空正文"
                else:
                    last_err = (j.get("data") or {}).get("message", "验证码错误")
        except Exception as e:
            last_err = f"{type(e).__name__}: {str(e)[:160]}"
            print(f"[youneed] 第 {i} 轮异常: {last_err}", flush=True)
        time.sleep(1)
    raise RuntimeError(f"验证码识别 {rounds} 轮未通过: {last_err}")


def fetch_youneed(src):
    """sources.json handler=youneed_captcha 入口，返回 (texts, used_urls)。"""
    category_url = src.get("url") or CATEGORY
    articles = discover_articles(category_url, limit=int(src.get("article_limit", 2)))
    if not articles:
        raise RuntimeError(f"未从 {category_url} 发现日期文章")
    errors = []
    for article in articles:
        try:
            content = solve_article(article)
            return [content], [article]
        except Exception as e:
            errors.append(f"{article}: {type(e).__name__}: {str(e)[:160]}")
    raise RuntimeError("；".join(errors))
