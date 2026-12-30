#!/usr/bin/env python3
"""freenode.openrunner.net/tag/v2ray/ 标签页多日归档处理器。

文章页指向 free.datiya.com/uploads/YYYYMMDD-clash.yaml；本处理器从标签页
发现最近 N 篇每日文章，提取各自的 Clash YAML 并合并返回 (texts, used_urls)。
"""
import html
import re

import fetch

POST_RE = re.compile(r"/post/(\d{8})/", re.I)
YAML_RE = re.compile(r"https://free\.datiya\.com/uploads/(\d{8})-clash\.yaml", re.I)
DEFAULT_TAG = "https://freenode.openrunner.net/tag/v2ray/"


def discover_posts(src):
    """从标签页按日期倒序提取最近 max_posts 篇每日文章日期（默认 3，上限 10）。"""
    tag_url = src.get("url") or DEFAULT_TAG
    page = fetch.download(tag_url, fresh=True)
    dates = list(dict.fromkeys(POST_RE.findall(html.unescape(page))))
    dates.sort(reverse=True)
    limit = max(1, min(int(src.get("max_posts", 3)), 10))
    return dates[:limit]


def extract_yaml_urls(post_html, date):
    """从文章页提取 Clash YAML 地址；缺失时按日期构造（忽略拼写错误的 free.datiy.com 链接）。"""
    found = list(dict.fromkeys(
        "https://free.datiya.com/uploads/" + m.group(1) + "-clash.yaml"
        for m in YAML_RE.finditer(html.unescape(post_html))
    ))
    return found or [f"https://free.datiya.com/uploads/{date}-clash.yaml"]


def fetch_freenode(src):
    """返回 (texts, used_urls)，供 fetch.process_source 统一解析与去重。"""
    tag_url = src.get("url") or DEFAULT_TAG
    dates = discover_posts(src)
    if not dates:
        raise RuntimeError(f"标签页未发现文章: {tag_url}")
    yaml_urls = []
    for d in dates:
        post_url = f"https://freenode.openrunner.net/post/{d}/"
        try:
            page = fetch.download(post_url, fresh=True)
            found = extract_yaml_urls(page, d)
        except Exception as e:
            print(f"  [freenode_tag] 文章抓取失败 {post_url}: {type(e).__name__}: {str(e)[:120]}", flush=True)
            found = extract_yaml_urls("", d)
        for u in found:
            if u not in yaml_urls:
                yaml_urls.append(u)
    texts, urls = [], []
    for u in yaml_urls:
        try:
            texts.append(fetch.download(u, fresh=True))
            urls.append(u)
        except Exception as e:
            print(f"  [freenode_tag] YAML 抓取失败 {u}: {type(e).__name__}: {str(e)[:120]}", flush=True)
    if not texts:
        raise RuntimeError("所有归档 YAML 均抓取失败")
    return texts, urls
