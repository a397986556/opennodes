# -*- coding: utf-8 -*-
"""通过 GitHub REST API 批量更新文件（git 传输不稳时的可靠通道）。"""
import base64, json, os, urllib.request, ssl

TOKEN = os.environ["GITHUB_TOKEN"]
OWNER, REPO, BRANCH = "a397986556", "opennodes", "main"
ROOT = os.path.dirname(os.path.abspath(__file__))
CTX = ssl.create_default_context()
BASE = f"https://api.github.com/repos/{OWNER}/{REPO}"

FILES = [
    "README.md", "fetch.py", "sources.json",
    "output/nodes.csv", "output/nodes.json", "output/nodes.txt",
    "output/report.html", "output/stats.json",
]

def api(path, method="GET", data=None):
    url = BASE + path
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, method=method, headers={
        "Authorization": f"Bearer {TOKEN}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "api-push/1.0",
        "Content-Type": "application/json",
    })
    with urllib.request.urlopen(req, timeout=60, context=CTX) as r:
        return json.loads(r.read().decode())

def push_file(rel):
    local = os.path.join(ROOT, rel.replace("/", os.sep))
    content = open(local, "rb").read()
    b64 = base64.b64encode(content).decode()
    # 获取当前 SHA（存在则更新）
    sha = None
    try:
        cur = api(f"/contents/{rel}?ref={BRANCH}")
        sha = cur.get("sha")
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
    payload = {
        "message": f"chore: 更新 {rel}",
        "content": b64,
        "branch": BRANCH,
    }
    if sha:
        payload["sha"] = sha
    try:
        api(f"/contents/{rel}", "PUT", payload)
        print(f"[OK] {rel} ({len(content)} bytes, {'update' if sha else 'create'})", flush=True)
    except urllib.error.HTTPError as e:
        detail = e.read().decode()[:200]
        print(f"[FAIL] {rel}: HTTP {e.code} {detail}", flush=True)
        raise

def main():
    for rel in FILES:
        push_file(rel)
    print("=== 全部文件已通过 API 推送 ===")

if __name__ == "__main__":
    main()
