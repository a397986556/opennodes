# -*- coding: utf-8 -*-
"""TCPing 延迟测速：对节点 address:port 直接发起 TCP 三次握手，测量建连耗时（毫秒）。

与之前经代理内核访问 generate_204 的“真连接 HTTP 测速”不同，TCPing 只验证节点
入口 TCP 端口是否可达及握手耗时，不发起代理协议握手或 HTTP 请求，因此：
  - 不依赖 mihomo / Xray 内核，也不受协议转换 limitations 影响；
  - 对所有带 address/port 的节点（含 Clash YAML 无 URI 链接节点）均可测；
  - 纯 UDP 节点（如仅 UDP 监听的 wireguard）会被判定为不可达，这是 TCPing 的固有口径。
"""
import concurrent.futures
import ipaddress
import socket
import sys
import threading
import time

DEFAULT_TIMEOUT_MS = 3000
DEFAULT_CONCURRENCY = 512

_DNS_CACHE = {}
_DNS_LOCK = threading.Lock()


def _resolve(host, port):
    """优先 IPv4 解析，返回 (family, sockaddr)；IPv6 字面量按 AF_INET6 处理。"""
    try:
        ipaddress.ip_address(host)
        return (socket.AF_INET6 if ":" in host else socket.AF_INET), (host, port)
    except ValueError:
        pass
    key = (host, port)
    with _DNS_LOCK:
        cached = _DNS_CACHE.get(key)
    if cached is not None:
        return cached
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    for fam, _typ, _proto, _canon, sa in infos:
        if fam == socket.AF_INET:
            res = (fam, sa)
            with _DNS_LOCK:
                _DNS_CACHE[key] = res
            return res
    for fam, _typ, _proto, _canon, sa in infos:
        if fam == socket.AF_INET6:
            res = (fam, sa)
            with _DNS_LOCK:
                _DNS_CACHE[key] = res
            return res
    raise OSError("no usable address")


def _probe_one(host, port, timeout_ms):
    """单次 TCP 握手，返回毫秒整数（最小 1ms）；失败抛出异常。"""
    t0 = time.perf_counter()
    family, sockaddr = _resolve(host, port)
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout_ms / 1000.0)
    try:
        sock.connect(sockaddr)
    finally:
        sock.close()
    return max(1, int(round((time.perf_counter() - t0) * 1000)))


def _target(rec):
    host = str(rec.get("address") or "").strip()
    try:
        port = int(rec.get("port"))
    except (TypeError, ValueError):
        return None
    if not host or port <= 0 or port > 65535:
        return None
    return host, port


def _summarize(summary, delays, tested, t_start, log):
    delays.sort()
    ok = len(delays)
    summary["ok"] = ok
    summary["failed"] = tested - ok
    summary["ok_rate"] = round(ok / tested * 100, 1) if tested else 0.0
    if ok:
        summary["min_ms"] = delays[0]
        summary["median_ms"] = delays[len(delays) // 2]
        summary["avg_ms"] = int(sum(delays) / len(delays))
        summary["p90_ms"] = delays[min(len(delays) - 1, int(len(delays) * 0.9))]
        summary["max_ms"] = delays[-1]
    summary["elapsed_s"] = round(time.time() - t_start, 1)
    if ok:
        log(f"  [TCPing] 完成：可连通 {ok}/{tested}（{summary['ok_rate']}%），"
            f"中位 {summary['median_ms']}ms，最小 {summary['min_ms']}ms，"
            f"平均 {summary['avg_ms']}ms，P90 {summary['p90_ms']}ms，"
            f"耗时 {summary['elapsed_s']}s", flush=True)
    else:
        log(f"  [TCPing] 完成：可连通 0/{tested}，耗时 {summary['elapsed_s']}s", flush=True)
    return summary


def measure(records, download=None, timeout_ms=DEFAULT_TIMEOUT_MS,
            concurrency=DEFAULT_CONCURRENCY, log=print):
    """并发 TCPing，写回每条记录的 delay(ms|None) 与 _delay_err，返回 stats 汇总。"""
    for r in records:
        r["delay"] = None
        r["_delay_err"] = ""
    summary = {
        "method": "tcping",
        "target": "节点 address:port 的 TCP 握手",
        "timeout_ms": timeout_ms,
        "concurrency": concurrency,
        "total": len(records),
        "tested": 0,
        "ok": 0,
        "failed": 0,
        "skipped": 0,
    }
    if not records:
        return _summarize(summary, [], 0, time.time(), log)

    indexed = []
    for i, r in enumerate(records):
        t = _target(r)
        if t is None:
            r["_delay_err"] = "缺少有效 address/port"
        else:
            indexed.append((i, t[0], t[1]))
    tested = len(indexed)
    summary["skipped"] = len(records) - tested
    summary["tested"] = tested
    log(f"  [TCPing] 可测 {tested} 个，跳过 {summary['skipped']} 个（缺少有效地址/端口）", flush=True)
    if not tested:
        return _summarize(summary, [], 0, time.time(), log)

    t_start = time.time()

    def run(item):
        i, host, port = item
        try:
            return i, _probe_one(host, port, timeout_ms), ""
        except Exception as e:
            return i, None, type(e).__name__

    delays = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as ex:
        futs = [ex.submit(run, item) for item in indexed]
        for fut in concurrent.futures.as_completed(futs):
            i, delay, err = fut.result()
            records[i]["delay"] = delay
            records[i]["_delay_err"] = err
            if delay is not None:
                delays.append(delay)
    return _summarize(summary, delays, tested, t_start, log)


if __name__ == "__main__":
    # 本地手工测试：python tcping.py [节点数上限]
    HERE = __import__("os").path.dirname(__import__("os").path.abspath(__file__))
    import json
    nodes_file = __import__("os").path.join(HERE, "output", "nodes.json")
    recs = json.load(open(nodes_file, encoding="utf-8"))
    limit = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 0
    if limit:
        recs = recs[:limit]
    print(json.dumps(measure(recs), ensure_ascii=False, indent=2))
