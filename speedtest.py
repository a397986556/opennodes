#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
节点下载速度测速（mihomo 内核）
================================
对延迟测速可连通的节点，通过 mihomo 的混合代理监听端口（每个节点一个 listener，
绑定到对应 proxy）向 https://cachefly.cachefly.net/50mb.test 发起 Range 分段下载，
按实际传输字节数与传输耗时计算下载速度（KB/s）。

设计要点：
  - 只对 delay 非空的节点测速（由 latency.py 先筛选出可连通节点），避免对全部
    上万节点发起下载
  - 每批（默认 512 个节点）单独启动一次 mihomo：配置中为每个节点建一个监听
    127.0.0.1 的 mixed listener 并绑定其 proxy，测完即关闭，避免同时开上万个端口
  - 用 curl 执行分段下载：-r 0-(range-1) 限定 512KB，--max-filesize 防止服务端
    忽略 Range 时下载整个大文件；速度 = 下载字节 / (time_total - time_starttransfer)，
    排除建连、TLS 握手与首字节等待时间
  - 成功条件：HTTP 200/206 且下载字节数达到 range_bytes；否则记为失败（speed=None）
"""

import json
import math
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import latency as L

DEFAULT_SPEED_URL = "https://cachefly.cachefly.net/50mb.test"
DEFAULT_RANGE_BYTES = 512 * 1024
DEFAULT_TIMEOUT_S = 10
DEFAULT_CONCURRENCY = 32
DEFAULT_BATCH = 512

_CURL = None


# ---------------- 工具 ----------------

def curl_bin():
    global _CURL
    if _CURL:
        return _CURL
    for cand in ("curl", "curl.exe"):
        p = shutil.which(cand)
        if p:
            _CURL = p
            return p
    _CURL = "curl"
    return _CURL


def _free_ports(n):
    """一次分配 n 个空闲的本地 TCP 端口（绑定 127.0.0.1:0 取端口后立即释放）。"""
    socks, ports = [], []
    try:
        for _ in range(n):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                s.bind(("127.0.0.1", 0))
            except Exception:
                s.close()
                continue
            ports.append(s.getsockname()[1])
            socks.append(s)
    finally:
        for s in socks:
            try:
                s.close()
            except Exception:
                pass
    return ports


def _speed_one(port, target, range_bytes, timeout_s):
    """经本地混合代理端口 port 下载 target 的前 range_bytes 字节。
    返回 (kbps|None, size, dt, err)：
      - 完整下载（curl rc=0，HTTP 200/206，字节数 >= range_bytes）：成功。
      - 超时但已传输部分数据（至少 0.5s 的传输时间）：按已传输字节/传输时间计算速度，成功。
      - 其余情况：kbps=None，err 说明原因。
    速度口径：size / (time_total - time_starttransfer)，排除建连/TLS 握手/首字节等待。"""
    args = [
        curl_bin(), "-sS", "-k",
        "--connect-timeout", "5",
        "--max-time", str(timeout_s),
        "--max-filesize", str(max(4 * 1024 * 1024, range_bytes * 4)),
        "-x", f"http://127.0.0.1:{port}",
        "-r", f"0-{range_bytes - 1}",
        "-o", os.devnull,
        "-w", "%{http_code}|%{size_download}|%{time_total}|%{time_starttransfer}",
        target,
    ]
    # Windows Schannel 在本地无 CA 吊销列表时会以 CRYPT_E_REVOCATION_OFFLINE
    # 拒绝握手；此开关仅 Windows 版 curl 支持，务必只在 Windows 追加，避免
    # Linux/OpenSSL 版 curl 报 unknown option 破坏云端 runner。
    if os.name == "nt":
        args.insert(2, "--ssl-no-revoke")
    try:
        res = subprocess.run(args, capture_output=True, text=True,
                             errors="replace", timeout=timeout_s + 20)
    except subprocess.TimeoutExpired:
        return None, 0, 0.0, f"curl 执行超时（{timeout_s + 20}s）"
    except Exception as e:
        return None, 0, 0.0, f"{type(e).__name__}: {e}"
    code, size, t_total, t_first = "", 0, 0.0, 0.0
    lines = [x for x in (res.stdout or "").strip().splitlines() if "|" in x]
    if lines:
        parts = lines[-1].split("|")
        if len(parts) == 4:
            code = parts[0].strip()
            try:
                size = int(float(parts[1]))
                t_total = float(parts[2])
                t_first = float(parts[3])
            except Exception:
                pass
    err_lines = [x for x in (res.stderr or "").strip().splitlines() if x.strip()]
    tail = err_lines[-1][:140] if err_lines else ""
    if code not in ("200", "206"):
        return None, size, 0.0, (f"HTTP {code or '?'}" + (f"：{tail}" if tail else ""))
    if size <= 0:
        return None, size, 0.0, (tail or f"curl rc={res.returncode}，未收到数据")
    dt = t_total - t_first
    if dt < 0.05:
        dt = max(t_total, 0.05)  # 传输极快（或首字节时间缺失）时退回总耗时口径
    kbps = max(1, int(round(size / dt / 1024.0)))
    if res.returncode == 0:
        if size < range_bytes:
            return None, size, dt, f"仅下载 {size}/{range_bytes} 字节"
        return kbps, size, dt, ""
    # 非零返回码但已有传输数据（通常为 max-time 超时）：按部分传输计算速度
    if dt >= 0.5:
        return kbps, size, dt, f"部分下载（{size}/{range_bytes} 字节，{dt:.1f}s）"
    return None, size, dt, (tail or f"curl rc={res.returncode}（{size}/{range_bytes} 字节）")


# ---------------- 单批测速 ----------------

def _probe_batch(binary, batch, target, range_bytes, timeout_s, concurrency, log=print):
    """batch: [(rec_idx, proxy_dict)]。返回 {rec_idx: (kbps|None, err)}，内核无法启动时抛异常。"""
    rundir = tempfile.mkdtemp(prefix="mihomo-speed-")
    proc = None
    log_file = None
    try:
        ports = _free_ports(len(batch))
        if len(ports) < len(batch):
            raise RuntimeError(f"无法分配足够的本地端口（{len(ports)}/{len(batch)}）")
        proxies = [p for _, p in batch]
        ctrl_port = L._free_port()
        cfg = {
            "mixed-port": 0, "allow-lan": False, "mode": "rule", "log-level": "warning",
            "ipv6": False, "external-controller": f"127.0.0.1:{ctrl_port}", "secret": "",
            "proxies": proxies, "listeners": [],
            "rules": ["MATCH,DIRECT"],
        }
        cfg_path = os.path.join(rundir, "config.json")
        # 配置校验：若个别 proxy 非法，按索引剔除 proxy 与对应 listener 后重试
        active = [(idx, p, pt) for (idx, p), pt in zip(batch, ports)]
        dropped = []
        for _attempt in range(20):
            cfg["proxies"] = [p for _, p, _ in active]
            cfg["listeners"] = [
                {"name": "in" + p["name"], "type": "mixed", "listen": "127.0.0.1", "port": pt, "proxy": p["name"]}
                for _, p, pt in active
            ]
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(cfg, f, ensure_ascii=False)
            ok, bad, msg = L._validate_config(binary, rundir, cfg_path, rundir)
            if ok:
                break
            badset = set(bad)
            if not badset or any(i >= len(active) for i in badset):
                raise RuntimeError(f"mihomo 配置校验失败: {msg}")
            for i in sorted(badset, reverse=True):
                dropped.append((active.pop(i)[0], f"配置校验未通过: {msg[:100]}"))
        else:
            raise RuntimeError("mihomo 配置多次校验仍未通过")

        log_path = os.path.join(rundir, "mihomo.log")
        log_file = open(log_path, "wb")
        proc = subprocess.Popen([binary, "-d", rundir, "-f", cfg_path],
                                stdout=log_file, stderr=subprocess.STDOUT, cwd=rundir)
        # 等待控制器就绪
        ready = False
        deadline = time.time() + 90
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            try:
                with L._LOCAL_OPENER.open(f"http://127.0.0.1:{ctrl_port}/version", timeout=2) as r:
                    if r.status == 200:
                        ready = True
                        break
            except Exception:
                time.sleep(0.2)
        if not ready:
            log_file.flush()
            try:
                tail = open(log_path, "rb").read()[-500:].decode("utf-8", "replace")
            except Exception:
                tail = ""
            raise RuntimeError(f"mihomo 内核未能启动: {tail.strip()[-300:]}")

        results = {rec_idx: (None, err) for rec_idx, err in dropped}
        tasks = [(rec_idx, p["name"], pt) for rec_idx, p, pt in active]
        http_timeout = timeout_s + 15
        t0 = time.time()
        done = 0
        last_report = 0
        with ThreadPoolExecutor(max_workers=concurrency) as ex:
            futs = {ex.submit(_speed_one, pt, target, range_bytes, timeout_s): (rec_idx, pname)
                    for rec_idx, pname, pt in tasks}
            for fut in as_completed(futs):
                rec_idx, pname = futs[fut]
                try:
                    kbps, size, dt, err = fut.result()
                except Exception as e:
                    kbps, size, dt, err = None, 0, 0.0, f"{type(e).__name__}: {e}"
                results[rec_idx] = (kbps, err)
                done += 1
                if done - last_report >= 200 or done == len(tasks):
                    last_report = done
                    ok_n = sum(1 for v in results.values() if v[0] is not None)
                    log(f"  [测速] 批次进度 {done}/{len(tasks)}，成功 {ok_n}，用时 {time.time() - t0:.1f}s", flush=True)
        return results
    finally:
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if log_file is not None:
            log_file.close()
        shutil.rmtree(rundir, ignore_errors=True)


# ---------------- 入口 ----------------

def measure_speed(records, download=None, target=DEFAULT_SPEED_URL, range_bytes=DEFAULT_RANGE_BYTES,
                  timeout_s=DEFAULT_TIMEOUT_S, concurrency=DEFAULT_CONCURRENCY, batch_size=DEFAULT_BATCH,
                  cache_dir=None, log=print):
    """对可连通节点测下载速度：给每条记录写入 speed（KB/s，整数或 None）与 _speed_err。
    返回可写入 stats.json 的汇总字典。异常时返回带 error 的字典并保持 speed=None。"""
    for r in records:
        r["speed"] = None
        r["_speed_err"] = ""
    eligible = [i for i, r in enumerate(records) if isinstance(r.get("delay"), (int, float))]
    summary = {
        "url": target, "range_bytes": range_bytes, "timeout_s": timeout_s,
        "concurrency": concurrency, "total": len(records), "eligible": len(eligible),
        "tested": 0, "ok": 0, "failed": 0, "skipped": 0,
    }
    if not eligible:
        log("  [测速] 无可测速节点（无延迟可连通节点），跳过下载速度测速")
        return summary
    cache_dir = cache_dir or os.path.join(os.path.dirname(os.path.abspath(__file__)), ".mihomo")
    try:
        binary = L.ensure_mihomo(cache_dir, download, log=log)
    except Exception as e:
        msg = f"mihomo 准备失败: {type(e).__name__}: {e}"
        log(f"  [测速] {msg}")
        summary["error"] = msg
        return summary

    proxies = []
    for i in eligible:
        p = L.to_proxy(records[i], f"n{i:05d}")
        if p is None:
            records[i]["_speed_err"] = "无法转换为 mihomo 节点配置"
            continue
        proxies.append((i, p))
    summary["skipped"] = len(eligible) - len(proxies)
    summary["tested"] = len(proxies)
    if not proxies:
        return summary

    batches = [proxies[i:i + batch_size] for i in range(0, len(proxies), batch_size)]
    log(f"  [测速] 开始下载速度测速：{len(proxies)} 个可连通节点，分 {len(batches)} 批，"
        f"每节点下载 {range_bytes // 1024}KB（超时 {timeout_s}s，并发 {concurrency}，目标 {target}）", flush=True)

    results = {}
    t_start = time.time()
    for bi, batch in enumerate(batches, 1):
        log(f"  [测速] 第 {bi}/{len(batches)} 批：{len(batch)} 个节点，分配本地端口并校验配置 ...", flush=True)
        res = None
        last_msg = ""
        for attempt in (1, 2):
            try:
                res = _probe_batch(binary, batch, target, range_bytes, timeout_s, concurrency, log=log)
                break
            except Exception as e:
                last_msg = f"{type(e).__name__}: {e}"
                log(f"  [测速] 第 {bi}/{len(batches)} 批第 {attempt} 次启动失败: {last_msg[:200]}", flush=True)
        if res is None:
            for rec_idx, _ in batch:
                results[rec_idx] = (None, f"测速批次启动失败: {last_msg[:100]}")
            continue
        results.update(res)
        ok_now = sum(1 for v in results.values() if v[0] is not None)
        log(f"  [测速] 累计 {len(results)}/{len(proxies)}，成功 {ok_now}，用时 {time.time() - t_start:.1f}s", flush=True)

    kbps_list = []
    for rec_idx, (kbps, err) in results.items():
        records[rec_idx]["speed"] = kbps
        records[rec_idx]["_speed_err"] = err or ""
        if kbps is not None:
            kbps_list.append(kbps)
    kbps_list.sort()
    ok = len(kbps_list)
    summary["ok"] = ok
    summary["failed"] = len(proxies) - ok
    if ok:
        summary["ok_rate"] = round(ok / len(proxies) * 100, 1)
        summary["min_kbps"] = kbps_list[0]
        summary["median_kbps"] = kbps_list[len(kbps_list) // 2]
        summary["avg_kbps"] = int(sum(kbps_list) / len(kbps_list))
        summary["p90_kbps"] = kbps_list[min(len(kbps_list) - 1, int(len(kbps_list) * 0.9))]
        summary["max_kbps"] = kbps_list[-1]
        log(f"  [测速] 完成：速度测速成功 {ok}/{len(proxies)}（{summary['ok_rate']}%），"
            f"中位 {summary['median_kbps']} KB/s，平均 {summary['avg_kbps']} KB/s，"
            f"P90 {summary['p90_kbps']} KB/s，最高 {summary['max_kbps']} KB/s，"
            f"耗时 {time.time() - t_start:.1f}s", flush=True)
    else:
        summary["ok_rate"] = 0.0
        log(f"  [测速] 完成：速度测速成功 0/{len(proxies)}，耗时 {time.time() - t_start:.1f}s", flush=True)
    return summary


if __name__ == "__main__":
    # 本地手工测试：python speedtest.py [节点数上限] [每节点字节数] [超时秒]
    HERE = os.path.dirname(os.path.abspath(__file__))
    nodes_file = os.path.join(HERE, "output", "nodes.json")
    limit = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 0
    rbytes = int(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2].isdigit() else DEFAULT_RANGE_BYTES
    tmo = float(sys.argv[3]) if len(sys.argv) > 3 else DEFAULT_TIMEOUT_S
    recs = json.load(open(nodes_file, encoding="utf-8"))
    if limit:
        # 默认优先取延迟可连通的节点
        recs = [r for r in recs if isinstance(r.get("delay"), (int, float))][:limit] or recs[:limit]
    import fetch as _fetch  # noqa
    s = measure_speed(recs, _fetch.download, range_bytes=rbytes, timeout_s=tmo, log=print)
    print(json.dumps(s, ensure_ascii=False, indent=2))
