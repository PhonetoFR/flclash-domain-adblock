#!/usr/bin/env python3
"""Linux 回环对照：固定 B 站模块、解密、原站及请求序列，每轮换序并新建内核。"""
from __future__ import annotations

import argparse
import json
import os
import statistics
import tempfile
import threading
import time
from http.server import HTTPServer
from pathlib import Path

if __package__:
    from . import build_module as builder, dual_module_test as pair, functional_test as http
    from .core_check import Core, find_core, verify_routing_rules
else:
    import build_module as builder
    import dual_module_test as pair
    import functional_test as http
    from core_check import Core, find_core, verify_routing_rules


NORMAL = (
    "www.bilibili.com", "api.bilibili.com", "grpc.biliapi.net", "app.bilibili.com",
    "i0.hdslb.com", "upos-sz-mirrorcos.bilivideo.com", "api.live.bilibili.com",
    "www.baidu.com", "www.qq.com", "pay.weixin.qq.com", "www.alipay.com", "www.ithome.com",
    "github.com", "raw.githubusercontent.com", "accounts.google.com", "www.google.com",
    "www.youtube.com", "appleid.apple.com", "login.microsoftonline.com", "www.pubmatic.com",
    "www.163.com", "www.zhihu.com", "www.douyin.com", "www.taobao.com", "www.jd.com",
    "www.kuaishou.com", "www.iqiyi.com", "www.weibo.com", "captcha.qq.com", "www.cnblogs.com",
)
COMMON_ADS = ("ad.doubleclick.net", "ad.xiaomi.com", "pagead2.googlesyndication.com",
              "adservice.google.com", "static.hotjar.com", "ads.youtube.com")
NEW_AD = "v3.gdt.qq.com"
VARIANTS = ("v1", "v2", "text", "mrs")


def rss_kib(pid: int) -> int:
    for line in Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
        if line.startswith("Rss:"):
            return int(line.split()[1])
    raise RuntimeError("无法读取内核常驻内存")


def cpu_seconds(pid: int) -> float:
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def provider_config(cfg: dict, file: Path, fmt: str):
    cfg["rule-providers"] = {
        "DomainAds": {"type": "file", "behavior": "domain", "format": fmt, "path": str(file)},
    }
    cfg["rules"] = ["RULE-SET,DomainAds,REJECT", "MATCH,DIRECT"]


def compile_mrs(binary: str, payload: bytes) -> bytes:
    """借用本机内核的编译缓存做对照；不把版本相关的二进制缓存发布为模块依赖。"""
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        text = home / "domain.txt"
        text.write_bytes(payload)
        cfg = {"log-level": "warning"}
        provider_config(cfg, text, "text")
        (home / "config.yaml").write_bytes(builder.json_bytes(cfg))
        core = Core(binary, tmp)
        try:
            if core.call("config.apply", {})["warnings"]:
                raise RuntimeError("文本规则集预编译出现警告")
            cache, = (home / "rule-set-cache").glob(builder.digest(payload) + "-*.mrs")
            return cache.read_bytes()
        finally:
            core.close()


def measure(args, variant: str, server: HTTPServer, payloads: dict[str, bytes]) -> dict:
    domain = args.baseline if variant == "v1" else args.module
    rules = [r for r in domain.read_text(encoding="utf-8").splitlines() if r.startswith("DOMAIN")]
    names = (builder.MODULE, pair.BILI) if variant in ("v1", "v2") else (pair.BILI,)
    with tempfile.TemporaryDirectory(prefix="flclash-bench-") as tmp:
        home = Path(tmp)
        pair.seed(home, args.bili, args.script, domain)
        proxy = pair.free_port()
        cfg = pair.config(proxy, names, NORMAL + COMMON_ADS + (NEW_AD,) +
                          pair.DECRYPTED + pair.PASSTHROUGH + pair.AD_HOSTS)
        if variant in payloads:
            file = home / ("domain." + variant)
            file.write_bytes(payloads[variant])
            provider_config(cfg, file, variant)
        core = Core(args.core, tmp)
        try:
            pem = core.call("mitm.generateCertificate", {})["certificate"]["pem"]
            (home / "config.yaml").write_bytes(builder.json_bytes(cfg))
            start = time.perf_counter_ns()
            pair.apply(core)
            load = (time.perf_counter_ns() - start) / 1e6
            pair.check_active(core, set(names))
            if variant in payloads:
                installed, = core.call("provider.list", {})["providers"]
                if installed["count"] != len(rules) or installed["format"] != variant:
                    raise RuntimeError("规则集数量或类型错误")
            if http.probe(proxy, NEW_AD, server.server_port, False) != (200 if variant == "v1" else 502):
                raise RuntimeError(f"{variant} 未命中预期的差异样本：{NEW_AD}")
            for host in NORMAL * 5:
                if http.probe(proxy, host, server.server_port, False) != 200:
                    raise RuntimeError(f"{variant} 预热失败：{host}")
            server.hits.clear()
            samples = []
            pid = core.proc.pid
            cpu_start = cpu_seconds(pid)
            start = time.perf_counter_ns()
            for i in range(args.requests):
                host = NORMAL[i % len(NORMAL)]
                t = time.perf_counter_ns()
                status = http.probe(proxy, host, server.server_port, False)
                samples.append(time.perf_counter_ns() - t)
                if status != 200:
                    raise RuntimeError(f"{host} 请求失败：{status}")
            elapsed = (time.perf_counter_ns() - start) / 1e9
            cpu = cpu_seconds(pid) - cpu_start
            if len(server.hits) != args.requests:
                raise RuntimeError("正常请求未全部到达本机模拟源站")
            server.hits.clear()
            blocked = COMMON_ADS * 50
            start = time.perf_counter_ns()
            for host in blocked:
                if http.probe(proxy, host, server.server_port, False) != 502:
                    raise RuntimeError(f"{variant} 共同广告样本未拦截：{host}")
            block_time = (time.perf_counter_ns() - start) / 1e9
            if server.hits:
                raise RuntimeError("广告请求到达了模拟源站")
            rss = rss_kib(pid)
            h2 = {}
            if variant not in payloads:
                verify_routing_rules(core, rules)
                if args.https_requests:
                    (home / "proxy.pem").write_text(pem, encoding="ascii")
                    pair.local_origin_certificate(home)
                    tls_report = pair.https_checks(core, home, proxy, set(names), cfg,
                                                   repetitions=args.https_requests, baseline=variant == "v1")
                    h2 = {"h2_" + k: v for k, v in tls_report["timings"].items()}
                    h2["h2_rss_kib"] = rss_kib(pid)
            samples.sort()
            return {
                "load_ms": round(load, 3), "rss_kib": rss,
                "p50_us": round(statistics.median(samples) / 1000, 2),
                "p95_us": round(samples[(len(samples) * 95 + 99) // 100 - 1] / 1000, 2),
                "normal_rps": round(args.requests / elapsed, 2),
                "rejected_rps": round(len(blocked) / block_time, 2),
                "core_cpu_ms_per_1000": round(cpu * 1e6 / args.requests, 2),
                **h2,
            }
        finally:
            core.close()


def summarize(rows: list[dict]) -> dict:
    medians = {}
    for name in VARIANTS:
        medians[name] = {k: round(statistics.median(r[name][k] for r in rows), 3)
                         for k in rows[0][name]}
    old, new = medians["v1"], medians["v2"]
    delta = {
        "rss_mib": round((new["rss_kib"] - old["rss_kib"]) / 1024, 3),
        "load_ms": round(new["load_ms"] - old["load_ms"], 3),
        **{f"{k}_percent": round((new[k] / old[k] - 1) * 100, 2)
           for k in ("p50_us", "p95_us", "normal_rps", "rejected_rps", "core_cpu_ms_per_1000")
           if old[k]},
    }
    gates = {
        "rss": delta["rss_mib"] <= 10, "load": delta["load_ms"] <= 500,
        "p95": delta["p95_us_percent"] <= 5, "throughput": delta["normal_rps_percent"] >= -5,
    }
    if "h2_rss_kib" in old:
        delta["h2_rss_mib"] = round((new["h2_rss_kib"] - old["h2_rss_kib"]) / 1024, 3)
        gates["h2_rss"] = delta["h2_rss_mib"] <= 10
        for key in ("passthrough", "feed", "grpc"):
            for metric in ("p95_ms", "rps"):
                field = f"h2_{key}_{metric}"
                value = round((new[field] / old[field] - 1) * 100, 2)
                delta[field + "_percent"] = value
                gates[field] = value <= 5 if metric == "p95_ms" else value >= -5
    return {"medians": medians, "v2_vs_v1": delta, "within_budget": gates}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--core")
    ap.add_argument("--bili", type=Path, required=True)
    ap.add_argument("--script", type=Path, required=True)
    ap.add_argument("--baseline", type=Path, required=True)
    ap.add_argument("--module", type=Path, default=Path("modules") / builder.MODULE)
    ap.add_argument("--rounds", type=int, default=12)
    ap.add_argument("--requests", type=int, default=1800)
    ap.add_argument("--https-requests", type=int, default=150, help="双模块每轮每种 HTTP/2 请求次数，0 跳过")
    ap.add_argument("--out", type=Path, default=Path("reports/benchmark.json"))
    args = ap.parse_args()
    if args.rounds < 2 or args.requests < 100 or args.https_requests < 0:
        ap.error("至少 2 轮，每轮 100 个请求，HTTPS 次数不能为负")
    args.core = find_core(args.core)
    rules = [r for r in args.module.read_text(encoding="utf-8").splitlines() if r.startswith("DOMAIN")]
    payload = builder.provider_text(rules).encode()
    payloads = {"text": payload, "mrs": compile_mrs(args.core, payload)}
    rows = []
    report = {
        "core_sha256": builder.digest(Path(args.core).read_bytes()),
        "bili_sha256": pair.BILI_HASH, "script_sha256": pair.SCRIPT_HASH,
        "v1_sha256": builder.digest(args.baseline.read_bytes()), "v2_sha256": builder.digest(args.module.read_bytes()),
        "provider_sha256": {k: builder.digest(v) for k, v in payloads.items()},
        "mitm_enabled": True, "h2_enabled": True, "transport": "serial HTTP/1.1 over loopback",
        "h2_module_variants_only": {"transport": "new CONNECT + TLS + HTTP/2 per request, loopback",
                                    "warmup_per_endpoint": 15 if args.https_requests else 0,
                                    "requests_per_endpoint": args.https_requests},
        "rounds": args.rounds, "warmup_per_variant": len(NORMAL) * 5, "normal_per_variant": args.requests,
        "rejected_per_variant": len(COMMON_ADS) * 50, "runs": rows,
    }
    with HTTPServer((http.LOOPBACK, 0), http.Handler) as server:
        server.hits = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            for i in range(args.rounds):
                order = VARIANTS if i % 2 == 0 else VARIANTS[::-1]
                if i % 4 >= 2:
                    order = order[2:] + order[:2]
                rows.append({name: measure(args, name, server, payloads) for name in order})
        finally:
            server.shutdown()
    summary = summarize(rows)
    args.out.write_bytes(builder.json_bytes({**report, **summary}))
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if not all(summary["within_budget"].values()):
        raise SystemExit("双模块开销超出预算，请复核负载和原始结果")


if __name__ == "__main__":
    main()
