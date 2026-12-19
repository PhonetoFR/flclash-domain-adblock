#!/usr/bin/env python3
"""关闭 HTTPS 解密，用独立 FlClashCore 验证域名规则。所有目标均映射到本机。"""
from __future__ import annotations

import argparse
import json
import socket
import tempfile
import threading
from http.client import HTTPConnection, RemoteDisconnected
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

if __package__:
    from . import build_module as builder
    from .core_check import Core, find_core, verify_routing_rules
    from .validate_module import check
else:
    import build_module as builder
    from core_check import Core, find_core, verify_routing_rules
    from validate_module import check


BLOCKED = (
    "1rx.io", "sub.1rx.io", "pagead2.googlesyndication.com", "adservice.google.com",
    "ads.youtube.com", "ad.xiaomi.com", "doubleclick.net", "ad.doubleclick.net",
    "googleads.g.doubleclick.net", "securepubads.g.doubleclick.net",
)
ALLOWED = (
    "www.bilibili.com", "api.bilibili.com", "app.bilibili.com", "grpc.biliapi.net",
    "i0.hdslb.com", "upos-sz-mirrorcos.bilivideo.com", "github.com", "raw.githubusercontent.com",
    "www.google.com", "accounts.google.com", "youtube.com", "www.youtube.com",
    "www.baidu.com", "www.qq.com", "pay.weixin.qq.com", "www.alipay.com",
    "login.microsoftonline.com", "appleid.apple.com", "d123.cloudfront.net",
    "www3.doubleclick.net", "pagead.l.doubleclick.net", "accounts.doubleclick.net",
    "www.googleadservices.com", "log.mmstat.com", "api.taboola.com", "app.adjust.com",
    "api.branch.io", "not1rx.io", "1rx.io.example", "sub.ad.doubleclick.net",
)
LOOPBACK = "127.0.0.1"
BODY = b"local-test-ok"
MIXED_CASE = "1rX.iO"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.hits.append(self.path)
        self.send_response(200)
        self.send_header("Content-Length", str(len(BODY)))
        self.end_headers()
        self.wfile.write(BODY)

    def log_message(self, *args):
        pass


def probe(proxy: int, host: str, port: int, tunnel: bool):
    conn = HTTPConnection(LOOPBACK, proxy, timeout=5)
    path = f"/{host}"
    try:
        if tunnel:
            # 验证 HTTPS 代理使用的 CONNECT 通道；通道内只发本地探针，不建立 TLS。
            conn.set_tunnel(host, port)
        conn.request("GET", path if tunnel else f"http://{host}:{port}{path}")
        res = conn.getresponse()
        body = res.read()
        if res.status == 200 and body != BODY:
            raise RuntimeError(f"{host} 没有返回本地探针内容")
        return res.status
    except (RemoteDisconnected, ConnectionResetError):
        if tunnel:
            return "closed"
        raise
    finally:
        conn.close()


def verify_group(proxy: int, server: ThreadingHTTPServer, domains: tuple[str, ...], blocked: bool):
    expected = (502, "closed") if blocked else (200, 200)
    for host in domains:
        server.hits.clear()
        http = probe(proxy, host, server.server_port, False)
        tunnel = probe(proxy, host, server.server_port, True)
        expected_hits = [] if blocked else [f"/{host}", f"/{host}"]
        if (http, tunnel) != expected or server.hits != expected_hits:
            raise RuntimeError(
                f"{host} 预期{'拒绝' if blocked else '放行'}，"
                f"实际 HTTP={http} CONNECT 后探针={tunnel} 本地请求={server.hits}"
            )
    return {"domains": len(domains), "http": http, "connect_probe": tunnel,
            "origin_requests_per_domain": len(server.hits)}


def http_cases(rules: list[str], sources: Path, allowlist: Path) -> dict[str, int]:
    """逐条覆盖本域、合成子域、例外和公共服务根域。所有请求都发往本机。"""
    exact = {r.split(",")[1] for r in rules if r.startswith("DOMAIN,")}
    suffixes = {r.split(",")[1] for r in rules if r.startswith("DOMAIN-SUFFIX,")}
    _, data = builder.read_snapshot(sources)
    _, _, _, exceptions = builder.parse_snapshot(data)
    exceptions.update(builder.read_allowlist(allowlist))
    protected = {d for d in builder.PROTECTED_SUFFIXES if "." in d}
    reject = exact | suffixes | {"probe." + d for d in suffixes}
    allow = exceptions | protected | {"probe." + d for d in exact | exceptions}
    if reject & allow:
        raise ValueError(f"拦截和放行样本冲突：{sorted(reject & allow)}")
    return {d: 502 if d in reject else 200 for d in sorted(reject | allow)}


def verify_http_cases(proxy: int, server: ThreadingHTTPServer, cases: dict[str, int]) -> dict:
    for host, expected in cases.items():
        server.hits.clear()
        code = probe(proxy, host, server.server_port, False)
        expected_hits = [] if expected == 502 else [f"/{host}"]
        if code != expected or server.hits != expected_hits:
            raise RuntimeError(f"{host} 预期 HTTP {expected}，实际 {code}，本地请求={server.hits}")
    rejected = sum(status == 502 for status in cases.values())
    return {"checked": len(cases), "rejected": rejected, "passed_to_origin": len(cases) - rejected}


def apply_config(core: Core, home: Path, config: dict, fragment: str, expected: list[str]) -> None:
    yaml = "".join(f"{key}: {json.dumps(value)}\n" for key, value in config.items())
    yaml += "rules:\n" + fragment + "  - MATCH,DIRECT\n"
    (home / "config.yaml").write_bytes(yaml.encode())
    applied = core.call("config.apply", {})
    if applied["warnings"]:
        raise RuntimeError(f"应用测试配置时出现警告：{applied['warnings']}")
    core.call("engine.start", {})
    verify_routing_rules(core, expected)


def run(core: Core, home: Path, server: ThreadingHTTPServer, text: str,
        rules: list[str], fragment: str, cases: dict[str, int]) -> dict:
    with socket.socket() as sock:
        sock.bind((LOOPBACK, 0))
        proxy = sock.getsockname()[1]
    results = {}
    for mode in ("module", "module_disabled", "profile", "profile_removed"):
        config = {
            "log-level": "warning", "mixed-port": proxy, "allow-lan": False,
            "hosts": {host: LOOPBACK for host in BLOCKED + ALLOWED + (MIXED_CASE,)},
            "mitm": {"enable": False},
        }
        if mode in ("module", "module_disabled"):
            config["mitm"]["modules"] = [
                {"name": Path(builder.MODULE).stem, "text": text, "enabled": mode == "module"}
            ]
        if mode == "profile":
            config["hosts"].update(dict.fromkeys(cases, LOOPBACK))
        # 与客户端关闭解密时一样，profile 模式完全不下发 modules。
        enabled = mode in ("module", "profile")
        apply_config(core, home, config, fragment if mode == "profile" else "", rules if enabled else [])
        results[mode] = {"ad_domains": verify_group(proxy, server, BLOCKED, enabled)}
        if enabled:
            results[mode]["normal_domains"] = verify_group(proxy, server, ALLOWED, False)
            # 单列内核对原始大小写的处理，避免把版本差异计入常规样本。
            server.hits.clear()
            results[mode]["mixed_case_observation"] = {
                "domain": MIXED_CASE,
                "http": probe(proxy, MIXED_CASE, server.server_port, False),
                "connect_probe": probe(proxy, MIXED_CASE, server.server_port, True),
                "origin_requests": len(server.hits),
            }
        if mode == "profile":
            results[mode]["full_http_check"] = verify_http_cases(proxy, server, cases)
            # 在导出列表前后各放入原配置的规则，验证优先级和例外是否沿用原分流。
            before = ["DOMAIN,sub.1rx.io,DIRECT"]
            after = ["DOMAIN,www3.doubleclick.net,REJECT", "DOMAIN,api.branch.io,REJECT"]
            combined = builder.profile_rules(before) + fragment + builder.profile_rules(after)
            apply_config(core, home, config, combined, before + rules + after)
            results["profile_with_custom_rules"] = {
                "before": before,
                "after": after,
                "prior_rule": verify_group(proxy, server, ("sub.1rx.io",), False),
                "later_rules": verify_group(proxy, server, ("www3.doubleclick.net", "api.branch.io"), True),
                "ad_domains": verify_group(proxy, server, ("1rx.io", "ad.doubleclick.net"), True),
                "fallback": verify_group(proxy, server, ("api.bilibili.com",), False),
            }
    return results


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--module", type=Path, default=Path("modules") / builder.MODULE)
    ap.add_argument("--sources", type=Path, default=Path("sources"))
    ap.add_argument("--allowlist", type=Path, default=builder.ALLOWLIST)
    ap.add_argument("--core", default=None)
    ap.add_argument("--out", type=Path, default=Path("reports"))
    ap.add_argument("--rules-file", type=Path, help="额外核对并实测 --rules-out 导出的 YAML 列表")
    args = ap.parse_args()
    problems = check(args.module)["problems"]
    if problems:
        ap.error(str(problems))
    text = args.module.read_text(encoding="utf-8")
    rules = [line for line in text.splitlines() if line.startswith("DOMAIN")]
    fragment = builder.profile_rules(rules)
    if args.rules_file and args.rules_file.read_bytes() != fragment.encode():
        ap.error("YAML 列表与模块的域名规则不一致")
    cases = http_cases(rules, args.sources, args.allowlist)

    binary = find_core(args.core)
    with tempfile.TemporaryDirectory(prefix="flclash-domain-") as tmp, \
            ThreadingHTTPServer((LOOPBACK, 0), Handler) as server:
        server.hits = []
        core = Core(binary, tmp)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            report = {
                "module": args.module.name,
                "module_sha256": builder.digest(text.encode()),
                "profile_rules_sha256": builder.digest(fragment.encode()),
                "core": core.hello["server"],
                "os": core.hello["platform"]["os"],
                "mitm_enabled": False,
                "origin": LOOPBACK,
                "ad_domains": BLOCKED,
                "normal_domains": ALLOWED,
                "scenarios": run(core, Path(tmp), server, text, rules, fragment, cases),
            }
        finally:
            core.close()
            server.shutdown()

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "functional_test.json").write_bytes(builder.json_bytes(report))
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
