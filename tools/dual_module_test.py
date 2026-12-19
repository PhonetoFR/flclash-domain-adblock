#!/usr/bin/env python3
"""用独立内核、本地 B 站模块及固定脚本验证双模块。测试证书只存在于临时目录。"""
from __future__ import annotations

import argparse
import json
import socket
import subprocess
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

if __package__:
    from . import build_module as builder, functional_test as http
    from .core_check import Core, find_core, summarize_read, verify_routing_rules
else:
    import build_module as builder
    import functional_test as http
    from core_check import Core, find_core, summarize_read, verify_routing_rules


BILI = "FlClash-Bili-AdBlock.stoverride"
BILI_HASH = "64f667b07089dfa291a760d23f79c5cd2a14710463dcdef3b6dc49dddf3de372"
SCRIPT_HASH = "ea36933c22d3546b21b2512fab68ac79860703b2dcee0161194be40b4577709e"
SCRIPT_URL = ("https://raw.githubusercontent.com/PhonetoFR/flclash-mitm-adblock/"
              "9f8e1e1a9ad11f1b7571418bfb95db9699f8288a/scripts/bili-video-ads.js")
DECRYPTED = (
    "grpc.biliapi.net", "app.bilibili.com", "api.bilibili.com", "api.live.bilibili.com",
    "line3-h5-mobile-api.biligame.com",
)
PASSTHROUGH = ("www.bilibili.com", "raw.githubusercontent.com", "accounts.google.com")
AD_HOSTS = ("c.gdt.qq.com", "hm.baidu.com", "events.hotjar.io", "ads-img-al.xhscdn.com")


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind((http.LOOPBACK, 0))
        return sock.getsockname()[1]


def seed(home: Path, bili: Path, script: Path, domain: Path, *, name: str = builder.MODULE) -> None:
    """先校验独立仓库的文件，再按当前内核格式预置已经下载的脚本，不走公网。"""
    module, js = bili.read_bytes(), script.read_bytes()
    if builder.digest(module) != BILI_HASH or builder.digest(js) != SCRIPT_HASH:
        raise ValueError("B 站模块或脚本与已审核版本不同，需先复核主机、脚本及测试")
    mitm = home / "mitm"
    (mitm / "modules").mkdir(parents=True)
    (mitm / "modules" / BILI).write_bytes(module)
    (mitm / "modules" / name).write_bytes(domain.read_bytes())
    managed = mitm / "resources" / "managed"
    managed.mkdir(parents=True)
    file = SCRIPT_HASH + ".js"
    (managed / file).write_bytes(js)
    (mitm / "module-resources.json").write_bytes(builder.json_bytes({
        "version": 2, "urls": {SCRIPT_URL: {"file": file, "fetchedAt": int(time.time()), "size": len(js)}}
    }))


def config(port: int, order: tuple[str, ...], hosts, disabled: str | None = None) -> dict:
    return {
        "mode": "rule", "mixed-port": port, "allow-lan": False, "log-level": "warning",
        "hosts": dict.fromkeys(hosts, http.LOOPBACK), "rules": ["MATCH,DIRECT"],
        "mitm": {"enable": True, "h2": True, "modules": [
            {"name": name, "path": "modules/" + name, "enabled": name != disabled}
            for name in order
        ]},
    }


def apply(core: Core) -> None:
    result = core.call("config.apply", {})
    if result["warnings"]:
        raise RuntimeError(f"配置警告：{result['warnings']}")
    core.call("engine.start", {})


def check_active(core: Core, expected: set[str]) -> None:
    modules = core.call("mitm.moduleStatus", {})["modules"]
    if {m["name"] for m in modules if m["inForce"]} != expected:
        raise RuntimeError(f"生效的模块不符：{modules}")
    for module in modules:
        if not module["inForce"]:
            continue
        if not module["enabled"] or module["refusedRules"] or module.get("problem"):
            raise RuntimeError(f"模块异常：{module}")
        if module["name"] == BILI:
            resource, = module["resources"]
            if (resource["state"] != "ok" or resource["url"] != SCRIPT_URL
                    or resource["file"] != "managed/" + SCRIPT_HASH + ".js"):
                raise RuntimeError(f"B 站脚本未就绪：{resource}")
        elif module["resources"] or module["hostNetwork"]:
            raise RuntimeError(f"通用模块带有额外资源或网络设置：{module}")


def check_metadata(core: Core, home: Path, domain_name: str, rule_count: int) -> dict:
    result = {}
    for name in (domain_name, BILI):
        text = (home / "mitm" / "modules" / name).read_text(encoding="utf-8")
        parsed = core.call("mitm.readModule", {
            "text": text, "arguments": {}, "attachments": {}, "language": "zh-Hans",
        })
        summary = summarize_read(parsed)
        if summary["ignored"] or summary["issues"] or summary["off"]:
            raise RuntimeError(f"解析异常：{summary}")
        if name == BILI:
            hosts = [entry for row in parsed["views"]["hostname"] for entry in row["view"]["entries"]]
            if hosts != [{"host": h, "port": 443, "exclude": False} for h in DECRYPTED]:
                raise RuntimeError(f"B 站解密范围变化：{hosts}")
            if summary["rules"] or summary["views"].get("script") != 1:
                raise RuntimeError(f"B 站规则或脚本异常：{summary}")
        elif (summary["rules"] != rule_count or any(summary[k] for k in
              ("views", "resources", "declaredScripts", "ruleSets", "asksConsent", "network"))):
            raise RuntimeError(f"通用模块规则数量或功能异常：{summary}")
        result[name] = {"rules": summary["rules"], "views": summary["views"],
                        "ignored": summary["ignored"], "issues": summary["issues"]}
    return result


def local_origin_certificate(home: Path):
    names = ",".join("DNS:" + h for h in DECRYPTED + PASSTHROUGH + AD_HOSTS)
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-keyout", str(home / "origin.key"), "-out", str(home / "origin.pem"),
        "-subj", "/CN=local-fixture", "-addext", "subjectAltName=" + names,
    ], capture_output=True, check=True, timeout=30)


def https_checks(core: Core, home: Path, proxy: int, active: set[str], cfg: dict, *,
                 repetitions: int = 0, baseline: bool = False) -> dict:
    upstream = free_port()
    # 该配置仅在临时内核生效。所有上游请求强制转入测试进程的回环模拟站。
    cfg["proxies"] = [{"name": "Fixture", "type": "http", "server": http.LOOPBACK, "port": upstream}]
    cfg["rules"] = ["MATCH,Fixture"]
    cfg["mitm"]["skip-server-cert-verify"] = True  # 仅此本机模拟源站使用临时自签证书
    (home / "config.yaml").write_bytes(builder.json_bytes(cfg))
    apply(core)
    check_active(core, active)
    program = Path(__file__).with_name("bili_fixture.mjs")
    run = subprocess.run([
        "node", str(program), str(proxy), str(upstream), str(home),
        json.dumps({"decrypt": DECRYPTED if BILI in active else [], "pass": PASSTHROUGH,
                    "hosts": DECRYPTED, "ads": AD_HOSTS, "repetitions": repetitions,
                    "block": bool(active - {BILI}) and not baseline}),
    ], capture_output=True, text=True, timeout=40 + repetitions // 3)
    if run.returncode:
        raise RuntimeError(f"HTTPS 测试失败：{run.stderr[:2000]}")
    return json.loads(run.stdout)


def run(binary: str, bili: Path, script: Path, domain: Path) -> dict:
    text = domain.read_text(encoding="utf-8")
    name = domain.name
    if name == BILI:
        raise ValueError("通用模块与 B 站模块不能同名")
    if domain.suffix.lower() in {".yaml", ".yml"}:
        # YAML 走真实模块入口，期望的路由表独立取自同版 sgmodule。
        reference = (Path("modules") / builder.MODULE).read_text(encoding="utf-8")
    else:
        reference = text
    rules = [r for r in reference.splitlines() if r.startswith("DOMAIN")]
    if not rules:
        raise ValueError("通用模块没有域名规则")
    cases = http.http_cases(rules, Path("sources"), builder.ALLOWLIST)
    hosts = set(http.BLOCKED + http.ALLOWED + DECRYPTED + PASSTHROUGH + AD_HOSTS)
    with tempfile.TemporaryDirectory(prefix="flclash-pair-") as tmp, \
            ThreadingHTTPServer((http.LOOPBACK, 0), http.Handler) as server:
        home = Path(tmp)
        seed(home, bili, script, domain, name=name)
        local_origin_certificate(home)
        server.hits = []
        threading.Thread(target=server.serve_forever, daemon=True).start()
        core = Core(binary, tmp)
        try:
            pem = core.call("mitm.generateCertificate", {})["certificate"]["pem"]
            (home / "proxy.pem").write_text(pem, encoding="ascii")
            result = {"core": core.hello["server"], "domain_sha256": builder.digest(text.encode()),
                      "bili_sha256": BILI_HASH, "script_sha256": SCRIPT_HASH, "script_url": SCRIPT_URL,
                      "mitm_enabled": True, "read": check_metadata(core, home, name, len(rules)), "scenarios": {}}
            order = (name, BILI)
            proxy = free_port()
            for label, names, disabled in [
                ("domain_first", order, None), ("bili_first", order[::-1], None),
                ("domain_disabled", order, name), ("bili_disabled", order, BILI),
            ]:
                active = set(names) - {disabled}
                full = label == "domain_first"
                cfg = config(proxy, names, hosts | cases.keys() if full else hosts, disabled)
                (home / "config.yaml").write_bytes(builder.json_bytes(cfg))
                apply(core)
                check_active(core, active)
                block = name in active
                verify_routing_rules(core, rules if block else [])
                report = {
                    "active": sorted(active),
                    "ads": http.verify_group(proxy, server, http.BLOCKED, block),
                    "allowed": http.verify_group(proxy, server, http.ALLOWED, False),
                }
                if full:
                    report["full_http_check"] = http.verify_http_cases(proxy, server, cases)
                report["https"] = https_checks(core, home, proxy, active, cfg)
                result["scenarios"][label] = report
            return result
        finally:
            core.close()
            server.shutdown()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--core")
    ap.add_argument("--bili", type=Path, required=True)
    ap.add_argument("--script", type=Path, required=True)
    ap.add_argument("--module", type=Path, default=Path("modules") / builder.MODULE)
    ap.add_argument("--out", type=Path, default=Path("reports/dual_module_test.json"))
    args = ap.parse_args()
    report = run(find_core(args.core), args.bili, args.script, args.module)
    args.out.write_bytes(builder.json_bytes(report))
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
