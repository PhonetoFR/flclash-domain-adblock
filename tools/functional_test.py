#!/usr/bin/env python3
"""关闭 HTTPS 解密，用独立 FlClashCore 验证域名规则。所有目标均映射到本机。"""
from __future__ import annotations

import argparse
import json
import socket
import tempfile
import threading
import time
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
    "c.gdt.qq.com", "pgdt.gtimg.cn", "mobads.baidu.com", "hm.baidu.com",
    "api-access.pangolin-sdk-toutiao.com", "p3-ad-sign.byteimg.com", "open.e.kuaishou.com",
    "adreq.vivo.com.cn", "bdapi.ads.oppomobile.com", "adsfs.heytapimage.com",
    "adx-dre.op.hicloud.com", "adv.sec.miui.com", "ad.weibo.com", "ad.youku.com",
    "ad-api.cnblogs.com", "ad.tencentmusic.com", "mediation.unity3d.com",
    "ads.pubmatic.com", "bid.pubmatic.com", "cdn.liftoff.io", "ad.weplayer.cc",
    "events.hotjar.io", "vc.hotjar.io", "static.hotjar.com", "www.clarity.ms",
    "mc.yandex.ru", "an.yandex.ru", "bat.bing.com", "api.segment.io",
    "report.appmetrica.yandex.net", "static.googleadsserving.cn",
    "srtb.msn.cn", "sdk.beizi.biz", "adservice.sigmob.cn", "adx-bj.anythinktech.com",
    "qzs.gdtimg.com", "pglstatp-toutiao.com", "news.ssp.qq.com", "v3.gdt.qq.com",
    "ecmb.bdimg.com", "emdcadvertise.eastmoney.com", "ax.ifeng.com", "theta.sogoucdn.com",
    "api.permutive.app", "c.cnzz.com", "tags.growingio.com", "analytics.id5-tech.io", "ads.umeng.com",
    "sdk.e.qq.com", "sdkreport.e.qq.com", "p.l.qq.com", "beaconcdn.qq.com",
    "ads-img-al.xhscdn.com", "ads-img-bak.xhscdn.com", "wlog.kuaishou.com",
    "pcapp-data-collect.youku.com", "xdcs-collector.ximalaya.com", "mcs.zijieapi.com",
    "adx.ads.heytapmobi.com", "stsdk.vivo.com.cn", "event.tradplusad.com",
    "cdn.iads.unity3d.com", "o-sdk.mediation.unity3d.com", "analytics.adjust.com",
    "rec.mouseflow.com", "collect-v6.51.la", "pingback.giphy.com", "adclick.g.doubleclick.net",
    "us-ads.openx.net", "bidder.taboola.com", "ads.eu.criteo.com", "ssp-sync.criteo.com",
    "rtb.sg1.as.criteo.com", "gum.criteo.com",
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
    "api.live.bilibili.com", "line3-h5-mobile-api.biligame.com", "passport.bilibili.com",
    "live.bilibili.com", "s1.hdslb.com", "upos-sz-mirrorali.bilivideo.com", "b23.tv",
    "api.bilibili.tv", "main.biliimg.com", "i1.hdslb.com", "app.biliapi.com",
    "www.biligame.com", "grpc.biliapi.net.example", "githubusercontent.com",
    "adblock-tester.com", "www.googleadservices.com.hk", "connect.facebook.net",
    "www.googletagmanager.com", "accounts.google.cn", "fonts.googleapis.com",
    "i.ytimg.com", "i.ytimg.cn", "www.gstatic.com", "challenges.cloudflare.com",
    "cdn.jsdelivr.net", "captcha.su.baidu.com", "passport.baidu.com", "captcha.qq.com",
    "open.weixin.qq.com", "mp.weixin.qq.com", "file.wx.qq.com", "video.qq.com",
    "v.qq.com", "y.qq.com", "qpic.cn", "imgcache.qq.com", "qzonestyle.gtimg.cn",
    "www.weibo.com", "www.youku.com", "www.iqiyi.com", "www.douyin.com",
    "www.kuaishou.com", "www.zhihu.com", "www.taobao.com", "login.taobao.com",
    "www.jd.com", "pro.m.jd.com", "m.meituan.com", "cashier.alipay.com", "tenpay.com",
    "account.xiaomi.com", "id1.cloud.huawei.com", "push.hicloud.com", "push.apple.com",
    "fcm.googleapis.com", "mtalk.google.com", "im64.jpush.cn", "sis.jpush.io",
    "sdk.open.talk.getui.net", "msg.umengcloud.com", "push.umeng.com", "sec.umeng.com",
    "api3.siftscience.com", "b.stats.paypal.com", "api.addthis.com", "app.segment.com",
    "app.appsflyer.com", "redirect.appmetrica.yandex.com", "deeplink.mobileapptracking.com",
    "privacy.commander1.com", "cmp.inmobi.com", "cmp.osano.com",
    "notify.bugsnag.com", "browser.sentry-cdn.com", "admin.appnext.com",
    "www.pubmatic.com", "child.ads.pubmatic.com", "notgdt.qq.com", "gdt.qq.com.example",
    "img1.126.net", "img3.126.net", "www.growingio.com", "h.online-metrix.net",
    "optout.rtbhouse.com", "www.cnzz.com", "www.adkernel.com", "www.umeng.com",
    "www.ifeng.com", "finance.eastmoney.com", "img.alicdn.com", "www.ithome.com",
    "s1.bdstatic.com", "www.cnblogs.com", "passport.weibo.com", "docs.qq.com",
    "e.qq.com", "third.example.e.qq.com", "hq1.appsflyer.com", "apps.pubmatic.com", "criteo.com",
    "www.criteo.com", "marketing.criteo.com", "privacy.criteo.com", "privacy.as.criteo.com",
    "privacy.eu.criteo.com", "privacy.us.criteo.com", "adfox.yandex.ru", "privacy-policy.truste.com",
    "iabusprivacy.pmc.com", "beacon.riskified.com", "cp.pushwoosh.com", "ha-api.pushwoosh.com",
    "ads-privacy-api.prd.mz.internal.unity3d.com", "onelink.appsflyer.com", "support.mouseflow.com",
    "www.xiaohongshu.com", "sns-img-qc.xhscdn.com", "consent.adjust.com", "message.bilibili.com",
    "member.bilibili.com", "account.bilibili.com", "api.vc.bilibili.com", "i2.hdslb.com",
    "upos-sz-mirrorhw.bilivideo.com", "health.heytapmobi.com", "store.heytapmobi.com",
    "push.heytapmobi.com", "www.toutiao.com", "www.51.la", "optout.aboutads.info",
    "5471782.fls.doubleclick.net", "nineto5mac-d.openx.net", "cdn.taboola.com",
)
LOOPBACK = "127.0.0.1"
BODY = b"local-test-ok"
MIXED_CASE = "1rX.iO"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.hits.append(self.path)
        data = getattr(self.server, "provider", BODY) if self.path == "/domains.txt" else BODY
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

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
    exceptions = builder.parse_snapshot(data).exception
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


def verify_profile(core: Core, home: Path, profile: Path, fragment: str, rules: list[str],
                   server: ThreadingHTTPServer, cases: dict[str, int]) -> dict:
    data = profile.read_bytes()
    if data != (builder.PROFILE_HEADER + fragment).encode():
        raise ValueError("完整直连配置与模块或模板不一致")
    file = home / "config.yaml"
    file.write_bytes(data)
    params = {"profile": {"path": str(file)}}
    validation = core.call("config.validate", params)
    inspected = core.call("profile.inspect", params)
    if (validation["issues"] or inspected["rules"] != len(rules) or inspected["proxies"]
            or inspected["matchRules"] or core.call("config.apply", {})["warnings"]
            or core.call("config.general", {})["mode"] != "rule"):
        raise RuntimeError("完整直连配置校验失败")
    verify_routing_rules(core, rules, expect_match=False)
    # 只增加回环端口和主机映射，不能用测试宿主的 MATCH 掩盖独立配置的默认行为。
    with socket.socket() as sock:
        sock.bind((LOOPBACK, 0))
        proxy = sock.getsockname()[1]
    hosts = dict.fromkeys(cases.keys() | set(BLOCKED + ALLOWED), LOOPBACK)
    fixture = f"mixed-port: {proxy}\nallow-lan: false\nhosts: {json.dumps(hosts)}\n"
    file.write_bytes(fixture.encode() + data)
    if core.call("config.apply", {})["warnings"]:
        raise RuntimeError("独立配置回环测试加载失败")
    core.call("engine.start", {})
    verify_routing_rules(core, rules, expect_match=False)
    return {"sha256": builder.digest(data), "issues": validation["issues"],
            "inspected_rules": inspected["rules"], "proxies": inspected["proxies"],
            "match": inspected["matchRules"],
            "ad_domains": verify_group(proxy, server, BLOCKED, True),
            "normal_domains": verify_group(proxy, server, ALLOWED, False),
            "full_http_check": verify_http_cases(proxy, server, cases)}


def loaded_provider(core: Core, fmt: str, expected: int) -> dict:
    """引擎启动时首轮下载可能还没完成。仅允许暂时为空，错误的非零数量立即报错。"""
    deadline = time.monotonic() + 5
    while True:
        installed, = core.call("provider.list", {})["providers"]
        if (installed["name"] != "DomainAds" or installed["format"] != fmt
                or installed["behavior"] != "domain" or installed["count"] not in (0, expected)):
            raise RuntimeError(f"{fmt} 规则集加载结果不符：{installed}")
        if installed["count"] == expected:
            return installed
        if time.monotonic() >= deadline:
            raise TimeoutError(f"{fmt} 规则集未在 5 秒内完成本地加载：{installed}")
        time.sleep(0.02)


def compiled_cache(home: Path, payload: bytes) -> Path:
    """内核在发布规则后异步写入编译缓存。只读取本次输入对应的最终文件。"""
    pattern = builder.digest(payload) + "-*.mrs"
    deadline = time.monotonic() + 5
    while True:
        matches = list((home / "rule-set-cache").glob(pattern))
        if matches:
            cache, = matches
            return cache
        if time.monotonic() >= deadline:
            raise TimeoutError(f"找不到对应的内核缓存：{pattern}")
        time.sleep(0.02)


def verify_provider(core: Core, home: Path, server: ThreadingHTTPServer, path: Path,
                    rules: list[str], cases: dict[str, int]) -> dict:
    """先由内核通过本机 HTTP 下载文本，再直接读取内核生成的 MRS，分别实测。"""
    payload = path.read_bytes()
    if payload != builder.provider_text(rules).encode("ascii"):
        raise ValueError("远程规则集与模块不一致")
    server.provider = payload
    server.hits.clear()
    cached = home / "downloaded.txt"
    with socket.socket() as sock:
        sock.bind((LOOPBACK, 0))
        proxy = sock.getsockname()[1]
    mixed = (MIXED_CASE, "DoubLeClick.Net", "BAT.BING.COM", "V3.GdT.QQ.cOM")
    cfg = {
        "log-level": "warning", "mixed-port": proxy, "allow-lan": False, "mitm": {"enable": False},
        "hosts": dict.fromkeys(cases.keys() | set(BLOCKED + ALLOWED + mixed), LOOPBACK),
        "rules": ["RULE-SET,DomainAds,REJECT", "MATCH,DIRECT"],
    }
    result = {}
    for fmt in ("text", "mrs"):
        if fmt == "text":
            source = {"type": "http", "path": str(cached), "interval": 86400,
                      "url": f"http://{LOOPBACK}:{server.server_port}/domains.txt"}
        else:
            compiled = compiled_cache(home, payload)
            source = {"type": "file", "path": str(compiled)}
        cfg["rule-providers"] = {"DomainAds": {"behavior": "domain", "format": fmt, **source}}
        (home / "config.yaml").write_bytes(builder.json_bytes(cfg))
        if core.call("config.apply", {})["warnings"]:
            raise RuntimeError(f"{fmt} 规则集加载警告")
        core.call("engine.start", {})
        installed = loaded_provider(core, fmt, len(rules))
        if fmt == "text" and (server.hits != ["/domains.txt"] or cached.read_bytes() != payload):
            raise RuntimeError("HTTP 规则集下载内容或请求次数异常")
        used = Path(source["path"]).read_bytes()
        result[fmt] = {
            "sha256": builder.digest(used), "bytes": len(used), "domains": installed["count"],
            "vehicle": installed["vehicleType"],
            "ad_domains": verify_group(proxy, server, BLOCKED, True),
            "normal_domains": verify_group(proxy, server, ALLOWED, False),
            "mixed_case": verify_group(proxy, server, mixed, True),
            "full_http_check": verify_http_cases(proxy, server, cases),
        }
    return result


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
    ap.add_argument("--profile-file", type=Path, help="额外校验和加载完整直连配置")
    ap.add_argument("--provider-file", type=Path, help="实测文本规则集及内核编译的 MRS")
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
            home = Path(tmp)
            if args.profile_file:
                profile = verify_profile(core, home, args.profile_file, fragment, rules, server, cases)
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
                "scenarios": run(core, home, server, text, rules, fragment, cases),
            }
            if args.profile_file:
                report["direct_profile"] = profile
            if args.provider_file:
                report["provider"] = verify_provider(core, home, server, args.provider_file, rules, cases)
        finally:
            core.close()
            server.shutdown()

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "functional_test.json").write_bytes(builder.json_bytes(report))
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
