#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""离线生成 FlClash 通用域名规则。输入、更新和例外策略见 sources/SOURCES.md。"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import re
from collections import Counter
from pathlib import Path
from typing import NamedTuple

MODULE = "FlClash-Domain-AdBlock.sgmodule"
SOURCE_FILES = ("adguard_dns_filter_1.txt", "pgl_yoyo_hosts.txt", "adaway_hosts.txt",
                "anti-ad.conf", "adguard_mobile_11.txt", "adguard_chinese_224.txt")
ALLOWLIST = Path(__file__).resolve().parents[1] / "sources" / "allowlist.list"

AG_DOMAIN_RULE = re.compile(r"\|\|([A-Za-z0-9._-]+)\^")
AG_EXCEPTION = re.compile(r"@@\|{1,2}([A-Za-z0-9.*-]+)\^\|?(?:\$\S+)?")
HOSTNAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]")

# 公共后缀/共享基础设施：若交集里出现这些「后缀本身」，直接丢弃（避免误伤整片主机）
PROTECTED_SUFFIXES = {
    "com", "net", "org", "io", "cn", "com.cn", "net.cn", "org.cn", "gov.cn", "co.uk",
    "co.jp", "com.hk", "com.tw", "github.io", "gitlab.io", "blogspot.com", "wordpress.com",
    "s3.amazonaws.com", "amazonaws.com", "cloudfront.net", "appspot.com", "herokuapp.com",
    "vercel.app", "netlify.app", "pages.dev", "workers.dev", "azureedge.net", "azurewebsites.net",
    "akamaized.net", "akamaihd.net", "akamaitechnologies.com", "fastly.net", "fastlylb.net",
    "cdn77.org", "jsdelivr.net", "unpkg.com", "googleusercontent.com", "gstatic.com",
    "googlevideo.com", "ytimg.com", "fbcdn.net", "twimg.com", "licdn.com", "cdninstagram.com",
    "windows.net", "microsoft.com", "apple.com", "icloud.com", "mzstatic.com", "google.com",
    "googleapis.com", "gvt1.com", "gvt2.com", "baidu.com", "qq.com", "weixin.qq.com",
    "taobao.com", "tmall.com", "alipay.com", "aliyun.com", "alicdn.com", "jd.com",
    "xiaomi.com", "huawei.com", "weibo.com", "zhihu.com", "bilibili.com", "douyin.com",
    "kuaishou.com", "163.com", "126.net", "sina.com.cn", "sohu.com", "github.com",
    "gitlab.com", "docker.io", "npmjs.com", "pypi.org", "ubuntu.com", "debian.org",
    "mozilla.org", "firefox.com", "steamcommunity.com", "steampowered.com", "epicgames.com",
    "playstation.net", "nintendo.net", "xboxlive.com", "netflix.com", "spotify.com",
    "telegram.org", "whatsapp.net", "line.me", "naver.com", "yandex.ru", "vk.com",
    "mail.ru", "dropbox.com", "zoom.us", "slack.com", "discord.com", "reddit.com",
    "linkedin.com", "pinterest.com", "snapchat.com", "twitch.tv", "vimeo.com",
    "dailymotion.com", "samsung.com", "sony.com", "nvidia.com", "intel.com", "amd.com",
    "oracle.com", "adobe.com", "autodesk.com", "vmware.com", "redhat.com", "suse.com",
    "canonical.com", "android.com", "chrome.com", "youtube.com", "bing.com", "live.com",
    "amazon.com", "facebook.com", "githubusercontent.com", "cloudflare.com", "aliyuncs.com",
    "biliapi.com", "biliapi.net", "bilivideo.com", "bilivideo.cn", "hdslb.com", "b23.tv",
    "co.in", "co.kr", "com.au", "com.br", "com.sg", "co.nz", "edu.cn", "ac.cn",
    "biligame.com", "biliimg.com", "bcebos.com", "gtimg.com", "myqcloud.com",
    "byteimg.com", "zijieapi.com", "snssdk.com", "yximgs.com", "dbankcdn.com", "hicloud.com",
    "miui.com", "oppo.com", "oppomobile.com", "vivo.com.cn", "heytapmobi.com",
    "qiyi.com", "iqiyi.com", "youku.com", "tencent.com", "tencentmusic.com", "weixin.com",
    "cloudflare.net", "jsdelivr.com", "edgekey.net", "cloudfront.com", "azure.com",
}

# 只在构建时筛选双重收录的专用主机。首标签相等才选入，输出仍是完整主机名。
ENDPOINT_LABELS = frozenset("""
    ad ads ad-api ads-api ad-server adserver adtech adclick adimg ad-cdn adx admob adnetwork
    adservices adserving admanager ad-sdk ads-sdk adsdk ssp rtb dsp adpush adtrack adview
    adlog adstats adexchange adcdn mobads adservice adslot splash-ad ads-config ads-delivery
    ads-server ad-splash ad-splash-tracking pixel beacon webanalytics
""".split())

# 中文列表中的共享资源、通用服务以及可能是注册域名的条目不自动采纳。
SHARED_LABEL = re.compile(
    r"(?:www|m|api|app|auth|login|sso|account|passport|captcha|verify|pay|wallet|user|push|"
    r"img|image|images|js|jquery|css|static|cdn|cdnjs|code|video|live|music|media|vip|download|"
    r"store|shop|go|share|market|email|mail|vupload|upload|file|files|apple|docs|blog|help|"
    r"manage|admin|news|support|privacy|optout|consent|apps|dashboard|portal)\d*"
)
RESERVED_HOST_LABELS = frozenset("""
    www app apps admin dashboard portal docs manage management support login auth account
    accounts payment pay captcha secure sso push help privacy optout opt-out consent preferences
""".split())
MULTI_LABEL_SUFFIXES = {
    "com.cn", "cn.com", "org.cn", "net.cn", "gov.cn", "com.tw", "com.hk", "co.jp", "co.uk",
}
HOSTING_ZONES = {
    "cloudfront.net", "github.io", "myqcloud.com", "aliyuncs.com", "bcebos.com",
    "clouddn.com", "b-cdn.net", "amazonaws.com", "appspot.com", "workers.dev",
}


class Evidence(NamedTuple):
    adguard_dns: set[str]
    pgl: set[str]
    adaway: set[str]
    exception: set[str]
    anti_ad: set[str]
    adguard_mobile: set[str]
    adguard_chinese: set[str]

    @property
    def hosts(self):
        return self.pgl | self.adaway


def normalize_host(value: str) -> str | None:
    """只接受 ASCII DNS 主机名；拒绝 IP、单标签、空标签和超长域名。"""
    host = value.removesuffix(".").lower()
    if value.isascii() and len(host) <= 253 and HOSTNAME.fullmatch(host):
        if not host.endswith((".localhost", ".local", ".lan", ".arpa")):
            return host
    return None


def parse_adguard_dns(text: str):
    """只从完整的 ||domain^ 生成候选。例外仅用于缩小覆盖范围。"""
    domains: set[str] = set()
    exceptions: set[str] = set()
    skipped: Counter[str] = Counter()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("!"):
            continue
        if line.startswith("#"):
            skipped["comment"] += 1
            continue
        if line.startswith("@@"):
            m = AG_EXCEPTION.fullmatch(line)
            if m:
                # 通配例外保守地保护其固定后缀；不向模块输出通配或强制直连。
                value = m.group(1)
                if "*" in value:
                    value = value.rsplit("*", 1)[1].partition(".")[2]
                host = normalize_host(value)
                if host:
                    exceptions.add(host)
                    continue
            skipped["unsupported-exception"] += 1
            continue
        if not line.startswith("||"):
            skipped["not-domain-rule"] += 1
            continue
        base, sep, options = line.partition("$")
        m = AG_DOMAIN_RULE.fullmatch(base)
        if not m:
            if "^" not in line:
                skipped["path-or-regex"] += 1
            else:
                skipped["wildcard-or-unsupported"] += 1
            continue
        domain = normalize_host(m.group(1))
        if not domain:
            skipped["invalid-hostname"] += 1
            continue
        if sep:
            if options == "badfilter":
                exceptions.add(domain)
            skipped["has-modifier"] += 1
            continue
        domains.add(domain)
    return domains, exceptions, skipped


def parse_hosts(text: str):
    """hosts 格式 -> (域名集合, 跳过计数)。"""
    domains: set[str] = set()
    skipped: Counter[str] = Counter()
    for raw in text.splitlines():
        line = raw.partition("#")[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2 or parts[0] not in ("0.0.0.0", "127.0.0.1", "::", "::1"):
            skipped["not-hosts-line"] += 1
            continue
        for value in parts[1:]:
            domain = normalize_host(value)
            if domain:
                domains.add(domain)
            elif value.lower() in ("localhost", "0.0.0.0", "broadcasthost", "local", "ip6-localhost"):
                skipped["local"] += 1
            else:
                skipped["invalid-hostname"] += 1
    return domains, skipped


def parse_anti_ad(text: str) -> set[str]:
    """仅接受 anti-AD 的 address=/主机名/ 空地址记录，不采用重定向或通配。"""
    domains = set()
    for line in text.splitlines():
        parts = line.strip().split("/")
        if len(parts) == 3 and parts[0] == "address=" and not parts[2]:
            host = normalize_host(parts[1])
            if host:
                domains.add(host)
    return domains


def read_reviewed(sources: Path) -> dict[str, set[str]]:
    result = {"suffix": set(), "exact": set(), "hosts": set()}
    path = sources / "reviewed.list"
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        parts = line.partition("#")[0].split()
        if not parts:
            continue
        if (len(parts) != 2 or parts[0] not in result or normalize_host(parts[1]) != parts[1]
                or any(parts[1] in values for values in result.values())):
            raise ValueError(f"{path}:{n} 非法或重复的扩展条目：{line}")
        result[parts[0]].add(parts[1])
    return result


def parents(domain: str):
    """只沿标签边界向上查找，不让 notexample.com 命中 example.com。"""
    labels = domain.split(".")
    for i in range(1, len(labels) - 1):
        yield ".".join(labels[i:])


def covered_by_shorter(domain: str, all_domains: set[str]) -> str | None:
    return next((p for p in parents(domain) if p in all_domains), None)


def dedicated_endpoints(e: Evidence) -> set[str]:
    return {d for d in e.adguard_dns & (e.anti_ad | e.adguard_mobile)
            if d.count(".") >= 2 and d.partition(".")[0] in ENDPOINT_LABELS}


def regional_endpoints(e: Evidence) -> set[str]:
    result = set()
    for d in e.adguard_dns & e.anti_ad & e.adguard_chinese:
        label, _, parent = d.partition(".")
        if "." not in parent or parent in MULTI_LABEL_SUFFIXES or SHARED_LABEL.fullmatch(label):
            continue
        if not covered_by_shorter(d, HOSTING_ZONES):
            result.add(d)
    return result


def extensions(e: Evidence, reviewed: dict[str, set[str]]) -> tuple[set[str], set[str]]:
    """人工条目仍需上游证据。额外后缀仅来自 DNS 和 anti-AD 共同收录的专用域名。"""
    ag, hosts = e.adguard_dns, e.hosts
    suffixes = reviewed["suffix"] & ag & e.anti_ad
    eligible_parents = ag - PROTECTED_SUFFIXES
    parents_ok = reviewed["hosts"] & eligible_parents
    exact = {d for d in hosts if covered_by_shorter(d, parents_ok)
             and d.partition(".")[0] not in RESERVED_HOST_LABELS}
    anti_parents = e.anti_ad - PROTECTED_SUFFIXES
    for d in reviewed["exact"]:
        dns = d in ag or covered_by_shorter(d, eligible_parents)
        anti = d in e.anti_ad or covered_by_shorter(d, anti_parents)
        if (dns and (anti or d in hosts or d in e.adguard_mobile)) or (d in hosts and d in e.anti_ad):
            exact.add(d)
    missing = ((reviewed["hosts"] - parents_ok) | (reviewed["suffix"] - suffixes)
               | (reviewed["exact"] - exact))
    if missing:
        raise ValueError("扩展条目缺少上游依据，请复核 reviewed.list：" + ", ".join(sorted(missing)))
    # 自动补充不能绕过 hosts 的证据要求，也不能将精确审核扩展到任意子域。
    limited = reviewed["hosts"] | reviewed["exact"]
    automatic = dedicated_endpoints(e) | regional_endpoints(e)
    exact.update(d for d in automatic if d not in limited and not covered_by_shorter(d, limited))
    return suffixes, exact


HEADER = """#!name=FlClash 通用广告拦截（仅域名）
#!desc=轻量版 V2 · __COUNT__ 条广告和追踪规则。可与哔哩哔哩模块同开，不添加解密主机、证书或脚本。v0.9.6 关闭解密时请用普通配置。
#!author=generated by tools/build_module.py
#!category=广告拦截

# 来源：AdGuard DNS / Mobile / Chinese、Peter Lowe、AdAway、anti-AD。选择条件见 sources/SOURCES.md。
# DOMAIN-SUFFIX 匹配本域及子域；有子域例外时收窄为 DOMAIN 精确匹配。
# 例外维护：sources/allowlist.list。未命中的请求继续按原配置分流。
# YAML 列表：rules/FlClash-Domain-AdBlock.yaml（用法见 README）。

[Rule]
"""

PROFILE_HEADER = """# FlClash 通用域名广告拦截（轻量版 V2）
# 作为独立配置：无代理节点，规则模式下未命中时直连。作为模块：未命中时沿用原分流。
rules:
"""

# 只用于识别旧版生成文件，升级时仍拒绝覆盖用户自定义配置。
LEGACY_PROFILE_HEADER = """# FlClash 通用域名广告拦截（直连版，无代理节点）
mode: rule
proxies: []
mitm:
  enable: false
rules:
"""
LEGACY_PROFILE_FOOTER = "  - MATCH,DIRECT\n"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def json_bytes(data: dict) -> bytes:
    return (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode()


def make_snapshot(sources: Path) -> tuple[dict, bytes]:
    """保留基础交集、扩展条目及其必要证据和上游例外。"""
    raw = {name: (sources / name).read_bytes() for name in SOURCE_FILES}
    ag_text, pgl_text, adw_text, anti_text, mobile_text, chinese_text = (
        data.decode("utf-8-sig") for data in raw.values()
    )
    ag, exceptions, ag_skipped = parse_adguard_dns(ag_text)
    pgl, pgl_skipped = parse_hosts(pgl_text)
    adw, adw_skipped = parse_hosts(adw_text)
    anti = parse_anti_ad(anti_text)
    def plain_entries(text: str) -> set[str]:
        domains, excluded, _ = parse_adguard_dns(text)
        return {d for d in domains - excluded if not covered_by_shorter(d, excluded)}

    mobile = plain_entries(mobile_text)
    chinese = plain_entries(chinese_text)
    evidence = Evidence(ag, pgl, adw, exceptions, anti, mobile, chinese)
    consensus = ag & (pgl | adw)
    if not consensus or not pgl or not adw or not anti & ag or not mobile & ag or not chinese & ag:
        raise ValueError("过滤器为空、格式不符或没有必要的交集，拒绝更新")

    reviewed = read_reviewed(sources)
    suffixes, exact = extensions(evidence, reviewed)
    roots = consensus | suffixes
    relevant = roots | exact | exceptions | reviewed["hosts"] | {
        d for d in pgl | adw if covered_by_shorter(d, roots)
    }
    # 基础交集也可能只被 anti-AD 的父域覆盖，清单应保留该证据。
    relevant |= {p for d in relevant for p in parents(d) if p in ag or p in anti}
    rows = [",".join(("domain", *Evidence._fields)) + "\n"]
    for d in sorted(relevant):
        rows.append(d + "," + ",".join(str(int(d in field)) for field in evidence) + "\n")
    data = "".join(rows).encode("ascii")
    lock = {
        "source_sha256": {name: digest(content) for name, content in raw.items()},
        "reviewed_sha256": digest((sources / "reviewed.list").read_bytes()),
        "snapshot_sha256": digest(data),
        "adguard_dns_domains": len(ag),
        "pgl_domains": len(pgl),
        "adaway_domains": len(adw),
        "anti_ad_domains": len(anti),
        "adguard_mobile_domains": len(mobile),
        "adguard_chinese_domains": len(chinese),
        "consensus_raw": len(consensus),
        "exception_domains": len(exceptions),
        "skipped": {
            "adguard_dns": dict(ag_skipped),
            "pgl": dict(pgl_skipped),
            "adaway": dict(adw_skipped),
        },
    }
    return lock, data


def read_snapshot(sources: Path) -> tuple[dict, bytes]:
    root = sources / "snapshot"
    lock = json.loads((root / "lock.json").read_text(encoding="utf-8"))
    data = (root / "domains.csv").read_bytes()
    if digest(data) != lock["snapshot_sha256"]:
        raise ValueError("domains.csv 与 lock.json 的 SHA-256 不符")
    if digest((sources / "reviewed.list").read_bytes()) != lock["reviewed_sha256"]:
        raise ValueError("reviewed.list 与 lock.json 不符，请先复核上游并刷新快照")
    return lock, data


def parse_snapshot(data: bytes) -> Evidence:
    evidence = Evidence(*(set() for _ in Evidence._fields))
    rows = csv.DictReader(io.StringIO(data.decode("ascii")))
    if rows.fieldnames != ["domain", *Evidence._fields]:
        raise ValueError("快照列名或顺序不符")
    previous = ""
    for row in rows:
        host = row["domain"]
        if None in row or not host or normalize_host(host) != host or host <= previous:
            raise ValueError(f"快照第 {rows.line_num} 行格式、域名或排序无效：{host}")
        previous = host
        for key, target in zip(Evidence._fields, evidence):
            if row[key] == "1":
                target.add(host)
            elif row[key] != "0":
                raise ValueError(f"快照第 {rows.line_num} 行的 {key} 必须为 0 或 1")
    return evidence


def read_allowlist(path: Path) -> set[str]:
    result = set()
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        entry = line.partition("#")[0].strip()
        if entry:
            domain = normalize_host(entry)
            if not domain:
                raise ValueError(f"{path}:{n} 非法放行域名：{entry}")
            result.add(domain)
    return result


def select_rules(ag: set[str], hosts: set[str], exceptions: set[str], *,
                 extra_suffixes: set[str] | None = None, extra_exact: set[str] | None = None,
                 reviewed: dict[str, set[str]] | None = None):
    """例外优先；额外精确主机永远不会自行升级为后缀。"""
    dropped = Counter()
    kept = set()
    host_roots = reviewed["hosts"] if reviewed else set()
    limited = host_roots | (reviewed["exact"] if reviewed else set())
    candidates = (ag & hosts) | (extra_suffixes or set())
    for d in candidates:
        if d in PROTECTED_SUFFIXES:
            dropped["protected-suffix"] += 1
        elif d in exceptions or covered_by_shorter(d, exceptions):
            dropped["exception"] += 1
        elif d in limited or covered_by_shorter(d, limited):
            # 即使新上游将其加入基础交集，也仍以人工核准的精确范围为限。
            dropped["restricted-to-reviewed-scope"] += 1
        else:
            kept.add(d)

    narrowed = kept & {p for d in exceptions | PROTECTED_SUFFIXES | limited for p in parents(d)}
    suffixes = kept - narrowed
    rules = {}
    exact = (extra_exact or set()) | {d for d in hosts if covered_by_shorter(d, narrowed)
                                     and not covered_by_shorter(d, host_roots)}
    for d in sorted(kept | exact):
        if d in host_roots or d in PROTECTED_SUFFIXES or d in exceptions or covered_by_shorter(d, exceptions):
            if d not in candidates:
                dropped["protected-exact"] += 1
            continue
        if covered_by_shorter(d, suffixes):
            dropped["covered-by-shorter-entry"] += 1
            continue
        kind = "DOMAIN-SUFFIX" if d in suffixes else "DOMAIN"
        rules[d] = f"{kind},{d},REJECT"
    return rules, sorted(narrowed), dict(sorted(dropped.items()))


def profile_rules(rules) -> str:
    """可直接放在 FlClash 普通 YAML 配置 rules: 下的列表项。"""
    return "".join(f"  - {rule}\n" for rule in rules)


def provider_text(rules) -> str:
    """domain 类型的文本规则集：保留 DOMAIN 与 DOMAIN-SUFFIX 的边界。"""
    lines = []
    for rule in rules:
        kind, host, policy = rule.split(",")
        if kind not in ("DOMAIN", "DOMAIN-SUFFIX") or policy != "REJECT" or normalize_host(host) != host:
            raise ValueError(f"不能导出为域名规则集：{rule}")
        lines.append(("+." if kind == "DOMAIN-SUFFIX" else "") + host + "\n")
    return "".join(lines)


def build(
    sources: Path, out_dir: Path, reports: Path, *,
    refresh_snapshot: bool = False, verify_sources: bool = False,
    rules_out: Path | None = None, profile_out: Path | None = None, provider_out: Path | None = None,
    allowlist: Path = ALLOWLIST,
) -> dict:
    snapshot = sources / "snapshot"
    if refresh_snapshot:
        lock, data = make_snapshot(sources)
    else:
        lock, data = read_snapshot(sources)
        if verify_sources and make_snapshot(sources) != (lock, data):
            raise ValueError("原始过滤器或解析结果与已锁定的快照不同，拒绝覆盖产物")

    evidence = parse_snapshot(data)
    ag, pgl, adw, exceptions, anti, mobile, chinese = evidence
    if len(ag & evidence.hosts) != lock["consensus_raw"] or len(exceptions) != lock["exception_domains"]:
        raise ValueError("快照与锁定的交集或例外数量不符")
    allowed = read_allowlist(allowlist)
    reviewed = read_reviewed(sources)
    extra_suffixes, extra_exact = extensions(evidence, reviewed)
    rules, narrowed, dropped = select_rules(ag, evidence.hosts, exceptions | allowed,
                                           extra_suffixes=extra_suffixes, extra_exact=extra_exact,
                                           reviewed=reviewed)
    if not rules:
        raise ValueError("没有可输出的域名规则，拒绝覆盖产物")
    paths = [p.resolve() for p in (rules_out, profile_out, provider_out) if p is not None]
    if len(paths) != len(set(paths)):
        raise ValueError("列表、规则集和完整配置不能导出到同一个文件")
    exports = []
    for path, header in ((rules_out, ""), (profile_out, PROFILE_HEADER)):
        if path is None:
            continue
        if path.exists():
            previous = path.read_text(encoding="utf-8")
            if header and previous.startswith(LEGACY_PROFILE_HEADER) and previous.endswith(LEGACY_PROFILE_FOOTER):
                previous = previous.removeprefix(LEGACY_PROFILE_HEADER).removesuffix(LEGACY_PROFILE_FOOTER)
            elif previous.startswith(header):
                previous = previous.removeprefix(header)
            else:
                raise ValueError(f"拒绝覆盖已有配置或其他文件：{path}")
            if any(not re.fullmatch(r"  - DOMAIN(?:-SUFFIX)?,[a-z0-9.-]+,REJECT", line)
                   for line in previous.splitlines()):
                raise ValueError(f"拒绝覆盖已有配置或其他文件：{path}")
        exports.append((path, (header + profile_rules(rules.values())).encode()))
    text = HEADER.replace("__COUNT__", str(len(rules))) + "\n".join(rules.values()) + "\n"
    module = text.encode("utf-8")
    if len(rules) > 5000 or len(module) > 180 * 1024:
        raise ValueError("超出轻量版预算（5,000 条 / 180 KiB），请先复核来源和性能")
    provider = provider_text(rules.values()).encode("ascii")
    if provider_out is not None:
        if provider_out.exists():
            for line in provider_out.read_text(encoding="utf-8").splitlines():
                domain = line.removeprefix("+.")
                if not domain or normalize_host(domain) != domain:
                    raise ValueError(f"拒绝覆盖其他格式的文件：{provider_out}")
        exports.append((provider_out, provider))
    manifest = io.StringIO()
    writer = csv.writer(manifest, lineterminator="\n")
    writer.writerow(["domain", "rule", "in_adguard_dns", "in_pgl", "in_adaway", "adguard_rule",
                     "anti_ad_rule", "in_adguard_mobile", "in_adguard_chinese"])
    for d, rule in rules.items():
        # 收窄后的精确子域可由上游的父域规则覆盖，清单记录实际匹配的原规则。
        source = d if d in ag else covered_by_shorter(d, ag)
        anti_source = d if d in anti else covered_by_shorter(d, anti)
        if not source and not (rule.startswith("DOMAIN,") and d in anti and (d in pgl or d in adw)):
            raise ValueError(f"找不到足够的上游依据：{d}")
        writer.writerow([d, rule, bool(source), d in pgl, d in adw, f"||{source}^" if source else "",
                         f"address=/{anti_source}/" if anti_source else "", d in mobile, d in chinese])

    stats = {
        **lock,
        "allowlist_domains_sha256": digest("\n".join(sorted(allowed)).encode()),
        "dropped": dropped,
        "extra_suffix_candidates": len(extra_suffixes),
        "extra_exact_candidates": len(extra_exact),
        "regional_exact_candidates": len(regional_endpoints(evidence)),
        "omitted_candidates": sorted(((ag & evidence.hosts) | extra_suffixes) - rules.keys()),
        "narrowed_suffixes": narrowed,
        "rule_kinds": dict(Counter(rule.split(",")[0] for rule in rules.values())),
        "final_rules": len(rules),
        "module_file": MODULE,
        "module_sha256": digest(module),
        "module_bytes": len(module),
        "provider_sha256": digest(provider),
        "provider_bytes": len(provider),
        "module_lines": len(text.splitlines()),
    }
    if refresh_snapshot:
        snapshot.mkdir(parents=True, exist_ok=True)
        (snapshot / "domains.csv").write_bytes(data)
        (snapshot / "lock.json").write_bytes(json_bytes(lock))
    out_dir.mkdir(parents=True, exist_ok=True)
    reports.mkdir(parents=True, exist_ok=True)
    (out_dir / MODULE).write_bytes(module)
    (reports / "rules_manifest.csv").write_bytes(manifest.getvalue().encode())
    (reports / "build_report.json").write_bytes(json_bytes(stats))
    for path, content in exports:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    return stats


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sources", type=Path, default=Path("sources"))
    ap.add_argument("--out", type=Path, default=Path("modules"))
    ap.add_argument("--reports", type=Path, default=Path("reports"))
    ap.add_argument("--allowlist", type=Path, default=ALLOWLIST)
    ap.add_argument("--rules-out", type=Path, help="额外导出普通配置的 YAML 规则列表，不含 rules: 键")
    ap.add_argument("--profile-out", type=Path, help="额外导出仅含 rules 的 YAML，兼容配置和模块入口")
    ap.add_argument("--provider-out", type=Path, help="额外导出 behavior: domain 的文本规则集")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--verify-sources", action="store_true", help="用本地原文复核快照和 SHA-256")
    mode.add_argument("--refresh-snapshot", action="store_true", help="显式从本地原文更新快照")
    args = ap.parse_args()
    try:
        stats = build(
            args.sources, args.out, args.reports, refresh_snapshot=args.refresh_snapshot,
            verify_sources=args.verify_sources, rules_out=args.rules_out,
            profile_out=args.profile_out, provider_out=args.provider_out, allowlist=args.allowlist,
        )
    except (OSError, ValueError, KeyError) as exc:
        ap.error(str(exc))
    print(json.dumps(stats, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
