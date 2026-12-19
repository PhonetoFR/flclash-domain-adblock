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

MODULE = "FlClash-Domain-AdBlock.sgmodule"
SOURCE_FILES = ("adguard_dns_filter_1.txt", "pgl_yoyo_hosts.txt", "adaway_hosts.txt")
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
}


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


def parents(domain: str):
    """只沿标签边界向上查找，不让 notexample.com 命中 example.com。"""
    labels = domain.split(".")
    for i in range(1, len(labels) - 1):
        yield ".".join(labels[i:])


def covered_by_shorter(domain: str, all_domains: set[str]) -> str | None:
    return next((p for p in parents(domain) if p in all_domains), None)


HEADER = """#!name=FlClash 通用广告拦截（仅域名）
#!desc=__COUNT__ 条广告和追踪域名规则。无需 HTTPS 解密或证书。FlClash v0.9.6 关闭解密时请把规则加入普通配置的 rules。
#!author=generated by tools/build_module.py
#!category=广告拦截

# 来源：AdGuard DNS filter ∩ (Peter Lowe ∪ AdAway)，快照见 sources/SOURCES.md。
# DOMAIN-SUFFIX 匹配本域及子域；有子域例外时收窄为 DOMAIN 精确匹配。
# 例外维护：sources/allowlist.list。未命中的请求继续按原配置分流。
# YAML 列表：rules/FlClash-Domain-AdBlock.yaml（用法见 README）。

[Rule]
"""

PROFILE_HEADER = """# FlClash 通用域名广告拦截（直连版，无代理节点）
mode: rule
proxies: []
mitm:
  enable: false
rules:
"""
PROFILE_FOOTER = "  - MATCH,DIRECT\n"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def json_bytes(data: dict) -> bytes:
    return (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode()


def make_snapshot(sources: Path) -> tuple[dict, bytes]:
    """只保留交集、交集下有 hosts 证据的子域，以及用于缩小范围的例外。"""
    raw = {name: (sources / name).read_bytes() for name in SOURCE_FILES}
    ag_text, pgl_text, adw_text = (data.decode("utf-8-sig") for data in raw.values())
    ag, exceptions, ag_skipped = parse_adguard_dns(ag_text)
    pgl, pgl_skipped = parse_hosts(pgl_text)
    adw, adw_skipped = parse_hosts(adw_text)
    consensus = ag & (pgl | adw)
    if not consensus or not pgl or not adw:
        raise ValueError("过滤器为空、格式不符或没有交集，拒绝更新")

    relevant = consensus | exceptions | {
        d for d in pgl | adw if covered_by_shorter(d, consensus)
    }
    rows = ["domain,adguard_dns,pgl,adaway,exception\n"]
    for d in sorted(relevant):
        rows.append(f"{d},{int(d in ag)},{int(d in pgl)},{int(d in adw)},{int(d in exceptions)}\n")
    data = "".join(rows).encode("ascii")
    lock = {
        "source_sha256": {name: digest(content) for name, content in raw.items()},
        "snapshot_sha256": digest(data),
        "adguard_dns_domains": len(ag),
        "pgl_domains": len(pgl),
        "adaway_domains": len(adw),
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
    return lock, data


def parse_snapshot(data: bytes):
    ag, pgl, adw, exceptions = set(), set(), set(), set()
    rows = csv.DictReader(io.StringIO(data.decode("ascii")))
    for row in rows:
        host = row["domain"]
        if normalize_host(host) != host:
            raise ValueError(f"快照中存在非法域名：{host}")
        for key, target in (("adguard_dns", ag), ("pgl", pgl), ("adaway", adw), ("exception", exceptions)):
            if row[key] == "1":
                target.add(host)
            elif row[key] != "0":
                raise ValueError(f"快照第 {rows.line_num} 行的 {key} 必须为 0 或 1")
    return ag, pgl, adw, exceptions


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


def select_rules(ag: set[str], hosts: set[str], exceptions: set[str]):
    """例外优先。遇到子域例外时只保留有 hosts 证据的精确域名，绝不强制直连。"""
    dropped = Counter()
    kept = set()
    for d in ag & hosts:
        if d in PROTECTED_SUFFIXES:
            dropped["protected-suffix"] += 1
        elif d in exceptions or covered_by_shorter(d, exceptions):
            dropped["exception"] += 1
        else:
            kept.add(d)

    narrowed = kept & {p for d in exceptions for p in parents(d)}
    suffixes = kept - narrowed
    rules = {}
    for d in sorted(hosts):
        if d not in kept:
            if not covered_by_shorter(d, narrowed):
                continue
            if d in PROTECTED_SUFFIXES or d in exceptions or covered_by_shorter(d, exceptions):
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


def build(
    sources: Path, out_dir: Path, reports: Path, *,
    refresh_snapshot: bool = False, verify_sources: bool = False,
    rules_out: Path | None = None, profile_out: Path | None = None,
    allowlist: Path = ALLOWLIST,
) -> dict:
    snapshot = sources / "snapshot"
    if refresh_snapshot:
        lock, data = make_snapshot(sources)
    else:
        lock, data = read_snapshot(sources)
        if verify_sources and make_snapshot(sources) != (lock, data):
            raise ValueError("原始过滤器或解析结果与已锁定的快照不同，拒绝覆盖产物")

    ag, pgl, adw, exceptions = parse_snapshot(data)
    if len(ag & (pgl | adw)) != lock["consensus_raw"] or len(exceptions) != lock["exception_domains"]:
        raise ValueError("快照与锁定的交集或例外数量不符")
    allowed = read_allowlist(allowlist)
    rules, narrowed, dropped = select_rules(ag, pgl | adw, exceptions | allowed)
    if not rules:
        raise ValueError("没有可输出的域名规则，拒绝覆盖产物")
    if rules_out is not None and profile_out is not None and rules_out.resolve() == profile_out.resolve():
        raise ValueError("列表和完整配置不能导出到同一个文件")
    exports = []
    for path, header, footer in ((rules_out, "", ""), (profile_out, PROFILE_HEADER, PROFILE_FOOTER)):
        if path is None:
            continue
        if path.exists():
            previous = path.read_text(encoding="utf-8")
            if not previous.startswith(header) or not previous.endswith(footer):
                raise ValueError(f"拒绝覆盖已有配置或其他文件：{path}")
            rule_lines = previous.removeprefix(header).removesuffix(footer).splitlines()
            if any(not re.fullmatch(r"  - DOMAIN(?:-SUFFIX)?,[a-z0-9.-]+,REJECT", line) for line in rule_lines):
                raise ValueError(f"拒绝覆盖已有配置或其他文件：{path}")
        exports.append((path, (header + profile_rules(rules.values()) + footer).encode()))
    text = HEADER.replace("__COUNT__", str(len(rules))) + "\n".join(rules.values()) + "\n"
    module = text.encode("utf-8")
    manifest = io.StringIO()
    writer = csv.writer(manifest, lineterminator="\n")
    writer.writerow(["domain", "rule", "in_adguard_dns", "in_pgl", "in_adaway", "adguard_rule"])
    for d, rule in rules.items():
        # 收窄后的精确子域可由上游的父域规则覆盖，清单记录实际匹配的原规则。
        source = d if d in ag else covered_by_shorter(d, ag)
        if not source:
            raise ValueError(f"找不到对应的 AdGuard 域名规则：{d}")
        writer.writerow([d, rule, True, d in pgl, d in adw, f"||{source}^"])

    stats = {
        **lock,
        "allowlist_domains_sha256": digest("\n".join(sorted(allowed)).encode()),
        "dropped": dropped,
        "omitted_candidates": sorted((ag & (pgl | adw)) - rules.keys()),
        "narrowed_suffixes": narrowed,
        "rule_kinds": dict(Counter(rule.split(",")[0] for rule in rules.values())),
        "final_rules": len(rules),
        "module_file": MODULE,
        "module_sha256": digest(module),
        "module_bytes": len(module),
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
    ap.add_argument("--profile-out", type=Path, help="额外导出可导入的完整 YAML 配置，未命中时直连")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--verify-sources", action="store_true", help="用本地三份原文复核快照和 SHA-256")
    mode.add_argument("--refresh-snapshot", action="store_true", help="显式从本地三份原文更新快照")
    args = ap.parse_args()
    try:
        stats = build(
            args.sources, args.out, args.reports, refresh_snapshot=args.refresh_snapshot,
            verify_sources=args.verify_sources, rules_out=args.rules_out,
            profile_out=args.profile_out, allowlist=args.allowlist,
        )
    except (OSError, ValueError, KeyError) as exc:
        ap.error(str(exc))
    print(json.dumps(stats, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
