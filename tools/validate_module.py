#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
默认严格校验通用域名模块、完整清单和来源快照。--general 仅检查其他模块的通用语法。
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path

if __package__:
    from . import build_module as builder
else:
    import build_module as builder

# --- 官方解析器支持的段（surge.rs read_line）---
READ_SECTIONS = {
    "general", "host", "rule", "ip rewrite", "url rewrite", "header rewrite",
    "body rewrite", "map local", "mitm", "script", "rewrite",
    "rewrite_local", "filter_local", "task_local", "remote rule",
}
# 官方会忽略（带原因）的段
IGNORED_SECTIONS = {
    "proxy", "proxy group", "proxy-groups", "proxies", "panel", "ponte", "dhcp",
    "ssid setting", "mtproto", "snell server", "replica", "tiles", "keystore",
    "wireguard", "http_backend", "server_local", "policy",
}
MITM_KEYS = {
    "hostname", "hostname-disabled", "h2", "skip-server-cert-verify",
    "client-source-address", "skip_validating_cert", "skip_src_ip",
}
MITM_IGNORED_KEYS = {
    "ca-p12", "ca-passphrase", "ca-keystore-name", "keystore", "p12", "passphrase",
}
RULE_TYPES = {
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "DOMAIN-REGEX",
    "IP-CIDR", "IP-CIDR6", "SRC-IP", "SRC-IP-CIDR", "DEST-PORT", "DST-PORT",
    "SRC-PORT", "IN-PORT", "PROCESS-NAME", "PROCESS-PATH", "GEOIP", "IP-ASN",
    "GEOSITE", "NETWORK", "URL-REGEX", "USER-AGENT", "SCRIPT", "RULE-SET", "DOMAIN-SET",
}
DEVICE_TYPES = {
    "CELLULAR-RADIO", "CELLULAR-CARRIER", "SUBNET", "DEVICE-NAME", "MAC-ADDRESS",
    "HOSTNAME-TYPE",
}
BUILTIN_POLICIES = {
    "DIRECT", "REJECT", "REJECT-DROP", "REJECT-NO-DROP", "REJECT-TINYGIF",
    "REJECT-IMG", "REJECT-DICT", "REJECT-ARRAY", "REJECT-200", "REJECT-VIDEO",
}
URL_ACTIONS = {
    "header", "302", "307", "reject", "reject-200", "reject-img", "reject-tinygif",
    "reject-dict", "reject-array",
}
HOSTNAME = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
SECTION = re.compile(r"^\[([^\]]+)\]$")


def is_comment(line: str) -> bool:
    return line.startswith("#") or line.startswith(";") or line.startswith("//")


def check(path: Path, *, domain_only: bool = True) -> dict:
    problems: list[str] = []
    warnings: list[str] = []
    raw = path.read_bytes()
    if raw[:3] == b"\xef\xbb\xbf":
        problems.append("文件带 UTF-8 BOM，FlClash 用 utf8.decode 读取后首行 #!name 会失效")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        problems.append(f"不是合法 UTF-8：{exc}")
        return {"problems": problems}
    if domain_only and ("\r" in text or not text.endswith("\n")):
        problems.append("域名模块必须使用 LF 换行并保留末尾换行")
    elif "\r\n" in text:
        warnings.append("使用 CRLF 换行（内核可解析，但建议 LF）")

    lines = text.splitlines()
    meta: dict[str, str] = {}
    section = None
    sections_seen: Counter[str] = Counter()
    rules: list[tuple[int, str, str, str]] = []  # (行号, 类型, 载荷, 策略)
    url_rewrites: list[tuple[int, str]] = []
    mitm_lines: list[tuple[int, str, str]] = []
    data_lines = 0

    for number, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#!"):
            key, _, value = line[2:].partition("=")
            if domain_only and (key not in {"name", "desc", "author", "category"} or key in meta):
                problems.append(f"第 {number} 行 元数据不在允许范围内或重复：{key}")
            meta.setdefault(key.strip().lower(), value.strip())
            continue
        if is_comment(line):
            continue
        m = SECTION.match(line)
        if m:
            section = m.group(1).strip().lower()
            sections_seen[section] += 1
            if section not in READ_SECTIONS and not section.startswith("ruleset "):
                if section in IGNORED_SECTIONS:
                    warnings.append(f"第 {number} 行 [{m.group(1)}] 会被内核忽略（App 专属/代理段）")
                else:
                    problems.append(f"第 {number} 行 [{m.group(1)}] 不是内核读取的段")
            continue
        data_lines += 1
        if section is None:
            problems.append(f"第 {number} 行不在任何段内（内核会按 noSection 忽略）")
            continue
        if section == "rule":
            parts = [p.strip() for p in line.split(",")]
            kind = parts[0].upper()
            if domain_only:
                if (len(parts) != 3 or kind not in ("DOMAIN", "DOMAIN-SUFFIX")
                        or builder.normalize_host(parts[1]) != parts[1]
                        or line != f"{kind},{parts[1]},REJECT"):
                    problems.append(f"第 {number} 行 只允许规范的 DOMAIN 或 DOMAIN-SUFFIX 拒绝规则")
                    continue
                if parts[1] in builder.PROTECTED_SUFFIXES:
                    problems.append(f"第 {number} 行 拦截了受保护的公共后缀或服务：{parts[1]}")
            if kind in ("FINAL", "MATCH"):
                problems.append(f"第 {number} 行 {kind} 会被内核忽略（模块规则排在配置规则之前）")
                continue
            if kind in DEVICE_TYPES:
                problems.append(f"第 {number} 行 {kind} 属于设备规则，内核不支持")
                continue
            if kind not in RULE_TYPES:
                problems.append(f"第 {number} 行 未知规则类型 {kind}")
                continue
            if len(parts) < 2 or not parts[1]:
                problems.append(f"第 {number} 行 缺少载荷")
                continue
            policy = parts[2].upper() if len(parts) > 2 else "DIRECT"
            if policy not in BUILTIN_POLICIES:
                warnings.append(f"第 {number} 行 策略 {policy} 不是内置策略，将按命名策略映射")
            payload = parts[1]
            if kind in ("DOMAIN", "DOMAIN-SUFFIX"):
                if not HOSTNAME.match(payload.lower()):
                    problems.append(f"第 {number} 行 非法域名 {payload}")
            rules.append((number, kind, payload.lower(), policy))
        elif section == "url rewrite":
            fields = line.split()
            if len(fields) < 2:
                problems.append(f"第 {number} 行 URL Rewrite 需要 模式 + 动作")
                continue
            try:
                re.compile(fields[0])
            except re.error as exc:
                problems.append(f"第 {number} 行 正则无法编译：{exc}")
            action = fields[-1]
            if action not in URL_ACTIONS and not action.startswith("http"):
                if len(fields) == 2:
                    warnings.append(f"第 {number} 行 动作 {action} 可能是替换 URL")
            url_rewrites.append((number, line))
        elif section == "mitm":
            key, _, value = line.partition("=")
            key = key.strip().lower()
            if key in MITM_IGNORED_KEYS:
                problems.append(f"第 {number} 行 {key} 会被内核忽略（CA 由 FlClash 管理）")
            elif key not in MITM_KEYS:
                problems.append(f"第 {number} 行 MITM 键 {key} 不被内核读取")
            mitm_lines.append((number, key, value.strip()))
        else:
            warnings.append(f"第 {number} 行 位于 [{section}]，本检查器未逐行校验该段")

    # 头部
    if "name" not in meta or not meta["name"]:
        problems.append("缺少 #!name")
    if "desc" not in meta:
        warnings.append("缺少 #!desc")
    if domain_only:
        if sections_seen != {"rule": 1} or not rules:
            problems.append("域名模块必须只有一个非空的 [Rule] 段")
        domains = [p for _, _, p, _ in rules]
        if domains != sorted(set(domains)):
            problems.append("域名必须按字典序排列，且每个域名只能出现一次")

    # 重复与冲突
    seen: dict[tuple[str, str], tuple[int, str]] = {}
    for number, kind, payload, policy in rules:
        key = (kind, payload)
        if key in seen:
            first_line, first_policy = seen[key]
            if first_policy != policy:
                problems.append(
                    f"第 {number} 行与第 {first_line} 行规则冲突：{kind},{payload} 策略不同"
                )
            else:
                problems.append(f"第 {number} 行与第 {first_line} 行重复：{kind},{payload}")
        else:
            seen[key] = (number, policy)

    # 白名单顺序：DIRECT 必须排在同域 REJECT 之前
    direct = [(n, k, p) for n, k, p, pol in rules if pol == "DIRECT"]
    for n, k, p in direct:
        for rn, rk, rp, rpol in rules:
            if rpol.startswith("REJECT") and rn < n:
                if (rk == k and rp == p) or (
                    rk == "DOMAIN-SUFFIX" and p.endswith("." + rp)
                ):
                    problems.append(
                        f"第 {n} 行白名单 {p} 排在第 {rn} 行拦截规则 {rp} 之后，不会生效"
                    )

    # 后缀冗余（同一后缀下还有更长的子域条目）
    suffixes = {p for _, k, p, _ in rules if k == "DOMAIN-SUFFIX"}
    redundant = [p for _, k, p, _ in rules if k in ("DOMAIN", "DOMAIN-SUFFIX")
                 and builder.covered_by_shorter(p, suffixes)]
    if domain_only and redundant:
        problems.append(f"{len(redundant)} 条规则已被父域覆盖")

    return {
        "file": path.name,
        "module_sha256": builder.digest(raw),
        "bytes": len(raw),
        "lines": len(lines),
        "data_lines": data_lines,
        "meta": meta,
        "sections": dict(sections_seen),
        "rules": len(rules),
        "rule_kinds": dict(Counter(k for _, k, _, _ in rules)),
        "policies": dict(Counter(p for _, _, _, p in rules)),
        "url_rewrite_lines": len(url_rewrites),
        "mitm_lines": [
            {"line": n, "key": k, "value": v} for n, k, v in mitm_lines
        ],
        "redundant_suffix_entries": len(redundant),
        "problems": problems,
        "warnings": warnings,
    }


def cross_check(module: Path, manifest: Path, sources: Path = Path("sources"),
                allowlist: Path = builder.ALLOWLIST) -> dict:
    with manifest.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    rules = [
        line.strip()
        for line in module.read_text(encoding="utf-8").splitlines()
        if line.strip().startswith(("DOMAIN,", "DOMAIN-SUFFIX,"))
    ]
    lock, data = builder.read_snapshot(sources)
    evidence = builder.parse_snapshot(data)
    ag, pgl, adw, exceptions, anti, mobile, chinese = evidence
    allowed = exceptions | builder.read_allowlist(allowlist)
    hosts = evidence.hosts
    reviewed = builder.read_reviewed(sources)
    extra_suffixes, extra_exact = builder.extensions(evidence, reviewed)
    expected, _, _ = builder.select_rules(ag, hosts, allowed, extra_suffixes=extra_suffixes,
                                          extra_exact=extra_exact, reviewed=reviewed)
    bad = []
    if rules != list(expected.values()):
        bad.append("模块与快照及放行策略推导出的有序规则不一致")
    if len(rows) != len(expected):
        bad.append("清单行数与预期规则数不符")
    for (d, rule), row in zip(expected.items(), rows):
        source = d if d in ag else builder.covered_by_shorter(d, ag)
        anti_source = d if d in anti else builder.covered_by_shorter(d, anti)
        if row != {
            "domain": d, "rule": rule, "in_adguard_dns": str(bool(source)),
            "in_pgl": str(d in pgl), "in_adaway": str(d in adw),
            "adguard_rule": f"||{source}^" if source else "",
            "anti_ad_rule": f"address=/{anti_source}/" if anti_source else "",
            "in_adguard_mobile": str(d in mobile), "in_adguard_chinese": str(d in chinese),
        }:
            bad.append(f"清单中的规则或来源不符：{d}")

    exact = {r.split(",")[1] for r in rules if r.startswith("DOMAIN,")}
    suffixes = {r.split(",")[1] for r in rules if r.startswith("DOMAIN-SUFFIX,")}
    for d in sorted(allowed | builder.PROTECTED_SUFFIXES | reviewed["hosts"]):
        if d in exact or d in suffixes or builder.covered_by_shorter(d, suffixes):
            bad.append(f"拦截了受保护域名：{d}")
    for d in sorted(reviewed["exact"]):
        if d in suffixes or builder.covered_by_shorter(d, suffixes):
            bad.append(f"精确主机被扩大为后缀：{d}")
    limited = reviewed["hosts"] | reviewed["exact"]
    for d in sorted(suffixes):
        if builder.covered_by_shorter(d, limited):
            bad.append(f"精确子域被扩大为后缀：{d}")
    for d in sorted(exact - reviewed["exact"]):
        if builder.covered_by_shorter(d, reviewed["hosts"]) and (
                d not in hosts or d.partition(".")[0] in builder.RESERVED_HOST_LABELS):
            bad.append(f"未通过 hosts 限定条件的子域：{d}")
    for d in sorted(exact | suffixes):
        # 单独复核后缀权限、精确条目的来源组合，不依赖生成器选择的类型。
        root = d in ag and (d in hosts or (d in anti and d in reviewed["suffix"]))
        host_evidence = d in hosts and (builder.covered_by_shorter(d, ag) or d in anti)
        endpoint = d in ag and (d in mobile or d in anti)
        if d in reviewed["exact"]:
            endpoint = (d in ag or builder.covered_by_shorter(d, ag)) and (
                d in mobile or d in anti or builder.covered_by_shorter(d, anti))
        if not root and (d in suffixes or not (host_evidence or endpoint)):
            bad.append(f"缺少相应类型的上游依据：{d}")
        if builder.covered_by_shorter(d, allowed):
            bad.append(f"拦截了放行域名的子域：{d}")
    return {
        "snapshot_sha256": lock["snapshot_sha256"],
        "manifest_rows": len(rows),
        "module_rules": len(rules),
        "expected_rules": len(expected),
        "checked": len(rules),
        "mismatches": bad,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--module", default=f"modules/{builder.MODULE}")
    ap.add_argument("--manifest", default="reports/rules_manifest.csv")
    ap.add_argument("--sources", type=Path, default=Path("sources"))
    ap.add_argument("--allowlist", type=Path, default=builder.ALLOWLIST)
    ap.add_argument("--general", action="store_true", help="检查其他模块，跳过域名专用检查和清单")
    ap.add_argument("--out", default="reports/static_check.json")
    args = ap.parse_args()
    module = Path(args.module)
    result = check(module, domain_only=not args.general)
    if not args.general and not result["problems"]:
        try:
            result["cross_check"] = cross_check(module, Path(args.manifest), args.sources, args.allowlist)
            if result["cross_check"]["mismatches"]:
                result["problems"].append("来源交叉核对失败")
        except (OSError, ValueError, KeyError, csv.Error) as exc:
            result["problems"].append(f"无法核对来源：{exc}")
    Path(args.out).write_bytes(builder.json_bytes(result))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if result.get("problems"):
        sys.exit(1)


if __name__ == "__main__":
    main()
