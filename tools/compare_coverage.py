#!/usr/bin/env python3
"""同一批外部样本对比两版规则。只离线匹配主机，不运行外部正则或访问这些站点。"""
from __future__ import annotations

import argparse
import csv
import gzip
import json
from pathlib import Path

if __package__:
    from . import build_module as builder, functional_test as http
    from .validate_module import check
else:
    import build_module as builder
    import functional_test as http
    from validate_module import check


class Rules:
    def __init__(self, path: Path):
        if check(path)["problems"]:
            raise ValueError(f"模块未通过静态检查：{path}")
        self.sha256 = builder.digest(path.read_bytes())
        self.exact, self.suffix = set(), set()
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("DOMAIN"):
                kind, domain, _ = line.split(",")
                (self.exact if kind == "DOMAIN" else self.suffix).add(domain)

    def matches(self, host: str) -> bool:
        return (host in self.exact or host in self.suffix
                or bool(builder.covered_by_shorter(host, self.suffix)))


def samples(args):
    services = json.loads(args.disconnect.read_bytes())["categories"]
    disconnect = {}
    for category in ("Advertising", "Analytics"):
        disconnect[category] = {
            host for item in services[category] for company in item.values()
            for values in company.values() if isinstance(values, list)
            for raw in values if (host := builder.normalize_host(raw))
        }
        yield "disconnect_" + category, disconnect[category]
    # DNS 名单含服务的实际子域，补充只比较追踪器名录本域的局限。未按访问量加权。
    if args.umbrella:
        observed = {k: set() for k in disconnect}
        with args.umbrella.open(encoding="utf-8", newline="") as f:
            for _, raw in csv.reader(f):
                host = builder.normalize_host(raw)
                if not host:
                    continue
                for category, domains in disconnect.items():
                    if host in domains or builder.covered_by_shorter(host, domains):
                        observed[category].add(host)
        for key, hosts in observed.items():
            yield "umbrella_disconnect_" + key, hosts
        yield "umbrella_disconnect_union", set.union(*observed.values())
    trackers = json.loads(args.exodus.read_bytes())["trackers"]
    for category in ("Advertisement", "Analytics", "Profiling"):
        # 仅拆出能按普通主机名解释的候选；不执行数据集的任意正则。
        yield "exodus_" + category, {
            host for tracker in trackers.values() if category in tracker["categories"]
            for alt in tracker["network_signature"].split("|")
            if (host := builder.normalize_host(alt.replace(r"\.", ".")))
        }
    for key, path in (("easylist_china", args.china), ("easyprivacy", args.privacy)):
        domains, exceptions, _ = builder.parse_adguard_dns(path.read_text(encoding="utf-8-sig"))
        yield key, {d for d in domains - exceptions if not builder.covered_by_shorter(d, exceptions)}
    yield "targeted_ads", set(http.BLOCKED)
    yield "targeted_allow", set(http.ALLOWED)


def compare(hosts: set[str], old: Rules, new: Rules) -> dict:
    if not hosts:
        raise ValueError("空样本集")
    before = {host for host in hosts if old.matches(host)}
    after = {host for host in hosts if new.matches(host)}
    return {"hosts": len(hosts), "v1": len(before), "v2": len(after),
            "gained": len(after - before), "lost": len(before - after)}


def check_origins(path: Path, old: Rules, new: Rules):
    """CrUX 为来源地址的排名分组，同一主机只计一次，采用最高排名档。"""
    seen = set()
    buckets = {}
    added = set()
    removed = set()
    with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            origin = row["origin"].partition("://")[2]
            host = builder.normalize_host(origin.partition(":")[0])
            if not host or host in seen:
                continue
            seen.add(host)
            counts = buckets.setdefault(row["rank"], {"hosts": 0, "v1": 0, "v2": 0, "gained": 0, "lost": 0})
            before, after = old.matches(host), new.matches(host)
            counts["hosts"] += 1
            counts["v1"] += before
            counts["v2"] += after
            counts["gained"] += after and not before
            counts["lost"] += before and not after
            if after and not before:
                added.add(host)
            elif before and not after:
                removed.add(host)
    if not seen:
        raise ValueError("CrUX 样本为空")
    return {"by_rank_bucket": buckets, "newly_matched": sorted(added), "no_longer_matched": sorted(removed)}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--module", type=Path, default=Path("modules") / builder.MODULE)
    for name in ("baseline", "disconnect", "exodus", "china", "privacy", "crux"):
        ap.add_argument("--" + name, type=Path, required=True)
    ap.add_argument("--umbrella", type=Path, help="Cisco Umbrella 解压后的 top-1m.csv")
    ap.add_argument("--out", type=Path, default=Path("reports/coverage.json"))
    args = ap.parse_args()
    old, new = Rules(args.baseline), Rules(args.module)
    result = {
        "v1_sha256": old.sha256, "v2_sha256": new.sha256,
        "input_sha256": {k: builder.digest(getattr(args, k).read_bytes())
                         for k in ("disconnect", "exodus", "china", "privacy", "crux", "umbrella")
                         if getattr(args, k)},
        "added_exact": len(new.exact - old.exact), "added_suffix": len(new.suffix - old.suffix),
        "added_exact_previously_covered": sum(old.matches(d) for d in new.exact - old.exact),
        "removed_exact": sorted(old.exact - new.exact), "removed_suffix": sorted(old.suffix - new.suffix),
        "matched": {key: compare(hosts, old, new) for key, hosts in samples(args)},
        "crux": check_origins(args.crux, old, new),
    }
    args.out.write_bytes(builder.json_bytes(result))
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
