"""通用域名模块的离线回归测试：无需网络、内核或过滤器原文。"""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

if __package__:
    from . import build_module as builder, validate_module as validator
    from .functional_test import ALLOWED, BLOCKED
else:
    import build_module as builder
    import validate_module as validator
    from functional_test import ALLOWED, BLOCKED


ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "modules" / builder.MODULE
MANIFEST = ROOT / "reports" / "rules_manifest.csv"
PROFILE_RULES = ROOT / "rules" / "FlClash-Domain-AdBlock.yaml"
DIRECT_PROFILE = ROOT / "profiles" / "FlClash-Domain-AdBlock.yaml"
SOURCES = ROOT / "sources"


class FilteringTests(unittest.TestCase):
    def test_only_plain_domain_blocks(self):
        ag, allowed, _ = builder.parse_adguard_dns("""
            ! comment
            ||Ads.Example.NET.^
            ||ads.example.net^
            ||with-option.example^$important
            ||empty-option.example^$
            ||wild*.example^
            ||path.example/file.js^
            /regex/
            @@||allow.example^
            @@|login.example^|
            @@||links.example^|
            @@||cdn*.media.example^|
            ||disabled.example^$badfilter
            ||disabled.example^
        """)
        self.assertEqual(ag, {"ads.example.net", "disabled.example"})
        self.assertEqual(allowed, {"allow.example", "login.example", "links.example",
                                   "media.example", "disabled.example"})
        self.assertEqual(list(builder.select_rules(ag, ag, allowed)[0]), ["ads.example.net"])

    def test_invalid_hosts(self):
        for host in ("localhost", "foo.local", "router.lan", "127.0.0.1", "[::1]", "1.2.3.256",
                     "-ads.net", "a-.net", "ad_s.net", "ad..net", "ad.net..", ".net", "*.net",
                     "a.net:80", "a.net/path", "a.net,REJECT", "测验.net", "a" * 64 + ".net",
                     ("a" * 63 + ".") * 4 + "net"):
            with self.subTest(host=host):
                self.assertIsNone(builder.normalize_host(host))

    def test_hosts_keep_only_blocking_entries(self):
        hosts, _ = builder.parse_hosts("""
            # ignore
            0.0.0.0 ADS.example. b.example # comment.example
            127.0.0.1 ads.example
            :: c.example
            ::1 localhost
            192.0.2.1 normal.example
            0.0.0.0 127.0.0.1
        """)
        self.assertEqual(hosts, {"ads.example", "b.example", "c.example"})

    def test_parent_exception_and_host_evidence(self):
        ag = {"ads.example", "allow.ads.example", "child.allow.ads.example", "only-ag.example"}
        hosts = {"ads.example", "serve.ads.example", "allow.ads.example", "only-hosts.example",
                 "child.allow.ads.example", "notads.example"}
        rules, narrowed, _ = builder.select_rules(ag, hosts, {"allow.ads.example"})
        self.assertEqual(narrowed, ["ads.example"])
        self.assertEqual(list(rules.values()), [
            "DOMAIN,ads.example,REJECT", "DOMAIN,serve.ads.example,REJECT",
        ])

    def test_protected_roots_and_covered_entries(self):
        domains = {"co.uk", "github.io", "cloudfront.net", "google.com", "ads.google.com",
                   "a.ads.google.com", "ads.example", "notads.example"}
        rules, _, dropped = builder.select_rules(domains, domains, set())
        self.assertEqual(set(rules), {"ads.google.com", "ads.example", "notads.example"})
        self.assertEqual(dropped, {"protected-suffix": 4, "covered-by-shorter-entry": 1})


class ArtifactTests(unittest.TestCase):
    def test_ad_and_normal_domains(self):
        rules = [line.split(",") for line in MODULE.read_text(encoding="utf-8").splitlines()
                 if line.startswith("DOMAIN")]
        for host in BLOCKED + ALLOWED:
            with self.subTest(host=host):
                matches = [d for kind, d, policy in rules if policy == "REJECT" and (
                    host == d or (kind == "DOMAIN-SUFFIX" and host.endswith("." + d))
                )]
                self.assertEqual(len(matches), int(host in BLOCKED), matches)

    def test_only_domain_rejects(self):
        self.assertEqual(validator.check(MODULE)["problems"], [])
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / builder.MODULE
            for line in ("[MITM]", "[URL Rewrite]", "[Script]", "[Rule]", "MATCH,DIRECT",
                         "DOMAIN,normal.example,DIRECT", "DOMAIN-SUFFIX,google.com,REJECT",
                         "DOMAIN-KEYWORD,ads,REJECT", "DOMAIN,ad.example,REJECT,no-resolve",
                         "DOMAIN,127.0.0.1,REJECT", "DOMAIN-SUFFIX,a.ads.example,REJECT"):
                with self.subTest(line=line):
                    path.write_bytes(f"#!name=test\n[Rule]\nDOMAIN-SUFFIX,ads.example,REJECT\n{line}\n".encode())
                    self.assertTrue(validator.check(path)["problems"])

    def test_entire_manifest_is_checked(self):
        self.assertEqual(validator.cross_check(MODULE, MANIFEST, SOURCES)["mismatches"], [])
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / MANIFEST.name
            lines = MANIFEST.read_text(encoding="utf-8").splitlines()
            lines[-1] = lines[-1].replace('",True,', '",False,')
            path.write_bytes(("\n".join(lines) + "\n").encode())
            self.assertTrue(validator.cross_check(MODULE, path, SOURCES)["mismatches"])

    def test_rebuild_without_raw_inputs(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshot = root / "sources" / "snapshot"
            snapshot.mkdir(parents=True)
            for name in ("domains.csv", "lock.json"):
                (snapshot / name).write_bytes((SOURCES / "snapshot" / name).read_bytes())
            yaml = root / "rules.yaml"
            profile = root / "profile.yaml"
            builder.build(root / "sources", root / "modules", root / "reports", rules_out=yaml, profile_out=profile)
            for path in (MODULE, MANIFEST, ROOT / "reports" / "build_report.json"):
                self.assertEqual((root / path.relative_to(ROOT)).read_bytes(), path.read_bytes())
            self.assertEqual(yaml.read_bytes(), PROFILE_RULES.read_bytes())
            self.assertEqual(profile.read_bytes(), DIRECT_PROFILE.read_bytes())
            self.assertEqual(profile.read_text(encoding="utf-8").splitlines()[-1], "  - MATCH,DIRECT")
            expected = [f"  - {s}" for s in MODULE.read_text(encoding="utf-8").splitlines()
                        if s.startswith("DOMAIN")]
            self.assertEqual(yaml.read_text(encoding="utf-8").splitlines(), expected)
            (snapshot / "domains.csv").write_bytes(b"corrupt\n")
            with self.assertRaises(ValueError):
                builder.build(root / "sources", root / "modules", root / "reports")

    def test_update_and_drift_protection(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            ag, pgl, adw = [root / name for name in builder.SOURCE_FILES]
            ag.write_bytes(b"||ad.example^\n||other.example^\n@@||ok.ad.example^\n")
            pgl.write_bytes(b"127.0.0.1 ad.example\n")
            adw.write_bytes(b"0.0.0.0 other.example\n")
            args = root, root / "modules", root / "reports"
            with self.assertRaises(FileNotFoundError):
                builder.build(*args)
            builder.build(*args, refresh_snapshot=True)
            builder.build(*args, verify_sources=True)
            original = (root / "modules" / builder.MODULE).read_bytes()
            self.assertIn(b"DOMAIN,ad.example,REJECT", original)
            self.assertIn(b"DOMAIN-SUFFIX,other.example,REJECT", original)
            ag.write_bytes(b"||other.example^\n")
            with self.assertRaises(ValueError):
                builder.build(*args, verify_sources=True)
            adw.write_bytes(b"<html>error</html>")
            with self.assertRaises(ValueError):
                builder.build(*args, refresh_snapshot=True)
            self.assertEqual((root / "modules" / builder.MODULE).read_bytes(), original)

    def test_export_preserves_existing_profile(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile = root / "config.yaml"
            original = b"rules:\n  - MATCH,DIRECT\n"
            profile.write_bytes(original)
            for flag in ("rules_out", "profile_out"):
                with self.subTest(flag=flag), self.assertRaises(ValueError):
                    builder.build(SOURCES, root / "modules", root / "reports", **{flag: profile})
                self.assertEqual(profile.read_bytes(), original)
                self.assertFalse((root / "modules").exists())

    def test_local_allowlist_preserves_original_routing(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            allowlist = root / "allowlist.list"
            allowlist.write_bytes(builder.ALLOWLIST.read_bytes() + b"\nSub.1RX.io. # local\nad.xiaomi.com\n")
            builder.build(SOURCES, root, root, allowlist=allowlist)
            path = root / builder.MODULE
            text = path.read_text(encoding="utf-8")
            self.assertIn("DOMAIN,1rx.io,REJECT\n", text)
            self.assertIn("DOMAIN,sync.1rx.io,REJECT\n", text)
            self.assertNotIn("DOMAIN-SUFFIX,1rx.io,", text)
            self.assertNotIn(",sub.1rx.io,", text)
            self.assertNotIn(",ad.xiaomi.com,", text)
            self.assertNotIn(",DIRECT", text)
            result = validator.cross_check(path, root / MANIFEST.name, SOURCES, allowlist)
            self.assertEqual(result["mismatches"], [])


if __name__ == "__main__":
    unittest.main()
