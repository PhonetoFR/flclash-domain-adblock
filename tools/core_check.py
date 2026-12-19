#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
用本机已安装的 FlClashCore 解析模块，在关闭解密的临时配置中检查规则。

原理（全部来自 concord 源码，非猜测）：
  * concord/crates/ipc/src/frame.rs: 地址全是数字时，内核拨号 127.0.0.1:<port>；
    报文是 u32 小端长度 + JSON。
  * concord/crates/ipc/src/auth.rs: 内核先发 16 字节 nonce；监听方回
    16 字节 nonce + HMAC-SHA256(key=token, "concord-ipc/1" || role=2 || 发起方nonce || 响应方nonce)；
    内核再发 role=1 的 32 字节证明。会话令牌由宿主写进内核 stdin 的第一行（32 位小写十六进制）。
  * crates/proto/src/registry.rs: core.hello / core.init / mitm.readModule / config.apply 等方法。

本脚本不触碰正在运行的 FlClash：使用独立的 TCP 端口和临时 home 目录，
并且不声明任何监听器，因此不会接管任何流量。

用法:
    python tools/core_check.py --module modules/FlClash-Domain-AdBlock.sgmodule
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import socket
import struct
import subprocess
import tempfile
import time
from pathlib import Path

if __package__:
    from .build_module import MODULE, digest, json_bytes
else:
    from build_module import MODULE, digest, json_bytes

LABEL = b"concord-ipc/1"
NONCE_LEN = 16
PROOF_LEN = 32


def u32(n: int) -> bytes:
    return struct.pack("<I", n)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(sock: socket.socket) -> bytes:
    (length,) = struct.unpack("<I", recv_exact(sock, 4))
    return recv_exact(sock, length)


def send_frame(sock: socket.socket, body: bytes) -> None:
    sock.sendall(u32(len(body)) + body)


def proof(token: bytes, role: int, initiator: bytes, responder: bytes) -> bytes:
    msg = LABEL + bytes([role]) + initiator + responder
    return hmac.new(token, msg, hashlib.sha256).digest()


class Core:
    def __init__(self, core_path: str, home: str, verbose: bool = True):
        self.verbose = verbose
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(1)
        self.server.settimeout(30)
        self.port = self.server.getsockname()[1]
        self.token = os.urandom(16).hex()
        self.proc = subprocess.Popen(
            [core_path, str(self.port)],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        assert self.proc.stdin is not None
        self.proc.stdin.write((self.token + "\n").encode())
        self.proc.stdin.close()
        self.sock, _ = self.server.accept()
        self.sock.settimeout(120)
        self._handshake()
        self.next_id = 0
        self.hello = self.call("core.hello", {
            "protocol": {"min": 1, "max": 1},
            "client": {"name": "flclash", "version": "0.9.6"},
        })
        self.call("core.init", {"home": home})

    def _handshake(self) -> None:
        frame = recv_frame(self.sock)
        if len(frame) != NONCE_LEN:
            raise RuntimeError(f"bad nonce frame: {len(frame)} bytes")
        initiator = frame
        ours = os.urandom(NONCE_LEN)
        reply = ours + proof(self.token.encode(), 2, initiator, ours)
        send_frame(self.sock, reply)
        claimed = recv_frame(self.sock)
        if len(claimed) != PROOF_LEN:
            raise RuntimeError(f"bad proof frame: {len(claimed)} bytes")
        expected = proof(self.token.encode(), 1, initiator, ours)
        if not hmac.compare_digest(expected, claimed):
            raise RuntimeError("core proof mismatch")

    def call(self, method: str, params: dict | None = None, timeout: float = 120):
        self.next_id += 1
        rid = self.next_id
        message = {"jsonrpc": "2.0", "id": rid, "method": method}
        if params is not None:
            message["params"] = params
        send_frame(self.sock, json.dumps(message).encode("utf-8"))
        deadline = time.time() + timeout
        while time.time() < deadline:
            body = recv_frame(self.sock)
            try:
                msg = json.loads(body.decode("utf-8"))
            except json.JSONDecodeError:
                continue
            if msg.get("id") != rid:
                continue  # 通知或别的事件
            if "error" in msg:
                raise RuntimeError(f"{method} failed: {json.dumps(msg['error'], ensure_ascii=False)}")
            return msg.get("result")
        raise TimeoutError(method)

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass
        try:
            self.proc.terminate()
            self.proc.wait(timeout=10)
        except Exception:
            try:
                self.proc.kill()
                self.proc.wait(timeout=10)
            except Exception:
                pass
        try:
            self.server.close()
        except Exception:
            pass


def find_core(explicit: str | None) -> str:
    if explicit:
        return explicit
    candidates = [
        "/opt/FlClash/FlClashCore",
        r"E:\Program Files\FlClash\FlClashCore.exe",
        r"C:\Program Files\FlClashHelperService\FlClashCore.exe",
        str(Path.home() / "AppData/Local/Programs/FlClash/FlClashCore.exe"),
    ]
    for c in candidates:
        if Path(c).exists():
            return c
    raise SystemExit("找不到 FlClashCore，请用 --core 指定")


def summarize_read(result: dict) -> dict:
    views = result.get("views") or {}
    return {
        "format": result.get("format"),
        "meta": result.get("meta"),
        "off": result.get("off"),
        "arguments": len(result.get("arguments") or []),
        "resources": len(result.get("resources") or []),
        "declaredScripts": len(result.get("declaredScripts") or []),
        "asksConsent": result.get("asksConsent"),
        "rules": len(result.get("rules") or []),
        "ruleSets": len(result.get("ruleSets") or []),
        "views": {k: len(v) for k, v in views.items()},
        "issues": {k: len(v) for k, v in (result.get("issues") or {}).items()},
        "ignored": result.get("ignored") or [],
        "network": result.get("network"),
    }


def verify_routing_rules(core: Core, rules: list[str], *, expect_match: bool = True) -> None:
    """与实际路由表逐条比较，只有测试宿主配置显式包含 MATCH,DIRECT。"""
    kinds = {"DOMAIN": "Domain", "DOMAIN-SUFFIX": "DomainSuffix"}
    expected = []
    for rule in rules:
        kind, host, policy = rule.split(",")
        expected.append((kinds[kind], host, policy))
    if expect_match:
        expected.append(("Match", "", "DIRECT"))
    actual = [(r["type"], r["payload"], r["target"]) for r in core.call("rule.list", {})["rules"]]
    if actual != expected:
        raise RuntimeError(f"内核实际路由表内容或顺序不符（预期 {len(expected)} 条，实际 {len(actual)} 条）")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--module", default=f"modules/{MODULE}")
    ap.add_argument("--core", default=None)
    ap.add_argument("--out", default="reports")
    args = ap.parse_args()

    module_path = Path(args.module)
    text = module_path.read_text(encoding="utf-8")
    core_path = find_core(args.core)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    report = {
        "core": Path(core_path).name,
        "module": module_path.name,
        "module_sha256": digest(module_path.read_bytes()),
        "mitm_enabled": False,
    }
    with tempfile.TemporaryDirectory(prefix="flclash-core-check-") as home:
        core = Core(core_path, home)
        try:
            report["hello"] = core.hello
            read = core.call("mitm.readModule", {
                "text": text, "arguments": {}, "attachments": {}, "language": "zh-Hans",
            })
            summary = summarize_read(read)
            report["readModule"] = summary

            # 直接给内核传入模块。v0.9.6 客户端关闭解密时不会下发 modules；
            # 普通配置 rules 入口另由 functional_test.py 验证。
            config = {
                "log-level": "warning",
                "rules": ["MATCH,DIRECT"],
                "mitm": {
                    "enable": False,
                    "modules": [{"name": module_path.stem, "text": text, "enabled": True}],
                },
            }
            (Path(home) / "config.yaml").write_bytes(json_bytes(config))
            report["configApply"] = core.call("config.apply", {})
            report["lastWarnings"] = core.call("core.lastWarnings", {})
            status = core.call("mitm.moduleStatus", {})
            report["moduleStatus"] = status
            if module_path.name == MODULE:
                rules = [line for line in text.splitlines() if line.startswith("DOMAIN")]
                if not rules or summary["rules"] != len(rules) or summary["format"] != "surge":
                    raise RuntimeError("内核解析的格式或规则数不符")
                if any(summary[k] for k in ("off", "issues", "ignored", "resources", "declaredScripts",
                                            "ruleSets", "asksConsent", "network", "views")):
                    raise RuntimeError(f"域名模块包含异常或额外功能：{summary}")
                if report["configApply"]["warnings"] or report["lastWarnings"]["warnings"]:
                    raise RuntimeError("内核报告配置警告")
                applied, = status["modules"]
                if not applied["inForce"] or applied["refusedRules"]:
                    raise RuntimeError(f"模块没有完全生效：{applied}")
                verify_routing_rules(core, rules)
                report["verified_routing_rules"] = len(rules)
        finally:
            core.close()

    (out_dir / "core_readmodule.json").write_bytes(json_bytes(read))
    (out_dir / "core_check.json").write_bytes(json_bytes(report))
    print(json.dumps(report, ensure_ascii=False, indent=2)[:8000])


if __name__ == "__main__":
    main()
