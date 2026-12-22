#!/usr/bin/env python3
"""Unit tests for agent-vault-kit CLI & stdio MCP server."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import agent_vault_cli as av


def test_totp_rfc6238():
    # RFC 6238 SHA1 test vector: secret "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    r = av.compute_totp(b32, period=30, digits=8, now_ts=59)
    assert r["code"] == "94287082", f"RFC 6238 mismatch: {r}"
    r6 = av.compute_totp(f"otpauth://totp/Test:user?secret={b32}&digits=6", now_ts=59)
    assert r6["code"] == "287082", f"otpauth mismatch: {r6}"


def test_pbkdf2_and_persona():
    p = av.generate_persona("acme.dev")
    assert "@acme.dev" in p["email"] and len(p["password"]) == 20
    h = av.hash_password_pbkdf2(p["password"])
    assert av.verify_password_pbkdf2(p["password"], h["salt_b64"], h["hash_hex"])
    assert not av.verify_password_pbkdf2("WrongPassword123!", h["salt_b64"], h["hash_hex"])


def test_cookie_parsers():
    j = json.dumps([{"name": "sid", "value": "abc", "domain": ".example.com"}])
    r1 = av.parse_cookies(j)
    assert r1["format"] == "json" and r1["count"] == 1 and ".example.com" in r1["domains"]
    ns = "# Netscape HTTP Cookie File\n.shop.io\tTRUE\t/\tTRUE\t1893456000\tsess\txyz\n"
    r2 = av.parse_cookies(ns)
    assert r2["format"] == "netscape" and r2["count"] == 1 and ".shop.io" in r2["domains"]
    r3 = av.parse_cookies("Cookie: a=1; b=2")
    assert r3["format"] == "header" and r3["count"] == 2


def test_mcp_stdio():
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "vault_totp_code", "arguments": {"secret": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"}}},
    ]
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).parent / "agent_vault_cli.py"), "mcp"],
        input="\n".join(json.dumps(m) for m in msgs) + "\n",
        capture_output=True, text=True, timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [json.loads(l) for l in proc.stdout.strip().splitlines()]
    assert len(lines) == 3
    assert lines[0]["result"]["serverInfo"]["name"] == "agent-vault-kit"
    assert len(lines[1]["result"]["tools"]) == 3
    totp_out = json.loads(lines[2]["result"]["content"][0]["text"])
    assert totp_out["ok"] and len(totp_out["code"]) == 6


if __name__ == "__main__":
    test_totp_rfc6238()
    test_pbkdf2_and_persona()
    test_cookie_parsers()
    test_mcp_stdio()
    print("AGENT_VAULT_KIT_ALL_4_TESTS_PASSED")
