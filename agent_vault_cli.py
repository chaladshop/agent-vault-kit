#!/usr/bin/env python3
"""agent-vault-kit: Local-first Zero-Trust CLI & stdio MCP server for AI agents (MIT Open-Core).

Features:
- RFC 6238 TOTP 2FA code generation (pure stdlib, zero third-party leaks)
- PBKDF2-SHA256 password hashing & timing-safe verification
- Human-like persona & strong 20-char password generation
- Multi-format browser cookie parser (JSON / CDP / EditThisCookie / Netscape cookies.txt / Cookie header)
- Local stdio MCP server for Claude Code, Cursor, Gemini CLI, and Hermes Agent
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import string
import struct
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

FIRST_NAMES = [
    "alex", "maya", "liam", "nina", "ethan", "claire", "noah", "chloe",
    "lucas", "hannah", "owen", "zoe", "ryan", "emma", "daniel", "sofia",
    "kevin", "grace", "leo", "mia", "sam", "elena", "david", "ava",
]
LAST_NAMES = [
    "chen", "lin", "park", "kim", "patel", "miller", "brooks", "reed",
    "cole", "grant", "ward", "hayes", "stone", "ellis", "blake", "hart",
    "ross", "shaw", "ford", "lane", "west", "dean", "turner", "wu",
]


def compute_totp(secret_or_uri: str, period: int = 30, digits: int = 6, now_ts: int | None = None) -> dict[str, Any]:
    raw = (secret_or_uri or "").strip()
    if raw.lower().startswith("otpauth://"):
        parsed = urllib.parse.urlparse(raw)
        qs = urllib.parse.parse_qs(parsed.query)
        raw = (qs.get("secret") or [""])[0]
        if "period" in qs:
            period = int(qs["period"][0])
        if "digits" in qs:
            digits = int(qs["digits"][0])
    cleaned = re.sub(r"[^A-Z2-7]", "", raw.upper())
    if len(cleaned) < 16:
        raise ValueError("Invalid Base32 TOTP secret (need >= 16 Base32 characters)")
    pad = "=" * ((8 - len(cleaned) % 8) % 8)
    key = base64.b32decode(cleaned + pad)
    ts = int(time.time() if now_ts is None else now_ts)
    counter = ts // period
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return {
        "ok": True,
        "code": str(code_int).zfill(digits),
        "remaining": period - (ts % period),
        "period": period,
    }


def generate_password(length: int = 20) -> str:
    length = max(12, min(64, int(length)))
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*-_=+"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw) and any(c in "!@#$%^&*-_=+" for c in pw)):
            return pw


def generate_persona(domain: str = "example.com") -> dict[str, str]:
    fn = secrets.choice(FIRST_NAMES)
    ln = secrets.choice(LAST_NAMES)
    num = secrets.randbelow(90) + 10
    year = 1988 + secrets.randbelow(14)
    month = 1 + secrets.randbelow(12)
    day = 1 + secrets.randbelow(28)
    return {
        "full_name": f"{fn.title()} {ln.title()}",
        "handle": f"{fn}{ln}{num}",
        "email": f"{fn}.{ln}{num}@{domain.strip().lstrip('@')}",
        "birth_date": f"{year:04d}-{month:02d}-{day:02d}",
        "password": generate_password(20),
    }


def hash_password_pbkdf2(password: str, salt_b64: str = "", iterations: int = 100_000) -> dict[str, Any]:
    salt = base64.b64decode(salt_b64) if salt_b64 else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=32)
    return {
        "algorithm": "PBKDF2-HMAC-SHA256",
        "iterations": iterations,
        "salt_b64": base64.b64encode(salt).decode("ascii"),
        "hash_hex": dk.hex(),
    }


def verify_password_pbkdf2(password: str, salt_b64: str, expected_hex: str, iterations: int = 100_000) -> bool:
    cand = hash_password_pbkdf2(password, salt_b64=salt_b64, iterations=iterations)["hash_hex"]
    return hmac.compare_digest(cand, expected_hex)


def parse_cookies(raw_text: str) -> dict[str, Any]:
    txt = (raw_text or "").strip()
    if not txt:
        return {"ok": True, "format": "empty", "count": 0, "domains": [], "cookies": []}
    # 1. JSON array or Playwright storage_state {cookies: [...]}
    if txt.startswith("[") or txt.startswith("{"):
        try:
            obj = json.loads(txt)
            arr = obj if isinstance(obj, list) else (obj.get("cookies") if isinstance(obj, dict) else [])
            if isinstance(arr, list):
                doms = sorted({str(c.get("domain", "")).strip() for c in arr if isinstance(c, dict) and c.get("domain")})
                return {"ok": True, "format": "json", "count": len(arr), "domains": doms, "cookies": arr}
        except Exception:
            pass
    # 2. Netscape cookies.txt (7 tab-separated columns)
    netscape = []
    for line in txt.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) >= 7:
            netscape.append({
                "domain": parts[0],
                "path": parts[2],
                "secure": parts[3].upper() == "TRUE",
                "expirationDate": int(parts[4]) if parts[4].isdigit() else 0,
                "name": parts[5],
                "value": parts[6],
            })
    if netscape:
        doms = sorted({c["domain"] for c in netscape if c.get("domain")})
        return {"ok": True, "format": "netscape", "count": len(netscape), "domains": doms, "cookies": netscape}
    # 3. Raw Cookie: k=v; k2=v2 header
    hdr = []
    clean_hdr = re.sub(r"^cookie:\s*", "", txt, flags=re.I)
    for part in clean_hdr.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip():
                hdr.append({"name": k.strip(), "value": v.strip()})
    return {"ok": True, "format": "header", "count": len(hdr), "domains": [], "cookies": hdr}


MCP_TOOLS = [
    {
        "name": "vault_totp_code",
        "description": "Compute a live 6-digit RFC 6238 TOTP code locally from a Base32 secret or otpauth:// URI.",
        "inputSchema": {
            "type": "object",
            "properties": {"secret": {"type": "string", "description": "Base32 secret or otpauth://totp URI"}},
            "required": ["secret"],
        },
    },
    {
        "name": "vault_generate_persona",
        "description": "Generate a human-like identity (name, handle, email, adult DOB) and strong 20-char password.",
        "inputSchema": {
            "type": "object",
            "properties": {"domain": {"type": "string", "description": "Email domain (default example.com)"}},
        },
    },
    {
        "name": "vault_parse_cookies",
        "description": "Parse and summarize browser cookies from JSON, Playwright storage_state, Netscape cookies.txt, or Cookie header.",
        "inputSchema": {
            "type": "object",
            "properties": {"raw": {"type": "string", "description": "Raw cookie payload"}},
            "required": ["raw"],
        },
    },
]


def serve_mcp() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception:
            continue
        rid = req.get("id")
        method = req.get("method", "")
        params = req.get("params") or {}
        if method == "initialize":
            resp = {
                "jsonrpc": "2.0", "id": rid,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "agent-vault-kit", "version": "1.0.0"},
                },
            }
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": rid, "result": {"tools": MCP_TOOLS}}
        elif method == "tools/call":
            tname = params.get("name", "")
            args = params.get("arguments") or {}
            try:
                if tname == "vault_totp_code":
                    out = compute_totp(args.get("secret", ""))
                elif tname == "vault_generate_persona":
                    out = generate_persona(args.get("domain", "example.com"))
                elif tname == "vault_parse_cookies":
                    res = parse_cookies(args.get("raw", ""))
                    out = {"ok": True, "format": res["format"], "count": res["count"], "domains": res["domains"]}
                else:
                    raise ValueError(f"Unknown tool: {tname}")
                resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False)}]}}
            except Exception as e:
                resp = {"jsonrpc": "2.0", "id": rid, "result": {"isError": True, "content": [{"type": "text", "text": str(e)}]}}
        elif rid is None:
            continue
        else:
            resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agent-vault-kit", description="Local-first Zero-Trust Agent Vault CLI & MCP server")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_totp = sub.add_parser("totp", help="Generate live 6-digit RFC 6238 TOTP code locally")
    p_totp.add_argument("secret", help="Base32 secret or otpauth:// URI")

    p_per = sub.add_parser("persona", help="Generate human-like identity + strong password")
    p_per.add_argument("--domain", default="example.com")

    p_pw = sub.add_parser("hash-password", help="Hash a password with PBKDF2-HMAC-SHA256 (100k iterations)")
    p_pw.add_argument("password")

    p_ck = sub.add_parser("parse-cookies", help="Parse and summarize cookies from a file")
    p_ck.add_argument("file", help="Path to cookies JSON/Netscape/header file")

    sub.add_parser("mcp", help="Run stdio MCP server")
    args = ap.parse_args(argv)

    if args.cmd == "totp":
        print(json.dumps(compute_totp(args.secret), indent=2))
    elif args.cmd == "persona":
        print(json.dumps(generate_persona(args.domain), indent=2))
    elif args.cmd == "hash-password":
        print(json.dumps(hash_password_pbkdf2(args.password), indent=2))
    elif args.cmd == "parse-cookies":
        res = parse_cookies(Path(args.file).read_text(encoding="utf-8"))
        print(json.dumps({"ok": True, "format": res["format"], "count": res["count"], "domains": res["domains"]}, indent=2))
    elif args.cmd == "mcp":
        return serve_mcp()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
