---
name: agent-vault-kit
description: Local-first zero-trust agent vault CLI and stdio MCP server for RFC 6238 TOTP 2FA codes, PBKDF2-SHA256 password hashing, human-like persona generation, and multi-format browser cookie parsing.
---

# agent-vault-kit

Use this skill when an AI agent needs zero-leak local credential utilities without sending secrets to third-party web tools:
- `python3 agent_vault_cli.py totp <BASE32_OR_OTPAUTH>` — offline RFC 6238 6-digit TOTP codes
- `python3 agent_vault_cli.py persona --domain example.com` — realistic human persona + 20-char strong password
- `python3 agent_vault_cli.py hash-password <PASSWORD>` — PBKDF2-HMAC-SHA256 (100,000 iterations)
- `python3 agent_vault_cli.py parse-cookies cookies.json` — parse JSON / Playwright / Netscape `cookies.txt` / `Cookie:` header
- `python3 agent_vault_cli.py mcp` — stdio MCP server exposing `vault_totp_code`, `vault_generate_persona`, `vault_parse_cookies`
