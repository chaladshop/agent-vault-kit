# agent-vault-kit

[![Product Hunt](https://img.shields.io/badge/Product%20Hunt-agent--vault--kit-DA552F?logo=producthunt&logoColor=white)](https://www.producthunt.com/products/agent-vault-kit) [![CI](https://github.com/chaladshop/agent-vault-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/chaladshop/agent-vault-kit/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE) [![Official MCP Registry](https://img.shields.io/badge/MCP_Registry-store.chaladshop.www%2Fai--tools-0f172a)](https://registry.modelcontextprotocol.io/v0/servers?search=chaladshop)

[![agent-vault-kit 29s narrated HD demo](https://www.chaladshop.store/demos/media/demo-agent-vault-kit.gif)](https://www.chaladshop.store/demos/media/demo-agent-vault-kit.mp4)

> 🎬 **[Watch the 29-second narrated 1280×720 HD demo (with audio) ↗](https://www.chaladshop.store/demos/media/demo-agent-vault-kit.mp4)** · **[Live Storefront & SHA-256 Manifest](https://www.chaladshop.store/)**

**Local-first Zero-Trust Credential, 2FA (TOTP), & Session Utilities + stdio MCP Server for AI Agents.**

Run offline RFC 6238 2FA codes, PBKDF2-SHA256 password hashing, human-like persona generation, and multi-format browser cookie parsing (`JSON` / `Playwright` / `EditThisCookie` / `Netscape cookies.txt` / `Cookie:` header) with **zero dependencies** and **zero third-party web tools**.

> 🚀 **Want the complete `$0/month` Self-Hosted Web Vault + Chrome/Kiwi Extension + Signed Android Companion App?**
> Upgrade to the **[agent-vault-kit Pro Self-Hosted Kit ($29 one-time)](https://buy.stripe.com/dRmfZg42VcqccmKc0EcjS0b)** — or get **all 10 Pro Packs in the [All-Access Bundle ($39)](https://buy.stripe.com/4gM7sK0QJ4XKbiG2q4cjS02)**. Use code **`LAUNCH20`** at Stripe Checkout for **20% OFF**.

---

<!-- LIVE-MCP-START -->
## Try Live MCP (Zero Install)

Test the hosted Chaladshop MCP server directly in Claude Code, Cursor, or any Streamable HTTP MCP client — **no local install required** (listed in the [Official MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=chaladshop) as `store.chaladshop.www/ai-tools`):

```bash
claude mcp add --transport http chaladshop https://www.chaladshop.store/mcp
```

Or add to your Cursor / MCP client config (`https://www.chaladshop.store/mcp`, Streamable HTTP):

```json
{
  "mcpServers": {
    "chaladshop": {
      "type": "http",
      "url": "https://www.chaladshop.store/mcp"
    }
  }
}
```

Hosted tools: `estimate_context_tokens`, `audit_skill_markdown`, `calculate_storefront_fees`, `list_chaladshop_mit_tools`.
<!-- LIVE-MCP-END -->

## Install as an AI Agent Skill (Claude Code, Cursor, Gemini CLI, Hermes)

```bash
npx skills add chaladshop/agent-vault-kit --skill agent-vault-kit
```

Or clone and run directly (Python 3.10+, pure standard library):

```bash
git clone https://github.com/chaladshop/agent-vault-kit.git
cd agent-vault-kit
python3 test_agent_vault_cli.py
```

## CLI Commands (MIT Open-Source Core)

```bash
# 1. Offline RFC 6238 6-digit 2FA code (never paste Base32 seeds into public websites)
python3 agent_vault_cli.py totp "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"

# 2. Generate a human-like identity + adult DOB + strong 20-char password
python3 agent_vault_cli.py persona --domain yourdomain.com

# 3. Hash a password using PBKDF2-HMAC-SHA256 (100,000 iterations)
python3 agent_vault_cli.py hash-password "YourStrongPassword123!"

# 4. Parse JSON, Playwright storage_state, Netscape cookies.txt, or Cookie headers
python3 agent_vault_cli.py parse-cookies ./cookies.json
```

## Run as a Local stdio MCP Server

```json
{
  "mcpServers": {
    "agent-vault-kit": {
      "command": "python3",
      "args": ["/path/to/agent-vault-kit/agent_vault_cli.py", "mcp"]
    }
  }
}
```

Exposes 3 deterministic zero-leak tools:
- `vault_totp_code` — RFC 6238 TOTP generator from Base32 or `otpauth://` URI
- `vault_generate_persona` — realistic identity & 20-char password generator
- `vault_parse_cookies` — multi-format browser cookie parser & domain summary

---

## What's Inside the Optional Pro Self-Hosted Kit (`$29` · `$23.20` w/ `LAUNCH20` · `$0/mo` Infra)

![agent-vault-kit Pro Self-Hosted Web Vault (synthetic demo fixture)](docs/preview-vault-dark.png)

*Real screenshot of the self-hosted Web Vault UI included in `agent-vault-kit-pro-v1.0.0.zip` (`24` files · `90.4 KB` · `5,901` LOC · synthetic demo fixture `demo@acme.dev`).*

- **Cloudflare Workers + D1 Edge Backend:** AES-256-GCM encrypted browser cookie & mobile device fingerprint storage with AAD account binding
- **Google Cloud Secret Manager + Supabase RLS Integration:** Fail-closed per-account & per-provider access control (`Password` / `Email OTP Reset` / `Google` / `GitHub`), RFC 6238 Admin 2FA (`HTTP 428` gate + 8 recovery codes), and stealth no-index login portal
- **Chrome / Edge / Kiwi Mobile Manifest V3 Extension:** 1-click capture of all cookies (`HttpOnly`/`Secure`) + WebGL/screen/timezone/UA fingerprint directly into your vault
- **Native Android Companion App Source (Java / Android SDK 34):** 1-tap hardware fingerprint reader + built-in WebView cookie capture + build script
- **10-Minute `PRO_QUICKSTART.md` Deployment Guide** · **14-day no-questions refund (`support@chaladshop.store`)**

👉 **[Buy Self-Hosted Vault Kit ($29 — $23.20 with `LAUNCH20`)](https://buy.stripe.com/dRmfZg42VcqccmKc0EcjS0b)** · **[All 10 Pro Packs Bundle ($39 — $31.20 w/ `LAUNCH20`, $3.12/tool)](https://buy.stripe.com/4gM7sK0QJ4XKbiG2q4cjS02)** · **[Live Storefront & Exact SHA-256 Manifest](https://www.chaladshop.store)**

## License

MIT © 2026 [Chaladshop AI Tools](https://www.chaladshop.store)

---

If this saves you time or fees, a star helps other developers find it.
