# SiteBrief 402
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-ccsonicc333-sitebrief-402-8e820b5e/badge.svg)](https://www.tensorblock.co/mcp/servers/github-ccsonicc333-sitebrief-402-8e820b5e)


[![CI](https://github.com/ccsonicc333/sitebrief-402/actions/workflows/ci.yml/badge.svg)](https://github.com/ccsonicc333/sitebrief-402/actions/workflows/ci.yml)
[![Official MCP Registry](https://img.shields.io/badge/MCP%20Registry-io.github.ccsonicc333%2Fsitebrief--402-blue)](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.ccsonicc333/sitebrief-402)
[![Node 22+](https://img.shields.io/badge/node-%3E%3D22-brightgreen)](https://nodejs.org)
[![x402 v2](https://img.shields.io/badge/x402-v2%20Base%20USDC-0052FF)](https://facilitator.payai.network)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success)](./package.json)

**Zero-dependency, zero-upstream-API-cost Web & B2B Intelligence Engine** built for AI Agents, RevOps pipelines, and autonomous commerce.

- **Native x402 v2 Pay-Per-Call (USDC on Base `eip155:8453`)** — Zero API keys, zero subscriptions, errors (`400` / `502`) are never charged (`verify -> execute -> settle`).
- **Native MCP Server (`POST /v1/mcp`)** — JSON-RPC 2.0 ready for Claude Desktop, Cursor, and autonomous agent frameworks.
- **Zero-Browser Pure HTTP + Pinned DNS/TLS** — Sub-second extraction with strict IPv4/IPv6 SSRF protection and DNS-rebinding TOCTOU mitigation.
- **Multi-Channel Ready** — Includes 1-click Render Blueprint (`render.yaml`), Dockerfile, Apify Store Actor manifest (`apify/`), and a production **n8n v4.2 B2B ICP Scoring workflow** (`workflows/n8n-b2b-lead-enricher.json`).

**Live Product Page:** https://ccsonicc333.github.io/sitebrief-402/

---

## One-Click Cloud Deployment (Free Tier)

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/ccsonicc333/sitebrief-402)

`render.yaml` pre-configures Base Mainnet (`eip155:8453`), Base USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`), and the zero-API-key `PayAI` public facilitator (`https://facilitator.payai.network`). Just set `PUBLIC_BASE_URL` (and your own `X402_PAY_TO` if self-hosting).

---

## Endpoints & x402 v2 Pricing (Base Mainnet USDC)

| Endpoint | Price (USDC) | Atomic Units | What It Returns |
| --- | --- | --- | --- |
| `GET/POST /v1/web-markdown` | **$0.005** | `5000` | Clean LLM-ready Markdown, metadata, heading outline, token estimate, JSON-LD types |
| `GET/POST /v1/domain-hygiene` | **$0.01** | `10000` | DNS (`A/AAAA/MX/NS/TXT`), RDAP registrar & expiry, pinned TLS cert validity, SPF/DMARC & email provider, DNS TXT SaaS footprint, HTTP security headers grade (`A`–`F`) |
| `GET/POST /v1/company-brief` | **$0.02** | `20000` | All-in-one B2B dossier: company summary, brand colors/logo, 35+ tech-stack fingerprints, **DNS TXT internal enterprise SaaS footprint** (Notion, Linear, Jira, OpenAI, etc.), filtered public emails & socials, key funnel URLs (`pricing`/`docs`/`careers`), **AI-readiness score** (`llms.txt` & AI crawler rules), and domain security hygiene |
| `POST /v1/mcp` | Free discovery | — | JSON-RPC 2.0 MCP Server (`initialize`, `tools/list`, `tools/call`) |
| `GET /` & `GET /health` | Free | — | Machine-readable x402 catalog & health check |

> **Fair Billing Guarantee:** Invalid inputs (`400`) and upstream fetch failures (`502`) never trigger `/settle`. Settlement occurs **strictly after** your data is computed and verified.

---

## Live Sample Output (`/v1/company-brief` on `stripe.com`)

```json
{
  "domain": "stripe.com",
  "company": {
    "name": "Stripe",
    "title": "Stripe | Financial Infrastructure to Grow Your Revenue",
    "jsonLdTypes": ["WebSite", "Organization"]
  },
  "internalSaasFootprint": [
    "Notion",
    "Linear",
    "Atlassian / Jira",
    "OpenAI",
    "Cloudflare",
    "Fastly",
    "Postman",
    "HackerOne",
    "DocuSign",
    "ElevenLabs"
  ],
  "aiReadiness": {
    "score": 65,
    "hasRobotsTxt": true,
    "hasLlmsTxt": true
  },
  "domainHygiene": {
    "registrar": "SafeNames Ltd.",
    "mailProvider": "Google Workspace",
    "dmarcPolicy": "reject",
    "tlsValidDays": 141,
    "securityHeadersGrade": "A"
  }
}
```

---

## Quick Start (Zero `npm install` Needed)

Requires **Node.js >= 22**.

```bash
git clone https://github.com/ccsonicc333/sitebrief-402.git
cd sitebrief-402

# Run full 9-suite E2E & security regression tests
npm test

# Start production server (requires valid non-zero EVM X402_PAY_TO)
X402_PAY_TO=0x62bADf599C2ff65dEB55165178d716AF42b807B1 \
PUBLIC_BASE_URL=https://your-domain.com \
npm start
```

### Use Locally as an MCP Server (Claude Desktop / Cursor)

**Option A — Official MCP Registry / Docker (zero clone needed):**

```json
{
  "mcpServers": {
    "sitebrief-402": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/ccsonicc333/sitebrief-402-mcp:1.0.1"]
    }
  }
}
```

**Option B — Local Node 22 STDIO (zero dependencies):**

```json
{
  "mcpServers": {
    "sitebrief-402": {
      "command": "node",
      "args": ["/path/to/sitebrief-402/src/mcp-stdio.mjs"]
    }
  }
}
```

### Try Online on Glama MCP Directory & Inspector

You can explore MCP servers on the [Glama MCP Servers Directory](https://glama.ai/mcp/servers) and inspect or test MCP tool schemas online using the [Glama MCP Inspector](https://glama.ai/mcp/inspector):

- Browse `company_brief`, `web_markdown`, and `domain_hygiene` tool schemas
- Test MCP JSON-RPC calls interactively with [MCP Inspector](https://glama.ai/mcp/inspector)
- Machine-readable summary available at [`docs/llms.txt`](https://ccsonicc333.github.io/sitebrief-402/llms.txt)

---

## Security & Production Hardening

- **Fail-Closed Payee & Asset Validation**: Refuses to boot (or returns `503`) if `X402_PAY_TO` is missing, malformed, or the zero address, or if `X402_ASSET` mismatches `X402_NETWORK`.
- **Strict x402 v2 Settlement**: Requires `x402Version === 2` on `PAYMENT-SIGNATURE`, strict `settleData.success === true`, and a valid on-chain transaction receipt before releasing paid responses.
- **Full IPv4 & IPv6 SSRF + DNS Rebinding Protection**: Expands IPv6 (`::/128`, `::1`, `::ffff:0:0/96` mapped to IPv4, `64:ff9b::/96`, `fc00::/7`, `fe80::/10`, `ff00::/8`), strips trailing dots/brackets, validates dual parameters (`domain` + `url`), and pins validated public IPs directly into HTTP and TLS socket `lookup`.

---

## Commercial License, Agency Bundle & Custom Integration

Want the **Agency Commercial Kit** (Apify Actor packaging, production n8n B2B lead-scoring pipeline, white-label rights, and priority deployment setup)?

- **Base Mainnet USDC Direct Payment Address:** `0x62bADf599C2ff65dEB55165178d716AF42b807B1`
- **Starter Kit:** `$29 USDC` (or via Releases bundle) | **Agency Commercial:** `$79 USDC`
- See [LAUNCH_PACK.md](./LAUNCH_PACK.md) for deployment & distribution details.

---

## 中文简介

**SiteBrief 402** 是一套零第三方依赖、零上游 API 费用（近 100% 毛利）的 **Web 与 B2B 商业情报引擎**：
- 输入任意公司域名，1 次请求即可提取官网摘要、35+ 技术栈、**DNS TXT 企业内部 SaaS 工具足迹**（如 Notion/Linear/Jira/OpenAI）、公开邮箱与社媒、定价/招聘/文档页、SPF/DMARC/TLS 域名安全评级与 `llms.txt` AI 友好度评分。
- 原生集成 **x402 v2 Base Mainnet USDC 按次付费网关**（对接免 API Key 的 PayAI 公共 Facilitator）、**MCP Server**、**Apify Actor** 与 **n8n v4.2 B2B 获客自动评分工作流**。
- 开箱即用，支持一键部署至 Render / Docker，9 组自动化测试与安全回归全绿通过。
