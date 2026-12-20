---
title: SiteBrief 402
emoji: 🌐
colorFrom: blue
colorTo: indigo
sdk: docker
app_port: 7860
pinned: false
license: mit
short_description: Pay-per-call B2B Website, Domain & AI-Readiness Intelligence API (x402 v2 Base USDC)
---

# SiteBrief 402 — Hugging Face Spaces Docker Deployment

Copy this `README.md` and `Dockerfile.hf` (renamed to `Dockerfile`) plus `package.json` and `src/` into a Hugging Face Docker Space, then set the following Space Variables:

- `X402_PAY_TO=0x62bADf599C2ff65dEB55165178d716AF42b807B1`
- `X402_NETWORK=eip155:8453`
- `X402_ASSET=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`
- `X402_FACILITATOR_URL=https://facilitator.payai.network`
- (Optional) `PUBLIC_BASE_URL=https://<space-owner>-sitebrief-402.hf.space` (auto-detected from `Host` / `X-Forwarded-Proto` if omitted)

Leave `X402_PREVIEW_TOKEN` and `SITEBRIEF_ALLOW_TUN_FAKE_IP` unset in production.
