# SiteBrief 402 — 多平台一键发帖种草内容包（实测数据驱动）

> 使用说明：等 Render 公网 API 域名上线后，将文中的 `<YOUR_RENDER_URL>` 替换为真实公网域名即可直接发布；即使在公网 API 之前，也可直接带 GitHub + GitHub Pages 链接首发导流。

---

## 1. X (Twitter) 英文开发者长推（Thread，3 条）

**Tweet 1 (Hook)**
Stop paying $100+/mo for Apollo, Clearbit & Firecrawl just to give your AI agent basic company context.

I built **SiteBrief 402** — a zero-dependency Node 22 B2B & Web Intelligence engine + MCP server that runs on pure HTTP/DNS/TLS and bills **$0.005–$0.02/call in Base USDC via x402 v2**.

Zero API keys. Zero upstream API bills. 100% deterministic. 🧵👇

**Tweet 2 (Live Proof on `stripe.com`)**
One single call to `/v1/company-brief` on `stripe.com` returns:
- 15 **internal SaaS tools** extracted from DNS TXT records (Notion, Linear, Jira, OpenAI, Postman, HackerOne, DocuSign...) — invisible in public HTML
- `llms.txt` + AI crawler readiness score (65/100)
- Google Workspace + DMARC `reject` + TLS 141 days left + Security Headers Grade `A`
- Clean Markdown + funnel URLs (`/pricing`, `/docs`, `/careers`)

All without spinning up a single headless browser.

**Tweet 3 (CTA + Security)**
Production-hardened with full IPv4/IPv6 SSRF blocking, pinned DNS/TLS lookups (no DNS rebinding), and fair billing (`verify -> execute -> settle` — 400/502 errors are never charged).

- Live docs & Starter Kit: https://ccsonicc333.github.io/sitebrief-402/
- GitHub (0 deps, 10/10 tests, local STDIO MCP + n8n v4.2 workflow): https://github.com/ccsonicc333/sitebrief-402
- Live x402 API: `<YOUR_RENDER_URL>`

#x402 #MCP #Base #AIAgents #BuildInPublic

---

## 2. Reddit 技术社区贴（适配 `r/n8n` / `r/LocalLLaMA` / `r/SideProject`）

**Title:** I built a zero-dependency B2B domain intelligence engine + MCP server + n8n workflow (replaces Clearbit/Firecrawl with pure HTTP/DNS/TLS + optional x402 USDC billing)

**Body:**
After Apollo deprecated a bunch of scrapers and watching headless browser bills pile up in n8n workflows, I wanted a fast, deterministic intelligence endpoint with **zero external API costs**.

**What it does (one call, zero npm dependencies on Node 22):**
- **HTML -> Clean LLM Markdown** (`/v1/web-markdown`): strips nav/footer/scripts, outputs metadata, heading outline, JSON-LD types, and token estimate.
- **Domain Hygiene** (`/v1/domain-hygiene`): parallel DNS, RDAP registrar/expiry, pinned TLS certificate check, SPF/DMARC/mail provider, and A–F security header grading.
- **All-in-One Company Brief** (`/v1/company-brief`): combines 35+ frontend/SaaS tech fingerprints + **DNS TXT internal SaaS verification detection** (spots Notion, Linear, Jira, OpenAI, HubSpot, etc. even when they aren't in the HTML) + `llms.txt` / AI crawler readiness audit.

**Security & Packaging:**
- Full IPv4 + expanded IPv6 SSRF protection (`::ffff:0:0/96`, `64:ff9b::/96`, `fc00::/7`, `fe80::/10`) + pinned-IP HTTP/TLS sockets to prevent DNS rebinding TOCTOU.
- Works locally as a free **STDIO MCP server** for Claude Desktop / Cursor (`node src/mcp-stdio.mjs`), or hosted with **x402 v2 Base USDC** per-call billing (`verify -> execute -> settle`, errors never charged).
- Includes a drop-in **n8n v4.2 B2B ICP scoring workflow JSON** (zero deprecated nodes).

Repo & live demo output: https://github.com/ccsonicc333/sitebrief-402
Landing page: https://ccsonicc333.github.io/sitebrief-402/

Happy to take feedback on extra DNS/tech-stack signatures to add!

---

## 3. 小红书爆款种草贴（中文·外贸/B2B 增长/独立开发者赛道）

**标题（备选 3 选 1）**：
1. `外贸/B2B 背调别再买几百刀的 Apollo 了！1 行命令 1 秒扒出对方内部用的 15 款 SaaS 工具`
2. `0 依赖 0 API 费用！我用 Node 写了套 AI Agent 商业情报引擎，还顺手接了 USDC 按次收款`
3. `不用无头浏览器！做 n8n 获客工作流必备的零成本官网情报插件（附实测结果）`

**正文**：
做外贸开发客户、B2B 销售背调或者搭 n8n 自动化获客流程，最肉疼的就是：
❌ 调 Apollo / Clearbit / Firecrawl 每个月动辄几百美金
❌ 跑无头浏览器又慢又吃内存，动不动还报错

我直接用纯 Node 22 搓了一套 **零外部依赖、零上游 API 费用** 的商业情报引擎 **SiteBrief 402**，刚刚拿 `stripe.com` 实测了一把，1 次请求直接扒出：
✅ **内部隐藏 SaaS 工具栈（15 款！）**：直接从 DNS TXT 验权记录里挖出对方内部在用 Notion、Linear、Atlassian/Jira、OpenAI、Postman、DocuSign、HackerOne……这些在网页源码里根本看不到！
✅ **AI 友好度评分**：直接查有没有 `/llms.txt` 和 AI 爬虫策略（`stripe.com` 实测 65 分，已有 `llms.txt`）
✅ **邮箱与域名安全**：Google Workspace 识别、DMARC 策略（`reject`）、TLS 证书剩余天数（141 天）、HTTP 安全头 A 级评级
✅ **官网关键漏斗页 + 干净 Markdown**：自动提取 `/pricing`、`/docs`、`/careers` 和过滤掉假邮箱的公开联系方式

更香的是它一套代码能直接当：
1️⃣ Claude Desktop / Cursor 的本地 **MCP 工具**
2️⃣ **n8n v4.2 B2B 客户自动打分工作流**（无报错旧节点，导入就能跑）
3️⃣ 支持最新 **x402 v2（Base USDC）按次自动收款 API**（$0.005–$0.02/次，400/502 报错不扣费）

开源地址与开箱即用整合包（含源码 + n8n 模板 + 一键部署脚本）已整理好，评论区扣 **「情报引擎」** 或看主页链接自取！
#独立开发者 #B2B获客 #n8n工作流 #MCP #AI智能体 #外贸工具 #出海搞钱

---

## 4. 掘金 / V2EX 硬核技术拆解帖

**标题**：`用零依赖 Node 22 实现一个 x402 v2（Base USDC）按次付费 + MCP 商业情报 API：踩坑 SSRF、DNS 重绑定与先验签后结算`

**正文框架（可直接发布）**：
1. **背景**：AI Agent 正在从订阅制 API 转向 HTTP 402 按次微支付（x402 v2 + Base USDC）。实测 x402 Bazaar 近 30 天链上数据后，发现排除刷量盘，真实稳定付费的头部需求集中在 **Web-to-Markdown** 和 **B2B 域名/公司情报**。
2. **核心架构（零外部依赖）**：
   - `src/engine.mjs`：纯原生 `http/https/dns/tls/zlib` 实现网页转 Markdown、35+ 技术栈识别、RDAP、SPF/DMARC，以及一个实战很实用的技巧——**解析 DNS TXT 域名验证记录识别企业内部 SaaS 足迹**（实测对 `stripe.com` 挖出 15 个内部 SaaS 工具）。
   - `src/x402.mjs`：对接免 API Key 的 PayAI 公共 Facilitator，返回标准 Base64 `PAYMENT-REQUIRED` + Bazaar JSON Schema 2020-12。
   - `src/mcp-stdio.mjs` + `POST /v1/mcp`：同时支持本地 STDIO MCP 与远程 HTTP MCP。
3. **上线前修掉的 6 个硬核安全/支付坑（干货重点）**：
   - `/settle` 必须 fail-closed 严格校验 `success === true` 且含有效交易哈希，防止异常响应免费绕过；
   - 支付顺序必须为 **`/verify` → 执行业务 → 成功后 `/settle`**，确保上游超时（502）绝不扣买家 USDC；
   - 禁止静默回退到零地址 `0x000...000`，强制校验 `X402_NETWORK` 与 USDC 合约地址匹配；
   - IPv6 完整展开（覆盖 `::ffff:0:0/96`、`64:ff9b::/96`、`fc00::/7`、`fe80::/10` 等）+ 去尾点 + 双参联合校验；
   - HTTP 与 TLS 均注入已校验公网 IP 的 **pinned `lookup`**，彻底堵死 DNS Rebinding TOCTOU 与 `169.254.169.254.nip.io`。
4. **项目与体验链接**：
   - GitHub（CI 10/10 全绿）：https://github.com/ccsonicc333/sitebrief-402
   - 产品介绍页：https://ccsonicc333.github.io/sitebrief-402/
   - 在线公网 x402 接口：`<YOUR_RENDER_URL>`
