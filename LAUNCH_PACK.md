# SiteBrief 402 — 一鱼三吃上架与变现执行包

## 0. 产品定位
**SiteBrief 402** 是一套零外部依赖、零第三方 API 费用（近 100% 毛利）的 **Web & B2B 商业情报引擎**，原生支持：
1. **x402 v2 Base Mainnet USDC 按次付费 API**（接入免 API Key 的 `https://facilitator.payai.network`，自动纳入 PayAI Bazaar 发现目录）
2. **Apify Store Actor（Pay-Per-Event）**（填补 Apollo 停服后 B2B 公司情报 + 技术栈 + 邮箱安全 + AI 就绪度缺口）
3. **出海/国内数字商品工具包**（含完整可自部署源码 + x402 收款中间件 + n8n 生产级 B2B 获客工作流 JSON）

---

## 轨道一：x402 Base Mainnet USDC 上线步骤（最快免 KYC 收款）

### 定价表（USDC on Base `eip155:8453`）
| 接口 | 价格 (USDC) | 对标 Bazaar 实测竞品 | 核心差异化 |
| --- | --- | --- | --- |
| `GET/POST /v1/web-markdown` | **$0.005** | `oneshotagent` ($103/月), `mrscraper` ($90/月) | 含 Token 估算、标题大纲、JSON-LD、400 不扣费 |
| `GET/POST /v1/domain-hygiene` | **$0.01** | `kadec0/domain-info` ($17/月 @ $0.02) | 半价且多出 TLS 证书、SPF/DMARC、邮箱服务商与安全头评级 |
| `GET/POST /v1/company-brief` | **$0.02** | `stableenrich` ($286/月 @ $0.15-$0.28) | 10 倍性价比，一次请求返回品牌/35+技术栈/联系渠道/AI 就绪度(`llms.txt`)/域名安全 |

### 一键部署（Render.com 免费版 / Fly.io / Railway）
1. 将本目录推送到独立 GitHub 仓库。
2. 在 Render 新建 Web Service（自动识别 `render.yaml`，已预填生产配置，切勿在生产设置 `X402_PREVIEW_TOKEN`）：
   - `X402_PAY_TO=0x62bADf599C2ff65dEB55165178d716AF42b807B1`（团队 Base Mainnet EVM 公开收款地址，收款免 Gas）
   - `PUBLIC_BASE_URL=https://<你的域名>`
   - `X402_FACILITATOR_URL=https://facilitator.payai.network`
   - `X402_NETWORK=eip155:8453`
   - `X402_ASSET=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`
3. 上线后用团队钱包对 3 个接口各发起 1 笔 `$0.005–$0.02` 真实 Base USDC 结算调用，触发 PayAI Bazaar 自动收录（约 15 分钟内出现在 `https://facilitator.payai.network/discovery/resources`）。

---

## 轨道二：Apify Store Actor 上架包（出海 B2B 复利流量池）
- **Actor 名称**：`SiteBrief B2B Company & Tech-Stack Intelligence Enricher (Zero-Browser)`
- **定价模式**：Pay-Per-Event（PPE），`$2.50 / 1,000 domains`（创作者分成 80%；因无无头浏览器，单次算力成本极低）
- **卖点文案（英文）**：
  > Stop chaining 4 expensive scrapers or paying $14k/yr for ZoomInfo. SiteBrief enriches any list of B2B domains via pure HTTP/DNS/TLS — returning company summary, 35+ tech-stack signals, public emails & socials, pricing/careers/docs URLs, SPF/DMARC/mail provider, and AI-readiness (`llms.txt` / crawler rules) at 10x speed and 1/5th the compute cost.

---

## 轨道三：数字商品上架文案包（出海 Gumroad / Lemon Squeezy + 国内小报童 / 爱发电 / 闲鱼）

### 出海版（Gumroad / Lemon Squeezy）
- **标题**：`SiteBrief 402 — Zero-API-Cost B2B Domain Intelligence Engine + x402 USDC Monetization Starter Kit (Node.js + n8n + MCP)`
- **定价阶梯**：
  - **Starter ($29)**：完整零依赖 Node 22 源码 + x402 v2 Base USDC 收款中间件 + MCP Server + 一键 Render/Docker 部署包 + 自动化测试套件
  - **Agency Commercial ($79)**：含上述全部 + Apify Actor 打包模板 + 生产级 n8n B2B ICP 自动评分获客工作流 + 商业二次开发与客户交付授权
- **核心卖点**：
  1. Zero third-party API fees (no Clearbit/Apollo/Firecrawl bills)
  2. Built-in x402 v2 Base USDC payment gateway + Bazaar auto-discovery schema
  3. Production-safe SSRF guardrails + "400 errors are never charged" middleware
  4. Drop-in n8n v4.2 workflow (no deprecated nodes) + MCP Server ready for Claude/Cursor

### 国内版（小报童 / 爱发电 / 闲鱼 / 小红书引流）
- **标题**：`【源码+n8n模板】零第三方费用 B2B 官网商业情报抓取与 AI Agent 按次收款引擎（Node22 零依赖 + x402 USDC + MCP）`
- **定价阶梯**：
  - **标准源码包（¥49）**：完整零依赖源码 + 本地 1 分钟启动脚本 + n8n 获客评分工作流 JSON + 中文部署手册
  - **出海变现全套包（¥129）**：含 x402 Base USDC 免 KYC 收款中间件 + Apify Actor 上架模板 + 商业使用授权
- **痛点钩子（小红书/即刻/V2EX 首发帖）**：
  > 外贸/B2B 客户背调还要花几百刀买 Apollo 或调一堆收费 API？我写了一套**零外部依赖、零 API 费用**的开源级域名情报引擎：输入任意公司域名，1 秒扒出技术栈（35+ 识别）、公开邮箱与社媒、定价/招聘页、SPF/DMARC 邮箱服务商、TLS 证书与 `llms.txt` AI 友好度，还顺手接好了 n8n 自动打分工作流和最新 x402 USDC 按次收款接口！
