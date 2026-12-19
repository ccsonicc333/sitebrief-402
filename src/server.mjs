import crypto from "node:crypto";
import http from "node:http";
import { pathToFileURL } from "node:url";
import {
  analyzeCompanyBrief,
  analyzeDomainHygiene,
  extractWebMarkdown,
  InputError,
  normalizeDomain,
  normalizePublicUrl,
} from "./engine.mjs";
import {
  BASE_MAINNET_NETWORK,
  buildPaymentRequiredPayload,
  DEFAULT_FACILITATOR,
  isValidPayToAddress,
  resolveNetworkAsset,
  settleX402Payment,
  verifyX402Payment,
} from "./x402.mjs";

export const ROUTES = {
  "/v1/web-markdown": {
    serviceName: "Webpage to Clean LLM Markdown",
    priceUsd: "$0.005",
    amountAtomic: "5000",
    description:
      "Convert any public webpage into clean LLM-ready Markdown with metadata, heading outline, token estimate, and JSON-LD schema. Errors (400/502) are never charged.",
    tags: ["markdown", "web-read", "scraper", "llm", "content-extraction"],
    inputExample: { url: "https://example.com" },
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Public http/https URL" },
        maxChars: { type: "number", description: "Max markdown length (default 12000)" },
      },
      required: ["url"],
    },
    outputExample: {
      url: "https://example.com/",
      status: 200,
      metadata: { title: "Example Domain" },
      stats: { wordCount: 25, estimatedTokens: 39 },
      markdown: "This domain is for use in documentation examples...",
    },
    validate: (params) => {
      normalizePublicUrl(params.url);
    },
    handler: extractWebMarkdown,
  },
  "/v1/domain-hygiene": {
    serviceName: "Domain DNS, RDAP, TLS & Email Security Audit",
    priceUsd: "$0.01",
    amountAtomic: "10000",
    description:
      "Full domain hygiene check in one call: DNS (A/AAAA/MX/NS/TXT), RDAP registrar & expiry, TLS certificate validity, SPF/DMARC & email provider detection, DNS SaaS footprint, and HTTP security headers grade.",
    tags: ["domain", "dns", "rdap", "whois", "dmarc", "spf", "tls", "security"],
    inputExample: { domain: "stripe.com" },
    inputSchema: {
      type: "object",
      properties: {
        domain: { type: "string", description: "Public domain name, e.g. stripe.com" },
      },
      required: ["domain"],
    },
    outputExample: {
      domain: "stripe.com",
      emailSecurity: { mailProvider: "Google Workspace", hasSpf: true, dmarcPolicy: "reject" },
      tls: { available: true, daysRemaining: 141 },
    },
    validate: (params) => {
      normalizeDomain(params.domain);
    },
    handler: analyzeDomainHygiene,
  },
  "/v1/company-brief": {
    serviceName: "All-in-One B2B Company & Website Intelligence Brief",
    priceUsd: "$0.02",
    amountAtomic: "20000",
    description:
      "Single-call B2B company intelligence from any domain: summary, brand palette/logo, 35+ tech-stack fingerprints, DNS TXT internal SaaS footprint, public emails & socials, key funnel URLs (pricing/docs/careers), AI-readiness (llms.txt/robots.txt), and domain security hygiene.",
    tags: ["company", "enrich", "b2b", "tech-stack", "brand", "leads", "llms-txt"],
    inputExample: { domain: "stripe.com" },
    inputSchema: {
      type: "object",
      properties: {
        domain: { type: "string", description: "Company domain, e.g. stripe.com" },
        url: { type: "string", description: "Optional full URL (must be public http/https)" },
      },
      required: ["domain"],
    },
    outputExample: {
      domain: "stripe.com",
      company: { name: "Stripe", description: "Financial infrastructure to grow your revenue" },
      internalSaasFootprint: ["Notion", "Linear", "OpenAI"],
      aiReadiness: { score: 65, hasLlmsTxt: true },
    },
    validate: (params) => {
      if (!params.domain && !params.url) {
        throw new InputError("Missing required parameter: domain or url");
      }
      // Strictly validate BOTH if provided so passing benign domain cannot bypass url SSRF check
      if (params.domain !== undefined && params.domain !== "") {
        normalizeDomain(params.domain);
      }
      if (params.url !== undefined && params.url !== "") {
        normalizePublicUrl(params.url);
      }
    },
    handler: analyzeCompanyBrief,
  },
};

function timingSafeTokenMatch(expected, provided) {
  if (typeof expected !== "string" || !expected || typeof provided !== "string" || !provided) {
    return false;
  }
  const h1 = crypto.createHash("sha256").update(expected).digest();
  const h2 = crypto.createHash("sha256").update(provided).digest();
  return crypto.timingSafeEqual(h1, h2);
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-Preview-Token",
    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
    ...extraHeaders,
  });
  res.end(body);
}

async function readJsonBody(req) {
  let raw = "";
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 64_000) throw new InputError("Request body too large");
  }
  if (!raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new InputError("JSON body must be an object");
    }
    return parsed;
  } catch (err) {
    if (err instanceof InputError) throw err;
    throw new InputError("Invalid JSON request body");
  }
}

export function resolveRuntimeConfig(overrides = {}) {
  const port = Number(overrides.port ?? process.env.PORT ?? 8787);
  const publicBaseUrl = String(
    overrides.publicBaseUrl ?? process.env.PUBLIC_BASE_URL ?? `http://localhost:${port}`
  ).replace(/\/$/, "");
  const payTo = overrides.payTo !== undefined ? overrides.payTo : process.env.X402_PAY_TO || "";
  const facilitatorUrl = String(
    overrides.facilitatorUrl ?? process.env.X402_FACILITATOR_URL ?? DEFAULT_FACILITATOR
  );
  const network = String(overrides.network ?? process.env.X402_NETWORK ?? BASE_MAINNET_NETWORK);
  const explicitAsset = overrides.asset !== undefined ? overrides.asset : process.env.X402_ASSET || "";
  const previewToken =
    overrides.previewToken !== undefined
      ? overrides.previewToken
      : process.env.X402_PREVIEW_TOKEN || "";

  let asset = null;
  let configError = null;

  if (!isValidPayToAddress(payTo)) {
    configError = "Missing or invalid non-zero EVM address in X402_PAY_TO";
  } else {
    try {
      asset = resolveNetworkAsset(network, explicitAsset || undefined);
    } catch (err) {
      configError = err.message;
    }
  }

  return {
    port,
    publicBaseUrl,
    payTo,
    facilitatorUrl,
    network,
    asset,
    previewToken,
    configError,
    routes: overrides.routes || ROUTES,
  };
}

export function createServer(overrides = {}) {
  const cfg = resolveRuntimeConfig(overrides);

  function getCatalog() {
    return {
      name: "SiteBrief 402",
      version: "1.1.0",
      description:
        "Pay-per-call B2B Website, Domain & AI-Readiness Intelligence API powered by x402 v2 (USDC on Base). Zero API keys, zero subscriptions, errors (400/502) never charged.",
      payment: {
        protocol: "x402",
        version: 2,
        network: cfg.network,
        asset: cfg.asset,
        currency: "USDC",
        payTo: cfg.configError ? null : cfg.payTo,
        facilitator: cfg.facilitatorUrl,
      },
      endpoints: Object.entries(cfg.routes).map(([path, r]) => ({
        path,
        methods: ["GET", "POST"],
        priceUsd: r.priceUsd,
        amountAtomic: r.amountAtomic,
        serviceName: r.serviceName,
        description: r.description,
        tags: r.tags,
        inputExample: r.inputExample,
      })),
      mcpEndpoint: `${cfg.publicBaseUrl}/v1/mcp`,
    };
  }

  async function handleMcp(req, res) {
    let rpc;
    try {
      rpc = await readJsonBody(req);
    } catch (err) {
      return sendJson(res, 400, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: err.message },
      });
    }
    const { id = null, method, params = {} } = rpc;

    if (method === "initialize") {
      return sendJson(res, 200, {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "sitebrief-402", version: "1.1.0" },
        },
      });
    }

    if (method === "tools/list") {
      return sendJson(res, 200, {
        jsonrpc: "2.0",
        id,
        result: {
          tools: [
            {
              name: "company_brief",
              description: `${cfg.routes["/v1/company-brief"].description} (Price: $0.02 USDC via x402)`,
              inputSchema: cfg.routes["/v1/company-brief"].inputSchema,
            },
            {
              name: "web_markdown",
              description: `${cfg.routes["/v1/web-markdown"].description} (Price: $0.005 USDC via x402)`,
              inputSchema: cfg.routes["/v1/web-markdown"].inputSchema,
            },
            {
              name: "domain_hygiene",
              description: `${cfg.routes["/v1/domain-hygiene"].description} (Price: $0.01 USDC via x402)`,
              inputSchema: cfg.routes["/v1/domain-hygiene"].inputSchema,
            },
          ],
        },
      });
    }

    if (method === "tools/call") {
      if (cfg.configError) {
        return sendJson(res, 503, { error: "Service misconfigured", details: cfg.configError });
      }
      const map = {
        company_brief: "/v1/company-brief",
        web_markdown: "/v1/web-markdown",
        domain_hygiene: "/v1/domain-hygiene",
      };
      const routePath = map[params.name];
      if (!routePath) {
        return sendJson(res, 200, {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Unknown tool: ${params.name}` },
        });
      }
      const route = cfg.routes[routePath];
      const args = params.arguments || {};
      const previewOk = timingSafeTokenMatch(cfg.previewToken, req.headers["x-preview-token"]);
      if (!previewOk) {
        return sendJson(res, 200, {
          jsonrpc: "2.0",
          id,
          result: {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  error: "Payment required via HTTP x402 v2",
                  endpoint: `${cfg.publicBaseUrl}${routePath}`,
                  priceUsd: route.priceUsd,
                  network: cfg.network,
                  asset: cfg.asset,
                  payTo: cfg.payTo,
                }),
              },
            ],
          },
        });
      }
      try {
        route.validate(args);
        const data = await route.handler(args);
        return sendJson(res, 200, {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(data) }] },
        });
      } catch (err) {
        return sendJson(res, 200, {
          jsonrpc: "2.0",
          id,
          result: { isError: true, content: [{ type: "text", text: err.message }] },
        });
      }
    }

    return sendJson(res, 200, {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Unsupported method: ${method}` },
    });
  }

  return http.createServer(async (req, res) => {
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-Preview-Token",
      });
      return res.end();
    }

    let reqUrl;
    try {
      reqUrl = new URL(req.url || "/", cfg.publicBaseUrl);
    } catch {
      return sendJson(res, 400, { error: "Malformed request URL" });
    }
    const pathname = reqUrl.pathname;

    if (pathname === "/health") {
      if (cfg.configError) {
        return sendJson(res, 503, {
          status: "misconfigured",
          service: "sitebrief-402",
          error: cfg.configError,
        });
      }
      return sendJson(res, 200, {
        status: "ok",
        service: "sitebrief-402",
        network: cfg.network,
        asset: cfg.asset,
        payToConfigured: true,
        timestamp: new Date().toISOString(),
      });
    }

    if (pathname === "/" || pathname === "/.well-known/x402.json") {
      if (cfg.configError) {
        return sendJson(res, 503, { error: "Service misconfigured", details: cfg.configError });
      }
      return sendJson(res, 200, getCatalog());
    }

    if (pathname === "/v1/mcp" && req.method === "POST") {
      return handleMcp(req, res);
    }

    const route = cfg.routes[pathname];
    if (!route) {
      return sendJson(res, 404, { error: "Not Found", catalog: `${cfg.publicBaseUrl}/` });
    }
    if (req.method !== "GET" && req.method !== "POST") {
      return sendJson(res, 405, { error: "Method Not Allowed (use GET or POST)" });
    }

    // Fail-closed: NEVER emit 402 or accept traffic with missing/zero payTo or network/asset mismatch
    if (cfg.configError) {
      return sendJson(res, 503, { error: "Service misconfigured", details: cfg.configError });
    }

    // Strict x402 v2 header only (PAYMENT-SIGNATURE)
    const paymentHeader = req.headers["payment-signature"];
    const previewBypass = timingSafeTokenMatch(cfg.previewToken, req.headers["x-preview-token"]);

    // 1. Parse and validate inputs FIRST so invalid requests return 400 and are NEVER charged
    let params = {};
    try {
      if (req.method === "GET") {
        for (const [k, v] of reqUrl.searchParams.entries()) params[k] = v;
      } else {
        params = await readJsonBody(req);
      }
      const isBazaarProbe =
        req.method === "GET" &&
        Object.keys(params).length === 0 &&
        !paymentHeader &&
        !previewBypass;
      if (!isBazaarProbe) {
        route.validate(params);
      }
    } catch (err) {
      return sendJson(res, err.statusCode || 400, {
        error: err.message,
        charged: false,
        example: route.inputExample,
      });
    }

    const paymentRequiredPayload = buildPaymentRequiredPayload({
      resourceUrl: `${cfg.publicBaseUrl}${pathname}`,
      serviceName: route.serviceName,
      description: route.description,
      tags: route.tags,
      method: req.method,
      amountAtomic: route.amountAtomic,
      payTo: cfg.payTo,
      network: cfg.network,
      asset: cfg.asset,
      inputExample: route.inputExample,
      inputSchema: route.inputSchema,
      outputExample: route.outputExample,
    });
    const encoded402 = Buffer.from(JSON.stringify(paymentRequiredPayload)).toString("base64");

    // 2. Challenge with HTTP 402 if no PAYMENT-SIGNATURE header
    if (!previewBypass && !paymentHeader) {
      return sendJson(res, 402, paymentRequiredPayload, {
        "PAYMENT-REQUIRED": encoded402,
      });
    }

    // 3. Verify payment BEFORE executing handler (no free work on invalid signatures)
    let verifiedPayload = null;
    if (!previewBypass) {
      const verification = await verifyX402Payment({
        paymentHeader: String(paymentHeader),
        paymentRequirement: paymentRequiredPayload.accepts[0],
        facilitatorUrl: cfg.facilitatorUrl,
      });
      if (!verification.ok) {
        return sendJson(
          res,
          verification.status,
          verification.status === 402
            ? { ...paymentRequiredPayload, error: verification.error, details: verification.details }
            : { error: verification.error, charged: false },
          verification.status === 402 ? { "PAYMENT-REQUIRED": encoded402 } : {}
        );
      }
      verifiedPayload = verification.paymentPayload;
    }

    // 4. Execute business logic BEFORE settling (upstream failures are NEVER charged)
    let result;
    try {
      result = await route.handler(params);
    } catch (err) {
      return sendJson(res, err.statusCode || 502, {
        error: err.message || "Upstream fetch failed",
        charged: false,
      });
    }

    // 5. Settle on-chain ONLY after handler succeeded; fail-closed if settlement fails
    const responseHeaders = {};
    if (!previewBypass) {
      const settlement = await settleX402Payment({
        paymentPayload: verifiedPayload,
        paymentRequirement: paymentRequiredPayload.accepts[0],
        facilitatorUrl: cfg.facilitatorUrl,
      });
      if (!settlement.ok) {
        return sendJson(
          res,
          settlement.status,
          {
            ...paymentRequiredPayload,
            error: settlement.error,
            details: settlement.details,
          },
          settlement.status === 402 ? { "PAYMENT-REQUIRED": encoded402 } : {}
        );
      }
      responseHeaders["PAYMENT-RESPONSE"] = settlement.paymentResponseHeader;
    }

    return sendJson(res, 200, result, responseHeaders);
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const cfg = resolveRuntimeConfig();
  if (cfg.configError) {
    console.error(`[FATAL] SiteBrief 402 refused to start: ${cfg.configError}`);
    process.exit(1);
  }
  const server = createServer(cfg);
  server.listen(cfg.port, () => {
    console.log(
      `SiteBrief 402 listening on ${cfg.publicBaseUrl} (network=${cfg.network}, asset=${cfg.asset}, payTo=${cfg.payTo})`
    );
  });
}
