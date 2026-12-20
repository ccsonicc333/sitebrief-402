import test from "node:test";
import assert from "node:assert/strict";
import dns from "node:dns/promises";
import http from "node:http";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import path from "node:path";

import { createRequestHandler, createServer, resolveRuntimeConfig, ROUTES } from "../src/server.mjs";
import { detectDnsSaasFootprint, isPrivateIP } from "../src/engine.mjs";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TEAM_PAY_TO = "0x62bADf599C2ff65dEB55165178d716AF42b807B1";
const QA_PREVIEW_TOKEN = "local-qa-secret-token";

async function startHttp(srv) {
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const addr = srv.address();
  return `http://127.0.0.1:${addr.port}`;
}

async function stopHttp(srv) {
  await new Promise((resolve) => srv.close(resolve));
}

// --- Primary Server Fixture (with team Base address) ---

let server;
let baseUrl;

test.before(async () => {
  server = createServer({
    payTo: TEAM_PAY_TO,
    previewToken: QA_PREVIEW_TOKEN,
  });
  baseUrl = await startHttp(server);
});

test.after(async () => {
  await stopHttp(server);
});

test("GET /health and GET / return live catalog with team Base payTo", async () => {
  const h = await fetch(`${baseUrl}/health`);
  assert.equal(h.status, 200);
  const hJson = await h.json();
  assert.equal(hJson.status, "ok");
  assert.equal(hJson.payToConfigured, true);

  const cat = await fetch(`${baseUrl}/`);
  assert.equal(cat.status, 200);
  const catJson = await cat.json();
  assert.equal(catJson.endpoints.length, 3);
  assert.equal(catJson.payment.network, "eip155:8453");
  assert.equal(catJson.payment.payTo, TEAM_PAY_TO);
});

test("x402 v2 returns HTTP 402 with valid Base64 PAYMENT-REQUIRED & Bazaar schema", async () => {
  const res = await fetch(`${baseUrl}/v1/company-brief?domain=stripe.com`);
  assert.equal(res.status, 402);

  const hdr = res.headers.get("payment-required");
  assert.ok(hdr, "Missing PAYMENT-REQUIRED header");

  const decoded = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
  assert.equal(decoded.x402Version, 2);
  assert.equal(decoded.accepts[0].scheme, "exact");
  assert.equal(decoded.accepts[0].network, "eip155:8453");
  assert.equal(decoded.accepts[0].amount, "20000");
  assert.equal(decoded.accepts[0].payTo, TEAM_PAY_TO);
  assert.equal(decoded.accepts[0].asset, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
  assert.ok(decoded.extensions.bazaar.info.input);
  assert.ok(decoded.extensions.bazaar.schema.$schema);
});

test("Regression 1: Malformed / base64('null') / v1 PAYMENT-SIGNATURE returns 400 (no crash)", async () => {
  const badHeaders = [
    Buffer.from("null").toString("base64"),
    Buffer.from("[]").toString("base64"),
    Buffer.from("123").toString("base64"),
    Buffer.from(JSON.stringify({ x402Version: 1, payload: {} })).toString("base64"),
    "not-valid-json-at-all!!!",
  ];
  for (const sig of badHeaders) {
    const res = await fetch(`${baseUrl}/v1/web-markdown`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "PAYMENT-SIGNATURE": sig,
      },
      body: JSON.stringify({ url: "https://example.com" }),
    });
    assert.equal(res.status, 400, `Expected 400 for bad PAYMENT-SIGNATURE ${sig}, got ${res.status}`);
  }

  // Legacy X-PAYMENT header is ignored under strict v2 -> returns 402 challenge
  const legacy = await fetch(`${baseUrl}/v1/web-markdown`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-PAYMENT": Buffer.from(JSON.stringify({ x402Version: 1 })).toString("base64"),
    },
    body: JSON.stringify({ url: "https://example.com" }),
  });
  assert.equal(legacy.status, 402);
});

test("Regression 2: IPv6, trailing-dot, and dual-param (domain + url) SSRF are blocked with 400 BEFORE 402", async () => {
  // Unit assertions on full IPv6 expansion
  const privateIps = [
    "::",
    "::1",
    "[::1]",
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "0:0:0:0:0:ffff:169.254.169.254",
    "0:0:0:0:0:ffff:a9fe:a9fe",
    "64:ff9b::127.0.0.1",
    "64:ff9b::10.0.0.1",
    "fc00::1",
    "fd12:3456::1",
    "fe80::1",
    "fe80::1%en0",
    "ff02::1",
    "169.254.169.254",
    "100.64.0.1",
    "198.18.0.1",
  ];
  for (const ip of privateIps) {
    assert.equal(isPrivateIP(ip), true, `Expected isPrivateIP(${ip}) === true`);
  }
  assert.equal(isPrivateIP("1.1.1.1"), false);
  assert.equal(isPrivateIP("2606:4700:4700::1111"), false);

  // HTTP-level SSRF checks on /v1/web-markdown
  const ssrfUrls = [
    "http://localhost/",
    "http://localhost./",
    "http://sub.localhost./",
    "http://127.0.0.1/",
    "http://169.254.169.254/latest/meta-data/",
    "http://[::1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://[::ffff:7f00:1]/",
    "http://[0:0:0:0:0:ffff:a9fe:a9fe]/",
    "http://[64:ff9b::127.0.0.1]/",
    "http://[fc00::1]/",
    "http://[fe80::1]/",
  ];
  for (const bad of ssrfUrls) {
    const res = await fetch(`${baseUrl}/v1/web-markdown`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: bad }),
    });
    assert.equal(res.status, 400, `Expected 400 for ${bad}, got ${res.status}`);
    const body = await res.json();
    assert.equal(body.charged, false);
  }

  // Dual-param bypass attempt: benign domain + malicious url
  const dual = await fetch(`${baseUrl}/v1/company-brief`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ domain: "stripe.com", url: "http://[::ffff:127.0.0.1]/admin" }),
  });
  assert.equal(dual.status, 400);
  const dualBody = await dual.json();
  assert.equal(dualBody.charged, false);

  // Trailing-dot domain bypass attempt
  const trailing = await fetch(`${baseUrl}/v1/domain-hygiene?domain=localhost.`);
  assert.equal(trailing.status, 400);
});

test("Regression 3: Fail-closed when X402_PAY_TO is missing/zero or network/asset mismatched", async () => {
  const zeroSrv = createServer({ payTo: "0x0000000000000000000000000000000000000000" });
  const zeroUrl = await startHttp(zeroSrv);
  try {
    const res = await fetch(`${zeroUrl}/v1/company-brief?domain=stripe.com`);
    assert.equal(res.status, 503);
    const h = await fetch(`${zeroUrl}/health`);
    assert.equal(h.status, 503);
  } finally {
    await stopHttp(zeroSrv);
  }

  const mismatchSrv = createServer({
    payTo: TEAM_PAY_TO,
    network: "eip155:8453",
    asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e", // Sepolia USDC on Mainnet -> must fail-closed
  });
  const mismatchUrl = await startHttp(mismatchSrv);
  try {
    const res = await fetch(`${mismatchUrl}/v1/company-brief?domain=stripe.com`);
    assert.equal(res.status, 503);
  } finally {
    await stopHttp(mismatchSrv);
  }

  // CLI startup refuses to boot without valid X402_PAY_TO
  const serverPath = path.resolve(__dirname, "../src/server.mjs");
  await assert.rejects(
    execFileAsync(process.execPath, [serverPath], {
      env: { ...process.env, X402_PAY_TO: "", PORT: "0" },
    }),
    (err) => err.code === 1 && /refused to start/i.test(err.stderr)
  );
});

test("Regression 4: Mock /settle abnormal responses rejected & verify -> execute -> settle order enforced", async () => {
  let settleMode = "empty-object";
  let settleCalls = 0;
  let verifyCalls = 0;

  const mockFacilitator = http.createServer((req, res) => {
    if (req.url === "/verify" && req.method === "POST") {
      verifyCalls++;
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ isValid: true, payer: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }));
    }
    if (req.url === "/settle" && req.method === "POST") {
      settleCalls++;
      if (settleMode === "empty-object") {
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({}));
      }
      if (settleMode === "invalid-json") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        return res.end("not json");
      }
      if (settleMode === "missing-tx") {
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ success: true }));
      }
      if (settleMode === "success-false") {
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ success: false, errorReason: "insufficient_funds" }));
      }
      if (settleMode === "valid") {
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end(
          JSON.stringify({
            success: true,
            transaction: "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
            network: "eip155:8453",
          })
        );
      }
    }
    res.writeHead(404);
    res.end();
  });
  const facUrl = await startHttp(mockFacilitator);

  let shouldFailHandler = false;
  const mockRoutes = {
    "/v1/web-markdown": {
      ...ROUTES["/v1/web-markdown"],
      handler: async () => {
        if (shouldFailHandler) throw new Error("Simulated upstream timeout");
        return { ok: true, markdown: "# Paid Content" };
      },
    },
  };

  const paidSrv = createServer({
    payTo: TEAM_PAY_TO,
    facilitatorUrl: facUrl,
    previewToken: "",
    routes: mockRoutes,
  });
  const paidUrl = await startHttp(paidSrv);

  const validSig = Buffer.from(
    JSON.stringify({ x402Version: 2, scheme: "exact", network: "eip155:8453", payload: { signature: "0xabc" } })
  ).toString("base64");

  try {
    // 1. Abnormal /settle responses MUST be rejected with 402 (no free bypass!)
    for (const mode of ["empty-object", "invalid-json", "missing-tx", "success-false"]) {
      settleMode = mode;
      const res = await fetch(`${paidUrl}/v1/web-markdown`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": validSig },
        body: JSON.stringify({ url: "https://example.com" }),
      });
      assert.equal(res.status, 402, `Expected 402 for settleMode=${mode}, got ${res.status}`);
    }

    // 2. Handler failure MUST NOT call /settle (never charge on upstream failure!)
    const settleBeforeFail = settleCalls;
    shouldFailHandler = true;
    settleMode = "valid";
    const failRes = await fetch(`${paidUrl}/v1/web-markdown`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": validSig },
      body: JSON.stringify({ url: "https://example.com" }),
    });
    assert.equal(failRes.status, 502);
    assert.equal(settleCalls, settleBeforeFail, "/settle must NOT be called when handler fails");

    // 3. Valid verify -> handler success -> valid settle returns 200 + PAYMENT-RESPONSE header
    shouldFailHandler = false;
    settleMode = "valid";
    const okRes = await fetch(`${paidUrl}/v1/web-markdown`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": validSig },
      body: JSON.stringify({ url: "https://example.com" }),
    });
    assert.equal(okRes.status, 200);
    assert.ok(okRes.headers.get("payment-response"), "Missing PAYMENT-RESPONSE header");
    const okJson = await okRes.json();
    assert.equal(okJson.markdown, "# Paid Content");
    assert.ok(verifyCalls >= 6);
  } finally {
    await stopHttp(paidSrv);
    await stopHttp(mockFacilitator);
  }
});

async function withLocalTunProxySupportIfDetected(fn) {
  let enabled = false;
  try {
    const rec = await dns.lookup("example.com");
    if (/^198\.(18|19)\./.test(rec.address)) {
      process.env.SITEBRIEF_ALLOW_TUN_FAKE_IP = "true";
      enabled = true;
    }
  } catch {}
  try {
    return await fn();
  } finally {
    if (enabled) delete process.env.SITEBRIEF_ALLOW_TUN_FAKE_IP;
  }
}

test("Live E2E: /v1/web-markdown on https://example.com (pinned IP HTTP)", async () => {
  await withLocalTunProxySupportIfDetected(async () => {
    const res = await fetch(`${baseUrl}/v1/web-markdown`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Preview-Token": QA_PREVIEW_TOKEN,
      },
      body: JSON.stringify({ url: "https://example.com" }),
    });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.status, 200);
    assert.match(data.metadata.title, /Example Domain/i);
    assert.ok(data.markdown.includes("documentation examples"));
    assert.ok(data.stats.estimatedTokens > 10);
  });
});

test("Live E2E: /v1/company-brief on stripe.com returns rich B2B intelligence (pinned HTTP + TLS)", async () => {
  await withLocalTunProxySupportIfDetected(async () => {
    const res = await fetch(`${baseUrl}/v1/company-brief`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Preview-Token": QA_PREVIEW_TOKEN,
      },
      body: JSON.stringify({ domain: "stripe.com" }),
    });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.domain, "stripe.com");
    assert.ok(data.company.title);
    assert.equal(data.domainHygiene.mailProvider, "Google Workspace");
    assert.equal(data.domainHygiene.dmarcPolicy, "reject");
    assert.ok(data.domainHygiene.tlsValidDays > 0);
    assert.ok(Array.isArray(data.internalSaasFootprint));
    assert.ok(typeof data.aiReadiness.score === "number");
    assert.ok(data.contentPreview.markdownExcerpt.length > 50);

    // Deterministic check on DNS TXT SaaS footprint parser
    const saas = detectDnsSaasFootprint([
      ["notion-domain-verification=abc"],
      ["linear-domain-verification=def"],
      ["openai-domain-verification=ghi"],
    ]);
    assert.deepEqual(saas, ["Notion", "Linear", "OpenAI"]);
  });
});

test("MCP JSON-RPC initialize & tools/list work cleanly", async () => {
  const initRes = await fetch(`${baseUrl}/v1/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
  });
  assert.equal(initRes.status, 200);
  const initJson = await initRes.json();
  assert.equal(initJson.result.serverInfo.name, "sitebrief-402");

  const listRes = await fetch(`${baseUrl}/v1/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
  });
  assert.equal(listRes.status, 200);
  const listJson = await listRes.json();
  assert.equal(listJson.result.tools.length, 3);
});

test("Local STDIO MCP Server responds cleanly to initialize & tools/list", async () => {
  const mcpPath = path.resolve(__dirname, "../src/mcp-stdio.mjs");
  const { spawn } = await import("node:child_process");
  const child = spawn(process.execPath, [mcpPath], { stdio: ["pipe", "pipe", "pipe"] });

  const lines = [];
  const done = new Promise((resolve, reject) => {
    let buf = "";
    child.stdout.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      const parts = buf.split("\n");
      buf = parts.pop();
      for (const p of parts) {
        if (p.trim()) lines.push(JSON.parse(p));
      }
      if (lines.length >= 2) resolve();
    });
    child.on("error", reject);
    setTimeout(() => reject(new Error("STDIO MCP timeout")), 5000);
  });

  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }) + "\n");
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) + "\n");
  child.stdin.end();
  await done;
  child.kill();

  assert.equal(lines[0].result.serverInfo.name, "sitebrief-402");
  assert.equal(lines[1].result.tools.length, 3);
});

test("PayAPI Market Canary Spec: unpaid POST/GET 402 fields, /v1/sample, 0.0.0.0/PORT=7860 & Vercel handler", async () => {
  const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

  // 1. All 3 paid routes pass PayAPI Canary spec on both unpaid POST (example body) and unpaid GET (example query)
  for (const [routePath, route] of Object.entries(ROUTES)) {
    const postRes = await fetch(`${baseUrl}${routePath}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Host": "sitebrief-402.example.com",
      },
      body: JSON.stringify(route.inputExample),
    });
    assert.equal(postRes.status, 402, `POST ${routePath} must return 402`);
    const postHeader = postRes.headers.get("payment-required");
    assert.ok(postHeader, `POST ${routePath} must include PAYMENT-REQUIRED header`);
    const postBody = await postRes.json();
    const postDecoded = JSON.parse(Buffer.from(postHeader, "base64").toString("utf8"));
    assert.deepEqual(postBody, postDecoded);
    assert.equal(postBody.x402Version, 2);
    assert.equal(postBody.resource.url, `https://sitebrief-402.example.com${routePath}`);
    const acc = postBody.accepts[0];
    assert.equal(acc.scheme, "exact");
    assert.equal(acc.network, "eip155:8453");
    assert.equal(acc.asset, BASE_USDC);
    assert.equal(acc.payTo, TEAM_PAY_TO);
    assert.equal(acc.amount, route.amountAtomic);
    assert.ok(Number(acc.amount) <= 50000, `${routePath} must stay within PayAPI $0.05 canary cap`);
    assert.equal(acc.extra.name, "USD Coin");
    assert.equal(acc.extra.version, "2");

    const qs = new URLSearchParams(
      Object.entries(route.inputExample).map(([k, v]) => [k, String(v)])
    ).toString();
    const getRes = await fetch(`${baseUrl}${routePath}?${qs}`, {
      headers: {
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Host": "sitebrief-402.example.com",
      },
    });
    assert.equal(getRes.status, 402, `GET ${routePath}?${qs} must return 402`);
    const getHeader = getRes.headers.get("payment-required");
    assert.ok(getHeader);
    const getBody = await getRes.json();
    assert.equal(getBody.resource.url, `https://sitebrief-402.example.com${routePath}?${qs}`);
    assert.equal(getBody.accepts[0].payTo, TEAM_PAY_TO);
    assert.equal(getBody.accepts[0].amount, route.amountAtomic);
  }

  // 2. Unpaid /v1/sample and per-route /v1/sample/<slug> return HTTP 200 static examples
  const allSampleRes = await fetch(`${baseUrl}/v1/sample`);
  assert.equal(allSampleRes.status, 200);
  const allSample = await allSampleRes.json();
  assert.equal(allSample.sample, true);
  assert.ok(allSample.samples["/v1/company-brief"]);

  const cbSampleRes = await fetch(`${baseUrl}/v1/sample/company-brief`);
  assert.equal(cbSampleRes.status, 200);
  const cbSample = await cbSampleRes.json();
  assert.equal(cbSample.sample, true);
  assert.equal(cbSample.route, "/v1/company-brief");
  assert.equal(cbSample.domain, "stripe.com");

  const samplePostRes = await fetch(`${baseUrl}/v1/sample`, { method: "POST" });
  assert.equal(samplePostRes.status, 405);

  // 3. Config defaults safely to 0.0.0.0, supports PORT=7860, and leaves previewToken empty when unset
  const hfCfg = resolveRuntimeConfig({ port: 7860, payTo: TEAM_PAY_TO, previewToken: "" });
  assert.equal(hfCfg.host, "0.0.0.0");
  assert.equal(hfCfg.port, 7860);
  assert.equal(hfCfg.previewToken, "");
  assert.equal(hfCfg.configError, null);

  // 4. Vercel serverless handler (pre-parsed req.body) works cleanly without stream consumption
  const vercelHandler = createRequestHandler({ payTo: TEAM_PAY_TO });
  let statusCode = 0;
  let respHeaders = {};
  let respBody = "";
  await vercelHandler(
    {
      method: "POST",
      url: "/v1/company-brief",
      headers: { host: "sitebrief.vercel.app", "x-forwarded-proto": "https" },
      body: { domain: "stripe.com" },
    },
    {
      writeHead(code, hdrs) {
        statusCode = code;
        respHeaders = hdrs;
      },
      end(chunk) {
        respBody = chunk || "";
      },
    }
  );
  assert.equal(statusCode, 402);
  assert.ok(respHeaders["PAYMENT-REQUIRED"]);
  const vercelJson = JSON.parse(respBody);
  assert.equal(vercelJson.resource.url, "https://sitebrief.vercel.app/v1/company-brief");
  assert.equal(vercelJson.accepts[0].payTo, TEAM_PAY_TO);

  const apiMod = await import("../api/index.mjs");
  assert.equal(typeof apiMod.default, "function");
});
