#!/usr/bin/env node
// Local STDIO JSON-RPC 2.0 MCP Server for Claude Desktop, Cursor, and local AI agents.
// Zero external dependencies — reuses the exact hardened SiteBrief 402 engine.
import readline from "node:readline";
import {
  analyzeCompanyBrief,
  analyzeDomainHygiene,
  extractWebMarkdown,
} from "./engine.mjs";

const TOOLS = [
  {
    name: "company_brief",
    description:
      "All-in-one B2B company & website intelligence from a domain: summary, brand palette/logo, 35+ tech-stack fingerprints, DNS TXT internal SaaS footprint (Notion/Linear/Jira/OpenAI), filtered public emails & socials, key funnel URLs, AI-readiness (llms.txt/robots.txt), and domain security hygiene.",
    inputSchema: {
      type: "object",
      properties: {
        domain: { type: "string", description: "Public company domain, e.g. stripe.com" },
        url: { type: "string", description: "Optional public http/https URL" },
      },
      required: ["domain"],
    },
    run: (args) => analyzeCompanyBrief(args),
  },
  {
    name: "web_markdown",
    description:
      "Convert any public webpage into clean LLM-ready Markdown with metadata, heading outline, JSON-LD types, and estimated token count.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Public http/https URL" },
        maxChars: { type: "number", description: "Max markdown length (default 12000)" },
      },
      required: ["url"],
    },
    run: (args) => extractWebMarkdown(args),
  },
  {
    name: "domain_hygiene",
    description:
      "Audit DNS (A/AAAA/MX/NS/TXT), RDAP registrar/expiry, pinned TLS certificate validity, SPF/DMARC/mail provider, DNS TXT SaaS footprint, and HTTP security headers grade.",
    inputSchema: {
      type: "object",
      properties: {
        domain: { type: "string", description: "Public domain name, e.g. stripe.com" },
      },
      required: ["domain"],
    },
    run: (args) => analyzeDomainHygiene(args),
  },
];

function writeMsg(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on("line", async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    return writeMsg({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
  }
  const { id, method, params = {} } = req;
  if (id === undefined) return; // JSON-RPC notification

  if (method === "initialize") {
    return writeMsg({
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
    return writeMsg({
      jsonrpc: "2.0",
      id,
      result: {
        tools: TOOLS.map(({ name, description, inputSchema }) => ({
          name,
          description,
          inputSchema,
        })),
      },
    });
  }

  if (method === "tools/call") {
    const tool = TOOLS.find((t) => t.name === params.name);
    if (!tool) {
      return writeMsg({
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Unknown tool: ${params.name}` },
      });
    }
    try {
      const data = await tool.run(params.arguments || {});
      return writeMsg({
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] },
      });
    } catch (err) {
      return writeMsg({
        jsonrpc: "2.0",
        id,
        result: { isError: true, content: [{ type: "text", text: err.message }] },
      });
    }
  }

  return writeMsg({
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  });
});
