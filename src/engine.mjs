import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import zlib from "node:zlib";

const USER_AGENT =
  "SiteBrief402/1.0 (+https://sitebrief.dev; AI-Agent-Intelligence-Engine)";
const DEFAULT_TIMEOUT_MS = 10000;
const MAX_BODY_BYTES = 1_500_000; // 1.5 MB cap

export class InputError extends Error {
  constructor(message) {
    super(message);
    this.name = "InputError";
    this.statusCode = 400;
  }
}

// --- Strict IPv4 / IPv6 SSRF Protection & Pinned DNS Lookup ---

function stripBracketsAndZone(raw) {
  let s = String(raw || "").trim();
  if (s.startsWith("[") && s.endsWith("]")) {
    s = s.slice(1, -1);
  }
  const pct = s.indexOf("%");
  if (pct !== -1) s = s.slice(0, pct);
  return s;
}

export function expandIPv6(raw) {
  const ip = stripBracketsAndZone(raw).toLowerCase();
  if (!net.isIPv6(ip)) return null;

  // Handle embedded IPv4 tail (e.g. ::ffff:127.0.0.1 or 64:ff9b::10.0.0.1)
  let normalized = ip;
  const lastColon = normalized.lastIndexOf(":");
  const tail = normalized.slice(lastColon + 1);
  if (tail.includes(".")) {
    if (!net.isIPv4(tail)) return null;
    const octets = tail.split(".").map(Number);
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const parts = normalized.split("::");
  if (parts.length > 2) return null;

  const left = parts[0] ? parts[0].split(":").filter(Boolean) : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(":").filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (parts.length === 1 && missing !== 0) return null;
  if (missing < 0) return null;

  const fullHex = [...left, ...Array(missing).fill("0"), ...right];
  if (fullHex.length !== 8) return null;

  const groups = fullHex.map((g) => parseInt(g, 16));
  if (groups.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)) return null;
  return groups;
}

function isPrivateIPv4(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true; // 0/8, 10/8, 127/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 Link-local / Cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF / TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) {
    // RFC 2544 benchmark range is blocked by default in production;
    // explicit local-only opt-in for macOS/desktop TUN Fake-IP proxies during local QA.
    return process.env.SITEBRIEF_ALLOW_TUN_FAKE_IP !== "true";
  }
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // Multicast & Reserved
  return false;
}

export function isPrivateIP(raw) {
  const ip = stripBracketsAndZone(raw);
  if (!net.isIP(ip)) return true;
  if (net.isIPv4(ip)) return isPrivateIPv4(ip);

  const g = expandIPv6(ip);
  if (!g) return true;

  // ::/128 (unspecified) and ::1/128 (loopback)
  const first7Zero = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0;
  if (first7Zero && (g[7] === 0 || g[7] === 1)) return true;

  // ::ffff:0:0/96 (IPv4-mapped IPv6) -> map back to IPv4 and check ALL IPv4 private ranges
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
    const v4 = `${(g[6] >> 8) & 0xff}.${g[6] & 0xff}.${(g[7] >> 8) & 0xff}.${g[7] & 0xff}`;
    return isPrivateIPv4(v4);
  }

  // ::/96 deprecated IPv4-compatible addresses
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) {
    return true;
  }

  // 64:ff9b::/96 (NAT64 well-known prefix) and 64:ff9b:1::/48 (local-use NAT64)
  if (g[0] === 0x0064 && g[1] === 0xff9b && ((g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) || g[2] === 0x0001)) {
    return true;
  }

  // fc00::/7 (Unique Local Address)
  if ((g[0] & 0xfe00) === 0xfc00) return true;
  // fe80::/10 (Link-Local) and fec0::/10 (Deprecated Site-Local)
  if ((g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xffc0) === 0xfec0) return true;
  // ff00::/8 (Multicast)
  if ((g[0] & 0xff00) === 0xff00) return true;
  // 100::/64 (Discard-Only) & 2001:db8::/32 (Documentation)
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true;
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true;

  return false;
}

function isBlockedHostname(rawHost) {
  const bare = stripBracketsAndZone(rawHost).toLowerCase().replace(/\.+$/, "");
  if (!bare) return true;
  if (
    bare === "localhost" ||
    bare.endsWith(".localhost") ||
    bare.endsWith(".local") ||
    bare.endsWith(".internal") ||
    bare.endsWith(".home.arpa")
  ) {
    return true;
  }
  if (net.isIP(bare)) {
    return isPrivateIP(bare);
  }
  return false;
}

export function normalizeDomain(raw) {
  if (!raw || typeof raw !== "string") {
    throw new InputError("Missing required parameter: domain");
  }
  let cleaned = raw.trim().toLowerCase();
  cleaned = cleaned.replace(/^https?:\/\//, "");
  cleaned = cleaned.split("/")[0].split("?")[0].split("#")[0];
  cleaned = stripBracketsAndZone(cleaned).replace(/:\d+$/, "").replace(/\.+$/, "");

  if (
    !cleaned ||
    isBlockedHostname(cleaned) ||
    net.isIP(cleaned) ||
    !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
      cleaned
    )
  ) {
    throw new InputError(`Invalid public domain: ${raw}`);
  }
  return cleaned;
}

export function normalizePublicUrl(raw) {
  if (!raw || typeof raw !== "string") {
    throw new InputError("Missing required parameter: url");
  }
  let candidate = raw.trim();
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = `https://${candidate}`;
  }
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new InputError(`Invalid URL: ${raw}`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new InputError("Only http:// and https:// URLs are supported");
  }
  const bareHost = stripBracketsAndZone(parsed.hostname).toLowerCase().replace(/\.+$/, "");
  if (!bareHost || isBlockedHostname(bareHost)) {
    throw new InputError(`Private or local host blocked: ${parsed.hostname}`);
  }
  return parsed.toString();
}

// Resolve DNS once, validate EVERY returned IP is public, and return a pinned record
async function resolveAndPinPublicHost(rawHostname) {
  const bare = stripBracketsAndZone(rawHostname).toLowerCase().replace(/\.+$/, "");
  if (!bare || isBlockedHostname(bare)) {
    throw new InputError(`Blocked private or local host: ${rawHostname}`);
  }
  if (net.isIP(bare)) {
    if (isPrivateIP(bare)) {
      throw new InputError(`Blocked private IP: ${bare}`);
    }
    return { address: bare, family: net.isIPv6(bare) ? 6 : 4, all: [{ address: bare, family: net.isIPv6(bare) ? 6 : 4 }] };
  }

  let records;
  try {
    records = await dns.lookup(bare, { all: true, verbatim: false });
  } catch {
    throw new Error(`DNS resolution failed for ${bare}`);
  }
  if (!records || !records.length) {
    throw new Error(`No DNS records found for ${bare}`);
  }
  for (const r of records) {
    if (isPrivateIP(r.address)) {
      throw new InputError(`Host resolves to private or reserved IP: ${bare}`);
    }
  }
  // Prefer IPv4 first for broader compatibility, fallback to first public IPv6
  const chosen = records.find((r) => r.family === 4) || records[0];
  return { address: chosen.address, family: chosen.family, all: records };
}

function makePinnedLookup(pinned) {
  return (_hostname, options, callback) => {
    const cb = typeof options === "function" ? options : callback;
    const opts = typeof options === "object" && options !== null ? options : {};
    if (opts.all) {
      return cb(null, [{ address: pinned.address, family: pinned.family }]);
    }
    return cb(null, pinned.address, pinned.family);
  };
}

function decompressStream(res) {
  const enc = (res.headers["content-encoding"] || "").toLowerCase().trim();
  if (enc === "gzip") return res.pipe(zlib.createGunzip());
  if (enc === "deflate") return res.pipe(zlib.createInflate());
  if (enc === "br") return res.pipe(zlib.createBrotliDecompress());
  return res;
}

// Pinned-IP HTTP/HTTPS request — completely eliminates DNS rebinding TOCTOU
function pinnedRequestOnce(urlStr, pinned, timeoutMs) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const isHttps = parsed.protocol === "https:";
    const mod = isHttps ? https : http;
    const bareHost = stripBracketsAndZone(parsed.hostname).replace(/\.+$/, "");

    const req = mod.request(
      {
        protocol: parsed.protocol,
        hostname: bareHost,
        port: parsed.port || (isHttps ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: "GET",
        servername: isHttps && !net.isIP(bareHost) ? bareHost : undefined,
        lookup: makePinnedLookup(pinned),
        headers: {
          Host: parsed.host,
          "User-Agent": USER_AGENT,
          Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.5",
          "Accept-Language": "en-US,en;q=0.9",
          "Accept-Encoding": "gzip, deflate, br",
        },
        timeout: timeoutMs,
      },
      (res) => {
        const headersObj = {};
        for (const [k, v] of Object.entries(res.headers)) {
          headersObj[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : v || "";
        }

        if (res.statusCode >= 300 && res.statusCode < 400 && headersObj.location) {
          res.resume();
          return resolve({
            status: res.statusCode,
            headers: headersObj,
            body: "",
            bytes: 0,
            truncated: false,
          });
        }

        const stream = decompressStream(res);
        const chunks = [];
        let total = 0;
        let truncated = false;
        let done = false;

        const finish = () => {
          if (done) return;
          done = true;
          const buf = Buffer.concat(chunks);
          resolve({
            status: res.statusCode || 0,
            headers: headersObj,
            body: buf.toString("utf8"),
            bytes: buf.byteLength,
            truncated,
          });
        };

        stream.on("data", (chunk) => {
          if (done) return;
          total += chunk.byteLength;
          if (total > MAX_BODY_BYTES) {
            const keep = chunk.byteLength - (total - MAX_BODY_BYTES);
            if (keep > 0) chunks.push(chunk.subarray(0, keep));
            truncated = true;
            stream.destroy();
            res.destroy();
            finish();
            return;
          }
          chunks.push(chunk);
        });
        stream.on("end", finish);
        stream.on("close", finish);
        stream.on("error", (err) => {
          if (!done) {
            done = true;
            reject(err);
          }
        });
      }
    );

    req.on("timeout", () => {
      req.destroy(new Error(`Request timed out after ${timeoutMs}ms`));
    });
    req.on("error", reject);
    req.end();
  });
}

async function safeFetch(url, { timeoutMs = DEFAULT_TIMEOUT_MS, maxRedirects = 5 } = {}) {
  let currentUrl = normalizePublicUrl(url);
  const redirects = [];

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const parsed = new URL(currentUrl);
    const pinned = await resolveAndPinPublicHost(parsed.hostname);
    const res = await pinnedRequestOnce(currentUrl, pinned, timeoutMs);

    if (res.status >= 300 && res.status < 400 && res.headers.location) {
      const nextUrl = new URL(res.headers.location, currentUrl).toString();
      redirects.push({ status: res.status, from: currentUrl, to: nextUrl });
      currentUrl = normalizePublicUrl(nextUrl);
      continue;
    }

    return {
      url: currentUrl,
      status: res.status,
      contentType: res.headers["content-type"] || "",
      headers: res.headers,
      redirects,
      body: res.body,
      bytes: res.bytes,
      truncated: res.truncated,
    };
  }
  throw new Error("Too many redirects");
}

// --- HTML Parsing & Clean Markdown Conversion ---

function decodeEntities(str) {
  return str
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
      try {
        return String.fromCodePoint(parseInt(hex, 16));
      } catch {
        return "";
      }
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      try {
        return String.fromCodePoint(parseInt(dec, 10));
      } catch {
        return "";
      }
    });
}

function stripTags(html) {
  return decodeEntities(html.replace(/<[^>]+>/g, " "))
    .replace(/[ \t]+/g, " ")
    .trim();
}

function extractMeta(html, baseUrl) {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? stripTags(titleMatch[1]) : null;

  const langMatch = html.match(/<html[^>]*\slang=(?:["']([^"']+)["']|([a-zA-Z-]+))/i);
  const lang = langMatch ? (langMatch[1] || langMatch[2]).trim() : null;

  const meta = {};
  const metaRegex = /<meta\s+([^>]+)>/gi;
  let m;
  while ((m = metaRegex.exec(html)) !== null) {
    const attrs = m[1];
    const nameMatch = attrs.match(/(?:name|property)=["']([^"']+)["']/i);
    const contentMatch = attrs.match(/content=["']([^"']*)["']/i);
    if (nameMatch && contentMatch) {
      meta[nameMatch[1].toLowerCase()] = decodeEntities(contentMatch[1].trim());
    }
  }

  let canonical = null;
  const canonicalMatch = html.match(
    /<link[^>]+rel=["']canonical["'][^>]+href=["']([^"']+)["']/i
  );
  if (canonicalMatch) {
    try {
      canonical = new URL(canonicalMatch[1], baseUrl).toString();
    } catch {}
  }

  let favicon = null;
  const iconMatch = html.match(
    /<link[^>]+rel=["'][^"']*icon[^"']*["'][^>]+href=["']([^"']+)["']/i
  );
  if (iconMatch) {
    try {
      favicon = new URL(iconMatch[1], baseUrl).toString();
    } catch {}
  }

  const jsonLdTypes = [];
  const jsonLdRegex =
    /<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  while ((m = jsonLdRegex.exec(html)) !== null) {
    try {
      const parsed = JSON.parse(m[1].trim());
      const items = Array.isArray(parsed)
        ? parsed
        : parsed["@graph"] && Array.isArray(parsed["@graph"])
          ? parsed["@graph"]
          : [parsed];
      for (const item of items) {
        if (item && item["@type"]) {
          const types = Array.isArray(item["@type"])
            ? item["@type"]
            : [item["@type"]];
          jsonLdTypes.push(...types);
        }
      }
    } catch {}
  }

  return {
    title: title || meta["og:title"] || null,
    description:
      meta["description"] ||
      meta["og:description"] ||
      meta["twitter:description"] ||
      null,
    lang,
    canonical,
    favicon,
    ogImage: meta["og:image"]
      ? (() => {
          try {
            return new URL(meta["og:image"], baseUrl).toString();
          } catch {
            return meta["og:image"];
          }
        })()
      : null,
    themeColor: meta["theme-color"] || null,
    siteName: meta["og:site_name"] || null,
    generator: meta["generator"] || null,
    jsonLdTypes: [...new Set(jsonLdTypes)].slice(0, 15),
  };
}

function htmlToMarkdown(html, baseUrl) {
  let working = html;
  const bodyMatch = html.match(/<body[^>]*>([\s\S]*?)<\/body>/i);
  if (bodyMatch) working = bodyMatch[1];

  working = working
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<(script|style|noscript|svg|iframe|template)[^>]*>[\s\S]*?<\/\1>/gi, "")
    .replace(/<(nav|footer|aside)[^>]*>[\s\S]*?<\/\1>/gi, "\n");

  const headings = [];
  working = working.replace(/<h([1-6])[^>]*>([\s\S]*?)<\/h\1>/gi, (_, lvl, inner) => {
    const text = stripTags(inner);
    if (!text) return "\n";
    headings.push({ level: Number(lvl), text });
    return `\n\n${"#".repeat(Number(lvl))} ${text}\n\n`;
  });

  working = working.replace(/<pre[^>]*>([\s\S]*?)<\/pre>/gi, (_, inner) => {
    const code = decodeEntities(inner.replace(/<[^>]+>/g, "")).trim();
    return `\n\n\`\`\`\n${code}\n\`\`\`\n\n`;
  });

  working = working.replace(
    /<a[^>]+href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi,
    (_, href, inner) => {
      const label = stripTags(inner);
      if (!label) return "";
      if (href.startsWith("javascript:") || href.startsWith("#")) return label;
      try {
        const abs = new URL(href, baseUrl).toString();
        return `[${label}](${abs})`;
      } catch {
        return label;
      }
    }
  );

  working = working
    .replace(/<li[^>]*>([\s\S]*?)<\/li>/gi, (_, inner) => `\n- ${stripTags(inner)}`)
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|section|article|tr|blockquote|header)>/gi, "\n\n")
    .replace(/<hr\s*\/?>/gi, "\n---\n")
    .replace(/<[^>]+>/g, " ");

  const markdown = decodeEntities(working)
    .split("\n")
    .map((line) => line.replace(/[ \t]+/g, " ").trim())
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  return { markdown, headings: headings.slice(0, 40) };
}

function extractLinksAndContacts(html, baseUrl) {
  const baseHost = new URL(baseUrl).hostname.replace(/^www\./, "");
  const socials = {};
  const keyPages = {};
  const externalDomains = new Set();

  const socialPatterns = [
    ["x", /^https?:\/\/(?:www\.)?(?:x\.com|twitter\.com)\/[a-zA-Z0-9_]{1,30}\/?$/i],
    ["github", /^https?:\/\/(?:www\.)?github\.com\/[a-zA-Z0-9_-]{1,50}\/?$/i],
    ["linkedin", /^https?:\/\/(?:www\.)?linkedin\.com\/(?:company|in)\/[^/?#]+/i],
    ["discord", /^https?:\/\/(?:www\.)?(?:discord\.gg|discord\.com\/invite)\/[^/?#]+/i],
    ["youtube", /^https?:\/\/(?:www\.)?youtube\.com\/(?:@|channel\/|c\/)[^/?#]+/i],
    ["telegram", /^https?:\/\/(?:www\.)?(?:t\.me|telegram\.me)\/[^/?#]+/i],
  ];

  const keyPagePatterns = [
    ["pricing", /\/(pricing|plans|billing)(\/|$)/i],
    ["docs", /\/(docs|documentation|developers|api|reference)(\/|$)/i],
    ["careers", /\/(careers|jobs|hiring|join-us)(\/|$)/i],
    ["blog", /\/(blog|news|articles|changelog|updates)(\/|$)/i],
    ["contact", /\/(contact|support|help|demo)(\/|$)/i],
    ["security", /\/(security|trust|compliance)(\/|$)/i],
    ["privacy", /\/(privacy|privacy-policy)(\/|$)/i],
    ["terms", /\/(terms|tos|terms-of-service)(\/|$)/i],
  ];

  const hrefRegex = /href=["']([^"']+)["']/gi;
  let m;
  while ((m = hrefRegex.exec(html)) !== null) {
    const raw = m[1].trim();
    if (!raw || raw.startsWith("#") || raw.startsWith("javascript:") || raw.startsWith("mailto:")) continue;
    let abs;
    try {
      abs = new URL(raw, baseUrl).toString();
    } catch {
      continue;
    }

    for (const [k, re] of socialPatterns) {
      if (!socials[k] && re.test(abs)) {
        socials[k] = abs;
      }
    }

    try {
      const u = new URL(abs);
      const h = u.hostname.replace(/^www\./, "");
      if (h === baseHost || h.endsWith(`.${baseHost}`)) {
        for (const [k, re] of keyPagePatterns) {
          if (!keyPages[k] && re.test(u.pathname)) {
            keyPages[k] = abs;
          }
        }
      } else {
        externalDomains.add(h);
      }
    } catch {}
  }

  const emailRegex = /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g;
  const emailMatches = html.match(emailRegex) || [];
  const emails = [
    ...new Set(
      emailMatches
        .map((e) => e.toLowerCase())
        .filter(
          (e) =>
            !e.endsWith(".png") &&
            !e.endsWith(".jpg") &&
            !e.endsWith(".jpeg") &&
            !e.endsWith(".svg") &&
            !e.endsWith(".webp") &&
            !e.endsWith(".gif") &&
            !e.includes("example.com") &&
            !e.includes("sentry.io") &&
            !e.includes("wixpress.com") &&
            !e.includes("@errors.") &&
            !/^[0-9a-f]{20,}@/.test(e) &&
            e.length < 80
        )
    ),
  ].slice(0, 10);

  const colorMatches = html.match(/#(?:[0-9a-fA-F]{6})\b/g) || [];
  const freq = new Map();
  for (const hex of colorMatches) {
    const upper = hex.toUpperCase();
    if (upper === "#FFFFFF" || upper === "#000000" || upper === "#F5F5F5" || upper === "#EEEEEE") continue;
    freq.set(upper, (freq.get(upper) || 0) + 1);
  }
  const brandColors = [...freq.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([c]) => c);

  return {
    emails,
    socials,
    keyPages,
    brandColors,
    externalLinkDomainsCount: externalDomains.size,
  };
}

function detectTechStack(html, headers) {
  const hStr = JSON.stringify(headers).toLowerCase();
  const bodyLower = html.toLowerCase();
  const detected = [];

  const rules = [
    { name: "Cloudflare", category: "CDN/WAF", test: () => hStr.includes("cloudflare") || Boolean(headers["cf-ray"]) },
    { name: "Vercel", category: "Hosting", test: () => Boolean(headers["x-vercel-id"]) || hStr.includes("vercel") },
    { name: "Netlify", category: "Hosting", test: () => Boolean(headers["x-nf-request-id"]) || hStr.includes("netlify") },
    { name: "AWS CloudFront", category: "CDN", test: () => hStr.includes("cloudfront") || Boolean(headers["x-amz-cf-id"]) },
    { name: "Fastly", category: "CDN", test: () => Boolean(headers["x-fastly-request-id"]) || hStr.includes("fastly") },
    { name: "Render", category: "Hosting", test: () => Boolean(headers["x-render-origin-server"]) || Boolean(headers["rndr-id"]) },
    { name: "Fly.io", category: "Hosting", test: () => Boolean(headers["fly-request-id"]) },
    { name: "Next.js", category: "Framework", test: () => bodyLower.includes("__next_data__") || bodyLower.includes("/_next/static") || (headers["x-powered-by"] || "").toLowerCase().includes("next.js") },
    { name: "Nuxt", category: "Framework", test: () => bodyLower.includes("__nuxt__") || bodyLower.includes("/_nuxt/") },
    { name: "Astro", category: "Framework", test: () => bodyLower.includes("astro-island") || bodyLower.includes('content="astro') },
    { name: "SvelteKit", category: "Framework", test: () => bodyLower.includes("__sveltekit") },
    { name: "React", category: "Frontend", test: () => bodyLower.includes("data-reactroot") || bodyLower.includes("react-dom") || bodyLower.includes("__next_data__") },
    { name: "WordPress", category: "CMS", test: () => bodyLower.includes("/wp-content/") || bodyLower.includes("/wp-includes/") },
    { name: "Shopify", category: "Ecommerce", test: () => bodyLower.includes("cdn.shopify.com") || Boolean(headers["x-shopid"]) },
    { name: "Webflow", category: "CMS", test: () => bodyLower.includes("webflow.com") || bodyLower.includes("w-mod-js") },
    { name: "Framer", category: "CMS", test: () => bodyLower.includes("framerusercontent.com") || bodyLower.includes("framer-appear-id") },
    { name: "Ghost", category: "CMS", test: () => bodyLower.includes('content="ghost') || bodyLower.includes("ghost-portal") },
    { name: "Tailwind CSS", category: "CSS", test: () => /class="[^"]*(?:flex|grid)\s+[^"]*(?:px-|py-|bg-|text-)/.test(html) },
    { name: "Stripe", category: "Payments", test: () => bodyLower.includes("js.stripe.com") || bodyLower.includes("stripe.com/v3") },
    { name: "Lemon Squeezy", category: "Payments", test: () => bodyLower.includes("lemonsqueezy.com") },
    { name: "Paddle", category: "Payments", test: () => bodyLower.includes("cdn.paddle.com") },
    { name: "Google Analytics 4", category: "Analytics", test: () => bodyLower.includes("googletagmanager.com/gtag") || /g-[a-z0-9]{8,}/i.test(html) },
    { name: "Google Tag Manager", category: "Analytics", test: () => bodyLower.includes("googletagmanager.com/gtm.js") },
    { name: "PostHog", category: "Analytics", test: () => bodyLower.includes("posthog.com") || bodyLower.includes("us.i.posthog.com") },
    { name: "Segment", category: "Analytics", test: () => bodyLower.includes("cdn.segment.com") },
    { name: "Plausible", category: "Analytics", test: () => bodyLower.includes("plausible.io/js") },
    { name: "Mixpanel", category: "Analytics", test: () => bodyLower.includes("cdn.mxpnl.com") || bodyLower.includes("mixpanel") },
    { name: "Hotjar", category: "Analytics", test: () => bodyLower.includes("static.hotjar.com") },
    { name: "Sentry", category: "Monitoring", test: () => bodyLower.includes("browser.sentry-cdn.com") || bodyLower.includes("ingest.sentry.io") },
    { name: "Intercom", category: "Support/CRM", test: () => bodyLower.includes("widget.intercom.io") || bodyLower.includes("intercomsettings") },
    { name: "HubSpot", category: "CRM/Marketing", test: () => bodyLower.includes("js.hs-scripts.com") || bodyLower.includes("hs-analytics") },
    { name: "Crisp", category: "Support", test: () => bodyLower.includes("client.crisp.chat") },
    { name: "Zendesk", category: "Support", test: () => bodyLower.includes("static.zdassets.com") },
    { name: "Cloudflare Turnstile", category: "Security", test: () => bodyLower.includes("challenges.cloudflare.com/turnstile") },
    { name: "reCAPTCHA", category: "Security", test: () => bodyLower.includes("google.com/recaptcha") },
  ];

  for (const r of rules) {
    try {
      if (r.test()) detected.push({ name: r.name, category: r.category });
    } catch {}
  }
  return detected;
}

// --- DNS, Pinned TLS, RDAP & Email Auth ---

async function safeDns(fn, retries = 1) {
  for (let i = 0; i <= retries; i++) {
    try {
      return await fn();
    } catch {
      if (i === retries) return [];
      await new Promise((r) => setTimeout(r, 150));
    }
  }
  return [];
}

async function inspectTls(domain, pinned, timeoutMs = 5000) {
  let targetPinned = pinned;
  if (!targetPinned) {
    try {
      targetPinned = await resolveAndPinPublicHost(domain);
    } catch {
      return { available: false, blocked: true };
    }
  }

  return new Promise((resolve) => {
    let settled = false;
    const finish = (val) => {
      if (!settled) {
        settled = true;
        resolve(val);
      }
    };
    const socket = tls.connect(
      {
        host: domain,
        port: 443,
        servername: domain,
        lookup: makePinnedLookup(targetPinned),
        rejectUnauthorized: false,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          if (!cert || !cert.subject) {
            finish({ available: false });
          } else {
            const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
            const daysRemaining = validTo
              ? Math.floor((validTo.getTime() - Date.now()) / 86400000)
              : null;
            const altNames = cert.subjectaltname
              ? cert.subjectaltname.split(",").map((s) => s.trim().replace(/^DNS:/, ""))
              : [];
            finish({
              available: true,
              authorized: socket.authorized,
              protocol: socket.getProtocol(),
              subjectCN: cert.subject?.CN || null,
              issuerOrg: cert.issuer?.O || cert.issuer?.CN || null,
              validFrom: cert.valid_from || null,
              validTo: cert.valid_to || null,
              daysRemaining,
              sanCount: altNames.length,
            });
          }
        } catch {
          finish({ available: false });
        } finally {
          socket.end();
        }
      }
    );
    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      finish({ available: false, error: "timeout" });
    });
    socket.on("error", () => finish({ available: false }));
  });
}

async function fetchRdap(domain) {
  try {
    const res = await safeFetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      timeoutMs: 5000,
      maxRedirects: 3,
    });
    if (res.status !== 200) return null;
    const data = JSON.parse(res.body);
    const events = {};
    for (const ev of data.events || []) {
      if (ev.eventAction && ev.eventDate) events[ev.eventAction] = ev.eventDate;
    }
    let registrar = null;
    for (const ent of data.entities || []) {
      if ((ent.roles || []).includes("registrar")) {
        const fn = ent.vcardArray?.[1]?.find((x) => x[0] === "fn");
        registrar = fn ? fn[3] : ent.handle || null;
      }
    }
    return {
      registrar,
      status: (data.status || []).slice(0, 6),
      registeredAt: events["registration"] || null,
      expiresAt: events["expiration"] || null,
      lastChangedAt: events["last changed"] || null,
    };
  } catch {
    return null;
  }
}

export function detectDnsSaasFootprint(txtRecords) {
  const flat = txtRecords
    .map((arr) => (Array.isArray(arr) ? arr.join("") : String(arr)))
    .join("\n")
    .toLowerCase();

  const patterns = [
    ["Notion", "notion-domain-verification="],
    ["Linear", "linear-domain-verification="],
    ["Atlassian / Jira", "atlassian-domain-verification="],
    ["Slack", "slack-domain-verification="],
    ["Figma", "figma-domain-verification="],
    ["OpenAI", "openai-domain-verification="],
    ["Anthropic", "anthropic-domain-verification="],
    ["GitHub", "github-domain-verification="],
    ["Vercel", "vc-domain-verify="],
    ["Cloudflare", "cloudflare_dashboard_sso="],
    ["Fastly", "fastly-domain-delegation-"],
    ["Postman", "postman-domain-verification="],
    ["HackerOne", "h1-domain-verification="],
    ["HubSpot", "hubspot-developer-verification="],
    ["Salesforce", "salesforce-verification="],
    ["DocuSign", "docusign="],
    ["Miro", "miro-verification="],
    ["Dropbox", "dropbox-domain-verification="],
    ["Zoom", "zoom_verify_"],
    ["ElevenLabs", "elevenlabs="],
    ["Stripe", "stripe-verification="],
    ["Apple Business", "apple-domain-verification="],
    ["Meta Business", "facebook-domain-verification="],
    ["Google Workspace / Search", "google-site-verification="],
    ["Microsoft 365", "ms="],
  ];

  const found = [];
  for (const [name, needle] of patterns) {
    if (flat.includes(needle)) found.push(name);
  }
  return found;
}

function analyzeEmailSecurity(mxRecords, txtRecords, dmarcRecords) {
  const flatTxt = txtRecords.map((arr) => (Array.isArray(arr) ? arr.join("") : String(arr)));
  const flatDmarc = dmarcRecords.map((arr) => (Array.isArray(arr) ? arr.join("") : String(arr)));

  const spf = flatTxt.find((t) => t.toLowerCase().startsWith("v=spf1")) || null;
  const dmarc = flatDmarc.find((t) => t.toLowerCase().startsWith("v=dmarc1")) || null;
  const dmarcPolicyMatch = dmarc?.match(/\bp=(none|quarantine|reject)\b/i);

  const mxHosts = mxRecords.map((r) => r.exchange.toLowerCase());
  let mailProvider = "unknown";
  if (mxHosts.some((h) => h.includes("google.com") || h.includes("googlemail.com"))) {
    mailProvider = "Google Workspace";
  } else if (mxHosts.some((h) => h.includes("outlook.com") || h.includes("protection.outlook.com"))) {
    mailProvider = "Microsoft 365";
  } else if (mxHosts.some((h) => h.includes("protonmail.ch"))) {
    mailProvider = "Proton Mail";
  } else if (mxHosts.some((h) => h.includes("messagingengine.com"))) {
    mailProvider = "Fastmail";
  } else if (mxHosts.some((h) => h.includes("zoho."))) {
    mailProvider = "Zoho Mail";
  } else if (mxHosts.some((h) => h.includes("mx.cloudflare.net"))) {
    mailProvider = "Cloudflare Email Routing";
  } else if (mxHosts.some((h) => h.includes("mimecast") || h.includes("pphosted"))) {
    mailProvider = "Enterprise Gateway (Proofpoint/Mimecast)";
  } else if (mxHosts.length === 0) {
    mailProvider = "none";
  }

  return {
    mailProvider,
    hasMx: mxHosts.length > 0,
    hasSpf: Boolean(spf),
    spfStrict: Boolean(spf && /-all\b/i.test(spf)),
    spfRecord: spf,
    hasDmarc: Boolean(dmarc),
    dmarcPolicy: dmarcPolicyMatch ? dmarcPolicyMatch[1].toLowerCase() : null,
    dmarcRecord: dmarc,
  };
}

function gradeSecurityHeaders(headers) {
  const checks = {
    hsts: Boolean(headers["strict-transport-security"]),
    csp: Boolean(headers["content-security-policy"]),
    xFrameOptions: Boolean(headers["x-frame-options"]),
    xContentTypeOptions: Boolean(headers["x-content-type-options"]),
    referrerPolicy: Boolean(headers["referrer-policy"]),
  };
  const passed = Object.values(checks).filter(Boolean).length;
  const grade =
    passed === 5 ? "A" : passed === 4 ? "B" : passed === 3 ? "C" : passed >= 1 ? "D" : "F";
  return { grade, score: `${passed}/5`, checks };
}

async function checkAiReadiness(origin, jsonLdTypes) {
  const fetchQuiet = async (path) => {
    try {
      const res = await safeFetch(`${origin}${path}`, { timeoutMs: 4500, maxRedirects: 2 });
      if (res.status === 200 && res.body && !res.contentType.includes("text/html")) {
        return res.body;
      }
      if (res.status === 200 && path.endsWith(".xml") && res.body.includes("<urlset")) {
        return res.body;
      }
      return null;
    } catch {
      return null;
    }
  };

  const [robotsTxt, llmsTxt, sitemapXml, agentJson] = await Promise.all([
    fetchQuiet("/robots.txt"),
    fetchQuiet("/llms.txt"),
    fetchQuiet("/sitemap.xml"),
    fetchQuiet("/.well-known/agent.json"),
  ]);

  const botPolicies = {};
  if (robotsTxt) {
    for (const bot of ["GPTBot", "ClaudeBot", "PerplexityBot", "OAI-SearchBot"]) {
      const blockRe = new RegExp(`user-agent:\\s*${bot}[\\s\\S]*?(?=user-agent:|$)`, "i");
      const block = robotsTxt.match(blockRe)?.[0];
      if (!block) {
        botPolicies[bot] = "default";
      } else if (/disallow:\s*\/\s*$/im.test(block)) {
        botPolicies[bot] = "disallowed";
      } else {
        botPolicies[bot] = "allowed";
      }
    }
  }

  let score = 0;
  if (robotsTxt) score += 20;
  if (sitemapXml) score += 20;
  if (llmsTxt) score += 30;
  if (agentJson) score += 15;
  if (jsonLdTypes.length > 0) score += 15;

  return {
    score,
    hasRobotsTxt: Boolean(robotsTxt),
    hasSitemapXml: Boolean(sitemapXml),
    hasLlmsTxt: Boolean(llmsTxt),
    llmsTxtPreview: llmsTxt ? llmsTxt.slice(0, 400).trim() : null,
    hasAgentCard: Boolean(agentJson),
    aiCrawlerPolicies: botPolicies,
  };
}

// --- Public Engine Endpoints ---

export async function extractWebMarkdown({ url, maxChars = 12000 }) {
  const normalizedUrl = normalizePublicUrl(url);
  const started = Date.now();
  const page = await safeFetch(normalizedUrl);
  const meta = extractMeta(page.body, page.url);
  const { markdown, headings } = htmlToMarkdown(page.body, page.url);
  const clipped = markdown.slice(0, Math.min(Math.max(500, Number(maxChars) || 12000), 50000));
  const words = clipped ? clipped.split(/\s+/).length : 0;

  return {
    url: page.url,
    status: page.status,
    fetchedAt: new Date().toISOString(),
    latencyMs: Date.now() - started,
    metadata: meta,
    stats: {
      rawBytes: page.bytes,
      markdownChars: clipped.length,
      wordCount: words,
      estimatedTokens: Math.ceil(clipped.length / 4),
      truncated: markdown.length > clipped.length || page.truncated,
    },
    headings,
    markdown: clipped,
  };
}

export async function analyzeDomainHygiene({ domain }) {
  const cleanDomain = normalizeDomain(domain);
  const started = Date.now();

  // Pin public IP upfront — blocks 169.254.169.254.nip.io and DNS rebinding BEFORE any TLS/HTTP connect
  const pinned = await resolveAndPinPublicHost(cleanDomain);

  const [a, aaaa, mx, ns, txt, dmarcTxt, tlsInfo, rdap, httpProbe] =
    await Promise.all([
      safeDns(() => dns.resolve4(cleanDomain)),
      safeDns(() => dns.resolve6(cleanDomain)),
      safeDns(() => dns.resolveMx(cleanDomain)),
      safeDns(() => dns.resolveNs(cleanDomain)),
      safeDns(() => dns.resolveTxt(cleanDomain)),
      safeDns(() => dns.resolveTxt(`_dmarc.${cleanDomain}`)),
      inspectTls(cleanDomain, pinned),
      fetchRdap(cleanDomain),
      safeFetch(`https://${cleanDomain}`, { timeoutMs: 7000 }).catch(() => null),
    ]);

  const emailSecurity = analyzeEmailSecurity(mx, txt, dmarcTxt);
  const dnsSaasFootprint = detectDnsSaasFootprint(txt);
  const securityHeaders = httpProbe
    ? gradeSecurityHeaders(httpProbe.headers)
    : { grade: "N/A", score: "0/5", checks: {} };

  return {
    domain: cleanDomain,
    fetchedAt: new Date().toISOString(),
    latencyMs: Date.now() - started,
    rdap,
    dns: {
      A: a,
      AAAA: aaaa,
      MX: mx.sort((x, y) => x.priority - y.priority),
      NS: ns,
      TXTCount: txt.length,
    },
    dnsSaasFootprint,
    emailSecurity,
    tls: tlsInfo,
    http: httpProbe
      ? {
          finalUrl: httpProbe.url,
          status: httpProbe.status,
          server: httpProbe.headers["server"] || null,
          redirectChain: httpProbe.redirects,
          securityHeaders,
        }
      : { reachable: false },
  };
}

export async function analyzeCompanyBrief({ domain, url }) {
  if (!domain && !url) {
    throw new InputError("Missing required parameter: domain or url");
  }
  const validatedUrl = url ? normalizePublicUrl(url) : null;
  const targetDomain = domain
    ? normalizeDomain(domain)
    : normalizeDomain(new URL(validatedUrl).hostname);
  const targetUrl = validatedUrl || `https://${targetDomain}`;
  const started = Date.now();

  const [page, hygiene] = await Promise.all([
    safeFetch(targetUrl),
    analyzeDomainHygiene({ domain: targetDomain }),
  ]);

  const finalOrigin = new URL(page.url).origin;
  const meta = extractMeta(page.body, page.url);
  const { markdown, headings } = htmlToMarkdown(page.body, page.url);
  const contacts = extractLinksAndContacts(page.body, page.url);
  const techStack = detectTechStack(page.body, page.headers);
  const aiReadiness = await checkAiReadiness(finalOrigin, meta.jsonLdTypes);

  return {
    domain: targetDomain,
    finalUrl: page.url,
    fetchedAt: new Date().toISOString(),
    latencyMs: Date.now() - started,
    company: {
      name: meta.siteName || meta.title?.split(/[|\-–—]/)[0]?.trim() || targetDomain,
      title: meta.title,
      description: meta.description,
      lang: meta.lang,
      canonical: meta.canonical,
      jsonLdTypes: meta.jsonLdTypes,
    },
    brand: {
      favicon: meta.favicon,
      ogImage: meta.ogImage,
      themeColor: meta.themeColor,
      palette: contacts.brandColors,
    },
    contacts: {
      emails: contacts.emails,
      socials: contacts.socials,
      keyPages: contacts.keyPages,
    },
    techStack,
    internalSaasFootprint: hygiene.dnsSaasFootprint || [],
    aiReadiness,
    domainHygiene: {
      registrar: hygiene.rdap?.registrar || null,
      registeredAt: hygiene.rdap?.registeredAt || null,
      expiresAt: hygiene.rdap?.expiresAt || null,
      mailProvider: hygiene.emailSecurity.mailProvider,
      hasSpf: hygiene.emailSecurity.hasSpf,
      dmarcPolicy: hygiene.emailSecurity.dmarcPolicy,
      tlsValidDays: hygiene.tls?.daysRemaining ?? null,
      securityHeadersGrade: hygiene.http?.securityHeaders?.grade || "N/A",
    },
    contentPreview: {
      headings: headings.slice(0, 12),
      markdownExcerpt: markdown.slice(0, 2000),
    },
  };
}
