// Production x402 v2 Middleware with strict fail-closed verification & settlement
// Supports PayAI public facilitator (zero API key, Base Mainnet USDC) & CDP facilitator.

export const BASE_MAINNET_NETWORK = "eip155:8453";
export const BASE_MAINNET_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const BASE_SEPOLIA_NETWORK = "eip155:84532";
export const BASE_SEPOLIA_USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
export const DEFAULT_FACILITATOR = "https://facilitator.payai.network";

export const NETWORK_USDC_ASSETS = {
  [BASE_MAINNET_NETWORK]: BASE_MAINNET_USDC,
  [BASE_SEPOLIA_NETWORK]: BASE_SEPOLIA_USDC,
};

const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

export function isValidPayToAddress(addr) {
  return (
    typeof addr === "string" &&
    /^0x[0-9a-fA-F]{40}$/.test(addr) &&
    addr.toLowerCase() !== ZERO_ADDRESS
  );
}

export function resolveNetworkAsset(network, explicitAsset) {
  const expected = NETWORK_USDC_ASSETS[network];
  if (!expected) {
    throw new Error(
      `Unsupported X402_NETWORK "${network}". Supported: ${Object.keys(NETWORK_USDC_ASSETS).join(", ")}`
    );
  }
  if (explicitAsset && explicitAsset.toLowerCase() !== expected.toLowerCase()) {
    throw new Error(
      `X402_ASSET "${explicitAsset}" does not match expected USDC asset "${expected}" for network "${network}"`
    );
  }
  return expected;
}

export function buildPaymentRequiredPayload({
  resourceUrl,
  serviceName,
  description,
  tags,
  method,
  amountAtomic,
  payTo,
  network = BASE_MAINNET_NETWORK,
  asset,
  inputExample,
  inputSchema,
  outputExample,
}) {
  if (!isValidPayToAddress(payTo)) {
    throw new Error("Invalid or zero payTo address");
  }
  const resolvedAsset = resolveNetworkAsset(network, asset);

  const isGet = method === "GET";
  const bazaarInput = isGet
    ? { type: "http", method: "GET", queryParams: inputExample }
    : { type: "http", method: "POST", bodyType: "json", body: inputExample };

  const schemaInputProps = isGet
    ? {
        type: { type: "string", const: "http" },
        method: { type: "string", enum: ["GET", "POST"] },
        queryParams: inputSchema,
      }
    : {
        type: { type: "string", const: "http" },
        method: { type: "string", enum: ["POST", "GET"] },
        bodyType: { type: "string", const: "json" },
        body: inputSchema,
      };

  return {
    x402Version: 2,
    error: "Payment required",
    resource: {
      url: resourceUrl,
      description,
      mimeType: "application/json",
      serviceName,
      tags,
    },
    accepts: [
      {
        scheme: "exact",
        network,
        asset: resolvedAsset,
        amount: String(amountAtomic),
        payTo,
        maxTimeoutSeconds: 300,
        extra: {
          name: "USD Coin",
          version: "2",
        },
      },
    ],
    extensions: {
      bazaar: {
        info: {
          input: bazaarInput,
          output: {
            type: "json",
            example: outputExample,
          },
        },
        schema: {
          $schema: "https://json-schema.org/draft/2020-12/schema",
          type: "object",
          properties: {
            input: {
              type: "object",
              properties: schemaInputProps,
              required: ["type", "method"],
              additionalProperties: false,
            },
            output: {
              type: "object",
              properties: {
                type: { type: "string" },
                example: { type: "object" },
              },
              required: ["type"],
            },
          },
          required: ["input"],
        },
      },
    },
  };
}

export function parseX402V2PaymentHeader(paymentHeader) {
  if (typeof paymentHeader !== "string" || !paymentHeader.trim()) {
    return { ok: false, status: 400, error: "Empty PAYMENT-SIGNATURE header" };
  }
  let parsed;
  try {
    const decoded = Buffer.from(paymentHeader.trim(), "base64").toString("utf8");
    parsed = JSON.parse(decoded);
  } catch {
    return {
      ok: false,
      status: 400,
      error: "Malformed PAYMENT-SIGNATURE header (expected base64 JSON)",
    };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      ok: false,
      status: 400,
      error: "Invalid PAYMENT-SIGNATURE payload (expected non-null JSON object)",
    };
  }
  if (parsed.x402Version !== 2) {
    return {
      ok: false,
      status: 400,
      error: "Unsupported x402Version in PAYMENT-SIGNATURE (strict v2 required)",
    };
  }
  return { ok: true, paymentPayload: parsed };
}

async function parseStrictJson(res) {
  const raw = await res.text();
  try {
    const data = JSON.parse(raw);
    if (!data || typeof data !== "object" || Array.isArray(data)) {
      return { ok: false, error: "Facilitator returned non-object JSON" };
    }
    return { ok: true, data };
  } catch {
    return { ok: false, error: "Facilitator returned invalid JSON" };
  }
}

export async function verifyX402Payment({
  paymentHeader,
  paymentRequirement,
  facilitatorUrl = DEFAULT_FACILITATOR,
}) {
  const parsed = parseX402V2PaymentHeader(paymentHeader);
  if (!parsed.ok) return parsed;

  const body = JSON.stringify({
    x402Version: 2,
    paymentPayload: parsed.paymentPayload,
    paymentRequirements: paymentRequirement,
  });

  let verifyRes;
  try {
    verifyRes = await fetch(`${facilitatorUrl.replace(/\/$/, "")}/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
      signal: AbortSignal.timeout(12000),
    });
  } catch (err) {
    return {
      ok: false,
      status: 502,
      error: `Facilitator /verify unreachable: ${err.message}`,
    };
  }

  const parsedBody = await parseStrictJson(verifyRes);
  if (!parsedBody.ok) {
    return { ok: false, status: 502, error: parsedBody.error };
  }
  const verifyData = parsedBody.data;
  if (!verifyRes.ok || verifyData.isValid !== true) {
    return {
      ok: false,
      status: 402,
      error: verifyData.invalidReason || verifyData.error || "Payment verification failed",
      details: verifyData,
    };
  }

  return { ok: true, paymentPayload: parsed.paymentPayload, verifyData };
}

export async function settleX402Payment({
  paymentPayload,
  paymentRequirement,
  facilitatorUrl = DEFAULT_FACILITATOR,
}) {
  const body = JSON.stringify({
    x402Version: 2,
    paymentPayload,
    paymentRequirements: paymentRequirement,
  });

  let settleRes;
  try {
    settleRes = await fetch(`${facilitatorUrl.replace(/\/$/, "")}/settle`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
      signal: AbortSignal.timeout(20000),
    });
  } catch (err) {
    return {
      ok: false,
      status: 502,
      error: `Facilitator /settle unreachable: ${err.message}`,
    };
  }

  const parsedBody = await parseStrictJson(settleRes);
  if (!parsedBody.ok) {
    return { ok: false, status: 402, error: parsedBody.error };
  }
  const settleData = parsedBody.data;

  // Fail-closed: MUST explicitly be success === true AND carry a valid transaction receipt
  const txReceipt = settleData.transaction || settleData.txHash || settleData.tx;
  const hasValidTx = typeof txReceipt === "string" && txReceipt.trim().length >= 10;

  if (!settleRes.ok || settleData.success !== true || !hasValidTx) {
    return {
      ok: false,
      status: 402,
      error:
        settleData.errorReason ||
        settleData.error ||
        "Payment settlement failed or missing valid transaction receipt",
      details: settleData,
    };
  }

  return {
    ok: true,
    receipt: settleData,
    paymentResponseHeader: Buffer.from(JSON.stringify(settleData)).toString("base64"),
  };
}
