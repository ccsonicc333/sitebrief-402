// Apify Actor entry point — reuses the exact same zero-browser engine.
import { pathToFileURL } from "node:url";
import { analyzeCompanyBrief } from "../src/engine.mjs";

export async function runBatch(domains = [], concurrency = 5) {
  const results = [];
  const queue = [...domains];

  async function worker() {
    while (queue.length > 0) {
      const domain = queue.shift();
      try {
        const brief = await analyzeCompanyBrief({ domain });
        results.push({ ok: true, ...brief });
      } catch (err) {
        results.push({ ok: false, domain, error: err.message });
      }
    }
  }

  const workers = Array.from({ length: Math.min(concurrency, Math.max(1, domains.length)) }, () => worker());
  await Promise.all(workers);
  return results;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const domains = process.argv.slice(2);
  if (!domains.length) {
    console.error("Usage: node apify/main.mjs stripe.com example.com");
    process.exit(1);
  }
  const output = await runBatch(domains, 3);
  console.log(JSON.stringify(output, null, 2));
}
