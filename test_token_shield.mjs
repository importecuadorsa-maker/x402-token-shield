import assert from "node:assert/strict";
import {
  BASE_USDC,
  handleRequest,
  normalizeEvmAddress,
  normalizeEvmChain,
  normalizeSolanaMint,
  scoreAddressSecurity,
  scoreEvmTokenSecurity,
  scoreSolanaRugCheck,
} from "./worker.js";

function b64Json(obj) {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
}

function makeMockFetch({ rateLimitGoPlus = false } = {}) {
  const usdc = BASE_USDC.toLowerCase();
  const scam = "0x1111111111111111111111111111111111111111";
  const fallbackTok = "0x2222222222222222222222222222222222222222";
  const wsol = "So11111111111111111111111111111111111111112";
  const rugMint = "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263";
  return async (url, init) => {
    const u = String(url);
    if (u.endsWith("/verify")) return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    if (u.endsWith("/settle")) return new Response(JSON.stringify({ success: true, transaction: "0xmocktx" }), { status: 200 });
    if (u.includes("api.gopluslabs.io")) {
      if (rateLimitGoPlus || u.includes(fallbackTok)) {
        return new Response(JSON.stringify({ code: 4029, message: "too many requests" }), { status: 200 });
      }
      if (u.includes(`/token_security/8453?contract_addresses=${usdc}`)) {
        return new Response(
          JSON.stringify({
            code: 1,
            message: "OK",
            result: {
              [usdc]: {
                token_name: "USD Coin",
                token_symbol: "USDC",
                is_honeypot: "0",
                is_open_source: "1",
                is_proxy: "1",
                trust_list: "1",
                buy_tax: "0",
                sell_tax: "0",
                holder_count: "13365698",
                creator_percent: "0.0",
                holders: [{ percent: "0.038" }, { percent: "0.036" }],
                is_in_cex: { listed: "1", cex_list: ["Binance", "Coinbase"] },
              },
            },
          }),
          { status: 200 }
        );
      }
      if (u.includes(`/token_security/1?contract_addresses=${scam}`)) {
        return new Response(
          JSON.stringify({
            code: 1,
            message: "OK",
            result: {
              [scam]: {
                token_name: "FakeRug",
                token_symbol: "RUG",
                is_honeypot: "1",
                cannot_sell_all: "1",
                is_open_source: "0",
                buy_tax: "0.15",
                sell_tax: "0.50",
                creator_percent: "0.35",
                holders: [{ percent: "0.88" }],
              },
            },
          }),
          { status: 200 }
        );
      }
      if (u.includes(`/address_security/${scam}?chain_id=8453`)) {
        return new Response(
          JSON.stringify({
            code: 1,
            message: "ok",
            result: {
              phishing_activities: "1",
              honeypot_related_address: "1",
              contract_address: "0",
              number_of_malicious_contracts_created: "2",
            },
          }),
          { status: 200 }
        );
      }
    }
    if (u.includes("api.honeypot.is/v2/IsHoneypot")) {
      const isScam = u.includes(scam);
      return new Response(
        JSON.stringify({
          token: { name: isScam ? "FakeRug" : "USD Coin", symbol: isScam ? "RUG" : "USDC", totalHolders: 13857395 },
          summary: { risk: isScam ? "honeypot" : "low", riskLevel: isScam ? 100 : 1, flags: [] },
          simulationSuccess: !isScam,
          honeypotResult: { isHoneypot: isScam },
          simulationResult: { buyTax: isScam ? 15 : 0, sellTax: isScam ? 50 : 0, transferTax: 0, buyGas: "180936", sellGas: "138190" },
          contractCode: { openSource: !isScam, isProxy: false },
          pair: { liquidity: 73750204.02 },
        }),
        { status: 200 }
      );
    }
    if (u.includes("publicnode.com")) {
      const body = JSON.parse(init?.body || "{}");
      if (body.method === "eth_getCode") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x60806040" }), { status: 200 });
      if (body.method === "eth_getTransactionCount") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x10" }), { status: 200 });
    }
    if (u.includes("sourcify.dev/server/check-all-by-addresses")) {
      return new Response(JSON.stringify([{ address: fallbackTok, chainIds: [{ chainId: "8453", status: "perfect" }] }]), { status: 200 });
    }
    if (u.includes(`/tokens/${wsol}/report/summary`)) {
      return new Response(
        JSON.stringify({
          tokenProgram: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
          tokenType: "",
          risks: [],
          score: 1,
          score_normalised: 1,
          lpLockedPct: 99.5,
        }),
        { status: 200 }
      );
    }
    if (u.includes(`/tokens/${rugMint}/report/summary`)) {
      return new Response(
        JSON.stringify({
          tokenProgram: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
          risks: [{ name: "Freeze Authority still enabled", level: "danger", score: 5000 }],
          score: 5000,
          score_normalised: 85,
          lpLockedPct: 0,
        }),
        { status: 200 }
      );
    }
    if (u.includes("api.dexscreener.com/latest/dex/tokens/")) {
      return new Response(
        JSON.stringify({
          pairs: [
            {
              chainId: u.includes(wsol) || u.includes(rugMint) ? "solana" : "base",
              baseToken: { name: "USD Coin", symbol: "USDC" },
              dexId: "aerodrome",
              priceUsd: "1.0",
              liquidity: { usd: 2500000 },
              volume: { h24: 1800000 },
              fdv: 4300000000,
              priceChange: { h1: 0.02 },
              txns: { h1: { buys: 120, sells: 100 } },
              pairCreatedAt: Date.now() - 86_400_000 * 90,
            },
          ],
        }),
        { status: 200 }
      );
    }
    throw new Error(`Unexpected URL in mockFetch: ${u}`);
  };
}

async function runTests() {
  const mockFetch = makeMockFetch();
  const fakePay = b64Json({ x402Version: 2, payload: { mock: true } });

  // 1. Validation & scoring helpers
  assert.equal(normalizeEvmChain("base").chain.id, "8453");
  assert.equal(normalizeEvmChain("arbitrum").chain.id, "42161");
  assert.equal(normalizeEvmChain("unknownchain").ok, false);
  assert.equal(normalizeEvmAddress(BASE_USDC).ok, true);
  assert.equal(normalizeEvmAddress("bad").ok, false);
  assert.equal(normalizeSolanaMint("So11111111111111111111111111111111111111112").ok, true);
  assert.equal(normalizeSolanaMint("0x123").ok, false);

  const sScam = scoreEvmTokenSecurity({ is_honeypot: "1", buy_tax: "0.2", sell_tax: "0.4", is_open_source: "0" }, null);
  assert.equal(sScam.verdict, "AVOID");
  assert.equal(sScam.risk_level, "CRITICAL");

  const sRug = scoreSolanaRugCheck({ score_normalised: 80, risks: [{ name: "Mintable", level: "danger" }] }, null);
  assert.equal(sRug.verdict, "AVOID");

  const sPhish = scoreAddressSecurity({ phishing_activities: "1", sanctioned: "0" });
  assert.equal(sPhish.verdict, "BLOCK");

  // 2. Discovery routes & health
  for (const route of ["/health", "/llms.txt", "/.well-known/x402", "/.well-known/x402.json", "/.well-known/mcp.json", "/.well-known/mcp/server-card.json", "/.well-known/agent-card.json", "/openapi.json"]) {
    const r = await handleRequest(new Request(`https://ts.example${route}`), {}, mockFetch);
    assert.equal(r.status, 200, `${route} should return 200`);
  }
  const card = await (await handleRequest(new Request("https://ts.example/.well-known/agent-card.json"))).json();
  assert.equal(card.protocolVersion, "1.0.0");
  assert.equal(card.capabilities.extensions[0].uri, "https://github.com/google-agentic-commerce/a2a-x402/v0.1");

  // 3. Free ping works (normal + GoPlus rate-limited fallback to Honeypot.is + DexScreener!)
  const rPing = await handleRequest(new Request(`https://ts.example/v1/token/ping?chain=base&address=${BASE_USDC}`), {}, mockFetch);
  assert.equal(rPing.status, 200);
  const pingJson = await rPing.json();
  assert.equal(pingJson.token_symbol, "USDC");
  assert.equal(pingJson.is_honeypot, false);

  const rPingFallback = await handleRequest(
    new Request("https://ts.example/v1/token/ping?chain=base&address=0x2222222222222222222222222222222222222222"),
    {},
    mockFetch
  );
  assert.equal(rPingFallback.status, 200);
  const fbPing = await rPingFallback.json();
  assert.equal(fbPing.source_status.goplus, "rate_limited");
  assert.equal(fbPing.source_status.honeypot_is, "ok");
  assert.equal(fbPing.is_honeypot, false);

  const rBad = await handleRequest(new Request("https://ts.example/v1/token/ping?chain=base&address=bad"), {}, mockFetch);
  assert.equal(rBad.status, 400);

  // 4. Bare unpaid routes return HTTP 402 with PAYMENT-REQUIRED
  for (const path of ["/v1/token/evm-audit", "/v1/token/solana-audit", "/v1/address/risk-check"]) {
    const r402 = await handleRequest(new Request(`https://ts.example${path}`), {}, mockFetch);
    assert.equal(r402.status, 402, `${path} bare URL must return 402`);
    assert.ok(r402.headers.get("PAYMENT-REQUIRED"));
  }

  // 5. Paid EVM audit (GoPlus + Honeypot.is + GoPlus rate-limited fallback!)
  const rEvmSafe = await handleRequest(
    new Request(`https://ts.example/v1/token/evm-audit?chain=base&address=${BASE_USDC}`, { headers: { "PAYMENT-SIGNATURE": fakePay } }),
    {},
    mockFetch
  );
  assert.equal(rEvmSafe.status, 200);
  const evmSafe = await rEvmSafe.json();
  assert.equal(evmSafe.result.verdict, "SAFE");
  assert.equal(evmSafe.result.simulated_by_honeypot_is, true);

  const rEvmFallback = await handleRequest(
    new Request("https://ts.example/v1/token/evm-audit?chain=base&address=0x2222222222222222222222222222222222222222", { headers: { "PAYMENT-SIGNATURE": fakePay } }),
    {},
    mockFetch
  );
  assert.equal(rEvmFallback.status, 200);
  const evmFb = await rEvmFallback.json();
  assert.equal(evmFb.result.verdict, "SAFE");
  assert.equal(evmFb.result.source_status.goplus, "rate_limited");
  assert.equal(evmFb.result.source_status.honeypot_is, "ok");

  const rEvmScam = await handleRequest(
    new Request("https://ts.example/v1/token/evm-audit?chain=ethereum&address=0x1111111111111111111111111111111111111111", { headers: { "PAYMENT-SIGNATURE": fakePay } }),
    {},
    mockFetch
  );
  assert.equal(rEvmScam.status, 200);
  const evmScam = await rEvmScam.json();
  assert.equal(evmScam.result.verdict, "AVOID");
  assert.ok(evmScam.result.flags.includes("HONEYPOT_DETECTED"));

  // 6. Paid Solana RugCheck audit (safe WSOL + danger mint)
  const rSolSafe = await handleRequest(
    new Request("https://ts.example/v1/token/solana-audit?mint=So11111111111111111111111111111111111111112", { headers: { "PAYMENT-SIGNATURE": fakePay } }),
    {},
    mockFetch
  );
  assert.equal(rSolSafe.status, 200);
  const solSafe = await rSolSafe.json();
  assert.equal(solSafe.result.verdict, "SAFE");
  assert.equal(solSafe.result.safety_score, 99);

  const rSolRug = await handleRequest(
    new Request("https://ts.example/v1/token/solana-audit?mint=DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263", { headers: { "PAYMENT-SIGNATURE": fakePay } }),
    {},
    mockFetch
  );
  assert.equal(rSolRug.status, 200);
  const solRug = await rSolRug.json();
  assert.equal(solRug.result.verdict, "AVOID");
  assert.equal(solRug.result.danger_count, 1);

  // 7. Paid address risk check (GoPlus blocked + GoPlus rate-limited RPC/Sourcify fallback!)
  const rAddrBad = await handleRequest(
    new Request("https://ts.example/v1/address/risk-check?chain=base&address=0x1111111111111111111111111111111111111111", { headers: { "PAYMENT-SIGNATURE": fakePay } }),
    {},
    mockFetch
  );
  assert.equal(rAddrBad.status, 200);
  const addrBad = await rAddrBad.json();
  assert.equal(addrBad.result.verdict, "BLOCK");
  assert.ok(addrBad.result.active_flags.includes("phishing_activities"));

  const rAddrFb = await handleRequest(
    new Request("https://ts.example/v1/address/risk-check?chain=base&address=0x2222222222222222222222222222222222222222", { headers: { "PAYMENT-SIGNATURE": fakePay } }),
    {},
    mockFetch
  );
  assert.equal(rAddrFb.status, 200);
  const addrFb = await rAddrFb.json();
  assert.equal(addrFb.result.verdict, "CLEAN_PARTIAL");
  assert.equal(addrFb.result.sourcify_verification, "perfect");
  assert.equal(addrFb.result.source_status.goplus_address_security, "rate_limited");

  // 8. Streamable HTTP MCP
  const rGetMcp = await handleRequest(new Request("https://ts.example/mcp"), {}, mockFetch);
  assert.equal(rGetMcp.status, 405);
  const rTools = await handleRequest(
    new Request("https://ts.example/mcp", { method: "POST", body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }) }),
    {},
    mockFetch
  );
  assert.equal((await rTools.json()).result.tools.length, 4);

  const rMcp402 = await handleRequest(
    new Request("https://ts.example/mcp", {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "audit_solana_token", arguments: {} } }),
    }),
    {},
    mockFetch
  );
  assert.equal(rMcp402.status, 402);

  console.log("ALL x402-token-shield v0.1.1 HEDGED FALLBACK TESTS PASSED");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
