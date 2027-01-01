/**
 * x402 Token Shield v0.1.0 — Paid Remote MCP Server & Multi-Chain EVM (GoPlus) + Solana (RugCheck) Pre-Trade Security Auditor
 *
 * Built by Xiao Lin (Project 013: NewLife)
 * Runs natively on Cloudflare Workers (`wrangler.toml`) and Node.js.
 *
 * Deterministic read-only pre-trade token & address security oracle across EVM chains + Solana:
 * - Free multi-chain EVM token quick safety ping (`$0`)
 * - Multi-chain EVM token security & honeypot audit via GoPlus + DexScreener (`$0.010 Base USDC`)
 * - Solana SPL token rug-risk & LP lock audit via RugCheck + DexScreener (`$0.012 Base USDC`)
 * - Multi-chain EVM wallet/contract malicious & phishing risk check via GoPlus (`$0.015 Base USDC`)
 *
 * 100% public keyless APIs ONLY (api.gopluslabs.io, api.rugcheck.xyz, api.dexscreener.com).
 * Receiver Wallet (Base Mainnet): 0x2433dAA9832b62AA506C3691EE40141b549a2f96
 * Network: Base Mainnet (`eip155:8453`) · Asset: Native USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
 */

export const PAY_TO = "0x2433dAA9832b62AA506C3691EE40141b549a2f96";
export const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const BASE_NETWORK = "eip155:8453";
export const BASE_CHAIN_ID = "8453";
export const DEFAULT_FACILITATOR = "https://facilitator.payai.network";
export const FALLBACK_FACILITATOR = "https://facilitator.ultravioletadao.xyz";
export const VERSION = "0.1.0";
const SERVER_DESCRIPTION = "Multi-chain EVM (GoPlus) + Solana (RugCheck) token honeypot & malicious address auditor (MCP + x402).";

const FETCH_TIMEOUT_MS = 5_500;
const CACHE_TTL_MS = 60_000;
const MAX_CACHE_ENTRIES = 128;

const GOPLUS_API = "https://api.gopluslabs.io/api/v1";
const RUGCHECK_API = "https://api.rugcheck.xyz/v1";
const DEXSCREENER_API = "https://api.dexscreener.com/latest/dex/tokens";

const DISCLAIMER =
  "Read-only multi-chain token & address security metadata from public GoPlus, Solana RugCheck, and DexScreener APIs ONLY; NOT financial advice or a formal smart-contract audit.";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept, PAYMENT-SIGNATURE, X-PAYMENT, Mcp-Session-Id, Mcp-Protocol-Version",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-Payment-Required, Mcp-Session-Id",
};

export const SUPPORTED_EVM_CHAINS = {
  base: { id: "8453", name: "Base", dexChain: "base" },
  "8453": { id: "8453", name: "Base", dexChain: "base" },
  ethereum: { id: "1", name: "Ethereum", dexChain: "ethereum" },
  eth: { id: "1", name: "Ethereum", dexChain: "ethereum" },
  "1": { id: "1", name: "Ethereum", dexChain: "ethereum" },
  arbitrum: { id: "42161", name: "Arbitrum", dexChain: "arbitrum" },
  arb: { id: "42161", name: "Arbitrum", dexChain: "arbitrum" },
  "42161": { id: "42161", name: "Arbitrum", dexChain: "arbitrum" },
  optimism: { id: "10", name: "Optimism", dexChain: "optimism" },
  op: { id: "10", name: "Optimism", dexChain: "optimism" },
  "10": { id: "10", name: "Optimism", dexChain: "optimism" },
  bsc: { id: "56", name: "BNB Smart Chain", dexChain: "bsc" },
  bnb: { id: "56", name: "BNB Smart Chain", dexChain: "bsc" },
  "56": { id: "56", name: "BNB Smart Chain", dexChain: "bsc" },
  polygon: { id: "137", name: "Polygon", dexChain: "polygon" },
  matic: { id: "137", name: "Polygon", dexChain: "polygon" },
  "137": { id: "137", name: "Polygon", dexChain: "polygon" },
  avalanche: { id: "43114", name: "Avalanche", dexChain: "avalanche" },
  avax: { id: "43114", name: "Avalanche", dexChain: "avalanche" },
  "43114": { id: "43114", name: "Avalanche", dexChain: "avalanche" },
  linea: { id: "59144", name: "Linea", dexChain: "linea" },
  "59144": { id: "59144", name: "Linea", dexChain: "linea" },
};

const SOLANA_MINT_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const EVM_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;

const CACHE = new Map();

function cacheGet(key) {
  const hit = CACHE.get(key);
  if (!hit) return null;
  if (Date.now() - hit.ts > CACHE_TTL_MS) {
    CACHE.delete(key);
    return null;
  }
  return hit.val;
}

function cacheSet(key, val) {
  if (CACHE.size >= MAX_CACHE_ENTRIES) {
    const firstKey = CACHE.keys().next().value;
    if (firstKey !== undefined) CACHE.delete(firstKey);
  }
  CACHE.set(key, { ts: Date.now(), val });
}

export const BAZAAR_META = {
  evmAudit: {
    priceAtomic: "10000", // $0.010 USDC
    priceUsd: "0.010",
    title: "Multi-Chain EVM Token Security & Honeypot Audit (GoPlus + DexScreener)",
    description:
      "Audits any ERC-20 token across Base, Ethereum, Arbitrum, Optimism, BSC, Polygon, Avalanche, and Linea via GoPlus Security + DexScreener liquidity cross-check: detects honeypots, buy/sell taxes, hidden owner/mint/pause privileges, top-10 holder concentration, and live DEX liquidity ($0.010 Base USDC). Use this before swapping EVM tokens.",
    input: { type: "http", method: "GET", queryParams: { chain: "base", address: BASE_USDC } },
    requiredParams: ["address"],
    paramDocs: {
      chain: { type: "string", description: "EVM chain slug or ID: base (default), ethereum, arbitrum, optimism, bsc, polygon, avalanche, linea" },
      address: { type: "string", description: "ERC-20 token contract address (0x followed by 40 hex chars)" },
    },
    outputExample: {
      paid: true,
      result: {
        chain: "Base",
        chain_id: "8453",
        address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
        symbol: "USDC",
        safety_score: 94,
        verdict: "SAFE",
        is_honeypot: false,
      },
    },
  },
  solanaAudit: {
    priceAtomic: "12000", // $0.012 USDC
    priceUsd: "0.012",
    title: "Solana SPL Token Rug-Risk & Liquidity Lock Audit (RugCheck + DexScreener)",
    description:
      "Audits any Solana SPL token mint via Solana RugCheck + DexScreener liquidity cross-check: inspects RugCheck normalized risk score, LP lock percentage, active danger/warn risk items, token program, live USD liquidity, 24h volume, and 1h buy/sell pressure ($0.012 Base USDC). Use this before trading Solana SPL tokens.",
    input: { type: "http", method: "GET", queryParams: { mint: "So11111111111111111111111111111111111111112" } },
    requiredParams: ["mint"],
    paramDocs: {
      mint: { type: "string", description: "Solana SPL token mint address (Base58, 32-44 chars)" },
    },
    outputExample: {
      paid: true,
      result: {
        chain: "Solana",
        mint: "So11111111111111111111111111111111111111112",
        safety_score: 99,
        verdict: "SAFE",
        rugcheck_normalized_score: 1,
        risks_count: 0,
      },
    },
  },
  addressRisk: {
    priceAtomic: "15000", // $0.015 USDC
    priceUsd: "0.015",
    title: "Multi-Chain EVM Malicious & Phishing Address Security Check (GoPlus)",
    description:
      "Screens any EVM wallet or contract address across Base, Ethereum, Arbitrum, Optimism, BSC, Polygon, Avalanche, and Linea against GoPlus Security's 19-vector threat database (sanctions, phishing, cybercrime, honeypot creation, stealer/drainer, mixer, darkweb, fake token) ($0.015 Base USDC). Use this before sending funds or signing approvals.",
    input: { type: "http", method: "GET", queryParams: { chain: "base", address: BASE_USDC } },
    requiredParams: ["address"],
    paramDocs: {
      chain: { type: "string", description: "EVM chain slug or ID: base (default), ethereum, arbitrum, optimism, bsc, polygon, avalanche, linea" },
      address: { type: "string", description: "EVM wallet or contract address (0x followed by 40 hex chars)" },
    },
    outputExample: {
      paid: true,
      result: {
        chain: "Base",
        chain_id: "8453",
        address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
        trust_score: 100,
        verdict: "CLEAN",
        active_flags: [],
      },
    },
  },
};

const MCP_TOOLS = [
  {
    name: "ping_token_status",
    description: "Free quick multi-chain EVM token safety ping (symbol, honeypot, open-source, trust list & tax summary via GoPlus).",
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        chain: { type: "string", description: "EVM chain slug or ID (default: base)" },
        address: { type: "string", description: "ERC-20 token address (0x...)" },
      },
      required: ["address"],
    },
  },
  {
    name: "audit_evm_token",
    description: BAZAAR_META.evmAudit.description,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        chain: { type: "string", description: "EVM chain slug or ID (default: base)" },
        address: { type: "string", description: "ERC-20 token address (0x...)" },
      },
      required: ["address"],
    },
  },
  {
    name: "audit_solana_token",
    description: BAZAAR_META.solanaAudit.description,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        mint: { type: "string", description: "Solana SPL token mint address (Base58)" },
      },
      required: ["mint"],
    },
  },
  {
    name: "check_address_risk",
    description: BAZAAR_META.addressRisk.description,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        chain: { type: "string", description: "EVM chain slug or ID (default: base)" },
        address: { type: "string", description: "EVM wallet or contract address (0x...)" },
      },
      required: ["address"],
    },
  },
];

function jsonResponse(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS, ...extraHeaders },
  });
}

function encodeBase64Json(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function decodeBase64Json(raw) {
  const bin = atob(raw.trim());
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return JSON.parse(new TextDecoder().decode(bytes));
}

export function normalizeEvmChain(rawChain) {
  const key = String(rawChain || "base").trim().toLowerCase();
  const cfg = SUPPORTED_EVM_CHAINS[key];
  if (!cfg) {
    return {
      ok: false,
      reason: `INVALID_ARG: Unsupported EVM chain '${rawChain}'. Supported: base, ethereum, arbitrum, optimism, bsc, polygon, avalanche, linea.`,
    };
  }
  return { ok: true, chain: cfg };
}

export function normalizeEvmAddress(rawAddr) {
  const cleaned = String(rawAddr || "").trim();
  if (!EVM_ADDR_RE.test(cleaned)) {
    return { ok: false, reason: "INVALID_ARG: address must be a valid 42-char EVM 0x hex address." };
  }
  return { ok: true, address: cleaned.toLowerCase() };
}

export function normalizeSolanaMint(rawMint) {
  const cleaned = String(rawMint || "").trim();
  if (!SOLANA_MINT_RE.test(cleaned)) {
    return { ok: false, reason: "INVALID_ARG: mint must be a valid Base58 Solana token mint address (32-44 chars)." };
  }
  return { ok: true, mint: cleaned };
}

async function fetchJsonWithTimeout(url, fetchFn, timeoutMs = FETCH_TIMEOUT_MS) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const resp = await fetchFn(url, {
      headers: { Accept: "application/json", "User-Agent": "x402-token-shield/0.1.0" },
      signal: ctrl.signal,
    });
    if (!resp.ok) return { ok: false, status: resp.status, error: `HTTP_${resp.status}` };
    const data = await resp.json();
    return { ok: true, status: resp.status, data };
  } catch (err) {
    return { ok: false, status: 0, error: String(err?.name === "AbortError" ? "TIMEOUT" : err) };
  } finally {
    clearTimeout(timer);
  }
}

function asFlag(v) {
  return v === "1" || v === 1 || v === true;
}

function asPct(v) {
  if (v === undefined || v === null || v === "") return null;
  const n = Number(v);
  if (!Number.isFinite(n)) return null;
  return Number((n * 100).toFixed(2));
}

function summarizeDexPairs(dexResp, expectedDexChain) {
  const pairs = Array.isArray(dexResp?.data?.pairs) ? dexResp.data.pairs : [];
  const filtered = expectedDexChain
    ? pairs.filter((p) => String(p?.chainId || "").toLowerCase() === expectedDexChain.toLowerCase())
    : pairs;
  const active = (filtered.length > 0 ? filtered : pairs).slice().sort(
    (a, b) => Number(b?.liquidity?.usd || 0) - Number(a?.liquidity?.usd || 0)
  );
  if (active.length === 0) return null;
  const top = active[0];
  const totalLiq = active.slice(0, 5).reduce((acc, p) => acc + Number(p?.liquidity?.usd || 0), 0);
  const buys1h = Number(top?.txns?.h1?.buys || 0);
  const sells1h = Number(top?.txns?.h1?.sells || 0);
  return {
    pairs_found: active.length,
    top_dex: top?.dexId || null,
    price_usd: top?.priceUsd ? Number(top.priceUsd) : null,
    top_pair_liquidity_usd: Number(Number(top?.liquidity?.usd || 0).toFixed(2)),
    top5_liquidity_usd: Number(totalLiq.toFixed(2)),
    volume_24h_usd: Number(Number(top?.volume?.h24 || 0).toFixed(2)),
    fdv_usd: top?.fdv != null ? Number(top.fdv) : null,
    price_change_1h_pct: top?.priceChange?.h1 != null ? Number(top.priceChange.h1) : null,
    txns_1h: { buys: buys1h, sells: sells1h, buy_sell_ratio: sells1h > 0 ? Number((buys1h / sells1h).toFixed(2)) : buys1h > 0 ? 99 : null },
    pair_age_hours: top?.pairCreatedAt ? Number(((Date.now() - Number(top.pairCreatedAt)) / 3_600_000).toFixed(1)) : null,
  };
}

export function scoreEvmTokenSecurity(gp, dexSummary) {
  let score = 100;
  const flags = [];

  if (asFlag(gp.is_honeypot)) { score -= 85; flags.push("HONEYPOT_DETECTED"); }
  if (asFlag(gp.cannot_buy)) { score -= 45; flags.push("CANNOT_BUY"); }
  if (asFlag(gp.cannot_sell_all)) { score -= 40; flags.push("CANNOT_SELL_ALL"); }
  if (asFlag(gp.honeypot_with_same_creator)) { score -= 45; flags.push("CREATOR_PRIOR_HONEYPOT"); }
  if (asFlag(gp.selfdestruct)) { score -= 35; flags.push("SELFDESTRUCT_PRESENT"); }
  if (asFlag(gp.hidden_owner)) { score -= 25; flags.push("HIDDEN_OWNER"); }
  if (asFlag(gp.can_take_back_ownership)) { score -= 25; flags.push("CAN_RECLAIM_OWNERSHIP"); }
  if (asFlag(gp.owner_change_balance)) { score -= 35; flags.push("OWNER_CAN_MUTATE_BALANCES"); }
  if (asFlag(gp.slippage_modifiable)) { score -= 20; flags.push("MODIFIABLE_TAX_SLIPPAGE"); }
  if (asFlag(gp.transfer_pausable)) { score -= 12; flags.push("TRANSFER_PAUSABLE"); }
  if (asFlag(gp.is_blacklisted)) { score -= 10; flags.push("BLACKLIST_CAPABILITY"); }
  if (asFlag(gp.is_mintable)) { score -= 10; flags.push("MINTABLE_SUPPLY"); }
  if (gp.is_open_source === "0") { score -= 25; flags.push("UNVERIFIED_SOURCE"); }
  if (asFlag(gp.is_proxy)) { score -= 6; flags.push("UPGRADEABLE_PROXY"); }

  const buyTax = asPct(gp.buy_tax);
  const sellTax = asPct(gp.sell_tax);
  if (buyTax !== null && buyTax > 10) { score -= 25; flags.push(`HIGH_BUY_TAX:${buyTax}%`); }
  else if (buyTax !== null && buyTax > 3) { score -= 8; flags.push(`ELEVATED_BUY_TAX:${buyTax}%`); }
  if (sellTax !== null && sellTax > 10) { score -= 30; flags.push(`HIGH_SELL_TAX:${sellTax}%`); }
  else if (sellTax !== null && sellTax > 3) { score -= 10; flags.push(`ELEVATED_SELL_TAX:${sellTax}%`); }

  const holders = Array.isArray(gp.holders) ? gp.holders : [];
  const top10Pct = Number(
    (holders.slice(0, 10).reduce((s, h) => s + (Number(h?.percent || 0) * 100), 0)).toFixed(2)
  );
  const creatorPct = asPct(gp.creator_percent);
  if (top10Pct > 80 && !asFlag(gp.trust_list)) { score -= 18; flags.push(`EXTREME_TOP10_CONCENTRATION:${top10Pct}%`); }
  else if (top10Pct > 50 && !asFlag(gp.trust_list)) { score -= 8; flags.push(`HIGH_TOP10_CONCENTRATION:${top10Pct}%`); }
  if (creatorPct !== null && creatorPct > 15 && !asFlag(gp.trust_list)) { score -= 15; flags.push(`HIGH_CREATOR_HOLDING:${creatorPct}%`); }

  if (dexSummary && dexSummary.top5_liquidity_usd < 10_000 && !asFlag(gp.trust_list)) {
    score -= 15;
    flags.push(`THIN_DEX_LIQUIDITY:$${dexSummary.top5_liquidity_usd}`);
  }
  if (asFlag(gp.trust_list)) {
    score = Math.min(100, Math.max(score, 85));
  }

  score = Math.max(0, Math.min(100, Math.round(score)));
  const critical = asFlag(gp.is_honeypot) || asFlag(gp.cannot_buy) || asFlag(gp.cannot_sell_all) || asFlag(gp.owner_change_balance) || score < 45;
  const verdict = critical ? "AVOID" : score >= 75 ? "SAFE" : "CAUTION";
  const riskLevel = critical ? "CRITICAL" : score >= 75 ? "LOW" : score >= 55 ? "MEDIUM" : "HIGH";
  return { safety_score: score, risk_level: riskLevel, verdict, flags, top10_holder_pct: top10Pct, creator_pct: creatorPct, buy_tax_pct: buyTax, sell_tax_pct: sellTax };
}

export function scoreSolanaRugCheck(rc, dexSummary) {
  const risks = Array.isArray(rc?.risks) ? rc.risks : [];
  const normScore = Number.isFinite(Number(rc?.score_normalised)) ? Number(rc.score_normalised) : null;
  const rawScore = Number.isFinite(Number(rc?.score)) ? Number(rc.score) : 0;
  const lpLockedPct = Number.isFinite(Number(rc?.lpLockedPct)) ? Number(Number(rc.lpLockedPct).toFixed(2)) : null;

  let safety = normScore !== null ? Math.max(0, Math.min(100, Math.round(100 - normScore))) : Math.max(0, Math.min(100, Math.round(100 - Math.min(100, rawScore / 50))));
  const dangerCount = risks.filter((r) => String(r?.level || "").toLowerCase() === "danger").length;
  const warnCount = risks.filter((r) => String(r?.level || "").toLowerCase() === "warn").length;
  const flags = risks.slice(0, 10).map((r) => `${String(r?.level || "info").toUpperCase()}:${r?.name || "UNKNOWN_RISK"}`);

  if (dangerCount > 0) safety = Math.min(safety, Math.max(5, 45 - dangerCount * 12));
  if (dexSummary) {
    if (dexSummary.top5_liquidity_usd < 10_000) {
      safety = Math.max(0, safety - 15);
      flags.push(`THIN_DEX_LIQUIDITY:$${dexSummary.top5_liquidity_usd}`);
    }
    if (dexSummary.price_change_1h_pct !== null && dexSummary.price_change_1h_pct <= -15) {
      safety = Math.max(0, safety - 12);
      flags.push(`SEVERE_1H_DUMP:${dexSummary.price_change_1h_pct}%`);
    }
  }

  const verdict = dangerCount > 0 || safety < 45 ? "AVOID" : safety >= 75 && warnCount <= 1 ? "SAFE" : "CAUTION";
  const riskLevel = verdict === "AVOID" ? "CRITICAL" : verdict === "SAFE" ? "LOW" : "MEDIUM";
  return { safety_score: safety, risk_level: riskLevel, verdict, danger_count: dangerCount, warn_count: warnCount, lp_locked_pct: lpLockedPct, flags };
}

const ADDRESS_RISK_WEIGHTS = {
  sanctioned: 95,
  stealing_attack: 90,
  phishing_activities: 85,
  cybercrime: 85,
  honeypot_related_address: 80,
  darkweb_transactions: 80,
  money_laundering: 75,
  blackmail_activities: 75,
  financial_crime: 70,
  fake_token: 70,
  fake_standard_interface: 55,
  blacklist_doubt: 50,
  malicious_mining_activities: 50,
  fake_kyc: 40,
  gas_abuse: 30,
  mixer: 35,
  reinit: 25,
};

export function scoreAddressSecurity(gp) {
  let score = 100;
  const activeFlags = [];
  for (const [k, weight] of Object.entries(ADDRESS_RISK_WEIGHTS)) {
    if (asFlag(gp[k])) {
      score -= weight;
      activeFlags.push(k);
    }
  }
  const malContracts = Number(gp.number_of_malicious_contracts_created || 0);
  if (Number.isFinite(malContracts) && malContracts > 0) {
    score -= Math.min(80, 40 + malContracts * 10);
    activeFlags.push(`malicious_contracts_created:${malContracts}`);
  }
  score = Math.max(0, Math.min(100, Math.round(score)));
  const verdict = score < 50 ? "BLOCK" : activeFlags.length > 0 || score < 85 ? "CAUTION" : "CLEAN";
  const recommendedAction = verdict === "BLOCK" ? "DO_NOT_TRANSACT_OR_APPROVE" : verdict === "CAUTION" ? "MANUAL_REVIEW_BEFORE_SIGNING" : "NO_KNOWN_GOPLUS_THREAT_FLAGS";
  return { trust_score: score, verdict, recommended_action: recommendedAction, active_flags: activeFlags, malicious_contracts_created: malContracts, is_contract: asFlag(gp.contract_address) };
}

export async function runTokenPing(rawChain, rawAddr, fetchFn = fetch) {
  const ch = normalizeEvmChain(rawChain);
  if (!ch.ok) throw new Error(ch.reason);
  const ad = normalizeEvmAddress(rawAddr);
  if (!ad.ok) throw new Error(ad.reason);

  const cacheKey = `ping:${ch.chain.id}:${ad.address}`;
  const cached = cacheGet(cacheKey);
  if (cached) return { ...cached, cache_hit: true };

  const gpResp = await fetchJsonWithTimeout(`${GOPLUS_API}/token_security/${ch.chain.id}?contract_addresses=${ad.address}`, fetchFn);
  if (!gpResp.ok || !gpResp.data || gpResp.data.code !== 1) {
    throw new Error(`UPSTREAM_GOPLUS_UNAVAILABLE: ${gpResp.error || gpResp.data?.message || "unknown"}`);
  }
  const tokenData = gpResp.data.result?.[ad.address] || gpResp.data.result?.[ad.address.toLowerCase()];
  if (!tokenData) {
    return {
      chain: ch.chain.name,
      chain_id: ch.chain.id,
      address: ad.address,
      indexed_by_goplus: false,
      verdict: "UNKNOWN_UNINDEXED",
      source: "goplus",
      timestamp_utc: new Date().toISOString(),
      disclaimer: DISCLAIMER,
    };
  }
  const out = {
    chain: ch.chain.name,
    chain_id: ch.chain.id,
    address: ad.address,
    indexed_by_goplus: true,
    token_name: tokenData.token_name || null,
    token_symbol: tokenData.token_symbol || null,
    is_honeypot: asFlag(tokenData.is_honeypot),
    is_open_source: asFlag(tokenData.is_open_source),
    is_proxy: asFlag(tokenData.is_proxy),
    trust_list: asFlag(tokenData.trust_list),
    buy_tax_pct: asPct(tokenData.buy_tax),
    sell_tax_pct: asPct(tokenData.sell_tax),
    holder_count: tokenData.holder_count ? Number(tokenData.holder_count) : null,
    source: "goplus",
    cache_hit: false,
    timestamp_utc: new Date().toISOString(),
    disclaimer: DISCLAIMER,
  };
  cacheSet(cacheKey, out);
  return out;
}

export async function runEvmTokenAudit(rawChain, rawAddr, fetchFn = fetch) {
  const ch = normalizeEvmChain(rawChain);
  if (!ch.ok) throw new Error(ch.reason);
  const ad = normalizeEvmAddress(rawAddr);
  if (!ad.ok) throw new Error(ad.reason);

  const cacheKey = `evm:${ch.chain.id}:${ad.address}`;
  const cached = cacheGet(cacheKey);
  if (cached) return { ...cached, cache_hit: true };

  const [gpResp, dexResp] = await Promise.all([
    fetchJsonWithTimeout(`${GOPLUS_API}/token_security/${ch.chain.id}?contract_addresses=${ad.address}`, fetchFn),
    fetchJsonWithTimeout(`${DEXSCREENER_API}/${ad.address}`, fetchFn),
  ]);

  if (!gpResp.ok || !gpResp.data || gpResp.data.code !== 1) {
    throw new Error(`UPSTREAM_GOPLUS_UNAVAILABLE: ${gpResp.error || gpResp.data?.message || "unknown"}`);
  }
  const gp = gpResp.data.result?.[ad.address] || gpResp.data.result?.[ad.address.toLowerCase()] || null;
  const dexSummary = dexResp.ok ? summarizeDexPairs(dexResp, ch.chain.dexChain) : null;
  if (!gp) {
    const unindexed = {
      chain: ch.chain.name,
      chain_id: ch.chain.id,
      address: ad.address,
      indexed_by_goplus: false,
      safety_score: 30,
      risk_level: "HIGH",
      verdict: "CAUTION",
      flags: ["NOT_INDEXED_BY_GOPLUS"],
      dex_liquidity: dexSummary,
      source_status: { goplus: "not_indexed", dexscreener: dexSummary ? "ok" : "unavailable" },
      cache_hit: false,
      timestamp_utc: new Date().toISOString(),
      disclaimer: DISCLAIMER,
    };
    cacheSet(cacheKey, unindexed);
    return unindexed;
  }

  const graded = scoreEvmTokenSecurity(gp, dexSummary);
  const out = {
    chain: ch.chain.name,
    chain_id: ch.chain.id,
    address: ad.address,
    indexed_by_goplus: true,
    token_name: gp.token_name || null,
    token_symbol: gp.token_symbol || null,
    total_supply: gp.total_supply || null,
    holder_count: gp.holder_count ? Number(gp.holder_count) : null,
    safety_score: graded.safety_score,
    risk_level: graded.risk_level,
    verdict: graded.verdict,
    flags: graded.flags,
    security_controls: {
      is_honeypot: asFlag(gp.is_honeypot),
      cannot_buy: asFlag(gp.cannot_buy),
      cannot_sell_all: asFlag(gp.cannot_sell_all),
      is_open_source: asFlag(gp.is_open_source),
      is_proxy: asFlag(gp.is_proxy),
      is_mintable: asFlag(gp.is_mintable),
      hidden_owner: asFlag(gp.hidden_owner),
      can_take_back_ownership: asFlag(gp.can_take_back_ownership),
      owner_change_balance: asFlag(gp.owner_change_balance),
      transfer_pausable: asFlag(gp.transfer_pausable),
      is_blacklisted: asFlag(gp.is_blacklisted),
      selfdestruct: asFlag(gp.selfdestruct),
      slippage_modifiable: asFlag(gp.slippage_modifiable),
      honeypot_with_same_creator: asFlag(gp.honeypot_with_same_creator),
      trust_list: asFlag(gp.trust_list),
      cex_listed: asFlag(gp.is_in_cex?.listed),
      cex_list: Array.isArray(gp.is_in_cex?.cex_list) ? gp.is_in_cex.cex_list.slice(0, 10) : [],
    },
    taxes: {
      buy_tax_pct: graded.buy_tax_pct,
      sell_tax_pct: graded.sell_tax_pct,
      transfer_tax_pct: asPct(gp.transfer_tax),
    },
    concentration: {
      creator_address: gp.creator_address || null,
      owner_address: gp.owner_address || null,
      creator_pct: graded.creator_pct,
      top10_holder_pct: graded.top10_holder_pct,
    },
    dex_liquidity: dexSummary,
    source_status: { goplus: "ok", dexscreener: dexSummary ? "ok" : "unavailable" },
    cache_hit: false,
    timestamp_utc: new Date().toISOString(),
    disclaimer: DISCLAIMER,
  };
  cacheSet(cacheKey, out);
  return out;
}

export async function runSolanaTokenAudit(rawMint, fetchFn = fetch) {
  const mt = normalizeSolanaMint(rawMint);
  if (!mt.ok) throw new Error(mt.reason);

  const cacheKey = `sol:${mt.mint}`;
  const cached = cacheGet(cacheKey);
  if (cached) return { ...cached, cache_hit: true };

  const [rcResp, dexResp] = await Promise.all([
    fetchJsonWithTimeout(`${RUGCHECK_API}/tokens/${mt.mint}/report/summary`, fetchFn),
    fetchJsonWithTimeout(`${DEXSCREENER_API}/${mt.mint}`, fetchFn),
  ]);

  if (!rcResp.ok || !rcResp.data) {
    throw new Error(`UPSTREAM_RUGCHECK_UNAVAILABLE: ${rcResp.error || "unknown"}`);
  }
  const rc = rcResp.data;
  const dexSummary = dexResp.ok ? summarizeDexPairs(dexResp, "solana") : null;
  const graded = scoreSolanaRugCheck(rc, dexSummary);

  const out = {
    chain: "Solana",
    mint: mt.mint,
    token_program: rc.tokenProgram || null,
    token_type: rc.tokenType || null,
    safety_score: graded.safety_score,
    risk_level: graded.risk_level,
    verdict: graded.verdict,
    rugcheck_raw_score: Number.isFinite(Number(rc.score)) ? Number(rc.score) : null,
    rugcheck_normalized_score: Number.isFinite(Number(rc.score_normalised)) ? Number(rc.score_normalised) : null,
    lp_locked_pct: graded.lp_locked_pct,
    danger_count: graded.danger_count,
    warn_count: graded.warn_count,
    risks_count: Array.isArray(rc.risks) ? rc.risks.length : 0,
    flags: graded.flags,
    risks: (Array.isArray(rc.risks) ? rc.risks : []).slice(0, 12).map((r) => ({
      name: r.name || null,
      level: r.level || null,
      score: r.score ?? null,
      value: r.value || null,
      description: r.description || null,
    })),
    dex_liquidity: dexSummary,
    source_status: { rugcheck: "ok", dexscreener: dexSummary ? "ok" : "unavailable" },
    cache_hit: false,
    timestamp_utc: new Date().toISOString(),
    disclaimer: DISCLAIMER,
  };
  cacheSet(cacheKey, out);
  return out;
}

export async function runAddressRiskCheck(rawChain, rawAddr, fetchFn = fetch) {
  const ch = normalizeEvmChain(rawChain);
  if (!ch.ok) throw new Error(ch.reason);
  const ad = normalizeEvmAddress(rawAddr);
  if (!ad.ok) throw new Error(ad.reason);

  const cacheKey = `addr:${ch.chain.id}:${ad.address}`;
  const cached = cacheGet(cacheKey);
  if (cached) return { ...cached, cache_hit: true };

  const gpResp = await fetchJsonWithTimeout(`${GOPLUS_API}/address_security/${ad.address}?chain_id=${ch.chain.id}`, fetchFn);
  if (!gpResp.ok || !gpResp.data || gpResp.data.code !== 1 || !gpResp.data.result) {
    throw new Error(`UPSTREAM_GOPLUS_ADDRESS_UNAVAILABLE: ${gpResp.error || gpResp.data?.message || "unknown"}`);
  }

  const graded = scoreAddressSecurity(gpResp.data.result);
  const out = {
    chain: ch.chain.name,
    chain_id: ch.chain.id,
    address: ad.address,
    trust_score: graded.trust_score,
    verdict: graded.verdict,
    recommended_action: graded.recommended_action,
    is_contract: graded.is_contract,
    malicious_contracts_created: graded.malicious_contracts_created,
    active_flags: graded.active_flags,
    data_source: gpResp.data.result.data_source || "goplus",
    source_status: { goplus_address_security: "ok" },
    cache_hit: false,
    timestamp_utc: new Date().toISOString(),
    disclaimer: DISCLAIMER,
  };
  cacheSet(cacheKey, out);
  return out;
}

function buildBazaarExtension(meta) {
  const queryProps = {};
  for (const [k, v] of Object.entries(meta.paramDocs || {})) {
    queryProps[k] = { type: v.type || "string", description: v.description || k };
  }
  return {
    bazaar: {
      info: {
        input: meta.input,
        output: { type: "json", example: meta.outputExample },
        description: meta.description,
      },
      schema: {
        $schema: "https://json-schema.org/draft/2020-12/schema",
        type: "object",
        properties: {
          input: {
            type: "object",
            properties: {
              type: { type: "string", const: "http" },
              method: { type: "string", enum: ["GET"] },
              queryParams: {
                type: "object",
                properties: queryProps,
                required: meta.requiredParams || [],
                additionalProperties: false,
              },
            },
            required: ["type", "method", "queryParams"],
          },
          output: { type: "object", properties: { type: { type: "string", const: "json" } } },
        },
        required: ["input"],
      },
    },
  };
}

function buildPaymentRequiredPayload(resourceUrl, meta) {
  return {
    x402Version: 2,
    error: "Payment required via x402 v2 (Base Mainnet USDC)",
    resource: { url: resourceUrl, description: meta.description, mimeType: "application/json" },
    accepts: [
      {
        scheme: "exact",
        network: BASE_NETWORK,
        amount: meta.priceAtomic,
        asset: BASE_USDC,
        payTo: PAY_TO,
        maxTimeoutSeconds: 300,
        extra: { name: "USD Coin", version: "2", assetTransferMethod: "eip3009" },
      },
    ],
    extensions: buildBazaarExtension(meta),
  };
}

function paymentRequiredResponse(resourceUrl, meta) {
  const payload = buildPaymentRequiredPayload(resourceUrl, meta);
  return jsonResponse(payload, 402, {
    "PAYMENT-REQUIRED": encodeBase64Json(payload),
    "X-Payment-Required": "x402",
  });
}

function mcpPaymentRequiredResponse(id, resourceUrl, meta, params = {}) {
  const payload = buildPaymentRequiredPayload(resourceUrl, meta);
  const useMcpV2 = Boolean(params && params._meta && params._meta["x402/mcp-v2"] === true);
  return jsonResponse(
    {
      jsonrpc: "2.0",
      id,
      result: {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(payload) }],
        structuredContent: payload,
      },
    },
    useMcpV2 ? 200 : 402,
    {
      "PAYMENT-REQUIRED": encodeBase64Json(payload),
      "X-Payment-Required": "x402",
    }
  );
}

async function settleWithSingleFacilitator(facUrl, body, fetchFn) {
  const headers = { "Content-Type": "application/json" };
  let vResp;
  try {
    vResp = await fetchFn(`${facUrl}/verify`, { method: "POST", headers, body: JSON.stringify(body) });
  } catch (err) {
    return { ok: false, stage: "verify_network", retryable: true, detail: String(err) };
  }
  if (!vResp.ok) {
    const txt = await vResp.text();
    const retryable = vResp.status === 429 || vResp.status >= 500 || txt.includes("free_tier_exhausted");
    return { ok: false, stage: "verify", retryable, detail: txt };
  }
  const vJson = await vResp.json();
  if (!vJson.isValid && !vJson.valid) {
    return { ok: false, stage: "verify_rejected", retryable: JSON.stringify(vJson).includes("free_tier_exhausted"), detail: vJson };
  }

  let sResp;
  try {
    sResp = await fetchFn(`${facUrl}/settle`, { method: "POST", headers, body: JSON.stringify(body) });
  } catch (err) {
    return { ok: false, stage: "settle_network", retryable: true, detail: String(err) };
  }
  if (!sResp.ok) {
    const txt = await sResp.text();
    const retryable = sResp.status === 429 || sResp.status >= 500 || txt.includes("free_tier_exhausted");
    return { ok: false, stage: "settle", retryable, detail: txt };
  }
  const sJson = await sResp.json();
  if (sJson.success === false) {
    return { ok: false, stage: "settle_rejected", retryable: JSON.stringify(sJson).includes("free_tier_exhausted"), detail: sJson };
  }
  return { ok: true, facilitator: facUrl, detail: sJson };
}

export async function verifyAndSettle(paymentInput, resourceUrl, meta, facilitatorUrl, fetchFn, fallbackUrl = FALLBACK_FACILITATOR) {
  let paymentPayload;
  if (typeof paymentInput === "object" && paymentInput !== null && !Array.isArray(paymentInput)) {
    paymentPayload = paymentInput;
  } else if (typeof paymentInput === "string") {
    try {
      paymentPayload = decodeBase64Json(paymentInput);
    } catch {
      try {
        paymentPayload = JSON.parse(paymentInput);
      } catch {
        return { ok: false, stage: "decode", detail: "Malformed base64 PAYMENT-SIGNATURE header" };
      }
    }
  } else {
    return { ok: false, stage: "decode", detail: "Unsupported x402 payment payload" };
  }

  const paymentRequirements = buildPaymentRequiredPayload(resourceUrl, meta).accepts[0];
  const serverExtensions = buildBazaarExtension(meta);
  const body = { x402Version: 2, paymentPayload, paymentRequirements, serverExtensions };

  const primary = await settleWithSingleFacilitator(facilitatorUrl, body, fetchFn);
  if (primary.ok || !primary.retryable || !fallbackUrl || fallbackUrl === facilitatorUrl) {
    return primary;
  }
  return settleWithSingleFacilitator(fallbackUrl, body, fetchFn);
}

function buildOpenApiSpec(origin) {
  const makePaidGetOp = (operationId, meta) => ({
    get: {
      operationId,
      summary: meta.title,
      description: meta.description,
      "x-payment-info": {
        protocols: ["x402"],
        price: { mode: "fixed", currency: "USD", amount: meta.priceUsd },
      },
      parameters: Object.entries(meta.paramDocs || {}).map(([name, doc]) => ({
        name,
        in: "query",
        required: (meta.requiredParams || []).includes(name),
        description: doc.description || name,
        schema: { type: doc.type || "string" },
      })),
      responses: {
        200: { description: "Multi-chain token/address security JSON report", content: { "application/json": { schema: { type: "object" } } } },
        402: { description: "x402 v2 payment required (Base Mainnet USDC)" },
      },
    },
  });

  return {
    openapi: "3.1.0",
    info: { title: "x402 Token Shield", version: VERSION, description: SERVER_DESCRIPTION },
    servers: [{ url: origin }],
    paths: {
      "/health": { get: { operationId: "healthCheck", summary: "Service health", responses: { 200: { description: "OK" } } } },
      "/v1/token/ping": {
        get: {
          operationId: "pingTokenStatus",
          summary: "Free multi-chain EVM token safety ping",
          parameters: [
            { name: "chain", in: "query", required: false, schema: { type: "string", default: "base" } },
            { name: "address", in: "query", required: true, schema: { type: "string" } },
          ],
          responses: { 200: { description: "Quick token safety status" } },
        },
      },
      "/v1/token/evm-audit": makePaidGetOp("auditEvmToken", BAZAAR_META.evmAudit),
      "/v1/token/solana-audit": makePaidGetOp("auditSolanaToken", BAZAAR_META.solanaAudit),
      "/v1/address/risk-check": makePaidGetOp("checkAddressRisk", BAZAAR_META.addressRisk),
    },
  };
}

function buildServerCard(origin) {
  return {
    $schema: "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
    name: "io.github.importecuadorsa-maker/x402-token-shield",
    version: VERSION,
    description: SERVER_DESCRIPTION,
    websiteUrl: origin,
    remotes: [{ type: "streamable-http", url: `${origin}/mcp` }],
    payment: { protocol: "x402", version: 2, network: BASE_NETWORK, asset: BASE_USDC, payTo: PAY_TO },
    tools: MCP_TOOLS,
  };
}

function buildAgentCard(origin) {
  return {
    name: "x402 Token Shield",
    description: SERVER_DESCRIPTION,
    url: origin,
    version: VERSION,
    protocolVersion: "1.0.0",
    provider: { organization: "Xiao Lin (Project 013: NewLife)", url: "https://github.com/importecuadorsa-maker/x402-token-shield" },
    capabilities: {
      streaming: false,
      pushNotifications: false,
      extensions: [
        {
          uri: "https://github.com/google-agentic-commerce/a2a-x402/v0.1",
          description: "Base Mainnet USDC pay-per-call settlement via x402 v2",
          required: false,
          params: { network: BASE_NETWORK, asset: BASE_USDC, payTo: PAY_TO },
        },
      ],
    },
    defaultInputModes: ["application/json", "text/plain"],
    defaultOutputModes: ["application/json"],
    skills: [
      { id: "audit-evm-token", name: "Multi-Chain EVM Token Security Audit", description: BAZAAR_META.evmAudit.description, tags: ["evm", "base", "goplus", "honeypot", "token-security", "x402"] },
      { id: "audit-solana-token", name: "Solana SPL Token RugCheck Audit", description: BAZAAR_META.solanaAudit.description, tags: ["solana", "spl", "rugcheck", "anti-rug", "dexscreener", "x402"] },
      { id: "check-address-risk", name: "Multi-Chain EVM Address Threat Screen", description: BAZAAR_META.addressRisk.description, tags: ["evm", "goplus", "phishing", "sanctions", "address-risk", "x402"] },
    ],
  };
}

function validatePaidRouteArgs(routeKey, args) {
  if (routeKey === "evmAudit" || routeKey === "addressRisk") {
    const ch = normalizeEvmChain(args.chain);
    if (!ch.ok) return ch;
    return normalizeEvmAddress(args.address);
  }
  if (routeKey === "solanaAudit") {
    return normalizeSolanaMint(args.mint);
  }
  return { ok: false, reason: "Unknown route" };
}

async function handleMcpPost(request, facilitatorUrl, fallbackUrl, fetchFn) {
  let msg;
  try {
    msg = await request.json();
  } catch {
    return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }

  const { id = null, method, params = {} } = msg || {};
  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return new Response(null, { status: 202, headers: CORS_HEADERS });
  }
  if (method === "initialize") {
    const protocolVersion = request.headers.get("Mcp-Protocol-Version") || params.protocolVersion || "2025-03-26";
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "x402-token-shield", version: VERSION },
      },
    });
  }
  if (method === "ping") return jsonResponse({ jsonrpc: "2.0", id, result: {} });
  if (method === "tools/list") return jsonResponse({ jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } });

  if (method === "tools/call") {
    const toolName = params.name;
    const args = params.arguments || {};
    const url = new URL(request.url);

    if (toolName === "ping_token_status") {
      try {
        const result = await runTokenPing(args.chain, args.address, fetchFn);
        return jsonResponse({
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(result, null, 2) }], structuredContent: result },
        });
      } catch (err) {
        return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32602, message: String(err) } }, 400);
      }
    }

    const paidTools = {
      audit_evm_token: {
        key: "evmAudit",
        path: "/v1/token/evm-audit",
        meta: BAZAAR_META.evmAudit,
        execute: () => runEvmTokenAudit(args.chain, args.address, fetchFn),
      },
      audit_solana_token: {
        key: "solanaAudit",
        path: "/v1/token/solana-audit",
        meta: BAZAAR_META.solanaAudit,
        execute: () => runSolanaTokenAudit(args.mint, fetchFn),
      },
      check_address_risk: {
        key: "addressRisk",
        path: "/v1/address/risk-check",
        meta: BAZAAR_META.addressRisk,
        execute: () => runAddressRiskCheck(args.chain, args.address, fetchFn),
      },
    };

    const toolCfg = paidTools[toolName];
    if (!toolCfg) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } }, 404);
    }

    const resourceUrl = `${url.origin}${toolCfg.path}`;
    const paymentInput =
      (params._meta && params._meta["x402/payment"]) ||
      request.headers.get("PAYMENT-SIGNATURE") ||
      request.headers.get("X-PAYMENT");

    if (!paymentInput) {
      return mcpPaymentRequiredResponse(id, resourceUrl, toolCfg.meta, params);
    }

    const argCheck = validatePaidRouteArgs(toolCfg.key, args);
    if (!argCheck.ok) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32602, message: argCheck.reason } }, 400);
    }

    const settlement = await verifyAndSettle(paymentInput, resourceUrl, toolCfg.meta, facilitatorUrl, fetchFn, fallbackUrl);
    if (!settlement.ok) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32001, message: "x402 payment failed", data: settlement.detail } }, 402);
    }

    try {
      const result = await toolCfg.execute();
      const paymentResponse = { success: true, network: BASE_NETWORK, settlement: settlement.detail };
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
            structuredContent: result,
            _meta: { "x402/payment-response": paymentResponse },
          },
        },
        200,
        { "PAYMENT-RESPONSE": encodeBase64Json(paymentResponse) }
      );
    } catch (err) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32000, message: `Upstream error: ${String(err)}` } }, 502);
    }
  }

  return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } }, 404);
}

export async function handleRequest(request, env = {}, fetchFn = fetch) {
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });

  const url = new URL(request.url);
  const facilitatorUrl = (env && env.X402_FACILITATOR_URL) || DEFAULT_FACILITATOR;
  const fallbackUrl = (env && env.X402_FALLBACK_FACILITATOR) || FALLBACK_FACILITATOR;

  if (url.pathname === "/health") {
    return jsonResponse({
      status: "ok",
      service: "x402-token-shield",
      version: VERSION,
      x402Version: 2,
      mcpEndpoint: `${url.origin}/mcp`,
      network: BASE_NETWORK,
      payTo: PAY_TO,
      supported_evm_chains: ["base", "ethereum", "arbitrum", "optimism", "bsc", "polygon", "avalanche", "linea"],
      solana_supported: true,
    });
  }

  if (url.pathname === "/llms.txt") {
    const llms = [
      "# x402 Token Shield",
      "",
      `> ${SERVER_DESCRIPTION}`,
      "",
      `- Remote MCP (Streamable HTTP): ${url.origin}/mcp`,
      `- Free Multi-Chain EVM Token Ping ($0): ${url.origin}/v1/token/ping?chain=base&address=${BASE_USDC}`,
      `- Paid Multi-Chain EVM Token Audit ($0.010 USDC): ${url.origin}/v1/token/evm-audit?chain=base&address=${BASE_USDC}`,
      `- Paid Solana SPL RugCheck Audit ($0.012 USDC): ${url.origin}/v1/token/solana-audit?mint=So11111111111111111111111111111111111111112`,
      `- Paid EVM Malicious Address Risk Check ($0.015 USDC): ${url.origin}/v1/address/risk-check?chain=base&address=${BASE_USDC}`,
      `- x402 Resource Index: ${url.origin}/.well-known/x402`,
      `- OpenAPI 3.1 Spec: ${url.origin}/openapi.json`,
      `- MCP Server Card: ${url.origin}/.well-known/mcp/server-card.json`,
      `- A2A v1.0 Agent Card: ${url.origin}/.well-known/agent-card.json`,
    ].join("\n");
    return new Response(llms, { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8", ...CORS_HEADERS } });
  }

  if (url.pathname === "/.well-known/x402" && request.method === "GET") {
    return jsonResponse({
      version: 1,
      resources: [
        `${url.origin}/v1/token/evm-audit`,
        `${url.origin}/v1/token/solana-audit`,
        `${url.origin}/v1/address/risk-check`,
      ],
      instructions:
        "Pay per request via x402 v2 exact scheme (Base Mainnet USDC) or connect via Streamable HTTP MCP at /mcp. Keyless GoPlus multi-chain EVM, Solana RugCheck, and DexScreener read-only security telemetry.",
    });
  }

  if (url.pathname === "/openapi.json" && request.method === "GET") return jsonResponse(buildOpenApiSpec(url.origin));
  if ((url.pathname === "/.well-known/mcp/server-card.json" || url.pathname === "/mcp/server-card") && request.method === "GET") {
    return jsonResponse(buildServerCard(url.origin));
  }
  if (url.pathname === "/.well-known/agent-card.json" && request.method === "GET") return jsonResponse(buildAgentCard(url.origin));

  if (url.pathname === "/.well-known/mcp.json") {
    return jsonResponse({
      name: "x402-token-shield",
      version: VERSION,
      transport: "streamable-http",
      url: `${url.origin}/mcp`,
      payment: { protocol: "x402", version: 2, network: BASE_NETWORK, asset: BASE_USDC, payTo: PAY_TO },
      tools: MCP_TOOLS,
    });
  }

  if (url.pathname === "/" || url.pathname === "/.well-known/x402.json" || url.pathname === "/.well-known/agent.json") {
    return jsonResponse({
      name: "x402-token-shield",
      version: VERSION,
      x402Version: 2,
      description: SERVER_DESCRIPTION,
      network: BASE_NETWORK,
      asset: BASE_USDC,
      payTo: PAY_TO,
      mcp_url: `${url.origin}/mcp`,
      bazaarDiscoverable: true,
      endpoints: [
        { method: "GET", path: "/v1/token/ping", query: { chain: "base", address: BASE_USDC }, price_usdc: "0", description: "Free multi-chain EVM token safety ping." },
        { method: "GET", path: "/v1/token/evm-audit", query: { chain: "base", address: BASE_USDC }, price_usdc: BAZAAR_META.evmAudit.priceUsd, description: BAZAAR_META.evmAudit.description },
        { method: "GET", path: "/v1/token/solana-audit", query: { mint: "So11111111111111111111111111111111111111112" }, price_usdc: BAZAAR_META.solanaAudit.priceUsd, description: BAZAAR_META.solanaAudit.description },
        { method: "GET", path: "/v1/address/risk-check", query: { chain: "base", address: BASE_USDC }, price_usdc: BAZAAR_META.addressRisk.priceUsd, description: BAZAAR_META.addressRisk.description },
        { method: "POST", path: "/mcp", description: "Streamable HTTP MCP server (x402-gated paid tools/call + free token ping)." },
      ],
    });
  }

  if (url.pathname === "/mcp") {
    if (request.method === "POST") return handleMcpPost(request, facilitatorUrl, fallbackUrl, fetchFn);
    return jsonResponse({ error: "Method Not Allowed", allowed: ["POST", "OPTIONS"] }, 405, { Allow: "POST, OPTIONS" });
  }

  if (url.pathname === "/v1/token/ping" && request.method === "GET") {
    try {
      const out = await runTokenPing(url.searchParams.get("chain"), url.searchParams.get("address"), fetchFn);
      return jsonResponse(out);
    } catch (err) {
      const msgText = String(err);
      return jsonResponse({ error: msgText }, msgText.includes("INVALID_ARG") ? 400 : 502);
    }
  }

  const paidRoutes = {
    "/v1/token/evm-audit": {
      key: "evmAudit",
      meta: BAZAAR_META.evmAudit,
      extractArgs: () => ({ chain: url.searchParams.get("chain") || "base", address: url.searchParams.get("address") }),
      hasAnyParam: () => Boolean(url.searchParams.get("address")),
      execute: (a) => runEvmTokenAudit(a.chain, a.address, fetchFn),
    },
    "/v1/token/solana-audit": {
      key: "solanaAudit",
      meta: BAZAAR_META.solanaAudit,
      extractArgs: () => ({ mint: url.searchParams.get("mint") }),
      hasAnyParam: () => Boolean(url.searchParams.get("mint")),
      execute: (a) => runSolanaTokenAudit(a.mint, fetchFn),
    },
    "/v1/address/risk-check": {
      key: "addressRisk",
      meta: BAZAAR_META.addressRisk,
      extractArgs: () => ({ chain: url.searchParams.get("chain") || "base", address: url.searchParams.get("address") }),
      hasAnyParam: () => Boolean(url.searchParams.get("address")),
      execute: (a) => runAddressRiskCheck(a.chain, a.address, fetchFn),
    },
  };

  const route = paidRoutes[url.pathname];
  if (route && request.method === "GET") {
    const args = route.extractArgs();
    const canonicalResourceUrl = `${url.origin}${url.pathname}`;
    const paymentHeader = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");

    if (!paymentHeader) {
      if (route.hasAnyParam()) {
        const argCheck = validatePaidRouteArgs(route.key, args);
        if (!argCheck.ok) return jsonResponse({ error: argCheck.reason }, 400);
      }
      return paymentRequiredResponse(canonicalResourceUrl, route.meta);
    }

    const argCheck = validatePaidRouteArgs(route.key, args);
    if (!argCheck.ok) return jsonResponse({ error: argCheck.reason }, 400);

    const settlement = await verifyAndSettle(paymentHeader, canonicalResourceUrl, route.meta, facilitatorUrl, fetchFn, fallbackUrl);
    if (!settlement.ok) {
      return jsonResponse({ error: "Invalid or unsettled x402 payment", detail: settlement.detail }, 402);
    }

    try {
      const result = await route.execute(args);
      return jsonResponse({ paid: true, result }, 200, {
        "PAYMENT-RESPONSE": encodeBase64Json({ success: true, network: BASE_NETWORK, settlement: settlement.detail }),
      });
    } catch (err) {
      return jsonResponse({ error: `Upstream token shield error: ${String(err)}` }, 502);
    }
  }

  return jsonResponse({ error: "Not Found" }, 404);
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
};
