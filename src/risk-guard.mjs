/**
 * SolMandate Ecosystem Risk Guard — Birdeye MCP / Data API + Solscan API Integration.
 *
 * Pre-signing risk intelligence firewall before an AI agent executes an x402 / SPL payment:
 * 1. Birdeye Token & Market Guard (compatible with Birdeye MCP Server output & public-api.birdeye.so):
 *    - Blocks tokens with active freeze authority or suspicious low liquidity / extreme slippage vs quote.
 * 2. Solana RPC mint account (no key needed):
 *    - Blocks a freeze authority or permanent delegate on a mint that is not allowlisted.
 *      Birdeye's token_overview does not return these, and token_security needs a paid plan.
 * 3. Solscan Account & Mint Intelligence (compatible with pro-api.solscan.io v2.0 & on-chain SPL Mint fallback):
 *    - Blocks mismatched token decimals.
 *
 * Fails closed: if a required source has no key, errors, times out, or returns incomplete
 * data, the payment is blocked. Only the operator can relax this, through `requiredSources`
 * or SOLMANDATE_RISK_SOURCES; it is deliberately not an MCP tool argument.
 */

export const RISK_SOURCES = ['birdeye', 'mint', 'solscan'];
export const DEFAULT_RISK_RPC_URL = 'https://api.mainnet-beta.solana.com';

/** "birdeye,mint,solscan" (default) | a subset | "none". Unknown names throw, so a typo blocks. */
export function parseRiskSources(value = process.env.SOLMANDATE_RISK_SOURCES) {
  const text = String(value ?? '').trim().toLowerCase();
  if (!text) return [...RISK_SOURCES];
  if (text === 'none') return [];
  return assertRiskSources(text.split(',').map((x) => x.trim()));
}

function assertRiskSources(sources) {
  for (const s of sources) {
    if (!RISK_SOURCES.includes(s)) throw new Error(`Unknown risk source "${s}"`);
  }
  return sources;
}

async function fetchJson(fetchImpl, label, url, init, timeoutMs) {
  let resp;
  try {
    resp = await fetchImpl(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
  } catch (err) {
    const why = err?.name === 'TimeoutError' ? `timed out after ${timeoutMs} ms` : 'request failed';
    return { error: `${label} ${why}` };
  }
  if (!resp.ok) return { error: `${label} returned HTTP ${resp.status}` };
  try {
    return { json: await resp.json() };
  } catch {
    return { error: `${label} returned an unreadable response` };
  }
}

async function fetchJsonData(fetchImpl, label, url, headers, timeoutMs) {
  const { json, error } = await fetchJson(fetchImpl, label, url, { headers }, timeoutMs);
  if (error) return { error };
  if (json?.success === false || !json?.data || typeof json.data !== 'object') {
    return { error: `${label} returned no data for this token` };
  }
  return { data: json.data };
}

/** Reads the SPL Token / Token-2022 mint account straight from Solana. */
export async function fetchMintAccount({ tokenMint, rpcUrl, fetchImpl = globalThis.fetch, timeoutMs = 5000 }) {
  const { json, error } = await fetchJson(
    fetchImpl,
    'Solana RPC',
    rpcUrl,
    {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        jsonrpc: '2.0', id: 1, method: 'getAccountInfo', params: [tokenMint, { encoding: 'jsonParsed' }],
      }),
    },
    timeoutMs
  );
  if (error) return { error };
  const account = json?.result?.value;
  const parsed = account?.data?.parsed;
  const info = parsed?.info;
  if (
    !['spl-token', 'spl-token-2022'].includes(account?.data?.program) ||
    parsed?.type !== 'mint' ||
    !Number.isInteger(info?.decimals) ||
    info.freezeAuthority === undefined
  ) {
    return { error: 'Solana RPC returned no token mint at this address' };
  }
  const delegate = (info.extensions || []).find((x) => x.extension === 'permanentDelegate')?.state?.delegate;
  return {
    data: { decimals: info.decimals, freezeAuthority: info.freezeAuthority, permanentDelegate: delegate || null },
  };
}

export const KNOWN_SAFE_MINTS = new Set([
  'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', // Mainnet USDC
  '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU', // Devnet Circle USDC
]);

export function evaluateBirdeyeMcpReport(birdeyeData, paymentIntent = {}) {
  const reasons = [];
  let riskScore = 0;

  if (!birdeyeData || typeof birdeyeData !== 'object') {
    return { allowed: false, riskScore: 100, reasons: ['Missing Birdeye token intelligence payload'] };
  }

  if (paymentIntent.tokenMint && birdeyeData.address !== paymentIntent.tokenMint) {
    return { allowed: false, riskScore: 100, reasons: ['Birdeye report is for a different token mint'] };
  }
  if (
    !Number.isFinite(birdeyeData.liquidityUsd) ||
    !Number.isFinite(birdeyeData.priceUsd) ||
    birdeyeData.priceUsd <= 0
  ) {
    return { allowed: false, riskScore: 100, reasons: ['Birdeye report lacks a valid price or liquidity'] };
  }

  if (birdeyeData.freezeable === true || birdeyeData.freezeAuthority) {
    // Note: Circle USDC legitimately has freeze authority; only flag unknown non-USDC tokens
    if (!KNOWN_SAFE_MINTS.has(birdeyeData.address || paymentIntent.tokenMint)) {
      riskScore += 55;
      reasons.push('Token has active freezeAuthority on non-allowlisted mint');
    }
  }

  if (birdeyeData.mutableMetadata === true && birdeyeData.isTrueToken === false) {
    riskScore += 60;
    reasons.push('Unverified mutable token flagged as potential impersonator');
  }

  if (typeof birdeyeData.liquidityUsd === 'number' && birdeyeData.liquidityUsd < 1000) {
    riskScore += 50;
    reasons.push(`Critically low Birdeye liquidity ($${birdeyeData.liquidityUsd} < $1,000 threshold)`);
  }

  if (
    typeof birdeyeData.priceUsd === 'number' &&
    typeof paymentIntent.quotedTokenPriceUsd === 'number' &&
    birdeyeData.priceUsd > 0
  ) {
    const driftPct =
      (Math.abs(paymentIntent.quotedTokenPriceUsd - birdeyeData.priceUsd) / birdeyeData.priceUsd) *
      100;
    const maxDrift = paymentIntent.maxPriceDriftPct ?? 3.0;
    if (driftPct > maxDrift) {
      riskScore += 70;
      reasons.push(
        `Quote price drift ${driftPct.toFixed(2)}% exceeds ${maxDrift}% Birdeye oracle threshold`
      );
    }
  }

  if (typeof birdeyeData.top10HolderPercent === 'number' && birdeyeData.top10HolderPercent > 0.9) {
    riskScore += 35;
    reasons.push('Top-10 holder concentration > 90%');
  }

  return {
    allowed: riskScore < 50,
    riskScore: Math.min(100, riskScore),
    reasons,
    source: birdeyeData.source || 'birdeye-mcp',
  };
}

export async function runPreSignRiskCheck({
  tokenMint,
  merchant,
  amountAtomic,
  decimals = 6,
  birdeyeReport = null,
  birdeyeApiKey = process.env.BIRDEYE_API_KEY || '',
  solscanApiKey = process.env.SOLSCAN_API_KEY || '',
  rpcUrl = process.env.SOLMANDATE_RISK_RPC_URL || DEFAULT_RISK_RPC_URL,
  // Allowlisted mints are USDC, so a live price far from $1 is a depeg and blocks the payment.
  quotedTokenPriceUsd = KNOWN_SAFE_MINTS.has(tokenMint) ? 1 : undefined,
  denylist = new Set(),
  fetchImpl = globalThis.fetch,
  requiredSources = parseRiskSources(),
  timeoutMs = 5000,
}) {
  assertRiskSources(requiredSources);
  const checks = [];
  const block = (reason) => ({
    allowed: false,
    code: 'RiskDataUnavailable',
    riskScore: 100,
    reasons: [reason],
    checks,
  });

  if (denylist.has(String(merchant))) {
    return {
      allowed: false,
      riskScore: 100,
      reasons: [`Merchant ${merchant} is on SolMandate threat denylist`],
      checks: ['denylist'],
    };
  }

  if (BigInt(amountAtomic) <= 0n) {
    return {
      allowed: false,
      riskScore: 100,
      reasons: ['Payment amount must be positive'],
      checks: ['amount-sanity'],
    };
  }

  // 1. Birdeye. A caller-supplied report can block, but never replaces the live lookup when a
  //    key is configured: an agent under prompt injection could otherwise forge its own report.
  let riskScore = 5;
  if (birdeyeReport) {
    const res = evaluateBirdeyeMcpReport(birdeyeReport, { tokenMint });
    checks.push('birdeye-supplied-report');
    if (!res.allowed) return { ...res, checks };
    riskScore = Math.max(riskScore, res.riskScore);
  }
  if (birdeyeApiKey) {
    const { data, error } = await fetchJsonData(
      fetchImpl,
      'Birdeye',
      `https://public-api.birdeye.so/defi/token_overview?address=${encodeURIComponent(tokenMint)}`,
      { 'X-API-KEY': birdeyeApiKey, 'x-chain': 'solana' },
      timeoutMs
    );
    if (error) {
      if (requiredSources.includes('birdeye')) return block(error);
      checks.push('birdeye-unavailable');
    } else {
      const res = evaluateBirdeyeMcpReport(
        {
          address: tokenMint,
          priceUsd: data.price,
          liquidityUsd: data.liquidity,
          source: 'birdeye-live-api',
        },
        { tokenMint, quotedTokenPriceUsd }
      );
      checks.push('birdeye-live-api');
      if (!res.allowed) return { ...res, checks };
      riskScore = Math.max(riskScore, res.riskScore);
    }
  } else if (!birdeyeReport) {
    if (requiredSources.includes('birdeye')) {
      return block('Birdeye check unavailable: no BIRDEYE_API_KEY and no Birdeye report');
    }
    checks.push('birdeye-skipped-by-operator');
  }

  // 2. Mint account on Solana: decimals and issuer powers over balances.
  if (requiredSources.includes('mint')) {
    const { data, error } = await fetchMintAccount({ tokenMint, rpcUrl, fetchImpl, timeoutMs });
    if (error) return block(error);
    checks.push('solana-mint-account');
    const reasons = [];
    if (data.decimals !== decimals) {
      reasons.push(`Token decimals mismatch: quote says ${decimals}, the mint has ${data.decimals}`);
    }
    if (!KNOWN_SAFE_MINTS.has(tokenMint)) {
      if (data.freezeAuthority) reasons.push('Mint is not allowlisted and its issuer can freeze balances');
      if (data.permanentDelegate) reasons.push('Mint is not allowlisted and a permanent delegate can move balances');
    }
    if (reasons.length) return { allowed: false, riskScore: 95, reasons, checks };
  } else {
    checks.push('mint-skipped-by-operator');
  }

  // 3. Solscan v2 token metadata.
  if (solscanApiKey) {
    const { data, error } = await fetchJsonData(
      fetchImpl,
      'Solscan',
      `https://pro-api.solscan.io/v2.0/token/meta?address=${encodeURIComponent(tokenMint)}`,
      { token: solscanApiKey },
      timeoutMs
    );
    if (error || !Number.isInteger(data.decimals)) {
      if (requiredSources.includes('solscan')) {
        return block(error || 'Solscan returned no token decimals');
      }
      checks.push('solscan-unavailable');
    } else {
      checks.push('solscan-v2-token-meta');
      if (data.decimals !== decimals) {
        return {
          allowed: false,
          riskScore: 95,
          reasons: [`Token decimals mismatch: quote says ${decimals}, Solscan reports ${data.decimals}`],
          checks,
        };
      }
    }
  } else {
    if (requiredSources.includes('solscan')) {
      return block('Solscan check unavailable: no SOLSCAN_API_KEY');
    }
    checks.push('solscan-skipped-by-operator');
  }

  return { allowed: true, riskScore, reasons: [], checks };
}
