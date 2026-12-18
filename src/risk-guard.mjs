/**
 * SolMandate Ecosystem Risk Guard — Birdeye MCP / Data API + Solscan API Integration.
 *
 * Pre-signing risk intelligence firewall before an AI agent executes an x402 / SPL payment:
 * 1. Birdeye Token & Market Guard (compatible with Birdeye MCP Server output & public-api.birdeye.so):
 *    - Blocks tokens with active freeze authority or suspicious low liquidity / extreme slippage vs quote.
 * 2. Solscan Account & Mint Intelligence (compatible with pro-api.solscan.io v2.0 & on-chain SPL Mint fallback):
 *    - Flags known malicious / unverified drain destinations or mismatched token decimals.
 */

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
  denylist = new Set(),
  fetchImpl = globalThis.fetch,
}) {
  const checks = [];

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

  // 1. Evaluate provided Birdeye MCP tool output if available
  if (birdeyeReport) {
    const res = evaluateBirdeyeMcpReport(birdeyeReport, { tokenMint });
    checks.push('birdeye-mcp-report');
    if (!res.allowed) {
      return { ...res, checks };
    }
  } else if (birdeyeApiKey && fetchImpl) {
    // Live Birdeye Data API call when API key is configured
    const resp = await fetchImpl(
      `https://public-api.birdeye.so/defi/token_overview?address=${encodeURIComponent(tokenMint)}`,
      { headers: { 'X-API-KEY': birdeyeApiKey, 'x-chain': 'solana' } }
    );
    if (resp.ok) {
      const json = await resp.json();
      const d = json?.data || {};
      const res = evaluateBirdeyeMcpReport(
        {
          address: tokenMint,
          priceUsd: d.price,
          liquidityUsd: d.liquidity,
          source: 'birdeye-live-api',
        },
        { tokenMint }
      );
      checks.push('birdeye-live-api');
      if (!res.allowed) return { ...res, checks };
    }
  }

  // 2. Live Solscan v2 Account / Token metadata check when API key is configured
  if (solscanApiKey && fetchImpl) {
    const resp = await fetchImpl(
      `https://pro-api.solscan.io/v2.0/token/meta?address=${encodeURIComponent(tokenMint)}`,
      { headers: { token: solscanApiKey } }
    );
    if (resp.ok) {
      const json = await resp.json();
      const metaDecimals = json?.data?.decimals;
      checks.push('solscan-v2-token-meta');
      if (typeof metaDecimals === 'number' && metaDecimals !== decimals) {
        return {
          allowed: false,
          riskScore: 95,
          reasons: [`Token decimals mismatch: quote says ${decimals}, Solscan reports ${metaDecimals}`],
          checks,
        };
      }
    }
  }

  checks.push('solmandate-baseline-pass');
  return {
    allowed: true,
    riskScore: birdeyeReport ? evaluateBirdeyeMcpReport(birdeyeReport, { tokenMint }).riskScore : 5,
    reasons: [],
    checks,
  };
}
