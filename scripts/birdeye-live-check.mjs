// Live, read-only check against Birdeye and Solana Mainnet. Signs nothing and spends nothing.
//   node scripts/birdeye-live-check.mjs
// Put BIRDEYE_API_KEY in .env (git-ignored) to include live price and liquidity.

import crypto from 'node:crypto';
import fs from 'node:fs';
import { Keypair } from '@solana/web3.js';
import { deriveVaultPda } from '../src/sdk.mjs';
import { DEFAULT_RISK_RPC_URL, runPreSignRiskCheck } from '../src/risk-guard.mjs';
import { verifyX402ChallengeBeforeSign } from '../src/x402-firewall.mjs';
import { challengeFromX402V2Quote, parseX402V2Quote } from '../src/x402-v2.mjs';

if (fs.existsSync('.env')) process.loadEnvFile('.env');

const USDC = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
const PYUSD = '2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo';
// Birdeye's payee as seen on 23 Dec 2026. Pinned here so a changed payee is refused.
const BIRDEYE_PAYEE = '3Wuj6VjJXuCmQZjGRhW56xbEk6TzCyMEUVRZgLBYNE2Z';
const rpcUrl = process.env.SOLMANDATE_RISK_RPC_URL || DEFAULT_RISK_RPC_URL;
const hasKey = Boolean(process.env.BIRDEYE_API_KEY);
const requiredSources = hasKey ? ['birdeye', 'mint'] : ['mint'];
const pause = () => (hasKey ? new Promise((r) => setTimeout(r, 1200)) : null); // free plan: 1 request per second

console.log('Read-only check. Nothing is signed or paid.');
console.log(hasKey
  ? 'Risk sources: Birdeye live price and liquidity + Solana mint account\n'
  : 'Risk sources: Solana mint account only (no BIRDEYE_API_KEY, so price and liquidity are NOT checked)\n');

const url = `https://public-api.birdeye.so/x402/defi/token_overview?address=${USDC}`;
const res = await fetch(url, { headers: { 'x-chain': 'solana' }, signal: AbortSignal.timeout(15_000) });
if (res.status !== 402) throw new Error(`Expected HTTP 402 from Birdeye, received ${res.status}`);
const accept = parseX402V2Quote({ header: res.headers.get('payment-required'), requestUrl: url, tokenMint: USDC });
console.log(`1. Birdeye answered HTTP 402: ${Number(accept.amount) / 1e6} USDC to ${accept.payTo}`);

const slotRes = await fetch(rpcUrl, {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getSlot' }),
  signal: AbortSignal.timeout(15_000),
});
const currentSlot = (await slotRes.json()).result;
if (!Number.isInteger(currentSlot)) throw new Error('Solana RPC returned no slot');

// Sample policy held in memory. This vault does not exist on chain.
const [vaultPda] = deriveVaultPda(Keypair.generate().publicKey, Keypair.generate().publicKey, USDC);
const vaultState = {
  paused: false, tokenMint: USDC, merchants: [BIRDEYE_PAYEE],
  perTxCap: 10_000n, dailyCap: 1_000_000n, requireApprovalAbove: 10_000n, spentToday: 0n,
};
const judge = (quote) => verifyX402ChallengeBeforeSign({
  challenge: challengeFromX402V2Quote({
    accept: quote, requestUrl: url, currentSlot, paymentId: `pay_${crypto.randomBytes(12).toString('hex')}`,
  }),
  vaultState, vaultPda: vaultPda.toBase58(), currentSlot, riskOptions: { requiredSources, rpcUrl },
});
const show = (label, r) => console.log(`${label}: ${r.ok ? 'ALLOWED' : `BLOCKED ${r.code} - ${r.reason}`}`);

show('2. Real quote, sample policy (0.01 USDC per call)', await judge(accept));
show('3. Same quote, amount edited locally to 3 USDC', await judge({ ...accept, amount: '3000000' }));
show('4. Same quote, payee edited locally', await judge({ ...accept, payTo: Keypair.generate().publicKey.toBase58() }));

await pause();
const pyusd = await runPreSignRiskCheck({
  tokenMint: PYUSD, merchant: BIRDEYE_PAYEE, amountAtomic: 3000n, requiredSources, rpcUrl,
});
console.log(`5. PYUSD, a token this policy does not allowlist: ${pyusd.allowed ? 'ALLOWED' : `BLOCKED - ${pyusd.reasons.join('; ')}`}`);
console.log(`   Checks run: ${pyusd.checks.join(', ')}`);
