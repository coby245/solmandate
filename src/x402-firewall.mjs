/**
 * SolMandate x402 Solana Payment Firewall (HTTP 402 Challenge -> Risk Guard -> PolicyVault PDA).
 *
 * Prevents 4 real-world autonomous agent wallet drain failure modes:
 * 1. Runaway loop / hallucinated over-payment -> blocked by PolicyVault per_tx_cap & daily_cap
 * 2. Prompt-injected drain destination -> blocked by PolicyVault merchant_allowlist + ATA owner verification
 * 3. Bait-and-switch 402 quote tampering -> blocked by domain-separated QuoteCommitment SHA-256
 * 4. Replay of settled x402 invoice -> blocked natively at Solana runtime via deterministic InvoiceReceipt PDA
 */

import {
  DEFAULT_PROGRAM_ID,
  computeQuoteCommitment,
  deriveReceiptPda,
  hashInvoiceId,
  decodePolicyVault,
} from './sdk.mjs';
import { runPreSignRiskCheck } from './risk-guard.mjs';

export function createX402Challenge({
  invoiceId,
  merchant,
  merchantTokenAccount,
  tokenMint,
  amount,
  decimals = 6,
  expirySlot,
  resourceUri,
  description = 'Solana x402 Metered AI Data Endpoint',
}) {
  return {
    scheme: 'x402-solana-spl-v1',
    network: 'solana-devnet',
    invoiceId,
    invoiceIdHashHex: hashInvoiceId(invoiceId).toString('hex'),
    merchant,
    merchantTokenAccount,
    tokenMint,
    amount: String(amount),
    decimals,
    expirySlot: Number(expirySlot),
    resourceUri,
    description,
  };
}

export async function verifyX402ChallengeBeforeSign({
  challenge,
  vaultState,
  vaultPda,
  currentSlot,
  maxExpectedAmount = null,
  expectedMerchant = null,
  expectedMint = null,
  birdeyeReport = null,
  riskOptions = {}, // operator-set overrides for runPreSignRiskCheck (keys, requiredSources, fetchImpl)
  programId = DEFAULT_PROGRAM_ID,
}) {
  const amount = BigInt(challenge.amount);

  // Client-side pre-flight guard (fail fast before wasting transaction fees, mirrored 100% on-chain!)
  if (vaultState.paused) {
    return { ok: false, code: 'VaultPaused', reason: 'PolicyVault is paused by owner.' };
  }
  if (expectedMint && challenge.tokenMint !== expectedMint) {
    return { ok: false, code: 'QuoteAssetMismatch', reason: '402 challenge tokenMint does not match expected mint.' };
  }
  if (challenge.tokenMint !== vaultState.tokenMint) {
    return { ok: false, code: 'QuoteAssetMismatch', reason: '402 challenge tokenMint does not match PolicyVault mint.' };
  }
  if (expectedMerchant && challenge.merchant !== expectedMerchant) {
    return { ok: false, code: 'QuotePayeeMismatch', reason: '402 challenge merchant differs from pinned merchant.' };
  }
  if (!vaultState.merchants.includes(challenge.merchant)) {
    return { ok: false, code: 'MerchantNotAllowed', reason: `Merchant ${challenge.merchant} is not in PolicyVault allowlist.` };
  }
  if (maxExpectedAmount !== null && amount > BigInt(maxExpectedAmount)) {
    return { ok: false, code: 'QuoteAmountExceeded', reason: `402 quote ${amount} exceeds caller expected ceiling ${maxExpectedAmount}.` };
  }
  if (amount > vaultState.perTxCap) {
    return { ok: false, code: 'PerTxCapExceeded', reason: `Amount ${amount} exceeds PolicyVault perTxCap ${vaultState.perTxCap}.` };
  }
  if (amount > vaultState.requireApprovalAbove) {
    return {
      ok: false,
      code: 'HumanApprovalRequired',
      reason: `Amount ${amount} exceeds autonomous threshold ${vaultState.requireApprovalAbove}; owner co-signature required.`,
    };
  }
  if (vaultState.spentToday + amount > vaultState.dailyCap) {
    return { ok: false, code: 'DailyCapExceeded', reason: `Projected daily spend exceeds PolicyVault dailyCap ${vaultState.dailyCap}.` };
  }
  if (Number(currentSlot) > Number(challenge.expirySlot)) {
    return { ok: false, code: 'QuoteExpired', reason: `Current slot ${currentSlot} passed quote expirySlot ${challenge.expirySlot}.` };
  }

  const risk = await runPreSignRiskCheck({
    ...riskOptions,
    tokenMint: challenge.tokenMint,
    merchant: challenge.merchant,
    amountAtomic: amount,
    decimals: challenge.decimals ?? 6,
    birdeyeReport,
  });
  if (!risk.allowed) {
    return {
      ok: false,
      code: risk.code || 'RiskGuardBlocked',
      reason: risk.reasons.join('; '),
      risk,
    };
  }

  const quoteCommitment = computeQuoteCommitment({
    programId,
    vaultPda,
    invoiceId: challenge.invoiceId,
    merchant: challenge.merchant,
    tokenMint: challenge.tokenMint,
    amount,
    expirySlot: challenge.expirySlot,
  });
  const [receiptPda] = deriveReceiptPda(vaultPda, challenge.invoiceId, programId);

  return {
    ok: true,
    amount,
    quoteCommitment,
    quoteCommitmentHex: quoteCommitment.toString('hex'),
    receiptPda: receiptPda.toBase58(),
    risk,
  };
}
