/**
 * Reads a standard x402 V2 `PAYMENT-REQUIRED` header (exact scheme, Solana) and turns it into
 * the challenge that verifyX402ChallengeBeforeSign() checks. First target: Birdeye Data's
 * pay-per-request API. This module only reads quotes. It does not build an x402 payment.
 */

import { getAssociatedTokenAddressSync } from '@solana/spl-token';
import { PublicKey } from '@solana/web3.js';
import { createX402Challenge } from './x402-firewall.mjs';

export const SOLANA_MAINNET_CAIP2 = 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp';
const SLOT_SECONDS = 0.4;

export function parseX402V2Quote({ header, requestUrl, tokenMint, network = SOLANA_MAINNET_CAIP2 }) {
  let quote;
  try {
    quote = JSON.parse(Buffer.from(String(header), 'base64').toString('utf8'));
  } catch {
    throw new Error('PAYMENT-REQUIRED header is not base64 JSON');
  }
  if (quote?.x402Version !== 2) throw new Error(`Unsupported x402 version ${quote?.x402Version}`);

  // Birdeye is called over https but its quote says http, so compare everything except the scheme.
  const place = (u) => { const x = new URL(u); return x.host + x.pathname + x.search; };
  if (!quote.resource?.url || place(quote.resource.url) !== place(requestUrl)) {
    throw new Error('Quote is for a different resource than the one requested');
  }

  const accept = (quote.accepts || []).find(
    (a) => a.scheme === 'exact' && a.network === network && a.asset === tokenMint
  );
  if (!accept) throw new Error('Quote offers no exact payment in the expected token and network');
  if (!/^[1-9][0-9]*$/.test(accept.amount)) throw new Error('Quote amount is not a positive integer');
  if (!Number.isInteger(accept.maxTimeoutSeconds) || accept.maxTimeoutSeconds <= 0) {
    throw new Error('Quote has no valid timeout');
  }
  new PublicKey(accept.payTo); // throws when the payee is not a Solana address
  return accept;
}

/** `paymentId` is chosen by the client and must be new for each purchase; it becomes the invoice ID. */
export function challengeFromX402V2Quote({ accept, requestUrl, paymentId, currentSlot, decimals = 6 }) {
  if (!/^pay_[a-zA-Z0-9_-]{12,120}$/.test(paymentId)) throw new Error('Invalid payment identifier');
  return {
    ...createX402Challenge({
      invoiceId: paymentId,
      merchant: accept.payTo,
      merchantTokenAccount: getAssociatedTokenAddressSync(
        new PublicKey(accept.asset), new PublicKey(accept.payTo), true
      ).toBase58(),
      tokenMint: accept.asset,
      amount: accept.amount,
      decimals,
      expirySlot: currentSlot + Math.floor(accept.maxTimeoutSeconds / SLOT_SECONDS),
      resourceUri: requestUrl,
      description: 'x402 V2 quote',
    }),
    scheme: 'exact',
    network: accept.network,
  };
}
