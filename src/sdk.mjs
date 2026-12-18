import crypto from 'node:crypto';
import {
  PublicKey,
  SystemProgram,
  TransactionInstruction,
} from '@solana/web3.js';
import { TOKEN_PROGRAM_ID } from '@solana/spl-token';

export const DEFAULT_PROGRAM_ID = new PublicKey(
  '8TpnoV661mP4M9FqebvmoWh1anNsuH9t8uhUdaL4F3Dn'
);

export const POLICY_VAULT_LEN = 424;
export const INVOICE_RECEIPT_LEN = 176;
export const MAX_MERCHANTS = 8;

export const MANDATE_ERRORS = {
  6000: { code: 6000, name: 'UnauthorizedAgent', detail: 'Agent signer does not match PolicyVault agent_signer.' },
  6001: { code: 6001, name: 'VaultPaused', detail: 'PolicyVault is currently paused by the owner.' },
  6002: { code: 6002, name: 'InvalidAmount', detail: 'Payment amount must be greater than zero.' },
  6003: { code: 6003, name: 'PerTxCapExceeded', detail: 'Payment exceeds PolicyVault per-transaction cap.' },
  6004: { code: 6004, name: 'HumanApprovalRequired', detail: 'Payment exceeds autonomous threshold and lacks human owner co-signature.' },
  6005: { code: 6005, name: 'MerchantNotAllowed', detail: 'Destination merchant is not in PolicyVault allowlist.' },
  6006: { code: 6006, name: 'QuoteExpired', detail: 'x402 quote commitment expiry slot has passed.' },
  6007: { code: 6007, name: 'QuoteCommitmentMismatch', detail: 'Domain-separated x402 quote hash mismatch (bait-and-switch blocked).' },
  6008: { code: 6008, name: 'DailyCapExceeded', detail: 'Payment exceeds PolicyVault UTC daily spending cap.' },
  6009: { code: 6009, name: 'InvoiceAlreadyPaid', detail: 'InvoiceReceipt PDA already exists on Solana (replay attack blocked).' },
  6010: { code: 6010, name: 'InvalidTokenAccount', detail: 'SPL Token account mint, owner, or state failed verification.' },
  6011: { code: 6011, name: 'UnauthorizedOwner', detail: 'Caller is not the authorized owner or merchant.' },
  6012: { code: 6012, name: 'InvoiceAlreadyRefunded', detail: 'InvoiceReceipt has already been refunded.' },
  6013: { code: 6013, name: 'InvalidPolicyConfig', detail: 'Invalid policy caps (perTxCap == 0 or dailyCap < perTxCap or merchants > 8).' },
  6014: { code: 6014, name: 'InvalidPda', detail: 'Provided PDA address does not match canonical seeds.' },
  6015: { code: 6015, name: 'InvalidDiscriminator', detail: 'Instruction or account Anchor discriminator mismatch.' },
};

export function anchorIxDiscriminator(name) {
  return crypto.createHash('sha256').update(`global:${name}`).digest().subarray(0, 8);
}

export function anchorAccountDiscriminator(name) {
  return crypto.createHash('sha256').update(`account:${name}`).digest().subarray(0, 8);
}

export function toPubkey(v) {
  return v instanceof PublicKey ? v : new PublicKey(v);
}

export function hashInvoiceId(invoiceId) {
  if (invoiceId instanceof Uint8Array || Buffer.isBuffer(invoiceId)) {
    if (invoiceId.length === 32) return Buffer.from(invoiceId);
    return crypto.createHash('sha256').update(invoiceId).digest();
  }
  return crypto.createHash('sha256').update(String(invoiceId), 'utf8').digest();
}

export function deriveVaultPda(owner, agentSigner, tokenMint, programId = DEFAULT_PROGRAM_ID) {
  return PublicKey.findProgramAddressSync(
    [
      Buffer.from('vault'),
      toPubkey(owner).toBuffer(),
      toPubkey(agentSigner).toBuffer(),
      toPubkey(tokenMint).toBuffer(),
    ],
    toPubkey(programId)
  );
}

export function deriveReceiptPda(vaultPda, invoiceId, programId = DEFAULT_PROGRAM_ID) {
  const invBytes = hashInvoiceId(invoiceId);
  return PublicKey.findProgramAddressSync(
    [Buffer.from('receipt'), toPubkey(vaultPda).toBuffer(), invBytes],
    toPubkey(programId)
  );
}

function writeU64LE(bigVal) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(bigVal), 0);
  return b;
}

export function computeQuoteCommitment({
  programId = DEFAULT_PROGRAM_ID,
  vaultPda,
  invoiceId,
  merchant,
  tokenMint,
  amount,
  expirySlot,
}) {
  const h = crypto.createHash('sha256');
  h.update(Buffer.from('solmandate-quote-v1'));
  h.update(toPubkey(programId).toBuffer());
  h.update(toPubkey(vaultPda).toBuffer());
  h.update(hashInvoiceId(invoiceId));
  h.update(toPubkey(merchant).toBuffer());
  h.update(toPubkey(tokenMint).toBuffer());
  h.update(writeU64LE(amount));
  h.update(writeU64LE(expirySlot));
  return h.digest();
}

export function buildInitializeVaultIx({
  owner,
  agentSigner,
  tokenMint,
  perTxCap,
  dailyCap,
  requireApprovalAbove,
  merchants = [],
  programId = DEFAULT_PROGRAM_ID,
}) {
  const ownerPk = toPubkey(owner);
  const agentPk = toPubkey(agentSigner);
  const mintPk = toPubkey(tokenMint);
  const progPk = toPubkey(programId);
  const [vaultPda] = deriveVaultPda(ownerPk, agentPk, mintPk, progPk);

  const countBuf = Buffer.alloc(4);
  countBuf.writeUInt32LE(merchants.length, 0);
  const merchantBufs = merchants.map((m) => toPubkey(m).toBuffer());

  const data = Buffer.concat([
    anchorIxDiscriminator('initialize_vault'),
    writeU64LE(perTxCap),
    writeU64LE(dailyCap),
    writeU64LE(requireApprovalAbove),
    countBuf,
    ...merchantBufs,
  ]);

  return new TransactionInstruction({
    programId: progPk,
    keys: [
      { pubkey: ownerPk, isSigner: true, isWritable: true },
      { pubkey: vaultPda, isSigner: false, isWritable: true },
      { pubkey: agentPk, isSigner: false, isWritable: false },
      { pubkey: mintPk, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
    ],
    data,
  });
}

export function buildUpdatePolicyIx({
  owner,
  vaultPda,
  perTxCap,
  dailyCap,
  requireApprovalAbove,
  paused = false,
  merchants = [],
  programId = DEFAULT_PROGRAM_ID,
}) {
  const ownerPk = toPubkey(owner);
  const vaultPk = toPubkey(vaultPda);
  const progPk = toPubkey(programId);
  const countBuf = Buffer.alloc(4);
  countBuf.writeUInt32LE(merchants.length, 0);
  const pausedBuf = Buffer.from([paused ? 1 : 0]);

  const data = Buffer.concat([
    anchorIxDiscriminator('update_policy'),
    writeU64LE(perTxCap),
    writeU64LE(dailyCap),
    writeU64LE(requireApprovalAbove),
    pausedBuf,
    countBuf,
    ...merchants.map((m) => toPubkey(m).toBuffer()),
  ]);

  return new TransactionInstruction({
    programId: progPk,
    keys: [
      { pubkey: ownerPk, isSigner: true, isWritable: false },
      { pubkey: vaultPk, isSigner: false, isWritable: true },
    ],
    data,
  });
}

export function buildExecuteGuardedPayIx({
  payer,
  agentSigner,
  vaultPda,
  vaultTokenAccount,
  merchantTokenAccount,
  merchant,
  tokenMint,
  invoiceId,
  amount,
  decimals = 6,
  expirySlot,
  quoteCommitment,
  humanCoSigner = null,
  tokenProgram = TOKEN_PROGRAM_ID,
  programId = DEFAULT_PROGRAM_ID,
}) {
  const progPk = toPubkey(programId);
  const vaultPk = toPubkey(vaultPda);
  const invHash = hashInvoiceId(invoiceId);
  const [receiptPda] = deriveReceiptPda(vaultPk, invHash, progPk);

  const commitment =
    quoteCommitment
      ? Buffer.from(quoteCommitment)
      : computeQuoteCommitment({
          programId: progPk,
          vaultPda: vaultPk,
          invoiceId: invHash,
          merchant,
          tokenMint,
          amount,
          expirySlot,
        });

  const data = Buffer.concat([
    anchorIxDiscriminator('execute_guarded_pay'),
    invHash,
    writeU64LE(amount),
    Buffer.from([decimals]),
    writeU64LE(expirySlot),
    commitment,
  ]);

  const keys = [
    { pubkey: toPubkey(payer), isSigner: true, isWritable: true },
    { pubkey: toPubkey(agentSigner), isSigner: true, isWritable: false },
    { pubkey: vaultPk, isSigner: false, isWritable: true },
    { pubkey: toPubkey(vaultTokenAccount), isSigner: false, isWritable: true },
    { pubkey: toPubkey(merchantTokenAccount), isSigner: false, isWritable: true },
    { pubkey: toPubkey(merchant), isSigner: false, isWritable: false },
    { pubkey: toPubkey(tokenMint), isSigner: false, isWritable: false },
    { pubkey: receiptPda, isSigner: false, isWritable: true },
    { pubkey: toPubkey(tokenProgram), isSigner: false, isWritable: false },
    { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
  ];

  if (humanCoSigner) {
    keys.push({ pubkey: toPubkey(humanCoSigner), isSigner: true, isWritable: false });
  }

  return new TransactionInstruction({
    programId: progPk,
    keys,
    data,
  });
}

export function buildRefundInvoiceIx({
  merchant,
  vaultPda,
  vaultTokenAccount,
  merchantTokenAccount,
  tokenMint,
  invoiceId,
  decimals = 6,
  tokenProgram = TOKEN_PROGRAM_ID,
  programId = DEFAULT_PROGRAM_ID,
}) {
  const progPk = toPubkey(programId);
  const vaultPk = toPubkey(vaultPda);
  const invHash = hashInvoiceId(invoiceId);
  const [receiptPda] = deriveReceiptPda(vaultPk, invHash, progPk);

  const data = Buffer.concat([
    anchorIxDiscriminator('refund_invoice'),
    invHash,
    Buffer.from([decimals]),
  ]);

  return new TransactionInstruction({
    programId: progPk,
    keys: [
      { pubkey: toPubkey(merchant), isSigner: true, isWritable: false },
      { pubkey: vaultPk, isSigner: false, isWritable: true },
      { pubkey: toPubkey(vaultTokenAccount), isSigner: false, isWritable: true },
      { pubkey: toPubkey(merchantTokenAccount), isSigner: false, isWritable: true },
      { pubkey: toPubkey(tokenMint), isSigner: false, isWritable: false },
      { pubkey: receiptPda, isSigner: false, isWritable: true },
      { pubkey: toPubkey(tokenProgram), isSigner: false, isWritable: false },
    ],
    data,
  });
}

export function decodePolicyVault(rawData) {
  const buf = Buffer.from(rawData);
  if (buf.length !== POLICY_VAULT_LEN) {
    throw new Error(`Invalid PolicyVault length: expected ${POLICY_VAULT_LEN}, got ${buf.length}`);
  }
  const expectedDisc = anchorAccountDiscriminator('PolicyVault');
  if (!buf.subarray(0, 8).equals(expectedDisc)) {
    throw new Error('PolicyVault discriminator mismatch');
  }
  const bump = buf[8];
  const paused = buf[9] !== 0;
  const merchantCount = buf[10];
  const owner = new PublicKey(buf.subarray(16, 48)).toBase58();
  const agentSigner = new PublicKey(buf.subarray(48, 80)).toBase58();
  const tokenMint = new PublicKey(buf.subarray(80, 112)).toBase58();
  const perTxCap = buf.readBigUInt64LE(112);
  const dailyCap = buf.readBigUInt64LE(120);
  const requireApprovalAbove = buf.readBigUInt64LE(128);
  const spentToday = buf.readBigUInt64LE(136);
  const dayIndex = buf.readBigInt64LE(144);
  const totalSpent = buf.readBigUInt64LE(152);
  const txCount = buf.readBigUInt64LE(160);
  const merchants = [];
  for (let i = 0; i < merchantCount; i++) {
    const off = 168 + i * 32;
    merchants.push(new PublicKey(buf.subarray(off, off + 32)).toBase58());
  }
  return {
    bump,
    paused,
    merchantCount,
    owner,
    agentSigner,
    tokenMint,
    perTxCap,
    dailyCap,
    requireApprovalAbove,
    spentToday,
    dayIndex,
    totalSpent,
    txCount,
    merchants,
  };
}

export function decodeInvoiceReceipt(rawData) {
  const buf = Buffer.from(rawData);
  if (buf.length !== INVOICE_RECEIPT_LEN) {
    throw new Error(`Invalid InvoiceReceipt length: expected ${INVOICE_RECEIPT_LEN}, got ${buf.length}`);
  }
  const expectedDisc = anchorAccountDiscriminator('InvoiceReceipt');
  if (!buf.subarray(0, 8).equals(expectedDisc)) {
    throw new Error('InvoiceReceipt discriminator mismatch');
  }
  return {
    bump: buf[8],
    refunded: buf[9] !== 0,
    vault: new PublicKey(buf.subarray(16, 48)).toBase58(),
    merchant: new PublicKey(buf.subarray(48, 80)).toBase58(),
    invoiceIdHex: buf.subarray(80, 112).toString('hex'),
    quoteCommitmentHex: buf.subarray(112, 144).toString('hex'),
    amount: buf.readBigUInt64LE(144),
    paidAtSlot: buf.readBigUInt64LE(152),
    paidAtTs: buf.readBigInt64LE(160),
    refundedAtTs: buf.readBigInt64LE(168),
  };
}

export function decodeMandateError(input) {
  const text = typeof input === 'string' ? input : JSON.stringify(input);
  const hexMatch = text.match(/custom program error:\s*0x([0-9a-fA-F]+)/i);
  if (hexMatch) {
    const code = parseInt(hexMatch[1], 16);
    if (MANDATE_ERRORS[code]) return MANDATE_ERRORS[code];
  }
  const decMatch = text.match(/"Custom"\s*:\s*(\d+)/i) || text.match(/Custom\((\d+)\)/i);
  if (decMatch) {
    const code = parseInt(decMatch[1], 10);
    if (MANDATE_ERRORS[code]) return MANDATE_ERRORS[code];
  }
  return null;
}
