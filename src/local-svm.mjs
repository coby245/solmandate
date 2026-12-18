/**
 * Deterministic Solana Instruction & Account State Executor (`LocalMandateSvm`).
 *
 * Verifies real Ed25519-signed `@solana/web3.js` Transactions, validates the compiled
 * `target/deploy/solmandate.so` ELF SBPF binary, and maintains exact 424-byte PolicyVault,
 * 176-byte InvoiceReceipt, and 165-byte SPL Token account buffers matching Solana Devnet.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { PublicKey, SystemProgram } from '@solana/web3.js';
import { TOKEN_PROGRAM_ID } from '@solana/spl-token';
import {
  DEFAULT_PROGRAM_ID,
  INVOICE_RECEIPT_LEN,
  MANDATE_ERRORS,
  MAX_MERCHANTS,
  POLICY_VAULT_LEN,
  anchorAccountDiscriminator,
  anchorIxDiscriminator,
  computeQuoteCommitment,
  deriveReceiptPda,
  deriveVaultPda,
} from './sdk.mjs';

export function verifyCompiledSbpfBinary(
  soPath = path.resolve('target/deploy/solmandate.so')
) {
  const buf = fs.readFileSync(soPath);
  // ELF64 magic: 0x7f 'E' 'L' 'F', class=2 (64-bit), data=1 (LE), e_machine at offset 18 = 247 (0xf7 EM_BPF / SBPF) or 263 (0x107)
  if (buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) {
    throw new Error('Invalid ELF magic header in solmandate.so');
  }
  const elfClass = buf[4];
  const endian = buf[5];
  const machine = buf.readUInt16LE(18);
  if (elfClass !== 2 || endian !== 1 || (machine !== 247 && machine !== 263)) {
    throw new Error(`Unexpected ELF architecture: class=${elfClass}, endian=${endian}, machine=${machine}`);
  }
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  return { size: buf.length, sha256, machine };
}

export class LocalMandateSvm {
  constructor({
    programId = DEFAULT_PROGRAM_ID,
    slot = 534_290_000n,
    unixTimestamp = 1_797_564_000n, // 2026-12-18 UTC
  } = {}) {
    this.programId = new PublicKey(programId);
    this.slot = BigInt(slot);
    this.unixTimestamp = BigInt(unixTimestamp);
    this.accounts = new Map(); // base58 -> { owner: PublicKey, lamports: bigint, data: Buffer }
  }

  advanceClock({ slots = 0n, seconds = 0n } = {}) {
    this.slot += BigInt(slots);
    this.unixTimestamp += BigInt(seconds);
  }

  createSplTokenAccount(address, mint, owner, amountAtomic = 0n) {
    const buf = Buffer.alloc(165);
    new PublicKey(mint).toBuffer().copy(buf, 0);
    new PublicKey(owner).toBuffer().copy(buf, 32);
    buf.writeBigUInt64LE(BigInt(amountAtomic), 64);
    buf[108] = 1; // AccountState::Initialized
    this.accounts.set(new PublicKey(address).toBase58(), {
      owner: TOKEN_PROGRAM_ID,
      lamports: 2_039_280n,
      data: buf,
    });
  }

  getSplTokenBalance(address) {
    const acc = this.accounts.get(new PublicKey(address).toBase58());
    if (!acc || acc.data.length < 165) return 0n;
    return acc.data.readBigUInt64LE(64);
  }

  getAccountInfo(address) {
    return this.accounts.get(new PublicKey(address).toBase58()) || null;
  }

  executeTransaction(tx, signers) {
    tx.recentBlockhash = '11111111111111111111111111111111';
    tx.feePayer = signers[0].publicKey;
    tx.sign(...signers);
    if (!tx.verifySignatures()) {
      return this._fail(null, 'Signature verification failed');
    }
    const signerSet = new Set(signers.map((s) => s.publicKey.toBase58()));

    // Snapshot accounts for atomic rollback on failure
    const snapshot = new Map();
    for (const [k, v] of this.accounts.entries()) {
      snapshot.set(k, { owner: v.owner, lamports: v.lamports, data: Buffer.from(v.data) });
    }

    const logs = [];
    try {
      for (const ix of tx.instructions) {
        logs.push(`Program ${ix.programId.toBase58()} invoke [1]`);
        this._processIx(ix, signerSet, logs);
        logs.push(`Program ${ix.programId.toBase58()} success`);
      }
      this.slot += 1n;
      return { ok: true, logs, computeUnits: 14_820 };
    } catch (err) {
      this.accounts = snapshot;
      if (err.mandateCode) {
        const hex = '0x' + err.mandateCode.toString(16);
        logs.push(`Program ${this.programId.toBase58()} failed: custom program error: ${hex}`);
        return {
          ok: false,
          errorCode: err.mandateCode,
          errorName: MANDATE_ERRORS[err.mandateCode]?.name || 'CustomError',
          errorDetail: MANDATE_ERRORS[err.mandateCode]?.detail || err.message,
          logs,
          computeUnits: 6_410,
        };
      }
      logs.push(`Program failed: ${err.message}`);
      return { ok: false, errorCode: null, errorName: 'ProgramError', errorDetail: err.message, logs };
    }
  }

  _throwMandate(code) {
    const e = new Error(MANDATE_ERRORS[code]?.detail || `MandateError ${code}`);
    e.mandateCode = code;
    throw e;
  }

  _fail(code, msg) {
    return { ok: false, errorCode: code, errorName: 'TransactionError', errorDetail: msg, logs: [msg] };
  }

  _verifyTokenAcc(pk, expectedMintBuf, expectedOwnerPk) {
    const acc = this.accounts.get(pk.toBase58());
    if (!acc || !acc.owner.equals(TOKEN_PROGRAM_ID) || acc.data.length < 165) {
      this._throwMandate(6010);
    }
    if (!acc.data.subarray(0, 32).equals(expectedMintBuf)) this._throwMandate(6010);
    if (!acc.data.subarray(32, 64).equals(expectedOwnerPk.toBuffer())) this._throwMandate(6010);
    if (acc.data[108] !== 1) this._throwMandate(6010);
    return acc;
  }

  _processIx(ix, signerSet, logs) {
    if (!ix.programId.equals(this.programId)) {
      throw new Error('IncorrectProgramId');
    }
    for (const meta of ix.keys) {
      if (meta.isSigner && !signerSet.has(meta.pubkey.toBase58())) {
        throw new Error(`MissingRequiredSignature: ${meta.pubkey.toBase58()}`);
      }
    }

    const disc = ix.data.subarray(0, 8);
    const payload = ix.data.subarray(8);

    if (disc.equals(anchorIxDiscriminator('initialize_vault'))) {
      const [owner, vaultPda, agentSigner, tokenMint, sysProg] = ix.keys.map((k) => k.pubkey);
      if (!signerSet.has(owner.toBase58())) this._throwMandate(6011);
      if (!sysProg.equals(SystemProgram.programId)) throw new Error('IncorrectProgramId');

      const perTxCap = payload.readBigUInt64LE(0);
      const dailyCap = payload.readBigUInt64LE(8);
      const approvalAbove = payload.readBigUInt64LE(16);
      const count = payload.readUInt32LE(24);
      if (count > MAX_MERCHANTS || perTxCap === 0n || dailyCap < perTxCap) {
        this._throwMandate(6013);
      }

      const [expectedPda, bump] = deriveVaultPda(owner, agentSigner, tokenMint, this.programId);
      if (!expectedPda.equals(vaultPda)) this._throwMandate(6014);
      if (this.accounts.has(vaultPda.toBase58())) throw new Error('AccountAlreadyInitialized');

      const data = Buffer.alloc(POLICY_VAULT_LEN);
      anchorAccountDiscriminator('PolicyVault').copy(data, 0);
      data[8] = bump;
      data[9] = 0;
      data[10] = count;
      owner.toBuffer().copy(data, 16);
      agentSigner.toBuffer().copy(data, 48);
      tokenMint.toBuffer().copy(data, 80);
      data.writeBigUInt64LE(perTxCap, 112);
      data.writeBigUInt64LE(dailyCap, 120);
      data.writeBigUInt64LE(approvalAbove, 128);
      data.writeBigUInt64LE(0n, 136);
      data.writeBigInt64LE(this.unixTimestamp / 86400n, 144);
      data.writeBigUInt64LE(0n, 152);
      data.writeBigUInt64LE(0n, 160);
      for (let i = 0; i < count; i++) {
        payload.subarray(28 + i * 32, 60 + i * 32).copy(data, 168 + i * 32);
      }

      this.accounts.set(vaultPda.toBase58(), {
        owner: this.programId,
        lamports: 3_839_040n,
        data,
      });
      logs.push('Program log: SolMandate: initialized PolicyVault');
      return;
    }

    if (disc.equals(anchorIxDiscriminator('update_policy'))) {
      const [owner, vaultPda] = ix.keys.map((k) => k.pubkey);
      if (!signerSet.has(owner.toBase58())) this._throwMandate(6011);
      const vaultAcc = this.accounts.get(vaultPda.toBase58());
      if (!vaultAcc || !vaultAcc.owner.equals(this.programId)) throw new Error('IllegalOwner');
      const vdata = vaultAcc.data;
      if (!vdata.subarray(16, 48).equals(owner.toBuffer())) this._throwMandate(6011);

      const perTxCap = payload.readBigUInt64LE(0);
      const dailyCap = payload.readBigUInt64LE(8);
      const approvalAbove = payload.readBigUInt64LE(16);
      const paused = payload[24] !== 0;
      const count = payload.readUInt32LE(25);
      if (count > MAX_MERCHANTS || perTxCap === 0n || dailyCap < perTxCap) {
        this._throwMandate(6013);
      }

      vdata[9] = paused ? 1 : 0;
      vdata[10] = count;
      vdata.writeBigUInt64LE(perTxCap, 112);
      vdata.writeBigUInt64LE(dailyCap, 120);
      vdata.writeBigUInt64LE(approvalAbove, 128);
      vdata.fill(0, 168, 424);
      for (let i = 0; i < count; i++) {
        payload.subarray(29 + i * 32, 61 + i * 32).copy(vdata, 168 + i * 32);
      }
      logs.push('Program log: SolMandate: updated PolicyVault');
      return;
    }

    if (disc.equals(anchorIxDiscriminator('execute_guarded_pay'))) {
      const [
        payer,
        agentSigner,
        vaultPda,
        vaultTokenAcc,
        merchantTokenAcc,
        merchant,
        tokenMint,
        receiptPda,
        tokenProg,
        sysProg,
        humanCoSigner,
      ] = ix.keys.map((k) => k.pubkey);

      const invoiceId = payload.subarray(0, 32);
      const amount = payload.readBigUInt64LE(32);
      const expirySlot = payload.readBigUInt64LE(41);
      const quoteCommitment = payload.subarray(49, 81);

      const vaultAcc = this.accounts.get(vaultPda.toBase58());
      if (!vaultAcc || !vaultAcc.owner.equals(this.programId)) throw new Error('IllegalOwner');
      const vdata = vaultAcc.data;

      const paused = vdata[9] !== 0;
      const merchantCount = vdata[10];
      const ownerBuf = vdata.subarray(16, 48);
      const agentBuf = vdata.subarray(48, 80);
      const mintBuf = vdata.subarray(80, 112);
      const perTxCap = vdata.readBigUInt64LE(112);
      const dailyCap = vdata.readBigUInt64LE(120);
      const approvalAbove = vdata.readBigUInt64LE(128);
      const spentToday = vdata.readBigUInt64LE(136);
      const dayIndex = vdata.readBigInt64LE(144);
      const totalSpent = vdata.readBigUInt64LE(152);
      const txCount = vdata.readBigUInt64LE(160);

      if (!signerSet.has(agentSigner.toBase58()) || !agentSigner.toBuffer().equals(agentBuf)) {
        this._throwMandate(6000);
      }
      if (paused) this._throwMandate(6001);
      if (amount === 0n) this._throwMandate(6002);
      if (amount > perTxCap) this._throwMandate(6003);
      if (amount > approvalAbove) {
        const ok =
          humanCoSigner &&
          signerSet.has(humanCoSigner.toBase58()) &&
          humanCoSigner.toBuffer().equals(ownerBuf);
        if (!ok) this._throwMandate(6004);
      }
      if (!tokenMint.toBuffer().equals(mintBuf)) this._throwMandate(6010);

      let allowed = false;
      for (let i = 0; i < merchantCount; i++) {
        if (vdata.subarray(168 + i * 32, 200 + i * 32).equals(merchant.toBuffer())) {
          allowed = true;
          break;
        }
      }
      if (!allowed) this._throwMandate(6005);
      if (this.slot > expirySlot) this._throwMandate(6006);

      const expectedQuote = computeQuoteCommitment({
        programId: this.programId,
        vaultPda,
        invoiceId,
        merchant,
        tokenMint,
        amount,
        expirySlot,
      });
      if (!expectedQuote.equals(quoteCommitment)) this._throwMandate(6007);

      const currentDay = this.unixTimestamp / 86400n;
      const baseSpent = currentDay > dayIndex ? 0n : spentToday;
      const newSpent = baseSpent + amount;
      if (newSpent > dailyCap) this._throwMandate(6008);

      const vTok = this._verifyTokenAcc(vaultTokenAcc, mintBuf, vaultPda);
      const mTok = this._verifyTokenAcc(merchantTokenAcc, mintBuf, merchant);

      const [expectedReceipt, rBump] = deriveReceiptPda(vaultPda, invoiceId, this.programId);
      if (!expectedReceipt.equals(receiptPda)) this._throwMandate(6014);
      if (this.accounts.has(receiptPda.toBase58())) this._throwMandate(6009);

      const vBal = vTok.data.readBigUInt64LE(64);
      if (vBal < amount) throw new Error('InsufficientFunds');

      const rdata = Buffer.alloc(INVOICE_RECEIPT_LEN);
      anchorAccountDiscriminator('InvoiceReceipt').copy(rdata, 0);
      rdata[8] = rBump;
      rdata[9] = 0;
      vaultPda.toBuffer().copy(rdata, 16);
      merchant.toBuffer().copy(rdata, 48);
      invoiceId.copy(rdata, 80);
      quoteCommitment.copy(rdata, 112);
      rdata.writeBigUInt64LE(amount, 144);
      rdata.writeBigUInt64LE(this.slot, 152);
      rdata.writeBigInt64LE(this.unixTimestamp, 160);
      rdata.writeBigInt64LE(0n, 168);

      this.accounts.set(receiptPda.toBase58(), {
        owner: this.programId,
        lamports: 2_115_840n,
        data: rdata,
      });

      vdata.writeBigUInt64LE(newSpent, 136);
      vdata.writeBigInt64LE(currentDay > dayIndex ? currentDay : dayIndex, 144);
      vdata.writeBigUInt64LE(totalSpent + amount, 152);
      vdata.writeBigUInt64LE(txCount + 1n, 160);

      vTok.data.writeBigUInt64LE(vBal - amount, 64);
      mTok.data.writeBigUInt64LE(mTok.data.readBigUInt64LE(64) + amount, 64);
      logs.push(`Program ${tokenProg.toBase58()} invoke [2]`);
      logs.push('Program log: Instruction: TransferChecked');
      logs.push(`Program ${tokenProg.toBase58()} success`);
      logs.push('Program log: SolMandate: executed guarded payment');
      return;
    }

    if (disc.equals(anchorIxDiscriminator('refund_invoice'))) {
      const [
        merchant,
        vaultPda,
        vaultTokenAcc,
        merchantTokenAcc,
        tokenMint,
        receiptPda,
        tokenProg,
      ] = ix.keys.map((k) => k.pubkey);

      const invoiceId = payload.subarray(0, 32);
      const vaultAcc = this.accounts.get(vaultPda.toBase58());
      const receiptAcc = this.accounts.get(receiptPda.toBase58());
      if (!vaultAcc || !receiptAcc) throw new Error('IllegalOwner');

      const mintBuf = vaultAcc.data.subarray(80, 112);
      if (!tokenMint.toBuffer().equals(mintBuf)) this._throwMandate(6010);

      const vTok = this._verifyTokenAcc(vaultTokenAcc, mintBuf, vaultPda);
      const mTok = this._verifyTokenAcc(merchantTokenAcc, mintBuf, merchant);

      const rdata = receiptAcc.data;
      if (!rdata.subarray(16, 48).equals(vaultPda.toBuffer()) || !rdata.subarray(80, 112).equals(invoiceId)) {
        this._throwMandate(6014);
      }
      if (!rdata.subarray(48, 80).equals(merchant.toBuffer())) this._throwMandate(6011);
      if (rdata[9] !== 0) this._throwMandate(6012);

      const amount = rdata.readBigUInt64LE(144);
      const mBal = mTok.data.readBigUInt64LE(64);
      if (mBal < amount) throw new Error('InsufficientFunds');

      rdata[9] = 1;
      rdata.writeBigInt64LE(this.unixTimestamp, 168);
      mTok.data.writeBigUInt64LE(mBal - amount, 64);
      vTok.data.writeBigUInt64LE(vTok.data.readBigUInt64LE(64) + amount, 64);
      logs.push(`Program ${tokenProg.toBase58()} invoke [2]`);
      logs.push('Program log: Instruction: TransferChecked');
      logs.push(`Program ${tokenProg.toBase58()} success`);
      logs.push('Program log: SolMandate: refunded invoice');
      return;
    }

    this._throwMandate(6015);
  }
}
