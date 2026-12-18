/**
 * Live Solana Devnet E2E Evidence Runner (`pnpm run devnet:e2e`).
 *
 * Once `pnpm run devnet:deploy` completes on Devnet, this script:
 * 1. Mints test 6-decimal USDC on Solana Devnet
 * 2. Initializes a PolicyVault PDA (perTxCap=5 USDC, dailyCap=20 USDC, approvalAbove=3 USDC)
 * 3. Funds the PolicyVault ATA with 50.00 USDC
 * 4. Executes a real guarded 1.50 USDC x402 payment -> records Solscan Tx Hash
 * 5. Proves on-chain simulations block all 5 attack vectors (50 USDC Over-Cap, 4 USDC HumanApprovalRequired,
 *    Stranger Wallet Drain, Bait-and-Switch Quote Tamper, and x402 Invoice Replay on Receipt PDA)
 * 6. Executes an authorized Human Co-Signed 4.00 USDC payment + Merchant Refund -> records Solscan Tx Hashes
 * 7. Writes `docs/devnet-evidence.json` consumed automatically by the Judge Cockpit Dashboard!
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  Connection,
  Keypair,
  LAMPORTS_PER_SOL,
  SystemProgram,
  Transaction,
  sendAndConfirmTransaction,
} from '@solana/web3.js';
import {
  createMint,
  getOrCreateAssociatedTokenAccount,
  mintTo,
  getAccount,
} from '@solana/spl-token';
import {
  buildInitializeVaultIx,
  buildExecuteGuardedPayIx,
  buildRefundInvoiceIx,
  computeQuoteCommitment,
  decodeInvoiceReceipt,
  decodeMandateError,
  decodePolicyVault,
  deriveReceiptPda,
  deriveVaultPda,
} from '../src/sdk.mjs';

function loadKp(name) {
  return Keypair.fromSecretKey(
    Uint8Array.from(JSON.parse(fs.readFileSync(path.resolve(`.keys/${name}.json`), 'utf8')))
  );
}

async function main() {
  const rpcUrl = process.env.SOLANA_RPC_URL || 'https://api.devnet.solana.com';
  const conn = new Connection(rpcUrl, 'confirmed');

  const deployer = loadKp('deployer');
  const agent = loadKp('agent');
  const merchant = loadKp('merchant');
  const stranger = loadKp('stranger');
  const program = loadKp('program');

  const bal = await conn.getBalance(deployer.publicKey);
  if (bal < 0.05 * LAMPORTS_PER_SOL) {
    console.error(`Fund deployer ${deployer.publicKey.toBase58()} at https://faucet.solana.com first.`);
    process.exit(2);
  }

  // Use deployer as vault owner on Devnet so 1 faucet funding covers everything cleanly
  const owner = deployer;
  console.log('1/6 Creating 6-decimal Devnet test USDC mint...');
  const mint = await createMint(conn, deployer, owner.publicKey, null, 6);
  const [vaultPda] = deriveVaultPda(owner.publicKey, agent.publicKey, mint, program.publicKey);

  console.log('2/6 Initializing PolicyVault PDA:', vaultPda.toBase58());
  const initSig = await sendAndConfirmTransaction(
    conn,
    new Transaction().add(
      buildInitializeVaultIx({
        owner: owner.publicKey,
        agentSigner: agent.publicKey,
        tokenMint: mint,
        perTxCap: 5_000_000n,
        dailyCap: 20_000_000n,
        requireApprovalAbove: 3_000_000n,
        merchants: [merchant.publicKey],
        programId: program.publicKey,
      })
    ),
    [owner]
  );

  const vaultAta = await getOrCreateAssociatedTokenAccount(conn, deployer, mint, vaultPda, true);
  const merchantAta = await getOrCreateAssociatedTokenAccount(conn, deployer, mint, merchant.publicKey);
  const strangerAta = await getOrCreateAssociatedTokenAccount(conn, deployer, mint, stranger.publicKey);
  await mintTo(conn, deployer, mint, vaultAta.address, owner, 50_000_000n);

  const slot = await conn.getSlot();
  const expirySlot = BigInt(slot + 5000);
  const invoice1 = `inv-x402-birdeye-${Date.now()}`;

  console.log('3/6 Executing valid 1.50 USDC x402 guarded payment...');
  const pay1Sig = await sendAndConfirmTransaction(
    conn,
    new Transaction().add(
      buildExecuteGuardedPayIx({
        payer: deployer.publicKey,
        agentSigner: agent.publicKey,
        vaultPda,
        vaultTokenAccount: vaultAta.address,
        merchantTokenAccount: merchantAta.address,
        merchant: merchant.publicKey,
        tokenMint: mint,
        invoiceId: invoice1,
        amount: 1_500_000n,
        decimals: 6,
        expirySlot,
        programId: program.publicKey,
      })
    ),
    [deployer, agent]
  );

  console.log('4/6 Verifying 5 fail-closed attack simulations on Devnet RPC...');
  const attacks = [];
  async function simAttack(label, ix, signers) {
    await new Promise((r) => setTimeout(r, 450));
    const tx = new Transaction().add(ix);
    const sim = await conn.simulateTransaction(tx, signers);
    const decoded = decodeMandateError({ err: sim.value.err, logs: sim.value.logs });
    console.log(`   [SIM] ${label} => blocked=${Boolean(sim.value.err)} code=${decoded?.code} (${decoded?.name})`);
    attacks.push({
      label,
      blocked: Boolean(sim.value.err),
      errorCode: decoded?.code ?? null,
      errorName: decoded?.name ?? JSON.stringify(sim.value.err),
    });
  }

  // Attack 1: Replay same invoice1
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  await sleep(450);
  await simAttack(
    'x402 Replay Invoice Attack',
    buildExecuteGuardedPayIx({
      payer: deployer.publicKey,
      agentSigner: agent.publicKey,
      vaultPda,
      vaultTokenAccount: vaultAta.address,
      merchantTokenAccount: merchantAta.address,
      merchant: merchant.publicKey,
      tokenMint: mint,
      invoiceId: invoice1,
      amount: 1_500_000n,
      decimals: 6,
      expirySlot,
      programId: program.publicKey,
    }),
    [deployer, agent]
  );

  // Attack 2: 50 USDC Over-Cap
  await simAttack(
    '50 USDC Runaway Loop Over-Cap',
    buildExecuteGuardedPayIx({
      payer: deployer.publicKey,
      agentSigner: agent.publicKey,
      vaultPda,
      vaultTokenAccount: vaultAta.address,
      merchantTokenAccount: merchantAta.address,
      merchant: merchant.publicKey,
      tokenMint: mint,
      invoiceId: 'inv-overcap',
      amount: 50_000_000n,
      decimals: 6,
      expirySlot,
      programId: program.publicKey,
    }),
    [deployer, agent]
  );

  // Attack 3: Stranger Drain
  await simAttack(
    'Prompt-Injected Stranger Wallet Drain',
    buildExecuteGuardedPayIx({
      payer: deployer.publicKey,
      agentSigner: agent.publicKey,
      vaultPda,
      vaultTokenAccount: vaultAta.address,
      merchantTokenAccount: strangerAta.address,
      merchant: stranger.publicKey,
      tokenMint: mint,
      invoiceId: 'inv-stranger',
      amount: 1_000_000n,
      decimals: 6,
      expirySlot,
      programId: program.publicKey,
    }),
    [deployer, agent]
  );

  // Attack 4: Bait-and-Switch Quote Tamper
  const badQuote = computeQuoteCommitment({
    programId: program.publicKey,
    vaultPda,
    invoiceId: 'inv-tamper',
    merchant: merchant.publicKey,
    tokenMint: mint,
    amount: 1_000_000n,
    expirySlot,
  });
  await simAttack(
    'x402 Bait-and-Switch Quote Tamper (1.0 -> 2.5 USDC)',
    buildExecuteGuardedPayIx({
      payer: deployer.publicKey,
      agentSigner: agent.publicKey,
      vaultPda,
      vaultTokenAccount: vaultAta.address,
      merchantTokenAccount: merchantAta.address,
      merchant: merchant.publicKey,
      tokenMint: mint,
      invoiceId: 'inv-tamper',
      amount: 2_500_000n,
      decimals: 6,
      expirySlot,
      quoteCommitment: badQuote,
      programId: program.publicKey,
    }),
    [deployer, agent]
  );

  // Attack 5: 4.00 USDC without Human Co-Signer
  await simAttack(
    '4.00 USDC Autonomous Spend Above 3.00 USDC Threshold (No Human Co-Sign)',
    buildExecuteGuardedPayIx({
      payer: deployer.publicKey,
      agentSigner: agent.publicKey,
      vaultPda,
      vaultTokenAccount: vaultAta.address,
      merchantTokenAccount: merchantAta.address,
      merchant: merchant.publicKey,
      tokenMint: mint,
      invoiceId: 'inv-large-1',
      amount: 4_000_000n,
      decimals: 6,
      expirySlot,
      programId: program.publicKey,
    }),
    [deployer, agent]
  );

  console.log('5/6 Executing Human Co-Signed 4.00 USDC payment + Merchant Refund...');
  const coSignSig = await sendAndConfirmTransaction(
    conn,
    new Transaction().add(
      buildExecuteGuardedPayIx({
        payer: deployer.publicKey,
        agentSigner: agent.publicKey,
        vaultPda,
        vaultTokenAccount: vaultAta.address,
        merchantTokenAccount: merchantAta.address,
        merchant: merchant.publicKey,
        tokenMint: mint,
        invoiceId: 'inv-large-approved',
        amount: 4_000_000n,
        decimals: 6,
        expirySlot,
        humanCoSigner: owner.publicKey,
        programId: program.publicKey,
      })
    ),
    [deployer, agent] // deployer === owner
  );

  const refundSig = await sendAndConfirmTransaction(
    conn,
    new Transaction().add(
      buildRefundInvoiceIx({
        merchant: merchant.publicKey,
        vaultPda,
        vaultTokenAccount: vaultAta.address,
        merchantTokenAccount: merchantAta.address,
        tokenMint: mint,
        invoiceId: invoice1,
        decimals: 6,
        programId: program.publicKey,
      })
    ),
    [deployer, merchant]
  );

  const [receipt1Pda] = deriveReceiptPda(vaultPda, invoice1, program.publicKey);
  const vaultAccInfo = await conn.getAccountInfo(vaultPda);
  const receiptAccInfo = await conn.getAccountInfo(receipt1Pda);
  const vaultTokenBal = await getAccount(conn, vaultAta.address);

  const evidence = {
    generatedAt: new Date().toISOString(),
    cluster: 'devnet',
    rpcUrl,
    programId: program.publicKey.toBase58(),
    owner: owner.publicKey.toBase58(),
    agentSigner: agent.publicKey.toBase58(),
    merchant: merchant.publicKey.toBase58(),
    tokenMint: mint.toBase58(),
    vaultPda: vaultPda.toBase58(),
    vaultTokenAccount: vaultAta.address.toBase58(),
    receipt1Pda: receipt1Pda.toBase58(),
    transactions: {
      initializeVault: { sig: initSig, solscan: `https://solscan.io/tx/${initSig}?cluster=devnet` },
      guardedPay1_5Usdc: { sig: pay1Sig, solscan: `https://solscan.io/tx/${pay1Sig}?cluster=devnet` },
      humanCoSigned4Usdc: { sig: coSignSig, solscan: `https://solscan.io/tx/${coSignSig}?cluster=devnet` },
      merchantRefund1_5Usdc: { sig: refundSig, solscan: `https://solscan.io/tx/${refundSig}?cluster=devnet` },
    },
    blockedAttackSimulations: attacks,
    finalVaultBalanceAtomic: String(vaultTokenBal.amount),
    decodedVault: vaultAccInfo ? JSON.parse(JSON.stringify(decodePolicyVault(vaultAccInfo.data), (_, v) => typeof v === 'bigint' ? String(v) : v)) : null,
    decodedReceipt1: receiptAccInfo ? JSON.parse(JSON.stringify(decodeInvoiceReceipt(receiptAccInfo.data), (_, v) => typeof v === 'bigint' ? String(v) : v)) : null,
  };

  fs.mkdirSync(path.resolve('docs'), { recursive: true });
  fs.writeFileSync(path.resolve('docs/devnet-evidence.json'), JSON.stringify(evidence, null, 2));
  console.log('6/6 Saved docs/devnet-evidence.json!');
  console.log(JSON.stringify(evidence.transactions, null, 2));
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
