// Try SolMandate on Solana Devnet with your own throwaway wallet.
//   npm run devnet:try
// Already have a funded Devnet wallet? Set SOLMANDATE_TRY_KEYPAIR to its keypair JSON file.
// Creates a test token and a vault you own, sends one allowed payment, then sends two
// payments the deployed program must reject. Uses Devnet only. No real money.

import fs from 'node:fs';
import {
  Connection,
  Keypair,
  LAMPORTS_PER_SOL,
  Transaction,
  sendAndConfirmTransaction,
} from '@solana/web3.js';
import { createMint, getAccount, getOrCreateAssociatedTokenAccount, mintTo } from '@solana/spl-token';
import {
  DEFAULT_PROGRAM_ID,
  buildExecuteGuardedPayIx,
  buildInitializeVaultIx,
  decodeMandateError,
  deriveVaultPda,
} from '../src/sdk.mjs';

const DEVNET_GENESIS = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG';
const WALLET_FILE = '.keys/try-wallet.json'; // git-ignored
const MIN_SOL = 0.03;
const rpcUrl = process.env.SOLANA_RPC_URL || 'https://api.devnet.solana.com';
const conn = new Connection(rpcUrl, 'confirmed');
const txLink = (sig) => `https://solscan.io/tx/${sig}?cluster=devnet`;

function loadOrCreateWallet() {
  const own = process.env.SOLMANDATE_TRY_KEYPAIR;
  if (own) return Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(own, 'utf8'))));
  if (fs.existsSync(WALLET_FILE)) {
    return Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(WALLET_FILE, 'utf8'))));
  }
  const wallet = Keypair.generate();
  fs.mkdirSync('.keys', { recursive: true });
  fs.writeFileSync(WALLET_FILE, JSON.stringify([...wallet.secretKey]), { mode: 0o600 });
  return wallet;
}

// Skips the local preflight so the rejection is recorded on Devnet, not only simulated.
async function sendExpectingRejection(ix, signers, expectedCode) {
  const latest = await conn.getLatestBlockhash('confirmed');
  const tx = new Transaction({ feePayer: signers[0].publicKey, ...latest }).add(ix);
  tx.sign(...signers);
  const sig = await conn.sendRawTransaction(tx.serialize(), { skipPreflight: true });
  const { value } = await conn.confirmTransaction({ signature: sig, ...latest }, 'confirmed');
  const error = decodeMandateError({ err: value.err });
  if (error?.code !== expectedCode) {
    throw new Error(`Expected program error ${expectedCode}, received ${JSON.stringify(value.err)}: ${txLink(sig)}`);
  }
  console.log(`   REJECTED by the program: #${error.code} ${error.name}\n   ${txLink(sig)}`);
}

async function main() {
  if ((await conn.getGenesisHash()) !== DEVNET_GENESIS) {
    throw new Error('SOLANA_RPC_URL is not a Devnet endpoint. This script only runs on Devnet.');
  }

  const owner = loadOrCreateWallet();
  console.log(`Your Devnet wallet: ${owner.publicKey.toBase58()}`);
  const balance = await conn.getBalance(owner.publicKey);
  if (balance < MIN_SOL * LAMPORTS_PER_SOL) {
    console.log(`It holds ${balance / LAMPORTS_PER_SOL} SOL and needs about ${MIN_SOL} Devnet SOL for fees and rent.`);
    console.log('1. Open https://faucet.solana.com, choose Devnet, and paste the address above.');
    console.log('2. Run this command again.');
    process.exitCode = 2;
    return;
  }

  const agent = Keypair.generate();
  const merchant = Keypair.generate();

  console.log('\n1. Creating a test token and a vault: max 5 per payment, 20 per day, owner must co-sign above 3...');
  const mint = await createMint(conn, owner, owner.publicKey, null, 6);
  const [vaultPda] = deriveVaultPda(owner.publicKey, agent.publicKey, mint);
  const initSig = await sendAndConfirmTransaction(conn, new Transaction().add(buildInitializeVaultIx({
    owner: owner.publicKey,
    agentSigner: agent.publicKey,
    tokenMint: mint,
    perTxCap: 5_000_000n,
    dailyCap: 20_000_000n,
    requireApprovalAbove: 3_000_000n,
    merchants: [merchant.publicKey],
  })), [owner], { commitment: 'confirmed' });
  const vaultAta = await getOrCreateAssociatedTokenAccount(conn, owner, mint, vaultPda, true, 'confirmed');
  const merchantAta = await getOrCreateAssociatedTokenAccount(conn, owner, mint, merchant.publicKey, false, 'confirmed');
  await mintTo(conn, owner, mint, vaultAta.address, owner, 50_000_000n);
  console.log(`   Vault ${vaultPda.toBase58()} holds 50 test tokens\n   ${txLink(initSig)}`);

  const expirySlot = BigInt((await conn.getSlot()) + 5000);
  const pay = (invoiceId, amount) => buildExecuteGuardedPayIx({
    payer: owner.publicKey,
    agentSigner: agent.publicKey,
    vaultPda,
    vaultTokenAccount: vaultAta.address,
    merchantTokenAccount: merchantAta.address,
    merchant: merchant.publicKey,
    tokenMint: mint,
    invoiceId,
    amount,
    expirySlot,
  });

  console.log('\n2. The agent pays a 1.50 invoice...');
  const paySig = await sendAndConfirmTransaction(
    conn, new Transaction().add(pay('try-invoice-1', 1_500_000n)), [owner, agent], { commitment: 'confirmed' },
  );
  console.log(`   PAID\n   ${txLink(paySig)}`);

  console.log('\n3. The agent tries to pay 50, above the 5 per-payment limit...');
  await sendExpectingRejection(pay('try-invoice-2', 50_000_000n), [owner, agent], 6003);

  console.log('\n4. The agent tries to pay the first invoice again...');
  await sendExpectingRejection(pay('try-invoice-1', 1_500_000n), [owner, agent], 6009);

  const left = (await getAccount(conn, vaultAta.address, 'confirmed')).amount;
  if (left !== 48_500_000n) throw new Error(`Unexpected vault balance: ${left}`);
  console.log('\nDone. The vault holds 48.5: only the allowed payment moved tokens.');
  console.log('Tell us what worked and what did not: https://github.com/coby245/solmandate/issues/new/choose');
}

main().catch((err) => {
  console.error(`\nFailed: ${err.message}`);
  process.exitCode = 1;
});
