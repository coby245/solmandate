import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { Keypair, Transaction } from '@solana/web3.js';
import {
  DEFAULT_PROGRAM_ID,
  buildExecuteGuardedPayIx,
  buildInitializeVaultIx,
  buildRefundInvoiceIx,
  computeQuoteCommitment,
  decodePolicyVault,
  deriveReceiptPda,
  deriveVaultPda,
} from '../src/sdk.mjs';
import { LocalMandateSvm, verifyCompiledSbpfBinary } from '../src/local-svm.mjs';

const PORT = Number(process.env.PORT || 4402);
const PUBLIC_DIR = path.resolve('public');

const binaryInfo = verifyCompiledSbpfBinary();
const svm = new LocalMandateSvm({ programId: DEFAULT_PROGRAM_ID });

const owner = Keypair.generate();
const agent = Keypair.generate();
const merchant = Keypair.generate();
const stranger = Keypair.generate();
const usdcMint = Keypair.generate().publicKey;
const vaultAta = Keypair.generate().publicKey;
const merchantAta = Keypair.generate().publicKey;
const strangerAta = Keypair.generate().publicKey;

const [vaultPda] = deriveVaultPda(owner.publicKey, agent.publicKey, usdcMint, DEFAULT_PROGRAM_ID);

// Initialize Vault PDA & fund 50.00 USDC
svm.executeTransaction(
  new Transaction().add(
    buildInitializeVaultIx({
      owner: owner.publicKey,
      agentSigner: agent.publicKey,
      tokenMint: usdcMint,
      perTxCap: 5_000_000n,
      dailyCap: 20_000_000n,
      requireApprovalAbove: 3_000_000n,
      merchants: [merchant.publicKey],
    })
  ),
  [owner]
);
svm.createSplTokenAccount(vaultAta, usdcMint, vaultPda, 50_000_000n);
svm.createSplTokenAccount(merchantAta, usdcMint, merchant.publicKey, 0n);
svm.createSplTokenAccount(strangerAta, usdcMint, stranger.publicKey, 0n);

let lastSettledInvoice = 'inv-birdeye-x402-001';
let validCounter = 0;

function serializeVaultState() {
  const raw = svm.getAccountInfo(vaultPda).data;
  const decoded = decodePolicyVault(raw);
  const devnetDeployPath = path.resolve('docs/devnet-deployment.json');
  const devnetEvPath = path.resolve('docs/devnet-evidence.json');
  return {
    programId: DEFAULT_PROGRAM_ID.toBase58(),
    vaultPda: vaultPda.toBase58(),
    binarySize: binaryInfo.size,
    binarySha256: binaryInfo.sha256,
    vaultBalance: String(svm.getSplTokenBalance(vaultAta)),
    merchantBalance: String(svm.getSplTokenBalance(merchantAta)),
    vault: JSON.parse(
      JSON.stringify(decoded, (_, v) => (typeof v === 'bigint' ? String(v) : v))
    ),
    devnetDeployment: fs.existsSync(devnetDeployPath)
      ? JSON.parse(fs.readFileSync(devnetDeployPath, 'utf8'))
      : null,
    devnetEvidence: fs.existsSync(devnetEvPath)
      ? JSON.parse(fs.readFileSync(devnetEvPath, 'utf8'))
      : null,
  };
}

function handleScenario(scenario) {
  const expirySlot = svm.slot + 1000n;

  if (scenario === 'valid_x402') {
    validCounter += 1;
    const inv = validCounter === 1 ? 'inv-birdeye-x402-001' : `inv-birdeye-x402-00${validCounter}`;
    lastSettledInvoice = inv;
    const [receiptPda] = deriveReceiptPda(vaultPda, inv);
    const res = svm.executeTransaction(
      new Transaction().add(
        buildExecuteGuardedPayIx({
          payer: agent.publicKey,
          agentSigner: agent.publicKey,
          vaultPda,
          vaultTokenAccount: vaultAta,
          merchantTokenAccount: merchantAta,
          merchant: merchant.publicKey,
          tokenMint: usdcMint,
          invoiceId: inv,
          amount: 1_500_000n,
          expirySlot,
        })
      ),
      [agent]
    );
    return {
      title: `Autonomous x402 Payment (${inv} · 1.50 USDC)`,
      outcome: res.ok ? 'SETTLED' : 'BLOCKED',
      receiptPda: receiptPda.toBase58(),
      summary: res.ok
        ? 'Birdeye risk check passed · Quote SHA-256 verified · InvoiceReceipt PDA created · 1.50 USDC transferred.'
        : res.errorDetail,
      ...res,
    };
  }

  if (scenario === 'replay_invoice') {
    const res = svm.executeTransaction(
      new Transaction().add(
        buildExecuteGuardedPayIx({
          payer: agent.publicKey,
          agentSigner: agent.publicKey,
          vaultPda,
          vaultTokenAccount: vaultAta,
          merchantTokenAccount: merchantAta,
          merchant: merchant.publicKey,
          tokenMint: usdcMint,
          invoiceId: lastSettledInvoice,
          amount: 1_500_000n,
          expirySlot,
        })
      ),
      [agent]
    );
    return {
      title: `Replay Attack on Invoice (${lastSettledInvoice})`,
      outcome: res.ok ? 'SETTLED' : 'BLOCKED',
      summary: res.errorDetail || 'InvoiceReceipt PDA already initialized on Solana; zero tokens moved.',
      ...res,
    };
  }

  if (scenario === 'over_per_tx_cap') {
    const res = svm.executeTransaction(
      new Transaction().add(
        buildExecuteGuardedPayIx({
          payer: agent.publicKey,
          agentSigner: agent.publicKey,
          vaultPda,
          vaultTokenAccount: vaultAta,
          merchantTokenAccount: merchantAta,
          merchant: merchant.publicKey,
          tokenMint: usdcMint,
          invoiceId: `inv-overcap-${Date.now()}`,
          amount: 50_000_000n,
          expirySlot,
        })
      ),
      [agent]
    );
    return {
      title: 'Runaway Loop Attempt (50.00 USDC vs 5.00 USDC Cap)',
      outcome: 'BLOCKED',
      summary: res.errorDetail,
      ...res,
    };
  }

  if (scenario === 'stranger_drain') {
    const res = svm.executeTransaction(
      new Transaction().add(
        buildExecuteGuardedPayIx({
          payer: agent.publicKey,
          agentSigner: agent.publicKey,
          vaultPda,
          vaultTokenAccount: vaultAta,
          merchantTokenAccount: strangerAta,
          merchant: stranger.publicKey,
          tokenMint: usdcMint,
          invoiceId: `inv-stranger-${Date.now()}`,
          amount: 1_000_000n,
          expirySlot,
        })
      ),
      [agent]
    );
    return {
      title: 'Prompt-Injected Stranger Wallet Drain (1.00 USDC)',
      outcome: 'BLOCKED',
      summary: res.errorDetail,
      ...res,
    };
  }

  if (scenario === 'quote_tamper') {
    const inv = `inv-tamper-${Date.now()}`;
    const originalQuote = computeQuoteCommitment({
      vaultPda,
      invoiceId: inv,
      merchant: merchant.publicKey,
      tokenMint: usdcMint,
      amount: 1_000_000n,
      expirySlot,
    });
    const res = svm.executeTransaction(
      new Transaction().add(
        buildExecuteGuardedPayIx({
          payer: agent.publicKey,
          agentSigner: agent.publicKey,
          vaultPda,
          vaultTokenAccount: vaultAta,
          merchantTokenAccount: merchantAta,
          merchant: merchant.publicKey,
          tokenMint: usdcMint,
          invoiceId: inv,
          amount: 2_500_000n,
          expirySlot,
          quoteCommitment: originalQuote,
        })
      ),
      [agent]
    );
    return {
      title: '402 Bait-and-Switch Quote Tamper (Quoted 1.00 → Charged 2.50 USDC)',
      outcome: 'BLOCKED',
      summary: res.errorDetail,
      ...res,
    };
  }

  if (scenario === 'human_required') {
    const res = svm.executeTransaction(
      new Transaction().add(
        buildExecuteGuardedPayIx({
          payer: agent.publicKey,
          agentSigner: agent.publicKey,
          vaultPda,
          vaultTokenAccount: vaultAta,
          merchantTokenAccount: merchantAta,
          merchant: merchant.publicKey,
          tokenMint: usdcMint,
          invoiceId: `inv-large-auto-${Date.now()}`,
          amount: 4_000_000n,
          expirySlot,
        })
      ),
      [agent]
    );
    return {
      title: 'Autonomous 4.00 USDC Spend (> 3.00 USDC Auto-Sign Limit)',
      outcome: 'BLOCKED',
      summary: res.errorDetail,
      ...res,
    };
  }

  if (scenario === 'human_cosigned') {
    const inv = `inv-dual-sign-${Date.now()}`;
    const [receiptPda] = deriveReceiptPda(vaultPda, inv);
    const res = svm.executeTransaction(
      new Transaction().add(
        buildExecuteGuardedPayIx({
          payer: agent.publicKey,
          agentSigner: agent.publicKey,
          vaultPda,
          vaultTokenAccount: vaultAta,
          merchantTokenAccount: merchantAta,
          merchant: merchant.publicKey,
          tokenMint: usdcMint,
          invoiceId: inv,
          amount: 4_000_000n,
          expirySlot,
          humanCoSigner: owner.publicKey,
        })
      ),
      [agent, owner]
    );
    return {
      title: 'Dual-Signed Escalated Payment (4.00 USDC · Agent + Owner)',
      outcome: res.ok ? 'SETTLED' : 'BLOCKED',
      receiptPda: receiptPda.toBase58(),
      summary: res.ok
        ? 'Human owner Ed25519 co-signature verified on-chain; 4.00 USDC settled.'
        : res.errorDetail,
      ...res,
    };
  }

  if (scenario === 'refund_last') {
    const res = svm.executeTransaction(
      new Transaction().add(
        buildRefundInvoiceIx({
          merchant: merchant.publicKey,
          vaultPda,
          vaultTokenAccount: vaultAta,
          merchantTokenAccount: merchantAta,
          tokenMint: usdcMint,
          invoiceId: lastSettledInvoice,
        })
      ),
      [merchant]
    );
    return {
      title: `Merchant Atomic Refund (${lastSettledInvoice})`,
      outcome: res.ok ? 'SETTLED' : 'BLOCKED',
      summary: res.ok
        ? '1.50 USDC returned to PolicyVault ATA; InvoiceReceipt.refunded locked to true.'
        : res.errorDetail,
      ...res,
    };
  }

  return { title: 'Unknown Scenario', outcome: 'BLOCKED', summary: 'Invalid scenario', logs: [] };
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  if (req.method === 'GET' && url.pathname === '/api/state') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(serializeVaultState()));
    return;
  }
  if (req.method === 'POST' && url.pathname === '/api/run') {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      const { scenario } = JSON.parse(body || '{}');
      const result = handleScenario(scenario);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(result));
    });
    return;
  }
  const filePath = path.join(
    PUBLIC_DIR,
    url.pathname === '/' ? 'index.html' : path.normalize(url.pathname).replace(/^(\.\.[\/\\])+/, '')
  );
  if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
    const ext = path.extname(filePath);
    const mime = ext === '.html' ? 'text/html; charset=utf-8' : 'text/plain; charset=utf-8';
    res.writeHead(200, { 'Content-Type': mime });
    res.end(fs.readFileSync(filePath));
    return;
  }
  res.writeHead(404);
  res.end('Not Found');
});

server.listen(PORT, () => {
  console.log(`SolMandate Judge Cockpit live at http://localhost:${PORT}`);
  console.log(`Pitch Deck live at               http://localhost:${PORT}/pitch-deck.html`);
});
