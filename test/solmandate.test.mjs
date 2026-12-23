import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Keypair, Transaction } from '@solana/web3.js';
import {
  DEFAULT_PROGRAM_ID,
  buildExecuteGuardedPayIx,
  buildInitializeVaultIx,
  buildRefundInvoiceIx,
  buildUpdatePolicyIx,
  computeQuoteCommitment,
  decodeInvoiceReceipt,
  decodeMandateError,
  decodePolicyVault,
  deriveReceiptPda,
  deriveVaultPda,
} from '../src/sdk.mjs';
import { LocalMandateSvm, verifyCompiledSbpfBinary } from '../src/local-svm.mjs';
import { evaluateBirdeyeMcpReport, parseRiskSources, runPreSignRiskCheck } from '../src/risk-guard.mjs';
import { challengeFromX402V2Quote, parseX402V2Quote } from '../src/x402-v2.mjs';
import { createX402Challenge, verifyX402ChallengeBeforeSign } from '../src/x402-firewall.mjs';
import { handleMcpRequest } from '../mcp/server.mjs';

test('1. Compiled solmandate.so SBPF ELF64 binary & Anchor IDL are valid and consistent', () => {
  const info = verifyCompiledSbpfBinary();
  assert.ok(info.size > 10_000 && info.size < 300_000, `Unexpected size: ${info.size}`);
  assert.equal(info.sha256.length, 64);

  const idl = JSON.parse(fs.readFileSync(path.resolve('idl/solmandate.json'), 'utf8'));
  assert.equal(idl.address, DEFAULT_PROGRAM_ID.toBase58());
  assert.equal(idl.instructions.length, 4);
  assert.equal(idl.errors.length, 16);
});

test('2. Full PolicyVault PDA lifecycle: valid x402 pay, 6 attack blocks, dual-sign, UTC rollover & atomic refund', () => {
  const svm = new LocalMandateSvm();
  const owner = Keypair.generate();
  const agent = Keypair.generate();
  const facilitator = Keypair.generate();
  const merchant = Keypair.generate();
  const stranger = Keypair.generate();
  const mint = Keypair.generate().publicKey;

  const [vaultPda] = deriveVaultPda(owner.publicKey, agent.publicKey, mint);
  const vaultAta = Keypair.generate().publicKey;
  const merchantAta = Keypair.generate().publicKey;
  const strangerAta = Keypair.generate().publicKey;

  // Initialize vault: perTx=5 USDC, daily=10 USDC, autoLimit=3 USDC
  const initRes = svm.executeTransaction(
    new Transaction().add(
      buildInitializeVaultIx({
        owner: owner.publicKey,
        agentSigner: agent.publicKey,
        tokenMint: mint,
        perTxCap: 5_000_000n,
        dailyCap: 10_000_000n,
        requireApprovalAbove: 3_000_000n,
        merchants: [merchant.publicKey],
      })
    ),
    [owner]
  );
  assert.equal(initRes.ok, true);

  svm.createSplTokenAccount(vaultAta, mint, vaultPda, 50_000_000n);
  svm.createSplTokenAccount(merchantAta, mint, merchant.publicKey, 0n);
  svm.createSplTokenAccount(strangerAta, mint, stranger.publicKey, 0n);

  const expirySlot = svm.slot + 500n;

  // A. Valid autonomous 1.50 USDC x402 payment with separate facilitator fee-payer!
  const pay1 = svm.executeTransaction(
    new Transaction().add(
      buildExecuteGuardedPayIx({
        payer: facilitator.publicKey,
        agentSigner: agent.publicKey,
        vaultPda,
        vaultTokenAccount: vaultAta,
        merchantTokenAccount: merchantAta,
        merchant: merchant.publicKey,
        tokenMint: mint,
        invoiceId: 'inv-001',
        amount: 1_500_000n,
        expirySlot,
      })
    ),
    [facilitator, agent]
  );
  assert.equal(pay1.ok, true);
  assert.equal(svm.getSplTokenBalance(vaultAta), 48_500_000n);
  assert.equal(svm.getSplTokenBalance(merchantAta), 1_500_000n);

  // B. Replay same invoice_id -> blocked with #6009 InvoiceAlreadyPaid
  const replay = svm.executeTransaction(
    new Transaction().add(
      buildExecuteGuardedPayIx({
        payer: facilitator.publicKey,
        agentSigner: agent.publicKey,
        vaultPda,
        vaultTokenAccount: vaultAta,
        merchantTokenAccount: merchantAta,
        merchant: merchant.publicKey,
        tokenMint: mint,
        invoiceId: 'inv-001',
        amount: 1_500_000n,
        expirySlot,
      })
    ),
    [facilitator, agent]
  );
  assert.equal(replay.ok, false);
  assert.equal(replay.errorCode, 6009);
  assert.equal(decodeMandateError(replay.logs.join('\n'))?.name, 'InvoiceAlreadyPaid');

  // C. Over per-tx cap (50 USDC) -> #6003 PerTxCapExceeded
  const overCap = svm.executeTransaction(
    new Transaction().add(
      buildExecuteGuardedPayIx({
        payer: agent.publicKey,
        agentSigner: agent.publicKey,
        vaultPda,
        vaultTokenAccount: vaultAta,
        merchantTokenAccount: merchantAta,
        merchant: merchant.publicKey,
        tokenMint: mint,
        invoiceId: 'inv-overcap',
        amount: 50_000_000n,
        expirySlot,
      })
    ),
    [agent]
  );
  assert.equal(overCap.errorCode, 6003);

  // D. Stranger wallet drain -> #6005 MerchantNotAllowed
  const strangerDrain = svm.executeTransaction(
    new Transaction().add(
      buildExecuteGuardedPayIx({
        payer: agent.publicKey,
        agentSigner: agent.publicKey,
        vaultPda,
        vaultTokenAccount: vaultAta,
        merchantTokenAccount: strangerAta,
        merchant: stranger.publicKey,
        tokenMint: mint,
        invoiceId: 'inv-stranger',
        amount: 1_000_000n,
        expirySlot,
      })
    ),
    [agent]
  );
  assert.equal(strangerDrain.errorCode, 6005);

  // E. Allowlisted merchant pubkey + spoofed stranger ATA -> #6010 InvalidTokenAccount
  const ataSpoof = svm.executeTransaction(
    new Transaction().add(
      buildExecuteGuardedPayIx({
        payer: agent.publicKey,
        agentSigner: agent.publicKey,
        vaultPda,
        vaultTokenAccount: vaultAta,
        merchantTokenAccount: strangerAta,
        merchant: merchant.publicKey,
        tokenMint: mint,
        invoiceId: 'inv-spoof',
        amount: 1_000_000n,
        expirySlot,
      })
    ),
    [agent]
  );
  assert.equal(ataSpoof.errorCode, 6010);

  // F. Bait-and-switch 402 quote tamper -> #6007 QuoteCommitmentMismatch
  const fakeQuote = computeQuoteCommitment({
    vaultPda,
    invoiceId: 'inv-tamper',
    merchant: merchant.publicKey,
    tokenMint: mint,
    amount: 1_000_000n,
    expirySlot,
  });
  const quoteTamper = svm.executeTransaction(
    new Transaction().add(
      buildExecuteGuardedPayIx({
        payer: agent.publicKey,
        agentSigner: agent.publicKey,
        vaultPda,
        vaultTokenAccount: vaultAta,
        merchantTokenAccount: merchantAta,
        merchant: merchant.publicKey,
        tokenMint: mint,
        invoiceId: 'inv-tamper',
        amount: 2_500_000n,
        expirySlot,
        quoteCommitment: fakeQuote,
      })
    ),
    [agent]
  );
  assert.equal(quoteTamper.errorCode, 6007);

  // G. Above autonomous threshold (4.00 USDC > 3.00 USDC) without human co-sign -> #6004 HumanApprovalRequired
  const noCoSign = svm.executeTransaction(
    new Transaction().add(
      buildExecuteGuardedPayIx({
        payer: agent.publicKey,
        agentSigner: agent.publicKey,
        vaultPda,
        vaultTokenAccount: vaultAta,
        merchantTokenAccount: merchantAta,
        merchant: merchant.publicKey,
        tokenMint: mint,
        invoiceId: 'inv-large',
        amount: 4_000_000n,
        expirySlot,
      })
    ),
    [agent]
  );
  assert.equal(noCoSign.errorCode, 6004);

  // H. Same 4.00 USDC WITH human owner co-signature -> PASS! (Total spent today = 5.50 USDC)
  const withCoSign = svm.executeTransaction(
    new Transaction().add(
      buildExecuteGuardedPayIx({
        payer: agent.publicKey,
        agentSigner: agent.publicKey,
        vaultPda,
        vaultTokenAccount: vaultAta,
        merchantTokenAccount: merchantAta,
        merchant: merchant.publicKey,
        tokenMint: mint,
        invoiceId: 'inv-large',
        amount: 4_000_000n,
        expirySlot,
        humanCoSigner: owner.publicKey,
      })
    ),
    [agent, owner]
  );
  assert.equal(withCoSign.ok, true);

  // I. Spend 5.00 USDC (5.50 + 5.00 = 10.50 > 10.00 dailyCap) -> #6008 DailyCapExceeded
  const overDaily = svm.executeTransaction(
    new Transaction().add(
      buildExecuteGuardedPayIx({
        payer: agent.publicKey,
        agentSigner: agent.publicKey,
        vaultPda,
        vaultTokenAccount: vaultAta,
        merchantTokenAccount: merchantAta,
        merchant: merchant.publicKey,
        tokenMint: mint,
        invoiceId: 'inv-daily-exceed',
        amount: 5_000_000n,
        expirySlot,
        humanCoSigner: owner.publicKey,
      })
    ),
    [agent, owner]
  );
  assert.equal(overDaily.errorCode, 6008);

  // J. Advance UTC clock by +86,401 seconds (next UTC day) -> daily allowance resets & 2.00 USDC passes!
  svm.advanceClock({ seconds: 86_401n });
  const nextDayPay = svm.executeTransaction(
    new Transaction().add(
      buildExecuteGuardedPayIx({
        payer: agent.publicKey,
        agentSigner: agent.publicKey,
        vaultPda,
        vaultTokenAccount: vaultAta,
        merchantTokenAccount: merchantAta,
        merchant: merchant.publicKey,
        tokenMint: mint,
        invoiceId: 'inv-day2',
        amount: 2_000_000n,
        expirySlot,
      })
    ),
    [agent]
  );
  assert.equal(nextDayPay.ok, true);

  // K. Owner pauses vault -> #6001 VaultPaused
  svm.executeTransaction(
    new Transaction().add(
      buildUpdatePolicyIx({
        owner: owner.publicKey,
        vaultPda,
        perTxCap: 5_000_000n,
        dailyCap: 10_000_000n,
        requireApprovalAbove: 3_000_000n,
        paused: true,
        merchants: [merchant.publicKey],
      })
    ),
    [owner]
  );
  const pausedPay = svm.executeTransaction(
    new Transaction().add(
      buildExecuteGuardedPayIx({
        payer: agent.publicKey,
        agentSigner: agent.publicKey,
        vaultPda,
        vaultTokenAccount: vaultAta,
        merchantTokenAccount: merchantAta,
        merchant: merchant.publicKey,
        tokenMint: mint,
        invoiceId: 'inv-paused',
        amount: 1_000_000n,
        expirySlot,
      })
    ),
    [agent]
  );
  assert.equal(pausedPay.errorCode, 6001);

  // L. Merchant refunds inv-001 once -> PASS; second refund -> #6012 InvoiceAlreadyRefunded
  const refund1 = svm.executeTransaction(
    new Transaction().add(
      buildRefundInvoiceIx({
        merchant: merchant.publicKey,
        vaultPda,
        vaultTokenAccount: vaultAta,
        merchantTokenAccount: merchantAta,
        tokenMint: mint,
        invoiceId: 'inv-001',
      })
    ),
    [merchant]
  );
  assert.equal(refund1.ok, true);

  const [rcpt1] = deriveReceiptPda(vaultPda, 'inv-001');
  const decodedRcpt = decodeInvoiceReceipt(svm.getAccountInfo(rcpt1).data);
  assert.equal(decodedRcpt.refunded, true);

  const refund2 = svm.executeTransaction(
    new Transaction().add(
      buildRefundInvoiceIx({
        merchant: merchant.publicKey,
        vaultPda,
        vaultTokenAccount: vaultAta,
        merchantTokenAccount: merchantAta,
        tokenMint: mint,
        invoiceId: 'inv-001',
      })
    ),
    [merchant]
  );
  assert.equal(refund2.errorCode, 6012);

  const decodedVault = decodePolicyVault(svm.getAccountInfo(vaultPda).data);
  assert.equal(decodedVault.txCount, 3n);
  assert.equal(decodedVault.spentToday, 2_000_000n);
});

test('3. Birdeye MCP + Solscan Risk Guard & x402 pre-flight firewall block toxic tokens and drift', async () => {
  const toxic = evaluateBirdeyeMcpReport(
    {
      address: 'FakeMint1111111111111111111111111111111111',
      freezeable: true,
      liquidityUsd: 250,
      priceUsd: 1.0,
    },
    { quotedTokenPriceUsd: 1.12 }
  );
  assert.equal(toxic.allowed, false);
  assert.ok(toxic.riskScore >= 50);
  assert.equal(toxic.reasons.length, 3);

  const owner = Keypair.generate().publicKey.toBase58();
  const agent = Keypair.generate().publicKey.toBase58();
  const merchant = Keypair.generate().publicKey.toBase58();
  const mint = '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU';
  const [vaultPda] = deriveVaultPda(owner, agent, mint);

  const challenge = createX402Challenge({
    invoiceId: 'inv-birdeye-check',
    merchant,
    merchantTokenAccount: Keypair.generate().publicKey.toBase58(),
    tokenMint: mint,
    amount: 1_500_000n,
    expirySlot: 900_000,
    resourceUri: 'https://api.birdeye.so/x402/token-overview',
  });

  const cleanCheck = await verifyX402ChallengeBeforeSign({
    challenge,
    vaultPda: vaultPda.toBase58(),
    currentSlot: 899_500,
    birdeyeReport: { address: mint, liquidityUsd: 5_000_000, priceUsd: 1.0, freezeable: true },
    riskOptions: { birdeyeApiKey: '', solscanApiKey: '', requiredSources: ['birdeye'] },
    vaultState: {
      paused: false,
      tokenMint: mint,
      merchants: [merchant],
      perTxCap: 5_000_000n,
      dailyCap: 20_000_000n,
      requireApprovalAbove: 3_000_000n,
      spentToday: 0n,
    },
  });
  assert.equal(cleanCheck.ok, true);
  assert.equal(cleanCheck.quoteCommitmentHex.length, 64);
});

test('4. SolMandate MCP Server JSON-RPC tools respond cleanly', async () => {
  const init = await handleMcpRequest({ jsonrpc: '2.0', id: 1, method: 'initialize' });
  assert.equal(init.result.serverInfo.name, 'solmandate-mcp');

  const list = await handleMcpRequest({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assert.equal(list.result.tools.length, 4);

  const owner = Keypair.generate().publicKey.toBase58();
  const agent = Keypair.generate().publicKey.toBase58();
  const mint = Keypair.generate().publicKey.toBase58();
  const callRes = await handleMcpRequest({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: {
      name: 'solmandate_derive_pdas',
      arguments: { owner, agentSigner: agent, tokenMint: mint, invoiceId: 'inv-mcp-1' },
    },
  });
  const parsed = JSON.parse(callRes.result.content[0].text);
  assert.ok(parsed.vaultPda);
  assert.ok(parsed.receiptPda);
});

test('5. Live Solana Devnet deployment & E2E evidence files are complete and consistent', () => {
  const dep = JSON.parse(fs.readFileSync(path.resolve('docs/devnet-deployment.json'), 'utf8'));
  const ev = JSON.parse(fs.readFileSync(path.resolve('docs/devnet-evidence.json'), 'utf8'));

  assert.equal(dep.programId, DEFAULT_PROGRAM_ID.toBase58());
  assert.equal(ev.programId, DEFAULT_PROGRAM_ID.toBase58());
  assert.equal(ev.blockedAttackSimulations.length, 5);
  assert.ok(ev.blockedAttackSimulations.every((a) => a.blocked === true));
  assert.equal(ev.finalVaultBalanceAtomic, '46000000');
  assert.equal(ev.decodedReceipt1.refunded, true);
});

test('6. Risk guard fails closed when risk data is missing, broken or forged', async () => {
  const mint = '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU';
  const merchant = Keypair.generate().publicKey.toBase58();
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status });
  const goodBirdeye = () => json({ success: true, data: { price: 1, liquidity: 5_000_000 } });
  const goodSolscan = () => json({ success: true, data: { decimals: 6 } });
  const run = (birdeye, solscan, extra = {}) =>
    runPreSignRiskCheck({
      tokenMint: mint,
      merchant,
      amountAtomic: 1_000_000n,
      birdeyeApiKey: 'test',
      solscanApiKey: 'test',
      requiredSources: ['birdeye', 'solscan'],
      timeoutMs: 50,
      fetchImpl: async (url, init) => (url.includes('birdeye') ? birdeye : solscan)(init),
      ...extra,
    });

  const ok = await run(goodBirdeye, goodSolscan);
  assert.equal(ok.allowed, true);
  assert.deepEqual(ok.checks, ['birdeye-live-api', 'mint-skipped-by-operator', 'solscan-v2-token-meta']);

  const networkDown = async () => { throw new TypeError('fetch failed'); };
  const hang = ({ signal }) =>
    new Promise((_, reject) => {
      const keepAlive = setTimeout(() => {}, 5000);
      signal.addEventListener('abort', () => { clearTimeout(keepAlive); reject(signal.reason); });
    });
  const broken = [
    networkDown,
    hang,
    () => json({}, 500),
    () => json({}, 429),
    () => new Response('<html>'),
    () => json({ success: false }),
    () => json({ success: true, data: null }),
    () => json({ success: true, data: {} }),
  ];
  for (const bad of broken) {
    assert.equal((await run(bad, goodSolscan)).allowed, false);
    assert.equal((await run(goodBirdeye, bad)).allowed, false);
  }
  assert.equal((await run(goodBirdeye, () => json({ data: { decimals: 9 } }))).allowed, false);

  const noBirdeyeKey = await run(goodBirdeye, goodSolscan, { birdeyeApiKey: '' });
  assert.equal(noBirdeyeKey.code, 'RiskDataUnavailable');
  const noSolscanKey = await run(goodBirdeye, goodSolscan, { solscanApiKey: '' });
  assert.equal(noSolscanKey.code, 'RiskDataUnavailable');

  // A clean report supplied by the agent must not hide a bad live result.
  const birdeyeReport = { address: mint, priceUsd: 1, liquidityUsd: 9_000_000 };
  const illiquid = () => json({ success: true, data: { price: 1, liquidity: 10 } });
  assert.equal((await run(illiquid, goodSolscan, { birdeyeReport })).allowed, false);
  // Reports that are incomplete or describe another mint are rejected too.
  for (const report of [{ address: mint }, { ...birdeyeReport, address: merchant }, { ...birdeyeReport, address: undefined }]) {
    assert.equal(
      (await run(goodBirdeye, goodSolscan, { birdeyeApiKey: '', birdeyeReport: report })).allowed,
      false
    );
  }

  assert.deepEqual(parseRiskSources(''), ['birdeye', 'mint', 'solscan']);
  assert.deepEqual(parseRiskSources('none'), []);
  assert.throws(() => parseRiskSources('birdeye,solscn'));
  const optedOut = await run(goodBirdeye, goodSolscan, {
    birdeyeApiKey: '', solscanApiKey: '', requiredSources: [],
  });
  assert.deepEqual(optedOut.checks, ['birdeye-skipped-by-operator', 'mint-skipped-by-operator', 'solscan-skipped-by-operator']);
});

test('7. MCP tools block by default without API keys, and the caller cannot opt out', async () => {
  const names = ['BIRDEYE_API_KEY', 'SOLSCAN_API_KEY', 'SOLMANDATE_RISK_SOURCES'];
  const saved = names.map((n) => process.env[n]);
  names.forEach((n) => delete process.env[n]);
  try {
    const res = await handleMcpRequest({
      jsonrpc: '2.0', id: 1, method: 'tools/call',
      params: {
        name: 'solmandate_check_risk',
        arguments: {
          tokenMint: '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU',
          merchant: Keypair.generate().publicKey.toBase58(),
          amountAtomic: '1000000',
          requiredSources: [],
        },
      },
    });
    const payload = JSON.parse(res.result.content[0].text);
    assert.equal(payload.allowed, false);
    assert.equal(payload.code, 'RiskDataUnavailable');
  } finally {
    names.forEach((n, i) => { if (saved[i] !== undefined) process.env[n] = saved[i]; });
  }
});

test('MCP server answers over stdio when its path contains a space', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sol mandate '));
  const copy = path.join(dir, 'repo copy');
  try {
    for (const name of ['mcp', 'src']) fs.cpSync(path.resolve(name), path.join(copy, name), { recursive: true });
    fs.copyFileSync(path.resolve('package.json'), path.join(copy, 'package.json'));
    fs.symlinkSync(path.resolve('node_modules'), path.join(copy, 'node_modules'), 'junction');
    const run = spawnSync(process.execPath, [path.join(copy, 'mcp', 'server.mjs')], {
      input: '{"jsonrpc":"2.0","id":1,"method":"ping"}\n', encoding: 'utf8', timeout: 20_000,
    });
    assert.deepEqual(JSON.parse(run.stdout), { jsonrpc: '2.0', id: 1, result: {} });
  } finally {
    fs.unlinkSync(path.join(copy, 'node_modules')); // remove the link first, never its target
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('8. Mint account check blocks issuer powers, wrong decimals and unreadable RPC data', async () => {
  const usdc = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const other = Keypair.generate().publicKey.toBase58();
  const mintBody = (info, program = 'spl-token') => ({
    result: { value: { data: { program, parsed: { type: 'mint', info: { decimals: 6, freezeAuthority: null, ...info } } } } },
  });
  const run = (tokenMint, body, extra = {}) =>
    runPreSignRiskCheck({
      tokenMint, merchant: other, amountAtomic: 1n, birdeyeApiKey: '', solscanApiKey: '',
      requiredSources: ['mint'], fetchImpl: async () => new Response(JSON.stringify(body)), ...extra,
    });

  assert.equal((await run(other, mintBody({}))).allowed, true);
  assert.equal((await run(usdc, mintBody({ freezeAuthority: other }))).allowed, true);
  assert.match((await run(other, mintBody({ freezeAuthority: other }))).reasons[0], /freeze balances/);
  const delegated = mintBody({ extensions: [{ extension: 'permanentDelegate', state: { delegate: other } }] }, 'spl-token-2022');
  assert.match((await run(other, delegated)).reasons[0], /permanent delegate/);
  assert.match((await run(usdc, mintBody({ decimals: 9 }))).reasons[0], /decimals mismatch/);
  for (const bad of [{}, { result: { value: null } }, { error: { code: 429 } }, mintBody({}, 'system'), mintBody({ freezeAuthority: undefined })]) {
    assert.equal((await run(other, bad)).code, 'RiskDataUnavailable');
  }

  // A live USDC price far from $1 blocks the payment.
  const depeg = await run(usdc, { success: true, data: { price: 0.9, liquidity: 5_000_000 } }, {
    birdeyeApiKey: 'test', requiredSources: ['birdeye'],
  });
  assert.equal(depeg.allowed, false);
  assert.match(depeg.reasons[0], /price drift/);
});

test('9. A recorded Birdeye x402 V2 quote is read exactly and altered quotes are refused', async () => {
  const { requestUrl, header } = JSON.parse(
    fs.readFileSync(new URL('./fixtures/birdeye-x402-quote.json', import.meta.url), 'utf8')
  );
  const tokenMint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
  const accept = parseX402V2Quote({ header, requestUrl, tokenMint });
  assert.equal(accept.amount, '3000');

  const quote = JSON.parse(Buffer.from(header, 'base64').toString('utf8'));
  const altered = (change) => {
    const q = structuredClone(quote);
    change(q);
    return () => parseX402V2Quote({ header: Buffer.from(JSON.stringify(q)).toString('base64'), requestUrl, tokenMint });
  };
  assert.throws(altered((q) => { q.x402Version = 1; }), /Unsupported x402 version/);
  assert.throws(altered((q) => { q.resource.url = q.resource.url.replace('token_overview', 'price'); }), /different resource/);
  assert.throws(altered((q) => { q.resource.url = 'https://evil.example/'; }), /different resource/);
  assert.throws(altered((q) => { q.accepts[0].network = 'solana:devnet'; }), /no exact payment/);
  assert.throws(altered((q) => { q.accepts[0].asset = q.accepts[0].payTo; }), /no exact payment/);
  assert.throws(altered((q) => { q.accepts[0].amount = '3e3'; }), /positive integer/);
  assert.throws(altered((q) => { q.accepts[0].payTo = 'nobody'; }));
  assert.throws(() => parseX402V2Quote({ header: 'not json', requestUrl, tokenMint }), /base64 JSON/);

  const toChallenge = (a) => challengeFromX402V2Quote({
    accept: a, requestUrl, paymentId: 'pay_test_0123456789', currentSlot: 1000,
  });
  assert.equal(toChallenge(accept).expirySlot, 1150);
  assert.throws(() => challengeFromX402V2Quote({ accept, requestUrl, paymentId: 'x', currentSlot: 1 }), /payment identifier/);

  const owner = Keypair.generate().publicKey.toBase58();
  const [vaultPda] = deriveVaultPda(owner, owner, tokenMint);
  const verify = (a) => verifyX402ChallengeBeforeSign({
    challenge: toChallenge(a), vaultPda: vaultPda.toBase58(), currentSlot: 1000,
    riskOptions: { birdeyeApiKey: '', solscanApiKey: '', requiredSources: [] },
    vaultState: {
      paused: false, tokenMint, merchants: [accept.payTo],
      perTxCap: 10_000n, dailyCap: 1_000_000n, requireApprovalAbove: 10_000n, spentToday: 0n,
    },
  });
  assert.equal((await verify(accept)).ok, true);
  assert.equal((await verify({ ...accept, amount: '3000000' })).code, 'PerTxCapExceeded');
  assert.equal((await verify({ ...accept, payTo: owner })).code, 'MerchantNotAllowed');
});
