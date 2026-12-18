/**
 * Pure Node.js Solana Upgradeable BPF Loader Deployer (no solana-cli / WSL required!).
 *
 * Uses cached blockhashes + paced `sendRawTransaction({ skipPreflight: true })` +
 * byte-for-byte on-chain Buffer verification (matching `solana program deploy`) so
 * public `api.devnet.solana.com` never triggers 429 rate limits on `simulateTransaction`.
 */

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {
  Connection,
  Keypair,
  LAMPORTS_PER_SOL,
  PublicKey,
  SYSVAR_CLOCK_PUBKEY,
  SYSVAR_RENT_PUBKEY,
  SystemProgram,
  Transaction,
  TransactionInstruction,
  sendAndConfirmTransaction,
} from '@solana/web3.js';

const BPF_UPGRADEABLE_LOADER_ID = new PublicKey(
  'BPFLoaderUpgradeab1e11111111111111111111111'
);

function loadOrCreateKeypair(p) {
  if (fs.existsSync(p)) {
    return Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(p, 'utf8'))));
  }
  const kp = Keypair.generate();
  fs.writeFileSync(p, JSON.stringify(Array.from(kp.secretKey)));
  return kp;
}

function encodeInitializeBufferIx(bufferPk, authorityPk) {
  const data = Buffer.alloc(4);
  data.writeUInt32LE(0, 0);
  return new TransactionInstruction({
    programId: BPF_UPGRADEABLE_LOADER_ID,
    keys: [
      { pubkey: bufferPk, isSigner: false, isWritable: true },
      { pubkey: authorityPk, isSigner: false, isWritable: false },
    ],
    data,
  });
}

function encodeWriteIx(bufferPk, authorityPk, offset, chunk) {
  const data = Buffer.alloc(4 + 4 + 8 + chunk.length);
  data.writeUInt32LE(1, 0);
  data.writeUInt32LE(offset, 4);
  data.writeBigUInt64LE(BigInt(chunk.length), 8);
  chunk.copy(data, 16);
  return new TransactionInstruction({
    programId: BPF_UPGRADEABLE_LOADER_ID,
    keys: [
      { pubkey: bufferPk, isSigner: false, isWritable: true },
      { pubkey: authorityPk, isSigner: true, isWritable: false },
    ],
    data,
  });
}

function encodeCloseBufferIx(bufferPk, recipientPk, authorityPk) {
  const data = Buffer.alloc(4);
  data.writeUInt32LE(5, 0); // UpgradeableLoaderInstruction::Close
  return new TransactionInstruction({
    programId: BPF_UPGRADEABLE_LOADER_ID,
    keys: [
      { pubkey: bufferPk, isSigner: false, isWritable: true },
      { pubkey: recipientPk, isSigner: false, isWritable: true },
      { pubkey: authorityPk, isSigner: true, isWritable: false },
    ],
    data,
  });
}

function encodeDeployWithMaxDataLenIx(
  payerPk,
  programDataPk,
  programPk,
  bufferPk,
  authorityPk,
  maxDataLen
) {
  const data = Buffer.alloc(12);
  data.writeUInt32LE(2, 0);
  data.writeBigUInt64LE(BigInt(maxDataLen), 4);
  return new TransactionInstruction({
    programId: BPF_UPGRADEABLE_LOADER_ID,
    keys: [
      { pubkey: payerPk, isSigner: true, isWritable: true },
      { pubkey: programDataPk, isSigner: false, isWritable: true },
      { pubkey: programPk, isSigner: false, isWritable: true },
      { pubkey: bufferPk, isSigner: false, isWritable: true },
      { pubkey: SYSVAR_RENT_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SYSVAR_CLOCK_PUBKEY, isSigner: false, isWritable: false },
      { pubkey: SystemProgram.programId, isSigner: false, isWritable: false },
      { pubkey: authorityPk, isSigner: true, isWritable: false },
    ],
    data,
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  const rpcUrl = process.env.SOLANA_RPC_URL || 'https://api.devnet.solana.com';
  const soPath = path.resolve('target/deploy/solmandate.so');
  const soBytes = fs.readFileSync(soPath);
  const soSha256 = crypto.createHash('sha256').update(soBytes).digest('hex');

  const deployer = loadOrCreateKeypair(path.resolve('.keys/deployer.json'));
  const programKp = loadOrCreateKeypair(path.resolve('.keys/program.json'));
  const bufferKeyPath = path.resolve('.keys/buffer.json');

  const conn = new Connection(rpcUrl, { commitment: 'confirmed', disableRetryOnRateLimit: false });
  const balance = await conn.getBalance(deployer.publicKey);
  const bufferSpace = 37 + soBytes.length;
  const maxDataLen = soBytes.length + 16_384;

  console.log('=== SolMandate Live Devnet Deployer ===');
  console.log('Deployer      :', deployer.publicKey.toBase58(), `(${(balance / LAMPORTS_PER_SOL).toFixed(4)} SOL)`);
  console.log('Program ID    :', programKp.publicKey.toBase58());
  console.log('Binary        :', soBytes.length, 'bytes | SHA-256:', soSha256);

  const existingProg = await conn.getAccountInfo(programKp.publicKey);
  if (existingProg && existingProg.executable) {
    console.log('Program is already deployed and executable on Solana Devnet!');
    return;
  }

  let bufferKp = loadOrCreateKeypair(bufferKeyPath);
  let existingBuf = await conn.getAccountInfo(bufferKp.publicKey);
  if (existingBuf && existingBuf.data.length !== bufferSpace) {
    console.log(
      `1/3 Closing stale-sized Buffer (${existingBuf.data.length} != ${bufferSpace}) to reclaim SOL...`
    );
    await sendAndConfirmTransaction(
      conn,
      new Transaction().add(
        encodeCloseBufferIx(bufferKp.publicKey, deployer.publicKey, deployer.publicKey)
      ),
      [deployer],
      { commitment: 'confirmed' }
    );
    fs.unlinkSync(bufferKeyPath);
    bufferKp = loadOrCreateKeypair(bufferKeyPath);
    existingBuf = null;
  }
  if (!existingBuf) {
    const bufferRent = await conn.getMinimumBalanceForRentExemption(bufferSpace);
    console.log('1/3 Creating Buffer account:', bufferKp.publicKey.toBase58());
    await sendAndConfirmTransaction(
      conn,
      new Transaction().add(
        SystemProgram.createAccount({
          fromPubkey: deployer.publicKey,
          newAccountPubkey: bufferKp.publicKey,
          lamports: bufferRent,
          space: bufferSpace,
          programId: BPF_UPGRADEABLE_LOADER_ID,
        }),
        encodeInitializeBufferIx(bufferKp.publicKey, deployer.publicKey)
      ),
      [deployer, bufferKp],
      { commitment: 'confirmed' }
    );
    existingBuf = await conn.getAccountInfo(bufferKp.publicKey);
  } else {
    console.log('1/3 Resuming Buffer account:', bufferKp.publicKey.toBase58());
  }

  const CHUNK_SIZE = 920;
  for (let pass = 1; pass <= 4; pass++) {
    existingBuf = await conn.getAccountInfo(bufferKp.publicKey, 'confirmed');
    const missing = [];
    for (let offset = 0; offset < soBytes.length; offset += CHUNK_SIZE) {
      const chunk = soBytes.subarray(offset, Math.min(offset + CHUNK_SIZE, soBytes.length));
      const onChain = existingBuf.data.subarray(37 + offset, 37 + offset + chunk.length);
      if (!onChain.equals(chunk)) {
        missing.push({ offset, chunk });
      }
    }
    if (missing.length === 0) {
      console.log('2/3 Buffer verified byte-for-byte (100% match with solmandate.so)!');
      break;
    }
    console.log(`2/3 [Pass ${pass}] Sending ${missing.length} chunks via paced raw transactions...`);

    let cachedBh = await conn.getLatestBlockhash('confirmed');
    let bhFetchedAt = Date.now();

    for (let i = 0; i < missing.length; i++) {
      if (Date.now() - bhFetchedAt > 20_000) {
        cachedBh = await conn.getLatestBlockhash('confirmed');
        bhFetchedAt = Date.now();
      }
      const { offset, chunk } = missing[i];
      const tx = new Transaction({
        recentBlockhash: cachedBh.blockhash,
        feePayer: deployer.publicKey,
      }).add(encodeWriteIx(bufferKp.publicKey, deployer.publicKey, offset, chunk));
      tx.sign(deployer);

      await conn.sendRawTransaction(tx.serialize(), {
        skipPreflight: true,
        maxRetries: 3,
      });

      if ((i + 1) % 30 === 0 || i + 1 === missing.length) {
        console.log(`   Dispatched ${i + 1}/${missing.length} chunks`);
      }
      await sleep(360);
    }

    // Wait 4 seconds for final chunks in the pass to land in confirmed block
    await sleep(4500);
  }

  // Final byte-for-byte sanity check before DeployWithMaxDataLen
  existingBuf = await conn.getAccountInfo(bufferKp.publicKey, 'confirmed');
  if (!existingBuf.data.subarray(37, 37 + soBytes.length).equals(soBytes)) {
    throw new Error('Buffer bytes still incomplete after 4 passes; re-run pnpm run devnet:deploy to finish remaining chunks.');
  }

  const [programDataPk] = PublicKey.findProgramAddressSync(
    [programKp.publicKey.toBuffer()],
    BPF_UPGRADEABLE_LOADER_ID
  );
  const programRent = await conn.getMinimumBalanceForRentExemption(36);
  console.log('3/3 Finalizing DeployWithMaxDataLen...');
  const deploySig = await sendAndConfirmTransaction(
    conn,
    new Transaction().add(
      SystemProgram.createAccount({
        fromPubkey: deployer.publicKey,
        newAccountPubkey: programKp.publicKey,
        lamports: programRent,
        space: 36,
        programId: BPF_UPGRADEABLE_LOADER_ID,
      }),
      encodeDeployWithMaxDataLenIx(
        deployer.publicKey,
        programDataPk,
        programKp.publicKey,
        bufferKp.publicKey,
        deployer.publicKey,
        maxDataLen
      )
    ),
    [deployer, programKp],
    { commitment: 'confirmed' }
  );

  if (fs.existsSync(bufferKeyPath)) fs.unlinkSync(bufferKeyPath);

  const deployMeta = {
    deployedAt: new Date().toISOString(),
    cluster: 'devnet',
    programId: programKp.publicKey.toBase58(),
    programDataAddress: programDataPk.toBase58(),
    deployer: deployer.publicKey.toBase58(),
    deploySignature: deploySig,
    solscanTx: `https://solscan.io/tx/${deploySig}?cluster=devnet`,
    solscanProgram: `https://solscan.io/account/${programKp.publicKey.toBase58()}?cluster=devnet`,
    binarySize: soBytes.length,
    binarySha256: soSha256,
  };
  fs.mkdirSync(path.resolve('docs'), { recursive: true });
  fs.writeFileSync(path.resolve('docs/devnet-deployment.json'), JSON.stringify(deployMeta, null, 2));

  console.log('DEPLOYED SUCCESSFULLY!');
  console.log(JSON.stringify(deployMeta, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
