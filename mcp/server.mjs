#!/usr/bin/env node
/**
 * SolMandate MCP Server (JSON-RPC 2.0 over stdio + programmatic dispatch).
 *
 * Designed to pair directly with Solana data MCP servers (e.g. Birdeye MCP Server
 * from Superteam Vietnam's Dec 23 Liveshop): Birdeye MCP provides market/token
 * research, and SolMandate MCP enforces deterministic on-chain PDA spending caps,
 * domain-separated x402 quote commitments, and runtime PDA anti-replay.
 */

import fs from 'node:fs';
import readline from 'node:readline';
import { pathToFileURL } from 'node:url';
import {
  DEFAULT_PROGRAM_ID,
  MANDATE_ERRORS,
  buildExecuteGuardedPayIx,
  computeQuoteCommitment,
  decodeInvoiceReceipt,
  decodePolicyVault,
  deriveReceiptPda,
  deriveVaultPda,
} from '../src/sdk.mjs';
import { evaluateBirdeyeMcpReport, runPreSignRiskCheck } from '../src/risk-guard.mjs';
import { verifyX402ChallengeBeforeSign } from '../src/x402-firewall.mjs';

export const MCP_TOOLS = [
  {
    name: 'solmandate_derive_pdas',
    description: 'Derives canonical Solana PolicyVault PDA and optional InvoiceReceipt PDA addresses.',
    inputSchema: {
      type: 'object',
      required: ['owner', 'agentSigner', 'tokenMint'],
      properties: {
        owner: { type: 'string' },
        agentSigner: { type: 'string' },
        tokenMint: { type: 'string' },
        invoiceId: { type: 'string' },
        programId: { type: 'string' },
      },
    },
  },
  {
    name: 'solmandate_check_risk',
    description: 'Evaluates Birdeye MCP token intelligence & Solscan checks before signing a Solana payment.',
    inputSchema: {
      type: 'object',
      required: ['tokenMint', 'merchant', 'amountAtomic'],
      properties: {
        tokenMint: { type: 'string' },
        merchant: { type: 'string' },
        amountAtomic: { type: 'string' },
        decimals: { type: 'number' },
        birdeyeReport: { type: 'object' },
      },
    },
  },
  {
    name: 'solmandate_verify_x402_quote',
    description: 'Verifies an HTTP 402 Solana SPL payment challenge against PolicyVault caps, allowlist, expiry slot, and Birdeye risk guard, returning the domain-separated quoteCommitment and receiptPda.',
    inputSchema: {
      type: 'object',
      required: ['challenge', 'vaultState', 'vaultPda', 'currentSlot'],
      properties: {
        challenge: { type: 'object' },
        vaultState: { type: 'object' },
        vaultPda: { type: 'string' },
        currentSlot: { type: 'number' },
        maxExpectedAmount: { type: 'string' },
        birdeyeReport: { type: 'object' },
      },
    },
  },
  {
    name: 'solmandate_list_errors',
    description: 'Lists all deterministic Anchor error codes (6000-6015) enforced by the SolMandate on-chain program.',
    inputSchema: { type: 'object', properties: {} },
  },
];

function normalizeVaultState(v) {
  return {
    ...v,
    perTxCap: BigInt(v.perTxCap),
    dailyCap: BigInt(v.dailyCap),
    requireApprovalAbove: BigInt(v.requireApprovalAbove),
    spentToday: BigInt(v.spentToday ?? 0),
  };
}

export async function handleMcpRequest(req) {
  const { id, method, params = {} } = req;

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'solmandate-mcp', version: '0.1.0' },
      },
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } };
  }

  if (method === 'tools/call') {
    const { name, arguments: args = {} } = params;
    try {
      let payload;
      if (name === 'solmandate_derive_pdas') {
        const progId = args.programId || DEFAULT_PROGRAM_ID.toBase58();
        const [vaultPda, vaultBump] = deriveVaultPda(
          args.owner,
          args.agentSigner,
          args.tokenMint,
          progId
        );
        payload = {
          programId: progId,
          vaultPda: vaultPda.toBase58(),
          vaultBump,
        };
        if (args.invoiceId) {
          const [receiptPda, receiptBump] = deriveReceiptPda(vaultPda, args.invoiceId, progId);
          payload.receiptPda = receiptPda.toBase58();
          payload.receiptBump = receiptBump;
        }
      } else if (name === 'solmandate_check_risk') {
        payload = await runPreSignRiskCheck({
          tokenMint: args.tokenMint,
          merchant: args.merchant,
          amountAtomic: args.amountAtomic,
          decimals: args.decimals ?? 6,
          birdeyeReport: args.birdeyeReport || null,
        });
      } else if (name === 'solmandate_verify_x402_quote') {
        const res = await verifyX402ChallengeBeforeSign({
          challenge: args.challenge,
          vaultState: normalizeVaultState(args.vaultState),
          vaultPda: args.vaultPda,
          currentSlot: args.currentSlot,
          maxExpectedAmount: args.maxExpectedAmount ?? null,
          birdeyeReport: args.birdeyeReport ?? null,
        });
        payload = {
          ...res,
          amount: res.amount !== undefined ? String(res.amount) : undefined,
          quoteCommitment: undefined,
        };
      } else if (name === 'solmandate_list_errors') {
        payload = MANDATE_ERRORS;
      } else {
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Unknown tool: ${name}` },
        };
      }
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
        },
      };
    } catch (err) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: JSON.stringify({ error: err.message }) }],
        },
      };
    }
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

// Works for paths with spaces, symlinks, and Windows, macOS and Linux.
if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed);
      if (req.id === undefined) return; // JSON-RPC notification
      const res = await handleMcpRequest(req);
      process.stdout.write(JSON.stringify(res) + '\n');
    } catch (e) {
      process.stdout.write(
        JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: e.message } }) + '\n'
      );
    }
  });
}
