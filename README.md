# SolMandate — Solana PDA Mandate Firewall & x402/MCP Spending Guard

> **Superteam Vietnam — Build Station: Winter Challenge (Dec 1, 2026 – Jan 16, 2027)**
> Tracks targeted: **Open Track** · **Constructors' Award (Developer Tooling)** · **Fastest Lap (Best Integration: Birdeye MCP + Solscan API)**
>
> - **Interactive Policy Simulator** (runs in the browser, sends no transactions): https://solmandate.pages.dev
> - **Pitch Deck (6 Slides)**: https://solmandate.pages.dev/pitch-deck.html
> - **Solana Devnet Program (`SBPFv3`)**: [`8TpnoV661mP4M9FqebvmoWh1anNsuH9t8uhUdaL4F3Dn`](https://solscan.io/account/8TpnoV661mP4M9FqebvmoWh1anNsuH9t8uhUdaL4F3Dn?cluster=devnet)

**SolMandate** gives autonomous AI agents an **on-chain allowance — never a blank check**. Instead of handing an MCP or x402 agent a raw Solana keypair that one hallucinated retry loop or prompt injection can drain in seconds, SolMandate locks SPL USDC inside a deterministic **`PolicyVault` PDA** on Solana SBPF and enforces every spending rule on-chain before a single token moves.

---

## Try It in 5 Minutes

Needs Node.js 22 or newer. No API keys, no Rust, no real money.

**1. In the browser.** Open https://solmandate.pages.dev and press the scenario buttons. This is a simulator and sends no transactions.

**2. On your machine.**

```bash
git clone https://github.com/coby245/solmandate
cd solmandate
npm install
npm test
npm run demo:serve
```

Then open http://localhost:4402. `pnpm` works too.

**3. On Solana Devnet, against the deployed program.**

```bash
npm run devnet:try
```

The first run creates a throwaway wallet in `.keys/` (git-ignored) and prints its address. Fund it with Devnet SOL at https://faucet.solana.com, then run the command again. If you already have a funded Devnet wallet, set `SOLMANDATE_TRY_KEYPAIR` to its keypair JSON file instead. It creates a vault you own, sends one allowed payment, then sends an over-limit payment and a repeated invoice that the program must reject. Every step prints a Solscan link.

**4. As an MCP server.** Add this to the MCP config of Claude Desktop, Cursor or another MCP client, using the full path to your clone:

```json
{
  "mcpServers": {
    "solmandate": {
      "command": "node",
      "args": ["/full/path/to/solmandate/mcp/server.mjs"]
    }
  }
}
```

On Windows, write the path with forward slashes, e.g. `C:/code/solmandate/mcp/server.mjs`. Ask your agent to "list SolMandate errors" to confirm it is connected. The tools derive addresses and check quotes; they do not sign or send payments. Without API keys, the risk and quote checks answer "blocked" by design. To try them with test tokens only, add `"env": { "SOLMANDATE_RISK_SOURCES": "none" }` next to `args`.

**Tell us how it went:** [open a feedback issue](https://github.com/coby245/solmandate/issues/new/choose). Getting stuck is useful feedback too.

---

## Key Capabilities

1. **On-Chain SBPF `PolicyVault` PDA (`424` bytes, Anchor-compatible 8-byte discriminators + IDL)**:
   - `per_tx_cap`: Hard ceiling per transaction (`#6003 PerTxCapExceeded`).
   - `daily_cap`: Rolling UTC day allowance (`unix_timestamp / 86400`) with automatic midnight UTC rollover (`#6008 DailyCapExceeded`).
   - `require_approval_above`: Autonomous threshold — agent signs alone up to threshold (e.g. `≤ 3.00 USDC`), while larger payments require atomic **Human Owner Ed25519 co-signature** (`#6004 HumanApprovalRequired`).
   - `merchant_allowlist` + **Strict SPL Token Account Owner Verification**: Blocks prompt-injected drain addresses (`#6005 MerchantNotAllowed`) AND blocks allowlisted-pubkey + spoofed-stranger-ATA substitution attacks (`#6010 InvalidTokenAccount`).
   - `paused`: Emergency owner kill-switch (`#6001 VaultPaused`).
2. **Solana-Native `O(1)` Anti-Replay via `InvoiceReceipt` PDA (`176` bytes)**:
   - Derives `["receipt", vault_pda, sha256(invoice_id)]` for every x402 invoice. Any duplicate or retried settlement fails deterministically at the Solana runtime (`#6009 InvoiceAlreadyPaid`) — zero off-chain database required.
3. **Domain-Separated x402 Quote Commitment (`solmandate-quote-v1`)**:
   - Binds `(program_id, vault_pda, invoice_id, merchant, token_mint, amount, expiry_slot)` via SHA-256 so a malicious HTTP 402 server cannot bait-and-switch the price or replay quotes across vaults (`#6007 QuoteCommitmentMismatch`, `#6006 QuoteExpired`).
4. **Facilitator Gas Sponsorship + Atomic Refunds**:
   - Separates `payer` (SOL gas/rent sponsor) from `agent_signer`, and supports one-time merchant refunds via `refund_invoice` (`#6012 InvoiceAlreadyRefunded` prevents double-refunds).
5. **Birdeye + Solscan Pre-Sign Risk Guard (Birdeye live, Solscan in progress) & MCP Server**:
   - `src/risk-guard.mjs` checks Birdeye price and liquidity, reads the mint account from Solana RPC (decimals, freeze authority, permanent delegate), and checks Solscan token metadata. The mint check and the Birdeye check (`token_overview`, free plan) have run against live Mainnet data. The Solscan check has not been exercised against the real API yet. Birdeye and Solscan need `BIRDEYE_API_KEY` / `SOLSCAN_API_KEY`. The guard fails closed: a missing key, API error, timeout, or incomplete response blocks the payment. The operator can require fewer sources with `SOLMANDATE_RISK_SOURCES` (`birdeye`, `mint`, `solscan`, or `none`, e.g. for Devnet test tokens these APIs may not know); MCP callers cannot. This is a client-side check, not enforced by the on-chain program. The Devnet transactions below did not use this guard.
   - `src/x402-v2.mjs` reads standard x402 V2 quotes. `node scripts/birdeye-live-check.mjs` requests a real quote from Birdeye's pay-per-request API and checks it against a sample policy. It is read-only: it signs and pays nothing. SolMandate cannot settle a standard x402 V2 payment from the vault yet.
   - `mcp/server.mjs` exposes JSON-RPC 2.0 MCP tools (`solmandate_derive_pdas`, `solmandate_check_risk`, `solmandate_verify_x402_quote`, `solmandate_list_errors`) for Claude, Codex, Cursor, and Solana AI agents.

---

## Project Layout

```text
solmandate/
├── programs/solmandate/      # Rust SBPF Solana program (compiles to ~119 KB solmandate.so)
├── idl/solmandate.json       # Anchor v0.30+ compatible IDL (instructions, accounts, errors 6000..6015)
├── src/
│   ├── sdk.mjs               # PDA derivations, QuoteCommitment SHA-256, instruction builders & decoders
│   ├── risk-guard.mjs        # Birdeye MCP / Data API + Solscan v2 pre-sign risk firewall
│   ├── x402-firewall.mjs     # HTTP 402 Solana SPL challenge generator & pre-flight verifier
│   ├── x402-v2.mjs           # Standard x402 V2 quote reader (read-only)
│   └── local-svm.mjs         # JavaScript model of the program rules for tests/demo (does not execute solmandate.so) + ELF check
├── mcp/server.mjs            # Model Context Protocol (MCP) JSON-RPC 2.0 server
├── public/
│   ├── index.html            # Interactive policy simulator + Devnet evidence links
│   └── pitch-deck.html       # 6-slide Winter Challenge Pitch Deck
├── scripts/
│   ├── build-sbf.ps1         # Windows-native Anza platform-tools v1.59 sbpfv3-solana-solana builder
│   ├── deploy-devnet.mjs     # Pure Node.js Upgradeable BPF Loader deployer (no WSL/solana-cli needed)
│   ├── devnet-try.mjs        # Tester script: your own vault on Devnet, no project keys needed
│   ├── run-devnet-e2e.mjs    # Live Solana Devnet E2E proof & Solscan evidence generator
│   └── serve-demo.mjs        # Local Judge Cockpit server (http://localhost:4402)
└── test/solmandate.test.mjs  # End-to-end automated verification suite
```

---

## Rebuild the Program (optional)

`target/deploy/solmandate.so` is the same binary that was deployed to Devnet (SHA-256 below), so tests and the demo run without a Rust toolchain. To rebuild it on Windows, install Anza platform-tools v1.59, set `SOLMANDATE_TOOLCHAIN` to the folder that contains `platform-tools`, and run:

```powershell
npm run build:sbf
```

### Live Solana Devnet Proof (`solana-core 4.5.0` · SBPFv3)

- **Program ID (`sbpfv3-solana-solana`, `119,240` B, SHA-256 `675b2c1a...4817c3`)**: [`8TpnoV661mP4M9FqebvmoWh1anNsuH9t8uhUdaL4F3Dn`](https://solscan.io/account/8TpnoV661mP4M9FqebvmoWh1anNsuH9t8uhUdaL4F3Dn?cluster=devnet)
- **Deploy Tx**: [`4G4gKtTrfJQy7bwpTaP1BwgeVKfVpdq94NytURqgX2aGQjTKQKhadsNRA9zJX7aXeeY5ajzwwPqw7S2EDgDffXKm`](https://solscan.io/tx/4G4gKtTrfJQy7bwpTaP1BwgeVKfVpdq94NytURqgX2aGQjTKQKhadsNRA9zJX7aXeeY5ajzwwPqw7S2EDgDffXKm?cluster=devnet)
- **Live `PolicyVault` PDA**: [`GPY99bXTfSnS7cPbge8ZSvHdEK5cjGYLRu54Jte4t8Fu`](https://solscan.io/account/GPY99bXTfSnS7cPbge8ZSvHdEK5cjGYLRu54Jte4t8Fu?cluster=devnet)
- **Live `InvoiceReceipt` PDA (`O(1)` Anti-Replay)**: [`5yHAMCqUbR167cypfR4t2eqcq43xmMzLLm7JXiHZp4R6`](https://solscan.io/account/5yHAMCqUbR167cypfR4t2eqcq43xmMzLLm7JXiHZp4R6?cluster=devnet)
- **Verified Devnet Transactions (`docs/devnet-evidence.json`)** — "USDC" is our own 6-decimal Devnet test token, not Circle USDC:
  1. `initialize_vault`: [`32ADmKJtwmW4HAkLSsHPuYUmNYuZgE2JCjsvmqdUnmKarSJHPELnz7xqf8UzrhixBwGPYXMZ5tX5J6M3N6aHN1c`](https://solscan.io/tx/32ADmKJtwmW4HAkLSsHPuYUmNYuZgE2JCjsvmqdUnmKarSJHPELnz7xqf8UzrhixBwGPYXMZ5tX5J6M3N6aHN1c?cluster=devnet)
  2. `execute_guarded_pay` (`1.50 USDC` autonomous x402 call): [`4nMqCMPsUKmpgcRc4kQw9H7dK2P9dbqkTF421T8wdMQkFDcHxJA9gm78aq9Nez4N1u1Y76HneGd5AWeKB7uQTnvy`](https://solscan.io/tx/4nMqCMPsUKmpgcRc4kQw9H7dK2P9dbqkTF421T8wdMQkFDcHxJA9gm78aq9Nez4N1u1Y76HneGd5AWeKB7uQTnvy?cluster=devnet)
  3. `execute_guarded_pay` (`4.00 USDC` with Human Owner Ed25519 co-signature): [`3s2GPNJRffw5RYC6xFbFg8ccKzU6iaH16QCjTxkumfcqKYrHqnewFhQh3LoL44WnjMn5ii9B6fRPHxy1jPNXV6GE`](https://solscan.io/tx/3s2GPNJRffw5RYC6xFbFg8ccKzU6iaH16QCjTxkumfcqKYrHqnewFhQh3LoL44WnjMn5ii9B6fRPHxy1jPNXV6GE?cluster=devnet)
  4. `refund_invoice` (`1.50 USDC` atomic merchant refund -> final Vault balance `46.00 USDC`): [`3JudZE1TF4q2CCL1V4p7EncHzzJ6hGnNuMx23HV7TFPAnX3zwCyAQWuifXycXUV4uZULMYwFgZrwo3fiVcKEeaHo`](https://solscan.io/tx/3JudZE1TF4q2CCL1V4p7EncHzzJ6hGnNuMx23HV7TFPAnX3zwCyAQWuifXycXUV4uZULMYwFgZrwo3fiVcKEeaHo?cluster=devnet)
  5. **5/5 attacks rejected by the deployed program via Devnet RPC `simulateTransaction`** (not submitted as transactions): `#6009 InvoiceAlreadyPaid`, `#6003 PerTxCapExceeded`, `#6005 MerchantNotAllowed`, `#6007 QuoteCommitmentMismatch`, `#6004 HumanApprovalRequired`.

---

## License

MIT
