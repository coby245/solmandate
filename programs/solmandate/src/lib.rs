//! SolMandate — Solana PDA Mandate Firewall & x402 Anti-Replay Vault for AI Agents.
//!
//! Uses Anchor-compatible 8-byte SHA-256 instruction & account discriminators while keeping
//! a compact (<50 KB), zero-heap-reallocation SBPF binary for minimal rent and auditability.

use solana_program::{
    account_info::{next_account_info, AccountInfo},
    clock::Clock,
    entrypoint,
    entrypoint::ProgramResult,
    hash::hashv,
    instruction::{AccountMeta, Instruction},
    msg,
    program::{invoke, invoke_signed},
    program_error::ProgramError,
    pubkey::Pubkey,
    rent::Rent,
    system_instruction,
    system_program,
    sysvar::Sysvar,
};

solana_program::declare_id!("8TpnoV661mP4M9FqebvmoWh1anNsuH9t8uhUdaL4F3Dn");

pub const MAX_MERCHANTS: usize = 8;
pub const POLICY_VAULT_LEN: usize = 424;
pub const INVOICE_RECEIPT_LEN: usize = 176;

/// SPL Token v1 & Token-2022 Program IDs
pub const SPL_TOKEN_ID: Pubkey =
    solana_program::pubkey!("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
pub const SPL_TOKEN_2022_ID: Pubkey =
    solana_program::pubkey!("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");

/// Custom Anchor-range error codes (6000+)
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MandateError {
    UnauthorizedAgent = 6000,
    VaultPaused = 6001,
    InvalidAmount = 6002,
    PerTxCapExceeded = 6003,
    HumanApprovalRequired = 6004,
    MerchantNotAllowed = 6005,
    QuoteExpired = 6006,
    QuoteCommitmentMismatch = 6007,
    DailyCapExceeded = 6008,
    InvoiceAlreadyPaid = 6009,
    InvalidTokenAccount = 6010,
    UnauthorizedOwner = 6011,
    InvoiceAlreadyRefunded = 6012,
    InvalidPolicyConfig = 6013,
    InvalidPda = 6014,
    InvalidDiscriminator = 6015,
}

impl From<MandateError> for ProgramError {
    fn from(e: MandateError) -> Self {
        ProgramError::Custom(e as u32)
    }
}

#[cfg(not(feature = "no-entrypoint"))]
entrypoint!(process_instruction);

#[cfg(target_os = "solana")]
fn read_clock() -> Result<Clock, ProgramError> {
    Clock::get()
}

#[cfg(not(target_os = "solana"))]
fn read_clock() -> Result<Clock, ProgramError> {
    Ok(Clock {
        slot: 500,
        epoch_start_timestamp: 0,
        epoch: 0,
        leader_schedule_epoch: 0,
        unix_timestamp: 0,
    })
}

fn anchor_ix_disc(name: &str) -> [u8; 8] {
    let h = hashv(&[b"global:", name.as_bytes()]);
    let mut out = [0u8; 8];
    out.copy_from_slice(&h.to_bytes()[..8]);
    out
}

fn anchor_acc_disc(name: &str) -> [u8; 8] {
    let h = hashv(&[b"account:", name.as_bytes()]);
    let mut out = [0u8; 8];
    out.copy_from_slice(&h.to_bytes()[..8]);
    out
}

fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, ProgramError> {
    let slice = buf
        .get(offset..offset + 8)
        .ok_or(ProgramError::InvalidInstructionData)?;
    Ok(u64::from_le_bytes(slice.try_into().unwrap()))
}

fn read_i64_le(buf: &[u8], offset: usize) -> Result<i64, ProgramError> {
    let slice = buf
        .get(offset..offset + 8)
        .ok_or(ProgramError::InvalidInstructionData)?;
    Ok(i64::from_le_bytes(slice.try_into().unwrap()))
}

fn read_bytes32(buf: &[u8], offset: usize) -> Result<[u8; 32], ProgramError> {
    let slice = buf
        .get(offset..offset + 32)
        .ok_or(ProgramError::InvalidInstructionData)?;
    Ok(slice.try_into().unwrap())
}

/// PolicyVault fixed 424-byte layout:
/// [0..8]     discriminator ("account:PolicyVault")
/// [8]        bump
/// [9]        paused (0 or 1)
/// [10]       merchant_count (0..=8)
/// [11..16]   reserved
/// [16..48]   owner Pubkey
/// [48..80]   agent_signer Pubkey
/// [80..112]  token_mint Pubkey
/// [112..120] per_tx_cap u64
/// [120..128] daily_cap u64
/// [128..136] require_approval_above u64
/// [136..144] spent_today u64
/// [144..152] day_index i64
/// [152..160] total_spent u64
/// [160..168] tx_count u64
/// [168..424] merchants [[u8; 32]; 8]

/// InvoiceReceipt fixed 176-byte layout:
/// [0..8]     discriminator ("account:InvoiceReceipt")
/// [8]        bump
/// [9]        refunded (0 or 1)
/// [10..16]   reserved
/// [16..48]   vault Pubkey
/// [48..80]   merchant Pubkey
/// [80..112]  invoice_id [u8; 32]
/// [112..144] quote_commitment [u8; 32]
/// [144..152] amount u64
/// [152..160] paid_at_slot u64
/// [160..168] paid_at_ts i64
/// [168..176] refunded_at_ts i64

pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    if instruction_data.len() < 8 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut disc = [0u8; 8];
    disc.copy_from_slice(&instruction_data[..8]);
    let payload = &instruction_data[8..];

    if disc == anchor_ix_disc("initialize_vault") {
        process_initialize_vault(program_id, accounts, payload)
    } else if disc == anchor_ix_disc("update_policy") {
        process_update_policy(program_id, accounts, payload)
    } else if disc == anchor_ix_disc("execute_guarded_pay") {
        process_execute_guarded_pay(program_id, accounts, payload)
    } else if disc == anchor_ix_disc("refund_invoice") {
        process_refund_invoice(program_id, accounts, payload)
    } else {
        Err(MandateError::InvalidDiscriminator.into())
    }
}

fn parse_policy_args(
    payload: &[u8],
    has_paused: bool,
) -> Result<(u64, u64, u64, bool, Vec<[u8; 32]>), ProgramError> {
    let per_tx_cap = read_u64_le(payload, 0)?;
    let daily_cap = read_u64_le(payload, 8)?;
    let require_approval_above = read_u64_le(payload, 16)?;
    let mut cursor = 24;
    let paused = if has_paused {
        let b = *payload
            .get(cursor)
            .ok_or(ProgramError::InvalidInstructionData)?;
        cursor += 1;
        b != 0
    } else {
        false
    };
    let vec_len_bytes = payload
        .get(cursor..cursor + 4)
        .ok_or(ProgramError::InvalidInstructionData)?;
    let count = u32::from_le_bytes(vec_len_bytes.try_into().unwrap()) as usize;
    cursor += 4;
    if count > MAX_MERCHANTS || per_tx_cap == 0 || daily_cap < per_tx_cap {
        return Err(MandateError::InvalidPolicyConfig.into());
    }
    if payload.len() != cursor + count * 32 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut merchants = Vec::with_capacity(count);
    for i in 0..count {
        merchants.push(read_bytes32(payload, cursor + i * 32)?);
    }
    Ok((
        per_tx_cap,
        daily_cap,
        require_approval_above,
        paused,
        merchants,
    ))
}

fn process_initialize_vault<'a>(
    program_id: &Pubkey,
    accounts: &[AccountInfo<'a>],
    payload: &[u8],
) -> ProgramResult {
    let iter = &mut accounts.iter();
    let owner = next_account_info(iter)?;
    let vault_pda = next_account_info(iter)?;
    let agent_signer = next_account_info(iter)?;
    let token_mint = next_account_info(iter)?;
    let sys_prog = next_account_info(iter)?;

    if !owner.is_signer || !owner.is_writable {
        return Err(MandateError::UnauthorizedOwner.into());
    }
    if *sys_prog.key != system_program::id() {
        return Err(ProgramError::IncorrectProgramId);
    }

    let (per_tx_cap, daily_cap, require_approval_above, _, merchants) =
        parse_policy_args(payload, false)?;

    let (expected_pda, bump) = Pubkey::find_program_address(
        &[
            b"vault",
            owner.key.as_ref(),
            agent_signer.key.as_ref(),
            token_mint.key.as_ref(),
        ],
        program_id,
    );
    if expected_pda != *vault_pda.key {
        return Err(MandateError::InvalidPda.into());
    }
    if !vault_pda.data_is_empty() {
        return Err(ProgramError::AccountAlreadyInitialized);
    }

    let rent = Rent::get()?;
    let lamports = rent.minimum_balance(POLICY_VAULT_LEN);
    let seeds: &[&[u8]] = &[
        b"vault",
        owner.key.as_ref(),
        agent_signer.key.as_ref(),
        token_mint.key.as_ref(),
        &[bump],
    ];

    invoke_signed(
        &system_instruction::create_account(
            owner.key,
            vault_pda.key,
            lamports,
            POLICY_VAULT_LEN as u64,
            program_id,
        ),
        &[owner.clone(), vault_pda.clone(), sys_prog.clone()],
        &[seeds],
    )?;

    let clock = read_clock()?;
    let day_index = clock.unix_timestamp.div_euclid(86_400);

    let mut data = vault_pda.try_borrow_mut_data()?;
    data[0..8].copy_from_slice(&anchor_acc_disc("PolicyVault"));
    data[8] = bump;
    data[9] = 0; // paused = false
    data[10] = merchants.len() as u8;
    data[11..16].fill(0);
    data[16..48].copy_from_slice(owner.key.as_ref());
    data[48..80].copy_from_slice(agent_signer.key.as_ref());
    data[80..112].copy_from_slice(token_mint.key.as_ref());
    data[112..120].copy_from_slice(&per_tx_cap.to_le_bytes());
    data[120..128].copy_from_slice(&daily_cap.to_le_bytes());
    data[128..136].copy_from_slice(&require_approval_above.to_le_bytes());
    data[136..144].copy_from_slice(&0u64.to_le_bytes());
    data[144..152].copy_from_slice(&day_index.to_le_bytes());
    data[152..160].copy_from_slice(&0u64.to_le_bytes());
    data[160..168].copy_from_slice(&0u64.to_le_bytes());
    data[168..424].fill(0);
    for (i, m) in merchants.iter().enumerate() {
        let off = 168 + i * 32;
        data[off..off + 32].copy_from_slice(m);
    }

    msg!("SolMandate: initialized PolicyVault");
    Ok(())
}

fn process_update_policy<'a>(
    program_id: &Pubkey,
    accounts: &[AccountInfo<'a>],
    payload: &[u8],
) -> ProgramResult {
    let iter = &mut accounts.iter();
    let owner = next_account_info(iter)?;
    let vault_pda = next_account_info(iter)?;

    if !owner.is_signer {
        return Err(MandateError::UnauthorizedOwner.into());
    }
    if vault_pda.owner != program_id {
        return Err(ProgramError::IllegalOwner);
    }

    let (per_tx_cap, daily_cap, require_approval_above, paused, merchants) =
        parse_policy_args(payload, true)?;

    let mut data = vault_pda.try_borrow_mut_data()?;
    if data.len() != POLICY_VAULT_LEN || data[0..8] != anchor_acc_disc("PolicyVault") {
        return Err(MandateError::InvalidDiscriminator.into());
    }
    if &data[16..48] != owner.key.as_ref() {
        return Err(MandateError::UnauthorizedOwner.into());
    }

    data[9] = u8::from(paused);
    data[10] = merchants.len() as u8;
    data[112..120].copy_from_slice(&per_tx_cap.to_le_bytes());
    data[120..128].copy_from_slice(&daily_cap.to_le_bytes());
    data[128..136].copy_from_slice(&require_approval_above.to_le_bytes());
    data[168..424].fill(0);
    for (i, m) in merchants.iter().enumerate() {
        let off = 168 + i * 32;
        data[off..off + 32].copy_from_slice(m);
    }

    msg!("SolMandate: updated PolicyVault");
    Ok(())
}

fn verify_spl_token_account(
    token_acc: &AccountInfo,
    token_prog_key: &Pubkey,
    expected_mint: &[u8; 32],
    expected_owner: &Pubkey,
) -> ProgramResult {
    if token_acc.owner != token_prog_key {
        return Err(MandateError::InvalidTokenAccount.into());
    }
    let acc_data = token_acc.try_borrow_data()?;
    // SPL Token Account layout: [0..32] mint, [32..64] owner, [64..72] amount, ..., [108] state
    if acc_data.len() < 165 {
        return Err(MandateError::InvalidTokenAccount.into());
    }
    if &acc_data[0..32] != expected_mint {
        return Err(MandateError::InvalidTokenAccount.into());
    }
    if &acc_data[32..64] != expected_owner.as_ref() {
        return Err(MandateError::InvalidTokenAccount.into());
    }
    if acc_data[108] != 1 {
        // AccountState::Initialized == 1 (rejects frozen or uninitialized)
        return Err(MandateError::InvalidTokenAccount.into());
    }
    Ok(())
}

fn build_transfer_checked_ix(
    token_program: &Pubkey,
    source: &Pubkey,
    mint: &Pubkey,
    destination: &Pubkey,
    authority: &Pubkey,
    amount: u64,
    decimals: u8,
) -> Instruction {
    // SPL Token instruction tag 12 = TransferChecked { amount: u64, decimals: u8 }
    let mut data = Vec::with_capacity(10);
    data.push(12u8);
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    Instruction {
        program_id: *token_program,
        accounts: vec![
            AccountMeta::new(*source, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new(*destination, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data,
    }
}

fn process_execute_guarded_pay<'a>(
    program_id: &Pubkey,
    accounts: &[AccountInfo<'a>],
    payload: &[u8],
) -> ProgramResult {
    // Payload: invoice_id (32) + amount (8) + decimals (1) + expiry_slot (8) + quote_commitment (32) = 81 bytes
    if payload.len() != 81 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let invoice_id = read_bytes32(payload, 0)?;
    let amount = read_u64_le(payload, 32)?;
    let decimals = payload[40];
    let expiry_slot = read_u64_le(payload, 41)?;
    let quote_commitment = read_bytes32(payload, 49)?;

    let iter = &mut accounts.iter();
    let payer = next_account_info(iter)?;
    let agent_signer = next_account_info(iter)?;
    let vault_pda = next_account_info(iter)?;
    let vault_token_acc = next_account_info(iter)?;
    let merchant_token_acc = next_account_info(iter)?;
    let merchant = next_account_info(iter)?;
    let token_mint = next_account_info(iter)?;
    let receipt_pda = next_account_info(iter)?;
    let token_program = next_account_info(iter)?;
    let sys_prog = next_account_info(iter)?;
    let maybe_human_cosigner = iter.next();

    if !payer.is_signer || !payer.is_writable {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if *token_program.key != SPL_TOKEN_ID && *token_program.key != SPL_TOKEN_2022_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    if *sys_prog.key != system_program::id() {
        return Err(ProgramError::IncorrectProgramId);
    }
    if vault_pda.owner != program_id {
        return Err(ProgramError::IllegalOwner);
    }

    let (
        bump,
        owner_bytes,
        agent_bytes,
        mint_bytes,
        new_spent,
        current_day,
        new_total,
        new_tx_count,
    ) = {
        let vdata = vault_pda.try_borrow_data()?;
        if vdata.len() != POLICY_VAULT_LEN || vdata[0..8] != anchor_acc_disc("PolicyVault") {
            return Err(MandateError::InvalidDiscriminator.into());
        }
        let bump = vdata[8];
        let paused = vdata[9] != 0;
        let merchant_count = (vdata[10] as usize).min(MAX_MERCHANTS);
        let owner_bytes = read_bytes32(&vdata, 16)?;
        let agent_bytes = read_bytes32(&vdata, 48)?;
        let mint_bytes = read_bytes32(&vdata, 80)?;
        let per_tx_cap = read_u64_le(&vdata, 112)?;
        let daily_cap = read_u64_le(&vdata, 120)?;
        let require_approval_above = read_u64_le(&vdata, 128)?;
        let spent_today = read_u64_le(&vdata, 136)?;
        let day_index = read_i64_le(&vdata, 144)?;
        let total_spent = read_u64_le(&vdata, 152)?;
        let tx_count = read_u64_le(&vdata, 160)?;

        let expected_vault = Pubkey::create_program_address(
            &[b"vault", &owner_bytes, &agent_bytes, &mint_bytes, &[bump]],
            program_id,
        )
        .map_err(|_| MandateError::InvalidPda)?;
        if expected_vault != *vault_pda.key {
            return Err(MandateError::InvalidPda.into());
        }

        if !agent_signer.is_signer || agent_signer.key.as_ref() != agent_bytes {
            return Err(MandateError::UnauthorizedAgent.into());
        }
        if paused {
            return Err(MandateError::VaultPaused.into());
        }
        if amount == 0 {
            return Err(MandateError::InvalidAmount.into());
        }
        if amount > per_tx_cap {
            return Err(MandateError::PerTxCapExceeded.into());
        }
        if amount > require_approval_above {
            let approved = match maybe_human_cosigner {
                Some(h) => h.is_signer && h.key.as_ref() == owner_bytes,
                None => false,
            };
            if !approved {
                return Err(MandateError::HumanApprovalRequired.into());
            }
        }
        if token_mint.key.as_ref() != mint_bytes {
            return Err(MandateError::InvalidTokenAccount.into());
        }

        let mut allowed = false;
        for i in 0..merchant_count {
            let off = 168 + i * 32;
            if &vdata[off..off + 32] == merchant.key.as_ref() {
                allowed = true;
                break;
            }
        }
        if !allowed {
            return Err(MandateError::MerchantNotAllowed.into());
        }

        let clock = read_clock()?;
        if clock.slot > expiry_slot {
            return Err(MandateError::QuoteExpired.into());
        }

        // Domain-separated quote commitment:
        // sha256("solmandate-quote-v1" || program_id || vault_pda || invoice_id || merchant || mint || amount_le || expiry_slot_le)
        let expected_quote = hashv(&[
            b"solmandate-quote-v1",
            program_id.as_ref(),
            vault_pda.key.as_ref(),
            &invoice_id,
            merchant.key.as_ref(),
            &mint_bytes,
            &amount.to_le_bytes(),
            &expiry_slot.to_le_bytes(),
        ]);
        if expected_quote.to_bytes() != quote_commitment {
            return Err(MandateError::QuoteCommitmentMismatch.into());
        }

        let current_day = clock.unix_timestamp.div_euclid(86_400);
        let base_spent = if current_day > day_index {
            0
        } else {
            spent_today
        };
        let new_spent = base_spent
            .checked_add(amount)
            .ok_or(MandateError::DailyCapExceeded)?;
        if new_spent > daily_cap {
            return Err(MandateError::DailyCapExceeded.into());
        }

        let new_total = total_spent.saturating_add(amount);
        let new_tx_count = tx_count.saturating_add(1);
        (
            bump,
            owner_bytes,
            agent_bytes,
            mint_bytes,
            new_spent,
            current_day.max(day_index),
            new_total,
            new_tx_count,
        )
    };

    // Strict token account binding against spoofing
    verify_spl_token_account(vault_token_acc, token_program.key, &mint_bytes, vault_pda.key)?;
    verify_spl_token_account(merchant_token_acc, token_program.key, &mint_bytes, merchant.key)?;

    // Deterministic InvoiceReceipt PDA anti-replay
    let (expected_receipt, receipt_bump) = Pubkey::find_program_address(
        &[b"receipt", vault_pda.key.as_ref(), &invoice_id],
        program_id,
    );
    if expected_receipt != *receipt_pda.key {
        return Err(MandateError::InvalidPda.into());
    }
    if receipt_pda.lamports() > 0 || !receipt_pda.data_is_empty() {
        return Err(MandateError::InvoiceAlreadyPaid.into());
    }

    let rent = Rent::get()?;
    let receipt_lamports = rent.minimum_balance(INVOICE_RECEIPT_LEN);
    let receipt_seeds: &[&[u8]] = &[
        b"receipt",
        vault_pda.key.as_ref(),
        &invoice_id,
        &[receipt_bump],
    ];
    invoke_signed(
        &system_instruction::create_account(
            payer.key,
            receipt_pda.key,
            receipt_lamports,
            INVOICE_RECEIPT_LEN as u64,
            program_id,
        ),
        &[payer.clone(), receipt_pda.clone(), sys_prog.clone()],
        &[receipt_seeds],
    )?;

    let clock = read_clock()?;
    {
        let mut rdata = receipt_pda.try_borrow_mut_data()?;
        rdata[0..8].copy_from_slice(&anchor_acc_disc("InvoiceReceipt"));
        rdata[8] = receipt_bump;
        rdata[9] = 0; // refunded = false
        rdata[10..16].fill(0);
        rdata[16..48].copy_from_slice(vault_pda.key.as_ref());
        rdata[48..80].copy_from_slice(merchant.key.as_ref());
        rdata[80..112].copy_from_slice(&invoice_id);
        rdata[112..144].copy_from_slice(&quote_commitment);
        rdata[144..152].copy_from_slice(&amount.to_le_bytes());
        rdata[152..160].copy_from_slice(&clock.slot.to_le_bytes());
        rdata[160..168].copy_from_slice(&clock.unix_timestamp.to_le_bytes());
        rdata[168..176].copy_from_slice(&0i64.to_le_bytes());
    }

    // Update vault counters before CPI (Checks-Effects-Interactions)
    {
        let mut vdata = vault_pda.try_borrow_mut_data()?;
        vdata[136..144].copy_from_slice(&new_spent.to_le_bytes());
        vdata[144..152].copy_from_slice(&current_day.to_le_bytes());
        vdata[152..160].copy_from_slice(&new_total.to_le_bytes());
        vdata[160..168].copy_from_slice(&new_tx_count.to_le_bytes());
    }

    let vault_seeds: &[&[u8]] = &[b"vault", &owner_bytes, &agent_bytes, &mint_bytes, &[bump]];
    let ix = build_transfer_checked_ix(
        token_program.key,
        vault_token_acc.key,
        token_mint.key,
        merchant_token_acc.key,
        vault_pda.key,
        amount,
        decimals,
    );
    invoke_signed(
        &ix,
        &[
            vault_token_acc.clone(),
            token_mint.clone(),
            merchant_token_acc.clone(),
            vault_pda.clone(),
            token_program.clone(),
        ],
        &[vault_seeds],
    )?;

    msg!("SolMandate: executed guarded payment");
    Ok(())
}

fn process_refund_invoice<'a>(
    program_id: &Pubkey,
    accounts: &[AccountInfo<'a>],
    payload: &[u8],
) -> ProgramResult {
    // Payload: invoice_id (32) + decimals (1) = 33 bytes
    if payload.len() != 33 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let invoice_id = read_bytes32(payload, 0)?;
    let decimals = payload[32];

    let iter = &mut accounts.iter();
    let merchant = next_account_info(iter)?;
    let vault_pda = next_account_info(iter)?;
    let vault_token_acc = next_account_info(iter)?;
    let merchant_token_acc = next_account_info(iter)?;
    let token_mint = next_account_info(iter)?;
    let receipt_pda = next_account_info(iter)?;
    let token_program = next_account_info(iter)?;

    if !merchant.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    if *token_program.key != SPL_TOKEN_ID && *token_program.key != SPL_TOKEN_2022_ID {
        return Err(ProgramError::IncorrectProgramId);
    }
    if vault_pda.owner != program_id || receipt_pda.owner != program_id {
        return Err(ProgramError::IllegalOwner);
    }

    let mint_bytes = {
        let vdata = vault_pda.try_borrow_data()?;
        if vdata.len() != POLICY_VAULT_LEN || vdata[0..8] != anchor_acc_disc("PolicyVault") {
            return Err(MandateError::InvalidDiscriminator.into());
        }
        read_bytes32(&vdata, 80)?
    };
    if token_mint.key.as_ref() != mint_bytes {
        return Err(MandateError::InvalidTokenAccount.into());
    }

    verify_spl_token_account(vault_token_acc, token_program.key, &mint_bytes, vault_pda.key)?;
    verify_spl_token_account(merchant_token_acc, token_program.key, &mint_bytes, merchant.key)?;

    let clock = read_clock()?;
    let amount = {
        let mut rdata = receipt_pda.try_borrow_mut_data()?;
        if rdata.len() != INVOICE_RECEIPT_LEN || rdata[0..8] != anchor_acc_disc("InvoiceReceipt") {
            return Err(MandateError::InvalidDiscriminator.into());
        }
        if &rdata[16..48] != vault_pda.key.as_ref() || &rdata[80..112] != invoice_id.as_ref() {
            return Err(MandateError::InvalidPda.into());
        }
        if &rdata[48..80] != merchant.key.as_ref() {
            return Err(MandateError::UnauthorizedOwner.into());
        }
        if rdata[9] != 0 {
            return Err(MandateError::InvoiceAlreadyRefunded.into());
        }
        let amt = read_u64_le(&rdata, 144)?;
        rdata[9] = 1; // refunded = true before CPI
        rdata[168..176].copy_from_slice(&clock.unix_timestamp.to_le_bytes());
        amt
    };

    let ix = build_transfer_checked_ix(
        token_program.key,
        merchant_token_acc.key,
        token_mint.key,
        vault_token_acc.key,
        merchant.key,
        amount,
        decimals,
    );
    invoke(
        &ix,
        &[
            merchant_token_acc.clone(),
            token_mint.clone(),
            vault_token_acc.clone(),
            merchant.clone(),
            token_program.clone(),
        ],
    )?;

    msg!("SolMandate: refunded invoice");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_vault_bytes(
        owner: &Pubkey,
        agent: &Pubkey,
        mint: &Pubkey,
        bump: u8,
        paused: bool,
        per_tx_cap: u64,
        daily_cap: u64,
        approval_above: u64,
        spent_today: u64,
        merchant: &Pubkey,
    ) -> Vec<u8> {
        let mut data = vec![0u8; POLICY_VAULT_LEN];
        data[0..8].copy_from_slice(&anchor_acc_disc("PolicyVault"));
        data[8] = bump;
        data[9] = u8::from(paused);
        data[10] = 1;
        data[16..48].copy_from_slice(owner.as_ref());
        data[48..80].copy_from_slice(agent.as_ref());
        data[80..112].copy_from_slice(mint.as_ref());
        data[112..120].copy_from_slice(&per_tx_cap.to_le_bytes());
        data[120..128].copy_from_slice(&daily_cap.to_le_bytes());
        data[128..136].copy_from_slice(&approval_above.to_le_bytes());
        data[136..144].copy_from_slice(&spent_today.to_le_bytes());
        data[144..152].copy_from_slice(&0i64.to_le_bytes());
        data[168..200].copy_from_slice(merchant.as_ref());
        data
    }

    fn make_spl_token_bytes(mint: &Pubkey, owner: &Pubkey, amount: u64) -> Vec<u8> {
        let mut data = vec![0u8; 165];
        data[0..32].copy_from_slice(mint.as_ref());
        data[32..64].copy_from_slice(owner.as_ref());
        data[64..72].copy_from_slice(&amount.to_le_bytes());
        data[108] = 1;
        data
    }

    fn build_pay_ix_data(
        program_id: &Pubkey,
        vault_pda: &Pubkey,
        invoice_id: [u8; 32],
        merchant: &Pubkey,
        mint: &Pubkey,
        amount: u64,
        expiry_slot: u64,
        override_quote: Option<[u8; 32]>,
    ) -> Vec<u8> {
        let quote = override_quote.unwrap_or_else(|| {
            hashv(&[
                b"solmandate-quote-v1",
                program_id.as_ref(),
                vault_pda.as_ref(),
                &invoice_id,
                merchant.as_ref(),
                mint.as_ref(),
                &amount.to_le_bytes(),
                &expiry_slot.to_le_bytes(),
            ])
            .to_bytes()
        });
        let mut out = Vec::with_capacity(89);
        out.extend_from_slice(&anchor_ix_disc("execute_guarded_pay"));
        out.extend_from_slice(&invoice_id);
        out.extend_from_slice(&amount.to_le_bytes());
        out.push(6u8);
        out.extend_from_slice(&expiry_slot.to_le_bytes());
        out.extend_from_slice(&quote);
        out
    }

    #[test]
    fn test_discriminators_are_distinct() {
        let a = anchor_ix_disc("initialize_vault");
        let b = anchor_ix_disc("update_policy");
        let c = anchor_ix_disc("execute_guarded_pay");
        let d = anchor_ix_disc("refund_invoice");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, d);
    }

    #[test]
    fn test_parse_policy_args_rejects_bad_caps() {
        let mut bad = Vec::new();
        bad.extend_from_slice(&100u64.to_le_bytes());
        bad.extend_from_slice(&50u64.to_le_bytes());
        bad.extend_from_slice(&80u64.to_le_bytes());
        bad.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            parse_policy_args(&bad, false),
            Err(MandateError::InvalidPolicyConfig.into())
        );
    }

    #[test]
    fn test_process_instruction_enforces_all_mandate_guards() {
        let prog_id = crate::id();
        let owner = Pubkey::new_unique();
        let agent = Pubkey::new_unique();
        let rogue_agent = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let merchant = Pubkey::new_unique();
        let stranger = Pubkey::new_unique();
        let (vault_pda, bump) = Pubkey::find_program_address(
            &[b"vault", owner.as_ref(), agent.as_ref(), mint.as_ref()],
            &prog_id,
        );
        let inv = [7u8; 32];
        let (receipt_pda, _) =
            Pubkey::find_program_address(&[b"receipt", vault_pda.as_ref(), &inv], &prog_id);

        let sys_id = system_program::id();
        let tok_id = SPL_TOKEN_ID;
        let vault_ata_key = Pubkey::new_unique();
        let merch_ata_key = Pubkey::new_unique();
        let spoof_ata_key = Pubkey::new_unique();

        let mut l_payer = 10_000_000u64;
        let mut l_agent = 0u64;
        let mut l_vault = 3_000_000u64;
        let mut l_vata = 2_000_000u64;
        let mut l_mata = 2_000_000u64;
        let mut l_sata = 2_000_000u64;
        let mut l_merch = 0u64;
        let mut l_mint = 0u64;
        let mut l_rcpt = 2_000_000u64; // non-zero lamports simulates already paid receipt!
        let mut l_tok = 0u64;
        let mut l_sys = 0u64;

        let mut d_empty1 = vec![];
        let mut d_empty2 = vec![];
        let mut d_empty3 = vec![];
        let mut d_empty4 = vec![];
        let mut d_empty5 = vec![];
        let mut d_empty6 = vec![];
        let mut d_vault = make_vault_bytes(
            &owner, &agent, &mint, bump, false, 5_000_000, 20_000_000, 3_000_000, 19_000_000, &merchant,
        );
        let mut d_vata = make_spl_token_bytes(&mint, &vault_pda, 50_000_000);
        let mut d_mata = make_spl_token_bytes(&mint, &merchant, 0);
        let mut d_sata = make_spl_token_bytes(&mint, &stranger, 0);
        let mut d_rcpt = vec![1u8; INVOICE_RECEIPT_LEN];

        // 1. Over per_tx_cap (50 USDC > 5 USDC) -> PerTxCapExceeded (6003)
        {
            let accs = vec![
                AccountInfo::new(&owner, true, true, &mut l_payer, &mut d_empty1, &sys_id, false, 0),
                AccountInfo::new(&agent, true, false, &mut l_agent, &mut d_empty2, &sys_id, false, 0),
                AccountInfo::new(&vault_pda, false, true, &mut l_vault, &mut d_vault, &prog_id, false, 0),
                AccountInfo::new(&vault_ata_key, false, true, &mut l_vata, &mut d_vata, &tok_id, false, 0),
                AccountInfo::new(&merch_ata_key, false, true, &mut l_mata, &mut d_mata, &tok_id, false, 0),
                AccountInfo::new(&merchant, false, false, &mut l_merch, &mut d_empty3, &sys_id, false, 0),
                AccountInfo::new(&mint, false, false, &mut l_mint, &mut d_empty4, &tok_id, false, 0),
                AccountInfo::new(&receipt_pda, false, true, &mut l_rcpt, &mut d_rcpt, &prog_id, false, 0),
                AccountInfo::new(&tok_id, false, false, &mut l_tok, &mut d_empty5, &sys_id, true, 0),
                AccountInfo::new(&sys_id, false, false, &mut l_sys, &mut d_empty6, &sys_id, true, 0),
            ];
            let ix = build_pay_ix_data(&prog_id, &vault_pda, inv, &merchant, &mint, 50_000_000, 1000, None);
            assert_eq!(
                process_instruction(&prog_id, &accs, &ix),
                Err(MandateError::PerTxCapExceeded.into())
            );
        }

        // 2. Rogue agent signer -> UnauthorizedAgent (6000)
        {
            let accs = vec![
                AccountInfo::new(&owner, true, true, &mut l_payer, &mut d_empty1, &sys_id, false, 0),
                AccountInfo::new(&rogue_agent, true, false, &mut l_agent, &mut d_empty2, &sys_id, false, 0),
                AccountInfo::new(&vault_pda, false, true, &mut l_vault, &mut d_vault, &prog_id, false, 0),
                AccountInfo::new(&vault_ata_key, false, true, &mut l_vata, &mut d_vata, &tok_id, false, 0),
                AccountInfo::new(&merch_ata_key, false, true, &mut l_mata, &mut d_mata, &tok_id, false, 0),
                AccountInfo::new(&merchant, false, false, &mut l_merch, &mut d_empty3, &sys_id, false, 0),
                AccountInfo::new(&mint, false, false, &mut l_mint, &mut d_empty4, &tok_id, false, 0),
                AccountInfo::new(&receipt_pda, false, true, &mut l_rcpt, &mut d_rcpt, &prog_id, false, 0),
                AccountInfo::new(&tok_id, false, false, &mut l_tok, &mut d_empty5, &sys_id, true, 0),
                AccountInfo::new(&sys_id, false, false, &mut l_sys, &mut d_empty6, &sys_id, true, 0),
            ];
            let ix = build_pay_ix_data(&prog_id, &vault_pda, inv, &merchant, &mint, 1_000_000, 1000, None);
            assert_eq!(
                process_instruction(&prog_id, &accs, &ix),
                Err(MandateError::UnauthorizedAgent.into())
            );
        }

        // 3. Above autonomous limit (4 USDC > 3 USDC) without owner co-sign -> HumanApprovalRequired (6004)
        {
            let accs = vec![
                AccountInfo::new(&owner, false, true, &mut l_payer, &mut d_empty1, &sys_id, false, 0), // not passed as 11th co-signer
                AccountInfo::new(&agent, true, true, &mut l_agent, &mut d_empty2, &sys_id, false, 0),
                AccountInfo::new(&vault_pda, false, true, &mut l_vault, &mut d_vault, &prog_id, false, 0),
                AccountInfo::new(&vault_ata_key, false, true, &mut l_vata, &mut d_vata, &tok_id, false, 0),
                AccountInfo::new(&merch_ata_key, false, true, &mut l_mata, &mut d_mata, &tok_id, false, 0),
                AccountInfo::new(&merchant, false, false, &mut l_merch, &mut d_empty3, &sys_id, false, 0),
                AccountInfo::new(&mint, false, false, &mut l_mint, &mut d_empty4, &tok_id, false, 0),
                AccountInfo::new(&receipt_pda, false, true, &mut l_rcpt, &mut d_rcpt, &prog_id, false, 0),
                AccountInfo::new(&tok_id, false, false, &mut l_tok, &mut d_empty5, &sys_id, true, 0),
                AccountInfo::new(&sys_id, false, false, &mut l_sys, &mut d_empty6, &sys_id, true, 0),
            ];
            // Wait: payer must be signer, so use agent as payer (account 0) so owner is NOT co-signing!
            let mut l_p2 = 5_000_000u64;
            let mut d_p2 = vec![];
            let accs2 = vec![
                AccountInfo::new(&agent, true, true, &mut l_p2, &mut d_p2, &sys_id, false, 0),
                accs[1].clone(),
                accs[2].clone(),
                accs[3].clone(),
                accs[4].clone(),
                accs[5].clone(),
                accs[6].clone(),
                accs[7].clone(),
                accs[8].clone(),
                accs[9].clone(),
            ];
            let ix = build_pay_ix_data(&prog_id, &vault_pda, inv, &merchant, &mint, 4_000_000, 1000, None);
            assert_eq!(
                process_instruction(&prog_id, &accs2, &ix),
                Err(MandateError::HumanApprovalRequired.into())
            );
        }

        // 4. Stranger merchant -> MerchantNotAllowed (6005)
        {
            let accs = vec![
                AccountInfo::new(&owner, true, true, &mut l_payer, &mut d_empty1, &sys_id, false, 0),
                AccountInfo::new(&agent, true, false, &mut l_agent, &mut d_empty2, &sys_id, false, 0),
                AccountInfo::new(&vault_pda, false, true, &mut l_vault, &mut d_vault, &prog_id, false, 0),
                AccountInfo::new(&vault_ata_key, false, true, &mut l_vata, &mut d_vata, &tok_id, false, 0),
                AccountInfo::new(&spoof_ata_key, false, true, &mut l_sata, &mut d_sata, &tok_id, false, 0),
                AccountInfo::new(&stranger, false, false, &mut l_merch, &mut d_empty3, &sys_id, false, 0),
                AccountInfo::new(&mint, false, false, &mut l_mint, &mut d_empty4, &tok_id, false, 0),
                AccountInfo::new(&receipt_pda, false, true, &mut l_rcpt, &mut d_rcpt, &prog_id, false, 0),
                AccountInfo::new(&tok_id, false, false, &mut l_tok, &mut d_empty5, &sys_id, true, 0),
                AccountInfo::new(&sys_id, false, false, &mut l_sys, &mut d_empty6, &sys_id, true, 0),
            ];
            let ix = build_pay_ix_data(&prog_id, &vault_pda, inv, &stranger, &mint, 1_000_000, 1000, None);
            assert_eq!(
                process_instruction(&prog_id, &accs, &ix),
                Err(MandateError::MerchantNotAllowed.into())
            );
        }

        // 5. Quote tamper -> QuoteCommitmentMismatch (6007)
        {
            let accs = vec![
                AccountInfo::new(&owner, true, true, &mut l_payer, &mut d_empty1, &sys_id, false, 0),
                AccountInfo::new(&agent, true, false, &mut l_agent, &mut d_empty2, &sys_id, false, 0),
                AccountInfo::new(&vault_pda, false, true, &mut l_vault, &mut d_vault, &prog_id, false, 0),
                AccountInfo::new(&vault_ata_key, false, true, &mut l_vata, &mut d_vata, &tok_id, false, 0),
                AccountInfo::new(&merch_ata_key, false, true, &mut l_mata, &mut d_mata, &tok_id, false, 0),
                AccountInfo::new(&merchant, false, false, &mut l_merch, &mut d_empty3, &sys_id, false, 0),
                AccountInfo::new(&mint, false, false, &mut l_mint, &mut d_empty4, &tok_id, false, 0),
                AccountInfo::new(&receipt_pda, false, true, &mut l_rcpt, &mut d_rcpt, &prog_id, false, 0),
                AccountInfo::new(&tok_id, false, false, &mut l_tok, &mut d_empty5, &sys_id, true, 0),
                AccountInfo::new(&sys_id, false, false, &mut l_sys, &mut d_empty6, &sys_id, true, 0),
            ];
            let ix = build_pay_ix_data(&prog_id, &vault_pda, inv, &merchant, &mint, 1_500_000, 1000, Some([99u8; 32]));
            assert_eq!(
                process_instruction(&prog_id, &accs, &ix),
                Err(MandateError::QuoteCommitmentMismatch.into())
            );
        }

        // 6. Daily cap exceeded (spent_today=19M + 2M = 21M > 20M) -> DailyCapExceeded (6008)
        {
            let accs = vec![
                AccountInfo::new(&owner, true, true, &mut l_payer, &mut d_empty1, &sys_id, false, 0),
                AccountInfo::new(&agent, true, false, &mut l_agent, &mut d_empty2, &sys_id, false, 0),
                AccountInfo::new(&vault_pda, false, true, &mut l_vault, &mut d_vault, &prog_id, false, 0),
                AccountInfo::new(&vault_ata_key, false, true, &mut l_vata, &mut d_vata, &tok_id, false, 0),
                AccountInfo::new(&merch_ata_key, false, true, &mut l_mata, &mut d_mata, &tok_id, false, 0),
                AccountInfo::new(&merchant, false, false, &mut l_merch, &mut d_empty3, &sys_id, false, 0),
                AccountInfo::new(&mint, false, false, &mut l_mint, &mut d_empty4, &tok_id, false, 0),
                AccountInfo::new(&receipt_pda, false, true, &mut l_rcpt, &mut d_rcpt, &prog_id, false, 0),
                AccountInfo::new(&tok_id, false, false, &mut l_tok, &mut d_empty5, &sys_id, true, 0),
                AccountInfo::new(&sys_id, false, false, &mut l_sys, &mut d_empty6, &sys_id, true, 0),
            ];
            let ix = build_pay_ix_data(&prog_id, &vault_pda, inv, &merchant, &mint, 2_000_000, 1000, None);
            assert_eq!(
                process_instruction(&prog_id, &accs, &ix),
                Err(MandateError::DailyCapExceeded.into())
            );
        }

        // 7. Allowlisted merchant pubkey paired with spoofed stranger ATA -> InvalidTokenAccount (6010)
        {
            let accs = vec![
                AccountInfo::new(&owner, true, true, &mut l_payer, &mut d_empty1, &sys_id, false, 0),
                AccountInfo::new(&agent, true, false, &mut l_agent, &mut d_empty2, &sys_id, false, 0),
                AccountInfo::new(&vault_pda, false, true, &mut l_vault, &mut d_vault, &prog_id, false, 0),
                AccountInfo::new(&vault_ata_key, false, true, &mut l_vata, &mut d_vata, &tok_id, false, 0),
                AccountInfo::new(&spoof_ata_key, false, true, &mut l_sata, &mut d_sata, &tok_id, false, 0),
                AccountInfo::new(&merchant, false, false, &mut l_merch, &mut d_empty3, &sys_id, false, 0),
                AccountInfo::new(&mint, false, false, &mut l_mint, &mut d_empty4, &tok_id, false, 0),
                AccountInfo::new(&receipt_pda, false, true, &mut l_rcpt, &mut d_rcpt, &prog_id, false, 0),
                AccountInfo::new(&tok_id, false, false, &mut l_tok, &mut d_empty5, &sys_id, true, 0),
                AccountInfo::new(&sys_id, false, false, &mut l_sys, &mut d_empty6, &sys_id, true, 0),
            ];
            let ix = build_pay_ix_data(&prog_id, &vault_pda, inv, &merchant, &mint, 500_000, 1000, None);
            assert_eq!(
                process_instruction(&prog_id, &accs, &ix),
                Err(MandateError::InvalidTokenAccount.into())
            );
        }

        // 8. Replay on already initialized InvoiceReceipt PDA -> InvoiceAlreadyPaid (6009)
        {
            let accs = vec![
                AccountInfo::new(&owner, true, true, &mut l_payer, &mut d_empty1, &sys_id, false, 0),
                AccountInfo::new(&agent, true, false, &mut l_agent, &mut d_empty2, &sys_id, false, 0),
                AccountInfo::new(&vault_pda, false, true, &mut l_vault, &mut d_vault, &prog_id, false, 0),
                AccountInfo::new(&vault_ata_key, false, true, &mut l_vata, &mut d_vata, &tok_id, false, 0),
                AccountInfo::new(&merch_ata_key, false, true, &mut l_mata, &mut d_mata, &tok_id, false, 0),
                AccountInfo::new(&merchant, false, false, &mut l_merch, &mut d_empty3, &sys_id, false, 0),
                AccountInfo::new(&mint, false, false, &mut l_mint, &mut d_empty4, &tok_id, false, 0),
                AccountInfo::new(&receipt_pda, false, true, &mut l_rcpt, &mut d_rcpt, &prog_id, false, 0),
                AccountInfo::new(&tok_id, false, false, &mut l_tok, &mut d_empty5, &sys_id, true, 0),
                AccountInfo::new(&sys_id, false, false, &mut l_sys, &mut d_empty6, &sys_id, true, 0),
            ];
            let ix = build_pay_ix_data(&prog_id, &vault_pda, inv, &merchant, &mint, 500_000, 1000, None);
            assert_eq!(
                process_instruction(&prog_id, &accs, &ix),
                Err(MandateError::InvoiceAlreadyPaid.into())
            );
        }
    }
}
