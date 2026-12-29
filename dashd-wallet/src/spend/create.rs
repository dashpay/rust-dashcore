//! `CreateTransaction`.

use std::collections::BTreeMap;
use std::sync::Arc;

use dash_coinjoin::inouts::{bip69_input_cmp, bip69_output_cmp};
use dash_consensus::primitives::{OutPoint, Transaction, TxIn, TxOut, TxType, compact_size_len};
use dash_consensus::{Amount, CoreSerialize as _, Tx};
use dash_p2p::rng::FastRandom;
use dash_primitives::AssetLock;
use dash_signing::script::TxoutType;
use dash_signing::sign::solver_solutions;
use dash_types::codec::BaseCodec as _;
use dashd_wallet_api::{
    Ancestry, BlockKey, Coin, CoinControl, CoinFilter, CoinType, Created, FeeReason, KeyUse, Pool,
    Recipient, Reserved, Script, SolvingData, WalletChain, WalletError, WalletOps, flags,
};

use super::Settings;
use super::fee::{discard_rate, dust_threshold, fee_at, minimum_fee_rate, output_size, rate_text};
use super::select::{
    Limits, MAX_STANDARD_TX_SIZE, Params, Selected, Utxo, change, change_target, select,
};
use super::sign::sign as sign_inputs;
use super::size::{input_size_of, max_signed_input_size, max_signed_size};

/// `DUMMY_NESTED_P2PKH_INPUT_SIZE`.
// Core: wallet/wallet.h:130
const UNKNOWN_CHANGE_INPUT_SIZE: usize = 113;
/// `MAX_ANTI_FEE_SNIPING_TIP_AGE`.
// Core: wallet/spend.cpp:709
const MAX_TIP_AGE: i64 = 8 * 60 * 60;
/// `CTxIn::MAX_SEQUENCE_NONFINAL`: the lock time counts, BIP68 does not.
const SEQUENCE: u32 = u32::MAX - 1;
/// An `OP_RETURN` and an empty push: what an asset lock burns the credits' value with.
const ASSET_LOCK_SCRIPT: [u8; 2] = [0x6a, 0x00];
/// `CAssetLockPayload::CURRENT_VERSION`.
// Core: evo/assetlocktx.h:36
const ASSET_LOCK_VERSION: u8 = 2;

pub(super) fn failed(text: impl Into<String>) -> WalletError {
    WalletError::Wallet(text.into())
}

/// Core's `STR_INTERNAL_BUG`, without the place.
fn bug(text: &str) -> WalletError {
    failed(format!("Internal bug detected: {text}"))
}

/// `CreateTransaction`: a payment to `recipients`, its change in BIP69 order. The change key it
/// reserved is used up on success and returned on failure.
///
/// With `sign` it is signed for that use, and refused when the lock state does not allow it.
// Core: wallet/spend.cpp:1175-1222
pub fn create_transaction(
    ops: &mut dyn WalletOps,
    settings: &Settings,
    recipients: &[Recipient],
    control: &CoinControl,
    sign: Option<KeyUse>,
) -> Result<Created, WalletError> {
    create(ops, settings, recipients, None, control, sign, 0)
}

/// [`create_transaction`] with the change at `change_pos`, and room for a payload of
/// `payload_size` bytes that the caller adds.
pub(super) fn create(
    ops: &mut dyn WalletOps,
    settings: &Settings,
    recipients: &[Recipient],
    change_pos: Option<u32>,
    control: &CoinControl,
    sign: Option<KeyUse>,
    payload_size: usize,
) -> Result<Created, WalletError> {
    if let Some(use_) = sign {
        ops.require(use_)?;
    }
    if recipients.is_empty() {
        return Err(failed("Transaction must have at least one recipient"));
    }
    if recipients.iter().any(|recipient| recipient.amount < 0) {
        return Err(failed("Transaction amounts must not be negative"));
    }
    let mut attempt = |control: &CoinControl| {
        reserving(ops, control, |ops, change_script| {
            let build = Build {
                ops,
                settings,
                control,
                change_script,
            };
            build.run(recipients, change_pos, sign, payload_size)
        })
    };
    let created = attempt(control)?;
    // Without a fee there is no working estimate.
    if created.fee == 0 || settings.max_aps_fee < 0 || control.avoid_partial_spends {
        return Ok(created);
    }
    // Spending all coins of an address together is better for privacy, when it costs no more.
    let mut grouped = CoinControl {
        avoid_partial_spends: true,
        ..control.clone()
    };
    if let Some(pos) = created.change_pos {
        // The same change address again, so that no BIP44 index is skipped.
        let out = &created.tx.raw().outputs()[pos as usize];
        grouped.change_script = Some(out.script_pubkey().as_bytes().to_vec());
    }
    let Ok(grouped) = attempt(&grouped) else {
        return Ok(created);
    };
    let use_grouped = grouped.fee <= created.fee + settings.max_aps_fee;
    tracing::info!(
        "{} Fee non-grouped = {}, grouped = {}, using {}",
        ops.display_name(),
        created.fee,
        grouped.fee,
        if use_grouped {
            "grouped"
        } else {
            "non-grouped"
        }
    );
    Ok(if use_grouped {
        grouped
    } else {
        created
    })
}

/// Runs `f` with where the change goes, or why there is nowhere: with a key of its own unless
/// `control` names a script.
// Core: wallet/spend.cpp:852-882, :1149
fn reserving(
    ops: &mut dyn WalletOps,
    control: &CoinControl,
    f: impl FnOnce(&dyn WalletOps, Result<&Script, &WalletError>) -> Result<Created, WalletError>,
) -> Result<Created, WalletError> {
    if let Some(script) = &control.change_script {
        return f(ops, Ok(script));
    }
    let reserved = ops.reserve_destination(Pool::Internal);
    let created = f(ops, reserved.as_ref().map(|reserved: &Reserved| &reserved.script));
    match (&created, reserved) {
        (Ok(_), Ok(reserved)) => ops.keep_destination(reserved)?,
        (Err(_), Ok(reserved)) => ops.return_destination(reserved),
        (_, Err(_)) => {}
    }
    created
}

/// Core's vector of recipients, with the asset lock that pays the Platform ones.
// Core: wallet/spend.cpp:786-823
fn asset_lock(
    recipients: &[Recipient],
    change_pos: Option<u32>,
    payload_size: usize,
) -> Result<(Vec<Recipient>, Option<Vec<u8>>), WalletError> {
    if !recipients.iter().any(|recipient| recipient.platform) {
        return Ok((recipients.to_vec(), None));
    }
    if payload_size != 0 {
        return Err(failed(
            "Platform recipients cannot be combined with another special transaction payload",
        ));
    }
    if change_pos.is_some() {
        return Err(failed(
            "Platform recipients cannot be combined with an explicit change position",
        ));
    }
    let (platform, others): (Vec<_>, Vec<_>) =
        recipients.iter().cloned().partition(|recipient| recipient.platform);
    let burn = Recipient {
        script: ASSET_LOCK_SCRIPT.to_vec(),
        amount: total(platform.iter().map(|recipient| recipient.amount)),
        subtract_fee: false,
        platform: false,
    };
    let credits = platform
        .into_iter()
        .map(|recipient| TxOut::from_duffs(recipient.amount, recipient.script.into()))
        .collect();
    let mut payload = Vec::new();
    AssetLock::new(ASSET_LOCK_VERSION, credits).encode(&mut payload);
    Ok((std::iter::once(burn).chain(others).collect(), Some(payload)))
}

/// A sum no wallet has the coins for stays one.
fn total(amounts: impl Iterator<Item = Amount>) -> Amount {
    amounts.fold(0, Amount::saturating_add)
}

/// The bytes a payload adds to a transaction that has none.
fn payload_bytes(size: usize) -> usize {
    match size {
        0 => 0,
        size => compact_size_len(size as u64) + size,
    }
}

/// `CreateTransactionInternal`.
struct Build<'a> {
    ops: &'a dyn WalletOps,
    settings: &'a Settings,
    control: &'a CoinControl,
    change_script: Result<&'a Script, &'a WalletError>,
}

/// What the coins and the change are worth under this transaction's rates.
struct Rates {
    effective: Amount,
    long_term: Amount,
    reason: FeeReason,
}

/// Coins that are spent whatever the target: Core's `PreSelectedInputs`.
#[derive(Default)]
struct Preset {
    coins: Vec<OutPoint>,
    value: Amount,
    /// `total_amount`.
    amount: Amount,
}

/// The transaction's inputs, their value, and the change that is left.
struct Funding {
    coins: Vec<OutPoint>,
    value: Amount,
    change: Amount,
}

impl Build<'_> {
    // Core: wallet/spend.cpp:776-1173
    fn run(
        &self,
        recipients: &[Recipient],
        mut change_pos: Option<u32>,
        sign: Option<KeyUse>,
        payload_size: usize,
    ) -> Result<Created, WalletError> {
        let chain = self.ops.chain();
        let (recipients, payload) = asset_lock(recipients, change_pos, payload_size)?;
        let payload_bytes = payload_bytes(payload.as_ref().map_or(payload_size, Vec::len));
        let sorted = change_pos.is_none();
        let rng = &mut FastRandom::new();

        let recipients_sum = total(recipients.iter().map(|recipient| recipient.amount));
        let rates = self.rates()?;
        let dust_rate = chain.relay_dust_fee();
        let mut outputs = Vec::with_capacity(recipients.len() + 1);
        for recipient in &recipients {
            if recipient.amount < dust_threshold(&recipient.script, dust_rate) {
                return Err(failed("Transaction amount too small"));
            }
            let out = TxOut::from_duffs(recipient.amount, recipient.script.clone().into());
            outputs.push((out, recipient.subtract_fee));
        }

        let funding = self.fund(&recipients, recipients_sum, payload_bytes, &rates, rng)?;

        // The flag says which outputs pay the fee.
        let no_script = Script::new();
        let change_script = self.change_script.unwrap_or(&no_script);
        let change_out = TxOut::from_duffs(funding.change, change_script.clone().into());
        if funding.change > 0 {
            let at = change_pos.map_or(outputs.len(), |pos| pos as usize);
            if at > outputs.len() {
                return Err(failed("Transaction change output index out of range"));
            }
            outputs.insert(at, (change_out.clone(), false));
        } else {
            change_pos = None;
        }
        if sorted {
            // The change goes before an equal output that pays the fee, as does a recipient.
            outputs.sort_by(|(a, a_pays), (b, b_pays)| {
                bip69_output_cmp(a, b).then(a_pays.cmp(b_pays))
            });
            change_pos = outputs.iter().position(|(out, _)| *out == change_out).map(|i| i as u32);
        }

        let lock_time = anti_fee_sniping(chain, self.ops.last_block(), rng);
        let mut inputs: Vec<TxIn> = funding
            .coins
            .iter()
            .map(|outpoint| TxIn::new(*outpoint, Vec::new().into(), SEQUENCE))
            .collect();
        if sorted {
            inputs.sort_by(bip69_input_cmp);
        } else {
            rng.shuffle(&mut inputs);
        }

        let unpaid = transaction(None, &inputs, outputs.iter().map(|(out, _)| out), lock_time);
        let size = max_signed_size(self.ops, &unpaid, Some(self.control))
            .ok_or_else(|| failed("Missing solving data for estimating transaction size"))?
            + payload_bytes;
        let fee = fee_at(rates.effective, size);
        let outputs = pay_fee(outputs, change_pos, funding.value, fee, dust_rate)?;
        let fee = funding.value - total(outputs.iter().map(TxOut::value));

        if let (Some(_), Err(error)) = (change_pos, self.change_script) {
            return Err(failed(format!(
                "Transaction needs a change address, but we can't generate it. {error}"
            )));
        }

        let has_payload = payload.is_some();
        let mut raw = transaction(payload, &inputs, &outputs, lock_time);
        if sign.is_some_and(|use_| !sign_inputs(self.ops, &mut raw, use_)) {
            return Err(failed("Signing transaction failed"));
        }
        let size = if sign.is_some() {
            raw.core_size()
        } else {
            size
        };
        let tx = Arc::new(Tx::new(raw));
        if size > MAX_STANDARD_TX_SIZE {
            return Err(failed("Transaction too large"));
        }
        if has_payload && let Some(reason) = chain.is_non_standard_special_tx(&tx) {
            return Err(failed(format!(
                "Transaction is non-standard ({reason}) and would not relay; sending to Platform \
                 addresses currently requires a node started with -acceptnonstdtxn=1"
            )));
        }
        if fee > self.settings.max_tx_fee {
            return Err(failed(
                "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)",
            ));
        }
        if self.settings.reject_long_chains {
            chain.check_chain_limits(&tx).map_err(failed)?;
        }
        Ok(Created {
            tx,
            fee,
            change_pos,
            fee_reason: rates.reason,
        })
    }

    // Core: wallet/spend.cpp:901-915
    fn rates(&self) -> Result<Rates, WalletError> {
        let (effective, reason) = minimum_fee_rate(self.settings, self.ops.chain(), self.control);
        if let Some(wanted) = self.control.fee_rate
            && effective > wanted
        {
            return Err(failed(format!(
                "Fee rate ({}) is lower than the minimum fee rate setting ({})",
                rate_text(wanted),
                rate_text(effective)
            )));
        }
        if reason == FeeReason::Fallback && self.settings.fallback_fee == 0 {
            return Err(failed(
                "Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable \
                 -fallbackfee.",
            ));
        }
        Ok(Rates {
            effective,
            long_term: self.settings.consolidate_rate,
            reason,
        })
    }

    /// The coins that pay for the recipients and the fee.
    // Core: wallet/spend.cpp:885-1016
    fn fund(
        &self,
        recipients: &[Recipient],
        recipients_sum: Amount,
        payload_bytes: usize,
        rates: &Rates,
        rng: &mut FastRandom,
    ) -> Result<Funding, WalletError> {
        let chain = self.ops.chain();
        let count = recipients.len() as u64;
        let no_script = Script::new();
        let change_script = self.change_script.unwrap_or(&no_script);
        let change_size =
            output_size(change_script) + compact_size_len(count + 1) - compact_size_len(count);
        let change_spend_size = self
            .ops
            .solving_data(change_script)
            .and_then(|solving| max_signed_input_size(change_script, &solving, false))
            .unwrap_or(UNKNOWN_CHANGE_INPUT_SIZE);
        let discard =
            self.control.discard_fee_rate.unwrap_or_else(|| discard_rate(self.settings, chain));
        let change_fee = fee_at(rates.effective, change_size);
        let change_spend_fee = fee_at(discard, change_spend_size);
        let subtract_fee = recipients.iter().any(|recipient| recipient.subtract_fee);

        let preset = self.preset(rates, subtract_fee)?;
        let utxos = if self.control.allow_other_inputs {
            self.utxos(rates)
        } else {
            Vec::new()
        };
        let outputs: usize =
            recipients.iter().map(|recipient| output_size(&recipient.script)).sum();
        let inputs = preset.coins.len() + utxos.len();
        // Version, lock time, and every count as large as it can get.
        let fixed_size =
            8 + compact_size_len(count) + payload_bytes + outputs + compact_size_len(inputs as u64);
        let fixed_fee = if subtract_fee {
            0
        } else {
            fee_at(rates.effective, fixed_size)
        };
        let target = recipients_sum.saturating_add(fixed_fee);
        if target == 0 && self.control.selected_inputs.is_empty() {
            return Err(failed(
                "Transaction requires one destination of non-0 value, a non-0 feerate, or a \
                 pre-selected input",
            ));
        }

        let params = Params {
            min_change_target: change_target(recipients_sum / count as Amount, change_fee, rng),
            min_viable_change: dust_threshold(change_script, discard).max(change_spend_fee + 1),
            change_fee,
            cost_of_change: change_spend_fee + change_fee,
            subtract_fee,
            avoid_partial_spends: self.control.avoid_partial_spends,
            fully_mixed: self.control.coin_type == CoinType::OnlyFullyMixed,
            max_input_size: MAX_STANDARD_TX_SIZE.saturating_sub(fixed_size + change_size),
            max_tx_fee: self.settings.max_tx_fee,
        };
        let selected = self.select(&utxos, &preset, target, &params, rng)?;
        // Mixed coins are spent whole: what they bring above the target is paid as a fee.
        let change = if params.fully_mixed {
            0
        } else {
            change(selected.amount + preset.amount, target, &params)
        };
        let coins = selected.coins.iter().map(|&i| utxos[i].outpoint);
        Ok(Funding {
            value: selected.value + preset.value,
            coins: coins.chain(preset.coins).collect(),
            change,
        })
    }

    /// `SelectCoins`, and the text for its empty error.
    // Core: wallet/spend.cpp:577-621, :985-999
    fn select(
        &self,
        utxos: &[Utxo],
        preset: &Preset,
        target: Amount,
        params: &Params,
        rng: &mut FastRandom,
    ) -> Result<Selected, WalletError> {
        let target = target.saturating_sub(preset.amount);
        if target <= 0 {
            return Ok(Selected::default());
        }
        if !self.control.allow_other_inputs {
            return Err(failed(
                "The preselected coins total amount does not cover the transaction target. Please \
                 allow other inputs to be automatically selected or include more coins manually",
            ));
        }
        let available = total(utxos.iter().map(|coin| match params.subtract_fee {
            true => coin.value,
            false => coin.effective_value(),
        }));
        let selected = if target > available {
            Err(None)
        } else {
            let (ancestors, descendants) = self.ops.chain().package_limits();
            let limits = Limits {
                max_ancestors: ancestors.into(),
                max_descendants: descendants.into(),
                spend_zero_conf_change: self.settings.spend_zero_conf_change,
                include_unsafe: self.control.include_unsafe_inputs,
                reject_long_chains: self.settings.reject_long_chains,
            };
            select(utxos, target, &limits, params, rng)
        };
        selected.map_err(|error| {
            failed(error.unwrap_or(match self.control.coin_type {
                CoinType::OnlyNonDenominated => {
                    "Unable to locate enough non-denominated funds for this transaction."
                }
                CoinType::OnlyFullyMixed => {
                    "Unable to locate enough mixed funds for this transaction. CoinJoin uses \
                     exact denominated amounts to send funds, you might simply need to mix some \
                     more coins."
                }
                _ => "Insufficient funds.",
            }))
        })
    }

    /// `FetchSelectedInputs`.
    // Core: wallet/spend.cpp:155-201
    fn preset(&self, rates: &Rates, subtract_fee: bool) -> Result<Preset, WalletError> {
        let mut preset = Preset::default();
        for outpoint in &self.control.selected_inputs {
            let named = |what: &str| {
                let (txid, index) = (outpoint.txid(), outpoint.index());
                failed(format!("{what} pre-selected input COutPoint({txid}, {index})"))
            };
            let known = self.ops.tx(&outpoint.txid());
            let out = match &known {
                Some(tx) => {
                    let out = tx.tx.raw().outputs().get(outpoint.index() as usize);
                    out.ok_or_else(|| named("Invalid"))?
                }
                None => {
                    self.control.external_txouts.get(outpoint).ok_or_else(|| named("Not found"))?
                }
            };
            if self.control.coin_type == CoinType::OnlyFullyMixed
                && !self.ops.is_fully_mixed(outpoint)
            {
                continue;
            }
            let script = out.script_pubkey().as_bytes();
            let size = match self.control.input_weights.get(outpoint) {
                Some(weight) => usize::try_from(*weight).ok(),
                None if known.is_some() => {
                    input_size_of(self.ops, outpoint, script, Some(self.control))
                }
                None => max_signed_input_size(script, &self.control.external_provider, true),
            };
            let size = size.ok_or_else(|| named("Not solvable"))?;
            preset.coins.push(*outpoint);
            preset.value += out.value();
            let amount = match subtract_fee {
                true => out.value(),
                false => out.value() - fee_at(rates.effective, size),
            };
            preset.amount = preset.amount.saturating_add(amount);
        }
        Ok(preset)
    }

    /// `AvailableCoins`, as the selection reads them.
    // Core: wallet/spend.cpp:203-340
    fn utxos(&self, rates: &Rates) -> Vec<Utxo> {
        let control = self.control;
        let coins = self.ops.available_coins(&CoinFilter {
            coin_type: control.coin_type,
            min_depth: control.min_depth,
            max_depth: control.max_depth,
            only_safe: !control.include_unsafe_inputs,
            include_watch_only: control.allow_watch_only,
            // Core: wallet/spend.cpp:291
            include_locked: control.coin_type == CoinType::OnlyMasternodeCollateral,
            avoid_reuse: self.ops.flags() & flags::AVOID_REUSE != 0 && control.avoid_address_reuse,
            ..CoinFilter::default()
        });
        let chain = self.ops.chain();
        let mut in_mempool: BTreeMap<_, (Ancestry, bool)> = BTreeMap::new();
        let coins =
            coins.into_iter().filter(|coin| !control.selected_inputs.contains(&coin.outpoint));
        coins
            .map(|coin| {
                let txid = coin.outpoint.txid();
                let (ancestry, locked) = in_mempool.entry(txid).or_insert_with(|| {
                    (chain.transaction_ancestry(&txid), chain.is_instant_send_locked(&txid))
                });
                // The estimate and the final size count signatures alike.
                let size = input_size_of(self.ops, &coin.outpoint, &coin.script, Some(control));
                let size = size.unwrap_or(0);
                Utxo {
                    outpoint: coin.outpoint,
                    value: coin.value,
                    depth: coin.depth,
                    size,
                    from_me: coin.from_me,
                    fee: fee_at(rates.effective, size),
                    long_term_fee: fee_at(rates.long_term, size),
                    legacy: self.is_legacy(&coin),
                    ancestors: ancestry.ancestors,
                    descendants: ancestry.descendants,
                    locked: *locked,
                    script: coin.script,
                }
            })
            .collect()
    }

    /// Whether Core's `OutputType` of the coin is `LEGACY`: it pays a key hash or a script hash,
    /// and so does the redeem script, when it is known.
    // Core: wallet/spend.cpp:143-153, :307-324
    fn is_legacy(&self, coin: &Coin) -> bool {
        let hashed = |kind| matches!(kind, TxoutType::PubkeyHash | TxoutType::ScriptHash);
        let (kind, solutions) = solver_solutions(&coin.script);
        if kind != TxoutType::ScriptHash || !coin.solvable {
            return hashed(kind);
        }
        let solving = self.ops.solving_data(&coin.script).unwrap_or_default();
        redeem_script(&solving, &solutions[0])
            .is_none_or(|script| hashed(solver_solutions(script).0))
    }
}

fn redeem_script<'a>(solving: &'a SolvingData, id: &[u8]) -> Option<&'a Script> {
    solving.redeem_scripts.iter().find(|script| super::size::script_id(script) == id)
}

/// Core's fee adjustments: what the coins bring above `fee` goes to the change, and the outputs
/// marked to pay the fee pay it.
// Core: wallet/spend.cpp:1059-1127
fn pay_fee(
    outputs: Vec<(TxOut, bool)>,
    change_pos: Option<u32>,
    value: Amount,
    fee: Amount,
    dust_rate: Amount,
) -> Result<Vec<TxOut>, WalletError> {
    let mut left = value - total(outputs.iter().map(|(out, _)| out.value()));
    if left < 0 {
        return Err(bug("Fee paid < 0"));
    }
    let payers = outputs.iter().filter(|(_, pays)| *pays).count() as Amount;
    let to_change = change_pos.is_some() && fee < left;
    let extra = if to_change {
        left - fee
    } else {
        0
    };
    left -= extra;
    let share = if payers == 0 {
        0
    } else {
        (fee - left) / payers
    };
    let mut rest = if payers == 0 {
        0
    } else {
        (fee - left) % payers
    };
    let mut paid = Vec::with_capacity(outputs.len());
    for (i, (out, pays)) in outputs.into_iter().enumerate() {
        let mut amount = out.value();
        if change_pos == Some(i as u32) {
            amount += extra;
        } else if pays {
            // The first to pay also pays what cannot be shared.
            amount -= share + std::mem::take(&mut rest);
            if amount < dust_threshold(out.script_pubkey().as_bytes(), dust_rate) {
                return Err(failed(match amount < 0 {
                    true => "The transaction amount is too small to pay the fee",
                    false => {
                        "The transaction amount is too small to send after the fee has been \
                         deducted"
                    }
                }));
            }
        }
        paid.push(TxOut::from_duffs(amount, out.script_pubkey().clone()));
    }
    if payers == 0 && fee > left {
        return Err(bug("Fee needed > fee paid"));
    }
    Ok(paid)
}

/// `DiscourageFeeSniping`: the tip's height, or now and then one a little lower; 0 when the chain
/// lags behind.
// Core: wallet/spend.cpp:704-774
fn anti_fee_sniping(
    chain: &dyn WalletChain,
    last_block: Option<BlockKey>,
    rng: &mut FastRandom,
) -> u32 {
    let current = |tip: &BlockKey| {
        !chain.is_initial_block_download()
            && chain
                .find_block(&tip.hash)
                .is_some_and(|block| block.time >= chain.now() - MAX_TIP_AGE)
    };
    let Some(tip) = last_block.filter(current) else {
        return 0;
    };
    let height = u32::try_from(tip.height).unwrap_or(0);
    if rng.randrange(10) == 0 {
        height.saturating_sub(rng.randrange(100) as u32)
    } else {
        height
    }
}

fn transaction<'a>(
    payload: Option<Vec<u8>>,
    inputs: &[TxIn],
    outputs: impl IntoIterator<Item = &'a TxOut>,
    lock_time: u32,
) -> Transaction {
    let (version, kind) = match &payload {
        Some(_) => (3, TxType::AssetLock),
        None => (2, TxType::Spend),
    };
    Transaction::new(
        version,
        kind,
        inputs.to_vec(),
        outputs.into_iter().cloned().collect(),
        lock_time,
        payload.unwrap_or_default(),
    )
}
