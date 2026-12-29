// SPDX-License-Identifier: MIT
//! `protx register*` over the node's wallet: `protx_register_common_wrapper` and
//! `protx_register_submit` of `rpc/evo.cpp`, and `BuildRegistration`, `Finish` and
//! `SubmitRegistration` of `evo/providertx_service.cpp`. The commands that update or revoke a
//! masternode are in `update`, those of a shared masternode in `shared`.
//!
//! Each wallet step is one lock scope of its own. No scope is open while the node checks or
//! broadcasts the transaction, as Core's `AssertLockNotHeld` requires.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use dash_consensus::coins::Coin as ChainCoin;
use dash_consensus::primitives::{CorePayload, Tx, write_compact_size};
use dash_consensus::{CoreSerialize as _, TxRef, TxValidationError};
use dash_dml::netinfo::NetInfoRules;
use dash_dml::specialtx::sig::make_sign_string_with_key;
use dash_dml::specialtx::trivial::collateral_amount;
use dash_dml::{Dmn, MnType, ProTxHash};
use dash_evo::spork::sign_compact;
use dash_params::ChainSetup;
use dash_primitives::{
    OutPoint, ProTxVersion, SpecialPayload, Transaction, TxHash, TxIn, TxOut, TxType,
};
use dashd_wallet_api::{
    Coin, CoinControl, CoinFilter, KeyUse, Wallet, WalletError, WalletOps, flags, with_ops,
};

use self::payload::Draft;
use self::request::{Collateral, Registration};
use crate::UniValue;
use crate::descriptor::hex;
use crate::key_io::{Destination, Key, encode_destination, extract_destination};
use crate::message::{decode_base64, message_sign};
use crate::mining::decode_hex_tx;
use crate::protocol::{
    RPC_INTERNAL_ERROR, RPC_INVALID_ADDRESS_OR_KEY, RPC_INVALID_PARAMETER, RPC_VERIFY_ERROR,
    RPC_WALLET_ERROR, RPC_WALLET_UNLOCK_NEEDED, RpcError,
};
use crate::request::{JsonRpcRequest, param};
use crate::server::{Command, RpcServer};
use crate::wallet::backup::signing_key;
use crate::wallet::spend::{has_key_manager, sign_inputs};
use crate::wallet::{WalletRpc, locked, wallet_for_request};

mod payload;
mod request;
mod shared;
#[cfg(test)]
mod tests;
mod update;

/// What the commands need of the node. Never called inside `locked`.
pub trait RegistrationNode: Send + Sync {
    /// `SnapshotChain`: every answer is of one tip.
    // Core: evo/providertx_service.cpp SnapshotChain
    fn snapshot(
        &self,
        pro_tx: Option<ProTxHash>,
        collateral: Option<OutPoint>,
    ) -> Result<RegistrationSnapshot, RpcError>;

    /// `DeploymentActiveAfter(tip, DEPLOYMENT_IPV4_OPTIONAL)`.
    // Core: evo/providertx_service.cpp IPv4OptionalActive
    fn ipv4_optional(&self) -> Result<bool, RpcError>;

    /// `Preflight`: DIP3 is active, and `CheckSpecialTx` at the tip with signatures checked.
    // Core: evo/providertx_service.cpp Preflight
    fn check_special_tx(&self, tx: &TxRef) -> Result<(), SpecialTxRefusal>;

    /// `BroadcastTransaction` with the default fee cap and relay. It returns once the wallets'
    /// event queue holds the transaction.
    // Core: evo/providertx_service.cpp Broadcast
    fn broadcast(&self, tx: &TxRef) -> Result<(), RpcError>;
}

#[derive(Clone, Debug, Default)]
pub struct RegistrationSnapshot {
    /// `DEPLOYMENT_V19` is active after the tip.
    pub v19: bool,
    /// `DEPLOYMENT_V24` is active after the tip.
    pub v24: bool,
    /// `DEPLOYMENT_EVO_SHARES` is active after the tip.
    pub shared_evo: bool,
    /// The tip's height; 0 without a tip.
    pub height: u32,
    /// The tip's median time past; 0 without a tip.
    pub median_time_past: i64,
    /// The masternode asked for, from the list at the tip.
    pub masternode: Option<Arc<Dmn>>,
    /// The scriptPubKey of the unspent coin asked for, from `CoinsTip()`.
    pub collateral_script: Option<Vec<u8>>,
}

/// Why [`RegistrationNode::check_special_tx`] refuses a transaction.
#[derive(Clone, Debug)]
pub enum SpecialTxRefusal {
    Dip3NotActive {
        activation_height: u32,
        /// `None` without a tip.
        tip_height: Option<u32>,
    },
    Rejected(TxValidationError),
    /// No verdict.
    Failed(RpcError),
}

impl From<SpecialTxRefusal> for RpcError {
    fn from(refusal: SpecialTxRefusal) -> RpcError {
        match refusal {
            SpecialTxRefusal::Dip3NotActive {
                activation_height,
                tip_height,
            } => {
                let current = tip_height.map_or(-1, i64::from);
                let next = current + 1;
                let missing = (i64::from(activation_height) - next).max(0);
                let plural = if missing == 1 {
                    ""
                } else {
                    "s"
                };
                RpcError::new(
                    RPC_VERIFY_ERROR,
                    format!(
                        "DIP0003 is not active yet; ProTx transactions are valid starting at \
                         block height {activation_height} (current chain height {current}, next \
                         block height {next}). Mine {missing} more block{plural} or restart this \
                         regtest/devnet chain with DIP3 activation parameters that are already \
                         active."
                    ),
                )
            }
            SpecialTxRefusal::Rejected(state) => RpcError::Runtime(state.to_string()),
            SpecialTxRefusal::Failed(e) => e,
        }
    }
}

/// What the commands need.
pub struct RegisterRpc {
    pub wallet: Arc<WalletRpc>,
    pub node: Arc<dyn RegistrationNode>,
    pub params: Arc<ChainSetup>,
    pub net_info: NetInfoRules,
    /// `-deprecatedrpc=legacy_mn`.
    pub legacy_mn: bool,
    /// `-deprecatedrpc=permissive_bool`.
    pub permissive_bool: bool,
}

/// `ProTxRegisterAction`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    External,
    Fund,
    Prepare,
}

#[derive(Clone, Copy)]
struct Variant {
    action: Action,
    mn_type: MnType,
    /// The operator key is in the legacy BLS scheme.
    legacy: bool,
}

const REGISTER_COMMANDS: [(&str, Action, MnType, bool); 9] = [
    ("protx register", Action::External, MnType::Regular, false),
    ("protx register_evo", Action::External, MnType::Evo, false),
    ("protx register_legacy", Action::External, MnType::Regular, true),
    ("protx register_fund", Action::Fund, MnType::Regular, false),
    ("protx register_fund_evo", Action::Fund, MnType::Evo, false),
    ("protx register_fund_legacy", Action::Fund, MnType::Regular, true),
    ("protx register_prepare", Action::Prepare, MnType::Regular, false),
    ("protx register_prepare_evo", Action::Prepare, MnType::Evo, false),
    ("protx register_prepare_legacy", Action::Prepare, MnType::Regular, true),
];

/// Registers `protx register*`, `protx update_service*`, `protx update_registrar*`,
/// `protx revoke` and `protx shared_*`, for a node whose wallet is enabled.
pub fn register_protx_wallet_commands(server: &RpcServer, ctx: Arc<RegisterRpc>) {
    for (name, action, mn_type, legacy) in REGISTER_COMMANDS {
        let ctx = Arc::clone(&ctx);
        let variant = Variant {
            action,
            mn_type,
            legacy,
        };
        server.append_command(Command::new(name, move |request| register(&ctx, request, variant)));
    }
    update::register_commands(server, &ctx);
    shared::register_commands(server, &ctx);
    server.append_command(Command::new("protx register_submit", move |request| {
        register_submit(&ctx, request)
    }));
}

fn invalid(message: impl Into<String>) -> RpcError {
    RpcError::new(RPC_INVALID_PARAMETER, message)
}

fn invalid_key(message: impl Into<String>) -> RpcError {
    RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, message)
}

fn wallet_error(message: impl Into<String>) -> RpcError {
    RpcError::new(RPC_WALLET_ERROR, message)
}

fn internal(message: impl Into<String>) -> RpcError {
    RpcError::new(RPC_INTERNAL_ERROR, message)
}

fn funding_error(e: WalletError) -> RpcError {
    internal(e.to_string())
}

/// The `_legacy` commands need `-deprecatedrpc=legacy_mn`.
fn check_legacy_mn(ctx: &RegisterRpc, legacy: bool) -> Result<(), RpcError> {
    if legacy && !ctx.legacy_mn {
        return Err(RpcError::Runtime(
            "DEPRECATED: Pass config option -deprecatedrpc=legacy_mn to enable this RPC".into(),
        ));
    }
    Ok(())
}

/// `EnsureWalletIsUnlocked`.
// Core: wallet/rpc/util.cpp:96-101
fn ensure_unlocked(wallet: &dyn Wallet) -> Result<(), RpcError> {
    locked(wallet, |ops| Ok(ops.require(KeyUse::General)?))
}

/// The service's own check of the wallet's lock, which it words without `EnsureWalletIsUnlocked`'s
/// "Error: ".
// Core: evo/providertx_service.cpp CheckWallet; wallet/interfaces.cpp signTransaction
fn check_unlocked(ops: &dyn WalletOps) -> Result<(), RpcError> {
    ops.require(KeyUse::General).map_err(|_| {
        RpcError::new(
            RPC_WALLET_UNLOCK_NEEDED,
            "Please enter the wallet passphrase with walletpassphrase first.",
        )
    })
}

/// `DeploymentToProtxVersion`, where `legacy` is the negated override, or that V19 is not active.
fn provider_version(v24: bool, legacy: bool) -> ProTxVersion {
    match (legacy, v24) {
        (true, _) => ProTxVersion::LegacyBls,
        (false, true) => ProTxVersion::CoreV24,
        (false, false) => ProTxVersion::BasicBls,
    }
}

/// A transaction of `tx_type` with the serialized `payload`.
fn provider_tx(
    tx_type: TxType,
    inputs: Vec<TxIn>,
    outputs: Vec<TxOut>,
    payload: Vec<u8>,
) -> Transaction {
    Transaction::new(3, tx_type, inputs, outputs, 0, payload)
}

fn registration_tx(inputs: Vec<TxIn>, outputs: Vec<TxOut>, payload: Vec<u8>) -> Transaction {
    provider_tx(TxType::ProviderRegister, inputs, outputs, payload)
}

/// `GetTxPayload`: `None` unless the payload is read to its last byte.
fn decoded_payload(tx: &Tx) -> Option<&CorePayload> {
    tx.payload().and_then(Result::ok).filter(|payload| payload.is_complete())
}

/// `SetTxPayload`: `tx` with `payload` for its own.
fn with_payload(tx: &Tx, payload: Vec<u8>) -> Transaction {
    let (inputs, outputs) = (tx.inputs().to_vec(), tx.outputs().to_vec());
    Transaction::new(tx.version(), tx.tx_type(), inputs, outputs, tx.lock_time(), payload)
}

fn encode_hex_tx(tx: &Transaction) -> String {
    hex(&tx.core_serialize())
}

// Core: rpc/evo.cpp protx_register_common_wrapper
fn register(
    ctx: &RegisterRpc,
    request: &JsonRpcRequest,
    variant: Variant,
) -> Result<UniValue, RpcError> {
    check_legacy_mn(ctx, variant.legacy)?;
    let wallet = wallet_for_request(&*ctx.wallet.loader, request)?;
    let wallet = &*wallet;
    ensure_unlocked(wallet)?;
    let registration = request::parse(ctx, &request.params, variant)?;
    build_registration(ctx, wallet, &registration, variant)
}

// Core: evo/providertx_service.cpp BuildRegistration
fn build_registration(
    ctx: &RegisterRpc,
    wallet: &dyn Wallet,
    request: &Registration,
    variant: Variant,
) -> Result<UniValue, RpcError> {
    let existing = match request.collateral {
        Collateral::Existing(outpoint) => Some(outpoint),
        Collateral::Fund(_) => None,
    };
    let snapshot = ctx.node.snapshot(None, existing)?;
    locked(wallet, |ops| check_unlocked(ops))?;
    let version = provider_version(snapshot.v24, variant.legacy);
    let draft = Draft::new(ctx, request, variant.mn_type, version)?;
    let pay_from = request.fee_source.unwrap_or(request.payouts[0].0);
    match request.collateral {
        Collateral::Fund(collateral) => {
            fund_collateral(ctx, wallet, &draft, &collateral, &pay_from, request.submit)
        }
        Collateral::Existing(outpoint) => {
            let external = External {
                outpoint,
                script: snapshot.collateral_script,
                prepare: variant.action == Action::Prepare,
                submit: request.submit,
            };
            use_collateral(ctx, wallet, &draft, external, &pay_from)
        }
    }
}

/// A registration that pays its own collateral.
fn fund_collateral(
    ctx: &RegisterRpc,
    wallet: &dyn Wallet,
    draft: &Draft,
    collateral: &Destination,
    pay_from: &Destination,
    submit: bool,
) -> Result<UniValue, RpcError> {
    let amount = collateral_amount(draft.mn_type);
    let script = collateral.script();
    let own_output = |index| OutPoint::new(TxHash::from([0; 32]), index);
    let template = draft.bytes(&draft.payload(own_output(u32::MAX), &[]), &[]);
    let wanted = vec![TxOut::from_duffs(amount, script.clone().into())];
    let tx_type = TxType::ProviderRegister;
    let (inputs, outputs) = fund(ctx, wallet, tx_type, wanted, template, pay_from)?;
    // Funding can reorder the outputs, and its change can have the collateral's amount.
    let index = outputs
        .iter()
        .position(|out| out.value() == amount && out.script_pubkey().as_bytes() == script)
        .ok_or_else(|| internal("funded transaction lost its collateral output"))?;
    let payload = draft.bytes(&draft.payload(own_output(index as u32), &inputs), &[]);
    finish(ctx, wallet, registration_tx(inputs, outputs, payload), submit).map(UniValue::from)
}

struct External {
    outpoint: OutPoint,
    /// The coin's scriptPubKey; `None` for a coin that is unknown or spent.
    script: Option<Vec<u8>>,
    prepare: bool,
    submit: bool,
}

/// A registration of a collateral that exists already, whose key signs the payload.
fn use_collateral(
    ctx: &RegisterRpc,
    wallet: &dyn Wallet,
    draft: &Draft,
    external: External,
    pay_from: &Destination,
) -> Result<UniValue, RpcError> {
    let outpoint = external.outpoint;
    let short = format!("{}-{}", outpoint.txid(), outpoint.index());
    let lock = CollateralLock::acquire(wallet, outpoint)
        .map_err(|_| wallet_error(format!("failed to lock collateral: {short}")))?;
    let template = draft.bytes(&draft.payload(outpoint, &[]), &[0; COMPACT_SIGNATURE_SIZE]);
    let tx_type = TxType::ProviderRegister;
    let (inputs, outputs) = fund(ctx, wallet, tx_type, Vec::new(), template, pay_from)?;
    let payload = draft.payload(outpoint, &inputs);

    let script =
        external.script.ok_or_else(|| invalid_key(format!("collateral not found: {short}")))?;
    let Some(owner @ Destination::PkHash(key_id)) = extract_destination(&script) else {
        return Err(invalid_key(format!("collateral type not supported: {short}")));
    };
    let message = make_sign_string_with_key(&payload, &draft.operator, &ctx.params)
        .expect("the payload has a version Core defines");
    if external.prepare {
        // Core's reply carries input signatures that the payload change after funding made invalid.
        let tx = registration_tx(inputs, outputs, draft.bytes(&payload, &[]));
        lock.keep();
        let mut reply = UniValue::new_object();
        reply.push_kv_end("tx", encode_hex_tx(&tx).into());
        let address = encode_destination(&owner, &ctx.wallet.key_io);
        reply.push_kv_end("collateralAddress", address.into());
        reply.push_kv_end("signMessage", message.into());
        return Ok(reply);
    }
    let signature = sign_message(wallet, &key_id, &message)?;
    let tx = registration_tx(inputs, outputs, draft.bytes(&payload, &signature));
    let reply = finish(ctx, wallet, tx, external.submit)?;
    lock.keep();
    Ok(reply.into())
}

/// `CPubKey::COMPACT_SIGNATURE_SIZE`.
const COMPACT_SIGNATURE_SIZE: usize = 65;

/// `CollateralLockGuard`: the lock on the collateral's coin, released on drop when this call took
/// it and did not [`keep`](Self::keep) it.
// Core: evo/providertx_service.cpp CollateralLockGuard; wallet/interfaces.cpp:376-397
struct CollateralLock<'a> {
    wallet: &'a dyn Wallet,
    outpoint: OutPoint,
    release: bool,
}

impl<'a> CollateralLock<'a> {
    fn acquire(wallet: &'a dyn Wallet, outpoint: OutPoint) -> Result<Self, WalletError> {
        let release = with_ops(wallet, |ops| {
            Ok(!ops.is_locked_coin(&outpoint) && ops.lock_coin(&outpoint, false)?)
        })?;
        Ok(CollateralLock {
            wallet,
            outpoint,
            release,
        })
    }

    fn keep(mut self) {
        self.release = false;
    }
}

impl Drop for CollateralLock<'_> {
    fn drop(&mut self) {
        if self.release {
            // Core's lock in memory goes even when the write that forgets a stored one fails.
            let unlock = |persist| {
                with_ops(self.wallet, |ops| ops.unlock_coin(&self.outpoint, persist).map(drop))
            };
            let _ = unlock(true).or_else(|_| unlock(false));
        }
    }
}

/// The coins of `dest` among `coins`, the most valuable first.
fn coins_to_spend(mut coins: Vec<Coin>, dest: &Destination) -> Vec<Coin> {
    coins.retain(|coin| extract_destination(&coin.script).as_ref() == Some(dest));
    coins.sort_by_key(|coin| std::cmp::Reverse(coin.value));
    coins
}

/// A transaction that spends `coins`, for the wallet to fund. It must name them itself: funding
/// returns the template's inputs and those the wallet added, but not coins that were only selected.
fn funding_template(tx_type: TxType, coins: &[Coin], outputs: &[TxOut], payload: &[u8]) -> TxRef {
    /// `CTxIn::MAX_SEQUENCE_NONFINAL`, which `CreateTransaction` gives its inputs.
    const SEQUENCE: u32 = u32::MAX - 1;
    let inputs =
        coins.iter().map(|coin| TxIn::new(coin.outpoint, Vec::new().into(), SEQUENCE)).collect();
    Arc::new(Tx::new(provider_tx(tx_type, inputs, outputs.to_vec(), payload.to_vec())))
}

/// `fundTransaction`: the inputs and outputs of a `tx_type` that pays `outputs` and carries
/// `payload`, spending as few of `pay_from`'s coins as cover it. Change returns to `pay_from`.
// Core: evo/providertx_service.cpp Fund; wallet/interfaces.cpp:454-513
fn fund(
    ctx: &RegisterRpc,
    wallet: &dyn Wallet,
    tx_type: TxType,
    mut outputs: Vec<TxOut>,
    payload: Vec<u8>,
    pay_from: &Destination,
) -> Result<(Vec<TxIn>, Vec<TxOut>), RpcError> {
    // A transaction needs an output to be funded: a dummy one, taken out again below.
    const DUMMY_SCRIPT: [u8; 1] = [0x6a];
    let add_dummy = outputs.is_empty();
    if add_dummy {
        outputs.push(TxOut::from_duffs(0, DUMMY_SCRIPT.to_vec().into()));
    }
    wallet.sync_with_chain().map_err(funding_error)?;
    let created = locked(wallet, |ops| {
        let filter = CoinFilter {
            only_spendable: false,
            // Core: wallet/spend.cpp:215
            avoid_reuse: ops.flags() & flags::AVOID_REUSE != 0,
            ..CoinFilter::default()
        };
        let mut funded = Err(internal(format!(
            "No funds at specified address {}",
            encode_destination(pay_from, &ctx.wallet.key_io)
        )));
        let control = CoinControl {
            change_script: Some(pay_from.script()),
            allow_other_inputs: false,
            ..CoinControl::default()
        };
        let coins = coins_to_spend(ops.available_coins(&filter), pay_from);
        let spent = coins
            .iter()
            .map(|coin| (coin.outpoint, ChainCoin::new(coin.value, &coin.script, 0, coin.coinbase)))
            .collect();
        for count in 1..=coins.len() {
            let template = funding_template(tx_type, &coins[..count], &outputs, &payload);
            funded = ops
                .fund_transaction(template, None, &BTreeSet::new(), &control, false)
                .map_err(funding_error);
            // Core signs what it funded. The payload is not final yet, so only the outcome counts.
            // Core: wallet/spend.cpp:1126-1128
            if let Ok(created) = &funded {
                let mut tx = created.tx.raw().clone();
                if matches!(sign_with_wallet(wallet, ops, &mut tx, &spent), Ok(Ok(()))) {
                    break;
                }
                funded = Err(internal("Signing transaction failed"));
            }
        }
        funded
    })?;
    let mut outputs = created.tx.outputs().to_vec();
    if add_dummy
        && outputs.len() > 1
        && let Some(dummy) = outputs
            .iter()
            .position(|out| out.value() == 0 && out.script_pubkey().as_bytes() == DUMMY_SCRIPT)
    {
        outputs.remove(dummy);
    }
    Ok((created.tx.inputs().to_vec(), outputs))
}

/// What `sign` makes with the wallet's key `key_id`; `None` when the wallet cannot use the key.
fn sign_with<T>(
    wallet: &dyn Wallet,
    key_id: &[u8; 20],
    use_: KeyUse,
    sign: impl Fn(&Key) -> T,
) -> Option<T> {
    let mut signature = None;
    let found = with_ops(wallet, |ops| {
        ops.with_key(key_id, use_, &mut |key| signature = Some(sign(&signing_key(key))))
    });
    signature.filter(|_| found.is_ok())
}

/// `CWallet::SignSpecialTxPayload`: the compact signature of `hash` by the wallet's key `key_id`;
/// `None` when the wallet cannot use the key.
// Core: wallet/wallet.cpp SignSpecialTxPayload
fn sign_payload(wallet: &dyn Wallet, key_id: &[u8; 20], hash: &[u8; 32]) -> Option<Vec<u8>> {
    sign_with(wallet, key_id, KeyUse::General, |key| {
        key.secret.with(|secret| sign_compact(hash, secret, key.compressed))
    })
    .flatten()
}

/// `CWallet::SignMessage` with the collateral's key: the compact signature.
// Core: evo/providertx_service.cpp BuildRegistration; util/message.cpp:27-60
fn sign_message(
    wallet: &dyn Wallet,
    key_id: &[u8; 20],
    message: &str,
) -> Result<Vec<u8>, RpcError> {
    sign_with(wallet, key_id, KeyUse::MessageSign, |key| message_sign(key, message))
        .ok_or_else(|| wallet_error("Private key not available"))
        .and_then(|signature| {
            decode_base64(&signature)
                .ok_or_else(|| internal("failed to decode base64 ready signature for protx"))
        })
}

/// `CWallet::SignTransaction`: signs `tx`, whose inputs spend `coins`. The inner error has a text
/// for each input that is not fully signed.
// Core: wallet/wallet.cpp:2370-2383
fn sign_with_wallet(
    wallet: &dyn Wallet,
    ops: &dyn WalletOps,
    tx: &mut Transaction,
    coins: &BTreeMap<OutPoint, ChainCoin>,
) -> Result<Result<(), Vec<String>>, RpcError> {
    // Without a key manager nothing reports an error.
    if !has_key_manager(wallet, ops)? {
        return Ok(Err(Vec::new()));
    }
    let errors = sign_inputs(wallet, ops, tx, coins, SIGHASH_ALL)?;
    Ok(if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.into_values().collect())
    })
}

/// The first steps of `Finish`: checks `tx`, then signs the inputs this wallet can sign. The inner
/// error is that of a transaction which is not fully signed.
// Core: evo/providertx_service.cpp Finish; wallet/interfaces.cpp:515-538
fn check_and_sign(
    ctx: &RegisterRpc,
    wallet: &dyn Wallet,
    mut tx: Transaction,
) -> Result<(Transaction, Result<(), RpcError>), RpcError> {
    ctx.node.check_special_tx(&Arc::new(Tx::new(tx.clone())))?;
    let mut found = tx.inputs().iter().map(|input| (input.prevout(), None)).collect();
    ctx.wallet.chain.find_coins(&mut found);
    let coins: BTreeMap<OutPoint, ChainCoin> = found
        .into_iter()
        .filter_map(|(out, coin)| {
            let coin = coin?;
            let height = u32::try_from(coin.height).unwrap_or(0);
            Some((out, ChainCoin::new(coin.value, &coin.script, height, coin.coinbase)))
        })
        .collect();
    let signed = locked(wallet, |ops| {
        check_unlocked(ops)?;
        sign_with_wallet(wallet, ops, &mut tx, &coins)
    })?;
    let complete = signed.map_err(|errors| {
        wallet_error(format!(
            "transaction inputs could not be fully signed by this wallet; run this command on the \
             wallet that funded the transaction, or finish signing there with \
             signrawtransactionwithwallet ({})",
            errors.join(", ")
        ))
    });
    Ok((tx, complete))
}

const SIGHASH_ALL: i32 = 1;

/// `Finish`: checks and signs `tx`, then broadcasts it unless `submit` is false. The reply is
/// `SubmissionToString`'s: the txid, or the signed transaction in hex.
// Core: evo/providertx_service.cpp Finish; rpc/evo.cpp SubmissionToString
fn finish(
    ctx: &RegisterRpc,
    wallet: &dyn Wallet,
    tx: Transaction,
    submit: bool,
) -> Result<String, RpcError> {
    let (signed, complete) = check_and_sign(ctx, wallet, tx)?;
    complete?;
    if !submit {
        return Ok(encode_hex_tx(&signed));
    }
    broadcast(ctx, &Arc::new(Tx::new(signed)))
}

/// `Broadcast`: the txid of `tx`, once the wallets have seen it.
// Core: evo/providertx_service.cpp Broadcast
fn broadcast(ctx: &RegisterRpc, tx: &TxRef) -> Result<String, RpcError> {
    ctx.node.broadcast(tx)?;
    // The transaction is out, so a wallet that failed to take it in does not fail the command.
    let _ = ctx.wallet.loader.drain();
    Ok(tx.txid().to_string())
}

// Core: rpc/evo.cpp protx_register_submit; evo/providertx_service.cpp SubmitRegistration
fn register_submit(ctx: &RegisterRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.wallet.loader, request)?;
    let wallet = &*wallet;
    ensure_unlocked(wallet)?;
    let tx = decode_hex_tx(param(&request.params, 0).get_str()?)
        .ok_or_else(|| invalid("transaction not deserializable"))?;
    let signature = decode_base64(param(&request.params, 1).get_str()?)
        .ok_or_else(|| invalid("malformed base64 encoding"))?;

    locked(wallet, |ops| check_unlocked(ops))?;
    if tx.tx_type() != TxType::ProviderRegister {
        return Err(invalid("transaction not a ProRegTx"));
    }
    let payload = match decoded_payload(&tx).map(CorePayload::payload) {
        Some(SpecialPayload::ProviderRegister(payload)) => payload,
        // Core reads and writes nothing but the version, so the signature is lost and the rules
        // refuse the transaction.
        Some(SpecialPayload::UnknownProTxVersion {
            ..
        }) => return finish(ctx, wallet, tx.raw().clone(), true).map(UniValue::from),
        _ => return Err(invalid("transaction payload not deserializable")),
    };
    if !payload.sig().as_slice().is_empty() {
        return Err(invalid("payload signature not empty"));
    }
    // The empty signature is the payload's last byte, its length.
    let (_, unsigned) = tx.extra_payload().split_last().expect("a payload was decoded");
    let mut payload = unsigned.to_vec();
    write_compact_size(signature.len() as u64, &mut payload);
    payload.extend(signature);
    finish(ctx, wallet, with_payload(&tx, payload), true).map(UniValue::from)
}
