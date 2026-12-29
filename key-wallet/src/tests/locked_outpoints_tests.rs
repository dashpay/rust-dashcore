//! A wallet locks the coins it owns that back a registered masternode, so
//! ordinary sends never spend them, and anything else locked by hand. See
//! [`ManagedWalletInfo::locked_outpoints`](crate::wallet::ManagedWalletInfo::locked_outpoints).

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use dashcore::address::NetworkUnchecked;
use dashcore::blockdata::transaction::special_transaction::provider_update_revocation::ProviderUpdateRevocationPayload;
use dashcore::blockdata::transaction::special_transaction::provider_update_service::ProviderUpdateServicePayload;
use dashcore::blockdata::transaction::special_transaction::TransactionPayload;
use dashcore::bls_sig_utils::BLSSignature;
use dashcore::constants::MAX_MONEY;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::hash_types::InputsHash;
use dashcore::{
    Address, BlockHash, OutPoint, PubkeyHash, ScriptBuf, Transaction, TxIn, TxOut, Txid,
};
use test_case::test_case;

use crate::managed_account::managed_account_trait::ManagedAccountTrait;
#[cfg(feature = "serde")]
use crate::managed_account::ManagedCoreFundsAccount;
use crate::test_utils::TestWalletContext;
use crate::transaction_checking::transaction_router::TransactionRouter;
use crate::transaction_checking::{BlockInfo, TransactionContext, WalletTransactionChecker};
use crate::wallet::managed_wallet_info::asset_lock_builder::{
    AssetLockError, AssetLockFundingType, CreditOutputFunding,
};
use crate::wallet::managed_wallet_info::coin_selection::{SelectionError, SelectionStrategy};
use crate::wallet::managed_wallet_info::fee::FeeRate;
use crate::wallet::managed_wallet_info::transaction_builder::{BuilderError, TransactionBuilder};
use crate::wallet::managed_wallet_info::transaction_building::AccountTypePreference;
use crate::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
#[cfg(feature = "serde")]
use crate::wallet::ManagedWalletInfo;
use crate::{ChildIndex, Utxo};

const DASH: u64 = 100_000_000;
const COLLATERAL: u64 = 1_000 * DASH;
const SPARE: u64 = 5 * DASH;
const TIP: u32 = 200;

fn block(height: u32) -> TransactionContext {
    TransactionContext::InBlock(BlockInfo::new(
        height,
        BlockHash::from_byte_array([height as u8; 32]),
        1_700_000_000 + height,
    ))
}

/// Seen in the mempool, without an InstantSend lock.
fn in_mempool(_tx: &Transaction) -> TransactionContext {
    TransactionContext::Mempool
}

/// Seen in the mempool with an InstantSend lock.
fn instant_locked(tx: &Transaction) -> TransactionContext {
    TransactionContext::InstantSend(InstantLock {
        txid: tx.txid(),
        ..InstantLock::default()
    })
}

/// An address that is not the wallet's.
fn elsewhere() -> Address<NetworkUnchecked> {
    Address::from_str("yTb47qEBpNmgXvYYsHEN4nh8yJwa5iC4Cs").expect("testnet address")
}

/// The ProRegTx of someone else's masternode registering `collateral`, paying
/// `outputs`. Its fee input and keys belong to no one this wallet knows, so
/// the collateral is its only possible link to the wallet. `seed` varies the
/// txid.
fn registration(collateral: OutPoint, outputs: Vec<TxOut>, seed: u8) -> Transaction {
    let owner_key_hash = PubkeyHash::from_byte_array([0x70; 20]);
    Transaction::dummy_provider_registration(collateral, owner_key_hash, outputs, seed)
}

/// A ProRegTx registering `collateral` under an owner key of the wallet, so
/// the wallet finds it relevant. `seed` varies the txid.
fn own_registration(ctx: &mut TestWalletContext, collateral: OutPoint, seed: u8) -> Transaction {
    let owner = ctx
        .managed_wallet
        .provider_owner_keys_managed_account_mut()
        .expect("provider owner keys account")
        .next_address(None)
        .expect("owner address");
    let owner_key_hash = *owner.payload().as_pubkey_hash().expect("P2PKH owner address");
    Transaction::dummy_provider_registration(collateral, owner_key_hash, Vec::new(), seed)
}

/// Pay `value` to the wallet in a block at `height`; `seed` varies the txid.
async fn receive(ctx: &mut TestWalletContext, value: u64, seed: u8, height: u32) -> OutPoint {
    let tx = Transaction::dummy(&ctx.receive_address, seed..seed + 1, &[value]);
    assert!(ctx.check_transaction(&tx, block(height)).await.is_relevant);
    OutPoint::new(tx.txid(), 0)
}

/// A wallet holding a 1,000 DASH coin registered as masternode collateral by
/// a ProRegTx it has seen, and a spare coin of `spare` duffs, if any.
async fn registered_wallet(spare: Option<u64>) -> (TestWalletContext, OutPoint, Option<OutPoint>) {
    let mut ctx = TestWalletContext::new_random();
    let collateral = receive(&mut ctx, COLLATERAL, 0x01, 100).await;
    let spare = match spare {
        Some(value) => Some(receive(&mut ctx, value, 0x02, 100).await),
        None => None,
    };
    let registration = registration(collateral, vec![], 0xEE);
    let registered = ctx.check_transaction(&registration, block(101)).await;
    assert_eq!(registered.locked_outpoints, vec![collateral]);
    ctx.managed_wallet.update_last_processed_height(TIP);
    (ctx, collateral, spare)
}

/// Build a send of `amount` from BIP44 account 0 without signing it. The
/// build's reservation is handed back, so the next build sees every coin.
fn send(
    ctx: &mut TestWalletContext,
    amount: u64,
    strategy: SelectionStrategy,
) -> Result<Transaction, BuilderError> {
    let (tx, _fee) = ctx.managed_wallet.build_unsigned_transaction(
        &ctx.wallet,
        &[AccountTypePreference::BIP44],
        ChildIndex::ZERO,
        vec![(elsewhere(), amount)],
        FeeRate::normal(),
        strategy,
    )?;
    ctx.bip44_account().release_reservation(&tx);
    Ok(tx)
}

fn spent(tx: &Transaction) -> Vec<OutPoint> {
    tx.input.iter().map(|input| input.previous_output).collect()
}

fn is_out_of_coins(result: Result<Transaction, BuilderError>) -> bool {
    matches!(
        result,
        Err(BuilderError::CoinSelection(
            SelectionError::NoUtxosAvailable
                | SelectionError::InsufficientFunds {
                    available: 0,
                    ..
                }
        ))
    )
}

/// Largest first and branch and bound, which falls back to it here, would
/// take the collateral first; a drain takes every coin it is offered.
#[test_case(SelectionStrategy::LargestFirst ; "largest first")]
#[test_case(SelectionStrategy::BranchAndBound ; "branch and bound")]
#[test_case(SelectionStrategy::All ; "drain")]
#[tokio::test]
async fn a_send_spends_the_spare_coin_and_never_the_collateral(strategy: SelectionStrategy) {
    let (mut ctx, _collateral, spare) = registered_wallet(Some(SPARE)).await;

    let tx = send(&mut ctx, DASH, strategy).expect("the spare 5 DASH covers a 1 DASH send");

    assert_eq!(spent(&tx), vec![spare.expect("spare coin")]);
}

#[tokio::test]
async fn a_wallet_holding_only_its_collateral_has_nothing_to_send() {
    let (mut ctx, _collateral, _) = registered_wallet(None).await;

    assert!(is_out_of_coins(send(&mut ctx, DASH, SelectionStrategy::LargestFirst)));
    assert!(ctx.managed_wallet.get_spendable_utxos().is_empty());
    let balance = ctx.managed_wallet.balance();
    assert_eq!(balance.spendable(), 0, "the collateral is not spendable balance");
    assert_eq!(balance.locked(), COLLATERAL);
    assert_eq!(balance.total(), COLLATERAL, "the collateral still counts toward the total");
}

/// The lock comes from the registration, not the amount: the same 1,000 DASH
/// coin is an ordinary coin until a ProRegTx names it.
#[tokio::test]
async fn a_collateral_sized_coin_nobody_registered_is_spendable() {
    let mut ctx = TestWalletContext::new_random();
    let big = receive(&mut ctx, COLLATERAL, 0x01, 100).await;
    receive(&mut ctx, SPARE, 0x02, 100).await;
    ctx.managed_wallet.update_last_processed_height(TIP);

    let tx = send(&mut ctx, DASH, SelectionStrategy::LargestFirst).expect("funded");

    assert_eq!(spent(&tx), vec![big]);
    assert!(ctx.managed_wallet.locked_outpoints().is_empty());
}

/// The wallet holds the owner key, so the ProRegTx is relevant, and the
/// collateral is one of its coins. A rescan can hand over the later block
/// first: the collateral then arrives locked.
#[test_case(true ; "collateral first")]
#[test_case(false ; "registration first")]
#[tokio::test]
async fn the_wallets_own_registration_locks_its_collateral_whichever_arrives_first(
    collateral_first: bool,
) {
    let mut ctx = TestWalletContext::new_random();
    let spare = receive(&mut ctx, SPARE, 0x02, 100).await;
    let collateral_tx = Transaction::dummy(&ctx.receive_address, 0x01..0x02, &[COLLATERAL]);
    let collateral = OutPoint::new(collateral_tx.txid(), 0);
    let registration = own_registration(&mut ctx, collateral, 0xEE);

    let registered = if collateral_first {
        ctx.check_transaction(&collateral_tx, block(100)).await;
        ctx.check_transaction(&registration, block(101)).await
    } else {
        let registered = ctx.check_transaction(&registration, block(101)).await;
        assert!(ctx.managed_wallet.is_outpoint_locked(&collateral), "locked before it arrives");
        ctx.check_transaction(&collateral_tx, block(100)).await;
        registered
    };

    // No separate balance refresh: the checks leave the balance right.
    assert!(registered.is_relevant, "the owner key is the wallet's");
    assert_eq!(registered.locked_outpoints, vec![collateral]);
    assert!(ctx.bip44_account().utxos[&collateral].is_locked);
    assert_eq!(ctx.managed_wallet.balance().locked(), COLLATERAL);
    assert_eq!(ctx.managed_wallet.balance().spendable(), SPARE);
    ctx.managed_wallet.update_last_processed_height(TIP);
    let tx = send(&mut ctx, DASH, SelectionStrategy::LargestFirst).expect("the spare coin");
    assert_eq!(spent(&tx), vec![spare]);
}

/// Holding the collateral is enough: the registration may use keys and fee
/// coins kept elsewhere.
#[tokio::test]
async fn a_registration_in_a_block_locks_a_collateral_the_wallet_holds() {
    let mut ctx = TestWalletContext::new_random();
    let collateral = receive(&mut ctx, COLLATERAL, 0x01, 100).await;

    let registered =
        ctx.check_transaction(&registration(collateral, vec![], 0xEE), block(101)).await;

    // No separate balance refresh: the check leaves the balance right.
    assert!(!registered.is_relevant, "nothing but the collateral ties it to this wallet");
    assert_eq!(registered.locked_outpoints, vec![collateral]);
    assert!(ctx.bip44_account().utxos[&collateral].is_locked);
    assert_eq!(ctx.managed_wallet.balance().locked(), COLLATERAL);
    assert!(is_out_of_coins(send(&mut ctx, DASH, SelectionStrategy::LargestFirst)));
}

/// A registration paying more than `MAX_MONEY` is invalid, so it locks
/// nothing, not even a collateral of the wallet's.
#[tokio::test]
async fn a_registration_beyond_max_money_locks_nothing() {
    let mut ctx = TestWalletContext::new_random();
    let collateral = receive(&mut ctx, COLLATERAL, 0x01, 100).await;
    let oversized = TxOut {
        value: MAX_MONEY + 1,
        script_pubkey: elsewhere().assume_checked().script_pubkey(),
    };

    let registration = registration(collateral, vec![oversized], 0xEE);
    let result = ctx.check_transaction(&registration, block(101)).await;

    assert!(result.locked_outpoints.is_empty());
    assert!(ctx.managed_wallet.locked_outpoints().is_empty());
    assert!(!ctx.bip44_account().utxos[&collateral].is_locked);
}

/// The registration of a masternode that is not this wallet's leaves no
/// entry, so the lock set does not grow with the network's registrations.
#[test_case(false, block(101) ; "naming a coin, in a block")]
#[test_case(true, TransactionContext::Mempool ; "creating its collateral, in the mempool")]
#[test_case(true, block(101) ; "creating its collateral, in a block")]
#[tokio::test]
async fn a_registration_of_another_masternode_locks_nothing(
    creates_collateral: bool,
    context: TransactionContext,
) {
    let mut ctx = TestWalletContext::new_random();
    let held = receive(&mut ctx, COLLATERAL, 0x01, 100).await;
    let registration = if creates_collateral {
        let to_elsewhere = TxOut {
            value: COLLATERAL,
            script_pubkey: elsewhere().assume_checked().script_pubkey(),
        };
        registration(OutPoint::new(Txid::all_zeros(), 0), vec![to_elsewhere], 0xEE)
    } else {
        registration(OutPoint::new(Txid::from_byte_array([0x19; 32]), 0), vec![], 0xEE)
    };

    let result = ctx.check_transaction(&registration, context).await;

    assert!(!result.is_relevant);
    assert!(result.locked_outpoints.is_empty());
    assert!(ctx.managed_wallet.locked_outpoints().is_empty());
    assert!(!ctx.bip44_account().utxos[&held].is_locked);
}

/// A named collateral that arrives after a registration involving nothing
/// else of the wallet's is an ordinary coin: nothing said it would be the
/// wallet's.
#[tokio::test]
async fn a_collateral_arriving_after_a_foreign_registration_is_not_locked() {
    let mut ctx = TestWalletContext::new_random();
    let collateral_tx = Transaction::dummy(&ctx.receive_address, 0x01..0x02, &[COLLATERAL]);
    let collateral = OutPoint::new(collateral_tx.txid(), 0);

    ctx.check_transaction(&registration(collateral, vec![], 0xEE), block(101)).await;
    ctx.check_transaction(&collateral_tx, block(100)).await;

    assert!(!ctx.managed_wallet.is_outpoint_locked(&collateral));
    assert_eq!(ctx.managed_wallet.balance().spendable(), COLLATERAL);
}

#[test_case(&[TransactionContext::Mempool, block(101)] ; "seen in the mempool, then mined")]
#[test_case(&[TransactionContext::Mempool] ; "seen only in the mempool")]
#[test_case(&[TransactionContext::InstantSend(InstantLock::default())] ; "seen instant send locked")]
#[test_case(&[block(101)] ; "first seen mined")]
#[tokio::test]
async fn a_registration_locks_the_collateral_it_creates(sightings: &[TransactionContext]) {
    let mut ctx = TestWalletContext::new_random();
    let to_wallet = TxOut {
        value: COLLATERAL,
        script_pubkey: ctx.receive_address.script_pubkey(),
    };
    let to_elsewhere = TxOut {
        value: DASH,
        script_pubkey: elsewhere().assume_checked().script_pubkey(),
    };
    // A null collateral txid: the collateral is this ProRegTx's output 1.
    let registration =
        registration(OutPoint::new(Txid::all_zeros(), 1), vec![to_elsewhere, to_wallet], 0xEE);
    let collateral = OutPoint::new(registration.txid(), 1);

    let mut reported = Vec::new();
    for context in sightings {
        let result = ctx.check_transaction(&registration, context.clone()).await;
        assert!(result.is_relevant, "the collateral pays this wallet");
        reported.extend(result.locked_outpoints);
        assert!(
            ctx.bip44_account().utxos[&collateral].is_locked,
            "the coin is locked from its first sighting, in {context}"
        );
    }
    ctx.managed_wallet.update_last_processed_height(TIP);

    assert_eq!(reported, vec![collateral], "reported once, when first locked");
    assert_eq!(ctx.managed_wallet.balance().locked(), COLLATERAL);
    assert!(is_out_of_coins(send(&mut ctx, DASH, SelectionStrategy::LargestFirst)));
}

/// A ProRegTx that is not in a block is not a registration yet, so the coin
/// it names stays spendable. An InstantSend lock does not change that.
#[test_case(in_mempool ; "in the mempool")]
#[test_case(instant_locked ; "instant send locked")]
#[tokio::test]
async fn an_unconfirmed_registration_leaves_the_collateral_it_names_unlocked(
    sighting: fn(&Transaction) -> TransactionContext,
) {
    let mut ctx = TestWalletContext::new_random();
    let collateral = receive(&mut ctx, COLLATERAL, 0x01, 100).await;
    ctx.managed_wallet.update_last_processed_height(TIP);
    let registration = registration(collateral, vec![], 0xEE);

    let result = ctx.check_transaction(&registration, sighting(&registration)).await;

    assert!(result.locked_outpoints.is_empty());
    assert!(!ctx.managed_wallet.is_outpoint_locked(&collateral));
    assert!(!ctx.bip44_account().utxos[&collateral].is_locked);
    assert_eq!(ctx.managed_wallet.balance().spendable(), COLLATERAL);
    assert_eq!(ctx.managed_wallet.balance().locked(), 0);
    let tx = send(&mut ctx, DASH, SelectionStrategy::LargestFirst).expect("the coin is spendable");
    assert_eq!(spent(&tx), vec![collateral]);
}

/// The block that confirms a ProRegTx first seen unconfirmed locks the
/// collateral it names.
#[tokio::test]
async fn the_block_holding_a_registration_first_seen_unconfirmed_locks_its_collateral() {
    let mut ctx = TestWalletContext::new_random();
    let collateral = receive(&mut ctx, COLLATERAL, 0x01, 100).await;
    let registration = registration(collateral, vec![], 0xEE);
    let unconfirmed = ctx.check_transaction(&registration, TransactionContext::Mempool).await;
    assert!(unconfirmed.locked_outpoints.is_empty());

    let result = ctx.check_transaction(&registration, block(101)).await;

    assert_eq!(result.locked_outpoints, vec![collateral]);
    assert!(ctx.bip44_account().utxos[&collateral].is_locked);
    assert_eq!(ctx.managed_wallet.balance().locked(), COLLATERAL);
    ctx.managed_wallet.update_last_processed_height(TIP);
    assert!(is_out_of_coins(send(&mut ctx, DASH, SelectionStrategy::LargestFirst)));
}

/// An unconfirmed sighting locks the collateral a ProRegTx creates as that
/// coin arrives, not again once the wallet holds it: an unlock stays until a
/// block holding the ProRegTx locks the coin again.
#[test_case(in_mempool ; "in the mempool")]
#[test_case(instant_locked ; "instant send locked")]
#[tokio::test]
async fn an_unconfirmed_sighting_does_not_relock_a_created_collateral_after_an_unlock(
    sighting: fn(&Transaction) -> TransactionContext,
) {
    let mut ctx = TestWalletContext::new_random();
    let to_wallet = TxOut {
        value: COLLATERAL,
        script_pubkey: ctx.receive_address.script_pubkey(),
    };
    let registration = registration(OutPoint::new(Txid::all_zeros(), 0), vec![to_wallet], 0xEE);
    let collateral = OutPoint::new(registration.txid(), 0);
    let first = ctx.check_transaction(&registration, TransactionContext::Mempool).await;
    assert_eq!(first.locked_outpoints, vec![collateral]);
    assert!(ctx.managed_wallet.unlock_outpoint(&collateral));

    let again = ctx.check_transaction(&registration, sighting(&registration)).await;

    assert!(again.locked_outpoints.is_empty());
    assert!(!ctx.managed_wallet.is_outpoint_locked(&collateral));
    assert_eq!(ctx.managed_wallet.balance().locked(), 0);

    let mined = ctx.check_transaction(&registration, block(101)).await;
    assert_eq!(mined.locked_outpoints, vec![collateral]);
    assert_eq!(ctx.managed_wallet.balance().locked(), COLLATERAL);
}

#[tokio::test]
async fn unlocking_lets_a_send_spend_the_collateral_and_relocking_stops_it_again() {
    let (mut ctx, collateral, _) = registered_wallet(None).await;
    assert!(is_out_of_coins(send(&mut ctx, DASH, SelectionStrategy::LargestFirst)));

    assert!(ctx.managed_wallet.unlock_outpoint(&collateral));
    assert!(!ctx.managed_wallet.unlock_outpoint(&collateral), "already unlocked");
    assert_eq!(ctx.managed_wallet.balance().spendable(), COLLATERAL);
    assert_eq!(ctx.managed_wallet.balance().locked(), 0);
    let tx = send(&mut ctx, DASH, SelectionStrategy::LargestFirst).expect("unlocked");
    assert_eq!(spent(&tx), vec![collateral]);

    assert!(ctx.managed_wallet.lock_outpoint(collateral));
    assert!(!ctx.managed_wallet.lock_outpoint(collateral), "already locked");
    assert_eq!(ctx.managed_wallet.balance().locked(), COLLATERAL);
    assert!(is_out_of_coins(send(&mut ctx, DASH, SelectionStrategy::LargestFirst)));
}

/// Processing the block of a registration again locks its collateral again,
/// also after an `unlock_outpoint`, as Dash Core locks collaterals again when
/// it loads a wallet. Nothing else of the wallet changes on that pass, so the
/// lock alone marks the state modified.
#[tokio::test]
async fn a_rescan_of_the_registration_block_locks_an_unlocked_collateral_again() {
    let (mut ctx, collateral, _) = registered_wallet(None).await;
    assert!(ctx.managed_wallet.unlock_outpoint(&collateral));

    let rescanned =
        ctx.check_transaction(&registration(collateral, vec![], 0xEE), block(101)).await;

    assert_eq!(rescanned.locked_outpoints, vec![collateral]);
    assert_eq!(ctx.managed_wallet.balance().locked(), COLLATERAL);
}

/// Core ties the lock to the masternode list, which only spending the
/// collateral leaves: a revocation keeps the masternode registered, and a new
/// ProRegTx naming the same collateral replaces the registration.
#[tokio::test]
async fn a_revocation_or_a_replacing_registration_keeps_the_collateral_locked() {
    let (mut ctx, collateral, spare) = registered_wallet(Some(SPARE)).await;
    let original = registration(collateral, vec![], 0xEE);

    let revocation = Transaction {
        version: 3,
        lock_time: 0,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([0xEF; 32]), 0),
            ..Default::default()
        }],
        output: Vec::new(),
        special_transaction_payload: Some(TransactionPayload::ProviderUpdateRevocationPayloadType(
            ProviderUpdateRevocationPayload {
                version: 1,
                pro_tx_hash: original.txid(),
                reason: 0,
                inputs_hash: InputsHash::all_zeros(),
                payload_sig: BLSSignature::from([0; 96]),
            },
        )),
    };
    assert!(ctx.check_transaction(&revocation, block(102)).await.locked_outpoints.is_empty());
    assert!(ctx.managed_wallet.is_outpoint_locked(&collateral));

    let replacement = registration(collateral, vec![], 0xF0);
    let replaced = ctx.check_transaction(&replacement, block(103)).await;
    assert!(replaced.locked_outpoints.is_empty(), "already locked, nothing new to report");
    assert!(ctx.managed_wallet.is_outpoint_locked(&collateral));

    ctx.managed_wallet.update_last_processed_height(TIP);
    let tx = send(&mut ctx, DASH, SelectionStrategy::LargestFirst).expect("the spare coin");
    assert_eq!(spent(&tx), vec![spare.expect("spare coin")]);
}

/// A transaction spending `coin` to an address that is not the wallet's.
fn spend_of(coin: OutPoint) -> Transaction {
    Transaction {
        version: 1,
        lock_time: 0,
        input: vec![TxIn {
            previous_output: coin,
            ..Default::default()
        }],
        output: vec![TxOut {
            value: COLLATERAL - 1_000,
            script_pubkey: elsewhere().assume_checked().script_pubkey(),
        }],
        special_transaction_payload: None,
    }
}

/// Only spending the collateral ends a registration. The coin leaves; its
/// entry stays and has nothing to act on, so a spend that is reorged out
/// brings the coin back locked. So does a lock taken while the coin was
/// spent.
#[test_case(true ; "locked before the spend")]
#[test_case(false ; "locked while spent")]
#[tokio::test]
async fn a_spent_coin_comes_back_locked_when_its_spend_is_reorged_out(locked_before: bool) {
    let mut ctx = TestWalletContext::new_random();
    let coin = receive(&mut ctx, COLLATERAL, 0x01, 100).await;
    if locked_before {
        assert!(ctx.managed_wallet.lock_outpoint(coin));
    }
    assert!(ctx.check_transaction(&spend_of(coin), block(150)).await.is_relevant);
    assert!(!ctx.bip44_account().utxos.contains_key(&coin));
    assert_eq!(ctx.managed_wallet.balance().total(), 0);
    if locked_before {
        assert!(ctx.managed_wallet.is_outpoint_locked(&coin), "the entry outlives the coin");
    } else {
        assert!(ctx.managed_wallet.lock_outpoint(coin));
    }

    ctx.managed_wallet.truncate_above(149).expect("no chainlock above the cut");

    assert!(ctx.bip44_account().utxos[&coin].is_locked);
    assert_eq!(ctx.managed_wallet.balance().locked(), COLLATERAL);
    assert_eq!(ctx.managed_wallet.balance().spendable(), 0);
}

#[tokio::test]
async fn a_preview_check_locks_nothing() {
    let mut ctx = TestWalletContext::new_random();
    let collateral = receive(&mut ctx, COLLATERAL, 0x01, 100).await;

    let preview = ctx
        .managed_wallet
        .check_core_transaction(
            &registration(collateral, vec![], 0xEE),
            block(101),
            &mut ctx.wallet,
            false,
            false,
        )
        .await;

    assert!(preview.locked_outpoints.is_empty());
    assert!(!ctx.managed_wallet.is_outpoint_locked(&collateral));
    assert!(!ctx.bip44_account().utxos[&collateral].is_locked);
}

/// Block processing checks each transaction with `update_balance = false` and
/// refreshes the balance once per block. The coin must be locked in between,
/// not only after that refresh.
#[tokio::test]
async fn a_collateral_is_locked_even_before_the_next_balance_refresh() {
    let mut ctx = TestWalletContext::new_random();
    let collateral = receive(&mut ctx, COLLATERAL, 0x01, 100).await;

    let result = ctx
        .managed_wallet
        .check_core_transaction(
            &registration(collateral, vec![], 0xEE),
            block(101),
            &mut ctx.wallet,
            true,
            false,
        )
        .await;

    assert_eq!(result.locked_outpoints, vec![collateral]);
    assert!(ctx.bip44_account().utxos[&collateral].is_locked);
    assert!(ctx.managed_wallet.get_spendable_utxos().is_empty());
}

/// A rescan can hand over the block spending a collateral before the block
/// that funds or registers it. The wallet then keeps the coin aside as spent,
/// and the registration still locks it: a fork that drops the spend brings it
/// back locked.
#[test_case(true ; "a collateral the registration creates")]
#[test_case(false ; "a collateral the registration names")]
#[tokio::test]
async fn a_collateral_seen_spent_first_is_locked_and_comes_back_locked(creates_collateral: bool) {
    let mut ctx = TestWalletContext::new_random();
    let to_wallet = TxOut {
        value: COLLATERAL,
        script_pubkey: ctx.receive_address.script_pubkey(),
    };
    let (collateral, earlier_blocks) = if creates_collateral {
        let registration = registration(OutPoint::new(Txid::all_zeros(), 0), vec![to_wallet], 0xEE);
        (OutPoint::new(registration.txid(), 0), vec![(registration, 100)])
    } else {
        let funding = Transaction::dummy(&ctx.receive_address, 0x01..0x02, &[COLLATERAL]);
        let collateral = OutPoint::new(funding.txid(), 0);
        (collateral, vec![(funding, 100), (registration(collateral, vec![], 0xEE), 101)])
    };
    ctx.check_transaction(&spend_of(collateral), block(150)).await;

    let mut reported = Vec::new();
    for (tx, height) in &earlier_blocks {
        reported.extend(ctx.check_transaction(tx, block(*height)).await.locked_outpoints);
    }

    assert_eq!(reported, vec![collateral]);
    assert!(!ctx.bip44_account().utxos.contains_key(&collateral), "seen spent already");
    ctx.managed_wallet.truncate_above(149).expect("no chainlock above the cut");
    assert!(ctx.bip44_account().utxos[&collateral].is_locked);
    assert_eq!(ctx.managed_wallet.balance().locked(), COLLATERAL);
}

/// A coin kept aside under a spend the wallet recorded counts as held: a
/// registration processed after that spend locks it, and it comes back
/// locked when a fork drops the spend.
#[tokio::test]
async fn a_collateral_under_a_recorded_spend_is_locked_and_comes_back_locked() {
    let mut ctx = TestWalletContext::new_random();
    let collateral = receive(&mut ctx, COLLATERAL, 0x01, 100).await;
    assert!(ctx.check_transaction(&spend_of(collateral), block(150)).await.is_relevant);
    assert!(!ctx.bip44_account().utxos.contains_key(&collateral));

    let registered =
        ctx.check_transaction(&registration(collateral, vec![], 0xEE), block(101)).await;

    assert_eq!(registered.locked_outpoints, vec![collateral]);
    ctx.managed_wallet.truncate_above(149).expect("no chainlock above the cut");
    assert!(ctx.bip44_account().utxos[&collateral].is_locked);
    assert_eq!(ctx.managed_wallet.balance().locked(), COLLATERAL);
}

/// A coin a restored spent-output claim holds back counts as held too: once
/// the claim is released and the funding is processed again, the coin arrives
/// locked.
#[tokio::test]
async fn a_collateral_held_back_by_a_spent_claim_is_locked() {
    let mut ctx = TestWalletContext::new_random();
    let funding = Transaction::dummy(&ctx.receive_address, 0x01..0x02, &[COLLATERAL]);
    let collateral = OutPoint::new(funding.txid(), 0);
    let claimant = Txid::from_byte_array([0x5c; 32]);
    ctx.managed_wallet.restore_spent_outpoints(&[(collateral, Some(claimant))]);
    ctx.check_transaction(&funding, block(100)).await;
    assert!(!ctx.bip44_account().utxos.contains_key(&collateral));

    let registered =
        ctx.check_transaction(&registration(collateral, vec![], 0xEE), block(101)).await;

    assert_eq!(registered.locked_outpoints, vec![collateral]);
    ctx.managed_wallet.abandon_transaction(claimant);
    ctx.check_transaction(&funding, block(100)).await;
    assert!(ctx.bip44_account().utxos[&collateral].is_locked);
    assert_eq!(ctx.managed_wallet.balance().locked(), COLLATERAL);
}

/// A coin locked before it arrives is locked on arrival, also when the check
/// leaves the balance refresh to its caller, as block processing does.
#[tokio::test]
async fn a_coin_locked_ahead_arrives_locked_without_a_balance_refresh() {
    let mut ctx = TestWalletContext::new_random();
    let funding = Transaction::dummy(&ctx.receive_address, 0x01..0x02, &[COLLATERAL]);
    let coin = OutPoint::new(funding.txid(), 0);
    assert!(ctx.managed_wallet.lock_outpoint(coin));

    ctx.managed_wallet
        .check_core_transaction(&funding, block(100), &mut ctx.wallet, true, false)
        .await;

    assert!(ctx.bip44_account().utxos[&coin].is_locked);
    assert!(ctx.managed_wallet.get_spendable_utxos().is_empty());
}

/// Account-level confirmation without wallet views preserves the coin's lock.
#[tokio::test]
async fn confirming_a_transaction_on_one_account_keeps_the_coin_lock() {
    let mut ctx = TestWalletContext::new_random();
    let funding = Transaction::dummy(&ctx.receive_address, 0x01..0x02, &[COLLATERAL]);
    let coin = OutPoint::new(funding.txid(), 0);
    let seen = ctx.check_transaction(&funding, TransactionContext::Mempool).await;
    let account_match = seen.affected_accounts[0].clone();
    assert!(ctx.managed_wallet.lock_outpoint(coin));

    let mut account = ctx
        .managed_wallet
        .accounts
        .get_by_account_type_match_mut(&account_match.account_type_match)
        .expect("BIP44 account");
    account.confirm_transaction_with_observed_spends(
        &funding,
        &account_match,
        block(100),
        TransactionRouter::classify_transaction(&funding),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
    );

    let utxo = &ctx.bip44_account().utxos[&coin];
    assert!(utxo.is_confirmed, "rebuilt from the block");
    assert!(utxo.is_locked);
}

/// A confirmed coin paying `value` to the wallet, as a store hands it back on
/// load; `seed` varies the outpoint.
fn stored_coin(ctx: &TestWalletContext, value: u64, seed: u8) -> Utxo {
    let tx = Transaction::dummy(&ctx.receive_address, seed..seed + 1, &[value]);
    let mut utxo = Utxo::new(
        OutPoint::new(tx.txid(), 0),
        tx.output[0].clone(),
        ctx.receive_address.clone(),
        100,
        false,
    );
    utxo.is_confirmed = true;
    utxo
}

/// A store restores its locks and its coins in either order. With no balance
/// refresh in between, the collateral is already out of reach.
#[test_case(true ; "locks first")]
#[test_case(false ; "coins first")]
fn a_restored_lock_holds_whichever_is_restored_first(locks_first: bool) {
    let mut ctx = TestWalletContext::new_random();
    let collateral = stored_coin(&ctx, COLLATERAL, 0x01);
    let spare = stored_coin(&ctx, SPARE, 0x02);
    let coins = [collateral.clone(), spare.clone()];
    if locks_first {
        ctx.managed_wallet.lock_outpoint(collateral.outpoint);
        ctx.managed_wallet.restore_utxos(&ctx.wallet, coins).expect("restores");
    } else {
        ctx.managed_wallet.restore_utxos(&ctx.wallet, coins).expect("restores");
        ctx.managed_wallet.lock_outpoint(collateral.outpoint);
    }

    let spendable: Vec<OutPoint> =
        ctx.managed_wallet.get_spendable_utxos().into_iter().map(|utxo| utxo.outpoint).collect();
    assert_eq!(spendable, vec![spare.outpoint]);
    let tx = send(&mut ctx, DASH, SelectionStrategy::LargestFirst).expect("the spare coin");
    assert_eq!(spent(&tx), vec![spare.outpoint]);
}

/// A store that puts a coin into an account itself, after locking its
/// outpoint, passes every point where the wallet sets the coin's flag. A send
/// reads the lock set all the same.
#[test]
fn a_send_skips_a_locked_coin_put_into_an_account_directly() {
    let mut ctx = TestWalletContext::new_random();
    let collateral = stored_coin(&ctx, COLLATERAL, 0x01);
    let spare = stored_coin(&ctx, SPARE, 0x02);
    ctx.managed_wallet.lock_outpoint(collateral.outpoint);
    let account = ctx.managed_wallet.first_bip44_managed_account_mut().expect("BIP44 account");
    account.utxos.insert(collateral.outpoint, collateral);
    account.utxos.insert(spare.outpoint, spare.clone());

    let tx = send(&mut ctx, DASH, SelectionStrategy::LargestFirst).expect("the spare coin");

    assert_eq!(spent(&tx), vec![spare.outpoint]);
}

#[test_case(false ; "a set amount")]
#[test_case(true ; "a drain")]
#[tokio::test]
async fn the_asset_lock_builder_skips_the_collateral(drain: bool) {
    let (mut ctx, _collateral, spare) = registered_wallet(Some(SPARE)).await;
    let credit = CreditOutputFunding {
        output: TxOut {
            value: DASH,
            script_pubkey: elsewhere().assume_checked().script_pubkey(),
        },
        funding_type: AssetLockFundingType::AssetLockAddressTopUp,
        identity_index: ChildIndex::ZERO,
    };

    let built = ctx
        .managed_wallet
        .build_asset_lock(
            &ctx.wallet,
            &[AccountTypePreference::BIP44],
            ChildIndex::ZERO,
            vec![credit],
            1000,
            drain,
        )
        .await
        .expect("the spare coin funds the asset lock");

    assert_eq!(spent(&built.transaction), vec![spare.expect("spare coin")]);
}

#[tokio::test]
async fn the_asset_lock_builder_has_nothing_to_lock_from_the_collateral_alone() {
    let (mut ctx, _collateral, _) = registered_wallet(None).await;
    let credit = CreditOutputFunding {
        output: TxOut {
            value: DASH,
            script_pubkey: elsewhere().assume_checked().script_pubkey(),
        },
        funding_type: AssetLockFundingType::AssetLockAddressTopUp,
        identity_index: ChildIndex::ZERO,
    };

    let built = ctx
        .managed_wallet
        .build_asset_lock(
            &ctx.wallet,
            &[AccountTypePreference::BIP44],
            ChildIndex::ZERO,
            vec![credit],
            1000,
            true,
        )
        .await;

    assert!(
        matches!(
            built,
            Err(AssetLockError::Builder(BuilderError::CoinSelection(
                SelectionError::NoUtxosAvailable
            )))
        ),
        "only the collateral is left, and it is locked"
    );
}

/// A ProUpServTx placeholder: special transactions such as provider updates
/// fund their fee through `add_funding`.
fn provider_update_service() -> TransactionPayload {
    TransactionPayload::ProviderUpdateServicePayloadType(ProviderUpdateServicePayload::new(
        Some(0),
        Txid::all_zeros(),
        "127.0.0.1:19999".parse().expect("socket address"),
        ScriptBuf::new(),
        InputsHash::all_zeros(),
        None,
        None,
        None,
        BLSSignature::from([0; 96]),
    ))
}

/// A copy of the collateral cloned before it was locked, or built by the
/// caller, still carries an unlocked flag.
fn stale_copy(ctx: &TestWalletContext, collateral: OutPoint) -> Utxo {
    let mut stale = ctx.bip44_account().utxos[&collateral].clone();
    stale.is_locked = false;
    stale
}

#[tokio::test]
async fn special_transaction_funding_skips_the_collateral_even_when_seeded() {
    let (mut ctx, collateral, spare) = registered_wallet(Some(SPARE)).await;
    let stale = stale_copy(&ctx, collateral);
    let account =
        ctx.wallet.accounts.standard_bip44_accounts.get(&ChildIndex::ZERO).expect("BIP44").clone();
    let funds = ctx
        .managed_wallet
        .accounts
        .standard_bip44_accounts
        .get_mut(&ChildIndex::ZERO)
        .expect("BIP44");

    let (tx, _fee, _reservation) = TransactionBuilder::new()
        .set_current_height(TIP)
        .set_fee_rate(FeeRate::normal())
        .add_inputs([stale])
        .add_funding(funds, &account)
        .set_special_payload(provider_update_service())
        .build_unsigned_reserved()
        .expect("the spare coin pays the fee");

    assert_eq!(spent(&tx), vec![spare.expect("spare coin")]);
}

/// Funding records the coins the account holds locked, and the build drops
/// them just before coin selection, so a copy seeded after the funding call is
/// dropped too. `LargestFirst` would take the 1,000 DASH collateral first.
#[tokio::test]
async fn funding_drops_a_collateral_seeded_after_it() {
    let (mut ctx, collateral, spare) = registered_wallet(Some(SPARE)).await;
    let stale = stale_copy(&ctx, collateral);
    let account =
        ctx.wallet.accounts.standard_bip44_accounts.get(&ChildIndex::ZERO).expect("BIP44").clone();
    let funds = ctx
        .managed_wallet
        .accounts
        .standard_bip44_accounts
        .get_mut(&ChildIndex::ZERO)
        .expect("BIP44");

    let (tx, _fee, _reservation) = TransactionBuilder::new()
        .set_current_height(TIP)
        .set_selection_strategy(SelectionStrategy::LargestFirst)
        .add_funding(funds, &account)
        .add_inputs([stale])
        .add_output(&elsewhere().assume_checked(), DASH)
        .build_unsigned_reserved()
        .expect("the spare coin funds the payment");

    assert_eq!(spent(&tx), vec![spare.expect("spare coin")]);
}

/// The chunked drain path offers only what the caller seeds; a seeded copy of
/// a coin the account holds locked is dropped all the same.
#[tokio::test]
async fn reservation_only_funding_drops_a_collateral_seeded_after_it() {
    let (mut ctx, collateral, _) = registered_wallet(None).await;
    let stale = stale_copy(&ctx, collateral);
    let account =
        ctx.wallet.accounts.standard_bip44_accounts.get(&ChildIndex::ZERO).expect("BIP44").clone();
    let funds = ctx
        .managed_wallet
        .accounts
        .standard_bip44_accounts
        .get_mut(&ChildIndex::ZERO)
        .expect("BIP44");

    let result = TransactionBuilder::new()
        .set_current_height(TIP)
        .set_selection_strategy(SelectionStrategy::All)
        .add_funding_reservation_only(funds, &account)
        .add_inputs([stale])
        .add_output(&elsewhere().assume_checked(), DASH)
        .build_unsigned_reserved();

    assert!(matches!(result, Err(BuilderError::CoinSelection(SelectionError::NoUtxosAvailable))));
}

/// Naming a coin the account holds locked is an error rather than a silent drop.
#[tokio::test]
async fn funding_outpoints_refuses_a_locked_collateral() {
    let (mut ctx, collateral, _) = registered_wallet(None).await;
    let account =
        ctx.wallet.accounts.standard_bip44_accounts.get(&ChildIndex::ZERO).expect("BIP44").clone();
    let funds = ctx
        .managed_wallet
        .accounts
        .standard_bip44_accounts
        .get_mut(&ChildIndex::ZERO)
        .expect("BIP44");

    let result = TransactionBuilder::new().add_funding_outpoints(funds, &account, [collateral]);

    assert!(matches!(result, Err(BuilderError::InvalidData(msg)) if msg.contains("locked")));
}

/// A build that takes only final coins says when coins awaiting finality
/// would fund it. A copy of the locked collateral that is not final yet is no
/// such coin.
#[tokio::test]
async fn a_locked_coin_is_not_reported_as_awaiting_finality() {
    let (mut ctx, collateral, _) = registered_wallet(None).await;
    let mut stale = stale_copy(&ctx, collateral);
    stale.is_confirmed = false;
    let account =
        ctx.wallet.accounts.standard_bip44_accounts.get(&ChildIndex::ZERO).expect("BIP44").clone();
    let funds = ctx
        .managed_wallet
        .accounts
        .standard_bip44_accounts
        .get_mut(&ChildIndex::ZERO)
        .expect("BIP44");

    let result = TransactionBuilder::new()
        .set_current_height(TIP)
        .add_funding(funds, &account)
        .add_inputs([stale])
        .add_output(&elsewhere().assume_checked(), DASH)
        .require_final_inputs()
        .build_unsigned_reserved();

    assert!(matches!(result, Err(BuilderError::CoinSelection(_))), "got {result:?}");
}

#[cfg(feature = "serde")]
#[test]
fn locks_survive_a_serialization_round_trip() {
    let mut info = ManagedWalletInfo::dummy(1);
    let mut account = ManagedCoreFundsAccount::dummy_bip44();
    let collateral = Utxo::dummy(1, COLLATERAL, 100, false, true);
    let spare = Utxo::dummy(2, SPARE, 100, false, true);
    account.utxos.insert(collateral.outpoint, collateral.clone());
    account.utxos.insert(spare.outpoint, spare.clone());
    info.accounts.insert(account).expect("account");
    // Locked before the coin arrives, as when a registration is seen first.
    let arriving = Utxo::dummy(3, COLLATERAL, 100, false, true);
    info.lock_outpoint(collateral.outpoint);
    info.lock_outpoint(arriving.outpoint);

    let json = serde_json::to_string(&info).expect("serialize");
    let mut restored: ManagedWalletInfo = serde_json::from_str(&json).expect("deserialize");

    assert_eq!(restored.locked_outpoints(), info.locked_outpoints());
    restored.update_last_processed_height(TIP);
    let spendable: Vec<OutPoint> =
        restored.get_spendable_utxos().into_iter().map(|utxo| utxo.outpoint).collect();
    assert_eq!(spendable, vec![spare.outpoint]);
    assert_eq!(restored.balance().locked(), COLLATERAL);

    // The lock taken before the coin arrived still applies after the reload.
    let account = restored.first_bip44_managed_account_mut().expect("BIP44 account");
    account.utxos.insert(arriving.outpoint, arriving.clone());
    restored.update_balance();
    assert_eq!(restored.balance().locked(), 2 * COLLATERAL);
    assert_eq!(restored.balance().spendable(), SPARE);
}

/// A snapshot written before the lock set existed loads with no locks.
#[cfg(feature = "serde")]
#[test]
fn a_snapshot_without_locks_loads_with_none() {
    let mut info = ManagedWalletInfo::dummy(2);
    info.lock_outpoint(OutPoint::new(Txid::from_byte_array([0x42; 32]), 0));
    let mut json = serde_json::to_value(&info).expect("serialize");
    json.as_object_mut().expect("object").remove("locked_outpoints").expect("the field");

    let restored: ManagedWalletInfo = serde_json::from_value(json).expect("deserialize");

    assert!(restored.locked_outpoints().is_empty());
}
