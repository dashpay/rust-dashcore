//! An unlocked transaction spending an input an InstantSend-locked one spends is refused.

use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::{Address, OutPoint, Transaction, TxIn, TxOut, Txid};
use test_case::test_case;

use crate::managed_account::managed_account_trait::ManagedAccountTrait;
use crate::test_utils::{in_block, TestWalletContext};
use crate::transaction_checking::{TransactionContext, WalletTransactionChecker};
use crate::wallet::initialization::WalletAccountCreationOptions;
use crate::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
use crate::wallet::managed_wallet_info::MAX_INSTANT_LOCKED_SPENDS;
use crate::{ChildIndex, Network};

const COIN: u64 = 1_000_000;

fn elsewhere() -> Address {
    Address::dummy(Network::Testnet, 1)
}

fn foreign_coin(id: u8) -> OutPoint {
    OutPoint::new(Txid::from_byte_array([id; 32]), 0)
}

/// Spends `inputs`, paying `value` to each of `addresses`.
fn spend(inputs: &[OutPoint], addresses: &[&Address], value: u64) -> Transaction {
    Transaction {
        version: 2,
        lock_time: 0,
        input: inputs
            .iter()
            .map(|previous_output| TxIn {
                previous_output: *previous_output,
                ..TxIn::default()
            })
            .collect(),
        output: addresses
            .iter()
            .map(|address| TxOut {
                value,
                script_pubkey: address.script_pubkey(),
            })
            .collect(),
        special_transaction_payload: None,
    }
}

fn lock_of(tx: &Transaction) -> InstantLock {
    InstantLock {
        txid: tx.txid(),
        inputs: tx.input.iter().map(|input| input.previous_output).collect(),
        ..InstantLock::default()
    }
}

fn locked(tx: &Transaction) -> TransactionContext {
    TransactionContext::InstantSend(lock_of(tx))
}

fn chain_locked(height: u32) -> TransactionContext {
    let TransactionContext::InBlock(info) = in_block(height) else {
        panic!("a block context");
    };
    TransactionContext::InChainLockedBlock(info)
}

/// A wallet holding one mined coin.
async fn funded() -> (TestWalletContext, OutPoint) {
    let mut ctx = TestWalletContext::new_random();
    let funding = Transaction::dummy(&ctx.receive_address, 0..1, &[COIN]);
    ctx.check_transaction(&funding, in_block(100)).await;
    (ctx, OutPoint::new(funding.txid(), 0))
}

fn change_address(ctx: &mut TestWalletContext) -> Address {
    let xpub = ctx.xpub;
    let account = ctx.managed_wallet.first_bip44_managed_account_mut().unwrap();
    account.next_change_address(Some(&xpub)).unwrap()
}

#[derive(Clone, Copy)]
enum LockArrival {
    WithTheTransaction,
    WithARedelivery,
    Alone,
}

#[test_case(LockArrival::WithTheTransaction, true)]
#[test_case(LockArrival::WithTheTransaction, false; "arrives locked and the spend pays only others")]
#[test_case(LockArrival::WithARedelivery, true)]
#[test_case(LockArrival::Alone, true)]
#[tokio::test]
async fn an_unlocked_spend_of_a_locked_input_is_refused(arrival: LockArrival, pays_us: bool) {
    let (mut ctx, coin) = funded().await;
    let change = change_address(&mut ctx);
    let winner = spend(&[coin], &[&elsewhere(), &change], 400_000);
    if !matches!(arrival, LockArrival::WithTheTransaction) {
        ctx.check_transaction(&winner, TransactionContext::Mempool).await;
    }
    if matches!(arrival, LockArrival::Alone) {
        assert!(ctx.managed_wallet.mark_instant_send_utxos(&winner.txid(), &lock_of(&winner)));
    } else {
        ctx.check_transaction(&winner, locked(&winner)).await;
    }
    let balance = ctx.managed_wallet.balance;
    let utxos = ctx.bip44_account().utxos.clone();

    let payee = if pays_us {
        change_address(&mut ctx)
    } else {
        elsewhere()
    };
    let loser = spend(&[coin], &[&payee], 900_000);
    for update_state in [false, true] {
        let result = ctx
            .managed_wallet
            .check_core_transaction(
                &loser,
                TransactionContext::Mempool,
                &mut ctx.wallet,
                update_state,
                true,
            )
            .await;
        assert_eq!(result.conflicts_with, Some(winner.txid()));
        assert!(!result.is_relevant);
        assert!(result.new_records.is_empty());
    }
    assert!(!ctx.bip44_account().transactions().contains_key(&loser.txid()));
    assert_eq!(ctx.managed_wallet.balance, balance);
    assert_eq!(ctx.bip44_account().utxos, utxos);

    let again = ctx.check_transaction(&winner, TransactionContext::Mempool).await;
    assert_eq!(again.conflicts_with, None, "the winner does not conflict with itself");
}

/// The winner pays only others, and the loser had already taken the coin. The wallet
/// sweeps the loser without recording the winner.
#[tokio::test]
async fn a_swept_spend_is_refused_when_it_is_delivered_again() {
    let (mut ctx, coin) = funded().await;
    let change = change_address(&mut ctx);
    let loser = spend(&[coin], &[&change], 900_000);
    ctx.check_transaction(&loser, TransactionContext::Mempool).await;
    let winner = spend(&[coin], &[&elsewhere()], 900_000);
    let result = ctx.check_transaction(&winner, locked(&winner)).await;
    assert!(!result.is_relevant);
    assert_eq!(result.swept_transactions, vec![loser.txid()]);

    let result = ctx.check_transaction(&loser, TransactionContext::Mempool).await;
    assert_eq!(result.conflicts_with, Some(winner.txid()));
    assert!(!ctx.bip44_account().transactions().contains_key(&loser.txid()));
    assert_eq!(ctx.managed_wallet.balance.total(), 0);
}

/// The ChainLocked transaction takes the locked one's other input, so the coin is free again.
#[test_case(true, false; "recorded winner")]
#[test_case(false, false; "winner that only swept")]
#[test_case(true, true; "recorded winner and a late ChainLock")]
#[test_case(false, true; "winner that only swept and a late ChainLock")]
#[tokio::test]
async fn a_spend_is_taken_once_a_chain_lock_overturned_the_lock(
    recorded: bool,
    late_chain_lock: bool,
) {
    let (mut ctx, coin) = funded().await;
    let change = change_address(&mut ctx);
    let payee = if recorded {
        change
    } else {
        let loser = spend(&[coin], &[&change], 900_000);
        ctx.check_transaction(&loser, TransactionContext::Mempool).await;
        elsewhere()
    };
    let overturned = spend(&[coin, foreign_coin(7)], &[&payee], 800_000);
    let result = ctx.check_transaction(&overturned, locked(&overturned)).await;
    assert_eq!(result.is_relevant, recorded);

    let block_winner = spend(&[foreign_coin(7)], &[&elsewhere()], 1_000);
    let change = change_address(&mut ctx);
    let spend = spend(&[coin], &[&change], 700_000);
    if late_chain_lock {
        ctx.check_transaction(&block_winner, in_block(101)).await;
        let result = ctx.check_transaction(&spend, TransactionContext::Mempool).await;
        assert_eq!(result.conflicts_with, Some(overturned.txid()), "a plain block is not final");
        ctx.managed_wallet.apply_chain_lock(ChainLock::dummy(101));
    } else {
        ctx.check_transaction(&block_winner, chain_locked(101)).await;
    }

    let result = ctx.check_transaction(&spend, TransactionContext::Mempool).await;
    assert_eq!(result.conflicts_with, None);
    assert!(ctx.bip44_account().transactions().contains_key(&spend.txid()));
}

#[tokio::test]
async fn a_locked_spend_of_a_locked_input_is_not_refused() {
    let (mut ctx, coin) = funded().await;
    let change = change_address(&mut ctx);
    let first = spend(&[coin], &[&change], 900_000);
    ctx.check_transaction(&first, locked(&first)).await;

    let second = spend(&[coin], &[&change], 800_000);
    let result = ctx.check_transaction(&second, locked(&second)).await;
    assert_eq!(result.conflicts_with, None);
    assert!(result.is_relevant);
}

/// While the winner is mined, the spend its block recorded guards the coin. A fork that
/// drops the block keeps the locked winner, and the coin stays guarded.
#[test_case(false; "locked before it is mined")]
#[test_case(true; "locked after it is mined")]
#[tokio::test]
async fn a_fork_dropping_the_winners_block_keeps_its_inputs_guarded(late_lock: bool) {
    let (mut ctx, coin) = funded().await;
    let change = change_address(&mut ctx);
    let winner = spend(&[coin], &[&change], 900_000);
    if !late_lock {
        ctx.check_transaction(&winner, locked(&winner)).await;
    }
    ctx.check_transaction(&winner, in_block(101)).await;
    if late_lock {
        ctx.managed_wallet.mark_instant_send_utxos(&winner.txid(), &lock_of(&winner));
    }
    assert!(ctx.managed_wallet.instant_locked_spends.is_empty());

    ctx.managed_wallet.truncate_above(100).expect("no ChainLock");

    let change = change_address(&mut ctx);
    let loser = spend(&[coin], &[&change], 700_000);
    let result = ctx.check_transaction(&loser, TransactionContext::Mempool).await;
    assert_eq!(result.conflicts_with, Some(winner.txid()));
}

/// After the fork the locked winner is an ordinary pending record, so a block can sweep it.
/// The input the block did not take is free again.
#[tokio::test]
async fn a_spend_is_taken_once_a_block_swept_the_reorged_winner() {
    let (mut ctx, coin) = funded().await;
    let change = change_address(&mut ctx);
    let winner = spend(&[coin, foreign_coin(7)], &[&change], 800_000);
    ctx.check_transaction(&winner, locked(&winner)).await;
    let change = change_address(&mut ctx);
    let beaten = spend(&[coin], &[&change], 700_000);
    let child = spend(&[OutPoint::new(beaten.txid(), 0)], &[&change], 600_000);
    for tx in [&beaten, &child] {
        let result = ctx.check_transaction(tx, TransactionContext::Mempool).await;
        assert_eq!(result.conflicts_with, Some(winner.txid()));
    }
    ctx.check_transaction(&winner, in_block(101)).await;
    ctx.managed_wallet.truncate_above(100).expect("no ChainLock");

    let block_winner = spend(&[foreign_coin(7)], &[&elsewhere()], 1_000);
    let result = ctx.check_transaction(&block_winner, in_block(101)).await;
    assert_eq!(result.swept_transactions, vec![winner.txid()]);

    for tx in [&beaten, &child] {
        let result = ctx.check_transaction(tx, TransactionContext::Mempool).await;
        assert_eq!(result.conflicts_with, None);
        assert!(ctx.bip44_account().transactions().contains_key(&tx.txid()));
    }
}

/// The descendants share no input with the locked transaction.
#[tokio::test]
async fn descendants_of_a_refused_spend_are_refused_until_the_lock_is_overturned() {
    let (mut ctx, coin) = funded().await;
    let change = change_address(&mut ctx);
    let winner = spend(&[coin, foreign_coin(7)], &[&change], 950_000);
    ctx.check_transaction(&winner, locked(&winner)).await;
    let balance = ctx.managed_wallet.balance;

    let change = change_address(&mut ctx);
    let refused = spend(&[coin], &[&change], 900_000);
    let child = spend(&[OutPoint::new(refused.txid(), 0)], &[&change], 800_000);
    let grandchild = spend(&[OutPoint::new(child.txid(), 0)], &[&change], 700_000);
    for tx in [&refused, &child, &grandchild] {
        let result = ctx.check_transaction(tx, TransactionContext::Mempool).await;
        assert_eq!(result.conflicts_with, Some(winner.txid()));
        assert!(!ctx.bip44_account().transactions().contains_key(&tx.txid()));
    }
    assert_eq!(ctx.managed_wallet.balance, balance);

    let block_winner = spend(&[foreign_coin(7)], &[&elsewhere()], 1_000);
    ctx.check_transaction(&block_winner, chain_locked(101)).await;
    for tx in [&refused, &child, &grandchild] {
        let result = ctx.check_transaction(tx, TransactionContext::Mempool).await;
        assert_eq!(result.conflicts_with, None);
        assert!(ctx.bip44_account().transactions().contains_key(&tx.txid()));
    }
}

#[tokio::test]
async fn a_preview_names_the_winner_and_changes_nothing() {
    let (mut ctx, coin) = funded().await;
    let change = change_address(&mut ctx);
    let winner = spend(&[coin], &[&change], 900_000);
    ctx.check_transaction(&winner, locked(&winner)).await;
    let refused = spend(&[coin], &[&change], 800_000);
    let child = spend(&[OutPoint::new(refused.txid(), 0)], &[&change], 700_000);
    ctx.check_transaction(&child, TransactionContext::Mempool).await;

    for (tx, expected) in [(&refused, Some(winner.txid())), (&child, None)] {
        let result = ctx
            .managed_wallet
            .check_core_transaction(tx, TransactionContext::Mempool, &mut ctx.wallet, false, false)
            .await;
        assert_eq!(result.conflicts_with, expected);
        assert!(result.swept_transactions.is_empty());
        assert!(ctx.bip44_account().transactions().contains_key(&child.txid()));
    }
}

/// What reaches the wallet: a transaction, unlocked where the name says nothing else, or a
/// change to the chain.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    Winner,
    LockedWinner,
    /// The lock of a winner delivered before.
    LockAlone,
    MinedWinner,
    /// Drops the block of the winner.
    Fork,
    Beaten,
    /// Pays a second account, the only one to record it when its parent is unknown.
    Child,
    Grandchild,
}

/// Delivers `steps` to a wallet whose only coin the winner and the beaten transaction spend, and
/// checks that nothing of the beaten one or its descendants is left in any account.
async fn assert_only_the_winner_stays(steps: &[Step]) {
    let accounts = [ChildIndex::ZERO, ChildIndex::new_const(1)];
    let mut ctx = TestWalletContext::new_random_with_options(
        WalletAccountCreationOptions::BIP44AccountsOnly(accounts.into()),
    );
    let funding = Transaction::dummy(&ctx.receive_address, 0..1, &[COIN]);
    ctx.check_transaction(&funding, in_block(100)).await;
    let coin = OutPoint::new(funding.txid(), 0);
    let change = change_address(&mut ctx);
    let second_xpub = ctx.wallet.accounts.standard_bip44_accounts[&accounts[1]].account_xpub;
    let second = ctx
        .managed_wallet
        .accounts
        .standard_bip44_accounts
        .get_mut(&accounts[1])
        .unwrap()
        .next_receive_address(Some(&second_xpub))
        .unwrap();

    let winner = spend(&[coin], &[&change], 950_000);
    let beaten = spend(&[coin], &[&change], 900_000);
    let child = spend(&[OutPoint::new(beaten.txid(), 0)], &[&second], 800_000);
    let grandchild = spend(&[OutPoint::new(child.txid(), 0)], &[&change], 700_000);
    for step in steps {
        let (tx, context) = match step {
            Step::Winner => (&winner, TransactionContext::Mempool),
            Step::LockedWinner => (&winner, locked(&winner)),
            Step::MinedWinner => (&winner, in_block(101)),
            Step::Beaten => (&beaten, TransactionContext::Mempool),
            Step::Child => (&child, TransactionContext::Mempool),
            Step::Grandchild => (&grandchild, TransactionContext::Mempool),
            Step::LockAlone => {
                ctx.managed_wallet.mark_instant_send_utxos(&winner.txid(), &lock_of(&winner));
                continue;
            }
            Step::Fork => {
                ctx.managed_wallet.truncate_above(100).expect("no ChainLock");
                continue;
            }
        };
        ctx.check_transaction(tx, context).await;
    }

    for account in ctx.managed_wallet.accounts.all_accounts() {
        for tx in [&beaten, &child, &grandchild] {
            assert!(!account.has_transaction(&tx.txid()), "{steps:?}");
        }
    }
    assert_eq!(ctx.managed_wallet.balance.total(), 950_000, "{steps:?}");
}

/// Every order in which the beaten transaction arrives before the winner is mined, and every
/// order without that block.
#[tokio::test]
async fn no_delivery_order_keeps_a_beaten_spend_or_its_descendants() {
    let mut orders = vec![Vec::new()];
    for step in [Step::LockedWinner, Step::Beaten, Step::Child, Step::Grandchild] {
        orders = orders.iter().flat_map(|order| insertions(order, step, 0)).collect();
    }
    for order in orders {
        assert_only_the_winner_stays(&order).await;
        let position = |step| order.iter().position(|other| *other == step).unwrap();
        let mined_from = position(Step::LockedWinner).max(position(Step::Beaten)) + 1;
        for order in insertions(&order, Step::MinedWinner, mined_from) {
            assert_only_the_winner_stays(&order).await;
        }
    }
}

/// `order` with `step` inserted at each position from `first` on.
fn insertions(order: &[Step], step: Step, first: usize) -> Vec<Vec<Step>> {
    (first..=order.len())
        .map(|position| {
            let mut order = order.to_vec();
            order.insert(position, step);
            order
        })
        .collect()
}

#[test_case(&[Step::Beaten, Step::Child, Step::LockedWinner, Step::Child, Step::Grandchild])]
#[test_case(&[Step::Beaten, Step::Winner, Step::LockAlone, Step::Child])]
#[test_case(&[Step::Beaten, Step::Child, Step::Grandchild, Step::MinedWinner])]
#[test_case(&[Step::LockedWinner, Step::Beaten, Step::MinedWinner, Step::Beaten, Step::Child])]
#[test_case(&[Step::LockedWinner, Step::Beaten, Step::MinedWinner, Step::Fork, Step::Child])]
#[tokio::test]
async fn a_repeated_delivery_a_late_lock_or_a_fork_keeps_no_beaten_spend(steps: &[Step]) {
    assert_only_the_winner_stays(steps).await;
}

/// Only the first winner is remembered. Without it, the second lock still refuses the spend.
#[tokio::test]
async fn a_spend_two_locks_beat_is_refused_after_the_first_is_overturned() {
    let mut ctx = TestWalletContext::new_random();
    let funding = Transaction::dummy(&ctx.receive_address, 0..1, &[COIN, COIN]);
    ctx.check_transaction(&funding, in_block(100)).await;
    let coins = [0, 1].map(|vout| OutPoint::new(funding.txid(), vout));
    let change = change_address(&mut ctx);
    let first = spend(&[coins[0], foreign_coin(7)], &[&change], 900_000);
    let second = spend(&[coins[1]], &[&change], 900_000);
    let beaten = spend(&coins, &[&change], 800_000);
    let child = spend(&[OutPoint::new(beaten.txid(), 0)], &[&change], 700_000);
    for winner in [&first, &second] {
        ctx.check_transaction(winner, locked(winner)).await;
    }
    let result = ctx.check_transaction(&beaten, TransactionContext::Mempool).await;
    assert_eq!(result.conflicts_with, Some(first.txid()));

    let block_winner = spend(&[foreign_coin(7)], &[&elsewhere()], 1_000);
    ctx.check_transaction(&block_winner, chain_locked(101)).await;
    ctx.check_transaction(&child, TransactionContext::Mempool).await;
    let result = ctx.check_transaction(&beaten, TransactionContext::Mempool).await;
    assert_eq!(result.conflicts_with, Some(second.txid()));
    for tx in [&beaten, &child] {
        assert!(!ctx.bip44_account().transactions().contains_key(&tx.txid()));
    }
}

/// The child also spends a coin of the wallet. That one is free again, and the output of the
/// refused transaction, which the wallet never held, is not reported.
#[tokio::test]
async fn refusing_a_spend_gives_back_the_coins_its_child_took() {
    let mut ctx = TestWalletContext::new_random();
    let funding = Transaction::dummy(&ctx.receive_address, 0..1, &[COIN, COIN]);
    ctx.check_transaction(&funding, in_block(100)).await;
    let [coin, other_coin] = [0, 1].map(|vout| OutPoint::new(funding.txid(), vout));
    let change = change_address(&mut ctx);
    let winner = spend(&[coin], &[&change], 900_000);
    ctx.check_transaction(&winner, locked(&winner)).await;
    let balance = ctx.managed_wallet.balance;

    let refused = spend(&[coin], &[&change], 800_000);
    let child = spend(&[OutPoint::new(refused.txid(), 0), other_coin], &[&change], 700_000);
    ctx.check_transaction(&child, TransactionContext::Mempool).await;
    assert!(!ctx.bip44_account().utxos.contains_key(&other_coin));

    let result = ctx.check_transaction(&refused, TransactionContext::Mempool).await;
    assert_eq!(result.conflicts_with, Some(winner.txid()));
    assert_eq!(result.swept_transactions, vec![child.txid()]);
    assert_eq!(result.released_outpoints, vec![other_coin]);
    assert!(ctx.bip44_account().utxos.contains_key(&other_coin));
    assert_eq!(ctx.managed_wallet.balance, balance);
}

/// A lock or a block of the beaten transaction disproves the lock of the winner.
#[test_case(true, false; "refused before it is mined")]
#[test_case(true, true; "refused before it is locked")]
#[test_case(false, false; "first seen in a block")]
#[tokio::test]
async fn children_of_a_beaten_spend_that_became_final_are_taken(refused: bool, by_lock: bool) {
    let (mut ctx, coin) = funded().await;
    let change = change_address(&mut ctx);
    let winner = spend(&[coin], &[&change], 900_000);
    ctx.check_transaction(&winner, locked(&winner)).await;
    let beaten = spend(&[coin], &[&change, &change], 400_000);
    let children =
        [0, 1].map(|vout| spend(&[OutPoint::new(beaten.txid(), vout)], &[&change], 300_000));

    if refused {
        let result = ctx.check_transaction(&beaten, TransactionContext::Mempool).await;
        assert_eq!(result.conflicts_with, Some(winner.txid()));
    }
    let context = if by_lock {
        locked(&beaten)
    } else {
        in_block(101)
    };
    ctx.check_transaction(&beaten, context).await;
    for tx in [&children[0], &beaten, &children[1]] {
        let result = ctx.check_transaction(tx, TransactionContext::Mempool).await;
        assert_eq!(result.conflicts_with, None);
        assert!(result.swept_transactions.is_empty());
    }
    for tx in [&beaten, &children[0], &children[1]] {
        assert!(ctx.bip44_account().transactions().contains_key(&tx.txid()));
    }
}

#[tokio::test]
async fn the_locked_spends_the_wallet_remembers_are_bounded() {
    let mut ctx = TestWalletContext::new_random();
    let inputs: Vec<_> = (0..=MAX_INSTANT_LOCKED_SPENDS as u32)
        .map(|vout| OutPoint::new(foreign_coin(7).txid, vout))
        .collect();
    let tx = spend(&inputs, &[&ctx.receive_address], COIN);
    ctx.check_transaction(&tx, locked(&tx)).await;
    assert_eq!(ctx.managed_wallet.instant_locked_spends.len(), MAX_INSTANT_LOCKED_SPENDS);

    let (input, _) = ctx.managed_wallet.instant_locked_spends.last_key_value().unwrap();
    let mut refused = spend(&[*input], &[&ctx.receive_address], COIN);
    for lock_time in 0..=MAX_INSTANT_LOCKED_SPENDS as u32 {
        refused.lock_time = lock_time;
        ctx.check_transaction(&refused, TransactionContext::Mempool).await;
    }
    assert_eq!(ctx.managed_wallet.beaten_transactions.len(), MAX_INSTANT_LOCKED_SPENDS);

    ctx.check_transaction(&tx, in_block(101)).await;
    assert_eq!(ctx.managed_wallet.beaten_transactions.len(), MAX_INSTANT_LOCKED_SPENDS);
    let swept = spend(&[foreign_coin(8)], &[&ctx.receive_address], COIN);
    ctx.check_transaction(&swept, TransactionContext::Mempool).await;
    let winner = spend(&[foreign_coin(8)], &[&ctx.receive_address], COIN - 1);
    let result = ctx.check_transaction(&winner, locked(&winner)).await;
    assert_eq!(result.swept_transactions, vec![swept.txid()]);
    assert_eq!(ctx.managed_wallet.beaten_transactions.len(), MAX_INSTANT_LOCKED_SPENDS);
}
