//! A conflict sweep credits again a coin only the removed loser spent. A coin
//! another recorded spend still takes, or whose funding is gone, stays out.

use dashcore::blockdata::script::ScriptBuf;
use dashcore::blockdata::transaction::special_transaction::asset_lock::AssetLockPayload;
use dashcore::blockdata::transaction::special_transaction::TransactionPayload;
#[cfg(not(feature = "keep-finalized-transactions"))]
use dashcore::ephemerealdata::chain_lock::ChainLock;
use dashcore::ephemerealdata::instant_lock::InstantLock;
use dashcore::{Address, BlockHash, OutPoint, Transaction, TxIn, TxOut, Txid};
use test_case::test_case;

use crate::managed_account::managed_account_ref::ManagedAccountRef;
use crate::managed_account::managed_account_trait::ManagedAccountTrait;
use crate::test_utils::TestWalletContext;
use crate::transaction_checking::{BlockInfo, TransactionContext};
use crate::wallet::managed_wallet_info::wallet_info_interface::WalletInfoInterface;
use crate::ChildIndex;

const A: u64 = 500_000;
const B: u64 = 400_000;

fn block_info(height: u32) -> BlockInfo {
    BlockInfo::new(height, BlockHash::from_byte_array([height as u8; 32]), 1_650_000_000 + height)
}

fn elsewhere() -> ScriptBuf {
    Address::p2pkh(
        &dashcore::PublicKey::from_slice(&[0x02; 33]).expect("pubkey"),
        dashcore::Network::Testnet,
    )
    .script_pubkey()
}

fn spend(inputs: &[OutPoint], value: u64) -> Transaction {
    Transaction {
        version: 2,
        lock_time: value as u32,
        input: inputs
            .iter()
            .map(|previous_output| TxIn {
                previous_output: *previous_output,
                ..Default::default()
            })
            .collect(),
        output: vec![TxOut {
            value,
            script_pubkey: elsewhere(),
        }],
        special_transaction_payload: None,
    }
}

/// A wallet whose receive address a mined funding transaction pays twice, A and B.
async fn funded() -> (TestWalletContext, OutPoint, OutPoint) {
    let mut ctx = TestWalletContext::new_random();
    let funding = Transaction::dummy(&ctx.receive_address, 0..2, &[A, B]);
    ctx.check_transaction(&funding, TransactionContext::InBlock(block_info(100))).await;
    assert_eq!(ctx.managed_wallet.balance.confirmed(), A + B);
    (ctx, OutPoint::new(funding.txid(), 0), OutPoint::new(funding.txid(), 1))
}

#[tokio::test]
async fn a_coin_another_recorded_spend_takes_stays_spent_when_a_loser_is_swept() {
    let (mut ctx, a, b) = funded().await;
    let loser = spend(&[a, b], A + B - 1_000);
    ctx.check_transaction(&loser, TransactionContext::Mempool).await;
    let change = change_address(&mut ctx);
    let mut other = spend(&[b], 100_000);
    other.output.push(TxOut {
        value: B - 101_000,
        script_pubkey: change.script_pubkey(),
    });
    ctx.check_transaction(&other, TransactionContext::Mempool).await;
    assert!(ctx.bip44_account().transactions().contains_key(&other.txid()));

    let winner = spend(&[a], A - 1_000);
    let result = ctx.check_transaction(&winner, TransactionContext::InBlock(block_info(101))).await;
    assert_eq!(result.swept_transactions, vec![loser.txid()]);
    assert!(result.released_outpoints.is_empty(), "the other spend still takes B");
    let account = ctx.bip44_account();
    assert!(account.transactions().contains_key(&other.txid()));
    assert!(!account.utxos.contains_key(&a));
    assert!(!account.utxos.contains_key(&b), "the other spend takes B");
    assert_eq!(ctx.managed_wallet.balance.total(), B - 101_000, "the other spend's change");
}

fn change_address(ctx: &mut TestWalletContext) -> Address {
    let xpub = ctx.xpub;
    ctx.managed_wallet
        .first_bip44_managed_account_mut()
        .expect("account")
        .next_change_address(Some(&xpub))
        .expect("change address")
}

/// L0, in the standard account, loses to W. L2, in the CoinJoin account,
/// spends F:0, which F, a spend of L0's change, paid that account: F dies
/// with L0, so F:0 never existed and is not credited.
#[test_case(true; "l2 also spends an input of w")]
#[test_case(false; "l2 only descends from l0")]
#[tokio::test]
async fn a_coin_whose_funding_the_same_sweep_removed_is_not_credited(l2_loses_an_input: bool) {
    let (mut ctx, a, b) = funded().await;
    let coinjoin_xpub = ctx
        .wallet
        .accounts
        .coinjoin_accounts
        .get(&ChildIndex::ZERO)
        .expect("CoinJoin")
        .account_xpub;
    let coinjoin_address = ctx
        .managed_wallet
        .first_coinjoin_managed_account_mut()
        .expect("managed CoinJoin")
        .next_address(Some(&coinjoin_xpub))
        .expect("CoinJoin address");
    let change = change_address(&mut ctx);

    let mut first = spend(&[a], 100_000);
    first.output.push(TxOut {
        value: A - 101_000,
        script_pubkey: change.script_pubkey(),
    });
    ctx.check_transaction(&first, TransactionContext::Mempool).await;
    let pass_on = Transaction {
        version: 2,
        lock_time: 0,
        input: vec![TxIn {
            previous_output: OutPoint::new(first.txid(), 1),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: A - 102_000,
            script_pubkey: coinjoin_address.script_pubkey(),
        }],
        special_transaction_payload: None,
    };
    ctx.check_transaction(&pass_on, TransactionContext::Mempool).await;
    let passed = OutPoint::new(pass_on.txid(), 0);
    assert!(ctx
        .managed_wallet
        .first_coinjoin_managed_account()
        .unwrap()
        .utxos
        .contains_key(&passed));
    let inputs = [passed, b];
    let second = spend(&inputs[..1 + usize::from(l2_loses_an_input)], A - 200_000);
    ctx.check_transaction(&second, TransactionContext::Mempool).await;

    let winner = spend(&[a, b], A + B - 1_000);
    let result = ctx.check_transaction(&winner, TransactionContext::InBlock(block_info(101))).await;
    for loser in [first.txid(), pass_on.txid(), second.txid()] {
        assert!(result.swept_transactions.contains(&loser));
        for account in ctx.managed_wallet.accounts.all_accounts() {
            assert!(!account.has_transaction(&loser));
        }
    }
    assert!(!result.released_outpoints.contains(&passed), "F:0 never existed");
    let coinjoin = ctx.managed_wallet.first_coinjoin_managed_account().unwrap();
    assert!(!coinjoin.utxos.contains_key(&passed), "F:0 never existed");
    assert_eq!(ctx.managed_wallet.balance.total(), 0);
}

/// An asset lock credits our identity key and spends a coin that is not ours and one whose
/// funding arrives later, so only the identity account records it. It goes when it loses to W,
/// or when its parent L does, and the later coin is reported released.
#[test_case(true; "its parent loses")]
#[test_case(false; "it shares an input with w")]
#[tokio::test]
async fn an_asset_lock_only_the_identity_account_holds_is_swept(built_on_a_loser: bool) {
    let (mut ctx, a, _) = funded().await;
    let xpub = ctx.wallet.accounts.identity_registration.as_ref().expect("account").account_xpub;
    let identity_address = ctx
        .managed_wallet
        .identity_registration_managed_account_mut()
        .expect("managed account")
        .next_address(Some(&xpub))
        .expect("identity address");

    let foreign = OutPoint::new(Txid::from_byte_array([9; 32]), 0);
    let (input, contested) = if built_on_a_loser {
        let loser = spend(&[a], A - 1_000);
        ctx.check_transaction(&loser, TransactionContext::Mempool).await;
        (OutPoint::new(loser.txid(), 0), a)
    } else {
        (foreign, foreign)
    };
    let late_funding = Transaction::dummy(&ctx.receive_address, 2..3, &[B]);
    let late = OutPoint::new(late_funding.txid(), 0);
    let credited = A - 2_000;
    let mut asset_lock = spend(&[input, late], credited);
    asset_lock.version = 3;
    asset_lock.output[0].script_pubkey = ScriptBuf::new_op_return(&[]);
    asset_lock.special_transaction_payload =
        Some(TransactionPayload::AssetLockPayloadType(AssetLockPayload {
            version: 1,
            credit_outputs: vec![TxOut {
                value: credited,
                script_pubkey: identity_address.script_pubkey(),
            }],
        }));
    ctx.check_transaction(&asset_lock, TransactionContext::Mempool).await;
    let is_held = |account: &ManagedAccountRef| account.has_transaction(&asset_lock.txid());
    let holders: Vec<_> =
        ctx.managed_wallet.accounts.all_accounts().into_iter().filter(is_held).collect();
    assert_eq!(holders.len(), 1);
    assert!(holders[0].as_funds().is_none(), "only the identity account holds it");
    ctx.check_transaction(&late_funding, TransactionContext::InBlock(block_info(100))).await;

    let winner = spend(&[contested], A - 3_000);
    let result = ctx.check_transaction(&winner, TransactionContext::InBlock(block_info(101))).await;
    assert!(result.swept_transactions.contains(&asset_lock.txid()));
    assert_eq!(result.released_outpoints, vec![late], "only the asset lock spent it");
    assert!(ctx.bip44_account().utxos.contains_key(&late));
    assert!(!ctx.managed_wallet.accounts.all_accounts().iter().any(is_held));
}

/// F is in a block no ChainLock covers, and a pending L spends F:0 and
/// another coin Z. A fork drops F's block; W then beats L on Z. F:0 is
/// gone with F, so it is not credited.
#[tokio::test]
async fn a_coin_whose_funding_a_fork_dropped_is_not_credited_when_its_spend_loses() {
    let mut ctx = TestWalletContext::new_random();
    let other_funding = Transaction::dummy(&ctx.receive_address, 2..3, &[B]);
    ctx.check_transaction(&other_funding, TransactionContext::InBlock(block_info(90))).await;
    let funding = Transaction::dummy(&ctx.receive_address, 0..1, &[A]);
    ctx.check_transaction(&funding, TransactionContext::InBlock(block_info(100))).await;
    let (coin, z) = (OutPoint::new(funding.txid(), 0), OutPoint::new(other_funding.txid(), 0));
    let loser = spend(&[coin, z], A + B - 1_000);
    ctx.check_transaction(&loser, TransactionContext::Mempool).await;

    ctx.managed_wallet.truncate_above(99).expect("no ChainLock");
    assert!(!ctx.bip44_account().transactions().contains_key(&funding.txid()));

    let winner = spend(&[z], B - 1_000);
    let lock = InstantLock {
        txid: winner.txid(),
        inputs: vec![z],
        ..InstantLock::default()
    };
    let result = ctx.check_transaction(&winner, TransactionContext::InstantSend(lock)).await;
    assert_eq!(result.swept_transactions, vec![loser.txid()]);
    assert!(!ctx.bip44_account().utxos.contains_key(&coin), "F is gone");
    assert_eq!(ctx.managed_wallet.balance.total(), 0);
}

/// A wallet whose receive address an unconfirmed funding F pays twice, A and B, with a pending
/// L spending both. Returns F and the two coins.
async fn pending_spend_of_an_unconfirmed_funding(
) -> (TestWalletContext, Transaction, OutPoint, OutPoint) {
    let mut ctx = TestWalletContext::new_random();
    let funding = Transaction::dummy(&ctx.receive_address, 0..2, &[A, B]);
    ctx.check_transaction(&funding, TransactionContext::Mempool).await;
    let (a, b) = (OutPoint::new(funding.txid(), 0), OutPoint::new(funding.txid(), 1));
    ctx.check_transaction(&spend(&[a, b], A + B - 1_000), TransactionContext::Mempool).await;
    (ctx, funding, a, b)
}

/// Beats the pending spend of `coin` with an InstantSend-locked spend of it.
async fn beat_with_a_locked_spend(ctx: &mut TestWalletContext, coin: OutPoint) {
    let winner = spend(&[coin], A - 1_000);
    let lock = InstantLock {
        txid: winner.txid(),
        inputs: vec![coin],
        ..InstantLock::default()
    };
    let result = ctx.check_transaction(&winner, TransactionContext::InstantSend(lock)).await;
    assert_eq!(result.swept_transactions.len(), 1);
}

/// A ChainLocked spend beats an InstantSend-locked one, also when that is the only transaction
/// the account holds unconfirmed.
#[tokio::test]
async fn a_chain_locked_spend_beats_the_only_unconfirmed_one_with_a_lock() {
    let (mut ctx, a, b) = funded().await;
    let loser = spend(&[a, b], A + B - 1_000);
    let lock = InstantLock {
        txid: loser.txid(),
        inputs: vec![a, b],
        ..InstantLock::default()
    };
    ctx.check_transaction(&loser, TransactionContext::InstantSend(lock)).await;

    let winner = spend(&[a], A - 1_000);
    let block = TransactionContext::InChainLockedBlock(block_info(101));
    let result = ctx.check_transaction(&winner, block).await;
    assert_eq!(result.swept_transactions, vec![loser.txid()]);
    assert!(ctx.bip44_account().utxos.contains_key(&b), "only the loser spent B");
}

/// F's lock arrives after L took F:1. When W beats L, F:1 is credited as locked, as F is now.
#[tokio::test]
async fn a_coin_given_back_takes_its_fundings_lock_as_it_is_now() {
    let (mut ctx, funding, a, b) = pending_spend_of_an_unconfirmed_funding().await;
    let funding_lock = InstantLock {
        txid: funding.txid(),
        inputs: funding.input.iter().map(|input| input.previous_output).collect(),
        ..InstantLock::default()
    };
    ctx.check_transaction(&funding, TransactionContext::InstantSend(funding_lock)).await;

    beat_with_a_locked_spend(&mut ctx, a).await;
    let restored = ctx.bip44_account().utxos.get(&b).expect("only the loser spent B");
    assert!(restored.is_instantlocked, "F is locked now");
    assert!(!restored.is_confirmed);
}

/// F is neither locked nor mined when W beats L, so F:1 may never exist and is not credited.
/// It is once F is mined.
#[tokio::test]
async fn a_coin_of_an_unsettled_funding_waits_for_the_funding() {
    let (mut ctx, funding, a, b) = pending_spend_of_an_unconfirmed_funding().await;

    beat_with_a_locked_spend(&mut ctx, a).await;
    assert!(!ctx.bip44_account().utxos.contains_key(&b), "F is not settled");

    ctx.check_transaction(&funding, TransactionContext::InBlock(block_info(100))).await;
    let restored = ctx.bip44_account().utxos.get(&b).expect("F is mined");
    assert!(restored.is_confirmed);
}

/// Two pending spends take F:2. F is mined and ChainLocked, which leaves a newer copy of the
/// coin under one of them, and then both lose. The coin comes back at F's height whichever
/// spend held which copy.
#[cfg(not(feature = "keep-finalized-transactions"))]
#[tokio::test]
async fn a_coin_two_losers_spent_comes_back_at_its_fundings_height() {
    let mut ctx = TestWalletContext::new_random();
    let funding = Transaction::dummy(&ctx.receive_address, 0..3, &[A, A, B]);
    ctx.check_transaction(&funding, TransactionContext::Mempool).await;
    let [x, y, shared] = [0, 1, 2].map(|vout| OutPoint::new(funding.txid(), vout));
    let (one, other) = (spend(&[x, shared], A), spend(&[y, shared], A + 1));
    // The copy mined later is held under the lower txid, so the higher one takes the coin.
    let (first, second) = if one.txid() > other.txid() {
        (one, other)
    } else {
        (other, one)
    };
    ctx.check_transaction(&first, TransactionContext::Mempool).await;
    ctx.check_transaction(&second, TransactionContext::Mempool).await;
    assert!(ctx.bip44_account().transactions().contains_key(&second.txid()));

    ctx.check_transaction(&funding, TransactionContext::InBlock(block_info(100))).await;
    ctx.managed_wallet.apply_chain_lock(ChainLock::dummy(100));
    let winner = spend(&[x, y], 2 * A - 1_000);
    let result = ctx
        .check_transaction(&winner, TransactionContext::InChainLockedBlock(block_info(101)))
        .await;
    assert_eq!(result.swept_transactions.len(), 2);
    let restored = ctx.bip44_account().utxos.get(&shared).expect("only the losers spent it");
    assert!(restored.is_confirmed);
    assert_eq!(restored.height, 100);
}
