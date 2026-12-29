//! A wallet's mixing client: its sessions, what it mixes next, and with which masternode (Core's
//! `CCoinJoinClientManager` and the rest of `CCoinJoinClientSession`,
//! `src/coinjoin/client.cpp`). The transitions of one session are [`crate::client`]'s.
//!
//! [`ClientManager`] owns no wallet and no connection. Each call takes a [`Mixing`]: the wallet
//! ([`MixingWallet`]), the node ([`ClientEnv`]) and the options, and returns what to send and
//! connect to ([`ClientEffect`]).
//!
//! # What the host owes
//!
//! Every loaded wallet has a client from load on, mixing or not. The host calls:
//! - [`ClientManager::check_pending`] every minute, always;
//! - [`ClientManager::maintain`] every second while the node relays transactions;
//! - [`ClientManager::updated_block_tip`] for every block connected after the initial download;
//! - [`QueueManager::check_queue`](crate::queue::QueueManager::check_queue) every second too, once
//!   synced, with [`ClientEnv::adjusted_time`], on the one queue all wallets share: an expired
//!   queue would keep out its masternode's next one;
//! - [`ClientManager::check_disk_space`] of every wallet before it processes a `dsq`;
//! - [`ClientManager::flush`] before it unloads a wallet, stops, or disables the client.
//!
//! One call is one scope of the wallet's lock, taken before the call and released after it, and
//! everything [`ClientEnv`] answers during it comes from one masternode list. [`ClientEnv`] must
//! need no lock that comes before the wallet's. [`ClientManager::maintain`] uses the shared queue
//! inside that scope, while `client_process_dsq` opens one with the queue in use: a host that
//! locks the queue must not take the two locks in both orders.
//!
//! The effects are carried out, in order, only after the wallet has committed the call: an entry
//! names destinations reserved in that very call. When the wallet undoes a call instead, the
//! host drops the effects and [restarts](ClientManager::restart) the client, which it does not
//! flush: its sessions name what the undone call locked and reserved, which the wallet no longer
//! has, and no longer name what that call released, which the wallet has again. What they took in
//! earlier calls is still locked and reserved, and the host releases it before the next call: it
//! lists the client's locks and destinations as they pass through its wallet, sets the list back
//! with the wallet, and then unlocks the coins on it, except the pending ones, and keeps the
//! destinations: each was in an entry that was sent, so a mixing transaction may still pay it. A
//! destination the wallet refuses must not keep the coins locked. The host stops mixing when the
//! wallet takes no more writes, and still owes the release.
//!
//! A funding transaction is the exception: [`MixingWallet::commit_funding`] commits what the call
//! wrote so far and sends the transaction, because the next session of the same pass looks for its
//! outputs. The wallet then undoes only what came after it, and the host sets its list back to that
//! moment: the destinations it reserved for the funding are on the list, and are kept because that
//! transaction pays them. In a call with a write the wallet refused, the host refuses the funding.
//!
//! A wallet method without a result must not fail. A host whose wallet refuses such a write
//! remembers that, and has the wallet undo the call.

use std::collections::BTreeSet;

use dash_p2p_core::{DsAccept, DsComplete, DsEntry, DsStatusUpdate, ProtocolVersion};
use dash_params::Network;
use dash_primitives::{OutPoint, Transaction, TxHash, TxIn, TxOut, TxType};

use crate::client::{
    ClientEntry, ClientSession, CompleteOutcome, FinalTxOutcome, StatusOutcome, TimeoutOutcome,
};
use crate::collateral::{MempoolAccept, is_collateral_valid};
use crate::denom::{
    self, COLLATERAL_AMOUNT, MAX_COLLATERAL_AMOUNT, PROMOTION_RATIO_COUNT, SMALLEST_DENOMINATION,
    STANDARD_DENOMINATIONS,
};
use crate::funding::{
    DenominationTally, FundingBuilder, FundingFees, MAX_OUTPOINTS_PER_ADDRESS, Tally,
    plan_collateral_amounts, plan_denominations,
};
use crate::inouts::CoinView;
use crate::options::ClientOptions;
use crate::pending::{PendingNotice, PendingObservations, PendingWallet};
use crate::pool::{
    AUTO_TIMEOUT_MAX, AUTO_TIMEOUT_MIN, AcceptFlags, ENTRY_MAX_SIZE, FLAG_DEMOTION, FLAG_PROMOTION,
    PoolMessage, PoolState,
};
use crate::queue::JoinableQueues;
use crate::selection::{
    DenominationCounts, GroupFilter, MixingCoins, WalletCoin, anonymizable_balance,
    select_by_denomination, select_denominated_amounts, select_for_promotion, shuffle,
};

/// Seconds a request waits for the connection to its masternode (`CPendingDsaRequest::TIMEOUT`).
pub const PENDING_ACCEPT_TIMEOUT: i64 = 15;
/// Blocks between two successes without `-coinjoinmultisession` (`nMinBlocksToWait`).
const MIN_BLOCKS_TO_WAIT: i32 = 1;
/// Masternodes to try for a new queue in one attempt.
const NEW_QUEUE_TRIES: usize = 10;
/// The random part of the seconds between two attempts to mix.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
const RUN_SPREAD: u32 = (AUTO_TIMEOUT_MAX - AUTO_TIMEOUT_MIN) as u32;
/// `GetMaxPoolAmount()`: the most one entry mixes.
const MAX_POOL_AMOUNT: i64 = STANDARD_DENOMINATIONS[0] * ENTRY_MAX_SIZE as i64;

/// `COINJOIN_KEYS_THRESHOLD_WARNING`: with fewer unused keys than this since the last backup, back
/// up again before mixing.
pub const KEYS_THRESHOLD_WARNING: i64 = 100;
/// `COINJOIN_KEYS_THRESHOLD_STOP`: with fewer than this, stop mixing.
pub const KEYS_THRESHOLD_STOP: i64 = 50;

const NO_MASTERNODES: &str = "No Masternodes detected.";
const NOT_ENOUGH_FUNDS: &str = "Not enough funds to mix.";
const UNCONFIRMED: &str =
    "Found unconfirmed denominated outputs, will wait till they confirm to continue.";
const NO_INPUTS: &str = "Can't mix: no compatible inputs found!";
const CONNECTING: &str = "Trying to connect…";
const NO_QUEUE: &str = "Failed to find mixing queue to join";
const NO_RANDOM_MASTERNODE: &str = "Can't find random Masternode.";
const NO_NEW_QUEUE: &str = "Failed to start a new mixing queue";
const NO_COMPATIBLE_MASTERNODE: &str = "No compatible Masternode found.";
const NO_DESTINATION: &str = "Can't get a new address";

/// The parts of `GetBalance(wallet)` mixing reads.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MixingBalances {
    /// `m_anonymized`.
    pub anonymized: i64,
    /// `m_denominated_trusted`.
    pub denominated_trusted: i64,
    /// `m_denominated_untrusted_pending`.
    pub denominated_untrusted: i64,
}

/// A wallet's automatic backups (`nWalletBackups`, `nKeysLeftSinceAutoBackup`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BackupState {
    /// A descriptor wallet needs none.
    NotNeeded,
    /// 0: turned off.
    Disabled,
    /// -1: the last one failed.
    Failed,
    /// -2: the keypool could not be refilled because the wallet is locked.
    KeypoolNotFilled,
    /// Unused keys left since the last one.
    KeysLeft(i64),
}

/// The transaction the wallet created for a [`FundingBuilder`]'s outputs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreatedFunding {
    /// The signed transaction.
    pub tx: Transaction,
    /// The fee it pays.
    pub fee: i64,
    /// Whether it has a change output.
    pub has_change: bool,
}

/// The wallet as the mixing client uses it (Core's `CWallet`). Unless it
/// [is locked](MixingWallet::is_locked_for_mixing), it reserves and signs, also when it was
/// unlocked for mixing only.
pub trait MixingWallet: PendingWallet {
    /// A destination reserved from the keypool (`ReserveDestination`), neither used nor returned
    /// yet.
    type Destination;

    /// `IsLocked(true)`: the wallet cannot sign, not even for mixing only.
    fn is_locked_for_mixing(&self) -> bool;

    /// `UnlockCoin` in memory only.
    fn unlock_coin(&mut self, outpoint: &OutPoint);

    /// `GetBalance`.
    fn balances(&self) -> MixingBalances;

    /// `AvailableCoinsListUnspent` for a coin type: spendable, unspent, unlocked coins, of
    /// trusted transactions unless `include_unsafe`.
    fn coins(&self, kind: MixingCoins, include_unsafe: bool) -> Vec<WalletCoin>;

    /// `GetRealOutpointCoinJoinRounds` ([`crate::rounds::RoundsCache::real_rounds`]).
    fn rounds(&self, outpoint: &OutPoint) -> i32;

    /// The output of a wallet transaction, spent or not.
    fn wallet_output(&self, outpoint: &OutPoint) -> Option<TxOut>;

    /// `SelectCoinsGroupedByAddresses(.., fSkipUnconfirmed=true, ..)`
    /// ([`crate::selection::group_by_address`]): the coins of trusted transactions, so the
    /// wallet's own unconfirmed change too.
    fn tallies(&self, filter: GroupFilter) -> Vec<Tally>;

    /// `CountInputsWithAmount` of each denomination: every unspent spendable coin, locked ones
    /// too.
    fn denomination_tally(&self) -> DenominationTally;

    /// `GetDenominationCounts`.
    fn denomination_counts(&self) -> DenominationCounts;

    /// `CalculateMaximumSignedTxSize` of a transaction spending these coins to no output, `None`
    /// when the wallet cannot sign for one of them.
    fn signed_size(&self, outpoints: &[OutPoint]) -> Option<u32>;

    /// The fee settings of a funding transaction.
    fn funding_fees(&self) -> FundingFees;

    /// `ReserveDestination::GetReservedDestination(change)`: a new destination and its output
    /// script, `None` when the keypool ran out.
    fn reserve_destination(&mut self, change: bool) -> Option<(Self::Destination, Vec<u8>)>;

    /// `KeepDestination`: it was used.
    fn keep_destination(&mut self, destination: Self::Destination);

    /// `ReturnDestination`: it was not.
    fn return_destination(&mut self, destination: Self::Destination);

    /// `CreateTransaction` spending exactly the tally's coins to `outputs` at the
    /// [`MixingWallet::funding_fees`] rates, change going to the tally's destination (a new one
    /// when the wallet avoids address reuse). Nothing is committed.
    fn create_funding(&mut self, tally: &Tally, outputs: &[TxOut]) -> Option<CreatedFunding>;

    /// `CommitTransaction`: add it to the wallet and broadcast it at once, so that its outputs
    /// are there for the rest of the call. Whether the wallet took it.
    fn commit_funding(&mut self, tx: Transaction) -> bool;

    /// `SignTransaction` of every input with `SIGHASH_ALL`; `None` when one cannot be signed.
    fn sign_transaction(&mut self, tx: &Transaction) -> Option<Transaction>;

    /// Sign the inputs at `indices` of a final mixing transaction with `SIGHASH_ALL |
    /// SIGHASH_ANYONECANPAY`; the signed inputs, or `None` when one cannot be signed.
    fn sign_inputs(&mut self, tx: &Transaction, indices: &[usize]) -> Option<Vec<TxIn>>;

    /// The state of the automatic backups.
    fn backup_state(&self) -> BackupState;

    /// `AutoBackupWallet`; whether mixing may go on, i.e. it reported no error. A host that cannot
    /// back up under the wallet's lock answers `false` and backs up after the call: the next
    /// attempt to mix finds the new [`MixingWallet::backup_state`].
    fn auto_backup(&mut self) -> bool;

    /// `nKeysLeftSinceAutoBackup = 0`.
    fn clear_keys_left(&mut self);
}

/// A masternode of the tip list, as the mixing client reads it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClientMasternode<A> {
    /// `proTxHash`.
    pub pro_tx_hash: TxHash,
    /// `collateralOutpoint`.
    pub collateral: OutPoint,
    /// `nLastPaidHeight`.
    pub last_paid_height: i32,
    /// `netInfo->GetPrimary()`.
    pub address: A,
}

/// The node as the mixing client uses it. The masternode list is the one at the chain tip.
pub trait ClientEnv: CoinView + MempoolAccept {
    /// A masternode's address (Core's `CService`): equal only when the port is too.
    type Address: Clone + Eq;

    /// `GetTime()`, seconds of wall time: the pending coins' times are saved. A session waits
    /// longer when it goes back, so the host answers the wall time at its start plus the
    /// monotonic time since, or at least the largest it has seen.
    fn now(&self) -> i64;

    /// `GetAdjustedTime()`, seconds: what a queue's time is compared to.
    fn adjusted_time(&self) -> i64;

    /// `GetRand(n)`: uniform in `0..n`, for `n >= 1`, from the node's cryptographic generator: it
    /// chooses coins and masternodes. Answers are reduced modulo `n`.
    fn rand_below(&mut self, n: u32) -> u32;

    /// The chain's network.
    fn network(&self) -> Network;

    /// `CMasternodeSync::IsBlockchainSynced()`.
    fn is_synced(&self) -> bool;

    /// `CheckDiskSpace(datadir)`.
    fn has_disk_space(&self) -> bool;

    /// `IsPromotionDemotionActive(chainman)`: V24 is active at the tip.
    fn v24_active_at_tip(&self) -> bool;

    /// `IsPromotionDemotionActive(chainman, true)`: V24 is active in the block after the tip.
    fn v24_active_after_tip(&self) -> bool;

    /// The list's height.
    fn list_height(&self) -> i32;

    /// `GetCounts().enabled()`.
    fn enabled_count(&self) -> i32;

    /// `GetCounts().m_valid_weighted`.
    fn weighted_count(&self) -> i32;

    /// `ForEachMNShared(true, ..)`: the valid masternodes, in the list's order.
    fn valid_masternodes(&self) -> Vec<ClientMasternode<Self::Address>>;

    /// `GetValidMNByCollateral`.
    fn valid_mn_by_collateral(
        &self,
        collateral: &OutPoint,
    ) -> Option<ClientMasternode<Self::Address>>;

    /// `GetMN(pro_tx_hash)`'s address, valid or not.
    fn masternode_address(&self, pro_tx_hash: &TxHash) -> Option<Self::Address>;

    /// `GetUsedMasternodesCount()`.
    fn used_count(&self) -> usize;

    /// `IsUsedMasternode`.
    fn is_used(&self, pro_tx_hash: &TxHash) -> bool;

    /// `AddUsedMasternode`.
    fn add_used(&mut self, pro_tx_hash: &TxHash);

    /// `RemoveUsedMasternodes(count)`: forget the `count` oldest.
    fn remove_used(&mut self, count: usize);

    /// `IsMixingThresholdExceeded(pro_tx_hash, mn_count)`.
    fn is_mixing_threshold_exceeded(&self, pro_tx_hash: &TxHash, mn_count: i32) -> bool;

    /// `CConnman::IsMasternodeOrDisconnectRequested`.
    fn is_masternode_or_disconnect_requested(&self, address: &Self::Address) -> bool;

    /// The version both sides speak with the peer at `address`, when one is connected and its
    /// handshake is complete (`ForNode`, `GetCommonVersion`).
    fn peer_version(&self, address: &Self::Address) -> Option<ProtocolVersion>;
}

/// The wallet, the node and the options of one call.
#[derive(Debug)]
pub struct Mixing<'a, W, E> {
    /// The wallet the manager mixes for.
    pub wallet: &'a mut W,
    /// The node.
    pub env: &'a mut E,
    /// The process's options.
    pub options: &'a ClientOptions,
}

/// Something the node does for the client, in order. A message to a peer that is gone is dropped,
/// as Core's `ForNode` does.
#[derive(Clone, Debug, PartialEq)]
pub enum ClientEffect<A> {
    /// `CConnman::AddPendingMasternode`: connect to this masternode.
    Connect(TxHash),
    /// Send `dsa`.
    Accept {
        /// The masternode.
        peer: A,
        /// The request, with flags for its version.
        accept: DsAccept,
    },
    /// Send `dsi`.
    Entry {
        /// The masternode.
        peer: A,
        /// The entry.
        entry: DsEntry,
    },
    /// Send `dss`.
    SignedInputs {
        /// The masternode.
        peer: A,
        /// Our signed inputs.
        inputs: Vec<TxIn>,
    },
    /// Log this about the coins of finished sessions.
    Pending(PendingNotice),
    /// Log this reason why a session does not begin.
    Idle(&'static str),
}

/// A message a mixing masternode sends its participants.
#[derive(Clone, Debug)]
pub enum SessionMessage {
    /// `dssu`.
    Status(DsStatusUpdate),
    /// `dsf`.
    FinalTx {
        /// The session.
        session_id: i32,
        /// The final transaction.
        tx: Transaction,
    },
    /// `dsc`.
    Complete(DsComplete),
}

/// A conversion between adjacent denominations; the session runs at the smaller one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Rebalance {
    /// Ten coins to one of the next larger denomination.
    Promotion,
    /// One coin of the next larger denomination to ten.
    Demotion,
}

impl Rebalance {
    fn flags(self) -> u8 {
        match self {
            Self::Promotion => FLAG_PROMOTION,
            Self::Demotion => FLAG_DEMOTION,
        }
    }
}

/// `CPendingDsaRequest`: a request waiting for the connection to its masternode.
#[derive(Clone, Debug)]
struct PendingAccept {
    pro_tx_hash: TxHash,
    accept: DsAccept,
    created: i64,
}

/// What the sessions share (the manager's own part of Core's `CCoinJoinClientManager`).
#[derive(Clone, Debug, Default)]
struct Shared {
    block_height: i32,
    last_success_block: i32,
    pending: PendingObservations,
}

/// A non-idle session as `getcoinjoininfo` lists it.
#[derive(Clone, Copy, Debug)]
pub struct SessionInfo<'a, A> {
    /// The masternode, once chosen.
    pub masternode: Option<&'a ClientMasternode<A>>,
    /// The denomination, in duffs.
    pub denomination: i64,
    /// The state.
    pub state: PoolState,
    /// Entries sent.
    pub entries_count: usize,
}

/// `CCoinJoinClientSession`.
#[derive(Debug)]
struct Session<A, D> {
    base: ClientSession,
    masternode: Option<ClientMasternode<A>>,
    pending_accept: Option<PendingAccept>,
    rebalance: Option<Rebalance>,
    rebalance_inputs: Vec<OutPoint>,
    /// `txMyCollateral`: reused by later sessions while it is valid.
    collateral: Option<Transaction>,
    locked: Vec<OutPoint>,
    destinations: Vec<D>,
    /// `strAutoDenomResult`.
    result: String,
}

impl<A, D> Default for Session<A, D> {
    fn default() -> Self {
        Self {
            base: ClientSession::default(),
            masternode: None,
            pending_accept: None,
            rebalance: None,
            rebalance_inputs: Vec::new(),
            collateral: None,
            locked: Vec::new(),
            destinations: Vec::new(),
            result: String::new(),
        }
    }
}

impl<W: MixingWallet, E: ClientEnv> Mixing<'_, W, E> {
    fn rand_below(&mut self, n: u32) -> u32 {
        self.env.rand_below(n) % n
    }

    fn shuffled_coins(&mut self, kind: MixingCoins) -> Vec<WalletCoin> {
        let mut coins = self.wallet.coins(kind, false);
        shuffle(&mut coins, |n| self.env.rand_below(n));
        coins
    }

    /// `HasCollateralInputs(!include_unsafe)`.
    fn has_collateral_coins(&self, include_unsafe: bool) -> bool {
        !self.wallet.coins(MixingCoins::Collateral, include_unsafe).is_empty()
    }

    /// `GetAnonymizableBalance(skip_denominated)`.
    fn anonymizable_balance(&self, skip_denominated: bool) -> i64 {
        let filter = GroupFilter {
            skip_denominated,
            anonymizable: true,
            max_per_address: None,
        };
        anonymizable_balance(&self.wallet.tallies(filter), skip_denominated)
    }

    // Core: coinjoin/client.cpp:1300 WinnersToSkip
    /// Whether `mn` is paid so soon that Core leaves it alone.
    fn is_next_winner(&self, mn: &ClientMasternode<E::Address>) -> bool {
        let to_skip = match self.env.network() {
            Network::Devnet | Network::Regtest => 1,
            Network::Main | Network::Testnet3 => 8,
        };
        i64::from(mn.last_paid_height) + i64::from(self.env.weighted_count())
            < i64::from(self.env.list_height()) + to_skip
    }

    // Core: coinjoin/client.cpp:1264 CCoinJoinClientSession::GetRandomNotUsedMasternode
    fn random_unused_masternode(&mut self) -> Option<ClientMasternode<E::Address>> {
        if usize::try_from(self.env.enabled_count()) == Ok(self.env.used_count()) {
            return None;
        }
        let mut masternodes = self.env.valid_masternodes();
        shuffle(&mut masternodes, |n| self.env.rand_below(n));
        masternodes.into_iter().find(|mn| !self.env.is_used(&mn.pro_tx_hash))
    }

    /// A random masternode to start a queue on, marking the ones it tries used. The error is the
    /// session's result.
    fn new_queue_masternode(&mut self) -> Result<ClientMasternode<E::Address>, &'static str> {
        for _ in 0..NEW_QUEUE_TRIES {
            let mn = self.random_unused_masternode().ok_or(NO_RANDOM_MASTERNODE)?;
            self.env.add_used(&mn.pro_tx_hash);
            if !self.is_next_winner(&mn)
                && !self.env.is_mixing_threshold_exceeded(&mn.pro_tx_hash, self.env.enabled_count())
                && !self.env.is_masternode_or_disconnect_requested(&mn.address)
            {
                return Ok(mn);
            }
        }
        Err(NO_NEW_QUEUE)
    }

    // Core: coinjoin/client.cpp:2151 CCoinJoinClientSession::CreateCollateralTransaction
    fn create_collateral(&mut self) -> Option<Transaction> {
        let coins = self.wallet.coins(MixingCoins::Collateral, false);
        let count = u32::try_from(coins.len()).ok().filter(|n| *n > 0)?;
        let coin = &coins[usize::try_from(self.rand_below(count)).ok()?];

        let value = coin.out.value();
        let output = if value >= COLLATERAL_AMOUNT * 2 {
            let (destination, script) = self.wallet.reserve_destination(true)?;
            self.wallet.keep_destination(destination);
            TxOut::from_duffs(value - COLLATERAL_AMOUNT, script.into())
        } else {
            // Too little for change: all of it is the fee, and the output is an OP_RETURN.
            TxOut::from_duffs(0, vec![0x6a].into())
        };
        let tx = Transaction::new(
            2,
            TxType::Spend,
            vec![unsigned_input(coin.outpoint)],
            vec![output],
            0,
            Vec::new(),
        );
        self.wallet.sign_transaction(&tx)
    }

    /// Reserve the plan's destinations, then create, check and commit its transaction
    /// (`CTransactionBuilder::Commit`).
    fn commit_plan(&mut self, tally: &Tally, plan: &FundingBuilder) -> bool {
        let mut destinations = Vec::with_capacity(plan.outputs().len());
        let mut outputs = Vec::with_capacity(plan.outputs().len());
        for amount in plan.outputs() {
            let Some((destination, script)) = self.wallet.reserve_destination(false) else {
                break;
            };
            destinations.push(destination);
            outputs.push(TxOut::from_duffs(*amount, script.into()));
        }
        let created = if outputs.len() == plan.outputs().len() {
            self.wallet
                .create_funding(tally, &outputs)
                .filter(|c| plan.check_created(c.fee, c.has_change).is_ok())
        } else {
            None
        };
        let committed = created.is_some_and(|c| self.wallet.commit_funding(c.tx));
        for destination in destinations {
            if committed {
                self.wallet.keep_destination(destination);
            } else {
                self.wallet.return_destination(destination);
            }
        }
        committed
    }

    // Core: coinjoin/client.cpp:2196 CCoinJoinClientSession::CreateDenominated
    fn create_denominated(&mut self, to_denominate: i64) -> bool {
        let mut tallies = self.wallet.tallies(GroupFilter {
            skip_denominated: true,
            anonymizable: true,
            max_per_address: Some(MAX_OUTPOINTS_PER_ADDRESS),
        });
        // The largest balances first, for the largest denominations.
        tallies.sort_by_key(|t| std::cmp::Reverse(t.amount));
        let create_collaterals = !self.has_collateral_coins(false);
        let counts = self.wallet.denomination_tally();
        let fees = self.wallet.funding_fees();
        tallies.iter().any(|tally| {
            self.wallet
                .signed_size(&tally.outpoints)
                .and_then(|size| {
                    plan_denominations(
                        tally,
                        size,
                        fees,
                        to_denominate,
                        create_collaterals,
                        counts,
                        self.options,
                    )
                })
                .is_some_and(|plan| self.commit_plan(tally, &plan))
        })
    }

    // Core: coinjoin/client.cpp:2024 CCoinJoinClientSession::MakeCollateralAmounts
    fn make_collateral_amounts(&mut self) -> bool {
        let mut tallies = self.wallet.tallies(GroupFilter {
            skip_denominated: false,
            anonymizable: false,
            max_per_address: Some(MAX_OUTPOINTS_PER_ADDRESS),
        });
        // The smallest balances first, to use up tiny coins; denominated coins last.
        tallies.sort_by_key(|t| t.amount);
        let fees = self.wallet.funding_fees();
        [false, true].into_iter().any(|try_denominated| {
            tallies.iter().any(|tally| {
                self.wallet
                    .signed_size(&tally.outpoints)
                    .and_then(|size| plan_collateral_amounts(tally, size, fees, try_denominated))
                    .is_some_and(|plan| self.commit_plan(tally, &plan))
            })
        })
    }

    /// The conversions the wallet's coins ask for, larger denominations first.
    fn rebalances(&self) -> Vec<(i32, Rebalance)> {
        let counts = self.wallet.denomination_counts();
        let goal = self.options.denoms_goal;
        let mut rebalances = Vec::new();
        for i in 0..STANDARD_DENOMINATIONS.len() - 1 {
            let (larger, smaller) = (1 << i, 1 << (i + 1));
            if counts.should_promote(smaller, larger, goal) {
                rebalances.push((smaller, Rebalance::Promotion));
            }
            if counts.should_demote(larger, smaller, goal) {
                rebalances.push((smaller, Rebalance::Demotion));
            }
        }
        rebalances
    }
}

/// `CTxIn(outpoint)`.
fn unsigned_input(outpoint: OutPoint) -> TxIn {
    TxIn::new(outpoint, Vec::new().into(), u32::MAX)
}

impl<A: Clone + Eq, D> Session<A, D> {
    // Core: coinjoin/client.cpp:177 CCoinJoinClientSession::SetNull
    fn set_null(&mut self, now: i64) {
        self.masternode = None;
        self.pending_accept = None;
        self.rebalance = None;
        self.rebalance_inputs.clear();
        self.base.reset(now);
    }

    // Core: coinjoin/client.cpp:196 CCoinJoinClientSession::UnlockCoins
    fn unlock_coins(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
    ) {
        if !cx.options.enabled {
            return;
        }
        for outpoint in self.locked.drain(..) {
            cx.wallet.unlock_coin(&outpoint);
        }
    }

    fn lock_coin(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        outpoint: OutPoint,
    ) {
        cx.wallet.lock_coin(&outpoint);
        self.locked.push(outpoint);
    }

    /// `UnlockCoins()` and `keyHolderStorage.ReturnAll()`.
    fn release(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
    ) {
        self.unlock_coins(cx);
        for destination in self.destinations.drain(..) {
            cx.wallet.return_destination(destination);
        }
    }

    /// Give up the session: release its coins and destinations, and start over idle.
    fn abandon(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
    ) {
        self.release(cx);
        self.set_null(cx.env.now());
    }

    // Core: coinjoin/client.cpp:304 CCoinJoinClientSession::CheckTimeout
    fn check_timeout(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
    ) {
        let now = cx.env.now();
        match self.base.check_timeout(now) {
            TimeoutOutcome::None => {}
            TimeoutOutcome::Reset => self.set_null(now),
            TimeoutOutcome::TimedOut => self.release(cx),
        }
    }

    // Core: coinjoin/client.cpp:1646 CCoinJoinClientSession::ProcessPendingDsaRequest
    fn process_pending_accept(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        fx: &mut Vec<ClientEffect<A>>,
    ) {
        let Some(pending) = &self.pending_accept else {
            return;
        };
        let now = cx.env.now();
        let Some(peer) = cx.env.masternode_address(&pending.pro_tx_hash) else {
            return self.abandon(cx);
        };
        match cx.env.peer_version(&peer) {
            // It would not read the flags, nor open a session for them.
            Some(version)
                if pending.accept.is_rebalance()
                    && version < ProtocolVersion::COINJOIN_REBALANCE =>
            {
                self.abandon(cx);
            }
            Some(version) => {
                fx.push(ClientEffect::Accept {
                    peer,
                    accept: pending.accept.for_version(version),
                });
                self.base.dsa_sent(now);
                self.pending_accept = None;
            }
            None if now.saturating_sub(pending.created) > PENDING_ACCEPT_TIMEOUT => {
                self.abandon(cx);
            }
            None => {}
        }
    }

    // Core: coinjoin/client.cpp:979 CCoinJoinClientSession::DoAutomaticDenominating
    fn denominate(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        shared: &mut Shared,
        queues: &mut impl JoinableQueues,
        fx: &mut Vec<ClientEffect<A>>,
    ) -> bool {
        if self.base.state != PoolState::Idle {
            return false;
        }
        if cx.env.enabled_count() == 0 && cx.env.network() != Network::Regtest {
            return self.idle(fx, NO_MASTERNODES);
        }

        let target = cx.options.target();
        let balances = cx.wallet.balances();
        let mut to_mix = target - balances.anonymized;
        // Conversions matter most when everything is mixed, so they come before "nothing to do".
        let rebalances = if cx.env.v24_active_at_tip() {
            cx.rebalances()
        } else {
            Vec::new()
        };
        if to_mix < 0 && rebalances.is_empty() {
            return false;
        }

        let mut value_min = SMALLEST_DENOMINATION;
        if !cx.has_collateral_coins(false) {
            value_min += MAX_COLLATERAL_AMOUNT;
        }
        if cx.anonymizable_balance(false) < value_min && rebalances.is_empty() {
            return self.idle(fx, NOT_ENOUGH_FUNDS);
        }

        let denominated = balances.denominated_trusted + balances.denominated_untrusted;
        let to_denominate = target - denominated;
        // Mix one coin more than needed when only larger ones are left.
        if denominated - balances.anonymized > to_mix {
            to_mix += STANDARD_DENOMINATIONS
                .into_iter()
                .take_while(|d| to_mix < *d)
                .last()
                .unwrap_or_default();
        }

        if to_denominate > 0
            && cx.anonymizable_balance(true) >= value_min + COLLATERAL_AMOUNT
            && cx.create_denominated(to_denominate)
        {
            shared.last_success_block = shared.block_height;
        }
        if !cx.has_collateral_coins(false) {
            let made = !cx.has_collateral_coins(true) && cx.make_collateral_amounts();
            if made {
                shared.last_success_block = shared.block_height;
            }
            return made;
        }

        // Whatever the last session left.
        self.abandon(cx);

        if !cx.options.multi_session && balances.denominated_untrusted > 0 {
            return self.idle(fx, UNCONFIRMED);
        }

        let valid = self.collateral.as_ref().is_some_and(|tx| is_collateral_valid(&*cx.env, tx));
        if !valid {
            let Some(tx) = cx.create_collateral() else {
                return false;
            };
            self.collateral = Some(tx);
        }
        let Some(collateral) = self.collateral.clone() else {
            return false;
        };
        for input in collateral.inputs() {
            self.lock_coin(cx, input.prevout());
        }

        // Joining a queue for a conversion is cheap. A new one may wait for participants that
        // never come, so standard mixing goes first.
        for (denom, rebalance) in &rebalances {
            if self.join_queue(cx, queues, fx, to_mix, Some((*denom, *rebalance)), &collateral) {
                return true;
            }
        }
        if to_mix > 0
            && (self.join_queue(cx, queues, fx, to_mix, None, &collateral)
                || self.start_queue(cx, fx, to_mix, &collateral))
        {
            return true;
        }
        for (denom, rebalance) in rebalances {
            if self.start_rebalance_queue(cx, fx, denom, rebalance, &collateral) {
                return true;
            }
        }
        self.fail(NO_COMPATIBLE_MASTERNODE)
    }

    /// [`fail`](Self::fail), and tell the node.
    fn idle(&mut self, fx: &mut Vec<ClientEffect<A>>, result: &'static str) -> bool {
        fx.push(ClientEffect::Idle(result));
        self.fail(result)
    }

    fn fail(&mut self, result: &str) -> bool {
        self.result = result.to_owned();
        false
    }

    // Core: coinjoin/client.cpp:1307 CCoinJoinClientSession::SelectRebalanceInputs
    /// Select and lock the coins of a conversion at session denomination `denom`.
    fn select_rebalance_inputs(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        denom: i32,
        rebalance: Rebalance,
    ) -> bool {
        self.rebalance_inputs.clear();
        let coins = cx.shuffled_coins(MixingCoins::FullyMixed);
        let selected = match rebalance {
            Rebalance::Promotion => select_for_promotion(&coins, denom).unwrap_or_default(),
            Rebalance::Demotion => {
                let larger = denom::larger_adjacent_denom(denom);
                select_by_denomination(&coins, larger, denom::denomination_to_amount(larger))
            }
        };
        for coin in selected {
            self.lock_coin(cx, coin.outpoint);
            self.rebalance_inputs.push(coin.outpoint);
        }
        !self.rebalance_inputs.is_empty()
    }

    // Core: coinjoin/client.cpp:1366 CCoinJoinClientSession::UnlockRebalanceInputs
    fn unlock_rebalance_inputs(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
    ) {
        for outpoint in std::mem::take(&mut self.rebalance_inputs) {
            cx.wallet.unlock_coin(&outpoint);
            self.locked.retain(|locked| *locked != outpoint);
        }
    }

    /// The masternode was chosen: ask for a connection and queue the `dsa`.
    fn connect(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        fx: &mut Vec<ClientEffect<A>>,
        masternode: ClientMasternode<A>,
        denom: i32,
        rebalance: Option<Rebalance>,
        collateral: &Transaction,
    ) -> bool {
        let now = cx.env.now();
        let flags = rebalance.map_or(0, Rebalance::flags);
        self.pending_accept = Some(PendingAccept {
            pro_tx_hash: masternode.pro_tx_hash,
            accept: DsAccept::new(denom, collateral.clone(), Some(flags)),
            created: now,
        });
        fx.push(ClientEffect::Connect(masternode.pro_tx_hash));
        self.masternode = Some(masternode);
        self.rebalance = rebalance;
        self.base.enter_queue(denom, now);
        self.result = CONNECTING.to_owned();
        true
    }

    // Core: coinjoin/client.cpp:1384 CCoinJoinClientSession::JoinExistingQueue
    fn join_queue(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        queues: &mut impl JoinableQueues,
        fx: &mut Vec<ClientEffect<A>>,
        to_mix: i64,
        rebalance: Option<(i32, Rebalance)>,
        collateral: &Transaction,
    ) -> bool {
        if let Some((denom, rebalance)) = rebalance
            && !self.select_rebalance_inputs(cx, denom, rebalance)
        {
            return self.fail(NO_INPUTS);
        }
        let denom_filter = rebalance.map_or(0, |(denom, _)| denom);
        while let Some(queue) = queues.get_queue_item_and_try(cx.env.adjusted_time(), denom_filter)
        {
            let Some(mn) = cx.env.valid_mn_by_collateral(&queue.masternode_outpoint) else {
                continue;
            };
            if cx.is_next_winner(&mn) {
                continue;
            }
            let denom = queue.dsq.denom();
            if rebalance.is_none() {
                let coins = cx.wallet.coins(MixingCoins::ReadyToMix, false);
                if select_by_denomination(&coins, denom, to_mix).is_empty() {
                    continue;
                }
            }
            cx.env.add_used(&mn.pro_tx_hash);
            if cx.env.is_masternode_or_disconnect_requested(&mn.address) {
                continue;
            }
            return self.connect(cx, fx, mn, denom, rebalance.map(|(_, r)| r), collateral);
        }
        self.unlock_rebalance_inputs(cx);
        self.fail(NO_QUEUE)
    }

    // Core: coinjoin/client.cpp:1473 CCoinJoinClientSession::StartNewQueue
    fn start_queue(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        fx: &mut Vec<ClientEffect<A>>,
        to_mix: i64,
        collateral: &Transaction,
    ) -> bool {
        let coins = cx.wallet.coins(MixingCoins::ReadyToMix, false);
        let values = coins.iter().map(|c| c.out.value()).collect();
        let Some(amounts) = select_denominated_amounts(values, to_mix) else {
            return self.fail(NO_INPUTS);
        };
        let mn = match cx.new_queue_masternode() {
            Ok(mn) => mn,
            Err(result) => return self.fail(result),
        };
        let amount = random_amount(cx, &amounts);
        self.connect(cx, fx, mn, denom::amount_to_denomination(amount), None, collateral)
    }

    // Core: coinjoin/client.cpp:1557 CCoinJoinClientSession::StartNewQueue
    fn start_rebalance_queue(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        fx: &mut Vec<ClientEffect<A>>,
        denom: i32,
        rebalance: Rebalance,
        collateral: &Transaction,
    ) -> bool {
        if !self.select_rebalance_inputs(cx, denom, rebalance) {
            return false;
        }
        match cx.new_queue_masternode() {
            Ok(mn) => self.connect(cx, fx, mn, denom, Some(rebalance), collateral),
            Err(result) => {
                self.unlock_rebalance_inputs(cx);
                self.fail(result)
            }
        }
    }

    // Core: coinjoin/client.cpp:1740 CCoinJoinClientSession::SubmitDenominate
    /// The masternode's queue is ready: send our entry.
    fn submit(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        fx: &mut Vec<ClientEffect<A>>,
    ) {
        let prepared = match self.rebalance {
            Some(rebalance) => self.prepare_rebalance(cx, rebalance),
            None => {
                let coins = self.select_standard(cx);
                if coins.is_empty() {
                    return;
                }
                self.prepare_standard(cx, &coins)
            }
        };
        match prepared {
            Ok(entry) => self.send_entry(cx, fx, entry),
            Err(result) => {
                self.result = result.to_owned();
                if self.rebalance.is_some() {
                    // Its coins have been locked since the queue was joined.
                    self.abandon(cx);
                }
            }
        }
    }

    // Core: coinjoin/client.cpp:1816 SelectDenominate
    /// The coins of the session's denomination and their rounds; none when the client was disabled
    /// or the wallet locked meanwhile.
    fn select_standard(
        &self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
    ) -> Vec<(OutPoint, i32)> {
        if !cx.options.enabled || cx.wallet.is_locked_for_mixing() {
            return Vec::new();
        }
        let coins = cx.shuffled_coins(MixingCoins::ReadyToMix);
        select_by_denomination(&coins, self.base.session_denom, MAX_POOL_AMOUNT)
            .into_iter()
            .map(|coin| (coin.outpoint, cx.wallet.rounds(&coin.outpoint)))
            .collect()
    }

    // Core: coinjoin/client.cpp:1841 PrepareDenominate
    /// Up to [`ENTRY_MAX_SIZE`] coins with the same number of rounds, whichever number has the
    /// most of them, each to a new destination.
    fn prepare_standard(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        coins: &[(OutPoint, i32)],
    ) -> Result<ClientEntry, &'static str> {
        let mut best = (0, 0..=cx.options.rounds - 1);
        for rounds in 0..cx.options.rounds + cx.options.random_rounds {
            let count = coins.iter().filter(|(_, r)| *r == rounds).count().min(ENTRY_MAX_SIZE);
            if count > best.0 {
                best = (count, rounds..=rounds);
            }
        }

        let amount = denom::denomination_to_amount(self.base.session_denom);
        let mut entry = ClientEntry {
            inputs: Vec::new(),
            outputs: Vec::new(),
        };
        let matching = coins.iter().filter(|(_, r)| best.1.contains(r)).take(ENTRY_MAX_SIZE);
        for (step, (outpoint, _)) in matching.enumerate() {
            // Leave some out, to vary the number of inputs.
            if step > 0 && cx.rand_below(5) == 0 {
                continue;
            }
            entry.outputs.push(self.new_output(cx, amount)?);
            entry.inputs.push(unsigned_input(*outpoint));
        }
        if entry.inputs.is_empty() {
            return Err("Can't prepare current denominated outputs");
        }
        for input in &entry.inputs {
            self.lock_coin(cx, input.prevout());
        }
        Ok(entry)
    }

    // Core: coinjoin/client.cpp:1898 PreparePromotionEntry, :1958 PrepareDemotionEntry
    fn prepare_rebalance(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        rebalance: Rebalance,
    ) -> Result<ClientEntry, &'static str> {
        let denom = self.base.session_denom;
        let larger = denom::larger_adjacent_denom(denom);
        let (inputs, amount, outputs) = match rebalance {
            Rebalance::Promotion => (PROMOTION_RATIO_COUNT, larger, 1),
            Rebalance::Demotion => (1, denom, PROMOTION_RATIO_COUNT),
        };
        if self.rebalance_inputs.len() != inputs {
            return Err("Invalid rebalance input count");
        }
        if larger == 0 {
            return Err("No larger adjacent denomination");
        }
        for outpoint in &self.rebalance_inputs {
            if cx.wallet.wallet_output(outpoint).is_none() {
                return Err("Rebalance input not found in wallet");
            }
            if cx.wallet.is_spent(outpoint) {
                return Err("Rebalance input has been spent");
            }
        }
        let amount = denom::denomination_to_amount(amount);
        Ok(ClientEntry {
            inputs: self.rebalance_inputs.iter().copied().map(unsigned_input).collect(),
            outputs: (0..outputs).map(|_| self.new_output(cx, amount)).collect::<Result<_, _>>()?,
        })
    }

    /// `keyHolderStorage.AddKey`: an output of `amount` to a new destination.
    fn new_output(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        amount: i64,
    ) -> Result<TxOut, &'static str> {
        let Some((destination, script)) = cx.wallet.reserve_destination(false) else {
            for destination in self.destinations.drain(..) {
                cx.wallet.return_destination(destination);
            }
            return Err(NO_DESTINATION);
        };
        self.destinations.push(destination);
        Ok(TxOut::from_duffs(amount, script.into()))
    }

    // Core: coinjoin/client.cpp:354 CCoinJoinClientSession::SendDenominate
    fn send_entry(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        fx: &mut Vec<ClientEffect<A>>,
        entry: ClientEntry,
    ) {
        let (Some(mn), Some(collateral)) = (&self.masternode, &self.collateral) else {
            return self.abandon(cx);
        };
        if self.base.session_id == 0 || !cx.env.has_disk_space() {
            return self.abandon(cx);
        }
        fx.push(ClientEffect::Entry {
            peer: mn.address.clone(),
            entry: DsEntry::new(entry.inputs.clone(), collateral.clone(), entry.outputs.clone()),
        });
        self.base.entry_sent(entry, cx.env.now());
    }

    // Core: coinjoin/client.cpp:97 CCoinJoinClientSession::ProcessMessage
    fn process_message(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        shared: &mut Shared,
        fx: &mut Vec<ClientEffect<A>>,
        peer: &A,
        message: &SessionMessage,
    ) {
        if self.masternode.as_ref().is_none_or(|mn| mn.address != *peer) {
            return;
        }
        let now = cx.env.now();
        match message {
            SessionMessage::Status(update) => match self.base.process_status_update(update, now) {
                StatusOutcome::Ignored => {}
                StatusOutcome::Accepted(message) | StatusOutcome::Unknown(message) => {
                    self.set_masternode_result(message);
                }
                StatusOutcome::Rejected(message) => {
                    self.set_masternode_result(message);
                    self.release(cx);
                }
            },
            SessionMessage::FinalTx {
                session_id,
                tx,
            } => self.sign_final_tx(cx, fx, peer, *session_id, tx),
            SessionMessage::Complete(message) => {
                if let CompleteOutcome::Completed {
                    message,
                    mixed_inputs,
                } = self.base.process_complete(message, now)
                {
                    self.complete(cx, shared, fx, message, &mixed_inputs);
                }
            }
        }
    }

    fn set_masternode_result(&mut self, message: PoolMessage) {
        self.result = format!("Masternode: {}", message.text());
    }

    // Core: coinjoin/client.cpp:464 CCoinJoinClientSession::SignFinalTransaction
    fn sign_final_tx(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        fx: &mut Vec<ClientEffect<A>>,
        peer: &A,
        session_id: i32,
        tx: &Transaction,
    ) {
        let now = cx.env.now();
        let rebalance_possible = cx.env.v24_active_after_tip();
        let outcome =
            self.base.process_final_tx(&*cx.env, session_id, tx.clone(), rebalance_possible, now);
        let signed = match outcome {
            FinalTxOutcome::WrongSession => return,
            FinalTxOutcome::Refused(_) => None,
            FinalTxOutcome::Sign {
                inputs,
            } => cx.wallet.sign_inputs(tx, &inputs),
        };
        match signed {
            Some(inputs) if !inputs.is_empty() => {
                fx.push(ClientEffect::SignedInputs {
                    peer: peer.clone(),
                    inputs,
                });
                self.base.signed(now);
            }
            _ => self.abandon(cx),
        }
    }

    // Core: coinjoin/client.cpp:634 CCoinJoinClientSession::CompletedTransaction
    fn complete(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        shared: &mut Shared,
        fx: &mut Vec<ClientEffect<A>>,
        message: PoolMessage,
        mixed_inputs: &BTreeSet<OutPoint>,
    ) {
        if message == PoolMessage::MsgSuccess {
            shared.last_success_block = shared.block_height;
            for destination in self.destinations.drain(..) {
                cx.wallet.keep_destination(destination);
            }
            let (mixed, rest) =
                self.locked.drain(..).partition::<Vec<_>, _>(|o| mixed_inputs.contains(o));
            self.locked = rest;
            let notices = shared.pending.add(cx.wallet, &mixed, cx.env.now());
            fx.extend(notices.into_iter().map(ClientEffect::Pending));
        }
        self.abandon(cx);
    }

    // Core: coinjoin/client.cpp:214 CCoinJoinClientSession::GetStatus
    fn status(&self, waiting: bool, progress: u32) -> String {
        let dots = |one: u32, two: u32| match progress {
            p if p <= one => ".",
            p if p <= two => "..",
            _ => "...",
        };
        match self.base.state {
            _ if waiting => self.result.clone(),
            PoolState::Idle => "CoinJoin is idle.".to_owned(),
            PoolState::Queue => {
                format!("Submitted to masternode, waiting in queue {}", dots(30, 50))
            }
            PoolState::AcceptingEntries => self.result.clone(),
            PoolState::Signing if progress <= 40 => "Found enough users, signing…".to_owned(),
            PoolState::Signing => {
                format!("Found enough users, signing ( waiting {} )", dots(50, 60))
            }
            PoolState::Error => format!(
                "CoinJoin request incomplete:{} Will retry…",
                self.base.last_message.map_or("", PoolMessage::text)
            ),
        }
    }
}

/// One of `amounts` at random, larger ones more likely: each is taken with probability one half,
/// from the largest down, over and over.
fn random_amount(
    cx: &mut Mixing<'_, impl MixingWallet, impl ClientEnv>,
    amounts: &BTreeSet<i64>,
) -> i64 {
    // Core has no bound. This one is never reached with a uniform `rand_below`.
    const DRAWS: usize = 256;
    let largest = amounts.last().copied().unwrap_or_default();
    if amounts.len() == 1 {
        return largest;
    }
    amounts
        .iter()
        .rev()
        .cycle()
        .take(DRAWS)
        .find(|_| cx.rand_below(2) == 0)
        .copied()
        .unwrap_or(largest)
}

/// The used masternodes to forget: once more than 90% of the `enabled` ones are used, all but 70%
/// of that. Core multiplies in double precision and truncates.
#[allow(clippy::float_arithmetic, clippy::cast_possible_truncation)]
fn used_to_forget(enabled: i32, used: usize) -> usize {
    let high = (f64::from(enabled) * 0.9) as i32;
    let low = (f64::from(high) * 0.7) as i32;
    let above = |threshold: i32| used.saturating_sub(usize::try_from(threshold).unwrap_or(0));
    if above(high) > 0 {
        above(low)
    } else {
        0
    }
}

/// `CCoinJoinClientManager`: the mixing client of one wallet, whose reserved destinations are `D`
/// and whose masternodes are at `A`.
#[derive(Debug)]
pub struct ClientManager<A, D> {
    sessions: Vec<Session<A, D>>,
    shared: Shared,
    mixing: bool,
    create_auto_backups: bool,
    tick: i64,
    next_run: i64,
    status_progress: u32,
}

impl<A, D> Default for ClientManager<A, D> {
    fn default() -> Self {
        Self {
            sessions: Vec::new(),
            shared: Shared::default(),
            mixing: false,
            create_auto_backups: true,
            tick: 0,
            next_run: AUTO_TIMEOUT_MIN,
            status_progress: 0,
        }
    }
}

impl<A: Clone + Eq, D> ClientManager<A, D> {
    /// `isMixing()`.
    pub fn is_mixing(&self) -> bool {
        self.mixing
    }

    /// `startMixing()`: whether it was stopped.
    pub fn start_mixing(&mut self) -> bool {
        !std::mem::replace(&mut self.mixing, true)
    }

    /// `stopMixing()`. Also for a new keypool (`CWallet::NewKeyPoolCallback`).
    pub fn stop_mixing(&mut self) {
        self.mixing = false;
    }

    /// `disableAutobackups()`: something else makes the backups.
    pub fn disable_auto_backups(&mut self) {
        self.create_auto_backups = false;
    }

    /// `UpdatedBlockTip`: a block was connected after the initial download. Without several
    /// sessions a new client waits for the first.
    pub fn updated_block_tip(&mut self, height: i32) {
        self.shared.block_height = height;
    }

    /// The coins of finished sessions.
    pub fn pending(&self) -> &PendingObservations {
        &self.shared.pending
    }

    // Core: coinjoin/client.cpp:166 CCoinJoinClientManager::resetPool
    /// `resetPool()`: drop every session.
    pub fn reset_pool(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
    ) {
        self.shared.last_success_block = 0;
        for mut session in self.sessions.drain(..) {
            session.abandon(cx);
        }
    }

    // Core: coinjoin/walletman.cpp:196 CJWalletManagerImpl::flushWallet
    /// Drop every session and stop mixing. The options must still enable the client: a disabled
    /// one leaves its coins locked, and a dropped manager its reserved destinations too.
    pub fn flush(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
    ) {
        self.reset_pool(cx);
        self.stop_mixing();
    }

    /// Drop every session without a call to the wallet, which undid the last one or the part after
    /// its last funding. The coins of finished sessions stay pending, and the next check saves them.
    pub fn restart(&mut self) {
        self.sessions.clear();
        self.shared.pending.unsaved();
    }

    // Core: coinjoin/client.cpp:2441 CCoinJoinClientManager::DoMaintenance
    /// The step of every second.
    pub fn maintain(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        queues: &mut impl JoinableQueues,
    ) -> Vec<ClientEffect<A>> {
        let mut fx = Vec::new();
        if !cx.options.enabled || !cx.env.is_synced() {
            return fx;
        }
        self.tick += 1;
        for session in &mut self.sessions {
            if self.mixing {
                session.check_timeout(cx);
            }
        }
        for session in &mut self.sessions {
            session.process_pending_accept(cx, &mut fx);
        }
        if self.tick == self.next_run {
            self.denominate(cx, queues, &mut fx);
            self.next_run = self.tick + AUTO_TIMEOUT_MIN + i64::from(cx.rand_below(RUN_SPREAD));
        }
        fx
    }

    // Core: coinjoin/client.cpp:1214 CCoinJoinClientManager::DoAutomaticDenominating
    /// Start mixing with every idle session, adding one while there are fewer than the options
    /// allow.
    fn denominate(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        queues: &mut impl JoinableQueues,
        fx: &mut Vec<ClientEffect<A>>,
    ) {
        if !self.mixing || cx.wallet.is_locked_for_mixing() {
            return;
        }
        let forget = used_to_forget(cx.env.enabled_count(), cx.env.used_count());
        if forget > 0 {
            cx.env.remove_used(forget);
        }
        if self.sessions.len() < usize::try_from(cx.options.sessions).unwrap_or(0) {
            self.sessions.push(Session::default());
        }
        for i in 0..self.sessions.len() {
            // Checked for each: the one before may have used keys or succeeded.
            if !self.check_backup(cx) || self.is_waiting_for_block(cx) {
                return;
            }
            self.sessions[i].denominate(cx, &mut self.shared, queues, fx);
        }
    }

    // Core: coinjoin/client.cpp:911 CCoinJoinClientManager::CheckAutomaticBackup
    fn check_backup(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
    ) -> bool {
        match cx.wallet.backup_state() {
            BackupState::NotNeeded => true,
            BackupState::Disabled => {
                self.stop_mixing();
                cx.wallet.clear_keys_left();
                false
            }
            BackupState::Failed | BackupState::KeypoolNotFilled => false,
            BackupState::KeysLeft(keys) if keys < KEYS_THRESHOLD_STOP => {
                self.stop_mixing();
                false
            }
            BackupState::KeysLeft(keys) if keys < KEYS_THRESHOLD_WARNING => {
                self.create_auto_backups && cx.wallet.auto_backup()
            }
            BackupState::KeysLeft(_) => true,
        }
    }

    // Core: coinjoin/client.cpp:902 CCoinJoinClientManager::WaitForAnotherBlock
    fn is_waiting_for_block<W>(&self, cx: &Mixing<'_, W, impl ClientEnv>) -> bool {
        !cx.env.is_synced()
            || (!cx.options.multi_session
                && self.shared.block_height - self.shared.last_success_block < MIN_BLOCKS_TO_WAIT)
    }

    // Core: coinjoin/client.cpp:63 CCoinJoinClientManager::ProcessMessage
    /// Before any mixing message, a `dsq` too: without disk space, end all mixing. Whether the
    /// sessions may take the message.
    pub fn check_disk_space(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
    ) -> bool {
        if !cx.options.enabled || !cx.env.is_synced() {
            return false;
        }
        let has_space = cx.env.has_disk_space();
        if !has_space {
            self.flush(cx);
        }
        has_space
    }

    /// A message from the peer at `peer`, the connection's own remote address, never one the peer
    /// reports; only a session mixing on that masternode takes it.
    pub fn process_message(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        peer: &A,
        message: &SessionMessage,
    ) -> Vec<ClientEffect<A>> {
        let mut fx = Vec::new();
        if !self.check_disk_space(cx) {
            return fx;
        }
        for session in &mut self.sessions {
            session.process_message(cx, &mut self.shared, &mut fx, peer, message);
        }
        fx
    }

    // Core: coinjoin/client.cpp:1707 CCoinJoinClientManager::TrySubmitDenominate
    /// The queue of this masternode is ready: the first session waiting on it sends its entry.
    /// `None` when there is no such session
    /// ([`crate::queue::ClientQueueSessions::try_submit_denominate`]).
    pub fn try_submit_denominate(
        &mut self,
        cx: &mut Mixing<'_, impl MixingWallet<Destination = D>, impl ClientEnv<Address = A>>,
        pro_tx_hash: &TxHash,
    ) -> Option<Vec<ClientEffect<A>>> {
        let session = self.sessions.iter_mut().find(|s| {
            s.base.state == PoolState::Queue
                && s.masternode.as_ref().is_some_and(|mn| mn.pro_tx_hash == *pro_tx_hash)
        })?;
        let mut fx = Vec::new();
        session.submit(cx, &mut fx);
        Some(fx)
    }

    // Core: coinjoin/client.cpp:1721 CCoinJoinClientManager::MarkAlreadyJoinedQueueAsTried
    /// [`crate::queue::ClientQueueSessions::is_mixing_on`].
    pub fn is_mixing_on(&self, collateral: &OutPoint) -> bool {
        self.masternodes().any(|mn| mn.collateral == *collateral)
    }

    /// `GetMixingMasternodesInfo`: the masternodes the sessions mix on.
    pub fn masternodes(&self) -> impl Iterator<Item = &ClientMasternode<A>> {
        self.sessions.iter().filter_map(|s| s.masternode.as_ref())
    }

    // Core: coinjoin/walletman.cpp:221 CJWalletManagerImpl::CheckPendingObservations
    /// The step of every minute, whether or not the wallet mixes and the node relays
    /// transactions: unlock the coins of finished sessions once their transaction is seen. `now`
    /// is [`ClientEnv::now`].
    pub fn check_pending<W: PendingWallet>(
        &mut self,
        wallet: &mut W,
        synced: bool,
        now: i64,
    ) -> Vec<PendingNotice> {
        self.shared.pending.check(wallet, synced, now)
    }

    /// `getJsonInfo()["sessions"]`.
    pub fn session_infos(&self) -> impl Iterator<Item = SessionInfo<'_, A>> {
        self.sessions.iter().filter(|s| s.base.state != PoolState::Idle).map(|s| SessionInfo {
            masternode: s.masternode.as_ref(),
            denomination: denom::denomination_to_amount(s.base.session_denom),
            state: s.base.state,
            entries_count: s.base.entries.len(),
        })
    }

    // Core: coinjoin/client.cpp:254 CCoinJoinClientManager::getSessionStatuses
    /// `getSessionStatuses()`. The dots move with every call.
    pub fn session_statuses<W>(&mut self, cx: &Mixing<'_, W, impl ClientEnv>) -> Vec<String> {
        let waiting = self.is_waiting_for_block(cx);
        let mut statuses = Vec::with_capacity(self.sessions.len());
        for session in &self.sessions {
            self.status_progress = (self.status_progress + 10) % 70;
            statuses.push(session.status(waiting, self.status_progress));
        }
        statuses
    }

    // Core: coinjoin/client.cpp:269 CCoinJoinClientManager::getSessionDenoms
    /// `getSessionDenoms()`.
    pub fn session_denoms(&self) -> String {
        if self.sessions.is_empty() {
            return "N/A".to_owned();
        }
        self.sessions
            .iter()
            .map(|s| denom::denomination_to_string(s.base.session_denom) + "; ")
            .collect()
    }
}
