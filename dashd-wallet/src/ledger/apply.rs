use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;

use dash_consensus::primitives::{OutPoint, Transaction, TxHash, TxIn};
use dash_consensus::{Amount, Tx, TxRef};
use dash_p2p::rng::FastRandom;
use dashd_wallet_api::{
    AddressPurpose, BlockInfo, BlockKey, ChangeType, IsMine, MEMPOOL_EXPIRY, MempoolRemovalReason,
    TxNotice, TxState, WalletChain, WalletError, WalletTx,
};
use rusqlite::Connection;

use super::{Entry, Ledger, NO_HEIGHT, Sent, is_unconfirmed, rows};
use crate::Result;
use crate::coins::time_of;
use crate::state::WalletState;
use crate::stored::LoadError;

const INACTIVE: TxState = TxState::Inactive {
    abandoned: false,
};

/// Where a transaction was seen: Core's `SyncTxState`.
#[derive(Clone, Copy)]
pub(crate) enum Seen {
    Block {
        key: BlockKey,
        time: i64,
        /// The latest time of the block and its ancestors.
        max_time: i64,
        pos: u32,
        /// `rescanning_old_block`: a scan reads the block, long after it came.
        old: bool,
    },
    Mempool,
    /// It left its block or the mempool, or the wallet made it.
    Nowhere,
}

impl Seen {
    pub fn block(block: &BlockInfo, pos: u32, old: bool) -> Seen {
        Seen::Block {
            key: block.key,
            time: block.time,
            max_time: block.max_time,
            pos,
            old,
        }
    }

    fn state(self) -> TxState {
        match self {
            Seen::Block {
                key,
                pos,
                ..
            } => TxState::Confirmed {
                block: key.hash,
                height: key.height,
                pos,
            },
            Seen::Mempool => TxState::InMempool,
            Seen::Nowhere => INACTIVE,
        }
    }
}

/// A transaction to submit once the write that queued it is committed.
#[derive(Clone, Copy)]
pub(crate) struct Broadcast {
    pub txid: TxHash,
    pub relay: bool,
    /// By `ResubmitWalletTransactions`.
    pub again: bool,
}

/// Core's `TxStateString`.
// Core: wallet/transaction.h:33-59, :120
struct Text<'a>(&'a TxState);

impl fmt::Display for Text<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            TxState::Confirmed {
                block,
                height,
                pos,
            } => write!(f, "Confirmed (block={block}, height={height}, index={pos})"),
            TxState::InMempool => f.write_str("InMempool"),
            TxState::Conflicted {
                block,
                height,
            } => write!(f, "Conflicted (block={block}, height={height})"),
            TxState::Inactive {
                abandoned,
            } => write!(f, "Inactive (abandoned={})", u8::from(*abandoned)),
        }
    }
}

/// `IsEquivalentTo`: only the scriptSigs differ.
// Core: wallet/transaction.cpp:8
fn is_equivalent(a: &TxRef, b: &TxRef) -> bool {
    let unsigned = |tx: &TxRef| {
        let raw = tx.raw();
        let inputs = raw.inputs().iter();
        let inputs = inputs.map(|i| TxIn::new(i.prevout(), Vec::new().into(), i.sequence()));
        Tx::new(Transaction::new(
            raw.version(),
            raw.tx_type(),
            inputs.collect(),
            raw.outputs().clone(),
            raw.lock_time(),
            raw.extra_payload().clone(),
        ))
        .txid()
    };
    unsigned(a) == unsigned(b)
}

impl Ledger {
    /// Reads the rows. The wallet is as of `last`, from where its load goes on: a confirmation or
    /// a conflict in a block above it, or in one that is no longer active, is not there yet. Without
    /// a chain the stored states stay.
    // Core: wallet/wallet.cpp:1193-1235
    pub fn load(
        conn: &Connection,
        chain: &dyn WalletChain,
        last: Option<BlockKey>,
    ) -> std::result::Result<Ledger, LoadError> {
        let mut txs = rows::read(conn)?;
        let has_chain = chain.tip().is_some();
        let mut heights = HashMap::new();
        for entry in txs.values_mut() {
            let (TxState::Confirmed {
                block,
                height,
                ..
            }
            | TxState::Conflicted {
                block,
                height,
            }) = &mut entry.tx.state
            else {
                continue;
            };
            if !has_chain {
                *height = NO_HEIGHT;
                continue;
            }
            let found = *heights.entry(*block).or_insert_with(|| {
                let found = chain.find_block(block).filter(|found| found.in_active_chain)?;
                last.filter(|last| found.key.height <= last.height).map(|_| found.key.height)
            });
            match found {
                Some(found) => *height = found,
                None => entry.tx.state = INACTIVE,
            }
        }
        // The file has the counter, unless it is damaged.
        let past = txs.values().map(|entry| entry.tx.order_pos.saturating_add(1)).max();
        let mut ledger = Ledger {
            next_position: rows::next_position(conn)?.max(past.unwrap_or(0)),
            ..Ledger::default()
        };
        for (txid, entry) in &txs {
            ledger.ordered.insert((entry.tx.order_pos, *txid));
        }
        ledger.txs = txs;
        let spends: Vec<_> = ledger.ordered().flat_map(spends_of).collect();
        for (outpoint, txid) in spends {
            ledger.spend(outpoint, txid);
        }
        let shared = ledger.spends.iter().filter(|(_, spenders)| spenders.len() > 1);
        let shared: Vec<_> = shared.map(|(outpoint, _)| *outpoint).collect();
        for outpoint in shared {
            for entry in ledger.copies(&outpoint) {
                ledger.put(entry);
            }
        }
        Ok(ledger)
    }

    /// The transactions that spend `outpoint` and differ from the oldest that does only in their
    /// signatures, with what the user wrote on that one.
    // Core: wallet/wallet.cpp:748
    fn copies(&self, outpoint: &OutPoint) -> Vec<Entry> {
        let spenders = self.spenders(outpoint).iter().filter_map(|txid| self.get(txid));
        let Some(oldest) = spenders.clone().min_by_key(|entry| entry.tx.order_pos) else {
            return Vec::new();
        };
        let from = &oldest.tx;
        let others = spenders.filter(|entry| entry.txid() != oldest.txid());
        others
            .filter(|entry| is_equivalent(&entry.tx.tx, &from.tx))
            .map(|entry| Entry {
                tx: WalletTx {
                    values: from.values.clone(),
                    order_form: from.order_form.clone(),
                    time_smart: from.time_smart,
                    from_me: from.from_me,
                    ..entry.tx.clone()
                },
                ..*entry
            })
            .collect()
    }
}

/// What `AddToSpends` adds. A coinbase spends nothing.
fn spends_of(entry: &Entry) -> impl Iterator<Item = (OutPoint, TxHash)> + '_ {
    let tx = &entry.tx.tx;
    let inputs = if tx.is_coinbase() {
        &[]
    } else {
        tx.inputs()
    };
    inputs.iter().map(|input| (input.prevout(), entry.txid()))
}

impl WalletState {
    /// `GetTxDepthInMainChain`.
    // Core: wallet/wallet.cpp:4134
    pub fn depth(&self, state: &TxState) -> i32 {
        let last = self.last_block().map_or(-1, |last| last.height);
        match state {
            TxState::Confirmed {
                height,
                ..
            } => last - height + 1,
            TxState::Conflicted {
                height,
                ..
            } => -(last - height + 1),
            TxState::InMempool
            | TxState::Inactive {
                ..
            } => 0,
        }
    }

    // Core: wallet/wallet.cpp:791
    pub fn is_spent(&self, outpoint: &OutPoint) -> bool {
        let spenders = self.ledger().spenders(outpoint).iter();
        spenders.filter_map(|txid| self.ledger().get(txid)).any(|entry| {
            let depth = self.depth(&entry.tx.state);
            let abandoned = matches!(
                entry.tx.state,
                TxState::Inactive {
                    abandoned: true
                }
            );
            depth > 0 || (depth == 0 && !abandoned)
        })
    }

    /// `GetDebit`: what the inputs take from the wallet.
    // Core: wallet/wallet.cpp:1664, :1740
    pub fn debit(&self, tx: &TxRef, filter: IsMine) -> Amount {
        let own = |input: &TxIn| {
            let from = &self.ledger().get(&input.prevout().txid())?.tx.tx;
            let output = from.outputs().get(input.prevout().index() as usize)?;
            let mine = self.is_mine(output.script_pubkey().as_bytes());
            mine.intersects(filter).then(|| output.value())
        };
        tx.inputs().iter().filter_map(own).fold(0, Amount::saturating_add)
    }

    /// The outputs of `tx` that are the wallet's.
    fn own_outputs(&self, tx: &TxRef) -> Vec<OutPoint> {
        let outputs = (0..).zip(tx.outputs());
        let own =
            outputs.filter(|(_, out)| !self.is_mine(out.script_pubkey().as_bytes()).is_empty());
        own.map(|(n, _)| OutPoint::new(tx.txid(), n)).collect()
    }

    /// Whether `tx` is in the ledger or belongs there.
    fn concerns(&self, tx: &TxRef) -> bool {
        self.ledger().get(&tx.txid()).is_some()
            || tx.outputs().iter().any(|o| !self.is_mine(o.script_pubkey().as_bytes()).is_empty())
            || self.debit(tx, IsMine::WATCH_ONLY | IsMine::SPENDABLE) > 0
    }

    /// Whether a block that has `tx` changes anything here: [`concerns`](Self::concerns), or an
    /// input that one of the wallet's transactions spends too.
    pub fn touches(&self, tx: &TxRef) -> bool {
        let ledger = self.ledger();
        tx.inputs().iter().any(|input| !ledger.spenders(&input.prevout()).is_empty())
            || self.concerns(tx)
    }

    // Core: wallet/wallet.cpp:1572
    pub fn block_connected(&mut self, block: &BlockInfo) -> Result<()> {
        self.move_forward(block.key);
        // Most blocks have nothing for this wallet, and cost no transaction.
        if !block.data.txs().iter().any(|tx| self.touches(tx)) {
            return Ok(());
        }
        self.write(|state| {
            for (pos, tx) in (0..).zip(block.data.txs()) {
                state.sync(tx, Seen::block(block, pos, false), true)?;
                state.refresh(&tx.txid());
            }
            Ok(())
        })
    }

    // Core: wallet/wallet.cpp:1598
    pub fn block_disconnected(&mut self, block: &BlockInfo) -> Result<()> {
        if block.data.txs().iter().any(|tx| self.touches(tx)) {
            self.write(|state| {
                for tx in block.data.txs() {
                    state.sync(tx, Seen::Nowhere, true)?;
                    for input in tx.inputs() {
                        for spender in state.ledger().spenders(&input.prevout()).to_vec() {
                            state.undo_conflicts(spender, block.key.height)?;
                        }
                    }
                }
                Ok(())
            })?;
        }
        self.move_back(BlockKey {
            hash: block.prev,
            height: block.key.height - 1,
        });
        Ok(())
    }

    /// Undoes every confirmation and conflict above `to`, as if the blocks were disconnected from
    /// the last one down.
    pub fn rewind(&mut self, to: &BlockKey) -> Result<()> {
        let above = |state: &TxState| match state {
            TxState::Confirmed {
                height,
                pos,
                ..
            } if *height > to.height => Some((*height, *pos)),
            _ => None,
        };
        let ledger = self.ledger();
        let confirmed = ledger.ordered().filter_map(|e| Some((above(&e.tx.state)?, e.txid())));
        let mut confirmed: Vec<_> = confirmed.collect();
        confirmed.sort_unstable_by_key(|((height, pos), _)| (-height, *pos));
        let conflicted: Vec<_> = ledger
            .ordered()
            .filter(|entry| matches!(entry.tx.state, TxState::Conflicted { .. }))
            .map(Entry::txid)
            .collect();
        if !confirmed.is_empty() || !conflicted.is_empty() {
            self.write(|state| {
                for (_, txid) in confirmed {
                    if let Some(tx) = state.ledger().get(&txid).map(|entry| entry.tx.tx.clone()) {
                        state.add(&tx, Seen::Nowhere, None)?;
                    }
                }
                for txid in conflicted {
                    state.undo_conflicts(txid, to.height + 1)?;
                }
                Ok(())
            })?;
        }
        self.move_back(*to);
        Ok(())
    }

    // Core: wallet/wallet.cpp:1515
    pub fn added_to_mempool(&mut self, tx: &TxRef) -> Result<()> {
        if self.concerns(tx) {
            self.write(|state| state.sync(tx, Seen::Mempool, true))?;
            self.refresh(&tx.txid());
        }
        Ok(())
    }

    // Core: wallet/wallet.cpp:1526
    pub fn removed_from_mempool(&mut self, tx: &TxRef, why: MempoolRemovalReason) -> Result<()> {
        if why != MempoolRemovalReason::Conflict {
            self.refresh(&tx.txid());
        } else if self.concerns(tx) {
            // The block that has the other transaction marks it as conflicted.
            self.write(|state| state.sync(tx, Seen::Nowhere, true))?;
        }
        Ok(())
    }

    // Core: wallet/wallet.cpp:3907
    pub fn transaction_locked(&mut self, tx: &TxRef) {
        let txid = tx.txid();
        if self.ledger().get(&txid).is_some() {
            self.notify_changed(&txid, ChangeType::Updated);
            self.notify(move |wallet, l| l.instant_lock_received(wallet, &txid));
        }
    }

    /// `RefreshMempoolStatus`, for a transaction of the wallet. It is only about the states that
    /// are stored alike and spend the same coins: from any other state, the transaction gets into
    /// the mempool with the event that says so.
    // Core: wallet/wallet.cpp:115
    pub fn refresh(&mut self, txid: &TxHash) {
        let Some(entry) = self.ledger().get(txid) else {
            return;
        };
        let old = entry.tx.state;
        if old != INACTIVE && old != TxState::InMempool {
            return;
        }
        let new = match self.chain().is_in_mempool(txid) {
            true => TxState::InMempool,
            false => INACTIVE,
        };
        if new != old {
            self.change_ledger(|ledger| ledger.set_state(txid, new));
        }
    }

    /// `SyncTransaction`: takes in what the chain says of a transaction, if it is the wallet's.
    /// Without `update`, one it has already stays as it is.
    // Core: wallet/wallet.cpp:1281, :1500
    pub fn sync(&mut self, tx: &TxRef, seen: Seen, update: bool) -> Result<bool> {
        let txid = tx.txid();
        let mut time = None;
        if let Seen::Block {
            key,
            max_time,
            ..
        } = seen
        {
            time = Some(max_time);
            for input in tx.inputs() {
                let prevout = input.prevout();
                for other in self.ledger().spenders(&prevout).to_vec() {
                    if other != txid {
                        tracing::info!(
                            "{} Transaction {txid} (in block {}) conflicts with wallet \
                             transaction {other} (both spend {}:{})",
                            self.tag(),
                            key.hash,
                            prevout.txid(),
                            prevout.index()
                        );
                        self.mark_conflicted(&key, other)?;
                    }
                }
            }
        }
        if !self.concerns(tx) || (!update && self.ledger().get(&txid).is_some()) {
            return Ok(false);
        }
        for output in tx.outputs() {
            for used in self.use_script(output.script_pubkey().as_bytes(), time)? {
                let known = self.address_book().get(&used.script);
                if used.internal == Some(false) && known.is_none_or(|entry| entry.is_change()) {
                    self.set_label(&used.script, "", Some(AddressPurpose::Receive))?;
                }
            }
        }
        self.add(tx, seen, None)?;
        Ok(true)
    }

    /// `AddToWallet`. It tells the listeners, whether anything changed or not.
    // Core: wallet/wallet.cpp:1086
    pub fn add(&mut self, tx: &TxRef, seen: Seen, sent: Option<Sent>) -> Result<()> {
        let txid = tx.txid();
        let state = seen.state();
        self.mark_reused(tx)?;
        let known = self.ledger().get(&txid).map(|entry| entry.tx.state);
        let mut updated = sent.is_some();
        let outputs = match known {
            None => {
                let entry = self.new_entry(tx, seen, sent)?;
                self.change_ledger(|ledger| Some(ledger.put(entry)));
                self.add_spends(&txid)?;
                self.add_utxos(tx, true)
            }
            Some(known) => {
                if let Some(sent) = sent {
                    self.edit(&txid, |entry| sent.fill(entry));
                }
                if known != state {
                    updated = true;
                    self.change_ledger(|ledger| ledger.set_state(&txid, state));
                    self.reconcile(tx)?;
                }
                let outputs = self.add_utxos(tx, false);
                updated |= !outputs.is_empty();
                outputs
            }
        };
        self.lock_collaterals(&outputs)?;
        if known.is_none() {
            self.lock_dust_of(&txid)?;
        }
        tracing::info!(
            "{} AddToWallet {txid}  {}{} {}",
            self.tag(),
            if known.is_none() {
                "new"
            } else {
                ""
            },
            if updated {
                "update"
            } else {
                ""
            },
            Text(&state)
        );
        if updated || known.is_none() {
            self.store(&txid)?;
        }
        self.notify_changed(
            &txid,
            match known {
                None => ChangeType::New,
                Some(_) => ChangeType::Updated,
            },
        );
        let block = match seen {
            Seen::Block {
                key,
                ..
            } => Some(key),
            _ => None,
        };
        self.notify(move |wallet, l| l.transaction_added(wallet, &txid, block.as_ref()));
        Ok(())
    }

    /// `CommitTransaction`: adds a transaction that the wallet made, and queues it for the mempool.
    // Core: wallet/wallet.cpp:2497
    pub fn commit(&mut self, tx: &TxRef, sent: Sent) -> Result<TxHash> {
        let txid = tx.txid();
        let known = self.ledger().get(&txid).map(|entry| &entry.tx);
        if known.is_some_and(|tx| !tx.values.is_empty() || !tx.order_form.is_empty()) {
            // Core: CHECK_NONFATAL
            return Err(WalletError::Misc(format!("{txid} was sent before")));
        }
        self.write(|state| {
            state.add(tx, Seen::Nowhere, Some(sent))?;
            let mut told = HashSet::new();
            for input in tx.inputs() {
                let from = input.prevout().txid();
                if state.ledger().get(&from).is_some() && told.insert(from) {
                    state.notify_changed(&from, ChangeType::Updated);
                }
            }
            if state.broadcasts_txs {
                state.broadcast(Broadcast {
                    txid,
                    relay: true,
                    again: false,
                });
            }
            Ok(txid)
        })
    }

    // Core: wallet/wallet.cpp:1354
    pub fn can_abandon(&self, txid: &TxHash) -> bool {
        self.ledger().get(txid).is_some_and(|entry| entry.tx.state == INACTIVE)
    }

    // Core: wallet/wallet.cpp:1378
    pub fn abandon(&mut self, txid: &TxHash) -> Result<()> {
        let state = self.ledger().get(txid).map(|entry| entry.tx.state);
        let eligible = state.is_some_and(|state| {
            self.depth(&state) == 0 && state != TxState::InMempool && !self.is_instant_locked(txid)
        });
        if !eligible {
            let text = "Transaction not eligible for abandonment";
            return Err(WalletError::InvalidAddressOrKey(text.into()));
        }
        self.write(|state| {
            state.walk(*txid, true, |_, now| {
                (*now == INACTIVE).then_some(TxState::Inactive {
                    abandoned: true,
                })
            })
        })
    }

    /// `MarkConflicted`: `block` has a transaction that spends an input of `txid`.
    // Core: wallet/wallet.cpp:1424
    fn mark_conflicted(&mut self, block: &BlockKey, txid: TxHash) -> Result<()> {
        let conflicted = TxState::Conflicted {
            block: block.hash,
            height: block.height,
        };
        let known = self.last_block().is_some() && block.height >= 0;
        let depth = self.depth(&conflicted);
        if !known || depth >= 0 {
            return Ok(());
        }
        self.walk(txid, false, |state, now| (depth < state.depth(now)).then_some(conflicted))
    }

    /// The conflicts with a block at or above `height` are gone, from `txid` on.
    // Core: wallet/wallet.cpp:1612-1634
    fn undo_conflicts(&mut self, txid: TxHash, height: i32) -> Result<()> {
        self.walk(txid, false, |_, now| match now {
            TxState::Conflicted {
                height: at,
                ..
            } if *at >= height => Some(INACTIVE),
            _ => None,
        })
    }

    /// `RecursiveUpdateTxState`: changes the state of a transaction, then of those that spend its
    /// outputs. One that does not change ends its branch.
    // Core: wallet/wallet.cpp:1454
    fn walk(
        &mut self,
        from: TxHash,
        tell: bool,
        change: impl Fn(&WalletState, &TxState) -> Option<TxState>,
    ) -> Result<()> {
        // In Core's order, that of the hashes' bytes.
        let mut todo = BTreeSet::from([from]);
        let mut done = HashSet::new();
        while let Some(txid) = todo.pop_first() {
            done.insert(txid);
            let Some(entry) = self.ledger().get(&txid) else {
                continue;
            };
            let Some(state) = change(self, &entry.tx.state) else {
                continue;
            };
            let tx = entry.tx.tx.clone();
            self.change_ledger(|ledger| ledger.set_state(&txid, state));
            self.change(|conn| rows::put_state(conn, &txid, &state))?;
            for (n, _) in (0..).zip(tx.outputs()) {
                let spenders = self.ledger().spenders(&OutPoint::new(txid, n));
                todo.extend(spenders.iter().filter(|spender| !done.contains(*spender)));
            }
            if tell {
                self.notify_changed(&txid, ChangeType::Updated);
            }
            self.reconcile(&tx)?;
        }
        Ok(())
    }

    fn new_entry(&mut self, tx: &TxRef, seen: Seen, sent: Option<Sent>) -> Result<Entry> {
        let received = self.chain().now();
        let order_pos = self.ledger().next_position;
        self.change_ledger(|ledger| Some(ledger.take_position()));
        self.change(|conn| rows::put_next_position(conn, order_pos + 1))?;
        let mut entry = Entry {
            tx: WalletTx {
                tx: tx.clone(),
                state: seen.state(),
                order_pos,
                time_received: received as u32,
                time_smart: self.smart_time(received, seen) as u32,
                from_me: false,
                values: Default::default(),
                order_form: Vec::new(),
            },
            time_is_tx_time: false,
        };
        if let Some(sent) = sent {
            sent.fill(&mut entry);
        }
        Ok(entry)
    }

    /// `ComputeTimeSmart` of a transaction that is not in the ledger yet.
    // Core: wallet/wallet.cpp:3105
    fn smart_time(&self, received: i64, seen: Seen) -> i64 {
        let Seen::Block {
            time,
            max_time,
            old,
            ..
        } = seen
        else {
            return received;
        };
        if old {
            return max_time;
        }
        // Up to 5 minutes in the future.
        let tolerated = received + 300;
        let times = self.ledger().ordered().rev().map(|entry| i64::from(time_of(&entry.tx)));
        let latest = times.into_iter().find(|time| *time <= tolerated).unwrap_or(0);
        latest.max(time.min(received.max(latest)))
    }

    /// `AddToSpends` of a transaction that was just added.
    // Core: wallet/wallet.cpp:816-842
    fn add_spends(&mut self, txid: &TxHash) -> Result<()> {
        let spends: Vec<_> = self.ledger().get(txid).into_iter().flat_map(spends_of).collect();
        for (outpoint, txid) in spends {
            self.change_ledger(|ledger| Some(ledger.spend(outpoint, txid)));
            self.change_ledger(|ledger| ledger.set_utxo(outpoint, false));
            self.unlock_spent(&outpoint)?;
            self.sync_metadata(&outpoint)?;
        }
        Ok(())
    }

    /// `SyncMetaData`.
    // Core: wallet/wallet.cpp:748
    fn sync_metadata(&mut self, outpoint: &OutPoint) -> Result<()> {
        for entry in self.ledger().copies(outpoint) {
            let txid = entry.txid();
            self.change_ledger(|ledger| Some(ledger.put(entry)));
            self.store(&txid)?;
        }
        Ok(())
    }

    /// `AddWalletUTXOs`: the wallet's outputs of `tx` that are unspent, and with `all` also those
    /// that were known.
    // Core: wallet/wallet.cpp:1237
    fn add_utxos(&mut self, tx: &TxRef, all: bool) -> Vec<OutPoint> {
        let mut outputs = self.own_outputs(tx);
        outputs.retain(|outpoint| {
            !self.is_spent(outpoint)
                && (self.change_ledger(|ledger| ledger.set_utxo(*outpoint, true)) || all)
        });
        outputs
    }

    /// Fills the set of unspent outputs of a wallet that loads.
    pub fn find_utxos(&mut self) {
        let txs: Vec<_> = self.ledger().ordered().map(|entry| entry.tx.tx.clone()).collect();
        for tx in txs {
            self.add_utxos(&tx, true);
        }
    }

    /// `ReconcileWalletUTXOs`: `tx` has a new state, so its inputs are spent again or no longer.
    // Core: wallet/wallet.cpp:1253
    fn reconcile(&mut self, tx: &TxRef) -> Result<()> {
        let mut restored = Vec::new();
        for input in tx.inputs() {
            let outpoint = input.prevout();
            let from = self.ledger().get(&outpoint.txid()).map(|entry| &entry.tx.tx);
            let output = from.and_then(|from| from.outputs().get(outpoint.index() as usize));
            if output.is_none_or(|o| self.is_mine(o.script_pubkey().as_bytes()).is_empty()) {
                continue;
            }
            if self.is_spent(&outpoint) {
                self.change_ledger(|ledger| ledger.set_utxo(outpoint, false));
                self.unlock_spent(&outpoint)?;
            } else if self.change_ledger(|ledger| ledger.set_utxo(outpoint, true)) {
                restored.push(outpoint);
            }
        }
        match restored[..] {
            [] => Ok(()),
            _ => self.lock_restored(&restored),
        }
    }

    /// Writes one entry of the transaction's `mapValue`.
    pub fn set_tx_value(&mut self, txid: &TxHash, key: &str, value: &str) -> Result<()> {
        if self.ledger().get(txid).is_none() {
            let text = "Invalid or non-wallet transaction id";
            return Err(WalletError::InvalidAddressOrKey(text.into()));
        }
        self.write(|state| {
            state.edit(txid, |entry| {
                entry.tx.values.insert(key.to_owned(), value.to_owned());
            });
            state.change(|conn| rows::put_value(conn, txid, key, value))
        })
    }

    fn edit(&mut self, txid: &TxHash, change: impl FnOnce(&mut Entry)) {
        if let Some(mut entry) = self.ledger().get(txid).cloned() {
            change(&mut entry);
            self.change_ledger(|ledger| Some(ledger.put(entry)));
        }
    }

    /// `ZapSelectTx`: takes out those of `txids` that are here, and says which.
    // Core: wallet/wallet.cpp:2601, wallet/walletdb.cpp:1136
    pub fn remove(&mut self, txids: &[TxHash]) -> Result<Vec<TxHash>> {
        let wanted: BTreeSet<_> = txids.iter().copied().collect();
        let found: Vec<_> =
            wanted.into_iter().filter(|txid| self.ledger().get(txid).is_some()).collect();
        self.write(|state| {
            for txid in &found {
                state.notify_changed(txid, ChangeType::Deleted);
                let inputs = state.ledger().get(txid).map(|entry| entry.tx.tx.clone());
                for input in inputs.iter().flat_map(|tx| tx.inputs()) {
                    state.change_ledger(|ledger| ledger.forget_spenders(&input.prevout()));
                }
                state.change_ledger(|ledger| ledger.remove(txid));
                state.change(|conn| rows::delete(conn, txid))?;
            }
            Ok(found)
        })
    }

    /// Adds a transaction of `block` that nothing has told the wallet of.
    // Core: wallet/rpc/backup.cpp:347-370
    pub fn import(&mut self, tx: &TxRef, block: BlockKey, pos: u32) -> Result<()> {
        // The wallet can be behind the chain, or still have blocks that a reorganization took.
        let chain = self.chain();
        let found = chain.find_block(&block.hash).filter(|found| {
            self.last_block().is_some_and(|last| chain.is_ancestor(&last.hash, &found.key.hash))
        });
        let Some(found) = found else {
            return Err(WalletError::InvalidAddressOrKey("Block not found in chain".into()));
        };
        if self.own_outputs(tx).is_empty() {
            let text = "No addresses in wallet correspond to included transaction";
            return Err(WalletError::InvalidAddressOrKey(text.into()));
        }
        let seen = Seen::Block {
            key: found.key,
            time: found.time,
            max_time: found.max_time,
            pos,
            old: false,
        };
        self.write(|state| state.add(tx, seen, None))
    }

    fn store(&mut self, txid: &TxHash) -> Result<()> {
        match self.ledger().get(txid) {
            Some(entry) => self.change(|conn| rows::put(conn, entry)),
            None => Ok(()),
        }
    }

    /// `NotifyTransactionChanged`.
    fn notify_changed(&mut self, txid: &TxHash, change: ChangeType) {
        let Some(entry) = self.ledger().get(txid) else {
            return;
        };
        let notice = TxNotice {
            txid: *txid,
            change,
            state: entry.tx.state,
        };
        self.notify(move |wallet, l| l.transaction_changed(wallet, &notice));
    }

    /// `ResubmitWalletTransactions`: queues the unconfirmed transactions, unless `force` only those
    /// that came more than 5 minutes before the last block. A light client cannot check what a peer
    /// hands it, so there only the wallet's own go to the peers. Others are put back into its own
    /// mempool at load, until they expire.
    // Core: wallet/wallet.cpp:2278
    pub fn resubmit(&mut self, relay: bool, force: bool) -> Vec<TxHash> {
        // A wallet whose file failed may have missed what became of its transactions.
        if !self.broadcasts_txs || self.check().is_err() {
            return Vec::new();
        }
        let latest = self.last_block_time() - 5 * 60;
        let expired = self.chain().now() - MEMPOOL_EXPIRY;
        let is_light = self.chain().scans_for_wallets();
        let wanted = self.ledger().ordered().filter(|entry| {
            let received = i64::from(entry.tx.time_received);
            is_unconfirmed(&entry.tx.state)
                && (force || received <= latest)
                && (!is_light || entry.tx.from_me || (!relay && received >= expired))
        });
        let wanted: Vec<_> = wanted.map(Entry::txid).collect();
        for txid in &wanted {
            self.broadcast(Broadcast {
                txid: *txid,
                relay,
                again: true,
            });
        }
        wanted
    }

    /// `MaybeResendWalletTxs`, every minute.
    // Core: wallet/wallet.cpp:2234, :2315
    pub fn maybe_resend(&mut self) {
        if self.broadcasts_txs
            && self.chain().is_ready_to_broadcast()
            && self.chain().now() >= self.next_resend
        {
            self.resubmit(true, false);
            self.set_next_resend();
        }
    }

    /// `SetNextResend`: in one to three hours.
    // Core: wallet/wallet.cpp:2253
    pub fn set_next_resend(&mut self) {
        let hour = 60 * 60;
        self.next_resend = self.chain().now() + hour + FastRandom::new().rand_uniform(2 * hour);
    }

    /// Submits what a write queued, once that is committed. A transaction that the mempool takes is
    /// in it at once, so that its change can be spent before the event comes.
    // Core: wallet/wallet.cpp:2184-2222, :2309-2316
    pub fn submit(&mut self, queued: Vec<Broadcast>) {
        let max_fee = self.settings().max_tx_fee;
        let mut again = 0;
        for broadcast in queued {
            let Some(entry) = self.ledger().get(&broadcast.txid) else {
                continue;
            };
            let (tx, txid) = (entry.tx.tx.clone(), broadcast.txid);
            let may_be_sent = is_unconfirmed(&entry.tx.state)
                && !tx.is_coinbase()
                && !self.is_instant_locked(&txid);
            let sent = if may_be_sent {
                tracing::info!("{} Submitting wtx {txid} to mempool for relay", self.tag());
                self.chain().broadcast_transaction(&tx, max_fee, broadcast.relay)
            } else {
                Err(String::new())
            };
            match sent {
                Ok(()) => {
                    self.change_ledger(|ledger| ledger.set_state(&txid, TxState::InMempool));
                    again += usize::from(broadcast.again);
                }
                Err(e) if !broadcast.again => tracing::info!(
                    "{} CommitTransaction(): Transaction cannot be broadcast immediately, {e}",
                    self.tag()
                ),
                Err(_) => {}
            }
        }
        if again > 0 {
            tracing::info!(
                "{} ResubmitWalletTransactions: resubmit {again} unconfirmed transactions",
                self.tag()
            );
        }
    }
}

impl Sent {
    fn fill(self, entry: &mut Entry) {
        entry.tx.values = self.values;
        entry.tx.order_form = self.order_form;
        entry.tx.from_me = true;
        entry.time_is_tx_time = true;
    }
}
