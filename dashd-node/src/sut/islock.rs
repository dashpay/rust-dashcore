//! O2b's `ISLOCK` (DESIGN-O2b-5 §1.6): an `isdlock` through NetInstantSend's own intake, its
//! batch verification and [`IsProcessor`], as the node runs them for a peer's lock, with Core's
//! class read before each step from the state that step reads, in the shim's order, then checked
//! against what the store and the pending queue show once the step has run.
//!
//! The session has no peer, mempool, signer or signing manager: NetInstantSend gets no-op peers,
//! no recovered signatures and no signer, and the processor finds the lock's transaction where the
//! op says it is ([`IslockTx`]), as the shim's `GetTransaction` stand-in does. The batch runs on
//! the calling thread once V is quiet, as the worker would run it, so its turns on V and the
//! processor's wait on V's conflict half are the worker's.
// Core: src/test/oracle/oracle_chain.cpp IsLock, IsLockSigPass at the oracle pin
// (dash-oracle-sys/pins.txt); instantsend/net_instantsend.cpp:238-289, :331-423

use std::sync::{Arc, Mutex, PoisonError};

use dash_consensus::Tx;
use dash_consensus::primitives::{Transaction, TxHash, TxIn, TxType};
use dash_evo::locks::{
    ISLOCK_MAX_INPUTS, LockError, LockReject, isdlock_hash, islock_message_checks,
};
use dash_primitives::BlockHash;
use dash_types::codec::BaseCodec;
use dashd_locks::is::manager::{IsManager, NodeId};
use dashd_locks::is::net::{IsdLockIntake, NetInstantSend};
use dashd_locks::is::process::{IsChain, IsProcessor, IsProcessorParts, NoNotify, VChain};
use dashd_locks::is::seams::{
    ChainLockReads, IsLockProcessor, IsManagerStore, IsPeers, NoRecSigs, TxLookup,
};
use dashd_locks::is::verify::NodeQuorumView;
use dashd_locks::is::{IsLockHash, LockedTx, core_height, lock_inputs};

use super::NodeSut;
use crate::instantsend::NodeChainLocks;
use crate::p2p::net_instantsend::NodePasses;
use crate::signing::shares::StrongRng;

/// The peer id the shim passes for its lock (`from = -1`).
const FROM: NodeId = -1;

/// Where ISLOCK's `GetTransaction` would find the locked transaction (oracle.h
/// `ORACLE_CHAIN_ISLOCK_TX_*`): the session has no mempool and no transaction index.
pub enum IslockTx {
    None,
    Unmined(Arc<Tx>),
    Mined(BlockHash, Arc<Tx>),
}

impl IslockTx {
    fn found(&self) -> Option<(Arc<Tx>, Option<BlockHash>)> {
        match self {
            IslockTx::None => None,
            IslockTx::Unmined(tx) => Some((Arc::clone(tx), None)),
            IslockTx::Mined(block, tx) => Some((Arc::clone(tx), Some(*block))),
        }
    }
}

/// ISLOCK's reply (oracle.h): the class, and for `conflicting` each input another stored lock
/// holds, as `(txid, index, that lock's hash)` in input order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IslockAnswer {
    pub class: String,
    pub conflicts: Vec<([u8; 32], u32, IsLockHash)>,
}

impl IslockAnswer {
    fn class(class: &str) -> IslockAnswer {
        IslockAnswer {
            class: class.to_owned(),
            conflicts: Vec::new(),
        }
    }
}

/// The op's transaction, for the lock's txid only.
struct InputTx(Option<(Arc<Tx>, Option<BlockHash>)>);

impl TxLookup for InputTx {
    fn get_transaction(&self, txid: &TxHash) -> Option<(Arc<Tx>, Option<BlockHash>)> {
        self.0.clone().filter(|(tx, _)| tx.txid() == *txid)
    }
}

/// The session's peer manager: no peer to score, ask or relay to.
struct NoPeers;

impl IsPeers for NoPeers {
    fn misbehaving(&self, _: NodeId, _: i32) {}
    fn erase_object_request(&self, _: NodeId, _: &IsLockHash) {}
    fn forget_object_request(&self, _: &IsLockHash) {}
}

/// [`IsProcessor`] with the shim's class read before it runs, from the state it reads, and checked
/// against the store and the pending queue after it ran. A class they do not show is answered with
/// `?` appended, so it differs from Core's.
struct Classed {
    inner: IsProcessor,
    manager: Arc<IsManager>,
    store: Arc<dyn IsManagerStore>,
    txs: Arc<InputTx>,
    chain: VChain,
    chainlocks: Arc<dyn ChainLockReads>,
    answer: Mutex<Option<IslockAnswer>>,
}

impl Classed {
    /// The class `ProcessInstantSendLock` gives `islock`, read before it runs.
    // Core: src/test/oracle/oracle_chain.cpp IsLock (after the signature pass) at the oracle pin
    fn read(&self, hash: &IsLockHash, islock: &LockedTx) -> dash_kv::Result<IslockAnswer> {
        if !self.manager.pre_verify_is_lock(hash, islock, FROM)? {
            if self.manager.get_instant_send_lock_by_txid(&islock.txid())?.is_some() {
                return Ok(IslockAnswer::class("same-txid"));
            }
            let mut conflicts = Vec::new();
            for input in islock.inputs() {
                let spender = Tx::new(Transaction::new(
                    2,
                    TxType::new(0),
                    vec![TxIn::new(*input, Default::default(), u32::MAX)],
                    Vec::new(),
                    0,
                    Vec::new(),
                ));
                if let Some((other, _)) = self.manager.get_conflicting_lock(&spender)? {
                    conflicts.push((*input.txid().as_bytes(), input.index(), other));
                }
            }
            let class = if conflicts.is_empty() {
                "known"
            } else {
                "conflicting"
            };
            return Ok(IslockAnswer {
                class: class.to_owned(),
                conflicts,
            });
        }
        let Some((tx, block)) = self.txs.get_transaction(&islock.txid()) else {
            return Ok(IslockAnswer::class("pending"));
        };
        if islock.inputs() != lock_inputs(&tx).as_slice() {
            return Ok(IslockAnswer::class("inputs-mismatch"));
        }
        let mined = block.and_then(|b| Some((core_height(self.chain.block_height(&b)?), b)));
        if mined.is_some_and(|(height, b)| self.chainlocks.has_chain_lock(height, &b)) {
            return Ok(IslockAnswer::class("cl-dropped"));
        }
        Ok(IslockAnswer::class("written"))
    }

    /// Whether the store and the pending queue show `class` for `hash` ([`shown`]).
    fn shows(&self, class: &str, hash: &IsLockHash, before: (bool, bool)) -> dash_kv::Result<bool> {
        let now = (self.store.known(hash)?, self.manager.has_tx_for_lock(hash));
        Ok(shown(class, before, now))
    }
}

/// Whether what the store and the no-tx queue show for a lock (`known`, `has_tx`), `before` the
/// step and `now`, is `class`: `written` stored by this step, `pending` parked by it with no
/// transaction and not stored; any other class changes neither.
fn shown(class: &str, before: (bool, bool), now: (bool, bool)) -> bool {
    match class {
        "written" => now == (true, true) && !before.0,
        "pending" => before == (false, true) && now == (false, false),
        _ => now == before,
    }
}

impl IsLockProcessor for Classed {
    fn process_instant_send_lock(
        &self,
        from: NodeId,
        hash: &IsLockHash,
        islock: &Arc<LockedTx>,
        legacy: bool,
    ) -> dash_kv::Result<()> {
        let before = (self.store.known(hash)?, self.manager.has_tx_for_lock(hash));
        let mut answer = self.read(hash, islock)?;
        self.inner.process_instant_send_lock(from, hash, islock, legacy)?;
        if !self.shows(&answer.class, hash, before)? {
            answer.class.push('?');
        }
        *self.answer.lock().unwrap_or_else(PoisonError::into_inner) = Some(answer);
        Ok(())
    }
}

impl NodeSut {
    /// O2b-5f's `ISLOCK`: the `isdlock` in `bytes` as NetInstantSend takes it from a peer, its
    /// batch verified and processed once V is quiet, with the transaction where `tx` says.
    /// `None` while down or once V has stopped.
    ///
    /// # Errors
    ///
    /// The payload does not decode, or a store, view or V read failed.
    pub fn islock(&self, bytes: &[u8], tx: IslockTx) -> Result<Option<IslockAnswer>, String> {
        let (Some(chain), Some(is), Some(sporks)) =
            (self.chain(), self.instantsend(), self.sporks())
        else {
            return Ok(None);
        };
        self.settle();
        let lock = LockedTx::decode(&mut &bytes[..]).map_err(|e| format!("islock: {e}"))?;
        let params = Arc::new(self.params.chain.clone());
        let txs = Arc::new(InputTx(tx.found()));
        let chainlocks: Arc<dyn ChainLockReads> = Arc::new(NodeChainLocks {
            view: chain.view_handle(),
            sporks: Arc::clone(sporks),
        });
        let classed = Arc::new(Classed {
            inner: IsProcessor::new(IsProcessorParts {
                manager: Arc::clone(&is.manager),
                txs: Arc::clone(&txs) as _,
                chain: Arc::new(VChain(chain.clone())),
                chainlocks: Arc::clone(&chainlocks),
                recsigs: Arc::new(NoRecSigs),
                peers: Arc::new(NoPeers),
                signer: None,
                mempool: None,
                notify: Arc::new(NoNotify),
                resolving: Arc::clone(&is.resolving),
                is_llmq: params.consensus.llmq_type_dip0024_instant_send,
            }),
            manager: Arc::clone(&is.manager),
            store: Arc::clone(&is.store),
            txs,
            chain: VChain(chain.clone()),
            chainlocks,
            answer: Mutex::default(),
        });
        let net = Arc::new(NetInstantSend::new(
            Arc::clone(&params),
            Arc::clone(&is.manager),
            Arc::new(NoPeers),
            Arc::new(NoRecSigs),
            Arc::clone(&classed) as _,
            None,
        ));
        let hash = isdlock_hash(&lock);
        let passes = NodePasses::new(chain.clone(), Arc::clone(&params), is.tip.clone());
        let (on_net, payload) = (Arc::clone(&net), bytes.to_vec());
        let read = chain
            .on_v(move |o, q| -> Result<Option<IslockAnswer>, String> {
                let view = NodeQuorumView::new(o, q, &params).map_err(|e| format!("view: {e}"))?;
                let manager = on_net.manager();
                let class = if !manager.is_instant_send_enabled() {
                    Some("disabled")
                } else if lock.inputs().len() > ISLOCK_MAX_INPUTS {
                    Some("oversized")
                } else {
                    match islock_message_checks(&params, &view, &lock) {
                        Ok(_) => None,
                        Err(LockError::Rejected(LockReject::Malformed)) => Some("malformed"),
                        Err(LockError::Rejected(LockReject::UnknownCycle)) => Some("unknown-cycle"),
                        Err(LockError::Rejected(LockReject::InvalidCycle)) => {
                            Some("cycle-not-base")
                        }
                        Err(e) => return Err(format!("message checks: {e:?}")),
                    }
                };
                let class = match class {
                    None if manager.already_have(&hash).map_err(|e| e.to_string())? => {
                        Some("known")
                    }
                    class => class,
                };
                let intake = on_net
                    .process_message(&view, FROM, &payload, view.bls())
                    .map_err(|e| format!("process_message: {e}"))?;
                if let IsdLockIntake::Undecodable(e) = intake {
                    return Err(format!("undecodable: {e}"));
                }
                Ok(class.map(IslockAnswer::class))
            })
            .recv()
            .map_err(|_| "V stopped".to_owned());
        let early = match read {
            Ok(read) => read?,
            Err(_) => return Ok(None),
        };
        let pending = net.manager().fetch_pending_locks().pending_is;
        let queued = pending.iter().any(|p| p.islock_hash == hash);
        if let Some(answer) = unbatched(early, queued, pending.len()) {
            return Ok(Some(answer));
        }
        net.process_pending_is_locks(&passes, pending, &mut StrongRng::default())
            .map_err(|e| format!("batch: {e}"))?;
        let answer = classed.answer.lock().unwrap_or_else(PoisonError::into_inner).take();
        Ok(Some(answer.unwrap_or_else(|| IslockAnswer::class("bad-sig"))))
    }
}

/// The answer of a step that runs no batch, from its early class, whether its lock is queued and
/// how many locks are: the early class, `?` appended when any lock is queued; `unqueued?` when
/// its lock is not; `queued?` when another is queued with it. `None`: its lock is queued alone.
fn unbatched(early: Option<IslockAnswer>, queued: bool, pending: usize) -> Option<IslockAnswer> {
    match early {
        Some(mut answer) => {
            if pending > 0 {
                answer.class.push('?');
            }
            Some(answer)
        }
        None if !queued => Some(IslockAnswer::class("unqueued?")),
        None if pending > 1 => Some(IslockAnswer::class("queued?")),
        None => None,
    }
}

/// The IS database's lock rows and mined marks as Core's keys serialize them (instantsend/db.cpp:12-18
/// at the oracle pin): `("is_i", hash)` and `("is_m", htobe32(UINT32_MAX - height), hash)`.
pub const LOCK: &[u8] = b"\x04is_i";
pub const MINED: &[u8] = b"\x04is_m";

/// An IS lock row: the lock's hash, its txid, and the height its `is_m` row marks.
pub type IsDbRow = (IsLockHash, [u8; 32], Option<i32>);

impl NodeSut {
    /// The IS database's locks as the shim's POST `is_locks` reads them ([`lock_rows`]).
    ///
    /// # Errors
    ///
    /// A row that does not read as Core writes it.
    pub fn is_lock_rows(&self) -> Result<Vec<IsDbRow>, String> {
        lock_rows(self.is_rows())
    }
}

/// The locks `rows` of an IS database hold, as the shim's POST `is_locks` reads them: each `is_i`
/// row's hash and txid, with the height its `is_m` row marks, in hash order. Other keys are
/// skipped.
///
/// # Errors
///
/// A row that does not read as Core writes it.
// Core: src/test/oracle/oracle_chain.cpp IsLocks at the oracle pin
pub fn lock_rows(
    rows: impl IntoIterator<Item = (Vec<u8>, Vec<u8>)>,
) -> Result<Vec<IsDbRow>, String> {
    let hash = |bytes: &[u8]| -> Result<IsLockHash, String> {
        bytes.try_into().map_err(|_| format!("an IS key with no hash: {bytes:02x?}"))
    };
    let mut locks = std::collections::BTreeMap::new();
    let mut mined = Vec::new();
    for (key, value) in rows {
        if let Some(rest) = key.strip_prefix(LOCK) {
            let lock = LockedTx::decode(&mut &value[..]).map_err(|e| format!("is_i: {e}"))?;
            locks.insert(hash(rest)?, (*lock.txid().as_bytes(), None));
        } else if let Some(rest) = key.strip_prefix(MINED) {
            let (inverse, rest) = rest.split_at_checked(4).ok_or("is_m: no height")?;
            let inverse = u32::from_be_bytes(inverse.try_into().expect("4 bytes"));
            mined.push((hash(rest)?, (u32::MAX - inverse) as i32));
        }
    }
    for (lock, height) in mined {
        if let Some(row) = locks.get_mut(&lock) {
            row.1 = Some(height);
        }
    }
    Ok(locks.into_iter().map(|(hash, (txid, height))| (hash, txid, height)).collect())
}

#[cfg(test)]
mod tests {
    use super::{IslockAnswer, shown, unbatched};

    /// N6: `pending` passes only a lock this step parked with no transaction and did not store;
    /// not one left unparked, nor one stored before or by the step.
    #[test]
    fn pending_is_shown_only_for_a_lock_parked_by_the_step() {
        let (unknown, parked, stored) = ((false, true), (false, false), (true, true));
        assert!(shown("pending", unknown, parked));
        for (before, now) in [(unknown, unknown), (stored, stored), (stored, (true, false))] {
            assert!(!shown("pending", before, now), "{before:?} -> {now:?}");
        }
        assert!(!shown("pending", parked, parked), "parked before");
        assert!(shown("written", unknown, stored) && !shown("written", stored, stored));
        assert!(shown("known", stored, stored) && !shown("known", unknown, parked));
    }

    /// n4: a step whose lock is queued with another runs no batch and answers `queued?`; alone,
    /// it runs its batch; an early class gets `?` when any lock is queued.
    #[test]
    fn a_lock_queued_with_another_is_not_batched() {
        let class = |a: Option<IslockAnswer>| a.map(|a| a.class);
        assert_eq!(class(unbatched(None, true, 2)).as_deref(), Some("queued?"));
        assert_eq!(class(unbatched(None, true, 1)), None);
        assert_eq!(class(unbatched(None, false, 1)).as_deref(), Some("unqueued?"));
        let known = || Some(IslockAnswer::class("known"));
        assert_eq!(class(unbatched(known(), false, 1)).as_deref(), Some("known?"));
        assert_eq!(class(unbatched(known(), false, 0)).as_deref(), Some("known"));
    }
}
