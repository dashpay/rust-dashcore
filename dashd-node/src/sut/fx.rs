//! The records tap renders snapshot, mineable, platform ban and MN-list effects in emission
//! order. Ban entries carry the meta store's result. Active-chain MN-list notifications arrive
//! through the inline validation signal.
//!
//! [`FxSink`] journals what each attempt it records rendered, and [`FxJournal::merge`] adds that to
//! the attempt's record once the tap's lines are read: the InstantSend source's `fx` (5f's, "`Some`
//! is the whole fx") stays as the log wrote it, and these entries follow it. An attempt whose
//! finish failed, or whose log did not all apply, renders nothing, so its record keeps the log's
//! `fx`, absent on a `D`.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use dash_consensus::hash::sha256d;
use dash_dml::{MnList, MnListDiff};
use dash_evo::Effect;
use dash_evo::types::ProTxHash;
use dash_statedigest::{Effect as Fx, Hash256, Kind, Record, Value};
use dash_types::Numeric as _;
use dashd_chainstate::chain::{ConnectCx, Fatal, ValidationInterface, ValidationSignals};
use dashd_chainstate::connect::{DigestAttempt, DigestSink, EffectCoverage, FinishReport};
use dashd_chainstate::evo::codec::encode_quorum_snapshot;
use dashd_chainstate::evo::effects::PlatformBanApplier;
use dashd_chainstate::evo::node::take_last_disconnect_report;

use crate::chainstate::MetaPlatformBans;

/// One recorded attempt: a disconnect's or a connect's, its block, and what it rendered.
struct Journaled {
    disconnect: bool,
    height: u32,
    block: Hash256,
    fx: Option<Vec<Fx>>,
}

/// What every [`FxSink`] of one session recorded and [`merge`](Self::merge) has not taken.
#[derive(Clone, Default)]
pub(crate) struct FxJournal(Arc<Mutex<VecDeque<Journaled>>>, Arc<Mutex<Applied>>);

#[derive(Default)]
struct Applied {
    bans: VecDeque<(ProTxHash, i32, bool)>,
    notified: Option<bool>,
}

struct Notices(Arc<Mutex<Applied>>);

impl ValidationInterface for Notices {
    fn notify_masternode_list_changed(&self, undo: bool, _: &Arc<MnList>, _: &Arc<MnListDiff>) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).notified = Some(undo);
    }
}

struct RecordingBans(MetaPlatformBans, Arc<Mutex<Applied>>);

impl PlatformBanApplier for RecordingBans {
    fn reset(&mut self, id: &ProTxHash, height: i32) -> Result<(), Fatal> {
        let ok = self.0.reset_at(id, height);
        self.1.lock().unwrap_or_else(PoisonError::into_inner).bans.push_back((*id, height, ok));
        Ok(())
    }
}

impl FxJournal {
    pub(crate) fn record_bans(
        &self,
        bans: MetaPlatformBans,
        signals: &ValidationSignals,
    ) -> Box<dyn PlatformBanApplier> {
        std::mem::take(&mut *self.1.lock().unwrap_or_else(PoisonError::into_inner));
        signals.register(Arc::new(Notices(Arc::clone(&self.1))));
        Box::new(RecordingBans(bans, Arc::clone(&self.1)))
    }

    /// Each outcome record in `records` with its attempt's entries after the `fx` it carries (or
    /// as its `fx`), its attempt matched in order by kind, height and block. Attempts journaled
    /// before the matched one wrote no record, so they are dropped. A record with no matching
    /// attempt is left as it is.
    pub(crate) fn merge(&self, records: &mut [Record]) {
        let mut journal = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for record in records {
            let Record::Outcome(o) = record else {
                continue;
            };
            let disconnect = match o.kind() {
                Kind::Connect | Kind::Reject => false,
                Kind::Disconnect => true,
                _ => continue,
            };
            let Some(at) = journal.iter().position(|j| {
                j.disconnect == disconnect && i64::from(j.height) == o.id.h && j.block == o.id.b
            }) else {
                continue;
            };
            journal.drain(..at);
            let Some(j) = journal.pop_front() else {
                continue;
            };
            let Some(entries) = j.fx else {
                continue;
            };
            let mut fx = match o.o().get("fx") {
                Some(Value::Arr(fx)) => fx.clone(),
                _ => Vec::new(),
            };
            fx.extend(entries.iter().map(Fx::to_value));
            o.o_mut().set("fx", Value::Arr(fx)).expect("an fx value");
        }
    }
}

/// The records tap's sink: each attempt's effects journaled, then `inner`'s record.
pub(crate) struct FxSink {
    pub(crate) inner: Box<dyn DigestSink>,
    pub(crate) journal: FxJournal,
}

impl DigestSink for FxSink {
    fn record(&mut self, cx: &ConnectCx<'_>, attempt: &DigestAttempt<'_>) -> Result<(), Fatal> {
        let mut applied =
            std::mem::take(&mut *self.journal.1.lock().unwrap_or_else(PoisonError::into_inner));
        let j = match attempt {
            DigestAttempt::Connect(c) => Journaled {
                disconnect: false,
                height: c.at.height,
                block: Hash256::from_wire_bytes(*c.at.hash.as_bytes()),
                fx: c.outcome.as_ref().ok().and_then(|_| render(c.finish, &mut applied)),
            },
            DigestAttempt::Disconnect(d) => Journaled {
                disconnect: true,
                height: d.at.height,
                block: Hash256::from_wire_bytes(*d.at.hash.as_bytes()),
                fx: take_last_disconnect_report(&d.at.hash)
                    .filter(|_| d.outcome.is_ok())
                    .and_then(|r| render(&r, &mut applied)),
            },
        };
        self.journal.0.lock().unwrap_or_else(PoisonError::into_inner).push_back(j);
        self.inner.record(cx, attempt)
    }
}

/// The effect entries of a finish whose whole log applied, in emission order; `None` otherwise.
fn render(report: &FinishReport, applied: &mut Applied) -> Option<Vec<Fx>> {
    let EffectCoverage::Known {
        emitted,
        completed,
    } = &report.effects
    else {
        return None;
    };
    if report.result.is_err() || *completed != emitted.len() {
        return None;
    }
    let mut entries: Vec<_> = emitted.iter().filter_map(|effect| landed(effect, applied)).collect();
    // The active-chain notification is synchronous and follows every journaled effect.
    if let Some(undo) = applied.notified.take() {
        entries.push(Fx::MnChanged {
            undo,
        });
    }
    Some(entries)
}

/// An effect's mapped `fx` entry (O8 §6): `StoreQuorumSnapshot` is `snap` with
/// `SerializeHash(CQuorumSnapshot)`, `EraseMineableCommitment` `qc_unmine` and
/// `ReinsertMineableCommitment` `qc_remine`.
// Core: src/statedigest.h EffectSnapshot, llmq/snapshot.cpp StoreSnapshotForBlock,
// llmq/blockprocessor.cpp UndoBlock and RemoveMineableCommitmentsForBlock at the pin
fn landed(effect: &Effect, applied: &mut Applied) -> Option<Fx> {
    match effect {
        Effect::StoreQuorumSnapshot {
            llmq_type,
            cycle_base,
            snapshot,
        } => Some(Fx::Snap {
            quorum_type: i64::from(llmq_type.to_base()),
            cycle_base: Hash256::from_wire_bytes(*cycle_base.as_bytes()),
            snapshot: Hash256::from_wire_bytes(sha256d(&encode_quorum_snapshot(snapshot))),
        }),
        Effect::EraseMineableCommitment {
            llmq_type,
            quorum_hash,
            ..
        } => Some(Fx::QcUnmine {
            quorum_type: i64::from(llmq_type.to_base()),
            quorum_hash: Hash256::from_wire_bytes(*quorum_hash.as_bytes()),
        }),
        Effect::ReinsertMineableCommitment {
            commitment,
        } => Some(Fx::QcRemine {
            quorum_type: i64::from(commitment.llmq_type().to_base()),
            quorum_hash: Hash256::from_wire_bytes(*commitment.quorum_hash().as_bytes()),
        }),
        Effect::ResetPlatformBan {
            pro_tx_hash,
            height,
        } => {
            let (id, at, ok) = applied.bans.pop_front()?;
            (id == *pro_tx_hash && at == *height).then(|| Fx::BanReset {
                pro_tx_hash: Hash256::from_wire_bytes(*id.as_bytes()),
                height: i64::from(at),
                ok,
            })
        }
        Effect::NotifyMnListChanged {
            undo,
            ..
        } => applied.notified.take().filter(|seen| seen == undo).map(|undo| Fx::MnChanged {
            undo,
        }),
        Effect::RemoveConflictingIsLock {
            ..
        } => None,
    }
}

#[cfg(test)]
mod tests {
    use dash_statedigest::{Ident, Origin, Outcome};

    use super::*;

    fn unmine(n: u8) -> Fx {
        Fx::QcUnmine {
            quorum_type: 100,
            quorum_hash: Hash256::from_display_bytes([n; 32]),
        }
    }

    fn journaled(height: u32, n: u8, fx: Option<Vec<Fx>>) -> Journaled {
        Journaled {
            disconnect: false,
            height,
            block: Hash256::from_display_bytes([n; 32]),
            fx,
        }
    }

    /// O2b-5q r1 m6: an attempt journaled with no record (its record failed, or the session ended
    /// mid-attempt) is dropped when a later attempt's record is merged, and that record keeps its
    /// own fx; a record of another block gets nothing.
    #[test]
    fn an_unrecorded_attempt_does_not_keep_a_later_record_from_its_fx() {
        let journal = FxJournal::default();
        journal.0.lock().expect("journal").extend([
            journaled(10, 1, Some(vec![unmine(7)])),
            journaled(11, 2, Some(vec![unmine(8)])),
        ]);
        let record = |h: i64, n: u8| {
            Record::Outcome(Outcome::connect(Ident {
                h,
                b: Hash256::from_display_bytes([n; 32]),
                org: Origin::Tip,
            }))
        };
        let mut records = vec![record(11, 3), record(11, 2)];
        journal.merge(&mut records);
        let fx = |r: &Record| match r {
            Record::Outcome(o) => o.o().get("fx").cloned(),
            _ => None,
        };
        assert_eq!(fx(&records[0]), None, "another block at the height");
        assert_eq!(fx(&records[1]), Some(Value::Arr(vec![unmine(8).to_value()])));
        assert!(journal.0.lock().expect("journal").is_empty(), "the unrecorded attempt dropped");
    }

    /// L3's fix F4 on O2b-5b r1: `ban_reset`'s `ok` is the meta store's reset, true for a
    /// banned masternode and false for one without an entry, and the list's `mn_changed` follows
    /// every ban entry.
    // Core: masternode/meta.cpp:187-207; validation.cpp:2994-3000 at the pin
    #[test]
    fn ban_reset_carries_the_meta_store_s_result_before_mn_changed() {
        use dash_p2p_core::PlatformBan;
        use dash_primitives::BlockHash;
        use dash_types::codec::BaseCodec;
        use dashd_masternode::meta::MasternodeMetaMan;

        let metaman = Arc::new(MasternodeMetaMan::new());
        let (banned, absent) = (ProTxHash::from([1; 32]), ProTxHash::from([2; 32]));
        let mut msg = vec![1; 32];
        msg.extend_from_slice(&5i32.to_le_bytes());
        msg.extend_from_slice(&[0; 32 + 96]);
        let msg = PlatformBan::decode(&mut msg.as_slice()).expect("a platformban");
        assert!(metaman.set_platform_ban([9; 32], &banned, 5, msg));
        assert!(metaman.info(&banned).platform_ban);

        let journal = FxJournal::default();
        let mut bans =
            RecordingBans(MetaPlatformBans(Arc::clone(&metaman)), Arc::clone(&journal.1));
        bans.reset(&banned, 7).expect("recorded");
        bans.reset(&absent, 7).expect("recorded");
        let list = Arc::new(MnList::new(BlockHash::from([3; 32]), 7, 0));
        Notices(Arc::clone(&journal.1)).notify_masternode_list_changed(
            false,
            &list,
            &Arc::new(MnListDiff::default()),
        );
        let report = FinishReport {
            result: Ok(()),
            effects: EffectCoverage::Known {
                emitted: vec![
                    Effect::ResetPlatformBan {
                        pro_tx_hash: banned,
                        height: 7,
                    },
                    Effect::ResetPlatformBan {
                        pro_tx_hash: absent,
                        height: 7,
                    },
                ],
                completed: 2,
            },
        };
        let mut applied =
            std::mem::take(&mut *journal.1.lock().unwrap_or_else(PoisonError::into_inner));
        let reset = |id: &ProTxHash, ok| Fx::BanReset {
            pro_tx_hash: Hash256::from_wire_bytes(*id.as_bytes()),
            height: 7,
            ok,
        };
        assert_eq!(
            render(&report, &mut applied),
            Some(vec![
                reset(&banned, true),
                reset(&absent, false),
                Fx::MnChanged {
                    undo: false
                }
            ])
        );
        assert!(!metaman.info(&banned).platform_ban, "the reset applied");
    }

    /// L3's fix F8 on O2b-5b r1: a new open's registration drops what an earlier open applied
    /// and no attempt took.
    #[test]
    fn a_new_open_starts_with_nothing_applied() {
        let journal = FxJournal::default();
        {
            let mut applied = journal.1.lock().expect("applied");
            applied.bans.push_back((ProTxHash::from([1; 32]), 7, true));
            applied.notified = Some(true);
        }
        let signals = ValidationSignals::default();
        let _bans = journal.record_bans(
            MetaPlatformBans(Arc::new(dashd_masternode::meta::MasternodeMetaMan::new())),
            &signals,
        );
        let applied = journal.1.lock().expect("applied");
        assert!(applied.bans.is_empty());
        assert_eq!(applied.notified, None);
    }
}
