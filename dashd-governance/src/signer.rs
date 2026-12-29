//! `GovernanceSigner` on a masternode: at each tip it plans the next superblock's payments,
//! builds and signs the trigger when this masternode is the first projected payee, and votes
//! FUNDING on the triggers with its operator key. Each tip is one governance command on V,
//! under the governance lock once; its effects go to the effects worker after the lock is
//! released, the objects announced before the votes. While the operator is halted
//! ([`GovOperator::halted`]), a tip does none of this.
//!
//! Core cites are read at the oracle pin (dash-oracle-sys/pins.txt).

use std::sync::{Arc, Mutex, PoisonError};

use dash_dml::{MnList, StoreError};
use dash_governance::GovParams;
use dash_governance::exception::{ExceptionType, GovException};
use dash_governance::manager::{CollateralLookup, Effects, GovClock, Manager};
use dash_governance::object::{self, Check, FoundCollateral};
use dash_governance::signer::{
    ActiveTrigger, FundingTriggerVote, NoVoteStep, PlanGates, SignerState, YesDecision,
    no_vote_steps, superblock_plan, trigger_template, yes_decision,
};
use dash_governance::strings::hash_hex;
use dash_governance::trigger::Superblock;
use dash_governance::vote::{self, OUTCOME_YES, SIGNAL_FUNDING};
use dash_primitives::{GovObject, GovVote, OutPoint, TxHash, VoteOutcome, VoteSignal};
use dash_types::Numeric as _;
use dashd_chainstate::chain::no_wait_marked;

use crate::exec::{GovChain, GovExec};
use crate::handle::{GovernanceHandle, TipDone};
use crate::operator::GovOperator;

/// `SignBasic`'s failed assertion, which ends Core's process.
// Core: active/masternode.cpp:300
pub const SIGN_BASIC_ASSERT: &str = "active/masternode.cpp:300: CActiveMasternodeManager::SignBasic: Assertion `sig.IsValid()' failed.";

/// The governance signer of one masternode.
pub struct GovSigner<E> {
    gov: Arc<GovernanceHandle<E>>,
    operator: Arc<dyn GovOperator>,
    state: Arc<Mutex<SignerState>>,
}

impl<E: GovExec + 'static> GovSigner<E> {
    pub fn new(gov: Arc<GovernanceHandle<E>>, operator: Arc<dyn GovOperator>) -> Self {
        Self {
            gov,
            operator,
            state: Arc::default(),
        }
    }

    /// `votedFundingYesTrigger`.
    pub fn voted_yes(&self) -> Option<FundingTriggerVote> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).voted_yes
    }

    /// `UpdatedBlockTip(pindex)` at `height` as one governance command, waited for: `None` when
    /// the executor dropped it unrun.
    // Core: governance/signing.cpp:325-338
    pub fn updated_block_tip(&self, height: i32) -> Option<()> {
        self.gov.signer_command(self.steps(height)).wait()
    }

    /// `UpdatedBlockTip(pindex)` at `height`, then governance's own `UpdatedBlockTip` at the same
    /// height while it is loaded, as one governance command, waited for from a thread that may
    /// wait on V: `None` when the executor dropped it unrun, else the tip's answer.
    // Core: active/context.cpp:110-112; validationinterface.cpp:215-227
    pub fn updated_block_tip_with_governance(&self, height: i32) -> Option<Option<TipDone>> {
        debug_assert!(!no_wait_marked(), "the signer's tip is waited for off the no-wait threads");
        self.gov.signer_then_tip(height, self.steps(height)).wait()
    }

    fn steps(
        &self,
        height: i32,
    ) -> impl FnOnce(&GovernanceHandle<E>, &mut Manager, &dyn GovChain) -> (bool, Effects) + Send + use<E>
    {
        let (operator, state) = (Arc::clone(&self.operator), Arc::clone(&self.state));
        move |gov: &GovernanceHandle<E>, m: &mut Manager, chain: &dyn GovChain| {
            let mut tip = Tip {
                m,
                chain,
                operator: &*operator,
                params: gov.params(),
                list: chain.dmn_list(),
                height,
                synced: gov.env().synced(),
                clock: GovClock::default(),
                identity: operator.identity(),
                effects: Effects::default(),
            };
            let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
            // A stop is V's to act on once the command returns; the tip ends there.
            (tip.run(&mut state, || gov.env().clock()).is_ok(), tip.effects)
        }
    }
}

/// The command reached V's fatal or assert path.
struct Stopped;

macro_rules! log {
    ($($arg:tt)*) => { tracing::debug!(target: "gobject", $($arg)*) };
}

/// The signer's reads and writes inside one tip's command.
struct Tip<'a> {
    m: &'a mut Manager,
    chain: &'a dyn GovChain,
    operator: &'a dyn GovOperator,
    params: &'a GovParams,
    /// `GetListAtChainTip()`.
    list: Arc<MnList>,
    height: i32,
    /// `m_mn_sync.IsSynced()`.
    synced: bool,
    clock: GovClock,
    /// `GetProTxHash()` and `GetOutPoint()`, read once.
    identity: (Option<[u8; 32]>, OutPoint),
    effects: Effects,
}

/// A trigger reads no collateral.
struct NoCollateral;

impl CollateralLookup for NoCollateral {
    fn find_collateral(&self, _: &[u8; 32]) -> Option<FoundCollateral<'_>> {
        None
    }
}

fn absorb(into: &mut Effects, from: Effects) {
    into.relay_objects.extend(from.relay_objects);
    into.relay_votes.extend(from.relay_votes);
    into.forget_requests.extend(from.forget_requests);
    into.sync_bumps.extend(from.sync_bumps);
    into.meta.extend(from.meta);
}

/// `obj` with the masternode outpoint and signature set.
fn with_signer(obj: &GovObject, outpoint: OutPoint, sig: Vec<u8>) -> GovObject {
    let (parent, collateral, data) = (obj.hash_parent(), obj.collateral_hash(), obj.data().clone());
    GovObject::new(
        parent,
        obj.revision(),
        obj.time(),
        collateral,
        data,
        obj.object_type(),
        outpoint,
        sig,
    )
}

impl Tip<'_> {
    /// The tip's steps in Core's order. `clock` is read once, right before the superblock plan,
    /// and serves the whole command.
    // Core: governance/signing.cpp:325-338
    fn run(
        &mut self,
        state: &mut SignerState,
        clock: impl FnOnce() -> GovClock,
    ) -> Result<(), Stopped> {
        let h = self.height;
        state.reset_at_tip(h);
        if self.operator.halted() {
            return Ok(());
        }
        let gates = PlanGates {
            governance_valid: self.m.superblocks().is_loaded(),
            synced: self.synced,
            voted_yes: state.voted_yes.is_some(),
        };
        self.clock = clock();
        let mut approved = 0;
        let approve = || {
            let list = self.m.approved_proposals(&self.list, self.params);
            if list.is_empty() {
                log!("CreateSuperblockCandidate -- nHeight:{h} empty approvedProposals");
            }
            approved = list.len();
            list
        };
        let plan = match superblock_plan(h, gates, approve, self.clock.now, self.params) {
            Ok(plan) => plan,
            Err(e) => {
                let what =
                    format!("CreateSuperblockCandidate -- {}: {}", hash_hex(&e.proposal), e.what);
                return Err(self.stop(what));
            }
        };
        if plan.is_none() && approved > 0 {
            log!(
                "CreateSuperblockCandidate -- CreateSuperblockCandidate nHeight:{h} empty payments"
            );
        }
        let trigger = match &plan {
            Some(sb) => self.create_trigger(sb)?,
            None => None,
        };
        self.vote_triggers(state, trigger.as_ref(), plan.map(|sb| sb.height))?;
        if self.m.superblocks().best(&self.list, h, self.m.objects(), self.params).is_some() {
            state.voted_yes = None;
        }
        Ok(())
    }

    fn stop(&self, what: String) -> Stopped {
        self.chain.fatal(what);
        Stopped
    }

    fn sign(&self, hash: &[u8; 32]) -> Result<Vec<u8>, Stopped> {
        self.operator.sign_basic(hash).ok_or_else(|| {
            self.chain.assert_failed(SIGN_BASIC_ASSERT.to_owned());
            Stopped
        })
    }

    /// `CreateGovernanceTrigger(sb_opt)`: the trigger to vote YES on, ours or an identical one
    /// already stored.
    // Core: governance/signing.cpp:122-180
    fn create_trigger(&mut self, sb: &Superblock) -> Result<Option<GovObject>, Stopped> {
        let template = trigger_template(sb, self.clock.adjusted, self.params);
        if let Some(identical) = self.m.find_by_data_hash(&object::data_hash(&template)) {
            return Ok(Some(identical.clone()));
        }
        let payee = match self.chain.tip_payee() {
            Ok(payee) => payee,
            Err(e @ StoreError::ListUnavailable(_)) => {
                log!("CreateGovernanceTrigger -- masternode list unavailable: {e}");
                return Ok(None);
            }
            Err(e) => {
                return Err(self.stop(format!("CreateGovernanceTrigger -- GetListForBlock: {e}")));
            }
        };
        let (pro_tx, outpoint) = self.identity;
        if payee.is_none() {
            log!("CreateGovernanceTrigger -- payee list is empty");
            return Ok(None);
        } else if payee != pro_tx {
            log!("CreateGovernanceTrigger -- we are not the payee, skipping");
            return Ok(None);
        }
        let sig =
            self.sign(&object::signature_hash(&with_signer(&template, outpoint, Vec::new())))?;
        let obj = with_signer(&template, outpoint, sig);
        let check = Check::Collateral {
            list: &self.list,
            found: None,
        };
        let validity = object::is_valid_locally(&obj, false, check, self.params);
        if validity.bad_signature {
            log!("{}", object::BAD_SIGNATURE_LOG);
        }
        if !validity.valid {
            log!("CreateGovernanceTrigger -- Created trigger is invalid:{}", validity.error);
            return Ok(None);
        }
        if !self.m.rate_check_local(&obj, &self.clock, self.params) {
            let hex = hash_hex(&object::hash(&obj));
            log!(
                "CreateGovernanceTrigger -- Trigger rejected because of rate check failure hash({hex})"
            );
            return Ok(None);
        }
        let (list, clock, synced) = (&*self.list, &self.clock, self.synced);
        let (_, effects) =
            self.m.add_local_object_at(&obj, list, clock, synced, self.params, &NoCollateral);
        absorb(&mut self.effects, effects);
        Ok(Some(obj))
    }

    /// `VoteGovernanceTriggers(trigger_opt, superblock_height, nHeight)`.
    // Core: governance/signing.cpp:182-297
    fn vote_triggers(
        &mut self,
        state: &mut SignerState,
        trigger: Option<&GovObject>,
        planned: Option<i32>,
    ) -> Result<(), Stopped> {
        let (pro_tx, outpoint) = self.identity;
        if pro_tx.is_none() || !self.synced {
            return Ok(());
        }
        if let (Some(trigger), Some(planned)) = (trigger, planned) {
            let hash = object::hash(trigger);
            let hex = hash_hex(&hash);
            let record = self.m.current_mn_votes(&hash, &outpoint);
            let decision = yes_decision(record);
            let ours = record.and_then(|r| r.get(&SIGNAL_FUNDING)).map_or(0, |i| i.outcome);
            if decision != YesDecision::Vote {
                let ours = vote::outcome_to_string(ours);
                log!(
                    "VoteGovernanceTriggers -- Not voting YES-FUNDING for trigger:{hex}, we voted {ours} for it already"
                );
            } else if self.vote(hash, OUTCOME_YES)? {
                log!("VoteGovernanceTriggers -- Voting YES-FUNDING for new trigger:{hex} success");
            } else {
                log!("VoteGovernanceTriggers -- Voting YES-FUNDING for new trigger:{hex} failed");
                return Ok(());
            }
            state.record_yes(decision, hash, object::data_hash(trigger), planned);
        }

        let m = &*self.m;
        let obj = |h: &[u8; 32]| m.object(h).and_then(|_| m.object_for_hash(h));
        let triggers: Vec<_> = (m.active_triggers().into_iter())
            .map(|(hash, height)| ActiveTrigger {
                hash,
                height,
                data_hash: obj(&hash).map(object::data_hash),
                our_record: m.current_mn_votes(&hash, &outpoint),
            })
            .collect();
        let (h, voted, matched) = (self.height, state.voted_yes, trigger.is_some());
        let steps =
            no_vote_steps(&triggers, m.cached_height(), h, voted, planned, matched, self.params);
        let Some(steps) = steps else {
            let sb = planned.unwrap_or_default();
            log!(
                "VoteGovernanceTriggers -- Not voting NO-FUNDING at height:{h}, waiting for a trigger for superblock:{sb}"
            );
            return Ok(());
        };
        for (hash, step) in steps {
            let hex = hash_hex(&hash);
            let prefix = "VoteGovernanceTriggers -- Not voting NO-FUNDING for";
            match step {
                NoVoteStep::Unknown => log!("{prefix} unknown trigger {hex}"),
                NoVoteStep::Outdated => log!("{prefix} outdated trigger:{hex}"),
                NoVoteStep::NotMature => {
                    log!("{prefix} trigger:{hex}, its maturity window has not started")
                }
                NoVoteStep::VotedYes => log!("{prefix} trigger:{hex}, we voted yes for it already"),
                NoVoteStep::AlreadyVoted(outcome) => {
                    let ours = vote::outcome_to_string(outcome);
                    log!("{prefix} trigger:{hex}, we voted {ours} for it already");
                }
                NoVoteStep::Vote(outcome) => {
                    let out = vote::outcome_to_string(outcome).to_ascii_uppercase();
                    let done = if self.vote(hash, outcome)? {
                        "success"
                    } else {
                        "failed"
                    };
                    log!("VoteGovernanceTriggers -- Voting {out}-FUNDING for trigger:{hex} {done}");
                }
            }
        }
        Ok(())
    }

    /// `VoteFundingTrigger(hash, outcome)`: whether `ProcessVoteAndRelay` accepted the vote.
    // Core: governance/signing.cpp:299-313
    fn vote(&mut self, hash: [u8; 32], outcome: i32) -> Result<bool, Stopped> {
        let (parent, signal) = (TxHash::from_lendian(hash), VoteSignal::new(SIGNAL_FUNDING as u32));
        let (outpoint, adjusted) = (self.identity.1, self.clock.adjusted);
        let build = |sig| {
            GovVote::new(outpoint, parent, VoteOutcome::new(outcome as u32), signal, adjusted, sig)
        };
        let sig = self.sign(&vote::signature_hash(&build(Vec::new())))?;
        let (list, clock, synced) = (&*self.list, &self.clock, self.synced);
        let (out, effects) =
            self.m.process_local_vote_at(&build(sig), list, clock, synced, self.params);
        absorb(&mut self.effects, effects);
        let exception = match out.result {
            Ok(true) => return Ok(true),
            Ok(false) => GovException::new(ExceptionType::None, "", 0),
            Err(e) => e,
        };
        let hex = hash_hex(&hash);
        log!("VoteFundingTrigger -- Vote FUNDING {outcome} for trigger:{hex} failed:{exception}");
        Ok(false)
    }
}

#[cfg(test)]
mod tests;
