//! Outbound sig-share collection, packing and periodic cleanup.
use super::inv::SigSharesInv;
use super::manager::SigSharesManager;
use super::state::{SigSharesNodeState, UNINITIALIZED_SESSION_ID};
use crate::dkg::wire::{BatchedSigShare, BatchedSigShares, QuorumHash, SigSesAnn, SigShare};
use crate::sigenv::{
    PeerId, QuorumKey, QuorumLookup, RecSigReads, ShareRecovery, SharesEffect, SharesEnv, SigMsg,
    SigSharesNet, SigningQuorum,
};
use dash_evo::types::ProTxHash;
use dash_params::{LlmqType, MAX_LLMQ_SIZE};
use dash_types::Numeric;
use rand_core::Rng;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const REQUEST_TIMEOUT_S: i64 = 5;
const SESSION_TIMEOUT_S: i64 = 60;
const MAX_REQUESTS_PER_PEER: usize = 32;
const MAX_SES_ANN: usize = 100;
const MAX_INV: usize = 200;
const MAX_INNER: usize = MAX_LLMQ_SIZE as usize;
const MAX_SHARES: usize = 32;
const SEND_BACKOFF_MS: i64 = 2_000;
const MAX_BACKOFF_MS: i64 = 10_000;

/// Quorums by key, each with its type.
pub type QuorumKeys = BTreeMap<QuorumKey, LlmqType>;

/// Those of `quorums` that are inactive or unknown. A failed lookup counts as gone.
pub fn gone_quorums(quorums: &QuorumKeys, lookup: &impl QuorumLookup) -> BTreeSet<QuorumKey> {
    let there = |t: LlmqType, hash: &QuorumHash| {
        matches!(lookup.is_quorum_active(t, hash), Ok(true))
            && matches!(lookup.get_quorum(t, hash), Ok(Some(_)))
    };
    quorums.iter().filter(|((_, hash), t)| !there(**t, hash)).map(|(key, _)| *key).collect()
}

fn shuffle<T>(v: &mut [T], rng: &mut impl Rng) {
    for i in (1..v.len()).rev() {
        v.swap(i, (rng.next_u64() % (i as u64 + 1)) as usize);
    }
}

fn ensure_session_id<Q: SigningQuorum>(
    state: &mut SigSharesNodeState<Q>,
    hash: &[u8; 32],
    rng: &mut impl Rng,
) -> Option<(u32, Option<SigSesAnn>)> {
    let assigned = state.sessions.get(hash)?.send_session_id;
    if assigned != UNINITIALIZED_SESSION_ID {
        return Some((assigned, None));
    }
    let used: BTreeSet<u32> = state.sessions.values().map(|s| s.send_session_id).collect();
    let id = loop {
        let id = rng.next_u32();
        if id != UNINITIALIZED_SESSION_ID && !used.contains(&id) {
            break id;
        }
    };
    let s = state.sessions.get_mut(hash)?;
    s.send_session_id = id;
    let announcement =
        SigSesAnn::new(id, s.llmq_type, s.quorum_hash, s.id.into(), s.msg_hash.into());
    Some((id, Some(announcement)))
}

/// What one concentrated send did, for the caller's log: Core prints each line as it happens.
// Core: v24.0.0 l/signing_shares.cpp:1053-1075 CollectSigSharesToSendConcentrated
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConcentratedSend {
    /// `count` recovery members were skipped as invalid or unconnected.
    Skipped {
        sign_hash: [u8; 32],
        count: i32,
    },
    /// The share goes to `pro_tx`, attempt `attempt` (counted from 1); the peer may be absent.
    SendingTo {
        sign_hash: [u8; 32],
        pro_tx: ProTxHash,
        attempt: i32,
    },
}

impl<Q: SigningQuorum> SigSharesManager<Q> {
    /// The concentrated sends of the last [`Self::send_tick`], in order.
    pub fn take_concentrated(&mut self) -> Vec<ConcentratedSend> {
        std::mem::take(&mut self.concentrated)
    }

    /// Collect outbound requests, responses, announcements and concentrated sends.
    // Core: v24.0.0 l/signing_shares.cpp:876-1083 CollectSigSharesToRequest, CollectSigSharesToSend,
    // CollectSigSharesToSendConcentrated, CollectSigSharesToAnnounce
    pub fn send_tick<L, R, N, S>(
        &mut self,
        env: &SharesEnv<'_, L, R, N, S>,
        rng: &mut impl Rng,
    ) -> Vec<SharesEffect>
    where
        L: QuorumLookup<Quorum = Q>,
        R: RecSigReads,
        N: SigSharesNet,
        S: ShareRecovery,
    {
        self.concentrated.clear();
        let now = env.now.secs();
        let connected: Vec<_> = env.net.fully_connected();
        let connected_ids: BTreeSet<_> = connected.iter().map(|p| p.id).collect();
        let mut req: BTreeMap<PeerId, BTreeMap<[u8; 32], SigSharesInv>> = BTreeMap::new();
        let mut out: BTreeMap<PeerId, BTreeMap<[u8; 32], BatchedSigShares>> = BTreeMap::new();
        let mut ann: BTreeMap<PeerId, BTreeMap<[u8; 32], SigSharesInv>> = BTreeMap::new();
        let mut direct: BTreeMap<PeerId, Vec<SigShare>> = BTreeMap::new();
        let mut ses: BTreeMap<PeerId, Vec<SigSesAnn>> = BTreeMap::new();

        let mut peers: Vec<_> = self
            .node_states
            .iter()
            .filter_map(|(&p, s)| (!s.sessions.is_empty()).then_some(p))
            .collect();
        shuffle(&mut peers, rng);
        let mut recovered = BTreeMap::new();
        let mut is_recovered = |hash: &[u8; 32]| {
            *recovered
                .entry(*hash)
                .or_insert_with(|| env.recsigs.has_for_session(hash).unwrap_or(false))
        };
        for peer in peers {
            let state = self.node_states.get_mut(&peer).unwrap();
            if state.banned {
                continue;
            }
            state.requested_sig_shares.erase_if(|_, t| now - *t >= REQUEST_TIMEOUT_S);
            let hashes: Vec<_> = state.sessions.keys().copied().collect();
            for hash in hashes {
                let s = state.sessions.get_mut(&hash).unwrap();
                if env.sporks.all_members_connected(s.llmq_type) || is_recovered(&hash) {
                    continue;
                }
                for i in 0..s.announced.inv.len() {
                    if !s.announced.inv[i] {
                        continue;
                    }
                    let key = (hash, i as u16);
                    if self.sig_shares.has(&key) {
                        s.announced.inv[i] = false;
                        continue;
                    }
                    if state.requested_sig_shares.size() >= MAX_REQUESTS_PER_PEER {
                        break;
                    }
                    if let Some((other, t)) = self.sig_shares_requested.get(&key)
                        && (now - *t < REQUEST_TIMEOUT_S || *other == peer)
                    {
                        continue;
                    }
                    state.requested_sig_shares.add(&key, now);
                    self.sig_shares_requested.get_or_add(&key).clone_from(&(peer, now));
                    s.announced.inv[i] = false;
                    let inv =
                        req.entry(peer).or_default().entry(hash).or_insert_with(|| SigSharesInv {
                            session_id: UNINITIALIZED_SESSION_ID,
                            inv: vec![false; s.announced.inv.len()],
                        });
                    inv.set(i as u16, true);
                }
            }
        }

        for (&peer, state) in &mut self.node_states {
            if state.banned {
                continue;
            }
            let hashes: Vec<_> = state.sessions.keys().copied().collect();
            for hash in hashes {
                let s = state.sessions.get_mut(&hash).unwrap();
                if env.sporks.all_members_connected(s.llmq_type) || is_recovered(&hash) {
                    continue;
                }
                let mut v = Vec::new();
                for i in 0..s.requested.inv.len() {
                    if s.requested.inv[i] {
                        s.requested.inv[i] = false;
                        if let Some(sh) = self.sig_shares.get(&(hash, i as u16)) {
                            v.push(BatchedSigShare::new(i as u16, sh.sig_share()));
                        }
                    }
                }
                if !v.is_empty() {
                    out.entry(peer)
                        .or_default()
                        .insert(hash, BatchedSigShares::new(UNINITIALIZED_SESSION_ID, v));
                }
            }
        }

        let mut queued = Vec::new();
        self.sig_shares_queued_to_announce.for_each(|(h, member), _| queued.push((*h, *member)));
        for (hash, member) in queued {
            let Some(share) = self.sig_shares.get(&(hash, member)).cloned() else {
                continue;
            };
            // Core: v24.0.0 l/signing_shares.cpp:1129 asserts GetLLMQ; intake queues known types only.
            let Some(params) = env.chain.consensus.llmq(share.llmq_type()) else {
                continue;
            };
            let size = usize::from(params.size);
            for peer in env.net.quorum_nodes(share.llmq_type(), &share.quorum_hash()) {
                let state = self.node_states.entry(peer).or_default();
                if state.banned {
                    continue;
                }
                let s = state.get_or_create_session_from_share(&share, params);
                s.knows.init(size);
                if s.knows.inv[usize::from(member)] {
                    continue;
                }
                s.knows.set(member, true);
                let inv =
                    ann.entry(peer).or_default().entry(hash).or_insert_with(|| SigSharesInv {
                        session_id: UNINITIALIZED_SESSION_ID,
                        inv: vec![false; size],
                    });
                inv.set(member, true);
            }
        }
        self.sig_shares_queued_to_announce.clear();

        let mut by_protx = BTreeMap::new();
        for p in connected {
            if let Some(x) = p.verified_pro_tx {
                by_protx.entry(x).or_insert(p.id);
            }
        }
        for signed in self.signed_sessions.values_mut() {
            let t = signed.quorum.llmq_type();
            if !env.sporks.all_members_connected(t)
                || env.now.ms < signed.next_attempt_time
                || signed.attempt >= i32::from(signed.quorum.params().recovery_members)
            {
                continue;
            }
            let order = env
                .recovery
                .recovery_member_order(signed.quorum.members(), signed.sig_share.id().as_bytes());
            if order.is_empty() {
                continue;
            }
            let sign_hash = *signed.sig_share.sign_hash().as_bytes();
            let first = signed.attempt;
            for a in first..i32::from(signed.quorum.params().recovery_members) {
                let p = &signed.quorum.members()[order[(a as usize) % order.len()]];
                if signed.quorum.is_valid_member(p)
                    && (Some(*p) == env.signer.my_pro_tx || by_protx.contains_key(p))
                {
                    if a != first {
                        self.concentrated.push(ConcentratedSend::Skipped {
                            sign_hash,
                            count: a - first,
                        });
                    }
                    signed.attempt = a;
                    break;
                }
            }
            let shift = signed.send_count.clamp(0, 3) as u32;
            signed.next_attempt_time =
                env.now.ms.saturating_add((SEND_BACKOFF_MS * (1_i64 << shift)).min(MAX_BACKOFF_MS));
            let p = signed.quorum.members()[order[(signed.attempt as usize) % order.len()]];
            signed.attempt += 1;
            signed.send_count += 1;
            self.concentrated.push(ConcentratedSend::SendingTo {
                sign_hash,
                pro_tx: p,
                attempt: signed.attempt,
            });
            if let Some(peer) = by_protx.get(&p) {
                direct.entry(*peer).or_default().push(signed.sig_share.clone());
            }
        }

        for (peer, m) in req.iter_mut() {
            let state = self.node_states.get_mut(peer).unwrap();
            for (hash, x) in m {
                if let Some((id, a)) = ensure_session_id(state, hash, rng) {
                    if let Some(a) = a {
                        ses.entry(*peer).or_default().push(a);
                    }
                    x.session_id = id;
                }
            }
        }
        for (peer, m) in out.iter_mut() {
            let state = self.node_states.get_mut(peer).unwrap();
            for (hash, x) in m {
                if let Some((id, a)) = ensure_session_id(state, hash, rng) {
                    if let Some(a) = a {
                        ses.entry(*peer).or_default().push(a);
                    }
                    let shares = x.sig_shares().to_vec();
                    *x = BatchedSigShares::new(id, shares);
                }
            }
        }
        for (peer, m) in ann.iter_mut() {
            let state = self.node_states.get_mut(peer).unwrap();
            for (hash, x) in m {
                if let Some((id, a)) = ensure_session_id(state, hash, rng) {
                    if let Some(a) = a {
                        ses.entry(*peer).or_default().push(a);
                    }
                    x.session_id = id;
                }
            }
        }
        self.pack(ses, req, out, ann, direct, &connected_ids)
    }

    fn pack(
        &self,
        mut ses: BTreeMap<PeerId, Vec<SigSesAnn>>,
        req: BTreeMap<PeerId, BTreeMap<[u8; 32], SigSharesInv>>,
        out: BTreeMap<PeerId, BTreeMap<[u8; 32], BatchedSigShares>>,
        ann: BTreeMap<PeerId, BTreeMap<[u8; 32], SigSharesInv>>,
        direct: BTreeMap<PeerId, Vec<SigShare>>,
        connected: &BTreeSet<PeerId>,
    ) -> Vec<SharesEffect> {
        let mut result = Vec::new();
        let peers: BTreeSet<_> = ses
            .keys()
            .chain(req.keys())
            .chain(out.keys())
            .chain(ann.keys())
            .chain(direct.keys())
            .filter(|peer| connected.contains(peer))
            .copied()
            .collect();
        for peer in peers {
            let mut msgs = Vec::new();
            if let Some(v) = ses.remove(&peer) {
                for c in v.chunks(MAX_SES_ANN) {
                    msgs.push(SigMsg::SesAnn(c.to_vec()));
                }
            }
            if let Some(v) = req.get(&peer) {
                let x: Vec<_> = v.values().map(SigSharesInv::to_wire).collect();
                for c in x.chunks(MAX_INV) {
                    msgs.push(SigMsg::GetSigShares(c.to_vec()));
                }
            }
            if let Some(v) = out.get(&peer) {
                let mut c = Vec::new();
                let mut n = 0;
                for x in v.values() {
                    let k = x.sig_shares().len();
                    if n + k > MAX_INNER && !c.is_empty() {
                        msgs.push(SigMsg::BSigShares(std::mem::take(&mut c)));
                        n = 0;
                    }
                    n += k;
                    c.push(x.clone());
                }
                if !c.is_empty() {
                    msgs.push(SigMsg::BSigShares(c));
                }
            }
            if let Some(v) = ann.get(&peer) {
                let x: Vec<_> = v.values().map(SigSharesInv::to_wire).collect();
                for c in x.chunks(MAX_INV) {
                    msgs.push(SigMsg::SigSharesInv(c.to_vec()));
                }
            }
            if let Some(v) = direct.get(&peer) {
                for c in v.chunks(MAX_SHARES) {
                    msgs.push(SigMsg::SigShare(c.to_vec()));
                }
            }
            if !msgs.is_empty() {
                result.push(SharesEffect::Send {
                    peer,
                    msgs,
                });
            }
        }
        result
    }

    /// The first part of Core's `Cleanup`: when one is due, the quorums of all shares. The caller
    /// passes those that are [`gone_quorums`] to [`cleanup_sessions`](Self::cleanup_sessions).
    /// Core removes a share of any quorum it did not look up; here it waits for the next cleanup.
    // Core: v24.0.0 l/signing_shares.cpp:1317-1456 Cleanup
    pub fn cleanup_due(&mut self, now_ms: i64) -> Option<QuorumKeys> {
        if !self.cleanup_throttler.try_cleanup(now_ms, 5_000) {
            return None;
        }
        let mut quorums = QuorumKeys::new();
        self.sig_shares.for_each(|_, share| {
            let key = (share.llmq_type().to_base(), share.quorum_hash());
            quorums.insert(key, share.llmq_type());
        });
        Some(quorums)
    }

    /// Remove inactive, recovered, expired and disconnected state.
    // Core: v24.0.0 l/signing_shares.cpp:1317-1456 Cleanup
    pub fn cleanup_sessions<L, R, N, S>(
        &mut self,
        gone: &BTreeSet<QuorumKey>,
        env: &SharesEnv<'_, L, R, N, S>,
    ) where
        L: QuorumLookup<Quorum = Q>,
        R: RecSigReads,
        N: SigSharesNet,
        S: ShareRecovery,
    {
        let now = env.now.secs();
        let mut remove = BTreeSet::new();
        for (&h, &t) in &self.time_seen_for_sessions {
            if now - t >= SESSION_TIMEOUT_S || env.recsigs.has_for_session(&h).unwrap_or(false) {
                remove.insert(h);
            }
        }
        self.sig_shares.for_each(|(h, _), sh| {
            if gone.contains(&(sh.llmq_type().to_base(), sh.quorum_hash())) {
                remove.insert(*h);
            }
        });
        for h in remove {
            self.remove_session(&h);
        }
        let connected: BTreeSet<_> = env.net.fully_connected().into_iter().map(|p| p.id).collect();
        // Core: v24.0.3 l/signing_shares.cpp:1460-1486; pending_reads has no Core equivalent
        self.remove_peers_if(|p| !connected.contains(&p));
    }

    #[cfg(test)]
    fn cleanup<L, R, N, S>(&mut self, env: &SharesEnv<'_, L, R, N, S>)
    where
        L: QuorumLookup<Quorum = Q>,
        R: RecSigReads,
        N: SigSharesNet,
        S: ShareRecovery,
    {
        if let Some(quorums) = self.cleanup_due(env.now.ms) {
            self.cleanup_sessions(&gone_quorums(&quorums, env.lookup), env);
        }
    }

    /// Restart the timeout of a signing session we have seen, when we re-sign it. A session we
    /// have not seen stays unseen.
    // Core: v24.0.3 l/signing_shares.cpp:890-899 CSigSharesManager::AsyncSignIfMember
    pub fn restart_session_timeout(&mut self, sign_hash: &[u8; 32], now: crate::sigenv::Now) {
        if let Some(seen) = self.time_seen_for_sessions.get_mut(sign_hash) {
            *seen = now.secs();
        }
    }

    /// Queue all known shares for re-announcement after a resign.
    // Core: v24.0.3 l/signing_shares.cpp:1684-1708 ForceReAnnouncement
    pub fn force_reannouncement(
        &mut self,
        quorum: Arc<Q>,
        t: LlmqType,
        id: [u8; 32],
        msg: [u8; 32],
        sporks: crate::sigenv::SporkFacts,
    ) {
        if sporks.all_members_connected(t) {
            return;
        }
        let h = dash_evo::locks::sign_hash(t, quorum.quorum_hash(), &id, &msg);
        if let Some(sigs) = self.sig_shares.get_all_for_sign_hash(&h) {
            for m in sigs.keys() {
                *self.sig_shares_queued_to_announce.get_or_add(&(h, *m)) = true;
            }
        }
        for s in self.node_states.values_mut() {
            if let Some(x) = s.session_by_sign_hash_mut(&h) {
                x.knows.set_all(false);
                x.send_session_id = UNINITIALIZED_SESSION_ID;
            }
        }
    }

    // Core: v24.0.3 l/signing_shares.cpp:1489-1502 RemoveSigSharesForSession; share_reads and pending_reads have no Core equivalent
    pub(super) fn remove_session(&mut self, h: &[u8; 32]) {
        for s in self.node_states.values_mut() {
            s.remove_session(h);
        }
        self.sig_shares.erase_all_for_sign_hash(h);
        self.sig_shares_requested.erase_all_for_sign_hash(h);
        self.sig_shares_queued_to_announce.erase_all_for_sign_hash(h);
        self.share_reads.retain(|(hash, _), _| hash != h);
        self.pending_reads.retain(|(_, (hash, _)), _| hash != h);
        self.time_seen_for_sessions.remove(h);
        self.signed_sessions.remove(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg::bls::{BlsCtx, BlsPkValue, BlsSigValue};
    use crate::dkg::rng::SeededRng;
    use crate::dkg::wire::SigShareBytes;
    use crate::sigenv::fakes::{FakeLookup, FakeNet, FakeQuorum, FakeRecSigs, FakeRecovery};
    use crate::sigenv::{PeerFacts, Recovered, SignerFacts, SporkFacts};
    use crate::sigshares::manager::CleanupThrottler;
    use dash_evo::types::ProTxHash;
    use dash_params::{ChainParamsBuilder, ChainSetup, LlmqParams, Network, Release};
    use dash_types::Numeric;
    use std::collections::BTreeMap;
    use std::sync::LazyLock;

    #[test]
    fn seeded_shuffle_is_repeatable() {
        let mut a = [1, 2, 3, 4, 5];
        let mut b = [1, 2, 3, 4, 5];
        shuffle(&mut a, &mut SeededRng::new(7));
        shuffle(&mut b, &mut SeededRng::new(7));
        assert_eq!(a, b);
    }

    #[test]
    fn cleanup_throttle_is_independent_of_request_expiry() {
        let mut t = CleanupThrottler::default();
        assert!(t.try_cleanup(0, 5_000));
        assert!(!t.try_cleanup(4_999, 5_000));
        assert!(t.try_cleanup(5_000, 5_000));
    }

    const TEST_TYPE: LlmqType = LlmqType::LlmqTest;
    type TestRecovery = FakeRecovery<
        fn(&LlmqParams, &[ProTxHash], &BTreeMap<u16, BlsSigValue>, &mut u32) -> Recovered,
        fn(&[ProTxHash], &[u8; 32]) -> Vec<usize>,
    >;

    static CHAIN: LazyLock<ChainSetup> = LazyLock::new(|| {
        let mut setup = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap();
        setup.consensus.llmq_type_platform = LlmqType::LlmqTestPlatform;
        setup
    });

    fn test_params(size: u16) -> LlmqParams {
        let mut params = *CHAIN.consensus.llmq(TEST_TYPE).unwrap();
        params.size = size;
        params.recovery_members = size;
        params
    }

    fn test_quorum(size: u16, hash_byte: u8) -> Arc<FakeQuorum> {
        Arc::new(FakeQuorum {
            llmq_type: TEST_TYPE,
            quorum_hash: crate::dkg::wire::QuorumHash::from([hash_byte; 32]),
            params: test_params(size),
            members: (0..size).map(|i| ProTxHash::from([i as u8 + 1; 32])).collect(),
            valid_members: (0..size).collect(),
            has_verification_vector: false,
            quorum_public_key: BlsPkValue::invalid(),
            pk_shares: BTreeMap::new(),
            sk_share: None,
        })
    }

    fn test_share(q: &FakeQuorum, id_byte: u8, msg_byte: u8, member: u16) -> SigShare {
        SigShare::new(
            q.llmq_type,
            q.quorum_hash,
            member,
            [id_byte; 32].into(),
            [msg_byte; 32].into(),
            SigShareBytes::from_bytes([member as u8 + 1; 96]),
        )
    }

    fn no_recovery(
        _params: &LlmqParams,
        _members: &[ProTxHash],
        _shares: &BTreeMap<u16, BlsSigValue>,
        _counter: &mut u32,
    ) -> Recovered {
        Recovered::NotEnough
    }

    fn member_order(members: &[ProTxHash], _id: &[u8; 32]) -> Vec<usize> {
        (0..members.len()).collect()
    }

    fn test_recovery() -> TestRecovery {
        FakeRecovery {
            recover: no_recovery,
            order: member_order,
        }
    }

    fn test_env<'a>(
        lookup: &'a FakeLookup,
        recsigs: &'a FakeRecSigs,
        net: &'a FakeNet,
        recovery: &'a TestRecovery,
        signer: &'a SignerFacts,
        now_ms: i64,
        spork21_value: i64,
    ) -> SharesEnv<'a, FakeLookup, FakeRecSigs, FakeNet, TestRecovery> {
        SharesEnv {
            lookup,
            recsigs,
            net,
            recovery,
            signer,
            sporks: SporkFacts {
                spork21_active: false,
                spork21_value,
            },
            now: crate::sigenv::Now {
                ms: now_ms,
            },
            bls: BlsCtx::BASIC,
            chain: &CHAIN,
        }
    }

    fn send_messages(effects: &[SharesEffect], peer: PeerId) -> &[SigMsg] {
        effects
            .iter()
            .find_map(|effect| match effect {
                SharesEffect::Send {
                    peer: p,
                    msgs,
                } if *p == peer => Some(msgs.as_slice()),
                _ => None,
            })
            .unwrap_or(&[])
    }

    #[test]
    fn ring_mode_announcement_does_not_require_signed_session() {
        let q = test_quorum(3, 1);
        let share = test_share(&q, 2, 3, 1);
        let share_copy = share.clone();
        let hash = *share.sign_hash().as_bytes();
        let mut manager = SigSharesManager::new();
        manager.sig_shares.add(&(hash, 1), share);
        *manager.sig_shares_queued_to_announce.get_or_add(&(hash, 1)) = true;
        let mut lookup = FakeLookup::default();
        lookup.quorums.insert((TEST_TYPE.to_base(), *q.quorum_hash()), q.clone());
        let net = FakeNet {
            quorum_peers: [((TEST_TYPE.to_base(), *q.quorum_hash()), vec![7, 8, 9])].into(),
            connected: [7, 8, 9]
                .map(|id| PeerFacts {
                    id,
                    verified_pro_tx: None,
                    common_version: 1,
                })
                .to_vec(),
            ..Default::default()
        };
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        manager
            .node_states
            .entry(9)
            .or_default()
            .get_or_create_session_from_share(&share_copy, q.params())
            .knows
            .set(1, true);
        assert!(manager.signed_sessions.is_empty());
        let env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 0, 2);
        let effects = manager.send_tick(&env, &mut SeededRng::new(7));
        assert!(send_messages(&effects, 9).is_empty());
        for peer in [7, 8] {
            let msgs = send_messages(&effects, peer);
            let inv = msgs.iter().find_map(|m| match m {
                SigMsg::SigSharesInv(v) => v.first(),
                _ => None,
            });
            assert!(inv.is_some_and(|x| x.inv().get(1).unwrap_or(false)));
        }
        assert!(manager.sig_shares_queued_to_announce.is_empty());
    }

    #[test]
    fn queued_share_is_announced_without_a_quorum_object() {
        let q = test_quorum(3, 2);
        let member = 1;
        let share = test_share(&q, 3, 4, member);
        let hash = *share.sign_hash().as_bytes();
        let mut manager = SigSharesManager::<FakeQuorum>::new();
        manager.sig_shares.add(&(hash, member), share);
        *manager.sig_shares_queued_to_announce.get_or_add(&(hash, member)) = true;
        let lookup = FakeLookup::default();
        let peers = [7, 8, 9];
        let net = FakeNet {
            quorum_peers: [((TEST_TYPE.to_base(), *q.quorum_hash()), peers.to_vec())].into(),
            connected: peers
                .map(|id| PeerFacts {
                    id,
                    verified_pro_tx: None,
                    common_version: 1,
                })
                .to_vec(),
            ..Default::default()
        };
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        let env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 0, 2);
        let effects = manager.send_tick(&env, &mut SeededRng::new(2));
        let size = usize::from(CHAIN.consensus.llmq(TEST_TYPE).unwrap().size);
        let mut expected = vec![false; size];
        expected[usize::from(member)] = true;
        for peer in peers {
            let invs: Vec<_> = send_messages(&effects, peer)
                .iter()
                .filter_map(|m| match m {
                    SigMsg::SigSharesInv(v) => Some(v),
                    _ => None,
                })
                .flatten()
                .map(SigSharesInv::from_wire)
                .collect();
            assert_eq!(invs.len(), 1, "peer {peer}");
            assert_eq!(invs[0].inv, expected, "peer {peer}");
            assert_eq!(manager.node_states[&peer].sessions[&hash].knows.inv, expected);
        }
        assert!(manager.sig_shares_queued_to_announce.is_empty());
    }

    #[test]
    fn two_members_accumulate_in_request_and_announcement_inventories() {
        let q = test_quorum(3, 4);
        let share0 = test_share(&q, 5, 6, 0);
        let share1 = test_share(&q, 5, 6, 1);
        let mut manager = SigSharesManager::new();
        let request_share = test_share(&q, 50, 51, 0);
        let request_hash = *request_share.sign_hash().as_bytes();
        let request_session = manager.node_states.entry(9).or_default();
        let session = request_session.get_or_create_session_from_share(&request_share, q.params());
        session.announced.set(0, true);
        session.announced.set(1, true);
        let h2 = *share0.sign_hash().as_bytes();
        manager.sig_shares.add(&(h2, 0), share0.clone());
        manager.sig_shares.add(&(h2, 1), share1.clone());
        *manager.sig_shares_queued_to_announce.get_or_add(&(h2, 0)) = true;
        *manager.sig_shares_queued_to_announce.get_or_add(&(h2, 1)) = true;
        let mut lookup = FakeLookup::default();
        lookup.quorums.insert((TEST_TYPE.to_base(), *q.quorum_hash()), q.clone());
        let net = FakeNet {
            quorum_peers: [((TEST_TYPE.to_base(), *q.quorum_hash()), vec![9])].into(),
            connected: vec![PeerFacts {
                id: 9,
                verified_pro_tx: None,
                common_version: 1,
            }],
            ..Default::default()
        };
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        let env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 0, 2);
        let effects = manager.send_tick(&env, &mut SeededRng::new(9));
        let msgs = send_messages(&effects, 9);
        let announcement = msgs.iter().find_map(|m| match m {
            SigMsg::SigSharesInv(v) => v.first(),
            _ => None,
        });
        assert!(announcement.is_some_and(|x| x.inv().get(0).unwrap_or(false) && x.inv().get(1).unwrap_or(false)));
        let requests: Vec<_> = msgs
            .iter()
            .filter_map(|m| match m {
                SigMsg::GetSigShares(v) => Some(v),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].inv().get(0).unwrap_or(false) && requests[0].inv().get(1).unwrap_or(false)
        );
        assert!(manager.node_states[&9].sessions[&request_hash].announced.inv.iter().all(|x| !x));
    }

    #[test]
    fn session_id_is_announced_once_across_families_and_ticks() {
        let q = test_quorum(3, 7);
        let share = test_share(&q, 8, 9, 1);
        let hash = *share.sign_hash().as_bytes();
        let mut manager = SigSharesManager::new();
        let state = manager.node_states.entry(10).or_default();
        let session = state.get_or_create_session_from_share(&share, q.params());
        session.announced.set(0, true);
        manager.sig_shares.add(&(hash, 1), share);
        *manager.sig_shares_queued_to_announce.get_or_add(&(hash, 1)) = true;
        let mut lookup = FakeLookup::default();
        let q2 = q.clone();
        lookup.quorums.insert((TEST_TYPE.to_base(), *q.quorum_hash()), q);
        let net = FakeNet {
            connected: vec![PeerFacts {
                id: 10,
                verified_pro_tx: None,
                common_version: 1,
            }],
            quorum_peers: [(
                (TEST_TYPE.to_base(), crate::dkg::wire::QuorumHash::from([7; 32])),
                vec![10],
            )]
            .into(),
            ..Default::default()
        };
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        let env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 0, 2);
        let first = manager.send_tick(&env, &mut SeededRng::new(11));
        let first_msgs = send_messages(&first, 10);
        assert!(first_msgs.iter().any(|m| matches!(m, SigMsg::GetSigShares(_))));
        assert!(first_msgs.iter().any(|m| matches!(m, SigMsg::SigSharesInv(_))));
        let first_announcements = first_msgs
            .iter()
            .filter(|m| matches!(m, SigMsg::SesAnn(_)))
            .map(|m| match m {
                SigMsg::SesAnn(v) => v.len(),
                _ => 0,
            })
            .sum::<usize>();
        assert_eq!(first_announcements, 1);
        let id = manager.node_states[&10].sessions[&hash].send_session_id;
        let share2 = test_share(&q2, 8, 9, 2);
        manager.sig_shares.add(&(hash, 2), share2);
        *manager.sig_shares_queued_to_announce.get_or_add(&(hash, 2)) = true;
        let second = manager.send_tick(&env, &mut SeededRng::new(12));
        let second_msgs = send_messages(&second, 10);
        assert!(second_msgs.iter().all(|m| !matches!(m, SigMsg::SesAnn(_))));
        let inv = second_msgs
            .iter()
            .find_map(|m| match m {
                SigMsg::SigSharesInv(v) => v.first(),
                _ => None,
            })
            .unwrap();
        assert_eq!(inv.session_id(), id);
    }

    #[test]
    fn disconnected_peer_gets_no_send_but_request_state_is_updated() {
        let q = test_quorum(3, 12);
        let share = test_share(&q, 13, 14, 0);
        let hash = *share.sign_hash().as_bytes();
        let mut manager = SigSharesManager::new();
        let session = manager
            .node_states
            .entry(22)
            .or_default()
            .get_or_create_session_from_share(&share, q.params());
        session.announced.set(0, true);
        let mut lookup = FakeLookup::default();
        lookup.quorums.insert((TEST_TYPE.to_base(), *q.quorum_hash()), q);
        let net = FakeNet::default();
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        let env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 0, 2);
        let effects = manager.send_tick(&env, &mut SeededRng::new(13));
        assert!(effects.is_empty());
        assert!(manager.node_states[&22].requested_sig_shares.has(&(hash, 0)));
    }

    #[test]
    fn cleanup_removes_active_but_unloadable_quorum_sessions() {
        let q = test_quorum(3, 15);
        let share = test_share(&q, 16, 17, 0);
        let hash = *share.sign_hash().as_bytes();
        let mut manager = SigSharesManager::new();
        manager
            .node_states
            .entry(23)
            .or_default()
            .get_or_create_session_from_share(&share, q.params());
        manager.sig_shares.add(&(hash, 0), share);
        manager.time_seen_for_sessions.insert(hash, 0);
        let mut lookup = FakeLookup::default();
        lookup.active.insert((TEST_TYPE.to_base(), *q.quorum_hash()));
        let net = FakeNet {
            connected: vec![PeerFacts {
                id: 23,
                verified_pro_tx: None,
                common_version: 1,
            }],
            ..Default::default()
        };
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        let env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 0, 2);
        manager.cleanup(&env);
        assert!(!manager.sig_shares.has(&(hash, 0)));
        assert!(!manager.time_seen_for_sessions.contains_key(&hash));
        assert!(manager.node_states.contains_key(&23));
        assert!(!manager.node_states[&23].sessions.contains_key(&hash));
    }

    #[test]
    fn packing_uses_each_core_message_cap() {
        let peer = 31;
        let mut ses = BTreeMap::new();
        ses.insert(
            peer,
            (0..101)
                .map(|i| {
                    SigSesAnn::new(
                        i,
                        TEST_TYPE,
                        [1; 32].into(),
                        [i as u8; 32].into(),
                        [2; 32].into(),
                    )
                })
                .collect(),
        );
        let mut req = BTreeMap::new();
        req.insert(
            peer,
            (0..201)
                .map(|i| {
                    (
                        [i as u8; 32],
                        SigSharesInv {
                            session_id: 1,
                            inv: vec![true],
                        },
                    )
                })
                .collect(),
        );
        let mut out = BTreeMap::new();
        out.insert(
            peer,
            (0..3)
                .map(|i| {
                    let count = [200, 200, 1][i];
                    let shares = (0..count)
                        .map(|m| {
                            BatchedSigShare::new(m as u16, SigShareBytes::from_bytes([m as u8; 96]))
                        })
                        .collect();
                    ([i as u8 + 1; 32], BatchedSigShares::new(1, shares))
                })
                .collect(),
        );
        let mut ann = BTreeMap::new();
        ann.insert(
            peer,
            (0..201)
                .map(|i| {
                    (
                        [i as u8; 32],
                        SigSharesInv {
                            session_id: 1,
                            inv: vec![true],
                        },
                    )
                })
                .collect(),
        );
        let mut direct = BTreeMap::new();
        direct.insert(
            peer,
            (0..33)
                .map(|i| {
                    SigShare::new(
                        TEST_TYPE,
                        [1; 32].into(),
                        0,
                        [i as u8; 32].into(),
                        [2; 32].into(),
                        SigShareBytes::from_bytes([i as u8; 96]),
                    )
                })
                .collect(),
        );
        let effects = SigSharesManager::<FakeQuorum>::new().pack(
            ses,
            req,
            out,
            ann,
            direct,
            &BTreeSet::from([peer]),
        );
        let msgs = send_messages(&effects, peer);
        assert_eq!(msgs.iter().filter(|m| matches!(m, SigMsg::SesAnn(_))).count(), 2);
        assert_eq!(msgs.iter().filter(|m| matches!(m, SigMsg::GetSigShares(_))).count(), 2);
        let batches: Vec<_> = msgs
            .iter()
            .filter_map(|m| match m {
                SigMsg::BSigShares(v) => Some(v),
                _ => None,
            })
            .collect();
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].iter().map(|x| x.sig_shares().len()).sum::<usize>(), 400);
        assert_eq!(batches[1].iter().map(|x| x.sig_shares().len()).sum::<usize>(), 1);
        let sizes = |f: fn(&SigMsg) -> Option<usize>| msgs.iter().filter_map(f).collect::<Vec<_>>();
        assert_eq!(
            sizes(|m| match m {
                SigMsg::SesAnn(v) => Some(v.len()),
                _ => None,
            }),
            [100, 1]
        );
        assert_eq!(
            sizes(|m| match m {
                SigMsg::GetSigShares(v) => Some(v.len()),
                _ => None,
            }),
            [200, 1]
        );
        assert_eq!(
            sizes(|m| match m {
                SigMsg::SigSharesInv(v) => Some(v.len()),
                _ => None,
            }),
            [200, 1]
        );
        assert_eq!(
            sizes(|m| match m {
                SigMsg::SigShare(v) => Some(v.len()),
                _ => None,
            }),
            [32, 1]
        );
        assert_eq!(msgs.iter().filter(|m| matches!(m, SigMsg::SigSharesInv(_))).count(), 2);
        assert_eq!(msgs.iter().filter(|m| matches!(m, SigMsg::SigShare(_))).count(), 2);
    }

    #[test]
    fn request_reassigns_at_five_seconds_even_when_cleanup_is_throttled() {
        let q = test_quorum(3, 18);
        let share = test_share(&q, 19, 20, 0);
        let hash = *share.sign_hash().as_bytes();
        let mut manager = SigSharesManager::new();
        for peer in [41, 42] {
            let session = manager
                .node_states
                .entry(peer)
                .or_default()
                .get_or_create_session_from_share(&share, q.params());
            session.announced.set(0, true);
        }
        manager.node_states.get_mut(&42).unwrap().requested_sig_shares.add(&(hash, 0), 0);
        manager.sig_shares_requested.add(&(hash, 0), (42, 0));
        let mut lookup = FakeLookup::default();
        lookup.quorums.insert((TEST_TYPE.to_base(), *q.quorum_hash()), q);
        lookup.active.insert((TEST_TYPE.to_base(), crate::dkg::wire::QuorumHash::from([18; 32])));
        let net = FakeNet {
            connected: vec![
                PeerFacts {
                    id: 41,
                    verified_pro_tx: None,
                    common_version: 1,
                },
                PeerFacts {
                    id: 42,
                    verified_pro_tx: None,
                    common_version: 1,
                },
            ],
            ..Default::default()
        };
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        manager.cleanup(&test_env(&lookup, &recsigs, &net, &recovery, &signer, 1_000, 2));
        assert!(!manager.cleanup_throttler.try_cleanup(5_000, 5_000));
        manager.cleanup_throttler.next_cleanup_ms = 6_000;
        let early = test_env(&lookup, &recsigs, &net, &recovery, &signer, 4_999, 2);
        assert!(manager.send_tick(&early, &mut SeededRng::new(20)).is_empty());
        assert_eq!(manager.sig_shares_requested.get(&(hash, 0)), Some(&(42, 0)));
        let env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 5_000, 2);
        manager.cleanup(&env);
        let effects = manager.send_tick(&env, &mut SeededRng::new(21));
        assert!(send_messages(&effects, 41).iter().any(|m| matches!(m, SigMsg::GetSigShares(_))));
        assert!(send_messages(&effects, 42).is_empty());
        assert_eq!(manager.sig_shares_requested.get(&(hash, 0)), Some(&(41, 5)));
        assert!(!manager.node_states[&42].requested_sig_shares.has(&(hash, 0)));
    }

    #[test]
    fn timed_out_peer_is_not_asked_again_for_the_same_share() {
        let q = test_quorum(3, 43);
        let share = test_share(&q, 44, 45, 0);
        let hash = *share.sign_hash().as_bytes();
        let mut manager = SigSharesManager::new();
        manager
            .node_states
            .entry(42)
            .or_default()
            .get_or_create_session_from_share(&share, q.params())
            .announced
            .set(0, true);
        manager.node_states.get_mut(&42).unwrap().requested_sig_shares.add(&(hash, 0), 0);
        manager.sig_shares_requested.add(&(hash, 0), (42, 0));
        let lookup = FakeLookup::default();
        let net = FakeNet {
            connected: vec![PeerFacts {
                id: 42,
                verified_pro_tx: None,
                common_version: 1,
            }],
            ..Default::default()
        };
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        let env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 5_000, 2);
        assert!(manager.send_tick(&env, &mut SeededRng::new(46)).is_empty());
        assert!(!manager.node_states[&42].requested_sig_shares.has(&(hash, 0)));
        assert_eq!(manager.sig_shares_requested.get(&(hash, 0)), Some(&(42, 0)));
    }

    #[test]
    fn cleanup_keeps_connected_banned_peer_state() {
        let mut manager = SigSharesManager::<FakeQuorum>::new();
        manager.node_states.entry(47).or_default().banned = true;
        manager.node_states.entry(48).or_default();
        let lookup = FakeLookup::default();
        let net = FakeNet {
            connected: vec![PeerFacts {
                id: 47,
                verified_pro_tx: None,
                common_version: 1,
            }],
            banned: [47].into(),
            ..Default::default()
        };
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        manager.cleanup(&test_env(&lookup, &recsigs, &net, &recovery, &signer, 0, 2));
        assert!(manager.node_states.contains_key(&47));
        assert!(!manager.node_states.contains_key(&48));
    }

    #[test]
    fn concentrated_send_cases_follow_core_attempt_rules() {
        let q = test_quorum(3, 22);
        let share = test_share(&q, 23, 24, 0);
        let hash = *share.sign_hash().as_bytes();
        let mut lookup = FakeLookup::default();
        lookup.quorums.insert((TEST_TYPE.to_base(), *q.quorum_hash()), q.clone());
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        let mut manager = SigSharesManager::new();
        manager
            .signed_sessions
            .insert(hash, super::super::state::SignedSession::new(share.clone(), q.clone()));
        let net = FakeNet {
            connected: q
                .members()
                .iter()
                .enumerate()
                .map(|(i, p)| PeerFacts {
                    id: 50 + i as i64,
                    verified_pro_tx: Some(*p),
                    common_version: 1,
                })
                .collect(),
            ..Default::default()
        };
        let env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 0, 0);
        let effects = manager.send_tick(&env, &mut SeededRng::new(25));
        assert_eq!(effects.len(), 1);
        assert!(send_messages(&effects, 50).iter().any(|m| matches!(m, SigMsg::SigShare(_))));
        assert_eq!(manager.signed_sessions[&hash].attempt, 1);
        let sending = |p: usize, attempt| ConcentratedSend::SendingTo {
            sign_hash: hash,
            pro_tx: q.members()[p],
            attempt,
        };
        assert_eq!(manager.take_concentrated(), [sending(0, 1)]);
        assert!(manager.take_concentrated().is_empty());

        let mut skipped = SigSharesManager::new();
        skipped
            .signed_sessions
            .insert(hash, super::super::state::SignedSession::new(share.clone(), q.clone()));
        let net = FakeNet {
            connected: vec![PeerFacts {
                id: 52,
                verified_pro_tx: Some(q.members()[2]),
                common_version: 1,
            }],
            ..Default::default()
        };
        let env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 0, 0);
        let effects = skipped.send_tick(&env, &mut SeededRng::new(26));
        assert!(send_messages(&effects, 52).iter().any(|m| matches!(m, SigMsg::SigShare(_))));
        assert_eq!(skipped.signed_sessions[&hash].attempt, 3);
        let skip = |count| ConcentratedSend::Skipped {
            sign_hash: hash,
            count,
        };
        assert_eq!(skipped.take_concentrated(), [skip(2), sending(2, 3)]);

        let mut none = SigSharesManager::new();
        none.signed_sessions
            .insert(hash, super::super::state::SignedSession::new(share.clone(), q.clone()));
        let empty_net = FakeNet::default();
        let env = test_env(&lookup, &recsigs, &empty_net, &recovery, &signer, 0, 0);
        assert!(none.send_tick(&env, &mut SeededRng::new(27)).is_empty());
        assert_eq!(none.signed_sessions[&hash].attempt, 1);
        assert_eq!(none.take_concentrated(), [sending(0, 1)]);

        let mut self_target = SigSharesManager::new();
        self_target
            .signed_sessions
            .insert(hash, super::super::state::SignedSession::new(share, q.clone()));
        let signer = SignerFacts {
            my_pro_tx: Some(q.members()[1]),
            signing_allowed: true,
        };
        let env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 0, 0);
        assert!(self_target.send_tick(&env, &mut SeededRng::new(28)).is_empty());
        assert_eq!(self_target.signed_sessions[&hash].attempt, 2);
        assert_eq!(self_target.take_concentrated(), [skip(1), sending(1, 2)]);
    }

    #[test]
    fn concentrated_backoff_uses_signed_session_state() {
        let q = test_quorum(5, 29);
        let share = test_share(&q, 30, 31, 0);
        let hash = *share.sign_hash().as_bytes();
        let mut manager = SigSharesManager::new();
        manager
            .signed_sessions
            .insert(hash, super::super::state::SignedSession::new(share, q.clone()));
        let mut lookup = FakeLookup::default();
        lookup.quorums.insert((TEST_TYPE.to_base(), *q.quorum_hash()), q.clone());
        let net = FakeNet {
            connected: q
                .members()
                .iter()
                .enumerate()
                .map(|(i, p)| PeerFacts {
                    id: 60 + i as i64,
                    verified_pro_tx: Some(*p),
                    common_version: 1,
                })
                .collect(),
            ..Default::default()
        };
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        let mut env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 0, 0);
        let expected = [2_000, 4_000, 8_000, 10_000, 10_000];
        let mut now = 0;
        for backoff in expected {
            env.now.ms = now;
            manager.send_tick(&env, &mut SeededRng::new(32));
            assert_eq!(manager.concentrated.len(), 1, "one send per tick, the last tick's only");
            let session = &manager.signed_sessions[&hash];
            assert_eq!(session.next_attempt_time - now, backoff);
            now = session.next_attempt_time;
        }
    }

    #[test]
    fn cleanup_keeps_at_fifty_nine_seconds_and_removes_at_sixty() {
        let q = test_quorum(3, 33);
        let share = test_share(&q, 34, 35, 0);
        let hash = *share.sign_hash().as_bytes();
        let mut manager = SigSharesManager::new();
        manager.sig_shares.add(&(hash, 0), share);
        manager.time_seen_for_sessions.insert(hash, 0);
        let mut lookup = FakeLookup::default();
        lookup.quorums.insert((TEST_TYPE.to_base(), *q.quorum_hash()), q);
        lookup.active.insert((TEST_TYPE.to_base(), crate::dkg::wire::QuorumHash::from([33; 32])));
        let net = FakeNet::default();
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        let env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 59_999, 2);
        manager.cleanup(&env);
        assert!(manager.sig_shares.has(&(hash, 0)));
        manager.cleanup_throttler = CleanupThrottler::default();
        let env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 60_000, 2);
        manager.cleanup(&env);
        assert!(!manager.sig_shares.has(&(hash, 0)));
    }

    #[test]
    fn resign_restarts_the_signing_session_timeout() {
        let q = test_quorum(3, 42);
        let share = test_share(&q, 43, 44, 0);
        let hash = *share.sign_hash().as_bytes();
        let mut lookup = FakeLookup::default();
        lookup.quorums.insert((TEST_TYPE.to_base(), *q.quorum_hash()), q);
        lookup.active.insert((TEST_TYPE.to_base(), crate::dkg::wire::QuorumHash::from([42; 32])));
        let net = FakeNet::default();
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        let t0: i64 = 1_000_000;
        let at = |ms: i64| test_env(&lookup, &recsigs, &net, &recovery, &signer, t0 + ms, 2);

        let mut manager = SigSharesManager::new();
        manager.sig_shares.add(&(hash, 0), share);
        manager.time_seen_for_sessions.insert(hash, at(0).now.secs());
        manager.restart_session_timeout(&hash, at(50_000).now);
        assert_eq!(manager.time_seen_for_sessions[&hash], at(50_000).now.secs());
        manager.cleanup(&at(70_000));
        assert!(manager.sig_shares.has(&(hash, 0)), "kept after the resign");
        manager.cleanup(&at(110_000));
        assert!(!manager.sig_shares.has(&(hash, 0)), "removed sixty seconds after the resign");

        let mut unseen = SigSharesManager::<FakeQuorum>::new();
        unseen.restart_session_timeout(&hash, at(50_000).now);
        assert!(unseen.time_seen_for_sessions.is_empty(), "no entry is made");
    }

    #[test]
    fn seeded_rng_has_exact_session_id_and_wire_output() {
        let q = test_quorum(3, 36);
        let share = test_share(&q, 37, 38, 0);
        let hash = *share.sign_hash().as_bytes();
        let mut manager = SigSharesManager::new();
        let session = manager
            .node_states
            .entry(70)
            .or_default()
            .get_or_create_session_from_share(&share, q.params());
        session.announced.set(0, true);
        let mut lookup = FakeLookup::default();
        lookup.quorums.insert((TEST_TYPE.to_base(), *q.quorum_hash()), q);
        let net = FakeNet {
            connected: vec![PeerFacts {
                id: 70,
                verified_pro_tx: None,
                common_version: 1,
            }],
            ..Default::default()
        };
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        let env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 0, 2);
        let effects = manager.send_tick(&env, &mut SeededRng::new(7));
        let msgs = send_messages(&effects, 70);
        let ann = msgs
            .iter()
            .find_map(|m| match m {
                SigMsg::SesAnn(v) => v.first(),
                _ => None,
            })
            .unwrap();
        let inv = msgs.iter().find_map(|m| match m {
            SigMsg::GetSigShares(v) => v.first(),
            SigMsg::SigSharesInv(v) => v.first(),
            _ => None,
        });
        assert_eq!(msgs.len(), 2);
        assert!(matches!(msgs[0], SigMsg::SesAnn(_)) && matches!(msgs[1], SigMsg::GetSigShares(_)));
        assert_eq!(
            *ann,
            SigSesAnn::new(
                1_674_306_020,
                share.llmq_type(),
                share.quorum_hash(),
                (*share.id().as_bytes()).into(),
                (*share.msg_hash().as_bytes()).into(),
            )
        );
        let expected_inv = SigSharesInv {
            session_id: 1_674_306_020,
            inv: vec![true, false, false],
        };
        assert_eq!(*inv.unwrap(), expected_inv.to_wire());
        assert!(manager.node_states[&70].sessions[&hash].send_session_id == 1_674_306_020);
    }

    #[test]
    fn force_reannouncement_queues_fresh_single_session_announcement() {
        let q = test_quorum(3, 39);
        let id = [40; 32];
        let msg = [41; 32];
        let share0 = test_share(&q, 40, 41, 0);
        let share1 = test_share(&q, 40, 41, 1);
        let hash = *share0.sign_hash().as_bytes();
        let mut manager = SigSharesManager::new();
        manager.sig_shares.add(&(hash, 0), share0.clone());
        manager.sig_shares.add(&(hash, 1), share1);
        let session = manager
            .node_states
            .entry(80)
            .or_default()
            .get_or_create_session_from_share(&share0, q.params());
        session.knows.set_all(true);
        session.send_session_id = 123;
        manager.force_reannouncement(
            q.clone(),
            TEST_TYPE,
            id,
            msg,
            SporkFacts {
                spork21_active: false,
                spork21_value: 2,
            },
        );
        assert_eq!(manager.sig_shares_queued_to_announce.size(), 2);
        let session = &manager.node_states[&80].sessions[&hash];
        assert_eq!(session.knows.count_set(), 0);
        assert_eq!(session.send_session_id, UNINITIALIZED_SESSION_ID);
        let mut lookup = FakeLookup::default();
        lookup.quorums.insert((TEST_TYPE.to_base(), *q.quorum_hash()), q.clone());
        let net = FakeNet {
            quorum_peers: [((TEST_TYPE.to_base(), *q.quorum_hash()), vec![80])].into(),
            connected: vec![PeerFacts {
                id: 80,
                verified_pro_tx: None,
                common_version: 1,
            }],
            ..Default::default()
        };
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        let env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 0, 2);
        let effects = manager.send_tick(&env, &mut SeededRng::new(42));
        let msgs = send_messages(&effects, 80);
        assert_eq!(msgs.iter().filter(|m| matches!(m, SigMsg::SesAnn(_))).count(), 1);
        let inv = msgs
            .iter()
            .find_map(|m| match m {
                SigMsg::SigSharesInv(v) => v.first(),
                _ => None,
            })
            .unwrap();
        assert!(inv.inv().get(0).unwrap_or(false) && inv.inv().get(1).unwrap_or(false));
        assert!(manager.sig_shares_queued_to_announce.is_empty());

        let before = &manager.node_states[&80].sessions[&hash];
        let (knows_before, id_before) = (before.knows.clone(), before.send_session_id);
        manager.force_reannouncement(
            q,
            TEST_TYPE,
            id,
            msg,
            SporkFacts {
                spork21_active: false,
                spork21_value: 0,
            },
        );
        assert!(manager.sig_shares_queued_to_announce.is_empty());
        let after = &manager.node_states[&80].sessions[&hash];
        assert_eq!(after.knows, knows_before);
        assert_eq!(after.send_session_id, id_before);
    }

    fn track_verified(manager: &mut SigSharesManager<FakeQuorum>, share: SigShare) {
        let key = crate::sigshares::state::sig_share_key(&share);
        manager.sig_shares.add(&key, share);
        manager.share_reads.insert(key, BlsCtx::LEGACY);
    }

    fn track_pending(manager: &mut SigSharesManager<FakeQuorum>, peer: PeerId, share: SigShare) {
        let key = crate::sigshares::state::sig_share_key(&share);
        manager.node_states.entry(peer).or_default().pending_incoming_sig_shares.add(&key, share);
        manager.pending_reads.insert((peer, key), BlsCtx::LEGACY);
    }

    fn reads_for(manager: &SigSharesManager<FakeQuorum>, hash: &[u8; 32]) -> (usize, usize) {
        (
            manager.share_reads.keys().filter(|(h, _)| h == hash).count(),
            manager.pending_reads.keys().filter(|(_, (h, _))| h == hash).count(),
        )
    }

    fn connected(ids: &[PeerId]) -> FakeNet {
        FakeNet {
            connected: ids
                .iter()
                .map(|&id| PeerFacts {
                    id,
                    verified_pro_tx: None,
                    common_version: 1,
                })
                .collect(),
            ..Default::default()
        }
    }

    fn live_lookup(quorums: &[&Arc<FakeQuorum>]) -> FakeLookup {
        let mut lookup = FakeLookup::default();
        for q in quorums {
            lookup.quorums.insert((TEST_TYPE.to_base(), *q.quorum_hash()), Arc::clone(q));
            lookup.active.insert((TEST_TYPE.to_base(), *q.quorum_hash()));
        }
        lookup
    }

    #[test]
    fn cleanup_drops_pending_reads_of_disconnected_peers() {
        let q = test_quorum(3, 50);
        let share = test_share(&q, 51, 52, 1);
        let key = crate::sigshares::state::sig_share_key(&share);
        let mut manager = SigSharesManager::new();
        track_pending(&mut manager, 60, share.clone());
        track_pending(&mut manager, 61, share);
        let lookup = live_lookup(&[&q]);
        let net = connected(&[60]);
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        manager.cleanup(&test_env(&lookup, &recsigs, &net, &recovery, &signer, 0, 2));
        assert!(manager.node_states.contains_key(&60));
        assert!(!manager.node_states.contains_key(&61));
        assert_eq!(manager.pending_reads.keys().copied().collect::<Vec<_>>(), vec![(60, key)]);
    }

    #[test]
    fn cleanup_timeout_clears_the_session_read_contexts() {
        let q = test_quorum(3, 53);
        let timed_out_hash = *test_share(&q, 54, 55, 0).sign_hash().as_bytes();
        let live_hash = *test_share(&q, 56, 57, 0).sign_hash().as_bytes();
        let mut manager = SigSharesManager::new();
        for (id, msg) in [(54, 55), (56, 57)] {
            track_verified(&mut manager, test_share(&q, id, msg, 0));
            track_pending(&mut manager, 62, test_share(&q, id, msg, 1));
        }
        manager.time_seen_for_sessions.insert(timed_out_hash, 0);
        manager.time_seen_for_sessions.insert(live_hash, 30);
        let lookup = live_lookup(&[&q]);
        let net = connected(&[62]);
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        manager.cleanup(&test_env(&lookup, &recsigs, &net, &recovery, &signer, 60_000, 2));
        assert!(!manager.time_seen_for_sessions.contains_key(&timed_out_hash));
        assert_eq!(reads_for(&manager, &timed_out_hash), (0, 0));
        assert_eq!(reads_for(&manager, &live_hash), (1, 1));
    }

    #[test]
    fn cleanup_keeps_a_share_whose_quorum_was_not_looked_up() {
        let q = test_quorum(3, 58);
        let late = test_share(&test_quorum(3, 59), 60, 61, 0);
        let late_key = crate::sigshares::state::sig_share_key(&late);
        let mut manager = SigSharesManager::new();
        track_verified(&mut manager, test_share(&q, 60, 61, 0));
        let lookup = FakeLookup::default();
        let due = manager.cleanup_due(1_000).unwrap();
        assert_eq!(due.keys().copied().collect::<Vec<_>>(), [(TEST_TYPE.to_base(), q.quorum_hash)]);
        assert!(manager.cleanup_due(1_000).is_none());
        track_verified(&mut manager, late);
        let net = FakeNet::default();
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        let env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 1_000, 2);
        manager.cleanup_sessions(&gone_quorums(&due, &lookup), &env);
        assert_eq!(manager.sig_shares.size(), 1);
        assert!(manager.sig_shares.has(&late_key));
        let due = manager.cleanup_due(6_000).unwrap();
        manager.cleanup_sessions(&gone_quorums(&due, &lookup), &env);
        assert_eq!(manager.sig_shares.size(), 0);
    }

    #[derive(Default)]
    struct CountedReads(std::cell::RefCell<Vec<[u8; 32]>>);

    impl RecSigReads for CountedReads {
        type Error = std::convert::Infallible;
        fn has_for_signing(
            &self,
            _: LlmqType,
            _: &[u8; 32],
            _: &[u8; 32],
        ) -> Result<bool, Self::Error> {
            unreachable!()
        }
        fn has_for_session(&self, sign_hash: &[u8; 32]) -> Result<bool, Self::Error> {
            self.0.borrow_mut().push(*sign_hash);
            Ok(false)
        }
    }

    #[test]
    fn a_send_tick_reads_each_session_once() {
        let q = test_quorum(3, 58);
        let mut manager = SigSharesManager::new();
        let shares = [test_share(&q, 60, 61, 0), test_share(&q, 62, 63, 0)];
        for peer in [1, 2, 3] {
            for share in &shares {
                let state = manager.node_states.entry(peer).or_default();
                state.get_or_create_session_from_share(share, q.params());
            }
        }
        let lookup = FakeLookup::default();
        let recsigs = FakeRecSigs::default();
        let net = connected(&[1, 2, 3]);
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        let env = test_env(&lookup, &recsigs, &net, &recovery, &signer, 1_000, 2);
        let reads = CountedReads::default();
        let env = SharesEnv {
            lookup: env.lookup,
            recsigs: &reads,
            net: env.net,
            recovery: env.recovery,
            signer: env.signer,
            sporks: env.sporks,
            now: env.now,
            bls: env.bls,
            chain: env.chain,
        };
        manager.send_tick(&env, &mut SeededRng::new(7));
        let mut read = reads.0.take();
        read.sort_unstable();
        let mut sessions = shares.map(|s| *s.sign_hash().as_bytes());
        sessions.sort_unstable();
        assert_eq!(read, sessions);
    }

    #[test]
    fn cleanup_inactive_quorum_clears_the_session_read_contexts() {
        let inactive = test_quorum(3, 58);
        let active = test_quorum(3, 59);
        let dropped = test_share(&inactive, 60, 61, 0);
        let kept = test_share(&active, 60, 61, 0);
        let dropped_hash = *dropped.sign_hash().as_bytes();
        let kept_hash = *kept.sign_hash().as_bytes();
        let mut manager = SigSharesManager::new();
        track_verified(&mut manager, dropped);
        track_verified(&mut manager, kept);
        track_pending(&mut manager, 63, test_share(&inactive, 60, 61, 1));
        track_pending(&mut manager, 63, test_share(&active, 60, 61, 1));
        manager.time_seen_for_sessions.insert(dropped_hash, 0);
        manager.time_seen_for_sessions.insert(kept_hash, 0);
        let lookup = live_lookup(&[&active]);
        let net = connected(&[63]);
        let recsigs = FakeRecSigs::default();
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        manager.cleanup(&test_env(&lookup, &recsigs, &net, &recovery, &signer, 1_000, 2));
        assert!(!manager.sig_shares.has(&(dropped_hash, 0)));
        assert_eq!(reads_for(&manager, &dropped_hash), (0, 0));
        assert_eq!(reads_for(&manager, &kept_hash), (1, 1));
    }

    fn recovered_session_fixture(q: &FakeQuorum, peer: PeerId) -> SigSharesManager<FakeQuorum> {
        let mut manager = SigSharesManager::new();
        for (id, msg) in [(65, 66), (69, 70)] {
            let share = test_share(q, id, msg, 0);
            manager.time_seen_for_sessions.insert(*share.sign_hash().as_bytes(), 0);
            track_verified(&mut manager, share);
            track_pending(&mut manager, peer, test_share(q, id, msg, 1));
        }
        manager
    }

    #[test]
    fn cleanup_of_a_recovered_session_clears_its_read_contexts() {
        let q = test_quorum(3, 64);
        let recovered_hash = *test_share(&q, 65, 66, 0).sign_hash().as_bytes();
        let live_hash = *test_share(&q, 69, 70, 0).sign_hash().as_bytes();
        let mut manager = recovered_session_fixture(&q, 71);
        let lookup = live_lookup(&[&q]);
        let net = connected(&[71]);
        let recsigs = FakeRecSigs {
            sign_hashes: [recovered_hash].into(),
            ..Default::default()
        };
        let recovery = test_recovery();
        let signer = SignerFacts::default();
        manager.cleanup(&test_env(&lookup, &recsigs, &net, &recovery, &signer, 1_000, 2));
        assert!(!manager.time_seen_for_sessions.contains_key(&recovered_hash));
        assert_eq!(reads_for(&manager, &recovered_hash), (0, 0));
        assert_eq!(reads_for(&manager, &live_hash), (1, 1));
    }

    #[test]
    fn recovered_sig_clears_the_session_read_contexts() {
        let q = test_quorum(3, 64);
        let recovered_hash = *test_share(&q, 65, 66, 0).sign_hash().as_bytes();
        let live_hash = *test_share(&q, 69, 70, 0).sign_hash().as_bytes();
        let mut manager = recovered_session_fixture(&q, 71);
        let recovered = dash_evo::locks::wire::RecoveredSig {
            llmq_type: TEST_TYPE,
            quorum_hash: *q.quorum_hash(),
            id: [65; 32],
            msg_hash: [66; 32],
            sig: [0; 96],
        };
        assert_eq!(recovered.sign_hash(), recovered_hash);
        manager.on_recovered_sig(&recovered);
        assert_eq!(reads_for(&manager, &recovered_hash), (0, 0));
        assert!(!manager.sig_shares.has(&(recovered_hash, 0)));
        assert!(!manager.time_seen_for_sessions.contains_key(&recovered_hash));
        assert!(!manager.node_states[&71].pending_incoming_sig_shares.has(&(recovered_hash, 1)));
        assert_eq!(reads_for(&manager, &live_hash), (1, 1));
        assert!(manager.sig_shares.has(&(live_hash, 0)));
    }
}
