//! The active masternode as the governance signer reads and signs with it.

use dash_primitives::OutPoint;
use dashd_masternode::active::ActiveMasternode;

/// The governance signer's operator: who the masternode is and its basic-scheme signature. The
/// key stays behind it; neither method logs.
pub trait GovOperator: Send + Sync {
    /// `GetProTxHash()` and `GetOutPoint()` from one read: the proTxHash, `None` while the
    /// masternode is not active, and the collateral, the null outpoint until READY.
    // Core: active/masternode.h:67-68
    fn identity(&self) -> (Option<[u8; 32]>, OutPoint);

    /// `SignBasic(hash)`: the operator key's basic-scheme signature bytes, `None` for the invalid
    /// signature Core asserts against.
    // Core: active/masternode.cpp:296-302
    fn sign_basic(&self, hash: &[u8; 32]) -> Option<Vec<u8>>;

    /// Whether the masternode makes no trigger and casts no vote by itself for now: the node
    /// disagrees with the ChainLocked chain, from which both are derived. Core has no such state.
    fn halted(&self) -> bool {
        false
    }
}

impl GovOperator for ActiveMasternode {
    fn identity(&self) -> (Option<[u8; 32]>, OutPoint) {
        let state = self.snapshot();
        (state.pro_tx_hash, state.outpoint())
    }

    fn sign_basic(&self, hash: &[u8; 32]) -> Option<Vec<u8>> {
        self.sign(hash, false).is_valid().then(|| ActiveMasternode::sign_basic(self, hash))
    }
}

/// An operator whose key derives from a label as `contrib/node/gs1-transcripts/capture.py` derives
/// it: `sha256(label)` as a big-endian integer modulo the BLS12-381 group order.
#[cfg(test)]
pub(crate) mod label {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, PoisonError};

    use dash_consensus::hash::sha256;
    use dash_pkc::bls::{BlsScIetf, BlsSecretKey, BlsSigId};
    use dash_primitives::{OutPoint, TxHash};
    use dash_types::Numeric as _;

    use super::GovOperator;

    pub(crate) const ORDER: [u8; 32] = [
        0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8,
        0x05, 0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
        0x00, 0x01,
    ];

    /// `a - b` on big-endian 256-bit integers, `a >= b`.
    fn sub(a: &mut [u8; 32], b: &[u8; 32]) {
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = i16::from(a[i]) - i16::from(b[i]) - borrow;
            borrow = i16::from(d < 0);
            a[i] = (d + 256 * borrow) as u8;
        }
    }

    /// The label's secret scalar, big-endian.
    pub(crate) fn scalar(label: &str) -> [u8; 32] {
        let mut k = sha256(label.as_bytes());
        while k >= ORDER {
            sub(&mut k, &ORDER);
        }
        k
    }

    fn key(label: &str) -> BlsSecretKey<BlsScIetf> {
        BlsSecretKey::<BlsScIetf>::from_bytes(&scalar(label)).expect("a label key")
    }

    /// The null outpoint `GetOutPoint` gives until READY.
    pub(crate) fn null_outpoint() -> OutPoint {
        OutPoint::new(TxHash::from_lendian([0; 32]), u32::MAX)
    }

    /// A test operator: a settable identity, and a key that signs or, when `invalid`, yields
    /// the signature Core asserts against. It records each hash it is asked to sign.
    pub(crate) struct LabelOperator {
        key: BlsSecretKey<BlsScIetf>,
        identity: Mutex<(Option<[u8; 32]>, OutPoint)>,
        pub(crate) invalid: Mutex<bool>,
        pub(crate) halted: AtomicBool,
        pub(crate) signed: Mutex<Vec<[u8; 32]>>,
    }

    impl LabelOperator {
        /// The key derived from `label`.
        pub(crate) fn new(label: &str) -> Self {
            Self::with_key(key(label))
        }

        pub(crate) fn with_key(key: BlsSecretKey<BlsScIetf>) -> Self {
            Self {
                key,
                identity: Mutex::new((None, null_outpoint())),
                invalid: Mutex::new(false),
                halted: AtomicBool::new(false),
                signed: Mutex::new(Vec::new()),
            }
        }

        pub(crate) fn set_identity(&self, identity: Option<([u8; 32], OutPoint)>) {
            *self.identity.lock().unwrap_or_else(PoisonError::into_inner) = identity
                .map_or((None, null_outpoint()), |(pro_tx, outpoint)| (Some(pro_tx), outpoint));
        }

        pub(crate) fn set_invalid(&self, invalid: bool) {
            *self.invalid.lock().unwrap_or_else(PoisonError::into_inner) = invalid;
        }

        pub(crate) fn signed(&self) -> Vec<[u8; 32]> {
            self.signed.lock().unwrap_or_else(PoisonError::into_inner).clone()
        }
    }

    impl GovOperator for LabelOperator {
        fn identity(&self) -> (Option<[u8; 32]>, OutPoint) {
            *self.identity.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn sign_basic(&self, hash: &[u8; 32]) -> Option<Vec<u8>> {
            self.signed.lock().unwrap_or_else(PoisonError::into_inner).push(*hash);
            if *self.invalid.lock().unwrap_or_else(PoisonError::into_inner) {
                return None;
            }
            Some(self.key.sign_with(hash, BlsSigId::Basic).to_bytes().to_vec())
        }

        fn halted(&self) -> bool {
            self.halted.load(Ordering::SeqCst)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use dash_args::ArgsManager;
    use dash_dml::testkit::dmn_with;
    use dash_dml::{MnList, MnType, OperatorKey};
    use dash_governance::vote;
    use dash_p2p::{NetAddr, Service};
    use dash_pkc::bls::BlsSchemeKind;
    use dash_primitives::{AddrV1, GovVote, NetInfo, NetInfoV1, ServiceV1, TxHash};
    use dash_primitives::{VoteOutcome, VoteSignal};
    use dash_types::Numeric as _;
    use dashd_masternode::active::state::{LocalFacts, TipCtx};
    use dashd_masternode::active::{ActiveMasternode, State, parse};

    use super::GovOperator;
    use super::label::{ORDER, null_outpoint};

    fn masternode(key: &[u8; 32]) -> ActiveMasternode {
        let args = ArgsManager::new();
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        args.force_set_arg("-masternodeblsprivkey", &hex);
        ActiveMasternode::new(parse(&args).expect("a key").expect("set"))
    }

    fn ours() -> Service {
        Service::new(NetAddr::ipv4([127, 0, 0, 1]), 19899)
    }

    /// `active`'s masternode registered at [`ours`], the active masternode READY on it.
    fn ready(active: &ActiveMasternode) -> Arc<dash_dml::Dmn> {
        let dmn = dmn_with(1, MnType::Regular, |_, cold| {
            cold.version = 2;
            cold.pub_key_operator = OperatorKey::from_value(active.pubkey(), BlsSchemeKind::Basic);
            cold.net_info = Arc::new(NetInfo::Legacy(NetInfoV1::new(ServiceV1::new(
                AddrV1::from_bytes(ours().addr.v1_bytes()),
                ours().port,
            ))));
        });
        let mut list = MnList::default_pre_dip3();
        list.insert_for_tests(Arc::clone(&dmn));
        let tip = TipCtx {
            height: 100_000,
            dip3_enforced: true,
            require_routable: false,
        };
        let facts = LocalFacts {
            listen: true,
            require_routable: false,
            local_toward_v4: None,
            loopback_listen: ours(),
            peers: Vec::new(),
            valid: Vec::new(),
            self_connect_ok: true,
        };
        active.init(&tip, &list, &facts);
        assert_eq!(active.snapshot().state, State::Ready);
        dmn
    }

    fn vote(sig: Vec<u8>) -> GovVote {
        let outpoint = dash_dml::testkit::numbered(1).collateral;
        let (outcome, signal) = (VoteOutcome::new(2), VoteSignal::new(1));
        GovVote::new(outpoint, TxHash::from_lendian([3; 32]), outcome, signal, 7, sig)
    }

    /// The node's active masternode as the signer reads it: no identity and the null outpoint
    /// until READY, then its proTxHash and collateral; its basic-scheme signature verifies under
    /// its operator key.
    // Core: active/masternode.h:67-68; active/masternode.cpp:290-303
    #[test]
    fn the_active_masternode_names_itself_and_signs_basic() {
        let active = masternode(&[1; 32]);
        assert_eq!(active.identity(), (None, null_outpoint()));
        let dmn = ready(&active);
        assert_eq!(active.identity(), (Some(*dmn.pro_tx_hash.as_bytes()), dmn.collateral));

        let key = OperatorKey::from_value(active.pubkey(), BlsSchemeKind::Basic);
        let hash = vote::signature_hash(&vote(Vec::new()));
        let sig = GovOperator::sign_basic(&active, &hash).expect("a valid signature");
        assert!(vote::check_operator_signature(&vote(sig.clone()), &key));
        let other = GovOperator::sign_basic(&active, &[4; 32]).expect("a valid signature");
        assert_ne!(sig, other);
        assert!(!vote::check_operator_signature(&vote(other), &key));

        // The group order is a key `parse` takes; its signature is the point at infinity, which
        // is valid, so `SignBasic` does not assert and the signer gets the infinity's bytes.
        let order = masternode(&ORDER);
        let infinity = GovOperator::sign_basic(&order, &hash).expect("a valid signature");
        assert_eq!(infinity[0], 0xc0);
        assert!(infinity[1..].iter().all(|b| *b == 0));
        assert!(!vote::check_operator_signature(&vote(infinity), &key));
    }
}
