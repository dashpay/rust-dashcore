//! ProTx churn on the evo schedules (DESIGN-O2b-5 §1.1): the registrations and updates a block
//! carries, built against the model's masternode list (the mirror's
//! [`EvoAt::list`](super::evo::EvoAt)) and signed as Core's `CheckProRegTx`,
//! `CheckProUpServTx`, `CheckProUpRegTx` and `CheckProUpRevTx` read them.
//!
//! - A masternode registered here takes the session keys of its number `n` ([`session`]): ECDSA
//!   owner, voting and collateral keys, a platform node id and services of its own, and the
//!   basic-scheme operator key `2n` of dash-testkit's derivation under [`SESSION_SEED`]
//!   ([`operator_sk`]). An operator-key change takes an odd key. An update finds its
//!   masternode's keys by the owner and operator keys the list holds, so only masternodes
//!   registered with session keys are updated here; the image's are left as they are.
//! - Payouts go to a P2SH of `OP_TRUE` and change to `OP_TRUE`. An internal collateral, or a
//!   collateral moved to a new output, pays the masternode's session collateral key. The model
//!   tracks none of these outputs but `OP_TRUE` change, so a plain spend never takes a
//!   collateral.
//! - Fees come from a keyed pool coin no collateral holds ([`fee_coin`]); an external
//!   collateral is a reserved pool coin of the type's amount that no masternode holds
//!   ([`pool_collateral`]).
//!
//! The model applies each transaction through the mirror's list build when the block is
//! recorded: registration, the ban of an empty service or an operator-key change, the revival
//! of a service update, the ban of a revocation and the removal of a spent collateral.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use dash_consensus::hash::{hash160, sha256d};
use dash_dml::specialtx::sig::{SignedPayload, inputs_hash, payload_sig_hash};
use dash_dml::{Dmn, MnList, OperatorKey};
use dash_evo::spork::{message_hash, sign_compact};
use dash_evo::types::ProTxHash;
use dash_pkc::bls::{
    BlsEagerSig, BlsLazyPk, BlsScIetf, BlsSchemeKind, BlsSchemeSource, BlsSecretKey, BlsSigId,
};
use dash_primitives::{
    AddrV1, AddrV2, CollateralSig, InputsHash, MnType, NIEntry, NIPurpose, NetInfo, NetInfoV1,
    NetInfoV2, PayoutShare, PlatformNodeId, ProTxVersion, RevocationReason, ServiceV1, ServiceV2,
    TxHash, TxType,
};
use dash_testkit::keys::derive_basic_bls_key;
use dash_types::Numeric as _;
use dash_types::codec::BaseCodec;
use secp256k1::SecretKey;

use super::build::{self, BlockPlan, Built, Input, Lock, TxPlan};
use super::evo::{self, keys};
use super::world::{Coin, Outpoint, World};
use crate::protx_mirror::{ProRegTx, ProUpRegTx, ProUpRevTx, ProUpServTx, ToBsdk};

pub mod ops;
#[cfg(all(test, feature = "planted"))]
mod p4a_tests;
pub mod payee;
#[cfg(test)]
mod tests;

/// The seed of the session's operator keys (dash-testkit's derivation).
pub const SESSION_SEED: [u8; 32] = *b"node-l1 O2b-5c ProTx session v1.";
/// How many masternodes the session can register: numbers `0..SESSIONS`.
pub const SESSIONS: u32 = 64;
/// The fee each transaction here leaves.
pub const FEE: i64 = 10_000;
/// Core's collateral amounts (`GetMnType(nType).collat_amount`).
pub const REGULAR_COLLATERAL: i64 = 1_000 * 100_000_000;
pub const EVO_COLLATERAL: i64 = 4_000 * 100_000_000;
/// The version of a special transaction.
const SPECIAL_TX_VERSION: i16 = 3;
/// The first ports of the session's services: Core P2P, then Platform P2P and HTTPS.
const CORE_PORT: u16 = 21_000;
const PLATFORM_P2P_PORT: u16 = 22_000;
const PLATFORM_HTTPS_PORT: u16 = 23_000;

/// Session masternode `n`'s ECDSA keys.
#[derive(Clone, Copy, Debug)]
pub struct SessionKeys {
    pub owner: SecretKey,
    pub voting: SecretKey,
    pub collateral: SecretKey,
}

/// The ECDSA key of role `role` of session masternode `n`: the first scalar in range among
/// SHA256d(tag ‖ role ‖ n ‖ counter).
fn ecdsa_key(n: u32, role: u8) -> SecretKey {
    (0u32..)
        .find_map(|i| {
            let preimage =
                [&b"node-l1 protx"[..], &[role], &n.to_le_bytes(), &i.to_le_bytes()].concat();
            SecretKey::from_secret_bytes(sha256d(&preimage)).ok()
        })
        .expect("a scalar in range")
}

static SESSION: LazyLock<Vec<SessionKeys>> = LazyLock::new(|| {
    (0..SESSIONS)
        .map(|n| SessionKeys {
            owner: ecdsa_key(n, 0),
            voting: ecdsa_key(n, 1),
            collateral: ecdsa_key(n, 2),
        })
        .collect()
});

/// The session collateral keys by their key hash.
static COLLATERAL_KEYS: LazyLock<BTreeMap<keys::Pkh, SecretKey>> = LazyLock::new(|| {
    SESSION.iter().map(|k| (keys::pubkey_hash(&k.collateral), k.collateral)).collect()
});

/// The operator keys, `0..2 * SESSIONS`: registration `n` takes `2n`, a key change an odd one.
static OPERATORS: LazyLock<Vec<(BlsSecretKey<BlsScIetf>, OperatorKey)>> = LazyLock::new(|| {
    (0..2 * SESSIONS)
        .map(|j| {
            let sk = BlsSecretKey::<BlsScIetf>::try_from(derive_basic_bls_key(&SESSION_SEED, j).sk)
                .expect("a derived secret key");
            let pk = BlsLazyPk::from_bytes(
                &sk.public_key().to_bytes(),
                BlsSchemeSource::Version(BlsSchemeKind::Basic),
            );
            (sk, pk)
        })
        .collect()
});

/// Session masternode `n`'s ECDSA keys (`n < SESSIONS`).
pub fn session(n: u32) -> SessionKeys {
    SESSION[n as usize]
}

/// Operator key `j`'s secret (`j < 2 * SESSIONS`).
pub fn operator_sk(j: u32) -> &'static BlsSecretKey<BlsScIetf> {
    &OPERATORS[j as usize].0
}

/// Operator key `j`, basic scheme.
pub fn operator_key(j: u32) -> OperatorKey {
    OPERATORS[j as usize].1.clone()
}

/// Session masternode `n`'s platform node id.
pub fn platform_node_id(n: u32) -> PlatformNodeId {
    PlatformNodeId::from(hash160(&[&b"node-l1 platform"[..], &n.to_le_bytes()].concat()))
}

/// Session masternode `n`'s service of `port` base.
fn service(n: u32, port: u16) -> ServiceV2 {
    ServiceV2::new(AddrV2::Ipv4([127, 0, 0, 1]), port + n as u16)
}

/// The network info of session masternode `n` at payload `version` (ExtNetInfo from 3, with
/// the platform entries for an evo; legacy below), or the empty one.
pub fn net_info(n: u32, version: u16, evo: bool, empty: bool) -> NetInfo {
    if version < 3 {
        let svc = if empty {
            ServiceV1::new(AddrV1::from_bytes([0; 16]), 0)
        } else {
            let mut ip = [0u8; 16];
            ip[10..12].copy_from_slice(&[0xff, 0xff]);
            ip[12..].copy_from_slice(&[127, 0, 0, 1]);
            ServiceV1::new(AddrV1::from_bytes(ip), CORE_PORT + n as u16)
        };
        return NetInfo::Legacy(NetInfoV1::new(svc));
    }
    let mut entries = Vec::new();
    if !empty {
        entries.push((NIPurpose::CoreP2p, vec![NIEntry::Service(service(n, CORE_PORT))]));
        if evo {
            entries.push((
                NIPurpose::PlatformP2p,
                vec![NIEntry::Service(service(n, PLATFORM_P2P_PORT))],
            ));
            entries.push((
                NIPurpose::PlatformHttps,
                vec![NIEntry::Service(service(n, PLATFORM_HTTPS_PORT))],
            ));
        }
    }
    NetInfo::Extended(NetInfoV2::new(1, entries))
}

/// The platform ports a payload of `version` carries for an evo: the scalar fields below 3.
pub(in crate::chain) fn platform_ports(
    n: u32,
    version: u16,
    evo: bool,
) -> (Option<u16>, Option<u16>) {
    if evo && version < 3 {
        (Some(PLATFORM_P2P_PORT + n as u16), Some(PLATFORM_HTTPS_PORT + n as u16))
    } else {
        (None, None)
    }
}

/// The payload version a block at `height` writes: `ExtAddr` under V24, `BasicBLS` before.
pub fn version_at(w: &World, height: u32) -> u16 {
    match &w.evo {
        Some(e) if e.mirror().eras(height).v24 => 3,
        _ => 2,
    }
}

pub(in crate::chain) fn pro_tx_version(version: u16) -> ProTxVersion {
    ProTxVersion::try_from(version).expect("a defined version")
}

/// A provider signature field holding `bytes`, as its decoder reads it.
fn sig_of<T: BaseCodec>(bytes: &[u8]) -> T {
    let mut encoded = Vec::new();
    bytes.to_vec().encode(&mut encoded);
    T::decode(&mut encoded.as_slice()).expect("a signature of any length decodes")
}

/// `sk`'s basic-scheme signature of `hash`.
pub(in crate::chain) fn bls_sig(sk: &BlsSecretKey<BlsScIetf>, hash: &[u8; 32]) -> BlsEagerSig {
    let bytes = sk.sign_with(hash, BlsSigId::Basic).to_bytes();
    BlsEagerSig::decode(&bytes, BlsSchemeSource::Version(BlsSchemeKind::Basic))
        .expect("a basic signature decodes")
}

pub(in crate::chain) fn p2pkh(key: &SecretKey) -> Vec<u8> {
    keys::p2pkh_script(&keys::pubkey_hash(key))
}

fn mn_type(evo: bool) -> MnType {
    if evo {
        MnType::Evo
    } else {
        MnType::Regular
    }
}

/// The collateral amount of a masternode of type `evo`.
pub fn collateral_amount(evo: bool) -> i64 {
    if evo {
        EVO_COLLATERAL
    } else {
        REGULAR_COLLATERAL
    }
}

/// The session number of `dmn`, by its owner key.
pub fn session_of(dmn: &Dmn) -> Option<u32> {
    let owner = *dmn.cold.key_id_owner.as_bytes();
    (0..SESSIONS).find(|&n| keys::pubkey_hash(&session(n).owner) == owner)
}

/// The operator key number of `dmn`'s operator key.
pub fn operator_of(dmn: &Dmn) -> Option<u32> {
    let point = dmn.cold.pub_key_operator.clone().get();
    (0..2 * SESSIONS).find(|&j| operator_key(j).get() == point)
}

/// Whether a masternode of `list` holds operator key `j`.
fn operator_held(list: &MnList, j: u32) -> bool {
    let point = operator_key(j).get();
    list.iter().any(|d| d.cold.pub_key_operator.clone().get() == point)
}

/// The first session number no masternode of `list` holds (by owner key or operator key
/// `2n`), and that `taken` does not name.
pub fn fresh_session(list: &MnList, taken: &[u32]) -> Option<u32> {
    (0..SESSIONS).find(|&n| {
        !taken.contains(&n)
            && !operator_held(list, 2 * n)
            && list.iter().all(|d| session_of(d) != Some(n))
    })
}

/// The first odd operator key no masternode of `list` holds and `taken` does not name.
pub fn fresh_operator(list: &MnList, taken: &[u32]) -> Option<u32> {
    (0..SESSIONS).map(|m| 2 * m + 1).find(|&j| !taken.contains(&j) && !operator_held(list, j))
}

/// `w`'s unspent keyed pool coins at `parent`, mature at `height`, that no collateral holds
/// and `taken` does not name, most valuable last (by outpoint among equals).
fn keyed_coins(w: &World, parent: usize, height: u32, taken: &[Outpoint]) -> Vec<Coin> {
    let mut coins: Vec<Coin> = w
        .utxos(parent)
        .into_values()
        .filter(|c| evo::keyed(c) && c.mature_at(height) && !taken.contains(&c.outpoint))
        .collect();
    coins.sort_by_key(|c| (c.value, c.outpoint));
    coins
}

/// A keyed coin to pay a fee from: the smallest worth more than [`FEE`] that is not reserved.
pub fn fee_coin(w: &World, parent: usize, height: u32, taken: &[Outpoint]) -> Option<Coin> {
    keyed_coins(w, parent, height, taken)
        .into_iter()
        .find(|c| !evo::reserved(w, c) && c.value > FEE)
}

/// A reserved pool coin of exactly the collateral of type `evo` that no masternode of `list`
/// holds and whose key the image's ring holds: an external collateral, or the funds of an internal
/// one. A collateral move's new output is keyed by a session key, so it is never one.
pub fn pool_collateral(
    w: &World,
    parent: usize,
    height: u32,
    list: &MnList,
    evo: bool,
    taken: &[Outpoint],
) -> Option<Coin> {
    let ring = &w.evo.as_ref()?.mirror().keys;
    keyed_coins(w, parent, height, taken).into_iter().find(|c| {
        matches!(c.lock, Lock::P2pkh(pkh) if ring.get(&pkh).is_some())
            && evo::reserved(w, c)
            && c.value == collateral_amount(evo)
            && list
                .iter()
                .all(|d| (*d.collateral.txid().as_bytes(), d.collateral.index()) != c.outpoint)
    })
}

/// A version-3 transaction of `tx_type` spending `coins`, `extra`'s outpoints and `fee` into
/// `outputs` and `fee`'s change (to `OP_TRUE`), its payload written by `write` once the inputs
/// (and so the inputs hash) are set; then signed, keyed coins by `w`'s key ring and `extra`'s
/// P2PKH outpoints by their keys.
pub(in crate::chain) fn special_tx(
    w: &World,
    tx_type: u16,
    coins: &[Coin],
    fee: &Coin,
    extra: &[(Outpoint, i64, SecretKey)],
    outputs: Vec<(i64, Vec<u8>)>,
    write: impl FnOnce(&TxPlan) -> Result<Vec<u8>, String>,
) -> Result<TxPlan, String> {
    let mut inputs: Vec<Input> = coins.iter().map(|c| Input::new(c.outpoint, Vec::new())).collect();
    inputs.extend(extra.iter().map(|(o, ..)| Input::new(*o, Vec::new())));
    inputs.push(Input::new(fee.outpoint, Vec::new()));
    let mut outputs = outputs;
    outputs.push((fee.value - FEE, Lock::True.script_pubkey()));
    let mut tx = TxPlan {
        version: SPECIAL_TX_VERSION,
        tx_type,
        inputs,
        outputs,
        lock_time: 0,
        extra_payload: Vec::new(),
    };
    tx.extra_payload = write(&tx)?;
    let mut keyed: Vec<Coin> = coins.to_vec();
    keyed.push(*fee);
    let ring = w.evo.as_ref().map(|e| &e.mirror().keys);
    evo::sign_spends(ring, &mut tx, &keyed)?;
    for (outpoint, _, key) in extra {
        let n = tx.inputs.iter().position(|i| i.prevout == *outpoint).expect("its input");
        tx.inputs[n].script_sig = keys::p2pkh_script_sig(&tx, n, key);
    }
    Ok(tx)
}

/// The inputs hash of `tx`'s inputs.
pub(in crate::chain) fn inputs_hash_of(tx: &TxPlan) -> InputsHash {
    InputsHash::from_lendian(inputs_hash(&tx.tx()))
}

/// How [`finish`] signs a payload.
#[derive(Clone, Copy, Debug)]
pub enum Signer {
    /// Left as built: an internal registration's empty signature, an update's placeholder.
    Unsigned,
    /// Operator key `j` over the payload's signature hash (`ProUpServTx`, `ProUpRevTx`).
    Operator(u32),
    /// An ECDSA key: over a `ProRegTx`'s sign string, a `ProUpRegTx`'s signature hash.
    Ecdsa(SecretKey),
}

/// A provider payload [`finish`] writes into its transaction.
pub trait Payload: ToBsdk + Sized {
    const TYPE: TxType;

    fn set_inputs_hash(&mut self, hash: InputsHash);

    /// Signs the payload as `signer`; `Err` where its type takes no such signature.
    fn sign(&mut self, signer: Signer) -> Result<(), String>;
}

impl Payload for ProRegTx {
    const TYPE: TxType = TxType::ProviderRegister;

    fn set_inputs_hash(&mut self, hash: InputsHash) {
        self.inputs_hash = hash;
    }

    fn sign(&mut self, signer: Signer) -> Result<(), String> {
        match signer {
            Signer::Unsigned => {}
            Signer::Ecdsa(key) => {
                let message = self.sign_string(build::regtest());
                self.sig = sig_of(&sign_compact(&message_hash(&message), &key, true));
            }
            Signer::Operator(_) => return Err("a ProRegTx takes no operator signature".into()),
        }
        Ok(())
    }
}

impl Payload for ProUpRegTx {
    const TYPE: TxType = TxType::ProviderUpdateRegistrar;

    fn set_inputs_hash(&mut self, hash: InputsHash) {
        self.inputs_hash = hash;
    }

    fn sign(&mut self, signer: Signer) -> Result<(), String> {
        match signer {
            Signer::Unsigned => {}
            Signer::Ecdsa(key) => {
                let hash = payload_sig_hash(self).ok_or("no signature hash")?;
                self.sig = sig_of(&sign_compact(&hash, &key, true));
            }
            Signer::Operator(_) => return Err("a ProUpRegTx takes no operator signature".into()),
        }
        Ok(())
    }
}

/// `signer`'s operator signature of `p`; `None` unsigned.
fn operator_sig(p: &impl SignedPayload, signer: Signer) -> Result<Option<BlsEagerSig>, String> {
    match signer {
        Signer::Unsigned => Ok(None),
        Signer::Operator(j) => {
            let hash = payload_sig_hash(p).ok_or("no signature hash")?;
            Ok(Some(bls_sig(operator_sk(j), &hash)))
        }
        Signer::Ecdsa(_) => Err("an operator-signed payload takes no ECDSA signature".into()),
    }
}

impl Payload for ProUpServTx {
    const TYPE: TxType = TxType::ProviderUpdateService;

    fn set_inputs_hash(&mut self, hash: InputsHash) {
        self.inputs_hash = hash;
    }

    fn sign(&mut self, signer: Signer) -> Result<(), String> {
        if let Some(sig) = operator_sig(self, signer)? {
            self.sig = sig;
        }
        Ok(())
    }
}

impl Payload for ProUpRevTx {
    const TYPE: TxType = TxType::ProviderUpdateRevoke;

    fn set_inputs_hash(&mut self, hash: InputsHash) {
        self.inputs_hash = hash;
    }

    fn sign(&mut self, signer: Signer) -> Result<(), String> {
        if let Some(sig) = operator_sig(self, signer)? {
            self.sig = sig;
        }
        Ok(())
    }
}

/// The special transaction carrying `payload`, spending `coins` and `fee` into
/// `outputs` and the change: the payload takes the inputs hash, is signed as `signer`, and is
/// written as `encode` gives it ([`plain`] as it is).
pub fn finish<P: Payload>(
    w: &World,
    payload: P,
    coins: &[Coin],
    fee: &Coin,
    outputs: Vec<(i64, Vec<u8>)>,
    signer: Signer,
    encode: impl FnOnce(P) -> Vec<u8>,
) -> Result<TxPlan, String> {
    special_tx(w, P::TYPE.to_base(), coins, fee, &[], outputs, |tx| {
        let mut p = payload;
        p.set_inputs_hash(inputs_hash_of(tx));
        p.sign(signer)?;
        Ok(encode(p))
    })
}

/// A payload's encoding as it is.
pub fn plain<P: Payload>(p: P) -> Vec<u8> {
    p.to_bytes()
}

/// A registration's collateral.
#[derive(Clone, Copy, Debug)]
pub enum Collateral {
    /// A new output of the registration, funded by this reserved pool coin of the amount.
    Internal(Coin),
    /// An existing output of the amount, P2PKH to this key, which signs the payload.
    External {
        outpoint: Outpoint,
        key: SecretKey,
    },
}

/// A registration (§1.1's `ProReg`).
#[derive(Clone, Copy, Debug)]
pub struct Reg {
    pub collateral: Collateral,
    pub evo: bool,
    /// An empty service: Core bans the masternode at registration.
    pub empty: bool,
    pub operator_reward: u16,
}

/// The payout script of the session's payloads.
pub(in crate::chain) fn payout() -> Vec<u8> {
    Lock::P2shTrue.script_pubkey()
}

/// Session masternode `n`'s ProRegTx payload for `reg` at `height`, unsigned and without its
/// inputs hash.
pub fn reg_payload(w: &World, height: u32, n: u32, reg: &Reg) -> ProRegTx {
    let version = version_at(w, height);
    let keys = session(n);
    let (p2p, http) = platform_ports(n, version, reg.evo);
    let (collateral_hash, collateral_index) = match reg.collateral {
        Collateral::Internal(_) => ([0; 32], 0),
        Collateral::External {
            outpoint,
            ..
        } => outpoint,
    };
    ProRegTx {
        version: pro_tx_version(version),
        mn_type: mn_type(reg.evo),
        mode: 0,
        collateral_hash: TxHash::from(collateral_hash),
        collateral_index,
        net_info: net_info(n, version, reg.evo, reg.empty),
        key_id_owner: keys::pubkey_hash(&keys.owner).into(),
        pub_key_operator: operator_key(2 * n),
        key_id_voting: keys::pubkey_hash(&keys.voting).into(),
        operator_reward: reg.operator_reward,
        script_payout: if version < 3 {
            payout()
        } else {
            Vec::new()
        }
        .into(),
        payouts: if version < 3 {
            Vec::new()
        } else {
            vec![PayoutShare::new(payout().into(), 10_000)]
        },
        shares: Vec::new(),
        join_sigs: Vec::new(),
        early_period_blocks: 0,
        early_penalty: 0,
        inputs_hash: InputsHash::from_lendian([0; 32]),
        platform_node_id: reg.evo.then(|| platform_node_id(n)),
        platform_p2p_port: p2p,
        platform_http_port: http,
        sig: CollateralSig::default(),
    }
}

/// A registration's coins, outputs and signer ([`reg_funds`]).
pub type Funds = (Vec<Coin>, Vec<(i64, Vec<u8>)>, Signer);

/// What session masternode `n`'s registration `reg` spends and pays beside its fee (an internal
/// collateral's funding coin and output), and how its payload is signed (an external
/// collateral's key over the sign string).
pub fn reg_funds(n: u32, reg: &Reg) -> Result<Funds, String> {
    let amount = collateral_amount(reg.evo);
    match reg.collateral {
        Collateral::Internal(coin) if coin.value != amount => {
            Err(format!("an internal collateral funded by {}", coin.value))
        }
        Collateral::Internal(coin) => {
            Ok((vec![coin], vec![(amount, p2pkh(&session(n).collateral))], Signer::Unsigned))
        }
        Collateral::External {
            key,
            ..
        } => Ok((Vec::new(), Vec::new(), Signer::Ecdsa(key))),
    }
}

/// The ProRegTx of session masternode `n` for `reg` at `height`, its fee from `fee`.
pub fn pro_reg(w: &World, height: u32, n: u32, reg: &Reg, fee: &Coin) -> Result<TxPlan, String> {
    let (coins, outputs, signer) = reg_funds(n, reg)?;
    finish(w, reg_payload(w, height, n, reg), &coins, fee, outputs, signer, plain)
}

/// `list`'s masternode `pro_tx_hash`, with its session number.
fn session_mn(list: &MnList, pro_tx_hash: [u8; 32]) -> Result<(&Dmn, u32), String> {
    let dmn: &Dmn = list.get(&ProTxHash::from(pro_tx_hash)).ok_or("no such masternode")?;
    let n = session_of(dmn).ok_or("a masternode without session keys")?;
    Ok((dmn, n))
}

/// The operator key number of `dmn`, which must be the session's.
fn session_operator(dmn: &Dmn) -> Result<u32, String> {
    operator_of(dmn).ok_or_else(|| "an operator key not of the session".into())
}

/// The ProUpServTx payload of masternode `pro_tx_hash` at `height`, writing session masternode
/// `n`'s service for a masternode of type `evo`; a placeholder signature and no inputs hash.
pub fn serv_payload(
    w: &World,
    height: u32,
    n: u32,
    evo: bool,
    pro_tx_hash: [u8; 32],
) -> ProUpServTx {
    let version = version_at(w, height);
    let (p2p, http) = platform_ports(n, version, evo);
    ProUpServTx {
        version: pro_tx_version(version),
        mn_type: mn_type(evo),
        pro_tx_hash: TxHash::from(pro_tx_hash),
        net_info: net_info(n, version, evo, false),
        script_operator_payout: Vec::new().into(),
        inputs_hash: InputsHash::from_lendian([0; 32]),
        platform_node_id: evo.then(|| platform_node_id(n)),
        platform_p2p_port: p2p,
        platform_http_port: http,
        sig: placeholder_sig(version),
    }
}

/// The ProUpServTx of session masternode `pro_tx_hash` of `list` at `height`, writing its own
/// service: revives it if banned. Signed by its operator key.
pub fn pro_up_serv(
    w: &World,
    height: u32,
    list: &MnList,
    pro_tx_hash: [u8; 32],
    fee: &Coin,
) -> Result<TxPlan, String> {
    let (dmn, n) = session_mn(list, pro_tx_hash)?;
    let signer = Signer::Operator(session_operator(dmn)?);
    let payload = serv_payload(w, height, n, dmn.is_evo(), pro_tx_hash);
    finish(w, payload, &[], fee, Vec::new(), signer, plain)
}

/// The ProUpRegTx payload of masternode `pro_tx_hash` at `height`: session masternode `n`'s
/// voting key and payout, and operator key `key`; unsigned and without its inputs hash.
pub fn upreg_payload(
    w: &World,
    height: u32,
    n: u32,
    pro_tx_hash: [u8; 32],
    key: OperatorKey,
) -> ProUpRegTx {
    let version = version_at(w, height);
    ProUpRegTx {
        version: pro_tx_version(version),
        pro_tx_hash: TxHash::from(pro_tx_hash),
        mode: 0,
        pub_key_operator: key,
        key_id_voting: keys::pubkey_hash(&session(n).voting).into(),
        script_payout: if version < 3 {
            payout()
        } else {
            Vec::new()
        }
        .into(),
        payouts: if version < 3 {
            Vec::new()
        } else {
            vec![PayoutShare::new(payout().into(), 10_000)]
        },
        inputs_hash: InputsHash::from_lendian([0; 32]),
        sig: sig_of(&[0; 65]),
    }
}

/// The ProUpRegTx of session masternode `pro_tx_hash` of `list` at `height`: its session voting
/// key and payout, and operator key `operator` (its own when `None`; a new key bans it and clears
/// its service). Signed by its owner key.
pub fn pro_up_reg(
    w: &World,
    height: u32,
    list: &MnList,
    pro_tx_hash: [u8; 32],
    operator: Option<u32>,
    fee: &Coin,
) -> Result<TxPlan, String> {
    let (dmn, n) = session_mn(list, pro_tx_hash)?;
    let key = operator_key(operator.map_or_else(|| session_operator(dmn), Ok)?);
    let payload = upreg_payload(w, height, n, pro_tx_hash, key);
    finish(w, payload, &[], fee, Vec::new(), Signer::Ecdsa(session(n).owner), plain)
}

/// The ProUpRevTx payload of masternode `pro_tx_hash` at payload `version`, reason 0; a
/// placeholder signature and no inputs hash.
pub fn rev_payload(version: u16, pro_tx_hash: [u8; 32]) -> ProUpRevTx {
    ProUpRevTx {
        version: pro_tx_version(version),
        pro_tx_hash: TxHash::from(pro_tx_hash),
        reason: RevocationReason::from_base(0),
        inputs_hash: InputsHash::from_lendian([0; 32]),
        sig: placeholder_sig(version),
    }
}

/// The ProUpRevTx of session masternode `pro_tx_hash` of `list` at `height`, reason 0: bans it.
/// Signed by its operator key.
pub fn pro_up_rev(
    w: &World,
    height: u32,
    list: &MnList,
    pro_tx_hash: [u8; 32],
    fee: &Coin,
) -> Result<TxPlan, String> {
    let (dmn, _) = session_mn(list, pro_tx_hash)?;
    let signer = Signer::Operator(session_operator(dmn)?);
    let payload = rev_payload(version_at(w, height), pro_tx_hash);
    finish(w, payload, &[], fee, Vec::new(), signer, plain)
}

/// The signature an operator-signed payload of `version` holds until it is signed: operator key
/// 0's of the zero hash, read in the scheme the version writes (legacy at 1), or the zero bytes
/// where that scheme refuses it.
fn placeholder_sig(version: u16) -> BlsEagerSig {
    let bytes = operator_sk(0).sign_with(&[0; 32], BlsSigId::Basic).to_bytes();
    let kind = if version > 1 {
        BlsSchemeKind::Basic
    } else {
        BlsSchemeKind::Legacy
    };
    BlsEagerSig::decode(&bytes, BlsSchemeSource::Version(kind))
        .or_else(|_| BlsEagerSig::decode(&[0; 96], BlsSchemeSource::Version(kind)))
        .expect("a placeholder signature decodes")
}

/// `key` in the legacy scheme, as a LegacyBLS payload writes it.
pub fn legacy_key(key: &OperatorKey) -> OperatorKey {
    BlsLazyPk::from_value(key.clone().get(), BlsSchemeKind::Legacy)
}

/// The collateral of session masternode `pro_tx_hash` of `list`: its outpoint, amount and the key
/// that spends it (the session collateral key of an internal or moved collateral, else the key
/// ring's).
fn collateral_of(
    w: &World,
    parent: usize,
    list: &MnList,
    pro_tx_hash: [u8; 32],
) -> Result<(Outpoint, i64, SecretKey), String> {
    let (dmn, n) = session_mn(list, pro_tx_hash)?;
    let outpoint = (*dmn.collateral.txid().as_bytes(), dmn.collateral.index());
    let amount = collateral_amount(dmn.is_evo());
    let ring = w.evo.as_ref().map(|e| &e.mirror().keys);
    let key = match w.utxos(parent).get(&outpoint).map(|c| c.lock) {
        Some(Lock::P2pkh(pkh)) => COLLATERAL_KEYS
            .get(&pkh)
            .or_else(|| ring.and_then(|r| r.get(&pkh)))
            .copied()
            .ok_or("a collateral without a key")?,
        _ => return Err(format!("session masternode {n}'s collateral is not a keyed coin")),
    };
    Ok((outpoint, amount, key))
}

/// A spend of session masternode `pro_tx_hash`'s collateral of `list` at `parent` (§1.1's
/// `CollateralSpend`): to `OP_TRUE` when `to` is `None`, else to a new collateral output paying
/// session masternode `to`'s collateral key (`CollateralMove`'s first step; the new output is
/// output 0, and an external registration of `to` names it). The list build removes the
/// masternode.
pub fn collateral_spend(
    w: &World,
    parent: usize,
    list: &MnList,
    pro_tx_hash: [u8; 32],
    to: Option<u32>,
    fee: &Coin,
) -> Result<TxPlan, String> {
    let script = match to {
        Some(n) => p2pkh(&session(n).collateral),
        None => Lock::True.script_pubkey(),
    };
    collateral_spend_to(w, parent, list, pro_tx_hash, script, fee)
}

/// A spend of session masternode `pro_tx_hash`'s collateral of `list` at `parent`, its amount
/// whole, to `script` (output 0). The list build removes the masternode.
pub fn collateral_spend_to(
    w: &World,
    parent: usize,
    list: &MnList,
    pro_tx_hash: [u8; 32],
    script: Vec<u8>,
    fee: &Coin,
) -> Result<TxPlan, String> {
    let (outpoint, amount, key) = collateral_of(w, parent, list, pro_tx_hash)?;
    let extra = [(outpoint, amount, key)];
    special_tx(w, 0, &[], fee, &extra, vec![(amount, script)], |_| Ok(Vec::new()))
}

/// The session collateral outputs of `plan` (built as `built`) at `height`, as coins: a
/// registration's internal collateral and a collateral move's new one (keyed), and outside the
/// coinbase a P2SH of `OP_TRUE` of a collateral amount (a spent collateral's). The world tracks
/// only `OP_TRUE` outputs, so these join the block's creates, and `w`'s evo model keeps them out
/// of plain spends; the coinbase then pays the fees of their spends.
pub fn track_collaterals(
    w: &mut World,
    plan: &BlockPlan,
    built: &Built,
    height: u32,
    creates: &mut Vec<Coin>,
) {
    let p2sh = Lock::P2shTrue.script_pubkey();
    for (t, (tx, txid)) in plan.txs.iter().zip(&built.txids).enumerate() {
        for (o, (value, script)) in tx.outputs.iter().enumerate() {
            let pkh = script.get(3..23).and_then(|b| keys::Pkh::try_from(b).ok()).filter(|pkh| {
                COLLATERAL_KEYS.contains_key(pkh) && keys::p2pkh_script(pkh) == *script
            });
            let lock = match pkh {
                Some(pkh) => Lock::P2pkh(pkh),
                None if t > 0
                    && *script == p2sh
                    && [REGULAR_COLLATERAL, EVO_COLLATERAL].contains(value) =>
                {
                    Lock::P2shTrue
                }
                None => continue,
            };
            let outpoint = (*txid, o as u32);
            if let Some(evo) = w.evo.as_mut() {
                evo.reserve(outpoint);
            }
            creates.push(Coin {
                outpoint,
                value: *value,
                lock,
                height,
                coinbase: false,
            });
        }
    }
}
