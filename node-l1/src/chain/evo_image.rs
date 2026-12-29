//! Loader for recorded evo-v24 images (`test-vectors/evo-v24/`, O2b-5s-b).
//!
//! Parses a cut's `manifest.json`, `keys.json`, `rec-N/recording.json` and the first `T`
//! `-loadblock`-framed records of `rec-N/blocks.dat.zst`, verifies the DEC-2098 pin table and
//! every content hash, builds the schedule's [`EraTable`], session args and [`World`], and checks
//! post-open / post-restore image state on both sides.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use bitcoin_hashes::{HashEngine as _, sha256};
use dash_consensus::primitives::{Header, decode_block};
use dash_oracle_sys::{BlockAt, ChainHash, Post, SporkState};
use dash_params::DeploymentPos;
use dash_pkc::bls::{BlsPkBytes, BlsPublicKey, BlsScIetf, BlsSecretKey, BlsSkBytes};
use dash_types::codec::BaseCodec as _;
use serde::{Deserialize, Deserializer, de};
use serde_json::Value;

use super::build::{self, Built, GENESIS_TIME, Lock, MATURITY};
use super::core::{
    EraTable, SPORK_2, SPORK_19, Schedule, TESTDUMMY_NEVER_ACTIVE, TESTDUMMY_NO_TIMEOUT,
    assert_s3_session_args, opt_name,
};
use super::evo::keys::decode_address;
use super::evo::{EvoWorld, Mirror};
use super::generate::{self, MAX_FORK_DEPTH};
use super::mnhf;
use super::quorum::{KeyImport, QuorumKeyRecord, QuorumTable};
use super::shape::hex;
use super::world::{Block, Coin, Held, Seq, World, display_hash};

/// Expected `manifest.format` string for bl875 evo-v24 images.
pub const FORMAT_V1: &str = "bl875-evo-image/1";
/// Regtest `-loadblock` record framing magic (`fcc1b7dc` on disk).
pub const REGTEST_MAGIC: [u8; 4] = [0xfc, 0xc1, 0xb7, 0xdc];
/// Required height margin above `EraTable::floor()` (`MATURITY + MAX_FORK_DEPTH - 1` = 111).
pub const TIP_MARGIN: u32 = MATURITY + MAX_FORK_DEPTH as u32 - 1;
/// Input clock offset past `manifest.tip.time` (1 hour, matching `T_RECENT` on S0).
pub const INPUT_CLOCK_OFFSET: i64 = 3600;

/// One row of [`PIN_TABLE`] (DEC-2098): `(cut, manifest_sha256, expected_dev)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinRow {
    pub cut: &'static str,
    pub manifest_sha256: &'static str,
    pub expected_dev: bool,
}

/// Pinned manifest SHA-256 and `dev` expectation per cut (DEC-2098). One row per line; sole
/// location of these pins.
#[rustfmt::skip]
pub const PIN_TABLE: &[PinRow] = &[
    PinRow { cut: "S5a",  manifest_sha256: "7331c5d0930f176ee38f199ab0f5bb0e56fa8b5c2a2fe84c8db0f293eb9c392f", expected_dev: false },
    PinRow { cut: "S5",   manifest_sha256: "10a38af3b76757551f70618ed6500d256ec3fc2a2e9e962cecdcbbe6a314aeae", expected_dev: false },
    PinRow { cut: "S4",   manifest_sha256: "4d933741d7e3dc061b5fc7829e2cbd82ea347e4f94f2d89c52f0ac470a7810c5", expected_dev: false },
    PinRow { cut: "S3",   manifest_sha256: "b7d5fea3cdd6babc9d989e033878021a8f2a962861fa0cd304757fbc6902f733", expected_dev: false },
    PinRow { cut: "S3is", manifest_sha256: "d14d38720d21fe8a8f664128d671aba0155f159ece0223365c83711715256ed3", expected_dev: false },
];

pub fn pin_row(cut: &str) -> Option<PinRow> {
    PIN_TABLE.iter().copied().find(|row| row.cut == cut)
}

/// Verify `manifest.json`'s raw bytes SHA-256 and `dev` boolean against `row` (DEC-2098).
/// Both checks always run; no environment variable or flag relaxes either.
pub fn check_pin(raw_manifest: &[u8], manifest_dev: bool, row: PinRow) -> Result<(), String> {
    let actual_hash = sha256_hex(raw_manifest);
    if actual_hash != row.manifest_sha256 {
        return Err(format!("manifest sha256 mismatch for {}: got {actual_hash}", row.cut));
    }
    if manifest_dev != row.expected_dev {
        return Err(format!(
            "manifest dev flag mismatch for {}: got {manifest_dev}, expected {}",
            row.cut, row.expected_dev
        ));
    }
    Ok(())
}

/// Why loading a recorded evo-v24 cut failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadError {
    MissingDefault(PathBuf),
    Invalid(String),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadError::MissingDefault(p) => {
                write!(f, "evo-v24 image manifest not present at {}", p.display())
            }
            LoadError::Invalid(msg) => f.write_str(msg),
        }
    }
}

/// Resolve the evo-v24 image directory and whether it came from `EVO_V24_DIR`.
pub fn resolve_dir() -> (PathBuf, bool) {
    match std::env::var_os("EVO_V24_DIR") {
        Some(dir) => (PathBuf::from(dir), true),
        None => (Path::new(env!("CARGO_MANIFEST_DIR")).join("../test-vectors/evo-v24"), false),
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct EvoManifest {
    pub format: String,
    pub cut: String,
    pub recording: String,
    pub recording_sha256: String,
    pub dev: bool,
    pub spork_address: String,
    pub image_args: Vec<String>,
    pub session_args: Vec<String>,
    pub image_sporks: BTreeMap<String, i64>,
    pub tip: TipInfo,
    pub blocks: BlocksInfo,
    pub keys: KeysRef,
    pub era: ManifestEra,
    pub expect: ExpectInfo,
}

#[derive(Clone, Debug, Deserialize)]
pub struct TipInfo {
    pub height: u32,
    pub hash: String,
    pub time: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct BlocksInfo {
    pub prefix_count: u32,
    pub prefix_sha256: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct KeysRef {
    pub file: String,
    pub sha256: String,
    pub seed: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ManifestEra {
    pub dip3_enforcement: u32,
    pub v20: u32,
    pub mn_rr: u32,
    pub v24_activation: Option<u32>,
    pub testdummy_start: i64,
    pub testdummy_timeout: i64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ExpectInfo {
    pub best_cl_height: i32,
    #[serde(deserialize_with = "de_dash_to_duffs")]
    pub credit_pool_balance: u64,
    pub deployments: ExpectDeployments,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ExpectDeployments {
    pub testdummy: String,
    pub v24: String,
}

/// Typed keys imported from `<cut>/keys.json` (unused fields ignored by serde).
#[derive(Clone, Debug, Deserialize)]
pub struct EvoKeys {
    #[serde(deserialize_with = "de_hex_32")]
    pub seed: [u8; 32],
    pub mns: Vec<MnKey>,
    pub pool: Vec<PoolUtxo>,
    pub credit: Vec<CreditEntry>,
    /// R7's quorum rows, imported into [`EvoImage::quorums`] (O2b-5q).
    #[serde(default)]
    pub quorums: Vec<QuorumKeyRecord>,
}

/// A `keys.json` ECDSA key: a compressed regtest WIF and its P2PKH address.
#[derive(Clone, Debug, Deserialize)]
pub struct WifKey {
    pub wif: String,
    pub address: String,
}

/// A masternode's collateral outpoint (RPC-order txid) and key; `internal` when the ProRegTx
/// holds it.
#[derive(Clone, Debug, Deserialize)]
pub struct CollateralKey {
    pub txid: String,
    pub vout: u32,
    pub internal: bool,
    pub wif: String,
    pub address: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct MnKey {
    pub index: u32,
    pub protx: String,
    pub collateral: CollateralKey,
    pub owner: WifKey,
    pub voting: WifKey,
    pub payout: WifKey,
    #[serde(deserialize_with = "de_basic_bls_sk")]
    pub operator_sk: BlsSecretKey<BlsScIetf>,
    #[serde(deserialize_with = "de_basic_bls_pk")]
    pub operator_pk: BlsPublicKey<BlsScIetf>,
    pub operator_scheme: String,
    pub registered_height: u32,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PoolUtxo {
    pub txid: String,
    pub vout: u32,
    #[serde(deserialize_with = "de_dash_to_duffs")]
    pub value: u64,
    pub wif: String,
    pub address: String,
    /// `small` (spendable) or `pool` (collateral-sized, R6).
    pub role: String,
    pub height: u32,
}

/// The [`PoolUtxo::role`] of R6's collateral-sized outputs, which plain spends leave alone.
pub const COLLATERAL_ROLE: &str = "pool";

#[derive(Clone, Debug, Deserialize)]
pub struct CreditEntry {
    pub txid: String,
    pub role: String,
    pub height: u32,
    /// Already integer duffs in `keys.json` (L3 ruling 11-30; non-integers are refused).
    pub amount: u64,
    pub outputs: Vec<WifKey>,
}

/// Convert a DASH amount (up to 8 decimal places) to duffs by rounding to the nearest duff,
/// never truncating (L3 ruling 11-30).
pub fn dash_to_duffs(dash: f64) -> Result<u64, String> {
    if !dash.is_finite() || dash < 0.0 {
        return Err(format!("invalid DASH amount: {dash}"));
    }
    let scaled = (dash * 1e8).round();
    if scaled > (u64::MAX as f64) {
        return Err(format!("DASH amount out of u64 duff range: {dash}"));
    }
    Ok(scaled as u64)
}

fn de_dash_to_duffs<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    dash_to_duffs(f64::deserialize(d)?).map_err(de::Error::custom)
}

fn de_hex_32<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
    let s = String::deserialize(d)?;
    hex_conservative::decode_to_array::<32>(&s).map_err(de::Error::custom)
}

fn de_basic_bls_sk<'de, D: Deserializer<'de>>(d: D) -> Result<BlsSecretKey<BlsScIetf>, D::Error> {
    let s = String::deserialize(d)?;
    let raw = hex_conservative::decode_to_array::<32>(&s).map_err(de::Error::custom)?;
    // DEC-1655: decode through BlsSkBytes into the basic-scheme (BlsScIetf) key.
    BlsSecretKey::<BlsScIetf>::try_from(BlsSkBytes::from(raw)).map_err(de::Error::custom)
}

fn de_basic_bls_pk<'de, D: Deserializer<'de>>(d: D) -> Result<BlsPublicKey<BlsScIetf>, D::Error> {
    let s = String::deserialize(d)?;
    let raw = hex_conservative::decode_to_array::<48>(&s).map_err(de::Error::custom)?;
    // DEC-1655: decode through BlsPkBytes into the basic-scheme (BlsScIetf) key.
    BlsPublicKey::<BlsScIetf>::try_from(BlsPkBytes::from(raw)).map_err(de::Error::custom)
}

#[derive(Clone, Debug)]
pub struct RecordedBlock {
    pub height: u32,
    pub hash: [u8; 32],
    pub time: u32,
    pub header: [u8; 80],
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct EvoImage {
    pub manifest: EvoManifest,
    pub keys: EvoKeys,
    pub era: Option<EraTable>,
    pub sporks: Vec<(i32, i64)>,
    pub blocks: Vec<RecordedBlock>,
    /// The image's mined commitments with R7's quorum sks (O2b-5q).
    pub quorums: QuorumTable,
    pub quorum_keys: KeyImport,
    /// The image replayed into the evo model ([`EvoImage::mirror`]), once.
    mirror: OnceLock<Result<Arc<Mirror>, String>>,
}

impl EvoImage {
    /// Load `schedule`'s cut (`S3`, `S3is`, `S4`, `S5` or `S5a`) from `EVO_V24_DIR` or the
    /// default directory, requiring the schedule's era ([`EvoImage::require_era`]) and the tip
    /// margin.
    pub fn load_schedule(schedule: Schedule) -> Result<EvoImage, LoadError> {
        if !schedule.is_s3() {
            return Err(LoadError::Invalid(format!("not an S3 schedule: {}", schedule.name())));
        }
        let image = load_cut(schedule.name())?;
        image.require_era(schedule).map_err(LoadError::Invalid)?;
        Ok(image)
    }

    /// The era `schedule` opens this cut under. On S3 and S3is it is
    /// [`require_s3_era`](Self::require_s3_era). On a V24 edge schedule the cut's V24 is not
    /// active at the tip (its `v24_activation` is null): V24's height is the first it can be
    /// active at, from its state at the tip ([`edge_v24_activation`]), and the tip margin is
    /// taken over [`EraTable::floor_on`].
    pub fn require_era(&self, schedule: Schedule) -> Result<EraTable, String> {
        if !schedule.v24_edge() {
            return self.require_s3_era();
        }
        let m = &self.manifest;
        let e = &m.era;
        ensure(e.v24_activation.is_none(), || {
            format!("cut {} has V24 active, refused on {}", m.cut, schedule.name())
        })?;
        let want = if schedule == Schedule::S5 {
            "locked_in"
        } else {
            "started"
        };
        let state = m.expect.deployments.v24.as_str();
        ensure(state == want, || {
            format!("cut {}: V24 {state} at the tip, {} needs {want}", m.cut, schedule.name())
        })?;
        let v24 = self.v24_height()?;
        let era = EraTable::new(
            e.dip3_enforcement,
            e.v20,
            e.mn_rr,
            v24,
            e.testdummy_start,
            e.testdummy_timeout,
        )
        .map_err(|err| err.to_string())?;
        let min_tip = era.floor_on(schedule).saturating_add(TIP_MARGIN);
        ensure(m.tip.height >= min_tip, || {
            format!("tip height {} below margin {min_tip}", m.tip.height)
        })?;
        Ok(era)
    }

    /// Require a complete [`EraTable`] (refusing null `v24_activation`) and verify tip margin.
    pub fn require_s3_era(&self) -> Result<EraTable, String> {
        let era = self.era.ok_or_else(|| {
            format!("cut {} has null v24_activation, refused on S3", self.manifest.cut)
        })?;
        check_tip_margin(self.manifest.tip.height, &era)?;
        Ok(era)
    }

    /// V24's activation height for the image's evo model: the manifest's; else the height the
    /// image's own blocks give ([`EvoImage::chain_v24_activation`]); else, where V24 is locked
    /// in or started at the tip, the earliest its era allows ([`edge_v24_activation`]); else
    /// never.
    pub fn v24_height(&self) -> Result<u32, String> {
        let m = &self.manifest;
        if let Some(h) = m.era.v24_activation {
            return Ok(h);
        }
        if let Some(h) = self.chain_v24_activation()? {
            return Ok(h);
        }
        match m.expect.deployments.v24.as_str() {
            state @ ("locked_in" | "started") => edge_v24_activation(m.tip.height, state),
            _ => Ok(u32::MAX),
        }
    }

    /// V24's activation height as the image's blocks give it: its MNHF signal (bit 13) starts
    /// V24 at the next period boundary, the first period from there locks it in when its blocks
    /// signal bit 13 at least the threshold, and it is active one period later. `None` without
    /// a mined signal, or when that period is not complete at the tip or falls short (a later
    /// period's threshold falls off, which this leaves out).
    pub fn chain_v24_activation(&self) -> Result<Option<u32>, String> {
        let mut signal = None;
        for b in &self.blocks {
            let plan = build::BlockPlan::from_block(&b.bytes)
                .map_err(|e| format!("block {}: {e}", b.height))?;
            let signals_v24 = plan.txs.iter().skip(1).any(|t| {
                t.tx_type == mnhf::signal_type() && t.extra_payload.get(1) == Some(&mnhf::V24_BIT)
            });
            if signals_v24 {
                signal = Some(b.height);
                break;
            }
        }
        let Some(signal) = signal else {
            return Ok(None);
        };
        let period = mnhf::period();
        let start = (signal / period + 1) * period;
        let end = start + period - 1;
        if end > self.manifest.tip.height {
            return Ok(None);
        }
        let count = self
            .blocks
            .iter()
            .filter(|b| (start..=end).contains(&b.height))
            .filter(|b| {
                let version = i32::from_le_bytes(b.header[..4].try_into().expect("four bytes"));
                mnhf::signals_bit(version, mnhf::V24_BIT)
            })
            .count();
        let locked_in = u32::try_from(count).is_ok_and(|c| c >= mnhf::threshold());
        Ok(locked_in.then_some(start + 2 * period))
    }

    pub fn input_clock(&self) -> i64 {
        self.manifest.tip.time + INPUT_CLOCK_OFFSET
    }

    /// The image's evo model ([`Mirror::of_image`]), built at the first call.
    pub fn mirror(&self) -> Result<Arc<Mirror>, String> {
        self.mirror.get_or_init(|| Mirror::of_image(self).map(Arc::new)).clone()
    }

    /// `keys.json`'s pool as coins of the image blocks that made them, each locked to its key.
    /// Each is checked against the image: an output of a transaction of the block at its height,
    /// with its value and its key's P2PKH script, that no image block spends.
    pub fn pool_coins(&self) -> Result<Vec<Coin>, String> {
        let mut wanted = HashMap::new();
        for p in &self.keys.pool {
            let txid = display_hash(&p.txid).ok_or("a pool txid that does not read")?;
            wanted.insert(txid, p.height);
        }
        let mut made = HashMap::new();
        let mut spent = HashMap::new();
        for r in &self.blocks {
            let block = decode_block(&mut &r.bytes[..])
                .map_err(|e| format!("image block {}: {e}", r.height))?
                .into_value();
            for tx in block.txs() {
                for i in tx.inputs() {
                    spent.insert((*i.prevout().txid().as_bytes(), i.prevout().index()), r.height);
                }
                let txid = *tx.txid().as_bytes();
                if wanted.contains_key(&txid) {
                    for (n, o) in tx.outputs().iter().enumerate() {
                        let script = o.script_pubkey().as_bytes().to_vec();
                        made.insert((txid, n as u32), (r.height, o.value(), script));
                    }
                }
            }
        }
        self.keys
            .pool
            .iter()
            .map(|p| {
                let txid = display_hash(&p.txid).ok_or("a pool txid that does not read")?;
                let outpoint = (txid, p.vout);
                let coin = Coin {
                    outpoint,
                    value: i64::try_from(p.value).map_err(|e| e.to_string())?,
                    lock: Lock::P2pkh(decode_address(&p.address)?),
                    height: p.height,
                    coinbase: false,
                };
                let at = format!("pool coin {}:{}", p.txid, p.vout);
                let (height, value, script) =
                    made.get(&outpoint).ok_or_else(|| format!("{at}: no output of the image"))?;
                if let Some(h) = spent.get(&outpoint) {
                    return Err(format!("{at}: spent in image block {h}"));
                }
                if *height != p.height {
                    return Err(format!("{at}: made at {height}, not {}", p.height));
                }
                if *value != coin.value {
                    return Err(format!("{at}: {value} duffs in the image, not {}", coin.value));
                }
                if *script != coin.lock.script_pubkey() {
                    return Err(format!("{at}: not its key's P2PKH output"));
                }
                Ok(coin)
            })
            .collect()
    }

    /// Build [`World`] from the recorded blocks with [`Self::input_clock`], the evo model and
    /// the pool's coins. Panics where the mirror refuses the image, which
    /// `S3Session::open` reports first.
    pub fn world(&self, schedule: Schedule) -> World {
        let mk = |hash, parent, height, time, built| Block {
            hash,
            parent,
            height,
            time,
            built,
            creates: Vec::new(),
            spends: Vec::new(),
            held: Held::Data,
            invalid: false,
            mutation: None,
            seq: Seq::Loaded,
            durable: Some((Held::Data, false)),
        };
        let mut blocks = Vec::with_capacity(self.blocks.len() + 1);
        blocks.push(mk(build::genesis_hash(), None, 0, GENESIS_TIME, None));
        for r in &self.blocks {
            let built = Built {
                hash: r.hash,
                header: r.header,
                bytes: r.bytes.clone(),
                txids: Vec::new(),
            };
            blocks.push(mk(r.hash, Some(r.height as usize - 1), r.height, r.time, Some(built)));
        }
        let mut world = World::from_chain(blocks, self.input_clock());
        world.fan_out = generate::fan_out(schedule);
        world.quorums = self.quorums.clone();
        let mirror =
            self.mirror().unwrap_or_else(|e| panic!("the evo model of {}: {e}", self.manifest.cut));
        let mut evo = EvoWorld::new(mirror, world.image_tip);
        for coin in self.pool_coins().unwrap_or_else(|e| panic!("keys.json's pool: {e}")) {
            let role = self.keys.pool.iter().find(|p| {
                display_hash(&p.txid) == Some(coin.outpoint.0) && p.vout == coin.outpoint.1
            });
            if role.is_some_and(|p| p.role == COLLATERAL_ROLE) {
                evo.reserve(coin.outpoint);
            }
            world.blocks[coin.height as usize].creates.push(coin);
        }
        world.evo = Some(evo);
        world
    }
}

/// Per-session state held by `CoreSut` and `NodeSide` on S3/S3is opens.
pub(crate) struct S3Session {
    pub image: Arc<EvoImage>,
    args_with_regtest: Vec<String>,
    pub era: EraTable,
    pub args_checks: usize,
}

impl S3Session {
    pub(crate) fn open(
        schedule: Schedule,
        override_args: Option<&[&str]>,
    ) -> Result<(S3Session, Vec<String>, World), String> {
        let evo = EvoImage::load_schedule(schedule).map_err(|e| e.to_string())?;
        let era = evo.require_era(schedule)?;
        evo.mirror()?;
        evo.pool_coins()?;
        let options = override_args.map_or_else(
            || session_args_for(schedule, &evo.manifest),
            |a| a.iter().map(|s| (*s).to_owned()).collect(),
        );
        let mut args_with_regtest = Vec::with_capacity(options.len() + 1);
        args_with_regtest.push("-regtest".to_owned());
        args_with_regtest.extend(options.iter().cloned());
        assert_s3_session_args(&args_with_regtest, &evo.manifest.session_args)?;
        let world = evo.world(schedule);
        let s3 = S3Session {
            image: Arc::new(evo),
            args_with_regtest,
            era,
            args_checks: 1,
        };
        Ok((s3, options, world))
    }

    pub(crate) fn check_args(&mut self) -> Result<(), String> {
        assert_s3_session_args(&self.args_with_regtest, &self.image.manifest.session_args)?;
        self.args_checks += 1;
        Ok(())
    }
}

/// The first height V24 can be active at above a tip at `tip_height` where its state is
/// `state`: a deployment locked in at a period's start is active from the next period's
/// (`versionbits.cpp`, LOCKED_IN → ACTIVE at the period end); one started is at the earliest
/// locked in at the next period's start, then active one period later.
pub fn edge_v24_activation(tip_height: u32, state: &str) -> Result<u32, String> {
    let d =
        build::regtest().deployment(DeploymentPos::V24).ok_or("regtest has no V24 deployment")?;
    let window = u32::try_from(d.window_size)
        .ok()
        .filter(|&w| w > 0)
        .ok_or_else(|| format!("V24's window {}", d.window_size))?;
    let periods = match state {
        "locked_in" => 1,
        "started" => 2,
        other => return Err(format!("V24 {other} is not an edge state")),
    };
    (tip_height / window + periods)
        .checked_mul(window)
        .ok_or_else(|| format!("V24 activation above {tip_height} overflows"))
}

/// Require `tip_height >= era.floor() + TIP_MARGIN` (`floor + 111`).
pub fn check_tip_margin(tip_height: u32, era: &EraTable) -> Result<(), String> {
    let min_tip = era.floor().saturating_add(TIP_MARGIN);
    ensure(tip_height >= min_tip, || format!("tip height {tip_height} below margin {min_tip}"))
}

/// S3/S3is session options: `node_args_with_spork(spork_address)` plus every `session_args` item
/// other than `-regtest`, `-vbparams=...` or `-sporkaddr=...`, in manifest order.
pub fn session_args_for(schedule: Schedule, manifest: &EvoManifest) -> Vec<String> {
    let mut args = schedule.node_args_with_spork(&manifest.spork_address);
    args.extend(
        manifest
            .session_args
            .iter()
            .filter(|a| !matches!(opt_name(a), "regtest" | "vbparams" | "sporkaddr"))
            .cloned(),
    );
    args
}

/// Load any cut from `EVO_V24_DIR` (if set) or the default directory, using [`PIN_TABLE`].
pub fn load_cut(cut: &str) -> Result<EvoImage, LoadError> {
    let (dir, from_env) = resolve_dir();
    let row = pin_row(cut).ok_or_else(|| LoadError::Invalid(format!("unknown cut {cut}")))?;
    load_cut_from(&dir, cut, row, from_env)
}

/// Load any cut (`S5a`, `S5`, `S4`, `S3`, `S3is`) from `dir` using `pin`.
pub fn load_cut_from(
    dir: &Path,
    expected_cut: &str,
    pin: PinRow,
    from_env: bool,
) -> Result<EvoImage, LoadError> {
    let cut_dir = dir.join(expected_cut);
    let manifest_path = cut_dir.join("manifest.json");
    let raw_manifest = match std::fs::read(&manifest_path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(if from_env {
                LoadError::Invalid(format!(
                    "EVO_V24_DIR set, manifest missing at {}",
                    manifest_path.display()
                ))
            } else {
                LoadError::MissingDefault(manifest_path)
            });
        }
        Err(e) => return Err(LoadError::Invalid(format!("{}: {e}", manifest_path.display()))),
    };
    let manifest: EvoManifest = serde_json::from_slice(&raw_manifest)
        .map_err(|e| LoadError::Invalid(format!("parse {}: {e}", manifest_path.display())))?;
    check_pin(&raw_manifest, manifest.dev, pin).map_err(LoadError::Invalid)?;
    validate_manifest(dir, expected_cut, &manifest).map_err(LoadError::Invalid)?;
    let keys = load_keys(&cut_dir, &manifest).map_err(LoadError::Invalid)?;
    let era = build_era(&manifest).map_err(LoadError::Invalid)?;
    let sporks = parse_image_sporks(&manifest.image_sporks).map_err(LoadError::Invalid)?;
    let blocks = load_blocks(dir, &manifest).map_err(LoadError::Invalid)?;
    let (quorums, quorum_keys) = image_quorums(&blocks, &keys).map_err(LoadError::Invalid)?;
    Ok(EvoImage {
        manifest,
        keys,
        era,
        sporks,
        blocks,
        quorums,
        quorum_keys,
        mirror: OnceLock::new(),
    })
}

/// The quorum table of the recorded blocks (block `h` is world id `h`), with `keys.json`'s
/// quorum rows imported (R7).
fn image_quorums(
    blocks: &[RecordedBlock],
    keys: &EvoKeys,
) -> Result<(QuorumTable, KeyImport), String> {
    let heights: std::collections::HashMap<[u8; 32], u32> =
        blocks.iter().map(|b| (b.hash, b.height)).collect();
    let mut table = QuorumTable::default();
    for b in blocks {
        table.absorb(b.height as usize, b.height, &b.bytes, |h| heights.get(h).copied())?;
    }
    let report = table.import_keys(&keys.quorums)?;
    if let Some((t, hash)) = report.refused.first() {
        let rpc: Vec<u8> = hash.iter().rev().copied().collect();
        return Err(format!(
            "keys.json quorum sk refused: type {t} quorum {}'s key is not sk·G ({} refused)",
            hex(rpc),
            report.refused.len()
        ));
    }
    Ok((table, report))
}

fn ensure(cond: bool, msg: impl FnOnce() -> String) -> Result<(), String> {
    if cond {
        Ok(())
    } else {
        Err(msg())
    }
}

fn validate_manifest(root: &Path, expected_cut: &str, m: &EvoManifest) -> Result<(), String> {
    ensure(m.format == FORMAT_V1, || format!("format {}, want {FORMAT_V1}", m.format))?;
    ensure(m.cut == expected_cut, || format!("cut {}, want {expected_cut}", m.cut))?;
    for (label, name) in [("recording", &m.recording), ("keys.file", &m.keys.file)] {
        let ok = !name.is_empty() && !name.contains('/') && !name.contains("..");
        ensure(ok, || format!("invalid {label}: {name}"))?;
    }
    let rec_path = root.join(&m.recording).join("recording.json");
    let rec = std::fs::read(&rec_path).map_err(|e| format!("read {}: {e}", rec_path.display()))?;
    ensure(sha256_hex(&rec) == m.recording_sha256, || "recording_sha256 mismatch".into())?;
    ensure(m.blocks.prefix_count == m.tip.height && m.tip.height > 0, || {
        "prefix_count != tip".into()
    })?;
    ensure(m.expect.deployments.testdummy == "never_active", || {
        "testdummy != never_active".into()
    })?;
    assert_s3_session_args(&m.session_args, &m.session_args)?;
    let want_spork = format!("-sporkaddr={}", m.spork_address);
    let spork_args: Vec<&String> =
        m.session_args.iter().filter(|a| opt_name(a) == "sporkaddr").collect();
    ensure(!m.spork_address.is_empty() && spork_args == [&want_spork], || {
        "spork_address mismatch".into()
    })?;
    if let Some(missing) = m.image_args.iter().find(|a| !m.session_args.contains(*a)) {
        return Err(format!("image_args {missing} not in session_args"));
    }
    Ok(())
}

fn build_era(m: &EvoManifest) -> Result<Option<EraTable>, String> {
    let e = &m.era;
    if let Some(v24) = e.v24_activation {
        let era = EraTable::new(
            e.dip3_enforcement,
            e.v20,
            e.mn_rr,
            v24,
            e.testdummy_start,
            e.testdummy_timeout,
        )
        .map_err(|err| err.to_string())?;
        check_tip_margin(m.tip.height, &era)?;
        return Ok(Some(era));
    }
    let ok =
        e.testdummy_start == TESTDUMMY_NEVER_ACTIVE && e.testdummy_timeout == TESTDUMMY_NO_TIMEOUT;
    ensure(ok, || {
        format!("bad testdummy bounds ({}, {})", e.testdummy_start, e.testdummy_timeout)
    })?;
    Ok(None)
}

fn parse_image_sporks(sporks: &BTreeMap<String, i64>) -> Result<Vec<(i32, i64)>, String> {
    sporks
        .iter()
        .map(|(name, &value)| match name.as_str() {
            "SPORK_19_CHAINLOCKS_ENABLED" => Ok((SPORK_19, value)),
            "SPORK_2_INSTANTSEND_ENABLED" => Ok((SPORK_2, value)),
            other => Err(format!("unsupported image_sporks entry: {other}")),
        })
        .collect()
}

fn load_keys(cut_dir: &Path, m: &EvoManifest) -> Result<EvoKeys, String> {
    let path = cut_dir.join(&m.keys.file);
    let raw = std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    ensure(sha256_hex(&raw) == m.keys.sha256, || "keys.sha256 mismatch".into())?;
    let keys: EvoKeys =
        serde_json::from_slice(&raw).map_err(|e| format!("parse {}: {e}", path.display()))?;
    ensure(hex(keys.seed) == m.keys.seed, || "keys.json seed mismatch".into())?;
    for mn in &keys.mns {
        ensure(mn.operator_scheme == "basic", || {
            format!("MN {} operator_scheme {}", mn.index, mn.operator_scheme)
        })?;
    }
    Ok(keys)
}

fn load_blocks(root: &Path, m: &EvoManifest) -> Result<Vec<RecordedBlock>, String> {
    let path = root.join(&m.recording).join("blocks.dat.zst");
    let file = std::fs::File::open(&path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut dec = zstd::stream::Decoder::new(file).map_err(|e| format!("zstd: {e}"))?;
    let count = m.tip.height;
    let mut engine = sha256::HashEngine::default();
    let mut blocks = Vec::with_capacity(count as usize);
    let mut prev = build::genesis_hash();
    let mut frame = [0u8; 8];
    for height in 1..=count {
        dec.read_exact(&mut frame)
            .map_err(|e| format!("truncated header {height}/{count}: {e}"))?;
        ensure(frame[0..4] == REGTEST_MAGIC, || format!("record {height} bad magic"))?;
        let size = u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]) as usize;
        ensure(size >= 80, || format!("record {height} size {size} < 80"))?;
        let mut bytes = vec![0u8; size];
        dec.read_exact(&mut bytes).map_err(|e| format!("truncated body {height}/{count}: {e}"))?;
        engine.input(&frame);
        engine.input(&bytes);
        let mut header = [0u8; 80];
        header.copy_from_slice(&bytes[..80]);
        let raw_hdr =
            dash_primitives::BlockHeader::decode(&mut &header[..]).map_err(|e| format!("{e}"))?;
        ensure(*raw_hdr.prev_hash().as_bytes() == prev, || format!("record {height} prev_hash"))?;
        let hash = *Header::new(raw_hdr).hash().as_bytes();
        prev = hash;
        blocks.push(RecordedBlock {
            height,
            hash,
            time: raw_hdr.time(),
            header,
            bytes,
        });
    }
    let got_prefix = hex(sha256::Hash::from_engine(engine).to_byte_array());
    ensure(got_prefix == m.blocks.prefix_sha256, || {
        format!("prefix_sha256 mismatch: {got_prefix}")
    })?;
    let last = blocks.last().ok_or_else(|| "empty recorded blocks".to_owned())?;
    let last_hex = rpc_hash_hex(&last.hash);
    ensure(last_hex == m.tip.hash, || format!("tip hash {last_hex} != {}", m.tip.hash))?;
    check_tip_cbtx_best_cl(&last.bytes, m.tip.height, m.expect.best_cl_height)?;
    Ok(blocks)
}

/// Require tip block's CbTx `T - 1 - bestCLHeightDiff == expect.best_cl_height` (L3 11-30).
fn check_tip_cbtx_best_cl(tip_bytes: &[u8], tip_height: u32, expect_cl: i32) -> Result<(), String> {
    let block = dash_consensus::primitives::decode_block(&mut &tip_bytes[..])
        .map_err(|e| format!("{e}"))?
        .into_value();
    let cb = block.txs().first().ok_or_else(|| "tip block missing coinbase".to_owned())?;
    let dec = cb.payload().ok_or_else(|| "missing CbTx".to_owned())?.map_err(|e| format!("{e}"))?;
    let dash_primitives::SpecialPayload::CoinbaseCommitment(cbtx) = dec.payload() else {
        return Err("coinbase payload is not CoinbaseCommitment".into());
    };
    let diff = cbtx.best_cl_height_diff().ok_or_else(|| "missing bestCLHeightDiff".to_owned())?;
    let diff = i64::try_from(diff).map_err(|_| "bestCLHeightDiff overflow".to_owned())?;
    let actual = i64::from(tip_height) - 1 - diff;
    ensure(actual == i64::from(expect_cl), || format!("tip CbTx CL {actual} != {expect_cl}"))
}

/// Which representation of `testdummy` `NEVER_ACTIVE` a side's `post.deployments` produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestdummyForm {
    Absent,
    Failed,
    NeverActive,
}

/// Verify a side's `Post` after image build, restore or `RESTART` against `image`'s manifest.
pub fn check_image_state(post: &Post, image: &EvoImage) -> Result<TestdummyForm, String> {
    ensure(!post.down, || "image state check: session is down".into())?;
    let tip = post.tip.ok_or_else(|| "missing post.tip".to_owned())?;
    let want_h = i32::try_from(image.manifest.tip.height).map_err(|_| "tip > i32".to_owned())?;
    let mut want_b = hex_conservative::decode_to_array::<32>(&image.manifest.tip.hash)
        .map_err(|e| format!("{e}"))?;
    want_b.reverse();
    ensure(tip == BlockAt(want_h, ChainHash(want_b)), || {
        format!("tip ({}, {}) mismatch", tip.0, rpc_hash_hex(&tip.1.0))
    })?;
    // Best ChainLock is in-memory only and neither image build nor restore feeds one (L3 11-30).
    ensure(post.best_cl == Some(None), || "post.best_cl must be Some(None)".into())?;
    let sporks = post.sporks.as_ref().ok_or_else(|| "missing post.sporks".to_owned())?;
    for &(id, value) in &image.sporks {
        ensure(sporks.contains(&SporkState(id, value, true)), || format!("spork {id} not active"))?;
    }
    let deps = post.deployments.as_ref().ok_or_else(|| "missing post.deployments".to_owned())?;
    check_deployments(deps, &image.manifest.expect.deployments)
}

/// Check `post.deployments` for `v24` status and `testdummy` never-active form.
pub fn check_deployments(
    deployments: &Value,
    expect: &ExpectDeployments,
) -> Result<TestdummyForm, String> {
    let v24 = deployments.pointer("/deployments/v24/bip9/status").and_then(Value::as_str);
    ensure(v24 == Some(expect.v24.as_str()), || {
        format!("v24 {}, want {}", v24.unwrap_or("<none>"), expect.v24)
    })?;
    ensure(expect.testdummy == "never_active", || {
        format!("bad expect testdummy {}", expect.testdummy)
    })?;
    match deployments.pointer("/deployments/testdummy") {
        None => Ok(TestdummyForm::Absent),
        Some(entry) => {
            ensure(entry.pointer("/active").and_then(Value::as_bool) != Some(true), || {
                "testdummy active".into()
            })?;
            match entry.pointer("/bip9/status").and_then(Value::as_str) {
                Some("failed") => Ok(TestdummyForm::Failed),
                Some("never_active") => Ok(TestdummyForm::NeverActive),
                Some(s) => Err(format!("testdummy status \"{s}\"")),
                None => Err("testdummy missing bip9.status".into()),
            }
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut engine = sha256::HashEngine::default();
    engine.input(bytes);
    hex(sha256::Hash::from_engine(engine).to_byte_array())
}

pub fn rpc_hash_hex(internal: &[u8; 32]) -> String {
    let mut rev = *internal;
    rev.reverse();
    hex(rev)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::core::{S3_TESTDUMMY_VBPARAMS, TESTDUMMY_NEVER_ACTIVE, TESTDUMMY_NO_TIMEOUT};

    #[allow(clippy::print_stdout)]
    fn load_cut_or_skip(cut: &str) -> Option<EvoImage> {
        match load_cut(cut) {
            Ok(img) => Some(img),
            Err(LoadError::MissingDefault(path)) => {
                println!("evo-v24 images not present at {}: skipped", path.display());
                None
            }
            Err(LoadError::Invalid(msg)) => panic!("load_cut({cut}) failed: {msg}"),
        }
    }

    fn copy_cut_fixture(cut: &str, dst: &Path) -> Option<(PathBuf, PinRow)> {
        let (src, from_env) = resolve_dir();
        let manifest_src = src.join(cut).join("manifest.json");
        if !manifest_src.exists() {
            if from_env {
                panic!("EVO_V24_DIR set, missing {}", manifest_src.display());
            }
            #[allow(clippy::print_stdout)]
            {
                println!("evo-v24 images not present at {}: skipped", manifest_src.display());
            }
            return None;
        }
        let row = pin_row(cut).expect("known cut");
        let manifest_bytes = std::fs::read(&manifest_src).expect("read manifest");
        let manifest: EvoManifest = serde_json::from_slice(&manifest_bytes).expect("parse");
        let cut_dst = dst.join(cut);
        let rec_dst = dst.join(&manifest.recording);
        std::fs::create_dir_all(&cut_dst).expect("mkdir cut");
        std::fs::create_dir_all(&rec_dst).expect("mkdir rec");
        for name in ["manifest.json", &manifest.keys.file] {
            let bytes = std::fs::read(src.join(cut).join(name)).expect("read cut file");
            std::fs::write(cut_dst.join(name), bytes).expect("write cut file");
        }
        for name in ["recording.json", "blocks.dat.zst"] {
            let bytes = std::fs::read(src.join(&manifest.recording).join(name)).expect("read rec");
            std::fs::write(rec_dst.join(name), bytes).expect("write rec file");
        }
        Some((dst.to_path_buf(), row))
    }

    /// The manifest's own `dev` flag: a synthetic pin row built with it exercises only the
    /// check under test, whatever the stored images' dev flag is (DEC-2098).
    fn manifest_dev(val: &Value) -> bool {
        val["dev"].as_bool().expect("manifest dev")
    }

    fn write_manifest_with_pin(path: &Path, val: &Value, expected_dev: bool) -> PinRow {
        let modified = serde_json::to_vec_pretty(val).expect("serialize");
        std::fs::write(path, &modified).expect("write");
        let hash = sha256_hex(&modified);
        PinRow {
            cut: "S3",
            manifest_sha256: Box::leak(hash.into_boxed_str()),
            expected_dev,
        }
    }

    fn verify_operator_keys(image: &EvoImage) -> Result<(), String> {
        use dash_consensus::primitives::decode_block;
        use dash_primitives::SpecialPayload;

        if image.keys.mns.is_empty() {
            return Err("no MNs in keys.json".into());
        }
        for mn in &image.keys.mns {
            let derived = dash_testkit::keys::derive_basic_bls_key(&image.keys.seed, mn.index);
            let sk_bytes: BlsSkBytes = mn.operator_sk.clone().into();
            let pk_bytes: BlsPkBytes = mn.operator_pk.into();
            if sk_bytes != derived.sk {
                return Err(format!("MN {} operator_sk != derive_basic_bls_key", mn.index));
            }
            if pk_bytes != derived.pk {
                return Err(format!("MN {} operator_pk != derive_basic_bls_key", mn.index));
            }
            let block_rec =
                image.blocks.iter().find(|b| b.height == mn.registered_height).ok_or_else(
                    || {
                        format!(
                            "MN {} registered_height {} not in blocks",
                            mn.index, mn.registered_height
                        )
                    },
                )?;
            let mut cursor = block_rec.bytes.as_slice();
            let block = decode_block(&mut cursor)
                .map_err(|e| format!("decode block {}: {e}", mn.registered_height))?
                .into_value();
            let mut found = false;
            for tx in block.txs() {
                if rpc_hash_hex(tx.txid().as_bytes()) != mn.protx {
                    continue;
                }
                let payload = tx
                    .payload()
                    .ok_or_else(|| format!("MN {} protx has no payload", mn.index))?
                    .map_err(|e| format!("MN {} protx payload decode: {e}", mn.index))?;
                let SpecialPayload::ProviderRegister(reg) = payload.payload() else {
                    return Err(format!("MN {} protx is not ProviderRegister", mn.index));
                };
                let onchain_pk = BlsPublicKey::<BlsScIetf>::try_from(BlsPkBytes::from(
                    *reg.pub_key_operator().as_bytes().as_bytes(),
                ))
                .map_err(|e| format!("MN {} invalid on-chain operator pk: {e}", mn.index))?;
                if onchain_pk != mn.operator_pk {
                    return Err(format!("MN {} operator_pk != ProRegTx on-chain pk", mn.index));
                }
                found = true;
                break;
            }
            if !found {
                return Err(format!(
                    "MN {} ProRegTx {} not found in block {}",
                    mn.index, mn.protx, mn.registered_height
                ));
            }
        }
        Ok(())
    }

    #[cfg(feature = "sut")]
    fn expected_cbtx_version(height: u32, era: &EraTable) -> u16 {
        // Core: src/evo/cbtx.h:31-38, dashd-mining/src/evo.rs:146-156
        if height >= era.v24_activation() && height >= era.v20() {
            4
        } else if height >= era.v20() {
            3
        } else {
            2
        }
    }

    #[test]
    fn pin_table_refuses_dev_false_when_expected_true() {
        let dir = tempfile::tempdir().expect("tempdir");
        let Some((root, _)) = copy_cut_fixture("S3", dir.path()) else {
            return;
        };
        let path = root.join("S3/manifest.json");
        let mut val: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        val["dev"] = Value::Bool(false);
        let row = write_manifest_with_pin(&path, &val, true);
        let err = load_cut_from(&root, "S3", row, true).expect_err("dev=false must be refused");
        assert!(err.to_string().contains("dev flag mismatch"), "{err}");
    }

    #[test]
    fn pin_table_refuses_dev_true_when_expected_false() {
        let dir = tempfile::tempdir().expect("tempdir");
        let Some((root, _)) = copy_cut_fixture("S3", dir.path()) else {
            return;
        };
        let path = root.join("S3/manifest.json");
        let mut val: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        val["dev"] = Value::Bool(true);
        let row = write_manifest_with_pin(&path, &val, false);
        let err = load_cut_from(&root, "S3", row, true).expect_err("dev=true must be refused");
        assert!(err.to_string().contains("dev flag mismatch"), "{err}");
    }

    #[test]
    fn pin_table_refuses_one_byte_manifest_change() {
        let dir = tempfile::tempdir().expect("tempdir");
        let Some((root, row)) = copy_cut_fixture("S3", dir.path()) else {
            return;
        };
        let path = root.join("S3/manifest.json");
        let mut bytes = std::fs::read(&path).expect("read");
        bytes.push(b' ');
        std::fs::write(&path, &bytes).expect("write");
        let err = load_cut_from(&root, "S3", row, true).expect_err("1-byte change must fail");
        assert!(err.to_string().contains("manifest sha256 mismatch"), "{err}");
    }

    #[test]
    fn loader_refuses_wrong_keys_sha_truncated_blocks_and_prune_arg() {
        // Missing dir checks: default -> MissingDefault naming path; env -> Invalid error.
        let empty = tempfile::tempdir().expect("tempdir");
        let row = pin_row("S3").expect("S3 pin");
        let missing_default =
            load_cut_from(empty.path(), "S3", row, false).expect_err("missing default");
        assert!(
            matches!(missing_default, LoadError::MissingDefault(ref p) if p.ends_with("S3/manifest.json")),
            "{missing_default}"
        );
        let missing_env = load_cut_from(empty.path(), "S3", row, true).expect_err("missing env");
        assert!(matches!(missing_env, LoadError::Invalid(_)), "{missing_env}");

        // (a) wrong keys.sha256
        let dir_keys = tempfile::tempdir().expect("tempdir");
        let Some((root, row)) = copy_cut_fixture("S3", dir_keys.path()) else {
            return;
        };
        let keys_path = root.join("S3/keys.json");
        let mut keys_bytes = std::fs::read(&keys_path).expect("read keys");
        keys_bytes.push(b'\n');
        std::fs::write(&keys_path, &keys_bytes).expect("write keys");
        let err = load_cut_from(&root, "S3", row, true).expect_err("wrong keys.sha256");
        assert!(err.to_string().contains("keys.sha256 mismatch"), "{err}");

        // (b) truncated blocks.dat.zst
        let dir_blk = tempfile::tempdir().expect("tempdir");
        let (root, row) = copy_cut_fixture("S3", dir_blk.path()).expect("copy");
        let truncated_zst = zstd::encode_all(&b""[..], 1).expect("zstd encode");
        std::fs::write(root.join("rec-1/blocks.dat.zst"), truncated_zst).expect("write");
        let err = load_cut_from(&root, "S3", row, true).expect_err("truncated blocks");
        assert!(err.to_string().contains("truncated"), "{err}");

        // (c) session_args holding -prune=1
        let dir_arg = tempfile::tempdir().expect("tempdir");
        let (root, _) = copy_cut_fixture("S3", dir_arg.path()).expect("copy");
        let mpath = root.join("S3/manifest.json");
        let mut val: Value =
            serde_json::from_str(&std::fs::read_to_string(&mpath).expect("read")).expect("json");
        val["session_args"]
            .as_array_mut()
            .expect("session_args")
            .push(Value::String("-prune=1".to_owned()));
        let synth = write_manifest_with_pin(&mpath, &val, manifest_dev(&val));
        let err = load_cut_from(&root, "S3", synth, true).expect_err("-prune=1 must fail");
        assert!(err.to_string().contains("-prune=1"), "{err}");

        // (d) wrong blocks.prefix_sha256
        let dir_pfx = tempfile::tempdir().expect("tempdir");
        let (root, _) = copy_cut_fixture("S3", dir_pfx.path()).expect("copy");
        let mpath = root.join("S3/manifest.json");
        let mut val: Value =
            serde_json::from_str(&std::fs::read_to_string(&mpath).expect("read")).expect("json");
        val["blocks"]["prefix_sha256"] = Value::String("0".repeat(64));
        let synth = write_manifest_with_pin(&mpath, &val, manifest_dev(&val));
        let err = load_cut_from(&root, "S3", synth, true).expect_err("wrong prefix_sha256");
        assert!(err.to_string().contains("prefix_sha256 mismatch"), "{err}");

        // (e) non-basic operator_scheme in keys.json
        let dir_sch = tempfile::tempdir().expect("tempdir");
        let (root, _) = copy_cut_fixture("S3", dir_sch.path()).expect("copy");
        let kpath = root.join("S3/keys.json");
        let mut kval: Value =
            serde_json::from_str(&std::fs::read_to_string(&kpath).expect("read")).expect("json");
        kval["mns"][0]["operator_scheme"] = Value::String("legacy".to_owned());
        let kbytes = serde_json::to_vec_pretty(&kval).expect("ser keys");
        std::fs::write(&kpath, &kbytes).expect("write keys");
        let mpath = root.join("S3/manifest.json");
        let mut mval: Value =
            serde_json::from_str(&std::fs::read_to_string(&mpath).expect("read")).expect("json");
        mval["keys"]["sha256"] = Value::String(sha256_hex(&kbytes));
        let synth = write_manifest_with_pin(&mpath, &mval, manifest_dev(&mval));
        let err = load_cut_from(&root, "S3", synth, true).expect_err("legacy scheme must fail");
        assert!(err.to_string().contains("operator_scheme"), "{err}");

        // (f) mismatched seed between keys.json and manifest.keys.seed
        let dir_seed = tempfile::tempdir().expect("tempdir");
        let (root, _) = copy_cut_fixture("S3", dir_seed.path()).expect("copy");
        let mpath = root.join("S3/manifest.json");
        let mut mval: Value =
            serde_json::from_str(&std::fs::read_to_string(&mpath).expect("read")).expect("json");
        mval["keys"]["seed"] = Value::String("0".repeat(64));
        let synth = write_manifest_with_pin(&mpath, &mval, manifest_dev(&mval));
        let err = load_cut_from(&root, "S3", synth, true).expect_err("seed mismatch must fail");
        assert!(err.to_string().contains("seed mismatch"), "{err}");
    }

    /// R7 (5q r1-3): a `keys.json` quorum sk whose `sk·G` is not its quorum's key fails the
    /// cut's load; it is not left out silently.
    #[test]
    fn a_refused_quorum_sk_fails_the_cut_load() {
        let dir = tempfile::tempdir().expect("tempdir");
        let Some((root, _)) = copy_cut_fixture("S3", dir.path()) else {
            return;
        };
        let kpath = root.join("S3/keys.json");
        let mut kval: Value =
            serde_json::from_str(&std::fs::read_to_string(&kpath).expect("read")).expect("json");
        let quorums = kval["quorums"].as_array_mut().expect("quorums");
        let with_sk: Vec<usize> =
            (0..quorums.len()).filter(|&i| quorums[i]["sk"].is_string()).collect();
        let (a, b) = (with_sk[0], *with_sk.last().expect("two sks"));
        assert_ne!(a, b);
        let sk_a = quorums[a]["sk"].take();
        quorums[a]["sk"] = std::mem::replace(&mut quorums[b]["sk"], sk_a);
        let kbytes = serde_json::to_vec_pretty(&kval).expect("ser keys");
        std::fs::write(&kpath, &kbytes).expect("write keys");
        let mpath = root.join("S3/manifest.json");
        let mut mval: Value =
            serde_json::from_str(&std::fs::read_to_string(&mpath).expect("read")).expect("json");
        mval["keys"]["sha256"] = Value::String(sha256_hex(&kbytes));
        let synth = write_manifest_with_pin(&mpath, &mval, manifest_dev(&mval));
        let err = load_cut_from(&root, "S3", synth, true).expect_err("a swapped sk must fail");
        assert!(err.to_string().contains("quorum sk refused"), "{err}");
        assert!(err.to_string().contains("(2 refused)"), "{err}");
    }

    /// V24's height: on S3 and S3is the manifest's and the one the image's blocks give agree
    /// (1250); on S5 the manifest has none and the blocks give 1250; on S5a the period is not
    /// complete, so the earliest its era allows (1250). The evo model's eras follow it: CbTx
    /// version 4 and V24's unlock limit from 1250, not at 1249.
    #[test]
    fn v24s_height_is_the_manifests_where_it_has_one_and_derived_where_not() {
        for (cut, manifest, chain) in [
            ("S3", Some(1250), Some(1250)),
            ("S3is", Some(1250), Some(1250)),
            ("S5", None, Some(1250)),
            ("S5a", None, None),
        ] {
            let Some(img) = load_cut_or_skip(cut) else {
                return;
            };
            assert_eq!(img.manifest.era.v24_activation, manifest, "{cut}");
            assert_eq!(img.chain_v24_activation().expect("blocks read"), chain, "{cut}");
            assert_eq!(img.v24_height().expect("a height"), 1250, "{cut}");
            let mirror = img.mirror().expect("the evo model");
            let (before, at) = (mirror.eras(1249), mirror.eras(1250));
            assert!(!before.v24 && at.v24, "{cut}");
            assert_eq!((before.cbtx_version(), at.cbtx_version()), (3, 4), "{cut}");
        }
    }

    #[test]
    fn all_five_manifests_load_era_and_tip_margin_check() {
        assert_eq!(TIP_MARGIN, 111);
        for cut in ["S5a", "S5", "S4", "S3", "S3is"] {
            let Some(img) = load_cut_or_skip(cut) else {
                return;
            };
            assert_eq!(img.manifest.format, FORMAT_V1);
            assert_eq!(img.manifest.cut, cut);
            assert_eq!(img.manifest.era.dip3_enforcement, 500);
            assert_eq!(img.manifest.era.v20, 432);
            assert_eq!(img.manifest.era.mn_rr, 432);
            assert_eq!(img.manifest.era.testdummy_start, TESTDUMMY_NEVER_ACTIVE);
            assert_eq!(img.manifest.era.testdummy_timeout, TESTDUMMY_NO_TIMEOUT);
            assert_eq!(img.manifest.expect.deployments.testdummy, "never_active");
            match cut {
                "S3" | "S3is" | "S4" => {
                    let era = img.require_s3_era().expect("non-null v24 and valid margin");
                    assert_eq!(era.v24_activation(), 1250);
                    assert_eq!(era.floor(), 1250);
                    assert!(img.manifest.tip.height >= era.floor() + 111);
                    assert!(check_tip_margin(era.floor() + 110, &era).is_err());
                    assert!(check_tip_margin(era.floor() + 111, &era).is_ok());
                }
                "S5" | "S5a" => {
                    assert!(img.manifest.era.v24_activation.is_none());
                    assert!(img.era.is_none(), "{cut} parser accepts null v24");
                    let err = img.require_s3_era().expect_err("S3 path refuses null v24");
                    assert!(err.contains("null v24_activation"), "{err}");
                    let (own, other) = if cut == "S5" {
                        (Schedule::S5, Schedule::S5a)
                    } else {
                        (Schedule::S5a, Schedule::S5)
                    };
                    let era = img.require_era(own).expect("an edge era");
                    assert_eq!(era.v24_activation(), 1250, "{cut}");
                    assert_eq!(era.floor_on(own), 500, "{cut}");
                    assert!(img.manifest.tip.height < era.v24_activation(), "{cut}");
                    let err = img.require_era(other).expect_err("the other edge's state");
                    assert!(err.contains("needs"), "{cut}: {err}");
                }
                _ => unreachable!(),
            }
        }
        // Copy with tip below floor + 111 (floor raised to 1286 -> 1286 + 111 = 1397 > 1396) refused.
        let dir = tempfile::tempdir().expect("tempdir");
        let Some((root, _)) = copy_cut_fixture("S3", dir.path()) else {
            return;
        };
        let mpath = root.join("S3/manifest.json");
        let mut val: Value =
            serde_json::from_str(&std::fs::read_to_string(&mpath).expect("read")).expect("json");
        val["era"]["v24_activation"] = Value::from(1286u32);
        let synth = write_manifest_with_pin(&mpath, &val, manifest_dev(&val));
        let err = load_cut_from(&root, "S3", synth, true).expect_err("below margin must fail");
        assert!(err.to_string().contains("below margin"), "{err}");
    }

    #[test]
    fn imported_operator_keys_match_derivation_and_proregtx() {
        let Some(img) = load_cut_or_skip("S3") else {
            return;
        };
        assert_eq!(img.keys.mns.len(), 13);
        verify_operator_keys(&img).expect("all 13 operator keys match derivation and ProRegTx");
    }

    #[cfg(feature = "sut")]
    #[test]
    fn s3_and_s3is_open_both_sides_equal_post_and_image_state() {
        open_both_sides_equal_post_and_image_state(&[Schedule::S3, Schedule::S3is, Schedule::S4]);
    }

    #[cfg(feature = "sut")]
    #[test]
    fn s5_and_s5a_open_both_sides_equal_post_and_image_state() {
        open_both_sides_equal_post_and_image_state(&[Schedule::S5, Schedule::S5a]);
    }

    #[cfg(feature = "sut")]
    fn open_both_sides_equal_post_and_image_state(schedules: &[Schedule]) {
        use crate::chain::core::CoreSut;
        use crate::chain::diff::{Judgement, judge};
        use crate::chain::node::NodeSide;
        use dash_oracle_sys::Pin;

        for &schedule in schedules {
            let Some(evo) = load_cut_or_skip(schedule.name()) else {
                return;
            };
            let dir = tempfile::tempdir().expect("tempdir");
            let (mut node, node_world) =
                NodeSide::start(Pin::V24_0, schedule, dir.path()).expect("NodeSide::start");
            let (mut core, core_world) = CoreSut::start(Pin::V24_0, schedule).expect("CoreSut");
            assert_eq!(node_world.tip, evo.manifest.tip.height as usize);
            assert_eq!(core_world.tip, evo.manifest.tip.height as usize);
            assert_eq!(node.evo_keys().expect("node keys").mns.len(), 13);
            assert_eq!(core.evo_keys().expect("core keys").mns.len(), 13);
            let clock = evo.input_clock();
            let node_step = node.restore(clock).expect("node restore");
            let core_step = core.restore(clock).expect("core restore");
            let node_td = check_image_state(&node_step.step.post, &evo).expect("node state");
            let core_td = check_image_state(&core_step.step.post, &evo).expect("core state");
            assert_eq!(node_td, core_td, "both sides agree on testdummy form");
            assert!(
                matches!(judge(&core_step.step, &node_step, &[]), Judgement::Same(_)),
                "{} post planes diverged at T",
                schedule.name()
            );
            drop(core);
            drop(node);
        }
    }

    #[cfg(feature = "sut")]
    #[test]
    fn s3_testdummy_never_active_at_every_open_and_restore() {
        use crate::chain::core::CoreSut;
        use crate::chain::diff::{Judgement, judge};
        use crate::chain::node::NodeSide;
        use dash_oracle_sys::Pin;

        let Some(evo) = load_cut_or_skip("S3") else {
            return;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut node, _) = NodeSide::start(Pin::V24_0, Schedule::S3, dir.path()).expect("node");
        let (mut core, _) = CoreSut::start(Pin::V24_0, Schedule::S3).expect("core");
        let base_clock = evo.input_clock();
        for offset in [0, 60] {
            let n = node.restore(base_clock + offset).expect("node restore");
            let c = core.restore(base_clock + offset).expect("core restore");
            let n_form = check_deployments(
                n.step.post.deployments.as_ref().expect("node deployments"),
                &evo.manifest.expect.deployments,
            )
            .expect("node testdummy never_active");
            let c_form = check_deployments(
                c.step.post.deployments.as_ref().expect("core deployments"),
                &evo.manifest.expect.deployments,
            )
            .expect("core testdummy never_active");
            assert_eq!(n_form, TestdummyForm::Absent);
            assert_eq!(c_form, TestdummyForm::Absent);
            assert!(matches!(judge(&c.step, &n, &[]), Judgement::Same(_)));
        }
    }

    #[cfg(feature = "sut")]
    #[test]
    fn s3_session_args_match_manifest_across_open_restore_and_restart() {
        use crate::chain::core::CoreSut;
        use crate::chain::diff::{Judgement, judge};
        use crate::chain::node::NodeSide;
        use dash_oracle_sys::{ChainOp, Pin, RestartKind};

        let Some(evo) = load_cut_or_skip("S3") else {
            return;
        };
        let mut bad_prune = session_args_for(Schedule::S3, &evo.manifest);
        bad_prune.push("-prune=1".to_owned());
        let bad_prune_refs: Vec<&str> = bad_prune.iter().map(String::as_str).collect();
        assert!(
            CoreSut::start_with_args(Pin::V24_0, Schedule::S3, &bad_prune_refs).is_err(),
            "-prune=1 on Core side must fire assert"
        );
        let dropped_checklevel: Vec<String> = session_args_for(Schedule::S3, &evo.manifest)
            .into_iter()
            .filter(|a| !a.starts_with("-checklevel"))
            .collect();
        let drop_refs: Vec<&str> = dropped_checklevel.iter().map(String::as_str).collect();
        assert!(
            CoreSut::start_with_args(Pin::V24_0, Schedule::S3, &drop_refs).is_err(),
            "dropping -checklevel=4 must fire assert"
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let (mut node, _) = NodeSide::start(Pin::V24_0, Schedule::S3, dir.path()).expect("node");
        let (mut core, _) = CoreSut::start(Pin::V24_0, Schedule::S3).expect("core");
        assert_eq!(node.s3_args_checks(), 1);
        assert_eq!(core.s3_args_checks(), 1);

        let clock = evo.input_clock();
        let n_res = node.restore(clock).expect("node restore");
        let c_res = core.restore(clock).expect("core restore");
        assert_eq!(node.s3_args_checks(), 2);
        assert_eq!(core.s3_args_checks(), 2);
        assert!(matches!(judge(&c_res.step, &n_res, &[]), Judgement::Same(_)));

        let op = ChainOp::Restart(RestartKind::Clean);
        let n_rst = node.step(&op).expect("node restart");
        let c_rst = core.step(&op).expect("core restart");
        assert_eq!(node.s3_args_checks(), 3);
        assert_eq!(core.s3_args_checks(), 3);
        assert!(matches!(judge(&c_rst.step, &n_rst, &[]), Judgement::Same(_)));
        check_image_state(&n_rst.step.post, &evo).expect("node state after RESTART");
        check_image_state(&c_rst.step.post, &evo).expect("core state after RESTART");
    }

    #[cfg(feature = "sut")]
    #[test]
    fn rust_template_at_s3_tip_matches_post_and_era() {
        use crate::chain::build::{OP_1, REGTEST_BITS, VERSION_BITS_TOP};
        use crate::chain::node::NodeSide;
        use dash_oracle_sys::Pin;
        use dash_primitives::SpecialPayload;
        use dash_types::Numeric as _;

        let Some(evo) = load_cut_or_skip("S3") else {
            return;
        };
        let era = evo.require_s3_era().expect("era");
        let dir = tempfile::tempdir().expect("tempdir");
        let (mut node, _) = NodeSide::start(Pin::V24_0, Schedule::S3, dir.path()).expect("node");
        let restored = node.restore(evo.input_clock()).expect("restore");
        let post_tip = restored.step.post.tip.expect("post.tip");

        let tmpl = node.create_template(&[OP_1]).expect("create_template");
        // Height: T + 1 from post.tip.height + 1.
        assert_eq!(tmpl.height, evo.manifest.tip.height + 1);
        assert_eq!(i32::try_from(tmpl.height).expect("i32"), post_tip.0 + 1);
        // Prev: post.tip hash.
        assert_eq!(tmpl.prev.as_bytes(), &post_tip.1.0);
        // Version: VERSION_BITS_TOP (0x2000_0000); v24 active, testdummy never_active, evo_shares
        // defined -> no BIP9 bit signalled (Core ComputeBlockVersion).
        assert_eq!(tmpl.block.header().version(), VERSION_BITS_TOP);
        // Bits: REGTEST_BITS (0x207fffff) from regtest fPowNoRetargeting (Core GetNextWorkRequired).
        assert_eq!(tmpl.block.header().bits(), REGTEST_BITS);
        // CbTx version: CCbTx::Version::MERKLE_ROOT_ASSETUNLOCKS (4) from V24 active at T+1
        // (Core src/evo/cbtx.h:35, dashd-mining/src/evo.rs:146-156).
        let cb_payload = tmpl.block.txs()[0]
            .payload()
            .expect("coinbase has CbTx payload")
            .expect("valid CbTx payload");
        let SpecialPayload::CoinbaseCommitment(cbtx) = cb_payload.payload() else {
            panic!("coinbase payload is not CoinbaseCommitment");
        };
        assert_eq!(cbtx.version().to_base(), expected_cbtx_version(tmpl.height, &era));
        assert_eq!(cbtx.version().to_base(), 4);
    }

    #[cfg(feature = "sut")]
    #[test]
    fn s3_real_cl_sig_switch_rejects_dummy_sig_and_s0_accepts() {
        use crate::chain::core::T_RECENT;
        use crate::chain::node::NodeSide;
        use dash_oracle_sys::{ChainOp, Pin};

        let Some(evo) = load_cut_or_skip("S3") else {
            return;
        };
        let s3_dir = tempfile::tempdir().expect("tempdir");
        let (mut s3, _) = NodeSide::start(Pin::V24_0, Schedule::S3, s3_dir.path()).expect("S3");
        let s3_tip = s3.restore(evo.input_clock()).expect("S3 restore").step.post.tip.expect("tip");
        let s3_res = s3
            .step(&ChainOp::ClRecord {
                height: s3_tip.0,
                hash: s3_tip.1.0,
                sig: [0u8; 96],
            })
            .expect("served");
        assert_eq!(
            s3_res.step.reply.outcome,
            Ok(Value::String("invalid-sig".to_owned())),
            "S3 real-sig mode must reject dummy ChainLock signature"
        );

        let s0_dir = tempfile::tempdir().expect("tempdir");
        let (mut s0, _) = NodeSide::start(Pin::V24_0, Schedule::S0, s0_dir.path()).expect("S0");
        let s0_tip = s0.restore(T_RECENT).expect("S0 restore").step.post.tip.expect("tip");
        let s0_res = s0
            .step(&ChainOp::ClRecord {
                height: s0_tip.0,
                hash: s0_tip.1.0,
                sig: [0u8; 96],
            })
            .expect("served");
        assert_eq!(
            s0_res.step.reply.outcome,
            Ok(Value::String("accepted".to_owned())),
            "S0 must keep accepting dummy ChainLock signature"
        );
    }

    #[test]
    fn dash_to_duffs_rounds_float_below_exact_duff() {
        for (dash, want) in
            [(0.29_f64, 29_000_000_u64), (1.15, 115_000_000), (19.99, 1_999_000_000)]
        {
            assert!((dash * 1e8) < (want as f64), "{dash} float form is below exact duffs");
            assert_eq!(dash_to_duffs(dash).expect("rounded"), want);
        }
        assert_eq!(dash_to_duffs(864.04824374).expect("864.04824374"), 86_404_824_374);
        assert_eq!(dash_to_duffs(1000.0).expect("1000"), 100_000_000_000);
        assert!(dash_to_duffs(-0.01).is_err());
        assert!(dash_to_duffs(f64::NAN).is_err());
        assert!(dash_to_duffs(f64::INFINITY).is_err());

        // PoolUtxo::value parses DASH via rounded dash_to_duffs; CreditEntry::amount is integer
        // duffs (u64) and must refuse non-integers without scaling.
        let pool: PoolUtxo =
            serde_json::from_str(r#"{"txid":"aa","vout":0,"value":0.29,"wif":"w","address":"y","role":"small","height":420}"#).expect("pool");
        assert_eq!(pool.value, 29_000_000);
        let credit_ok: CreditEntry = serde_json::from_str(
            r#"{"txid":"bb","role":"lock","height":605,"amount":1000000000,"outputs":[]}"#,
        )
        .expect("credit");
        assert_eq!(credit_ok.amount, 1_000_000_000);
        assert!(
            serde_json::from_str::<CreditEntry>(
                r#"{"txid":"bb","role":"lock","height":605,"amount":10.5,"outputs":[]}"#,
            )
            .is_err(),
            "non-integer credit.amount must be refused"
        );
    }

    #[test]
    fn s3_session_args_n2_regtest_once_and_widened_subset() {
        let base = ["-regtest", S3_TESTDUMMY_VBPARAMS, "-sporkaddr=yAddr", "-checklevel=4"];
        assert_s3_session_args(&base, &base).expect("base passes");

        let dup_reg =
            ["-regtest", "-regtest", S3_TESTDUMMY_VBPARAMS, "-sporkaddr=yAddr", "-checklevel=4"];
        assert!(assert_s3_session_args(&dup_reg, &dup_reg).is_err(), "duplicate -regtest");

        let no_cl = ["-regtest", S3_TESTDUMMY_VBPARAMS, "-sporkaddr=yAddr"];
        assert!(assert_s3_session_args(&no_cl, &base).is_err(), "dropped -checklevel=4");

        let with_bv = [
            "-regtest",
            S3_TESTDUMMY_VBPARAMS,
            "-sporkaddr=yAddr",
            "-checklevel=4",
            "-blockversion=536870912",
        ];
        assert!(assert_s3_session_args(&with_bv, &base).is_err(), "extra -blockversion");

        if let Some(evo) = load_cut_or_skip("S3") {
            let assembled = session_args_for(Schedule::S3, &evo.manifest);
            assert!(assembled.iter().any(|a| a == "-checklevel=4"), "extra manifest arg kept");
        }
    }

    #[cfg(feature = "sut")]
    #[allow(clippy::print_stdout)]
    fn bench_exec_rate_r(schedule: Schedule) {
        use std::time::{Duration, Instant};

        use crate::chain::core::CoreSut;
        use crate::chain::diff::{Diff, Judgement};
        use crate::chain::run::ChainPlant;
        use dash_oracle_sys::Pin;

        const N: usize = 20;
        let Some(evo) = load_cut_or_skip(schedule.name()) else {
            return;
        };
        let mut diff = Diff::start(Pin::V24_0, schedule, ChainPlant::None).expect("Diff::start");
        let (mut core, _) = CoreSut::start(Pin::V24_0, schedule).expect("CoreSut::start");
        let clock = evo.input_clock();
        let mut core_total = Duration::ZERO;
        let mut node_total = Duration::ZERO;
        let wall = Instant::now();
        for _ in 0..N {
            let t0 = Instant::now();
            let c = core.restore(clock).expect("core restore");
            core_total += t0.elapsed();
            let t1 = Instant::now();
            let n = diff.begin(clock).expect("node restore");
            node_total += t1.elapsed();
            assert!(matches!(diff.judge(&c.step, &n), Judgement::Same(_)));
        }
        let elapsed = wall.elapsed().as_secs_f64();
        let r = (N as f64) / elapsed;
        println!(
            "{} (N={N}): r = {r:.2} inputs/s | core_restore = {:.2} ms | node_restore = {:.2} ms",
            schedule.name(),
            core_total.as_secs_f64() * 1000.0 / (N as f64),
            node_total.as_secs_f64() * 1000.0 / (N as f64),
        );
    }

    #[cfg(feature = "sut")]
    #[test]
    #[ignore]
    fn exec_rate_r_s3() {
        bench_exec_rate_r(Schedule::S3);
    }

    #[cfg(feature = "sut")]
    #[test]
    #[ignore]
    fn exec_rate_r_s3is() {
        bench_exec_rate_r(Schedule::S3is);
    }
}
