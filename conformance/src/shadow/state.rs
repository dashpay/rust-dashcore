use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, ensure};
use dash_statedigest::compare::{Projector, ProjectorSnapshot, SnapshotSlot};
use dashcore::hashes::{HashEngine as _, sha256};
use serde::de::{Deserializer, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tempfile::NamedTempFile;

use super::alarm::{Alarm, AlarmKey, Class};
use super::journal::{self, CHAIN, Marks, SETTLED};
use super::settle::{ChainLock, Settle};
use super::side::{ProjectorMeta, SideState};
use super::tail::Tail;

pub const VERSION: u32 = 2;
const STATE: &str = "state.json";
const STATE_V1: &str = "state.v1.json";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub h: i64,
    pub hash: String,
}

/// A settled height's block and the sha256 of its semantic fingerprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settled {
    pub hash: String,
    pub fp: [u8; 32],
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Evidence {
    pub h: i64,
    pub connected: [bool; 2],
    pub invalid: [bool; 2],
    pub tip_reject: [bool; 2],
    pub rejected: [bool; 2],
    pub proposal: [bool; 2],
    pub rewound: bool,
}

impl Evidence {
    pub(super) fn contradicts(&self) -> bool {
        (self.connected[0] && self.invalid[1]) || (self.connected[1] && self.invalid[0])
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub checkpoint: Option<Checkpoint>,
    pub lag_r: i64,
    pub lag_l: i64,
    pub clock_start: u64,
    pub crit: usize,
    pub warn: usize,
    pub last: Option<AlarmKey>,
}

/// `state.json`. The settled map and both projected chains live in the journals it commits.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct State {
    pub version: u32,
    pub sides: [SideState; 2],
    pub checkpoint: Option<Checkpoint>,
    #[serde(skip)]
    pub settled: BTreeMap<i64, Settled>,
    pub journals: Marks,
    pub evidence: BTreeMap<String, Evidence>,
    pub emitted: BTreeSet<AlarmKey>,
    pub alarms: Vec<Alarm>,
    pub events: Vec<Value>,
    pub settle: Option<Settle>,
    pub clock_start: u64,
    pub last_cl: Option<ChainLock>,
    pub cl_advanced_at: u64,
    pub cl_headers: i64,
    pub lag_since: Option<u64>,
    pub retry_after: u64,
    pub rpc_failures: u32,
    /// rdashd's warnings held the ChainLock tripwire at the last poll that read them.
    #[serde(default)]
    pub d3_active: bool,
    /// rdashd's RPC failed at the last poll that asked it.
    #[serde(default)]
    pub node_rpc_down: bool,
    /// The peer's RPC failed since the last poll that completed against it.
    #[serde(default)]
    pub peer_rpc_down: bool,
    /// CRIT alarms whose `--on-crit` run is not yet known to have happened.
    #[serde(default)]
    pub pending_hooks: Vec<PendingHook>,
    /// When the checkpoint gate last closed, while it stays closed.
    #[serde(default)]
    pub gate_closed_since: Option<u64>,
    /// The closed gate has raised its Stall CRIT.
    #[serde(default)]
    pub gate_stalled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingHook {
    #[serde(flatten)]
    pub alarm: Alarm,
    /// A run of this hook has failed to start, and that failure was raised as a WARN.
    #[serde(default)]
    pub failed: bool,
}

/// A saved state with both projected chains replayed from their journals.
pub struct Loaded {
    pub state: State,
    pub chains: [Vec<SnapshotSlot>; 2],
}

/// Hashes a version 1 fingerprint byte array into its sha256 as the bytes stream in.
struct HashedFingerprint([u8; 32]);

impl<'de> Deserialize<'de> for HashedFingerprint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct SeqVisitor;
        impl<'de> Visitor<'de> for SeqVisitor {
            type Value = HashedFingerprint;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a byte array")
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut engine = sha256::Hash::engine();
                let mut buf = [0u8; 1024];
                let mut n = 0;
                while let Some(b) = seq.next_element::<u8>()? {
                    buf[n] = b;
                    n += 1;
                    if n == buf.len() {
                        engine.input(&buf);
                        n = 0;
                    }
                }
                if n > 0 {
                    engine.input(&buf[..n]);
                }
                Ok(HashedFingerprint(sha256::Hash::from_engine(engine).to_byte_array()))
            }

            fn visit_bytes<E: serde::de::Error>(
                self,
                v: &[u8],
            ) -> std::result::Result<Self::Value, E> {
                Ok(HashedFingerprint(journal::fp(v)))
            }
        }
        deserializer.deserialize_seq(SeqVisitor)
    }
}

/// Version 1's settled entry; hashes the fingerprint while streaming instead of buffering it.
#[derive(Deserialize)]
struct SettledV1 {
    hash: String,
    fingerprint: HashedFingerprint,
}

fn deserialize_settled_v1<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<BTreeMap<i64, Settled>, D::Error> {
    struct MapVisitor;
    impl<'de> Visitor<'de> for MapVisitor {
        type Value = BTreeMap<i64, Settled>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a settled map")
        }

        fn visit_map<A: MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((h, entry)) = map.next_entry::<i64, SettledV1>()? {
                out.insert(
                    h,
                    Settled {
                        hash: entry.hash,
                        fp: entry.fingerprint.0,
                    },
                );
            }
            Ok(out)
        }
    }
    deserializer.deserialize_map(MapVisitor)
}

#[derive(Deserialize)]
struct SideStateV1 {
    tail: Tail,
    projector: ProjectorSnapshot,
    pending: BTreeMap<i64, String>,
    run: Vec<u8>,
    chain: Option<String>,
    #[serde(default)]
    checkpoint_seen: bool,
    #[serde(default)]
    run_connected: bool,
}

impl SideStateV1 {
    fn into_v2(self) -> Result<(SideState, Vec<SnapshotSlot>)> {
        Projector::restore(self.projector.clone()).map_err(|e| anyhow!("{e}"))?;
        let (meta, chain) = ProjectorMeta::split(self.projector);
        let side = SideState {
            tail: self.tail,
            projector: meta,
            pending: self.pending,
            run: self.run,
            chain: self.chain,
            checkpoint_seen: self.checkpoint_seen,
            run_connected: self.run_connected,
        };
        Ok((side, chain))
    }
}

/// Typed version 1 state (no `#[serde(flatten)]`, so serde streams straight from the reader).
#[derive(Deserialize)]
struct StateV1 {
    version: u32,
    sides: [SideStateV1; 2],
    checkpoint: Option<Checkpoint>,
    #[serde(default, deserialize_with = "deserialize_settled_v1")]
    settled: BTreeMap<i64, Settled>,
    evidence: BTreeMap<String, Evidence>,
    emitted: BTreeSet<AlarmKey>,
    alarms: Vec<Alarm>,
    events: Vec<Value>,
    settle: Option<Settle>,
    clock_start: u64,
    last_cl: Option<ChainLock>,
    cl_advanced_at: u64,
    cl_headers: i64,
    lag_since: Option<u64>,
    retry_after: u64,
    rpc_failures: u32,
    #[serde(default)]
    d3_active: bool,
    #[serde(default)]
    node_rpc_down: bool,
    #[serde(default)]
    peer_rpc_down: bool,
    #[serde(default)]
    pending_hooks: Vec<PendingHook>,
    #[serde(default)]
    gate_closed_since: Option<u64>,
    #[serde(default)]
    gate_stalled: bool,
}

#[cfg(test)]
thread_local! {
    /// The migration step at which [`migration_step`] simulates a kill.
    pub(super) static MIGRATION_KILL: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

fn migration_step(_step: u8) -> Result<()> {
    #[cfg(test)]
    if MIGRATION_KILL.get() == _step {
        anyhow::bail!("simulated kill at migration step {_step}");
    }
    Ok(())
}

impl State {
    pub fn fresh(sides: [SideState; 2], now: u64) -> Self {
        Self {
            version: VERSION,
            sides,
            checkpoint: None,
            settled: BTreeMap::new(),
            journals: Marks::default(),
            evidence: BTreeMap::new(),
            emitted: BTreeSet::new(),
            alarms: Vec::new(),
            events: Vec::new(),
            settle: None,
            clock_start: now,
            last_cl: None,
            cl_advanced_at: now,
            cl_headers: 0,
            lag_since: None,
            retry_after: 0,
            rpc_failures: 0,
            d3_active: false,
            node_rpc_down: false,
            peer_rpc_down: false,
            pending_hooks: Vec::new(),
            gate_closed_since: None,
            gate_stalled: false,
        }
    }

    /// `state.json` alone, without its journals.
    pub fn read(path: &Path) -> Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        ensure!(
            probe_version(path)? == Some(u64::from(VERSION)),
            "unsupported shadow state version"
        );
        Self::parse(serde_json::from_slice(&fs::read(path)?)?).map(Some)
    }

    fn parse(value: Value) -> Result<Self> {
        let state: Self = serde_json::from_value(value)?;
        ensure!(state.version == VERSION, "unsupported shadow state version");
        state.check()?;
        Ok(state)
    }

    fn check(&self) -> Result<()> {
        ensure!(
            self.emitted == self.alarms.iter().map(Alarm::key).collect(),
            "alarm journal disagrees with emitted keys"
        );
        Ok(())
    }

    /// The last committed save in `out`, migrating a version 1 state first. Refuses without
    /// writing when the saved input paths differ from `paths`.
    pub fn load(out: &Path, paths: &[PathBuf; 2]) -> Result<Option<Loaded>> {
        let path = out.join(STATE);
        let v1 = out.join(STATE_V1);
        let (src, in_place) = if path.exists() {
            (path.clone(), true)
        } else if v1.exists() {
            // A migration was killed between renaming the version 1 file and its replacement.
            (v1, false)
        } else {
            return Ok(None);
        };
        let ver = probe_version(&src)?;
        if !in_place {
            ensure!(ver == Some(1), "{STATE_V1} is not a version 1 state");
        }
        if ver == Some(1) {
            migrate(out, &src, paths, in_place).context("migrating the version 1 state")?;
        } else if let Some(v) = ver {
            ensure!(v == u64::from(VERSION), "unsupported shadow state version");
        }
        let value: Value = serde_json::from_slice(&fs::read(&path)?)?;
        let mut state = Self::parse(value)?;
        ensure!(
            state.sides[0].tail.path == paths[0] && state.sides[1].tail.path == paths[1],
            "saved input paths differ"
        );
        let recovered = state.journals.chain.iter().any(|m| m.compacted);
        let mut chains = [Vec::new(), Vec::new()];
        for (idx, chain) in chains.iter_mut().enumerate() {
            journal::read_committed(out, CHAIN[idx], &mut state.journals.chain[idx], |line| {
                journal::apply_chain_op(line, chain)
            })?;
        }
        let settled = &mut state.settled;
        journal::read_committed(out, SETTLED, &mut state.journals.settled, |line| {
            journal::apply_settled(line, settled)
        })?;
        if recovered {
            // The committed marks no longer name a staged compaction, so a later one is not
            // mistaken for it.
            state.commit(out)?;
        }
        Ok(Some(Loaded {
            state,
            chains,
        }))
    }

    pub fn status(&self, tips: [Option<i64>; 2]) -> Status {
        let [l, r] = tips;
        let delta = l.zip(r).map_or(0, |(l, r)| l - r);
        Status {
            checkpoint: self.checkpoint.clone(),
            lag_r: delta.max(0),
            lag_l: (-delta).max(0),
            clock_start: self.clock_start,
            crit: self.alarms.iter().filter(|a| matches!(a.class, Class::Crit(_))).count(),
            warn: self.alarms.iter().filter(|a| matches!(a.class, Class::Warn(_))).count(),
            last: self.alarms.last().map(Alarm::key),
        }
    }

    /// Writes `state.json` atomically; the journals it commits must already be durable.
    pub fn commit(&self, out: &Path) -> Result<()> {
        prepare(out)?;
        atomic(out, STATE, &serde_json::to_vec(self)?)
    }

    pub fn materialize(&self, out: &Path) -> Result<()> {
        // State is the durable journal; replaying it repairs an interrupted output write.
        let mut alarms = Vec::new();
        for a in &self.alarms {
            serde_json::to_writer(&mut alarms, a)?;
            alarms.push(b'\n');
        }
        atomic(out, "alarms.jsonl", &alarms)?;
        let mut events = Vec::new();
        for e in &self.events {
            serde_json::to_writer(&mut events, e)?;
            events.push(b'\n');
        }
        atomic(out, "events.jsonl", &events)
    }
}

pub fn prepare(out: &Path) -> Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(out)?;
    fs::set_permissions(out, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Reads only the top-level `"version"` field from `path` without buffering the file.
fn probe_version(path: &Path) -> Result<Option<u64>> {
    enum Key {
        Version,
        Other,
    }
    impl<'de> Deserialize<'de> for Key {
        fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            struct KeyVisitor;
            impl Visitor<'_> for KeyVisitor {
                type Value = Key;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a field name")
                }
                fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Key, E> {
                    Ok(if v == "version" {
                        Key::Version
                    } else {
                        Key::Other
                    })
                }
            }
            d.deserialize_identifier(KeyVisitor)
        }
    }
    struct VersionValue(Option<u64>);
    impl<'de> Deserialize<'de> for VersionValue {
        fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            struct ValueVisitor;
            impl<'de> Visitor<'de> for ValueVisitor {
                type Value = VersionValue;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a version value")
                }
                fn visit_u64<E: serde::de::Error>(
                    self,
                    v: u64,
                ) -> std::result::Result<Self::Value, E> {
                    Ok(VersionValue(Some(v)))
                }
                fn visit_i64<E: serde::de::Error>(
                    self,
                    _v: i64,
                ) -> std::result::Result<Self::Value, E> {
                    Ok(VersionValue(None))
                }
                fn visit_f64<E: serde::de::Error>(
                    self,
                    _v: f64,
                ) -> std::result::Result<Self::Value, E> {
                    Ok(VersionValue(None))
                }
                fn visit_bool<E: serde::de::Error>(
                    self,
                    _v: bool,
                ) -> std::result::Result<Self::Value, E> {
                    Ok(VersionValue(None))
                }
                fn visit_str<E: serde::de::Error>(
                    self,
                    _v: &str,
                ) -> std::result::Result<Self::Value, E> {
                    Ok(VersionValue(None))
                }
                fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                    Ok(VersionValue(None))
                }
                fn visit_seq<A: SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> std::result::Result<Self::Value, A::Error> {
                    while seq.next_element::<IgnoredAny>()?.is_some() {}
                    Ok(VersionValue(None))
                }
                fn visit_map<A: MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> std::result::Result<Self::Value, A::Error> {
                    while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                    Ok(VersionValue(None))
                }
            }
            d.deserialize_any(ValueVisitor)
        }
    }
    struct Probe<'a>(&'a mut Option<Option<u64>>);
    impl<'de> Visitor<'de> for Probe<'_> {
        type Value = ();
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a shadow state object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<(), A::Error> {
            while let Some(key) = map.next_key::<Key>()? {
                match key {
                    Key::Version => {
                        *self.0 = Some(map.next_value::<VersionValue>()?.0);
                        // Stop before scanning the rest of an arbitrarily large version 1 file.
                        return Err(A::Error::custom("version found"));
                    }
                    Key::Other => {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
            }
            Ok(())
        }
    }
    let mut found = None;
    let mut de = serde_json::Deserializer::from_reader(BufReader::new(File::open(path)?));
    match de.deserialize_map(Probe(&mut found)) {
        Ok(()) => Ok(None),
        Err(_) if found.is_some() => Ok(found.flatten()),
        Err(e) => Err(e.into()),
    }
}

/// Writes the journals from a version 1 state, then the version 2 `state.json` that commits
/// them. The version 1 file is kept as `state.v1.json`; until the version 2 file is in place,
/// an open finds the version 1 state under one of the two names and migrates again.
fn migrate(out: &Path, src: &Path, paths: &[PathBuf; 2], in_place: bool) -> Result<()> {
    let v1: StateV1 = serde_json::from_reader(BufReader::new(File::open(src)?))?;
    ensure!(v1.version == 1, "unsupported shadow state version");
    ensure!(
        v1.sides[0].tail.path == paths[0] && v1.sides[1].tail.path == paths[1],
        "saved input paths differ"
    );
    let [s0, s1] = v1.sides;
    let (side0, chain0) = s0.into_v2()?;
    let (side1, chain1) = s1.into_v2()?;
    let mut state = State {
        version: VERSION,
        sides: [side0, side1],
        checkpoint: v1.checkpoint,
        settled: BTreeMap::new(),
        journals: Marks::default(),
        evidence: v1.evidence,
        emitted: v1.emitted,
        alarms: v1.alarms,
        events: v1.events,
        settle: v1.settle,
        clock_start: v1.clock_start,
        last_cl: v1.last_cl,
        cl_advanced_at: v1.cl_advanced_at,
        cl_headers: v1.cl_headers,
        lag_since: v1.lag_since,
        retry_after: v1.retry_after,
        rpc_failures: v1.rpc_failures,
        d3_active: v1.d3_active,
        node_rpc_down: v1.node_rpc_down,
        peer_rpc_down: v1.peer_rpc_down,
        pending_hooks: v1.pending_hooks,
        gate_closed_since: v1.gate_closed_since,
        gate_stalled: v1.gate_stalled,
    };
    state.check()?;
    for (idx, chain) in [chain0, chain1].into_iter().enumerate() {
        state.journals.chain[idx] =
            journal::replace_with(out, CHAIN[idx], |w| journal::write_chain_ops(w, None, chain))?;
        migration_step(1 + idx as u8)?;
    }
    state.journals.settled =
        journal::replace_with(out, SETTLED, |w| journal::write_settled_lines(w, &v1.settled))?;
    migration_step(3)?;
    if in_place {
        fs::rename(out.join(STATE), out.join(STATE_V1))?;
        journal::sync_dir(out)?;
    }
    migration_step(4)?;
    state.commit(out)?;
    migration_step(5)
}

fn atomic(out: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    let mut file = NamedTempFile::new_in(out)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(out.join(name))?;
    File::open(out)?.sync_all()?;
    Ok(())
}
