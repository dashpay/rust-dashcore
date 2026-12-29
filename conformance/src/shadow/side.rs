use std::collections::BTreeMap;

use anyhow::{Result, anyhow, ensure};
use dash_statedigest::compare::{Hole, Projector, ProjectorSnapshot, Rewind, Slot, SnapshotSlot};
use dash_statedigest::{Chain, Kind, Origin, Outcome, Record, parse_line};
use serde::{Deserialize, Serialize};

use super::tail::Tail;

pub struct Side {
    pub tail: Tail,
    pub proj: Projector,
    pub pending: BTreeMap<i64, Outcome>,
    pub run: Vec<u8>,
    pub chain: Option<Chain>,
    pub checkpoint_seen: bool,
    /// This run (since the last `H`) has had a tip connect.
    pub run_connected: bool,
    /// The chain length the chain journal holds as of the last save.
    pub journal_len: usize,
    /// The shortest the chain has been since the last save (at most `journal_len`): slots from
    /// here on are rewritten.
    pub journal_low: usize,
}

/// A projector's state but its chain, which lives in the side's chain journal.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectorMeta {
    pub rewinds: Vec<Rewind>,
    pub holes: Vec<Hole>,
    pub floor: Option<SnapshotSlot>,
    pub run: usize,
    pub run_moved: bool,
}

impl ProjectorMeta {
    pub fn of(proj: &Projector) -> Self {
        let (run, run_moved) = proj.run_state();
        Self {
            rewinds: proj.rewinds_since(0).to_vec(),
            holes: proj.holes_since(0).to_vec(),
            floor: proj.floor().map(SnapshotSlot::from),
            run,
            run_moved,
        }
    }

    pub fn split(s: ProjectorSnapshot) -> (Self, Vec<SnapshotSlot>) {
        let meta = Self {
            rewinds: s.rewinds,
            holes: s.holes,
            floor: s.floor,
            run: s.run,
            run_moved: s.run_moved,
        };
        (meta, s.chain)
    }

    pub fn join(self, chain: Vec<SnapshotSlot>) -> ProjectorSnapshot {
        ProjectorSnapshot {
            version: 1,
            chain,
            rewinds: self.rewinds,
            holes: self.holes,
            floor: self.floor,
            run: self.run,
            run_moved: self.run_moved,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SideState {
    pub tail: Tail,
    pub projector: ProjectorMeta,
    pub pending: BTreeMap<i64, String>,
    pub run: Vec<u8>,
    pub chain: Option<String>,
    #[serde(default)]
    pub checkpoint_seen: bool,
    #[serde(default)]
    pub run_connected: bool,
}

impl Side {
    pub fn new(tail: Tail) -> Self {
        Self {
            tail,
            proj: Projector::new(),
            pending: BTreeMap::new(),
            run: Vec::new(),
            chain: None,
            checkpoint_seen: false,
            run_connected: false,
            journal_len: 0,
            journal_low: 0,
        }
    }

    pub fn slot(&self, h: i64) -> Option<&Slot> {
        let i = self.proj.chain().binary_search_by_key(&h, |s| s.h).ok()?;
        self.proj.chain().get(i)
    }

    pub fn tip(&self) -> Option<i64> {
        self.proj.chain().last().map(|s| s.h)
    }

    pub fn feed(&mut self, at: usize, record: &Record) -> Result<()> {
        if let Record::Header(h) = record {
            ensure!(self.chain.is_none_or(|chain| chain == h.chain), "digest changed chains");
            self.chain = Some(h.chain);
            self.run = h.run.clone();
            self.checkpoint_seen = false;
            self.run_connected = false;
        } else {
            ensure!(self.chain.is_some(), "digest does not begin with H");
        }
        self.proj.feed(at, record)?;
        let len = self.proj.chain().len();
        let tip_connect = matches!(record, Record::Outcome(o) if o.kind() == Kind::Connect && o.id.org == Origin::Tip);
        // A tip connect can rewind and then push, so its slot is new even when the length held.
        self.journal_low = self.journal_low.min(len - usize::from(tip_connect));
        if let Record::Outcome(o) = record {
            if o.kind() == Kind::Connect && o.id.org == Origin::Tip {
                self.run_connected = true;
                drop(self.pending.split_off(&o.id.h));
                self.pending.insert(o.id.h, o.clone());
            } else if o.kind() == Kind::Disconnect
                && matches!(o.id.org, Origin::Tip | Origin::Replay)
            {
                // Only projection changes decide whether a disconnect removed the record.
                if self.slot(o.id.h).is_none_or(|s| s.b != o.id.b) {
                    self.pending.remove(&o.id.h);
                }
            }
        }
        Ok(())
    }

    pub fn observe_checkpoint(&mut self, height: i64) {
        if self.slot(height).is_some() {
            self.checkpoint_seen = true;
        }
    }

    pub fn snapshot(&self) -> Result<SideState> {
        let pending = self
            .pending
            .iter()
            .map(|(h, o)| {
                let mut bytes = Vec::new();
                Record::Outcome(o.clone()).encode(&mut bytes);
                Ok((*h, String::from_utf8(bytes)?))
            })
            .collect::<Result<_>>()?;
        Ok(SideState {
            tail: self.tail.clone(),
            projector: ProjectorMeta::of(&self.proj),
            pending,
            run: self.run.clone(),
            chain: self.chain.map(|c| c.as_str().to_owned()),
            checkpoint_seen: self.checkpoint_seen,
            run_connected: self.run_connected,
        })
    }

    pub fn restore(s: SideState, slots: Vec<SnapshotSlot>) -> Result<Self> {
        let pending = s
            .pending
            .into_iter()
            .map(|(h, text)| {
                let Record::Outcome(o) = parse_line(text.as_bytes())? else {
                    return Err(anyhow!("pending record is not an outcome"));
                };
                ensure!(
                    o.kind() == Kind::Connect && o.id.org == Origin::Tip && o.id.h == h,
                    "invalid pending record"
                );
                Ok((h, o))
            })
            .collect::<Result<_>>()?;
        let chain = s
            .chain
            .map(|c| Chain::from_bytes(c.as_bytes()).ok_or_else(|| anyhow!("invalid saved chain")))
            .transpose()?;
        let proj = Projector::restore(s.projector.join(slots))?;
        let len = proj.chain().len();
        let side = Self {
            tail: s.tail,
            proj,
            pending,
            run: s.run,
            chain,
            checkpoint_seen: s.checkpoint_seen,
            run_connected: s.run_connected,
            journal_len: len,
            journal_low: len,
        };
        for (h, o) in &side.pending {
            ensure!(side.slot(*h).is_some_and(|s| s.b == o.id.b), "pending record is off chain");
        }
        Ok(side)
    }
}
