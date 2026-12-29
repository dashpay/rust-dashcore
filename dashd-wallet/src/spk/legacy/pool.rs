//! The key pool: keys made ahead, which addresses and change are taken from.

use super::*;

/// Core's `CKeyPool`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PoolKey {
    pub id: KeyId,
    pub internal: bool,
    /// When it went into the pool.
    pub created: i64,
}

/// The state of the pool. The first index of a set is its oldest key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct KeyPool {
    pub external: BTreeMap<i64, PoolKey>,
    pub internal: BTreeMap<i64, PoolKey>,
    /// `m_index_to_reserved_key`: taken, and neither kept nor returned yet.
    pub reserved: BTreeMap<i64, PoolKey>,
    /// `m_pool_key_to_index`: of the keys that are not reserved.
    index_of: HashMap<KeyId, i64>,
    /// `m_max_keypool_index`.
    pub last_index: i64,
}

impl KeyPool {
    fn set(&mut self, internal: bool) -> &mut BTreeMap<i64, PoolKey> {
        if internal {
            &mut self.internal
        } else {
            &mut self.external
        }
    }

    pub fn get(&self, index: i64) -> Option<&PoolKey> {
        [&self.external, &self.internal, &self.reserved].iter().find_map(|set| set.get(&index))
    }

    /// Every key with its index, the reserved ones too.
    pub fn all(&self) -> BTreeMap<i64, PoolKey> {
        let sets = [&self.external, &self.internal, &self.reserved];
        sets.into_iter().flatten().map(|(index, key)| (*index, *key)).collect()
    }

    /// Puts a key at an index that is not reserved, or takes it out.
    pub fn replace(&mut self, index: i64, key: Option<PoolKey>) -> Option<PoolKey> {
        let before = self.external.remove(&index).or_else(|| self.internal.remove(&index));
        if let Some(before) = before {
            self.index_of.remove(&before.id);
        }
        if let Some(key) = key {
            self.index_of.insert(key.id, index);
            self.set(key.internal).insert(index, key);
        }
        before
    }
}

/// Where the keys come from that a call may have to make.
pub(crate) enum NewKeys<'a> {
    /// The wallet makes none, since it is blank or never has secret keys (`CanGenerateKeys` is
    /// false).
    Never,
    /// It is locked.
    Locked,
    /// Gives the public key of the key at a place of the HD chain. For a wallet without a chain the
    /// place is `None`: it makes a random key, whose secret key the caller keeps. When it gives
    /// `None`, there is no such key.
    From(&'a mut dyn FnMut(Option<HdPlace>) -> Option<Vec<u8>>),
}

/// Why no keys were made (`TopUp` gives false).
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub(crate) enum TopUpError {
    #[error("the wallet makes no keys")]
    Never,
    #[error("the wallet is locked")]
    Locked,
    #[error("the key could not be made")]
    NoKey,
}

/// RPC_WALLET_KEYPOOL_RAN_OUT, with Core's text.
// Core: wallet/scriptpubkeyman.cpp:32, :311
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("Error: Keypool ran out, please call keypoolrefill first")]
pub(crate) struct RanOut;

/// What [`LegacyKeys::mark_used`] did.
#[derive(Debug)]
pub(crate) struct Used {
    pub change: Change,
    /// The scripts of the addresses that left the pool, and whether each was an internal one.
    pub addresses: Vec<(Script, bool)>,
    /// A failed top-up leaves the pool short; Core logs it.
    pub top_up: Result<(), TopUpError>,
}

impl LegacyKeys {
    /// `TopUp`: makes keys until the external pool and, with an HD chain, the internal one have
    /// `size` keys, and at least one.
    // Core: wallet/scriptpubkeyman.cpp:1459
    pub fn top_up(
        &mut self,
        size: u32,
        now: i64,
        mut keys: NewKeys<'_>,
    ) -> Result<Change, TopUpError> {
        let mut change = Change::default();
        self.fill(size, now, &mut keys, &mut change)?;
        Ok(change)
    }

    /// `NewKeyPool`: takes every key out that is not reserved, and tops up. As in Core, the old keys
    /// are gone also when the wallet cannot make new ones. Not for a wallet that never has secret
    /// keys.
    // Core: wallet/scriptpubkeyman.cpp:1425
    pub fn new_key_pool(
        &mut self,
        size: u32,
        now: i64,
        mut keys: NewKeys<'_>,
    ) -> (Change, Result<(), TopUpError>) {
        let mut change = Change::default();
        let old = self.pool.internal.keys().chain(self.pool.external.keys());
        for index in old.copied().collect::<Vec<_>>() {
            self.set(Slot::Pool(index, None), &mut change);
        }
        let top_up = self.fill(size, now, &mut keys, &mut change);
        (change, top_up)
    }

    /// Adds nothing to `change` when it fails.
    fn fill(
        &mut self,
        size: u32,
        now: i64,
        keys: &mut NewKeys<'_>,
        change: &mut Change,
    ) -> Result<(), TopUpError> {
        let make = match keys {
            NewKeys::Never => return Err(TopUpError::Never),
            NewKeys::Locked => return Err(TopUpError::Locked),
            NewKeys::From(make) => make,
        };
        let size = usize::try_from(size.max(1)).unwrap_or(usize::MAX);
        let external = size.saturating_sub(self.pool.external.len());
        let internal = match self.chain {
            Some(_) => size.saturating_sub(self.pool.internal.len()),
            None => 0,
        };
        let start = change.0.len();
        let mut chain = self.chain.clone();
        for (internal, missing) in [(false, external), (true, internal)] {
            for _ in 0..missing {
                let Some(id) = self.make_key(internal, now, &mut chain, make, change) else {
                    self.undo_to(start, change);
                    return Err(TopUpError::NoKey);
                };
                let key = PoolKey {
                    id,
                    internal,
                    created: now,
                };
                self.add_to_pool(key, change);
            }
        }
        if self.chain != chain {
            self.set(Slot::Chain(chain), change);
        }
        Ok(())
    }

    /// `GenerateNewKey`. A key of the chain that the wallet has already is passed over.
    // Core: wallet/scriptpubkeyman.cpp:1283, :1323
    fn make_key(
        &mut self,
        internal: bool,
        now: i64,
        chain: &mut Option<HdChain>,
        make: &mut dyn FnMut(Option<HdPlace>) -> Option<Vec<u8>>,
        change: &mut Change,
    ) -> Option<KeyId> {
        let key = loop {
            let hd = match chain {
                Some(chain) => Some(chain.take_next(internal)?),
                None => None,
            };
            let pubkey = make(hd)?;
            if !self.keys.contains_key(&hash160(&pubkey)) {
                break LegacyKey {
                    pubkey,
                    hd,
                };
            }
        };
        let meta = KeyMeta {
            created: now,
            origin: None,
        };
        self.born(now, change);
        Some(self.add_key(key, meta, change))
    }

    /// `AddKeypoolPubkeyWithDB`.
    // Core: wallet/scriptpubkeyman.cpp:1546
    pub(super) fn add_to_pool(&mut self, key: PoolKey, change: &mut Change) {
        let index = self.pool.last_index + 1;
        self.set(Slot::LastPoolIndex(index), change);
        self.set(Slot::Pool(index, Some(key)), change);
    }

    /// `GetReservedDestination`: tops up and takes the oldest key, which no one else gets until it
    /// is [kept](Self::keep) or [returned](Self::return_key). A wallet without an HD chain gives
    /// change from the external keys, unless it never has secret keys. The pool index is the
    /// reservation. A failed top-up matters only when the pool is empty.
    // Core: wallet/scriptpubkeyman.cpp:22, :300, :1619
    pub fn reserve(
        &mut self,
        internal: bool,
        size: u32,
        now: i64,
        mut keys: NewKeys<'_>,
    ) -> Result<(i64, PoolKey, Change), RanOut> {
        let makes_keys = !matches!(keys, NewKeys::Never);
        if !self.can_get_addresses(internal, makes_keys) {
            return Err(RanOut);
        }
        let mut change = Change::default();
        let _ = self.fill(size, now, &mut keys, &mut change);
        let internal = internal && (self.chain.is_some() || !makes_keys);
        let Some((&index, &key)) = self.pool.set(internal).first_key_value() else {
            self.undo(change);
            return Err(RanOut);
        };
        self.set(Slot::Pool(index, None), &mut change);
        self.set(Slot::Reserved(index, Some(key)), &mut change);
        Ok((index, key, change))
    }

    /// `KeepDestination`: the key is used up. Nothing happens when it is not reserved.
    // Core: wallet/scriptpubkeyman.cpp:1562
    pub fn keep(&mut self, index: i64) -> Change {
        let mut change = Change::default();
        if self.pool.reserved.contains_key(&index) {
            self.set(Slot::Reserved(index, None), &mut change);
        }
        change
    }

    /// `ReturnDestination`: the key is the pool's again, in its old place. Nothing happens when it is
    /// not reserved.
    // Core: wallet/scriptpubkeyman.cpp:1578
    pub fn return_key(&mut self, index: i64) -> Change {
        let mut change = Change::default();
        if let Some(key) = self.pool.reserved.get(&index).copied() {
            self.set(Slot::Reserved(index, None), &mut change);
            self.set(Slot::Pool(index, Some(key)), &mut change);
        }
        change
    }

    /// `MarkUnusedAddresses`: a transaction pays to `script`. If its key is in the pool, that key
    /// and every older one of its set leave it, and the pool is topped up. A key that was used
    /// before the wallet thought it was made gets the earlier time.
    // Core: wallet/scriptpubkeyman.cpp:317, :1662
    pub fn mark_used(
        &mut self,
        script: &[u8],
        block_time: Option<i64>,
        size: u32,
        now: i64,
        mut keys: NewKeys<'_>,
    ) -> Used {
        let mut used = Used {
            change: Change::default(),
            addresses: Vec::new(),
            top_up: Ok(()),
        };
        let Some(id) = self.affected_key(script).filter(|_| self.can_provide(script)) else {
            return used;
        };
        if let Some(&last) = self.pool.index_of.get(&id) {
            let internal = self.pool.internal.contains_key(&last);
            let passed: Vec<_> =
                self.pool.set(internal).range(..=last).map(|(index, key)| (*index, *key)).collect();
            for (index, key) in passed {
                self.set(Slot::Pool(index, None), &mut used.change);
                used.addresses.push((p2pkh(&key.id), internal));
            }
            used.top_up = self.fill(size, now, &mut keys, &mut used.change);
        }
        let meta = self.key_meta.get(&id);
        if let Some((time, meta)) = block_time.zip(meta).filter(|(time, meta)| meta.created > *time)
        {
            let meta = KeyMeta {
                created: time,
                origin: meta.origin.clone(),
            };
            self.set(Slot::KeyMeta(id, Some(meta)), &mut used.change);
            self.born(time, &mut used.change);
        }
        used
    }

    /// `CanGetAddresses`: there is a key of that kind in the pool, or the wallet makes keys.
    // Core: wallet/scriptpubkeyman.cpp:637
    pub fn can_get_addresses(&self, internal: bool, makes_keys: bool) -> bool {
        makes_keys || self.pool_sizes()[usize::from(internal)] > 0
    }

    /// How many external and internal keys the pool has. `GetKeyPoolSize` is their sum.
    pub fn pool_sizes(&self) -> [usize; 2] {
        [self.pool.external.len(), self.pool.internal.len()]
    }

    /// `GetOldestKeyPoolTime`: when the oldest key went into the pool, or `now` when there is none.
    /// With an HD chain it is the later one of the two sets'.
    // Core: wallet/scriptpubkeyman.cpp:686
    pub fn oldest_pool_time(&self, now: i64) -> i64 {
        let oldest =
            |set: &BTreeMap<_, PoolKey>| set.first_key_value().map_or(now, |(_, key)| key.created);
        let external = oldest(&self.pool.external);
        match self.chain {
            Some(_) => external.max(oldest(&self.pool.internal)),
            None => external,
        }
    }

    /// Whether the key is in the pool and not reserved.
    pub fn in_pool(&self, id: &KeyId) -> bool {
        self.pool.index_of.contains_key(id)
    }

    /// The key at an index, also while it is reserved: what the index's row has.
    pub fn pool_key(&self, index: i64) -> Option<&PoolKey> {
        self.pool.get(index)
    }
}
