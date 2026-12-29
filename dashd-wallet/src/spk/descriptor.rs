//! One descriptor of a wallet: Core's `DescriptorScriptPubKeyMan` without its keys, its maps from
//! scripts and public keys to indexes, and its writes. Those are the caller's.
//!
//! - It holds no secret key. A call that needs one is given a [`FindKey`].
//! - A call that changes something gives the [`Change`], and leaves everything as it was when it
//!   fails. [`WalletDescriptor::undo`] takes changes back, the last one first.
//! - Core keeps what a failed call did before it failed: the scripts of a top-up, or the top-up of an
//!   address that then has no destination. Here it is taken back.
//! - Indexes from 0 up to the end of the range are derived, also those before its start, as Core
//!   derives them.

use std::collections::{BTreeMap, HashMap};
use std::ops::Range;
use std::sync::Mutex;

use dash_signing::descriptor::{DescriptorCache, Expansion, ParsedDescriptor};
use dash_signing::key_io::{
    ExtPubKey, Key, KeyIoParams, encode_ext_pubkey, extract_destination, hash160,
};
use dash_signing::sign::SigningProvider as _;
use dashd_lockedpool::Secure;
use dashd_wallet_api::{
    DescriptorImport, KeyId, KeyOrigin, Pool, PubKeyInfo, Script, SolvingData, WalletKey,
};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::lock;

/// The caller's secret keys: that of a key id, or `None` when the wallet does not have it or is
/// locked. The ids asked for are those of the keys the descriptor names: a constant key's own, an
/// extended key's root's.
pub(crate) type FindKey<'a> = &'a dyn Fn(&KeyId) -> Option<Key>;

/// One more than the last index a derivation step can have.
const INDEXES: u32 = 1 << 31;

/// The part of Core's `WalletDescriptor` that changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Position {
    /// Seconds since 1970.
    pub created: i64,
    pub range_start: u32,
    /// One after the last index derived.
    pub range_end: u32,
    /// The index the next address comes from.
    pub next_index: u32,
}

/// The scripts and keys at an index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub index: u32,
    /// `combo()` has three with a compressed key and one with an uncompressed key; the rest have
    /// one.
    pub scripts: Vec<Script>,
    /// The key of each key expression, in their order.
    pub pubkeys: Vec<Vec<u8>>,
    /// The keys Core finds this index by (`m_map_pubkeys`): those of `pkh()` and `combo()`, and
    /// none of `pk()` or a multisig.
    pub key_ids: Vec<KeyId>,
}

/// What a call changed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Change {
    pub before: Position,
    pub after: Position,
    /// The new indexes, from `before.range_end` to `after.range_end`.
    pub entries: Vec<Entry>,
    /// The new [`WalletDescriptor::xpubs`], if they changed.
    pub xpubs: Option<Vec<u8>>,
    cached: DescriptorCache,
}

/// Why no scripts could be derived for new indexes (`TopUp` gives false).
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub(crate) enum TopUpError {
    /// A hardened step needs a secret key that [`FindKey`] did not have.
    #[error("a hardened step needs a secret key")]
    NoKey,
    /// The keys derived now are not those derived before. Core throws this.
    #[error("{0}")]
    Changed(&'static str),
}

/// Core's texts for a descriptor without a new address.
// Core: wallet/scriptpubkeyman.cpp:2206-2237
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub(crate) enum AddressError {
    #[error("No addresses available")]
    None,
    #[error("Error: Keypool ran out, please call keypoolrefill first")]
    RanOut,
    #[error("Error: Cannot extract destination from the generated scriptpubkey")]
    NoDestination,
    /// See [`TopUpError::Changed`].
    #[error("{0}")]
    Changed(&'static str),
}

/// Why a descriptor is not imported, in Core's words where Core refuses it.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub(crate) enum ImportError {
    /// `Parse`'s text; RPC_INVALID_ADDRESS_OR_KEY. It can quote a mistyped secret key, so it goes
    /// into no [`WalletError`](dashd_wallet_api::WalletError).
    #[error("{0}")]
    Parse(String),
    /// RPC_INVALID_PARAMETER, as the next two.
    #[error("next_index is out of range")]
    NextIndex,
    #[error("End of range is too high")]
    Range,
    #[error("new range must include current range = [{start},{last}]")]
    CurrentRange {
        start: u32,
        /// Core prints the end less one, so -1 before anything is derived.
        last: i64,
    },
    /// The command fills in `-keypool` indexes for a request without a range.
    #[error("a ranged descriptor needs a range")]
    NoRange,
    /// Another descriptor was given; Core throws this.
    #[error("can only update matching descriptor")]
    Other,
    /// `AddWalletDescriptor` gives null: RPC_WALLET_ERROR "Could not add descriptor '%s'".
    #[error("Could not top up scriptPubKeys")]
    TopUp(#[from] TopUpError),
}

/// A descriptor that a wallet may have already.
pub(crate) struct Import {
    /// With nothing derived. A wallet without a descriptor of this id takes it.
    pub descriptor: WalletDescriptor,
    /// What the import asks for.
    pub position: Position,
    /// The secret keys that were in the string.
    pub keys: BTreeMap<KeyId, Key>,
}

/// What [`WalletDescriptor::mark_used`] did.
#[derive(Debug)]
pub(crate) struct Used {
    pub change: Change,
    /// The script of the address of each index passed over, of those that have an address.
    pub destinations: Vec<Script>,
    /// A failed top-up leaves the range short; Core logs it.
    pub top_up: Result<(), TopUpError>,
}

pub(crate) struct WalletDescriptor {
    /// Without secret keys.
    desc: ParsedDescriptor,
    text: String,
    id: [u8; 32],
    position: Position,
    cache: DescriptorCache,
    /// What [`solving_data`](Self::solving_data) has found: every coin of a listing asks for it,
    /// and a key takes a multiplication on the curve.
    // Core: wallet/scriptpubkeyman.h:593 m_map_signing_providers
    solved: Mutex<HashMap<u32, SolvingData>>,
}

impl WalletDescriptor {
    fn new(
        text: &str,
        require_checksum: bool,
        position: Position,
        p: &KeyIoParams,
    ) -> Result<(WalletDescriptor, BTreeMap<KeyId, Key>), String> {
        let mut desc = ParsedDescriptor::parse(text, p, require_checksum)?;
        let keys = desc.take_keys();
        let descriptor = WalletDescriptor {
            text: desc.to_string(p),
            id: desc.id(p),
            desc,
            position,
            cache: DescriptorCache::default(),
            solved: Mutex::default(),
        };
        Ok((descriptor, keys))
    }

    /// The descriptor of one of the wallet's own pools (`SetupDescriptorGeneration`), with nothing
    /// derived: the first [`top_up`](Self::top_up) needs the secret key of `master`. `coin_type` is
    /// the chain's `ExtCoinType`.
    // Core: wallet/scriptpubkeyman.cpp:2556-2571
    pub fn own(
        pool: Pool,
        master: &ExtPubKey,
        coin_type: u32,
        created: i64,
        p: &KeyIoParams,
    ) -> WalletDescriptor {
        let account = match pool {
            Pool::External => format!("44h/{coin_type}h/0h/0"),
            Pool::Internal => format!("44h/{coin_type}h/0h/1"),
            Pool::CoinJoin => format!("9h/{coin_type}h/4h/0h/0"),
        };
        let text = format!("pkh({}/{account}/*)", encode_ext_pubkey(master, p));
        let position = Position {
            created,
            range_start: 0,
            range_end: 0,
            next_index: 0,
        };
        Self::new(&text, false, position, p).expect("a coin type below 2^31").0
    }

    /// A descriptor of a signing device, without its scripts.
    // Core: wallet/external_signer_scriptpubkeyman.cpp:19
    pub fn device(text: &str, created: i64, p: &KeyIoParams) -> Result<WalletDescriptor, String> {
        let position = Position {
            created,
            range_start: 0,
            range_end: 0,
            next_index: 0,
        };
        Self::new(text, false, position, p).map(|(descriptor, _)| descriptor)
    }

    /// `importdescriptors`' descriptor and what it asks for, also that of a wallet taken over from
    /// Core, whose next index can be the end of its range and whose string has no checksum. The
    /// checks of the request are the command's; it refuses those two before it calls this.
    // Core: wallet/rpc/backup.cpp:1699-1783
    pub fn import(
        import: &DescriptorImport,
        created: i64,
        p: &KeyIoParams,
    ) -> Result<Import, ImportError> {
        let nothing = Position {
            created,
            range_start: 0,
            range_end: 0,
            next_index: 0,
        };
        let (descriptor, keys) =
            Self::new(&import.descriptor, false, nothing, p).map_err(ImportError::Parse)?;
        let mut position = Position {
            range_end: 1,
            ..nothing
        };
        if descriptor.is_range() {
            let index = |i: i32| u32::try_from(i).map_err(|_| ImportError::Range);
            let (start, end) = import.range.ok_or(ImportError::NoRange)?;
            position.range_start = index(start)?;
            position.range_end = index(end)?;
            let next = import.next_index.unwrap_or(start);
            position.next_index = u32::try_from(next).map_err(|_| ImportError::NextIndex)?;
            if !(position.range_start..=position.range_end).contains(&position.next_index) {
                return Err(ImportError::NextIndex);
            }
        }
        Ok(Import {
            descriptor: descriptor.starting_at(position),
            position,
            keys,
        })
    }

    /// This descriptor, which has nothing derived, as it is before it takes `position`.
    pub fn starting_at(mut self, position: Position) -> WalletDescriptor {
        self.position = Position {
            range_end: 0,
            ..position
        };
        self
    }

    /// A descriptor from its row; `Err` says what is wrong with the row. What the row does not
    /// have, [`load_pubkeys`](Self::load_pubkeys) adds.
    // Core: wallet/walletutil.h:75-90
    pub fn load(
        text: &str,
        position: Position,
        xpubs: &[u8],
        p: &KeyIoParams,
    ) -> Result<WalletDescriptor, String> {
        let (mut descriptor, keys) =
            Self::new(text, true, position, p).map_err(|e| format!("Invalid descriptor: {e}"))?;
        if !keys.is_empty() || descriptor.text != text {
            return Err("the descriptor is not in its public form".into());
        }
        let Position {
            range_start,
            range_end,
            next_index,
            ..
        } = position;
        let end = if descriptor.is_range() {
            INDEXES
        } else {
            1
        };
        if range_start > next_index || next_index > range_end || range_end > end {
            return Err("the range is not valid".into());
        }
        descriptor.cache = DescriptorCache::decode_xpubs(xpubs).ok_or("the xpubs are not valid")?;
        Ok(descriptor)
    }

    /// Gives a loaded descriptor the [`pubkeys`](Entry::pubkeys) stored for `index`, of which it
    /// takes those of a hardened last step, since it cannot derive them. False when they are not one
    /// for each key expression, one that it takes is not a compressed key, or `index` is not in the
    /// range. The others are for the caller to compare with [`entries`](Self::entries).
    pub fn load_pubkeys(&mut self, index: u32, pubkeys: &[Vec<u8>]) -> bool {
        index < self.position.range_end
            && self.desc.restore_derived(index, pubkeys, &mut self.cache)
    }

    /// The scripts and keys of `indexes`, from what is loaded and without storing anything, so that
    /// several threads can share the work. `None` when what is loaded does not give one.
    pub fn entries(&self, indexes: Range<u32>) -> Option<Vec<Entry>> {
        indexes.map(|i| Some(entry(i, self.desc.expand_from_cache(i, &self.cache)?))).collect()
    }

    /// Whether the secret keys give what is loaded: the [`xpubs`](Self::xpubs), and the key at every
    /// index of a hardened last step.
    pub fn matches_keys(&self, find: FindKey<'_>) -> Result<bool, TopUpError> {
        let desc = self.desc.with_keys(find);
        let mut cache = DescriptorCache::default();
        for index in 0..self.position.range_end {
            desc.expand_and_cache(index, &mut cache).ok_or(TopUpError::NoKey)?;
            if cache.all_derived().next().is_none() {
                // Without a hardened last step the other indexes derive from the same keys.
                break;
            }
        }
        Ok(cache == self.cache)
    }

    pub fn id(&self) -> &[u8; 32] {
        &self.id
    }

    pub fn position(&self) -> Position {
        self.position
    }

    /// `ToString()`.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// The extended public keys a row stores.
    pub fn xpubs(&self) -> Vec<u8> {
        self.cache.encode_xpubs()
    }

    /// `GetDescriptorString(priv = false)`: the form other wallets can watch.
    // Core: wallet/scriptpubkeyman.cpp:3027-3044
    pub fn normalized(&self, p: &KeyIoParams) -> Option<String> {
        self.desc.to_normalized_string(Some(&self.cache), p)
    }

    /// `GetDescriptorString(priv = true)`; `None` when a secret key is missing.
    pub fn with_secrets(&self, find: FindKey<'_>, p: &KeyIoParams) -> Option<Zeroizing<String>> {
        self.desc.with_keys(find).to_secret_string(p)
    }

    /// [`with_secrets`](Self::with_secrets), with the public key where a secret one is missing.
    pub fn with_known_secrets(&self, find: FindKey<'_>, p: &KeyIoParams) -> Zeroizing<String> {
        self.desc.with_keys(find).to_known_secret_string(p)
    }

    /// The first index and the one after the last, of a ranged descriptor.
    pub fn range(&self) -> Option<(i32, i32)> {
        let Position {
            range_start,
            range_end,
            ..
        } = self.position;
        self.is_range().then(|| (int(range_start), int(range_end)))
    }

    /// The index that the next address of a ranged descriptor comes from.
    pub fn next_index(&self) -> Option<i32> {
        self.is_range().then(|| int(self.position.next_index))
    }

    /// `IsHDEnabled`.
    pub fn is_range(&self) -> bool {
        self.desc.is_range()
    }

    /// Whether `GetOutputType` gives a type, which an active descriptor needs.
    pub fn has_output_type(&self) -> bool {
        self.desc.has_output_type()
    }

    /// `CanGetAddresses`. `has_keys`: the wallet has a secret key of this descriptor, encrypted or
    /// not.
    // Core: wallet/scriptpubkeyman.cpp:2605-2613
    pub fn can_get_addresses(&self, has_keys: bool) -> bool {
        self.desc.is_single_type() && self.is_range() && (has_keys || self.key_pool_size() > 0)
    }

    /// `GetKeyPoolSize`.
    pub fn key_pool_size(&self) -> u32 {
        self.position.range_end.saturating_sub(self.position.next_index)
    }

    /// `TopUp`: derives up to `size` indexes from the next one on, and at least one.
    // Core: wallet/scriptpubkeyman.cpp:2367-2426
    pub fn top_up(&mut self, size: u32, find: FindKey<'_>) -> Result<Change, TopUpError> {
        let position = self.position;
        self.extend(position, size.max(1), find)
    }

    /// Moves to `to`, whose range is made at least `size` indexes long from its next one on.
    fn extend(
        &mut self,
        mut to: Position,
        size: u32,
        find: FindKey<'_>,
    ) -> Result<Change, TopUpError> {
        if self.is_range() {
            let end = to.next_index.saturating_add(size).min(INDEXES);
            to.range_end = to.range_end.max(end);
        } else {
            (to.range_start, to.range_end) = (0, 1);
        }
        let before = self.position;
        let mut cached = DescriptorCache::default();
        let mut with_keys = None;
        let entries = (before.range_end..to.range_end)
            .map(|index| self.new_entry(index, find, &mut with_keys, &mut cached))
            .collect::<Result<Vec<_>, _>>()
            .inspect_err(|_| self.cache.remove(&cached))?;
        self.position = to;
        let xpubs = (!cached.encode_xpubs().is_empty()).then(|| self.xpubs());
        Ok(Change {
            before,
            after: to,
            entries,
            xpubs,
            cached,
        })
    }

    /// The entry of an index that is not derived yet. What the cache lacks for it goes there and
    /// to `cached`; `with_keys` keeps the descriptor with its keys for the next index.
    fn new_entry(
        &mut self,
        index: u32,
        find: FindKey<'_>,
        with_keys: &mut Option<ParsedDescriptor>,
        cached: &mut DescriptorCache,
    ) -> Result<Entry, TopUpError> {
        if let Some(expansion) = self.desc.expand_from_cache(index, &self.cache) {
            return Ok(entry(index, expansion));
        }
        let desc = with_keys.get_or_insert_with(|| self.desc.with_keys(find));
        let mut new = DescriptorCache::default();
        let expansion = desc.expand_and_cache(index, &mut new).ok_or(TopUpError::NoKey)?;
        let new = self.cache.merge_and_diff(&new).map_err(TopUpError::Changed)?;
        cached.merge_and_diff(&new).expect("what the cache lacked, `cached` lacks");
        Ok(entry(index, expansion))
    }

    /// `AddWalletDescriptor`: takes what an import asks for, on a descriptor the wallet has or on
    /// [`Import::descriptor`]. `find` has the secret keys of the import and of the wallet. The time
    /// and the next index become the import's, as in Core.
    // Core: wallet/wallet.cpp:4610-4675, wallet/scriptpubkeyman.cpp:3112-3148
    pub fn take_import(
        &mut self,
        id: &[u8; 32],
        to: Position,
        size: u32,
        find: FindKey<'_>,
    ) -> Result<Change, ImportError> {
        if *id != self.id {
            return Err(ImportError::Other);
        }
        let now = self.position;
        if to.range_start > now.range_start || to.range_end < now.range_end {
            return Err(ImportError::CurrentRange {
                start: now.range_start,
                last: i64::from(now.range_end) - 1,
            });
        }
        Ok(self.extend(to, size, find)?)
    }

    /// The script of the address at `index` (`ExtractDestination` of its first script).
    fn destination(&self, index: u32) -> Option<Option<Script>> {
        let expansion = self.desc.expand_from_cache(index, &self.cache)?;
        Some(extract_destination(&expansion.scripts[0]).map(|dest| dest.script()))
    }

    /// `GetNewDestination`: tops up, and gives the next index and the script of its address. A
    /// top-up without its secret key matters only when no index is left. For `has_keys` see
    /// [`can_get_addresses`](Self::can_get_addresses).
    // Core: wallet/scriptpubkeyman.cpp:2206-2237
    pub fn new_destination(
        &mut self,
        size: u32,
        has_keys: bool,
        find: FindKey<'_>,
    ) -> Result<(u32, Script, Change), AddressError> {
        if !self.can_get_addresses(has_keys) {
            return Err(AddressError::None);
        }
        let mut change = match self.top_up(size, find) {
            Ok(change) => change,
            Err(TopUpError::NoKey) => self.no_change(),
            Err(TopUpError::Changed(text)) => return Err(AddressError::Changed(text)),
        };
        let index = self.position.next_index;
        let script = if index < self.position.range_end {
            self.destination(index)
                .ok_or(AddressError::RanOut)
                .and_then(|script| script.ok_or(AddressError::NoDestination))
        } else {
            Err(AddressError::RanOut)
        };
        match script {
            Ok(script) => {
                self.position.next_index += 1;
                change.after = self.position;
                Ok((index, script, change))
            }
            Err(e) => {
                self.undo(&change);
                Err(e)
            }
        }
    }

    /// `ReturnDestination`: takes back the last index given out; `None` for an earlier one, which
    /// stays used up.
    // Core: wallet/scriptpubkeyman.cpp:2337-2346
    pub fn return_destination(&mut self, index: u32) -> Option<Change> {
        let last = self.position.next_index.checked_sub(1)?;
        (index == last).then(|| {
            let mut change = self.no_change();
            self.position.next_index = last;
            change.after = self.position;
            change
        })
    }

    /// `MarkUnusedAddresses`: a script of `index` was seen. The next index moves past it, and a
    /// ranged descriptor with fewer than `size` left tops up. `None` when an index is not derived.
    // Core: wallet/scriptpubkeyman.cpp:2447-2477
    pub fn mark_used(&mut self, index: u32, size: u32, find: FindKey<'_>) -> Option<Used> {
        if index >= self.position.range_end {
            return None;
        }
        let passed = self.position.next_index..index + 1;
        let destinations =
            passed.clone().map(|i| self.destination(i)).collect::<Option<Vec<_>>>()?;
        let mut change = self.no_change();
        self.position.next_index = self.position.next_index.max(passed.end);
        change.after = self.position;
        let mut top_up = Ok(());
        if self.is_range() && self.key_pool_size() < size.max(1) {
            match self.top_up(size, find) {
                Ok(topped) => {
                    change = Change {
                        before: change.before,
                        ..topped
                    }
                }
                Err(e) => top_up = Err(e),
            }
        }
        Some(Used {
            change,
            destinations: destinations.into_iter().flatten().collect(),
            top_up,
        })
    }

    fn no_change(&self) -> Change {
        Change {
            before: self.position,
            after: self.position,
            entries: Vec::new(),
            xpubs: None,
            cached: DescriptorCache::default(),
        }
    }

    /// Takes the last change back; it panics for another one.
    pub fn undo(&mut self, change: &Change) {
        assert_eq!(self.position, change.after, "changes are undone in order");
        self.position = change.before;
        self.cache.remove(&change.cached);
        lock(&self.solved).clear();
    }

    /// `GetSigningProvider(index, include_private = false)`: what is public about the scripts of
    /// `index`.
    // Core: wallet/scriptpubkeyman.cpp:2660-2687
    pub fn solving_data(&self, index: u32) -> Option<SolvingData> {
        if let Some(solved) = lock(&self.solved).get(&index) {
            return Some(solved.clone());
        }
        let solved = self.solve(index)?;
        lock(&self.solved).insert(index, solved.clone());
        Some(solved)
    }

    fn solve(&self, index: u32) -> Option<SolvingData> {
        let Expansion {
            provider,
            mut pubkeys,
            ..
        } = self.desc.expand_from_cache(index, &self.cache)?;
        // A key named twice has the origin of the first.
        pubkeys.sort();
        pubkeys.dedup();
        Some(SolvingData {
            redeem_scripts: provider.scripts().map(<[u8]>::to_vec).collect(),
            pubkeys: pubkeys
                .into_iter()
                .map(|pubkey| PubKeyInfo {
                    origin: provider.get_key_origin(&hash160(&pubkey)).map(|origin| KeyOrigin {
                        fingerprint: origin.fingerprint,
                        path: origin.path.clone(),
                    }),
                    pubkey,
                })
                .collect(),
        })
    }

    /// `ExpandPrivate`: the secret keys that sign for the scripts of `index`, without those `find`
    /// does not have.
    pub fn signing_keys(&self, index: u32, find: FindKey<'_>) -> Vec<WalletKey> {
        let keys = self.desc.with_keys(find).signing_keys(index);
        keys.iter()
            .map(|key| {
                WalletKey::new(Secure::from_slice(key.secret.bytes()), key.compressed)
                    .expect("a derived key is valid")
            })
            .collect()
    }
}

/// An index is below 2^31, and so is the end but for a range of all of them.
fn int(index: u32) -> i32 {
    i32::try_from(index).unwrap_or(i32::MAX)
}

fn entry(index: u32, expansion: Expansion) -> Entry {
    Entry {
        index,
        key_ids: expansion.provider.pubkeys().map(|(pubkey, _)| hash160(pubkey)).collect(),
        scripts: expansion.scripts,
        pubkeys: expansion.pubkeys,
    }
}

#[cfg(test)]
mod tests;
