//! `DescriptorCache`: the public keys a descriptor's hardened steps gave, by key expression, so
//! that a wallet without the secrets at hand still expands and prints it.

use std::collections::BTreeMap;

use secp256k1::PublicKey;

use crate::key_io::{BIP32_EXTKEY_SIZE, ExtPubKey};

/// A `DescriptorCache`. A key expression is known by its position in the descriptor, from 0.
///
/// Core stores a derived key as an extended key and reads only its public key, so that is all
/// this keeps.
// Core: script/descriptor.h:17-78
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DescriptorCache {
    /// The keys a hardened last step gave, by key expression and position.
    derived: BTreeMap<(u32, u32), PublicKey>,
    /// The key an unhardened last step, or none, derives from.
    parents: BTreeMap<u32, ExtPubKey>,
    /// The key at the last hardened step of the path, which the normalized string prints.
    last_hardened: BTreeMap<u32, ExtPubKey>,
}

/// The two extended keys [`DescriptorCache::encode_xpubs`] writes.
const PARENT: u8 = 0;
const LAST_HARDENED: u8 = 1;
const XPUB_ENTRY: usize = 1 + 4 + BIP32_EXTKEY_SIZE;

impl DescriptorCache {
    pub fn is_empty(&self) -> bool {
        self.derived.is_empty() && self.parents.is_empty() && self.last_hardened.is_empty()
    }

    /// `CacheDerivedExtPubKey`.
    pub fn set_derived(&mut self, key_expr: u32, pos: u32, pubkey: PublicKey) {
        self.derived.insert((key_expr, pos), pubkey);
    }

    /// `CacheParentExtPubKey`.
    pub fn set_parent(&mut self, key_expr: u32, xpub: ExtPubKey) {
        self.parents.insert(key_expr, xpub);
    }

    /// `CacheLastHardenedExtPubKey`.
    pub fn set_last_hardened(&mut self, key_expr: u32, xpub: ExtPubKey) {
        self.last_hardened.insert(key_expr, xpub);
    }

    /// `GetCachedDerivedExtPubKey`.
    pub fn derived(&self, key_expr: u32, pos: u32) -> Option<&PublicKey> {
        self.derived.get(&(key_expr, pos))
    }

    /// `GetCachedParentExtPubKey`.
    pub fn parent(&self, key_expr: u32) -> Option<&ExtPubKey> {
        self.parents.get(&key_expr)
    }

    /// `GetCachedLastHardenedExtPubKey`.
    pub fn last_hardened(&self, key_expr: u32) -> Option<&ExtPubKey> {
        self.last_hardened.get(&key_expr)
    }

    /// `GetCachedDerivedExtPubKeys`: each key with its key expression and position, in that
    /// order.
    pub fn all_derived(&self) -> impl Iterator<Item = (u32, u32, &PublicKey)> {
        self.derived.iter().map(|(&(key_expr, pos), pubkey)| (key_expr, pos, pubkey))
    }

    /// `MergeAndDiff`: takes `other`'s entries in and gives the ones that are new. An entry that
    /// differs from the one here fails with what Core throws, and then nothing is taken in.
    // Core: script/descriptor.cpp:1319-1358
    pub fn merge_and_diff(
        &mut self,
        other: &DescriptorCache,
    ) -> Result<DescriptorCache, &'static str> {
        let diff = DescriptorCache {
            parents: new_entries(&self.parents, &other.parents)
                .ok_or("MergeAndDiff: New cached parent xpub does not match already cached parent xpub")?,
            derived: new_entries(&self.derived, &other.derived)
                .ok_or("MergeAndDiff: New cached derived xpub does not match already cached derived xpub")?,
            last_hardened: new_entries(&self.last_hardened, &other.last_hardened)
                .ok_or("MergeAndDiff: New cached last hardened xpub does not match already cached last hardened xpub")?,
        };
        self.parents.extend(&diff.parents);
        self.derived.extend(&diff.derived);
        self.last_hardened.extend(&diff.last_hardened);
        Ok(diff)
    }

    /// Undoes a [`merge_and_diff`](Self::merge_and_diff) that gave `diff`.
    pub fn remove(&mut self, diff: &DescriptorCache) {
        for key in diff.parents.keys() {
            self.parents.remove(key);
        }
        for key in diff.derived.keys() {
            self.derived.remove(key);
        }
        for key in diff.last_hardened.keys() {
            self.last_hardened.remove(key);
        }
    }

    /// The parent and last hardened keys as bytes a wallet stores beside the descriptor: per
    /// key its kind (0 or 1), its key expression (4 bytes, big-endian) and `CExtPubKey::Encode`,
    /// ordered. The derived keys, one set per position, are the wallet's to store.
    pub fn encode_xpubs(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (kind, xpubs) in [(PARENT, &self.parents), (LAST_HARDENED, &self.last_hardened)] {
            for (key_expr, xpub) in xpubs {
                out.push(kind);
                out.extend_from_slice(&key_expr.to_be_bytes());
                out.extend_from_slice(&xpub.encode());
            }
        }
        out
    }

    /// A cache with only what [`encode_xpubs`](Self::encode_xpubs) wrote; `None` for any other
    /// bytes.
    pub fn decode_xpubs(bytes: &[u8]) -> Option<DescriptorCache> {
        let mut cache = DescriptorCache::default();
        for entry in bytes.chunks(XPUB_ENTRY) {
            let (&kind, rest) = entry.split_first()?;
            let (key_expr, code) = rest.split_first_chunk()?;
            let xpub = ExtPubKey::decode(code.try_into().ok()?)?;
            let xpubs = match kind {
                PARENT => &mut cache.parents,
                LAST_HARDENED => &mut cache.last_hardened,
                _ => return None,
            };
            xpubs.insert(u32::from_be_bytes(*key_expr), xpub);
        }
        // Out of order or repeated entries do not come back as they were.
        (cache.encode_xpubs() == bytes).then_some(cache)
    }
}

/// The entries of `other` that `mine` lacks; `None` when both have a key with different values.
fn new_entries<K: Ord + Copy, V: PartialEq + Copy>(
    mine: &BTreeMap<K, V>,
    other: &BTreeMap<K, V>,
) -> Option<BTreeMap<K, V>> {
    let mut new = BTreeMap::new();
    for (&key, &value) in other {
        match mine.get(&key) {
            Some(have) if *have != value => return None,
            Some(_) => {}
            None => {
                new.insert(key, value);
            }
        }
    }
    Some(new)
}
