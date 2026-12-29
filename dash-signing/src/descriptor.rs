//! Core's output descriptors (`script/descriptor.cpp`): the checksum, the parser for every
//! function Dash's grammar has (`pk`, `pkh`, `combo`, `multi`, `sortedmulti`, `sh`, `addr`,
//! `raw`), with hex, WIF and BIP32 keys and key origins, and `Expand`, as
//! `getScriptFromDescriptor` (`generatetodescriptor`, `generateblock`) and `deriveaddresses` read
//! them; the string forms (public, with the secrets, normalized), `IsSolvable`, the
//! `FlatSigningProvider` an expansion fills, the [`DescriptorCache`] a locked wallet expands
//! from, and `InferDescriptor` over a signing provider (`createmultisig`'s redeem script,
//! `scantxoutset`'s expansions).

mod cache;

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use bitcoin_hashes::sha256;
use hex_conservative::DisplayHex;
use zeroize::Zeroizing;

pub use self::cache::DescriptorCache;
use crate::key_io::{
    Destination, ExtKey, ExtPubKey, Key, KeyIoParams, OP_0, OP_1, OP_CHECKMULTISIG, OP_CHECKSIG,
    decode_destination, decode_ext_key, decode_ext_pubkey, decode_secret, encode_destination,
    encode_ext_key, encode_ext_pubkey, encode_secret, extract_destination, hash160,
    match_pay_to_pubkey, parse_fully_valid, pubkey_len, valid_size,
};
use crate::script::{get_op, parse_hex};
use crate::sign::{KeyId, ScriptId};

/// `MAX_PUBKEYS_PER_MULTISIG`.
const MAX_PUBKEYS_PER_MULTISIG: usize = 20;
/// `MAX_SCRIPT_ELEMENT_SIZE`.
const MAX_SCRIPT_ELEMENT_SIZE: usize = 520;

/// Why `getScriptFromDescriptor` gave no script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DescriptorError {
    /// `Parse` failed with this error (possibly empty, as Core's can be): the function returns
    /// false.
    Parse(String),
    /// The descriptor is ranged: RPC_INVALID_PARAMETER.
    Ranged,
    /// `Expand` failed: RPC_INVALID_ADDRESS_OR_KEY "Cannot derive script without private keys".
    CannotDerive,
    /// A failed `CHECK_NONFATAL`, its condition: "Internal bug detected".
    Check(&'static str),
}

/// `getScriptFromDescriptor`: the descriptor's script, parsed without a required checksum and
/// expanded at position 0; of a `combo()`'s scripts, the P2PKH one.
// Core: rpc/mining.cpp:190-222
pub fn script_from_descriptor(
    descriptor: &str,
    p: &KeyIoParams,
) -> Result<Vec<u8>, DescriptorError> {
    let desc = ParsedDescriptor::parse(descriptor, p, false).map_err(DescriptorError::Parse)?;
    if desc.is_range() {
        return Err(DescriptorError::Ranged);
    }
    let mut scripts = desc.expand(0).ok_or(DescriptorError::CannotDerive)?;
    if scripts.is_empty() || scripts.len() > 4 {
        return Err(DescriptorError::Check("scripts.size() > 0 && scripts.size() <= 4"));
    }
    let pick = match scripts.len() {
        1 => 0,
        // Bitcoin's P2WPKH slot; Dash's combo() gives 1 or 3 scripts.
        4 => 2,
        _ => 1,
    };
    Ok(scripts.swap_remove(pick))
}

/// `FlatSigningProvider::keys`: the secrets the descriptor's WIF and xprv keys carry, by
/// `CKeyID`. The first key under an id stays (`emplace`).
type Keys = BTreeMap<[u8; 20], Key>;

/// A `KeyOriginInfo`: the fingerprint and path a derived key came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyOrigin {
    pub fingerprint: [u8; 4],
    pub path: Vec<u32>,
}

/// The fingerprint, then the shorter path, then the path.
// Core: script/keyorigin.h:22-39
impl Ord for KeyOrigin {
    fn cmp(&self, other: &Self) -> Ordering {
        let key = |o: &Self| (o.fingerprint, o.path.len());
        key(self).cmp(&key(other)).then_with(|| self.path.cmp(&other.path))
    }
}

impl PartialOrd for KeyOrigin {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The public part of a `FlatSigningProvider` (a `HidingSigningProvider` over it that hides the
/// secrets, for the PSBT commands), what `InferDescriptor` reads: the scripts by
/// `CScriptID`, and the public keys and key origins by `CKeyID`. `Expand` fills it, and as
/// Core's `emplace` and `Merge` do, the first entry under an id stays.
#[derive(Clone, Default)]
pub struct SigningProvider {
    scripts: BTreeMap<[u8; 20], Vec<u8>>,
    pubkeys: BTreeMap<[u8; 20], Vec<u8>>,
    origins: BTreeMap<[u8; 20], KeyOrigin>,
    /// The secrets of the descriptors expanded into it, which later ones derive with. Only
    /// [`ParsedDescriptor::share_keys`] reads them.
    keys: Keys,
}

impl SigningProvider {
    /// `scripts.emplace(CScriptID(script), script)`.
    pub fn add_script(&mut self, script: Vec<u8>) {
        self.scripts.entry(hash160(&script)).or_insert(script);
    }

    /// `pubkeys.emplace(pubkey.GetID(), pubkey)`.
    pub fn add_pubkey(&mut self, pubkey: Vec<u8>) {
        self.pubkeys.entry(hash160(&pubkey)).or_insert(pubkey);
    }

    /// `origins.emplace(pubkey.GetID(), {pubkey, origin})`.
    pub fn add_origin(&mut self, pubkey: &[u8], origin: KeyOrigin) {
        self.origins.entry(hash160(pubkey)).or_insert(origin);
    }

    /// `GetCScript`.
    pub fn script(&self, id: &ScriptId) -> Option<&[u8]> {
        self.scripts.get(id).map(Vec::as_slice)
    }

    /// `GetPubKey`.
    pub fn pubkey(&self, id: &KeyId) -> Option<&[u8]> {
        self.pubkeys.get(id).map(Vec::as_slice)
    }

    pub fn scripts(&self) -> impl Iterator<Item = &[u8]> {
        self.scripts.values().map(Vec::as_slice)
    }

    /// The public keys, each with its origin.
    pub fn pubkeys(&self) -> impl Iterator<Item = (&[u8], Option<&KeyOrigin>)> {
        self.pubkeys.iter().map(|(id, key)| (key.as_slice(), self.origins.get(id)))
    }

    /// The origins by key id: also those of keys that only a multisig script names.
    pub fn origins(&self) -> impl Iterator<Item = (&KeyId, &KeyOrigin)> {
        self.origins.iter()
    }

    /// `Merge`: `std::map::merge`, which keeps an entry already under an id.
    // Core: script/signingprovider.cpp:58-65
    fn merge(&mut self, other: SigningProvider) {
        for (id, script) in other.scripts {
            self.scripts.entry(id).or_insert(script);
        }
        for (id, pubkey) in other.pubkeys {
            self.pubkeys.entry(id).or_insert(pubkey);
        }
        for (id, origin) in other.origins {
            self.origins.entry(id).or_insert(origin);
        }
    }
}

impl crate::sign::SigningProvider for SigningProvider {
    fn get_key(&self, _: &KeyId) -> Option<&Key> {
        None
    }
    fn get_cscript(&self, id: &ScriptId) -> Option<&[u8]> {
        self.script(id)
    }
    fn get_pubkey(&self, id: &KeyId) -> Option<Vec<u8>> {
        self.pubkeys.get(id).cloned()
    }
    fn get_key_origin(&self, id: &KeyId) -> Option<&KeyOrigin> {
        self.origins.get(id)
    }
}

/// `INPUT_CHARSET`.
const INPUT_CHARSET: &[u8] =
    b"0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";

// Core: script/descriptor.cpp:84-94
fn poly_mod(mut c: u64, val: u64) -> u64 {
    let c0 = c >> 35;
    c = ((c & 0x7_ffff_ffff) << 5) ^ val;
    for (bit, k) in [0xf5dee51989, 0xa9fdca3312, 0x1bab10e32d, 0x3706b1677a, 0x644d626ffd]
        .into_iter()
        .enumerate()
    {
        if c0 & (1 << bit) != 0 {
            c ^= k;
        }
    }
    c
}

/// `DescriptorChecksum(span)`: `None` where Core's is empty (a character outside the input
/// set).
// Core: script/descriptor.cpp:96-141
pub fn descriptor_checksum(span: &str) -> Option<String> {
    let mut c = 1u64;
    let mut cls = 0u64;
    let mut clscount = 0;
    for ch in span.bytes() {
        let pos = INPUT_CHARSET.iter().position(|&x| x == ch)? as u64;
        c = poly_mod(c, pos & 31);
        cls = cls * 3 + (pos >> 5);
        clscount += 1;
        if clscount == 3 {
            c = poly_mod(c, cls);
            cls = 0;
            clscount = 0;
        }
    }
    if clscount > 0 {
        c = poly_mod(c, cls);
    }
    for _ in 0..8 {
        c = poly_mod(c, 0);
    }
    c ^= 1;
    Some(
        (0..8)
            .map(|j| char::from(crate::bech32::CHARSET[((c >> (5 * (7 - j))) & 31) as usize]))
            .collect(),
    )
}

/// `CheckChecksum(sp, require_checksum, error, out_checksum)`: the part before the `#`, and the
/// checksum computed over it.
// Core: script/descriptor.cpp:1212-1245
fn check_checksum(sp: &str, require_checksum: bool) -> Result<(&str, String), String> {
    let split: Vec<&str> = sp.split('#').collect();
    if split.len() > 2 {
        return Err("Multiple '#' symbols".into());
    }
    if split.len() == 1 && require_checksum {
        return Err("Missing checksum".into());
    }
    if let Some(given) = split.get(1)
        && given.len() != 8
    {
        return Err(format!("Expected 8 character checksum, not {} characters", given.len()));
    }
    let checksum = descriptor_checksum(split[0]).ok_or("Invalid characters in payload")?;
    if let Some(given) = split.get(1)
        && *given != checksum
    {
        return Err(format!(
            "Provided checksum '{given}' does not match computed checksum '{checksum}'"
        ));
    }
    Ok((split[0], checksum))
}

/// `GetDescriptorChecksum`: the checksum of the part before any `#`, or empty where
/// `CheckChecksum` fails.
// Core: script/descriptor.cpp:1257-1264
pub fn get_descriptor_checksum(descriptor: &str) -> String {
    check_checksum(descriptor, false).map(|(_, checksum)| checksum).unwrap_or_default()
}

/// `AddChecksum`.
// Core: script/descriptor.cpp:143
fn add_checksum(s: String) -> String {
    let checksum = descriptor_checksum(&s).expect("a descriptor's own string is in the input set");
    s + "#" + &checksum
}

/// The hardened marker a key's `apostrophe` flag selects.
fn hardened_marker(apostrophe: bool) -> char {
    if apostrophe {
        '\''
    } else {
        'h'
    }
}

/// `FormatHDKeypath`: each element as `/n`, a hardened one with `'` or `h`.
// Core: util/bip32.cpp:54-62
pub fn format_hd_keypath(path: &[u32], apostrophe: bool) -> String {
    let mut ret = String::new();
    for &i in path {
        ret += &format!("/{}", i & 0x7FFF_FFFF);
        if i >> 31 != 0 {
            ret.push(hardened_marker(apostrophe));
        }
    }
    ret
}

/// `spanparsing::Const`.
// Core: util/spanparsing.cpp:15-22
fn konst(s: &str, sp: &mut &str) -> bool {
    match sp.strip_prefix(s) {
        Some(rest) => {
            *sp = rest;
            true
        }
        None => false,
    }
}

/// `spanparsing::Func`: `name(...)` spanning all of `sp`; `sp` becomes the inside.
// Core: util/spanparsing.cpp:24-31
fn func(name: &str, sp: &mut &str) -> bool {
    let b = sp.as_bytes();
    if b.len() >= name.len() + 2
        && b[name.len()] == b'('
        && b[b.len() - 1] == b')'
        && sp.starts_with(name)
    {
        *sp = &sp[name.len() + 1..sp.len() - 1];
        return true;
    }
    false
}

/// `spanparsing::Expr`: the prefix of `sp` up to a `,` or `)` outside parentheses.
// Core: util/spanparsing.cpp:33-50
fn expr<'a>(sp: &mut &'a str) -> &'a str {
    let mut level = 0u32;
    let mut end = sp.len();
    for (i, c) in sp.bytes().enumerate() {
        match c {
            b'(' => level += 1,
            b')' if level > 0 => level -= 1,
            b')' | b',' if level == 0 => {
                end = i;
                break;
            }
            _ => {}
        }
    }
    let (ret, rest) = sp.split_at(end);
    *sp = rest;
    ret
}

/// `ParseUInt32`: an optional `+`, then decimal digits only, in range.
// Core: util/strencodings.cpp:234-249
fn parse_u32(s: &str) -> Option<u32> {
    let digits = s.strip_prefix('+').unwrap_or(s);
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// `ParseKeyPath`: the elements after the first, each a uint32 below 2^31 with an optional
/// `'` or `h` for hardened. Each hardened element sets `apostrophe` to whether it used `'`.
// Core: script/descriptor.cpp:875-899
fn parse_key_path(split: &[&str], apostrophe: &mut bool) -> Result<Vec<u32>, String> {
    let mut out = Vec::with_capacity(split.len().saturating_sub(1));
    for elem in &split[1..] {
        let (elem, hardened) = match elem.strip_suffix(['\'', 'h']) {
            Some(e) => {
                *apostrophe = elem.ends_with('\'');
                (e, true)
            }
            None => (*elem, false),
        };
        let Some(p) = parse_u32(elem) else {
            return Err(format!("Key path value '{elem}' is not a valid uint32"));
        };
        if p > 0x7FFF_FFFF {
            return Err(format!("Key path value {p} is out of range"));
        }
        out.push(p | (u32::from(hardened) << 31));
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeriveType {
    No,
    Unhardened,
    Hardened,
}

impl DeriveType {
    /// Whether `pos` is one of the 2^31 positions a last step has.
    fn has(self, pos: u32) -> bool {
        self == DeriveType::No || pos >> 31 == 0
    }

    /// The last step's child number at `pos`.
    fn child(self, pos: u32) -> Option<u32> {
        match self {
            DeriveType::No => None,
            DeriveType::Unhardened => Some(pos),
            DeriveType::Hardened => Some(pos | 0x8000_0000),
        }
    }
}

/// A `PubkeyProvider`.
#[derive(Clone)]
enum PubkeyProvider {
    /// `ConstPubkeyProvider`: the serialized key.
    Const(Vec<u8>),
    /// `BIP32PubkeyProvider`.
    Bip32 {
        root: ExtPubKey,
        path: Vec<u32>,
        derive: DeriveType,
        /// Whether the string form writes hardened steps with `'` rather than `h`.
        apostrophe: bool,
    },
    /// `OriginPubkeyProvider`: a key with its `[fingerprint/path]` origin, which derives as
    /// the key it wraps.
    Origin {
        fingerprint: [u8; 4],
        path: Vec<u32>,
        apostrophe: bool,
        key: Box<PubkeyProvider>,
    },
}

impl PubkeyProvider {
    /// `GetSize()`.
    fn size(&self) -> usize {
        match self {
            PubkeyProvider::Const(k) => k.len(),
            PubkeyProvider::Bip32 {
                ..
            } => 33,
            PubkeyProvider::Origin {
                key,
                ..
            } => key.size(),
        }
    }

    fn is_range(&self) -> bool {
        self.derive_type() != DeriveType::No
    }

    /// The key as `form` prints it, onto `out`; `None` where Core's returns false. `'` or `h` as
    /// the key was written, but always `h` in a normalized string.
    // Core: script/descriptor.cpp:204-242, 274-287, 412-446
    fn write(&self, index: u32, form: Form<'_>, p: &KeyIoParams, out: &mut String) -> Option<()> {
        match self {
            PubkeyProvider::Const(k) => match form {
                Form::Secret(keys) => out.push_str(&encode_secret(keys.get(&hash160(k))?, p)),
                Form::Known(keys) => match keys.get(&hash160(k)) {
                    Some(key) => out.push_str(&encode_secret(key, p)),
                    None => out.push_str(&hex(k)),
                },
                Form::Public | Form::Normalized(..) => out.push_str(&hex(k)),
            },
            PubkeyProvider::Bip32 {
                root,
                path,
                derive,
                apostrophe,
            } => {
                let suffix = |path: &[u32], apostrophe: bool| {
                    let mut ret = format_hd_keypath(path, apostrophe);
                    if *derive != DeriveType::No {
                        ret += "/*";
                    }
                    if *derive == DeriveType::Hardened {
                        ret.push(hardened_marker(apostrophe));
                    }
                    ret
                };
                match form {
                    Form::Public => {
                        *out += &encode_ext_pubkey(root, p);
                        *out += &suffix(path, *apostrophe);
                    }
                    Form::Secret(keys) => {
                        let secret = keys.get(&hash160(&root.pubkey.serialize()))?;
                        *out += &encode_ext_key(&root.with_secret(secret), p);
                        *out += &suffix(path, *apostrophe);
                    }
                    Form::Known(keys) => {
                        let id = hash160(&root.pubkey.serialize());
                        let form = match keys.contains_key(&id) {
                            true => Form::Secret(keys),
                            false => Form::Public,
                        };
                        self.write(index, form, p, out)?;
                    }
                    Form::Normalized(keys, cache) => {
                        let last = path.iter().rposition(|e| e >> 31 != 0);
                        let Some(last) = last.filter(|_| *derive != DeriveType::Hardened) else {
                            *out += &encode_ext_pubkey(root, p);
                            *out += &suffix(path, false);
                            return Some(());
                        };
                        let (hardened, rest) = path.split_at(last + 1);
                        let root_id = hash160(&root.pubkey.serialize());
                        let xpub = match cache.and_then(|c| c.last_hardened(index)) {
                            Some(xpub) => *xpub,
                            // Core derives the whole path, so a later step can fail it too.
                            None => derive_path(root, path, keys)?.1?,
                        };
                        *out += &format!(
                            "[{}{}]{}{}",
                            hex(&root_id[..4]),
                            format_hd_keypath(hardened, false),
                            encode_ext_pubkey(&xpub, p),
                            suffix(rest, false),
                        );
                    }
                }
            }
            PubkeyProvider::Origin {
                fingerprint,
                path,
                apostrophe,
                key,
            } => {
                let normalized = matches!(form, Form::Normalized(..));
                let path = format_hd_keypath(path, !normalized && *apostrophe);
                *out += &format!("[{}{path}", hex(fingerprint));
                if normalized {
                    let mut sub = String::new();
                    key.write(index, form, p, &mut sub)?;
                    // A key with an origin of its own: its path follows this one's.
                    match sub.strip_prefix('[') {
                        Some(origin) => *out += &origin[8..],
                        None => *out += &format!("]{sub}"),
                    }
                } else {
                    out.push(']');
                    key.write(index, form, p, out)?;
                }
            }
        }
        Some(())
    }

    /// `GetPubKey(pos, arg, read_cache, write_cache)`: the key and its origin, `None` where
    /// Core's returns false. A constant key's origin is its own id's first four bytes and no
    /// path; a BIP32 key's is its root's, with the path and the position; an origin goes before
    /// the key's, its fingerprint replacing it.
    // Core: script/descriptor.cpp:211-217, 264-270, 347-411
    fn pubkey(
        &self,
        index: u32,
        pos: u32,
        source: &mut Source<'_>,
    ) -> Option<(Vec<u8>, KeyOrigin)> {
        let (root, path, derive) = match self {
            PubkeyProvider::Const(k) => {
                let fingerprint = hash160(k)[..4].try_into().expect("4 of 20 bytes");
                return Some((
                    k.clone(),
                    KeyOrigin {
                        fingerprint,
                        path: Vec::new(),
                    },
                ));
            }
            PubkeyProvider::Origin {
                fingerprint,
                path,
                key,
                ..
            } => {
                let (pubkey, inner) = key.pubkey(index, pos, source)?;
                let origin = KeyOrigin {
                    fingerprint: *fingerprint,
                    path: path.iter().chain(&inner.path).copied().collect(),
                };
                return Some((pubkey, origin));
            }
            PubkeyProvider::Bip32 {
                root,
                path,
                derive,
                ..
            } => (root, path, *derive),
        };
        if !derive.has(pos) {
            return None;
        }
        let root_id = hash160(&root.pubkey.serialize());
        let mut origin = KeyOrigin {
            fingerprint: root_id[..4].try_into().expect("4 of 20 bytes"),
            path: path.clone(),
        };
        origin.path.extend(derive.child(pos));
        let step = |parent: &ExtPubKey| match derive {
            DeriveType::Unhardened => parent.derive(pos),
            _ => Some(*parent),
        };
        let pubkey = match source {
            Source::Cache(cache) => match cache.derived(index, pos) {
                Some(pubkey) => *pubkey,
                None if derive == DeriveType::Hardened => return None,
                None => step(cache.parent(index)?)?.pubkey,
            },
            Source::Keys(keys, cache) => {
                let hardened = path.iter().any(|e| e >> 31 != 0);
                let (parent, last_hardened, pubkey) = if hardened || derive == DeriveType::Hardened
                {
                    let (xprv, last_hardened) = derive_path(root, path, keys)?;
                    let last = match derive.child(pos) {
                        Some(child) => xprv.derive(child)?,
                        None => xprv.clone(),
                    };
                    (xprv.neuter(), last_hardened, last.neuter().pubkey)
                } else {
                    let parent = path.iter().try_fold(*root, |xpub, &entry| xpub.derive(entry))?;
                    (parent, None, step(&parent)?.pubkey)
                };
                if let Some(cache) = cache {
                    if derive == DeriveType::Hardened {
                        cache.set_derived(index, pos, pubkey);
                    } else {
                        cache.set_parent(index, parent);
                        if let Some(xpub) = last_hardened {
                            cache.set_last_hardened(index, xpub);
                        }
                    }
                }
                pubkey
            }
        };
        Some((pubkey.serialize().to_vec(), origin))
    }

    /// The id of the key this one derives from: its own, or its root's.
    fn root_id(&self) -> KeyId {
        match self {
            PubkeyProvider::Const(k) => hash160(k),
            PubkeyProvider::Bip32 {
                root,
                ..
            } => hash160(&root.pubkey.serialize()),
            PubkeyProvider::Origin {
                key,
                ..
            } => key.root_id(),
        }
    }

    fn derive_type(&self) -> DeriveType {
        match self {
            PubkeyProvider::Const(_) => DeriveType::No,
            PubkeyProvider::Bip32 {
                derive,
                ..
            } => *derive,
            PubkeyProvider::Origin {
                key,
                ..
            } => key.derive_type(),
        }
    }

    /// `GetPrivKey(pos, arg)`; `None` where Core's returns false.
    // Core: script/descriptor.cpp:233-236, 288-291, 507-516
    fn signing_key(&self, pos: u32, keys: &Keys) -> Option<Key> {
        match self {
            PubkeyProvider::Const(k) => keys.get(&hash160(k)).cloned(),
            PubkeyProvider::Origin {
                key,
                ..
            } => key.signing_key(pos, keys),
            PubkeyProvider::Bip32 {
                root,
                path,
                derive,
                ..
            } => {
                if !derive.has(pos) {
                    return None;
                }
                let (xprv, _) = derive_path(root, path, keys)?;
                Some(match derive.child(pos) {
                    Some(child) => xprv.derive(child)?.key(),
                    None => xprv.key(),
                })
            }
        }
    }
}

impl PubkeyProvider {
    /// The key a hardened last step gives; `None` for another kind of step.
    fn hardened_xpub(&self, pos: u32, keys: &Keys) -> Option<ExtPubKey> {
        match self {
            PubkeyProvider::Origin {
                key,
                ..
            } => key.hardened_xpub(pos, keys),
            PubkeyProvider::Bip32 {
                root,
                path,
                derive: derive @ DeriveType::Hardened,
                ..
            } if derive.has(pos) => {
                let (xprv, _) = derive_path(root, path, keys)?;
                Some(xprv.derive(derive.child(pos)?)?.neuter())
            }
            _ => None,
        }
    }
}

/// Which string a descriptor prints as (`StringType`).
#[derive(Clone, Copy)]
enum Form<'a> {
    Public,
    /// With the secrets in place of the public keys.
    Secret(&'a Keys),
    /// With the secrets that are there in place of their public keys.
    Known(&'a Keys),
    /// With each extended key at its last hardened step.
    Normalized(&'a Keys, Option<&'a DescriptorCache>),
}

/// What an expansion derives from.
enum Source<'a> {
    /// The descriptor's own keys, filling the cache if there is one.
    Keys(&'a Keys, Option<&'a mut DescriptorCache>),
    /// Only the cache (`ExpandFromCache`).
    Cache(&'a DescriptorCache),
}

/// `GetDerivedExtKey`: `root`'s secret derived along `path`, and the public half at the path's
/// last hardened step. `None` without the secret, or where a step does not derive.
// Core: script/descriptor.cpp:309-333
fn derive_path(root: &ExtPubKey, path: &[u32], keys: &Keys) -> Option<(ExtKey, Option<ExtPubKey>)> {
    let mut xprv = root.with_secret(keys.get(&hash160(&root.pubkey.serialize()))?);
    let last = path.iter().rposition(|e| e >> 31 != 0);
    let mut last_hardened = None;
    for (i, &entry) in path.iter().enumerate() {
        xprv = xprv.derive(entry)?;
        if Some(i) == last {
            last_hardened = Some(xprv.neuter());
        }
    }
    Some((xprv, last_hardened))
}

/// `ParsePubkeyInner`. Keys are allowed uncompressed in both of Dash's contexts (top level and
/// inside `sh()`), so Core's "Uncompressed keys are not allowed" is unreachable. `apostrophe`
/// is the flag the origin's path left; a `*'`/`*h` suffix, then each hardened path element,
/// overwrites it, so the last one written wins.
// Core: script/descriptor.cpp:902-966
fn parse_pubkey_inner(
    sp: &str,
    p: &KeyIoParams,
    keys: &mut Keys,
    apostrophe: &mut bool,
) -> Result<PubkeyProvider, String> {
    let mut split: Vec<&str> = sp.split('/').collect();
    let s = split[0];
    if s.is_empty() {
        return Err("No key provided".into());
    }
    if split.len() == 1 {
        if let Some(data) = parse_hex(s) {
            // `CPubKey(data)`: valid when the first byte's size is the data's.
            let valid = pubkey_len(data[0]) == data.len();
            if valid && !matches!(data[0], 2..=4) {
                return Err("Hybrid public keys are not allowed".into());
            }
            if parse_fully_valid(&data).is_some() {
                return Ok(PubkeyProvider::Const(data));
            }
            return Err(format!("Pubkey '{s}' is invalid"));
        }
        if let Some(key) = decode_secret(s, p) {
            let pubkey = key.pubkey();
            keys.entry(hash160(&pubkey)).or_insert(key);
            return Ok(PubkeyProvider::Const(pubkey));
        }
    }
    let extkey = decode_ext_key(s, p);
    let extpubkey = decode_ext_pubkey(s, p);
    let root = match (extkey, extpubkey) {
        (Some(xprv), _) => {
            let xpub = xprv.neuter();
            keys.entry(hash160(&xpub.pubkey.serialize())).or_insert(xprv.key());
            xpub
        }
        (None, Some(xpub)) => xpub,
        (None, None) => return Err(format!("key '{s}' is not valid")),
    };
    let derive = match split.last().copied() {
        Some("*") => DeriveType::Unhardened,
        Some(last @ ("*'" | "*h")) => {
            *apostrophe = last == "*'";
            DeriveType::Hardened
        }
        _ => DeriveType::No,
    };
    if derive != DeriveType::No {
        split.pop();
    }
    let path = parse_key_path(&split, apostrophe)?;
    Ok(PubkeyProvider::Bip32 {
        root,
        path,
        derive,
        apostrophe: *apostrophe,
    })
}

/// `ParsePubkey`: an optional `[fingerprint/path]` origin, then the key.
// Core: script/descriptor.cpp:969-1004
fn parse_pubkey(sp: &str, p: &KeyIoParams, keys: &mut Keys) -> Result<PubkeyProvider, String> {
    let origin: Vec<&str> = sp.split(']').collect();
    if origin.len() > 2 {
        return Err("Multiple ']' characters found for a single pubkey".into());
    }
    let mut apostrophe = false;
    if origin.len() == 1 {
        return parse_pubkey_inner(sp, p, keys, &mut apostrophe);
    }
    let Some(info) = origin[0].strip_prefix('[') else {
        let got = origin[0].chars().next().unwrap_or(']');
        return Err(format!(
            "Key origin start '[ character expected but not found, got '{got}' instead"
        ));
    };
    let slash: Vec<&str> = info.split('/').collect();
    if slash[0].len() != 8 {
        return Err(format!(
            "Fingerprint is not 4 bytes ({} characters instead of 8 characters)",
            slash[0].len()
        ));
    }
    let Some(fingerprint) = parse_hex(slash[0]) else {
        return Err(format!("Fingerprint '{}' is not hex", slash[0]));
    };
    let path = parse_key_path(&slash, &mut apostrophe)?;
    let key = parse_pubkey_inner(origin[1], p, keys, &mut apostrophe)?;
    Ok(PubkeyProvider::Origin {
        fingerprint: fingerprint.try_into().expect("8 hex digits"),
        path,
        apostrophe,
        key: Box::new(key),
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Context {
    Top,
    P2sh,
}

/// A parsed descriptor (`DescriptorImpl` and its subclasses).
#[derive(Clone)]
enum Descriptor {
    Addr(Destination),
    Raw(Vec<u8>),
    Pk(PubkeyProvider),
    Pkh(PubkeyProvider),
    Multi {
        threshold: u32,
        keys: Vec<PubkeyProvider>,
        sorted: bool,
    },
    Sh(Box<Descriptor>),
    Combo(PubkeyProvider),
}

/// `ParseScript`. `Err("")` is Core's null result with the error untouched.
// Core: script/descriptor.cpp:1007-1129
fn parse_script(
    sp: &mut &str,
    ctx: Context,
    p: &KeyIoParams,
    keys: &mut Keys,
) -> Result<Descriptor, String> {
    let mut e = expr(sp);
    let top = ctx == Context::Top;
    if func("pk", &mut e) {
        let key = parse_pubkey(e, p, keys).map_err(|err| format!("pk(): {err}"))?;
        return Ok(Descriptor::Pk(key));
    }
    if func("pkh", &mut e) {
        let key = parse_pubkey(e, p, keys).map_err(|err| format!("pkh(): {err}"))?;
        return Ok(Descriptor::Pkh(key));
    }
    if func("combo", &mut e) {
        if !top {
            return Err("Can only have combo() at top level".into());
        }
        let key = parse_pubkey(e, p, keys).map_err(|err| format!("combo(): {err}"))?;
        return Ok(Descriptor::Combo(key));
    }
    let sorted = func("sortedmulti", &mut e);
    if sorted || func("multi", &mut e) {
        let threshold = expr(&mut e);
        let Some(thres) = parse_u32(threshold) else {
            return Err(format!("Multi threshold '{threshold}' is not valid"));
        };
        let mut providers = Vec::new();
        let mut script_size = 0;
        while !e.is_empty() {
            if !konst(",", &mut e) {
                let got = e.chars().next().expect("non-empty");
                return Err(format!("Multi: expected ',', got '{got}'"));
            }
            let arg = expr(&mut e);
            let pk = parse_pubkey(arg, p, keys).map_err(|err| format!("Multi: {err}"))?;
            script_size += pk.size() + 1;
            providers.push(pk);
        }
        let n = providers.len();
        if n == 0 || n > MAX_PUBKEYS_PER_MULTISIG {
            return Err(format!(
                "Cannot have {n} keys in multisig; must have between 1 and {MAX_PUBKEYS_PER_MULTISIG} keys, inclusive"
            ));
        } else if thres < 1 {
            return Err(format!("Multisig threshold cannot be {thres}, must be at least 1"));
        } else if thres as usize > n {
            return Err(format!(
                "Multisig threshold cannot be larger than the number of keys; threshold is {thres} but only {n} keys specified"
            ));
        }
        if top && n > 3 {
            return Err(format!(
                "Cannot have {n} pubkeys in bare multisig; only at most 3 pubkeys"
            ));
        }
        if !top && script_size + 3 > MAX_SCRIPT_ELEMENT_SIZE {
            return Err(format!(
                "P2SH script is too large, {} bytes is larger than {MAX_SCRIPT_ELEMENT_SIZE} bytes",
                script_size + 3
            ));
        }
        return Ok(Descriptor::Multi {
            threshold: thres,
            keys: providers,
            sorted,
        });
    }
    if func("sh", &mut e) {
        if !top {
            return Err("Can only have sh() at top level".into());
        }
        let inner = parse_script(&mut e, Context::P2sh, p, keys)?;
        if !e.is_empty() {
            return Err(String::new());
        }
        return Ok(Descriptor::Sh(Box::new(inner)));
    }
    if func("addr", &mut e) {
        if !top {
            return Err("Can only have addr() at top level".into());
        }
        return decode_destination(e, p)
            .map(Descriptor::Addr)
            .ok_or_else(|| "Address is not valid".into());
    }
    if func("raw", &mut e) {
        if !top {
            return Err("Can only have raw() at top level".into());
        }
        let script = parse_hex(e).ok_or("Raw script is not hex")?;
        return Ok(Descriptor::Raw(script));
    }
    if !top {
        return Err("A function is needed within P2SH".into());
    }
    Err(format!("'{e}' is not a valid descriptor function"))
}

/// `Parse(descriptor, out, error, require_checksum)`.
// Core: script/descriptor.cpp:1247-1255
fn parse(
    descriptor: &str,
    p: &KeyIoParams,
    keys: &mut Keys,
    require_checksum: bool,
) -> Result<Descriptor, String> {
    let (mut sp, _) = check_checksum(descriptor, require_checksum)?;
    let desc = parse_script(&mut sp, Context::Top, p, keys)?;
    if !sp.is_empty() {
        return Err(String::new());
    }
    Ok(desc)
}

/// `CScript() << data`, for data below `OP_PUSHDATA1` bytes.
fn push_data(script: &mut Vec<u8>, data: &[u8]) {
    debug_assert!(data.len() < 0x4c);
    script.push(data.len() as u8);
    script.extend_from_slice(data);
}

/// `CScript() << n` (`push_int64`) for 0 ≤ n ≤ 20.
fn push_small_int(script: &mut Vec<u8>, n: usize) {
    match n {
        0 => script.push(OP_0),
        1..=16 => script.push(OP_1 + n as u8 - 1),
        _ => push_data(script, &[n as u8]),
    }
}

/// `GetScriptForMultisig`: the threshold, each key, their count, then `OP_CHECKMULTISIG`.
// Core: script/standard.cpp:217-227
pub fn multisig_script(threshold: usize, pubkeys: &[Vec<u8>]) -> Vec<u8> {
    let mut s = Vec::new();
    push_small_int(&mut s, threshold);
    for k in pubkeys {
        push_data(&mut s, k);
    }
    push_small_int(&mut s, pubkeys.len());
    s.push(OP_CHECKMULTISIG);
    s
}

/// `GetScriptForRawPubKey`.
fn p2pk(pubkey: &[u8]) -> Vec<u8> {
    let mut s = Vec::with_capacity(pubkey.len() + 2);
    push_data(&mut s, pubkey);
    s.push(OP_CHECKSIG);
    s
}

impl Descriptor {
    /// The key expressions in order; a key's place is its index in the cache.
    fn keys(&self) -> &[PubkeyProvider] {
        match self {
            Descriptor::Addr(_) | Descriptor::Raw(_) => &[],
            Descriptor::Pk(k) | Descriptor::Pkh(k) | Descriptor::Combo(k) => {
                std::slice::from_ref(k)
            }
            Descriptor::Multi {
                keys,
                ..
            } => keys,
            Descriptor::Sh(inner) => inner.keys(),
        }
    }

    /// `ToStringHelper` without the checksum: `name(extra,keys...,subscript)`, onto `out`.
    /// `addr()` and `raw()` have no form with secrets.
    // Core: script/descriptor.cpp:588-614, 730, 754 and each descriptor's ToStringExtra
    fn write(&self, form: Form<'_>, p: &KeyIoParams, out: &mut String) -> Option<()> {
        let secret = matches!(form, Form::Secret(_));
        match self {
            Descriptor::Addr(_) | Descriptor::Raw(_) if secret => return None,
            Descriptor::Addr(dest) => *out += &format!("addr({}", encode_destination(dest, p)),
            Descriptor::Raw(script) => *out += &format!("raw({}", hex(script)),
            Descriptor::Pk(_) => *out += "pk(",
            Descriptor::Pkh(_) => *out += "pkh(",
            Descriptor::Combo(_) => *out += "combo(",
            Descriptor::Multi {
                threshold,
                sorted,
                ..
            } => {
                let name = if *sorted {
                    "sortedmulti"
                } else {
                    "multi"
                };
                *out += &format!("{name}({threshold},");
            }
            Descriptor::Sh(inner) => {
                *out += "sh(";
                inner.write(form, p, out)?;
                out.push(')');
                return Some(());
            }
        }
        for (index, key) in (0..).zip(self.keys()) {
            if index != 0 {
                out.push(',');
            }
            key.write(index, form, p, out)?;
        }
        out.push(')');
        Some(())
    }

    /// `ToString()` without its checksum.
    fn to_string_inner(&self, p: &KeyIoParams) -> String {
        let mut out = String::new();
        self.write(Form::Public, p, &mut out).expect("the public form needs no secret");
        out
    }

    /// `IsSolvable()`: false for `addr()` and `raw()`. An `sh()` asks its inner descriptor as
    /// Core's does, though neither parsing nor inference puts `addr()` or `raw()` below the top.
    // Core: script/descriptor.cpp:557-563, 723, 747
    fn is_solvable(&self) -> bool {
        match self {
            Descriptor::Addr(_) | Descriptor::Raw(_) => false,
            Descriptor::Sh(inner) => inner.is_solvable(),
            _ => true,
        }
    }

    fn is_range(&self) -> bool {
        self.keys().iter().any(PubkeyProvider::is_range)
    }

    /// `ExpandHelper(pos, ...)` then `MakeScripts`: `None` where a key does not derive. `out`
    /// gets each key's origin, `pkh()`'s and `combo()`'s public key, `sh()`'s subscript and
    /// `combo()`'s P2PKH script; all of a level's keys derive before any is recorded, and
    /// `out` is unchanged where a key does not derive. `ordered` gets the public key of each key
    /// expression, in their order.
    // Core: script/descriptor.cpp:659-692 and each descriptor's MakeScripts (714-855)
    fn expand(
        &self,
        pos: u32,
        source: &mut Source<'_>,
        out: &mut SigningProvider,
        ordered: &mut Vec<Vec<u8>>,
    ) -> Option<Vec<Vec<u8>>> {
        let mut derive = |providers: &[PubkeyProvider], out: &mut SigningProvider| {
            let entries = (0..)
                .zip(providers)
                .map(|(index, k)| k.pubkey(index, pos, source))
                .collect::<Option<Vec<_>>>()?;
            ordered.extend(entries.iter().map(|(pubkey, _)| pubkey.clone()));
            Some(
                entries
                    .into_iter()
                    .map(|(pubkey, origin)| {
                        out.add_origin(&pubkey, origin);
                        pubkey
                    })
                    .collect::<Vec<_>>(),
            )
        };
        let one = std::slice::from_ref;
        Some(match self {
            Descriptor::Addr(dest) => vec![dest.script()],
            Descriptor::Raw(script) => vec![script.clone()],
            Descriptor::Pk(k) => vec![p2pk(&derive(one(k), out)?[0])],
            Descriptor::Pkh(k) => {
                let pubkey = derive(one(k), out)?.swap_remove(0);
                let script = Destination::PkHash(hash160(&pubkey)).script();
                out.add_pubkey(pubkey);
                vec![script]
            }
            Descriptor::Multi {
                threshold,
                keys: providers,
                sorted,
            } => {
                let mut pubkeys = derive(providers, out)?;
                if *sorted {
                    pubkeys.sort();
                }
                vec![multisig_script(*threshold as usize, &pubkeys)]
            }
            Descriptor::Sh(inner) => {
                // Core expands the subscript into its own provider and merges it in on success.
                let mut sub_out = SigningProvider::default();
                let mut sub = inner.expand(pos, source, &mut sub_out, ordered)?;
                out.merge(sub_out);
                // Core reads `scripts[0]` unchecked.
                debug_assert_eq!(sub.len(), 1, "a sh() subscript is one script");
                let subscript = sub.swap_remove(0);
                let script = Destination::ScriptHash(hash160(&subscript)).script();
                out.add_script(subscript);
                vec![script]
            }
            Descriptor::Combo(k) => {
                let pubkey = derive(one(k), out)?.swap_remove(0);
                let mut scripts = vec![p2pk(&pubkey)];
                if pubkey.len() == 33 {
                    let p2pkh = Destination::PkHash(hash160(&pubkey)).script();
                    out.add_script(p2pkh.clone());
                    scripts.push(p2pkh.clone());
                    scripts.push(Destination::ScriptHash(hash160(&p2pkh)).script());
                }
                out.add_pubkey(pubkey);
                scripts
            }
        })
    }
}

/// What a descriptor gives at a position.
#[derive(Clone, Default)]
pub struct Expansion {
    /// More than one for `combo()`.
    pub scripts: Vec<Vec<u8>>,
    /// The public key of each key expression, in their order, which is not `sortedmulti()`'s.
    pub pubkeys: Vec<Vec<u8>>,
    /// What Core's `Expand` fills.
    pub provider: SigningProvider,
}

/// A parsed descriptor with the secrets its keys carried (`Parse`'s `FlatSigningProvider`).
pub struct ParsedDescriptor {
    desc: Descriptor,
    keys: Keys,
}

impl ParsedDescriptor {
    /// `Parse(descriptor, out, error, require_checksum)`: `Err` holds Core's error, possibly
    /// empty.
    // Core: script/descriptor.cpp:1247-1255
    pub fn parse(
        descriptor: &str,
        p: &KeyIoParams,
        require_checksum: bool,
    ) -> Result<ParsedDescriptor, String> {
        let mut keys = BTreeMap::new();
        let desc = parse(descriptor, p, &mut keys, require_checksum)?;
        Ok(ParsedDescriptor {
            desc,
            keys,
        })
    }

    /// `Descriptor::ToString()`: the public form with its checksum.
    // Core: script/descriptor.cpp:616-621
    pub fn to_string(&self, p: &KeyIoParams) -> String {
        add_checksum(self.desc.to_string_inner(p))
    }

    /// `DescriptorID`: the SHA-256 of [`to_string`](Self::to_string).
    // Core: script/descriptor.cpp:1271-1278
    pub fn id(&self, p: &KeyIoParams) -> [u8; 32] {
        sha256::Hash::hash(self.to_string(p).as_bytes()).to_byte_array()
    }

    /// `ToPrivateString(provider)`: the form with the secrets and its checksum, `None` when one
    /// is not here, or for `addr()` and `raw()`.
    // Core: script/descriptor.cpp:645-650, 730, 754
    pub fn to_secret_string(&self, p: &KeyIoParams) -> Option<Zeroizing<String>> {
        self.write_secret(Form::Secret(&self.keys), p)
    }

    /// The form with the secrets that are here, and the public keys where they are not.
    pub fn to_known_secret_string(&self, p: &KeyIoParams) -> Zeroizing<String> {
        self.write_secret(Form::Known(&self.keys), p).expect("this form needs no secret")
    }

    fn write_secret(&self, form: Form<'_>, p: &KeyIoParams) -> Option<Zeroizing<String>> {
        // A secret is no longer than its public key but for a character of Base58 rounding, so
        // this much room keeps the string from moving, which would leave a copy behind.
        let room = self.desc.to_string_inner(p).len() + 2 * self.desc.keys().len() + 9;
        let mut out = Zeroizing::new(String::with_capacity(room));
        self.desc.write(form, p, &mut out)?;
        let checksum = descriptor_checksum(&out).expect("a descriptor's own string");
        out.push('#');
        out.push_str(&checksum);
        debug_assert!(out.len() <= room);
        Some(out)
    }

    /// `ToNormalizedString(provider, cache)`: each extended key at its last hardened step, and
    /// `h` for every hardened step. That key comes from the cache if it is there, else from the
    /// secret; `None` with neither.
    // Core: script/descriptor.cpp:652-657
    pub fn to_normalized_string(
        &self,
        cache: Option<&DescriptorCache>,
        p: &KeyIoParams,
    ) -> Option<String> {
        let mut out = String::new();
        self.desc.write(Form::Normalized(&self.keys, cache), p, &mut out)?;
        Some(add_checksum(out))
    }

    pub fn is_range(&self) -> bool {
        self.desc.is_range()
    }

    /// `IsSingleType()`: whether each position gives one script.
    pub fn is_single_type(&self) -> bool {
        !matches!(self.desc, Descriptor::Combo(_))
    }

    /// Whether `GetOutputType()` gives a type, which is always Dash's one type. A bare
    /// multisig, and a `raw()` that is no address's script, have none.
    // Core: script/descriptor.cpp:710, 725-735, 749-761, 775, 791, 838, 868
    pub fn has_output_type(&self) -> bool {
        match &self.desc {
            Descriptor::Multi {
                ..
            } => false,
            Descriptor::Raw(script) => extract_destination(script).is_some(),
            _ => true,
        }
    }

    pub fn is_solvable(&self) -> bool {
        self.desc.is_solvable()
    }

    /// Whether any key was a WIF or an xprv (`provider.keys.size() > 0`).
    pub fn has_private_keys(&self) -> bool {
        !self.keys.is_empty()
    }

    /// Whether the secret of every key is here; false for a descriptor without keys.
    pub fn has_all_secrets(&self) -> bool {
        let keys = self.desc.keys();
        !keys.is_empty() && keys.iter().all(|k| self.keys.contains_key(&k.root_id()))
    }

    /// `keys.emplace(key.GetPubKey().GetID(), key)`: a secret the string did not carry, as a
    /// wallet adds the ones it stores.
    pub fn add_key(&mut self, key: Key) {
        self.keys.entry(hash160(&key.pubkey())).or_insert(key);
    }

    /// Takes the secrets out, by key id, for a caller that keeps them apart from the descriptor.
    pub fn take_keys(&mut self) -> BTreeMap<KeyId, Key> {
        std::mem::take(&mut self.keys)
    }

    /// The descriptor with the secrets `find` has for the ids of its keys: a constant key's own
    /// id, an extended key's root's. A key that has another id than it was asked for is left out.
    pub fn with_keys(&self, find: impl Fn(&KeyId) -> Option<Key>) -> ParsedDescriptor {
        let ids: BTreeSet<_> = self.desc.keys().iter().map(PubkeyProvider::root_id).collect();
        let keys = ids.into_iter().filter_map(|id| Some((id, find(&id)?)));
        ParsedDescriptor {
            desc: self.desc.clone(),
            keys: keys.filter(|(id, key)| hash160(&key.pubkey()) == *id).collect(),
        }
    }

    /// `Parse` into a provider other descriptors were parsed into: each derives with the secrets
    /// of all of them.
    pub fn share_keys(&mut self, provider: &mut SigningProvider) {
        self.keys.extend(provider.keys.iter().map(|(id, key)| (*id, key.clone())));
        provider.keys.clone_from(&self.keys);
    }

    /// `Expand(pos, ...)`: the scripts at `pos`, `None` where a key does not derive.
    pub fn expand(&self, pos: u32) -> Option<Vec<Vec<u8>>> {
        self.expand_into(pos, &mut SigningProvider::default())
    }

    /// `Expand(pos, provider, scripts, out)`: as [`expand`](Self::expand), filling `out`.
    // Core: script/descriptor.cpp:694-697
    pub fn expand_into(&self, pos: u32, out: &mut SigningProvider) -> Option<Vec<Vec<u8>>> {
        self.desc.expand(pos, &mut Source::Keys(&self.keys, None), out, &mut Vec::new())
    }

    /// `Expand(pos, provider, scripts, out, write_cache)`, putting in `cache` what
    /// [`expand_from_cache`](Self::expand_from_cache) needs. Where a key does not derive, the
    /// keys before it are in the cache.
    // Core: script/descriptor.cpp:694-697
    pub fn expand_and_cache(&self, pos: u32, cache: &mut DescriptorCache) -> Option<Expansion> {
        self.expansion(pos, &mut Source::Keys(&self.keys, Some(cache)))
    }

    /// `ExpandFromCache(pos, read_cache, scripts, out)`: without any secret, `None` where the
    /// cache lacks a key.
    // Core: script/descriptor.cpp:699-702
    pub fn expand_from_cache(&self, pos: u32, cache: &DescriptorCache) -> Option<Expansion> {
        self.expansion(pos, &mut Source::Cache(cache))
    }

    fn expansion(&self, pos: u32, source: &mut Source<'_>) -> Option<Expansion> {
        let mut out = Expansion::default();
        out.scripts = self.desc.expand(pos, source, &mut out.provider, &mut out.pubkeys)?;
        Some(out)
    }

    /// The keys at `pos` that a hardened last step gives, by key expression, as Core stores them.
    /// Core compares them whole as it loads a wallet, where a [`DescriptorCache`] has only their
    /// public keys. `None` without a secret, or where a key does not derive.
    // Core: script/descriptor.cpp:361-393, wallet/scriptpubkeyman.cpp:3084-3112
    pub fn hardened_xpubs(&self, pos: u32) -> Option<Vec<(u32, ExtPubKey)>> {
        (0..)
            .zip(self.desc.keys())
            .filter(|(_, key)| key.derive_type() == DeriveType::Hardened)
            .map(|(index, key)| Some((index, key.hardened_xpub(pos, &self.keys)?)))
            .collect()
    }

    /// Puts in `cache` the keys at `pos` that a hardened last step gave, from the
    /// [`pubkeys`](Expansion::pubkeys) of that position: the one part of the cache
    /// [`encode_xpubs`](DescriptorCache::encode_xpubs) leaves out. False, and `cache` as it was,
    /// when `pubkeys` is not one key per key expression, or such a key is no compressed key.
    pub fn restore_derived(
        &self,
        pos: u32,
        pubkeys: &[Vec<u8>],
        cache: &mut DescriptorCache,
    ) -> bool {
        let keys = self.desc.keys();
        if pubkeys.len() != keys.len() {
            return false;
        }
        let derived = (0..)
            .zip(keys.iter().zip(pubkeys))
            .filter(|(_, (key, _))| key.derive_type() == DeriveType::Hardened)
            .map(|(index, (_, pubkey))| {
                parse_fully_valid(pubkey).filter(|_| pubkey.len() == 33).map(|key| (index, key))
            })
            .collect::<Option<Vec<_>>>();
        for &(index, pubkey) in derived.iter().flatten() {
            cache.set_derived(index, pos, pubkey);
        }
        derived.is_some()
    }

    /// `ExpandPrivate(pos, provider, out)`: the signing keys at `pos`, each once, leaving out
    /// those whose secret is not here.
    // Core: script/descriptor.cpp:704-714
    pub fn signing_keys(&self, pos: u32) -> Vec<Key> {
        let mut seen = BTreeSet::new();
        self.desc
            .keys()
            .iter()
            .filter_map(|k| k.signing_key(pos, &self.keys))
            .filter(|key| seen.insert(hash160(&key.pubkey())))
            .collect()
    }
}

/// `InferDescriptor(GetScriptForDestination(ScriptHash(redeem)), keystore)` for a keystore that
/// holds only `redeem` (`createmultisig`'s `FillableSigningProvider`), as its `ToString()`.
/// createmultisig's redeem is always a multisig of at most 520 bytes, so only `sh(multi(...))`
/// is reached, or `addr()` when a hybrid key makes the multisig inference fail.
// Core: rpc/output_script.cpp:149-151; script/descriptor.cpp:1266-1269
pub fn infer_p2sh_descriptor(redeem: &[u8], p: &KeyIoParams) -> String {
    let mut keystore = SigningProvider::default();
    keystore.add_script(redeem.to_vec());
    infer_descriptor_with(&Destination::ScriptHash(hash160(redeem)).script(), &keystore, p)
}

/// `InferDescriptor(script, DUMMY_SIGNING_PROVIDER)->ToString()`, as `ScriptToUniv` prints a
/// script's `desc`: with no keys or scripts known, `pk()` and `multi()` of non-hybrid keys,
/// `addr()` for a script that is its destination's, else `raw()`.
// Core: script/descriptor.cpp:1266-1269; core_write.cpp:165
pub fn infer_descriptor(script: &[u8], p: &KeyIoParams) -> String {
    infer_descriptor_with(script, &SigningProvider::default(), p)
}

/// `InferDescriptor(script, provider)->ToString()`.
// Core: script/descriptor.cpp:1266-1269
pub fn infer_descriptor_with(script: &[u8], provider: &SigningProvider, p: &KeyIoParams) -> String {
    let desc = infer_script(script, Context::Top, provider).expect("the top level always infers");
    add_checksum(desc.to_string_inner(p))
}

/// `InferPubkey`: a constant key unless hybrid (`IsValidNonHybrid`), behind its origin where
/// the provider knows one (printed with `h`). Uncompressed keys are allowed in both of Dash's
/// contexts.
// Core: script/descriptor.cpp:1131-1147
fn infer_pubkey(pubkey: &[u8], provider: &SigningProvider) -> Option<PubkeyProvider> {
    if !matches!(pubkey.first(), Some(2..=4)) {
        return None;
    }
    let key = PubkeyProvider::Const(pubkey.to_vec());
    Some(match provider.origins.get(&hash160(pubkey)) {
        Some(origin) => PubkeyProvider::Origin {
            fingerprint: origin.fingerprint,
            path: origin.path.clone(),
            apostrophe: false,
            key: Box::new(key),
        },
        None => key,
    })
}

/// `InferScript` over `Solver`'s shapes: `pk()`; `pkh()` of a public key the provider knows;
/// `multi()`; at the top, `sh()` of a script the provider knows that infers below it; then
/// `addr()` or `raw()`.
// Core: script/descriptor.cpp:1149-1210
fn infer_script(script: &[u8], ctx: Context, provider: &SigningProvider) -> Option<Descriptor> {
    if let Some(key) = match_pay_to_pubkey(script)
        && let Some(key) = infer_pubkey(key, provider)
    {
        return Some(Descriptor::Pk(key));
    }
    if let Some(id) = match_pay_to_pubkey_hash(script)
        && let Some(pubkey) = provider.pubkeys.get(&id)
        && let Some(key) = infer_pubkey(pubkey, provider)
    {
        return Some(Descriptor::Pkh(key));
    }
    if let Some((threshold, pubkeys)) = match_multisig(script)
        && let Some(keys) = pubkeys.into_iter().map(|k| infer_pubkey(k, provider)).collect()
    {
        return Some(Descriptor::Multi {
            threshold,
            keys,
            sorted: false,
        });
    }
    if ctx == Context::Top
        && let Some(Destination::ScriptHash(id)) = extract_destination(script)
        && let Some(subscript) = provider.scripts.get(&id)
        && let Some(sub) = infer_script(subscript, Context::P2sh, provider)
    {
        return Some(Descriptor::Sh(Box::new(sub)));
    }
    if ctx != Context::Top {
        return None;
    }
    if let Some(dest) = extract_destination(script)
        && dest.script() == script
    {
        return Some(Descriptor::Addr(dest));
    }
    Some(Descriptor::Raw(script.to_vec()))
}

/// `MatchPayToPubkeyHash`: the key id of a P2PKH script (not of a P2PK one, whose destination
/// is a key hash too).
// Core: script/standard.cpp:39-46
fn match_pay_to_pubkey_hash(script: &[u8]) -> Option<[u8; 20]> {
    match extract_destination(script) {
        Some(Destination::PkHash(id)) if match_pay_to_pubkey(script).is_none() => Some(id),
        _ => None,
    }
}

/// `MatchMultisig`: the threshold, the validly sized keys (pushes of any form, as `GetOp` reads
/// them), their count (each count `OP_1`..`OP_16` or a minimal one-byte push of 17..20), then
/// `OP_CHECKMULTISIG`.
// Core: script/standard.cpp:53-113
pub fn match_multisig(script: &[u8]) -> Option<(u32, Vec<&[u8]>)> {
    let (&OP_CHECKMULTISIG, mut rest) = script.split_last()? else {
        return None;
    };
    let required = multisig_key_count(&mut rest)?;
    let mut keys = Vec::new();
    loop {
        let mut next = rest;
        match get_op(&mut next) {
            Some((_, key)) if valid_size(key) => keys.push(key),
            _ => break,
        }
        rest = next;
    }
    let n_keys = multisig_key_count(&mut rest)?;
    (rest.is_empty() && keys.len() == n_keys as usize && n_keys >= required)
        .then_some((required, keys))
}

/// `GetMultisigKeyCount` of the next op: `OP_1`..`OP_16`, or a minimal one-byte push of 17..20
/// (`IsValidMultisigKeyCount`).
// Core: script/standard.cpp:53-75
fn multisig_key_count(rest: &mut &[u8]) -> Option<u32> {
    let (n, tail) = match *rest {
        [op @ OP_1..=0x60, tail @ ..] => (u32::from(op - OP_1 + 1), tail),
        [1, n @ 17..=20, tail @ ..] => (u32::from(*n), tail),
        _ => return None,
    };
    *rest = tail;
    Some(n)
}

/// `HexStr`.
pub fn hex(bytes: &[u8]) -> String {
    bytes.to_lower_hex_string()
}

#[cfg(test)]
mod tests;
