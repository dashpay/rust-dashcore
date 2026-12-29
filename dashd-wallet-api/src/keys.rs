//! Lock state, secret keys, imports, descriptors and the HD chain.

use std::fmt;
use std::marker::PhantomData;

use bitcoin_hashes::hash160;
use dashd_lockedpool::{Secure, SecureBytes};
use secp256k1::{PublicKey, SecretKey};
use zeroize::{Zeroize as _, Zeroizing};

use crate::error::WalletError;
use crate::{KeyId, Script, WalletOps};

pub trait KeyOps {
    fn lock_state(&self) -> LockState;

    /// `EnsureWalletIsUnlocked` and its kin: whether the lock state allows `use_`, by [`KeyUse`]'s
    /// rule. Otherwise it is [`UnlockNeeded`](WalletError::UnlockNeeded) (-13), and
    /// [`KeypoolRanOut`](WalletError::KeypoolRanOut) (-12) for [`KeyUse::KeyPoolTopUp`].
    // Core: wallet/rpc/util.cpp:96
    fn require(&self, use_: KeyUse) -> Result<(), WalletError>;

    /// `nRelockTime`: 0 while locked.
    // Core: wallet/wallet.h:742
    fn unlocked_until(&self) -> i64;

    /// `GetSolvingProvider`: what is public about `script`, whether or not the wallet is locked
    /// or can spend it.
    // Core: wallet/wallet.cpp:4341
    fn solving_data(&self, script: &[u8]) -> Option<SolvingData>;

    /// `GetSigningProvider(script, include_private = true)` for the length of a call: `f` gets
    /// what is public about `scripts` and every secret key the wallet has for them, wiped when
    /// `f` returns or unwinds. Checks [`require`](Self::require) first when a script has a
    /// secret key in an encrypted wallet.
    // Core: wallet/scriptpubkeyman.cpp:2632
    fn with_signing_data(
        &self,
        scripts: &[&[u8]],
        use_: KeyUse,
        f: &mut dyn FnMut(&SigningData),
    ) -> Result<(), WalletError>;

    /// One secret key for the length of a call; Ok(false) when the wallet does not have it. When it
    /// does, [`require`](Self::require) comes first.
    fn with_key(
        &self,
        id: &KeyId,
        use_: KeyUse,
        f: &mut dyn FnMut(&WalletKey),
    ) -> Result<bool, WalletError>;

    /// `getPubKey`, with the key's origin.
    // Core: wallet/interfaces.cpp:236
    fn pubkey(&self, id: &KeyId) -> Option<PubKeyInfo>;

    /// `GetKeyOrigin`: a legacy wallet also has that of a key which it only meets in a multisig.
    // Core: wallet/scriptpubkeyman.cpp:1235
    fn key_origin(&self, id: &KeyId) -> Option<KeyOrigin> {
        self.pubkey(id)?.origin
    }

    /// `AddKeyPubKey` and the key's birth time, on a legacy wallet.
    // Core: wallet/scriptpubkeyman.cpp:866
    fn import_key(&mut self, key: &WalletKey, birth: Birth) -> Result<ImportOutcome, WalletError>;

    /// [`import_key`](Self::import_key) for many keys, all or nothing, on a legacy wallet. A wallet
    /// that never has secret keys refuses, also without a key.
    fn import_keys(
        &mut self,
        keys: &mut dyn Iterator<Item = (WalletKey, Birth)>,
    ) -> Result<Vec<ImportOutcome>, WalletError>;

    /// [`import_keys`](Self::import_keys) of keys whose birth is not known, when the wallet is taken
    /// to be as old as the block at `height`. A key keeps the time that the wallet has for it, and
    /// otherwise gets 0. The first key's time goes down to the block's, also without a key, until a
    /// load reads the times.
    // Core: wallet/rpc/backup.cpp:818
    fn import_keys_at(
        &mut self,
        keys: &mut dyn Iterator<Item = WalletKey>,
        height: i32,
    ) -> Result<Vec<ImportOutcome>, WalletError>;

    /// `AddCScript`, on a legacy wallet.
    // Core: wallet/scriptpubkeyman.cpp:1702
    fn add_redeem_script(&mut self, script: &[u8]) -> Result<(), WalletError>;

    /// `ImportScripts`, on a legacy wallet.
    // Core: wallet/wallet.cpp:1936
    fn import_scripts(&mut self, scripts: &[&[u8]], timestamp: i64) -> Result<(), WalletError>;

    /// `ImportPubKeys`, on a legacy wallet. The keys are valid ones, and only a wallet that never has
    /// secret keys takes them into its key pool.
    // Core: wallet/wallet.cpp:1956
    fn import_pubkeys(
        &mut self,
        keys: &[PubKeyInfo],
        add_keypool: bool,
        internal: bool,
        timestamp: i64,
    ) -> Result<(), WalletError>;

    /// `AddKeyOriginWithDB` on a legacy wallet: it replaces an origin that is there. That of a key
    /// that the wallet only meets in a multisig comes with [`solving_data`](Self::solving_data).
    /// (The fake ignores such a key.)
    // Core: wallet/scriptpubkeyman.cpp:1254
    fn set_key_origins(&mut self, origins: &[(KeyId, KeyOrigin)]) -> Result<(), WalletError>;

    /// `ImportScriptPubKeys`, on a legacy wallet; `label` is `None` where Core's `apply_label` is
    /// false.
    // Core: wallet/wallet.cpp:1966
    fn import_script_pubkeys(
        &mut self,
        label: Option<&str>,
        scripts: &[&[u8]],
        have_solving_data: bool,
        timestamp: i64,
    ) -> Result<(), WalletError>;

    /// `AddWalletDescriptor`, on a descriptor wallet. The text of `CanUpdateToWalletDescriptor`
    /// comes as [`WalletError::InvalidParameter`]. The command parses the descriptor first. Core's
    /// "Could not add descriptor '...'" comes as [`WalletError::Wallet`] without the quotes and
    /// what is in them, since an error must not have a secret key: the command adds them.
    // Core: wallet/wallet.cpp:4610, wallet/rpc/backup.cpp:1796
    fn import_descriptor(
        &mut self,
        descriptor: &DescriptorImport,
    ) -> Result<ImportOutcome, WalletError>;

    /// `listdescriptors`; `with_secrets` gives the forms with secret keys, and the mnemonic and
    /// its passphrase for a descriptor made from them. That needs [`KeyUse::Export`] and fails like
    /// [`require`](Self::require) before `f` is called.
    // Core: wallet/rpc/backup.cpp:1978
    fn descriptors(
        &self,
        with_secrets: bool,
        f: &mut dyn FnMut(&DescriptorInfo, Option<Mnemonic<'_>>),
    ) -> Result<(), WalletError>;

    /// `HaveWatchOnly`; false for a descriptor wallet.
    // Core: wallet/scriptpubkeyman.cpp:1058
    fn have_watch_only(&self) -> bool;

    /// `GetHDChain`: `None` when the wallet is not HD.
    // Core: wallet/scriptpubkeyman.cpp:1823
    fn hd_info(&self) -> Option<HdInfo>;

    /// `sethdseed`; a random seed when `None`. The texts and codes of its errors are Core's.
    // Core: wallet/rpc/wallet.cpp:862
    fn set_hd_seed(
        &mut self,
        seed: Option<&SecretBytes>,
        new_keypool: bool,
    ) -> Result<(), WalletError>;

    /// Runs `f` with the wallet unlocked by `passphrase`, and leaves it locked, also when `f` or the
    /// passphrase fails. The relock time stays as it is.
    ///
    /// Call it within [`with_no_unlocked_scan`](crate::Wallet::with_no_unlocked_scan), and let that
    /// scope return Ok: once the wallet is locked, a loose key from `f` can't be taken back.
    // Core: wallet/rpc/wallet.cpp:403-410
    fn with_passphrase(
        &mut self,
        passphrase: &SecretBytes,
        f: &mut dyn FnMut(&mut dyn WalletOps) -> Result<(), WalletError>,
    ) -> Result<(), WalletError>;

    /// `upgradetohd`; a random mnemonic when `None`.
    // Core: wallet/rpc/wallet.cpp:320
    fn upgrade_to_hd(
        &mut self,
        mnemonic: Option<&SecretBytes>,
        passphrase: Option<&SecretBytes>,
    ) -> Result<(), WalletError>;

    /// `IsHDEnabled`: a legacy wallet with an HD chain, or a descriptor wallet whose active
    /// descriptors all have a range.
    // Core: wallet/wallet.cpp:1752
    fn hd_enabled(&self) -> bool;

    /// `GetDecryptedHDChain` for the length of a call, under [`KeyUse::Export`]; Ok(false) when
    /// the wallet is not HD.
    // Core: wallet/scriptpubkeyman.cpp:493
    fn with_hd_secrets(&self, f: &mut dyn FnMut(&HdSecrets)) -> Result<bool, WalletError>;

    /// `dumpwallet`, on a legacy wallet and under [`KeyUse::Export`]: the keys by birth time and
    /// id, then the redeem scripts by script id.
    // Core: wallet/rpc/backup.cpp:932
    fn dump(&self, f: &mut dyn FnMut(DumpEntry<'_>)) -> Result<(), WalletError>;
}

/// A mnemonic and its passphrase.
pub type Mnemonic<'a> = (&'a SecretBytes, &'a SecretBytes);

/// `IsCrypted`, `IsLocked` and `fOnlyMixingAllowed` in one.
// Core: wallet/wallet.cpp:4191, :4204, wallet/wallet.h:327
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockState {
    Unencrypted,
    Locked,
    UnlockedMixingOnly,
    Unlocked,
}

/// What a secret key is wanted for. While the wallet is locked, every use fails. While it is
/// unlocked for mixing only, [`CoinJoin`](Self::CoinJoin) and
/// [`KeyPoolTopUp`](Self::KeyPoolTopUp) work and the rest fail. While it is unlocked or
/// unencrypted, all work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyUse {
    General,
    CoinJoin,
    KeyPoolTopUp,
    Export,
    MessageSign,
}

/// The public part of Core's `FlatSigningProvider`. A key whose origin the wallet does not know has
/// none.
// Core: script/signingprovider.h:47
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SolvingData {
    pub redeem_scripts: Vec<Script>,
    pub pubkeys: Vec<PubKeyInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PubKeyInfo {
    /// 33 or 65 bytes.
    pub pubkey: Vec<u8>,
    pub origin: Option<KeyOrigin>,
}

/// Core's `KeyOriginInfo`.
// Core: script/keyorigin.h:12
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyOrigin {
    pub fingerprint: [u8; 4],
    pub path: Vec<u32>,
}

/// What [`KeyOps::with_signing_data`] lends its closure.
#[derive(Debug)]
pub struct SigningData {
    pub public: SolvingData,
    keys: Vec<WalletKey>,
}

impl SigningData {
    pub fn new(public: SolvingData, keys: Vec<WalletKey>) -> SigningData {
        SigningData {
            public,
            keys,
        }
    }

    pub fn key(&self, id: &KeyId) -> Option<&WalletKey> {
        self.keys.iter().find(|key| key.key_id() == *id)
    }
}

/// Core's `CKey`: a valid secret key, in locked memory. It has no `Clone`, `Display` or serde and
/// stays on its thread, so nothing copies it by accident. [`secret`](Self::secret) is the one way
/// out: what it lends can be cloned and sent.
// Core: key.h:32
pub struct WalletKey {
    secret: Secure<32>,
    pubkey: Vec<u8>,
    _not_send: PhantomData<*const ()>,
}

impl WalletKey {
    /// `None` when `secret` is not a valid key.
    // Core: key.h:99
    pub fn new(secret: Secure<32>, compressed: bool) -> Option<WalletKey> {
        let mut bytes = *secret;
        let key = SecretKey::from_secret_bytes(bytes);
        bytes.zeroize();
        let mut key = key.ok()?;
        let public = PublicKey::from_secret_key(&key);
        key.non_secure_erase();
        let pubkey = if compressed {
            public.serialize().to_vec()
        } else {
            public.serialize_uncompressed().to_vec()
        };
        Some(WalletKey {
            secret,
            pubkey,
            _not_send: PhantomData,
        })
    }

    pub fn secret(&self) -> &Secure<32> {
        &self.secret
    }

    /// `IsCompressed`: how the public key is serialized.
    pub fn compressed(&self) -> bool {
        self.pubkey.len() == 33
    }

    /// `GetPubKey`, 33 or 65 bytes.
    pub fn pubkey(&self) -> &[u8] {
        &self.pubkey
    }

    /// `GetPubKey().GetID()`.
    pub fn key_id(&self) -> KeyId {
        hash160::Hash::hash(&self.pubkey).to_byte_array()
    }
}

impl fmt::Debug for WalletKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WalletKey(..)")
    }
}

/// Core's `SecureString`: a passphrase, a mnemonic or a seed, in the locked pool and wiped when
/// dropped. As in Core, the pool keeps pages that the system refuses to lock. It has no `Clone`, `Display` or serde; [`as_bytes`](Self::as_bytes) is the one way out.
// Core: support/allocators/secure.h:59
pub struct SecretBytes(Memory);

enum Memory {
    Pool(SecureBytes),
    Heap(Zeroizing<Vec<u8>>),
}

impl SecretBytes {
    /// Moves `bytes` to the locked pool and wipes the vector. What the pool has no chunk for,
    /// such as more than [`ARENA_SIZE`](dashd_lockedpool::ARENA_SIZE) bytes, stays in the vector,
    /// which can be swapped out, until it is wiped on drop. Core throws there.
    pub fn new(bytes: Vec<u8>) -> SecretBytes {
        let bytes = Zeroizing::new(bytes);
        SecretBytes(match SecureBytes::from_slice(&bytes) {
            Some(chunk) => Memory::Pool(chunk),
            None => Memory::Heap(bytes),
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        match &self.0 {
            Memory::Pool(bytes) => bytes,
            Memory::Heap(bytes) => bytes,
        }
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(..)")
    }
}

/// When a key or script was first used: how far back a rescan for it goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Birth {
    Genesis,
    Time(i64),
    Height(i32),
}

/// What an import changed, with the scripts now watched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportOutcome {
    Added(Vec<Script>),
    /// A watch-only entry became spendable.
    Upgraded(Vec<Script>),
    AlreadyPresent,
}

/// One entry of `importdescriptors`. It derives nothing and wipes `descriptor` on drop, since that
/// may contain secret keys.
// Core: wallet/rpc/backup.cpp:1681
pub struct DescriptorImport {
    /// With or without secret keys. The command refuses one without a checksum.
    pub descriptor: String,
    pub active: bool,
    pub internal: bool,
    /// The first index and the one after the last. A ranged descriptor always has it.
    pub range: Option<(i32, i32)>,
    /// Always set with a `range`. The command refuses one that is not in it.
    pub next_index: Option<i32>,
    pub timestamp: Birth,
    pub label: Option<String>,
}

impl Drop for DescriptorImport {
    fn drop(&mut self) {
        self.descriptor.zeroize();
    }
}

/// One entry of `listdescriptors`. It is not `Debug` and wipes `descriptor` on drop, since that may
/// contain secret keys. `Clone` and `PartialEq` are for tests, whose fake wallet keeps its
/// descriptors in this form.
// Core: wallet/rpc/backup.cpp:1978
#[derive(Clone, PartialEq, Eq)]
pub struct DescriptorInfo {
    pub descriptor: String,
    pub timestamp: i64,
    pub active: bool,
    /// `None` for a descriptor that is not active.
    pub internal: Option<bool>,
    /// The first index and the one after the last.
    pub range: Option<(i32, i32)>,
    pub next_index: Option<i32>,
    /// It is the wallet's CoinJoin descriptor.
    pub coinjoin: bool,
}

impl Drop for DescriptorInfo {
    fn drop(&mut self) {
        self.descriptor.zeroize();
    }
}

/// Core's `CHDChain`, without its secrets.
// Core: wallet/hdchain.h:23
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HdInfo {
    /// `GetID`, in memory order: `hdchainid` prints it reversed.
    pub chain_id: [u8; 32],
    /// By index; `None` for an account the chain does not have.
    pub accounts: Vec<Option<HdAccount>>,
}

/// The secrets of Core's `CHDChain`.
// Core: wallet/hdchain.h:23
#[derive(Debug)]
pub struct HdSecrets {
    pub seed: SecretBytes,
    /// Empty after `sethdseed`.
    pub mnemonic: SecretBytes,
    pub passphrase: SecretBytes,
}

/// One line of `dumpwallet`.
#[derive(Debug)]
pub enum DumpEntry<'a> {
    Key {
        id: KeyId,
        /// `None` when the wallet has no secret key for it.
        key: Option<&'a WalletKey>,
        birth: i64,
        in_pool: bool,
        /// The path of its origin.
        path: Option<&'a [u32]>,
    },
    Script {
        script: &'a [u8],
        created: Option<i64>,
    },
}

/// Core's `CHDAccount`.
// Core: wallet/hdchain.h:12
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HdAccount {
    pub external_index: u32,
    pub internal_index: u32,
}

#[cfg(test)]
mod tests {
    use dashd_lockedpool::ARENA_SIZE;

    use super::*;
    use crate::import::{KeyImport, PhraseImport, RootImport, SeedImport, WalletImport};
    use crate::loader::CreateOptions;

    /// Fails to compile when `$ty` implements any `$bound`: the call is then ambiguous.
    macro_rules! assert_not_impl {
        ($ty:ty: $($bound:path),+) => {$(
            const _: fn() = || {
                trait AmbiguousIfImpl<A> {
                    fn item() {}
                }
                impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
                struct Implemented;
                impl<T: ?Sized + $bound> AmbiguousIfImpl<Implemented> for T {}
                let _ = <$ty as AmbiguousIfImpl<_>>::item;
            };
        )+};
    }

    assert_not_impl!(WalletKey: Clone, fmt::Display, Send, Sync);
    assert_not_impl!(WalletKey: serde::Serialize, serde::de::DeserializeOwned);
    assert_not_impl!(SigningData: Clone, fmt::Display, Send, Sync);
    assert_not_impl!(SigningData: serde::Serialize, serde::de::DeserializeOwned);

    /// For the types that carry secrets and, unlike the two above, may cross threads.
    macro_rules! assert_no_copy {
        ($($ty:ty),+ $(,)?) => {$(
            assert_not_impl!($ty: Clone, fmt::Display);
            assert_not_impl!($ty: serde::Serialize, serde::de::DeserializeOwned);
        )+};
    }

    assert_no_copy!(
        SecretBytes,
        HdSecrets,
        DescriptorImport,
        KeyImport,
        WalletImport,
        SeedImport,
        RootImport,
        PhraseImport,
        CreateOptions,
    );
    assert_no_copy!(DumpEntry<'static>);
    assert_not_impl!(DumpEntry<'static>: Send, Sync);
    assert_not_impl!(DescriptorInfo: fmt::Debug, fmt::Display);
    assert_not_impl!(DescriptorInfo: serde::Serialize, serde::de::DeserializeOwned);

    const _: fn() = || {
        fn shared<T: Send + Sync>() {}
        shared::<SecretBytes>();
        shared::<HdSecrets>();
        shared::<DescriptorImport>();
        shared::<WalletImport>();
        shared::<CreateOptions>();
    };

    #[test]
    fn secret_bytes_live_in_the_locked_pool() {
        for len in [0, 20, ARENA_SIZE, ARENA_SIZE + 1] {
            let secret = SecretBytes::new(vec![7; len]);
            assert_eq!(secret.as_bytes(), vec![7; len]);
            assert_eq!(matches!(secret.0, Memory::Pool(_)), len <= ARENA_SIZE);
        }
    }

    #[test]
    fn secret_types_print_no_bytes() {
        let key = WalletKey::new(Secure::from_slice(&[7; 32]), true).unwrap();
        assert_eq!(format!("{key:?}"), "WalletKey(..)");
        assert_eq!(format!("{:?}", SecretBytes::new(vec![7; 4])), "SecretBytes(..)");
    }

    /// The key 1, whose public key is the curve's generator.
    #[test]
    fn a_wallet_key_has_its_public_key_and_refuses_an_invalid_secret() {
        let mut one = [0; 32];
        one[31] = 1;
        let compressed = WalletKey::new(Secure::from_slice(&one), true).unwrap();
        let full = WalletKey::new(Secure::from_slice(&one), false).unwrap();
        assert!(compressed.compressed() && !full.compressed());
        assert_eq!(compressed.pubkey()[1..], secp256k1::constants::GENERATOR_X);
        assert_eq!(full.pubkey()[1..33], secp256k1::constants::GENERATOR_X);

        let (id, other) = (compressed.key_id(), full.key_id());
        let data = SigningData::new(SolvingData::default(), vec![compressed]);
        assert_eq!(data.key(&id).unwrap().secret()[..], one);
        assert!(data.key(&other).is_none());

        assert!(WalletKey::new(Secure::zeroed(), true).is_none());
        assert!(WalletKey::new(Secure::from_slice(&[0xff; 32]), true).is_none());
    }
}
