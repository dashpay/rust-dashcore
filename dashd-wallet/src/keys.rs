//! The wallet's secret keys, which key-wallet holds. No other file of this crate names its types or
//! `dashcore`'s: a test searches for them.

use std::collections::{BTreeMap, HashSet};
use std::iter::once_with;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use dash_consensus::hash::sha256;
use dash_params::{ChainSetup, Network as Chain};
use dash_signing::key_io::{
    Destination, ExtKey, ExtPubKey, Key, KeyIoParams, encode_ext_pubkey, hash160,
};
use dash_signing::secret::{SecretBytes as KeyBytes, SecretMemory};
use dashd_lockedpool::Secure;
use dashd_random::{get_rand_bytes, get_strong_rand_bytes};
use dashd_wallet_api::{
    HdSecrets, KeyId, KeyUse, LockState, PhraseImport, Pool, SecretBytes, WalletError, WalletKey,
    flags,
};
use key_wallet::crypto::{
    self, CryptoError, KdfPolicy, RecordKind, SealedRecord, SecretUse, UnlockMode,
};
use key_wallet::dashcore::ecdsa::EcdsaSecretKey;
use key_wallet::dashcore::{PrivateKey, ScriptBuf};
use key_wallet::mnemonic::{
    DashCoreMnemonic, Mnemonic, MnemonicError, WalletMnemonic, core_check_passphrase, core_seed,
};
use key_wallet::wallet::WalletType;
use key_wallet::wallet::file::{EntryPart, EntrySecret, WalletParts};
use key_wallet::wallet::imported::ImportBirth;
use key_wallet::wallet::initialization::WalletAccountCreationOptions;
use key_wallet::{
    AccountCollection, ChildIndex, ChildNumber, DerivationPath, ExtendedPrivKey, ExtendedPubKey,
    Network, Passphrase, Wallet,
};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension as _, Row};
use zeroize::Zeroizing;

use crate::Result;
use crate::spk::registry::{Source, SourceId};
use crate::stored::{LoadError, read_rows};

/// The locked pool, for the secret keys that descriptors derive.
pub(crate) static KEY_MEMORY: SecretMemory = SecretMemory {
    key: || Box::new(Secure::<32>::zeroed()),
    hash: || Box::new(Secure::<64>::zeroed()),
};

/// The seed of a new wallet, as the node's options give it.
// Core: wallet/init.cpp:111-116
pub struct HdDefaults {
    /// `-usehd`, when it is set. Without it a new legacy wallet has an HD chain.
    pub use_hd: Option<bool>,
    /// `-hdseed`, when it is set: hex, for a legacy wallet.
    pub seed: Option<SecretBytes>,
    /// `-mnemonic`; when empty, the wallet gets a random one.
    pub mnemonic: SecretBytes,
    /// `-mnemonicpassphrase`.
    pub passphrase: SecretBytes,
    /// `-mnemonicbits`.
    pub mnemonic_bits: u32,
    /// `-allow-deprecated-long-mnemonics`.
    pub allow_long_passphrase: bool,
}

impl Default for HdDefaults {
    fn default() -> Self {
        HdDefaults {
            use_hd: None,
            seed: None,
            mnemonic: SecretBytes::new(Vec::new()),
            passphrase: SecretBytes::new(Vec::new()),
            mnemonic_bits: 128,
            allow_long_passphrase: false,
        }
    }
}

impl HdDefaults {
    // Core: wallet/wallet.cpp:415-423
    pub(crate) fn check_passphrase(&self) -> Result<()> {
        check_passphrase(self.passphrase.as_bytes(), self.allow_long_passphrase)
            .map_err(WalletError::Wallet)
    }
}

/// What Core says about a mnemonic passphrase that is too long for a new seed.
pub(crate) fn check_passphrase(
    passphrase: &[u8],
    allow_long: bool,
) -> std::result::Result<(), String> {
    core_check_passphrase(passphrase, allow_long).map_err(|e| e.to_string())
}

/// `MakeNewKey`: a new random key.
pub(crate) fn random_key() -> WalletKey {
    loop {
        let mut secret = Secure::<32>::zeroed();
        get_strong_rand_bytes(&mut secret);
        // None is for a number that is no key.
        if let Some(key) = WalletKey::new(secret, true) {
            return key;
        }
    }
}

/// The error of Core's function `place`.
pub(crate) fn invalid_mnemonic(place: &str) -> WalletError {
    WalletError::Misc(format!("{place}: invalid mnemonic"))
}

/// `given`, or a random mnemonic when that is empty.
fn mnemonic(given: &[u8], bits: u32) -> std::result::Result<DashCoreMnemonic, MnemonicError> {
    if !given.is_empty() {
        return DashCoreMnemonic::parse(given);
    }
    if !bits.is_multiple_of(32) || !(128..=256).contains(&bits) {
        return Err(MnemonicError::Bits(bits));
    }
    let mut entropy = Secure::<32>::zeroed();
    get_strong_rand_bytes(&mut entropy);
    DashCoreMnemonic::from_entropy(&entropy[..bits as usize / 8])
}

/// The seeds that the phrase of `secrets` makes, if they have one: by Core's rules, whose older
/// versions have taken some words that it refuses now, and by those of BIP39, which don't cut a long
/// passphrase.
fn seeds_of_phrase(secrets: &HdSecrets) -> impl Iterator<Item = Zeroizing<[u8; 64]>> {
    let (phrase, passphrase) = (secrets.mnemonic.as_bytes(), secrets.passphrase.as_bytes());
    let by_core = move || (!phrase.is_empty()).then(|| core_seed(phrase, passphrase));
    let by_bip39 = move || {
        let phrase = Mnemonic::from_phrase(std::str::from_utf8(phrase).ok()?).ok()?;
        Some(phrase.to_seed(std::str::from_utf8(passphrase).ok()?))
    };
    once_with(by_core).chain(once_with(by_bip39)).flatten()
}

/// A random mnemonic of `bits` bits, without a passphrase. `None` is for a number of bits that no
/// mnemonic has.
// Core: wallet/bip39.cpp:28
pub fn new_phrase(bits: u32) -> Option<PhraseImport> {
    Some(PhraseImport {
        mnemonic: SecretBytes::new(mnemonic(&[], bits).ok()?.phrase().expose().to_vec()),
        passphrase: SecretBytes::new(Vec::new()),
    })
}

fn network(params: &ChainSetup) -> Network {
    match params.network {
        Chain::Main => Network::Mainnet,
        Chain::Testnet3 => Network::Testnet,
        Chain::Devnet => Network::Devnet,
        Chain::Regtest => Network::Regtest,
    }
}

fn xpub(key: &ExtendedPubKey) -> Option<ExtPubKey> {
    let bytes = key.encode_32();
    ExtPubKey::decode(bytes[4..].try_into().expect("74 bytes after the version"))
}

/// What a wallet without a seed had in its place.
pub(crate) struct NoRoot(key_wallet::wallet::encryption::ReplacedRoot);

/// The [`RecordKind::Application`] of a descriptor's secret key.
const DESCRIPTOR_KEY: u8 = 128;

/// That of the [`HdSecrets`] that the keystore does not have itself.
const HD_SECRETS: u8 = 129;

/// What one derivation of the key from a passphrase takes at least, where the coins are worth
/// something to somebody.
const KDF_TIME: Duration = Duration::from_millis(500);

type Measure = fn(crypto::KdfParams) -> std::result::Result<Duration, CryptoError>;

/// How the key is derived from a wallet's passphrase.
pub(crate) struct Kdf {
    policy: KdfPolicy,
    /// How long one derivation takes, where what is written is made to take [`KDF_TIME`].
    measure: Option<Measure>,
    writes: OnceLock<KdfPolicy>,
}

impl Kdf {
    pub fn new(params: &ChainSetup) -> Kdf {
        #[cfg(not(test))]
        let policy = KdfPolicy::desktop();
        #[cfg(test)]
        let policy = KdfPolicy::allow_weak_for_tests();
        Kdf {
            policy,
            measure: matches!(params.network, Chain::Main | Chain::Testnet3)
                .then_some(on_this_machine),
            writes: OnceLock::new(),
        }
    }

    /// One that costs nothing and protects nothing, for wallets that nobody keeps.
    #[cfg(any(test, feature = "damage"))]
    pub fn weak() -> Kdf {
        Kdf {
            policy: KdfPolicy::allow_weak_for_tests(),
            measure: None,
            writes: OnceLock::new(),
        }
    }

    /// The one of the program itself, for a wallet that it wrote.
    #[cfg(test)]
    pub fn released() -> Kdf {
        Kdf {
            policy: KdfPolicy::desktop(),
            measure: None,
            writes: OnceLock::new(),
        }
    }

    /// A policy that writes more than [`new`](Self::new)'s, and rewrites what that one wrote.
    #[cfg(test)]
    pub fn stronger() -> Kdf {
        let floor = crypto::KdfParams {
            t: 2,
            ..crypto::KdfParams::TEST
        };
        Kdf {
            policy: KdfPolicy::weak_for_tests(floor),
            measure: None,
            writes: OnceLock::new(),
        }
    }

    /// One that measures a machine on which each pass takes 10 ms.
    #[cfg(test)]
    pub fn calibrating() -> Kdf {
        Kdf {
            policy: KdfPolicy::allow_weak_for_tests(),
            measure: Some(|params| {
                KdfPolicy::run_once(params).map(|()| Duration::from_millis(10) * params.t)
            }),
            writes: OnceLock::new(),
        }
    }

    /// Measures this machine, the first time where that is wanted. It takes seconds, so it comes
    /// before any lock.
    pub fn calibrate(&self) {
        self.writes.get_or_init(|| {
            let measured = self.measure.map(|measure| self.policy.calibrate(KDF_TIME, measure));
            // Without the memory for one run, the write that follows fails too.
            measured.and_then(|policy| policy.ok()).unwrap_or(self.policy)
        });
    }

    fn writes(&self) -> &KdfPolicy {
        self.writes.get().unwrap_or(&self.policy)
    }
}

fn on_this_machine(params: crypto::KdfParams) -> std::result::Result<Duration, CryptoError> {
    let start = Instant::now();
    KdfPolicy::run_once(params)?;
    Ok(start.elapsed())
}

/// A secret key that was imported with a descriptor, in the form of the wallet's lock state.
#[derive(Clone)]
pub(crate) enum DescriptorKey {
    Plain(Key),
    Sealed {
        pubkey: Vec<u8>,
        record: SealedRecord,
    },
}

impl DescriptorKey {
    pub fn pubkey(&self) -> Vec<u8> {
        match self {
            DescriptorKey::Plain(key) => key.pubkey(),
            DescriptorKey::Sealed {
                pubkey,
                ..
            } => pubkey.clone(),
        }
    }

    /// The columns `secret` and `record` of its row, of which one is null.
    pub fn columns(&self) -> (Option<&[u8]>, Option<&[u8]>) {
        match self {
            DescriptorKey::Plain(key) => (Some(key.secret.bytes()), None),
            DescriptorKey::Sealed {
                record,
                ..
            } => (None, Some(record.as_bytes())),
        }
    }
}

/// The id of a descriptor key's record. key-wallet binds the record to it, so that one row's
/// record does not open in another row.
fn record_id(source: &SourceId, pubkey: &[u8]) -> [u8; 32] {
    sha256(&[source, pubkey].concat())
}

/// The key of `pubkey`, if `secret` is its.
pub(crate) fn key_of(secret: &[u8], pubkey: &[u8]) -> Option<Key> {
    let key = Key {
        secret: KeyBytes::new(secret.try_into().ok()?, &KEY_MEMORY)?,
        compressed: pubkey.len() == 33,
    };
    (key.pubkey() == pubkey).then_some(key)
}

fn secret_use(use_: KeyUse) -> SecretUse {
    match use_ {
        KeyUse::General => SecretUse::General,
        KeyUse::CoinJoin => SecretUse::CoinJoin,
        KeyUse::KeyPoolTopUp => SecretUse::KeyPoolTopUp,
        KeyUse::Export => SecretUse::Export,
        KeyUse::MessageSign => SecretUse::MessageSign,
    }
}

/// Why a wallet was not unlocked, or its passphrase not changed.
pub(crate) enum UnlockError {
    WrongPassphrase,
    /// The passphrase is right, and the file is not what it was encrypted as.
    Corrupt,
    Other(String),
}

impl From<CryptoError> for UnlockError {
    fn from(error: CryptoError) -> Self {
        match error {
            CryptoError::IncorrectPassphrase => UnlockError::WrongPassphrase,
            CryptoError::Corrupt | CryptoError::Tampered(_) => UnlockError::Corrupt,
            other => UnlockError::Other(other.to_string()),
        }
    }
}

/// The keystore's row with another passphrase, for [`Keystore::accept`].
pub(crate) struct NewPassphrase(Keystore);

impl NewPassphrase {
    pub fn write(&self, conn: &Connection) -> rusqlite::Result<()> {
        write_core(&self.0.wallet, conn)
    }
}

fn core_part_of(wallet: &Wallet) -> rusqlite::Result<Zeroizing<Vec<u8>>> {
    // key-wallet's own error stays here: nothing says that it has no key data.
    wallet.core_part().map(Zeroizing::new).map_err(|_| {
        rusqlite::Error::ToSqlConversionFailure("the keystore cannot be encoded".into())
    })
}

fn write_core(wallet: &Wallet, conn: &Connection) -> rusqlite::Result<()> {
    let core = core_part_of(wallet)?;
    conn.execute("INSERT OR REPLACE INTO keystore (id, core) VALUES (1, ?1)", (&core[..],))
        .map(drop)
}

pub(crate) struct Keystore {
    wallet: Wallet,
    /// The master key, for a wallet with a seed.
    master: Option<(KeyId, ExtPubKey)>,
    /// `m_map_keys` and `m_map_crypted_keys` of the imported descriptors.
    imported: BTreeMap<(SourceId, KeyId), DescriptorKey>,
    /// Whether an encrypted wallet's keys have been compared with its descriptors, which takes an
    /// unlock.
    pub checked: bool,
}

impl Keystore {
    fn of(wallet: Wallet) -> Option<Keystore> {
        let master = match wallet.root_extended_pub_key() {
            Ok(root) => {
                let key = xpub(&root.to_extended_pub_key(wallet.network))?;
                Some((hash160(&key.pubkey.serialize()), key))
            }
            Err(_) => None,
        };
        Some(Keystore {
            wallet,
            master,
            imported: BTreeMap::new(),
            checked: false,
        })
    }

    /// The keystore of a new wallet that has no seed, and never a secret key if `watch_only`.
    pub fn empty(watch_only: bool, params: &ChainSetup) -> Keystore {
        let mut id = [0; 32];
        get_rand_bytes(&mut id);
        let network = network(params);
        Keystore {
            wallet: if watch_only {
                Wallet::new_watch_only(network, id, AccountCollection::new())
            } else {
                Wallet::new_seedless_with_id(network, id)
            },
            master: None,
            imported: BTreeMap::new(),
            checked: false,
        }
    }

    /// The keys of this wallet, which has no seed, with that of a mnemonic, or of a random one
    /// when it is empty. `None` when Core refuses the mnemonic.
    /// [`check_passphrase`](HdDefaults::check_passphrase) comes first.
    // Core: wallet/wallet.cpp:4465-4483, wallet/hdchain.cpp:62
    pub fn with_mnemonic(&self, given: &[u8], passphrase: &[u8], bits: u32) -> Option<Keystore> {
        self.with_loose_keys(Wallet::from_mnemonic_with_passphrase(
            WalletMnemonic::DashCore(mnemonic(given, bits).ok()?),
            Passphrase::from_slice(passphrase),
            self.wallet.network,
            accounts(),
        ))
    }

    /// The same with a seed of any length. Only its master key is kept: the caller stores the seed
    /// with [`write_secrets`](Self::write_secrets).
    // Core: wallet/hdchain.cpp:127
    pub fn with_seed(&self, seed: &[u8]) -> Option<Keystore> {
        let master = ExtKey::from_seed(seed, &KEY_MEMORY)?;
        let chain_code =
            master.neuter().encode()[9..41].try_into().expect("a chain code has 32 bytes");
        self.with_master(master.secret.bytes(), chain_code)
    }

    /// The same with each master key that `secrets` make, and what makes it: the seed, and the phrase,
    /// which can have been stored beside a seed that is not its own.
    fn roots_of(&self, secrets: &HdSecrets) -> impl Iterator<Item = (Keystore, &'static str)> {
        let seed = || {
            let seed = Some(secrets.seed.as_bytes()).filter(|seed| !seed.is_empty())?;
            Some((self.with_seed(seed)?, "seed"))
        };
        let phrase = || Some((self.with_phrase_of(secrets)?, "recovery phrase"));
        once_with(seed).chain(once_with(phrase)).flatten()
    }

    /// Those that the phrase makes without a check of its words, which a damaged one passes too: they
    /// are of use only if the master key is known.
    fn unchecked_roots_of(
        &self,
        secrets: &HdSecrets,
    ) -> impl Iterator<Item = (Keystore, &'static str)> {
        let seeds = seeds_of_phrase(secrets);
        seeds.filter_map(|seed| Some((self.with_seed(&seed[..])?, "recovery phrase")))
    }

    fn with_phrase_of(&self, secrets: &HdSecrets) -> Option<Keystore> {
        let HdSecrets {
            mnemonic,
            passphrase,
            ..
        } = secrets;
        if mnemonic.as_bytes().is_empty() {
            return None;
        }
        self.with_mnemonic(mnemonic.as_bytes(), passphrase.as_bytes(), 0)
    }

    /// Of stored secrets, those of this master key. One of the seed and the phrase can be damaged. An
    /// empty seed says nothing of the master key.
    fn fitting(&self, secrets: HdSecrets) -> Option<HdSecrets> {
        let fits = match secrets.seed.as_bytes() {
            [] => self.master.is_some(),
            seed => self.is_from_seed(seed),
        };
        if fits {
            return Some(secrets);
        }
        let seed = seeds_of_phrase(&secrets).find(|seed| self.is_from_seed(&seed[..]))?;
        Some(HdSecrets {
            seed: SecretBytes::new(seed.to_vec()),
            ..secrets
        })
    }

    /// The ID that key-wallet gives a wallet with this master key.
    fn root_id(&self) -> Option<[u8; 32]> {
        let root = self.wallet.root_extended_pub_key().ok()?;
        let network = Some(self.wallet.network);
        Some(Wallet::compute_wallet_id_from_root_extended_pub_key(&root, network))
    }

    /// The same with a master key, `None` when that is not valid. The caller writes what is known of
    /// where it came from, also when that is nothing.
    pub fn with_master(&self, secret: &[u8; 32], chain_code: [u8; 32]) -> Option<Keystore> {
        let master = ExtendedPrivKey {
            network: self.wallet.network,
            depth: 0,
            parent_fingerprint: Default::default(),
            child_number: ChildNumber::from(0),
            private_key: EcdsaSecretKey::from_bytes(secret).ok()?,
            chain_code: chain_code.into(),
        };
        self.with_loose_keys(Wallet::from_extended_key(master, accounts()))
    }

    /// `new` with the imported keys of this wallet, loose ones and those of descriptors. An
    /// encrypted wallet keeps them: see [`take_root`](Self::take_root).
    fn with_loose_keys(&self, new: key_wallet::Result<Wallet>) -> Option<Keystore> {
        if self.lock_state() != LockState::Unencrypted {
            return Keystore::of(new.ok()?);
        }
        // The new wallet's part has its mnemonic: nothing may fail once it is there.
        let entries = self.wallet.entry_parts().ok()?;
        let parts = WalletParts {
            core: new.ok()?.core_part().ok()?,
            entries,
        };
        let mut keys = Wallet::from_parts(parts).ok().and_then(Keystore::of)?;
        keys.imported.clone_from(&self.imported);
        Some(keys)
    }

    /// Gives this encrypted wallet, which is unlocked and has no seed, that of `new`.
    pub fn take_root(&mut self, mut new: Keystore) -> Option<NoRoot> {
        new.wallet.accounts = AccountCollection::new();
        let old = self.wallet.upgrade_to_hd_unlocked(new.wallet, accounts()).ok()?;
        self.master = new.master;
        Some(NoRoot(old))
    }

    /// Takes the seed away again, once the loose keys are those from before it.
    pub fn take_back_root(&mut self, old: NoRoot) {
        self.wallet.take_back_root(old.0).expect("an encrypted wallet");
        self.master = None;
    }

    /// A copy, which is locked when the wallet is encrypted.
    pub fn locked_copy(&self) -> Keystore {
        Keystore {
            wallet: self.wallet.clone(),
            master: self.master,
            imported: self.imported.clone(),
            checked: self.checked,
        }
    }

    #[cfg(test)]
    pub fn swap_accounts(&mut self, other: &mut Keystore) {
        std::mem::swap(&mut self.wallet.accounts, &mut other.wallet.accounts);
    }

    pub fn write(&self, conn: &Connection) -> rusqlite::Result<()> {
        write_core(&self.wallet, conn)
    }

    pub fn read(conn: &Connection, wallet_flags: u64) -> std::result::Result<Keystore, LoadError> {
        let wallet = read_core(conn)?;
        let keys = wallet.ok().and_then(Keystore::of).ok_or(LoadError::Corrupt)?;
        if keys.is_watch_only() != (wallet_flags & flags::DISABLE_PRIVATE_KEYS != 0) {
            return Err(LoadError::Corrupt);
        }
        Ok(keys)
    }

    /// The master key's public half: `None` for a wallet without a seed.
    pub fn master(&self) -> Option<&ExtPubKey> {
        self.master.as_ref().map(|(_, key)| key)
    }

    /// Whether it has a secret key, open or not.
    pub fn has_any(&self) -> bool {
        self.master.is_some() || !self.imported.is_empty() || self.loose_pubkeys().next().is_some()
    }

    /// Whether it never has secret keys.
    pub fn is_watch_only(&self) -> bool {
        matches!(self.wallet.wallet_type, WalletType::WatchOnly)
    }

    /// Whether the master key is that of `seed`.
    pub fn is_from_seed(&self, seed: &[u8]) -> bool {
        let master = ExtKey::from_seed(seed, &KEY_MEMORY).map(|key| key.neuter().encode());
        master.is_some() && master == self.master().map(ExtPubKey::encode)
    }

    /// Whether the phrase of `secrets`, if they have one, makes the master key.
    fn is_from_phrase(&self, secrets: &HdSecrets) -> bool {
        let has_none =
            secrets.mnemonic.as_bytes().is_empty() && secrets.passphrase.as_bytes().is_empty();
        has_none || seeds_of_phrase(secrets).any(|seed| self.is_from_seed(&seed[..]))
    }

    /// The account that the keys of one of the wallet's own pools are in.
    pub fn account(&self, pool: Pool) -> Option<ExtPubKey> {
        let account = match pool {
            Pool::External | Pool::Internal => self.wallet.get_bip44_account(ChildIndex::ZERO),
            Pool::CoinJoin => self.wallet.get_coinjoin_account(ChildIndex::ZERO),
        }?;
        xpub(&account.account_xpub)
    }

    pub fn lock_state(&self) -> LockState {
        match self.wallet.lock_state() {
            crypto::LockState::Unencrypted => LockState::Unencrypted,
            crypto::LockState::Locked => LockState::Locked,
            crypto::LockState::UnlockedMixingOnly => LockState::UnlockedMixingOnly,
            crypto::LockState::Unlocked => LockState::Unlocked,
        }
    }

    /// `EnsureWalletIsUnlocked`.
    // Core: wallet/rpc/util.cpp:96, wallet/scriptpubkeyman.cpp:308
    pub fn require(&self, use_: KeyUse) -> Result<()> {
        self.wallet.require(secret_use(use_)).map_err(|_| match use_ {
            KeyUse::KeyPoolTopUp => WalletError::KeypoolRanOut(
                "Error: Keypool ran out, please call keypoolrefill first".into(),
            ),
            _ => WalletError::UnlockNeeded(
                "Error: Please enter the wallet passphrase with walletpassphrase first.".into(),
            ),
        })
    }

    /// The secret keys that `source` has, for [`FindKey`](crate::spk::descriptor::FindKey): none
    /// when the lock state does not allow `use_`. As in Core, a descriptor doesn't use the keys of
    /// another one.
    pub fn of_source<'a>(
        &'a self,
        source: &Source,
        use_: KeyUse,
    ) -> impl Fn(&KeyId) -> Option<Key> + use<'a> {
        let (own, source) = (source.own.is_some(), *source.descriptor.id());
        move |id| match own {
            true => self.master_key(id, use_),
            false => self.open_key(&source, self.imported.get(&(source, *id))?, use_),
        }
    }

    /// Whether `source` has the secret key `id`, also while the wallet is locked.
    pub fn has_key(&self, source: &Source, id: &KeyId) -> bool {
        match source.own {
            Some(_) => self.master.as_ref().is_some_and(|(master, _)| master == id),
            None => self.imported.contains_key(&(*source.descriptor.id(), *id)),
        }
    }

    /// Whether `source` has the wallet's own root key, chain code included, also when it was
    /// imported.
    pub fn is_of_root(&self, source: &Source, io: &KeyIoParams) -> bool {
        source.own.is_some()
            || self.master.as_ref().is_some_and(|(id, root)| {
                self.has_key(source, id)
                    && source.descriptor.text().contains(&encode_ext_pubkey(root, io))
            })
    }

    fn open_key(&self, source: &SourceId, key: &DescriptorKey, use_: KeyUse) -> Option<Key> {
        let (pubkey, record) = match key {
            DescriptorKey::Plain(key) => return Some(key.clone()),
            DescriptorKey::Sealed {
                pubkey,
                record,
            } => (pubkey, record),
        };
        // key-wallet leaves both to us.
        if record.kind() != RecordKind::Application(DESCRIPTOR_KEY)
            || *record.id() != record_id(source, pubkey)
        {
            return None;
        }
        key_of(&self.wallet.open_record(record, secret_use(use_)).ok()?, pubkey)
    }

    /// Whether every key that was imported with a descriptor opens. The wallet is unlocked, at
    /// least for mixing.
    pub fn imported_keys_open(&self) -> bool {
        let mut keys = self.imported.iter();
        keys.all(|((source, _), key)| self.open_key(source, key, KeyUse::KeyPoolTopUp).is_some())
    }

    /// `key` as this wallet keeps it. An encrypted wallet has to be unlocked.
    pub fn seal(&self, source: &SourceId, key: Key) -> Result<DescriptorKey> {
        if self.lock_state() == LockState::Unencrypted {
            return Ok(DescriptorKey::Plain(key));
        }
        self.require(KeyUse::General)?;
        seal(&self.wallet, source, &key)
            .map_err(|e| WalletError::Wallet(format!("Error: Cannot encrypt a key: {e}")))
    }

    /// `HavePrivateKeys`.
    pub fn has_keys(&self, source: &Source) -> bool {
        match source.own {
            Some(_) => self.master.is_some(),
            None => self.imported_ids(source.descriptor.id()).next().is_some(),
        }
    }

    /// The ids of the keys that were imported with a descriptor.
    pub fn imported_ids(&self, source: &SourceId) -> impl Iterator<Item = &KeyId> {
        self.imported_of(source).map(|(id, _)| id)
    }

    /// The keys that were imported with a descriptor.
    pub fn imported_of(&self, source: &SourceId) -> impl Iterator<Item = (&KeyId, &DescriptorKey)> {
        let keys = self.imported.range((*source, [0; 20])..=(*source, [0xff; 20]));
        keys.map(|((_, id), key)| (id, key))
    }

    pub fn imported_count(&self) -> usize {
        self.imported.len()
    }

    /// Takes a key that was imported with a descriptor.
    pub fn insert(&mut self, source: SourceId, id: KeyId, key: DescriptorKey) {
        self.imported.insert((source, id), key);
    }

    /// Takes a key from its row. False when it is not the key `id`, or is not in the form that
    /// the wallet's keys have.
    pub fn insert_row(
        &mut self,
        source: SourceId,
        id: KeyId,
        pubkey: Vec<u8>,
        columns: (Option<&[u8]>, Option<&[u8]>),
    ) -> bool {
        let encrypted = self.lock_state() != LockState::Unencrypted;
        let key = match columns {
            (Some(secret), None) if !encrypted => key_of(secret, &pubkey).map(DescriptorKey::Plain),
            (None, Some(record)) if encrypted => {
                SealedRecord::decode(record).ok().map(|record| DescriptorKey::Sealed {
                    pubkey: pubkey.clone(),
                    record,
                })
            }
            _ => None,
        };
        let Some(key) = key.filter(|_| hash160(&pubkey) == id) else {
            return false;
        };
        self.insert(source, id, key);
        true
    }

    /// Whether a row of `sealed`, with the source, the id and the public key of `name`, has the key
    /// or the seed that it says. Of a sealed one only its name can be told.
    fn is_row(&self, name: (&[u8], &[u8], &[u8]), columns: (Option<&[u8]>, Option<&[u8]>)) -> bool {
        let encrypted = self.lock_state() != LockState::Unencrypted;
        let (source, id, pubkey) = name;
        let source = SourceId::try_from(source).ok();
        let is_seed = name == (&[], &[], &[]);
        if !is_seed && (source.is_none() || hash160(pubkey)[..] != *id) {
            return false;
        }
        match columns {
            (Some(secrets), None) if !encrypted && is_seed => {
                decode_secrets(secrets).is_some_and(|secrets| {
                    let seed = secrets.seed.as_bytes();
                    seed.is_empty() || self.is_from_seed(seed)
                })
            }
            (Some(secret), None) if !encrypted => key_of(secret, pubkey).is_some(),
            (None, Some(record)) if encrypted => SealedRecord::decode(record).is_ok_and(|record| {
                let (kind, id) = match source {
                    Some(source) => (DESCRIPTOR_KEY, record_id(&source, pubkey)),
                    None => (HD_SECRETS, [0; 32]),
                };
                record.kind() == RecordKind::Application(kind) && *record.id() == id
            }),
            _ => false,
        }
    }

    /// The keys that were imported with descriptors, for the rows of a new file.
    pub fn imported(&self) -> impl Iterator<Item = (&SourceId, &KeyId, &DescriptorKey)> {
        self.imported.iter().map(|((source, id), key)| (source, id, key))
    }

    pub fn remove(&mut self, source: SourceId, id: KeyId) {
        self.imported.remove(&(source, id));
    }

    /// The one secret key that the wallet has of its own: its descriptors derive the others from
    /// it.
    pub fn master_key(&self, id: &KeyId, use_: KeyUse) -> Option<Key> {
        self.master.as_ref().filter(|(master, _)| master == id)?;
        let master = self.wallet.root_key_for(secret_use(use_)).ok()?;
        Some(Key {
            secret: KeyBytes::new(&Zeroizing::new(master.private_key.to_bytes()), &KEY_MEMORY)?,
            compressed: true,
        })
    }

    /// The public key at a path from the master key.
    pub fn derived_xpub(&self, path: &[u32], use_: KeyUse) -> Option<ExtPubKey> {
        xpub(&ExtendedPubKey::from_priv(&self.derived(path, use_)?))
    }

    /// The secret key at a path from the master key.
    pub fn derived_key(&self, path: &[u32], use_: KeyUse) -> Option<WalletKey> {
        let key = self.derived(path, use_)?;
        WalletKey::new(Secure::from_slice(&Zeroizing::new(key.private_key.to_bytes())[..]), true)
    }

    fn derived(&self, path: &[u32], use_: KeyUse) -> Option<ExtendedPrivKey> {
        let path: Vec<_> = path.iter().map(|step| ChildNumber::from(*step)).collect();
        let master = self.wallet.root_key_for(secret_use(use_)).ok()?;
        master.derive_priv(&DerivationPath::from(path)).ok()
    }

    /// The public keys of the loose keys.
    pub fn loose_pubkeys(&self) -> impl Iterator<Item = Vec<u8>> {
        self.wallet.imported().entries().filter_map(|entry| Some(entry.pubkey()?.to_bytes()))
    }

    /// Whether the loose keys are those of `scripts`. Each has to open, unless they are sealed.
    fn has_loose(&self, scripts: &HashSet<Vec<u8>>) -> bool {
        let encrypted = self.lock_state() != LockState::Unencrypted;
        let ids: Vec<_> = self.loose_pubkeys().map(|pubkey| hash160(&pubkey)).collect();
        let opens = |id| matches!(self.loose_key(id, KeyUse::KeyPoolTopUp), Ok(Some(_)));
        let own: HashSet<_> = ids.iter().map(|id| loose_script(id).to_bytes()).collect();
        own == *scripts && (encrypted || ids.iter().all(opens))
    }

    /// Takes loose keys that are not here yet: all of them or none.
    pub fn import(&mut self, keys: &[WalletKey]) -> Result<()> {
        // A wallet that never has secret keys refuses the call.
        if keys.is_empty() {
            return Ok(());
        }
        // A vector of them would leave copies of the secret keys behind.
        let network = self.wallet.network;
        let items = keys.iter().map(|key| {
            let key = PrivateKey {
                compressed: key.compressed(),
                network,
                inner: EcdsaSecretKey::from_bytes(key.secret()).expect("the key is valid"),
            };
            // The row has the time.
            (key, None, ImportBirth::Genesis)
        });
        // They can be the key pool's own.
        let done = self.wallet.import_pool_keys(items);
        done.map(drop).map_err(|_| WalletError::Misc("the wallet cannot take a secret key".into()))
    }

    /// Drops a loose key. False when it stays, since the others could not be sealed again.
    pub fn forget(&mut self, id: &KeyId) -> bool {
        self.wallet.remove_pool_key(&loose_script(id)).is_ok()
    }

    /// Err when the stored key is not that of its address, or the wallet is locked.
    pub fn loose_key(&self, id: &KeyId, use_: KeyUse) -> Result<Option<WalletKey>> {
        let script = loose_script(id);
        let found = self.wallet.imported_signing_key(&script, secret_use(use_));
        let secret = found.map_err(|_| WalletError::Wallet("Wallet corrupted".into()))?;
        let pubkey = self.wallet.imported().get(&script).and_then(|entry| entry.pubkey());
        Ok(secret.zip(pubkey).and_then(|(secret, pubkey)| {
            WalletKey::new(Secure::from_slice(&secret[..]), pubkey.compressed)
        }))
    }

    /// Writes a loose key.
    pub fn write_loose(&self, conn: &Connection, id: &KeyId, birth: i64) -> rusqlite::Result<()> {
        let part = self.wallet.entry_part(&loose_script(id)).ok().flatten();
        let Some(EntryPart {
            script,
            public,
            secret,
        }) = part
        else {
            return Err(rusqlite::Error::ToSqlConversionFailure("no such key".into()));
        };
        let (secret, sealed) = match &secret {
            EntrySecret::Plain(secret) => (Some(&secret[..]), None),
            EntrySecret::Sealed(record) => (None, Some(record.as_bytes())),
            EntrySecret::None => (None, None),
        };
        conn.prepare_cached(
            "INSERT OR REPLACE INTO imported (script, public, secret, sealed, birth)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?
        .execute((script.as_bytes(), public, secret, sealed, birth))
        .map(drop)
    }

    /// `GetMnemonicString`: the mnemonic and its passphrase, unless the wallet is locked.
    // Core: wallet/scriptpubkeyman.cpp:3025
    pub fn mnemonic(&self, use_: KeyUse) -> Option<(SecretBytes, SecretBytes)> {
        let WalletType::MnemonicWithPassphrase {
            mnemonic: WalletMnemonic::DashCore(mnemonic),
            passphrase,
            ..
        } = self.wallet.wallet_type_for(secret_use(use_)).ok()?
        else {
            return None;
        };
        let copy = |bytes: &[u8]| SecretBytes::new(bytes.to_vec());
        Some((copy(mnemonic.phrase().expose()), copy(passphrase.expose())))
    }

    /// The seed and what it was made from. `None` for a wallet without either, and for one that is
    /// locked for `use_`.
    pub fn hd_secrets(
        &self,
        conn: &Connection,
        use_: KeyUse,
    ) -> rusqlite::Result<Option<HdSecrets>> {
        match self.own_secrets(use_) {
            Some(secrets) => Ok(Some(secrets)),
            None => self.stored_secrets(conn, use_),
        }
    }

    /// Those of a wallet of [`with_mnemonic`](Self::with_mnemonic).
    pub fn own_secrets(&self, use_: KeyUse) -> Option<HdSecrets> {
        let (mnemonic, passphrase) = self.mnemonic(use_)?;
        Some(HdSecrets {
            seed: SecretBytes::new(self.wallet.seed_for(secret_use(use_)).ok()??.to_vec()),
            mnemonic,
            passphrase,
        })
    }

    /// Those that [`write_secrets`](Self::write_secrets) wrote. `None` also when the row is not this
    /// wallet's.
    pub fn stored_secrets(
        &self,
        conn: &Connection,
        use_: KeyUse,
    ) -> rusqlite::Result<Option<HdSecrets>> {
        let row = conn.query_row(
            "SELECT secret, record FROM sealed WHERE source = x'' AND key_id = x''",
            (),
            |row| {
                let columns =
                    (row.get_ref(0)?.as_blob_or_null()?, row.get_ref(1)?.as_blob_or_null()?);
                Ok(match columns {
                    (Some(secrets), None) if self.lock_state() == LockState::Unencrypted => {
                        decode_secrets(secrets)
                    }
                    (None, Some(record)) => self.open_secrets(record, use_),
                    _ => None,
                })
            },
        );
        row.optional().map(Option::flatten)
    }

    fn open_secrets(&self, record: &[u8], use_: KeyUse) -> Option<HdSecrets> {
        let record = SealedRecord::decode(record).ok()?;
        if record.kind() != RecordKind::Application(HD_SECRETS) || record.id() != &[0; 32] {
            return None;
        }
        decode_secrets(&self.wallet.open_record(&record, secret_use(use_)).ok()?)
    }

    /// Keeps the secrets of a wallet of [`with_seed`](Self::with_seed) or
    /// [`with_master`](Self::with_master), in the form of the lock state, which must not be a locked
    /// one. Their row is not a descriptor's.
    pub fn write_secrets(&self, conn: &Connection, secrets: &HdSecrets) -> rusqlite::Result<()> {
        let secrets = encode_secrets(secrets);
        let (secret, record) = if self.lock_state() == LockState::Unencrypted {
            (Some(secrets.as_bytes()), None)
        } else {
            let record = self.wallet.seal_record(HD_SECRETS, [0; 32], secrets.as_bytes());
            let record = record.map_err(|_| {
                rusqlite::Error::ToSqlConversionFailure("the seed cannot be sealed".into())
            })?;
            (None, Some(record))
        };
        conn.execute(
            "INSERT INTO sealed (source, key_id, pubkey, secret, record)
             VALUES (x'', x'', x'', ?1, ?2)",
            (secret, record.as_ref().map(SealedRecord::as_bytes)),
        )
        .map(drop)
    }

    /// The same keys, encrypted and unlocked. The passphrase has been shown to open them.
    pub fn encrypted(&self, passphrase: &SecretBytes, kdf: &Kdf) -> Option<Keystore> {
        let (passphrase, policy) = (passphrase.as_bytes(), kdf.writes());
        let mut wallet = self.wallet.clone();
        wallet.encrypt(passphrase, policy.write_params(), policy).ok()?;
        // Only an unlocked wallet seals the descriptors' keys.
        let _ = wallet.unlock(passphrase, UnlockMode::Full, policy).ok()?;
        let sealed = self.imported.iter().map(|((source, id), key)| match key {
            DescriptorKey::Plain(key) => Some(((*source, *id), seal(&wallet, source, key).ok()?)),
            DescriptorKey::Sealed {
                ..
            } => None,
        });
        let imported = sealed.collect::<Option<_>>()?;
        Some(Keystore {
            wallet,
            master: self.master,
            imported,
            checked: true,
        })
    }

    /// `Unlock`; true when the keystore's row is to be written again, because the derivation of its
    /// key was below the least one that is written now. A wrong passphrase leaves the lock state as it was.
    // Core: wallet/wallet.cpp:4234
    pub fn unlock(
        &mut self,
        passphrase: &SecretBytes,
        mixing_only: bool,
        kdf: &Kdf,
    ) -> std::result::Result<bool, UnlockError> {
        let mode = match mixing_only {
            true => UnlockMode::MixingOnly,
            false => UnlockMode::Full,
        };
        let outcome = self.wallet.unlock(passphrase.as_bytes(), mode, &kdf.policy)?;
        Ok(outcome.kdf_upgraded)
    }

    /// `Lock`.
    pub fn lock(&mut self) {
        self.wallet.lock();
    }

    /// Takes back an unlock that came after `state`.
    pub fn lock_to(&mut self, state: LockState) {
        match state {
            LockState::Locked => self.wallet.lock(),
            LockState::UnlockedMixingOnly => self.wallet.lock_to_mixing_only(),
            LockState::Unlocked | LockState::Unencrypted => {}
        }
    }

    /// These keys under the passphrase `new`, in the same lock state. `new` has been shown to open
    /// them. `check` says whether the unlocked keys are those of the descriptors, and runs unless
    /// an unlock has done that.
    pub fn with_passphrase(
        &self,
        old: &SecretBytes,
        new: &SecretBytes,
        kdf: &Kdf,
        check: impl FnOnce(&Keystore) -> Result<bool>,
    ) -> std::result::Result<NewPassphrase, UnlockError> {
        let policy = kdf.writes();
        // A clone is locked.
        let mut wallet = self.wallet.clone();
        wallet.change_passphrase(old.as_bytes(), new.as_bytes(), policy.write_params(), policy)?;
        let _ = wallet.unlock(new.as_bytes(), UnlockMode::Full, policy)?;
        let mut keys = Keystore {
            wallet,
            master: self.master,
            imported: self.imported.clone(),
            checked: true,
        };
        if !self.checked && !check(&keys).map_err(|e| UnlockError::Other(e.to_string()))? {
            return Err(UnlockError::Corrupt);
        }
        keys.lock_to(self.lock_state());
        Ok(NewPassphrase(keys))
    }

    /// Goes over to the new passphrase, once the file has.
    pub fn accept(&mut self, new: NewPassphrase) {
        *self = new.0;
    }
}

/// A seed that did not come from a mnemonic.
pub(crate) fn only_seed(seed: &SecretBytes) -> HdSecrets {
    HdSecrets {
        seed: SecretBytes::new(seed.as_bytes().to_vec()),
        mnemonic: SecretBytes::new(Vec::new()),
        passphrase: SecretBytes::new(Vec::new()),
    }
}

/// Whether an encrypted wallet can keep them.
pub(crate) fn secrets_fit(secrets: &HdSecrets) -> bool {
    encode_secrets(secrets).as_bytes().len() <= SealedRecord::MAX_SECRET_LEN
}

/// The seed, the mnemonic and its passphrase, each after its length.
fn encode_secrets(secrets: &HdSecrets) -> SecretBytes {
    let parts = [&secrets.seed, &secrets.mnemonic, &secrets.passphrase].map(SecretBytes::as_bytes);
    // A vector that grows leaves copies behind.
    let mut bytes = Vec::with_capacity(parts.iter().map(|part| 8 + part.len()).sum());
    for part in parts {
        bytes.extend_from_slice(&(part.len() as u64).to_le_bytes());
        bytes.extend_from_slice(part);
    }
    SecretBytes::new(bytes)
}

fn decode_secrets(mut bytes: &[u8]) -> Option<HdSecrets> {
    let mut part = || {
        let (len, rest) = bytes.split_first_chunk()?;
        let (part, rest) = rest.split_at_checked(u64::from_le_bytes(*len).try_into().ok()?)?;
        bytes = rest;
        Some(SecretBytes::new(part.to_vec()))
    };
    let secrets = HdSecrets {
        seed: part()?,
        mnemonic: part()?,
        passphrase: part()?,
    };
    bytes.is_empty().then_some(secrets)
}

/// The accounts of a wallet with a seed: the first BIP44 one and the CoinJoin one.
fn accounts() -> WalletAccountCreationOptions {
    WalletAccountCreationOptions::SpecificAccounts(
        [ChildIndex::ZERO].into(),
        [].into(),
        [ChildIndex::ZERO].into(),
        [].into(),
        [].into(),
        None,
    )
}

/// Which secret keys a file has. One that is not what its row says is an error, as far as that can
/// be told without the passphrase.
pub(crate) struct StoredKeys {
    wallet_id: [u8; 32],
    master: Option<Vec<u8>>,
    makes_master: bool,
    encrypted: bool,
    loose: HashSet<Vec<u8>>,
    sealed: HashSet<(Vec<u8>, Vec<u8>)>,
}

impl StoredKeys {
    pub fn read(conn: &Connection) -> rusqlite::Result<StoredKeys> {
        let damaged = |what: &str| rusqlite::Error::ToSqlConversionFailure(what.into());
        // The error may say what is in the record.
        let keys = read_core(conn)?.ok().and_then(Keystore::of);
        let keys = keys.ok_or_else(|| damaged("the record of its keys is damaged"))?;
        // That of its record, whatever it is made of there.
        let seed = keys.wallet.seed_for(secret_use(KeyUse::KeyPoolTopUp));
        let is_own = seed.is_ok_and(|seed| seed.is_none_or(|seed| keys.is_from_seed(&seed[..])));
        let stored = keys.stored_secrets(conn, KeyUse::KeyPoolTopUp)?;
        let not_its_key = || damaged("a key is not the one that its row says");
        let mut scripts = conn.prepare("SELECT script FROM imported")?;
        let loose = scripts.query_map((), |row| row.get(0))?.collect::<rusqlite::Result<_>>()?;
        if !keys.has_loose(&loose) {
            return Err(not_its_key());
        }
        let mut statement =
            conn.prepare("SELECT source, key_id, pubkey, secret, record FROM sealed")?;
        let sealed = statement
            .query_map((), |row| {
                let column = |n| row.get_ref(n)?.as_blob_or_null().map_err(rusqlite::Error::from);
                let (source, id): (Vec<u8>, Vec<u8>) = (row.get(0)?, row.get(1)?);
                let pubkey = row.get_ref(2)?.as_blob()?;
                match keys.is_row((&source, &id, pubkey), (column(3)?, column(4)?)) {
                    true => Ok((source, id)),
                    false => Err(not_its_key()),
                }
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(StoredKeys {
            wallet_id: keys.wallet.wallet_id,
            master: keys.master().map(|key| key.encode().to_vec()),
            makes_master: is_own && stored.is_none_or(|stored| keys.is_from_phrase(&stored)),
            encrypted: keys.lock_state() != LockState::Unencrypted,
            loose,
            sealed,
        })
    }

    pub fn is_encrypted(&self) -> bool {
        self.encrypted
    }

    /// Whether the seed and each phrase make the master key, as far as they can be read. A load
    /// does not ask it of a phrase.
    pub fn makes_master(&self) -> bool {
        self.makes_master
    }

    /// Whether `old` is an earlier state of this wallet: no key leaves one.
    pub fn has_all_of(&self, old: &StoredKeys) -> bool {
        self.wallet_id == old.wallet_id
            && (old.master.is_none() || self.master == old.master)
            && self.loose.is_superset(&old.loose)
            && self.sealed.is_superset(&old.sealed)
    }
}

/// The keys of a file that does not load or not unlock, whose public data nobody has checked.
pub(crate) struct DamagedKeys {
    /// `None`: the keystore's row cannot be read. Nothing else says whether the wallet was
    /// encrypted, and no sealed key opens without it.
    encrypted: Option<bool>,
    wallet: Wallet,
    sealed: Vec<SealedRow>,
    notes: Vec<String>,
}

/// What a file still has.
pub(crate) struct RecoveredKeys {
    /// Not encrypted, and without accounts.
    pub keys: Keystore,
    /// Keys that a descriptor had, and no row says which one.
    pub strays: Vec<(KeyId, Key)>,
    pub secrets: Option<HdSecrets>,
    /// What does not open, and what was taken in its place.
    pub notes: Vec<String>,
}

struct SealedRow {
    /// It has the seed, not a descriptor's key.
    is_seed: bool,
    /// The descriptor that the key is one of, `None` when the row does not say it rightly.
    source: Option<SourceId>,
    pubkey: Vec<u8>,
    secret: Option<SecretBytes>,
    record: Option<SealedRecord>,
}

impl SealedRow {
    fn read(row: &Row<'_>) -> rusqlite::Result<SealedRow> {
        let (source, pubkey): (Vec<u8>, Vec<u8>) = (row.get(0)?, row.get(1)?);
        let record = row.get_ref(3)?.as_blob_or_null()?;
        let record = record.and_then(|record| SealedRecord::decode(record).ok());
        // What was sealed says what it is, whatever became of the row.
        let is_seed = match record.as_ref().map(SealedRecord::kind) {
            Some(kind) => kind == RecordKind::Application(HD_SECRETS),
            None => source.is_empty() || pubkey.is_empty(),
        };
        let source = SourceId::try_from(source).ok().filter(|source| {
            record.as_ref().is_none_or(|record| *record.id() == record_id(source, &pubkey))
        });
        Ok(SealedRow {
            is_seed,
            source,
            pubkey,
            secret: row.get_ref(2)?.as_blob_or_null()?.map(|s| SecretBytes::new(s.to_vec())),
            record,
        })
    }
}

impl DamagedKeys {
    /// What cannot be read costs only itself.
    pub fn read(conn: &Connection, params: &ChainSetup) -> rusqlite::Result<DamagedKeys> {
        let mut notes = Vec::new();
        let with = |core: &[u8], entries| {
            Wallet::from_parts(WalletParts {
                core: core.to_vec(),
                entries,
            })
            .ok()
        };
        let stored = read_core_part(conn).ok().map(Zeroizing::new);
        let stored = stored.and_then(|core| Some((with(&core, Vec::new())?, core)));
        let (encrypted, core) = match stored {
            Some((wallet, core)) => {
                (Some(matches!(wallet.wallet_type, WalletType::Encrypted(_))), core)
            }
            None => {
                notes.push("The keystore cannot be read, and with it the master key".into());
                (None, core_part_of(&Keystore::empty(false, params).wallet)?)
            }
        };
        let mut entries = Vec::new();
        let mut seen = HashSet::new();
        for entry in read_rows(conn, READ_ENTRIES, &mut notes, read_entry) {
            let script = entry.script.clone();
            if !seen.insert(script.clone()) {
                notes.push(format!("The script {} is there twice", hex(script.as_bytes())));
                continue;
            }
            // An entry that does not read would hide the others.
            let alone = with(&core, vec![entry]);
            match alone.and_then(|wallet| wallet.entry_part(&script).ok().flatten()) {
                Some(entry) => entries.push(entry),
                None => notes.push(lost_loose_key(&script)),
            }
        }
        let wallet = with(&core, entries).ok_or(rusqlite::Error::InvalidQuery)?;
        let sql = "SELECT source, pubkey, secret, record FROM sealed";
        let sealed = read_rows(conn, sql, &mut notes, SealedRow::read);
        Ok(DamagedKeys {
            encrypted,
            wallet,
            sealed,
            notes,
        })
    }

    /// Whether the owner's word on the passphrase is what the file says. Anybody who can write the
    /// file can make it that of a wallet without one, with keys of their own.
    pub fn check_passphrase(&self, passphrase: &SecretBytes) -> std::result::Result<(), &str> {
        let was_encrypted = self.sealed.iter().any(|row| row.record.is_some());
        match (self.encrypted, passphrase.as_bytes().is_empty()) {
            (Some(true), true) => Err("it is encrypted and needs its passphrase"),
            (Some(false), false) => Err(
                "you gave a passphrase and the file says that it has none. If it had one, somebody \
                 has changed the file and the keys in it can be theirs",
            ),
            (None, false) => Err(NO_KEYSTORE),
            (None, true) if was_encrypted => Err(NO_KEYSTORE),
            _ => Ok(()),
        }
    }

    /// Opens each key on its own. `passphrase` is that of an encrypted wallet. `has_addresses` says
    /// whether the wallet's addresses are those of a master key.
    pub fn open(
        self,
        passphrase: &SecretBytes,
        kdf: &Kdf,
        has_addresses: impl Fn(&Keystore) -> bool,
    ) -> std::result::Result<RecoveredKeys, UnlockError> {
        let is_encrypted = self.encrypted == Some(true);
        let DamagedKeys {
            mut wallet,
            sealed,
            mut notes,
            ..
        } = self;
        let mut opened = Vec::new();
        if is_encrypted {
            let records: Vec<_> = sealed.iter().filter_map(|row| row.record.clone()).collect();
            let recovered = wallet.recover_secrets(passphrase.as_bytes(), &kdf.policy, &records)?;
            if recovered.root_lost {
                notes.push("The master key does not open".into());
            }
            notes.extend(recovered.lost_keys.iter().map(lost_loose_key));
            wallet = recovered.wallet;
            opened = recovered.records;
        }
        let mut keys = Keystore::of(wallet).ok_or(UnlockError::Corrupt)?;
        let mut opened = opened.into_iter();
        let mut stored = Vec::new();
        let mut strays = Vec::new();
        for row in sealed {
            // Anybody can put a key in clear into the file of an encrypted wallet.
            let secret = match (is_encrypted, &row.record) {
                (true, Some(_)) => opened.next().flatten().map(|s| SecretBytes::new(s.to_vec())),
                (true, None) => None,
                (false, _) => row.secret,
            };
            let secret = secret.as_ref().map(SecretBytes::as_bytes);
            let seed = secret.filter(|_| row.is_seed).and_then(decode_secrets);
            let has_seed = seed.is_some();
            stored.extend(seed);
            if row.pubkey.is_empty() {
                if !has_seed {
                    notes.push("A stored seed does not open".into());
                }
                continue;
            }
            let id = hash160(&row.pubkey);
            match (secret.and_then(|s| key_of(s, &row.pubkey)), row.source) {
                (Some(key), Some(source)) => keys.insert(source, id, DescriptorKey::Plain(key)),
                (Some(key), None) => strays.push((id, key)),
                (None, _) => notes.push(format!(
                    "The secret key of the public key {} does not open",
                    hex(&row.pubkey)
                )),
            }
        }
        let mut own = keys.own_secrets(KeyUse::Export);
        // What was sealed is whole, and what is in clear beside it proves nothing.
        let id = keys.wallet.wallet_id;
        let is_right =
            |keys: &Keystore| is_encrypted || keys.root_id() == Some(id) || has_addresses(keys);
        let is_lost = keys.master().is_none();
        if is_lost || !is_right(&keys) {
            let roots = || own.iter().chain(&stored).flat_map(|secrets| keys.roots_of(secrets));
            let unchecked =
                || own.iter().chain(&stored).flat_map(|secrets| keys.unchecked_roots_of(secrets));
            let right = roots().chain(unchecked()).find(|(root, _)| is_right(root));
            if let Some((root, of)) = right.or_else(|| roots().next().filter(|_| is_lost)) {
                notes.push(match is_lost {
                    true => format!("The master key is made of the {of} that is stored beside it"),
                    false => format!(
                        "The master key is damaged: the new wallet has the one that the {of} \
                         beside it makes, which the wallet was made with"
                    ),
                });
                own = root.own_secrets(KeyUse::Export).or(own);
                keys = root;
            }
        }
        if keys.master().is_some() && !is_right(&keys) {
            notes.push(
                "Nothing in the file shows that this master key is the wallet's: the new wallet can \
                 have other keys"
                    .into(),
            );
        }
        let has_own = own.is_some();
        let own = own.filter(|own| keys.is_from_seed(own.seed.as_bytes()));
        if has_own && own.is_none() {
            notes.push("The keystore's recovery phrase does not make its master key".into());
        }
        let secrets = own.or_else(|| {
            // One that is empty says nothing of the master key.
            stored.sort_by_key(|secrets| secrets.seed.as_bytes().is_empty());
            let mut found = None;
            let mut has_other = false;
            for secrets in stored {
                let seed = secrets.seed.as_bytes();
                let has_own_seed = seed.is_empty() || keys.is_from_seed(seed);
                match keys.fitting(secrets).filter(|_| found.is_none()) {
                    Some(fitting) => found = Some(fitting),
                    None => has_other = true,
                }
                has_other |= !has_own_seed;
            }
            if has_other {
                notes.push("A stored seed is not the one of the master key".into());
            }
            found
        });
        let secrets = secrets.map(|secrets| {
            if keys.is_from_phrase(&secrets) {
                return secrets;
            }
            notes.push(
                "The recovery phrase that is stored does not make the master key, and is left out"
                    .into(),
            );
            HdSecrets {
                seed: secrets.seed,
                mnemonic: SecretBytes::new(Vec::new()),
                passphrase: SecretBytes::new(Vec::new()),
            }
        });
        Ok(RecoveredKeys {
            keys,
            strays,
            secrets,
            notes,
        })
    }
}

const NO_KEYSTORE: &str = "its keystore cannot be read, and no key of an encrypted wallet opens \
                           without it";

fn lost_loose_key(script: &ScriptBuf) -> String {
    format!("The secret key of the script {} does not open", hex(script.as_bytes()))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The script that key-wallet has a key under.
fn loose_script(id: &KeyId) -> ScriptBuf {
    ScriptBuf::from_bytes(Destination::PkHash(*id).script())
}

fn read_core(conn: &Connection) -> rusqlite::Result<key_wallet::Result<Wallet>> {
    let entries = read_entries(conn)?;
    // It wipes `core`.
    read_core_part(conn).map(|core| {
        Wallet::from_parts(WalletParts {
            core,
            entries,
        })
    })
}

fn read_core_part(conn: &Connection) -> rusqlite::Result<Vec<u8>> {
    conn.query_row("SELECT core FROM keystore WHERE id = 1", (), |row| {
        Ok(row.get_ref(0)?.as_blob()?.to_vec())
    })
}

const READ_ENTRIES: &str = "SELECT script, public, secret, sealed FROM imported";

fn read_entries(conn: &Connection) -> rusqlite::Result<Vec<EntryPart>> {
    conn.prepare(READ_ENTRIES)?.query_map((), read_entry)?.collect()
}

fn read_entry(row: &Row<'_>) -> rusqlite::Result<EntryPart> {
    // What cannot be read is refused with the entry.
    let secret = match (row.get_ref(2)?, row.get_ref(3)?) {
        (ValueRef::Blob(secret), _) => {
            let secret = secret.try_into().map(|secret| Box::new(Zeroizing::new(secret)));
            secret.map_or(EntrySecret::None, EntrySecret::Plain)
        }
        (_, ValueRef::Blob(record)) => {
            SealedRecord::decode(record).map_or(EntrySecret::None, EntrySecret::Sealed)
        }
        _ => EntrySecret::None,
    };
    Ok(EntryPart {
        script: ScriptBuf::from_bytes(row.get(0)?),
        public: row.get(1)?,
        secret,
    })
}

fn seal(
    wallet: &Wallet,
    source: &SourceId,
    key: &Key,
) -> std::result::Result<DescriptorKey, CryptoError> {
    let pubkey = key.pubkey();
    let id = record_id(source, &pubkey);
    let record = wallet.seal_record(DESCRIPTOR_KEY, id, key.secret.bytes())?;
    Ok(DescriptorKey::Sealed {
        pubkey,
        record,
    })
}

/// What the tests look at in the record of a wallet.
#[cfg(test)]
pub(crate) mod record {
    use dashd_wallet_api::HdSecrets;
    use key_wallet::Wallet;
    use key_wallet::wallet::WalletType;

    /// The seed of the phrase by Core's rules, or by those of BIP39, if they give another.
    pub fn phrase_seed(secrets: &HdSecrets, is_bip39: bool) -> Vec<u8> {
        let mut seeds = super::seeds_of_phrase(secrets);
        seeds.nth(is_bip39.into()).expect("a seed").to_vec()
    }

    pub fn wallet_id(core: &[u8]) -> [u8; 32] {
        Wallet::from_bytes(core).expect("a wallet").wallet_id
    }

    /// The same wallet and master key, with a phrase that makes another one.
    #[cfg(unix)]
    pub fn with_other_phrase(core: &[u8]) -> Vec<u8> {
        let mut wallet = Wallet::from_bytes(core).expect("a wallet");
        let WalletType::MnemonicWithPassphrase {
            passphrase,
            ..
        } = &mut wallet.wallet_type
        else {
            panic!("it has no phrase");
        };
        *passphrase = key_wallet::Passphrase::from_slice(b"another");
        wallet.to_bytes().expect("writes")
    }

    /// Whether it has a master key and nothing that this was made of.
    pub fn has_only_master(core: &[u8]) -> bool {
        let wallet = Wallet::from_bytes(core).expect("a wallet");
        matches!(wallet.wallet_type, WalletType::ExtendedPrivKey(_))
    }

    /// The same wallet as this build writes it, or why it does not read it.
    pub fn rewritten(file: &[u8]) -> Result<Vec<u8>, String> {
        let wallet = Wallet::from_bytes(file).map_err(|error| error.to_string())?;
        Ok(wallet.to_bytes().expect("writes"))
    }
}
