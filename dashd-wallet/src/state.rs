//! What a wallet has in memory, and the transaction that changes it together with the file.

use std::cell::{LazyCell, OnceCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dash_consensus::primitives::BlockHash;
use dash_signing::key_io::Key;
use dashd_wallet_api::{
    AddressBookEntry, AddressPurpose, Amount, BlockKey, ChangeType, KeyId, KeyUse, LockState,
    MonitorSet, Pool, Script, WalletChain, WalletError, WalletKey, WalletKind, WalletListener,
    flags,
};
use rusqlite::Connection;

use crate::Result;
use crate::auto_backup::AutoBackups;
use crate::coins::{self, CoinRules, Coins};
use crate::db::{Db, DirLock, FileError};
use crate::keys::{Keystore, NoRoot, random_key};
use crate::ledger::{self, Broadcast, Ledger};
use crate::options::Options;
use crate::scan::now;
use crate::spend::Settings;
use crate::spk::descriptor::{Change, FindKey, WalletDescriptor};
use crate::spk::legacy::pool::NewKeys;
use crate::spk::legacy::{self, LegacyKeys, Slot};
use crate::spk::registry::{Registry, Source, SourceId};
use crate::spk::{SpkParams, rows};
use crate::stored::{
    DestData, LoadError, Stored, delete_address, kind_of, put_address, put_dest_data, put_flags,
    put_locator, put_scan_owed, put_version,
};

/// The token of the next reservation. Two wallets, or two loads of one, never have the same, so that
/// a reservation of the one frees nothing of the other.
static NEXT_TOKEN: AtomicU64 = AtomicU64::new(0);

/// Called with the wallet's name.
pub(crate) type Notice = Box<dyn Fn(&str, &dyn WalletListener) + Send>;

/// The inverse of one change in memory.
enum Undo {
    Flags(u64),
    Version(i32),
    Locator(Vec<BlockHash>),
    LastBlock(Option<BlockKey>),
    ScanOwed(Option<i64>),
    AddressBook(Script, Option<AddressBookEntry>),
    DestData(Script, DestData),
    PayTxFee(Amount),
    KeysLeft(i64),
    Descriptor(SourceId, Change),
    Import(SourceId),
    ImportedKey(SourceId, KeyId),
    /// An unlock: the lock state and the relock time before it.
    Lock(LockState, i64),
    Active(SourceId, Option<bool>),
    Legacy(legacy::Change),
    Keys(Box<Keystore>),
    Root(Box<NoRoot>),
    Sources(Box<Registry>),
    ImportGeneration(u64),
    Reserved(u64, Option<(Place, Script)>),
    Ledger(ledger::Undo),
    Coins(coins::Undo),
}

/// Where an address that was handed out is from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// An index of a descriptor.
    Descriptor(SourceId, u32),
    /// An index of a legacy wallet's key pool.
    Legacy(i64),
}

/// `CanGenerateKeys` of a legacy wallet.
// Core: wallet/scriptpubkeyman.cpp:1409
fn makes_keys(wallet_flags: u64) -> bool {
    wallet_flags & (flags::DISABLE_PRIVATE_KEYS | flags::BLANK_WALLET) == 0
}

/// Every change goes through a method that also writes it and records its inverse.
pub(crate) struct WalletState {
    db: Db,
    name: String,
    chain: Arc<dyn WalletChain>,
    flags: u64,
    pub version: i32,
    locator: Vec<BlockHash>,
    /// Not stored: a load finds it from the locator.
    last_block: Option<BlockKey>,
    /// An import still waits for a scan from this time on.
    scan_owed: Option<i64>,
    /// In Core's order of addresses, which is that of their scripts.
    address_book: BTreeMap<Script, AddressBookEntry>,
    /// An address without records has no entry.
    dest_data: BTreeMap<Script, DestData>,
    pub params: Arc<SpkParams>,
    keys: Keystore,
    /// `nRelockTime`: 0 once the wallet was locked. A failed change of the passphrase locks it too,
    /// and leaves the time.
    // Core: wallet/wallet.h:742
    pub relock_time: i64,
    registry: Registry,
    /// The keys and scripts of a legacy wallet, which has no descriptors.
    legacy: Option<LegacyKeys>,
    import_generation: u64,
    /// The addresses that are neither kept nor returned yet, by token.
    reserved: HashMap<u64, (Place, Script)>,
    /// The pool that the call under way reserved an address of.
    pub reserved_from: Option<Pool>,
    ledger: Ledger,
    settings: Settings,
    /// `-walletbroadcast`.
    pub broadcasts_txs: bool,
    /// `m_next_resend`.
    pub next_resend: i64,
    coins: Coins,
    /// `m_best_block_time`: when the chain last had a new tip, by the node's clock.
    // Core: wallet/wallet.h:348
    best_block_time: i64,
    /// Off until [`set_backups`](Self::set_backups).
    backups: Arc<AutoBackups>,
    /// `nKeysLeftSinceAutoBackup`, which is not stored.
    // Core: wallet/wallet.h:604
    keys_left: i64,
    undo: Vec<Undo>,
    notices: Vec<Notice>,
    broadcasts: Vec<Broadcast>,
    in_transaction: bool,
    group: Option<Group>,
    /// The first database error. Nothing is written after it.
    failure: OnceCell<String>,
}

/// `GetDisplayName`, which starts the wallet's log lines.
// Core: wallet/wallet.h:1140
pub(crate) fn tag(name: &str) -> String {
    match name {
        "" => "[default wallet]".into(),
        name => format!("[{name}]"),
    }
}

/// The steps of a scan whose writes wait to be committed.
struct Group {
    steps: u32,
    since: Instant,
}

const MAX_STEPS: u32 = 1000;

const MAX_WAIT: Duration = Duration::from_secs(1);

impl WalletState {
    /// Reads the wallet from `db`, whose tables are up to date.
    pub fn load(
        db: Db,
        name: &str,
        chain: Arc<dyn WalletChain>,
        params: Arc<SpkParams>,
        rules: CoinRules,
    ) -> std::result::Result<WalletState, LoadError> {
        let stored = Stored::read(&db.conn)?;
        let mut keys = Keystore::read(&db.conn, stored.flags)?;
        let (registry, legacy) = match kind_of(stored.flags) {
            WalletKind::Descriptor => (rows::read(&db.conn, &mut keys, &params)?, None),
            WalletKind::Legacy => {
                (Registry::default(), Some(LegacyKeys::read(&db.conn, &keys, &params)?))
            }
        };
        if keys.master().is_some()
            && stored.flags & (flags::BLANK_WALLET | flags::DISABLE_PRIVATE_KEYS) != 0
        {
            return Err(LoadError::Corrupt);
        }
        let last_block = chain.find_locator_fork(&stored.locator).and_then(|height| {
            Some(BlockKey {
                hash: chain.block_hash(height)?,
                height,
            })
        });
        let mut state = WalletState {
            ledger: Ledger::load(&db.conn, &*chain, last_block)?,
            coins: Coins::read(&db.conn, rules)?,
            db,
            name: name.to_owned(),
            chain,
            flags: stored.flags,
            version: stored.version,
            locator: stored.locator,
            last_block,
            scan_owed: stored.scan_owed,
            settings: Settings::default(),
            broadcasts_txs: false,
            next_resend: 0,
            address_book: stored.address_book,
            dest_data: stored.dest_data,
            params,
            keys,
            relock_time: 0,
            registry,
            legacy,
            import_generation: 0,
            reserved: HashMap::new(),
            reserved_from: None,
            best_block_time: 0,
            backups: Arc::default(),
            keys_left: 0,
            undo: Vec::new(),
            notices: Vec::new(),
            broadcasts: Vec::new(),
            in_transaction: false,
            group: None,
            failure: OnceCell::new(),
        };
        state.set_next_resend();
        state.find_utxos();
        state.undo.clear();
        Ok(state)
    }

    /// Before anybody has the wallet.
    pub fn set_options(&mut self, options: &Options) {
        self.settings = options.settings;
        self.broadcasts_txs = options.broadcast;
        self.coins.rules.spend_zero_conf_change = options.settings.spend_zero_conf_change;
        self.coins.rules.dust_protection_threshold = options.dust_protection_threshold;
    }

    /// Before anybody has the wallet. Without a backup yet, Core counts the keys of the pool as it
    /// was stored, and none for a new wallet.
    // Core: wallet/walletdb.cpp:1041
    pub fn set_backups(&mut self, backups: Arc<AutoBackups>, created: bool) {
        self.backups = backups;
        self.keys_left = if created {
            0
        } else {
            self.external_pool()
        };
    }

    pub fn backups(&self) -> &Arc<AutoBackups> {
        &self.backups
    }

    pub fn keys_left(&self) -> i64 {
        self.keys_left
    }

    pub fn set_keys_left(&mut self, keys: i64) {
        self.undo.push(Undo::KeysLeft(self.keys_left));
        self.keys_left = keys;
    }

    /// `KeepDestinationCallback`: the wallet has given a key of its pool away.
    // Core: wallet/wallet.cpp:1818
    pub fn count_kept_key(&mut self) {
        let left = match self.backups.state() {
            0 => 0,
            _ => self.keys_left - 1,
        };
        self.set_keys_left(left);
    }

    /// `KeypoolCountExternalKeys`.
    // Core: wallet/wallet.cpp:2691
    pub fn external_pool(&self) -> i64 {
        if let Some(legacy) = self.legacy() {
            return legacy.pool_sizes()[0] as i64;
        }
        let external = self.registry.pool(Pool::External);
        external.map_or(0, |source| source.descriptor.key_pool_size().into())
    }

    pub fn tag(&self) -> String {
        tag(&self.name)
    }

    pub fn chain(&self) -> &dyn WalletChain {
        &*self.chain
    }

    pub fn flags(&self) -> u64 {
        self.flags
    }

    pub fn set_flags(&mut self, flags: u64) -> Result<()> {
        self.change(|conn| put_flags(conn, flags))?;
        self.undo.push(Undo::Flags(self.flags));
        self.flags = flags;
        Ok(())
    }

    pub fn set_version(&mut self, version: i32) -> Result<()> {
        self.change(|conn| put_version(conn, version))?;
        self.undo.push(Undo::Version(self.version));
        self.version = version;
        Ok(())
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// `m_pay_tx_fee`, which is not stored.
    pub fn set_pay_tx_fee(&mut self, rate: Amount) {
        self.undo.push(Undo::PayTxFee(std::mem::replace(&mut self.settings.pay_tx_fee, rate)));
    }

    /// Where a load goes on from.
    pub fn locator(&self) -> &[BlockHash] {
        &self.locator
    }

    pub fn put_locator(&mut self, locator: &[BlockHash]) -> Result<()> {
        if self.locator != locator {
            self.change(|conn| put_locator(conn, locator))?;
            self.undo.push(Undo::Locator(std::mem::replace(&mut self.locator, locator.into())));
        }
        Ok(())
    }

    pub fn last_block(&self) -> Option<BlockKey> {
        self.last_block
    }

    /// Where a load is, whatever it was before.
    pub fn set_last_block(&mut self, to: BlockKey) {
        self.undo.push(Undo::LastBlock(self.last_block.replace(to)));
    }

    pub fn move_forward(&mut self, to: BlockKey) {
        if self.last_block.is_none_or(|last| last.height < to.height) {
            self.undo.push(Undo::LastBlock(self.last_block.replace(to)));
        }
    }

    pub fn move_back(&mut self, to: BlockKey) {
        if self.last_block.is_none_or(|last| last.height > to.height) {
            self.undo.push(Undo::LastBlock(self.last_block.replace(to)));
        }
    }

    pub fn last_block_time(&self) -> i64 {
        self.best_block_time
    }

    // Core: wallet/wallet.cpp:1647
    pub fn tip_updated(&mut self) {
        self.best_block_time = self.chain.now();
    }

    pub fn scan_owed(&self) -> Option<i64> {
        self.scan_owed
    }

    /// `GetTimeFirstKey`, of a descriptor wallet too.
    pub fn first_key_time(&self) -> Option<i64> {
        match &self.legacy {
            Some(legacy) => legacy.birth_time(),
            None => self.registry.sources().map(|s| s.descriptor.position().created).min(),
        }
    }

    pub fn put_scan_owed(&mut self, time: Option<i64>) -> Result<()> {
        self.change(|conn| put_scan_owed(conn, time))?;
        self.undo.push(Undo::ScanOwed(std::mem::replace(&mut self.scan_owed, time)));
        Ok(())
    }

    pub fn address_book(&self) -> &BTreeMap<Script, AddressBookEntry> {
        &self.address_book
    }

    pub fn put_address(&mut self, entry: AddressBookEntry) -> Result<()> {
        self.change(|conn| put_address(conn, &entry))?;
        let script = entry.script.clone();
        let old = self.address_book.insert(script.clone(), entry);
        self.undo.push(Undo::AddressBook(script, old));
        Ok(())
    }

    /// `SetAddressBook`; the purpose stays as it is when `None`.
    // Core: wallet/wallet.cpp:2638
    pub fn set_label(
        &mut self,
        script: &[u8],
        label: &str,
        purpose: Option<AddressPurpose>,
    ) -> Result<()> {
        let old = self.address_book.get(script);
        let change = match old {
            Some(entry) if !entry.is_change() => ChangeType::Updated,
            _ => ChangeType::New,
        };
        let purpose = purpose.or(old.and_then(|entry| entry.purpose));
        self.put_address(AddressBookEntry {
            script: script.to_vec(),
            label: Some(label.to_owned()),
            purpose,
        })?;
        let script = script.to_vec();
        self.notify(move |wallet, l| l.address_book_changed(wallet, &script, change));
        Ok(())
    }

    pub fn delete_address(&mut self, script: &[u8]) -> Result<()> {
        self.change(|conn| delete_address(conn, script))?;
        if let Some(old) = self.address_book.remove(script) {
            self.undo.push(Undo::AddressBook(script.to_vec(), Some(old)));
        }
        if let Some(old) = self.dest_data.remove(script) {
            self.undo.push(Undo::DestData(script.to_vec(), old));
        }
        Ok(())
    }

    pub fn all_dest_data(&self) -> &BTreeMap<Script, DestData> {
        &self.dest_data
    }

    pub fn dest_data(&self, script: &[u8], key: &str) -> Option<&Vec<u8>> {
        self.dest_data.get(script)?.get(key)
    }

    /// Writes a record, or removes it when `value` is `None`.
    pub fn put_dest_data(&mut self, script: &[u8], key: &str, value: Option<&[u8]>) -> Result<()> {
        self.change(|conn| put_dest_data(conn, script, key, value))?;
        let old = self.dest_data.get(script).cloned().unwrap_or_default();
        let mut new = old.clone();
        match value {
            Some(value) => new.insert(key.to_owned(), value.to_vec()),
            None => new.remove(key),
        };
        self.set_dest_data(script.to_vec(), new);
        self.undo.push(Undo::DestData(script.to_vec(), old));
        Ok(())
    }

    fn set_dest_data(&mut self, script: Script, records: DestData) {
        if records.is_empty() {
            self.dest_data.remove(&script);
        } else {
            self.dest_data.insert(script, records);
        }
    }

    pub fn keys(&self) -> &Keystore {
        &self.keys
    }

    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    pub fn legacy(&self) -> Option<&LegacyKeys> {
        self.legacy.as_ref()
    }

    pub fn makes_keys(&self) -> bool {
        makes_keys(self.flags)
    }

    /// `IsHDEnabled`.
    // Core: wallet/wallet.cpp:1752
    pub fn hd_enabled(&self) -> bool {
        if let Some(legacy) = &self.legacy {
            return legacy.chain().is_some();
        }
        let mut active = self.registry.active().peekable();
        active.peek().is_some() && active.all(|source| source.descriptor.is_range())
    }

    pub fn now(&self) -> i64 {
        self.chain.now()
    }

    pub fn monitor_set(&self) -> MonitorSet {
        let (scripts, generation) = match &self.legacy {
            Some(legacy) => (legacy.monitored().into_iter().collect(), legacy.generation()),
            None => (self.registry.scripts().cloned().collect(), self.registry.generation()),
        };
        MonitorSet {
            scripts,
            generation,
            import_generation: self.import_generation,
            ..MonitorSet::default()
        }
    }

    /// Notes that scripts come from outside a block or a transaction.
    pub fn note_import(&mut self) {
        self.undo.push(Undo::ImportGeneration(self.import_generation));
        self.import_generation += 1;
    }

    /// Puts `keys` in the place of the keystore, whose loose keys they have. A keystore that is
    /// encrypted takes their seed.
    pub fn replace_keys(&mut self, keys: Keystore) -> Result<()> {
        let undo = if self.keys.lock_state() == LockState::Unencrypted {
            Undo::Keys(Box::new(std::mem::replace(&mut self.keys, keys)))
        } else {
            let old = self.keys.take_root(keys);
            let old = old.ok_or_else(|| WalletError::Misc("the wallet cannot take a seed".into()));
            Undo::Root(Box::new(old?))
        };
        self.undo.push(undo);
        self.change(|conn| self.keys.write(conn))
    }

    /// Notices of a commit that wait for the caller's delivery.
    pub fn hold_notices(&mut self, notices: Vec<Notice>) {
        self.notices.extend(notices);
    }

    /// Makes the descriptors of a wallet that had no seed until now.
    pub fn create_descriptors(&mut self) -> Result<()> {
        let now = self.now();
        self.change(|conn| rows::create(conn, &self.keys, &self.params, now))?;
        let read = rows::read(&self.db.conn, &mut self.keys, &self.params)
            .map_err(|e| WalletError::Database(e.to_string()))?;
        let old = std::mem::replace(&mut self.registry, read);
        self.undo.push(Undo::Sources(Box::new(old)));
        self.note_import();
        let scripts: Vec<_> = self.registry.scripts().cloned().collect();
        self.added(scripts, self.registry.generation());
        Ok(())
    }

    /// Tells the listeners of new scripts to look for.
    fn added(&mut self, scripts: Vec<Script>, generation: u64) {
        if !scripts.is_empty() {
            self.notify(move |wallet, l| l.scripts_added(wallet, &scripts, generation));
        }
    }

    /// Runs `f`, one call that changes a legacy wallet's keys, with what the wallet can do about
    /// new ones, and writes the change. `secrets` has at least the secret keys of the loose keys
    /// that it adds. On Err the caller's [`write`](Self::write) undoes it.
    pub fn change_legacy<T>(
        &mut self,
        mut secrets: Vec<WalletKey>,
        f: impl FnOnce(&mut LegacyKeys, NewKeys<'_>) -> (T, legacy::Change),
    ) -> Result<T> {
        let keys = &self.keys;
        let chains = LazyCell::new(|| {
            let account = keys.account(Pool::External)?;
            Some([account.derive(0)?, account.derive(1)?])
        });
        let mut make = |place: Option<legacy::HdPlace>| match place {
            Some(place) => {
                let chain = &chains.as_ref()?[usize::from(place.internal)];
                Some(chain.derive(place.index)?.pubkey.serialize().to_vec())
            }
            None => {
                let key = random_key();
                let pubkey = key.pubkey().to_vec();
                secrets.push(key);
                Some(pubkey)
            }
        };
        let new_keys = if !makes_keys(self.flags) {
            NewKeys::Never
        } else if keys.require(KeyUse::KeyPoolTopUp).is_err() {
            NewKeys::Locked
        } else {
            NewKeys::From(&mut make)
        };
        let all = self.legacy.as_mut().expect("a legacy wallet");
        let (out, change) = f(all, new_keys);
        if change.slots().is_empty() {
            return Ok(out);
        }
        let mut loose: HashSet<_> = change.new_loose_keys(all).collect();
        secrets.retain(|key| loose.remove(&key.key_id()));
        let (scripts, generation) = (all.new_scripts(&change), all.generation());
        // Core: wallet/scriptpubkeyman.cpp:484, :1126, :1713. A key alone does it only when it is
        // encrypted (:909).
        let filled = change.slots().iter().any(|slot| {
            matches!(slot, Slot::Watched(..) | Slot::RedeemScript(..) | Slot::Chain(_))
        });
        let pool = change.slots().iter().any(|slot| matches!(slot, Slot::Pool(..)));
        self.undo.push(Undo::Legacy(change));
        self.keys.import(&secrets)?;
        // The keystore's own row says which loose keys an encrypted wallet has.
        let sealed = !secrets.is_empty() && self.keys.lock_state() != LockState::Unencrypted;
        if let (Some(Undo::Legacy(change)), Some(all)) = (self.undo.last(), &self.legacy) {
            self.change(|conn| {
                if sealed {
                    self.keys.write(conn)?;
                }
                all.put(conn, &self.keys, change)
            })?;
        }
        if (filled || sealed) && self.flags & flags::BLANK_WALLET != 0 {
            self.set_flags(self.flags & !flags::BLANK_WALLET)?;
        }
        self.added(scripts, generation);
        if pool {
            self.notify(|wallet, l| l.can_get_addresses_changed(wallet));
        }
        Ok(out)
    }

    /// Runs `f`, which changes the descriptor `id` or fails and leaves it as it was, and writes
    /// the change. The outer error is the database's.
    pub fn change_descriptor<T, E>(
        &mut self,
        id: &SourceId,
        f: impl FnOnce(&mut WalletDescriptor, FindKey<'_>) -> std::result::Result<(T, Change), E>,
    ) -> Result<std::result::Result<T, E>> {
        let source = self.registry.get(id).expect("a descriptor of the wallet");
        let find = self.keys.of_source(source, KeyUse::KeyPoolTopUp);
        let (out, change) = match self.registry.change(id, |descriptor| f(descriptor, &find)) {
            Ok(done) => done,
            Err(e) => return Ok(Err(e)),
        };
        drop(find);
        if change.after != change.before {
            if let Err(e) = self.change(|conn| rows::put_change(conn, id, &change)) {
                self.registry.undo(id, &change);
                return Err(e);
            }
            let scripts: Vec<_> =
                change.entries.iter().flat_map(|entry| &entry.scripts).cloned().collect();
            self.undo.push(Undo::Descriptor(*id, change));
            self.added(scripts, self.registry.generation());
            self.notify(|wallet, l| l.can_get_addresses_changed(wallet));
        }
        Ok(Ok(out))
    }

    /// Takes a descriptor the wallet doesn't have, with nothing derived.
    pub fn add_descriptor(&mut self, descriptor: WalletDescriptor) -> Result<()> {
        self.change(|conn| rows::put_imported(conn, &descriptor))?;
        self.undo.push(Undo::Import(*descriptor.id()));
        let source = Source {
            descriptor,
            own: None,
            active: None,
        };
        self.registry.insert(source, &[]);
        Ok(())
    }

    /// Takes a secret key that came with an imported descriptor. An encrypted wallet has to be
    /// unlocked.
    pub fn add_descriptor_key(&mut self, source: SourceId, id: KeyId, key: Key) -> Result<()> {
        let key = self.keys.seal(&source, key)?;
        let ids = self.keys.imported_ids(&source);
        self.change(|conn| rows::put_key(conn, &source, ids, (&id, &key)))?;
        self.undo.push(Undo::ImportedKey(source, id));
        self.keys.insert(source, id, key);
        Ok(())
    }

    /// Makes a descriptor the one that receiving or change addresses come from, or no longer
    /// (`AddActiveScriptPubKeyMan`, `DeactivateScriptPubKeyMan`).
    // Core: wallet/wallet.cpp:4521-4568
    pub fn set_active(&mut self, id: &SourceId, internal: bool, active: bool) -> Result<()> {
        let now = self.registry.pool(match internal {
            true => Pool::Internal,
            false => Pool::External,
        });
        let now = now.map(|source| *source.descriptor.id());
        let changes = match active {
            true => vec![(now.filter(|now| now != id), None), (Some(*id), Some(internal))],
            false => vec![(now.filter(|now| now == id), None)],
        };
        for (id, internal) in changes {
            let Some(id) = id else {
                continue;
            };
            self.change(|conn| rows::put_active(conn, &id, internal))?;
            let before = self.registry.set_active(&id, internal);
            self.undo.push(Undo::Active(id, before));
        }
        self.notify(|wallet, l| l.can_get_addresses_changed(wallet));
        Ok(())
    }

    /// Notes an address that was handed out for now, and gives the token to find it by.
    pub fn reserve(&mut self, place: Place, script: Script) -> u64 {
        let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
        self.reserved.insert(token, (place, script));
        self.undo.push(Undo::Reserved(token, None));
        token
    }

    /// The place of a token that was not taken before, if it is that of `script`.
    pub fn take_reserved(&mut self, token: u64, script: &[u8]) -> Option<Place> {
        // The script can be another descriptor's too, or, for a pool of `pk()`, nobody's.
        let handed_out = self.reserved.get(&token).filter(|(_, own)| own == script)?.clone();
        let place = handed_out.0;
        if let Place::Legacy(index) = place {
            self.legacy.as_ref()?.pool_key(index)?;
        }
        self.reserved.remove(&token);
        self.undo.push(Undo::Reserved(token, Some(handed_out)));
        Some(place)
    }

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// Makes one change, whose inverse `f` returns; false when there was nothing to change.
    pub fn change_ledger(&mut self, f: impl FnOnce(&mut Ledger) -> Option<ledger::Undo>) -> bool {
        let undo = f(&mut self.ledger);
        let changed = undo.is_some();
        self.undo.extend(undo.map(Undo::Ledger));
        changed
    }

    pub fn coins(&self) -> &Coins {
        &self.coins
    }

    #[cfg(test)]
    pub fn coins_mut(&mut self) -> &mut Coins {
        &mut self.coins
    }

    /// Makes one change, whose inverse `f` returns.
    pub fn change_coins(&mut self, f: impl FnOnce(&mut Coins) -> coins::Undo) {
        let undo = f(&mut self.coins);
        self.undo.push(Undo::Coins(undo));
    }

    /// Queues a transaction for the mempool, for when the write that is under way is committed.
    pub fn broadcast(&mut self, broadcast: Broadcast) {
        self.broadcasts.push(broadcast);
    }

    pub fn notify(&mut self, notice: impl Fn(&str, &dyn WalletListener) + Send + 'static) {
        self.notices.push(Box::new(notice));
    }

    /// Runs `f` on the database. An error fails the wallet.
    pub fn sql<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> Result<T> {
        f(&self.db.conn).map_err(|e| {
            tracing::error!("Wallet database {}: {e}", self.db.file().display());
            let text = self.failure.get_or_init(|| {
                format!("The wallet's database failed: {e}. Unload the wallet and load it again.")
            });
            WalletError::Database(text.clone())
        })
    }

    /// Copies the file, outside of any write.
    pub fn backup(&self, dest: &Path) -> Result<()> {
        self.back_up_with(Db::backup, dest)
    }

    /// The same for an automatic backup, which leaves what another node is writing.
    pub fn auto_backup(&self, dest: &Path) -> Result<()> {
        self.back_up_with(Db::auto_backup, dest)
    }

    fn back_up_with(
        &self,
        backup: impl FnOnce(&Db, &Path) -> std::result::Result<(), FileError>,
        dest: &Path,
    ) -> Result<()> {
        assert!(!self.in_transaction, "a backup inside `write`");
        backup(&self.db, dest).map_err(|e| {
            tracing::info!("{} Unable to back up: {e}", self.tag());
            WalletError::Wallet(e.text)
        })
    }

    /// Err once the database has failed.
    pub fn check(&self) -> Result<()> {
        match self.failure.get() {
            Some(text) => Err(WalletError::Database(text.clone())),
            None => Ok(()),
        }
    }

    /// Changes the database inside [`write`](Self::write). Elsewhere SQLite would commit it at
    /// once, and a rollback would undo it in memory only. The same goes for a change after an error,
    /// since SQLite ends the transaction itself after some.
    pub fn change<T>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> Result<T> {
        assert!(self.in_transaction, "a change outside `write`");
        if let Some(text) = self.failure.get() {
            return Err(WalletError::Database(text.clone()));
        }
        self.sql(f)
    }

    /// One write: when `f` returns Err, nothing of it stays, in the file or in memory.
    pub fn write<T>(&mut self, f: impl FnOnce(&mut WalletState) -> Result<T>) -> Result<T> {
        self.check()?;
        if !self.in_transaction {
            self.sql(|conn| conn.execute_batch("BEGIN IMMEDIATE"))?;
            self.in_transaction = true;
        }
        self.sql(|conn| conn.execute_batch("SAVEPOINT step"))?;
        let undo = self.undo.len();
        let (notices, broadcasts) = (self.notices.len(), self.broadcasts.len());
        let out = f(self);
        if out.is_err() {
            self.undo_to(undo);
            self.notices.truncate(notices);
            self.broadcasts.truncate(broadcasts);
            self.sql(|conn| conn.execute_batch("ROLLBACK TO step"))?;
        }
        self.sql(|conn| conn.execute_batch("RELEASE step"))?;
        out
    }

    fn undo_to(&mut self, len: usize) {
        while self.undo.len() > len {
            match self.undo.pop() {
                Some(Undo::Flags(flags)) => self.flags = flags,
                Some(Undo::Version(version)) => self.version = version,
                Some(Undo::Locator(locator)) => self.locator = locator,
                Some(Undo::LastBlock(last)) => self.last_block = last,
                Some(Undo::ScanOwed(time)) => self.scan_owed = time,
                Some(Undo::AddressBook(script, Some(entry))) => {
                    self.address_book.insert(script, entry);
                }
                Some(Undo::AddressBook(script, None)) => {
                    self.address_book.remove(&script);
                }
                Some(Undo::DestData(script, records)) => self.set_dest_data(script, records),
                Some(Undo::PayTxFee(rate)) => self.settings.pay_tx_fee = rate,
                Some(Undo::KeysLeft(keys)) => self.keys_left = keys,
                Some(Undo::Descriptor(id, change)) => self.registry.undo(&id, &change),
                Some(Undo::Import(id)) => self.registry.remove(&id),
                Some(Undo::ImportedKey(source, id)) => self.keys.remove(source, id),
                Some(Undo::Lock(state, relock_time)) => {
                    self.keys.lock_to(state);
                    self.relock_time = relock_time;
                }
                Some(Undo::Active(id, active)) => {
                    self.registry.set_active(&id, active);
                }
                Some(Undo::Legacy(change)) => {
                    let all = self.legacy.as_mut().expect("a legacy wallet");
                    let keys: Vec<_> = change.new_loose_keys(all).collect();
                    all.undo(change);
                    for id in keys {
                        if !self.keys.forget(&id) {
                            self.fail("a key could not be taken back".into());
                        }
                    }
                }
                Some(Undo::Keys(keys)) => self.keys = *keys,
                Some(Undo::Root(old)) => self.keys.take_back_root(*old),
                Some(Undo::Sources(old)) => self.registry = *old,
                Some(Undo::ImportGeneration(generation)) => self.import_generation = generation,
                Some(Undo::Reserved(token, Some(place))) => {
                    self.reserved.insert(token, place);
                }
                Some(Undo::Reserved(token, None)) => {
                    self.reserved.remove(&token);
                }
                Some(Undo::Ledger(change)) => self.ledger.undo(change),
                Some(Undo::Coins(change)) => self.coins.undo(change),
                None => {}
            }
        }
    }

    fn rollback(&mut self) {
        // SQLite ends the transaction itself after some errors.
        if std::mem::take(&mut self.in_transaction) && !self.db.conn.is_autocommit() {
            let _ = self.sql(|conn| conn.execute_batch("ROLLBACK"));
        }
        self.undo_to(0);
        self.notices.clear();
        self.broadcasts.clear();
        self.group = None;
    }

    /// The database, for a change of the whole file. No transaction is under way.
    pub fn file(&mut self) -> &mut Db {
        assert!(!self.in_transaction, "a new file inside `write`");
        &mut self.db
    }

    /// Closes the file and keeps its directory's lock.
    pub fn into_lock(self) -> Option<DirLock> {
        self.db.into_lock()
    }

    pub fn keys_mut(&mut self) -> &mut Keystore {
        &mut self.keys
    }

    /// Notes an unlock that may follow, so that it goes when the write does.
    pub fn note_lock(&mut self) {
        self.undo.push(Undo::Lock(self.keys.lock_state(), self.relock_time));
    }

    /// Nothing is written after this.
    pub fn fail(&self, text: String) -> WalletError {
        tracing::error!("Wallet {}: {text}", self.db.file().display());
        WalletError::Database(self.failure.get_or_init(|| text).clone())
    }

    /// Runs `f`, which commits what it writes itself, and gives its notices beside those that wait
    /// for a commit.
    pub fn aside<T>(&mut self, f: impl FnOnce(&mut WalletState) -> T) -> (T, Vec<Notice>) {
        let waiting = self.notices.len();
        let out = f(self);
        (out, self.notices.split_off(waiting.min(self.notices.len())))
    }

    /// Makes the writes so far durable, which nothing undoes any more, then submits the transactions
    /// that wait for that. Returns the notices to give once the lock is released.
    pub fn commit_writes(&mut self) -> Result<Vec<Notice>> {
        if self.in_transaction {
            self.sql(|conn| conn.execute_batch("COMMIT"))?;
            self.in_transaction = false;
        }
        self.undo.clear();
        let queued = std::mem::take(&mut self.broadcasts);
        self.submit(queued);
        self.undo.clear();
        self.group = None;
        Ok(std::mem::take(&mut self.notices))
    }

    /// Commits the group of steps that waits for it, if there is one, and returns its notices.
    /// When that fails nothing of the group stays, and [`check`](Self::check) tells it.
    pub fn end_group(&mut self) -> Vec<Notice> {
        if self.group.is_none() {
            return Vec::new();
        }
        Transaction::new(self).commit().unwrap_or_default()
    }
}

/// The writes of one [`Wallet::with`](dashd_wallet_api::Wallet::with). Dropping it without
/// [`commit`](Self::commit) or [`join_group`](Self::join_group) undoes them, and those of the
/// group it is in.
pub(crate) struct Transaction<'a> {
    state: &'a mut WalletState,
    stays_open: bool,
    had_failed: bool,
}

impl<'a> Transaction<'a> {
    pub fn new(state: &'a mut WalletState) -> Transaction<'a> {
        Transaction {
            had_failed: state.failure.get().is_some(),
            state,
            stays_open: false,
        }
    }

    pub fn state(&mut self) -> &mut WalletState {
        self.state
    }

    /// [`WalletState::commit_writes`]. After a database error that the closure passed over, nothing
    /// is written.
    pub fn commit(self) -> Result<Vec<Notice>> {
        if let Some(text) = self.state.failure.get()
            && !self.had_failed
        {
            return Err(WalletError::Database(text.clone()));
        }
        self.state.commit_writes()
    }

    /// Leaves the writes to be committed with those of the steps before and after this one, or
    /// commits them all when they have waited long enough. The notices come with the commit.
    pub fn join_group(mut self) -> Result<Vec<Notice>> {
        if !self.state.in_transaction {
            return self.commit();
        }
        let group = self.state.group.get_or_insert_with(|| Group {
            steps: 0,
            since: now(),
        });
        group.steps += 1;
        if group.steps >= MAX_STEPS || now() - group.since >= MAX_WAIT {
            return self.commit();
        }
        self.stays_open = true;
        Ok(Vec::new())
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.stays_open {
            self.state.rollback();
        }
    }
}
