use std::cell::LazyCell;
use std::collections::HashMap;

use dash_signing::descriptor::hex;
use dash_signing::key_io::{Destination, extract_destination, hash160, parse_fully_valid};
use dashd_lockedpool::Secure;
use dashd_wallet_api::{
    AddressPurpose, Birth, BlockKey, DescriptorImport, DescriptorInfo, DumpEntry, HdInfo,
    HdSecrets, ImportOutcome, InfoOps as _, KeyId, KeyOps, KeyOrigin, KeyUse, LockState, Mnemonic,
    PubKeyInfo, SecretBytes, SigningData, SolvingData, TxState, Wallet as _, WalletError,
    WalletKey, WalletKind, WalletOps, flags,
};

use crate::Result;
use crate::keys::{check_passphrase, invalid_mnemonic};
use crate::ops::Ops;
use crate::spk::legacy::{LegacyKeys, rows};
use crate::spk::registry::Source;
use crate::stored::FEATURE_LATEST;

impl Ops<'_> {
    // Core: wallet/wallet.cpp:1936-1973, where each import returns false
    pub(super) fn legacy_only(&self) -> Result<()> {
        match self.wallet.kind() {
            WalletKind::Legacy => Ok(()),
            WalletKind::Descriptor => {
                Err(WalletError::Wallet("This type of wallet does not support this command".into()))
            }
        }
    }

    /// Whether secret keys can be imported now.
    fn takes_keys(&self) -> Result<()> {
        self.legacy_only()?;
        if self.flags() & flags::DISABLE_PRIVATE_KEYS != 0 {
            return Err(WalletError::Wallet(
                "Cannot import private keys to a wallet with private keys disabled".into(),
            ));
        }
        self.require(KeyUse::General)
    }

    /// What signs for `script`: one entry, or one for each descriptor that has it.
    fn signing_data_of(
        &self,
        script: &[u8],
        use_: KeyUse,
    ) -> Result<Vec<(SolvingData, Vec<WalletKey>)>> {
        if let Some(legacy) = self.state.legacy() {
            let public = legacy.solving_data(script).unwrap_or_default();
            let ids = public.pubkeys.iter().map(|key| hash160(&key.pubkey));
            let ids: Vec<_> = ids.filter(|id| legacy.key(id).is_some()).collect();
            if !ids.is_empty() {
                self.require(use_)?;
            }
            let secrets =
                ids.iter().filter_map(|id| self.state.legacy_secret(id, use_).transpose());
            return Ok(vec![(public, secrets.collect::<Result<_>>()?)]);
        }
        let sign = |(source, index): (&Source, u32)| {
            if self.state.keys().has_keys(source) {
                self.require(use_)?;
            }
            let public = source.descriptor.solving_data(index).unwrap_or_default();
            let keys = self.state.keys().of_source(source, use_);
            Ok((public, source.descriptor.signing_keys(index, &keys)))
        };
        self.state.registry().find_all(script).map(sign).collect()
    }

    /// Gives a wallet without a seed that of a mnemonic, or of a random one when it is empty. A
    /// blank descriptor wallet gets its descriptors too.
    // Core: wallet/scriptpubkeyman.cpp:409, wallet/wallet.cpp:4465
    fn add_mnemonic(&mut self, given: &[u8], passphrase: &[u8], new_pools: u32) -> Result<()> {
        let bits = self.state.params.mnemonic_bits;
        let keys = self.state.keys().with_mnemonic(given, passphrase, bits);
        match self.wallet.kind() {
            WalletKind::Legacy => {
                let keys = keys.ok_or_else(|| invalid_mnemonic("SetMnemonic"))?;
                self.state.add_hd_chain(keys, None, new_pools)
            }
            WalletKind::Descriptor => {
                let keys =
                    keys.ok_or_else(|| invalid_mnemonic("SetupDescriptorScriptPubKeyMans"))?;
                self.state.write(|state| {
                    state.replace_keys(keys)?;
                    state.create_descriptors()?;
                    state.set_flags(state.flags() & !flags::BLANK_WALLET)
                })
            }
        }
    }

    /// `GetKeyBirthTimes` for keys without one: the time of the first block that pays the key, or
    /// else of one that cannot be reorganized any more, less two hours.
    // Core: wallet/wallet.cpp:3022
    fn assumed_births(&self, legacy: &LegacyKeys) -> impl Fn(&KeyId) -> i64 {
        const TIMESTAMP_WINDOW: i64 = 2 * 60 * 60;
        let chain = self.state.chain();
        let safe = self
            .last_block()
            .and_then(|last| chain.find_ancestor_by_height(&last.hash, (last.height - 144).max(0)));
        let mut first: HashMap<KeyId, BlockKey> = HashMap::new();
        for entry in self.state.ledger().ordered() {
            let TxState::Confirmed {
                block,
                height,
                ..
            } = entry.tx.state
            else {
                continue;
            };
            let block = BlockKey {
                hash: block,
                height,
            };
            for output in entry.tx.tx.outputs() {
                if let Some(id) = legacy.affected_key(output.script_pubkey().as_bytes()) {
                    let first = first.entry(id).or_insert(block);
                    if block.height < first.height {
                        *first = block;
                    }
                }
            }
        }
        move |id| {
            let blocks = first.get(id).into_iter().chain(&safe);
            let block = blocks.min_by_key(|block| block.height);
            let time = block.and_then(|block| Some(chain.find_block(&block.hash)?.time));
            time.map_or(0, |time| time - TIMESTAMP_WINDOW)
        }
    }
}

/// An import's time as Core has it. 1 stands for one that is not known.
fn time_of(birth: Birth) -> i64 {
    match birth {
        Birth::Time(time) => time,
        Birth::Genesis | Birth::Height(_) => 1,
    }
}

impl KeyOps for Ops<'_> {
    fn lock_state(&self) -> LockState {
        self.state.keys().lock_state()
    }

    fn require(&self, use_: KeyUse) -> Result<()> {
        self.state.keys().require(use_)
    }

    fn unlocked_until(&self) -> i64 {
        self.state.relock_time
    }

    fn solving_data(&self, script: &[u8]) -> Option<SolvingData> {
        self.state.solving_data(script)
    }

    fn with_signing_data(
        &self,
        scripts: &[&[u8]],
        use_: KeyUse,
        f: &mut dyn FnMut(&SigningData),
    ) -> Result<()> {
        let mut public = SolvingData::default();
        let mut keys: Vec<WalletKey> = Vec::new();
        let mut parts = Vec::new();
        for script in scripts {
            parts.extend(self.signing_data_of(script, use_)?);
        }
        for (found, secrets) in parts {
            for script in found.redeem_scripts {
                if !public.redeem_scripts.contains(&script) {
                    public.redeem_scripts.push(script);
                }
            }
            for key in found.pubkeys {
                if !public.pubkeys.iter().any(|known| known.pubkey == key.pubkey) {
                    public.pubkeys.push(key);
                }
            }
            for key in secrets {
                if !keys.iter().any(|known| known.key_id() == key.key_id()) {
                    keys.push(key);
                }
            }
        }
        f(&SigningData::new(public, keys));
        Ok(())
    }

    fn with_key(&self, id: &KeyId, use_: KeyUse, f: &mut dyn FnMut(&WalletKey)) -> Result<bool> {
        if let Some(legacy) = self.state.legacy() {
            if legacy.key(id).is_none() {
                return Ok(false);
            }
            self.require(use_)?;
            let key = self.state.legacy_secret(id, use_)?;
            key.as_ref().map(f);
            return Ok(key.is_some());
        }
        let Some((source, index)) = self.state.registry().find_key(id) else {
            return Ok(false);
        };
        if !self.state.keys().has_keys(source) {
            return Ok(false);
        }
        self.require(use_)?;
        let find = self.state.keys().of_source(source, use_);
        let keys = source.descriptor.signing_keys(index, &find);
        let key = keys.iter().find(|key| key.key_id() == *id);
        key.map(f);
        Ok(key.is_some())
    }

    fn pubkey(&self, id: &KeyId) -> Option<PubKeyInfo> {
        if let Some(legacy) = self.state.legacy() {
            return Some(PubKeyInfo {
                pubkey: legacy.pubkey(id)?.to_vec(),
                origin: legacy.key_origin(id),
            });
        }
        let (source, index) = self.state.registry().find_key(id)?;
        let public = source.descriptor.solving_data(index)?;
        public.pubkeys.into_iter().find(|key| hash160(&key.pubkey) == *id)
    }

    fn key_origin(&self, id: &KeyId) -> Option<KeyOrigin> {
        match self.state.legacy() {
            Some(legacy) => legacy.key_origin(id),
            None => self.pubkey(id)?.origin,
        }
    }

    fn import_key(&mut self, key: &WalletKey, birth: Birth) -> Result<ImportOutcome> {
        let copy = WalletKey::new(key.secret().clone(), key.compressed());
        let mut outcomes = self.import_keys(&mut copy.into_iter().map(|key| (key, birth)))?;
        Ok(outcomes.pop().expect("one for each key"))
    }

    fn import_keys(
        &mut self,
        keys: &mut dyn Iterator<Item = (WalletKey, Birth)>,
    ) -> Result<Vec<ImportOutcome>> {
        self.takes_keys()?;
        let mut owed = None;
        let keys = keys.map(|(key, birth)| {
            let time = self.state.birth_time(birth);
            owed = Some(owed.map_or(time, |earliest: i64| earliest.min(time)));
            (key, time_of(birth))
        });
        let keys = keys.collect();
        let outcomes = self.state.import_secrets(keys)?;
        if let Some(time) = owed {
            self.owe_scan(time)?;
        }
        Ok(outcomes)
    }

    fn import_keys_at(
        &mut self,
        keys: &mut dyn Iterator<Item = WalletKey>,
        height: i32,
    ) -> Result<Vec<ImportOutcome>> {
        self.takes_keys()?;
        let first = self.state.birth_time(Birth::Height(height));
        let outcomes = self.state.import_secrets_at(keys.collect(), first)?;
        if !outcomes.is_empty() {
            self.owe_scan(first)?;
        }
        Ok(outcomes)
    }

    fn add_redeem_script(&mut self, script: &[u8]) -> Result<()> {
        self.import_scripts(&[script], 0)
    }

    /// It owes no scan: the scripts come with keys or addresses, which do. `importwallet` scans from
    /// the first key on, and a dump can have a script without a time.
    fn import_scripts(&mut self, scripts: &[&[u8]], timestamp: i64) -> Result<()> {
        self.legacy_only()?;
        self.state.import_redeem_scripts(scripts, timestamp)
    }

    fn import_pubkeys(
        &mut self,
        keys: &[PubKeyInfo],
        add_keypool: bool,
        internal: bool,
        timestamp: i64,
    ) -> Result<()> {
        self.legacy_only()?;
        // Core: wallet/rpc/backup.cpp:1408
        if add_keypool && self.flags() & flags::DISABLE_PRIVATE_KEYS == 0 {
            return Err(WalletError::InvalidParameter(
                "Keys can only be imported to the keypool when private keys are disabled".into(),
            ));
        }
        // Core: rpc/util.cpp:227
        if let Some(key) = keys.iter().find(|key| parse_fully_valid(&key.pubkey).is_none()) {
            let text = format!("Pubkey \"{}\" must be cryptographically valid.", hex(&key.pubkey));
            return Err(WalletError::InvalidAddressOrKey(text));
        }
        let pool = add_keypool.then(|| (internal, self.state.now()));
        self.state.import_public(|legacy| legacy.import_pubkeys(keys, pool, timestamp))?;
        if keys.is_empty() {
            return Ok(());
        }
        self.owe_scan(timestamp.max(1))
    }

    fn set_key_origins(&mut self, origins: &[(KeyId, KeyOrigin)]) -> Result<()> {
        self.legacy_only()?;
        self.state.import_public(|legacy| legacy.set_key_origins(origins))
    }

    fn import_script_pubkeys(
        &mut self,
        label: Option<&str>,
        scripts: &[&[u8]],
        have_solving_data: bool,
        timestamp: i64,
    ) -> Result<()> {
        self.legacy_only()?;
        self.state.write(|state| {
            state.import_public(|legacy| {
                legacy.import_script_pubkeys(scripts, have_solving_data, timestamp)
            })?;
            let Some(label) = label else {
                return Ok(());
            };
            for script in scripts {
                if let Some(address) = extract_destination(script) {
                    let purpose = Some(AddressPurpose::Receive);
                    state.set_label(&address.script(), label, purpose)?;
                }
            }
            Ok(())
        })?;
        if scripts.is_empty() {
            return Ok(());
        }
        self.owe_scan(timestamp.max(1))
    }

    fn import_descriptor(&mut self, descriptor: &DescriptorImport) -> Result<ImportOutcome> {
        let outcome = self.state.import_descriptor(descriptor)?;
        self.owe_scan(self.state.birth_time(descriptor.timestamp))?;
        Ok(outcome)
    }

    fn descriptors(
        &self,
        with_secrets: bool,
        f: &mut dyn FnMut(&DescriptorInfo, Option<Mnemonic<'_>>),
    ) -> Result<()> {
        if with_secrets {
            self.require(KeyUse::Export)?;
        }
        let (keys, io) = (self.state.keys(), &self.state.params.io);
        let secrets = match with_secrets {
            true => self.state.sql(|conn| keys.hd_secrets(conn, KeyUse::Export))?,
            false => None,
        };
        let secrets = secrets.as_ref().filter(|secrets| !secrets.mnemonic.as_bytes().is_empty());
        let mnemonic = secrets.map(|secrets| (&secrets.mnemonic, &secrets.passphrase));
        let coin_type = self.state.params.coin_type;
        let paths = [format!("/9h/{coin_type}h/4h/0h"), format!("/9'/{coin_type}'/4'/0'")];
        for source in self.state.registry().sources() {
            let descriptor = &source.descriptor;
            let text = match with_secrets {
                true => descriptor
                    .with_secrets(&keys.of_source(source, KeyUse::Export), io)
                    .map(|mut text| std::mem::take(&mut *text)),
                false => descriptor.normalized(io),
            };
            let text =
                text.ok_or_else(|| WalletError::Wallet("Can't get descriptor string.".into()))?;
            let coinjoin =
                descriptor.has_output_type() && paths.iter().any(|path| text.contains(path));
            let info = DescriptorInfo {
                descriptor: text,
                timestamp: descriptor.position().created,
                active: source.active.is_some(),
                internal: source.active,
                range: descriptor.range(),
                next_index: descriptor.next_index(),
                coinjoin,
            };
            f(&info, mnemonic.filter(|_| keys.is_of_root(source, io)));
        }
        Ok(())
    }

    fn have_watch_only(&self) -> bool {
        self.state.legacy().is_some_and(LegacyKeys::has_watched)
    }

    fn hd_info(&self) -> Option<HdInfo> {
        self.state.legacy()?.chain().map(|chain| chain.info.clone())
    }

    fn set_hd_seed(&mut self, seed: Option<&SecretBytes>, new_keypool: bool) -> Result<()> {
        self.legacy_only()?;
        let refused = |text: &str| Err(WalletError::Wallet(text.into()));
        if self.flags() & flags::DISABLE_PRIVATE_KEYS != 0 {
            return refused("Cannot set a HD seed to a wallet with private keys disabled");
        }
        if self.state.version < FEATURE_LATEST {
            return refused(
                "Cannot set a HD seed on a non-HD wallet. Use the upgradewallet RPC in order to \
                 upgrade a non-HD wallet to HD",
            );
        }
        if self.hd_enabled() {
            return refused("Cannot set a HD seed. The wallet already has a seed");
        }
        self.require(KeyUse::General)?;
        let Some(seed) = seed else {
            // A new mnemonic always comes with a new pool, and `new_keypool` makes a second one.
            // Core: wallet/scriptpubkeyman.cpp:444, wallet/rpc/wallet.cpp:944
            return self.add_mnemonic(&[], &[], 1 + u32::from(new_keypool));
        };
        // Core: wallet/rpc/wallet.cpp:923, wallet/rpc/util.cpp HaveKey
        let known = |compressed| {
            let secret: &[u8; 32] = seed.as_bytes().try_into().ok()?;
            let id = WalletKey::new(Secure::from_slice(secret), compressed)?.key_id();
            self.state.legacy()?.key(&id).map(drop)
        };
        let error = |text: &str| WalletError::InvalidAddressOrKey(text.into());
        if known(true).or_else(|| known(false)).is_some() {
            return Err(error(
                "Already have this key (either as an HD seed or as a loose private key)",
            ));
        }
        let keys = self.state.keys().with_seed(seed.as_bytes());
        let keys = keys.ok_or_else(|| error("Invalid private key: SetSeed failed"))?;
        self.state.add_hd_chain(keys, Some(seed), new_keypool.into())
    }

    fn with_passphrase(
        &mut self,
        passphrase: &SecretBytes,
        f: &mut dyn FnMut(&mut dyn WalletOps) -> Result<()>,
    ) -> Result<()> {
        let wallet = self.wallet;
        wallet.refuse_during_scan("locking the wallet")?;
        let done = self.state.reopen_keys(passphrase, &wallet.kdf).and_then(|()| f(self));
        if self.state.keys().lock_state() != LockState::Unencrypted {
            self.state.close_keys();
        }
        done
    }

    // Core: wallet/rpc/wallet.cpp:375-437
    fn upgrade_to_hd(
        &mut self,
        mnemonic: Option<&SecretBytes>,
        passphrase: Option<&SecretBytes>,
    ) -> Result<()> {
        let refused = |text: &str| Err(WalletError::Wallet(text.into()));
        if self.hd_enabled() {
            return refused("Cannot upgrade a wallet to HD if it is already upgraded to HD");
        }
        if self.flags() & flags::DISABLE_PRIVATE_KEYS != 0 {
            return refused("Private keys are disabled for this wallet");
        }
        let [mnemonic, passphrase] =
            [mnemonic, passphrase].map(|given| given.map_or(&[][..], SecretBytes::as_bytes));
        check_passphrase(passphrase, self.state.params.allow_long_passphrase)
            .map_err(WalletError::InvalidParameter)?;
        self.require(KeyUse::General)?;
        // An imported wallet can have an earlier version.
        self.upgrade(0)?;
        self.add_mnemonic(mnemonic, passphrase, 1)
    }

    fn hd_enabled(&self) -> bool {
        self.state.hd_enabled()
    }

    fn with_hd_secrets(&self, f: &mut dyn FnMut(&HdSecrets)) -> Result<bool> {
        let Some(chain) = self.state.legacy().and_then(LegacyKeys::chain) else {
            return Ok(false);
        };
        self.require(KeyUse::Export)?;
        let keys = self.state.keys();
        let secrets = self.state.sql(|conn| keys.hd_secrets(conn, KeyUse::Export))?;
        let is_right = |all: &HdSecrets| rows::seed_id(all.seed.as_bytes()) == chain.info.chain_id;
        let Some(secrets) = secrets.filter(is_right) else {
            return Err(WalletError::Wallet("Wallet corrupted".into()));
        };
        f(&secrets);
        Ok(true)
    }

    fn dump(&self, f: &mut dyn FnMut(DumpEntry<'_>)) -> Result<()> {
        self.legacy_only()?;
        self.require(KeyUse::Export)?;
        let Some(legacy) = self.state.legacy() else {
            return Ok(());
        };
        let assumed = LazyCell::new(|| self.assumed_births(legacy));
        let mut keys: Vec<_> = legacy
            .key_metas()
            .filter(|(id, meta)| meta.created != 0 || legacy.key(id).is_some())
            .map(|(id, meta)| match meta.created {
                0 => ((*assumed)(id), *id),
                created => (created, *id),
            })
            .collect();
        keys.sort_unstable();
        for (birth, id) in keys {
            let origin = legacy.details(&Destination::PkHash(id).script()).and_then(|d| d.origin);
            f(DumpEntry::Key {
                id,
                key: self.state.legacy_secret(&id, KeyUse::Export)?.as_ref(),
                birth,
                in_pool: legacy.in_pool(&id),
                path: origin.as_ref().map(|origin| &origin.path[..]),
            });
        }
        for (id, script) in legacy.redeem_scripts() {
            f(DumpEntry::Script {
                script,
                created: legacy.script_time(id),
            });
        }
        Ok(())
    }
}
