//! Legacy wallets with their files, against what dashd does.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use dash_consensus::subsidy::COIN;
use dash_signing::descriptor::{format_hd_keypath, hex, multisig_script};
use dash_signing::key_io::{Destination, decode_destination, decode_secret, hash160};
use dashd_lockedpool::Secure;
use dashd_wallet_api::fake::FakeChain;
use dashd_wallet_api::{
    AddressOps as _, AddressPurpose, Birth, CoinControl, CoinFilter, CreateOptions, DumpEntry,
    ImportOutcome, InfoOps as _, IsMine, KeyId, KeyOps as _, KeyOrigin, KeyUse, LockState,
    MonitorSet, Pool, PubKeyInfo, Recipient, Script, SecretBytes, Wallet, WalletChain as _,
    WalletError, WalletKey, WalletListener, WalletLoader as _, WalletOps, flags, with_ops,
};
use rusqlite::Connection;
use serde_json::Value;
use tempfile::TempDir;

use super::encrypt::{FIRST, secret};
use super::ledger::{info, pay, rig_with};
use super::{
    KEYPOOL, State, ahead, code_and_text, config, create_legacy, hd, label, open_on, service, state,
};
use crate::inbox::Event;
use crate::keys::Keystore;
use crate::ops::Ops;
use crate::spk::legacy::rows::seed_id;
use crate::spk::legacy::tests::{
    address, after_load, bytes, capture, described, described_key, list, number, regtest,
    script_of, text,
};
use crate::spk::legacy::{LegacyKeys, p2pkh};
use crate::wallet::LoadedWallet;
use crate::{HdDefaults, Options, Result, ServiceConfig, WalletService, lock};

pub(super) fn legacy() -> CreateOptions {
    CreateOptions {
        descriptors: false,
        ..CreateOptions::default()
    }
}

fn wallet_key(wif: &str) -> WalletKey {
    let key = decode_secret(wif, &regtest()).expect("a key");
    WalletKey::new(Secure::from_slice(key.secret.bytes()), key.compressed).expect("a key")
}

/// The key whose secret has `byte` in every place.
pub(super) fn key(byte: u8) -> WalletKey {
    WalletKey::new(Secure::from_slice(&[byte; 32]), true).expect("a key")
}

/// A wallet that does what dashd did in the capture.
struct Replay {
    dir: TempDir,
    chain: Arc<FakeChain>,
    wallet: Option<Arc<LoadedWallet>>,
    /// The passphrase while the wallet is unlocked.
    passphrase: Option<SecretBytes>,
    /// Loads the wallet again after each step. A public key then loses what dashd has of it in
    /// memory only, and in the capture: its time and that it is its own master key.
    loads: bool,
}

impl Replay {
    fn new(hd: HdDefaults, options: CreateOptions, steps: &[Value]) -> Replay {
        let dir = tempfile::tempdir().expect("a directory under TMPDIR");
        let chain = FakeChain::new();
        chain.set_time(number(&steps[0]["time"]));
        let config = ServiceConfig {
            hd,
            ..config(dir.path())
        };
        let service = WalletService::new(config, chain.clone());
        let wallet = service.create("w", options).expect("creates").wallet;
        service.unload(wallet, None).expect("unloads");
        let wallet = Some(open_on(dir.path(), "w", KEYPOOL, chain.clone()));
        let replay = Replay {
            dir,
            chain,
            wallet,
            passphrase: None,
            loads: true,
        };
        replay.check(&steps[0]);
        replay
    }

    fn wallet(&self) -> &LoadedWallet {
        self.wallet.as_ref().expect("open")
    }

    fn keys(&self) -> LegacyKeys {
        self.wallet().scope(|ops| Ok(ops.state.legacy().cloned())).expect("reads").expect("legacy")
    }

    /// Does each step after the first: in a write that fails, then for good, and then reads the
    /// wallet from its file when it `loads`. A step with a passphrase is done once.
    fn run(&mut self, steps: &[Value]) {
        for step in &steps[1..] {
            self.chain.set_time(number(&step["time"]));
            if self.passphrase_step(step) {
                self.check(step);
                self.reopen();
                self.check(step);
                continue;
            }
            let (keys, monitored) = (self.keys(), self.wallet().monitor_set());
            let failed = self.wallet().scope(|ops| {
                self.step(ops, step);
                Err::<(), _>(WalletError::Misc("no".into()))
            });
            assert!(failed.is_err());
            assert_eq!(self.keys(), keys, "{step}");
            let undone = self.wallet().monitor_set();
            assert_eq!(sorted(undone), sorted(monitored.clone()), "{step}");

            let done = self.wallet().scope(|ops| {
                self.step(ops, step);
                Ok(())
            });
            done.expect("writes");
            self.check(step);
            let now = self.wallet().monitor_set();
            let grown = now.scripts.len() > monitored.scripts.len();
            assert!(!grown || now.generation > monitored.generation, "{step}");
            assert!(monitored.scripts.iter().all(|script| now.scripts.contains(script)));

            if self.loads {
                let keys = after_load(&keys, &self.keys());
                self.reopen();
                assert_eq!(self.keys(), keys, "{step}");
            }
        }
    }

    fn reopen(&mut self) {
        self.wallet = None;
        self.wallet = Some(open_on(self.dir.path(), "w", KEYPOOL, self.chain.clone()));
        if let Some(passphrase) = &self.passphrase {
            self.wallet().unlock(passphrase, 1000, false).expect("unlocks");
        }
    }

    fn passphrase_step(&mut self, step: &Value) -> bool {
        let passphrase = || SecretBytes::new(text(&step["params"][0]).into());
        match text(&step["call"]) {
            "encryptwallet" => self.wallet().encrypt(&passphrase()).expect("encrypts"),
            "walletpassphrase" => {
                self.passphrase = Some(passphrase());
                self.wallet().unlock(&passphrase(), 1000, false).expect("unlocks");
            }
            "walletlock" => {
                self.passphrase = None;
                self.wallet().lock().expect("locks");
            }
            _ => return false,
        }
        true
    }

    fn step(&self, ops: &mut Ops<'_>, step: &Value) {
        let params = step["params"].as_array().map_or(&[][..], Vec::as_slice);
        match text(&step["call"]) {
            call @ ("getnewaddress" | "getrawchangeaddress") => {
                let internal = call == "getrawchangeaddress";
                let found = if internal {
                    ops.new_change_destination()
                } else {
                    ops.new_destination("", None)
                };
                let random = ops.hd_info().is_none() && ops.can_get_addresses(internal);
                match step.get("result") {
                    Some(_) if random && ops.flags() & flags::DISABLE_PRIVATE_KEYS == 0 => {
                        found.expect("an address");
                    }
                    Some(result) => {
                        assert_eq!(address(&found.expect("an address")), text(result));
                    }
                    // The command asks `can_get_addresses` first, and gives -4 when it says no.
                    None => {
                        let code = if ops.can_get_addresses(internal) {
                            -12
                        } else {
                            -4
                        };
                        assert_eq!(number(&step["error"]["code"]), code, "{step}");
                        let ran_out = "Error: Keypool ran out, please call keypoolrefill first";
                        let error = code_and_text(found.expect_err("no key"));
                        assert_eq!(error, (-12, ran_out.to_owned()));
                    }
                }
            }
            "keypoolrefill" => {
                ops.top_up(params[0].as_u64().map(|size| size as u32)).expect("tops up");
            }
            "newkeypool" => ops.new_keypool().expect("writes"),
            "block" => self.pay(ops, &bytes(text(&step["script"])), number(&step["block_time"])),
            "rescanblockchain" => {
                for block in list(&step["blocks"]) {
                    self.pay(ops, &bytes(text(&block[0])), number(&block[1]));
                }
            }
            "addmultisigaddress" => {
                let keys: Vec<_> = list(&params[1]).iter().map(|key| bytes(text(key))).collect();
                let redeem = multisig_script(number(&params[0]) as usize, &keys);
                let script = Destination::ScriptHash(hash160(&redeem)).script();
                ops.import_scripts(&[&redeem, &script], 0).expect("writes");
            }
            "importaddress" => {
                let given = text(&params[0]);
                let mut scripts = Vec::new();
                if let Some(address) = decode_destination(given, &regtest()) {
                    scripts.push(address.script());
                } else {
                    let script = bytes(given);
                    ops.import_scripts(&[&script], 0).expect("writes");
                    if params[3] == true {
                        scripts.push(Destination::ScriptHash(hash160(&script)).script());
                    }
                    scripts.push(script);
                }
                let scripts: Vec<_> = scripts.iter().map(Vec::as_slice).collect();
                ops.import_script_pubkeys(Some(""), &scripts, false, 1).expect("writes");
            }
            "importpubkey" => {
                let pubkey = bytes(text(&params[0]));
                let script = Destination::PkHash(hash160(&pubkey)).script();
                ops.import_script_pubkeys(Some(""), &[&script], true, 1).expect("writes");
                let key = PubKeyInfo {
                    pubkey,
                    origin: None,
                };
                ops.import_pubkeys(&[key], false, false, 1).expect("writes");
            }
            "importprivkey" => import_key(ops, text(&params[0]), 1),
            "importmulti" => import_multi(ops, &params[0][0]),
            other => panic!("{other}"),
        }
    }

    /// A block of that time, which pays to `script`.
    fn pay(&self, ops: &mut Ops<'_>, script: &[u8], time: i64) {
        let n = self.chain.tip().expect("a tip").height as u8;
        let mut block = info(&self.chain, &self.chain.mine(vec![pay(n, &[(script, 1)])]).hash);
        block.max_time = time;
        ops.apply(Event::Connected(block)).expect("writes");
    }

    fn check(&self, step: &Value) {
        with_ops(self.wallet(), |ops| {
            check_pool(ops, step);
            for info in step["info"].as_array().into_iter().flatten() {
                check_address(ops, info, self.loads && info["iswatchonly"] == true);
            }
            Ok(())
        })
        .expect("reads");
    }
}

fn sorted(mut set: MonitorSet) -> MonitorSet {
    set.scripts.sort_unstable();
    set
}

fn import_key(ops: &mut dyn WalletOps, wif: &str, time: i64) {
    let key = wallet_key(wif);
    let script = Destination::PkHash(key.key_id()).script();
    let before = ops.is_mine(&script);
    let outcome = ops.import_key(&key, Birth::Time(time)).expect("writes");
    assert!(!matches!(outcome, ImportOutcome::AlreadyPresent));
    assert!(before.is_empty() || matches!(outcome, ImportOutcome::Upgraded(_)));
    assert_eq!(ops.is_mine(&script), IsMine::SPENDABLE);
}

fn import_multi(ops: &mut dyn WalletOps, request: &Value) {
    let time = number(&request["timestamp"]);
    if let Some(wif) = request["keys"].get(0) {
        import_key(ops, text(wif), time);
    }
    let key = match request.get("desc") {
        Some(desc) => Some(described_key(text(desc))),
        None => request["pubkeys"].get(0).map(|key| PubKeyInfo {
            pubkey: bytes(text(key)),
            origin: None,
        }),
    };
    let script = match &key {
        Some(key) => Destination::PkHash(hash160(&key.pubkey)).script(),
        None => script_of(text(&request["scriptPubKey"]["address"])),
    };
    let internal = request["internal"] == true;
    if let Some(key) = key {
        if let Some(origin) = &key.origin {
            ops.set_key_origins(&[(hash160(&key.pubkey), origin.clone())]).expect("writes");
        }
        let keypool = request["keypool"] == true;
        ops.import_pubkeys(&[key], keypool, internal, time).expect("writes");
    }
    let label = (!internal).then_some("");
    ops.import_script_pubkeys(label, &[&script], true, time).expect("writes");
}

/// `getwalletinfo`'s fields of the key pool.
fn check_pool(ops: &dyn WalletOps, step: &Value) {
    let (pool, info) = (&step["pool"], ops.info());
    assert_eq!(info.key_pool_size, pool["keypoolsize"], "{step}");
    assert_eq!(info.key_pool_size_internal, pool["keypoolsize_hd_internal"], "{step}");
    assert_eq!(info.key_pool_oldest, pool["keypoololdest"].as_i64(), "{step}");
    let accounts = info.hd.map(|hd| {
        let mut id = hd.chain_id;
        id.reverse();
        assert_eq!(hex(&id), text(&pool["hdchainid"]));
        hd.accounts
    });
    let accounts = accounts.unwrap_or_default();
    let expected = pool["hdaccounts"].as_array().map_or(&[][..], Vec::as_slice);
    assert_eq!(accounts.len(), expected.len());
    for (account, expected) in accounts.iter().zip(expected) {
        let account = account.expect("the account");
        assert_eq!(account.external_index, expected["hdexternalkeyindex"], "{step}");
        assert_eq!(account.internal_index, expected["hdinternalkeyindex"], "{step}");
    }
}

/// `getaddressinfo`, but for what a load `forgot`.
fn check_address(ops: &dyn WalletOps, expected: &Value, forgot: bool) {
    let script = bytes(text(&expected["scriptPubKey"]));
    let info = ops.address_info(&script);
    assert_eq!(info.is_mine.contains(IsMine::SPENDABLE), expected["ismine"], "{expected}");
    assert_eq!(info.is_mine.contains(IsMine::WATCH_ONLY), expected["iswatchonly"], "{expected}");
    assert_eq!(info.solvable, expected["solvable"], "{expected}");
    let data = ops.solving_data(&script);
    let desc = data.as_ref().and_then(|data| described(&script, data));
    if !forgot {
        assert_eq!(desc.as_deref(), expected.get("desc").map(text));
        assert_eq!(info.timestamp, expected.get("timestamp").map(number), "{expected}");
    }
    let path = |origin: &KeyOrigin| format!("m{}", format_hd_keypath(&origin.path, true));
    assert_eq!(info.origin.as_ref().map(path).as_deref(), expected.get("hdkeypath").map(text));
    let fingerprint = info.origin.as_ref().map(|origin| hex(&origin.fingerprint));
    assert_eq!(fingerprint.as_deref(), expected.get("hdmasterfingerprint").map(text));
    assert_eq!(info.hd_chain_id.is_some(), expected.get("hdchainid").is_some());

    // Each public key of a script that is spendable has its secret key.
    if info.is_mine == IsMine::SPENDABLE && ops.lock_state() != LockState::Locked {
        let scripts: [&[u8]; 1] = [&script];
        ops.with_signing_data(&scripts, KeyUse::General, &mut |data| {
            assert!(!data.public.pubkeys.is_empty());
            for public in &data.public.pubkeys {
                let id = hash160(&public.pubkey);
                assert_eq!(data.key(&id).expect("the key").pubkey(), public.pubkey);
            }
        })
        .expect("reads");
    }
}

#[test]
fn an_hd_wallet_does_what_dashd_does() {
    let capture = capture();
    for steps in [&capture["hd"]["steps"], &capture["restored"]] {
        Replay::new(hd(), legacy(), list(steps)).run(list(steps));
    }
}

#[test]
fn a_wallet_without_a_chain_does_what_dashd_does() {
    let options = HdDefaults {
        use_hd: Some(false),
        ..hd()
    };
    let capture = capture();
    let steps = list(&capture["loose"]);
    Replay::new(options, legacy(), steps).run(steps);
}

#[test]
fn imports_do_what_they_do_in_dashd() {
    let blank = || CreateOptions {
        blank: true,
        ..legacy()
    };
    let capture = capture();
    let steps = list(&capture["imports"]["steps"]);
    for loads in [false, true] {
        let mut replay = Replay::new(hd(), blank(), steps);
        replay.loads = loads;
        replay.run(steps);
        let flags = with_ops(replay.wallet(), |ops| Ok(ops.flags())).expect("reads");
        assert_eq!(flags & flags::BLANK_WALLET, 0);
    }
}

#[test]
fn a_pool_of_imported_public_keys_does_what_dashd_does() {
    let watch_only = || CreateOptions {
        disable_private_keys: true,
        ..legacy()
    };
    let capture = capture();
    let steps = list(&capture["watch"]["steps"]);
    for loads in [false, true] {
        let mut replay = Replay::new(hd(), watch_only(), steps);
        replay.loads = loads;
        replay.run(steps);
    }
}

/// The options of [`hd`] with a seed as `-hdseed` gives it.
pub(super) fn seeded(seed: &str) -> HdDefaults {
    HdDefaults {
        seed: Some(SecretBytes::new(seed.into())),
        ..hd()
    }
}

pub(super) fn no_chain() -> HdDefaults {
    HdDefaults {
        use_hd: Some(false),
        ..HdDefaults::default()
    }
}

pub(super) fn service_with(hd: HdDefaults) -> (TempDir, Arc<WalletService>) {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let service = again(dir.path(), hd);
    (dir, service)
}

pub(super) fn again(dir: &Path, hd: HdDefaults) -> Arc<WalletService> {
    let config = ServiceConfig {
        hd,
        ..config(dir)
    };
    WalletService::new(config, FakeChain::new())
}

pub(super) fn new_address(wallet: &dyn Wallet) -> String {
    address(&with_ops(wallet, |ops| ops.new_destination("", None)).expect("an address"))
}

/// The seed, the mnemonic and the passphrase.
pub(super) fn secrets(ops: &dyn WalletOps) -> Option<[Vec<u8>; 3]> {
    let mut found = None;
    let is_hd = ops.with_hd_secrets(&mut |hd| {
        found = Some([&hd.seed, &hd.mnemonic, &hd.passphrase].map(|one| one.as_bytes().to_vec()));
    });
    assert_eq!(is_hd.expect("reads"), found.is_some());
    found
}

/// One line of the dump. A key has its birth time, its id, whether it is in the pool, its path and
/// its secret key.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Line {
    Key(i64, KeyId, bool, Option<Vec<u32>>, Option<Vec<u8>>),
    Script(Script, Option<i64>),
}

pub(super) fn dump(ops: &dyn WalletOps) -> Vec<Line> {
    let mut lines = Vec::new();
    ops.dump(&mut |entry| {
        lines.push(match entry {
            DumpEntry::Key {
                id,
                key,
                birth,
                in_pool,
                path,
            } => {
                assert!(key.is_none_or(|key| key.key_id() == id));
                let secret = key.map(|key| key.secret()[..].to_vec());
                Line::Key(birth, id, in_pool, path.map(<[u32]>::to_vec), secret)
            }
            DumpEntry::Script {
                script,
                created,
            } => Line::Script(script.to_vec(), created),
        });
    })
    .expect("reads");
    lines
}

/// Adds what a legacy wallet has and a file keeps.
pub fn add_state(ops: &dyn WalletOps, state: &mut State) -> Result<()> {
    for line in dump(ops) {
        match line {
            Line::Key(_, id, ..) => state.insert(format!("key {id:?}"), format!("{line:?}")),
            // The file does not have its time.
            Line::Script(script, _) => state.insert(format!("redeem script {script:?}"), "".into()),
        };
    }
    let info = ops.info();
    state.insert("HD chain".into(), format!("{:?}", info.hd));
    let sizes = [info.key_pool_size, info.key_pool_size_internal];
    state.insert("key pool".into(), format!("{sizes:?} {:?}", info.key_pool_oldest));
    ops.with_hd_secrets(&mut |hd| {
        let secrets = [&hd.seed, &hd.mnemonic, &hd.passphrase];
        state.insert("HD secrets".into(), format!("{:?}", secrets.map(|one| one.as_bytes())));
    })?;
    Ok(())
}

/// Every way to give a wallet the seed of dashd's HD wallet ends with its addresses.
#[test]
fn every_way_to_a_seed_gives_dashds_addresses() {
    let capture = capture();
    let (seed, external) = (text(&capture["hd"]["seed"]), list(&capture["hd"]["external"]));
    let phrase =
        |of: &HdDefaults| [of.mnemonic.as_bytes().to_vec(), of.passphrase.as_bytes().to_vec()];
    type Setup = fn(&mut dyn WalletOps, &[u8]) -> Result<()>;
    let nothing: Setup = |_, _| Ok(());
    let set_seed: Setup = |ops, seed| ops.set_hd_seed(Some(&SecretBytes::new(seed.into())), true);
    let upgrade: Setup = |ops, _| {
        let hd = hd();
        ops.upgrade_to_hd(Some(&hd.mnemonic), Some(&hd.passphrase))
    };
    let blank = || CreateOptions {
        blank: true,
        ..legacy()
    };
    let none = || [Vec::new(), Vec::new()];
    for (options, create, setup, words) in [
        (hd(), legacy(), nothing, phrase(&hd())),
        (seeded(seed), legacy(), nothing, none()),
        (no_chain(), legacy(), set_seed, none()),
        (no_chain(), legacy(), upgrade, phrase(&hd())),
        (HdDefaults::default(), blank(), set_seed, none()),
        (HdDefaults::default(), blank(), upgrade, phrase(&hd())),
        (
            HdDefaults::default(),
            CreateOptions {
                blank: true,
                ..CreateOptions::default()
            },
            upgrade,
            none(),
        ),
    ] {
        let is_legacy = !create.descriptors;
        let (dir, service) = service_with(options);
        let wallet = service.create("w", create).expect("creates").wallet;
        let before = sorted(wallet.monitor_set());
        let undone = with_ops(&*wallet, |ops| {
            setup(ops, &bytes(seed))?;
            Err::<(), _>(WalletError::Misc("no".into()))
        });
        assert_eq!(undone, Err(WalletError::Misc("no".into())));
        assert_eq!(sorted(wallet.monitor_set()), before);
        with_ops(&*wallet, |ops| setup(ops, &bytes(seed))).expect("writes");
        assert_eq!(new_address(&*wallet), text(&external[0]));
        service.unload(wallet, None).expect("unloads");
        let service = again(dir.path(), HdDefaults::default());
        let wallet = service.load("w", None).expect("loads").wallet;
        assert_eq!(new_address(&*wallet), text(&external[1]));
        with_ops(&*wallet, |ops| {
            assert_eq!(ops.flags() & flags::BLANK_WALLET, 0);
            assert!(ops.hd_enabled());
            let [mnemonic, passphrase] = words;
            let expected = is_legacy.then(|| [bytes(seed), mnemonic, passphrase]);
            assert_eq!(secrets(ops), expected);
            Ok(())
        })
        .expect("reads");
    }
}

/// What the commands refuse before they call, the wallet refuses too.
#[test]
fn a_second_seed_is_refused() {
    let (_dir, service) = service_with(HdDefaults::default());
    let error = |options: CreateOptions, f: &dyn Fn(&mut dyn WalletOps) -> Result<()>| {
        let wallet = service.create("w", options).expect("creates").wallet;
        let error = with_ops(&*wallet, |ops| f(ops)).expect_err("is refused");
        service.unload(wallet, None).expect("unloads");
        std::fs::remove_dir_all(_dir.path().join("w")).expect("removes");
        code_and_text(error)
    };
    let refused = |code, text: &str| (code, text.to_owned());
    let has = refused(-4, "Cannot set a HD seed. The wallet already has a seed");
    assert_eq!(error(legacy(), &|ops| ops.set_hd_seed(None, true)), has);
    let has = refused(-4, "Cannot upgrade a wallet to HD if it is already upgraded to HD");
    assert_eq!(error(legacy(), &|ops| ops.upgrade_to_hd(None, None)), has);
    assert_eq!(error(CreateOptions::default(), &|ops| ops.upgrade_to_hd(None, None)), has);
    let watch_only = || CreateOptions {
        disable_private_keys: true,
        ..legacy()
    };
    let never = refused(-4, "Cannot set a HD seed to a wallet with private keys disabled");
    assert_eq!(error(watch_only(), &|ops| ops.set_hd_seed(None, true)), never);
    let never = refused(-4, "Private keys are disabled for this wallet");
    assert_eq!(error(watch_only(), &|ops| ops.upgrade_to_hd(None, None)), never);
    let kind = refused(-4, "This type of wallet does not support this command");
    assert_eq!(error(CreateOptions::default(), &|ops| ops.set_hd_seed(None, true)), kind);
    assert_eq!(error(CreateOptions::default(), &|ops| ops.new_keypool()), kind);

    let blank = || CreateOptions {
        blank: true,
        ..legacy()
    };
    let words = SecretBytes::new(b"not a mnemonic".to_vec());
    let bad = refused(-1, "SetMnemonic: invalid mnemonic");
    assert_eq!(error(blank(), &|ops| ops.upgrade_to_hd(Some(&words), None)), bad);
    for compressed in [true, false] {
        let known =
            refused(-5, "Already have this key (either as an HD seed or as a loose private key)");
        let found = error(blank(), &|ops| {
            let key = WalletKey::new(Secure::from_slice(&[7; 32]), compressed).expect("a key");
            ops.import_key(&key, Birth::Genesis)?;
            ops.set_hd_seed(Some(&SecretBytes::new(vec![7; 32])), true)
        });
        assert_eq!(found, known);
    }
}

#[test]
fn a_seed_option_that_is_not_hex_is_refused() {
    for seed in ["", "0", "xy", "00 "] {
        let (_dir, service) = service_with(seeded(seed));
        let error = service.create("w", legacy()).expect_err("is refused");
        let text = "Wallet creation failed. Create -- Incorrect seed, it should be a hex string";
        assert_eq!(code_and_text(error), (-4, text.to_owned()));
        let error = service.create("d", CreateOptions::default()).expect_err("is refused");
        assert_eq!(code_and_text(error), (-4, text.to_owned()));
    }
    // A wallet without a chain does not ask for it.
    let (_dir, service) = service_with(HdDefaults {
        use_hd: Some(false),
        ..seeded("xy")
    });
    service.create("w", legacy()).expect("creates");
}

/// As in dashd, where the options of the command line stay for the whole run.
// Core: util/system.cpp:740 clears forced settings only.
#[test]
fn every_new_wallet_gets_the_seed_of_the_options() {
    let made = |hd: HdDefaults| {
        let (_dir, service) = service_with(hd);
        ["first", "second"].map(|name| {
            let wallet = service.create(name, legacy()).expect("creates").wallet;
            new_address(&*wallet)
        })
    };
    let capture = capture();
    let expected = text(&capture["hd"]["external"][0]);
    assert_eq!(made(hd()), [expected; 2]);
    let [first, second] = made(seeded("00112233"));
    assert_eq!(first, second);
}

/// `-usehd` does not change a wallet that is there.
#[test]
fn use_hd_must_fit_a_wallet_that_loads() {
    let set = |on: bool| HdDefaults {
        use_hd: Some(on),
        ..HdDefaults::default()
    };
    let (dir, service) = service_with(set(true));
    drop(service.create("hd", legacy()).expect("creates"));
    drop(service.create("descriptors", CreateOptions::default()).expect("creates"));
    service.shutdown().expect("closes");
    drop(service);
    let service = again(dir.path(), set(false));
    let watch_only = CreateOptions {
        disable_private_keys: true,
        ..legacy()
    };
    drop(service.create("random", legacy()).expect("creates"));
    drop(service.create("watch-only", watch_only).expect("creates"));
    let error = |service: &WalletService, name: &str| {
        service.load(name, None).map(drop).map_err(code_and_text)
    };
    let text = |name: &str, what: &str| {
        Err((-4, format!("Wallet loading failed. Error loading {name}: You can't {what} wallet")))
    };
    for name in ["hd", "descriptors"] {
        let expected = text(name, "disable HD on an already existing HD");
        assert_eq!(error(&service, name), expected);
    }
    service.shutdown().expect("closes");
    drop(service);
    let service = again(dir.path(), set(true));
    let expected = text("random", "enable HD on an already existing non-HD");
    assert_eq!(error(&service, "random"), expected);
    for name in ["hd", "descriptors", "watch-only"] {
        assert_eq!(error(&service, name), Ok(()));
    }
}

/// The birth time of each key.
fn births(wallet: &dyn Wallet) -> HashMap<KeyId, i64> {
    let birth = |line| match line {
        Line::Key(birth, id, ..) => Some((id, birth)),
        Line::Script(..) => None,
    };
    let lines = with_ops(wallet, |ops| Ok(dump(ops))).expect("reads");
    lines.into_iter().filter_map(birth).collect()
}

/// As in Core, a second import gives a key a new time that a load forgets.
#[test]
fn the_time_of_a_second_import_is_not_kept() {
    let (_dir, service) = service_with(no_chain());
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    let birth = |wallet: &dyn Wallet| births(wallet)[&key(1).key_id()];
    for time in [500, 900] {
        with_ops(&*wallet, |ops| ops.import_key(&key(1), Birth::Time(time))).expect("writes");
        assert_eq!(birth(&*wallet), time);
        let failed = with_ops(&*wallet, |ops| {
            ops.import_key(&key(1), Birth::Time(700))?;
            Err::<(), _>(WalletError::Misc("no".into()))
        });
        assert_eq!(failed, Err(WalletError::Misc("no".into())));
        assert_eq!(birth(&*wallet), time);
    }
    // Twice in one call.
    let twice = [500, 900].map(|time| (key(3), Birth::Time(time)));
    with_ops(&*wallet, |ops| ops.import_keys(&mut twice.into_iter())).expect("writes");
    service.unload(wallet, None).expect("unloads");
    let loaded = service.load("w", None).expect("loads").wallet;
    assert_eq!([1, 3].map(|byte| births(&*loaded)[&key(byte).key_id()]), [500; 2]);
}

/// A watched key has its time until a load. A block from before that gives it one for good, which goes
/// along with a copy of the wallet.
#[test]
fn a_payment_gives_a_watched_key_its_time() {
    let dir = tempfile::tempdir().expect("a directory under TMPDIR");
    let chain = FakeChain::new();
    let service = WalletService::new(config(dir.path()), chain.clone());
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    let tip = chain.tip().expect("a tip").hash;
    let time = chain.find_block(&tip).expect("a block").time + 1_000_000;
    let [paid, other] = [1, 3].map(|byte| key(byte).key_id());
    for byte in [1, 3] {
        let public = PubKeyInfo {
            pubkey: key(byte).pubkey().to_vec(),
            origin: None,
        };
        with_ops(&*wallet, |ops| {
            ops.import_script_pubkeys(None, &[&p2pkh(&key(byte).key_id())], true, time)?;
            ops.import_pubkeys(&[public], false, false, time)
        })
        .expect("writes");
    }
    assert_eq!([paid, other].map(|id| births(&*wallet)[&id]), [time; 2]);
    chain.mine(vec![pay(1, &[(&p2pkh(&paid), 1)])]);
    wallet.sync_with_chain().expect("syncs");
    let earlier = births(&*wallet)[&paid];
    assert!(earlier < time);
    service.import("copy", service.export("w").expect("exports")).expect("imports");
    service.unload(wallet, None).expect("unloads");
    for name in ["w", "copy"] {
        let wallet = service.load(name, None).expect("loads").wallet;
        let births = births(&*wallet);
        assert_eq!((births.get(&paid), births.get(&other)), (Some(&earlier), None), "{name}");
    }
}

/// The keys of an Electrum export have the time 0. The first key's is the block's until a load, also
/// when no key is new.
// Core: wallet/rpc/backup.cpp:753, :818
#[test]
fn keys_from_a_height_have_no_time() {
    let (dir, service) = service_with(no_chain());
    let blank = CreateOptions {
        blank: true,
        ..legacy()
    };
    service.unload(service.create("w", blank).expect("creates").wallet, None).expect("unloads");
    let chain = FakeChain::new();
    let open = || open_on(dir.path(), "w", KEYPOOL, chain.clone());
    let wallet = open();
    let blocks = [300_000, 200_000, 400_000].map(|time| {
        chain.set_time(time);
        chain.mine(Vec::new()).height
    });
    let import = |bytes: &[u8], height: i32| {
        let mut keys = bytes.iter().map(|byte| key(*byte));
        let imported = with_ops(&*wallet, |ops| ops.import_keys_at(&mut keys, height));
        imported.expect("writes").len()
    };
    let first = |wallet: &dyn Wallet| with_ops(wallet, |ops| Ok(ops.birth_time())).expect("reads");
    let time = |wallet: &dyn Wallet, byte: u8| {
        let script = Destination::PkHash(key(byte).key_id()).script();
        with_ops(wallet, |ops| Ok(ops.address_info(&script).timestamp)).expect("reads")
    };
    assert_eq!(first(&*wallet), None);
    assert_eq!((import(&[], blocks[2]), first(&*wallet)), (0, Some(400_000)));
    assert_eq!((import(&[1, 2], blocks[0]), first(&*wallet)), (2, Some(300_000)));
    assert_eq!([1, 2].map(|byte| time(&*wallet, byte)), [Some(0); 2]);
    assert_eq!((import(&[], blocks[2]), first(&*wallet)), (0, Some(300_000)));
    let failed = with_ops(&*wallet, |ops| {
        ops.import_keys_at(&mut std::iter::once(key(3)), blocks[1])?;
        assert_eq!(ops.birth_time(), Some(200_000));
        Err::<(), _>(WalletError::Misc("no".into()))
    });
    assert_eq!(failed, Err(WalletError::Misc("no".into())));
    assert_eq!((first(&*wallet), time(&*wallet, 3)), (Some(300_000), None));
    // A key that the wallet has, or only watches, keeps its time.
    let watched = PubKeyInfo {
        pubkey: key(5).pubkey().to_vec(),
        origin: None,
    };
    with_ops(&*wallet, |ops| {
        ops.import_keys(&mut std::iter::once((key(4), Birth::Time(500_000))))?;
        ops.import_pubkeys(&[watched], false, false, 600_000)
    })
    .expect("writes");
    assert_eq!((import(&[4, 5], blocks[1]), first(&*wallet)), (2, Some(200_000)));
    let times = |wallet: &dyn Wallet| [1, 4, 5].map(|byte| time(wallet, byte));
    assert_eq!(times(&*wallet), [Some(0), Some(500_000), Some(600_000)]);
    drop(wallet);
    let wallet = open();
    assert_eq!(first(&*wallet), Some(1));
    assert_eq!(times(&*wallet), [Some(0), Some(500_000), Some(600_000)]);
}

/// `dumpwallet`'s keys and scripts, and what a load keeps of them.
#[test]
fn a_dump_has_every_key_and_script() {
    let (dir, service) = service_with(hd());
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    let key = |byte| WalletKey::new(Secure::from_slice(&[byte; 32]), byte % 2 == 0).expect("a key");
    let origin = KeyOrigin {
        fingerprint: [1, 2, 3, 4],
        path: vec![5, 1 << 31],
    };
    let redeem = [vec![0x51], vec![0x52]];
    let before = with_ops(&*wallet, |ops| {
        ops.new_destination("", None)?;
        ops.top_up(None)?;
        let keys =
            [(key(1), Birth::Time(500)), (key(2), Birth::Time(0)), (key(3), Birth::Height(9))];
        ops.import_keys(&mut keys.into_iter())?;
        ops.set_key_origins(&[(key(1).key_id(), origin.clone())])?;
        let watched = PubKeyInfo {
            pubkey: key(4).pubkey().to_vec(),
            origin: None,
        };
        ops.import_pubkeys(&[watched], false, false, 700)?;
        ops.add_redeem_script(&redeem[0])?;
        ops.import_scripts(&[&redeem[1]], 800)?;
        Ok(dump(ops))
    })
    .expect("writes");
    // The address, two sets of three and the four of above.
    let keys = before.iter().filter(|line| matches!(line, Line::Key(..))).count();
    assert_eq!((keys, before.len()), (1 + 2 * KEYPOOL as usize + 4, 11 + 2));
    let line = |byte: u8| {
        let id = key(byte).key_id();
        let is_it = |line: &&Line| matches!(line, Line::Key(_, other, ..) if *other == id);
        before.iter().find(is_it).expect("a line")
    };
    let secret = |byte: u8| Some(vec![byte; 32]);
    let expected = Line::Key(500, key(1).key_id(), false, Some(origin.path.clone()), secret(1));
    assert_eq!(line(1), &expected);
    // The chain has a genesis block only. Its time stands in for one that is not known.
    let genesis = with_ops(&*wallet, |ops| {
        let last = ops.last_block().expect("a block");
        Ok(ops.chain().find_block(&last.hash).expect("a block").time)
    });
    let assumed = genesis.expect("reads") - 7200;
    assert_eq!(line(2), &Line::Key(assumed, key(2).key_id(), false, None, secret(2)));
    assert_eq!(line(3), &Line::Key(1, key(3).key_id(), false, None, secret(3)));
    assert_eq!(line(4), &Line::Key(700, key(4).key_id(), false, None, None));
    let births = before.iter().map_while(|line| match line {
        Line::Key(birth, id, ..) => Some((*birth, *id)),
        Line::Script(..) => None,
    });
    assert!(births.is_sorted());
    let pool = before.iter().filter(|line| matches!(line, Line::Key(_, _, true, Some(_), Some(_))));
    assert_eq!(pool.count(), 2 * KEYPOOL as usize);
    let mut scripts =
        vec![Line::Script(redeem[0].clone(), None), Line::Script(redeem[1].clone(), Some(800))];
    scripts.sort_by_key(|line| match line {
        Line::Script(script, _) => hash160(script),
        Line::Key(..) => unreachable!(),
    });
    assert_eq!(before[11..], scripts);

    // A load forgets the time of a redeem script, and a key that is only watched.
    service.unload(wallet, None).expect("unloads");
    let wallet = again(dir.path(), HdDefaults::default()).load("w", None).expect("loads").wallet;
    let mut expected = before;
    expected.retain(|line| !matches!(line, Line::Key(700, ..)));
    for line in &mut expected[10..] {
        if let Line::Script(_, created) = line {
            *created = None;
        }
    }
    assert_eq!(with_ops(&*wallet, |ops| Ok(dump(ops))).expect("reads"), expected);
}

/// A key without a birth time has that of the first block that pays it, once no reorg can take that
/// block away.
#[test]
fn a_dump_finds_births_in_the_chain() {
    let (dir, service) = service_with(no_chain());
    service.unload(service.create("w", legacy()).expect("creates").wallet, None).expect("unloads");
    let chain = FakeChain::new();
    let wallet = open_on(dir.path(), "w", KEYPOOL, chain.clone());
    let keys = [(1, 5), (2, 0), (3, 0), (4, 0)];
    let imported = with_ops(&*wallet, |ops| {
        ops.import_keys(&mut keys.map(|(byte, time)| (key(byte), Birth::Time(time))).into_iter())
    });
    imported.expect("writes");
    let births = |found: [i64; 4]| {
        let lines = with_ops(&*wallet, |ops| Ok(dump(ops))).expect("reads");
        let birth = |id| {
            lines.iter().find_map(|line| match line {
                Line::Key(birth, other, ..) if *other == id => Some(*birth),
                _ => None,
            })
        };
        assert_eq!(keys.map(|(byte, _)| birth(key(byte).key_id())), found.map(Some));
    };
    let mine = |height: u8, paid: &[u8]| {
        chain.set_time(i64::from(height) * 100_000);
        let scripts: Vec<_> =
            paid.iter().map(|byte| Destination::PkHash(key(*byte).key_id()).script()).collect();
        let outputs: Vec<_> = scripts.iter().map(|script| (&script[..], 1)).collect();
        let block = info(&chain, &chain.mine(vec![pay(height, &outputs)]).hash);
        wallet.scope(|ops| ops.apply(Event::Connected(block))).expect("writes");
    };
    let time = |height: i64| height * 100_000 - 7200;
    let genesis = chain.find_block(&chain.tip().expect("a tip").hash).expect("a block").time;
    for height in 1..=151 {
        let paid: &[u8] = match height {
            2 => &[2, 1],
            3 => &[2],
            50 => &[3],
            _ => &[],
        };
        mine(height, paid);
        if height == 50 {
            births([5, genesis - 7200, genesis - 7200, genesis - 7200]);
        }
    }
    births([5, time(2), time(7), time(7)]);
}

/// A payment to a key of the pool takes the older ones out too, and gives the receive addresses an
/// entry in the address book.
#[test]
fn a_payment_moves_the_pool() {
    for options in [hd(), no_chain()] {
        let is_hd = options.use_hd.is_none();
        let dir = tempfile::tempdir().expect("a directory under TMPDIR");
        let config = ServiceConfig {
            hd: options,
            ..config(dir.path())
        };
        let chain = FakeChain::new();
        let service = WalletService::new(config, chain.clone());
        let wallet = service.create("w", legacy()).expect("creates").wallet;
        let next = |pool| ahead(&*wallet, pool, 3);
        let (receive, change) = (next(Pool::External), next(Pool::Internal));
        // Without a chain there is one pool.
        assert_eq!(receive == change, !is_hd);
        chain.mine(vec![pay(1, &[(&receive[1], 1), (&change[1], 1)])]);
        wallet.sync_with_chain().expect("syncs");
        let labels = |scripts: &[Script]| {
            scripts.iter().map(|script| label(&*wallet, script)).collect::<Vec<_>>()
        };
        assert_eq!(labels(&receive), [Some(String::new()), Some(String::new()), None]);
        assert_eq!(next(Pool::External)[0], receive[2]);
        if is_hd {
            assert_eq!(labels(&change), [None, None, None]);
            assert_eq!(next(Pool::Internal)[0], change[2]);
        }
    }
}

const MISMATCH: &str =
    "Wallet file verification failed. Script registry does not match the wallet's keys.";

/// Every way in which rows and keys can differ fails the load.
#[test]
fn rows_that_do_not_match_the_keys_do_not_load() {
    let (dir, service) = service_with(seeded("00112233"));
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    with_ops(&*wallet, |ops| {
        let key = WalletKey::new(Secure::from_slice(&[7; 32]), true).expect("a key");
        ops.import_key(&key, Birth::Genesis)?;
        ops.set_key_origins(&[(
            key.key_id(),
            KeyOrigin {
                fingerprint: [0; 4],
                path: vec![1],
            },
        )])?;
        ops.add_redeem_script(&[0x51])
    })
    .expect("writes");
    service.unload(wallet, None).expect("unloads");
    let file = dir.path().join("w").join("wallet.dat");
    let good = std::fs::read(&file).expect("reads");
    let error = |sql: &str| {
        std::fs::write(&file, &good).expect("writes");
        let conn = Connection::open(&file).expect("opens");
        conn.execute_batch(sql).expect("edits");
        assert!(conn.changes() > 0, "{sql}");
        drop(conn);
        service.load("w", None).map(drop).map_err(code_and_text)
    };
    for sql in [
        "UPDATE hd_accounts SET external_next = external_next + 1",
        "UPDATE hd_accounts SET external_next = external_next - 1",
        "UPDATE hd_accounts SET external_next = 2147483647",
        "UPDATE hd_accounts SET external_next = internal_next + 1, internal_next = internal_next - 1",
        "DELETE FROM hd_accounts",
        "UPDATE hd_accounts SET account = 1",
        "UPDATE meta SET value = zeroblob(32) WHERE key = 'hd_chain_id'",
        "DELETE FROM sealed",
        "UPDATE sealed SET secret = x'00112234'",
        "UPDATE scripts SET idx = 7 WHERE idx = 2",
        "UPDATE scripts SET source = x'01' WHERE source = x'00' AND idx = 2",
        "UPDATE scripts SET pubkeys = zeroblob(33) WHERE idx = 0",
        "UPDATE scripts SET script = x'51' WHERE source = x'00' AND idx = 0",
        "DELETE FROM scripts WHERE source = x'00' AND idx = 0",
        "INSERT INTO scripts VALUES (x'51', x'00', 3, zeroblob(33), 0)",
        // Another seed with its id, beside the old master key.
        &format!(
            "UPDATE sealed SET secret = x'00112234';
             UPDATE meta SET value = x'{}' WHERE key = 'hd_chain_id'",
            hex(&seed_id(&[0, 0x11, 0x22, 0x34]))
        ),
    ] {
        assert_eq!(error(sql), Err((-4, MISMATCH.to_owned())), "{sql}");
    }
    let corrupt =
        format!("Wallet loading failed. Error loading {}: Wallet corrupted", file.display());
    for sql in [
        "INSERT INTO descriptors VALUES (zeroblob(32), '', 0, 0, 0, 0, 0, 0, '', 0, 0, x'', x'')",
        "UPDATE keypool SET pubkey = zeroblob(33) WHERE idx = 1",
        "UPDATE keypool SET internal = 1 - internal WHERE idx = 1",
        "UPDATE keypool SET idx = -1 WHERE idx = 1",
        "UPDATE keypool SET idx = 9223372036854775807 WHERE idx = 1",
        "UPDATE keypool SET pubkey = (SELECT pubkey FROM keypool WHERE idx = 2) WHERE idx = 1",
        "UPDATE redeem_scripts SET script = x'52'",
        "UPDATE key_meta SET origin = x'0000000001'",
        "UPDATE key_meta SET key_id = x'00'",
        "UPDATE key_meta SET key_id = zeroblob(20), origin = NULL",
        "UPDATE imported SET secret = x'00'",
        "UPDATE scripts SET created = NULL WHERE idx = 0",
        "UPDATE hd_accounts SET external_next = -1",
        "UPDATE meta SET value = x'00' WHERE key = 'hd_chain_id'",
        "DELETE FROM keystore",
    ] {
        assert_eq!(error(sql), Err((-4, corrupt.clone())), "{sql}");
    }
    assert_eq!(error("UPDATE keypool SET created = 5 WHERE idx = 1"), Ok(()));
}

/// The keys of a multisig that an `importmulti` names, as Core has them before a load and after it.
// Core: wallet/scriptpubkeyman.cpp:1766-1771, :1235
#[test]
fn a_key_of_an_imported_multisig_keeps_its_origin() {
    let (_dir, service) = service_with(no_chain());
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    let own = key(1).pubkey().to_vec();
    let [named, other] = [2, 3].map(|byte| key(byte).pubkey().to_vec());
    let redeem = multisig_script(2, &[own.clone(), named.clone(), other.clone()]);
    let origin = KeyOrigin {
        fingerprint: [1, 2, 3, 4],
        path: vec![5],
    };
    with_ops(&*wallet, |ops| {
        ops.import_key(&key(1), Birth::Genesis)?;
        ops.add_redeem_script(&redeem)?;
        ops.set_key_origins(&[(hash160(&named), origin.clone())])
    })
    .expect("writes");
    let check = |wallet: &dyn Wallet| {
        with_ops(wallet, |ops| {
            let known = ops
                .solving_data(&Destination::ScriptHash(hash160(&redeem)).script())
                .expect("solvable")
                .pubkeys;
            assert_eq!(known.len(), 2, "nothing is known of the third key");
            assert_eq!((&known[0].pubkey, &known[1].pubkey), (&own, &named));
            assert_eq!(known[1].origin.as_ref(), Some(&origin));
            assert_eq!(ops.pubkey(&hash160(&named)), None);
            assert!(
                !dump(ops)
                    .iter()
                    .any(|line| matches!(line, Line::Key(_, id, ..) if *id == hash160(&named)))
            );
            Ok(())
        })
        .expect("reads");
    };
    check(&*wallet);
    service.unload(wallet, None).expect("unloads");
    let wallet = service.load("w", None).expect("loads").wallet;
    check(&*wallet);
    service.import("copy", service.export("w").expect("exports")).expect("imports");
    let copy = service.load("copy", None).expect("loads").wallet;
    check(&*copy);
    with_ops(&*wallet, |ops| {
        ops.import_key(&key(2), Birth::Genesis)?;
        assert_eq!(ops.pubkey(&hash160(&named)).and_then(|key| key.origin), Some(origin.clone()));
        Ok(())
    })
    .expect("writes");
}

/// Files of version 1 lack the column that version 2 adds, or have it, when they were made from
/// 2026-12-23 on.
#[test]
fn a_file_of_version_1_loads_and_encrypts() {
    let (dir, service) = service_with(no_chain());
    let origin = KeyOrigin {
        fingerprint: [1, 2, 3, 4],
        path: vec![5],
    };
    let named = key(2).pubkey().to_vec();
    for (name, has_column) in [("before", false), ("since", true)] {
        let wallet = service.create(name, legacy()).expect("creates").wallet;
        with_ops(&*wallet, |ops| {
            ops.import_key(&key(1), Birth::Genesis)?;
            ops.set_key_origins(&[(key(1).key_id(), origin.clone())])
        })
        .expect("writes");
        let before = state(&*wallet);
        service.unload(wallet, None).expect("unloads");

        let open = || Connection::open(dir.path().join(name).join("wallet.dat")).expect("opens");
        let known = "SELECT pubkey FROM key_meta WHERE pubkey IS NOT NULL";
        let known = |conn: &Connection| conn.query_row(known, (), |row| row.get(0));
        let conn = open();
        conn.execute_batch(
            "UPDATE schema_versions SET version = 1 WHERE owner = 'core'; PRAGMA user_version = 1;",
        )
        .expect("edits");
        if has_column {
            let row = "INSERT INTO key_meta SELECT ?1, created, origin, ?2 FROM key_meta";
            assert_eq!(conn.execute(row, (hash160(&named), &named)), Ok(1));
        } else {
            conn.execute_batch("ALTER TABLE key_meta DROP COLUMN pubkey").expect("edits");
        }
        drop(conn);

        let wallet = service.load(name, None).expect("loads").wallet;
        // The key that was put into the other one shows.
        assert_eq!(state(&*wallet) == before, !has_column);
        wallet.encrypt(&secret(FIRST)).expect("encrypts");
        service.unload(wallet, None).expect("unloads");
        let wallet = service.load(name, None).expect("loads").wallet;
        let mine = with_ops(&*wallet, |ops| Ok(ops.address_info(&p2pkh(&key(1).key_id()))));
        assert_eq!(mine.expect("reads").origin.as_ref(), Some(&origin));
        service.unload(wallet, None).expect("unloads");
        assert_eq!(known(&open()).ok(), has_column.then(|| named.clone()));
    }
}

/// A multisig names a key that the wallet's own chain makes later.
#[test]
fn a_key_of_an_imported_multisig_becomes_the_wallets_own() {
    let (_dir, service) = service();
    let ahead = create_legacy(&service, "ahead");
    let later = with_ops(&*ahead, |ops| {
        ops.top_up(Some(KEYPOOL + 2))?;
        let mut last = None;
        for _ in 0..KEYPOOL + 2 {
            last = Some(ops.new_destination("", None)?);
        }
        let id = last.expect("one")[3..23].try_into().expect("an id");
        Ok(ops.pubkey(&id).expect("a key"))
    })
    .expect("makes keys");
    let id = hash160(&later.pubkey);
    let wallet = create_legacy(&service, "w");
    with_ops(&*wallet, |ops| {
        ops.add_redeem_script(&multisig_script(1, std::slice::from_ref(&later.pubkey)))?;
        let origin = KeyOrigin {
            fingerprint: [1, 2, 3, 4],
            path: vec![5],
        };
        ops.set_key_origins(&[(id, origin)])?;
        assert_eq!(ops.pubkey(&id), None);
        for _ in 0..KEYPOOL + 2 {
            ops.new_destination("", None)?;
        }
        assert_eq!(ops.pubkey(&id).as_ref(), Some(&later));
        Ok(())
    })
    .expect("writes");
    service.unload(wallet, None).expect("unloads");
    let wallet = service.load("w", None).expect("loads").wallet;
    let kept = with_ops(&*wallet, |ops| {
        assert!(ops.with_key(&id, KeyUse::General, &mut |_| {})?);
        Ok(ops.pubkey(&id))
    });
    assert_eq!(kept, Ok(Some(later)));
}

/// A key of a chain in a wallet that has no chain.
#[test]
fn a_wallet_without_a_chain_has_no_key_of_one() {
    let (dir, service) = service_with(no_chain());
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    service.unload(wallet, None).expect("unloads");
    let conn = Connection::open(dir.path().join("w/wallet.dat")).expect("opens");
    let edit = "INSERT INTO scripts VALUES (x'51', x'00', 0, zeroblob(33), 0)";
    assert_eq!(conn.execute(edit, ()), Ok(1));
    drop(conn);
    let error = service.load("w", None).map(drop).map_err(code_and_text);
    assert_eq!(error, Err((-4, MISMATCH.to_owned())));
}

/// A key whose stored secret is another one is never used.
#[test]
fn a_wallet_with_a_secret_that_is_not_its_keys_does_not_load() {
    let (dir, service) = service_with(no_chain());
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    service.unload(wallet, None).expect("unloads");
    let file = dir.path().join("w").join("wallet.dat");
    let conn = Connection::open(&file).expect("opens");
    let edit = "UPDATE imported SET secret = CAST(replace(hex(zeroblob(16)), '0', '1') AS BLOB)
        WHERE script = (SELECT max(script) FROM imported)";
    assert_eq!(conn.execute(edit, ()), Ok(1));
    drop(conn);
    let error = service.load("w", None).map(drop).map_err(code_and_text);
    let text = format!("Wallet loading failed. Error loading {}: Wallet corrupted", file.display());
    assert_eq!(error, Err((-4, text)));
}

/// A key that is only watched is in the pool of a wallet without secret keys, and in no other.
#[test]
fn the_pool_has_no_key_that_is_only_watched() {
    let (dir, service) = service_with(no_chain());
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    let watched = PubKeyInfo {
        pubkey: key(4).pubkey().to_vec(),
        origin: None,
    };
    let bad = PubKeyInfo {
        pubkey: [&[2][..], &[0xff; 32]].concat(),
        origin: None,
    };
    let refused = with_ops(&*wallet, |ops| ops.import_pubkeys(&[bad], false, false, 5));
    let text = format!("Pubkey \"02{}\" must be cryptographically valid.", "ff".repeat(32));
    assert_eq!(refused.map_err(code_and_text), Err((-5, text)));
    let watched = [watched];
    let pool = with_ops(&*wallet, |ops| ops.import_pubkeys(&watched, true, false, 5));
    let text = "Keys can only be imported to the keypool when private keys are disabled";
    assert_eq!(pool.map_err(code_and_text), Err((-8, text.to_owned())));
    with_ops(&*wallet, |ops| ops.import_pubkeys(&watched, false, false, 5)).expect("writes");
    service.unload(wallet, None).expect("unloads");
    let file = dir.path().join("w").join("wallet.dat");
    let conn = Connection::open(&file).expect("opens");
    let edit = "UPDATE keypool SET pubkey = ?1 WHERE idx = 1";
    assert_eq!(conn.execute(edit, (key(4).pubkey(),)), Ok(1));
    drop(conn);
    let error = service.load("w", None).map(drop).map_err(code_and_text);
    let text = format!("Wallet loading failed. Error loading {}: Wallet corrupted", file.display());
    assert_eq!(error, Err((-4, text)));
}

/// Core's `ImportPubKeys` watches the P2PK script alone, and the pool hands out the P2PKH address.
#[test]
fn a_pool_key_is_reserved_whose_address_is_not_watched() {
    let watch_only = CreateOptions {
        disable_private_keys: true,
        ..legacy()
    };
    let (_dir, service) = service_with(hd());
    let wallet = service.create("w", watch_only).expect("creates").wallet;
    let info = PubKeyInfo {
        pubkey: key(4).pubkey().to_vec(),
        origin: None,
    };
    with_ops(&*wallet, |ops| ops.import_pubkeys(&[info], true, false, 5)).expect("writes");
    let reserve = || with_ops(&*wallet, |ops| ops.reserve_destination(Pool::External));
    let reserved = reserve().expect("a key");
    assert_eq!(reserved.script, p2pkh(&key(4).key_id()));
    assert_eq!(reserved.pubkey, key(4).pubkey());
    let is_mine = with_ops(&*wallet, |ops| Ok(ops.is_mine(&reserved.script))).expect("reads");
    assert!(is_mine.is_empty());
    assert_eq!(reserve().map(drop).map_err(code_and_text).unwrap_err().0, -12);
    let returned = with_ops(&*wallet, |ops| {
        ops.return_destination(reserved);
        Ok(())
    });
    returned.expect("writes");
    let reserved = reserve().expect("the same key");
    with_ops(&*wallet, |ops| ops.keep_destination(reserved)).expect("writes");
    let left = with_ops(&*wallet, |ops| Ok(ops.info().key_pool_size));
    assert_eq!(left, Ok(0));

    // `newkeypool` leaves such a pool as it is.
    let info = PubKeyInfo {
        pubkey: key(5).pubkey().to_vec(),
        origin: None,
    };
    let left = with_ops(&*wallet, |ops| {
        ops.import_pubkeys(&[info], true, false, 5)?;
        ops.new_keypool()?;
        Ok(ops.info().key_pool_size)
    });
    assert_eq!(left, Ok(1));
}

/// `newkeypool` in a wallet without a seed takes the keys out and makes none.
#[test]
fn a_blank_wallet_gets_no_new_pool() {
    let blank = CreateOptions {
        blank: true,
        ..legacy()
    };
    let (_dir, service) = service_with(hd());
    let wallet = service.create("w", blank).expect("creates").wallet;
    with_ops(&*wallet, |ops| ops.new_keypool()).expect("writes");
    let size = with_ops(&*wallet, |ops| Ok(ops.info().key_pool_size));
    assert_eq!(size, Ok(0));
    assert!(wallet.monitor_set().scripts.is_empty());
}

/// Core clears the flag for a script, and not for a key alone.
#[test]
fn a_blank_wallet_stays_blank_until_it_has_a_script() {
    let blank = CreateOptions {
        blank: true,
        ..legacy()
    };
    let (_dir, service) = service_with(hd());
    let wallet = service.create("w", blank).expect("creates").wallet;
    let is_blank =
        || with_ops(&*wallet, |ops| Ok(ops.flags() & flags::BLANK_WALLET != 0)).expect("reads");
    let have_watched = || with_ops(&*wallet, |ops| Ok(ops.have_watch_only())).expect("reads");
    with_ops(&*wallet, |ops| ops.import_key(&key(4), Birth::Time(5))).expect("writes");
    assert!(is_blank() && !have_watched());
    let watched = p2pkh(&key(5).key_id());
    with_ops(&*wallet, |ops| ops.import_script_pubkeys(None, &[&watched], false, 5))
        .expect("writes");
    assert!(!is_blank() && have_watched());
}

/// `ischange` is for the wallet's own scripts without a label.
#[test]
fn an_address_of_the_wallet_without_a_label_is_change() {
    let (_dir, service) = service_with(hd());
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    let checked = with_ops(&*wallet, |ops| {
        let change = ops.new_change_destination()?;
        let named = ops.new_destination("", None)?;
        let other = p2pkh(&key(9).key_id());
        let is_change = [change, named, other].map(|script| ops.address_info(&script).is_change);
        assert_eq!(is_change, [true, false, false]);
        Ok(())
    });
    checked.expect("reads");
}

/// What signs a script behind P2SH: its redeem script and keys, each once.
#[test]
fn signing_data_has_every_script_and_key_once() {
    let (_dir, service) = service_with(hd());
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    let keys = [key(4), key(5)];
    let redeem = multisig_script(2, &keys.each_ref().map(|key| key.pubkey().to_vec()));
    let checked = with_ops(&*wallet, |ops| {
        for key in &keys {
            ops.import_key(key, Birth::Time(5))?;
        }
        ops.add_redeem_script(&redeem)?;
        let behind = Destination::ScriptHash(hash160(&redeem)).script();
        let bare = p2pkh(&keys[0].key_id());
        ops.with_signing_data(&[&behind, &bare, &behind], KeyUse::General, &mut |data| {
            assert_eq!(data.public.redeem_scripts, std::slice::from_ref(&redeem));
            let known: Vec<_> = data.public.pubkeys.iter().map(|key| &key.pubkey[..]).collect();
            assert_eq!(known, keys.each_ref().map(WalletKey::pubkey));
            assert!(keys.iter().all(|key| data.key(&key.key_id()).is_some()));
        })
    });
    checked.expect("reads");
}

/// The sums, the coin list and a payment, for a key of the chain, an imported one, a script of
/// imported keys, and what the wallet only watches.
// Core: wallet/receive.cpp:352-380, wallet/spend.cpp:290-330, wallet/scriptpubkeyman.cpp:83
#[test]
fn the_coins_of_every_kind_of_script() {
    let rig = rig_with(Options::default(), legacy());
    let redeem = multisig_script(2, &[4, 5].map(|n| key(n).pubkey().to_vec()));
    let behind = Destination::ScriptHash(hash160(&redeem)).script();
    let (loose, watched, unsolved) =
        (p2pkh(&key(4).key_id()), p2pkh(&key(6).key_id()), p2pkh(&key(7).key_id()));
    let own = rig.with(|ops| {
        ops.import_key(&key(4), Birth::Time(5))?;
        ops.import_key(&key(5), Birth::Time(5))?;
        ops.add_redeem_script(&redeem)?;
        ops.import_script_pubkeys(None, &[&behind], false, 5)?;
        let watched_key = PubKeyInfo {
            pubkey: key(6).pubkey().to_vec(),
            origin: None,
        };
        ops.import_pubkeys(&[watched_key], false, false, 5)?;
        ops.import_script_pubkeys(None, &[&watched, &unsolved], false, 5)?;
        ops.new_destination("", None)
    });
    let paid = pay(
        1,
        &[
            (&own, COIN),
            (&loose, 2 * COIN),
            (&behind, 4 * COIN),
            (&watched, 8 * COIN),
            (&unsolved, 16 * COIN),
            (&p2pkh(&key(8).key_id()), 32 * COIN),
        ],
    );
    rig.chain.mine(vec![paid.clone()]);
    let sums = rig.with(|ops| Ok(ops.balances(0, true, false)));
    assert_eq!((sums.trusted, sums.watchonly_trusted), (7 * COIN, 24 * COIN));

    let all = CoinFilter {
        only_spendable: false,
        ..CoinFilter::default()
    };
    let mut coins: Vec<_> = rig.with(|ops| Ok(ops.available_coins(&all)));
    coins.sort_by_key(|coin| coin.outpoint.index());
    let known: Vec<_> = coins.iter().map(|coin| (coin.spendable, coin.solvable)).collect();
    assert_eq!(known, [(true, true), (true, true), (true, true), (false, true), (false, false)]);

    let pays = |control: &CoinControl, amount| {
        let recipient = Recipient {
            script: loose.clone(),
            amount,
            subtract_fee: false,
            platform: false,
        };
        let sign = Some(KeyUse::General);
        rig.wallet.sync_with_chain().expect("syncs");
        with_ops(&*rig.wallet, |ops| ops.create_transaction(&[recipient], control, sign))
    };
    // Signing checks every input that it signed.
    let created = pays(&CoinControl::default(), 6 * COIN).expect("signs");
    assert_eq!(created.tx.inputs().len(), 3);
    assert!(created.tx.inputs().iter().all(|input| !input.script_sig().as_bytes().is_empty()));
    let error = pays(&CoinControl::default(), 7 * COIN).map(drop).map_err(code_and_text);
    assert_eq!(error, Err((-4, "Insufficient funds.".to_owned())));
    let watching = CoinControl {
        allow_watch_only: true,
        ..CoinControl::default()
    };
    let error = pays(&watching, 14 * COIN).map(drop).map_err(code_and_text);
    assert_eq!(error, Err((-4, "Signing transaction failed".to_owned())));
}

/// `-allow-deprecated-long-mnemonics` raises Core's limit for the passphrase of a seed.
#[test]
fn a_passphrase_of_a_seed_has_a_limit() {
    let blank = || CreateOptions {
        blank: true,
        ..legacy()
    };
    let upgrade = |allow_long_passphrase: bool, len: usize| {
        let (_dir, service) = service_with(HdDefaults {
            allow_long_passphrase,
            ..HdDefaults::default()
        });
        let wallet = service.create("w", blank()).expect("creates").wallet;
        let passphrase = SecretBytes::new(vec![b'a'; len]);
        let done = with_ops(&*wallet, |ops| ops.upgrade_to_hd(None, Some(&passphrase)));
        let is_hd = with_ops(&*wallet, |ops| Ok(ops.hd_enabled()));
        assert_eq!(is_hd, Ok(done.is_ok()));
        done.map_err(code_and_text)
    };
    for (allow_long, limit) in [(false, 248), (true, 256)] {
        assert_eq!(upgrade(allow_long, limit), Ok(()));
        let (code, error) = upgrade(allow_long, limit + 1).expect_err("is too long");
        let text = format!("Mnemonic passphrase is too long, must be at most {limit} bytes.");
        assert_eq!((code, error.starts_with(&text)), (-8, true), "{error}");
    }
}

/// A write that fails leaves no key of its own with the keys that sign, and no label. Core keeps the
/// label of an `importprivkey` that fails.
#[test]
fn a_write_that_fails_takes_its_keys_back() {
    type Write = fn(&mut dyn WalletOps) -> Result<()>;
    let writes: [Write; 4] = [
        |ops| {
            let script = p2pkh(&key(1).key_id());
            ops.set_address_book(&script, "label", Some(AddressPurpose::Receive))?;
            ops.import_key(&key(1), Birth::Genesis).map(drop)
        },
        |ops| ops.set_hd_seed(None, true),
        |ops| ops.set_hd_seed(Some(&SecretBytes::new(vec![9; 32])), true),
        |ops| ops.upgrade_to_hd(None, None),
    ];
    let (dir, service) = service_with(no_chain());
    drop(service.create("w", legacy()).expect("creates"));
    service.shutdown().expect("closes");
    let wallet = open_on(dir.path(), "w", KEYPOOL, FakeChain::new());
    let keys = || {
        let keys = |ops: &mut Ops<'_>| {
            let keys = ops.state.keys();
            let mut loose: Vec<_> = keys.loose_pubkeys().collect();
            loose.sort();
            let label = ops.address_book_entry(&p2pkh(&key(1).key_id()));
            Ok((loose, keys.master().cloned(), label))
        };
        wallet.scope(keys).expect("reads")
    };
    let before = keys();
    assert_eq!((before.0.len(), &before.1, &before.2), (KEYPOOL as usize, &None, &None));
    for write in writes {
        let failed = wallet.scope(|ops| {
            write(ops)?;
            Err::<(), _>(WalletError::Misc("no".into()))
        });
        assert_eq!(failed, Err(WalletError::Misc("no".into())));
        assert_eq!(keys(), before);
    }
}

#[derive(Default)]
pub(super) struct Notices {
    pub(super) added: Mutex<Vec<(Vec<Script>, u64)>>,
    pub(super) replaced: AtomicU32,
}

impl WalletListener for Notices {
    fn scripts_added(&self, _wallet: &str, scripts: &[Script], generation: u64) {
        lock(&self.added).push((scripts.to_vec(), generation));
    }

    fn keypool_replaced(&self, _wallet: &str) {
        self.replaced.fetch_add(1, Ordering::Relaxed);
    }
}

/// `sethdseed` without a seed always makes a new pool, and a second one when it is asked to. With a
/// seed it makes one only when it is asked to.
#[test]
fn a_seed_of_its_own_comes_with_a_new_pool() {
    let seed = SecretBytes::new(vec![9; 32]);
    for (seed, new_keypool, first) in
        [(None, true, KEYPOOL), (None, false, 0), (Some(&seed), true, 0)]
    {
        let (_dir, service) = service_with(no_chain());
        let wallet = service.create("w", legacy()).expect("creates").wallet;
        let path = with_ops(&*wallet, |ops| {
            ops.set_hd_seed(seed, new_keypool)?;
            let script = ops.new_destination("", None)?;
            Ok(ops.address_info(&script).origin.expect("a key of the chain").path)
        });
        let hard = |step: u32| step | (1 << 31);
        assert_eq!(path, Ok(vec![hard(44), hard(1), hard(0), 0, first]));
    }
    // The random keys stay in the pool.
    let (_dir, service) = service_with(no_chain());
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    let origin = with_ops(&*wallet, |ops| {
        ops.set_hd_seed(Some(&seed), false)?;
        let script = ops.new_destination("", None)?;
        Ok(ops.address_info(&script).origin)
    });
    assert_eq!(origin, Ok(None));
}

/// The seed of one wallet with the account and the keys of another.
#[test]
fn an_account_of_another_seed_does_not_load() {
    let (dir, service) = service_with(seeded("00112233"));
    drop(service.create("w", legacy()).expect("creates"));
    service.shutdown().expect("closes");
    drop(service);
    let service = again(dir.path(), hd());
    drop(service.create("other", legacy()).expect("creates"));
    service.shutdown().expect("closes");
    drop(service);

    let conn = Connection::open(dir.path().join("w/wallet.dat")).expect("opens");
    let read = |name: &str| {
        let conn = Connection::open(dir.path().join(name).join("wallet.dat")).expect("opens");
        Keystore::read(&conn, 0).expect("reads")
    };
    let mut keys = read("w");
    keys.swap_accounts(&mut read("other"));
    keys.write(&conn).expect("writes");
    let attach = format!("ATTACH '{}' AS other", dir.path().join("other/wallet.dat").display());
    conn.execute_batch(&attach).expect("attaches");
    conn.execute_batch(
        "DELETE FROM main.scripts; INSERT INTO main.scripts SELECT * FROM other.scripts;
         DELETE FROM main.keypool; INSERT INTO main.keypool SELECT * FROM other.keypool;
         DELETE FROM main.hd_accounts; INSERT INTO main.hd_accounts SELECT * FROM other.hd_accounts;",
    )
    .expect("edits");
    drop(conn);
    let service = again(dir.path(), HdDefaults::default());
    let error = service.load("w", None).map(drop).map_err(code_and_text);
    assert_eq!(error, Err((-4, MISMATCH.to_owned())));
}

/// The notices of new scripts add up to the wallet's own set, and a write that fails gives none.
#[test]
fn listeners_hear_of_every_new_script() {
    let (_dir, service) = service_with(no_chain());
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    let notices = Arc::new(Notices::default());
    let _subscription = wallet.subscribe(notices.clone());
    type Write = fn(&mut dyn WalletOps) -> Result<()>;
    let writes: [(Write, bool, u32); 9] = [
        (|ops| ops.new_destination("", None).map(drop), false, 0),
        (|ops| ops.import_key(&key(1), Birth::Genesis).map(drop), true, 0),
        (|ops| ops.import_scripts(&[&[0x51]], 1), true, 0),
        (|ops| ops.import_script_pubkeys(None, &[&[0x52]], false, 1), true, 0),
        (|ops| ops.import_script_pubkeys(None, &[&p2pkh(&key(3).key_id())], false, 1), true, 0),
        // Its address is watched already.
        (|ops| ops.import_key(&key(3), Birth::Genesis).map(drop), true, 0),
        (|ops| ops.new_keypool(), false, 1),
        (|ops| ops.set_hd_seed(None, false), true, 1),
        (|ops| ops.set_key_origins(&[]), false, 0),
    ];
    for (write, is_import, replaced) in writes {
        let mut watched = wallet.monitor_set();
        let failed = with_ops(&*wallet, |ops| {
            write(ops)?;
            Err::<(), _>(WalletError::Misc("no".into()))
        });
        assert_eq!(failed, Err(WalletError::Misc("no".into())));
        assert_eq!(sorted(wallet.monitor_set()), sorted(watched.clone()));
        assert!(lock(&notices.added).is_empty());
        assert_eq!(notices.replaced.load(Ordering::Relaxed), 0);

        with_ops(&*wallet, write).expect("writes");
        for (scripts, generation) in lock(&notices.added).drain(..) {
            assert!(generation > watched.generation);
            for script in scripts {
                assert!(!watched.scripts.contains(&script));
                watched.scripts.push(script);
            }
            watched.generation = generation;
        }
        watched.import_generation += u64::from(is_import);
        assert_eq!(sorted(wallet.monitor_set()), sorted(watched));
        assert_eq!(notices.replaced.swap(0, Ordering::Relaxed), replaced);
    }
}

/// Takes `count` keys in one write, as `importwallet` and an import from Core do.
fn import_many(count: u32) {
    let (dir, service) = service_with(hd());
    let wallet = service.create("w", legacy()).expect("creates").wallet;
    let keys = || {
        let key = |n: u32| {
            let mut secret = [0; 32];
            secret[28..].copy_from_slice(&n.to_be_bytes());
            WalletKey::new(Secure::from_slice(&secret), true).expect("a key")
        };
        (1..=count).map(|n| (key(n), Birth::Time(5))).collect::<Vec<_>>().into_iter()
    };
    let import = |what: &str| {
        let mut keys = keys();
        let start = Instant::now();
        let outcomes = with_ops(&*wallet, |ops| ops.import_keys(&mut keys)).expect("writes");
        println!("{what}: {:?}", start.elapsed());
        outcomes
    };
    assert!(import("import").iter().all(|outcome| matches!(outcome, ImportOutcome::Added(_))));
    let second = import("the same again");
    assert!(second.iter().all(|outcome| *outcome == ImportOutcome::AlreadyPresent));
    service.unload(wallet, None).expect("unloads");
    let start = Instant::now();
    let wallet = again(dir.path(), HdDefaults::default()).load("w", None).expect("loads").wallet;
    println!("load: {:?}", start.elapsed());
    let scripts = wallet.monitor_set().scripts.len();
    assert_eq!(scripts, 2 * (count + 2 * KEYPOOL) as usize);
}

#[test]
fn many_keys_in_one_write() {
    import_many(1000);
}

#[test]
#[ignore = "a measurement; libsecp256k1 needs minutes for it in a debug build"]
fn fifty_thousand_keys_in_one_write() {
    import_many(50_000);
}
