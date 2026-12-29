use std::cell::Cell;
use std::collections::HashSet;

use dash_consensus::script::opcodes::{OP_9, OP_11, OP_ADD, OP_EQUAL, OP_RETURN};
use dash_signing::descriptor::{
    self, SigningProvider, format_hd_keypath, hex, infer_descriptor_with, multisig_script,
};
use dash_signing::key_io::{
    ExtKey, ExtPubKey, KeyIoParams, decode_destination, decode_secret, encode_destination,
    extract_destination,
};
use dash_signing::secret::SecretMemory;
use dash_signing::sign::{DummyCreator, SignatureData, produce_signature};
use dashd_wallet_api::{IsMine, SolvingData};
use serde_json::Value;

use super::pool::{NewKeys, RanOut, TopUpError};
use super::*;

/// What dashd v24.0.7 did, by `contrib/node/wl2a-legacy/capture.py`.
const DASHD: &str = include_str!("../../../../contrib/node/wl2a-legacy/dashd.json");
const COIN_TYPE: u32 = 1;

pub(crate) fn regtest() -> KeyIoParams {
    KeyIoParams {
        pubkey_address: 140,
        script_address: 19,
        secret_key: 239,
        ext_public_key: [0x04, 0x35, 0x87, 0xCF],
        ext_secret_key: [0x04, 0x35, 0x83, 0x94],
        platform_hrp: Some("tdash".into()),
        secret_memory: &SecretMemory::HEAP,
    }
}

pub(crate) fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
}

pub(crate) fn text(json: &Value) -> &str {
    json.as_str().unwrap()
}

pub(crate) fn list(json: &Value) -> &[Value] {
    json.as_array().unwrap()
}

pub(crate) fn number(json: &Value) -> i64 {
    json.as_i64().unwrap()
}

pub(crate) fn address(script: &[u8]) -> String {
    encode_destination(&extract_destination(script).unwrap(), &regtest())
}

pub(crate) fn script_of(address: &str) -> Script {
    decode_destination(address, &regtest()).unwrap().script()
}

/// The public keys of an HD wallet, or made-up ones for a wallet whose keys are random.
struct Maker {
    /// The external and the internal chain.
    chains: [ExtPubKey; 2],
    random: Cell<u32>,
}

impl Maker {
    fn new(seed: &[u8]) -> Maker {
        let master = ExtKey::from_seed(seed, &SecretMemory::HEAP).unwrap();
        let account = [44, COIN_TYPE, 0]
            .into_iter()
            .fold(master, |key, step| key.derive(step | HARDENED).unwrap());
        Maker {
            chains: [0, 1].map(|internal| account.neuter().derive(internal).unwrap()),
            random: Cell::new(0),
        }
    }

    fn make(&self, place: Option<HdPlace>) -> Option<Vec<u8>> {
        let place = place.unwrap_or_else(|| HdPlace {
            internal: true,
            index: self.random.replace(self.random.get() + 1),
        });
        let key = self.chains[usize::from(place.internal)].derive(place.index)?;
        Some(key.pubkey.serialize().to_vec())
    }
}

/// `CHDChain::SetSeed` and `AddAccount`.
fn chain(seed: &[u8], id: [u8; 32]) -> HdChain {
    let master = ExtKey::from_seed(seed, &SecretMemory::HEAP).unwrap().neuter();
    let fingerprint = hash160(&master.pubkey.serialize())[..4].try_into().unwrap();
    HdChain {
        info: HdInfo {
            chain_id: id,
            accounts: vec![Some(HdAccount {
                external_index: 0,
                internal_index: 0,
            })],
        },
        fingerprint,
        coin_type: COIN_TYPE,
    }
}

/// Core's `IsSolvable` and `InferDescriptor`.
pub(crate) fn described(script: &[u8], data: &SolvingData) -> Option<String> {
    let mut provider = SigningProvider::default();
    for script in &data.redeem_scripts {
        provider.add_script(script.clone());
    }
    for key in &data.pubkeys {
        provider.add_pubkey(key.pubkey.clone());
        if let Some(origin) = key.origin.clone() {
            let origin = descriptor::KeyOrigin {
                fingerprint: origin.fingerprint,
                path: origin.path,
            };
            provider.add_origin(&key.pubkey, origin);
        }
    }
    let solvable =
        produce_signature(&provider, &DummyCreator, script, &mut SignatureData::default());
    solvable.then(|| infer_descriptor_with(script, &provider, &regtest()))
}

/// A wallet as dashd has it in the capture.
struct Wallet {
    keys: LegacyKeys,
    maker: Maker,
    /// What `createwallet` sets up.
    chain: Option<HdChain>,
    keypool: u32,
    /// It never has secret keys.
    watch_only: bool,
    blank: bool,
    locked: bool,
    changes: Vec<Change>,
}

impl Wallet {
    fn new(seed: &[u8]) -> Wallet {
        Wallet {
            keys: LegacyKeys::default(),
            maker: Maker::new(seed),
            chain: None,
            keypool: 3,
            watch_only: false,
            blank: false,
            locked: false,
            changes: Vec::new(),
        }
    }

    /// Runs `f` with what the wallet can do about new keys.
    fn with_keys<T>(&mut self, f: impl FnOnce(&mut LegacyKeys, NewKeys<'_>) -> T) -> T {
        let maker = &self.maker;
        let mut make = |place| maker.make(place);
        let new_keys = if self.watch_only || self.blank {
            NewKeys::Never
        } else if self.locked {
            NewKeys::Locked
        } else {
            NewKeys::From(&mut make)
        };
        f(&mut self.keys, new_keys)
    }

    fn top_up(&mut self, size: u32, now: i64) {
        let change = self.with_keys(|keys, new| keys.top_up(size, now, new));
        self.changes.extend(change);
    }

    fn new_key_pool(&mut self, now: i64) {
        let size = self.keypool;
        let (change, top_up) = self.with_keys(|keys, new| keys.new_key_pool(size, now, new));
        assert_eq!(top_up.is_ok(), !self.locked && !self.watch_only);
        self.changes.push(change);
    }

    fn new_address(&mut self, internal: bool, now: i64) -> Result<Script, RanOut> {
        let size = self.keypool;
        let (index, key, change) =
            self.with_keys(|keys, new| keys.reserve(internal, size, now, new))?;
        self.changes.push(change);
        self.changes.push(self.keys.keep(index));
        Ok(p2pkh(&key.id))
    }

    fn block(&mut self, script: &[u8], time: i64, now: i64) {
        // AddToWalletIfInvolvingMe
        if !self.keys.is_mine(script).is_empty() {
            let size = self.keypool;
            let used =
                self.with_keys(|keys, new| keys.mark_used(script, Some(time), size, now, new));
            assert_eq!(used.top_up, Ok(()));
            self.changes.push(used.change);
        }
    }

    /// Does what dashd did in `step`, and checks its answer.
    fn step(&mut self, step: &Value) {
        let now = number(&step["time"]);
        let params = step["params"].as_array().map_or(&[][..], Vec::as_slice);
        match text(&step["call"]) {
            "createwallet" => {
                if let Some(chain) = self.chain.take() {
                    self.changes.push(self.keys.set_chain(chain));
                    self.new_key_pool(now);
                } else {
                    self.top_up(self.keypool, now);
                }
            }
            call @ ("getnewaddress" | "getrawchangeaddress") => {
                let found = self.new_address(call == "getrawchangeaddress", now);
                match step.get("result") {
                    // The keys of a wallet without a chain are random.
                    Some(result) if self.keys.chain().is_some() || self.watch_only => {
                        assert_eq!(found.as_deref().map(address), Ok(text(result).into()));
                    }
                    Some(_) => assert!(found.is_ok()),
                    None if self.watch_only => {
                        // The command asks `CanGetAddresses` first, which gives -4.
                        assert_eq!(number(&step["error"]["code"]), -4);
                        assert_eq!(found, Err(RanOut));
                    }
                    None => {
                        assert_eq!(number(&step["error"]["code"]), -12);
                        assert_eq!(found.unwrap_err().to_string(), text(&step["error"]["message"]));
                    }
                }
            }
            "keypoolrefill" => self.top_up(number(&params[0]).try_into().unwrap(), now),
            "newkeypool" => self.new_key_pool(now),
            "encryptwallet" => {
                if self.keys.chain().is_some() {
                    self.top_up(self.keypool, now);
                } else {
                    self.new_key_pool(now);
                }
                self.locked = true;
            }
            "walletpassphrase" => {
                self.locked = false;
                self.top_up(self.keypool, now);
            }
            "walletlock" => self.locked = true,
            "block" => {
                let script = bytes(text(&step["script"]));
                let mine = match text(&step["mine"]) {
                    "spendable" => IsMine::SPENDABLE,
                    "watch-only" => IsMine::WATCH_ONLY,
                    _ => IsMine::empty(),
                };
                assert_eq!(self.keys.is_mine(&script), mine);
                self.block(&script, number(&step["block_time"]), now);
            }
            "rescanblockchain" => {
                for block in list(&step["blocks"]) {
                    self.block(&bytes(text(&block[0])), number(&block[1]), now);
                }
            }
            "addmultisigaddress" => {
                let keys: Vec<_> = list(&params[1]).iter().map(|key| bytes(text(key))).collect();
                let redeem = multisig_script(number(&params[0]).try_into().unwrap(), &keys);
                assert_eq!(hex(&redeem), text(&step["result"]["redeemScript"]));
                let scripts = [&redeem[..], &p2sh(&hash160(&redeem))];
                self.changes.push(self.keys.import_scripts(&scripts, 0).unwrap());
            }
            "importaddress" => {
                let mut scripts = vec![match decode_destination(text(&params[0]), &regtest()) {
                    Some(address) => address.script(),
                    None => bytes(text(&params[0])),
                }];
                if script_of_address(text(&params[0])).is_none() {
                    self.changes.push(self.keys.import_scripts(&[&scripts[0]], 0).unwrap());
                    if params[3] == true {
                        scripts.push(p2sh(&hash160(&scripts[0])));
                    }
                }
                self.watch(&scripts, false, 1);
                self.blank = false;
            }
            "importpubkey" => {
                let key = PubKeyInfo {
                    pubkey: bytes(text(&params[0])),
                    origin: None,
                };
                self.watch(&[p2pkh(&hash160(&key.pubkey))], true, 1);
                self.changes.push(self.keys.import_pubkeys(&[key], None, 1));
                self.blank = false;
            }
            "importprivkey" => self.import_key(text(&params[0]), 1),
            "importmulti" => self.import_multi(&params[0][0], now),
            other => panic!("{other}"),
        }
    }

    fn watch(&mut self, scripts: &[Script], have_solving_data: bool, created: i64) {
        let scripts: Vec<_> = scripts.iter().map(Vec::as_slice).collect();
        self.changes.push(self.keys.import_script_pubkeys(&scripts, have_solving_data, created));
    }

    fn import_key(&mut self, wif: &str, created: i64) {
        let pubkey = decode_secret(wif, &regtest()).unwrap().pubkey();
        let scripts = vec![p2pkh(&hash160(&pubkey)), p2pk(&pubkey)];
        let watched = scripts.iter().any(|script| self.keys.watched.contains(script));
        let (outcomes, change) = self.keys.import_keys([(pubkey, created)]);
        let expected = if watched {
            ImportOutcome::Upgraded(scripts)
        } else {
            ImportOutcome::Added(scripts)
        };
        assert_eq!(outcomes, [expected]);
        self.changes.push(change);
    }

    fn import_multi(&mut self, request: &Value, now: i64) {
        let created = number(&request["timestamp"]);
        let pubkey = |pubkey: &str| PubKeyInfo {
            pubkey: bytes(pubkey),
            origin: None,
        };
        if let Some(wif) = request["keys"].get(0) {
            self.import_key(text(wif), created);
        }
        let key = if let Some(desc) = request.get("desc") {
            Some(described_key(text(desc)))
        } else {
            request["pubkeys"].get(0).map(|key| pubkey(text(key)))
        };
        let pool = (request.get("keypool") == Some(&true.into()))
            .then(|| (request["internal"].as_bool().unwrap(), now));
        let script = match &key {
            Some(key) => p2pkh(&hash160(&key.pubkey)),
            None => script_of(text(&request["scriptPubKey"]["address"])),
        };
        self.changes.push(self.keys.import_pubkeys(key.as_slice(), pool, created));
        self.watch(&[script], true, created);
    }

    /// `getwalletinfo`'s fields of the key pool.
    fn check_pool(&self, step: &Value) {
        let pool = &step["pool"];
        let [external, internal] = self.keys.pool_sizes();
        assert_eq!(external, pool["keypoolsize"], "{step}");
        assert_eq!(internal, pool["keypoolsize_hd_internal"], "{step}");
        assert_eq!(self.keys.oldest_pool_time(number(&step["time"])), pool["keypoololdest"]);
        assert_eq!(self.keys.birth_time().unwrap_or(0), pool["timefirstkey"], "{step}");
        let accounts = self.keys.chain().map(|chain| &chain.info.accounts[..]).unwrap_or_default();
        let expected = pool["hdaccounts"].as_array().map_or(&[][..], Vec::as_slice);
        assert_eq!(accounts.len(), expected.len());
        for (account, expected) in accounts.iter().zip(expected) {
            let account = account.unwrap();
            assert_eq!(account.external_index, expected["hdexternalkeyindex"]);
            assert_eq!(account.internal_index, expected["hdinternalkeyindex"]);
        }
    }

    /// `getaddressinfo`.
    fn check_address(&self, info: &Value) {
        let script = bytes(text(&info["scriptPubKey"]));
        let mine = self.keys.is_mine(&script);
        assert_eq!(mine.contains(IsMine::SPENDABLE), info["ismine"], "{info}");
        assert_eq!(mine.contains(IsMine::WATCH_ONLY), info["iswatchonly"], "{info}");
        let data = self.keys.solving_data(&script);
        let desc = data.as_ref().and_then(|data| described(&script, data));
        assert_eq!(desc.is_some(), info["solvable"], "{info}");
        assert_eq!(desc.as_deref(), info.get("desc").map(text));
        if let Some(pubkey) = info.get("pubkey").filter(|_| info.get("hex").is_none()) {
            assert_eq!(hex(&data.as_ref().unwrap().pubkeys[0].pubkey), text(pubkey));
        }
        if let Some(redeem) = info.get("hex") {
            assert_eq!(hex(&data.unwrap().redeem_scripts[0]), text(redeem));
        }
        // dashd looks for a time only when it can provide something for the script.
        let details = self.keys.details(&script).filter(|_| self.keys.can_provide(&script));
        assert_eq!(
            details.as_ref().map(|d| d.created),
            info.get("timestamp").map(number),
            "{info}"
        );
        let origin = details.as_ref().and_then(|details| details.origin.as_ref());
        let path = origin.map(|origin| format!("m{}", format_hd_keypath(&origin.path, true)));
        assert_eq!(path.as_deref(), info.get("hdkeypath").map(text), "{info}");
        let fingerprint = origin.map(|origin| hex(&origin.fingerprint));
        assert_eq!(fingerprint.as_deref(), info.get("hdmasterfingerprint").map(text));
        assert_eq!(details.is_some_and(|d| d.hd), info.get("hdchainid").is_some());
    }

    /// Replays `steps`. Each one is also taken back and done again.
    fn replay(&mut self, steps: &[Value]) {
        for step in steps {
            let before = self.keys.clone();
            self.step(step);
            let after = self.keys.clone();
            for change in self.changes.drain(..).rev() {
                self.keys.undo(change);
            }
            assert_eq!(self.keys, before, "{step}");
            self.keys = after;
            self.check_pool(step);
            step["info"].as_array().into_iter().flatten().for_each(|info| self.check_address(info));
            let loaded = after_load(&self.keys, &self.keys);
            assert_eq!(reloaded(&self.keys), loaded, "{step}");
        }
    }
}

/// The key of `pkh([d34db33f/44h/1h/0h/0/<i>]<key>)`.
pub(crate) fn described_key(desc: &str) -> PubKeyInfo {
    let (origin, key) = desc[5..].split_once(']').unwrap();
    let steps = origin.split('/').skip(1).map(|step| {
        let hardened = if step.ends_with('h') {
            HARDENED
        } else {
            0
        };
        step.trim_end_matches('h').parse::<u32>().unwrap() | hardened
    });
    PubKeyInfo {
        pubkey: bytes(key.split_once(')').unwrap().0),
        origin: Some(KeyOrigin {
            fingerprint: [0xd3, 0x4d, 0xb3, 0x3f],
            path: steps.collect(),
        }),
    }
}

fn script_of_address(text: &str) -> Option<Script> {
    decode_destination(text, &regtest()).map(|address| address.script())
}

/// The same keys loaded one by one.
fn reloaded(keys: &LegacyKeys) -> LegacyKeys {
    let mut out = LegacyKeys::default();
    if let Some(chain) = &keys.chain {
        out.load_chain(chain.clone());
    }
    for (id, key) in &keys.keys {
        out.load_key(key.clone(), keys.key_meta[id].clone());
    }
    for script in &keys.watched {
        out.load_watched(script.clone(), keys.script_time(&hash160(script)));
    }
    for script in keys.redeem_scripts.values() {
        out.load_redeem_script(script.clone(), None).unwrap();
    }
    for (id, meta) in &keys.key_meta {
        out.load_key_meta(*id, meta.clone());
    }
    let pool = &keys.pool;
    for (index, key) in pool.external.iter().chain(&pool.internal).chain(&pool.reserved) {
        assert!(out.load_pool_key(*index, *key));
    }
    out
}

/// What a load finds after a call that made `keys` of `old`, which was all in the file. As in Core
/// a key that was imported again has its old time, one that is only watched has that of its pool key
/// or none, a reserved key is back in the pool, and the next pool index, the times of scripts that
/// are not watched and the birth time come from what is there.
pub(crate) fn after_load(old: &LegacyKeys, keys: &LegacyKeys) -> LegacyKeys {
    let mut out = keys.clone();
    for (index, key) in std::mem::take(&mut out.pool.reserved) {
        out.pool.replace(index, Some(key));
    }
    let pool: HashMap<_, _> = out.pool.all().values().map(|key| (key.id, key.created)).collect();
    out.key_meta.retain(|id, meta| {
        let new = keys.keys.contains_key(id) && !old.keys.contains_key(id);
        match old.key_meta.get(id) {
            _ if new => {}
            // A block makes the time earlier for good. The recording has no such import.
            Some(old) => meta.created = meta.created.min(old.created),
            None if meta.origin.is_some() => meta.created = 0,
            None => match pool.get(id) {
                Some(created) => meta.created = *created,
                None => return false,
            },
        }
        true
    });
    let used = out.pool.external.keys().chain(out.pool.internal.keys()).max();
    out.pool.last_index = used.copied().unwrap_or(0);
    let watched: Vec<_> = out.watched.iter().map(|script| hash160(script)).collect();
    out.script_times.retain(|id, _| watched.contains(id));
    let times = out.key_meta.values().map(|meta| &meta.created).chain(out.script_times.values());
    out.birth_time = times.map(|time| (*time).max(1)).min();
    out
}

pub(crate) fn capture() -> Value {
    serde_json::from_str(DASHD).unwrap()
}

/// `Hash(seed)`, in memory order.
fn chain_id(step: &Value) -> [u8; 32] {
    let mut id = bytes(text(&step["pool"]["hdchainid"]));
    id.reverse();
    id.try_into().unwrap()
}

#[test]
fn an_hd_wallet_does_what_dashd_does() {
    let capture = capture();
    let hd = &capture["hd"];
    let seed = bytes(text(&hd["seed"]));
    let maker = Maker::new(&seed);
    for (index, expected) in (0..).zip(list(&hd["external"])) {
        let place = HdPlace {
            internal: false,
            index,
        };
        let pubkey = maker.make(Some(place)).unwrap();
        assert_eq!(address(&p2pkh(&hash160(&pubkey))), text(expected));
    }
    for steps in [&hd["steps"], &capture["restored"]] {
        let steps = list(steps);
        let mut wallet = Wallet::new(&seed);
        wallet.chain = Some(chain(&seed, chain_id(&steps[0])));
        wallet.replay(steps);
    }
}

/// Core's wallet_keypool.py, with a few steps more.
#[test]
fn a_wallet_without_a_chain_does_what_dashd_does() {
    let mut wallet = Wallet::new(b"random keys");
    wallet.replay(list(&capture()["loose"]));
}

#[test]
fn imports_make_scripts_the_wallets_as_in_dashd() {
    let mut wallet = Wallet::new(b"random keys");
    wallet.blank = true;
    wallet.replay(list(&capture()["imports"]["steps"]));
}

#[test]
fn a_pool_of_imported_public_keys_does_what_dashd_does() {
    let mut wallet = Wallet::new(b"no keys");
    wallet.watch_only = true;
    wallet.replay(list(&capture()["watch"]["steps"]));
}

fn wif_pubkey(byte: u8, compressed: bool) -> Vec<u8> {
    let secret = dashd_wallet_api::WalletKey::new(
        dashd_lockedpool::Secure::from_slice(&[byte; 32]),
        compressed,
    );
    secret.unwrap().pubkey().to_vec()
}

fn with_keys(keys: &[&Vec<u8>]) -> LegacyKeys {
    let mut wallet = LegacyKeys::default();
    let _ = wallet.import_keys(keys.iter().map(|key| ((*key).clone(), 1)));
    wallet
}

fn import_scripts(wallet: &mut LegacyKeys, scripts: &[&[u8]]) {
    let _ = wallet.import_scripts(scripts, 0).unwrap();
}

/// Whether `script` is spendable. It is one of the scripts to look for then.
fn spendable(wallet: &LegacyKeys, script: &Script) -> bool {
    let spendable = wallet.is_mine(script) == IsMine::SPENDABLE;
    assert!(spendable || wallet.is_mine(script).is_empty());
    assert!(!spendable || wallet.monitored().contains(script));
    spendable
}

/// The legacy cases of Core's `ismine_standard`.
// Core: wallet/test/ismine_tests.cpp
#[test]
fn ismine_standard() {
    let keys = [wif_pubkey(1, true), wif_pubkey(2, true)];
    let full = wif_pubkey(3, false);
    let p2sh_of = |redeem: &[u8]| p2sh(&hash160(redeem));

    for key in [&keys[0], &full] {
        for script in [p2pk(key), p2pkh(&hash160(key))] {
            assert!(!spendable(&LegacyKeys::default(), &script));
            assert!(spendable(&with_keys(&[key]), &script));
        }
    }

    // P2SH: only with both the redeem script and its key.
    let redeem = p2pkh(&hash160(&keys[0]));
    let script = p2sh_of(&redeem);
    let mut wallet = LegacyKeys::default();
    assert!(!spendable(&wallet, &script));
    import_scripts(&mut wallet, &[&redeem]);
    assert!(!spendable(&wallet, &script));
    let _ = wallet.import_keys([(keys[0].clone(), 1)]);
    assert!(spendable(&wallet, &script));

    // P2SH inside P2SH, which watching does not make the wallet's either.
    let nested = p2sh_of(&script);
    import_scripts(&mut wallet, &[&redeem, &script, &nested]);
    assert_eq!(wallet.redeem_scripts.len(), 3);
    assert!(!spendable(&wallet, &nested));
    let _ = wallet.import_script_pubkeys(&[&nested], false, 1);
    assert!(wallet.watched.contains(&nested) && !spendable(&wallet, &nested));

    // A bare multisig is never the wallet's; behind P2SH it needs every key.
    let multisig = multisig_script(2, &[full.clone(), keys[1].clone()]);
    let script = p2sh_of(&multisig);
    let mut wallet = with_keys(&[&full]);
    import_scripts(&mut wallet, &[&multisig]);
    assert!(!spendable(&wallet, &multisig) && !spendable(&wallet, &script));
    let _ = wallet.import_keys([(keys[1].clone(), 1)]);
    assert!(!spendable(&wallet, &multisig) && spendable(&wallet, &script));

    let wallet = with_keys(&[&keys[0]]);
    let data = [&[OP_RETURN, 33], &keys[0][..]].concat();
    let other = vec![OP_9, OP_ADD, OP_11, OP_EQUAL];
    assert!(!spendable(&wallet, &data) && !spendable(&wallet, &other));
}

/// What there is to look for grows with each key and each script, and never shrinks.
#[test]
fn scripts_to_look_for() {
    let mut wallet = Wallet::new(b"seed");
    wallet.keys.load_chain(chain(b"seed", [7; 32]));
    let mut known = HashSet::new();
    let mut step = |keys: &LegacyKeys, change: Change, count: usize| {
        let new = keys.new_scripts(&change);
        assert_eq!(new.len(), count);
        known.extend(new);
        assert_eq!(keys.monitored(), known);
        assert_eq!(keys.generation(), known.len() as u64);
    };
    let change = wallet.with_keys(|keys, new| keys.top_up(1, 100, new)).unwrap();
    // The P2PKH and P2PK scripts of an external and an internal key.
    step(&wallet.keys, change, 4);
    let pubkey = wif_pubkey(1, true);
    let info = PubKeyInfo {
        pubkey: pubkey.clone(),
        origin: None,
    };
    let change = wallet.keys.import_pubkeys(&[info], None, 1);
    step(&wallet.keys, change, 1);
    let change = wallet.keys.import_script_pubkeys(&[&p2pkh(&hash160(&pubkey))], true, 1);
    step(&wallet.keys, change, 1);
    let change = wallet.keys.import_scripts(&[&p2pk(&pubkey)], 1).unwrap();
    step(&wallet.keys, change, 1);
    // Both scripts of the key were watched before.
    let (_, change) = wallet.keys.import_keys([(pubkey, 1)]);
    step(&wallet.keys, change, 0);
    let (_, change) = wallet.keys.import_keys([(wif_pubkey(2, true), 1)]);
    step(&wallet.keys, change, 2);
}

/// A script is looked for once, whatever makes it the wallet's again.
#[test]
fn a_script_that_was_looked_for_is_not_new() {
    let pubkey = wif_pubkey(1, true);
    let mut wallet = with_keys(&[&pubkey]);
    let address = p2pkh(&hash160(&pubkey));
    let change = wallet.import_script_pubkeys(&[&address], false, 1);
    assert!(wallet.watched.contains(&address));
    assert_eq!(wallet.new_scripts(&change), Vec::<Script>::new());

    let redeem = p2pk(&wif_pubkey(2, true));
    let change = wallet.import_script_pubkeys(&[&p2sh(&hash160(&redeem))], false, 1);
    assert_eq!(wallet.new_scripts(&change).len(), 1);
    let change = wallet.import_scripts(&[&redeem], 1).unwrap();
    assert_eq!(wallet.new_scripts(&change), Vec::<Script>::new());
}

#[test]
fn a_reserved_key_is_kept_or_goes_back_to_its_place() {
    let mut wallet = Wallet::new(b"seed");
    wallet.keys.load_chain(chain(b"seed", [7; 32]));
    let reserve = |wallet: &mut Wallet| {
        wallet.with_keys(|keys, new| keys.reserve(true, 3, 100, new)).unwrap()
    };
    let (first, key, _) = reserve(&mut wallet);
    assert!(key.internal && !wallet.keys.in_pool(&key.id));
    assert_eq!(wallet.keys.pool_key(first), Some(&key));
    let (second, other, _) = reserve(&mut wallet);
    assert_ne!(key.id, other.id);

    // A payment to a reserved key does not take it, and leaves the pool as it is.
    let before = wallet.keys.clone();
    let used = wallet.with_keys(|keys, new| keys.mark_used(&p2pkh(&key.id), None, 3, 100, new));
    assert_eq!((used.change.slots(), used.addresses), (&[][..], vec![]));
    assert_eq!(wallet.keys, before);

    assert_ne!(wallet.keys.return_key(first), Change::default());
    for change in [wallet.keys.return_key(first), wallet.keys.keep(first)] {
        assert_eq!(change, Change::default());
    }
    assert_eq!(reserve(&mut wallet).0, first);
    assert_ne!(wallet.keys.keep(second), Change::default());
    assert_eq!(wallet.keys.pool_key(second), None);
}

/// A key is returned after the pool was made anew: it is the oldest one then, as in Core.
#[test]
fn a_new_pool_leaves_reserved_keys() {
    let mut wallet = Wallet::new(b"seed");
    let (index, key, _) = wallet.with_keys(|keys, new| keys.reserve(false, 2, 100, new)).unwrap();
    wallet.new_key_pool(200);
    assert_eq!(wallet.keys.pool_sizes(), [3, 0]);
    let _ = wallet.keys.return_key(index);
    let next = wallet.with_keys(|keys, new| keys.reserve(false, 2, 300, new)).unwrap();
    assert_eq!((next.0, next.1), (index, key));
}

/// As in Core, the old keys go before it turns out that there are no new ones.
#[test]
fn a_blank_wallet_loses_its_old_pool() {
    let mut wallet = Wallet::new(b"seed");
    wallet.top_up(3, 100);
    wallet.blank = true;
    let (change, top_up) = wallet.with_keys(|keys, new| keys.new_key_pool(3, 200, new));
    assert_eq!((change.slots().len(), top_up), (3, Err(TopUpError::Never)));
    assert_eq!(wallet.keys.pool_sizes(), [0, 0]);
}

/// A use in one set leaves the other alone, and each key that leaves is named.
#[test]
fn a_used_key_takes_the_older_ones_of_its_set() {
    let mut wallet = Wallet::new(b"seed");
    wallet.keys.load_chain(chain(b"seed", [7; 32]));
    wallet.top_up(4, 100);
    let internal: Vec<_> =
        wallet.keys.pool.internal.values().map(|key| (p2pkh(&key.id), true)).collect();
    let external = wallet.keys.pool.external.clone();
    wallet.locked = true;
    let used = wallet.with_keys(|keys, new| keys.mark_used(&internal[2].0, None, 4, 200, new));
    assert_eq!(used.addresses, internal[..3]);
    assert_eq!(used.top_up, Err(TopUpError::Locked));
    assert_eq!(wallet.keys.pool_sizes(), [4, 1]);
    assert_eq!(wallet.keys.pool.external, external);
}

/// An imported key that is also next in the chain is passed over, as in Core.
#[test]
fn a_key_of_the_chain_that_is_there_is_passed_over() {
    let mut wallet = Wallet::new(b"seed");
    let known = wallet.maker.make(Some(HdPlace {
        internal: false,
        index: 1,
    }));
    let _ = wallet.keys.import_keys([(known.unwrap(), 1)]);
    wallet.keys.load_chain(chain(b"seed", [7; 32]));
    wallet.top_up(2, 100);
    let mut indexes: Vec<_> = wallet.keys.keys.values().filter_map(|key| key.hd).collect();
    indexes.retain(|place| !place.internal);
    indexes.sort_by_key(|place| place.index);
    assert_eq!(indexes.iter().map(|place| place.index).collect::<Vec<_>>(), [0, 2]);
    assert_eq!(wallet.keys.chain().unwrap().info.accounts[0].unwrap().external_index, 3);
}

#[test]
fn a_call_that_fails_changes_nothing() {
    let mut keys = LegacyKeys::default();
    keys.load_chain(chain(b"seed", [7; 32]));
    let maker = Maker::new(b"seed");
    let before = keys.clone();
    let mut left = 5;
    let mut make = |place| {
        left -= 1;
        (left > 0).then(|| maker.make(place))?
    };
    assert_eq!(keys.top_up(3, 100, NewKeys::From(&mut make)), Err(TopUpError::NoKey));
    assert_eq!(keys, before);
    assert_eq!(keys.top_up(3, 100, NewKeys::Locked), Err(TopUpError::Locked));
    assert_eq!(keys.top_up(3, 100, NewKeys::Never), Err(TopUpError::Never));
    for new_keys in [NewKeys::Locked, NewKeys::Never] {
        assert_eq!(keys.reserve(false, 3, 100, new_keys), Err(RanOut));
    }
    assert_eq!(keys.import_scripts(&[&[1], &[1; 521]], 100), Err(ScriptTooLong));
    assert_eq!(keys, before);

    // The last index of the chain.
    let account = keys.chain.as_mut().unwrap().info.accounts[0].as_mut().unwrap();
    account.external_index = HARDENED - 1;
    let before = keys.clone();
    let mut make = |place| maker.make(place);
    assert_eq!(keys.top_up(2, 100, NewKeys::From(&mut make)), Err(TopUpError::NoKey));
    assert_eq!(keys, before);
    let _ = keys.top_up(1, 100, NewKeys::From(&mut make)).unwrap();
}

#[test]
fn a_pool_row_must_fit_the_keys_and_the_other_rows() {
    let pubkeys = [wif_pubkey(1, true), wif_pubkey(2, true), wif_pubkey(3, true)];
    let mut keys = with_keys(&[&pubkeys[0], &pubkeys[1]]);
    let row = |pubkey: &[u8], internal| PoolKey {
        id: hash160(pubkey),
        internal,
        created: 5,
    };
    assert!(!keys.load_pool_key(4, row(&pubkeys[2], false)), "a key the wallet does not have");
    assert!(keys.load_pool_key(4, row(&pubkeys[0], false)));
    assert!(!keys.load_pool_key(4, row(&pubkeys[1], true)), "a second key at the index");
    assert!(!keys.load_pool_key(5, row(&pubkeys[0], true)), "the key a second time");
    for index in [-1, 1 << 62, i64::MAX] {
        assert!(!keys.load_pool_key(index, row(&pubkeys[1], true)), "no index of a pool");
    }
    assert_eq!(keys.pool_sizes(), [1, 0]);
    // The next key comes after every index loaded.
    let maker = Maker::new(b"seed");
    let mut make = |place| maker.make(place);
    let _ = keys.top_up(2, 100, NewKeys::From(&mut make)).unwrap();
    assert!(keys.pool_key(5).is_some());
}

#[test]
fn a_redeem_script_that_is_too_long_is_not_loaded() {
    let mut keys = LegacyKeys::default();
    assert_eq!(keys.load_redeem_script(vec![1; 521], None), Err(ScriptTooLong));
    assert_eq!(keys, LegacyKeys::default());
    assert_eq!(keys.load_redeem_script(vec![1; 520], None), Ok(()));
}

/// The longest script there can be, and a time that makes the wallet as old, unless it is 0.
#[test]
fn redeem_scripts_have_a_limit_and_a_time() {
    let mut keys = with_keys(&[]);
    assert_eq!(keys.import_scripts(&[&[1; 521]], 0), Err(ScriptTooLong));
    let before = keys.birth_time;
    assert!(keys.import_scripts(&[&[1; 520]], 0).is_ok());
    assert_eq!(keys.birth_time, before);
    assert!(keys.import_scripts(&[&[2; 520]], 5).is_ok());
    assert_eq!(keys.birth_time, Some(5));
    assert_eq!(keys.redeem_scripts.len(), 2);
}

#[test]
fn a_repeated_import_changes_times_and_origins_only() {
    let pubkey = wif_pubkey(1, true);
    let id = hash160(&pubkey);
    let origin = KeyOrigin {
        fingerprint: [1, 2, 3, 4],
        path: vec![5],
    };
    let mut keys = LegacyKeys::default();
    let info = PubKeyInfo {
        pubkey: pubkey.clone(),
        origin: Some(origin.clone()),
    };
    let _ = keys.import_pubkeys(&[info], None, 50);
    assert!(keys.has_watched());
    // Core's ImportPubKeys watches the P2PK script alone.
    assert_eq!(keys.is_mine(&p2pk(&pubkey)), IsMine::WATCH_ONLY);
    assert!(keys.is_mine(&p2pkh(&id)).is_empty());

    let (outcomes, _) = keys.import_keys([(pubkey.clone(), 70), (pubkey.clone(), 60)]);
    assert!(matches!(&outcomes[..], [ImportOutcome::Upgraded(_), ImportOutcome::AlreadyPresent]));
    assert!(!keys.has_watched());
    assert_eq!((keys.birth_time(), keys.key(&id).unwrap().hd), (Some(50), None));
    let meta = |created, origin: &KeyOrigin| KeyMeta {
        created,
        origin: Some(origin.clone()),
    };
    assert_eq!(keys.key_meta.get(&id), Some(&meta(60, &origin)));

    let other = KeyOrigin {
        path: vec![6],
        ..origin
    };
    let unknown = [9; 20];
    let _ = keys.set_key_origins(&[(id, other.clone()), (unknown, other.clone())]);
    assert_eq!(keys.key_meta.get(&id), Some(&meta(60, &other)));
    assert_eq!(keys.key_meta.get(&unknown), Some(&meta(0, &other)));
    assert_eq!((keys.pubkey(&unknown), keys.key_origin(&unknown)), (None, Some(other)));
}
