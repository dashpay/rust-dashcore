use dash_signing::descriptor::{self, SigningProvider, hex, infer_descriptor_with};
use dash_signing::key_io::{decode_destination, decode_ext_key, encode_destination};
use dash_signing::secret::SecretMemory;
use dashd_wallet_api::Birth;
use serde_json::Value;

use super::*;

/// What dashd v24.0.7 did, by `contrib/node/wl4-descriptors/capture.py`.
const DASHD: &str = include_str!("../../../../contrib/node/wl4-descriptors/dashd.json");
const KEYPOOL: u32 = 4;

fn regtest() -> KeyIoParams {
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

fn list(json: &Value) -> &[Value] {
    json.as_array().unwrap()
}

fn text(json: &Value) -> &str {
    json.as_str().unwrap()
}

fn number(json: &Value) -> u32 {
    json.as_u64().unwrap().try_into().unwrap()
}

fn address(script: &[u8]) -> String {
    encode_destination(&extract_destination(script).unwrap(), &regtest())
}

/// The public string of `text`, which may have secret keys.
fn public(text: &str) -> String {
    ParsedDescriptor::parse(text, &regtest(), false).unwrap().to_string(&regtest())
}

fn request(text: &str, range: Option<(i32, i32)>, next_index: Option<i32>) -> DescriptorImport {
    DescriptorImport {
        descriptor: text.to_owned(),
        active: false,
        internal: false,
        range,
        next_index,
        timestamp: Birth::Genesis,
        label: None,
    }
}

/// What `getaddressinfo` prints as `desc`, from `solving_data`.
fn inferred(script: &[u8], data: &SolvingData) -> String {
    let mut provider = SigningProvider::default();
    for script in &data.redeem_scripts {
        provider.add_script(script.clone());
    }
    for key in &data.pubkeys {
        let KeyOrigin {
            fingerprint,
            path,
        } = key.origin.clone().unwrap();
        provider.add_pubkey(key.pubkey.clone());
        provider.add_origin(
            &key.pubkey,
            descriptor::KeyOrigin {
                fingerprint,
                path,
            },
        );
    }
    infer_descriptor_with(script, &provider, &regtest())
}

/// A descriptor with what its caller keeps.
struct Wallet {
    descriptor: WalletDescriptor,
    entries: Vec<Entry>,
    keys: BTreeMap<KeyId, Key>,
    locked: bool,
}

impl Wallet {
    fn new(descriptor: WalletDescriptor, keys: BTreeMap<KeyId, Key>) -> Wallet {
        Wallet {
            descriptor,
            entries: Vec::new(),
            keys,
            locked: false,
        }
    }

    /// Runs `f`, takes it back, and runs it again; then checks what it changed.
    fn change<T, E: PartialEq + std::fmt::Debug>(
        &mut self,
        f: impl Fn(&mut WalletDescriptor, FindKey<'_>) -> Result<(T, Change), E>,
    ) -> Result<T, E> {
        let find = |id: &KeyId| self.keys.get(id).filter(|_| !self.locked).cloned();
        let position = self.descriptor.position;
        let cache = self.descriptor.cache.clone();
        let first = f(&mut self.descriptor, &find).map(|(_, change)| {
            self.descriptor.undo(&change);
            change
        });
        assert_eq!(self.descriptor.position, position);
        assert_eq!(self.descriptor.cache, cache);
        let (out, change) = match f(&mut self.descriptor, &find) {
            Ok(done) => done,
            Err(e) => {
                assert_eq!(self.descriptor.position, position);
                assert_eq!(self.descriptor.cache, cache);
                return Err(e);
            }
        };
        assert_eq!(first.ok().as_ref(), Some(&change));
        assert_eq!((change.before, change.after), (position, self.descriptor.position));
        let new = change.entries.iter().map(|entry| entry.index);
        assert!(new.eq(position.range_end..change.after.range_end));
        let same = cache.encode_xpubs() == self.descriptor.xpubs();
        assert_eq!(change.xpubs, (!same).then(|| self.descriptor.xpubs()));
        self.entries.extend(change.entries);
        self.loads_again();
        Ok(out)
    }

    /// The row and the stored keys give the same descriptor, and the keys and the entries agree
    /// with it.
    fn loads_again(&self) {
        let p = regtest();
        let descriptor = &self.descriptor;
        let mut loaded =
            WalletDescriptor::load(&descriptor.text, descriptor.position, &descriptor.xpubs(), &p)
                .unwrap();
        for entry in &self.entries {
            assert!(loaded.load_pubkeys(entry.index, &entry.pubkeys));
        }
        assert_eq!(loaded.cache, descriptor.cache);
        assert_eq!(loaded.id, descriptor.id);
        assert_eq!(loaded.normalized(&p), descriptor.normalized(&p));
        let end = descriptor.position.range_end;
        assert_eq!(loaded.entries(0..end).as_ref(), Some(&self.entries));
        assert_eq!(loaded.matches_keys(&|id| self.keys.get(id).cloned()), Ok(true));
    }

    fn index_of(&self, script: &[u8]) -> Option<u32> {
        let entry = self.entries.iter().find(|e| e.scripts.iter().any(|s| s == script))?;
        Some(entry.index)
    }

    fn mark_used(&mut self, index: u32) -> (Vec<String>, Result<(), TopUpError>) {
        self.change(|d, find| {
            let used = d.mark_used(index, KEYPOOL, find).unwrap();
            let addresses: Vec<_> = used.destinations.iter().map(|s| address(s)).collect();
            Ok::<_, ()>(((addresses, used.top_up), used.change))
        })
        .unwrap()
    }

    fn new_address(&mut self) -> Result<String, AddressError> {
        let has_keys = !self.keys.is_empty();
        self.change(|d, find| {
            let next = d.position().next_index;
            let (index, script, change) = d.new_destination(KEYPOOL, has_keys, find)?;
            assert_eq!(index, next);
            Ok((address(&script), change))
        })
    }

    fn top_up(&mut self, size: u32) -> Result<(), TopUpError> {
        self.change(|d, find| Ok(((), d.top_up(size, find)?)))
    }

    fn import(&mut self, id: &[u8; 32], to: Position) -> Result<(), ImportError> {
        self.change(|d, find| Ok(((), d.take_import(id, to, KEYPOOL, find)?)))
    }

    /// `listdescriptors`' line.
    fn assert_state(&self, state: &Value, at: &str) {
        let position = self.descriptor.position();
        assert_eq!(
            self.descriptor.normalized(&regtest()).as_deref(),
            state["desc"].as_str(),
            "{at}"
        );
        assert_eq!(position.created, state["timestamp"].as_i64().unwrap(), "{at}");
        assert_eq!(self.descriptor.is_range(), state["range"].is_array(), "{at}");
        if let Some(range) = state["range"].as_array() {
            let want = (number(&range[0]), number(&range[1]) + 1, number(&state["next"]));
            let got = (position.range_start, position.range_end, position.next_index);
            assert_eq!(got, want, "{at}");
        }
    }

    /// `getaddressinfo` for an address of `index`.
    fn assert_info(&self, info: &Value, index: u32) {
        let script = decode_destination(text(&info["address"]), &regtest()).unwrap().script();
        assert_eq!(hex(&script), text(&info["scriptPubKey"]));
        let mine = self.index_of(&script);
        assert_eq!(mine.is_some(), info["ismine"].as_bool().unwrap(), "{info}");
        if mine.is_some() {
            assert_eq!(mine, Some(index));
            let data = self.descriptor.solving_data(index).unwrap();
            let solvable = info["solvable"].as_bool().unwrap();
            assert_eq!(solvable, !data.pubkeys.is_empty(), "{info}");
            if solvable {
                assert_eq!(inferred(&script, &data), text(&info["desc"]));
            }
        }
    }
}

/// Each wallet of the capture, step by step: the same addresses, refusals, ranges and strings.
#[test]
fn a_descriptor_does_what_dashds_does() {
    let p = regtest();
    let dashd: Value = serde_json::from_str(DASHD).unwrap();
    let wallets = list(&dashd["wallets"]);
    assert_eq!(wallets.len(), 13);
    for case in wallets {
        let name = text(&case["name"]);
        let secret = text(&case["text"]);
        let mut wallet: Option<Wallet> = None;
        let mut used: Vec<u32> = Vec::new();
        for (i, step) in list(&case["steps"]).iter().enumerate() {
            let at = format!("{name}, step {i}, {}", step["op"]);
            let state = &step["state"];
            let active = state["active"].as_bool().unwrap();
            if step["op"] == "import" {
                let signed = |v: &Value| v.as_i64().map(|v| i32::try_from(v).unwrap());
                let range = signed(&step["range"][0]).zip(signed(&step["range"][1]));
                let import = WalletDescriptor::import(
                    &request(secret, range.map(|(a, b)| (a, b + 1)), signed(&step["next"])),
                    step["timestamp"].as_i64().unwrap(),
                    &p,
                )
                .unwrap();
                let (id, to) = (*import.descriptor.id(), import.position);
                let wallet =
                    wallet.get_or_insert_with(|| Wallet::new(import.descriptor, import.keys));
                let done = wallet.import(&id, to).map_err(|e| e.to_string());
                let want = step["result"]["error"]["message"].as_str();
                assert_eq!(done.as_ref().err().map(String::as_str), want, "{at}");
                // Core rescans the blocks that paid it.
                if done.is_ok() {
                    used.iter().for_each(|&index| drop(wallet.mark_used(index)));
                }
            }
            let wallet = wallet.as_mut().unwrap();
            match text(&step["op"]) {
                "new" if active => {
                    let done = wallet.new_address().map_err(|e| e.to_string());
                    assert_eq!(done.as_deref().ok(), step["result"].as_str(), "{at}");
                    assert_eq!(
                        done.as_ref().err().map(String::as_str),
                        step["error"].as_str(),
                        "{at}"
                    );
                }
                "used" => {
                    let index = number(&step["index"]);
                    used.push(index);
                    let next = wallet.descriptor.position().next_index;
                    let (passed, top_up) = wallet.mark_used(index);
                    let want =
                        (next..=index).map(|i| address(&wallet.entries[i as usize].scripts[0]));
                    assert!(passed.into_iter().eq(want), "{at}");
                    assert_eq!(top_up.is_err(), wallet.locked, "{at}");
                }
                "refill" if active && !wallet.locked => {
                    wallet.top_up(number(&step["size"])).unwrap();
                }
                "encrypt" => wallet.locked = true,
                "unlock" => {
                    wallet.locked = false;
                    wallet.top_up(KEYPOOL).unwrap();
                }
                _ => {}
            }
            wallet.assert_state(state, &at);
        }
        let wallet = wallet.unwrap();
        let descriptor = &wallet.descriptor;
        assert_eq!(descriptor.text(), text(&case["public"]));
        assert_eq!(hex(descriptor.id()), text(&case["id"]));
        let find = |id: &KeyId| wallet.keys.get(id).cloned();
        let secrets = descriptor.with_secrets(&find, &p);
        let whole = !secret.contains("tpub") && !wallet.keys.is_empty();
        assert_eq!(secrets.as_ref().map(|s| s.as_str()), whole.then_some(secret), "{name}");
        if let Some(want) = case["with_secrets"].as_str() {
            assert_eq!(secrets.unwrap().as_str(), want);
        }
        for scripts in list(&case["scripts"]) {
            for info in list(&scripts["addresses"]) {
                wallet.assert_info(info, number(&scripts["index"]));
            }
        }
    }
}

/// The three descriptors a wallet makes for itself, for one mnemonic.
#[test]
fn own_descriptors_are_dashds() {
    let p = regtest();
    let dashd: Value = serde_json::from_str(DASHD).unwrap();
    let own = &dashd["own"];
    let secrets: Vec<&str> = list(&own["with_secrets"]).iter().map(text).collect();
    let tprv = secrets[0]["pkh(".len()..].split('/').next().unwrap();
    let root = decode_ext_key(tprv, &p).unwrap();
    let master = root.neuter();
    let keys = BTreeMap::from([(hash160(&root.key().pubkey()), root.key())]);
    let created = own["created"].as_i64().unwrap();

    for (i, pool) in [Pool::External, Pool::Internal, Pool::CoinJoin].into_iter().enumerate() {
        let mut wallet =
            Wallet::new(WalletDescriptor::own(pool, &master, 1, created, &p), keys.clone());
        let descriptor = &mut wallet.descriptor;
        assert_eq!(descriptor.position().range_end, 0);
        assert_eq!(descriptor.top_up(KEYPOOL, &no_key), Err(TopUpError::NoKey));
        assert!(descriptor.has_output_type());
        let text_ = descriptor.text().to_owned();
        assert_eq!(hex(descriptor.id()), text(&own["ids"][&text_]));
        let secret = descriptor.with_secrets(&|id| keys.get(id).cloned(), &p).unwrap();
        assert!(secrets.contains(&secret.as_str()));

        wallet.top_up(KEYPOOL).unwrap();
        wallet.assert_state(&own["start"][i], "at the start");
        // From here on without the key.
        wallet.locked = true;
        let addresses: Vec<_> = (0..6).map(|_| wallet.new_address().unwrap()).collect();
        let want = &own[["external", "internal", "coinjoin"][i]];
        assert_eq!(addresses, list(want).iter().map(text).collect::<Vec<_>>());
        if pool != Pool::CoinJoin {
            wallet.assert_state(&own["descriptors"][i], "at the end");
            for (index, info) in list(&own["info"])[2 * i..][..2].iter().enumerate() {
                wallet.assert_info(info, index as u32);
            }
        }
    }
}

fn no_key(_: &KeyId) -> Option<Key> {
    None
}

fn tprv() -> String {
    let dashd: Value = serde_json::from_str(DASHD).unwrap();
    text(&dashd["own"]["with_secrets"][0])["pkh(".len()..].split('/').next().unwrap().to_owned()
}

fn with_checksum(text: &str) -> String {
    let p = regtest();
    let parsed = ParsedDescriptor::parse(text, &p, false).unwrap();
    parsed.to_secret_string(&p).map_or_else(|| parsed.to_string(&p), |s| s.to_string())
}

/// A wallet with `text`'s descriptor over `range`, topped up.
fn imported(text: &str, range: (i32, i32)) -> Wallet {
    let range = text.contains('*').then_some(range);
    let import =
        WalletDescriptor::import(&request(&with_checksum(text), range, None), 1, &regtest())
            .unwrap();
    let id = *import.descriptor.id();
    let mut wallet = Wallet::new(import.descriptor, import.keys);
    wallet.import(&id, import.position).unwrap();
    wallet
}

#[test]
fn an_address_comes_back_only_while_it_is_the_last() {
    let mut wallet = imported(&format!("pkh({}/0/*)", tprv()), (0, 2));
    let first = wallet.new_address().unwrap();
    let second = wallet.new_address().unwrap();
    let give_back = |wallet: &mut Wallet, index| {
        wallet.change(|d, _| Ok(((), d.return_destination(index).ok_or(())?)))
    };
    assert_eq!(give_back(&mut wallet, 0), Err(()));
    assert_eq!(give_back(&mut wallet, 2), Err(()));
    assert_eq!(give_back(&mut wallet, 1), Ok(()));
    assert_eq!(wallet.new_address(), Ok(second));
    assert_eq!(give_back(&mut wallet, 1), Ok(()));
    assert_eq!(give_back(&mut wallet, 0), Ok(()));
    assert_eq!(wallet.new_address(), Ok(first));
    // The range stays as long as it was.
    assert_eq!(wallet.descriptor.position().range_end, 5);
    assert_eq!(wallet.descriptor.key_pool_size(), 4);
}

/// `m_map_pubkeys` has the keys of `pkh()` and `combo()` only; a row stores each key expression's.
#[test]
fn an_entry_has_every_key_and_those_core_finds_it_by() {
    let tprv = tprv();
    for (text, scripts, keys, found) in [
        (format!("pkh({tprv}/0/*)"), 1, 1, 1),
        (format!("sh(pkh({tprv}/0/*))"), 1, 1, 1),
        (format!("combo({tprv}/0/*)"), 3, 1, 1),
        (format!("pk({tprv}/0/*)"), 1, 1, 0),
        (format!("multi(1,{tprv}/0/*,{tprv}/1/*h)"), 1, 2, 0),
        (format!("sh(sortedmulti(1,{tprv}/0/*,{tprv}/1/*h,{tprv}/2))"), 1, 3, 0),
        (format!("multi(1,{tprv}/0,{tprv}/0)"), 1, 2, 0),
        ("raw(51)".to_owned(), 1, 0, 0),
    ] {
        let wallet = imported(&text, (0, 3));
        for entry in &wallet.entries {
            assert_eq!(entry.scripts.len(), scripts, "{text}");
            assert_eq!(entry.pubkeys.len(), keys, "{text}");
            let ids: Vec<_> = entry.pubkeys.iter().take(found).map(|key| hash160(key)).collect();
            assert_eq!(entry.key_ids, ids);
            // The signing keys are those of the entry.
            let find = |id: &KeyId| wallet.keys.get(id).cloned();
            let signing = wallet.descriptor.signing_keys(entry.index, &find);
            let mut got: Vec<_> = signing.iter().map(|key| key.pubkey().to_vec()).collect();
            let mut want = entry.pubkeys.clone();
            got.sort();
            want.sort();
            want.dedup();
            assert_eq!(got, want, "{text}");
            assert!(wallet.descriptor.signing_keys(entry.index, &no_key).is_empty());
            let data = wallet.descriptor.solving_data(entry.index).unwrap();
            assert_eq!(data.pubkeys.into_iter().map(|k| k.pubkey).collect::<Vec<_>>(), want);
        }
    }
}

#[test]
fn a_call_that_fails_changes_nothing() {
    let tprv = tprv();
    // The first new index derives from what is loaded; the one after it does not.
    let text = format!("pkh({tprv}/0/*h)");
    let mut wallet = imported(&text, (0, 3));
    wallet.locked = true;
    let end = wallet.descriptor.position().range_end;
    assert_eq!(wallet.top_up(KEYPOOL), Ok(()));
    assert_eq!(wallet.top_up(KEYPOOL + 1), Err(TopUpError::NoKey));
    assert!(wallet.descriptor.entries(0..end + 1).is_none());
    assert!(wallet.descriptor.mark_used(end, KEYPOOL, &no_key).is_none());
    assert_eq!(wallet.mark_used(end - 1).1, Err(TopUpError::NoKey));
    assert_eq!(wallet.new_address(), Err(AddressError::RanOut));
    assert_eq!(wallet.descriptor.matches_keys(&no_key), Err(TopUpError::NoKey));

    // No address: the top-up before it is taken back too.
    let mut wallet = imported(&format!("multi(1,{tprv}/0/*)"), (0, 3));
    assert_eq!(wallet.mark_used(0), (Vec::new(), Ok(())));
    wallet.descriptor.position.next_index += 1;
    assert_eq!(wallet.new_address(), Err(AddressError::NoDestination));
    for text in [format!("combo({tprv}/0/*)"), format!("pkh({tprv}/0)")] {
        assert_eq!(imported(&text, (0, 3)).new_address(), Err(AddressError::None));
    }

    // A changed cache is not topped up from.
    let mut wallet = imported(&format!("sh(multi(1,{tprv}/0/*h,{tprv}/1h/*))"), (0, 3));
    let other = imported(&format!("sh(multi(1,{tprv}/0/*h,{tprv}/2h/*))"), (0, 3));
    let own = wallet.descriptor.cache.clone();
    wallet.descriptor.cache.set_parent(1, *other.descriptor.cache.parent(1).unwrap());
    let keys = wallet.keys.clone();
    let find = |id: &KeyId| keys.get(id).cloned();
    assert_eq!(wallet.descriptor.matches_keys(&find), Ok(false));
    let changed = wallet.descriptor.cache.clone();
    let position = wallet.descriptor.position();
    assert!(matches!(wallet.descriptor.top_up(9, &find), Err(TopUpError::Changed(_))));
    wallet.descriptor.position.next_index += 1;
    assert!(matches!(
        wallet.descriptor.new_destination(KEYPOOL, true, &find),
        Err(AddressError::Changed(_))
    ));
    wallet.descriptor.position.next_index -= 1;
    assert_eq!((&wallet.descriptor.cache, wallet.descriptor.position()), (&changed, position));
    wallet.descriptor.cache = own;
    assert_eq!(wallet.descriptor.matches_keys(&find), Ok(true));
}

/// What is kept of an index goes when the index does.
#[test]
fn an_undone_index_is_no_longer_solved() {
    let mut wallet = imported(&format!("pkh({}/0/*h)", tprv()), (0, 3));
    let end = wallet.descriptor.position().range_end;
    let keys = wallet.keys.clone();
    let find = |id: &KeyId| keys.get(id).cloned();
    let change = wallet.descriptor.top_up(KEYPOOL + 1, &find).unwrap();
    assert!(wallet.descriptor.solving_data(end).is_some());
    wallet.descriptor.undo(&change);
    assert!(wallet.descriptor.solving_data(end).is_none());
}

#[test]
fn a_stored_key_or_xpub_that_is_not_the_keys_is_noticed() {
    let wallet = imported(&format!("sh(multi(1,{0}/0/*h,{0}/1h/*))", tprv()), (0, 3));
    let find = |id: &KeyId| wallet.keys.get(id).cloned();
    let WalletDescriptor {
        text,
        position,
        ..
    } = &wallet.descriptor;
    let xpubs = wallet.descriptor.xpubs();
    let load = |swap: bool| {
        let mut loaded = WalletDescriptor::load(text, *position, &xpubs, &regtest()).unwrap();
        for entry in &wallet.entries {
            let from = if swap && entry.index < 2 {
                1 - entry.index
            } else {
                entry.index
            };
            assert!(loaded.load_pubkeys(entry.index, &wallet.entries[from as usize].pubkeys));
        }
        loaded.matches_keys(&find)
    };
    assert_eq!((load(false), load(true)), (Ok(true), Ok(false)));
    // One stored key is missing.
    let mut loaded = WalletDescriptor::load(text, *position, &xpubs, &regtest()).unwrap();
    assert_eq!(loaded.matches_keys(&find), Ok(false));
    assert!(loaded.entries(0..1).is_none());
    assert!(!loaded.load_pubkeys(position.range_end, &wallet.entries[0].pubkeys));
}

#[test]
fn a_row_that_is_not_a_descriptors_is_refused() {
    let p = regtest();
    let wallet = imported(&format!("pkh({}/0h/*)", tprv()), (2, 5));
    let WalletDescriptor {
        text,
        position,
        ..
    } = &wallet.descriptor;
    let position = *position;
    let xpubs = wallet.descriptor.xpubs();
    let load = |text: &str, position, xpubs: &[u8]| {
        WalletDescriptor::load(text, position, xpubs, &p).map(drop)
    };
    assert_eq!(load(text, position, &xpubs), Ok(()));
    let secret = wallet.descriptor.with_secrets(&|id| wallet.keys.get(id).cloned(), &p).unwrap();
    // Valid, and not as it prints itself.
    let sum = dash_signing::descriptor::descriptor_checksum;
    let plus = text[..text.len() - 9].replace("/0h", "/+0h");
    let plus = format!("{plus}#{}", sum(&plus).unwrap());
    assert!(ParsedDescriptor::parse(&plus, &p, true).is_ok());
    for other in [&text[..text.len() - 9], &secret, &plus, ""] {
        assert!(load(other, position, &xpubs).is_err(), "{other}");
    }
    assert!(load(text, position, &xpubs[1..]).is_err());
    for (range_start, next_index, range_end) in [(3, 2, 5), (2, 6, 5), (0, 0, INDEXES + 1)] {
        let position = Position {
            range_start,
            next_index,
            range_end,
            ..position
        };
        assert!(load(text, position, &xpubs).is_err());
    }
    let fixed = public("raw(51)");
    let one = Position {
        created: 0,
        range_start: 0,
        range_end: 1,
        next_index: 1,
    };
    assert_eq!(load(&fixed, one, &[]), Ok(()));
    let two = Position {
        range_end: 2,
        ..one
    };
    assert!(load(&fixed, two, &[]).is_err());
}

#[test]
fn an_import_is_refused_in_cores_words() {
    let p = regtest();
    let text = with_checksum(&format!("pkh({}/0/*)", tprv()));
    let refusal = |text: &str, range, next| {
        WalletDescriptor::import(&request(text, range, next), 1, &p)
            .map(drop)
            .unwrap_err()
            .to_string()
    };
    for (range, next) in [((3, 5), 2), ((3, 5), 6), ((5, 3), 4), ((0, 5), -1)] {
        assert_eq!(refusal(&text, Some(range), Some(next)), "next_index is out of range");
    }
    assert_eq!(refusal("pkh(0)#00000000", Some((3, 5)), Some(9))[..8], *"Provided");
    assert_eq!(refusal(&text, None, None), ImportError::NoRange.to_string());
    let fixed = with_checksum(&format!("pkh({}/0)", tprv()));
    let import = WalletDescriptor::import(&request(&fixed, None, Some(5)), 1, &p).unwrap();
    let Position {
        range_start,
        range_end,
        next_index,
        ..
    } = import.position;
    assert_eq!((range_start, range_end, next_index), (0, 1, 0));
    // A wallet that Core left without an address, its string without a checksum.
    let bare = &text[..text.len() - 9];
    let import = WalletDescriptor::import(&request(bare, Some((0, 5)), Some(5)), 1, &p).unwrap();
    let id = *import.descriptor.id();
    let mut wallet = Wallet::new(import.descriptor, import.keys);
    wallet.import(&id, import.position).unwrap();
    assert_eq!(wallet.descriptor.position().range_end, 9);
    // The last index there is makes an end that Core's `int32_t` cannot hold.
    let last = refusal(&text, Some((i32::MAX, i32::MIN)), Some(i32::MAX));
    assert_eq!(last, "End of range is too high");

    let mut wallet = imported(&format!("pkh({}/0/*)", tprv()), (0, 3));
    let other = imported(&format!("pkh({}/1/*)", tprv()), (0, 3)).descriptor;
    let refused = wallet.import(other.id(), other.position()).unwrap_err();
    assert_eq!(refused.to_string(), "can only update matching descriptor");
}

#[test]
fn a_range_ends_at_the_last_index() {
    let mut wallet = imported(&format!("pkh({}/0/*)", tprv()), (0, 3));
    wallet.descriptor.position.range_end = INDEXES - 2;
    wallet.descriptor.position.next_index = INDEXES - 3;
    let mut new = || {
        let done = wallet.descriptor.new_destination(KEYPOOL, true, &no_key);
        done.map(|(index, _, change)| (index, change.entries.len()))
    };
    assert_eq!(new(), Ok((INDEXES - 3, 2)));
    assert_eq!((new(), new()), (Ok((INDEXES - 2, 0)), Ok((INDEXES - 1, 0))));
    assert_eq!(new(), Err(AddressError::RanOut));
    assert_eq!(wallet.descriptor.top_up(KEYPOOL, &no_key).unwrap().entries, []);
    let used = wallet.descriptor.mark_used(INDEXES - 1, KEYPOOL, &no_key).unwrap();
    assert_eq!((used.top_up, wallet.descriptor.position.range_end), (Ok(()), INDEXES));
}

#[test]
#[should_panic = "changes are undone in order"]
fn an_earlier_change_is_not_undone() {
    let mut wallet = imported(&format!("pkh({}/0/*)", tprv()), (0, 1));
    let first = wallet.descriptor.mark_used(0, 1, &no_key).unwrap();
    wallet.descriptor.mark_used(1, 1, &no_key).unwrap();
    wallet.descriptor.undo(&first.change);
}

/// `-keypool=0` is 1, and only a derived index is used.
#[test]
fn a_pool_has_at_least_one_index() {
    let mut wallet = imported(&format!("pkh({}/0/*)", tprv()), (0, 1));
    assert!(wallet.descriptor.mark_used(4, 0, &no_key).is_none());
    let used = wallet.descriptor.mark_used(3, 0, &no_key).unwrap();
    assert_eq!((used.change.after.next_index, used.change.after.range_end), (4, 5));
}

/// Loading derives on several threads.
#[test]
fn a_descriptor_can_be_shared_between_threads() {
    let wallet = imported(&format!("combo({}/0h/*)", tprv()), (0, 40));
    let descriptor = &wallet.descriptor;
    let end = descriptor.position().range_end;
    let parts: Vec<_> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..end)
            .step_by(10)
            .map(|from| scope.spawn(move || descriptor.entries(from..end.min(from + 10)).unwrap()))
            .collect();
        threads.into_iter().flat_map(|thread| thread.join().unwrap()).collect()
    });
    assert_eq!(parts, wallet.entries);
}
