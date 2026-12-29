use dash_consensus::CoreSerialize as _;
use dashd_lockedpool::Secure;
use dashd_wallet_api::fake::FakeWallet;
use dashd_wallet_api::{
    CreateOptions, HdInfo, IsMine, KeyOrigin, WalletChain as _, WalletLoader as _,
};

use super::super::member;
use super::super::tests::{Rig, payment};
use super::*;
use crate::testutil::{mainnet, regtest};

fn key(byte: u8, compressed: bool) -> WalletKey {
    WalletKey::new(Secure::from_slice(&[byte; 32]), compressed).unwrap()
}

fn wif(key: &WalletKey) -> String {
    String::clone(&encode_secret(&signing_key(key), &regtest()))
}

fn address_of(key: &WalletKey) -> String {
    encode_destination(&Destination::PkHash(key.key_id()), &regtest())
}

fn has_key(wallet: &FakeWallet, key: &WalletKey) -> bool {
    let known = dashd_wallet_api::with_ops(wallet, |ops| Ok(ops.pubkey(&key.key_id()).is_some()));
    known.unwrap()
}

// Core: wallet/rpc/backup.cpp:39-63
#[test]
fn a_label_survives_the_dump_file() {
    for (text, dumped) in [("", ""), ("a b%", "a%20b%25"), ("\u{e9}~\n", "%c3%a9~%0a")] {
        assert_eq!(encode_dump_string(text), dumped);
        assert_eq!(decode_dump_string(dumped), text);
    }
    assert_eq!(decode_dump_string("%4"), "%4");
    assert_eq!(decode_dump_string("%4A%4a"), "JJ");
}

// Core: wallet/test/rpc_util_tests.cpp:13-20
#[test]
fn a_dump_files_times_read_as_cores() {
    for (text, time) in [
        ("1970-01-01T00:00:00Z", 0),
        ("1960-01-01T00:00:00Z", 0),
        ("2000-01-01T00:00:01Z", 946684801),
        ("2011-09-30T23:36:17Z", 1317425777),
        ("2100-12-31T23:59:59Z", 4133980799),
        ("2024-02-29T12:00:00Z", 1709208000),
        ("2023-02-29T12:00:00Z", 0),
        ("2023-13-01T00:00:00Z", 0),
        ("2023-00-01T00:00:00Z", 0),
        ("2023-01-01 00:00:00Z", 0),
        ("0", 0),
    ] {
        assert_eq!(parse_iso8601_date_time(text), time, "{text}");
    }
    for time in [1, 951_782_399, 951_782_400, 1_700_000_000, 4_102_444_800] {
        assert_eq!(parse_iso8601_date_time(&format_iso8601_date_time(time)), time);
    }
}

/// BIP32's first test vector, as Core's `bip32_tests` has it.
// Core: test/bip32_tests.cpp:39-48
#[test]
fn a_seeds_master_key_is_bip32s() {
    let seed: Vec<u8> = (0..16).collect();
    let master = ExtKey::from_seed(&seed, &KEY_MEMORY).unwrap();
    assert_eq!(
        encode_ext_pubkey(&master.neuter(), &mainnet()),
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
    );
    let text = &*encode_ext_key(&master, &mainnet());
    assert_eq!(crate::key_io::decode_ext_key(text, &mainnet()), Some(master));
}

/// The file `dumpwallet` writes, line by line, and `importwallet` reading it back.
#[test]
fn a_wallet_is_dumped_and_read_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dump").to_str().unwrap().to_owned();
    let params = UniValue::Arr(vec![path.as_str().into()]).write();
    let rig = Rig::new();
    let blank = CreateOptions {
        descriptors: false,
        blank: true,
        ..CreateOptions::default()
    };
    rig.loader.create("w", blank).unwrap();
    let wallet = rig.loader.fake("w").unwrap();
    let (labelled, change) = (key(0x11, true), key(0x22, false));
    let origin = KeyOrigin {
        fingerprint: [1; 4],
        path: vec![44 | 1 << 31, 0],
    };
    let script = wallet.put_key(&labelled, Some(origin));
    wallet.put_key(&change, None);
    let redeem = [0x51];
    dashd_wallet_api::with_ops(&*wallet, |ops| {
        ops.set_address_book(&script, "my label", None)?;
        ops.import_scripts(&[&redeem], 1_600_000_000)
    })
    .unwrap();
    wallet.edit(|data| {
        for script in data.scripts.values_mut().filter(|s| !s.mine.is_empty()) {
            script.timestamp = Some(1_500_000_000);
        }
        data.mnemonic = Some(("some words".into(), "extra".into()));
        data.hd_seed = b"some words".to_vec();
        data.hd = Some(HdInfo {
            chain_id: [0; 32],
            accounts: vec![
                Some(HdAccount {
                    external_index: 7,
                    internal_index: 2,
                }),
                None,
            ],
        });
    });

    let tip = rig.chain.tip().unwrap().hash;
    {
        let (rig, wallet) = Rig::one(false);
        wallet.forget_last_block();
        rig.call("dumpwallet", &params).unwrap_err();
        assert!(!std::fs::exists(&path).unwrap(), "a dump that fails leaves no file");
    }
    let reply = rig.call("dumpwallet", &params).unwrap();
    #[cfg(unix)]
    {
        let mode = std::os::unix::fs::MetadataExt::mode(&std::fs::metadata(&path).unwrap());
        assert_eq!(mode & 0o777, 0o600);
    }
    let version = rig.ctx.control.full_version();
    assert_eq!(
        reply,
        format!(
            r#"{{"dashcoreversion":"{version}","lastblockheight":0,"lastblockhash":"{tip}","lastblocktime":1700000000,"hdaccounts":2,"keys":2,"filename":"{path}","warning":"{path} file contains all private keys from this wallet. Do not share it with anyone!"}}"#
        )
    );
    let file = std::fs::read_to_string(&path).unwrap();
    let master = ExtKey::from_seed(b"some words", &KEY_MEMORY).unwrap();
    let mut keys = [&labelled, &change];
    keys.sort_by_key(|key| key.key_id());
    let dumped = keys.map(|key| {
        let rest = if key.compressed() {
            format!("label=my%20label # addr={} hdkeypath=m/44'/0", address_of(key))
        } else {
            format!("change=1 # addr={}", address_of(key))
        };
        format!("{} 2017-07-14T02:40:00Z {rest}\n", wif(key))
    });
    let head = format!(
        "# Wallet dump created by rdashd {version}\n# * Created on 1970-01-12T13:48:20Z\n# * Best block at time of backup was 0 ({tip}),\n#   mined on 2023-11-14T22:13:20Z\n\n# mnemonic: some words\n# mnemonic passphrase: extra\n\n# HD seed: {}\n\n# extended private masterkey: {}\n# extended public masterkey: {}\n\n# external chain counter: 7\n# internal chain counter: 2\n\n# WARNING: ACCOUNT 1 IS MISSING!\n\n",
        hex(b"some words"),
        *encode_ext_key(&master, &regtest()),
        encode_ext_pubkey(&master.neuter(), &regtest()),
    );
    let redeem_address = encode_destination(&Destination::ScriptHash(hash160(&redeem)), &regtest());
    let tail =
        format!("\n51 2020-09-13T12:26:40Z script=1 # addr={redeem_address}\n\n# End of dump\n");
    assert!(file.starts_with(&head), "{file}");
    assert!(file.ends_with(&tail), "{file}");
    assert!(file.contains(&dumped.concat()), "{file}");
    rig.err(
        "dumpwallet",
        &params,
        -8,
        &format!(
            "{path} already exists. If you are sure this is what you want, move it out of the way first"
        ),
    );

    let (rig, wallet) = Rig::one(false);
    rig.ok("importwallet", &params, "null");
    assert!(has_key(&wallet, &labelled) && has_key(&wallet, &change));
    let label = |key: &WalletKey| {
        let script = Destination::PkHash(key.key_id()).script();
        dashd_wallet_api::with_ops(&*wallet, |ops| Ok(address_book_label(ops, &script))).unwrap()
    };
    assert_eq!((label(&labelled), label(&change)), (Some("my label".into()), None));
    wallet.edit(|data| {
        let script = Destination::ScriptHash(hash160(&redeem)).script();
        let known = data.scripts[&script].clone();
        assert_eq!(known.solving.unwrap().redeem_scripts, [redeem.to_vec()]);
        assert_eq!((known.mine, known.timestamp), (IsMine::empty(), Some(1_600_000_000)));
        data.flags |= flags::DISABLE_PRIVATE_KEYS;
    });
    rig.err(
        "importwallet",
        &params,
        -4,
        "Importing wallets is disabled when private keys are disabled",
    );
    rig.err("importwallet", r#"["/nowhere/at/all"]"#, -8, "Cannot open wallet dump file");

    // The keys are older than the first block. A pruned node has not the blocks, and a light client
    // gets them.
    let (rig, wallet) = Rig::one(false);
    for hour in 1..=20 {
        rig.chain.set_time(1_700_000_000 + hour * 3600);
        rig.chain.mine(Vec::new());
    }
    rig.chain.start_at(10);
    let pruned = "Pruned blocks from height 10 required to import keys. Use RPC call getblockchaininfo to determine your pruned height.";
    rig.err("importwallet", &params, -4, pruned);
    assert!(!has_key(&wallet, &labelled));
    rig.chain.set_scans_for_wallets(true);
    rig.ok("importwallet", &params, "null");
    assert!(has_key(&wallet, &labelled));
    assert_eq!(rig.chain.take_scan_requests().len(), 1);
}

// Core: wallet/rpc/backup.cpp:647-835
#[test]
fn electrums_exports_are_read() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new, known) = (key(0x31, true), key(0x32, true), key(0x34, true));
    // The wallet knows its public key and watches that.
    let seen = key(0x35, true);
    let csv = format!(
        "address,private_key\nx,{}\ny,p2pkh:{}\nz,a:b:{}\nonly\nw,{}\nv,{}\n",
        wif(&old),
        wif(&new),
        wif(&key(0x33, true)),
        wif(&known),
        wif(&seen)
    );
    // A second `x` and a `z` whose first is no key: Core looks at the first of a name only.
    let json = format!(
        r#"{{"x":"{}","y":"p2pkh:{}","z":1,"x":"{third}","z":"{third}","w":"{}","v":"{}"}}"#,
        wif(&old),
        wif(&new),
        wif(&known),
        wif(&seen),
        third = wif(&key(0x33, true))
    );
    for (name, text) in [("w.csv", csv), ("w.json", json)] {
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        let (rig, wallet) = Rig::one(false);
        // Not the time of a block.
        rig.chain.set_time(rig.chain.now() + 1000);
        wallet.put_key(&known, None);
        let watch = format!(r#"["{}","",false]"#, hex(seen.pubkey()));
        rig.ok("importpubkey", &watch, "null");
        let info = |key| {
            let info = rig.call("getaddressinfo", &format!(r#"["{}"]"#, address_of(key)));
            info.unwrap()
        };
        let before = info(&known);
        let only_watched = |info: &str| {
            info.contains(r#""ismine":false"#) && info.contains(r#""iswatchonly":true"#)
        };
        assert!(only_watched(&info(&seen)), "{name}");
        assert!(info(&seen).contains(r#""timestamp":1"#), "{name}: {}", info(&seen));
        rig.ok("importelectrumwallet", &format!(r#"["{}",3]"#, path.display()), "null");
        assert_eq!(info(&known), before, "{name}: a key that is there keeps its time");
        assert!(info(&seen).contains(r#""ismine":true"#), "{name}");
        assert!(info(&seen).contains(r#""timestamp":1"#), "{name}: {}", info(&seen));
        let secret = format!("\"{}\"", wif(&seen));
        rig.ok("dumpprivkey", &format!(r#"["{}"]"#, address_of(&seen)), &secret);
        assert!(has_key(&wallet, &old) && has_key(&wallet, &new), "{name}");
        assert!(info(&new).contains(r#""timestamp":0"#), "{name}: {}", info(&new));
        assert!(!has_key(&wallet, &key(0x33, true)), "{name}");
    }
    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, "{").unwrap();
    let (rig, wallet) = Rig::one(false);
    let refuse = |params: &str, code, message: &str| {
        rig.err("importelectrumwallet", params, code, message);
    };
    refuse(&format!(r#"["{}"]"#, bad.display()), -3, "Cannot parse Electrum wallet export file");
    refuse(r#"["x.csv",-1]"#, -8, "Rescan index must be non-negative");
    refuse(r#"["x"]"#, -8, "File has no extension, should be .json or .csv");
    refuse(r#"["x.txt"]"#, -8, "File has wrong extension, should be .json or .csv");
    refuse(r#"["/nowhere/x.csv"]"#, -8, "Cannot open Electrum wallet export file");
    wallet.edit(|data| data.flags |= flags::DISABLE_PRIVATE_KEYS);
    refuse(r#"["x"]"#, -4, "Error: Private keys are disabled for this wallet");
}

/// A block of one transaction proves it with its header and one hash.
#[test]
fn a_proven_transaction_is_imported_and_removed() {
    let (rig, wallet) = Rig::one(true);
    let script = wallet.put_key(&key(0x11, true), None);
    let tx = payment(1, &script, &[1000]);
    let other = payment(2, &[0x6a], &[5]);
    let block = rig.chain.mine(vec![tx.clone()]);
    let proof = |hash: &BlockKey, tx: &dash_consensus::TxRef| {
        let block = rig.chain.read_block(&hash.hash).unwrap().unwrap();
        let mut proof = block.header().core_serialize();
        proof.extend(1u32.to_le_bytes());
        proof.push(1);
        proof.extend(<_ as AsRef<[u8]>>::as_ref(&tx.txid()));
        proof.extend([1, 1]);
        hex(&proof)
    };
    let raw = |tx: &dash_consensus::TxRef| hex(&tx.raw().core_serialize());
    let import = |tx: String, proof: String| {
        rig.call("importprunedfunds", &format!(r#"["{tx}","{proof}"]"#))
    };
    let refuse = |message: &str| Err((-5, message.to_owned()));
    let good = proof(&block, &tx);
    assert_eq!(
        import("00".into(), good.clone()),
        Err((-22, "TX decode failed. Make sure the tx has at least one input.".into()))
    );
    assert_eq!(import(raw(&tx), proof(&block, &other)), refuse("Something wrong with merkleblock"));
    assert_eq!(
        import(raw(&other), good.clone()),
        refuse("Transaction given doesn't exist in proof")
    );
    let foreign = rig.chain.mine(vec![other.clone()]);
    assert_eq!(
        import(raw(&other), proof(&foreign, &other)),
        refuse("No addresses in wallet correspond to included transaction")
    );
    assert_eq!(import(raw(&tx), good.clone()), Ok("null".into()));
    let known = |wallet: &FakeWallet| wallet.edit(|data| data.txs.len());
    assert_eq!(known(&wallet), 1);
    rig.chain.reorg(2, vec![vec![]]);
    assert_eq!(import(raw(&tx), good), refuse("Block not found in chain"));

    let txid = UniValue::Arr(vec![tx.txid().to_string().into()]).write();
    rig.ok("removeprunedfunds", &txid, "null");
    assert_eq!(known(&wallet), 0);
    rig.err("removeprunedfunds", &txid, -8, "Transaction does not exist in wallet.");
}

#[test]
fn the_hd_secrets_are_dumped() {
    let (rig, wallet) = Rig::one(false);
    rig.err("dumphdinfo", "[]", -4, "This wallet is not a HD wallet.");
    wallet.edit(|data| {
        data.mnemonic = Some(("some words".into(), String::new()));
        data.hd_seed = b"some words".to_vec();
        data.hd = Some(HdInfo {
            chain_id: [0; 32],
            accounts: Vec::new(),
        });
    });
    let seed = hex(b"some words");
    rig.ok(
        "dumphdinfo",
        "[]",
        &format!(r#"{{"hdseed":"{seed}","mnemonic":"some words","mnemonicpassphrase":""}}"#),
    );
}

// Core: wallet/rpc/backup.cpp:2085-2112
#[test]
fn descriptors_are_listed_in_order() {
    let (rig, wallet) = Rig::one(true);
    let info = |descriptor: &str, ranged: bool| DescriptorInfo {
        descriptor: descriptor.into(),
        timestamp: 5,
        active: ranged,
        internal: ranged.then_some(false),
        range: ranged.then_some((0, 1000)),
        next_index: ranged.then_some(3),
        coinjoin: ranged,
    };
    let mixing = "pkh(y)";
    let plain = "addr(x)";
    wallet.edit(|data| data.descriptors = vec![info(mixing, true), info(plain, false)]);
    let entry = |text: &str, extra: &str, rest: &str| {
        format!(r#"{{"desc":"{text}",{extra}"timestamp":5,"active":{rest}}}"#)
    };
    let list = |extra: &str| {
        format!(
            r#"{{"wallet_name":"w","descriptors":[{},{}]}}"#,
            entry(plain, extra, "false"),
            entry(
                mixing,
                extra,
                r#"true,"internal":false,"coinjoin":true,"range":[0,999],"next":3,"next_index":3"#
            )
        )
    };
    rig.ok("listdescriptors", "[]", &list(""));
    wallet.edit(|data| data.mnemonic = Some(("some words".into(), "p".into())));
    rig.ok("listdescriptors", "[]", &list(""));
    rig.ok(
        "listdescriptors",
        "[true]",
        &list(r#""mnemonic":"some words","mnemonicpassphrase":"p","#),
    );
    rig.call("encryptwallet", r#"["x"]"#).unwrap();
    let locked = "Error: Please enter the wallet passphrase with walletpassphrase first.";
    rig.err("listdescriptors", "[true]", -13, locked);
    let reply = UniValue::read(rig.call("listdescriptors", "[]").unwrap().as_bytes()).unwrap();
    assert!(member(&reply, "descriptors").is_some());

    let (rig, _) = Rig::one(false);
    let legacy = "listdescriptors is not available for non-descriptor wallets";
    rig.err("listdescriptors", "[]", -4, legacy);
}
