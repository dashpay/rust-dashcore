use std::collections::VecDeque;
use std::sync::Mutex;

use dash_consensus::primitives::OutPoint;
use dash_consensus::{CoreSerialize as _, decode_tx};
use dashd_lockedpool::Secure;
use dashd_wallet_api::fake::{FakeChain, FakeCoin, FakeLoader, FakeTx, FakeWallet};
use dashd_wallet_api::{
    Balances, Coin, CoinType, CreateOptions, Created, DescriptorInfo, FeeLimits, FeeReason, HdInfo,
    KeyOrigin, LockState, NoChain, OutputEntry, TxAmounts, TxState, WalletKey, WalletTx,
};

use super::*;
use crate::descriptor::hex;
use crate::request::get_array;
use crate::testutil::FakeControl;
use crate::testutil::regtest;

pub(crate) mod replies;

pub(crate) fn context_of(loader: Arc<dyn WalletLoader>, chain: Arc<dyn WalletChain>) -> WalletRpc {
    WalletRpc {
        control: Arc::new(FakeControl::default()),
        loader,
        chain,
        key_io: regtest(),
        warning_field: false,
        keypool: 1000,
        service: false,
        long_mnemonics: false,
        avoid_partial_spends: false,
        bls: Box::new(|| BlsCtx::BASIC),
        migration: Box::new(|name, _| {
            Err(WalletError::Wallet(format!("{name} is not to be migrated")))
        }),
        mixing: Arc::new(coinjoin::tests::FakeMixing::default()),
        random_hash: Box::new(|| [1; 32]),
        permissive_bool: false,
        signer: Arc::new(Device::default()),
    }
}

/// A device that gives one answer after the other, and then fails.
#[derive(Default)]
pub(super) struct Device {
    /// The descriptors it was asked to show and the PSBTs it was asked to sign.
    pub(super) asked: Mutex<Vec<String>>,
    pub(super) answers: Mutex<VecDeque<Option<Psbt>>>,
}

impl Device {
    fn answer(&self, asked: String) -> Result<Option<Psbt>, String> {
        self.asked.lock().unwrap().push(asked);
        self.answers.lock().unwrap().pop_front().ok_or_else(|| "device error".to_owned())
    }
}

impl ExternalSigner for Device {
    fn display_address(&self, descriptor: &str) -> Result<(), String> {
        self.answer(descriptor.to_owned()).map(drop)
    }

    fn sign_transaction(&self, psbt: &Psbt) -> Result<Option<Psbt>, String> {
        self.answer(crate::rawtransaction::psbt::to_base64(psbt).get_val_str().to_owned())
    }
}

/// A context without a wallet or a chain.
pub(super) fn context() -> WalletRpc {
    context_of(FakeLoader::new(FakeChain::new()), Arc::new(NoChain))
}

/// The commands over wallets in memory.
pub(crate) struct Rig {
    pub(super) chain: Arc<FakeChain>,
    pub(super) loader: Arc<FakeLoader>,
    pub(super) device: Arc<Device>,
    pub(super) ctx: WalletRpc,
}

impl Rig {
    pub(super) fn new() -> Rig {
        let chain = FakeChain::new();
        let loader = FakeLoader::new(Arc::clone(&chain));
        let mut ctx = context_of(Arc::clone(&loader) as _, Arc::clone(&chain) as _);
        let device = Arc::new(Device::default());
        ctx.signer = Arc::clone(&device) as _;
        Rig {
            chain,
            loader,
            device,
            ctx,
        }
    }

    /// A rig with one wallet, `w`.
    pub(super) fn one(descriptors: bool) -> (Rig, Arc<FakeWallet>) {
        let rig = Rig::new();
        rig.add("w", descriptors);
        let wallet = rig.loader.fake("w").unwrap();
        (rig, wallet)
    }

    pub(super) fn add(&self, name: &str, descriptors: bool) {
        let options = CreateOptions {
            descriptors,
            ..CreateOptions::default()
        };
        self.loader.create(name, options).unwrap();
    }

    /// `name(params)` at `uri`: its JSON reply, or its error's code and message.
    pub(super) fn at(&self, uri: &str, name: &str, params: &str) -> Result<String, (i32, String)> {
        let request = JsonRpcRequest {
            uri: uri.into(),
            params: UniValue::read(params.as_bytes()).unwrap(),
            ..JsonRpcRequest::default()
        };
        let (_, handler) = COMMANDS.iter().copied().flatten().find(|(n, _)| *n == name).unwrap();
        handler(&self.ctx, &request).map(|v| v.write()).map_err(|e| {
            let object = e.to_object();
            (e.code(), member(&object, "message").unwrap().get_str().unwrap().to_owned())
        })
    }

    pub(super) fn call(&self, name: &str, params: &str) -> Result<String, (i32, String)> {
        self.at("/", name, params)
    }

    #[track_caller]
    pub(super) fn ok(&self, name: &str, params: &str, reply: &str) {
        assert_eq!(self.call(name, params), Ok(reply.to_owned()), "{name} {params}");
    }

    #[track_caller]
    pub(super) fn err(&self, name: &str, params: &str, code: i32, message: &str) {
        assert_eq!(self.call(name, params), Err((code, message.to_owned())), "{name} {params}");
    }
}

/// Every command is one of Core's wallet commands, listed once.
#[test]
fn every_command_is_cores() {
    let server = RpcServer::new(Arc::new(FakeControl::default()));
    register_wallet_commands(&server, Arc::new(context()));
    assert!(server.wallet_enabled());
    let mut names: Vec<_> = COMMANDS.iter().copied().flatten().map(|(name, _)| *name).collect();
    names.sort_unstable();
    assert_eq!(server.list_commands(), names);
}

// Core: test/common_url_tests.cpp:16-73
#[test]
fn a_url_decodes_as_cores() {
    for (url, text) in [
        ("foobar", "foobar"),
        ("%20%7E%7e%FF", "\u{20}~~\u{ff}"),
        ("%00", "\0"),
        ("%", "%"),
        ("%2", "%2"),
        ("%%2F", "%/"),
        ("%zz%2f", "%zz/"),
        ("%+1", "%+1"),
    ] {
        let want: Vec<u8> = text.chars().map(|c| c as u8).collect();
        assert_eq!(url_decode(url), want, "{url}");
    }
}

/// `GetWalletForJSONRPCRequest`'s answers with no, one and two wallets loaded.
#[test]
fn a_request_picks_its_wallet() {
    let rig = Rig::new();
    let pick = |uri: &str| {
        let request = JsonRpcRequest {
            uri: uri.into(),
            ..JsonRpcRequest::default()
        };
        wallet_for_request(&*rig.loader, &request)
            .map(|w| w.name().to_owned())
            .map_err(|e| e.code())
    };
    assert_eq!(pick("/"), Err(-18));
    rig.add("", true);
    assert_eq!(pick("/"), Ok("".into()));
    assert_eq!(pick("/wallet/"), Ok("".into()));
    assert_eq!(pick("/wallet/b%20c"), Err(-18));
    rig.add("b c", true);
    assert_eq!(pick("/"), Err(-19));
    assert_eq!(pick("/wallet/b%20c"), Ok("b c".into()));
}

// Core: wallet/rpc/wallet.cpp:273-316, :510-542, :646-788
#[test]
fn wallets_are_created_loaded_and_unloaded() {
    let mut rig = Rig::new();
    rig.ok(
        "createwallet",
        r#"["a",null,null,""]"#,
        r#"{"name":"a","warnings":["Empty string given as passphrase, wallet will not be encrypted."]}"#,
    );
    rig.err(
        "createwallet",
        r#"["b",null,null,null,null,true]"#,
        -8,
        "The createwallet RPC requires specifying the 'load_on_startup' flag when param 'descriptors' is specified. Dash Core v21 introduced this requirement due to breaking changes in the createwallet RPC.",
    );
    rig.chain.set_settings_read_only(true);
    rig.ctx.warning_field = true;
    let warning = "Wallet load on startup setting could not be updated, so wallet may not be loaded next node startup.";
    rig.ok(
        "createwallet",
        r#"["b",true,true,null,true,false,true]"#,
        &format!(r#"{{"name":"b","warning":"{warning}","warnings":["{warning}"]}}"#),
    );
    assert_eq!(
        rig.loader.fake("b").unwrap().edit(|data| data.flags),
        flags::DISABLE_PRIVATE_KEYS | flags::BLANK_WALLET | flags::AVOID_REUSE
    );
    rig.ok("createwallet", r#"["c"]"#, r#"{"name":"c","warning":""}"#);
    rig.ctx.warning_field = false;
    rig.ok("listwallets", "[]", r#"["a","b","c"]"#);
    rig.err("loadwallet", r#"["a"]"#, -35, "Wallet \"a\" is already loaded.");

    rig.err("unloadwallet", r#"["d"]"#, -18, "Requested wallet does not exist or is not loaded");
    assert_eq!(
        rig.at("/wallet/a", "unloadwallet", r#"["b"]"#),
        Err((-8, "RPC endpoint wallet and wallet_name parameter specify different wallets".into()))
    );
    assert_eq!(
        rig.at("/wallet/a", "migratewallet", r#"["b"]"#),
        Err((-8, "RPC endpoint wallet and wallet_name parameter specify different wallets".into()))
    );
    let neither = "Either RPC endpoint wallet or wallet_name parameter must be provided";
    rig.err("migratewallet", "[]", -8, neither);
    let scan = rig.loader.fake("a").unwrap().reserve_rescan(false).unwrap();
    rig.err(
        "unloadwallet",
        r#"["a"]"#,
        -4,
        "Wallet is currently rescanning. Abort existing rescan or wait.",
    );
    drop(scan);
    assert_eq!(rig.at("/wallet/a", "unloadwallet", r#"["a"]"#), Ok("{}".into()));
    assert_eq!(rig.at("/wallet/c", "unloadwallet", "[]"), Ok("{}".into()));
    rig.ok("listwallets", "[]", r#"["b"]"#);
    rig.ok("listwalletdir", "[]", r#"{"wallets":[{"name":"a"},{"name":"b"},{"name":"c"}]}"#);
    rig.ok("loadwallet", r#"["a"]"#, r#"{"name":"a"}"#);
}

/// The commands that need a legacy wallet or a descriptor one, and the ones whose arguments are
/// refused before the wallet is asked.
#[test]
fn arguments_are_refused_in_cores_words() {
    let (rig, _) = Rig::one(true);
    let legacy_only = "Only legacy wallets are supported by this command";
    for (command, params) in [
        ("addmultisigaddress", "[1,[]]"),
        ("dumphdinfo", "[]"),
        ("dumpprivkey", r#"["x"]"#),
        ("dumpwallet", r#"["x"]"#),
        ("importaddress", r#"["x"]"#),
        ("importelectrumwallet", r#"["x"]"#),
        ("importmulti", "[[]]"),
        ("importprivkey", r#"["x"]"#),
        ("importpubkey", r#"["x"]"#),
        ("importwallet", r#"["x"]"#),
        ("newkeypool", "[]"),
        ("sethdseed", "[]"),
    ] {
        rig.err(command, params, -4, legacy_only);
    }
    let p2sh = encode_destination(&Destination::ScriptHash([1; 20]), &regtest());
    let not_wallet = encode_destination(&Destination::PkHash([1; 20]), &regtest());
    let txid = "00".repeat(32);
    let table: &[(&str, String, i32, &str)] = &[
        ("getnewaddress", r#"["*"]"#.into(), -11, "Invalid label name"),
        ("setlabel", r#"["x","l"]"#.into(), -5, "Invalid Dash address"),
        ("keypoolrefill", "[-1]".into(), -8, "Invalid parameter, expected valid size."),
        ("getaddressesbylabel", r#"["l"]"#.into(), -11, "No addresses with label l"),
        (
            "listlabels",
            r#"["got"]"#.into(),
            -8,
            "Invalid 'purpose' argument, must be a known purpose string, typically 'send', or 'receive'.",
        ),
        ("setwalletflag", r#"["x"]"#.into(), -8, "Unknown wallet flag: x"),
        ("setwalletflag", r#"["blank"]"#.into(), -8, "Wallet flag is immutable: blank"),
        (
            "setwalletflag",
            r#"["avoid_reuse",false]"#.into(),
            -8,
            "Wallet flag is already set to false: avoid_reuse",
        ),
        (
            "getbalance",
            r#"["x"]"#.into(),
            -32,
            "dummy first argument must be excluded or set to \"*\".",
        ),
        (
            "getbalance",
            r#"["*",0,false,false,true]"#.into(),
            -4,
            "wallet does not have the \"avoid reuse\" feature enabled",
        ),
        ("getreceivedbyaddress", format!(r#"["{not_wallet}"]"#), -4, "Address not found in wallet"),
        ("getreceivedbylabel", r#"["l"]"#.into(), -4, "Label not found in wallet"),
        ("listaddressbalances", "[-1]".into(), -3, "Amount out of range"),
        ("listunspent", r#"[1,9,["x"]]"#.into(), -5, "Invalid Dash address: x"),
        (
            "listunspent",
            r#"[1,9,[],true,{"coinType":6}]"#.into(),
            -8,
            "Invalid coinType selected. Available range: 0 - 5",
        ),
        ("listunspent", r#"[1,9,[],true,{"max":6}]"#.into(), -3, "Unexpected key max"),
        (
            "lockunspent",
            format!(r#"[false,[{{"txid":"{txid}","vout":0}}]]"#),
            -8,
            "Invalid parameter, unknown transaction",
        ),
        (
            "lockunspent",
            format!(r#"[false,[{{"txid":"{txid}","vout":-1}}]]"#),
            -8,
            "Invalid parameter, vout cannot be negative",
        ),
        ("listtransactions", r#"["*",-1]"#.into(), -8, "Negative count"),
        ("listtransactions", r#"["*",1,-1]"#.into(), -8, "Negative from"),
        (
            "listtransactions",
            r#"[""]"#.into(),
            -8,
            "Label argument must be a valid label name or \"*\".",
        ),
        ("listsinceblock", format!(r#"["{txid}"]"#), -5, "Block not found"),
        ("listsinceblock", r#"["",0]"#.into(), -8, "Invalid parameter"),
        ("gettransaction", format!(r#"["{txid}"]"#), -5, "Invalid or non-wallet transaction id"),
        (
            "abandontransaction",
            format!(r#"["{txid}"]"#),
            -5,
            "Invalid or non-wallet transaction id",
        ),
        ("rescanblockchain", "[1]".into(), -8, "Invalid start_height"),
        ("rescanblockchain", "[0,1]".into(), -8, "Invalid stop_height"),
        ("signmessage", r#"["x","m"]"#.into(), -5, "Invalid address"),
        ("signmessage", format!(r#"["{p2sh}","m"]"#), -3, "Address does not refer to key"),
        ("signmessage", format!(r#"["{not_wallet}","m"]"#), -4, "Private key not available"),
        (
            "walletlock",
            "[]".into(),
            -15,
            "Error: running with an unencrypted wallet, but walletlock was called.",
        ),
        (
            "walletpassphrase",
            r#"["x",1]"#.into(),
            -15,
            "Error: running with an unencrypted wallet, but walletpassphrase was called.",
        ),
        ("encryptwallet", r#"[""]"#.into(), -8, "passphrase cannot be empty"),
    ];
    for (command, params, code, message) in table {
        rig.err(command, params, *code, message);
    }

    let (rig, wallet) = Rig::one(false);
    rig.err(
        "importdescriptors",
        "[[]]",
        -4,
        "importdescriptors is not available for non-descriptor wallets",
    );
    rig.err("dumpprivkey", &format!(r#"["{p2sh}"]"#), -3, "Address does not refer to a key");
    rig.err(
        "dumpprivkey",
        &format!(r#"["{not_wallet}"]"#),
        -4,
        &format!("Private key for address {not_wallet} is not known"),
    );
    rig.err("importprivkey", r#"["x"]"#, -5, "Invalid private key encoding");
    rig.err("importaddress", r#"["x"]"#, -5, "Invalid Dash address or script");
    rig.err(
        "importaddress",
        &format!(r#"["{p2sh}","",false,true]"#),
        -5,
        "Cannot use the p2sh flag with an address - use a script instead",
    );
    rig.err("importpubkey", r#"["x"]"#, -5, "Pubkey \"x\" must be a hex string");
    let scan = wallet.reserve_rescan(false).unwrap();
    for (command, params) in
        [("importprivkey", r#"["x"]"#), ("importaddress", r#"["x"]"#), ("rescanblockchain", "[]")]
    {
        let busy = "Wallet is currently rescanning. Abort existing rescan or wait.";
        rig.err(command, params, -4, busy);
    }
    drop(scan);
    wallet.edit(|data| data.flags |= flags::DISABLE_PRIVATE_KEYS);
    rig.err(
        "importprivkey",
        r#"["x"]"#,
        -4,
        "Cannot import private keys to a wallet with private keys disabled",
    );
}

// Core: wallet/rpc/wallet.cpp:173-248
#[test]
fn getwalletinfo_reports_in_cores_order() {
    let (rig, wallet) = Rig::one(true);
    wallet.edit(|data| {
        data.version = 120_200;
        data.pay_tx_fee = 2000;
        data.keys_left_since_backup = 7;
        data.balances = Balances {
            trusted: 100_000_000,
            untrusted_pending: 3,
            immature: 2,
            coinjoin: 1,
            ..Balances::default()
        };
    });
    let info = UniValue::read(rig.call("getwalletinfo", "[]").unwrap().as_bytes()).unwrap();
    let tip = rig.chain.tip().unwrap();
    for (key, value) in [
        ("walletname", r#""w""#.to_owned()),
        ("walletversion", "120200".into()),
        ("format", r#""sqlite""#.into()),
        ("balance", "1.00000000".into()),
        ("coinjoin_balance", "0.00000001".into()),
        ("unconfirmed_balance", "0.00000003".into()),
        ("immature_balance", "0.00000002".into()),
        ("txcount", "0".into()),
        ("keys_left", "7".into()),
        ("paytxfee", "0.00002000".into()),
        ("private_keys_enabled", "true".into()),
        ("scanning", "false".into()),
        ("descriptors", "true".into()),
        ("lastprocessedblock", format!(r#"{{"hash":"{}","height":0}}"#, tip.hash)),
    ] {
        assert_eq!(member(&info, key).map(UniValue::write), Some(value), "{key}");
    }
    assert!(member(&info, "timefirstkey").is_none(), "a descriptor wallet has no first key");
    assert!(member(&info, "unlocked_until").is_none(), "not encrypted");
    assert!(member(&info, "hdchainid").is_none());
}

/// New addresses, their labels, and what the wallet says of them.
// Core: wallet/rpc/addresses.cpp:38-127, :477-689
#[test]
fn addresses_carry_their_labels() {
    let (rig, wallet) = Rig::one(true);
    let new = |params: &str| {
        let reply = rig.call("getnewaddress", params).unwrap();
        reply.trim_matches('"').to_owned()
    };
    let (plain, named) = (new("[]"), new(r#"["n"]"#));
    rig.ok("listlabels", "[]", r#"["","n"]"#);
    rig.ok("getaddressesbylabel", r#"["n"]"#, &format!(r#"{{"{named}":{{"purpose":"receive"}}}}"#));
    let other = encode_destination(&Destination::PkHash([9; 20]), &regtest());
    rig.ok("setlabel", &format!(r#"["{other}","s"]"#), "null");
    rig.ok("listlabels", r#"["send"]"#, r#"["s"]"#);
    rig.ok("listlabels", r#"["receive"]"#, r#"["","n"]"#);
    rig.ok("setlabel", &format!(r#"["{plain}","n"]"#), "null");
    rig.ok("listlabels", r#"["receive"]"#, r#"["n"]"#);

    let info = |address: &str| {
        let reply = rig.call("getaddressinfo", &format!(r#"["{address}"]"#)).unwrap();
        UniValue::read(reply.as_bytes()).unwrap()
    };
    let known = info(&named);
    let keys = |info: &UniValue| match info {
        UniValue::Obj(members) => members.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(),
        _ => panic!("an object"),
    };
    assert_eq!(
        keys(&known)[..5],
        ["address", "scriptPubKey", "ismine", "solvable", "desc"].map(String::from)
    );
    assert_eq!(member(&known, "ismine").unwrap().write(), "true");
    assert_eq!(member(&known, "iswatchonly").unwrap().write(), "false");
    assert_eq!(member(&known, "isscript").unwrap().write(), "false");
    assert_eq!(member(&known, "iscompressed").unwrap().write(), "true");
    assert_eq!(member(&known, "labels").unwrap().write(), r#"["n"]"#);
    let unknown = info(&other);
    assert_eq!(
        keys(&unknown),
        [
            "address",
            "scriptPubKey",
            "ismine",
            "solvable",
            "iswatchonly",
            "isscript",
            "ischange",
            "labels"
        ]
        .map(String::from)
    );
    assert_eq!(member(&unknown, "labels").unwrap().write(), r#"["s"]"#);

    let change = rig.call("getrawchangeaddress", "[]").unwrap();
    assert_eq!(member(&info(change.trim_matches('"')), "ischange").unwrap().write(), "true");
    rig.ok("keypoolrefill", "[5]", "null");
    wallet.edit(|data| data.flags |= flags::DISABLE_PRIVATE_KEYS | flags::BLANK_WALLET);
    while rig.call("getnewaddress", "[]").is_ok() {}
    rig.err("getnewaddress", "[]", -4, "Error: This wallet has no available keys");
}

/// The device is asked for a script of the wallet's, and only by an external signer's wallet.
// Core: wallet/rpc/addresses.cpp:710-731
#[test]
fn walletdisplayaddress_asks_the_device() {
    let (rig, wallet) = Rig::one(true);
    let key = WalletKey::new(dashd_lockedpool::Secure::from_slice(&[0x11; 32]), true).unwrap();
    let id = crate::key_io::hash160(key.pubkey());
    let origin = KeyOrigin {
        fingerprint: [0, 0, 0, 1],
        path: vec![0x8000_002c, 5],
    };
    wallet.put_key(&key, Some(origin));
    let address = |id| encode_destination(&Destination::PkHash(id), &regtest());
    let params = |id| format!(r#"["{}"]"#, address(id));
    let failed = "Failed to display address";
    rig.err("walletdisplayaddress", r#"["x"]"#, -5, "Invalid address");
    rig.err("walletdisplayaddress", &params(id), -1, failed);
    wallet.edit(|data| data.flags |= flags::EXTERNAL_SIGNER);
    rig.err("walletdisplayaddress", &params([7; 20]), -1, failed);
    assert!(rig.device.asked.lock().unwrap().is_empty());

    rig.err("walletdisplayaddress", &params(id), -1, "device error");
    rig.device.answers.lock().unwrap().push_back(None);
    let shown = format!(r#"{{"address":"{}"}}"#, address(id));
    rig.ok("walletdisplayaddress", &params(id), &shown);
    let asked = rig.device.asked.lock().unwrap();
    let prefix = format!("pkh([00000001/44h/5]{})#", hex(key.pubkey()));
    assert!(asked.len() == 2 && asked[1].starts_with(&prefix), "{asked:?}");
}

/// A key goes out as it came in, and signs what `verifymessage` accepts.
// Core: wallet/rpc/backup.cpp:855-879, wallet/rpc/signmessage.cpp:37-70
#[test]
fn a_key_is_dumped_and_signs_a_message() {
    let (rig, wallet) = Rig::one(false);
    let secret = [0x11; 32];
    let key = WalletKey::new(Secure::from_slice(&secret), true).unwrap();
    let script = wallet.put_key(&key, None);
    let address = address(&script, &regtest());
    let dumped = rig.call("dumpprivkey", &format!(r#"["{address}"]"#)).unwrap();
    let decoded = crate::key_io::decode_secret(dumped.trim_matches('"'), &regtest()).unwrap();
    assert_eq!(decoded.pubkey(), key.pubkey());

    let signature = rig.call("signmessage", &format!(r#"["{address}","text"]"#)).unwrap();
    let verdict =
        crate::message::message_verify(&address, signature.trim_matches('"'), "text", &regtest());
    assert_eq!(verdict, crate::message::MessageVerification::Ok);

    // A locked wallet gives neither.
    rig.call("encryptwallet", r#"["pass"]"#).unwrap();
    let locked = "Error: Please enter the wallet passphrase with walletpassphrase first.";
    rig.ok("newkeypool", "[]", "null");
    assert_eq!(dashd_wallet_api::with_ops(&*wallet, |ops| Ok(ops.key_pool_size())).unwrap(), 0);
    rig.err("dumpprivkey", &format!(r#"["{address}"]"#), -13, locked);
    rig.err("signmessage", &format!(r#"["{address}","text"]"#), -13, locked);
}

// Core: wallet/rpc/encrypt.cpp:35-283
#[test]
fn a_wallet_is_encrypted_unlocked_and_locked() {
    let (rig, wallet) = Rig::one(true);
    let scan = wallet.reserve_rescan(true).unwrap();
    rig.err(
        "encryptwallet",
        r#"["one"]"#,
        -4,
        "Error: the wallet is currently being used to rescan the blockchain for related transactions. Please call `abortrescan` before encrypting the wallet.",
    );
    drop(scan);
    rig.ok(
        "encryptwallet",
        r#"["one"]"#,
        r#""wallet encrypted; The keypool has been flushed. You need to make a new backup with the backupwallet RPC.""#,
    );
    let (hd, wallet) = Rig::one(true);
    wallet.edit(|data| {
        data.descriptors.push(DescriptorInfo {
            descriptor: "pkh(x)".into(),
            timestamp: 5,
            active: true,
            internal: Some(false),
            range: Some((0, 1000)),
            next_index: Some(0),
            coinjoin: false,
        });
    });
    hd.ok(
        "encryptwallet",
        r#"["one"]"#,
        r#""wallet encrypted; If you forget the passphrase, you will lose access to your funds. Make sure that you have backup of your seed or mnemonic.""#,
    );
    rig.err(
        "encryptwallet",
        r#"["one"]"#,
        -15,
        "Error: running with an encrypted wallet, but encryptwallet was called.",
    );
    rig.err("walletpassphrase", r#"["one",-1]"#, -8, "Timeout cannot be negative.");
    rig.err("walletpassphrase", r#"["",1]"#, -8, "passphrase cannot be empty");
    let wrong = "Error: The wallet passphrase entered was incorrect.";
    rig.err("walletpassphrase", r#"["two",9]"#, -14, wrong);
    let null = rig.call("walletpassphrase", r#"["one\u0000x",9]"#).unwrap_err();
    assert!(null.0 == -14 && null.1.contains("It contains a null character"), "{null:?}");
    rig.ok("walletpassphrase", r#"["one",9]"#, "null");
    rig.err(
        "walletpassphrase",
        r#"["one",9,true]"#,
        -17,
        "Error: Wallet is already fully unlocked.",
    );
    rig.ok("walletlock", "[]", "null");
    rig.err("walletpassphrasechange", r#"["two","three"]"#, -14, wrong);
    rig.err("walletpassphrasechange", r#"["one",""]"#, -8, "passphrase cannot be empty");
    rig.ok("walletpassphrasechange", r#"["one","two"]"#, "null");
    rig.ok("walletpassphrase", r#"["two",9]"#, "null");
}

/// A transaction with one input, `id`'s, and an output of each amount to `script`.
pub(super) fn payment(id: u8, script: &[u8], amounts: &[i64]) -> dash_consensus::TxRef {
    let mut raw = [&2i32.to_le_bytes()[..], &[1], &[id; 32], &[0; 4], &[0], &[0xff; 4]].concat();
    raw.push(amounts.len() as u8);
    for amount in amounts {
        raw.extend(amount.to_le_bytes());
        raw.push(script.len() as u8);
        raw.extend(script);
    }
    raw.extend(0u32.to_le_bytes());
    Arc::new(decode_tx(&mut raw.as_slice()).expect("a transaction").into_value())
}

/// The wallet's entry of `tx`, which received its first output.
fn received(tx: &dash_consensus::TxRef, state: TxState, order_pos: i64) -> FakeTx {
    let out = &tx.raw().outputs()[0];
    FakeTx {
        amounts: TxAmounts {
            received: vec![OutputEntry {
                script: out.script_pubkey().as_bytes().to_vec(),
                amount: out.value(),
                vout: 0,
            }],
            ..TxAmounts::default()
        },
        credit: out.value(),
        trusted: true,
        ..FakeTx::from(WalletTx {
            tx: tx.clone(),
            state,
            order_pos,
            time_received: 1_700_000_005,
            time_smart: 0,
            from_me: false,
            values: [("comment".to_owned(), "c".to_owned())].into(),
            order_form: Vec::new(),
        })
    }
}

/// The listings of one confirmed and one pending payment.
// Core: wallet/rpc/transactions.cpp:16-57, :325-411, :497-815
#[test]
fn transactions_are_listed_as_cores() {
    let (rig, wallet) = Rig::one(true);
    let address = rig.call("getnewaddress", r#"["n"]"#).unwrap();
    let address = address.trim_matches('"');
    let script = decode_destination(address, &regtest()).unwrap().script();
    let (mined, pending) = (payment(1, &script, &[500, 1]), payment(2, &script, &[700]));
    let block = rig.chain.mine(vec![mined.clone()]);
    let confirmed = TxState::Confirmed {
        block: block.hash,
        height: 1,
        pos: 0,
    };
    wallet.put_tx(received(&mined, confirmed, 0));
    wallet.put_tx(received(&pending, TxState::InMempool, 1));
    rig.chain.lock_transaction(pending.clone());

    let time = rig.chain.find_block(&block.hash).unwrap().time;
    let head = |amount: &str| {
        format!(
            r#""address":"{address}","parent_descs":[],"category":"receive","amount":{amount},"label":"n","vout":0,"abandoned":false"#
        )
    };
    let tail = r#""walletconflicts":[],"time":1700000005,"timereceived":1700000005,"comment":"c""#;
    let first = format!(
        r#"{{{},"confirmations":1,"instantlock":false,"instantlock_internal":false,"chainlock":false,"blockhash":"{}","blockheight":1,"blockindex":0,"blocktime":{time},"txid":"{}",{tail}}}"#,
        head("0.00000500"),
        block.hash,
        mined.txid()
    );
    let second = format!(
        r#"{{{},"confirmations":0,"instantlock":true,"instantlock_internal":true,"chainlock":false,"trusted":true,"txid":"{}",{tail}}}"#,
        head("0.00000700"),
        pending.txid()
    );
    rig.ok("listtransactions", "[]", &format!("[{first},{second}]"));
    rig.ok("listtransactions", r#"["*",1]"#, &format!("[{second}]"));
    rig.ok("listtransactions", r#"["n",1,1]"#, &format!("[{first}]"));
    rig.ok("listtransactions", r#"["x"]"#, "[]");

    let genesis = rig.chain.block_hash(0).unwrap();
    rig.ok(
        "listsinceblock",
        "[]",
        &format!(
            r#"{{"transactions":[{first},{second}],"removed":[],"lastblock":"{}"}}"#,
            block.hash
        ),
    );
    rig.ok(
        "listsinceblock",
        &format!(r#"["{}",2]"#, block.hash),
        &format!(r#"{{"transactions":[{second}],"removed":[],"lastblock":"{genesis}"}}"#),
    );

    let got = rig.call("gettransaction", &format!(r#"["{}",null,true]"#, mined.txid())).unwrap();
    let got = UniValue::read(got.as_bytes()).unwrap();
    assert_eq!(member(&got, "amount").unwrap().write(), "0.00000500");
    assert!(member(&got, "fee").is_none(), "not from the wallet");
    assert_eq!(member(&got, "details").unwrap().write(), format!("[{{{}}}]", head("0.00000500")));
    let decoded = member(&got, "decoded").unwrap();
    assert_eq!(member(decoded, "txid").unwrap().get_str().unwrap(), mined.txid().to_string());
    assert!(member(&got, "lastprocessedblock").is_some());

    // Both of its outputs count here, not only the one the fake calls the wallet's.
    rig.ok("getreceivedbyaddress", &format!(r#"["{address}"]"#), "0.00000501");
    rig.ok("getreceivedbyaddress", &format!(r#"["{address}",1,true]"#), "0.00001201");
    rig.ok("getreceivedbylabel", r#"["n",0]"#, "0.00001201");
    rig.ok("listreceivedbylabel", "[]", r#"[{"amount":0.00000501,"confirmations":1,"label":"n"}]"#);
    let twice = format!(r#""{0}","{0}""#, mined.txid());
    rig.ok(
        "listreceivedbyaddress",
        "[]",
        &format!(
            r#"[{{"address":"{address}","amount":0.00000501,"confirmations":1,"label":"n","txids":[{twice}]}}]"#
        ),
    );
    rig.ok("listreceivedbyaddress", "[2]", "[]");

    rig.err(
        "abandontransaction",
        &format!(r#"["{}"]"#, mined.txid()),
        -5,
        "Transaction not eligible for abandonment",
    );
    rig.ok("wipewallettxes", "[true]", "null");
    assert_eq!(wallet.edit(|data| data.txs.len()), 1);
    rig.ok("wipewallettxes", "[]", "null");
    assert_eq!(wallet.edit(|data| data.txs.len()), 0);
}

/// `listreceivedby*` and `listsinceblock` go through the wallet's map, `listtransactions` through
/// its order.
// Core: wallet/rpc/transactions.cpp:100, :533, :663
#[test]
fn only_listtransactions_is_in_order() {
    let (rig, wallet) = Rig::one(true);
    let address = rig.call("getnewaddress", "[]").unwrap();
    let script = decode_destination(address.trim_matches('"'), &regtest()).unwrap().script();
    let mut by_hash = [payment(1, &script, &[500]), payment(2, &script, &[700])];
    by_hash.sort_by_key(|tx| tx.txid());
    for (n, tx) in by_hash.iter().rev().enumerate() {
        wallet.put_tx(received(tx, TxState::InMempool, n as i64));
    }
    let is_by_hash = |method: &str, params: &str| {
        let reply = rig.call(method, params).unwrap();
        let at = |tx: &dash_consensus::TxRef| reply.find(&tx.txid().to_string()).unwrap();
        at(&by_hash[0]) < at(&by_hash[1])
    };
    assert!(is_by_hash("listreceivedbyaddress", "[0]"));
    assert!(is_by_hash("listsinceblock", "[]"));
    assert!(!is_by_hash("listtransactions", "[]"));
}

/// A transaction the wallet sent: its entry, fee and category. The fake counts what a transaction
/// spends as watch-only too.
#[test]
fn a_sent_transaction_shows_its_fee() {
    let (rig, wallet) = Rig::one(true);
    let script = Destination::PkHash([7; 20]).script();
    let tx = payment(3, &script, &[300]);
    let mut entry = received(
        &tx,
        TxState::Inactive {
            abandoned: false,
        },
        0,
    );
    entry.amounts.sent = std::mem::take(&mut entry.amounts.received);
    entry.amounts.fee = 200;
    (entry.credit, entry.debit, entry.trusted) = (0, 500, false);
    entry.tx.values.insert("DS".into(), "1".into());
    wallet.put_tx(entry);
    let address = encode_destination(&Destination::PkHash([7; 20]), &regtest());
    let reply = rig.call("gettransaction", &format!(r#"["{}"]"#, tx.txid())).unwrap();
    let got = UniValue::read(reply.as_bytes()).unwrap();
    assert_eq!(member(&got, "amount").unwrap().write(), "-0.00000300");
    assert_eq!(member(&got, "fee").unwrap().write(), "-0.00000200");
    assert_eq!(
        member(&got, "details").unwrap().write(),
        format!(
            r#"[{{"involvesWatchonly":true,"address":"{address}","category":"coinjoin","amount":-0.00000300,"vout":0,"fee":-0.00000200,"abandoned":false}}]"#
        )
    );
    rig.ok("abandontransaction", &format!(r#"["{}"]"#, tx.txid()), "null");
    let reply = rig.call("listtransactions", "[]").unwrap();
    assert!(reply.contains(r#""abandoned":true"#), "{reply}");
}

// Core: wallet/rpc/coins.cpp:231-286, :334-542, :613-775
#[test]
fn coins_are_listed_and_locked() {
    let (rig, wallet) = Rig::one(true);
    let address = rig.call("getnewaddress", r#"["n"]"#).unwrap();
    let address = address.trim_matches('"');
    let script = decode_destination(address, &regtest()).unwrap().script();
    let tx = payment(4, &script, &[500, 600]);
    wallet.put_tx(received(&tx, TxState::InMempool, 0));
    let coin = |index: u32, spendable| FakeCoin {
        coin: Coin {
            outpoint: OutPoint::new(tx.txid(), index),
            value: tx.raw().outputs()[index as usize].value(),
            script: script.clone(),
            depth: 3,
            spendable,
            solvable: true,
            safe: true,
            from_me: false,
            coinbase: false,
            time: 0,
            reused: true,
            coinjoin_rounds: -2,
            input_bytes: None,
        },
        spent: false,
        types: Vec::new(),
    };
    wallet.edit(|data| {
        data.coins = vec![coin(0, true), coin(1, false)];
        data.balances = Balances {
            trusted: 500,
            watchonly_trusted: 40,
            ..Balances::default()
        };
    });
    let listed = rig.call("listunspent", "[]").unwrap();
    let listed = UniValue::read(listed.as_bytes()).unwrap();
    let [UniValue::Obj(first), second] = get_array(&listed).unwrap() else {
        panic!("both coins: {}", listed.write());
    };
    assert_eq!(
        first.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
        [
            "txid",
            "vout",
            "address",
            "label",
            "scriptPubKey",
            "amount",
            "confirmations",
            "spendable",
            "solvable",
            "desc",
            "parent_descs",
            "safe",
            "coinjoin_rounds"
        ]
    );
    assert_eq!(member(second, "spendable").unwrap().write(), "false");
    let options = r#"{"minimumAmount":0.00000600}"#;
    let listed = rig.call("listunspent", &format!("[0,9,[],true,{options}]")).unwrap();
    assert_eq!(listed.matches("txid").count(), 1);
    rig.err(
        "listunspent",
        &format!(r#"[1,9,["{address}","{address}"]]"#),
        -8,
        &format!("Invalid parameter, duplicated address: {address}"),
    );

    rig.ok("getbalance", "[]", "0.00000500");
    rig.ok("getbalance", r#"["*",0,false,true]"#, "0.00000540");
    let tip = rig.chain.tip().unwrap();
    rig.ok(
        "getbalances",
        "[]",
        &format!(
            r#"{{"mine":{{"trusted":0.00000500,"untrusted_pending":0.00000000,"immature":0.00000000,"coinjoin":0.00000000}},"lastprocessedblock":{{"hash":"{}","height":0}}}}"#,
            tip.hash
        ),
    );

    let output = |n: u32| format!(r#"{{"txid":"{}","vout":{n}}}"#, tx.txid());
    let lock = |unlock, n| format!("[{unlock},[{}]]", output(n));
    rig.ok("lockunspent", &lock(false, 0), "true");
    rig.ok("listlockunspent", "[]", &format!("[{}]", output(0)));
    rig.err("lockunspent", &lock(false, 0), -8, "Invalid parameter, output already locked");
    rig.err("lockunspent", &lock(true, 1), -8, "Invalid parameter, expected locked output");
    rig.err("lockunspent", &lock(false, 2), -8, "Invalid parameter, vout index out of bounds");
    wallet.edit(|data| data.coins[1].spent = true);
    rig.err("lockunspent", &lock(false, 1), -8, "Invalid parameter, expected unspent output");
    rig.ok("lockunspent", "[true]", "true");
    rig.ok("listlockunspent", "[]", "[]");

    // Spendable or not, locked or not, but not spent.
    rig.ok("masternode outputs", "[]", "[]");
    wallet.edit(|data| {
        data.coins[0].types = vec![CoinType::OnlyMasternodeCollateral];
        data.coins[1].types = vec![CoinType::OnlyMasternodeCollateral];
    });
    rig.ok("masternode outputs", "[]", &format!(r#"["{}-0"]"#, tx.txid()));
    wallet.edit(|data| data.coins[1].spent = false);
    rig.ok("lockunspent", &lock(false, 0), "true");
    rig.ok("masternode outputs", "[]", &format!(r#"["{0}-0","{0}-1"]"#, tx.txid()));
}

/// A command that fails leaves nothing behind.
#[test]
fn a_failed_command_writes_nothing() {
    let (rig, wallet) = Rig::one(true);
    let labels = rig.call("listlabels", "[]").unwrap();
    wallet.fail_next_write(WalletError::Database("full".into()));
    let address = encode_destination(&Destination::PkHash([9; 20]), &regtest());
    rig.err("setlabel", &format!(r#"["{address}","s"]"#), -20, "full");
    rig.ok("listlabels", "[]", &labels);
}

/// `sendtoaddress` and `sendmany` commit and broadcast what the wallet creates.
// Core: wallet/rpc/spend.cpp:164-192, :281-331, :393-431
#[test]
fn a_payment_is_committed_with_its_comments() {
    let (rig, wallet) = Rig::one(true);
    let to = |n: u8| encode_destination(&Destination::PkHash([n; 20]), &regtest());
    let created = |id: u8| Created {
        tx: payment(id, &Destination::PkHash([7; 20]).script(), &[300]),
        fee: 20,
        change_pos: None,
        fee_reason: FeeReason::Fallback,
    };
    let (first, second) = (created(1), created(2));
    let (a, b) = (first.tx.txid(), second.tx.txid());
    wallet.push_created(Ok(first));
    rig.ok("sendtoaddress", &format!(r#"["{}",0.1,"c","t"]"#, to(7)), &format!(r#""{a}""#));
    wallet.push_created(Ok(second));
    rig.ok(
        "sendmany",
        &format!(
            r#"["",{{"{}":0.1,"{}":1}},0,false,"",["{}"],false,true,null,null,1.5,true]"#,
            to(7),
            to(8),
            to(8)
        ),
        &format!(r#"{{"txid":"{b}","fee_reason":"Fallback fee"}}"#),
    );
    let values = wallet.edit(|data| [a, b].map(|txid| data.txs[&txid].tx.values.clone()));
    let map = |entries: &[(&str, &str)]| {
        entries.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect()
    };
    assert_eq!(values, [map(&[("comment", "c"), ("to", "t")]), map(&[("DS", "1")])]);
    assert_eq!(rig.chain.broadcasts().len(), 2);

    wallet.push_created(Err(WalletError::Wallet("Insufficient funds".into())));
    rig.err("sendtoaddress", &format!(r#"["{}",1]"#, to(7)), -6, "Insufficient funds");
    let pair = format!(r#"{{"{0}":1,"{0}":2}}"#, to(7));
    for (command, params, code, message) in [
        ("sendtoaddress", r#"["x",1]"#.to_owned(), -5, "Invalid Dash address: x (Invalid checksum or length of Base58 address)".to_owned()),
        ("sendtoaddress", format!(r#"["{}",-1]"#, to(7)), -3, "Amount out of range".into()),
        (
            "sendtoaddress",
            format!(r#"["{}",1,"","",false,null,false,6,"x"]"#, to(7)),
            -8,
            r#"Invalid estimate_mode parameter, must be one of: "unset", "economical", "conservative""#.into(),
        ),
        (
            "sendtoaddress",
            format!(r#"["{}",1,"","",false,null,false,6,null,null,1]"#, to(7)),
            -8,
            "Cannot specify both conf_target and fee_rate. Please provide either a confirmation target in blocks for automatic fee estimation, or an explicit fee rate.".into(),
        ),
        (
            "sendtoaddress",
            format!(r#"["{}",1,"","",false,null,false,null,"economical",null,1]"#, to(7)),
            -8,
            "Cannot specify both estimate_mode and fee_rate".into(),
        ),
        (
            "sendtoaddress",
            format!(r#"["{}",1,"","",false,null,false,null,null,null,1.0001]"#, to(7)),
            -3,
            "Invalid amount".into(),
        ),
        ("sendmany", r#"["x",{}]"#.into(), -8, r#"Dummy value must be set to """#.into()),
        (
            "sendmany",
            format!(r#"["",{pair}]"#),
            -8,
            format!("Invalid parameter, duplicated address: {}", to(7)),
        ),
    ] {
        rig.err(command, &params, code, &message);
    }
    wallet.edit(|data| data.flags |= flags::DISABLE_PRIVATE_KEYS);
    rig.err(
        "sendtoaddress",
        &format!(r#"["{}",1]"#, to(7)),
        -4,
        "Error: Private keys are disabled for this wallet",
    );
}

// Core: wallet/rpc/spend.cpp:450-473
#[test]
fn the_fee_rate_stays_within_the_wallets_limits() {
    let (rig, wallet) = Rig::one(true);
    let relay = rig.chain.relay_min_fee();
    wallet.edit(|data| {
        data.fee_limits = FeeLimits {
            wallet_min_fee: relay + 10,
            max_tx_fee: 10_000_000,
            fallback_allowed: false,
            discard_rate: 10_000,
        };
    });
    let coins = |duffs: i64| format!("{}.{:08}", duffs / 100_000_000, duffs % 100_000_000);
    for (rate, bound, limit) in [
        (relay - 1, "less than min relay tx fee", relay),
        (relay + 9, "less than wallet min fee", relay + 10),
        (10_000_001, "more than wallet max tx fee", 10_000_000),
    ] {
        rig.err(
            "settxfee",
            &format!("[{}]", coins(rate)),
            -8,
            &format!("txfee cannot be {bound} ({} DASH/kB)", coins(limit)),
        );
    }
    for rate in [relay + 10, 10_000_000, 0] {
        rig.ok("settxfee", &format!("[{}]", coins(rate)), "true");
        assert_eq!(wallet.edit(|data| data.pay_tx_fee), rate);
    }
}

/// Each option `fundrawtransaction` refuses, and what it answers.
// Core: wallet/rpc/spend.cpp:512-734, :835-859
#[test]
fn funding_reads_its_options_as_cores() {
    let (rig, wallet) = Rig::one(true);
    let script = Destination::PkHash([7; 20]).script();
    let template = payment(1, &script, &[300, 400]);
    let raw = hex(&template.raw().core_serialize());
    let fund = |options: &str| rig.call("fundrawtransaction", &format!(r#"["{raw}",{options}]"#));
    let prevout = template.raw().inputs()[0].prevout();
    let txid = "11".repeat(32);
    for (options, code, message) in [
        (r#"{"add":1}"#.to_owned(), -3, "Unexpected key add".to_owned()),
        (r#"{"changeAddress":"x"}"#.into(), -5, "Change address must be a valid Dash address".into()),
        (r#"{"changePosition":3}"#.into(), -8, "changePosition out of bounds".into()),
        (r#"{"change_position":-2}"#.into(), -8, "changePosition out of bounds".into()),
        (
            r#"{"feeRate":1,"fee_rate":1}"#.into(),
            -8,
            "Cannot specify both fee_rate (duff/B) and feeRate (DASH/kB)".into(),
        ),
        (
            r#"{"feeRate":1,"estimate_mode":"unset"}"#.into(),
            -8,
            "Cannot specify both estimate_mode and feeRate".into(),
        ),
        (
            r#"{"use_cj":true}"#.into(),
            -8,
            format!(
                "Input not available. UTXO ({}:{}) is not fully mixed.",
                prevout.txid(),
                prevout.index()
            ),
        ),
        (r#"{"minconf":-1}"#.into(), -8, "Negative minconf".into()),
        (
            r#"{"minconf":2,"maxconf":1}"#.into(),
            -8,
            "maxconf can't be lower than minconf: 1 < 2".into(),
        ),
        (r#"{"solving_data":{"scripts":["x"]}}"#.into(), -5, "'x' is not hex".into()),
        (
            r#"{"solving_data":{"descriptors":["x"]}}"#.into(),
            -8,
            "Unable to parse descriptor 'x': Missing checksum".into(),
        ),
        (
            r#"{"input_sizes":[1]}"#.into(),
            -3,
            "JSON value of type null is not of expected type string".into(),
        ),
        (
            format!(r#"{{"input_sizes":[{{"txid":"{txid}","vout":0}}]}}"#),
            -8,
            "Invalid parameter, missing size key".into(),
        ),
        (
            format!(r#"{{"input_sizes":[{{"txid":"{txid}","vout":0,"size":40}}]}}"#),
            -8,
            "Invalid parameter, size cannot be less than 41 bytes (size of outpoint + sequence + empty scriptSig)".into(),
        ),
        (
            r#"{"subtractFeeFromOutputs":[0,0]}"#.into(),
            -8,
            "Invalid parameter, duplicated position: 0".into(),
        ),
        (
            r#"{"subtractFeeFromOutputs":[-1]}"#.into(),
            -8,
            "Invalid parameter, negative position: -1".into(),
        ),
        (
            r#"{"subtractFeeFromOutputs":[2]}"#.into(),
            -8,
            "Invalid parameter, position too large: 2".into(),
        ),
    ] {
        assert_eq!(fund(&options), Err((code, message)), "{options}");
    }
    rig.err("fundrawtransaction", r#"["00"]"#, -22, "TX decode failed");
    let empty = hex(&payment(1, &script, &[]).raw().core_serialize());
    rig.err(
        "fundrawtransaction",
        &format!(r#"["{empty}"]"#),
        -8,
        "TX must have at least one output",
    );
    let funded = payment(2, &script, &[300, 400, 90]);
    let hexed = hex(&funded.raw().core_serialize());
    for options in ["null", "true", r#"{"changePosition":-1,"feeRate":0.00001}"#] {
        wallet.push_created(Ok(Created {
            tx: funded.clone(),
            fee: 10,
            change_pos: Some(2),
            fee_reason: FeeReason::Required,
        }));
        let reply = format!(r#"{{"hex":"{hexed}","fee":0.00000010,"changepos":2}}"#);
        assert_eq!(fund(options), Ok(reply), "{options}");
    }
}

/// A wallet signs the inputs it has keys for, found on the chain or given.
// Core: wallet/rpc/spend.cpp:915-950
#[test]
fn a_raw_transaction_is_signed_with_the_wallets_keys() {
    let (rig, wallet) = Rig::one(true);
    let key = WalletKey::new(Secure::from_slice(&[0x11; 32]), true).unwrap();
    let script = wallet.put_key(&key, None);
    let coin = payment(1, &script, &[1000]);
    rig.chain.mine(vec![coin.clone()]);
    // A spend of `txid`'s first output.
    let spend = |txid: &dash_consensus::primitives::TxHash| {
        let mut raw = [&2i32.to_le_bytes()[..], &[1], txid.as_ref(), &[0; 4], &[0]].concat();
        raw.extend([0xff; 4]);
        raw.push(1);
        raw.extend(900i64.to_le_bytes());
        raw.push(script.len() as u8);
        raw.extend(&script);
        raw.extend([0; 4]);
        hex(&raw)
    };
    let known = spend(&coin.txid());
    let sign = |params: &str| {
        let reply = rig.call("signrawtransactionwithwallet", params).unwrap();
        UniValue::read(reply.as_bytes()).unwrap()
    };
    // No descriptor, no key manager: nothing is tried.
    let untried = sign(&format!(r#"["{known}"]"#));
    assert_eq!(untried.write(), format!(r#"{{"hex":"{known}","complete":false}}"#));
    wallet.edit(|data| {
        data.descriptors = vec![DescriptorInfo {
            descriptor: "pkh(x)".into(),
            timestamp: 0,
            active: false,
            internal: None,
            range: None,
            next_index: None,
            coinjoin: false,
        }];
    });
    let signed = sign(&format!(r#"["{known}"]"#));
    assert_eq!(member(&signed, "complete").unwrap().write(), "true");
    assert!(member(&signed, "errors").is_none());
    assert_ne!(member(&signed, "hex").unwrap().get_str().unwrap(), known);

    let other = payment(9, &script, &[1000]).txid();
    let missing = sign(&format!(r#"["{}"]"#, spend(&other)));
    assert_eq!(member(&missing, "complete").unwrap().write(), "false");
    assert!(missing.write().contains(r#""error":"Input not found or already spent""#));
    let given = format!(
        r#"["{}",[{{"txid":"{other}","vout":0,"scriptPubKey":"{}","amount":0.00001}}]]"#,
        spend(&other),
        hex(&script)
    );
    assert_eq!(member(&sign(&given), "complete").unwrap().write(), "true");
    rig.err(
        "signrawtransactionwithwallet",
        r#"["00"]"#,
        -22,
        "TX decode failed. Make sure the tx has at least one input.",
    );
    rig.err(
        "signrawtransactionwithwallet",
        &format!(r#"["{known}",null,"X"]"#),
        -8,
        "X is not a valid sighash parameter.",
    );
}

// Core: wallet/rpc/wallet.cpp:889-957
#[test]
fn a_seed_is_set_only_in_a_wallet_that_can_have_one() {
    let (rig, wallet) = Rig::one(false);
    let refuse = |message: &str| rig.err("sethdseed", "[]", -4, message);
    rig.err("sethdseed", r#"[true,"x"]"#, -5, "Invalid private key");
    wallet.edit(|data| {
        data.hd = Some(HdInfo {
            chain_id: [0; 32],
            accounts: vec![],
        })
    });
    refuse("Cannot set a HD seed. The wallet already has a seed");
    wallet.edit(|data| data.version = 60_000);
    refuse(
        "Cannot set a HD seed on a non-HD wallet. Use the upgradewallet RPC in order to upgrade a non-HD wallet to HD",
    );
    wallet.edit(|data| data.flags |= flags::DISABLE_PRIVATE_KEYS);
    refuse("Cannot set a HD seed to a wallet with private keys disabled");
}

// Core: wallet/rpc/wallet.cpp:347-484
#[test]
fn a_wallet_is_upgraded_to_hd_and_encrypted() {
    let done = "\"Make sure that you have backup of your mnemonic.\"";
    let (rig, wallet) = Rig::one(false);
    let long = "p".repeat(249);
    rig.err(
        "upgradetohd",
        &format!(r#"["words","{long}"]"#),
        -8,
        "Mnemonic passphrase is too long, must be at most 248 bytes. Use -allow-deprecated-long-mnemonics only to recover an existing wallet.",
    );
    // A new passphrase encrypts the wallet, which is then locked.
    rig.ok("upgradetohd", r#"["words","more","pass"]"#, done);
    assert_eq!(wallet.edit(|data| data.mnemonic.clone()), Some(("words".into(), "more".into())));
    let state = || with_state(&*wallet);
    assert_eq!(state(), LockState::Locked);
    let again = "Cannot upgrade a wallet to HD if it is already upgraded to HD";
    rig.err("upgradetohd", r#"["","","pass"]"#, -4, again);

    wallet.edit(|data| data.hd = None);
    for (params, code, message) in [
        ("[]", -13, "Error: Wallet encrypted but passphrase not supplied to RPC."),
        (r#"["","",""]"#, -14, "Error: Wallet encrypted but supplied empty wallet passphrase"),
        (r#"["","","x"]"#, -14, "Error: The wallet passphrase entered was incorrect."),
    ] {
        rig.err("upgradetohd", params, code, message);
        assert_eq!(state(), LockState::Locked);
    }
    rig.ok("upgradetohd", r#"["","","pass"]"#, done);
    assert_eq!(wallet.edit(|data| data.mnemonic.clone()), Some(("random".into(), String::new())));
    assert_eq!(state(), LockState::Locked);
}

// Core: wallet/rpc/wallet.cpp:394-410
#[test]
fn an_encrypted_wallet_is_upgraded_to_hd_and_left_locked() {
    let (rig, wallet) = Rig::one(false);
    rig.call("upgradetohd", r#"["words","","pass"]"#).unwrap();
    let old = || {
        wallet.edit(|data| {
            data.hd = None;
            data.version = 60_000;
        })
    };
    let version = || wallet.edit(|data| data.version);
    let until = || dashd_wallet_api::with_ops(&*wallet, |ops| Ok(ops.unlocked_until())).unwrap();
    rig.call("walletpassphrase", r#"["pass",100]"#).unwrap();
    let relock = until();
    assert_ne!(relock, 0);

    // A passphrase that is refused comes after the new version.
    for params in [r#"["words","",""]"#, r#"["words","","x"]"#] {
        old();
        rig.call("upgradetohd", params).unwrap_err();
        assert_eq!(version(), 120_200);
    }
    assert_eq!(with_state(&*wallet), LockState::Locked);

    // A write that fails after the unlock.
    wallet.fail_next_write(WalletError::Database("full".into()));
    rig.call("upgradetohd", r#"["words","","pass",false]"#).unwrap_err();
    assert_eq!(with_state(&*wallet), LockState::Locked);

    // A scan that needs the passphrase ends first.
    let scan = wallet.reserve_rescan(true).unwrap();
    std::thread::scope(|threads| {
        let upgrade = threads.spawn(|| rig.call("upgradetohd", r#"["words","","pass",false]"#));
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!upgrade.is_finished() && wallet.edit(|data| data.hd.is_none()));
        drop(scan);
        upgrade.join().unwrap().unwrap();
    });
    old();

    // Only the scan after the upgrade finds that another one runs.
    let scan = wallet.reserve_rescan(false).unwrap();
    rig.err(
        "upgradetohd",
        r#"["words","","pass"]"#,
        -4,
        "Wallet is currently rescanning. Abort existing rescan or wait.",
    );
    drop(scan);
    assert!(wallet.edit(|data| data.hd.is_some()));
    assert_eq!((with_state(&*wallet), until()), (LockState::Locked, relock));
}

/// A wallet that was loaded while the chain had no tip.
#[test]
fn a_wallet_without_a_last_block_is_an_error() {
    let (rig, wallet) = Rig::one(true);
    wallet.forget_last_block();
    for command in ["getbalances", "getwalletinfo", "listsinceblock", "rescanblockchain"] {
        let (_, message) = rig.call(command, "[]").unwrap_err();
        assert_eq!(message, NO_LAST_BLOCK, "{command}");
    }
}

fn with_state(wallet: &dyn Wallet) -> LockState {
    dashd_wallet_api::with_ops(wallet, |ops| Ok(ops.lock_state())).unwrap()
}

/// What a chain of two transactions changes: the wallet's coin is spent, and its own output of
/// the first one is spent by the second.
// Core: wallet/rpc/wallet.cpp:1038-1115
#[test]
fn transactions_are_simulated() {
    let (rig, wallet) = Rig::one(true);
    let key = WalletKey::new(Secure::from_slice(&[0x11; 32]), true).unwrap();
    let mine = wallet.put_key(&key, None);
    let coin = payment(1, &mine, &[1000]);
    rig.chain.mine(vec![coin.clone()]);
    wallet.put_tx(received(&coin, TxState::InMempool, 0));
    let first = spending(&coin, &mine, &[700, 200]);
    let second = spending(&first, &[0x6a], &[5]);
    let simulate = |txs: &[&dash_consensus::TxRef]| {
        let raw: Vec<_> =
            txs.iter().map(|tx| format!("\"{}\"", hex(&tx.raw().core_serialize()))).collect();
        rig.call("simulaterawtransaction", &format!("[[{}]]", raw.join(",")))
    };
    assert_eq!(simulate(&[&first]), Ok(r#"{"balance_change":-0.00000100}"#.into()));
    assert_eq!(simulate(&[&first, &second]), Ok(r#"{"balance_change":-0.00000800}"#.into()));
    let twice = "Transaction(s) are spending the same output more than once";
    assert_eq!(simulate(&[&first, &first]), Err((-8, twice.into())));
    let missing = "One or more transaction inputs are missing or have been spent already";
    assert_eq!(simulate(&[&second]), Err((-8, missing.into())));
    rig.err(
        "simulaterawtransaction",
        r#"[["00"]]"#,
        -22,
        "Transaction hex string decoding failure.",
    );
    rig.err("simulaterawtransaction", r#"[[],{"x":1}]"#, -3, "Unexpected key x");
}

/// A spend of `prev`'s first output, with an output of each amount to `script`.
pub(super) fn spending(
    prev: &dash_consensus::TxRef,
    script: &[u8],
    amounts: &[i64],
) -> dash_consensus::TxRef {
    let mut raw = payment(0, script, amounts).raw().core_serialize();
    raw[5..37].copy_from_slice(prev.txid().as_ref());
    Arc::new(decode_tx(&mut raw.as_slice()).expect("a transaction").into_value())
}
