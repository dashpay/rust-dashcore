use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use dash_netaddr::NetAddr;
use dash_primitives::{AddrV2, NIEntry, NIPurpose, NetInfoV2, ServiceV2};
use dashd_wallet_api::fake::FakeWallet;
use dashd_wallet_api::{Balances, CreateOptions, WalletLoader as _};

use super::*;
use crate::coinjoin::{CoinJoinServerInfo, NodeCoinJoin, register_coinjoin_commands};
use crate::server::RpcServer;
use crate::testutil::FakeControl;
use crate::wallet::register_wallet_commands;
use crate::wallet::tests::{Rig, replies};

#[derive(Debug, Default)]
struct State {
    off: Option<MixingOff>,
    options: ClientOptions,
    /// The wallets that mix.
    running: BTreeSet<String>,
    statuses: Vec<String>,
    info: MixingInfo,
    queue_size: Option<usize>,
    resets: Vec<String>,
}

/// The clients of all wallets, with one set of sessions.
#[derive(Debug, Default)]
pub(crate) struct FakeMixing(Mutex<State>);

impl FakeMixing {
    fn edit<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.0.lock().unwrap())
    }
}

impl NodeMixing for FakeMixing {
    fn off(&self) -> Option<MixingOff> {
        self.edit(|state| state.off)
    }

    fn options(&self) -> ClientOptions {
        self.edit(|state| state.options)
    }

    fn set_rounds(&self, rounds: i32) {
        self.edit(|state| state.options.rounds = rounds);
    }

    fn set_amount(&self, amount: i32) {
        self.edit(|state| state.options.amount = amount);
    }

    fn is_mixing(&self, wallet: &str) -> bool {
        self.edit(|state| state.running.contains(wallet))
    }

    fn start(&self, wallet: &str) -> bool {
        self.edit(|state| state.running.insert(wallet.to_owned()))
    }

    fn stop(&self, wallet: &str) -> bool {
        self.edit(|state| state.running.remove(wallet))
    }

    fn reset(&self, wallet: &str) -> Result<(), RpcError> {
        self.edit(|state| state.resets.push(wallet.to_owned()));
        Ok(())
    }

    fn statuses(&self, wallet: &str) -> Result<Option<Vec<String>>, RpcError> {
        Ok(self.edit(|state| state.running.contains(wallet).then(|| state.statuses.clone())))
    }

    fn info(&self, wallet: &str) -> MixingInfo {
        self.edit(|state| MixingInfo {
            running: state.running.contains(wallet),
            ..state.info.clone()
        })
    }

    fn queue_size(&self) -> Option<usize> {
        self.edit(|state| state.queue_size)
    }
}

fn rig(descriptors: bool) -> (Rig, Arc<FakeWallet>, Arc<FakeMixing>) {
    let (mut rig, wallet) = Rig::one(descriptors);
    let mixing = Arc::new(FakeMixing::default());
    rig.ctx.mixing = Arc::clone(&mixing) as _;
    rig.ctx.random_hash = Box::new(|| [0xab; 32]);
    (rig, wallet, mixing)
}

/// A watch-only wallet, `w`.
fn watch_only() -> Rig {
    let rig = Rig::new();
    let options = CreateOptions {
        disable_private_keys: true,
        ..CreateOptions::default()
    };
    rig.loader.create("w", options).unwrap();
    rig
}

// Core: rpc/coinjoin.cpp:52-217
#[test]
fn mixing_starts_and_stops() {
    let (rig, _, mixing) = rig(true);
    mixing.edit(|state| state.statuses = vec!["w is idle.".into()]);
    rig.err("coinjoin", r#"["now"]"#, -8, "Must be a valid command");
    rig.err("coinjoin status", "[]", -32603, "No ongoing mix session");
    rig.err("coinjoin stop", "[]", -32603, "No mix session to stop");
    rig.ok("coinjoin start", "[]", r#""Mixing requested""#);
    rig.err("coinjoin start", "[]", -32603, "Mixing has been started already.");
    rig.ok("coinjoin status", "[]", r#"["w is idle."]"#);
    rig.ok("coinjoin stop", "[]", r#""Mixing was stopped""#);
    rig.err("coinjoin stop", "[]", -32603, "No mix session to stop");
    rig.ok("coinjoin reset", "[]", r#""Mixing was reset""#);
    assert_eq!(mixing.edit(|state| state.resets.clone()), ["w"]);
}

/// The refusals before anything reaches a client, in Core's order.
#[test]
fn mixing_is_refused() {
    let (rig, wallet, mixing) = rig(true);
    rig.call("encryptwallet", r#"["one"]"#).unwrap();
    for (off, message) in [
        (MixingOff::Masternode, "Client-side mixing is not supported on masternodes"),
        (
            MixingOff::Option,
            "Mixing is disabled via -enablecoinjoin=0 command line option, remove it to enable mixing again",
        ),
        (MixingOff::Internal, "Mixing is disabled due to an internal error"),
        (MixingOff::Light, "Mixing needs a full node, and this one runs with -spv"),
    ] {
        mixing.edit(|state| state.off = Some(off));
        for name in ["coinjoin reset", "coinjoin start", "coinjoin status", "coinjoin stop"] {
            rig.err(name, "[]", -32603, message);
        }
    }
    mixing.edit(|state| state.off = None);
    rig.err(
        "coinjoin start",
        "[]",
        -13,
        "Error: Please unlock wallet for mixing with walletpassphrase first.",
    );
    // Unlocked for mixing only is enough.
    rig.ok("walletpassphrase", r#"["one",60,true]"#, "null");
    rig.ok("coinjoin start", "[]", r#""Mixing requested""#);

    rig.loader.unload(wallet, None).unwrap();
    for name in ["coinjoin reset", "coinjoin start", "coinjoinsalt get", "setcoinjoinrounds"] {
        assert_eq!(rig.call(name, "[]").unwrap_err().0, -18, "{name}");
    }
}

// Core: rpc/coinjoin.cpp:244-411
#[test]
fn the_salt_is_made_read_and_set() {
    let (rig, wallet, mixing) = rig(true);
    let salt = |byte: &str| format!(r#""{}""#, byte.repeat(32));
    rig.err("coinjoinsalt", r#"["now"]"#, -8, "Must be a valid command");
    rig.err("coinjoinsalt get", "[]", -4, r#"Wallet "w" has no CoinJoin salt!"#);
    rig.ok("coinjoinsalt generate", "[]", "true");
    rig.ok("coinjoinsalt get", "[]", &salt("ab"));
    let exists = r#"Wallet "w" already has set CoinJoin salt!"#;
    rig.err("coinjoinsalt generate", "[]", -32600, exists);
    rig.err("coinjoinsalt generate", "[false]", -32600, exists);
    rig.ok("coinjoinsalt generate", "[true]", "true");

    // It prints as Core's `uint256`: the last byte first.
    let set = format!(r#""01{}""#, "00".repeat(31));
    rig.ok("coinjoinsalt set", &format!("[{set}]"), "true");
    rig.ok("coinjoinsalt get", "[]", &set);
    let mut stored = [0; 32];
    stored[31] = 1;
    assert_eq!(locked(&*wallet, |ops| Ok(ops.coinjoin_salt())).unwrap(), stored);

    let zero = format!("[{}]", salt("00"));
    rig.err("coinjoinsalt set", &zero, -8, "Invalid CoinJoin salt value");
    rig.err("coinjoinsalt set", r#"["ab"]"#, -8, "salt must be of length 64 (not 2, for 'ab')");
    let strict = "overwrite must be a JSON boolean. Pass -deprecatedrpc=permissive_bool to allow legacy boolean parsing.";
    rig.err("coinjoinsalt generate", "[1]", -8, strict);
    rig.err("coinjoinsalt set", &format!("[{set},1]"), -8, strict);

    // Mixed or denominated coins count on the salt.
    for balances in [
        Balances {
            coinjoin: 1,
            ..Balances::default()
        },
        Balances {
            denominated_trusted: 1,
            ..Balances::default()
        },
        Balances {
            denominated_untrusted_pending: 1,
            ..Balances::default()
        },
    ] {
        wallet.edit(|data| data.balances = balances);
        let has_balance = r#"Wallet "w" has CoinJoin balance, cannot continue!"#;
        rig.err("coinjoinsalt set", &format!("[{set}]"), -4, has_balance);
        rig.ok("coinjoinsalt set", &format!("[{set},true]"), "true");
    }

    // While it mixes, not even `overwrite` helps.
    mixing.start("w");
    let mixes = r#"Wallet "w" is currently mixing, cannot change salt!"#;
    rig.err("coinjoinsalt generate", "[true]", -4, mixes);
    rig.err("coinjoinsalt set", &format!("[{set},true]"), -4, mixes);
    mixing.stop("w");

    // Core's two commands give a refused write different codes.
    let refused = r#"Unable to set new CoinJoin salt for wallet "w"!"#;
    let fail = || wallet.fail_next_write(dashd_wallet_api::WalletError::Misc("full".into()));
    fail();
    rig.err("coinjoinsalt generate", "[true]", -32600, refused);
    fail();
    rig.err("coinjoinsalt set", &format!("[{set},true]"), -4, refused);
}

#[test]
fn a_watch_only_wallet_has_no_salt() {
    let rig = watch_only();
    let refused = r#"Wallet "w" has private keys disabled, cannot perform CoinJoin!"#;
    rig.err("coinjoinsalt generate", "[]", -32600, refused);
    rig.err("coinjoinsalt get", "[]", -32600, refused);
    rig.err("coinjoinsalt set", &format!(r#"["{}"]"#, "ab".repeat(32)), -32600, refused);
    // The salt itself is read first.
    rig.err("coinjoinsalt set", r#"["ab"]"#, -8, "salt must be of length 64 (not 2, for 'ab')");
}

// Core: wallet/rpc/wallet.cpp:60-125
#[test]
fn the_goal_has_limits() {
    let (rig, _, mixing) = rig(true);
    for value in ["2", "16"] {
        rig.ok("setcoinjoinrounds", &format!("[{value}]"), "null");
    }
    for value in ["1", "17", "-3"] {
        rig.err("setcoinjoinrounds", &format!("[{value}]"), -8, "Invalid number of rounds");
    }
    for value in ["2", "21000000"] {
        rig.ok("setcoinjoinamount", &format!("[{value}]"), "null");
    }
    for value in ["1", "21000001"] {
        let message = "Invalid amount of DASH as mixing goal amount";
        rig.err("setcoinjoinamount", &format!("[{value}]"), -8, message);
    }
    let options = mixing.edit(|state| state.options);
    assert_eq!((options.rounds, options.amount), (16, 21_000_000));
}

struct Node {
    server: Option<CoinJoinServerInfo>,
    wallet: Option<Arc<WalletRpc>>,
}

impl NodeCoinJoin for Node {
    fn server_info(&self) -> Option<CoinJoinServerInfo> {
        self.server
    }

    fn wallet(&self) -> Option<Arc<WalletRpc>> {
        self.wallet.clone()
    }
}

fn getcoinjoininfo(server: Option<CoinJoinServerInfo>, rig: Rig) -> Result<String, RpcError> {
    let table = RpcServer::new(Arc::new(FakeControl::default()));
    let node = Node {
        server,
        wallet: Some(Arc::new(rig.ctx)),
    };
    register_coinjoin_commands(&table, Arc::new(node));
    table.start();
    table.set_warmup_finished();
    let request = JsonRpcRequest {
        method: "getcoinjoininfo".into(),
        params: UniValue::Arr(Vec::new()),
        ..JsonRpcRequest::default()
    };
    table.execute(&request).map(|reply| reply.write())
}

const OPTIONS: &str = r#""enabled":true,"multisession":false,"max_sessions":4,"max_rounds":4,"max_amount":1000,"denoms_goal":50,"denoms_hardcap":300"#;

fn enable(mixing: &FakeMixing) {
    mixing.edit(|state| state.options.enabled = true);
}

// Core: rpc/coinjoin.cpp:473-510, coinjoin/client.cpp:2456-2491
#[test]
fn getcoinjoininfo_reports_the_wallets_client() {
    let (rig, _, mixing) = rig(true);
    enable(&mixing);
    let idle =
        format!(r#"{{{OPTIONS},"running":false,"pending_inputs":0,"sessions":[],"warnings":""}}"#);
    assert_eq!(getcoinjoininfo(None, rig).unwrap(), idle);
}

#[test]
fn getcoinjoininfo_lists_the_sessions() {
    for with_service in [false, true] {
        let (mut rig, _, mixing) = rig(true);
        rig.ctx.service = with_service;
        enable(&mixing);
        let entry = |last, port| ServiceV2::new(AddrV2::Ipv4([1, 2, 3, last]), port);
        let net_info = NetInfo::Extended(NetInfoV2::new(
            1,
            vec![
                (
                    NIPurpose::CoreP2p,
                    vec![NIEntry::Service(entry(4, 19999)), NIEntry::Service(entry(5, 19999))],
                ),
                (NIPurpose::PlatformP2p, vec![NIEntry::Service(entry(4, 26656))]),
            ],
        ));
        let mn = MixingMasternode {
            pro_tx_hash: TxHash::from([0x11; 32]),
            collateral: OutPoint::new(TxHash::from([0x22; 32]), 7),
            service: Service::new(NetAddr::from_addrv2(entry(4, 19999).addr()), 19999),
            net_info: Some(net_info),
        };
        let gone = MixingMasternode {
            net_info: None,
            ..mn.clone()
        };
        let session = |masternode, state, entries_count| MixingSession {
            masternode,
            denomination: 100_001,
            state,
            entries_count,
        };
        mixing.start("w");
        mixing.edit(|state| {
            state.queue_size = Some(3);
            state.info = MixingInfo {
                running: false,
                pending_inputs: 2,
                sessions: vec![
                    session(Some(mn), PoolState::Queue, 0),
                    session(Some(gone), PoolState::Signing, 1),
                    session(None, PoolState::Error, 0),
                ],
            };
        });
        let named = format!(
            r#""protxhash":"{}","outpoint":"{}-7",{}"addrs_core_p2p""#,
            "11".repeat(32),
            "22".repeat(32),
            if with_service {
                r#""service":"1.2.3.4:19999","#
            } else {
                ""
            },
        );
        let expected = format!(
            r#"{{{OPTIONS},"queue_size":3,"running":true,"pending_inputs":2,"sessions":[{{{named}:["1.2.3.4:19999","1.2.3.5:19999"],"denomination":0.00100001,"state":"QUEUE","entries_count":0}},{{{named}:["1.2.3.4:19999"],"denomination":0.00100001,"state":"SIGNING","entries_count":1}},{{"denomination":0.00100001,"state":"ERROR","entries_count":0}}],"warnings":""}}"#
        );
        assert_eq!(getcoinjoininfo(None, rig).unwrap(), expected);
    }
}

/// Only a legacy wallet runs out of backed up keys.
#[test]
fn getcoinjoininfo_warns_of_few_keys() {
    for (left, warning) in [(99, "WARNING: keypool is almost depleted!"), (100, "")] {
        let (rig, wallet, _) = rig(false);
        wallet.edit(|data| data.keys_left_since_backup = left);
        let reply = getcoinjoininfo(None, rig).unwrap();
        let end = format!(r#""sessions":[],"keys_left":{left},"warnings":"{warning}"}}"#);
        assert!(reply.ends_with(&end), "{reply}");
    }
}

/// A masternode answers for its server; a node with no wallet loaded refuses.
#[test]
fn getcoinjoininfo_without_a_client() {
    let server = CoinJoinServerInfo {
        queue_size: 1,
        denomination: 0,
        state: "IDLE",
        entries_count: 0,
    };
    let reply = getcoinjoininfo(Some(server), Rig::new()).unwrap();
    assert!(reply.starts_with(r#"{"queue_size":1,"#), "{reply}");
    assert_eq!(getcoinjoininfo(None, Rig::new()).unwrap_err().code(), -18);
}

/// The replies of contrib/node/wallet-rpc-replies/coinjoin_calls.py.
#[test]
fn replies_are_dashds() {
    let (mut rig, mixing) = (Rig::new(), FakeMixing::default());
    replies::wallets(&rig);
    let tip = rig.ctx.chain.tip().expect("it has its genesis block").hash.to_string();
    enable(&mixing);
    mixing.edit(|state| state.queue_size = Some(0));
    rig.ctx.mixing = Arc::new(mixing);
    let server = RpcServer::new(Arc::new(FakeControl::default()));
    let wallet = Arc::new(rig.ctx);
    register_wallet_commands(&server, Arc::clone(&wallet));
    register_coinjoin_commands(
        &server,
        Arc::new(Node {
            server: None,
            wallet: Some(wallet),
        }),
    );
    server.start();
    server.set_warmup_finished();
    assert_eq!(replies::compare("coinjoin-replies.jsonl.gz", &server, &tip), (246, 0));
}
