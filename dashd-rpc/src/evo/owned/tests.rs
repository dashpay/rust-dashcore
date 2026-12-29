use std::collections::BTreeMap;
use std::sync::Mutex;

use dash_consensus::{Tx, TxRef};
use dash_dml::{MnList, ProTxHash};
use dash_primitives::{
    AddrV2, BlockHash, CollateralShare, NIEntry, NIPurpose, NetInfo, NetInfoV2, PayoutShare,
    ServiceV2, Transaction, TxOut, TxType,
};
use dashd_wallet_api::fake::{FakeChain, FakeCoin, FakeLoader, FakeScript, FakeTx, FakeWallet};
use dashd_wallet_api::{Coin, CreateOptions, SecretBytes, TxState, WalletLoader, WalletTx};

use super::*;
use crate::core_write::dmn::tests::{evo_dmn, p2pkh, params};
use crate::evo::{
    BlockArg, EvoError, MnListDiffFacts, QuorumFacts, QuorumListFacts, SmlDiffFacts,
    register_evo_commands,
};
use crate::request::JsonRpcRequest;
use crate::server::RpcServer;
use crate::testutil::FakeControl;

const REGULAR: u8 = 1;
const EVO: u8 = 2;
/// Two payouts.
const MULTI: u8 = 3;
/// Two shares, the first rewarded at its refund script.
const SHARED: u8 = 4;
const TIP: i32 = 10;
/// The height [`EVO`] is registered at; the others are at 1.
const EVO_HEIGHT: i32 = 7;

/// Each masternode's own scripts are `p2pkh` of one of these plus its number.
const OWNER: u8 = 0x10;
const VOTING: u8 = 0x20;
const PAYOUT: u8 = 0x30;
const PAYOUT_2: u8 = 0x40;
const REFUND: u8 = 0x50;
const OPERATOR_PAYOUT: u8 = 0x60;
const COLLATERAL: u8 = 0x70;
const REWARD_2: u8 = 0x80;
const OWNER_2: u8 = 0x90;
const REFUND_2: u8 = 0xa0;

/// The transaction whose output `n` is masternode `n`'s collateral.
fn collateral_tx() -> TxRef {
    let outputs = (0..5).map(|n| TxOut::from_duffs(1, p2pkh(COLLATERAL + n).into())).collect();
    Arc::new(Tx::new(Transaction::new(2, TxType::Spend, Vec::new(), outputs, 0, Vec::new())))
}

fn masternode(n: u8) -> Arc<Dmn> {
    let mut dmn = evo_dmn(n, n);
    dmn.mn_type.0 = u16::from(n == EVO);
    dmn.collateral = OutPoint::new(collateral_tx().txid(), u32::from(n));
    let mut cold = (*dmn.cold).clone();
    cold.registered_height = if n == EVO {
        EVO_HEIGHT
    } else {
        1
    };
    cold.key_id_owner = [OWNER + n; 20].into();
    cold.key_id_voting = [VOTING + n; 20].into();
    cold.script_payout = p2pkh(PAYOUT + n);
    cold.script_operator_payout = p2pkh(OPERATOR_PAYOUT + n);
    if n == MULTI || n == SHARED {
        cold.version = 3;
        cold.script_payout = Vec::new();
        (cold.platform_p2p_port, cold.platform_http_port) = (0, 0);
        let service = NIEntry::Service(ServiceV2::new(AddrV2::Ipv4([1, 2, 3, n]), 19999));
        let entries = vec![(NIPurpose::CoreP2p, vec![service])];
        cold.net_info = Arc::new(NetInfo::Extended(NetInfoV2::new(1, entries)));
    }
    if n == MULTI {
        cold.payouts =
            [PAYOUT, PAYOUT_2].map(|s| PayoutShare::new(p2pkh(s + n).into(), 5_000)).into();
    }
    if n == SHARED {
        cold.key_id_owner = [0; 20].into();
        cold.shares = vec![
            CollateralShare::new(
                1,
                p2pkh(REFUND + n).into(),
                Vec::new().into(),
                [OWNER + n; 20].into(),
            ),
            CollateralShare::new(
                1,
                p2pkh(REFUND_2 + n).into(),
                p2pkh(REWARD_2 + n).into(),
                [OWNER_2 + n; 20].into(),
            ),
        ];
    }
    dmn.cold = Arc::new(cold);
    Arc::new(dmn)
}

/// A chain at [`TIP`] with the four masternodes. Every read panics under a wallet's lock.
struct Node {
    wallets: Arc<FakeLoader>,
    reads: Mutex<Vec<MnListRequest>>,
    /// The masternodes whose collateral is spent.
    spent: Vec<u8>,
}

impl Node {
    fn fill(&self, at: &mut MnListAt, dmns: &[Arc<Dmn>], info: bool) {
        for dmn in dmns {
            let n = dmn.collateral.index() as u8;
            let spent = self.spent.contains(&n);
            at.confirmations.insert(
                dmn.pro_tx_hash,
                if spent {
                    -1
                } else {
                    6
                },
            );
            if spent && info {
                at.collateral_mined.insert(dmn.pro_tx_hash, 5);
            }
            if !spent || info {
                at.collateral_scripts.insert(dmn.pro_tx_hash, p2pkh(COLLATERAL + n));
            }
        }
    }
}

impl NodeEvo for Node {
    fn permissive_bool(&self) -> bool {
        false
    }
    fn mn_list(&self, request: MnListRequest) -> Result<MnListAt, EvoError> {
        self.wallets.drain().unwrap();
        self.reads.lock().unwrap().push(request);
        let height = match request {
            MnListRequest::Height {
                height,
                ..
            } => height.unwrap_or(TIP),
            MnListRequest::Info {
                ..
            } => TIP,
        };
        if !(1..=TIP).contains(&height) {
            return Err(EvoError::InvalidHeight);
        }
        let block = BlockHash::from([height as u8; 32]);
        let mut list = MnList::new(block, height, 0);
        for dmn in [REGULAR, EVO, MULTI, SHARED].map(masternode) {
            if dmn.cold.registered_height <= height {
                list.try_add(dmn, true).unwrap();
            }
        }
        let mut at = MnListAt {
            height,
            block,
            list: Arc::new(list),
            tip_height: TIP,
            confirmations: BTreeMap::new(),
            collateral_mined: BTreeMap::new(),
            collateral_scripts: BTreeMap::new(),
            meta: BTreeMap::new(),
            now: 1_500,
        };
        let list = Arc::clone(&at.list);
        let detailed: Vec<_> = request.detailed_entries(&list).into_iter().cloned().collect();
        self.fill(&mut at, &detailed, matches!(request, MnListRequest::Info { .. }));
        Ok(at)
    }
    fn mn_list_diff(&self, _: BlockArg, _: BlockArg) -> Result<MnListDiffFacts, EvoError> {
        unreachable!()
    }
    fn sml_diff(
        &self,
        _: BlockArg,
        _: BlockArg,
        _: Result<bool, RpcError>,
    ) -> Result<SmlDiffFacts, EvoError> {
        unreachable!()
    }
    fn quorum_list(&self, _: Option<i32>) -> Result<Vec<QuorumListFacts<BlockHash>>, EvoError> {
        unreachable!()
    }
    fn quorum_list_extended(&self, _: Option<i32>) -> Result<Vec<QuorumListFacts>, EvoError> {
        unreachable!()
    }
    fn llmq_type_known(&self, _: u8) -> bool {
        unreachable!()
    }
    fn llmq_context(&self) -> Result<(), EvoError> {
        unreachable!()
    }
    fn quorum_info(&self, _: u8, _: BlockHash, _: bool) -> Result<QuorumFacts, EvoError> {
        unreachable!()
    }
}

struct Rig {
    wallets: Arc<FakeLoader>,
    node: Arc<Node>,
    server: RpcServer,
}

impl Rig {
    /// No wallet is loaded; with `enabled` false there is no loader either.
    fn new(enabled: bool, spent: &[u8]) -> Rig {
        let wallets = FakeLoader::new(FakeChain::new());
        let node = Arc::new(Node {
            wallets: Arc::clone(&wallets),
            reads: Mutex::default(),
            spent: spent.to_vec(),
        });
        let server = RpcServer::new(Arc::new(FakeControl::default()));
        let loader = enabled.then(|| Arc::clone(&wallets) as Arc<dyn WalletLoader>);
        register_evo_commands(&server, Arc::clone(&node) as _, params(false), None, loader);
        server.start();
        server.set_warmup_finished();
        Rig {
            wallets,
            node,
            server,
        }
    }

    fn add(&self, name: &str) -> Arc<FakeWallet> {
        self.wallets.create(name, CreateOptions::default()).unwrap();
        self.wallets.fake(name).unwrap()
    }

    /// A rig with the one wallet `w`.
    fn one(spent: &[u8]) -> (Rig, Arc<FakeWallet>) {
        let rig = Rig::new(true, spent);
        let wallet = rig.add("w");
        (rig, wallet)
    }

    fn at(&self, uri: &str, method: &str, params: &str) -> Result<UniValue, RpcError> {
        self.server.execute(&JsonRpcRequest {
            uri: uri.into(),
            method: method.into(),
            params: UniValue::read(params.as_bytes()).unwrap(),
            ..Default::default()
        })
    }

    #[track_caller]
    fn list(&self, params: &str) -> Vec<UniValue> {
        array(self.at("/", "protx list", params).unwrap())
    }

    #[track_caller]
    fn info(&self, n: u8) -> UniValue {
        self.at("/", "protx info", &format!(r#"["{}"]"#, hash(n))).unwrap()
    }

    #[track_caller]
    fn err(&self, uri: &str, params: &str, code: i32, text: &str) {
        let error = self.at(uri, "protx list", params).unwrap_err();
        let message = get(&error.to_object(), "message");
        assert_eq!((error.code(), message.get_str().unwrap()), (code, text), "{uri} {params}");
    }

    fn reads(&self) -> Vec<MnListRequest> {
        std::mem::take(&mut *self.node.reads.lock().unwrap())
    }
}

fn array(value: UniValue) -> Vec<UniValue> {
    match value {
        UniValue::Arr(values) => values,
        other => panic!("{}", other.write()),
    }
}

fn get(value: &UniValue, key: &str) -> UniValue {
    let UniValue::Obj(fields) = value else {
        panic!("{}", value.write())
    };
    let found = fields.iter().find(|(k, _)| k == key);
    found.unwrap_or_else(|| panic!("no {key} in {}", value.write())).1.clone()
}

fn hash(n: u8) -> ProTxHash {
    masternode(n).pro_tx_hash
}

fn hashes(ns: &[u8]) -> Vec<UniValue> {
    ns.iter().map(|n| hash(*n).to_string().into()).collect()
}

/// `params` of `protx list wallet`, detailed.
const DETAILED: &str = r#"["wallet",true]"#;

fn own_as(wallet: &FakeWallet, script: Vec<u8>, mine: IsMine) {
    let known = FakeScript {
        mine,
        solving: None,
        parent_descriptor: None,
        timestamp: None,
    };
    wallet.edit(|data| data.scripts.insert(script, known));
}

fn own(wallet: &FakeWallet, script: Vec<u8>) {
    own_as(wallet, script, IsMine::SPENDABLE);
}

/// Puts masternode `n`'s collateral coin in the wallet, without its script.
fn hold_collateral(wallet: &FakeWallet, n: u8, spent: bool) {
    let tx = collateral_tx();
    let outpoint = OutPoint::new(tx.txid(), u32::from(n));
    wallet.put_tx(FakeTx::from(WalletTx {
        tx,
        state: TxState::InMempool,
        order_pos: 0,
        time_received: 0,
        time_smart: 0,
        from_me: false,
        values: BTreeMap::new(),
        order_form: Vec::new(),
    }));
    let coin = Coin {
        outpoint,
        value: 1,
        script: p2pkh(COLLATERAL + n),
        depth: 1,
        spendable: true,
        solvable: true,
        safe: true,
        from_me: false,
        coinbase: false,
        time: 0,
        reused: false,
        coinjoin_rounds: 0,
        input_bytes: None,
    };
    wallet.edit(|data| {
        data.coins.push(FakeCoin {
            coin,
            spent,
            types: Vec::new(),
        })
    });
}

/// The `wallet` object with these of `hasOwnerKey`, `hasVotingKey`, `ownsCollateral`,
/// `ownsPayeeScript` and `ownsOperatorRewardScript`.
fn object([owner, voting, collateral, payee, operator_reward]: [bool; 5]) -> String {
    format!(
        r#"{{"hasOwnerKey":{owner},"hasOperatorKey":false,"hasVotingKey":{voting},"ownsCollateral":{collateral},"ownsPayeeScript":{payee},"ownsOperatorRewardScript":{operator_reward}}}"#
    )
}

const NONE: [bool; 5] = [false; 5];

/// [`NONE`] but for `member`.
fn only(member: usize) -> [bool; 5] {
    let mut members = NONE;
    members[member] = true;
    members
}

/// Every script that is a reason to be listed, with the members of the `wallet` object it sets.
fn reasons() -> Vec<(u8, u8, [bool; 5])> {
    let (owner, voting, payee, operator_reward) = (only(0), only(1), only(3), only(4));
    let mut reasons = vec![
        (REGULAR, OWNER, owner),
        (REGULAR, PAYOUT, payee),
        (EVO, OWNER, owner),
        (EVO, PAYOUT, payee),
        (MULTI, OWNER, owner),
        (MULTI, PAYOUT, payee),
        (MULTI, PAYOUT_2, payee),
        (SHARED, OWNER, owner),
        (SHARED, OWNER_2, owner),
        (SHARED, REFUND, payee),
        (SHARED, REFUND_2, NONE),
        (SHARED, REWARD_2, payee),
    ];
    for n in [REGULAR, EVO, MULTI, SHARED] {
        reasons.extend([(n, VOTING, voting), (n, OPERATOR_PAYOUT, operator_reward)]);
    }
    reasons
}

#[test]
fn each_script_of_a_masternode_lists_it_alone() {
    for (n, script, members) in reasons() {
        let (rig, wallet) = Rig::one(&[]);
        assert!(rig.list(r#"["wallet"]"#).is_empty());
        own(&wallet, p2pkh(script + n));
        assert_eq!(rig.list(r#"["wallet"]"#), hashes(&[n]), "{n} {script:x}");
        let detailed = rig.list(DETAILED);
        assert_eq!(detailed.len(), 1, "{n} {script:x}");
        assert_eq!(get(&detailed[0], "proTxHash"), hash(n).to_string().into());
        assert_eq!(get(&detailed[0], "wallet").write(), object(members), "{n} {script:x}");
        assert_eq!(get(&rig.info(n), "wallet").write(), object(members), "{n} {script:x}");
    }
}

#[test]
fn a_watched_script_is_not_owned() {
    for (n, script, _) in reasons() {
        let (rig, wallet) = Rig::one(&[]);
        for mine in [IsMine::WATCH_ONLY, IsMine::empty()] {
            own_as(&wallet, p2pkh(script + n), mine);
            assert!(rig.list(DETAILED).is_empty(), "{n} {script:x}");
            assert_eq!(get(&rig.info(n), "wallet").write(), object(NONE), "{n} {script:x}");
        }
    }
}

/// The coin lists its masternode, whoever owns its script; the script without the coin does not.
#[test]
fn the_collateral_coin_lists_its_masternode() {
    for n in [REGULAR, EVO, MULTI, SHARED] {
        let (rig, wallet) = Rig::one(&[]);
        hold_collateral(&wallet, n, false);
        assert_eq!(rig.list(r#"["wallet"]"#), hashes(&[n]));
        assert_eq!(get(&rig.list(DETAILED)[0], "wallet").write(), object(NONE));
        own_as(&wallet, p2pkh(COLLATERAL + n), IsMine::WATCH_ONLY);
        assert_eq!(get(&rig.list(DETAILED)[0], "wallet").write(), object(NONE));
        own(&wallet, p2pkh(COLLATERAL + n));
        assert_eq!(get(&rig.list(DETAILED)[0], "wallet").write(), object(only(2)));

        let (rig, wallet) = Rig::one(&[]);
        own(&wallet, p2pkh(COLLATERAL + n));
        assert!(rig.list(DETAILED).is_empty());
        assert_eq!(get(&rig.info(n), "wallet").write(), object(only(2)));
        hold_collateral(&wallet, n, true);
        assert!(rig.list(DETAILED).is_empty());
    }
}

/// A list has no script for a spent collateral; `protx info` has its transaction's.
#[test]
fn a_spent_collateral_is_owned_in_info_alone() {
    let (rig, wallet) = Rig::one(&[REGULAR]);
    own(&wallet, p2pkh(COLLATERAL + REGULAR));
    own(&wallet, p2pkh(VOTING + REGULAR));
    for params in [DETAILED, r#"["registered",true]"#] {
        let entries = rig.list(params);
        let entry = entries.iter().find(|e| get(e, "proTxHash") == hashes(&[REGULAR])[0]).unwrap();
        assert_eq!(get(entry, "confirmations").write(), "-1");
        assert_eq!(get(entry, "wallet").write(), object(only(1)), "{params}");
    }
    let info = rig.info(REGULAR);
    assert_eq!(get(&info, "confirmations").write(), "6");
    assert_eq!(get(&info, "wallet").write(), object([false, true, true, false, false]));
}

/// Every detailed entry has the object, between `confirmations` and `metaInfo`.
#[test]
fn every_detailed_entry_has_the_wallet_object() {
    let (rig, wallet) = Rig::one(&[]);
    for script in [OWNER, VOTING, PAYOUT, OPERATOR_PAYOUT, COLLATERAL] {
        own(&wallet, p2pkh(script + EVO));
    }
    let keys = |entry: &UniValue| match entry {
        UniValue::Obj(fields) => fields.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(),
        other => panic!("{}", other.write()),
    };
    let last = ["state", "confirmations", "wallet", "metaInfo"];
    for (kind, len) in [("registered", 4), ("valid", 4), ("evo", 1)] {
        let entries = rig.list(&format!(r#"["{kind}",true]"#));
        assert_eq!(entries.len(), len);
        for entry in &entries {
            let members = [get(entry, "proTxHash") == hashes(&[EVO])[0]; 5];
            assert_eq!(get(entry, "wallet").write(), object(members), "{kind}");
            assert!(keys(entry).ends_with(&last.map(String::from)), "{kind}");
        }
    }
    assert!(keys(&rig.info(EVO)).ends_with(&last.map(String::from)));
    assert_eq!(get(&rig.info(EVO), "wallet").write(), object([true; 5]));
    assert_eq!(get(&rig.info(REGULAR), "wallet").write(), object(NONE));
}

/// The list is Core's order of the whole list, and one read of the node.
#[test]
fn a_wallet_list_is_one_read_of_the_node() {
    let (rig, wallet) = Rig::one(&[]);
    for n in [SHARED, REGULAR, MULTI] {
        own(&wallet, p2pkh(VOTING + n));
    }
    let mut want = rig.list("[]");
    want.retain(|h| *h != hashes(&[EVO])[0]);
    assert_eq!(want.len(), 3);
    rig.reads();
    for (detailed, height) in [(false, None), (false, Some(7)), (true, None), (true, Some(7))] {
        let params = match height {
            None => format!(r#"["wallet",{detailed}]"#),
            Some(height) => format!(r#"["wallet",{detailed},{height}]"#),
        };
        let mut got = rig.list(&params);
        if detailed {
            got = got.iter().map(|entry| get(entry, "proTxHash")).collect();
        }
        assert_eq!(got, want, "{params}");
        let mn_type = MnListType::Registered;
        let request = MnListRequest::Height {
            height,
            mn_type,
            detailed,
        };
        assert_eq!(rig.reads(), [request], "{params}");
    }
}

#[test]
fn a_wallet_list_is_at_the_height_asked_for() {
    let (rig, wallet) = Rig::one(&[]);
    own(&wallet, p2pkh(VOTING + EVO));
    own(&wallet, p2pkh(VOTING + REGULAR));
    assert_eq!(rig.list(r#"["wallet"]"#).len(), 2);
    assert_eq!(rig.list(r#"["wallet",false,7]"#).len(), 2);
    assert_eq!(rig.list(r#"["wallet",false,6]"#), hashes(&[REGULAR]));
    let detailed = rig.list(r#"["wallet",true,6]"#);
    assert_eq!(detailed.len(), 1);
    assert_eq!(get(&detailed[0], "confirmations").write(), "6");
}

const NO_WALLET: &str = "\"protx list wallet\" not supported when wallet is disabled";

/// Core answers in the order: the number of arguments, the wallet, `detailed`, the height.
// Core: rpc/evo.cpp:1703-1719
#[test]
fn errors_come_in_cores_order() {
    let help = dash_rpc_spec::command("protx list").unwrap().help;
    let too_many = r#"["wallet","x",0,1]"#;
    let bad_bool = "detailed must be a JSON boolean. Pass -deprecatedrpc=permissive_bool to allow legacy boolean parsing.";
    for enabled in [false, true] {
        let rig = Rig::new(enabled, &[]);
        rig.err("/", too_many, -1, help);
        rig.err("/", r#"["wallet","x",0]"#, -1, NO_WALLET);
        rig.err("/", r#"["registered","x",0]"#, -8, bad_bool);
        assert!(rig.reads().is_empty());
    }
    let (rig, _) = Rig::one(&[]);
    rig.err("/", too_many, -1, help);
    rig.err("/", r#"["wallet","x",0]"#, -8, bad_bool);
    assert!(rig.reads().is_empty());
    for height in [-1, 0, 11] {
        for detailed in [false, true] {
            let params = format!(r#"["wallet",{detailed},{height}]"#);
            rig.err("/", &params, -8, "invalid height specified");
        }
    }
    rig.err("/", r#"["wallets"]"#, -8, "invalid type specified");
}

/// A request that picks no wallet is answered as by a node without one.
#[test]
fn the_request_picks_the_wallet() {
    let calls = |rig: &Rig, uri: &str| {
        let info = format!(r#"["{}"]"#, hash(REGULAR));
        [("protx list", r#"["registered",true]"#), ("protx info", info.as_str())]
            .map(|(method, params)| rig.at(uri, method, params).unwrap().write())
    };
    let without = calls(&Rig::new(false, &[]), "/");
    assert!(without.iter().all(|reply| !reply.contains("\"wallet\"")));

    let rig = Rig::new(true, &[]);
    assert_eq!(calls(&rig, "/"), without);
    let (a, _) = (rig.add("a"), rig.add("b"));
    own(&a, p2pkh(OWNER + REGULAR));
    assert_eq!(calls(&rig, "/"), without);
    assert_eq!(calls(&rig, "/wallet/c"), without);
    for uri in ["/", "/wallet/c"] {
        rig.err(uri, r#"["wallet"]"#, -1, NO_WALLET);
    }
    for (uri, listed) in [("/wallet/a", hashes(&[REGULAR])), ("/wallet/b", Vec::new())] {
        let got = rig.at(uri, "protx list", r#"["wallet"]"#).unwrap();
        assert_eq!(array(got), listed, "{uri}");
    }
    let [_, info] = calls(&rig, "/wallet/a");
    assert!(info.contains(&object(only(0))), "{info}");
    let [_, info] = calls(&rig, "/wallet/b");
    assert!(info.contains(&object(NONE)), "{info}");
}

#[test]
fn a_locked_wallet_answers_the_same() {
    let (rig, wallet) = Rig::one(&[]);
    own(&wallet, p2pkh(OWNER + MULTI));
    hold_collateral(&wallet, SHARED, false);
    let replies = || [rig.list(r#"["wallet"]"#), rig.list(DETAILED), vec![rig.info(MULTI)]];
    let open = replies();
    assert_eq!(open[0].len(), 2);
    wallet.encrypt(&SecretBytes::new(b"test".to_vec())).unwrap();
    assert_eq!(replies(), open);
}
