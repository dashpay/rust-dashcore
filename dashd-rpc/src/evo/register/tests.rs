// SPDX-License-Identifier: MIT
use std::convert::Infallible;
use std::sync::Mutex;
use std::sync::mpsc;
use std::time::Duration;

use dash_consensus::coins::{CoinRef, CoinsView};
use dash_consensus::ctx::{CheckpointView, Deployment, DeploymentView};
use dash_consensus::{BlockId, BlsCtx, ConsensusCtx};
use dash_dml::MnList;
use dash_dml::netinfo::primary;
use dash_dml::specialtx::sig::SerialVerifier;
use dash_dml::specialtx::{SpecialTxCtx, SpecialTxRules, check_special_tx_inner};
use dash_dml::testkit::replay::{CORE_NET_INFO, mainnet};
use dash_dml::testkit::{MemChain, legacy_operator_key, operator_key};
use dash_evo::ctx::EvoCtx;
use dash_params::{BuriedDeployment, ChainParamsBuilder, DeploymentPos, Network, Release};
use dash_pkc::bls::BlsSchemeKind;
use dash_primitives::{BlockHash, ProRegTx};
use dashd_lockedpool::Secure;
use dashd_wallet_api::fake::{FakeChain, FakeCoin, FakeLoader, FakeWallet};
use dashd_wallet_api::{
    CreateOptions, Created, DescriptorInfo, FeeReason, WalletKey, WalletLoader as _,
};

use super::*;
use crate::message::{MessageVerification, encode_base64, message_verify};
use crate::testutil::{FakeControl, regtest};
use crate::wallet::tests::context_of;

mod shared;
mod update;

const DASH: i64 = 100_000_000;
const NOT_ACTIVE: &str = "DIP0003 is not active yet; ProTx transactions are valid starting at \
                          block height 432 (current chain height 430, next block height 431). Mine \
                          1 more block or restart this regtest/devnet chain with DIP3 activation \
                          parameters that are already active.";
const PREFIXED: &str = "Error: Please enter the wallet passphrase with walletpassphrase first.";
const UNPREFIXED: &str = "Please enter the wallet passphrase with walletpassphrase first.";
/// The node's tip.
const TIP: u32 = 999;
const MEDIAN_TIME_PAST: i64 = 1_700_000_000;
const NODE_ID: &str = "00112233445566778899aabbccddeeff01020304";

/// The keys of the tests, by the byte their secret repeats. The wallet has the first two.
const FEE: u8 = 1;
const COLLATERAL: u8 = 2;
const OWNER: u8 = 3;
const VOTING: u8 = 4;
const PAYOUT: u8 = 5;
const STRANGER: u8 = 9;

fn key(n: u8) -> WalletKey {
    WalletKey::new(Secure::from_slice(&[n; 32]), true).unwrap()
}

fn dest(n: u8) -> Destination {
    Destination::PkHash(key(n).key_id())
}

fn address(n: u8) -> String {
    encode_destination(&dest(n), &regtest())
}

fn output(value: i64, script: Vec<u8>) -> TxOut {
    TxOut::from_duffs(value, script.into())
}

/// The outputs of the one mined transaction.
const SMALL: u32 = 0;
const REGULAR: u32 = 1;
const EVO: u32 = 2;
const SCRIPT_HASH: u32 = 3;
const LARGE: u32 = 4;
const NOT_OURS: u32 = 5;

fn mined() -> TxRef {
    let outputs = vec![
        output(10 * DASH, dest(FEE).script()),
        output(1_000 * DASH, dest(COLLATERAL).script()),
        output(4_000 * DASH, dest(COLLATERAL).script()),
        output(1_000 * DASH, Destination::ScriptHash([7; 20]).script()),
        output(9_000 * DASH, dest(FEE).script()),
        output(10 * DASH, dest(STRANGER).script()),
    ];
    Arc::new(Tx::new(Transaction::new(2, TxType::Spend, Vec::new(), outputs, 0, Vec::new())))
}

fn coin(index: u32) -> OutPoint {
    OutPoint::new(mined().txid(), index)
}

fn input(index: u32) -> TxIn {
    TxIn::new(coin(index), Vec::new().into(), u32::MAX)
}

/// The node: our own check of the special transaction, over the mined coins and [`TIP`], which is
/// past the enforcement of DIP3.
struct FakeNode {
    params: Arc<ChainSetup>,
    wallet: Arc<FakeWallet>,
    v24: bool,
    state: Mutex<NodeState>,
}

#[derive(Default)]
struct NodeState {
    /// Each call, and whether the collateral's coin was locked at it.
    calls: Vec<(&'static str, bool)>,
    /// Locks the wallet at the call with this index.
    lock_at: Option<usize>,
    v24_ends_after_first_read: bool,
    before_v19: bool,
    shared_evo: bool,
    collateral_script: Option<Vec<u8>>,
    /// The one masternode of the list at the tip.
    masternode: Option<Arc<Dmn>>,
    /// Every transaction [`RegistrationNode::check_special_tx`] was given.
    checked: Vec<TxRef>,
    refusal: Option<SpecialTxRefusal>,
    broadcast_error: Option<RpcError>,
    broadcast: Vec<TxRef>,
}

impl FakeNode {
    /// Notes a call, which must come from outside `locked`.
    fn called(&self, name: &'static str) -> std::sync::MutexGuard<'_, NodeState> {
        let (sender, locked) = mpsc::channel();
        let wallet = Arc::clone(&self.wallet);
        std::thread::spawn(move || {
            let locked = with_ops(&*wallet, |ops| Ok(!ops.locked_coins().is_empty()));
            let _ = sender.send(locked.unwrap());
        });
        let locked =
            locked.recv_timeout(Duration::from_secs(60)).expect("the call is outside `locked`");
        let mut state = self.state.lock().unwrap();
        if state.lock_at == Some(state.calls.len()) {
            self.wallet.lock().unwrap();
        }
        state.calls.push((name, locked));
        state
    }
}

struct Coins(TxRef);

impl CoinsView for Coins {
    type Error = Infallible;

    fn coin(&self, op: &OutPoint) -> Result<Option<CoinRef<'_>>, Infallible> {
        let ours = op.txid() == self.0.txid();
        let out = self.0.outputs().get(op.index() as usize).filter(|_| ours);
        Ok(out.map(|out| CoinRef::from_output(out, 1, false)))
    }

    fn best_block(&self) -> Option<BlockHash> {
        None
    }
}

/// V19 and V24 by the flags. Every other buried deployment is active.
struct Active {
    v19: bool,
    v24: bool,
}

impl DeploymentView for Active {
    fn active_after(&self, _: Option<BlockId>, deployment: Deployment) -> bool {
        match deployment {
            Deployment::Buried(deployment) => self.v19 || deployment != BuriedDeployment::V19,
            Deployment::Versionbits(pos) => self.v24 && pos == DeploymentPos::V24,
        }
    }

    fn active_at(&self, _: BlockId, deployment: Deployment) -> bool {
        self.active_after(None, deployment)
    }
}

impl CheckpointView for Active {
    fn highest_checkpoint_in_index(&self) -> Option<u32> {
        None
    }
}

impl RegistrationNode for FakeNode {
    fn snapshot(
        &self,
        pro_tx: Option<ProTxHash>,
        collateral: Option<OutPoint>,
    ) -> Result<RegistrationSnapshot, RpcError> {
        let state = self.called("snapshot");
        let first = state.calls.len() == 1;
        let known = |out: OutPoint| {
            let coins = Coins(mined());
            let coin = coins.coin(&out).unwrap()?;
            Some(coin.to_coin().script_pubkey().as_slice().to_vec())
        };
        let asked_for = |dmn: &Arc<Dmn>| Some(dmn.pro_tx_hash) == pro_tx;
        Ok(RegistrationSnapshot {
            v19: !state.before_v19,
            masternode: state.masternode.clone().filter(asked_for),
            v24: self.v24 && (first || !state.v24_ends_after_first_read),
            shared_evo: state.shared_evo,
            height: TIP,
            median_time_past: MEDIAN_TIME_PAST,
            collateral_script: collateral
                .and_then(|out| state.collateral_script.clone().or_else(|| known(out))),
        })
    }

    fn ipv4_optional(&self) -> Result<bool, RpcError> {
        drop(self.called("ipv4"));
        Ok(false)
    }

    fn check_special_tx(&self, tx: &TxRef) -> Result<(), SpecialTxRefusal> {
        let mut state = self.called("check");
        state.checked.push(Arc::clone(tx));
        if let Some(refusal) = state.refusal.clone() {
            return Err(refusal);
        }
        let chain = MemChain::new();
        let active = Active {
            v19: !state.before_v19,
            v24: self.v24,
        };
        let cons = ConsensusCtx {
            params: &self.params,
            height: TIP + 1,
            prev: Some(chain.genesis()),
            chain: &chain,
            deployments: &active,
            checkpoints: &active,
            bls: BlsCtx::BASIC,
            median_time_past: 0,
            header_check_time: 0,
        };
        let mut list = MnList::default_pre_dip3();
        if let Some(dmn) = &state.masternode {
            list.insert_for_tests(Arc::clone(dmn));
        }
        let mut cx = SpecialTxCtx {
            evo: EvoCtx {
                cons: &cons,
                check_sigs: true,
            },
            rules: SpecialTxRules {
                v24: self.v24,
                evo_shares: state.shared_evo,
                ..SpecialTxRules::default()
            },
            list: &list,
            coins: &Coins(mined()),
            net_info: net_info_rules(&self.params),
            verifier: &SerialVerifier,
            quorum: None,
            unlock_indexes: None,
        };
        check_special_tx_inner(tx, tx.payload(), &mut cx)
            .expect("the check reads no quorum")
            .map_err(SpecialTxRefusal::Rejected)
    }

    fn broadcast(&self, tx: &TxRef) -> Result<(), RpcError> {
        let mut state = self.called("broadcast");
        if let Some(e) = state.broadcast_error.clone() {
            return Err(e);
        }
        state.broadcast.push(Arc::clone(tx));
        Ok(())
    }
}

fn net_info_rules(params: &ChainSetup) -> NetInfoRules {
    NetInfoRules::new(params, mainnet(), CORE_NET_INFO)
}

struct Rig {
    server: RpcServer,
    ctx: Arc<RegisterRpc>,
    node: Arc<FakeNode>,
    loader: Arc<FakeLoader>,
    wallet: Arc<FakeWallet>,
}

/// The commands over a node with or without V24 and one wallet, which holds [`FEE`]'s and
/// [`COLLATERAL`]'s keys.
struct Setup {
    v24: bool,
    descriptors: bool,
    legacy_mn: bool,
}

impl Setup {
    fn rig(self) -> Rig {
        self.build(true)
    }

    /// Unless `loaded`, the commands find no wallet.
    fn build(self, loaded: bool) -> Rig {
        let params =
            Arc::new(ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build().unwrap());
        let chain = FakeChain::new();
        chain.mine(vec![mined()]);
        let loader = FakeLoader::new(Arc::clone(&chain));
        let options = CreateOptions {
            descriptors: self.descriptors,
            ..CreateOptions::default()
        };
        loader.create("w", options).unwrap();
        let wallet = loader.fake("w").unwrap();
        for n in [FEE, COLLATERAL] {
            wallet.put_key(&key(n), None);
        }
        wallet.edit(|data| {
            data.coins = [SMALL, LARGE, NOT_OURS].map(wallet_coin).to_vec();
        });
        let node = Arc::new(FakeNode {
            params: Arc::clone(&params),
            wallet: Arc::clone(&wallet),
            v24: self.v24,
            state: Mutex::default(),
        });
        let served = match loaded {
            true => Arc::clone(&loader),
            false => FakeLoader::new(Arc::clone(&chain)),
        };
        let ctx = RegisterRpc {
            wallet: Arc::new(context_of(served, chain)),
            node: Arc::clone(&node) as _,
            net_info: net_info_rules(&params),
            params,
            legacy_mn: self.legacy_mn,
            permissive_bool: false,
        };
        let server = RpcServer::new(Arc::new(FakeControl::default()));
        let ctx = Arc::new(ctx);
        register_protx_wallet_commands(&server, Arc::clone(&ctx));
        server.start();
        server.set_warmup_finished();
        Rig {
            server,
            ctx,
            node,
            loader,
            wallet,
        }
    }
}

fn wallet_coin(index: u32) -> FakeCoin {
    let tx = mined();
    let out = &tx.outputs()[index as usize];
    FakeCoin {
        coin: Coin {
            outpoint: coin(index),
            value: out.value(),
            script: out.script_pubkey().as_bytes().to_vec(),
            depth: 1,
            spendable: index != NOT_OURS,
            solvable: true,
            safe: true,
            from_me: false,
            coinbase: false,
            time: 0,
            reused: false,
            coinjoin_rounds: -2,
            input_bytes: None,
        },
        spent: false,
        types: Vec::new(),
    }
}

impl Rig {
    /// A legacy wallet and a node past V24, with `-deprecatedrpc=legacy_mn`.
    fn new() -> Rig {
        Rig::at(true)
    }

    fn at(v24: bool) -> Rig {
        let setup = Setup {
            v24,
            descriptors: false,
            legacy_mn: true,
        };
        setup.rig()
    }

    /// `node.protx(command, *args)` as the test framework sends it.
    fn call(&self, command: &str, args: &str) -> Result<UniValue, (i32, String)> {
        self.call_at("", command, args)
    }

    /// [`call`](Self::call) at the endpoint `uri`.
    fn call_at(&self, uri: &str, command: &str, args: &str) -> Result<UniValue, (i32, String)> {
        let request = JsonRpcRequest {
            uri: uri.into(),
            method: "protx".into(),
            params: UniValue::read(format!(r#"["{command}",{args}]"#).as_bytes()).unwrap(),
            ..JsonRpcRequest::default()
        };
        self.server.execute(&request).map_err(|e| (e.code(), text(&e)))
    }

    #[track_caller]
    fn ok(&self, command: &str, args: &str) -> String {
        self.call(command, args).unwrap().get_str().unwrap().to_owned()
    }

    #[track_caller]
    fn err(&self, command: &str, args: &str, code: i32, message: &str) {
        let error = self.call(command, args).map(|v| v.write()).unwrap_err();
        assert_eq!(error, (code, message.to_owned()), "{command} {args}");
    }

    /// What the next funding returns.
    fn funds(&self, inputs: Vec<TxIn>, outputs: Vec<TxOut>) {
        let tx = Transaction::new(3, TxType::ProviderRegister, inputs, outputs, 0, Vec::new());
        self.wallet.push_created(Ok(Created {
            tx: Arc::new(Tx::new(tx)),
            fee: 1_000,
            change_pos: None,
            fee_reason: FeeReason::Fallback,
        }));
    }

    /// The funding of a registration that pays no collateral: change, and the dummy output.
    fn funds_fee(&self) {
        let change = output(10 * DASH - 1_000, dest(FEE).script());
        self.funds(vec![input(SMALL)], vec![change, output(0, vec![0x6a])]);
    }

    /// Funding with the inputs and outputs of `tx`, whose coins are [`FEE`]'s from now on.
    fn funds_as(&self, tx: &Tx) {
        let coins = tx.inputs().iter().map(|input| {
            let mut fake = wallet_coin(LARGE);
            fake.coin.outpoint = input.prevout();
            fake
        });
        self.wallet.edit(|data| data.coins.extend(coins));
        self.funds(tx.inputs().to_vec(), tx.outputs().to_vec());
    }

    /// Forgets the wallet's keys but not its coins, and queues a funding for each of the two coins.
    fn funds_unsignable(&self) {
        self.wallet.edit(|data| data.scripts.clear());
        self.funds_fee();
        self.funds_fee();
    }

    /// The arguments of `register_submit` for a registration this wallet prepared.
    fn prepare_for_submit(&self) -> String {
        self.funds_fee();
        let args = external(REGULAR, true);
        let args = args.strip_suffix(",true").unwrap();
        let UniValue::Obj(reply) = self.call("register_prepare", args).unwrap() else {
            panic!("an object");
        };
        let value = |i: usize| reply[i].1.get_str().unwrap();
        let signature = message_sign(&signing_key(&key(COLLATERAL)), value(2));
        format!(r#""{}","{signature}""#, value(0))
    }

    fn state(&self) -> std::sync::MutexGuard<'_, NodeState> {
        self.node.state.lock().unwrap()
    }

    fn coin_locks(&self) -> Vec<OutPoint> {
        with_ops(&*self.wallet, |ops| Ok(ops.locked_coins())).unwrap()
    }

    fn encrypt(&self) {
        self.wallet.encrypt(&passphrase()).unwrap();
    }

    fn unlock(&self, mixing_only: bool) {
        self.wallet.unlock(&passphrase(), 1_000, mixing_only).unwrap();
    }
}

fn passphrase() -> dashd_wallet_api::SecretBytes {
    dashd_wallet_api::SecretBytes::new(b"pass".to_vec())
}

fn text(e: &RpcError) -> String {
    let UniValue::Obj(error) = e.to_object() else {
        panic!("an error object");
    };
    crate::request::find_value(&error, "message").get_str().unwrap().to_owned()
}

/// The arguments from `coreP2PAddrs` to the payout, as the test framework gives them.
fn common(operator: &str, payouts: &str) -> String {
    let (owner, voting) = (address(OWNER), address(VOTING));
    format!(r#"["127.0.0.1:12001"],"{owner}","{operator}","{voting}",0,{payouts}"#)
}

fn basic_operator() -> String {
    hex(&operator_key(1, BlsSchemeKind::Basic).to_bytes())
}

fn payout() -> String {
    format!(r#""{}""#, address(PAYOUT))
}

/// `register`'s arguments for `collateral`, the fee source and `submit`.
fn external(collateral: u32, submit: bool) -> String {
    let common = common(&basic_operator(), &payout());
    let txid = mined().txid();
    format!(r#""{txid}",{collateral},{common},"{}",{submit}"#, address(FEE))
}

fn decoded(raw: &str) -> Tx {
    decode_hex_tx(raw).unwrap()
}

fn pro_reg(tx: &Tx) -> ProRegTx {
    let payload = tx.payload().unwrap().unwrap();
    let SpecialPayload::ProviderRegister(p) = payload.payload() else {
        panic!("a registration");
    };
    p.clone()
}

fn signed(tx: &Tx) -> bool {
    tx.inputs().iter().all(|input| !input.script_sig().as_bytes().is_empty())
}

/// Every registration command with the argument forms of Core's test framework: the transaction
/// decodes, passes our own `CheckProRegTx` (in [`FakeNode`]), is signed, and has the version and
/// type asked for.
// Core: test/functional/test_framework/test_framework.py MasternodeInfo.register, register_fund
#[test]
fn each_command_registers_with_the_test_frameworks_arguments() {
    let fee = address(FEE);
    let payouts = format!(
        r#"[{{"address":"{}","reward":4000}},{{"address":"{fee}","reward":6000}}]"#,
        address(PAYOUT)
    );
    let whole = format!(r#"[{{"address":"{}","reward":10000}}]"#, address(PAYOUT));
    let lists = format!(r#""{NODE_ID}",["127.0.0.1:22200"],["127.0.0.1:22201"],"#);
    let strings = format!(r#""{NODE_ID}","127.0.0.1:22200","22201","#);
    let ports = format!(r#""{NODE_ID}",22200,22201,"#);
    let one = payout();
    let cases = [
        ("", true, one.as_str(), "", 3),
        ("", true, payouts.as_str(), "", 3),
        ("", false, one.as_str(), "", 2),
        ("_legacy", false, one.as_str(), "", 1),
        ("_evo", true, one.as_str(), lists.as_str(), 3),
        ("_evo", true, whole.as_str(), strings.as_str(), 3),
        ("_evo", false, one.as_str(), ports.as_str(), 2),
    ];
    for (suffix, v24, payouts, platform, version) in cases {
        let evo = suffix == "_evo";
        let operator = match suffix {
            "_legacy" => hex(&legacy_operator_key(1).to_bytes()),
            _ => basic_operator(),
        };
        let common = common(&operator, payouts);
        let (index, amount) = if evo {
            (EVO, 4_000 * DASH)
        } else {
            (REGULAR, 1_000 * DASH)
        };
        let check = |tx: &Tx| {
            let p = pro_reg(tx);
            assert_eq!(u16::from(p.version()), version, "{suffix}");
            assert_eq!(p.mn_type() == dash_primitives::MnType::Evo, evo);
            let shares = if version == 3 {
                1 + payouts.matches("},{").count()
            } else {
                0
            };
            assert_eq!(p.payouts().len(), shares);
            assert_eq!(p.platform_p2p_port(), (evo && version == 2).then_some(22_200));
            p
        };

        // The coin stays locked at the check and at the broadcast, and after the command.
        let external = format!(r#""{}",{index},{common},{platform}"{fee}""#, mined().txid());
        let rig = Rig::at(v24);
        rig.funds_fee();
        let txid = rig.ok(&format!("register{suffix}"), &external);
        let sent = rig.state().broadcast.clone();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].txid().to_string(), txid);
        let p = check(&sent[0]);
        assert_eq!((p.collateral_hash(), p.collateral_index()), (mined().txid(), index));
        assert_eq!((p.sig().as_slice().len(), signed(&sent[0])), (65, true));
        assert_eq!(sent[0].outputs().len(), 1, "the dummy output is gone");
        let calls = vec![
            ("snapshot", false),
            ("snapshot", false),
            ("ipv4", false),
            ("check", true),
            ("broadcast", true),
        ];
        assert_eq!(rig.state().calls, calls);
        assert_eq!(rig.coin_locks(), [coin(index)]);

        // Without a broadcast: the same transaction in hex.
        let rig = Rig::at(v24);
        rig.funds_fee();
        let raw = rig.ok(&format!("register{suffix}"), &format!("{external},false"));
        assert_eq!(raw, encode_hex_tx(sent[0].raw()));
        assert!(rig.state().broadcast.is_empty());
        assert_eq!(rig.coin_locks(), [coin(index)]);

        // Prepared, signed by the collateral's key, submitted: the same transaction again.
        let rig = Rig::at(v24);
        rig.funds_fee();
        let reply = rig.call(&format!("register_prepare{suffix}"), &external).unwrap();
        let UniValue::Obj(reply) = reply else {
            panic!("an object");
        };
        assert_eq!(rig.coin_locks(), [coin(index)]);
        assert_eq!(rig.state().calls.len(), 3, "neither checked nor sent");
        let names: Vec<_> = reply.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["tx", "collateralAddress", "signMessage"]);
        let values: Vec<_> = reply.iter().map(|(_, value)| value.get_str().unwrap()).collect();
        let [raw, collateral_address, message] = values[..] else {
            panic!("three members");
        };
        assert_eq!(collateral_address, address(COLLATERAL));
        let prepared = decoded(raw);
        assert!(check(&prepared).sig().as_slice().is_empty());
        assert!(prepared.inputs().iter().all(|input| input.script_sig().as_bytes().is_empty()));
        let signature = message_sign(&signing_key(&key(COLLATERAL)), message);
        let submitted = rig.ok("register_submit", &format!(r#""{raw}","{signature}""#));
        assert_eq!(submitted, txid);

        // Funding put the collateral second, behind change of the same amount.
        let rig = Rig::at(v24);
        let outputs = vec![
            output(amount, dest(FEE).script()),
            output(amount, dest(COLLATERAL).script()),
            output(DASH, dest(FEE).script()),
        ];
        rig.funds(vec![input(LARGE)], outputs);
        let collateral = address(COLLATERAL);
        let args = format!(r#""{collateral}",{common},{platform}"{fee}",true"#);
        let txid = rig.ok(&format!("register_fund{suffix}"), &args);
        let sent = rig.state().broadcast.clone();
        assert_eq!(sent[0].txid().to_string(), txid);
        let p = check(&sent[0]);
        assert_eq!((p.collateral_hash(), p.collateral_index()), (TxHash::from([0; 32]), 1));
        assert_eq!((p.sig().as_slice().len(), signed(&sent[0])), (0, true));
        assert_eq!(sent[0].outputs().len(), 3);
        assert!(rig.coin_locks().is_empty());
    }
}

/// Registrations two Core versions made, asked for again: `register_prepare` rebuilds their
/// payloads byte for byte, and Core's own signature is by the collateral's key over the message
/// we return.
#[test]
fn cores_own_registrations_are_rebuilt() {
    let signed_v2 = include_str!("../../../../dash-dml/tests/data/core_signed_protx.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split(' ').collect::<Vec<_>>())
        .filter(|fields| fields[0] == "1" && fields[2] != "-")
        .map(|fields| (Some(fields[2]), fields[3]));
    let v3 =
        include_str!("../../../../dashd-p2p/tests/fixtures/core-bloom/v24-proregtx-payouts.hex");
    let cases: Vec<_> = signed_v2.chain([(None, v3.trim())]).collect();
    assert_eq!(cases.len(), 3);
    for (signer, raw) in cases {
        let tx = decoded(raw);
        let p = pro_reg(&tx);
        let v24 = p.version() == ProTxVersion::CoreV24;
        let pay_to =
            |script: &[u8]| encode_destination(&extract_destination(script).unwrap(), &regtest());
        let payouts = if v24 {
            let share = |s: &dash_primitives::PayoutShare| {
                let address = pay_to(s.script_payout().as_bytes());
                format!(r#"{{"address":"{address}","reward":{}}}"#, s.reward())
            };
            format!("[{}]", p.payouts().iter().map(share).collect::<Vec<_>>().join(","))
        } else {
            format!(r#""{}""#, pay_to(p.script_payout().as_bytes()))
        };
        let prefix = regtest().pubkey_address;
        let operator = hex(p.pub_key_operator().as_bytes().as_bytes());
        let service = primary(p.net_info());
        let (command, platform) = match p.platform_node_id() {
            None => ("register_prepare", String::new()),
            Some(id) => {
                let id: Vec<u8> = id.as_bytes().iter().rev().copied().collect();
                let port = |port: Option<u16>| port.expect("an EvoNode of version 2");
                let (p2p, http) = (port(p.platform_p2p_port()), port(p.platform_http_port()));
                ("register_prepare_evo", format!(r#""{}",{p2p},{http},"#, hex(&id)))
            }
        };
        let args = format!(
            r#""{}",{},"{service}","{}","{operator}","{}","{}.{:02}",{payouts},{platform}"{}""#,
            p.collateral_hash(),
            p.collateral_index(),
            p.key_id_owner().to_base58c(prefix),
            p.key_id_voting().to_base58c(prefix),
            p.operator_reward() / 100,
            p.operator_reward() % 100,
            address(FEE),
        );
        let rig = Rig::at(v24);
        let signer = signer.map(|id| {
            let id = crate::request::parse_hex(id).unwrap();
            Destination::PkHash(id.try_into().unwrap())
        });
        rig.state().collateral_script = Some(signer.unwrap_or(dest(COLLATERAL)).script());
        rig.funds_as(&tx);
        let UniValue::Obj(reply) = rig.call(command, &args).unwrap() else {
            panic!("an object");
        };
        let prepared = decoded(reply[0].1.get_str().unwrap());
        let signature = p.sig().as_slice();
        let (unsigned, tail) = tx.extra_payload().split_at(tx.extra_payload().len() - 66);
        assert_eq!((tail[0], &tail[1..]), (65, signature));
        assert_eq!(prepared.extra_payload(), [unsigned, &[0]].concat());
        if let Some(signer) = signer {
            let address = encode_destination(&signer, &regtest());
            assert_eq!(reply[1].1.get_str().unwrap(), address);
            let message = reply[2].1.get_str().unwrap();
            let verdict = message_verify(&address, &encode_base64(signature), message, &regtest());
            assert!(matches!(verdict, MessageVerification::Ok), "Core signed {message}");
        }
    }
}

/// The basic encoding `key` with the field's modulus added to its x coordinate, where that fits:
/// the same point if a reader reduced it. Core's refuses it, and the three bits above x are fixed,
/// so a key has no second spelling that Core accepts.
// Core: dashbls relic_fp_util.c:230-265; dashbls elements.cpp:32-87
fn unreduced(key: [u8; 48]) -> Option<[u8; 48]> {
    const MODULUS: &str = "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffe\
                           b153ffffb9feffffffffaaab";
    let modulus = crate::request::parse_hex(MODULUS).unwrap();
    let mut out = key;
    out[0] &= 0x1f;
    let mut carry = 0;
    for (byte, add) in out.iter_mut().zip(&modulus).rev() {
        let sum = u16::from(*byte) + u16::from(*add) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    let fits = out[0] < 0x20;
    out[0] |= key[0] & 0xe0;
    fits.then_some(out)
}

/// Core's argument errors, each with the later arguments bad too: the first one answers.
#[test]
fn argument_errors_are_cores_in_cores_order() {
    let rig = Rig::new();
    let (owner, operator) = (address(OWNER), basic_operator());
    let txid = mined().txid();
    let bad = r#""x","x","x","x","x","x""#;
    rig.err("register_fund", &format!(r#""nope",{bad}"#), -5, "invalid collateral address: nope");
    let message = "collateralHash must be of length 64 (not 2, for 'ab')";
    rig.err("register", &format!(r#""ab",0,{bad}"#), -8, message);
    let null = "0".repeat(64);
    let message = format!("invalid hash or index: {null}-0");
    rig.err("register", &format!(r#""{null}",0,{bad}"#), -5, &message);
    let message = format!("invalid hash or index: {txid}--1");
    rig.err("register_prepare", &format!(r#""{txid}",-1,{bad}"#), -5, &message);

    // The arguments from `coreP2PAddrs` to the payout: right before `at`, `value` there, and
    // wrong after it.
    let quoted = |s: &str| format!(r#""{s}""#);
    let right = [quoted("x"), quoted(&owner), quoted(&operator), quoted(""), quoted("0")];
    let refused = |at: usize, value: &str, code: i32, message: &str| {
        let mut args = right[..at].to_vec();
        args.push(value.to_owned());
        args.resize(6, quoted("x"));
        let args = args.join(",");
        rig.err("register", &format!(r#""{txid}",1,{args},"x","x""#), code, message);
        rig.err("register_fund", &format!(r#""{owner}",{args},"x","x""#), code, message);
        rig.err("register_prepare", &format!(r#""{txid}",1,{args},"x""#), code, message);
    };
    refused(0, "1", -8, "Invalid param for coreP2PAddrs, must be string or array");
    refused(0, r#"["",1]"#, -8, "Invalid param for coreP2PAddrs[1], must be string");
    let p2sh = encode_destination(&Destination::ScriptHash([7; 20]), &regtest());
    for (at, name) in [(1, "owner"), (3, "voting")] {
        for value in ["x", &p2sh] {
            let message = format!("{name} address must be a valid P2PKH address, not {value}");
            refused(at, &quoted(value), -8, &message);
        }
    }
    let infinity = format!("c0{}", "00".repeat(47));
    let no_compression_bit = format!("0{}", &operator[1..]);
    let unreduced = (1..=u8::MAX)
        .find_map(|n| unreduced(operator_key(n, BlsSchemeKind::Basic).to_bytes()))
        .expect("about one key in five has room for the modulus");
    for value in [
        "x".to_owned(),
        "ab".repeat(47),
        "00".repeat(48),
        "ff".repeat(48),
        infinity,
        no_compression_bit,
        hex(&unreduced),
    ] {
        let message = format!("operator BLS address must be a valid BLS public key, not {value}");
        refused(2, &quoted(&value), -8, &message);
    }
    refused(4, r#""x""#, -8, "operatorReward must be a number");
    refused(4, "100.01", -8, "operatorReward must be between 0 and 100");
    refused(4, r#""-0.01""#, -8, "operatorReward must be between 0 and 100");
    refused(5, r#""x""#, -5, "invalid payout address: x");
    refused(5, "[]", -8, "payouts must contain at least one entry");
    let nine = ["1"; 9].join(",");
    refused(5, &format!("[{nine}]"), -8, "payouts must not contain more than 8 entries");
    refused(5, "[1]", -8, "payouts entries must be objects");
    let message = "payouts entries must include address and numeric reward";
    refused(5, r#"[{"address":"x","reward":"1"}]"#, -8, message);
    refused(5, r#"[{"address":"x","reward":-1}]"#, -5, "invalid payout address: x");
    let out_of_range = format!(r#"[{{"address":"{owner}","reward":65536}}]"#);
    refused(5, &out_of_range, -8, "payout reward out of range");
    refused(5, &payout(), -5, "Invalid Dash address: x");
    assert!(rig.coin_locks().is_empty());

    // Before V24 an array of payouts is refused before it is read.
    let args = format!(r#""{txid}",1,"","{owner}","{operator}","",0,[],"x""#);
    let message = "payouts array requires provider transaction version 3";
    Rig::at(false).err("register", &args, -8, message);
    // And when V24 stops being active while the arguments are read.
    let rig = Rig::new();
    rig.state().v24_ends_after_first_read = true;
    let shares = format!(r#"[{{"address":"{}","reward":10000}}]"#, address(PAYOUT));
    let args = format!(r#""{txid}",1,{}"#, common(&operator, &shares));
    rig.err("register", &args, -8, message);
}

/// `ParsePlatformNetInfo`'s errors and `ApplyNetInfo`'s, before and after V24.
#[test]
fn network_errors_are_cores() {
    let (owner, operator, pay) = (address(OWNER), basic_operator(), payout());
    let args = |core: &str, platform: &str| {
        let txid = mined().txid();
        format!(r#""{txid}",{EVO},{core},"{owner}","{operator}","",0,{pay},{platform}"#)
    };
    let port_only = |field: &str| {
        format!(
            "Invalid param for {field}, this ProTx version only accepts a bare port number; the \
             \"ADDR:PORT\" / address-array form requires upgrading to a version 3 ProTx"
        )
    };
    let id = |rest: &str| format!(r#""{NODE_ID}",{rest}"#);
    let set = r#""127.0.0.1:12001""#;
    let cases: Vec<(bool, String, String)> = vec![
        (true, args(set, r#""xy",{},{}"#), "platformNodeID must be hexadecimal string".into()),
        (
            true,
            args(set, &id("true,{}")),
            "Invalid param for platformP2PAddrs, must be array, number or string".into(),
        ),
        (
            true,
            args(set, &id(r#"["a:1","12"],{}"#)),
            "Invalid param for platformP2PAddrs[1], must be string".into(),
        ),
        (
            true,
            args(set, &id("0,{}")),
            "Invalid param for platformP2PAddrs, must be a valid port [1-65535]".into(),
        ),
        (
            true,
            args(set, &id(r#"22200,"65536""#)),
            "Invalid param for platformHTTPSAddrs, must be a valid port [1-65535]".into(),
        ),
        (false, args(set, &id(r#"["a:1"],{}"#)), port_only("platformP2PAddrs")),
        (false, args(set, &id(r#""127.0.0.1:1",2"#)), port_only("platformP2PAddrs")),
        (false, args(r#""""#, &id(r#""","""#)), port_only("platformP2PAddrs")),
        (
            true,
            args(r#""""#, &id("22200,22201")),
            "Cannot set param for platformP2PAddrs, must specify coreP2PAddrs first".into(),
        ),
        (
            true,
            args(set, &id("22200,[]")),
            "Invalid param for platformHTTPSAddrs, cannot be empty if other fields populated"
                .into(),
        ),
        (
            true,
            args(r#"["127.0.0.1:12001",""]"#, &id("22200,22201")),
            "Invalid param for coreP2PAddrs[1], cannot be empty".into(),
        ),
        (
            true,
            args(r#"["127.0.0.1:12001","127.0.0.1:12001"]"#, &id("22200,22201")),
            "Error setting coreP2PAddrs[1] to '127.0.0.1:12001' (duplicate)".into(),
        ),
        (
            false,
            args(r#"["127.0.0.1:12001","127.0.0.1:12002"]"#, &id("22200,22201")),
            "Error setting coreP2PAddrs[1] to '127.0.0.1:12002' (too many entries)".into(),
        ),
        (
            true,
            args(r#""127.0.0.1:0""#, &id("22200,22201")),
            "Error setting coreP2PAddrs[0] to '127.0.0.1:0' (invalid port)".into(),
        ),
    ];
    for (v24, args, message) in cases {
        let rig = Rig::at(v24);
        rig.err("register_evo", &args, -8, &message);
        assert!(rig.coin_locks().is_empty());
    }
}

/// The errors after the collateral's coin was locked let go of it, unless it was locked before.
#[test]
fn a_failed_registration_releases_the_coin_it_locked() {
    let short = |index| format!("{}-{index}", mined().txid());
    let missing = format!("collateral not found: {}", short(77));
    let kind = format!("collateral type not supported: {}", short(SCRIPT_HASH));
    type Prepare = fn(&Rig);
    let fee: Prepare = Rig::funds_fee;
    let cases: Vec<(u32, Prepare, i32, &str)> = vec![
        (REGULAR, |rig| rig.wallet.edit(|data| data.coins.clear()), -32603, ""),
        (
            REGULAR,
            |rig| {
                // Each of the two coins is tried, and the last error answers.
                for text in ["Insufficient funds", "Transaction too large"] {
                    rig.wallet.push_created(Err(WalletError::Misc(text.into())));
                }
            },
            -32603,
            "Transaction too large",
        ),
        (77, fee, -5, &missing),
        (SCRIPT_HASH, fee, -5, &kind),
        (NOT_OURS, fee, -4, "Private key not available"),
        (
            REGULAR,
            |rig| {
                rig.funds_fee();
                rig.state().refusal = Some(SpecialTxRefusal::Dip3NotActive {
                    activation_height: 432,
                    tip_height: Some(430),
                });
            },
            -25,
            NOT_ACTIVE,
        ),
        // An amount the type does not take: our own check refuses it.
        (
            SMALL,
            |rig| rig.funds(vec![input(LARGE)], vec![output(DASH, dest(FEE).script())]),
            -1,
            "bad-protx-collateral",
        ),
        (REGULAR, Rig::funds_unsignable, -32603, "Signing transaction failed"),
        (
            REGULAR,
            |rig| {
                rig.funds_fee();
                rig.state().broadcast_error = Some(RpcError::new(-26, "min relay fee not met"));
            },
            -26,
            "min relay fee not met",
        ),
    ];
    let no_funds = format!("No funds at specified address {}", address(FEE));
    for (index, prepare, code, message) in cases {
        let message = if message.is_empty() {
            &no_funds
        } else {
            message
        };
        let rig = Rig::new();
        prepare(&rig);
        rig.err("register", &external(index, true), code, message);
        assert!(rig.coin_locks().is_empty(), "{message}");
        assert!(rig.state().broadcast.is_empty());

        let rig = Rig::new();
        prepare(&rig);
        with_ops(&*rig.wallet, |ops| ops.lock_coin(&coin(index), false)).unwrap();
        rig.err("register", &external(index, true), code, message);
        assert_eq!(rig.coin_locks(), [coin(index)], "{message}");
    }

    let rig = Rig::new();
    rig.wallet.fail_next_write(WalletError::Misc("disk".into()));
    let args = external(REGULAR, true);
    let message = format!("failed to lock collateral: {}", short(REGULAR));
    // The first scope that writes is the coin lock's.
    rig.err("register", &args, -4, &message);
    assert!(rig.coin_locks().is_empty());
}

/// A registration that pays its collateral needs that output in what funding returns, and tries
/// the address's coins one by one.
#[test]
fn funding_a_collateral() {
    let common = common(&basic_operator(), &payout());
    let args = format!(r#""{}",{common},"{}",false"#, address(COLLATERAL), address(FEE));
    let rig = Rig::new();
    let change = || output(1_000 * DASH, dest(FEE).script());
    rig.funds(vec![input(LARGE)], vec![change()]);
    let message = "funded transaction lost its collateral output";
    rig.err("register_fund", &args, -32603, message);

    rig.wallet.push_created(Err(WalletError::Misc("Insufficient funds".into())));
    let collateral = output(1_000 * DASH, dest(COLLATERAL).script());
    rig.funds(vec![input(LARGE), input(SMALL)], vec![collateral, change()]);
    let tx = decoded(&rig.ok("register_fund", &args));
    assert_eq!((pro_reg(&tx).collateral_index(), signed(&tx)), (0, true));
    // Each template names the coins tried, which the wallet's funding would drop otherwise.
    let templates = rig.wallet.edit(|data| std::mem::take(&mut data.templates));
    let inputs: Vec<_> = templates.iter().map(|tx| tx.inputs().to_vec()).collect();
    let chosen = [LARGE, SMALL].map(|n| TxIn::new(coin(n), Vec::new().into(), 0xffff_fffe));
    assert_eq!(inputs, [&chosen[..1], &chosen[..1], &chosen]);
    for template in templates {
        let paid = output(1_000 * DASH, dest(COLLATERAL).script());
        assert_eq!(template.outputs().to_vec(), [paid]);
        assert_eq!(template.tx_type(), TxType::ProviderRegister);
    }

    // Without a fee source, the first payout's address pays.
    let args = format!(r#""{}",{common}"#, address(COLLATERAL));
    let message = format!("No funds at specified address {}", address(PAYOUT));
    rig.err("register_fund", &args, -32603, &message);
}

#[test]
fn the_most_valuable_coins_are_spent_first() {
    let coins = [SMALL, NOT_OURS, LARGE].map(|index| wallet_coin(index).coin).to_vec();
    let spent = |n| {
        let coins = coins_to_spend(coins.clone(), &dest(n));
        coins.iter().map(|coin| coin.outpoint).collect::<Vec<_>>()
    };
    assert_eq!(spent(FEE), [coin(LARGE), coin(SMALL)]);
    assert_eq!(spent(STRANGER), [coin(NOT_OURS)]);
    assert!(spent(OWNER).is_empty());
}

/// A wallet that avoids reuse does not fund from an address it spent from before.
#[test]
fn a_reused_address_pays_unless_the_wallet_avoids_reuse() {
    for avoids in [false, true] {
        let rig = Rig::new();
        rig.wallet.edit(|data| data.coins.iter_mut().for_each(|fake| fake.coin.reused = true));
        with_ops(&*rig.wallet, |ops| ops.set_flag(flags::AVOID_REUSE, avoids)).unwrap();
        rig.funds_fee();
        let args = external(REGULAR, true);
        if avoids {
            let message = format!("No funds at specified address {}", address(FEE));
            rig.err("register", &args, -32603, &message);
        } else {
            rig.ok("register", &args);
        }
    }
}

/// A fee source the wallet has no key for is refused by the funding, in every command that funds,
/// and no coin stays locked.
#[test]
fn a_fee_source_without_a_key_is_refused_by_the_funding() {
    let message = "Signing transaction failed";
    let args = external(REGULAR, true);
    let without_submit = args.strip_suffix(",true").unwrap();
    for (command, args) in [("register", args.as_str()), ("register_prepare", without_submit)] {
        let rig = Rig::new();
        rig.funds_unsignable();
        rig.err(command, args, -32603, message);
        assert!(rig.coin_locks().is_empty());
        assert_eq!(rig.state().calls.len(), 3, "neither checked nor sent");
    }
    let rig = Rig::new();
    rig.funds_unsignable();
    let common = common(&basic_operator(), &payout());
    let args = format!(r#""{}",{common},"{}""#, address(COLLATERAL), address(FEE));
    rig.err("register_fund", &args, -32603, message);

    // A funding that cannot be signed moves on to the next coin, and the last error answers.
    let rig = Rig::new();
    rig.wallet.edit(|data| data.scripts.clear());
    rig.funds_fee();
    let message = "Transaction too large";
    rig.wallet.push_created(Err(WalletError::Misc(message.into())));
    rig.err("register_fund", &args, -32603, message);
}

/// `register_submit` on a wallet without the key of an input.
#[test]
fn submit_needs_the_keys_of_the_inputs() {
    let rig = Rig::new();
    let args = rig.prepare_for_submit();
    rig.wallet.edit(|data| data.scripts.clear());
    let message = "transaction inputs could not be fully signed by this wallet; run this command \
                   on the wallet that funded the transaction, or finish signing there with \
                   signrawtransactionwithwallet (Unable to sign input, invalid stack size \
                   (possibly missing key))";
    rig.err("register_submit", &args, -4, message);
    assert!(rig.state().broadcast.is_empty());
}

/// `EnsureWalletIsUnlocked` answers before the arguments are read. Later the service's own check
/// does, in its own words.
#[test]
fn a_locked_wallet_refuses() {
    let rig = Rig::new();
    rig.encrypt();
    let six = r#""x","x","x","x","x","x""#;
    rig.err("register", &format!(r#""x",0,{six}"#), -13, PREFIXED);
    rig.err("register_prepare", &format!(r#""x",0,{six}"#), -13, PREFIXED);
    rig.err("register_fund", &format!(r#""x",{six}"#), -13, PREFIXED);
    rig.err("register_submit", r#""x","x""#, -13, PREFIXED);
    rig.unlock(true);
    rig.err("register", &external(REGULAR, true), -13, PREFIXED);

    // Locked at the builder's snapshot, then at the check that comes before signing.
    for lock_at in [1, 3] {
        let rig = Rig::new();
        rig.encrypt();
        rig.unlock(false);
        rig.funds_fee();
        rig.state().lock_at = Some(lock_at);
        rig.err("register", &external(REGULAR, true), -13, UNPREFIXED);
        assert!(rig.coin_locks().is_empty());
        assert_eq!(rig.state().calls.len(), lock_at + 1);
    }

    let rig = Rig::new();
    rig.encrypt();
    rig.unlock(false);
    rig.funds_fee();
    rig.ok("register", &external(REGULAR, true));
}

/// A descriptor wallet signs once it has a descriptor.
#[test]
fn a_descriptor_wallet_needs_a_descriptor_to_sign() {
    let setup = Setup {
        v24: true,
        descriptors: true,
        legacy_mn: false,
    };
    let rig = setup.rig();
    let set_descriptors = |descriptors: Vec<DescriptorInfo>| {
        rig.wallet.edit(|data| data.descriptors = descriptors);
    };
    let one = DescriptorInfo {
        descriptor: "pkh(x)".into(),
        timestamp: 0,
        active: false,
        internal: None,
        range: None,
        next_index: None,
        coinjoin: false,
    };
    set_descriptors(Vec::new());
    // Each of the two coins is tried.
    rig.funds_fee();
    rig.funds_fee();
    let message = "Signing transaction failed";
    rig.err("register", &external(REGULAR, true), -32603, message);

    set_descriptors(vec![one.clone()]);
    let args = rig.prepare_for_submit();
    set_descriptors(Vec::new());
    let message = "transaction inputs could not be fully signed by this wallet; run this command \
                   on the wallet that funded the transaction, or finish signing there with \
                   signrawtransactionwithwallet ()";
    rig.err("register_submit", &args, -4, message);
    set_descriptors(vec![one]);
    rig.ok("register_submit", &args);

    let args = r#""x",0,"x","x","x","x","x","x""#;
    let message = "DEPRECATED: Pass config option -deprecatedrpc=legacy_mn to enable this RPC";
    rig.err("register_legacy", args, -1, message);
}

/// `register_submit`'s errors in Core's order.
#[test]
fn submit_errors_are_cores() {
    let rig = Rig::new();
    rig.funds_fee();
    let common = common(&basic_operator(), &payout());
    let args = format!(r#""{}",{REGULAR},{common},"{}""#, mined().txid(), address(FEE));
    let UniValue::Obj(reply) = rig.call("register_prepare", &args).unwrap() else {
        panic!("an object");
    };
    let prepared = decoded(reply[0].1.get_str().unwrap());
    let with_payload = |payload: Vec<u8>| {
        let (inputs, outputs) = (prepared.inputs().to_vec(), prepared.outputs().to_vec());
        encode_hex_tx(&registration_tx(inputs, outputs, payload))
    };
    let unsigned = prepared.extra_payload().to_vec();
    let mut has_signature = unsigned.clone();
    has_signature.pop();
    has_signature.extend([1, 7]);
    let spend = encode_hex_tx(mined().raw());
    let wrong = encode_base64(&[27; 65]);
    let cases = [
        ("zz".to_owned(), "!", -8, "transaction not deserializable"),
        (spend.clone(), "!", -8, "malformed base64 encoding"),
        (spend, "", -8, "transaction not a ProRegTx"),
        (with_payload(vec![1]), "", -8, "transaction payload not deserializable"),
        (
            with_payload([unsigned.as_slice(), &[0]].concat()),
            "",
            -8,
            "transaction payload not deserializable",
        ),
        (with_payload(has_signature), "", -8, "payload signature not empty"),
        // Core reads nothing after a version that it does not know.
        (with_payload(vec![4, 0, 7]), "", -8, "transaction payload not deserializable"),
        (with_payload(vec![4, 0]), wrong.as_str(), -1, "bad-protx-version"),
        (with_payload(vec![0, 0]), wrong.as_str(), -1, "bad-protx-version"),
        (with_payload(unsigned), wrong.as_str(), -1, "bad-protx-sig"),
    ];
    for (raw, signature, code, message) in cases {
        rig.err("register_submit", &format!(r#""{raw}","{signature}""#), code, message);
    }
    assert!(rig.state().broadcast.is_empty());
}

/// Core's words for a tip far from the activation, and without a tip.
#[test]
fn the_dip3_refusal_counts_blocks_from_the_next_one() {
    let refusal = |activation_height, tip_height| {
        let refusal = SpecialTxRefusal::Dip3NotActive {
            activation_height,
            tip_height,
        };
        text(&RpcError::from(refusal))
    };
    let far = refusal(432, Some(0));
    assert!(far.contains("height 0, next block height 1). Mine 431 more blocks or"), "{far}");
    let none = refusal(2, None);
    assert!(none.contains("height -1, next block height 0). Mine 2 more blocks or"), "{none}");
    let past = refusal(2, Some(5));
    assert!(past.contains("height 5, next block height 6). Mine 0 more blocks or"), "{past}");
}

/// The legacy commands take every spelling of a key that Core takes, and write Core's.
// Core: dashbls/src/elements.cpp v24.0.7 G1Element::FromBytesUnchecked
#[test]
fn a_legacy_operator_key_has_several_spellings() {
    let read = |bytes: [u8; 48]| {
        let key = request::operator_key(&hex(&bytes), true).ok()?;
        Some(key.get().to_bytes(BlsSchemeKind::Legacy))
    };
    let first = |byte: u8| {
        let mut bytes = [0; 48];
        bytes[0] = byte;
        bytes
    };
    let mut signs = BTreeSet::new();
    for n in 1..=8 {
        let key = legacy_operator_key(n).to_bytes();
        let sign = key[0] & 0x80;
        signs.insert(sign);
        assert_eq!(read(key), Some(key));
        for flags in [0x20, 0x40, 0x60] {
            let mut spelled = key;
            spelled[0] |= flags;
            let infinity = spelled[0] & 0xc0 == 0xc0;
            assert_eq!(read(spelled), (!infinity).then_some(key), "{n} {flags:x}");
        }
        let plain = unreduced(key).map(|mut bytes| {
            bytes[0] = bytes[0] & 0x1f | sign;
            bytes
        });
        if let Some(spelled) = plain {
            assert_eq!(read(spelled), Some(first(sign)), "{n}: x is not below the prime");
        }
    }
    assert_eq!(signs.len(), 2);
    for (spelled, written) in [(0x20, 0), (0x40, 0), (0x80, 0x80), (0xa0, 0x80)] {
        assert_eq!(read(first(spelled)), Some(first(written)), "{spelled:x}");
    }
    for refused in [0, 0xc0, 0xe0] {
        assert_eq!(read(first(refused)), None, "{refused:x}");
    }
    for sign in [0, 0x80] {
        for x in 1..=64 {
            // About half of these are on the curve.
            let mut bytes = first(sign);
            bytes[47] = x;
            assert_eq!(read(bytes), Some(bytes), "{sign:x} {x}");
        }
    }
}
