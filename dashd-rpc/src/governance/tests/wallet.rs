//! The wallet's `gobject` commands over a wallet in memory.

use dash_consensus::{TxRef, decode_tx};
use dash_governance::vote::check_voting_signature;
use dashd_lockedpool::Secure;
use dashd_wallet_api::fake::{FakeChain as WalletFakeChain, FakeLoader, FakeWallet};
use dashd_wallet_api::{
    CoinControl, CreateOptions, Created, FeeReason, SecretBytes, Wallet as _, WalletError,
    WalletKey, WalletLoader as _,
};

use super::*;
use crate::governance::register_governance_wallet_commands;
use crate::protocol::{RPC_WALLET_NOT_FOUND, RPC_WALLET_UNLOCK_NEEDED};
use crate::testutil::regtest;
use crate::wallet::WalletRpc;
use crate::wallet::tests::context_of;

struct Rig {
    f: Fixture,
    chain: Arc<WalletFakeChain>,
    wallet: Arc<FakeWallet>,
    server: Arc<RpcServer>,
}

fn context(loader: Arc<FakeLoader>, chain: Arc<WalletFakeChain>) -> WalletRpc {
    WalletRpc {
        avoid_partial_spends: true,
        ..context_of(loader, chain)
    }
}

fn serve(gov: Option<Arc<FakeGov>>, ctx: WalletRpc) -> Arc<RpcServer> {
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    register_governance_wallet_commands(&server, &Arc::new(ctx), &(Arc::new(Slot(gov)) as _));
    server.start();
    server.set_warmup_finished();
    server
}

/// The commands over a wallet, `w`, and the masternodes `(n, voting key)`.
fn rig(masternodes: &[(u8, [u8; 20])]) -> Rig {
    let f = fixture_with(masternodes.iter().map(|&(n, key)| {
        let mut dmn = (*testkit::dmn(n, MnType::Regular)).clone();
        Arc::make_mut(&mut dmn.cold).key_id_voting = key.into();
        Arc::new(dmn)
    }));
    let chain = WalletFakeChain::new();
    let loader = FakeLoader::new(Arc::clone(&chain));
    loader.create("w", CreateOptions::default()).unwrap();
    let wallet = loader.fake("w").unwrap();
    Rig {
        server: serve(Some(Arc::clone(&f.gov)), context(loader, Arc::clone(&chain))),
        f,
        chain,
        wallet,
    }
}

fn key(n: u8) -> WalletKey {
    WalletKey::new(Secure::from_slice(&[n; 32]), true).unwrap()
}

/// A transaction that spends output 0 of `[id; 32]` and pays nobody.
fn created(id: u8) -> Created {
    let raw = [&2i32.to_le_bytes()[..], &[1], &[id; 32], &[0; 4], &[0], &[0xff; 4], &[0], &[0; 4]]
        .concat();
    let tx: TxRef = Arc::new(decode_tx(&mut raw.as_slice()).expect("a transaction").into_value());
    Created {
        tx,
        fee: 20,
        change_pos: None,
        fee_reason: FeeReason::Fallback,
    }
}

fn invalid(m: impl Into<String>) -> (i32, String) {
    (RPC_INVALID_PARAMETER, m.into())
}

fn prepare_args(rest: &str) -> String {
    format!(r#"["prepare","0",1,{T},"{PROPOSAL}"{rest}]"#)
}

/// `prepare` checks in Core's order and, when a check or the payment fails, leaves nothing behind.
// Core: rpc/governance.cpp v24.0.7:144-257
#[test]
fn prepare_checks_in_cores_order() {
    let r = rig(&[]);
    let args = |parent: &str, revision: &str, data: &str, rest: &str| {
        format!(r#"["prepare","{parent}",{revision},{T},"{data}"{rest}]"#)
    };
    let trigger = hex_str(br#"{"type":2}"#);
    let m = "parent-hash must be of length 64 (not 2, for '00')";
    assert_eq!(error(&r.server, &args("00", "1", &trigger, "")), invalid(m));
    assert_eq!(error(&r.server, &args("0", "1.5", &trigger, "")).1, "JSON integer out of range");
    let (code, m) = error(&r.server, &args("0", "1", &hex_str(br#"{"type":1}"#), ""));
    assert_eq!(code, RPC_INVALID_PARAMETER);
    assert!(m.starts_with("Invalid proposal data, error messages: "), "{m}");
    assert_eq!(r.f.gov.take_calls(), ["read"]);
    let m = "Trigger objects need not be prepared (however only masternodes can create them)";
    assert_eq!(error(&r.server, &args("0", "1", &trigger, "")), invalid(m));
    assert!(r.f.gov.take_calls().is_empty());
    for (data, why) in
        [(&br#"{"type":3}"#[..], "Invalid object type 3"), (b"\xff{", "Object data unparsable")]
    {
        let obj = gov_object(T, data.to_vec(), GovObjectType::Unknown(0), None);
        let hash = hash_hex(&object::hash(&obj));
        let m = format!("Governance object is not valid - {hash} - {why}");
        let refused = error(&r.server, &args("0", "1", &hex_str(data), ""));
        assert_eq!(refused, (RPC_INTERNAL_ERROR, m));
        assert_eq!(r.f.gov.take_calls(), ["wait", "read"]);
    }

    let fee = "5c".repeat(32);
    let null = "00".repeat(32);
    let m = "outputHash must be of length 64 (not 2, for 'ab')";
    assert_eq!(error(&r.server, &prepare_args(r#",false,"ab",0"#)), invalid(m));
    for (hash, index) in [(&fee, -1), (&null, 0)] {
        assert_eq!(
            error(&r.server, &prepare_args(&format!(r#",false,"{hash}",{index}"#))),
            (RPC_INVALID_ADDRESS_OR_KEY, format!("invalid hash or index: {hash}-{index}"))
        );
    }
    let mut m = "Error making collateral transaction for governance object. Please check your wallet balance and make sure your wallet is unlocked.".to_owned();
    let short = || Err(WalletError::Wallet("Insufficient funds".into()));
    // An output without its index is no output.
    for rest in ["", r#",false,"ab""#] {
        r.wallet.push_created(short());
        assert_eq!(error(&r.server, &prepare_args(rest)), (RPC_INTERNAL_ERROR, m.clone()));
    }
    m += "Please verify your specified output is valid and is enough for the combined proposal fee and transaction fee.";
    r.wallet.push_created(short());
    let rest = format!(r#",false,"{fee}",7"#);
    assert_eq!(error(&r.server, &prepare_args(&rest)), (RPC_INTERNAL_ERROR, m));
    let controls = r.wallet.edit(|data| std::mem::take(&mut data.controls));
    assert!(controls.is_empty(), "a failed payment is undone with all it wrote");
    assert_eq!(text(&r.server, r#"["list-prepared"]"#), "[]");
    assert!(r.chain.broadcasts().is_empty());
}

/// `prepare` pays the fee once per object and stores it; `list-prepared` lists what it stored.
// Core: rpc/governance.cpp v24.0.7:144-306; governance/common.cpp v24.0.7:55-72
#[test]
fn a_prepared_object_is_paid_for_stored_and_listed() {
    let r = rig(&[]);
    let mut listed = Vec::new();
    // The later object first: the list goes by creation time.
    for (id, time) in [(2, T + 1), (1, T)] {
        let payment = created(id);
        let txid = payment.tx.txid();
        r.wallet.push_created(Ok(payment));
        let args =
            format!(r#"["prepare","0",1,{time},"{PROPOSAL}",false,"{}",7]"#, "5c".repeat(32));
        assert_eq!(text(&r.server, &args), format!(r#""{txid}""#));
        let obj = gov_object(time, hex(PROPOSAL), GovObjectType::Proposal, None);
        let plain = String::from_utf8(hex(PROPOSAL)).unwrap();
        let data = UniValue::read(plain.as_bytes()).unwrap().write();
        listed.insert(
            0,
            format!(
                r#"{{"objectHash":"{}","parentHash":"{}","collateralHash":"{txid}","createdAt":{time},"revision":1,"data":{},"hex":"{PROPOSAL}"}}}}"#,
                hash_hex(&object::hash(&obj)),
                "00".repeat(32),
                data.strip_suffix('}').unwrap(),
            ),
        );
    }
    assert_eq!(r.chain.broadcasts().len(), 2);
    let controls = r.wallet.edit(|data| data.controls.clone());
    let chosen = CoinControl {
        selected_inputs: [OutPoint::new(TxHash::from([0x5c; 32]), 7)].into(),
        allow_other_inputs: false,
        avoid_partial_spends: true,
        ..CoinControl::default()
    };
    assert_eq!(controls, [chosen.clone(), chosen]);

    r.wallet.push_created(Ok(created(3)));
    let again = error(&r.server, &prepare_args(""));
    assert_eq!(again, (RPC_INTERNAL_ERROR, "WriteGovernanceObject failed".to_owned()));
    assert_eq!(r.chain.broadcasts().len(), 2);

    let all = format!("[{}]", listed.join(","));
    for count in ["", ",2", ",10", ",9223372036854775807"] {
        assert_eq!(text(&r.server, &format!(r#"["list-prepared"{count}]"#)), all, "{count}");
    }
    assert_eq!(text(&r.server, r#"["list-prepared",1]"#), format!("[{}]", listed[1]));
    assert_eq!(text(&r.server, r#"["list-prepared",0]"#), "[]");
    assert_eq!(error(&r.server, r#"["list-prepared",-1]"#), invalid("Negative count"));
}

/// Every masternode the wallet has the voting key of votes, in the order of the `proTxHash`
/// bytes, with a signature by that key; `vote-alias` picks one.
// Core: rpc/governance.cpp v24.0.7 VoteWithMasternodes, gobject_vote_many, gobject_vote_alias
#[test]
fn votes_are_signed_with_the_wallets_voting_keys() {
    let (mine, watched) = (key(0x11), key(0x22));
    let r = rig(&[(1, mine.key_id()), (2, [7; 20]), (3, mine.key_id()), (4, watched.key_id())]);
    r.wallet.put_key(&mine, None);
    let script = r.wallet.put_key(&watched, None);
    r.wallet.edit(|data| {
        data.scripts.get_mut(&script).unwrap().mine = dashd_wallet_api::IsMine::WATCH_ONLY;
    });
    let pro_tx = |n: u8| testkit::dmn(n, MnType::Regular).pro_tx_hash.to_string();
    let proposal = hash_hex(&r.f.proposal);
    let answer = |result| {
        *r.f.gov.vote_answer.lock().unwrap() = Some(ManagerVoteOutcome {
            hash: [0; 32],
            result,
            to_request: None,
        });
    };
    answer(Ok(true));
    let many = format!(r#"["vote-many","{proposal}","funding","yes"]"#);
    assert_eq!(
        text(&r.server, &many),
        format!(
            r#"{{"overall":"Voted successfully 2 time(s) and failed 0 time(s).","detail":{{"{}":{{"result":"success"}},"{}":{{"result":"success"}}}}}}"#,
            pro_tx(1),
            pro_tx(3)
        )
    );
    let votes = std::mem::take(&mut *r.f.gov.vote_seen.lock().unwrap());
    let expected =
        [1, 3].map(|n| gov_vote(r.f.proposal, n, vote::OUTCOME_YES, vote::SIGNAL_FUNDING, T + 5));
    assert_eq!(votes.len(), 2);
    for ((vote, _), expected) in votes.iter().zip(expected) {
        assert!(check_voting_signature(vote, &mine.key_id(), &r.f.gov.params));
        assert_eq!(vote::hash(vote), vote::hash(&expected));
        assert_eq!(vote.masternode_outpoint(), expected.masternode_outpoint());
    }

    answer(Err(GovException::new(ExceptionType::PermanentError, "no", 20)));
    let alias = |n: u8| format!(r#"["vote-alias","{proposal}","valid","no","{}"]"#, pro_tx(n));
    let refused = GovException::new(ExceptionType::PermanentError, "no", 20);
    assert_eq!(
        text(&r.server, &alias(3)),
        format!(
            r#"{{"overall":"Voted successfully 0 time(s) and failed 1 time(s).","detail":{{"{}":{{"result":"failed","errorMessage":"{}"}}}}}}"#,
            pro_tx(3),
            refused.message()
        )
    );
    for (n, id) in [(2, [7; 20]), (4, watched.key_id())] {
        let address =
            crate::key_io::encode_destination(&crate::key_io::Destination::PkHash(id), &regtest());
        let m = format!("Private key for voting address {address} not known by wallet");
        assert_eq!(error(&r.server, &alias(n)), invalid(m));
    }
    assert_eq!(error(&r.server, &alias(9)), invalid("Invalid or unknown proTxHash"));
}

/// The vote commands check their arguments, then the masternode, then the object.
#[test]
fn votes_check_in_cores_order() {
    let mine = key(0x11);
    let r = rig(&[(1, mine.key_id())]);
    r.wallet.put_key(&mine, None);
    let pro_tx = testkit::dmn(1, MnType::Regular).pro_tx_hash.to_string();
    let unknown = "ab".repeat(32);
    for command in ["vote-many", "vote-alias"] {
        let args = |hash: &str, signal: &str, outcome: &str| {
            let alias = if command == "vote-alias" {
                format!(r#","{pro_tx}""#)
            } else {
                String::new()
            };
            format!(r#"["{command}","{hash}","{signal}","{outcome}"{alias}]"#)
        };
        let m = "Object hash must be of length 64 (not 2, for 'ab')";
        assert_eq!(error(&r.server, &args("ab", "x", "x")), invalid(m));
        let m =
            "Invalid vote signal. Please use one of the following: (funding|valid|delete|endorsed)";
        assert_eq!(error(&r.server, &args(&unknown, "x", "x")), invalid(m));
        let m = "Invalid vote outcome. Please use one of the following: 'yes', 'no' or 'abstain'";
        assert_eq!(error(&r.server, &args(&unknown, "valid", "none")), invalid(m));
        let m = "Governance object not found";
        assert_eq!(error(&r.server, &args(&unknown, "valid", "yes")), invalid(m));
    }
    for (pro_tx, m) in [
        ("x", "protx-hash must be of length 64 (not 1, for 'x')"),
        (&unknown, "Invalid or unknown proTxHash"),
    ] {
        let args = format!(r#"["vote-alias","{unknown}","valid","yes","{pro_tx}"]"#);
        assert_eq!(error(&r.server, &args), invalid(m));
    }
}

/// A locked wallet refuses each command, after the vote commands read their arguments, and no
/// loaded wallet refuses them first.
#[test]
fn a_locked_or_missing_wallet_refuses() {
    let r = rig(&[]);
    r.wallet.encrypt(&SecretBytes::new(b"pass".to_vec())).unwrap();
    let hash = "ab".repeat(32);
    let locked = (
        RPC_WALLET_UNLOCK_NEEDED,
        "Error: Please enter the wallet passphrase with walletpassphrase first.".to_owned(),
    );
    for args in [
        r#"["prepare","00",1.5,1,"zz"]"#.to_owned(),
        r#"["list-prepared",-1]"#.to_owned(),
        format!(r#"["vote-many","{hash}","valid","yes"]"#),
        format!(r#"["vote-alias","{hash}","valid","yes","x"]"#),
    ] {
        assert_eq!(error(&r.server, &args), locked, "{args}");
    }
    let signal =
        "Invalid vote signal. Please use one of the following: (funding|valid|delete|endorsed)";
    for (command, rest) in [("vote-many", ""), ("vote-alias", r#","x""#)] {
        let args = format!(r#"["{command}","{hash}","x","yes"{rest}]"#);
        assert_eq!(error(&r.server, &args), invalid(signal), "{args}");
    }
    let chain = WalletFakeChain::new();
    let none = serve(None, context(FakeLoader::new(Arc::clone(&chain)), chain));
    assert_eq!(error(&none, r#"["list-prepared",-1]"#).0, RPC_WALLET_NOT_FOUND);
}
