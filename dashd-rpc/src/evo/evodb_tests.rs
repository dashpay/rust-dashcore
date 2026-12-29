use std::sync::Arc;

use dash_dml::RecalcDiffsResult;
use dash_primitives::BlockHash;

use crate::UniValue;
use crate::commands::register_control_commands;
use crate::core_write::TxJsonParams;
use crate::evo::{
    BlockArg, EvoError, MnListAt, MnListDiffFacts, MnListRequest, NodeEvo, QuorumFacts,
    QuorumListFacts, SmlDiffFacts, register_evo_commands,
};
use crate::protocol::{
    RPC_INTERNAL_ERROR, RPC_INVALID_PARAMETER, RPC_METHOD_NOT_FOUND, RPC_MISC_ERROR,
    RPC_TYPE_ERROR, RpcError,
};
use crate::request::JsonRpcRequest;
use crate::server::RpcServer;

struct FakeEvo {
    dip3: i32,
    tip: i32,
    known: Vec<(i32, BlockHash)>,
}

impl FakeEvo {
    fn resolve(&self, arg: &BlockArg, not_found: &str) -> Result<i32, EvoError> {
        let hash = arg
            .hash(self.tip, |h| self.known.iter().find(|(k, _)| *k == h).map(|(_, hash)| *hash))?;
        self.known
            .iter()
            .find(|(_, b)| *b == hash)
            .map(|(h, _)| *h)
            .ok_or_else(|| EvoError::Param(RpcError::new(RPC_INVALID_PARAMETER, not_found)))
    }
}

impl NodeEvo for FakeEvo {
    fn permissive_bool(&self) -> bool {
        false
    }
    fn mn_list(&self, _: MnListRequest) -> Result<MnListAt, EvoError> {
        Err(EvoError::Unavailable)
    }
    fn mn_list_diff(&self, _: BlockArg, _: BlockArg) -> Result<MnListDiffFacts, EvoError> {
        Err(EvoError::Unavailable)
    }
    fn sml_diff(
        &self,
        _: BlockArg,
        _: BlockArg,
        _: Result<bool, RpcError>,
    ) -> Result<SmlDiffFacts, EvoError> {
        Err(EvoError::Unavailable)
    }
    fn quorum_list(&self, _: Option<i32>) -> Result<Vec<QuorumListFacts<BlockHash>>, EvoError> {
        Err(EvoError::Unavailable)
    }
    fn quorum_list_extended(&self, _: Option<i32>) -> Result<Vec<QuorumListFacts>, EvoError> {
        Err(EvoError::Unavailable)
    }
    fn llmq_type_known(&self, _: u8) -> bool {
        false
    }
    fn llmq_context(&self) -> Result<(), EvoError> {
        Ok(())
    }
    fn quorum_info(&self, _: u8, _: BlockHash, _: bool) -> Result<QuorumFacts, EvoError> {
        Err(EvoError::Unavailable)
    }
    fn evodb(
        &self,
        start: Option<BlockArg>,
        stop: Option<BlockArg>,
        repair: bool,
    ) -> Result<RecalcDiffsResult, EvoError> {
        let start_h = match start {
            None => {
                if self.tip < self.dip3 {
                    return Err(EvoError::Param(RpcError::new(
                        RPC_INTERNAL_ERROR,
                        "Cannot find DIP0003 activation block",
                    )));
                }
                self.dip3
            }
            Some(ref arg) => self.resolve(arg, "Start block not found in active chain")?,
        };
        let stop_h = match stop {
            None => {
                if self.tip < 0 {
                    return Err(EvoError::Param(RpcError::new(
                        RPC_INTERNAL_ERROR,
                        "Cannot find chain tip",
                    )));
                }
                self.tip
            }
            Some(ref arg) => self.resolve(arg, "Stop block not found in active chain")?,
        };
        if stop_h < start_h {
            return Err(EvoError::Param(RpcError::new(
                RPC_INVALID_PARAMETER,
                "stopBlock must be >= startBlock",
            )));
        }
        Ok(RecalcDiffsResult {
            start_height: start_h,
            stop_height: stop_h,
            diffs_recalculated: if repair {
                144
            } else {
                0
            },
            snapshots_verified: 2,
            verification_errors: vec!["sample error".into()],
            repair_errors: vec![
                if repair {
                    "repair error"
                } else {
                    "not emitted"
                }
                .into(),
            ],
            repaired: Vec::new(),
        })
    }
}

fn server_with(dip3: i32, tip: i32) -> Arc<RpcServer> {
    let known = (1..=tip)
        .map(|h| {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&h.to_le_bytes());
            (h, BlockHash::from(b))
        })
        .collect();
    let server = Arc::new(RpcServer::new(Arc::new(crate::testutil::FakeControl::default())));
    register_control_commands(&server);
    let p = TxJsonParams {
        key_io: crate::testutil::regtest(),
        service: false,
    };
    register_evo_commands(
        &server,
        Arc::new(FakeEvo {
            dip3,
            tip,
            known,
        }),
        p,
        None,
        None,
    );
    server.start();
    server.set_warmup_finished();
    server
}

fn exec(server: &RpcServer, method: &str, params: &str) -> Result<UniValue, RpcError> {
    server.execute(&JsonRpcRequest {
        method: method.into(),
        params: UniValue::read(params.as_bytes()).unwrap(),
        ..Default::default()
    })
}

#[test]
fn evodb_verify_reply_keys_order_help_and_unregistered_siblings() {
    let server = server_with(432, 1200);
    let reply = exec(&server, "evodb", r#"["verify"]"#).unwrap();
    let UniValue::Obj(fields) = &reply else {
        panic!("{}", reply.write())
    };
    let keys: Vec<&str> = fields.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "startHeight",
            "stopHeight",
            "diffsRecalculated",
            "snapshotsVerified",
            "verificationErrors",
        ]
    );
    assert_eq!(fields[0].1, 432i64.into());
    assert_eq!(fields[1].1, 1200i64.into());
    assert_eq!(fields[2].1, 0u64.into());
    assert_eq!(fields[3].1, 2u64.into());
    assert_eq!(fields[4].1, UniValue::Arr(vec!["sample error".into()]));

    let help = exec(&server, "help", r#"["evodb verify"]"#).unwrap();
    assert_eq!(help, dash_rpc_spec::command("evodb verify").unwrap().help.into());

    for params in ["[]", r#"["unknown"]"#, r#"["verify2"]"#] {
        let err = exec(&server, "evodb", params).unwrap_err();
        assert_eq!(err.code(), RPC_METHOD_NOT_FOUND, "{params}: {err:?}");
    }
}

#[test]
fn evodb_repair_is_registered_with_core_reply_keys_and_help() {
    let server = server_with(432, 1200);
    for (method, params) in [("evodb", r#"["repair"]"#), ("evodb repair", "[]")] {
        let reply = exec(&server, method, params).unwrap();
        assert_eq!(
            reply.write(),
            r#"{"startHeight":432,"stopHeight":1200,"diffsRecalculated":144,"snapshotsVerified":2,"verificationErrors":["sample error"],"repairErrors":["repair error"]}"#
        );
    }
    let reply = exec(&server, "evodb", r#"["repair",500,600]"#).unwrap();
    let UniValue::Obj(fields) = &reply else {
        panic!("{}", reply.write())
    };
    assert_eq!((&fields[0].1, &fields[1].1), (&500i64.into(), &600i64.into()));
    let help = exec(&server, "help", r#"["evodb repair"]"#).unwrap();
    assert_eq!(help, dash_rpc_spec::command("evodb repair").unwrap().help.into());
}

#[test]
fn evodb_verify_argument_errors_match_core_codes_and_texts() {
    for sub in ["verify", "repair"] {
        argument_errors(sub);
    }
}

fn argument_errors(sub: &str) {
    let server = server_with(432, 1200);
    let unknown = "ab".repeat(32);

    let cases: &[(&str, i32, &str)] = &[
        (
            r#"["verify",0]"#,
            RPC_MISC_ERROR,
            "startBlock must be a block hash or chain height and not 0",
        ),
        (
            r#"["verify",1,0]"#,
            RPC_MISC_ERROR,
            "stopBlock must be a block hash or chain height and not 0",
        ),
        (
            r#"["verify",1201]"#,
            RPC_MISC_ERROR,
            "startBlock must be a block hash or chain height and not 1201",
        ),
        (
            r#"["verify",1,1201]"#,
            RPC_MISC_ERROR,
            "stopBlock must be a block hash or chain height and not 1201",
        ),
        (
            r#"["verify","notanumber"]"#,
            RPC_MISC_ERROR,
            "startBlock must be a block hash or chain height and not notanumber",
        ),
        (
            r#"["verify",1,"notanumber"]"#,
            RPC_MISC_ERROR,
            "stopBlock must be a block hash or chain height and not notanumber",
        ),
        (
            &format!(r#"["verify","{unknown}"]"#),
            RPC_INVALID_PARAMETER,
            "Start block not found in active chain",
        ),
        (
            &format!(r#"["verify",1,"{unknown}"]"#),
            RPC_INVALID_PARAMETER,
            "Stop block not found in active chain",
        ),
        (r#"["verify",500,400]"#, RPC_INVALID_PARAMETER, "stopBlock must be >= startBlock"),
        (
            r#"["verify",true]"#,
            RPC_TYPE_ERROR,
            "JSON value of type bool is not of expected type string",
        ),
        (
            r#"["verify",1,false]"#,
            RPC_TYPE_ERROR,
            "JSON value of type bool is not of expected type string",
        ),
    ];
    for &(params, code, message) in cases {
        let params = params.replace("verify", sub);
        let err = exec(&server, "evodb", &params).unwrap_err();
        assert_eq!(err.to_object(), RpcError::new(code, message).to_object(), "params={params}");
    }

    let short = server_with(432, 100);
    let err = exec(&short, "evodb", &format!(r#"["{sub}"]"#)).unwrap_err();
    assert_eq!(
        err.to_object(),
        RpcError::new(RPC_INTERNAL_ERROR, "Cannot find DIP0003 activation block").to_object()
    );
}
