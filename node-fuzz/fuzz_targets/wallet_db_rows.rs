//! `wallet_db_rows` (WL2a-11; a model target, DEC-59 Q1). Run only through `node-fuzz/run.sh`.
#![no_main]

node_fuzz::model_target!("wallet_db_rows");
