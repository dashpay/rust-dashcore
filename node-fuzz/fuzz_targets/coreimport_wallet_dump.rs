//! `coreimport_wallet_dump` (dash-coreimport; a model target, WL3). Run only through `node-fuzz/run.sh`.
#![no_main]

node_fuzz::model_target!("coreimport_wallet_dump");
