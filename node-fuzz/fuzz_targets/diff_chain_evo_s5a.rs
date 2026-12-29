//! `diff_chain_evo_s5a` (O2b-5 §6.2): `diff_chain_evo_s3` on S5a, the V24 lock-in edge, `chain-evo1`.
//! Built with the `chain-diff` feature. Run only through `node-fuzz/run.sh`.
#![no_main]

node_fuzz::l1_target!("diff_chain_evo_s5a");
