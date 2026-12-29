//! `diff_chain_evo_s5` (O2b-5 §6.2): `diff_chain_evo_s3` on S5, the V24 activation edge, `chain-evo1`.
//! Built with the `chain-diff` feature. Run only through `node-fuzz/run.sh`.
#![no_main]

node_fuzz::l1_target!("diff_chain_evo_s5");
