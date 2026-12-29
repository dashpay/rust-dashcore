//! `diff_chain_evo_s4` (O2b-5 §6.2): Core and rdashd's `NodeSut` compared op by op on S4,
//! `chain-evo1`: the rotated quorums' cycle bases. Built with the `chain-diff` feature. Run only
//! through `node-fuzz/run.sh`.
#![no_main]

node_fuzz::l1_target!("diff_chain_evo_s4");
