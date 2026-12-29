//! `diff_chain_evo_is` (O2b-5 §6.2): Core and rdashd's `NodeSut` compared op by op on S3is,
//! `chain-is1`: the InstantSend family's ISLOCK steps. Built with the `chain-diff` feature. Run
//! only through `node-fuzz/run.sh`.
#![no_main]

node_fuzz::l1_target!("diff_chain_evo_is");
