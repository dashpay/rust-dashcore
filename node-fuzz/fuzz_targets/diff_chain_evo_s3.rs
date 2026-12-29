//! `diff_chain_evo_s3` (O2b-5 §6.2): Core and rdashd's `NodeSut` compared op by op on S3,
//! `chain-evo1`: the ProTx, credit, MNHF and coinbase ChainLock families. Built with the `chain-diff`
//! feature. Run only through `node-fuzz/run.sh`.
#![no_main]

node_fuzz::l1_target!("diff_chain_evo_s3");
