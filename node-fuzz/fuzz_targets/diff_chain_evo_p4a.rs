//! `diff_chain_evo_p4a` (O2b-5 §6.2): `diff_chain_evo_s3` with the node's P4a planted (one block's new
//! registrations given internal ids in txid order), S3, `chain-evo1`. Built with the `planted`
//! feature. Run only through `node-fuzz/run.sh`, on a manager request.
#![no_main]

node_fuzz::l1_target!("diff_chain_evo_p4a");
