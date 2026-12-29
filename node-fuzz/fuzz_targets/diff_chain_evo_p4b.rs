//! `diff_chain_evo_p4b` (O2b-5 §6.2): `diff_chain_evo_s4` with the node's P4b planted (a failed
//! cycle base's quorum snapshots dropped), S4, `chain-evo1`. Built with the `planted` feature. Run
//! only through `node-fuzz/run.sh`, on a manager request.
#![no_main]

node_fuzz::l1_target!("diff_chain_evo_p4b");
