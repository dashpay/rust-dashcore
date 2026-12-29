//! BL-1045: `-maxtipage` reaches the chain's `IsInitialBlockDownload` and the peer logic, the one
//! value step 3 read.
// Core: v24.0.2 src/node/chainstatemanager_args.cpp:35, src/validation.cpp:1998,
// src/net_processing.cpp:6388, :6803

use super::txindex::started;

#[test]
fn maxtipage_reaches_the_chain_and_the_peer_logic() {
    let max = format!("-maxtipage={}", i64::MAX);
    let min = format!("-maxtipage={}", i64::MIN);
    let cases: [(&[&str], i64); 6] = [
        (&[], 6 * 60 * 60),
        (&["-maxtipage=60"], 60),
        (&["-maxtipage=0"], 0),
        (&["-maxtipage=-7"], -7),
        (&[&max], i64::MAX),
        (&[&min], i64::MIN),
    ];
    for (extra, age) in cases {
        let dir = tempfile::tempdir().unwrap();
        let argv = [extra, &["-listen=0", "-dnsseed=0", "-fixedseeds=0"]].concat();
        let mut node = started(dir.path(), &argv);
        let chain = node.steps.chain().unwrap();
        assert_eq!(chain.handle().reader().max_tip_age(), age, "{extra:?}");
        let opts = node.net.as_ref().unwrap().processor_options();
        assert_eq!(opts.max_tip_age, age, "{extra:?}");
        node.interrupt();
        node.shutdown();
    }
}
