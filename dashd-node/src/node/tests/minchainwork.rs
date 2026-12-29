//! BL-1303: `-minimumchainwork` reaches the chain, whose initial block download lasts until the
//! active tip has that work.
// Core: v24.0.7 src/node/chainstatemanager_args.cpp, src/validation.cpp:2012, :6821

use dash_chain::Work;

use super::txindex::started;

#[test]
fn minimumchainwork_reaches_the_chain() {
    let past_64 = format!("-minimumchainwork=0x{}", "12".repeat(33));
    let all = Work::from_bendian([0x12; 32]);
    let cases: [(&[&str], Work); 4] = [
        (&[], Work::default()),
        (&["-minimumchainwork=0x65"], Work::from_u64(0x65)),
        (&["-minimumchainwork=ABCDEF0"], Work::from_u64(0xabc_def0)),
        (&[&past_64], all),
    ];
    for (extra, work) in cases {
        let dir = tempfile::tempdir().unwrap();
        let argv = [extra, &["-listen=0", "-dnsseed=0", "-fixedseeds=0"]].concat();
        let mut node = started(dir.path(), &argv);
        let chain = node.steps.chain().unwrap();
        assert_eq!(chain.handle().reader().min_chain_work(), work, "{extra:?}");
        node.interrupt();
        node.shutdown();
    }
}
