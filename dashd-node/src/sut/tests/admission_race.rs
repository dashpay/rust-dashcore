//! Admissions racing new blocks on a running node (BL-1475): an admission that changes no view
//! publishes none, and nobody misses a block for it.

use std::collections::BTreeSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dash_consensus::{BlockId, TxRef};
use dashd_chainstate::chain::{ChainViewHandle, Cont, ValidationInterface};
use dashd_mempool::api::MempoolHandle as _;

use super::mp1a9::{PAID, assert_valid, spend_to};
use super::*;

/// The tips, blocks and transactions a listener hears of, in order.
struct Heard {
    view: ChainViewHandle,
    tips: Mutex<Vec<u32>>,
    blocks: Mutex<Vec<u32>>,
    txs: Mutex<Vec<TxHash>>,
}

impl Heard {
    /// `id`'s height, which the published view has reached by now.
    fn published(&self, id: BlockId) -> u32 {
        let height = self.view.entry(id).expect("known").height;
        assert!(self.view.view().snap.tip.tip_height >= height, "a signal ahead of its view");
        height
    }
}

impl ValidationInterface for Heard {
    fn updated_block_tip(&self, new: BlockId, _: Option<BlockId>, _: bool) {
        self.tips.lock().unwrap().push(self.published(new));
    }

    fn block_connected(&self, _: &Arc<dash_consensus::Block>, id: BlockId) -> Cont {
        self.blocks.lock().unwrap().push(self.published(id));
        Cont::Done
    }

    fn transaction_added_to_mempool(&self, tx: &TxRef, _: i64, _: u64) {
        self.txs.lock().unwrap().push(tx.txid());
    }
}

/// While two submitters race a chain of blocks, every block reaches the listeners in order,
/// `waitfornewblock`, `waitforblockheight` and `-blocknotify`, and every caller finds the view of
/// its own block published once it hears. After the race an admission leaves the view alone.
#[test]
fn blocks_racing_admissions_reach_every_reader() {
    const READY: u32 = 160;
    const BLOCKS: u32 = 60;
    const SUBMITTERS: usize = 2;
    const EACH: usize = 30;
    const AFTER: usize = 10;
    let p = crate::p2p::amb::regtest();
    let genesis = dashd_chainstate::chain::genesis_block(&p);
    let t0 = genesis.header().time();
    let mut blocks = vec![genesis];
    for h in 1..=READY + BLOCKS {
        let prev = blocks.last().unwrap().header();
        blocks.push(mine(&p, prev, h, t0 + h, &[(PAID, &[0x51])], vec![]));
    }
    let dir = tempfile::tempdir().unwrap();
    let notified = dir.path().join("notified");
    let mocktime = format!("-mocktime={}", t0 + READY + BLOCKS + 60);
    let notify = format!("-blocknotify=echo %s >> {}", notified.display());
    let node = crate::p2p::amb::node(
        dir.path(),
        &["-blocksonly=0", "-acceptnonstdtxn=1", "-connect=0", &mocktime, &notify],
    );
    let chain = node.chain().expect("V runs");
    let v = chain.handle().clone();
    let connect = |block: &Arc<dash_consensus::Block>| {
        let result = v.process_block(Arc::clone(block), true, None, true).recv();
        assert!(result.expect("V replied").state.is_valid());
    };
    blocks[1..=READY as usize].iter().for_each(connect);
    chain.signals().sync(&mut dashd_chainstate::chain::Blocking).expect("the signals thread runs");
    let heard = Arc::new(Heard {
        view: v.view_handle(),
        tips: Mutex::default(),
        blocks: Mutex::default(),
        txs: Mutex::default(),
    });
    let listener: Arc<dyn ValidationInterface> = Arc::clone(&heard) as _;
    chain.signals().register(Arc::clone(&listener));
    let table = crate::rpc::command_table(
        &p,
        &Arc::new(Logger::new()),
        &Arc::default(),
        &node.clock,
        (true, &crate::scheduler::Scheduler::new()),
        &node.rpc_chain(),
        &node.rpc_net(),
        &Arc::default(),
        &Arc::default(),
        Default::default(),
        std::env::temp_dir(),
    );
    table.start();
    table.set_warmup_finished();
    let wait = |method: &str, params: &str| {
        let reply = crate::chain::tests::rpc(&table, method, params).expect("answers");
        let height = reply.split_once(r#""height":"#).expect("a height").1;
        height.trim_end_matches('}').parse::<u32>().expect("a number")
    };

    let last = READY + BLOCKS;
    let pool = node.mempool().expect("step 7 built it").pool();
    let txs: Vec<TxRef> = blocks[1..=SUBMITTERS * EACH + AFTER]
        .iter()
        .map(|block| spend_to(block, &[0x51; 40]))
        .collect();
    let submitted = AtomicUsize::new(0);
    let admit = |tx: &TxRef| {
        assert_valid(&pool.accept_async(tx.clone(), None).recv().expect("admitted"));
    };
    let (racing, after) = txs.split_at(SUBMITTERS * EACH);
    std::thread::scope(|scope| {
        for mine in racing.chunks(EACH) {
            let (submitted, admit) = (&submitted, &admit);
            scope.spawn(move || {
                for tx in mine {
                    submitted.fetch_add(1, Ordering::SeqCst);
                    admit(tx);
                }
            });
        }
        let (submitted, view) = (&submitted, &heard.view);
        let (blocks, connect, wait) = (&blocks, &connect, &wait);
        scope.spawn(move || {
            for (n, block) in blocks[READY as usize + 1..].iter().enumerate() {
                while submitted.load(Ordering::SeqCst) < (n + 1).min(SUBMITTERS * EACH) {
                    std::thread::yield_now();
                }
                connect(block);
                let height = READY + n as u32 + 1;
                assert_eq!(view.view().snap.tip.tip_height, height, "published to its caller");
            }
        });
        scope.spawn(move || {
            for height in READY + 1..=last {
                assert!(wait("waitforblockheight", &format!("[{height}, 60000]")) >= height);
            }
        });
        scope.spawn(move || {
            let mut seen = READY;
            while seen < last {
                let height = wait("waitfornewblock", "[2000]");
                assert!(height >= seen, "{height} after {seen}");
                seen = height;
            }
        });
    });

    let left_alone = |tx| {
        let before = heard.view.view();
        admit(tx);
        Arc::ptr_eq(&before, &heard.view.view())
    };
    let kept = after.iter().filter(|tx| left_alone(tx)).count();
    assert_ne!(kept, 0, "every admission published a view");

    chain.signals().sync(&mut dashd_chainstate::chain::Blocking).expect("the signals thread runs");
    chain.signals().unregister(&listener);
    let expected: Vec<u32> = (READY + 1..=last).collect();
    assert_eq!(*heard.tips.lock().unwrap(), expected);
    assert_eq!(*heard.blocks.lock().unwrap(), expected);
    let txids = |txs: Vec<TxHash>| {
        assert_eq!(txs.len(), SUBMITTERS * EACH + AFTER);
        txs.into_iter().collect::<BTreeSet<_>>()
    };
    assert_eq!(
        txids(heard.txs.lock().unwrap().clone()),
        txids(txs.iter().map(|tx| tx.txid()).collect())
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    for block in &blocks[READY as usize + 1..] {
        let hash = block.header().hash().to_string();
        while !std::fs::read_to_string(&notified).unwrap_or_default().contains(&hash) {
            assert!(Instant::now() < deadline, "no notification of {hash}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    table.interrupt();
}
