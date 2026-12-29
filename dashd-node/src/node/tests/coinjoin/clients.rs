//! The wallets' mixing clients on an in-process node, over the fake wallets.

use dash_primitives::OutPoint;
use dashd_rpc::wallet::NodeMixing as _;
use dashd_wallet_api::fake::{FakeChain, FakeLoader, FakeWallet};
use dashd_wallet_api::{CreateOptions, ExtTable, WalletLoader as _, with_ops};

use super::*;
use crate::coinjoin::clients::Mixing;

/// A fake wallet that the node's clients follow.
pub(super) struct MixingWallet {
    pub mixing: Arc<Mixing>,
    pub loader: Arc<FakeLoader>,
}

impl MixingWallet {
    pub const NAME: &str = "mix";

    pub fn new(node: &Node) -> MixingWallet {
        let mixing = Arc::clone(node.wallets.as_ref().expect("on by default on regtest").mixing());
        let loader = FakeLoader::new(FakeChain::new());
        mixing.follow(&*loader);
        loader.create(Self::NAME, CreateOptions::default()).expect("a new name");
        MixingWallet {
            mixing,
            loader,
        }
    }

    pub fn wallet(&self) -> Arc<FakeWallet> {
        self.loader.fake(Self::NAME).expect("loaded")
    }

    fn pending(&self) -> usize {
        self.mixing.info(Self::NAME).pending_inputs
    }

    /// Waits for the clients' thread to have read the saved record.
    fn await_pending(&self) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while self.pending() == 0 {
            assert!(Instant::now() < deadline, "the minute task reached no client");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

/// Core's `std::map<COutPoint, int64_t>` of one coin, seen spent at `time`.
fn record(coin: &OutPoint, time: i64) -> Vec<u8> {
    let mut bytes = vec![1];
    coin.encode(&mut bytes);
    bytes.extend(time.to_le_bytes());
    bytes
}

/// The clients' minute task looks at the coins of finished sessions with mixing disabled and
/// without relay too, but not in shutdown. Their listener on V's signals comes with the first
/// wallet and goes with the last, any number of times.
// Core: coinjoin/walletman.cpp:121-138, :221-229 at v24.0.7
#[test]
fn the_minute_task_and_the_listener_follow_the_wallets() {
    const TABLE: ExtTable = ExtTable("cj_pending_obs");
    for argv in [&["-blocksonly", "-enablecoinjoin=0"][..], &[]] {
        let dir = tempfile::tempdir().unwrap();
        let (mut node, _, stderr) = start(dir.path(), argv);
        assert!(node.app_init_early() && node.app_init_main(), "{:?}", stderr.lock().unwrap());
        let signals = node.steps.chain().expect("step 7").signals().clone();
        let listeners = signals.listener_count();
        let mix = MixingWallet::new(&node);
        assert_eq!(signals.listener_count(), listeners + 1);

        let coin = OutPoint::new(TxHash::from([7; 32]), 1);
        with_ops(&*mix.wallet(), |ops| {
            ops.lock_coin(&coin, true)?;
            ops.ext_put(TABLE, TABLE.0.as_bytes(), &record(&coin, 0))
        })
        .expect("no write fails");
        let mut ticks = node.net.as_ref().expect("step 6 built it").coinjoin_ticks();
        mix.mixing.add_to(&mut ticks);
        assert_eq!(ticks.wallet.is_some(), argv.is_empty(), "the second needs relay");
        let minute = ticks.pending.expect("with wallets");
        minute(true);
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(mix.pending(), 0, "in shutdown");
        minute(false);
        mix.await_pending();

        mix.loader.create("other", CreateOptions::default()).expect("a new name");
        mix.loader.unload(mix.wallet(), None).expect("it is loaded");
        assert_eq!(signals.listener_count(), listeners + 1, "for the other one");
        mix.loader.unload(mix.loader.fake("other").expect("loaded"), None).expect("it is loaded");
        assert_eq!(signals.listener_count(), listeners);
        mix.loader.load(MixingWallet::NAME, None).expect("it is on disk");
        assert_eq!(signals.listener_count(), listeners + 1);
        minute(false);
        mix.await_pending();

        // The end of the node stops the mixing, of this wallet too.
        assert!(mix.mixing.start(MixingWallet::NAME));
        assert!(mix.mixing.is_mixing(MixingWallet::NAME));
        node.shutdown();
        assert!(!mix.mixing.is_mixing(MixingWallet::NAME));
        minute(false);
        assert_eq!(signals.listener_count(), 0, "a late task starts nothing");
    }
}
