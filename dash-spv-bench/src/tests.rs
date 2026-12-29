use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};

use dash_spv::network::NetworkEvent;
use dash_spv::test_utils::{test_socket_address, MockNetworkManager};
use dash_spv::{FailStopCause, FailStopSource, SyncEvent};
use key_wallet::wallet::managed_wallet_info::transaction_building::AccountTypePreference;
use key_wallet::ChildIndex;
use key_wallet_manager::WalletEvent;

use super::*;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const TPUB_ACCOUNT_0: &str = "tpubDC5FSnBiZDMmhiuCmWAYsLwgLYrrT9rAqvTySfuCCrgsWz8wxMXUS9Tb9iVMvcRbvFcAHGkMD5Kx8koh4GquNGNTfohfk7pgjhaPCdXpoba";

#[test]
fn mobile_runtime_matches_the_ffi() {
    assert_eq!(MOBILE_WORKER_THREADS, dash_spv_ffi::MOBILE_WORKER_THREADS);
    assert_eq!(MOBILE_MAX_BLOCKING_THREADS, dash_spv_ffi::MOBILE_MAX_BLOCKING_THREADS);
}

#[test]
fn mobile_runtime_has_the_mobile_threads() {
    let runtime = runtime(true).unwrap();
    assert_eq!(runtime.metrics().num_workers(), MOBILE_WORKER_THREADS);

    let started = Arc::new(AtomicUsize::new(0));
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let gate = Arc::new(std::sync::Mutex::new(gate));
    for _ in 0..=MOBILE_MAX_BLOCKING_THREADS {
        let (started, gate) = (started.clone(), gate.clone());
        runtime.spawn_blocking(move || {
            started.fetch_add(1, Ordering::SeqCst);
            let _ = gate.lock().unwrap().recv();
        });
    }
    while started.load(Ordering::SeqCst) < MOBILE_MAX_BLOCKING_THREADS {
        std::thread::yield_now();
    }
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(started.load(Ordering::SeqCst), MOBILE_MAX_BLOCKING_THREADS);
    drop(release);
}

#[test]
fn storage_is_emptied_unless_kept() {
    let root = tempfile::tempdir().unwrap();
    let (dir, out) = (root.path().join("store"), root.path().join("out"));
    let open = |dir: Option<&PathBuf>, output: Option<&PathBuf>, keep, no_network| {
        storage_dir(dir.cloned(), output.map(PathBuf::as_path), keep, no_network)
    };
    assert!(open(None, Some(&out), true, false).is_err());
    assert!(open(Some(&dir), Some(&out), true, false).is_err(), "kept a missing directory");
    assert!(!dir.exists());

    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("row"), "x").unwrap();
    let error = |keep, no_network| {
        open(Some(&dir), None, keep, no_network).err().map(|e| e.to_string()).unwrap_or_default()
    };
    assert!(error(false, true).contains("requires BENCH_STORAGE_KEEP=1"), "{}", error(false, true));
    assert!(error(true, true).contains("requires BENCH_OUTPUT_DIR"), "{}", error(true, true));
    assert_eq!(open(Some(&dir), Some(&out), true, true).unwrap().0, dir);
    assert!(dir.join("row").exists(), "a kept store lost its files");

    assert_eq!(open(Some(&dir), None, false, false).unwrap().0, dir);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
}

#[test]
fn only_a_remote_mode_with_a_network_looks_for_peers() {
    let peer = [test_socket_address(1)];
    for mode in ["local", "testnet", "mainnet", "regtest"] {
        let config = client_config(mode, &[], true).unwrap();
        assert!(config.restrict_to_configured_peers, "{mode} without a network finds peers");
        assert!(config.peers.is_empty());
        assert!(client_config(mode, &peer, true).is_err(), "{mode}: a peer without a network");

        let config = client_config(mode, &peer, false).unwrap();
        assert!(config.restrict_to_configured_peers);
        assert_eq!(config.peers, peer);
        assert_eq!(config.enable_masternodes, mode != "regtest");
    }
    for mode in ["testnet", "mainnet"] {
        assert!(!client_config(mode, &[], false).unwrap().restrict_to_configured_peers);
    }
    for mode in ["local", "regtest", "signet"] {
        assert!(client_config(mode, &[], false).is_err(), "{mode}");
    }
}

/// A client on `config` and a mock network with `connected` peers, over an empty store in `dir`.
async fn mock_client(
    config: ClientConfig,
    dir: &Path,
    connected: u32,
) -> (DashSpvClient<Wallets, MockNetworkManager>, Arc<BenchEventHandler>) {
    let config = config.with_storage_path(dir.join("store"));
    let network = MockNetworkManager::new();
    network.set_connected(connected);
    let wallet = Arc::new(RwLock::new(Wallets::new(config.network)));
    let handler = handler();
    let handlers = vec![handler.clone() as Arc<dyn EventHandler>];
    (DashSpvClient::new(config, network, wallet, handlers).await.unwrap(), handler)
}

/// A store has no tip before its first run, which gives testnet's a checkpoint's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_no_network_wallet_is_born_at_the_tip() {
    let dir = tempfile::tempdir().unwrap();
    let config = client_config("testnet", &[], true).unwrap();
    let (client, _) = mock_client(config, dir.path(), 0).await;
    let lines = [MNEMONIC.to_string()];
    let error = add_wallets_at_tip(&client, &lines).await.unwrap_err().to_string();
    assert!(error.contains("needs a synced store"), "{error}");
    client.run().await.unwrap();
    client.stop().await;
    let (tip, ids) = add_wallets_at_tip(&client, &lines).await.unwrap();
    assert!(tip.height() > 0);
    let births: Vec<_> = {
        let wallets = client.wallet().read().await;
        ids.iter().map(|id| wallets.get_wallet_info(id).unwrap().birth_height()).collect()
    };
    assert_eq!(births, [tip.height()]);
}

/// The first receive addresses of the wallets `lines` give.
fn addresses(lines: &[&str]) -> Vec<String> {
    let mut manager = Wallets::new(Network::Regtest);
    let lines: Vec<_> = lines.iter().map(|line| line.to_string()).collect();
    let ids = add_wallets(&mut manager, &lines, 7).unwrap();
    let first = |id| {
        assert_eq!(manager.get_wallet_info(id).unwrap().birth_height(), 7);
        manager
            .next_receive_address(id, ChildIndex::ZERO, AccountTypePreference::BIP44, false)
            .unwrap()
    };
    ids.iter().map(first).map(|address| address.to_string()).collect()
}

/// A mnemonic and its account-0 key (key-wallet-manager's import test) give one address.
#[test]
fn a_wallet_line_is_an_xpub_or_a_mnemonic() {
    let found = addresses(&[MNEMONIC, TPUB_ACCOUNT_0]);
    assert_eq!(found.len(), 2);
    assert_eq!(found[0], found[1]);

    let mut mainnet = Wallets::new(Network::Mainnet);
    let error = add_wallets(&mut mainnet, &[TPUB_ACCOUNT_0.to_string()], 0).unwrap_err();
    assert!(error.to_string().contains("wallet from xpub"), "{error}");
}

fn handler() -> Arc<BenchEventHandler> {
    Arc::new(BenchEventHandler::new(Arc::new(Dashboard::new())))
}

/// The idle window of a client that keeps `connected` peers, with no other activity.
async fn idle_with(connected: u32) -> IdleWindow {
    let dir = tempfile::tempdir().unwrap();
    let (client, handler) = mock_client(ClientConfig::regtest(), dir.path(), connected).await;
    client.run().await.unwrap();
    let seen = idle(&client, &handler, Duration::from_millis(100)).await;
    client.stop().await;
    seen
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connected_peer_fails_a_no_network_run() {
    idle_with(0).await.check().unwrap();
    let error = idle_with(1).await.check().unwrap_err().to_string();
    assert!(error.contains("idle_connected:             1"), "{error}");
}

#[test]
fn a_connection_that_left_or_a_client_error_fails_a_no_network_run() {
    let seen = handler();
    seen.on_network_event(&NetworkEvent::PeerDisconnected(test_socket_address(1)));
    seen.idle_window(0).check().unwrap();
    seen.on_network_event(&NetworkEvent::PeerConnected(test_socket_address(1)));
    let error = seen.idle_window(0).check().unwrap_err().to_string();
    assert!(error.contains("idle_peer_connected_events: 1"), "{error}");

    let failed = handler();
    failed.on_error("the sync loop ended");
    let error = failed.idle_window(0).check().unwrap_err().to_string();
    assert!(error.contains("the sync loop ended"), "{error}");

    let stopped = handler();
    stopped.on_fail_stop(&FailStopCause::new(FailStopSource::Storage, "disk full"));
    let error = stopped.idle_window(0).check().unwrap_err().to_string();
    assert!(error.contains("disk full"), "{error}");
}

#[test]
fn a_wallet_scan_fails_a_no_network_run() {
    let wallet_id = WalletId::default();
    let advanced = WalletEvent::SyncHeightAdvanced {
        wallet_id,
        height: 7,
        locator: vec![],
    };
    let processed = WalletEvent::BlockProcessed {
        wallet_id,
        height: 7,
        chain_lock: None,
        inserted: vec![],
        updated: vec![],
        matured: vec![],
        balance: Default::default(),
        account_balances: Default::default(),
        addresses_derived: vec![],
        locked_outpoints: vec![],
    };
    for event in [advanced, processed] {
        let handler = handler();
        handler.on_wallet_event(&event);
        let error = handler.idle_window(0).check().unwrap_err().to_string();
        assert!(error.contains("idle_wallet_scan_events:    1"), "{error}");
    }
}

/// The summary has each stage's first completion, with the height it completed at.
#[test]
fn a_summary_names_the_heights_its_stages_reached() {
    let handler = handler();
    for tip_height in [5, 9] {
        handler.on_sync_event(&SyncEvent::BlockHeaderSyncComplete {
            tip_height,
            connection_epoch: 0,
        });
        handler.on_sync_event(&SyncEvent::FiltersSyncComplete {
            tip_height: tip_height + 1,
        });
        handler.on_sync_event(&SyncEvent::SyncComplete {
            header_tip: tip_height + 2,
            cycle: 0,
        });
    }
    let summary = handler.snapshot().to_string();
    for line in [
        "block_headers_height:  5",
        "filter_headers_height: -",
        "filters_height:        6",
        "sync_height:           7",
    ] {
        assert!(summary.lines().any(|found| found == line), "no {line:?} in\n{summary}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_error_in_the_idle_time_is_in_the_summary() {
    let handler = handler();
    let (_, rss_kb) = synced(&handler, Duration::from_secs(30)).await;
    assert_eq!(rss_kb, None, "an unfinished sync gave an RSS");
    handler.on_sync_event(&SyncEvent::SyncComplete {
        header_tip: 7,
        cycle: 0,
    });
    let window = Duration::from_secs(30);
    let ((metrics, rss_kb), ()) = tokio::join!(synced(&handler, window), async {
        tokio::time::sleep(window / 2).await;
        handler.on_error("the sync loop ended");
    });
    assert!(metrics.to_string().contains("the sync loop ended"), "{metrics}");
    assert_eq!(rss_kb.is_some(), cfg!(target_os = "linux"));
}

#[test]
fn wallet_synced_ms_is_the_first_time_the_last_height_was_reached() {
    let handler = handler();
    let advance = |height| {
        handler.on_wallet_event(&WalletEvent::SyncHeightAdvanced {
            wallet_id: WalletId::default(),
            height,
            locator: vec![],
        });
    };

    assert_eq!(handler.wallet_synced_ms(5), None);
    advance(5);
    let at_5 = handler.wallet_synced_ms(5).expect("height 5 recorded");
    std::thread::sleep(Duration::from_millis(20));
    advance(9);
    let first_at_9 = handler.wallet_synced_ms(9).expect("height 9 recorded");
    assert!(first_at_9 > at_5, "height advance must move wallet_synced_ms: {at_5} -> {first_at_9}");
    std::thread::sleep(Duration::from_millis(20));
    advance(9);
    assert_eq!(
        handler.wallet_synced_ms(9),
        Some(first_at_9),
        "later event at the same height moved wallet_synced_ms"
    );
    assert_eq!(handler.wallet_synced_ms(10), None, "mismatched height must return None");
}
