//! Which C callbacks each client event calls.

#[cfg(test)]
mod tests {
    use crate::events::FfiEventSink;
    use crate::*;
    use dash_spv::network::NetworkEvent;
    use dash_spv::{
        BroadcastResult, EventHandler, InitialSyncPhase, ManagerIdentifier, MnDiagnostic, SyncEvent,
    };
    use dashcore::ephemerealdata::chain_lock::ChainLock;
    use dashcore::ephemerealdata::instant_lock::InstantLock;
    use dashcore::{BlockHash, Transaction, Txid};
    use key_wallet::account::{AccountType, StandardAccountType};
    use key_wallet::managed_account::transaction_record::{
        TransactionDirection, TransactionRecord,
    };
    use key_wallet::transaction_checking::{TransactionContext, TransactionType};
    use key_wallet::ChildIndex;
    use key_wallet_ffi::managed_account::FFITransactionRecord;
    use key_wallet_ffi::types::FFIBalance;
    use key_wallet_manager::WalletEvent;
    use std::ffi::{c_char, c_void};
    use std::mem::discriminant;
    use std::sync::Mutex;

    type Names = Mutex<Vec<&'static str>>;

    /// Callbacks that log their own name.
    macro_rules! callbacks {
        ($($name:ident($($arg:ty),*);)*) => {
            $(extern "C" fn $name($(_: $arg,)* user_data: *mut c_void) {
                unsafe { &*(user_data as *const Names) }.lock().unwrap().push(stringify!($name));
            })*
        };
    }

    type Hash = *const [u8; 32];
    type Str = *const c_char;
    type Balances = *const FFIAccountBalance;
    type Records = *const FFITransactionRecord;
    type Addresses = *const FFIDerivedAddress;

    callbacks! {
        sync_start(FFIManagerId);
        block_headers_stored(u32);
        block_header_sync_complete(u32);
        filter_headers_stored(u32, u32, u32);
        filter_headers_sync_complete(u32);
        filters_stored(u32, u32);
        filters_sync_complete(u32);
        blocks_needed(*const FFIBlockNeeded, u32);
        block_processed(u32, Hash, u32, Hash, u32);
        masternode_state_updated(u32);
        chainlock_received(u32, Hash, *const [u8; 96], bool);
        instantlock_received(Hash, *const u8, usize, bool);
        manager_error(FFIManagerId, Str);
        sync_complete(u32, u32);
        transaction_broadcast_result(Hash, FFIBroadcastStatus, u32);
        peer_connected(Str);
        peer_disconnected(Str);
        peers_updated(u32, u32);
        transaction_detected(Str, Records, *const FFIBalance, Balances, u32, Addresses, u32);
        transaction_instant_locked(Str, Hash, *const u8, usize, *const FFIBalance, Balances, u32);
        transactions_swept(
            Str, Hash, usize, Hash, *const FFIOutPoint, usize, *const FFIBalance, Balances, u32
        );
        wallet_block_processed(
            Str, u32, Records, u32, Records, u32, Records, u32, *const FFIBalance, Balances, u32,
            Addresses, u32, u32, Hash, *const [u8; 96]
        );
        sync_height_advanced(Str, u32);
        chain_lock_processed(Str, u32, Hash, *const [u8; 96], *const FFIChainlockedTxid, u32);
        chain_truncated(
            Str, u32, Hash, usize, Hash, usize, *const FFIOutPoint, usize, *const FFIBalance,
            Balances, u32
        );
        chain_reorganized(u32, u32, u32);
        subscriber_stalled(*const *const c_char, u32);
        pinned_peer_failing(Str, u32, Str);
        sync_checkpoint(Str, u32, Hash, usize);
        chain_truncated_reset(Str, u32, bool);
        coverage_miss(u8, Hash, u32, bool, u32);
        initial_sync_phase(FFIInitialSyncPhase);
    }

    /// A sink with every table's callbacks set, each logging its name into `names`.
    fn sink(names: &Names) -> FfiEventSink {
        let user_data = names as *const Names as *mut c_void;
        let sink = FfiEventSink::new(FFIEventCallbacks {
            sync: FFISyncEventCallbacks {
                on_sync_start: Some(sync_start),
                on_block_headers_stored: Some(block_headers_stored),
                on_block_header_sync_complete: Some(block_header_sync_complete),
                on_filter_headers_stored: Some(filter_headers_stored),
                on_filter_headers_sync_complete: Some(filter_headers_sync_complete),
                on_filters_stored: Some(filters_stored),
                on_filters_sync_complete: Some(filters_sync_complete),
                on_blocks_needed: Some(blocks_needed),
                on_block_processed: Some(block_processed),
                on_masternode_state_updated: Some(masternode_state_updated),
                on_chainlock_received: Some(chainlock_received),
                on_instantlock_received: Some(instantlock_received),
                on_manager_error: Some(manager_error),
                on_sync_complete: Some(sync_complete),
                on_transaction_broadcast_result: Some(transaction_broadcast_result),
                user_data,
            },
            network: FFINetworkEventCallbacks {
                on_peer_connected: Some(peer_connected),
                on_peer_disconnected: Some(peer_disconnected),
                on_peers_updated: Some(peers_updated),
                user_data,
            },
            wallet: FFIWalletEventCallbacks {
                on_transaction_detected: Some(transaction_detected),
                on_transaction_instant_locked: Some(transaction_instant_locked),
                on_transactions_swept: Some(transactions_swept),
                on_block_processed: Some(wallet_block_processed),
                on_sync_height_advanced: Some(sync_height_advanced),
                on_chain_lock_processed: Some(chain_lock_processed),
                on_chain_truncated: Some(chain_truncated),
                user_data,
            },
            ..FFIEventCallbacks::default()
        });
        sink.set_ext(FFIExtEventCallbacks {
            user_data,
            on_chain_reorganized: Some(chain_reorganized),
            on_subscriber_stalled: Some(subscriber_stalled),
            on_pinned_peer_failing: Some(pinned_peer_failing),
            on_sync_checkpoint: Some(sync_checkpoint),
            on_chain_truncated_reset: Some(chain_truncated_reset),
            ..FFIExtEventCallbacks::default()
        });
        sink.set_masternode(FFIMasternodeEventCallbacks {
            on_coverage_miss: Some(coverage_miss),
            on_initial_sync_phase: Some(initial_sync_phase),
            user_data,
            ..FFIMasternodeEventCallbacks::default()
        });
        sink
    }

    /// Dispatches each of `events`, one per variant, and checks the callbacks it calls.
    fn check<E: std::fmt::Debug>(
        events: &[E],
        dispatch: impl Fn(&FfiEventSink, &E),
        expected: impl Fn(&E) -> &'static [&'static str],
    ) {
        let names = Names::default();
        let sink = sink(&names);
        for event in events {
            dispatch(&sink, event);
            let called = std::mem::take(&mut *names.lock().unwrap());
            assert_eq!(called, expected(event), "{event:?}");
        }
    }

    fn sync_events() -> Vec<SyncEvent> {
        vec![
            SyncEvent::SyncStart {
                identifier: ManagerIdentifier::BlockHeader,
            },
            SyncEvent::BlockHeadersStored {
                tip_height: 1,
            },
            SyncEvent::BlockHeaderSyncComplete {
                tip_height: 1,
                connection_epoch: 0,
            },
            SyncEvent::ChainReorganized {
                fork_height: 1,
                disconnected: 1,
                connected: 2,
            },
            SyncEvent::FilterHeadersStored {
                start_height: 1,
                end_height: 2,
                tip_height: 2,
            },
            SyncEvent::FilterHeadersSyncComplete {
                tip_height: 1,
            },
            SyncEvent::FiltersStored {
                start_height: 1,
                end_height: 2,
            },
            SyncEvent::FiltersSyncComplete {
                tip_height: 1,
            },
            SyncEvent::BlocksNeeded {
                blocks: Default::default(),
                scan: 0,
            },
            SyncEvent::BlockProcessed {
                block_hash: BlockHash::all_zeros(),
                height: 1,
                wallets: Default::default(),
                new_scripts: Default::default(),
                confirmed_txids: Vec::new(),
                scan: 0,
            },
            SyncEvent::MasternodeStateUpdated {
                height: 1,
            },
            SyncEvent::ManagerError {
                manager: ManagerIdentifier::BlockHeader,
                error: "an error".into(),
            },
            SyncEvent::ChainLockReceived {
                chain_lock: ChainLock::dummy(1),
                validated: true,
            },
            SyncEvent::InstantLockReceived {
                instant_lock: InstantLock::default(),
                validated: true,
            },
            SyncEvent::TransactionBroadcastResult {
                txid: Txid::all_zeros(),
                result: BroadcastResult::Uncertain,
            },
            SyncEvent::Reanchored {
                from_height: 2,
                to_height: 1,
            },
            SyncEvent::SyncComplete {
                header_tip: 1,
                cycle: 0,
            },
            SyncEvent::MasternodeDiagnostic(MnDiagnostic::InitialSyncPhase {
                phase: InitialSyncPhase::Candidate,
            }),
        ]
    }

    /// The match has no wildcard, so a new variant fails to compile until it is mapped here.
    fn sync_calls(event: &SyncEvent) -> &'static [&'static str] {
        match event {
            SyncEvent::SyncStart {
                ..
            } => &["sync_start"],
            SyncEvent::BlockHeadersStored {
                ..
            } => &["block_headers_stored"],
            SyncEvent::BlockHeaderSyncComplete {
                ..
            } => &["block_header_sync_complete"],
            SyncEvent::ChainReorganized {
                ..
            } => &["chain_reorganized"],
            SyncEvent::FilterHeadersStored {
                ..
            } => &["filter_headers_stored"],
            SyncEvent::FilterHeadersSyncComplete {
                ..
            } => &["filter_headers_sync_complete"],
            SyncEvent::FiltersStored {
                ..
            } => &["filters_stored"],
            SyncEvent::FiltersSyncComplete {
                ..
            } => &["filters_sync_complete"],
            SyncEvent::BlocksNeeded {
                ..
            } => &["blocks_needed"],
            SyncEvent::BlockProcessed {
                ..
            } => &["block_processed"],
            SyncEvent::MasternodeStateUpdated {
                ..
            } => &["masternode_state_updated"],
            SyncEvent::ManagerError {
                ..
            } => &["manager_error"],
            SyncEvent::ChainLockReceived {
                ..
            } => &["chainlock_received"],
            SyncEvent::InstantLockReceived {
                ..
            } => &["instantlock_received"],
            SyncEvent::TransactionBroadcastResult {
                ..
            } => &["transaction_broadcast_result"],
            SyncEvent::Reanchored {
                ..
            } => &[],
            SyncEvent::SyncComplete {
                ..
            } => &["sync_complete"],
            SyncEvent::MasternodeDiagnostic(MnDiagnostic::CoverageMiss {
                ..
            }) => &["coverage_miss"],
            SyncEvent::MasternodeDiagnostic(MnDiagnostic::InitialSyncPhase {
                ..
            }) => &["initial_sync_phase"],
        }
    }

    fn network_events() -> Vec<NetworkEvent> {
        let addr = "127.0.0.1:19899".parse().unwrap();
        vec![
            NetworkEvent::PeersUpdated {
                addresses: vec![addr],
                best_height: 1,
            },
            NetworkEvent::PeerConnected(addr),
            NetworkEvent::PeerDisconnected(addr),
            NetworkEvent::SubscriberStalled {
                kinds: Vec::new(),
            },
            NetworkEvent::PinnedPeerFailing {
                addr,
                failures: 3,
                last: "refused".into(),
            },
        ]
    }

    fn network_calls(event: &NetworkEvent) -> &'static [&'static str] {
        match event {
            NetworkEvent::PeersUpdated {
                ..
            } => &["peers_updated"],
            NetworkEvent::PeerConnected(_) => &["peer_connected"],
            NetworkEvent::PeerDisconnected(_) => &["peer_disconnected"],
            NetworkEvent::SubscriberStalled {
                ..
            } => &["subscriber_stalled"],
            NetworkEvent::PinnedPeerFailing {
                ..
            } => &["pinned_peer_failing"],
        }
    }

    fn wallet_events() -> Vec<WalletEvent> {
        let wallet_id = [1; 32];
        let record = TransactionRecord::new(
            Transaction::dummy_empty(),
            AccountType::Standard {
                index: ChildIndex::ZERO,
                standard_account_type: StandardAccountType::BIP44Account,
            },
            TransactionContext::Mempool,
            TransactionType::Standard,
            TransactionDirection::Incoming,
            Vec::new(),
            Vec::new(),
            0,
        );
        vec![
            WalletEvent::TransactionDetected {
                wallet_id,
                record: Box::new(record),
                balance: Default::default(),
                account_balances: Default::default(),
                addresses_derived: Vec::new(),
                locked_outpoints: Vec::new(),
            },
            WalletEvent::TransactionInstantLocked {
                wallet_id,
                txid: Txid::all_zeros(),
                instant_lock: InstantLock::default(),
                balance: Default::default(),
                account_balances: Default::default(),
            },
            WalletEvent::TransactionsSwept {
                wallet_id,
                txids: vec![Txid::all_zeros()],
                superseded_by: Txid::all_zeros(),
                winner_block: None,
                released_outpoints: Vec::new(),
                balance: Default::default(),
                account_balances: Default::default(),
            },
            WalletEvent::ChainTruncated {
                wallet_id,
                height: 1,
                txids: Vec::new(),
                unconfirmed_txids: Vec::new(),
                restored_outpoints: Vec::new(),
                reset: false,
                balance: Default::default(),
                account_balances: Default::default(),
            },
            WalletEvent::BlockProcessed {
                wallet_id,
                height: 1,
                chain_lock: None,
                inserted: Vec::new(),
                updated: Vec::new(),
                matured: Vec::new(),
                balance: Default::default(),
                account_balances: Default::default(),
                addresses_derived: Vec::new(),
                locked_outpoints: Vec::new(),
            },
            WalletEvent::SyncHeightAdvanced {
                wallet_id,
                height: 1,
                locator: Vec::new(),
            },
            WalletEvent::ChainLockProcessed {
                wallet_id,
                chain_lock: ChainLock::dummy(1),
                locked_transactions: Default::default(),
            },
        ]
    }

    fn wallet_calls(event: &WalletEvent) -> &'static [&'static str] {
        match event {
            WalletEvent::TransactionDetected {
                ..
            } => &["transaction_detected"],
            WalletEvent::TransactionInstantLocked {
                ..
            } => &["transaction_instant_locked"],
            WalletEvent::TransactionsSwept {
                ..
            } => &["transactions_swept"],
            WalletEvent::ChainTruncated {
                ..
            } => &["chain_truncated", "chain_truncated_reset"],
            WalletEvent::BlockProcessed {
                ..
            } => &["wallet_block_processed"],
            WalletEvent::SyncHeightAdvanced {
                ..
            } => &["sync_height_advanced", "sync_checkpoint"],
            WalletEvent::ChainLockProcessed {
                ..
            } => &["chain_lock_processed"],
        }
    }

    #[test]
    fn events_rs_maps_every_variant() {
        let sync = sync_events();
        for (i, event) in sync.iter().enumerate() {
            assert!(!sync[..i].iter().any(|e| discriminant(e) == discriminant(event)), "{event:?}");
        }
        check(&sync, |s, e| s.on_sync_event(e), sync_calls);
        check(&network_events(), |s, e| s.on_network_event(e), network_calls);
        check(&wallet_events(), |s, e| s.on_wallet_event(e), wallet_calls);
    }
}
