use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;

use dashcore::blockdata::constants::genesis_block;
use dashcore::consensus::{deserialize, serialize};
use dashcore::network::message_headers2::{CompressionState, Headers2Message};
use dashcore::{Network, TxIn, TxOut};

use super::*;
use crate::network::router::tests::router;
use crate::network::{Inbound, MessageType, NetworkManager, SubCap};

struct Counting;
thread_local! { static FREED: Cell<Option<usize>> = const { Cell::new(None) }; }

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let _ = FREED.try_with(|total| {
            if let Some(bytes) = total.get() {
                total.set(Some(bytes + layout.size()));
            }
        });
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn assert_bound(msg: Arc<InboundMessage>) {
    assert_eq!(Arc::strong_count(&msg), 1);
    let kind = msg.cmd();
    let bound = msg.retained_bytes().expect("a subscribed kind");
    FREED.set(Some(0));
    drop(msg);
    let actual = FREED.replace(None).unwrap();
    assert!(actual > 0 && actual <= bound, "{kind}: heap {actual}, bound {bound}");
}

fn fixture_diff() -> MnListDiff {
    deserialize(include_bytes!(
        "../../../../dash/tests/data/test_DML_diffs/core_wire/mnlistdiff_2227096_2240504.bin"
    ))
    .unwrap()
}

#[test]
fn retained_bytes_bounds_heap() {
    let mut block = genesis_block(Network::Regtest);
    let mut tx = block.txdata.pop().unwrap();
    tx.input = vec![TxIn::default(); 1000];
    tx.output = vec![
        TxOut {
            value: 0,
            script_pubkey: Default::default()
        };
        1000
    ];
    block.txdata.push(tx);
    let block = deserialize(&serialize(&block)).unwrap();
    assert_bound(Arc::new(NetworkMessage::Block(block).into()));

    let mut header = genesis_block(Network::Regtest).header;
    let mut state = CompressionState::default();
    let headers = Headers2Message::new(
        (0..8000)
            .map(|_| {
                let compressed = state.compress(&header);
                header.prev_blockhash = header.block_hash();
                compressed
            })
            .collect(),
    );
    let decoded: Headers2Message = deserialize(&serialize(&headers)).unwrap();
    let headers = Arc::new(InboundMessage::decompressed(&decoded).unwrap());
    let budget = SubCap::for_kind(MessageType::Headers).bytes.get();
    assert!(2 * headers.retained_bytes().unwrap() <= budget, "two full replies fit");
    assert_bound(headers);

    let mut d = fixture_diff();
    d.new_masternodes = vec![d.new_masternodes[0].clone(); 1024];
    let d = deserialize(&serialize(&d)).unwrap();
    assert_bound(Arc::new(NetworkMessage::MnListDiff(Box::new(d)).into()));
    let qr = deserialize(include_bytes!(
        "../../../../dash/tests/data/test_DML_diffs/core_wire/qrinfo_2240504.bin"
    ))
    .unwrap();
    assert_bound(Arc::new(NetworkMessage::QRInfo(Box::new(qr)).into()));
}

#[tokio::test]
async fn local_cleared_witness_fits_the_heap_charge() {
    let net = router();
    let mut sub = net.subscribe(&[MessageType::Tx], SubCap::for_kind(MessageType::Tx));
    let mut tx = genesis_block(Network::Regtest).txdata.remove(0);
    tx.input[0].witness.push(vec![0; 65536]);
    tx.input[0].witness.clear();
    assert!(net.dispatch_local(NetworkMessage::Tx(Box::new(tx))));
    let Some(Inbound::Message {
        msg,
        ..
    }) = sub.recv().await
    else {
        panic!("expected tx")
    };
    net.stop().await;
    assert_bound(msg);
}

#[tokio::test]
async fn local_round_trip_keeps_tx_and_quorum_commitment() {
    let net = router();
    let mut sub = net.subscribe(&[MessageType::Tx], SubCap::for_kind(MessageType::Tx));
    let mut tx = genesis_block(Network::Regtest).txdata.remove(0);
    let simple = NetworkMessage::Tx(Box::new(tx.clone()));
    let mut encoded = vec![1, 0, 1, 0, 0, 0];
    encoded.extend(serialize(&fixture_diff().new_quorums[0]));
    tx.version = 3;
    tx.special_transaction_payload =
        Some(QuorumCommitmentPayloadType(deserialize(&encoded).unwrap()));
    for expected in [simple, NetworkMessage::Tx(Box::new(tx))] {
        assert!(net.dispatch_local(expected.clone()), "valid local transaction refused");
        let Some(Inbound::Message {
            msg,
            ..
        }) = sub.recv().await
        else {
            panic!("expected tx")
        };
        assert_eq!(**msg, expected);
        assert_bound(msg);
    }
}

#[tokio::test]
async fn local_round_trip_refusal_queues_nothing() {
    let net = router();
    let mut sub = net.subscribe(&[MessageType::Headers], SubCap::for_kind(MessageType::Headers));
    let header = genesis_block(Network::Regtest).header;
    assert!(
        !net.dispatch_local(NetworkMessage::Headers(vec![header; 2001])),
        "oversized headers accepted"
    );
    assert!(net.dispatch_local(NetworkMessage::Headers(vec![header])));
    let Some(Inbound::Message {
        msg,
        ..
    }) = sub.recv().await
    else {
        panic!("expected headers")
    };
    assert_eq!(**msg, NetworkMessage::Headers(vec![header]));
}
