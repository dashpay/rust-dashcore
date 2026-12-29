//! `scanblocks` over a fake chain and index: the actions, the walk's ranges and progress, the
//! reserver across a running scan, and the errors in Core's order.

use std::sync::{Arc, Condvar, Mutex};

use dash_primitives::{BlockHash, TxHash};

use super::super::tests::{call_method, method_err, reply};
use super::{FilterScan, ScanBlock, ScanBounds, register_scanblocks_command};
use crate::UniValue;
use crate::descriptor::hex;
use crate::indexes::{BlockFilterRead, FilterHeaders, IndexSummary, RetrievedTx, TxLookup};
use crate::protocol::{
    RPC_CLIENT_NOT_CONNECTED, RPC_INTERNAL_ERROR, RPC_INVALID_ADDRESS_OR_KEY,
    RPC_INVALID_PARAMETER, RPC_MISC_ERROR, RPC_TYPE_ERROR,
};
use crate::server::RpcServer;
use crate::testutil::{FakeControl, regtest};

type Gate = Arc<(Mutex<bool>, Condvar)>;

/// An active chain of `len` blocks, every one past `lost` missing from the index; each range read
/// answers its two ends. The read of the range that ends at `gate`'s height waits for it.
#[derive(Default)]
struct Fake {
    len: u32,
    disabled: bool,
    store_error: bool,
    lost: Option<u32>,
    gate: Option<(u32, Gate)>,
    reads: Mutex<Vec<String>>,
}

fn block(height: u32) -> ScanBlock {
    let mut hash = [0; 32];
    hash[..4].copy_from_slice(&height.to_le_bytes());
    ScanBlock {
        height,
        hash: BlockHash::from(hash),
    }
}

impl FilterScan for Fake {
    fn scan_bounds(&self, start: Option<i32>, stop: Option<i32>) -> Option<ScanBounds> {
        let tip = self.len.checked_sub(1)?;
        let at = |h: Option<i32>, default| {
            let height = h.map_or(Some(default), |h| u32::try_from(h).ok());
            height.filter(|h| *h <= tip).map(block)
        };
        Some((at(start, 0), at(stop, tip)))
    }

    fn scan_walk(
        &self,
        from: ScanBlock,
        limit: u32,
        stop: ScanBlock,
    ) -> (ScanBlock, Option<ScanBlock>) {
        assert_eq!(from, block(from.height));
        let end = limit.min(stop.height);
        (block(end), (end < stop.height).then(|| block(end + 1)))
    }

    fn scan_filters(
        &self,
        start: u32,
        end: ScanBlock,
        needles: &[Vec<u8>],
    ) -> Result<Vec<BlockHash>, String> {
        let shown: Vec<String> = needles.iter().map(|n| hex(n)).collect();
        self.reads.lock().unwrap().push(format!("{start}..={} {}", end.height, shown.join(",")));
        if let Some((at, gate)) = &self.gate
            && *at == end.height
        {
            let _open = gate.1.wait_while(gate.0.lock().unwrap(), |open| !*open).unwrap();
        }
        if self.store_error {
            return Err("Fatal LevelDB error: IO error: disk".into());
        }
        if self.lost.is_some_and(|lost| end.height > lost) {
            return Ok(Vec::new());
        }
        Ok(vec![block(start).hash, end.hash])
    }
}

impl TxLookup for Fake {
    fn txindex_ready(&self) -> Option<bool> {
        None
    }

    fn get_transaction(&self, _: Option<&BlockHash>, _: &TxHash) -> Option<RetrievedTx> {
        None
    }

    fn summaries(&self) -> Vec<IndexSummary> {
        Vec::new()
    }

    fn block_filter(&self, name: Option<&str>, block: Option<&BlockHash>) -> BlockFilterRead {
        assert!(block.is_none(), "the index alone is asked for");
        match name {
            Some("basic") if self.disabled => BlockFilterRead::Disabled {
                name: "basic",
            },
            Some("basic") => BlockFilterRead::Enabled,
            _ => BlockFilterRead::Unknown,
        }
    }

    fn filter_headers(&self, _: &str, _: &[BlockHash]) -> Result<FilterHeaders, BlockFilterRead> {
        unreachable!("no REST here")
    }
}

fn server(fake: Fake) -> (Arc<RpcServer>, Arc<Fake>) {
    let fake = Arc::new(fake);
    let server = Arc::new(RpcServer::new(Arc::new(FakeControl::default())));
    register_scanblocks_command(&server, Arc::clone(&fake) as _, Arc::clone(&fake) as _, regtest());
    server.start();
    server.set_warmup_finished();
    (server, fake)
}

fn chain(len: u32) -> Fake {
    Fake {
        len,
        ..Fake::default()
    }
}

fn scan(server: &Arc<RpcServer>, params: &str) -> String {
    call_method(server, "scanblocks", params).unwrap().write()
}

fn result(from: u32, to: u32, found: &[u32]) -> String {
    let found: Vec<String> = found.iter().map(|h| format!("\"{}\"", block(*h).hash)).collect();
    format!(r#"{{"from_height":{from},"to_height":{to},"relevant_blocks":[{}]}}"#, found.join(","))
}

/// Ranges end every 10000 heights and at the stop block; the block that ends one starts the
/// next, so a match there is listed twice.
// Core: v24.0.7 src/rpc/blockchain.cpp:2949-2992
#[test]
fn the_walk_reads_cores_ranges_and_lists_a_boundary_match_twice() {
    let (server, fake) = server(chain(20_003));
    assert_eq!(
        scan(&server, r#"["start",["raw(51)","raw(52)"]]"#),
        result(0, 20_002, &[0, 10_000, 10_000, 20_000, 20_000, 20_002])
    );
    assert_eq!(
        *fake.reads.lock().unwrap(),
        ["0..=10000 51,52", "10000..=20000 51,52", "20000..=20002 51,52"]
    );
    fake.reads.lock().unwrap().clear();
    // The stop block is a range's end: there is no range after it.
    assert_eq!(scan(&server, r#"["start",[],3,10003,"basic"]"#), result(3, 10_003, &[3, 10_003]));
    assert_eq!(scan(&server, r#"["start",[],7,7]"#), result(7, 7, &[7, 7]));
    assert_eq!(*fake.reads.lock().unwrap(), ["3..=10003 ", "7..=7 "]);
}

/// A range the index does not have is passed over without an error.
// Core: v24.0.7 src/rpc/blockchain.cpp:2969
#[test]
fn a_range_the_index_misses_is_skipped() {
    let (server, _) = server(Fake {
        lost: Some(10_000),
        ..chain(10_005)
    });
    assert_eq!(scan(&server, r#"["start",[]]"#), result(0, 10_004, &[0, 10_000]));
}

// Core: v24.0.7 src/rpc/blockchain.cpp:2872-2895, :2952-2959
#[test]
fn a_running_scan_answers_status_refuses_a_second_and_stops_on_abort() {
    let gate = Gate::default();
    let (server, fake) = server(Fake {
        gate: Some((20_000, Arc::clone(&gate))),
        ..chain(40_001)
    });
    assert_eq!(call_method(&server, "scanblocks", r#"["status"]"#).unwrap(), UniValue::Null);
    assert_eq!(scan(&server, r#"["abort"]"#), "false");
    let running = {
        let server = Arc::clone(&server);
        std::thread::spawn(move || scan(&server, r#"["start",[]]"#))
    };
    while fake.reads.lock().unwrap().len() < 2 {
        std::thread::yield_now();
    }
    assert_eq!(scan(&server, r#"["status"]"#), r#"{"progress":25,"current_height":10000}"#);
    assert_eq!(
        method_err(&server, "scanblocks", r#"["start",[],0,0,"nosuch"]"#),
        reply(
            RPC_INVALID_PARAMETER,
            r#"Scan already in progress, use action \"abort\" or \"status\""#
        )
    );
    assert_eq!(scan(&server, r#"["abort"]"#), "true");
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    assert_eq!(running.join().unwrap(), result(0, 20_000, &[0, 10_000, 10_000, 20_000]));
    assert_eq!(call_method(&server, "scanblocks", r#"["status"]"#).unwrap(), UniValue::Null);
    // The next scan clears the flag.
    assert_eq!(scan(&server, r#"["start",[],0,1]"#), result(0, 1, &[0, 1]));
}

// Core: v24.0.7 src/rpc/blockchain.cpp:2897-2946
#[test]
fn errors_keep_cores_order_and_release_the_scan() {
    let (live, fake) = server(chain(10));
    let err = |params: &str| method_err(&live, "scanblocks", params);
    let misc = |text: &str| reply(RPC_MISC_ERROR, text);
    assert_eq!(err(r#"["stop"]"#), reply(RPC_INVALID_PARAMETER, "Invalid action 'stop'"));
    let unknown = reply(RPC_INVALID_ADDRESS_OR_KEY, "Unknown filtertype");
    assert_eq!(err(r#"["start",[5],99,99,"nosuch"]"#), unknown);
    assert_eq!(err(r#"["start",[5],10,99]"#), misc("Invalid start_height"));
    assert_eq!(err(r#"["start",[5],-1]"#), misc("Invalid start_height"));
    assert_eq!(err(r#"["start",[5],4,3]"#), misc("Invalid stop_height"));
    assert_eq!(err(r#"["start",[5],4,10]"#), misc("Invalid stop_height"));
    // `start_height`'s own error, not `stop_height`'s conversion.
    assert_eq!(err(r#"["start",[5],10,4294967296]"#), misc("Invalid start_height"));
    assert_eq!(err(r#"["start",[5],4,4294967296]"#), misc("JSON integer out of range"));
    assert_eq!(
        err(r#"["start"]"#),
        reply(RPC_TYPE_ERROR, "JSON value of type null is not of expected type array")
    );
    assert_eq!(
        err(r#"["start",[5]]"#),
        reply(RPC_INVALID_PARAMETER, "Scan object needs to be either a string or an object")
    );
    assert!(fake.reads.lock().unwrap().is_empty());
    assert_eq!(call_method(&live, "scanblocks", r#"["status"]"#).unwrap(), UniValue::Null);

    let (off, _) = server(Fake {
        disabled: true,
        ..chain(0)
    });
    assert_eq!(
        method_err(&off, "scanblocks", r#"["start",[]]"#),
        misc("Index is not enabled for filtertype basic")
    );
    let (unloaded, _) = server(chain(0));
    assert_eq!(
        method_err(&unloaded, "scanblocks", r#"["start",[5]]"#),
        reply(RPC_INTERNAL_ERROR, "Node chainman not found")
    );
    let (failing, _) = server(Fake {
        store_error: true,
        ..chain(3)
    });
    let thrown = misc("Fatal LevelDB error: IO error: disk");
    assert_eq!(method_err(&failing, "scanblocks", r#"["start",[]]"#), thrown);
    assert_eq!(call_method(&failing, "scanblocks", r#"["status"]"#).unwrap(), UniValue::Null);
}

/// The interruption point runs before each range.
#[test]
fn a_stopping_server_ends_the_scan() {
    let gate = Gate::default();
    let (server, fake) = server(Fake {
        gate: Some((10_000, Arc::clone(&gate))),
        ..chain(20_001)
    });
    let running = {
        let server = Arc::clone(&server);
        std::thread::spawn(move || method_err(&server, "scanblocks", r#"["start",[]]"#))
    };
    while fake.reads.lock().unwrap().is_empty() {
        std::thread::yield_now();
    }
    server.interrupt();
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    assert_eq!(running.join().unwrap(), reply(RPC_CLIENT_NOT_CONNECTED, "Shutting down"));
    assert_eq!(fake.reads.lock().unwrap().len(), 1);
}
