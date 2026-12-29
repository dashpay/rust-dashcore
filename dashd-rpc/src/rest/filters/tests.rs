//! The block filter endpoints over a fake filter index: the stored bytes, equality with
//! `getblockfilter`, and Core's statuses and texts.

use std::sync::{Arc, Mutex};

use dash_primitives::TxHash;

use super::*;
use crate::blockchain::HeaderFacts;
use crate::blockchain::tests::{Live, call_method, facts, hash, method_err, reply, rest_server};
use crate::indexes::{FilterHeaders, IndexSummary, RetrievedTx, TxLookup};
use crate::protocol::RPC_INTERNAL_ERROR;
use crate::request::{find_value, get_obj};
use crate::rest::blocks::tests::{assert_no_chainman, call, calls, err, text};
use crate::server::RpcServer;

type Row = (BlockHash, Option<Vec<u8>>, Option<[u8; 32]>);

/// A basic filter index: each row a block, its encoded filter as stored and its header's
/// internal bytes, either of which the index can fail to read. Records each read and wait.
#[derive(Default)]
struct Filters {
    disabled: bool,
    ready: bool,
    lost_filter: Option<u8>,
    lost_header: Option<u8>,
    rows: Vec<Row>,
    calls: Mutex<Vec<String>>,
}

impl Filters {
    fn index(&self, name: Option<&str>) -> Result<(), BlockFilterRead> {
        if name.is_some_and(|n| n != "basic") {
            return Err(BlockFilterRead::Unknown);
        }
        if self.disabled {
            return Err(BlockFilterRead::Disabled {
                name: "basic",
            });
        }
        Ok(())
    }

    fn wait(&self) -> bool {
        self.calls.lock().unwrap().push("wait".into());
        self.ready
    }

    fn row(&self, hash: &BlockHash) -> Option<&Row> {
        self.rows.iter().find(|(h, _, _)| h == hash)
    }
}

impl TxLookup for Filters {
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
        let at = block.map_or_else(|| "none".to_owned(), ToString::to_string);
        self.calls.lock().unwrap().push(format!("filter {} {at}", name.unwrap_or("default")));
        if let Err(refused) = self.index(name) {
            return refused;
        }
        let Some(hash) = block else {
            return BlockFilterRead::Enabled;
        };
        let ready = self.wait();
        let row = self.row(hash);
        BlockFilterRead::Looked {
            ready,
            filter: row.and_then(|(_, filter, _)| filter.clone()),
            header: row.and_then(|(_, _, header)| *header),
        }
    }

    fn filter_headers(
        &self,
        name: &str,
        blocks: &[BlockHash],
    ) -> Result<FilterHeaders, BlockFilterRead> {
        let shown: Vec<String> = blocks.iter().map(ToString::to_string).collect();
        self.calls.lock().unwrap().push(format!("headers {name} [{}]", shown.join(" ")));
        self.index(Some(name))?;
        let ready = self.wait();
        Ok((ready, blocks.iter().map(|b| self.row(b).and_then(|(_, _, header)| *header)).collect()))
    }
}

/// Block `h`'s stored filter: `len` bytes, not a valid GCS encoding.
fn stored_filter(h: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| h ^ (i as u8)).collect()
}

/// Block `h`'s filter header, internal order: `h` first, `0x0f` last.
fn header_bytes(h: u8) -> [u8; 32] {
    let mut b = [0xa5; 32];
    b[0] = h;
    b[31] = 0x0f;
    b
}

/// Blocks 1..=3 on the active walk, indexed, each with a row except `missing`.
fn context(
    filters: Filters,
    missing: Option<u8>,
) -> (Arc<RpcServer>, Arc<Mutex<Live>>, RestContext, Arc<Filters>) {
    let rows = (1..=3)
        .filter(|h| Some(*h) != missing)
        .map(|h| {
            let filter = stored_filter(h, 300 * usize::from(h == 1) + 4);
            (
                hash(h),
                (Some(h) != filters.lost_filter).then_some(filter),
                (Some(h) != filters.lost_header).then(|| header_bytes(h)),
            )
        })
        .collect();
    let filters = Arc::new(Filters {
        rows,
        ..filters
    });
    let (server, live, ctx) = rest_server(3, true, Arc::clone(&filters) as _);
    {
        let mut l = live.lock().unwrap();
        l.walk = (1..=3).map(facts).collect::<Vec<HeaderFacts>>();
        l.indexed = true;
    }
    (server, live, ctx, filters)
}

fn field(object: &UniValue, key: &str) -> UniValue {
    find_value(get_obj(object).unwrap(), key).clone()
}

fn ready() -> Filters {
    Filters {
        ready: true,
        ..Filters::default()
    }
}

fn index_calls(filters: &Filters) -> Vec<String> {
    std::mem::take(&mut filters.calls.lock().unwrap())
}

/// `rest_block_filter`: `.bin` is `BlockFilter`'s serialization around the stored filter (its
/// type, the block hash, then the encoded filter with its compact size), `.hex` that in hex,
/// and the JSON `{"filter"}`, equal to `getblockfilter`'s.
// Core: v24.0.3 src/rest.cpp:519-609; src/blockfilter.h:146-151
#[test]
fn rest_block_filter_serves_the_stored_filter() {
    let (server, live, ctx, filters) = context(ready(), None);
    let at = |part: &str| call(&ctx, rest_block_filter, "/rest/blockfilter/", part);
    for (h, prefix) in [(1, vec![0xfd, 0x30, 0x01]), (2, vec![4])] {
        let block = hash(h);
        let stored = stored_filter(
            h,
            if h == 1 {
                304
            } else {
                4
            },
        );
        index_calls(&filters);
        calls(&live);
        let bin = at(&format!("basic/{block}.bin")).unwrap();
        assert_eq!(bin.content_type, "application/octet-stream");
        let want = [&[0][..], block.as_bytes(), &prefix, &stored].concat();
        assert_eq!(bin.body, want);
        assert_eq!(
            index_calls(&filters),
            ["filter basic none".to_owned(), format!("filter basic {block}"), "wait".into()]
        );
        assert_eq!(calls(&live), [format!("lookup {block}")]);
        assert_eq!(at(&format!("basic/{block}.hex")), Ok(RestReply::hex(&want)));
        let rpc = call_method(&server, "getblockfilter", &format!(r#"["{block}", "basic"]"#));
        let mut filter = UniValue::new_object();
        filter.push_kv_end("filter", field(&rpc.unwrap(), "filter"));
        assert_eq!(filter.write(), format!(r#"{{"filter":"{}"}}"#, hex(&stored)));
        assert_eq!(at(&format!("basic/{block}.json?x=1")), Ok(RestReply::json(&filter)));
        assert_eq!(at(&format!("basic/{block}")), Err(format_not_found()));
    }
}

/// `rest_block_filter`'s errors in Core's order: the path, the hash, the type, the index, the
/// chainman, the block index, then a miss with its reason.
// Core: v24.0.3 src/rest.cpp:519-609
#[test]
fn rest_block_filter_refuses_with_cores_texts() {
    let h1 = hash(1);
    let (_, live, ctx, _) = context(ready(), Some(1));
    let at = |part: &str| call(&ctx, rest_block_filter, "/rest/blockfilter/", part);
    let path = "Invalid URI format. Expected /rest/blockfilter/<filtertype>/<blockhash>";
    for part in [format!("{h1}.json"), format!("basic/x/{h1}.json"), String::new()] {
        assert_eq!(at(&part), err(400, path), "{part}");
    }
    assert_eq!(at("extended/xyz.json"), err(400, "Invalid hash: xyz"));
    assert_eq!(at(&format!("extended/{h1}.json")), err(400, "Unknown filtertype extended"));
    assert_eq!(at(&format!("Basic/{h1}.bin")), err(400, "Unknown filtertype Basic"));
    let corrupt = "Filter not found. This error is unexpected and indicates index corruption.";
    assert_eq!(at(&format!("basic/{h1}.json")), err(404, corrupt));
    assert_eq!(at(&format!("basic/{h1}")), err(404, corrupt));
    live.lock().unwrap().scripts_invalid = true;
    assert_eq!(
        at(&format!("basic/{h1}.json")),
        err(404, "Filter not found. Block was not connected to active chain.")
    );
    live.lock().unwrap().indexed = false;
    assert_eq!(at(&format!("basic/{h1}.json")), err(404, &format!("{h1} not found")));

    let (_, _, unready, _) = context(Filters::default(), Some(1));
    assert_eq!(
        call(&unready, rest_block_filter, "/rest/blockfilter/", &format!("basic/{h1}.hex")),
        err(404, "Filter not found. Block filters are still in the process of being indexed.")
    );
    let disabled = Filters {
        disabled: true,
        ..ready()
    };
    let (_, _, off, _) = context(disabled, None);
    assert_eq!(
        call(&off, rest_block_filter, "/rest/blockfilter/", &format!("basic/{h1}.json")),
        err(400, "Index is not enabled for filtertype basic")
    );
    let (_, _, unloaded) = rest_server(3, false, Arc::new(ready()));
    let at = |part: &str| call(&unloaded, rest_block_filter, "/rest/blockfilter/", part);
    assert_no_chainman(at(&format!("basic/{h1}.json")));
    assert_eq!(at(&format!("x/{h1}.json")), err(400, "Unknown filtertype x"));
}

/// `rest_filter_header`: the count (query, default 5, or the deprecated path), the hash, the
/// type and index, then the active walk, one wait on the index and each block's header, with no
/// filter read. `.bin` is the stored headers' bytes as the index hands them over, `.hex` that in
/// hex, the JSON their `GetHex()`, and for count 1 `getblockfilter`'s header.
// Core: v24.0.3 src/rest.cpp:396-517
#[test]
fn rest_filter_header_walks_the_active_chain_through_the_index() {
    let (server, live, ctx, filters) = context(ready(), None);
    let at = |part: &str| call(&ctx, rest_filter_header, "/rest/blockfilterheaders/", part);
    let h1 = hash(1);
    let rpc = call_method(&server, "getblockfilter", &format!(r#"["{h1}"]"#)).unwrap();
    let mut one = UniValue::new_array();
    one.push_back(field(&rpc, "header"));
    calls(&live);
    index_calls(&filters);
    assert_eq!(at(&format!("basic/{h1}.json?count=1")), Ok(RestReply::json(&one)));
    assert_eq!(calls(&live), [format!("headers {h1} 1")]);
    assert_eq!(
        index_calls(&filters),
        ["filter basic none".to_owned(), format!("headers basic [{h1}]"), "wait".into()]
    );

    let all: Vec<u8> = filters.rows.iter().flat_map(|(_, _, header)| header.unwrap()).collect();
    assert_eq!(all, (1..=3).flat_map(header_bytes).collect::<Vec<u8>>());
    let bin = at(&format!("basic/{h1}.bin")).unwrap();
    assert_eq!(bin, RestReply::binary(all.clone()));
    assert_eq!(calls(&live), [format!("headers {h1} 5")]);
    let (h2, h3) = (hash(2), hash(3));
    assert_eq!(
        index_calls(&filters),
        ["filter basic none".to_owned(), format!("headers basic [{h1} {h2} {h3}]"), "wait".into()]
    );
    assert_eq!(at(&format!("basic/{h1}.hex?count=2000")), Ok(RestReply::hex(&all)));
    assert_eq!(calls(&live), [format!("headers {h1} 2000")]);
    assert_eq!(at(&format!("basic/2/{h1}.bin?count=1")), Ok(RestReply::binary(all[..64].to_vec())));
    let json = at(&format!("basic/{h1}.json")).unwrap();
    let shown: Vec<String> =
        (1..=3).map(|h| BlockHash::from(header_bytes(h)).to_string()).collect();
    assert_eq!(text(&json), format!("[\"{}\"]\n", shown.join("\",\"")));
    assert!(shown[0].starts_with("0fa5") && shown[0].ends_with("a501"), "{}", shown[0]);

    let off = hash(9);
    index_calls(&filters);
    assert_eq!(text(&at(&format!("basic/{off}.json")).unwrap()), "[]\n");
    assert_eq!(
        index_calls(&filters),
        ["filter basic none".to_owned(), "headers basic []".into(), "wait".into()]
    );
    assert_eq!(at(&format!("basic/{off}.bin")), Ok(RestReply::binary(Vec::new())));
    assert_eq!(at(&format!("basic/{h1}")), Err(format_not_found()));
}

/// The filter and its header are read on their own: a filter the index fails to read misses
/// `/rest/blockfilter` and `getblockfilter` but not `/rest/blockfilterheaders`, and a lost
/// header misses only the header reads.
// Core: v24.0.3 src/rest.cpp:459-479, 560-576; src/rpc/blockchain.cpp:3055-3056
#[test]
fn a_lost_filter_or_header_misses_only_its_own_reads() {
    let h2 = hash(2);
    let corrupt = "Filter not found. This error is unexpected and indicates index corruption.";
    let lost_filter = Filters {
        lost_filter: Some(2),
        ..ready()
    };
    let (server, _, ctx, _) = context(lost_filter, None);
    let filter = |ctx: &RestContext| {
        call(ctx, rest_block_filter, "/rest/blockfilter/", &format!("basic/{h2}.json"))
    };
    let headers = |ctx: &RestContext| {
        call(ctx, rest_filter_header, "/rest/blockfilterheaders/", &format!("basic/{h2}.bin"))
    };
    assert_eq!(filter(&ctx), err(404, corrupt));
    let rpc = method_err(&server, "getblockfilter", &format!(r#"["{h2}"]"#));
    assert_eq!(rpc, reply(RPC_INTERNAL_ERROR, corrupt));
    let stored = [header_bytes(2), header_bytes(3)].concat();
    assert_eq!(headers(&ctx), Ok(RestReply::binary(stored)));

    let lost_header = Filters {
        lost_header: Some(2),
        ..ready()
    };
    let (server, _, ctx, _) = context(lost_header, None);
    let mut want = UniValue::new_object();
    want.push_kv_end("filter", hex(&stored_filter(2, 4)).into());
    assert_eq!(filter(&ctx), Ok(RestReply::json(&want)));
    assert_eq!(headers(&ctx), err(404, corrupt));
    let rpc = method_err(&server, "getblockfilter", &format!(r#"["{h2}"]"#));
    assert_eq!(rpc, reply(RPC_INTERNAL_ERROR, corrupt));
}

/// `rest_filter_header`'s errors in Core's order: the path, the count, the hash, the type, the
/// index, the chainman, then a header the index misses, with two reasons.
// Core: v24.0.3 src/rest.cpp:396-517
#[test]
fn rest_filter_header_refuses_with_cores_texts() {
    let h1 = hash(1);
    let (_, _, ctx, _) = context(ready(), Some(2));
    let at = |part: &str| call(&ctx, rest_filter_header, "/rest/blockfilterheaders/", part);
    let path = "Invalid URI format. Expected /rest/blockfilterheaders/<filtertype>/<blockhash>.<ext>?count=<count>";
    for part in [format!("{h1}.json"), format!("basic/1/2/{h1}.json"), String::new()] {
        assert_eq!(at(&part), err(400, path), "{part}");
    }
    let range = "Header count is invalid or out of acceptable range (1-2000): ";
    for count in ["0", "2001", "abc", "-1", ""] {
        let want = err(400, &format!("{range}{count}"));
        assert_eq!(at(&format!("basic/{h1}.json?count={count}")), want, "query {count}");
        assert_eq!(at(&format!("x/{count}/zz.json")), want, "path {count}");
    }
    assert_eq!(
        at(&format!("basic/{h1}.json%")),
        err(400, "URI parsing failed, it likely contained RFC 3986 invalid characters")
    );
    assert_eq!(at("x/zz.json"), err(400, "Invalid hash: zz"));
    assert_eq!(at(&format!("x/{h1}.json")), err(400, "Unknown filtertype x"));
    let corrupt = "Filter not found. This error is unexpected and indicates index corruption.";
    assert_eq!(at(&format!("basic/{h1}.json")), err(404, corrupt));
    assert_eq!(at(&format!("basic/{h1}.json?count=1")).map(|r| r.body.len()), Ok(69));
    let (_, _, unready, _) = context(Filters::default(), Some(2));
    assert_eq!(
        call(&unready, rest_filter_header, "/rest/blockfilterheaders/", &format!("basic/{h1}.bin")),
        err(404, "Filter not found. Block filters are still in the process of being indexed.")
    );
    let disabled = Filters {
        disabled: true,
        ..ready()
    };
    let (_, _, off, _) = context(disabled, None);
    assert_eq!(
        call(&off, rest_filter_header, "/rest/blockfilterheaders/", &format!("basic/{h1}.json")),
        err(400, "Index is not enabled for filtertype basic")
    );
    let (_, _, unloaded) = rest_server(3, false, Arc::new(ready()));
    assert_no_chainman(call(
        &unloaded,
        rest_filter_header,
        "/rest/blockfilterheaders/",
        &format!("basic/{h1}.json"),
    ));
}
