//! The two X11s `hash::x11` can be, base-sdk's `dash-pow` and `dash-x11`, give the same hash with
//! every backend this CPU has, and on real headers it is the hash Core's chain carries.

use std::sync::LazyLock;

use dash_consensus::hash;
use dash_pow::__deps::digest::Digest;
use dash_x11::{Implementation, Use};

fn file(path: &str) -> Vec<u8> {
    let path = format!("{}/../{path}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// `dash-x11`'s backends on this CPU, detected (and self-tested) once.
static BACKENDS: LazyLock<Vec<&Implementation>> = LazyLock::new(|| {
    [Use::STANDARD, Use::SSE, Use::SSE | Use::AES, Use::SSE | Use::AVX2, Use::ALL]
        .map(Implementation::detect)
        .to_vec()
});

/// The hash of `data`, the same from every X11.
fn agreed(data: &[u8]) -> [u8; 32] {
    let want: [u8; 32] = dash_pow::X11::digest(data).into();
    for imp in BACKENDS.iter() {
        assert_eq!(imp.x11(data), want, "{} on {data:02x?}", imp.name());
    }
    assert_eq!(dash_x11::x11(data), want);
    assert_eq!(hash::x11(data), want);
    want
}

/// Runs of consecutive mainnet and testnet headers: each hash is in the next header.
#[test]
fn real_headers_hash_to_the_next_prev_hash() {
    let mut checked = 0;
    for name in ["mainnet-0-301", "testnet-0-5001", "testnet-999975-1002000"] {
        let raw = file(&format!("dash-chain/tests/data/header-slices/{name}.bin"));
        for pair in raw.as_chunks::<80>().0.windows(2) {
            assert_eq!(agreed(&pair[0]), pair[1][4..36], "{name}");
            checked += 1;
        }
    }
    assert_eq!(checked, 300 + 5_000 + 2_024);
}

/// The genesis blocks and checkpoints of Core's chainparams.cpp, up to recent heights.
#[test]
fn genesis_blocks_and_checkpoints() {
    let json: serde_json::Value =
        serde_json::from_slice(&file("dash-x11/tests/data/known-hashes.json")).unwrap();
    let entries = ["genesis", "checkpoints"].map(|k| json[k].as_array().unwrap());
    assert_eq!(entries.map(Vec::len), [3, 58]);
    for e in entries.into_iter().flatten() {
        let header = dash_core_vectors::hex::parse_hex(e["header"].as_str().unwrap());
        let mut hash = agreed(&header);
        hash.reverse();
        assert_eq!(dash_core_vectors::hex::hex_str(&hash), e["hash"].as_str().unwrap());
    }
}

/// Every header of a mainnet and a testnet dump (`dash-chain/tests/data/headers/README.md`), in
/// `DASH_HEADER_DUMPS`: `dash-pow` and the X11 the CPU gets give the next header's prev-hash, and
/// for the last one the tip's hash.
#[test]
#[ignore = "needs the header dumps; about 4 million headers"]
#[expect(clippy::disallowed_methods, reason = "the environment says where the dumps are")]
fn every_header_of_the_dumps() {
    let dir = std::env::var("DASH_HEADER_DUMPS").expect("DASH_HEADER_DUMPS");
    for net in ["mainnet", "testnet"] {
        let raw = std::fs::read(format!("{dir}/{net}.bin")).unwrap();
        let (headers, rest) = raw.as_chunks::<80>();
        let tip: serde_json::Value = serde_json::from_slice(&file(&format!(
            "dash-chain/tests/data/headers/tips-{net}.json"
        )))
        .unwrap();
        assert_eq!(
            (headers.len() as u64 - 1, rest.len()),
            (tip["dump_height"].as_u64().unwrap(), 0)
        );
        let mut last = agreed(&headers[headers.len() - 1]);
        last.reverse();
        assert_eq!(
            dash_core_vectors::hex::hex_str(&last),
            tip["dump_tip"]["hash"].as_str().unwrap()
        );
        let per = headers.len().div_ceil(8);
        std::thread::scope(|s| {
            for part in 0..8 {
                s.spawn(move || {
                    let end = ((part + 1) * per + 1).min(headers.len());
                    for pair in headers.get(part * per..end).unwrap_or_default().windows(2) {
                        let slow: [u8; 32] = dash_pow::X11::digest(pair[0]).into();
                        assert_eq!(slow, pair[1][4..36], "{net}, dash-pow");
                        assert_eq!(dash_x11::x11(&pair[0]), slow, "{net}, dash-x11");
                    }
                });
            }
        });
        println!("{net}: {} headers, by dash-pow and {:?}", headers.len(), dash_x11::selection());
    }
}

proptest::proptest! {
    #[test]
    fn any_header(header in proptest::collection::vec(proptest::num::u8::ANY, 80)) {
        agreed(&header);
    }
}
