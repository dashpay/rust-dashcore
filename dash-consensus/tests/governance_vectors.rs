//! Dash Core v24.0.3's own `rawgovernanceobject` and `rawgovernancevote` frames, with the
//! `hashgovernanceobject` and `hashgovernancevote` frames published beside them
//! (`data/governance/PROVENANCE.md`; ZQ1-8a, DEC-2256, DEC-2274).

use dash_consensus::hash::sha256d;
use dash_consensus::{CoreSerialize, core_bytes, core_serialize};
use dash_core_vectors::hex::try_parse_hex;
use dash_primitives::{GovObject, GovVote};
use dash_types::codec::BaseCodec;
use dash_types::{Hashable, Numeric};

const CAPTURES: [(&str, &str); 2] = [
    ("interface_zmq_dash", include_str!("data/governance/zmq-interface_zmq_dash.json")),
    ("feature_governance", include_str!("data/governance/zmq-feature_governance.json")),
];

/// Each `raw_topic` body with the `hash_topic` body published just before it.
fn frames(hash_topic: &str, raw_topic: &str) -> Vec<(String, [u8; 32], Vec<u8>)> {
    let mut out = Vec::new();
    for (name, capture) in CAPTURES {
        let json: serde_json::Value = serde_json::from_str(capture).expect("capture JSON");
        let frames = json["frames"].as_array().expect("frames");
        let mut hash = None;
        for (i, frame) in frames.iter().enumerate() {
            let body = try_parse_hex(frame["body"].as_str().expect("body")).expect("hex body");
            let topic = frame["topic"].as_str().expect("topic");
            if topic == hash_topic {
                assert!(hash.is_none(), "{name} frame {i}: two hash frames in a row");
                hash = Some(<[u8; 32]>::try_from(body).expect("32-byte hash frame"));
            } else if topic == raw_topic {
                let hash = hash.take().unwrap_or_else(|| panic!("{name} frame {i}: no hash frame"));
                out.push((format!("{name} frame {i}"), hash, body));
            }
        }
        assert!(hash.is_none(), "{name}: a hash frame without its raw frame");
    }
    out
}

/// What a hash topic publishes: `GetHash()`'s bytes reversed.
fn published(hash: &[u8; 32]) -> [u8; 32] {
    let mut out = *hash;
    out.reverse();
    out
}

/// `GetHash()`, as dash-governance's `object::hash` and `vote::hash` take it from base-sdk.
#[expect(
    clippy::disallowed_methods,
    reason = "dash-governance's GetHash, which this crate cannot depend on"
)]
fn get_hash<T: Hashable<Hash = dash_num::Hash256>>(value: &T) -> [u8; 32] {
    *value.hash().as_bytes()
}

/// Neither byte order of SHA256d over the raw frame.
fn not_sha256d_of(raw: &[u8], topic: &[u8; 32]) -> bool {
    let double_sha = sha256d(raw);
    *topic != double_sha && *topic != published(&double_sha)
}

#[test]
fn objects_reserialize_to_cores_frames() {
    let objects = frames("hashgovernanceobject", "rawgovernanceobject");
    let mut sig_lens = Vec::new();
    for (at, topic, raw) in &objects {
        let mut rest = &raw[..];
        let obj = GovObject::decode(&mut rest).unwrap_or_else(|e| panic!("{at}: {e:?}"));
        assert!(rest.is_empty(), "{at}: {} bytes left", rest.len());

        assert_eq!(&core_serialize(&obj), raw, "{at}");
        assert_eq!(core_bytes(&obj).as_slice(), &raw[..], "{at}");
        assert_eq!(obj.core_size(), raw.len(), "{at}");
        let again = GovObject::decode(&mut &core_serialize(&obj)[..]).expect("round trip");
        assert_eq!(again, obj, "{at}");

        assert_eq!(published(&get_hash(&obj)), *topic, "{at}: hashgovernanceobject");
        assert!(not_sha256d_of(raw, topic), "{at}");
        sig_lens.push((obj.object_type().to_base(), obj.sig().len()));
    }
    sig_lens.sort_unstable();
    assert_eq!(sig_lens, [(1, 0), (1, 0), (2, 96), (2, 96)]);
}

#[test]
fn votes_reserialize_to_cores_frames() {
    let votes = frames("hashgovernancevote", "rawgovernancevote");
    let mut sig_lens = Vec::new();
    for (at, topic, raw) in &votes {
        let mut rest = &raw[..];
        let vote = GovVote::decode(&mut rest).unwrap_or_else(|e| panic!("{at}: {e:?}"));
        assert!(rest.is_empty(), "{at}: {} bytes left", rest.len());

        assert_eq!(&core_serialize(&vote), raw, "{at}");
        assert_eq!(core_bytes(&vote).as_slice(), &raw[..], "{at}");
        assert_eq!(vote.core_size(), raw.len(), "{at}");
        let again = GovVote::decode(&mut &core_serialize(&vote)[..]).expect("round trip");
        assert_eq!(again, vote, "{at}");

        assert_eq!(published(&get_hash(&vote)), *topic, "{at}: hashgovernancevote");
        assert!(not_sha256d_of(raw, topic), "{at}");
        sig_lens.push(vote.sig().len());
    }
    sig_lens.sort_unstable();
    assert_eq!(sig_lens, [[65; 9].as_slice(), &[96; 6]].concat());
}
