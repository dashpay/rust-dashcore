//! Dash Core v24.0.3's governance ZMQ frames (`dash-consensus/tests/data/governance`, ZQ1-8a).

use crate::strings::try_parse_hex;

const CAPTURES: [&str; 2] = [
    include_str!("../../dash-consensus/tests/data/governance/zmq-interface_zmq_dash.json"),
    include_str!("../../dash-consensus/tests/data/governance/zmq-feature_governance.json"),
];

/// Each `raw_topic` body with the `hash_topic` body published just before it, as received: the
/// hash as its hex, which reads as `GetHash().ToString()`.
pub(crate) fn pairs(hash_topic: &str, raw_topic: &str) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for capture in CAPTURES {
        let json: serde_json::Value = serde_json::from_str(capture).expect("capture JSON");
        let mut hash = None;
        for frame in json["frames"].as_array().expect("frames") {
            let body = frame["body"].as_str().expect("body");
            let topic = frame["topic"].as_str().expect("topic");
            if topic == hash_topic {
                assert!(hash.is_none(), "two {hash_topic} frames in a row");
                hash = Some(body.to_owned());
            } else if topic == raw_topic {
                let raw = try_parse_hex(body.as_bytes()).expect("hex body");
                out.push((hash.take().expect("the hash frame first"), raw));
            }
        }
        assert!(hash.is_none(), "a {hash_topic} frame without its raw frame");
    }
    out
}
