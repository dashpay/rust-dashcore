use std::path::Path;

use super::*;

/// Every case of `start`'s tips on both sides, after each tip's controls; the misses are
/// reported together.
#[allow(clippy::print_stdout)]
fn refuse_alike(start: Start) {
    let Some(mut session) = Session::open(start).expect("both sides open") else {
        println!("evo-v24 images not present: skipped");
        return;
    };
    let mut misses = Vec::new();
    for &tip in start.tips() {
        session.reach(tip).unwrap_or_else(|e| panic!("{}: {e}; before it {misses:#?}", tip.name()));
        for builder in Builder::ALL {
            misses.extend(session.control(builder).err().map(|e| format!("{}: {e}", tip.name())));
        }
        for case in cases().filter(|c| c.tip == tip) {
            misses.extend(session.run(case).err().map(|e| format!("{}: {e}", case.name)));
        }
    }
    assert!(misses.is_empty(), "{} misses: {misses:#?}", misses.len());
}

#[test]
fn both_sides_refuse_each_broken_payload_under_v24() {
    refuse_alike(Start::S3);
}

#[test]
fn both_sides_refuse_each_broken_payload_before_v24() {
    refuse_alike(Start::S5);
}

#[test]
fn both_sides_refuse_each_broken_payload_on_a_low_chain() {
    refuse_alike(Start::Low);
}

/// Each builder has a case on each tip it has a control on, so that no control runs for nothing.
#[test]
fn every_control_has_a_case() {
    for builder in Builder::ALL {
        assert!(cases().any(|c| c.builder == builder), "{} has no case", builder.name());
        for &tip in Start::ALL.into_iter().flat_map(Start::tips) {
            let used = cases().any(|c| c.builder == builder && c.tip == tip);
            let controlled = builder.shapes(tip).next().is_some();
            assert!(used || !controlled, "{} has no case on {}", builder.name(), tip.name());
        }
    }
}

#[test]
fn each_case_has_its_own_name() {
    let names: BTreeSet<_> = cases().map(|c| c.name).collect();
    assert_eq!(names.len(), cases().count());
}

/// `census/payload-rejects.json`, which `l3-census.py` binds the M4 and M5 claims to, lists every
/// case.
#[test]
fn payload_rejects_are_listed() {
    let want = format!("{}\n", serde_json::to_string_pretty(&listed()).expect("JSON"));
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("census/payload-rejects.json");
    if std::env::var_os("NODE_L1_WRITE_PAYLOAD_REJECTS").is_some() {
        std::fs::write(&path, &want).expect("written");
    }
    let got = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(got == want, "{} is stale: NODE_L1_WRITE_PAYLOAD_REJECTS=1 writes it", path.display());
}
