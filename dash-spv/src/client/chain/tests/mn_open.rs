//! The masternode engine opened from the store's rows on a pinned chain (SB15 §2.2): the
//! testnet capture's headers on a host, and the capture rig's engine committed to its store.

use std::io::Read as _;
use std::sync::OnceLock;

use dash_chain::Work;
use dash_consensus::primitives::decode_header;
use dash_kv::{Cf, Commit, KvRead};
use dash_mnlist::{CaptureRig, MasternodeListEngine, MnChain, MnLoadError, Mode};

use super::pinned::{pinned_host, small_window};
use super::step::{bridged, PEER};
use super::*;
use crate::storage::store::Subscriber;

/// The capture's block the rig's engine is synced to, and the host's chain reaches.
const TIP: u32 = 1_574_496;

/// The testnet capture's headers, from its floor.
pub(super) fn capture() -> &'static (u32, Vec<Header>) {
    static HEADERS: OnceLock<(u32, Vec<Header>)> = OnceLock::new();
    HEADERS.get_or_init(|| {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../dash-mnlist/tests/data/sb11-testnet-v24.0.captures.json.gz"
        );
        let mut json = String::new();
        flate2::read::GzDecoder::new(std::fs::File::open(path).expect("the capture"))
            .read_to_string(&mut json)
            .expect("gzipped json");
        let v: serde_json::Value = serde_json::from_str(&json).expect("json");
        let floor = u32::try_from(v["floor"].as_u64().expect("a floor")).expect("a height");
        let headers = v["headers"]
            .as_array()
            .expect("headers")
            .iter()
            .map(|h| {
                let bytes: Vec<u8> =
                    hex_conservative::decode_to_vec(h.as_str().expect("hex")).expect("hex");
                decode_header(&mut &bytes[..]).expect("a header").into_value()
            })
            .collect();
        (floor, headers)
    })
}

/// A testnet host anchored at the capture's floor + 24, Established, with the capture's headers
/// accepted up to [`TIP`].
async fn testnet_host(h: &Mem) -> (SpvChainHost, ChainHostSetup) {
    let (host, setup) = testnet_host_at(h, TIP, false).await;
    assert_eq!(meta(h).anchor_state, AnchorState::Established);
    (host, setup)
}

/// A testnet host anchored at the capture's floor + 24, with the capture's headers accepted up
/// to `tip`: Established with masternode sync off, a Candidate with it on.
pub(super) async fn testnet_host_at<H: StoreHandle>(
    h: &H,
    tip: u32,
    masternodes: bool,
) -> (SpvChainHost, ChainHostSetup) {
    testnet_host_on(h, tip, masternodes, &[24]).await
}

/// [`testnet_host_at`] with a pack at the capture's floor + each of `offsets` (each at least 24),
/// anchored where the open places it, with the capture's headers above that anchor.
pub(super) async fn testnet_host_on<H: StoreHandle>(
    h: &H,
    tip: u32,
    masternodes: bool,
    offsets: &[u32],
) -> (SpvChainHost, ChainHostSetup) {
    let (floor, headers) = capture();
    let mut config = ClientConfig::new(Network::Testnet);
    config.enable_masternodes = masternodes;
    config.clock = Arc::new(MockClock::at(2_000_000_000));
    let llmq = llmq_config(&config).unwrap();
    let sporks = crate::client::chain_sporks(&config, llmq.params());
    let pack = |o: u32| AnchorPack {
        height: floor + o,
        hash: headers[o as usize].hash(),
        chain_work: Work::from((1u64 << 40) + u64::from(o)),
        headers: std::array::from_fn(|i| *headers[o as usize - 24 + i].raw()),
    };
    let setup = ChainHostSetup {
        packs: offsets.iter().map(|&o| pack(o)).collect(),
        ..ChainHostSetup::new(config, llmq, None, SpvFailStop::shared(), sporks)
    };
    let host = SpvChainHost::open_on(h.clone(), setup.clone()).await.unwrap();
    let above = (meta(h.store()).anchor.1 - floor + 1) as usize;
    for part in headers[above..=(tip - floor) as usize].chunks(2_000) {
        let reply = host.handle().headers(PEER, bridged(part)).await.unwrap();
        assert_eq!((reply.stop, reply.refused), (None, None));
    }
    let p = host.pinned().unwrap();
    assert_eq!(p.snap.tip.tip_hash, headers[(tip - floor) as usize].hash());
    (host, setup)
}

/// The capture's header at `height`.
pub(super) fn captured(height: u32) -> Header {
    let (floor, headers) = capture();
    headers[(height - floor) as usize]
}

/// The rig's engine, synced to [`TIP`] with its retention run there.
fn rig() -> CaptureRig {
    let mut rig = CaptureRig::testnet(TIP);
    let CaptureRig {
        engine,
        chain,
        config,
    } = &mut rig;
    engine.tip_changed(chain, config).expect("the rig's chain reads");
    rig
}

/// The host's latest publication as the engine's view.
fn view(h: &Mem, host: &SpvChainHost) -> PinnedMnChain {
    PinnedMnChain::new(host.pinned().expect("live"), meta(h).anchor.1)
}

/// A testnet store holding the rig engine's rows, and its host.
async fn committed(h: &Mem) -> (SpvChainHost, ChainHostSetup, CaptureRig) {
    let (host, setup) = testnet_host(h).await;
    let mut rig = rig();
    h.commit_mn(rig.engine.take_dirty(), Commit::Buffered).unwrap();
    (host, setup, rig)
}

fn mn_rows(h: &Mem) -> Vec<(Cf, Vec<u8>, Vec<u8>)> {
    let cfs = Subscriber::MN_CFS;
    let read = h.mn_read();
    [cfs.lists, cfs.quorums, cfs.snapshots]
        .into_iter()
        .flat_map(|cf| read.iter_prefix(cf, &[]).map(move |r| r.map(|(k, v)| (cf, k, v))))
        .collect::<dash_kv::Result<_>>()
        .unwrap()
}

/// The store's rows and locator are gone, and the engine is a new one.
fn assert_reset(h: &Mem, engine: &MasternodeListEngine) {
    assert_eq!(mn_rows(h), Vec::new());
    assert_eq!(h.locator(Subscriber::Masternodes).unwrap(), None);
    assert_eq!(engine.progress(), 0);
    assert!(engine.latest_masternode_list().is_none(), "a new engine holds no list");
}

/// Core's quorums of each type the capture lists at or below [`TIP`]'s window.
fn quorums(rig: &CaptureRig) -> Vec<(dash_params::LlmqType, dash_primitives::QuorumHash)> {
    let c = &rig.config.params().consensus;
    [
        (c.llmq_type_chain_locks, 1_574_400),
        (c.llmq_type_chain_locks, 1_574_472),
        (c.llmq_type_platform, 1_574_400),
        (c.llmq_type_dip0024_instant_send, 1_574_208),
    ]
    .into_iter()
    .map(|(t, height)| (t, rig.quorum(t, height).expect("Core lists it").0))
    .collect()
}

#[tokio::test]
async fn an_empty_store_opens_new() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let host = SpvChainHost::open_on(h.clone(), setup(false, None)).await.unwrap();
    let (engine, how) = open_mn_engine(h.as_ref(), &view(&h, &host)).unwrap();
    assert_eq!(how, MnOpened::New);
    assert_eq!(engine.progress(), 0);
    assert_eq!(h.locator(Subscriber::Masternodes).unwrap(), None);
}

/// The rows reload on the pinned chain to the engine the rig's chain reloads: the same progress
/// and lookups, and nothing to write after the same tip.
#[tokio::test]
async fn committed_rows_reload_to_the_same_engine() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let (host, _setup, rig) = committed(&h).await;
    let v = view(&h, &host);
    let (mut loaded, how) = open_mn_engine(h.as_ref(), &v).unwrap();
    assert_eq!(how, MnOpened::Loaded);
    let mut on_rig =
        MasternodeListEngine::load(&h.mn_read(), Subscriber::MN_CFS, Mode::Client, &rig.chain)
            .unwrap();
    assert_eq!(loaded.progress(), on_rig.progress());
    let mut found = 0;
    for (t, q) in quorums(&rig) {
        let at = |e: &MasternodeListEngine, c: &dyn MnChain| {
            e.lookup_quorum(t, &q, TIP, c, &rig.config).unwrap()
        };
        let answer = at(&rig.engine, &rig.chain);
        found += usize::from(matches!(answer, dash_mnlist::Lookup::Found(_)));
        assert_eq!(at(&loaded, &v), answer, "{t:?} {q:?}");
        assert_eq!(at(&on_rig, &rig.chain), answer, "{t:?} {q:?}");
    }
    assert!(found > 0, "some quorum is found");
    loaded.tip_changed(&v, &rig.config).unwrap();
    on_rig.tip_changed(&rig.chain, &rig.config).unwrap();
    assert_eq!(loaded.progress(), on_rig.progress());
    assert!(loaded.latest_masternode_list().is_some());
    assert_eq!(loaded.latest_masternode_list(), rig.engine.latest_masternode_list());
    let w = loaded.take_dirty();
    assert!(w.is_empty(), "the reloaded engine holds what was committed");
    assert_eq!(w.locator(), Some((v.active_tip().unwrap().hash, TIP)));
}

/// Rows whose locator another chain does not know reset, with the reason, in one Durable write.
#[tokio::test]
async fn a_locator_off_the_pinned_chain_resets() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let (_host, _setup, rig) = committed(&h).await;
    let other_dir = tempfile::tempdir().unwrap();
    let other = mem(&other_dir);
    let (_other_host, p, _, _) = pinned_host(&other, &small_window()).await;
    let (engine, how) =
        open_mn_engine(h.as_ref(), &PinnedMnChain::new(p, meta(&other).anchor.1)).unwrap();
    let tip = rig.chain.hash(TIP);
    assert_eq!(
        how,
        MnOpened::Reset(MnResetReason::UnknownLocator {
            height: TIP,
            hash: tip
        })
    );
    assert_reset(&h, &engine);
}

/// Each row the live checks reject resets the engine, naming the table.
#[tokio::test]
async fn a_row_the_live_checks_reject_resets() {
    type Tamper = fn(&Mem, &[(Cf, Vec<u8>, Vec<u8>)]);
    let cfs = Subscriber::MN_CFS;
    let cases: [(&str, &str, &str, Tamper); 3] = [
        (
            "a quorum row under another commitment's hash",
            "mn_quorums",
            "commitment's hash",
            |h, rows| {
                let (cf, key, value) =
                    rows.iter().find(|r| r.0 == Subscriber::MN_CFS.quorums).unwrap();
                let mut other = key.clone();
                other[1] ^= 0xff;
                h.put_mn_row(*cf, key, None).unwrap();
                h.put_mn_row(*cf, &other, Some(value)).unwrap();
            },
        ),
        ("a set naming a missing commitment", "mn_lists", "no row holds", |h, rows| {
            for (cf, key, _) in rows.iter().filter(|r| r.0 == Subscriber::MN_CFS.quorums) {
                h.put_mn_row(*cf, key, None).unwrap();
            }
        }),
        ("a list row that does not decode", "mn_lists", "", |h, rows| {
            let (cf, key, _) =
                rows.iter().find(|r| r.0 == Subscriber::MN_CFS.lists && r.1[0] == b'L').unwrap();
            h.put_mn_row(*cf, key, Some(&[0xff])).unwrap();
        }),
    ];
    for (what, table, why, tamper) in cases {
        let dir = tempfile::tempdir().unwrap();
        let h = mem(&dir);
        let (host, _setup, _rig) = committed(&h).await;
        let rows = mn_rows(&h);
        assert!(rows.iter().any(|r| r.0 == cfs.quorums), "{what}: quorum rows");
        tamper(&h, &rows);
        let (engine, how) = open_mn_engine(h.as_ref(), &view(&h, &host)).unwrap();
        let MnOpened::Reset(MnResetReason::Corrupt {
            table: t,
            reason,
        }) = how
        else {
            panic!("{what}: {how:?}");
        };
        assert_eq!(t, table, "{what}");
        assert!(reason.contains(why), "{what}: {reason}");
        assert_reset(&h, &engine);
    }
}

/// A view whose generation was replaced is a typed error, not a reset: the rows stay.
#[tokio::test]
async fn a_retired_view_is_an_error_not_a_reset() {
    let dir = tempfile::tempdir().unwrap();
    let h = mem(&dir);
    let (_host, _setup, _rig) = committed(&h).await;
    let rows = mn_rows(&h);
    let other_dir = tempfile::tempdir().unwrap();
    let other = mem(&other_dir);
    let (other_host, p, _, _) = pinned_host(&other, &small_window()).await;
    let old = PinnedMnChain::new(p, meta(&other).anchor.1);
    other_host.handle().replace(pack_anchor(&pack(10000, 1_000_000))).await;
    let e = open_mn_engine(h.as_ref(), &old).map(|(_, how)| how).unwrap_err();
    assert!(e.is_retired(), "{e:?}");
    assert!(matches!(e, MnOpenError::Load(MnLoadError::View(_))), "{e:?}");
    assert_eq!(mn_rows(&h), rows, "nothing was reset");
    assert!(h.locator(Subscriber::Masternodes).unwrap().is_some());
}
