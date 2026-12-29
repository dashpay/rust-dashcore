use super::*;
use crate::chain::build::Lock;
use crate::chain::core::Schedule;
use crate::chain::evo_image::{EvoImage, LoadError, load_cut};
use crate::chain::generate::fee_total;
use crate::chain::mutate::{Cx, EVO_BANK, EvoCx, EvoRow, Expect, Mode, Par, Site};
use crate::chain::quorum;

/// The commitments a block at `height` on `parent` must carry, as the generator's default pick
/// (null) makes them.
pub(crate) fn due(w: &World, parent: usize, height: u32) -> Vec<TxPlan> {
    let due: Vec<quorum::Due> =
        w.quorums.due_slots(w, parent, height).into_iter().map(quorum::Due::from).collect();
    let picks: Vec<quorum::Pick<'_>> = due.iter().map(|_| quorum::Pick::Null).collect();
    quorum::build_commitments(&due, height, &picks, &std::collections::HashMap::new())
        .expect("the nulls")
}

/// A sealed block on `w`'s tip with its due commitments and no other body, as the generator
/// builds an empty one, and its tag.
pub(crate) fn generated(w: &mut World) -> (BlockPlan, u64) {
    let tip = w.tip;
    let height = w.blocks[tip].height + 1;
    let mut txs = vec![TxPlan::simple(Vec::new(), Vec::new())];
    txs.extend(due(w, tip, height));
    w.tag += 1;
    let mut plan = BlockPlan {
        prev: w.blocks[tip].hash,
        version: crate::chain::build::VERSION_BITS_TOP,
        time: w.blocks[tip].time + crate::chain::build::SPACING,
        bits: crate::chain::build::REGTEST_BITS,
        txs,
        merkle_override: None,
    };
    evo::seal(w, tip, &mut plan, w.tag, |_| {}).expect("sealed");
    (plan, w.tag)
}

/// `row`'s builder applied to `plan` on `w`'s tip where its precondition holds, as the
/// generator applies it; whether it built.
pub(crate) fn bank_apply(w: &mut World, plan: &mut BlockPlan, tag: u64, row: &EvoRow) -> bool {
    let tip = w.tip;
    let height = w.blocks[tip].height + 1;
    let cx = EvoCx::new(w, tip, tag);
    let mx = Cx {
        height,
        mtp: 0,
        mocktime: 0,
        coins: &[],
        immature: None,
        l3: None,
        prior: &[],
        evo: Some(&cx),
    };
    let builds = (row.can_build)(plan, &mx);
    if builds {
        (row.op.apply)(plan, &mx);
    }
    builds
}

/// `cut`'s image, or `None` where the images are not present.
pub(crate) fn image(cut: &str) -> Option<EvoImage> {
    match load_cut(cut) {
        Ok(img) => Some(img),
        Err(LoadError::MissingDefault(_)) => None,
        Err(e) => panic!("{cut}: {e}"),
    }
}

/// `schedule`'s image world, loaded.
pub(crate) fn world(schedule: Schedule) -> Option<World> {
    let mut w = image(schedule.name())?.world(schedule);
    w.loaded();
    Some(w)
}

/// The largest keyed pool coin of `w` at `tip`, not reserved, which must be worth at least
/// `value`.
pub(crate) fn keyed_coin(w: &World, tip: usize, value: i64) -> Coin {
    let height = w.blocks[tip].height + 1;
    let coin = w
        .utxos(tip)
        .into_values()
        .filter(|c| evo::keyed(c) && !evo::reserved(w, c) && c.mature_at(height))
        .max_by_key(|c| c.value)
        .expect("a keyed coin");
    assert!(coin.value >= value, "the largest keyed coin holds {}", coin.value);
    coin
}

#[test]
fn fresh_index_is_the_first_index_neither_the_pool_nor_the_block_holds() {
    let mut pool = CreditPool::default();
    assert_eq!(fresh_index(&pool, &[]), 0);
    for i in [0, 1, 3] {
        assert!(pool.indexes.add(i));
    }
    assert_eq!(fresh_index(&pool, &[]), 2);
    assert_eq!(fresh_index(&pool, &[2]), 4);
    assert_eq!(fresh_index(&pool, &[2, 4, 5]), 6);
}

/// The credit block of `EVO_BANK`: each operator's builder in order, named and staged as the
/// operator, rejecting with both of its V24 forms where they differ, and expecting its V24
/// reject at that reject's census site.
#[test]
fn the_bank_holds_each_credit_builder_in_order() {
    let start = EVO_BANK.iter().position(|r| r.op.name == ops::OPS[0].name()).expect("the block");
    for (i, op) in ops::OPS.into_iter().enumerate() {
        assert_eq!(op as usize, i, "{}", op.name());
        let b = &EVO_BANK[start + i].op;
        assert_eq!((b.name, b.stage, b.par), (op.name(), op.stage(), false));
        let both = [op.reject(true), op.reject(false)];
        let rejects = if op.two_rejects() {
            &both[..]
        } else {
            &both[..1]
        };
        assert_eq!(b.rejects, rejects, "{}", op.name());
        assert_eq!(b.variants.len(), 1);
        let Expect::Reject {
            reason,
            occurrence,
        } = (b.variants[0].expect)(Mode::Submit, Par::One, Site::Reg)
        else {
            panic!("{}: not a reject", op.name());
        };
        assert_eq!((reason, occurrence), (op.reject(true), op.occurrence(true)));
        for v24 in [true, false] {
            let site = op.occurrence(v24);
            assert!(site.ends_with(&format!(":{}", op.reject(v24))), "{site}");
        }
    }
}

/// On S3's tip each credit builder changes the generated block: the coinbase operators its
/// coinbase alone, every other its body, which the coinbase is sealed to.
#[test]
fn each_credit_builder_changes_the_generated_block() {
    let Some(mut w) = world(Schedule::S3) else {
        return;
    };
    let start = EVO_BANK.iter().position(|r| r.op.name == ops::OPS[0].name()).expect("the block");
    for (i, op) in ops::OPS.into_iter().enumerate() {
        let (mut plan, tag) = generated(&mut w);
        let before = plan.clone();
        assert!(bank_apply(&mut w, &mut plan, tag, &EVO_BANK[start + i]), "{}", op.name());
        let cb_only = matches!(
            op,
            ops::Op::CbtxAssetlockedAmount
                | ops::Op::CbtxVersion
                | ops::Op::CbTypeNotCbtx
                | ops::Op::CbV3WrongType
        );
        if cb_only {
            assert_eq!(plan.txs[1..], before.txs[1..], "{}", op.name());
            assert_ne!(plan.txs[0], before.txs[0], "{}", op.name());
        } else {
            assert_eq!(plan.txs[..before.txs.len()][1..], before.txs[1..], "{}", op.name());
            assert!(plan.txs.len() > before.txs.len(), "{}", op.name());
        }
    }
}

/// On S3's tip each kept credit row builds its operation as one transaction more than the
/// generated block's, a lock's change tracked back to its key; `EVO_KEPT` declares it with its
/// census row, and the built block carries it.
#[test]
fn each_kept_credit_row_builds_on_s3_and_is_declared_with_its_row() {
    use crate::chain::mutate::EVO_KEPT;
    use crate::chain::world::{Block, Held, Seq};

    let Some(mut w) = world(Schedule::S3) else {
        return;
    };
    for v in ops::VALID {
        let row = EVO_BANK.iter().find(|r| r.op.name == v.name()).expect("the bank row");
        assert!(row.op.rejects.is_empty(), "{}", v.name());
        let expect = (row.op.variants[0].expect)(Mode::Submit, Par::One, Site::Reg);
        assert!(matches!(expect, Expect::Accept), "{}", v.name());
        let kept = EVO_KEPT.iter().find(|k| k.name == v.name()).expect("declared kept");
        assert_eq!(kept.row, Some(v.row()));
        let (mut plan, tag) = generated(&mut w);
        let before = plan.txs.len();
        assert!(bank_apply(&mut w, &mut plan, tag, row), "{}", v.name());
        assert_eq!(plan.txs.len(), before + 1, "{}", v.name());
        let ty = if v == ops::Valid::Lock {
            lock_type()
        } else {
            unlock_type()
        };
        assert_eq!(plan.txs[before].tx_type, ty, "{}", v.name());
        let built = plan.build();
        let mut creates = Vec::new();
        (kept.track)(&mut w, &plan, &built, 0, &mut creates);
        assert_eq!(creates.is_empty(), v != ops::Valid::Lock, "{}", v.name());
        let tip = w.tip;
        let id = w.add(Block {
            hash: built.hash,
            parent: Some(tip),
            height: w.blocks[tip].height + 1,
            time: plan.time,
            built: Some(built),
            creates: Vec::new(),
            spends: Vec::new(),
            held: Held::Nothing,
            invalid: false,
            mutation: None,
            seq: Seq::Arrived,
            durable: None,
        });
        assert!(carries(&w, id, ty), "{}", v.name());
        assert!(!carries(&w, id, crate::chain::mnhf::signal_type()), "{}", v.name());
    }
}

/// `disconnected` is the old tip's chain above the fork, newest first, and empty where the new
/// tip is on the old one's chain.
#[test]
fn disconnected_is_the_old_chain_above_the_fork() {
    use crate::chain::world::{Block, Held, Seq};

    let block = |n: u8, parent: Option<usize>, height: u32| Block {
        hash: [n; 32],
        parent,
        height,
        time: 0,
        built: None,
        creates: Vec::new(),
        spends: Vec::new(),
        held: Held::Data,
        invalid: false,
        mutation: None,
        seq: Seq::Loaded,
        durable: None,
    };
    // 0 ← 1 ← 2 ← 3, and 1 ← 4 ← 5.
    let chain = (0..4u8).map(|h| block(h, usize::from(h).checked_sub(1), u32::from(h))).collect();
    let mut w = World::from_chain(chain, 0);
    let four = w.add(block(4, Some(1), 2));
    let five = w.add(block(5, Some(four), 3));
    let gone = |old, new| disconnected(&w, old, new).collect::<Vec<_>>();
    assert_eq!(gone(3, five), [3, 2]);
    assert_eq!(gone(five, 3), [five, four]);
    assert!(gone(2, 3).is_empty());
    assert!(gone(3, 3).is_empty());
}

/// A builder whose body needs V24 at the block cannot build below it (S5's tip is below V24's
/// height): its precondition fails, and its body run there anyway panics.
#[test]
fn the_unlock_root_builder_cannot_build_below_v24() {
    let Some(mut w) = world(Schedule::S5) else {
        return;
    };
    let row = EVO_BANK.iter().find(|r| r.op.name == "cbtx_assetunlock_root").expect("the row");
    let (mut plan, tag) = generated(&mut w);
    let before = plan.clone();
    assert!(!bank_apply(&mut w, &mut plan, tag, row));
    assert_eq!(plan.txs, before.txs);
    let tip = w.tip;
    let cx = EvoCx::new(&mut w, tip, tag);
    let mx = Cx {
        height: 0,
        mtp: 0,
        mocktime: 0,
        coins: &[],
        immature: None,
        l3: None,
        prior: &[],
        evo: Some(&cx),
    };
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        (row.op.apply)(&mut plan, &mx);
    }));
    assert!(ran.is_err(), "the body built below V24");
}

#[test]
fn an_unlock_to_the_limit_leaves_the_fee_inside_it() {
    assert_eq!(to_limit_amount(100_000), Some(100_000 - i64::from(UNLOCK_FEE)));
    assert_eq!(to_limit_amount(i64::from(UNLOCK_FEE)), None);
    assert_eq!(to_limit_amount(0), None);
}

/// A lock leaves its change's difference as fee; an unlock leaves its payload's fee, whatever
/// it withdraws, as the generator's fee rule (Core's input check) takes it.
#[test]
fn a_lock_and_an_unlock_leave_their_change_and_payload_fees() {
    let Some(w) = world(Schedule::S3) else {
        return;
    };
    let tip = w.tip;
    let utxos = w.utxos(tip);
    let coin = keyed_coin(&w, tip, 10 * 100_000_000);
    let lock = valid_lock(&w, w.blocks[tip].height + 1, &coin, 2, 100_000_000).expect("a lock");
    assert_eq!(lock.outputs[0], (200_000_000, EMPTY_RETURN.to_vec()));
    assert_eq!(fee_total(std::slice::from_ref(&lock), &utxos), LOCK_FEE);
    let (unlock, _) = asset_unlock(UNLOCK_V2, 7, 1, [1; 32], vec![(5_000_000, vec![0x51])]);
    assert_eq!(fee_total(&[lock, unlock], &utxos), LOCK_FEE + i64::from(UNLOCK_FEE));
}

/// The payload versions follow V24 at the block: 2 on S3, 1 on S5 below 1250 and 2 from it,
/// 1 on S5a.
#[test]
fn lock_and_unlock_versions_follow_v24_at_the_block() {
    for (schedule, heights) in [
        (Schedule::S3, vec![(1397, LOCK_V2)]),
        (Schedule::S5, vec![(1241, LOCK_V1), (1249, LOCK_V1), (1250, LOCK_V2)]),
        (Schedule::S5a, vec![(991, LOCK_V1), (1054, LOCK_V1)]),
    ] {
        let Some(w) = world(schedule) else {
            return;
        };
        for (h, v) in heights {
            assert_eq!(version_at(&w, h), v, "{} at {h}", schedule.name());
        }
    }
}

/// A valid unlock names the platform quorum the signing-quorum helper picks for its request
/// id, is requested at the parent's height and withdraws what it is given.
#[test]
fn a_valid_unlock_names_the_helpers_platform_quorum() {
    for schedule in [Schedule::S3, Schedule::S5, Schedule::S5a] {
        let Some(mut w) = world(schedule) else {
            return;
        };
        let tip = w.tip;
        let index = next_index(&mut w, tip, &[]).expect("an index");
        let row = unlock_quorum(&w, tip, index).expect("a platform quorum");
        assert_eq!(w.quorums.rows[row].llmq_type, PLATFORM);
        let tx =
            valid_unlock(&w, tip, index, 1_000_000, Lock::True.script_pubkey()).expect("an unlock");
        let p = AssetUnlock::decode(&mut &tx.extra_payload[..]).expect("its payload");
        assert_eq!(p.index(), index);
        assert_eq!(p.requested_height(), w.blocks[tip].height);
        assert_eq!(*p.quorum_hash().as_bytes(), w.quorums.rows[row].quorum_hash);
        assert_ne!(p.quorum_sig(), BlsSigBytes::from([0; 96]), "signed");
        assert_eq!(tx.outputs, vec![(1_000_000, Lock::True.script_pubkey())]);
        assert!(tx.inputs.is_empty());
    }
}

/// The valid credit ops on both sides: a lock, an unlock at a fresh index and an unlock to the
/// limit, each block accepted by Core and the node with every plane equal (post `credit_pool`
/// included), and the model's pool after each block what Core's post holds.
#[cfg(feature = "sut")]
#[test]
fn valid_credit_ops_are_accepted_on_both_sides() {
    use crate::chain::diff::Judgement;

    for schedule in [Schedule::S3, Schedule::S5, Schedule::S5a] {
        let Some(mut pair) = pair::Pair::open(schedule) else {
            return;
        };
        let name = schedule.name();
        let tip = pair.w.tip;
        let coin = keyed_coin(&pair.w, tip, 4 * 100_000_000);
        let height = pair.w.blocks[tip].height + 1;
        let lock = valid_lock(&pair.w, height, &coin, 3, 100_000_000).expect("a lock");
        let before = evo::state(&mut pair.w, tip).expect("its state").pool.locked;
        let (id, j) = pair.mine(vec![lock]);
        assert!(matches!(j, Judgement::Same(_)), "{name} lock: {j:?}");
        assert_eq!(pair.class(), "ok", "{name} lock");
        let after = evo::state(&mut pair.w, id).expect("its state").pool.locked;
        assert!(after >= before + 3 * 100_000_000, "{name}: {before} → {after}");

        let index = next_index(&mut pair.w, id, &[]).expect("an index");
        let unlock = valid_unlock(&pair.w, id, index, 2_000_000, Lock::True.script_pubkey())
            .expect("an unlock");
        let (id, j) = pair.mine(vec![unlock]);
        assert!(matches!(j, Judgement::Same(_)), "{name} unlock: {j:?}");
        assert_eq!(pair.class(), "ok", "{name} unlock");
        assert!(evo::state(&mut pair.w, id).expect("state").pool.indexes.contains(index));

        let lim = limit(&mut pair.w, id).expect("the limit");
        let amount = to_limit_amount(lim).expect("a limit above the fee");
        let index = next_index(&mut pair.w, id, &[]).expect("an index");
        let unlock = valid_unlock(&pair.w, id, index, amount, Lock::True.script_pubkey())
            .expect("an unlock");
        let (_, j) = pair.mine(vec![unlock]);
        assert!(matches!(j, Judgement::Same(_)), "{name} to the limit: {j:?}");
        assert_eq!(pair.class(), "ok", "{name} to the limit ({lim})");
    }
}

/// S5: blocks from the cut's tip through 1250 are accepted on both sides with every plane
/// equal; the block at 1250 carries CbTx version 4 and the model's pool limit after it is
/// Core's. An unlock at 1251 to the model's V24 limit, at payload version 2, is accepted.
#[cfg(feature = "sut")]
#[test]
fn s5s_block_at_1250_carries_cbtx_v4_and_v24s_limit_on_both_sides() {
    use crate::chain::build::VERSION_BITS_TOP;
    use crate::chain::diff::Judgement;

    let Some(mut pair) = pair::Pair::open(Schedule::S5) else {
        return;
    };
    let mut id = pair.w.tip;
    while pair.w.blocks[id].height < 1250 {
        let (next, j) = pair.mine_version(VERSION_BITS_TOP);
        let height = pair.w.blocks[next].height;
        assert!(matches!(j, Judgement::Same(_)), "{height}: {j:?}");
        assert_eq!(pair.class(), "ok", "{height}");
        id = next;
    }
    let built = pair.w.blocks[id].built.as_ref().expect("built");
    let coinbase = &BlockPlan::from_block(&built.bytes).expect("decodes").txs[0];
    let version = u16::from_le_bytes([coinbase.extra_payload[0], coinbase.extra_payload[1]]);
    assert_eq!(version, 4, "CbTx version at 1250");
    let lim = limit(&mut pair.w, id).expect("the limit");
    let post = pair.post().credit_pool.clone().expect("post credit pool");
    assert_eq!(lim, post.limit, "the model's limit after 1250 is Core's");

    let amount = to_limit_amount(lim).expect("a limit above the fee");
    let index = next_index(&mut pair.w, id, &[]).expect("an index");
    let unlock =
        valid_unlock(&pair.w, id, index, amount, Lock::True.script_pubkey()).expect("an unlock");
    assert_eq!(unlock_version(&unlock), UNLOCK_V2);
    let (_, j) = pair.mine(vec![unlock]);
    assert!(matches!(j, Judgement::Same(_)), "1251: {j:?}");
    assert_eq!(pair.class(), "ok", "1251 to the limit ({lim})");
}

#[cfg(feature = "sut")]
fn unlock_version(tx: &TxPlan) -> u8 {
    AssetUnlock::decode(&mut &tx.extra_payload[..]).expect("an unlock payload").version()
}

/// Every credit operator's block on the cut's tip, on both sides: Core rejects it with the
/// operator's reason and the node judges equal. S3 has V24 active at the block, S5 not; the
/// operator that needs a version 2 unlock runs on S3 only.
#[cfg(feature = "sut")]
#[test]
fn every_credit_operator_reaches_its_reject_on_both_sides() {
    use crate::chain::diff::Judgement;

    let mut misses = Vec::new();
    for schedule in [Schedule::S3, Schedule::S5] {
        let Some(mut pair) = pair::Pair::open(schedule) else {
            return;
        };
        let name = schedule.name();
        let v24 = version_at(&pair.w, pair.w.blocks[pair.w.tip].height + 1) == LOCK_V2;
        for op in ops::OPS.into_iter().filter(|op| v24 || !op.needs_v24()) {
            let want = op.reject(v24);
            match pair.mine_op(op) {
                Err(e) => misses.push(format!("{name} {}: not built: {e}", op.name())),
                Ok((_, j)) => {
                    let got = pair.class();
                    eprintln!(
                        "{name} {}: {got} ({})",
                        op.name(),
                        if matches!(j, Judgement::Same(_)) {
                            "same"
                        } else {
                            "DIFF"
                        }
                    );
                    if got != want || !matches!(j, Judgement::Same(_)) {
                        misses.push(format!("{name} {}: want {want}, got {got}, {j:?}", op.name()));
                    }
                }
            }
        }
    }
    assert!(misses.is_empty(), "{misses:#?}");
}

/// `schedule`'s seed for census row `row` (`diff_chain_evo_<schedule>/<row>.prog` under
/// `tests/chain_seeds`) run on both sides as the diff target runs an input, or `None` where the
/// images are not present.
#[cfg(feature = "sut")]
pub(crate) fn run_seed(schedule: Schedule, row: &str) -> Option<crate::chain::run::Run> {
    run_seed_as(schedule, row, crate::chain::run::Mode::Diff, 0)
}

/// [`run_seed`] in `mode`, without the seed's last `dropped` ops.
pub(crate) fn run_seed_as(
    schedule: Schedule,
    row: &str,
    mode: crate::chain::run::Mode,
    dropped: usize,
) -> Option<crate::chain::run::Run> {
    use crate::chain::intent::{Encoding, Program};
    use crate::chain::run::Runner;

    image(schedule.name())?;
    let dir = format!("tests/chain_seeds/diff_chain_evo_{}", schedule.name().to_lowercase());
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir).join(format!("{row}.prog"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut program = Program::parse(&text).unwrap_or_else(|e| panic!("{row}: {e}"));
    let kept = program.intents.len().checked_sub(dropped).expect("ops to drop");
    program.intents.truncate(kept);
    let mut runner =
        Runner::with_mode(dash_oracle_sys::Pin::V24_0, schedule, mode).expect("a runner");
    runner.encoding = Encoding::Evo1;
    Some(runner.run(&program).expect("no shim fault"))
}

/// `row`'s seed on `schedule`, run Core-only, runs every op and does not credit `row` (MGR
/// DEC-3126: a Core-only run credits no row read off a kept block).
pub(crate) fn core_only_leaves_out(schedule: Schedule, row: &str) {
    use crate::chain::run::{End, Mode};

    let Some(run) = run_seed_as(schedule, row, Mode::CoreOnly, 0) else {
        return;
    };
    assert!(matches!(run.end, End::Done), "{row}: {:?}", run.end);
    assert_eq!(run.census.rows.get(row), None, "{row}");
}

/// Each of `rows`' seeds on `schedule` without its last op reaches its row: the row is credited
/// at the step that makes it, not at the next one. The misses.
#[cfg(feature = "sut")]
pub(crate) fn rows_reach_without_the_last_op(schedule: Schedule, rows: &[&str]) -> Vec<String> {
    use crate::chain::run::{End, Mode};

    let mut misses = Vec::new();
    for &row in rows {
        let Some(run) = run_seed_as(schedule, row, Mode::Diff, 1) else {
            return Vec::new();
        };
        if !matches!(run.end, End::Done) || !run.census.rows.contains_key(row) {
            misses.push(format!("{row}: {:?}, rows {:?}", run.end, run.census.rows));
        }
    }
    misses
}

/// Each of `ops`' seeds on `schedule` (`evo.reject.<name>`): the run ends with both sides
/// equal at every step, and Core refused one block with the operator's reject. The misses.
#[cfg(feature = "sut")]
pub(crate) fn seeds_reach(schedule: Schedule, ops: &[(&str, &str)]) -> Vec<String> {
    use crate::chain::run::End;

    let mut misses = Vec::new();
    for &(name, reject) in ops {
        let Some(run) = run_seed(schedule, &format!("evo.reject.{name}")) else {
            return Vec::new();
        };
        let got: Vec<_> = run.census.rejects.iter().collect();
        if !matches!(run.end, End::Done) {
            misses.push(format!("{name}: {:?}, rejects {got:?}", run.end));
        } else if run.census.rejects.get(reject) != Some(&1) {
            misses.push(format!(
                "{name}: want one {reject}, got {got:?}, avoided {:?}, ops {:?}",
                run.census.avoided, run.census.ops
            ));
        }
    }
    misses
}

/// Each of `rows`' seeds on `schedule`: the run ends with both sides equal at every step, and
/// the census has the row. The misses.
#[cfg(feature = "sut")]
pub(crate) fn rows_reach(schedule: Schedule, rows: &[&str]) -> Vec<String> {
    use crate::chain::run::End;

    let mut misses = Vec::new();
    for &row in rows {
        let Some(run) = run_seed(schedule, row) else {
            return Vec::new();
        };
        if !matches!(run.end, End::Done) || !run.census.rows.contains_key(row) {
            misses.push(format!("{row}: {:?}, rows {:?}", run.end, run.census.rows));
        }
    }
    misses
}

/// S3's seeds of the kept credit rows and of the unlock reorg reach their rows.
#[cfg(feature = "sut")]
#[test]
fn the_credit_row_seeds_reach_their_rows_on_s3() {
    let mut rows: Vec<_> = ops::VALID.iter().map(|v| v.row()).collect();
    rows.push("evo.credit.reorg_unlock");
    let misses = rows_reach(Schedule::S3, &rows);
    assert!(misses.is_empty(), "{misses:#?}");
}

/// S5's seed of an unlock to the limit at V24's first rule after blocks under V22's reaches
/// `evo.credit.limit_v22_to_v24`.
#[cfg(feature = "sut")]
#[test]
fn the_limit_v22_to_v24_seed_reaches_its_row_on_s5() {
    let misses = rows_reach(Schedule::S5, &["evo.credit.limit_v22_to_v24"]);
    assert!(misses.is_empty(), "{misses:#?}");
}

/// The credit rows are credited at the step that makes them: each seed without its last op
/// still reaches its row.
#[cfg(feature = "sut")]
#[test]
fn the_credit_rows_are_credited_at_the_step_that_makes_them() {
    let mut misses = rows_reach_without_the_last_op(Schedule::S3, &["evo.credit.reorg_unlock"]);
    misses.extend(rows_reach_without_the_last_op(Schedule::S5, &["evo.credit.limit_v22_to_v24"]));
    assert!(misses.is_empty(), "{misses:#?}");
}

#[test]
fn a_core_only_run_does_not_credit_reorg_unlock() {
    core_only_leaves_out(Schedule::S3, "evo.credit.reorg_unlock");
}

#[test]
fn a_core_only_run_does_not_credit_limit_v22_to_v24() {
    core_only_leaves_out(Schedule::S5, "evo.credit.limit_v22_to_v24");
}

/// The credit operators whose blocks Core refuses on S3 in `range` of [`ops::OPS`]: their seeds
/// reach their rejects with both sides equal.
#[cfg(feature = "sut")]
fn credit_seeds_reach(range: std::ops::Range<usize>) {
    let ops: Vec<_> = ops::OPS[range].iter().map(|op| (op.name(), op.reject(true))).collect();
    let misses = seeds_reach(Schedule::S3, &ops);
    assert!(misses.is_empty(), "{misses:#?}");
}

#[cfg(feature = "sut")]
#[test]
fn the_lock_seeds_reach_their_rejects_on_both_sides() {
    credit_seeds_reach(0..8);
}

#[cfg(feature = "sut")]
#[test]
fn the_unlock_seeds_reach_their_rejects_on_both_sides() {
    credit_seeds_reach(8..19);
}

#[cfg(feature = "sut")]
#[test]
fn the_cbtx_seeds_reach_their_rejects_on_both_sides() {
    credit_seeds_reach(19..24);
}

/// S5, below V24: the lock operators whose reject is V24's other form reach it.
#[cfg(feature = "sut")]
#[test]
fn s5s_version_1_lock_seeds_reach_their_rejects_on_both_sides() {
    let ops: Vec<_> = ops::OPS
        .iter()
        .filter(|op| op.two_rejects())
        .map(|op| (op.name(), op.reject(false)))
        .collect();
    let misses = seeds_reach(Schedule::S5, &ops);
    assert!(misses.is_empty(), "{misses:#?}");
}

/// S5 below V24, and S5a: each lock operator whose reject is V24's other form credits that
/// form's own occurrence (`CheckAssetLockTx` #12 and #8), never V24's.
#[cfg(feature = "sut")]
#[test]
fn version_1_lock_seeds_credit_their_own_sites() {
    for schedule in [Schedule::S5, Schedule::S5a] {
        for op in ops::OPS.iter().filter(|op| op.two_rejects()) {
            let Some(run) = run_seed(schedule, &format!("evo.reject.{}", op.name())) else {
                break;
            };
            let at = |v24| run.census.inventory.get(op.occurrence(v24));
            assert_eq!(at(false), Some(&1), "{} {}", schedule.name(), op.name());
            assert_eq!(at(true), None, "{} {}", schedule.name(), op.name());
        }
    }
}

/// `unlock_fee`'s and `unlock_dup_index_block`'s bodies fit the parent pool's limit: they build
/// where the limit is their unlock sum, and not one duff below it.
#[test]
fn the_fee_and_duplicate_index_unlocks_fit_the_parent_limit() {
    let Some(mut w) = world(Schedule::S3) else {
        return;
    };
    let tip = w.tip;
    let mut at = (*evo::state(&mut w, tip).expect("the tip's state")).clone();
    let fee = i64::from(UNLOCK_FEE);
    let sums = [
        (ops::Op::UnlockFee, ops::SMALL),
        (ops::Op::UnlockDupIndexBlock, 2 * (ops::SMALL + fee) + 1),
    ];
    for (op, sum) in sums {
        at.pool.current_limit = sum;
        assert!(ops::body(&w, &at, tip, op, &Default::default()).is_ok(), "{op:?} at its sum");
        at.pool.current_limit = sum - 1;
        assert!(ops::body(&w, &at, tip, op, &Default::default()).is_err(), "{op:?} below it");
    }
}

/// DEC-3192 (1): the over-limit and to-the-limit unlocks read the parent pool's `currentLimit`,
/// not its balance: with the two apart, the over-limit unlock is one past the limit, the
/// to-the-limit one at it, and a plain unlock over the limit does not build.
#[test]
fn the_limit_unlocks_read_the_pools_current_limit() {
    let Some(mut w) = world(Schedule::S3) else {
        return;
    };
    let tip = w.tip;
    let mut at = (*evo::state(&mut w, tip).expect("the tip's state")).clone();
    let fee = i64::from(UNLOCK_FEE);
    let limit = 2 * ops::SMALL + fee;
    at.pool.locked = 100 * limit;
    at.pool.current_limit = limit;
    let to_limit = to_limit_amount(limit).expect("an amount");
    let withdrawn =
        |txs: Vec<TxPlan>| txs.iter().flat_map(|t| &t.outputs).map(|o| o.0).sum::<i64>();
    let none = Default::default();
    let over = ops::body(&w, &at, tip, ops::Op::UnlockTooMuch, &none).expect("over the limit");
    assert_eq!(withdrawn(over), to_limit + 1);
    let to = ops::valid_body(&w, &at, tip, ops::Valid::UnlockToLimit, &none).expect("to the limit");
    assert_eq!(withdrawn(to), to_limit);
    at.pool.current_limit = ops::SMALL + fee - 1;
    assert!(ops::valid_body(&w, &at, tip, ops::Valid::Unlock, &none).is_err(), "over the limit");
    at.pool.current_limit = ops::SMALL + fee;
    assert!(ops::valid_body(&w, &at, tip, ops::Valid::Unlock, &none).is_ok(), "at the limit");
}

#[cfg(feature = "sut")]
pub(crate) mod pair {
    use dash_oracle_sys::{ChainOp, Pin};

    use super::*;
    use crate::chain::build::{REGTEST_BITS, SPACING, VERSION_BITS_TOP};
    use crate::chain::core::CoreSut;
    use crate::chain::diff::{Judgement, judge};
    use crate::chain::generate::{absorb, effects};
    use crate::chain::node::NodeSide;
    use crate::chain::step::{ReplyClass, Step};
    use crate::chain::world::{Block, Held, Seq};

    /// A block on `parent` carrying its due commitments and `body`, sealed and recorded in `w`
    /// and its evo model as the generator records one: its id and bytes. With `op`, it is sealed
    /// as the operator's builder seals it ([`ops::seal`]). Without `record`, the block is added
    /// to `w` but not to its evo model. `version` is its header's.
    pub(crate) fn mine_with(
        w: &mut World,
        parent: usize,
        body: Vec<TxPlan>,
        op: Option<ops::Op>,
        record: bool,
        version: i32,
    ) -> (usize, Vec<u8>) {
        let height = w.blocks[parent].height + 1;
        let mut txs = vec![TxPlan::simple(Vec::new(), Vec::new())];
        txs.extend(due(w, parent, height));
        let bare = txs.len();
        txs.extend(body);
        w.tag += 1;
        let tag = w.tag;
        let mut plan = BlockPlan {
            prev: w.blocks[parent].hash,
            version,
            time: w.blocks[parent].time + SPACING,
            bits: REGTEST_BITS,
            txs,
            merkle_override: None,
        };
        let cx = EvoCx::new(w, parent, tag);
        match op {
            Some(op) => ops::seal(&cx, &mut plan, bare, op).expect("sealed"),
            None => drop(cx.seal(&mut plan, |_| {}).expect("sealed")),
        }
        let built = plan.build();
        let bytes = built.bytes.clone();
        let (creates, spends) = effects(&plan, &built, height);
        let id = w.add(Block {
            hash: built.hash,
            parent: Some(parent),
            height,
            time: plan.time,
            built: Some(built),
            creates,
            spends,
            held: Held::Nothing,
            invalid: false,
            mutation: None,
            seq: Seq::Arrived,
            durable: None,
        });
        absorb(w, id, height, &bytes);
        if record {
            evo::record(w, id).expect("the model applies it");
        }
        (id, bytes)
    }

    /// Core's session and the node on a schedule's cut, restored at its input clock, and the
    /// model's world.
    pub(crate) struct Pair {
        core: CoreSut,
        node: NodeSide,
        pub w: World,
        /// Core's step of the last op.
        pub last: Option<(ChainOp, Step)>,
        _dir: tempfile::TempDir,
    }

    impl Pair {
        pub(crate) fn open(schedule: Schedule) -> Option<Pair> {
            let img = image(schedule.name())?;
            let dir = tempfile::tempdir().expect("tempdir");
            let (mut node, _) = NodeSide::start(Pin::V24_0, schedule, dir.path()).expect("node");
            let (mut core, _) = CoreSut::start(Pin::V24_0, schedule).expect("core");
            let n = node.restore(img.input_clock()).expect("node restore");
            let c = core.restore(img.input_clock()).expect("core restore");
            let open = judge(&c.step, &n, &[]);
            assert!(matches!(open, Judgement::Same(_)), "restore: {open:?}");
            let mut w = img.world(schedule);
            w.loaded();
            Some(Pair {
                core,
                node,
                w,
                last: None,
                _dir: dir,
            })
        }

        /// `op` on both sides, judged.
        pub(crate) fn op(&mut self, op: ChainOp) -> Judgement {
            let c = self.core.step(&op).expect("Core's step");
            let n = self.node.step(&op).expect("served");
            assert!(!c.tainted, "a tie decided Core's step");
            let j = judge(&c.step, &n, &[]);
            self.last = Some((op, c.step));
            j
        }

        /// A block of `body` on the model's tip, on both sides: its id and the judgement. The
        /// model's tip moves to it when Core accepts it.
        pub(crate) fn mine(&mut self, body: Vec<TxPlan>) -> (usize, Judgement) {
            self.mine_on(self.w.tip, body)
        }

        pub(crate) fn mine_on(&mut self, parent: usize, body: Vec<TxPlan>) -> (usize, Judgement) {
            self.mine_with(parent, body, None, true, VERSION_BITS_TOP)
        }

        /// An empty block on the model's tip with header `version`.
        pub(crate) fn mine_version(&mut self, version: i32) -> (usize, Judgement) {
            self.mine_with(self.w.tip, Vec::new(), None, true, version)
        }

        /// A block of `body` on the model's tip that Core is expected to reject: not recorded in
        /// the evo model.
        pub(crate) fn mine_bad(&mut self, body: Vec<TxPlan>) -> (usize, Judgement) {
            self.mine_with(self.w.tip, body, None, false, VERSION_BITS_TOP)
        }

        /// A block on the model's tip carrying `op`'s body and change.
        pub(crate) fn mine_op(&mut self, op: ops::Op) -> Result<(usize, Judgement), String> {
            let tip = self.w.tip;
            let at = evo::state(&mut self.w, tip)?;
            let body = ops::body(&self.w, &at, tip, op, &Default::default())?;
            Ok(self.mine_with(tip, body, Some(op), false, VERSION_BITS_TOP))
        }

        fn mine_with(
            &mut self,
            parent: usize,
            body: Vec<TxPlan>,
            op: Option<ops::Op>,
            record: bool,
            version: i32,
        ) -> (usize, Judgement) {
            let (id, bytes) = mine_with(&mut self.w, parent, body, op, record, version);
            let j = self.op(ChainOp::Block(bytes));
            let class = self.class();
            if class == "ok" {
                self.w.tip = id;
                self.w.blocks[id].held = Held::Data;
            } else if class == "Inconclusive" {
                self.w.blocks[id].held = Held::Data;
            } else {
                self.w.blocks[id].invalid = true;
            }
            (id, j)
        }

        /// Core's reply class of the last op: `ok`, or its reject reason.
        pub(crate) fn class(&self) -> String {
            let (op, step) = self.last.as_ref().expect("an op");
            match step.class(op) {
                ReplyClass::Ok => "ok".to_owned(),
                ReplyClass::Reject(r) => r,
                other => format!("{other:?}"),
            }
        }

        /// Core's post after the last op.
        pub(crate) fn post(&self) -> &dash_oracle_sys::Post {
            &self.last.as_ref().expect("an op").1.post
        }
    }
}
