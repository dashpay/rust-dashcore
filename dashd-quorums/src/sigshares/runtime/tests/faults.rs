//! BL-1027: faults on `sigsh-work` tasks are logged without aborting; panics, invariant errors
//! and faults outside a task still abort.

use std::panic::{self, AssertUnwindSafe};
use std::sync::mpsc;
use std::time::Duration;

use super::workers::{Panics, id, in_flight, logged, run, signed, verifiable};
use super::*;
use crate::sigshares::pool::{OnPanic, Pool, run_task};
use crate::sigshares::runtime::Work;

const WAIT: Duration = Duration::from_secs(30);

fn pool_for(fx: &Fx) -> Pool {
    let rt = fx.rt.clone();
    Pool::start(1, &(Arc::new(move |name: &str| rt.panicked(name)) as OnPanic)).unwrap()
}

fn collect(fx: &Fx) -> Vec<Work<FakeQuorum>> {
    let mut work = Vec::new();
    fx.rt.dispatcher_pass(|| false, |w| work.push(w));
    work
}

#[test]
fn a_failed_recovered_sig_ends_the_verify_task_before_later_sources() {
    let fx = fixture_with(verifiable(1), NEVER, Arc::new(FakeOperatorSigner::default()));
    let later = signed(2, 2, id(1));
    fx.rt.on_sig_share(PEER, vec![signed(1, 1, ID)]);
    fx.rt.on_sig_share(PEER + 1, vec![later.clone()]);
    let mut work = collect(&fx);
    assert_eq!(work.len(), 1);
    fx.log.take();
    *fx.rt.h.intake.process_fault.lock().unwrap() = Some(SigningFault::Storage("db".into()));
    run_task(|| run(&fx.rt, work.pop().unwrap(), &ReferenceVerifier));
    assert_eq!(aborts(&fx), 0);
    assert_eq!(
        fx.log.take(),
        vec![Ev::Recovered {
            consider: true,
            s_free: true,
        }]
    );

    fx.rt.handle_new_recovered_sig(&RecoveredSig {
        llmq_type: T,
        quorum_hash: QH.into(),
        id: ID,
        msg_hash: MSG,
        sig: [0; 96],
    });
    fx.rt.maint_pass();
    let announcements = sends(&fx);
    fx.rt.on_sig_share(PEER + 1, vec![later]);
    assert_eq!((announcements, pending(&fx)), (vec![], 1));
}

#[test]
fn a_read_error_ends_the_verify_task_before_later_sources() {
    for (fault, fault_line) in
        [(SigningFault::Storage("db".into()), true), (SigningFault::Stopped, false)]
    {
        let fx = fixture_with(verifiable(2), NEVER, Arc::new(FakeOperatorSigner::default()));
        let later = signed(2, 2, ID);
        fx.rt.on_sig_share(PEER, vec![signed(1, 1, ID)]);
        fx.rt.on_sig_share(PEER + 1, vec![later.clone()]);
        let mut work = collect(&fx);
        assert_eq!(work.len(), 1);
        // Both shares pass verification; the first source's processing read fails.
        *fx.rt.h.intake.reads_before_fault.lock().unwrap() = Some((2, fault.clone()));
        let ((), lines) =
            logged(|| run_task(|| run(&fx.rt, work.pop().unwrap(), &ReferenceVerifier)));
        assert_eq!(aborts(&fx), 0, "{fault:?}");
        assert_eq!(lines.iter().any(|l| l.contains("sig-shares fault")), fault_line, "{lines:?}");
        fx.rt.on_sig_share(PEER + 1, vec![later]);
        assert_eq!(pending(&fx), 1, "{fault:?}: the later source's share was never added");
    }
}

#[test]
fn a_sign_task_read_error_logs_without_aborting_or_recording_a_signed_session() {
    let fx = fixture(2, 0);
    fx.rt.async_sign(fx.q.clone(), ID, MSG);
    let mut work = collect(&fx);
    *fx.rt.h.intake.read_fault.lock().unwrap() = Some(SigningFault::Storage("db".into()));
    let ((), lines) = logged(|| run_task(|| run(&fx.rt, work.pop().unwrap(), &ReferenceVerifier)));
    assert_eq!(aborts(&fx), 0);
    assert!(
        lines.iter().any(|l| l.contains("sig-shares fault: recovered-signature storage fault: db")),
        "{lines:?}"
    );
    *fx.rt.h.intake.read_fault.lock().unwrap() = None;
    fx.rt.locked(&fx.rt.prefetch(), |m, env| {
        m.send_tick(env, &mut fx.rt.h.facts.rng());
        assert!(m.take_concentrated().is_empty());
    });
}

/// A verify task's recovered-signature read fault is logged without aborting. The later task on
/// the same pool is a liveness check only.
// Core: v24.0.6 src/ctpl_stl.h `push`; src/llmq/net_signing.cpp:374-381, :398-462 (:410);
// src/llmq/signing.cpp:61, :659-668; src/dbwrapper.h:355-366
#[test]
fn verify_task_read_fault_logs_without_abort_and_pool_continues() {
    let fx = fixture_with(verifiable(2), 0, Arc::new(FakeOperatorSigner::default()));
    fx.rt.on_sig_share(PEER, vec![signed(1, 1, id(0))]);
    let mut work = collect(&fx);
    assert_eq!(work.len(), 1);
    *fx.rt.h.intake.read_fault.lock().unwrap() = Some(SigningFault::Storage("db".into()));

    let pool = pool_for(&fx);
    let (tx, rx) = mpsc::channel();
    let (rt, w) = (fx.rt.clone(), work.pop().unwrap());
    pool.queue().push(Box::new(move || {
        let ((), lines) = logged(|| run(&rt, w, &ReferenceVerifier));
        tx.send(lines).unwrap();
    }));
    let lines = rx.recv_timeout(WAIT).unwrap();
    assert_eq!(aborts(&fx), 0);
    assert!(
        lines.iter().any(|l| l.contains("sig-shares fault: recovered-signature storage fault: db")),
        "{lines:?}"
    );

    let (done, finished) = mpsc::channel();
    pool.queue().push(Box::new(move || done.send(()).unwrap()));
    finished.recv_timeout(WAIT).unwrap();
    pool.stop();
    assert_eq!(in_flight(&fx), 0);
    assert_eq!(aborts(&fx), 0);
}

/// A `Prefetched` quorum lookup fault raised inside a `sigsh-work` task's locked call logs and
/// does not abort. No task call reads a quorum today, so the test makes the read itself.
// Core: v24.0.6 src/ctpl_stl.h `push`
#[test]
fn a_lookup_fault_in_a_tasks_locked_call_does_not_abort() {
    let fx = fixture(1, 0);
    fx.rt.h.lookup.fail.store(true, Ordering::Relaxed);

    let pool = pool_for(&fx);
    let (tx, rx) = mpsc::channel();
    let rt = fx.rt.clone();
    pool.queue().push(Box::new(move || {
        tx.send(logged(|| {
            rt.locked(&rt.prefetch(), |_, env| env.lookup.get_quorum(T, &QH.into()).is_err())
        }))
        .unwrap();
    }));
    let (failed, lines) = rx.recv_timeout(WAIT).unwrap();
    pool.stop();
    assert!(failed);
    assert_eq!(aborts(&fx), 0);
    assert!(lines.iter().any(|l| l.contains("sig-shares fault: quorum lookup fault")), "{lines:?}");
}

/// A `Storage` fault from `process_recovered_sig` on a sign task is logged without aborting. The
/// later recovered signature is a liveness check only.
// Core: v24.0.6 src/ctpl_stl.h `push`; src/llmq/net_signing.cpp:348-351, :459;
// src/llmq/signing.cpp:146, :607
#[test]
fn sign_task_recovered_sig_storage_fault_does_not_abort_and_later_recovers() {
    let fx = fixture(1, 0);
    *fx.rt.h.intake.process_fault.lock().unwrap() = Some(SigningFault::Storage("db".into()));
    fx.rt.async_sign(fx.q.clone(), id(0), MSG);
    let mut work = collect(&fx);
    assert_eq!(work.len(), 1);

    let pool = pool_for(&fx);
    let (tx, rx) = mpsc::channel();
    let (rt, w) = (fx.rt.clone(), work.pop().unwrap());
    pool.queue().push(Box::new(move || {
        let ((), lines) = logged(|| run(&rt, w, &ReferenceVerifier));
        tx.send(lines).unwrap();
    }));
    let lines = rx.recv_timeout(WAIT).unwrap();
    assert_eq!(aborts(&fx), 0);
    assert!(
        lines.iter().any(|l| l.contains("sig-shares fault: recovered-signature storage fault: db")),
        "{lines:?}"
    );
    assert_eq!(
        fx.log.take(),
        vec![Ev::Recovered {
            consider: true,
            s_free: true,
        }]
    );

    *fx.rt.h.intake.process_fault.lock().unwrap() = None;
    fx.rt.async_sign(fx.q.clone(), id(1), MSG);
    let mut next = collect(&fx);
    assert_eq!(next.len(), 1);
    let (done, finished) = mpsc::channel();
    let (rt, w) = (fx.rt.clone(), next.pop().unwrap());
    pool.queue().push(Box::new(move || {
        run(&rt, w, &ReferenceVerifier);
        done.send(()).unwrap();
    }));
    finished.recv_timeout(WAIT).unwrap();
    pool.stop();
    assert_eq!(
        fx.log.take(),
        vec![Ev::Recovered {
            consider: true,
            s_free: true,
        }]
    );
    assert_eq!(aborts(&fx), 0);
}

/// A verify batch hitting `VerifyError::MissingQuorum` on a `sigsh-work` task still aborts once.
// Core: v24.0.6 src/ctpl_stl.h `push`; src/llmq/net_signing.cpp:374-381, :398-462
#[test]
fn verify_task_missing_quorum_still_aborts_once() {
    let fx = fixture_with(verifiable(2), 0, Arc::new(FakeOperatorSigner::default()));
    fx.rt.on_sig_share(PEER, vec![signed(1, 1, id(0))]);
    let mut work = collect(&fx);
    let Work::Verify(mut batch, guard) = work.pop().unwrap() else {
        panic!("expected a verify task");
    };
    batch.quorums.clear();
    let w = Work::Verify(batch, guard);

    let pool = pool_for(&fx);
    let (done, finished) = mpsc::channel();
    let rt = fx.rt.clone();
    pool.queue().push(Box::new(move || {
        run(&rt, w, &ReferenceVerifier);
        done.send(()).unwrap();
    }));
    finished.recv_timeout(WAIT).unwrap();
    pool.stop();
    let recorded = fx.aborts.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert!(recorded[0].contains("MissingQuorum"), "{recorded:?}");
}

/// A recovered-signature read fault through `on_sig_share` on the calling thread still aborts once.
// Core: v24.0.6 src/llmq/signing.cpp:61, :659-668; src/dbwrapper.h:355-366
#[test]
fn on_sig_share_read_fault_still_aborts_once() {
    let fx = fixture(2, 0);
    *fx.rt.h.intake.read_fault.lock().unwrap() = Some(SigningFault::Storage("db".into()));
    fx.rt.on_sig_share(PEER, vec![share(1)]);
    assert_eq!(
        *fx.aborts.lock().unwrap(),
        vec!["recovered-signature storage fault: db".to_owned()]
    );
}

/// A panicking `sigsh-work` task still aborts, and `panicked` aborts even with the task mark set.
// Core: v24.0.6 src/ctpl_stl.h `push`; src/llmq/net_signing.cpp:374-381
#[test]
fn panicking_sigsh_work_task_still_aborts() {
    let fx = fixture(3, 0);
    fx.rt.on_sig_share(PEER, vec![signed_share(1)]);
    let mut work = collect(&fx);
    assert_eq!(work.len(), 1);

    let pool = pool_for(&fx);
    let (rt, w) = (fx.rt.clone(), work.pop().unwrap());
    pool.queue().push(Box::new(move || run(&rt, w, &Panics)));
    let (done, finished) = mpsc::channel();
    pool.queue().push(Box::new(move || done.send(()).unwrap()));
    finished.recv_timeout(WAIT).unwrap();
    pool.stop();
    assert_eq!(*fx.aborts.lock().unwrap(), ["sigsh-work.0 panicked"]);

    let fx2 = fixture(1, 0);
    run_task(|| fx2.rt.panicked("sigsh-work.0"));
    assert_eq!(*fx2.aborts.lock().unwrap(), ["sigsh-work.0 panicked"]);
}

/// A verify batch hitting `VerifyError::MissingPubKeyShare` on a `sigsh-work` task still aborts.
// Core: v24.0.6 src/ctpl_stl.h `push`; src/llmq/net_signing.cpp:374-381, :428-433
#[test]
fn verify_task_missing_pub_key_share_still_aborts() {
    let fx = fixture(2, 0);
    fx.rt.on_sig_share(PEER, vec![signed_share(1)]);
    let mut work = collect(&fx);
    assert_eq!(work.len(), 1);

    let pool = pool_for(&fx);
    let (done, finished) = mpsc::channel();
    let (rt, w) = (fx.rt.clone(), work.pop().unwrap());
    pool.queue().push(Box::new(move || {
        run(&rt, w, &ReferenceVerifier);
        done.send(()).unwrap();
    }));
    finished.recv_timeout(WAIT).unwrap();
    pool.stop();
    let recorded = fx.aborts.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert!(recorded[0].contains("MissingPubKeyShare"), "{recorded:?}");
}

/// After a `sigsh-work` task returns or unwinds on the current thread, a recovered-signature read
/// fault outside a task on that thread still aborts once.
// Core: v24.0.6 src/ctpl_stl.h `push`; src/llmq/net_signing.cpp:398-462 (:410);
// src/llmq/signing.cpp:61, :659-668; src/dbwrapper.h:355-366
#[test]
fn read_fault_outside_task_after_run_task_still_aborts() {
    let fx = fixture_with(verifiable(2), 0, Arc::new(FakeOperatorSigner::default()));
    fx.rt.on_sig_share(PEER, vec![signed(1, 1, id(0))]);
    let mut work = collect(&fx);
    assert_eq!(work.len(), 1);
    *fx.rt.h.intake.read_fault.lock().unwrap() = Some(SigningFault::Storage("db".into()));

    run_task(|| run(&fx.rt, work.pop().unwrap(), &ReferenceVerifier));
    assert_eq!(aborts(&fx), 0);

    fx.rt.on_sig_share(PEER, vec![share(1)]);
    assert_eq!(aborts(&fx), 1);

    let fx2 = fixture(2, 0);
    *fx2.rt.h.intake.read_fault.lock().unwrap() = Some(SigningFault::Storage("db".into()));
    assert!(panic::catch_unwind(AssertUnwindSafe(|| run_task(|| panic!("unwind")))).is_err());
    fx2.rt.on_sig_share(PEER, vec![share(1)]);
    assert_eq!(aborts(&fx2), 1);
}

/// On a `sigsh-work` task, a `Storage` fault from `process_recovered_sig` stops `apply`: the
/// later effects are not applied. With no fault, a `Stopped` fault, or off a task, all are.
// Core: v24.0.6 src/ctpl_stl.h `push`; src/llmq/net_signing.cpp:459
#[test]
fn a_failed_recovered_sig_on_a_task_skips_the_later_effects() {
    let rs = || {
        SharesEffect::Recovered(RecoveredSig {
            llmq_type: T,
            quorum_hash: QH.into(),
            id: ID,
            msg_hash: MSG,
            sig: [0; 96],
        })
    };
    let applied = |fault: Option<SigningFault>, on_task: bool| {
        let fx = fixture(1, 0);
        *fx.rt.h.intake.process_fault.lock().unwrap() = fault;
        let effects = vec![
            rs(),
            rs(),
            SharesEffect::Send {
                peer: PEER,
                msgs: vec![SigMsg::SesAnn(vec![ann(5)])],
            },
            SharesEffect::Ban {
                peer: PEER,
                mark_shares_banned: false,
            },
        ];
        if on_task {
            run_task(|| {
                fx.rt.apply(effects);
            });
        } else {
            fx.rt.apply(effects);
        }
        (fx.log.take(), aborts(&fx))
    };
    let recovered = Ev::Recovered {
        consider: true,
        s_free: true,
    };
    let all = |log: &[Ev]| {
        log.iter().filter(|e| **e == recovered).count() == 2
            && log.contains(&Ev::Send(PEER, vec!["qsigsesann"]))
            && log.contains(&Ev::Misbehaving(PEER, 100))
    };

    let storage = || Some(SigningFault::Storage("db".into()));
    assert_eq!(applied(storage(), true), (vec![recovered.clone()], 0));
    for (fault, on_task, expected) in
        [(None, true, 0), (Some(SigningFault::Stopped), true, 0), (storage(), false, 1)]
    {
        let (log, aborts) = applied(fault, on_task);
        assert!(all(&log), "{log:?}");
        assert_eq!(aborts, expected);
    }
}
