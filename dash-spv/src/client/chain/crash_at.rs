//! The initial sync's crash points (PLAN-r3 §2.7, A5′), compiled for tests and `test-utils`
//! only. A process whose [`CRASH_AT`] names a point writes [`PARKED`] and the point's name on
//! its standard output when it reaches that point, then parks for good, so a parent can kill it
//! there.

use std::io::Write;
use std::sync::OnceLock;

/// The environment variable naming the point a process parks at.
pub(crate) const CRASH_AT: &str = "DASH_SPV_CRASH_AT";

/// The marker's prefix; the point's name follows it on the same line.
pub(crate) const PARKED: &str = "dash-spv crash point parked: ";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CrashPoint {
    /// Candidate, header steps past the anchor stored, before coverage runs.
    CandidateHeaders,
    /// After the open's `Reset` of a fresh store is Durable, before any header.
    AfterResetAtOpen,
    /// After a replacement's `Reset` is Durable, before any header: the reset after a
    /// `Fallback`.
    AfterResetAfterFallback,
    /// In Coverage, after `RunCoverage` asked for a payload, while the reply is due.
    CoverageWait,
    /// After the Durable `establish`, before the owner's first `commit_mn`.
    EstablishedBeforeFirstMnCommit,
    PendingClAfterRetryCommit,
    PendingClAfterStep7,
}

impl CrashPoint {
    pub(crate) const ALL: [CrashPoint; 7] = [
        CrashPoint::CandidateHeaders,
        CrashPoint::AfterResetAtOpen,
        CrashPoint::AfterResetAfterFallback,
        CrashPoint::CoverageWait,
        CrashPoint::EstablishedBeforeFirstMnCommit,
        CrashPoint::PendingClAfterRetryCommit,
        CrashPoint::PendingClAfterStep7,
    ];

    pub(crate) fn name(self) -> &'static str {
        match self {
            CrashPoint::PendingClAfterRetryCommit => "PendingClAfterRetryCommit",
            CrashPoint::PendingClAfterStep7 => "PendingClAfterStep7",
            CrashPoint::CandidateHeaders => "CandidateHeaders",
            CrashPoint::AfterResetAtOpen => "AfterReset:open",
            CrashPoint::AfterResetAfterFallback => "AfterReset:fallback",
            CrashPoint::CoverageWait => "CoverageWait",
            CrashPoint::EstablishedBeforeFirstMnCommit => "EstablishedBeforeFirstMnCommit",
        }
    }

    pub(crate) fn named(name: &str) -> Option<CrashPoint> {
        CrashPoint::ALL.into_iter().find(|p| p.name() == name)
    }

    /// The point [`CRASH_AT`] names in this process, read once.
    pub(crate) fn armed() -> Option<CrashPoint> {
        static ARMED: OnceLock<Option<CrashPoint>> = OnceLock::new();
        *ARMED.get_or_init(|| CrashPoint::named(&std::env::var(CRASH_AT).ok()?))
    }
}

/// Parks the calling thread for good once the marker is written, if `at` is the armed point.
pub(crate) fn reach(at: CrashPoint) {
    if CrashPoint::armed() != Some(at) {
        return;
    }
    {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "\n{PARKED}{}", at.name());
        let _ = out.flush();
    }
    loop {
        std::thread::park();
    }
}
