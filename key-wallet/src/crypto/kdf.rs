//! Argon2id behind a cost policy.

use core::time::Duration;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroizing;

use super::error::CryptoError;
use super::params::{KdfBudget, KdfParams};
use super::records::KEY_LEN;

/// Calibration never raises the passes above this, so every policy's budget admits what the
/// policy writes.
const CALIBRATION_MAX_T: u32 = 24;

/// How much work the KDF does when a wallet is written, and how much a reader accepts
/// before anything is authenticated.
///
/// The write floor binds writes only. A file below it still opens, and is upgraded on
/// unlock. The parameters in a file can be anything until the KDF has run, so a reader
/// refuses to spend more than its budget on them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfPolicy {
    write: KdfParams,
    floor: KdfParams,
    budget: KdfBudget,
}

/// The mobile-safe policy: [`KdfParams::MOBILE_FLOOR`] and [`KdfBudget::MOBILE`].
impl Default for KdfPolicy {
    fn default() -> Self {
        Self::new(KdfParams::MOBILE_FLOOR, KdfBudget::MOBILE)
    }
}

impl KdfPolicy {
    const fn new(floor: KdfParams, budget: KdfBudget) -> Self {
        Self {
            write: floor,
            floor,
            budget,
        }
    }

    /// The policy of the node and desktop wallets: [`KdfParams::DESKTOP_FLOOR`] and
    /// [`KdfBudget::DESKTOP`].
    pub const fn desktop() -> Self {
        Self::new(KdfParams::DESKTOP_FLOOR, KdfBudget::DESKTOP)
    }

    /// Writes at [`KdfParams::TEST`], which protects nothing.
    #[cfg(any(test, feature = "insecure-test-kdf"))]
    pub const fn allow_weak_for_tests() -> Self {
        Self::new(KdfParams::TEST, KdfBudget::MOBILE)
    }

    /// [`allow_weak_for_tests`](Self::allow_weak_for_tests) with `floor` as the floor and the
    /// parameters it writes, so that a file of that policy is below this one's floor.
    #[cfg(any(test, feature = "insecure-test-kdf"))]
    pub const fn weak_for_tests(floor: KdfParams) -> Self {
        Self::new(floor, KdfBudget::MOBILE)
    }

    /// Raises the read budget to admit `required`, for example after asking the user whether
    /// to spend what [`CryptoError::KdfOverBudget`] reported. Never lowers it.
    ///
    /// # Errors
    /// `KdfAboveCeiling` for parameters above [`KdfParams::CEILING`].
    pub fn admitting_unauthenticated(mut self, required: KdfParams) -> Result<Self, CryptoError> {
        check_ceiling(required)?;
        self.budget = KdfBudget {
            max_m_kib: self.budget.max_m_kib.max(required.m_kib),
            max_t: self.budget.max_t.max(required.t),
            max_p: self.budget.max_p.max(required.p),
        };
        Ok(self)
    }

    /// Raises the passes this policy writes with until one derivation takes at least
    /// `target`, at most 24 or the read budget's passes if those are fewer. The write floor
    /// stays where it is.
    ///
    /// `measure` runs one derivation and says how long it took. This crate holds no clock;
    /// a caller times [`KdfPolicy::run_once`], which includes allocating and wiping the
    /// working memory.
    pub fn calibrate(
        mut self,
        target: Duration,
        mut measure: impl FnMut(KdfParams) -> Result<Duration, CryptoError>,
    ) -> Result<Self, CryptoError> {
        let max_t = CALIBRATION_MAX_T.min(self.budget.max_t);
        while self.write.t < max_t {
            let took = measure(self.write)?;
            if took >= target {
                break;
            }
            // The time is close to linear in the passes. Below the target this always rises.
            let wanted = u128::from(self.write.t) * target.as_nanos();
            let next = wanted.div_ceil(took.as_nanos().max(1));
            let next = u32::try_from(next).unwrap_or(u32::MAX);
            self.write.t = next.min(max_t);
        }
        Ok(self)
    }

    /// Runs one derivation at `params` on fixed input and drops the result, for
    /// [`calibrate`](Self::calibrate) to time.
    pub fn run_once(params: KdfParams) -> Result<(), CryptoError> {
        check_ceiling(params)?;
        check_minimums(params)?;
        derive_key(b"calibration", &[0; 16], params).map(drop)
    }

    /// The parameters a write under this policy uses: the floor, or what calibration raised
    /// it to.
    pub fn write_params(&self) -> KdfParams {
        self.write
    }

    /// Whether a file with these parameters should be rewritten at
    /// [`write_params`](Self::write_params).
    pub(crate) fn is_below_floor(&self, params: KdfParams) -> bool {
        params.m_kib < self.floor.m_kib || params.t < self.floor.t || params.p < self.floor.p
    }

    /// Checks a file's parameters before any work is done for them.
    pub(crate) fn check_read(&self, params: KdfParams) -> Result<(), CryptoError> {
        check_ceiling(params)?;
        check_minimums(params)?;
        self.check_budget(params)
    }

    /// Checks parameters about to be written: whatever a reader under this policy checks,
    /// and the floor.
    pub(crate) fn check_write(&self, params: KdfParams) -> Result<(), CryptoError> {
        if self.is_below_floor(params) {
            return Err(CryptoError::WeakKdf);
        }
        self.check_read(params)
    }

    fn check_budget(&self, params: KdfParams) -> Result<(), CryptoError> {
        let budget = self.budget;
        if params.m_kib > budget.max_m_kib || params.t > budget.max_t || params.p > budget.max_p {
            return Err(CryptoError::KdfOverBudget {
                required: params,
            });
        }
        Ok(())
    }
}

fn check_ceiling(params: KdfParams) -> Result<(), CryptoError> {
    let ceiling = KdfParams::CEILING;
    if params.m_kib > ceiling.m_kib || params.t > ceiling.t || params.p > ceiling.p {
        return Err(CryptoError::KdfAboveCeiling);
    }
    Ok(())
}

/// Argon2's own minimums.
fn check_minimums(params: KdfParams) -> Result<(), CryptoError> {
    let lanes_fit = params.p.checked_mul(8).is_some_and(|min| params.m_kib >= min);
    if params.t < 1 || params.p < 1 || !lanes_fit {
        return Err(CryptoError::UnsupportedFormat);
    }
    Ok(())
}

/// Argon2id over `passphrase` and `salt`. Callers check `params` first.
///
/// The working memory is allocated here, fallibly, and wiped on every path: argon2's own
/// allocation would abort when it fails and be freed unwiped.
pub(super) fn derive_key(
    passphrase: &[u8],
    salt: &[u8],
    params: KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    #[cfg(test)]
    tests::DERIVATIONS.with(|n| n.set(n.get() + 1));

    let params = Params::new(params.m_kib, params.t, params.p, Some(KEY_LEN))
        .map_err(|_| CryptoError::UnsupportedFormat)?;
    let mut memory = blocks(params.block_count())?;
    let mut key = Zeroizing::new([0; KEY_LEN]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(passphrase, salt, key.as_mut_slice(), memory.as_mut_slice())
        .map_err(|_| CryptoError::UnsupportedFormat)?;
    Ok(key)
}

fn blocks(count: usize) -> Result<Zeroizing<Vec<Block>>, CryptoError> {
    let mut memory = Zeroizing::new(Vec::new());
    memory.try_reserve_exact(count).map_err(|_| CryptoError::OutOfMemory)?;
    memory.resize(count, Block::default());
    Ok(memory)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use core::cell::Cell;

    thread_local! {
        /// Derivations this thread has started.
        pub(in crate::crypto) static DERIVATIONS: Cell<usize> = const { Cell::new(0) };
    }

    const fn params(m_kib: u32, t: u32, p: u32) -> KdfParams {
        KdfParams {
            m_kib,
            t,
            p,
        }
    }

    const SMALL: KdfBudget = KdfBudget {
        max_m_kib: 128,
        max_t: 2,
        max_p: 1,
    };

    /// `small(floor)`: a policy with the test-scale budget.
    pub(crate) fn small(floor: KdfParams) -> KdfPolicy {
        KdfPolicy::new(floor, SMALL)
    }

    #[test]
    fn budget_is_checked_at_its_boundary() {
        let policy = small(KdfParams::TEST);
        assert_eq!(policy.check_read(params(128, 2, 1)), Ok(()));
        for over in [params(129, 2, 1), params(128, 3, 1), params(128, 2, 2)] {
            let refused = Err(CryptoError::KdfOverBudget {
                required: over,
            });
            assert_eq!(policy.check_read(over), refused);
            assert_eq!(policy.check_write(over), refused);
        }
    }

    #[test]
    fn nothing_lifts_the_ceiling() {
        let at = KdfParams::CEILING;
        let widest = KdfPolicy::default().admitting_unauthenticated(at).unwrap();
        assert_eq!(widest.check_read(at), Ok(()));
        for above in [
            params(at.m_kib + 1, at.t, at.p),
            params(at.m_kib, at.t + 1, at.p),
            params(at.m_kib, at.t, at.p + 1),
        ] {
            assert_eq!(widest.check_read(above), Err(CryptoError::KdfAboveCeiling));
            assert_eq!(KdfPolicy::default().check_read(above), Err(CryptoError::KdfAboveCeiling));
            let raised = KdfPolicy::default().admitting_unauthenticated(above);
            assert_eq!(raised, Err(CryptoError::KdfAboveCeiling));
        }
    }

    #[test]
    fn a_raised_budget_still_admits_what_it_did() {
        let (tuned, _) = calibrated(KdfPolicy::desktop(), Duration::from_millis(50));
        assert_eq!(tuned.write_params().t, 10);
        for policy in [KdfPolicy::desktop(), tuned] {
            // More memory than the budget, fewer passes than the policy writes.
            let file = params(1024 * 1024, 2, 1);
            assert_eq!(
                policy.check_read(file),
                Err(CryptoError::KdfOverBudget {
                    required: file
                })
            );
            let raised = policy.admitting_unauthenticated(file).unwrap();
            for read in [file, policy.write_params(), params(256 * 1024, 24, 4)] {
                assert_eq!(raised.check_read(read), Ok(()), "{read:?}");
            }
            assert_eq!(raised.write_params(), policy.write_params());
            assert_eq!(policy.admitting_unauthenticated(KdfParams::TEST), Ok(policy));
        }
    }

    #[test]
    fn argon2_minimums_are_a_format_error() {
        let policy = KdfPolicy::default();
        // The last one is over the budget too: nobody is asked to grant it.
        for bad in [
            params(8, 0, 1),
            params(8, 1, 0),
            params(7, 1, 1),
            params(31, 1, 4),
            params(1024 * 1024, 0, 1),
        ] {
            assert_eq!(policy.check_read(bad), Err(CryptoError::UnsupportedFormat), "{bad:?}");
            assert_eq!(KdfPolicy::run_once(bad), Err(CryptoError::UnsupportedFormat));
        }
        assert_eq!(policy.check_read(params(32, 1, 4)), Ok(()));
        let above = KdfPolicy::run_once(params(KdfParams::CEILING.m_kib + 1, 1, 1));
        assert_eq!(above, Err(CryptoError::KdfAboveCeiling));
    }

    #[test]
    fn writes_below_the_floor_are_refused() {
        for policy in [KdfPolicy::default(), KdfPolicy::desktop()] {
            let floor = policy.write_params();
            assert_eq!(policy.check_write(floor), Ok(()));
            assert_eq!(policy.check_read(floor), Ok(()));
            for weak in [
                params(floor.m_kib - 1, 24, 4),
                params(floor.m_kib, floor.t - 1, 4),
                params(floor.m_kib, 24, 0),
            ] {
                assert_eq!(policy.check_write(weak), Err(CryptoError::WeakKdf), "{weak:?}");
            }
        }
        // A mobile file opens under the desktop policy, and wants rewriting.
        assert_eq!(KdfPolicy::desktop().check_read(KdfParams::MOBILE_FLOOR), Ok(()));
        assert!(KdfPolicy::desktop().is_below_floor(KdfParams::MOBILE_FLOOR));
        assert!(!KdfPolicy::default().is_below_floor(KdfParams::DESKTOP_FLOOR));
    }

    /// A machine that needs `per_pass` for each pass.
    fn calibrated(policy: KdfPolicy, per_pass: Duration) -> (KdfPolicy, u32) {
        let mut runs = 0;
        let policy = policy
            .calibrate(Duration::from_millis(500), |p| {
                runs += 1;
                Ok(per_pass * p.t)
            })
            .unwrap();
        (policy, runs)
    }

    #[test]
    fn calibration_reaches_the_target_and_stops_at_24_passes() {
        for policy in [KdfPolicy::default(), KdfPolicy::desktop()] {
            for (millis, t) in [(1000, 3), (167, 3), (166, 4), (50, 10), (21, 24), (1, 24), (0, 24)]
            {
                let (tuned, runs) = calibrated(policy, Duration::from_millis(millis));
                let written = tuned.write_params();
                assert_eq!((written.t, written.p), (t, 1), "{millis} ms per pass");
                assert_eq!(written.m_kib, policy.write_params().m_kib);
                assert!(runs <= 2, "{runs} runs");
                // It opens its own files, and still accepts files at the plain floor.
                assert_eq!(tuned.check_read(written), Ok(()));
                assert_eq!(tuned.check_write(written), Ok(()));
                assert!(!tuned.is_below_floor(policy.write_params()));
            }
        }
        // A narrower budget stops it earlier.
        let (narrow, _) = calibrated(small(KdfParams::TEST), Duration::from_millis(1));
        assert_eq!(narrow.write_params().t, SMALL.max_t);
        let failed =
            KdfPolicy::default().calibrate(Duration::MAX, |_| Err(CryptoError::OutOfMemory));
        assert_eq!(failed, Err(CryptoError::OutOfMemory));
    }

    #[test]
    fn calibration_rises_when_time_is_not_linear() {
        // A fixed cost makes the first estimate fall short.
        let policy = KdfPolicy::default()
            .calibrate(Duration::from_millis(500), |p| {
                Ok(Duration::from_millis(200 + 25 * u64::from(p.t)))
            })
            .unwrap();
        assert!(policy.write_params().t >= 12, "{:?}", policy.write_params());
    }

    #[test]
    fn unaddressable_memory_is_an_error() {
        assert!(matches!(blocks(usize::MAX / 1024), Err(CryptoError::OutOfMemory)));
    }

    /// The argon2id v0x13 values of the reference implementation (phc-winner-argon2
    /// `src/test.c`, "password" and "somesalt", 32-byte output).
    #[test]
    fn derivation_matches_the_reference_implementation() {
        let hex = |key: &[u8]| key.iter().map(|b| format!("{b:02x}")).collect::<String>();
        for (m_kib, t, p, want) in [
            (65536, 2, 1, "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7"),
            (256, 2, 1, "9dfeb910e80bad0311fee20f9c0e2b12c17987b4cac90c2ef54d5b3021c68bfe"),
            (256, 2, 2, "6d093c501fd5999645e0ea3bf620d7b8be7fd2db59c20d9fff9539da2bf57037"),
        ] {
            let key = derive_key(b"password", b"somesalt", params(m_kib, t, p)).unwrap();
            assert_eq!(hex(key.as_slice()), want, "m {m_kib}, t {t}, p {p}");
        }
    }
}
