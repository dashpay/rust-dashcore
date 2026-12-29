//! The mixing client's options: Core's `CCoinJoinClientOptions` (`src/coinjoin/options.{h,cpp}`).
//! Core keeps one set per process; here the caller owns it and passes it in.

use crate::denom::{COIN, MAX_MONEY};
use crate::rounds::{
    COINJOIN_RANDOM_ROUNDS, DEFAULT_COINJOIN_ROUNDS, MAX_COINJOIN_ROUNDS, RoundsOptions,
};

/// `MIN_COINJOIN_SESSIONS`.
pub const MIN_COINJOIN_SESSIONS: i32 = 1;
/// `MAX_COINJOIN_SESSIONS`.
pub const MAX_COINJOIN_SESSIONS: i32 = 10;
/// `DEFAULT_COINJOIN_SESSIONS`.
pub const DEFAULT_COINJOIN_SESSIONS: i32 = 4;
/// `MIN_COINJOIN_ROUNDS`.
pub const MIN_COINJOIN_ROUNDS: i32 = 2;
/// `MIN_COINJOIN_AMOUNT`, in whole DASH.
pub const MIN_COINJOIN_AMOUNT: i32 = 2;
/// `MAX_COINJOIN_AMOUNT`, in whole DASH.
#[allow(clippy::cast_possible_truncation)]
pub const MAX_COINJOIN_AMOUNT: i32 = (MAX_MONEY / COIN) as i32;
/// `DEFAULT_COINJOIN_AMOUNT`, in whole DASH.
pub const DEFAULT_COINJOIN_AMOUNT: i32 = 1000;
/// `MIN_COINJOIN_DENOMS_GOAL`.
pub const MIN_COINJOIN_DENOMS_GOAL: i32 = 10;
/// `MAX_COINJOIN_DENOMS_GOAL`.
pub const MAX_COINJOIN_DENOMS_GOAL: i32 = 100_000;
/// `DEFAULT_COINJOIN_DENOMS_GOAL`.
pub const DEFAULT_COINJOIN_DENOMS_GOAL: i32 = 50;
/// `MIN_COINJOIN_DENOMS_HARDCAP`.
pub const MIN_COINJOIN_DENOMS_HARDCAP: i32 = 10;
/// `MAX_COINJOIN_DENOMS_HARDCAP`.
pub const MAX_COINJOIN_DENOMS_HARDCAP: i32 = 100_000;
/// `DEFAULT_COINJOIN_DENOMS_HARDCAP`.
pub const DEFAULT_COINJOIN_DENOMS_HARDCAP: i32 = 300;

/// The command line's CoinJoin values as `GetIntArg`/`GetBoolArg` read them; `None` is unset.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClientArgs {
    /// `-coinjoinmultisession`.
    pub multi_session: Option<bool>,
    /// `-coinjoinsessions`.
    pub sessions: Option<i64>,
    /// `-coinjoinrounds`.
    pub rounds: Option<i64>,
    /// `-coinjoinamount`.
    pub amount: Option<i64>,
    /// `-coinjoindenomsgoal`.
    pub denoms_goal: Option<i64>,
    /// `-coinjoindenomshardcap`.
    pub denoms_hard_cap: Option<i64>,
}

/// `CCoinJoinClientOptions`. The fields are free to set, as Core's setters do not clamp: the RPCs
/// check their own ranges.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientOptions {
    /// `fEnableCoinJoin`.
    pub enabled: bool,
    /// `fCoinJoinMultiSession`.
    pub multi_session: bool,
    /// `nCoinJoinSessions`.
    pub sessions: i32,
    /// `nCoinJoinRounds`.
    pub rounds: i32,
    /// `nCoinJoinRandomRounds`.
    pub random_rounds: i32,
    /// `nCoinJoinAmount`: the balance to mix, in whole DASH.
    pub amount: i32,
    /// `nCoinJoinDenomsGoal`: create at least this many coins of each denomination.
    pub denoms_goal: i32,
    /// `nCoinJoinDenomsHardCap`: create at most this many of each but the largest.
    pub denoms_hard_cap: i32,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            multi_session: false,
            sessions: DEFAULT_COINJOIN_SESSIONS,
            rounds: DEFAULT_COINJOIN_ROUNDS,
            random_rounds: COINJOIN_RANDOM_ROUNDS,
            amount: DEFAULT_COINJOIN_AMOUNT,
            denoms_goal: DEFAULT_COINJOIN_DENOMS_GOAL,
            denoms_hard_cap: DEFAULT_COINJOIN_DENOMS_HARDCAP,
        }
    }
}

/// `std::min(std::max(static_cast<int>(arg), min), max)`: the narrowing comes first.
#[allow(clippy::cast_possible_truncation)]
fn clamp_arg(arg: Option<i64>, default: i32, min: i32, max: i32) -> i32 {
    arg.map_or(default, |v| v as i32).clamp(min, max)
}

impl ClientOptions {
    // Core: coinjoin/options.cpp:64 CCoinJoinClientOptions::Init
    /// The options the command line gives, disabled until the wallet enables them.
    pub fn from_args(args: &ClientArgs) -> Self {
        Self {
            enabled: false,
            multi_session: args.multi_session.unwrap_or(false),
            sessions: clamp_arg(
                args.sessions,
                DEFAULT_COINJOIN_SESSIONS,
                MIN_COINJOIN_SESSIONS,
                MAX_COINJOIN_SESSIONS,
            ),
            rounds: clamp_arg(
                args.rounds,
                DEFAULT_COINJOIN_ROUNDS,
                MIN_COINJOIN_ROUNDS,
                MAX_COINJOIN_ROUNDS,
            ),
            random_rounds: COINJOIN_RANDOM_ROUNDS,
            amount: clamp_arg(
                args.amount,
                DEFAULT_COINJOIN_AMOUNT,
                MIN_COINJOIN_AMOUNT,
                MAX_COINJOIN_AMOUNT,
            ),
            denoms_goal: clamp_arg(
                args.denoms_goal,
                DEFAULT_COINJOIN_DENOMS_GOAL,
                MIN_COINJOIN_DENOMS_GOAL,
                MAX_COINJOIN_DENOMS_GOAL,
            ),
            denoms_hard_cap: clamp_arg(
                args.denoms_hard_cap,
                DEFAULT_COINJOIN_DENOMS_HARDCAP,
                MIN_COINJOIN_DENOMS_HARDCAP,
                MAX_COINJOIN_DENOMS_HARDCAP,
            ),
        }
    }

    /// The balance to mix, in duffs.
    pub fn target(&self) -> i64 {
        i64::from(self.amount) * COIN
    }

    /// The options [`crate::rounds`] reads.
    pub fn rounds_options(&self) -> RoundsOptions {
        RoundsOptions {
            rounds: self.rounds,
            random_rounds: self.random_rounds,
        }
    }
}
