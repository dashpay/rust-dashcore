//! The transactions a mixing wallet makes for itself: splitting funds into denominations
//! (`CreateDenominated`) and into collateral amounts (`MakeCollateralAmounts`), with the size and
//! fee arithmetic of Core's `CTransactionBuilder` (`src/coinjoin/{client,util}.cpp`).
//!
//! A plan is a filled [`FundingBuilder`]. The wallet reserves one destination per output, in
//! order, creates the transaction from exactly the tally's coins at [`FundingFees::rate`] with
//! change to the tally's address, checks it with [`FundingBuilder::check_created`] and commits it;
//! on any failure it returns the destinations.

use core::fmt;

use dash_primitives::OutPoint;

use crate::denom::{
    self, COLLATERAL_AMOUNT, MAX_COLLATERAL_AMOUNT, SMALLEST_DENOMINATION, STANDARD_DENOMINATIONS,
};
use crate::options::ClientOptions;

/// `COINJOIN_DENOM_OUTPUTS_THRESHOLD`: a denomination transaction stops growing at this many
/// outputs.
pub const DENOM_OUTPUTS_THRESHOLD: usize = 500;
/// The coins one address may bring into a funding transaction (`SelectCoinsGroupedByAddresses`'s
/// `nMaxOupointsPerAddress` in both callers), which keeps it under 100 kB.
pub const MAX_OUTPOINTS_PER_ADDRESS: usize = 400;

/// The serialized size of a P2PKH output, which every funding output is.
const P2PKH_OUTPUT_SIZE: i64 = 34;
/// `GetDustThreshold`'s size of the input that spends an output.
const DUST_SPEND_SIZE: i64 = 148;

/// Coins of one address (Core's `CompactTallyItem`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Tally {
    /// `txdest`, as the address's output script.
    pub destination: Vec<u8>,
    /// Their total value.
    pub amount: i64,
    /// The coins.
    pub outpoints: Vec<OutPoint>,
}

impl Tally {
    /// Whether this is one coin of a standard denomination.
    fn is_single_denomination(&self) -> bool {
        self.outpoints.len() == 1 && denom::is_denominated_amount(self.amount)
    }
}

// Core: policy/feerate.cpp:23 CFeeRate::GetFee
/// `CFeeRate(rate).GetFee(bytes)`: rounded up, for a rate that is not negative.
fn rate_fee(rate: i64, bytes: i64) -> i64 {
    debug_assert!(rate >= 0 && bytes >= 0);
    let product = i128::from(rate) * i128::from(bytes);
    i64::try_from((product + 999) / 1000).unwrap_or(i64::MAX)
}

/// The wallet's fee settings as `CTransactionBuilder` reads them, in duffs per 1000 bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FundingFees {
    /// `max(GetRequiredFeeRate(wallet), wallet.m_pay_tx_fee)`: the transaction's fee rate.
    pub rate: i64,
    /// `GetDiscardRate(wallet)`: a remainder that is dust at this rate goes to the fee.
    pub discard_rate: i64,
    /// `m_default_max_tx_fee`, in duffs.
    pub max_tx_fee: i64,
}

/// Why a created transaction is not the planned one (`CTransactionBuilder::Commit`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreatedMismatch {
    /// It has a change output although the remainder is dust.
    UnexpectedChange,
    /// It has no change output although this remainder is not dust.
    ChangeMissing(i64),
    /// It pays another fee.
    Fee {
        /// The fee it pays.
        paid: i64,
        /// The fee the plan expects.
        expected: i64,
    },
}

impl fmt::Display for CreatedMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedChange => write!(f, "Unexpected change output"),
            Self::ChangeMissing(left) => write!(f, "Change output missing: {left}"),
            Self::Fee {
                paid,
                expected,
            } => write!(f, "Fee validation failed -> nFeeRet: {paid}, nFeeCalc: {expected}"),
        }
    }
}

// Core: coinjoin/util.h:77 CTransactionBuilder
/// The amounts of a transaction spending one [`Tally`], with its size and fee.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FundingBuilder {
    amount_initial: i64,
    bytes_base: i64,
    dust_threshold: i64,
    fees: FundingFees,
    outputs: Vec<i64>,
}

impl FundingBuilder {
    /// A transaction spending `tally`. `bytes_base` is the signed size of a transaction with the
    /// tally's inputs and no outputs (`CalculateMaximumSignedTxSize`).
    pub fn new(tally: &Tally, bytes_base: u32, fees: FundingFees) -> Self {
        // Core: policy/policy.cpp:29 GetDustThreshold. An address's script is under 253 bytes
        // and spendable.
        let script_len = i64::try_from(tally.destination.len()).unwrap_or(i64::MAX / 2);
        let dust_threshold = rate_fee(fees.discard_rate, 8 + 1 + script_len + DUST_SPEND_SIZE);
        Self {
            amount_initial: tally.amount,
            bytes_base: i64::from(bytes_base),
            dust_threshold,
            fees,
            outputs: Vec::new(),
        }
    }

    /// The outputs' amounts, in order.
    pub fn outputs(&self) -> &[i64] {
        &self.outputs
    }

    /// `GetAmountInitial()`.
    pub fn amount_initial(&self) -> i64 {
        self.amount_initial
    }

    /// `GetAmountLeft()`: what is left after the outputs and the fee.
    pub fn amount_left(&self) -> i64 {
        self.amount_left_with(0)
    }

    /// What is left for the amounts of `count` more outputs.
    fn amount_left_with(&self, count: usize) -> i64 {
        let used: i64 = self.outputs.iter().sum();
        self.amount_initial - used - self.fee(self.bytes_with(count))
    }

    // Core: coinjoin/util.cpp:247 CTransactionBuilder::GetFee
    fn fee(&self, bytes: i64) -> i64 {
        rate_fee(self.fees.rate, bytes).min(self.fees.max_tx_fee)
    }

    /// The transaction's size with `count` more outputs (`GetBytesTotal()` plus the callers'
    /// additions).
    fn bytes_with(&self, count: usize) -> i64 {
        let outputs = self.outputs.len() + count;
        // The base size counts one byte for the output count.
        let count_bytes = match outputs {
            0..=252 => 0,
            253..=0xffff => 2,
            _ => 4,
        };
        let outputs = i64::try_from(outputs).unwrap_or(i64::MAX / P2PKH_OUTPUT_SIZE);
        self.bytes_base + outputs * P2PKH_OUTPUT_SIZE + count_bytes
    }

    // Core: coinjoin/util.cpp:191 CTransactionBuilder::CouldAddOutput
    /// Whether an output of `amount` fits.
    pub fn could_add_output(&self, amount: i64) -> bool {
        self.could_add_outputs(&[amount])
    }

    // Core: coinjoin/util.cpp:201 CTransactionBuilder::CouldAddOutputs
    /// Whether outputs of these amounts fit together.
    pub fn could_add_outputs(&self, amounts: &[i64]) -> bool {
        amounts.iter().all(|a| *a >= 0)
            && amounts
                .iter()
                .try_fold(0i64, |sum, a| sum.checked_add(*a))
                .is_some_and(|sum| sum <= self.amount_left_with(amounts.len()))
    }

    // Core: coinjoin/util.cpp:217 CTransactionBuilder::AddOutput
    /// Add an output of `amount`; its index, or `None` when it does not fit.
    pub fn add_output(&mut self, amount: i64) -> Option<usize> {
        if !self.could_add_output(amount) {
            return None;
        }
        self.outputs.push(amount);
        Some(self.outputs.len() - 1)
    }

    // Core: coinjoin/util.cpp:111 CTransactionBuilderOutput::UpdateAmount
    /// Change the amount of output `index`; whether the new amount is positive and fits.
    pub fn update_amount(&mut self, index: usize, amount: i64) -> bool {
        let left = self.amount_left();
        let Some(output) = self.outputs.get_mut(index) else {
            return false;
        };
        if amount <= 0 || amount - *output > left {
            return false;
        }
        *output = amount;
        true
    }

    // Core: coinjoin/util.cpp:268 CTransactionBuilder::IsDust
    /// Whether `amount` paid to the tally's address is dust at the discard rate.
    pub fn is_dust(&self, amount: i64) -> bool {
        amount < self.dust_threshold
    }

    // Core: coinjoin/util.cpp:273 CTransactionBuilder::Commit
    /// Check the transaction the wallet created for this plan before committing it: a change
    /// output exactly when the remainder is not dust, and the fee the plan calculated.
    pub fn check_created(&self, fee: i64, has_change: bool) -> Result<(), CreatedMismatch> {
        let left = self.amount_left();
        let dust = self.is_dust(left);
        if has_change && dust {
            return Err(CreatedMismatch::UnexpectedChange);
        }
        if !has_change && !dust {
            return Err(CreatedMismatch::ChangeMissing(left));
        }
        let expected = if dust {
            self.fee(self.bytes_with(0)) + left
        } else {
            self.fee(self.bytes_with(1))
        };
        if fee != expected {
            return Err(CreatedMismatch::Fee {
                paid: fee,
                expected,
            });
        }
        Ok(())
    }
}

// Core: coinjoin/client.cpp:2065 CCoinJoinClientSession::MakeCollateralAmounts
/// Split `tally` into collateral amounts, or `None` when it cannot or need not be: one output of
/// [`MAX_COLLATERAL_AMOUNT`] and the rest, else two equal ones, else one. A single denominated
/// coin is broken up only with `try_denominated`, and a single collateral coin never is.
pub fn plan_collateral_amounts(
    tally: &Tally,
    bytes_base: u32,
    fees: FundingFees,
    try_denominated: bool,
) -> Option<FundingBuilder> {
    if !try_denominated && tally.is_single_denomination() {
        return None;
    }
    if tally.outpoints.len() == 1 && denom::is_collateral_amount(tally.amount) {
        return None;
    }
    let mut builder = FundingBuilder::new(tally, bytes_base, fees);
    if !builder.could_add_output(COLLATERAL_AMOUNT) {
        return None;
    }

    if builder.could_add_outputs(&[MAX_COLLATERAL_AMOUNT, COLLATERAL_AMOUNT]) {
        builder.add_output(MAX_COLLATERAL_AMOUNT)?;
        let rest = builder.add_output(0)?;
        let left = builder.amount_left();
        // The rest must not look like a mixed coin: a duff more goes to the fee.
        let amount = if denom::is_denominated_amount(left) {
            left - 1
        } else {
            left
        };
        builder.update_amount(rest, amount);
    } else if builder.could_add_outputs(&[COLLATERAL_AMOUNT, COLLATERAL_AMOUNT]) {
        let first = builder.add_output(0)?;
        let second = builder.add_output(0)?;
        let half = builder.amount_left() / 2;
        builder.update_amount(first, half);
        builder.update_amount(second, half);
    } else {
        let only = builder.add_output(0)?;
        let left = builder.amount_left();
        builder.update_amount(only, left);
    }

    // Core asserts both of these: the outputs other than the first case's rest are collaterals,
    // and nothing worth a change output is left.
    let collaterals = match builder.outputs() {
        [MAX_COLLATERAL_AMOUNT, _] => true,
        outputs => outputs.iter().all(|a| denom::is_collateral_amount(*a)),
    };
    (collaterals && builder.is_dust(builder.amount_left())).then_some(builder)
}

/// Core's `mapDenomCount`: how many coins of each denomination the wallet has, in
/// [`STANDARD_DENOMINATIONS`] order (`CountInputsWithAmount`).
pub type DenominationTally = [i32; STANDARD_DENOMINATIONS.len()];

/// The state of one `CreateDenominated` run.
struct Denominating {
    builder: FundingBuilder,
    counts: DenominationTally,
    /// `nBalanceToDenominate`.
    remaining: i64,
}

impl Denominating {
    fn add(&mut self, index: usize) -> bool {
        let value = STANDARD_DENOMINATIONS[index];
        if self.builder.add_output(value).is_none() {
            return false;
        }
        self.counts[index] += 1;
        self.remaining -= value;
        true
    }

    fn is_full(&self) -> bool {
        self.builder.outputs().len() >= DENOM_OUTPUTS_THRESHOLD
    }

    /// Up to 11 outputs of each denomination per pass, smallest first, until each has `goal`
    /// coins or the balance is covered. A pass that adds nothing ends the loop.
    fn reach_goal(&mut self, goal: i32) {
        // The last denomination may exceed what remains to denominate, once.
        let mut add_final = true;
        while self.builder.could_add_output(SMALLEST_DENOMINATION) && !self.is_full() {
            let outputs = self.builder.outputs().len();
            for index in (0..STANDARD_DENOMINATIONS.len()).rev() {
                let value = STANDARD_DENOMINATIONS[index];
                let mut added = 0;
                loop {
                    // The order of these checks matters: `add_final` is spent even when the
                    // count then stops the output.
                    if !self.builder.could_add_output(value) {
                        break;
                    }
                    if add_final && self.remaining > 0 && self.remaining < value {
                        add_final = false;
                    } else if self.remaining < value {
                        break;
                    }
                    if added > 10 || self.counts[index] >= goal || !self.add(index) {
                        break;
                    }
                    added += 1;
                }
                if self.builder.amount_left() == 0 || self.remaining <= 0 {
                    break;
                }
            }
            let finished = self.remaining <= 0
                || self.builder.outputs().len() == outputs
                || !(0..STANDARD_DENOMINATIONS.len()).any(|i| {
                    self.counts[i] < goal
                        && self.builder.could_add_output(STANDARD_DENOMINATIONS[i])
                });
            if finished {
                break;
            }
        }
    }

    /// How many outputs of `value` fit in the amount and in the transaction.
    fn possible_outputs(&self, value: i64) -> i32 {
        let room = DENOM_OUTPUTS_THRESHOLD.saturating_sub(self.builder.outputs().len());
        let mut amounts = Vec::new();
        while amounts.len() < room {
            amounts.push(value);
            if !self.builder.could_add_outputs(&amounts) {
                amounts.pop();
                break;
            }
        }
        i32::try_from(amounts.len()).unwrap_or(i32::MAX)
    }

    /// Spend what the goal left over on denominations, largest first, each but the largest up to
    /// `hard_cap` coins.
    fn spend_remainder(&mut self, hard_cap: i32) {
        for (index, value) in STANDARD_DENOMINATIONS.into_iter().enumerate() {
            if self.remaining <= 0 {
                break;
            }
            // One more than fits the balance: overshooting it by a large denomination is better
            // than never reaching it once the smaller ones are at their cap. Core keeps the count
            // in an `int`.
            #[allow(clippy::cast_possible_truncation)]
            let wanted = (self.remaining / value + 1) as i32;
            for _ in 0..self.possible_outputs(value).min(wanted) {
                if index != 0 && self.counts[index] >= hard_cap {
                    break;
                }
                if !self.add(index) || self.is_full() {
                    break;
                }
            }
            if self.is_full() {
                break;
            }
        }
    }
}

// Core: coinjoin/client.cpp:2229 CCoinJoinClientSession::CreateDenominated
/// Split `tally` into denominations worth `to_denominate`, or `None` when it cannot be. With
/// `create_collaterals` the first output is a [`MAX_COLLATERAL_AMOUNT`] for later collaterals.
/// `counts` are the coins the wallet already has.
pub fn plan_denominations(
    tally: &Tally,
    bytes_base: u32,
    fees: FundingFees,
    to_denominate: i64,
    create_collaterals: bool,
    counts: DenominationTally,
    options: &ClientOptions,
) -> Option<FundingBuilder> {
    if tally.is_single_denomination() {
        return None;
    }
    let mut builder = FundingBuilder::new(tally, bytes_base, fees);
    if create_collaterals {
        builder.add_output(MAX_COLLATERAL_AMOUNT)?;
    }
    let mut run = Denominating {
        builder,
        counts,
        remaining: to_denominate,
    };
    run.reach_goal(options.denoms_goal);
    if run.builder.could_add_output(SMALLEST_DENOMINATION)
        && run.remaining >= SMALLEST_DENOMINATION
        && !run.is_full()
    {
        run.spend_remainder(options.denoms_hard_cap);
    }
    let denominations = run.builder.outputs().len() - usize::from(create_collaterals);
    (denominations > 0).then_some(run.builder)
}
