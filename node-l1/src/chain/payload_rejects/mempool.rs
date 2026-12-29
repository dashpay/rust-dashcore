//! The transactions the mempool refuses (PLAN M5 exit 4), for `testmempoolaccept` on a live dashd
//! and a live rdashd ([`crate::l3::mempool`], feature `l3`), built here on the low chain both
//! sides in process agree on.
//!
//! - [`CASES`]: a reject of `MemPoolAccept`'s, one transaction each beside a control from the same
//!   function with the broken part right. They spend the coins of a block of their own.
//! - [`BLOCK_CASES`]: the block cases one transaction makes on this chain, given alone to the
//!   mempool. Each is refused in a block first, for the reason its table names, and its control is
//!   taken there. The mempool may give that reason at another line.
//!
//! Which check of Core's gives a reason is read from Core: `validation.cpp:854-1145` at v24.0.7 is
//! the order. No case needs a second mempool transaction or a package, and none has a lock or a
//! ChainLock.
//!
//! No case is an asset unlock: this chain has no platform quorum, so the mempool takes none and
//! there is no control. How the two order an unlock's payload, fee and quorum checks in the mempool
//! is compared nowhere.
//!
//! `census/mempool-rejects.json` lists the cases for `l3-census.py`.

use std::collections::BTreeMap;

use dash_consensus::hash::hash160;
use secp256k1::SecretKey;

use super::super::build::{
    GENESIS_TIME, Input, MATURITY, OP_0, OP_CHECKSIG, OP_DROP, OP_RETURN, fill_tx, push, tx_size,
};
use super::super::credit::asset_lock;
use super::super::protx::EVO_COLLATERAL;
use super::super::world::Outpoint;
use super::low::{MEDIAN, SIGNAL, chain_args, from_chain, pool_lock};
use super::*;

const OP_IF: u8 = 0x63;
const OP_ENDIF: u8 = 0x68;
const OP_NOP: u8 = 0x61;
/// Fails when it runs, and counts as a push.
const OP_RESERVED: u8 = 0x50;
const OP_NOP4: u8 = 0xb3;
const OP_2: u8 = 0x52;
const OP_3: u8 = 0x53;

/// The height the cases' transactions would be mined at.
pub(super) const NEXT: u32 = SIGNAL + 1;
/// The height of the block that pays the cases' coins.
const PURSE: u32 = 433;
/// Coins of the plain lock: more than the inputs an asset lock may have to be standard.
const PLAIN_COINS: usize = 102;
/// More than `credit::ops::lock_coin` asks for.
const LOCK_COIN: i64 = 5 * COIN;
/// What a case pays: enough for the largest standard transaction.
pub(super) const FEE: i64 = 200_000;
/// The lock heights and depths of the time-locked coins.
const CLTV: u32 = 460;
const CSV: u32 = 10;
/// `CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG`: a relative lock in units of 512 seconds.
const SEQUENCE_TIME: u32 = 1 << 22;
/// `MAX_LEGACY_BLOCK_SIZE`, `MAX_STANDARD_TX_SIZE`, `MAX_STANDARD_SCRIPTSIG_SIZE`.
const LEGACY_BLOCK: usize = 1_000_000;
const STANDARD_TX: usize = 100_000;
const STANDARD_SCRIPT_SIG: usize = 1_650;
/// `IsStandardSpecialTx`'s `max_tx_size_for_platform`.
const PLATFORM_LOCK: usize = 20_480;
/// `GetDustThreshold` of [`payout`]'s P2SH output at the default dust feerate.
const DUST: i64 = 540;
/// The bytes of [`payout`]'s output.
const PAYEE_OUTPUT: usize = 32;

/// The mempool policy a case's nodes run with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Policy {
    /// Standardness off.
    Relaxed,
    /// Standardness on, regtest's own, and no bare multisig.
    Standard,
}

impl Policy {
    pub const ALL: [Policy; 2] = [Policy::Relaxed, Policy::Standard];

    pub const fn name(self) -> &'static str {
        match self {
            Policy::Relaxed => "relaxed",
            Policy::Standard => "standard",
        }
    }

    pub const fn args(self) -> &'static [&'static str] {
        match self {
            Policy::Relaxed => &["-acceptnonstdtxn=1"],
            Policy::Standard => &["-acceptnonstdtxn=0", "-permitbaremultisig=0"],
        }
    }
}

/// How a case's transaction is asked about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    /// With no cap on its feerate.
    Free,
    /// With the RPC's default cap.
    Capped,
    /// With no cap, its first output read into the coins cache before.
    Mined,
}

/// The case's transaction, or its control for `false`.
type Pair = fn(&Purse<'_>, bool) -> Result<TxPlan, String>;

/// One transaction the mempool refuses.
pub struct MempoolCase {
    pub name: &'static str,
    pub policy: Policy,
    /// `testmempoolaccept`'s `reject-reason`.
    pub reason: &'static str,
    /// The census occurrence of its reject, where only the mempool has the site.
    pub occurrence: Option<&'static str>,
    ask: Ask,
    build: Pair,
}

const MISSING: &str = "validation.cpp:MemPoolAccept::PreChecks#12:bad-txns-inputs-missingorspent";
const NONSTANDARD: &str = "validation.cpp:MemPoolAccept::PreChecks#14:bad-txns-nonstandard-inputs";
const SIGOPS: &str = "validation.cpp:MemPoolAccept::PreChecks#15:bad-txns-too-many-sigops";

/// How `sendrawtransaction`'s error for a transaction refused with `reason` begins: its reject's
/// own string, which `testmempoolaccept` rewrites for a missing input, or its own check's.
pub fn send_error(reason: &str) -> &str {
    match reason {
        "missing-inputs" => "bad-txns-inputs-missingorspent",
        "txn-already-known" => "Transaction already in block chain",
        "max-fee-exceeded" => "Fee exceeds maximum configured by user",
        reason => reason,
    }
}

macro_rules! mempool_cases {
    ($($policy:ident $ask:ident { $($name:literal $reason:literal $(@$site:ident)? $build:expr;)* })*) => {
        /// The cases of `MemPoolAccept`'s own rejects.
        pub const CASES: &[MempoolCase] = &[$($(MempoolCase {
            name: $name,
            policy: Policy::$policy,
            reason: $reason,
            occurrence: mempool_cases!(@site $($site)?),
            ask: Ask::$ask,
            build: $build,
        },)*)*];
    };
    (@site) => { None };
    (@site $site:ident) => { Some($site) };
}

mempool_cases! {
    // CheckTransaction and ContextualCheckTransaction.
    Relaxed Free {
        "tx_no_inputs" "bad-txns-vin-empty"
            |c, broken| c.edited(broken, |tx| tx.inputs.clear());
        "tx_no_outputs" "bad-txns-vout-empty"
            |c, broken| c.edited(broken, |tx| tx.outputs.clear());
        "tx_over_a_block" "bad-txns-oversize"
            |c, broken| fill_tx(&c.plain()?, if broken { LEGACY_BLOCK + 1 } else { STANDARD_TX });
        "tx_over_dip0001" "bad-txns-oversize"
            |c, broken| fill_tx(&c.plain()?, STANDARD_TX + usize::from(broken));
        "tx_payload_size" "bad-txns-payload-oversize"
            |c, broken| c.lock(1, 294 + usize::from(broken), 1);
        "tx_output_negative" "bad-txns-vout-negative"
            |c, broken| c.edited(broken, |tx| tx.outputs[0].0 = -1);
        "tx_output_above_max_money" "bad-txns-vout-toolarge"
            |c, broken| c.edited(broken, |tx| tx.outputs[0].0 = MAX_MONEY + 1);
        "tx_outputs_above_max_money" "bad-txns-txouttotal-toolarge"
            |c, broken| c.edited(broken, |tx| tx.outputs = vec![(MAX_MONEY, payout()), (1, payout())]);
        "tx_input_twice" "bad-txns-inputs-duplicate"
            |c, broken| {
                let mut tx = c.plain()?;
                tx.inputs.push(c.input(Lock::P2shTrue, usize::from(!broken))?);
                Ok(tx)
            };
        "tx_input_null" "bad-txns-prevout-null"
            |c, broken| {
                let mut tx = c.plain()?;
                tx.inputs.push(c.input(Lock::P2shTrue, 1)?);
                if broken { tx.inputs[1].prevout = NULL; }
                Ok(tx)
            };
        "coinbase_script_size" "bad-cb-length"
            |c, broken| c.edited(broken, |tx| tx.inputs = vec![Input::new(NULL, vec![OP_0; 101])]);
        "coinbase_type" "bad-txns-cb-type"
            |c, broken| c.edited(broken, |tx| { tx.version = 3; tx.inputs = vec![Input::new(NULL, vec![OP_0; 100])]; });
        "coinbase" "coinbase"
            |c, broken| c.edited(broken, |tx| tx.inputs = vec![Input::new(NULL, vec![OP_0; 100])]);
    }
    // PreChecks' own, CheckTxInputs and the fee.
    Relaxed Free {
        "tx_size_small" "tx-size-small"
            |c, broken| {
                let script = vec![OP_1; 5 - usize::from(broken)];
                Ok(TxPlan::simple(vec![c.input(Lock::True, 0)?], vec![(COIN - FEE, script)]))
            };
        "lock_time_height" "non-final"
            |c, broken| c.locked(NEXT - u32::from(!broken));
        "lock_time_median" "non-final"
            |c, broken| c.locked(GENESIS_TIME + (SIGNAL - MEDIAN) * SPACING - u32::from(!broken));
        "input_unknown" "missing-inputs" @MISSING
            |c, broken| c.edited(broken, |tx| tx.inputs[0].prevout = (UNKNOWN, 0));
        "input_spent" "missing-inputs" @MISSING
            // Not `mined` itself, which `sendrawtransaction` knows by its output.
            |c, broken| {
                let mut tx = c.edited(broken, |tx| tx.inputs[0].prevout = c.spent)?;
                tx.outputs[0].0 -= 1;
                Ok(tx)
            };
        "sequence_height" "non-BIP68-final"
            |c, broken| c.sequenced(NEXT - PURSE + u32::from(broken));
        "sequence_time" "non-BIP68-final"
            |c, broken| c.sequenced(SEQUENCE_TIME | (9 + u32::from(broken)));
        "coinbase_immature" "bad-txns-premature-spend-of-coinbase"
            |c, broken| Ok(spend(c.coinbase(NEXT - MATURITY + u32::from(broken))?));
        "output_above_input" "bad-txns-in-belowout"
            |c, broken| c.edited(broken, |tx| tx.outputs[0].0 = COIN + 1);
        "sigops_4001" "bad-txns-too-many-sigops" @SIGOPS
            |c, broken| {
                let mut tx = c.plain()?;
                tx.outputs.push((1, vec![OP_CHECKSIG; 4_000 + usize::from(broken)]));
                Ok(tx)
            };
        "fee_below_relay" "min relay fee not met"
            |c, broken| c.paying(1, -i64::from(broken));
    }
    Relaxed Capped {
        "fee_above_cap" "max-fee-exceeded"
            |c, broken| c.paying(10_000, i64::from(broken));
    }
    Relaxed Mined {
        "tx_mined" "txn-already-known"
            |c, broken| {
                let mut tx = c.mined.clone();
                if !broken { tx.inputs = vec![c.input(Lock::P2shTrue, 0)?]; }
                Ok(tx)
            };
    }
    // The script checks.
    Relaxed Free {
        "script_false"
            "mandatory-script-verify-flag-failed (Script evaluated without error but finished with a false/empty top stack element)"
            |c, broken| c.unlocking(Lock::False, vec![if broken { OP_3 } else { OP_2 }]);
        "script_signature"
            "mandatory-script-verify-flag-failed (Signature must be zero for failed CHECK(MULTI)SIG operation)"
            |c, broken| c.signed(broken.then(|| Lock::P2pkhBadSig.script_sig()));
        "script_signature_der" "mandatory-script-verify-flag-failed (Non-canonical DER signature)"
            |c, broken| c.unlocking(Lock::NonDerNot, if broken { Lock::NonDer.script_sig() } else { vec![OP_0] });
        "script_dummy" "mandatory-script-verify-flag-failed (Dummy CHECKMULTISIG argument must be zero)"
            |c, broken| c.unlocking(Lock::NullDummy, vec![if broken { OP_1 } else { OP_0 }]);
        "script_lock_time" "mandatory-script-verify-flag-failed (Locktime requirement not satisfied)"
            |c, broken| {
                let mut tx = spend(c.input(Lock::Cltv(CLTV), 0)?);
                tx.inputs[0].sequence = 0;
                tx.lock_time = CLTV - u32::from(broken);
                Ok(tx)
            };
        "script_sequence" "mandatory-script-verify-flag-failed (Locktime requirement not satisfied)"
            |c, broken| {
                let mut tx = spend(c.input(Lock::Csv(CSV), 0)?);
                tx.inputs[0].sequence = CSV - u32::from(broken);
                Ok(tx)
            };
        "script_null_fail"
            "non-mandatory-script-verify-flag (Signature must be zero for failed CHECK(MULTI)SIG operation)"
            |c, broken| c.unlocking(Lock::NonDerNot, if broken { Lock::BadSig.script_sig() } else { vec![OP_0] });
        "script_push_size" "non-mandatory-script-verify-flag (Data push larger than necessary)"
            |c, broken| c.unlocking(Lock::False, if broken { vec![1, 2] } else { vec![OP_2] });
        "script_stack" "non-mandatory-script-verify-flag (Stack size must be exactly one after execution)"
            |c, broken| c.unlocking(Lock::True, vec![OP_1; usize::from(broken)]);
        "script_upgradable_nop" "non-mandatory-script-verify-flag (NOPx reserved for soft-fork upgrades)"
            |c, broken| Ok(spend(c.redeeming(&nop_redeem(), &[if broken { OP_1 } else { OP_0 }])?));
    }
    // IsStandardTx, IsStandardSpecialTx and AreInputsStandard.
    Standard Free {
        "standard_version_zero" "version"
            |c, broken| c.edited(broken, |tx| tx.version = 0);
        "standard_version_four" "version"
            |c, broken| c.edited(broken, |tx| tx.version = 4);
        "standard_size" "tx-size"
            |c, broken| sized(spend(c.padded(0)?), STANDARD_TX - usize::from(!broken));
        "standard_script_sig_size" "scriptsig-size"
            |c, broken| Ok(spend(c.padded(STANDARD_SCRIPT_SIG + usize::from(broken))?));
        "standard_script_sig_op" "scriptsig-not-pushonly"
            |c, broken| c.edited(broken, |tx| tx.inputs[0].script_sig.insert(0, OP_NOP));
        "standard_output_script" "scriptpubkey"
            |c, broken| c.edited(broken, |tx| tx.outputs[0].1 = vec![OP_1]);
        "standard_output_data" "scriptpubkey"
            |c, broken| c.carrying(&[80 + usize::from(broken)]);
        "standard_output_multisig" "bare-multisig"
            |c, broken| c.edited(broken, |tx| tx.outputs[0].1 = bare_multisig());
        "standard_output_dust" "dust"
            |c, broken| {
                let mut tx = c.plain()?;
                tx.outputs.push((DUST - i64::from(broken), payout()));
                Ok(tx)
            };
        "standard_data_outputs" "multi-op-return"
            |c, broken| c.carrying(&[1, 1][usize::from(!broken)..]);
        "standard_lock_inputs" "assetlocktx-too-many-inputs"
            |c, broken| c.lock(100 + usize::from(broken), 1, 1);
        "standard_lock_size" "assetlocktx-too-big"
            |c, broken| {
                let mut tx = c.lock(1, 1, 1)?;
                tx.inputs[0] = c.padded(0)?;
                sized(tx, PLATFORM_LOCK + usize::from(broken))
            };
        "standard_lock_version" "assetlocktx-version-2"
            |c, broken| c.lock(1, 1, 1 + u8::from(broken));
        "input_script_nonstandard" "bad-txns-nonstandard-inputs" @NONSTANDARD
            |c, broken| Ok(spend(c.input(if broken { Lock::True } else { Lock::P2shTrue }, 0)?));
        "input_script_sig_fails" "bad-txns-nonstandard-inputs" @NONSTANDARD
            |c, broken| c.edited(broken, |tx| tx.inputs[0].script_sig.push(OP_RESERVED));
        "input_without_redeem_script" "bad-txns-nonstandard-inputs" @NONSTANDARD
            |c, broken| c.edited(broken, |tx| tx.inputs[0].script_sig.clear());
        "input_sigops_16" "bad-txns-nonstandard-inputs" @NONSTANDARD
            |c, broken| Ok(spend(c.redeeming(&sigops_redeem(15 + usize::from(broken)), &[])?));
    }
}

/// The block cases given to the mempool, each with its `reject-reason`; `None` where the mempool
/// takes what the block may not have. The commitment's control is a plain spend: Core lets no
/// commitment into the mempool.
pub const BLOCK_CASES: &[(&str, Option<&str>)] = &[
    ("qc_type_disabled_since_base", Some("qc-not-allowed")),
    ("reg_version_zero", Some("bad-protx-version")),
    ("reg_evo_legacy_version", Some("bad-protx-evo-version")),
    ("reg_type", Some("bad-protx-type")),
    ("reg_mode", Some("bad-protx-mode")),
    ("reg_owner_null", Some("bad-protx-key-null")),
    ("reg_operator_null", Some("bad-protx-key-null")),
    ("reg_voting_null", Some("bad-protx-key-null")),
    ("reg_netinfo_v2_mainnet_port", Some("bad-protx-netinfo-port")),
    ("reg_netinfo_v2_ipv6", Some("bad-protx-netinfo-addr-type")),
    ("reg_platform_nodeid_null", Some("bad-protx-platform-nodeid")),
    ("reg_v2_platform_p2p_mainnet_port", Some("bad-protx-platform-p2p-port")),
    ("reg_v2_platform_http_mainnet_port", Some("bad-protx-platform-http-port")),
    ("reg_v2_platform_ports_equal", Some("bad-protx-platform-dup-ports")),
    ("lock_payload_truncated", Some("bad-assetlocktx-payload")),
    ("lock_credit_zero", Some("bad-assetlocktx-credit-outofrange")),
    ("lock_credit_negative", Some("bad-assetlocktx-credit-outofrange")),
    ("lock_credit_above_max_money", Some("bad-assetlocktx-credit-outofrange")),
    ("lock_credit_sum_above_max_money", Some("bad-assetlocktx-credit-outofrange")),
    ("reg_key_held_legacy", Some("bad-protx-dup-key")),
    ("tx_type_unknown", Some("bad-txns-type")),
    ("tx_type_below_version_three", Some("bad-txns-type")),
    ("tx_version_negative", Some("bad-txns-version")),
    ("reg_voting_key_unenforced", Some("bad-protx-key-not-same")),
    ("upreg_voting_key_unenforced", Some("bad-protx-key-not-same")),
    ("signal_testdummy_starting", None),
];

const NULL: Outpoint = ([0; 32], u32::MAX);

/// The coins the cases spend, all paid at [`PURSE`] by one transaction.
pub(super) struct Purse<'a> {
    w: &'a World,
    paid: &'a TxPlan,
    txid: [u8; 32],
    /// A coin the chain has spent, by [`Purse::mined`].
    spent: Outpoint,
    /// A transaction of [`PURSE`]'s block whose output is unspent.
    mined: &'a TxPlan,
}

/// What pays the cases' coins: the locks, the redeem scripts', an evo collateral and what the block
/// cases' asset locks spend. The last plain one is [`Purse::spent`].
fn purse_outputs() -> Vec<(i64, Vec<u8>)> {
    let bare = [
        Lock::True,
        Lock::False,
        Lock::P2pkhBadSig,
        Lock::NonDerNot,
        Lock::NullDummy,
        Lock::Cltv(CLTV),
        Lock::Csv(CSV),
    ];
    let redeems = [sigops_redeem(15), sigops_redeem(16), pad_redeem(), nop_redeem()];
    let mut outputs = vec![(COIN, Lock::P2shTrue.script_pubkey()); PLAIN_COINS];
    outputs.extend(bare.map(|lock| (COIN, lock.script_pubkey())));
    outputs.extend(redeems.map(|redeem| (COIN, p2sh(&redeem))));
    let keyed = pool_lock().script_pubkey();
    outputs.extend([(EVO_COLLATERAL, keyed.clone()), (LOCK_COIN, keyed)]);
    outputs.push((COIN, Lock::P2shTrue.script_pubkey()));
    outputs
}

impl Purse<'_> {
    /// The `nth` coin of `script`.
    fn coin(&self, script: &[u8], nth: usize) -> Result<Outpoint, String> {
        let mut found = (0..).zip(&self.paid.outputs).filter(|(_, o)| o.1 == script);
        let (n, _) = found.nth(nth).ok_or("no such coin in the purse")?;
        Ok((self.txid, n))
    }

    /// The `nth` coin of `lock` with the scriptSig [`Lock`] has for it.
    pub(super) fn input(&self, lock: Lock, nth: usize) -> Result<Input, String> {
        Ok(Input::new(self.coin(&lock.script_pubkey(), nth)?, lock.script_sig()))
    }

    /// The P2SH coin of `redeem`, spent with `first` before the redeem script.
    fn redeeming(&self, redeem: &[u8], first: &[u8]) -> Result<Input, String> {
        Ok(Input::new(self.coin(&p2sh(redeem), 0)?, [first, &push(redeem)].concat()))
    }

    /// [`pad_redeem`]'s coin with a scriptSig of `size` bytes.
    fn padded(&self, size: usize) -> Result<Input, String> {
        Ok(Input::new(self.coin(&p2sh(&pad_redeem()), 0)?, pad(size.max(PAD_MIN))))
    }

    /// The coinbase of the block at `height`.
    fn coinbase(&self, height: u32) -> Result<Input, String> {
        let id = self.w.ancestor(self.w.tip, height).ok_or("no such block")?;
        let coin = self.w.blocks[id].creates.iter().find(|c| c.coinbase).ok_or("no coinbase")?;
        Ok(Input::new(coin.outpoint, coin.lock.script_sig()))
    }

    /// A standard transaction, one coin to one payee.
    fn plain(&self) -> Result<TxPlan, String> {
        Ok(spend(self.input(Lock::P2shTrue, 0)?))
    }

    /// [`Purse::plain`], after `edit` if `broken`.
    fn edited(&self, broken: bool, edit: impl FnOnce(&mut TxPlan)) -> Result<TxPlan, String> {
        let mut tx = self.plain()?;
        if broken {
            edit(&mut tx);
        }
        Ok(tx)
    }

    /// The coin of `lock`, spent with `script_sig`.
    fn unlocking(&self, lock: Lock, script_sig: Vec<u8>) -> Result<TxPlan, String> {
        Ok(spend(Input::new(self.coin(&lock.script_pubkey(), 0)?, script_sig)))
    }

    /// The coin paid to the generator's hash, spent with `script_sig` or else its key's signature.
    fn signed(&self, script_sig: Option<Vec<u8>>) -> Result<TxPlan, String> {
        let mut one = [0; 32];
        one[31] = 1;
        let key = SecretKey::from_secret_bytes(one).map_err(|e| e.to_string())?;
        let mut tx = self.unlocking(Lock::P2pkhBadSig, Vec::new())?;
        tx.inputs[0].script_sig =
            script_sig.unwrap_or_else(|| keys::p2pkh_script_sig(&tx, 0, &key));
        Ok(tx)
    }

    fn locked(&self, lock_time: u32) -> Result<TxPlan, String> {
        let mut tx = self.plain()?;
        (tx.lock_time, tx.inputs[0].sequence) = (lock_time, 0);
        Ok(tx)
    }

    fn sequenced(&self, sequence: u32) -> Result<TxPlan, String> {
        let mut tx = self.plain()?;
        tx.inputs[0].sequence = sequence;
        Ok(tx)
    }

    /// [`Purse::plain`] with a fee of `rate` duffs a byte and `extra`.
    fn paying(&self, rate: i64, extra: i64) -> Result<TxPlan, String> {
        let mut tx = self.plain()?;
        tx.outputs[0].0 = COIN - rate * tx_size(&tx) as i64 - extra;
        Ok(tx)
    }

    /// [`Purse::plain`] with data outputs whose pushes hold `sizes` bytes.
    fn carrying(&self, sizes: &[usize]) -> Result<TxPlan, String> {
        let mut tx = self.plain()?;
        let data = |&size: &usize| (0, [vec![OP_RETURN], push(&vec![0x40; size])].concat());
        tx.outputs.extend(sizes.iter().map(data));
        Ok(tx)
    }

    /// An asset lock of `coins` coins into `credits` credit outputs, at payload `version`.
    pub(super) fn lock(&self, coins: usize, credits: usize, version: u8) -> Result<TxPlan, String> {
        let first = Coin {
            outpoint: self.coin(&Lock::P2shTrue.script_pubkey(), 0)?,
            value: COIN,
            lock: Lock::P2shTrue,
            height: PURSE,
            coinbase: false,
        };
        let mut tx = asset_lock(
            &first,
            &vec![(COIN / 1_000, pool_lock().script_pubkey()); credits],
            version,
        );
        tx.inputs = (0..coins).map(|n| self.input(Lock::P2shTrue, n)).collect::<Result<_, _>>()?;
        tx.outputs[1].0 = COIN - tx.outputs[0].0 - FEE;
        Ok(tx)
    }
}

/// `input`'s coin to one payee.
pub(super) fn spend(input: Input) -> TxPlan {
    TxPlan::simple(vec![input], vec![(COIN - FEE, payout())])
}

fn p2sh(redeem: &[u8]) -> Vec<u8> {
    [&[0xa9, 0x14][..], &hash160(redeem), &[0x87]].concat()
}

/// A redeem script that succeeds with `n` signature checks it never runs.
fn sigops_redeem(n: usize) -> Vec<u8> {
    [vec![OP_0, OP_IF], vec![OP_CHECKSIG; n], vec![OP_ENDIF, OP_1]].concat()
}

/// A redeem script that runs an upgradable NOP if it is given true.
fn nop_redeem() -> Vec<u8> {
    vec![OP_IF, OP_NOP4, OP_ENDIF, OP_1]
}

/// `OP_1 <G> OP_1 OP_CHECKMULTISIG`.
fn bare_multisig() -> Vec<u8> {
    let key = &Lock::BadSig.script_pubkey()[..34];
    [&[OP_1][..], key, &[OP_1, 0xae]].concat()
}

/// A redeem script that drops the [`PADS`] pushes before it.
fn pad_redeem() -> Vec<u8> {
    [vec![OP_DROP; PADS], vec![OP_1]].concat()
}

const PADS: usize = 4;
/// The largest push, `MAX_SCRIPT_ELEMENT_SIZE`, in a script.
const PUSH_MAX: usize = 3 + 520;
/// The smallest scriptSig [`sized`] starts from: from here on [`pad`] has each size.
const PAD_MIN: usize = 1_000;

/// A scriptSig of `size` bytes for [`pad_redeem`]: pushes to drop, then the redeem script.
fn pad(size: usize) -> Vec<u8> {
    let redeem = push(&pad_redeem());
    let mut left = size - redeem.len();
    let mut script = Vec::new();
    for after in (0..PADS).rev() {
        let data = match (left - after).min(PUSH_MAX) {
            n @ 1..=76 => n - 1,
            n @ 77..=257 => n - 2,
            n => n - 3,
        };
        let push = push(&vec![0x40; data]);
        left -= push.len();
        script.extend(push);
    }
    [script, redeem].concat()
}

/// `tx`, whose first input is [`Purse::padded`], at `target` bytes: outputs to the payee from its
/// change, then the scriptSig.
fn sized(mut tx: TxPlan, target: usize) -> Result<TxPlan, String> {
    const EACH: i64 = 1_000;
    let change = tx.outputs.len() - 1;
    while let short @ 1.. = target.saturating_sub(tx_size(&tx)) / PAYEE_OUTPUT {
        // The output count's own size grows by two at 253.
        let more = short.saturating_sub(1).max(1);
        tx.outputs.extend(vec![(EACH, payout()); more]);
        tx.outputs[change].0 -= EACH * more as i64;
    }
    let left = target.checked_sub(tx_size(&tx)).ok_or("the outputs overshoot")?;
    tx.inputs[0].script_sig = pad(PAD_MIN + left);
    match tx_size(&tx) {
        size if size == target => Ok(tx),
        size => Err(format!("{size} bytes, not {target}")),
    }
}

/// One case, ready for the live nodes.
pub struct Try {
    pub name: &'static str,
    pub policy: Policy,
    pub ask: Ask,
    /// The transaction and its control, serialized.
    pub tx: Vec<u8>,
    pub control: Vec<u8>,
    /// `testmempoolaccept`'s `reject-reason`; `None` where it takes the case.
    pub reason: Option<&'static str>,
}

/// The chain and the cases for the live nodes.
pub struct Prepared {
    /// The nodes' chain arguments and clock.
    pub args: Vec<String>,
    pub mocktime: i64,
    /// The blocks from height 1.
    pub blocks: Vec<Vec<u8>>,
    /// The cases by the height they are asked at.
    pub tries: BTreeMap<usize, Vec<Try>>,
}

/// What the block at [`PURSE`] carries.
pub(super) struct Paid {
    paid: TxPlan,
    spent: Outpoint,
    mined: TxPlan,
}

impl Paid {
    pub(super) fn purse<'a>(&'a self, w: &'a World) -> Purse<'a> {
        Purse {
            w,
            paid: &self.paid,
            txid: self.paid.txid(),
            spent: self.spent,
            mined: &self.mined,
        }
    }
}

/// The low chain up to [`PURSE`].
pub(super) fn paid_chain() -> Result<(Session, Paid), String> {
    let mut session = Session::open_low()?;
    session.reach(Tip::Low)?;
    let paid = session.built(|cx| from_chain(cx, purse_outputs()))?;
    // The change is last, the coin to spend before it.
    let spent = (paid.txid(), paid.outputs.len() as u32 - 2);
    let mined = spend(Input::new(spent, Lock::P2shTrue.script_sig()));
    session.extend(&[paid.clone(), mined.clone()])?;
    if session.next_height() != PURSE + 1 {
        return Err(format!("the purse is at {}", session.next_height() - 1));
    }
    let paid = Paid {
        paid,
        spent,
        mined,
    };
    Ok((session, paid))
}

/// The blocks of `w`'s chain from height 1.
pub(super) fn chain_blocks(w: &World) -> Vec<Vec<u8>> {
    let mut blocks: Vec<Vec<u8>> = w
        .ancestry(w.tip)
        .filter_map(|id| w.blocks[id].built.as_ref())
        .map(|built| built.bytes.clone())
        .collect();
    blocks.reverse();
    blocks
}

/// The low chain with the purse, up to [`Tip::LowSignal`], and every case on it.
pub fn prepare() -> Result<Prepared, String> {
    let (mut session, paid) = paid_chain()?;
    let mut tries = BTreeMap::new();
    for tip in [Tip::LowCycle, Tip::LowSignal] {
        session.reach(tip)?;
        let mut here = session.block_tries()?;
        if tip == Tip::LowSignal {
            let purse = paid.purse(&session.world);
            for case in CASES {
                let built = |broken| {
                    let tx = (case.build)(&purse, broken);
                    tx.map(|tx| bytes(&tx)).map_err(|e| format!("{}: {e}", case.name))
                };
                here.push(Try {
                    name: case.name,
                    policy: case.policy,
                    ask: case.ask,
                    tx: built(true)?,
                    control: built(false)?,
                    reason: Some(case.reason),
                });
            }
        }
        tries.insert(session.next_height() as usize - 1, here);
    }
    Ok(Prepared {
        args: chain_args(),
        mocktime: session.world.mocktime,
        blocks: chain_blocks(&session.world),
        tries,
    })
}

pub(super) fn bytes(tx: &TxPlan) -> Vec<u8> {
    dash_consensus::core_serialize(&*tx.tx())
}

/// The tip [`prepare`] gives a block case to the mempool on: its own on the low chain, else the
/// last.
fn tip_of(case: &Case) -> Tip {
    if case.tip == Tip::LowCycle {
        Tip::LowCycle
    } else {
        Tip::LowSignal
    }
}

impl Session {
    /// `case`'s transaction and its control on the tip, if in a block both sides refuse the first
    /// for the reason its table names and take the second. The commitment has no control of its own.
    pub(super) fn alone(&mut self, case: &Case) -> Result<(TxPlan, TxPlan), String> {
        let Txs::One(build) = case.txs else {
            return Err("not one transaction".into());
        };
        let low = case.tip.start() == Start::Low;
        let purpose = if low {
            Purpose::Block
        } else {
            Purpose::Mempool
        };
        let tx = self.built_for(purpose, build)?;
        self.propose(&tx, Some(case.reason()))?;
        let control = match case.builder.shapes(case.tip).next() {
            Some(&(_, shape, _)) if low => self.built(shape)?,
            None if low => self.built(list::spend_pool)?,
            _ => self.built_for(Purpose::MempoolControl, build)?,
        };
        self.propose(&control, None).map_err(|e| format!("the control: {e}"))?;
        Ok((tx, control))
    }

    /// [`BLOCK_CASES`] on the tip.
    fn block_tries(&mut self) -> Result<Vec<Try>, String> {
        let mut tries = Vec::new();
        for &(name, reason) in BLOCK_CASES {
            let case = cases().find(|c| c.name == name).ok_or_else(|| format!("no case {name}"))?;
            if tip_of(case) != self.tip {
                continue;
            }
            let (tx, control) = self.alone(case).map_err(|e| format!("{name}: {e}"))?;
            tries.push(Try {
                name,
                policy: Policy::Relaxed,
                ask: Ask::Free,
                tx: bytes(&tx),
                control: bytes(&control),
                reason,
            });
        }
        Ok(tries)
    }
}

/// `census/mempool-rejects.json`: every case, for `l3-census.py`.
pub fn listed_mempool() -> Value {
    let mut rows = Vec::new();
    for c in CASES {
        let mut row = json!({"case": c.name, "policy": c.policy.name(), "reason": c.reason});
        if let Some(occurrence) = c.occurrence {
            row["occurrence"] = occurrence.into();
        }
        rows.push(row);
    }
    for (name, reason) in BLOCK_CASES {
        rows.push(json!({
            "case": name,
            "policy": Policy::Relaxed.name(),
            "reason": reason,
            "block_case": true,
        }));
    }
    json!({"cases": rows})
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    /// [`BLOCK_CASES`] has each block case that one transaction makes on the low chain.
    #[test]
    fn the_block_cases_of_the_low_chain_are_listed() {
        let mut session = Session::open_low().expect("both sides open");
        session.reach(Tip::Low).expect("low");
        let paid = session.built(|cx| from_chain(cx, purse_outputs())).expect("the purse");
        session.extend(&[paid]).expect("its block");
        let (mut found, mut left) = (Vec::new(), Vec::new());
        for tip in [Tip::LowCycle, Tip::LowSignal] {
            session.reach(tip).expect("the tip");
            for case in cases().filter(|c| matches!(c.txs, Txs::One(_)) && tip_of(c) == tip) {
                match session.alone(case) {
                    Ok(_) => found.push(case.name),
                    Err(e) => left.push(format!("{}: {e}", case.name)),
                }
            }
        }
        let listed: Vec<_> = BLOCK_CASES.iter().map(|(name, _)| *name).collect();
        assert_eq!(found, listed, "left out: {left:#?}");
    }

    #[test]
    fn each_mempool_case_has_its_own_name() {
        let names = CASES.iter().map(|c| c.name).chain(BLOCK_CASES.iter().map(|(name, _)| *name));
        let distinct: BTreeSet<_> = names.collect();
        assert_eq!(distinct.len(), CASES.len() + BLOCK_CASES.len());
    }

    /// `census/mempool-rejects.json`, which `l3-census.py` binds the M5 claim's mempool rows to,
    /// lists every case.
    #[test]
    fn mempool_rejects_are_listed() {
        let want = format!("{}\n", serde_json::to_string_pretty(&listed_mempool()).expect("JSON"));
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("census/mempool-rejects.json");
        if std::env::var_os("NODE_L1_WRITE_MEMPOOL_REJECTS").is_some() {
            std::fs::write(&path, &want).expect("written");
        }
        let got = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(
            got == want,
            "{} is stale: NODE_L1_WRITE_MEMPOOL_REJECTS=1 writes it",
            path.display()
        );
    }

    #[test]
    fn a_pad_has_each_size() {
        for size in (PAD_MIN..=PAD_MIN + 40).chain([STANDARD_SCRIPT_SIG, STANDARD_SCRIPT_SIG + 1]) {
            assert_eq!(pad(size).len(), size);
        }
    }
}
