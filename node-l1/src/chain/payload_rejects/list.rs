//! The rejects that read the masternode list (PLAN M5 exit 4): the parent's, in the checks of one
//! transaction, and the list as the block rebuilds it, where a [`PAIRS`] case's first transaction
//! has already changed it.
//!
//! A cut has no shared masternode, no domain and no legacy operator key, so [`Session::reach`]
//! extends it by a block that adds them; both sides must take that block.

use dash_dml::specialtx::shared::PRODIS_MAX_FEE;
use dash_dml::specialtx::sig::pro_dis_sign_hash;
use dash_dml::{Dmn, MnList, ProTxHash};
use dash_params::LlmqType;
use secp256k1::SecretKey;

use super::super::build::Input;
use super::super::protx::{
    Collateral, FEE, Reg, SESSIONS, Signer, finish, operator_sk, session_of, upreg_payload,
};
use super::super::world::Outpoint;
use super::*;

/// What a [`Session`] opens on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    S3,
    S5,
    /// A chain below DIP0003's enforcement height ([`low`]).
    Low,
}

impl Start {
    pub const ALL: [Start; 3] = [Start::S3, Start::S5, Start::Low];

    /// Its cut's schedule.
    pub const fn schedule(self) -> Option<Schedule> {
        match self {
            Start::S3 => Some(Schedule::S3),
            Start::S5 => Some(Schedule::S5),
            Start::Low => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Start::S3 => "S3",
            Start::S5 => "S5",
            Start::Low => "low",
        }
    }

    /// Its tips, in the order a session reaches them.
    pub const fn tips(self) -> &'static [Tip] {
        match self {
            Start::S3 => &[Tip::S3, Tip::S3Shared, Tip::S3Window, Tip::S3Rotation, Tip::S3Rotated],
            Start::S5 => &[Tip::S5, Tip::S5V24],
            Start::Low => &[Tip::LowPlain, Tip::Low, Tip::LowCycle, Tip::LowSignal],
        }
    }
}

/// The block a case's block is built on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tip {
    /// S3's: V24 is active.
    S3,
    /// S3 and a block that registers a shared masternode and an evo one with a domain.
    S3Shared,
    /// [`Tip::S3Shared`] and empty blocks up to LLMQ_TEST's mining window ([`parts`]).
    S3Window,
    /// [`Tip::S3Window`] and empty blocks up to LLMQ_TEST_DIP0024's mining window, whose blocks
    /// carry two commitments of that type.
    S3Rotation,
    /// [`Tip::S3Rotation`] and a block that mines the first of the two quorums.
    S3Rotated,
    /// S5's: V24 is locked in.
    S5,
    /// S5, a block with what V24 no longer lets in, and empty blocks up to the last one before V24.
    S5V24,
    /// The low chain below DIP0003 ([`low`]).
    LowPlain,
    /// The low chain with three masternodes, DIP0003 active and not enforced ([`low`]).
    Low,
    /// [`Tip::Low`] and empty blocks up to the first with DIP0024 active.
    LowCycle,
    /// [`Tip::LowCycle`] and blocks up to one that mines an LLMQ_TEST quorum.
    LowSignal,
}

impl Tip {
    pub const fn start(self) -> Start {
        match self {
            Tip::S3 | Tip::S3Shared | Tip::S3Window | Tip::S3Rotation | Tip::S3Rotated => Start::S3,
            Tip::S5 | Tip::S5V24 => Start::S5,
            Tip::LowPlain | Tip::Low | Tip::LowCycle | Tip::LowSignal => Start::Low,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Tip::S3 => "S3",
            Tip::S3Shared => "S3+shared",
            Tip::S3Window => "S3+window",
            Tip::S3Rotation => "S3+rotation",
            Tip::S3Rotated => "S3+rotated",
            Tip::S5 => "S5",
            Tip::S5V24 => "S5+v24",
            Tip::LowPlain => "low+plain",
            Tip::Low => "low",
            Tip::LowCycle => "low+cycle",
            Tip::LowSignal => "low+signal",
        }
    }
}

/// [`Cx::added`] on [`Tip::S3Shared`]: a shared masternode in its early period.
const SHARED: usize = 0;

/// [`Cx::added`] on [`Tip::S5V24`]: a version 1 masternode whose operator key a version 2 one also
/// holds.
const TWIN: usize = 0;
/// A version 1 masternode with an operator key of its own.
const LEGACY: usize = 2;
/// A version 2 masternode on [`LOW_PORT`].
const LOW: usize = 3;
/// A transaction whose first output pays [`COIN`] to the shared collateral template.
const TEMPLATE: usize = 4;

/// A port the legacy network info takes and the extended one does not (`IsBadPort`).
const LOW_PORT: u16 = 1;
/// [`SHARED`]'s shares, in DASH.
const SHARES: [i64; 3] = [400, 300, 300];
/// [`SHARED`]'s early penalty: odd, so that the equal shares' floors fall one duff short of it.
const PENALTY: i64 = COIN + 1;
/// The key hash the first share's refund pays, which no key has.
const REFUND: [u8; 20] = [0x11; 20];
const ALL: [usize; 3] = [0, 1, 2];

impl Session {
    /// Extends the chain to `tip`, the next of its start's.
    pub fn reach(&mut self, tip: Tip) -> Result<(), String> {
        match tip {
            _ if tip == self.tip => return Ok(()),
            Tip::S3Shared => self.add(shared_tip)?,
            Tip::S5V24 => {
                self.add(legacy_tip)?;
                while version_at(&self.world, self.next_height()) < 3 {
                    self.extend(&[])?;
                }
            }
            Tip::S3Window => self.window_tip()?,
            Tip::S3Rotation => self.extend_to_window(LlmqType::LlmqTestDip0024)?,
            Tip::S3Rotated => self.rotated_tip()?,
            Tip::Low => self.low_tip()?,
            Tip::LowCycle => self.cycle_tip()?,
            Tip::LowSignal => self.signal_tip()?,
            Tip::S3 | Tip::S5 | Tip::LowPlain => {
                return Err(format!("{} is behind the session", tip.name()));
            }
        }
        self.tip = tip;
        Ok(())
    }

    /// Extends the chain by the block of `build`'s transactions, now [`Cx::added`].
    pub(super) fn add(
        &mut self,
        build: impl FnOnce(&mut Cx<'_>) -> Result<Vec<TxPlan>, String>,
    ) -> Result<(), String> {
        let txs = self.built(build)?;
        self.extend(&txs)?;
        self.added = txs.iter().map(TxPlan::txid).collect();
        Ok(())
    }

    /// Extends the chain by empty blocks until the tip is at `height`.
    pub(super) fn extend_to(&mut self, height: u32) -> Result<(), String> {
        while self.next_height() <= height {
            self.extend(&[])?;
        }
        Ok(())
    }
}

/// [`SHARED`], and an evo masternode with [`domain`] among its Platform HTTPS entries.
fn shared_tip(cx: &mut Cx<'_>) -> Result<Vec<TxPlan>, String> {
    let third = keys::pubkey_hash(&session(cx.b.session()?).owner);
    let shared = shared(cx, |p, _| {
        amounts(p, [SHARES[0] * COIN, SHARES[1] * COIN]);
        p.shares.push(
            Share {
                amount: SHARES[2] * COIN,
                refund: keys::p2pkh_script(&[0x33; 20]),
                reward: Vec::new(),
                owner: third,
            }
            .build(),
        );
        p.early_period_blocks = MAX_EARLY_PERIOD;
        p.early_penalty = PENALTY;
    })?;
    let domain = reg(cx, true, |p, _| add_https(&mut p.net_info, domain()))?;
    Ok(vec![shared, domain])
}

/// Two masternodes with one operator key in both encodings, which Core refuses from V24 on; a
/// version 1 one; one on [`LOW_PORT`]; and an output paying the shared collateral template, which
/// only a shared registration may create from V24 on.
fn legacy_tip(cx: &mut Cx<'_>) -> Result<Vec<TxPlan>, String> {
    let mut key = null_key();
    let twin = reg(cx, false, |p, n| {
        key = p.pub_key_operator.clone();
        legacy(p, n, 1);
    })?;
    let other = reg(cx, false, |p, _| p.pub_key_operator = key)?;
    let alone = reg(cx, false, |p, n| legacy(p, n, 1))?;
    let low = reg(cx, false, |p, _| p.net_info = service_v1(V4_LOOPBACK, LOW_PORT))?;
    let template = pay(cx, |change| {
        vec![(COIN, SHARED_COLLATERAL_SCRIPT.to_vec()), (change - COIN, Lock::True.script_pubkey())]
    })?;
    Ok(vec![twin, other, alone, low, template])
}

/// `plan`'s outputs paying the shared collateral template, which no key locks.
pub(super) fn template_coins(plan: &BlockPlan, txids: &[[u8; 32]], height: u32) -> Vec<Coin> {
    let mut coins = Vec::new();
    for (tx, txid) in plan.txs.iter().zip(txids) {
        for (i, (value, script)) in tx.outputs.iter().enumerate() {
            if script[..] == SHARED_COLLATERAL_SCRIPT {
                coins.push(Coin {
                    outpoint: (*txid, i as u32),
                    value: *value,
                    lock: Lock::True,
                    height,
                    coinbase: false,
                });
            }
        }
    }
    coins
}

/// The session whose owner key hashes to `pkh`.
fn owner_session(pkh: &[u8; 20]) -> Option<u32> {
    (0..SESSIONS).find(|&n| keys::pubkey_hash(&session(n).owner) == *pkh)
}

/// The owner key that hashes to `pkh`, if a session has it.
pub(super) fn owner_key(pkh: &[u8; 20]) -> Option<SecretKey> {
    owner_session(pkh).map(|n| session(n).owner)
}

/// The sessions whose owner keys own a share of one of `list`'s masternodes.
pub(super) fn share_owners(list: &MnList) -> impl Iterator<Item = u32> + '_ {
    list.iter()
        .flat_map(|d| d.cold.shares.iter())
        .filter_map(|s| owner_session(s.key_id_owner().as_bytes()))
}

/// The builder's transactions with no defect on `tip`, for the cases here.
pub(super) fn shapes(builder: Builder, tip: Tip) -> &'static [Shape] {
    match (tip, builder) {
        (Tip::S3, Builder::Reg) => &[("external", |cx| external_pool(cx), None)],
        (Tip::S3, Builder::UpServ) => &[
            ("evo", |cx| upserv_evo(cx, 0, |_, _| {}), None),
            ("operator payee", |cx| upserv_payee(cx, keys::p2pkh_script(&REFUND)), None),
        ],
        (Tip::S3 | Tip::S5, Builder::UpReg) => &[
            ("new key", |cx| rekey(cx, false, |_| {}), None),
            ("evo, new key", |cx| rekey(cx, true, |_| {}), None),
        ],
        (Tip::S3Shared, Builder::Reg) => {
            &[("evo with a domain", |cx| reg_https(cx, fresh_domain()), None)]
        }
        (Tip::S3Shared, Builder::UpServ) => {
            &[("evo with a domain", |cx| upserv_https(cx, 0, fresh_domain()), None)]
        }
        (Tip::S3Shared, Builder::Dis) => &[
            ("one owner", |cx| dissolve(cx, &[0], |_| {}), None),
            ("every owner", |cx| dissolve(cx, &ALL, |_| {}), None),
            ("the largest fee", |cx| dissolve(cx, &[0], |d| d.fee(PRODIS_MAX_FEE)), None),
        ],
        (Tip::S3Shared, Builder::UpShare) => &[("reward", |cx| reshare(cx, 0, |_| {}), None)],
        (Tip::S3Shared, Builder::UpSharedReg) => &[
            ("same key", |cx| reregister(cx, &ALL, |_, _| {}), None),
            ("new key", |cx| reregister(cx, &ALL, new_key), None),
        ],
        (Tip::S5V24, Builder::Reg) => &[("regular", |cx| reg(cx, false, |_, _| {}), None)],
        (Tip::S5V24, Builder::UpServ) => {
            &[("version 1 raised", |cx| upserv_added(cx, LEGACY), None)]
        }
        (Tip::S5V24, Builder::UpReg) => &[("version 2 raised", |cx| upreg(cx, |_| {}), None)],
        (Tip::S3Shared | Tip::S5V24, Builder::Spend) => &[("pool coin", spend_pool, None)],
        _ => &[],
    }
}

cases! {
    /// The rejects of one transaction against the parent's list, and of a spend of a shared
    /// collateral.
    CASES One:
    Reg S3Shared {
        "reg_collateral_template" "specialtxman.cpp:CheckProRegTx#5:bad-protx-collateral-dest"
            |cx| { let at = (cx.added_hash(SHARED)?, 0); let n = cx.b.session()?; external(cx, at, session(n).collateral) };
        "reg_domain_held" "specialtxman.cpp:CheckProRegTx#12:bad-protx-dup-netinfo-entry"
            |cx| reg_https(cx, domain());
    }
    Reg S5V24 {
        "reg_key_held_legacy" "specialtxman.cpp:CheckProRegTx#17:bad-protx-dup-key"
            |cx| { let key = operator_key(2 * added(cx, LEGACY)?.1); reg(cx, false, |p, _| p.pub_key_operator = key) };
    }
    SharedReg S3 {
        "shared_owner_held" "specialtxman.cpp:CheckProRegTx#14:bad-protx-dup-key"
            |cx| { let owner = *image(cx, false)?.cold.key_id_owner.as_bytes(); shared(cx, |p, _| share(p, 0, |s| s.owner = owner)) };
        "shared_operator_held" "specialtxman.cpp:CheckProRegTx#15:bad-protx-dup-key"
            |cx| { let key = image(cx, false)?.cold.pub_key_operator.clone(); shared(cx, |p, _| p.pub_key_operator = key) };
    }
    UpServ S3 {
        "upserv_evo_version_two" "specialtxman.cpp:CheckProUpServTx#3:bad-protx-version-disallowed"
            |cx| upserv_evo(cx, 0, |p, n| {
                p.version = pro_tx_version(2);
                p.net_info = net_info(n, 2, true, false);
                (p.platform_p2p_port, p.platform_http_port) = platform_ports(n, 2, true);
            });
        "upserv_operator_payee_script" "specialtxman.cpp:CheckProUpServTx#10:bad-protx-operator-payee"
            |cx| upserv_payee(cx, vec![OP_1]);
    }
    UpServ S3Shared {
        "upserv_domain_held" "specialtxman.cpp:CheckProUpServTx#6:bad-protx-dup-netinfo-entry"
            |cx| upserv_https(cx, 0, domain());
    }
    UpServ S5V24 {
        "upserv_raised_key_held" "specialtxman.cpp:CheckProUpServTx#4:bad-protx-dup-key"
            |cx| upserv_added(cx, TWIN);
    }
    UpReg S3 {
        "upreg_payouts_evo" "specialtxman.cpp:CheckProUpRegTx#4:bad-protx-payouts-evo"
            |cx| rekey(cx, true, |p| p.payouts = split(&[5_000, 5_000]));
        "upreg_raised_evo_address" "specialtxman.cpp:SetStateVersion#1:bad-protx-netinfo-version"
            |cx| { let evo = image(cx, true)?; cx.b.upreg(evo, |_| {}, None) };
    }
    UpReg S3Shared {
        "upreg_shared" "specialtxman.cpp:CheckProUpRegTx#2:bad-protx-shared-mn"
            |cx| { let dmn = added_mn(cx, SHARED)?; cx.b.upreg(dmn, |_| {}, Some(session(0).owner)) };
    }
    UpReg S5 {
        "upreg_key_held" "specialtxman.cpp:CheckProUpRegTx#7:bad-protx-dup-key"
            |cx| { let key = image(cx, true)?.cold.pub_key_operator.clone(); rekey(cx, false, |p| p.pub_key_operator = key) };
    }
    UpReg S5V24 {
        "upreg_raised_low_port" "specialtxman.cpp:AddNetInfoEntries#1:bad-protx-netinfo-version"
            |cx| { let (dmn, n) = added(cx, LOW)?; cx.b.upreg(dmn, |_| {}, Some(session(n).owner)) };
    }
    Dis S3Shared {
        "dis_second_input" "specialtxman.cpp:CheckProDisTxForList#3:bad-prodis-input"
            |cx| { let coin = cx.b.fee()?; dissolve(cx, &[0], |d| d.inputs.push(Input::new(coin.outpoint, Vec::new()))) };
        "dis_other_input" "specialtxman.cpp:CheckProDisTxForList#3:bad-prodis-input"
            |cx| { let coin = cx.b.pool(false)?; dissolve(cx, &[0], |d| d.inputs[0].prevout = coin.outpoint) };
        "dis_script_sig" "specialtxman.cpp:CheckProDisTxForList#3:bad-prodis-input"
            |cx| dissolve(cx, &[0], |d| d.inputs[0].script_sig = vec![OP_1]);
        "dis_actor" "specialtxman.cpp:CheckProDisTxForList#4:bad-prodis-actor"
            |cx| dissolve(cx, &[0], |d| d.p.actor_index = 3);
        "dis_sigs_two_of_three" "specialtxman.cpp:CheckProDisTxForList#5:bad-prodis-sig-count"
            |cx| dissolve(cx, &[0, 1], |_| {});
        "dis_output_missing" "specialtxman.cpp:CheckProDisTxForList#6:bad-prodis-payee-count"
            |cx| dissolve(cx, &[0], |d| d.outputs.truncate(1));
        "dis_output_extra" "specialtxman.cpp:CheckProDisTxForList#6:bad-prodis-payee-count"
            |cx| dissolve(cx, &[0], |d| { d.outputs[2].0 -= COIN; d.outputs.push((COIN, payout())); });
        "dis_payee" "specialtxman.cpp:CheckProDisTxForList#7:bad-prodis-payee"
            |cx| dissolve(cx, &[0], |d| d.outputs[1].1 = payout());
        "dis_penalty_floor" "specialtxman.cpp:CheckProDisTxForList#8:bad-prodis-penalty-floor"
            |cx| dissolve(cx, &[0], |d| d.outputs[1].0 -= 1);
        "dis_actor_payee" "specialtxman.cpp:CheckProDisTxForList#9:bad-prodis-payee"
            |cx| dissolve(cx, &[0], |d| d.outputs[2].1 = payout());
        "dis_actor_output_zero" "specialtxman.cpp:CheckProDisTxForList#10:bad-prodis-actor-output-zero"
            |cx| dissolve(cx, &[0], |d| d.outputs[2].0 = 0);
        "dis_penalty_sum" "specialtxman.cpp:CheckProDisTxForList#11:bad-prodis-penalty-sum"
            |cx| dissolve(cx, &[0], |d| d.outputs[0].0 -= 1);
        "dis_fee" "specialtxman.cpp:CheckProDisTxForList#12:bad-prodis-fee"
            |cx| dissolve(cx, &[0], |d| d.fee(PRODIS_MAX_FEE + 1));
        "dis_bonus" "specialtxman.cpp:CheckProDisTxForList#13:bad-prodis-bonus"
            |cx| dissolve(cx, &[0], |d| { d.outputs[0].0 += 1; d.outputs[2].0 -= 1; });
        "dis_sigs_out_of_order" "specialtxman.cpp:CheckProDisTxForList#14:bad-prodis-sig"
            |cx| dissolve(cx, &[0, 2, 1], |_| {});
        "dis_sig_of_another" "specialtxman.cpp:CheckProDisTxForList#15:bad-prodis-sig"
            |cx| dissolve(cx, &[1], |_| {});
    }
    UpShare S3Shared {
        "upshare_index" "specialtxman.cpp:CheckProUpShareTx#4:bad-proupshare-index"
            |cx| reshare(cx, 0, |p| p.share_index = 3);
        "upshare_reward_to_voting" "specialtxman.cpp:CheckProUpShareTx#6:bad-proupshare-payee-reuse"
            |cx| { let voting = added_mn(cx, SHARED)?.cold.key_id_voting; reshare(cx, 0, |p| p.script_reward = keys::p2pkh_script(voting.as_bytes()).into()) };
        "upshare_reward_to_owner" "specialtxman.cpp:CheckProUpShareTx#7:bad-proupshare-payee-reuse"
            |cx| { let owner = shared_mn(cx)?.cold.shares[1].key_id_owner(); reshare(cx, 0, |p| p.script_reward = keys::p2pkh_script(owner.as_bytes()).into()) };
        "upshare_sig_of_another" "specialtxman.cpp:CheckProUpShareTx#8:bad-proupshare-sig"
            |cx| reshare(cx, 1, |_| {});
    }
    UpSharedReg S3Shared {
        "upsharedreg_sigs_two_of_three" "specialtxman.cpp:CheckProUpSharedRegTx#4:bad-proupsharedreg-sig-count"
            |cx| reregister(cx, &[0, 1], |_, _| {});
        "upsharedreg_key_held" "specialtxman.cpp:CheckProUpSharedRegTx#5:bad-protx-dup-key"
            |cx| { let key = image(cx, false)?.cold.pub_key_operator.clone(); reregister(cx, &ALL, |p, _| p.pub_key_operator = key) };
        "upsharedreg_voting_of_refund" "specialtxman.cpp:CheckProUpSharedRegTx#6:bad-proupsharedreg-payee-reuse"
            |cx| reregister(cx, &ALL, |p, _| p.key_id_voting = REFUND.into());
        "upsharedreg_sigs_out_of_order" "specialtxman.cpp:CheckProUpSharedRegTx#7:bad-proupsharedreg-sig"
            |cx| reregister(cx, &[0, 2, 1], |_, _| {});
    }
    Spend S3Shared {
        "spend_shared_collateral" "specialtxman.cpp:FinishListForBlock#1:bad-shared-collateral-spend"
            |cx| Ok(spend((cx.added_hash(SHARED)?, 0), REGULAR_COLLATERAL));
    }
    Spend S5V24 {
        "spend_template_unowned" "specialtxman.cpp:CheckSharedCollateralSpends#1:bad-shared-collateral-spend"
            |cx| Ok(spend((cx.added_hash(TEMPLATE)?, 0), COIN));
    }
}

cases! {
    /// The rejects of a block's second transaction by the list its first one leaves.
    PAIRS Pair:
    Reg S3 {
        "pair_reg_reg_domain" "specialtxman.cpp:ApplyTxToList#4:bad-protx-dup-netinfo-entry"
            |cx| Ok([reg_https(cx, domain())?, reg_https(cx, domain())?]);
    }
    Reg S5V24 {
        "pair_upreg_reg_key_legacy" "specialtxman.cpp:ApplyTxToList#9:bad-protx-dup-key"
            |cx| {
                let n = cx.b.session()?;
                let first = rekey_legacy(cx, n)?;
                Ok([first, reg(cx, false, |p, _| p.pub_key_operator = operator_key(2 * n))?])
            };
    }
    SharedReg S3 {
        "pair_reg_shared_owner" "specialtxman.cpp:ApplyTxToList#6:bad-protx-dup-key"
            |cx| {
                let mut owner = [0; 20];
                let second = shared(cx, |p, _| owner = owner_of(p, 0))?;
                Ok([reg(cx, false, |p, _| p.key_id_owner = owner.into())?, second])
            };
        "pair_reg_shared_operator" "specialtxman.cpp:ApplyTxToList#7:bad-protx-dup-key"
            |cx| {
                let mut key = null_key();
                let first = reg(cx, false, |p, _| key = p.pub_key_operator.clone())?;
                Ok([first, shared(cx, |p, _| p.pub_key_operator = key)?])
            };
    }
    UpServ S3 {
        "pair_upserv_upserv_domain" "specialtxman.cpp:ApplyTxToList#13:bad-protx-dup-netinfo-entry"
            |cx| Ok([upserv_https(cx, 0, domain())?, upserv_https(cx, 1, domain())?]);
        "pair_reg_upserv_replaced" "specialtxman.cpp:ApplyTxToList#15:bad-protx-hash"
            |cx| Ok([replace(cx)?, upserv(cx, |_| {}, plain)?]);
    }
    UpReg S3 {
        "pair_reg_upreg_replaced" "specialtxman.cpp:ApplyTxToList#19:bad-protx-hash"
            |cx| Ok([replace(cx)?, upreg(cx, |_| {})?]);
    }
    UpRev S3 {
        "pair_reg_uprev_replaced" "specialtxman.cpp:ApplyTxToList#23:bad-protx-hash"
            |cx| Ok([replace(cx)?, uprev(cx, |_| {}, plain)?]);
    }
    UpShare S3Shared {
        "pair_upsharedreg_upshare_voting" "specialtxman.cpp:ApplyTxToList#27:bad-proupshare-payee-reuse"
            |cx| {
                let mut voting = [0; 20];
                let first = reregister(cx, &ALL, |p, _| voting = *p.key_id_voting.as_bytes())?;
                Ok([first, reshare(cx, 0, |p| p.script_reward = keys::p2pkh_script(&voting).into())?])
            };
    }
    UpSharedReg S3Shared {
        "pair_reg_upsharedreg_key" "specialtxman.cpp:ApplyTxToList#31:bad-protx-dup-key"
            |cx| {
                let mut key = null_key();
                let first = reg(cx, false, |p, _| key = p.pub_key_operator.clone())?;
                Ok([first, reregister(cx, &ALL, |p, _| p.pub_key_operator = key)?])
            };
        "pair_upshare_upsharedreg_voting" "specialtxman.cpp:ApplyTxToList#32:bad-proupsharedreg-payee-reuse"
            |cx| {
                let mut voting = [0; 20];
                let second = reregister(cx, &ALL, |p, _| voting = *p.key_id_voting.as_bytes())?;
                Ok([reshare(cx, 0, |p| p.script_reward = keys::p2pkh_script(&voting).into())?, second])
            };
    }
}

/// The first image masternode of type `evo` that is not shared.
fn image<'a>(cx: &Cx<'a>, evo: bool) -> Result<&'a Dmn, String> {
    cx.b.image_mn(|d| d.is_evo() == evo && !d.cold.is_shared())
}

/// The masternode the tip's transaction `i` registered.
pub(super) fn added_mn<'a>(cx: &Cx<'a>, i: usize) -> Result<&'a Dmn, String> {
    let at: &'a EvoAt = cx.at;
    let hash = ProTxHash::from(cx.added_hash(i)?);
    Ok(at.list.get(&hash).ok_or("not registered on the tip")?)
}

/// [`SHARED`].
fn shared_mn<'a>(cx: &Cx<'a>) -> Result<&'a Dmn, String> {
    let dmn = added_mn(cx, SHARED)?;
    dmn.cold.is_shared().then_some(dmn).ok_or_else(|| "no shared masternode on the tip".into())
}

/// [`added_mn`] and its session.
fn added<'a>(cx: &Cx<'a>, i: usize) -> Result<(&'a Dmn, u32), String> {
    let dmn = added_mn(cx, i)?;
    Ok((dmn, session_of(dmn).ok_or("a masternode without session keys")?))
}

/// A fresh session's registration with the external collateral `outpoint`, signed by `key`.
fn external(cx: &mut Cx<'_>, outpoint: Outpoint, key: SecretKey) -> Result<TxPlan, String> {
    let (n, fee) = (cx.b.session()?, cx.b.fee()?);
    let collateral = Collateral::External {
        outpoint,
        key,
    };
    let reg = Reg {
        collateral,
        evo: false,
        empty: false,
        operator_reward: 0,
    };
    protx::pro_reg(cx.b.w, cx.b.height, n, &reg, &fee)
}

fn external_pool(cx: &mut Cx<'_>) -> Result<TxPlan, String> {
    let coin = cx.b.pool(false)?;
    let key = cx.b.ring_key(&coin)?;
    external(cx, coin.outpoint, key)
}

/// A registration on the collateral of [`Cx::regular`]'s masternode, which it replaces.
fn replace(cx: &mut Cx<'_>) -> Result<TxPlan, String> {
    let dmn = image(cx, false)?;
    let mn = cx.image_key(&hash_of(dmn)).ok_or("no collateral key")?;
    let key = keys::decode_wif(&mn.collateral.wif)?;
    external(cx, (*dmn.collateral.txid().as_bytes(), dmn.collateral.index()), key)
}

fn fresh_domain() -> NIEntry {
    NIEntry::Domain {
        name: b"fresh.example.com".to_vec(),
        port: 443,
    }
}

/// Adds `entry` to the Platform HTTPS entries of an evo's extended `info`.
fn add_https(info: &mut NetInfo, entry: NIEntry) {
    let NetInfo::Extended(ext) = &*info else {
        panic!("a legacy network info has no Platform HTTPS entries");
    };
    let mut groups = ext.groups().to_vec();
    groups[2].1.push(entry);
    *info = NetInfo::Extended(NetInfoV2::new(1, groups));
}

/// An evo registration with `entry` among its Platform HTTPS entries.
fn reg_https(cx: &mut Cx<'_>, entry: NIEntry) -> Result<TxPlan, String> {
    if cx.version() < 3 {
        return Err("a legacy network info has no Platform HTTPS entries".into());
    }
    reg(cx, true, |p, _| add_https(&mut p.net_info, entry))
}

/// A service update of image evo masternode `i` to a fresh session's services, after `edit`.
fn upserv_evo(
    cx: &mut Cx<'_>,
    i: usize,
    edit: impl FnOnce(&mut ProUpServTx, u32),
) -> Result<TxPlan, String> {
    let mut evos = cx.at.list.iter().filter(|d| d.is_evo() && session_of(d).is_none());
    let dmn = hash_of(evos.nth(i).ok_or("too few image evo masternodes")?);
    let n = cx.b.session()?;
    let mut p = serv_payload(cx.b.w, cx.b.height, n, true, dmn);
    edit(&mut p, n);
    cx.operator_signed(p, dmn, |p| &mut p.sig, plain)
}

/// [`upserv_evo`] with `entry` among its Platform HTTPS entries.
fn upserv_https(cx: &mut Cx<'_>, i: usize, entry: NIEntry) -> Result<TxPlan, String> {
    upserv_evo(cx, i, |p, _| add_https(&mut p.net_info, entry))
}

/// A service update paying the operator reward of the image masternode that has one to `script`.
fn upserv_payee(cx: &mut Cx<'_>, script: Vec<u8>) -> Result<TxPlan, String> {
    let dmn = hash_of(cx.b.image_mn(|d| !d.is_evo() && d.operator_reward > 0)?);
    let n = cx.b.session()?;
    let mut p = serv_payload(cx.b.w, cx.b.height, n, false, dmn);
    p.script_operator_payout = script.into();
    cx.operator_signed(p, dmn, |p| &mut p.sig, plain)
}

/// A service update of the tip's masternode `i`, which holds its session's operator key.
fn upserv_added(cx: &mut Cx<'_>, i: usize) -> Result<TxPlan, String> {
    let (dmn, own) = added(cx, i)?;
    let (n, fee) = (cx.b.session()?, cx.b.fee()?);
    let p = serv_payload(cx.b.w, cx.b.height, n, false, hash_of(dmn));
    // The key itself, not its number: two masternodes may hold it.
    let sk = operator_sk(2 * own);
    special_tx(cx.b.w, ProUpServTx::TYPE.to_base(), &[], &fee, &[], Vec::new(), |tx| {
        let mut p = p;
        p.set_inputs_hash(inputs_hash_of(tx));
        p.sig = bls_sig(sk, &payload_sig_hash(&p).ok_or("no signature hash")?);
        Ok(p.to_bytes())
    })
}

/// A registrar update of an image masternode of type `evo` to a fresh operator key, after `edit`.
fn rekey(cx: &mut Cx<'_>, evo: bool, edit: impl FnOnce(&mut ProUpRegTx)) -> Result<TxPlan, String> {
    let (dmn, n) = (image(cx, evo)?, cx.b.session()?);
    let change = |p: &mut ProUpRegTx| {
        p.pub_key_operator = operator_key(2 * n);
        edit(p);
    };
    cx.b.upreg(dmn, change, None)
}

/// A version 1 registrar update of [`LEGACY`] to session `n`'s operator key.
fn rekey_legacy(cx: &mut Cx<'_>, n: u32) -> Result<TxPlan, String> {
    let ((dmn, own), fee) = (added(cx, LEGACY)?, cx.b.fee()?);
    let key = legacy_key(&operator_key(2 * n));
    let mut p = upreg_payload(cx.b.w, cx.b.height, n, hash_of(dmn), key);
    p.version = pro_tx_version(1);
    p.script_payout = payout().into();
    p.payouts = Vec::new();
    finish(cx.b.w, p, &[], &fee, Vec::new(), Signer::Ecdsa(session(own).owner), plain)
}

/// `key`'s canonical signature of `digest` as a payload holds it.
fn signature<T: BaseCodec>(digest: &[u8; 32], key: &SecretKey) -> Result<T, String> {
    let sig = sign_compact(digest, key, true);
    T::decode(&mut &sig[..]).map_err(|e| format!("a compact signature: {e:?}"))
}

/// The owner key of [`SHARED`]'s share `i`.
fn share_key(cx: &Cx<'_>, i: usize) -> Result<SecretKey, String> {
    let owner = shared_mn(cx)?.cold.shares[i].key_id_owner();
    owner_key(owner.as_bytes()).ok_or_else(|| "a share without a session owner".into())
}

/// A dissolution of [`SHARED`] by the owner of its first share, before it is signed.
struct Dissolution {
    p: ProDisTx,
    inputs: Vec<Input>,
    /// The other two shares' refunds with their parts of the penalty, then the actor's rest.
    outputs: Vec<(i64, Vec<u8>)>,
}

impl Dissolution {
    /// Leaves `fee` of the collateral, from the actor's output.
    fn fee(&mut self, fee: i64) {
        self.outputs[2].0 += FEE - fee;
    }
}

/// A dissolution of [`SHARED`] signed by the owners of `signers`' shares, after `edit`. It pays the
/// penalty, unless every owner signs.
fn dissolve(
    cx: &mut Cx<'_>,
    signers: &[usize],
    edit: impl FnOnce(&mut Dissolution),
) -> Result<TxPlan, String> {
    let dmn = shared_mn(cx)?;
    let shares = &dmn.cold.shares;
    let penalty = if signers.len() == shares.len() {
        0
    } else {
        PENALTY
    };
    // The two are equal, so each gets half the penalty; the first takes the odd duff.
    let paid =
        |i: usize, bonus: i64| (shares[i].amount() + bonus, shares[i].script_refund().to_vec());
    let mut d = Dissolution {
        p: ProDisTx {
            version: 1,
            pro_tx_hash: TxHash::from(hash_of(dmn)),
            actor_index: 0,
            sigs: vec![compact_sig(); signers.len()],
        },
        inputs: vec![Input::new((cx.added_hash(SHARED)?, 0), Vec::new())],
        outputs: vec![
            paid(1, penalty - penalty / 2),
            paid(2, penalty / 2),
            paid(0, -penalty - FEE),
        ],
    };
    edit(&mut d);
    let mut tx = TxPlan {
        version: 3,
        tx_type: TxType::ProviderDissolve.to_base(),
        inputs: d.inputs,
        outputs: d.outputs,
        lock_time: 0,
        extra_payload: Vec::new(),
    };
    let payload = d.p.to_bsdk().ok_or("a dissolution that does not decode")?;
    let digest = pro_dis_sign_hash(&payload, &tx.tx(), signers.len() as u8);
    d.p.sigs = signers
        .iter()
        .map(|&i| signature(&digest, &share_key(cx, i)?))
        .collect::<Result<_, String>>()?;
    tx.extra_payload = d.p.to_bytes();
    Ok(tx)
}

/// An update of [`SHARED`]'s first reward, signed by the owner of share `signer`, after `edit`.
fn reshare(
    cx: &mut Cx<'_>,
    signer: usize,
    edit: impl FnOnce(&mut ProUpShareTx),
) -> Result<TxPlan, String> {
    let key = share_key(cx, signer)?;
    let mut p = ProUpShareTx {
        version: 1,
        pro_tx_hash: TxHash::from(cx.added_hash(SHARED)?),
        share_index: 0,
        script_reward: payout().into(),
        inputs_hash: InputsHash::from_lendian([0; 32]),
        sig: Vec::new(),
    };
    edit(&mut p);
    cx.update(TxType::ProviderUpdateShare, |tx| {
        p.inputs_hash = inputs_hash_of(tx);
        let digest = payload_sig_hash(&p).ok_or("no signature hash")?;
        p.sig = sign_compact(&digest, &key, true).to_vec();
        Ok(p.to_bytes())
    })
}

/// A registrar update of [`SHARED`] to a fresh session's voting key, signed by the owners of
/// `signers`' shares, after `edit`.
fn reregister(
    cx: &mut Cx<'_>,
    signers: &[usize],
    edit: impl FnOnce(&mut ProUpSharedRegTx, u32),
) -> Result<TxPlan, String> {
    let owners: Vec<_> = signers.iter().map(|&i| share_key(cx, i)).collect::<Result<_, _>>()?;
    let n = cx.b.session()?;
    let mut p = ProUpSharedRegTx {
        version: 1,
        pro_tx_hash: TxHash::from(cx.added_hash(SHARED)?),
        pub_key_operator: added_mn(cx, SHARED)?.cold.pub_key_operator.clone(),
        key_id_voting: keys::pubkey_hash(&session(n).voting).into(),
        inputs_hash: InputsHash::from_lendian([0; 32]),
        sigs: Vec::new(),
    };
    edit(&mut p, n);
    cx.update(TxType::ProviderUpdateSharedRegistrar, |tx| {
        p.inputs_hash = inputs_hash_of(tx);
        let digest = payload_sig_hash(&p).ok_or("no signature hash")?;
        p.sigs = owners.iter().map(|key| signature(&digest, key)).collect::<Result<_, _>>()?;
        Ok(p.to_bytes())
    })
}

fn new_key(p: &mut ProUpSharedRegTx, n: u32) {
    p.pub_key_operator = operator_key(2 * n);
}

/// A plain spend of the unkeyed coin of `value` at `outpoint`.
fn spend(outpoint: Outpoint, value: i64) -> TxPlan {
    let outputs = vec![(value - FEE, Lock::True.script_pubkey())];
    TxPlan::simple(vec![Input::new(outpoint, Vec::new())], outputs)
}

/// A plain spend of a pool coin into the outputs `outputs` makes of its value less the fee.
fn pay(
    cx: &mut Cx<'_>,
    outputs: impl FnOnce(i64) -> Vec<(i64, Vec<u8>)>,
) -> Result<TxPlan, String> {
    let coin = cx.b.fee()?;
    let mut tx =
        TxPlan::simple(vec![Input::new(coin.outpoint, Vec::new())], outputs(coin.value - FEE));
    let ring = cx.b.w.evo.as_ref().map(|e| &e.mirror().keys);
    evo::sign_spends(ring, &mut tx, slice::from_ref(&coin))?;
    Ok(tx)
}

pub(super) fn spend_pool(cx: &mut Cx<'_>) -> Result<TxPlan, String> {
    pay(cx, |value| vec![(value, Lock::True.script_pubkey())])
}
