//! The ProTx family's operators (DESIGN-O2b-5 §1.1): each a ProTx body on the generated block
//! with one change, or one change to the sealed coinbase, and the reject Core gives the block.
//! Registrations take the first session numbers the list leaves free; updates of a list
//! masternode take an image masternode, whose owner key the image's key ring holds.

use std::collections::BTreeSet;

use dash_primitives::{CollateralShare, JoinSig};

use super::*;
use crate::chain::evo::CbDraft;
use crate::chain::mutate::{
    Carrier, Cx, EvoCx, EvoRow, Expect, Kept, Mode, Operator, Par, Site, Stage, Variant,
};

/// The ProTx family's operators.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Op {
    RegDupKeyList,
    RegDupKeyBlock,
    RegDupNetinfo,
    RegNetinfoBad,
    RegDupNetinfoBlock,
    RegDupPlatformnodeid,
    RegCollateralMissing,
    RegCollateralAmount,
    RegCollateralIndex,
    RegCollateralNodest,
    RegCollateralReuse,
    RegPayeeReuseKey,
    RegPayeeReuseCollateral,
    RegSigExternal,
    RegSigInternalNonempty,
    RegVersionDisallowed,
    RegPayloadVersion,
    RegInputsHash,
    RegOperatorReward,
    RegSharesEvo,
    RegPayoutsEvo,
    UpservHash,
    UpservTypeMismatch,
    UpservDupNetinfo,
    UpservDupPlatformnodeid,
    UpservOperatorPayee,
    UpservSig,
    UpregHash,
    UpregDupKey,
    UpregCollateralReuse,
    UpregPayeeReuseKey,
    UpregSig,
    UpregDupKeyBlock,
    UprevHash,
    UprevSig,
    VersionDowngrade,
    PayloadGarbage,
    CbPayeeWrong,
    CbtxMnmerkleroot,
    CbAmountHigh,
    RegCollateralPkh,
    UpservDupNetinfoBlock,
}

pub const OPS: [Op; 42] = [
    Op::RegDupKeyList,
    Op::RegDupKeyBlock,
    Op::RegDupNetinfo,
    Op::RegNetinfoBad,
    Op::RegDupNetinfoBlock,
    Op::RegDupPlatformnodeid,
    Op::RegCollateralMissing,
    Op::RegCollateralAmount,
    Op::RegCollateralIndex,
    Op::RegCollateralNodest,
    Op::RegCollateralReuse,
    Op::RegPayeeReuseKey,
    Op::RegPayeeReuseCollateral,
    Op::RegSigExternal,
    Op::RegSigInternalNonempty,
    Op::RegVersionDisallowed,
    Op::RegPayloadVersion,
    Op::RegInputsHash,
    Op::RegOperatorReward,
    Op::RegSharesEvo,
    Op::RegPayoutsEvo,
    Op::UpservHash,
    Op::UpservTypeMismatch,
    Op::UpservDupNetinfo,
    Op::UpservDupPlatformnodeid,
    Op::UpservOperatorPayee,
    Op::UpservSig,
    Op::UpregHash,
    Op::UpregDupKey,
    Op::UpregCollateralReuse,
    Op::UpregPayeeReuseKey,
    Op::UpregSig,
    Op::UpregDupKeyBlock,
    Op::UprevHash,
    Op::UprevSig,
    Op::VersionDowngrade,
    Op::PayloadGarbage,
    Op::CbPayeeWrong,
    Op::CbtxMnmerkleroot,
    Op::CbAmountHigh,
    Op::RegCollateralPkh,
    Op::UpservDupNetinfoBlock,
];

impl Op {
    pub const fn name(self) -> &'static str {
        match self {
            Op::RegDupKeyList => "protx_reg_dup_key_list",
            Op::RegDupKeyBlock => "protx_reg_dup_key_block",
            Op::RegDupNetinfo => "protx_reg_dup_netinfo",
            Op::RegNetinfoBad => "protx_reg_netinfo_bad",
            Op::RegDupNetinfoBlock => "protx_reg_dup_netinfo_block",
            Op::RegDupPlatformnodeid => "protx_reg_dup_platformnodeid",
            Op::RegCollateralMissing => "protx_reg_collateral_missing",
            Op::RegCollateralAmount => "protx_reg_collateral_amount",
            Op::RegCollateralIndex => "protx_reg_collateral_index",
            Op::RegCollateralNodest => "protx_reg_collateral_nodest",
            Op::RegCollateralReuse => "protx_reg_collateral_reuse",
            Op::RegPayeeReuseKey => "protx_reg_payee_reuse_key",
            Op::RegPayeeReuseCollateral => "protx_reg_payee_reuse_collateral",
            Op::RegSigExternal => "protx_reg_sig_external",
            Op::RegSigInternalNonempty => "protx_reg_sig_internal_nonempty",
            Op::RegVersionDisallowed => "protx_reg_version_disallowed",
            Op::RegPayloadVersion => "protx_reg_payload_version",
            Op::RegInputsHash => "protx_reg_inputs_hash",
            Op::RegOperatorReward => "protx_reg_operator_reward",
            Op::RegSharesEvo => "protx_reg_shares_evo",
            Op::RegPayoutsEvo => "protx_reg_payouts_evo",
            Op::UpservHash => "protx_upserv_hash",
            Op::UpservTypeMismatch => "protx_upserv_type_mismatch",
            Op::UpservDupNetinfo => "protx_upserv_dup_netinfo",
            Op::UpservDupPlatformnodeid => "protx_upserv_dup_platformnodeid",
            Op::UpservOperatorPayee => "protx_upserv_operator_payee",
            Op::UpservSig => "protx_upserv_sig",
            Op::UpregHash => "protx_upreg_hash",
            Op::UpregDupKey => "protx_upreg_dup_key",
            Op::UpregCollateralReuse => "protx_upreg_collateral_reuse",
            Op::UpregPayeeReuseKey => "protx_upreg_payee_reuse_key",
            Op::UpregSig => "protx_upreg_sig",
            Op::UpregDupKeyBlock => "protx_upreg_dup_key_block",
            Op::UprevHash => "protx_uprev_hash",
            Op::UprevSig => "protx_uprev_sig",
            Op::VersionDowngrade => "protx_version_downgrade",
            Op::PayloadGarbage => "protx_payload_garbage",
            Op::CbPayeeWrong => "cb_payee_wrong",
            Op::CbtxMnmerkleroot => "cbtx_mnmerkleroot",
            Op::CbAmountHigh => "cb_amount_high",
            Op::RegCollateralPkh => "protx_reg_collateral_pkh",
            Op::UpservDupNetinfoBlock => "protx_upserv_dup_netinfo_block",
        }
    }

    /// The reject Core gives the block (V24 active).
    pub const fn reject(self) -> &'static str {
        match self {
            Op::RegDupKeyList | Op::RegDupKeyBlock | Op::UpregDupKey | Op::UpregDupKeyBlock => {
                "bad-protx-dup-key"
            }
            Op::RegDupNetinfo
            | Op::RegDupNetinfoBlock
            | Op::UpservDupNetinfo
            | Op::UpservDupNetinfoBlock => "bad-protx-dup-netinfo-entry",
            Op::RegNetinfoBad => "bad-protx-netinfo-entry",
            Op::RegDupPlatformnodeid | Op::UpservDupPlatformnodeid => {
                "bad-protx-dup-platformnodeid"
            }
            Op::RegCollateralMissing | Op::RegCollateralAmount => "bad-protx-collateral",
            Op::RegCollateralIndex => "bad-protx-collateral-index",
            Op::RegCollateralNodest => "bad-protx-collateral-dest",
            Op::RegCollateralReuse | Op::UpregCollateralReuse => "bad-protx-collateral-reuse",
            Op::RegPayeeReuseKey | Op::RegPayeeReuseCollateral | Op::UpregPayeeReuseKey => {
                "bad-protx-payee-reuse"
            }
            Op::RegSigExternal
            | Op::RegSigInternalNonempty
            | Op::UpservSig
            | Op::UpregSig
            | Op::UprevSig => "bad-protx-sig",
            Op::RegVersionDisallowed => "bad-protx-version-disallowed",
            Op::RegPayloadVersion => "bad-protx-version",
            Op::RegInputsHash => "bad-protx-inputs-hash",
            Op::RegOperatorReward => "bad-protx-operator-reward",
            Op::RegSharesEvo => "bad-protx-shares-evo",
            Op::RegPayoutsEvo => "bad-protx-payouts-evo",
            Op::UpservHash | Op::UpregHash | Op::UprevHash => "bad-protx-hash",
            Op::UpservTypeMismatch => "bad-protx-type-mismatch",
            Op::UpservOperatorPayee => "bad-protx-operator-payee",
            Op::VersionDowngrade => "bad-protx-version-downgrade",
            Op::PayloadGarbage => "bad-protx-payload",
            Op::CbPayeeWrong => "bad-cb-payee",
            Op::CbtxMnmerkleroot => "bad-cbtx-mnmerkleroot",
            Op::CbAmountHigh => "bad-cb-amount",
            Op::RegCollateralPkh => "bad-protx-collateral-pkh",
        }
    }

    /// Where Core gives the reject at the pin, as the census writes it
    /// (`<file>:<function>#<ordinal>:<reject>`; the two `CheckHashSig` overloads are named by
    /// their key's type).
    pub const fn occurrence(self) -> &'static str {
        match self {
            Op::RegDupKeyList => "specialtxman.cpp:CheckProRegTx#16:bad-protx-dup-key",
            Op::RegDupKeyBlock => "specialtxman.cpp:ApplyTxToList#8:bad-protx-dup-key",
            Op::RegDupNetinfo => "specialtxman.cpp:CheckProRegTx#11:bad-protx-dup-netinfo-entry",
            Op::RegNetinfoBad => "providertx.cpp:CheckNetInfo#6:bad-protx-netinfo-entry",
            Op::RegDupNetinfoBlock => {
                "specialtxman.cpp:ApplyTxToList#3:bad-protx-dup-netinfo-entry"
            }
            Op::RegDupPlatformnodeid => {
                "specialtxman.cpp:CheckProRegTx#18:bad-protx-dup-platformnodeid"
            }
            Op::RegCollateralMissing => "specialtxman.cpp:CheckProRegTx#4:bad-protx-collateral",
            Op::RegCollateralAmount => "specialtxman.cpp:CheckProRegTx#8:bad-protx-collateral",
            Op::RegCollateralIndex => "specialtxman.cpp:CheckProRegTx#7:bad-protx-collateral-index",
            Op::RegCollateralNodest => {
                "specialtxman.cpp:CheckProRegTx#10:bad-protx-collateral-dest"
            }
            Op::RegCollateralReuse | Op::UpregCollateralReuse => {
                "providertx.cpp:IsPayoutListKeySafe#1:bad-protx-collateral-reuse"
            }
            Op::RegPayeeReuseKey | Op::UpregPayeeReuseKey => {
                "providertx.cpp:IsPayoutListTriviallyValid#6:bad-protx-payee-reuse"
            }
            Op::RegPayeeReuseCollateral => {
                "providertx.cpp:IsPayoutListKeySafe#2:bad-protx-payee-reuse"
            }
            Op::RegSigExternal => "specialtxman.cpp:CheckStringSig#1:bad-protx-sig",
            Op::RegSigInternalNonempty => "specialtxman.cpp:CheckProRegTx#20:bad-protx-sig",
            Op::RegVersionDisallowed => {
                "specialtxman.cpp:CheckProRegTx#1:bad-protx-version-disallowed"
            }
            Op::RegPayloadVersion => "specialtxman.cpp:GetValidatedPayload#3:bad-protx-version",
            Op::RegInputsHash => "providertx.h:CheckInputsHash#1:bad-protx-inputs-hash",
            Op::RegOperatorReward => {
                "providertx.cpp:CProRegTx::IsTriviallyValid#13:bad-protx-operator-reward"
            }
            Op::RegSharesEvo => "specialtxman.cpp:CheckProRegTx#2:bad-protx-shares-evo",
            Op::RegPayoutsEvo => "specialtxman.cpp:CheckProRegTx#3:bad-protx-payouts-evo",
            Op::UpservHash => "specialtxman.cpp:CheckProUpServTx#1:bad-protx-hash",
            Op::UpservTypeMismatch => "specialtxman.cpp:CheckProUpServTx#2:bad-protx-type-mismatch",
            Op::UpservDupNetinfo => {
                "specialtxman.cpp:CheckProUpServTx#5:bad-protx-dup-netinfo-entry"
            }
            Op::UpservDupPlatformnodeid => {
                "specialtxman.cpp:CheckProUpServTx#8:bad-protx-dup-platformnodeid"
            }
            Op::UpservOperatorPayee => {
                "specialtxman.cpp:CheckProUpServTx#9:bad-protx-operator-payee"
            }
            Op::UpservSig | Op::UprevSig => {
                "specialtxman.cpp:CheckHashSig(CBLSPublicKey)#1:bad-protx-sig"
            }
            Op::UpregHash => "specialtxman.cpp:CheckProUpRegTx#1:bad-protx-hash",
            Op::UpregDupKey => "specialtxman.cpp:CheckProUpRegTx#3:bad-protx-dup-key",
            Op::UpregSig => "specialtxman.cpp:CheckHashSig(PKHash)#1:bad-protx-sig",
            Op::UpregDupKeyBlock => "specialtxman.cpp:ApplyTxToList#21:bad-protx-dup-key",
            Op::UprevHash => "specialtxman.cpp:CheckProUpRevTx#1:bad-protx-hash",
            Op::VersionDowngrade => {
                "specialtxman.cpp:IsVersionChangeValid#1:bad-protx-version-downgrade"
            }
            Op::PayloadGarbage => "specialtxman.cpp:GetValidatedPayload#2:bad-protx-payload",
            Op::CbPayeeWrong => "validation.cpp:ConnectBlock#10:bad-cb-payee",
            Op::CbtxMnmerkleroot => {
                "specialtxman.cpp:ProcessSpecialTxsInBlock#4:bad-cbtx-mnmerkleroot"
            }
            Op::CbAmountHigh => "validation.cpp:ConnectBlock#9:bad-cb-amount",
            Op::RegCollateralPkh => "specialtxman.cpp:CheckProRegTx#6:bad-protx-collateral-pkh",
            Op::UpservDupNetinfoBlock => {
                "specialtxman.cpp:ApplyTxToList#12:bad-protx-dup-netinfo-entry"
            }
        }
    }

    /// The change to the sealed coinbase, for the coinbase operators.
    pub fn cb_edit(self) -> Option<fn(&mut CbDraft)> {
        match self {
            Op::CbPayeeWrong => Some(|d| {
                if let Some((_, script)) = d.payments.first_mut() {
                    *script = if *script == payout() {
                        Lock::True.script_pubkey()
                    } else {
                        payout()
                    };
                }
            }),
            Op::CbtxMnmerkleroot => Some(|d| {
                let root = if *d.mn_root.as_bytes() == [0xa5; 32] {
                    [0x5a; 32]
                } else {
                    [0xa5; 32]
                };
                d.mn_root = root.into();
            }),
            Op::CbAmountHigh => Some(|d| d.reward += 1),
            _ => None,
        }
    }
}

/// What a body takes from the parent: its world, list and height, and the coins and session
/// numbers already taken.
pub(in crate::chain) struct Body<'a> {
    pub(in crate::chain) w: &'a World,
    list: &'a MnList,
    pub(in crate::chain) parent: usize,
    pub(in crate::chain) height: u32,
    taken: Vec<Outpoint>,
    sessions: Vec<u32>,
}

impl<'a> Body<'a> {
    /// The body of a block on `parent` (whose list is `list`), its coins outside `spent`.
    pub(in crate::chain) fn new(
        w: &'a World,
        list: &'a MnList,
        parent: usize,
        spent: &BTreeSet<Outpoint>,
    ) -> Body<'a> {
        Body {
            w,
            list,
            parent,
            height: w.blocks[parent].height + 1,
            taken: spent.iter().copied().collect(),
            sessions: Vec::new(),
        }
    }

    pub(in crate::chain) fn fee(&mut self) -> Result<Coin, String> {
        let c = fee_coin(self.w, self.parent, self.height, &self.taken).ok_or("no fee coin")?;
        self.taken.push(c.outpoint);
        Ok(c)
    }

    pub(in crate::chain) fn pool(&mut self, evo: bool) -> Result<Coin, String> {
        let c = pool_collateral(self.w, self.parent, self.height, self.list, evo, &self.taken)
            .ok_or("no pool collateral")?;
        self.taken.push(c.outpoint);
        Ok(c)
    }

    pub(in crate::chain) fn session(&mut self) -> Result<u32, String> {
        let n = fresh_session(self.list, &self.sessions).ok_or("no free session")?;
        self.sessions.push(n);
        Ok(n)
    }

    /// Keeps session `n` out of [`Body::session`].
    #[cfg(feature = "sut")]
    pub(in crate::chain) fn hold(&mut self, n: u32) {
        self.sessions.push(n);
    }

    /// A fresh session's internal registration of type `evo`.
    pub(in crate::chain) fn internal(&mut self, evo: bool) -> Result<(u32, Reg), String> {
        let reg = Reg {
            collateral: Collateral::Internal(self.pool(evo)?),
            evo,
            empty: false,
            operator_reward: 0,
        };
        Ok((self.session()?, reg))
    }

    fn version(&self) -> u16 {
        version_at(self.w, self.height)
    }

    /// [`PRE_V24`] on a block before V24.
    fn v24(&self) -> Result<(), String> {
        if self.version() < 3 {
            Err(PRE_V24.into())
        } else {
            Ok(())
        }
    }

    /// A fresh session's internal registration of type `evo` with `edit`'s change to its
    /// payload, `outputs`' to what it pays and signed as `signer` (or as it would be).
    pub(in crate::chain) fn reg(
        &mut self,
        evo: bool,
        edit: impl FnOnce(&mut ProRegTx, u32),
        outputs: impl FnOnce(&mut Vec<(i64, Vec<u8>)>),
        signer: Option<Signer>,
        encode: impl FnOnce(ProRegTx) -> Vec<u8>,
    ) -> Result<TxPlan, String> {
        let (n, reg) = self.internal(evo)?;
        let (coins, mut out, own) = reg_funds(n, &reg)?;
        outputs(&mut out);
        let mut p = reg_payload(self.w, self.height, n, &reg);
        edit(&mut p, n);
        let fee = self.fee()?;
        finish(self.w, p, &coins, &fee, out, signer.unwrap_or(own), encode)
    }

    /// The list's image masternodes (no session keys) `keep` keeps, in list order.
    fn image(&self, keep: impl Fn(&Dmn) -> bool) -> Vec<&'a Dmn> {
        let list: &'a MnList = self.list;
        list.iter().map(|d| &**d).filter(|d| session_of(d).is_none() && keep(d)).collect()
    }

    /// The first image masternode `keep` keeps.
    pub(in crate::chain) fn image_mn(
        &self,
        keep: impl Fn(&Dmn) -> bool,
    ) -> Result<&'a Dmn, String> {
        self.image(keep).into_iter().next().ok_or_else(|| "no such image masternode".into())
    }

    /// The list's session masternodes `keep` keeps, in list order.
    fn session_mns(&self, keep: impl Fn(&Dmn) -> bool) -> Vec<&'a Dmn> {
        let list: &'a MnList = self.list;
        list.iter().map(|d| &**d).filter(|d| session_of(d).is_some() && keep(d)).collect()
    }

    /// The first session masternode `keep` keeps.
    fn session_mn(&self, keep: impl Fn(&Dmn) -> bool) -> Result<&'a Dmn, String> {
        self.session_mns(keep).into_iter().next().ok_or_else(|| "no such session masternode".into())
    }

    /// The last session number the list leaves free, not taken, whose collateral key no unspent
    /// coin pays: the owner of a collateral move's new output.
    fn last_session(&mut self) -> Result<u32, String> {
        let coins = self.w.utxos(self.parent);
        let n = (0..SESSIONS)
            .rev()
            .find(|&n| {
                let lock = Lock::P2pkh(keys::pubkey_hash(&session(n).collateral));
                !self.sessions.contains(&n)
                    && session_free(self.list, n)
                    && coins.values().all(|c| c.lock != lock)
            })
            .ok_or("no free session")?;
        self.sessions.push(n);
        Ok(n)
    }

    /// The first unspent coin on the parent's chain, mature and not taken, of a collateral
    /// amount, that no masternode holds and `keep` keeps.
    fn collateral_coin(&mut self, keep: impl Fn(&Coin) -> bool) -> Result<Coin, String> {
        let c = self
            .w
            .utxos(self.parent)
            .into_values()
            .filter(|c| {
                [REGULAR_COLLATERAL, EVO_COLLATERAL].contains(&c.value)
                    && c.mature_at(self.height)
                    && !self.taken.contains(&c.outpoint)
                    && !backs_a_masternode(self.list, c)
                    && keep(c)
            })
            .min_by_key(|c| c.outpoint)
            .ok_or("no such collateral coin")?;
        self.taken.push(c.outpoint);
        Ok(c)
    }

    /// A collateral move's new output (a session collateral key's coin no masternode holds) whose
    /// session is free: that session and the coin.
    fn moved(&mut self) -> Result<(u32, Coin), String> {
        let sessions = self.sessions.clone();
        let list = self.list;
        let owner = |c: &Coin| match c.lock {
            Lock::P2pkh(pkh) => (0..SESSIONS).find(|&n| {
                keys::pubkey_hash(&session(n).collateral) == pkh
                    && !sessions.contains(&n)
                    && session_free(list, n)
            }),
            _ => None,
        };
        let c = self.collateral_coin(|c| owner(c).is_some())?;
        let n = owner(&c).expect("kept above");
        self.sessions.push(n);
        Ok((n, c))
    }

    /// The key of keyed pool coin `coin`, from the image's key ring.
    pub(in crate::chain) fn ring_key(&self, coin: &Coin) -> Result<SecretKey, String> {
        let Lock::P2pkh(pkh) = coin.lock else {
            return Err("an unkeyed pool coin".into());
        };
        let ring = &self.w.evo.as_ref().ok_or("no evo model")?.mirror().keys;
        ring.get(&pkh).copied().ok_or_else(|| "an unkeyed pool coin".into())
    }

    /// The owner key of image masternode `dmn`, from the image's key ring.
    fn owner(&self, dmn: &Dmn) -> Result<SecretKey, String> {
        let ring = &self.w.evo.as_ref().ok_or("no evo model")?.mirror().keys;
        ring.get(dmn.cold.key_id_owner.as_bytes()).copied().ok_or_else(|| "an unkeyed owner".into())
    }

    /// A ProUpServTx of image masternode `dmn` writing a fresh session's service, of type `evo`,
    /// with `edit`'s change, signed as `signer`.
    fn serv(
        &mut self,
        dmn: [u8; 32],
        evo: bool,
        edit: impl FnOnce(&mut ProUpServTx),
        signer: impl FnOnce(u32) -> Signer,
    ) -> Result<TxPlan, String> {
        let n = self.session()?;
        let mut p = serv_payload(self.w, self.height, n, evo, dmn);
        edit(&mut p);
        let fee = self.fee()?;
        finish(self.w, p, &[], &fee, Vec::new(), signer(n), plain)
    }

    /// A ProUpRegTx of image masternode `dmn` keeping its operator key, with a fresh session's
    /// voting key and `edit`'s change, signed by `signer` (`dmn`'s owner key when `None`).
    pub(in crate::chain) fn upreg(
        &mut self,
        dmn: &Dmn,
        edit: impl FnOnce(&mut ProUpRegTx),
        signer: Option<SecretKey>,
    ) -> Result<TxPlan, String> {
        let n = self.session()?;
        let hash = *dmn.pro_tx_hash.as_bytes();
        let mut p = upreg_payload(self.w, self.height, n, hash, dmn.cold.pub_key_operator.clone());
        edit(&mut p);
        let key = match signer {
            Some(key) => key,
            None => self.owner(dmn)?,
        };
        let fee = self.fee()?;
        finish(self.w, p, &[], &fee, Vec::new(), Signer::Ecdsa(key), plain)
    }

    /// A ProUpRevTx of `hash` at payload `version`, signed as `signer` and written by `encode`.
    fn rev(
        &mut self,
        hash: [u8; 32],
        version: u16,
        signer: Signer,
        encode: impl FnOnce(ProUpRevTx) -> Vec<u8>,
    ) -> Result<TxPlan, String> {
        let fee = self.fee()?;
        finish(self.w, rev_payload(version, hash), &[], &fee, Vec::new(), signer, encode)
    }
}

/// No masternode's hash.
pub(in crate::chain) const UNKNOWN: [u8; 32] = [0xee; 32];

/// Whether `list` leaves session number `n` free: no masternode holds its owner key or its
/// operator key `2n`.
fn session_free(list: &MnList, n: u32) -> bool {
    !operator_held(list, 2 * n) && list.iter().all(|d| session_of(d) != Some(n))
}

/// Whether a masternode of `list` holds `coin` as its collateral.
fn backs_a_masternode(list: &MnList, coin: &Coin) -> bool {
    list.iter().any(|d| (*d.collateral.txid().as_bytes(), d.collateral.index()) == coin.outpoint)
}

pub(in crate::chain) fn hash_of(dmn: &Dmn) -> [u8; 32] {
    *dmn.pro_tx_hash.as_bytes()
}

/// `dmn`'s Core P2P service as an extended entry.
fn service_entry(dmn: &Dmn) -> Result<NIEntry, String> {
    let svc = match &*dmn.cold.net_info {
        NetInfo::Legacy(v1) => {
            let ip = *v1.service().addr().as_bytes();
            if ip[..12] != [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
                return Err("a service not IPv4".into());
            }
            ServiceV2::new(AddrV2::Ipv4([ip[12], ip[13], ip[14], ip[15]]), v1.service().port())
        }
        NetInfo::Extended(v2) => match v2.groups().first().and_then(|(_, e)| e.first()) {
            Some(NIEntry::Service(s)) => s.clone(),
            _ => return Err("no Core P2P service".into()),
        },
    };
    Ok(NIEntry::Service(svc))
}

/// An extended network info of one Core P2P `entry`.
fn core_only(entry: NIEntry) -> NetInfo {
    NetInfo::Extended(NetInfoV2::new(1, vec![(NIPurpose::CoreP2p, vec![entry])]))
}

/// The script image masternode `dmn`'s collateral pays, from the image's blocks at and below
/// its registration.
fn collateral_script(w: &World, dmn: &Dmn) -> Option<Vec<u8>> {
    let txid = *dmn.collateral.txid().as_bytes();
    let index = dmn.collateral.index() as usize;
    let top = u32::try_from(dmn.cold.registered_height).ok()?;
    w.blocks.iter().rev().filter(|b| b.height <= top).filter_map(|b| b.built.as_ref()).find_map(
        |b| {
            let plan = BlockPlan::from_block(&b.bytes).ok()?;
            let n = plan.build().txids.iter().position(|t| *t == txid)?;
            plan.txs[n].outputs.get(index).map(|(_, s)| s.clone())
        },
    )
}

/// The key hash a P2PKH `script` pays.
fn p2pkh_hash(script: &[u8]) -> Option<keys::Pkh> {
    let pkh = keys::Pkh::try_from(script.get(3..23)?).ok()?;
    (keys::p2pkh_script(&pkh) == script).then_some(pkh)
}

/// [`body`]'s `Err` on a block before V24 (S5's and S5a's cut tips, MGR DEC-3247) for the seven
/// operators that reach their reject only under V24, cited at the oracle pin
/// (dash-oracle-sys/pins.txt):
/// - `protx_reg_version_disallowed`: Core refuses a version-1 ProRegTx only under V24
///   (specialtxman.cpp:1260-1261);
/// - `protx_version_downgrade`: IsVersionChangeValid accepts any change before V24
///   (specialtxman.cpp:1236-1239);
/// - `protx_upreg_dup_key`: its occurrence, CheckProUpRegTx's first operator key check, runs
///   only under V24 (specialtxman.cpp:1563-1568); the later `bad-protx-dup-key` check
///   (specialtxman.cpp:1606-1610) is not gated;
/// - `protx_upreg_dup_key_block`: ApplyTxToList's operator key check runs only under V24
///   (specialtxman.cpp:577-580);
/// - `protx_reg_dup_netinfo`, `protx_upserv_dup_netinfo` and `protx_reg_netinfo_bad`: their
///   entries are an extended netinfo, which only a version-3 payload carries; Core refuses a
///   version-2 payload with one as `bad-protx-netinfo-version` at providertx.cpp:262-263 and
///   providertx.cpp:365-366 at the oracle pin (dash-oracle-sys/pins.txt).
pub const PRE_V24: &str = "a block before V24";

/// The body of a block on `parent` (whose list is `list`) carrying `op`, its coins outside
/// `spent`: the transactions `op` adds to the block. `Err` where the world cannot carry it.
pub fn body(
    w: &World,
    list: &MnList,
    parent: usize,
    op: Op,
    spent: &BTreeSet<Outpoint>,
) -> Result<Vec<TxPlan>, String> {
    let mut b = Body::new(w, list, parent, spent);
    let keep = |_: &mut Vec<(i64, Vec<u8>)>| {};
    let tx = match op {
        Op::RegDupKeyList => {
            let owner = b.image_mn(|_| true)?.cold.key_id_owner;
            b.reg(false, |p, _| p.key_id_owner = owner, keep, None, plain)?
        }
        Op::RegDupKeyBlock | Op::RegDupNetinfoBlock => {
            let (first, reg) = b.internal(false)?;
            let fee = b.fee()?;
            let a = pro_reg(w, b.height, first, &reg, &fee)?;
            let version = b.version();
            let second = b.reg(
                false,
                |p, _| match op {
                    Op::RegDupKeyBlock => p.pub_key_operator = operator_key(2 * first),
                    _ => p.net_info = net_info(first, version, false, false),
                },
                keep,
                None,
                plain,
            )?;
            return Ok(vec![a, second]);
        }
        Op::RegDupNetinfo => {
            b.v24()?;
            let taken = service_entry(b.image_mn(|_| true)?)?;
            b.reg(false, |p, _| p.net_info = core_only(taken), keep, None, plain)?
        }
        Op::RegNetinfoBad => {
            b.v24()?;
            let edit = |p: &mut ProRegTx, n: u32| {
                let name = format!("node{n}.test").into_bytes();
                p.net_info = core_only(NIEntry::Domain {
                    name,
                    port: 21_000 + n as u16,
                });
            };
            b.reg(false, edit, keep, None, plain)?
        }
        Op::RegDupPlatformnodeid => {
            let id = b.image_mn(Dmn::is_evo)?.cold.platform_node_id;
            b.reg(true, |p, _| p.platform_node_id = Some(id), keep, None, plain)?
        }
        Op::RegCollateralMissing | Op::RegSigExternal => {
            let n = b.session()?;
            let (outpoint, key) = match op {
                Op::RegCollateralMissing => ((UNKNOWN, 0), session(n).collateral),
                _ => {
                    let coin = b.pool(false)?;
                    (coin.outpoint, b.ring_key(&coin)?)
                }
            };
            let reg = Reg {
                collateral: Collateral::External {
                    outpoint,
                    key,
                },
                evo: false,
                empty: false,
                operator_reward: 0,
            };
            let signer = match op {
                Op::RegSigExternal => Signer::Ecdsa(session(n).owner),
                _ => Signer::Ecdsa(key),
            };
            let fee = b.fee()?;
            finish(w, reg_payload(w, b.height, n, &reg), &[], &fee, Vec::new(), signer, plain)?
        }
        Op::RegCollateralAmount => b.reg(false, |_, _| {}, |o| o[0].0 -= 1, None, plain)?,
        Op::RegCollateralIndex => {
            b.reg(false, |p, _| p.collateral_index = 99, keep, None, plain)?
        }
        Op::RegCollateralNodest => {
            b.reg(false, |_, _| {}, |o| o[0].1 = Lock::True.script_pubkey(), None, plain)?
        }
        Op::RegCollateralReuse => {
            let edit = |p: &mut ProRegTx, n: u32| {
                p.key_id_owner = keys::pubkey_hash(&session(n).collateral).into();
            };
            b.reg(false, edit, keep, None, plain)?
        }
        Op::RegPayeeReuseKey | Op::RegPayeeReuseCollateral => {
            if op == Op::RegPayeeReuseCollateral && b.version() < 3 {
                return Err("a payee reusing the collateral needs ExtAddr".into());
            }
            let edit = |p: &mut ProRegTx, n: u32| {
                let keys = session(n);
                let script = match op {
                    Op::RegPayeeReuseKey => p2pkh(&keys.owner),
                    _ => p2pkh(&keys.collateral),
                };
                if p.payouts.is_empty() {
                    p.script_payout = script.into();
                } else {
                    p.payouts = vec![PayoutShare::new(script.into(), 10_000)];
                }
            };
            b.reg(false, edit, keep, None, plain)?
        }
        Op::RegSigInternalNonempty => {
            let n = fresh_session(list, &[]).ok_or("no free session")?;
            b.reg(false, |_, _| {}, keep, Some(Signer::Ecdsa(session(n).owner)), plain)?
        }
        Op::RegVersionDisallowed => {
            b.v24()?;
            let edit = |p: &mut ProRegTx, n: u32| {
                p.version = pro_tx_version(1);
                p.pub_key_operator = legacy_key(&p.pub_key_operator);
                p.net_info = net_info(n, 1, false, false);
                p.script_payout = payout().into();
                p.payouts = Vec::new();
            };
            b.reg(false, edit, keep, None, plain)?
        }
        Op::RegPayloadVersion => {
            b.reg(false, |_, _| {}, keep, None, |_| 4u16.to_le_bytes().to_vec())?
        }
        Op::RegInputsHash => {
            let encode = |mut p: ProRegTx| {
                p.inputs_hash = InputsHash::from_lendian([0; 32]);
                p.to_bytes()
            };
            b.reg(false, |_, _| {}, keep, None, encode)?
        }
        Op::RegOperatorReward => {
            b.reg(false, |p, _| p.operator_reward = 10_001, keep, None, plain)?
        }
        Op::RegSharesEvo => {
            if b.version() < 3 {
                return Err("shares need ExtAddr".into());
            }
            let half = EVO_COLLATERAL / 2;
            let share = |tag: u8| {
                CollateralShare::new(
                    half,
                    keys::p2pkh_script(&[tag; 20]).into(),
                    Vec::new().into(),
                    [tag ^ 0xff; 20].into(),
                )
            };
            let sig = JoinSig::decode(&mut &[0; 65][..]).map_err(|e| format!("{e:?}"))?;
            let edit = |p: &mut ProRegTx, _: u32| {
                p.key_id_owner = [0; 20].into();
                p.payouts = Vec::new();
                p.shares = vec![share(0x11), share(0x22)];
                p.join_sigs = vec![sig, sig];
            };
            b.reg(true, edit, keep, None, plain)?
        }
        Op::RegPayoutsEvo => {
            if b.version() < 3 {
                return Err("payouts need ExtAddr".into());
            }
            let edit = |p: &mut ProRegTx, _: u32| {
                p.payouts = vec![
                    PayoutShare::new(payout().into(), 5_000),
                    PayoutShare::new(keys::p2pkh_script(&[0x33; 20]).into(), 5_000),
                ];
            };
            b.reg(true, edit, keep, None, plain)?
        }
        Op::UpservHash => b.serv(UNKNOWN, false, |_| {}, |n| Signer::Operator(2 * n))?,
        Op::UpservTypeMismatch => {
            let dmn = hash_of(b.image_mn(|d| !d.is_evo())?);
            b.serv(dmn, true, |_| {}, |n| Signer::Operator(2 * n))?
        }
        Op::UpservDupNetinfo => {
            b.v24()?;
            let first = b.image_mn(|d| !d.is_evo())?;
            let taken = b
                .image(|d| d.pro_tx_hash != first.pro_tx_hash)
                .into_iter()
                .find_map(|d| service_entry(d).ok())
                .ok_or("no other image masternode with an IPv4 service")?;
            let dmn = hash_of(first);
            b.serv(dmn, false, |p| p.net_info = core_only(taken), |n| Signer::Operator(2 * n))?
        }
        Op::UpservDupPlatformnodeid => {
            let evos = b.image(Dmn::is_evo);
            let [first, second, ..] = evos[..] else {
                return Err("fewer than two image evonodes".into());
            };
            let (dmn, id) = (hash_of(first), second.cold.platform_node_id);
            b.serv(dmn, true, |p| p.platform_node_id = Some(id), |n| Signer::Operator(2 * n))?
        }
        Op::UpservOperatorPayee => {
            let dmn = hash_of(b.image_mn(|d| !d.is_evo() && d.operator_reward == 0)?);
            let edit = |p: &mut ProUpServTx| p.script_operator_payout = payout().into();
            b.serv(dmn, false, edit, |n| Signer::Operator(2 * n))?
        }
        Op::UpservSig => {
            let dmn = hash_of(b.image_mn(|d| !d.is_evo())?);
            b.serv(dmn, false, |_| {}, |n| Signer::Operator(2 * n))?
        }
        Op::UpregHash => {
            let n = b.session()?;
            let p = upreg_payload(w, b.height, n, UNKNOWN, operator_key(2 * n));
            let fee = b.fee()?;
            finish(w, p, &[], &fee, Vec::new(), Signer::Ecdsa(session(n).owner), plain)?
        }
        Op::UpregDupKey => {
            b.v24()?;
            let regular = b.image(|d| !d.is_evo());
            let [first, second, ..] = regular[..] else {
                return Err("fewer than two regular image masternodes".into());
            };
            let key = second.cold.pub_key_operator.clone();
            b.upreg(first, |p| p.pub_key_operator = key, None)?
        }
        Op::UpregCollateralReuse => {
            let image = b.image(|d| !d.is_evo());
            let (dmn, pkh) = image
                .into_iter()
                .find_map(|d| Some((d, p2pkh_hash(&collateral_script(w, d)?)?)))
                .ok_or("no image masternode with a P2PKH collateral")?;
            b.upreg(dmn, |p| p.key_id_voting = pkh.into(), None)?
        }
        Op::UpregPayeeReuseKey => {
            let dmn = b.image_mn(|d| !d.is_evo())?;
            let script = keys::p2pkh_script(dmn.cold.key_id_owner.as_bytes());
            b.upreg(
                dmn,
                |p| {
                    if p.payouts.is_empty() {
                        p.script_payout = script.into();
                    } else {
                        p.payouts = vec![PayoutShare::new(script.into(), 10_000)];
                    }
                },
                None,
            )?
        }
        Op::UpregSig => {
            let dmn = b.image_mn(|d| !d.is_evo())?;
            let n = fresh_session(list, &[]).ok_or("no free session")?;
            b.upreg(dmn, |_| {}, Some(session(n).owner))?
        }
        Op::UpregDupKeyBlock => {
            b.v24()?;
            let (n, reg) = b.internal(false)?;
            let fee = b.fee()?;
            let a = pro_reg(w, b.height, n, &reg, &fee)?;
            let dmn = b.image_mn(|d| !d.is_evo())?;
            let second = b.upreg(dmn, |p| p.pub_key_operator = operator_key(2 * n), None)?;
            return Ok(vec![a, second]);
        }
        Op::UprevHash => b.rev(UNKNOWN, b.version(), Signer::Operator(0), plain)?,
        Op::UprevSig => {
            let dmn = hash_of(b.image_mn(|_| true)?);
            let n = b.session()?;
            b.rev(dmn, b.version(), Signer::Operator(2 * n), plain)?
        }
        Op::VersionDowngrade => {
            b.v24()?;
            let dmn = b.image_mn(|d| d.cold.version >= 2)?;
            b.rev(hash_of(dmn), 1, Signer::Unsigned, plain)?
        }
        Op::PayloadGarbage => {
            let dmn = hash_of(b.image_mn(|_| true)?);
            let truncate = |p: ProUpRevTx| {
                let mut bytes = p.to_bytes();
                bytes.pop();
                bytes
            };
            b.rev(dmn, b.version(), Signer::Operator(0), truncate)?
        }
        Op::RegCollateralPkh => {
            let n = b.session()?;
            let coin = b.collateral_coin(|c| c.lock == Lock::P2shTrue)?;
            let reg = Reg {
                collateral: Collateral::External {
                    outpoint: coin.outpoint,
                    key: session(n).collateral,
                },
                evo: coin.value == EVO_COLLATERAL,
                empty: false,
                operator_reward: 0,
            };
            let fee = b.fee()?;
            pro_reg(w, b.height, n, &reg, &fee)?
        }
        Op::UpservDupNetinfoBlock => {
            let regular = b.session_mns(|d| !d.is_evo() && operator_of(d).is_some());
            let [first, second, ..] = regular[..] else {
                return Err("fewer than two regular session masternodes".into());
            };
            let m = b.session()?;
            let mut txs = Vec::new();
            for dmn in [first, second] {
                let signer = Signer::Operator(session_operator(dmn)?);
                let payload = serv_payload(w, b.height, m, false, hash_of(dmn));
                let fee = b.fee()?;
                txs.push(finish(w, payload, &[], &fee, Vec::new(), signer, plain)?);
            }
            return Ok(txs);
        }
        Op::CbPayeeWrong | Op::CbtxMnmerkleroot | Op::CbAmountHigh => return Ok(Vec::new()),
    };
    Ok(vec![tx])
}

/// `op` on the block `plan` the generator built on `cx`'s parent: its body added (the generator
/// seals the coinbase again), or the coinbase sealed with its change; an error, `plan` left as it
/// was, where the world cannot carry `op`.
pub fn apply(op: Op, plan: &mut BlockPlan, cx: &EvoCx<'_>) -> Result<(), String> {
    let mut out = plan.clone();
    if let Some(edit) = op.cb_edit() {
        let height = cx.world().blocks[cx.parent].height + 1;
        if op == Op::CbAmountHigh && Site::BW.holds(height) {
            return Err(format!("{height} is in the budget window, where Core takes more"));
        }
        let d = cx.seal(&mut out, edit)?;
        if op == Op::CbPayeeWrong && d.payments.is_empty() {
            return Err("a coinbase with no payment".into());
        }
    } else {
        let at = cx.state()?;
        let spent: BTreeSet<Outpoint> =
            plan.txs.iter().flat_map(|t| t.inputs.iter().map(|i| i.prevout)).collect();
        out.txs.extend(body(&cx.world(), &at.list, cx.parent, op, &spent)?);
    }
    *plan = out;
    Ok(())
}

/// `OPS[N]`'s `EVO_BANK` row ([`Bank::ROW`]): its body on a generated block it can build on (MGR
/// DEC-3112's precondition; elsewhere the block is plain) and one `@Reg` variant expecting its
/// reject.
pub struct Bank<const N: u8>;

impl<const N: u8> Bank<N> {
    const OP: Op = OPS[N as usize];

    pub const ROW: EvoRow = EvoRow::new(Self::OPERATOR).when(Self::can_build);

    const OPERATOR: Operator = Operator {
        name: Self::OP.name(),
        rejects: &[Self::OP.reject()],
        stage: Stage::Connect,
        par: false,
        apply: Self::apply,
        variants: &[Variant {
            name: "reg",
            sites: &[Site::Reg],
            expect: Self::expect,
            carrier: Carrier::OpReturn,
            full_only: false,
        }],
    };

    fn can_build(plan: &BlockPlan, cx: &Cx<'_>) -> bool {
        cx.evo.is_some_and(|evo| apply(Self::OP, &mut plan.clone(), evo).is_ok())
    }

    /// Runs only where [`Self::can_build`] is true, so an operator that then cannot build is a
    /// generator fault (MGR DEC-3112).
    fn apply(plan: &mut BlockPlan, cx: &Cx<'_>) {
        let built = cx.evo.ok_or_else(|| "no evo context".to_owned());
        if let Err(e) = built.and_then(|evo| apply(Self::OP, plan, evo)) {
            panic!(
                "generator fault (MGR DEC-3112): {} past its precondition: {e}",
                Self::OP.name()
            );
        }
    }

    fn expect(_: Mode, _: Par, _: Site) -> Expect {
        Expect::Reject {
            reason: Self::OP.reject(),
            occurrence: Self::OP.occurrence(),
        }
    }
}

/// The ProTx family's valid operations (DESIGN-O2b-5 §1.1), each kept (MGR DEC-3111): its block
/// joins the chain, and a Diff run where both sides accept it credits its census row (MGR
/// DEC-3112, DEC-3126).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Valid {
    RegInternal,
    RegExternal,
    RegEvo,
    RegEmptyNetinfoBan,
    UpservRevive,
    UpregOpkeyBan,
    UprevBan,
    CollateralSpendRemove,
    CollateralMove,
    CollateralRereg,
    TwoRegOneBlock,
}

pub const VALID: [Valid; 11] = [
    Valid::RegInternal,
    Valid::RegExternal,
    Valid::RegEvo,
    Valid::RegEmptyNetinfoBan,
    Valid::UpservRevive,
    Valid::UpregOpkeyBan,
    Valid::UprevBan,
    Valid::CollateralSpendRemove,
    Valid::CollateralMove,
    Valid::CollateralRereg,
    Valid::TwoRegOneBlock,
];

impl Valid {
    pub const fn name(self) -> &'static str {
        match self {
            Valid::RegInternal => "protx_reg_internal",
            Valid::RegExternal => "protx_reg_external",
            Valid::RegEvo => "protx_reg_evo",
            Valid::RegEmptyNetinfoBan => "protx_reg_empty_netinfo_ban",
            Valid::UpservRevive => "protx_upserv_revive",
            Valid::UpregOpkeyBan => "protx_upreg_opkey_ban",
            Valid::UprevBan => "protx_uprev_ban",
            Valid::CollateralSpendRemove => "protx_collateral_spend_remove",
            Valid::CollateralMove => "protx_collateral_move",
            Valid::CollateralRereg => "protx_collateral_rereg",
            Valid::TwoRegOneBlock => "protx_two_reg_one_block",
        }
    }

    /// The census row its block credits. A collateral move credits none: the registration on
    /// its new output credits `evo.protx.collateral.move_rereg`.
    pub const fn row(self) -> Option<&'static str> {
        Some(match self {
            Valid::RegInternal => "evo.protx.reg.internal",
            Valid::RegExternal => "evo.protx.reg.external",
            Valid::RegEvo => "evo.protx.reg.evo",
            Valid::RegEmptyNetinfoBan => "evo.protx.reg.empty_netinfo_ban",
            Valid::UpservRevive => "evo.protx.upserv.revive",
            Valid::UpregOpkeyBan => "evo.protx.upreg.opkey_ban",
            Valid::UprevBan => "evo.protx.uprev.ban",
            Valid::CollateralSpendRemove => "evo.protx.collateral.spend_remove",
            Valid::CollateralMove => return None,
            Valid::CollateralRereg => "evo.protx.collateral.move_rereg",
            Valid::TwoRegOneBlock => "evo.protx.two_reg_one_block",
        })
    }
}

/// The transactions valid operation `v` adds to a block on `parent` (whose list is `list`), its
/// coins outside `spent`. `Err` where the world cannot carry it:
/// - a registration takes a free session, a fee coin and a reserved pool coin of the amount (an
///   internal collateral's funds, or an external collateral);
/// - an update takes a session masternode: a banned one whose operator key is the session's to
///   revive, a valid one to ban by a new operator key or by a revocation;
/// - a collateral spend takes a session masternode's collateral to a P2SH of `OP_TRUE` (a coin
///   [`Op::RegCollateralPkh`] names), a move to the last free session's collateral key;
/// - the registration after a move names that output, as its session's external collateral;
/// - two registrations in one block go in descending txid order, which is not Core's internal-id
///   order by txid (the P4a shape, DESIGN-O2b-5 §6.1).
pub fn valid_body(
    w: &World,
    list: &MnList,
    parent: usize,
    v: Valid,
    spent: &BTreeSet<Outpoint>,
) -> Result<Vec<TxPlan>, String> {
    let mut b = Body::new(w, list, parent, spent);
    let tx = match v {
        Valid::RegInternal | Valid::RegEvo | Valid::RegEmptyNetinfoBan => {
            let (n, mut reg) = b.internal(v == Valid::RegEvo)?;
            reg.empty = v == Valid::RegEmptyNetinfoBan;
            let fee = b.fee()?;
            pro_reg(w, b.height, n, &reg, &fee)?
        }
        Valid::RegExternal | Valid::CollateralRereg => {
            let (n, coin, key) = match v {
                Valid::RegExternal => {
                    let n = b.session()?;
                    let coin = b.pool(false)?;
                    (n, coin, b.ring_key(&coin)?)
                }
                _ => {
                    let (n, coin) = b.moved()?;
                    (n, coin, session(n).collateral)
                }
            };
            let reg = Reg {
                collateral: Collateral::External {
                    outpoint: coin.outpoint,
                    key,
                },
                evo: coin.value == EVO_COLLATERAL,
                empty: false,
                operator_reward: 0,
            };
            let fee = b.fee()?;
            pro_reg(w, b.height, n, &reg, &fee)?
        }
        Valid::UpservRevive => {
            let dmn = b.session_mn(|d| !d.is_valid() && operator_of(d).is_some())?;
            let fee = b.fee()?;
            pro_up_serv(w, b.height, list, hash_of(dmn), &fee)?
        }
        Valid::UpregOpkeyBan => {
            let dmn = b.session_mn(Dmn::is_valid)?;
            let key = fresh_operator(list, &[]).ok_or("no free operator key")?;
            let fee = b.fee()?;
            pro_up_reg(w, b.height, list, hash_of(dmn), Some(key), &fee)?
        }
        Valid::UprevBan => {
            let dmn = b.session_mn(|d| d.is_valid() && operator_of(d).is_some())?;
            let fee = b.fee()?;
            pro_up_rev(w, b.height, list, hash_of(dmn), &fee)?
        }
        Valid::CollateralSpendRemove | Valid::CollateralMove => {
            let to = match v {
                Valid::CollateralMove => Some(b.last_session()?),
                _ => None,
            };
            let dmn = b.session_mn(|d| collateral_of(w, parent, list, hash_of(d)).is_ok())?;
            let fee = b.fee()?;
            let script = match to {
                Some(n) => p2pkh(&session(n).collateral),
                None => Lock::P2shTrue.script_pubkey(),
            };
            collateral_spend_to(w, parent, list, hash_of(dmn), script, &fee)?
        }
        Valid::TwoRegOneBlock => {
            let mut txs = Vec::new();
            for _ in 0..2 {
                let (n, reg) = b.internal(false)?;
                let fee = b.fee()?;
                txs.push(pro_reg(w, b.height, n, &reg, &fee)?);
            }
            txs.sort_by_key(|t| std::cmp::Reverse(t.txid()));
            return Ok(txs);
        }
    };
    Ok(vec![tx])
}

/// Valid operation `v` on the block `plan` the generator built on `cx`'s parent: its body added
/// (the generator seals the coinbase again); an error, `plan` left as it was, where the world
/// cannot carry `v`.
pub fn apply_valid(v: Valid, plan: &mut BlockPlan, cx: &EvoCx<'_>) -> Result<(), String> {
    let at = cx.state()?;
    let spent: BTreeSet<Outpoint> =
        plan.txs.iter().flat_map(|t| t.inputs.iter().map(|i| i.prevout)).collect();
    plan.txs.extend(valid_body(&cx.world(), &at.list, cx.parent, v, &spent)?);
    Ok(())
}

/// `VALID[N]`'s `EVO_BANK` row ([`Keep::ROW`]) and its `EVO_KEPT` declaration ([`Keep::KEPT`]):
/// its body on a generated block it can build on (MGR DEC-3112's precondition), accepted, and the
/// session collateral outputs it makes tracked ([`track_collaterals`]).
pub struct Keep<const N: u8>;

impl<const N: u8> Keep<N> {
    const V: Valid = VALID[N as usize];

    pub const ROW: EvoRow = EvoRow::new(Operator {
        name: Self::V.name(),
        rejects: &[],
        stage: Stage::Connect,
        par: false,
        apply: Self::apply,
        variants: &[Variant {
            name: "reg",
            sites: &[Site::Reg],
            expect: |_, _, _| Expect::Accept,
            carrier: Carrier::OpReturn,
            full_only: false,
        }],
    })
    .when(Self::can_build);

    pub const KEPT: Kept = Kept {
        name: Self::V.name(),
        row: Self::V.row(),
        track: track_collaterals,
    };

    fn can_build(plan: &BlockPlan, cx: &Cx<'_>) -> bool {
        cx.evo.is_some_and(|evo| apply_valid(Self::V, &mut plan.clone(), evo).is_ok())
    }

    /// Runs only where [`Self::can_build`] is true (MGR DEC-3112).
    fn apply(plan: &mut BlockPlan, cx: &Cx<'_>) {
        let built = cx.evo.ok_or_else(|| "no evo context".to_owned());
        if let Err(e) = built.and_then(|evo| apply_valid(Self::V, plan, evo)) {
            panic!("generator fault (MGR DEC-3112): {} past its precondition: {e}", Self::V.name());
        }
    }
}

/// Each operator's `EVO_BANK` row as a constant, for the bank's ProTx block.
pub mod bank {
    use super::{Bank, EvoRow, Keep, Kept, Op, Valid};

    macro_rules! bank {
        ($($name:ident: $op:ident,)*) => {
            $(
                #[doc = concat!("[`Op::", stringify!($op), "`]'s `EVO_BANK` row.")]
                pub const $name: EvoRow = Bank::<{ Op::$op as u8 }>::ROW;
            )*
        };
    }

    bank! {
        REG_DUP_KEY_LIST: RegDupKeyList,
        REG_DUP_KEY_BLOCK: RegDupKeyBlock,
        REG_DUP_NETINFO: RegDupNetinfo,
        REG_NETINFO_BAD: RegNetinfoBad,
        REG_DUP_NETINFO_BLOCK: RegDupNetinfoBlock,
        REG_DUP_PLATFORMNODEID: RegDupPlatformnodeid,
        REG_COLLATERAL_MISSING: RegCollateralMissing,
        REG_COLLATERAL_AMOUNT: RegCollateralAmount,
        REG_COLLATERAL_INDEX: RegCollateralIndex,
        REG_COLLATERAL_NODEST: RegCollateralNodest,
        REG_COLLATERAL_REUSE: RegCollateralReuse,
        REG_PAYEE_REUSE_KEY: RegPayeeReuseKey,
        REG_PAYEE_REUSE_COLLATERAL: RegPayeeReuseCollateral,
        REG_SIG_EXTERNAL: RegSigExternal,
        REG_SIG_INTERNAL_NONEMPTY: RegSigInternalNonempty,
        REG_VERSION_DISALLOWED: RegVersionDisallowed,
        REG_PAYLOAD_VERSION: RegPayloadVersion,
        REG_INPUTS_HASH: RegInputsHash,
        REG_OPERATOR_REWARD: RegOperatorReward,
        REG_SHARES_EVO: RegSharesEvo,
        REG_PAYOUTS_EVO: RegPayoutsEvo,
        UPSERV_HASH: UpservHash,
        UPSERV_TYPE_MISMATCH: UpservTypeMismatch,
        UPSERV_DUP_NETINFO: UpservDupNetinfo,
        UPSERV_DUP_PLATFORMNODEID: UpservDupPlatformnodeid,
        UPSERV_OPERATOR_PAYEE: UpservOperatorPayee,
        UPSERV_SIG: UpservSig,
        UPREG_HASH: UpregHash,
        UPREG_DUP_KEY: UpregDupKey,
        UPREG_COLLATERAL_REUSE: UpregCollateralReuse,
        UPREG_PAYEE_REUSE_KEY: UpregPayeeReuseKey,
        UPREG_SIG: UpregSig,
        UPREG_DUP_KEY_BLOCK: UpregDupKeyBlock,
        UPREV_HASH: UprevHash,
        UPREV_SIG: UprevSig,
        VERSION_DOWNGRADE: VersionDowngrade,
        PAYLOAD_GARBAGE: PayloadGarbage,
        CB_PAYEE_WRONG: CbPayeeWrong,
        CBTX_MNMERKLEROOT: CbtxMnmerkleroot,
        CB_AMOUNT_HIGH: CbAmountHigh,
        REG_COLLATERAL_PKH: RegCollateralPkh,
        UPSERV_DUP_NETINFO_BLOCK: UpservDupNetinfoBlock,
    }

    macro_rules! keep {
        ($($row:ident, $kept:ident: $v:ident,)*) => {
            $(
                #[doc = concat!("[`Valid::", stringify!($v), "`]'s `EVO_BANK` row.")]
                pub const $row: EvoRow = Keep::<{ Valid::$v as u8 }>::ROW;
                #[doc = concat!("[`Valid::", stringify!($v), "`]'s `EVO_KEPT` declaration.")]
                pub const $kept: Kept = Keep::<{ Valid::$v as u8 }>::KEPT;
            )*
        };
    }

    keep! {
        REG_INTERNAL, KEPT_REG_INTERNAL: RegInternal,
        REG_EXTERNAL, KEPT_REG_EXTERNAL: RegExternal,
        REG_EVO, KEPT_REG_EVO: RegEvo,
        REG_EMPTY_NETINFO_BAN, KEPT_REG_EMPTY_NETINFO_BAN: RegEmptyNetinfoBan,
        UPSERV_REVIVE, KEPT_UPSERV_REVIVE: UpservRevive,
        UPREG_OPKEY_BAN, KEPT_UPREG_OPKEY_BAN: UpregOpkeyBan,
        UPREV_BAN, KEPT_UPREV_BAN: UprevBan,
        COLLATERAL_SPEND_REMOVE, KEPT_COLLATERAL_SPEND_REMOVE: CollateralSpendRemove,
        COLLATERAL_MOVE, KEPT_COLLATERAL_MOVE: CollateralMove,
        COLLATERAL_REREG, KEPT_COLLATERAL_REREG: CollateralRereg,
        TWO_REG_ONE_BLOCK, KEPT_TWO_REG_ONE_BLOCK: TwoRegOneBlock,
    }
}
