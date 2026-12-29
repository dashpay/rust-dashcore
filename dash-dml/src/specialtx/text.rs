//! `ToString()` of the provider payloads, which Core appends to the masternode list's log lines
//! (`evo/providertx.cpp` v24.0.7).

use dash_params::ChainSetup;
use dash_pkc::bls::BlsLazyPk;
use dash_primitives::{
    CollateralShare, PlatformNodeId, ProRegTx, ProUpRegTx, ProUpRevTx, ProUpServTx, ProUpShareTx,
    ProUpSharedRegTx,
};
use dash_script::Recipient;
use dash_types::Numeric;

use super::trivial::OwnerPayouts;
use crate::netinfo;
use crate::types::{KeyId, ext_addr};

/// A provider payload applied to the masternode list, with the side-car's operator key where the
/// payload has one.
#[derive(Clone, Copy, Debug)]
pub enum ProviderTx<'a> {
    Register(&'a ProRegTx, &'a BlsLazyPk),
    UpdateService(&'a ProUpServTx),
    UpdateRegistrar(&'a ProUpRegTx, &'a BlsLazyPk),
    Revoke(&'a ProUpRevTx),
    UpdateShare(&'a ProUpShareTx),
    UpdateSharedRegistrar(&'a ProUpSharedRegTx, &'a BlsLazyPk),
}

impl ProviderTx<'_> {
    /// The payload's `ToString()`. A ProRegTx's and a ProUpServTx's ends in a newline.
    pub fn core_string(&self, params: &ChainSetup) -> String {
        match self {
            Self::Register(p, key) => pro_reg(p, key, params),
            Self::UpdateService(p) => pro_up_serv(p, params),
            // Core: evo/providertx.cpp:518-524
            Self::UpdateRegistrar(p, key) => format!(
                "CProUpRegTx(nVersion={}, proTxHash={}, pubKeyOperator={}, votingAddress={}, \
                 payoutAddress={})",
                u16::from(p.version()),
                p.pro_tx_hash(),
                operator_key(key),
                key_address(&p.key_id_voting(), params),
                payout_list(
                    OwnerPayouts::new(
                        u16::from(p.version()),
                        p.payouts(),
                        p.script_payout().as_bytes()
                    ),
                    params
                ),
            ),
            // Core: evo/providertx.cpp:540-544
            Self::Revoke(p) => format!(
                "CProUpRevTx(nVersion={}, proTxHash={}, nReason={})",
                u16::from(p.version()),
                p.pro_tx_hash(),
                p.reason().to_base()
            ),
            // Core: evo/providertx.cpp:606-612
            Self::UpdateShare(p) => format!(
                "CProUpShareTx(nVersion={}, proTxHash={}, shareIndex={}, rewardAddress={})",
                p.version(),
                p.pro_tx_hash(),
                p.share_index(),
                destination(p.script_reward().as_bytes(), params)
            ),
            // Core: evo/providertx.cpp:631-637
            Self::UpdateSharedRegistrar(p, key) => format!(
                "CProUpSharedRegTx(nVersion={}, proTxHash={}, pubKeyOperator={}, \
                 votingAddress={}, sigCount={})",
                p.version(),
                p.pro_tx_hash(),
                operator_key(key),
                key_address(&p.key_id_voting(), params),
                p.sigs().len()
            ),
        }
    }
}

// Core: evo/providertx.cpp:442-455 CProRegTx::ToString
fn pro_reg(p: &ProRegTx, key: &BlsLazyPk, params: &ChainSetup) -> String {
    let version = u16::from(p.version());
    let payee = if p.shares().is_empty() {
        payout_list(OwnerPayouts::new(version, p.payouts(), p.script_payout().as_bytes()), params)
    } else {
        format!(
            "shares({}), earlyPeriodBlocks={}, earlyPenalty={}",
            share_list(p.shares(), params),
            p.early_period_blocks(),
            p.early_penalty()
        )
    };
    format!(
        "CProRegTx(nVersion={version}, nType={}, collateralOutpoint={}-{}, netInfo={}, \
         nOperatorReward={}.{:02}0000, ownerAddress={}, pubKeyOperator={}, votingAddress={}, \
         scriptPayout={payee}, platformNodeID={}{})\n",
        p.mn_type().to_base(),
        p.collateral_hash(),
        p.collateral_index(),
        netinfo::core_string(p.net_info()),
        p.operator_reward() / 100,
        p.operator_reward() % 100,
        key_address(&p.key_id_owner(), params),
        operator_key(key),
        key_address(&p.key_id_voting(), params),
        node_id(p.platform_node_id()),
        platform_ports(version, p.platform_p2p_port(), p.platform_http_port()),
    )
}

// Core: evo/providertx.cpp:482-498 CProUpServTx::ToString
fn pro_up_serv(p: &ProUpServTx, params: &ChainSetup) -> String {
    let version = u16::from(p.version());
    format!(
        "CProUpServTx(nVersion={version}, nType={}, proTxHash={}, netInfo={}, \
         operatorPayoutAddress={}, platformNodeID={}{})\n",
        p.mn_type().to_base(),
        p.pro_tx_hash(),
        netinfo::core_string(p.net_info()),
        address(p.script_operator_payout().as_bytes(), params)
            .unwrap_or_else(|| "unknown".to_owned()),
        node_id(p.platform_node_id()),
        platform_ports(version, p.platform_p2p_port(), p.platform_http_port()),
    )
}

fn platform_ports(version: u16, p2p: Option<u16>, http: Option<u16>) -> String {
    if ext_addr(version) {
        return String::new();
    }
    let (p2p, http) = (p2p.unwrap_or(0), http.unwrap_or(0));
    format!(", platformP2PPort={p2p}, platformHTTPPort={http}")
}

/// `uint160::ToString()`: zeros for a payload without a node ID.
fn node_id(id: Option<PlatformNodeId>) -> String {
    hex(id.unwrap_or_default().as_bytes().iter().rev())
}

/// `CBLSLazyPublicKey::ToString()`: the key's bytes in its own scheme.
// Core: bls/bls.h:574-577
fn operator_key(key: &BlsLazyPk) -> String {
    hex(key.clone().get().to_bytes(key.scheme()).iter())
}

/// `PayoutListToString(payouts)`.
// Core: evo/providertx_util.cpp:24-34
fn payout_list(payouts: OwnerPayouts<'_>, params: &ChainSetup) -> String {
    let entries: Vec<String> = payouts
        .iter()
        .map(|(script, reward)| format!("{}:{reward}", destination(script, params)))
        .collect();
    entries.join(",")
}

// Core: evo/providertx_util.cpp:53-64
fn share_list(shares: &[CollateralShare], params: &ChainSetup) -> String {
    let entries: Vec<String> = shares
        .iter()
        .map(|s| format!("{}:{}", destination(s.script_refund().as_bytes(), params), s.amount()))
        .collect();
    entries.join(",")
}

fn address(script: &[u8], params: &ChainSetup) -> Option<String> {
    Recipient::from_script(script)
        .and_then(|recipient| recipient.to_base58c(&params.base_sdk_addr_params()))
}

/// The script's address, or its hex.
fn destination(script: &[u8], params: &ChainSetup) -> String {
    address(script, params).unwrap_or_else(|| hex(script.iter()))
}

fn key_address(key: &KeyId, params: &ChainSetup) -> String {
    key.to_base58c(params.base_sdk_addr_params().pubkey_addr)
}

fn hex<'a>(bytes: impl Iterator<Item = &'a u8>) -> String {
    bytes.map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use dash_params::{ChainParamsBuilder, Network, Release};

    use super::*;
    use crate::specialtx::network::tests::{domain_entry, ext, ipv4_entry};
    use crate::specialtx::trivial::tests::ext_addr_payloads;

    // `rdashd/tests/evo_log_lines.rs` compares each payload's text with dashd's; these are the
    // branches its chains do not reach.

    fn text(tx: ProviderTx<'_>) -> String {
        let regtest = ChainParamsBuilder::new(Network::Regtest, Release::V24_0).build();
        tx.core_string(&regtest.expect("regtest"))
    }

    #[test]
    fn a_script_without_an_address() {
        let script = vec![0x6a, 0x01, 0xff];
        let tx = "0".repeat(64);
        let sig = vec![1; 65];
        let p = ProUpShareTx::new(1, Default::default(), 2, script.into(), Default::default(), sig);
        let want = format!(
            "CProUpShareTx(nVersion=1, proTxHash={tx}, shareIndex=2, rewardAddress=6a01ff)"
        );
        assert_eq!(text(ProviderTx::UpdateShare(&p)), want);
    }

    #[test]
    fn a_service_update_with_its_payee_unset() {
        let (_, p, _, _) = ext_addr_payloads();
        let p = ProUpServTx::new(
            p.version(),
            p.mn_type(),
            Default::default(),
            p.net_info().clone(),
            Vec::new().into(),
            p.inputs_hash(),
            None,
            None,
            None,
        );
        let want = format!(
            "CProUpServTx(nVersion=3, nType=0, proTxHash={}, netInfo=ExtNetInfo(NetInfo(\
             purpose=core_p2p, [CService(addr=1.1.1.1, port=9999)])), \
             operatorPayoutAddress=unknown, platformNodeID={})\n",
            "0".repeat(64),
            "0".repeat(40)
        );
        assert_eq!(text(ProviderTx::UpdateService(&p)), want);
    }

    #[test]
    fn extended_net_info() {
        let core = vec![ipv4_entry([1, 1, 1, 1], 9999), ipv4_entry([1, 1, 1, 2], 9998)];
        let https = vec![domain_entry("example.com", 443)];
        assert_eq!(
            netinfo::core_string(&ext(&[(0, core), (2, https)])),
            "ExtNetInfo(NetInfo(purpose=core_p2p, [CService(addr=1.1.1.1, port=9999), \
             CService(addr=1.1.1.2, port=9998)]), NetInfo(purpose=platform_https, \
             [DomainPort(addr=example.com, port=443)]))"
        );
        assert_eq!(netinfo::core_string(&ext(&[])), "ExtNetInfo()");
    }
}
