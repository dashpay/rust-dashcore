//! The source report a fast import checks its result against (A1 §2.10, CH6b): what the source
//! node itself answered about its state at its last block, collected by
//! `scripts/source-report.py` before the node was stopped.
//!
//! A transcoder that only checked its output against its input would certify its own mistakes, so
//! an import without a report is refused, and so is one whose report is for another block than the
//! source's databases are at. Each section is an RPC's result under the RPC's name.
//!
//! It has no section for what the import makes itself, the credit pool and the hard-fork signals
//! from the blocks and the quorum snapshots from the masternode lists, nor for the mined
//! commitments, each of which must be in its block. The coins and the masternodes are the source's
//! word alone, so the report has both.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::{Error, Hash256, Result, hash_from_hex, hash_to_hex};

/// The report's `format`.
pub const FORMAT: &str = "dash-core-source-report";
/// The report's `version`.
pub const VERSION: u64 = 2;

/// How the `subversion` of a source starts, less its version's last parts and its comments.
const RELEASE: &str = "/Dash Core:24.0.";

/// What `protx list` adds to a masternode from the node's peers, wallet, coins and transaction
/// index.
const NODE_FIELDS: [&str; 4] = ["confirmations", "wallet", "metaInfo", "collateralAddress"];
/// The `state` fields a source prints with `-deprecatedrpc=service` only: `addresses` has them.
const DEPRECATED_FIELDS: [&str; 3] = ["service", "platformP2PPort", "platformHTTPPort"];

/// A UTXO set's statistics: `gettxoutsetinfo muhash`'s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoinTotals {
    pub height: u32,
    pub best_block: Hash256,
    pub txouts: u64,
    pub bogosize: u64,
    /// The transactions with an unspent output: `None` when the source answered from its
    /// coinstats index, which does not count them.
    pub transactions: Option<u64>,
    /// In duffs.
    pub total_amount: i64,
    pub muhash: Hash256,
}

/// A parsed source report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceReport {
    /// `getblockchaininfo`'s `chain`.
    pub chain: String,
    /// `getnetworkinfo`'s `subversion`.
    pub subversion: String,
    pub coins: CoinTotals,
    /// `protx list registered true`, less [`NODE_FIELDS`] and [`DEPRECATED_FIELDS`], by
    /// `proTxHash`.
    masternodes: BTreeMap<String, Map<String, Value>>,
}

fn bad(detail: impl Into<String>) -> Error {
    Error::malformed("source report", detail)
}

fn field<'a, T>(
    object: &'a Map<String, Value>,
    name: &str,
    read: impl FnOnce(&'a Value) -> Option<T>,
) -> Result<T> {
    let value = object.get(name).ok_or_else(|| bad(format!("no {name}")))?;
    read(value).ok_or_else(|| bad(format!("{name} is {value}")))
}

fn section<'a>(report: &'a Map<String, Value>, name: &str) -> Result<&'a Map<String, Value>> {
    field(report, name, Value::as_object)
}

fn hash(value: &Value) -> Option<Hash256> {
    hash_from_hex(value.as_str()?)
}

/// `ValueFromAmount`'s number, in duffs. Every amount below the money supply is under 2^53 duffs,
/// so its double is within half a duff.
fn amount(value: &Value) -> Option<i64> {
    let duffs = (value.as_f64()? * 1e8).round();
    (0.0..=9e15).contains(&duffs).then_some(duffs as i64)
}

/// The entries of a `protx list`, by `proTxHash`.
fn masternodes(list: &[Value]) -> Result<BTreeMap<String, Map<String, Value>>> {
    let mut masternodes = BTreeMap::new();
    for entry in list {
        let mut entry =
            entry.as_object().ok_or_else(|| bad(format!("a masternode is {entry}")))?.clone();
        entry.retain(|name, _| !NODE_FIELDS.contains(&name.as_str()));
        let hash = field(&entry, "proTxHash", Value::as_str)?.to_owned();
        let state = entry.get_mut("state").and_then(Value::as_object_mut);
        state
            .ok_or_else(|| bad(format!("masternode {hash} has no state")))?
            .retain(|name, _| !DEPRECATED_FIELDS.contains(&name.as_str()));
        if masternodes.insert(hash.clone(), entry).is_some() {
            return Err(bad(format!("masternode {hash} twice")));
        }
    }
    Ok(masternodes)
}

/// The names under which `theirs` and `ours` do not have the same value.
fn differing<'a>(theirs: &'a Map<String, Value>, ours: &'a Map<String, Value>) -> Vec<&'a str> {
    let missing = ours.keys().filter(|name| !theirs.contains_key(*name));
    let changed = theirs.iter().filter(|(name, value)| ours.get(*name) != Some(value));
    changed.map(|(name, _)| name).chain(missing).map(String::as_str).collect()
}

impl SourceReport {
    /// Parses a report. A section the import needs and the report lacks is an error.
    pub fn parse(json: &[u8]) -> Result<Self> {
        let report: Value = serde_json::from_slice(json).map_err(|e| bad(e.to_string()))?;
        let report = report.as_object().ok_or_else(|| bad("not an object"))?;
        let format = field(report, "format", Value::as_str)?;
        let version = field(report, "version", Value::as_u64)?;
        if (format, version) != (FORMAT, VERSION) {
            return Err(bad(format!(
                "{format} version {version}, not {FORMAT} version {VERSION}: collect it with this \
                 release's source-report.py"
            )));
        }
        let chain = section(report, "getblockchaininfo")?;
        let set = section(report, "gettxoutsetinfo")?;
        let coins = CoinTotals {
            height: field(set, "height", |v| u32::try_from(v.as_u64()?).ok())?,
            best_block: field(set, "bestblock", hash)?,
            txouts: field(set, "txouts", Value::as_u64)?,
            bogosize: field(set, "bogosize", Value::as_u64)?,
            transactions: set
                .contains_key("transactions")
                .then(|| field(set, "transactions", Value::as_u64))
                .transpose()?,
            total_amount: field(set, "total_amount", amount)?,
            muhash: field(set, "muhash", hash)?,
        };
        if field(chain, "bestblockhash", hash)? != coins.best_block {
            return Err(bad("the source moved to another block while it was collected"));
        }
        Ok(Self {
            chain: field(chain, "chain", Value::as_str)?.to_owned(),
            subversion: field(section(report, "getnetworkinfo")?, "subversion", Value::as_str)?
                .to_owned(),
            coins,
            masternodes: masternodes(field(report, "protx list", Value::as_array)?)?,
        })
    }

    /// Whether the report is from a release whose databases this crate reads: Core rewrites older
    /// ones as it opens them, and a later release's may differ.
    pub fn check_release(&self) -> Result<()> {
        if self.subversion.starts_with(RELEASE) {
            return Ok(());
        }
        Err(Error::Inconsistent(format!(
            "the source report is from {}, not from Dash Core 24.0, the only release whose \
             databases a fast import knows: import with -importmode=safe, which takes no report, or \
             start an older source once with Dash Core 24.0 and collect the report from it",
            self.subversion
        )))
    }

    /// Whether the report is from a node of the chain that `getblockchaininfo` names `chain`.
    pub fn check_chain(&self, chain: &str) -> Result<()> {
        if self.chain == chain {
            return Ok(());
        }
        Err(Error::Inconsistent(format!(
            "the source report is from the chain {}, not {chain}",
            self.chain
        )))
    }

    /// Whether the report is of the block the source's databases are at.
    pub fn check_tip(&self, best_block: &Hash256) -> Result<()> {
        if self.coins.best_block == *best_block {
            return Ok(());
        }
        Err(Error::Inconsistent(format!(
            "the source report is for block {}, the chainstate is at {}: collect the report again \
             after the node's last block",
            hash_to_hex(&self.coins.best_block),
            hash_to_hex(best_block)
        )))
    }

    /// Whether `imported`, counted over the coins an import wrote, is what the source reported.
    pub fn check_coins(&self, imported: &CoinTotals) -> Result<()> {
        self.check_tip(&imported.best_block)?;
        let want = &self.coins;
        let differs = [
            ("height", want.height != imported.height),
            ("txouts", want.txouts != imported.txouts),
            ("bogosize", want.bogosize != imported.bogosize),
            (
                "transactions",
                want.transactions.zip(imported.transactions).is_some_and(|(a, b)| a != b),
            ),
            ("total_amount", want.total_amount != imported.total_amount),
            ("muhash", want.muhash != imported.muhash),
        ];
        let names: Vec<_> = differs.iter().filter(|(_, d)| *d).map(|(name, _)| *name).collect();
        if names.is_empty() {
            return Ok(());
        }
        Err(Error::Inconsistent(format!(
            "the imported coins differ from the source report in {}",
            names.join(", ")
        )))
    }

    /// Whether `imported`, a `protx list registered true` of the masternodes an import made, is
    /// what the source reported.
    pub fn check_masternodes(&self, imported: &str) -> Result<()> {
        let imported: Vec<Value> =
            serde_json::from_str(imported).map_err(|e| bad(e.to_string()))?;
        let imported = masternodes(&imported)?;
        for hash in imported.keys().chain(self.masternodes.keys()) {
            let detail = match (self.masternodes.get(hash), imported.get(hash)) {
                (Some(theirs), Some(ours)) => {
                    let mut names = differing(theirs, ours);
                    if names == ["state"] {
                        names = differing(section(theirs, "state")?, section(ours, "state")?);
                    }
                    match names.is_empty() {
                        true => continue,
                        false => format!("differs from the source report in {}", names.join(", ")),
                    }
                }
                (None, _) => "is not in the source report".to_owned(),
                (_, None) => "is in the source report only".to_owned(),
            };
            return Err(Error::Inconsistent(format!("masternode {hash} {detail}")));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use dash_args::SettingsValue;
    use serde_json::json;

    use super::*;

    fn report() -> Value {
        let (tip, muhash) = ("11".repeat(32), "22".repeat(32));
        json!({
            "format": FORMAT,
            "version": VERSION,
            "getblockchaininfo": {"chain": "regtest", "bestblockhash": tip},
            "getnetworkinfo": {"subversion": "/Dash Core:24.0.7/"},
            "gettxoutsetinfo": {
                "height": 7,
                "bestblock": tip,
                "txouts": 9,
                "bogosize": 700,
                "muhash": muhash,
                "transactions": 8,
                "disk_size": 0,
                "total_amount": 18_900_000.123_456_78,
            },
            "protx list": [masternode("aa"), masternode("bb")],
        })
    }

    fn masternode(hash: &str) -> Value {
        json!({
            "type": "Regular",
            "proTxHash": hash,
            "collateralAddress": "y",
            "operatorReward": 0,
            "state": {
                "service": "1.2.3.4:19999",
                "platformP2PPort": 1,
                "platformHTTPPort": 2,
                "lastPaidHeight": 6,
                "PoSePenalty": 0,
            },
            "confirmations": 5,
            "wallet": {"hasOwnerKey": false},
            "metaInfo": {"lastDSQ": 0},
        })
    }

    fn parse(report: &Value) -> Result<SourceReport> {
        SourceReport::parse(&serde_json::to_vec(report).unwrap())
    }

    #[test]
    fn a_report_parses_and_accepts_its_own_totals() {
        let parsed = parse(&report()).unwrap();
        let coins = CoinTotals {
            height: 7,
            best_block: [0x11; 32],
            txouts: 9,
            bogosize: 700,
            transactions: Some(8),
            total_amount: 1_890_000_012_345_678,
            muhash: [0x22; 32],
        };
        assert_eq!(parsed.coins, coins);
        assert_eq!(
            (parsed.chain.as_str(), parsed.subversion.as_str()),
            ("regtest", "/Dash Core:24.0.7/")
        );
        parsed.check_coins(&coins).unwrap();
        parsed.check_release().unwrap();
        parsed.check_chain(&parsed.chain).unwrap();
        let err = parsed.check_chain("other").unwrap_err().to_string();
        assert!(err.contains("not other"), "{err}");
        for (subversion, ours) in [
            ("/Dash Core:24.0.7(a comment)/", true),
            ("/Dash Core:24.1.0/", false),
            ("/Dash Core:24.1.0-rc.1/", false),
            ("/Dash Core:23.1.0/", false),
            ("/Dash Core:240.0.0/", false),
            ("/Satoshi:24.0.0/", false),
        ] {
            let mut other = report();
            other["getnetworkinfo"]["subversion"] = json!(subversion);
            assert_eq!(parse(&other).unwrap().check_release().is_ok(), ours, "{subversion}");
        }
        // The coinstats index does not count transactions.
        let mut indexed = report();
        indexed["gettxoutsetinfo"].as_object_mut().unwrap().remove("transactions");
        parse(&indexed).unwrap().check_coins(&coins).unwrap();
    }

    #[test]
    fn each_differing_total_is_named() {
        let parsed = parse(&report()).unwrap();
        type Change = fn(&mut CoinTotals);
        let changes: [(&str, Change); 6] = [
            ("height", |c| c.height += 1),
            ("txouts", |c| c.txouts += 1),
            ("bogosize", |c| c.bogosize += 1),
            ("transactions", |c| c.transactions = Some(1)),
            ("total_amount", |c| c.total_amount += 1),
            ("muhash", |c| c.muhash[31] ^= 1),
        ];
        for (name, change) in changes {
            let mut coins = parsed.coins;
            change(&mut coins);
            let error = parsed.check_coins(&coins).unwrap_err().to_string();
            assert!(error.ends_with(&format!("in {name}")), "{name}: {error}");
        }
        let mut moved = parsed.coins;
        moved.best_block[0] ^= 1;
        assert!(parsed.check_coins(&moved).unwrap_err().to_string().contains("is for block"));
    }

    /// What the node adds to an entry, and the order, may differ. A report and an import that differ
    /// in a masternode name it, and the fields of its state.
    #[test]
    fn each_differing_masternode_is_named() {
        let parsed = parse(&report()).unwrap();
        let check = |list: &Value| parsed.check_masternodes(&list.to_string());
        let mut ours = json!([masternode("bb"), masternode("aa")]);
        for entry in ours.as_array_mut().unwrap() {
            let entry = entry.as_object_mut().unwrap();
            for name in ["confirmations", "wallet", "metaInfo", "collateralAddress"] {
                entry.remove(name).unwrap();
            }
            for name in ["service", "platformP2PPort", "platformHTTPPort"] {
                entry["state"].as_object_mut().unwrap().remove(name).unwrap();
            }
        }
        check(&ours).unwrap();
        type Change = fn(&mut Value);
        let changes: [(&str, Change); 8] = [
            ("masternode bb differs from the source report in PoSePenalty", |l| {
                l[0]["state"]["PoSePenalty"] = json!(1)
            }),
            ("masternode aa differs from the source report in lastPaidHeight", |l| {
                l[1]["state"].as_object_mut().unwrap().remove("lastPaidHeight");
            }),
            ("masternode aa differs from the source report in payouts", |l| {
                l[1]["state"]["payouts"] = json!([])
            }),
            ("masternode bb differs from the source report in type", |l| {
                l[0]["type"] = json!("Evo")
            }),
            ("masternode bb differs from the source report in operatorReward, state", |l| {
                l[0]["operatorReward"] = json!(1);
                l[0]["state"]["PoSePenalty"] = json!(1);
            }),
            ("masternode cc is not in the source report", |l| l[1]["proTxHash"] = json!("cc")),
            ("masternode aa is in the source report only", |l| {
                l.as_array_mut().unwrap().pop();
            }),
            ("no state", |l| l[0]["state"] = json!(1)),
        ];
        for (needle, change) in changes {
            let mut list = ours.clone();
            change(&mut list);
            let error = check(&list).unwrap_err().to_string();
            assert!(error.contains(needle), "{needle}: {error}");
        }
    }

    /// Core and rdashd print a reward with 16 digits, the script the shortest text of its number.
    #[test]
    fn an_operator_reward_is_compared_by_its_number() {
        for hundredths in 0..=10_000_u32 {
            let reward = f64::from(hundredths) / 100.0;
            let texts = [SettingsValue::from_f64(reward).unwrap().write(), reward.to_string()];
            let [core, script] = texts.map(|text| serde_json::from_str::<Value>(&text).unwrap());
            assert_eq!(core, script);
        }
    }

    #[test]
    fn a_missing_or_malformed_field_is_refused() {
        for path in [
            "/format",
            "/version",
            "/getblockchaininfo",
            "/getblockchaininfo/chain",
            "/getblockchaininfo/bestblockhash",
            "/getnetworkinfo/subversion",
            "/gettxoutsetinfo",
            "/gettxoutsetinfo/height",
            "/gettxoutsetinfo/bestblock",
            "/gettxoutsetinfo/txouts",
            "/gettxoutsetinfo/bogosize",
            "/gettxoutsetinfo/transactions",
            "/gettxoutsetinfo/total_amount",
            "/gettxoutsetinfo/muhash",
            "/protx list/0",
            "/protx list/0/proTxHash",
            "/protx list/1/state",
        ] {
            let mut report = report();
            *report.pointer_mut(path).unwrap() = json!([]);
            assert!(parse(&report).is_err(), "{path}");
        }
        let mut without_muhash = report();
        without_muhash["gettxoutsetinfo"].as_object_mut().unwrap().remove("muhash");
        assert!(parse(&without_muhash).unwrap_err().to_string().contains("no muhash"));
        let mut without_masternodes = report();
        without_masternodes.as_object_mut().unwrap().remove("protx list");
        assert!(parse(&without_masternodes).unwrap_err().to_string().contains("no protx list"));
        let mut twice = report();
        twice["protx list"][1]["proTxHash"] = json!("aa");
        assert!(parse(&twice).unwrap_err().to_string().contains("masternode aa twice"));
        let mut moved = report();
        moved["getblockchaininfo"]["bestblockhash"] = json!("33".repeat(32));
        assert!(parse(&moved).is_err());
        assert!(SourceReport::parse(b"").is_err());
    }
}
