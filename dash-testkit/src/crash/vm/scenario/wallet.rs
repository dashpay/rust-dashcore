//! V-WALLET: the power cut while wallets hand out addresses, send and are encrypted.
//!
//! One boot makes the wallets of [`WALLETS`], with mature coins in each. A lap works on a copy of
//! that disk: addresses, change addresses, sends, blocks, and once the encryption of the last
//! wallet, on wallets drawn from the seed. The cuts take turns: right after an address was handed
//! out, after a send, after the encryption, and at a random moment, so also inside a call. After
//! each, every address the node ever answered with, and the change address of every send, must
//! still sign and be known as the receiving or change address it was; every send must still be in
//! its wallet, neither abandoned nor conflicted, with its inputs spent; no wallet may hand out an
//! address twice; and an encrypted wallet must open with its passphrase. A cut counts when its
//! boot had answered something and the next boot passed the checks.

use serde_json::{Value, json};

use super::*;
use crate::RpcError;

/// The wallets by name; all but `LEGACY` hold descriptors.
const WALLETS: [&str; 4] = ["plain", "legacy", "locked", "late"];
const LEGACY: usize = 1;
/// Encrypted from the start.
const LOCKED: usize = 2;
/// Encrypted during a lap.
const LATE: usize = 3;
const PASSPHRASE: &str = "st3b";
/// How long an unlocked wallet stays so: longer than a boot.
const UNLOCKED_S: u64 = 3600;
/// The blocks of each wallet's own, which then mature.
const COINBASES: usize = 5;
const MATURITY: usize = 100;
/// The most calls before the one a cut comes after.
const CALLS: u64 = 8;
/// The latest cut at a random moment.
const WORK_MS: u64 = 3000;
/// The most cuts in a lap.
const CUTS: u64 = 3;
/// How long a boot's work may go on without its cut.
const WORK_PATIENCE: Duration = Duration::from_secs(600);

/// What `LATE`'s encryption came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Late {
    Plain,
    /// `encryptwallet` had not answered at the cut: either state is right.
    Asked,
    Encrypted,
}

impl Late {
    /// Whether a wallet found `encrypted` (or not) is what the node had answered.
    fn allows(self, encrypted: bool) -> bool {
        match self {
            Late::Plain => !encrypted,
            Late::Asked => true,
            Late::Encrypted => encrypted,
        }
    }
}

/// An address a wallet handed out, or used for a send's change.
#[derive(Clone, Debug)]
struct Address {
    text: String,
    change: bool,
}

/// A send a wallet answered.
#[derive(Clone, Debug)]
struct Sent {
    txid: String,
    to: String,
    /// Its change address is among the wallet's addresses.
    change_known: bool,
}

/// Every answer the wallets must still have.
#[derive(Clone, Debug)]
struct Told {
    addresses: [Vec<Address>; WALLETS.len()],
    sends: [Vec<Sent>; WALLETS.len()],
    late: Late,
    /// What a wallet used twice.
    twice: Vec<String>,
}

impl Told {
    /// Records that wallet `w` used `text`, as `how` says, and whether that was the first time.
    fn uses(&mut self, w: usize, text: String, change: bool, how: &str) {
        if self.addresses[w].iter().any(|a| a.text == text) {
            self.twice.push(format!("wallet {}: {how} used {text} again", WALLETS[w]));
        } else {
            self.addresses[w].push(Address {
                text,
                change,
            });
        }
    }

    fn answers(&self) -> usize {
        self.addresses.iter().map(Vec::len).sum::<usize>()
            + self.sends.iter().map(Vec::len).sum::<usize>()
            + usize::from(self.late == Late::Encrypted)
    }
}

/// The disk every lap copies, and what its wallets answered.
pub(super) struct Base {
    pub(super) disk: Disk,
    told: Told,
    args: Vec<String>,
}

/// The clients of one boot.
struct Wallets {
    node: Client,
    each: Vec<Client>,
}

impl Wallets {
    fn new(guest: &Guest) -> io::Result<Wallets> {
        Ok(Wallets {
            node: guest.rpc().map_err(io::Error::other)?,
            each: WALLETS
                .iter()
                .map(|w| guest.wallet_rpc(w))
                .collect::<Result<_, _>>()
                .map_err(io::Error::other)?,
        })
    }

    fn unlock(&self, wallet: usize) -> Result<(), RpcError> {
        let args = [json!(PASSPHRASE), json!(UNLOCKED_S)];
        self.each[wallet].call("walletpassphrase", &args).map(drop)
    }

    /// A text answer: an address, a signature or a transaction id.
    fn text(&self, wallet: usize, method: &str, args: &[Value]) -> Result<String, RpcError> {
        let got = self.each[wallet].call(method, args)?;
        got.as_str().map(str::to_owned).ok_or_else(|| format!("{method}: {got}").into())
    }

    /// `getnewaddress` or `getrawchangeaddress`, into `told`.
    fn address(&self, w: usize, change: bool, told: &mut Told) -> Result<(), RpcError> {
        let method = if change {
            "getrawchangeaddress"
        } else {
            "getnewaddress"
        };
        let address = self.text(w, method, &[])?;
        told.uses(w, address, change, method);
        Ok(())
    }

    /// A send to the next wallet's first address, into `told`.
    fn send(&self, w: usize, told: &mut Told) -> Result<(), RpcError> {
        let to = told.addresses[(w + 1) % WALLETS.len()][0].text.clone();
        let txid = self.text(w, "sendtoaddress", &[json!(to), json!(1)])?;
        told.sends[w].push(Sent {
            txid,
            to,
            change_known: false,
        });
        Ok(())
    }

    fn encrypt_late(&self, told: &mut Told) -> Result<(), RpcError> {
        told.late = Late::Asked;
        self.text(LATE, "encryptwallet", &[json!(PASSPHRASE)])?;
        told.late = Late::Encrypted;
        Ok(())
    }

    fn mine(&self, blocks: usize, address: &str) -> Result<(), RpcError> {
        self.node.call("generatetoaddress", &[json!(blocks), json!(address)]).map(drop)
    }
}

/// One boot on an empty disk: the wallets, an address and [`COINBASES`] mature coinbases each,
/// and a clean stop. `None` with the failures in the report.
pub(super) fn base(
    ctx: &Ctx,
    report: &mut Report,
    empty: &Disk,
    run_dir: &Path,
) -> io::Result<Option<Base>> {
    let dir = run_dir.join("wallets");
    private_dir(&dir)?;
    let disk = empty.copy_to(&dir.join("data.raw"))?;
    let mut args = ctx.args.clone();
    args.extend(["-fallbackfee=0.00001", "-keypool=20"].map(str::to_owned));
    let boot = report.boots;
    report.boots += 1;
    let Booted {
        mut guest,
        ready,
        ..
    } = ctx.vm.boot_ready(boot, &dir, &disk, ctx.cfg.fs, &args, None)?;
    report.boot_times.push(ready.map_err(io::Error::other)?);
    let wallets = Wallets::new(&guest)?;
    let made = (|| -> Result<Told, RpcError> {
        let mut told = Told {
            addresses: Default::default(),
            sends: Default::default(),
            late: Late::Plain,
            twice: Vec::new(),
        };
        for (w, name) in WALLETS.iter().enumerate() {
            let passphrase = if w == LOCKED {
                PASSPHRASE
            } else {
                ""
            };
            let args = json!([name, false, false, passphrase, false, w != LEGACY, true]);
            let args = args.as_array().expect("an array");
            wallets.node.call("createwallet", args)?;
            wallets.address(w, false, &mut told)?;
            wallets.mine(COINBASES, &told.addresses[w][0].text)?;
        }
        wallets.mine(MATURITY, &told.addresses[0][0].text)?;
        Ok(told)
    })();
    match made {
        Ok(told) => {
            stop(&wallets.node, &mut guest, boot, report)?;
            Ok(report.failures.is_empty().then_some(Base {
                disk,
                told,
                args,
            }))
        }
        Err(e) => {
            report.failures.push(format!("boot {boot}: making the wallets: {e}"));
            end_boot(&mut guest, boot, false, report)?;
            Ok(None)
        }
    }
}

/// The answer a cut comes straight after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum After {
    Address,
    Send,
    Encryption,
}

/// When a boot's work is cut.
#[derive(Clone, Copy, Debug)]
enum Cut {
    /// Straight after this answer, which follows so many calls drawn from the seed.
    After(After, u64),
    At(Duration),
}

/// The run's cut number `n`: the four kinds take turns, so that any four in a row have each.
fn draw_cut(rng: &mut Rng, n: usize) -> Cut {
    let after = match n % 4 {
        0 => After::Address,
        1 => After::Send,
        2 => After::Encryption,
        _ => return Cut::At(Duration::from_millis(rng.below(WORK_MS + 1))),
    };
    Cut::After(after, rng.below(CALLS))
}

/// How a boot's work ended: the cut, and the call that failed. No cut means that a call failed
/// first.
struct Ended {
    kill: Option<Kill>,
    failed: Option<(RpcError, Instant)>,
}

/// Works on the wallets until the power goes, with every answer into `told`.
fn work(
    guest: &Guest,
    wallets: &Wallets,
    rng: &mut Rng,
    told: &mut Told,
    cut: Cut,
) -> io::Result<Ended> {
    let started = Instant::now();
    let killer = match cut {
        Cut::At(at) => {
            let tail = Tail::at_end(guest.console_path())?;
            Some(Killer::spawn(guest, tail, Plan::At(at), None, Arc::default(), Arc::default()))
        }
        Cut::After(..) => None,
    };
    let open = rng.below(2) == 0;
    let mut result = if open {
        wallets.unlock(LOCKED)
    } else {
        Ok(())
    };
    let mut calls = 0;
    while result.is_ok() {
        if let Cut::After(after, before) = cut
            && calls >= before
        {
            let w = rng.below(WALLETS.len() as u64) as usize;
            result = match after {
                After::Address => wallets.address(w, false, told),
                After::Send => wallets.send(w % LOCKED, told),
                After::Encryption => wallets.encrypt_late(told),
            };
            if result.is_err() {
                break;
            }
            let armed_at = Instant::now();
            let landed = guest.power_cut()?;
            let kill = Kill {
                after: started.elapsed(),
                line: None,
                armed_at,
                landed,
            };
            return Ok(Ended {
                kill: Some(kill),
                failed: None,
            });
        }
        if started.elapsed() > WORK_PATIENCE {
            result = Err(format!("no cut within {} s", WORK_PATIENCE.as_secs()).into());
            break;
        }
        let may_encrypt = !matches!(cut, Cut::After(After::Encryption, _));
        result = one_call(wallets, rng, told, open, may_encrypt);
        calls += 1;
    }
    let failed = result.err().map(|e| (e, Instant::now()));
    Ok(Ended {
        kill: killer.map(Killer::finish).transpose()?.flatten(),
        failed,
    })
}

/// One call drawn from the seed. `open`: `LOCKED` is unlocked.
fn one_call(
    wallets: &Wallets,
    rng: &mut Rng,
    told: &mut Told,
    open: bool,
    may_encrypt: bool,
) -> Result<(), RpcError> {
    let w = rng.below(WALLETS.len() as u64) as usize;
    match rng.below(12) {
        0..6 => wallets.address(w, false, told),
        6 => wallets.address(w, true, told),
        7..10 if (w != LOCKED || open) && (w != LATE || told.late == Late::Plain) => {
            wallets.send(w, told)
        }
        10 => wallets.mine(1, &told.addresses[w][0].text),
        11 if may_encrypt && told.late == Late::Plain => wallets.encrypt_late(told),
        _ => Ok(()),
    }
}

/// What is wrong with wallet `w`'s send, as the wallet and its `unspent` outputs show it, and the
/// addresses of its other outputs: its change.
fn check_sent(got: &Value, sent: &Sent, unspent: &Value) -> (Vec<String>, Vec<String>) {
    let mut wrong = Vec::new();
    let empty = Vec::new();
    let list = |v: &Value, key: &str| v[key].as_array().unwrap_or(&empty).clone();
    if got["confirmations"].as_i64().is_none_or(|c| c < 0) {
        wrong.push(format!("is conflicted: {}", got["confirmations"]));
    }
    if list(got, "details").iter().any(|d| d["abandoned"] == json!(true)) {
        wrong.push("is abandoned".to_owned());
    }
    let decoded = &got["decoded"];
    let (inputs, outputs) = (list(decoded, "vin"), list(decoded, "vout"));
    if inputs.is_empty() || outputs.is_empty() {
        wrong.push("has no decoded transaction".to_owned());
    }
    for input in inputs {
        let coin = |c: &Value| c["txid"] == input["txid"] && c["vout"] == input["vout"];
        if unspent.as_array().is_none_or(|all| all.iter().any(coin)) {
            wrong.push(format!("spends {}:{}, which is unspent", input["txid"], input["vout"]));
        }
    }
    let mut change = Vec::new();
    for output in outputs {
        match output["scriptPubKey"]["address"].as_str() {
            Some(address) if address == sent.to => {}
            Some(address) => change.push(address.to_owned()),
            None => wrong.push("has an output with no address".to_owned()),
        }
    }
    (wrong, change)
}

/// What is wrong if wallet `w` does not know `address` as its own, and as `change` or not.
fn unknown(
    wallets: &Wallets,
    w: usize,
    address: &str,
    change: bool,
) -> Result<Option<String>, RpcError> {
    let info = wallets.each[w].call("getaddressinfo", &[json!(address)])?;
    let known = info["ismine"] == json!(true) && info["ischange"] == json!(change);
    Ok((!known).then(|| {
        format!(
            "wallet {}: {address} (change {change}): ismine {}, ischange {}",
            WALLETS[w], info["ismine"], info["ischange"]
        )
    }))
}

/// What the wallets of a boot after a cut lost of `told`; settles an encryption that was asked for.
fn check(wallets: &Wallets, told: &mut Told) -> Result<Vec<String>, RpcError> {
    const SIGNED: &str = "still here";
    let mut lost = Vec::new();
    for (w, name) in WALLETS.iter().enumerate() {
        let info = wallets.each[w].call("getwalletinfo", &[])?;
        let encrypted = info.get("unlocked_until").is_some();
        let allowed = match w {
            LOCKED => encrypted,
            LATE => told.late.allows(encrypted),
            _ => !encrypted,
        };
        if !allowed {
            lost.push(format!("wallet {name}: encrypted {encrypted}, {:?}", told.late));
        }
        if w == LATE {
            told.late = if encrypted {
                Late::Encrypted
            } else {
                Late::Plain
            };
        }
        if encrypted {
            // Before the passphrase, which may bring keys back.
            for a in &told.addresses[w] {
                lost.extend(unknown(wallets, w, &a.text, a.change)?);
            }
        }
        if encrypted && let Err(e) = wallets.unlock(w) {
            lost.push(format!("wallet {name}: its passphrase: {e}"));
            continue;
        }
        let unspent = wallets.each[w].call("listunspent", &[json!(0)])?;
        for i in 0..told.sends[w].len() {
            let sent = told.sends[w][i].clone();
            let args = [json!(sent.txid), json!(false), json!(true)];
            match wallets.each[w].call("gettransaction", &args) {
                Ok(got) => {
                    let (wrong, change) = check_sent(&got, &sent, &unspent);
                    let txid = &sent.txid;
                    lost.extend(wrong.iter().map(|e| format!("wallet {name}: send {txid} {e}")));
                    if !sent.change_known {
                        for address in change {
                            told.uses(w, address, true, "a send's change");
                        }
                        told.sends[w][i].change_known = true;
                    }
                }
                Err(e) => lost.push(format!("wallet {name}: its send {}: {e}", sent.txid)),
            }
        }
        for Address {
            text: address,
            change,
        } in &told.addresses[w]
        {
            lost.extend(unknown(wallets, w, address, *change)?);
            let signs =
                wallets.text(w, "signmessage", &[json!(address), json!(SIGNED)]).and_then(|s| {
                    let args = [json!(address), json!(s), json!(SIGNED)];
                    wallets.node.call("verifymessage", &args)
                });
            match signs {
                Ok(Value::Bool(true)) => {}
                Ok(_) => lost.push(format!("wallet {name}: {address}: a wrong signature")),
                Err(e) => lost.push(format!("wallet {name}: {address} does not sign: {e}")),
            }
        }
        for change in [false, true] {
            wallets.address(w, change, told)?;
        }
        if encrypted {
            wallets.each[w].call("walletlock", &[])?;
        }
    }
    lost.append(&mut told.twice);
    Ok(lost)
}

/// One lap; whether it passed.
pub(super) fn lap(
    ctx: &Ctx,
    rng: &mut Rng,
    report: &mut Report,
    lap: usize,
    base: &Base,
    dir: &Path,
) -> io::Result<bool> {
    let failed_before = report.failures.len();
    let disk = base.disk.copy_to(&dir.join("data.raw"))?;
    let mut told = base.told.clone();
    let mut cuts_left = 1 + rng.below(CUTS);
    let mut unchecked: Option<(usize, Instant, bool)> = None;
    let mut clean = false;
    loop {
        let boot = report.boots;
        report.boots += 1;
        let started = Instant::now();
        let Booted {
            mut guest,
            ready,
            ..
        } = ctx.vm.boot_ready(boot, dir, &disk, ctx.cfg.fs, &base.args, None)?;
        match ready {
            Ok(t) => report.boot_times.push(t),
            Err(e) => {
                report.failures.push(format!("C1: boot {boot}: {e}"));
                end_boot(&mut guest, boot, false, report)?;
                break;
            }
        }
        let wallets = Wallets::new(&guest)?;
        if let Some((k, since, answered)) = unchecked.take() {
            match check(&wallets, &mut told) {
                Ok(lost) => {
                    report.failures.extend(lost.into_iter().map(|l| format!("boot {boot}: {l}")));
                }
                Err(e) => report.failures.push(format!("boot {boot}: checking the wallets: {e}")),
            }
            report.kills[k].cycle = Some(since.elapsed());
            if report.failures.len() > failed_before {
                end_boot(&mut guest, boot, false, report)?;
                break;
            }
            report.classify(k, answered);
        }
        let cut = draw_cut(rng, report.kills.len());
        // Only a lap's disk with `LATE` still plain can be cut after its encryption.
        let encrypted = matches!(cut, Cut::After(After::Encryption, _)) && told.late != Late::Plain;
        if cuts_left == 0 || encrypted || report.counted >= ctx.cfg.kills {
            stop(&wallets.node, &mut guest, boot, report)?;
            clean = true;
            break;
        }
        cuts_left -= 1;
        let answers = told.answers();
        let Ended {
            kill,
            failed,
        } = work(&guest, &wallets, rng, &mut told, cut)?;
        println!("boot {boot}: {cut:?}, {} answers", told.answers() - answers);
        let Some(kill) = kill else {
            let why = failed.map_or(String::new(), |(e, _)| format!(": {e}"));
            report.failures.push(format!("boot {boot}: a call failed before the cut{why}"));
            end_boot(&mut guest, boot, false, report)?;
            break;
        };
        let early = failed.map(|(e, at)| (io::Error::other(e), at));
        let early = early.as_ref().map(|(e, at)| (e, *at));
        report.failures.extend(kill_failures(boot, &kill, early));
        end_boot(&mut guest, boot, true, report)?;
        let workload = (0, guest.console_path().to_owned());
        let record = KillRecord::new(lap, boot, report.kind, kill, Floor::Start, workload);
        let k = report.record(record);
        unchecked = Some((k, started, told.answers() > answers));
        if report.failures.len() > failed_before {
            break;
        }
    }
    finish_disk(ctx, report, lap, disk, clean, failed_before)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answered_encryption_must_stand_and_an_asked_one_may() {
        assert!(Late::Plain.allows(false) && !Late::Plain.allows(true));
        assert!(Late::Asked.allows(false) && Late::Asked.allows(true));
        assert!(!Late::Encrypted.allows(false) && Late::Encrypted.allows(true));
    }

    #[test]
    fn any_four_cuts_in_a_row_have_each_kind() {
        let mut rng = Rng::new(9);
        for first in 0..8 {
            let (mut after, mut at) = (Vec::new(), 0);
            for n in first..first + 4 {
                match draw_cut(&mut rng, n) {
                    Cut::After(what, calls) => {
                        assert!(calls < CALLS && !after.contains(&what));
                        after.push(what);
                    }
                    Cut::At(t) => {
                        assert!(t <= Duration::from_millis(WORK_MS));
                        at += 1;
                    }
                }
            }
            assert_eq!((after.len(), at), (3, 1));
        }
    }

    #[test]
    fn an_address_used_twice_is_told() {
        let mut told = Told {
            addresses: Default::default(),
            sends: Default::default(),
            late: Late::Plain,
            twice: Vec::new(),
        };
        told.uses(0, "a".to_owned(), false, "getnewaddress");
        told.uses(1, "a".to_owned(), false, "getnewaddress");
        assert!(told.twice.is_empty());
        told.uses(0, "a".to_owned(), true, "a send's change");
        assert_eq!(told.twice, ["wallet plain: a send's change used a again"]);
        assert_eq!(told.answers(), 2);
    }

    #[test]
    fn a_send_must_stand_with_its_inputs_spent() {
        let sent = Sent {
            txid: "t".to_owned(),
            to: "to".to_owned(),
            change_known: false,
        };
        let good = json!({
            "confirmations": 0,
            "details": [{"abandoned": false}],
            "decoded": {
                "vin": [{"txid": "in", "vout": 1}],
                "vout": [
                    {"scriptPubKey": {"address": "to"}},
                    {"scriptPubKey": {"address": "change"}},
                ],
            },
        });
        let other = json!([{"txid": "in", "vout": 0}]);
        assert_eq!(check_sent(&good, &sent, &other), (vec![], vec!["change".to_owned()]));
        let wrong = |got: &Value, unspent: Value| check_sent(got, &sent, &unspent).0.len();
        assert_eq!(wrong(&good, json!([{"txid": "in", "vout": 1}])), 1);
        let with = |key: &str, value: Value| {
            let mut got = good.clone();
            got[key] = value;
            got
        };
        assert_eq!(wrong(&with("confirmations", json!(-1)), json!([])), 1);
        assert_eq!(wrong(&with("details", json!([{"abandoned": true}])), json!([])), 1);
        assert_eq!(wrong(&with("decoded", Value::Null), json!([])), 1);
    }
}
