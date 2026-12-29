// SPDX-License-Identifier: MIT
//! The files and proofs of `wallet/rpc/backup.cpp`: a legacy wallet's dump file, Electrum's
//! exports, transactions brought in with a proof, and what an HD wallet derives from.

use std::collections::HashSet;
use std::fmt::{self, Write as _};
use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::path::Path;
use std::sync::Arc;

use dash_clock::format_iso8601_date_time;
use dash_consensus::primitives::TxHash;
use dashd_wallet_api::{
    AddressPurpose, Birth, BlockKey, DescriptorInfo, DumpEntry, HdAccount, HdSecrets,
    RescanRequest, SecretBytes, Wallet, WalletKey, WalletKind, flags,
};
use zeroize::Zeroizing;

use super::backup::{
    TIMESTAMP_WINDOW, invalid, last_block, rescan, signing_key, wallet_error, wallet_key,
};
use super::lifecycle::display_name;
use super::{
    Entry, WalletRpc, address, address_book_label, ensure_legacy, ensure_unlocked, has_flag,
    locked, optional_bool, optional_i32, rescanning, wallet_for_request,
};
use crate::blockchain::{parse_hash_v, proven_txs};
use crate::descriptor::{format_hd_keypath, hex};
use crate::key_io::{
    Destination, ExtKey, KeyIoParams, decode_secret, encode_destination, encode_ext_key,
    encode_ext_pubkey, encode_secret, hash160,
};
use crate::mining::decode_hex_tx;
use crate::protocol::{
    RPC_DESERIALIZATION_ERROR, RPC_INTERNAL_ERROR, RPC_INVALID_ADDRESS_OR_KEY, RPC_TYPE_ERROR,
    RpcError,
};
use crate::request::{JsonRpcRequest, get_obj, param, parse_hex, parse_hex_v};
use crate::{KEY_MEMORY, UniValue};

pub(super) const COMMANDS: &[Entry] = &[
    ("dumphdinfo", dumphdinfo),
    ("dumpwallet", dumpwallet),
    ("importelectrumwallet", importelectrumwallet),
    ("importprunedfunds", importprunedfunds),
    ("importwallet", importwallet),
    ("listdescriptors", listdescriptors),
    ("removeprunedfunds", removeprunedfunds),
];

/// A secret's text. Core keeps the bytes; ones that are not UTF-8 read as replaced here.
fn text(secret: &SecretBytes) -> Zeroizing<String> {
    Zeroizing::new(String::from_utf8_lossy(secret.as_bytes()).into_owned())
}

/// The text of a dump file. What it has outgrown is wiped.
struct SecretText(Zeroizing<String>);

impl fmt::Write for SecretText {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let len = self.0.len() + s.len();
        if len > self.0.capacity() {
            let mut grown = Zeroizing::new(String::with_capacity(len.next_power_of_two()));
            grown.push_str(&self.0);
            self.0 = grown;
        }
        self.0.push_str(s);
        Ok(())
    }
}

/// A new file that only its owner can read, with `text` in it, or no file.
fn write_new(path: &Path, text: &str) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    let written = file.write_all(text.as_bytes()).and_then(|()| file.sync_all());
    drop(file);
    if written.is_err() {
        let _ = std::fs::remove_file(path);
    }
    written
}

// Core: wallet/rpc/backup.cpp:323-377
fn importprunedfunds(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    let refuse = |message: &str| RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, message);
    let tx = decode_hex_tx(param(&request.params, 0).get_str()?).ok_or_else(|| {
        RpcError::new(
            RPC_DESERIALIZATION_ERROR,
            "TX decode failed. Make sure the tx has at least one input.",
        )
    })?;
    let (block, proven) = proven_txs(&parse_hex_v(param(&request.params, 1), "proof")?)?
        .ok_or_else(|| refuse("Something wrong with merkleblock"))?;
    locked(&*wallet, |ops| {
        let height = ops
            .last_block()
            .filter(|last| ctx.chain.is_ancestor(&last.hash, &block))
            .and_then(|_| ctx.chain.find_block(&block))
            .ok_or_else(|| refuse("Block not found in chain"))?
            .key
            .height;
        let txid = tx.txid();
        let (pos, _) = *proven
            .iter()
            .find(|(_, hash)| *hash == txid)
            .ok_or_else(|| refuse("Transaction given doesn't exist in proof"))?;
        if tx.outputs().iter().all(|out| ops.is_mine(out.script_pubkey().as_bytes()).is_empty()) {
            return Err(refuse("No addresses in wallet correspond to included transaction"));
        }
        let block = BlockKey {
            hash: block,
            height,
        };
        Ok(ops.import_pruned_funds(Arc::new(tx), block, pos)?)
    })?;
    Ok(UniValue::Null)
}

// Core: wallet/rpc/backup.cpp:379-415
fn removeprunedfunds(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked(&*wallet, |ops| {
        let txid: TxHash = parse_hash_v(param(&request.params, 0), "txid")?;
        let removed = ops
            .remove_txs(&[txid])
            .map_err(|_| wallet_error("Could not properly delete the transaction."))?;
        if removed.is_empty() {
            return Err(invalid("Transaction does not exist in wallet."));
        }
        Ok(UniValue::Null)
    })
}

// Core: wallet/rpc/backup.cpp:883-926
fn dumphdinfo(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    locked(&*wallet, |ops| {
        ensure_unlocked(ops)?;
        ensure_legacy(&*wallet)?;
        let mut obj = UniValue::new_object();
        let hd = ops.with_hd_secrets(&mut |hd| {
            obj.push_kv_end("hdseed", hex(hd.seed.as_bytes()).into());
            obj.push_kv_end("mnemonic", text(&hd.mnemonic).as_str().into());
            obj.push_kv_end("mnemonicpassphrase", text(&hd.passphrase).as_str().into());
        });
        let hd = hd.map_err(|_| RpcError::new(RPC_INTERNAL_ERROR, "Cannot decrypt HD seed"))?;
        hd.then_some(obj).ok_or_else(|| wallet_error("This wallet is not a HD wallet."))
    })
}

/// `EncodeDumpString`.
// Core: wallet/rpc/backup.cpp:39-49
fn encode_dump_string(text: &str) -> String {
    text.bytes().fold(String::new(), |mut out, c| {
        if c <= 32 || c >= 128 || c == b'%' {
            let _ = write!(out, "%{c:02x}");
        } else {
            out.push(char::from(c));
        }
        out
    })
}

/// `DecodeDumpString`: two characters after a `%` are taken for digits, whatever they are.
// Core: wallet/rpc/backup.cpp:54-66
fn decode_dump_string(text: &str) -> String {
    let mut rest = text.as_bytes();
    let mut out = Vec::with_capacity(rest.len());
    let digit = |c: u8| (c >> 6) * 9 + (c.wrapping_sub(b'0') & 15);
    while let Some((&c, after)) = rest.split_first() {
        rest = after;
        match after {
            [high, low, tail @ ..] if c == b'%' => {
                out.push(digit(*high) << 4 | digit(*low));
                rest = tail;
            }
            _ => out.push(c),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `ParseISO8601DateTime`: 0 for a time before 1970 and for what is not one.
// Core: wallet/rpc/util.cpp:22-34
fn parse_iso8601_date_time(text: &str) -> i64 {
    fn parse(text: &[u8]) -> Option<i64> {
        const FORM: &[u8; 20] = b"0000-00-00T00:00:00Z";
        let text = text.get(..FORM.len())?;
        let matches = |(c, form): (&u8, &u8)| match form {
            b'0' => c.is_ascii_digit(),
            _ => c == form,
        };
        if !text.iter().zip(FORM).all(matches) {
            return None;
        }
        let number = |from: usize, to: usize| {
            text[from..to].iter().fold(0i64, |n, c| n * 10 + i64::from(c - b'0'))
        };
        let (year, month, day) = (number(0, 4), number(5, 7), number(8, 10));
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days = [31, 28 + i64::from(leap), 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        let month = usize::try_from(month).ok()?.checked_sub(1)?;
        if day == 0 || day > *days.get(month)? {
            return None;
        }
        let before = year - 1;
        let years = year * 365 + before / 4 - before / 100 + before / 400;
        const EPOCH: i64 = 1970 * 365 + 1969 / 4 - 1969 / 100 + 1969 / 400;
        let days = years - EPOCH + days[..month].iter().sum::<i64>() + day - 1;
        Some(((days * 24 + number(11, 13)) * 60 + number(14, 16)) * 60 + number(17, 19))
    }
    parse(text.as_bytes()).unwrap_or(0).max(0)
}

/// The dump's lines on what the wallet derives from.
// Core: wallet/rpc/backup.cpp:1028-1066
fn dump_hd(
    out: &mut SecretText,
    hd: &HdSecrets,
    accounts: &[Option<HdAccount>],
    p: &KeyIoParams,
) -> Option<()> {
    let master = ExtKey::from_seed(hd.seed.as_bytes(), &KEY_MEMORY)?;
    let _ = write!(
        out,
        "# mnemonic: {}\n# mnemonic passphrase: {}\n\n# HD seed: {}\n\n# extended private masterkey: {}\n# extended public masterkey: {}\n\n",
        *text(&hd.mnemonic),
        *text(&hd.passphrase),
        *Zeroizing::new(hex(hd.seed.as_bytes())),
        *encode_ext_key(&master, p),
        encode_ext_pubkey(&master.neuter(), p),
    );
    for (i, account) in accounts.iter().enumerate() {
        let _ = match account {
            Some(account) => write!(
                out,
                "# external chain counter: {}\n# internal chain counter: {}\n\n",
                account.external_index, account.internal_index
            ),
            None => write!(out, "# WARNING: ACCOUNT {i} IS MISSING!\n\n"),
        };
    }
    Some(())
}

// Core: wallet/rpc/backup.cpp:960-1116
fn dumpwallet(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    ensure_legacy(&*wallet)?;
    wallet.sync_with_chain()?;
    locked(&*wallet, |ops| {
        ensure_unlocked(ops)?;
        let name = param(&request.params, 0).get_str()?;
        let no_file = |_| invalid("Cannot open wallet dump file");
        let path = std::env::current_dir().map_err(no_file)?.join(name);
        if path.exists() {
            return Err(invalid(format!(
                "{} already exists. If you are sure this is what you want, move it out of the way first",
                path.display()
            )));
        }

        let tip = last_block(ctx, ops)?;
        let version = ctx.control.full_version();
        let mut out = SecretText(Zeroizing::default());
        let _ = write!(
            out,
            "# Wallet dump created by {} {version}\n# * Created on {}\n# * Best block at time of backup was {} ({}),\n#   mined on {}\n\n",
            ctx.control.package_name(),
            format_iso8601_date_time(ctx.control.now()),
            tip.key.height,
            tip.key.hash,
            format_iso8601_date_time(tip.time),
        );
        let mut obj = UniValue::new_object();
        obj.push_kv_end("dashcoreversion", version.into());
        obj.push_kv_end("lastblockheight", tip.key.height.into());
        obj.push_kv_end("lastblockhash", tip.key.hash.to_string().into());
        obj.push_kv_end("lastblocktime", tip.time.into());
        if let Some(info) = ops.hd_info() {
            let mut written = None;
            let read = ops.with_hd_secrets(&mut |hd| {
                written = dump_hd(&mut out, hd, &info.accounts, &ctx.key_io);
            });
            read.ok()
                .and(written)
                .ok_or_else(|| RpcError::new(RPC_INTERNAL_ERROR, "Cannot decrypt HD chain"))?;
            obj.push_kv_end("hdaccounts", (info.accounts.len() as u64).into());
        }

        let mut keys = 0u64;
        let mut scripts = false;
        ops.dump(&mut |entry| match entry {
            DumpEntry::Key {
                id,
                key,
                birth,
                in_pool,
                path,
            } => {
                keys += 1;
                let Some(key) = key else {
                    return;
                };
                let script = Destination::PkHash(id).script();
                let use_ = match address_book_label(ops, &script) {
                    Some(label) => format!("label={}", encode_dump_string(&label)),
                    None if in_pool => "reserve=1".to_owned(),
                    None => "change=1".to_owned(),
                };
                let path = path.map_or_else(String::new, |path| {
                    format!(" hdkeypath=m{}", format_hd_keypath(path, true))
                });
                let _ = writeln!(
                    out,
                    "{} {} {use_} # addr={}{path}",
                    *encode_secret(&signing_key(key), &ctx.key_io),
                    format_iso8601_date_time(birth),
                    address(&script, &ctx.key_io),
                );
            }
            DumpEntry::Script {
                script,
                created,
            } => {
                if !std::mem::replace(&mut scripts, true) {
                    let _ = out.write_char('\n');
                }
                let dest = Destination::ScriptHash(hash160(script));
                let _ = writeln!(
                    out,
                    "{} {} script=1 # addr={}",
                    hex(script),
                    created.map_or_else(|| "0".to_owned(), format_iso8601_date_time),
                    encode_destination(&dest, &ctx.key_io),
                );
            }
        })?;
        let _ = out.write_str(if scripts {
            "\n# End of dump\n"
        } else {
            "\n\n# End of dump\n"
        });
        write_new(&path, &out.0).map_err(no_file)?;

        obj.push_kv_end("keys", keys.into());
        obj.push_kv_end("filename", path.display().to_string().into());
        obj.push_kv_end(
            "warning",
            format!(
                "{name} file contains all private keys from this wallet. Do not share it with anyone!"
            )
            .into(),
        );
        Ok(obj)
    })
}

/// A key of a dump file: its birth time, and its label unless it is change or from the pool.
struct DumpedKey {
    key: WalletKey,
    time: i64,
    label: Option<String>,
}

/// The keys and scripts of a dump file; a line that is neither is skipped.
// Core: wallet/rpc/backup.cpp:543-582
fn read_dump(text: &str, p: &KeyIoParams) -> (Vec<DumpedKey>, Vec<(Vec<u8>, i64)>) {
    let (mut keys, mut scripts) = (Vec::new(), Vec::new());
    for line in text.split('\n').filter(|line| !line.is_empty() && !line.starts_with('#')) {
        let words: Vec<&str> = line.split(' ').collect();
        let [first, time, rest @ ..] = &words[..] else {
            continue;
        };
        let time = parse_iso8601_date_time(time);
        if let Some(key) = decode_secret(first, p) {
            let mut label = Some(String::new());
            for word in rest.iter().take_while(|word| !word.starts_with('#')) {
                if matches!(*word, "change=1" | "reserve=1") {
                    label = None;
                }
                if let Some(text) = word.strip_prefix("label=") {
                    label = Some(decode_dump_string(text));
                }
            }
            keys.push(DumpedKey {
                key: wallet_key(key),
                time,
                label,
            });
        } else if let Some(script) = parse_hex(first) {
            scripts.push((script, time));
        }
    }
    (keys, scripts)
}

/// `EnsureBlockDataFromTime`: a pruned node must still have the blocks an import rescans. A light
/// client fetches them.
// Core: wallet/rpc/backup.cpp:91-105
fn ensure_blocks_from(ctx: &WalletRpc, last: &BlockKey, time: i64) -> Result<(), RpcError> {
    if !ctx.chain.have_pruned() || ctx.chain.scans_for_wallets() {
        return Ok(());
    }
    match ctx.chain.find_first_block_with_time_and_height(time - TIMESTAMP_WINDOW, 0) {
        Some(first) if !ctx.chain.has_blocks(&last.hash, first.height, None) => {
            Err(wallet_error(format!(
                "Pruned blocks from height {} required to import keys. Use RPC call getblockchaininfo to determine your pruned height.",
                first.height
            )))
        }
        _ => Ok(()),
    }
}

/// `ShowProgress` around an import; Core also reports how far the file is read.
fn show_progress(ctx: &WalletRpc, wallet: &dyn Wallet, percent: i32) {
    let title = format!("{} Importing…", display_name(wallet));
    ctx.chain.show_progress(&title, percent, false);
}

// Core: wallet/rpc/backup.cpp:510-648
fn importwallet(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    ensure_legacy(&*wallet)?;
    let reservation = wallet.reserve_rescan(false).ok_or_else(rescanning)?;
    show_progress(ctx, &*wallet, 0);
    let imported = locked(&*wallet, |ops| {
        ensure_unlocked(ops)?;
        let bytes = std::fs::read(Path::new(param(&request.params, 0).get_str()?))
            .map(Zeroizing::new)
            .map_err(|_| invalid("Cannot open wallet dump file"))?;
        let (keys, scripts) =
            read_dump(&Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned()), &ctx.key_io);
        let tip = last_block(ctx, ops)?;
        let begin = (keys.iter().map(|key| key.time))
            .chain(scripts.iter().map(|(_, time)| *time).filter(|time| *time > 0))
            .fold(tip.time, i64::min);
        ensure_blocks_from(ctx, &tip.key, begin)?;
        if !keys.is_empty() && has_flag(ops, flags::DISABLE_PRIVATE_KEYS) {
            return Err(wallet_error(
                "Importing wallets is disabled when private keys are disabled",
            ));
        }
        let labels: Vec<_> = keys
            .iter()
            .filter_map(|key| {
                let script = Destination::PkHash(key.key.key_id()).script();
                Some((script, key.label.clone()?))
            })
            .collect();
        let mut keys = keys.into_iter().map(|key| (key.key, Birth::Time(key.time)));
        let mut good = ops.import_keys(&mut keys).is_ok();
        if good {
            for (script, label) in labels {
                let _ = ops.set_address_book(&script, &label, Some(AddressPurpose::Receive));
            }
        }
        for (script, time) in &scripts {
            good &= ops.import_scripts(&[script], *time).is_ok();
        }
        Ok((begin, good))
    });
    show_progress(ctx, &*wallet, 100);
    let (begin, good) = imported?;
    rescan(&*wallet, &*reservation, begin, false)?;
    if !good {
        return Err(wallet_error("Error adding some keys/scripts to wallet"));
    }
    Ok(UniValue::Null)
}

/// A `private_key` field of Electrum's: a WIF key, since some version behind `<type>:`.
// Core: wallet/rpc/backup.cpp:730-742, :783-795
fn electrum_key(field: &str, p: &KeyIoParams) -> Option<WalletKey> {
    let wif = match field.split(':').collect::<Vec<_>>()[..] {
        [wif] | [_, wif] => wif,
        _ => return None,
    };
    decode_secret(wif, p).map(wallet_key)
}

/// The keys of an Electrum export; what is not one is skipped.
// Core: wallet/rpc/backup.cpp:711-812
fn read_electrum(file: &[u8], json: bool, p: &KeyIoParams) -> Result<Vec<WalletKey>, RpcError> {
    if json {
        let data = UniValue::read(file).ok_or_else(|| {
            RpcError::new(RPC_TYPE_ERROR, "Cannot parse Electrum wallet export file")
        })?;
        // Core looks each name up, which finds the first entry of it.
        let mut names = HashSet::new();
        let first = get_obj(&data)?.iter().filter(|(name, _)| names.insert(name));
        let fields = first.filter_map(|(_, value)| value.get_str().ok());
        return Ok(fields.filter_map(|field| electrum_key(field, p)).collect());
    }
    let text = Zeroizing::new(String::from_utf8_lossy(file).into_owned());
    let fields = text.split('\n').filter_map(|line| line.split(',').nth(1));
    Ok(fields.filter_map(|field| electrum_key(field, p)).collect())
}

// Core: wallet/rpc/backup.cpp:647-835
fn importelectrumwallet(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    if ctx.chain.have_pruned() {
        return Err(wallet_error("Importing wallets is disabled in pruned mode"));
    }
    let (start, good) = locked(&*wallet, |ops| {
        if has_flag(ops, flags::DISABLE_PRIVATE_KEYS) {
            return Err(wallet_error("Error: Private keys are disabled for this wallet"));
        }
        ensure_legacy(&*wallet)?;
        ensure_unlocked(ops)?;
        let start = optional_i32(param(&request.params, 1))?.unwrap_or(0);
        if start < 0 {
            return Err(invalid("Rescan index must be non-negative"));
        }
        let name = param(&request.params, 0).get_str()?;
        let json = match name.rsplit_once('.') {
            None => return Err(invalid("File has no extension, should be .json or .csv")),
            Some((_, "json")) => true,
            Some((_, "csv")) => false,
            Some(_) => {
                return Err(invalid("File has wrong extension, should be .json or .csv"));
            }
        };
        let file = std::fs::read(name)
            .map(Zeroizing::new)
            .map_err(|_| invalid("Cannot open Electrum wallet export file"))?;
        let start = ctx.chain.tip().map_or(start, |tip| start.min(tip.height));
        let keys = read_electrum(&file, json, &ctx.key_io)?;
        // Core takes the wallet to have been made at that block.
        let good = ops.import_keys_at(&mut keys.into_iter(), start).is_ok();
        Ok((start, good))
    })?;
    let reservation = wallet.reserve_rescan(false).ok_or_else(rescanning)?;
    let request = RescanRequest {
        start_height: start,
        stop_height: None,
        update: true,
    };
    // Core does not look at the result.
    let _ = wallet.rescan(&*reservation, request)?;
    if !good {
        return Err(wallet_error("Error adding some keys to wallet"));
    }
    Ok(UniValue::Null)
}

// Core: wallet/rpc/backup.cpp:1978-2112
fn listdescriptors(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    if wallet.kind() != WalletKind::Descriptor {
        return Err(wallet_error("listdescriptors is not available for non-descriptor wallets"));
    }
    let with_secrets = optional_bool(param(&request.params, 0))?.unwrap_or(false);
    let entry = |info: &DescriptorInfo, phrase: Option<(&SecretBytes, &SecretBytes)>| {
        let mut spk = UniValue::new_object();
        spk.push_kv_end("desc", info.descriptor.as_str().into());
        if let Some((mnemonic, passphrase)) = phrase.filter(|(m, _)| !m.as_bytes().is_empty()) {
            spk.push_kv_end("mnemonic", text(mnemonic).as_str().into());
            spk.push_kv_end("mnemonicpassphrase", text(passphrase).as_str().into());
        }
        spk.push_kv_end("timestamp", info.timestamp.into());
        spk.push_kv_end("active", info.active.into());
        if let Some(internal) = info.internal {
            spk.push_kv_end("internal", internal.into());
        }
        if let Some((start, end)) = info.range {
            if info.coinjoin {
                spk.push_kv_end("coinjoin", true.into());
            }
            spk.push_kv_end("range", UniValue::Arr(vec![start.into(), (end - 1).into()]));
            let next = info.next_index.unwrap_or(0);
            spk.push_kv_end("next", next.into());
            spk.push_kv_end("next_index", next.into());
        }
        spk
    };
    let mut listed = Vec::new();
    locked(&*wallet, |ops| {
        if with_secrets {
            ensure_unlocked(ops)?;
        }
        Ok(ops.descriptors(with_secrets, &mut |info, phrase| {
            listed.push((Zeroizing::new(String::clone(&info.descriptor)), entry(info, phrase)));
        })?)
    })?;
    listed.sort_by(|(a, _), (b, _)| a.cmp(b));
    let mut result = UniValue::new_object();
    result.push_kv_end("wallet_name", wallet.name().into());
    let listed = listed.into_iter().map(|(_, entry)| entry).collect();
    result.push_kv_end("descriptors", UniValue::Arr(listed));
    Ok(result)
}

#[cfg(test)]
mod tests;
