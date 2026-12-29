// SPDX-License-Identifier: MIT
//! `importmulti` (`wallet/rpc/backup.cpp`): scripts, public and secret keys into a legacy wallet,
//! each entry on its own.

use std::collections::BTreeMap;

use dashd_wallet_api::{Birth, IsMine, KeyId, KeyOrigin, PubKeyInfo, WalletKey, WalletOps, flags};

use super::backup::{
    BACKGROUND_SCAN, counts_for_scan, import_timestamp, invalid, last_block, private_key,
    rescan_imports, scan_limit, wallet_error, wallet_key,
};
use super::{
    Entry, WalletRpc, ensure_legacy, ensure_unlocked, has_flag, label_from_value, locked, member,
    push_warnings, rescanning, wallet_for_request,
};
use crate::UniValue;
use crate::core_write::TxoutType;
use crate::descriptor::{ParsedDescriptor, SigningProvider, hex};
use crate::key_io::{KeyIoParams, decode_destination, extract_destination, hash160};
use crate::protocol::{RPC_INVALID_ADDRESS_OR_KEY, RPC_MISC_ERROR, RpcError};
use crate::request::{JsonRpcRequest, get_array, param, parse_hex};
use crate::sign::solver_solutions;
use crate::util::{hex_to_pubkey, parse_descriptor_range};

pub(super) const COMMANDS: &[Entry] = &[("importmulti", importmulti)];

/// What one entry imports (Core's `ImportData` and the maps beside it).
// Core: wallet/rpc/backup.cpp:1118-1127, :1424-1429
#[derive(Default)]
struct Import {
    redeem_scripts: Vec<Vec<u8>>,
    pubkeys: BTreeMap<KeyId, Vec<u8>>,
    /// The order the public keys go into the key pool in.
    ordered: Vec<KeyId>,
    keys: BTreeMap<KeyId, WalletKey>,
    origins: BTreeMap<KeyId, KeyOrigin>,
    script_pubkeys: Vec<Vec<u8>>,
    solving: bool,
}

/// The keys and the script needed to spend `script`: each key, and whether a solution needs it.
#[derive(Default)]
struct Needed {
    keys: BTreeMap<KeyId, bool>,
    redeem_script: Option<Vec<u8>>,
}

fn flag(data: &UniValue, key: &str) -> Result<bool, RpcError> {
    Ok(member(data, key).map_or(Ok(false), UniValue::get_bool)?)
}

fn texts<'a>(data: &'a UniValue, key: &str) -> Result<&'a [UniValue], RpcError> {
    member(data, key).map_or(Ok(&[]), get_array)
}

fn invalid_key(message: impl Into<String>) -> RpcError {
    RpcError::new(RPC_INVALID_ADDRESS_OR_KEY, message)
}

/// `RecurseImportData`: what `script` needs, taking `given`, the entry's redeem script, when it
/// pays to a script. The inner `Err` is why it can't be solved for.
// Core: wallet/rpc/backup.cpp:1137-1177
fn needed(
    script: &[u8],
    given: &mut Option<Vec<u8>>,
    needed: &mut Needed,
    nested: bool,
) -> Result<Result<(), &'static str>, RpcError> {
    let (kind, solutions) = solver_solutions(script);
    let id = |i: usize| -> KeyId { solutions[i][..].try_into().expect("a 20-byte hash") };
    match kind {
        TxoutType::Pubkey => {
            needed.keys.entry(hash160(&solutions[0])).or_insert(false);
        }
        TxoutType::PubkeyHash => {
            needed.keys.insert(id(0), true);
        }
        TxoutType::ScriptHash => {
            if nested {
                return Err(invalid_key("Trying to nest P2SH inside another P2SH"));
            }
            let Some(redeem) = given.take() else {
                return Ok(Err("missing redeemscript"));
            };
            if hash160(&redeem) != id(0) {
                return Ok(Err("redeemScript does not match the scriptPubKey"));
            }
            needed.redeem_script = Some(redeem.clone());
            return self::needed(&redeem, given, needed, true);
        }
        TxoutType::Multisig => {
            for key in &solutions[1..solutions.len() - 1] {
                needed.keys.entry(hash160(key)).or_insert(false);
            }
        }
        TxoutType::NullData => return Ok(Err("unspendable script")),
        TxoutType::Nonstandard => return Ok(Err("unrecognized script")),
    }
    Ok(Ok(()))
}

/// The warning where the `watchonly` option says something else than the keys given.
fn watch_only_warning(watch_only: bool, spendable: bool) -> Option<String> {
    let warning = match (watch_only, spendable) {
        (false, false) => {
            "Some private keys are missing, outputs will be considered watchonly. If this is intentional, specify the watchonly flag."
        }
        (true, true) => {
            "All private keys are provided, outputs will be considered spendable. If this is intentional, do not specify the watchonly flag."
        }
        _ => return None,
    };
    Some(warning.to_owned())
}

/// `ProcessImportLegacy`: an entry with a script or an address, and its warnings.
// Core: wallet/rpc/backup.cpp:1179-1304
fn script_import(data: &UniValue, p: &KeyIoParams) -> Result<(Import, Vec<String>), RpcError> {
    let target = member(data, "scriptPubKey").unwrap_or(&UniValue::Null);
    let address = member(target, "address");
    let output = match address {
        Some(address) => address.get_str()?,
        None if target.is_str() => target.get_str()?,
        None => {
            return Err(invalid(
                "scriptPubKey must be string with script or JSON with address string",
            ));
        }
    };
    let redeem_text = member(data, "redeemscript").map_or(Ok(""), UniValue::get_str)?;
    let pubkeys = texts(data, "pubkeys")?;
    let keys = texts(data, "keys")?;
    let internal = flag(data, "internal")?;
    let watch_only = flag(data, "watchonly")?;
    if member(data, "range").is_some() {
        return Err(invalid("Range should not be specified for a non-descriptor import"));
    }

    let script = if address.is_some() {
        decode_destination(output, p)
            .ok_or_else(|| invalid_key(format!("Invalid address \"{output}\"")))?
            .script()
    } else {
        let script = parse_hex(output)
            .ok_or_else(|| invalid_key(format!("Invalid scriptPubKey \"{output}\"")))?;
        if extract_destination(&script).is_none() && !internal {
            return Err(invalid(
                "Internal must be set to true for nonstandard scriptPubKey imports.",
            ));
        }
        script
    };

    let mut redeem = match redeem_text {
        "" => None,
        text => Some(parse_hex(text).ok_or_else(|| {
            invalid_key(format!("Invalid redeem script \"{text}\": must be hex string"))
        })?),
    };
    let mut import = Import {
        script_pubkeys: vec![script.clone()],
        ..Import::default()
    };
    for text in pubkeys {
        let pubkey = hex_to_pubkey(text.get_str()?)?;
        let id = hash160(&pubkey);
        import.pubkeys.entry(id).or_insert(pubkey);
        import.ordered.push(id);
    }
    for text in keys {
        let key = private_key(text.get_str()?, p)?;
        import.pubkeys.remove(&key.key_id());
        import.keys.entry(key.key_id()).or_insert(key);
    }

    let mut warnings = Vec::new();
    import.solving = redeem.is_some() || !import.pubkeys.is_empty() || !import.keys.is_empty();
    if !import.solving {
        return Ok((import, warnings));
    }
    let mut used = Needed::default();
    let mut solved = needed(&script, &mut redeem, &mut used, false)?;
    let spendable = used.keys.keys().all(|id| import.keys.contains_key(id));
    warnings.extend(watch_only_warning(watch_only, spendable));
    if solved.is_ok()
        && used.keys.iter().any(|(id, required)| {
            *required && !import.pubkeys.contains_key(id) && !import.keys.contains_key(id)
        })
    {
        solved = Err("some required keys are missing");
    }
    if let Err(why) = solved {
        warnings.push(format!(
            "Importing as non-solvable: {why}. If this is intentional, don't provide any keys, pubkeys, or redeemscript."
        ));
        let script_pubkeys = import.script_pubkeys;
        import = Import {
            script_pubkeys,
            ..Import::default()
        };
        return Ok((import, warnings));
    }
    import.redeem_scripts.extend(used.redeem_script);
    if redeem.is_some() {
        warnings.push("Ignoring redeemscript as this is not a P2SH script.".into());
    }
    import.keys.retain(|id, _| {
        let known = used.keys.contains_key(id);
        if !known {
            warnings.push("Ignoring irrelevant private key.".into());
        }
        known
    });
    import.pubkeys.retain(|id, _| {
        let required = used.keys.get(id) == Some(&true);
        if !required {
            warnings.push(format!(
                "Ignoring public key \"{}\" as it doesn't appear inside P2PKH.",
                hex(id)
            ));
        }
        required
    });
    Ok((import, warnings))
}

/// `ProcessImportDescriptor`: an entry with a descriptor, and its warnings.
// Core: wallet/rpc/backup.cpp:1306-1390
fn descriptor_import(data: &UniValue, p: &KeyIoParams) -> Result<(Import, Vec<String>), RpcError> {
    let text = member(data, "desc").expect("the caller found it").get_str()?;
    let parsed = ParsedDescriptor::parse(text, p, true).map_err(invalid_key)?;
    let watch_only = flag(data, "watchonly")?;
    let (start, end) = match (parsed.is_range(), member(data, "range")) {
        (false, None) => (0, 0),
        (false, Some(_)) => {
            return Err(invalid("Range should not be specified for an un-ranged descriptor"));
        }
        (true, None) => return Err(invalid("Descriptor is ranged, please specify the range")),
        (true, Some(range)) => parse_descriptor_range(range)?,
    };
    let given = texts(data, "keys")?;

    let mut import = Import {
        solving: parsed.is_solvable(),
        ..Import::default()
    };
    // The range's ends are within 2^31.
    for pos in start as u32..=end as u32 {
        let mut out = SigningProvider::default();
        import.script_pubkeys.extend(parsed.expand_into(pos, &mut out).unwrap_or_default());
        let mut found: Vec<_> =
            out.pubkeys().map(|(pubkey, _)| (hash160(pubkey), pubkey.to_vec())).collect();
        found.sort_unstable();
        import.ordered.extend(found.iter().map(|(id, _)| *id));
        for (id, pubkey) in found {
            import.pubkeys.entry(id).or_insert(pubkey);
        }
        import.redeem_scripts.extend(out.scripts().map(<[u8]>::to_vec));
        for key in parsed.signing_keys(pos) {
            let key = wallet_key(key);
            import.keys.entry(key.key_id()).or_insert(key);
        }
        for (id, origin) in out.origins() {
            import.origins.entry(*id).or_insert_with(|| KeyOrigin {
                fingerprint: origin.fingerprint,
                path: origin.path.clone(),
            });
        }
    }

    let mut warnings = Vec::new();
    for text in given {
        let key = private_key(text.get_str()?, p)?;
        if import.pubkeys.contains_key(&key.key_id()) {
            import.keys.entry(key.key_id()).or_insert(key);
        } else {
            warnings.push("Ignoring irrelevant private key.".into());
        }
    }
    // Core counts a multisig that not every key is given for as not spendable, whatever its
    // threshold.
    let spendable =
        import.pubkeys.keys().chain(import.origins.keys()).all(|id| import.keys.contains_key(id));
    warnings.extend(watch_only_warning(watch_only, spendable));
    Ok((import, warnings))
}

/// `CScript`'s order: by length, then by bytes.
// Core: prevector.h:518-539
fn sort_scripts(scripts: &mut Vec<Vec<u8>>) {
    scripts.sort_unstable_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    scripts.dedup();
}

/// `ProcessImport`'s work: imports one entry.
// Core: wallet/rpc/backup.cpp:1392-1466
fn import_entry(
    ops: &mut dyn WalletOps,
    data: &UniValue,
    timestamp: i64,
    p: &KeyIoParams,
    warnings: &mut Vec<String>,
) -> Result<(), RpcError> {
    let internal = flag(data, "internal")?;
    let label = member(data, "label");
    if internal && label.is_some() {
        return Err(invalid("Internal addresses should not have a label"));
    }
    let label = label_from_value(label.unwrap_or(&UniValue::Null))?;
    let add_keypool = flag(data, "keypool")?;
    let no_private_keys = has_flag(ops, flags::DISABLE_PRIVATE_KEYS);
    if add_keypool && !no_private_keys {
        return Err(invalid(
            "Keys can only be imported to the keypool when private keys are disabled",
        ));
    }
    let (mut import, found) = match (member(data, "scriptPubKey"), member(data, "desc")) {
        (Some(_), Some(_)) => {
            return Err(invalid("Both a descriptor and a scriptPubKey should not be provided."));
        }
        (Some(_), None) => script_import(data, p)?,
        (None, Some(_)) => descriptor_import(data, p)?,
        (None, None) => {
            return Err(invalid("Either a descriptor or scriptPubKey must be provided."));
        }
    };
    *warnings = found;
    if no_private_keys && !import.keys.is_empty() {
        return Err(wallet_error(
            "Cannot import private keys to a wallet with private keys disabled",
        ));
    }
    sort_scripts(&mut import.script_pubkeys);
    sort_scripts(&mut import.redeem_scripts);
    if let Some(script) =
        import.script_pubkeys.iter().find(|script| ops.is_mine(script).contains(IsMine::SPENDABLE))
    {
        return Err(wallet_error(format!(
            "The wallet already contains the private key for this address or script (\"{}\")",
            hex(script)
        )));
    }

    let redeem: Vec<&[u8]> = import.redeem_scripts.iter().map(Vec::as_slice).collect();
    ops.import_scripts(&redeem, timestamp)
        .map_err(|_| wallet_error("Error adding script to wallet"))?;
    let birth = Birth::Time(timestamp);
    // Without a key Core has nothing to fail at, also in a wallet that takes none.
    if !import.keys.is_empty() {
        ops.import_keys(&mut import.keys.into_values().map(|key| (key, birth)))
            .map_err(|_| wallet_error("Error adding key to wallet"))?;
    }
    let address_error = |_| wallet_error("Error adding address to wallet");
    let origins: Vec<_> = import.origins.iter().map(|(id, o)| (*id, o.clone())).collect();
    ops.set_key_origins(&origins).map_err(address_error)?;
    let pubkeys: Vec<_> = import
        .ordered
        .iter()
        .filter_map(|id| {
            Some(PubKeyInfo {
                pubkey: import.pubkeys.get(id)?.clone(),
                origin: import.origins.get(id).cloned(),
            })
        })
        .collect();
    ops.import_pubkeys(&pubkeys, add_keypool, internal, timestamp).map_err(address_error)?;
    let scripts: Vec<&[u8]> = import.script_pubkeys.iter().map(Vec::as_slice).collect();
    let label = (!internal).then_some(label);
    ops.import_script_pubkeys(label, &scripts, import.solving, timestamp).map_err(address_error)
}

/// One entry's result. Any failure but a `JSONRPCError` reads as a missing field.
// Core: wallet/rpc/backup.cpp:1455-1465
fn import_result(imported: Result<(), RpcError>, warnings: Vec<String>) -> UniValue {
    let mut result = UniValue::new_object();
    result.push_kv_end("success", imported.is_ok().into());
    if let Err(e) = imported {
        let e = match e {
            e @ RpcError::Json {
                ..
            } => e,
            _ => RpcError::new(RPC_MISC_ERROR, "Missing required fields"),
        };
        result.push_kv_end("error", e.to_object());
    }
    push_warnings(&mut result, warnings);
    result
}

// Core: wallet/rpc/backup.cpp:1558-1677
fn importmulti(ctx: &WalletRpc, request: &JsonRpcRequest) -> Result<UniValue, RpcError> {
    let wallet = wallet_for_request(&*ctx.loader, request)?;
    wallet.sync_with_chain()?;
    ensure_legacy(&*wallet)?;
    let rescan =
        member(param(&request.params, 1), "rescan").map_or(Ok(true), UniValue::get_bool)?;
    let reservation = match rescan {
        true => Some(wallet.reserve_rescan(false).ok_or_else(rescanning)?),
        false => None,
    };
    let requests = get_array(param(&request.params, 0))?;
    let (mut results, now, lowest) = locked(&*wallet, |ops| {
        let mut watch_only = true;
        for data in requests {
            if !flag(data, "watchonly")? {
                watch_only = false;
                break;
            }
        }
        if !watch_only {
            ensure_unlocked(ops)?;
        }
        let tip = last_block(ctx, ops)?;
        let times: Vec<i64> = requests
            .iter()
            .map(|data| import_timestamp(data, tip.mtp))
            .collect::<Result<_, _>>()?;
        let is_light = ctx.chain.scans_for_wallets();
        let mut lowest = scan_limit(ctx, tip.time);
        let mut results = Vec::with_capacity(requests.len());
        for (data, time) in requests.iter().zip(times) {
            let timestamp = time.max(1);
            let mut warnings = Vec::new();
            let imported = import_entry(ops, data, timestamp, &ctx.key_io, &mut warnings);
            if imported.is_ok() && is_light && rescan {
                warnings.push(BACKGROUND_SCAN.into());
            }
            if counts_for_scan(ctx, &imported) {
                lowest = lowest.min(timestamp);
            }
            results.push(import_result(imported, warnings));
        }
        Ok((results, tip.mtp, lowest))
    })?;
    let any = results.iter().any(|result| member(result, "success").is_some_and(UniValue::is_true));
    if let Some(reservation) = reservation.filter(|_| any) {
        rescan_imports(
            &*wallet,
            &*reservation,
            (now, lowest),
            requests,
            &mut results,
            ("key with creation timestamp", "key"),
        )?;
    }
    Ok(UniValue::Arr(results))
}

#[cfg(test)]
mod tests;
