//! `rdash-cli tx`: Core's `dash-tx` (src/bitcoin-tx.cpp), which creates, changes, signs and
//! prints a transaction without a node.

use std::collections::BTreeMap;
use std::io::{self, Read as _};

use dash_args::ArgsManager;
use dash_args::args::help_requested;
use dash_args::crashinfo::crash_info_str_from_serialized;
use dash_args::options::Program;
use dash_args::strencodings::{DEFAULT_TRIM_PATTERN, format_paragraph, trim_string};
use dash_args::univalue::{RuntimeError, SettingsValue as UniValue, ValueType};
use dash_consensus::coins::is_unspendable;
use dash_consensus::hash::hash160;
use dash_consensus::primitives::{
    OutPoint, Transaction, TxHash, TxIn, TxOut, TxType, decode_tx_exact,
};
use dash_consensus::script::interpreter::{
    MAX_PUBKEYS_PER_MULTISIG, MAX_SCRIPT_ELEMENT_SIZE, MAX_SCRIPT_SIZE,
};
use dash_consensus::script::opcodes::{
    OP_1NEGATE, OP_CHECKDATASIGVERIFY, OP_CHECKMULTISIG, OP_CHECKSIG, OP_NOP, OP_RESERVED,
    OP_RETURN, op_name,
};
use dash_consensus::script::{
    PubKeyRef, SIGHASH_ALL, SIGHASH_ANYONECANPAY, SIGHASH_NONE, SIGHASH_SINGLE, ScriptNum,
    is_pay_to_script_hash, push_data,
};
use dash_consensus::{BlsCtx, CoreSerialize as _, Tx, money_range};
use dash_governance::strings::{is_hex, parse_fixed_point, parse_hash_str, parse_hex};
use dash_params::{ChainOption, ChainParamsBuilder, Network, Release};
use dash_types::Numeric as _;
use dashd_mining::options::parse_money;
use dashd_rpc::core_write::{TxJsonParams, TxVerbosity, script_to_asm_str, tx_to_univ};
use dashd_rpc::key_io::{Destination, KeyIoParams, decode_destination, decode_secret};
use dashd_rpc::sign::{
    Creator, FillableSigningProvider, data_from_transaction, produce_signature, update_input,
};

use crate::cli::{
    EXIT_FAILURE, EXIT_SUCCESS, is_switch_char, license_info, report_exception, write_stderr,
    write_stdout, write_stdout_bytes,
};
use crate::{CLIENT_VERSION, PACKAGE_NAME};

/// Core: `g_exe_file_basename`.
const EXE_FILE_BASE_NAME: &str = "dash-tx";
/// Core: `TX_MAX_STANDARD_VERSION`.
const TX_MAX_STANDARD_VERSION: i64 = 3;
/// `MutateTxAddInput`'s `maxVout`: `MaxBlockSize() / minTxOutSz`.
const MAX_VOUT: i64 = 2_000_000 / 9;

/// A `std::runtime_error`'s text.
type Result<T> = std::result::Result<T, String>;

/// The registers `load` and `set` fill and `sign` reads. They may hold secret keys.
type Registers = BTreeMap<String, UniValue>;

/// Core's `CMutableTransaction`.
struct Draft {
    version: i16,
    tx_type: TxType,
    inputs: Vec<TxIn>,
    outputs: Vec<TxOut>,
    lock_time: u32,
    extra_payload: Vec<u8>,
}

impl Draft {
    /// An empty transaction (`CTransaction::CURRENT_VERSION`).
    fn new() -> Self {
        Draft {
            version: 2,
            tx_type: TxType::new(0),
            inputs: Vec::new(),
            outputs: Vec::new(),
            lock_time: 0,
            extra_payload: Vec::new(),
        }
    }

    fn from_raw(tx: Transaction) -> Self {
        Draft {
            version: tx.version(),
            tx_type: tx.tx_type(),
            inputs: tx.inputs().clone(),
            outputs: tx.outputs().clone(),
            lock_time: tx.lock_time(),
            extra_payload: tx.extra_payload().clone(),
        }
    }

    fn to_raw(&self) -> Transaction {
        Transaction::new(
            self.version,
            self.tx_type,
            self.inputs.clone(),
            self.outputs.clone(),
            self.lock_time,
            self.extra_payload.clone(),
        )
    }

    fn add_output(&mut self, value: i64, script: Vec<u8>) {
        self.outputs.push(TxOut::from_duffs(value, script.into()));
    }

    // Core: bitcoin-tx.cpp MutateTx
    fn mutate(
        &mut self,
        command: &str,
        value: &str,
        registers: &mut Registers,
        key_io: &KeyIoParams,
    ) -> Result<()> {
        match command {
            "nversion" => self.set_version(value),
            "locktime" => self.set_lock_time(value),
            "delin" => self.delete_input(value),
            "in" => self.add_input(value),
            "delout" => self.delete_output(value),
            "outaddr" => self.add_out_addr(value, key_io),
            "outpubkey" => self.add_out_pubkey(value),
            "outmultisig" => self.add_out_multisig(value),
            "outscript" => self.add_out_script(value),
            "outdata" => self.add_out_data(value),
            "sign" => self.sign(value, registers, key_io),
            "load" => register_load(value, registers),
            "set" => register_set(value, registers),
            _ => Err("unknown command".into()),
        }
    }

    fn set_version(&mut self, arg: &str) -> Result<()> {
        self.version = parse_int64(arg)
            .filter(|v| (1..=TX_MAX_STANDARD_VERSION).contains(v))
            .and_then(|v| i16::try_from(v).ok())
            .ok_or_else(|| format!("Invalid TX version requested: '{arg}'"))?;
        Ok(())
    }

    fn set_lock_time(&mut self, arg: &str) -> Result<()> {
        self.lock_time = parse_int64(arg)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| format!("Invalid TX locktime requested: '{arg}'"))?;
        Ok(())
    }

    fn add_input(&mut self, arg: &str) -> Result<()> {
        let parts: Vec<&str> = arg.split(':').collect();
        let [txid, vout, rest @ ..] = parts.as_slice() else {
            return Err("TX input missing separator".into());
        };
        let txid = parse_hash_str(txid.as_bytes()).ok_or("invalid TX input txid")?;
        let vout = parse_int64(vout)
            .filter(|v| (0..=MAX_VOUT).contains(v))
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| format!("invalid TX input vout '{vout}'"))?;
        let sequence = match rest.first() {
            Some(sequence) => trim_and_parse(sequence, "invalid TX sequence id")?,
            None => u32::MAX,
        };
        let prevout = OutPoint::new(TxHash::from_lendian(txid), vout);
        self.inputs.push(TxIn::new(prevout, Vec::new().into(), sequence));
        Ok(())
    }

    fn add_out_addr(&mut self, arg: &str, key_io: &KeyIoParams) -> Result<()> {
        let parts: Vec<&str> = arg.split(':').collect();
        let &[value, address] = parts.as_slice() else {
            return Err("TX output missing or too many separators".into());
        };
        let value = extract_value(value)?;
        let dest = decode_destination(address, key_io).ok_or("invalid TX output address")?;
        self.add_output(value, dest.script());
        Ok(())
    }

    fn add_out_pubkey(&mut self, arg: &str) -> Result<()> {
        let parts: Vec<&str> = arg.split(':').collect();
        if !(2..=3).contains(&parts.len()) {
            return Err("TX output missing or too many separators".into());
        }
        let value = extract_value(parts[0])?;
        let mut script = Vec::new();
        push_data(&mut script, &parse_pubkey(parts[1])?);
        script.push(OP_CHECKSIG);
        if parts.get(2).is_some_and(|flags| flags.contains('S')) {
            script = p2sh(&script);
        }
        self.add_output(value, script);
        Ok(())
    }

    fn add_out_multisig(&mut self, arg: &str) -> Result<()> {
        let parts: Vec<&str> = arg.split(':').collect();
        if parts.len() < 3 {
            return Err("Not enough multisig parameters".into());
        }
        let value = extract_value(parts[0])?;
        let required: u32 = trim_and_parse(parts[1], "invalid multisig required number")?;
        let total: u32 = trim_and_parse(parts[2], "invalid multisig total number")?;
        // Core adds in `uint32_t`, so the largest totals wrap and fail the next check instead.
        if parts.len() < total.wrapping_add(3) as usize {
            return Err("incorrect number of multisig pubkeys".into());
        }
        let allowed = 1..=MAX_PUBKEYS_PER_MULTISIG as u32;
        if !allowed.contains(&required) || !allowed.contains(&total) || total < required {
            return Err(format!(
                "multisig parameter mismatch. Required {required} of {total}signatures."
            ));
        }
        let (keys, flags) = parts[3..].split_at(total as usize);
        let keys = keys.iter().map(|key| parse_pubkey(key)).collect::<Result<Vec<_>>>()?;
        let script_hash = match flags {
            [] => false,
            [flags] => flags.contains('S'),
            _ => return Err("Too many parameters".into()),
        };

        // `GetScriptForMultisig`
        let mut script = Vec::new();
        push_int64(&mut script, required.into());
        for key in &keys {
            push_data(&mut script, key);
        }
        push_int64(&mut script, total.into());
        script.push(OP_CHECKMULTISIG);
        if script_hash {
            script = checked_p2sh(&script)?;
        }
        self.add_output(value, script);
        Ok(())
    }

    fn add_out_data(&mut self, arg: &str) -> Result<()> {
        let (value, data) = match arg.split_once(':') {
            Some(("", _)) => return Err("TX output value not specified".into()),
            Some((value, data)) => (extract_value(value)?, data),
            None => (0, arg),
        };
        if !is_hex(data.as_bytes()) {
            return Err("invalid TX output data".into());
        }
        let mut script = vec![OP_RETURN];
        push_data(&mut script, &parse_hex(data.as_bytes()));
        self.add_output(value, script);
        Ok(())
    }

    fn add_out_script(&mut self, arg: &str) -> Result<()> {
        let parts: Vec<&str> = arg.split(':').collect();
        if parts.len() < 2 {
            return Err("TX output missing separator".into());
        }
        let value = extract_value(parts[0])?;
        let mut script = parse_script(parts[1])?;
        if script.len() > MAX_SCRIPT_SIZE {
            return Err(format!("script exceeds size limit: {} > {MAX_SCRIPT_SIZE}", script.len()));
        }
        // A fourth part turns the flags off, as in Core.
        if parts.len() == 3 && parts[2].contains('S') {
            script = checked_p2sh(&script)?;
        }
        self.add_output(value, script);
        Ok(())
    }

    fn delete_input(&mut self, arg: &str) -> Result<()> {
        let i = parse_index(arg, self.inputs.len())
            .ok_or_else(|| format!("Invalid TX input index '{arg}'"))?;
        self.inputs.remove(i);
        Ok(())
    }

    fn delete_output(&mut self, arg: &str) -> Result<()> {
        let i = parse_index(arg, self.outputs.len())
            .ok_or_else(|| format!("Invalid TX output index '{arg}'"))?;
        self.outputs.remove(i);
        Ok(())
    }

    /// Signs what the `privatekeys` register's keys can sign of the outputs in `prevtxs`.
    // Core: bitcoin-tx.cpp MutateTxSign
    fn sign(&mut self, flags: &str, registers: &Registers, key_io: &KeyIoParams) -> Result<()> {
        let hash_type = match flags {
            "" | "ALL" => SIGHASH_ALL,
            "NONE" => SIGHASH_NONE,
            "SINGLE" => SIGHASH_SINGLE,
            "ALL|ANYONECANPAY" => SIGHASH_ALL | SIGHASH_ANYONECANPAY,
            "NONE|ANYONECANPAY" => SIGHASH_NONE | SIGHASH_ANYONECANPAY,
            "SINGLE|ANYONECANPAY" => SIGHASH_SINGLE | SIGHASH_ANYONECANPAY,
            _ => return Err("unknown sighash flag/sign option".into()),
        };

        let mut keystore = FillableSigningProvider::default();
        let keys =
            registers.get("privatekeys").ok_or("privatekeys register variable must be set.")?;
        for key in keys.get_values().unwrap_or_default() {
            let UniValue::Str(key) = key else {
                return Err("privatekey not a std::string".into());
            };
            keystore.add_key(decode_secret(key, key_io).ok_or("privatekey not valid")?);
        }

        // The view's coins: no signature Dash has commits to an amount, so only the scripts.
        let mut coins: BTreeMap<OutPoint, Vec<u8>> = BTreeMap::new();
        let prevtxs = registers.get("prevtxs").ok_or("prevtxs register variable must be set.")?;
        for prevtx in prevtxs.get_values().unwrap_or_default() {
            let UniValue::Obj(prevtx) = prevtx else {
                return Err("expected prevtxs internal object".into());
            };
            let (out, script) = parse_prevtx(prevtx)?;
            if let Some(known) = coins.get(&out).filter(|known| **known != script) {
                return Err(format!(
                    "Previous output scriptPubKey mismatch:\n{}\nvs:\n{}",
                    script_to_asm_str(known, false),
                    script_to_asm_str(&script, false)
                ));
            }
            let field = |name: &str| prevtx.iter().find(|(key, _)| key == name).map(|(_, v)| v);
            if let Some(amount) = field("amount") {
                check_amount(amount)?;
            }
            if is_pay_to_script_hash(&script)
                && let Some(redeem_script) = field("redeemScript")
            {
                keystore.add_cscript(&parse_hex_uv(redeem_script, "redeemScript")?);
            }
            // `AddCoin` drops an unspendable output.
            if !is_unspendable(&script) {
                coins.insert(out, script);
            }
        }

        let mut tx = self.to_raw();
        for i in 0..tx.inputs().len() {
            let Some(script) = coins.get(&tx.inputs()[i].prevout()) else {
                continue;
            };
            let mut data = data_from_transaction(&tx, i, script);
            // SIGHASH_SINGLE needs an output at the input's index.
            if hash_type & !SIGHASH_ANYONECANPAY != SIGHASH_SINGLE || i < tx.outputs().len() {
                let creator = Creator {
                    tx: &tx,
                    n_in: i,
                    hash_type,
                };
                produce_signature(&keystore, &creator, script, &mut data);
            }
            update_input(&mut tx, i, &data);
        }
        *self = Draft::from_raw(tx);
        Ok(())
    }
}

/// The outpoint and script of an entry of the `prevtxs` register.
fn parse_prevtx(prevtx: &[(String, UniValue)]) -> Result<(OutPoint, Vec<u8>)> {
    // `checkObject`
    let field = |name: &str, ty: ValueType| {
        prevtx
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, v)| v)
            .filter(|v| v.value_type() == ty)
            .ok_or("prevtxs internal object typecheck fail")
    };
    let script = field("scriptPubKey", ValueType::Str)?;
    let txid = field("txid", ValueType::Str)?.get_val_str();
    let vout = field("vout", ValueType::Num)?;

    let txid = parse_hash_str(txid.as_bytes())
        .ok_or_else(|| format!("txid must be hexadecimal string (not '{txid}')"))?;
    let vout = vout
        .get_int64()
        .map_err(|e| e.to_string())
        .and_then(|v| i32::try_from(v).map_err(|_| "JSON integer out of range".to_owned()))?;
    let vout = u32::try_from(vout).map_err(|_| "vout cannot be negative")?;
    let script = parse_hex_uv(script, "scriptPubKey")?;
    Ok((OutPoint::new(TxHash::from_lendian(txid), vout), script))
}

/// Core: `AmountFromValue`, for its errors.
fn check_amount(value: &UniValue) -> Result<()> {
    if !value.is_num() && !value.is_str() {
        return Err("Amount is not a number or string".into());
    }
    let amount = parse_fixed_point(value.get_val_str().as_bytes(), 8).ok_or("Invalid amount")?;
    if !money_range(amount) {
        return Err("Amount out of range".into());
    }
    Ok(())
}

/// Core: `ParseHexUV`.
fn parse_hex_uv(value: &UniValue, name: &str) -> Result<Vec<u8>> {
    let hex = value.get_str().unwrap_or_default();
    if !is_hex(hex.as_bytes()) {
        return Err(format!("{name} must be hexadecimal string (not '{hex}')"));
    }
    Ok(parse_hex(hex.as_bytes()))
}

/// Core: `ToIntegral`: digits with an optional `-` for a signed type.
fn to_integral<T: std::str::FromStr>(s: &str) -> Option<T> {
    // `str::parse` also takes a leading `+`.
    if s.starts_with('+') {
        return None;
    }
    s.parse().ok()
}

/// Core: `ParseInt64`: `ToIntegral` after an optional `+`.
fn parse_int64(s: &str) -> Option<i64> {
    match s.strip_prefix('+') {
        Some(rest) if rest.starts_with('-') => None,
        Some(rest) => to_integral(rest),
        None => to_integral(s),
    }
}

/// Core: `TrimAndParse<uint32_t>`.
fn trim_and_parse(s: &str, error: &str) -> Result<u32> {
    to_integral(trim_string(s, DEFAULT_TRIM_PATTERN)).ok_or_else(|| format!("{error} '{s}'"))
}

fn parse_index(s: &str, len: usize) -> Option<usize> {
    parse_int64(s).and_then(|i| usize::try_from(i).ok()).filter(|&i| i < len)
}

/// Core: `ExtractAndValidateValue`.
fn extract_value(s: &str) -> Result<i64> {
    parse_money(s).ok_or_else(|| "invalid TX output value".into())
}

/// `CPubKey(ParseHex(hex))`, which must be `IsFullyValid`.
fn parse_pubkey(hex: &str) -> Result<Vec<u8>> {
    let key = parse_hex(hex.as_bytes());
    let valid = PubKeyRef::new(&key)
        .is_some_and(|k| secp256k1::PublicKey::from_slice(k.as_bytes()).is_ok());
    if !valid {
        return Err("invalid TX output pubkey".into());
    }
    Ok(key)
}

fn p2sh(redeem_script: &[u8]) -> Vec<u8> {
    Destination::ScriptHash(hash160(redeem_script)).script()
}

fn checked_p2sh(redeem_script: &[u8]) -> Result<Vec<u8>> {
    if redeem_script.len() > MAX_SCRIPT_ELEMENT_SIZE {
        return Err(format!(
            "redeemScript exceeds size limit: {} > {MAX_SCRIPT_ELEMENT_SIZE}",
            redeem_script.len()
        ));
    }
    Ok(p2sh(redeem_script))
}

/// `CScript::operator<<(int64_t)`.
fn push_int64(script: &mut Vec<u8>, n: i64) {
    if n == -1 || (1..=16).contains(&n) {
        script.push((n + i64::from(OP_1NEGATE) + 1) as u8);
    } else {
        push_data(script, &ScriptNum::new(n).encode());
    }
}

/// Core: `ParseScript`: numbers, `0x` raw bytes, quoted strings and opcode names.
// Core: core_read.cpp:24-114
fn parse_script(s: &str) -> Result<Vec<u8>> {
    const MAX_NUMBER: i64 = 0xffff_ffff;
    let mut script = Vec::new();
    for word in s.split([' ', '\t', '\n']).filter(|w| !w.is_empty()) {
        let digits = word.strip_prefix('-').unwrap_or(word);
        if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
            let n = to_integral(word).filter(|n| (-MAX_NUMBER..=MAX_NUMBER).contains(n)).ok_or(
                "script parse error: decimal numeric value only allowed in the range \
                 -0xFFFFFFFF...0xFFFFFFFF",
            )?;
            push_int64(&mut script, n);
        } else if let Some(hex) = word.strip_prefix("0x").filter(|hex| is_hex(hex.as_bytes())) {
            script.extend_from_slice(&parse_hex(hex.as_bytes()));
        } else if word.len() >= 2 && word.starts_with('\'') && word.ends_with('\'') {
            push_data(&mut script, &word.as_bytes()[1..word.len() - 1]);
        } else {
            script.push(opcode(word).ok_or("script parse error: unknown opcode")?);
        }
    }
    Ok(script)
}

/// The opcode `ParseScript` names `word`, with or without its `OP_`.
fn opcode(word: &str) -> Option<u8> {
    std::iter::once(OP_RESERVED).chain(OP_NOP..=OP_CHECKDATASIGVERIFY).find(|&op| {
        let name = op_name(op);
        name != "OP_UNKNOWN" && (name == word || name.strip_prefix("OP_") == Some(word))
    })
}

/// `NAME:VALUE`, neither of them empty.
fn split_register(arg: &str) -> Option<(&str, &str)> {
    arg.split_once(':').filter(|(name, value)| !name.is_empty() && !value.is_empty())
}

/// Core: `RegisterSetJson`.
fn register_set_json(name: &str, json: &[u8], registers: &mut Registers) -> Result<()> {
    let value = UniValue::read(json).ok_or_else(|| format!("Cannot parse JSON for key {name}"))?;
    registers.insert(name.to_owned(), value);
    Ok(())
}

/// Core: `RegisterSet`.
fn register_set(arg: &str, registers: &mut Registers) -> Result<()> {
    let (name, json) = split_register(arg).ok_or("Register input requires NAME:VALUE")?;
    register_set_json(name, json.as_bytes(), registers)
}

/// Core: `RegisterLoad`.
fn register_load(arg: &str, registers: &mut Registers) -> Result<()> {
    let (name, path) = split_register(arg).ok_or("Register load requires NAME:FILENAME")?;
    let mut file = std::fs::File::open(path).map_err(|_| format!("Cannot open file {path}"))?;
    let mut json = Vec::new();
    file.read_to_end(&mut json).map_err(|_| format!("Error reading file {path}"))?;
    register_set_json(name, &json, registers)
}

/// The parts of `Params()` that addresses, keys and the JSON output depend on.
fn key_io_params(
    args: &ArgsManager,
    chain: &str,
) -> std::result::Result<KeyIoParams, RuntimeError> {
    args.select_base_params(chain)?;
    let network = Network::from_network_id(chain)
        .ok_or_else(|| RuntimeError(format!("CreateChainParams: Unknown chain {chain}.")))?;
    let mut builder = ChainParamsBuilder::new(network, Release::V24_0);
    if let Some(name) = args.get_arg_opt("-devnet")? {
        builder = builder.arg(ChainOption::Devnet, name);
    }
    let params = builder.build().map_err(|e| RuntimeError(e.to_string()))?;
    let prefixes = &params.addr_params;
    Ok(KeyIoParams {
        pubkey_address: prefixes.pubkey_addr,
        script_address: prefixes.script_addr,
        secret_key: prefixes.secret_key,
        ext_public_key: prefixes.ext_pubkey,
        ext_secret_key: prefixes.ext_secret,
        platform_hrp: params.platform_hrp.map(str::to_owned),
        secret_memory: &dashd_rpc::KEY_MEMORY,
    })
}

/// Core: `AppInitRawTx`: the chain's parameters, or the exit code when there is nothing to do.
fn app_init(args: &ArgsManager, argv: &[String]) -> std::result::Result<KeyIoParams, i32> {
    let exception = |e: RuntimeError| report_exception(EXE_FILE_BASE_NAME, "AppInitRawTx()", &e);
    Program::DashTx.setup_args(args);
    if let Err(error) = args.parse_parameters(argv) {
        write_stderr(&format!("Error parsing command line arguments: {error}\n"));
        return Err(EXIT_FAILURE);
    }
    if args.is_arg_set("-printcrashinfo") {
        let info = args.get_arg("-printcrashinfo", "").map_err(exception)?;
        let mut out = crash_info_str_from_serialized(EXE_FILE_BASE_NAME, &info);
        out.push(b'\n');
        write_stdout_bytes(&out);
        return Err(EXIT_SUCCESS);
    }
    let key_io =
        args.get_chain_name().and_then(|chain| key_io_params(args, &chain)).map_err(|e| {
            write_stderr(&format!("Error: {e}\n"));
            EXIT_FAILURE
        })?;

    let version = args.is_arg_set("-version");
    if argv.len() < 2 || help_requested(args) || version {
        let mut usage = format!("{PACKAGE_NAME} dash-tx utility version {CLIENT_VERSION}\n");
        if version {
            usage.push_str(&format_paragraph(&license_info(), 79, 0));
        } else {
            usage.push_str(
                "\n\
                 Usage:  dash-tx [options] <hex-tx> [commands]  Update hex-encoded dash transaction\n\
                 or:     dash-tx [options] -create [commands]   Create hex-encoded dash transaction\n\
                 \n",
            );
            usage.push_str(&args.get_help_message().map_err(exception)?);
        }
        write_stdout(&usage);
        if argv.len() < 2 {
            write_stderr("Error: too few parameters\n");
            return Err(EXIT_FAILURE);
        }
        return Err(EXIT_SUCCESS);
    }
    Ok(key_io)
}

/// Core: `OutputTx`: `-json`, `-txid` or the hex.
fn output(args: &ArgsManager, tx: Transaction, key_io: KeyIoParams) -> Result<String> {
    let flag = |name| args.get_bool_arg(name, false).map_err(|e: RuntimeError| e.to_string());
    let tx = Tx::new(tx);
    if flag("-json")? {
        let params = TxJsonParams {
            key_io,
            service: false,
        };
        // No chain sets `bls_legacy_scheme` here, so it keeps its initial value.
        let bls = BlsCtx::LEGACY;
        let json = tx_to_univ(&tx, None, true, None, TxVerbosity::Details, None, &params, bls)
            .map_err(|failed| {
                format!(
                    "Internal bug detected: {}\n{}:{} ({})\n{PACKAGE_NAME} {CLIENT_VERSION}\n\
                     Please report this issue here: {}\n",
                    failed.check,
                    failed.file,
                    failed.line,
                    failed.func,
                    dashd_rpc::BUG_REPORT_URL
                )
            })?;
        return Ok(json.write_pretty(4, 0));
    }
    if flag("-txid")? {
        return Ok(tx.txid().to_string());
    }
    Ok(dash_governance::strings::hex_str(&tx.core_serialize()))
}

/// Core: `CommandLineRawTx`.
fn command_line(args: &ArgsManager, argv: &[String], key_io: KeyIoParams) -> Result<String> {
    // Skip the options; a lone `-` is standard input.
    let mut params = argv
        .iter()
        .skip(1)
        .map(String::as_str)
        .skip_while(|a| is_switch_char(a.chars().next()) && a.len() > 1);
    let create = args.get_bool_arg("-create", false).map_err(|e| e.to_string())?;
    let mut draft = if create {
        Draft::new()
    } else {
        let hex = match params.next() {
            None => return Err("too few parameters".into()),
            Some("-") => {
                let mut hex = Vec::new();
                io::stdin().read_to_end(&mut hex).map_err(|_| "error reading stdin")?;
                trim_string(&String::from_utf8_lossy(&hex), DEFAULT_TRIM_PATTERN).to_owned()
            }
            Some(hex) => hex.to_owned(),
        };
        decode_hex_tx(&hex).ok_or("invalid transaction encoding")?
    };
    let mut registers = Registers::new();
    for param in params {
        let (command, value) = param.split_once('=').unwrap_or((param, ""));
        draft.mutate(command, value, &mut registers, &key_io)?;
    }
    output(args, draft.to_raw(), key_io)
}

/// Core: `DecodeHexTx`.
fn decode_hex_tx(hex: &str) -> Option<Draft> {
    if !is_hex(hex.as_bytes()) {
        return None;
    }
    let tx = decode_tx_exact(&parse_hex(hex.as_bytes())).ok()?.into_value();
    Some(Draft::from_raw(tx.into_raw()))
}

/// The program: `main` of src/bitcoin-tx.cpp. `argv[0]` is the program name.
pub fn main_with(argv: &[String]) -> i32 {
    let args = ArgsManager::new();
    let key_io = match app_init(&args, argv) {
        Ok(key_io) => key_io,
        Err(code) => return code,
    };
    match command_line(&args, argv, key_io) {
        Ok(text) => {
            write_stdout(&format!("{text}\n"));
            EXIT_SUCCESS
        }
        Err(error) => {
            // `what()` is a C string.
            let error = error.split('\0').next().unwrap_or_default();
            write_stderr(&format!("error: {error}\n"));
            EXIT_FAILURE
        }
    }
}
