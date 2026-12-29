//! A signing device behind the command of `-signer` (`external_signer.cpp`, and
//! `common/run_command.cpp` with the parts of `util/subprocess.hpp` it uses).
//!
//! An `Err` text is the `what()` of the exception Core throws.

use std::io::{self, Write};
use std::process::{Command, ExitStatus, Stdio};

use dash_args::univalue::SettingsValue as UniValue;
use dash_signing::descriptor::KeyOrigin;
use dash_signing::message::encode_base64;
use dash_signing::psbt::Psbt;
use dash_signing::script::parse_hex;

// Core: wallet/wallet.cpp:397
pub(crate) const SIGNER_WITH_KEYS: &str =
    "Private keys must be disabled when using an external signer";
// Core: wallet/wallet.cpp:411
pub(crate) const SIGNER_WITHOUT_DESCRIPTORS: &str =
    "Descriptor support must be enabled when using an external signer";

/// `RunCommandParseJSON`: runs `command`, split at every space and tab and without a shell, with
/// `input` on its standard input, and reads the first line it prints as JSON.
// Core: common/run_command.cpp:18
pub fn run_command_parse_json(command: &str, input: &str) -> Result<UniValue, String> {
    if command.is_empty() {
        return Ok(UniValue::Null);
    }
    let mut args = command.split([' ', '\t']);
    let mut child = Command::new(args.next().expect("split gives one part at least"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("execve failed: {}", errno_text(&e)))?;
    let mut stdin = child.stdin.take().expect("piped");
    // The command may print before it has read everything.
    let output = std::thread::scope(|scope| {
        let write = scope.spawn(move || match stdin.write_all(input.as_bytes()) {
            Err(e) if e.kind() != io::ErrorKind::BrokenPipe => {
                Err(format!("fwrite error: {}", errno_text(&e)))
            }
            _ => Ok(()),
        });
        let output = child.wait_with_output();
        write.join().expect("the writer does not panic")?;
        output.map_err(|e| format!("waitpid failed: {}", errno_text(&e)))
    })?;
    let code = exit_code(output.status);
    if code != 0 {
        return Err(format!(
            "RunCommandParseJSON error: process({command}) returned {code}: {}\n",
            String::from_utf8_lossy(first_line(&output.stderr))
        ));
    }
    let result = first_line(&output.stdout);
    UniValue::read(result)
        .ok_or_else(|| format!("Unable to parse JSON: {}", String::from_utf8_lossy(result)))
}

fn first_line(text: &[u8]) -> &[u8] {
    text.split(|&b| b == b'\n').next().unwrap_or_default()
}

/// `strerror`. Rust shows it with ` (os error N)` behind it.
fn errno_text(e: &io::Error) -> String {
    let text = e.to_string();
    match text.rfind(" (os error ") {
        Some(end) => text[..end].to_owned(),
        None => text,
    }
}

/// `Popen::wait`: the exit code, or the number of the signal that ended the process.
// Core: util/subprocess.hpp:1406
fn exit_code(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    if let Some(signal) = std::os::unix::process::ExitStatusExt::signal(&status) {
        return signal;
    }
    status.code().unwrap_or(255)
}

/// `UniValue::find_value`: null for what is not an object too.
fn find<'a>(value: &'a UniValue, key: &str) -> &'a UniValue {
    match value {
        UniValue::Obj(entries) => {
            entries.iter().find(|(k, _)| k == key).map_or(&UniValue::Null, |(_, v)| v)
        }
        _ => &UniValue::Null,
    }
}

/// `ExternalSigner`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalSigner {
    command: String,
    chain: String,
    /// The master key's fingerprint, as the device gave it.
    pub fingerprint: String,
    pub name: String,
}

/// Why [`ExternalSigner::sign_transaction`] did not sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignError {
    /// It returned false: Core logs the text and answers `EXTERNAL_SIGNER_FAILED`.
    Refused(String),
    /// The command failed: Core throws the text.
    Command(String),
}

impl ExternalSigner {
    /// `Enumerate`: the devices `<command> enumerate` lists.
    // Core: external_signer.cpp:26
    pub fn enumerate(command: &str, chain: &str) -> Result<Vec<ExternalSigner>, String> {
        let result = run_command_parse_json(&format!("{command} enumerate"), "")?;
        let UniValue::Arr(listed) = result else {
            return Err(format!(
                "'{command}' received invalid response, expected array of signers"
            ));
        };
        let mut signers: Vec<ExternalSigner> = Vec::new();
        for signer in &listed {
            match find(signer, "error") {
                UniValue::Null => {}
                UniValue::Str(error) => return Err(format!("'{command}' error: {error}")),
                _ => return Err(format!("'{command}' error")),
            }
            let fingerprint = find(signer, "fingerprint");
            if fingerprint.is_null() {
                return Err(format!(
                    "'{command}' received invalid response, missing signer fingerprint"
                ));
            }
            let fingerprint = fingerprint.get_str().map_err(|e| e.0)?;
            // Core stops at the first fingerprint it has seen, it does not skip it.
            if signers.iter().any(|known| known.fingerprint == fingerprint) {
                break;
            }
            let name = match find(signer, "model") {
                UniValue::Str(model) => model.clone(),
                _ => String::new(),
            };
            signers.push(ExternalSigner {
                command: command.to_owned(),
                chain: chain.to_owned(),
                fingerprint: fingerprint.to_owned(),
                name,
            });
        }
        Ok(signers)
    }

    /// `GetExternalSigner`: the one device that is connected. `command` is `-signer`.
    // Core: wallet/external_signer_scriptpubkeyman.cpp:43
    pub fn connected(command: &str, chain: &str) -> Result<ExternalSigner, String> {
        if command.is_empty() {
            return Err("GetExternalSigner: restart dashd with -signer=<cmd>".into());
        }
        let mut signers = ExternalSigner::enumerate(command, chain)?;
        if signers.len() > 1 {
            return Err("GetExternalSigner: More than one external signer found. Please connect \
                        only one at a time."
                .into());
        }
        signers.pop().ok_or_else(|| "GetExternalSigner: No external signers found".into())
    }

    /// The command line up to the subcommand.
    fn run(&self, stdin_flag: &str, rest: &str, input: &str) -> Result<UniValue, String> {
        let ExternalSigner {
            command,
            chain,
            fingerprint,
            ..
        } = self;
        run_command_parse_json(
            &format!("{command}{stdin_flag} --fingerprint {fingerprint} --chain {chain}{rest}"),
            input,
        )
    }

    /// `DisplayAddress`: shows the address of `descriptor` on the device.
    // Core: external_signer.cpp:68
    pub fn display_address(&self, descriptor: &str) -> Result<UniValue, String> {
        self.run("", &format!(" displayaddress --desc {descriptor}"), "")
    }

    /// `GetDescriptors`: the device's receive and change descriptors of a BIP44 account, checked as
    /// `SetupDescriptorScriptPubKeyMans` does: the text and whether it is for change.
    // Core: external_signer.cpp:73, wallet/wallet.cpp:4485
    pub fn descriptors(&self, account: i32) -> Result<Vec<(String, bool)>, String> {
        let unexpected = || "SetupDescriptorScriptPubKeyMans: Unexpected result".to_owned();
        let result = self.run("", &format!(" getdescriptors --account {account}"), "")?;
        let mut descriptors = Vec::new();
        for (key, internal) in [("receive", false), ("internal", true)] {
            let UniValue::Arr(texts) = find(&result, key) else {
                return Err(unexpected());
            };
            descriptors.extend(texts.iter().map(|t| (t.get_val_str().to_owned(), internal)));
        }
        Ok(descriptors)
    }

    /// `SignTransaction`: `psbt` with the device's signatures.
    // Core: external_signer.cpp:78
    pub fn sign_transaction(&self, psbt: &Psbt) -> Result<Psbt, SignError> {
        let fingerprint = parse_hex(&self.fingerprint);
        let base64 = encode_base64(&psbt.to_bytes());
        let ours = |origin: &KeyOrigin| Some(&origin.fingerprint[..]) == fingerprint.as_deref();
        if !psbt.inputs.iter().any(|input| input.hd_keypaths.values().any(ours)) {
            return Err(SignError::Refused(format!(
                "Signer fingerprint {} does not match any of the inputs:\n{base64}",
                self.fingerprint
            )));
        }
        let result =
            self.run(" --stdin", "", &format!("signtx {base64}")).map_err(SignError::Command)?;
        if let UniValue::Str(error) = find(&result, "error") {
            return Err(SignError::Refused(error.clone()));
        }
        let UniValue::Str(signed) = find(&result, "psbt") else {
            return Err(SignError::Refused("Unexpected result from signer".into()));
        };
        Psbt::from_base64(signed).map_err(|e| SignError::Refused(format!("TX decode failed {e}")))
    }
}

#[cfg(all(test, unix))]
mod tests;
