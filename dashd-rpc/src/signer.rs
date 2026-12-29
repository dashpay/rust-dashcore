//! `enumeratesigners` (`rpc/external_signer.cpp`).

use crate::UniValue;
use crate::protocol::{RPC_MISC_ERROR, RpcError};
use crate::server::{Command, RpcServer};

/// A signing device: the master key's fingerprint and the device's name.
pub type Signer = (String, String);

/// Registers `enumeratesigners` on `server`. `command` is `-signer`, which `enumerate` asks for
/// its devices.
pub fn register_signer_commands(
    server: &RpcServer,
    command: String,
    enumerate: impl Fn(&str) -> Result<Vec<Signer>, String> + Send + Sync + 'static,
) {
    server.append_command(Command::new("enumeratesigners", move |_| {
        enumeratesigners(&command, &enumerate)
    }));
}

// Core: rpc/external_signer.cpp:24
fn enumeratesigners(
    command: &str,
    enumerate: &dyn Fn(&str) -> Result<Vec<Signer>, String>,
) -> Result<UniValue, RpcError> {
    if command.is_empty() {
        return Err(RpcError::new(RPC_MISC_ERROR, "Error: restart dashd with -signer=<cmd>"));
    }
    let mut signers = UniValue::new_array();
    for (fingerprint, name) in enumerate(command).map_err(|e| RpcError::new(RPC_MISC_ERROR, e))? {
        let mut signer = UniValue::new_object();
        signer.push_kv_end("fingerprint", fingerprint.into());
        signer.push_kv_end("name", name.into());
        signers.push_back(signer);
    }
    let mut result = UniValue::new_object();
    result.push_kv_end("signers", signers);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumeratesigners_lists_the_devices_or_gives_the_error() {
        let two =
            |_: &str| Ok(vec![("0a".to_owned(), "x".to_owned()), ("0b".to_owned(), String::new())]);
        assert_eq!(
            enumeratesigners("cmd", &two).expect("listed").write(),
            r#"{"signers":[{"fingerprint":"0a","name":"x"},{"fingerprint":"0b","name":""}]}"#
        );
        for (command, text) in
            [("", "Error: restart dashd with -signer=<cmd>"), ("cmd", "'cmd' error")]
        {
            let failed = |command: &str| Err(format!("'{command}' error"));
            let error = enumeratesigners(command, &failed).unwrap_err();
            assert_eq!(error, RpcError::new(RPC_MISC_ERROR, text));
        }
    }
}
