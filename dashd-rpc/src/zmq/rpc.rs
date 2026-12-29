//! `getzmqnotifications` (`zmqrpc.cpp`).

use std::sync::{Arc, OnceLock};

use super::notify::NotificationInterface;
use crate::UniValue;
use crate::server::{Command, RpcServer};

/// Registers `getzmqnotifications` on `server`: `{type, address, hwm}` for each notifier of the
/// interface `active` holds, in list order, or `[]` while it holds none.
// Core: v24.0.3 src/zmq/zmqrpc.cpp:21-70
pub fn register_zmq_commands(
    server: &RpcServer,
    active: Arc<OnceLock<Arc<NotificationInterface>>>,
) {
    server.append_command(Command::new("getzmqnotifications", move |_| {
        let mut result = UniValue::new_array();
        for notifier in active.get().map(|interface| interface.notifiers()).unwrap_or_default() {
            let mut o = UniValue::new_object();
            o.push_kv_end("type", format!("pub{}", notifier.kind().topic()).into());
            o.push_kv_end("address", notifier.address().into());
            o.push_kv_end("hwm", i64::from(notifier.hwm()).into());
            result.push_back(o);
        }
        Ok(result)
    }));
}
