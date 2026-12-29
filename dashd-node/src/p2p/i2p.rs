//! `-i2pacceptincoming` (P8c): the persistent I2P session's private key file.

use std::path::PathBuf;
use std::sync::Arc;

use dash_args::ArgsManager;
use dash_p2p::i2p::KeyFile;

use super::tor::write_private;
use crate::InitFailure;
use crate::init::consts::DEFAULT_I2P_ACCEPT_INCOMING;

/// The file in the network's data directory. Its bytes go to and from the SAM proxy unchanged,
/// as in Core, so `dash-coreimport`'s `I2pPrivateKey` codec, which reads the same bytes, would
/// add nothing here.
// Core: net.cpp:4054
const I2P_KEY_FILE: &str = "i2p_private_key";

struct NodeKeyFile(PathBuf);

impl KeyFile for NodeKeyFile {
    fn read(&self) -> Option<Vec<u8>> {
        std::fs::read(&self.0).ok()
    }

    fn write(&self, key: &[u8]) -> bool {
        write_private(&self.0, key).is_ok()
    }

    fn path(&self) -> String {
        self.0.display().to_string()
    }
}

/// The key file when `-i2pacceptincoming` is on; the connection manager uses it only with an
/// I2P proxy.
// Core: init.cpp:2776
pub(super) fn key_file(args: &ArgsManager) -> Result<Option<Arc<dyn KeyFile>>, InitFailure> {
    if !args.get_bool_arg("-i2pacceptincoming", DEFAULT_I2P_ACCEPT_INCOMING)? {
        return Ok(None);
    }
    Ok(Some(Arc::new(NodeKeyFile(args.get_data_dir_net()?.join(I2P_KEY_FILE)))))
}
