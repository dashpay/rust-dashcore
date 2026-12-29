//! Core's ZMQ notification interface on the node (`init.cpp`, `zmq/`): created at step 6, on V's
//! signals once V runs, drained onto its PUB sockets by one publisher thread, and taken down
//! after the final chainstate flush.
//!
//! The interface reads the active chain as V publishes it, through V's lock-free reader: the
//! listener's block hashes on the signals thread, and the publisher's block positions before it
//! reads the block files. Neither waits on V, and nothing on the signals thread waits on the
//! publisher or a subscriber.

use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;

use dash_args::ArgsManager;
use dash_chain::{ChainReader, IndexAccess as _};
use dash_consensus::BlockId;
use dash_params::ChainSetup;
use dash_primitives::BlockHash;
use dashd_chainstate::chain::{BlockFiles, ValidationInterface, ValidationSignals};
use dashd_rpc::blockchain::BlockReadError;
use dashd_rpc::zmq::{BlockBytes, BlockIndex, Kind, NotificationInterface, PubContext};

use crate::InitFailure;
use crate::chain::zmq_clsig_bytes;
use crate::rpc::{block_pos, not_on_disk};

/// The listener's block hashes: V's reader, once V runs.
#[derive(Default)]
struct ActiveIndex(OnceLock<ChainReader>);

impl BlockIndex for ActiveIndex {
    fn block_hash(&self, id: BlockId) -> Option<BlockHash> {
        self.0.get()?.hash(id)
    }
}

/// The publisher's `ReadBlockFromDisk`: the entry's position as V's reader has it, then the
/// publisher's own reader of V's block files.
struct StoredBlocks {
    reader: ChainReader,
    files: Box<dyn BlockFiles>,
}

impl BlockBytes for StoredBlocks {
    // Core: v24.0.3 src/node/blockstorage.cpp:833-846 ReadBlockFromDisk(pindex)
    fn read_block_bytes(&self, hash: &BlockHash) -> Result<Vec<u8>, BlockReadError> {
        let entry = self.reader.lookup(hash).and_then(|id| self.reader.entry(id));
        let entry = entry.ok_or(BlockReadError::NotFound)?;
        self.files.read_block_bytes(block_pos(&entry), hash).map_err(not_on_disk)
    }
}

/// `g_zmq_notification_interface` with its context and, once V runs, its registration and
/// publisher thread. Dropping it is Core's unregister and `reset()`.
pub(crate) struct NodeZmq {
    ctx: Arc<PubContext>,
    interface: Arc<NotificationInterface>,
    index: Arc<ActiveIndex>,
    registered: Option<(ValidationSignals, Arc<dyn ValidationInterface>)>,
    publisher: Option<JoinHandle<()>>,
}

impl NodeZmq {
    /// Core's `CZMQNotificationInterface::Create()` at step 6, after the `-externalip` checks:
    /// `None` without a `-zmqpub<type>` address, when the context does not start, or when a
    /// notifier does not bind, and init goes on. The interface is set in `active` for
    /// `getzmqnotifications`.
    ///
    /// # Errors
    ///
    /// `GetArg`'s exception for an array or object setting.
    // Core: v24.0.3 src/init.cpp:1952-1957; src/zmq/zmqnotificationinterface.cpp:43-123
    pub(crate) fn create(
        args: &ArgsManager,
        params: &ChainSetup,
        active: &OnceLock<Arc<NotificationInterface>>,
    ) -> Result<Option<NodeZmq>, InitFailure> {
        let mut configured = false;
        for kind in Kind::ALL {
            configured |= !args.get_args(&format!("-zmqpub{}", kind.topic()))?.is_empty();
        }
        if !configured {
            return Ok(None);
        }
        let ctx = match PubContext::start() {
            Ok(ctx) => Arc::new(ctx),
            Err(e) => {
                tracing::debug!(target: "zmq", "Error: Unable to initialize context, msg: {e}");
                return Ok(None);
            }
        };
        let index = Arc::new(ActiveIndex::default());
        let clsig = zmq_clsig_bytes(params.clone());
        let Some(interface) = NotificationInterface::create(args, &ctx, index.clone(), clsig)?
        else {
            return Ok(None);
        };
        let interface = Arc::new(interface);
        let _ = active.set(Arc::clone(&interface));
        Ok(Some(NodeZmq {
            ctx,
            interface,
            index,
            registered: None,
            publisher: None,
        }))
    }

    /// `RegisterValidationInterface` on V's `signals`, which run once V has loaded, and the
    /// publisher thread over V's `reader` and the block files `files`.
    ///
    /// # Errors
    ///
    /// The publisher thread does not start.
    pub(crate) fn start(
        &mut self,
        signals: &ValidationSignals,
        reader: &ChainReader,
        files: Box<dyn BlockFiles>,
    ) -> Result<(), InitFailure> {
        let _ = self.index.0.set(reader.clone());
        let blocks = StoredBlocks {
            reader: reader.clone(),
            files,
        };
        let interface = Arc::clone(&self.interface);
        let sink = Arc::clone(&self.ctx);
        let publisher = std::thread::Builder::new()
            .name("zmqnotify".into())
            .spawn(move || interface.run(&*sink, &blocks))
            .map_err(|e| InitFailure::Exception(e.to_string()))?;
        self.publisher = Some(publisher);
        let listener: Arc<dyn ValidationInterface> = self.interface.clone();
        signals.register(Arc::clone(&listener));
        self.registered = Some((signals.clone(), listener));
        Ok(())
    }
}

/// `UnregisterValidationInterface`, then the interface's `Shutdown`: the publisher sends what was
/// queued before the unregister and ends, then the context closes every socket.
// Core: v24.0.3 src/init.cpp:471-476; src/zmq/zmqnotificationinterface.cpp:29-32, :129-142
impl Drop for NodeZmq {
    fn drop(&mut self) {
        if let Some((signals, listener)) = self.registered.take() {
            signals.unregister(&listener);
        }
        self.interface.stop();
        if let Some(publisher) = self.publisher.take() {
            let _ = publisher.join();
        }
        self.ctx.stop();
    }
}

#[cfg(test)]
impl NodeZmq {
    /// The drops of the socket bound at `address`, through a share of it.
    pub(crate) fn drops(&self, address: &str) -> dashd_rpc::zmq::Drops {
        let share = self.ctx.bind(address, 0).expect("bound at step 6");
        let drops = share.drops();
        self.ctx.release(share);
        drops
    }

    /// The listener registered on V's signals.
    pub(crate) fn listener(&self) -> Arc<dyn ValidationInterface> {
        self.interface.clone()
    }
}
