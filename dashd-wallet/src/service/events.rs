use std::sync::{Arc, Mutex};
use std::thread::{Builder, JoinHandle};

use dashd_wallet_api::{Handler, WalletChain, WalletError};

use crate::inbox::{InboxId, Inboxes};
use crate::wallet::LoadedWallet;
use crate::{Result, lock};

/// The chain's events for the wallets. There is a thread and a registration with the chain while a
/// wallet is attached, and none otherwise.
pub(super) struct Events {
    pub inboxes: Arc<Inboxes>,
    chain: Arc<dyn WalletChain>,
    /// Taken by no thread that has a wallet's lock or tells a listener something.
    running: Mutex<Running>,
}

#[derive(Default)]
struct Running {
    wallets: usize,
    parts: Option<(Box<dyn Handler>, JoinHandle<()>)>,
}

/// A wallet's inbox, for as long as this lives.
pub(super) struct Attached {
    events: Arc<Events>,
    id: InboxId,
}

impl Events {
    pub fn new(chain: Arc<dyn WalletChain>) -> Arc<Events> {
        Arc::new(Events {
            inboxes: Arc::default(),
            chain,
            running: Mutex::default(),
        })
    }

    /// Keeps every event from here on for `wallet`, whose load applies them.
    pub fn attach(self: &Arc<Self>, wallet: &Arc<LoadedWallet>) -> Result<Attached> {
        let mut running = lock(&self.running);
        let thread = match running.parts {
            Some(_) => None,
            None => Some(self.start()?),
        };
        let id = self.inboxes.attach(Arc::clone(wallet) as _);
        wallet.set_inbox(Arc::clone(&self.inboxes), id);
        if let Some(thread) = thread {
            let sink = self.inboxes.sink(None);
            running.parts = Some((self.chain.handle_notifications(sink), thread));
        }
        running.wallets += 1;
        Ok(Attached {
            events: Arc::clone(self),
            id,
        })
    }

    fn start(&self) -> Result<JoinHandle<()>> {
        self.inboxes.start();
        let inboxes = Arc::clone(&self.inboxes);
        Builder::new()
            .name("dashd-wallet".into())
            .spawn(move || inboxes.run())
            .map_err(|e| WalletError::Wallet(format!("The wallets have no thread: {e}")))
    }

    #[cfg(test)]
    pub fn is_running(&self) -> bool {
        lock(&self.running).parts.is_some()
    }
}

impl Attached {
    pub fn id(&self) -> InboxId {
        self.id
    }
}

impl Drop for Attached {
    fn drop(&mut self) {
        self.events.inboxes.detach(self.id);
        let mut running = lock(&self.events.running);
        running.wallets -= 1;
        if running.wallets == 0
            && let Some((handler, thread)) = running.parts.take()
        {
            handler.disconnect();
            self.events.inboxes.stop();
            if thread.join().is_err() {
                tracing::error!("the wallets' thread panicked");
            }
        }
    }
}
