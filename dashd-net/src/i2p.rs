//! Core's `ThreadI2PAcceptIncoming` (P8c): accepts I2P peers on the persistent SAM session and
//! advertises its address while it listens.

use std::sync::Arc;
use std::time::Duration;

use dash_p2p::i2p::Session;
use dash_p2p::local::LocalScore;
use dash_p2p::{Address, NetCore, Permissions, Service, ServiceFlags};
use tokio::sync::watch;

/// The first wait after a failure, and what each further one adds.
const ERR_WAIT_BEGIN: Duration = Duration::from_secs(1);
/// The wait stops growing here.
const ERR_WAIT_CAP: Duration = Duration::from_secs(5 * 60);

/// Accepts on `session` until the core is interrupted or `stop` is set. Each accepted socket
/// goes to [`NetCore::accept`] with no permissions; `refuse_unsynced` is as in
/// [`crate::binds::accept_loop`].
// Core: net.cpp:3756-3802 CConnman::ThreadI2PAcceptIncoming
pub async fn accept_loop(
    core: Arc<NetCore>,
    session: Arc<Session>,
    refuse_unsynced: Arc<dyn Fn() -> bool + Send + Sync>,
    mut stop: watch::Receiver<bool>,
) {
    let interrupted = || core.interrupted();
    let rand = Arc::clone(core.rand());
    let mut err_wait = ERR_WAIT_BEGIN;
    let mut advertising = false;
    let mut me = Service::default();
    while !core.interrupted() {
        let listener = session.listen(&mut me, &*rand, &interrupted).await;
        let accepted = match &listener {
            Some(sock) => {
                if !advertising {
                    core.add_local(me.clone(), LocalScore::Manual);
                    advertising = true;
                }
                session.accept(sock, &interrupted).await
            }
            None => {
                if advertising && me.addr.is_valid() {
                    core.remove_local(&me);
                    advertising = false;
                }
                None
            }
        };
        let (Some(sock), Some(peer)) = (listener, accepted) else {
            tokio::select! {
                biased;
                _ = stop.wait_for(|stopped| *stopped) => {}
                () = tokio::time::sleep(err_wait) => {}
            }
            if err_wait < ERR_WAIT_CAP {
                err_wait += ERR_WAIT_BEGIN;
            }
            continue;
        };
        let addr = Address {
            service: peer,
            services: ServiceFlags::NONE,
            time: 0,
        };
        core.accept(Arc::new(sock), addr, me.clone(), Permissions::NONE, false, &*refuse_unsynced);
        err_wait = ERR_WAIT_BEGIN;
    }
}
