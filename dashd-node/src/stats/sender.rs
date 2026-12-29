//! Core's `RawSender` (`stats/rawsender.cpp`): UDP datagrams, sent as they come or batched by a
//! thread every `-statsduration` milliseconds.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use dash_netaddr::Service;
use dash_p2p::sock::network_error_string;

use super::lookup_host;
use crate::host::trace_thread;
use crate::logging::Logger;

const DELIMITER: u8 = b'\n';

pub(super) struct RawSender {
    shared: Arc<Shared>,
    /// The queue's thread; `None` with `-statsduration=0`.
    thread: Option<JoinHandle<()>>,
}

struct Shared {
    socket: UdpSocket,
    server: SocketAddr,
    /// `host:port` as given.
    name: String,
    /// The size a batch stays under, in bytes; 0 sends each message alone.
    batch_size: usize,
    logger: Arc<Logger>,
    queue: Mutex<Queue>,
    stopped: Condvar,
    successes: AtomicU64,
    failures: AtomicU64,
}

#[derive(Default)]
pub(super) struct Queue {
    pub batches: VecDeque<Vec<u8>>,
    stop: bool,
}

impl RawSender {
    // Core: v24.0.7 src/stats/rawsender.cpp:14-55
    pub fn new(
        host: &str,
        port: u16,
        batch_size: u64,
        interval_ms: u64,
        logger: Arc<Logger>,
    ) -> Result<RawSender, String> {
        let addr = lookup_host(host).ok_or_else(|| format!("Unable to lookup host {host}"))?;
        if !addr.is_ipv4() && !addr.is_ipv6() {
            return Err(format!("Host {host} on unsupported network"));
        }
        let server = Service::new(addr, port)
            .to_socket_addr()
            .ok_or_else(|| format!("Cannot get socket address for {host}"))?;
        let any = match server {
            SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
            SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        };
        let socket = UdpSocket::bind(any).map_err(|e| {
            format!("Cannot create socket (socket() returned error {})", network_error_string(&e))
        })?;
        let shared = Arc::new(Shared {
            socket,
            server,
            name: format!("{host}:{port}"),
            batch_size: usize::try_from(batch_size).unwrap_or(usize::MAX),
            logger,
            queue: Mutex::default(),
            stopped: Condvar::new(),
            successes: AtomicU64::new(0),
            failures: AtomicU64::new(0),
        });
        let thread = if interval_ms == 0 {
            shared
                .logger
                .log_printf("Send interval is zero, not starting RawSender queueing thread.\n");
            None
        } else {
            let (shared, interval) = (Arc::clone(&shared), Duration::from_millis(interval_ms));
            let thread = trace_thread("rawsender", move || shared.run(interval));
            Some(thread.map_err(|e| format!("Cannot start the rawsender thread ({e})"))?)
        };
        shared.logger.log_printf(&format!(
            "Started {}RawSender sending messages to {}\n",
            if thread.is_some() {
                "threaded "
            } else {
                ""
            },
            shared.name
        ));
        Ok(RawSender {
            shared,
            thread,
        })
    }

    /// Queues `message` for the thread, or without one sends it now and logs a failure.
    // Core: v24.0.7 src/stats/rawsender.cpp:71-80; src/stats/client.cpp:289-292
    pub fn send(&self, message: Vec<u8>) {
        if self.thread.is_some() {
            self.shared.lock().add(message, self.shared.batch_size);
        } else if let Err(e) = self.shared.send_directly(&message) {
            self.shared.logger.log_printf(&format!("ERROR: {e}.\n"));
        }
    }
}

impl Queue {
    // Core: v24.0.7 src/stats/rawsender.cpp:107-131 QueueAdd
    pub fn add(&mut self, message: Vec<u8>, batch_size: usize) {
        match self.batches.back_mut() {
            Some(batch) if batch_size > 0 && batch.len() + message.len() < batch_size => {
                batch.push(DELIMITER);
                batch.extend(message);
            }
            _ => self.batches.push_back(message),
        }
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // Core: v24.0.7 src/stats/rawsender.cpp:82-103 SendDirectly
    fn send_directly(&self, message: &[u8]) -> Result<(), String> {
        match self.socket.send_to(message, self.server) {
            Ok(_) => {
                self.successes.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(e) => {
                self.failures.fetch_add(1, Ordering::Relaxed);
                Err(format!(
                    "Unable to send message to {} (::sendto() returned error {})",
                    self.name,
                    network_error_string(&e)
                ))
            }
        }
    }

    /// Sends the queued batches, unlocked. A failure only counts, as in Core.
    fn flush(&self) {
        let batches = std::mem::take(&mut self.lock().batches);
        for batch in batches {
            let _ = self.send_directly(&batch);
        }
    }

    // Core: v24.0.7 src/stats/rawsender.cpp:147-164 QueueThreadMain
    fn run(&self, interval: Duration) {
        loop {
            self.flush();
            let queue = self.lock();
            let wait = self.stopped.wait_timeout_while(queue, interval, |q| !q.stop);
            if wait.unwrap_or_else(PoisonError::into_inner).0.stop {
                return;
            }
        }
    }
}

impl Drop for RawSender {
    // Core: v24.0.7 src/stats/rawsender.cpp:57-69
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            self.shared.lock().stop = true;
            self.shared.stopped.notify_all();
            let _ = thread.join();
        }
        self.shared.flush();
        self.shared.logger.log_printf(&format!(
            "Stopped RawSender instance sending messages to {}. {} successes, {} failures.\n",
            self.shared.name,
            self.shared.successes.load(Ordering::Relaxed),
            self.shared.failures.load(Ordering::Relaxed),
        ));
    }
}
