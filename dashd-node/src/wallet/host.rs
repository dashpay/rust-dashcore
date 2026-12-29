//! What a wallet asks of the program around it, the same for the full node and the light client.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use dash_args::ArgsManager;
use dash_args::univalue::SettingsValue;
use dash_clock::{Clock as _, MockClock};

use crate::error::InitFailure;
use crate::scheduler::Scheduler;
use crate::shutdown::ShutdownState;
use crate::ui::Ui;
use crate::warnings::Warnings;

/// The part of a [`WalletChain`](dashd_wallet_api::WalletChain) that needs no chain: the settings, the user's messages, the clock
/// and the timers.
pub struct WalletHost {
    args: Arc<ArgsManager>,
    ui: Arc<Ui>,
    warnings: Arc<Warnings>,
    clock: Arc<MockClock>,
    shutdown: Arc<ShutdownState>,
    timers: Timers,
}

impl WalletHost {
    pub fn new(
        args: Arc<ArgsManager>,
        (ui, warnings): (Arc<Ui>, Arc<Warnings>),
        clock: Arc<MockClock>,
        shutdown: Arc<ShutdownState>,
    ) -> WalletHost {
        WalletHost {
            args,
            ui,
            warnings,
            clock,
            shutdown,
            timers: Timers::default(),
        }
    }

    /// Starts the thread of [`run_later`](dashd_wallet_api::WalletChain::run_later)'s timers, before a wallet can
    /// be unlocked: each unlock counts on the timer that locks the wallet again.
    pub fn start_timers(&self) -> Result<(), InitFailure> {
        self.timers.start().map_err(|e| {
            InitFailure::Error(format!("The wallets' timer thread did not start: {e}"))
        })
    }

    #[cfg(test)]
    pub(crate) fn has_timers(&self) -> bool {
        state(&self.timers.0).scheduler.is_some()
    }

    /// Ends the timers of [`run_later`](dashd_wallet_api::WalletChain::run_later): none runs after this returns.
    pub fn stop_timers(&self) {
        self.timers.stop();
    }

    pub fn shutdown_requested(&self) -> bool {
        self.shutdown.shutdown_requested()
    }

    pub fn init_message(&self, message: &str) {
        self.ui.init_message(message);
    }

    pub fn init_warning(&self, message: &str) {
        self.ui.init_warning(message);
    }

    pub fn set_misc_warning(&self, warning: &str) {
        self.warnings.set_misc_warning(warning);
    }

    pub fn init_error(&self, message: &str) {
        self.ui.init_error(message);
    }

    pub fn settings_list(&self, name: &str) -> Vec<String> {
        let values = self.args.get_settings_list(&format!("-{name}")).into_iter();
        let texts = values.filter_map(|value| match value {
            SettingsValue::Str(text) => Some(text),
            _ => None,
        });
        texts.collect()
    }

    pub fn rw_setting(&self, name: &str) -> Option<String> {
        self.args.lock_settings(|settings| settings.rw_settings.get(name).map(SettingsValue::write))
    }

    pub fn update_rw_setting(&self, name: &str, value: Option<String>, write: bool) -> bool {
        let value = match value.map(|text| SettingsValue::read(text.as_bytes())) {
            None => None,
            Some(Some(value)) => Some(value),
            Some(None) => return false,
        };
        self.args.lock_settings(|settings| match value {
            None => drop(settings.rw_settings.remove(name)),
            Some(value) => drop(settings.rw_settings.insert(name.to_owned(), value)),
        });
        if !write {
            return true;
        }
        // Core throws with -nosettings, after the wallet was made. Here the wallet warns that it
        // may not be loaded at the next start, as for any other failure.
        self.args.settings_enabled().unwrap_or(false)
            && self.args.write_settings_file(None, false).unwrap_or(false)
    }

    pub fn run_later(&self, name: &str, delay_secs: i64, f: Box<dyn FnOnce() + Send>) {
        self.timers.run_later(name, delay_secs, f);
    }

    pub fn now(&self) -> i64 {
        self.clock.node_now().secs()
    }
}

/// `RPCRunLater`'s timers, run on a thread of their own. `mockscheduler` and the
/// mock time do not move them, as they don't move Core's.
// Core: rpc/server.cpp RPCRunLater; httprpc.cpp HTTPRPCTimer
#[derive(Default)]
struct Timers(Arc<Mutex<TimerState>>);

type Job = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct TimerState {
    /// By name, with a number that a later timer of the name does not have.
    waiting: HashMap<String, (u64, Job)>,
    count: u64,
    scheduler: Option<Scheduler>,
    stopped: bool,
}

fn state(timers: &Mutex<TimerState>) -> MutexGuard<'_, TimerState> {
    timers.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Timers {
    fn start(&self) -> io::Result<()> {
        let scheduler = Scheduler::new();
        scheduler.start_as("wallet-timer")?;
        state(&self.0).scheduler = Some(scheduler);
        Ok(())
    }

    fn run_later(&self, name: &str, delay_secs: i64, f: Job) {
        let mut timers = state(&self.0);
        if timers.scheduler.is_none() {
            debug_assert!(timers.stopped, "the timers run while a wallet is loaded");
            tracing::error!("the timer {name} does not run: the timers have ended");
            return;
        }
        timers.count += 1;
        let number = timers.count;
        let replaced = timers.waiting.insert(name.to_owned(), (number, f));
        let (all, name) = (Arc::downgrade(&self.0), name.to_owned());
        let due = move || {
            let Some(all) = all.upgrade() else {
                return;
            };
            let mut timers = state(&all);
            if timers.waiting.get(&name).is_none_or(|(at, _)| *at != number) {
                return;
            }
            let f = timers.waiting.remove(&name).map(|(_, f)| f);
            drop(timers);
            f.into_iter().for_each(|f| f());
        };
        let delay = Duration::from_secs(delay_secs.clamp(0, u32::MAX.into()) as u64);
        timers.scheduler.as_ref().expect("checked above").schedule_from_now(due, delay);
        drop(timers);
        drop(replaced);
    }

    fn stop(&self) {
        let (scheduler, waiting) = {
            let mut timers = state(&self.0);
            timers.stopped = true;
            (timers.scheduler.take(), std::mem::take(&mut timers.waiting))
        };
        drop(waiting);
        if let Some(scheduler) = scheduler {
            scheduler.stop();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    /// A later timer of a name replaces the earlier one, other names keep theirs, and none runs
    /// once the timers stopped.
    #[test]
    fn a_timer_is_replaced_by_name_and_ends_with_the_node() {
        let (timers, (sent, ran)) = (Timers::default(), mpsc::channel());
        let send = |text: &'static str| {
            let sent = sent.clone();
            Box::new(move || sent.send(text).expect("the test waits"))
        };
        timers.start().expect("a thread starts");
        timers.run_later("lockwallet(a)", 3600, send("replaced"));
        timers.run_later("lockwallet(b)", 3600, send("stopped"));
        timers.run_later("lockwallet(a)", 0, send("a"));
        assert_eq!(ran.recv_timeout(Duration::from_secs(60)), Ok("a"));
        assert_eq!(state(&timers.0).waiting.len(), 1);
        timers.stop();
        timers.run_later("lockwallet(c)", 0, send("after the stop"));
        drop(sent);
        assert_eq!(
            ran.recv_timeout(Duration::from_secs(60)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
    }
}
