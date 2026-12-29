//! One wallet's client with what it took from the wallet, and the call that keeps them together.

use dash_coinjoin::manager::{
    BackupState, ClientEnv, ClientManager, KEYS_THRESHOLD_WARNING, Mixing, MixingWallet as _,
};
use dash_coinjoin::options::ClientOptions;
use dash_netaddr::Service;
use dashd_wallet_api::{Reserved, Wallet, WalletError, with_ops};

use super::ops::{CallContext, Destinations, OpsWallet, Taken};

/// The mixing client of one loaded wallet.
#[derive(Debug, Default)]
pub struct Mixer {
    client: ClientManager<Service, u64>,
    taken: Taken,
    /// A call was undone and the coins the client's sessions locked are not released yet.
    owes_coins: bool,
    /// The destinations of dropped sessions the wallet has not marked as used. An entry or a
    /// funding transaction with them was sent, and may still pay them.
    owed_keys: Destinations,
    /// The last backup a call wanted gave no error, and no call has found enough keys since.
    has_backup: bool,
}

/// What a committed call returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CallResult<T> {
    /// Its value: the effects, for most calls.
    pub value: T,
    /// Back the wallet up now, with no lock taken.
    pub wants_backup: bool,
}

impl Mixer {
    /// The client, for what needs no wallet.
    pub fn client(&self) -> &ClientManager<Service, u64> {
        &self.client
    }

    /// The same, to start and stop mixing and to pass on a new tip.
    pub fn client_mut(&mut self) -> &mut ClientManager<Service, u64> {
        &mut self.client
    }

    /// Whether the backup a call wanted gave no error. Then the next call that wants one goes on;
    /// one that failed with a warning shows in the wallet's state.
    pub fn backed_up(&mut self, done: bool) {
        self.has_backup = done;
    }

    /// Whether the next call has something to release, whatever it is for.
    pub fn owes_release(&self) -> bool {
        self.owes_coins || !self.owed_keys.is_empty()
    }

    /// The most coins and the number of keys the next call has to release.
    pub(super) fn owed(&self) -> (usize, usize) {
        let coins = if self.owes_coins {
            self.taken.locks.iter().filter(|coin| !self.client.pending().contains(coin)).count()
        } else {
            0
        };
        (coins, self.owed_keys.len())
    }

    /// One call of the client under the wallet's lock. On an error the wallet has undone it, or what
    /// came after its last funding transaction: its value is dropped, so no message is sent, and the
    /// client's sessions end ([`dash_coinjoin::manager`]).
    pub fn call<E: ClientEnv<Address = Service>, T>(
        &mut self,
        wallet: &dyn Wallet,
        cx: CallContext<'_>,
        env: &mut E,
        options: &ClientOptions,
        f: impl FnOnce(&mut ClientManager<Service, u64>, &mut Mixing<'_, OpsWallet<'_>, E>) -> T,
    ) -> Result<CallResult<T>, WalletError> {
        self.release(wallet, cx)?;
        let mut kept = self.taken.clone();
        let Self {
            client,
            taken,
            has_backup,
            ..
        } = self;
        let result = with_ops(wallet, |ops| {
            let mut wallet = OpsWallet::new(ops, cx, taken);
            if let BackupState::KeysLeft(KEYS_THRESHOLD_WARNING..) = wallet.backup_state() {
                *has_backup = false;
            }
            wallet.has_backup = *has_backup;
            let value = f(
                client,
                &mut Mixing {
                    wallet: &mut wallet,
                    env,
                    options,
                },
            );
            if let Some(committed) = wallet.committed() {
                kept = committed;
            }
            Ok(CallResult {
                value,
                wants_backup: wallet.finish()?,
            })
        });
        if let Err(error) = &result {
            tracing::warn!(
                "CoinJoin: the wallet refused a write, its mixing sessions end: {error}"
            );
            self.taken = kept;
            self.owed_keys.append(&mut self.taken.destinations);
            self.owes_coins = true;
            self.client.restart();
            if self.release(wallet, cx).is_err() {
                self.client.stop_mixing();
            }
        }
        result
    }

    /// Let go of what dropped sessions took. An error is about the coins; a key the wallet
    /// refuses is tried again with the next call.
    fn release(&mut self, wallet: &dyn Wallet, cx: CallContext<'_>) -> Result<(), WalletError> {
        let coins = self.release_coins(wallet, cx);
        if !self.owed_keys.is_empty() {
            let mut left = self.owed_keys.clone();
            let kept = with_ops(wallet, |ops| {
                left.retain(|token, (script, pubkey)| {
                    let key = Reserved::new(script.clone(), pubkey.clone(), *token);
                    ops.keep_destination(key).is_err()
                });
                Ok(())
            });
            if kept.is_ok() {
                self.owed_keys = left;
            }
        }
        coins
    }

    fn release_coins(
        &mut self,
        wallet: &dyn Wallet,
        cx: CallContext<'_>,
    ) -> Result<(), WalletError> {
        if self.owes_coins {
            let mut left = self.taken.clone();
            with_ops(wallet, |ops| {
                let mut wallet = OpsWallet::new(ops, cx, &mut left);
                wallet.release_coins(self.client.pending());
                wallet.finish().map(drop)
            })?;
            self.taken = left;
            self.owes_coins = false;
        }
        Ok(())
    }
}
