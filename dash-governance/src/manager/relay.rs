//! Relay inventory and masternode meta accumulated by pure manager transitions.

/// The two governance inventory classes queued for announcement.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayQueue {
    pub objects: Vec<[u8; 32]>,
    pub votes: Vec<[u8; 32]>,
}

impl super::Manager {
    /// Queue an object inventory for relay.
    // Core: governance/governance.cpp:122-131
    pub fn relay_object(&mut self, hash: [u8; 32]) {
        self.relay.objects.push(hash);
    }
    /// Queue a vote inventory for relay.
    // Core: governance/governance.cpp:134-151
    pub fn relay_vote(&mut self, hash: [u8; 32]) {
        self.relay.votes.push(hash);
    }
    /// Take and clear queued relay inventories.
    // Core: governance/governance.cpp:515-521
    pub fn take_relay_queue(&mut self) -> RelayQueue {
        std::mem::take(&mut self.relay)
    }
    /// Take and clear the masternode meta operations recorded by accepted votes. Callers drain it
    /// after every manager call. A method that returns `Effects` either puts the pending entries
    /// ahead of its own or, on an early return, leaves them queued.
    // Core: governance/object.cpp:470
    pub fn take_meta(&mut self) -> Vec<super::MetaOp> {
        std::mem::take(&mut self.meta)
    }
    /// Take and clear the `BumpAssetLastTime` calls of the objects added since the last take,
    /// on every add path. Callers drain it with the meta.
    // Core: governance/governance.cpp v24.0.2:372
    pub fn take_sync_bumps(&mut self) -> Vec<&'static str> {
        std::mem::take(&mut self.bumps)
    }
    /// Take and clear the notifications recorded since the last take, in the order Core sends
    /// them: a replayed orphan vote's before its object's. No method that returns `Effects`
    /// takes them; the runtime drains them under the governance lock.
    pub fn take_notifications(&mut self) -> Vec<super::Notification> {
        std::mem::take(&mut self.notifications)
    }
    /// Take and clear the lines Core always logs from the manager's work since the last take, in
    /// Core's order. The runtime writes them under the governance lock.
    pub fn take_log(&mut self) -> Vec<String> {
        std::mem::take(&mut self.log)
    }
}
