use std::collections::{BTreeMap, BTreeSet, HashMap};

use dashd_wallet_api::{Amount, Script};

use super::trust::Trust;
use super::{ANY, address_script};
use crate::state::WalletState;

/// Sets of addresses. Two that share an address are one.
#[derive(Default)]
struct Groups {
    groups: Vec<BTreeSet<Script>>,
    group_of: HashMap<Script, usize>,
}

impl Groups {
    /// Makes one group of `addresses` and all that is in a group with one of them.
    fn join(&mut self, addresses: BTreeSet<Script>) {
        let known = addresses.iter().filter_map(|address| self.group_of.get(address).copied());
        let known: BTreeSet<usize> = known.collect();
        let Some(into) = known.iter().copied().max_by_key(|group| self.groups[*group].len()) else {
            let group = self.groups.len();
            self.group_of.extend(addresses.iter().map(|address| (address.clone(), group)));
            return self.groups.push(addresses);
        };
        let others = known.into_iter().filter(|group| *group != into);
        let others = others.flat_map(|group| std::mem::take(&mut self.groups[group]));
        let more: Vec<_> = others.chain(addresses).collect();
        for address in more {
            self.group_of.insert(address.clone(), into);
            self.groups[into].insert(address);
        }
    }
}

impl WalletState {
    /// `GetAddressGroupings`: addresses whose common ownership is public, since they were inputs
    /// or change of one transaction.
    // Core: wallet/receive.cpp:387
    pub fn address_groupings(&self) -> Vec<Vec<Script>> {
        let mut groups = Groups::default();
        for entry in self.ledger().ordered() {
            let tx = &entry.tx.tx;
            let outputs = || tx.outputs().iter().map(|output| output.script_pubkey().as_bytes());
            let inputs = tx.inputs().iter().filter_map(|input| {
                let from = self.ledger().get(&input.prevout().txid())?;
                let output = from.tx.tx.outputs().get(input.prevout().index() as usize)?;
                let script = output.script_pubkey().as_bytes();
                let mine = !self.is_mine(script).is_empty();
                mine.then(|| address_script(script)).flatten()
            });
            let mut together: BTreeSet<_> = inputs.collect();
            if !together.is_empty() {
                let change = outputs().filter(|script| self.is_change(script));
                together.extend(change.filter_map(address_script));
                groups.join(together);
            }
            for script in outputs().filter(|script| !self.is_mine(script).is_empty()) {
                if let Some(address) = address_script(script) {
                    groups.join(BTreeSet::from([address]));
                }
            }
        }
        let groups: BTreeSet<_> =
            groups.groups.into_iter().filter(|group| !group.is_empty()).collect();
        groups.into_iter().map(|group| group.into_iter().collect()).collect()
    }

    /// `GetAddressBalances`: every address that has been paid, also one that is empty now.
    // Core: wallet/receive.cpp:349
    pub fn address_balances(&self) -> Vec<(Script, Amount)> {
        let mut balances = BTreeMap::new();
        let mut trust = Trust::default();
        for entry in self.ledger().ordered() {
            let tx = &entry.tx;
            let min_depth = match self.debit(&tx.tx, ANY) {
                0 => 1,
                _ => 0,
            };
            let deep_enough = self.depth(&tx.state) >= min_depth;
            if !self.is_trusted(tx, &mut trust)
                || self.is_immature(tx)
                || !(deep_enough || self.is_instant_locked(&tx.tx.txid()))
            {
                continue;
            }
            for output in self.outputs_of(tx) {
                if let Some(address) = address_script(output.script) {
                    let value = match self.is_spent(&output.outpoint) {
                        true => 0,
                        false => output.value,
                    };
                    *balances.entry(address).or_default() += value;
                }
            }
        }
        balances.into_iter().collect()
    }
}
