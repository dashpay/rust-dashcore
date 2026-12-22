//! What a block proves about its compact filter.
//!
//! A filter commits to the scripts of the outputs a block creates and spends. The spent ones are
//! not in the block, only the inputs that unlock them, so a filter can be refuted from the block
//! alone but not always rebuilt from it.

use std::collections::BTreeSet;

use dashcore::bip158::{BlockFilter, BlockFilterWriter, FilterQuery};
use dashcore::blockdata::script::Instruction;
use dashcore::consensus::encode::{serialize, VarInt};
use dashcore::consensus::Decodable;
use dashcore::transaction::special_transaction::TransactionPayload::*;
use dashcore::{Block, PubkeyHash, Script, ScriptBuf, Transaction};
use dashcore_hashes::hash160;

/// The filter elements a block shows.
pub(crate) struct BlockFilterCheck<'a> {
    block: &'a Block,
    /// Elements the filter must hold.
    known: BTreeSet<Vec<u8>>,
    /// The scripts each input can spend, the most likely one first.
    spent: Vec<Vec<ScriptBuf>>,
    /// Whether every input shows what it spends, unless its script is of no standard kind, and
    /// every payload is understood.
    is_complete: bool,
}

impl<'a> BlockFilterCheck<'a> {
    pub(crate) fn new(block: &'a Block) -> Self {
        let mut check = Self {
            block,
            known: BTreeSet::new(),
            spent: Vec::new(),
            is_complete: true,
        };
        for (i, tx) in block.txdata.iter().enumerate() {
            for output in &tx.output {
                check.add_output(&output.script_pubkey);
            }
            check.add_payload(tx);
            // The first transaction is the coinbase, which spends nothing.
            for input in tx.input.iter().filter(|_| i > 0) {
                let spent = spent_scripts(&input.script_sig);
                check.is_complete &= !spent.is_empty();
                check.spent.push(spent);
            }
        }
        check
    }

    fn add_output(&mut self, script: &Script) {
        if !script.is_op_return() {
            self.add(script.as_bytes());
        }
    }

    fn add(&mut self, element: &[u8]) {
        if !element.is_empty() {
            self.known.insert(element.to_vec());
        }
    }

    /// Adds what Dash Core's `ExtractSpecialTxFilterElements` does.
    fn add_payload(&mut self, tx: &Transaction) {
        match &tx.special_transaction_payload {
            None
            | Some(
                CoinbasePayloadType(_)
                | QuorumCommitmentPayloadType(_)
                | MnhfSignalPayloadType(_)
                | AssetUnlockPayloadType(_)
                | ClassicalWithNonStandardVersionTypeBytesPayloadType(_),
            ) => {}
            Some(RawPayloadType(..)) => self.is_complete = false,
            Some(ProviderRegistrationPayloadType(payload)) => {
                self.add(&serialize(&payload.collateral_outpoint));
                self.add(payload.owner_key_hash.as_byte_array());
                self.add(payload.voting_key_hash.as_byte_array());
                self.add(payload.script_payout.as_bytes());
                for payout in payload.payouts.iter().flatten() {
                    self.add(payout.script_payout.as_bytes());
                }
                for share in payload.shared_collateral.iter().flat_map(|shared| &shared.shares) {
                    self.add(share.script_refund.as_bytes());
                    self.add(share.script_reward.as_bytes());
                    self.add(share.owner_key_hash.as_byte_array());
                }
            }
            Some(ProviderUpdateServicePayloadType(payload)) => {
                self.add(payload.pro_tx_hash.as_byte_array());
                self.add(payload.script_payout.as_bytes());
            }
            Some(ProviderUpdateRegistrarPayloadType(payload)) => {
                self.add(payload.pro_tx_hash.as_byte_array());
                self.add(payload.voting_key_hash.as_byte_array());
                self.add(payload.script_payout.as_bytes());
                for payout in payload.payouts.iter().flatten() {
                    self.add(payout.script_payout.as_bytes());
                }
            }
            Some(ProviderUpdateRevocationPayloadType(payload)) => {
                self.add(payload.pro_tx_hash.as_byte_array());
            }
            Some(ProviderDissolvePayloadType(payload)) => {
                self.add(payload.pro_tx_hash.as_byte_array());
            }
            Some(ProviderUpdateSharePayloadType(payload)) => {
                self.add(payload.pro_tx_hash.as_byte_array());
                self.add(payload.script_reward.as_bytes());
            }
            Some(ProviderUpdateSharedRegistrarPayloadType(payload)) => {
                self.add(payload.pro_tx_hash.as_byte_array());
                self.add(payload.voting_key_hash.as_byte_array());
            }
            Some(AssetLockPayloadType(payload)) => {
                for output in &payload.credit_outputs {
                    self.add_output(&output.script_pubkey);
                }
            }
        }
    }

    /// Whether `filter` lacks an element the block shows. A client that trusts it misses the
    /// block. What the inputs spend is not counted, since they do not prove it.
    pub(crate) fn refutes(&self, filter: &BlockFilter) -> bool {
        // Every element takes at least 20 bits, so a larger count is made up.
        let most = filter.content.len() as u64 * 8 / 20;
        if element_count(filter).is_none_or(|count| count > most) {
            return true;
        }
        let known: FilterQuery = self.known.iter().collect();
        !filter.match_all(&self.block.block_hash(), &known).unwrap_or(false)
    }

    /// Whether `filter` holds what the block shows and what its inputs can spend, and nothing
    /// else. No filter does if an input does not show that, or for a special transaction of an
    /// unknown kind.
    pub(crate) fn is_likely(&self, filter: &BlockFilter) -> bool {
        // More would only make it slow to search. An element takes 21.5 bits at most on average.
        let most = self.known.len() + self.spent.len();
        self.is_complete
            && filter.content.len() <= 9 + 3 * most
            && element_count(filter).is_some_and(|count| count <= most as u64)
            && (self.filter_spending(|scripts| &scripts[0]).as_ref() == Some(filter)
                || self.filter_spending(|scripts| self.held(scripts, filter)).as_ref()
                    == Some(filter))
    }

    /// The first of `scripts` that `filter` holds, or the most likely one.
    fn held<'b>(&self, scripts: &'b [ScriptBuf], filter: &BlockFilter) -> &'b ScriptBuf {
        let block_hash = self.block.block_hash();
        let is_held = |script: &&ScriptBuf| {
            let query: FilterQuery = [script.as_bytes()].into_iter().collect();
            filter.match_all(&block_hash, &query).unwrap_or(false)
        };
        scripts.iter().find(is_held).unwrap_or(&scripts[0])
    }

    /// The filter of the block if each input spends the script `choose` gives for it.
    fn filter_spending<'b>(
        &'b self,
        choose: impl Fn(&'b [ScriptBuf]) -> &'b ScriptBuf,
    ) -> Option<BlockFilter> {
        let spent: BTreeSet<&ScriptBuf> =
            self.spent.iter().map(|scripts| choose(scripts)).collect();
        let mut content = Vec::new();
        let mut writer = BlockFilterWriter::new(&mut content, self.block);
        for element in &self.known {
            writer.add_element(element);
        }
        for spent in spent {
            writer.add_element(spent.as_bytes());
        }
        writer.finish().ok()?;
        Some(BlockFilter::new(&content))
    }
}

/// How many elements `filter` says it holds.
fn element_count(filter: &BlockFilter) -> Option<u64> {
    let count = VarInt::consensus_decode(&mut filter.content.as_slice()).ok()?;
    Some(count.0)
}

/// The scripts `script_sig` can unlock, the most likely one first: the hash of the public key or
/// of the script it ends with. None if it ends with a signature, since that unlocks a bare key or
/// multisig script, which it does not show.
fn spent_scripts(script_sig: &Script) -> Vec<ScriptBuf> {
    let pushes: Vec<&[u8]> = script_sig
        .instructions()
        .map(|instruction| match instruction {
            Ok(Instruction::PushBytes(bytes)) => Some(bytes.as_bytes()),
            // The numbers from -1 to 16.
            Ok(Instruction::Op(_)) => Some(&[][..]),
            Err(_) => None,
        })
        .collect::<Option<_>>()
        .unwrap_or_default();
    let last = pushes.last().copied().unwrap_or_default();
    let is_signature = last.first() == Some(&0x30) && (9..=73).contains(&last.len());
    if last.is_empty() || is_signature {
        return vec![];
    }
    let is_key = matches!((last.len(), last[0]), (33, 2 | 3) | (65, 4 | 6 | 7));
    let mut scripts = vec![ScriptBuf::new_p2sh(&Script::from_bytes(last).script_hash())];
    // A script can look like a key.
    if pushes.len() == 2 && is_key {
        let key = PubkeyHash::from_raw_hash(hash160::Hash::hash(last));
        scripts.insert(0, ScriptBuf::new_p2pkh(&key));
    }
    scripts
}

#[cfg(test)]
mod tests {
    use dashcore::blockdata::script::Builder;
    use dashcore::consensus::encode::deserialize;
    use dashcore::{OutPoint, TxIn, TxOut};
    use hex_conservative::decode_to_vec;
    use test_case::test_case;

    use super::*;
    use crate::test_utils::filter_of;

    const KEY: [u8; 33] = [2; 33];

    /// Mainnet blocks and the filters Dash Core built for them: 2592115, which locks an asset,
    /// and 2591399, which updates a masternode service and spends from a script hash.
    fn mainnet_blocks() -> Vec<(Block, BlockFilter)> {
        include_str!("../../tests/data/mainnet_blocks_with_filters.txt")
            .lines()
            .map(|line| {
                let [_, block, filter] = line.split(' ').collect::<Vec<_>>()[..] else {
                    panic!("height, block and filter");
                };
                let block = deserialize(&decode_to_vec(block).unwrap()).unwrap();
                (block, BlockFilter::new(&decode_to_vec(filter).unwrap()))
            })
            .collect()
    }

    #[test]
    fn the_filters_of_dash_core_are_likely() {
        for (block, filter) in mainnet_blocks() {
            let check = BlockFilterCheck::new(&block);
            assert!(!check.refutes(&filter));
            assert!(check.is_likely(&filter));
        }
    }

    #[test]
    fn a_filter_without_any_one_known_element_is_refuted() {
        for (block, _) in mainnet_blocks() {
            let check = BlockFilterCheck::new(&block);
            for missing in &check.known {
                let held = check.known.iter().filter(|element| *element != missing);
                let held: Vec<&[u8]> = held.map(Vec::as_slice).collect();
                assert!(check.refutes(&filter_of(&block, &held)), "{missing:?}");
            }
        }
        let (block, _) = mainnet_blocks().remove(0);
        for malformed in [&[][..], &[0], &[200, 1], &[0xfe, 0xff, 0xff, 0xff, 0xff], &[0xff; 9]] {
            assert!(BlockFilterCheck::new(&block).refutes(&BlockFilter::new(malformed)));
        }
    }

    /// A block whose second transaction has one input with `script_sig`.
    fn block_spending(script_sig: ScriptBuf) -> Block {
        let transaction = |script_sig| Transaction {
            version: 1,
            lock_time: 0,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig,
                ..TxIn::default()
            }],
            output: vec![TxOut {
                value: 1,
                script_pubkey: ScriptBuf::from(vec![0x51]),
            }],
            special_transaction_payload: None,
        };
        Block::dummy(1, vec![transaction(ScriptBuf::new()), transaction(script_sig)])
    }

    fn signature() -> [u8; 71] {
        [0x30; 71]
    }

    /// What the last push of an input says about the script it spends.
    #[test_case(Builder::new().push_slice(signature()).push_slice(KEY), Some(true); "a key")]
    #[test_case(Builder::new().push_int(0).push_slice(signature()).push_slice([0x51; 40]), Some(false); "a script")]
    #[test_case(Builder::new().push_slice(KEY), Some(false); "a script that looks like a key")]
    #[test_case(Builder::new().push_slice(signature()), None; "a signature alone")]
    #[test_case(Builder::new().push_int(0).push_slice(signature()), None; "a bare multisig")]
    #[test_case(Builder::new(), None; "nothing")]
    fn a_spent_script(script_sig: Builder, spends_key: Option<bool>) {
        let spent = spent_scripts(&script_sig.into_script());

        assert_eq!(spent.first().map(|spent| spent.is_p2pkh()), spends_key);
    }

    /// What an input spends is a guess, so a filter without it is not refuted, only unlikely.
    /// Without a guess the filter cannot be rebuilt, nor with a payload of an unknown kind.
    #[test]
    fn what_an_input_spends_is_not_proven() {
        let block =
            block_spending(Builder::new().push_slice(signature()).push_slice(KEY).into_script());
        let check = BlockFilterCheck::new(&block);
        let outputs_only = filter_of(&block, &[&[0x51]]);
        assert!(!check.refutes(&outputs_only));
        assert!(!check.is_likely(&outputs_only));
        // Both the key and a script that looks like it, but not both at once.
        let [key, script] = &check.spent[0][..] else {
            panic!("two scripts");
        };
        let holding = |scripts: &[&ScriptBuf]| {
            let scripts = scripts.iter().map(|script| script.as_bytes());
            filter_of(&block, &scripts.chain([&[0x51][..]]).collect::<Vec<_>>())
        };
        assert!(check.is_likely(&holding(&[key])));
        assert!(check.is_likely(&holding(&[script])));
        assert!(!check.is_likely(&holding(&[key, script])));

        assert!(!check.is_likely(&filter_of(&block, &[&[0x51], &[1], &[2], &[3]])));

        let hidden = block_spending(Builder::new().push_slice(signature()).into_script());
        assert!(!BlockFilterCheck::new(&hidden).is_likely(&filter_of(&hidden, &[&[0x51]])));

        let mut unknown = block.clone();
        unknown.txdata[1].special_transaction_payload = Some(RawPayloadType(99, vec![1]));
        assert!(!BlockFilterCheck::new(&unknown).is_likely(&holding(&[key])));
    }
}
