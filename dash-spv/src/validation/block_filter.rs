//! What a block tells about its compact filter.
//!
//! A filter holds the scripts of the outputs a block creates and spends. The spent ones are not in
//! the block. The input only suggests which one it is, and a transaction can be made so that it
//! suggests another. So a block can prove a filter wrong, but never right.

use std::collections::BTreeSet;

use dashcore::bip158::{BlockFilter, BlockFilterWriter, FilterQuery};
use dashcore::blockdata::script::Instruction;
use dashcore::consensus::encode::{serialize, VarInt};
use dashcore::consensus::Decodable;
use dashcore::transaction::special_transaction::TransactionPayload::*;
use dashcore::{Block, BlockHash, PubkeyHash, Script, ScriptBuf, Transaction};
use dashcore_hashes::hash160;

/// The filter elements a block shows.
#[derive(Debug)]
pub(crate) struct BlockElements {
    block_hash: BlockHash,
    /// Elements the right filter holds.
    known: BTreeSet<Vec<u8>>,
    /// How many scripts the block spends at most.
    inputs: usize,
    /// Whether a payload of an unknown type or version can add elements that are not known here.
    is_partial: bool,
    /// Bytes it takes in memory.
    size: usize,
}

/// The most bytes `count` elements take. Each has 19 bits and a quotient in unary with one more. As
/// the elements rise to 784931 times their count at most, the quotients add up to 1.5 bits each.
fn max_len(count: u64) -> u64 {
    count.saturating_mul(22).div_ceil(8)
}

impl BlockElements {
    /// Returns the elements of `block` and a filter of them and of every script the inputs can
    /// spend. A wallet finds with it what it finds with the right filter, except the spend of a
    /// script the input does not show, like a bare public key.
    pub(crate) fn new(block: &Block) -> Option<(Self, BlockFilter)> {
        let mut elements = Self {
            block_hash: block.block_hash(),
            known: BTreeSet::new(),
            inputs: 0,
            is_partial: false,
            size: size_of::<Self>(),
        };
        let mut spendable = BTreeSet::new();
        for (i, tx) in block.txdata.iter().enumerate() {
            for output in &tx.output {
                elements.add_output(&output.script_pubkey);
            }
            elements.add_payload(tx);
            // The first transaction is the coinbase, which spends nothing.
            if i > 0 {
                elements.inputs += tx.input.len();
                spendable.extend(tx.input.iter().flat_map(|i| spendable_scripts(&i.script_sig)));
            }
        }

        let mut content = Vec::new();
        let mut writer = BlockFilterWriter::new(&mut content, block);
        for element in &elements.known {
            writer.add_element(element);
        }
        for script in &spendable {
            writer.add_element(script.as_bytes());
        }
        writer.finish().ok()?;
        Some((elements, BlockFilter::new(&content)))
    }

    /// Bytes this takes in memory.
    pub(crate) fn size(&self) -> usize {
        self.size
    }

    /// Whether the block proves `filter` wrong: it lacks an element of the block, holds more than
    /// there can be, or is larger than those take.
    pub(crate) fn refute(&self, filter: &BlockFilter) -> bool {
        // Each element takes 20 bits or more.
        let most = match self.is_partial {
            true => filter.content.len(),
            false => filter.content.len().min(self.known.len() + self.inputs),
        };
        let mut content = filter.content.as_slice();
        let count = VarInt::consensus_decode(&mut content).ok();
        if count
            .is_none_or(|count| count.0 > most as u64 || content.len() as u64 > max_len(count.0))
        {
            return true;
        }
        let known: FilterQuery = self.known.iter().collect();
        !known.is_empty() && !filter.match_all(&self.block_hash, &known).unwrap_or(false)
    }

    fn add_output(&mut self, script: &Script) {
        if !script.is_op_return() {
            self.add(script.as_bytes());
        }
    }

    fn add(&mut self, element: &[u8]) {
        if !element.is_empty() && self.known.insert(element.to_vec()) {
            self.size += size_of::<Vec<u8>>() + element.len();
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
            Some(RawPayloadType(..)) => self.is_partial = true,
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
}

/// The scripts an input with `script_sig` can spend: the hash of everything it pushes, as a script
/// and as a public key if it can be one.
fn spendable_scripts(script_sig: &Script) -> Vec<ScriptBuf> {
    let mut scripts = Vec::new();
    for instruction in script_sig.instructions().map_while(Result::ok) {
        let Instruction::PushBytes(push) = instruction else {
            continue;
        };
        let push = push.as_bytes();
        if push.is_empty() {
            continue;
        }
        scripts.push(ScriptBuf::new_p2sh(&Script::from_bytes(push).script_hash()));
        if matches!((push.len(), push[0]), (33, 2 | 3) | (65, 4 | 6 | 7)) {
            let key = PubkeyHash::from_raw_hash(hash160::Hash::hash(push));
            scripts.push(ScriptBuf::new_p2pkh(&key));
        }
    }
    scripts
}

#[cfg(test)]
mod tests {
    use dashcore::blockdata::script::Builder;
    use dashcore::consensus::encode::deserialize;
    use dashcore::hash_types::InputsHash;
    use dashcore::opcodes::all::OP_DROP;
    use dashcore::transaction::special_transaction::provider_dissolve::ProviderDissolvePayload;
    use dashcore::transaction::special_transaction::provider_registration::{
        CollateralShare, MasternodePayoutShare, ProviderRegistrationPayload, SharedCollateral,
    };
    use dashcore::transaction::special_transaction::provider_update_share::ProviderUpdateSharePayload;
    use dashcore::transaction::special_transaction::provider_update_shared_registrar::ProviderUpdateSharedRegistrarPayload;
    use dashcore::Txid;
    use hex_conservative::decode_to_vec;
    use test_case::test_case;

    use super::*;
    use crate::test_utils::filter_of;

    const KEY: [u8; 33] = [2; 33];

    /// Blocks and the filters Dash Core built for them: 2592115 of mainnet, which locks an asset,
    /// 2591399, which updates a masternode service and spends from a script hash, and 850007,
    /// 400464 and 850656 of testnet, which register a masternode, update its keys and revoke one.
    fn real_blocks() -> Vec<(Block, BlockFilter)> {
        include_str!("../../tests/data/blocks_with_filters.txt")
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

    /// The filter built from a block holds every element of Dash Core's, which is not refuted.
    #[test]
    fn the_filter_of_a_block_holds_what_that_of_dash_core_does() {
        for (block, core) in real_blocks() {
            let (elements, own) = BlockElements::new(&block).unwrap();
            assert!(!elements.refute(&core));

            let hash = block.block_hash();
            let holds = |filter: &BlockFilter, script: &ScriptBuf| {
                let query: FilterQuery = [script.as_bytes()].into_iter().collect();
                filter.match_all(&hash, &query).unwrap()
            };
            let inputs = block.txdata[1..].iter().flat_map(|tx| &tx.input);
            let spent: BTreeSet<ScriptBuf> = inputs
                .map(|input| {
                    let scripts = spendable_scripts(&input.script_sig);
                    scripts.into_iter().find(|script| holds(&core, script)).unwrap()
                })
                .collect();
            // Core's filter is made of these and the known elements, and nothing else.
            let known = elements.known.iter().map(Vec::as_slice);
            let held: Vec<&[u8]> = known.chain(spent.iter().map(|s| s.as_bytes())).collect();
            assert_eq!(filter_of(&block, &held), core);
            let held: FilterQuery = held.into_iter().collect();
            assert!(own.match_all(&hash, &held).unwrap());
        }
    }

    #[test]
    fn a_filter_without_any_one_known_element_is_refuted() {
        for (block, _) in real_blocks() {
            let (elements, _) = BlockElements::new(&block).unwrap();
            for missing in &elements.known {
                let held = elements.known.iter().filter(|element| *element != missing);
                let held: Vec<&[u8]> = held.map(Vec::as_slice).collect();
                assert!(elements.refute(&filter_of(&block, &held)), "{missing:?}");
            }
        }
    }

    /// A filter can hold no more than the elements of the block and one script for each input.
    #[test]
    fn a_filter_with_too_many_elements_is_refuted() {
        let (block, _) = real_blocks().remove(0);
        let (elements, _) = BlockElements::new(&block).unwrap();
        let junk: Vec<Vec<u8>> = (0..=elements.inputs as u32).map(|i| serialize(&i)).collect();
        for (count, is_refuted) in [(elements.inputs, false), (elements.inputs + 1, true)] {
            let known = elements.known.iter().map(Vec::as_slice);
            let held: Vec<&[u8]> = known.chain(junk[..count].iter().map(Vec::as_slice)).collect();
            assert_eq!(elements.refute(&filter_of(&block, &held)), is_refuted);

            // Unless the block can have elements that this version does not know.
            let mut unknown = block.clone();
            unknown.txdata[0].special_transaction_payload = Some(RawPayloadType(500, vec![1]));
            let (elements, _) = BlockElements::new(&unknown).unwrap();
            assert!(!elements.refute(&filter_of(&block, &held)));
            assert!(elements.refute(&BlockFilter::new(&[0xff; 9])), "more than its size allows");
        }
        for malformed in [&[][..], &[0], &[200, 1], &[0xfe, 0xff, 0xff, 0xff, 0xff], &[0xff; 9]] {
            assert!(elements.refute(&BlockFilter::new(malformed)));
        }
    }

    /// The elements of a filter are only read up to their count, so more behind them shows nowhere
    /// else.
    #[test]
    fn a_filter_larger_than_its_elements_take_is_refuted() {
        for (block, mut filter) in real_blocks() {
            let (elements, _) = BlockElements::new(&block).unwrap();
            filter.content.resize(filter.content.len() * 3 / 2 + 1, 0);
            assert!(elements.refute(&filter));
        }

        let (block, _) = real_blocks().remove(0);
        for count in 1..200u32 {
            let held: Vec<Vec<u8>> = (0..count).map(|i| serialize(&(count, i))).collect();
            let held: Vec<&[u8]> = held.iter().map(Vec::as_slice).collect();
            let len = filter_of(&block, &held).content.len() - 1;
            assert!(len as u64 <= max_len(count.into()), "{len} bytes for {count} elements");
        }
    }

    /// The payloads that no block in the test data has, against what Dash Core's
    /// `ExtractSpecialTxFilterElements` takes from them.
    #[test]
    fn the_elements_of_shared_masternodes() {
        let registration =
            real_blocks().iter().flat_map(|(block, _)| &block.txdata).find_map(|tx| {
                match &tx.special_transaction_payload {
                    Some(ProviderRegistrationPayloadType(payload)) => Some(payload.clone()),
                    _ => None,
                }
            });
        let script = |i| ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([i; 20]));
        let payout = |i| MasternodePayoutShare {
            script_payout: script(i),
            reward: 5_000,
        };
        let share = |i| CollateralShare {
            amount: 1,
            script_refund: script(i),
            script_reward: script(i + 1),
            owner_key_hash: PubkeyHash::from_byte_array([i + 2; 20]),
        };
        let registration = ProviderRegistrationPayload {
            owner_key_hash: PubkeyHash::from_byte_array([1; 20]),
            voting_key_hash: PubkeyHash::from_byte_array([2; 20]),
            script_payout: ScriptBuf::new(),
            payouts: Some(vec![payout(3), payout(4)]),
            shared_collateral: Some(SharedCollateral {
                shares: vec![share(10), share(20)],
                ..SharedCollateral::default()
            }),
            ..registration.expect("a block registers a masternode")
        };
        let pro_tx_hash = Txid::from_byte_array([7; 32]);
        let inputs_hash = InputsHash::all_zeros();
        let keys = |keys: &[u8]| keys.iter().map(|i| vec![*i; 20]).collect::<Vec<_>>();
        let scripts = [3, 4, 10, 11, 20, 21].map(|i| script(i).into_bytes());
        let cases = [
            (
                ProviderRegistrationPayloadType(registration.clone()),
                [&scripts[..], &keys(&[1, 2, 12, 22])]
                    .concat()
                    .into_iter()
                    .chain([serialize(&registration.collateral_outpoint)])
                    .collect(),
            ),
            (
                ProviderDissolvePayloadType(ProviderDissolvePayload {
                    version: 1,
                    pro_tx_hash,
                    actor_index: 0,
                    signatures: vec![],
                }),
                BTreeSet::from([vec![7; 32]]),
            ),
            (
                ProviderUpdateSharePayloadType(ProviderUpdateSharePayload {
                    version: 1,
                    pro_tx_hash,
                    share_index: 0,
                    script_reward: script(5),
                    inputs_hash,
                    payload_sig: vec![],
                }),
                BTreeSet::from([vec![7; 32], script(5).into_bytes()]),
            ),
            (
                ProviderUpdateSharedRegistrarPayloadType(ProviderUpdateSharedRegistrarPayload {
                    version: 1,
                    pro_tx_hash,
                    operator_public_key: registration.operator_public_key,
                    voting_key_hash: PubkeyHash::from_byte_array([6; 20]),
                    inputs_hash,
                    signatures: vec![],
                }),
                BTreeSet::from([vec![7; 32], vec![6; 20]]),
            ),
        ];
        for (payload, expected) in cases {
            let (mut block, _) = real_blocks().remove(0);
            block.txdata.truncate(1);
            block.txdata[0].output.clear();
            block.txdata[0].special_transaction_payload = Some(payload);
            let (elements, _) = BlockElements::new(&block).unwrap();
            assert_eq!(elements.known, expected);
        }
    }

    /// Whatever else an input pushes, and in any order, the script hash and the key hash of each
    /// push count, since the input does not tell which of them it spends.
    #[test_case(Builder::new().push_slice([0x30; 71]).push_slice(KEY), 3; "a key, or a script that looks like one")]
    #[test_case(Builder::new().push_slice([0x30; 71]).push_slice(KEY).push_slice([1; 5]).push_opcode(OP_DROP), 4; "a key before more")]
    #[test_case(Builder::new().push_int(0).push_slice([0x30; 71]).push_slice([0x51; 40]), 2; "a script")]
    #[test_case(Builder::new().push_int(1), 0; "a number")]
    fn the_scripts_an_input_can_spend(script_sig: Builder, count: usize) {
        let scripts = spendable_scripts(&script_sig.into_script());
        assert_eq!(scripts.len(), count);
        let key = PubkeyHash::from_raw_hash(hash160::Hash::hash(&KEY));
        let of_key = [
            ScriptBuf::new_p2pkh(&key),
            ScriptBuf::new_p2sh(&Script::from_bytes(&KEY).script_hash()),
        ];
        assert_eq!(of_key.iter().all(|script| scripts.contains(script)), count > 2);
    }
}
