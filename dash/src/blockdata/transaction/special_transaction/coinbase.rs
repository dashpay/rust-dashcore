// Rust Dash Library
// Written for Dash in 2022 by
//     The Dash Core Developers
//
// To the extent possible under law, the author(s) have dedicated all
// copyright and related and neighboring rights to this software to
// the public domain worldwide. This software is distributed without
// any warranty.
//
// You should have received a copy of the CC0 Public Domain Dedication
// along with this software.
// If not, see <http://creativecommons.org/publicdomain/zero/1.0/>.
//

//! Dash Coinbase Special Transaction.
//!
//! Each time a block is mined it includes a coinbase special transaction.
//! It is defined in DIP4 [dip-0004](https://github.com/dashpay/dips/blob/master/dip-0004.md).
//!

#[cfg(feature = "bincode")]
use bincode::Decode;
#[cfg(feature = "serde")]
use core::fmt;
#[cfg(feature = "serde")]
use serde::de::{self, IgnoredAny, MapAccess, SeqAccess, Visitor};
#[cfg(feature = "serde")]
use serde::ser::SerializeStruct;

use super::{TransactionPayload, TransactionType};
use crate::Transaction;
use crate::bls_sig_utils::BLSSignature;
use crate::consensus::encode::{
    MAX_COMPACT_SIZE, compact_size_len, read_compact_size, write_compact_size,
};
use crate::consensus::{Decodable, Encodable, encode};
use crate::hash_types::{
    MerkleRootAssetUnlocks, MerkleRootMasternodeList, MerkleRootQuorums, MerkleRootWitnesses,
};
use crate::io;
use crate::io::{Error, ErrorKind};

/// Newest payload version whose layout this crate decodes: the last version
/// `CoinbasePayload::consensus_decode` reads fields for.
const NEWEST_DECODED_VERSION: u16 = 5;

/// Adaptive block size state committed to by the coinbase payload.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "bincode", derive(bincode::Encode, bincode::Decode))]
pub struct BlockSizeCommitment {
    /// Control state in units of 1/256 byte.
    pub control: u64,
    /// Buffer state in units of 1/256 byte.
    pub buffer: u64,
    /// Serialized size of the block's transactions excluding the coinbase, in bytes.
    pub counted: u32,
}

impl BlockSizeCommitment {
    /// Returns the block size limit in bytes using Dash Core's unsigned arithmetic.
    pub fn limit(&self) -> u64 {
        self.control.wrapping_add(self.buffer) >> 8
    }
}

/// A Coinbase payload. This is contained as the payload of a coinbase special transaction.
/// The Coinbase payload is described in DIP4.
///
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub struct CoinbasePayload {
    pub version: u16,
    pub height: u32,
    pub merkle_root_masternode_list: MerkleRootMasternodeList,
    pub merkle_root_quorums: MerkleRootQuorums,
    pub best_cl_height: Option<u32>,
    pub best_cl_signature: Option<BLSSignature>,
    pub asset_locked_amount: Option<u64>,
    /// Merkle root over the instance hashes of the block's version 2 asset unlocks, all-zero
    /// when there are none. Present from version 4.
    pub merkle_root_asset_unlocks: Option<MerkleRootAssetUnlocks>,
    /// Adaptive block size commitment. Present from version 5.
    pub block_size: Option<BlockSizeCommitment>,
    /// Witness merkle root. Present from version 5.
    pub merkle_root_witnesses: Option<MerkleRootWitnesses>,
}

// Version-gated fields preserve the shape of payloads persisted through binary serde.
#[cfg(feature = "serde")]
impl serde::Serialize for CoinbasePayload {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let len = match self.version {
            0..=3 => 7,
            4 => 8,
            _ => 10,
        };
        let mut state = serializer.serialize_struct("CoinbasePayload", len)?;
        state.serialize_field("version", &self.version)?;
        state.serialize_field("height", &self.height)?;
        state.serialize_field("merkle_root_masternode_list", &self.merkle_root_masternode_list)?;
        state.serialize_field("merkle_root_quorums", &self.merkle_root_quorums)?;
        state.serialize_field("best_cl_height", &self.best_cl_height)?;
        state.serialize_field("best_cl_signature", &self.best_cl_signature)?;
        state.serialize_field("asset_locked_amount", &self.asset_locked_amount)?;
        if self.version >= 4 {
            state.serialize_field("merkle_root_asset_unlocks", &self.merkle_root_asset_unlocks)?;
        }
        if self.version >= 5 {
            state.serialize_field("block_size", &self.block_size)?;
            state.serialize_field("merkle_root_witnesses", &self.merkle_root_witnesses)?;
        }
        state.end()
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for CoinbasePayload {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        const FIELDS: &[&str] = &[
            "version",
            "height",
            "merkle_root_masternode_list",
            "merkle_root_quorums",
            "best_cl_height",
            "best_cl_signature",
            "asset_locked_amount",
            "merkle_root_asset_unlocks",
            "block_size",
            "merkle_root_witnesses",
        ];

        struct CoinbasePayloadVisitor;

        impl<'de> Visitor<'de> for CoinbasePayloadVisitor {
            type Value = CoinbasePayload;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a coinbase payload")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                macro_rules! next {
                    ($index:expr) => {
                        seq.next_element()?
                            .ok_or_else(|| de::Error::invalid_length($index, &self))?
                    };
                }
                let version: u16 = next!(0);
                Ok(CoinbasePayload {
                    version,
                    height: next!(1),
                    merkle_root_masternode_list: next!(2),
                    merkle_root_quorums: next!(3),
                    best_cl_height: next!(4),
                    best_cl_signature: next!(5),
                    asset_locked_amount: next!(6),
                    // Read only from version 4: earlier payloads were written without it.
                    merkle_root_asset_unlocks: if version >= 4 {
                        next!(7)
                    } else {
                        None
                    },
                    block_size: if version >= 5 {
                        next!(8)
                    } else {
                        None
                    },
                    merkle_root_witnesses: if version >= 5 {
                        next!(9)
                    } else {
                        None
                    },
                })
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut version = None;
                let mut height = None;
                let mut merkle_root_masternode_list = None;
                let mut merkle_root_quorums = None;
                let mut best_cl_height = None;
                let mut best_cl_signature = None;
                let mut asset_locked_amount = None;
                let mut merkle_root_asset_unlocks = None;
                let mut block_size = None;
                let mut merkle_root_witnesses = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "version" => version = Some(map.next_value()?),
                        "height" => height = Some(map.next_value()?),
                        "merkle_root_masternode_list" => {
                            merkle_root_masternode_list = Some(map.next_value()?)
                        }
                        "merkle_root_quorums" => merkle_root_quorums = Some(map.next_value()?),
                        "best_cl_height" => best_cl_height = map.next_value()?,
                        "best_cl_signature" => best_cl_signature = map.next_value()?,
                        "asset_locked_amount" => asset_locked_amount = map.next_value()?,
                        "merkle_root_asset_unlocks" => {
                            merkle_root_asset_unlocks = map.next_value()?
                        }
                        "block_size" => block_size = map.next_value()?,
                        "merkle_root_witnesses" => merkle_root_witnesses = map.next_value()?,
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                // `merkle_root_asset_unlocks` only exists from version 4, as in `visit_seq`;
                // reject it rather than drop it silently on the next encode.
                let version: u16 = version.ok_or_else(|| de::Error::missing_field("version"))?;
                if version < 4 && merkle_root_asset_unlocks.is_some() {
                    return Err(de::Error::custom(
                        "merkle_root_asset_unlocks only exists from version 4",
                    ));
                }
                if version < 5 && block_size.is_some() {
                    return Err(de::Error::custom("block_size only exists from version 5"));
                }
                if version < 5 && merkle_root_witnesses.is_some() {
                    return Err(de::Error::custom(
                        "merkle_root_witnesses only exists from version 5",
                    ));
                }
                Ok(CoinbasePayload {
                    version,
                    height: height.ok_or_else(|| de::Error::missing_field("height"))?,
                    merkle_root_masternode_list: merkle_root_masternode_list
                        .ok_or_else(|| de::Error::missing_field("merkle_root_masternode_list"))?,
                    merkle_root_quorums: merkle_root_quorums
                        .ok_or_else(|| de::Error::missing_field("merkle_root_quorums"))?,
                    best_cl_height,
                    best_cl_signature,
                    asset_locked_amount,
                    merkle_root_asset_unlocks,
                    block_size,
                    merkle_root_witnesses,
                })
            }
        }

        deserializer.deserialize_struct("CoinbasePayload", FIELDS, CoinbasePayloadVisitor)
    }
}

impl CoinbasePayload {
    /// Latest spec version of the Coinbase payload.
    pub const CURRENT_VERSION: u16 = 3;

    /// Create a new Coinbase payload at [`Self::CURRENT_VERSION`].
    pub fn new(
        height: u32,
        merkle_root_masternode_list: MerkleRootMasternodeList,
        merkle_root_quorums: MerkleRootQuorums,
        best_cl_height: Option<u32>,
        best_cl_signature: Option<BLSSignature>,
        asset_locked_amount: Option<u64>,
    ) -> Self {
        Self {
            version: Self::CURRENT_VERSION,
            height,
            merkle_root_masternode_list,
            merkle_root_quorums,
            best_cl_height,
            best_cl_signature,
            asset_locked_amount,
            merkle_root_asset_unlocks: None,
            block_size: None,
            merkle_root_witnesses: None,
        }
    }

    /// The payload of `coinbase`, read as far as this crate knows its layout.
    ///
    /// The transaction decoder keeps a payload raw when bytes follow the fields this crate
    /// knows, as they do in a newer version that appends fields. Dash Core only appends fields in
    /// a new version, so a raw payload of a version newer than this crate decodes is read as the
    /// newest version it decodes, leaving the newer fields out. Should a later version change
    /// the meaning of a field this crate knows, this has to change with it. The result keeps the
    /// payload's `version`, so it does not encode to the payload's bytes.
    ///
    /// `None` for a transaction without a coinbase payload, a raw payload of a version this
    /// crate decodes, which Dash Core never produces, or one too short for the fields this crate
    /// knows.
    pub fn from_coinbase_tx(coinbase: &Transaction) -> Option<CoinbasePayload> {
        match &coinbase.special_transaction_payload {
            Some(TransactionPayload::CoinbasePayloadType(payload)) => Some(payload.clone()),
            Some(TransactionPayload::RawPayloadType(tx_type, bytes))
                if *tx_type == TransactionType::Coinbase.to_u16() =>
            {
                CoinbasePayload::consensus_decode(&mut &bytes[..])
                    .ok()
                    .filter(|payload| payload.version > NEWEST_DECODED_VERSION)
            }
            _ => None,
        }
    }

    /// The ChainLock signature this coinbase carries for member selection at
    /// `block_height`, as Dash Core's `GetNonNullCoinbaseChainlock` reads it
    /// (`src/evo/cbtx.cpp:200-211`) short of `IsValid()`, which the caller
    /// checks: `Some` when the payload is version 3 or later, its height is
    /// `block_height`, its signature is not all zeros and its
    /// `bestCLHeightDiff` is below `block_height`.
    pub fn chain_lock_candidate(&self, block_height: u32) -> Option<BLSSignature> {
        if self.version < 3
            || self.height != block_height
            || !self.best_cl_height.is_some_and(|diff| diff < block_height)
        {
            return None;
        }
        self.best_cl_signature.filter(|signature| !signature.is_zeroed())
    }

    /// The size of the payload in bytes.
    /// version(2) + height(4) + merkle_root_masternode_list(32) + merkle_root_quorums(32)
    /// in addition to the above, if version >= 3: asset_locked_amount(8) + best_cl_height(compact_size) +
    /// best_cl_signature(96)
    /// in addition to the above, if version >= 4: merkle_root_asset_unlocks(32)
    /// in addition to the above, if version >= 5: block_size(20) + merkle_root_witnesses(32)
    pub fn size(&self) -> usize {
        let mut size: usize = 2 + 4 + 32;
        if self.version >= 2 {
            size += 32; // merkle_root_quorums
        }
        if self.version >= 3 {
            size += 96;
            if let Some(best_cl_height) = self.best_cl_height {
                size += compact_size_len(best_cl_height);
            }
            size += 8;
        }
        if self.version >= 4 {
            size += 32;
        }
        if self.version >= 5 {
            size += 20 + 32;
        }
        size
    }
}

// Version-gated fields preserve the shape of payloads persisted through bincode.
#[cfg(feature = "bincode")]
impl bincode::Encode for CoinbasePayload {
    fn encode<E: bincode::enc::Encoder>(
        &self,
        encoder: &mut E,
    ) -> Result<(), bincode::error::EncodeError> {
        self.version.encode(encoder)?;
        self.height.encode(encoder)?;
        self.merkle_root_masternode_list.encode(encoder)?;
        self.merkle_root_quorums.encode(encoder)?;
        self.best_cl_height.encode(encoder)?;
        self.best_cl_signature.encode(encoder)?;
        self.asset_locked_amount.encode(encoder)?;
        if self.version >= 4 {
            self.merkle_root_asset_unlocks.encode(encoder)?;
        }
        if self.version >= 5 {
            self.block_size.encode(encoder)?;
            self.merkle_root_witnesses.encode(encoder)?;
        }
        Ok(())
    }
}

#[cfg(feature = "bincode")]
impl<C> bincode::Decode<C> for CoinbasePayload {
    fn decode<D: bincode::de::Decoder<Context = C>>(
        decoder: &mut D,
    ) -> Result<Self, bincode::error::DecodeError> {
        let version = u16::decode(decoder)?;
        Ok(CoinbasePayload {
            version,
            height: Decode::decode(decoder)?,
            merkle_root_masternode_list: Decode::decode(decoder)?,
            merkle_root_quorums: Decode::decode(decoder)?,
            best_cl_height: Decode::decode(decoder)?,
            best_cl_signature: Decode::decode(decoder)?,
            asset_locked_amount: Decode::decode(decoder)?,
            merkle_root_asset_unlocks: if version >= 4 {
                Decode::decode(decoder)?
            } else {
                None
            },
            block_size: if version >= 5 {
                Decode::decode(decoder)?
            } else {
                None
            },
            merkle_root_witnesses: if version >= 5 {
                Decode::decode(decoder)?
            } else {
                None
            },
        })
    }
}

#[cfg(feature = "bincode")]
bincode::impl_borrow_decode!(CoinbasePayload);

impl Encodable for CoinbasePayload {
    fn consensus_encode<W: io::Write + ?Sized>(&self, w: &mut W) -> Result<usize, io::Error> {
        let mut len = 0;
        len += self.version.consensus_encode(w)?;
        len += self.height.consensus_encode(w)?;
        len += self.merkle_root_masternode_list.consensus_encode(w)?;
        if self.version >= 2 {
            len += self.merkle_root_quorums.consensus_encode(w)?;
        }
        if self.version >= 3 {
            if let Some(best_cl_height) = self.best_cl_height {
                len += write_compact_size(w, best_cl_height)?;
            } else {
                return Err(Error::new(ErrorKind::InvalidInput, "best_cl_height is not set"));
            }

            if let Some(ref best_cl_signature) = self.best_cl_signature {
                len += best_cl_signature.consensus_encode(w)?;
            } else {
                return Err(Error::new(ErrorKind::InvalidInput, "best_cl_signature is not set"));
            }

            if let Some(asset_locked_amount) = self.asset_locked_amount {
                len += asset_locked_amount.consensus_encode(w)?;
            } else {
                return Err(Error::new(ErrorKind::InvalidInput, "asset_locked_amount is not set"));
            }
        }
        if self.version >= 4 {
            if let Some(merkle_root_asset_unlocks) = self.merkle_root_asset_unlocks {
                len += merkle_root_asset_unlocks.consensus_encode(w)?;
            } else {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "merkle_root_asset_unlocks is not set",
                ));
            }
        }
        if self.version >= 5 {
            let block_size = self
                .block_size
                .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "block_size is not set"))?;
            len += block_size.control.consensus_encode(w)?;
            len += block_size.buffer.consensus_encode(w)?;
            len += block_size.counted.consensus_encode(w)?;
            let root = self.merkle_root_witnesses.ok_or_else(|| {
                Error::new(ErrorKind::InvalidInput, "merkle_root_witnesses is not set")
            })?;
            len += root.consensus_encode(w)?;
        }
        Ok(len)
    }
}

impl Decodable for CoinbasePayload {
    fn consensus_decode<R: io::Read + ?Sized>(r: &mut R) -> Result<Self, encode::Error> {
        let version = u16::consensus_decode(r)?;
        let height = u32::consensus_decode(r)?;
        let merkle_root_masternode_list = MerkleRootMasternodeList::consensus_decode(r)?;
        let merkle_root_quorums = if version >= 2 {
            MerkleRootQuorums::consensus_decode(r)?
        } else {
            MerkleRootQuorums::all_zeros()
        };
        let best_cl_height = if version >= 3 {
            // Core reads it with `COMPACTSIZE`, whose `ReadCompactSize` range check refuses a
            // value above `MAX_SIZE`.
            let diff = read_compact_size(r)?;
            if u64::from(diff) > MAX_COMPACT_SIZE {
                return Err(encode::Error::ParseFailed("bestCLHeightDiff larger than MAX_SIZE"));
            }
            Some(diff)
        } else {
            None
        };
        let best_cl_signature = if version >= 3 {
            Some(BLSSignature::consensus_decode(r)?)
        } else {
            None
        };
        let asset_locked_amount = if version >= 3 {
            Some(u64::consensus_decode(r)?)
        } else {
            None
        };
        let merkle_root_asset_unlocks = if version >= 4 {
            Some(MerkleRootAssetUnlocks::consensus_decode(r)?)
        } else {
            None
        };
        let block_size = if version >= 5 {
            Some(BlockSizeCommitment {
                control: u64::consensus_decode(r)?,
                buffer: u64::consensus_decode(r)?,
                counted: u32::consensus_decode(r)?,
            })
        } else {
            None
        };
        let merkle_root_witnesses = if version >= 5 {
            Some(MerkleRootWitnesses::consensus_decode(r)?)
        } else {
            None
        };
        Ok(CoinbasePayload {
            version,
            height,
            merkle_root_masternode_list,
            merkle_root_quorums,
            best_cl_height,
            best_cl_signature,
            asset_locked_amount,
            merkle_root_asset_unlocks,
            block_size,
            merkle_root_witnesses,
        })
    }
}

#[cfg(test)]
mod tests {

    use crate::Transaction;
    use crate::bls_sig_utils::BLSSignature;
    use crate::consensus::encode::MAX_COMPACT_SIZE;
    use crate::consensus::{Decodable, Encodable, deserialize, serialize};
    use crate::hash_types::{
        MerkleRootAssetUnlocks, MerkleRootMasternodeList, MerkleRootQuorums, MerkleRootWitnesses,
    };
    use crate::io::ErrorKind;
    use crate::network::message_sml::MnListDiff;
    use crate::transaction::special_transaction::TransactionPayload;
    use crate::transaction::special_transaction::coinbase::{BlockSizeCommitment, CoinbasePayload};
    use crate::transaction::tests::coinbase_v5_payload_bytes;
    use test_case::test_case;

    /// The coinbase payload of the mainnet block 2227096 (after v20).
    fn mainnet_v20_payload() -> CoinbasePayload {
        let diff: MnListDiff = deserialize(include_bytes!(
            "../../../../tests/data/test_DML_diffs/mn_list_diff_0_2227096.bin"
        ))
        .expect("the fixture decodes");
        match diff.coinbase_tx.special_transaction_payload {
            Some(TransactionPayload::CoinbasePayloadType(payload)) => payload,
            other => panic!("the fixture's coinbase carries a coinbase payload, got {other:?}"),
        }
    }

    /// One case per clause of Dash Core's `GetNonNullCoinbaseChainlock`
    /// (`src/evo/cbtx.cpp:206-207`), with `IsValid()` short of the parser.
    #[test_case(|_| {}, 0, true; "accepted")]
    #[test_case(|p| p.version = 2, 0, false; "nVersion below CLSIG_AND_BALANCE")]
    #[test_case(|_| {}, 1, false; "nHeight not the block height")]
    #[test_case(|p| p.best_cl_signature = Some(BLSSignature::from([0; 96])), 0, false;
        "bestCLSignature all zero")]
    #[test_case(|p| p.best_cl_height = Some(p.height), 0, false; "bestCLHeightDiff not below height")]
    fn chain_lock_candidate_follows_get_non_null_coinbase_chainlock(
        edit: fn(&mut CoinbasePayload),
        height_offset: u32,
        accepted: bool,
    ) {
        let mut payload = mainnet_v20_payload();
        let signature = payload.best_cl_signature.filter(|signature| !signature.is_zeroed());
        assert!(signature.is_some(), "the fixture block carries a ChainLock");
        let block_height = payload.height + height_offset;
        edit(&mut payload);
        assert_eq!(payload.chain_lock_candidate(block_height), signature.filter(|_| accepted));
    }

    #[test]
    fn size() {
        let test_cases: &[(usize, u16)] = &[(38, 1), (70, 2), (177, 3), (209, 4), (261, 5)];
        for (want, version) in test_cases.iter() {
            let payload = CoinbasePayload {
                height: 1000,
                version: *version,
                merkle_root_masternode_list: MerkleRootMasternodeList::all_zeros(),
                merkle_root_quorums: MerkleRootQuorums::all_zeros(),
                best_cl_height: Some(900),
                best_cl_signature: Some(BLSSignature::from([0; 96])),
                asset_locked_amount: Some(10000),
                merkle_root_asset_unlocks: Some(MerkleRootAssetUnlocks::all_zeros()),
                block_size: Some(BlockSizeCommitment {
                    control: 256_000_000,
                    buffer: 256_000_000,
                    counted: 0,
                }),
                merkle_root_witnesses: Some(MerkleRootWitnesses::from_byte_array([0xcd; 32])),
            };
            assert_eq!(payload.size(), *want);
            let actual = payload.consensus_encode(&mut Vec::new()).unwrap();
            assert_eq!(actual, *want);
        }
    }

    #[test]
    fn regression_test_version_1_payload_decode() {
        // Regression test for coinbase payload version 1 over-reading bug
        // This is the exact payload from block 1028171 that was causing the issue
        let payload_hex =
            "01004bb00f002176daba0c98fecfa0903fa527d118fbb704c497ee6ab817945e68ba9ba8743b";
        let payload_bytes = hex_conservative::decode_to_vec(payload_hex).unwrap();

        // Verify payload is 38 bytes (version 1 should be: 2+4+32 = 38 bytes)
        assert_eq!(payload_bytes.len(), 38);

        let mut cursor = std::io::Cursor::new(&payload_bytes);
        let coinbase_payload = CoinbasePayload::consensus_decode(&mut cursor).unwrap();

        // Verify the payload was decoded correctly
        assert_eq!(coinbase_payload.version, 1);
        assert_eq!(coinbase_payload.height, 1028171); // 0x0fb04b in little endian

        // Most importantly: verify we consumed exactly the payload length (no over-reading)
        assert_eq!(
            cursor.position() as usize,
            payload_bytes.len(),
            "Decoder over-read the payload! This indicates the version 1 fix is not working"
        );

        // Verify the size calculation matches
        assert_eq!(coinbase_payload.size(), 38);

        // Verify encoding produces the same length
        let encoded_len = coinbase_payload.consensus_encode(&mut Vec::new()).unwrap();
        assert_eq!(encoded_len, 38);
    }

    #[test]
    fn test_version_conditional_fields() {
        // Test that merkle_root_quorums is only included for version >= 2

        // Version 1: should NOT include merkle_root_quorums
        let payload_v1 = CoinbasePayload {
            version: 1,
            height: 1000,
            merkle_root_masternode_list: MerkleRootMasternodeList::all_zeros(),
            merkle_root_quorums: MerkleRootQuorums::all_zeros(),
            best_cl_height: None,
            best_cl_signature: None,
            asset_locked_amount: None,
            merkle_root_asset_unlocks: None,
            block_size: None,
            merkle_root_witnesses: None,
        };
        assert_eq!(payload_v1.size(), 38); // 2 + 4 + 32 = 38 (no quorum root)

        // Version 2: should include merkle_root_quorums
        let payload_v2 = CoinbasePayload {
            version: 2,
            height: 1000,
            merkle_root_masternode_list: MerkleRootMasternodeList::all_zeros(),
            merkle_root_quorums: MerkleRootQuorums::all_zeros(),
            best_cl_height: None,
            best_cl_signature: None,
            asset_locked_amount: None,
            merkle_root_asset_unlocks: None,
            block_size: None,
            merkle_root_witnesses: None,
        };
        assert_eq!(payload_v2.size(), 70); // 2 + 4 + 32 + 32 = 70 (includes quorum root)

        // Test round-trip encoding/decoding for both versions
        let mut encoded_v1 = Vec::new();
        let len_v1 = payload_v1.consensus_encode(&mut encoded_v1).unwrap();
        assert_eq!(len_v1, 38);
        assert_eq!(encoded_v1.len(), 38);

        let mut encoded_v2 = Vec::new();
        let len_v2 = payload_v2.consensus_encode(&mut encoded_v2).unwrap();
        assert_eq!(len_v2, 70);
        assert_eq!(encoded_v2.len(), 70);

        // Decode and verify
        let decoded_v1 =
            CoinbasePayload::consensus_decode(&mut std::io::Cursor::new(&encoded_v1)).unwrap();
        assert_eq!(decoded_v1.version, 1);
        assert_eq!(decoded_v1.height, 1000);

        let decoded_v2 =
            CoinbasePayload::consensus_decode(&mut std::io::Cursor::new(&encoded_v2)).unwrap();
        assert_eq!(decoded_v2.version, 2);
        assert_eq!(decoded_v2.height, 1000);
    }

    #[test]
    fn version_4_round_trips_the_asset_unlocks_root() {
        let root = MerkleRootAssetUnlocks::from_byte_array([0xab; 32]);
        let payload = CoinbasePayload {
            version: 4,
            height: 1000,
            merkle_root_masternode_list: MerkleRootMasternodeList::all_zeros(),
            merkle_root_quorums: MerkleRootQuorums::all_zeros(),
            best_cl_height: Some(900),
            best_cl_signature: Some(BLSSignature::from([0; 96])),
            asset_locked_amount: Some(10000),
            merkle_root_asset_unlocks: Some(root),
            block_size: None,
            merkle_root_witnesses: None,
        };

        let mut encoded = Vec::new();
        payload.consensus_encode(&mut encoded).unwrap();
        // The root follows `asset_locked_amount` at the end of the payload.
        assert_eq!(&encoded[encoded.len() - 32..], &[0xab; 32]);

        let mut cursor = std::io::Cursor::new(&encoded);
        let decoded = CoinbasePayload::consensus_decode(&mut cursor).unwrap();
        assert_eq!(decoded, payload);
        assert_eq!(cursor.position() as usize, encoded.len());
    }

    #[test]
    fn version_5_round_trips_both_commitments() {
        let bytes = coinbase_v5_payload_bytes();
        let decoded: CoinbasePayload = deserialize(&bytes).unwrap();
        assert_eq!(
            decoded.block_size,
            Some(BlockSizeCommitment {
                control: 0x0102030405060708,
                buffer: 0x1112131415161718,
                counted: 0x21222324,
            })
        );
        assert_eq!(
            decoded.merkle_root_witnesses,
            Some(MerkleRootWitnesses::from_byte_array([0xcd; 32]))
        );
        assert_eq!(serialize(&decoded), bytes);
    }

    #[test_case(256_000_000, 256_000_000, 2_000_000; "initial state")]
    #[test_case(256_000_843, 256_006_744, 2_000_029; "fractional state")]
    #[test_case(u64::MAX, 1, 0; "wraps on overflow")]
    fn block_size_limit(control: u64, buffer: u64, expected: u64) {
        assert_eq!(
            BlockSizeCommitment {
                control,
                buffer,
                counted: 0
            }
            .limit(),
            expected
        );
    }

    #[test]
    fn best_cl_height_diff_over_max_size_fails_to_decode() {
        let payload = |best_cl_height| CoinbasePayload {
            version: 3,
            height: 1000,
            merkle_root_masternode_list: MerkleRootMasternodeList::all_zeros(),
            merkle_root_quorums: MerkleRootQuorums::all_zeros(),
            best_cl_height: Some(best_cl_height),
            best_cl_signature: Some(BLSSignature::from([0; 96])),
            asset_locked_amount: Some(10000),
            merkle_root_asset_unlocks: None,
            block_size: None,
            merkle_root_witnesses: None,
        };
        let decode = |p: CoinbasePayload| {
            let mut encoded = Vec::new();
            p.consensus_encode(&mut encoded).unwrap();
            CoinbasePayload::consensus_decode(&mut encoded.as_slice())
        };
        let max = u32::try_from(MAX_COMPACT_SIZE).unwrap();
        assert!(decode(payload(max)).is_ok());
        assert!(decode(payload(max + 1)).is_err());
    }

    #[test_case(|p| { p.version = 4; p.merkle_root_asset_unlocks = None; }; "version 4 without asset unlocks root")]
    #[test_case(|p| p.block_size = None; "version 5 without block size")]
    #[test_case(|p| p.merkle_root_witnesses = None; "version 5 without witness root")]
    fn missing_versioned_field_fails_to_encode(edit: fn(&mut CoinbasePayload)) {
        let mut payload: CoinbasePayload = deserialize(&coinbase_v5_payload_bytes()).unwrap();
        edit(&mut payload);
        assert_eq!(
            payload.consensus_encode(&mut Vec::new()).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }

    #[cfg(any(feature = "serde", feature = "bincode"))]
    #[cfg_attr(feature = "serde", derive(serde::Serialize))]
    #[cfg_attr(feature = "bincode", derive(bincode::Encode))]
    struct PreV4CoinbasePayload {
        version: u16,
        height: u32,
        merkle_root_masternode_list: MerkleRootMasternodeList,
        merkle_root_quorums: MerkleRootQuorums,
        best_cl_height: Option<u32>,
        best_cl_signature: Option<BLSSignature>,
        asset_locked_amount: Option<u64>,
    }

    #[cfg(any(feature = "serde", feature = "bincode"))]
    #[cfg_attr(feature = "serde", derive(serde::Serialize))]
    #[cfg_attr(feature = "bincode", derive(bincode::Encode))]
    struct PreV5CoinbasePayload {
        version: u16,
        height: u32,
        merkle_root_masternode_list: MerkleRootMasternodeList,
        merkle_root_quorums: MerkleRootQuorums,
        best_cl_height: Option<u32>,
        best_cl_signature: Option<BLSSignature>,
        asset_locked_amount: Option<u64>,
        merkle_root_asset_unlocks: Option<MerkleRootAssetUnlocks>,
    }

    #[cfg(any(feature = "serde", feature = "bincode"))]
    fn v3_payloads() -> (CoinbasePayload, PreV4CoinbasePayload) {
        let payload = CoinbasePayload {
            version: 3,
            height: 1000,
            merkle_root_masternode_list: MerkleRootMasternodeList::from_byte_array([1; 32]),
            merkle_root_quorums: MerkleRootQuorums::from_byte_array([2; 32]),
            best_cl_height: Some(900),
            best_cl_signature: Some(BLSSignature::from([3; 96])),
            asset_locked_amount: Some(10000),
            merkle_root_asset_unlocks: None,
            block_size: None,
            merkle_root_witnesses: None,
        };
        let pre_v4 = PreV4CoinbasePayload {
            version: 3,
            height: 1000,
            merkle_root_masternode_list: payload.merkle_root_masternode_list,
            merkle_root_quorums: payload.merkle_root_quorums,
            best_cl_height: Some(900),
            best_cl_signature: Some(BLSSignature::from([3; 96])),
            asset_locked_amount: Some(10000),
        };
        (payload, pre_v4)
    }

    #[cfg(any(feature = "serde", feature = "bincode"))]
    fn v4_payloads() -> (CoinbasePayload, PreV5CoinbasePayload) {
        let payload = CoinbasePayload {
            version: 4,
            merkle_root_asset_unlocks: Some(MerkleRootAssetUnlocks::from_byte_array([0xab; 32])),
            ..v3_payloads().0
        };
        let pre_v5 = PreV5CoinbasePayload {
            version: payload.version,
            height: payload.height,
            merkle_root_masternode_list: payload.merkle_root_masternode_list,
            merkle_root_quorums: payload.merkle_root_quorums,
            best_cl_height: payload.best_cl_height,
            best_cl_signature: payload.best_cl_signature,
            asset_locked_amount: payload.asset_locked_amount,
            merkle_root_asset_unlocks: payload.merkle_root_asset_unlocks,
        };
        (payload, pre_v5)
    }

    #[cfg(feature = "bincode")]
    #[test]
    fn bincode_keeps_the_pre_v5_shapes() {
        let (v3, pre_v4) = v3_payloads();
        let (v4, pre_v5) = v4_payloads();
        let config = bincode::config::standard();
        for (payload, old_bytes) in [
            (v3, bincode::encode_to_vec(&pre_v4, config).unwrap()),
            (v4, bincode::encode_to_vec(&pre_v5, config).unwrap()),
        ] {
            assert_eq!(bincode::encode_to_vec(&payload, config).unwrap(), old_bytes);
            let (decoded, read): (CoinbasePayload, usize) =
                bincode::decode_from_slice(&old_bytes, config).unwrap();
            assert_eq!((decoded, read), (payload, old_bytes.len()));
        }
    }

    #[cfg(all(feature = "serde", feature = "bincode"))]
    #[test]
    fn binary_serde_keeps_the_pre_v5_shapes() {
        let (v3, pre_v4) = v3_payloads();
        let (v4, pre_v5) = v4_payloads();
        let config = bincode::config::standard();
        for (payload, old_bytes) in [
            (v3, bincode::serde::encode_to_vec(&pre_v4, config).unwrap()),
            (v4, bincode::serde::encode_to_vec(&pre_v5, config).unwrap()),
        ] {
            assert_eq!(bincode::serde::encode_to_vec(&payload, config).unwrap(), old_bytes);
            let (decoded, read): (CoinbasePayload, usize) =
                bincode::serde::decode_from_slice(&old_bytes, config).unwrap();
            assert_eq!((decoded, read), (payload, old_bytes.len()));
        }
    }

    #[cfg(feature = "serde")]
    #[test]
    fn json_keeps_the_pre_v5_shapes() {
        let (v3, pre_v4) = v3_payloads();
        let (v4, pre_v5) = v4_payloads();
        for (payload, old_json) in
            [(v3, serde_json::to_vec(&pre_v4).unwrap()), (v4, serde_json::to_vec(&pre_v5).unwrap())]
        {
            assert_eq!(serde_json::to_vec(&payload).unwrap(), old_json);
            assert_eq!(serde_json::from_slice::<CoinbasePayload>(&old_json).unwrap(), payload);
        }
    }

    #[cfg(feature = "bincode")]
    #[test]
    fn bincode_round_trips_the_v5_fields() {
        let payload: CoinbasePayload = deserialize(&coinbase_v5_payload_bytes()).unwrap();
        let config = bincode::config::standard();
        let bytes = bincode::encode_to_vec(&payload, config).unwrap();
        let (decoded, read): (CoinbasePayload, usize) =
            bincode::decode_from_slice(&bytes, config).unwrap();
        assert_eq!((decoded, read), (payload, bytes.len()));
    }

    #[cfg(all(feature = "serde", feature = "bincode"))]
    #[test]
    fn binary_serde_round_trips_the_v5_fields() {
        let payload: CoinbasePayload = deserialize(&coinbase_v5_payload_bytes()).unwrap();
        let config = bincode::config::standard();
        let bytes = bincode::serde::encode_to_vec(&payload, config).unwrap();
        let (decoded, read): (CoinbasePayload, usize) =
            bincode::serde::decode_from_slice(&bytes, config).unwrap();
        assert_eq!((decoded, read), (payload, bytes.len()));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn json_round_trips_the_v5_fields() {
        let payload: CoinbasePayload = deserialize(&coinbase_v5_payload_bytes()).unwrap();
        let json = serde_json::to_value(&payload).unwrap();
        assert_eq!(serde_json::from_value::<CoinbasePayload>(json).unwrap(), payload);
    }

    #[cfg(feature = "serde")]
    #[test]
    fn json_rejects_fields_from_later_versions() {
        let mut v4_json = serde_json::to_value(v4_payloads().0).unwrap();
        v4_json["version"] = 3.into();
        assert!(serde_json::from_value::<CoinbasePayload>(v4_json).is_err());

        let payload: CoinbasePayload = deserialize(&coinbase_v5_payload_bytes()).unwrap();
        let mut v5_json = serde_json::to_value(payload).unwrap();
        v5_json["version"] = 4.into();
        for field in ["block_size", "merkle_root_witnesses"] {
            let mut json = v5_json.clone();
            json[field] = serde_json::Value::Null;
            assert!(serde_json::from_value::<CoinbasePayload>(json).is_err());
        }
    }

    #[test]
    fn from_coinbase_tx_reads_the_known_fields_of_a_newer_payload() {
        let typed = mainnet_v20_payload();
        let coinbase = Transaction {
            version: 3,
            lock_time: 0,
            input: vec![],
            output: vec![],
            special_transaction_payload: Some(TransactionPayload::CoinbasePayloadType(
                typed.clone(),
            )),
        };
        assert_eq!(CoinbasePayload::from_coinbase_tx(&coinbase), Some(typed.clone()));
        let newer = coinbase.with_newer_coinbase_payload();
        let Some(TransactionPayload::RawPayloadType(tx_type, bytes)) =
            &newer.special_transaction_payload
        else {
            panic!("a raw payload");
        };
        let raw = |bytes: Vec<u8>| Transaction {
            special_transaction_payload: Some(TransactionPayload::RawPayloadType(*tx_type, bytes)),
            ..newer.clone()
        };
        let with_version = |version: u16| {
            let mut bytes = bytes.clone();
            bytes[..2].copy_from_slice(&version.to_le_bytes());
            raw(bytes)
        };

        let known_fields = CoinbasePayload {
            version: 5,
            merkle_root_asset_unlocks: Some(MerkleRootAssetUnlocks::all_zeros()),
            block_size: Some(BlockSizeCommitment {
                control: 256_000_000,
                buffer: 256_000_000,
                counted: 0,
            }),
            merkle_root_witnesses: Some(MerkleRootWitnesses::from_byte_array([0xcd; 32])),
            ..typed
        };
        for version in [6, u16::MAX] {
            assert_eq!(
                CoinbasePayload::from_coinbase_tx(&with_version(version)),
                Some(CoinbasePayload {
                    version,
                    ..known_fields.clone()
                }),
                "version {version}"
            );
        }
        for version in 0..=5 {
            assert_eq!(
                CoinbasePayload::from_coinbase_tx(&with_version(version)),
                None,
                "version {version}"
            );
        }
        for len in 0..known_fields.size() {
            assert_eq!(
                CoinbasePayload::from_coinbase_tx(&raw(bytes[..len].to_vec())),
                None,
                "cut to {len} bytes"
            );
        }
        assert_eq!(CoinbasePayload::from_coinbase_tx(&Transaction::dummy_empty()), None);
    }
}
