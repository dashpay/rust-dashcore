//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

//! Common test definitions.

#[cfg(feature = "bls")]
pub mod bls12 {
    use hex_conservative::hex;

    /// Operator public keys from the mainnet quorum at height 2300832.
    pub const OPERATOR_KEYS: [[u8; 48]; 3] = [
        hex!("86e7ea34cc084da3ed0e90649ad444df0ca25d638164a596b4fbec9567bbcf3e635a8d8457107e7fe76326f3816e34d9"),
        hex!("8b02bec7d70bb6c386ef4e201f3c01d062902079920cb037d7257110f9b6112ecad30cf20daf373813a816b0df845cfa"),
        hex!("8455cd00d19792377ac915614b06cc46f161662aaab1d5f1e73f3c3cac48a1f2991d75ba14decb308294ceaf7185ef21"),
    ];

    /// Quorum public key for the ChainLock at height 2301027.
    pub const QUORUM_PUBKEY: [u8; 48] = hex!("880d92cdfdcb2def08ee224b036dac1c52d39443c82576bfa2b9fe215265bffa129b936653bc655c3668d73c977d2e5a");

    /// ChainLock signature from height 2301027.
    pub const CHAINLOCK_SIG: [u8; 96] = hex!("ad47488b86dc296b4cc582afe99e7e32489e0f7840e40ebfb4ea959481caf757575f7a7e9c388c21b16d7c9979d4906d000fe14851dbc42e89802bab0932ac40b8cbad2076da9365e1587d53d1dec3f25a776c2fe0de2fca87e9c03408809181");

    /// The block ChainLock at height 2301027 covers.
    pub const CHAINLOCK_BLOCK_HASH: [u8; 32] =
        hex!("00000000000000029eabbaa19ca5f694b863b3f64a682c376fa50b4119ae0029");
}

#[cfg(feature = "bls")]
pub mod bls24 {
    use dash_types::Numeric;

    use crate::bls::{Bls24SecretKey, BlsShareId};

    /// A digest to sign.
    pub const DIGEST: [u8; 32] = [7; 32];

    /// Build a key from a seed byte.
    pub fn make_key(seed: u8) -> Bls24SecretKey {
        Bls24SecretKey::from_ikm(&[seed; 32]).unwrap()
    }

    /// Build a participant id from a byte.
    pub fn make_id(n: u8) -> BlsShareId {
        BlsShareId::from_lendian([n; 32])
    }
}

#[cfg(feature = "bls")]
pub mod rng {
    use core::convert::Infallible;

    use dash_pkc::__deps::rand_core::{TryCryptoRng, TryRng};

    /// A counter, not a random source: enough for reproducible draws.
    pub struct CounterRng(pub u8);

    impl TryRng for CounterRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            self.0 = self.0.wrapping_add(1);
            Ok(self.0.into())
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            self.try_next_u32().map(u64::from)
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            self.try_next_u32().map(|_| dst.fill(self.0))
        }
    }

    impl TryCryptoRng for CounterRng {}
}
