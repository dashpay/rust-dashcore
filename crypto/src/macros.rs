//
// This file is a part of rust-dashcore.
// SPDX-License-Identifier: CC0-1.0
// See the accompanying file LICENSE or https://creativecommons.org/publicdomain/zero/1.0
//

/// Implements `bincode` for a fixed-length byte type as its raw array.
macro_rules! impl_bincode_bytes {
    ($name:ident, $len:expr) => {
        #[cfg(feature = "bincode")]
        impl bincode::Encode for $name {
            fn encode<E: bincode::enc::Encoder>(
                &self,
                encoder: &mut E,
            ) -> Result<(), bincode::error::EncodeError> {
                bincode::Encode::encode(self.as_bytes(), encoder)
            }
        }

        #[cfg(feature = "bincode")]
        impl<C> bincode::Decode<C> for $name {
            fn decode<D: bincode::de::Decoder<Context = C>>(
                decoder: &mut D,
            ) -> Result<Self, bincode::error::DecodeError> {
                <[u8; $len] as bincode::Decode<C>>::decode(decoder).map(Self::from_bytes)
            }
        }

        #[cfg(feature = "bincode")]
        impl<'de, C> bincode::BorrowDecode<'de, C> for $name {
            fn borrow_decode<D: bincode::de::BorrowDecoder<'de, Context = C>>(
                decoder: &mut D,
            ) -> Result<Self, bincode::error::DecodeError> {
                <Self as bincode::Decode<C>>::decode(decoder)
            }
        }
    };
}

pub(crate) use impl_bincode_bytes;
