//! Where key data lives. Core keeps it in `secure_allocator` memory; a node gives its locked
//! pool, another host its own ([`SecretMemory`]).

use std::fmt;
use std::ops::DerefMut;

use secp256k1::SecretKey;
use zeroize::{Zeroize as _, ZeroizeOnDrop, Zeroizing};

/// `N` bytes that are wiped when dropped.
pub trait SecretBuf<const N: usize>:
    DerefMut<Target = [u8; N]> + ZeroizeOnDrop + Send + Sync
{
}

impl<const N: usize, T> SecretBuf<N> for T where
    T: DerefMut<Target = [u8; N]> + ZeroizeOnDrop + Send + Sync
{
}

/// The host's memory for key data. Each function gives a new zeroed buffer.
#[derive(Debug)]
pub struct SecretMemory {
    /// A `CKey`'s 32 bytes.
    pub key: fn() -> Box<dyn SecretBuf<32>>,
    /// The 64-byte hash a BIP32 derivation splits into a tweak and a chain code.
    pub hash: fn() -> Box<dyn SecretBuf<64>>,
}

impl SecretMemory {
    /// Heap memory, wiped when dropped. It can be paged out.
    pub const HEAP: SecretMemory = SecretMemory {
        key: || Box::new(Zeroizing::new([0; 32])),
        hash: || Box::new(Zeroizing::new([0; 64])),
    };
}

/// A valid secret's 32 bytes in the host's memory, as `CKey::keydata` holds them
/// (`secure_unique_ptr`). A clone takes a buffer of its own, as `CKey`'s copy does.
// Core: key.h:56-82
pub struct SecretBytes {
    bytes: Box<dyn SecretBuf<32>>,
    memory: &'static SecretMemory,
}

impl SecretBytes {
    /// `CKey::Set`: the bytes in a new buffer when they are a valid secret
    /// (`secp256k1_ec_seckey_verify`), checked first, so an invalid one takes no buffer.
    // Core: key.h:98-108, key.cpp:158-160
    pub fn new(bytes: &[u8; 32], memory: &'static SecretMemory) -> Option<SecretBytes> {
        SecretKey::from_secret_bytes(*bytes).ok().map(|key| Self::take(key, memory))
    }

    /// The host memory's copy of `key`, whose own copy is erased.
    pub(crate) fn take(mut key: SecretKey, memory: &'static SecretMemory) -> SecretBytes {
        let mut bytes = key.to_secret_bytes();
        key.non_secure_erase();
        let secret = Self::copy(&bytes, memory);
        bytes.zeroize();
        secret
    }

    fn copy(bytes: &[u8; 32], memory: &'static SecretMemory) -> SecretBytes {
        let mut buf = (memory.key)();
        buf.copy_from_slice(bytes);
        SecretBytes {
            bytes: buf,
            memory,
        }
    }

    /// `f` over the secret as libsecp256k1's type: a copy on the stack, erased when `f`
    /// returns or unwinds, where Core's libsecp reads the pool bytes in place (RP1a D49).
    /// `None` when the bytes are not a valid secret.
    pub fn with<R>(&self, f: impl FnOnce(&SecretKey) -> R) -> Option<R> {
        /// Erases its key when dropped.
        struct Erased(SecretKey);
        impl Drop for Erased {
            fn drop(&mut self) {
                self.0.non_secure_erase();
            }
        }
        let mut bytes: [u8; 32] = **self.bytes;
        let key = SecretKey::from_secret_bytes(bytes);
        bytes.zeroize();
        let key = Erased(key.ok()?);
        Some(f(&key.0))
    }

    /// The bytes in place.
    pub fn bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    pub(crate) fn memory(&self) -> &'static SecretMemory {
        self.memory
    }
}

impl Clone for SecretBytes {
    fn clone(&self) -> Self {
        Self::copy(&self.bytes, self.memory)
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        self.bytes() == other.bytes()
    }
}

impl Eq for SecretBytes {}

impl fmt::Debug for SecretBytes {
    /// Never the bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(..)")
    }
}
