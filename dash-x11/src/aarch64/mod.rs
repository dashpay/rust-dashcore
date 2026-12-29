//! ARMv8 backends and CPU feature detection (Core: the `ENABLE_ARM_AES` part of
//! `SapphireAutoDetect`).

extern crate std;

pub(crate) mod echo;
pub(crate) mod groestl;
pub(crate) mod shavite;

use core::arch::aarch64::*;

use crate::Use;

/// The [`Use`] backends this CPU can run. An unprivileged program has to ask the operating
/// system, which `std` does.
pub(crate) fn cpu_features() -> Use {
    if std::arch::is_aarch64_feature_detected!("aes") {
        Use::AES
    } else {
        Use::STANDARD
    }
}

/// An AES round that adds its key first: AddRoundKey, SubBytes, ShiftRows, MixColumns. x86's
/// `aesenc` adds it last.
#[target_feature(enable = "aes")]
#[inline]
fn aes_round(x: uint8x16_t, key: uint8x16_t) -> uint8x16_t {
    vaesmcq_u8(vaeseq_u8(x, key))
}

/// `x * 2` in GF(2^8) for each byte.
#[target_feature(enable = "aes")]
#[inline]
fn mul2(x: uint8x16_t) -> uint8x16_t {
    let msb = vcltzq_s8(vreinterpretq_s8_u8(x));
    veorq_u8(vshlq_n_u8::<1>(x), vandq_u8(msb, vdupq_n_u8(0x1b)))
}

#[target_feature(enable = "aes")]
#[inline]
fn xor3(a: uint8x16_t, b: uint8x16_t, c: uint8x16_t) -> uint8x16_t {
    veorq_u8(veorq_u8(a, b), c)
}

/// Detection finds AES where Linux lists it and on every Apple CPU, so there the tests of the
/// backends can't pass without having run them.
#[cfg(all(test, any(target_os = "linux", target_vendor = "apple")))]
#[test]
fn aes_is_found_where_the_system_lists_it() {
    #[cfg(target_os = "linux")]
    let listed = std::fs::read_to_string("/proc/cpuinfo")
        .unwrap()
        .lines()
        .any(|l| l.starts_with("Features") && l.split_whitespace().any(|f| f == "aes"));
    #[cfg(target_vendor = "apple")]
    let listed = true;
    assert_eq!(cpu_features().contains(Use::AES), listed);
}

/// Each backend function against the portable one, when the CPU has the instructions.
#[cfg(test)]
#[test]
fn backends_match_portable() {
    use crate::portable;
    crate::backend_tests::match_portable(
        cpu_features(),
        &[
            ("echo", Use::AES, echo::hash, portable::echo::hash),
            ("groestl", Use::AES, groestl::hash, portable::groestl::hash),
            ("shavite", Use::AES, shavite::hash, portable::shavite::hash),
        ],
    );
}
