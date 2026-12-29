//! SHAvite-3-512 of one 64-byte message with ARMv8's AES instructions (Core:
//! `arm_crypto_shavite::Compress`), on whole 4-word blocks like the x86_64 backend.

use core::arch::aarch64::*;

use super::aes_round;
use crate::portable::shavite::{COUNTER, IV, final_block};

/// SHAvite-3-512 of `input`.
///
/// # Safety
///
/// The CPU must have the AES instructions.
#[target_feature(enable = "aes")]
pub(crate) unsafe fn hash(input: &[u8; 64]) -> [u8; 64] {
    // SAFETY: the load reads the array's 4 words.
    let load = |x: &[u32; 4]| unsafe { vld1q_u32(x.as_ptr()) };
    let block = final_block(input);
    let zero = vdupq_n_u8(0);
    // The counter words xored in at rk[32], rk[164], rk[316] and rk[440] (count1..3 are zero).
    let ctr = |j: usize| match j {
        8 => Some([COUNTER, 0, 0, !0]),
        41 => Some([0, 0, 0, !COUNTER]),
        79 => Some([0, 0, COUNTER, !0]),
        110 => Some([0, COUNTER, 0, !0]),
        _ => None,
    };
    // rk as 112 blocks of four words.
    let mut rk = [vdupq_n_u32(0); 112];
    for (k, words) in rk.iter_mut().zip(block.as_chunks::<4>().0) {
        *k = load(words);
    }
    let mut j = 8;
    loop {
        for _ in 0..8 {
            // (rk[u - 31], rk[u - 30], rk[u - 29], rk[u - 32]) through a keyless AES round.
            let x = vreinterpretq_u8_u32(vextq_u32::<1>(rk[j - 8], rk[j - 8]));
            rk[j] = veorq_u32(vreinterpretq_u32_u8(aes_round(x, zero)), rk[j - 1]);
            if let Some(c) = ctr(j) {
                rk[j] = veorq_u32(rk[j], load(&c));
            }
            j += 1;
        }
        if j == 112 {
            break;
        }
        for _ in 0..8 {
            // rk[u..u + 4] = rk[u - 32..u - 28] ^ rk[u - 7..u - 3].
            rk[j] = veorq_u32(rk[j - 8], vextq_u32::<1>(rk[j - 2], rk[j - 1]));
            j += 1;
        }
    }
    let iv = IV.as_chunks::<4>().0;
    let iv: [uint8x16_t; 4] = core::array::from_fn(|q| vreinterpretq_u8_u32(load(&iv[q])));
    let mut p = iv;
    for keys in rk.as_chunks::<8>().0 {
        // The four rounds of one half: `aes_round` adds its key first, as they do.
        let f = |r: uint8x16_t, k: &[uint32x4_t]| {
            k.iter().fold(r, |x, k| aes_round(x, vreinterpretq_u8_u32(*k)))
        };
        let a = veorq_u8(p[0], f(p[1], &keys[..4]));
        let c = veorq_u8(p[2], f(p[3], &keys[4..]));
        // WROT: (p0, p1, p2, p3) = (p3, p0, p1, p2), with p0 and p2 updated.
        p = [p[3], a, p[1], c];
    }
    let mut out = [0u8; 64];
    for q in 0..4 {
        // SAFETY: the store writes 16 bytes inside `out`.
        unsafe { vst1q_u8(out.as_mut_ptr().add(16 * q), veorq_u8(iv[q], p[q])) };
    }
    out
}
