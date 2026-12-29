//! ECHO-512 of one 64-byte message with ARMv8's AES instructions (Core:
//! `arm_crypto_echo::FullStateRound` and `arm_neon_echo::ShiftAndMix`). As in the x86_64 backend,
//! the sixteen cells stay in vector registers for all ten rounds.

use core::arch::aarch64::*;

use super::{aes_round, mul2, xor3};
use crate::portable::echo::{COUNTER, final_block};

/// Core: `arm_neon_echo::MixColumn`.
#[target_feature(enable = "aes")]
#[inline]
fn mix_column(a: uint8x16_t, b: uint8x16_t, c: uint8x16_t, d: uint8x16_t) -> [uint8x16_t; 4] {
    let ab = veorq_u8(a, b);
    let bc = veorq_u8(b, c);
    let cd = veorq_u8(c, d);
    let abx = mul2(ab);
    let bcx = mul2(bc);
    let cdx = mul2(cd);
    [xor3(abx, bc, d), xor3(bcx, a, cd), xor3(cdx, ab, d), xor3(xor3(abx, bcx, cdx), ab, c)]
}

/// ECHO-512 of `input`.
///
/// # Safety
///
/// The CPU must have the AES instructions.
#[target_feature(enable = "aes")]
pub(crate) unsafe fn hash(input: &[u8; 64]) -> [u8; 64] {
    let buf = final_block(input);
    let word0 = |x: u32| vreinterpretq_u8_u32(vsetq_lane_u32::<0>(x, vdupq_n_u32(0)));
    let iv = word0(512);
    // SAFETY: each load reads 16 bytes inside `buf`.
    let block: [uint8x16_t; 8] =
        core::array::from_fn(|i| unsafe { vld1q_u8(buf.as_ptr().add(16 * i)) });
    let mut w: [uint8x16_t; 16] = [
        iv, iv, iv, iv, iv, iv, iv, iv, block[0], block[1], block[2], block[3], block[4], block[5],
        block[6], block[7],
    ];
    // The counter's low word never carries (it ends at 512 + 160).
    let mut counter = COUNTER;
    for _ in 0..10 {
        for cell in w.iter_mut() {
            *cell = aes_round(aes_round(*cell, vdupq_n_u8(0)), word0(counter));
            counter += 1;
        }
        // ShiftRows moves whole cells: row r of each column rotates by r.
        let [c0, c1, c2, c3] = mix_column(w[0], w[5], w[10], w[15]);
        let [c4, c5, c6, c7] = mix_column(w[4], w[9], w[14], w[3]);
        let [c8, c9, c10, c11] = mix_column(w[8], w[13], w[2], w[7]);
        let [c12, c13, c14, c15] = mix_column(w[12], w[1], w[6], w[11]);
        w = [c0, c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, c12, c13, c14, c15];
    }
    let mut out = [0u8; 64];
    for i in 0..4 {
        let v = xor3(veorq_u8(iv, block[i]), w[i], w[i + 8]);
        // SAFETY: the store writes 16 bytes inside `out`.
        unsafe { vst1q_u8(out.as_mut_ptr().add(16 * i), v) };
    }
    out
}
