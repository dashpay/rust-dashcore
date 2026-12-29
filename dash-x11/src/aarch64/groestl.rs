//! Grøstl-512 of one 64-byte message with ARMv8's AES instructions, on rows like the x86_64
//! backend (see there); Core has no such code. `aese` adds its key before SubBytes, so a round's
//! constant, moved as ShiftBytes moves the row, is that round's key.

use core::arch::aarch64::*;

use super::{mul2, xor3};
use crate::groestl_rows::{IV, PAD, Rows, SHIFT_P, SHIFT_Q, round_const, xor};

/// ShiftBytes' masks and the 14 `aese` keys of `P` or `Q`.
struct Perm {
    shift: Rows,
    keys: [Rows; 14],
}

const fn perm_tables(q: bool, shift: Rows) -> Perm {
    let mut keys = [[[0; 16]; 8]; 14];
    let mut r = 0;
    while r < 14 {
        let c = round_const(q, r as u8);
        let mut i = 0;
        while i < 8 {
            let mut b = 0;
            while b < 16 {
                keys[r][i][b] = c[i][shift[i][b] as usize];
                b += 1;
            }
            i += 1;
        }
        r += 1;
    }
    Perm {
        shift,
        keys,
    }
}

static P: Perm = perm_tables(false, SHIFT_P);
static Q: Perm = perm_tables(true, SHIFT_Q);
/// What the message's rows get before `P` (the padding and `H`), and `H` itself.
static PAD_IV: Rows = xor(PAD, IV);
static PAD_ROWS: Rows = PAD;
static IV_ROWS: Rows = IV;

#[target_feature(enable = "aes")]
#[inline]
fn load(rows: &Rows) -> [uint8x16_t; 8] {
    // SAFETY: each load reads the row's 16 bytes.
    core::array::from_fn(|i| unsafe { vld1q_u8(rows[i].as_ptr()) })
}

#[target_feature(enable = "aes")]
#[inline]
fn xor_rows(a: [uint8x16_t; 8], b: [uint8x16_t; 8]) -> [uint8x16_t; 8] {
    core::array::from_fn(|i| veorq_u8(a[i], b[i]))
}

/// MixBytes by the Grøstl submission's formula (indices mod 8): `t_i = a_i ^ a_{i+1}`,
/// `x_i = t_i ^ t_{i+3}`, `u_i = a_{i+2} ^ t_{i+4} ^ t_{i+6}`,
/// `b_i = 2·(2·x_{i+3} ^ u_{i+3}) ^ u_i`.
#[target_feature(enable = "aes")]
#[inline]
fn mix_bytes(a: [uint8x16_t; 8]) -> [uint8x16_t; 8] {
    let t: [uint8x16_t; 8] = core::array::from_fn(|i| veorq_u8(a[i], a[(i + 1) % 8]));
    let u: [uint8x16_t; 8] =
        core::array::from_fn(|i| xor3(a[(i + 2) % 8], t[(i + 4) % 8], t[(i + 6) % 8]));
    let x: [uint8x16_t; 8] = core::array::from_fn(|i| veorq_u8(t[i], t[(i + 3) % 8]));
    core::array::from_fn(|i| {
        let j = (i + 3) % 8;
        veorq_u8(mul2(veorq_u8(mul2(x[j]), u[j])), u[i])
    })
}

/// The 14 rounds of `P` or `Q`: the constant, SubBytes, ShiftBytes and MixBytes.
#[target_feature(enable = "aes")]
#[inline]
fn perm(mut s: [uint8x16_t; 8], tables: &Perm) -> [uint8x16_t; 8] {
    let shift = load(&tables.shift);
    for keys in &tables.keys {
        let k = load(keys);
        s = mix_bytes(core::array::from_fn(|i| vaeseq_u8(vqtbl1q_u8(s[i], shift[i]), k[i])));
    }
    s
}

/// Transposes the 8×8 byte matrix whose lines `2k` and `2k + 1` are the halves of `x[k]`.
#[target_feature(enable = "aes")]
#[inline]
fn transpose(x: [uint8x16_t; 4]) -> [uint8x16_t; 4] {
    // 16-bit lane i of y[k]: byte i of lines 2k and 2k + 1.
    let y = x.map(|v| vreinterpretq_u16_u8(vzip1q_u8(v, vextq_u8::<8>(v, v))));
    // 32-bit lane i of z[0] and z[1]: byte i (z[1]: i + 4) of lines 0..4; z[2], z[3]: 4..8.
    let z = [
        vzip1q_u16(y[0], y[1]),
        vzip2q_u16(y[0], y[1]),
        vzip1q_u16(y[2], y[3]),
        vzip2q_u16(y[2], y[3]),
    ]
    .map(|v| vreinterpretq_u32_u16(v));
    [vzip1q_u32(z[0], z[2]), vzip2q_u32(z[0], z[2]), vzip1q_u32(z[1], z[3]), vzip2q_u32(z[1], z[3])]
        .map(|v| vreinterpretq_u8_u32(v))
}

/// Grøstl-512 of `input`: with `H` the IV, `h = P(H ^ m) ^ Q(m) ^ H`, then columns 8..16 of
/// `P(h) ^ h`.
///
/// # Safety
///
/// The CPU must have the AES instructions.
#[target_feature(enable = "aes")]
pub(crate) unsafe fn hash(input: &[u8; 64]) -> [u8; 64] {
    // SAFETY: each load reads 16 bytes inside `input`.
    let m = transpose(core::array::from_fn(|k| unsafe { vld1q_u8(input.as_ptr().add(16 * k)) }));
    // Rows 2k and 2k + 1 of the message, columns 0..8.
    let zero = vdupq_n_u8(0);
    let m: [uint8x16_t; 8] = core::array::from_fn(|i| match i % 2 {
        0 => vcombine_u8(vget_low_u8(m[i / 2]), vget_low_u8(zero)),
        _ => vextq_u8::<8>(m[i / 2], zero),
    });
    let p = perm(xor_rows(m, load(&PAD_IV)), &P);
    let q = perm(xor_rows(m, load(&PAD_ROWS)), &Q);
    let h = xor_rows(xor_rows(p, q), load(&IV_ROWS));
    let f = xor_rows(perm(h, &P), h);
    let cols = transpose(core::array::from_fn(|k| {
        vcombine_u8(vget_high_u8(f[2 * k]), vget_high_u8(f[2 * k + 1]))
    }));
    let mut out = [0u8; 64];
    for (k, v) in cols.into_iter().enumerate() {
        // SAFETY: the store writes 16 bytes inside `out`.
        unsafe { vst1q_u8(out.as_mut_ptr().add(16 * k), v) };
    }
    out
}
