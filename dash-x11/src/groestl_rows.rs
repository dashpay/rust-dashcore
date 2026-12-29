//! Grøstl-512's constants with the state as rows, for the backends that hash one 64-byte message
//! with AES instructions: byte `j` of row `i` is byte `i` of sph's column word `j`.

/// A state as bytes: `[row][column]`.
pub(crate) type Rows = [[u8; 16]; 8];

pub(crate) const fn xor(a: Rows, b: Rows) -> Rows {
    let mut out = a;
    let mut i = 0;
    while i < 8 {
        let mut j = 0;
        while j < 16 {
            out[i][j] ^= b[i][j];
            j += 1;
        }
        i += 1;
    }
    out
}

/// AddRoundConstant of round `r`: `PC64(j << 4, r)` puts `j << 4 | r` in row 0 of column `j`;
/// `QC64(j << 4, r)` complements every byte and adds `j << 4 | r` to row 7.
pub(crate) const fn round_const(q: bool, r: u8) -> Rows {
    let (fill, row) = match q {
        false => (0, 0),
        true => (0xff, 7),
    };
    let mut c = [[fill; 16]; 8];
    let mut j = 0;
    while j < 16 {
        c[row][j] ^= (j as u8) << 4 | r;
        j += 1;
    }
    c
}

/// `H` after `groestl_big_init`: column 15 holds the output size in bits, big-endian.
pub(crate) const IV: Rows = {
    let mut c = [[0; 16]; 8];
    let be = 512u64.to_be_bytes();
    let mut i = 0;
    while i < 8 {
        c[i][15] = be[i];
        i += 1;
    }
    c
};

/// The padding of the message (columns 0..8): `0x80`, zeros, the block count 1 big-endian.
pub(crate) const PAD: Rows = {
    let mut c = [[0; 16]; 8];
    c[0][8] = 0x80;
    let be = 1u64.to_be_bytes();
    let mut i = 0;
    while i < 8 {
        c[i][15] = be[i];
        i += 1;
    }
    c
};

/// The byte shuffles before an AES round's SubBytes and ShiftRows, which moves byte `sr(b)` to `b`:
/// taking byte `(b + shift) mod 16` there rotates the row left by `shift`.
const fn shift_masks(shift: [usize; 8]) -> Rows {
    let mut m = [[0; 16]; 8];
    let mut i = 0;
    while i < 8 {
        let mut b = 0;
        while b < 16 {
            let (col, row) = (b / 4, b % 4);
            m[i][4 * ((col + row) % 4) + row] = ((b + shift[i]) % 16) as u8;
            b += 1;
        }
        i += 1;
    }
    m
}

/// ShiftBytes of `P` and of `Q`, as [`shift_masks`].
pub(crate) const SHIFT_P: Rows = shift_masks([0, 1, 2, 3, 4, 5, 6, 11]);
pub(crate) const SHIFT_Q: Rows = shift_masks([1, 3, 5, 11, 0, 2, 4, 6]);
