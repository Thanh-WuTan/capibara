//! Integer vector operations of x86 that the Sleigh specification declares
//! without semantics, computed on bytes for the emulator.
//!
//! Compilers use these operations in vectorized loops, such as loops that
//! decode strings, so the emulator needs them to find what the loops
//! compute. Each takes the input values of the user operation in the order
//! that the specification passes them, least significant byte first, and
//! returns the result of `size` bytes.

/// Reads element `index` of `width` bytes as an unsigned number.
fn element(bytes: &[u8], index: usize, width: usize) -> u64 {
    let mut value = 0u64;
    for byte in (0..width).rev() {
        value = value << 8 | u64::from(bytes.get(index * width + byte).copied().unwrap_or(0));
    }
    value
}

/// Reads element `index` of `width` bytes as a signed number.
fn signed(bytes: &[u8], index: usize, width: usize) -> i64 {
    let shift = 64 - 8 * width as u32;
    ((element(bytes, index, width) << shift) as i64) >> shift
}

/// Writes element `index` of `width` bytes.
fn set(out: &mut [u8], index: usize, width: usize, value: u64) {
    for byte in 0..width {
        if let Some(slot) = out.get_mut(index * width + byte) {
            *slot = (value >> (8 * byte)) as u8;
        }
    }
}

/// Applies `f` to each pair of elements of `width` bytes.
fn lanes(a: &[u8], b: &[u8], width: usize, f: impl Fn(u64, u64) -> u64) -> Vec<u8> {
    let mut out = vec![0u8; a.len()];
    for index in 0..a.len() / width {
        set(
            &mut out,
            index,
            width,
            f(element(a, index, width), element(b, index, width)),
        );
    }
    out
}

/// Applies `f` to each pair of signed elements of `width` bytes.
fn signed_lanes(a: &[u8], b: &[u8], width: usize, f: impl Fn(i64, i64) -> i64) -> Vec<u8> {
    let mut out = vec![0u8; a.len()];
    for index in 0..a.len() / width {
        set(
            &mut out,
            index,
            width,
            f(signed(a, index, width), signed(b, index, width)) as u64,
        );
    }
    out
}

fn saturate_signed(value: i64, width: usize) -> i64 {
    let bits = 8 * width as u32;
    value.clamp(-(1i64 << (bits - 1)), (1i64 << (bits - 1)) - 1)
}

fn saturate_unsigned(value: i64, width: usize) -> i64 {
    value.clamp(0, (1i64 << (8 * width as u32)) - 1)
}

/// Returns the shift count of a shift by an immediate or by the low 64 bits
/// of a register.
fn count(bytes: &[u8]) -> u64 {
    element(bytes, 0, bytes.len().min(8))
}

/// Shuffles words: word `index` of the result, for `index` in `range`,
/// comes from word `offset` plus two bits of `order`.
fn shuffle_words(
    source: &[u8],
    order: u64,
    range: std::ops::Range<usize>,
    offset: usize,
) -> Vec<u8> {
    let mut out = source.to_vec();
    for (position, index) in range.enumerate() {
        let from = offset + ((order >> (2 * position)) & 3) as usize;
        set(&mut out, index, 2, element(source, from, 2));
    }
    out
}

/// Widens the low elements of `source` from `from` to `to` bytes.
fn widen(source: &[u8], from: usize, to: usize, size: usize, sign: bool) -> Vec<u8> {
    let mut out = vec![0u8; size];
    for index in 0..size / to {
        let value = if sign {
            signed(source, index, from) as u64
        } else {
            element(source, index, from)
        };
        set(&mut out, index, to, value);
    }
    out
}

/// Packs the elements of two values into elements of half the width, with
/// saturation.
fn pack(a: &[u8], b: &[u8], width: usize, unsigned: bool) -> Vec<u8> {
    let half = width / 2;
    let count = a.len() / width;
    let mut out = vec![0u8; a.len()];
    for (part, source) in [a, b].into_iter().enumerate() {
        for index in 0..count {
            let value = signed(source, index, width);
            let packed = if unsigned {
                saturate_unsigned(value, half)
            } else {
                saturate_signed(value, half)
            };
            set(&mut out, part * count + index, half, packed as u64);
        }
    }
    out
}

/// Computes CRC-32C, which the crc32 instruction computes, over `data`.
fn crc32c(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0x82f6_3b78
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// Computes a user operation, or returns None if it isn't one of these.
pub(crate) fn user_op(name: &str, inputs: &[Vec<u8>], size: usize) -> Option<Vec<u8>> {
    let a = inputs.first().map(Vec::as_slice).unwrap_or(&[]);
    let b = inputs.get(1).map(Vec::as_slice).unwrap_or(&[]);
    let imm = || inputs.get(2).map_or(0, |bytes| count(bytes));
    let mut out = match name {
        "pshufb" => {
            let length = a.len();
            if length == 0 || !length.is_power_of_two() {
                return None;
            }
            (0..length)
                .map(|index| {
                    let selector = b.get(index).copied().unwrap_or(0);
                    if selector & 0x80 != 0 {
                        0
                    } else {
                        a[usize::from(selector) & (length - 1)]
                    }
                })
                .collect()
        }
        "pshuflw" => shuffle_words(b, imm(), 0..4, 0),
        "pshufhw" => shuffle_words(b, imm(), 4..8, 4),
        "pshufw" => shuffle_words(b, imm(), 0..4, 0),
        "punpcklqdq" => {
            let mut out = a.get(..8)?.to_vec();
            out.extend_from_slice(b.get(..8)?);
            out
        }
        "psllw" => {
            let shift = count(b);
            lanes(
                a,
                a,
                2,
                |x, _| if shift > 15 { 0 } else { (x << shift) & 0xffff },
            )
        }
        "psraw" => {
            let shift = count(b).min(15) as u32;
            signed_lanes(a, a, 2, |x, _| x >> shift)
        }
        "paddusb" => signed_lanes(a, b, 1, |x, y| {
            saturate_unsigned((x as u8) as i64 + (y as u8) as i64, 1)
        }),
        "paddusw" => signed_lanes(a, b, 2, |x, y| {
            saturate_unsigned((x as u16) as i64 + (y as u16) as i64, 2)
        }),
        "psubusb" => signed_lanes(a, b, 1, |x, y| {
            saturate_unsigned((x as u8) as i64 - (y as u8) as i64, 1)
        }),
        "psubusw" => signed_lanes(a, b, 2, |x, y| {
            saturate_unsigned((x as u16) as i64 - (y as u16) as i64, 2)
        }),
        "paddsb" => signed_lanes(a, b, 1, |x, y| saturate_signed(x + y, 1)),
        "paddsw" => signed_lanes(a, b, 2, |x, y| saturate_signed(x + y, 2)),
        "psubsb" => signed_lanes(a, b, 1, |x, y| saturate_signed(x - y, 1)),
        "psubsw" => signed_lanes(a, b, 2, |x, y| saturate_signed(x - y, 2)),
        "pavgb" => lanes(a, b, 1, |x, y| (x + y + 1) >> 1),
        "pavgw" => lanes(a, b, 2, |x, y| (x + y + 1) >> 1),
        "pabsb" => signed_lanes(b, b, 1, |x, _| x.abs()),
        "pabsw" => signed_lanes(b, b, 2, |x, _| x.abs()),
        "pabsd" => signed_lanes(b, b, 4, |x, _| x.abs()),
        "pmulhw" => signed_lanes(a, b, 2, |x, y| (x * y) >> 16),
        "pmulhuw" => lanes(a, b, 2, |x, y| (x * y) >> 16),
        "pmulld" => lanes(a, b, 4, |x, y| x.wrapping_mul(y)),
        "pmuldq" => {
            let mut out = vec![0u8; a.len()];
            for index in 0..a.len() / 8 {
                let product = signed(a, 2 * index, 4).wrapping_mul(signed(b, 2 * index, 4));
                set(&mut out, index, 8, product as u64);
            }
            out
        }
        "pmaddwd" => {
            let mut out = vec![0u8; a.len()];
            for index in 0..a.len() / 4 {
                let low = signed(a, 2 * index, 2) * signed(b, 2 * index, 2);
                let high = signed(a, 2 * index + 1, 2) * signed(b, 2 * index + 1, 2);
                set(&mut out, index, 4, (low + high) as u64);
            }
            out
        }
        "psadbw" => {
            let mut out = vec![0u8; a.len()];
            for group in 0..a.len() / 8 {
                let sum: u64 = (0..8)
                    .map(|index| {
                        let x = element(a, 8 * group + index, 1) as i64;
                        let y = element(b, 8 * group + index, 1) as i64;
                        (x - y).unsigned_abs()
                    })
                    .sum();
                set(&mut out, group, 8, sum);
            }
            out
        }
        "pblendvb" => {
            let mask = inputs.get(2)?;
            (0..a.len())
                .map(|index| {
                    if mask.get(index).copied().unwrap_or(0) & 0x80 != 0 {
                        b.get(index).copied().unwrap_or(0)
                    } else {
                        a[index]
                    }
                })
                .collect()
        }
        "packsswb" => pack(a, b, 2, false),
        "packssdw" => pack(a, b, 4, false),
        "packusdw" => pack(a, b, 4, true),
        "pmovzxbw" => widen(b, 1, 2, size, false),
        "pmovzxbd" => widen(b, 1, 4, size, false),
        "pmovzxbq" => widen(b, 1, 8, size, false),
        "pmovzxwd" => widen(b, 2, 4, size, false),
        "pmovzxwq" => widen(b, 2, 8, size, false),
        "pmovzxdq" => widen(b, 4, 8, size, false),
        "pmovsxbw" => widen(b, 1, 2, size, true),
        "pmovsxbd" => widen(b, 1, 4, size, true),
        "pmovsxbq" => widen(b, 1, 8, size, true),
        "pmovsxwd" => widen(b, 2, 4, size, true),
        "pmovsxwq" => widen(b, 2, 8, size, true),
        "pmovsxdq" => widen(b, 4, 8, size, true),
        "crc32" => {
            let crc = element(a, 0, 4) as u32;
            u64::from(crc32c(crc, b)).to_le_bytes().to_vec()
        }
        _ => return None,
    };
    out.resize(size, 0);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shuffles_bytes_and_words() {
        let a: Vec<u8> = (0..16).collect();
        let selector = vec![15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0x80];
        let out = user_op("pshufb", &[a.clone(), selector], 16).unwrap();
        assert_eq!(&out[..4], &[15, 14, 13, 12]);
        assert_eq!(out[15], 0);
        // Broadcast word 0 to the low four words, as compilers do to
        // repeat a byte.
        let out = user_op("pshuflw", &[vec![0; 16], a.clone(), vec![0]], 16).unwrap();
        assert_eq!(&out[..8], &[0, 1, 0, 1, 0, 1, 0, 1]);
        assert_eq!(&out[8..], &a[8..]);
        let out = user_op("pshufhw", &[vec![0; 16], a.clone(), vec![0x1b]], 16).unwrap();
        assert_eq!(&out[8..], &[14, 15, 12, 13, 10, 11, 8, 9]);
    }

    #[test]
    fn saturates_and_widens() {
        let out = user_op("paddusb", &[vec![250, 1], vec![10, 1]], 2).unwrap();
        assert_eq!(out, [255, 2]);
        let out = user_op("psubsb", &[vec![0x80, 5], vec![1, 10]], 2).unwrap();
        assert_eq!(out, [0x80, 0xfb]);
        let out = user_op(
            "pmovsxbw",
            &[vec![0; 16], vec![0xff, 2, 0, 0, 0, 0, 0, 0]],
            16,
        )
        .unwrap();
        assert_eq!(&out[..4], &[0xff, 0xff, 2, 0]);
        let out = user_op(
            "packusdw",
            &[vec![0xff, 0xff, 0xff, 0xff, 5, 0, 1, 0], vec![0; 8]],
            8,
        )
        .unwrap();
        assert_eq!(&out[..4], &[0, 0, 0xff, 0xff]);
    }

    #[test]
    fn computes_crc32c() {
        // The check value of CRC-32C over "123456789".
        let crc = !crc32c(!0, b"123456789");
        assert_eq!(crc, 0xe306_9283);
        let out = user_op("crc32", &[vec![0xff; 4], b"1".to_vec()], 4).unwrap();
        assert_eq!(out, crc32c(!0, b"1").to_le_bytes());
    }
}
