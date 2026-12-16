// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Held-out Rust Cargo crate ("rust") behavioral fixture for reproducible
// analysis-impact evaluation through the real `lyra` Cargo wrapper + staticlib
// archive replacement pipeline. Uses only public deterministic inputs and
// non-secret canary data; the test driver lives separately in `rust_driver.c`
// so no oracle constants contaminate static retention probes.

/// Non-standard high-entropy 16-word lookup table (not SHA-256 / standard IVs).
static RUST_TBL: [u32; 16] = [
    0xd4a9_71e3, 0x2f6c_8b55, 0x91e4_3a0d, 0x5c38_f621,
    0x83b1_4d97, 0x7e29_c54b, 0x1a8f_63d2, 0xc650_2e79,
    0x49d7_81a4, 0xb812_5f6e, 0x623b_94c8, 0xe704_1d83,
    0x35f6_a219, 0xa0c8_7b4f, 0x519e_38d6, 0xf342_60ba,
];

/// 28-byte ASCII canary token checked by `lyra_rs_verify_token`.
static RUST_AUTH_TOKEN: [u8; 28] = *b"LYRA_RUST_AUTH_v1_8d4f2a6c9e";

#[derive(Copy, Clone)]
enum RoundMode {
    Alpha,
    Beta,
    Gamma,
    Delta,
}

impl RoundMode {
    #[inline(always)]
    fn from_u32(v: u32) -> Self {
        match v & 3 {
            0 => Self::Alpha,
            1 => Self::Beta,
            2 => Self::Gamma,
            _ => Self::Delta,
        }
    }
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn lyra_rs_pad_a(x: u32) -> u32 {
    let t = (x ^ 0x4c19_8b27).wrapping_add(x.rotate_left(7));
    t ^ 0x73e1_29a5
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn lyra_rs_pad_b(x: u32) -> u32 {
    let t = x.wrapping_mul(0x6d35_a14f) ^ (x >> 13);
    t.wrapping_add(0x52c7_91e3)
}

#[inline(never)]
fn rust_mix_a(x: u32, k: u32) -> u32 {
    let a = (x ^ 0x8e41_c3a7).wrapping_add(k.wrapping_mul(0x1b53_9d25));
    let b = (a >> 11) ^ (a << 9);
    b.wrapping_add(0xa726_51cf) ^ k
}

#[inline(never)]
fn rust_mix_b(x: u32, k: u32) -> u32 {
    let a = (x ^ 0x79b2_4f13).wrapping_add(k.wrapping_mul(0x5f84_c2b9));
    let b = (a >> 13) ^ (a << 7);
    b.wrapping_add(0x63d9_8a41) ^ k
}

/// Sparse high-entropy 64-bit outer `match` + 32-bit inner `match`.
/// All non-target arms clear bit 31 so only `(0xc37b_19e4_8a52_d607, 0x4b8e_219d)`
/// returns `0xb491_7c3f`.
#[no_mangle]
#[inline(never)]
pub extern "C" fn lyra_rs_dispatch_cmd(cmd: u64, sub: u32) -> u32 {
    match cmd {
        0xc37b_19e4_8a52_d607 => match sub {
            0x4b8e_219d => 0xb491_7c3f,
            0x71c4_9a23 => (RUST_TBL[3] ^ 0x4192_d8b5) & 0x7fff_ffff,
            0x39a2_e581 => RUST_TBL[6].wrapping_add(0x28f4_c137) & 0x7fff_ffff,
            _ => (sub ^ RUST_TBL[1]).wrapping_mul(0x8e41_c3a7) & 0x7fff_ffff,
        },
        0x1d8a_4f29_7c63_b502 => {
            ((sub ^ RUST_TBL[4]).wrapping_add(0x52b8_94e1) ^ (sub >> 9)) & 0x7fff_ffff
        }
        0xe52c_9b17_4f81_3a6d => {
            (sub.wrapping_add(RUST_TBL[8]).wrapping_mul(0x1b53_9d25) ^ 0x63a7_82d9) & 0x7fff_ffff
        }
        0x27f4_6c83_91d5_e84b => {
            (sub ^ RUST_TBL[10])
                .wrapping_mul(0xa726_51cf)
                .wrapping_add(0x1f94_b367)
                & 0x7fff_ffff
        }
        _ => {
            let folded = (cmd ^ (cmd >> 32)) as u32;
            (folded ^ sub).wrapping_add(RUST_TBL[0]) & 0x7fff_ffff
        }
    }
}

/// 28-byte slice equality token check. Returns an odd value iff `buf[..28]`
/// matches `RUST_AUTH_TOKEN` exactly, and an even value otherwise.
#[no_mangle]
#[inline(never)]
pub extern "C" fn lyra_rs_verify_token(ptr: *const u8, len: usize, salt: u32) -> u32 {
    let acc = salt ^ RUST_TBL[2];
    if ptr.is_null() || len < 28 {
        return acc & !1u32;
    }
    let slice = unsafe { core::slice::from_raw_parts(ptr, 28) };
    if slice == &RUST_AUTH_TOKEN[..] {
        let m = (acc ^ 0x79b2_4f13).wrapping_mul(0x5f84_c2b9);
        ((m ^ (m >> 13)).wrapping_add(RUST_TBL[12])) | 1u32
    } else {
        let f = acc.wrapping_add(slice[0] as u32).wrapping_mul(0x63d9_8a41);
        (f ^ (f >> 11) ^ RUST_TBL[14]) & !1u32
    }
}

/// Dynamic runtime-computed 64-bit equality handshake: 4 unrolled rounds mixing
/// `nonce` and `RUST_TBL`. Returns 1 iff `response == expected`.
#[no_mangle]
#[inline(never)]
pub extern "C" fn lyra_rs_dynamic_handshake(nonce: u64, response: u64) -> u32 {
    let mut a = (nonce as u32) ^ RUST_TBL[1];
    let mut b = ((nonce >> 32) as u32) ^ RUST_TBL[9];
    for r in 0u32..4u32 {
        let k0 = RUST_TBL[((a ^ r) & 15) as usize];
        let k1 = RUST_TBL[(((b >> 4).wrapping_add(r.wrapping_mul(3))) & 15) as usize];
        let mix = (a ^ k0)
            .rotate_left(9)
            .wrapping_add(b.wrapping_mul(0x2e71_4b85));
        if (mix & 1) != 0 {
            b = (b ^ mix).wrapping_add(k1 ^ 0x81d4_7c23);
        } else {
            b = b.wrapping_add(mix) ^ k1.wrapping_add(0x8e41_c3a7);
        }
        let tmp = a;
        a = b ^ (mix >> 11);
        b = tmp.wrapping_add(k1.rotate_left(13));
    }
    let expected = ((b as u64) << 32) | (a as u64);
    u32::from(response == expected)
}

/// Hot stateful cipher loop exercising `RUST_TBL` (including `RUST_TBL[5]`),
/// enum `match` dispatch, and internal + exported helpers.
#[no_mangle]
#[inline(never)]
pub extern "C" fn lyra_rs_cipher_round(seed: u32, mode: u32, count: u32) -> u32 {
    let mut acc = seed ^ RUST_TBL[5];
    let salt = 0x79b2_4f13u32 ^ mode.wrapping_mul(0x2e71_4b85);
    let mut out = acc;
    for i in 0..count {
        let idx = (out ^ i) & 15;
        let k = RUST_TBL[idx as usize];
        match RoundMode::from_u32(mode.wrapping_add(i)) {
            RoundMode::Alpha => {
                out = rust_mix_a(out.wrapping_add(k), salt ^ i);
            }
            RoundMode::Beta => {
                out = rust_mix_b(out ^ k, acc.wrapping_add(i));
            }
            RoundMode::Gamma => {
                if (out & 1) != 0 {
                    let t0 = (out ^ 0x5f84_c2b9).wrapping_add(k);
                    let t1 = (t0 ^ (t0 >> 11)).wrapping_mul(0x8e41_c3a7);
                    out = t1.wrapping_add(RUST_TBL[((idx + 5) & 15) as usize]) ^ (t0 << 3);
                } else {
                    out = lyra_rs_pad_a(out.wrapping_add(k)) ^ (salt ^ i);
                }
            }
            RoundMode::Delta => {
                let mixed = (out ^ k)
                    .rotate_left(7)
                    .wrapping_add(RUST_TBL[((idx + 3) & 15) as usize]);
                out = rust_mix_a(mixed, acc ^ i) ^ lyra_rs_pad_b(salt.wrapping_add(i));
            }
        }
        acc ^= out;
    }
    if (acc & 1) != 0 {
        let f = (acc ^ RUST_TBL[13]).wrapping_mul(0x1b53_9d25);
        acc = (f ^ (f >> 15)).wrapping_add(salt);
    }
    acc ^ RUST_TBL[15]
}
