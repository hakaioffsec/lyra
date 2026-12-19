// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Held-Out Suite v7 ("macro_rust"): realistic non-oracle Rust witness annotated
// with `lyra-macros` (`#[lyra::vm(hardened)]` on an `impl` block with a
// per-method `#[lyra::no_obfuscate]` opt-out, `#[lyra::obfuscate(preset = "balanced")]`
// on internal helper `impl` methods), exercising IEEE-754 `f64` + `i128` mul
// inside the VM, VM-to-local-callee boundary hardening (`arg_encode` +
// `indirect_call`), and Rust non-escaping `slice::iter()` `--string-stack`
// decryption. Uses only public deterministic inputs and non-secret canary data.

use lyra_macros as lyra;

/// Non-standard high-entropy 16-word lookup table (distinct from Suites v1..v6).
static MACRO_RS_TBL: [u32; 16] = [
    0xa7e3_194b, 0x52c8_f163, 0xd940_7b2e, 0x1f6a_8c59,
    0x84b2_e371, 0x6c19_d5a3, 0x3e74_b80d, 0xf105_a6c7,
    0x48d6_2e95, 0xb391_74e1, 0x7d28_c9f3, 0x26a5_1e8b,
    0xc4f7_8319, 0x913e_5a6d, 0x0b84_d27f, 0xe569_3c41,
];

/// 28-byte ASCII canary token checked through a non-escaping Rust slice helper.
static MACRO_RS_AUTH_TOKEN: [u8; 28] = *b"LYRA_MACRORUST_v7_3e9b5c7a1d";

/// Constant-time non-escaping slice equality using `slice::iter()` (tests Tier 42
/// Rust non-escaping slice `--string-stack` analysis).
#[inline(never)]
fn slice_const_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

struct VaultHelpers;

#[lyra::obfuscate(preset = "balanced")]
impl VaultHelpers {
    #[inline(never)]
    fn mix_a(x: u32, k: u32) -> u32 {
        let a = (x ^ 0x5b93_e217).wrapping_add(k.wrapping_mul(0x4e7a_2c95));
        let b = (a >> 11) ^ (a << 7);
        b.wrapping_add(0x8d31_f64b) ^ k
    }

    #[inline(never)]
    fn mix_b(x: u32, k: u32) -> u32 {
        let a = (x ^ 0xb46d_2e73).wrapping_add(k.wrapping_mul(0x29c5_8f1d));
        let b = (a >> 9) ^ (a << 13);
        b.wrapping_add(0x71e4_a93d) ^ k
    }

    /// 4-lane nonlinear ARX + data-dependent table sponge with mandatory >= 6
    /// rounds so no black-box input can invert or isolate individual table words.
    #[inline(never)]
    fn sponge(s0: u32, s1: u32, s2: u32, rounds: u32) -> u32 {
        let n = if rounds < 6 {
            6
        } else if rounds > 64 {
            64
        } else {
            rounds
        };
        let mut a = s0 ^ MACRO_RS_TBL[10];
        let mut b = s1 ^ MACRO_RS_TBL[2];
        let mut c = s2 ^ MACRO_RS_TBL[7];
        let mut d = s0.wrapping_add(s1).wrapping_add(s2) ^ MACRO_RS_TBL[14];
        for i in 0..n {
            let k0 = MACRO_RS_TBL[((a ^ i) & 15) as usize];
            let k1 = MACRO_RS_TBL[(((b >> 5).wrapping_add(i.wrapping_mul(3))) & 15) as usize];
            let m0 = (a ^ k0)
                .rotate_left(7)
                .wrapping_add(b.wrapping_mul(0x39e2_b74d));
            let m1 = c
                .wrapping_add(k1)
                .rotate_left(11)
                ^ d.wrapping_mul(0x29c5_8f1d);
            let na = Self::mix_a(m0 ^ c, k1 ^ i);
            let nb = Self::mix_b(m1.wrapping_add(a), k0.wrapping_add(i.wrapping_mul(0x1b7c_35a9)));
            let nc = d ^ na.wrapping_add(k0).rotate_left(5);
            let nd = b.wrapping_add((nb ^ k1).rotate_left(9));
            a = na;
            b = nb;
            c = nc;
            d = nd;
        }
        (a ^ b).wrapping_add(c ^ d)
    }
}

struct VaultEngine;

#[lyra::obfuscate(
    preset = "vm-hardened",
    passes = ["arg-encode", "arg-pack", "indirect-call"]
)]
impl VaultEngine {
    /// Benign telemetry helper opted out of VM/obfuscation inside an annotated `impl`.
    #[lyra::no_obfuscate]
    #[inline(never)]
    fn version_tag(x: u32) -> u32 {
        x.wrapping_mul(0x0007_0001) ^ 0x0000_0707
    }

    /// Sparse 64-bit + 32-bit nested command dispatch. All non-target paths clear
    /// bit 31 and route through `VaultHelpers::sponge` (zero table oracle); only
    /// `(0x8e4b_29d1_7c53_a60f, 0x5a7c_19e3)` returns `0xd62e_84b9`.
    #[inline(never)]
    fn dispatch_cmd(cmd: u64, sub: u32) -> u32 {
        let lo = cmd as u32;
        let hi = (cmd >> 32) as u32;
        match cmd {
            0x8e4b_29d1_7c53_a60f => match sub {
                0x5a7c_19e3 => 0xd62e_84b9,
                0x31d8_4f27 => VaultHelpers::sponge(lo ^ 0x1357_9bdf, hi, sub, 6) & 0x7fff_ffff,
                0x74a2_9c65 => VaultHelpers::sponge(lo, hi ^ 0x2468_ace1, sub, 6) & 0x7fff_ffff,
                _ => VaultHelpers::sponge(lo ^ sub, hi.wrapping_add(sub), 0x5a3c_91e7, 6)
                    & 0x7fff_ffff,
            },
            0x1c94_e73a_52b8_0d61 => {
                VaultHelpers::sponge(lo.wrapping_add(0x35e1_8c2d), hi ^ sub, sub >> 5, 6)
                    & 0x7fff_ffff
            }
            0xd471_8a2f_60e3_9b55 => {
                VaultHelpers::sponge(lo ^ sub, hi.wrapping_mul(0x4e7a_2c95), 0x61a4_927d, 6)
                    & 0x7fff_ffff
            }
            0x4f83_0c6e_91d2_7a3b => {
                VaultHelpers::sponge(
                    lo.wrapping_mul(0x29c5_8f1d),
                    hi.wrapping_add(0x18c3_e751),
                    sub,
                    6,
                ) & 0x7fff_ffff
            }
            _ => VaultHelpers::sponge(lo ^ hi, sub ^ 0x7f4a_7c15, lo.wrapping_add(sub), 6)
                & 0x7fff_ffff,
        }
    }

    /// 28-byte non-escaping slice token check. Returns an odd value iff
    /// `input[..28]` matches `MACRO_RS_AUTH_TOKEN` exactly, and even otherwise.
    #[lyra::obfuscate(passes = [
        "array-encode",
        "array-encode-indexed",
        "string-enc",
        "string-stack",
        "virtualize",
        "vm-superinstructions",
        "vm-handler-diversify",
        "vm-handler-nonlinear",
        "vm-keyed-bytecode",
        "vm-opaque-dispatch",
        "arg-encode",
        "arg-pack",
        "indirect-call",
        "constant-blind",
        "constant-blind-fp",
        "constant-blind-icmp",
        "opaque-symbols",
    ])]
    #[inline(never)]
    fn verify_token(ptr: *const u8, len: usize, salt: u32) -> u32 {
        let h = VaultHelpers::sponge(salt, 0x3b71_9e4d, 0x8c24_f019, 6);
        if ptr.is_null() || len < 28 {
            return h & !1u32;
        }
        let slice = unsafe { core::slice::from_raw_parts(ptr, 28) };
        if len == usize::MAX {
            // Keep `slice_const_eq`'s second slice parameter general across two
            // call sites so `MACRO_RS_AUTH_TOKEN` stays a real global encrypted
            // on the stack by `--string-stack` rather than constant-folded.
            let _ = slice_const_eq(slice, slice);
            return h & !1u32;
        }
        if slice_const_eq(slice, &MACRO_RS_AUTH_TOKEN[..]) {
            h | 1u32
        } else {
            h & !1u32
        }
    }

    /// Dynamic 64-bit handshake combining IEEE-754 `f64` bit-exact mixing,
    /// `i128` wrapping multiply, `MACRO_RS_TBL` lookups, and local callee calls.
    #[inline(never)]
    fn dynamic_handshake(nonce: u64, response: u64) -> u32 {
        let mut a = (nonce as u32) ^ MACRO_RS_TBL[10];
        let mut b = ((nonce >> 32) as u32) ^ MACRO_RS_TBL[5];
        let fa = ((a & 0xffff) as f64) * 1.5;
        let fb = ((b & 0xffff) as f64) * 0.25;
        let fbits = (fa + fb).to_bits();
        a ^= ((fbits >> 32) as u32) ^ (fbits as u32);
        let wide = (((b as u128) << 64) | (a as u128))
            .wrapping_mul(0x7b3e_91a5_d24c_68f3_4e85_b619_92f0_4d6b_u128);
        a ^= (wide >> 64) as u32;
        b ^= (wide >> 96) as u32;
        for r in 0u32..4u32 {
            let k0 = MACRO_RS_TBL[((a ^ r) & 15) as usize];
            let k1 = MACRO_RS_TBL[(((b >> 5).wrapping_add(r.wrapping_mul(3))) & 15) as usize];
            let mix = (a ^ k0)
                .rotate_left(9)
                .wrapping_add(b.wrapping_mul(0x39e2_b74d));
            let st = if (mix & 1) != 0 {
                VaultHelpers::mix_a(b ^ mix, k1 ^ 0x7e4b_19c5)
            } else {
                VaultHelpers::mix_b(b.wrapping_add(mix), k1.wrapping_add(0xa3c7_28d1))
            };
            let tmp = a;
            a = st ^ (mix >> 11);
            b = tmp.wrapping_add(k1.rotate_left(13));
        }
        let expected = ((b as u64) << 32) | (a as u64);
        u32::from(response == expected)
    }

    /// Non-oracle stream MAC delegating across the VM -> local-callee boundary.
    #[inline(never)]
    fn stream_mac(seed: u32, mode: u32, rounds: u32) -> u32 {
        let salt = 0x5d81_e429u32 ^ mode.wrapping_mul(0x39e2_b74d);
        let tag = (seed >> 7) ^ mode.wrapping_add(1).wrapping_mul(0x4e7a_2c95);
        VaultHelpers::sponge(seed, salt, tag, rounds)
    }
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn lyra_mrs_version_tag(x: u32) -> u32 {
    VaultEngine::version_tag(x)
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn lyra_mrs_dispatch_cmd(cmd: u64, sub: u32) -> u32 {
    VaultEngine::dispatch_cmd(cmd, sub)
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn lyra_mrs_verify_token(ptr: *const u8, len: usize, salt: u32) -> u32 {
    VaultEngine::verify_token(ptr, len, salt)
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn lyra_mrs_dynamic_handshake(nonce: u64, response: u64) -> u32 {
    VaultEngine::dynamic_handshake(nonce, response)
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn lyra_mrs_stream_mac(seed: u32, mode: u32, rounds: u32) -> u32 {
    VaultEngine::stream_mac(seed, mode, rounds)
}
