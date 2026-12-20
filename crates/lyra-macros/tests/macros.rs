// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: MIT OR Apache-2.0

#![deny(warnings)]

use lyra_macros as lyra;

#[lyra::vm]
#[deny(unsafe_code)]
fn check_pin(x: u32) -> bool {
    x == 0xdead_beef
}

#[lyra::vm(hardened, strict)]
#[inline(never)]
pub fn verify_token(a: u64, b: u64) -> u64 {
    (a ^ 0x9e37_79b9_7f4a_7c15).wrapping_add(b.rotate_left(7))
}

#[lyra::vm(balanced)]
pub extern "C" fn extern_c_vm(x: u32, y: u32) -> u32 {
    x.wrapping_mul(31).wrapping_add(y ^ 0x55aa)
}

#[lyra::vm(basic)]
unsafe fn unsafe_ptr_vm(ptr: *const u32) -> u32 {
    *ptr ^ 0x1234_5678
}

#[lyra::no_obfuscate]
fn skipped_hot(xs: &[u32]) -> u32 {
    xs.iter().copied().fold(0u32, u32::wrapping_add)
}

#[lyra::obfuscate(preset = "vm-hardened")]
fn preset_override(x: u32) -> u32 {
    x.rotate_right(5) ^ 0xa5a5_5a5a
}

#[lyra::obfuscate(
    preset = "balanced",
    passes = ["control-flow-flatten", "mba-nonlinear"],
    vm_max_functions = 6,
    strict
)]
fn layered_override(x: u32, y: u32) -> u32 {
    if (x ^ y) & 1 != 0 {
        x.wrapping_add(y)
    } else {
        x.wrapping_sub(y)
    }
}

#[lyra::flatten]
#[lyra::mba(nonlinear)]
#[lyra::constant_blind(int, icmp)]
#[lyra::opaque_predicates(coupled)]
#[lyra::block_outline]
#[lyra::block_duplicate]
#[lyra::indirect_branch]
#[lyra::indirect_call]
#[lyra::shuffle_blocks(layout)]
#[lyra::opaque_symbols]
fn stacked_shorthands(x: u32, y: u32) -> u32 {
    #![allow(clippy::manual_swap)]
    if x > y {
        x - y
    } else {
        y - x
    }
}

#[lyra::mba_nonlinear(strict)]
#[lyra::flatten(basic)]
fn mba_alias(x: u32, y: u32) -> u32 {
    (x ^ y).wrapping_add(0x1357_9bdf)
}

#[lyra::vm]
fn generic_const_array<const N: usize>(arr: *const [u8; N]) -> usize {
    let _ = arr;
    N.wrapping_mul(3) ^ 7
}

struct Vault(u64);

impl Vault {
    #[lyra::vm(strict)]
    fn mix(&self, k: u64) -> u64 {
        self.0.wrapping_mul(0x517c_c1b7_2722_0a95) ^ k
    }
}

trait CustomOp {
    #[lyra::mba(advanced)]
    fn default_op(&self, v: u32) -> u32 {
        v ^ 0x4242_4242
    }
}

impl CustomOp for Vault {}

struct ContainerEngine<T> {
    seed: u64,
    extra: T,
}

#[lyra::vm(hardened, strict)]
impl<T: Copy> ContainerEngine<T>
where
    T: Into<u64>,
{
    #![allow(dead_code)]

    const TAG: u64 = { 0x1000 + 0x234 };

    pub fn mix_value(&self, x: u64) -> u64 {
        (self.seed ^ Self::TAG)
            .wrapping_add(x)
            .wrapping_add(self.extra.into())
    }

    pub fn apply_cb<F: Fn(u64) -> u64>(&self, x: u64, f: F) -> u64 {
        f(x ^ self.seed)
    }

    #[lyra::no_obfuscate]
    pub fn fast_tag(&self) -> u64 {
        Self::TAG
    }
}

trait FoldTrait {
    type Output;
    fn fold_one(&self, x: u32) -> Self::Output;
}

#[lyra::mba_nonlinear]
#[lyra::flatten]
impl FoldTrait for Vault {
    type Output = u64;

    fn fold_one(&self, x: u32) -> Self::Output {
        self.0 ^ (x as u64).wrapping_mul(0x9e37_79b9)
    }
}

struct OptOutGroup(u32);

#[lyra::no_obfuscate]
impl OptOutGroup {
    pub fn plain_add(&self, x: u32) -> u32 {
        self.0.wrapping_add(x)
    }

    #[lyra::vm]
    pub fn guarded_mix(&self, x: u32) -> u32 {
        (self.0 ^ x).wrapping_mul(0x45d9_f3b)
    }
}

#[lyra::string_stack]
fn stack_secret_len(idx: usize) -> u8 {
    let bytes = b"LYRA_MACRO_STACK_SECRET_01234567";
    bytes[idx % bytes.len()]
}

#[lyra::array_encode]
#[lyra::string_stack(strict)]
fn encoded_table_lookup(idx: usize) -> u32 {
    static TBL: [u32; 4] = [0x1122_3344, 0x5566_7788, 0x99aa_bbcc, 0xddee_ff00];
    TBL[idx & 3] ^ u32::from(b"LYRA_ARR_SECRET"[idx & 7])
}

#[lyra::array_encode(basic, strict)]
fn basic_array_lookup(idx: usize) -> u32 {
    static TBL: [u32; 4] = [10, 20, 30, 40];
    TBL[idx & 3]
}

#[lyra::vm(hardened)]
#[lyra::array_encode]
mod inline_vault_mod {
    #![allow(dead_code)]

    use super::lyra;

    pub const BIAS: u64 = 0x100 + 0x23;

    pub struct Token(pub u64);

    pub struct UnitMarker;

    pub enum Mode {
        Fast,
        Strict,
    }

    pub trait Marker {}
    impl Marker for UnitMarker {}

    pub fn free_mix(x: u64, mode: Mode) -> u64 {
        match mode {
            Mode::Fast => x.wrapping_add(BIAS),
            Mode::Strict => (x ^ BIAS).wrapping_mul(3),
        }
    }

    #[lyra::no_obfuscate]
    pub fn hot_passthrough(x: u64) -> u64 {
        x.wrapping_add(1)
    }

    impl Token {
        pub fn fold(&self, k: u64) -> u64 {
            (self.0 ^ k).wrapping_add(BIAS)
        }

        #[lyra::no_obfuscate]
        pub fn raw(&self) -> u64 {
            self.0
        }
    }

    pub mod nested {
        pub fn leaf(v: u32) -> u32 {
            v.wrapping_mul(7) ^ 0x5a5a
        }
    }
}

#[lyra::no_obfuscate]
mod opt_out_mod {
    use super::lyra;

    pub fn plain_fn(x: u32) -> u32 {
        x.wrapping_add(9)
    }

    #[lyra::vm]
    pub fn opted_in_fn(x: u32) -> u32 {
        (x ^ 0x1234).wrapping_mul(5)
    }
}

#[test]
fn all_macros_compile_without_warnings_and_preserve_semantics() {
    assert!(check_pin(0xdead_beef));
    assert!(!check_pin(0xdead_beee));
    assert_eq!(
        verify_token(1, 2),
        (1u64 ^ 0x9e37_79b9_7f4a_7c15).wrapping_add(2u64.rotate_left(7))
    );
    assert_eq!(
        extern_c_vm(7, 9),
        7u32.wrapping_mul(31).wrapping_add(9 ^ 0x55aa)
    );
    let val = 0x1122_3344u32;
    assert_eq!(unsafe { unsafe_ptr_vm(&val) }, 0x1122_3344u32 ^ 0x1234_5678);
    assert_eq!(skipped_hot(&[1, 2, 3, 4]), 10);
    assert_eq!(preset_override(0x80), 0x80u32.rotate_right(5) ^ 0xa5a5_5a5a);
    assert_eq!(layered_override(5, 2), 7);
    assert_eq!(layered_override(5, 3), 2);
    assert_eq!(stacked_shorthands(10, 4), 6);
    assert_eq!(stacked_shorthands(4, 10), 6);
    assert_eq!(mba_alias(11, 22), (11u32 ^ 22).wrapping_add(0x1357_9bdf));
    let arr = [0u8; 5];
    assert_eq!(generic_const_array(&arr), 15 ^ 7);
    let v = Vault(42);
    assert_eq!(v.mix(9), 42u64.wrapping_mul(0x517c_c1b7_2722_0a95) ^ 9);
    assert_eq!(v.default_op(1), 1 ^ 0x4242_4242);
    assert_eq!(v.fold_one(7), 42u64 ^ (7u64).wrapping_mul(0x9e37_79b9));
    let eng = ContainerEngine {
        seed: 0x55aa,
        extra: 13u32,
    };
    assert_eq!(eng.mix_value(99), (0x55aa ^ 0x1234) + 99 + 13);
    assert_eq!(eng.apply_cb(7, |z| z.wrapping_mul(3)), (7 ^ 0x55aa) * 3);
    assert_eq!(eng.fast_tag(), 0x1234);
    let grp = OptOutGroup(19);
    assert_eq!(grp.plain_add(23), 42);
    assert_eq!(grp.guarded_mix(5), (19u32 ^ 5).wrapping_mul(0x45d9_f3b));
    assert_eq!(stack_secret_len(0), b'L');
    assert_eq!(encoded_table_lookup(1), 0x5566_7788u32 ^ u32::from(b'Y'));
    assert_eq!(basic_array_lookup(2), 30);
    assert_eq!(
        inline_vault_mod::free_mix(10, inline_vault_mod::Mode::Fast),
        10 + 0x123
    );
    assert_eq!(
        inline_vault_mod::free_mix(10, inline_vault_mod::Mode::Strict),
        (10 ^ 0x123) * 3
    );
    assert_eq!(inline_vault_mod::hot_passthrough(41), 42);
    let tok = inline_vault_mod::Token(0x77);
    assert_eq!(tok.fold(0x11), (0x77 ^ 0x11) + 0x123);
    assert_eq!(tok.raw(), 0x77);
    assert_eq!(inline_vault_mod::nested::leaf(3), 21 ^ 0x5a5a);
    assert_eq!(opt_out_mod::plain_fn(1), 10);
    assert_eq!(opt_out_mod::opted_in_fn(2), (2u32 ^ 0x1234).wrapping_mul(5));
}

#[test]
fn invalid_macro_usages_produce_clear_compile_errors() {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    let temp = std::env::temp_dir().join(format!("lyra-macros-fail-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp);
    std::fs::create_dir_all(&temp).unwrap();

    // Build the zero-dependency proc-macro directly into `temp` so the test
    // does not rely on Cargo's internal build-dir artifact layout.
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let lib_rs = manifest_dir.join("src").join("lib.rs");
    let lib_name = if cfg!(target_os = "macos") {
        "liblyra_macros.dylib"
    } else if cfg!(windows) {
        "lyra_macros.dll"
    } else {
        "liblyra_macros.so"
    };
    let macro_lib = temp.join(lib_name);
    let build = std::process::Command::new(&rustc)
        .arg("--edition=2021")
        .arg("--crate-type=proc-macro")
        .arg("--crate-name=lyra_macros")
        .arg("--extern")
        .arg("proc_macro")
        .arg(&lib_rs)
        .arg("-o")
        .arg(&macro_lib)
        .output()
        .expect("compile lyra_macros proc-macro for compile-fail tests");
    assert!(
        build.status.success(),
        "failed to compile lyra_macros: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    let cases = [
        (
            "const_fn",
            "#[lyra_macros::vm]\nconst fn f(x: u32) -> u32 { x + 1 }",
            "const fn",
        ),
        (
            "async_fn",
            "#[lyra_macros::vm]\nasync fn f(x: u32) -> u32 { x + 1 }",
            "async fn",
        ),
        (
            "inline_always",
            "#[lyra_macros::vm]\n#[inline(always)]\nfn f(x: u32) -> u32 { x + 1 }",
            "inline",
        ),
        (
            "non_fn_struct",
            "#[lyra_macros::vm]\nstruct Foo(u32);",
            "function definitions",
        ),
        (
            "no_obfuscate_arg",
            "#[lyra_macros::no_obfuscate(strict)]\nfn f(x: u32) -> u32 { x + 1 }",
            "does not accept arguments",
        ),
        (
            "import_obfuscate_rejected",
            "#[lyra_macros::obfuscate(passes = [\"import-obfuscate\"])]\nfn f(x: u32) -> u32 { x + 1 }",
            "import-obfuscate",
        ),
        (
            "unknown_preset",
            "#[lyra_macros::obfuscate(preset = \"nope\")]\nfn f(x: u32) -> u32 { x + 1 }",
            "unknown Lyra preset",
        ),
        (
            "unknown_vm_mode",
            "#[lyra_macros::vm(turbo)]\nfn f(x: u32) -> u32 { x + 1 }",
            "unknown `#[lyra::vm]` option",
        ),
        (
            "bad_vm_max_functions",
            "#[lyra_macros::obfuscate(preset = \"vm-hardened\", vm_max_functions = 99)]\nfn f(x: u32) -> u32 { x + 1 }",
            "between 1 and 16",
        ),
        (
            "empty_impl_rejected",
            "struct S;\n#[lyra_macros::vm]\nimpl S { const K: u32 = 1; }",
            "at least one method",
        ),
        (
            "impl_const_fn_rejected",
            "struct S;\n#[lyra_macros::vm]\nimpl S { const fn f(x: u32) -> u32 { x + 1 } }",
            "const fn",
        ),
        (
            "impl_async_fn_rejected",
            "struct S;\n#[lyra_macros::vm]\nimpl S { async fn f(x: u32) -> u32 { x + 1 } }",
            "async fn",
        ),
        (
            "impl_inline_always_method_rejected",
            "struct S;\n#[lyra_macros::vm]\nimpl S { #[inline(always)] fn f(x: u32) -> u32 { x + 1 } }",
            "inline",
        ),
        (
            "out_of_line_mod_rejected",
            "#[lyra_macros::vm]\nmod external_mod;",
            "out-of-line module",
        ),
        (
            "nested_out_of_line_mod_rejected",
            "#[lyra_macros::vm]\nmod outer { fn ok() -> u32 { 1 } mod missing_sub; }",
            "out-of-line module",
        ),
        (
            "empty_inline_mod_rejected",
            "#[lyra_macros::vm]\nmod empty_mod { const K: u32 = 1; struct S; }",
            "at least one function",
        ),
        (
            "unknown_array_encode_mode",
            "#[lyra_macros::array_encode(bogus)]\nfn f(x: u32) -> u32 { x + 1 }",
            "unknown `#[lyra::array_encode]` option",
        ),
        (
            "unknown_string_stack_arg",
            "#[lyra_macros::string_stack(bogus)]\nfn f(x: u32) -> u32 { x + 1 }",
            "unknown `#[lyra::string_stack]` option",
        ),
    ];

    for (label, code, expected_err) in cases {
        let src = temp.join(format!("{label}.rs"));
        std::fs::write(&src, code).unwrap();
        let out = std::process::Command::new(&rustc)
            .arg("--edition=2021")
            .arg("--crate-type=lib")
            .arg("--emit=metadata")
            .arg("-o")
            .arg(temp.join(format!("{label}.rmeta")))
            .arg("--extern")
            .arg(format!("lyra_macros={}", macro_lib.display()))
            .arg(&src)
            .output()
            .expect("invoke rustc for compile-fail case");
        assert!(
            !out.status.success(),
            "case `{label}` unexpectedly compiled cleanly"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_err),
            "case `{label}` stderr did not contain `{expected_err}`:\n{stderr}"
        );
    }
    let _ = std::fs::remove_dir_all(&temp);
}
