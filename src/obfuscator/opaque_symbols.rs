// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Neutral seeded renaming for internal/private functions, globals, aliases, and
//! Lyra-synthesized basic-block labels (`--opaque-symbols`).
//!
//! Runs at the end of the IR pipeline to remove self-documenting helper/table
//! names (`__lyra_dec_strings_*`, `lyra_ib_tbl.*`, `lyra.merged.*`, `SBOX`,
//! etc.) while strictly preserving external/interposable ABI symbols, entry
//! points, COMDAT/section-attributed items, TLS, `llvm.used`/`llvm.compiler.used`
//! roots, and `lyra.no_obfuscate` policy exclusions.

use anyhow::Result;
use inkwell::attributes::AttributeLoc;
use inkwell::context::Context;
use inkwell::module::{Linkage, Module};
use inkwell::values::AsValueRef;
use llvm_sys::core::*;
use llvm_sys::prelude::LLVMValueRef;
use rand::RngExt;
use std::collections::HashSet;
use std::ffi::CStr;

use super::coverage::{self, Counts};
use super::{seed, util};

const PRESERVED_NAMES: &[&str] = &[
    "main",
    "wmain",
    "WinMain",
    "wWinMain",
    "DllMain",
    "rust_eh_personality",
];

#[derive(Default, Debug, PartialEq, Eq)]
pub struct Stats {
    pub functions_renamed: usize,
    pub globals_renamed: usize,
    pub aliases_renamed: usize,
    pub blocks_renamed: usize,
}

fn is_lyra_internal_name(name: &str) -> bool {
    name.starts_with("__lyra")
        || name.starts_with("lyra_")
        || name.starts_with("lyra.")
        || name.contains(".lyra_")
        || name.contains(".lyra.")
}

fn is_synthesized_block_label(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("lyra")
        || lower.starts_with("pf.")
        || lower.starts_with("pfd.")
        || lower.starts_with("vm.")
        || lower.starts_with("ib_")
        || lower.starts_with("ic_")
        || lower.starts_with("ig_")
        || lower.starts_with("gep.")
        || lower.starts_with("arr.")
        || lower.starts_with("mba.")
        || lower.starts_with("cb.")
}

// Neutral systems-programming identifier stems shared identically across
// functions, globals, and aliases so renamed local symbols never match a
// synthetic `^[sd]_[0-9a-f]{8}$` regex or leak symbol kind / Lyra origin.
const SYM_STEM_A: &[&str] = &[
    "buf", "ctx", "vec", "blk", "tbl", "row", "seg", "hdr", "cfg", "idx", "map", "slot", "node",
    "item", "page", "ring", "span", "pool", "view", "core", "io", "sys", "mem", "reg", "key",
    "tag", "pad", "sum", "crc", "chk", "fmt", "str", "arr", "ptr", "len", "pos", "lim", "cap",
    "cnt", "off", "bit", "msk", "val", "ref", "obj", "ent", "rec", "aux",
];

const SYM_STEM_B: &[&str] = &[
    "init", "step", "next", "prev", "load", "save", "pack", "copy", "move", "swap", "fill", "zero",
    "sync", "read", "emit", "eval", "fold", "scan", "find", "sort", "push", "pop", "peek", "trim",
    "grow", "drop", "free", "bind", "link", "open", "poll", "wait", "done", "fail", "norm", "wrap",
    "mask", "hash", "mix", "rot", "sub", "add", "cmp", "get", "set", "put", "run", "ops",
];

fn has_custom_section(val: LLVMValueRef) -> bool {
    let sec = unsafe { LLVMGetSection(val) };
    if sec.is_null() {
        return false;
    }
    let bytes = unsafe { CStr::from_ptr(sec) }.to_bytes();
    !bytes.is_empty()
}

fn has_comdat(val: LLVMValueRef) -> bool {
    !unsafe { llvm_sys::comdat::LLVMGetComdat(val) }.is_null()
}

fn is_local_linkage(linkage: Linkage) -> bool {
    matches!(linkage, Linkage::Internal | Linkage::Private)
}

fn collect_used_roots(module: &Module<'_>) -> HashSet<usize> {
    let mut roots = HashSet::new();
    let mut stack: Vec<LLVMValueRef> = Vec::new();
    for special in ["llvm.used", "llvm.compiler.used"] {
        if let Some(g) = module.get_global(special) {
            if let Some(init) = g.get_initializer() {
                stack.push(init.as_value_ref());
            }
        }
    }
    let mut visited = HashSet::new();
    while let Some(cur) = stack.pop() {
        if cur.is_null() || !visited.insert(cur as usize) {
            continue;
        }
        unsafe {
            if !LLVMIsAGlobalValue(cur).is_null() {
                roots.insert(cur as usize);
                continue;
            }
            let num_ops = LLVMGetNumOperands(cur);
            for i in 0..num_ops {
                let op = LLVMGetOperand(cur, i as u32);
                if !op.is_null() {
                    stack.push(op);
                }
            }
        }
    }
    roots
}

fn module_has_user_inline_asm(module: &Module<'_>) -> bool {
    let mut mod_asm_len = 0usize;
    let mod_asm = unsafe { LLVMGetModuleInlineAsm(module.as_mut_ptr(), &mut mod_asm_len) };
    if !mod_asm.is_null() && mod_asm_len > 0 {
        return true;
    }
    for func in module.get_functions() {
        if func
            .get_string_attribute(AttributeLoc::Function, "lyra.runtime")
            .is_some()
        {
            continue;
        }
        for bb in func.get_basic_block_iter() {
            for inst in bb.get_instructions() {
                let raw = inst.as_value_ref();
                unsafe {
                    if !LLVMIsACallInst(raw).is_null() || !LLVMIsAInvokeInst(raw).is_null() {
                        let called = LLVMGetCalledValue(raw);
                        if !called.is_null() && !LLVMIsAInlineAsm(called).is_null() {
                            let mut len = 0usize;
                            let ptr = LLVMGetInlineAsmAsmString(called, &mut len);
                            if !ptr.is_null() && len > 0 {
                                return true;
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

fn is_global_protected(global: LLVMValueRef) -> bool {
    unsafe extern "C" {
        fn lyra_global_is_protected(global: LLVMValueRef) -> bool;
    }
    unsafe { lyra_global_is_protected(global) }
}

fn raw_name_string(val: LLVMValueRef) -> Option<String> {
    let mut len = 0usize;
    let ptr = unsafe { LLVMGetValueName2(val, &mut len) };
    if ptr.is_null() || len == 0 {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
    std::str::from_utf8(bytes).ok().map(ToOwned::to_owned)
}

fn next_natural_name(rng: &mut impl RngExt, used: &mut HashSet<String>) -> String {
    for attempt in 0u32..64 {
        let a = SYM_STEM_A[rng.random_range(0..SYM_STEM_A.len())];
        let b = SYM_STEM_B[rng.random_range(0..SYM_STEM_B.len())];
        let style = rng.random_range(0u8..4);
        let candidate = match (attempt > 8, style) {
            (false, 0) => format!("{a}_{b}"),
            (false, 1) => format!("{a}_{b}_{}", rng.random_range(1u32..97)),
            (false, 2) => {
                let c = SYM_STEM_A[rng.random_range(0..SYM_STEM_A.len())];
                format!("{a}_{c}_{b}")
            }
            _ => format!("{a}_{b}_{}", rng.random_range(10u32..999)),
        };
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    loop {
        let a = SYM_STEM_A[rng.random_range(0..SYM_STEM_A.len())];
        let b = SYM_STEM_B[rng.random_range(0..SYM_STEM_B.len())];
        let candidate = format!("{a}_{b}_{}", rng.random_range(1000u32..99999));
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
}

pub fn apply<'ctx>(_context: &'ctx Context, module: &mut Module<'ctx>) -> Result<Stats> {
    tracing::debug!(target: "lyra::pass", pass = "opaque-symbols", "applying pass");
    let mut rng = seed::for_pass(
        "opaque_symbols",
        module.get_name().to_str().unwrap_or("module"),
        module.get_source_file_name().to_str().unwrap_or(""),
    );
    let mut counts = coverage::enabled().then(Counts::default);
    let stats = transform(module, &mut rng, counts.as_mut())?;
    if let Some(counts) = counts.as_mut() {
        counts.emit(
            "opaque-symbols",
            "symbols",
            module.get_name().to_str().unwrap_or("module"),
            &format!(
                "\"functions_renamed\":{},\"globals_renamed\":{},\"aliases_renamed\":{},\"blocks_renamed\":{},",
                stats.functions_renamed,
                stats.globals_renamed,
                stats.aliases_renamed,
                stats.blocks_renamed
            ),
        );
    }
    tracing::info!(
        target: "lyra::pass",
        globals = stats.globals_renamed,
        aliases = stats.aliases_renamed,
        blocks = stats.blocks_renamed,
        "opaque-symbols: renamed {} function(s)",
        stats.functions_renamed
    );
    Ok(stats)
}

fn transform(
    module: &mut Module<'_>,
    rng: &mut impl RngExt,
    mut counts: Option<&mut Counts>,
) -> Result<Stats> {
    let used_roots = collect_used_roots(module);
    let has_user_asm = module_has_user_inline_asm(module);

    // Pre-populate all existing module symbol names so new names never collide.
    let mut existing_names: HashSet<String> = HashSet::new();
    for f in module.get_functions() {
        if let Some(name) = raw_name_string(f.as_value_ref()) {
            existing_names.insert(name);
        }
    }
    for g in module.get_globals() {
        if let Some(name) = raw_name_string(g.as_value_ref()) {
            existing_names.insert(name);
        }
    }
    unsafe {
        let mut alias = LLVMGetFirstGlobalAlias(module.as_mut_ptr());
        while !alias.is_null() {
            if let Some(name) = raw_name_string(alias) {
                existing_names.insert(name);
            }
            alias = LLVMGetNextGlobalAlias(alias);
        }
    }

    let mut stats = Stats::default();
    let pf_cfg_md_kind = unsafe {
        let ctx = LLVMGetModuleContext(module.as_mut_ptr());
        LLVMGetMDKindIDInContext(ctx, c"lyra.pf.cfg".as_ptr(), 11)
    };
    let pfd_cfg_md_kind = unsafe {
        let ctx = LLVMGetModuleContext(module.as_mut_ptr());
        LLVMGetMDKindIDInContext(ctx, c"lyra.pfd.cfg".as_ptr(), 12)
    };

    // 1. Rename eligible local defined functions and neutralize synthesized block labels.
    let funcs: Vec<_> = module.get_functions().collect();
    for func in funcs {
        let raw = func.as_value_ref();
        if func.get_first_basic_block().is_none() {
            continue;
        }
        unsafe {
            LLVMSetMetadata(raw, pf_cfg_md_kind, std::ptr::null_mut());
            LLVMSetMetadata(raw, pfd_cfg_md_kind, std::ptr::null_mut());
        }
        let Some(name) = raw_name_string(raw) else {
            continue;
        };
        if let Some(c) = counts.as_deref_mut() {
            c.considered += 1;
        }

        let no_obf = func
            .get_string_attribute(AttributeLoc::Function, "lyra.no_obfuscate")
            .is_some();

        // Neutralize self-documenting pass-synthesized basic-block labels in non-excluded functions.
        if !no_obf && !name.starts_with("llvm.") {
            let mut bb_idx = 0u32;
            for bb in func.get_basic_block_iter() {
                let bb_val = unsafe { LLVMBasicBlockAsValue(bb.as_mut_ptr()) };
                if let Some(bname) = raw_name_string(bb_val) {
                    if is_synthesized_block_label(&bname) {
                        let new_bname = format!("b{bb_idx}");
                        bb_idx += 1;
                        unsafe {
                            LLVMSetValueName2(bb_val, new_bname.as_ptr().cast(), new_bname.len());
                        }
                        stats.blocks_renamed += 1;
                    }
                }
            }
        }

        let skip_reason = if !is_local_linkage(func.get_linkage()) {
            Some("nonlocal_linkage")
        } else if no_obf {
            Some("policy_excluded")
        } else if name.starts_with("llvm.")
            || name.starts_with('\x01')
            || PRESERVED_NAMES.contains(&name.as_str())
        {
            Some("reserved_name")
        } else if has_comdat(raw) {
            Some("comdat")
        } else if has_custom_section(raw) {
            Some("custom_section")
        } else if used_roots.contains(&(raw as usize)) {
            Some("llvm_used")
        } else if has_user_asm && !is_lyra_internal_name(&name) {
            Some("inline_asm")
        } else {
            None
        };

        if let Some(reason) = skip_reason {
            if let Some(c) = counts.as_deref_mut() {
                c.skip(reason, 1);
            }
            continue;
        }

        if let Some(c) = counts.as_deref_mut() {
            c.eligible += 1;
        }
        let new_name = next_natural_name(rng, &mut existing_names);
        unsafe {
            LLVMSetValueName2(raw, new_name.as_ptr().cast(), new_name.len());
        }
        stats.functions_renamed += 1;
        if let Some(c) = counts.as_deref_mut() {
            c.transformed += 1;
        }
    }

    // 2. Rename eligible local defined globals.
    let globals: Vec<_> = module.get_globals().collect();
    for global in globals {
        let raw = global.as_value_ref();
        if global.get_initializer().is_none() {
            continue;
        }
        let Some(name) = raw_name_string(raw) else {
            continue;
        };
        if let Some(c) = counts.as_deref_mut() {
            c.considered += 1;
        }

        let skip_reason = if !is_local_linkage(global.get_linkage()) {
            Some("nonlocal_linkage")
        } else if name.starts_with("llvm.") || name.starts_with('\x01') {
            Some("reserved_name")
        } else if global.is_thread_local() {
            Some("thread_local")
        } else if has_comdat(raw) {
            Some("comdat")
        } else if has_custom_section(raw) {
            Some("custom_section")
        } else if used_roots.contains(&(raw as usize)) {
            Some("llvm_used")
        } else if is_global_protected(raw) {
            Some("policy_excluded")
        } else if has_user_asm && !is_lyra_internal_name(&name) {
            Some("inline_asm")
        } else {
            None
        };

        if let Some(reason) = skip_reason {
            if let Some(c) = counts.as_deref_mut() {
                c.skip(reason, 1);
            }
            continue;
        }

        if let Some(c) = counts.as_deref_mut() {
            c.eligible += 1;
        }
        let new_name = next_natural_name(rng, &mut existing_names);
        let was_lyra_internal = is_lyra_internal_name(&name);
        unsafe {
            LLVMSetValueName2(raw, new_name.as_ptr().cast(), new_name.len());
            // Demote purely Lyra-synthesized internal data globals to private
            // linkage so assembler-local tables are omitted from `.symtab`.
            if was_lyra_internal && global.get_linkage() == Linkage::Internal {
                LLVMSetLinkage(raw, llvm_sys::LLVMLinkage::LLVMPrivateLinkage);
            }
        }
        stats.globals_renamed += 1;
        if let Some(c) = counts.as_deref_mut() {
            c.transformed += 1;
        }
    }

    // 3. Rename eligible local global aliases.
    let mut aliases: Vec<LLVMValueRef> = Vec::new();
    unsafe {
        let mut alias = LLVMGetFirstGlobalAlias(module.as_mut_ptr());
        while !alias.is_null() {
            aliases.push(alias);
            alias = LLVMGetNextGlobalAlias(alias);
        }
    }
    for raw in aliases {
        let Some(name) = raw_name_string(raw) else {
            continue;
        };
        if let Some(c) = counts.as_deref_mut() {
            c.considered += 1;
        }
        let linkage = unsafe { LLVMGetLinkage(raw) };
        let local = matches!(
            linkage,
            llvm_sys::LLVMLinkage::LLVMInternalLinkage | llvm_sys::LLVMLinkage::LLVMPrivateLinkage
        );
        let skip_reason = if !local {
            Some("nonlocal_linkage")
        } else if name.starts_with("llvm.") || name.starts_with('\x01') {
            Some("reserved_name")
        } else if has_comdat(raw) {
            Some("comdat")
        } else if has_custom_section(raw) {
            Some("custom_section")
        } else if used_roots.contains(&(raw as usize)) {
            Some("llvm_used")
        } else if has_user_asm && !is_lyra_internal_name(&name) {
            Some("inline_asm")
        } else {
            None
        };

        if let Some(reason) = skip_reason {
            if let Some(c) = counts.as_deref_mut() {
                c.skip(reason, 1);
            }
            continue;
        }
        if let Some(c) = counts.as_deref_mut() {
            c.eligible += 1;
        }
        let new_name = next_natural_name(rng, &mut existing_names);
        unsafe {
            LLVMSetValueName2(raw, new_name.as_ptr().cast(), new_name.len());
        }
        stats.aliases_renamed += 1;
        if let Some(c) = counts.as_deref_mut() {
            c.transformed += 1;
        }
    }

    util::verify_module(module)?;
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use inkwell::memory_buffer::MemoryBuffer;
    use rand::{rngs::StdRng, SeedableRng};

    fn parse<'ctx>(context: &'ctx Context, ir: &str) -> Module<'ctx> {
        let module = context
            .create_module_from_ir(MemoryBuffer::create_from_memory_range_copy(
                ir.as_bytes(),
                "opaque-sym-test",
            ))
            .unwrap();
        module.verify().unwrap();
        module
    }

    #[test]
    fn renames_local_helpers_globals_blocks_and_preserves_exports_policy_used_tls_sections() {
        let context = Context::create();
        let ir = r#"
            @SBOX = internal constant [2 x i32] [i32 10, i32 20], align 4
            @lyra_ib_tbl.foo = private constant [1 x ptr] [ptr blockaddress(@public_fn, %lyra.flat.dispatch)]
            @tls_var = internal thread_local global i32 7
            @sec_var = internal constant i32 9, section ".rodata.keep"
            @used_var = internal constant i32 11
            @protected_var = internal constant i32 13, !lyra.no_obfuscate !0
            @exported_var = global i32 17
            @llvm.used = appending global [1 x ptr] [ptr @used_var], section "llvm.metadata"
            @llvm.global_ctors = appending global [1 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 0, ptr @lyra_decrypt_strings_stub_12345678, ptr null }]

            define internal void @lyra_decrypt_strings_stub_12345678() {
            entry:
              ret void
            }

            define internal i32 @helper_mix(i32 %x) {
            entry:
              %p = getelementptr [2 x i32], ptr @SBOX, i64 0, i64 0
              %v = load i32, ptr %p
              %r = add i32 %x, %v
              ret i32 %r
            }

            define internal i32 @protected_helper(i32 %x) "lyra.no_obfuscate" {
            lyra.keep.block:
              %v = load i32, ptr @protected_var
              %r = add i32 %x, %v
              ret i32 %r
            }

            define i32 @public_fn(i32 %x) {
            entry:
              br label %lyra.flat.dispatch
            lyra.flat.dispatch:
              %a = call i32 @helper_mix(i32 %x)
              %b = call i32 @protected_helper(i32 %a)
              %c = load i32, ptr @tls_var
              %d = load i32, ptr @sec_var
              %e = load i32, ptr @exported_var
              %s1 = add i32 %b, %c
              %s2 = add i32 %d, %e
              %out = add i32 %s1, %s2
              ret i32 %out
            }

            !0 = !{!"policy"}
        "#;

        let mut module = parse(&context, ir);
        let mut rng = StdRng::seed_from_u64(42);
        let mut counts = Counts::default();
        let stats = transform(&mut module, &mut rng, Some(&mut counts)).unwrap();
        module.verify().unwrap();

        assert_eq!(stats.functions_renamed, 2);
        assert_eq!(stats.globals_renamed, 2);
        assert_eq!(stats.blocks_renamed, 1);

        let text = module.print_to_string().to_string();
        // Renamed away:
        assert!(!text.contains("lyra_decrypt_strings_stub_12345678"));
        assert!(!text.contains("helper_mix"));
        assert!(!text.contains("@SBOX"));
        assert!(!text.contains("lyra_ib_tbl.foo"));
        assert!(!text.contains("lyra.flat.dispatch"));

        // Preserved intact:
        assert!(text.contains("define i32 @public_fn("));
        assert!(text.contains("define internal i32 @protected_helper("));
        assert!(text.contains("lyra.keep.block:"));
        assert!(text.contains("@tls_var ="));
        assert!(text.contains("@sec_var ="));
        assert!(text.contains("@used_var ="));
        assert!(text.contains("@protected_var ="));
        assert!(text.contains("@exported_var ="));
        assert!(text.contains("@llvm.global_ctors ="));
    }

    #[test]
    fn deterministic_under_fixed_seed_and_varies_across_seeds() {
        let context = Context::create();
        let ir = r#"
            @secret = internal constant [4 x i8] c"abc\00"
            define internal i32 @local_fn() {
              ret i32 7
            }
            define i32 @entry_fn() {
              %r = call i32 @local_fn()
              ret i32 %r
            }
        "#;
        let mut m1 = parse(&context, ir);
        let mut m2 = parse(&context, ir);
        let mut m3 = parse(&context, ir);
        transform(&mut m1, &mut StdRng::seed_from_u64(42), None).unwrap();
        transform(&mut m2, &mut StdRng::seed_from_u64(42), None).unwrap();
        transform(&mut m3, &mut StdRng::seed_from_u64(99), None).unwrap();

        let t1 = m1.print_to_string().to_string();
        let t2 = m2.print_to_string().to_string();
        let t3 = m3.print_to_string().to_string();
        assert_eq!(t1, t2);
        assert_ne!(t1, t3);
    }

    #[test]
    fn user_inline_asm_preserves_user_locals_but_still_renames_lyra_helpers() {
        let context = Context::create();
        let ir = r#"
            @user_table = internal constant [2 x i32] [i32 1, i32 2]
            @lyra_ic_table = private constant [1 x ptr] [ptr @__lyra_dec_strings_12345678__]
            define internal void @__lyra_dec_strings_12345678__() {
              ret void
            }
            define void @with_asm() {
              call void asm sideeffect "nop", ""()
              ret void
            }
        "#;
        let mut module = parse(&context, ir);
        let stats = transform(&mut module, &mut StdRng::seed_from_u64(7), None).unwrap();
        assert_eq!(stats.functions_renamed, 1);
        assert_eq!(stats.globals_renamed, 1);
        let text = module.print_to_string().to_string();
        assert!(text.contains("@user_table ="));
        assert!(!text.contains("lyra_ic_table"));
        assert!(!text.contains("__lyra_dec_strings_12345678__"));
    }

    #[test]
    fn tier88_natural_names_avoid_synthetic_hex_regex_and_demote_lyra_internal_globals() {
        let context = Context::create();
        let ir = r#"
            @__lyra_str_key_0 = internal constant [4 x i8] c"\01\02\03\04"
            @user_tbl = internal constant [2 x i32] [i32 7, i32 9]
            define internal i32 @__lyra_pf_check(i32 %x) !lyra.pf.cfg !0 {
            pf.entry:
              br label %pf.exp.head
            pf.exp.head:
              %p = getelementptr [2 x i32], ptr @user_tbl, i64 0, i64 0
              %v = load i32, ptr %p
              %r = add i32 %x, %v
              ret i32 %r
            }
            define i32 @entry_pub(i32 %x) {
            entry:
              %k = load i8, ptr @__lyra_str_key_0
              %ke = zext i8 %k to i32
              %c = call i32 @__lyra_pf_check(i32 %x)
              %o = add i32 %c, %ke
              ret i32 %o
            }
            !0 = !{i32 16385, i32 16, i32 32768, i32 36, i32 0, i32 8, i32 9, i32 17, i32 25}
        "#;
        let mut module = parse(&context, ir);
        let mut rng = StdRng::seed_from_u64(42);
        let stats = transform(&mut module, &mut rng, None).unwrap();
        module.verify().unwrap();
        assert_eq!(stats.functions_renamed, 1);
        assert_eq!(stats.globals_renamed, 2);
        assert_eq!(stats.blocks_renamed, 2);
        let text = module.print_to_string().to_string();
        assert!(!text.contains("__lyra_"));
        assert!(!text.contains("lyra.pf.cfg"));
        assert!(!text.contains("pf.entry"));
        assert!(!text.contains("pf.exp.head"));
        // Lyra-internal global is demoted to private linkage (stripped from .symtab).
        let private_key_lines = text
            .lines()
            .filter(|l| l.contains("= private constant [4 x i8]"))
            .count();
        assert_eq!(
            private_key_lines, 1,
            "expected private linkage on demoted lyra global:\n{text}"
        );
        // No renamed symbol may match the legacy synthetic `^[sd]_[0-9a-f]{8}$` fingerprint.
        for tok in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            if tok.len() == 10
                && (tok.starts_with("s_") || tok.starts_with("d_"))
                && tok[2..].chars().all(|ch| ch.is_ascii_hexdigit())
            {
                panic!("legacy synthetic hex symbol fingerprint survived: {tok}\n{text}");
            }
        }
    }
}
