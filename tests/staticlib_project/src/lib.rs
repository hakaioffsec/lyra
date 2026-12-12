// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use std::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

static SAVED: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
static DROPS: AtomicU32 = AtomicU32::new(0);

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn static_message() -> *const u8 {
    b"staticlib constructor string survives every ABI call\0".as_ptr()
}

extern "C" fn initialize() {
    SAVED.store(static_message().cast_mut(), Ordering::Relaxed);
}

#[used]
#[cfg_attr(target_os = "linux", unsafe(link_section = ".init_array"))]
#[cfg_attr(target_os = "macos", unsafe(link_section = "__DATA,__mod_init_func"))]
#[cfg_attr(target_os = "windows", unsafe(link_section = ".CRT$XCU"))]
static INITIALIZE: extern "C" fn() = initialize;

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn static_saved_message() -> *const u8 {
    SAVED.load(Ordering::Relaxed)
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn static_value(value: u32) -> u32 {
    (value ^ 0x1234_5678).wrapping_mul(3).wrapping_add(11)
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn static_dependencies(value: u32) -> u32 {
    static_probe_dependency::static_dependency_value(value)
        ^ static_probe_dependency_extra::static_similar_value(value)
}

#[unsafe(no_mangle)]
pub extern "C" fn static_dependency_text() -> *const u8 {
    static_probe_dependency::static_dependency_message()
}

#[repr(C)]
pub struct Pair {
    pub first: u64,
    pub second: u64,
}

#[unsafe(no_mangle)]
pub extern "C" fn static_pair(value: u64) -> Pair {
    Pair { first: value.wrapping_add(5), second: value ^ 0xabcde }
}

#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn static_field(pair: *mut Pair, value: u64) -> *mut u64 {
    unsafe {
        let field = std::ptr::addr_of_mut!((*pair).second);
        *field = value;
        field
    }
}

struct Witness(Box<u32>);
impl Drop for Witness {
    fn drop(&mut self) {
        DROPS.fetch_add(*self.0, Ordering::Relaxed);
    }
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn static_caught_unwind() -> u32 {
    std::panic::set_hook(Box::new(|_| {}));
    DROPS.store(0, Ordering::Relaxed);
    let result = std::panic::catch_unwind(|| {
        let _witness = Witness(Box::new(7));
        panic!("staticlib caught unwind witness");
    });
    if result.is_err() { DROPS.load(Ordering::Relaxed) } else { 0 }
}

#[cfg(feature = "imports")]
#[link(name = "static_provider", kind = "dylib")]
unsafe extern "C" {
    fn static_provider_anchor(value: u32) -> u32;
    fn static_provider_value(value: u32) -> u32;
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn static_import_value(value: u32) -> u32 {
    #[cfg(feature = "imports")]
    unsafe {
        static_provider_anchor(value) ^ static_provider_value(value)
    }
    #[cfg(not(feature = "imports"))]
    {
        value.wrapping_add(17) ^ value.wrapping_mul(13)
    }
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn static_dep_import_value(value: u32) -> u32 {
    static_probe_dependency::static_dependency_import(value)
}
