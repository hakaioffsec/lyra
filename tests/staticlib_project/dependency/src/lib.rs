// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#[inline(never)]
pub fn host_message() -> &'static str {
    "staticlib host dependency remains ordinary Rust"
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn static_dependency_value(value: u32) -> u32 {
    (value ^ 0x55aa_1234).wrapping_mul(7).wrapping_add(19)
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn static_dependency_message() -> *const u8 {
    b"staticlib selected dependency string lifetime\0".as_ptr()
}

#[cfg(feature = "imports")]
#[link(name = "static_provider", kind = "dylib")]
unsafe extern "C" {
    fn static_provider_anchor(value: u32) -> u32;
    fn static_provider_value(value: u32) -> u32;
}

#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn static_dependency_import(value: u32) -> u32 {
    #[cfg(feature = "imports")]
    unsafe {
        static_provider_anchor(value) ^ static_provider_value(value)
    }
    #[cfg(not(feature = "imports"))]
    {
        value.wrapping_add(17) ^ value.wrapping_mul(13)
    }
}
