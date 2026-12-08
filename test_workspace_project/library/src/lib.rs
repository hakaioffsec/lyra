// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#[inline(never)]
pub fn message() -> &'static str {
    "LYRA_HYPHEN_LIBRARY_CANARY"
}

#[inline(never)]
pub fn adjusted(value: u32) -> u32 {
    value.wrapping_mul(3).wrapping_add(7)
}

#[inline(never)]
pub fn vm_probe(value: u32) -> u32 {
    (value ^ 0x5a5a_5a5a).wrapping_mul(3).wrapping_add(7)
}

#[repr(C)]
pub struct FieldPair {
    pub prefix: u64,
    pub value: u64,
}

#[inline(never)]
pub fn field_address(pair: &FieldPair) -> *const u64 {
    std::ptr::addr_of!(pair.value)
}

static INDIRECT_VALUE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[inline(never)]
pub fn global_store(value: u64) {
    INDIRECT_VALUE.store(value, std::sync::atomic::Ordering::SeqCst);
}

#[inline(never)]
pub fn global_load() -> u64 {
    INDIRECT_VALUE.load(std::sync::atomic::Ordering::SeqCst)
}

#[inline(never)]
pub fn global_address() -> *const std::sync::atomic::AtomicU64 {
    std::ptr::addr_of!(INDIRECT_VALUE)
}

#[cfg(feature = "array-probe")]
static ARRAY_VALUES: [u32; 8] = [
    0,
    0xffff_ffff,
    0x0102_0304,
    0x89ab_cdef,
    0x8000_0000,
    0x7fff_ffff,
    0x1357_9bdf,
    0x2468_ace0,
];

#[cfg(feature = "array-probe")]
#[inline(never)]
pub fn array_lookup(index: u32) -> u32 {
    ARRAY_VALUES[(index & 7) as usize].swap_bytes()
}
