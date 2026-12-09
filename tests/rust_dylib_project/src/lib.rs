// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

static DROPS: AtomicUsize = AtomicUsize::new(0);
static UNWIND_DROPS: AtomicUsize = AtomicUsize::new(0);
static TLS_INITS: AtomicUsize = AtomicUsize::new(0);
static TLS_DROPS: AtomicUsize = AtomicUsize::new(0);
pub static IDENTITY: u64 = 0x1234_5678_90ab_cdef;

// These exports deliberately retain Rust ABI, not extern "C". The stable names
// let the oracle inspect executed code without relying on Rust mangling details.
#[no_mangle]
#[inline(never)]
pub fn lyra_dylib_witness(value: u64) -> u64 {
    value.wrapping_add(17) ^ 90
}

#[no_mangle]
#[inline(never)]
pub fn lyra_dylib_float(value: f64) -> f64 {
    value * 1.5
}

#[inline(never)]
pub fn function_identity() -> fn(u64) -> u64 {
    lyra_dylib_witness
}

#[inline(never)]
pub fn static_identity() -> &'static u64 {
    &IDENTITY
}

#[inline(never)]
pub fn greeting() -> &'static str {
    "Rust dylib borrowed greeting"
}

#[inline(never)]
pub fn host_build_value() -> &'static str {
    env!("LYRA_DYLIB_BUILD_VALUE")
}

// Downstream monomorphization needs the dylib's embedded Rust metadata.
pub fn metadata_roundtrip<T>(value: T) -> Option<T> {
    Some(value)
}

pub struct Parcel {
    pub text: String,
    pub bytes: Vec<u8>,
}

impl Drop for Parcel {
    #[inline(never)]
    fn drop(&mut self) {
        DROPS.fetch_add(1, Ordering::SeqCst);
    }
}

pub enum Reply {
    Data(Parcel),
    Empty,
}

#[inline(never)]
pub fn make_reply() -> Reply {
    Reply::Data(Parcel {
        text: String::from("producer"),
        bytes: vec![1, 2, 3],
    })
}

#[inline(never)]
pub fn extend(mut parcel: Parcel) -> Parcel {
    parcel.text.push_str("/library");
    parcel.bytes.extend_from_slice(&[4, 5]);
    parcel
}

#[inline(never)]
pub fn consume(parcel: Parcel) -> usize {
    parcel.text.len() + parcel.bytes.len()
}

pub trait Describe: Send {
    fn description(&self) -> &str;
}

impl Describe for Parcel {
    #[inline(never)]
    fn description(&self) -> &str {
        &self.text
    }
}

#[inline(never)]
pub fn make_trait() -> Box<dyn Describe> {
    Box::new(Parcel {
        text: String::from("trait/library"),
        bytes: vec![9],
    })
}

#[inline(never)]
pub fn roundtrip_string(mut text: String) -> String {
    text.push_str("/returned");
    text
}

#[inline(never)]
pub fn borrowed(text: &str) -> &str {
    text.strip_prefix("prefix:").expect("fixture prefix")
}

#[inline(never)]
pub fn call_callback(callback: fn(u64) -> u64, value: u64) -> u64 {
    callback(value) + 1
}

struct UnwindGuard;

impl Drop for UnwindGuard {
    fn drop(&mut self) {
        UNWIND_DROPS.fetch_add(1, Ordering::SeqCst);
    }
}

#[inline(never)]
pub fn panic_to_consumer() -> ! {
    let _guard = UnwindGuard;
    std::panic::panic_any(String::from("producer panic"));
}

#[inline(never)]
pub fn catch_consumer(callback: fn()) -> String {
    let _guard = UnwindGuard;
    let payload = std::panic::catch_unwind(callback).expect_err("callback must panic");
    *payload.downcast::<String>().expect("String panic payload")
}

struct ThreadGuard;

impl Drop for ThreadGuard {
    fn drop(&mut self) {
        TLS_DROPS.fetch_add(1, Ordering::SeqCst);
    }
}

thread_local! {
    static THREAD_GUARD: ThreadGuard = {
        TLS_INITS.fetch_add(1, Ordering::SeqCst);
        ThreadGuard
    };
    static THREAD_VALUE: Cell<u64> = const { Cell::new(5) };
}

#[inline(never)]
pub fn tls_step(delta: u64) -> u64 {
    THREAD_GUARD.with(|_| {});
    THREAD_VALUE.with(|value| {
        value.set(value.get() + delta);
        value.get()
    })
}

#[inline(never)]
pub fn counts() -> (usize, usize, usize, usize) {
    (
        DROPS.load(Ordering::SeqCst),
        UNWIND_DROPS.load(Ordering::SeqCst),
        TLS_INITS.load(Ordering::SeqCst),
        TLS_DROPS.load(Ordering::SeqCst),
    )
}
