// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

#[cfg(not(all(windows, target_env = "msvc")))]
compile_error!("the PE section probe requires native Windows MSVC");
#[cfg(not(panic = "unwind"))]
compile_error!("the PE section probe requires panic=unwind");

use std::{
    cell::Cell,
    ffi::c_void,
    panic::{catch_unwind, resume_unwind, AssertUnwindSafe},
    ptr,
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
};

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleExW(flags: u32, address: *const u16, module: *mut *mut c_void) -> i32;
    fn FindResourceW(module: *mut c_void, name: *const u16, kind: *const u16) -> *mut c_void;
    fn SizeofResource(module: *mut c_void, resource: *mut c_void) -> u32;
    fn LoadResource(module: *mut c_void, resource: *mut c_void) -> *mut c_void;
    fn LockResource(resource: *mut c_void) -> *mut c_void;
}

fn check_resource() -> bool {
    const EXPECTED: &[u8] = include_bytes!("../resources/resource101.txt");
    const FROM_ADDRESS_UNCHANGED_REFCOUNT: u32 = 0x0000_0004 | 0x0000_0002;
    let mut module = ptr::null_mut();
    // FROM_ADDRESS interprets the second argument as an address, not a string.
    // This identifies the DLL when exported and the EXE when linked as an rlib.
    unsafe {
        if GetModuleHandleExW(
            FROM_ADDRESS_UNCHANGED_REFCOUNT,
            pe_section_probe as *const () as *const u16,
            &mut module,
        ) == 0
        {
            return false;
        }
        // MAKEINTRESOURCEW: the high word is zero for an integer resource ID.
        let resource = FindResourceW(module, 101usize as *const u16, 10usize as *const u16);
        if resource.is_null() || SizeofResource(module, resource) as usize != EXPECTED.len() {
            return false;
        }
        let loaded = LoadResource(module, resource);
        if loaded.is_null() {
            return false;
        }
        let bytes = LockResource(loaded).cast::<u8>();
        !bytes.is_null() && std::slice::from_raw_parts(bytes, EXPECTED.len()) == EXPECTED
    }
}

const TLS_INITIAL: u64 = 0x1020_3040_5060_7080;
thread_local! {
    static THREAD_VALUE: Cell<u64> = Cell::new(TLS_INITIAL);
}

struct RestoreTls(u64);

impl Drop for RestoreTls {
    fn drop(&mut self) {
        THREAD_VALUE.with(|value| value.set(self.0));
    }
}

fn check_tls() -> bool {
    const THREADS: u64 = 4;
    const MAIN_VALUE: u64 = 0xfedc_ba98_7654_3210;
    let previous = THREAD_VALUE.with(|value| value.replace(MAIN_VALUE));
    let _restore = RestoreTls(previous);
    if previous != TLS_INITIAL {
        return false;
    }
    thread::scope(|scope| -> Result<bool, ()> {
        let (ready_tx, ready_rx) = mpsc::channel();
        let mut releases = Vec::with_capacity(THREADS as usize);
        let mut handles = Vec::with_capacity(THREADS as usize);
        for index in 0..THREADS {
            let ready = ready_tx.clone();
            let (release, wait) = mpsc::channel();
            let handle = thread::Builder::new()
                .spawn_scoped(scope, move || {
                    let token = TLS_INITIAL.wrapping_add(index + 1);
                    let initial = THREAD_VALUE.with(|value| value.replace(token));
                    if ready.send(()).is_err() || wait.recv().is_err() {
                        return false;
                    }
                    initial == TLS_INITIAL && THREAD_VALUE.with(|value| value.get() == token)
                })
                .map_err(|_| ())?;
            releases.push(release);
            handles.push(handle);
        }
        drop(ready_tx);
        // Every worker has initialized and written TLS before any is released.
        // Channels also let already-created workers exit if spawning fails.
        for _ in 0..THREADS {
            ready_rx.recv().map_err(|_| ())?;
        }
        let mut passed = THREAD_VALUE.with(|value| value.get() == MAIN_VALUE);
        for release in releases {
            passed &= release.send(()).is_ok();
        }
        // Join every thread even if an earlier worker failed: the DLL may unload
        // as soon as this exported call returns.
        for handle in handles {
            passed &= handle.join().unwrap_or(false);
        }
        Ok(passed && THREAD_VALUE.with(|value| value.get() == MAIN_VALUE))
    })
    .unwrap_or(false)
}

const UNWIND_MARKER: u64 = 0x8d61_29ab_37cf_405e;

struct UnwindDrop<'a>(&'a Cell<bool>);

impl Drop for UnwindDrop<'_> {
    fn drop(&mut self) {
        self.0.set(true);
    }
}

#[inline(never)]
fn unwind_frame(dropped: &Cell<bool>) {
    let _guard = UnwindDrop(dropped);
    // Exercise real Rust unwinding without invoking or changing the panic hook.
    resume_unwind(Box::new(UNWIND_MARKER));
}

fn check_unwind() -> bool {
    let dropped = Cell::new(false);
    match catch_unwind(AssertUnwindSafe(|| unwind_frame(&dropped))) {
        Err(payload) => dropped.get() && payload.downcast_ref::<u64>() == Some(&UNWIND_MARKER),
        Ok(()) => false,
    }
}

static READ_ONLY: [u64; 3] = [0x1234_5678_9abc_def0, 0, 0x0fed_cba9_8765_4321];
static WRITABLE_DATA: AtomicU64 = AtomicU64::new(0xa55a_17e3_290b_c46d);
#[used]
static DATA_POINTERS: [&u64; 2] = [&READ_ONLY[0], &READ_ONLY[2]];
#[used]
static WRITABLE_POINTER: &AtomicU64 = &WRITABLE_DATA;
#[used]
static FUNCTION_POINTER: fn(u64) -> u64 = pointed_function;

#[inline(never)]
fn pointed_function(value: u64) -> u64 {
    value.wrapping_mul(7).wrapping_add(11)
}

fn check_pointers() -> bool {
    // Volatile reads keep actual image-stored pointers (and their relocations)
    // in the oracle rather than letting optimization substitute their targets.
    unsafe {
        let first = ptr::read_volatile(&DATA_POINTERS[0]);
        let last = ptr::read_volatile(&DATA_POINTERS[1]);
        let writable = ptr::read_volatile(&WRITABLE_POINTER);
        let function = ptr::read_volatile(&FUNCTION_POINTER);
        ptr::eq(first, &READ_ONLY[0])
            && ptr::eq(last, &READ_ONLY[2])
            && ptr::read_volatile(first) == 0x1234_5678_9abc_def0
            && ptr::read_volatile(last) == 0x0fed_cba9_8765_4321
            && ptr::eq(writable, &WRITABLE_DATA)
            && writable.load(Ordering::Relaxed) == 0xa55a_17e3_290b_c46d
            && function(std::hint::black_box(9)) == 74
    }
}

fn run_probe() -> u32 {
    if !check_resource() {
        return 1;
    }
    if !check_tls() {
        return 2;
    }
    if !check_unwind() {
        return 3;
    }
    if !check_pointers() {
        return 4;
    }
    0
}

#[no_mangle]
pub extern "C" fn pe_section_probe() -> u32 {
    // No Rust unwind may cross the C ABI, including unexpected probe failures.
    catch_unwind(run_probe).unwrap_or(255)
}
