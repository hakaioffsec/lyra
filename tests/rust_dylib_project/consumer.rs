// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use lyra_rust_dylib as producer;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn loaded_image(address: *const ()) -> PathBuf {
    use std::ffi::{c_char, c_int, c_void, CStr};
    use std::os::unix::ffi::OsStrExt;

    #[repr(C)]
    struct DlInfo {
        filename: *const c_char,
        base: *mut c_void,
        symbol: *const c_char,
        symbol_address: *mut c_void,
    }

    #[cfg_attr(target_os = "linux", link(name = "dl"))]
    #[cfg_attr(target_os = "macos", link(name = "System"))]
    extern "C" {
        fn dladdr(address: *const c_void, info: *mut DlInfo) -> c_int;
    }

    // Observe a producer-returned address; never dlopen another image or resolve
    // a replacement ABI. dladdr only reports ownership of the supplied address.
    unsafe {
        let mut info = std::mem::MaybeUninit::<DlInfo>::uninit();
        assert_ne!(dladdr(address.cast(), info.as_mut_ptr()), 0);
        let info = info.assume_init();
        assert!(!info.filename.is_null());
        PathBuf::from(std::ffi::OsStr::from_bytes(
            CStr::from_ptr(info.filename).to_bytes(),
        ))
    }
}

#[cfg(target_os = "windows")]
fn loaded_image(address: *const ()) -> PathBuf {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStringExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleExW(flags: u32, address: *const u16, module: *mut *mut c_void) -> i32;
        fn GetModuleFileNameW(module: *mut c_void, filename: *mut u16, size: u32) -> u32;
    }

    unsafe {
        let mut module = std::ptr::null_mut();
        // FROM_ADDRESS | UNCHANGED_REFCOUNT: observation, not loading or pinning.
        assert_ne!(
            GetModuleHandleExW(0x0004 | 0x0002, address.cast(), &mut module),
            0
        );
        let mut filename = vec![0_u16; 32768];
        let length = GetModuleFileNameW(module, filename.as_mut_ptr(), filename.len() as u32);
        assert!(length > 0 && (length as usize) < filename.len());
        PathBuf::from(std::ffi::OsString::from_wide(&filename[..length as usize]))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
compile_error!("Rust dylib qualification requires a native Linux, macOS, or Windows target");

static CALLBACKS: AtomicUsize = AtomicUsize::new(0);
static CONSUMER_DROPS: AtomicUsize = AtomicUsize::new(0);

struct ConsumerGuard;

impl Drop for ConsumerGuard {
    fn drop(&mut self) {
        CONSUMER_DROPS.fetch_add(1, Ordering::SeqCst);
    }
}

#[inline(never)]
fn callback(value: u64) -> u64 {
    CALLBACKS.fetch_add(1, Ordering::SeqCst);
    // Reenter the same dylib through its ordinary Rust import.
    producer::lyra_dylib_witness(value)
}

#[inline(never)]
fn panic_callback() {
    CALLBACKS.fetch_add(1, Ordering::SeqCst);
    let _guard = ConsumerGuard;
    std::panic::panic_any(String::from("consumer panic"));
}

fn main() {
    let expected_image = PathBuf::from(std::env::args_os().nth(1).expect("delivered dylib path"));
    // A Windows consumer's imported function address may name a local jump stub.
    // Obtain the real pointer through the existing Rust import, not a new lookup.
    let witness = producer::function_identity();
    let actual_image = loaded_image(witness as *const ());
    assert_eq!(
        actual_image.canonicalize().unwrap(),
        expected_image.canonicalize().unwrap()
    );
    assert_ne!(
        actual_image.canonicalize().unwrap(),
        std::env::current_exe().unwrap().canonicalize().unwrap()
    );
    assert!(std::ptr::eq(
        producer::static_identity(),
        &producer::IDENTITY
    ));
    assert_eq!(producer::IDENTITY, 0x1234_5678_90ab_cdef);
    assert_eq!(producer::host_build_value(), "66");
    assert_eq!(producer::greeting(), "Rust dylib borrowed greeting");
    assert!(std::ptr::eq(
        producer::greeting().as_ptr(),
        producer::greeting().as_ptr()
    ));
    assert_eq!(
        producer::metadata_roundtrip(vec![11_u32, 13]),
        Some(vec![11, 13])
    );

    let producer::Reply::Data(mut parcel) = producer::make_reply() else {
        panic!("producer enum discriminant changed");
    };
    assert_eq!(parcel.text, "producer");
    assert_eq!(parcel.bytes, [1, 2, 3]);
    parcel.text.push_str("/consumer");
    parcel.bytes.push(6);
    drop(parcel);
    let parcel = producer::extend(producer::Parcel {
        text: String::from("consumer"),
        bytes: vec![7, 8],
    });
    assert_eq!(parcel.text, "consumer/library");
    assert_eq!(parcel.bytes, [7, 8, 4, 5]);
    assert_eq!(producer::consume(parcel), 20);
    let object = producer::make_trait();
    assert_eq!(object.description(), "trait/library");
    drop(object);
    let text = producer::roundtrip_string(String::from("consumer"));
    assert_eq!(text, "consumer/returned");
    let input = String::from("prefix:borrowed");
    let borrowed = producer::borrowed(&input);
    assert_eq!(borrowed, "borrowed");
    assert_eq!(borrowed.as_ptr(), input[7..].as_ptr());

    for value in [0, 1, 7, 42, u64::MAX] {
        assert_eq!(
            producer::lyra_dylib_witness(std::hint::black_box(value)),
            value.wrapping_add(17) ^ 90
        );
        assert_eq!(
            witness(std::hint::black_box(value)),
            value.wrapping_add(17) ^ 90
        );
    }
    for value in [-0.0_f64, 0.0, 1.25, -3.5, f64::INFINITY] {
        assert_eq!(
            producer::lyra_dylib_float(std::hint::black_box(value)).to_bits(),
            (value * 1.5).to_bits()
        );
    }
    assert!(producer::lyra_dylib_float(f64::NAN).is_nan());
    assert_eq!(producer::call_callback(callback, 7), 67);

    // All three native targets here support unwind. Do not substitute abort
    // or skip these boundaries; use the one shared pinned dynamic Rust runtime.
    let old_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let payload = std::panic::catch_unwind(|| {
        let _guard = ConsumerGuard;
        producer::panic_to_consumer();
    })
    .expect_err("producer must panic");
    assert_eq!(*payload.downcast::<String>().unwrap(), "producer panic");
    assert_eq!(producer::catch_consumer(panic_callback), "consumer panic");
    std::panic::set_hook(old_hook);

    assert_eq!(producer::tls_step(1), 6);
    let threads: Vec<_> = (0..3)
        .map(|_| {
            std::thread::spawn(|| {
                assert_eq!(producer::tls_step(2), 7);
                assert_eq!(producer::tls_step(3), 10);
                assert_eq!(producer::lyra_dylib_witness(7), 66);
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(producer::tls_step(2), 8);
    assert_eq!(producer::counts(), (3, 2, 4, 3));
    assert_eq!(CALLBACKS.load(Ordering::SeqCst), 2);
    assert_eq!(CONSUMER_DROPS.load(Ordering::SeqCst), 2);
    println!("Rust dylib: loaded=delivered metadata=ok identity=ok ownership-drops=3 unwind-drops=2/2 tls=4/3 callbacks=2 witness=66");
}
