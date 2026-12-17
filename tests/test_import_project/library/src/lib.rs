#[link(name = "lyra_import_provider")]
extern "C" {
    fn lyra_provider_anchor(notification: *mut i32);
    fn lyra_secret_scalar_7C9A(value: i32) -> i32;
}

#[inline(never)]
pub fn evaluate(value: i32) -> i32 {
    unsafe {
        lyra_provider_anchor(std::ptr::null_mut());
        lyra_secret_scalar_7C9A(value)
    }
}
