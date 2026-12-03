fn main() {
    let provider = std::env::var("IMPORT_PROVIDER_DIR")
        .expect("set IMPORT_PROVIDER_DIR to the native provider directory");
    println!("cargo:rerun-if-env-changed=IMPORT_PROVIDER_DIR");
    println!("cargo:rustc-link-search=native={provider}");
    println!("cargo:rustc-link-lib=dylib=lyra_import_provider");
}
