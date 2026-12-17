fn main() {
    assert_eq!(import_library::evaluate(11), 40);
    println!("cargo:rustc-env=IMPORT_HOST_RESULT=40");
}
