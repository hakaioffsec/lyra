fn main() {
    assert_eq!(env!("IMPORT_HOST_RESULT"), "40");
    assert_eq!(import_library::evaluate(11), 40);
    println!("import rlib and host isolation: 40");
}
