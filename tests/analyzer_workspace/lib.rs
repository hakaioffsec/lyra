#![no_std]

/// Adds two signed integers.
pub fn add(left: i32, right: i32) -> i32 {
    left + right
}

pub fn exercise() -> i32 {
    let total = add(20, 22);
    let wrong: i32 = true;
    add(total, wrong)
}
