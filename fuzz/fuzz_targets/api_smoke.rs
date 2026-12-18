//! Fuzz the public API surface.
//!
//! Invariants that must hold for every byte sequence:
//! 1. `add` wraps exactly like `u64::wrapping_add`.
//! 2. `is_even` is exactly the parity predicate.
//! 3. A sum is even exactly when both operands have the same parity.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 16 {
        return;
    }
    let a = u64::from_le_bytes(data[0..8].try_into().expect("8 bytes checked above"));
    let b = u64::from_le_bytes(data[8..16].try_into().expect("8 bytes checked above"));

    assert_eq!(app::add(a, b), a.wrapping_add(b));
    assert_eq!(app::is_even(a), a % 2 == 0);
    assert_eq!(
        app::is_even(app::add(a, b)),
        app::is_even(a) == app::is_even(b)
    );
});
