//! Fuzzes the request reader of `ferrowarden-exec`: whatever bytes arrive on
//! its stdin, `read_request` must return (a request or an error) without a
//! panic and without reading or reserving more than the limits allow.
//!
//! It includes the very file the wrapper and Ferrowarden compile.
#![no_main]

#[path = "../../src/ssh/frame.rs"]
#[allow(dead_code)]
mod frame;

use frame::{read_request, RequestLimits};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut input = data;
    let _ = read_request(&mut input, &RequestLimits::default());
});
