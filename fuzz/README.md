# Fuzzing

`cargo fuzz` (needs nightly Rust and `cargo install cargo-fuzz`) runs the target in `fuzz/fuzz_targets/read_request.rs`, which feeds arbitrary bytes to `ferrowarden-exec`'s request reader: `cd fuzz && cargo +nightly fuzz run read_request`. This crate has its own workspace and is not part of the build; a stable test of the same reader (100,000 mutated requests) runs in `cargo test`.
