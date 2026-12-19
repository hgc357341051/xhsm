//! Known-answer / vector tests extracted from algorithm modules.
//!
//! Run via `cargo test -p xhsm-core`. Production code does not depend on this module
//! at runtime — tests are compiled only under `cfg(test)` from `lib.rs`.

#[cfg(test)]
mod sm4_gcm;
