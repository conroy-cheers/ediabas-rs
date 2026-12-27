//! `reference.rs` is generated from the IL of the compiled `EdiabasNet` class, see `il2rust.py`.
//! The harnesses state that `ediabas-kernel`, which the interpreter runs, does the same for *all*
//! inputs; Kani also proves the absence of panics, overflows and out-of-range accesses on the way.
pub mod model;
#[rustfmt::skip] // generated
pub mod reference;

#[cfg(kani)]
mod proofs;
