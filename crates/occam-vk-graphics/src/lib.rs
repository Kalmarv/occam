#![allow(unsafe_op_in_unsafe_fn)]
//! Native graphics capture and replay. No external capture runtime is used.
pub mod readback;
pub mod replay;
mod validation;
pub use replay::replay;
