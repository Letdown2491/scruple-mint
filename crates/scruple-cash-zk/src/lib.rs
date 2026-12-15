//! 100% pure-Rust, post-quantum, zero-elliptic-curve hash-based STARK prover and verifier
//! for SIP-0002 v1.1 Scruple eCash (`suite_id = 0x01: PQ-STARK-BLAKE3`).
//!
//! Proves and verifies in zero knowledge over Goldilocks (`f64` + quadratic extension)
//! with `BLAKE3` in-circuit compression and `BLAKE3` FRI Merkle commitments:
//! - Input note formation (`note_id`, `cm`, `cm`-bound `nf`) in `in_tree_id`
//! - Depth-28 `BLAKE3` Merkle tree membership against `anchor_root`
//! - Output note formation (`out_commitments`) in `out_tree_id` (supporting cross-tree swaps)
//! - Strict non-zero 62-bit note amount bounds (`1 <= amount < 2^62`) and exact 64-bit
//!   value conservation (`sum(in) == sum(out) + melt_amount + fee`)
//! - Explicit in-circuit AIR AND Fiat-Shamir transcript binding of `bind_digest`

pub mod air;
#[cfg(target_arch = "x86_64")]
pub(crate) mod avx2_kernels;
pub mod blake3_spec;
pub mod error;
pub mod prover;
pub(crate) mod streaming_lde;
pub mod trace;
pub mod types;

pub use error::ZkError;
pub use prover::{
    default_proof_options, prove_swap_melt, verify_swap_melt, MIN_CONJECTURED_SECURITY_BITS,
};
pub use types::{
    InputNoteWitness, OutputNoteWitness, StarkProofBytes, SwapMeltPublicInputs, SwapMeltWitness,
};
