//! Memory- and cache-efficient streaming LDE, constraint evaluation, and constraint
//! commitment for Winterfell 0.13.1 (`SwapMeltProver`).
//!
//! Produces **bit-for-bit identical** Merkle roots, OOD frames, query openings, and STARK proofs
//! to Winterfell's `DefaultTraceLde`, `DefaultConstraintEvaluator`, and
//! `DefaultConstraintCommitment`, while dramatically reducing BOTH peak memory (10x+ lower RSS)
//! and proving latency:
//!
//! - **L1-blocked canonical Goldilocks Radix-4 DIF NTT** (`[[u64; 4]]` & `[[BaseElement; 4]]`):
//!   4-column-packed, zero-bounds-check, shift-only `j = 2^48` radix-4 butterflies with L1-cache
//!   sub-block fusion (`<= 1024` rows), zero `permute()` on hashed LDE cosets, and zero per-row
//!   Montgomery-to-canonical `as_int()` conversions before BLAKE3 hashing.
//! - [`StreamingTraceLde`]: Streams the main trace LDE coset-by-coset (`N` rows at a time),
//!   fuses L2-resident tile transposition + contiguous-buffer `BLAKE3` row hashing (`for_each_init`
//!   zero-alloc scratch buffers), and answers `query(&positions)` (<= 16 positions) via batched
//!   Horner evaluation.
//! - [`StreamingConstraintEvaluator`]: Evaluates transition and boundary constraints one CE coset
//!   at a time directly from shared `Arc<ColMatrix<BaseElement>>` trace polynomials, accumulating
//!   into a single `Vec<E>` composition trace using L1-resident Montgomery batch inversion.
//! - [`StreamingConstraintCommitment`]: Evaluates `CompositionPoly` columns in small coset batches
//!   using canonical Goldilocks Radix-4 DIF NTT, hashes rows directly into the Merkle tree, and
//!   answers `query(&positions)` via Horner evaluation.

#![allow(clippy::needless_range_loop)]

use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::Arc;

use rayon::prelude::*;
use winter_prover::{
    crypto::{hashers::Blake3_256, Hasher, MerkleTree, VectorCommitment},
    math::{
        batch_inversion,
        fft::{self, permute_index},
        fields::f64::BaseElement,
        polynom, FieldElement, StarkField,
    },
    matrix::ColMatrix,
    proof::Queries,
    Air, CompositionPoly, CompositionPolyTrace, ConstraintCommitment,
    ConstraintCompositionCoefficients, ConstraintDivisor, ConstraintEvaluator,
    DefaultConstraintEvaluator, EvaluationFrame, StarkDomain, TraceInfo, TraceLde, TracePolyTable,
};
use winterfell::{AuxRandElements, PartitionOptions};
use zeroize::Zeroize;

type Blake3Hash = Blake3_256<BaseElement>;
type Blake3Digest = <Blake3Hash as Hasher>::Digest;
type Blake3Vc = MerkleTree<Blake3Hash>;

/// Row tile size for cache-friendly column-to-row transposition before BLAKE3 hashing or
/// constraint evaluation. 32 rows x 135 cols x 8 B = 34.5 KiB, fitting inside L1D cache and
/// cleanly dividing by 8 for 8-way AVX2 BLAKE3.
const ROW_TILE: usize = 32;

/// Number of columns packed together per Radix-4 NTT batch (`[u64; 4]` = 32 bytes).
/// 135 trace columns -> 34 batches (512 KiB per batch at 16K rows, 2 MiB at 65K rows).
const PACK: usize = 4;

/// Maximum sub-block length processed depth-first inside L1 cache during Radix-4 DIF NTT.
/// 1024 rows x 4 cols x 8 B = 32 KiB (fits inside L1D cache on x86_64 and Apple Silicon).
const L1_BLOCK_LEN: usize = 1024;

/// Number of cosets evaluated concurrently per batch in `StreamingConstraintCommitment`.
/// 8 cosets x 2 packed `[u64; 4]` batches (= 8 base cols) = 16 parallel L2-resident NTTs
/// (~32 MiB working buffer at 65K rows, ~8 MiB at 16K rows).
const CONSTRAINT_COSET_BATCH: usize = 8;

// ================================================================================================
// CANONICAL GOLDILOCKS ARITHMETIC (p = 2^64 - 2^32 + 1)
// ================================================================================================

const GOLDILOCKS_P: u64 = 0xFFFF_FFFF_0000_0001;
const GOLDILOCKS_EPS: u64 = 0xFFFF_FFFF; // 2^32 - 1

/// Unforgeable zero-sized capability token proving at the type level that the running x86_64
/// CPU supports AVX2 (`is_x86_feature_detected!("avx2")`). Prevents safe functions from ever
/// invoking `#[target_feature(enable = "avx2")]` kernels on non-AVX2 CPUs.
#[derive(Copy, Clone)]
struct Avx2Token(());

#[inline(always)]
fn detect_avx2() -> Option<Avx2Token> {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return Some(Avx2Token(()));
        }
    }
    None
}

/// Zeroizes a nested `Vec<Vec<[u64; PACK]>>` witness buffer before freeing it.
fn zeroize_packed_batches(batches: &mut [Vec<[u64; PACK]>]) {
    for batch in batches.iter_mut() {
        for row in batch.iter_mut() {
            row.zeroize();
        }
    }
}

/// Branchless reduction of any 128-bit product `x <= (2^64 - 1)^2` modulo `p = 2^64 - 2^32 + 1`.
/// Output is in `[0, 2^64)` (non-canonical `u64` representation, reduced to `[0, p)` by
/// [`gl_canonical`] before serialization).
#[inline(always)]
fn gl_reduce128(x: u128) -> u64 {
    let x_lo = x as u64;
    let x_hi = (x >> 64) as u64;
    let x_hi_hi = x_hi >> 32;
    let x_hi_lo = x_hi & GOLDILOCKS_EPS;

    let (t0, borrow) = x_lo.overflowing_sub(x_hi_hi);
    // If borrow, t0 = x_lo - x_hi_hi + 2^64 >= p > EPS, so subtracting EPS cannot underflow.
    let t0 = t0.wrapping_sub(GOLDILOCKS_EPS * (borrow as u64));

    // x_hi_lo * (2^32 - 1) = (x_hi_lo << 32) - x_hi_lo <= (2^32 - 1)^2 < 2^64 - 2^33 + 1.
    let t1 = (x_hi_lo << 32).wrapping_sub(x_hi_lo);

    let (res, carry) = t0.overflowing_add(t1);
    // If carry, res <= (2^64 - 1) + (2^64 - 2^33 + 1) - 2^64 = 2^64 - 2^33 < 2^64 - EPS.
    res.wrapping_add(GOLDILOCKS_EPS * (carry as u64))
}

#[inline(always)]
fn gl_add(a: u64, b: u64) -> u64 {
    let (s, c1) = a.overflowing_add(b);
    let (s, c2) = s.overflowing_add(GOLDILOCKS_EPS * (c1 as u64));
    s.wrapping_add(GOLDILOCKS_EPS * (c2 as u64))
}

#[inline(always)]
fn gl_sub(a: u64, b: u64) -> u64 {
    let (d, b1) = a.overflowing_sub(b);
    let (d, b2) = d.overflowing_sub(GOLDILOCKS_EPS * (b1 as u64));
    d.wrapping_sub(GOLDILOCKS_EPS * (b2 as u64))
}

#[inline(always)]
fn gl_mul(a: u64, b: u64) -> u64 {
    gl_reduce128((a as u128) * (b as u128))
}

/// Exact multiplication by the primitive 4th root of unity `j = BaseElement::get_root_of_unity(2)
/// = 2^48 (mod p)` using only shifts and additions (zero 64x64 multiplies!).
#[inline(always)]
fn gl_mul_j(a: u64) -> u64 {
    let x_lo = a << 48;
    let x_hi_hi = a >> 48;
    let x_hi_lo = (a >> 16) & GOLDILOCKS_EPS;

    let (t0, borrow) = x_lo.overflowing_sub(x_hi_hi);
    let t0 = t0.wrapping_sub(GOLDILOCKS_EPS * (borrow as u64));

    let t1 = (x_hi_lo << 32).wrapping_sub(x_hi_lo);

    let (res, carry) = t0.overflowing_add(t1);
    res.wrapping_add(GOLDILOCKS_EPS * (carry as u64))
}

/// Branchlessly reduces a non-canonical Goldilocks `u64` in `[0, 2^64)` into canonical `[0, p)`.
#[inline(always)]
fn gl_canonical(a: u64) -> u64 {
    let ge = (a >= GOLDILOCKS_P) as u64;
    a.wrapping_sub(GOLDILOCKS_P * ge)
}

// ================================================================================================
// L1-BLOCKED RADIX-4 DIF NTT (CANONICAL u64 AND WINTERFELL BaseElement)
// ================================================================================================

/// Precomputed twiddle tables for L1-blocked Radix-4 DIF NTT of power-of-2 length `n >= 4`
/// over canonical Goldilocks `u64`.
///
/// Parameterized by `const INVERSE: bool` so forward and inverse plans can never be mismatched.
///
/// Input: natural-order polynomial coefficients `[c_0, ..., c_{n-1}]`.
/// Output: bit-reversed evaluations `out[r] = P(g_n^{permute_index(n, r)})` (identical to
/// Winterfell's `fft_in_place` output prior to `permute()`).
struct Radix4NttU64<const INVERSE: bool> {
    n: usize,
    /// One stage entry per Radix-4 stage with block size `m > 4`, storing `[w^k, w^{2k}, w^{3k}]`
    /// for `k in 0..m/4`. Stages are ordered from largest (`m = n`) down to `m = 16` (or `m = 8`
    /// if `log2(n)` is odd).
    stages: Vec<(usize, Vec<[u64; 3]>)>,
    /// True if `log2(n)` is odd (requires a final multiply-free radix-2 stage after radix-4).
    has_final_radix2: bool,
}

impl<const INVERSE: bool> Radix4NttU64<INVERSE> {
    fn new(n: usize) -> Self {
        assert!(n >= 4 && n.is_power_of_two());
        debug_assert_eq!(BaseElement::get_root_of_unity(2).as_int(), 1u64 << 48);

        let mut stages = Vec::new();
        let mut m = n;
        while m > 4 {
            let q = m / 4;
            let g_m = BaseElement::get_root_of_unity(m.ilog2());
            let omega = if INVERSE { g_m.inv() } else { g_m }.as_int();
            let mut tw = Vec::with_capacity(q);
            let mut w1 = 1u64;
            for _ in 0..q {
                let w2 = gl_mul(w1, w1);
                let w3 = gl_mul(w2, w1);
                tw.push([gl_canonical(w1), gl_canonical(w2), gl_canonical(w3)]);
                w1 = gl_mul(w1, omega);
            }
            stages.push((m, tw));
            m /= 4;
        }
        let has_final_radix2 = m == 2;
        Self {
            n,
            stages,
            has_final_radix2,
        }
    }

    /// Runs in-place Radix-4 DIF NTT on a `PACK`-column-packed slice of length `self.n`.
    /// Output is in bit-reversed order. Uses 4-wide AVX2 on x86_64 when `avx2` is `Some`.
    #[cfg(test)]
    fn execute_x4(&self, data: &mut [[u64; PACK]], avx2: Option<Avx2Token>) {
        debug_assert_eq!(data.len(), self.n);

        #[cfg(target_arch = "x86_64")]
        if let Some(_tok) = avx2 {
            // SAFETY: `Avx2Token` guarantees AVX2 support on this CPU.
            unsafe {
                crate::avx2_kernels::execute_radix4_x4_avx2::<INVERSE>(
                    data,
                    &self.stages,
                    self.has_final_radix2,
                    L1_BLOCK_LEN,
                );
            }
            return;
        }
        let _ = avx2;

        self.execute_x4_scalar(data);
    }

    fn execute_x4_scalar(&self, data: &mut [[u64; PACK]]) {
        debug_assert_eq!(data.len(), self.n);

        // Split stages into outer stages (`m > L1_BLOCK_LEN`) and L1-resident inner stages.
        let inner_start = self
            .stages
            .iter()
            .position(|&(m, _)| m <= L1_BLOCK_LEN)
            .unwrap_or(self.stages.len());

        // Outer stages: sweep full slice for each stage with block size > L1_BLOCK_LEN.
        for &(m, ref tw) in &self.stages[..inner_start] {
            radix4_stage_u64_x4::<INVERSE>(data, m, tw);
        }

        // Inner stages: process each L1-resident sub-block depth-first so all remaining stages
        // stay hot in L1 data cache.
        let sub_len = if inner_start < self.stages.len() {
            self.stages[inner_start].0
        } else if self.has_final_radix2 {
            2
        } else {
            4
        };
        let inner_stages = &self.stages[inner_start..];
        let has_r2 = self.has_final_radix2;

        for block in data.chunks_exact_mut(sub_len) {
            for &(m, ref tw) in inner_stages {
                radix4_stage_u64_x4::<INVERSE>(block, m, tw);
            }
            if has_r2 {
                radix2_final_u64_x4(block);
            } else {
                radix4_final_u64_x4::<INVERSE>(block);
            }
        }
    }
}

impl Radix4NttU64<false> {
    /// Runs fused coset-shift (`src * powers`) + forward Radix-4 DIF NTT into `dst`.
    /// Eliminates an entire full-array read+write pass on AVX2!
    fn fused_shift_execute_x4(
        &self,
        dst: &mut [[u64; PACK]],
        src: &[[u64; PACK]],
        powers: &[u64],
        avx2: Option<Avx2Token>,
    ) {
        debug_assert_eq!(dst.len(), self.n);

        #[cfg(target_arch = "x86_64")]
        if let Some(_tok) = avx2 {
            // SAFETY: `Avx2Token` guarantees AVX2 support on this CPU.
            unsafe {
                crate::avx2_kernels::fused_shift_radix4_x4_avx2(
                    dst,
                    src,
                    powers,
                    &self.stages,
                    self.has_final_radix2,
                    L1_BLOCK_LEN,
                );
            }
            return;
        }
        let _ = avx2;

        for ((d, s), &p) in dst.iter_mut().zip(src.iter()).zip(powers.iter()) {
            d[0] = gl_mul(s[0], p);
            d[1] = gl_mul(s[1], p);
            d[2] = gl_mul(s[2], p);
            d[3] = gl_mul(s[3], p);
        }
        self.execute_x4_scalar(dst);
    }
}

#[inline]
fn radix4_stage_u64_x4<const INVERSE: bool>(data: &mut [[u64; PACK]], m: usize, tw: &[[u64; 3]]) {
    let q = m / 4;
    debug_assert_eq!(tw.len(), q);
    for chunk in data.chunks_exact_mut(m) {
        let (left, right) = chunk.split_at_mut(2 * q);
        let (s0, s1) = left.split_at_mut(q);
        let (s2, s3) = right.split_at_mut(q);

        for (((a0, a1), (a2, a3)), &[w1, w2, w3]) in s0
            .iter_mut()
            .zip(s1.iter_mut())
            .zip(s2.iter_mut().zip(s3.iter_mut()))
            .zip(tw.iter())
        {
            for c in 0..PACK {
                let x0 = a0[c];
                let x1 = a1[c];
                let x2 = a2[c];
                let x3 = a3[c];

                let t0 = gl_add(x0, x2);
                let t1 = gl_sub(x0, x2);
                let t2 = gl_add(x1, x3);
                let diff13 = if INVERSE {
                    gl_sub(x3, x1)
                } else {
                    gl_sub(x1, x3)
                };
                let t3 = gl_mul_j(diff13);

                a0[c] = gl_add(t0, t2);
                a1[c] = gl_mul(gl_sub(t0, t2), w2);
                a2[c] = gl_mul(gl_add(t1, t3), w1);
                a3[c] = gl_mul(gl_sub(t1, t3), w3);
            }
        }
    }
}

/// Multiply-free final Radix-4 stage (`m = 4, q = 1, w1 = w2 = w3 = 1`).
#[inline]
fn radix4_final_u64_x4<const INVERSE: bool>(data: &mut [[u64; PACK]]) {
    let (chunks, _) = data.as_chunks_mut::<4>();
    for chunk in chunks {
        for c in 0..PACK {
            let x0 = chunk[0][c];
            let x1 = chunk[1][c];
            let x2 = chunk[2][c];
            let x3 = chunk[3][c];

            let t0 = gl_add(x0, x2);
            let t1 = gl_sub(x0, x2);
            let t2 = gl_add(x1, x3);
            let diff13 = if INVERSE {
                gl_sub(x3, x1)
            } else {
                gl_sub(x1, x3)
            };
            let t3 = gl_mul_j(diff13);

            chunk[0][c] = gl_add(t0, t2);
            chunk[1][c] = gl_sub(t0, t2);
            chunk[2][c] = gl_add(t1, t3);
            chunk[3][c] = gl_sub(t1, t3);
        }
    }
}

/// Multiply-free final Radix-2 stage (`m = 2`) for odd `log2(n)`.
#[inline]
fn radix2_final_u64_x4(data: &mut [[u64; PACK]]) {
    let (chunks, _) = data.as_chunks_mut::<2>();
    for chunk in chunks {
        for c in 0..PACK {
            let x0 = chunk[0][c];
            let x1 = chunk[1][c];
            chunk[0][c] = gl_add(x0, x1);
            chunk[1][c] = gl_sub(x0, x1);
        }
    }
}

/// Precomputed Radix-4 DIF NTT operating directly on Winterfell `BaseElement` (used for
/// `interpolate_columns` and `StreamingConstraintEvaluator` CE cosets so zero Montgomery
/// conversions are needed).
struct Radix4NttBase {
    n: usize,
    j: BaseElement,
    stages: Vec<(usize, Vec<[BaseElement; 3]>)>,
    has_final_radix2: bool,
}

impl Radix4NttBase {
    fn new(n: usize, inverse: bool) -> Self {
        assert!(n >= 4 && n.is_power_of_two());
        let g4 = BaseElement::get_root_of_unity(2);
        let j = if inverse { g4.inv() } else { g4 };

        let mut stages = Vec::new();
        let mut m = n;
        while m > 4 {
            let q = m / 4;
            let g_m = BaseElement::get_root_of_unity(m.ilog2());
            let omega = if inverse { g_m.inv() } else { g_m };
            let mut tw = Vec::with_capacity(q);
            let mut w1 = BaseElement::ONE;
            for _ in 0..q {
                let w2 = w1 * w1;
                let w3 = w2 * w1;
                tw.push([w1, w2, w3]);
                w1 *= omega;
            }
            stages.push((m, tw));
            m /= 4;
        }
        let has_final_radix2 = m == 2;
        Self {
            n,
            j,
            stages,
            has_final_radix2,
        }
    }

    fn execute_x4(&self, data: &mut [[BaseElement; PACK]]) {
        debug_assert_eq!(data.len(), self.n);
        let inner_start = self
            .stages
            .iter()
            .position(|&(m, _)| m <= L1_BLOCK_LEN)
            .unwrap_or(self.stages.len());

        let j = self.j;
        for &(m, ref tw) in &self.stages[..inner_start] {
            radix4_stage_base_x4(data, m, tw, j);
        }

        let sub_len = if inner_start < self.stages.len() {
            self.stages[inner_start].0
        } else if self.has_final_radix2 {
            2
        } else {
            4
        };
        let inner_stages = &self.stages[inner_start..];
        let has_r2 = self.has_final_radix2;

        for block in data.chunks_exact_mut(sub_len) {
            for &(m, ref tw) in inner_stages {
                radix4_stage_base_x4(block, m, tw, j);
            }
            if has_r2 {
                radix2_final_base_x4(block);
            } else {
                radix4_final_base_x4(block, j);
            }
        }
    }
}

#[inline]
fn radix4_stage_base_x4(
    data: &mut [[BaseElement; PACK]],
    m: usize,
    tw: &[[BaseElement; 3]],
    j: BaseElement,
) {
    let q = m / 4;
    for chunk in data.chunks_exact_mut(m) {
        let (left, right) = chunk.split_at_mut(2 * q);
        let (s0, s1) = left.split_at_mut(q);
        let (s2, s3) = right.split_at_mut(q);

        for (((a0, a1), (a2, a3)), &[w1, w2, w3]) in s0
            .iter_mut()
            .zip(s1.iter_mut())
            .zip(s2.iter_mut().zip(s3.iter_mut()))
            .zip(tw.iter())
        {
            for c in 0..PACK {
                let x0 = a0[c];
                let x1 = a1[c];
                let x2 = a2[c];
                let x3 = a3[c];

                let t0 = x0 + x2;
                let t1 = x0 - x2;
                let t2 = x1 + x3;
                let t3 = (x1 - x3) * j;

                a0[c] = t0 + t2;
                a1[c] = (t0 - t2) * w2;
                a2[c] = (t1 + t3) * w1;
                a3[c] = (t1 - t3) * w3;
            }
        }
    }
}

#[inline]
fn radix4_final_base_x4(data: &mut [[BaseElement; PACK]], j: BaseElement) {
    let (chunks, _) = data.as_chunks_mut::<4>();
    for chunk in chunks {
        for c in 0..PACK {
            let x0 = chunk[0][c];
            let x1 = chunk[1][c];
            let x2 = chunk[2][c];
            let x3 = chunk[3][c];

            let t0 = x0 + x2;
            let t1 = x0 - x2;
            let t2 = x1 + x3;
            let t3 = (x1 - x3) * j;

            chunk[0][c] = t0 + t2;
            chunk[1][c] = t0 - t2;
            chunk[2][c] = t1 + t3;
            chunk[3][c] = t1 - t3;
        }
    }
}

#[inline]
fn radix2_final_base_x4(data: &mut [[BaseElement; PACK]]) {
    let (chunks, _) = data.as_chunks_mut::<2>();
    for chunk in chunks {
        for c in 0..PACK {
            let x0 = chunk[0][c];
            let x1 = chunk[1][c];
            chunk[0][c] = x0 + x1;
            chunk[1][c] = x0 - x1;
        }
    }
}

/// Fast Radix-4 inverse NTT column interpolation returning BOTH:
/// - `ColMatrix<BaseElement>` (identical to `main_trace.interpolate_columns()`), and
/// - packed canonical `Vec<Vec<[u64; PACK]>>` ready for `StreamingTraceLde` coset evaluation!
///
/// Uses 4-wide AVX2 inverse Radix-4 DIF NTT on x86_64 when available.
fn interpolate_columns_radix4_with_u64(
    trace: &ColMatrix<BaseElement>,
    avx2: Option<Avx2Token>,
) -> (ColMatrix<BaseElement>, Vec<Vec<[u64; PACK]>>) {
    let n = trace.num_rows();
    let num_cols = trace.num_cols();
    let num_batches = num_cols.div_ceil(PACK);

    #[cfg(target_arch = "x86_64")]
    if avx2.is_some() && n >= 4 {
        let plan = Radix4NttU64::<true>::new(n);
        let inv_n = BaseElement::new(n as u64).inv().as_int();
        let bit_rev: Vec<usize> = (0..n).map(|i| permute_index(n, i)).collect();

        type BatchInterp = (Vec<Vec<BaseElement>>, Vec<[u64; PACK]>);
        let batch_results: Vec<BatchInterp> = (0..num_batches)
            .into_par_iter()
            .map(|b| {
                let col_start = b * PACK;
                let cols_in_batch = (num_cols - col_start).min(PACK);
                let mut buf = vec![[0u64; PACK]; n];
                for c in 0..cols_in_batch {
                    let src = trace.get_column(col_start + c);
                    for (dst, &v) in buf.iter_mut().zip(src.iter()) {
                        dst[c] = v.as_int();
                    }
                }
                // SAFETY: `Avx2Token` guarantees AVX2 support on this CPU.
                unsafe {
                    crate::avx2_kernels::execute_radix4_x4_avx2::<true>(
                        &mut buf,
                        &plan.stages,
                        plan.has_final_radix2,
                        L1_BLOCK_LEN,
                    );
                    crate::avx2_kernels::scale_x4_avx2(&mut buf, inv_n);
                }

                // Bit-reverse `buf` in place (L2-hot!) to get natural coefficient order.
                for r in 0..n {
                    let m = bit_rev[r];
                    if m > r {
                        buf.swap(r, m);
                    }
                }

                let mut out_cols = vec![vec![BaseElement::ZERO; n]; cols_in_batch];
                for c in 0..cols_in_batch {
                    let col = &mut out_cols[c];
                    for (dst, row) in col.iter_mut().zip(buf.iter()) {
                        *dst = BaseElement::new(row[c]);
                    }
                }
                (out_cols, buf)
            })
            .collect();

        let mut columns = Vec::with_capacity(num_cols);
        let mut packed_u64 = Vec::with_capacity(num_batches);
        for (mut batch_cols, buf) in batch_results {
            columns.append(&mut batch_cols);
            packed_u64.push(buf);
        }
        return (ColMatrix::new(columns), packed_u64);
    }

    let _ = avx2;
    let trace_polys = if n < 4 {
        trace.interpolate_columns()
    } else {
        let plan = Radix4NttBase::new(n, true);
        let inv_n = BaseElement::new(n as u64).inv();
        let bit_rev: Vec<usize> = (0..n).map(|i| permute_index(n, i)).collect();

        let batch_results: Vec<Vec<Vec<BaseElement>>> = (0..num_batches)
            .into_par_iter()
            .map(|b| {
                let col_start = b * PACK;
                let cols_in_batch = (num_cols - col_start).min(PACK);
                let mut buf = vec![[BaseElement::ZERO; PACK]; n];
                for c in 0..cols_in_batch {
                    let src = trace.get_column(col_start + c);
                    for (dst, &v) in buf.iter_mut().zip(src.iter()) {
                        dst[c] = v;
                    }
                }
                plan.execute_x4(&mut buf);

                let mut out_cols = vec![vec![BaseElement::ZERO; n]; cols_in_batch];
                for (r, row) in buf.iter().enumerate() {
                    let m = bit_rev[r];
                    for c in 0..cols_in_batch {
                        out_cols[c][m] = row[c] * inv_n;
                    }
                }
                out_cols
            })
            .collect();

        let mut columns = Vec::with_capacity(num_cols);
        for mut batch_cols in batch_results {
            columns.append(&mut batch_cols);
        }
        ColMatrix::new(columns)
    };

    let packed_u64: Vec<Vec<[u64; PACK]>> = (0..num_batches)
        .into_par_iter()
        .map(|b| {
            let col_start = b * PACK;
            let cols_in_batch = (num_cols - col_start).min(PACK);
            let mut batch = vec![[0u64; PACK]; n];
            for c in 0..cols_in_batch {
                let src = trace_polys.get_column(col_start + c);
                for (dst, &v) in batch.iter_mut().zip(src.iter()) {
                    dst[c] = v.as_int();
                }
            }
            batch
        })
        .collect();

    (trace_polys, packed_u64)
}

// ================================================================================================
// HELPERS: POWER SERIES, FAST BLAKE3 ROW HASHING, AND BATCHED HORNER
// ================================================================================================

/// Computes canonical `[1, base, base^2, ..., base^(len-1)]` into `out` in canonical Goldilocks `u64`.
#[inline]
fn fill_power_series_u64(base: u64, out: &mut [u64]) {
    let mut acc = 1u64;
    for slot in out.iter_mut() {
        *slot = gl_canonical(acc);
        acc = gl_mul(acc, base);
    }
}

/// Hashes `tile_rows` contiguous rows stored in `tile_bytes` (each of length `row_byte_len`)
/// into `out_hashes`, dispatching to 8-way AVX2 BLAKE3 for 1,080-byte trace rows and 64-byte
/// constraint rows when `partition_size == num_cols`.
#[allow(clippy::too_many_arguments)]
#[inline]
fn hash_tile_rows(
    tile_bytes: &[u8],
    out_hashes: &mut [Blake3Digest],
    row_byte_len: usize,
    num_cols: usize,
    partition_size: usize,
    elem_bytes: usize,
    part_buf: &mut [Blake3Digest],
    avx2: Option<Avx2Token>,
) {
    #[cfg(target_arch = "x86_64")]
    if avx2.is_some() && partition_size == num_cols && row_byte_len == 1080 {
        let mut r = 0;
        let mut digests = [[0u8; 32]; 8];
        while r + 8 <= out_hashes.len() {
            let start = r * 1080;
            let block: &[u8; 8 * 1080] = tile_bytes[start..start + 8 * 1080]
                .try_into()
                .expect("exact 8*1080 slice");
            // SAFETY: `Avx2Token` guarantees AVX2 support on this CPU.
            unsafe {
                crate::avx2_kernels::hash8_1080_avx2(block, &mut digests);
            }
            for k in 0..8 {
                out_hashes[r + k] = Blake3Digest::new(digests[k]);
            }
            r += 8;
        }
        while r < out_hashes.len() {
            let start = r * 1080;
            out_hashes[r] = Blake3Hash::hash(&tile_bytes[start..start + 1080]);
            r += 1;
        }
        return;
    }

    #[cfg(target_arch = "x86_64")]
    if avx2.is_some() && partition_size == num_cols && row_byte_len == 64 {
        let mut r = 0;
        let mut digests = [[0u8; 32]; 8];
        while r + 8 <= out_hashes.len() {
            let start = r * 64;
            let block: &[u8; 8 * 64] = tile_bytes[start..start + 8 * 64]
                .try_into()
                .expect("exact 8*64 slice");
            // SAFETY: `Avx2Token` guarantees AVX2 support on this CPU.
            unsafe {
                crate::avx2_kernels::hash8_64_avx2(block, &mut digests);
            }
            for k in 0..8 {
                out_hashes[r + k] = Blake3Digest::new(digests[k]);
            }
            r += 8;
        }
        while r < out_hashes.len() {
            let start = r * 64;
            out_hashes[r] = Blake3Hash::hash(&tile_bytes[start..start + 64]);
            r += 1;
        }
        return;
    }

    let _ = avx2;
    for (r, dst_hash) in out_hashes.iter_mut().enumerate() {
        let start = r * row_byte_len;
        *dst_hash = hash_canonical_row_bytes(
            &tile_bytes[start..start + row_byte_len],
            num_cols,
            partition_size,
            elem_bytes,
            part_buf,
        );
    }
}

/// Builds a `MerkleTree<Blake3Hash>` from `leaves`, accelerating internal node hashing with
/// 8-way AVX2 BLAKE3 when available (bit-for-bit identical to `MerkleTree::new(leaves)`).
fn build_blake3_merkle_tree(leaves: Vec<Blake3Digest>, avx2: Option<Avx2Token>) -> Blake3Vc {
    #[cfg(target_arch = "x86_64")]
    if avx2.is_some() && leaves.len() >= 1024 && leaves.len().is_power_of_two() {
        let n = leaves.len() / 2;
        let mut nodes = vec![Blake3Digest::default(); 2 * n];

        // Level 0 (parents of leaves): `n` merges of 64-byte `[left || right]` pairs.
        // `Blake3Digest::digests_as_bytes` exposes 16 consecutive digests directly as 8 x 64 B!
        nodes[n..]
            .par_chunks_mut(256)
            .enumerate()
            .for_each(|(chunk_idx, dst_chunk)| {
                let pair_base = chunk_idx * 256;
                let mut digests = [[0u8; 32]; 8];
                let mut i = 0;
                while i + 8 <= dst_chunk.len() {
                    let p = pair_base + i;
                    let block8: &[u8; 8 * 64] =
                        Blake3Digest::digests_as_bytes(&leaves[2 * p..2 * p + 16])
                            .try_into()
                            .expect("16 digests == 512 bytes");
                    // SAFETY: `Avx2Token` guarantees AVX2 support on this CPU.
                    unsafe {
                        crate::avx2_kernels::hash8_64_avx2(block8, &mut digests);
                    }
                    for k in 0..8 {
                        dst_chunk[i + k] = Blake3Digest::new(digests[k]);
                    }
                    i += 8;
                }
                while i < dst_chunk.len() {
                    let p = pair_base + i;
                    dst_chunk[i] = Blake3Hash::merge(&[leaves[2 * p], leaves[2 * p + 1]]);
                    i += 1;
                }
            });

        // Remaining internal levels from `level_size = n / 2` down to `1`:
        let mut level_size = n / 2;
        while level_size >= 64 {
            let (parents, children) = nodes.split_at_mut(2 * level_size);
            let dst_level = &mut parents[level_size..2 * level_size];
            let src_level = &children[..2 * level_size];
            dst_level
                .par_chunks_mut(64)
                .enumerate()
                .for_each(|(chunk_idx, dst_chunk)| {
                    let pair_base = chunk_idx * 64;
                    let mut digests = [[0u8; 32]; 8];
                    let mut i = 0;
                    while i + 8 <= dst_chunk.len() {
                        let p = pair_base + i;
                        let block8: &[u8; 8 * 64] =
                            Blake3Digest::digests_as_bytes(&src_level[2 * p..2 * p + 16])
                                .try_into()
                                .expect("16 digests == 512 bytes");
                        // SAFETY: `Avx2Token` guarantees AVX2 support on this CPU.
                        unsafe {
                            crate::avx2_kernels::hash8_64_avx2(block8, &mut digests);
                        }
                        for k in 0..8 {
                            dst_chunk[i + k] = Blake3Digest::new(digests[k]);
                        }
                        i += 8;
                    }
                    while i < dst_chunk.len() {
                        let p = pair_base + i;
                        dst_chunk[i] = Blake3Hash::merge(&[src_level[2 * p], src_level[2 * p + 1]]);
                        i += 1;
                    }
                });
            level_size /= 2;
        }
        // Top of tree (<= 63 nodes).
        for i in (1..level_size * 2).rev() {
            nodes[i] = Blake3Hash::merge(&[nodes[2 * i], nodes[2 * i + 1]]);
        }

        return Blake3Vc::from_raw_parts(nodes, leaves)
            .expect("failed to construct MerkleTree from AVX2 nodes");
    }

    let _ = avx2;
    Blake3Vc::new(leaves).expect("failed to construct Merkle tree")
}

/// Hashes a contiguous canonical little-endian byte representation of a single row of
/// `num_cols` field elements using `Blake3_256`, honoring `partition_options` identically to
/// Winterfell's `RowMatrix::commit_to_rows`.
#[inline]
fn hash_canonical_row_bytes(
    row_bytes: &[u8],
    num_cols: usize,
    partition_size: usize,
    elem_bytes: usize,
    part_buf: &mut [Blake3Digest],
) -> Blake3Digest {
    if partition_size == num_cols {
        Blake3Hash::hash(row_bytes)
    } else {
        let chunk_bytes = partition_size * elem_bytes;
        for (chunk, dst) in row_bytes.chunks(chunk_bytes).zip(part_buf.iter_mut()) {
            *dst = Blake3Hash::hash(chunk);
        }
        Blake3Hash::merge_many(part_buf)
    }
}

/// Evaluates all columns of a `ColMatrix<BaseElement>` at a small slice of base-field points `xs`
/// using 4-way unrolled batched Horner's method. Returns `rows[point_idx][col_idx]`.
fn eval_base_polys_at_points(
    polys: &ColMatrix<BaseElement>,
    xs: &[BaseElement],
) -> Vec<Vec<BaseElement>> {
    let num_cols = polys.num_cols();
    let num_pts = xs.len();
    if num_pts == 0 {
        return Vec::new();
    }

    let col_evals: Vec<Vec<BaseElement>> = (0..num_cols)
        .into_par_iter()
        .map(|col_idx| {
            let poly = polys.get_column(col_idx);
            let mut accs = vec![BaseElement::ZERO; num_pts];
            let mut p = 0;
            while p + 4 <= num_pts {
                let x0 = xs[p];
                let x1 = xs[p + 1];
                let x2 = xs[p + 2];
                let x3 = xs[p + 3];
                let mut a0 = BaseElement::ZERO;
                let mut a1 = BaseElement::ZERO;
                let mut a2 = BaseElement::ZERO;
                let mut a3 = BaseElement::ZERO;
                for &coeff in poly.iter().rev() {
                    a0 = a0 * x0 + coeff;
                    a1 = a1 * x1 + coeff;
                    a2 = a2 * x2 + coeff;
                    a3 = a3 * x3 + coeff;
                }
                accs[p] = a0;
                accs[p + 1] = a1;
                accs[p + 2] = a2;
                accs[p + 3] = a3;
                p += 4;
            }
            while p < num_pts {
                let x = xs[p];
                let mut a = BaseElement::ZERO;
                for &coeff in poly.iter().rev() {
                    a = a * x + coeff;
                }
                accs[p] = a;
                p += 1;
            }
            accs
        })
        .collect();

    let mut rows = vec![vec![BaseElement::ZERO; num_cols]; num_pts];
    for (col_idx, evals) in col_evals.into_iter().enumerate() {
        for (pt_idx, val) in evals.into_iter().enumerate() {
            rows[pt_idx][col_idx] = val;
        }
    }
    rows
}

/// Evaluates all columns of a `ColMatrix<E>` at a small slice of base-field points `xs` via
/// Horner's method. Returns `rows[point_idx][col_idx]`.
fn eval_ext_polys_at_points<E: FieldElement<BaseField = BaseElement>>(
    polys: &ColMatrix<E>,
    xs: &[BaseElement],
) -> Vec<Vec<E>> {
    let num_cols = polys.num_cols();
    let num_pts = xs.len();
    let mut rows = vec![vec![E::ZERO; num_cols]; num_pts];
    if num_pts == 0 {
        return rows;
    }

    for col_idx in 0..num_cols {
        let poly = polys.get_column(col_idx);
        for (pt_idx, &x) in xs.iter().enumerate() {
            let mut acc = E::ZERO;
            for &coeff in poly.iter().rev() {
                acc = acc.mul_base(x) + coeff;
            }
            rows[pt_idx][col_idx] = acc;
        }
    }
    rows
}

/// In-place Montgomery batch inversion using caller-provided scratch buffer `prefix`.
#[inline]
fn batch_inversion_in_place(values: &mut [BaseElement], prefix: &mut [BaseElement]) {
    let n = values.len();
    if n == 0 {
        return;
    }
    let mut acc = BaseElement::ONE;
    for i in 0..n {
        prefix[i] = acc;
        acc *= values[i];
    }
    let mut inv = acc.inv();
    for i in (0..n).rev() {
        let v = values[i];
        values[i] = prefix[i] * inv;
        inv *= v;
    }
}

// ================================================================================================
// STREAMING TRACE LDE
// ================================================================================================

/// Streaming implementation of Winterfell's [`TraceLde`] for single-segment Goldilocks traces
/// committed with `Blake3_256` and `MerkleTree`.
pub struct StreamingTraceLde<E: FieldElement<BaseField = BaseElement>> {
    trace_polys: Arc<ColMatrix<BaseElement>>,
    main_segment_oracles: Blake3Vc,
    lde_domain_size: usize,
    blowup: usize,
    domain_offset: BaseElement,
    lde_generator: BaseElement,
    trace_info: TraceInfo,
    _e: PhantomData<E>,
}

impl<E: FieldElement<BaseField = BaseElement>> StreamingTraceLde<E> {
    /// Interpolates `main_trace` into polynomials using Radix-4 inverse NTT, streams the LDE
    /// coset-by-coset using L1-blocked canonical Goldilocks Radix-4 DIF NTT + zero-alloc tiled
    /// `BLAKE3` row hashing, builds the exact `MerkleTree<Blake3_256<BaseElement>>` commitment,
    /// and returns `(StreamingTraceLde, TracePolyTable, Arc<ColMatrix<BaseElement>>)`.
    pub fn new(
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<BaseElement>,
        domain: &StarkDomain<BaseElement>,
        partition_options: PartitionOptions,
    ) -> (Self, TracePolyTable<E>, Arc<ColMatrix<BaseElement>>) {
        assert!(
            !trace_info.is_multi_segment(),
            "StreamingTraceLde only supports single-segment traces"
        );

        let trace_len = domain.trace_length();
        let blowup = domain.trace_to_lde_blowup();
        let lde_domain_size = domain.lde_domain_size();
        let num_cols = main_trace.num_cols();
        assert_eq!(main_trace.num_rows(), trace_len);
        assert_eq!(lde_domain_size, trace_len * blowup);

        // 1. Interpolate all main trace columns into polynomial coefficient form using AVX2
        //    Radix-4 inverse NTT, producing packed canonical `trace_polys_u64` in the same pass!
        let avx2 = detect_avx2();
        let num_batches = num_cols.div_ceil(PACK);
        let (trace_polys, mut trace_polys_u64) =
            interpolate_columns_radix4_with_u64(main_trace, avx2);

        // 2. Precompute Radix-4 NTT plan and bit-reversal index table ONCE.
        let ntt = Radix4NttU64::<false>::new(trace_len);
        let bit_rev: Vec<usize> = (0..trace_len)
            .map(|r| permute_index(trace_len, r))
            .collect();

        let g_lde = BaseElement::get_root_of_unity(lde_domain_size.ilog2());
        let g_lde_u64 = g_lde.as_int();
        let domain_offset = domain.offset();
        let domain_offset_u64 = domain_offset.as_int();

        let partition_size = partition_options.partition_size::<BaseElement>(num_cols);
        let num_partitions = partition_options.num_partitions::<BaseElement>(num_cols);
        let elem_bytes = BaseElement::ELEMENT_BYTES;
        let row_byte_len = num_cols * elem_bytes;

        let mut row_hashes = vec![Blake3Digest::default(); lde_domain_size];
        let mut coset_batches: Vec<Vec<[u64; PACK]>> = (0..num_batches)
            .map(|_| vec![[0u64; PACK]; trace_len])
            .collect();
        let mut powers = vec![0u64; trace_len];
        let mut coset_hashes = vec![Blake3Digest::default(); trace_len];

        let mut coset_offset_u64 = domain_offset_u64;
        for u in 0..blowup {
            // 2a. Fused coset-shift + L1-blocked Radix-4 DIF NTT across all 34 `[u64; 4]` batches
            //     in parallel (NO bit-reversal permute!).
            fill_power_series_u64(coset_offset_u64, &mut powers);
            let powers_ref: &[u64] = &powers;
            let src_batches: &[Vec<[u64; PACK]>] = &trace_polys_u64;

            coset_batches
                .par_iter_mut()
                .enumerate()
                .for_each(|(b, dst)| {
                    ntt.fused_shift_execute_x4(dst, &src_batches[b], powers_ref, avx2);
                });

            // 2b. Transpose L1D-resident tiles of `ROW_TILE` rows (bit-reversed order `r`) and
            //     hash with 8-way AVX2 BLAKE3 directly into `coset_hashes[r]`.
            let batches_ref: &[Vec<[u64; PACK]>] = &coset_batches;
            let full_batches = num_cols / PACK;
            let rem_cols = num_cols % PACK;

            coset_hashes
                .par_chunks_mut(ROW_TILE)
                .enumerate()
                .for_each_init(
                    || {
                        (
                            zeroize::Zeroizing::new(vec![0u8; ROW_TILE * row_byte_len]),
                            vec![Blake3Digest::default(); num_partitions],
                        )
                    },
                    |(tile_bytes, part_buf), (tile_idx, hash_chunk)| {
                        let row_start = tile_idx * ROW_TILE;
                        let tile_rows = hash_chunk.len();

                        if avx2.is_some() {
                            // AVX2 NTT outputs are already canonical in `[0, P)`.
                            for b in 0..full_batches {
                                let col_byte_off = b * PACK * elem_bytes;
                                let slice = &batches_ref[b][row_start..row_start + tile_rows];
                                for (r, vals) in slice.iter().enumerate() {
                                    let dst_off = r * row_byte_len + col_byte_off;
                                    tile_bytes[dst_off..dst_off + 8]
                                        .copy_from_slice(&vals[0].to_le_bytes());
                                    tile_bytes[dst_off + 8..dst_off + 16]
                                        .copy_from_slice(&vals[1].to_le_bytes());
                                    tile_bytes[dst_off + 16..dst_off + 24]
                                        .copy_from_slice(&vals[2].to_le_bytes());
                                    tile_bytes[dst_off + 24..dst_off + 32]
                                        .copy_from_slice(&vals[3].to_le_bytes());
                                }
                            }
                            if rem_cols > 0 {
                                let col_byte_off = full_batches * PACK * elem_bytes;
                                let slice =
                                    &batches_ref[full_batches][row_start..row_start + tile_rows];
                                for (r, vals) in slice.iter().enumerate() {
                                    let dst_off = r * row_byte_len + col_byte_off;
                                    for c in 0..rem_cols {
                                        let off = dst_off + c * 8;
                                        tile_bytes[off..off + 8]
                                            .copy_from_slice(&vals[c].to_le_bytes());
                                    }
                                }
                            }
                        } else {
                            for b in 0..full_batches {
                                let col_byte_off = b * PACK * elem_bytes;
                                let slice = &batches_ref[b][row_start..row_start + tile_rows];
                                for (r, vals) in slice.iter().enumerate() {
                                    let dst_off = r * row_byte_len + col_byte_off;
                                    tile_bytes[dst_off..dst_off + 8]
                                        .copy_from_slice(&gl_canonical(vals[0]).to_le_bytes());
                                    tile_bytes[dst_off + 8..dst_off + 16]
                                        .copy_from_slice(&gl_canonical(vals[1]).to_le_bytes());
                                    tile_bytes[dst_off + 16..dst_off + 24]
                                        .copy_from_slice(&gl_canonical(vals[2]).to_le_bytes());
                                    tile_bytes[dst_off + 24..dst_off + 32]
                                        .copy_from_slice(&gl_canonical(vals[3]).to_le_bytes());
                                }
                            }
                            if rem_cols > 0 {
                                let col_byte_off = full_batches * PACK * elem_bytes;
                                let slice =
                                    &batches_ref[full_batches][row_start..row_start + tile_rows];
                                for (r, vals) in slice.iter().enumerate() {
                                    let dst_off = r * row_byte_len + col_byte_off;
                                    for c in 0..rem_cols {
                                        let off = dst_off + c * 8;
                                        tile_bytes[off..off + 8]
                                            .copy_from_slice(&gl_canonical(vals[c]).to_le_bytes());
                                    }
                                }
                            }
                        }

                        hash_tile_rows(
                            tile_bytes,
                            hash_chunk,
                            row_byte_len,
                            num_cols,
                            partition_size,
                            elem_bytes,
                            part_buf,
                            avx2,
                        );
                    },
                );

            // 3c. Scatter `coset_hashes[r]` (bit-reversed index `r`) to `row_hashes[bit_rev[r] * blowup + u]`.
            let bit_rev_ref: &[usize] = &bit_rev;
            let hashes_ref: &[Blake3Digest] = &coset_hashes;
            row_hashes
                .par_chunks_mut(blowup * 256)
                .enumerate()
                .for_each(|(chunk_idx, dst_chunk)| {
                    let m_start = chunk_idx * 256;
                    let count = dst_chunk.len() / blowup;
                    for i in 0..count {
                        dst_chunk[i * blowup + u] = hashes_ref[bit_rev_ref[m_start + i]];
                    }
                });

            coset_offset_u64 = gl_canonical(gl_mul(coset_offset_u64, g_lde_u64));
        }

        // Zeroize and release witness-derived working buffers BEFORE building Merkle internal nodes.
        zeroize_packed_batches(&mut coset_batches);
        zeroize_packed_batches(&mut trace_polys_u64);
        drop(coset_batches);
        drop(trace_polys_u64);
        drop(powers);
        drop(coset_hashes);
        drop(bit_rev);

        // 4. Build Merkle tree commitment over all LDE row hashes (8-way AVX2 accelerated).
        let main_segment_oracles = build_blake3_merkle_tree(row_hashes, avx2);
        assert_eq!(main_segment_oracles.domain_len(), lde_domain_size);

        // 5. Share one Arc<ColMatrix> between StreamingTraceLde & StreamingConstraintEvaluator.
        let shared_polys = Arc::new(trace_polys.clone());
        let trace_poly_table = TracePolyTable::new(trace_polys);

        let trace_lde = Self {
            trace_polys: Arc::clone(&shared_polys),
            main_segment_oracles,
            lde_domain_size,
            blowup,
            domain_offset,
            lde_generator: g_lde,
            trace_info: trace_info.clone(),
            _e: PhantomData,
        };

        (trace_lde, trace_poly_table, shared_polys)
    }
}

impl<E: FieldElement<BaseField = BaseElement>> TraceLde<E> for StreamingTraceLde<E> {
    type HashFn = Blake3Hash;
    type VC = Blake3Vc;

    fn get_main_trace_commitment(&self) -> <Self::HashFn as Hasher>::Digest {
        self.main_segment_oracles.commitment()
    }

    fn set_aux_trace(
        &mut self,
        _aux_trace: &ColMatrix<E>,
        _domain: &StarkDomain<BaseElement>,
    ) -> (ColMatrix<E>, <Self::HashFn as Hasher>::Digest) {
        unimplemented!("StreamingTraceLde does not support auxiliary trace segments")
    }

    fn read_main_trace_frame_into(
        &self,
        lde_step: usize,
        frame: &mut EvaluationFrame<BaseElement>,
    ) {
        let next_lde_step = (lde_step + self.blowup) % self.lde_domain_size;
        let x_cur = self.domain_offset * self.lde_generator.exp_vartime(lde_step as u64);
        let x_nxt = self.domain_offset * self.lde_generator.exp_vartime(next_lde_step as u64);
        let rows = eval_base_polys_at_points(&self.trace_polys, &[x_cur, x_nxt]);
        frame.current_mut().copy_from_slice(&rows[0]);
        frame.next_mut().copy_from_slice(&rows[1]);
    }

    fn read_aux_trace_frame_into(&self, _lde_step: usize, _frame: &mut EvaluationFrame<E>) {
        unimplemented!("StreamingTraceLde does not support auxiliary trace segments")
    }

    fn query(&self, positions: &[usize]) -> Vec<Queries> {
        let xs: Vec<BaseElement> = positions
            .iter()
            .map(|&pos| self.domain_offset * self.lde_generator.exp_vartime(pos as u64))
            .collect();
        let trace_states = eval_base_polys_at_points(&self.trace_polys, &xs);

        let trace_proof = self
            .main_segment_oracles
            .open_many(positions)
            .expect("failed to generate batch opening proof for trace queries");

        vec![Queries::new::<Self::HashFn, BaseElement, Self::VC>(
            trace_proof.1,
            trace_states,
        )]
    }

    /// Note: Winterfell's `TraceLde::trace_len()` returns the **LDE domain size**
    /// (matching `DefaultTraceLde::trace_len()`).
    fn trace_len(&self) -> usize {
        self.lde_domain_size
    }

    fn blowup(&self) -> usize {
        self.blowup
    }

    fn trace_info(&self) -> &TraceInfo {
        &self.trace_info
    }
}

// ================================================================================================
// STREAMING CONSTRAINT EVALUATOR
// ================================================================================================

/// Pre-processed periodic column table over the CE domain (identical layout to Winterfell's
/// `PeriodicValueTable`).
struct PeriodicTable {
    values: Vec<BaseElement>,
    length: usize,
    width: usize,
}

impl PeriodicTable {
    fn new<A: Air<BaseField = BaseElement>>(air: &A) -> Self {
        let polys = air.get_periodic_column_polys();
        if polys.is_empty() {
            return Self {
                values: Vec::new(),
                length: 0,
                width: 0,
            };
        }

        let max_poly_size = polys.iter().map(|p| p.len()).max().unwrap();
        let mut twiddle_map: BTreeMap<usize, Vec<BaseElement>> = BTreeMap::new();

        let evaluations: Vec<Vec<BaseElement>> = polys
            .iter()
            .map(|poly| {
                let poly_size = poly.len();
                let num_cycles = (air.trace_length() / poly_size) as u64;
                let offset = air.domain_offset().exp(num_cycles);
                let twiddles = twiddle_map
                    .entry(poly_size)
                    .or_insert_with(|| fft::get_twiddles(poly_size));
                fft::evaluate_poly_with_offset(poly, twiddles, offset, air.ce_blowup_factor())
            })
            .collect();

        let width = polys.len();
        let length = max_poly_size * air.ce_blowup_factor();
        let mut values = vec![BaseElement::ZERO; width * length];
        for i in 0..length {
            for (j, col) in evaluations.iter().enumerate() {
                values[i * width + j] = col[i % col.len()];
            }
        }

        Self {
            values,
            length,
            width,
        }
    }

    #[inline]
    fn get_row(&self, ce_step: usize) -> &[BaseElement] {
        if self.width == 0 {
            &[]
        } else {
            let start = (ce_step % self.length) * self.width;
            &self.values[start..start + self.width]
        }
    }
}

struct SingleAssert<E: FieldElement<BaseField = BaseElement>> {
    column: usize,
    value: BaseElement,
    cc: E,
}

struct PolyAssert<E: FieldElement<BaseField = BaseElement>> {
    column: usize,
    poly: Vec<BaseElement>,
    x_offset: BaseElement,
    cc: E,
}

struct BoundaryGroup<E: FieldElement<BaseField = BaseElement>> {
    divisor: ConstraintDivisor<BaseElement>,
    linear_b: Option<BaseElement>,
    singles: Vec<SingleAssert<E>>,
    polys: Vec<PolyAssert<E>>,
}

impl<E: FieldElement<BaseField = BaseElement>> BoundaryGroup<E> {
    #[inline]
    fn evaluate(&self, state: &[BaseElement], x: BaseElement) -> E {
        let mut acc = E::ZERO;
        for c in &self.singles {
            acc += c.cc.mul_base(state[c.column] - c.value);
        }
        for c in &self.polys {
            let x_off = x * c.x_offset;
            let val = polynom::eval(&c.poly, x_off);
            acc += c.cc.mul_base(state[c.column] - val);
        }
        acc
    }
}

fn compute_inv_divisor(
    divisor: &ConstraintDivisor<BaseElement>,
    domain: &StarkDomain<BaseElement>,
) -> Vec<BaseElement> {
    let numerator = divisor.numerator();
    assert_eq!(
        numerator.len(),
        1,
        "complex constraint divisors are not supported"
    );
    let a = numerator[0].0 as u64;
    let b = numerator[0].1;
    let n = domain.ce_domain_size() / (a as usize);
    let offset_exp = domain.offset().exp(a);

    let mut evals = Vec::with_capacity(n);
    for i in 0..n {
        let x_pow = domain.get_ce_x_power_at(i, a, offset_exp);
        evals.push(x_pow - b);
    }
    batch_inversion(&evals)
}

/// Streaming constraint evaluator that evaluates constraints over `ce_domain` one coset at a time
/// using L1-blocked Radix-4 DIF NTT over `BaseElement` and zero-alloc `for_each_init` scratch
/// buffers, accumulating directly into a single `Vec<E>` composition trace.
pub struct StreamingConstraintEvaluator<'a, A, E>
where
    A: Air<BaseField = BaseElement>,
    E: FieldElement<BaseField = BaseElement>,
{
    air: &'a A,
    aux_rand_elements: Option<AuxRandElements<E>>,
    composition_coefficients: ConstraintCompositionCoefficients<E>,
    trace_polys: Option<Arc<ColMatrix<BaseElement>>>,
}

impl<'a, A, E> StreamingConstraintEvaluator<'a, A, E>
where
    A: Air<BaseField = BaseElement>,
    E: FieldElement<BaseField = BaseElement>,
{
    pub fn new(
        air: &'a A,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: ConstraintCompositionCoefficients<E>,
        trace_polys: Option<Arc<ColMatrix<BaseElement>>>,
    ) -> Self {
        Self {
            air,
            aux_rand_elements,
            composition_coefficients,
            trace_polys,
        }
    }
}

impl<A, E> ConstraintEvaluator<E> for StreamingConstraintEvaluator<'_, A, E>
where
    A: Air<BaseField = BaseElement>,
    E: FieldElement<BaseField = BaseElement>,
{
    type Air = A;

    fn evaluate<T: TraceLde<E>>(
        self,
        trace: &T,
        domain: &StarkDomain<BaseElement>,
    ) -> CompositionPolyTrace<E> {
        assert_eq!(
            trace.trace_len(),
            domain.lde_domain_size(),
            "extended trace length is not consistent with evaluation domain"
        );

        let Some(trace_polys) = self.trace_polys else {
            return DefaultConstraintEvaluator::new(
                self.air,
                self.aux_rand_elements,
                self.composition_coefficients,
            )
            .evaluate(trace, domain);
        };
        if self.air.trace_info().is_multi_segment() {
            return DefaultConstraintEvaluator::new(
                self.air,
                self.aux_rand_elements,
                self.composition_coefficients,
            )
            .evaluate(trace, domain);
        }

        let trace_len = domain.trace_length();
        let ce_blowup = domain.trace_to_ce_blowup();
        let ce_domain_size = domain.ce_domain_size();
        let num_cols = trace_polys.num_cols();
        assert_eq!(ce_domain_size, trace_len * ce_blowup);

        // Precompute transition constraints + coefficients ONCE (zero per-row Vec allocation).
        let transition_constraints = self
            .air
            .get_transition_constraints(&self.composition_coefficients.transition);
        let transition_coefs = transition_constraints.main_constraint_coef();
        let num_t_constraints = transition_constraints.num_main_constraints();
        let transition_divisor = transition_constraints.divisor().clone();
        let transition_inv_z = compute_inv_divisor(&transition_divisor, domain);
        let has_t_exemptions = !transition_divisor.exemptions().is_empty();

        let periodic = PeriodicTable::new(self.air);

        let raw_boundary = self.air.get_boundary_constraints(
            self.aux_rand_elements.as_ref(),
            &self.composition_coefficients.boundary,
        );
        let mut linear_groups: Vec<BoundaryGroup<E>> = Vec::new();
        let mut general_groups: Vec<(BoundaryGroup<E>, Vec<BaseElement>)> = Vec::new();

        for group in raw_boundary.main_constraints() {
            let divisor = group.divisor().clone();
            let linear_b = if divisor.numerator().len() == 1
                && divisor.numerator()[0].0 == 1
                && divisor.exemptions().is_empty()
            {
                Some(divisor.numerator()[0].1)
            } else {
                None
            };

            let mut singles = Vec::new();
            let mut polys = Vec::new();
            for c in group.constraints() {
                if c.poly().len() == 1 {
                    singles.push(SingleAssert {
                        column: c.column(),
                        value: c.poly()[0],
                        cc: *c.cc(),
                    });
                } else {
                    polys.push(PolyAssert {
                        column: c.column(),
                        poly: c.poly().to_vec(),
                        x_offset: c.poly_offset().1,
                        cc: *c.cc(),
                    });
                }
            }

            let compiled = BoundaryGroup {
                divisor,
                linear_b,
                singles,
                polys,
            };

            if compiled.linear_b.is_some() {
                linear_groups.push(compiled);
            } else {
                let inv_z = compute_inv_divisor(&compiled.divisor, domain);
                general_groups.push((compiled, inv_z));
            }
        }

        let num_linear = linear_groups.len();
        let linear_bs: Vec<BaseElement> =
            linear_groups.iter().map(|g| g.linear_b.unwrap()).collect();

        // Prepare Radix-4 DIF NTT (uses AVX2 4-wide canonical u64 NTT when available!).
        let avx2 = detect_avx2();
        let num_batches = num_cols.div_ceil(PACK);
        let full_batches = num_cols / PACK;
        let rem_cols = num_cols % PACK;
        let ntt_u64 = Radix4NttU64::<false>::new(trace_len);
        let bit_rev: Vec<usize> = (0..trace_len)
            .map(|r| permute_index(trace_len, r))
            .collect();

        // Pack canonical u64 trace polynomials ONCE for the 4 CE cosets.
        let mut trace_polys_u64: Vec<Vec<[u64; PACK]>> = (0..num_batches)
            .into_par_iter()
            .map(|b| {
                let col_start = b * PACK;
                let cols_in_batch = (num_cols - col_start).min(PACK);
                let mut batch = vec![[0u64; PACK]; trace_len];
                for c in 0..cols_in_batch {
                    let src = trace_polys.get_column(col_start + c);
                    for (dst, &v) in batch.iter_mut().zip(src.iter()) {
                        dst[c] = v.as_int();
                    }
                }
                batch
            })
            .collect();

        let mut combined_poly = vec![E::ZERO; ce_domain_size];
        let mut coset_batches: Vec<Vec<[u64; PACK]>> = (0..num_batches)
            .map(|_| vec![[0u64; PACK]; trace_len])
            .collect();
        let mut powers = vec![0u64; trace_len];
        let mut coset_combined = vec![E::ZERO; trace_len];

        let g_ce_u64 = domain.ce_domain_generator().as_int();
        let mut coset_offset_u64 = domain.offset().as_int();

        for c in 0..ce_blowup {
            // 1. Evaluate all trace polynomials on CE coset `c` using fused AVX2 Radix-4 DIF NTT,
            //    then bit-reverse each batch IN-PLACE while hot in L2 cache so subsequent tile
            //    reads are 100% sequential (zero random-access cache misses!).
            fill_power_series_u64(coset_offset_u64, &mut powers);
            let powers_ref: &[u64] = &powers;
            let src_batches: &[Vec<[u64; PACK]>] = &trace_polys_u64;
            let bit_rev_ref: &[usize] = &bit_rev;

            coset_batches
                .par_iter_mut()
                .enumerate()
                .for_each(|(b, dst)| {
                    ntt_u64.fused_shift_execute_x4(dst, &src_batches[b], powers_ref, avx2);
                    for r in 0..trace_len {
                        let m = bit_rev_ref[r];
                        if m > r {
                            dst.swap(r, m);
                        }
                    }
                });

            // 2. Evaluate transition & boundary constraints in `ROW_TILE` chunks with ZERO per-tile
            //    heap allocations (`for_each_init`) and 100% sequential batch reads!
            let batches_ref: &[Vec<[u64; PACK]>] = &coset_batches;
            let air = self.air;
            let t_coefs_ref: &[E] = &transition_coefs;
            let t_inv_z_ref: &[BaseElement] = &transition_inv_z;
            let t_div_ref = &transition_divisor;
            let periodic_ref = &periodic;
            let linear_groups_ref: &[BoundaryGroup<E>] = &linear_groups;
            let linear_bs_ref: &[BaseElement] = &linear_bs;
            let general_groups_ref: &[(BoundaryGroup<E>, Vec<BaseElement>)] = &general_groups;

            coset_combined
                .par_chunks_mut(ROW_TILE)
                .enumerate()
                .for_each_init(
                    || {
                        (
                            vec![BaseElement::ZERO; (ROW_TILE + 1) * num_cols],
                            vec![BaseElement::ZERO; ROW_TILE * num_linear],
                            vec![BaseElement::ZERO; ROW_TILE * num_linear],
                            EvaluationFrame::new(num_cols),
                            vec![BaseElement::ZERO; num_t_constraints],
                        )
                    },
                    |(row_tile, lin_inv, prefix, frame, t_evals), (tile_idx, out_chunk)| {
                        let m_start = tile_idx * ROW_TILE;
                        let tile_rows = out_chunk.len();
                        let wrap_m = (m_start + tile_rows) % trace_len;

                        // Sequential read of `m_start..m_start + tile_rows` (+ 1 wrap row) from
                        // each of the 34 packed batches!
                        for b in 0..full_batches {
                            let col_off = b * PACK;
                            let batch = &batches_ref[b];
                            let slice = &batch[m_start..m_start + tile_rows];
                            for (i, vals) in slice.iter().enumerate() {
                                let dst = i * num_cols + col_off;
                                row_tile[dst] = BaseElement::new(vals[0]);
                                row_tile[dst + 1] = BaseElement::new(vals[1]);
                                row_tile[dst + 2] = BaseElement::new(vals[2]);
                                row_tile[dst + 3] = BaseElement::new(vals[3]);
                            }
                            let vals = batch[wrap_m];
                            let dst = tile_rows * num_cols + col_off;
                            row_tile[dst] = BaseElement::new(vals[0]);
                            row_tile[dst + 1] = BaseElement::new(vals[1]);
                            row_tile[dst + 2] = BaseElement::new(vals[2]);
                            row_tile[dst + 3] = BaseElement::new(vals[3]);
                        }
                        if rem_cols > 0 {
                            let col_off = full_batches * PACK;
                            let batch = &batches_ref[full_batches];
                            let slice = &batch[m_start..m_start + tile_rows];
                            for (i, vals) in slice.iter().enumerate() {
                                let dst = i * num_cols + col_off;
                                for k in 0..rem_cols {
                                    row_tile[dst + k] = BaseElement::new(vals[k]);
                                }
                            }
                            let vals = batch[wrap_m];
                            let dst = tile_rows * num_cols + col_off;
                            for k in 0..rem_cols {
                                row_tile[dst + k] = BaseElement::new(vals[k]);
                            }
                        }

                        // Batch-invert all linear boundary divisors `(x - b)` in L1 cache.
                        let batch_len = tile_rows * num_linear;
                        if batch_len > 0 {
                            for i in 0..tile_rows {
                                let step = (m_start + i) * ce_blowup + c;
                                let x = domain.get_ce_x_at(step);
                                let base = i * num_linear;
                                for g in 0..num_linear {
                                    lin_inv[base + g] = x - linear_bs_ref[g];
                                }
                            }
                            batch_inversion_in_place(
                                &mut lin_inv[..batch_len],
                                &mut prefix[..batch_len],
                            );
                        }

                        for i in 0..tile_rows {
                            let step = (m_start + i) * ce_blowup + c;
                            let x = domain.get_ce_x_at(step);

                            let cur_start = i * num_cols;
                            let nxt_start = (i + 1) * num_cols;
                            frame
                                .current_mut()
                                .copy_from_slice(&row_tile[cur_start..cur_start + num_cols]);
                            frame
                                .next_mut()
                                .copy_from_slice(&row_tile[nxt_start..nxt_start + num_cols]);

                            t_evals.fill(BaseElement::ZERO);
                            let periodic_row = periodic_ref.get_row(step);
                            air.evaluate_transition(frame, periodic_row, t_evals);
                            let t_merged = t_evals
                                .iter()
                                .zip(t_coefs_ref.iter())
                                .fold(E::ZERO, |acc, (&val, &coef)| acc + coef.mul_base(val));

                            let z_t = t_inv_z_ref[step % t_inv_z_ref.len()];
                            let t_scale = if has_t_exemptions {
                                z_t * t_div_ref.evaluate_exemptions_at(x)
                            } else {
                                z_t
                            };
                            let mut acc = t_merged.mul_base(t_scale);

                            let cur_state = frame.current();
                            let inv_base = i * num_linear;
                            for (g_idx, group) in linear_groups_ref.iter().enumerate() {
                                let b_val = group.evaluate(cur_state, x);
                                acc += b_val.mul_base(lin_inv[inv_base + g_idx]);
                            }

                            for (group, inv_z) in general_groups_ref {
                                let b_val = group.evaluate(cur_state, x);
                                let z = inv_z[step % inv_z.len()];
                                let scale = if group.divisor.exemptions().is_empty() {
                                    z
                                } else {
                                    z * group.divisor.evaluate_exemptions_at(x)
                                };
                                acc += b_val.mul_base(scale);
                            }

                            out_chunk[i] = acc;
                        }
                    },
                );

            combined_poly
                .par_chunks_mut(ce_blowup * 256)
                .enumerate()
                .for_each(|(chunk_idx, dst_chunk)| {
                    let m_start = chunk_idx * 256;
                    let count = dst_chunk.len() / ce_blowup;
                    for i in 0..count {
                        dst_chunk[i * ce_blowup + c] = coset_combined[m_start + i];
                    }
                });

            coset_offset_u64 = gl_canonical(gl_mul(coset_offset_u64, g_ce_u64));
        }

        zeroize_packed_batches(&mut coset_batches);
        zeroize_packed_batches(&mut trace_polys_u64);
        CompositionPolyTrace::new(combined_poly)
    }
}

// ================================================================================================
// STREAMING CONSTRAINT COMMITMENT
// ================================================================================================

/// Streaming implementation of Winterfell's [`ConstraintCommitment`] for `Blake3_256` +
/// `MerkleTree` using canonical Goldilocks Radix-4 DIF NTT and zero-alloc row hashing.
pub struct StreamingConstraintCommitment<E: FieldElement<BaseField = BaseElement>> {
    composition_polys: ColMatrix<E>,
    vector_commitment: Blake3Vc,
    domain_offset: BaseElement,
    lde_generator: BaseElement,
}

impl<E: FieldElement<BaseField = BaseElement>> StreamingConstraintCommitment<E> {
    pub fn new(
        composition_poly_trace: CompositionPolyTrace<E>,
        num_constraint_composition_columns: usize,
        domain: &StarkDomain<BaseElement>,
        partition_options: PartitionOptions,
    ) -> (Self, CompositionPoly<E>) {
        let composition_poly = CompositionPoly::new(
            composition_poly_trace,
            domain,
            num_constraint_composition_columns,
        );
        assert_eq!(
            composition_poly.num_columns(),
            num_constraint_composition_columns
        );
        assert_eq!(composition_poly.column_degree(), domain.trace_length() - 1);

        let trace_len = domain.trace_length();
        let blowup = domain.trace_to_lde_blowup();
        let lde_domain_size = domain.lde_domain_size();
        let num_cols = composition_poly.num_columns();
        let ext_deg = E::EXTENSION_DEGREE;
        let num_base_cols = num_cols * ext_deg;
        let num_col_batches = num_base_cols.div_ceil(PACK);
        let base_elem_bytes = BaseElement::ELEMENT_BYTES;
        let ext_elem_bytes = ext_deg * base_elem_bytes;
        let row_byte_len = num_base_cols * base_elem_bytes;

        let partition_size = partition_options.partition_size::<E>(num_cols);
        let num_partitions = partition_options.num_partitions::<E>(num_cols);

        let g_lde = BaseElement::get_root_of_unity(lde_domain_size.ilog2());
        let g_lde_u64 = g_lde.as_int();
        let domain_offset = domain.offset();

        // Pack canonical Goldilocks `u64` composition polynomial base columns ONCE.
        let polys_ref = composition_poly.data();
        let poly_batches_u64: Vec<Vec<[u64; PACK]>> = (0..num_col_batches)
            .map(|cb| {
                let col_start = cb * PACK;
                let cols_in_batch = (num_base_cols - col_start).min(PACK);
                let mut batch = vec![[0u64; PACK]; trace_len];
                for j in 0..trace_len {
                    for c in 0..cols_in_batch {
                        batch[j][c] = polys_ref.get_base_element(col_start + c, j).as_int();
                    }
                }
                batch
            })
            .collect();

        let avx2 = detect_avx2();
        let ntt = Radix4NttU64::<false>::new(trace_len);
        let bit_rev: Vec<usize> = (0..trace_len)
            .map(|r| permute_index(trace_len, r))
            .collect();

        let mut coset_offsets_u64 = Vec::with_capacity(blowup);
        let mut off_u64 = domain_offset.as_int();
        for _ in 0..blowup {
            coset_offsets_u64.push(off_u64);
            off_u64 = gl_canonical(gl_mul(off_u64, g_lde_u64));
        }

        let mut row_hashes = vec![Blake3Digest::default(); lde_domain_size];
        let batch_size = CONSTRAINT_COSET_BATCH.min(blowup);
        let mut batch_powers: Vec<Vec<u64>> =
            (0..batch_size).map(|_| vec![0u64; trace_len]).collect();
        let mut batch_ntt_bufs: Vec<Vec<[u64; PACK]>> = (0..batch_size * num_col_batches)
            .map(|_| vec![[0u64; PACK]; trace_len])
            .collect();
        let mut batch_hashes: Vec<Vec<Blake3Digest>> = (0..batch_size)
            .map(|_| vec![Blake3Digest::default(); trace_len])
            .collect();

        let full_col_batches = num_base_cols / PACK;
        let rem_base_cols = num_base_cols % PACK;

        for u_start in (0..blowup).step_by(batch_size) {
            let cur_batch = (blowup - u_start).min(batch_size);

            batch_powers[..cur_batch]
                .par_iter_mut()
                .enumerate()
                .for_each(|(b, p_vec)| {
                    fill_power_series_u64(coset_offsets_u64[u_start + b], p_vec);
                });

            let powers_ref: &[Vec<u64>] = &batch_powers[..cur_batch];
            let src_batches: &[Vec<[u64; PACK]>] = &poly_batches_u64;
            batch_ntt_bufs[..cur_batch * num_col_batches]
                .par_iter_mut()
                .enumerate()
                .for_each(|(idx, dst)| {
                    let b = idx / num_col_batches;
                    let cb = idx % num_col_batches;
                    ntt.fused_shift_execute_x4(dst, &src_batches[cb], &powers_ref[b], avx2);
                });

            let bufs_ref: &[Vec<[u64; PACK]>] = &batch_ntt_bufs[..cur_batch * num_col_batches];
            batch_hashes[..cur_batch]
                .par_iter_mut()
                .enumerate()
                .for_each(|(b, hashes)| {
                    let coset_bufs = &bufs_ref[b * num_col_batches..(b + 1) * num_col_batches];
                    hashes.par_chunks_mut(ROW_TILE).enumerate().for_each_init(
                        || {
                            (
                                vec![0u8; ROW_TILE * row_byte_len],
                                vec![Blake3Digest::default(); num_partitions],
                            )
                        },
                        |(tile_bytes, part_buf), (tile_idx, hash_chunk)| {
                            let r_start = tile_idx * ROW_TILE;
                            for i in 0..hash_chunk.len() {
                                let r = r_start + i;
                                let row_base = i * row_byte_len;
                                for cb in 0..full_col_batches {
                                    let vals = coset_bufs[cb][r];
                                    let off = row_base + cb * PACK * 8;
                                    tile_bytes[off..off + 8]
                                        .copy_from_slice(&gl_canonical(vals[0]).to_le_bytes());
                                    tile_bytes[off + 8..off + 16]
                                        .copy_from_slice(&gl_canonical(vals[1]).to_le_bytes());
                                    tile_bytes[off + 16..off + 24]
                                        .copy_from_slice(&gl_canonical(vals[2]).to_le_bytes());
                                    tile_bytes[off + 24..off + 32]
                                        .copy_from_slice(&gl_canonical(vals[3]).to_le_bytes());
                                }
                                if rem_base_cols > 0 {
                                    let vals = coset_bufs[full_col_batches][r];
                                    let base_off = row_base + full_col_batches * PACK * 8;
                                    for c in 0..rem_base_cols {
                                        let off = base_off + c * 8;
                                        tile_bytes[off..off + 8]
                                            .copy_from_slice(&gl_canonical(vals[c]).to_le_bytes());
                                    }
                                }
                            }
                            hash_tile_rows(
                                tile_bytes,
                                hash_chunk,
                                row_byte_len,
                                num_cols,
                                partition_size,
                                ext_elem_bytes,
                                part_buf,
                                avx2,
                            );
                        },
                    );
                });

            let hashes_ref: &[Vec<Blake3Digest>] = &batch_hashes[..cur_batch];
            let bit_rev_ref: &[usize] = &bit_rev;
            row_hashes
                .par_chunks_mut(blowup * 256)
                .enumerate()
                .for_each(|(chunk_idx, dst_chunk)| {
                    let m_start = chunk_idx * 256;
                    let count = dst_chunk.len() / blowup;
                    for i in 0..count {
                        let base = i * blowup + u_start;
                        let r = bit_rev_ref[m_start + i];
                        for b in 0..cur_batch {
                            dst_chunk[base + b] = hashes_ref[b][r];
                        }
                    }
                });
        }

        drop(batch_ntt_bufs);
        drop(batch_powers);
        drop(batch_hashes);
        drop(poly_batches_u64);
        drop(bit_rev);

        let vector_commitment = build_blake3_merkle_tree(row_hashes, avx2);
        assert_eq!(vector_commitment.domain_len(), lde_domain_size);

        let commitment = Self {
            composition_polys: composition_poly.data().clone(),
            vector_commitment,
            domain_offset,
            lde_generator: g_lde,
        };

        (commitment, composition_poly)
    }
}

impl<E: FieldElement<BaseField = BaseElement>> ConstraintCommitment<E>
    for StreamingConstraintCommitment<E>
{
    type HashFn = Blake3Hash;
    type VC = Blake3Vc;

    fn commitment(&self) -> <Self::HashFn as Hasher>::Digest {
        self.vector_commitment.commitment()
    }

    fn query(self, positions: &[usize]) -> Queries {
        let opening_proof = self
            .vector_commitment
            .open_many(positions)
            .expect("failed to generate batch opening proof for constraint queries");

        let xs: Vec<BaseElement> = positions
            .iter()
            .map(|&pos| self.domain_offset * self.lde_generator.exp_vartime(pos as u64))
            .collect();
        let evaluations = eval_ext_polys_at_points(&self.composition_polys, &xs);

        Queries::new::<Self::HashFn, E, Self::VC>(opening_proof.1, evaluations)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use scruple_cash_core::crypto::{
        compute_commitment, compute_note_id, compute_nullifier, compute_swap_bind_digest,
        BEARER_LOCK_HASH,
    };
    use scruple_cash_core::merkle::IncrementalMerkleTree;
    use winter_prover::{
        crypto::DefaultRandomCoin, math::fields::QuadExtension, DefaultConstraintCommitment,
        DefaultTraceLde, FieldExtension, ProofOptions, Prover, Trace, TraceTable,
    };
    use winterfell::BatchingMethod;

    use super::*;
    use crate::air::{AirPublicInputs, SwapMeltAir};
    use crate::trace::build_swap_melt_trace;
    use crate::types::{
        InputNoteWitness, OutputNoteWitness, SwapMeltPublicInputs, SwapMeltWitness,
    };

    type QuadExt = QuadExtension<BaseElement>;
    type Blake3Coin = DefaultRandomCoin<Blake3Hash>;

    #[test]
    fn canonical_goldilocks_and_radix4_ntt_match_winterfell() {
        assert_eq!(BaseElement::get_root_of_unity(2).as_int(), 1u64 << 48);

        // Edge-case arithmetic check against Winterfell BaseElement.
        let edge_vals = [
            0u64,
            1,
            2,
            7,
            GOLDILOCKS_EPS,
            1u64 << 32,
            1u64 << 48,
            GOLDILOCKS_P - 1,
            GOLDILOCKS_P - 2,
            0x1234_5678_9ABC_DEF0,
            0xFEDC_BA98_7654_3210,
        ];
        let j_fe = BaseElement::get_root_of_unity(2);
        for &a in &edge_vals {
            let a_fe = BaseElement::new(a);
            assert_eq!(gl_canonical(gl_mul_j(a)), (a_fe * j_fe).as_int());
            for &b in &edge_vals {
                let b_fe = BaseElement::new(b);
                assert_eq!(gl_canonical(gl_add(a, b)), (a_fe + b_fe).as_int());
                assert_eq!(gl_canonical(gl_sub(a, b)), (a_fe - b_fe).as_int());
                assert_eq!(gl_canonical(gl_mul(a, b)), (a_fe * b_fe).as_int());
            }
        }

        // Test both even log2 (N=16, 256) and odd log2 (N=8, 128, 512) Radix-4 DIF NTT vs Winterfell.
        for &n in &[8usize, 16, 128, 256, 512] {
            let mut cols: Vec<Vec<BaseElement>> = (0..PACK)
                .map(|c| {
                    (0..n)
                        .map(|i| {
                            BaseElement::new(
                                ((i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15u64))
                                    .wrapping_add(c as u64 * 17),
                            )
                        })
                        .collect()
                })
                .collect();

            let ntt_u64 = Radix4NttU64::<false>::new(n);
            let mut packed_u64: Vec<[u64; PACK]> = (0..n)
                .map(|i| {
                    [
                        cols[0][i].as_int(),
                        cols[1][i].as_int(),
                        cols[2][i].as_int(),
                        cols[3][i].as_int(),
                    ]
                })
                .collect();
            let mut packed_u64_scalar = packed_u64.clone();
            ntt_u64.execute_x4(&mut packed_u64, detect_avx2());
            ntt_u64.execute_x4_scalar(&mut packed_u64_scalar);

            let ntt_base = Radix4NttBase::new(n, false);
            let mut packed_base: Vec<[BaseElement; PACK]> = (0..n)
                .map(|i| [cols[0][i], cols[1][i], cols[2][i], cols[3][i]])
                .collect();
            ntt_base.execute_x4(&mut packed_base);

            let twiddles = fft::get_twiddles::<BaseElement>(n);
            for c in 0..PACK {
                fft::evaluate_poly(&mut cols[c], &twiddles);
                for r in 0..n {
                    let m = permute_index(n, r);
                    assert_eq!(
                        gl_canonical(packed_u64[r][c]),
                        cols[c][m].as_int(),
                        "u64 AVX2 NTT mismatch n={n} c={c} r={r}"
                    );
                    assert_eq!(
                        gl_canonical(packed_u64_scalar[r][c]),
                        cols[c][m].as_int(),
                        "u64 scalar NTT mismatch n={n} c={c} r={r}"
                    );
                    assert_eq!(
                        packed_base[r][c], cols[c][m],
                        "base NTT mismatch n={n} c={c} r={r}"
                    );
                }
            }

            // Also verify inverse interpolation matches `ColMatrix::interpolate_columns`.
            let mat = ColMatrix::new(cols);
            let expected = mat.interpolate_columns();
            let (actual, actual_u64) = interpolate_columns_radix4_with_u64(&mat, detect_avx2());
            let (actual_scalar, _) = interpolate_columns_radix4_with_u64(&mat, None);
            for c in 0..PACK {
                assert_eq!(
                    actual.get_column(c),
                    expected.get_column(c),
                    "AVX2 iNTT mismatch n={n} c={c}"
                );
                assert_eq!(
                    actual_scalar.get_column(c),
                    expected.get_column(c),
                    "scalar iNTT mismatch n={n} c={c}"
                );
                for j in 0..n {
                    assert_eq!(actual_u64[0][j][c], expected.get(c, j).as_int());
                }
            }
        }

        // Verify 8-way AVX2 BLAKE3 kernels and Merkle tree builder bit-for-bit vs reference.
        #[cfg(target_arch = "x86_64")]
        if let Some(avx2) = detect_avx2() {
            let mut rows_1080 = [0u8; 8 * 1080];
            for (i, b) in rows_1080.iter_mut().enumerate() {
                *b = ((i * 131 + 17) ^ (i >> 3)) as u8;
            }
            let mut out_1080 = [[0u8; 32]; 8];
            unsafe {
                crate::avx2_kernels::hash8_1080_avx2(&rows_1080, &mut out_1080);
            }
            for k in 0..8 {
                let expected = *blake3::hash(&rows_1080[k * 1080..(k + 1) * 1080]).as_bytes();
                assert_eq!(
                    out_1080[k], expected,
                    "hash8_1080_avx2 mismatch at lane {k}"
                );
            }

            let mut blocks_64 = [0u8; 8 * 64];
            for (i, b) in blocks_64.iter_mut().enumerate() {
                *b = ((i * 73 + 29) ^ (i >> 2)) as u8;
            }
            let mut out_64 = [[0u8; 32]; 8];
            unsafe {
                crate::avx2_kernels::hash8_64_avx2(&blocks_64, &mut out_64);
            }
            for k in 0..8 {
                let expected = *blake3::hash(&blocks_64[k * 64..(k + 1) * 64]).as_bytes();
                assert_eq!(out_64[k], expected, "hash8_64_avx2 mismatch at lane {k}");
            }

            let leaves: Vec<Blake3Digest> = (0u32..2048)
                .map(|i| Blake3Hash::hash(&i.to_le_bytes()))
                .collect();
            let ref_tree = Blake3Vc::new(leaves.clone()).unwrap();
            let avx_tree = build_blake3_merkle_tree(leaves, Some(avx2));
            assert_eq!(
                avx_tree.root(),
                ref_tree.root(),
                "AVX2 MerkleTree root mismatch"
            );
            let pos = [0usize, 1, 7, 1023, 1024, 2047];
            assert_eq!(
                avx_tree.open_many(&pos).unwrap().1,
                ref_tree.open_many(&pos).unwrap().1,
                "AVX2 MerkleTree batch proof mismatch"
            );
        }
    }

    fn build_1in_1out_sample() -> (SwapMeltPublicInputs, SwapMeltWitness) {
        let fed_id = *blake3::hash(b"scruple-streaming-parity-fed").as_bytes();
        let secret = *blake3::hash(b"scruple-streaming-parity-sec").as_bytes();
        let note_id = compute_note_id(&secret);
        let cm = compute_commitment(&fed_id, 0, 50_000, &BEARER_LOCK_HASH, &note_id).unwrap();
        let nf = compute_nullifier(&fed_id, 0, &cm, &secret);
        let mut tree = IncrementalMerkleTree::new(0);
        let leaf_index = tree.append(&cm).unwrap();

        let out_nid = compute_note_id(blake3::hash(b"scruple-streaming-parity-out").as_bytes());
        let out_cm = compute_commitment(&fed_id, 0, 49_999, &BEARER_LOCK_HASH, &out_nid).unwrap();

        let pub_inputs = SwapMeltPublicInputs {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: tree.root(),
            nullifiers: vec![nf],
            out_commitments: vec![out_cm],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: 1,
            bind_digest: compute_swap_bind_digest("req_streaming_parity", &[]),
        };
        let witness = SwapMeltWitness {
            inputs: vec![InputNoteWitness {
                secret,
                amount: 50_000,
                leaf_index,
                merkle_path: tree.proof(leaf_index).unwrap().as_array().unwrap(),
            }],
            outputs: vec![OutputNoteWitness {
                out_note_id: out_nid,
                out_amount: 49_999,
                out_lock_hash: BEARER_LOCK_HASH,
            }],
        };
        (pub_inputs, witness)
    }

    struct DefaultRefProver {
        pub_inputs: AirPublicInputs,
        options: ProofOptions,
    }

    impl Prover for DefaultRefProver {
        type BaseField = BaseElement;
        type Air = SwapMeltAir;
        type Trace = TraceTable<BaseElement>;
        type HashFn = Blake3Hash;
        type VC = Blake3Vc;
        type RandomCoin = Blake3Coin;
        type TraceLde<E: FieldElement<BaseField = Self::BaseField>> =
            DefaultTraceLde<E, Self::HashFn, Self::VC>;
        type ConstraintCommitment<E: FieldElement<BaseField = Self::BaseField>> =
            DefaultConstraintCommitment<E, Self::HashFn, Self::VC>;
        type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
            DefaultConstraintEvaluator<'a, Self::Air, E>;

        fn get_pub_inputs(&self, _trace: &Self::Trace) -> AirPublicInputs {
            self.pub_inputs.clone()
        }

        fn options(&self) -> &ProofOptions {
            &self.options
        }

        fn new_trace_lde<E: FieldElement<BaseField = Self::BaseField>>(
            &self,
            trace_info: &TraceInfo,
            main_trace: &ColMatrix<Self::BaseField>,
            domain: &StarkDomain<Self::BaseField>,
            partition_option: PartitionOptions,
        ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
            DefaultTraceLde::new(trace_info, main_trace, domain, partition_option)
        }

        fn build_constraint_commitment<E: FieldElement<BaseField = Self::BaseField>>(
            &self,
            composition_poly_trace: CompositionPolyTrace<E>,
            num_constraint_composition_columns: usize,
            domain: &StarkDomain<Self::BaseField>,
            partition_options: PartitionOptions,
        ) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
            DefaultConstraintCommitment::new(
                composition_poly_trace,
                num_constraint_composition_columns,
                domain,
                partition_options,
            )
        }

        fn new_evaluator<'a, E: FieldElement<BaseField = Self::BaseField>>(
            &self,
            air: &'a Self::Air,
            aux_rand_elements: Option<AuxRandElements<E>>,
            composition_coefficients: ConstraintCompositionCoefficients<E>,
        ) -> Self::ConstraintEvaluator<'a, E> {
            DefaultConstraintEvaluator::new(air, aux_rand_elements, composition_coefficients)
        }
    }

    #[test]
    fn streaming_matches_default_bit_for_bit() {
        let (pub_inputs, witness) = build_1in_1out_sample();
        let opts = ProofOptions::new(
            16,
            32,
            0,
            FieldExtension::Quadratic,
            8,
            255,
            BatchingMethod::Linear,
            BatchingMethod::Linear,
        );

        let trace_def = build_swap_melt_trace(&pub_inputs, &witness).unwrap();
        let air = SwapMeltAir::new(
            trace_def.info().clone(),
            AirPublicInputs {
                inner: pub_inputs.clone(),
            },
            opts.clone(),
        );
        let domain = StarkDomain::new(&air);

        // 1. Compare TraceLde commitments and query outputs.
        let t0 = Instant::now();
        let (default_lde, _def_polys) = DefaultTraceLde::<QuadExt, Blake3Hash, Blake3Vc>::new(
            trace_def.info(),
            trace_def.main_segment(),
            &domain,
            opts.partition_options(),
        );
        let def_lde_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = Instant::now();
        let (stream_lde, _str_polys, shared_polys) = StreamingTraceLde::<QuadExt>::new(
            trace_def.info(),
            trace_def.main_segment(),
            &domain,
            opts.partition_options(),
        );
        let str_lde_ms = t1.elapsed().as_secs_f64() * 1000.0;

        assert_eq!(
            stream_lde.get_main_trace_commitment(),
            default_lde.get_main_trace_commitment(),
            "TraceLde Merkle root mismatch!"
        );

        let positions = [0usize, 1, 7, 31, 32, 33, 1000, 12345, 524287];
        let def_q = default_lde.query(&positions);
        let str_q = stream_lde.query(&positions);
        assert_eq!(def_q, str_q, "TraceLde query opening mismatch!");

        // 2. Compare ConstraintEvaluator composition poly traces element-for-element.
        let coeffs = ConstraintCompositionCoefficients {
            transition: (0..air.context().num_transition_constraints())
                .map(|i| {
                    QuadExt::new(
                        BaseElement::new(i as u64 + 7),
                        BaseElement::new(i as u64 + 13),
                    )
                })
                .collect(),
            boundary: (0..air.context().num_assertions())
                .map(|i| {
                    QuadExt::new(
                        BaseElement::new(i as u64 + 19),
                        BaseElement::new(i as u64 + 29),
                    )
                })
                .collect(),
        };

        let t2 = Instant::now();
        let def_ce = DefaultConstraintEvaluator::new(&air, None, coeffs.clone())
            .evaluate(&default_lde, &domain);
        let def_ce_ms = t2.elapsed().as_secs_f64() * 1000.0;

        let t3 = Instant::now();
        let str_ce = StreamingConstraintEvaluator::new(&air, None, coeffs, Some(shared_polys))
            .evaluate(&stream_lde, &domain);
        let str_ce_ms = t3.elapsed().as_secs_f64() * 1000.0;

        let def_ce_vec = def_ce.into_inner();
        let str_ce_vec = str_ce.into_inner();
        assert_eq!(
            str_ce_vec, def_ce_vec,
            "ConstraintEvaluator composition trace mismatch!"
        );

        // 3. Compare ConstraintCommitment roots and queries.
        let num_comp_cols = air.context().num_constraint_composition_columns();
        let t4 = Instant::now();
        let (def_cc, _) = DefaultConstraintCommitment::<QuadExt, Blake3Hash, Blake3Vc>::new(
            CompositionPolyTrace::new(def_ce_vec),
            num_comp_cols,
            &domain,
            opts.partition_options(),
        );
        let def_cc_ms = t4.elapsed().as_secs_f64() * 1000.0;

        let t5 = Instant::now();
        let (str_cc, _) = StreamingConstraintCommitment::<QuadExt>::new(
            CompositionPolyTrace::new(str_ce_vec),
            num_comp_cols,
            &domain,
            opts.partition_options(),
        );
        let str_cc_ms = t5.elapsed().as_secs_f64() * 1000.0;

        assert_eq!(
            str_cc.commitment(),
            def_cc.commitment(),
            "ConstraintCommitment Merkle root mismatch!"
        );
        assert_eq!(
            str_cc.query(&positions),
            def_cc.query(&positions),
            "ConstraintCommitment query opening mismatch!"
        );

        eprintln!(
            "[PARITY 16K] TraceLde: def={def_lde_ms:.1}ms vs str={str_lde_ms:.1}ms | \
             CE: def={def_ce_ms:.1}ms vs str={str_ce_ms:.1}ms | \
             CC: def={def_cc_ms:.1}ms vs str={str_cc_ms:.1}ms"
        );

        // 4. Compare full end-to-end STARK proof commitments, OOD frames, and context.
        let ref_prover = DefaultRefProver {
            pub_inputs: AirPublicInputs {
                inner: pub_inputs.clone(),
            },
            options: opts.clone(),
        };
        let ref_proof = ref_prover
            .prove(build_swap_melt_trace(&pub_inputs, &witness).unwrap())
            .unwrap();
        let str_proof_bytes =
            crate::prover::prove_swap_melt_with_options(&pub_inputs, &witness, opts).unwrap();
        let str_proof = winterfell::Proof::from_bytes(str_proof_bytes.as_bytes()).unwrap();
        assert_eq!(str_proof.context, ref_proof.context);
        assert_eq!(str_proof.commitments, ref_proof.commitments);
        assert_eq!(str_proof.ood_frame, ref_proof.ood_frame);
    }
}
