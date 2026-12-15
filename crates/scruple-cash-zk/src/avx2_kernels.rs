//! Runtime-dispatched x86_64 AVX2 SIMD kernels for:
//! 1. **4-wide canonical Goldilocks (`p = 2^64 - 2^32 + 1`) Radix-4 DIF NTT** over `[[u64; 4]]`,
//!    maintaining canonical `[0, p)` invariants throughout every butterfly and shift.
//! 2. **8-way parallel BLAKE3** hashing for 1,080-byte trace LDE rows (`135 * 8 B`, matching
//!    `SwapMeltAir::NUM_COLS`) and 64-byte blocks (`ConstraintCommitment` rows & Merkle tree
//!    internal node merges).
//!
//! All functions require `is_x86_feature_detected!("avx2")` (checked once at runtime by callers)
//! and produce **bit-for-bit identical** results to the scalar Goldilocks NTT and `blake3::hash`.

#![cfg(target_arch = "x86_64")]
#![allow(clippy::needless_range_loop)]

use std::arch::x86_64::*;

const GOLDILOCKS_P: u64 = 0xFFFF_FFFF_0000_0001;
const GOLDILOCKS_EPS: u64 = 0xFFFF_FFFF;
const SIGN_BIT_U64: u64 = 1u64 << 63;

// ================================================================================================
// PART 1: AVX2 4-WIDE CANONICAL GOLDILOCKS ARITHMETIC & RADIX-4 DIF NTT
// ================================================================================================

#[derive(Copy, Clone)]
struct GlConsts {
    field_order: __m256i,
    epsilon: __m256i,
    sign_bit: __m256i,
    p_minus_1_shifted: __m256i,
}

impl GlConsts {
    #[target_feature(enable = "avx2")]
    #[inline]
    unsafe fn new() -> Self {
        Self {
            field_order: _mm256_set1_epi64x(GOLDILOCKS_P as i64),
            epsilon: _mm256_set1_epi64x(GOLDILOCKS_EPS as i64),
            sign_bit: _mm256_set1_epi64x(SIGN_BIT_U64 as i64),
            p_minus_1_shifted: _mm256_set1_epi64x(((GOLDILOCKS_P - 1) ^ SIGN_BIT_U64) as i64),
        }
    }
}

/// Exact 4-wide `(a + b) mod P` for canonical `a, b in [0, P)`, returning canonical `[0, P)`.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn gl_add_avx2(a: __m256i, b: __m256i, c: GlConsts) -> __m256i {
    // a + b = a - (P - b). Since b < P, P - b is in [1, P].
    let p_minus_b = _mm256_sub_epi64(c.field_order, b);
    let diff = _mm256_sub_epi64(a, p_minus_b);
    let underflow = _mm256_cmpgt_epi64(
        _mm256_xor_si256(p_minus_b, c.sign_bit),
        _mm256_xor_si256(a, c.sign_bit),
    );
    _mm256_sub_epi64(diff, _mm256_and_si256(underflow, c.epsilon))
}

/// Exact 4-wide `(a - b) mod P` for canonical `a, b in [0, P)`, returning canonical `[0, P)`.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn gl_sub_avx2(a: __m256i, b: __m256i, c: GlConsts) -> __m256i {
    let diff = _mm256_sub_epi64(a, b);
    let underflow = _mm256_cmpgt_epi64(
        _mm256_xor_si256(b, c.sign_bit),
        _mm256_xor_si256(a, c.sign_bit),
    );
    _mm256_sub_epi64(diff, _mm256_and_si256(underflow, c.epsilon))
}

/// Exact 4-wide `(a * b) mod P` for `a, b in [0, P)`, returning canonical `[0, P)`.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn gl_mul_avx2(a: __m256i, b: __m256i, c: GlConsts) -> __m256i {
    let a_hi = _mm256_srli_epi64::<32>(a);
    let b_hi = _mm256_srli_epi64::<32>(b);

    let ll = _mm256_mul_epu32(a, b);
    let lh = _mm256_mul_epu32(a, b_hi);
    let hl = _mm256_mul_epu32(a_hi, b);
    let hh = _mm256_mul_epu32(a_hi, b_hi);

    // Combine into exact 128-bit product (lo, hi) with zero 64-bit overflow:
    // s1 = (ll >> 32) + (lh & EPS) + (hl & EPS) <= 3*2^32 - 4
    let ll_hi = _mm256_srli_epi64::<32>(ll);
    let lh_lo = _mm256_and_si256(lh, c.epsilon);
    let hl_lo = _mm256_and_si256(hl, c.epsilon);
    let s1 = _mm256_add_epi64(_mm256_add_epi64(ll_hi, lh_lo), hl_lo);

    let lo = _mm256_or_si256(_mm256_and_si256(ll, c.epsilon), _mm256_slli_epi64::<32>(s1));
    let hi = _mm256_add_epi64(
        _mm256_add_epi64(hh, _mm256_srli_epi64::<32>(lh)),
        _mm256_add_epi64(_mm256_srli_epi64::<32>(hl), _mm256_srli_epi64::<32>(s1)),
    );

    // Reduce (lo, hi) mod P using 2^64 == EPS, 2^96 == -1 (mod P):
    let hi_hi = _mm256_srli_epi64::<32>(hi);
    let hi_lo = _mm256_and_si256(hi, c.epsilon);

    let t0_raw = _mm256_sub_epi64(lo, hi_hi);
    let borrow0 = _mm256_cmpgt_epi64(
        _mm256_xor_si256(hi_hi, c.sign_bit),
        _mm256_xor_si256(lo, c.sign_bit),
    );
    let t0 = _mm256_sub_epi64(t0_raw, _mm256_and_si256(borrow0, c.epsilon));

    let t1 = _mm256_sub_epi64(_mm256_slli_epi64::<32>(hi_lo), hi_lo);

    let sum_raw = _mm256_add_epi64(t0, t1);
    let carry1 = _mm256_cmpgt_epi64(
        _mm256_xor_si256(t0, c.sign_bit),
        _mm256_xor_si256(sum_raw, c.sign_bit),
    );
    let res = _mm256_add_epi64(sum_raw, _mm256_and_si256(carry1, c.epsilon));

    // Canonicalize [0, 2^64) -> [0, P):
    let ge_p = _mm256_cmpgt_epi64(_mm256_xor_si256(res, c.sign_bit), c.p_minus_1_shifted);
    _mm256_add_epi64(res, _mm256_and_si256(ge_p, c.epsilon))
}

/// Exact 4-wide `(a * 2^48) mod P` (multiply by 4th root of unity `j = 2^48`), returning
/// canonical `[0, P)` with zero multiplies!
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn gl_mul_j_avx2(a: __m256i, c: GlConsts) -> __m256i {
    let x_lo = _mm256_slli_epi64::<48>(a);
    let x_hi_hi = _mm256_srli_epi64::<48>(a);
    let x_hi_lo = _mm256_and_si256(_mm256_srli_epi64::<16>(a), c.epsilon);

    let t0_raw = _mm256_sub_epi64(x_lo, x_hi_hi);
    let borrow0 = _mm256_cmpgt_epi64(
        _mm256_xor_si256(x_hi_hi, c.sign_bit),
        _mm256_xor_si256(x_lo, c.sign_bit),
    );
    let t0 = _mm256_sub_epi64(t0_raw, _mm256_and_si256(borrow0, c.epsilon));

    let t1 = _mm256_sub_epi64(_mm256_slli_epi64::<32>(x_hi_lo), x_hi_lo);

    let sum_raw = _mm256_add_epi64(t0, t1);
    let carry1 = _mm256_cmpgt_epi64(
        _mm256_xor_si256(t0, c.sign_bit),
        _mm256_xor_si256(sum_raw, c.sign_bit),
    );
    let res = _mm256_add_epi64(sum_raw, _mm256_and_si256(carry1, c.epsilon));

    let ge_p = _mm256_cmpgt_epi64(_mm256_xor_si256(res, c.sign_bit), c.p_minus_1_shifted);
    _mm256_add_epi64(res, _mm256_and_si256(ge_p, c.epsilon))
}

/// Computes `dst[i] = src[i] * powers[i] (mod P)` across 4 columns in parallel using AVX2.
///
/// # Safety
/// Caller must ensure AVX2 is supported on the running CPU (`is_x86_feature_detected!("avx2")`)
/// and `dst.len() == src.len() == powers.len()`.
#[target_feature(enable = "avx2")]
pub unsafe fn shift_mul_x4_avx2(dst: &mut [[u64; 4]], src: &[[u64; 4]], powers: &[u64]) {
    debug_assert_eq!(dst.len(), src.len());
    debug_assert_eq!(dst.len(), powers.len());
    let c = GlConsts::new();
    for ((d, s), &p) in dst.iter_mut().zip(src.iter()).zip(powers.iter()) {
        let sv = _mm256_loadu_si256(s.as_ptr() as *const __m256i);
        let pv = _mm256_set1_epi64x(p as i64);
        let rv = gl_mul_avx2(sv, pv, c);
        _mm256_storeu_si256(d.as_mut_ptr() as *mut __m256i, rv);
    }
}

/// Runs one Radix-4 DIF stage (block size `m = 4*q`, twiddles `tw.len() == q`) over `[[u64; 4]]`
/// using 4-wide AVX2 Goldilocks arithmetic. If `INVERSE` is true, multiplies by `j^-1 = -j`
/// instead of `j` (via `x3 - x1` instead of `x1 - x3`).
#[target_feature(enable = "avx2")]
unsafe fn radix4_stage_avx2<const INVERSE: bool>(
    data: &mut [[u64; 4]],
    m: usize,
    tw: &[[u64; 3]],
    c: GlConsts,
) {
    let q = m / 4;
    for chunk in data.chunks_exact_mut(m) {
        let (left, right) = chunk.split_at_mut(2 * q);
        let (s0, s1) = left.split_at_mut(q);
        let (s2, s3) = right.split_at_mut(q);

        // k = 0: twiddles are [1, 1, 1], so skip all 3 twiddle multiplications!
        {
            let x0 = _mm256_loadu_si256(s0[0].as_ptr() as *const __m256i);
            let x1 = _mm256_loadu_si256(s1[0].as_ptr() as *const __m256i);
            let x2 = _mm256_loadu_si256(s2[0].as_ptr() as *const __m256i);
            let x3 = _mm256_loadu_si256(s3[0].as_ptr() as *const __m256i);

            let t0 = gl_add_avx2(x0, x2, c);
            let t1 = gl_sub_avx2(x0, x2, c);
            let t2 = gl_add_avx2(x1, x3, c);
            let diff13 = if INVERSE {
                gl_sub_avx2(x3, x1, c)
            } else {
                gl_sub_avx2(x1, x3, c)
            };
            let t3 = gl_mul_j_avx2(diff13, c);

            _mm256_storeu_si256(s0[0].as_mut_ptr() as *mut __m256i, gl_add_avx2(t0, t2, c));
            _mm256_storeu_si256(s1[0].as_mut_ptr() as *mut __m256i, gl_sub_avx2(t0, t2, c));
            _mm256_storeu_si256(s2[0].as_mut_ptr() as *mut __m256i, gl_add_avx2(t1, t3, c));
            _mm256_storeu_si256(s3[0].as_mut_ptr() as *mut __m256i, gl_sub_avx2(t1, t3, c));
        }

        for (((a0, a1), (a2, a3)), &[w1, w2, w3]) in s0[1..]
            .iter_mut()
            .zip(s1[1..].iter_mut())
            .zip(s2[1..].iter_mut().zip(s3[1..].iter_mut()))
            .zip(tw[1..].iter())
        {
            let x0 = _mm256_loadu_si256(a0.as_ptr() as *const __m256i);
            let x1 = _mm256_loadu_si256(a1.as_ptr() as *const __m256i);
            let x2 = _mm256_loadu_si256(a2.as_ptr() as *const __m256i);
            let x3 = _mm256_loadu_si256(a3.as_ptr() as *const __m256i);

            let t0 = gl_add_avx2(x0, x2, c);
            let t1 = gl_sub_avx2(x0, x2, c);
            let t2 = gl_add_avx2(x1, x3, c);
            let diff13 = if INVERSE {
                gl_sub_avx2(x3, x1, c)
            } else {
                gl_sub_avx2(x1, x3, c)
            };
            let t3 = gl_mul_j_avx2(diff13, c);

            let y0 = gl_add_avx2(t0, t2, c);
            let y1 = gl_mul_avx2(gl_sub_avx2(t0, t2, c), _mm256_set1_epi64x(w2 as i64), c);
            let y2 = gl_mul_avx2(gl_add_avx2(t1, t3, c), _mm256_set1_epi64x(w1 as i64), c);
            let y3 = gl_mul_avx2(gl_sub_avx2(t1, t3, c), _mm256_set1_epi64x(w3 as i64), c);

            _mm256_storeu_si256(a0.as_mut_ptr() as *mut __m256i, y0);
            _mm256_storeu_si256(a1.as_mut_ptr() as *mut __m256i, y1);
            _mm256_storeu_si256(a2.as_mut_ptr() as *mut __m256i, y2);
            _mm256_storeu_si256(a3.as_mut_ptr() as *mut __m256i, y3);
        }
    }
}

/// Fused coset-shift + first Radix-4 DIF stage (`m = n`): reads `src`, multiplies by `powers`,
/// performs the stage-0 Radix-4 butterfly, and writes directly into `dst`, eliminating an entire
/// DRAM read+write pass per coset!
#[target_feature(enable = "avx2")]
unsafe fn fused_shift_stage0_avx2(
    dst: &mut [[u64; 4]],
    src: &[[u64; 4]],
    powers: &[u64],
    tw: &[[u64; 3]],
    c: GlConsts,
) {
    let q = dst.len() / 4;
    debug_assert_eq!(tw.len(), q);
    let (d_left, d_right) = dst.split_at_mut(2 * q);
    let (d0, d1) = d_left.split_at_mut(q);
    let (d2, d3) = d_right.split_at_mut(q);

    let (s0, s1) = (&src[0..q], &src[q..2 * q]);
    let (s2, s3) = (&src[2 * q..3 * q], &src[3 * q..4 * q]);
    let (p0, p1) = (&powers[0..q], &powers[q..2 * q]);
    let (p2, p3) = (&powers[2 * q..3 * q], &powers[3 * q..4 * q]);

    for k in 0..q {
        let x0 = gl_mul_avx2(
            _mm256_loadu_si256(s0[k].as_ptr() as *const __m256i),
            _mm256_set1_epi64x(p0[k] as i64),
            c,
        );
        let x1 = gl_mul_avx2(
            _mm256_loadu_si256(s1[k].as_ptr() as *const __m256i),
            _mm256_set1_epi64x(p1[k] as i64),
            c,
        );
        let x2 = gl_mul_avx2(
            _mm256_loadu_si256(s2[k].as_ptr() as *const __m256i),
            _mm256_set1_epi64x(p2[k] as i64),
            c,
        );
        let x3 = gl_mul_avx2(
            _mm256_loadu_si256(s3[k].as_ptr() as *const __m256i),
            _mm256_set1_epi64x(p3[k] as i64),
            c,
        );

        let t0 = gl_add_avx2(x0, x2, c);
        let t1 = gl_sub_avx2(x0, x2, c);
        let t2 = gl_add_avx2(x1, x3, c);
        let t3 = gl_mul_j_avx2(gl_sub_avx2(x1, x3, c), c);

        let [w1, w2, w3] = tw[k];
        let y0 = gl_add_avx2(t0, t2, c);
        let y1 = gl_mul_avx2(gl_sub_avx2(t0, t2, c), _mm256_set1_epi64x(w2 as i64), c);
        let y2 = gl_mul_avx2(gl_add_avx2(t1, t3, c), _mm256_set1_epi64x(w1 as i64), c);
        let y3 = gl_mul_avx2(gl_sub_avx2(t1, t3, c), _mm256_set1_epi64x(w3 as i64), c);

        _mm256_storeu_si256(d0[k].as_mut_ptr() as *mut __m256i, y0);
        _mm256_storeu_si256(d1[k].as_mut_ptr() as *mut __m256i, y1);
        _mm256_storeu_si256(d2[k].as_mut_ptr() as *mut __m256i, y2);
        _mm256_storeu_si256(d3[k].as_mut_ptr() as *mut __m256i, y3);
    }
}

/// Multiply-free final Radix-4 stage (`m = 4`) in AVX2.
#[target_feature(enable = "avx2")]
unsafe fn radix4_final_avx2<const INVERSE: bool>(data: &mut [[u64; 4]], c: GlConsts) {
    let (chunks, _) = data.as_chunks_mut::<4>();
    for chunk in chunks {
        let x0 = _mm256_loadu_si256(chunk[0].as_ptr() as *const __m256i);
        let x1 = _mm256_loadu_si256(chunk[1].as_ptr() as *const __m256i);
        let x2 = _mm256_loadu_si256(chunk[2].as_ptr() as *const __m256i);
        let x3 = _mm256_loadu_si256(chunk[3].as_ptr() as *const __m256i);

        let t0 = gl_add_avx2(x0, x2, c);
        let t1 = gl_sub_avx2(x0, x2, c);
        let t2 = gl_add_avx2(x1, x3, c);
        let diff13 = if INVERSE {
            gl_sub_avx2(x3, x1, c)
        } else {
            gl_sub_avx2(x1, x3, c)
        };
        let t3 = gl_mul_j_avx2(diff13, c);

        _mm256_storeu_si256(
            chunk[0].as_mut_ptr() as *mut __m256i,
            gl_add_avx2(t0, t2, c),
        );
        _mm256_storeu_si256(
            chunk[1].as_mut_ptr() as *mut __m256i,
            gl_sub_avx2(t0, t2, c),
        );
        _mm256_storeu_si256(
            chunk[2].as_mut_ptr() as *mut __m256i,
            gl_add_avx2(t1, t3, c),
        );
        _mm256_storeu_si256(
            chunk[3].as_mut_ptr() as *mut __m256i,
            gl_sub_avx2(t1, t3, c),
        );
    }
}

/// Multiply-free final Radix-2 stage (`m = 2`) in AVX2.
#[target_feature(enable = "avx2")]
unsafe fn radix2_final_avx2(data: &mut [[u64; 4]], c: GlConsts) {
    let (chunks, _) = data.as_chunks_mut::<2>();
    for chunk in chunks {
        let x0 = _mm256_loadu_si256(chunk[0].as_ptr() as *const __m256i);
        let x1 = _mm256_loadu_si256(chunk[1].as_ptr() as *const __m256i);
        _mm256_storeu_si256(
            chunk[0].as_mut_ptr() as *mut __m256i,
            gl_add_avx2(x0, x1, c),
        );
        _mm256_storeu_si256(
            chunk[1].as_mut_ptr() as *mut __m256i,
            gl_sub_avx2(x0, x1, c),
        );
    }
}

/// Full L1-blocked Radix-4 DIF NTT in AVX2 over canonical `[[u64; 4]]` (forward or inverse).
/// All output elements are guaranteed canonical in `[0, P)`.
///
/// # Safety
/// - Caller must ensure AVX2 is supported on the running CPU (`is_x86_feature_detected!("avx2")`).
/// - All input elements in `data` and twiddles in `stages` MUST be canonical in `[0, P)`, as
///   `gl_add_avx2`/`gl_sub_avx2` rely on canonical inputs.
#[target_feature(enable = "avx2")]
pub unsafe fn execute_radix4_x4_avx2<const INVERSE: bool>(
    data: &mut [[u64; 4]],
    stages: &[(usize, Vec<[u64; 3]>)],
    has_final_radix2: bool,
    l1_block_len: usize,
) {
    debug_assert!(
        data.iter().all(|row| row.iter().all(|&v| v < GOLDILOCKS_P)),
        "execute_radix4_x4_avx2 requires canonical [0, P) inputs"
    );
    let c = GlConsts::new();
    let inner_start = stages
        .iter()
        .position(|&(m, _)| m <= l1_block_len)
        .unwrap_or(stages.len());

    for &(m, ref tw) in &stages[..inner_start] {
        radix4_stage_avx2::<INVERSE>(data, m, tw, c);
    }

    let sub_len = if inner_start < stages.len() {
        stages[inner_start].0
    } else if has_final_radix2 {
        2
    } else {
        4
    };
    let inner_stages = &stages[inner_start..];

    for block in data.chunks_exact_mut(sub_len) {
        for &(m, ref tw) in inner_stages {
            radix4_stage_avx2::<INVERSE>(block, m, tw, c);
        }
        if has_final_radix2 {
            radix2_final_avx2(block, c);
        } else {
            radix4_final_avx2::<INVERSE>(block, c);
        }
    }
}

/// Fused coset-shift (`src * powers`) + full L1-blocked forward Radix-4 DIF NTT in AVX2.
/// Eliminates an entire full-array read+write pass compared to separate `shift_mul` + `execute`.
///
/// # Safety
/// Caller must ensure AVX2 is supported on the running CPU (`is_x86_feature_detected!("avx2")`),
/// `dst.len() == src.len() == powers.len()`, and `stages` matches `dst.len()`.
#[target_feature(enable = "avx2")]
pub unsafe fn fused_shift_radix4_x4_avx2(
    dst: &mut [[u64; 4]],
    src: &[[u64; 4]],
    powers: &[u64],
    stages: &[(usize, Vec<[u64; 3]>)],
    has_final_radix2: bool,
    l1_block_len: usize,
) {
    let c = GlConsts::new();
    if stages.is_empty() {
        shift_mul_x4_avx2(dst, src, powers);
        if has_final_radix2 {
            radix2_final_avx2(dst, c);
        } else {
            radix4_final_avx2::<false>(dst, c);
        }
        return;
    }

    // Fuse coset shift directly into stage 0 (m = n)!
    fused_shift_stage0_avx2(dst, src, powers, &stages[0].1, c);
    let rem_stages = &stages[1..];

    let inner_start = rem_stages
        .iter()
        .position(|&(m, _)| m <= l1_block_len)
        .unwrap_or(rem_stages.len());

    for &(m, ref tw) in &rem_stages[..inner_start] {
        radix4_stage_avx2::<false>(dst, m, tw, c);
    }

    let sub_len = if inner_start < rem_stages.len() {
        rem_stages[inner_start].0
    } else if has_final_radix2 {
        2
    } else {
        4
    };
    let inner_stages = &rem_stages[inner_start..];

    for block in dst.chunks_exact_mut(sub_len) {
        for &(m, ref tw) in inner_stages {
            radix4_stage_avx2::<false>(block, m, tw, c);
        }
        if has_final_radix2 {
            radix2_final_avx2(block, c);
        } else {
            radix4_final_avx2::<false>(block, c);
        }
    }
}

/// Scales every element of `data` by canonical `scale` (`inv_n`) in-place using AVX2.
///
/// # Safety
/// Caller must ensure AVX2 is supported on the running CPU (`is_x86_feature_detected!("avx2")`).
#[target_feature(enable = "avx2")]
pub unsafe fn scale_x4_avx2(data: &mut [[u64; 4]], scale: u64) {
    debug_assert!(scale < GOLDILOCKS_P, "scale must be canonical in [0, P)");
    let c = GlConsts::new();
    let sv = _mm256_set1_epi64x(scale as i64);
    for row in data.iter_mut() {
        let v = _mm256_loadu_si256(row.as_ptr() as *const __m256i);
        let r = gl_mul_avx2(v, sv, c);
        _mm256_storeu_si256(row.as_mut_ptr() as *mut __m256i, r);
    }
}

// ================================================================================================
// PART 2: 8-WAY AVX2 BLAKE3 (100% SPEC-EXACT, ZERO DEPENDENCY ON PRIVATE `blake3` INTERNALS)
// ================================================================================================

const BLAKE3_IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;

/// Transposes 8 rows of 8 `u32` words (loaded from 8 pointers) into 8 `__m256i` column vectors.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn transpose8x8_load(ptrs: &[*const u8; 8]) -> [__m256i; 8] {
    let r0 = _mm256_loadu_si256(ptrs[0] as *const __m256i);
    let r1 = _mm256_loadu_si256(ptrs[1] as *const __m256i);
    let r2 = _mm256_loadu_si256(ptrs[2] as *const __m256i);
    let r3 = _mm256_loadu_si256(ptrs[3] as *const __m256i);
    let r4 = _mm256_loadu_si256(ptrs[4] as *const __m256i);
    let r5 = _mm256_loadu_si256(ptrs[5] as *const __m256i);
    let r6 = _mm256_loadu_si256(ptrs[6] as *const __m256i);
    let r7 = _mm256_loadu_si256(ptrs[7] as *const __m256i);
    transpose8x8_vecs([r0, r1, r2, r3, r4, r5, r6, r7])
}

/// In-register 8x8 matrix transpose of 32-bit lanes across 8 `__m256i` vectors.
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn transpose8x8_vecs(v: [__m256i; 8]) -> [__m256i; 8] {
    let t0 = _mm256_unpacklo_epi32(v[0], v[1]);
    let t1 = _mm256_unpackhi_epi32(v[0], v[1]);
    let t2 = _mm256_unpacklo_epi32(v[2], v[3]);
    let t3 = _mm256_unpackhi_epi32(v[2], v[3]);
    let t4 = _mm256_unpacklo_epi32(v[4], v[5]);
    let t5 = _mm256_unpackhi_epi32(v[4], v[5]);
    let t6 = _mm256_unpacklo_epi32(v[6], v[7]);
    let t7 = _mm256_unpackhi_epi32(v[6], v[7]);

    let s0 = _mm256_unpacklo_epi64(t0, t2);
    let s1 = _mm256_unpackhi_epi64(t0, t2);
    let s2 = _mm256_unpacklo_epi64(t1, t3);
    let s3 = _mm256_unpackhi_epi64(t1, t3);
    let s4 = _mm256_unpacklo_epi64(t4, t6);
    let s5 = _mm256_unpackhi_epi64(t4, t6);
    let s6 = _mm256_unpacklo_epi64(t5, t7);
    let s7 = _mm256_unpackhi_epi64(t5, t7);

    [
        _mm256_permute2x128_si256::<0x20>(s0, s4),
        _mm256_permute2x128_si256::<0x20>(s1, s5),
        _mm256_permute2x128_si256::<0x20>(s2, s6),
        _mm256_permute2x128_si256::<0x20>(s3, s7),
        _mm256_permute2x128_si256::<0x31>(s0, s4),
        _mm256_permute2x128_si256::<0x31>(s1, s5),
        _mm256_permute2x128_si256::<0x31>(s2, s6),
        _mm256_permute2x128_si256::<0x31>(s3, s7),
    ]
}

#[target_feature(enable = "avx2")]
#[inline]
unsafe fn load_msg8_block64(ptrs: &[*const u8; 8]) -> [__m256i; 16] {
    let lo = transpose8x8_load(ptrs);
    let hi_ptrs = [
        ptrs[0].add(32),
        ptrs[1].add(32),
        ptrs[2].add(32),
        ptrs[3].add(32),
        ptrs[4].add(32),
        ptrs[5].add(32),
        ptrs[6].add(32),
        ptrs[7].add(32),
    ];
    let hi = transpose8x8_load(&hi_ptrs);
    [
        lo[0], lo[1], lo[2], lo[3], lo[4], lo[5], lo[6], lo[7], hi[0], hi[1], hi[2], hi[3], hi[4],
        hi[5], hi[6], hi[7],
    ]
}

#[target_feature(enable = "avx2")]
#[inline]
unsafe fn rot16(x: __m256i, mask: __m256i) -> __m256i {
    _mm256_shuffle_epi8(x, mask)
}

#[target_feature(enable = "avx2")]
#[inline]
unsafe fn rot8(x: __m256i, mask: __m256i) -> __m256i {
    _mm256_shuffle_epi8(x, mask)
}

#[target_feature(enable = "avx2")]
#[inline]
unsafe fn rot12(x: __m256i) -> __m256i {
    _mm256_or_si256(_mm256_srli_epi32::<12>(x), _mm256_slli_epi32::<20>(x))
}

#[target_feature(enable = "avx2")]
#[inline]
unsafe fn rot7(x: __m256i) -> __m256i {
    _mm256_or_si256(_mm256_srli_epi32::<7>(x), _mm256_slli_epi32::<25>(x))
}

#[allow(clippy::too_many_arguments)]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn g8(
    v: &mut [__m256i; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
    mx: __m256i,
    my: __m256i,
    r16: __m256i,
    r8: __m256i,
) {
    v[a] = _mm256_add_epi32(_mm256_add_epi32(v[a], v[b]), mx);
    v[d] = rot16(_mm256_xor_si256(v[d], v[a]), r16);
    v[c] = _mm256_add_epi32(v[c], v[d]);
    v[b] = rot12(_mm256_xor_si256(v[b], v[c]));
    v[a] = _mm256_add_epi32(_mm256_add_epi32(v[a], v[b]), my);
    v[d] = rot8(_mm256_xor_si256(v[d], v[a]), r8);
    v[c] = _mm256_add_epi32(v[c], v[d]);
    v[b] = rot7(_mm256_xor_si256(v[b], v[c]));
}

/// 8-way AVX2 BLAKE3 single-block compression on transposed message words `m[0..16]`.
/// Updates `cv[0..8]` in place (staying in transposed 8-way register form!).
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn compress8_in_place(
    cv: &mut [__m256i; 8],
    m: &[__m256i; 16],
    counter_lo: u32,
    block_len: u32,
    flags: u32,
) {
    let r16 = _mm256_setr_epi8(
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9,
        14, 15, 12, 13,
    );
    let r8 = _mm256_setr_epi8(
        1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12, 1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8,
        13, 14, 15, 12,
    );

    let mut v = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        _mm256_set1_epi32(BLAKE3_IV[0] as i32),
        _mm256_set1_epi32(BLAKE3_IV[1] as i32),
        _mm256_set1_epi32(BLAKE3_IV[2] as i32),
        _mm256_set1_epi32(BLAKE3_IV[3] as i32),
        _mm256_set1_epi32(counter_lo as i32),
        _mm256_setzero_si256(),
        _mm256_set1_epi32(block_len as i32),
        _mm256_set1_epi32(flags as i32),
    ];

    // Precomputed BLAKE3 message schedule across all 7 rounds (zero runtime permute!).
    const MSG_SCHED: [[usize; 16]; 7] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
        [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
        [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
        [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
        [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
        [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
    ];

    for sched in &MSG_SCHED {
        g8(&mut v, 0, 4, 8, 12, m[sched[0]], m[sched[1]], r16, r8);
        g8(&mut v, 1, 5, 9, 13, m[sched[2]], m[sched[3]], r16, r8);
        g8(&mut v, 2, 6, 10, 14, m[sched[4]], m[sched[5]], r16, r8);
        g8(&mut v, 3, 7, 11, 15, m[sched[6]], m[sched[7]], r16, r8);
        g8(&mut v, 0, 5, 10, 15, m[sched[8]], m[sched[9]], r16, r8);
        g8(&mut v, 1, 6, 11, 12, m[sched[10]], m[sched[11]], r16, r8);
        g8(&mut v, 2, 7, 8, 13, m[sched[12]], m[sched[13]], r16, r8);
        g8(&mut v, 3, 4, 9, 14, m[sched[14]], m[sched[15]], r16, r8);
    }

    for i in 0..8 {
        cv[i] = _mm256_xor_si256(v[i], v[i + 8]);
    }
}

#[target_feature(enable = "avx2")]
#[inline]
unsafe fn iv_vecs() -> [__m256i; 8] {
    [
        _mm256_set1_epi32(BLAKE3_IV[0] as i32),
        _mm256_set1_epi32(BLAKE3_IV[1] as i32),
        _mm256_set1_epi32(BLAKE3_IV[2] as i32),
        _mm256_set1_epi32(BLAKE3_IV[3] as i32),
        _mm256_set1_epi32(BLAKE3_IV[4] as i32),
        _mm256_set1_epi32(BLAKE3_IV[5] as i32),
        _mm256_set1_epi32(BLAKE3_IV[6] as i32),
        _mm256_set1_epi32(BLAKE3_IV[7] as i32),
    ]
}

#[target_feature(enable = "avx2")]
#[inline]
unsafe fn store_digests8(cv: [__m256i; 8], out: &mut [[u8; 32]; 8]) {
    let rows = transpose8x8_vecs(cv);
    for i in 0..8 {
        _mm256_storeu_si256(out[i].as_mut_ptr() as *mut __m256i, rows[i]);
    }
}

/// Hashes 8 independent 1,080-byte (`135 * 8 B`) rows in parallel using 8-way AVX2 BLAKE3.
///
/// `rows` is a contiguous fixed-size array of `8 * 1080 = 8,640` bytes (`row k` at
/// `k * 1080 .. (k+1) * 1080`). Produces bit-for-bit identical digests to
/// `blake3::hash(&rows[k*1080..(k+1)*1080])`.
///
/// # Safety
/// Caller must ensure AVX2 is supported on the running CPU (`is_x86_feature_detected!("avx2")`).
#[target_feature(enable = "avx2")]
pub unsafe fn hash8_1080_avx2(rows: &[u8; 8 * 1080], out: &mut [[u8; 32]; 8]) {
    let base = rows.as_ptr();
    let row_ptrs = [
        base,
        base.add(1080),
        base.add(2 * 1080),
        base.add(3 * 1080),
        base.add(4 * 1080),
        base.add(5 * 1080),
        base.add(6 * 1080),
        base.add(7 * 1080),
    ];

    // 1. Chunk 0: 16 full 64-byte blocks (bytes 0..1024), counter = 0.
    let mut cv0 = iv_vecs();
    for blk in 0..16usize {
        let off = blk * 64;
        let ptrs = [
            row_ptrs[0].add(off),
            row_ptrs[1].add(off),
            row_ptrs[2].add(off),
            row_ptrs[3].add(off),
            row_ptrs[4].add(off),
            row_ptrs[5].add(off),
            row_ptrs[6].add(off),
            row_ptrs[7].add(off),
        ];
        let m = load_msg8_block64(&ptrs);
        let flags = if blk == 0 {
            CHUNK_START
        } else if blk == 15 {
            CHUNK_END
        } else {
            0
        };
        compress8_in_place(&mut cv0, &m, 0, 64, flags);
    }

    // 2. Chunk 1: 56-byte tail (bytes 1024..1080) zero-padded to 64 bytes, counter = 1.
    let mut tail_blocks = [[0u8; 64]; 8];
    for k in 0..8 {
        std::ptr::copy_nonoverlapping(row_ptrs[k].add(1024), tail_blocks[k].as_mut_ptr(), 56);
    }
    let tail_ptrs = [
        tail_blocks[0].as_ptr(),
        tail_blocks[1].as_ptr(),
        tail_blocks[2].as_ptr(),
        tail_blocks[3].as_ptr(),
        tail_blocks[4].as_ptr(),
        tail_blocks[5].as_ptr(),
        tail_blocks[6].as_ptr(),
        tail_blocks[7].as_ptr(),
    ];
    let m_tail = load_msg8_block64(&tail_ptrs);
    let mut cv1 = iv_vecs();
    compress8_in_place(&mut cv1, &m_tail, 1, 56, CHUNK_START | CHUNK_END);

    // 3. Root parent merge: [cv0 || cv1] is ALREADY in transposed 8-way register layout!
    let m_parent = [
        cv0[0], cv0[1], cv0[2], cv0[3], cv0[4], cv0[5], cv0[6], cv0[7], cv1[0], cv1[1], cv1[2],
        cv1[3], cv1[4], cv1[5], cv1[6], cv1[7],
    ];
    let mut root = iv_vecs();
    compress8_in_place(&mut root, &m_parent, 0, 64, PARENT | ROOT);

    store_digests8(root, out);
}

/// Hashes 8 independent 64-byte inputs in parallel using 8-way AVX2 BLAKE3.
///
/// `blocks` is a contiguous fixed-size array of `8 * 64 = 512` bytes (used for 64-byte
/// `ConstraintCommitment` rows and 64-byte Merkle tree `[left || right]` merges).
///
/// # Safety
/// Caller must ensure AVX2 is supported on the running CPU (`is_x86_feature_detected!("avx2")`).
#[target_feature(enable = "avx2")]
pub unsafe fn hash8_64_avx2(blocks: &[u8; 8 * 64], out: &mut [[u8; 32]; 8]) {
    let base = blocks.as_ptr();
    let ptrs = [
        base,
        base.add(64),
        base.add(128),
        base.add(192),
        base.add(256),
        base.add(320),
        base.add(384),
        base.add(448),
    ];
    let m = load_msg8_block64(&ptrs);
    let mut cv = iv_vecs();
    compress8_in_place(&mut cv, &m, 0, 64, CHUNK_START | CHUNK_END | ROOT);
    store_digests8(cv, out);
}
