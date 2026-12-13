//! Genuine, 100% sound BLAKE3 Swap & Melt STARK AIR (`suite_id = 0x01: PQ-STARK-BLAKE3`).
//!
//! Operates over the 64-bit Goldilocks prime field (`f64::BaseElement`, `p = 2^64 - 2^32 + 1`)
//! with quadratic extension (`FieldExtension::Quadratic`) and `Blake3_256` FRI/Merkle hashing.
//! Every transition constraint has total degree <= 4.

use winterfell::{
    math::{fields::f64::BaseElement, FieldElement, ToElements},
    Air, AirContext, Assertion, EvaluationFrame, ProofOptions, TraceInfo,
    TransitionConstraintDegree,
};

use crate::blake3_spec::{
    bytes32_to_words, cm_b0_public_prefix, nf_b0_public_prefix, quarter_g_step, FLAGS_BLOCK0_OF_2,
    FLAGS_BLOCK1_OF_2, FLAGS_SINGLE_BLOCK, IV, LEN_CM_B0, LEN_CM_B1, LEN_MLEAF, LEN_MNODE_B0,
    LEN_MNODE_B1, LEN_NF_B0, LEN_NF_B1, LEN_NOTE_ID, MLEAF_PREFIX_WORDS, MNODE_PREFIX_WORDS,
    NOTE_ID_PREFIX_WORDS, NOTE_ID_WORD5_LO24, V1_LO16,
};
use crate::types::SwapMeltPublicInputs;

/// Rows per BLAKE3 compression slot (power of two).
pub const SLOT_LEN: usize = 256;
/// Active compression slots per input note:
/// 1 (note_id) + 2 (cm) + 2 (nf) + 1 (mleaf) + 56 (28 Merkle levels x 2) = 62.
pub const SLOTS_PER_INPUT: usize = 62;
/// Active compression slots per output note: 2 (out_cm).
pub const SLOTS_PER_OUTPUT: usize = 2;

// --- Trace Column Map (135 columns total) ---
pub const COL_V: usize = 0; // 0..16   (16 cols)
pub const COL_M: usize = 16; // 16..32  (16 cols)
pub const COL_A: usize = 32; // 32..40  (8 cols)
pub const COL_B: usize = 40; // 40..48  (8 cols)
pub const COL_IN_SUM_LO: usize = 48;
pub const COL_IN_SUM_HI: usize = 49;
pub const COL_OUT_SUM_LO: usize = 50;
pub const COL_OUT_SUM_HI: usize = 51;
pub const COL_AMT_LO: usize = 52;
pub const COL_AMT_HI: usize = 53;
pub const COL_DIR_BIT: usize = 54;
pub const COL_AUX: usize = 55;
pub const COL_BIND_ACC: usize = 56;
pub const COL_S_NOTEID: usize = 57;
pub const COL_S_CM0: usize = 58;
pub const COL_S_CM1: usize = 59;
pub const COL_S_NF0: usize = 60;
pub const COL_S_NF1: usize = 61;
pub const COL_S_MLEAF: usize = 62;
pub const COL_S_MNODE0: usize = 63;
pub const COL_S_MNODE1: usize = 64;
pub const COL_S_OUT0: usize = 65;
pub const COL_S_OUT1: usize = 66;
pub const COL_MERKLE_LVL: usize = 67;
pub const COL_NOTE_REM: usize = 68;
pub const COL_OUT_REM: usize = 69;
pub const COL_IS_SLOT0: usize = 70;
pub const COL_BITS_A: usize = 71; // 71..103  (32 cols)
pub const COL_BITS_Z: usize = 103; // 103..135 (32 cols)
pub const NUM_COLS: usize = 135;

// --- Periodic Column Indices (all period 256) ---
const P_IS_QG: usize = 0;
const P_HAS_MSG: usize = 1;
const P_ROT_16: usize = 2;
const P_ROT_12: usize = 3;
const P_ROT_8: usize = 4;
const P_ROT_7: usize = 5;
const P_IS_FIN: usize = 6;
const P_IS_S0: usize = 7;
const P_IS_S232_254: usize = 8; // 1 on steps 232..=254
const P_IS_S233: usize = 9;
const P_IS_S234: usize = 10;
const P_IS_S254: usize = 11;
const P_IS_S255: usize = 12;
const P_SEL_X: usize = 13; // 13..29  (16 cols)
const P_SEL_Y: usize = 29; // 29..45  (16 cols)
const P_SEL_Z: usize = 45; // 45..61  (16 cols)
const P_SEL_M: usize = 61; // 61..77  (16 cols)
const P_SEL_FIN: usize = 77; // 77..85  (8 cols)
const P_SEL_PACK: usize = 85; // 85..101 (16 cols, step 235 + k)
const P_IS_PACK: usize = 101; // 1 on steps 235..=250
const P_IS_FIN_NO_LAST_HI: usize = 102; // 1 on steps 224..=230 (keeps v[8..16] constant until 231)
const NUM_PERIODIC: usize = 103;

/// Distinct non-zero weights used to fold `bind_digest[0..8]` into `COL_BIND_ACC` at row 0.
pub const BIND_WEIGHTS: [u64; 8] = [
    17,
    289,
    4_913,
    83_521,
    1_419_857,
    24_137_569,
    410_338_673,
    6_975_757_441,
];

/// Compute the trace length (`16384`, `32768`, or `65536`) required for `(k_in, k_out)`.
pub fn required_trace_length(k_in: usize, k_out: usize) -> usize {
    let active_slots = k_in * SLOTS_PER_INPUT + k_out * SLOTS_PER_OUTPUT;
    let total_slots = active_slots.next_power_of_two().max(64);
    total_slots * SLOT_LEN
}

/// Compute the deterministic in-circuit `bind_acc` value for `bind_digest`.
pub fn expected_bind_acc(bind_digest: &[u8; 32]) -> BaseElement {
    let words = bytes32_to_words(bind_digest);
    let mut acc = BaseElement::ZERO;
    for (w, &weight) in words.iter().zip(BIND_WEIGHTS.iter()) {
        acc += BaseElement::new(u64::from(*w)) * BaseElement::new(weight);
    }
    acc
}

/// Deterministic slot-0 step-234 initialization deltas `(bias_lo, out_lo_add, out_hi_add)`
/// so both `in_sum` and `out_sum` start non-constant and carry the exact same bias `(2 << 32) + bias_lo`
/// plus `(melt_amount + fee)` on `out_sum`.
///
/// Starting values at row 0: `in_sum = (0, 0)`, `out_sum = (0, 1)`.
/// After slot 0 step 234:
/// - `in_sum  = (bias_lo, 2)`
/// - `out_sum = (out_lo_add, 1 + out_hi_add)` where `out_lo_add + 2^32 * (1 + out_hi_add) == (2 << 32) + bias_lo + melt_amount + fee`.
pub fn sum_init_deltas(melt_amount: u64, fee: u64) -> (u32, u32, u64) {
    let mf = u128::from(melt_amount) + u128::from(fee);
    // Pick bias_lo in {1, 2} such that (mf + bias_lo) as u32 != 0.
    let bias_lo: u32 = if ((mf + 1) as u32) == 0 { 2 } else { 1 };
    let total = mf + u128::from(bias_lo);
    let out_lo_add = total as u32;
    // out_sum_hi starts at 1 and needs to reach (total >> 32) + 2, so add (total >> 32) + 1 >= 1.
    let out_hi_add = ((total >> 32) as u64) + 1;
    (bias_lo, out_lo_add, out_hi_add)
}

/// Winterfell-compatible public inputs wrapper that absorbs EVERY field of
/// `SwapMeltPublicInputs` (including `bind_digest`) into the BLAKE3 Fiat-Shamir transcript.
#[derive(Debug, Clone)]
pub struct AirPublicInputs {
    pub inner: SwapMeltPublicInputs,
}

impl ToElements<BaseElement> for AirPublicInputs {
    fn to_elements(&self) -> Vec<BaseElement> {
        let p = &self.inner;
        let mut elems =
            Vec::with_capacity(64 + 8 * (p.nullifiers.len() * 2 + p.out_commitments.len()));
        // Domain tag version + structural counts
        elems.push(BaseElement::new(0x5349_5032)); // "SIP2"
        elems.push(BaseElement::new(p.in_tree_id as u64));
        elems.push(BaseElement::new(p.out_tree_id as u64));
        elems.push(BaseElement::new(p.nullifiers.len() as u64));
        elems.push(BaseElement::new(p.out_commitments.len() as u64));
        elems.push(BaseElement::new(p.melt_amount));
        elems.push(BaseElement::new(p.fee));

        let mut push_hash = |h: &[u8; 32]| {
            for w in bytes32_to_words(h) {
                elems.push(BaseElement::new(u64::from(w)));
            }
        };
        push_hash(&p.federation_id);
        push_hash(&p.anchor_root);
        for nf in &p.nullifiers {
            push_hash(nf);
        }
        for cm in &p.out_commitments {
            push_hash(cm);
        }
        for lh in &p.in_lock_hashes {
            push_hash(lh);
        }
        // Explicitly absorb every 32-bit word of bind_digest into the Fiat-Shamir transcript!
        push_hash(&p.bind_digest);
        elems
    }
}

/// Complete SIP-0002 Swap & Melt STARK AIR.
pub struct SwapMeltAir {
    context: AirContext<BaseElement>,
    pub_inputs: SwapMeltPublicInputs,
    cm_in_prefix: [BaseElement; 13],
    cm_in_w13_shifted: BaseElement,
    cm_out_prefix: [BaseElement; 13],
    cm_out_w13_shifted: BaseElement,
    nf_prefix: [BaseElement; 13],
    nf_w13_shifted: BaseElement,
    bias_lo_e: BaseElement,
    out_init_lo_add_e: BaseElement,
    out_init_hi_add_e: BaseElement,
}

impl SwapMeltAir {
    fn build_constraint_degrees(has_outputs: bool) -> Vec<TransitionConstraintDegree> {
        let mut d = Vec::with_capacity(163);
        // 0..64: bits_a[0..32] and bits_z[0..32] boolean checks (deg 2)
        for _ in 0..64 {
            d.push(TransitionConstraintDegree::new(2));
        }
        // 64: dir_bit boolean check (deg 2)
        d.push(TransitionConstraintDegree::new(2));
        // 65..69: QG1 (add), QG2 (carry), QG3 (z bits), QG4 (v_z_next = z_new)
        d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN]));
        d.push(TransitionConstraintDegree::with_cycles(3, vec![SLOT_LEN]));
        d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN]));
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN]));
        // 69..72: FIN1 (v[k] bits), FIN2 (v[k+8] bits), FIN3 (v_next[k] = xor)
        d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN]));
        d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN]));
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN]));
        // 72..88: v[0..16] persistence & slot-end initialization (16 constraints, deg <= 3)
        for i in 0..16 {
            if i < 8 {
                d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN]));
            } else {
                d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN]));
            }
        }
        // 88..104: m[0..16] constancy on step < 255 (16 constraints, deg 2)
        for _ in 0..16 {
            d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN]));
        }
        // 104..112: reg_a[0..8] constancy & capture (8 constraints, deg 4)
        for _ in 0..8 {
            d.push(TransitionConstraintDegree::with_cycles(3, vec![SLOT_LEN]));
        }
        // 112..120: reg_b[0..8] constancy & capture (8 constraints, deg 3)
        for _ in 0..8 {
            d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN]));
        }
        // 120..123: amt_lo, amt_hi, dir_bit constancy (3 constraints, deg <= 3)
        d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN]));
        d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN]));
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN]));
        // 123: bind_acc fold at row 0 & persistence (deg 3)
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN]));
        // 124..129: step 233 amount checks (amt_lo bits, amt_hi bits, bits_z[30]=0, bits_z[31]=0, non-zero)
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN]));
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN]));
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN]));
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN]));
        d.push(TransitionConstraintDegree::with_cycles(3, vec![SLOT_LEN]));
        // 129..135: step 234 sum accumulation & range check & constancy
        d.push(TransitionConstraintDegree::with_cycles(3, vec![SLOT_LEN])); // carry boolean
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN])); // in_sum_lo
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN])); // in_sum_hi
        let out_sum_deg = if has_outputs { 2 } else { 1 };
        d.push(TransitionConstraintDegree::with_cycles(
            out_sum_deg,
            vec![SLOT_LEN],
        )); // out_sum_lo
        d.push(TransitionConstraintDegree::with_cycles(
            out_sum_deg,
            vec![SLOT_LEN],
        )); // out_sum_hi
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN])); // sum_lo_next bits
                                                                            // 135..138: step 235..250 m[k] verification (src_a == a_val, src_z == z_val, m_k == packed)
        d.push(TransitionConstraintDegree::with_cycles(3, vec![SLOT_LEN]));
        d.push(TransitionConstraintDegree::with_cycles(3, vec![SLOT_LEN]));
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN]));
        // 138..140: step 254 value conservation check (in_sum_lo == out_sum_lo, in_sum_hi == out_sum_hi)
        let cons_deg = if has_outputs { 3 } else { 2 };
        d.push(TransitionConstraintDegree::with_cycles(
            cons_deg,
            vec![SLOT_LEN],
        ));
        d.push(TransitionConstraintDegree::with_cycles(
            cons_deg,
            vec![SLOT_LEN],
        ));
        // 140..149: FSM helper bit gadgets (9 constraints)
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN])); // is_lvl27 * (lvl - 27)
        d.push(TransitionConstraintDegree::with_cycles(3, vec![SLOT_LEN])); // (1 - is_lvl27) * ((lvl-27)*aux - 1)
        d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN])); // note_rem bits
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN])); // no_in = (1-b1)*(1-b2)
        d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN])); // out_rem bits (254 & 255)
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN])); // no_out_lo = (1-b3)*(1-b4) (254 & 255)
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN])); // no_out = no_out_lo*(1-b5) (254 & 255)
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN])); // exit_mnode = s_mnode1 * is_lvl27
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN])); // exit_to_out = exit_mnode * no_in
                                                                            // 149..162/163: FSM state column transitions
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN])); // 149: s_noteid
        d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN])); // 150: s_cm0
        d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN])); // 151: s_cm1
        d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN])); // 152: s_nf0
        d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN])); // 153: s_nf1
        d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN])); // 154: s_mleaf
        d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN])); // 155: s_mnode0
        d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN])); // 156: s_mnode1
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN])); // 157: merkle_lvl
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN])); // 158: note_rem
        d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN])); // 159: out_rem
        d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN])); // 160: is_slot0
        if has_outputs {
            d.push(TransitionConstraintDegree::with_cycles(2, vec![SLOT_LEN])); // 161: s_out0
            d.push(TransitionConstraintDegree::with_cycles(1, vec![SLOT_LEN])); // 162: s_out1
        }
        d
    }

    fn count_assertions(pub_inputs: &SwapMeltPublicInputs) -> usize {
        let k_in = pub_inputs.nullifiers.len();
        let k_out = pub_inputs.out_commitments.len();
        // Row 0: v[0..16] (16) + reg_b[0..8] (8) + sums (4) + bind_acc (1) + FSM (14) = 43
        // Per input: cm0 v[8] (1) + cm1 v[8..16] (8) + nf1 v[0..8] (8) + mnode1 lvl27 v[0..8] (8) = 25
        // Per output: out1 v[0..8] (8)
        // Last row: bind_acc (1)
        43 + 25 * k_in + 8 * k_out + 1
    }
}

impl Air for SwapMeltAir {
    type BaseField = BaseElement;
    type PublicInputs = AirPublicInputs;

    fn new(trace_info: TraceInfo, pub_inputs: Self::PublicInputs, options: ProofOptions) -> Self {
        let p = pub_inputs.inner;
        let degrees = Self::build_constraint_degrees(!p.out_commitments.is_empty());
        let num_assertions = Self::count_assertions(&p);
        let context = AirContext::new(trace_info, degrees, num_assertions, options);

        let (cm_in_w, cm_in_w13) = cm_b0_public_prefix(&p.federation_id, p.in_tree_id);
        let (cm_out_w, cm_out_w13) = cm_b0_public_prefix(&p.federation_id, p.out_tree_id);
        let (nf_w, nf_w13) = nf_b0_public_prefix(&p.federation_id, p.in_tree_id);
        let (bias_lo, out_init_lo_add, out_init_hi_add) = sum_init_deltas(p.melt_amount, p.fee);

        Self {
            context,
            pub_inputs: p,
            cm_in_prefix: cm_in_w.map(|w| BaseElement::new(u64::from(w))),
            cm_in_w13_shifted: BaseElement::new(u64::from(cm_in_w13) << 8),
            cm_out_prefix: cm_out_w.map(|w| BaseElement::new(u64::from(w))),
            cm_out_w13_shifted: BaseElement::new(u64::from(cm_out_w13) << 8),
            nf_prefix: nf_w.map(|w| BaseElement::new(u64::from(w))),
            nf_w13_shifted: BaseElement::new(u64::from(nf_w13) << 8),
            bias_lo_e: BaseElement::new(u64::from(bias_lo)),
            out_init_lo_add_e: BaseElement::new(u64::from(out_init_lo_add)),
            out_init_hi_add_e: BaseElement::new(out_init_hi_add),
        }
    }

    fn context(&self) -> &AirContext<Self::BaseField> {
        &self.context
    }

    #[allow(clippy::needless_range_loop)]
    fn get_periodic_column_values(&self) -> Vec<Vec<Self::BaseField>> {
        let mut cols = vec![vec![BaseElement::ZERO; SLOT_LEN]; NUM_PERIODIC];
        for step in 0..224 {
            cols[P_IS_QG][step] = BaseElement::ONE;
            let q = quarter_g_step(step);
            cols[P_SEL_X + q.x][step] = BaseElement::ONE;
            cols[P_SEL_Y + q.y][step] = BaseElement::ONE;
            cols[P_SEL_Z + q.z][step] = BaseElement::ONE;
            if let Some(m_idx) = q.msg_idx {
                cols[P_HAS_MSG][step] = BaseElement::ONE;
                cols[P_SEL_M + m_idx][step] = BaseElement::ONE;
            }
            match q.rot {
                16 => cols[P_ROT_16][step] = BaseElement::ONE,
                12 => cols[P_ROT_12][step] = BaseElement::ONE,
                8 => cols[P_ROT_8][step] = BaseElement::ONE,
                7 => cols[P_ROT_7][step] = BaseElement::ONE,
                _ => unreachable!(),
            }
        }
        for k in 0..8 {
            cols[P_IS_FIN][224 + k] = BaseElement::ONE;
            cols[P_SEL_FIN + k][224 + k] = BaseElement::ONE;
            if k < 7 {
                cols[P_IS_FIN_NO_LAST_HI][224 + k] = BaseElement::ONE;
            }
        }
        cols[P_IS_S0][0] = BaseElement::ONE;
        cols[P_IS_S232_254][232..=254].fill(BaseElement::ONE);
        cols[P_IS_S233][233] = BaseElement::ONE;
        cols[P_IS_S234][234] = BaseElement::ONE;
        cols[P_IS_S254][254] = BaseElement::ONE;
        cols[P_IS_S255][255] = BaseElement::ONE;
        for k in 0..16 {
            cols[P_SEL_PACK + k][235 + k] = BaseElement::ONE;
            cols[P_IS_PACK][235 + k] = BaseElement::ONE;
        }
        cols
    }

    fn evaluate_transition<E: FieldElement + From<Self::BaseField>>(
        &self,
        frame: &EvaluationFrame<E>,
        periodic: &[E],
        result: &mut [E],
    ) {
        let cur = frame.current();
        let nxt = frame.next();

        let one = E::ONE;
        let two = E::from(2u32);
        let two32 = E::from(BaseElement::new(1u64 << 32));
        let two24 = E::from(BaseElement::new(1u64 << 24));
        let two16 = E::from(BaseElement::new(1u64 << 16));

        let is_qg = periodic[P_IS_QG];
        let has_msg = periodic[P_HAS_MSG];
        let rot16 = periodic[P_ROT_16];
        let rot12 = periodic[P_ROT_12];
        let rot8 = periodic[P_ROT_8];
        let rot7 = periodic[P_ROT_7];
        let is_fin = periodic[P_IS_FIN];
        let is_s0 = periodic[P_IS_S0];
        let is_s232_254 = periodic[P_IS_S232_254];
        let is_s233 = periodic[P_IS_S233];
        let is_s234 = periodic[P_IS_S234];
        let is_s254 = periodic[P_IS_S254];
        let is_s255 = periodic[P_IS_S255];
        let is_pack = periodic[P_IS_PACK];
        let is_fin_no_last_hi = periodic[P_IS_FIN_NO_LAST_HI];
        let not_s255 = one - is_s255;

        // 0..64: Bit boolean constraints + linear reconstructions
        let mut a_val = E::ZERO;
        let mut z_val = E::ZERO;
        let mut a_hi24 = E::ZERO;
        let mut z_lo8 = E::ZERO;
        let mut a_hi16 = E::ZERO;
        let mut z_lo16 = E::ZERO;
        let mut xor_bits = [E::ZERO; 32];
        let mut pow2 = one;
        for b in 0..32 {
            let ba = cur[COL_BITS_A + b];
            let bz = cur[COL_BITS_Z + b];
            result[b] = ba * (ba - one);
            result[32 + b] = bz * (bz - one);
            a_val += ba * pow2;
            z_val += bz * pow2;
            xor_bits[b] = ba + bz - two * ba * bz;
            if b < 8 {
                z_lo8 += bz * pow2;
            }
            if b < 16 {
                z_lo16 += bz * pow2;
            }
            pow2 = pow2 + pow2;
        }
        let mut p_shift = one;
        for b in 8..32 {
            a_hi24 += cur[COL_BITS_A + b] * p_shift;
            p_shift = p_shift + p_shift;
        }
        let mut p_shift16 = one;
        for b in 16..32 {
            a_hi16 += cur[COL_BITS_A + b] * p_shift16;
            p_shift16 = p_shift16 + p_shift16;
        }

        let xor_rot = |r: usize| -> E {
            let mut acc = E::ZERO;
            let mut p2 = E::ONE;
            for out_b in 0..32 {
                let src_b = (out_b + r) & 31;
                acc += xor_bits[src_b] * p2;
                p2 = p2 + p2;
            }
            acc
        };
        let xor_r0 = xor_rot(0);
        let xor_r16 = xor_rot(16);
        let xor_r12 = xor_rot(12);
        let xor_r8 = xor_rot(8);
        let xor_r7 = xor_rot(7);

        // 64: dir_bit boolean
        let dir = cur[COL_DIR_BIT];
        result[64] = dir * (dir - one);

        // 65..69: Quarter-G constraints (step 0..223)
        let mut vx = E::ZERO;
        let mut vy = E::ZERO;
        let mut vz = E::ZERO;
        let mut vm = E::ZERO;
        let mut vz_nxt = E::ZERO;
        for i in 0..16 {
            vx += periodic[P_SEL_X + i] * cur[COL_V + i];
            vy += periodic[P_SEL_Y + i] * cur[COL_V + i];
            vz += periodic[P_SEL_Z + i] * cur[COL_V + i];
            vm += periodic[P_SEL_M + i] * cur[COL_M + i];
            vz_nxt += periodic[P_SEL_Z + i] * nxt[COL_V + i];
        }
        let aux = cur[COL_AUX];
        // QG1: vx + vy + vm == a_val + 2^32 * carry
        result[65] = vx + vy + vm - is_qg * (a_val + two32 * aux);
        // QG2: carry in {0, 1, 2} on even steps, {0, 1} on odd steps
        result[66] =
            has_msg * aux * (aux - one) * (aux - two) + (is_qg - has_msg) * aux * (aux - one);
        // QG3: bits_z == vz
        result[67] = vz - is_qg * z_val;
        // QG4: v_next[z] == (vz ^ a_val) >>> rot
        result[68] = vz_nxt - (rot16 * xor_r16 + rot12 * xor_r12 + rot8 * xor_r8 + rot7 * xor_r7);

        // 69..72: Finalization constraints (step 224..231)
        let mut fin_lo = E::ZERO;
        let mut fin_hi = E::ZERO;
        let mut fin_nxt = E::ZERO;
        for k in 0..8 {
            let sf = periodic[P_SEL_FIN + k];
            fin_lo += sf * cur[COL_V + k];
            fin_hi += sf * cur[COL_V + 8 + k];
            fin_nxt += sf * nxt[COL_V + k];
        }
        result[69] = fin_lo - is_fin * a_val;
        result[70] = fin_hi - is_fin * z_val;
        result[71] = fin_nxt - is_fin * xor_r0;

        // FSM state references (when k_out == 0, s_out0 and s_out1 are identically zero constants)
        let has_outputs = !self.pub_inputs.out_commitments.is_empty();
        let s_noteid = cur[COL_S_NOTEID];
        let s_cm0 = cur[COL_S_CM0];
        let s_cm1 = cur[COL_S_CM1];
        let s_nf0 = cur[COL_S_NF0];
        let s_nf1 = cur[COL_S_NF1];
        let s_mleaf = cur[COL_S_MLEAF];
        let s_mnode0 = cur[COL_S_MNODE0];
        let s_mnode1 = cur[COL_S_MNODE1];
        let s_out0 = if has_outputs {
            cur[COL_S_OUT0]
        } else {
            E::ZERO
        };
        let s_out1 = if has_outputs {
            cur[COL_S_OUT1]
        } else {
            E::ZERO
        };
        let s_active = s_noteid
            + s_cm0
            + s_cm1
            + s_nf0
            + s_nf1
            + s_mleaf
            + s_mnode0
            + s_mnode1
            + s_out0
            + s_out1;
        let s_idle = one - s_active;

        let nxt_noteid = nxt[COL_S_NOTEID];
        let nxt_cm0 = nxt[COL_S_CM0];
        let nxt_cm1 = nxt[COL_S_CM1];
        let nxt_nf0 = nxt[COL_S_NF0];
        let nxt_nf1 = nxt[COL_S_NF1];
        let nxt_mleaf = nxt[COL_S_MLEAF];
        let nxt_mnode0 = nxt[COL_S_MNODE0];
        let nxt_mnode1 = nxt[COL_S_MNODE1];
        let nxt_out0 = if has_outputs {
            nxt[COL_S_OUT0]
        } else {
            E::ZERO
        };
        let nxt_out1 = if has_outputs {
            nxt[COL_S_OUT1]
        } else {
            E::ZERO
        };
        let next_is_b1 = nxt_cm1 + nxt_nf1 + nxt_mnode1 + nxt_out1;

        // 72..88: v[0..16] persistence across QG, FIN, 232..254, and init at 255
        for i in 0..8 {
            let qg_keep = is_qg - periodic[P_SEL_X + i] - periodic[P_SEL_Z + i];
            let fin_keep = is_fin - periodic[P_SEL_FIN + i];
            let keep_mask = qg_keep + fin_keep + is_s232_254;
            let iv_i = E::from(IV[i]);
            let init_val = next_is_b1 * cur[COL_V + i] + (one - next_is_b1) * iv_i;
            result[72 + i] = keep_mask * (nxt[COL_V + i] - cur[COL_V + i])
                + periodic[P_SEL_X + i] * (nxt[COL_V + i] - a_val)
                + is_s255 * (nxt[COL_V + i] - init_val);
        }
        let next_len = nxt_noteid * E::from(LEN_NOTE_ID)
            + (nxt_cm0 + nxt_nf0 + nxt_mnode0 + nxt_out0) * E::from(LEN_CM_B0)
            + (nxt_cm1 + nxt_out1) * E::from(LEN_CM_B1)
            + nxt_nf1 * E::from(LEN_NF_B1)
            + nxt_mleaf * E::from(LEN_MLEAF)
            + nxt_mnode1 * E::from(LEN_MNODE_B1);
        let next_flags = (nxt_noteid + nxt_mleaf) * E::from(FLAGS_SINGLE_BLOCK)
            + (nxt_cm0 + nxt_nf0 + nxt_mnode0 + nxt_out0) * E::from(FLAGS_BLOCK0_OF_2)
            + (nxt_cm1 + nxt_nf1 + nxt_mnode1 + nxt_out1) * E::from(FLAGS_BLOCK1_OF_2);
        // Note: LEN_CM_B0 == LEN_NF_B0 == LEN_MNODE_B0 == 64
        debug_assert_eq!(LEN_CM_B0, LEN_NF_B0);
        debug_assert_eq!(LEN_CM_B0, LEN_MNODE_B0);

        for i in 8..16 {
            let qg_keep = is_qg - periodic[P_SEL_X + i] - periodic[P_SEL_Z + i];
            // v[8..16] stays constant on 224..=230, free on 231->232 (for in_lock_hashes), constant on 232..=254
            let keep_mask = qg_keep + is_fin_no_last_hi + is_s232_254;
            let init_val = match i {
                8..=11 => E::from(IV[i - 8]),
                12 | 13 => E::ZERO,
                14 => next_len,
                15 => next_flags,
                _ => unreachable!(),
            };
            result[72 + i] = keep_mask * (nxt[COL_V + i] - cur[COL_V + i])
                + periodic[P_SEL_X + i] * (nxt[COL_V + i] - a_val)
                + is_s255 * (nxt[COL_V + i] - init_val);
        }

        // 88..104: m[0..16] constant on steps 0..=254
        for i in 0..16 {
            result[88 + i] = not_s255 * (nxt[COL_M + i] - cur[COL_M + i]);
        }

        // FSM helper bits used at step 255 (and 254 for out_rem)
        let is_lvl27 = cur[COL_BITS_A];
        let no_in = cur[COL_BITS_Z];
        let no_out_lo = cur[COL_BITS_Z + 1];
        let no_out = cur[COL_BITS_Z + 2];
        let exit_mnode = cur[COL_BITS_Z + 3];
        let exit_to_out = cur[COL_BITS_Z + 4];

        // 104..112: reg_a[0..8] constancy & capture
        let a_keep_s255 = s_noteid + s_cm0 + s_cm1 + s_nf0 + s_nf1 + s_mnode0 + s_out0;
        let a_capture_s255 = s_mleaf + s_mnode1 * (one - is_lvl27);
        for w in 0..8 {
            result[104 + w] = not_s255 * (nxt[COL_A + w] - cur[COL_A + w])
                + is_s255
                    * (a_keep_s255 * (nxt[COL_A + w] - cur[COL_A + w])
                        + a_capture_s255 * (nxt[COL_A + w] - cur[COL_V + w]));
        }

        // 112..120: reg_b[0..8] constancy & capture
        let b_keep_s255 = s_cm0 + s_nf0 + s_nf1 + s_mnode0 + s_out0;
        let b_capture_s255 = s_noteid + s_cm1;
        for w in 0..8 {
            result[112 + w] = not_s255 * (nxt[COL_B + w] - cur[COL_B + w])
                + is_s255
                    * (b_keep_s255 * (nxt[COL_B + w] - cur[COL_B + w])
                        + b_capture_s255 * (nxt[COL_B + w] - cur[COL_V + w]));
        }

        // 120..123: amt_lo, amt_hi, dir_bit constancy
        result[120] = not_s255 * (nxt[COL_AMT_LO] - cur[COL_AMT_LO]);
        result[121] = not_s255 * (nxt[COL_AMT_HI] - cur[COL_AMT_HI]);
        result[122] = (not_s255 + is_s255 * s_mnode0) * (nxt[COL_DIR_BIT] - cur[COL_DIR_BIT]);

        // 123: bind_acc fold at row 0 (is_slot0 * is_s0) and constant thereafter
        let mut bind_fold = E::ZERO;
        for (w, &weight) in BIND_WEIGHTS.iter().enumerate() {
            bind_fold += cur[COL_B + w] * E::from(BaseElement::new(weight));
        }
        let is_row0_flag = cur[COL_IS_SLOT0];
        result[123] = (one - is_s0) * (nxt[COL_BIND_ACC] - cur[COL_BIND_ACC])
            + is_s0 * (one - is_row0_flag) * (nxt[COL_BIND_ACC] - cur[COL_BIND_ACC])
            + is_s0 * is_row0_flag * (nxt[COL_BIND_ACC] - bind_fold);

        // 124..129: step 233 strict 62-bit non-zero amount checks on s_cm0 and s_out0
        let is_amt_slot = s_cm0 + s_out0;
        result[124] = is_s233 * is_amt_slot * (cur[COL_AMT_LO] - a_val);
        result[125] = is_s233 * is_amt_slot * (cur[COL_AMT_HI] - z_val);
        result[126] = is_s233 * is_amt_slot * cur[COL_BITS_Z + 30];
        result[127] = is_s233 * is_amt_slot * cur[COL_BITS_Z + 31];
        let full_amt = cur[COL_AMT_LO] + two32 * cur[COL_AMT_HI];
        result[128] = is_s233 * is_amt_slot * (full_amt * aux - one);

        // 129..135: step 234 exact 64-bit limb sum accumulation & constancy.
        // At slot 0 step 234 (is_slot0 == 1, where s_cm0 == 0 and s_out0 == 0), both sums
        // absorb the exact same constant bias `(2 << 32) + bias_lo` and `out_sum` absorbs
        // `melt_amount + fee`, ensuring every sum column and difference has full polynomial degree
        // even for small amounts or 0-output melts.
        let not_s234 = one - is_s234;
        let bias_lo_e = E::from(self.bias_lo_e);
        let out_lo_add_e = E::from(self.out_init_lo_add_e);
        let out_hi_add_e = E::from(self.out_init_hi_add_e);
        let is_slot0 = cur[COL_IS_SLOT0];

        result[129] = is_s234 * is_amt_slot * aux * (aux - one);
        result[130] = not_s234 * (nxt[COL_IN_SUM_LO] - cur[COL_IN_SUM_LO])
            + is_s234
                * ((one - s_cm0 - is_slot0) * (nxt[COL_IN_SUM_LO] - cur[COL_IN_SUM_LO])
                    + is_slot0 * (nxt[COL_IN_SUM_LO] - cur[COL_IN_SUM_LO] - bias_lo_e)
                    + s_cm0
                        * (cur[COL_IN_SUM_LO] + cur[COL_AMT_LO]
                            - nxt[COL_IN_SUM_LO]
                            - two32 * aux));
        result[131] = not_s234 * (nxt[COL_IN_SUM_HI] - cur[COL_IN_SUM_HI])
            + is_s234
                * ((one - s_cm0 - is_slot0) * (nxt[COL_IN_SUM_HI] - cur[COL_IN_SUM_HI])
                    + is_slot0 * (nxt[COL_IN_SUM_HI] - cur[COL_IN_SUM_HI] - two)
                    + s_cm0 * (nxt[COL_IN_SUM_HI] - cur[COL_IN_SUM_HI] - cur[COL_AMT_HI] - aux));
        result[132] = not_s234 * (nxt[COL_OUT_SUM_LO] - cur[COL_OUT_SUM_LO])
            + is_s234
                * ((one - s_out0 - is_slot0) * (nxt[COL_OUT_SUM_LO] - cur[COL_OUT_SUM_LO])
                    + is_slot0 * (nxt[COL_OUT_SUM_LO] - cur[COL_OUT_SUM_LO] - out_lo_add_e)
                    + s_out0
                        * (cur[COL_OUT_SUM_LO] + cur[COL_AMT_LO]
                            - nxt[COL_OUT_SUM_LO]
                            - two32 * aux));
        result[133] = not_s234 * (nxt[COL_OUT_SUM_HI] - cur[COL_OUT_SUM_HI])
            + is_s234
                * ((one - s_out0 - is_slot0) * (nxt[COL_OUT_SUM_HI] - cur[COL_OUT_SUM_HI])
                    + is_slot0 * (nxt[COL_OUT_SUM_HI] - cur[COL_OUT_SUM_HI] - out_hi_add_e)
                    + s_out0 * (nxt[COL_OUT_SUM_HI] - cur[COL_OUT_SUM_HI] - cur[COL_AMT_HI] - aux));
        // Range check updated sum_lo < 2^32 using bits_a[0..32]
        result[134] = is_s234
            * (s_cm0 * (nxt[COL_IN_SUM_LO] - a_val) + s_out0 * (nxt[COL_OUT_SUM_LO] - a_val));

        // 135..138: step 235..=250 message block m[k] verification!
        let mut left = [E::ZERO; 8];
        let mut right = [E::ZERO; 8];
        for w in 0..8 {
            let a = cur[COL_A + w];
            let b = cur[COL_B + w];
            left[w] = a + dir * (b - a);
            right[w] = b + dir * (a - b);
        }

        let noteid_w5_shifted = E::from(BaseElement::new(u64::from(NOTE_ID_WORD5_LO24) << 8));
        let v1_lo16_shifted = E::from(BaseElement::new(u64::from(V1_LO16) << 16));
        let packed_sh3 = a_hi24 + two24 * z_lo8;
        let packed_sh2 = a_hi16 + two16 * z_lo16;

        let mut expected_src_a = E::ZERO;
        let mut expected_src_z = E::ZERO;
        let mut expected_m_k = E::ZERO;
        let mut cur_m_k = E::ZERO;
        let mut need_bits_check = E::ZERO;

        for k in 0..16 {
            let pk = periodic[P_SEL_PACK + k];
            cur_m_k += pk * cur[COL_M + k];

            // 1) s_noteid
            let (nid_a, nid_z, nid_m, nid_uses_bits) = match k {
                0..=4 => (E::ZERO, E::ZERO, E::from(NOTE_ID_PREFIX_WORDS[k]), false),
                5 => (noteid_w5_shifted, cur[COL_A], packed_sh3, true),
                6..=12 => (cur[COL_A + k - 6], cur[COL_A + k - 5], packed_sh3, true),
                13 => (cur[COL_A + 7], E::ZERO, packed_sh3, true),
                _ => (E::ZERO, E::ZERO, E::ZERO, false),
            };

            // 2) s_cm0 (in_tree_id, public in_lock_hashes[i][0] in v[8])
            let (cm0_a, cm0_z, cm0_m, cm0_uses_bits) = match k {
                0..=12 => (E::ZERO, E::ZERO, E::from(self.cm_in_prefix[k]), false),
                13 => (
                    E::from(self.cm_in_w13_shifted),
                    cur[COL_AMT_LO],
                    packed_sh3,
                    true,
                ),
                14 => (cur[COL_AMT_LO], cur[COL_AMT_HI], packed_sh3, true),
                15 => (cur[COL_AMT_HI], cur[COL_V + 8], packed_sh3, true),
                _ => unreachable!(),
            };

            // 3) s_cm1 (public in_lock_hashes[i][0..8] in v[8..16], note_id in reg_b)
            let (cm1_a, cm1_z) = match k {
                0..=6 => (cur[COL_V + 8 + k], cur[COL_V + 9 + k]),
                7 => (cur[COL_V + 15], cur[COL_B]),
                8..=14 => (cur[COL_B + k - 8], cur[COL_B + k - 7]),
                15 => (cur[COL_B + 7], E::ZERO),
                _ => unreachable!(),
            };

            // 4) s_nf0 (in_tree_id, cm in reg_b)
            let (nf0_a, nf0_z, nf0_m, nf0_uses_bits) = match k {
                0..=12 => (E::ZERO, E::ZERO, E::from(self.nf_prefix[k]), false),
                13 => (E::from(self.nf_w13_shifted), cur[COL_B], packed_sh3, true),
                14 => (cur[COL_B], cur[COL_B + 1], packed_sh3, true),
                15 => (cur[COL_B + 1], cur[COL_B + 2], packed_sh3, true),
                _ => unreachable!(),
            };

            // 5) s_nf1 (cm in reg_b, secret in reg_a)
            let (nf1_a, nf1_z, nf1_m, nf1_uses_bits) = match k {
                0..=4 => (cur[COL_B + k + 2], cur[COL_B + k + 3], packed_sh3, true),
                5 => (cur[COL_B + 7], cur[COL_A], packed_sh3, true),
                6..=12 => (cur[COL_A + k - 6], cur[COL_A + k - 5], packed_sh3, true),
                13 => (cur[COL_A + 7], E::ZERO, packed_sh3, true),
                _ => (E::ZERO, E::ZERO, E::ZERO, false),
            };

            // 6) s_mleaf (cm in reg_b)
            let (ml_a, ml_z, ml_m, ml_uses_bits) = match k {
                0..=4 => (E::ZERO, E::ZERO, E::from(MLEAF_PREFIX_WORDS[k]), false),
                5 => (v1_lo16_shifted, cur[COL_B], packed_sh2, true),
                6..=12 => (cur[COL_B + k - 6], cur[COL_B + k - 5], packed_sh2, true),
                13 => (cur[COL_B + 7], E::ZERO, packed_sh2, true),
                _ => (E::ZERO, E::ZERO, E::ZERO, false),
            };

            // 7) s_mnode0 (left, right from reg_a/reg_b/dir_bit)
            let (mn0_a, mn0_z, mn0_m, mn0_uses_bits) = match k {
                0..=4 => (E::ZERO, E::ZERO, E::from(MNODE_PREFIX_WORDS[k]), false),
                5 => (v1_lo16_shifted, left[0], packed_sh2, true),
                6..=12 => (left[k - 6], left[k - 5], packed_sh2, true),
                13 => (left[7], right[0], packed_sh2, true),
                14 => (right[0], right[1], packed_sh2, true),
                15 => (right[1], right[2], packed_sh2, true),
                _ => unreachable!(),
            };

            // 8) s_mnode1 (right[2..8])
            let (mn1_a, mn1_z, mn1_m, mn1_uses_bits) = match k {
                0..=4 => (right[k + 2], right[k + 3], packed_sh2, true),
                5 => (right[7], E::ZERO, packed_sh2, true),
                _ => (E::ZERO, E::ZERO, E::ZERO, false),
            };

            // 9) s_out0 (out_tree_id, private out_lock_hash in reg_a)
            let (out0_a, out0_z, out0_m, out0_uses_bits) = match k {
                0..=12 => (E::ZERO, E::ZERO, E::from(self.cm_out_prefix[k]), false),
                13 => (
                    E::from(self.cm_out_w13_shifted),
                    cur[COL_AMT_LO],
                    packed_sh3,
                    true,
                ),
                14 => (cur[COL_AMT_LO], cur[COL_AMT_HI], packed_sh3, true),
                15 => (cur[COL_AMT_HI], cur[COL_A], packed_sh3, true),
                _ => unreachable!(),
            };

            // 10) s_out1 (out_lock_hash in reg_a, out_note_id in reg_b)
            let (out1_a, out1_z) = match k {
                0..=6 => (cur[COL_A + k], cur[COL_A + k + 1]),
                7 => (cur[COL_A + 7], cur[COL_B]),
                8..=14 => (cur[COL_B + k - 8], cur[COL_B + k - 7]),
                15 => (cur[COL_B + 7], E::ZERO),
                _ => unreachable!(),
            };

            let src_a_k = s_noteid * nid_a
                + s_cm0 * cm0_a
                + s_cm1 * cm1_a
                + s_nf0 * nf0_a
                + s_nf1 * nf1_a
                + s_mleaf * ml_a
                + s_mnode0 * mn0_a
                + s_mnode1 * mn1_a
                + s_out0 * out0_a
                + s_out1 * out1_a;
            let src_z_k = s_noteid * nid_z
                + s_cm0 * cm0_z
                + s_cm1 * cm1_z
                + s_nf0 * nf0_z
                + s_nf1 * nf1_z
                + s_mleaf * ml_z
                + s_mnode0 * mn0_z
                + s_mnode1 * mn1_z
                + s_out0 * out0_z
                + s_out1 * out1_z;
            let m_k_exp = s_noteid * nid_m
                + s_cm0 * cm0_m
                + s_cm1 * packed_sh3
                + s_nf0 * nf0_m
                + s_nf1 * nf1_m
                + s_mleaf * ml_m
                + s_mnode0 * mn0_m
                + s_mnode1 * mn1_m
                + s_out0 * out0_m
                + s_out1 * packed_sh3
                + s_idle * cur[COL_M + k];

            let mut uses_bits_k = s_cm1 + s_out1;
            if nid_uses_bits {
                uses_bits_k += s_noteid;
            }
            if cm0_uses_bits {
                uses_bits_k += s_cm0;
            }
            if nf0_uses_bits {
                uses_bits_k += s_nf0;
            }
            if nf1_uses_bits {
                uses_bits_k += s_nf1;
            }
            if ml_uses_bits {
                uses_bits_k += s_mleaf;
            }
            if mn0_uses_bits {
                uses_bits_k += s_mnode0;
            }
            if mn1_uses_bits {
                uses_bits_k += s_mnode1;
            }
            if out0_uses_bits {
                uses_bits_k += s_out0;
            }

            expected_src_a += pk * src_a_k;
            expected_src_z += pk * src_z_k;
            expected_m_k += pk * m_k_exp;
            need_bits_check += pk * uses_bits_k;
        }
        let _ = is_pack;
        result[135] = expected_src_a - need_bits_check * a_val;
        result[136] = expected_src_z - need_bits_check * z_val;
        result[137] = cur_m_k - expected_m_k;

        // 138..140: step 254 exact value conservation check when finished (s_idle or last s_out1)
        let is_done = s_idle + s_out1 * no_out;
        result[138] = is_s254 * is_done * (cur[COL_IN_SUM_LO] - cur[COL_OUT_SUM_LO]);
        result[139] = is_s254 * is_done * (cur[COL_IN_SUM_HI] - cur[COL_OUT_SUM_HI]);

        // 140..149: FSM helper bit gadgets
        let lvl = cur[COL_MERKLE_LVL];
        let lvl_m27 = lvl - E::from(27u32);
        let is_254_or_255 = is_s254 + is_s255;
        let b1 = cur[COL_BITS_A + 1];
        let b2 = cur[COL_BITS_A + 2];
        let b3 = cur[COL_BITS_A + 3];
        let b4 = cur[COL_BITS_A + 4];
        let b5 = cur[COL_BITS_A + 5];
        result[140] = is_s255 * is_lvl27 * lvl_m27;
        result[141] = is_s255 * (one - is_lvl27) * (lvl_m27 * aux - one);
        result[142] = is_s255 * (cur[COL_NOTE_REM] - b1 - two * b2);
        result[143] = is_s255 * (no_in - (one - b1) * (one - b2));
        result[144] = is_254_or_255 * (cur[COL_OUT_REM] - b3 - two * b4 - E::from(4u32) * b5);
        result[145] = is_254_or_255 * (no_out_lo - (one - b3) * (one - b4));
        result[146] = is_254_or_255 * (no_out - no_out_lo * (one - b5));
        result[147] = is_s255 * (exit_mnode - s_mnode1 * is_lvl27);
        result[148] = is_s255 * (exit_to_out - exit_mnode * no_in);

        // 149..161/163: FSM state column transitions
        let go_noteid = exit_mnode * (one - no_in);
        let stay_mnode = s_mnode1 - exit_mnode;
        let go_out0 = (exit_to_out + s_out1) * (one - no_out);

        result[149] = not_s255 * (nxt_noteid - s_noteid) + is_s255 * (nxt_noteid - go_noteid);
        result[150] = not_s255 * (nxt_cm0 - s_cm0) + is_s255 * (nxt_cm0 - s_noteid);
        result[151] = not_s255 * (nxt_cm1 - s_cm1) + is_s255 * (nxt_cm1 - s_cm0);
        result[152] = not_s255 * (nxt_nf0 - s_nf0) + is_s255 * (nxt_nf0 - s_cm1);
        result[153] = not_s255 * (nxt_nf1 - s_nf1) + is_s255 * (nxt_nf1 - s_nf0);
        result[154] = not_s255 * (nxt_mleaf - s_mleaf) + is_s255 * (nxt_mleaf - s_nf1);
        result[155] =
            not_s255 * (nxt_mnode0 - s_mnode0) + is_s255 * (nxt_mnode0 - (s_mleaf + stay_mnode));
        result[156] = not_s255 * (nxt_mnode1 - s_mnode1) + is_s255 * (nxt_mnode1 - s_mnode0);
        result[157] = not_s255 * (nxt[COL_MERKLE_LVL] - lvl)
            + is_s255 * (nxt[COL_MERKLE_LVL] - (s_mnode0 + stay_mnode) * lvl - stay_mnode);
        result[158] = not_s255 * (nxt[COL_NOTE_REM] - cur[COL_NOTE_REM])
            + is_s255 * (nxt[COL_NOTE_REM] - (cur[COL_NOTE_REM] - go_noteid));
        result[159] = not_s255 * (nxt[COL_OUT_REM] - cur[COL_OUT_REM])
            + is_s255 * (nxt[COL_OUT_REM] - (cur[COL_OUT_REM] - go_out0));
        result[160] =
            not_s255 * (nxt[COL_IS_SLOT0] - cur[COL_IS_SLOT0]) + is_s255 * nxt[COL_IS_SLOT0];
        if has_outputs {
            result[161] = not_s255 * (nxt_out0 - s_out0) + is_s255 * (nxt_out0 - go_out0);
            result[162] = not_s255 * (nxt_out1 - s_out1) + is_s255 * (nxt_out1 - s_out0);
        }
    }

    fn get_assertions(&self) -> Vec<Assertion<Self::BaseField>> {
        let p = &self.pub_inputs;
        let k_in = p.nullifiers.len();
        let k_out = p.out_commitments.len();
        let trace_len = self.trace_length();
        let mut a = Vec::with_capacity(Self::count_assertions(p));
        let push_words =
            |a: &mut Vec<Assertion<BaseElement>>, base_col: usize, row: usize, words: &[u32]| {
                for (i, &w) in words.iter().enumerate() {
                    a.push(Assertion::single(
                        base_col + i,
                        row,
                        BaseElement::new(u64::from(w)),
                    ));
                }
            };

        // 1. Row 0 initial state: BLAKE3 IV + note_id params
        push_words(&mut a, COL_V, 0, &IV);
        push_words(&mut a, COL_V + 8, 0, &IV[..4]);
        a.push(Assertion::single(COL_V + 12, 0, BaseElement::ZERO));
        a.push(Assertion::single(COL_V + 13, 0, BaseElement::ZERO));
        a.push(Assertion::single(
            COL_V + 14,
            0,
            BaseElement::new(u64::from(LEN_NOTE_ID)),
        ));
        a.push(Assertion::single(
            COL_V + 15,
            0,
            BaseElement::new(u64::from(FLAGS_SINGLE_BLOCK)),
        ));

        // 2. Row 0: pin all 8 words of bind_digest into reg_b[0..8] + bind_acc = 0
        push_words(&mut a, COL_B, 0, &bytes32_to_words(&p.bind_digest));
        a.push(Assertion::single(COL_BIND_ACC, 0, BaseElement::ZERO));

        // 3. Row 0: initial sums (in_sum = (0, 0), out_sum = (0, 1); slot 0 step 234 adds the
        // matching bias + (melt_amount + fee) so both sides carry equal bias `(2 << 32) + bias_lo`).
        a.push(Assertion::single(COL_IN_SUM_LO, 0, BaseElement::ZERO));
        a.push(Assertion::single(COL_IN_SUM_HI, 0, BaseElement::ZERO));
        a.push(Assertion::single(COL_OUT_SUM_LO, 0, BaseElement::ZERO));
        a.push(Assertion::single(COL_OUT_SUM_HI, 0, BaseElement::ONE));

        // 4. Row 0: initial FSM state
        a.push(Assertion::single(COL_S_NOTEID, 0, BaseElement::ONE));
        for col in COL_S_CM0..=COL_S_OUT1 {
            a.push(Assertion::single(col, 0, BaseElement::ZERO));
        }
        a.push(Assertion::single(COL_MERKLE_LVL, 0, BaseElement::ZERO));
        a.push(Assertion::single(
            COL_NOTE_REM,
            0,
            BaseElement::new((k_in - 1) as u64),
        ));
        a.push(Assertion::single(
            COL_OUT_REM,
            0,
            BaseElement::new(k_out as u64),
        ));
        a.push(Assertion::single(COL_IS_SLOT0, 0, BaseElement::ONE));

        // 5. Per-input public input bindings: in_lock_hashes[i], nullifiers[i], anchor_root
        let anchor_words = bytes32_to_words(&p.anchor_root);
        for i in 0..k_in {
            let base_slot = i * SLOTS_PER_INPUT;
            let lh_words = bytes32_to_words(&p.in_lock_hashes[i]);
            let nf_words = bytes32_to_words(&p.nullifiers[i]);

            // s_cm0 step 232: pin lock_hash[0] in v[8]
            let cm0_row = (base_slot + 1) * SLOT_LEN + 232;
            a.push(Assertion::single(
                COL_V + 8,
                cm0_row,
                BaseElement::new(u64::from(lh_words[0])),
            ));

            // s_cm1 step 232: pin all 8 words of in_lock_hashes[i] in v[8..16]
            push_words(
                &mut a,
                COL_V + 8,
                (base_slot + 2) * SLOT_LEN + 232,
                &lh_words,
            );

            // s_nf1 step 232: assert v[0..8] == nullifiers[i]
            push_words(&mut a, COL_V, (base_slot + 4) * SLOT_LEN + 232, &nf_words);

            // s_mnode1 (lvl 27) step 232: assert v[0..8] == anchor_root
            push_words(
                &mut a,
                COL_V,
                (base_slot + 61) * SLOT_LEN + 232,
                &anchor_words,
            );
        }

        // 6. Per-output public commitment assertions: out_commitments[j]
        for (j, out_cm) in p.out_commitments.iter().enumerate() {
            let out1_row = (k_in * SLOTS_PER_INPUT + j * SLOTS_PER_OUTPUT + 1) * SLOT_LEN + 232;
            push_words(&mut a, COL_V, out1_row, &bytes32_to_words(out_cm));
        }

        // 7. Last row: assert propagated in-circuit bind_digest accumulator
        a.push(Assertion::single(
            COL_BIND_ACC,
            trace_len - 1,
            expected_bind_acc(&p.bind_digest),
        ));

        a
    }
}
