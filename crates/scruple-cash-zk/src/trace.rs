//! Deterministic STARK execution trace builder for SIP-0002 Swap & Melt transactions.

use std::sync::OnceLock;

use scruple_cash_core::crypto::{
    compute_commitment, compute_note_id, compute_nullifier, merkle_leaf_hash, merkle_node_hash,
};
use scruple_cash_core::merkle::verify_merkle_path;
use winterfell::{
    iterators::*,
    math::{fields::f64::BaseElement, FieldElement},
    TraceTable,
};

use crate::air::{
    expected_bind_acc, required_trace_length, sum_init_deltas, COL_A, COL_AMT_HI, COL_AMT_LO,
    COL_AUX, COL_B, COL_BIND_ACC, COL_BITS_A, COL_BITS_Z, COL_DIR_BIT, COL_IN_SUM_HI,
    COL_IN_SUM_LO, COL_IS_SLOT0, COL_M, COL_MERKLE_LVL, COL_NOTE_REM, COL_OUT_REM, COL_OUT_SUM_HI,
    COL_OUT_SUM_LO, COL_S_CM0, COL_S_CM1, COL_S_MLEAF, COL_S_MNODE0, COL_S_MNODE1, COL_S_NF0,
    COL_S_NF1, COL_S_NOTEID, COL_S_OUT0, COL_S_OUT1, COL_V, NUM_COLS, SLOT_LEN,
};
use crate::blake3_spec::{
    bytes32_to_words, cm_b0_public_prefix, compress_block, nf_b0_public_prefix, quarter_g_step,
    FLAGS_BLOCK0_OF_2, FLAGS_BLOCK1_OF_2, FLAGS_SINGLE_BLOCK, IV, LEN_CM_B0, LEN_CM_B1, LEN_MLEAF,
    LEN_MNODE_B0, LEN_MNODE_B1, LEN_NF_B0, LEN_NF_B1, LEN_NOTE_ID, MLEAF_PREFIX_WORDS,
    MNODE_PREFIX_WORDS, NOTE_ID_PREFIX_WORDS, NOTE_ID_WORD5_LO24, V1_LO16,
};
use crate::error::ZkError;
use crate::types::{SwapMeltPublicInputs, SwapMeltWitness};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotKind {
    NoteId,
    Cm0,
    Cm1,
    Nf0,
    Nf1,
    Mleaf,
    Mnode0,
    Mnode1,
    Out0,
    Out1,
    Idle,
}

struct SlotConfig {
    kind: SlotKind,
    merkle_lvl: u32,
    note_rem: u32,
    out_rem: u32,
    is_slot0: bool,
    cv_in: [u32; 8],
    m: [u32; 16],
    block_len: u32,
    flags: u32,
    reg_a: [u32; 8],
    reg_b: [u32; 8],
    amt_lo: u32,
    amt_hi: u32,
    dir_bit: u32,
    /// Optional public `in_lock_hashes[i]` words pinned into `v[8..16]` at steps 232..=254.
    pin_v_hi: Option<[u32; 8]>,
}

const CARRY_FE: [BaseElement; 3] = [BaseElement::ZERO, BaseElement::ONE, BaseElement::new(2)];
const TWO_32_FE: BaseElement = BaseElement::new(1u64 << 32);
const IV_LO4_FE: [BaseElement; 4] = [
    BaseElement::new(IV[0] as u64),
    BaseElement::new(IV[1] as u64),
    BaseElement::new(IV[2] as u64),
    BaseElement::new(IV[3] as u64),
];

#[derive(Clone, Copy)]
struct SlotSums {
    in_lo_pre: u32,
    in_hi_pre: u64,
    out_lo_pre: u32,
    out_hi_pre: u64,
    in_lo_post: u32,
    in_hi_post: u64,
    out_lo_post: u32,
    out_hi_post: u64,
    s234_bits_a: Option<u32>,
    s234_carry: u64,
}

/// Precomputed 256-row columns for any `SlotKind::Idle` slot (constant across all proofs).
struct IdleTemplate {
    v: [[BaseElement; SLOT_LEN]; 16],
    bits_a: [[BaseElement; SLOT_LEN]; 32],
    bits_z: [[BaseElement; SLOT_LEN]; 32],
    aux: [BaseElement; SLOT_LEN],
}

fn inv_lvl_m27() -> &'static [BaseElement; 27] {
    static TABLE: OnceLock<[BaseElement; 27]> = OnceLock::new();
    TABLE.get_or_init(|| {
        std::array::from_fn(|lvl| (BaseElement::new(lvl as u64) - BaseElement::new(27)).inv())
    })
}

fn idle_template() -> &'static IdleTemplate {
    static TEMPLATE: OnceLock<Box<IdleTemplate>> = OnceLock::new();
    TEMPLATE.get_or_init(|| {
        let mut tpl = Box::new(IdleTemplate {
            v: [[BaseElement::ZERO; SLOT_LEN]; 16],
            bits_a: [[BaseElement::ZERO; SLOT_LEN]; 32],
            bits_z: [[BaseElement::ZERO; SLOT_LEN]; 32],
            aux: [BaseElement::ZERO; SLOT_LEN],
        });
        let mut v = [
            IV[0], IV[1], IV[2], IV[3], IV[4], IV[5], IV[6], IV[7], IV[0], IV[1], IV[2], IV[3], 0,
            0, 0, 0,
        ];
        let mut v_fe: [BaseElement; 16] =
            std::array::from_fn(|i| BaseElement::new(u64::from(v[i])));

        for step in 0..224 {
            for (i, &vfe) in v_fe.iter().enumerate() {
                tpl.v[i][step] = vfe;
            }
            let q = quarter_g_step(step);
            let sum = u64::from(v[q.x]) + u64::from(v[q.y]);
            let a_new = sum as u32;
            let carry = (sum >> 32) as usize;
            let vz_old = v[q.z];
            let z_new = (vz_old ^ a_new).rotate_right(q.rot);

            let mut ba = a_new;
            while ba != 0 {
                let b = ba.trailing_zeros() as usize;
                tpl.bits_a[b][step] = BaseElement::ONE;
                ba &= ba - 1;
            }
            let mut bz = vz_old;
            while bz != 0 {
                let b = bz.trailing_zeros() as usize;
                tpl.bits_z[b][step] = BaseElement::ONE;
                bz &= bz - 1;
            }
            if carry != 0 {
                tpl.aux[step] = CARRY_FE[carry];
            }

            v[q.x] = a_new;
            v[q.z] = z_new;
            v_fe[q.x] = BaseElement::new(u64::from(a_new));
            v_fe[q.z] = BaseElement::new(u64::from(z_new));
        }

        for k in 0..8 {
            let step = 224 + k;
            for (i, &vfe) in v_fe.iter().enumerate() {
                tpl.v[i][step] = vfe;
            }
            let lo = v[k];
            let hi = v[k + 8];
            let mut ba = lo;
            while ba != 0 {
                let b = ba.trailing_zeros() as usize;
                tpl.bits_a[b][step] = BaseElement::ONE;
                ba &= ba - 1;
            }
            let mut bz = hi;
            while bz != 0 {
                let b = bz.trailing_zeros() as usize;
                tpl.bits_z[b][step] = BaseElement::ONE;
                bz &= bz - 1;
            }
            let xored = lo ^ hi;
            v[k] = xored;
            v_fe[k] = BaseElement::new(u64::from(xored));
        }

        for i in 0..16 {
            if v[i] != 0 {
                tpl.v[i][232..SLOT_LEN].fill(v_fe[i]);
            }
        }

        // Idle FSM helper bits at steps 254 & 255: merkle_lvl=0, note_rem=0, out_rem=0.
        for step in [254, 255] {
            tpl.bits_z[1][step] = BaseElement::ONE; // no_out_lo = 1
            tpl.bits_z[2][step] = BaseElement::ONE; // no_out = 1
        }
        tpl.bits_z[0][255] = BaseElement::ONE; // no_in = 1
        tpl.aux[255] = inv_lvl_m27()[0];

        tpl
    })
}

#[inline]
fn fill_nz(slice: &mut [BaseElement], val: u64) {
    if val != 0 {
        slice.fill(BaseElement::new(val));
    }
}

#[inline]
fn set_bits_slice(scols: &mut [&mut [BaseElement]], base_col: usize, step: usize, val: u32) {
    // Columns are strictly zero-initialized and each bit cell is written at most once.
    let mut bits = val;
    while bits != 0 {
        let b = bits.trailing_zeros() as usize;
        scols[base_col + b][step] = BaseElement::ONE;
        bits &= bits - 1;
    }
}

fn pack_sh3_word(a: u32, z: u32) -> u32 {
    (a >> 8) | ((z & 0xff) << 24)
}

fn pack_sh2_word(a: u32, z: u32) -> u32 {
    (a >> 16) | ((z & 0xffff) << 16)
}

fn build_note_id_block(secret: &[u32; 8]) -> [u32; 16] {
    let mut m = [0u32; 16];
    m[0..5].copy_from_slice(&NOTE_ID_PREFIX_WORDS);
    m[5] = NOTE_ID_WORD5_LO24 | ((secret[0] & 0xff) << 24);
    for i in 0..7 {
        m[6 + i] = pack_sh3_word(secret[i], secret[i + 1]);
    }
    m[13] = secret[7] >> 8;
    m
}

fn build_cm_b0_block(
    prefix: &[u32; 13],
    w13_lo24: u32,
    amt_lo: u32,
    amt_hi: u32,
    lock_hash_0: u32,
) -> [u32; 16] {
    let mut m = [0u32; 16];
    m[0..13].copy_from_slice(prefix);
    m[13] = w13_lo24 | ((amt_lo & 0xff) << 24);
    m[14] = pack_sh3_word(amt_lo, amt_hi);
    m[15] = pack_sh3_word(amt_hi, lock_hash_0);
    m
}

fn build_cm_b1_block(lock_hash: &[u32; 8], note_id: &[u32; 8]) -> [u32; 16] {
    let mut m = [0u32; 16];
    for i in 0..7 {
        m[i] = pack_sh3_word(lock_hash[i], lock_hash[i + 1]);
    }
    m[7] = pack_sh3_word(lock_hash[7], note_id[0]);
    for i in 0..7 {
        m[8 + i] = pack_sh3_word(note_id[i], note_id[i + 1]);
    }
    m[15] = note_id[7] >> 8;
    m
}

fn build_nf_b0_block(prefix: &[u32; 13], w13_lo24: u32, cm: &[u32; 8]) -> [u32; 16] {
    let mut m = [0u32; 16];
    m[0..13].copy_from_slice(prefix);
    m[13] = w13_lo24 | ((cm[0] & 0xff) << 24);
    m[14] = pack_sh3_word(cm[0], cm[1]);
    m[15] = pack_sh3_word(cm[1], cm[2]);
    m
}

fn build_nf_b1_block(cm: &[u32; 8], secret: &[u32; 8]) -> [u32; 16] {
    let mut m = [0u32; 16];
    for i in 0..5 {
        m[i] = pack_sh3_word(cm[i + 2], cm[i + 3]);
    }
    m[5] = pack_sh3_word(cm[7], secret[0]);
    for i in 0..7 {
        m[6 + i] = pack_sh3_word(secret[i], secret[i + 1]);
    }
    m[13] = secret[7] >> 8;
    m
}

fn build_mleaf_block(cm: &[u32; 8]) -> [u32; 16] {
    let mut m = [0u32; 16];
    m[0..5].copy_from_slice(&MLEAF_PREFIX_WORDS);
    m[5] = V1_LO16 | ((cm[0] & 0xffff) << 16);
    for i in 0..7 {
        m[6 + i] = pack_sh2_word(cm[i], cm[i + 1]);
    }
    m[13] = cm[7] >> 16;
    m
}

fn build_mnode_b0_block(left: &[u32; 8], right: &[u32; 8]) -> [u32; 16] {
    let mut m = [0u32; 16];
    m[0..5].copy_from_slice(&MNODE_PREFIX_WORDS);
    m[5] = V1_LO16 | ((left[0] & 0xffff) << 16);
    for i in 0..7 {
        m[6 + i] = pack_sh2_word(left[i], left[i + 1]);
    }
    m[13] = pack_sh2_word(left[7], right[0]);
    m[14] = pack_sh2_word(right[0], right[1]);
    m[15] = pack_sh2_word(right[1], right[2]);
    m
}

fn build_mnode_b1_block(right: &[u32; 8]) -> [u32; 16] {
    let mut m = [0u32; 16];
    for i in 0..5 {
        m[i] = pack_sh2_word(right[i + 2], right[i + 3]);
    }
    m[5] = right[7] >> 16;
    m
}

/// Validate public inputs & witness consistency, then construct the complete STARK execution trace.
pub fn build_swap_melt_trace(
    public_inputs: &SwapMeltPublicInputs,
    witness: &SwapMeltWitness,
) -> Result<TraceTable<BaseElement>, ZkError> {
    public_inputs.validate()?;
    witness.validate(public_inputs)?;

    let k_in = public_inputs.nullifiers.len();
    let k_out = public_inputs.out_commitments.len();
    let trace_len = required_trace_length(k_in, k_out);
    let total_slots = trace_len / SLOT_LEN;

    let (cm_in_prefix, cm_in_w13) =
        cm_b0_public_prefix(&public_inputs.federation_id, public_inputs.in_tree_id);
    let (cm_out_prefix, cm_out_w13) =
        cm_b0_public_prefix(&public_inputs.federation_id, public_inputs.out_tree_id);
    let (nf_prefix, nf_w13) =
        nf_b0_public_prefix(&public_inputs.federation_id, public_inputs.in_tree_id);

    let bind_words = bytes32_to_words(&public_inputs.bind_digest);

    // Build deterministic list of SlotConfigs while verifying witness against public inputs.
    let mut slots: Vec<SlotConfig> = Vec::with_capacity(total_slots);

    for i in 0..k_in {
        let inp = &witness.inputs[i];
        let in_lock_hash = &public_inputs.in_lock_hashes[i];

        let note_id = compute_note_id(&inp.secret);
        let cm = compute_commitment(
            &public_inputs.federation_id,
            public_inputs.in_tree_id,
            inp.amount,
            in_lock_hash,
            &note_id,
        )
        .map_err(|_| ZkError::InvalidNoteAmount(inp.amount))?;
        let nf = compute_nullifier(
            &public_inputs.federation_id,
            public_inputs.in_tree_id,
            &cm,
            &inp.secret,
        );
        if nf != public_inputs.nullifiers[i] {
            return Err(ZkError::NullifierMismatch(i));
        }
        if !verify_merkle_path(
            &cm,
            inp.leaf_index,
            &inp.merkle_path,
            &public_inputs.anchor_root,
        ) {
            return Err(ZkError::MerklePathMismatch(i));
        }

        let secret_w = bytes32_to_words(&inp.secret);
        let note_id_w = bytes32_to_words(&note_id);
        let cm_w = bytes32_to_words(&cm);
        let lh_w = bytes32_to_words(in_lock_hash);
        let amt_lo = inp.amount as u32;
        let amt_hi = (inp.amount >> 32) as u32;
        let note_rem = (k_in - 1 - i) as u32;
        let out_rem = k_out as u32;

        // 1. note_id (use non-zero dummy amt_hi = 1 and dir_bit = 1 so neither column is
        // ever identically zero even when all amounts < 2^32 and leaf_index == 0)
        let m_nid = build_note_id_block(&secret_w);
        slots.push(SlotConfig {
            kind: SlotKind::NoteId,
            merkle_lvl: 0,
            note_rem,
            out_rem,
            is_slot0: i == 0,
            cv_in: IV,
            m: m_nid,
            block_len: LEN_NOTE_ID,
            flags: FLAGS_SINGLE_BLOCK,
            reg_a: secret_w,
            reg_b: if i == 0 { bind_words } else { [0u32; 8] },
            amt_lo: 0,
            amt_hi: 1,
            dir_bit: 1,
            pin_v_hi: None,
        });

        // 2. cm_b0
        let m_cm0 = build_cm_b0_block(&cm_in_prefix, cm_in_w13, amt_lo, amt_hi, lh_w[0]);
        let cv_cm = compress_block(IV, m_cm0, LEN_CM_B0, FLAGS_BLOCK0_OF_2);
        slots.push(SlotConfig {
            kind: SlotKind::Cm0,
            merkle_lvl: 0,
            note_rem,
            out_rem,
            is_slot0: false,
            cv_in: IV,
            m: m_cm0,
            block_len: LEN_CM_B0,
            flags: FLAGS_BLOCK0_OF_2,
            reg_a: secret_w,
            reg_b: note_id_w,
            amt_lo,
            amt_hi,
            dir_bit: 0,
            pin_v_hi: Some(lh_w),
        });

        // 3. cm_b1
        let m_cm1 = build_cm_b1_block(&lh_w, &note_id_w);
        slots.push(SlotConfig {
            kind: SlotKind::Cm1,
            merkle_lvl: 0,
            note_rem,
            out_rem,
            is_slot0: false,
            cv_in: cv_cm,
            m: m_cm1,
            block_len: LEN_CM_B1,
            flags: FLAGS_BLOCK1_OF_2,
            reg_a: secret_w,
            reg_b: note_id_w,
            amt_lo,
            amt_hi,
            dir_bit: 0,
            pin_v_hi: Some(lh_w),
        });

        // 4. nf_b0
        let m_nf0 = build_nf_b0_block(&nf_prefix, nf_w13, &cm_w);
        let cv_nf = compress_block(IV, m_nf0, LEN_NF_B0, FLAGS_BLOCK0_OF_2);
        slots.push(SlotConfig {
            kind: SlotKind::Nf0,
            merkle_lvl: 0,
            note_rem,
            out_rem,
            is_slot0: false,
            cv_in: IV,
            m: m_nf0,
            block_len: LEN_NF_B0,
            flags: FLAGS_BLOCK0_OF_2,
            reg_a: secret_w,
            reg_b: cm_w,
            amt_lo: 0,
            amt_hi: 0,
            dir_bit: 0,
            pin_v_hi: None,
        });

        // 5. nf_b1
        let m_nf1 = build_nf_b1_block(&cm_w, &secret_w);
        slots.push(SlotConfig {
            kind: SlotKind::Nf1,
            merkle_lvl: 0,
            note_rem,
            out_rem,
            is_slot0: false,
            cv_in: cv_nf,
            m: m_nf1,
            block_len: LEN_NF_B1,
            flags: FLAGS_BLOCK1_OF_2,
            reg_a: secret_w,
            reg_b: cm_w,
            amt_lo: 0,
            amt_hi: 0,
            dir_bit: 0,
            pin_v_hi: None,
        });

        // 6. mleaf
        let m_ml = build_mleaf_block(&cm_w);
        slots.push(SlotConfig {
            kind: SlotKind::Mleaf,
            merkle_lvl: 0,
            note_rem,
            out_rem,
            is_slot0: false,
            cv_in: IV,
            m: m_ml,
            block_len: LEN_MLEAF,
            flags: FLAGS_SINGLE_BLOCK,
            reg_a: secret_w,
            reg_b: cm_w,
            amt_lo: 0,
            amt_hi: 0,
            dir_bit: 0,
            pin_v_hi: None,
        });

        // 7..62. 28 Merkle levels
        let mut cur_node = merkle_leaf_hash(&cm);
        for (lvl, &sibling) in inp.merkle_path.iter().enumerate() {
            let dir_bit = (inp.leaf_index >> lvl) & 1;
            let cur_w = bytes32_to_words(&cur_node);
            let sib_w = bytes32_to_words(&sibling);
            let (left_w, right_w) = if dir_bit == 0 {
                (cur_w, sib_w)
            } else {
                (sib_w, cur_w)
            };
            let m_mn0 = build_mnode_b0_block(&left_w, &right_w);
            let cv_mn = compress_block(IV, m_mn0, LEN_MNODE_B0, FLAGS_BLOCK0_OF_2);
            slots.push(SlotConfig {
                kind: SlotKind::Mnode0,
                merkle_lvl: lvl as u32,
                note_rem,
                out_rem,
                is_slot0: false,
                cv_in: IV,
                m: m_mn0,
                block_len: LEN_MNODE_B0,
                flags: FLAGS_BLOCK0_OF_2,
                reg_a: cur_w,
                reg_b: sib_w,
                amt_lo: 0,
                amt_hi: 0,
                dir_bit,
                pin_v_hi: None,
            });

            let m_mn1 = build_mnode_b1_block(&right_w);
            slots.push(SlotConfig {
                kind: SlotKind::Mnode1,
                merkle_lvl: lvl as u32,
                note_rem,
                out_rem,
                is_slot0: false,
                cv_in: cv_mn,
                m: m_mn1,
                block_len: LEN_MNODE_B1,
                flags: FLAGS_BLOCK1_OF_2,
                reg_a: cur_w,
                reg_b: sib_w,
                amt_lo: 0,
                amt_hi: 0,
                dir_bit,
                pin_v_hi: None,
            });

            cur_node = if dir_bit == 0 {
                merkle_node_hash(&cur_node, &sibling)
            } else {
                merkle_node_hash(&sibling, &cur_node)
            };
        }
    }

    // Output notes
    for j in 0..k_out {
        let out = &witness.outputs[j];
        let expected_cm = compute_commitment(
            &public_inputs.federation_id,
            public_inputs.out_tree_id,
            out.out_amount,
            &out.out_lock_hash,
            &out.out_note_id,
        )
        .map_err(|_| ZkError::InvalidNoteAmount(out.out_amount))?;
        if expected_cm != public_inputs.out_commitments[j] {
            return Err(ZkError::OutputCommitmentMismatch(j));
        }

        let lh_w = bytes32_to_words(&out.out_lock_hash);
        let nid_w = bytes32_to_words(&out.out_note_id);
        let amt_lo = out.out_amount as u32;
        let amt_hi = (out.out_amount >> 32) as u32;
        let out_rem = (k_out - 1 - j) as u32;

        let m_out0 = build_cm_b0_block(&cm_out_prefix, cm_out_w13, amt_lo, amt_hi, lh_w[0]);
        let cv_out = compress_block(IV, m_out0, LEN_CM_B0, FLAGS_BLOCK0_OF_2);
        slots.push(SlotConfig {
            kind: SlotKind::Out0,
            merkle_lvl: 0,
            note_rem: 0,
            out_rem,
            is_slot0: false,
            cv_in: IV,
            m: m_out0,
            block_len: LEN_CM_B0,
            flags: FLAGS_BLOCK0_OF_2,
            reg_a: lh_w,
            reg_b: nid_w,
            amt_lo,
            amt_hi,
            dir_bit: 0,
            pin_v_hi: None,
        });

        let m_out1 = build_cm_b1_block(&lh_w, &nid_w);
        slots.push(SlotConfig {
            kind: SlotKind::Out1,
            merkle_lvl: 0,
            note_rem: 0,
            out_rem,
            is_slot0: false,
            cv_in: cv_out,
            m: m_out1,
            block_len: LEN_CM_B1,
            flags: FLAGS_BLOCK1_OF_2,
            reg_a: lh_w,
            reg_b: nid_w,
            amt_lo,
            amt_hi,
            dir_bit: 0,
            pin_v_hi: None,
        });
    }

    // Idle padding slots
    while slots.len() < total_slots {
        slots.push(SlotConfig {
            kind: SlotKind::Idle,
            merkle_lvl: 0,
            note_rem: 0,
            out_rem: 0,
            is_slot0: false,
            cv_in: IV,
            m: [0u32; 16],
            block_len: 0,
            flags: 0,
            reg_a: [0u32; 8],
            reg_b: [0u32; 8],
            amt_lo: 0,
            amt_hi: 0,
            dir_bit: 0,
            pin_v_hi: None,
        });
    }

    // Precompute deterministic per-slot running sums in O(total_slots) (< 1 µs) so every slot
    // can be populated independently in parallel.
    let mut in_sum_lo: u32 = 0;
    let mut in_sum_hi: u64 = 0;
    let mut out_sum_lo: u32 = 0;
    let mut out_sum_hi: u64 = 1;
    let (bias_lo, out_init_lo_add, out_init_hi_add) =
        sum_init_deltas(public_inputs.melt_amount, public_inputs.fee);

    let mut slot_sums = Vec::with_capacity(total_slots);
    for sc in &slots {
        let in_lo_pre = in_sum_lo;
        let in_hi_pre = in_sum_hi;
        let out_lo_pre = out_sum_lo;
        let out_hi_pre = out_sum_hi;
        let mut s234_bits_a = None;
        let mut s234_carry = 0u64;

        if sc.is_slot0 {
            in_sum_lo += bias_lo;
            in_sum_hi += 2;
            out_sum_lo += out_init_lo_add;
            out_sum_hi += out_init_hi_add;
        } else {
            match sc.kind {
                SlotKind::Cm0 => {
                    let s = u64::from(in_sum_lo) + u64::from(sc.amt_lo);
                    let next_lo = s as u32;
                    let carry = s >> 32;
                    s234_bits_a = Some(next_lo);
                    s234_carry = carry;
                    in_sum_lo = next_lo;
                    in_sum_hi += u64::from(sc.amt_hi) + carry;
                }
                SlotKind::Out0 => {
                    let s = u64::from(out_sum_lo) + u64::from(sc.amt_lo);
                    let next_lo = s as u32;
                    let carry = s >> 32;
                    s234_bits_a = Some(next_lo);
                    s234_carry = carry;
                    out_sum_lo = next_lo;
                    out_sum_hi += u64::from(sc.amt_hi) + carry;
                }
                _ => {}
            }
        }
        slot_sums.push(SlotSums {
            in_lo_pre,
            in_hi_pre,
            out_lo_pre,
            out_hi_pre,
            in_lo_post: in_sum_lo,
            in_hi_post: in_sum_hi,
            out_lo_post: out_sum_lo,
            out_hi_post: out_sum_hi,
            s234_bits_a,
            s234_carry,
        });
    }

    // Allocate & zero-initialize all 135 trace columns in parallel before wrapping in `TraceTable::init`.
    let mut cols: Vec<Vec<BaseElement>> = (0..NUM_COLS)
        .into_par_iter()
        .map(|_| vec![BaseElement::ZERO; trace_len])
        .collect();
    let final_bind_acc = expected_bind_acc(&public_inputs.bind_digest);
    cols[COL_BIND_ACC][1..].fill(final_bind_acc);

    let inv_lvl = inv_lvl_m27();
    let idle_tpl = idle_template();

    // Split each column into disjoint 256-row slot slices so all slots execute in parallel safely.
    let mut slot_slices: Vec<Vec<&mut [BaseElement]>> = (0..total_slots)
        .map(|_| Vec::with_capacity(NUM_COLS))
        .collect();
    for col in &mut cols {
        for (slot_idx, chunk) in col.chunks_mut(SLOT_LEN).enumerate() {
            slot_slices[slot_idx].push(chunk);
        }
    }

    slot_slices
        .into_par_iter()
        .enumerate()
        .for_each(|(slot_idx, mut scols)| {
            let sc = &slots[slot_idx];
            let sums = &slot_sums[slot_idx];

            // Fast path for Idle padding slots: copy precomputed BLAKE3/FSM template directly.
            if sc.kind == SlotKind::Idle {
                fill_nz(scols[COL_IN_SUM_LO], u64::from(sums.in_lo_pre));
                fill_nz(scols[COL_IN_SUM_HI], sums.in_hi_pre);
                fill_nz(scols[COL_OUT_SUM_LO], u64::from(sums.out_lo_pre));
                fill_nz(scols[COL_OUT_SUM_HI], sums.out_hi_pre);
                for i in 0..16 {
                    scols[COL_V + i].copy_from_slice(&idle_tpl.v[i]);
                }
                for b in 0..32 {
                    scols[COL_BITS_A + b].copy_from_slice(&idle_tpl.bits_a[b]);
                    scols[COL_BITS_Z + b].copy_from_slice(&idle_tpl.bits_z[b]);
                }
                scols[COL_AUX].copy_from_slice(&idle_tpl.aux);
                return;
            }

            // Fill all slot-constant columns once via contiguous slice fills (skipping zeros).
            for (i, &mi) in sc.m.iter().enumerate() {
                fill_nz(scols[COL_M + i], u64::from(mi));
            }
            for (w, (&aw, &bw)) in sc.reg_a.iter().zip(sc.reg_b.iter()).enumerate() {
                fill_nz(scols[COL_A + w], u64::from(aw));
                fill_nz(scols[COL_B + w], u64::from(bw));
            }
            fill_nz(scols[COL_AMT_LO], u64::from(sc.amt_lo));
            fill_nz(scols[COL_AMT_HI], u64::from(sc.amt_hi));
            fill_nz(scols[COL_DIR_BIT], u64::from(sc.dir_bit));
            let s_col = match sc.kind {
                SlotKind::NoteId => Some(COL_S_NOTEID),
                SlotKind::Cm0 => Some(COL_S_CM0),
                SlotKind::Cm1 => Some(COL_S_CM1),
                SlotKind::Nf0 => Some(COL_S_NF0),
                SlotKind::Nf1 => Some(COL_S_NF1),
                SlotKind::Mleaf => Some(COL_S_MLEAF),
                SlotKind::Mnode0 => Some(COL_S_MNODE0),
                SlotKind::Mnode1 => Some(COL_S_MNODE1),
                SlotKind::Out0 => Some(COL_S_OUT0),
                SlotKind::Out1 => Some(COL_S_OUT1),
                SlotKind::Idle => None,
            };
            if let Some(col) = s_col {
                scols[col].fill(BaseElement::ONE);
            }
            fill_nz(scols[COL_MERKLE_LVL], u64::from(sc.merkle_lvl));
            fill_nz(scols[COL_NOTE_REM], u64::from(sc.note_rem));
            fill_nz(scols[COL_OUT_REM], u64::from(sc.out_rem));
            if sc.is_slot0 {
                scols[COL_IS_SLOT0].fill(BaseElement::ONE);
            }

            // Sums are constant across steps 0..=234, updated at step 234, and constant across 235..256.
            let sum_split = 235;
            fill_nz(
                &mut scols[COL_IN_SUM_LO][..sum_split],
                u64::from(sums.in_lo_pre),
            );
            fill_nz(&mut scols[COL_IN_SUM_HI][..sum_split], sums.in_hi_pre);
            fill_nz(
                &mut scols[COL_OUT_SUM_LO][..sum_split],
                u64::from(sums.out_lo_pre),
            );
            fill_nz(&mut scols[COL_OUT_SUM_HI][..sum_split], sums.out_hi_pre);

            let mut v = [
                sc.cv_in[0],
                sc.cv_in[1],
                sc.cv_in[2],
                sc.cv_in[3],
                sc.cv_in[4],
                sc.cv_in[5],
                sc.cv_in[6],
                sc.cv_in[7],
                IV[0],
                IV[1],
                IV[2],
                IV[3],
                0,
                0,
                sc.block_len,
                sc.flags,
            ];
            // Maintain `v_fe` incrementally: only 2 of 16 words change per QG step (8x fewer Montgomery conversions).
            let mut v_fe = [
                BaseElement::new(u64::from(v[0])),
                BaseElement::new(u64::from(v[1])),
                BaseElement::new(u64::from(v[2])),
                BaseElement::new(u64::from(v[3])),
                BaseElement::new(u64::from(v[4])),
                BaseElement::new(u64::from(v[5])),
                BaseElement::new(u64::from(v[6])),
                BaseElement::new(u64::from(v[7])),
                IV_LO4_FE[0],
                IV_LO4_FE[1],
                IV_LO4_FE[2],
                IV_LO4_FE[3],
                BaseElement::ZERO,
                BaseElement::ZERO,
                BaseElement::new(u64::from(sc.block_len)),
                BaseElement::new(u64::from(sc.flags)),
            ];

            // Steps 0..224: BLAKE3 quarter-G rounds
            for step in 0..224 {
                for (i, &vfe) in v_fe.iter().enumerate() {
                    scols[COL_V + i][step] = vfe;
                }
                let q = quarter_g_step(step);
                let msg = q.msg_idx.map_or(0u64, |idx| u64::from(sc.m[idx]));
                let sum = u64::from(v[q.x]) + u64::from(v[q.y]) + msg;
                let a_new = sum as u32;
                let carry = (sum >> 32) as usize;
                let vz_old = v[q.z];
                let z_new = (vz_old ^ a_new).rotate_right(q.rot);

                set_bits_slice(&mut scols, COL_BITS_A, step, a_new);
                set_bits_slice(&mut scols, COL_BITS_Z, step, vz_old);
                if carry != 0 {
                    scols[COL_AUX][step] = CARRY_FE[carry];
                }

                v[q.x] = a_new;
                v[q.z] = z_new;
                v_fe[q.x] = BaseElement::new(u64::from(a_new));
                v_fe[q.z] = BaseElement::new(u64::from(z_new));
            }

            // Steps 224..232: BLAKE3 finalization XORs
            for k in 0..8 {
                let step = 224 + k;
                for (i, &vfe) in v_fe.iter().enumerate() {
                    scols[COL_V + i][step] = vfe;
                }
                let lo = v[k];
                let hi = v[k + 8];
                set_bits_slice(&mut scols, COL_BITS_A, step, lo);
                set_bits_slice(&mut scols, COL_BITS_Z, step, hi);
                let xored = lo ^ hi;
                v[k] = xored;
                v_fe[k] = BaseElement::new(u64::from(xored));
                // On step 231 -> 232, populate v[8..16] with pinned in_lock_hashes if applicable
                if step == 231 {
                    if let Some(pin) = sc.pin_v_hi {
                        v[8..16].copy_from_slice(&pin);
                        for j in 0..8 {
                            v_fe[8 + j] = BaseElement::new(u64::from(pin[j]));
                        }
                    }
                }
            }

            // Steps 232..256: v[0..16] is constant for the remainder of the slot
            for i in 0..16 {
                if v[i] != 0 {
                    scols[COL_V + i][232..SLOT_LEN].fill(v_fe[i]);
                }
            }

            // Step 233: strict 62-bit non-zero amount checks
            if matches!(sc.kind, SlotKind::Cm0 | SlotKind::Out0) {
                set_bits_slice(&mut scols, COL_BITS_A, 233, sc.amt_lo);
                set_bits_slice(&mut scols, COL_BITS_Z, 233, sc.amt_hi);
                let full_amt = BaseElement::new(u64::from(sc.amt_lo))
                    + TWO_32_FE * BaseElement::new(u64::from(sc.amt_hi));
                scols[COL_AUX][233] = full_amt.inv();
            }

            // Step 234: exact 64-bit limb sum accumulation
            if let Some(next_lo) = sums.s234_bits_a {
                set_bits_slice(&mut scols, COL_BITS_A, 234, next_lo);
                if sums.s234_carry != 0 {
                    scols[COL_AUX][234] = CARRY_FE[sums.s234_carry as usize];
                }
            }
            fill_nz(
                &mut scols[COL_IN_SUM_LO][sum_split..],
                u64::from(sums.in_lo_post),
            );
            fill_nz(&mut scols[COL_IN_SUM_HI][sum_split..], sums.in_hi_post);
            fill_nz(
                &mut scols[COL_OUT_SUM_LO][sum_split..],
                u64::from(sums.out_lo_post),
            );
            fill_nz(&mut scols[COL_OUT_SUM_HI][sum_split..], sums.out_hi_post);

            // Steps 235..=250: message block m[k] bit packing witnesses
            for k in 0..16 {
                if let Some((a, z)) =
                    pack_sources_for_slot(sc, k, &v, cm_in_w13, cm_out_w13, nf_w13)
                {
                    let step = 235 + k;
                    set_bits_slice(&mut scols, COL_BITS_A, step, a);
                    set_bits_slice(&mut scols, COL_BITS_Z, step, z);
                }
            }

            // Steps 254 & 255: FSM helper bit gadgets
            let b3 = sc.out_rem & 1;
            let b4 = (sc.out_rem >> 1) & 1;
            let b5 = (sc.out_rem >> 2) & 1;
            let no_out_lo = (1 - b3) * (1 - b4);
            let no_out = no_out_lo * (1 - b5);
            for step in [254, 255] {
                if b3 != 0 {
                    scols[COL_BITS_A + 3][step] = BaseElement::ONE;
                }
                if b4 != 0 {
                    scols[COL_BITS_A + 4][step] = BaseElement::ONE;
                }
                if b5 != 0 {
                    scols[COL_BITS_A + 5][step] = BaseElement::ONE;
                }
                if no_out_lo != 0 {
                    scols[COL_BITS_Z + 1][step] = BaseElement::ONE;
                }
                if no_out != 0 {
                    scols[COL_BITS_Z + 2][step] = BaseElement::ONE;
                }
            }
            {
                let is_lvl27 = u32::from(sc.merkle_lvl == 27);
                let aux_val = if sc.merkle_lvl == 27 {
                    BaseElement::ZERO
                } else {
                    inv_lvl[sc.merkle_lvl as usize]
                };
                let b1 = sc.note_rem & 1;
                let b2 = (sc.note_rem >> 1) & 1;
                let no_in = (1 - b1) * (1 - b2);
                let s_mnode1 = u32::from(sc.kind == SlotKind::Mnode1);
                let exit_mnode = s_mnode1 * is_lvl27;
                let exit_to_out = exit_mnode * no_in;

                if is_lvl27 != 0 {
                    scols[COL_BITS_A][255] = BaseElement::ONE;
                }
                if b1 != 0 {
                    scols[COL_BITS_A + 1][255] = BaseElement::ONE;
                }
                if b2 != 0 {
                    scols[COL_BITS_A + 2][255] = BaseElement::ONE;
                }
                if no_in != 0 {
                    scols[COL_BITS_Z][255] = BaseElement::ONE;
                }
                if exit_mnode != 0 {
                    scols[COL_BITS_Z + 3][255] = BaseElement::ONE;
                }
                if exit_to_out != 0 {
                    scols[COL_BITS_Z + 4][255] = BaseElement::ONE;
                }
                scols[COL_AUX][255] = aux_val;
            }
        });

    Ok(TraceTable::init(cols))
}

fn pack_sources_for_slot(
    sc: &SlotConfig,
    k: usize,
    v: &[u32; 16],
    cm_in_w13: u32,
    cm_out_w13: u32,
    nf_w13: u32,
) -> Option<(u32, u32)> {
    let (left, right) = if sc.dir_bit == 0 {
        (sc.reg_a, sc.reg_b)
    } else {
        (sc.reg_b, sc.reg_a)
    };
    match sc.kind {
        SlotKind::NoteId => match k {
            5 => Some((NOTE_ID_WORD5_LO24 << 8, sc.reg_a[0])),
            6..=12 => Some((sc.reg_a[k - 6], sc.reg_a[k - 5])),
            13 => Some((sc.reg_a[7], 0)),
            _ => None,
        },
        SlotKind::Cm0 => match k {
            13 => Some((cm_in_w13 << 8, sc.amt_lo)),
            14 => Some((sc.amt_lo, sc.amt_hi)),
            15 => Some((sc.amt_hi, v[8])),
            _ => None,
        },
        SlotKind::Cm1 => match k {
            0..=6 => Some((v[8 + k], v[9 + k])),
            7 => Some((v[15], sc.reg_b[0])),
            8..=14 => Some((sc.reg_b[k - 8], sc.reg_b[k - 7])),
            15 => Some((sc.reg_b[7], 0)),
            _ => unreachable!(),
        },
        SlotKind::Nf0 => match k {
            13 => Some((nf_w13 << 8, sc.reg_b[0])),
            14 => Some((sc.reg_b[0], sc.reg_b[1])),
            15 => Some((sc.reg_b[1], sc.reg_b[2])),
            _ => None,
        },
        SlotKind::Nf1 => match k {
            0..=4 => Some((sc.reg_b[k + 2], sc.reg_b[k + 3])),
            5 => Some((sc.reg_b[7], sc.reg_a[0])),
            6..=12 => Some((sc.reg_a[k - 6], sc.reg_a[k - 5])),
            13 => Some((sc.reg_a[7], 0)),
            _ => None,
        },
        SlotKind::Mleaf => match k {
            5 => Some((V1_LO16 << 16, sc.reg_b[0])),
            6..=12 => Some((sc.reg_b[k - 6], sc.reg_b[k - 5])),
            13 => Some((sc.reg_b[7], 0)),
            _ => None,
        },
        SlotKind::Mnode0 => match k {
            5 => Some((V1_LO16 << 16, left[0])),
            6..=12 => Some((left[k - 6], left[k - 5])),
            13 => Some((left[7], right[0])),
            14 => Some((right[0], right[1])),
            15 => Some((right[1], right[2])),
            _ => None,
        },
        SlotKind::Mnode1 => match k {
            0..=4 => Some((right[k + 2], right[k + 3])),
            5 => Some((right[7], 0)),
            _ => None,
        },
        SlotKind::Out0 => match k {
            13 => Some((cm_out_w13 << 8, sc.amt_lo)),
            14 => Some((sc.amt_lo, sc.amt_hi)),
            15 => Some((sc.amt_hi, sc.reg_a[0])),
            _ => None,
        },
        SlotKind::Out1 => match k {
            0..=6 => Some((sc.reg_a[k], sc.reg_a[k + 1])),
            7 => Some((sc.reg_a[7], sc.reg_b[0])),
            8..=14 => Some((sc.reg_b[k - 8], sc.reg_b[k - 7])),
            15 => Some((sc.reg_b[7], 0)),
            _ => unreachable!(),
        },
        SlotKind::Idle => None,
    }
}
