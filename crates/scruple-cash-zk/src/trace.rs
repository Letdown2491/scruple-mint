//! Deterministic STARK execution trace builder for SIP-0002 Swap & Melt transactions.

use scruple_cash_core::crypto::{
    compute_commitment, compute_note_id, compute_nullifier, merkle_leaf_hash, merkle_node_hash,
};
use scruple_cash_core::merkle::verify_merkle_path;
use winterfell::{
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

#[inline]
fn fill_nz(slice: &mut [BaseElement], val: u64) {
    if val != 0 {
        slice.fill(BaseElement::new(val));
    }
}

#[inline]
fn set_bits(cols: &mut [Vec<BaseElement>], base_col: usize, row: usize, val: u32) {
    // Columns are strictly zero-initialized and each bit cell is written at most once.
    let mut bits = val;
    while bits != 0 {
        let b = bits.trailing_zeros() as usize;
        cols[base_col + b][row] = BaseElement::ONE;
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

    // Populate strictly zero-initialized column buffers directly using contiguous slice fills
    // for slot-constant columns before wrapping in `TraceTable::init`.
    let mut cols = vec![vec![BaseElement::ZERO; trace_len]; NUM_COLS];
    let mut in_sum_lo: u32 = 0;
    let mut in_sum_hi: u64 = 0;
    let mut out_sum_lo: u32 = 0;
    let mut out_sum_hi: u64 = 1;
    let (bias_lo, out_init_lo_add, out_init_hi_add) =
        sum_init_deltas(public_inputs.melt_amount, public_inputs.fee);
    let final_bind_acc = expected_bind_acc(&public_inputs.bind_digest);
    cols[COL_BIND_ACC][1..].fill(final_bind_acc);

    // Precompute (merkle_lvl - 27).inv() for lvl in 0..27 once instead of per slot.
    let inv_lvl_m27: [BaseElement; 27] =
        std::array::from_fn(|lvl| (BaseElement::new(lvl as u64) - BaseElement::new(27)).inv());

    for (slot_idx, sc) in slots.iter().enumerate() {
        let base_row = slot_idx * SLOT_LEN;
        let end_row = base_row + SLOT_LEN;

        // Fill all slot-constant columns once via contiguous slice fills (skipping zeros).
        for (i, &mi) in sc.m.iter().enumerate() {
            fill_nz(&mut cols[COL_M + i][base_row..end_row], u64::from(mi));
        }
        for (w, (&aw, &bw)) in sc.reg_a.iter().zip(sc.reg_b.iter()).enumerate() {
            fill_nz(&mut cols[COL_A + w][base_row..end_row], u64::from(aw));
            fill_nz(&mut cols[COL_B + w][base_row..end_row], u64::from(bw));
        }
        fill_nz(
            &mut cols[COL_AMT_LO][base_row..end_row],
            u64::from(sc.amt_lo),
        );
        fill_nz(
            &mut cols[COL_AMT_HI][base_row..end_row],
            u64::from(sc.amt_hi),
        );
        fill_nz(
            &mut cols[COL_DIR_BIT][base_row..end_row],
            u64::from(sc.dir_bit),
        );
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
            cols[col][base_row..end_row].fill(BaseElement::ONE);
        }
        fill_nz(
            &mut cols[COL_MERKLE_LVL][base_row..end_row],
            u64::from(sc.merkle_lvl),
        );
        fill_nz(
            &mut cols[COL_NOTE_REM][base_row..end_row],
            u64::from(sc.note_rem),
        );
        fill_nz(
            &mut cols[COL_OUT_REM][base_row..end_row],
            u64::from(sc.out_rem),
        );
        if sc.is_slot0 {
            cols[COL_IS_SLOT0][base_row..end_row].fill(BaseElement::ONE);
        }

        // Sums are constant across steps 0..=234, updated at step 234, and constant across 235..256.
        let sum_split = base_row + 235;
        fill_nz(
            &mut cols[COL_IN_SUM_LO][base_row..sum_split],
            u64::from(in_sum_lo),
        );
        fill_nz(&mut cols[COL_IN_SUM_HI][base_row..sum_split], in_sum_hi);
        fill_nz(
            &mut cols[COL_OUT_SUM_LO][base_row..sum_split],
            u64::from(out_sum_lo),
        );
        fill_nz(&mut cols[COL_OUT_SUM_HI][base_row..sum_split], out_sum_hi);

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

        // Steps 0..224: BLAKE3 quarter-G rounds
        for step in 0..224 {
            let row = base_row + step;
            for (i, &vi) in v.iter().enumerate() {
                if vi != 0 {
                    cols[COL_V + i][row] = BaseElement::new(u64::from(vi));
                }
            }
            let q = quarter_g_step(step);
            let msg = q.msg_idx.map_or(0u64, |idx| u64::from(sc.m[idx]));
            let sum = u64::from(v[q.x]) + u64::from(v[q.y]) + msg;
            let a_new = sum as u32;
            let carry = sum >> 32;
            let vz_old = v[q.z];
            let z_new = (vz_old ^ a_new).rotate_right(q.rot);

            set_bits(&mut cols, COL_BITS_A, row, a_new);
            set_bits(&mut cols, COL_BITS_Z, row, vz_old);
            if carry != 0 {
                cols[COL_AUX][row] = BaseElement::new(carry);
            }

            v[q.x] = a_new;
            v[q.z] = z_new;
        }

        // Steps 224..232: BLAKE3 finalization XORs
        for k in 0..8 {
            let step = 224 + k;
            let row = base_row + step;
            for (i, &vi) in v.iter().enumerate() {
                if vi != 0 {
                    cols[COL_V + i][row] = BaseElement::new(u64::from(vi));
                }
            }
            let lo = v[k];
            let hi = v[k + 8];
            set_bits(&mut cols, COL_BITS_A, row, lo);
            set_bits(&mut cols, COL_BITS_Z, row, hi);
            v[k] = lo ^ hi;
            // On step 231 -> 232, populate v[8..16] with pinned in_lock_hashes if applicable
            if step == 231 {
                if let Some(pin) = sc.pin_v_hi {
                    v[8..16].copy_from_slice(&pin);
                }
            }
        }

        // Steps 232..256: v[0..16] is constant for the remainder of the slot
        for (i, &vi) in v.iter().enumerate() {
            fill_nz(&mut cols[COL_V + i][base_row + 232..end_row], u64::from(vi));
        }

        // Step 233: strict 62-bit non-zero amount checks
        if matches!(sc.kind, SlotKind::Cm0 | SlotKind::Out0) {
            let row = base_row + 233;
            set_bits(&mut cols, COL_BITS_A, row, sc.amt_lo);
            set_bits(&mut cols, COL_BITS_Z, row, sc.amt_hi);
            let full_amt = BaseElement::new(u64::from(sc.amt_lo))
                + BaseElement::new(1u64 << 32) * BaseElement::new(u64::from(sc.amt_hi));
            cols[COL_AUX][row] = full_amt.inv();
        }

        // Step 234: exact 64-bit limb sum accumulation
        {
            let row = base_row + 234;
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
                        set_bits(&mut cols, COL_BITS_A, row, next_lo);
                        if carry != 0 {
                            cols[COL_AUX][row] = BaseElement::new(carry);
                        }
                        in_sum_lo = next_lo;
                        in_sum_hi += u64::from(sc.amt_hi) + carry;
                    }
                    SlotKind::Out0 => {
                        let s = u64::from(out_sum_lo) + u64::from(sc.amt_lo);
                        let next_lo = s as u32;
                        let carry = s >> 32;
                        set_bits(&mut cols, COL_BITS_A, row, next_lo);
                        if carry != 0 {
                            cols[COL_AUX][row] = BaseElement::new(carry);
                        }
                        out_sum_lo = next_lo;
                        out_sum_hi += u64::from(sc.amt_hi) + carry;
                    }
                    _ => {}
                }
            }
            fill_nz(
                &mut cols[COL_IN_SUM_LO][sum_split..end_row],
                u64::from(in_sum_lo),
            );
            fill_nz(&mut cols[COL_IN_SUM_HI][sum_split..end_row], in_sum_hi);
            fill_nz(
                &mut cols[COL_OUT_SUM_LO][sum_split..end_row],
                u64::from(out_sum_lo),
            );
            fill_nz(&mut cols[COL_OUT_SUM_HI][sum_split..end_row], out_sum_hi);
        }

        // Steps 235..=250: message block m[k] bit packing witnesses
        for k in 0..16 {
            if let Some((a, z)) = pack_sources_for_slot(sc, k, &v, cm_in_w13, cm_out_w13, nf_w13) {
                let row = base_row + 235 + k;
                set_bits(&mut cols, COL_BITS_A, row, a);
                set_bits(&mut cols, COL_BITS_Z, row, z);
            }
        }

        // Steps 254 & 255: FSM helper bit gadgets
        let b3 = sc.out_rem & 1;
        let b4 = (sc.out_rem >> 1) & 1;
        let b5 = (sc.out_rem >> 2) & 1;
        let no_out_lo = (1 - b3) * (1 - b4);
        let no_out = no_out_lo * (1 - b5);
        for row in [base_row + 254, base_row + 255] {
            cols[COL_BITS_A + 3][row] = BaseElement::new(u64::from(b3));
            cols[COL_BITS_A + 4][row] = BaseElement::new(u64::from(b4));
            cols[COL_BITS_A + 5][row] = BaseElement::new(u64::from(b5));
            cols[COL_BITS_Z + 1][row] = BaseElement::new(u64::from(no_out_lo));
            cols[COL_BITS_Z + 2][row] = BaseElement::new(u64::from(no_out));
        }
        {
            let row = base_row + 255;
            let is_lvl27 = if sc.merkle_lvl == 27 { 1u32 } else { 0u32 };
            let aux_val = if sc.merkle_lvl == 27 {
                BaseElement::ZERO
            } else {
                inv_lvl_m27[sc.merkle_lvl as usize]
            };
            let b1 = sc.note_rem & 1;
            let b2 = (sc.note_rem >> 1) & 1;
            let no_in = (1 - b1) * (1 - b2);
            let s_mnode1 = if sc.kind == SlotKind::Mnode1 {
                1u32
            } else {
                0u32
            };
            let exit_mnode = s_mnode1 * is_lvl27;
            let exit_to_out = exit_mnode * no_in;

            cols[COL_BITS_A][row] = BaseElement::new(u64::from(is_lvl27));
            cols[COL_BITS_A + 1][row] = BaseElement::new(u64::from(b1));
            cols[COL_BITS_A + 2][row] = BaseElement::new(u64::from(b2));
            cols[COL_BITS_Z][row] = BaseElement::new(u64::from(no_in));
            cols[COL_BITS_Z + 3][row] = BaseElement::new(u64::from(exit_mnode));
            cols[COL_BITS_Z + 4][row] = BaseElement::new(u64::from(exit_to_out));
            cols[COL_AUX][row] = aux_val;
        }
    }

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
