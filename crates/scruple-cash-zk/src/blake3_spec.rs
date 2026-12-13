//! Exact BLAKE3 compression constants, round schedule, and SIP-0002 block layout helpers.
//!
//! All hashes in SIP-0002 v1.1 (`note_id`, `cm`, `nf`, `merkle_leaf`, `merkle_node`)
//! are <= 128 bytes (1 or 2 BLAKE3 blocks, always chunk counter `t0 = t1 = 0`).

use scruple_cash_core::crypto::{
    Hash32, DOMAIN_COMMITMENT, DOMAIN_MERKLE_LEAF, DOMAIN_MERKLE_NODE, DOMAIN_NOTE_ID,
    DOMAIN_NULLIFIER,
};

/// Standard BLAKE3 initialization vector (8 x `u32`).
pub const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

/// BLAKE3 domain flags.
pub const FLAG_CHUNK_START: u32 = 1 << 0;
pub const FLAG_CHUNK_END: u32 = 1 << 1;
pub const FLAG_ROOT: u32 = 1 << 3;
pub const FLAGS_SINGLE_BLOCK: u32 = FLAG_CHUNK_START | FLAG_CHUNK_END | FLAG_ROOT; // 11
pub const FLAGS_BLOCK0_OF_2: u32 = FLAG_CHUNK_START; // 1
pub const FLAGS_BLOCK1_OF_2: u32 = FLAG_CHUNK_END | FLAG_ROOT; // 10

/// Exact BLAKE3 byte lengths for all 5 SIP-0002 v1.1 hash types.
pub const LEN_NOTE_ID: u32 = 55; // 23 + 32
pub const LEN_CM_B0: u32 = 64;
pub const LEN_CM_B1: u32 = 63; // 19 + 32 + 4 + 8 + 32 + 32 = 127 = 64 + 63
pub const LEN_NF_B0: u32 = 64;
pub const LEN_NF_B1: u32 = 55; // 19 + 32 + 4 + 32 + 32 = 119 = 64 + 55
pub const LEN_MLEAF: u32 = 54; // 22 + 32
pub const LEN_MNODE_B0: u32 = 64;
pub const LEN_MNODE_B1: u32 = 22; // 22 + 32 + 32 = 86 = 64 + 22

/// BLAKE3 message permutation across all 7 rounds.
pub const MSG_SCHEDULE: [[usize; 16]; 7] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8],
    [3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1],
    [10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6],
    [12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4],
    [9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7],
    [11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13],
];

/// State indices `(a, b, c, d)` for the 8 G-functions of each BLAKE3 round.
pub const G_INDICES: [(usize, usize, usize, usize); 8] = [
    (0, 4, 8, 12),
    (1, 5, 9, 13),
    (2, 6, 10, 14),
    (3, 7, 11, 15),
    (0, 5, 10, 15),
    (1, 6, 11, 12),
    (2, 7, 8, 13),
    (3, 4, 9, 14),
];

/// Metadata for each of the 224 quarter-G steps (`step in 0..224`) in a BLAKE3 compression.
///
/// Each quarter-G executes:
/// 1. `v[x] = (v[x] + v[y] + (has_msg ? m[msg_idx] : 0)) mod 2^32`
/// 2. `v[z] = (v[z] ^ v[x]) >>> rot`
#[derive(Debug, Clone, Copy)]
pub struct QuarterGStep {
    pub x: usize,
    pub y: usize,
    pub z: usize,
    pub msg_idx: Option<usize>,
    pub rot: u32,
}

/// Return the exact quarter-G descriptor for `step in 0..224`.
pub const fn quarter_g_step(step: usize) -> QuarterGStep {
    let round = step / 32;
    let in_round = step % 32;
    let g_idx = in_round / 4;
    let sub = in_round % 4;
    let (a, b, c, d) = G_INDICES[g_idx];
    let mx = MSG_SCHEDULE[round][2 * g_idx];
    let my = MSG_SCHEDULE[round][2 * g_idx + 1];
    match sub {
        0 => QuarterGStep {
            x: a,
            y: b,
            z: d,
            msg_idx: Some(mx),
            rot: 16,
        },
        1 => QuarterGStep {
            x: c,
            y: d,
            z: b,
            msg_idx: None,
            rot: 12,
        },
        2 => QuarterGStep {
            x: a,
            y: b,
            z: d,
            msg_idx: Some(my),
            rot: 8,
        },
        _ => QuarterGStep {
            x: c,
            y: d,
            z: b,
            msg_idx: None,
            rot: 7,
        },
    }
}

/// Convert a 32-byte digest into 8 little-endian `u32` words.
#[inline]
pub fn bytes32_to_words(bytes: &Hash32) -> [u32; 8] {
    let mut out = [0u32; 8];
    for (dst, chunk) in out.iter_mut().zip(bytes.as_chunks::<4>().0.iter()) {
        *dst = u32::from_le_bytes(*chunk);
    }
    out
}

/// Convert 8 little-endian `u32` words into a 32-byte digest.
#[inline]
pub fn words_to_bytes32(words: &[u32; 8]) -> Hash32 {
    let mut out = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Constant first 5 words (`bytes 0..20`) + partial 3-byte prefix (`bytes 20..23`) for `note_id`.
pub const NOTE_ID_PREFIX_WORDS: [u32; 5] = [
    u32::from_le_bytes(*b"scru"),
    u32::from_le_bytes(*b"ple-"),
    u32::from_le_bytes(*b"ecas"),
    u32::from_le_bytes(*b"h-no"),
    u32::from_le_bytes(*b"teid"),
];
/// Low 24 bits of word 5 for `note_id`: `b"-v1"` in bytes `0..3` (`0x0031_762D`).
pub const NOTE_ID_WORD5_LO24: u32 = u32::from_le_bytes(*b"-v1\0");

/// Constant first 5 words (`bytes 0..20`) for `mleaf`.
pub const MLEAF_PREFIX_WORDS: [u32; 5] = [
    u32::from_le_bytes(*b"scru"),
    u32::from_le_bytes(*b"ple-"),
    u32::from_le_bytes(*b"ecas"),
    u32::from_le_bytes(*b"h-ml"),
    u32::from_le_bytes(*b"eaf-"),
];

/// Constant first 5 words (`bytes 0..20`) for `mnode`.
pub const MNODE_PREFIX_WORDS: [u32; 5] = [
    u32::from_le_bytes(*b"scru"),
    u32::from_le_bytes(*b"ple-"),
    u32::from_le_bytes(*b"ecas"),
    u32::from_le_bytes(*b"h-mn"),
    u32::from_le_bytes(*b"ode-"),
];

/// Low 16 bits of word 5 for `mleaf` and `mnode`: `b"v1"` (`0x3176`).
pub const V1_LO16: u32 = u16::from_le_bytes(*b"v1") as u32;

fn b0_public_prefix_19(domain: &[u8], fed_id: &Hash32, tree_id: u32) -> ([u32; 13], u32) {
    debug_assert_eq!(domain.len(), 19);
    let mut buf = [0u8; 56];
    buf[0..19].copy_from_slice(domain);
    buf[19..51].copy_from_slice(fed_id);
    buf[51..55].copy_from_slice(&tree_id.to_le_bytes());
    let mut words = [0u32; 13];
    for (dst, chunk) in words.iter_mut().zip(buf.as_chunks::<4>().0.iter()) {
        *dst = u32::from_le_bytes(*chunk);
    }
    let w13_lo24 = u32::from_le_bytes([buf[52], buf[53], buf[54], 0]);
    (words, w13_lo24)
}

/// Compute the 13 public-constant words `m[0..13]` and the low 24 bits of `m[13]`
/// for block 0 of `cm` (`"scruple-ecash-cm-v1" || fed_id || u32_le(tree_id)`).
pub fn cm_b0_public_prefix(fed_id: &Hash32, tree_id: u32) -> ([u32; 13], u32) {
    b0_public_prefix_19(DOMAIN_COMMITMENT, fed_id, tree_id)
}

/// Compute the 13 public-constant words `m[0..13]` and the low 24 bits of `m[13]`
/// for block 0 of `nf` (`"scruple-ecash-nf-v1" || fed_id || u32_le(in_tree_id)`).
pub fn nf_b0_public_prefix(fed_id: &Hash32, in_tree_id: u32) -> ([u32; 13], u32) {
    b0_public_prefix_19(DOMAIN_NULLIFIER, fed_id, in_tree_id)
}

/// Reference single-block BLAKE3 compression (`counter = 0`), used to verify trace generation.
pub fn compress_block(cv_in: [u32; 8], m: [u32; 16], block_len: u32, flags: u32) -> [u32; 8] {
    let mut v = [
        cv_in[0], cv_in[1], cv_in[2], cv_in[3], cv_in[4], cv_in[5], cv_in[6], cv_in[7], IV[0],
        IV[1], IV[2], IV[3], 0, 0, block_len, flags,
    ];
    for step in 0..224 {
        let q = quarter_g_step(step);
        let msg = q.msg_idx.map_or(0, |idx| m[idx]);
        v[q.x] = v[q.x].wrapping_add(v[q.y]).wrapping_add(msg);
        v[q.z] = (v[q.z] ^ v[q.x]).rotate_right(q.rot);
    }
    let mut out = [0u32; 8];
    for (i, dst) in out.iter_mut().enumerate() {
        *dst = v[i] ^ v[i + 8];
    }
    out
}

/// Compile-time sanity check on domain tag lengths used by our byte-aligned AIR packing.
const _: () = {
    assert!(DOMAIN_NOTE_ID.len() == 23);
    assert!(DOMAIN_COMMITMENT.len() == 19);
    assert!(DOMAIN_NULLIFIER.len() == 19);
    assert!(DOMAIN_MERKLE_LEAF.len() == 22);
    assert!(DOMAIN_MERKLE_NODE.len() == 22);
};

#[cfg(test)]
mod tests {
    use super::*;
    use scruple_cash_core::crypto::{
        compute_commitment, compute_note_id, compute_nullifier, merkle_leaf_hash, merkle_node_hash,
    };

    #[test]
    fn compress_matches_sip0002_blake3_bit_for_bit() {
        let fed_id = [0x11u8; 32];
        let secret = [0x22u8; 32];
        let lock_hash = [0x33u8; 32];
        let tree_id = 0x0403_0201u32;
        let amount = 0x0012_3456_789A_BCDEu64;

        // 1. note_id
        let expected_note_id = compute_note_id(&secret);
        let s = bytes32_to_words(&secret);
        let mut m = [0u32; 16];
        m[0..5].copy_from_slice(&NOTE_ID_PREFIX_WORDS);
        m[5] = NOTE_ID_WORD5_LO24 | ((s[0] & 0xff) << 24);
        for i in 0..7 {
            m[6 + i] = (s[i] >> 8) | ((s[i + 1] & 0xff) << 24);
        }
        m[13] = s[7] >> 8;
        let got_note_id = words_to_bytes32(&compress_block(IV, m, LEN_NOTE_ID, FLAGS_SINGLE_BLOCK));
        assert_eq!(got_note_id, expected_note_id);

        // 2. cm
        let expected_cm =
            compute_commitment(&fed_id, tree_id, amount, &lock_hash, &expected_note_id).unwrap();
        let (cm_p, cm_w13) = cm_b0_public_prefix(&fed_id, tree_id);
        let amt_lo = amount as u32;
        let amt_hi = (amount >> 32) as u32;
        let lh = bytes32_to_words(&lock_hash);
        let nid = bytes32_to_words(&expected_note_id);
        let mut m0 = [0u32; 16];
        m0[0..13].copy_from_slice(&cm_p);
        m0[13] = cm_w13 | ((amt_lo & 0xff) << 24);
        m0[14] = (amt_lo >> 8) | ((amt_hi & 0xff) << 24);
        m0[15] = (amt_hi >> 8) | ((lh[0] & 0xff) << 24);
        let cv = compress_block(IV, m0, LEN_CM_B0, FLAGS_BLOCK0_OF_2);
        let mut m1 = [0u32; 16];
        for i in 0..7 {
            m1[i] = (lh[i] >> 8) | ((lh[i + 1] & 0xff) << 24);
        }
        m1[7] = (lh[7] >> 8) | ((nid[0] & 0xff) << 24);
        for i in 0..7 {
            m1[8 + i] = (nid[i] >> 8) | ((nid[i + 1] & 0xff) << 24);
        }
        m1[15] = nid[7] >> 8;
        let got_cm = words_to_bytes32(&compress_block(cv, m1, LEN_CM_B1, FLAGS_BLOCK1_OF_2));
        assert_eq!(got_cm, expected_cm);

        // 3. nf
        let expected_nf = compute_nullifier(&fed_id, tree_id, &expected_cm, &secret);
        let (nf_p, nf_w13) = nf_b0_public_prefix(&fed_id, tree_id);
        let cmw = bytes32_to_words(&expected_cm);
        let mut m0 = [0u32; 16];
        m0[0..13].copy_from_slice(&nf_p);
        m0[13] = nf_w13 | ((cmw[0] & 0xff) << 24);
        m0[14] = (cmw[0] >> 8) | ((cmw[1] & 0xff) << 24);
        m0[15] = (cmw[1] >> 8) | ((cmw[2] & 0xff) << 24);
        let cv = compress_block(IV, m0, LEN_NF_B0, FLAGS_BLOCK0_OF_2);
        let mut m1 = [0u32; 16];
        for i in 0..5 {
            m1[i] = (cmw[i + 2] >> 8) | ((cmw[i + 3] & 0xff) << 24);
        }
        m1[5] = (cmw[7] >> 8) | ((s[0] & 0xff) << 24);
        for i in 0..7 {
            m1[6 + i] = (s[i] >> 8) | ((s[i + 1] & 0xff) << 24);
        }
        m1[13] = s[7] >> 8;
        let got_nf = words_to_bytes32(&compress_block(cv, m1, LEN_NF_B1, FLAGS_BLOCK1_OF_2));
        assert_eq!(got_nf, expected_nf);

        // 4. mleaf
        let expected_leaf = merkle_leaf_hash(&expected_cm);
        let mut m = [0u32; 16];
        m[0..5].copy_from_slice(&MLEAF_PREFIX_WORDS);
        m[5] = V1_LO16 | ((cmw[0] & 0xffff) << 16);
        for i in 0..7 {
            m[6 + i] = (cmw[i] >> 16) | ((cmw[i + 1] & 0xffff) << 16);
        }
        m[13] = cmw[7] >> 16;
        let got_leaf = words_to_bytes32(&compress_block(IV, m, LEN_MLEAF, FLAGS_SINGLE_BLOCK));
        assert_eq!(got_leaf, expected_leaf);

        // 5. mnode
        let right = [0x44u8; 32];
        let expected_node = merkle_node_hash(&expected_leaf, &right);
        let lw = bytes32_to_words(&expected_leaf);
        let rw = bytes32_to_words(&right);
        let mut m0 = [0u32; 16];
        m0[0..5].copy_from_slice(&MNODE_PREFIX_WORDS);
        m0[5] = V1_LO16 | ((lw[0] & 0xffff) << 16);
        for i in 0..7 {
            m0[6 + i] = (lw[i] >> 16) | ((lw[i + 1] & 0xffff) << 16);
        }
        m0[13] = (lw[7] >> 16) | ((rw[0] & 0xffff) << 16);
        m0[14] = (rw[0] >> 16) | ((rw[1] & 0xffff) << 16);
        m0[15] = (rw[1] >> 16) | ((rw[2] & 0xffff) << 16);
        let cv = compress_block(IV, m0, LEN_MNODE_B0, FLAGS_BLOCK0_OF_2);
        let mut m1 = [0u32; 16];
        for i in 0..5 {
            m1[i] = (rw[i + 2] >> 16) | ((rw[i + 3] & 0xffff) << 16);
        }
        m1[5] = rw[7] >> 16;
        let got_node = words_to_bytes32(&compress_block(cv, m1, LEN_MNODE_B1, FLAGS_BLOCK1_OF_2));
        assert_eq!(got_node, expected_node);
    }
}
