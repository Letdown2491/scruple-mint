//! SIP-0003 one-way sub-seeds and their portable `xslsubA...` envelope.
//!
//! A sub-seed takes the place of the BIP-39 master seed in every derivation of a second live
//! wallet, so the two wallets never share secrets, hint tags, or keys. The master wallet can
//! always derive it again, but a sub-seed reveals nothing about the master seed or its siblings.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{blake3_domain, DOMAIN_SUBSEED, DOMAIN_SUBSEED_TOKEN};
use crate::error::{CoreError, CoreResult};

/// Byte length of a sub-seed, the same as a BIP-39 master seed.
pub const SUBSEED_LEN: usize = 64;
/// Portable sub-seed envelope prefix (`xslsubA...`).
pub const SUBSEED_TOKEN_PREFIX: &str = "xslsubA";
/// Normative `SubSeedV1` binary version byte.
pub const SUBSEED_TOKEN_VERSION_V1: u8 = 0x01;
/// Exact character length of an encoded envelope (7-character prefix + 98 Base64url characters).
pub const SUBSEED_TOKEN_LEN: usize = SUBSEED_TOKEN_PREFIX.len() + (FRAMED_LEN * 4).div_ceil(3);

const INDEX_OFFSET: usize = 1;
const SEED_OFFSET: usize = INDEX_OFFSET + 4;
/// `version || u32_le(subseed_index) || sub_seed_64`
const PAYLOAD_LEN: usize = SEED_OFFSET + SUBSEED_LEN;
const CHECKSUM_LEN: usize = 4;
const FRAMED_LEN: usize = PAYLOAD_LEN + CHECKSUM_LEN;

/// Contents of an `xslsubA...` envelope. Holds full spending authority for its slot, so the
/// seed is wiped on drop and left out of `Debug` output.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SubSeedV1 {
    #[zeroize(skip)]
    pub subseed_index: u32,
    pub sub_seed: [u8; SUBSEED_LEN],
}

impl fmt::Debug for SubSeedV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubSeedV1")
            .field("subseed_index", &self.subseed_index)
            .field("sub_seed", &"<redacted>")
            .finish()
    }
}

fn validate_index(subseed_index: u32) -> CoreResult<()> {
    if subseed_index == 0 {
        return Err(CoreError::InvalidSubSeedIndex(subseed_index));
    }
    Ok(())
}

fn validate_seed(sub_seed: &[u8; SUBSEED_LEN]) -> CoreResult<()> {
    if sub_seed == &[0u8; SUBSEED_LEN] {
        return Err(CoreError::InvalidSubSeedToken("sub-seed is all zero"));
    }
    Ok(())
}

fn compute_checksum(payload: &[u8]) -> [u8; CHECKSUM_LEN] {
    let full = blake3_domain(DOMAIN_SUBSEED_TOKEN, payload);
    [full[0], full[1], full[2], full[3]]
}

/// Derive the 64-byte sub-seed for slot `subseed_index` per SIP-0003 §3.2:
///
/// `sub_seed_64 = BLAKE3_XOF("scruple-subseed-v1" || master_seed_64 || u32_le(subseed_index))[0..64]`
///
/// Index `0` is always an error: it never stands for the master seed itself, so an unset index
/// in a config file cannot hand the master seed to another device.
pub fn derive_sub_seed(
    master_seed: &[u8; 64],
    subseed_index: u32,
) -> CoreResult<Zeroizing<[u8; SUBSEED_LEN]>> {
    validate_index(subseed_index)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_SUBSEED);
    hasher.update(master_seed);
    hasher.update(&subseed_index.to_le_bytes());
    let mut sub_seed = Zeroizing::new([0u8; SUBSEED_LEN]);
    hasher.finalize_xof().fill(sub_seed.as_mut());
    Ok(sub_seed)
}

/// Encode a sub-seed as the canonical `xslsubA...` string per SIP-0003 §3.4.
///
/// The result can spend everything in its slot. Treat it like a recovery phrase.
pub fn encode_sub_seed_token(
    subseed_index: u32,
    sub_seed: &[u8; SUBSEED_LEN],
) -> CoreResult<Zeroizing<String>> {
    validate_index(subseed_index)?;
    validate_seed(sub_seed)?;

    let mut framed = Zeroizing::new([0u8; FRAMED_LEN]);
    framed[0] = SUBSEED_TOKEN_VERSION_V1;
    framed[INDEX_OFFSET..SEED_OFFSET].copy_from_slice(&subseed_index.to_le_bytes());
    framed[SEED_OFFSET..PAYLOAD_LEN].copy_from_slice(sub_seed);
    let checksum = compute_checksum(&framed[..PAYLOAD_LEN]);
    framed[PAYLOAD_LEN..].copy_from_slice(&checksum);

    // Sized up front so the string never reallocates and leaves a copy of the seed behind.
    let mut out = Zeroizing::new(String::with_capacity(SUBSEED_TOKEN_LEN));
    out.push_str(SUBSEED_TOKEN_PREFIX);
    URL_SAFE_NO_PAD.encode_string(framed.as_ref(), &mut out);
    Ok(out)
}

/// Strictly decode an `xslsubA...` string per SIP-0003 §3.4, checking the checksum before any
/// payload field. Surrounding whitespace is rejected too, so trim pasted or piped input first.
pub fn decode_sub_seed_token(encoded: &str) -> CoreResult<SubSeedV1> {
    let b64 = encoded
        .strip_prefix(SUBSEED_TOKEN_PREFIX)
        .ok_or(CoreError::InvalidSubSeedToken("expected prefix 'xslsubA'"))?;
    if encoded.len() != SUBSEED_TOKEN_LEN {
        return Err(CoreError::InvalidSubSeedToken("wrong length"));
    }
    // Room for the decoder's rounded-up estimate, so the buffer never reallocates.
    let mut framed = Zeroizing::new(Vec::with_capacity(base64::decoded_len_estimate(b64.len())));
    // The decoder's own error quotes a character of the input, so it is not passed on.
    URL_SAFE_NO_PAD
        .decode_vec(b64, &mut framed)
        .map_err(|_| CoreError::InvalidSubSeedToken("not canonical unpadded Base64url"))?;
    if framed.len() != FRAMED_LEN {
        return Err(CoreError::InvalidSubSeedToken("wrong length"));
    }

    let (payload, checksum) = framed.split_at(PAYLOAD_LEN);
    if checksum != compute_checksum(payload) {
        return Err(CoreError::InvalidSubSeedToken("checksum mismatch"));
    }
    if payload[0] != SUBSEED_TOKEN_VERSION_V1 {
        return Err(CoreError::InvalidSubSeedToken("unsupported version"));
    }
    let mut index = [0u8; 4];
    index.copy_from_slice(&payload[INDEX_OFFSET..SEED_OFFSET]);
    let mut decoded = SubSeedV1 {
        subseed_index: u32::from_le_bytes(index),
        sub_seed: [0u8; SUBSEED_LEN],
    };
    decoded.sub_seed.copy_from_slice(&payload[SEED_OFFSET..]);
    validate_index(decoded.subseed_index)?;
    validate_seed(&decoded.sub_seed)?;
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hd::{
        derive_note_secret, derive_send_note_secret, mnemonic_to_master_seed, parse_mnemonic_24,
    };
    use crate::sqisign::derive_child_seed;

    const MASTER_A: [u8; 64] = [0x11; 64];
    const A1_SEED: &str = "569fdd821a79028dde4d9f3820a8178af950aee201e7984528c5dcb8d6558b9c5ab391ddfdbc440388a5b62a2c1788547d750193682f763877b4ca99ad5eea58";
    const A1_TOKEN: &str = "xslsubAAQEAAABWn92CGnkCjd5NnzggqBeK-VCu4gHnmEUoxdy41lWLnFqzkd39vEQDiKW2KiwXiFR9dQGTaC92OHe0ypmtXupYToe9lA";
    const A2_SEED: &str = "c5fd1e8b9d1ded3453b387d697c7a40734b5298425248869a8534a8e651ea28301150ee7f9060abe5d0f0b2722c1269b2a18696f8be3e104ba6a680ee4bf3429";
    const A2_TOKEN: &str = "xslsubAAQIAAADF_R6LnR3tNFOzh9aXx6QHNLUphCUkiGmoU0qOZR6igwEVDuf5Bgq-XQ8LJyLBJpsqGGlvi-PhBLpqaA7kvzQpDPVsOg";
    const B1_SEED: &str = "dda57fcdb087a72bf088590fc72d11b20a0b6874d13e545bdf098f386061cd5cb59c45f057f666cc4306608094d939c459c88ea4a5f7a285b83b296b9485ad10";
    const B1_TOKEN: &str = "xslsubAAQEAAADdpX_NsIenK_CIWQ_HLRGyCgtodNE-VFvfCY84YGHNXLWcRfBX9mbMQwZggJTZOcRZyI6kpfeihbg7KWuUha0QA87XVQ";

    fn assert_vector(master: &[u8; 64], index: u32, seed_hex: &str, token: &str) {
        let seed = derive_sub_seed(master, index).unwrap();
        assert_eq!(hex::encode(seed.as_ref()), seed_hex);
        assert_eq!(encode_sub_seed_token(index, &seed).unwrap().as_str(), token);
        let decoded = decode_sub_seed_token(token).unwrap();
        assert_eq!(decoded.subseed_index, index);
        assert_eq!(decoded.sub_seed, *seed);
    }

    /// Frame arbitrary bytes with a correct checksum, to reach the checks behind it.
    fn token_with_valid_checksum(payload: &[u8]) -> String {
        let mut framed = payload.to_vec();
        framed.extend_from_slice(&compute_checksum(payload));
        format!("{SUBSEED_TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(framed))
    }

    fn payload(version: u8, index: u32, seed: [u8; 64]) -> Vec<u8> {
        [&[version][..], &index.to_le_bytes(), &seed].concat()
    }

    fn token_error(encoded: &str) -> &'static str {
        match decode_sub_seed_token(encoded) {
            Err(CoreError::InvalidSubSeedToken(reason)) => reason,
            other => panic!("expected InvalidSubSeedToken, got {other:?}"),
        }
    }

    #[test]
    fn sip_0003_vector_a() {
        assert_eq!(A1_TOKEN.len(), SUBSEED_TOKEN_LEN);
        assert_eq!(SUBSEED_TOKEN_LEN, 105);
        assert_vector(&MASTER_A, 1, A1_SEED, A1_TOKEN);
        assert_vector(&MASTER_A, 2, A2_SEED, A2_TOKEN);

        let seed = derive_sub_seed(&MASTER_A, 1).unwrap();
        let fed_id = [0xAA; 32];
        assert_eq!(
            hex::encode(derive_child_seed(&seed, 0)),
            "49e7a30ec8b397aec61f3fe1cab286ef4e95871d1c8edf98c5d49e0d04bbb44c"
        );
        assert_eq!(
            hex::encode(*derive_note_secret(&seed, &fed_id, 0, 0)),
            "4558e160691a3d7d4d816896e3d456ad603efb015535efd235a95c56efecddf5"
        );
        assert_eq!(
            hex::encode(*derive_send_note_secret(&seed, &fed_id, 0, 0)),
            "c201372935b57b9214df78bfdc7ea64d2b53bd9562fbf0751fe25490948c21f4"
        );
    }

    #[test]
    fn sip_0003_vector_b() {
        let phrase = format!("{}art", "abandon ".repeat(23));
        let master = mnemonic_to_master_seed(&parse_mnemonic_24(&phrase).unwrap(), "");
        assert_eq!(
            hex::encode(master.as_ref()),
            "408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840"
        );
        assert_vector(&master, 1, B1_SEED, B1_TOKEN);
    }

    #[test]
    fn index_zero_is_rejected_everywhere() {
        assert!(matches!(
            derive_sub_seed(&MASTER_A, 0),
            Err(CoreError::InvalidSubSeedIndex(0))
        ));
        assert!(matches!(
            encode_sub_seed_token(0, &[0x22; 64]),
            Err(CoreError::InvalidSubSeedIndex(0))
        ));
        assert!(matches!(
            decode_sub_seed_token(&token_with_valid_checksum(&payload(1, 0, [0x22; 64]))),
            Err(CoreError::InvalidSubSeedIndex(0))
        ));
    }

    #[test]
    fn highest_index_roundtrips() {
        let seed = derive_sub_seed(&MASTER_A, u32::MAX).unwrap();
        let token = encode_sub_seed_token(u32::MAX, &seed).unwrap();
        let decoded = decode_sub_seed_token(&token).unwrap();
        assert_eq!(decoded.subseed_index, u32::MAX);
        assert_eq!(decoded.sub_seed, *seed);
    }

    #[test]
    fn decoder_rejects_malformed_strings() {
        let body = A1_TOKEN.strip_prefix(SUBSEED_TOKEN_PREFIX).unwrap();
        for wrong_prefix in ["", "xslsubB", "XSLSUBA", "scashA", " xslsubA"] {
            assert_eq!(
                token_error(&format!("{wrong_prefix}{body}")),
                "expected prefix 'xslsubA'"
            );
        }

        for wrong_length in [
            SUBSEED_TOKEN_PREFIX.to_string(),
            A1_TOKEN[..104].to_string(),
            format!("{A1_TOKEN}A"),
            format!("{A1_TOKEN}=="),
            format!("{A1_TOKEN}\n"),
            token_with_valid_checksum(&payload(1, 1, [0x22; 64])[..68]),
            token_with_valid_checksum(&[payload(1, 1, [0x22; 64]), vec![0]].concat()),
        ] {
            assert_eq!(token_error(&wrong_length), "wrong length");
        }

        // The last character holds 4 unused bits. 'A' leaves them clear and 'B' does not, so
        // 'B' would decode to the same bytes in a lenient decoder.
        assert!(A1_TOKEN.ends_with('A'));
        let stem = &A1_TOKEN[..104];
        for not_canonical in [
            format!("{stem}B"),
            format!("{stem}="),
            A1_TOKEN.replace('-', "+"),
            A2_TOKEN.replace('_', "/"),
        ] {
            assert_eq!(
                token_error(&not_canonical),
                "not canonical unpadded Base64url"
            );
        }
    }

    #[test]
    fn decoder_catches_every_single_character_change() {
        for i in SUBSEED_TOKEN_PREFIX.len()..A1_TOKEN.len() {
            let mut bytes = A1_TOKEN.as_bytes().to_vec();
            bytes[i] = if bytes[i] == b'Q' { b'g' } else { b'Q' };
            let changed = String::from_utf8(bytes).unwrap();
            assert_eq!(token_error(&changed), "checksum mismatch", "character {i}");
        }
    }

    #[test]
    fn decoder_checks_payload_fields_behind_a_valid_checksum() {
        for version in [0, 2, 0xFF] {
            let token = token_with_valid_checksum(&payload(version, 1, [0x22; 64]));
            assert_eq!(token_error(&token), "unsupported version");
        }
        let zero = token_with_valid_checksum(&payload(1, 1, [0; 64]));
        assert_eq!(token_error(&zero), "sub-seed is all zero");
        assert!(matches!(
            encode_sub_seed_token(1, &[0; 64]),
            Err(CoreError::InvalidSubSeedToken("sub-seed is all zero"))
        ));
    }

    #[test]
    fn debug_output_hides_the_seed() {
        let decoded = decode_sub_seed_token(A1_TOKEN).unwrap();
        assert_eq!(
            format!("{decoded:?}"),
            "SubSeedV1 { subseed_index: 1, sub_seed: \"<redacted>\" }"
        );
    }
}
