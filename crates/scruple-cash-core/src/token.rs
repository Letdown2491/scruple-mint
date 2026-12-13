use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::codec::{Decoder, Encoder};
use crate::crypto::{blake3_domain, Hash32, DOMAIN_TOKEN};
use crate::error::{CoreError, CoreResult};
use crate::params::{validate_note_amount, MAX_TREE_LEAVES};

/// Portable bearer token string prefix (`scashA...`).
pub const TOKEN_PREFIX: &str = "scashA";
/// Normative TokenV1 binary version byte.
pub const TOKEN_VERSION_V1: u8 = 0x01;
/// 4-byte BLAKE3 integrity checksum length appended before Base64url encoding.
pub const TOKEN_CHECKSUM_LEN: usize = 4;

/// Maximum UTF-8 byte length of `gateway_url` in `TokenV1`.
pub const MAX_URL_LEN: usize = 256;
/// Maximum UTF-8 byte length of `memo` in `TokenV1`.
pub const MAX_MEMO_LEN: usize = 256;
/// Maximum byte length of an optional `lock_desc` in `CompactNote`.
pub const MAX_LOCK_DESC_LEN: usize = 512;
/// Maximum number of notes allowed in a single `TokenV1` payload.
pub const MAX_TOKEN_NOTES: usize = 256;

/// Flag bit 0 in `CompactNote::flags`: indicates an attached `lock_desc`.
pub const NOTE_FLAG_HAS_LOCK_DESCRIPTOR: u8 = 0x01;

/// Compact portable note entry carried inside a `TokenV1` (`scashA...`) bearer token.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CompactNote {
    #[zeroize(skip)]
    pub tree_id: u32,
    #[zeroize(skip)]
    pub leaf_index: u32,
    #[zeroize(skip)]
    pub amount: u64,
    pub secret: Hash32,
    #[zeroize(skip)]
    pub lock_desc: Option<Vec<u8>>,
}

impl CompactNote {
    pub fn validate(&self) -> CoreResult<()> {
        if self.leaf_index >= MAX_TREE_LEAVES {
            return Err(CoreError::InvalidToken(format!(
                "leaf_index {} >= MAX_TREE_LEAVES ({MAX_TREE_LEAVES})",
                self.leaf_index
            )));
        }
        validate_note_amount(self.amount)?;
        if let Some(desc) = &self.lock_desc {
            if desc.is_empty() || desc.len() > MAX_LOCK_DESC_LEN {
                return Err(CoreError::InvalidToken(format!(
                    "lock_desc length {} out of range 1..={MAX_LOCK_DESC_LEN}",
                    desc.len()
                )));
            }
        }
        Ok(())
    }

    pub fn encode(&self, enc: &mut Encoder) -> CoreResult<()> {
        self.validate()?;
        enc.write_varint(u64::from(self.tree_id));
        enc.write_varint(u64::from(self.leaf_index));
        enc.write_varint(self.amount);
        let flags = if self.lock_desc.is_some() {
            NOTE_FLAG_HAS_LOCK_DESCRIPTOR
        } else {
            0
        };
        enc.write_u8(flags);
        enc.write_bytes(&self.secret);
        if let Some(desc) = &self.lock_desc {
            enc.write_varint(desc.len() as u64);
            enc.write_bytes(desc);
        }
        Ok(())
    }

    pub fn decode(dec: &mut Decoder<'_>) -> CoreResult<Self> {
        let tree_id = dec.read_varint_u32(u32::MAX)?;
        let leaf_index = dec.read_varint_u32(MAX_TREE_LEAVES - 1)?;
        let amount = dec.read_varint()?;
        validate_note_amount(amount)?;
        let flags = dec.read_u8()?;
        if (flags & !NOTE_FLAG_HAS_LOCK_DESCRIPTOR) != 0 {
            return Err(CoreError::InvalidToken(format!(
                "reserved CompactNote flag bits set: 0x{flags:02x}"
            )));
        }
        let secret = dec.read_array::<32>()?;
        let lock_desc = if (flags & NOTE_FLAG_HAS_LOCK_DESCRIPTOR) != 0 {
            let lock_len = dec.read_varint_usize(MAX_LOCK_DESC_LEN)?;
            if lock_len == 0 {
                return Err(CoreError::InvalidToken(
                    "has_lock_descriptor flag set but lock_len == 0".into(),
                ));
            }
            Some(dec.read_exact(lock_len)?.to_vec())
        } else {
            None
        };
        Ok(Self {
            tree_id,
            leaf_index,
            amount,
            secret,
            lock_desc,
        })
    }
}

/// Canonical SIP-0002 v1.1 `TokenV1` bearer note bundle (`scashA...`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenV1 {
    pub version: u8,
    pub suite_id: u8,
    pub fed_id: Hash32,
    pub gateway_url: String,
    pub memo: String,
    pub notes: Vec<CompactNote>,
}

/// Compute the 4-byte BLAKE3 integrity checksum over raw `TokenV1` payload bytes:
///
/// `BLAKE3("scruple-ecash-token-v1" || payload)[0..4]`
pub fn compute_token_checksum(payload: &[u8]) -> [u8; TOKEN_CHECKSUM_LEN] {
    let full = blake3_domain(DOMAIN_TOKEN, payload);
    [full[0], full[1], full[2], full[3]]
}

impl TokenV1 {
    pub fn validate(&self) -> CoreResult<()> {
        if self.version != TOKEN_VERSION_V1 {
            return Err(CoreError::UnsupportedTokenVersion(self.version));
        }
        if self.suite_id == 0 {
            return Err(CoreError::InvalidToken("suite_id cannot be 0".into()));
        }
        if self.gateway_url.len() > MAX_URL_LEN {
            return Err(CoreError::InvalidToken(format!(
                "gateway_url length {} exceeds max {MAX_URL_LEN}",
                self.gateway_url.len()
            )));
        }
        if self.memo.len() > MAX_MEMO_LEN {
            return Err(CoreError::InvalidToken(format!(
                "memo length {} exceeds max {MAX_MEMO_LEN}",
                self.memo.len()
            )));
        }
        if self.notes.is_empty() || self.notes.len() > MAX_TOKEN_NOTES {
            return Err(CoreError::InvalidToken(format!(
                "note_count {} out of range 1..={MAX_TOKEN_NOTES}",
                self.notes.len()
            )));
        }
        for note in &self.notes {
            note.validate()?;
        }
        Ok(())
    }

    /// Encode raw `TokenV1` payload bytes (without checksum or `scashA` prefix).
    pub fn to_payload_bytes(&self) -> CoreResult<Vec<u8>> {
        self.validate()?;
        let mut enc = Encoder::with_capacity(128);
        enc.write_u8(self.version);
        enc.write_u8(self.suite_id);
        enc.write_bytes(&self.fed_id);
        enc.write_varint(self.gateway_url.len() as u64);
        enc.write_bytes(self.gateway_url.as_bytes());
        enc.write_varint(self.memo.len() as u64);
        enc.write_bytes(self.memo.as_bytes());
        enc.write_varint(self.notes.len() as u64);
        for note in &self.notes {
            note.encode(&mut enc)?;
        }
        Ok(enc.into_bytes())
    }

    /// Strictly decode raw `TokenV1` payload bytes (enforcing canonical varints and EOF).
    pub fn from_payload_bytes(payload: &[u8]) -> CoreResult<Self> {
        let mut dec = Decoder::new(payload);
        let version = dec.read_u8()?;
        if version != TOKEN_VERSION_V1 {
            return Err(CoreError::UnsupportedTokenVersion(version));
        }
        let suite_id = dec.read_u8()?;
        if suite_id == 0 {
            return Err(CoreError::InvalidToken("suite_id cannot be 0".into()));
        }
        let fed_id = dec.read_array::<32>()?;
        let url_len = dec.read_varint_usize(MAX_URL_LEN)?;
        let url_bytes = dec.read_exact(url_len)?;
        let gateway_url = std::str::from_utf8(url_bytes)
            .map_err(|e| CoreError::InvalidToken(format!("invalid UTF-8 in gateway_url: {e}")))?
            .to_string();
        let memo_len = dec.read_varint_usize(MAX_MEMO_LEN)?;
        let memo_bytes = dec.read_exact(memo_len)?;
        let memo = std::str::from_utf8(memo_bytes)
            .map_err(|e| CoreError::InvalidToken(format!("invalid UTF-8 in memo: {e}")))?
            .to_string();
        let note_count = dec.read_varint_usize(MAX_TOKEN_NOTES)?;
        if note_count == 0 {
            return Err(CoreError::InvalidToken("note_count cannot be 0".into()));
        }
        let mut notes = Vec::with_capacity(note_count.min(dec.remaining() / 36));
        for _ in 0..note_count {
            notes.push(CompactNote::decode(&mut dec)?);
        }
        dec.ensure_eof()?;
        Ok(Self {
            version,
            suite_id,
            fed_id,
            gateway_url,
            memo,
            notes,
        })
    }

    /// Encode into the canonical portable `scashA...` string with 4-byte BLAKE3 checksum
    /// and unpadded URL-safe Base64 (`RFC 4648 §5`).
    pub fn encode_string(&self) -> CoreResult<String> {
        let mut framed = self.to_payload_bytes()?;
        let checksum = compute_token_checksum(&framed);
        framed.extend_from_slice(&checksum);

        let mut out = String::with_capacity(TOKEN_PREFIX.len() + (framed.len() * 4).div_ceil(3));
        out.push_str(TOKEN_PREFIX);
        URL_SAFE_NO_PAD.encode_string(&framed, &mut out);
        Ok(out)
    }

    /// Strictly decode a `scashA...` token string, verifying prefix, Base64url encoding,
    /// 4-byte BLAKE3 checksum, canonical varints, bounds, and zero trailing bytes.
    pub fn decode_string(encoded: &str) -> CoreResult<Self> {
        let trimmed = encoded.trim();
        let b64 = trimmed
            .strip_prefix(TOKEN_PREFIX)
            .ok_or(CoreError::InvalidTokenPrefix)?;
        let raw = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|e| CoreError::InvalidTokenBase64(e.to_string()))?;
        if raw.len() < TOKEN_CHECKSUM_LEN {
            return Err(CoreError::InvalidTokenChecksum);
        }
        let (payload, checksum) = raw.split_at(raw.len() - TOKEN_CHECKSUM_LEN);
        let expected = compute_token_checksum(payload);
        if checksum != expected {
            return Err(CoreError::InvalidTokenChecksum);
        }
        Self::from_payload_bytes(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::locks::{LockDescriptor, P2pkLock};
    use crate::params::SUITE_PQ_STARK_BLAKE3;
    use crate::sqisign::PK_LEN;

    #[test]
    fn scash_token_roundtrip_size_budget_and_tamper_rejection() {
        let token = TokenV1 {
            version: TOKEN_VERSION_V1,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            fed_id: [0x11u8; 32],
            gateway_url: "https://mint.scruple.money".into(),
            memo: "".into(),
            notes: vec![CompactNote {
                tree_id: 0,
                leaf_index: 42,
                amount: 12_345_678,
                secret: [0x77u8; 32],
                lock_desc: None,
            }],
        };

        let encoded = token.encode_string().unwrap();
        assert!(encoded.starts_with("scashA"));
        // Compact bearer size budget (~135-150 chars for 26-char URL + 1 note + checksum).
        assert!(encoded.len() < 160, "encoded len = {}", encoded.len());

        let decoded = TokenV1::decode_string(&encoded).unwrap();
        assert_eq!(decoded, token);

        // Single character corruption caught by 4-byte BLAKE3 checksum.
        let mut bytes = encoded.clone().into_bytes();
        let last = bytes.len() - 1;
        bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
        let corrupted = String::from_utf8(bytes).unwrap();
        assert!(matches!(
            TokenV1::decode_string(&corrupted),
            Err(CoreError::InvalidTokenChecksum) | Err(CoreError::InvalidTokenBase64(_))
        ));

        // Truncated token rejected.
        assert!(TokenV1::decode_string(&encoded[..encoded.len() - 2]).is_err());

        // Wrong prefix rejected.
        assert!(matches!(
            TokenV1::decode_string("cashuA1234"),
            Err(CoreError::InvalidTokenPrefix)
        ));
    }

    #[test]
    fn scash_token_strict_decode_rejects_bad_varints_trailing_bytes_zero_amount_and_flags() {
        let lock = LockDescriptor::P2pk(P2pkLock {
            receiver_pk: [0x10; PK_LEN],
            locktime: 1_800_000_000,
            refund_pk: [0x20; PK_LEN],
        });
        let locked_token = TokenV1 {
            version: TOKEN_VERSION_V1,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            fed_id: [0x22u8; 32],
            gateway_url: "https://g1.scruple.money".into(),
            memo: "coffee".into(),
            notes: vec![CompactNote {
                tree_id: 1,
                leaf_index: 99,
                amount: 500,
                secret: [0x33u8; 32],
                lock_desc: Some(lock.to_bytes()),
            }],
        };
        let s = locked_token.encode_string().unwrap();
        assert_eq!(TokenV1::decode_string(&s).unwrap(), locked_token);

        // Helper to frame arbitrary payload with valid checksum so we test parser strictness.
        let frame_with_valid_checksum = |payload: &[u8]| -> String {
            let chk = compute_token_checksum(payload);
            let mut buf = payload.to_vec();
            buf.extend_from_slice(&chk);
            format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(buf))
        };

        // Trailing byte after valid payload must be rejected even with valid checksum!
        let mut with_trailing = locked_token.to_payload_bytes().unwrap();
        with_trailing.push(0x00);
        assert!(matches!(
            TokenV1::decode_string(&frame_with_valid_checksum(&with_trailing)),
            Err(CoreError::TrailingBytes(1))
        ));

        // Non-canonical overlong varint in url_len ([0x80, 0x00]) must be rejected.
        let mut bad_varint = vec![TOKEN_VERSION_V1, SUITE_PQ_STARK_BLAKE3];
        bad_varint.extend_from_slice(&[0x11u8; 32]);
        bad_varint.extend_from_slice(&[0x80, 0x00]); // non-canonical 0
        assert!(matches!(
            TokenV1::decode_string(&frame_with_valid_checksum(&bad_varint)),
            Err(CoreError::NonCanonicalVarint)
        ));

        // Zero-amount note rejected on encode AND decode.
        let zero_note = TokenV1 {
            version: TOKEN_VERSION_V1,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            fed_id: [0x11u8; 32],
            gateway_url: "".into(),
            memo: "".into(),
            notes: vec![CompactNote {
                tree_id: 0,
                leaf_index: 0,
                amount: 0,
                secret: [0x01; 32],
                lock_desc: None,
            }],
        };
        assert!(matches!(
            zero_note.encode_string(),
            Err(CoreError::InvalidAmount(0))
        ));

        // Reserved flag bit 0x02 rejected on decode.
        let mut bad_flags = vec![TOKEN_VERSION_V1, SUITE_PQ_STARK_BLAKE3];
        bad_flags.extend_from_slice(&[0x11u8; 32]);
        bad_flags.push(0); // url_len = 0
        bad_flags.push(0); // memo_len = 0
        bad_flags.push(1); // note_count = 1
        bad_flags.push(0); // tree_id = 0
        bad_flags.push(0); // leaf_index = 0
        bad_flags.push(1); // amount = 1
        bad_flags.push(0x02); // reserved flag bit
        bad_flags.extend_from_slice(&[0x44u8; 32]);
        assert!(matches!(
            TokenV1::decode_string(&frame_with_valid_checksum(&bad_flags)),
            Err(CoreError::InvalidToken(_))
        ));
    }
}
