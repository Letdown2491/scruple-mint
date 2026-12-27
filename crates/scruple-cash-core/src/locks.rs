use serde::{Deserialize, Serialize};

use crate::codec::{Decoder, Encoder};
use crate::crypto::{
    blake3_domain, compute_htlc_sha256_digest, Hash32, DOMAIN_HTLC, DOMAIN_HTLC_SHA256, DOMAIN_P2PK,
};
use crate::error::{CoreError, CoreResult};
use crate::serde_hex::{hex176, hex32, hex83};
use crate::sqisign::{check_signature_hints_fast, verify_signature, PK_LEN, SIG_LEN};

/// Wire tag for `LockDescriptor::P2pk`.
pub const LOCK_TAG_P2PK: u8 = 0x01;
/// Wire tag for `LockDescriptor::Htlc`.
pub const LOCK_TAG_HTLC: u8 = 0x02;
/// Wire tag for `LockDescriptor::HtlcSha256` (Lightning-compatible SHA-256 HTLC).
pub const LOCK_TAG_HTLC_SHA256: u8 = 0x03;

/// Post-Quantum P2PK lock using native SQIsign Round-3 Level 1 keys.
///
/// ```text
/// lock_hash = BLAKE3("scruple-ecash-p2pk-v1" || receiver_pk_83 || u64_le(locktime) || refund_pk_83)
/// ```
///
/// Evaluated strictly against the federation's BFT consensus `epoch_timestamp` (never local wall clock):
/// - If `locktime == 0` or `epoch_timestamp < locktime`: requires valid SQIsign sig from `receiver_pk`.
/// - If `locktime > 0` and `epoch_timestamp >= locktime`: accepts valid SQIsign sig from either `receiver_pk` or `refund_pk`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pkLock {
    #[serde(with = "hex83")]
    pub receiver_pk: [u8; PK_LEN],
    pub locktime: u64,
    #[serde(with = "hex83")]
    pub refund_pk: [u8; PK_LEN],
}

fn verify_sqisign_sig(
    pk: &[u8; PK_LEN],
    spend_digest: &Hash32,
    sig: &[u8; SIG_LEN],
) -> CoreResult<()> {
    check_signature_hints_fast(pk, sig)?;
    verify_signature(pk, spend_digest, sig)
}

fn ensure_refund_locktime_reached(locktime: u64, epoch_timestamp: u64) -> CoreResult<()> {
    if locktime == 0 || epoch_timestamp < locktime {
        return Err(CoreError::LocktimeNotReached {
            epoch_timestamp,
            locktime,
        });
    }
    Ok(())
}

impl P2pkLock {
    pub fn lock_hash(&self) -> Hash32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(DOMAIN_P2PK);
        hasher.update(&self.receiver_pk);
        hasher.update(&self.locktime.to_le_bytes());
        hasher.update(&self.refund_pk);
        *hasher.finalize().as_bytes()
    }

    pub fn verify_spend(
        &self,
        spend_digest: &Hash32,
        witness: &P2pkWitness,
        epoch_timestamp: u64,
    ) -> CoreResult<()> {
        match witness {
            P2pkWitness::Receiver { sig } => {
                verify_sqisign_sig(&self.receiver_pk, spend_digest, sig)
            }
            P2pkWitness::Refund { sig } => {
                ensure_refund_locktime_reached(self.locktime, epoch_timestamp)?;
                verify_sqisign_sig(&self.refund_pk, spend_digest, sig)
            }
        }
    }

    pub fn encode(&self, enc: &mut Encoder) {
        enc.write_u8(LOCK_TAG_P2PK);
        enc.write_bytes(&self.receiver_pk);
        enc.write_u64_le(self.locktime);
        enc.write_bytes(&self.refund_pk);
    }

    pub fn decode_body(dec: &mut Decoder<'_>) -> CoreResult<Self> {
        let receiver_pk = dec.read_array::<PK_LEN>()?;
        let locktime = dec.read_u64_le()?;
        let refund_pk = dec.read_array::<PK_LEN>()?;
        Ok(Self {
            receiver_pk,
            locktime,
            refund_pk,
        })
    }
}

/// Authorization witness for spending a `P2pkLock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "path", rename_all = "snake_case")]
pub enum P2pkWitness {
    Receiver {
        #[serde(with = "hex176")]
        sig: [u8; SIG_LEN],
    },
    Refund {
        #[serde(with = "hex176")]
        sig: [u8; SIG_LEN],
    },
}

/// Borrowed view of the shared HTLC lock fields common to both BLAKE3 (`0x02`) and SHA-256 (`0x03`).
struct HtlcLockFields<'a> {
    htlc_digest: &'a Hash32,
    receiver_pk: &'a [u8; PK_LEN],
    locktime: u64,
    refund_pk: &'a [u8; PK_LEN],
}

fn htlc_lock_hash(domain: &[u8], fields: &HtlcLockFields<'_>) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(fields.htlc_digest);
    hasher.update(fields.receiver_pk);
    hasher.update(&fields.locktime.to_le_bytes());
    hasher.update(fields.refund_pk);
    *hasher.finalize().as_bytes()
}

fn verify_htlc_spend(
    fields: &HtlcLockFields<'_>,
    digest_fn: fn(&Hash32) -> Hash32,
    spend_digest: &Hash32,
    witness: &HtlcWitness,
    epoch_timestamp: u64,
) -> CoreResult<()> {
    match witness {
        HtlcWitness::Claim { preimage, sig } => {
            if fields.locktime > 0 && epoch_timestamp >= fields.locktime {
                return Err(CoreError::LocktimeExpired {
                    epoch_timestamp,
                    locktime: fields.locktime,
                });
            }
            if digest_fn(preimage) != *fields.htlc_digest {
                return Err(CoreError::HtlcPreimageMismatch);
            }
            verify_sqisign_sig(fields.receiver_pk, spend_digest, sig)
        }
        HtlcWitness::Refund { sig } => {
            ensure_refund_locktime_reached(fields.locktime, epoch_timestamp)?;
            verify_sqisign_sig(fields.refund_pk, spend_digest, sig)
        }
    }
}

fn encode_htlc_lock(tag: u8, fields: &HtlcLockFields<'_>, enc: &mut Encoder) {
    enc.write_u8(tag);
    enc.write_bytes(fields.htlc_digest);
    enc.write_bytes(fields.receiver_pk);
    enc.write_u64_le(fields.locktime);
    enc.write_bytes(fields.refund_pk);
}

fn decode_htlc_lock_body(
    dec: &mut Decoder<'_>,
) -> CoreResult<(Hash32, [u8; PK_LEN], u64, [u8; PK_LEN])> {
    let htlc_digest = dec.read_array::<32>()?;
    let receiver_pk = dec.read_array::<PK_LEN>()?;
    let locktime = dec.read_u64_le()?;
    let refund_pk = dec.read_array::<PK_LEN>()?;
    Ok((htlc_digest, receiver_pk, locktime, refund_pk))
}

/// Compute a BLAKE3 HTLC preimage commitment:
///
/// `htlc_digest = BLAKE3("scruple-ecash-htlc-v1" || preimage_32)`
pub fn compute_htlc_digest(preimage: &Hash32) -> Hash32 {
    blake3_domain(DOMAIN_HTLC, preimage)
}

/// Post-Quantum BLAKE3 HTLC lock with native SQIsign Round-3 Level 1 keys.
///
/// ```text
/// htlc_digest = BLAKE3("scruple-ecash-htlc-v1" || preimage_32)
/// lock_hash   = BLAKE3("scruple-ecash-htlc-v1" || htlc_digest || receiver_pk_83 || u64_le(locktime) || refund_pk_83)
/// ```
///
/// Evaluated strictly against BFT consensus `epoch_timestamp`:
/// - **Claim path (`locktime == 0 || epoch_timestamp < locktime`):** requires `preimage` matching `htlc_digest`
///   and a valid SQIsign signature from `receiver_pk` over `spend_digest`.
/// - **Refund path (`locktime > 0 && epoch_timestamp >= locktime`):** requires a valid SQIsign signature
///   from `refund_pk` over `spend_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtlcLock {
    #[serde(with = "hex32")]
    pub htlc_digest: Hash32,
    #[serde(with = "hex83")]
    pub receiver_pk: [u8; PK_LEN],
    pub locktime: u64,
    #[serde(with = "hex83")]
    pub refund_pk: [u8; PK_LEN],
}

impl HtlcLock {
    fn fields(&self) -> HtlcLockFields<'_> {
        HtlcLockFields {
            htlc_digest: &self.htlc_digest,
            receiver_pk: &self.receiver_pk,
            locktime: self.locktime,
            refund_pk: &self.refund_pk,
        }
    }

    pub fn lock_hash(&self) -> Hash32 {
        htlc_lock_hash(DOMAIN_HTLC, &self.fields())
    }

    pub fn verify_spend(
        &self,
        spend_digest: &Hash32,
        witness: &HtlcWitness,
        epoch_timestamp: u64,
    ) -> CoreResult<()> {
        verify_htlc_spend(
            &self.fields(),
            compute_htlc_digest,
            spend_digest,
            witness,
            epoch_timestamp,
        )
    }

    pub fn encode(&self, enc: &mut Encoder) {
        encode_htlc_lock(LOCK_TAG_HTLC, &self.fields(), enc);
    }

    pub fn decode_body(dec: &mut Decoder<'_>) -> CoreResult<Self> {
        let (htlc_digest, receiver_pk, locktime, refund_pk) = decode_htlc_lock_body(dec)?;
        Ok(Self {
            htlc_digest,
            receiver_pk,
            locktime,
            refund_pk,
        })
    }
}

/// Authorization witness for spending an `HtlcLock` or `HtlcSha256Lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "path", rename_all = "snake_case")]
pub enum HtlcWitness {
    Claim {
        #[serde(with = "hex32")]
        preimage: Hash32,
        #[serde(with = "hex176")]
        sig: [u8; SIG_LEN],
    },
    Refund {
        #[serde(with = "hex176")]
        sig: [u8; SIG_LEN],
    },
}

/// Lightning-compatible SHA-256 HTLC lock with native SQIsign Round-3 Level 1 keys (tag `0x03`).
///
/// ```text
/// htlc_digest = SHA256(preimage_32)
/// lock_hash   = BLAKE3("scruple-ecash-htlc-sha256-v1" || htlc_digest || receiver_pk_83 || u64_le(locktime) || refund_pk_83)
/// ```
///
/// Evaluated strictly against BFT consensus `epoch_timestamp`:
/// - **Claim path (`locktime == 0 || epoch_timestamp < locktime`):** requires exact 32-byte
///   `preimage` satisfying `SHA256(preimage) == htlc_digest` and a valid SQIsign signature
///   from `receiver_pk` over `spend_digest`.
/// - **Refund path (`locktime > 0 && epoch_timestamp >= locktime`):** requires a valid SQIsign
///   signature from `refund_pk` over `spend_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtlcSha256Lock {
    #[serde(with = "hex32")]
    pub htlc_digest: Hash32,
    #[serde(with = "hex83")]
    pub receiver_pk: [u8; PK_LEN],
    pub locktime: u64,
    #[serde(with = "hex83")]
    pub refund_pk: [u8; PK_LEN],
}

impl HtlcSha256Lock {
    fn fields(&self) -> HtlcLockFields<'_> {
        HtlcLockFields {
            htlc_digest: &self.htlc_digest,
            receiver_pk: &self.receiver_pk,
            locktime: self.locktime,
            refund_pk: &self.refund_pk,
        }
    }

    pub fn lock_hash(&self) -> Hash32 {
        htlc_lock_hash(DOMAIN_HTLC_SHA256, &self.fields())
    }

    pub fn verify_spend(
        &self,
        spend_digest: &Hash32,
        witness: &HtlcWitness,
        epoch_timestamp: u64,
    ) -> CoreResult<()> {
        verify_htlc_spend(
            &self.fields(),
            compute_htlc_sha256_digest,
            spend_digest,
            witness,
            epoch_timestamp,
        )
    }

    pub fn encode(&self, enc: &mut Encoder) {
        encode_htlc_lock(LOCK_TAG_HTLC_SHA256, &self.fields(), enc);
    }

    pub fn decode_body(dec: &mut Decoder<'_>) -> CoreResult<Self> {
        let (htlc_digest, receiver_pk, locktime, refund_pk) = decode_htlc_lock_body(dec)?;
        Ok(Self {
            htlc_digest,
            receiver_pk,
            locktime,
            refund_pk,
        })
    }
}

/// Canonical serializable lock descriptor carried inside `scashA` tokens and spend authorizations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LockDescriptor {
    P2pk(P2pkLock),
    Htlc(HtlcLock),
    HtlcSha256(HtlcSha256Lock),
}

impl LockDescriptor {
    /// Wire tag byte identifying this lock descriptor variant.
    pub fn tag(&self) -> u8 {
        match self {
            Self::P2pk(_) => LOCK_TAG_P2PK,
            Self::Htlc(_) => LOCK_TAG_HTLC,
            Self::HtlcSha256(_) => LOCK_TAG_HTLC_SHA256,
        }
    }

    pub fn lock_hash(&self) -> Hash32 {
        match self {
            Self::P2pk(p) => p.lock_hash(),
            Self::Htlc(h) => h.lock_hash(),
            Self::HtlcSha256(h) => h.lock_hash(),
        }
    }

    /// Verify that a 32-byte `preimage` matches this HTLC lock's digest (`0x02` BLAKE3 or `0x03`
    /// SHA-256). Always returns `false` for non-HTLC locks (`P2pk`).
    pub fn verify_htlc_preimage(&self, preimage: &Hash32) -> bool {
        match self {
            Self::Htlc(h) => compute_htlc_digest(preimage) == h.htlc_digest,
            Self::HtlcSha256(h) => compute_htlc_sha256_digest(preimage) == h.htlc_digest,
            Self::P2pk(_) => false,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(210);
        match self {
            Self::P2pk(p) => p.encode(&mut enc),
            Self::Htlc(h) => h.encode(&mut enc),
            Self::HtlcSha256(h) => h.encode(&mut enc),
        }
        enc.into_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> CoreResult<Self> {
        let mut dec = Decoder::new(bytes);
        let tag = dec.read_u8()?;
        let desc = match tag {
            LOCK_TAG_P2PK => Self::P2pk(P2pkLock::decode_body(&mut dec)?),
            LOCK_TAG_HTLC => Self::Htlc(HtlcLock::decode_body(&mut dec)?),
            LOCK_TAG_HTLC_SHA256 => Self::HtlcSha256(HtlcSha256Lock::decode_body(&mut dec)?),
            other => {
                return Err(CoreError::InvalidLockDescriptor(format!(
                    "unsupported lock descriptor tag 0x{other:02x}"
                )))
            }
        };
        dec.ensure_eof()?;
        Ok(desc)
    }
}

/// Combined witness enum corresponding to `LockDescriptor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LockWitness {
    P2pk(P2pkWitness),
    Htlc(HtlcWitness),
    HtlcSha256(HtlcWitness),
}

/// Complete external authorization entry attached to a `/v1/swap` or `/v1/melt/xsl` request
/// for an input index whose `in_lock_hashes[input_index] != [0u8; 32]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockAuthorization {
    pub input_index: usize,
    pub descriptor: LockDescriptor,
    pub witness: LockWitness,
}

impl LockAuthorization {
    /// Verify that `descriptor.lock_hash() == expected_lock_hash` and that `witness` satisfies
    /// the descriptor against `spend_digest` and BFT consensus `epoch_timestamp`.
    pub fn verify(
        &self,
        expected_lock_hash: &Hash32,
        spend_digest: &Hash32,
        epoch_timestamp: u64,
    ) -> CoreResult<()> {
        verify_lock_spend(
            expected_lock_hash,
            &self.descriptor,
            &self.witness,
            spend_digest,
            epoch_timestamp,
        )
    }

    /// Return `true` if this authorization uses an HTLC `Claim` witness (`0x02` or `0x03`).
    pub fn is_htlc_claim(&self) -> bool {
        matches!(
            &self.witness,
            LockWitness::Htlc(HtlcWitness::Claim { .. })
                | LockWitness::HtlcSha256(HtlcWitness::Claim { .. })
        )
    }

    /// Extract the 32-byte preimage if this authorization is a matched HTLC `Claim` (`0x02` or `0x03`).
    pub fn claimed_htlc_preimage(&self) -> Option<Hash32> {
        match (&self.descriptor, &self.witness) {
            (LockDescriptor::Htlc(_), LockWitness::Htlc(HtlcWitness::Claim { preimage, .. }))
            | (
                LockDescriptor::HtlcSha256(_),
                LockWitness::HtlcSha256(HtlcWitness::Claim { preimage, .. }),
            ) => Some(*preimage),
            _ => None,
        }
    }
}

/// Verify a conditional lock spend against `expected_lock_hash`, `spend_digest`, and consensus `epoch_timestamp`.
pub fn verify_lock_spend(
    expected_lock_hash: &Hash32,
    descriptor: &LockDescriptor,
    witness: &LockWitness,
    spend_digest: &Hash32,
    epoch_timestamp: u64,
) -> CoreResult<()> {
    if descriptor.lock_hash() != *expected_lock_hash {
        return Err(CoreError::LockHashMismatch);
    }
    match (descriptor, witness) {
        (LockDescriptor::P2pk(lock), LockWitness::P2pk(w)) => {
            lock.verify_spend(spend_digest, w, epoch_timestamp)
        }
        (LockDescriptor::Htlc(lock), LockWitness::Htlc(w)) => {
            lock.verify_spend(spend_digest, w, epoch_timestamp)
        }
        (LockDescriptor::HtlcSha256(lock), LockWitness::HtlcSha256(w)) => {
            lock.verify_spend(spend_digest, w, epoch_timestamp)
        }
        _ => Err(CoreError::InvalidLockDescriptor(
            "lock witness type does not match lock descriptor".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqisign::{generate_keypair_from_seed, sign_message};

    #[test]
    fn p2pk_receiver_and_refund_respect_epoch_timestamp() {
        let (rx_pk, rx_sk) = generate_keypair_from_seed([0x01u8; 32]);
        let (rf_pk, rf_sk) = generate_keypair_from_seed([0x02u8; 32]);
        let lock = P2pkLock {
            receiver_pk: rx_pk,
            locktime: 1_800_000_000,
            refund_pk: rf_pk,
        };
        let desc = LockDescriptor::P2pk(lock.clone());
        let encoded = desc.to_bytes();
        assert_eq!(LockDescriptor::from_bytes(&encoded).unwrap(), desc);

        let spend_digest = [0xABu8; 32];
        let rx_sig = sign_message(&rx_sk, &spend_digest).unwrap();
        let rf_sig = sign_message(&rf_sk, &spend_digest).unwrap();

        let lock_hash = lock.lock_hash();

        // Before locktime: receiver succeeds, refund fails.
        verify_lock_spend(
            &lock_hash,
            &desc,
            &LockWitness::P2pk(P2pkWitness::Receiver { sig: rx_sig }),
            &spend_digest,
            1_799_999_999,
        )
        .expect("receiver before locktime");
        assert!(matches!(
            verify_lock_spend(
                &lock_hash,
                &desc,
                &LockWitness::P2pk(P2pkWitness::Refund { sig: rf_sig }),
                &spend_digest,
                1_799_999_999,
            ),
            Err(CoreError::LocktimeNotReached { .. })
        ));

        // At/after locktime: both receiver and refund succeed.
        verify_lock_spend(
            &lock_hash,
            &desc,
            &LockWitness::P2pk(P2pkWitness::Receiver { sig: rx_sig }),
            &spend_digest,
            1_800_000_000,
        )
        .expect("receiver at locktime");
        verify_lock_spend(
            &lock_hash,
            &desc,
            &LockWitness::P2pk(P2pkWitness::Refund { sig: rf_sig }),
            &spend_digest,
            1_800_000_000,
        )
        .expect("refund at locktime");

        // Tampered spend_digest fails.
        assert!(verify_lock_spend(
            &lock_hash,
            &desc,
            &LockWitness::P2pk(P2pkWitness::Receiver { sig: rx_sig }),
            &[0xCDu8; 32],
            1_799_999_999,
        )
        .is_err());
    }

    #[test]
    fn htlc_claim_and_refund_enforce_preimage_and_epoch_timestamp() {
        let (rx_pk, rx_sk) = generate_keypair_from_seed([0x03u8; 32]);
        let (rf_pk, rf_sk) = generate_keypair_from_seed([0x04u8; 32]);
        let preimage = [0x99u8; 32];
        let htlc_digest = compute_htlc_digest(&preimage);
        let lock = HtlcLock {
            htlc_digest,
            receiver_pk: rx_pk,
            locktime: 1_800_000_600,
            refund_pk: rf_pk,
        };
        let desc = LockDescriptor::Htlc(lock.clone());
        assert_eq!(LockDescriptor::from_bytes(&desc.to_bytes()).unwrap(), desc);

        let spend_digest = [0xEEu8; 32];
        let rx_sig = sign_message(&rx_sk, &spend_digest).unwrap();
        let rf_sig = sign_message(&rf_sk, &spend_digest).unwrap();
        let lock_hash = lock.lock_hash();

        // Claim before locktime with valid preimage succeeds.
        verify_lock_spend(
            &lock_hash,
            &desc,
            &LockWitness::Htlc(HtlcWitness::Claim {
                preimage,
                sig: rx_sig,
            }),
            &spend_digest,
            1_800_000_599,
        )
        .expect("valid HTLC claim");

        // Wrong preimage rejected.
        assert!(matches!(
            verify_lock_spend(
                &lock_hash,
                &desc,
                &LockWitness::Htlc(HtlcWitness::Claim {
                    preimage: [0x00u8; 32],
                    sig: rx_sig,
                }),
                &spend_digest,
                1_800_000_599,
            ),
            Err(CoreError::HtlcPreimageMismatch)
        ));

        // Claim at/after locktime rejected.
        assert!(matches!(
            verify_lock_spend(
                &lock_hash,
                &desc,
                &LockWitness::Htlc(HtlcWitness::Claim {
                    preimage,
                    sig: rx_sig,
                }),
                &spend_digest,
                1_800_000_600,
            ),
            Err(CoreError::LocktimeExpired { .. })
        ));

        // Refund before locktime rejected, at/after locktime succeeds.
        assert!(matches!(
            verify_lock_spend(
                &lock_hash,
                &desc,
                &LockWitness::Htlc(HtlcWitness::Refund { sig: rf_sig }),
                &spend_digest,
                1_800_000_599,
            ),
            Err(CoreError::LocktimeNotReached { .. })
        ));
        verify_lock_spend(
            &lock_hash,
            &desc,
            &LockWitness::Htlc(HtlcWitness::Refund { sig: rf_sig }),
            &spend_digest,
            1_800_000_600,
        )
        .expect("valid HTLC refund");
    }

    #[test]
    fn htlc_sha256_known_test_vectors_and_wire_json_roundtrip() {
        // Standard SHA-256([0x00; 32]) test vector.
        let zeros = [0u8; 32];
        assert_eq!(
            hex::encode(compute_htlc_sha256_digest(&zeros)),
            "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"
        );
        // Standard sequential 32-byte BOLT-style preimage 0x00..=0x1f.
        let seq_preimage: Hash32 = core::array::from_fn(|i| i as u8);
        let expected_seq_digest =
            "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd";
        let sha_digest = compute_htlc_sha256_digest(&seq_preimage);
        assert_eq!(hex::encode(sha_digest), expected_seq_digest);
        // Plain SHA-256 digest MUST differ from domain-tagged BLAKE3 HTLC digest.
        assert_ne!(sha_digest, compute_htlc_digest(&seq_preimage));

        let (rx_pk, _) = generate_keypair_from_seed([0x11u8; 32]);
        let (rf_pk, _) = generate_keypair_from_seed([0x12u8; 32]);
        let locktime = 1_800_001_234u64;
        let lock = HtlcSha256Lock {
            htlc_digest: sha_digest,
            receiver_pk: rx_pk,
            locktime,
            refund_pk: rf_pk,
        };

        // Verify exact lock_hash preimage order & endianness against SIP-0002.
        let mut manual = blake3::Hasher::new();
        manual.update(b"scruple-ecash-htlc-sha256-v1");
        manual.update(&sha_digest);
        manual.update(&rx_pk);
        manual.update(&locktime.to_le_bytes());
        manual.update(&rf_pk);
        assert_eq!(lock.lock_hash(), *manual.finalize().as_bytes());

        // Verify exact 207-byte binary wire layout: 0x03 || digest(32) || rx_pk(83) || locktime_le(8) || rf_pk(83).
        let desc = LockDescriptor::HtlcSha256(lock.clone());
        assert_eq!(desc.tag(), LOCK_TAG_HTLC_SHA256);
        let encoded = desc.to_bytes();
        assert_eq!(encoded.len(), 207);
        assert_eq!(encoded[0], 0x03);
        assert_eq!(&encoded[1..33], &sha_digest);
        assert_eq!(&encoded[33..116], &rx_pk);
        assert_eq!(&encoded[116..124], &locktime.to_le_bytes());
        assert_eq!(&encoded[124..207], &rf_pk);
        assert_eq!(LockDescriptor::from_bytes(&encoded).unwrap(), desc);

        // Trailing bytes rejected.
        let mut with_trailing = encoded.clone();
        with_trailing.push(0x00);
        assert!(LockDescriptor::from_bytes(&with_trailing).is_err());

        // JSON tag "htlc_sha256" round-trip for both LockDescriptor and LockWitness.
        let desc_json = serde_json::to_string(&desc).unwrap();
        assert!(
            desc_json.contains("\"type\":\"htlc_sha256\""),
            "unexpected JSON: {desc_json}"
        );
        assert_eq!(
            serde_json::from_str::<LockDescriptor>(&desc_json).unwrap(),
            desc
        );

        let claim_witness = LockWitness::HtlcSha256(HtlcWitness::Claim {
            preimage: seq_preimage,
            sig: [0x5Au8; SIG_LEN],
        });
        let cw_json = serde_json::to_string(&claim_witness).unwrap();
        assert!(cw_json.contains("\"type\":\"htlc_sha256\""));
        assert!(cw_json.contains("\"path\":\"claim\""));
        assert_eq!(
            serde_json::from_str::<LockWitness>(&cw_json).unwrap(),
            claim_witness
        );

        let refund_witness = LockWitness::HtlcSha256(HtlcWitness::Refund {
            sig: [0xA5u8; SIG_LEN],
        });
        let rw_json = serde_json::to_string(&refund_witness).unwrap();
        assert!(rw_json.contains("\"type\":\"htlc_sha256\""));
        assert!(rw_json.contains("\"path\":\"refund\""));
        assert_eq!(
            serde_json::from_str::<LockWitness>(&rw_json).unwrap(),
            refund_witness
        );

        // TokenV1 round-trip carrying tag 0x03 lock_desc inside CompactNote.
        let tok = crate::token::TokenV1 {
            version: crate::token::TOKEN_VERSION_V1,
            suite_id: crate::params::SUITE_PQ_STARK_BLAKE3,
            fed_id: [0x44u8; 32],
            gateway_url: "https://mint.example.com".into(),
            memo: "ln-atomic".into(),
            notes: vec![crate::token::CompactNote {
                tree_id: 0,
                leaf_index: 7,
                amount: 50_000,
                secret: [0x77u8; 32],
                lock_desc: Some(encoded),
            }],
        };
        let encoded_tok = tok.encode_string().unwrap();
        let decoded_tok = crate::token::TokenV1::decode_string(&encoded_tok).unwrap();
        assert_eq!(decoded_tok, tok);
        assert_eq!(
            LockDescriptor::from_bytes(decoded_tok.notes[0].lock_desc.as_deref().unwrap()).unwrap(),
            desc
        );
    }

    #[test]
    fn htlc_sha256_claim_refund_and_cross_domain_rejection() {
        let (rx_pk, rx_sk) = generate_keypair_from_seed([0x23u8; 32]);
        let (rf_pk, rf_sk) = generate_keypair_from_seed([0x24u8; 32]);
        let preimage: Hash32 =
            hex::decode("000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f")
                .unwrap()
                .try_into()
                .unwrap();
        let payment_hash = compute_htlc_sha256_digest(&preimage);
        assert_eq!(
            hex::encode(payment_hash),
            "80a3e0f93d067cc3a7b99b0692dec4aa6077e8a3bc2ea173c602974e09d68474"
        );

        let locktime = 1_800_000_600u64;
        let sha_lock = HtlcSha256Lock {
            htlc_digest: payment_hash,
            receiver_pk: rx_pk,
            locktime,
            refund_pk: rf_pk,
        };
        let blake3_same_fields = HtlcLock {
            htlc_digest: payment_hash,
            receiver_pk: rx_pk,
            locktime,
            refund_pk: rf_pk,
        };
        // Cross-domain separation: identical fields MUST yield distinct lock_hash values!
        assert_ne!(sha_lock.lock_hash(), blake3_same_fields.lock_hash());

        let sha_desc = LockDescriptor::HtlcSha256(sha_lock.clone());
        let blake3_desc = LockDescriptor::Htlc(blake3_same_fields.clone());
        let sha_lock_hash = sha_lock.lock_hash();
        let blake3_lock_hash = blake3_same_fields.lock_hash();

        let spend_digest = [0xEFu8; 32];
        let rx_sig = sign_message(&rx_sk, &spend_digest).unwrap();
        let rf_sig = sign_message(&rf_sk, &spend_digest).unwrap();

        // 1. Valid claim before locktime succeeds.
        verify_lock_spend(
            &sha_lock_hash,
            &sha_desc,
            &LockWitness::HtlcSha256(HtlcWitness::Claim {
                preimage,
                sig: rx_sig,
            }),
            &spend_digest,
            locktime - 1,
        )
        .expect("valid SHA-256 HTLC claim before locktime");

        // 2. Bad preimage rejected.
        assert!(matches!(
            verify_lock_spend(
                &sha_lock_hash,
                &sha_desc,
                &LockWitness::HtlcSha256(HtlcWitness::Claim {
                    preimage: [0xFFu8; 32],
                    sig: rx_sig,
                }),
                &spend_digest,
                locktime - 1,
            ),
            Err(CoreError::HtlcPreimageMismatch)
        ));

        // 3. Wrong signature (refund key on claim path) rejected.
        assert!(verify_lock_spend(
            &sha_lock_hash,
            &sha_desc,
            &LockWitness::HtlcSha256(HtlcWitness::Claim {
                preimage,
                sig: rf_sig,
            }),
            &spend_digest,
            locktime - 1,
        )
        .is_err());

        // 4. Hard claim cutoff: claim at and after locktime rejected.
        for ts in [locktime, locktime + 1] {
            assert!(matches!(
                verify_lock_spend(
                    &sha_lock_hash,
                    &sha_desc,
                    &LockWitness::HtlcSha256(HtlcWitness::Claim {
                        preimage,
                        sig: rx_sig,
                    }),
                    &spend_digest,
                    ts,
                ),
                Err(CoreError::LocktimeExpired { .. })
            ));
        }

        // 5. Refund before locktime rejected; refund at and after locktime succeeds.
        assert!(matches!(
            verify_lock_spend(
                &sha_lock_hash,
                &sha_desc,
                &LockWitness::HtlcSha256(HtlcWitness::Refund { sig: rf_sig }),
                &spend_digest,
                locktime - 1,
            ),
            Err(CoreError::LocktimeNotReached { .. })
        ));
        for ts in [locktime, locktime + 120] {
            verify_lock_spend(
                &sha_lock_hash,
                &sha_desc,
                &LockWitness::HtlcSha256(HtlcWitness::Refund { sig: rf_sig }),
                &spend_digest,
                ts,
            )
            .expect("valid SHA-256 HTLC refund at/after locktime");
        }

        // 6. Cross-domain rejections between 0x02 (Htlc) and 0x03 (HtlcSha256).
        //    a) Passing 0x02 descriptor against 0x03 lock_hash -> LockHashMismatch.
        assert!(matches!(
            verify_lock_spend(
                &sha_lock_hash,
                &blake3_desc,
                &LockWitness::Htlc(HtlcWitness::Claim {
                    preimage,
                    sig: rx_sig,
                }),
                &spend_digest,
                locktime - 1,
            ),
            Err(CoreError::LockHashMismatch)
        ));
        //    b) Passing 0x03 descriptor with 0x02 witness -> InvalidLockDescriptor.
        assert!(matches!(
            verify_lock_spend(
                &sha_lock_hash,
                &sha_desc,
                &LockWitness::Htlc(HtlcWitness::Claim {
                    preimage,
                    sig: rx_sig,
                }),
                &spend_digest,
                locktime - 1,
            ),
            Err(CoreError::InvalidLockDescriptor(_))
        ));
        //    c) Passing 0x02 descriptor with 0x03 witness -> InvalidLockDescriptor.
        assert!(matches!(
            verify_lock_spend(
                &blake3_lock_hash,
                &blake3_desc,
                &LockWitness::HtlcSha256(HtlcWitness::Claim {
                    preimage,
                    sig: rx_sig,
                }),
                &spend_digest,
                locktime - 1,
            ),
            Err(CoreError::InvalidLockDescriptor(_))
        ));

        // 7. Helper methods for preimage verification and claim extraction.
        let p2pk_desc = LockDescriptor::P2pk(P2pkLock {
            receiver_pk: rx_pk,
            locktime,
            refund_pk: rf_pk,
        });
        let real_blake3_desc = LockDescriptor::Htlc(HtlcLock {
            htlc_digest: compute_htlc_digest(&preimage),
            receiver_pk: rx_pk,
            locktime,
            refund_pk: rf_pk,
        });
        // Cross-domain: a 0x02 descriptor holding a SHA-256 digest rejects the SHA-256 preimage.
        assert!(!blake3_desc.verify_htlc_preimage(&preimage));
        assert!(real_blake3_desc.verify_htlc_preimage(&preimage));
        assert!(!real_blake3_desc.verify_htlc_preimage(&[0x99u8; 32]));
        assert!(sha_desc.verify_htlc_preimage(&preimage));
        assert!(!sha_desc.verify_htlc_preimage(&[0x99u8; 32]));
        assert!(!p2pk_desc.verify_htlc_preimage(&preimage));

        let claim_02 = LockAuthorization {
            input_index: 0,
            descriptor: real_blake3_desc.clone(),
            witness: LockWitness::Htlc(HtlcWitness::Claim {
                preimage,
                sig: rx_sig,
            }),
        };
        assert!(claim_02.is_htlc_claim());
        assert_eq!(claim_02.claimed_htlc_preimage(), Some(preimage));

        let claim_03 = LockAuthorization {
            input_index: 0,
            descriptor: sha_desc.clone(),
            witness: LockWitness::HtlcSha256(HtlcWitness::Claim {
                preimage,
                sig: rx_sig,
            }),
        };
        assert!(claim_03.is_htlc_claim());
        assert_eq!(claim_03.claimed_htlc_preimage(), Some(preimage));

        let refund_03 = LockAuthorization {
            input_index: 0,
            descriptor: sha_desc.clone(),
            witness: LockWitness::HtlcSha256(HtlcWitness::Refund { sig: rf_sig }),
        };
        assert!(!refund_03.is_htlc_claim());
        assert_eq!(refund_03.claimed_htlc_preimage(), None);

        let mismatched = LockAuthorization {
            input_index: 0,
            descriptor: blake3_desc,
            witness: LockWitness::HtlcSha256(HtlcWitness::Claim {
                preimage,
                sig: rx_sig,
            }),
        };
        assert!(mismatched.is_htlc_claim());
        assert_eq!(mismatched.claimed_htlc_preimage(), None);
    }
}
