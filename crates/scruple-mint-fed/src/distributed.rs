//! v0.2 Distributed Multi-Server 2-Phase Byzantine-Safe BFT Protocol Types (`3M > 2N`,
//! NIST FIPS-204 ML-DSA-65 + distributed SQIsign Round-3 Level 1 `xsl2:` multisig).
//!
//! Every replicated state mutation is serialized as a deterministic [`BftAction`] inside a
//! leader-proposed [`BftProposal`], voted in Phase 1 ([`PrepareVote`] -> [`PrepareQc`]) with
//! durable equivocation locks (`BFT_LOCK_TABLE`), and finalized in Phase 2 ([`CommitVote`] ->
//! [`CommitQc`]) carrying BOTH commit votes and `$M$-of-$N$` [`EpochAttestation`] ML-DSA-65
//! signatures over the resulting Merkle root.

use std::collections::BTreeSet;
use std::fmt;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use scruple_cash_core::{
    blake3_domain, compute_mint_quote_attestation_digest, GuardianSignature, Hash32, MeltQuote,
    MeltQuoteRequest, MeltRequest, MeltResponse, MintQuote, MintRequest, MintResponse, SwapRequest,
    SwapResponse, SIG_LEN,
};

use crate::bft::{EpochAttestation, GuardianBftKeypair, GuardianQuorum};
use crate::error::{FedError, FedResult};
use crate::l1_tx::{Output, PartialInput};
use crate::storage::PrunedTreeSnapshot;

/// Domain separation tag for all v0.2 distributed BFT messages signed with ML-DSA-65.
pub const DOMAIN_BFT_MSG: &[u8] = b"scruple-ecash-bft-msg-v1";

/// Distinct domain separation tag for Phase-2 `PreCommit` follower-lock votes (C1).
pub const DOMAIN_BFT_PRECOMMIT: &[u8] = b"scruple-bft-precommit-v1";

/// Distinct domain separation tag for out-of-band operator-quorum governance certificates (C3).
/// NEVER auto-signed by BFT prepare/pre-commit/commit handlers.
pub const DOMAIN_GOV_CERT: &[u8] = b"scruple-ecash-gov-cert-v1";

/// Distinct domain separation tag for distributed fast-confirmation reorg observations (H3).
pub const DOMAIN_BFT_FAST_REORG: &[u8] = b"scruple-bft-fast-reorg-v1";

/// Sub-tags inside [`DOMAIN_BFT_MSG`] preventing cross-type signature replay.
pub const BFT_TAG_PROPOSAL: u8 = 0x01;
pub const BFT_TAG_PREPARE_VOTE: u8 = 0x02;
pub const BFT_TAG_COMMIT_VOTE: u8 = 0x03;
pub const BFT_TAG_VIEW_CHANGE: u8 = 0x04;
pub const BFT_TAG_DEPOSIT_OBS: u8 = 0x05;
pub const BFT_TAG_TX_CONFIRM_OBS: u8 = 0x06;
pub const BFT_TAG_MELT_PARTIAL_SIG: u8 = 0x07;
pub const BFT_TAG_CLOCK_SAMPLE: u8 = 0x08;
pub const BFT_TAG_EPOCH_CHAIN: u8 = 0x09;
pub const BFT_TAG_ACTION: u8 = 0x0A;

/// Maximum forward view jump accepted in a single view-change quorum (prevents `u64::MAX` bombs).
pub const MAX_VIEW_JUMP: u64 = 16;

/// Compact base64 serde helper for ML-DSA-65 signatures and other large byte vectors in internal
/// BFT messages and `redb` records (~2.7x smaller than JSON decimal byte arrays).
///
/// Deserialization accepts BOTH base64 strings and legacy JSON integer arrays (`[u8]`) so
/// existing on-disk `redb` databases remain 100% readable without migration.
///
/// Note: one-way upgrade format — pre-upgrade binaries cannot decode base64 peer RPC messages or
/// newly written `redb` rows. Upgrade clusters via a coordinated halt+backup or by upgrading at
/// least `M` guardians together in one batch; rollback requires restoring a pre-upgrade DB backup.
pub mod b64_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&BASE64_STD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        struct BytesOrB64Visitor;

        impl<'de> Visitor<'de> for BytesOrB64Visitor {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a base64 string or a legacy byte array")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                BASE64_STD
                    .decode(v.trim())
                    .map_err(|e| de::Error::custom(format!("invalid base64 bytes: {e}")))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }

        d.deserialize_any(BytesOrB64Visitor)
    }
}

/// Optional variant of [`b64_bytes`] supporting `null`, base64 strings, and legacy `[u8]` arrays.
pub mod b64_opt_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(opt: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match opt {
            Some(bytes) => s.serialize_some(&BASE64_STD.encode(bytes)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        struct OptBytesOrB64Visitor;

        impl<'de> Visitor<'de> for OptBytesOrB64Visitor {
            type Value = Option<Vec<u8>>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("null, a base64 string, or a legacy byte array")
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_some<D2: Deserializer<'de>>(self, d2: D2) -> Result<Self::Value, D2::Error> {
                b64_bytes::deserialize(d2).map(Some)
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                BASE64_STD
                    .decode(v.trim())
                    .map(Some)
                    .map_err(|e| de::Error::custom(format!("invalid base64 bytes: {e}")))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(Some(out))
            }
        }

        d.deserialize_option(OptBytesOrB64Visitor)
    }
}

/// Compute a canonical domain-separated BLAKE3 digest for a distributed BFT protocol message:
/// `BLAKE3("scruple-ecash-bft-msg-v1" || u8(sub_tag) || payload_bytes)`.
pub fn bft_msg_digest(sub_tag: u8, payload: &[u8]) -> Hash32 {
    let mut buf = Vec::with_capacity(1 + payload.len());
    buf.push(sub_tag);
    buf.extend_from_slice(payload);
    blake3_domain(DOMAIN_BFT_MSG, &buf)
}

/// Compute the canonical digest for a guardian's signed clock sample in `BftAction::AdvanceClock`,
/// bound strictly to `(federation_id, epoch_seq, guardian_id, timestamp_unix)` so old high clock
/// samples can never be replayed across consecutive epochs.
pub fn clock_sample_digest(
    federation_id: &Hash32,
    epoch_seq: u64,
    guardian_id: u8,
    timestamp_unix: u64,
) -> Hash32 {
    let mut buf = Vec::with_capacity(32 + 8 + 1 + 8);
    buf.extend_from_slice(federation_id);
    buf.extend_from_slice(&epoch_seq.to_le_bytes());
    buf.push(guardian_id);
    buf.extend_from_slice(&timestamp_unix.to_le_bytes());
    bft_msg_digest(BFT_TAG_CLOCK_SAMPLE, &buf)
}

/// Compute the chained epoch hash committing `(prev_epoch_hash, epoch_seq, proposal_hash, result_anchor_root)`.
pub fn compute_epoch_chain_hash(
    federation_id: &Hash32,
    prev_epoch_hash: &Hash32,
    epoch_seq: u64,
    proposal_hash: &Hash32,
    result_anchor_root: &Hash32,
) -> Hash32 {
    let mut buf = Vec::with_capacity(32 * 4 + 8);
    buf.extend_from_slice(federation_id);
    buf.extend_from_slice(prev_epoch_hash);
    buf.extend_from_slice(&epoch_seq.to_le_bytes());
    buf.extend_from_slice(proposal_hash);
    buf.extend_from_slice(result_anchor_root);
    bft_msg_digest(BFT_TAG_EPOCH_CHAIN, &buf)
}

/// Compute the deterministic genesis `last_epoch_hash` for `epoch_seq = 0`.
pub fn genesis_epoch_hash(federation_id: &Hash32) -> Hash32 {
    bft_msg_digest(BFT_TAG_EPOCH_CHAIN, federation_id)
}

/// Signed L1 deposit observation produced independently by a guardian polling its OWN local
/// Scruple full node (`>= M` distinct valid observations are required to confirm any deposit!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositObservation {
    pub federation_id: Hash32,
    pub quote_id: String,
    pub l1_txid: Hash32,
    pub confirmed_grains: u64,
    pub confirmations: u64,
    /// Canonically sorted `(txid, out_index)` L1 outpoints covered by this observation (C2 + #4).
    #[serde(default)]
    pub credited_outpoints: Vec<(Hash32, u32)>,
    pub guardian_id: u8,
    pub sig: Vec<u8>,
}

impl DepositObservation {
    pub fn digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(
            32 + 4 + self.quote_id.len() + 32 + 8 + 8 + 4 + self.credited_outpoints.len() * 36,
        );
        buf.extend_from_slice(&self.federation_id);
        buf.extend_from_slice(&(self.quote_id.len() as u32).to_le_bytes());
        buf.extend_from_slice(self.quote_id.as_bytes());
        buf.extend_from_slice(&self.l1_txid);
        buf.extend_from_slice(&self.confirmed_grains.to_le_bytes());
        buf.extend_from_slice(&self.confirmations.to_le_bytes());
        buf.extend_from_slice(&(self.credited_outpoints.len() as u32).to_le_bytes());
        for (txid, out_index) in &self.credited_outpoints {
            buf.extend_from_slice(txid);
            buf.extend_from_slice(&out_index.to_le_bytes());
        }
        bft_msg_digest(BFT_TAG_DEPOSIT_OBS, &buf)
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.guardian_id, &self.digest(), &self.sig)
    }
}

/// Signed fast-confirmation reorg observation produced independently by a guardian polling its
/// OWN local Scruple full node (`>= M` distinct valid observations required to commit
/// `BftAction::RecordFastConfReorg`, H3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastConfReorgObservation {
    pub federation_id: Hash32,
    pub guardian_id: u8,
    pub quote_id: String,
    pub missing_l1_txid: Hash32,
    pub amount_grains: u64,
    pub sig: Vec<u8>,
}

impl FastConfReorgObservation {
    pub fn digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(32 + 1 + 4 + self.quote_id.len() + 32 + 8);
        buf.extend_from_slice(&self.federation_id);
        buf.push(self.guardian_id);
        buf.extend_from_slice(&(self.quote_id.len() as u32).to_le_bytes());
        buf.extend_from_slice(self.quote_id.as_bytes());
        buf.extend_from_slice(&self.missing_l1_txid);
        buf.extend_from_slice(&self.amount_grains.to_le_bytes());
        blake3_domain(DOMAIN_BFT_FAST_REORG, &buf)
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.guardian_id, &self.digest(), &self.sig)
    }
}
/// its OWN local Scruple full node (`>= M` distinct valid observations required to finalize or
/// refund any melt batch!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxConfirmObservation {
    pub federation_id: Hash32,
    pub l1_txid: Hash32,
    pub confirmed: bool,
    pub confirmations: u64,
    pub block_height: Option<u64>,
    pub guardian_id: u8,
    pub sig: Vec<u8>,
}

impl TxConfirmObservation {
    pub fn digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(32 + 32 + 1 + 8 + 1 + 8);
        buf.extend_from_slice(&self.federation_id);
        buf.extend_from_slice(&self.l1_txid);
        buf.push(u8::from(self.confirmed));
        buf.extend_from_slice(&self.confirmations.to_le_bytes());
        match self.block_height {
            Some(h) => {
                buf.push(1);
                buf.extend_from_slice(&h.to_le_bytes());
            }
            None => buf.push(0),
        }
        bft_msg_digest(BFT_TAG_TX_CONFIRM_OBS, &buf)
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.guardian_id, &self.digest(), &self.sig)
    }
}

/// Serde helper for `Vec<(u8, [u8; SIG_LEN])>` as `Vec<(u8, hex_string)>`.
mod serde_partial_sigs {
    use scruple_cash_core::SIG_LEN;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(sigs: &[(u8, [u8; SIG_LEN])], s: S) -> Result<S::Ok, S::Error> {
        let items: Vec<(u8, String)> = sigs.iter().map(|(idx, b)| (*idx, hex::encode(b))).collect();
        items.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Vec<(u8, [u8; SIG_LEN])>, D::Error> {
        let items = Vec::<(u8, String)>::deserialize(d)?;
        let mut out = Vec::with_capacity(items.len());
        for (idx, h) in items {
            let raw = hex::decode(h.trim()).map_err(serde::de::Error::custom)?;
            let arr: [u8; SIG_LEN] = raw
                .try_into()
                .map_err(|_| serde::de::Error::custom("SQIsign sig must be 176 bytes"))?;
            out.push((idx, arr));
        }
        Ok(out)
    }
}

/// Single guardian's Hot Pool SQIsign partial signature contribution for a BFT-committed melt batch,
/// authenticated by the guardian's ML-DSA-65 BFT key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeltPartialSig {
    pub federation_id: Hash32,
    pub batch_id: String,
    pub l1_txid: Hash32,
    pub guardian_id: u8,
    /// `(signer_idx_in_sorted_pubkeys, sqisign_sig_176)` aligned 1-to-1 with unique spent addresses
    /// in canonical `tx.auth` ascending order.
    #[serde(with = "serde_partial_sigs")]
    pub sigs: Vec<(u8, [u8; SIG_LEN])>,
    /// Outer ML-DSA-65 signature by `guardian_id` authenticating this partial-sig message.
    #[serde(with = "b64_bytes")]
    pub mldsa_sig: Vec<u8>,
}

impl MeltPartialSig {
    pub fn digest(&self) -> Hash32 {
        let mut buf =
            Vec::with_capacity(32 + 4 + self.batch_id.len() + 32 + 1 + 4 + self.sigs.len() * 177);
        buf.extend_from_slice(&self.federation_id);
        buf.extend_from_slice(&(self.batch_id.len() as u32).to_le_bytes());
        buf.extend_from_slice(self.batch_id.as_bytes());
        buf.extend_from_slice(&self.l1_txid);
        buf.push(self.guardian_id);
        buf.extend_from_slice(&(self.sigs.len() as u32).to_le_bytes());
        for (idx, sig) in &self.sigs {
            buf.push(*idx);
            buf.extend_from_slice(sig);
        }
        bft_msg_digest(BFT_TAG_MELT_PARTIAL_SIG, &buf)
    }

    pub fn verify_outer(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.guardian_id, &self.digest(), &self.mldsa_sig)
    }
}

/// Governance action kinds requiring an explicit out-of-band `$M$-of-$N$` ML-DSA-65
/// [`GovernanceCert`] signed under [`DOMAIN_GOV_CERT`] (C3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GovernanceActionKind {
    EnterMigrating,
    ResetCircuitBreaker,
    ResetFastConfs,
    ForceRotateTree,
    PruneTree,
}

impl GovernanceActionKind {
    pub fn tag(self) -> u8 {
        match self {
            Self::EnterMigrating => 0x01,
            Self::ResetCircuitBreaker => 0x02,
            Self::ResetFastConfs => 0x03,
            Self::ForceRotateTree => 0x04,
            Self::PruneTree => 0x05,
        }
    }
}

/// Single guardian's ML-DSA-65 signature inside an operator-quorum [`GovernanceCert`] (C3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceSig {
    pub guardian_id: u8,
    pub sig: Vec<u8>,
}

/// Out-of-band operator-quorum governance authorization certificate requiring `>= M` distinct
/// valid ML-DSA-65 guardian signatures under [`DOMAIN_GOV_CERT`] (never auto-signed by BFT
/// prepare/pre-commit/commit handlers, C3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceCert {
    pub federation_id: Hash32,
    pub action_kind: GovernanceActionKind,
    pub payload_hash: Hash32,
    /// Unique operator-chosen nonce binding this authorization certificate.
    pub nonce: u64,
    /// Maximum `epoch_seq` at which this certificate remains valid (`proposal_epoch_seq <= max_epoch_seq`).
    pub max_epoch_seq: u64,
    pub sigs: Vec<GovernanceSig>,
}

impl GovernanceCert {
    pub fn payload_hash_enter_migrating(target_fed_id: &Hash32, deadline_unix: u64) -> Hash32 {
        let mut buf = Vec::with_capacity(32 + 8);
        buf.extend_from_slice(target_fed_id);
        buf.extend_from_slice(&deadline_unix.to_le_bytes());
        blake3_domain(DOMAIN_GOV_CERT, &buf)
    }

    pub fn payload_hash_reset_circuit_breaker() -> Hash32 {
        blake3_domain(DOMAIN_GOV_CERT, b"reset_circuit_breaker")
    }

    pub fn payload_hash_reset_fast_confs() -> Hash32 {
        blake3_domain(DOMAIN_GOV_CERT, b"reset_fast_confs")
    }

    pub fn payload_hash_force_rotate_tree() -> Hash32 {
        blake3_domain(DOMAIN_GOV_CERT, b"force_rotate_tree")
    }

    pub fn payload_hash_prune_tree(tree_id: u32) -> Hash32 {
        blake3_domain(DOMAIN_GOV_CERT, &tree_id.to_le_bytes())
    }

    /// Canonical BLAKE3 digest committed by every [`GovernanceSig`] in `self.sigs`.
    pub fn digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(32 + 1 + 32 + 8 + 8);
        buf.extend_from_slice(&self.federation_id);
        buf.push(self.action_kind.tag());
        buf.extend_from_slice(&self.payload_hash);
        buf.extend_from_slice(&self.nonce.to_le_bytes());
        buf.extend_from_slice(&self.max_epoch_seq.to_le_bytes());
        blake3_domain(DOMAIN_GOV_CERT, &buf)
    }

    /// Sign a [`GovernanceCert`] using `>= M` guardian ML-DSA-65 keypairs (CLI / test helper).
    pub fn sign_with_keypairs(
        federation_id: Hash32,
        action_kind: GovernanceActionKind,
        payload_hash: Hash32,
        nonce: u64,
        max_epoch_seq: u64,
        keypairs: &[&GuardianBftKeypair],
    ) -> FedResult<Self> {
        let mut cert = Self {
            federation_id,
            action_kind,
            payload_hash,
            nonce,
            max_epoch_seq,
            sigs: Vec::with_capacity(keypairs.len()),
        };
        let digest = cert.digest();
        for kp in keypairs {
            let gs = kp.sign(&digest)?;
            cert.sigs.push(GovernanceSig {
                guardian_id: gs.guardian_id,
                sig: gs.signature,
            });
        }
        Ok(cert)
    }

    /// Sign a [`GovernanceCert`] using `>= M` single-key guardian [`GuardianQuorum`] instances
    /// (convenience helper for distributed operator ceremonies and integration tests).
    pub fn sign_with_quorums(
        federation_id: Hash32,
        action_kind: GovernanceActionKind,
        payload_hash: Hash32,
        nonce: u64,
        max_epoch_seq: u64,
        quorums: &[&GuardianQuorum],
    ) -> FedResult<Self> {
        let mut cert = Self {
            federation_id,
            action_kind,
            payload_hash,
            nonce,
            max_epoch_seq,
            sigs: Vec::with_capacity(quorums.len()),
        };
        let digest = cert.digest();
        for q in quorums {
            let gs = q.sign_local_digest(&digest)?;
            cert.sigs.push(GovernanceSig {
                guardian_id: gs.guardian_id,
                sig: gs.signature,
            });
        }
        Ok(cert)
    }

    /// Verify that `self` binds `(expected_fed_id, expected_kind, expected_payload_hash)`, has
    /// `max_epoch_seq >= proposal_epoch_seq`, caps `sigs.len() <= quorum.guardians.len()`, and
    /// carries `>= M` distinct valid ML-DSA-65 guardian signatures.
    pub fn verify(
        &self,
        quorum: &GuardianQuorum,
        expected_fed_id: &Hash32,
        expected_kind: GovernanceActionKind,
        expected_payload_hash: &Hash32,
        proposal_epoch_seq: u64,
    ) -> FedResult<()> {
        if &self.federation_id != expected_fed_id {
            return Err(FedError::PolicyViolation(
                "GovernanceCert federation_id mismatch".into(),
            ));
        }
        if self.action_kind != expected_kind {
            return Err(FedError::PolicyViolation(format!(
                "GovernanceCert action_kind {:?} != expected {:?}",
                self.action_kind, expected_kind
            )));
        }
        if &self.payload_hash != expected_payload_hash {
            return Err(FedError::PolicyViolation(
                "GovernanceCert payload_hash mismatch".into(),
            ));
        }
        if self.max_epoch_seq == 0 || proposal_epoch_seq > self.max_epoch_seq {
            return Err(FedError::PolicyViolation(format!(
                "GovernanceCert expired: proposal epoch_seq {proposal_epoch_seq} > max_epoch_seq {}",
                self.max_epoch_seq
            )));
        }
        if self.sigs.len() > quorum.guardians.len() {
            return Err(FedError::Quorum(format!(
                "GovernanceCert sigs length {} exceeds guardian count {}",
                self.sigs.len(),
                quorum.guardians.len()
            )));
        }
        let digest = self.digest();
        let mut seen = BTreeSet::new();
        for gs in &self.sigs {
            if !seen.contains(&gs.guardian_id)
                && quorum
                    .verify_single_sig(gs.guardian_id, &digest, &gs.sig)
                    .is_ok()
            {
                seen.insert(gs.guardian_id);
            }
        }
        if seen.len() < quorum.threshold as usize {
            return Err(FedError::Quorum(format!(
                "GovernanceCert has {} valid ML-DSA-65 operator signatures, need >= {}",
                seen.len(),
                quorum.threshold
            )));
        }
        Ok(())
    }
}

/// Deterministic replicated state-machine action proposed and committed by the `M`-of-`N` BFT quorum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum BftAction {
    CreateMintQuote {
        quote_id: String,
        deposit_index: u32,
        amount_grains: u64,
        created_unix: u64,
        expiry_unix: u64,
        monitor_until_unix: u64,
        is_hot_address: bool,
        address: String,
    },
    ConfirmDeposit {
        quote_id: String,
        l1_txid: Hash32,
        confirmed_grains: u64,
        confirmations: u64,
        #[serde(default)]
        credited_outpoints: Vec<(Hash32, u32)>,
        observations: Vec<DepositObservation>,
    },
    /// Record an `$M$-of-$N$` guardian-attested fast-confirmation L1 reorg for an already-issued
    /// fast-confirmed deposit quote: pauses fast confirmations, marks `fast_reorg_absorbed = true`,
    /// and deducts the loss from `fee_reserve_grains` (tripping the circuit breaker if exceeded, H3).
    RecordFastConfReorg {
        quote_id: String,
        observations: Vec<FastConfReorgObservation>,
    },
    Mint {
        req: MintRequest,
    },
    Swap {
        req: SwapRequest,
    },
    CreateMeltQuote {
        quote_id: String,
        req: MeltQuoteRequest,
        fee_reserve_grains: u64,
        created_unix: u64,
        expiry_unix: u64,
    },
    Melt {
        req: MeltRequest,
    },
    ProposeMeltBatch {
        batch_id: String,
        melt_quote_ids: Vec<String>,
        inputs: Vec<PartialInput>,
        outputs: Vec<Output>,
        fee_grains: u64,
        change_amount_grains: u64,
        change_out_index: Option<u32>,
        unsigned_tx_bytes: Vec<u8>,
        l1_txid: Hash32,
    },
    MarkMeltBroadcast {
        batch_id: String,
        l1_txid: Hash32,
    },
    ConfirmMeltBatch {
        batch_id: String,
        confirmations: u64,
        observations: Vec<TxConfirmObservation>,
    },
    /// Propose a deterministic anti-zombie Hot Pool self-spend invalidating `batch.spent_inputs[0]`
    /// before any timed-out melt batch can transition to `RefundMeltBatch`.
    ProposeAntiZombieSweep {
        batch_id: String,
        invalidation_txid: Hash32,
        inputs: Vec<PartialInput>,
        outputs: Vec<Output>,
        fee_grains: u64,
        unsigned_tx_bytes: Vec<u8>,
        /// `>= M` guardian observations confirming the original `batch.l1_txid` has `confirmations == 0` (C3).
        #[serde(default)]
        unconfirmed_observations: Vec<TxConfirmObservation>,
    },
    RefundMeltBatch {
        batch_id: String,
        invalidation_txid: Hash32,
        observations: Vec<TxConfirmObservation>,
    },
    AdvanceClock {
        epoch_timestamp: u64,
        /// `(guardian_id, timestamp_unix, mldsa65_sig)` samples from `>= M` guardians.
        samples: Vec<(u8, u64, Vec<u8>)>,
    },
    RotateTree {
        force: bool,
        /// Mandatory when `force == true` (C3).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gov_cert: Option<GovernanceCert>,
    },
    PruneTree {
        tree_id: u32,
        gov_cert: GovernanceCert,
    },
    EnterMigrating {
        target_fed_id: Hash32,
        deadline_unix: u64,
        gov_cert: GovernanceCert,
    },
    ResetCircuitBreaker {
        gov_cert: GovernanceCert,
    },
    ResetFastConfs {
        gov_cert: GovernanceCert,
    },
}

/// Typed outcome produced deterministically when a [`BftAction`] commits on a replica.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum BftActionOutcome {
    MintQuote(MintQuote),
    MintResponse(MintResponse),
    SwapResponse(SwapResponse),
    MeltQuote(MeltQuote),
    MeltResponse(MeltResponse),
    MeltBatchProposed {
        batch_id: String,
        l1_txid: Hash32,
    },
    AntiZombieSweepProposed {
        batch_id: String,
        invalidation_txid: Hash32,
    },
    ClockAdvanced {
        epoch_timestamp: u64,
    },
    TreeRotated {
        new_active_tree_id: Option<u32>,
    },
    TreePruned(PrunedTreeSnapshot),
    Applied,
}

impl BftActionOutcome {
    /// Attach verified `$M$-of-$N$` ML-DSA-65 `EpochAttestation` signatures from a finalized
    /// [`CommitQc`] onto response outcomes before returning them to clients.
    pub fn set_guardian_sigs(&mut self, sigs: Vec<GuardianSignature>) {
        match self {
            BftActionOutcome::MintResponse(r) => r.guardian_sigs = sigs,
            BftActionOutcome::SwapResponse(r) => r.guardian_sigs = sigs,
            BftActionOutcome::MeltResponse(r) => r.guardian_sigs = sigs,
            BftActionOutcome::TreePruned(s) => s.guardian_sigs = sigs,
            _ => {}
        }
    }
}

/// Phase-1 BFT Proposal signed by the deterministic round-robin leader for `(epoch_seq, view)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftProposal {
    pub federation_id: Hash32,
    pub epoch_seq: u64,
    pub view: u64,
    pub prev_epoch_hash: Hash32,
    pub proposer_id: u8,
    pub epoch_timestamp: u64,
    pub action: BftAction,
    /// Optional highest-view `PrepareQc` justifying a re-proposal after a view change (`view > 0`).
    /// Its `action_digest` is cryptographically authenticated inside `PrepareVote::digest()` (C1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high_qc: Option<PrepareQc>,
    #[serde(with = "b64_bytes")]
    pub proposer_sig: Vec<u8>,
}

impl BftProposal {
    /// Compute `(action_digest, envelope_digest)` in a single canonical serialization pass.
    ///
    /// - `action_digest` commits `(federation_id, epoch_seq, prev_epoch_hash, epoch_timestamp, action)`
    ///   and is **strictly independent of `view`, `proposer_id`, and `high_qc`** so a higher-view
    ///   leader re-proposing the same locked action matches `locked_action_digest` without deadlocking!
    /// - `envelope_digest` binds `(action_digest, view, proposer_id, high_qc)` for `proposer_sig`,
    ///   `PrepareVote`, `PreCommitVote`, and `CommitVote`.
    pub fn digests(&self) -> (Hash32, Hash32) {
        let action_json =
            serde_json::to_vec(&self.action).expect("BftAction serialization is infallible");
        let mut action_buf = Vec::with_capacity(32 + 8 + 32 + 8 + 4 + action_json.len());
        action_buf.extend_from_slice(&self.federation_id);
        action_buf.extend_from_slice(&self.epoch_seq.to_le_bytes());
        action_buf.extend_from_slice(&self.prev_epoch_hash);
        action_buf.extend_from_slice(&self.epoch_timestamp.to_le_bytes());
        action_buf.extend_from_slice(&(action_json.len() as u32).to_le_bytes());
        action_buf.extend_from_slice(&action_json);
        let action_digest = bft_msg_digest(BFT_TAG_ACTION, &action_buf);

        let mut env_buf = Vec::with_capacity(32 + 8 + 1 + 1 + 8 + 32 + 32);
        env_buf.extend_from_slice(&action_digest);
        env_buf.extend_from_slice(&self.view.to_le_bytes());
        env_buf.push(self.proposer_id);
        match &self.high_qc {
            Some(qc) => {
                env_buf.push(1);
                env_buf.extend_from_slice(&qc.view.to_le_bytes());
                env_buf.extend_from_slice(&qc.proposal_hash);
                env_buf.extend_from_slice(&qc.action_digest);
            }
            None => env_buf.push(0),
        }
        let envelope_digest = bft_msg_digest(BFT_TAG_PROPOSAL, &env_buf);
        (action_digest, envelope_digest)
    }

    /// View-independent digest of the proposed state transition for `PrepareLock` safety.
    pub fn action_digest(&self) -> Hash32 {
        self.digests().0
    }

    /// Canonical BLAKE3 proposal envelope digest committed by `proposer_sig`, `PrepareVote`, and `CommitVote`.
    pub fn envelope_digest(&self) -> Hash32 {
        self.digests().1
    }

    /// Alias for [`Self::envelope_digest`].
    pub fn digest(&self) -> Hash32 {
        self.envelope_digest()
    }

    pub fn verify_proposer_sig(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        let env = self.envelope_digest();
        self.verify_proposer_sig_with_digest(quorum, &env)
    }

    pub fn verify_proposer_sig_with_digest(
        &self,
        quorum: &GuardianQuorum,
        envelope_digest: &Hash32,
    ) -> FedResult<()> {
        quorum.verify_single_sig(self.proposer_id, envelope_digest, &self.proposer_sig)
    }
}

/// Phase-1 Prepare vote cast by a single guardian after validating a [`BftProposal`] and
/// persisting its anti-equivocation lock in `BFT_LOCK_TABLE`.
///
/// Cryptographically binds `action_digest` in [`PrepareVote::digest`] so any verified [`PrepareQc`]
/// authenticates `action_digest` without relying on untrusted side-channels (C1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareVote {
    pub federation_id: Hash32,
    pub epoch_seq: u64,
    pub view: u64,
    pub proposal_hash: Hash32,
    pub action_digest: Hash32,
    pub voter_id: u8,
    #[serde(with = "b64_bytes")]
    pub sig: Vec<u8>,
}

impl PrepareVote {
    pub fn digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(32 + 8 + 8 + 32 + 32);
        buf.extend_from_slice(&self.federation_id);
        buf.extend_from_slice(&self.epoch_seq.to_le_bytes());
        buf.extend_from_slice(&self.view.to_le_bytes());
        buf.extend_from_slice(&self.proposal_hash);
        buf.extend_from_slice(&self.action_digest);
        bft_msg_digest(BFT_TAG_PREPARE_VOTE, &buf)
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.voter_id, &self.digest(), &self.sig)
    }
}

/// Phase-1 Quorum Certificate (`>= M` distinct valid [`PrepareVote`]s for `(epoch_seq, view,
/// proposal_hash, action_digest)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareQc {
    pub federation_id: Hash32,
    pub epoch_seq: u64,
    pub view: u64,
    pub proposal_hash: Hash32,
    pub action_digest: Hash32,
    pub votes: Vec<PrepareVote>,
}

impl PrepareQc {
    pub fn verify(
        &self,
        quorum: &GuardianQuorum,
        expected_fed_id: &Hash32,
        expected_epoch_seq: u64,
        expected_view: u64,
        expected_proposal_hash: &Hash32,
        expected_action_digest: &Hash32,
    ) -> FedResult<()> {
        if &self.federation_id != expected_fed_id
            || self.epoch_seq != expected_epoch_seq
            || self.view != expected_view
            || &self.proposal_hash != expected_proposal_hash
            || &self.action_digest != expected_action_digest
        {
            return Err(FedError::Quorum("PrepareQc header mismatch".into()));
        }
        if self.votes.len() > quorum.guardians.len() {
            return Err(FedError::Quorum(format!(
                "PrepareQc votes length {} exceeds guardian count {}",
                self.votes.len(),
                quorum.guardians.len()
            )));
        }
        let mut valid_voters = BTreeSet::new();
        for v in &self.votes {
            if v.federation_id != self.federation_id
                || v.epoch_seq != self.epoch_seq
                || v.view != self.view
                || v.proposal_hash != self.proposal_hash
                || v.action_digest != self.action_digest
            {
                continue;
            }
            if !valid_voters.contains(&v.voter_id) && v.verify(quorum).is_ok() {
                valid_voters.insert(v.voter_id);
            }
        }
        if valid_voters.len() < quorum.threshold as usize {
            return Err(FedError::Quorum(format!(
                "PrepareQc has {} valid ML-DSA-65 votes, need >= {}",
                valid_voters.len(),
                quorum.threshold
            )));
        }
        Ok(())
    }
}

/// Phase-2 PreCommit request carrying an optional [`BftProposal`] (omitted when the target peer
/// already received and cached the proposal in Phase 1) and its verified Phase-1 [`PrepareQc`]
/// so followers durably lock `locked_prepare_qc` + `locked_action_digest` in `redb` BEFORE any
/// replica enters Phase-3 Commit (C1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreCommitRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal: Option<BftProposal>,
    pub prepare_qc: PrepareQc,
}

/// Phase-2 PreCommit vote cast by a guardian ONLY after verifying `PrepareQc` and durably
/// persisting `lock_on_prepare_qc` in `BFT_LOCK_TABLE` (C1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreCommitVote {
    pub federation_id: Hash32,
    pub epoch_seq: u64,
    pub view: u64,
    pub proposal_hash: Hash32,
    pub action_digest: Hash32,
    pub voter_id: u8,
    #[serde(with = "b64_bytes")]
    pub sig: Vec<u8>,
}

impl PreCommitVote {
    pub fn digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(32 + 8 + 8 + 32 + 32);
        buf.extend_from_slice(&self.federation_id);
        buf.extend_from_slice(&self.epoch_seq.to_le_bytes());
        buf.extend_from_slice(&self.view.to_le_bytes());
        buf.extend_from_slice(&self.proposal_hash);
        buf.extend_from_slice(&self.action_digest);
        blake3_domain(DOMAIN_BFT_PRECOMMIT, &buf)
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.voter_id, &self.digest(), &self.sig)
    }
}

/// Phase-2 PreCommit Quorum Certificate (`>= M` distinct valid [`PreCommitVote`]s proving `>= M`
/// guardians have durably locked on `PrepareQc` in `redb` before any state mutation in Phase 3, C1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreCommitQc {
    pub federation_id: Hash32,
    pub epoch_seq: u64,
    pub view: u64,
    pub proposal_hash: Hash32,
    pub action_digest: Hash32,
    pub votes: Vec<PreCommitVote>,
}

impl PreCommitQc {
    pub fn verify(
        &self,
        quorum: &GuardianQuorum,
        expected_fed_id: &Hash32,
        expected_epoch_seq: u64,
        expected_view: u64,
        expected_proposal_hash: &Hash32,
        expected_action_digest: &Hash32,
    ) -> FedResult<()> {
        if &self.federation_id != expected_fed_id
            || self.epoch_seq != expected_epoch_seq
            || self.view != expected_view
            || &self.proposal_hash != expected_proposal_hash
            || &self.action_digest != expected_action_digest
        {
            return Err(FedError::Quorum("PreCommitQc header mismatch".into()));
        }
        if self.votes.len() > quorum.guardians.len() {
            return Err(FedError::Quorum(format!(
                "PreCommitQc votes length {} exceeds guardian count {}",
                self.votes.len(),
                quorum.guardians.len()
            )));
        }
        let mut valid_voters = BTreeSet::new();
        for v in &self.votes {
            if v.federation_id != self.federation_id
                || v.epoch_seq != self.epoch_seq
                || v.view != self.view
                || v.proposal_hash != self.proposal_hash
                || v.action_digest != self.action_digest
            {
                continue;
            }
            if !valid_voters.contains(&v.voter_id) && v.verify(quorum).is_ok() {
                valid_voters.insert(v.voter_id);
            }
        }
        if valid_voters.len() < quorum.threshold as usize {
            return Err(FedError::Quorum(format!(
                "PreCommitQc has {} valid ML-DSA-65 votes, need >= {}",
                valid_voters.len(),
                quorum.threshold
            )));
        }
        Ok(())
    }
}

/// Per-quote ML-DSA-65 attestation signature attached to a [`CommitVote`] when an auto-split
/// `ConfirmDeposit` creates more than one supplemental `PAID` quote in the same epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplementalQuoteSig {
    pub quote_id: String,
    #[serde(with = "b64_bytes")]
    pub signature: Vec<u8>,
}

/// Phase-2 Commit vote carrying BOTH the BFT commit signature AND the guardian's ML-DSA-65
/// [`EpochAttestation`] signature over the resulting `(tree_id, leaf_count, anchor_root)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitVote {
    pub federation_id: Hash32,
    pub epoch_seq: u64,
    pub view: u64,
    pub proposal_hash: Hash32,
    pub result_epoch_id: u64,
    pub result_tree_id: u32,
    pub result_leaf_count: u32,
    pub result_anchor_root: Hash32,
    pub epoch_timestamp: u64,
    pub voter_id: u8,
    #[serde(with = "b64_bytes")]
    pub commit_sig: Vec<u8>,
    #[serde(with = "b64_bytes")]
    pub attestation_sig: Vec<u8>,
    /// Optional ML-DSA-65 signature over `compute_mint_quote_attestation_digest` (populated on
    /// `BftAction::CreateMintQuote` commits and the first supplemental quote of `ConfirmDeposit`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "b64_opt_bytes"
    )]
    pub mint_quote_sig: Option<Vec<u8>>,
    /// Additional ML-DSA-65 signatures over `compute_mint_quote_attestation_digest` when an
    /// auto-split `BftAction::ConfirmDeposit` creates multiple supplemental quotes in one epoch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_mint_quote_sigs: Vec<SupplementalQuoteSig>,
}

impl CommitVote {
    pub fn commit_digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(32 + 8 + 8 + 32 + 8 + 4 + 4 + 32 + 8);
        buf.extend_from_slice(&self.federation_id);
        buf.extend_from_slice(&self.epoch_seq.to_le_bytes());
        buf.extend_from_slice(&self.view.to_le_bytes());
        buf.extend_from_slice(&self.proposal_hash);
        buf.extend_from_slice(&self.result_epoch_id.to_le_bytes());
        buf.extend_from_slice(&self.result_tree_id.to_le_bytes());
        buf.extend_from_slice(&self.result_leaf_count.to_le_bytes());
        buf.extend_from_slice(&self.result_anchor_root);
        buf.extend_from_slice(&self.epoch_timestamp.to_le_bytes());
        bft_msg_digest(BFT_TAG_COMMIT_VOTE, &buf)
    }

    pub fn attestation(&self) -> EpochAttestation {
        EpochAttestation {
            federation_id: self.federation_id,
            epoch_id: self.result_epoch_id,
            epoch_timestamp: self.epoch_timestamp,
            tree_id: self.result_tree_id,
            leaf_count: self.result_leaf_count,
            anchor_root: self.result_anchor_root,
        }
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.voter_id, &self.commit_digest(), &self.commit_sig)?;
        let att_digest = self.attestation().digest();
        quorum.verify_single_sig(self.voter_id, &att_digest, &self.attestation_sig)?;
        Ok(())
    }
}

/// Phase-2 Commit Quorum Certificate (`>= M` distinct valid [`CommitVote`]s).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitQc {
    pub federation_id: Hash32,
    pub epoch_seq: u64,
    pub view: u64,
    pub proposal_hash: Hash32,
    pub result_epoch_id: u64,
    pub result_tree_id: u32,
    pub result_leaf_count: u32,
    pub result_anchor_root: Hash32,
    pub epoch_timestamp: u64,
    pub votes: Vec<CommitVote>,
}

impl CommitQc {
    /// Verify `>= M` distinct valid commit + epoch-attestation ML-DSA-65 signatures and return
    /// the verified `$M$-of-$N$` [`GuardianSignature`] list for client `EpochAttestation` responses.
    pub fn verify_and_extract_attestation_sigs(
        &self,
        quorum: &GuardianQuorum,
        expected_fed_id: &Hash32,
        expected_epoch_seq: u64,
        expected_proposal_hash: &Hash32,
        expected_anchor_root: &Hash32,
    ) -> FedResult<Vec<GuardianSignature>> {
        if &self.federation_id != expected_fed_id
            || self.epoch_seq != expected_epoch_seq
            || &self.proposal_hash != expected_proposal_hash
            || &self.result_anchor_root != expected_anchor_root
        {
            return Err(FedError::Quorum("CommitQc header mismatch".into()));
        }
        if self.votes.len() > quorum.guardians.len() {
            return Err(FedError::Quorum(format!(
                "CommitQc votes length {} exceeds guardian count {}",
                self.votes.len(),
                quorum.guardians.len()
            )));
        }
        let mut seen = BTreeSet::new();
        let mut att_sigs = Vec::with_capacity(quorum.threshold as usize);
        for v in &self.votes {
            if v.federation_id != self.federation_id
                || v.epoch_seq != self.epoch_seq
                || v.view != self.view
                || v.proposal_hash != self.proposal_hash
                || v.result_epoch_id != self.result_epoch_id
                || v.result_tree_id != self.result_tree_id
                || v.result_leaf_count != self.result_leaf_count
                || v.result_anchor_root != self.result_anchor_root
                || v.epoch_timestamp != self.epoch_timestamp
            {
                continue;
            }
            if !seen.contains(&v.voter_id) && v.verify(quorum).is_ok() {
                seen.insert(v.voter_id);
                att_sigs.push(GuardianSignature {
                    guardian_id: v.voter_id,
                    signature: v.attestation_sig.clone(),
                });
            }
        }
        if att_sigs.len() < quorum.threshold as usize {
            return Err(FedError::Quorum(format!(
                "CommitQc has {} valid ML-DSA-65 commit+attestation votes, need >= {}",
                att_sigs.len(),
                quorum.threshold
            )));
        }
        Ok(att_sigs)
    }

    /// Verify `>= M` distinct valid ML-DSA-65 [`MintQuote`] attestation signatures carried in
    /// [`CommitVote::mint_quote_sig`] for a committed `BftAction::CreateMintQuote` (C7).
    pub fn verify_and_extract_mint_quote_sigs(
        &self,
        quorum: &GuardianQuorum,
        expected_fed_id: &Hash32,
        quote_id: &str,
        address: &str,
        amount_grains: u64,
        expiry_unix: u64,
    ) -> FedResult<Vec<GuardianSignature>> {
        if &self.federation_id != expected_fed_id {
            return Err(FedError::Quorum(
                "CommitQc federation_id mismatch for MintQuote attestation".into(),
            ));
        }
        if self.votes.len() > quorum.guardians.len() {
            return Err(FedError::Quorum(format!(
                "CommitQc votes length {} exceeds guardian count {}",
                self.votes.len(),
                quorum.guardians.len()
            )));
        }
        let mq_digest = compute_mint_quote_attestation_digest(
            expected_fed_id,
            quote_id,
            address,
            amount_grains,
            expiry_unix,
        );
        let mut seen = BTreeSet::new();
        let mut mq_sigs = Vec::with_capacity(quorum.threshold as usize);
        for v in &self.votes {
            let Some(sig) = &v.mint_quote_sig else {
                continue;
            };
            if v.federation_id != self.federation_id
                || v.epoch_seq != self.epoch_seq
                || v.view != self.view
                || v.proposal_hash != self.proposal_hash
            {
                continue;
            }
            if !seen.contains(&v.voter_id)
                && quorum
                    .verify_single_sig(v.voter_id, &mq_digest, sig)
                    .is_ok()
            {
                seen.insert(v.voter_id);
                mq_sigs.push(GuardianSignature {
                    guardian_id: v.voter_id,
                    signature: sig.clone(),
                });
            }
        }
        if mq_sigs.len() < quorum.threshold as usize {
            return Err(FedError::Quorum(format!(
                "CommitQc has {} valid ML-DSA-65 MintQuote attestation sigs, need >= {}",
                mq_sigs.len(),
                quorum.threshold
            )));
        }
        Ok(mq_sigs)
    }

    /// Verify and extract `>= threshold` ML-DSA-65 guardian signatures for an additional
    /// supplemental quote from [`CommitVote::extra_mint_quote_sigs`] (auto-split `ConfirmDeposit`).
    pub fn verify_and_extract_extra_mint_quote_sigs(
        &self,
        quorum: &GuardianQuorum,
        expected_fed_id: &Hash32,
        quote_id: &str,
        address: &str,
        amount_grains: u64,
        expiry_unix: u64,
    ) -> FedResult<Vec<GuardianSignature>> {
        if &self.federation_id != expected_fed_id {
            return Err(FedError::Quorum(
                "CommitQc federation_id mismatch for extra MintQuote attestation".into(),
            ));
        }
        if self.votes.len() > quorum.guardians.len() {
            return Err(FedError::Quorum(format!(
                "CommitQc votes length {} exceeds guardian count {}",
                self.votes.len(),
                quorum.guardians.len()
            )));
        }
        let mq_digest = compute_mint_quote_attestation_digest(
            expected_fed_id,
            quote_id,
            address,
            amount_grains,
            expiry_unix,
        );
        let mut seen = BTreeSet::new();
        let mut mq_sigs = Vec::with_capacity(quorum.threshold as usize);
        for v in &self.votes {
            let Some(sig) = v
                .extra_mint_quote_sigs
                .iter()
                .find(|s| s.quote_id == quote_id)
                .map(|s| &s.signature)
            else {
                continue;
            };
            if v.federation_id != self.federation_id
                || v.epoch_seq != self.epoch_seq
                || v.view != self.view
                || v.proposal_hash != self.proposal_hash
            {
                continue;
            }
            if !seen.contains(&v.voter_id)
                && quorum
                    .verify_single_sig(v.voter_id, &mq_digest, sig)
                    .is_ok()
            {
                seen.insert(v.voter_id);
                mq_sigs.push(GuardianSignature {
                    guardian_id: v.voter_id,
                    signature: sig.clone(),
                });
            }
        }
        if mq_sigs.len() < quorum.threshold as usize {
            return Err(FedError::Quorum(format!(
                "CommitQc has {} valid ML-DSA-65 extra MintQuote attestation sigs for {quote_id}, need >= {}",
                mq_sigs.len(),
                quorum.threshold
            )));
        }
        Ok(mq_sigs)
    }
}

/// View-change request signed by a guardian when the current leader times out or behaves faulty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewChangeMsg {
    pub federation_id: Hash32,
    pub epoch_seq: u64,
    pub new_view: u64,
    pub locked_view: u64,
    pub locked_proposal_hash: Option<Hash32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_action_digest: Option<Hash32>,
    pub locked_prepare_qc: Option<PrepareQc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_proposal: Option<Box<BftProposal>>,
    pub sender_id: u8,
    #[serde(with = "b64_bytes")]
    pub sig: Vec<u8>,
}

impl ViewChangeMsg {
    pub fn digest(&self) -> Hash32 {
        let mut buf = Vec::with_capacity(32 + 8 + 8 + 8 + 1 + 32 + 1 + 32);
        buf.extend_from_slice(&self.federation_id);
        buf.extend_from_slice(&self.epoch_seq.to_le_bytes());
        buf.extend_from_slice(&self.new_view.to_le_bytes());
        buf.extend_from_slice(&self.locked_view.to_le_bytes());
        match &self.locked_proposal_hash {
            Some(h) => {
                buf.push(1);
                buf.extend_from_slice(h);
            }
            None => buf.push(0),
        }
        match &self.locked_action_digest {
            Some(ad) => {
                buf.push(1);
                buf.extend_from_slice(ad);
            }
            None => buf.push(0),
        }
        bft_msg_digest(BFT_TAG_VIEW_CHANGE, &buf)
    }

    pub fn verify(&self, quorum: &GuardianQuorum) -> FedResult<()> {
        quorum.verify_single_sig(self.sender_id, &self.digest(), &self.sig)
    }
}

/// Highest verified `PrepareQc` extracted from `>= M` valid [`ViewChangeMsg`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHighQc {
    pub prepare_qc: PrepareQc,
    pub action_digest: Hash32,
    pub proposal: Option<BftProposal>,
}

/// Verify `>= M` distinct valid [`ViewChangeMsg`]s for `(expected_epoch_seq, new_view)` with
/// bounded forward jump (`current_view < new_view <= current_view + MAX_VIEW_JUMP`), returning the
/// highest-`locked_view` valid `PrepareQc` (if any) that the new leader MUST re-propose!
pub fn verify_view_change_quorum(
    quorum: &GuardianQuorum,
    federation_id: &Hash32,
    expected_epoch_seq: u64,
    current_view: u64,
    new_view: u64,
    msgs: &[ViewChangeMsg],
) -> FedResult<Option<VerifiedHighQc>> {
    if new_view <= current_view || new_view > current_view.saturating_add(MAX_VIEW_JUMP) {
        return Err(FedError::Quorum(format!(
            "view-change target {new_view} outside allowed range ({current_view}..={})",
            current_view.saturating_add(MAX_VIEW_JUMP)
        )));
    }
    if msgs.len() > quorum.guardians.len() {
        return Err(FedError::Quorum(format!(
            "view-change message count {} exceeds guardian count {}",
            msgs.len(),
            quorum.guardians.len()
        )));
    }
    let mut valid_senders = BTreeSet::new();
    let mut best_qc: Option<VerifiedHighQc> = None;

    for msg in msgs {
        if &msg.federation_id != federation_id
            || msg.epoch_seq != expected_epoch_seq
            || msg.new_view != new_view
            || valid_senders.contains(&msg.sender_id)
        {
            continue;
        }
        if msg.verify(quorum).is_err() {
            continue;
        }
        valid_senders.insert(msg.sender_id);

        if let (Some(qc), Some(prop_hash)) = (&msg.locked_prepare_qc, &msg.locked_proposal_hash) {
            let qc_ad = qc.action_digest;
            let ad_matches = msg
                .locked_action_digest
                .map(|ad| ad == qc_ad)
                .unwrap_or(true);
            if msg.locked_view < new_view
                && ad_matches
                && qc
                    .verify(
                        quorum,
                        federation_id,
                        expected_epoch_seq,
                        msg.locked_view,
                        prop_hash,
                        &qc_ad,
                    )
                    .is_ok()
            {
                let verified_proposal = msg.locked_proposal.as_ref().and_then(|p| {
                    let (ad, env) = p.digests();
                    if ad == qc_ad
                        && &env == prop_hash
                        && p.epoch_seq == expected_epoch_seq
                        && p.view == msg.locked_view
                    {
                        Some((**p).clone())
                    } else {
                        None
                    }
                });
                let take = match &best_qc {
                    None => true,
                    Some(cur) => {
                        qc.view > cur.prepare_qc.view
                            || (qc.view == cur.prepare_qc.view
                                && cur.proposal.is_none()
                                && verified_proposal.is_some())
                    }
                };
                if take {
                    best_qc = Some(VerifiedHighQc {
                        prepare_qc: qc.clone(),
                        action_digest: qc_ad,
                        proposal: verified_proposal,
                    });
                }
            }
        }
    }

    if valid_senders.len() < quorum.threshold as usize {
        return Err(FedError::Quorum(format!(
            "view-change quorum requires >= {} valid ViewChangeMsgs, got {}",
            quorum.threshold,
            valid_senders.len()
        )));
    }
    Ok(best_qc)
}

/// Committed BFT consensus log entry stored in `BFT_LOG_TABLE` for deterministic catch-up replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftLogEntry {
    pub epoch_seq: u64,
    pub proposal: BftProposal,
    pub prepare_qc: PrepareQc,
    pub pre_commit_qc: PreCommitQc,
    pub commit_qc: CommitQc,
    pub result_epoch_id: u64,
    pub result_anchor_root: Hash32,
}

/// Durable per-replica BFT safety lock state persisted in `BFT_LOCK_TABLE` (`"lock"`).
///
/// Persisted atomically to `redb` BEFORE casting any [`PrepareVote`] so even across crashes and
/// restarts an honest replica NEVER equivocates on two conflicting proposals at `(epoch_seq, view)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftReplicaState {
    pub current_epoch_seq: u64,
    pub current_view: u64,
    pub locked_proposal_hash: Option<Hash32>,
    #[serde(default)]
    pub locked_action_digest: Option<Hash32>,
    pub locked_view: u64,
    pub locked_prepare_qc: Option<PrepareQc>,
    #[serde(default)]
    pub locked_proposal: Option<Box<BftProposal>>,
    pub last_epoch_hash: Hash32,
    pub voted_prepare: Option<(u64, u64, Hash32)>,
}

impl BftReplicaState {
    pub fn genesis(federation_id: &Hash32) -> Self {
        Self {
            current_epoch_seq: 0,
            current_view: 0,
            locked_proposal_hash: None,
            locked_action_digest: None,
            locked_view: 0,
            locked_prepare_qc: None,
            locked_proposal: None,
            last_epoch_hash: genesis_epoch_hash(federation_id),
            voted_prepare: None,
        }
    }
}
