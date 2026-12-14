//! Canonical Scruple L1 transaction binary codec, `TxAuth::Multisig` assembler,
//! Ownership-Proven FSS-RBF `TxBump` builder, and air-gapped `xslms1:p:` QR / `PartialTx` JSON
//! exporter matching `/home/barry/Projects/scruple/src/{types,wallet,multisig_qr}.rs` bit-for-bit.

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};

use scruple_cash_core::serde_hex::hex83_vec;
use scruple_cash_core::{
    address_hash_from_pubkey, blake3_domain, check_signature_hints_fast, is_supported_addr_version,
    multisig_address_hash, sign_message, verify_signature, Decoder, Encoder, Hash32, Network,
    ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1, DUST_FLOOR, MAX_MULTISIG_KEYS,
    MAX_STANDARD_TX_OUTPUTS, PK_LEN, SIG_LEN,
};

use crate::error::{FedError, FedResult};

/// Maximum inputs/outputs/auth entries in a Scruple L1 transaction (matching `scruple::params::MAX_TX_IO`).
pub const MAX_TX_IO: usize = 1_024;

/// Minimum serialized length of any `TxAuth` entry (`SingleSig`: 1 + 83 + 176 = 260 B).
pub const MIN_TX_AUTH_BYTES: usize = 1 + PK_LEN + SIG_LEN;

/// Maximum number of output-ownership shrink proofs allowed in a single `TxBump`.
pub const MAX_RBF_SHRINK_PROOFS: usize = 4;

/// `xslms1:` QR protocol version for `PartialTx` cosign requests.
pub const XSLMS_VERSION: u8 = 1;
/// `xslms1:` QR URI prefix.
pub const XSLMS_PREFIX: &str = "xslms1";
/// Length of trailing BLAKE3 integrity tag on `xslms1:` QR payloads.
pub const XSLMS_INTEGRITY_TAG_LEN: usize = 8;
const QR_TAG_DOMAIN: &[u8] = b"scruple-ms-qr-v1";

/// Compact Scruple L1 UTXO pointer `(height, tx_index, out_index)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OutPoint {
    pub height: u64,
    pub tx_index: u32,
    pub out_index: u32,
}

impl OutPoint {
    pub fn encode(&self, enc: &mut Encoder) {
        enc.write_varint(self.height);
        enc.write_varint(u64::from(self.tx_index));
        enc.write_varint(u64::from(self.out_index));
    }

    pub fn decode(dec: &mut Decoder<'_>) -> FedResult<Self> {
        let height = dec.read_varint()?;
        let tx_index = dec.read_varint_usize(u32::MAX as usize)? as u32;
        let out_index = dec.read_varint_usize(u32::MAX as usize)? as u32;
        Ok(Self {
            height,
            tx_index,
            out_index,
        })
    }
}

/// Fixed-format Scruple L1 transaction output.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Output {
    pub addr_version: u8,
    pub addr_hash: Hash32,
    pub amount: u64,
}

impl Output {
    pub fn new(addr_version: u8, addr_hash: Hash32, amount: u64) -> Self {
        Self {
            addr_version,
            addr_hash,
            amount,
        }
    }

    pub fn new_v1(addr_hash: Hash32, amount: u64) -> Self {
        Self::new(ADDR_VERSION_SQISIGN_L1, addr_hash, amount)
    }

    pub fn new_v2(addr_hash: Hash32, amount: u64) -> Self {
        Self::new(ADDR_VERSION_MULTISIG_SQISIGN_L1, addr_hash, amount)
    }

    pub fn encode(&self, enc: &mut Encoder) {
        enc.write_u8(self.addr_version);
        enc.write_bytes(&self.addr_hash);
        enc.write_varint(self.amount);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> FedResult<Self> {
        let addr_version = dec.read_u8()?;
        let addr_hash = dec.read_array::<32>()?;
        let amount = dec.read_varint()?;
        Ok(Self {
            addr_version,
            addr_hash,
            amount,
        })
    }
}

/// Scruple L1 UTXO entry bound into `scruple-sighash-v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Utxo {
    pub txid: Hash32,
    pub output: Output,
    pub is_coinbase: bool,
}

/// Deduplicated Scruple L1 authorization entry (`SingleSig` v1 or `Multisig` v2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum TxAuth {
    SingleSig {
        pubkey: [u8; PK_LEN],
        sig: [u8; SIG_LEN],
    },
    Multisig {
        threshold: u8,
        pubkeys: Vec<[u8; PK_LEN]>,
        sigs: Vec<(u8, [u8; SIG_LEN])>,
    },
}

impl TxAuth {
    pub fn single_sig(pubkey: [u8; PK_LEN], sig: [u8; SIG_LEN]) -> Self {
        Self::SingleSig { pubkey, sig }
    }

    pub fn multisig(
        threshold: u8,
        pubkeys: Vec<[u8; PK_LEN]>,
        sigs: Vec<(u8, [u8; SIG_LEN])>,
    ) -> Self {
        Self::Multisig {
            threshold,
            pubkeys,
            sigs,
        }
    }

    pub fn addr_version(&self) -> u8 {
        match self {
            Self::SingleSig { .. } => ADDR_VERSION_SQISIGN_L1,
            Self::Multisig { .. } => ADDR_VERSION_MULTISIG_SQISIGN_L1,
        }
    }

    pub fn addr_hash(&self) -> Hash32 {
        match self {
            Self::SingleSig { pubkey, .. } => address_hash_from_pubkey(pubkey),
            Self::Multisig {
                threshold, pubkeys, ..
            } => {
                if let Ok(h) = multisig_address_hash(*threshold, pubkeys) {
                    h
                } else {
                    let mut data = Vec::with_capacity(2 + pubkeys.len() * PK_LEN);
                    data.push(*threshold);
                    data.push(u8::try_from(pubkeys.len()).unwrap_or(u8::MAX));
                    for pk in pubkeys {
                        data.extend_from_slice(pk);
                    }
                    blake3_domain(b"scruple-addr-v2", &data)
                }
            }
        }
    }

    pub fn validate_structure(&self) -> FedResult<()> {
        match self {
            Self::SingleSig { .. } => Ok(()),
            Self::Multisig {
                threshold,
                pubkeys,
                sigs,
            } => {
                if pubkeys.is_empty() || pubkeys.len() > MAX_MULTISIG_KEYS {
                    return Err(FedError::InvalidRequest(format!(
                        "multisig key count {} out of range 1..={MAX_MULTISIG_KEYS}",
                        pubkeys.len()
                    )));
                }
                if *threshold == 0 || (*threshold as usize) > pubkeys.len() {
                    return Err(FedError::InvalidRequest(format!(
                        "multisig threshold {threshold} out of range 1..={}",
                        pubkeys.len()
                    )));
                }
                for w in pubkeys.windows(2) {
                    if w[0] >= w[1] {
                        return Err(FedError::InvalidRequest(
                            "multisig pubkeys must be strictly sorted ascending without duplicates"
                                .into(),
                        ));
                    }
                }
                if sigs.len() != *threshold as usize {
                    return Err(FedError::InvalidRequest(format!(
                        "multisig signature count {} != threshold {threshold}",
                        sigs.len()
                    )));
                }
                let n = pubkeys.len() as u8;
                for (i, (signer_idx, _)) in sigs.iter().enumerate() {
                    if *signer_idx >= n {
                        return Err(FedError::InvalidRequest(format!(
                            "multisig signer index {signer_idx} >= key count {n}"
                        )));
                    }
                    if i > 0 && sigs[i - 1].0 >= *signer_idx {
                        return Err(FedError::InvalidRequest(
                            "multisig signer indices must be strictly sorted ascending".into(),
                        ));
                    }
                }
                Ok(())
            }
        }
    }

    pub fn verify_signatures(&self, msg: &Hash32) -> FedResult<()> {
        self.validate_structure()?;
        match self {
            Self::SingleSig { pubkey, sig } => {
                check_signature_hints_fast(pubkey, sig)?;
                verify_signature(pubkey, msg, sig)?;
                Ok(())
            }
            Self::Multisig { pubkeys, sigs, .. } => {
                for (signer_idx, sig) in sigs {
                    let pk = &pubkeys[*signer_idx as usize];
                    check_signature_hints_fast(pk, sig)?;
                    verify_signature(pk, msg, sig)?;
                }
                Ok(())
            }
        }
    }

    pub fn encoded_len(&self) -> usize {
        match self {
            Self::SingleSig { .. } => MIN_TX_AUTH_BYTES,
            Self::Multisig { pubkeys, sigs, .. } => {
                1 + 1 + 1 + pubkeys.len() * PK_LEN + 1 + sigs.len() * (1 + SIG_LEN)
            }
        }
    }

    pub fn encode(&self, enc: &mut Encoder) {
        match self {
            Self::SingleSig { pubkey, sig } => {
                enc.write_u8(ADDR_VERSION_SQISIGN_L1);
                enc.write_bytes(pubkey);
                enc.write_bytes(sig);
            }
            Self::Multisig {
                threshold,
                pubkeys,
                sigs,
            } => {
                enc.write_u8(ADDR_VERSION_MULTISIG_SQISIGN_L1);
                enc.write_u8(*threshold);
                enc.write_u8(u8::try_from(pubkeys.len()).unwrap_or(u8::MAX));
                for pk in pubkeys {
                    enc.write_bytes(pk);
                }
                enc.write_u8(u8::try_from(sigs.len()).unwrap_or(u8::MAX));
                for (signer_idx, sig) in sigs {
                    enc.write_u8(*signer_idx);
                    enc.write_bytes(sig);
                }
            }
        }
    }

    pub fn decode(dec: &mut Decoder<'_>) -> FedResult<Self> {
        let tag = dec.read_u8()?;
        match tag {
            ADDR_VERSION_SQISIGN_L1 => {
                let pubkey = dec.read_array::<PK_LEN>()?;
                let sig = dec.read_array::<SIG_LEN>()?;
                Ok(Self::SingleSig { pubkey, sig })
            }
            ADDR_VERSION_MULTISIG_SQISIGN_L1 => {
                let threshold = dec.read_u8()?;
                let n = dec.read_u8()?;
                if threshold == 0 || n == 0 || (n as usize) > MAX_MULTISIG_KEYS || threshold > n {
                    return Err(FedError::InvalidRequest(format!(
                        "invalid multisig header {threshold}-of-{n}"
                    )));
                }
                let mut pubkeys = Vec::with_capacity(n as usize);
                for i in 0..(n as usize) {
                    let pk = dec.read_array::<PK_LEN>()?;
                    if i > 0 && pubkeys[i - 1] >= pk {
                        return Err(FedError::InvalidRequest(
                            "multisig pubkeys must be strictly sorted ascending".into(),
                        ));
                    }
                    pubkeys.push(pk);
                }
                let m = dec.read_u8()?;
                if m != threshold {
                    return Err(FedError::InvalidRequest(format!(
                        "multisig signature count {m} != threshold {threshold}"
                    )));
                }
                let mut sigs: Vec<(u8, [u8; SIG_LEN])> = Vec::with_capacity(m as usize);
                for i in 0..(m as usize) {
                    let signer_idx = dec.read_u8()?;
                    if signer_idx >= n {
                        return Err(FedError::InvalidRequest(format!(
                            "multisig signer index {signer_idx} >= key count {n}"
                        )));
                    }
                    if i > 0 && sigs[i - 1].0 >= signer_idx {
                        return Err(FedError::InvalidRequest(
                            "multisig signer indices must be strictly sorted ascending".into(),
                        ));
                    }
                    let sig = dec.read_array::<SIG_LEN>()?;
                    sigs.push((signer_idx, sig));
                }
                Ok(Self::Multisig {
                    threshold,
                    pubkeys,
                    sigs,
                })
            }
            other => Err(FedError::InvalidRequest(format!(
                "unsupported TxAuth tag {other}"
            ))),
        }
    }
}

/// Canonical Scruple L1 UTXO transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub coinbase_height: Option<u64>,
    pub inputs: Vec<OutPoint>,
    pub outputs: Vec<Output>,
    pub auth: Vec<TxAuth>,
}

impl Transaction {
    pub fn is_coinbase(&self) -> bool {
        self.coinbase_height.is_some()
    }

    pub fn encode_body(&self, enc: &mut Encoder) {
        match self.coinbase_height {
            Some(h) => {
                enc.write_u8(1);
                enc.write_varint(h);
            }
            None => {
                enc.write_u8(0);
                enc.write_varint(self.inputs.len() as u64);
                for inp in &self.inputs {
                    inp.encode(enc);
                }
            }
        }
        enc.write_varint(self.outputs.len() as u64);
        for out in &self.outputs {
            out.encode(enc);
        }
    }

    pub fn encode(&self, enc: &mut Encoder) {
        self.encode_body(enc);
        if !self.is_coinbase() {
            enc.write_varint(self.auth.len() as u64);
            for a in &self.auth {
                a.encode(enc);
            }
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(512);
        self.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn decode(dec: &mut Decoder<'_>) -> FedResult<Self> {
        let flag = dec.read_u8()?;
        let (coinbase_height, inputs) = match flag {
            1 => (Some(dec.read_varint()?), Vec::new()),
            0 => {
                let in_len = dec.read_varint_usize(MAX_TX_IO)?;
                let mut inputs = Vec::with_capacity(in_len.min(dec.remaining() / 3));
                for _ in 0..in_len {
                    inputs.push(OutPoint::decode(dec)?);
                }
                (None, inputs)
            }
            other => {
                return Err(FedError::InvalidRequest(format!(
                    "invalid tx type flag {other}"
                )));
            }
        };

        let out_len = dec.read_varint_usize(MAX_TX_IO)?;
        let mut outputs = Vec::with_capacity(out_len.min(dec.remaining() / 34));
        for _ in 0..out_len {
            outputs.push(Output::decode(dec)?);
        }

        let auth = if coinbase_height.is_some() {
            Vec::new()
        } else {
            let auth_len = dec.read_varint_usize(MAX_TX_IO)?;
            let mut auth = Vec::with_capacity(auth_len.min(dec.remaining() / MIN_TX_AUTH_BYTES));
            for _ in 0..auth_len {
                auth.push(TxAuth::decode(dec)?);
            }
            auth
        };

        Ok(Self {
            coinbase_height,
            inputs,
            outputs,
            auth,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> FedResult<Self> {
        let mut dec = Decoder::new(bytes);
        let tx = Self::decode(&mut dec)?;
        dec.ensure_eof()?;
        Ok(tx)
    }

    /// Non-malleable Scruple L1 `txid` (`BLAKE3("scruple-txid-v1" || body)`).
    pub fn txid(&self) -> Hash32 {
        let mut enc = Encoder::with_capacity(128);
        self.encode_body(&mut enc);
        blake3_domain(b"scruple-txid-v1", enc.as_slice())
    }

    /// Full transaction hash including `auth` (`BLAKE3("scruple-wtxid-v1" || full_bytes)`).
    pub fn wtxid(&self) -> Hash32 {
        blake3_domain(b"scruple-wtxid-v1", &self.to_bytes())
    }

    /// Reorg-safe Scruple L1 sighash (`BLAKE3("scruple-sighash-v1" || txid || spent_utxos...)`).
    pub fn sighash(&self, spent_utxos: &[Utxo]) -> FedResult<Hash32> {
        self.sighash_iter(spent_utxos.iter())
    }

    /// Zero-clone variant of [`Self::sighash`] accepting any exact-size iterator of `&Utxo`.
    pub fn sighash_iter<'a, I>(&self, spent_utxos: I) -> FedResult<Hash32>
    where
        I: ExactSizeIterator<Item = &'a Utxo>,
    {
        if self.inputs.len() != spent_utxos.len() {
            return Err(FedError::InvalidRequest(format!(
                "input count {} != spent_utxo count {}",
                self.inputs.len(),
                spent_utxos.len()
            )));
        }
        let mut enc = Encoder::with_capacity(64 + spent_utxos.len() * 48);
        enc.write_bytes(&self.txid());
        for u in spent_utxos {
            enc.write_bytes(&u.txid);
            u.output.encode(&mut enc);
        }
        Ok(blake3_domain(b"scruple-sighash-v1", enc.as_slice()))
    }
}

/// Domain-separated sighash for Ownership-Proven FSS-RBF output shrink proof.
pub fn rbf_shrink_sighash(old_txid: &Hash32, new_txid: &Hash32) -> Hash32 {
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(old_txid);
    data[32..].copy_from_slice(new_txid);
    blake3_domain(b"scruple-rbf-shrink-v1", &data)
}

/// Off-chain authorization proving ownership of a reduced/removed output in `old_txid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RbfShrinkProof {
    pub old_txid: Hash32,
    pub auth: TxAuth,
}

impl RbfShrinkProof {
    pub fn encode(&self, enc: &mut Encoder) {
        enc.write_bytes(&self.old_txid);
        self.auth.encode(enc);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> FedResult<Self> {
        let old_txid = dec.read_array::<32>()?;
        let auth = TxAuth::decode(dec)?;
        Ok(Self { old_txid, auth })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(32 + self.auth.encoded_len());
        self.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> FedResult<Self> {
        let mut dec = Decoder::new(bytes);
        let p = Self::decode(&mut dec)?;
        dec.ensure_eof()?;
        Ok(p)
    }
}

/// Off-chain Ownership-Proven FSS-RBF fee-bump bundle submitted to Scruple `bump_tx` RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxBump {
    pub tx: Transaction,
    pub shrink_proofs: Vec<RbfShrinkProof>,
}

impl TxBump {
    pub fn encode(&self, enc: &mut Encoder) {
        self.tx.encode(enc);
        enc.write_varint(self.shrink_proofs.len() as u64);
        for p in &self.shrink_proofs {
            p.encode(enc);
        }
    }

    pub fn decode(dec: &mut Decoder<'_>) -> FedResult<Self> {
        let tx = Transaction::decode(dec)?;
        let count = dec.read_varint_usize(MAX_RBF_SHRINK_PROOFS)?;
        let mut shrink_proofs = Vec::with_capacity(count);
        for _ in 0..count {
            shrink_proofs.push(RbfShrinkProof::decode(dec)?);
        }
        Ok(Self { tx, shrink_proofs })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(768);
        self.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> FedResult<Self> {
        let mut dec = Decoder::new(bytes);
        let bump = Self::decode(&mut dec)?;
        dec.ensure_eof()?;
        Ok(bump)
    }
}

// ---------------------------------------------------------------------------
// Scruple `PartialTx` JSON + `xslms1:p:` QR export/import (air-gapped Cold -> Hot refill)
// ---------------------------------------------------------------------------

/// M-of-N SQIsign multisig descriptor matching `scruple::wallet::MultisigDescriptor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultisigDescriptor {
    pub threshold: u8,
    #[serde(with = "hex83_vec")]
    pub pubkeys: Vec<[u8; PK_LEN]>,
}

impl MultisigDescriptor {
    pub fn new(threshold: u8, mut pubkeys: Vec<[u8; PK_LEN]>) -> FedResult<Self> {
        pubkeys.sort_unstable();
        let desc = Self { threshold, pubkeys };
        desc.validate()?;
        Ok(desc)
    }

    pub fn validate(&self) -> FedResult<()> {
        let _ = self.addr_hash()?;
        Ok(())
    }

    pub fn addr_hash(&self) -> FedResult<Hash32> {
        Ok(multisig_address_hash(self.threshold, &self.pubkeys)?)
    }
}

/// Single collected SQIsign partial signature in `PartialTx`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialSig {
    pub addr_hash_hex: String,
    pub pubkey_hex: String,
    pub sig_hex: String,
}

/// Paired `(OutPoint, Utxo)` entry in `PartialTx`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartialInput {
    pub outpoint: OutPoint,
    pub utxo: Utxo,
}

/// Offline-cosignable unsigned/partially-signed Scruple transaction bundle matching
/// `scruple::wallet::PartialTx` JSON format bit-for-bit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartialTx {
    pub spent_inputs: Vec<PartialInput>,
    pub outputs: Vec<Output>,
    pub multisig_descriptors: Vec<MultisigDescriptor>,
    #[serde(default)]
    pub signatures: Vec<PartialSig>,
}

impl PartialTx {
    /// Construct a canonically sorted `PartialTx` (sorts inputs by `OutPoint` and outputs canonically).
    pub fn propose(
        mut spent_inputs: Vec<PartialInput>,
        mut outputs: Vec<Output>,
        multisig_descriptors: Vec<MultisigDescriptor>,
    ) -> FedResult<Self> {
        spent_inputs.sort_by_key(|i| i.outpoint);
        outputs.sort();
        let ptx = Self {
            spent_inputs,
            outputs,
            multisig_descriptors,
            signatures: Vec::new(),
        };
        ptx.validate()?;
        Ok(ptx)
    }

    pub fn unsigned_tx(&self) -> Transaction {
        Transaction {
            coinbase_height: None,
            inputs: self.spent_inputs.iter().map(|i| i.outpoint).collect(),
            outputs: self.outputs.clone(),
            auth: Vec::new(),
        }
    }

    pub fn sighash(&self) -> FedResult<Hash32> {
        self.unsigned_tx()
            .sighash_iter(self.spent_inputs.iter().map(|i| &i.utxo))
    }

    fn validate_and_index_descriptors(&self) -> FedResult<BTreeMap<Hash32, &MultisigDescriptor>> {
        if self.spent_inputs.is_empty() || self.spent_inputs.len() > MAX_TX_IO {
            return Err(FedError::MultisigQr(format!(
                "input count {} out of range 1..={MAX_TX_IO}",
                self.spent_inputs.len()
            )));
        }
        if self.outputs.is_empty() || self.outputs.len() > MAX_STANDARD_TX_OUTPUTS {
            return Err(FedError::MultisigQr(format!(
                "output count {} out of range 1..={MAX_STANDARD_TX_OUTPUTS}",
                self.outputs.len()
            )));
        }
        for w in self.spent_inputs.windows(2) {
            if w[0].outpoint >= w[1].outpoint {
                return Err(FedError::MultisigQr(
                    "spent_inputs must be strictly sorted ascending by outpoint".into(),
                ));
            }
        }
        for w in self.outputs.windows(2) {
            if w[0] > w[1] {
                return Err(FedError::MultisigQr(
                    "outputs must be canonically sorted".into(),
                ));
            }
        }
        let mut total_out = 0u64;
        for out in &self.outputs {
            if !is_supported_addr_version(out.addr_version) {
                return Err(FedError::MultisigQr(format!(
                    "unsupported output addr_version {}",
                    out.addr_version
                )));
            }
            if out.amount < DUST_FLOOR {
                return Err(FedError::MultisigQr(format!(
                    "output amount {} below DUST_FLOOR {DUST_FLOOR}",
                    out.amount
                )));
            }
            total_out = total_out
                .checked_add(out.amount)
                .ok_or_else(|| FedError::MultisigQr("output sum overflow".into()))?;
        }
        let mut total_in = 0u64;
        let mut required_v2: BTreeSet<Hash32> = BTreeSet::new();
        for inp in &self.spent_inputs {
            if !is_supported_addr_version(inp.utxo.output.addr_version) {
                return Err(FedError::MultisigQr(format!(
                    "unsupported input addr_version {}",
                    inp.utxo.output.addr_version
                )));
            }
            total_in = total_in
                .checked_add(inp.utxo.output.amount)
                .ok_or_else(|| FedError::MultisigQr("input sum overflow".into()))?;
            if inp.utxo.output.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                required_v2.insert(inp.utxo.output.addr_hash);
            }
        }
        if total_in < total_out {
            return Err(FedError::MultisigQr(format!(
                "insufficient input value ({total_in} < {total_out})"
            )));
        }
        let mut desc_map: BTreeMap<Hash32, &MultisigDescriptor> = BTreeMap::new();
        for d in &self.multisig_descriptors {
            let h = d.addr_hash()?;
            if desc_map.insert(h, d).is_some() {
                return Err(FedError::MultisigQr("duplicate multisig descriptor".into()));
            }
        }
        for req in required_v2 {
            if !desc_map.contains_key(&req) {
                return Err(FedError::MultisigQr(format!(
                    "missing multisig descriptor for input addr_hash {}",
                    hex::encode(req)
                )));
            }
        }
        Ok(desc_map)
    }

    pub fn validate(&self) -> FedResult<()> {
        let _ = self.validate_and_index_descriptors()?;
        Ok(())
    }

    /// Sign all matching multisig descriptors using a cosigner's SQIsign keypair.
    pub fn add_partial_sig(&mut self, pubkey: &[u8; PK_LEN], sk_bytes: &[u8]) -> FedResult<usize> {
        let sh = self.sighash()?;
        let mut added = 0usize;
        for desc in &self.multisig_descriptors {
            if desc.pubkeys.contains(pubkey) {
                let ah = desc.addr_hash()?;
                let ah_hex = hex::encode(ah);
                let pk_hex = hex::encode(pubkey);
                if self
                    .signatures
                    .iter()
                    .any(|s| s.addr_hash_hex == ah_hex && s.pubkey_hex == pk_hex)
                {
                    continue;
                }
                let sig = sign_message(sk_bytes, &sh)?;
                self.signatures.push(PartialSig {
                    addr_hash_hex: ah_hex,
                    pubkey_hex: pk_hex,
                    sig_hex: hex::encode(sig),
                });
                added += 1;
            }
        }
        Ok(added)
    }

    /// Merge verified partial SQIsign signatures from `other` into `self` for an identical
    /// unsigned transaction and descriptor set. Rejects mismatched transactions or invalid
    /// signatures and deduplicates by `(addr_hash, pubkey)`.
    pub fn merge_signatures(&mut self, other: &PartialTx) -> FedResult<usize> {
        self.validate()?;
        other.validate()?;
        if self.spent_inputs != other.spent_inputs
            || self.outputs != other.outputs
            || self.multisig_descriptors != other.multisig_descriptors
        {
            return Err(FedError::MultisigQr(
                "cannot merge PartialTx signatures: unsigned transaction or descriptors differ"
                    .into(),
            ));
        }
        let sh = self.sighash()?;
        let mut to_add: Vec<PartialSig> = Vec::new();
        {
            let desc_map = self.validate_and_index_descriptors()?;
            for ps in &other.signatures {
                let (ah, pk, sig) = decode_partial_sig(ps).ok_or_else(|| {
                    FedError::MultisigQr(format!(
                        "malformed partial signature for addr_hash {}",
                        ps.addr_hash_hex
                    ))
                })?;
                let desc = desc_map.get(&ah).ok_or_else(|| {
                    FedError::MultisigQr(format!(
                        "partial signature references unknown multisig addr_hash {}",
                        hex::encode(ah)
                    ))
                })?;
                if !desc.pubkeys.contains(&pk) {
                    return Err(FedError::Quorum(format!(
                        "partial signature pubkey {} is not a cosigner for {}",
                        hex::encode(pk),
                        hex::encode(ah)
                    )));
                }
                verify_signature(&pk, &sh, &sig).map_err(|e| {
                    FedError::Quorum(format!(
                        "invalid SQIsign partial signature for {}: {e}",
                        hex::encode(ah)
                    ))
                })?;
                let ah_hex = hex::encode(ah);
                let pk_hex = hex::encode(pk);
                let already_present = self.signatures.iter().chain(to_add.iter()).any(|existing| {
                    existing.addr_hash_hex.eq_ignore_ascii_case(&ah_hex)
                        && existing.pubkey_hex.eq_ignore_ascii_case(&pk_hex)
                });
                if already_present {
                    continue;
                }
                to_add.push(PartialSig {
                    addr_hash_hex: ah_hex,
                    pubkey_hex: pk_hex,
                    sig_hex: hex::encode(sig),
                });
            }
        }
        let added = to_add.len();
        self.signatures.extend(to_add);
        Ok(added)
    }

    /// Report `(addr_hash, valid_sig_count, threshold)` for every spent `xsl2:` multisig address.
    pub fn signature_progress(&self) -> FedResult<Vec<(Hash32, usize, u8)>> {
        let desc_map = self.validate_and_index_descriptors()?;
        let sh = self.sighash()?;
        let mut required_v2: BTreeSet<Hash32> = BTreeSet::new();
        for inp in &self.spent_inputs {
            if inp.utxo.output.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1 {
                required_v2.insert(inp.utxo.output.addr_hash);
            }
        }
        let decoded_sigs: Vec<(Hash32, [u8; PK_LEN], [u8; SIG_LEN])> = self
            .signatures
            .iter()
            .filter_map(decode_partial_sig)
            .collect();
        let mut progress = Vec::with_capacity(required_v2.len());
        for ah in required_v2 {
            let desc = desc_map
                .get(&ah)
                .ok_or_else(|| FedError::MultisigQr("missing multisig descriptor".into()))?;
            let mut valid = 0usize;
            for pk in &desc.pubkeys {
                if find_valid_sig(&decoded_sigs, &ah, pk, &sh).is_some() {
                    valid += 1;
                }
            }
            progress.push((ah, valid, desc.threshold));
        }
        Ok(progress)
    }

    /// Finalize a `PartialTx` once at least `M` valid SQIsign signatures exist for every spent
    /// multisig address, producing a canonical Scruple L1 `Transaction`.
    pub fn finalize(&self) -> FedResult<Transaction> {
        let desc_map = self.validate_and_index_descriptors()?;
        let sh = self.sighash()?;
        let mut required_addrs: BTreeSet<(u8, Hash32)> = BTreeSet::new();
        for inp in &self.spent_inputs {
            required_addrs.insert((inp.utxo.output.addr_version, inp.utxo.output.addr_hash));
        }
        // Pre-decode partial signatures once rather than hex-decoding inside nested address/key loops.
        let decoded_sigs: Vec<(Hash32, [u8; PK_LEN], [u8; SIG_LEN])> = self
            .signatures
            .iter()
            .filter_map(decode_partial_sig)
            .collect();

        let mut auth = Vec::with_capacity(required_addrs.len());
        for (ver, ah) in required_addrs {
            match ver {
                ADDR_VERSION_MULTISIG_SQISIGN_L1 => {
                    let desc = desc_map.get(&ah).ok_or_else(|| {
                        FedError::MultisigQr("missing multisig descriptor".into())
                    })?;
                    let mut chosen: Vec<(u8, [u8; SIG_LEN])> = Vec::new();
                    for (idx, pk) in desc.pubkeys.iter().enumerate() {
                        if chosen.len() == desc.threshold as usize {
                            break;
                        }
                        if let Some(sig) = find_valid_sig(&decoded_sigs, &ah, pk, &sh) {
                            chosen.push((idx as u8, sig));
                        }
                    }
                    if chosen.len() != desc.threshold as usize {
                        return Err(FedError::Quorum(format!(
                            "insufficient SQIsign partial signatures for {}: have {}, need {}",
                            hex::encode(ah),
                            chosen.len(),
                            desc.threshold
                        )));
                    }
                    let entry = TxAuth::multisig(desc.threshold, desc.pubkeys.clone(), chosen);
                    entry.validate_structure()?;
                    auth.push(entry);
                }
                ADDR_VERSION_SQISIGN_L1 => {
                    let found = decoded_sigs.iter().find_map(|(ps_ah, pk, sig)| {
                        if *ps_ah == ah
                            && address_hash_from_pubkey(pk) == ah
                            && verify_signature(pk, &sh, sig).is_ok()
                        {
                            Some((*pk, *sig))
                        } else {
                            None
                        }
                    });
                    let (pk, sig) = found.ok_or_else(|| {
                        FedError::Quorum(format!("missing v1 signature for {}", hex::encode(ah)))
                    })?;
                    auth.push(TxAuth::single_sig(pk, sig));
                }
                other => {
                    return Err(FedError::MultisigQr(format!(
                        "unsupported addr_version {other}"
                    )));
                }
            }
        }

        let mut tx = self.unsigned_tx();
        tx.auth = auth;
        Ok(tx)
    }

    /// Encode this `PartialTx` into Scruple's exact `xslms1:p:<base64url>` air-gapped QR string.
    pub fn to_xslms_qr(&self, network: Network) -> FedResult<String> {
        self.validate()?;
        let mut enc = Encoder::with_capacity(640);
        enc.write_u8(XSLMS_VERSION);
        enc.write_u8(network_to_wire(network));

        let mut desc_hashes = Vec::with_capacity(self.multisig_descriptors.len());
        enc.write_varint(self.multisig_descriptors.len() as u64);
        for desc in &self.multisig_descriptors {
            let h = desc.addr_hash()?;
            desc_hashes.push(h);
            enc.write_u8(desc.threshold);
            enc.write_u8(desc.pubkeys.len() as u8);
            for pk in &desc.pubkeys {
                enc.write_bytes(pk);
            }
        }

        enc.write_varint(self.spent_inputs.len() as u64);
        for inp in &self.spent_inputs {
            inp.outpoint.encode(&mut enc);
            enc.write_bytes(&inp.utxo.txid);
            let coinbase_bit = if inp.utxo.is_coinbase { 0x80u8 } else { 0x00u8 };
            if let Some(idx) = find_desc_idx(
                &desc_hashes,
                inp.utxo.output.addr_version,
                &inp.utxo.output.addr_hash,
            ) {
                enc.write_u8(coinbase_bit | 0x40);
                enc.write_u8(idx);
            } else {
                enc.write_u8(coinbase_bit);
                enc.write_u8(inp.utxo.output.addr_version);
                enc.write_bytes(&inp.utxo.output.addr_hash);
            }
            enc.write_varint(inp.utxo.output.amount);
        }

        enc.write_varint(self.outputs.len() as u64);
        for out in &self.outputs {
            if let Some(idx) = find_desc_idx(&desc_hashes, out.addr_version, &out.addr_hash) {
                enc.write_u8(0x01);
                enc.write_u8(idx);
            } else {
                enc.write_u8(0x00);
                enc.write_u8(out.addr_version);
                enc.write_bytes(&out.addr_hash);
            }
            enc.write_varint(out.amount);
        }

        let mut parsed_sigs = Vec::with_capacity(self.signatures.len());
        for ps in &self.signatures {
            if let Some(decoded) = decode_partial_sig(ps) {
                parsed_sigs.push(decoded);
            }
        }
        enc.write_varint(parsed_sigs.len() as u64);
        for (ah, pk, sig) in parsed_sigs {
            let indexed = desc_hashes
                .iter()
                .enumerate()
                .filter(|(d_idx, h)| *d_idx < 256 && *h == &ah)
                .find_map(|(d_idx, _)| {
                    self.multisig_descriptors[d_idx]
                        .pubkeys
                        .iter()
                        .position(|dpk| dpk == &pk)
                        .filter(|&k_idx| k_idx < 256)
                        .map(|k_idx| (d_idx as u8, k_idx as u8))
                });
            if let Some((d_idx, k_idx)) = indexed {
                enc.write_u8(0x01);
                enc.write_u8(d_idx);
                enc.write_u8(k_idx);
                enc.write_bytes(&sig);
            } else {
                enc.write_u8(0x00);
                enc.write_bytes(&ah);
                enc.write_bytes(&pk);
                enc.write_bytes(&sig);
            }
        }

        let mut payload = enc.into_bytes();
        let tag = compute_qr_integrity_tag(b'p', &payload);
        payload.extend_from_slice(&tag);
        Ok(format!(
            "{XSLMS_PREFIX}:p:{}",
            URL_SAFE_NO_PAD.encode(&payload)
        ))
    }

    /// Decode an `xslms1:p:<base64url>` QR string back into `(Network, PartialTx)`.
    pub fn from_xslms_qr(raw: &str) -> FedResult<(Network, Self)> {
        let trimmed = raw.trim();
        let mut parts = trimmed.splitn(3, ':');
        let prefix = parts
            .next()
            .ok_or_else(|| FedError::MultisigQr("missing xslms1 prefix".into()))?;
        let kind = parts
            .next()
            .ok_or_else(|| FedError::MultisigQr("missing xslms1 type".into()))?;
        let b64 = parts
            .next()
            .ok_or_else(|| FedError::MultisigQr("missing xslms1 payload".into()))?;
        if !prefix.eq_ignore_ascii_case(XSLMS_PREFIX) || !kind.eq_ignore_ascii_case("p") {
            return Err(FedError::MultisigQr(
                "expected xslms1:p:<base64url> cosign payload".into(),
            ));
        }
        let raw_bytes = URL_SAFE_NO_PAD
            .decode(b64.as_bytes())
            .map_err(|e| FedError::MultisigQr(format!("invalid base64url: {e}")))?;
        if raw_bytes.len() < XSLMS_INTEGRITY_TAG_LEN + 2 {
            return Err(FedError::MultisigQr("xslms1:p payload too short".into()));
        }
        let split = raw_bytes.len() - XSLMS_INTEGRITY_TAG_LEN;
        let (body, tag) = raw_bytes.split_at(split);
        if tag != compute_qr_integrity_tag(b'p', body) {
            return Err(FedError::MultisigQr(
                "xslms1:p integrity tag mismatch".into(),
            ));
        }

        let mut dec = Decoder::new(body);
        let ver = dec.read_u8()?;
        if ver != XSLMS_VERSION {
            return Err(FedError::MultisigQr(format!(
                "unsupported xslms1 version {ver}"
            )));
        }
        let network = network_from_wire(dec.read_u8()?)?;

        let desc_count = dec.read_varint_usize(MAX_TX_IO)?;
        let mut multisig_descriptors = Vec::with_capacity(desc_count);
        let mut desc_hashes = Vec::with_capacity(desc_count);
        for _ in 0..desc_count {
            let threshold = dec.read_u8()?;
            let n = dec.read_u8()? as usize;
            if n == 0 || n > MAX_MULTISIG_KEYS {
                return Err(FedError::MultisigQr(format!("invalid key count {n}")));
            }
            let mut pubkeys = Vec::with_capacity(n);
            for _ in 0..n {
                pubkeys.push(dec.read_array::<PK_LEN>()?);
            }
            let desc = MultisigDescriptor { threshold, pubkeys };
            desc_hashes.push(desc.addr_hash()?);
            multisig_descriptors.push(desc);
        }

        let input_count = dec.read_varint_usize(MAX_TX_IO)?;
        let mut spent_inputs = Vec::with_capacity(input_count);
        for _ in 0..input_count {
            let outpoint = OutPoint::decode(&mut dec)?;
            let txid = dec.read_array::<32>()?;
            let flags = dec.read_u8()?;
            if (flags & 0x3f) != 0 {
                return Err(FedError::MultisigQr("reserved input flag bits set".into()));
            }
            let is_coinbase = (flags & 0x80) != 0;
            let uses_desc_ref = (flags & 0x40) != 0;
            let (addr_version, addr_hash) = if uses_desc_ref {
                let idx = dec.read_u8()? as usize;
                let h = *desc_hashes
                    .get(idx)
                    .ok_or_else(|| FedError::MultisigQr("input descriptor index OOB".into()))?;
                (ADDR_VERSION_MULTISIG_SQISIGN_L1, h)
            } else {
                (dec.read_u8()?, dec.read_array::<32>()?)
            };
            let amount = dec.read_varint()?;
            spent_inputs.push(PartialInput {
                outpoint,
                utxo: Utxo {
                    txid,
                    output: Output {
                        addr_version,
                        addr_hash,
                        amount,
                    },
                    is_coinbase,
                },
            });
        }

        let output_count = dec.read_varint_usize(MAX_STANDARD_TX_OUTPUTS)?;
        let mut outputs = Vec::with_capacity(output_count);
        for _ in 0..output_count {
            let mode = dec.read_u8()?;
            let (addr_version, addr_hash) = match mode {
                0x00 => (dec.read_u8()?, dec.read_array::<32>()?),
                0x01 => {
                    let idx = dec.read_u8()? as usize;
                    let h = *desc_hashes.get(idx).ok_or_else(|| {
                        FedError::MultisigQr("output descriptor index OOB".into())
                    })?;
                    (ADDR_VERSION_MULTISIG_SQISIGN_L1, h)
                }
                other => {
                    return Err(FedError::MultisigQr(format!(
                        "unknown output mode 0x{other:02x}"
                    )));
                }
            };
            let amount = dec.read_varint()?;
            outputs.push(Output {
                addr_version,
                addr_hash,
                amount,
            });
        }

        let sig_count = dec.read_varint_usize(MAX_TX_IO * MAX_MULTISIG_KEYS)?;
        let mut signatures = Vec::with_capacity(sig_count);
        for _ in 0..sig_count {
            let mode = dec.read_u8()?;
            let (ah, pk, sig) = match mode {
                0x00 => (
                    dec.read_array::<32>()?,
                    dec.read_array::<PK_LEN>()?,
                    dec.read_array::<SIG_LEN>()?,
                ),
                0x01 => {
                    let d_idx = dec.read_u8()? as usize;
                    let k_idx = dec.read_u8()? as usize;
                    let sig = dec.read_array::<SIG_LEN>()?;
                    let ah = *desc_hashes
                        .get(d_idx)
                        .ok_or_else(|| FedError::MultisigQr("sig descriptor index OOB".into()))?;
                    let pk = *multisig_descriptors[d_idx]
                        .pubkeys
                        .get(k_idx)
                        .ok_or_else(|| FedError::MultisigQr("sig pubkey index OOB".into()))?;
                    (ah, pk, sig)
                }
                other => {
                    return Err(FedError::MultisigQr(format!(
                        "unknown sig mode 0x{other:02x}"
                    )));
                }
            };
            signatures.push(PartialSig {
                addr_hash_hex: hex::encode(ah),
                pubkey_hex: hex::encode(pk),
                sig_hex: hex::encode(sig),
            });
        }
        dec.ensure_eof()?;

        let ptx = Self {
            spent_inputs,
            outputs,
            multisig_descriptors,
            signatures,
        };
        ptx.validate()?;
        Ok((network, ptx))
    }
}

/// Build an Ownership-Proven FSS-RBF `TxBump` that replaces `old_tx` by shrinking only the
/// Hot Pool's change output (`change_descriptor`) by `additional_fee_grains` and signing both
/// the new transaction inputs and the `RbfShrinkProof` using the Hot Pool multisig cosigners.
pub fn build_multisig_rbf_bump<S: AsRef<[u8]>>(
    old_tx: &Transaction,
    spent_inputs: &[PartialInput],
    input_descriptors: &[MultisigDescriptor],
    change_descriptor: &MultisigDescriptor,
    additional_fee_grains: u64,
    cosigner_keys: &[([u8; PK_LEN], S)],
) -> FedResult<TxBump> {
    if additional_fee_grains == 0 {
        return Err(FedError::InvalidRequest(
            "additional_fee_grains must be > 0 for RBF bump".into(),
        ));
    }
    let change_hash = change_descriptor.addr_hash()?;
    let old_txid = old_tx.txid();

    let mut new_outputs = old_tx.outputs.clone();
    let change_pos = new_outputs
        .iter()
        .position(|o| {
            o.addr_version == ADDR_VERSION_MULTISIG_SQISIGN_L1 && o.addr_hash == change_hash
        })
        .ok_or_else(|| {
            FedError::InvalidRequest(
                "old transaction has no matching Hot Pool change output".into(),
            )
        })?;

    let current_change = new_outputs[change_pos].amount;
    if current_change < additional_fee_grains {
        return Err(FedError::InvalidRequest(format!(
            "Hot Pool change output ({current_change}) smaller than additional RBF fee ({additional_fee_grains})"
        )));
    }
    let remaining_change = current_change - additional_fee_grains;
    if remaining_change < DUST_FLOOR {
        // Drop zero or dust change completely into the fee rather than creating a non-standard dust output.
        new_outputs.remove(change_pos);
    } else {
        new_outputs[change_pos].amount = remaining_change;
    }

    let mut ptx = PartialTx::propose(
        spent_inputs.to_vec(),
        new_outputs,
        input_descriptors.to_vec(),
    )?;
    for (pk, sk) in cosigner_keys {
        ptx.add_partial_sig(pk, sk.as_ref())?;
    }
    let new_tx = ptx.finalize()?;
    let new_txid = new_tx.txid();

    let shrink_msg = rbf_shrink_sighash(&old_txid, &new_txid);
    let mut shrink_sigs = Vec::new();
    for (idx, pk) in change_descriptor.pubkeys.iter().enumerate() {
        if shrink_sigs.len() == change_descriptor.threshold as usize {
            break;
        }
        if let Some((_, sk)) = cosigner_keys.iter().find(|(k, _)| k == pk) {
            let sig = sign_message(sk.as_ref(), &shrink_msg)?;
            shrink_sigs.push((idx as u8, sig));
        }
    }
    if shrink_sigs.len() != change_descriptor.threshold as usize {
        return Err(FedError::Quorum(format!(
            "insufficient Hot Pool cosigner keys for RBF shrink proof: have {}, need {}",
            shrink_sigs.len(),
            change_descriptor.threshold
        )));
    }
    let shrink_auth = TxAuth::multisig(
        change_descriptor.threshold,
        change_descriptor.pubkeys.clone(),
        shrink_sigs,
    );
    shrink_auth.validate_structure()?;

    Ok(TxBump {
        tx: new_tx,
        shrink_proofs: vec![RbfShrinkProof {
            old_txid,
            auth: shrink_auth,
        }],
    })
}

fn network_to_wire(network: Network) -> u8 {
    match network {
        Network::Mainnet => 0,
        Network::Testnet => 1,
        Network::Devnet => 2,
    }
}

fn network_from_wire(v: u8) -> FedResult<Network> {
    match v {
        0 => Ok(Network::Mainnet),
        1 => Ok(Network::Testnet),
        2 => Ok(Network::Devnet),
        other => Err(FedError::MultisigQr(format!(
            "unknown network wire id {other}"
        ))),
    }
}

fn compute_qr_integrity_tag(type_byte: u8, body: &[u8]) -> [u8; XSLMS_INTEGRITY_TAG_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(QR_TAG_DOMAIN);
    hasher.update(&[type_byte]);
    hasher.update(body);
    let digest = hasher.finalize();
    let mut tag = [0u8; XSLMS_INTEGRITY_TAG_LEN];
    tag.copy_from_slice(&digest.as_bytes()[..XSLMS_INTEGRITY_TAG_LEN]);
    tag
}

fn find_desc_idx(desc_hashes: &[Hash32], addr_version: u8, addr_hash: &Hash32) -> Option<u8> {
    if addr_version != ADDR_VERSION_MULTISIG_SQISIGN_L1 {
        return None;
    }
    desc_hashes
        .iter()
        .position(|h| h == addr_hash)
        .filter(|&i| i < 256)
        .map(|i| i as u8)
}

fn decode_partial_sig(ps: &PartialSig) -> Option<(Hash32, [u8; PK_LEN], [u8; SIG_LEN])> {
    let ah: Hash32 = hex::decode(ps.addr_hash_hex.trim()).ok()?.try_into().ok()?;
    let pk: [u8; PK_LEN] = hex::decode(ps.pubkey_hex.trim()).ok()?.try_into().ok()?;
    let sig: [u8; SIG_LEN] = hex::decode(ps.sig_hex.trim()).ok()?.try_into().ok()?;
    Some((ah, pk, sig))
}

fn find_valid_sig(
    decoded_sigs: &[(Hash32, [u8; PK_LEN], [u8; SIG_LEN])],
    expected_ah: &Hash32,
    expected_pk: &[u8; PK_LEN],
    sighash: &Hash32,
) -> Option<[u8; SIG_LEN]> {
    for (ah, pk, sig) in decoded_sigs {
        if ah == expected_ah
            && pk == expected_pk
            && check_signature_hints_fast(pk, sig).is_ok()
            && verify_signature(pk, sighash, sig).is_ok()
        {
            return Some(*sig);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple_cash_core::generate_keypair_from_seed;

    #[test]
    fn canonical_multisig_tx_qr_and_rbf_bump_roundtrip() {
        let (pk1, sk1) = generate_keypair_from_seed([0x11u8; 32]);
        let (pk2, sk2) = generate_keypair_from_seed([0x22u8; 32]);
        let (pk3, _sk3) = generate_keypair_from_seed([0x33u8; 32]);

        let desc = MultisigDescriptor::new(2, vec![pk1, pk2, pk3]).unwrap();
        let vault_hash = desc.addr_hash().unwrap();

        let inp = PartialInput {
            outpoint: OutPoint {
                height: 100,
                tx_index: 1,
                out_index: 0,
            },
            utxo: Utxo {
                txid: [0xABu8; 32],
                output: Output::new_v2(vault_hash, 1_000_000),
                is_coinbase: false,
            },
        };
        let payout = Output::new_v1([0x55u8; 32], 200_000);
        let change = Output::new_v2(vault_hash, 795_000);

        let mut ptx =
            PartialTx::propose(vec![inp.clone()], vec![payout, change], vec![desc.clone()])
                .unwrap();

        // Export to xslms1:p: QR and JSON, roundtrip before signing.
        let qr = ptx.to_xslms_qr(Network::Testnet).unwrap();
        assert!(qr.starts_with("xslms1:p:"));
        let (net, decoded_ptx) = PartialTx::from_xslms_qr(&qr).unwrap();
        assert_eq!(net, Network::Testnet);
        assert_eq!(decoded_ptx, ptx);

        // Collect 2-of-3 SQIsign signatures.
        assert_eq!(ptx.add_partial_sig(&pk1, &sk1).unwrap(), 1);
        assert_eq!(ptx.add_partial_sig(&pk2, &sk2).unwrap(), 1);
        let qr_signed = ptx.to_xslms_qr(Network::Testnet).unwrap();
        let (_, decoded_signed) = PartialTx::from_xslms_qr(&qr_signed).unwrap();

        let tx = decoded_signed.finalize().unwrap();
        let bytes = tx.to_bytes();
        let tx2 = Transaction::from_bytes(&bytes).unwrap();
        assert_eq!(tx, tx2);

        let sh = tx.sighash(std::slice::from_ref(&inp.utxo)).unwrap();
        tx.auth[0].verify_signatures(&sh).unwrap();

        // Build Ownership-Proven FSS-RBF bump shrinking Hot Pool change by 2_000 grains.
        let bump = build_multisig_rbf_bump(
            &tx,
            &[inp],
            std::slice::from_ref(&desc),
            &desc,
            2_000,
            &[(pk1, sk1.to_vec()), (pk2, sk2.to_vec())],
        )
        .unwrap();
        let bump_bytes = bump.to_bytes();
        let bump2 = TxBump::from_bytes(&bump_bytes).unwrap();
        assert_eq!(bump, bump2);
        assert_eq!(bump.shrink_proofs.len(), 1);
        let shrink_msg = rbf_shrink_sighash(&tx.txid(), &bump.tx.txid());
        bump.shrink_proofs[0]
            .auth
            .verify_signatures(&shrink_msg)
            .unwrap();
    }
}
