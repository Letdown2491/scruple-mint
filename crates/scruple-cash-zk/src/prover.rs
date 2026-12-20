//! Winterfell FRI-based STARK prover and verifier for SIP-0002 Swap & Melt transactions.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};

use winterfell::{
    crypto::{hashers::Blake3_256, DefaultRandomCoin, MerkleTree},
    math::{
        fields::{f64::BaseElement, QuadExtension},
        FieldElement, StarkField,
    },
    matrix::ColMatrix,
    verify, AcceptableOptions, Air, AuxRandElements, BatchingMethod, ByteWriter, CompositionPoly,
    CompositionPolyTrace, ConstraintCompositionCoefficients, FieldExtension, PartitionOptions,
    Proof, ProofOptions, Prover, StarkDomain, TraceInfo, TracePolyTable, TraceTable,
};

use crate::air::{required_trace_length, AirPublicInputs, SwapMeltAir, NUM_COLS};
use crate::error::ZkError;
use crate::streaming_lde::{
    StreamingConstraintCommitment, StreamingConstraintEvaluator, StreamingTraceLde,
};
use crate::trace::build_swap_melt_trace;
use crate::types::{StarkProofBytes, SwapMeltPublicInputs, SwapMeltWitness};

type Blake3Hash = Blake3_256<BaseElement>;
type Blake3Coin = DefaultRandomCoin<Blake3Hash>;
type Blake3Vc = MerkleTree<Blake3Hash>;

/// Minimum conjectured STARK security level (bits) accepted by the verifier.
pub const MIN_CONJECTURED_SECURITY_BITS: u32 = 100;

/// Pinned STARK / FRI protocol bounds enforced by `verify_swap_melt`.
pub const REQUIRED_BLOWUP_FACTOR: usize = 32;
pub const MIN_NUM_QUERIES: usize = 16;
pub const MIN_GRINDING_FACTOR: u32 = 20;
pub const REQUIRED_FRI_FOLDING_FACTOR: usize = 8;
pub const MAX_FRI_REMAINDER_DEGREE: usize = 255;

/// Deterministic STARK proof options guaranteeing >= 100-bit conjectured security
/// (`16 * log2(32) + 21 - 1 = 100` bits per Winterfell's `ConjecturedSecurity`)
/// and proof sizes strictly <= 65,536 bytes across all transaction sizes (1..=4 in, 0..=4 out).
pub fn default_proof_options() -> ProofOptions {
    ProofOptions::new(
        MIN_NUM_QUERIES,             // 16 queries -> 16 * 5 = 80 query bits
        REQUIRED_BLOWUP_FACTOR,      // 32 (plenty of headroom for max constraint degree 4)
        21, // 2^21 PoW grinding -> 80 + 21 - 1 = 100 bits conjectured security
        FieldExtension::Quadratic, // 128-bit extension field over 64-bit Goldilocks
        REQUIRED_FRI_FOLDING_FACTOR, // 8
        MAX_FRI_REMAINDER_DEGREE, // 255
        BatchingMethod::Linear,
        BatchingMethod::Linear,
    )
}

struct SwapMeltProver {
    pub_inputs: AirPublicInputs,
    options: ProofOptions,
    /// Shared handoff of interpolated main-trace polynomials from `new_trace_lde` to
    /// `new_evaluator` so `StreamingConstraintEvaluator` can stream CE cosets without
    /// retaining a 270 MiB CE trace LDE in RAM.
    shared_trace_polys: Mutex<Option<Arc<ColMatrix<BaseElement>>>>,
}

impl Prover for SwapMeltProver {
    type BaseField = BaseElement;
    type Air = SwapMeltAir;
    type Trace = TraceTable<BaseElement>;
    type HashFn = Blake3Hash;
    type VC = Blake3Vc;
    type RandomCoin = Blake3Coin;
    type TraceLde<E: FieldElement<BaseField = Self::BaseField>> = StreamingTraceLde<E>;
    type ConstraintCommitment<E: FieldElement<BaseField = Self::BaseField>> =
        StreamingConstraintCommitment<E>;
    type ConstraintEvaluator<'a, E: FieldElement<BaseField = Self::BaseField>> =
        StreamingConstraintEvaluator<'a, Self::Air, E>;

    fn get_pub_inputs(&self, _trace: &Self::Trace) -> AirPublicInputs {
        self.pub_inputs.clone()
    }

    fn options(&self) -> &ProofOptions {
        &self.options
    }

    fn new_trace_lde<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        trace_info: &TraceInfo,
        main_trace: &ColMatrix<Self::BaseField>,
        domain: &StarkDomain<Self::BaseField>,
        partition_option: PartitionOptions,
    ) -> (Self::TraceLde<E>, TracePolyTable<E>) {
        let (trace_lde, trace_polys, shared) =
            StreamingTraceLde::new(trace_info, main_trace, domain, partition_option);
        let prev = self
            .shared_trace_polys
            .lock()
            .expect("shared_trace_polys lock poisoned")
            .replace(shared);
        assert!(
            prev.is_none(),
            "SwapMeltProver instances are single-use and must not be shared concurrently"
        );
        (trace_lde, trace_polys)
    }

    fn build_constraint_commitment<E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        composition_poly_trace: CompositionPolyTrace<E>,
        num_constraint_composition_columns: usize,
        domain: &StarkDomain<Self::BaseField>,
        partition_options: PartitionOptions,
    ) -> (Self::ConstraintCommitment<E>, CompositionPoly<E>) {
        StreamingConstraintCommitment::new(
            composition_poly_trace,
            num_constraint_composition_columns,
            domain,
            partition_options,
        )
    }

    fn new_evaluator<'a, E: FieldElement<BaseField = Self::BaseField>>(
        &self,
        air: &'a Self::Air,
        aux_rand_elements: Option<AuxRandElements<E>>,
        composition_coefficients: ConstraintCompositionCoefficients<E>,
    ) -> Self::ConstraintEvaluator<'a, E> {
        let trace_polys = self
            .shared_trace_polys
            .lock()
            .expect("shared_trace_polys lock poisoned")
            .take();
        StreamingConstraintEvaluator::new(
            air,
            aux_rand_elements,
            composition_coefficients,
            trace_polys,
        )
    }
}

/// Generate a genuine post-quantum FRI-based STARK proof (`suite_id = 0x01: PQ-STARK-BLAKE3`)
/// for a SIP-0002 swap or melt transaction.
pub fn prove_swap_melt(
    public_inputs: &SwapMeltPublicInputs,
    witness: &SwapMeltWitness,
) -> Result<StarkProofBytes, ZkError> {
    prove_swap_melt_with_options(public_inputs, witness, default_proof_options())
}

/// Internal helper allowing tests to generate proofs with custom `ProofOptions`.
pub(crate) fn prove_swap_melt_with_options(
    public_inputs: &SwapMeltPublicInputs,
    witness: &SwapMeltWitness,
    options: ProofOptions,
) -> Result<StarkProofBytes, ZkError> {
    let trace = build_swap_melt_trace(public_inputs, witness)?;
    let prover = SwapMeltProver {
        pub_inputs: AirPublicInputs {
            inner: public_inputs.clone(),
        },
        options,
        shared_trace_polys: Mutex::new(None),
    };
    let proof = prover
        .prove(trace)
        .map_err(|e| ZkError::ProvingFailed(e.to_string()))?;
    let bytes = proof.to_bytes();
    StarkProofBytes::new(bytes)
}

/// Validate `Context`, `TraceInfo`, `ProofOptions`, `num_unique_queries`, `OodFrame`, and
/// `FriProof` strictly before passing untrusted proofs into `winterfell::verify`, preventing
/// out-of-bounds / assertion / overflow panics in Winterfell 0.13.1 and rejecting weakened
/// FRI/STARK parameters.
fn validate_proof_header(
    proof: &Proof,
    public_inputs: &SwapMeltPublicInputs,
    expected_len: usize,
) -> Result<(), ZkError> {
    // 1. Validate base field modulus BEFORE `conjectured_security()` or `Context::to_elements()`
    //    (prevents 0-modulus u32 underflow in `ConjecturedSecurity::compute` and >=15-byte
    //    `from_bytes_with_padding` panic in `winter-math`).
    let expected_modulus = BaseElement::get_modulus_le_bytes();
    if proof.context.field_modulus_bytes() != expected_modulus.as_slice() {
        return Err(ZkError::VerificationFailed(format!(
            "unexpected field modulus bytes (len {}): expected Goldilocks base field",
            proof.context.field_modulus_bytes().len()
        )));
    }

    let trace_info = proof.trace_info();
    if trace_info.width() != NUM_COLS || trace_info.main_trace_width() != NUM_COLS {
        return Err(ZkError::VerificationFailed(format!(
            "unexpected trace width {} (main {}): expected {NUM_COLS}",
            trace_info.width(),
            trace_info.main_trace_width()
        )));
    }
    if trace_info.is_multi_segment() {
        return Err(ZkError::VerificationFailed(
            "unexpected auxiliary trace segments in single-segment SwapMeltAir proof".into(),
        ));
    }
    if !trace_info.meta().is_empty() {
        return Err(ZkError::VerificationFailed(format!(
            "unexpected non-empty trace metadata ({} bytes)",
            trace_info.meta().len()
        )));
    }
    if trace_info.length() != expected_len {
        return Err(ZkError::VerificationFailed(format!(
            "unexpected trace length {}: expected {expected_len}",
            trace_info.length()
        )));
    }

    let opts = proof.options();
    if opts.blowup_factor() != REQUIRED_BLOWUP_FACTOR {
        return Err(ZkError::VerificationFailed(format!(
            "unsupported blowup_factor {}: expected {REQUIRED_BLOWUP_FACTOR}",
            opts.blowup_factor()
        )));
    }
    if opts.num_queries() < MIN_NUM_QUERIES {
        return Err(ZkError::VerificationFailed(format!(
            "insufficient num_queries {}: minimum {MIN_NUM_QUERIES}",
            opts.num_queries()
        )));
    }
    if opts.grinding_factor() < MIN_GRINDING_FACTOR {
        return Err(ZkError::VerificationFailed(format!(
            "insufficient grinding_factor {}: minimum {MIN_GRINDING_FACTOR}",
            opts.grinding_factor()
        )));
    }
    if opts.field_extension() != FieldExtension::Quadratic {
        return Err(ZkError::VerificationFailed(format!(
            "unsupported field extension {:?}: expected Quadratic",
            opts.field_extension()
        )));
    }
    let fri = opts.to_fri_options();
    if fri.folding_factor() != REQUIRED_FRI_FOLDING_FACTOR {
        return Err(ZkError::VerificationFailed(format!(
            "unsupported fri_folding_factor {}: expected {REQUIRED_FRI_FOLDING_FACTOR}",
            fri.folding_factor()
        )));
    }
    if fri.remainder_max_degree() > MAX_FRI_REMAINDER_DEGREE {
        return Err(ZkError::VerificationFailed(format!(
            "fri_remainder_max_degree {} exceeds maximum {MAX_FRI_REMAINDER_DEGREE}",
            fri.remainder_max_degree()
        )));
    }
    if opts.constraint_batching_method() != BatchingMethod::Linear
        || opts.deep_poly_batching_method() != BatchingMethod::Linear
    {
        return Err(ZkError::VerificationFailed(
            "unsupported batching method: expected Linear".into(),
        ));
    }
    if opts.partition_options() != PartitionOptions::new(1, 1) {
        return Err(ZkError::VerificationFailed(
            "unsupported trace partition options".into(),
        ));
    }
    let sec = proof.conjectured_security::<Blake3Hash>();
    if !sec.is_at_least(MIN_CONJECTURED_SECURITY_BITS) {
        return Err(ZkError::VerificationFailed(format!(
            "insufficient conjectured security {} bits: minimum {MIN_CONJECTURED_SECURITY_BITS}",
            sec.bits()
        )));
    }

    // 2. Construct the expected SwapMeltAir to verify exact constraint count, OOD quotient count,
    //    and expected FRI layer count (all inputs to `SwapMeltAir::new` are already validated above).
    let air = SwapMeltAir::new(
        trace_info.clone(),
        AirPublicInputs {
            inner: public_inputs.clone(),
        },
        opts.clone(),
    );
    let expected_num_constraints =
        air.context().num_assertions() + air.context().num_transition_constraints();
    if proof.context.num_constraints() != expected_num_constraints {
        return Err(ZkError::VerificationFailed(format!(
            "unexpected num_constraints {}: expected {expected_num_constraints}",
            proof.context.num_constraints()
        )));
    }

    // 3. Enforce `0 < num_unique_queries <= opts.num_queries()` (prevents `num_queries > 0`
    //    assertion panic in `Queries::parse`) and single-segment trace query layout.
    let num_unique_queries = proof.num_unique_queries as usize;
    if num_unique_queries == 0 || num_unique_queries > opts.num_queries() {
        return Err(ZkError::VerificationFailed(format!(
            "invalid num_unique_queries {num_unique_queries}: expected 1..={}",
            opts.num_queries()
        )));
    }
    if proof.trace_queries.len() != 1 {
        return Err(ZkError::VerificationFailed(format!(
            "unexpected trace query segments {}: expected 1",
            proof.trace_queries.len()
        )));
    }

    // 4. Validate `OodFrame` wire layout (`frame_size == 2` and exact row byte lengths for both
    //    trace states and quotient states) before `OodFrame::parse` asserts `frame_size == 2`.
    let mut ood_bytes = Vec::new();
    ood_bytes.write(&proof.ood_frame);
    if ood_bytes.len() < 4 {
        return Err(ZkError::VerificationFailed("truncated OOD frame".into()));
    }
    let trace_states_len = u16::from_le_bytes([ood_bytes[0], ood_bytes[1]]) as usize;
    let trace_states_end = 2 + trace_states_len;
    if trace_states_end + 2 > ood_bytes.len() {
        return Err(ZkError::VerificationFailed(
            "malformed OOD trace frame length".into(),
        ));
    }
    let trace_states = &ood_bytes[2..trace_states_end];
    let ext_elem_bytes = QuadExtension::<BaseElement>::ELEMENT_BYTES;
    let expected_trace_states_len = 1 + NUM_COLS * 2 * ext_elem_bytes;
    if trace_states.first() != Some(&2) || trace_states.len() != expected_trace_states_len {
        return Err(ZkError::VerificationFailed(format!(
            "invalid OOD trace frame (frame_size={:?}, len={}, expected len={expected_trace_states_len})",
            trace_states.first(),
            trace_states.len()
        )));
    }
    let quotient_states_len =
        u16::from_le_bytes([ood_bytes[trace_states_end], ood_bytes[trace_states_end + 1]]) as usize;
    let quotient_states_start = trace_states_end + 2;
    let quotient_states_end = quotient_states_start + quotient_states_len;
    if quotient_states_end != ood_bytes.len() {
        return Err(ZkError::VerificationFailed(
            "malformed OOD quotient frame length".into(),
        ));
    }
    let quotient_states = &ood_bytes[quotient_states_start..quotient_states_end];
    let num_quotients = air.context().num_constraint_composition_columns();
    let expected_quotient_states_len = 1 + num_quotients * 2 * ext_elem_bytes;
    if quotient_states.first() != Some(&2) || quotient_states.len() != expected_quotient_states_len
    {
        return Err(ZkError::VerificationFailed(format!(
            "invalid OOD quotient frame (frame_size={:?}, len={}, expected len={expected_quotient_states_len})",
            quotient_states.first(),
            quotient_states.len()
        )));
    }

    // 5. Validate `FriProof` layer count and `num_partitions` exponent (`0` => 1 partition)
    //    without calling `FriProof::num_partitions()`, which overflows `2usize.pow(exp)` for
    //    `exp >= usize::BITS` (or wraps to 0 causing div-by-zero in release builds).
    let expected_fri_layers = fri.num_fri_layers(air.lde_domain_size());
    if proof.fri_proof.num_layers() != expected_fri_layers {
        return Err(ZkError::VerificationFailed(format!(
            "unexpected FRI layer count {}: expected {expected_fri_layers}",
            proof.fri_proof.num_layers()
        )));
    }
    let mut fri_last = LastByteWriter(None);
    fri_last.write(&proof.fri_proof);
    if fri_last.0 != Some(0) {
        return Err(ZkError::VerificationFailed(format!(
            "unsupported FRI num_partitions exponent {:?}: expected 0 (1 partition)",
            fri_last.0
        )));
    }

    Ok(())
}

/// Stack-only `ByteWriter` recording only the final byte written, avoiding a full multi-KiB
/// heap serialization of `FriProof` when inspecting its trailing `num_partitions` exponent.
struct LastByteWriter(Option<u8>);

impl ByteWriter for LastByteWriter {
    fn write_u8(&mut self, value: u8) {
        self.0 = Some(value);
    }

    fn write_bytes(&mut self, values: &[u8]) {
        if let Some(&last) = values.last() {
            self.0 = Some(last);
        }
    }
}

/// Extract a diagnostic message from a caught panic payload.
fn panic_payload_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

/// Maximum grinding factor accepted by `winter-air 0.13.1`'s `ProofOptions::new` without panicking.
const WINTERFELL_MAX_GRINDING_FACTOR: u8 = 32;

/// Minimum wire bytes for `TraceInfo` (`6`) + `num_modulus_bytes` (`1`) + `ProofOptions` (`10`)
/// (excluding variable-length `trace_meta` and `field_modulus_bytes`).
const RAW_PROOF_MIN_HEADER_LEN: usize = 6 + 1 + 10;

/// Digest size in bytes for `Blake3_256` inside `BatchMerkleProof`.
const BLAKE3_DIGEST_BYTES: usize = 32;

/// Zero-allocation cursor matching `winter-utils 0.13.1`'s `SliceReader` wire encoding so every
/// variable-length prefix in `Proof::read_from` and nested `BatchMerkleProof::read_from` is
/// bounded against actual remaining bytes BEFORE Winterfell ever calls `Vec::with_capacity`.
struct WireCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> WireCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self, ctx: &str) -> Result<u8, ZkError> {
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(ZkError::InvalidProofEncoding(format!(
                "STARK proof truncated while reading {ctx}"
            )));
        };
        self.pos += 1;
        Ok(b)
    }

    fn read_u16_le(&mut self, ctx: &str) -> Result<u16, ZkError> {
        let s = self.read_slice(2, ctx)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32_le(&mut self, ctx: &str) -> Result<u32, ZkError> {
        let s = self.read_slice(4, ctx)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_slice(&mut self, len: usize, ctx: &str) -> Result<&'a [u8], ZkError> {
        if len > self.remaining() {
            return Err(ZkError::InvalidProofEncoding(format!(
                "STARK proof {ctx} length {len} exceeds remaining {} bytes",
                self.remaining()
            )));
        }
        let start = self.pos;
        self.pos += len;
        Ok(&self.bytes[start..self.pos])
    }

    /// Exact mirror of `winter-utils 0.13.1`'s `ByteReader::read_usize` varint encoding.
    fn read_winter_usize(&mut self, ctx: &str) -> Result<usize, ZkError> {
        let Some(&first_byte) = self.bytes.get(self.pos) else {
            return Err(ZkError::InvalidProofEncoding(format!(
                "STARK proof truncated while reading {ctx} length"
            )));
        };
        let length = first_byte.trailing_zeros() as usize + 1;
        let val_u64 = if length == 9 {
            self.pos += 1;
            let raw = self.read_slice(8, ctx)?;
            u64::from_le_bytes(raw.try_into().expect("8-byte slice"))
        } else {
            let raw = self.read_slice(length, ctx)?;
            let mut encoded = [0u8; 8];
            encoded[..length].copy_from_slice(raw);
            u64::from_le_bytes(encoded) >> length
        };
        usize::try_from(val_u64).map_err(|_| {
            ZkError::InvalidProofEncoding(format!(
                "STARK proof {ctx} length {val_u64} exceeds platform usize::MAX"
            ))
        })
    }
}

/// Pre-validate `winter-crypto 0.13.1`'s `BatchMerkleProof<Blake3_256>::read_from` wire layout
/// without allocating, blocking `Vec::with_capacity(untrusted_usize)` OOM aborts inside
/// `Queries::parse` and `FriProofLayer::parse` as well as `1 << depth` shift overflows.
fn prevalidate_batch_merkle_proof_wire(bytes: &[u8], ctx: &str) -> Result<(), ZkError> {
    let mut cur = WireCursor::new(bytes);
    let depth = cur.read_u8(ctx)?;
    if u32::from(depth) >= usize::BITS {
        return Err(ZkError::InvalidProofEncoding(format!(
            "STARK proof {ctx} BatchMerkleProof depth {depth} exceeds usize::BITS"
        )));
    }
    let num_node_vectors = cur.read_winter_usize(ctx)?;
    // Each vector encodes at least a 1-byte varint length on the wire.
    if num_node_vectors > cur.remaining() {
        return Err(ZkError::InvalidProofEncoding(format!(
            "STARK proof {ctx} BatchMerkleProof num_node_vectors {num_node_vectors} exceeds remaining {} bytes",
            cur.remaining()
        )));
    }
    for _ in 0..num_node_vectors {
        let num_digests = cur.read_winter_usize(ctx)?;
        let digest_bytes = num_digests
            .checked_mul(BLAKE3_DIGEST_BYTES)
            .ok_or_else(|| {
                ZkError::InvalidProofEncoding(format!(
                    "STARK proof {ctx} BatchMerkleProof digest byte length overflow"
                ))
            })?;
        let _ = cur.read_slice(digest_bytes, ctx)?;
    }
    if cur.remaining() != 0 {
        return Err(ZkError::InvalidProofEncoding(format!(
            "STARK proof {ctx} BatchMerkleProof has {} trailing unconsumed bytes",
            cur.remaining()
        )));
    }
    Ok(())
}

/// Pre-validate `winter-air 0.13.1`'s `Queries::read_from` (`Vec<u8>` values + `Vec<u8>` paths)
/// outer wire bounds without allocating, preventing any untrusted `Vec::with_capacity` OOM abort
/// during `Proof::from_bytes`. Returns the raw `paths` slice so inner `BatchMerkleProof` wire
/// validation can run right before `winterfell::verify`.
fn prevalidate_queries_outer_wire<'a>(
    cur: &mut WireCursor<'a>,
    ctx: &str,
) -> Result<&'a [u8], ZkError> {
    let values_len = cur.read_winter_usize(ctx)?;
    let _ = cur.read_slice(values_len, ctx)?;
    let paths_len = cur.read_winter_usize(ctx)?;
    cur.read_slice(paths_len, ctx)
}

/// Outer wire slices carrying serialized `BatchMerkleProof`s validated after header policy checks
/// and BEFORE `winterfell::verify` invokes `Queries::parse` / `FriProofLayer::parse`.
struct InnerMerkleProofSlices<'a> {
    queries_paths: Vec<&'a [u8]>,
    fri_layer_paths: Vec<&'a [u8]>,
}

/// Pre-validate EVERY `assert!`-guarded invariant and EVERY variable-length allocation bound in
/// `winter-air 0.13.1`'s `Proof::read_from`, `Context::read_from`, `TraceInfo::read_from`,
/// `ProofOptions::read_from`, `Queries::read_from`, `OodFrame::read_from`, and `FriProof::read_from`
/// BEFORE invoking `Proof::from_bytes`.
///
/// Returns references to all nested `BatchMerkleProof` slices (`queries_paths` and
/// `fri_layer_paths`) so [`prevalidate_inner_merkle_proofs`] can bound their allocations before
/// `winterfell::verify` without masking header policy errors in [`validate_proof_header`].
fn prevalidate_raw_proof_wire(bytes: &[u8]) -> Result<InnerMerkleProofSlices<'_>, ZkError> {
    if bytes.len() < RAW_PROOF_MIN_HEADER_LEN {
        return Err(ZkError::InvalidProofEncoding(format!(
            "STARK proof truncated ({} bytes < {RAW_PROOF_MIN_HEADER_LEN}-byte minimum header)",
            bytes.len()
        )));
    }

    let mut cur = WireCursor::new(bytes);

    // 1. TraceInfo wire layout: [main_width, aux_width, aux_rands, log2(trace_len), meta_len_le16, meta...]
    let main_width = cur.read_u8("TraceInfo.main_width")? as usize;
    let aux_width = cur.read_u8("TraceInfo.aux_width")? as usize;
    let aux_rands = cur.read_u8("TraceInfo.aux_rands")? as usize;
    if main_width == 0 {
        return Err(ZkError::InvalidProofEncoding(
            "main trace segment width must be greater than zero".into(),
        ));
    }
    if main_width + aux_width >= TraceInfo::MAX_TRACE_WIDTH {
        return Err(ZkError::InvalidProofEncoding(format!(
            "full trace width {} exceeds maximum {}",
            main_width + aux_width,
            TraceInfo::MAX_TRACE_WIDTH - 1
        )));
    }
    if aux_width == 0 && aux_rands != 0 {
        return Err(ZkError::InvalidProofEncoding(
            "auxiliary random elements must be zero when auxiliary trace width is zero".into(),
        ));
    }
    if aux_width != 0 && aux_rands == 0 {
        return Err(ZkError::InvalidProofEncoding(
            "non-empty auxiliary trace segment must require at least one random element".into(),
        ));
    }

    let trace_len_log2 = cur.read_u8("TraceInfo.trace_len_log2")? as u32;
    let min_log2 = TraceInfo::MIN_TRACE_LENGTH.ilog2();
    if trace_len_log2 < min_log2 || trace_len_log2 >= usize::BITS {
        return Err(ZkError::InvalidProofEncoding(format!(
            "invalid trace length exponent 2^{trace_len_log2}: expected {min_log2}..{}",
            usize::BITS
        )));
    }

    let meta_len = cur.read_u16_le("TraceInfo.meta_len")? as usize;
    let _ = cur.read_slice(meta_len, "TraceInfo.meta")?;

    // 2. Field modulus wire layout: [modulus_len, modulus_le_bytes...]
    let modulus_len = cur.read_u8("Context.modulus_len")? as usize;
    if modulus_len == 0 {
        return Err(ZkError::InvalidProofEncoding(
            "field modulus cannot be empty".into(),
        ));
    }
    let _ = cur.read_slice(modulus_len, "Context.field_modulus_bytes")?;

    // 3. ProofOptions wire layout (10 bytes):
    //    [num_queries, blowup, grinding, field_ext, fri_fold, fri_rem_deg,
    //     batch_constraints, batch_deep, num_partitions, hash_rate]
    let opts = cur.read_slice(10, "Context.options")?;
    let num_queries = opts[0] as usize;
    if num_queries == 0 {
        return Err(ZkError::InvalidProofEncoding(
            "number of queries must be greater than 0".into(),
        ));
    }
    let blowup_factor = opts[1] as usize;
    if !(2..=128).contains(&blowup_factor) || !blowup_factor.is_power_of_two() {
        return Err(ZkError::InvalidProofEncoding(format!(
            "invalid blowup_factor {blowup_factor}"
        )));
    }
    let grinding_factor = opts[2];
    if grinding_factor > WINTERFELL_MAX_GRINDING_FACTOR {
        return Err(ZkError::InvalidProofEncoding(format!(
            "grinding_factor {grinding_factor} exceeds maximum {WINTERFELL_MAX_GRINDING_FACTOR}"
        )));
    }
    if !matches!(opts[3], 1..=3) {
        return Err(ZkError::InvalidProofEncoding(format!(
            "invalid field extension tag {}",
            opts[3]
        )));
    }
    let fri_folding_factor = opts[4] as usize;
    if !matches!(fri_folding_factor, 2 | 4 | 8 | 16) {
        return Err(ZkError::InvalidProofEncoding(format!(
            "invalid fri_folding_factor {fri_folding_factor}"
        )));
    }
    let fri_remainder_max_degree = opts[5] as usize;
    if !(fri_remainder_max_degree + 1).is_power_of_two() {
        return Err(ZkError::InvalidProofEncoding(format!(
            "invalid fri_remainder_max_degree {fri_remainder_max_degree}"
        )));
    }
    if opts[6] > 2 || opts[7] > 2 {
        return Err(ZkError::InvalidProofEncoding(
            "invalid batching method tag".into(),
        ));
    }
    let num_partitions = opts[8] as usize;
    if !(1..=16).contains(&num_partitions) {
        return Err(ZkError::InvalidProofEncoding(format!(
            "invalid partition count {num_partitions}"
        )));
    }
    let hash_rate = opts[9] as usize;
    if hash_rate == 0 {
        return Err(ZkError::InvalidProofEncoding(
            "partition hash rate must be greater than zero".into(),
        ));
    }

    // 4. Context.num_constraints (varint usize)
    let _num_constraints = cur.read_winter_usize("Context.num_constraints")?;

    // 5. Proof.num_unique_queries (u8) + Commitments (u16 len + bytes)
    let _num_unique_queries = cur.read_u8("Proof.num_unique_queries")?;
    let commitments_len = cur.read_u16_le("Proof.commitments_len")? as usize;
    let _ = cur.read_slice(commitments_len, "Proof.commitments")?;

    // 6. Proof.trace_queries (1 segment if aux_width == 0, 2 segments otherwise)
    let num_trace_segments = 1 + usize::from(aux_width > 0);
    let mut queries_paths = Vec::with_capacity(num_trace_segments + 1);
    for _ in 0..num_trace_segments {
        queries_paths.push(prevalidate_queries_outer_wire(
            &mut cur,
            "Proof.trace_queries",
        )?);
    }

    // 7. Proof.constraint_queries
    queries_paths.push(prevalidate_queries_outer_wire(
        &mut cur,
        "Proof.constraint_queries",
    )?);

    // 8. Proof.ood_frame (trace_states u16 len + bytes, quotient_states u16 len + bytes)
    let ood_trace_len = cur.read_u16_le("OodFrame.trace_states_len")? as usize;
    let _ = cur.read_slice(ood_trace_len, "OodFrame.trace_states")?;
    let ood_quot_len = cur.read_u16_le("OodFrame.quotient_states_len")? as usize;
    let _ = cur.read_slice(ood_quot_len, "OodFrame.quotient_states")?;

    // 9. Proof.fri_proof (layers + remainder + num_partitions)
    let num_fri_layers = cur.read_u8("FriProof.num_layers")? as usize;
    let mut fri_layer_paths = Vec::with_capacity(num_fri_layers);
    for _ in 0..num_fri_layers {
        let num_value_bytes = cur.read_u32_le("FriProofLayer.values_len")? as usize;
        if num_value_bytes == 0 {
            return Err(ZkError::InvalidProofEncoding(
                "FRI proof layer cannot have zero value bytes".into(),
            ));
        }
        let _ = cur.read_slice(num_value_bytes, "FriProofLayer.values")?;
        let num_paths_bytes = cur.read_u32_le("FriProofLayer.paths_len")? as usize;
        fri_layer_paths.push(cur.read_slice(num_paths_bytes, "FriProofLayer.paths")?);
    }
    let remainder_len = cur.read_u16_le("FriProof.remainder_len")? as usize;
    let _ = cur.read_slice(remainder_len, "FriProof.remainder")?;
    let _fri_num_partitions = cur.read_u8("FriProof.num_partitions")?;

    // 10. Proof.pow_nonce (u64) + exact end-of-buffer check
    let _ = cur.read_slice(8, "Proof.pow_nonce")?;
    if cur.remaining() != 0 {
        return Err(ZkError::InvalidProofEncoding(format!(
            "STARK proof has {} trailing unconsumed bytes",
            cur.remaining()
        )));
    }

    Ok(InnerMerkleProofSlices {
        queries_paths,
        fri_layer_paths,
    })
}

fn prevalidate_inner_merkle_proofs(inner: &InnerMerkleProofSlices<'_>) -> Result<(), ZkError> {
    for paths in &inner.queries_paths {
        prevalidate_batch_merkle_proof_wire(paths, "Queries.opening_proof")?;
    }
    for paths in &inner.fri_layer_paths {
        prevalidate_batch_merkle_proof_wire(paths, "FriProofLayer.paths")?;
    }
    Ok(())
}

/// Verify a SIP-0002 Swap & Melt STARK proof against the supplied public inputs.
///
/// Enforces:
/// - Public input bounds (`1..=4` inputs, `0..=4` outputs, distinct nullifiers & commitments,
///   `melt_amount < 2^62`, `fee < 2^62`),
/// - Hard `max_stark_proof_bytes = 65,536` cap (SIP-0002 §8.6),
/// - Panic-free raw wire-header pre-validation before `winter-air`'s `Proof::from_bytes`,
/// - Strict base field modulus (`f64` Goldilocks), trace width (`NUM_COLS == 135`), single-segment
///   layout, empty metadata, canonical trace length matching `(k_in, k_out)`, exact constraint count,
///   valid `num_unique_queries`, well-formed `OodFrame` (`frame_size == 2`), and valid `FriProof`
///   layer count and partition exponent,
/// - Pinned FRI/STARK options (`blowup=32`, `num_queries>=16`, `grinding>=20`, `fold=8`,
///   `Quadratic` extension, `>= 100`-bit conjectured security),
/// - Full FRI + AIR polynomial verification with `bind_digest` constrained both in-circuit
///   and in the BLAKE3 Fiat-Shamir transcript, guarded by `catch_unwind` defense-in-depth.
pub fn verify_swap_melt(
    public_inputs: &SwapMeltPublicInputs,
    proof_bytes: &StarkProofBytes,
) -> Result<(), ZkError> {
    public_inputs.validate()?;
    if proof_bytes.len() > StarkProofBytes::MAX_LEN {
        return Err(ZkError::ProofTooLarge(
            proof_bytes.len(),
            StarkProofBytes::MAX_LEN,
        ));
    }
    let inner_merkle_slices = prevalidate_raw_proof_wire(proof_bytes.as_bytes())?;

    let proof = catch_unwind(AssertUnwindSafe(|| {
        Proof::from_bytes(proof_bytes.as_bytes())
    }))
    .map_err(|payload| {
        ZkError::InvalidProofEncoding(format!(
            "STARK proof deserialization panicked: {}",
            panic_payload_message(payload)
        ))
    })?
    .map_err(|e| ZkError::InvalidProofEncoding(e.to_string()))?;

    let expected_len = required_trace_length(
        public_inputs.nullifiers.len(),
        public_inputs.out_commitments.len(),
    );
    validate_proof_header(&proof, public_inputs, expected_len)?;
    prevalidate_inner_merkle_proofs(&inner_merkle_slices)?;

    let air_pub = AirPublicInputs {
        inner: public_inputs.clone(),
    };
    catch_unwind(AssertUnwindSafe(|| {
        verify::<SwapMeltAir, Blake3Hash, Blake3Coin, Blake3Vc>(
            proof,
            air_pub,
            &AcceptableOptions::MinConjecturedSecurity(MIN_CONJECTURED_SECURITY_BITS),
        )
    }))
    .map_err(|payload| {
        ZkError::VerificationFailed(format!(
            "STARK verifier panicked: {}",
            panic_payload_message(payload)
        ))
    })?
    .map_err(|e| ZkError::VerificationFailed(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use scruple_cash_core::crypto::{
        compute_commitment, compute_note_id, compute_nullifier, compute_swap_bind_digest,
        BEARER_LOCK_HASH,
    };
    use scruple_cash_core::merkle::IncrementalMerkleTree;

    use crate::types::{InputNoteWitness, OutputNoteWitness};

    fn sample_swap() -> (SwapMeltPublicInputs, SwapMeltWitness) {
        let fed_id = *blake3::hash(b"scruple-prover-unit-fed").as_bytes();
        let secret = *blake3::hash(b"scruple-prover-unit-secret").as_bytes();
        let note_id = compute_note_id(&secret);
        let cm = compute_commitment(&fed_id, 0, 10_000, &BEARER_LOCK_HASH, &note_id).unwrap();
        let nf = compute_nullifier(&fed_id, 0, &cm, &secret);
        let mut tree = IncrementalMerkleTree::new(0);
        let leaf_index = tree.append(&cm).unwrap();

        let out_nid = compute_note_id(blake3::hash(b"scruple-prover-unit-out").as_bytes());
        let out_cm = compute_commitment(&fed_id, 0, 9_999, &BEARER_LOCK_HASH, &out_nid).unwrap();

        let pub_inputs = SwapMeltPublicInputs {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: tree.root(),
            nullifiers: vec![nf],
            out_commitments: vec![out_cm],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: 1,
            bind_digest: compute_swap_bind_digest("req_prover_unit", &[]),
        };
        let witness = SwapMeltWitness {
            inputs: vec![InputNoteWitness {
                secret,
                amount: 10_000,
                leaf_index,
                merkle_path: tree.proof(leaf_index).unwrap().as_array().unwrap(),
            }],
            outputs: vec![OutputNoteWitness {
                out_note_id: out_nid,
                out_amount: 9_999,
                out_lock_hash: BEARER_LOCK_HASH,
            }],
        };
        (pub_inputs, witness)
    }

    #[test]
    fn rejects_malformed_trace_widths_and_metadata_without_panic() {
        let (pub_inputs, witness) = sample_swap();
        let valid_bytes = prove_swap_melt(&pub_inputs, &witness).unwrap();
        let raw = valid_bytes.as_bytes();
        let base_proof = Proof::from_bytes(raw).unwrap();
        assert_eq!(base_proof.trace_info().width(), NUM_COLS);
        assert_eq!(raw[0] as usize, NUM_COLS);
        assert_eq!(raw[1], 0); // aux_segment_width
        assert_eq!(raw[2], 0); // num_aux_segment_rands
        assert_eq!(&raw[4..6], &[0, 0]); // empty trace metadata
        assert!(base_proof
            .conjectured_security::<Blake3Hash>()
            .is_at_least(MIN_CONJECTURED_SECURITY_BITS));

        // 1. Crafted wire proof with width < NUM_COLS (previously panicked in evaluate_transition!)
        let mut narrow_raw = raw.to_vec();
        narrow_raw[0] = (NUM_COLS - 1) as u8;
        let parsed_narrow = Proof::from_bytes(&narrow_raw).expect("wire header must deserialize");
        assert_eq!(parsed_narrow.trace_info().width(), NUM_COLS - 1);
        let narrow_bytes = StarkProofBytes::new(narrow_raw).unwrap();
        let err = verify_swap_melt(&pub_inputs, &narrow_bytes).unwrap_err();
        assert!(
            matches!(err, ZkError::VerificationFailed(ref msg) if msg.contains("unexpected trace width")),
            "expected trace width error, got {err:?}"
        );

        // 2. Crafted wire proof with width > NUM_COLS (extra unconstrained columns)
        let mut wide_raw = raw.to_vec();
        wide_raw[0] = (NUM_COLS + 1) as u8;
        let parsed_wide = Proof::from_bytes(&wide_raw).expect("wire header must deserialize");
        assert_eq!(parsed_wide.trace_info().width(), NUM_COLS + 1);
        let wide_bytes = StarkProofBytes::new(wide_raw).unwrap();
        let err = verify_swap_melt(&pub_inputs, &wide_bytes).unwrap_err();
        assert!(
            matches!(err, ZkError::VerificationFailed(ref msg) if msg.contains("unexpected trace width")),
            "expected trace width error, got {err:?}"
        );

        // 3. Crafted wire proof with non-empty trace metadata (2 extra metadata bytes)
        let mut meta_raw = Vec::with_capacity(raw.len() + 2);
        meta_raw.extend_from_slice(&raw[..4]);
        meta_raw.extend_from_slice(&2u16.to_le_bytes());
        meta_raw.extend_from_slice(&[0xAA, 0xBB]);
        meta_raw.extend_from_slice(&raw[6..]);
        let parsed_meta = Proof::from_bytes(&meta_raw).expect("meta header must deserialize");
        assert_eq!(parsed_meta.trace_info().meta(), &[0xAA, 0xBB]);
        let meta_bytes = StarkProofBytes::new(meta_raw).unwrap();
        let err = verify_swap_melt(&pub_inputs, &meta_bytes).unwrap_err();
        assert!(
            matches!(err, ZkError::VerificationFailed(ref msg) if msg.contains("trace metadata")),
            "expected trace metadata rejection, got {err:?}"
        );
    }

    #[test]
    fn rejects_weakened_proof_options_and_sub_100bit_security() {
        let (pub_inputs, witness) = sample_swap();

        // 1. Sub-100-bit security: num_queries=16, blowup=32, grinding=20 -> 16*5+20-1 = 99 bits!
        let opts_99bit = ProofOptions::new(
            16,
            32,
            20,
            FieldExtension::Quadratic,
            8,
            255,
            BatchingMethod::Linear,
            BatchingMethod::Linear,
        );
        let proof_99 = prove_swap_melt_with_options(&pub_inputs, &witness, opts_99bit).unwrap();
        let err = verify_swap_melt(&pub_inputs, &proof_99).unwrap_err();
        assert!(
            matches!(err, ZkError::VerificationFailed(ref msg) if msg.contains("conjectured security")),
            "expected security floor rejection for 99-bit proof, got {err:?}"
        );

        // 2. Weakened blowup_factor = 16 (even with >= 100 bits via 20 queries + 21 grinding)
        let opts_bf16 = ProofOptions::new(
            20,
            16,
            21,
            FieldExtension::Quadratic,
            8,
            255,
            BatchingMethod::Linear,
            BatchingMethod::Linear,
        );
        let proof_bf16 = prove_swap_melt_with_options(&pub_inputs, &witness, opts_bf16).unwrap();
        let err = verify_swap_melt(&pub_inputs, &proof_bf16).unwrap_err();
        assert!(
            matches!(err, ZkError::VerificationFailed(ref msg) if msg.contains("blowup_factor")),
            "expected blowup_factor rejection, got {err:?}"
        );

        // 3. Wrong FRI folding factor = 4
        let opts_fold4 = ProofOptions::new(
            16,
            32,
            21,
            FieldExtension::Quadratic,
            4,
            255,
            BatchingMethod::Linear,
            BatchingMethod::Linear,
        );
        let proof_fold4 = prove_swap_melt_with_options(&pub_inputs, &witness, opts_fold4).unwrap();
        let err = verify_swap_melt(&pub_inputs, &proof_fold4).unwrap_err();
        assert!(
            matches!(err, ZkError::VerificationFailed(ref msg) if msg.contains("fri_folding_factor")),
            "expected fri_folding_factor rejection, got {err:?}"
        );
    }

    #[test]
    fn malformed_65536_byte_proofs_fail_without_winterfell_deserialization_panic() {
        let (pub_inputs, _witness) = sample_swap();
        let modulus = BaseElement::get_modulus_le_bytes();

        // Build a valid-prefix 65,536-byte buffer helper so we can mutate individual fields that
        // previously triggered `assert!` panics inside `winter-air 0.13.1::Proof::from_bytes`.
        let make_base_buf = || {
            let mut buf = vec![0xABu8; StarkProofBytes::MAX_LEN];
            buf[0] = NUM_COLS as u8;
            buf[1] = 0;
            buf[2] = 0;
            buf[3] = 14; // 2^14 = 16384
            buf[4] = 0;
            buf[5] = 0;
            buf[6] = modulus.len() as u8;
            buf[7..15].copy_from_slice(&modulus);
            buf[15] = 16; // num_queries
            buf[16] = 32; // blowup_factor
            buf[17] = 21; // grinding_factor
            buf[18] = FieldExtension::Quadratic as u8;
            buf[19] = 8; // fri_folding_factor
            buf[20] = 255; // fri_remainder_max_degree
            buf[21] = BatchingMethod::Linear as u8;
            buf[22] = BatchingMethod::Linear as u8;
            buf[23] = 1; // num_partitions
            buf[24] = 1; // hash_rate
            buf
        };

        let mut cases: Vec<(&str, Vec<u8>)> = vec![
            ("all-zero 65536B", vec![0u8; StarkProofBytes::MAX_LEN]),
            ("all-0x41 65536B", vec![0x41u8; StarkProofBytes::MAX_LEN]),
            ("all-0xFF 65536B", vec![0xFFu8; StarkProofBytes::MAX_LEN]),
            ("truncated 10B", vec![0x01u8; 10]),
        ];

        // Pentest round 4 finding 2 exact trigger: trace_length_log2 = 64 -> 2_usize.pow(64) wraps to 0.
        let mut wrap_zero = make_base_buf();
        wrap_zero[3] = 64;
        cases.push(("trace_len_log2=64 wrap-to-zero", wrap_zero));

        let mut bad_aux_rands = make_base_buf();
        bad_aux_rands[1] = 0;
        bad_aux_rands[2] = 5;
        cases.push(("aux_width=0 with aux_rands=5", bad_aux_rands));

        let mut bad_queries = make_base_buf();
        bad_queries[15] = 0;
        cases.push(("num_queries=0", bad_queries));

        let mut bad_blowup = make_base_buf();
        bad_blowup[16] = 3; // not power of two
        cases.push(("blowup=3", bad_blowup));

        let mut bad_grinding = make_base_buf();
        bad_grinding[17] = 99;
        cases.push(("grinding=99", bad_grinding));

        let mut bad_fold = make_base_buf();
        bad_fold[19] = 3;
        cases.push(("fri_folding=3", bad_fold));

        let mut bad_rem_deg = make_base_buf();
        bad_rem_deg[20] = 10; // 10+1 not power of two
        cases.push(("fri_remainder_max_degree=10", bad_rem_deg));

        let mut bad_partitions = make_base_buf();
        bad_partitions[23] = 0;
        cases.push(("num_partitions=0", bad_partitions));

        let mut bad_hash_rate = make_base_buf();
        bad_hash_rate[24] = 0;
        cases.push(("hash_rate=0", bad_hash_rate));

        // Valid prefix with arbitrary trailing bytes should also fail cleanly without panicking.
        cases.push(("valid prefix + garbage body", make_base_buf()));

        for (label, raw) in cases {
            let pb = StarkProofBytes::new(raw).unwrap();
            let err = verify_swap_melt(&pub_inputs, &pb).unwrap_err();
            let msg = err.to_string();
            assert!(
                !msg.contains("panicked"),
                "case `{label}` must be rejected without panicking, got: {msg}"
            );
        }
    }

    #[test]
    fn rejects_oom_varint_lengths_in_queries_and_batch_merkle_proofs_without_allocating() {
        let (pub_inputs, witness) = sample_swap();
        let valid_bytes = prove_swap_melt(&pub_inputs, &witness).unwrap();
        let raw = valid_bytes.as_bytes();

        // Confirm the genuine proof passes full wire prevalidation.
        prevalidate_raw_proof_wire(raw).expect("valid proof must pass wire prevalidation");

        // Locate offset right after Commitments (start of trace_queries[0].values).
        // Header: 6 (TraceInfo, meta_len=0) + 1 + 8 (Goldilocks modulus) + 10 (ProofOptions) = 25
        let mut cur = WireCursor::new(raw);
        let _ = cur.read_slice(25, "hdr").unwrap();
        let _ = cur.read_winter_usize("num_constraints").unwrap();
        let _ = cur.read_u8("num_unique_queries").unwrap();
        let comm_len = cur.read_u16_le("commitments_len").unwrap() as usize;
        let _ = cur.read_slice(comm_len, "commitments").unwrap();
        let trace_queries_pos = cur.pos;

        // 1. H-03 exact attack: valid 25-byte header + valid commitments + 9-byte varint
        //    declaring 256 GiB (`274_877_906_944` bytes) for `trace_queries[0].values`.
        let mut oom_values = raw.to_vec();
        oom_values[trace_queries_pos] = 0x00; // 9-byte winter-utils varint prefix
        oom_values[trace_queries_pos + 1..trace_queries_pos + 9]
            .copy_from_slice(&(256u64 << 30).to_le_bytes());
        let err =
            verify_swap_melt(&pub_inputs, &StarkProofBytes::new(oom_values).unwrap()).unwrap_err();
        assert!(
            matches!(err, ZkError::InvalidProofEncoding(_)),
            "256 GiB Queries::values OOM payload must fail with InvalidProofEncoding, got {err:?}"
        );

        // 2. Same 256 GiB varint inside `trace_queries[0].opening_proof` (`paths`).
        let vals_len = cur.read_winter_usize("vals_len").unwrap();
        let _ = cur.read_slice(vals_len, "vals").unwrap();
        let trace_paths_pos = cur.pos;
        let mut oom_paths = raw.to_vec();
        oom_paths[trace_paths_pos] = 0x00;
        oom_paths[trace_paths_pos + 1..trace_paths_pos + 9]
            .copy_from_slice(&(256u64 << 30).to_le_bytes());
        let err =
            verify_swap_melt(&pub_inputs, &StarkProofBytes::new(oom_paths).unwrap()).unwrap_err();
        assert!(
            matches!(err, ZkError::InvalidProofEncoding(_)),
            "256 GiB Queries::paths OOM payload must fail with InvalidProofEncoding, got {err:?}"
        );

        // 3. Valid outer Queries::paths length, but inner `BatchMerkleProof::num_node_vectors`
        //    declares 256 GiB (would otherwise OOM inside `winterfell::verify -> Queries::parse`).
        let paths_len = cur.read_winter_usize("paths_len").unwrap();
        let bmp_start = cur.pos;
        assert!(paths_len >= 10);
        let mut oom_bmp = raw.to_vec();
        // Byte 0 of BatchMerkleProof is `depth`; bytes 1..10 are `num_node_vectors` varint.
        oom_bmp[bmp_start] = 16;
        oom_bmp[bmp_start + 1] = 0x00;
        oom_bmp[bmp_start + 2..bmp_start + 10].copy_from_slice(&(256u64 << 30).to_le_bytes());
        let err =
            verify_swap_melt(&pub_inputs, &StarkProofBytes::new(oom_bmp).unwrap()).unwrap_err();
        assert!(
            matches!(err, ZkError::InvalidProofEncoding(_)),
            "256 GiB inner BatchMerkleProof OOM payload must fail with InvalidProofEncoding, got {err:?}"
        );

        // 4. `BatchMerkleProof::depth = 255` (would overflow `1usize << depth` in MerkleTree).
        let mut bad_depth = raw.to_vec();
        bad_depth[bmp_start] = 255;
        let err =
            verify_swap_melt(&pub_inputs, &StarkProofBytes::new(bad_depth).unwrap()).unwrap_err();
        assert!(
            matches!(err, ZkError::InvalidProofEncoding(_)),
            "BatchMerkleProof depth=255 must fail with InvalidProofEncoding, got {err:?}"
        );
    }
}
