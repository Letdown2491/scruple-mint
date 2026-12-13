//! Adversarial eCash hardening integration tests for SIP-0002 v1.1 100% Post-Quantum Federated Scruple eCash:
//! 1. Concurrent multi-thread double-spend, swap-vs-melt, opposite-order, and idempotent-retry races
//! 2. Melt quote expiry non-stranding, failed-request non-caching, paid-quote post-expiry minting,
//!    underpayment/overpayment boundaries, and `MIGRATING` mode guards
//! 3. Exact `epoch_timestamp == locktime` P2PK & HTLC boundaries and wrong-key/preimage attacks
//! 4. Request/model limit bounds, duplicate rejection, and 500-case `scashA` adversarial decoder fuzzing
//! 5. Multi-tree (retired + active) BIP-39 restore with mixed spent/unspent notes, counter gaps,
//!    monotonic per-tree counters, and cross-tree auto-migration over live HTTP with real STARK proofs.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use scruple_cash_core::{
    compute_commitment, compute_htlc_digest, compute_melt_bind_digest, compute_note_id,
    compute_nullifier, compute_spend_digest, compute_swap_bind_digest, compute_token_checksum,
    derive_multisig_pubkey, format_address_bech32m, generate_keypair_from_seed,
    parse_bech32m_for_network, sign_message, CheckStateRequest, CompactNote, Encoder,
    FederationStatus, GuardianDescriptor, Hash32, HtlcLock, HtlcWitness, LockAuthorization,
    LockDescriptor, LockWitness, MeltQuoteRequest, MeltRequest, MeltSpeed, MeltState,
    MintOutputSpec, MintQuoteRequest, MintQuoteState, MintRequest, MonotonicCounterTracker,
    Network, NullifierState, P2pkLock, P2pkWitness, RestoreRequest, SwapRequest, TokenV1,
    ADDR_VERSION_SQISIGN_L1, BEARER_LOCK_HASH, MAX_CHECKSTATE_BATCH, MAX_NOTE_AMOUNT_EXCLUSIVE,
    MAX_RESTORE_BATCH, MAX_TREE_LEAVES, SUITE_PQ_STARK_BLAKE3, TOKEN_PREFIX, TOKEN_VERSION_V1,
};
use scruple_cash_wallet::{PendingReceiveRecord, Wallet, WalletError};
use scruple_mint_api::{
    assemble_federation_dir, build_peer_router, build_router, init_guardian_dir,
    load_federation_auto, serve_listener, ApiConfig, ApiState, AssembleFederationParams,
    DistributedBftDriver, InitGuardianParams, RateLimitConfig, LOCAL_GUARDIAN_KEY_FILE,
};
use scruple_mint_fed::{
    FedError, FedStorage, FederationConfig, FederationEngine, GuardianBftKeypair, GuardianQuorum,
    MockScrupleL1Rpc, Output, ScrupleCashZkVerifier, ScrupleL1Rpc, StarkVerifier,
    SwapMeltStatement, TestDigestStarkVerifier, VaultKeyManager, VaultTier, COLD_VAULT_ACCOUNT,
    HOT_POOL_ACCOUNT,
};

// ---------------------------------------------------------------------------
// Shared test harness helpers
// ---------------------------------------------------------------------------

struct EngineFixture<V: StarkVerifier> {
    engine: Arc<FederationEngine<MockScrupleL1Rpc, V>>,
    rpc: MockScrupleL1Rpc,
    fed_id: Hash32,
}

fn build_engine<V: StarkVerifier>(
    network: Network,
    seed_salt: u8,
    verifier: V,
) -> EngineFixture<V> {
    build_engine_with_url(network, seed_salt, verifier, None)
}

fn build_engine_with_url<V: StarkVerifier>(
    network: Network,
    seed_salt: u8,
    verifier: V,
    guardian_url: Option<&str>,
) -> EngineFixture<V> {
    let mut cold_seeds = Vec::new();
    let mut hot_seeds = Vec::new();
    let mut descriptors = Vec::new();
    let mut signers = Vec::new();

    for i in 0u8..4 {
        let bft = GuardianBftKeypair::from_seed(i, &[seed_salt.wrapping_add(i + 1); 32]);
        let cold_seed = [seed_salt.wrapping_add(i + 20); 64];
        let hot_seed = [seed_salt.wrapping_add(i + 60); 64];
        let cold_pk = derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0);
        let hot_pk = derive_multisig_pubkey(&hot_seed, HOT_POOL_ACCOUNT, 0);
        descriptors.push(GuardianDescriptor {
            guardian_id: i,
            name: format!("g{i}"),
            url: guardian_url
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("http://127.0.0.1:0/g{i}")),
            mldsa65_pk: bft.public_key.to_vec(),
            cold_master_pk: cold_pk,
            hot_master_pk: hot_pk,
        });
        signers.push(bft);
        cold_seeds.push(cold_seed);
        hot_seeds.push(hot_seed);
    }

    let quorum = GuardianQuorum::new(3, &descriptors, signers).unwrap();
    let mut vault_keys =
        VaultKeyManager::from_seeds_for_setup(network, 3, &cold_seeds, hot_seeds, 16).unwrap();
    let hot0 = vault_keys
        .derive_address(VaultTier::HotPayoutPool, 0)
        .unwrap();

    let mut cfg = FederationConfig::default_for_network(network, 3, descriptors, 1_800_000_000);
    cfg.fees.swap_fee_grains = 1;
    cfg.fees.min_melt_fee_reserve_grains = 5_000;

    let rpc = MockScrupleL1Rpc::new(network);
    rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0.addr_hash, 5_000_000)]);
    rpc.mine_empty_blocks(3);

    let storage = FedStorage::in_memory().unwrap();
    let engine = Arc::new(
        FederationEngine::new(cfg, quorum, vault_keys, storage, rpc.clone(), verifier).unwrap(),
    );
    engine.tick_l1_sync().unwrap();
    let fed_id = engine.federation_id();

    EngineFixture {
        engine,
        rpc,
        fed_id,
    }
}

struct MintedNote {
    amount: u64,
    lock_hash: Hash32,
    nf: Hash32,
}

fn mint_note<V: StarkVerifier>(
    fix: &EngineFixture<V>,
    amount: u64,
    lock_hash: Hash32,
    secret_byte: u8,
) -> MintedNote {
    let q = fix
        .engine
        .create_mint_quote(MintQuoteRequest {
            amount_grains: amount,
        })
        .unwrap();
    let (_ver, dep_hash) = parse_bech32m_for_network(&q.address, fix.engine.network()).unwrap();
    fix.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(dep_hash, amount)]);
    fix.rpc.mine_empty_blocks(6);
    fix.engine.tick_l1_sync().unwrap();

    let info = fix.engine.info().unwrap();
    let tree_id = info.trees.active_tree_id;
    let secret = *blake3::hash(&[b'N', secret_byte, (amount & 0xff) as u8]).as_bytes();
    let note_id = compute_note_id(&secret);
    let cm = compute_commitment(&fix.fed_id, tree_id, amount, &lock_hash, &note_id).unwrap();
    let nf = compute_nullifier(&fix.fed_id, tree_id, &cm, &secret);

    fix.engine
        .mint(MintRequest {
            quote_id: q.quote_id,
            tree_id,
            outputs: vec![MintOutputSpec {
                amount,
                lock_hash,
                note_id,
                recovery_hint: None,
            }],
        })
        .unwrap();

    MintedNote {
        amount,
        lock_hash,
        nf,
    }
}

#[allow(clippy::too_many_arguments)]
fn make_test_swap_req(
    fix: &EngineFixture<TestDigestStarkVerifier>,
    request_id: &str,
    in_tree_id: u32,
    out_tree_id: u32,
    nullifiers: Vec<Hash32>,
    in_lock_hashes: Vec<Hash32>,
    out_commitments: Vec<Hash32>,
    fee: u64,
    lock_witnesses: Vec<LockAuthorization>,
) -> SwapRequest {
    let anchor_root = fix.engine.merkle_root(in_tree_id).unwrap().anchor_root;
    let bind_digest = compute_swap_bind_digest(request_id, &[]);
    let stmt = SwapMeltStatement {
        federation_id: fix.fed_id,
        in_tree_id,
        out_tree_id,
        anchor_root,
        nullifiers: nullifiers.clone(),
        out_commitments: out_commitments.clone(),
        in_lock_hashes: in_lock_hashes.clone(),
        melt_amount: 0,
        fee,
        bind_digest,
    };
    let proof = TestDigestStarkVerifier::make_test_proof(&stmt);
    SwapRequest {
        request_id: request_id.to_string(),
        in_tree_id,
        out_tree_id,
        anchor_root,
        nullifiers,
        out_commitments,
        in_lock_hashes,
        fee,
        bind_digest,
        stark_proof_b64: BASE64_STD.encode(proof),
        lock_witnesses,
        recovery_hints: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// 1. Concurrent multi-thread double-spend, swap-vs-melt, opposite-order & retry races
// ---------------------------------------------------------------------------

#[test]
fn concurrent_double_spend_swap_melt_opposite_order_and_idempotent_retry_races() {
    let fix = build_engine(Network::Devnet, 1, TestDigestStarkVerifier);

    // 1a. 8 concurrent threads race `/v1/swap` on the EXACT same nullifier with distinct request_ids.
    //     Strictly 1 MUST succeed and 7 MUST fail (no double-spend, no panic/deadlock).
    let note1 = mint_note(&fix, 50_000, BEARER_LOCK_HASH, 1);
    let n_threads = 8usize;
    let barrier = Arc::new(Barrier::new(n_threads));
    let mut handles = Vec::with_capacity(n_threads);

    for t in 0..n_threads {
        let engine = Arc::clone(&fix.engine);
        let b = Arc::clone(&barrier);
        let out_cm = compute_commitment(
            &fix.fed_id,
            0,
            49_999,
            &BEARER_LOCK_HASH,
            &compute_note_id(&[0xA0 + t as u8; 32]),
        )
        .unwrap();
        let req = make_test_swap_req(
            &fix,
            &format!("race_ds_{t}"),
            0,
            0,
            vec![note1.nf],
            vec![BEARER_LOCK_HASH],
            vec![out_cm],
            1,
            vec![],
        );
        handles.push(thread::spawn(move || {
            b.wait();
            engine.swap(req)
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    let err_count = results.iter().filter(|r| r.is_err()).count();
    assert_eq!(ok_count, 1, "strictly 1 double-spend racer may succeed");
    assert_eq!(err_count, n_threads - 1);

    // 1b. Concurrent swap vs. melt race on the exact same note -> strictly 1 wins,
    //     and if a note is PENDING in a melt, both subsequent swap and second melt MUST fail.
    let note2 = mint_note(&fix, 60_000, BEARER_LOCK_HASH, 2);
    let dest_hash = [0x44u8; 32];
    let dest_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &dest_hash);
    let melt_q = fix
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: dest_addr.clone(),
            amount_grains: 50_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let anchor = fix.engine.merkle_root(0).unwrap().anchor_root;
    let melt_change_cm = compute_commitment(
        &fix.fed_id,
        0,
        5_000,
        &BEARER_LOCK_HASH,
        &compute_note_id(&[0xB1; 32]),
    )
    .unwrap();
    let melt_bind = compute_melt_bind_digest(
        "race_melt_1",
        &melt_q.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &dest_hash,
        50_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let melt_stmt = SwapMeltStatement {
        federation_id: fix.fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: anchor,
        nullifiers: vec![note2.nf],
        out_commitments: vec![melt_change_cm],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 55_000,
        fee: 0,
        bind_digest: melt_bind,
    };
    let melt_req = MeltRequest {
        request_id: "race_melt_1".into(),
        quote_id: melt_q.quote_id.clone(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: anchor,
        nullifiers: vec![note2.nf],
        out_commitments: vec![melt_change_cm],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        fee: 0,
        bind_digest: melt_bind,
        stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&melt_stmt)),
        lock_witnesses: vec![],
        refund_note_id: None,
        refund_lock_hash: None,
        refund_recovery_hint: None,
        recovery_hints: vec![],
    };
    let swap_out_cm = compute_commitment(
        &fix.fed_id,
        0,
        59_999,
        &BEARER_LOCK_HASH,
        &compute_note_id(&[0xB2; 32]),
    )
    .unwrap();
    let swap_req = make_test_swap_req(
        &fix,
        "race_swap_vs_melt",
        0,
        0,
        vec![note2.nf],
        vec![BEARER_LOCK_HASH],
        vec![swap_out_cm],
        1,
        vec![],
    );

    let b2 = Arc::new(Barrier::new(2));
    let e_a = Arc::clone(&fix.engine);
    let b_a = Arc::clone(&b2);
    let h_swap = thread::spawn(move || {
        b_a.wait();
        e_a.swap(swap_req).is_ok()
    });
    let e_b = Arc::clone(&fix.engine);
    let b_b = Arc::clone(&b2);
    let h_melt = thread::spawn(move || {
        b_b.wait();
        e_b.melt(melt_req).is_ok()
    });
    let (swap_won, melt_won) = (h_swap.join().unwrap(), h_melt.join().unwrap());
    assert_ne!(
        swap_won, melt_won,
        "strictly one of concurrent swap vs melt may win"
    );

    // Explicitly verify a PENDING nullifier blocks both swap and a conflicting second melt!
    let note_pend = mint_note(&fix, 60_000, BEARER_LOCK_HASH, 3);
    let mq_pend = fix
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: dest_addr.clone(),
            amount_grains: 55_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let anchor_p = fix.engine.merkle_root(0).unwrap().anchor_root;
    let bind_p = compute_melt_bind_digest(
        "req_pend_lock",
        &mq_pend.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &dest_hash,
        55_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let stmt_p = SwapMeltStatement {
        federation_id: fix.fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: anchor_p,
        nullifiers: vec![note_pend.nf],
        out_commitments: vec![],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 60_000,
        fee: 0,
        bind_digest: bind_p,
    };
    fix.engine
        .melt(MeltRequest {
            request_id: "req_pend_lock".into(),
            quote_id: mq_pend.quote_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: anchor_p,
            nullifiers: vec![note_pend.nf],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bind_p,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt_p)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .unwrap();

    // Swap against PENDING nullifier MUST be rejected with NullifierPending!
    let swap_on_pending = make_test_swap_req(
        &fix,
        "req_swap_on_pending",
        0,
        0,
        vec![note_pend.nf],
        vec![BEARER_LOCK_HASH],
        vec![compute_commitment(
            &fix.fed_id,
            0,
            59_999,
            &BEARER_LOCK_HASH,
            &compute_note_id(&[0xB3; 32]),
        )
        .unwrap()],
        1,
        vec![],
    );
    assert!(matches!(
        fix.engine.swap(swap_on_pending),
        Err(FedError::NullifierPending)
    ));

    // Second melt against same PENDING nullifier under a different quote MUST fail (Conflict)!
    let mq_pend2 = fix
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: dest_addr,
            amount_grains: 55_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let bind_p2 = compute_melt_bind_digest(
        "req_pend_lock_2",
        &mq_pend2.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &dest_hash,
        55_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let stmt_p2 = SwapMeltStatement {
        bind_digest: bind_p2,
        ..stmt_p
    };
    assert!(matches!(
        fix.engine.melt(MeltRequest {
            request_id: "req_pend_lock_2".into(),
            quote_id: mq_pend2.quote_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: anchor_p,
            nullifiers: vec![note_pend.nf],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bind_p2,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt_p2)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        }),
        Err(FedError::Conflict(_))
    ));

    // 1c. Concurrent opposite-order multi-input swaps ([nf_a, nf_b] vs [nf_b, nf_a]):
    //     zero deadlock, strictly 1 succeeds.
    let na = mint_note(&fix, 20_000, BEARER_LOCK_HASH, 4);
    let nb = mint_note(&fix, 20_000, BEARER_LOCK_HASH, 5);
    let req_ab = make_test_swap_req(
        &fix,
        "req_ab",
        0,
        0,
        vec![na.nf, nb.nf],
        vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
        vec![compute_commitment(
            &fix.fed_id,
            0,
            39_999,
            &BEARER_LOCK_HASH,
            &compute_note_id(&[0xC1; 32]),
        )
        .unwrap()],
        1,
        vec![],
    );
    let req_ba = make_test_swap_req(
        &fix,
        "req_ba",
        0,
        0,
        vec![nb.nf, na.nf],
        vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
        vec![compute_commitment(
            &fix.fed_id,
            0,
            39_999,
            &BEARER_LOCK_HASH,
            &compute_note_id(&[0xC2; 32]),
        )
        .unwrap()],
        1,
        vec![],
    );
    let b3 = Arc::new(Barrier::new(2));
    let (e1, e2) = (Arc::clone(&fix.engine), Arc::clone(&fix.engine));
    let (ba1, ba2) = (Arc::clone(&b3), Arc::clone(&b3));
    let t1 = thread::spawn(move || {
        ba1.wait();
        e1.swap(req_ab).is_ok()
    });
    let t2 = thread::spawn(move || {
        ba2.wait();
        e2.swap(req_ba).is_ok()
    });
    assert_ne!(t1.join().unwrap(), t2.join().unwrap());

    // 1d. 6 concurrent identical idempotent retries return identical response without double-appending!
    let n_idem = mint_note(&fix, 30_000, BEARER_LOCK_HASH, 6);
    let leaves_before = fix.engine.merkle_root(0).unwrap().leaf_count;
    let idem_req = make_test_swap_req(
        &fix,
        "req_concurrent_idem",
        0,
        0,
        vec![n_idem.nf],
        vec![BEARER_LOCK_HASH],
        vec![compute_commitment(
            &fix.fed_id,
            0,
            29_999,
            &BEARER_LOCK_HASH,
            &compute_note_id(&[0xD1; 32]),
        )
        .unwrap()],
        1,
        vec![],
    );
    let b4 = Arc::new(Barrier::new(6));
    let mut idem_handles = Vec::new();
    for _ in 0..6 {
        let e = Arc::clone(&fix.engine);
        let b = Arc::clone(&b4);
        let r = idem_req.clone();
        idem_handles.push(thread::spawn(move || {
            b.wait();
            e.swap(r).unwrap()
        }));
    }
    let idem_resps: Vec<_> = idem_handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    for r in &idem_resps[1..] {
        assert_eq!(r.leaf_indices, idem_resps[0].leaf_indices);
        assert_eq!(r.new_root, idem_resps[0].new_root);
        assert_eq!(r.epoch_id, idem_resps[0].epoch_id);
    }
    assert_eq!(
        fix.engine.merkle_root(0).unwrap().leaf_count,
        leaves_before + 1,
        "concurrent idempotent retries must append exactly 1 leaf"
    );
}

// ---------------------------------------------------------------------------
// 2. Melt quote expiry non-stranding, failed non-caching, post-expiry paid mint,
//    underpayment/overpayment & MIGRATING mode guards
// ---------------------------------------------------------------------------

#[test]
fn expired_melt_quote_failed_swap_and_paid_quote_after_expiry_never_strand_funds() {
    let fix = build_engine(Network::Devnet, 11, TestDigestStarkVerifier);
    let note = mint_note(&fix, 70_000, BEARER_LOCK_HASH, 10);

    // 2a. Expired melt quote MUST reject AND leave note UNSPENT (not locked PENDING).
    let dest_hash = [0x55u8; 32];
    let dest_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &dest_hash);
    let mq = fix
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: dest_addr,
            amount_grains: 65_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    // Advance consensus clock strictly past mq.expiry_unix.
    fix.engine
        .set_consensus_timestamp_for_test(mq.expiry_unix + 10)
        .unwrap();

    let anchor = fix.engine.merkle_root(0).unwrap().anchor_root;
    let bind = compute_melt_bind_digest(
        "req_expired_melt",
        &mq.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &dest_hash,
        65_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let stmt = SwapMeltStatement {
        federation_id: fix.fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: anchor,
        nullifiers: vec![note.nf],
        out_commitments: vec![],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 70_000,
        fee: 0,
        bind_digest: bind,
    };
    let err = fix
        .engine
        .melt(MeltRequest {
            request_id: "req_expired_melt".into(),
            quote_id: mq.quote_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: anchor,
            nullifiers: vec![note.nf],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bind,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .unwrap_err();
    assert!(matches!(err, FedError::QuoteExpired));

    // Note MUST still be UNSPENT!
    let cs = fix
        .engine
        .check_state(CheckStateRequest {
            tree_id: 0,
            nullifiers: vec![note.nf],
        })
        .unwrap();
    assert_eq!(cs.states, vec![NullifierState::Unspent]);

    // 2b. Failed swaps (insufficient fee, bad bind_digest, bad STARK) MUST NOT cache idempotency!
    let out_cm = compute_commitment(
        &fix.fed_id,
        0,
        69_999,
        &BEARER_LOCK_HASH,
        &compute_note_id(&[0xE1; 32]),
    )
    .unwrap();
    // Fee 0 < swap_fee_grains (1) -> fails!
    let bad_fee = make_test_swap_req(
        &fix,
        "req_retry_after_fail",
        0,
        0,
        vec![note.nf],
        vec![BEARER_LOCK_HASH],
        vec![out_cm],
        0,
        vec![],
    );
    assert!(matches!(
        fix.engine.swap(bad_fee),
        Err(FedError::InvalidRequest(_))
    ));
    // Bad bind_digest -> fails!
    let mut bad_bind = make_test_swap_req(
        &fix,
        "req_retry_after_fail",
        0,
        0,
        vec![note.nf],
        vec![BEARER_LOCK_HASH],
        vec![out_cm],
        1,
        vec![],
    );
    bad_bind.bind_digest[0] ^= 0xff;
    assert!(fix.engine.swap(bad_bind).is_err());
    // Bad STARK proof bytes -> fails!
    let mut bad_stark = make_test_swap_req(
        &fix,
        "req_retry_after_fail",
        0,
        0,
        vec![note.nf],
        vec![BEARER_LOCK_HASH],
        vec![out_cm],
        1,
        vec![],
    );
    bad_stark.stark_proof_b64 = BASE64_STD.encode([0x42u8; 32]);
    assert!(matches!(
        fix.engine.swap(bad_stark),
        Err(FedError::StarkVerificationFailed(_))
    ));
    // Valid swap with the SAME request_id and nullifier MUST now succeed!
    let good_swap = make_test_swap_req(
        &fix,
        "req_retry_after_fail",
        0,
        0,
        vec![note.nf],
        vec![BEARER_LOCK_HASH],
        vec![out_cm],
        1,
        vec![],
    );
    fix.engine.swap(good_swap).unwrap();

    // 2c. PAID mint quote remains mintable AFTER expiry_unix passes!
    let q_paid = fix
        .engine
        .create_mint_quote(MintQuoteRequest {
            amount_grains: 25_000,
        })
        .unwrap();
    let (_v, dep_hash) = parse_bech32m_for_network(&q_paid.address, Network::Devnet).unwrap();
    fix.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 25_000)]);
    fix.rpc.mine_empty_blocks(6);
    fix.engine.tick_l1_sync().unwrap();
    assert_eq!(
        fix.engine.get_mint_quote(&q_paid.quote_id).unwrap().state,
        MintQuoteState::Paid
    );
    // Advance clock way past expiry_unix (before calling mint)!
    fix.engine
        .set_consensus_timestamp_for_test(q_paid.expiry_unix + 86_400)
        .unwrap();
    fix.engine.tick_l1_sync().unwrap();
    let mint_ok = fix
        .engine
        .mint(MintRequest {
            quote_id: q_paid.quote_id,
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 25_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: compute_note_id(&[0xE2; 32]),
                recovery_hint: None,
            }],
        })
        .expect("PAID quote must remain mintable after expiry_unix");
    assert_eq!(mint_ok.leaf_indices.len(), 1);

    // 2d. Deposit underpayment (< min_mint_grains) MUST NOT credit quote PAID, while in-bounds
    //     overpayment credits exact confirmed_amount and enforces sum(outputs) == credited_grains.
    let q_under = fix
        .engine
        .create_mint_quote(MintQuoteRequest {
            amount_grains: 20_000,
        })
        .unwrap();
    let (_v, under_hash) = parse_bech32m_for_network(&q_under.address, Network::Devnet).unwrap();
    fix.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(under_hash, 1_000)]); // below 5,000 DUST_FLOOR
    fix.rpc.mine_empty_blocks(6);
    fix.engine.tick_l1_sync().unwrap();
    assert_ne!(
        fix.engine.get_mint_quote(&q_under.quote_id).unwrap().state,
        MintQuoteState::Paid
    );

    let q_over = fix
        .engine
        .create_mint_quote(MintQuoteRequest {
            amount_grains: 20_000,
        })
        .unwrap();
    let (_v, over_hash) = parse_bech32m_for_network(&q_over.address, Network::Devnet).unwrap();
    fix.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(over_hash, 30_000)]); // in-bounds > requested
    fix.rpc.mine_empty_blocks(6);
    fix.engine.tick_l1_sync().unwrap();
    let q_over_after = fix.engine.get_mint_quote(&q_over.quote_id).unwrap();
    assert_eq!(q_over_after.state, MintQuoteState::Paid);
    assert_eq!(q_over_after.credited_grains, 30_000);
    // Minting only 20,000 (requested) instead of 30,000 (credited) MUST be rejected!
    assert!(fix
        .engine
        .mint(MintRequest {
            quote_id: q_over.quote_id.clone(),
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 20_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: compute_note_id(&[0xE3; 32]),
                recovery_hint: None,
            }],
        })
        .is_err());
    // Minting exact credited_grains (30,000) succeeds!
    fix.engine
        .mint(MintRequest {
            quote_id: q_over.quote_id,
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 30_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: compute_note_id(&[0xE4; 32]),
                recovery_hint: None,
            }],
        })
        .unwrap();

    // 2e. MIGRATING mode disables new mint quotes while keeping swap/checkstate/restore working!
    let target_fed = [0x99u8; 32];
    let now_ts = fix.engine.info().unwrap().epoch_timestamp;
    fix.engine
        .enter_migrating_mode(target_fed, now_ts + 90 * 86_400)
        .unwrap();
    assert_eq!(
        fix.engine.info().unwrap().status,
        FederationStatus::Migrating
    );
    assert!(matches!(
        fix.engine.create_mint_quote(MintQuoteRequest {
            amount_grains: 10_000,
        }),
        Err(FedError::FederationMigrating)
    ));
    // Existing notes can still be checked & swapped during migration grace!
    let check_ok = fix
        .engine
        .check_state(CheckStateRequest {
            tree_id: 0,
            nullifiers: vec![note.nf],
        })
        .unwrap();
    assert_eq!(check_ok.states, vec![NullifierState::Spent]);
}

// ---------------------------------------------------------------------------
// 3. Exact `epoch_timestamp == locktime` P2PK & HTLC boundaries + wrong-key attacks
// ---------------------------------------------------------------------------

#[test]
fn p2pk_and_htlc_exact_locktime_boundary_and_adversarial_witnesses() {
    let fix = build_engine(Network::Devnet, 21, TestDigestStarkVerifier);
    let (rx_pk, rx_sk) = generate_keypair_from_seed([0x11; 32]);
    let (rf_pk, rf_sk) = generate_keypair_from_seed([0x22; 32]);
    let (_atk_pk, atk_sk) = generate_keypair_from_seed([0x33; 32]);

    let base_ts = fix.engine.info().unwrap().epoch_timestamp;
    let locktime = base_ts + 500;

    // --- HTLC note ---
    let preimage = [0x7Au8; 32];
    let wrong_preimage = [0x7Bu8; 32];
    let htlc = HtlcLock {
        htlc_digest: compute_htlc_digest(&preimage),
        receiver_pk: rx_pk,
        locktime,
        refund_pk: rf_pk,
    };
    let htlc_note = mint_note(&fix, 40_000, htlc.lock_hash(), 30);

    // Helper to build a locked swap request with a given LockWitness.
    let build_locked_swap = |req_id: &str,
                             note: &MintedNote,
                             out_seed: u8,
                             desc: LockDescriptor,
                             mk_witness: &dyn Fn(&Hash32) -> LockWitness|
     -> SwapRequest {
        let out_cm = compute_commitment(
            &fix.fed_id,
            0,
            note.amount - 1,
            &BEARER_LOCK_HASH,
            &compute_note_id(&[out_seed; 32]),
        )
        .unwrap();
        let bind_digest = compute_swap_bind_digest(req_id, &[]);
        let spend_digest =
            compute_spend_digest(&fix.fed_id, 0, 0, &[note.nf], &[out_cm], 0, 1, &bind_digest)
                .unwrap();
        let auth = LockAuthorization {
            input_index: 0,
            descriptor: desc,
            witness: mk_witness(&spend_digest),
        };
        make_test_swap_req(
            &fix,
            req_id,
            0,
            0,
            vec![note.nf],
            vec![note.lock_hash],
            vec![out_cm],
            1,
            vec![auth],
        )
    };

    // At epoch_timestamp == locktime - 1:
    fix.engine
        .set_consensus_timestamp_for_test(locktime - 1)
        .unwrap();
    // (a) Wrong preimage rejected
    assert!(matches!(
        fix.engine.swap(build_locked_swap(
            "htlc_bad_pre",
            &htlc_note,
            1,
            LockDescriptor::Htlc(htlc.clone()),
            &|sd| LockWitness::Htlc(HtlcWitness::Claim {
                preimage: wrong_preimage,
                sig: sign_message(&rx_sk, sd).unwrap(),
            }),
        )),
        Err(FedError::LockVerificationFailed(_))
    ));
    // (b) Valid preimage but attacker signature rejected
    assert!(matches!(
        fix.engine.swap(build_locked_swap(
            "htlc_bad_sig",
            &htlc_note,
            2,
            LockDescriptor::Htlc(htlc.clone()),
            &|sd| LockWitness::Htlc(HtlcWitness::Claim {
                preimage,
                sig: sign_message(&atk_sk, sd).unwrap(),
            }),
        )),
        Err(FedError::LockVerificationFailed(_))
    ));
    // (c) Refund before locktime rejected
    assert!(matches!(
        fix.engine.swap(build_locked_swap(
            "htlc_early_ref",
            &htlc_note,
            3,
            LockDescriptor::Htlc(htlc.clone()),
            &|sd| LockWitness::Htlc(HtlcWitness::Refund {
                sig: sign_message(&rf_sk, sd).unwrap(),
            }),
        )),
        Err(FedError::LockVerificationFailed(_))
    ));
    // (d) Missing lock witness rejected
    let no_witness = make_test_swap_req(
        &fix,
        "htlc_no_witness",
        0,
        0,
        vec![htlc_note.nf],
        vec![htlc_note.lock_hash],
        vec![compute_commitment(
            &fix.fed_id,
            0,
            39_999,
            &BEARER_LOCK_HASH,
            &compute_note_id(&[4; 32]),
        )
        .unwrap()],
        1,
        vec![],
    );
    assert!(matches!(
        fix.engine.swap(no_witness),
        Err(FedError::LockVerificationFailed(_))
    ));

    // At EXACT boundary epoch_timestamp == locktime:
    fix.engine
        .set_consensus_timestamp_for_test(locktime)
        .unwrap();
    // (e) HTLC claim with VALID preimage + receiver sig MUST FAIL at exact boundary!
    assert!(matches!(
        fix.engine.swap(build_locked_swap(
            "htlc_claim_at_boundary",
            &htlc_note,
            5,
            LockDescriptor::Htlc(htlc.clone()),
            &|sd| LockWitness::Htlc(HtlcWitness::Claim {
                preimage,
                sig: sign_message(&rx_sk, sd).unwrap(),
            }),
        )),
        Err(FedError::LockVerificationFailed(_))
    ));
    // (f) HTLC refund with refund_pk SUCCEEDS at exact boundary!
    fix.engine
        .swap(build_locked_swap(
            "htlc_refund_at_boundary",
            &htlc_note,
            6,
            LockDescriptor::Htlc(htlc),
            &|sd| {
                LockWitness::Htlc(HtlcWitness::Refund {
                    sig: sign_message(&rf_sk, sd).unwrap(),
                })
            },
        ))
        .expect("HTLC refund must succeed at exact locktime boundary");

    // --- P2PK note at exact boundary ---
    let p2pk_locktime = locktime + 100;
    let p2pk = P2pkLock {
        receiver_pk: rx_pk,
        locktime: p2pk_locktime,
        refund_pk: rf_pk,
    };
    let p2pk_note1 = mint_note(&fix, 20_000, p2pk.lock_hash(), 31);
    let p2pk_note2 = mint_note(&fix, 20_000, p2pk.lock_hash(), 32);

    // Before locktime: refund rejected
    fix.engine
        .set_consensus_timestamp_for_test(p2pk_locktime - 1)
        .unwrap();
    assert!(matches!(
        fix.engine.swap(build_locked_swap(
            "p2pk_early_ref",
            &p2pk_note1,
            7,
            LockDescriptor::P2pk(p2pk.clone()),
            &|sd| LockWitness::P2pk(P2pkWitness::Refund {
                sig: sign_message(&rf_sk, sd).unwrap(),
            }),
        )),
        Err(FedError::LockVerificationFailed(_))
    ));

    // At exact locktime: attacker rejected, BOTH receiver AND refund accepted!
    fix.engine
        .set_consensus_timestamp_for_test(p2pk_locktime)
        .unwrap();
    assert!(matches!(
        fix.engine.swap(build_locked_swap(
            "p2pk_attacker",
            &p2pk_note1,
            8,
            LockDescriptor::P2pk(p2pk.clone()),
            &|sd| LockWitness::P2pk(P2pkWitness::Refund {
                sig: sign_message(&atk_sk, sd).unwrap(),
            }),
        )),
        Err(FedError::LockVerificationFailed(_))
    ));
    fix.engine
        .swap(build_locked_swap(
            "p2pk_rx_at_boundary",
            &p2pk_note1,
            9,
            LockDescriptor::P2pk(p2pk.clone()),
            &|sd| {
                LockWitness::P2pk(P2pkWitness::Receiver {
                    sig: sign_message(&rx_sk, sd).unwrap(),
                })
            },
        ))
        .expect("P2PK receiver still allowed at locktime");
    fix.engine
        .swap(build_locked_swap(
            "p2pk_rf_at_boundary",
            &p2pk_note2,
            10,
            LockDescriptor::P2pk(p2pk),
            &|sd| {
                LockWitness::P2pk(P2pkWitness::Refund {
                    sig: sign_message(&rf_sk, sd).unwrap(),
                })
            },
        ))
        .expect("P2PK refund allowed at exact locktime");
}

// ---------------------------------------------------------------------------
// 4. Model limits, duplicate rejection & 500-case adversarial `scashA` fuzzing
// ---------------------------------------------------------------------------

#[test]
fn model_bounds_duplicates_and_scasha_adversarial_fuzzing() {
    let fix = build_engine(Network::Devnet, 31, TestDigestStarkVerifier);
    let note = mint_note(&fix, 50_000, BEARER_LOCK_HASH, 40);

    // 4a. Duplicate note_id in /v1/mint/xsl rejected
    let q = fix
        .engine
        .create_mint_quote(MintQuoteRequest {
            amount_grains: 10_000,
        })
        .unwrap();
    let (_v, dep_hash) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
    fix.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 10_000)]);
    fix.rpc.mine_empty_blocks(6);
    fix.engine.tick_l1_sync().unwrap();
    let dup_nid = compute_note_id(&[0xF1; 32]);
    assert!(fix
        .engine
        .mint(MintRequest {
            quote_id: q.quote_id,
            tree_id: 0,
            outputs: vec![
                MintOutputSpec {
                    amount: 5_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: dup_nid,
                    recovery_hint: None,
                },
                MintOutputSpec {
                    amount: 5_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: dup_nid,
                    recovery_hint: None,
                },
            ],
        })
        .is_err());

    // 4b. Duplicate nullifiers & duplicate out_commitments in /v1/swap rejected
    let out_cm = compute_commitment(
        &fix.fed_id,
        0,
        49_999,
        &BEARER_LOCK_HASH,
        &compute_note_id(&[0xF2; 32]),
    )
    .unwrap();
    let dup_nf_req = make_test_swap_req(
        &fix,
        "req_dup_nf",
        0,
        0,
        vec![note.nf, note.nf],
        vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
        vec![out_cm],
        1,
        vec![],
    );
    assert!(fix.engine.swap(dup_nf_req).is_err());

    let dup_out_req = make_test_swap_req(
        &fix,
        "req_dup_out",
        0,
        0,
        vec![note.nf],
        vec![BEARER_LOCK_HASH],
        vec![out_cm, out_cm],
        1,
        vec![],
    );
    assert!(fix.engine.swap(dup_out_req).is_err());

    // 4c. Batch limit caps enforced: checkstate > 1024 and restore > 256 rejected
    assert!(fix
        .engine
        .check_state(CheckStateRequest {
            tree_id: 0,
            nullifiers: vec![[0u8; 32]; MAX_CHECKSTATE_BATCH + 1],
        })
        .is_err());
    assert!(fix
        .engine
        .restore(RestoreRequest {
            hint_tags: vec![[0u8; 16]; MAX_RESTORE_BATCH + 1],
        })
        .is_err());

    // 4d. Deterministic 500-case adversarial fuzzing of `TokenV1::decode_string` (zero panics!)
    let frame_valid_checksum = |payload: &[u8]| -> String {
        let chk = compute_token_checksum(payload);
        let mut raw = payload.to_vec();
        raw.extend_from_slice(&chk);
        format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw))
    };

    // Structured adversarial payloads WITH valid 4-byte BLAKE3 checksums:
    let mut adversarial_payloads: Vec<Vec<u8>> = Vec::new();
    // Empty payload
    adversarial_payloads.push(vec![]);
    // Wrong version (0x00, 0x02, 0xff)
    for v in [0x00u8, 0x02, 0xff] {
        adversarial_payloads.push(vec![v, SUITE_PQ_STARK_BLAKE3]);
    }
    // suite_id == 0
    adversarial_payloads.push(vec![TOKEN_VERSION_V1, 0x00]);
    // Huge note_count = u64::MAX (memory exhaustion OOM attack check!)
    {
        let mut enc = Encoder::new();
        enc.write_u8(TOKEN_VERSION_V1);
        enc.write_u8(SUITE_PQ_STARK_BLAKE3);
        enc.write_bytes(&[0x11; 32]);
        enc.write_varint(0); // url_len
        enc.write_varint(0); // memo_len
        enc.write_varint(u64::MAX); // absurd note_count
        adversarial_payloads.push(enc.into_bytes());
    }
    // Invalid UTF-8 in gateway_url
    {
        let mut enc = Encoder::new();
        enc.write_u8(TOKEN_VERSION_V1);
        enc.write_u8(SUITE_PQ_STARK_BLAKE3);
        enc.write_bytes(&[0x11; 32]);
        enc.write_varint(2);
        enc.write_bytes(&[0xff, 0xfe]);
        enc.write_varint(0);
        enc.write_varint(1);
        adversarial_payloads.push(enc.into_bytes());
    }
    // leaf_index == MAX_TREE_LEAVES (2^28) and amount == MAX_NOTE_AMOUNT_EXCLUSIVE (2^62)
    for (leaf_idx, amount, flags, lock_len) in [
        (MAX_TREE_LEAVES as u64, 100u64, 0u8, None),
        (0u64, 0u64, 0u8, None),
        (0u64, MAX_NOTE_AMOUNT_EXCLUSIVE, 0u8, None),
        (0u64, 100u64, 0x80u8, None),       // reserved flag bit
        (0u64, 100u64, 0x01u8, Some(0u64)), // has_lock_descriptor=1 but lock_len=0
    ] {
        let mut enc = Encoder::new();
        enc.write_u8(TOKEN_VERSION_V1);
        enc.write_u8(SUITE_PQ_STARK_BLAKE3);
        enc.write_bytes(&[0x11; 32]);
        enc.write_varint(0);
        enc.write_varint(0);
        enc.write_varint(1);
        enc.write_varint(0); // tree_id
        enc.write_varint(leaf_idx);
        enc.write_varint(amount);
        enc.write_u8(flags);
        enc.write_bytes(&[0x55; 32]);
        if let Some(ll) = lock_len {
            enc.write_varint(ll);
        }
        adversarial_payloads.push(enc.into_bytes());
    }

    for payload in &adversarial_payloads {
        let s = frame_valid_checksum(payload);
        assert!(
            TokenV1::decode_string(&s).is_err(),
            "adversarial payload len={} must be rejected",
            payload.len()
        );
    }

    // 500 deterministic pseudo-random byte/truncation/mutation fuzz inputs (with & without valid checksum).
    let mut rng = StdRng::seed_from_u64(0x5C80_F022);
    let baseline = TokenV1 {
        version: TOKEN_VERSION_V1,
        suite_id: SUITE_PQ_STARK_BLAKE3,
        fed_id: fix.fed_id,
        gateway_url: "https://g0.scruple.money".into(),
        memo: "fuzz".into(),
        notes: vec![CompactNote {
            tree_id: 0,
            leaf_index: 7,
            amount: 12_345,
            secret: [0x22; 32],
            lock_desc: None,
        }],
    }
    .to_payload_bytes()
    .unwrap();

    for i in 0..500usize {
        let len = (i % 140) + 1;
        let mut buf = vec![0u8; len];
        if i % 3 == 0 && len <= baseline.len() {
            // Mutated valid payload (re-checksummed to reach deep parser logic!)
            buf.copy_from_slice(&baseline[..len]);
            let pos = (rng.next_u32() as usize) % len;
            buf[pos] ^= 1u8 << ((rng.next_u32() % 8) as u8);
            let s = frame_valid_checksum(&buf);
            let _ = TokenV1::decode_string(&s); // must never panic
        } else if i % 3 == 1 {
            // Completely random payload WITH valid checksum
            rng.fill_bytes(&mut buf);
            let s = frame_valid_checksum(&buf);
            let _ = TokenV1::decode_string(&s); // must never panic
        } else {
            // Random unchecksummed base64 string
            rng.fill_bytes(&mut buf);
            let s = format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(&buf));
            assert!(TokenV1::decode_string(&s).is_err());
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Multi-tree (retired + active) BIP-39 restore with spent/unspent & counter gaps
//    + cross-tree STARK auto-migration over live HTTP
// ---------------------------------------------------------------------------

#[tokio::test]
async fn restore_across_retired_and_active_trees_with_spent_notes_and_cross_tree_migration() {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let fix = build_engine_with_url(Network::Devnet, 51, ScrupleCashZkVerifier, Some(&base_url));
    let fed_id = fix.fed_id;

    let state = ApiState::new(
        Arc::clone(&fix.engine),
        ApiConfig {
            rate_limit: RateLimitConfig::permissive(),
            ..ApiConfig::default()
        },
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let router = build_router(state);
    tokio::spawn(async move {
        let _ = serve_listener(listener, router, shutdown_rx).await;
    });

    let alice_dir = tempfile::tempdir().unwrap();
    let restore_dir = tempfile::tempdir().unwrap();
    let (mut alice, mnemonic) =
        Wallet::init(alice_dir.path(), Network::Devnet, None, Some(1_000_000)).unwrap();
    alice
        .join_federation(std::slice::from_ref(&base_url), None)
        .await
        .unwrap();

    // Helper: mint an exact note into Alice's wallet on current active tree.
    let mint_to_alice =
        |rpc: &MockScrupleL1Rpc,
         engine: &Arc<FederationEngine<MockScrupleL1Rpc, ScrupleCashZkVerifier>>,
         amount: u64,
         quote_addr: &str| {
            let (_v, h) = parse_bech32m_for_network(quote_addr, Network::Devnet).unwrap();
            rpc.credit_confirmed_outputs(vec![Output::new_v2(h, amount)]);
            rpc.mine_empty_blocks(3);
            engine.tick_l1_sync().unwrap();
        };

    // Tree 0: mint note A (40,000, counter 0) and note B (30,000, counter 1).
    let qa = alice.mint_quote(&fed_id, 40_000).await.unwrap();
    mint_to_alice(&fix.rpc, &fix.engine, 40_000, &qa.address);
    alice.mint(&fed_id, &qa.quote_id).await.unwrap();

    let qb = alice.mint_quote(&fed_id, 30_000).await.unwrap();
    mint_to_alice(&fix.rpc, &fix.engine, 30_000, &qb.address);
    alice.mint(&fed_id, &qb.quote_id).await.unwrap();

    // Spend 10,000 from Tree 0 via real STARK swap -> leaves spent note + change (29,999, counter 2)
    // plus unspent note B (30,000, counter 1) in Tree 0!
    let _sent = alice.send(&fed_id, 10_000, "to-friend").await.unwrap();
    assert_eq!(alice.balance_for_federation(&fed_id), 59_999);

    // Rotate active tree: Tree 0 -> RETIRED, Tree 1 -> ACTIVE!
    let new_tree = fix.engine.maybe_rotate_active_tree(true).unwrap();
    assert_eq!(new_tree, Some(1));

    // Tree 1: mint note C (25,000, counter 0 on tree 1).
    alice.sync_federation(&fed_id).await.unwrap();
    let qc = alice.mint_quote(&fed_id, 25_000).await.unwrap();
    mint_to_alice(&fix.rpc, &fix.engine, 25_000, &qc.address);
    alice.mint(&fed_id, &qc.quote_id).await.unwrap();
    assert_eq!(alice.balance_for_federation(&fed_id), 84_999);

    // Restore from 24-word mnemonic into a brand-new wallet directory!
    let (mut restored, summaries) = Wallet::restore_from_mnemonic(
        restore_dir.path(),
        Network::Devnet,
        &mnemonic,
        None,
        std::slice::from_ref(&base_url),
        Some(32),
    )
    .await
    .unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].trees_scanned, vec![0, 1]);
    assert_eq!(
        summaries[0].restored_balance_grains, 84_999,
        "must restore exact unspent sum across BOTH retired tree 0 (59,999) and active tree 1 (25,000)"
    );
    assert_eq!(restored.balance_for_federation(&fed_id), 84_999);

    // Monotonic per-tree counters MUST advance past max_discovered + 1 + 16 independently!
    assert_eq!(
        restored.data().counters.peek(&fed_id, 0),
        2 + 1 + MonotonicCounterTracker::RESTORE_SAFETY_MARGIN
    );
    assert_eq!(
        restored.data().counters.peek(&fed_id, 1),
        1 + MonotonicCounterTracker::RESTORE_SAFETY_MARGIN
    );

    // Auto-migrate retired tree 0 notes into active tree 1 via real cross-tree STARK `/v1/swap`!
    let migrated = restored.migrate_retired_notes(&fed_id).await.unwrap();
    assert_eq!(
        migrated, 2,
        "both unspent tree-0 notes should migrate to tree 1"
    );
    assert_eq!(
        restored.balance_for_federation(&fed_id),
        84_998, // 84,999 - 1 grain swap fee for migrating the 2 tree-0 notes in 1 batch
    );
    assert!(restored
        .unspent_notes(&fed_id)
        .iter()
        .all(|n| n.tree_id == 1));

    let _ = shutdown_tx.send(true);
}

// ---------------------------------------------------------------------------
// Fault-injecting HTTP/1.1 reverse proxy helper for C1, C3, C4 live tests
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum ProxyFault {
    /// Forward request to upstream, wait for upstream commit + full response,
    /// then drop the client TCP stream without forwarding the response (one-shot).
    DropAfterCommit(String),
    /// Forward request to upstream, then rewrite `"leaf_indices":[...]` to `"leaf_indices":[]`
    /// in the JSON body before replying to the client (one-shot).
    MutateEmptyLeafIndices(String),
}

async fn spawn_fault_proxy(
    upstream: SocketAddr,
    fault: Arc<Mutex<Option<ProxyFault>>>,
) -> (String, watch::Sender<bool>) {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((client, _)) = accepted else { break };
                    let fault_ref = Arc::clone(&fault);
                    tokio::spawn(async move {
                        let _ = handle_proxy_conn(client, upstream, fault_ref).await;
                    });
                }
            }
        }
    });

    (format!("http://{proxy_addr}"), tx)
}

async fn handle_proxy_conn(
    mut client: TcpStream,
    upstream_addr: SocketAddr,
    fault: Arc<Mutex<Option<ProxyFault>>>,
) -> std::io::Result<()> {
    // 1. Read full HTTP/1.1 request headers from client.
    let mut req_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        req_buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = String::from_utf8_lossy(&req_buf[..header_end]).to_string();
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_string();

    let mut content_len: usize = 0;
    let mut rebuilt_headers = format!("{request_line}\r\n");
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            content_len = v.trim().parse().unwrap_or(0);
        }
        if lower.starts_with("connection:") {
            continue;
        }
        rebuilt_headers.push_str(line);
        rebuilt_headers.push_str("\r\n");
    }
    rebuilt_headers.push_str("Connection: close\r\n\r\n");

    let mut body = req_buf[header_end..].to_vec();
    while body.len() < content_len {
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }

    // 2. Forward request to upstream and read FULL response (ensuring server commit finishes!).
    let mut up = TcpStream::connect(upstream_addr).await?;
    up.write_all(rebuilt_headers.as_bytes()).await?;
    up.write_all(&body).await?;
    up.flush().await?;

    let mut resp_buf = Vec::with_capacity(4096);
    up.read_to_end(&mut resp_buf).await?;

    // 3. Evaluate one-shot fault injection.
    let active_fault = {
        let mut g = fault.lock().unwrap();
        match g.as_ref() {
            Some(ProxyFault::DropAfterCommit(p)) if p == &path => g.take(),
            Some(ProxyFault::MutateEmptyLeafIndices(p)) if p == &path => g.take(),
            _ => None,
        }
    };

    match active_fault {
        Some(ProxyFault::DropAfterCommit(_)) => {
            // Upstream committed! Drop client stream immediately without replying.
            drop(client);
            return Ok(());
        }
        Some(ProxyFault::MutateEmptyLeafIndices(_)) => {
            if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let resp_hdr = String::from_utf8_lossy(&resp_buf[..pos]).to_string();
                let resp_body = String::from_utf8_lossy(&resp_buf[pos + 4..]).to_string();
                let mutated_body = if let Some(start) = resp_body.find("\"leaf_indices\":[") {
                    let after = &resp_body[start + "\"leaf_indices\":[".len()..];
                    if let Some(end) = after.find(']') {
                        format!(
                            "{}\"leaf_indices\":[]{}",
                            &resp_body[..start],
                            &after[end + 1..]
                        )
                    } else {
                        resp_body
                    }
                } else {
                    resp_body
                };
                let mut out_hdr = String::new();
                for (idx, line) in resp_hdr.split("\r\n").enumerate() {
                    if idx == 0 {
                        out_hdr.push_str(line);
                        out_hdr.push_str("\r\n");
                        continue;
                    }
                    let lower = line.to_ascii_lowercase();
                    if lower.starts_with("content-length:") || lower.starts_with("connection:") {
                        continue;
                    }
                    out_hdr.push_str(line);
                    out_hdr.push_str("\r\n");
                }
                out_hdr.push_str(&format!(
                    "Content-Length: {}\r\nConnection: close\r\n\r\n",
                    mutated_body.len()
                ));
                client.write_all(out_hdr.as_bytes()).await?;
                client.write_all(mutated_body.as_bytes()).await?;
                client.flush().await?;
                return Ok(());
            }
        }
        None => {}
    }

    // 4. Normal passthrough (forcing Connection: close so each request gets fresh framing).
    if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
        let resp_hdr = String::from_utf8_lossy(&resp_buf[..pos]).to_string();
        let resp_body = &resp_buf[pos + 4..];
        let mut out_hdr = String::new();
        for (idx, line) in resp_hdr.split("\r\n").enumerate() {
            if idx == 0 {
                out_hdr.push_str(line);
                out_hdr.push_str("\r\n");
                continue;
            }
            if line.to_ascii_lowercase().starts_with("connection:") {
                continue;
            }
            out_hdr.push_str(line);
            out_hdr.push_str("\r\n");
        }
        out_hdr.push_str("Connection: close\r\n\r\n");
        client.write_all(out_hdr.as_bytes()).await?;
        client.write_all(resp_body).await?;
    } else {
        client.write_all(&resp_buf).await?;
    }
    client.flush().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. C1 + C2 + C4 + H4: Fault-injecting HTTP proxy drops committed responses
//    for mint, send, and melt -> Argon2id wallet reopen + recover_pending()
//    recovers funds with zero loss + Path-B refund restored & SPENT cleanly!
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fault_injecting_http_proxy_wal_recovery_for_mint_send_melt_and_path_b_spend() {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let upstream_addr = listener.local_addr().unwrap();

    let fault = Arc::new(Mutex::new(None::<ProxyFault>));
    let (proxy_url, proxy_shutdown) = spawn_fault_proxy(upstream_addr, Arc::clone(&fault)).await;

    let fix = build_engine_with_url(Network::Devnet, 61, ScrupleCashZkVerifier, Some(&proxy_url));
    let fed_id = fix.fed_id;
    let state = ApiState::new(
        Arc::clone(&fix.engine),
        ApiConfig {
            rate_limit: RateLimitConfig::permissive(),
            ..ApiConfig::default()
        },
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let router = build_router(state);
    tokio::spawn(async move {
        let _ = serve_listener(listener, router, shutdown_rx).await;
    });

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let passphrase = Some("argon2id-wal-test-passphrase".to_string());

    let (mut alice, alice_mnemonic) = Wallet::init(
        alice_dir.path(),
        Network::Devnet,
        passphrase.clone(),
        Some(1_000_000),
    )
    .unwrap();
    alice
        .join_federation(std::slice::from_ref(&proxy_url), None)
        .await
        .unwrap();

    let (mut bob, _) =
        Wallet::init(bob_dir.path(), Network::Devnet, None, Some(1_000_000)).unwrap();
    bob.join_federation(std::slice::from_ref(&proxy_url), None)
        .await
        .unwrap();

    // --- (a) C4: Drop HTTP response AFTER server commits `POST /v1/mint/xsl` (`Issued`) ---
    let q = alice.mint_quote(&fed_id, 200_000).await.unwrap();
    let (_v, dep_hash) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
    fix.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 200_000)]);
    fix.rpc.mine_empty_blocks(3);
    fix.engine.tick_l1_sync().unwrap();

    *fault.lock().unwrap() = Some(ProxyFault::DropAfterCommit("/v1/mint/xsl".into()));
    let mint_err = alice.mint(&fed_id, &q.quote_id).await.unwrap_err();
    assert!(
        matches!(mint_err, WalletError::Transport(_)),
        "expected dropped HTTP error on mint, got {mint_err:?}"
    );
    assert_eq!(
        fix.engine.get_mint_quote(&q.quote_id).unwrap().state,
        MintQuoteState::Issued,
        "server MUST have committed the mint before proxy dropped response"
    );

    // Simulate process crash + reopen Argon2id-encrypted wallet from disk -> `recover_pending()`!
    drop(alice);
    let mut alice = Wallet::open(alice_dir.path(), Network::Devnet, passphrase.clone()).unwrap();
    assert_eq!(alice.balance_for_federation(&fed_id), 0);
    let rec_mint = alice.recover_pending().await.unwrap();
    assert_eq!(rec_mint.recovered_mints, vec![q.quote_id.clone()]);
    assert!(rec_mint.errors.is_empty(), "errors: {:?}", rec_mint.errors);
    assert_eq!(alice.balance_for_federation(&fed_id), 200_000);

    // --- (b) C1: Drop HTTP response AFTER server commits `POST /v1/swap` during `send` ---
    *fault.lock().unwrap() = Some(ProxyFault::DropAfterCommit("/v1/swap".into()));
    let send_err = alice
        .send(&fed_id, 40_000, "wal-drop-send")
        .await
        .unwrap_err();
    assert!(
        matches!(send_err, WalletError::Transport(_)),
        "expected dropped HTTP error on send, got {send_err:?}"
    );

    // Reopen from disk -> WAL PendingSendRecord MUST exist and recover exact token + change!
    drop(alice);
    let mut alice = Wallet::open(alice_dir.path(), Network::Devnet, passphrase.clone()).unwrap();
    assert_eq!(alice.data().pending_sends.len(), 1);
    let rec_send = alice.recover_pending().await.unwrap();
    assert!(rec_send.errors.is_empty(), "errors: {:?}", rec_send.errors);
    assert_eq!(rec_send.recovered_sends.len(), 1);
    assert_eq!(alice.balance_for_federation(&fed_id), 159_999);
    assert!(alice.data().pending_sends.is_empty());

    // Bob MUST be able to genuinely redeem the recovered `scashA...` bearer token!
    let recovered_token = &rec_send.recovered_sends[0].token;
    bob.receive(recovered_token).await.unwrap();
    assert_eq!(bob.balance_for_federation(&fed_id), 39_999);

    // --- (c) C1: Drop HTTP response AFTER server commits `POST /v1/melt/xsl` (Path B) ---
    let l1_dest = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0xCC; 32]);
    *fault.lock().unwrap() = Some(ProxyFault::DropAfterCommit("/v1/melt/xsl".into()));
    let melt_err = alice
        .melt(&fed_id, &l1_dest, 50_000, MeltSpeed::Batched, true)
        .await
        .unwrap_err();
    assert!(
        matches!(melt_err, WalletError::Transport(_)),
        "expected dropped HTTP error on melt, got {melt_err:?}"
    );

    // Reopen from disk -> WAL PendingMeltRecord (`submitted == false`) MUST recover cleanly!
    drop(alice);
    let mut alice = Wallet::open(alice_dir.path(), Network::Devnet, passphrase).unwrap();
    assert_eq!(alice.data().pending_melts.len(), 1);
    let melt_qid = alice.data().pending_melts.keys().next().unwrap().clone();
    assert!(!alice.data().pending_melts[&melt_qid].submitted);
    let rec_melt = alice.recover_pending().await.unwrap();
    assert!(rec_melt.errors.is_empty(), "errors: {:?}", rec_melt.errors);
    assert_eq!(rec_melt.recovered_melts, vec![melt_qid.clone()]);
    assert!(alice.data().pending_melts[&melt_qid].submitted);

    // --- (d) C2: Drive that recovered Path-B melt to timeout -> anti-zombie -> Refunded,
    //     wipe wallet, restore from 24-word mnemonic, AND SPEND the restored refund note! ---
    let batch_rep = fix.engine.tick_melt_batch().unwrap();
    let batch_txid = batch_rep.l1_txid.expect("melt batch broadcast");
    assert!(fix.rpc.evict_from_mempool(&batch_txid));
    let now = fix.engine.info().unwrap().epoch_timestamp;
    fix.engine
        .set_consensus_timestamp_for_test(now + 90_000)
        .unwrap();
    assert_eq!(fix.engine.tick_l1_sync().unwrap().batches_invalidating, 1);
    fix.rpc.mine_mempool_block();
    fix.rpc.mine_empty_blocks(1);
    assert_eq!(fix.engine.tick_l1_sync().unwrap().batches_refunded, 1);

    let restored_dir = tempfile::tempdir().unwrap();
    let (mut restored_alice, summaries) = Wallet::restore_from_mnemonic(
        restored_dir.path(),
        Network::Devnet,
        &alice_mnemonic,
        None,
        std::slice::from_ref(&proxy_url),
        Some(64),
    )
    .await
    .unwrap();
    assert_eq!(summaries[0].unspent_notes_restored, 2); // change (104_999) + Path-B refund (55_000)
    assert_eq!(restored_alice.balance_for_federation(&fed_id), 159_999);

    // Spend > change (120_000 > 104_999) so the restored Path-B refund note MUST be spent via real STARK!
    let spend_refund = restored_alice
        .send(&fed_id, 120_000, "spend-restored-path-b-refund")
        .await
        .unwrap();
    assert_eq!(restored_alice.balance_for_federation(&fed_id), 39_998);
    bob.receive(&spend_refund.token).await.unwrap();
    assert_eq!(bob.balance_for_federation(&fed_id), 159_998);

    let _ = proxy_shutdown.send(true);
    let _ = shutdown_tx.send(true);
}

// ---------------------------------------------------------------------------
// 7. H6: Tree rotation between counter allocation & uncommitted mint/receive
//    retry cleanly re-allocates on the new active tree and succeeds!
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tree_rotation_before_uncommitted_mint_and_receive_reallocates_on_active_tree() {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let fix = build_engine_with_url(Network::Devnet, 71, ScrupleCashZkVerifier, Some(&base_url));
    let fed_id = fix.fed_id;
    let state = ApiState::new(
        Arc::clone(&fix.engine),
        ApiConfig {
            rate_limit: RateLimitConfig::permissive(),
            ..ApiConfig::default()
        },
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let router = build_router(state);
    tokio::spawn(async move {
        let _ = serve_listener(listener, router, shutdown_rx).await;
    });

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let (mut alice, _) =
        Wallet::init(alice_dir.path(), Network::Devnet, None, Some(1_000_000)).unwrap();
    alice
        .join_federation(std::slice::from_ref(&base_url), None)
        .await
        .unwrap();
    let (mut bob, _) =
        Wallet::init(bob_dir.path(), Network::Devnet, None, Some(1_000_000)).unwrap();
    bob.join_federation(std::slice::from_ref(&base_url), None)
        .await
        .unwrap();

    // 7a. Create & fund a mint quote while active_tree_id == 0, then simulate a persisted
    //     uncommitted `allocated_counter = Some((0, 0))` right before tree rotates 0 -> 1!
    let q = alice.mint_quote(&fed_id, 60_000).await.unwrap();
    let (_v, dep_hash) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
    fix.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 60_000)]);
    fix.rpc.mine_empty_blocks(3);
    fix.engine.tick_l1_sync().unwrap();

    let alloc_c0 = alice.data_mut().counters.allocate_next(&fed_id, 0).unwrap();
    alice
        .data_mut()
        .pending_mint_quotes
        .get_mut(&q.quote_id)
        .unwrap()
        .allocated_counter = Some((0, alloc_c0));

    // Rotate active tree: 0 -> 1 before Alice retries `mint`!
    assert_eq!(fix.engine.maybe_rotate_active_tree(true).unwrap(), Some(1));

    let (minted, _) = alice.mint(&fed_id, &q.quote_id).await.unwrap();
    assert_eq!(
        minted.tree_id, 1,
        "uncommitted mint must re-allocate onto new active tree 1"
    );
    assert_eq!(minted.amount, 60_000);
    assert_eq!(alice.balance_for_federation(&fed_id), 60_000);

    // 7b. Alice sends a token on tree 1; simulate Bob having an uncommitted PendingReceiveRecord
    //     pinned to retired tree 0 (`out_tree_id = 0`) -> receive MUST re-allocate on tree 1!
    let sent = alice
        .send(&fed_id, 20_000, "h6-rotate-receive")
        .await
        .unwrap();
    let decoded = TokenV1::decode_string(&sent.token).unwrap();
    let note_id = compute_note_id(&decoded.notes[0].secret);
    let cm = compute_commitment(
        &fed_id,
        decoded.notes[0].tree_id,
        decoded.notes[0].amount,
        &BEARER_LOCK_HASH,
        &note_id,
    )
    .unwrap();
    let in_nf = compute_nullifier(
        &fed_id,
        decoded.notes[0].tree_id,
        &cm,
        &decoded.notes[0].secret,
    );
    let rx_key = format!("{}:{}", hex::encode(fed_id), hex::encode(in_nf));
    let bob_c0 = bob.data_mut().counters.allocate_next(&fed_id, 0).unwrap();
    bob.data_mut().pending_receives.insert(
        rx_key,
        PendingReceiveRecord {
            out_tree_id: 0, // stale retired tree!
            hd_counter: bob_c0,
            request_id: "stale_tree0_rx".into(),
            token_str: sent.token.clone(),
            fee_grains: 0,
            out_amount: 0,
            out_commitments: Vec::new(),
            bind_digest: None,
            recovery_hints: Vec::new(),
            mode: scruple_cash_wallet::PendingReceiveMode::Plain,
        },
    );

    let (bob_note, _) = bob.receive(&sent.token).await.unwrap();
    assert_eq!(
        bob_note.tree_id, 1,
        "uncommitted receive must re-allocate onto new active tree 1"
    );
    assert_eq!(bob_note.amount, 19_999);
    assert_eq!(bob.balance_for_federation(&fed_id), 19_999);

    let _ = shutdown_tx.send(true);
}

// ---------------------------------------------------------------------------
// 8. C3 over live HTTP (malicious empty `leaf_indices` -> WalletError::InvalidResponse,
//    zero panic) + Anti-zombie sweep top-up when first Hot UTXO < sweep_fee + DUST_FLOOR
// ---------------------------------------------------------------------------

#[tokio::test]
async fn malicious_empty_leaf_indices_http_and_anti_zombie_small_first_utxo_topup() {
    // --- 8a. C3 over live HTTP: malicious guardian returns `leaf_indices: []` ---
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let upstream_addr = listener.local_addr().unwrap();

    let fault = Arc::new(Mutex::new(None::<ProxyFault>));
    let (proxy_url, proxy_shutdown) = spawn_fault_proxy(upstream_addr, Arc::clone(&fault)).await;

    let fix_http = build_engine_with_url(
        Network::Devnet,
        81,
        TestDigestStarkVerifier,
        Some(&proxy_url),
    );
    let fed_id = fix_http.fed_id;
    let state = ApiState::new(
        Arc::clone(&fix_http.engine),
        ApiConfig {
            rate_limit: RateLimitConfig::permissive(),
            ..ApiConfig::default()
        },
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let router = build_router(state);
    tokio::spawn(async move {
        let _ = serve_listener(listener, router, shutdown_rx).await;
    });

    let wdir = tempfile::tempdir().unwrap();
    let (mut wallet, _) =
        Wallet::init(wdir.path(), Network::Devnet, None, Some(1_000_000)).unwrap();
    wallet
        .join_federation(std::slice::from_ref(&proxy_url), None)
        .await
        .unwrap();

    let q = wallet.mint_quote(&fed_id, 50_000).await.unwrap();
    let (_v, dep_hash) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
    fix_http
        .rpc
        .credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 50_000)]);
    fix_http.rpc.mine_empty_blocks(3);
    fix_http.engine.tick_l1_sync().unwrap();

    *fault.lock().unwrap() = Some(ProxyFault::MutateEmptyLeafIndices("/v1/mint/xsl".into()));
    let err = wallet.mint(&fed_id, &q.quote_id).await.unwrap_err();
    assert!(
        matches!(err, WalletError::InvalidResponse(_)),
        "malicious empty leaf_indices MUST return typed WalletError::InvalidResponse (zero panic), got {err:?}"
    );

    let _ = proxy_shutdown.send(true);
    let _ = shutdown_tx.send(true);

    // --- 8b. Anti-zombie sweep with first Hot Pool UTXO < sweep_fee + DUST_FLOOR ---
    // Construct a fresh federation whose earliest Hot Pool UTXO (sorted first by outpoint) is
    // strictly 5_100 grains (< est_fee + 5_000 DUST_FLOOR), followed by a 100_000 UTXO and a
    // 50_000 unreserved UTXO for anti-zombie top-up!
    let mut cold_seeds = Vec::new();
    let mut hot_seeds = Vec::new();
    let mut descriptors = Vec::new();
    let mut signers = Vec::new();
    for i in 0u8..4 {
        let bft = GuardianBftKeypair::from_seed(i, &[91u8.wrapping_add(i + 1); 32]);
        let cold_seed = [91u8.wrapping_add(i + 20); 64];
        let hot_seed = [91u8.wrapping_add(i + 60); 64];
        descriptors.push(GuardianDescriptor {
            guardian_id: i,
            name: format!("g{i}"),
            url: format!("http://127.0.0.1:0/g{i}"),
            mldsa65_pk: bft.public_key.to_vec(),
            cold_master_pk: derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0),
            hot_master_pk: derive_multisig_pubkey(&hot_seed, HOT_POOL_ACCOUNT, 0),
        });
        signers.push(bft);
        cold_seeds.push(cold_seed);
        hot_seeds.push(hot_seed);
    }
    let quorum = GuardianQuorum::new(3, &descriptors, signers).unwrap();
    let mut vault_keys =
        VaultKeyManager::from_seeds_for_setup(Network::Devnet, 3, &cold_seeds, hot_seeds, 16)
            .unwrap();
    let hot0 = vault_keys
        .derive_address(VaultTier::HotPayoutPool, 0)
        .unwrap();

    let mut cfg =
        FederationConfig::default_for_network(Network::Devnet, 3, descriptors, 1_800_000_000);
    cfg.fees.min_melt_fee_reserve_grains = 5_000;

    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    // Block 1 -> tiny 5_100-grain UTXO (guaranteed first by outpoint sort, < sweep_fee + 5_000!)
    rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0.addr_hash, 5_100)]);
    // Block 2 -> 100_000-grain UTXO (combined with 5_100 to fund the 60_000 melt batch)
    rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0.addr_hash, 100_000)]);
    // Block 3 -> 50_000-grain unreserved UTXO (available to top up the anti-zombie sweep!)
    rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0.addr_hash, 50_000)]);
    rpc.mine_empty_blocks(3);

    let engine = Arc::new(
        FederationEngine::new(
            cfg,
            quorum,
            vault_keys,
            FedStorage::in_memory().unwrap(),
            rpc.clone(),
            TestDigestStarkVerifier,
        )
        .unwrap(),
    );
    engine.tick_l1_sync().unwrap();
    let fix_az = EngineFixture {
        fed_id: engine.federation_id(),
        engine,
        rpc,
    };

    // Mint a 65_000-grain note (note: its deposit goes to hot_addr, adding another UTXO at higher height).
    let note = mint_note(&fix_az, 65_000, BEARER_LOCK_HASH, 91);
    let dest_hash = [0xDD; 32];
    let dest_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &dest_hash);
    let mq = fix_az
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: dest_addr,
            amount_grains: 60_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let anchor = fix_az.engine.merkle_root(0).unwrap().anchor_root;
    let bind = compute_melt_bind_digest(
        "req_az_small_first",
        &mq.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &dest_hash,
        60_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let stmt = SwapMeltStatement {
        federation_id: fix_az.fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: anchor,
        nullifiers: vec![note.nf],
        out_commitments: vec![],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 65_000,
        fee: 0,
        bind_digest: bind,
    };
    fix_az
        .engine
        .melt(MeltRequest {
            request_id: "req_az_small_first".into(),
            quote_id: mq.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: anchor,
            nullifiers: vec![note.nf],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bind,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .unwrap();

    let batch_rep = fix_az.engine.tick_melt_batch().unwrap();
    let batch_txid = batch_rep.l1_txid.expect("melt batch should broadcast");
    assert!(fix_az.rpc.evict_from_mempool(&batch_txid));

    let now = fix_az.engine.info().unwrap().epoch_timestamp;
    fix_az
        .engine
        .set_consensus_timestamp_for_test(now + 90_000)
        .unwrap();

    // Anti-zombie sweep MUST top up the tiny 5_100 first input with the unreserved 50_000 UTXO!
    let inv_rep = fix_az.engine.tick_l1_sync().unwrap();
    assert_eq!(inv_rep.batches_invalidating, 1);

    // Confirm the topped-up anti-zombie sweep -> clean Refunded (Path A, zero stranding)!
    fix_az.rpc.mine_mempool_block();
    fix_az.rpc.mine_empty_blocks(1);
    let ref_rep = fix_az.engine.tick_l1_sync().unwrap();
    assert_eq!(ref_rep.batches_refunded, 1);
    assert_eq!(
        fix_az.engine.get_melt_quote(&mq.quote_id).unwrap().state,
        MeltState::Refunded
    );
}

// ---------------------------------------------------------------------------
// 9. v0.2 True Multi-Server Single-Key Distributed BFT E2E:
//    4 separate guardian servers (`init_guardian_dir` + `assemble_federation_dir`,
//    each holding strictly 1 Hot SQIsign + 1 ML-DSA-65 key), real `Wallet` + real
//    `scruple-cash-zk` STARK prover, 3-of-4 deposit consensus, send/receive,
//    kill Guardian #1 -> automatic wallet + view-change failover -> 3-of-4 SQIsign
//    `TxAuth::Multisig` melt payout & confirmation -> restart Guardian #1 catch-up
//    via `/internal/v1/bft/log` -> Alice 24-word BIP-39 restore!
// ---------------------------------------------------------------------------

#[tokio::test]
async fn distributed_four_server_single_key_bft_real_wallet_stark_failover_and_restore() {
    let network = Network::Testnet;
    let root = tempfile::tempdir().unwrap();

    // 1. Bind 4 public + 4 dedicated peer listeners on distinct localhost ports.
    let mut public_listeners = Vec::with_capacity(4);
    let mut peer_listeners = Vec::with_capacity(4);
    let mut public_urls = Vec::with_capacity(4);
    let mut peer_urls = Vec::with_capacity(4);
    for _ in 0..4usize {
        let pub_l = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let peer_l = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        public_urls.push(format!("http://{}", pub_l.local_addr().unwrap()));
        peer_urls.push(format!("http://{}", peer_l.local_addr().unwrap()));
        public_listeners.push(pub_l);
        peer_listeners.push(peer_l);
    }

    // 2. Run `init_guardian_dir` independently x 4 (each server generates ONLY its own keys).
    let mut guardian_dirs: Vec<PathBuf> = Vec::with_capacity(4);
    let mut bundle_paths: Vec<PathBuf> = Vec::with_capacity(4);
    for idx in 0..4usize {
        let gid = (idx + 1) as u8;
        let gdir = root.path().join(format!("guardian-{gid}"));
        let pub_out = root.path().join(format!("guardian-{gid}.pub.json"));
        let init_out = init_guardian_dir(
            &gdir,
            &pub_out,
            InitGuardianParams {
                network,
                guardian_id: gid,
                name: format!("guardian-{gid}"),
                api_url: public_urls[idx].clone(),
                peer_url: peer_urls[idx].clone(),
                cold_hd_count: 16,
                hot_hd_count: 16,
                force: false,
            },
        )
        .unwrap();
        assert_eq!(init_out.guardian_id, gid);
        // Cold SQIsign seed MUST NEVER touch local_guardian_key.json or the public bundle!
        let local_key_txt = std::fs::read_to_string(gdir.join(LOCAL_GUARDIAN_KEY_FILE)).unwrap();
        assert!(!local_key_txt.contains(&init_out.cold_master_seed_once_hex));
        let pub_txt = std::fs::read_to_string(&pub_out).unwrap();
        assert!(!pub_txt.contains(&init_out.cold_master_seed_once_hex));

        guardian_dirs.push(gdir);
        bundle_paths.push(pub_out);
    }

    // 3. Run `assemble_federation_dir` x 4 (3-of-4 BFT quorum) -> identical federation_id & vaults!
    let mut assembled = Vec::with_capacity(4);
    for (idx, gdir) in guardian_dirs.iter().enumerate() {
        let out = assemble_federation_dir(
            gdir,
            &bundle_paths,
            AssembleFederationParams {
                network,
                threshold: 3,
                hot_pool_cap_grains: 50_000_000_000,
                hot_hourly_rate_limit_grains: 5_000_000_000,
                hot_daily_rate_limit_grains: 25_000_000_000,
                force: false,
            },
        )
        .unwrap();
        assert_eq!(out.local_guardian_id, (idx + 1) as u8);
        assert_eq!(out.guardians_total, 4);
        assert_eq!(out.threshold, 3);
        assembled.push(out);
    }
    for out in &assembled[1..] {
        assert_eq!(out.federation_id, assembled[0].federation_id);
        assert_eq!(out.cold_vault_address, assembled[0].cold_vault_address);
        assert_eq!(out.hot_pool_address, assembled[0].hot_pool_address);
    }

    // 4. Shared MockScrupleL1Rpc simulating Scruple Testnet (standard_confirmations = 6).
    //    Seed the canonical 3-of-4 Hot Payout Pool address 0 with 5,000,000 confirmed grains.
    let rpc = MockScrupleL1Rpc::new(network);
    let (_hot_ver, hot0_hash) =
        parse_bech32m_for_network(&assembled[0].hot_pool_address, network).unwrap();
    rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0_hash, 5_000_000)]);
    rpc.mine_empty_blocks(6);

    // 5. Boot 4 live single-key Axum guardian servers (each with its own redb + ScrupleCashZkVerifier).
    struct LiveDistributedGuardian {
        guardian_id: u8,
        data_dir: PathBuf,
        engine: Arc<FederationEngine<MockScrupleL1Rpc, ScrupleCashZkVerifier>>,
        driver: Arc<DistributedBftDriver<MockScrupleL1Rpc, ScrupleCashZkVerifier>>,
        shutdown_tx: watch::Sender<bool>,
        pub_handle: tokio::task::JoinHandle<()>,
        peer_handle: tokio::task::JoinHandle<()>,
    }

    let mut nodes: Vec<LiveDistributedGuardian> = Vec::with_capacity(4);
    for (idx, gdir) in guardian_dirs.iter().enumerate() {
        let gid = (idx + 1) as u8;
        let loaded = load_federation_auto(gdir, rpc.clone(), Some(network), None).unwrap();
        assert!(loaded.distributed);
        assert_eq!(loaded.peer_urls.len(), 4);
        assert!(loaded.engine.quorum().is_distributed_single_key());
        assert_eq!(loaded.engine.quorum().local_guardian_id(), Some(gid));

        let engine = Arc::new(loaded.engine);
        engine.sync_vault_utxos_from_l1().unwrap();

        let driver = Arc::new(
            DistributedBftDriver::new(
                Arc::clone(&engine),
                loaded.peer_urls,
                Some(Duration::from_secs(5)),
            )
            .unwrap()
            .with_leader_inactivity_timeout(Duration::from_millis(50)),
        );
        let state = ApiState::new(
            Arc::clone(&engine),
            ApiConfig {
                rate_limit: RateLimitConfig::permissive(),
                ..ApiConfig::default()
            },
        )
        .with_bft_driver(Arc::clone(&driver));

        let public_router = build_router(state);
        let peer_router = build_peer_router(Arc::clone(&driver));

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let pub_l = public_listeners.remove(0);
        let peer_l = peer_listeners.remove(0);
        let rx_pub = shutdown_rx.clone();
        let rx_peer = shutdown_rx;
        let pub_handle = tokio::spawn(async move {
            let _ = serve_listener(pub_l, public_router, rx_pub).await;
        });
        let peer_handle = tokio::spawn(async move {
            let _ = serve_listener(peer_l, peer_router, rx_peer).await;
        });

        nodes.push(LiveDistributedGuardian {
            guardian_id: gid,
            data_dir: gdir.clone(),
            engine,
            driver,
            shutdown_tx,
            pub_handle,
            peer_handle,
        });
    }

    let fed_id = nodes[0].engine.federation_id();
    for node in &nodes[1..] {
        assert_eq!(node.engine.federation_id(), fed_id);
    }

    // 6. Alice & Bob (real `Wallet` + real `scruple-cash-zk` STARK prover) join with all 4 URLs.
    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let (mut alice, alice_mnemonic) = Wallet::init(
        alice_dir.path(),
        network,
        Some("dist-bft-argon2id-pass".into()),
        Some(10_000_000),
    )
    .unwrap();
    let alice_joined = alice.join_federation(&public_urls, None).await.unwrap();
    assert_eq!(alice_joined.federation_id, fed_id);

    let (mut bob, _) = Wallet::init(bob_dir.path(), network, None, Some(10_000_000)).unwrap();
    let bob_joined = bob.join_federation(&public_urls, None).await.unwrap();
    assert_eq!(bob_joined.federation_id, fed_id);

    async fn live_leader_idx(nodes: &[LiveDistributedGuardian]) -> usize {
        for _ in 0..4 {
            for n in nodes {
                let _ = n.driver.sync_from_peers().await;
            }
            for (idx, n) in nodes.iter().enumerate() {
                if n.driver.is_current_leader().await {
                    return idx;
                }
            }
            // Expected leader is offline (killed Guardian #1): trigger watchdog view-change.
            tokio::time::sleep(Duration::from_millis(75)).await;
            for n in nodes {
                if n.driver.check_leader_watchdog().await.unwrap_or(false) {
                    break;
                }
            }
        }
        panic!("no live guardian became BFT leader after view-change");
    }

    // 7. Alice mint_quote -> L1 deposit -> 3-of-4 distributed deposit consensus -> real Mint.
    let mint_q = alice.mint_quote(&fed_id, 200_000).await.unwrap();
    let (_dep_ver, dep_hash) = parse_bech32m_for_network(&mint_q.address, network).unwrap();
    rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 200_000)]);
    rpc.mine_empty_blocks(6); // Testnet standard_confirmations = 6

    let dep_leader = live_leader_idx(&nodes).await;
    let dep_rep = nodes[dep_leader]
        .driver
        .tick_distributed_deposits()
        .await
        .unwrap();
    assert_eq!(dep_rep.quotes_confirmed, 1);

    let (minted_note, mint_resp) = alice.mint(&fed_id, &mint_q.quote_id).await.unwrap();
    assert_eq!(minted_note.amount, 200_000);
    assert!(mint_resp.guardian_sigs.len() >= 3);
    assert_eq!(alice.balance_for_federation(&fed_id), 200_000);

    // All 4 single-key guardians MUST converge to identical anchor_root & leaf_count == 1!
    let expected_mint_root = nodes[0].engine.merkle_root(0).unwrap();
    assert_eq!(expected_mint_root.leaf_count, 1);
    assert!(expected_mint_root.guardian_sigs.len() >= 3);
    for node in &nodes[1..] {
        let r = node.engine.merkle_root(0).unwrap();
        assert_eq!(r.anchor_root, expected_mint_root.anchor_root);
        assert_eq!(r.leaf_count, 1);
        assert!(r.guardian_sigs.len() >= 3);
    }

    // 8. Alice `send` (real STARK) & Bob `receive` (mandatory swap-on-receipt real STARK).
    let sent = alice
        .send(&fed_id, 80_000, "v02-distributed-bft-payment")
        .await
        .unwrap();
    assert_eq!(alice.balance_for_federation(&fed_id), 119_999);

    let (bob_note, rx_resp) = bob.receive(&sent.token).await.unwrap();
    assert_eq!(bob_note.amount, 79_999);
    assert!(rx_resp.guardian_sigs.len() >= 3);
    assert_eq!(bob.balance_for_federation(&fed_id), 79_999);

    // Verify all 4 guardians match bit-for-bit before crashing Guardian #1.
    let pre_crash_root = nodes[0].engine.merkle_root(0).unwrap();
    assert_eq!(pre_crash_root.leaf_count, 4);
    for node in &nodes[1..] {
        let r = node.engine.merkle_root(0).unwrap();
        assert_eq!(r.anchor_root, pre_crash_root.anchor_root);
        assert_eq!(r.leaf_count, 4);
    }

    // 9. KILL Guardian #1's HTTP servers (public + peer) and release its redb lock!
    let g1 = nodes.remove(0);
    assert_eq!(g1.guardian_id, 1);
    let g1_dir = g1.data_dir.clone();
    let g1_seq_before_kill = g1.engine.bft_replica_state().unwrap().current_epoch_seq;
    let _ = g1.shutdown_tx.send(true);
    drop(g1.driver);
    drop(g1.engine);
    let _ = g1.pub_handle.await;
    let _ = g1.peer_handle.await;

    // 10. While Guardian #1 is offline:
    //     - Alice's wallet fails over past dead Guardian #1 cleanly (`sync_note_states`).
    //     - Bob's wallet fails over past dead Guardian #1 and runs a real-STARK `melt` to L1.
    //     - Surviving 3 guardians (G2, G3, G4) view-change past G1, collect 3-of-4 single-key
    //       SQIsign partial signatures, assemble + broadcast a real `TxAuth::Multisig` L1 tx,
    //       and confirm it at Testnet `standard_confirmations = 6`!
    assert_eq!(alice.sync_note_states(&fed_id).await.unwrap(), 0);
    assert_eq!(alice.balance_for_federation(&fed_id), 119_999);

    for node in &nodes {
        node.engine.sync_vault_utxos_from_l1().unwrap();
    }

    let l1_dest_hash: Hash32 = [0x5A; 32];
    let l1_dest = format_address_bech32m(network, ADDR_VERSION_SQISIGN_L1, &l1_dest_hash);
    let melt_sub = bob
        .melt(&fed_id, &l1_dest, 50_000, MeltSpeed::Batched, false)
        .await
        .unwrap();
    assert_eq!(melt_sub.response.state, MeltState::Pending);
    assert_eq!(melt_sub.change_grains, 24_999);

    let mut batches_proposed = 0usize;
    let mut batches_broadcast = 0usize;
    for _ in 0..4 {
        let melt_leader = live_leader_idx(&nodes).await;
        let rep = nodes[melt_leader]
            .driver
            .tick_distributed_melts()
            .await
            .unwrap();
        batches_proposed += rep.batches_proposed;
        batches_broadcast += rep.batches_broadcast;
        if rep.batches_proposed == 0 && rep.batches_broadcast == 0 {
            break;
        }
    }
    assert_eq!(batches_proposed, 1);
    assert_eq!(batches_broadcast, 1);

    // Mine the broadcast 3-of-4 SQIsign multisig payout tx and reach 6 Testnet confirmations!
    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(6);

    let conf_leader = live_leader_idx(&nodes).await;
    let confirmed_batches = nodes[conf_leader]
        .driver
        .tick_distributed_l1_confirmations()
        .await
        .unwrap();
    assert_eq!(confirmed_batches, 1);

    // Verify L1 recipient received exact 50,000 grains from the 3-of-4 SQIsign multisig tx!
    let l1_utxos = rpc.utxos(&[l1_dest_hash]).unwrap();
    assert_eq!(l1_utxos.len(), 1);
    assert_eq!(l1_utxos[0].utxo.output.amount, 50_000);

    // Bob polls melt via surviving guardians -> Confirmed + 24,999 held change credited!
    let polled_melt = bob
        .poll_melt(&fed_id, &melt_sub.quote.quote_id)
        .await
        .unwrap();
    assert_eq!(polled_melt.state, MeltState::Confirmed);
    assert_eq!(bob.balance_for_federation(&fed_id), 24_999);

    // Surviving Guardians #2–#4 all converged to exact same post-melt state (leaf_count == 5).
    let target_root = nodes[0].engine.merkle_root(0).unwrap();
    let target_replica = nodes[0].engine.bft_replica_state().unwrap();
    assert_eq!(target_root.leaf_count, 5);
    assert!(target_replica.current_epoch_seq > g1_seq_before_kill);
    for node in &nodes[1..] {
        let r = node.engine.merkle_root(0).unwrap();
        let st = node.engine.bft_replica_state().unwrap();
        assert_eq!(r.anchor_root, target_root.anchor_root);
        assert_eq!(r.leaf_count, target_root.leaf_count);
        assert_eq!(st.current_epoch_seq, target_replica.current_epoch_seq);
        assert_eq!(st.last_epoch_hash, target_replica.last_epoch_hash);
    }

    // 11. RESTART Guardian #1 from its persisted redb + local_guardian_key.json -> `sync_from_peers()`!
    let restarted = load_federation_auto(&g1_dir, rpc.clone(), Some(network), None).unwrap();
    assert!(restarted.distributed);
    assert_eq!(restarted.engine.quorum().local_guardian_id(), Some(1));
    let g1_engine = Arc::new(restarted.engine);
    let g1_driver = Arc::new(
        DistributedBftDriver::new(
            Arc::clone(&g1_engine),
            restarted.peer_urls,
            Some(Duration::from_secs(5)),
        )
        .unwrap(),
    );
    assert_eq!(
        g1_engine.bft_replica_state().unwrap().current_epoch_seq,
        g1_seq_before_kill,
        "restarted Guardian #1 should begin behind at its pre-crash epoch_seq"
    );

    let replayed = g1_driver.sync_from_peers().await.unwrap();
    assert!(
        replayed >= 5,
        "expected >= 5 missed BFT epochs replayed (melt quote, melt, propose batch, mark broadcast, confirm), got {replayed}"
    );

    // Assert Guardian #1 matches Guardians #2–#4 BIT-FOR-BIT on merkle_root(0), leaf_count, epoch_seq & hash!
    let g1_root = g1_engine.merkle_root(0).unwrap();
    let g1_state = g1_engine.bft_replica_state().unwrap();
    assert_eq!(g1_root.anchor_root, target_root.anchor_root);
    assert_eq!(g1_root.leaf_count, target_root.leaf_count);
    assert!(g1_root.guardian_sigs.len() >= 3);
    assert_eq!(g1_state.current_epoch_seq, target_replica.current_epoch_seq);
    assert_eq!(g1_state.last_epoch_hash, target_replica.last_epoch_hash);

    // 12. Expose restarted Guardian #1's public HTTP endpoint & verify Alice's 24-word BIP-39
    //     `restore_from_mnemonic` recovers her exact unspent 119,999 balance from the federation!
    let g1_pub_l = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let g1_restarted_url = format!("http://{}", g1_pub_l.local_addr().unwrap());
    let (g1_tx, g1_rx) = watch::channel(false);
    let g1_state_api = ApiState::new(
        Arc::clone(&g1_engine),
        ApiConfig {
            rate_limit: RateLimitConfig::permissive(),
            ..ApiConfig::default()
        },
    )
    .with_bft_driver(Arc::clone(&g1_driver));
    let g1_router = build_router(g1_state_api);
    let g1_pub_handle = tokio::spawn(async move {
        let _ = serve_listener(g1_pub_l, g1_router, g1_rx).await;
    });

    let restored_dir = tempfile::tempdir().unwrap();
    let (restored_alice, summaries) = Wallet::restore_from_mnemonic(
        restored_dir.path(),
        network,
        &alice_mnemonic,
        None,
        std::slice::from_ref(&g1_restarted_url),
        Some(64),
    )
    .await
    .unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].unspent_notes_restored, 1);
    assert_eq!(restored_alice.balance_for_federation(&fed_id), 119_999);

    let _ = g1_tx.send(true);
    let _ = g1_pub_handle.await;
    for node in nodes {
        let _ = node.shutdown_tx.send(true);
        let _ = node.pub_handle.await;
        let _ = node.peer_handle.await;
    }
}

#[tokio::test]
async fn pentest_wallet_pending_receive_409_reconciles_onchain_note_and_melt_breakdown() {
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let cold_seed = [0x51u8; 64];
    let hot_seed = [0x61u8; 64];
    let mut cfg = FederationConfig::default_for_network(
        Network::Devnet,
        1,
        vec![GuardianDescriptor {
            guardian_id: 0,
            name: "g0".into(),
            url: "http://127.0.0.1".into(),
            mldsa65_pk: GuardianBftKeypair::from_seed(0, &[0x41; 32])
                .public_key
                .to_vec(),
            cold_master_pk: scruple_cash_core::derive_multisig_pubkey(
                &cold_seed,
                scruple_mint_fed::COLD_VAULT_ACCOUNT,
                0,
            ),
            hot_master_pk: scruple_cash_core::derive_multisig_pubkey(
                &hot_seed,
                scruple_mint_fed::HOT_POOL_ACCOUNT,
                0,
            ),
        }],
        1_800_000_000,
    );
    cfg.custody_mode = scruple_cash_core::CustodyMode::SingleNodeDev;
    cfg.fees.min_melt_fee_reserve_grains = 5_000;
    let kp0 = GuardianBftKeypair::from_seed(0, &[0x41; 32]);
    let quorum = GuardianQuorum::new(1, &cfg.guardians, vec![kp0]).unwrap();
    let vault_keys =
        VaultKeyManager::from_seeds_for_setup(Network::Devnet, 1, &[cold_seed], vec![hot_seed], 8)
            .unwrap();
    let engine = Arc::new(
        FederationEngine::new(
            cfg,
            quorum,
            vault_keys,
            FedStorage::in_memory().unwrap(),
            rpc.clone(),
            ScrupleCashZkVerifier,
        )
        .unwrap(),
    );
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = watch::channel(false);
    let router = build_router(ApiState::new(
        Arc::clone(&engine),
        ApiConfig {
            rate_limit: RateLimitConfig::permissive(),
            ..ApiConfig::default()
        },
    ));
    let handle = tokio::spawn(async move {
        let _ = serve_listener(listener, router, rx).await;
    });

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let (mut alice, _) =
        Wallet::init(alice_dir.path(), Network::Devnet, None, Some(10_000_000)).unwrap();
    let (mut bob, _) =
        Wallet::init(bob_dir.path(), Network::Devnet, None, Some(10_000_000)).unwrap();

    let info = alice
        .join_federation(std::slice::from_ref(&base_url), None)
        .await
        .unwrap();
    let fed_id = info.federation_id;
    bob.join_federation(std::slice::from_ref(&base_url), None)
        .await
        .unwrap();

    // Fund Alice with 1,000,000 grains and send 500,000 grains to Bob.
    let mq = alice.mint_quote(&fed_id, 1_000_000).await.unwrap();
    let (_, dep_hash) = parse_bech32m_for_network(&mq.address, Network::Devnet).unwrap();
    rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 1_000_000)]);
    rpc.mine_empty_blocks(3);
    engine.tick_l1_sync().unwrap();
    alice.mint(&fed_id, &mq.quote_id).await.unwrap();
    let sent = alice.send(&fed_id, 500_000, "for bob").await.unwrap();

    // Bob receives the token normally on-chain (counter 0 -> 499,999 grains), then simulate the
    // exact pen-test #5 corruption state: Bob's local `notes` is empty and `pending_receives` has
    // a conflicting `hd_counter = 1, request_id = "conflicting_rx"` for the same token!
    let (bob_note, _) = bob.receive(&sent.token).await.unwrap();
    assert_eq!(bob_note.amount, 499_999);

    let decoded = TokenV1::decode_string(&sent.token).unwrap();
    let in_cm = compute_commitment(
        &fed_id,
        decoded.notes[0].tree_id,
        decoded.notes[0].amount,
        &BEARER_LOCK_HASH,
        &compute_note_id(&decoded.notes[0].secret),
    )
    .unwrap();
    let in_nf = compute_nullifier(
        &fed_id,
        decoded.notes[0].tree_id,
        &in_cm,
        &decoded.notes[0].secret,
    );
    let rx_key = format!(
        "{}:{}:{}",
        hex::encode(fed_id),
        decoded.notes[0].tree_id,
        hex::encode(in_nf)
    );
    let conflicting_counter = bob.data_mut().counters.allocate_next(&fed_id, 0).unwrap();
    bob.data_mut().notes.clear();
    bob.data_mut().pending_receives.insert(
        rx_key.clone(),
        PendingReceiveRecord {
            out_tree_id: 0,
            hd_counter: conflicting_counter,
            request_id: "conflicting_rx_req".into(),
            token_str: sent.token.clone(),
            fee_grains: 1,
            out_amount: 499_999,
            out_commitments: Vec::new(),
            bind_digest: None,
            recovery_hints: Vec::new(),
            mode: scruple_cash_wallet::PendingReceiveMode::Plain,
        },
    );
    assert_eq!(bob.balance_for_federation(&fed_id), 0);

    // Direct receive() fails with 409 idempotency conflict; recover_pending() MUST reconcile via
    // quorum checkstate + /v1/restore, recover the 499,999-grain note, and clear pending_receives!
    let rec_summary = bob.recover_pending().await.unwrap();
    assert!(
        rec_summary.errors.is_empty(),
        "recover_pending must reconcile 409 conflict cleanly without errors, got: {:?}",
        rec_summary.errors
    );
    assert!(bob.data().pending_receives.is_empty());
    assert_eq!(
        bob.balance_for_federation(&fed_id),
        499_999,
        "#5: recover_pending must recover the unspent 499,999-grain note onto Bob's balance"
    );

    // #6 verification: Batched melt of 5,000 grains with 5,000 fee reserve burns exactly 10,000
    // (leaving 489,999 change), and exposes `melt_amount_grains` + `fee_reserve_grains` explicitly!
    let dest = scruple_cash_core::format_address_bech32m(
        Network::Devnet,
        scruple_cash_core::ADDR_VERSION_SQISIGN_L1,
        &[0x91; 32],
    );
    let melt_sub = bob
        .melt(&fed_id, &dest, 5_000, MeltSpeed::Batched, false)
        .await
        .unwrap();
    assert_eq!(melt_sub.quote.fee_reserve_grains, 5_000);
    assert_eq!(melt_sub.fee_reserve_grains, 5_000);
    assert_eq!(melt_sub.melt_amount_grains, 10_000);
    assert_eq!(melt_sub.change_grains, 489_999);

    let _ = tx.send(true);
    let _ = handle.await;
}

/// Pen-test Round 2 wallet regressions:
/// - #3: `mint`, `mint_wait`, and `recover_pending` follow `additional_quote_ids` on top-ups
/// - #4: `send` rejects `amount <= swap_fee` (prevents stranding 1-grain dust tokens)
/// - #5: Re-receiving an already-received token on the same wallet returns idempotent `Ok`
/// - #6: Cloned-wallet concurrent-melt loser clears stale `pending_melt` cleanly
#[tokio::test]
async fn pentest_round2_wallet_regressions() {
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let cold_seed = [0x53u8; 64];
    let hot_seed = [0x63u8; 64];
    let kp0 = GuardianBftKeypair::from_seed(0, &[0x43; 32]);
    let mut cfg = FederationConfig::default_for_network(
        Network::Devnet,
        1,
        vec![GuardianDescriptor {
            guardian_id: 0,
            name: "g0".into(),
            url: "http://127.0.0.1".into(),
            mldsa65_pk: kp0.public_key.to_vec(),
            cold_master_pk: scruple_cash_core::derive_multisig_pubkey(
                &cold_seed,
                scruple_mint_fed::COLD_VAULT_ACCOUNT,
                0,
            ),
            hot_master_pk: scruple_cash_core::derive_multisig_pubkey(
                &hot_seed,
                scruple_mint_fed::HOT_POOL_ACCOUNT,
                0,
            ),
        }],
        1_800_000_000,
    );
    cfg.custody_mode = scruple_cash_core::CustodyMode::SingleNodeDev;
    cfg.fees.swap_fee_grains = 1;
    cfg.fees.min_melt_fee_reserve_grains = 5_000;
    let quorum = GuardianQuorum::new(1, &cfg.guardians, vec![kp0]).unwrap();
    let mut vault_keys =
        VaultKeyManager::from_seeds_for_setup(Network::Devnet, 1, &[cold_seed], vec![hot_seed], 8)
            .unwrap();
    let hot0 = vault_keys
        .derive_address(scruple_mint_fed::VaultTier::HotPayoutPool, 0)
        .unwrap();
    rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0.addr_hash, 5_000_000)]);
    rpc.mine_empty_blocks(3);

    let engine = Arc::new(
        FederationEngine::new(
            cfg,
            quorum,
            vault_keys,
            FedStorage::in_memory().unwrap(),
            rpc.clone(),
            ScrupleCashZkVerifier,
        )
        .unwrap(),
    );
    engine.tick_l1_sync().unwrap();

    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = watch::channel(false);
    let router = build_router(ApiState::new(
        Arc::clone(&engine),
        ApiConfig {
            rate_limit: RateLimitConfig::permissive(),
            ..ApiConfig::default()
        },
    ));
    let handle = tokio::spawn(async move {
        let _ = serve_listener(listener, router, rx).await;
    });

    let tmp = tempfile::tempdir().unwrap();
    let alice_dir = tmp.path().join("alice");
    let bob_dir = tmp.path().join("bob");
    let bob_clone_dir = tmp.path().join("bob_clone");

    let (mut alice, _) = Wallet::init(&alice_dir, Network::Devnet, None, Some(10_000_000)).unwrap();
    let (mut bob, _) = Wallet::init(&bob_dir, Network::Devnet, None, Some(10_000_000)).unwrap();

    let fed_info = alice
        .join_federation(std::slice::from_ref(&base_url), None)
        .await
        .unwrap();
    let fed_id = fed_info.federation_id;
    bob.join_federation(std::slice::from_ref(&base_url), None)
        .await
        .unwrap();

    // 1. Mint initial 200,000-grain quote on Alice.
    let q = alice.mint_quote(&fed_id, 200_000).await.unwrap();
    let (_v, dep_hash) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
    rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 200_000)]);
    rpc.mine_empty_blocks(3);
    engine.tick_l1_sync().unwrap();
    let (note0, _) = alice.mint(&fed_id, &q.quote_id).await.unwrap();
    assert_eq!(note0.amount, 200_000);
    assert_eq!(alice.balance_for_federation(&fed_id), 200_000);

    // --- #3a: Top-up to already-ISSUED primary quote -> `mint_wait` follows `additional_quote_ids` ---
    rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 50_000)]);
    rpc.mine_empty_blocks(3);
    engine.tick_l1_sync().unwrap();
    let (topup_note1, _) = alice
        .mint_wait(
            &fed_id,
            &q.quote_id,
            Duration::from_millis(50),
            Duration::from_secs(3),
        )
        .await
        .expect("#3: mint_wait on ISSUED primary quote must follow PAID supplemental quote");
    assert_eq!(topup_note1.amount, 50_000);
    assert_eq!(alice.balance_for_federation(&fed_id), 250_000);

    // --- #3b: Second top-up -> `recover_pending` automatically discovers & mints supplemental quote ---
    rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 25_000)]);
    rpc.mine_empty_blocks(3);
    engine.tick_l1_sync().unwrap();
    let rec_topup = alice.recover_pending().await.unwrap();
    assert!(
        rec_topup.errors.is_empty(),
        "recover_pending top-up errors: {:?}",
        rec_topup.errors
    );
    assert_eq!(
        rec_topup.recovered_mints.len(),
        1,
        "#3: recover_pending must auto-mint supplemental quote from recent_issued_mint_quotes"
    );
    assert_eq!(alice.balance_for_federation(&fed_id), 275_000);

    // --- #4: Sender MUST reject amount <= swap_fee (1 grain), while 2 grains succeeds ---
    let err_dust = alice.send(&fed_id, 1, "dust").await.unwrap_err();
    assert!(
        matches!(err_dust, WalletError::InvalidArgument(ref m) if m.contains("swap fee")),
        "#4: sending 1 grain (<= swap_fee=1) must fail with InvalidArgument, got {err_dust:?}"
    );
    let sent2 = alice.send(&fed_id, 2, "min-ok").await.unwrap();
    let (bob_note_1, _) = bob.receive(&sent2.token).await.unwrap();
    assert_eq!(bob_note_1.amount, 1);

    // --- #5: Re-receiving the exact same token on Bob returns idempotent Ok (no 409, no counter burn) ---
    let counter_before = bob.data().counters.peek(&fed_id, 0);
    let (replay_note, replay_swap) = bob
        .receive(&sent2.token)
        .await
        .expect("#5: replaying already-received token to same wallet must succeed idempotently");
    assert_eq!(replay_note.id, bob_note_1.id);
    assert_eq!(replay_note.amount, 1);
    assert_eq!(replay_swap.leaf_indices, vec![bob_note_1.leaf_index]);
    assert_eq!(
        bob.data().counters.peek(&fed_id, 0),
        counter_before,
        "#5: idempotent token replay must not burn an HD counter"
    );
    assert_eq!(bob.balance_for_federation(&fed_id), 1);

    // --- #6: Cloned-wallet concurrent-melt loser clears stale `pending_melt` cleanly ---
    // Send 50,000 grains from Alice to Bob, then clone Bob's wallet directory on disk!
    let sent_big = alice.send(&fed_id, 50_001, "for-melt").await.unwrap();
    bob.receive(&sent_big.token).await.unwrap();
    assert_eq!(bob.balance_for_federation(&fed_id), 50_001);

    std::fs::create_dir_all(&bob_clone_dir).unwrap();
    std::fs::copy(
        bob_dir.join("wallet.json"),
        bob_clone_dir.join("wallet.json"),
    )
    .unwrap();
    let mut bob_clone = Wallet::open(&bob_clone_dir, Network::Devnet, None).unwrap();

    let dest = scruple_cash_core::format_address_bech32m(
        Network::Devnet,
        scruple_cash_core::ADDR_VERSION_SQISIGN_L1,
        &[0x92; 32],
    );
    // Bob (winner) melts 10,000 (+ 5,000 fee_reserve = 15,000) using the 50,000-grain note.
    let winner_sub = bob
        .melt(&fed_id, &dest, 10_000, MeltSpeed::Batched, false)
        .await
        .unwrap();
    assert_eq!(winner_sub.melt_amount_grains, 15_000);

    // Bob's clone tries to melt the same note while winner's melt is still `Pending` -> gets 409!
    let loser_err = bob_clone
        .melt(&fed_id, &dest, 10_000, MeltSpeed::Batched, false)
        .await
        .unwrap_err();
    assert!(
        matches!(loser_err, WalletError::Api { status: 409, .. }),
        "concurrent clone melt must fail with 409, got {loser_err:?}"
    );
    assert_eq!(bob_clone.data().pending_melts.len(), 1);

    // Confirm winner's melt on L1 so the shared input nullifier transitions Pending -> Spent!
    let batch_rep = engine.tick_melt_batch().unwrap();
    assert!(
        batch_rep.l1_txid.is_some(),
        "winner melt batch must broadcast"
    );
    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(3);
    engine.tick_l1_sync().unwrap(); // confirm batch
    let winner_polled = bob
        .poll_melt(&fed_id, &winner_sub.quote.quote_id)
        .await
        .unwrap();
    assert_eq!(winner_polled.state, scruple_cash_core::MeltState::Confirmed);

    // Now Bob's clone runs `recover_pending()` -> MUST clear stale PendingMeltRecord & set pending_melt_grains == 0!
    let loser_rec = bob_clone.recover_pending().await.unwrap();
    assert!(
        loser_rec.errors.is_empty(),
        "#6: recover_pending on concurrent-melt loser must clear without errors, got: {:?}",
        loser_rec.errors
    );
    assert!(
        bob_clone.data().pending_melts.is_empty(),
        "#6: stale pending_melts entry must be cleared"
    );
    let clone_bals = bob_clone.balances();
    let fed_hex = hex::encode(fed_id);
    let clone_fed_bal = clone_bals
        .iter()
        .find(|b| b.federation_id == fed_hex)
        .unwrap();
    assert_eq!(
        clone_fed_bal.pending_melt_grains, 0,
        "#6: stale pending_melt_grains must drop to 0"
    );

    // --- #7: `recover_pending()` mints BOTH fresh `PAID` primary and its auto-split supplementals,
    //     and `mint()` skips bogus/404 entries in `additional_quote_ids` without aborting ---
    let q_auto = alice.mint_quote(&fed_id, 60_000).await.unwrap();
    let (_v2, dep_hash2) = parse_bech32m_for_network(&q_auto.address, Network::Devnet).unwrap();
    rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash2, 60_000)]);
    rpc.mine_empty_blocks(3);
    engine.tick_l1_sync().unwrap();
    let bal_before_auto = alice.balance_for_federation(&fed_id);
    let rec_primary = alice.recover_pending().await.unwrap();
    assert!(
        rec_primary.errors.is_empty(),
        "recover_pending on fresh Paid primary errors: {:?}",
        rec_primary.errors
    );
    assert_eq!(rec_primary.recovered_mints, vec![q_auto.quote_id.clone()]);
    assert_eq!(
        alice.balance_for_federation(&fed_id),
        bal_before_auto + 60_000,
        "recover_pending must mint fresh Paid primary quotes"
    );

    // --- #8: Mixed Spent + Pending inputs on conflicted unsubmitted melt MUST NOT orphan note ---
    // Give a fresh wallet `charlie` exactly two notes (25,000 + 25,000), clone it, spend note A
    // to Confirmed (`Spent`) and lock note B in an unconfirmed melt (`Pending`). Then clone
    // attempts a multi-input melt spanning both notes -> 409 -> `recover_pending` MUST retain
    // `PendingMeltRecord` until note B resolves, then clear cleanly with zero orphaned notes!
    let charlie_dir = tmp.path().join("charlie");
    let charlie_clone_dir = tmp.path().join("charlie_clone");
    let (mut charlie, _) =
        Wallet::init(&charlie_dir, Network::Devnet, None, Some(10_000_000)).unwrap();
    charlie
        .join_federation(std::slice::from_ref(&base_url), None)
        .await
        .unwrap();
    let sent_a = alice.send(&fed_id, 25_001, "mixed-a").await.unwrap();
    let sent_b = alice.send(&fed_id, 25_001, "mixed-b").await.unwrap();
    charlie.receive(&sent_a.token).await.unwrap();
    charlie.receive(&sent_b.token).await.unwrap();

    std::fs::create_dir_all(&charlie_clone_dir).unwrap();
    std::fs::copy(
        charlie_dir.join("wallet.json"),
        charlie_clone_dir.join("wallet.json"),
    )
    .unwrap();
    let mut charlie_clone = Wallet::open(&charlie_clone_dir, Network::Devnet, None).unwrap();

    // Winner Charlie locks note A in batch 1 (Broadcast, still `Pending`) and note B in an
    // unbatched melt (also `Pending`), so `charlie_clone`'s `sync_note_states` still sees both
    // notes before hitting 409 on the multi-input melt!
    let win_a = charlie
        .melt(&fed_id, &dest, 15_000, MeltSpeed::Batched, false)
        .await
        .unwrap();
    let batch_a = engine.tick_melt_batch().unwrap();
    assert!(batch_a.l1_txid.is_some());

    let win_b = charlie
        .melt(&fed_id, &dest, 15_000, MeltSpeed::Batched, false)
        .await
        .unwrap();

    // Clone tries to melt 35,000 (+ 5,000 fee_reserve = 40,000), requiring BOTH 25,000 notes -> 409!
    let mixed_err = charlie_clone
        .melt(&fed_id, &dest, 35_000, MeltSpeed::Batched, false)
        .await
        .unwrap_err();
    assert!(
        matches!(mixed_err, WalletError::Api { status: 409, .. }),
        "expected 409 Conflict on multi-input clone melt, got {mixed_err:?}"
    );
    assert_eq!(charlie_clone.data().pending_melts.len(), 1);

    // Confirm ONLY batch 1 (`win_a`): note A is now `Spent` while note B is STILL `Pending`!
    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(3);
    engine.tick_l1_sync().unwrap();
    assert_eq!(
        charlie
            .poll_melt(&fed_id, &win_a.quote.quote_id)
            .await
            .unwrap()
            .state,
        scruple_cash_core::MeltState::Confirmed
    );

    // Calling recover_pending while note A is `Spent` and note B is still `Pending` MUST retain
    // `PendingMeltRecord` so note B is NEVER orphaned in `PendingMelt`!
    let _ = charlie_clone.recover_pending().await.unwrap();
    assert_eq!(
        charlie_clone.data().pending_melts.len(),
        1,
        "recover_pending must retain PendingMeltRecord until every input resolves from Pending"
    );

    // Once win_b confirms on L1, note B transitions Pending -> Spent and recover_pending clears!
    let _ = engine.tick_melt_batch().unwrap();
    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(3);
    engine.tick_l1_sync().unwrap();
    assert_eq!(
        charlie
            .poll_melt(&fed_id, &win_b.quote.quote_id)
            .await
            .unwrap()
            .state,
        scruple_cash_core::MeltState::Confirmed
    );

    let final_rec = charlie_clone.recover_pending().await.unwrap();
    assert!(
        final_rec.errors.is_empty(),
        "recover_pending after all inputs resolved must succeed cleanly, got {:?}",
        final_rec.errors
    );
    assert!(charlie_clone.data().pending_melts.is_empty());
    assert!(
        charlie_clone.data().notes.iter().all(|n| !matches!(
            n.state,
            scruple_cash_wallet::WalletNoteState::PendingMelt { .. }
        )),
        "zero notes may remain orphaned in PendingMelt after reconciliation"
    );

    let _ = tx.send(true);
    let _ = handle.await;
}
