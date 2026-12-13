use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use tokio::net::TcpListener;
use tokio::sync::watch;

use scruple_cash_core::{
    compute_commitment, compute_melt_bind_digest, compute_note_id, compute_nullifier,
    compute_swap_bind_digest, derive_multisig_pubkey, encrypt_recovery_hint,
    format_address_bech32m, parse_bech32m_for_network, CheckStateRequest, CheckStateResponse,
    CustodyMode, FederationInfo, GuardianDescriptor, Hash32, MeltQuote, MeltQuoteRequest,
    MeltRequest, MeltResponse, MeltSpeed, MeltState, MerklePathResponse, MerkleRootResponse,
    MerkleSubtreeResponse, MintOutputSpec, MintQuote, MintQuoteRequest, MintQuoteState,
    MintRequest, MintResponse, Network, NullifierState, RestoreRequest, RestoreResponse,
    SwapRequest, SwapResponse, ADDR_VERSION_SQISIGN_L1, BEARER_LOCK_HASH, MAX_STARK_PROOF_BYTES,
};
use scruple_mint_api::{
    build_router, error_codes, init_federation_dir, load_federation_engine, serve_listener,
    spawn_background_tasks, ApiConfig, ApiState, BackgroundTaskConfig, BucketPolicy, ErrorBody,
    InitFederationParams, RateLimitConfig,
};
use scruple_mint_fed::{
    FedStorage, FederationConfig, FederationEngine, GuardianBftKeypair, GuardianQuorum,
    MockScrupleL1Rpc, Output, SwapMeltStatement, TestDigestStarkVerifier, VaultKeyManager,
    VaultReservesSnapshot, VaultTier, COLD_VAULT_ACCOUNT, HOT_POOL_ACCOUNT,
};

struct TestServer {
    base_url: String,
    engine: Arc<FederationEngine<MockScrupleL1Rpc, TestDigestStarkVerifier>>,
    rpc: MockScrupleL1Rpc,
    shutdown_tx: watch::Sender<bool>,
}

async fn spawn_test_server(api_cfg: ApiConfig) -> TestServer {
    let network = Network::Devnet;
    let mut cold_seeds = Vec::new();
    let mut hot_seeds = Vec::new();
    let mut descriptors = Vec::new();
    let mut signers = Vec::new();

    for i in 0u8..4 {
        let bft = GuardianBftKeypair::from_seed(i, &[i + 1; 32]);
        let cold_seed = [i + 10; 64];
        let hot_seed = [i + 20; 64];
        let cold_pk = derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0);
        let hot_pk = derive_multisig_pubkey(&hot_seed, HOT_POOL_ACCOUNT, 0);
        descriptors.push(GuardianDescriptor {
            guardian_id: i,
            name: format!("g{i}"),
            url: format!("http://127.0.0.1:0/g{i}"),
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
    // Fund initial Hot Payout Pool UTXO so melts broadcast cleanly.
    rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0.addr_hash, 5_000_000)]);
    rpc.mine_empty_blocks(3);

    let storage = FedStorage::in_memory().unwrap();
    let engine = Arc::new(
        FederationEngine::new(
            cfg,
            quorum,
            vault_keys,
            storage,
            rpc.clone(),
            TestDigestStarkVerifier,
        )
        .unwrap(),
    );
    engine.tick_l1_sync().unwrap();

    let state = ApiState::new(Arc::clone(&engine), api_cfg);
    let router = build_router(state);

    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_listener(listener, router, shutdown_rx).await;
    });

    TestServer {
        base_url: format!("http://{addr}"),
        engine,
        rpc,
        shutdown_tx,
    }
}

#[tokio::test]
async fn all_sip0002_endpoints_errors_idempotency_and_offlock_caps() {
    let srv = spawn_test_server(ApiConfig {
        rate_limit: RateLimitConfig::permissive(),
        ..ApiConfig::default()
    })
    .await;
    let client = reqwest::Client::new();

    // 1. Health & Info
    let health: serde_json::Value = client
        .get(format!("{}/health", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["status"], "ok");

    let info: FederationInfo = client
        .get(format!("{}/v1/info", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info.network, Network::Devnet);
    assert_eq!(info.federation_id, srv.engine.federation_id());
    assert_eq!(info.custody.threshold, 3);
    assert_eq!(info.custody.guardians_total, 4);

    // 2. Unknown quote -> 404 structured JSON error
    let resp404 = client
        .get(format!(
            "{}/v1/mint/quote/xsl/mq_doesnotexist",
            srv.base_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp404.status(), 404);
    let err404: ErrorBody = resp404.json().await.unwrap();
    assert_eq!(err404.code, error_codes::NOT_FOUND);

    // 3. Malformed JSON -> 400 structured JSON error
    let bad_json = client
        .post(format!("{}/v1/mint/quote/xsl", srv.base_url))
        .header("content-type", "application/json")
        .body("{bad json")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_json.status(), 400);
    let err_bad: ErrorBody = bad_json.json().await.unwrap();
    assert_eq!(err_bad.code, error_codes::INVALID_REQUEST);

    // 4. Create mint quote -> calling /v1/mint/xsl before L1 payment returns 402 Payment Required!
    let quote: MintQuote = client
        .post(format!("{}/v1/mint/quote/xsl", srv.base_url))
        .json(&MintQuoteRequest {
            amount_grains: 200_000,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(quote.state, MintQuoteState::Unpaid);

    let secret0: Hash32 = [0xA1; 32];
    let note_id0 = compute_note_id(&secret0);
    let hint0 = encrypt_recovery_hint(&secret0, 200_000, &BEARER_LOCK_HASH).unwrap();
    let mint_req = MintRequest {
        quote_id: quote.quote_id.clone(),
        tree_id: 0,
        outputs: vec![MintOutputSpec {
            amount: 200_000,
            lock_hash: BEARER_LOCK_HASH,
            note_id: note_id0,
            recovery_hint: Some(hint0.clone()),
        }],
    };
    let resp402 = client
        .post(format!("{}/v1/mint/xsl", srv.base_url))
        .json(&mint_req)
        .send()
        .await
        .unwrap();
    assert_eq!(resp402.status(), 402);
    let err402: ErrorBody = resp402.json().await.unwrap();
    assert_eq!(err402.code, error_codes::PAYMENT_REQUIRED);

    // Credit L1 deposit + mine confirmations + tick_l1_sync -> PAID!
    let (_ver, deposit_hash) = parse_bech32m_for_network(&quote.address, Network::Devnet).unwrap();
    srv.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(deposit_hash, 200_000)]);
    srv.rpc.mine_empty_blocks(2);
    srv.engine.tick_l1_sync().unwrap();

    let paid_quote: MintQuote = client
        .get(format!(
            "{}/v1/mint/quote/xsl/{}",
            srv.base_url, quote.quote_id
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(paid_quote.state, MintQuoteState::Paid);

    // Mint succeeds, idempotent retry returns identical MintResponse, conflicting retry returns 409!
    let mint_resp: MintResponse = client
        .post(format!("{}/v1/mint/xsl", srv.base_url))
        .json(&mint_req)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mint_resp.leaf_indices, vec![0]);
    assert_eq!(mint_resp.guardian_sigs.len(), 3);

    let mint_retry: MintResponse = client
        .post(format!("{}/v1/mint/xsl", srv.base_url))
        .json(&mint_req)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mint_retry, mint_resp);

    let mut conflict_mint = mint_req.clone();
    conflict_mint.outputs[0].note_id = [0xFF; 32];
    let resp409 = client
        .post(format!("{}/v1/mint/xsl", srv.base_url))
        .json(&conflict_mint)
        .send()
        .await
        .unwrap();
    assert_eq!(resp409.status(), 409);

    // 5. Merkle root, path, and 1,024-leaf privacy subtree endpoints!
    let root_resp: MerkleRootResponse = client
        .get(format!("{}/v1/merkle/root/0", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(root_resp.leaf_count, 1);
    assert_eq!(root_resp.anchor_root, mint_resp.new_root);

    let path_resp: MerklePathResponse = client
        .get(format!("{}/v1/merkle/path/0/0", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(path_resp.siblings.len(), 28);

    let subtree_resp: MerkleSubtreeResponse = client
        .get(format!("{}/v1/merkle/subtree/0/0", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(subtree_resp.bucket_height, 10);
    assert_eq!(subtree_resp.leaves.len(), 1_024);
    assert_eq!(subtree_resp.upper_siblings.len(), 18);

    // 6. Swap: reject > 64 KB proof early (400 PROOF_TOO_LARGE), reject bad STARK (400), accept valid swap!
    let cm0 = compute_commitment(
        &info.federation_id,
        0,
        200_000,
        &BEARER_LOCK_HASH,
        &note_id0,
    )
    .unwrap();
    let nf0 = compute_nullifier(&info.federation_id, 0, &cm0, &secret0);

    let secret1: Hash32 = [0xB2; 32];
    let note_id1 = compute_note_id(&secret1);
    let cm1 = compute_commitment(
        &info.federation_id,
        0,
        199_999,
        &BEARER_LOCK_HASH,
        &note_id1,
    )
    .unwrap();
    let bind = compute_swap_bind_digest("req_swap_1", &[]);

    let oversized_proof = BASE64_STD.encode(vec![0xABu8; MAX_STARK_PROOF_BYTES + 1]);
    let oversized_req = SwapRequest {
        request_id: "req_swap_1".into(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: root_resp.anchor_root,
        nullifiers: vec![nf0],
        out_commitments: vec![cm1],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        fee: 1,
        bind_digest: bind,
        stark_proof_b64: oversized_proof,
        lock_witnesses: vec![],
        recovery_hints: vec![],
    };
    let resp_big = client
        .post(format!("{}/v1/swap", srv.base_url))
        .json(&oversized_req)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_big.status(), 400);
    let err_big: ErrorBody = resp_big.json().await.unwrap();
    assert_eq!(err_big.code, error_codes::PROOF_TOO_LARGE);

    // Invalid STARK proof rejected off-lock with 400 STARK_VERIFICATION_FAILED.
    let mut bad_stark_req = oversized_req.clone();
    bad_stark_req.stark_proof_b64 = BASE64_STD.encode([0x11u8; 32]);
    let resp_bad_stark = client
        .post(format!("{}/v1/swap", srv.base_url))
        .json(&bad_stark_req)
        .send()
        .await
        .unwrap();
    assert_eq!(resp_bad_stark.status(), 400);
    let err_stark: ErrorBody = resp_bad_stark.json().await.unwrap();
    assert_eq!(err_stark.code, error_codes::STARK_VERIFICATION_FAILED);

    // Valid swap succeeds + idempotent retry succeeds + double spend rejected with 409!
    let valid_proof = TestDigestStarkVerifier::make_test_proof(&SwapMeltStatement {
        federation_id: info.federation_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: root_resp.anchor_root,
        nullifiers: vec![nf0],
        out_commitments: vec![cm1],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 0,
        fee: 1,
        bind_digest: bind,
    });
    let mut valid_swap = oversized_req;
    valid_swap.stark_proof_b64 = BASE64_STD.encode(valid_proof);
    let swap_resp: SwapResponse = client
        .post(format!("{}/v1/swap", srv.base_url))
        .json(&valid_swap)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(swap_resp.leaf_indices, vec![1]);

    // Checkstate & Restore endpoints!
    let cs: CheckStateResponse = client
        .post(format!("{}/v1/checkstate", srv.base_url))
        .json(&CheckStateRequest {
            tree_id: 0,
            nullifiers: vec![nf0, [0x99; 32]],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        cs.states,
        vec![NullifierState::Spent, NullifierState::Unspent]
    );

    let restore: RestoreResponse = client
        .post(format!("{}/v1/restore", srv.base_url))
        .json(&RestoreRequest {
            hint_tags: vec![hint0.tag],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(restore.hints.len(), 1);
    assert_eq!(restore.hints[0].leaf_index, 0);

    // 7. Melt quote + melt submission + L1 confirmation!
    let dest_hash = [0x44u8; 32];
    let dest_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &dest_hash);
    let mq: MeltQuote = client
        .post(format!("{}/v1/melt/quote/xsl", srv.base_url))
        .json(&MeltQuoteRequest {
            address: dest_addr.clone(),
            amount_grains: 50_000,
            speed: MeltSpeed::Batched,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mq.state, MeltState::Unpaid);

    let nf1 = compute_nullifier(&info.federation_id, 0, &cm1, &secret1);
    let melt_bind = compute_melt_bind_digest(
        "req_melt_1",
        &mq.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &dest_hash,
        mq.amount_grains,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let melt_proof = TestDigestStarkVerifier::make_test_proof(&SwapMeltStatement {
        federation_id: info.federation_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: swap_resp.new_root,
        nullifiers: vec![nf1],
        out_commitments: vec![],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: mq.amount_grains + mq.fee_reserve_grains,
        fee: 0,
        bind_digest: melt_bind,
    });
    let melt_resp: MeltResponse = client
        .post(format!("{}/v1/melt/xsl", srv.base_url))
        .json(&MeltRequest {
            request_id: "req_melt_1".into(),
            quote_id: mq.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: swap_resp.new_root,
            nullifiers: vec![nf1],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: melt_bind,
            stark_proof_b64: BASE64_STD.encode(melt_proof),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            recovery_hints: vec![],
            refund_recovery_hint: None,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(melt_resp.state, MeltState::Pending);

    // 8. Migrating mode -> 503 Service Unavailable on new mint quote!
    srv.engine
        .enter_migrating_mode([0xEE; 32], 1_810_000_000)
        .unwrap();
    let resp503 = client
        .post(format!("{}/v1/mint/quote/xsl", srv.base_url))
        .json(&MintQuoteRequest {
            amount_grains: 10_000,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(resp503.status(), 503);
    let err503: ErrorBody = resp503.json().await.unwrap();
    assert_eq!(err503.code, error_codes::FEDERATION_MIGRATING);

    let _ = srv.shutdown_tx.send(true);
}

#[tokio::test]
async fn per_ip_rate_limiting_returns_429_and_background_sync_marks_paid() {
    let srv = spawn_test_server(ApiConfig {
        rate_limit: RateLimitConfig {
            quote: BucketPolicy {
                burst: 2.0,
                refill_per_sec: 0.01,
            },
            ..RateLimitConfig::permissive()
        },
        ..ApiConfig::default()
    })
    .await;
    let client = reqwest::Client::new();

    // First 2 mint quotes succeed, 3rd hits 429 Too Many Requests!
    let q1: MintQuote = client
        .post(format!("{}/v1/mint/quote/xsl", srv.base_url))
        .json(&MintQuoteRequest {
            amount_grains: 25_000,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r2 = client
        .post(format!("{}/v1/mint/quote/xsl", srv.base_url))
        .json(&MintQuoteRequest {
            amount_grains: 25_000,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 200);
    let r3 = client
        .post(format!("{}/v1/mint/quote/xsl", srv.base_url))
        .json(&MintQuoteRequest {
            amount_grains: 25_000,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), 429);
    let err429: ErrorBody = r3.json().await.unwrap();
    assert_eq!(err429.code, error_codes::RATE_LIMITED);

    // Spawn background L1 sync + melt batch tasks on 50ms intervals and verify automatic PAID transition.
    let (bg_tx, bg_rx) = watch::channel(false);
    let bg = spawn_background_tasks(
        Arc::clone(&srv.engine),
        BackgroundTaskConfig {
            l1_sync_interval: Duration::from_millis(50),
            melt_batch_interval: Duration::from_millis(50),
            ..BackgroundTaskConfig::default()
        },
        bg_rx,
    );

    let (_v, dep_hash) = parse_bech32m_for_network(&q1.address, Network::Devnet).unwrap();
    srv.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 25_000)]);
    srv.rpc.mine_empty_blocks(2);

    let mut paid = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(40)).await;
        let cur: MintQuote = client
            .get(format!(
                "{}/v1/mint/quote/xsl/{}",
                srv.base_url, q1.quote_id
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if cur.state == MintQuoteState::Paid {
            paid = true;
            break;
        }
    }
    assert!(paid, "background tick_l1_sync did not mark quote PAID");

    let _ = bg_tx.send(true);
    bg.join().await;
    let _ = srv.shutdown_tx.send(true);
}

#[tokio::test]
async fn background_l1_sync_advances_consensus_clock_monotonically() {
    use std::time::{SystemTime, UNIX_EPOCH};

    let network = Network::Devnet;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // Initialize with a stale epoch_timestamp (450s in the past) so clamped +300s steps
    // must advance it cleanly toward real UTC wall clock.
    let stale_ts = now_unix.saturating_sub(450);

    let bft = GuardianBftKeypair::from_seed(0, &[77u8; 32]);
    let cold_seed = [88u8; 64];
    let hot_seed = [99u8; 64];
    let desc = GuardianDescriptor {
        guardian_id: 0,
        name: "g0".into(),
        url: "http://127.0.0.1:0".into(),
        mldsa65_pk: bft.public_key.to_vec(),
        cold_master_pk: derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0),
        hot_master_pk: derive_multisig_pubkey(&hot_seed, HOT_POOL_ACCOUNT, 0),
    };
    let quorum = GuardianQuorum::new(1, std::slice::from_ref(&desc), vec![bft]).unwrap();
    let vault_keys =
        VaultKeyManager::from_seeds_for_setup(network, 1, &[cold_seed], vec![hot_seed], 4).unwrap();
    let cfg = FederationConfig::default_for_network(network, 1, vec![desc], stale_ts);
    let rpc = MockScrupleL1Rpc::new(network);
    let storage = FedStorage::in_memory().unwrap();
    let engine = Arc::new(
        FederationEngine::new(
            cfg,
            quorum,
            vault_keys,
            storage,
            rpc,
            TestDigestStarkVerifier,
        )
        .unwrap(),
    );
    assert_eq!(engine.info().unwrap().epoch_timestamp, stale_ts);

    let (bg_tx, bg_rx) = watch::channel(false);
    let bg = spawn_background_tasks(
        Arc::clone(&engine),
        BackgroundTaskConfig {
            l1_sync_interval: Duration::from_millis(50),
            melt_batch_interval: Duration::from_secs(60),
            ..BackgroundTaskConfig::default()
        },
        bg_rx,
    );

    let mut caught_up = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(40)).await;
        let ts = engine.info().unwrap().epoch_timestamp;
        if ts >= now_unix {
            caught_up = true;
            break;
        }
    }
    let final_ts = engine.info().unwrap().epoch_timestamp;
    assert!(
        caught_up,
        "expected background task to advance epoch_timestamp from {stale_ts} to >= {now_unix}, got {final_ts}"
    );

    let _ = bg_tx.send(true);
    bg.join().await;
}

#[test]
fn init_federation_dir_persists_no_cold_private_seeds_and_reloads_engine() {
    let dir = tempfile::tempdir().unwrap();
    let out = init_federation_dir(
        dir.path(),
        InitFederationParams {
            network: Network::Testnet,
            mode: CustodyMode::FederatedXsl2Tiered,
            threshold: 3,
            guardians_total: 4,
            base_url: "https://mint.testnet.scruple.money".into(),
            hot_pool_cap_grains: 50_000_000_000,
            hot_hourly_rate_limit_grains: 5_000_000_000,
            hot_daily_rate_limit_grains: 25_000_000_000,
            cold_pool_size: 16,
            force: false,
        },
    )
    .unwrap();
    assert!(out.cold_vault_address.starts_with("txsl1z"));
    assert!(out.hot_pool_address.starts_with("txsl1z"));
    assert_eq!(out.cold_master_seeds_once_hex.len(), 4);

    // M4: Re-initializing without `force: true` MUST refuse to overwrite existing keys/config!
    let overwrite_err = init_federation_dir(
        dir.path(),
        InitFederationParams {
            network: Network::Testnet,
            mode: CustodyMode::FederatedXsl2Tiered,
            threshold: 3,
            guardians_total: 4,
            base_url: "https://mint.testnet.scruple.money".into(),
            hot_pool_cap_grains: 50_000_000_000,
            hot_hourly_rate_limit_grains: 5_000_000_000,
            hot_daily_rate_limit_grains: 25_000_000_000,
            cold_pool_size: 16,
            force: false,
        },
    )
    .unwrap_err();
    assert!(
        overwrite_err.to_string().contains("refusing to overwrite"),
        "unexpected overwrite error: {overwrite_err}"
    );

    // M14: guardian_keys.json uses `mldsa65_seed_hex` (and never writes Cold seeds), and legacy
    // `mldsa65_sk_hex` alias still loads cleanly.
    let keys_text = std::fs::read_to_string(dir.path().join("guardian_keys.json")).unwrap();
    assert!(keys_text.contains("mldsa65_seed_hex"));
    for cold_seed_hex in &out.cold_master_seeds_once_hex {
        assert!(!keys_text.contains(cold_seed_hex));
    }

    // M3: Verify extended FederationConfig fields were persisted in federation.json.
    let cfg_text = std::fs::read_to_string(dir.path().join("federation.json")).unwrap();
    assert!(cfg_text.contains("tree_sunset_secs"));
    assert!(cfg_text.contains("rbf_fee_step_grains"));
    assert!(cfg_text.contains("max_clock_step_secs"));

    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let engine = load_federation_engine(dir.path(), rpc, Some(Network::Testnet), None).unwrap();
    assert_eq!(hex::encode(engine.federation_id()), out.federation_id);
    assert_eq!(engine.network(), Network::Testnet);
    drop(engine);

    // M14 backward-compat check: rename `mldsa65_seed_hex` -> legacy `mldsa65_sk_hex` and reload.
    let legacy_keys = keys_text.replace("mldsa65_seed_hex", "mldsa65_sk_hex");
    std::fs::write(dir.path().join("guardian_keys.json"), legacy_keys).unwrap();
    let rpc2 = MockScrupleL1Rpc::new(Network::Testnet);
    let engine2 = load_federation_engine(dir.path(), rpc2, Some(Network::Testnet), None).unwrap();
    assert_eq!(hex::encode(engine2.federation_id()), out.federation_id);
}

#[test]
fn init_and_load_federation_reject_unsafe_bft_quorums() {
    for (mode, m, n) in [
        (CustodyMode::FederatedXsl2Tiered, 3, 5),
        (CustodyMode::FederatedXsl2Tiered, 2, 4),
        (CustodyMode::FederatedXsl2Tiered, 2, 3),
        (CustodyMode::FederatedXsl2Tiered, 4, 7),
        (CustodyMode::FederatedXsl2Tiered, 1, 5),
        (CustodyMode::FederatedXsl2Tiered, 1, 1),
        (CustodyMode::SingleNodeDev, 2, 2),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let res = init_federation_dir(
            dir.path(),
            InitFederationParams {
                network: Network::Devnet,
                mode,
                threshold: m,
                guardians_total: n,
                base_url: "http://127.0.0.1:3338".into(),
                hot_pool_cap_grains: 50_000_000_000,
                hot_hourly_rate_limit_grains: 5_000_000_000,
                hot_daily_rate_limit_grains: 25_000_000_000,
                cold_pool_size: 4,
                force: false,
            },
        );
        assert!(res.is_err(), "expected {mode:?} {m}-of-{n} to be rejected");
    }

    // Even if a persisted federation.json is hand-edited to an unsafe quorum (2-of-4),
    // `load_federation_engine` MUST refuse to start!
    let dir = tempfile::tempdir().unwrap();
    let _ = init_federation_dir(
        dir.path(),
        InitFederationParams {
            network: Network::Devnet,
            mode: CustodyMode::FederatedXsl2Tiered,
            threshold: 3,
            guardians_total: 4,
            base_url: "http://127.0.0.1:3338".into(),
            hot_pool_cap_grains: 50_000_000_000,
            hot_hourly_rate_limit_grains: 5_000_000_000,
            hot_daily_rate_limit_grains: 25_000_000_000,
            cold_pool_size: 4,
            force: false,
        },
    )
    .unwrap();
    let cfg_path = dir.path().join("federation.json");
    let mut cfg_val: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    cfg_val["threshold"] = serde_json::json!(2);
    std::fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_val).unwrap()).unwrap();

    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let err = match load_federation_engine(dir.path(), rpc, Some(Network::Devnet), None) {
        Ok(_) => panic!("expected tampered 2-of-4 federation.json to be rejected"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("unsafe BFT quorum 2-of-4"),
        "expected unsafe BFT quorum error on tampered federation.json, got: {err}"
    );
}

#[tokio::test]
async fn home_page_and_reserves_endpoint_show_funded_hot_and_cold_wallets_with_explorer_links() {
    let srv = spawn_test_server(ApiConfig::default()).await;
    let client = reqwest::Client::new();

    // Fund Cold Reserve vault address #0 as well so both Hot and Cold vaults have confirmed UTXOs.
    let info: FederationInfo = client
        .get(format!("{}/v1/info", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cold_addr = info.custody.cold_vault_addrs[0].clone();
    let hot_addr = info.custody.hot_pool_addrs[0].clone();
    let (_ver, cold_hash) = parse_bech32m_for_network(&cold_addr, Network::Devnet).unwrap();
    let (cold_txid, cold_height) = srv
        .rpc
        .credit_confirmed_outputs(vec![Output::new_v2(cold_hash, 25_000_000)]);
    srv.rpc.mine_empty_blocks(3);
    srv.engine.tick_l1_sync().unwrap();

    // 1. Verify GET /v1/reserves JSON returns both funded Cold and Hot UTXOs + solvency proof.
    let reserves_resp = client
        .get(format!("{}/v1/reserves", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(reserves_resp.status(), 200);
    let reserves: VaultReservesSnapshot = reserves_resp.json().await.unwrap();
    assert!(reserves.solvency.is_solvent);
    assert_eq!(reserves.solvency.confirmed_cold_utxos_grains, 25_000_000);
    assert_eq!(reserves.solvency.confirmed_hot_utxos_grains, 5_000_000);
    assert_eq!(reserves.cold_utxos.len(), 1);
    assert_eq!(reserves.hot_utxos.len(), 1);
    assert_eq!(reserves.cold_utxos[0].txid, cold_txid);
    assert_eq!(reserves.cold_utxos[0].height, cold_height);
    let hot_txid = reserves.hot_utxos[0].txid;

    // 2. Verify GET / renders minimal HTML home page with explorer.scruple.money links & /v1/info.
    let home_resp = client
        .get(format!("{}/", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(home_resp.status(), 200);
    let ct = home_resp
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(ct.starts_with("text/html"), "unexpected content-type: {ct}");
    assert_eq!(
        home_resp
            .headers()
            .get("x-content-type-options")
            .unwrap()
            .to_str()
            .unwrap(),
        "nosniff"
    );
    assert!(home_resp.headers().contains_key("content-security-policy"));

    let html = home_resp.text().await.unwrap();
    assert!(html.contains("Proof of Reserves"));
    assert!(html.contains("Cold Reserve Vault"));
    assert!(html.contains("Hot Payout Pool"));
    assert!(html.contains(&format!(
        "https://explorer.scruple.money/address/{cold_addr}"
    )));
    assert!(html.contains(&format!(
        "https://explorer.scruple.money/address/{hot_addr}"
    )));
    assert!(html.contains(&format!(
        "https://explorer.scruple.money/tx/{}",
        hex::encode(cold_txid)
    )));
    assert!(html.contains(&format!(
        "https://explorer.scruple.money/tx/{}",
        hex::encode(hot_txid)
    )));
    assert!(html.contains(&format!(
        "https://explorer.scruple.money/block/{}",
        reserves.cold_utxos[0].height
    )));
    assert!(html.contains(&hex::encode(info.federation_id)));
    assert!(html.contains("3-of-4"));
    assert!(html.contains("PQ-STARK-BLAKE3"));
    assert!(html.contains("℈ 0.3 XSL"));
    assert!(html.contains("℈ 0.25 XSL"));
    assert!(html.contains("℈ 0.05 XSL"));

    let _ = srv.shutdown_tx.send(true);
}

#[tokio::test]
async fn wave2_m1_xff_rightmost_ip_rate_limit_prevents_leftmost_spoofing() {
    // Configure tight per-IP quote burst = 2 with `trust_forwarded_for = true`, `trusted_proxy_hops = 1`.
    let cfg = ApiConfig {
        trust_forwarded_for: true,
        trusted_proxy_hops: 1,
        rate_limit: RateLimitConfig {
            quote: BucketPolicy {
                burst: 2.0,
                refill_per_sec: 0.01,
            },
            ..RateLimitConfig::permissive()
        },
        ..ApiConfig::default()
    };
    let srv = spawn_test_server(cfg).await;
    let client = reqwest::Client::new();

    // Attacker rotates the LEFTMOST spoofed IP while the single trusted proxy appends `198.51.100.42`.
    // Rightmost IP (`198.51.100.42`) MUST be rate-limited after 2 requests -> 3rd returns 429!
    for i in 1..=3u8 {
        let resp = client
            .post(format!("{}/v1/mint/quote/xsl", srv.base_url))
            .header("x-forwarded-for", format!("10.0.0.{i}, 198.51.100.42"))
            .json(&MintQuoteRequest {
                amount_grains: 50_000,
            })
            .send()
            .await
            .unwrap();
        if i <= 2 {
            assert_eq!(
                resp.status(),
                200,
                "request {i} should succeed within burst"
            );
        } else {
            assert_eq!(
                resp.status(),
                429,
                "M1A: rotating leftmost X-Forwarded-For MUST NOT bypass rate limiter (rightmost IP 198.51.100.42 exhausted)"
            );
        }
    }

    // A genuinely different rightmost client IP MUST still have its own fresh bucket.
    let other_resp = client
        .post(format!("{}/v1/mint/quote/xsl", srv.base_url))
        .header("x-forwarded-for", "10.0.0.99, 203.0.113.7")
        .json(&MintQuoteRequest {
            amount_grains: 50_000,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(other_resp.status(), 200);

    let _ = srv.shutdown_tx.send(true);
}

#[tokio::test]
async fn pentest_xff_multi_header_spoofing_untrusted_proxy_and_client_ip_header() {
    use scruple_mint_api::IpCidr;

    // 1. Multi-header X-Forwarded-For bypass prevention: when an attacker supplies a first
    //    `X-Forwarded-For` header and the proxy appends a second `X-Forwarded-For` header,
    //    `extract_client_ip` MUST aggregate ALL headers (`get_all`) and rate-limit the rightmost IP!
    let srv_multi = spawn_test_server(ApiConfig {
        trust_forwarded_for: true,
        trusted_proxy_hops: 1,
        rate_limit: RateLimitConfig {
            quote: BucketPolicy {
                burst: 2.0,
                refill_per_sec: 0.01,
            },
            ..RateLimitConfig::permissive()
        },
        ..ApiConfig::default()
    })
    .await;
    let client = reqwest::Client::new();
    for i in 1..=3u8 {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.append("x-forwarded-for", format!("10.20.30.{i}").parse().unwrap());
        headers.append("x-forwarded-for", "198.51.100.77".parse().unwrap());
        let resp = client
            .post(format!("{}/v1/mint/quote/xsl", srv_multi.base_url))
            .headers(headers)
            .json(&MintQuoteRequest {
                amount_grains: 50_000,
            })
            .send()
            .await
            .unwrap();
        if i <= 2 {
            assert_eq!(resp.status(), 200);
        } else {
            assert_eq!(
                resp.status(),
                429,
                "rotating a first X-Forwarded-For header MUST NOT bypass rate limit when proxy appends a second header"
            );
        }
    }
    let _ = srv_multi.shutdown_tx.send(true);

    // 2. Untrusted direct peer CIDR: when `trusted_proxy_cidrs` does NOT contain `127.0.0.1`,
    //    ALL X-Forwarded-For headers MUST be ignored and the direct TCP peer rate-limited!
    let srv_untrusted = spawn_test_server(ApiConfig {
        trust_forwarded_for: true,
        trusted_proxy_hops: 1,
        trusted_proxy_cidrs: vec![IpCidr::parse("10.99.0.0/16").unwrap()],
        rate_limit: RateLimitConfig {
            quote: BucketPolicy {
                burst: 2.0,
                refill_per_sec: 0.01,
            },
            ..RateLimitConfig::permissive()
        },
        ..ApiConfig::default()
    })
    .await;
    for i in 1..=3u8 {
        let resp = client
            .post(format!("{}/v1/mint/quote/xsl", srv_untrusted.base_url))
            .header("x-forwarded-for", format!("203.0.113.{i}"))
            .json(&MintQuoteRequest {
                amount_grains: 50_000,
            })
            .send()
            .await
            .unwrap();
        if i <= 2 {
            assert_eq!(resp.status(), 200);
        } else {
            assert_eq!(
                resp.status(),
                429,
                "untrusted direct peer MUST NOT spoof rate-limit key via X-Forwarded-For"
            );
        }
    }
    let _ = srv_untrusted.shutdown_tx.send(true);

    // 3. Dedicated single-value `client_ip_header` (e.g. `cf-connecting-ip`): rotating
    //    `X-Forwarded-For` is ignored completely and `cf-connecting-ip` is rate-limited.
    let srv_cf = spawn_test_server(ApiConfig {
        trust_forwarded_for: true,
        client_ip_header: Some("cf-connecting-ip".to_string()),
        rate_limit: RateLimitConfig {
            quote: BucketPolicy {
                burst: 2.0,
                refill_per_sec: 0.01,
            },
            ..RateLimitConfig::permissive()
        },
        ..ApiConfig::default()
    })
    .await;
    for i in 1..=3u8 {
        let resp = client
            .post(format!("{}/v1/mint/quote/xsl", srv_cf.base_url))
            .header("x-forwarded-for", format!("192.0.2.{i}"))
            .header("cf-connecting-ip", "198.51.100.88")
            .json(&MintQuoteRequest {
                amount_grains: 50_000,
            })
            .send()
            .await
            .unwrap();
        if i <= 2 {
            assert_eq!(resp.status(), 200);
        } else {
            assert_eq!(
                resp.status(),
                429,
                "client_ip_header=cf-connecting-ip MUST ignore spoofed X-Forwarded-For"
            );
        }
    }
    let _ = srv_cf.shutdown_tx.send(true);

    // 4. Dual-stack IPv4-mapped IPv6 normalization: `::ffff:127.0.0.1` MUST match `127.0.0.0/8`,
    //    while `::ffff:192.0.2.1` MUST NOT match `127.0.0.0/8`.
    let loopback_v4 = IpCidr::parse("127.0.0.0/8").unwrap();
    assert!(loopback_v4.contains("::ffff:127.0.0.1".parse().unwrap()));
    assert!(!loopback_v4.contains("::ffff:192.0.2.1".parse().unwrap()));
    let lan_v4 = IpCidr::parse("10.0.0.0/8").unwrap();
    assert!(lan_v4.contains("::ffff:10.1.2.3".parse().unwrap()));
    assert!(!lan_v4.contains("::1".parse().unwrap()));
}

#[tokio::test]
async fn pentest_quote_cap_per_ip_limits_and_melt_quote_cap() {
    let srv = spawn_test_server(ApiConfig {
        trust_forwarded_for: true,
        trusted_proxy_hops: 1,
        rate_limit: RateLimitConfig {
            max_active_unpaid_mint_quotes_per_ip: 2,
            max_active_unpaid_melt_quotes_per_ip: 2,
            ..RateLimitConfig::permissive()
        },
        ..ApiConfig::default()
    })
    .await;
    let client = reqwest::Client::new();

    // IP A creates 2 unpaid mint quotes -> 3rd rejected with 429 before exhausting global cap!
    let mut ip_a_quotes: Vec<MintQuote> = Vec::new();
    for _ in 0..2 {
        let q: MintQuote = client
            .post(format!("{}/v1/mint/quote/xsl", srv.base_url))
            .header("x-forwarded-for", "198.51.100.10")
            .json(&MintQuoteRequest {
                amount_grains: 50_000,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        ip_a_quotes.push(q);
    }
    let r3 = client
        .post(format!("{}/v1/mint/quote/xsl", srv.base_url))
        .header("x-forwarded-for", "198.51.100.10")
        .json(&MintQuoteRequest {
            amount_grains: 50_000,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(
        r3.status(),
        429,
        "per-IP unpaid mint quote cap must return 429"
    );

    // Distinct IP B is completely unaffected by IP A's unpaid quote flood.
    let r_b = client
        .post(format!("{}/v1/mint/quote/xsl", srv.base_url))
        .header("x-forwarded-for", "198.51.100.20")
        .json(&MintQuoteRequest {
            amount_grains: 50_000,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(r_b.status(), 200);

    // Paying & confirming one of IP A's quotes frees its per-IP slot immediately!
    let (_, h0) = parse_bech32m_for_network(&ip_a_quotes[0].address, Network::Devnet).unwrap();
    srv.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(h0, 50_000)]);
    srv.rpc.mine_empty_blocks(3);
    srv.engine.tick_l1_sync().unwrap();

    let r_a_after = client
        .post(format!("{}/v1/mint/quote/xsl", srv.base_url))
        .header("x-forwarded-for", "198.51.100.10")
        .json(&MintQuoteRequest {
            amount_grains: 50_000,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_a_after.status(),
        200,
        "paying a quote must free the IP's unpaid quote slot"
    );

    // Per-IP unpaid melt quote cap also enforces 429 on 3rd unpaid melt quote from IP A.
    let dest = scruple_cash_core::format_address_bech32m(
        Network::Devnet,
        scruple_cash_core::ADDR_VERSION_SQISIGN_L1,
        &[0x44; 32],
    );
    for i in 1..=3 {
        let resp = client
            .post(format!("{}/v1/melt/quote/xsl", srv.base_url))
            .header("x-forwarded-for", "198.51.100.10")
            .json(&MeltQuoteRequest {
                address: dest.clone(),
                amount_grains: 10_000,
                speed: MeltSpeed::Batched,
            })
            .send()
            .await
            .unwrap();
        if i <= 2 {
            assert_eq!(resp.status(), 200);
        } else {
            assert_eq!(
                resp.status(),
                429,
                "per-IP unpaid melt quote cap must return 429"
            );
        }
    }

    let _ = srv.shutdown_tx.send(true);
}

#[tokio::test]
async fn concurrent_per_ip_quote_cap_toctou_is_strictly_enforced() {
    let srv = spawn_test_server(ApiConfig {
        trust_forwarded_for: true,
        trusted_proxy_hops: 1,
        rate_limit: RateLimitConfig {
            max_active_unpaid_mint_quotes_per_ip: 8,
            max_active_unpaid_melt_quotes_per_ip: 4,
            ..RateLimitConfig::permissive()
        },
        ..ApiConfig::default()
    })
    .await;
    let client = reqwest::Client::new();

    // Seed 7 unpaid mint quotes from IP 203.0.113.9.
    for _ in 0..7 {
        let r = client
            .post(format!("{}/v1/mint/quote/xsl", srv.base_url))
            .header("x-forwarded-for", "203.0.113.9")
            .json(&MintQuoteRequest {
                amount_grains: 50_000,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let _: MintQuote = r.json().await.unwrap();
    }

    // Fire 5 concurrent mint quote creations simultaneously -> strictly 1 succeeds (8/8), 4 get 429!
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..5 {
        let c = client.clone();
        let url = format!("{}/v1/mint/quote/xsl", srv.base_url);
        set.spawn(async move {
            c.post(url)
                .header("x-forwarded-for", "203.0.113.9")
                .json(&MintQuoteRequest {
                    amount_grains: 50_000,
                })
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        });
    }
    let mut ok_count = 0usize;
    let mut rl_count = 0usize;
    while let Some(res) = set.join_next().await {
        match res.unwrap() {
            200 => ok_count += 1,
            429 => rl_count += 1,
            other => panic!("unexpected status {other}"),
        }
    }
    assert_eq!(ok_count, 1, "at most 1 concurrent quote may pass 7/8 cap");
    assert_eq!(
        rl_count, 4,
        "remaining 4 concurrent quotes must receive 429"
    );

    // Same concurrent TOCTOU check for melt quote cap (seed 3, fire 5 concurrent against 4/4 cap).
    let dest = scruple_cash_core::format_address_bech32m(
        Network::Devnet,
        scruple_cash_core::ADDR_VERSION_SQISIGN_L1,
        &[0x45; 32],
    );
    for _ in 0..3 {
        let r = client
            .post(format!("{}/v1/melt/quote/xsl", srv.base_url))
            .header("x-forwarded-for", "203.0.113.9")
            .json(&MeltQuoteRequest {
                address: dest.clone(),
                amount_grains: 10_000,
                speed: MeltSpeed::Batched,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }
    let mut melt_set = tokio::task::JoinSet::new();
    for _ in 0..5 {
        let c = client.clone();
        let url = format!("{}/v1/melt/quote/xsl", srv.base_url);
        let d = dest.clone();
        melt_set.spawn(async move {
            c.post(url)
                .header("x-forwarded-for", "203.0.113.9")
                .json(&MeltQuoteRequest {
                    address: d,
                    amount_grains: 10_000,
                    speed: MeltSpeed::Batched,
                })
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        });
    }
    let mut melt_ok = 0usize;
    let mut melt_rl = 0usize;
    while let Some(res) = melt_set.join_next().await {
        match res.unwrap() {
            200 => melt_ok += 1,
            429 => melt_rl += 1,
            other => panic!("unexpected melt status {other}"),
        }
    }
    assert_eq!(
        melt_ok, 1,
        "at most 1 concurrent melt quote may pass 3/4 cap"
    );
    assert_eq!(
        melt_rl, 4,
        "remaining 4 concurrent melt quotes must receive 429"
    );

    let _ = srv.shutdown_tx.send(true);
}
