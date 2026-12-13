mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use tokio::net::TcpListener;
use tokio::sync::watch;

use common::{
    build_test_melt_request, build_test_swap_request, fund_address_on_rpc, TestHttpClient,
};
use scruple_cash_core::{
    compute_commitment, compute_note_id, compute_nullifier, derive_multisig_pubkey,
    encrypt_recovery_hint, format_address_bech32m, CheckStateRequest, CheckStateResponse,
    CustodyMode, FederationInfo, GuardianDescriptor, Hash32, MeltQuoteRequest, MeltResponse,
    MeltSpeed, MeltState, MerklePathResponse, MerkleRootResponse, MerkleSubtreeResponse,
    MintOutputSpec, MintQuote, MintQuoteRequest, MintQuoteState, MintRequest, MintResponse,
    Network, NullifierState, RestoreRequest, RestoreResponse, SwapResponse,
    ADDR_VERSION_SQISIGN_L1, BEARER_LOCK_HASH, MAX_STARK_PROOF_BYTES,
};
use scruple_mint_api::{
    build_router, error_codes, init_federation_dir, load_federation_engine, serve_listener,
    spawn_background_tasks, ApiConfig, ApiState, BackgroundTaskConfig, BucketPolicy, ErrorBody,
    InitFederationParams, IpCidr, RateLimitConfig,
};
use scruple_mint_fed::{
    FedStorage, FederationConfig, FederationEngine, GuardianBftKeypair, GuardianQuorum,
    MockScrupleL1Rpc, Output, TestDigestStarkVerifier, VaultKeyManager, VaultReservesSnapshot,
    VaultTier, COLD_VAULT_ACCOUNT, HOT_POOL_ACCOUNT,
};

struct TestServer {
    base_url: String,
    engine: Arc<FederationEngine<MockScrupleL1Rpc, TestDigestStarkVerifier>>,
    rpc: MockScrupleL1Rpc,
    shutdown_tx: watch::Sender<bool>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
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

    let router = build_router(ApiState::new(Arc::clone(&engine), api_cfg));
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

fn default_init_params(
    network: Network,
    mode: CustodyMode,
    threshold: u8,
    guardians_total: u8,
    base_url: &str,
    cold_pool_size: u32,
) -> InitFederationParams {
    InitFederationParams {
        network,
        mode,
        threshold,
        guardians_total,
        base_url: base_url.to_string(),
        hot_pool_cap_grains: 50_000_000_000,
        hot_hourly_rate_limit_grains: 5_000_000_000,
        hot_daily_rate_limit_grains: 25_000_000_000,
        cold_pool_size,
        force: false,
    }
}

fn tight_quote_rate_limit() -> RateLimitConfig {
    RateLimitConfig {
        quote: BucketPolicy {
            burst: 2.0,
            refill_per_sec: 0.01,
        },
        ..RateLimitConfig::permissive()
    }
}

async fn assert_quote_burst_2_ok_3rd_429(
    client: &reqwest::Client,
    base_url: &str,
    headers_for: impl Fn(u8) -> reqwest::header::HeaderMap,
    err_msg: &str,
) {
    for i in 1..=3u8 {
        let resp = client
            .post(format!("{base_url}/v1/mint/quote/xsl"))
            .headers(headers_for(i))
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
            assert_eq!(resp.status(), 429, "{err_msg}");
        }
    }
}

async fn run_concurrent_post_burst<B: serde::Serialize + Clone + Send + 'static>(
    client: &reqwest::Client,
    url: String,
    forwarded_ip: &'static str,
    count: usize,
    body: B,
) -> (usize, usize) {
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..count {
        let c = client.clone();
        let u = url.clone();
        let b = body.clone();
        set.spawn(async move {
            c.post(u)
                .header("x-forwarded-for", forwarded_ip)
                .json(&b)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        });
    }
    let (mut ok_count, mut rl_count) = (0usize, 0usize);
    while let Some(res) = set.join_next().await {
        match res.unwrap() {
            200 => ok_count += 1,
            429 => rl_count += 1,
            other => panic!("unexpected status {other}"),
        }
    }
    (ok_count, rl_count)
}

#[tokio::test]
async fn all_sip0002_endpoints_errors_idempotency_and_offlock_caps() {
    let srv = spawn_test_server(ApiConfig {
        rate_limit: RateLimitConfig::permissive(),
        ..ApiConfig::default()
    })
    .await;
    let client = TestHttpClient::new();

    // 1. Health & Info
    let health: serde_json::Value = client.get_json(&format!("{}/health", srv.base_url)).await;
    assert_eq!(health["status"], "ok");

    let info: FederationInfo = client.get_json(&format!("{}/v1/info", srv.base_url)).await;
    assert_eq!(info.network, Network::Devnet);
    assert_eq!(info.federation_id, srv.engine.federation_id());
    assert_eq!(info.custody.threshold, 3);
    assert_eq!(info.custody.guardians_total, 4);

    // 2. Unknown quote -> 404 structured JSON error
    let resp404 = client
        .get_raw(&format!(
            "{}/v1/mint/quote/xsl/mq_doesnotexist",
            srv.base_url
        ))
        .await;
    assert_eq!(resp404.status(), 404);
    assert_eq!(
        resp404.json::<ErrorBody>().await.unwrap().code,
        error_codes::NOT_FOUND
    );

    // 3. Malformed JSON -> 400 structured JSON error
    let bad_json = client
        .inner
        .post(format!("{}/v1/mint/quote/xsl", srv.base_url))
        .header("content-type", "application/json")
        .body("{bad json")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_json.status(), 400);
    assert_eq!(
        bad_json.json::<ErrorBody>().await.unwrap().code,
        error_codes::INVALID_REQUEST
    );

    // 4. Create mint quote -> calling /v1/mint/xsl before L1 payment returns 402 Payment Required!
    let quote = client.create_mint_quote(&srv.base_url, 200_000).await;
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
        .post_raw(&format!("{}/v1/mint/xsl", srv.base_url), &mint_req)
        .await;
    assert_eq!(resp402.status(), 402);
    assert_eq!(
        resp402.json::<ErrorBody>().await.unwrap().code,
        error_codes::PAYMENT_REQUIRED
    );

    // Credit L1 deposit + mine confirmations + tick_l1_sync -> PAID!
    fund_address_on_rpc(&srv.rpc, &quote.address, Network::Devnet, 200_000, 2);
    srv.engine.tick_l1_sync().unwrap();

    let paid_quote = client.get_mint_quote(&srv.base_url, &quote.quote_id).await;
    assert_eq!(paid_quote.state, MintQuoteState::Paid);

    // Mint succeeds, idempotent retry returns identical MintResponse, conflicting retry returns 409!
    let mint_resp: MintResponse = client
        .post_json(&format!("{}/v1/mint/xsl", srv.base_url), &mint_req)
        .await;
    assert_eq!(mint_resp.leaf_indices, vec![0]);
    assert_eq!(mint_resp.guardian_sigs.len(), 3);

    let mint_retry: MintResponse = client
        .post_json(&format!("{}/v1/mint/xsl", srv.base_url), &mint_req)
        .await;
    assert_eq!(mint_retry, mint_resp);

    let mut conflict_mint = mint_req.clone();
    conflict_mint.outputs[0].note_id = [0xFF; 32];
    let resp409 = client
        .post_raw(&format!("{}/v1/mint/xsl", srv.base_url), &conflict_mint)
        .await;
    assert_eq!(resp409.status(), 409);

    // 5. Merkle root, path, and 1,024-leaf privacy subtree endpoints!
    let root_resp: MerkleRootResponse = client
        .get_json(&format!("{}/v1/merkle/root/0", srv.base_url))
        .await;
    assert_eq!(root_resp.leaf_count, 1);
    assert_eq!(root_resp.anchor_root, mint_resp.new_root);

    let path_resp: MerklePathResponse = client
        .get_json(&format!("{}/v1/merkle/path/0/0", srv.base_url))
        .await;
    assert_eq!(path_resp.siblings.len(), 28);

    let subtree_resp: MerkleSubtreeResponse = client
        .get_json(&format!("{}/v1/merkle/subtree/0/0", srv.base_url))
        .await;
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
    let valid_swap = build_test_swap_request(
        info.federation_id,
        "req_swap_1",
        root_resp.anchor_root,
        nf0,
        cm1,
        1,
    );

    let mut oversized_req = valid_swap.clone();
    oversized_req.stark_proof_b64 = BASE64_STD.encode(vec![0xABu8; MAX_STARK_PROOF_BYTES + 1]);
    let resp_big = client
        .post_raw(&format!("{}/v1/swap", srv.base_url), &oversized_req)
        .await;
    assert_eq!(resp_big.status(), 400);
    assert_eq!(
        resp_big.json::<ErrorBody>().await.unwrap().code,
        error_codes::PROOF_TOO_LARGE
    );

    let mut bad_stark_req = valid_swap.clone();
    bad_stark_req.stark_proof_b64 = BASE64_STD.encode([0x11u8; 32]);
    let resp_bad_stark = client
        .post_raw(&format!("{}/v1/swap", srv.base_url), &bad_stark_req)
        .await;
    assert_eq!(resp_bad_stark.status(), 400);
    assert_eq!(
        resp_bad_stark.json::<ErrorBody>().await.unwrap().code,
        error_codes::STARK_VERIFICATION_FAILED
    );

    let swap_resp: SwapResponse = client
        .post_json(&format!("{}/v1/swap", srv.base_url), &valid_swap)
        .await;
    assert_eq!(swap_resp.leaf_indices, vec![1]);

    // Checkstate & Restore endpoints!
    let cs: CheckStateResponse = client
        .post_json(
            &format!("{}/v1/checkstate", srv.base_url),
            &CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf0, [0x99; 32]],
            },
        )
        .await;
    assert_eq!(
        cs.states,
        vec![NullifierState::Spent, NullifierState::Unspent]
    );

    let restore: RestoreResponse = client
        .post_json(
            &format!("{}/v1/restore", srv.base_url),
            &RestoreRequest {
                hint_tags: vec![hint0.tag],
            },
        )
        .await;
    assert_eq!(restore.hints.len(), 1);
    assert_eq!(restore.hints[0].leaf_index, 0);

    // 7. Melt quote + melt submission + L1 confirmation!
    let dest_hash = [0x44u8; 32];
    let dest_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &dest_hash);
    let mq = client
        .create_melt_quote(&srv.base_url, dest_addr, 50_000)
        .await;
    assert_eq!(mq.state, MeltState::Unpaid);

    let nf1 = compute_nullifier(&info.federation_id, 0, &cm1, &secret1);
    let melt_req = build_test_melt_request(
        info.federation_id,
        "req_melt_1",
        &mq.quote_id,
        dest_hash,
        mq.amount_grains,
        mq.fee_reserve_grains,
        swap_resp.new_root,
        nf1,
        None,
    );
    let melt_resp: MeltResponse = client
        .post_json(&format!("{}/v1/melt/xsl", srv.base_url), &melt_req)
        .await;
    assert_eq!(melt_resp.state, MeltState::Pending);

    // 8. Migrating mode -> 503 Service Unavailable on new mint quote!
    srv.engine
        .enter_migrating_mode([0xEE; 32], 1_810_000_000)
        .unwrap();
    let resp503 = client
        .post_raw(
            &format!("{}/v1/mint/quote/xsl", srv.base_url),
            &MintQuoteRequest {
                amount_grains: 10_000,
            },
        )
        .await;
    assert_eq!(resp503.status(), 503);
    assert_eq!(
        resp503.json::<ErrorBody>().await.unwrap().code,
        error_codes::FEDERATION_MIGRATING
    );
}

#[tokio::test]
async fn per_ip_rate_limiting_returns_429_and_background_sync_marks_paid() {
    let srv = spawn_test_server(ApiConfig {
        rate_limit: tight_quote_rate_limit(),
        ..ApiConfig::default()
    })
    .await;
    let client = TestHttpClient::new();

    // First 2 mint quotes succeed, 3rd hits 429 Too Many Requests!
    let q1 = client.create_mint_quote(&srv.base_url, 25_000).await;
    let r2 = client
        .post_raw(
            &format!("{}/v1/mint/quote/xsl", srv.base_url),
            &MintQuoteRequest {
                amount_grains: 25_000,
            },
        )
        .await;
    assert_eq!(r2.status(), 200);
    let r3 = client
        .post_raw(
            &format!("{}/v1/mint/quote/xsl", srv.base_url),
            &MintQuoteRequest {
                amount_grains: 25_000,
            },
        )
        .await;
    assert_eq!(r3.status(), 429);
    assert_eq!(
        r3.json::<ErrorBody>().await.unwrap().code,
        error_codes::RATE_LIMITED
    );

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

    fund_address_on_rpc(&srv.rpc, &q1.address, Network::Devnet, 25_000, 2);

    let mut paid = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(40)).await;
        if client
            .get_mint_quote(&srv.base_url, &q1.quote_id)
            .await
            .state
            == MintQuoteState::Paid
        {
            paid = true;
            break;
        }
    }
    assert!(paid, "background tick_l1_sync did not mark quote PAID");

    let _ = bg_tx.send(true);
    bg.join().await;
}

#[tokio::test]
async fn background_l1_sync_advances_consensus_clock_monotonically() {
    let network = Network::Devnet;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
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
    let engine = Arc::new(
        FederationEngine::new(
            cfg,
            quorum,
            vault_keys,
            FedStorage::in_memory().unwrap(),
            MockScrupleL1Rpc::new(network),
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
        if engine.info().unwrap().epoch_timestamp >= now_unix {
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
    let params = default_init_params(
        Network::Testnet,
        CustodyMode::FederatedXsl2Tiered,
        3,
        4,
        "https://mint.testnet.scruple.money",
        16,
    );
    let out = init_federation_dir(dir.path(), params.clone()).unwrap();
    assert!(out.cold_vault_address.starts_with("txsl1z"));
    assert!(out.hot_pool_address.starts_with("txsl1z"));
    assert_eq!(out.cold_master_seeds_once_hex.len(), 4);

    // M4: Re-initializing without `force: true` MUST refuse to overwrite existing keys/config!
    let overwrite_err = init_federation_dir(dir.path(), params).unwrap_err();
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

    let engine = load_federation_engine(
        dir.path(),
        MockScrupleL1Rpc::new(Network::Testnet),
        Some(Network::Testnet),
        None,
    )
    .unwrap();
    assert_eq!(hex::encode(engine.federation_id()), out.federation_id);
    assert_eq!(engine.network(), Network::Testnet);
    drop(engine);

    // M14 backward-compat check: rename `mldsa65_seed_hex` -> legacy `mldsa65_sk_hex` and reload.
    std::fs::write(
        dir.path().join("guardian_keys.json"),
        keys_text.replace("mldsa65_seed_hex", "mldsa65_sk_hex"),
    )
    .unwrap();
    let engine2 = load_federation_engine(
        dir.path(),
        MockScrupleL1Rpc::new(Network::Testnet),
        Some(Network::Testnet),
        None,
    )
    .unwrap();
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
            default_init_params(Network::Devnet, mode, m, n, "http://127.0.0.1:3338", 4),
        );
        assert!(res.is_err(), "expected {mode:?} {m}-of-{n} to be rejected");
    }

    // Even if a persisted federation.json is hand-edited to an unsafe quorum (2-of-4),
    // `load_federation_engine` MUST refuse to start!
    let dir = tempfile::tempdir().unwrap();
    let _ = init_federation_dir(
        dir.path(),
        default_init_params(
            Network::Devnet,
            CustodyMode::FederatedXsl2Tiered,
            3,
            4,
            "http://127.0.0.1:3338",
            4,
        ),
    )
    .unwrap();
    let cfg_path = dir.path().join("federation.json");
    let mut cfg_val: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    cfg_val["threshold"] = serde_json::json!(2);
    std::fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_val).unwrap()).unwrap();

    let err = match load_federation_engine(
        dir.path(),
        MockScrupleL1Rpc::new(Network::Devnet),
        Some(Network::Devnet),
        None,
    ) {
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
    let client = TestHttpClient::new();

    let info: FederationInfo = client.get_json(&format!("{}/v1/info", srv.base_url)).await;
    let cold_addr = info.custody.cold_vault_addrs[0].clone();
    let hot_addr = info.custody.hot_pool_addrs[0].clone();
    let (cold_txid, cold_height) =
        fund_address_on_rpc(&srv.rpc, &cold_addr, Network::Devnet, 25_000_000, 3);
    srv.engine.tick_l1_sync().unwrap();

    // 1. Verify GET /v1/reserves JSON returns both funded Cold and Hot UTXOs + solvency proof.
    let reserves_resp = client
        .get_raw(&format!("{}/v1/reserves", srv.base_url))
        .await;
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
    let home_resp = client.get_raw(&format!("{}/", srv.base_url)).await;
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
    for expected in [
        "Proof of Reserves".to_string(),
        "Cold Reserve Vault".to_string(),
        "Hot Payout Pool".to_string(),
        format!("https://explorer.scruple.money/address/{cold_addr}"),
        format!("https://explorer.scruple.money/address/{hot_addr}"),
        format!(
            "https://explorer.scruple.money/tx/{}",
            hex::encode(cold_txid)
        ),
        format!(
            "https://explorer.scruple.money/tx/{}",
            hex::encode(hot_txid)
        ),
        format!(
            "https://explorer.scruple.money/block/{}",
            reserves.cold_utxos[0].height
        ),
        hex::encode(info.federation_id),
        "3-of-4".to_string(),
        "PQ-STARK-BLAKE3".to_string(),
        "℈ 0.3 XSL".to_string(),
        "℈ 0.25 XSL".to_string(),
        "℈ 0.05 XSL".to_string(),
    ] {
        assert!(
            html.contains(&expected),
            "missing {expected:?} in home HTML"
        );
    }
}

#[tokio::test]
async fn wave2_m1_xff_rightmost_ip_rate_limit_prevents_leftmost_spoofing() {
    let srv = spawn_test_server(ApiConfig {
        trust_forwarded_for: true,
        trusted_proxy_hops: 1,
        rate_limit: tight_quote_rate_limit(),
        ..ApiConfig::default()
    })
    .await;
    let client = reqwest::Client::new();

    // Attacker rotates LEFTMOST spoofed IP while single trusted proxy appends `198.51.100.42`.
    assert_quote_burst_2_ok_3rd_429(
        &client,
        &srv.base_url,
        |i| {
            let mut h = reqwest::header::HeaderMap::new();
            h.insert(
                "x-forwarded-for",
                format!("10.0.0.{i}, 198.51.100.42").parse().unwrap(),
            );
            h
        },
        "M1A: rotating leftmost X-Forwarded-For MUST NOT bypass rate limiter (rightmost IP 198.51.100.42 exhausted)",
    )
    .await;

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
}

#[tokio::test]
async fn pentest_xff_multi_header_spoofing_untrusted_proxy_and_client_ip_header() {
    let client = reqwest::Client::new();

    // 1. Multi-header X-Forwarded-For bypass prevention (`get_all`).
    let srv_multi = spawn_test_server(ApiConfig {
        trust_forwarded_for: true,
        trusted_proxy_hops: 1,
        rate_limit: tight_quote_rate_limit(),
        ..ApiConfig::default()
    })
    .await;
    assert_quote_burst_2_ok_3rd_429(
        &client,
        &srv_multi.base_url,
        |i| {
            let mut h = reqwest::header::HeaderMap::new();
            h.append("x-forwarded-for", format!("10.20.30.{i}").parse().unwrap());
            h.append("x-forwarded-for", "198.51.100.77".parse().unwrap());
            h
        },
        "rotating a first X-Forwarded-For header MUST NOT bypass rate limit when proxy appends a second header",
    )
    .await;
    drop(srv_multi);

    // 2. Untrusted direct peer CIDR: ignore ALL X-Forwarded-For headers.
    let srv_untrusted = spawn_test_server(ApiConfig {
        trust_forwarded_for: true,
        trusted_proxy_hops: 1,
        trusted_proxy_cidrs: vec![IpCidr::parse("10.99.0.0/16").unwrap()],
        rate_limit: tight_quote_rate_limit(),
        ..ApiConfig::default()
    })
    .await;
    assert_quote_burst_2_ok_3rd_429(
        &client,
        &srv_untrusted.base_url,
        |i| {
            let mut h = reqwest::header::HeaderMap::new();
            h.insert("x-forwarded-for", format!("203.0.113.{i}").parse().unwrap());
            h
        },
        "untrusted direct peer MUST NOT spoof rate-limit key via X-Forwarded-For",
    )
    .await;
    drop(srv_untrusted);

    // 3. Dedicated single-value `client_ip_header` (e.g. `cf-connecting-ip`).
    let srv_cf = spawn_test_server(ApiConfig {
        trust_forwarded_for: true,
        client_ip_header: Some("cf-connecting-ip".to_string()),
        rate_limit: tight_quote_rate_limit(),
        ..ApiConfig::default()
    })
    .await;
    assert_quote_burst_2_ok_3rd_429(
        &client,
        &srv_cf.base_url,
        |i| {
            let mut h = reqwest::header::HeaderMap::new();
            h.insert("x-forwarded-for", format!("192.0.2.{i}").parse().unwrap());
            h.insert("cf-connecting-ip", "198.51.100.88".parse().unwrap());
            h
        },
        "client_ip_header=cf-connecting-ip MUST ignore spoofed X-Forwarded-For",
    )
    .await;
    drop(srv_cf);

    // 4. Dual-stack IPv4-mapped IPv6 normalization.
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
    fund_address_on_rpc(
        &srv.rpc,
        &ip_a_quotes[0].address,
        Network::Devnet,
        50_000,
        3,
    );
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
    let dest = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x44; 32]);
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

    // Seed 7 unpaid mint quotes from IP 203.0.113.9, then fire 5 concurrent -> 1 OK, 4 get 429!
    let mint_url = format!("{}/v1/mint/quote/xsl", srv.base_url);
    let mint_body = MintQuoteRequest {
        amount_grains: 50_000,
    };
    for _ in 0..7 {
        let r = client
            .post(&mint_url)
            .header("x-forwarded-for", "203.0.113.9")
            .json(&mint_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let _: MintQuote = r.json().await.unwrap();
    }
    let (ok_count, rl_count) =
        run_concurrent_post_burst(&client, mint_url, "203.0.113.9", 5, mint_body).await;
    assert_eq!(ok_count, 1, "at most 1 concurrent quote may pass 7/8 cap");
    assert_eq!(
        rl_count, 4,
        "remaining 4 concurrent quotes must receive 429"
    );

    // Same concurrent TOCTOU check for melt quote cap (seed 3, fire 5 concurrent against 4/4 cap).
    let dest = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x45; 32]);
    let melt_url = format!("{}/v1/melt/quote/xsl", srv.base_url);
    let melt_body = MeltQuoteRequest {
        address: dest,
        amount_grains: 10_000,
        speed: MeltSpeed::Batched,
    };
    for _ in 0..3 {
        let r = client
            .post(&melt_url)
            .header("x-forwarded-for", "203.0.113.9")
            .json(&melt_body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }
    let (melt_ok, melt_rl) =
        run_concurrent_post_burst(&client, melt_url, "203.0.113.9", 5, melt_body).await;
    assert_eq!(
        melt_ok, 1,
        "at most 1 concurrent melt quote may pass 3/4 cap"
    );
    assert_eq!(
        melt_rl, 4,
        "remaining 4 concurrent melt quotes must receive 429"
    );
}
