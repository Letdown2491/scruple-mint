mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use tokio::net::TcpListener;
use tokio::sync::watch;

use common::{
    build_test_melt_request, build_test_swap_request, fund_address_on_rpc, sign_test_mint_request,
    test_claim_keypair, TestHttpClient,
};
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
    InitFederationParams, IpCidr, RateLimitConfig,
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
        standard_confirmations: None,
        max_total_deposits_grains: None,
        cold_pool_size,
        enable_sha256_htlc: true,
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
                claim_pubkey: test_claim_keypair().0,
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
    let mut mint_req = MintRequest {
        quote_id: quote.quote_id.clone(),
        tree_id: 0,
        outputs: vec![MintOutputSpec {
            amount: 200_000,
            lock_hash: BEARER_LOCK_HASH,
            note_id: note_id0,
            recovery_hint: Some(hint0.clone()),
        }],
        claim_sig: None,
    };
    sign_test_mint_request(
        &info.federation_id,
        200_000,
        &mut mint_req,
        &test_claim_keypair().1,
    );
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
    sign_test_mint_request(
        &info.federation_id,
        200_000,
        &mut conflict_mint,
        &test_claim_keypair().1,
    );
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
                claim_pubkey: test_claim_keypair().0,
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
                claim_pubkey: test_claim_keypair().0,
            },
        )
        .await;
    assert_eq!(r2.status(), 200);
    let r3 = client
        .post_raw(
            &format!("{}/v1/mint/quote/xsl", srv.base_url),
            &MintQuoteRequest {
                amount_grains: 25_000,
                claim_pubkey: test_claim_keypair().0,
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

fn count_replaced_dirs(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("replaced-")
        })
        .count()
}

#[test]
fn init_federation_force_replaces_only_a_federation_that_never_started() {
    let dir = tempfile::tempdir().unwrap();
    let mut params = default_init_params(
        Network::Devnet,
        CustodyMode::SingleNodeDev,
        1,
        1,
        "http://127.0.0.1:3338",
        8,
    );
    let load = |dir: &std::path::Path| {
        load_federation_engine(
            dir,
            MockScrupleL1Rpc::new(Network::Devnet),
            Some(Network::Devnet),
            None,
        )
    };
    let first = init_federation_dir(dir.path(), params.clone()).unwrap();
    assert!(first.replaced_files_dir.is_none());
    let old_keys = std::fs::read(dir.path().join("guardian_keys.json")).unwrap();

    // Before it has started, `--force` replaces it and keeps the old files.
    params.force = true;
    let second = init_federation_dir(dir.path(), params.clone()).unwrap();
    assert_ne!(second.federation_id, first.federation_id);
    let replaced = second
        .replaced_files_dir
        .clone()
        .expect("old files moved aside");
    assert!(replaced.starts_with(dir.path()));
    assert_eq!(
        std::fs::read(replaced.join("guardian_keys.json")).unwrap(),
        old_keys
    );
    assert!(replaced.join("federation.json").exists());
    assert!(replaced.join("federation.redb").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&replaced).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    // Starting it, as `serve` would, writes its state. While it runs, `--force` says to stop it.
    let engine = load(dir.path()).unwrap();
    assert_eq!(hex::encode(engine.federation_id()), second.federation_id);
    let err = init_federation_dir(dir.path(), params.clone()).unwrap_err();
    assert!(
        err.to_string().contains("stop `scruple-mint serve`"),
        "{err}"
    );
    drop(engine);

    // Once it has started, `--force` refuses and changes nothing, the database included.
    let db_before = std::fs::read(dir.path().join("federation.redb")).unwrap();
    let keys_before = std::fs::read(dir.path().join("guardian_keys.json")).unwrap();
    let err = init_federation_dir(dir.path(), params).unwrap_err();
    assert!(err.to_string().contains("refusing --force"), "{err}");
    assert_eq!(
        std::fs::read(dir.path().join("federation.redb")).unwrap(),
        db_before
    );
    assert_eq!(
        std::fs::read(dir.path().join("guardian_keys.json")).unwrap(),
        keys_before
    );
    assert_eq!(count_replaced_dirs(dir.path()), 1);
    let engine = load(dir.path()).unwrap();
    assert_eq!(hex::encode(engine.federation_id()), second.federation_id);
}

#[test]
fn init_federation_without_force_refuses_a_distributed_guardian_dir() {
    let dir = tempfile::tempdir().unwrap();
    let key_path = dir.path().join("local_guardian_key.json");
    std::fs::write(&key_path, b"guardian key").unwrap();
    let params = default_init_params(
        Network::Devnet,
        CustodyMode::SingleNodeDev,
        1,
        1,
        "http://127.0.0.1:3338",
        8,
    );
    let err = init_federation_dir(dir.path(), params).unwrap_err();
    assert!(err.to_string().contains("refusing to overwrite"), "{err}");
    assert_eq!(std::fs::read(&key_path).unwrap(), b"guardian key");
    assert!(!dir.path().join("federation.json").exists());
    assert_eq!(count_replaced_dirs(dir.path()), 0);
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
            claim_pubkey: test_claim_keypair().0,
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
                claim_pubkey: test_claim_keypair().0,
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
            claim_pubkey: test_claim_keypair().0,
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
            claim_pubkey: test_claim_keypair().0,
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
            claim_pubkey: test_claim_keypair().0,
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
        claim_pubkey: test_claim_keypair().0,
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

#[tokio::test]
async fn routing_and_path_errors_return_canonical_json_envelope() {
    let srv = spawn_test_server(ApiConfig {
        rate_limit: RateLimitConfig::permissive(),
        ..ApiConfig::default()
    })
    .await;
    let client = reqwest::Client::new();

    // 404 unknown route -> canonical JSON envelope with code 3001 (NOT_FOUND).
    let resp_404 = client
        .get(format!("{}/v1/does-not-exist", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_404.status(), 404);
    let body_404: ErrorBody = resp_404.json().await.unwrap();
    assert_eq!(body_404.code, error_codes::NOT_FOUND);
    assert!(!body_404.detail.is_empty());

    // 405 wrong HTTP method on known route -> canonical JSON envelope with code 1000.
    let resp_405 = client
        .post(format!("{}/v1/info", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_405.status(), 405);
    let body_405: ErrorBody = resp_405.json().await.unwrap();
    assert_eq!(body_405.code, error_codes::INVALID_REQUEST);
    assert!(!body_405.detail.is_empty());

    // 400 path-extractor deserialization failure -> canonical JSON envelope with code 1000.
    let resp_path = client
        .get(format!("{}/v1/merkle/root/not-a-number", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_path.status(), 400);
    let body_path: ErrorBody = resp_path.json().await.unwrap();
    assert_eq!(body_path.code, error_codes::INVALID_REQUEST);
    assert!(!body_path.detail.is_empty());

    let resp_path2 = client
        .get(format!("{}/v1/merkle/path/0/abc", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp_path2.status(), 400);
    let body_path2: ErrorBody = resp_path2.json().await.unwrap();
    assert_eq!(body_path2.code, error_codes::INVALID_REQUEST);

    let _ = srv.shutdown_tx.send(true);
}

#[tokio::test]
async fn conflicting_nullifier_spend_returns_spent_or_pending_not_generic_conflict() {
    let srv = spawn_test_server(ApiConfig {
        rate_limit: RateLimitConfig::permissive(),
        ..ApiConfig::default()
    })
    .await;
    let client = reqwest::Client::new();
    let fed_id = srv.engine.federation_id();

    // Fund and mint two notes (note A for swap conflict, note B for melt conflict).
    let quote: MintQuote = client
        .post(format!("{}/v1/mint/quote/xsl", srv.base_url))
        .json(&MintQuoteRequest {
            amount_grains: 200_000,
            claim_pubkey: test_claim_keypair().0,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (_v, dep_hash) = parse_bech32m_for_network(&quote.address, Network::Devnet).unwrap();
    srv.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 200_000)]);
    srv.rpc.mine_empty_blocks(3);
    srv.engine.tick_l1_sync().unwrap();

    let secret_a = [0x11u8; 32];
    let secret_b = [0x22u8; 32];
    let note_id_a = compute_note_id(&secret_a);
    let note_id_b = compute_note_id(&secret_b);
    let mut mint_req = MintRequest {
        quote_id: quote.quote_id.clone(),
        tree_id: 0,
        outputs: vec![
            MintOutputSpec {
                amount: 100_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: note_id_a,
                recovery_hint: None,
            },
            MintOutputSpec {
                amount: 100_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: note_id_b,
                recovery_hint: None,
            },
        ],
        claim_sig: None,
    };
    sign_test_mint_request(&fed_id, 200_000, &mut mint_req, &test_claim_keypair().1);
    let mint_resp: MintResponse = client
        .post(format!("{}/v1/mint/xsl", srv.base_url))
        .json(&mint_req)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let cm_a = compute_commitment(&fed_id, 0, 100_000, &BEARER_LOCK_HASH, &note_id_a).unwrap();
    let cm_b = compute_commitment(&fed_id, 0, 100_000, &BEARER_LOCK_HASH, &note_id_b).unwrap();
    let nf_a = compute_nullifier(&fed_id, 0, &cm_a, &secret_a);
    let nf_b = compute_nullifier(&fed_id, 0, &cm_b, &secret_b);
    let out_cm1 = compute_commitment(&fed_id, 0, 99_999, &BEARER_LOCK_HASH, &[0x31; 32]).unwrap();
    let out_cm2 = compute_commitment(&fed_id, 0, 99_999, &BEARER_LOCK_HASH, &[0x32; 32]).unwrap();

    let make_swap = |req_id: &str, nf: Hash32, out_cm: Hash32, root: Hash32| {
        let bind_digest = compute_swap_bind_digest(req_id, &[]);
        let stmt = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: root,
            nullifiers: vec![nf],
            out_commitments: vec![out_cm],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: 1,
            bind_digest,
        };
        SwapRequest {
            request_id: req_id.to_string(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: root,
            nullifiers: vec![nf],
            out_commitments: vec![out_cm],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 1,
            bind_digest,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![],
            recovery_hints: vec![],
        }
    };

    // 1. Commit swap on note A under req_swap_1.
    let swap1 = make_swap("req_swap_1", nf_a, out_cm1, mint_resp.new_root);
    let r1 = client
        .post(format!("{}/v1/swap", srv.base_url))
        .json(&swap1)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);
    let swap1_resp: SwapResponse = r1.json().await.unwrap();

    // 2. Same request_id with altered output -> 409 / 4001 CONFLICT.
    let swap1_mutated = make_swap("req_swap_1", nf_a, out_cm2, mint_resp.new_root);
    let r_conflict = client
        .post(format!("{}/v1/swap", srv.base_url))
        .json(&swap1_mutated)
        .send()
        .await
        .unwrap();
    assert_eq!(r_conflict.status(), 409);
    let conflict_body: ErrorBody = r_conflict.json().await.unwrap();
    assert_eq!(conflict_body.code, error_codes::CONFLICT);

    // 3. DIFFERENT request_id spending the same nullifier nf_a -> 409 / 4002 NULLIFIER_ALREADY_SPENT.
    let swap2_double_spend = make_swap("req_swap_2", nf_a, out_cm2, swap1_resp.new_root);
    let r_spent = client
        .post(format!("{}/v1/swap", srv.base_url))
        .json(&swap2_double_spend)
        .send()
        .await
        .unwrap();
    assert_eq!(r_spent.status(), 409);
    let spent_body: ErrorBody = r_spent.json().await.unwrap();
    assert_eq!(spent_body.code, error_codes::NULLIFIER_ALREADY_SPENT);

    // 4. Commit a PENDING melt on note B under req_melt_1.
    let dest = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x55; 32]);
    let mq1: MeltQuote = client
        .post(format!("{}/v1/melt/quote/xsl", srv.base_url))
        .json(&MeltQuoteRequest {
            address: dest.clone(),
            amount_grains: 50_000,
            speed: MeltSpeed::Batched,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mq2: MeltQuote = client
        .post(format!("{}/v1/melt/quote/xsl", srv.base_url))
        .json(&MeltQuoteRequest {
            address: dest.clone(),
            amount_grains: 50_000,
            speed: MeltSpeed::Batched,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (addr_ver, addr_hash) = parse_bech32m_for_network(&dest, Network::Devnet).unwrap();
    let change_cm1 =
        compute_commitment(&fed_id, 0, 44_999, &BEARER_LOCK_HASH, &[0x61; 32]).unwrap();
    let change_cm2 =
        compute_commitment(&fed_id, 0, 44_999, &BEARER_LOCK_HASH, &[0x62; 32]).unwrap();

    let make_melt = |req_id: &str, quote: &MeltQuote, change_cm: Hash32| {
        let bind_digest = compute_melt_bind_digest(
            req_id,
            &quote.quote_id,
            addr_ver,
            &addr_hash,
            quote.amount_grains,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let stmt = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: swap1_resp.new_root,
            nullifiers: vec![nf_b],
            out_commitments: vec![change_cm],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: quote.amount_grains + quote.fee_reserve_grains,
            fee: 1,
            bind_digest,
        };
        MeltRequest {
            request_id: req_id.to_string(),
            quote_id: quote.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: swap1_resp.new_root,
            nullifiers: vec![nf_b],
            out_commitments: vec![change_cm],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 1,
            bind_digest,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![],
            recovery_hints: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
        }
    };

    let m1 = make_melt("req_melt_1", &mq1, change_cm1);
    let mr1 = client
        .post(format!("{}/v1/melt/xsl", srv.base_url))
        .json(&m1)
        .send()
        .await
        .unwrap();
    assert_eq!(mr1.status(), 200);

    // Same request_id with different change commitment -> 409 / 4001 CONFLICT.
    let m1_mutated = make_melt("req_melt_1", &mq1, change_cm2);
    let mr_conflict = client
        .post(format!("{}/v1/melt/xsl", srv.base_url))
        .json(&m1_mutated)
        .send()
        .await
        .unwrap();
    assert_eq!(mr_conflict.status(), 409);
    let mr_conflict_body: ErrorBody = mr_conflict.json().await.unwrap();
    assert_eq!(mr_conflict_body.code, error_codes::CONFLICT);

    // DIFFERENT request_id attempting to melt the same PENDING nullifier -> 409 / 4003 NULLIFIER_PENDING.
    let m2_race = make_melt("req_melt_2", &mq2, change_cm2);
    let mr_pending = client
        .post(format!("{}/v1/melt/xsl", srv.base_url))
        .json(&m2_race)
        .send()
        .await
        .unwrap();
    assert_eq!(mr_pending.status(), 409);
    let mr_pending_body: ErrorBody = mr_pending.json().await.unwrap();
    assert_eq!(mr_pending_body.code, error_codes::NULLIFIER_PENDING);

    let _ = srv.shutdown_tx.send(true);
}

#[tokio::test]
async fn read_endpoints_are_rate_limited_and_reserves_cache_invalidates_on_write() {
    let srv = spawn_test_server(ApiConfig {
        rate_limit: RateLimitConfig {
            read: BucketPolicy {
                burst: 4.0,
                refill_per_sec: 0.01,
            },
            ..RateLimitConfig::permissive()
        },
        read_cache_ttl: Duration::from_secs(30),
        ..ApiConfig::default()
    })
    .await;
    let client = reqwest::Client::new();

    // 1. First GET /v1/reserves populates the 30s cache (initial Hot vault = 5_000_000).
    let r1: VaultReservesSnapshot = client
        .get(format!("{}/v1/reserves", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1.solvency.confirmed_hot_utxos_grains, 5_000_000);
    assert_eq!(r1.solvency.confirmed_cold_utxos_grains, 0);

    // 2. Credit a Cold vault UTXO and run tick_l1_sync() -> storage write_revision bumps,
    //    so the very next GET /v1/reserves MUST immediately return the fresh snapshot even
    //    though the 30s TTL has not elapsed.
    let info: FederationInfo = client
        .get(format!("{}/v1/info", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (_v, cold_hash) =
        parse_bech32m_for_network(&info.custody.cold_vault_addrs[0], Network::Devnet).unwrap();
    srv.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(cold_hash, 12_000_000)]);
    srv.rpc.mine_empty_blocks(3);
    srv.engine.tick_l1_sync().unwrap();

    let r2: VaultReservesSnapshot = client
        .get(format!("{}/v1/reserves", srv.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2.solvency.confirmed_cold_utxos_grains, 12_000_000);

    // 3. 4th read call succeeds (uses final token), 5th triggers 429 RATE_LIMITED,
    //    while /health remains unthrottled (200).
    let r4 = client
        .get(format!("{}/v1/reserves", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status(), 200);

    let r5 = client
        .get(format!("{}/v1/reserves", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(r5.status(), 429);
    let rl_body: ErrorBody = r5.json().await.unwrap();
    assert_eq!(rl_body.code, error_codes::RATE_LIMITED);

    let health = client
        .get(format!("{}/health", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), 200);

    let _ = srv.shutdown_tx.send(true);
}

#[tokio::test]
async fn recovery_hint_ciphertext_length_enforced_across_mint_swap_and_melt() {
    let srv = spawn_test_server(ApiConfig {
        rate_limit: RateLimitConfig::permissive(),
        ..ApiConfig::default()
    })
    .await;
    let client = reqwest::Client::new();
    let fed_id = srv.engine.federation_id();

    let quote: MintQuote = client
        .post(format!("{}/v1/mint/quote/xsl", srv.base_url))
        .json(&MintQuoteRequest {
            amount_grains: 100_000,
            claim_pubkey: test_claim_keypair().0,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (_v, dep_hash) = parse_bech32m_for_network(&quote.address, Network::Devnet).unwrap();
    srv.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 100_000)]);
    srv.rpc.mine_empty_blocks(3);
    srv.engine.tick_l1_sync().unwrap();

    let secret = [0x77u8; 32];
    let note_id = compute_note_id(&secret);
    let valid_v2_hint = encrypt_recovery_hint(&secret, 100_000, &BEARER_LOCK_HASH).unwrap();
    assert_eq!(valid_v2_hint.ciphertext.len(), 68);

    // 1. Mint with oversized (200 B) recovery_hint ciphertext -> 400 INVALID_REQUEST.
    let bad_hint = scruple_cash_core::RecoveryHintEnvelope {
        tag: [0xAB; 16],
        ciphertext: vec![0xCD; 200],
    };
    let mut bad_mint_req = MintRequest {
        quote_id: quote.quote_id.clone(),
        tree_id: 0,
        outputs: vec![MintOutputSpec {
            amount: 100_000,
            lock_hash: BEARER_LOCK_HASH,
            note_id,
            recovery_hint: Some(bad_hint.clone()),
        }],
        claim_sig: None,
    };
    sign_test_mint_request(&fed_id, 100_000, &mut bad_mint_req, &test_claim_keypair().1);
    let r_bad_mint = client
        .post(format!("{}/v1/mint/xsl", srv.base_url))
        .json(&bad_mint_req)
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_mint.status(), 400);
    let err_mint: ErrorBody = r_bad_mint.json().await.unwrap();
    assert_eq!(err_mint.code, error_codes::INVALID_REQUEST);

    // Mint with valid 68 B v2 ciphertext succeeds.
    let mut ok_mint_req = MintRequest {
        quote_id: quote.quote_id.clone(),
        tree_id: 0,
        outputs: vec![MintOutputSpec {
            amount: 100_000,
            lock_hash: BEARER_LOCK_HASH,
            note_id,
            recovery_hint: Some(valid_v2_hint),
        }],
        claim_sig: None,
    };
    sign_test_mint_request(&fed_id, 100_000, &mut ok_mint_req, &test_claim_keypair().1);
    let r_ok_mint = client
        .post(format!("{}/v1/mint/xsl", srv.base_url))
        .json(&ok_mint_req)
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok_mint.status(), 200);
    let mint_resp: MintResponse = r_ok_mint.json().await.unwrap();

    // 2. Swap with undersized (12 B) recovery_hint ciphertext -> 400 INVALID_REQUEST.
    let short_hint = scruple_cash_core::RecoveryHintEnvelope {
        tag: [0x12; 16],
        ciphertext: vec![0x34; 12],
    };
    let cm = compute_commitment(&fed_id, 0, 100_000, &BEARER_LOCK_HASH, &note_id).unwrap();
    let nf = compute_nullifier(&fed_id, 0, &cm, &secret);
    let out_cm = compute_commitment(&fed_id, 0, 99_999, &BEARER_LOCK_HASH, &[0x88; 32]).unwrap();
    let swap_bind =
        compute_swap_bind_digest("req_bad_hint_swap", std::slice::from_ref(&short_hint));
    let swap_stmt = SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf],
        out_commitments: vec![out_cm],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 0,
        fee: 1,
        bind_digest: swap_bind,
    };
    let r_bad_swap = client
        .post(format!("{}/v1/swap", srv.base_url))
        .json(&SwapRequest {
            request_id: "req_bad_hint_swap".to_string(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![out_cm],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 1,
            bind_digest: swap_bind,
            stark_proof_b64: BASE64_STD
                .encode(TestDigestStarkVerifier::make_test_proof(&swap_stmt)),
            lock_witnesses: vec![],
            recovery_hints: vec![short_hint],
        })
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_swap.status(), 400);
    let err_swap: ErrorBody = r_bad_swap.json().await.unwrap();
    assert_eq!(err_swap.code, error_codes::INVALID_REQUEST);

    // 3. Melt with oversized refund_recovery_hint ciphertext -> 400 INVALID_REQUEST.
    let dest = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x99; 32]);
    let mq: MeltQuote = client
        .post(format!("{}/v1/melt/quote/xsl", srv.base_url))
        .json(&MeltQuoteRequest {
            address: dest.clone(),
            amount_grains: 50_000,
            speed: MeltSpeed::Batched,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r_bad_melt = client
        .post(format!("{}/v1/melt/xsl", srv.base_url))
        .json(&MeltRequest {
            request_id: "req_bad_hint_melt".to_string(),
            quote_id: mq.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![out_cm],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 1,
            bind_digest: [0u8; 32],
            stark_proof_b64: BASE64_STD.encode([0u8; 32]),
            lock_witnesses: vec![],
            recovery_hints: vec![],
            refund_note_id: Some([0xAA; 32]),
            refund_lock_hash: Some(BEARER_LOCK_HASH),
            refund_recovery_hint: Some(bad_hint),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_melt.status(), 400);
    let err_melt: ErrorBody = r_bad_melt.json().await.unwrap();
    assert_eq!(err_melt.code, error_codes::INVALID_REQUEST);

    let _ = srv.shutdown_tx.send(true);
}

#[tokio::test]
async fn ghsa_95wp_http_mint_requires_valid_owner_signature() {
    let srv = spawn_test_server(ApiConfig {
        rate_limit: RateLimitConfig::permissive(),
        ..ApiConfig::default()
    })
    .await;
    let client = TestHttpClient::new();
    let fed_id = srv.engine.federation_id();

    // 1. POST /v1/mint/quote/xsl rejects invalid SQIsign curve pubkey with 400.
    let bad_pk_resp = client
        .post_raw(
            &format!("{}/v1/mint/quote/xsl", srv.base_url),
            &MintQuoteRequest {
                amount_grains: 50_000,
                claim_pubkey: [0xFFu8; scruple_cash_core::PK_LEN],
            },
        )
        .await;
    assert_eq!(bad_pk_resp.status(), 400);

    // 2. Valid quote uses unpredictable 128-bit random ID (mq_<32 hex>) and echoes bound claim_pubkey.
    let (owner_pk, owner_sk) = test_claim_keypair();
    let (_attacker_pk, attacker_sk) = scruple_cash_core::generate_keypair_from_seed([0xE1u8; 32]);
    let q1 = client.create_mint_quote(&srv.base_url, 50_000).await;
    let q2 = client.create_mint_quote(&srv.base_url, 50_000).await;
    assert_eq!(q1.claim_pubkey, Some(*owner_pk));
    assert!(
        q1.quote_id.starts_with("mq_") && q1.quote_id.len() == 3 + 32,
        "expected mq_<32 hex> random quote_id, got {}",
        q1.quote_id
    );
    assert_ne!(q1.quote_id, q2.quote_id);
    assert_ne!(q1.quote_id, "mq_0000000000000001");

    // Fund q1 -> PAID.
    fund_address_on_rpc(&srv.rpc, &q1.address, Network::Devnet, 50_000, 3);
    srv.engine.tick_l1_sync().unwrap();
    let paid = client.get_mint_quote(&srv.base_url, &q1.quote_id).await;
    assert_eq!(paid.state, MintQuoteState::Paid);

    let owner_out = MintOutputSpec {
        amount: 50_000,
        lock_hash: BEARER_LOCK_HASH,
        note_id: compute_note_id(&[0x11u8; 32]),
        recovery_hint: None,
    };
    let attacker_out = MintOutputSpec {
        amount: 50_000,
        lock_hash: BEARER_LOCK_HASH,
        note_id: compute_note_id(&[0x99u8; 32]),
        recovery_hint: None,
    };

    // 3a. Missing claim_sig -> 401 Unauthorized (MINT_AUTH_FAILED), no state mutation.
    let unsigned_req = MintRequest {
        quote_id: q1.quote_id.clone(),
        tree_id: 0,
        outputs: vec![attacker_out.clone()],
        claim_sig: None,
    };
    let r_missing = client
        .post_raw(&format!("{}/v1/mint/xsl", srv.base_url), &unsigned_req)
        .await;
    assert_eq!(r_missing.status(), 401);
    assert_eq!(
        r_missing.json::<ErrorBody>().await.unwrap().code,
        error_codes::MINT_AUTH_FAILED
    );

    // 3b. Attacker-signed claim_sig -> 401 Unauthorized, no state mutation.
    let mut attacker_req = unsigned_req.clone();
    sign_test_mint_request(&fed_id, 50_000, &mut attacker_req, attacker_sk.as_ref());
    let r_forged = client
        .post_raw(&format!("{}/v1/mint/xsl", srv.base_url), &attacker_req)
        .await;
    assert_eq!(r_forged.status(), 401);
    assert_eq!(
        r_forged.json::<ErrorBody>().await.unwrap().code,
        error_codes::MINT_AUTH_FAILED
    );

    // 3c. Owner's valid signature replayed over tampered outputs -> 401 Unauthorized.
    let mut owner_req = MintRequest {
        quote_id: q1.quote_id.clone(),
        tree_id: 0,
        outputs: vec![owner_out.clone()],
        claim_sig: None,
    };
    sign_test_mint_request(&fed_id, 50_000, &mut owner_req, owner_sk);
    let mut tampered_req = owner_req.clone();
    tampered_req.outputs[0].note_id = attacker_out.note_id;
    let r_tampered = client
        .post_raw(&format!("{}/v1/mint/xsl", srv.base_url), &tampered_req)
        .await;
    assert_eq!(r_tampered.status(), 401);
    assert_eq!(
        r_tampered.json::<ErrorBody>().await.unwrap().code,
        error_codes::MINT_AUTH_FAILED
    );

    // Verify tree and quote state remained completely untouched.
    let still_paid = client.get_mint_quote(&srv.base_url, &q1.quote_id).await;
    assert_eq!(still_paid.state, MintQuoteState::Paid);
    let root_before: MerkleRootResponse = client
        .get_json(&format!("{}/v1/merkle/root/0", srv.base_url))
        .await;
    assert_eq!(root_before.leaf_count, 0);

    // 4. Legitimate owner mint succeeds -> 200 OK.
    let mint_resp: MintResponse = client
        .post_json(&format!("{}/v1/mint/xsl", srv.base_url), &owner_req)
        .await;
    assert_eq!(mint_resp.leaf_indices, vec![0]);

    // 5. Legitimate owner idempotent retry with a FRESH randomized SQIsign signature returns cached 200 OK.
    let mut fresh_retry = owner_req.clone();
    sign_test_mint_request(&fed_id, 50_000, &mut fresh_retry, owner_sk);
    let retry_resp: MintResponse = client
        .post_json(&format!("{}/v1/mint/xsl", srv.base_url), &fresh_retry)
        .await;
    assert_eq!(retry_resp, mint_resp);

    // 6. Unauthenticated probe against already-ISSUED quote returns 401 (does NOT leak cached response).
    let r_unauth_issued = client
        .post_raw(&format!("{}/v1/mint/xsl", srv.base_url), &unsigned_req)
        .await;
    assert_eq!(r_unauth_issued.status(), 401);

    // 7. Legitimate owner retry with DIFFERENT outputs and valid signature returns 409 Conflict.
    let mut altered_owner_req = owner_req.clone();
    altered_owner_req.outputs[0].note_id = compute_note_id(&[0x22u8; 32]);
    sign_test_mint_request(&fed_id, 50_000, &mut altered_owner_req, owner_sk);
    let r_conflict = client
        .post_raw(&format!("{}/v1/mint/xsl", srv.base_url), &altered_owner_req)
        .await;
    assert_eq!(r_conflict.status(), 409);
    assert_eq!(
        r_conflict.json::<ErrorBody>().await.unwrap().code,
        error_codes::CONFLICT
    );

    let _ = srv.shutdown_tx.send(true);
}

#[tokio::test]
async fn pentest_r4_m01_m02_proxy_secret_ipv6_canonicalization_and_melt_quote_429() {
    // --- M-01: Loopback trusted proxy with shared secret + IPv4-mapped IPv6 canonicalization ---
    let srv_m01 = spawn_test_server(ApiConfig {
        rate_limit: RateLimitConfig {
            read: BucketPolicy {
                burst: 2.0,
                refill_per_sec: 0.001,
            },
            ..RateLimitConfig::permissive()
        },
        trust_forwarded_for: true,
        trusted_proxy_cidrs: IpCidr::loopback_defaults(),
        trusted_proxy_secret_header: Some("x-scruple-proxy-secret".into()),
        trusted_proxy_secret: Some("super-secret-proxy-token".into()),
        ..ApiConfig::default()
    })
    .await;
    let client = reqwest::Client::new();

    // 1. Without proxy secret, rotating X-Forwarded-For MUST be ignored (all hit loopback bucket -> 429 on 3rd).
    for ip in ["198.51.100.1", "198.51.100.2"] {
        let r = client
            .get(format!("{}/v1/info", srv_m01.base_url))
            .header("x-forwarded-for", ip)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }
    let r_spoof = client
        .get(format!("{}/v1/info", srv_m01.base_url))
        .header("x-forwarded-for", "198.51.100.3")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_spoof.status(),
        429,
        "M-01: spoofed XFF without proxy secret must fall back to loopback peer IP"
    );

    // 2. Wrong proxy secret is also ignored.
    let r_wrong_secret = client
        .get(format!("{}/v1/info", srv_m01.base_url))
        .header("x-forwarded-for", "198.51.100.4")
        .header("x-scruple-proxy-secret", "wrong-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_wrong_secret.status(),
        429,
        "M-01: wrong proxy secret must not unlock XFF trust"
    );

    // 3. Valid proxy secret unlocks XFF, AND `::ffff:198.51.100.20` shares the same bucket as `198.51.100.20`!
    let r_v4_1 = client
        .get(format!("{}/v1/info", srv_m01.base_url))
        .header("x-forwarded-for", "198.51.100.20")
        .header("x-scruple-proxy-secret", "super-secret-proxy-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r_v4_1.status(), 200);
    let r_v6_2 = client
        .get(format!("{}/v1/info", srv_m01.base_url))
        .header("x-forwarded-for", "::ffff:198.51.100.20")
        .header("x-scruple-proxy-secret", "super-secret-proxy-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r_v6_2.status(), 200);
    let r_v6_3 = client
        .get(format!("{}/v1/info", srv_m01.base_url))
        .header("x-forwarded-for", "::ffff:198.51.100.20")
        .header("x-scruple-proxy-secret", "super-secret-proxy-token")
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_v6_3.status(),
        429,
        "M-01: IPv4-mapped IPv6 ::ffff:x.y.z.w must canonicalize to IPv4 x.y.z.w"
    );
    let _ = srv_m01.shutdown_tx.send(true);

    // --- M-02: Unpaid melt quote cap returns HTTP 429 + Retry-After, isolated per recipient address ---
    let srv_m02 = spawn_test_server(ApiConfig {
        rate_limit: RateLimitConfig {
            max_active_unpaid_melt_quotes_per_ip: 100, // allow hitting engine per-address cap (16)
            ..RateLimitConfig::permissive()
        },
        ..ApiConfig::default()
    })
    .await;
    let addr_a = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0xA1u8; 32]);
    let addr_b = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0xB2u8; 32]);
    for _ in 0..16 {
        let r = client
            .post(format!("{}/v1/melt/quote/xsl", srv_m02.base_url))
            .json(&MeltQuoteRequest {
                address: addr_a.clone(),
                amount_grains: 50_000,
                speed: MeltSpeed::Batched,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
    }
    let r_17 = client
        .post(format!("{}/v1/melt/quote/xsl", srv_m02.base_url))
        .json(&MeltQuoteRequest {
            address: addr_a,
            amount_grains: 50_000,
            speed: MeltSpeed::Batched,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_17.status(),
        429,
        "M-02: unpaid melt quote cap saturation MUST return HTTP 429 (not 503)"
    );
    assert!(
        r_17.headers().contains_key(reqwest::header::RETRY_AFTER),
        "M-02: 429 unpaid quote cap response must include Retry-After header"
    );
    let err_17: ErrorBody = r_17.json().await.unwrap();
    assert_eq!(err_17.code, error_codes::RATE_LIMITED);

    // Different recipient address still gets 200 OK!
    let r_other = client
        .post(format!("{}/v1/melt/quote/xsl", srv_m02.base_url))
        .json(&MeltQuoteRequest {
            address: addr_b,
            amount_grains: 50_000,
            speed: MeltSpeed::Batched,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(
        r_other.status(),
        200,
        "M-02: exhausting one recipient address must not block other users"
    );

    let _ = srv_m02.shutdown_tx.send(true);
}
