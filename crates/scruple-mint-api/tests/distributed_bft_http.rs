mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use tokio::net::TcpListener;
use tokio::sync::watch;

use common::{
    build_test_melt_request, build_test_swap_request, fund_address_on_rpc, make_db_paths,
    spawn_mock_router, test_claim_keypair, TestHttpClient,
};
use scruple_cash_core::{
    compute_commitment, compute_htlc_sha256_digest, compute_mint_quote_attestation_digest_for,
    compute_note_id, compute_nullifier, compute_spend_digest, compute_swap_bind_digest,
    format_address_bech32m, generate_keypair_from_seed, parse_bech32m_for_network, sign_message,
    CheckStateRequest, CheckStateResponse, FederationInfo, FederationStatus, Hash32,
    HtlcSha256Lock, HtlcWitness, LockAuthorization, LockDescriptor, LockWitness, MeltQuote,
    MeltRequest, MeltResponse, MeltState, MerkleRootResponse, MintOutputSpec, MintQuote,
    MintQuoteRequest, MintQuoteState, MintRequest, MintResponse, Network, NullifierState,
    SwapRequest, SwapResponse, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1,
    BEARER_LOCK_HASH, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256, LOCK_TAG_P2PK,
};
use scruple_mint_api::{
    assemble_federation_dir, build_peer_router, build_peer_router_with_rate_limit, build_router,
    combine_governance_bundles_dir, combine_refill_offline, export_distributed_cold_refill_dir,
    finalize_and_broadcast_refill, init_federation_dir, init_guardian_dir, inspect_refill_input,
    load_federation_auto, peer_auth_header_digest, peer_body_hash, serve_listener,
    sign_governance_action_dir, sign_refill_offline, submit_governance_bundle_dir, ApiConfig,
    ApiState, AssembleFederationParams, BucketPolicy, CommitRequest, DistributedBftDriver,
    DistributedDepositReport, DistributedMeltReport, FinalizeCommitQcRequest, ForwardActionRequest,
    InitFederationParams, InitGuardianParams, IpRateLimiter, MeltSigRequest, PolicyOverrides,
    RateLimitConfig, RefillCheck, RefillOutputRole, TxObsRequest, ViewChangeResponse,
    DEFAULT_CLOCK_MAX_LAG_SECS, DEFAULT_COLD_SIGN_MAX_SCAN_INDEX, DEFAULT_MAX_REFILL_FEE_GRAINS,
    FEDERATION_CONFIG_FILE, HEADER_BFT_GUARDIAN_ID, HEADER_BFT_NONCE, HEADER_BFT_SIG,
    HEADER_BFT_TIMESTAMP, LOCAL_GUARDIAN_KEY_FILE, PEER_REPLAY_WINDOW_SECS,
};
use scruple_mint_fed::{
    build_single_guardian_setup, generate_local_guardian_keys_from_seeds, BftAction,
    BftActionOutcome, BftLogEntry, BftProposal, CommitQc, DepositObservation, FedStorage,
    FederationConfig, FederationEngine, GovernanceActionKind, GovernanceActionSpec, GovernanceCert,
    GuardianPublicBundle, LocalGuardianSecretFile, MeltPartialSig, MockScrupleL1Rpc,
    MultisigDescriptor, Output, PartialTx, PreCommitQc, PreCommitRequest, PrepareQc, ScrupleL1Rpc,
    TestDigestStarkVerifier, VaultTier,
};

struct LiveGuardianNode {
    guardian_id: u8,
    public_url: String,
    peer_url: String,
    db_path: PathBuf,
    engine: Arc<FederationEngine<MockScrupleL1Rpc, TestDigestStarkVerifier>>,
    driver: Arc<DistributedBftDriver<MockScrupleL1Rpc, TestDigestStarkVerifier>>,
    shutdown_tx: watch::Sender<bool>,
}

fn shutdown_cluster(nodes: &[LiveGuardianNode]) {
    for node in nodes {
        let _ = node.shutdown_tx.send(true);
    }
}

async fn post_peer_authed<T: serde::Serialize>(
    client: &TestHttpClient,
    sender: &LiveGuardianNode,
    target: &LiveGuardianNode,
    path: &str,
    body: &T,
) -> reqwest::Response {
    let body_bytes = serde_json::to_vec(body).unwrap();
    let headers = sender
        .driver
        .build_peer_auth_headers(target.guardian_id, "POST", path, &body_bytes)
        .await
        .unwrap();
    client
        .inner
        .post(format!("{}{path}", target.peer_url))
        .headers(headers)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body_bytes)
        .send()
        .await
        .unwrap()
}

async fn current_leader_idx(nodes: &[LiveGuardianNode]) -> usize {
    for n in nodes {
        let _ = n.driver.sync_from_peers().await;
    }
    let next_seq = nodes
        .iter()
        .map(|n| n.engine.bft_replica_state().unwrap().current_epoch_seq)
        .max()
        .unwrap_or(0)
        + 1;
    let leader_gid = nodes[0].engine.expected_leader(next_seq, 0);
    nodes
        .iter()
        .position(|n| n.guardian_id == leader_gid)
        .unwrap()
}

async fn drive_deposits_as_leader(nodes: &[LiveGuardianNode]) -> DistributedDepositReport {
    let idx = current_leader_idx(nodes).await;
    nodes[idx].driver.tick_distributed_deposits().await.unwrap()
}

async fn drive_melts_as_leader(nodes: &[LiveGuardianNode]) -> DistributedMeltReport {
    let mut total = DistributedMeltReport::default();
    for _ in 0..4 {
        let idx = current_leader_idx(nodes).await;
        let rep = nodes[idx].driver.tick_distributed_melts().await.unwrap();
        let made_progress = rep.batches_proposed > 0
            || rep.batches_broadcast > 0
            || rep.batches_confirmed > 0
            || rep.batches_invalidating > 0
            || rep.batches_refunded > 0;
        total.batches_proposed += rep.batches_proposed;
        total.batches_broadcast += rep.batches_broadcast;
        total.batches_confirmed += rep.batches_confirmed;
        total.batches_invalidating += rep.batches_invalidating;
        total.batches_refunded += rep.batches_refunded;
        if !made_progress {
            break;
        }
    }
    total
}

async fn drive_l1_confirmations_as_leader(nodes: &[LiveGuardianNode]) -> usize {
    let idx = current_leader_idx(nodes).await;
    nodes[idx]
        .driver
        .tick_distributed_l1_confirmations()
        .await
        .unwrap()
}

fn build_single_node_engine_and_driver(
    db_path: &Path,
    bundles: &[GuardianPublicBundle],
    secret: &LocalGuardianSecretFile,
    rpc: MockScrupleL1Rpc,
    peer_urls: BTreeMap<u8, String>,
    timeout: Duration,
) -> (
    Arc<FederationEngine<MockScrupleL1Rpc, TestDigestStarkVerifier>>,
    DistributedBftDriver<MockScrupleL1Rpc, TestDigestStarkVerifier>,
) {
    let (descriptors, quorum, vault_keys) =
        build_single_guardian_setup(Network::Devnet, 3, bundles, secret).unwrap();
    let mut cfg =
        FederationConfig::default_for_network(Network::Devnet, 3, descriptors, 1_800_000_000);
    cfg.fees.swap_fee_grains = 1;
    cfg.fees.min_melt_fee_reserve_grains = 5_000;
    let engine = Arc::new(
        FederationEngine::new(
            cfg,
            quorum,
            vault_keys,
            FedStorage::open(db_path).unwrap(),
            rpc,
            TestDigestStarkVerifier,
        )
        .unwrap(),
    );
    let driver = DistributedBftDriver::new(Arc::clone(&engine), peer_urls, Some(timeout)).unwrap();
    (engine, driver)
}

async fn spawn_four_server_cluster(
    rpc: MockScrupleL1Rpc,
    db_paths: &[PathBuf],
) -> (
    Vec<LiveGuardianNode>,
    Vec<GuardianPublicBundle>,
    Vec<LocalGuardianSecretFile>,
    BTreeMap<u8, String>,
) {
    spawn_four_server_cluster_with_opts(rpc, db_paths, 1_800_000_000, true, |cfg| {
        cfg.fees.swap_fee_grains = 1;
        cfg.fees.min_melt_fee_reserve_grains = 5_000;
    })
    .await
}

async fn spawn_four_server_cluster_with_initial_ts(
    rpc: MockScrupleL1Rpc,
    db_paths: &[PathBuf],
    initial_epoch_ts: u64,
) -> (
    Vec<LiveGuardianNode>,
    Vec<GuardianPublicBundle>,
    Vec<LocalGuardianSecretFile>,
    BTreeMap<u8, String>,
) {
    spawn_four_server_cluster_with_opts(rpc, db_paths, initial_epoch_ts, true, |cfg| {
        cfg.fees.swap_fee_grains = 1;
        cfg.fees.min_melt_fee_reserve_grains = 5_000;
    })
    .await
}

async fn spawn_four_server_cluster_with_opts(
    rpc: MockScrupleL1Rpc,
    db_paths: &[PathBuf],
    initial_epoch_ts: u64,
    fund_hot_pool: bool,
    mut customize_cfg: impl FnMut(&mut FederationConfig),
) -> (
    Vec<LiveGuardianNode>,
    Vec<GuardianPublicBundle>,
    Vec<LocalGuardianSecretFile>,
    BTreeMap<u8, String>,
) {
    let network = Network::Devnet;
    let mut public_listeners = Vec::new();
    let mut peer_listeners = Vec::new();
    let mut public_urls = Vec::new();
    let mut peer_urls_vec = Vec::new();
    let mut peer_url_map = BTreeMap::new();

    for idx in 0..4usize {
        let gid = (idx + 1) as u8;
        let pub_l = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let peer_l = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let pub_url = format!("http://{}", pub_l.local_addr().unwrap());
        let peer_url = format!("http://{}", peer_l.local_addr().unwrap());
        peer_url_map.insert(gid, peer_url.clone());
        public_listeners.push(pub_l);
        peer_listeners.push(peer_l);
        public_urls.push(pub_url);
        peer_urls_vec.push(peer_url);
    }

    let mut bundles = Vec::with_capacity(4);
    let mut secrets = Vec::with_capacity(4);
    for idx in 0..4usize {
        let gid = (idx + 1) as u8;
        let (_cold_seed, secret, bundle) = generate_local_guardian_keys_from_seeds(
            gid,
            format!("guardian-{gid}"),
            public_urls[idx].clone(),
            peer_urls_vec[idx].clone(),
            16,
            16,
            [gid.wrapping_add(10); 64],
            [gid.wrapping_add(50); 64],
            [gid.wrapping_add(90); 32],
        )
        .unwrap();
        bundles.push(bundle);
        secrets.push(secret);
    }

    if fund_hot_pool {
        let (_desc, _q, mut vk) =
            build_single_guardian_setup(network, 3, &bundles, &secrets[0]).unwrap();
        let hot0 = vk.derive_address(VaultTier::HotPayoutPool, 0).unwrap();
        rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0.addr_hash, 5_000_000)]);
        rpc.mine_empty_blocks(3);
    }

    let mut nodes = Vec::with_capacity(4);
    for idx in 0..4usize {
        let gid = (idx + 1) as u8;
        let (descriptors, quorum, vault_keys) =
            build_single_guardian_setup(network, 3, &bundles, &secrets[idx]).unwrap();
        assert!(quorum.is_distributed_single_key());
        assert_eq!(quorum.local_guardian_id(), Some(gid));
        assert!(vault_keys.is_single_guardian_mode());

        let mut cfg =
            FederationConfig::default_for_network(network, 3, descriptors, initial_epoch_ts);
        customize_cfg(&mut cfg);

        let engine = Arc::new(
            FederationEngine::new(
                cfg,
                quorum,
                vault_keys,
                FedStorage::open(&db_paths[idx]).unwrap(),
                rpc.clone(),
                TestDigestStarkVerifier,
            )
            .unwrap(),
        );
        if fund_hot_pool {
            engine.sync_vault_utxos_from_l1().unwrap();
        }

        let driver = Arc::new(
            DistributedBftDriver::new(
                Arc::clone(&engine),
                peer_url_map.clone(),
                Some(Duration::from_millis(800)),
            )
            .unwrap(),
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
        let rx1 = shutdown_rx.clone();
        tokio::spawn(async move {
            let _ = serve_listener(pub_l, public_router, rx1).await;
        });
        tokio::spawn(async move {
            let _ = serve_listener(peer_l, peer_router, shutdown_rx).await;
        });

        nodes.push(LiveGuardianNode {
            guardian_id: gid,
            public_url: public_urls[idx].clone(),
            peer_url: peer_urls_vec[idx].clone(),
            db_path: db_paths[idx].clone(),
            engine,
            driver,
            shutdown_tx,
        });
    }

    (nodes, bundles, secrets, peer_url_map)
}

#[allow(clippy::too_many_arguments)]
async fn fund_mint_and_submit_melt(
    client: &TestHttpClient,
    nodes: &[LiveGuardianNode],
    rpc: &MockScrupleL1Rpc,
    fed_id: Hash32,
    mint_amount: u64,
    secret_byte: u8,
    melt_amount: u64,
    rx_hash: Hash32,
    change_amount: u64,
    change_secret_byte: u8,
    req_id: &str,
) -> (MeltQuote, MeltResponse) {
    let mq = client
        .create_mint_quote(&nodes[0].public_url, mint_amount)
        .await;
    fund_address_on_rpc(rpc, &mq.address, Network::Devnet, mint_amount, 3);
    assert_eq!(drive_deposits_as_leader(nodes).await.quotes_confirmed, 1);

    let secret0: Hash32 = [secret_byte; 32];
    let note_id0 = compute_note_id(&secret0);
    let mint_resp = client
        .mint_single_note(
            &nodes[0].public_url,
            &mq.quote_id,
            mint_amount,
            note_id0,
            None,
        )
        .await;

    let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let melt_q = client
        .create_melt_quote(&nodes[0].public_url, rx_addr, melt_amount)
        .await;

    let cm0 = compute_commitment(&fed_id, 0, mint_amount, &BEARER_LOCK_HASH, &note_id0).unwrap();
    let nf0 = compute_nullifier(&fed_id, 0, &cm0, &secret0);
    let cm_chg = compute_commitment(
        &fed_id,
        0,
        change_amount,
        &BEARER_LOCK_HASH,
        &compute_note_id(&[change_secret_byte; 32]),
    )
    .unwrap();
    let melt_req = build_test_melt_request(
        fed_id,
        req_id,
        &melt_q.quote_id,
        rx_hash,
        melt_amount,
        5_000,
        mint_resp.new_root,
        nf0,
        Some(cm_chg),
    );
    let mresp: MeltResponse = client
        .post_json(&format!("{}/v1/melt/xsl", nodes[0].public_url), &melt_req)
        .await;
    (melt_q, mresp)
}

fn force_test_guardian(gid: u8, force: bool) -> InitGuardianParams {
    InitGuardianParams {
        network: Network::Testnet,
        guardian_id: gid,
        name: format!("guardian-{gid}"),
        api_url: format!("https://g{gid}.example.com"),
        peer_url: format!("http://10.10.0.{gid}:4338"),
        cold_hd_count: 16,
        hot_hd_count: 16,
        force,
    }
}

fn force_test_assembly(confs: Option<u64>, force: bool) -> AssembleFederationParams {
    AssembleFederationParams {
        network: Network::Testnet,
        threshold: 3,
        hot_pool_cap_grains: 50_000_000_000,
        hot_hourly_rate_limit_grains: 5_000_000_000,
        hot_daily_rate_limit_grains: 25_000_000_000,
        standard_confirmations: confs,
        max_total_deposits_grains: None,
        enable_sha256_htlc: true,
        force,
    }
}

#[test]
fn distributed_force_replaces_only_a_federation_that_never_started() {
    let root = tempfile::tempdir().unwrap();
    let mut bundle_paths = Vec::new();
    for gid in 1u8..=4 {
        let pub_out = root.path().join(format!("g{gid}.pub.json"));
        init_guardian_dir(
            &root.path().join(format!("g{gid}")),
            &pub_out,
            force_test_guardian(gid, false),
        )
        .unwrap();
        bundle_paths.push(pub_out);
    }

    // `init-guardian --force` before assembly keeps the old key and the old public bundle.
    let g2 = root.path().join("g2");
    let old_key = std::fs::read(g2.join(LOCAL_GUARDIAN_KEY_FILE)).unwrap();
    let old_bundle = std::fs::read(&bundle_paths[1]).unwrap();
    let out = init_guardian_dir(&g2, &bundle_paths[1], force_test_guardian(2, true)).unwrap();
    let replaced = out.replaced_files_dir.expect("old files moved aside");
    assert_eq!(
        std::fs::read(replaced.join(LOCAL_GUARDIAN_KEY_FILE)).unwrap(),
        old_key
    );
    assert_eq!(
        std::fs::read(replaced.join("public-out-g2.pub.json")).unwrap(),
        old_bundle
    );
    assert_ne!(std::fs::read(&bundle_paths[1]).unwrap(), old_bundle);

    // Re-assembling before the federation starts replaces both its config and its database.
    let g1 = root.path().join("g1");
    let first =
        assemble_federation_dir(&g1, &bundle_paths, force_test_assembly(None, false)).unwrap();
    let second =
        assemble_federation_dir(&g1, &bundle_paths, force_test_assembly(Some(12), true)).unwrap();
    assert_eq!(second.federation_id, first.federation_id);
    let replaced = second.replaced_files_dir.expect("old files moved aside");
    assert!(replaced.join(FEDERATION_CONFIG_FILE).exists());
    assert!(replaced.join("federation.redb").exists());

    // Once it has started, neither re-assembly nor a new guardian key may replace it, even with
    // the same guardians, and the database stays exactly as it was.
    drop(
        load_federation_auto(
            &g1,
            MockScrupleL1Rpc::new(Network::Testnet),
            Some(Network::Testnet),
            None,
        )
        .unwrap(),
    );
    let db_before = std::fs::read(g1.join("federation.redb")).unwrap();
    let key_before = std::fs::read(g1.join(LOCAL_GUARDIAN_KEY_FILE)).unwrap();
    let err = assemble_federation_dir(&g1, &bundle_paths, force_test_assembly(Some(24), true))
        .unwrap_err();
    assert!(err.to_string().contains("refusing --force"), "{err}");
    let err = init_guardian_dir(&g1, &bundle_paths[0], force_test_guardian(1, true)).unwrap_err();
    assert!(err.to_string().contains("refusing --force"), "{err}");
    assert_eq!(
        std::fs::read(g1.join("federation.redb")).unwrap(),
        db_before
    );
    assert_eq!(
        std::fs::read(g1.join(LOCAL_GUARDIAN_KEY_FILE)).unwrap(),
        key_before
    );
}

#[test]
fn init_guardian_without_force_refuses_a_single_host_dir() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("mint");
    init_federation_dir(
        &dir,
        InitFederationParams {
            network: Network::Testnet,
            mode: scruple_cash_core::CustodyMode::SingleNodeDev,
            threshold: 1,
            guardians_total: 1,
            base_url: "http://127.0.0.1:3338".into(),
            hot_pool_cap_grains: 50_000_000_000,
            hot_hourly_rate_limit_grains: 5_000_000_000,
            hot_daily_rate_limit_grains: 25_000_000_000,
            standard_confirmations: None,
            max_total_deposits_grains: None,
            cold_pool_size: 8,
            enable_sha256_htlc: true,
            force: false,
        },
    )
    .unwrap();
    let cfg_before = std::fs::read(dir.join(FEDERATION_CONFIG_FILE)).unwrap();
    let err = init_guardian_dir(
        &dir,
        &root.path().join("g1.pub.json"),
        force_test_guardian(1, false),
    )
    .unwrap_err();
    assert!(err.to_string().contains("refusing to overwrite"), "{err}");
    assert_eq!(
        std::fs::read(dir.join(FEDERATION_CONFIG_FILE)).unwrap(),
        cfg_before
    );
    assert!(!dir.join(LOCAL_GUARDIAN_KEY_FILE).exists());
}

#[test]
fn distributed_ceremony_init_guardian_assemble_and_load_auto() {
    let root = tempfile::tempdir().unwrap();
    let mut dirs = Vec::new();
    let mut bundle_paths = Vec::new();

    // 1. Run `init_guardian_dir` independently for 4 separate servers.
    for gid in 1u8..=4 {
        let gdir = root.path().join(format!("g{gid}"));
        let pub_out = root.path().join(format!("g{gid}.pub.json"));
        let params = InitGuardianParams {
            network: Network::Testnet,
            guardian_id: gid,
            name: format!("guardian-{gid}"),
            api_url: format!("https://g{gid}.example.com"),
            peer_url: format!("http://10.10.0.{gid}:4338"),
            cold_hd_count: 16,
            hot_hd_count: 16,
            force: false,
        };
        let out = init_guardian_dir(&gdir, &pub_out, params.clone()).unwrap();
        assert_eq!(out.guardian_id, gid);
        assert_eq!(out.cold_master_seed_once_hex.len(), 128);

        let key_text = std::fs::read_to_string(gdir.join(LOCAL_GUARDIAN_KEY_FILE)).unwrap();
        assert!(!key_text.contains(&out.cold_master_seed_once_hex));
        let pub_text = std::fs::read_to_string(&pub_out).unwrap();
        assert!(!pub_text.contains(&out.cold_master_seed_once_hex));

        // Refuses overwrite without `--force`.
        assert!(init_guardian_dir(&gdir, &pub_out, params).is_err());

        dirs.push(gdir);
        bundle_paths.push(pub_out);
    }

    // 2. Unsafe 2-of-4 BFT quorum MUST be rejected by `assemble_federation_dir`!
    let unsafe_err = assemble_federation_dir(
        &dirs[0],
        &bundle_paths,
        AssembleFederationParams {
            network: Network::Testnet,
            threshold: 2,
            hot_pool_cap_grains: 50_000_000_000,
            hot_hourly_rate_limit_grains: 5_000_000_000,
            hot_daily_rate_limit_grains: 25_000_000_000,
            standard_confirmations: None,
            max_total_deposits_grains: None,
            enable_sha256_htlc: true,
            force: false,
        },
    )
    .unwrap_err();
    assert!(
        unsafe_err.to_string().contains("3M") || unsafe_err.to_string().contains("unsafe"),
        "unexpected unsafe quorum error: {unsafe_err}"
    );

    // 3. Safe 3-of-4 assembly across all 4 servers converges to IDENTICAL federation_id & vault addresses!
    let mut outputs = Vec::new();
    for (idx, gdir) in dirs.iter().enumerate() {
        let out = assemble_federation_dir(
            gdir,
            &bundle_paths,
            AssembleFederationParams {
                network: Network::Testnet,
                threshold: 3,
                hot_pool_cap_grains: 123_456_789_000,
                hot_hourly_rate_limit_grains: 9_876_543_210,
                hot_daily_rate_limit_grains: 45_678_901_234,
                standard_confirmations: None,
                max_total_deposits_grains: None,
                enable_sha256_htlc: true,
                force: false,
            },
        )
        .unwrap();
        assert_eq!(out.local_guardian_id, (idx + 1) as u8);
        assert_eq!(out.peer_urls.len(), 4);
        outputs.push(out);
    }
    for out in &outputs[1..] {
        assert_eq!(out.federation_id, outputs[0].federation_id);
        assert_eq!(out.cold_vault_address, outputs[0].cold_vault_address);
        assert_eq!(out.hot_pool_address, outputs[0].hot_pool_address);
    }

    // 4. `load_federation_auto` detects distributed single-key mode & preserves custom limits (H6).
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    for (idx, gdir) in dirs.iter().enumerate() {
        let loaded = load_federation_auto(
            gdir,
            rpc.clone(),
            Some(Network::Testnet),
            Some(PolicyOverrides::default()),
        )
        .unwrap();
        assert!(loaded.distributed);
        assert_eq!(loaded.peer_urls.len(), 4);
        assert!(loaded.engine.quorum().is_distributed_single_key());
        assert_eq!(
            loaded.engine.quorum().local_guardian_id(),
            Some((idx + 1) as u8)
        );
        assert_eq!(loaded.engine.info().unwrap().epoch_timestamp, 0);
        let pol = &loaded.engine.config().hot_signer_policy;
        assert_eq!(pol.hot_pool_cap_grains, 123_456_789_000);
        assert_eq!(pol.hot_hourly_rate_limit_grains, 9_876_543_210);
        assert_eq!(pol.hot_daily_rate_limit_grains, 45_678_901_234);
    }
}

#[tokio::test]
async fn four_server_distributed_http_bft_full_lifecycle_failover_and_catchup() {
    let dir = tempfile::tempdir().unwrap();
    let db_paths = make_db_paths(dir.path(), "", 4);
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let (mut nodes, bundles, secrets, peer_url_map) =
        spawn_four_server_cluster(rpc.clone(), &db_paths).await;
    let client = TestHttpClient::new();
    let fed_id = nodes[0].engine.federation_id();

    // 0. Verify peer routes are isolated onto `--peer-bind` & forged peer requests rejected!
    assert_eq!(
        client
            .get_raw(&format!("{}/internal/v1/bft/log", nodes[0].public_url))
            .await
            .status(),
        404
    );

    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(!client
        .post_raw(
            &format!("{}/internal/v1/bft/forward", nodes[0].peer_url),
            &ForwardActionRequest {
                federation_id: fed_id,
                from_guardian_id: 2,
                min_view: 0,
                timestamp_unix: now_ts,
                nonce: [0x11; 16],
                view_change_msgs: vec![],
                action: BftAction::ResetCircuitBreaker {
                    gov_cert: GovernanceCert {
                        federation_id: fed_id,
                        action_kind: GovernanceActionKind::ResetCircuitBreaker,
                        payload_hash: GovernanceCert::payload_hash_reset_circuit_breaker(),
                        nonce: 1,
                        max_epoch_seq: 100,
                        sigs: vec![],
                    },
                },
                sig: vec![0xDE; 64],
            },
        )
        .await
        .status()
        .is_success());

    assert!(!client
        .post_raw(
            &format!("{}/internal/v1/bft/tx-obs", nodes[0].peer_url),
            &TxObsRequest {
                federation_id: fed_id,
                from_guardian_id: 2,
                timestamp_unix: now_ts,
                nonce: [0x22; 16],
                txids: vec![[0x11; 32]],
                sig: vec![0xAD; 64],
            },
        )
        .await
        .status()
        .is_success());

    assert!(!client
        .post_raw(
            &format!("{}/internal/v1/bft/melt-sig", nodes[0].peer_url),
            &MeltSigRequest {
                federation_id: fed_id,
                from_guardian_id: 2,
                timestamp_unix: now_ts,
                nonce: [0x33; 16],
                batch_id: "batch_fake".into(),
                is_anti_zombie: false,
                sig: vec![0xBE; 64],
            },
        )
        .await
        .status()
        .is_success());

    // 1. Client posts `CreateMintQuote` to a FOLLOWER!
    let seq1_leader = nodes[0].engine.expected_leader(1, 0);
    let follower_idx = nodes
        .iter()
        .position(|n| n.guardian_id != seq1_leader)
        .unwrap();
    let quote = client
        .create_mint_quote(&nodes[follower_idx].public_url, 200_000)
        .await;
    assert_eq!(quote.state, MintQuoteState::Unpaid);

    // 2. Credit L1 deposit, mine confirmations, and run distributed deposit consensus!
    fund_address_on_rpc(&rpc, &quote.address, Network::Devnet, 200_000, 3);
    assert_eq!(drive_deposits_as_leader(&nodes).await.quotes_confirmed, 1);
    assert_eq!(
        client
            .get_mint_quote(&nodes[0].public_url, &quote.quote_id)
            .await
            .state,
        MintQuoteState::Paid
    );

    // 3. Mint via public HTTP on guardian 3 -> returns MintResponse with >= 3 ML-DSA-65 sigs!
    let secret0: Hash32 = [0xA1; 32];
    let note_id0 = compute_note_id(&secret0);
    let mint_resp = client
        .mint_single_note(
            &nodes[2].public_url,
            &quote.quote_id,
            200_000,
            note_id0,
            None,
        )
        .await;
    assert_eq!(mint_resp.leaf_indices, vec![0]);
    assert!(mint_resp.guardian_sigs.len() >= 3);

    // 4. Swap via public HTTP on guardian 4 -> returns SwapResponse with >= 3 ML-DSA-65 sigs!
    let cm0 = compute_commitment(&fed_id, 0, 200_000, &BEARER_LOCK_HASH, &note_id0).unwrap();
    let nf0 = compute_nullifier(&fed_id, 0, &cm0, &secret0);
    let secret1: Hash32 = [0xB2; 32];
    let note_id1 = compute_note_id(&secret1);
    let cm1 = compute_commitment(&fed_id, 0, 199_999, &BEARER_LOCK_HASH, &note_id1).unwrap();
    let swap_req =
        build_test_swap_request(fed_id, "req_dist_swap_1", mint_resp.new_root, nf0, cm1, 1);
    let swap_resp: SwapResponse = client
        .post_json(&format!("{}/v1/swap", nodes[3].public_url), &swap_req)
        .await;
    assert_eq!(swap_resp.leaf_indices, vec![1]);
    assert!(swap_resp.guardian_sigs.len() >= 3);

    // 5. Melt via public HTTP + distributed SQIsign 3-of-4 partial signature assembly + L1 confirm!
    let rx_hash: Hash32 = [0x77; 32];
    let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let melt_quote = client
        .create_melt_quote(&nodes[1].public_url, rx_addr, 100_000)
        .await;

    let nf1 = compute_nullifier(&fed_id, 0, &cm1, &secret1);
    let cm_chg = compute_commitment(
        &fed_id,
        0,
        94_999,
        &BEARER_LOCK_HASH,
        &compute_note_id(&[0xC3; 32]),
    )
    .unwrap();
    let melt_req = build_test_melt_request(
        fed_id,
        "req_dist_melt_1",
        &melt_quote.quote_id,
        rx_hash,
        100_000,
        5_000,
        swap_resp.new_root,
        nf1,
        Some(cm_chg),
    );
    let melt_resp: MeltResponse = client
        .post_json(&format!("{}/v1/melt/xsl", nodes[0].public_url), &melt_req)
        .await;
    assert_eq!(melt_resp.state, MeltState::Pending);

    let melt_rep = drive_melts_as_leader(&nodes).await;
    assert_eq!(melt_rep.batches_proposed, 1);
    assert_eq!(melt_rep.batches_broadcast, 1);

    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(2);
    assert_eq!(drive_l1_confirmations_as_leader(&nodes).await, 1);

    let l1_utxos = rpc.utxos(&[rx_hash]).unwrap();
    assert_eq!(l1_utxos.len(), 1);
    assert_eq!(l1_utxos[0].utxo.output.amount, 100_000);

    let root0: MerkleRootResponse = client
        .get_json(&format!("{}/v1/merkle/root/0", nodes[0].public_url))
        .await;
    assert_eq!(root0.leaf_count, 3);
    assert!(root0.guardian_sigs.len() >= 3);

    for node in &nodes {
        let mr: MerkleRootResponse = client
            .get_json(&format!("{}/v1/merkle/root/0", node.public_url))
            .await;
        assert_eq!(mr.anchor_root, root0.anchor_root);
        assert_eq!(mr.leaf_count, 3);
        assert!(mr.guardian_sigs.len() >= 3);

        let mq = client
            .get_melt_quote(&node.public_url, &melt_quote.quote_id)
            .await;
        assert_eq!(mq.state, MeltState::Confirmed);
        assert_eq!(mq.change_leaf_indices, vec![2]);

        let cs: CheckStateResponse = client
            .post_json(
                &format!("{}/v1/checkstate", node.public_url),
                &CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf0, nf1],
                },
            )
            .await;
        assert_eq!(
            cs.states,
            vec![NullifierState::Spent, NullifierState::Spent]
        );
    }

    // 6. LEADER FAILOVER + AUTOMATIC VIEW CHANGE + OFFLINE GUARDIAN CATCH-UP!
    let cur_seq = nodes[0]
        .engine
        .bft_replica_state()
        .unwrap()
        .current_epoch_seq;
    let next_leader_gid = nodes[0].engine.expected_leader(cur_seq + 1, 0);
    let kill_idx = nodes
        .iter()
        .position(|n| n.guardian_id == next_leader_gid)
        .unwrap();

    let killed_db = nodes[kill_idx].db_path.clone();
    let _ = nodes[kill_idx].shutdown_tx.send(true);
    drop(nodes.remove(kill_idx));
    tokio::time::sleep(Duration::from_millis(100)).await;

    let failover_q1 = client.create_mint_quote(&nodes[0].public_url, 45_000).await;
    assert_eq!(failover_q1.amount_grains, 45_000);
    let failover_q2 = client.create_mint_quote(&nodes[1].public_url, 55_000).await;
    assert_eq!(failover_q2.amount_grains, 55_000);

    let target_replica = nodes[0].engine.bft_replica_state().unwrap();
    assert_eq!(target_replica.current_epoch_seq, cur_seq + 2);

    let secret_idx = (next_leader_gid - 1) as usize;
    let (restarted_engine, restarted_driver) = build_single_node_engine_and_driver(
        &killed_db,
        &bundles,
        &secrets[secret_idx],
        rpc.clone(),
        peer_url_map,
        Duration::from_millis(800),
    );
    assert_eq!(
        restarted_engine
            .bft_replica_state()
            .unwrap()
            .current_epoch_seq,
        cur_seq
    );
    assert_eq!(restarted_driver.sync_from_peers().await.unwrap(), 2);
    let caught_up = restarted_engine.bft_replica_state().unwrap();
    assert_eq!(
        caught_up.current_epoch_seq,
        target_replica.current_epoch_seq
    );
    assert_eq!(caught_up.last_epoch_hash, target_replica.last_epoch_hash);
    assert_eq!(
        restarted_engine
            .get_mint_quote(&failover_q1.quote_id)
            .unwrap()
            .amount_grains,
        45_000
    );
    assert_eq!(
        restarted_engine
            .get_mint_quote(&failover_q2.quote_id)
            .unwrap()
            .amount_grains,
        55_000
    );

    shutdown_cluster(&nodes);
}

#[tokio::test]
async fn distributed_bft_audit_hardening_c2_c3_c4_h2_h3_m4() {
    let dir = tempfile::tempdir().unwrap();
    let db_paths = make_db_paths(dir.path(), "audit_", 4);
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let (nodes, bundles, secrets, peer_url_map) =
        spawn_four_server_cluster(rpc.clone(), &db_paths).await;
    let client = TestHttpClient::new();
    let fed_id = nodes[0].engine.federation_id();

    // --- 1. C4: Unauthenticated GET peer routes MUST return 401, and replayed nonces MUST be rejected! ---
    for path in [
        "/internal/v1/bft/log?from_seq=1&limit=10",
        "/internal/v1/bft/deposit-obs",
        "/internal/v1/bft/clock-sample?epoch_seq=1",
    ] {
        assert_eq!(
            client
                .get_raw(&format!("{}{path}", nodes[0].peer_url))
                .await
                .status(),
            401,
            "unauthenticated GET {path} must return 401"
        );
    }

    let sample_pq = "/internal/v1/bft/clock-sample?epoch_seq=1";
    let auth_headers = nodes[1]
        .driver
        .build_peer_auth_headers(nodes[0].guardian_id, "GET", sample_pq, &[])
        .await
        .unwrap();
    assert_eq!(
        client
            .inner
            .get(format!("{}{sample_pq}", nodes[0].peer_url))
            .headers(auth_headers.clone())
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .inner
            .get(format!("{}{sample_pq}", nodes[0].peer_url))
            .headers(auth_headers)
            .send()
            .await
            .unwrap()
            .status(),
        401,
        "replayed GET peer auth nonce MUST be rejected with 401"
    );

    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut tx_req = TxObsRequest {
        federation_id: fed_id,
        from_guardian_id: 2,
        timestamp_unix: now_ts,
        nonce: [0x5A; 16],
        txids: vec![[0x01; 32]],
        sig: Vec::new(),
    };
    tx_req.sig = nodes[1]
        .engine
        .quorum()
        .sign_local_digest(&tx_req.digest())
        .unwrap()
        .signature;
    let tx_obs_path = "/internal/v1/bft/tx-obs";
    let tx_obs_url = format!("{}{tx_obs_path}", nodes[0].peer_url);
    assert_eq!(
        client.post_raw(&tx_obs_url, &tx_req).await.status(),
        401,
        "unauthenticated POST /internal/v1/bft/tx-obs MUST return 401"
    );
    assert_eq!(
        post_peer_authed(&client, &nodes[1], &nodes[0], tx_obs_path, &tx_req)
            .await
            .status(),
        200
    );
    assert_eq!(
        post_peer_authed(&client, &nodes[1], &nodes[0], tx_obs_path, &tx_req)
            .await
            .status(),
        401,
        "replayed POST TxObsRequest inner nonce MUST be rejected with 401 even under fresh x-bft-* headers"
    );

    // --- 2. C2: Single-peer view-change bomb (`u64::MAX`) rejected, and 1 peer cannot bump view while leader is live! ---
    let vc_path = "/internal/v1/bft/view-change";
    let vc_url = format!("{}{vc_path}", nodes[0].peer_url);
    assert_eq!(
        client
            .post_raw(&vc_url, &nodes[1].engine.build_view_change(1).unwrap())
            .await
            .status(),
        401,
        "unauthenticated POST /internal/v1/bft/view-change MUST return 401"
    );
    assert!(
        !post_peer_authed(
            &client,
            &nodes[1],
            &nodes[0],
            vc_path,
            &nodes[1].engine.build_view_change(u64::MAX).unwrap()
        )
        .await
        .status()
        .is_success(),
        "unbounded u64::MAX view-change bomb MUST be rejected"
    );
    let single_resp: ViewChangeResponse = post_peer_authed(
        &client,
        &nodes[1],
        &nodes[0],
        vc_path,
        &nodes[1].engine.build_view_change(1).unwrap(),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(
        single_resp.current_view, 0,
        "1 single peer MUST NOT advance view while leader is alive and quorum < M"
    );
    assert!(!single_resp.accepted);

    // --- 3. C3: Distributed Melt Anti-Zombie Timeout Recovery ---
    let (melt_q, _) = fund_mint_and_submit_melt(
        &client,
        &nodes,
        &rpc,
        fed_id,
        120_000,
        0xD1,
        60_000,
        [0x88; 32],
        55_000,
        0xD2,
        "req_az_melt",
    )
    .await;
    let rep1 = drive_melts_as_leader(&nodes).await;
    assert_eq!(rep1.batches_proposed, 1);
    assert_eq!(rep1.batches_broadcast, 1);

    // --- 4. H2: Byzantine peer returning 100 forged log entries MUST NOT break `sync_from_peers()`! ---
    let forged_entries: Arc<Vec<BftLogEntry>> = Arc::new(
        (1..=100u64)
            .map(|seq| BftLogEntry {
                epoch_seq: seq,
                proposal: BftProposal {
                    federation_id: fed_id,
                    epoch_seq: seq,
                    view: 0,
                    prev_epoch_hash: [0xEE; 32],
                    proposer_id: 1,
                    epoch_timestamp: 1_800_000_000,
                    action: BftAction::ResetCircuitBreaker {
                        gov_cert: GovernanceCert {
                            federation_id: fed_id,
                            action_kind: GovernanceActionKind::ResetCircuitBreaker,
                            payload_hash: GovernanceCert::payload_hash_reset_circuit_breaker(),
                            nonce: seq,
                            max_epoch_seq: 1000,
                            sigs: vec![],
                        },
                    },
                    proposer_sig: vec![0xFF; 64],
                    high_qc: None,
                },
                prepare_qc: PrepareQc {
                    federation_id: fed_id,
                    epoch_seq: seq,
                    view: 0,
                    proposal_hash: [0xAA; 32],
                    action_digest: [0xCC; 32],
                    votes: vec![],
                },
                pre_commit_qc: PreCommitQc {
                    federation_id: fed_id,
                    epoch_seq: seq,
                    view: 0,
                    proposal_hash: [0xAA; 32],
                    action_digest: [0xCC; 32],
                    votes: vec![],
                },
                commit_qc: CommitQc {
                    federation_id: fed_id,
                    epoch_seq: seq,
                    view: 0,
                    proposal_hash: [0xAA; 32],
                    result_epoch_id: seq,
                    result_tree_id: 0,
                    result_leaf_count: 0,
                    result_anchor_root: [0xBB; 32],
                    epoch_timestamp: 1_800_000_000,
                    votes: vec![],
                },
                result_epoch_id: seq,
                result_anchor_root: [0xBB; 32],
            })
            .collect(),
    );
    let (bad_log_url, bad_tx) = spawn_mock_router(Router::new().route(
        "/internal/v1/bft/log",
        get(move || {
            let data = Arc::clone(&forged_entries);
            async move { Json((*data).clone()) }
        }),
    ))
    .await;

    let mut mixed_peers = peer_url_map.clone();
    mixed_peers.insert(3, bad_log_url);
    let (_lag_engine, lag_driver) = build_single_node_engine_and_driver(
        &dir.path().join("lagging_g4.redb"),
        &bundles,
        &secrets[3],
        rpc.clone(),
        mixed_peers,
        Duration::from_secs(2),
    );
    let replayed = lag_driver.sync_from_peers().await.unwrap();
    assert_eq!(
        replayed as u64,
        nodes[0].engine.bft_replica_state().unwrap().current_epoch_seq,
        "H2: sync_from_peers MUST skip Byzantine 100-entry forged peer and catch up from honest peers"
    );
    let _ = bad_tx.send(true);

    // Continue C3: evict melt tx from L1 mempool and advance consensus clock past melt_timeout_secs!
    let active_batches = nodes[0].engine.list_active_melt_batches().unwrap();
    assert_eq!(active_batches.len(), 1);
    assert!(rpc.evict_from_mempool(&active_batches[0].l1_txid));

    let future_ts = nodes[0].engine.info().unwrap().epoch_timestamp + 90_000;
    for node in &nodes {
        node.engine
            .set_consensus_timestamp_for_test(future_ts)
            .unwrap();
    }

    let rep_az = drive_melts_as_leader(&nodes).await;
    assert_eq!(rep_az.batches_invalidating, 1);
    assert_eq!(rep_az.batches_refunded, 0);

    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(2);
    assert_eq!(drive_melts_as_leader(&nodes).await.batches_refunded, 1);
    for node in &nodes {
        assert_eq!(
            node.engine.get_melt_quote(&melt_q.quote_id).unwrap().state,
            MeltState::Refunded
        );
    }

    // --- 5. H3: Byzantine peer returning validly signed `confirmations = 0` DepositObservation MUST NOT block deposits! ---
    let mq_h3 = client.create_mint_quote(&nodes[0].public_url, 75_000).await;
    let (dep_txid_h3, _) = fund_address_on_rpc(&rpc, &mq_h3.address, Network::Devnet, 75_000, 3);

    let h3_next_seq = nodes[0]
        .engine
        .bft_replica_state()
        .unwrap()
        .current_epoch_seq
        + 1;
    let h3_leader_gid = nodes[0].engine.expected_leader(h3_next_seq, 0);
    let h3_leader_idx = nodes
        .iter()
        .position(|n| n.guardian_id == h3_leader_gid)
        .unwrap();
    let h3_byz_idx = nodes
        .iter()
        .position(|n| n.guardian_id != h3_leader_gid)
        .unwrap();
    let h3_byz_gid = nodes[h3_byz_idx].guardian_id;

    let mut zero_conf_obs = DepositObservation {
        federation_id: fed_id,
        quote_id: mq_h3.quote_id.clone(),
        l1_txid: dep_txid_h3,
        confirmed_grains: 75_000,
        confirmations: 0,
        credited_outpoints: vec![(dep_txid_h3, 0)],
        guardian_id: h3_byz_gid,
        sig: Vec::new(),
    };
    zero_conf_obs.sig = nodes[h3_byz_idx]
        .engine
        .quorum()
        .sign_local_digest(&zero_conf_obs.digest())
        .unwrap()
        .signature;
    let byz_obs_vec = Arc::new(vec![zero_conf_obs]);
    let (byz_dep_url, byz_dep_tx) = spawn_mock_router(Router::new().route(
        "/internal/v1/bft/deposit-obs",
        get(move || {
            let v = Arc::clone(&byz_obs_vec);
            async move { Json((*v).clone()) }
        }),
    ))
    .await;

    let mut h3_peers = peer_url_map.clone();
    h3_peers.insert(h3_byz_gid, byz_dep_url);
    let h3_driver = DistributedBftDriver::new(
        Arc::clone(&nodes[h3_leader_idx].engine),
        h3_peers,
        Some(Duration::from_secs(2)),
    )
    .unwrap();
    assert_eq!(
        h3_driver
            .tick_distributed_deposits()
            .await
            .unwrap()
            .quotes_confirmed,
        1,
        "H3: Byzantine peer's validly signed confirmations=0 observation MUST be filtered out before grouping"
    );
    let _ = byz_dep_tx.send(true);
    let _ = nodes[h3_byz_idx].driver.sync_from_peers().await.unwrap();

    // --- 6. M4: Blackholed peer (accepts TCP, sleeps forever) MUST NOT stall 3-of-4 quorum! ---
    let blackhole_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let blackhole_url = format!("http://{}", blackhole_listener.local_addr().unwrap());
    let blackhole_task = tokio::spawn(async move {
        while let Ok((_sock, _)) = blackhole_listener.accept().await {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                let _ = _sock;
            });
        }
    });

    let next_seq = nodes[0]
        .engine
        .bft_replica_state()
        .unwrap()
        .current_epoch_seq
        + 1;
    let next_leader_gid = nodes[0].engine.expected_leader(next_seq, 0);
    let leader_idx = nodes
        .iter()
        .position(|n| n.guardian_id == next_leader_gid)
        .unwrap();
    let victim_peer_gid = nodes
        .iter()
        .find(|n| n.guardian_id != next_leader_gid)
        .unwrap()
        .guardian_id;

    let mut m4_peers = peer_url_map.clone();
    m4_peers.insert(victim_peer_gid, blackhole_url);
    let m4_driver = DistributedBftDriver::new(
        Arc::clone(&nodes[leader_idx].engine),
        m4_peers,
        Some(Duration::from_secs(8)),
    )
    .unwrap();

    let started = Instant::now();
    let m4_out = m4_driver
        .execute_create_mint_quote(&MintQuoteRequest {
            amount_grains: 33_000,
            claim_pubkey: test_claim_keypair().0,
        })
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert!(matches!(
        m4_out,
        scruple_mint_fed::BftActionOutcome::MintQuote(_)
    ));
    assert!(
        elapsed < Duration::from_secs(2),
        "M4: blackholed peer stalled quorum for {elapsed:?} (expected < 2s with 8s peer timeout)"
    );
    blackhole_task.abort();

    shutdown_cluster(&nodes);
}

#[tokio::test]
async fn wave2_c3_c7_h4_h5_m1_distributed_http_regressions() {
    let dir = tempfile::tempdir().unwrap();
    let db_paths = make_db_paths(dir.path(), "w2_", 4);
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let (nodes, _bundles, _secrets, peer_url_map) =
        spawn_four_server_cluster(rpc.clone(), &db_paths).await;
    let client = TestHttpClient::new();
    let fed_id = nodes[0].engine.federation_id();

    // --- 1. C7-driver: Distributed `POST /v1/mint/quote/xsl` immediately returns >= M valid guardian_sigs! ---
    let seq1_leader = nodes[0].engine.expected_leader(1, 0);
    let follower_idx = nodes
        .iter()
        .position(|n| n.guardian_id != seq1_leader)
        .unwrap();
    let mq = client
        .create_mint_quote(&nodes[follower_idx].public_url, 120_000)
        .await;
    assert!(
        mq.guardian_sigs.len() >= 3,
        "C7: distributed POST /v1/mint/quote/xsl MUST immediately return >= M guardian_sigs, got {}",
        mq.guardian_sigs.len()
    );
    let mq_digest = compute_mint_quote_attestation_digest_for(
        &fed_id,
        &mq.quote_id,
        &mq.address,
        mq.amount_grains,
        mq.expiry_unix,
        mq.claim_pubkey.as_ref(),
    );
    nodes[0]
        .engine
        .quorum()
        .verify_quorum_digest(&mq_digest, &mq.guardian_sigs)
        .expect("C7: returned MintQuote guardian_sigs must verify against ML-DSA-65 quorum");

    // --- 2. C3: Forwarding unauthorized governance actions OR internal leader-only actions MUST be rejected! ---
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let sign_forward = |sender_idx: usize, nonce_byte: u8, action: BftAction| {
        let mut req = ForwardActionRequest {
            federation_id: fed_id,
            from_guardian_id: nodes[sender_idx].guardian_id,
            min_view: 0,
            timestamp_unix: now_ts,
            nonce: [nonce_byte; 16],
            view_change_msgs: vec![],
            action,
            sig: Vec::new(),
        };
        req.sig = nodes[sender_idx]
            .engine
            .quorum()
            .sign_local_digest(&req.digest())
            .unwrap()
            .signature;
        req
    };

    let fwd_path = "/internal/v1/bft/forward";
    for (nonce, action, msg) in [
        (
            0x71,
            BftAction::EnterMigrating {
                target_fed_id: [0x99; 32],
                deadline_unix: now_ts + 100_000,
                gov_cert: GovernanceCert {
                    federation_id: fed_id,
                    action_kind: GovernanceActionKind::EnterMigrating,
                    payload_hash: GovernanceCert::payload_hash_enter_migrating(
                        &[0x99; 32],
                        now_ts + 100_000,
                    ),
                    nonce: 1,
                    max_epoch_seq: 100,
                    sigs: vec![],
                },
            },
            "C3: forwarding EnterMigrating without valid GovernanceCert MUST be rejected",
        ),
        (
            0x72,
            BftAction::ResetCircuitBreaker {
                gov_cert: GovernanceCert {
                    federation_id: fed_id,
                    action_kind: GovernanceActionKind::ResetCircuitBreaker,
                    payload_hash: GovernanceCert::payload_hash_reset_circuit_breaker(),
                    nonce: 2,
                    max_epoch_seq: 100,
                    sigs: vec![],
                },
            },
            "C3: forwarding ResetCircuitBreaker without valid GovernanceCert MUST be rejected",
        ),
        (
            0x73,
            BftAction::ConfirmDeposit {
                quote_id: mq.quote_id.clone(),
                l1_txid: [0x55; 32],
                confirmed_grains: 120_000,
                confirmations: 6,
                credited_outpoints: vec![([0x55; 32], 0)],
                observations: vec![],
            },
            "C3: forwarding internal leader-only ConfirmDeposit MUST be rejected on /forward",
        ),
    ] {
        let req = sign_forward(1, nonce, action);
        assert!(
            !post_peer_authed(&client, &nodes[1], &nodes[0], fwd_path, &req)
                .await
                .status()
                .is_success(),
            "{msg}"
        );
    }

    // --- 3. M1C: Unauthenticated `POST /internal/v1/bft/commit-qc` MUST return 401 Unauthorized! ---
    assert_eq!(
        client
            .post_raw(
                &format!("{}/internal/v1/bft/commit-qc", nodes[0].peer_url),
                &FinalizeCommitQcRequest {
                    federation_id: fed_id,
                    epoch_seq: 1,
                    commit_qc: CommitQc {
                        federation_id: fed_id,
                        epoch_seq: 1,
                        view: 0,
                        proposal_hash: [0x11; 32],
                        result_epoch_id: 1,
                        result_tree_id: 0,
                        result_leaf_count: 0,
                        result_anchor_root: [0x22; 32],
                        epoch_timestamp: now_ts,
                        votes: vec![],
                    },
                },
            )
            .await
            .status(),
        401,
        "M1C: unauthenticated POST /internal/v1/bft/commit-qc MUST return 401 Unauthorized"
    );

    // --- 4. M1B: `POST /v1/melt/xsl` with missing quote_id rejected immediately (404) without BFT epoch! ---
    let seq_before_bad_melt = nodes[0]
        .engine
        .bft_replica_state()
        .unwrap()
        .current_epoch_seq;
    let bad_melt_resp = client
        .post_raw(
            &format!("{}/v1/melt/xsl", nodes[0].public_url),
            &MeltRequest {
                request_id: "req_missing_quote".into(),
                quote_id: "mq_does_not_exist".into(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: [0u8; 32],
                nullifiers: vec![[0xAA; 32]],
                out_commitments: vec![],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: [0u8; 32],
                stark_proof_b64: BASE64_STD.encode([0x01; 32]),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            },
        )
        .await;
    assert_eq!(bad_melt_resp.status(), 404);
    assert_eq!(
        nodes[0]
            .engine
            .bft_replica_state()
            .unwrap()
            .current_epoch_seq,
        seq_before_bad_melt,
        "M1B: missing melt quote must be rejected before BFT consensus"
    );

    // --- 5. H4: Fast Byzantine peer returning valid ML-DSA-65 + EMPTY SQIsign sigs MUST be rejected ---
    fund_address_on_rpc(&rpc, &mq.address, Network::Devnet, 120_000, 3);
    assert_eq!(drive_deposits_as_leader(&nodes).await.quotes_confirmed, 1);

    let secret0: Hash32 = [0xE1; 32];
    let note_id0 = compute_note_id(&secret0);
    let mint_resp = client
        .mint_single_note(&nodes[0].public_url, &mq.quote_id, 120_000, note_id0, None)
        .await;

    let rx_hash: Hash32 = [0x66; 32];
    let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let melt_q = client
        .create_melt_quote(&nodes[0].public_url, rx_addr, 60_000)
        .await;

    let cm0 = compute_commitment(&fed_id, 0, 120_000, &BEARER_LOCK_HASH, &note_id0).unwrap();
    let nf0 = compute_nullifier(&fed_id, 0, &cm0, &secret0);
    let cm_chg = compute_commitment(
        &fed_id,
        0,
        55_000,
        &BEARER_LOCK_HASH,
        &compute_note_id(&[0xE2; 32]),
    )
    .unwrap();
    let melt_req = build_test_melt_request(
        fed_id,
        "req_h4_melt",
        &melt_q.quote_id,
        rx_hash,
        60_000,
        5_000,
        mint_resp.new_root,
        nf0,
        Some(cm_chg),
    );
    let _mresp: MeltResponse = client
        .post_json(&format!("{}/v1/melt/xsl", nodes[0].public_url), &melt_req)
        .await;

    let prop_leader_idx = current_leader_idx(&nodes).await;
    assert_eq!(
        nodes[prop_leader_idx]
            .driver
            .tick_distributed_melts()
            .await
            .unwrap()
            .batches_proposed,
        1
    );

    let b_leader_idx = current_leader_idx(&nodes).await;
    let active_batches = nodes[b_leader_idx]
        .engine
        .list_active_melt_batches()
        .unwrap();
    assert_eq!(active_batches.len(), 1);
    let batch_id = active_batches[0].batch_id.clone();
    let batch_txid = active_batches[0].l1_txid;

    let byz_idx = nodes
        .iter()
        .position(|n| n.guardian_id != nodes[b_leader_idx].guardian_id)
        .unwrap();
    let byz_gid = nodes[byz_idx].guardian_id;
    let mut bad_partial = MeltPartialSig {
        federation_id: fed_id,
        batch_id,
        l1_txid: batch_txid,
        guardian_id: byz_gid,
        sigs: vec![],
        mldsa_sig: Vec::new(),
    };
    bad_partial.mldsa_sig = nodes[byz_idx]
        .engine
        .quorum()
        .sign_local_digest(&bad_partial.digest())
        .unwrap()
        .signature;
    let bad_partial_arc = Arc::new(bad_partial);

    let (byz_url, byz_tx) = spawn_mock_router(Router::new().route(
        "/internal/v1/bft/melt-sig",
        post(move || {
            let p = Arc::clone(&bad_partial_arc);
            async move { Json((*p).clone()) }
        }),
    ))
    .await;

    let mut h4_peers = peer_url_map.clone();
    h4_peers.insert(byz_gid, byz_url);
    let h4_driver = DistributedBftDriver::new(
        Arc::clone(&nodes[b_leader_idx].engine),
        h4_peers,
        Some(Duration::from_secs(2)),
    )
    .unwrap();
    assert_eq!(
        h4_driver
            .tick_distributed_melts()
            .await
            .unwrap()
            .batches_broadcast,
        1,
        "H4: fast Byzantine empty-SQIsign MeltPartialSig MUST be rejected before abort_all() so honest 3-of-4 quorum broadcasts!"
    );
    let _ = byz_tx.send(true);

    shutdown_cluster(&nodes);
}

#[tokio::test]
async fn distributed_fast_conf_reorg_http_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let db_paths = make_db_paths(tmp.path(), "fast_reorg_", 4);
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);

    let (nodes, _bundles, _secrets, _peer_url_map) =
        spawn_four_server_cluster_with_opts(rpc.clone(), &db_paths, 1_800_000_000, false, |cfg| {
            cfg.l1_policy.fast_confirmations = Some(2);
            cfg.l1_policy.standard_confirmations = 6;
            cfg.l1_policy.fast_mint_max_grains = 100_000;
        })
        .await;

    let client = TestHttpClient::new();
    let fast_confs = nodes[0]
        .engine
        .config()
        .l1_policy
        .fast_confirmations
        .expect("fast confirmations enabled");
    assert!(fast_confs < nodes[0].engine.config().l1_policy.standard_confirmations);

    // 1. Unauthenticated GET /internal/v1/bft/fast-reorg-observations MUST return 401.
    assert_eq!(
        client
            .get_raw(&format!(
                "{}/internal/v1/bft/fast-reorg-observations",
                nodes[0].peer_url
            ))
            .await
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    // 2. Create fast-confirmed mint quote, pay with `fast_confs` confirmations, and mint eCash.
    let fast_amt = 40_000u64.min(nodes[0].engine.config().l1_policy.fast_mint_max_grains);
    let mq = client
        .create_mint_quote(&nodes[1].public_url, fast_amt)
        .await;
    fund_address_on_rpc(
        &rpc,
        &mq.address,
        Network::Devnet,
        fast_amt,
        fast_confs.saturating_sub(1),
    );
    assert_eq!(drive_deposits_as_leader(&nodes).await.quotes_confirmed, 1);

    let mint_resp = client
        .mint_single_note(
            &nodes[2].public_url,
            &mq.quote_id,
            fast_amt,
            compute_note_id(&[0x7A; 32]),
            None,
        )
        .await;
    assert_eq!(mint_resp.leaf_indices.len(), 1);
    for n in &nodes {
        let _ = n.driver.sync_from_peers().await;
        assert!(!n.engine.is_fast_confirmations_paused().unwrap());
    }

    // 3. Simulate an L1 reorg orphaning the fast-confirmed deposit, then drive deposits on leader.
    rpc.simulate_reorg((fast_confs as usize) + 1, fast_confs + 2);
    let _ = drive_deposits_as_leader(&nodes).await;

    // 4. All 4 nodes must converge on `fast_confirmations_paused == true`.
    for n in &nodes {
        let _ = n.driver.sync_from_peers().await;
        assert!(
            n.engine.is_fast_confirmations_paused().unwrap(),
            "#1 HTTP E2E: fast_confirmations_paused must be true on guardian {} after reorg",
            n.guardian_id
        );
    }

    shutdown_cluster(&nodes);
}

#[tokio::test]
async fn distributed_l1_sync_leader_does_not_starve_confirmations_or_deposits_behind_clock() {
    let dir = tempfile::tempdir().unwrap();
    let db_paths = make_db_paths(dir.path(), "", 4);
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let (nodes, _bundles, _secrets, _peer_url_map) =
        spawn_four_server_cluster_with_initial_ts(rpc.clone(), &db_paths, 0).await;
    let client = TestHttpClient::new();
    let fed_id = nodes[0].engine.federation_id();

    // Genesis bootstrap: when `epoch_timestamp == 0`, leader sync pass MUST bootstrap the clock.
    let leader_idx = current_leader_idx(&nodes).await;
    let boot_tick = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader(DEFAULT_CLOCK_MAX_LAG_SECS)
        .await;
    let bootstrapped_ts = boot_tick
        .clock_advanced_to
        .expect("genesis epoch_timestamp == 0 must bootstrap AdvanceClock first");
    assert!(bootstrapped_ts > 0);

    tokio::time::sleep(Duration::from_secs(2)).await;

    // Create & pay a mint quote on L1 with standard confirmations.
    let mq = client
        .create_mint_quote(&nodes[0].public_url, 200_000)
        .await;
    fund_address_on_rpc(&rpc, &mq.address, Network::Devnet, 200_000, 2);

    let leader_idx = current_leader_idx(&nodes).await;
    let dep_tick = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader(DEFAULT_CLOCK_MAX_LAG_SECS)
        .await;
    assert_eq!(dep_tick.deposits_confirmed, 1);
    assert!(
        dep_tick.clock_advanced_to.is_none(),
        "AdvanceClock must not starve ready deposits"
    );

    // Mint eCash note and submit a melt quote + melt request.
    let secret0: Hash32 = [0xD1; 32];
    let note_id0 = compute_note_id(&secret0);
    let mint_resp = client
        .mint_single_note(&nodes[1].public_url, &mq.quote_id, 200_000, note_id0, None)
        .await;

    let rx_hash: Hash32 = [0x55; 32];
    let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let melt_quote = client
        .create_melt_quote(&nodes[2].public_url, rx_addr, 100_000)
        .await;

    let cm0 = compute_commitment(&fed_id, 0, 200_000, &BEARER_LOCK_HASH, &note_id0).unwrap();
    let nf0 = compute_nullifier(&fed_id, 0, &cm0, &secret0);
    let cm_chg = compute_commitment(
        &fed_id,
        0,
        95_000,
        &BEARER_LOCK_HASH,
        &compute_note_id(&[0xE2; 32]),
    )
    .unwrap();
    let melt_req = build_test_melt_request(
        fed_id,
        "req_starve_melt_1",
        &melt_quote.quote_id,
        rx_hash,
        100_000,
        5_000,
        mint_resp.new_root,
        nf0,
        Some(cm_chg),
    );
    let melt_resp: MeltResponse = client
        .post_json(&format!("{}/v1/melt/xsl", nodes[3].public_url), &melt_req)
        .await;
    assert_eq!(melt_resp.state, MeltState::Pending);

    let leader_idx = current_leader_idx(&nodes).await;
    let prop_rep = nodes[leader_idx]
        .driver
        .tick_distributed_melts()
        .await
        .unwrap();
    assert_eq!(prop_rep.batches_proposed, 1);
    assert_eq!(prop_rep.batches_broadcast, 0);

    let leader_idx = current_leader_idx(&nodes).await;
    let bcast_tick = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader(DEFAULT_CLOCK_MAX_LAG_SECS)
        .await;
    assert_eq!(bcast_tick.melts_broadcast, 1);
    assert!(
        bcast_tick.clock_advanced_to.is_none(),
        "AdvanceClock must not starve Broadcasting melt submission"
    );

    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(2);

    let leader_idx = current_leader_idx(&nodes).await;
    let conf_tick = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader(DEFAULT_CLOCK_MAX_LAG_SECS)
        .await;
    assert_eq!(conf_tick.melts_confirmed, 1);
    assert!(
        conf_tick.clock_advanced_to.is_none(),
        "AdvanceClock must not starve L1 melt confirmations"
    );

    for n in &nodes {
        let _ = n.driver.sync_from_peers().await;
        let q = client
            .get_melt_quote(&n.public_url, &melt_quote.quote_id)
            .await;
        assert_eq!(q.state, MeltState::Confirmed);
        assert!(q.confirmations >= 2);
    }

    // Pin consensus clock to current wall time so the fresh-idle check below does not depend on
    // how long earlier test steps took on a loaded CI runner.
    let leader_idx = current_leader_idx(&nodes).await;
    let pinned_ts = nodes[leader_idx]
        .driver
        .tick_distributed_clock()
        .await
        .unwrap()
        .unwrap_or(bootstrapped_ts);

    // Fresh idle tick (lag < DEFAULT_CLOCK_MAX_LAG_SECS) MUST NOT churn empty AdvanceClock epochs.
    let leader_idx = current_leader_idx(&nodes).await;
    let seq_before_fresh_idle = nodes[leader_idx]
        .engine
        .bft_replica_state()
        .unwrap()
        .current_epoch_seq;
    let fresh_idle_tick = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader(DEFAULT_CLOCK_MAX_LAG_SECS)
        .await;
    assert!(
        fresh_idle_tick.clock_advanced_to.is_none(),
        "fresh idle leader sync tick must not churn AdvanceClock below max_lag, got {fresh_idle_tick:?}"
    );
    assert_eq!(
        nodes[leader_idx]
            .engine
            .bft_replica_state()
            .unwrap()
            .current_epoch_seq,
        seq_before_fresh_idle,
        "fresh idle tick must not commit an empty BFT epoch"
    );

    // Once lag >= clock_max_lag_secs, idle tick MUST fall back to AdvanceClock as heartbeat.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let leader_idx = current_leader_idx(&nodes).await;
    let idle_tick = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader(1)
        .await;
    assert!(
        idle_tick.clock_advanced_to.is_some_and(|ts| ts > pinned_ts),
        "stale idle leader sync tick must advance consensus clock, got {idle_tick:?}"
    );

    // 2. Stale-clock interleaving: two consecutive leader sync passes interleave BOTH clock + deposit.
    let mq2 = client
        .create_mint_quote(&nodes[0].public_url, 150_000)
        .await;
    fund_address_on_rpc(&rpc, &mq2.address, Network::Devnet, 150_000, 2);

    tokio::time::sleep(Duration::from_secs(2)).await;

    let (mut saw_clock, mut saw_deposit) = (false, false);
    for _ in 0..2 {
        let idx = current_leader_idx(&nodes).await;
        let rep = nodes[idx].driver.tick_distributed_l1_sync_leader(1).await;
        saw_clock |= rep.clock_advanced_to.is_some();
        saw_deposit |= rep.deposits_confirmed > 0;
    }
    assert!(
        saw_clock && saw_deposit,
        "stale clock must interleave with L1 work (saw_clock={saw_clock}, saw_deposit={saw_deposit})"
    );

    shutdown_cluster(&nodes);
}

#[tokio::test]
async fn pentest_distributed_deposit_backlog_and_overpayment_crediting() {
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let tmp1 = tempfile::tempdir().unwrap();
    let db_paths1 = make_db_paths(tmp1.path(), "", 4);
    let (nodes, _, _, _) = spawn_four_server_cluster(rpc.clone(), &db_paths1).await;
    let client = TestHttpClient::new();

    let idx0 = current_leader_idx(&nodes).await;
    let _ = nodes[idx0].driver.tick_distributed_clock().await.unwrap();

    // 1. 12-quote backlog: fund 10 on L1, leave 2 unpaid; verify bounded observation capping & consensus.
    let mut quotes: Vec<MintQuote> = Vec::with_capacity(12);
    for _ in 0..12 {
        quotes.push(
            client
                .create_mint_quote(&nodes[0].public_url, 100_000)
                .await,
        );
    }
    let outputs: Vec<Output> = quotes[..10]
        .iter()
        .map(|mq| {
            let (_, addr_hash) = parse_bech32m_for_network(&mq.address, Network::Devnet).unwrap();
            Output::new_v2(addr_hash, 100_000)
        })
        .collect();
    rpc.credit_confirmed_outputs(outputs);
    rpc.mine_empty_blocks(3);

    let bounded_obs = nodes[0]
        .engine
        .collect_local_deposit_observations_bounded(4, false)
        .unwrap();
    assert_eq!(
        bounded_obs.len(),
        4,
        "collect_local_deposit_observations_bounded must cap signed observations at max_obs"
    );
    assert!(
        bounded_obs
            .windows(2)
            .all(|w| w[0].quote_id < w[1].quote_id),
        "bounded observations must be deterministically ordered by quote_id"
    );

    let mut total_confirmed = 0usize;
    for _ in 0..4 {
        total_confirmed += drive_deposits_as_leader(&nodes).await.quotes_confirmed;
    }
    assert_eq!(
        total_confirmed, 4,
        "distributed deposit consensus must confirm 1 deposit per leader turn without stalling"
    );
    shutdown_cluster(&nodes);

    // 2. Overpayment / additional-deposit crediting (#4) in distributed BFT mode.
    let rpc2 = MockScrupleL1Rpc::new(Network::Devnet);
    let tmp2 = tempfile::tempdir().unwrap();
    let db_paths2 = make_db_paths(tmp2.path(), "", 4);
    let (nodes2, _, _, _) = spawn_four_server_cluster(rpc2.clone(), &db_paths2).await;
    let l0 = current_leader_idx(&nodes2).await;
    let _ = nodes2[l0].driver.tick_distributed_clock().await.unwrap();

    let mq_ov = client
        .create_mint_quote(&nodes2[0].public_url, 1_000_000)
        .await;

    // Deposit #1: 1,000,000 grains -> Paid with credited_grains == 1,000,000.
    fund_address_on_rpc(&rpc2, &mq_ov.address, Network::Devnet, 1_000_000, 3);
    assert_eq!(drive_deposits_as_leader(&nodes2).await.quotes_confirmed, 1);
    let q_after1 = client
        .get_mint_quote(&nodes2[0].public_url, &mq_ov.quote_id)
        .await;
    assert_eq!(q_after1.state, MintQuoteState::Paid);
    assert_eq!(q_after1.credited_grains, 1_000_000);

    // Deposit #2 (while still PAID): another 1,000,000 grains -> tops up in-place to 2,000,000!
    fund_address_on_rpc(&rpc2, &mq_ov.address, Network::Devnet, 1_000_000, 3);
    assert_eq!(drive_deposits_as_leader(&nodes2).await.quotes_confirmed, 1);
    let q_after2 = client
        .get_mint_quote(&nodes2[0].public_url, &mq_ov.quote_id)
        .await;
    assert_eq!(q_after2.state, MintQuoteState::Paid);
    assert_eq!(
        q_after2.credited_grains, 2_000_000,
        "#4: second confirmed deposit while PAID must top up credited_grains to 2,000,000"
    );

    // Mint full 2,000,000 grains -> parent quote transitions to ISSUED.
    let mint1_resp = client
        .mint_single_note(
            &nodes2[1].public_url,
            &mq_ov.quote_id,
            2_000_000,
            compute_note_id(&[0xAB; 32]),
            None,
        )
        .await;
    assert_eq!(mint1_resp.leaf_indices.len(), 1);

    // Deposit #3 (AFTER parent quote is ISSUED!): supplemental PAID quote with M-of-N guardian_sigs.
    fund_address_on_rpc(&rpc2, &mq_ov.address, Network::Devnet, 1_000_000, 3);
    assert_eq!(drive_deposits_as_leader(&nodes2).await.quotes_confirmed, 1);

    let q_after3 = client
        .get_mint_quote(&nodes2[0].public_url, &mq_ov.quote_id)
        .await;
    assert_eq!(q_after3.state, MintQuoteState::Issued);
    assert_eq!(
        q_after3.additional_quote_ids.len(),
        1,
        "#4: extra deposit after ISSUED must surface supplemental quote in additional_quote_ids"
    );
    let sup_qid = &q_after3.additional_quote_ids[0];
    let sup_q = client.get_mint_quote(&nodes2[0].public_url, sup_qid).await;
    assert_eq!(sup_q.state, MintQuoteState::Paid);
    assert_eq!(sup_q.credited_grains, 1_000_000);
    assert!(
        sup_q.guardian_sigs.len() >= 3,
        "supplemental quote must carry >= M (3) ML-DSA-65 guardian_sigs"
    );
    nodes2[0].engine.verify_mint_quote_sigs(&sup_q).unwrap();

    let mint2_resp = client
        .mint_single_note(
            &nodes2[2].public_url,
            sup_qid,
            1_000_000,
            compute_note_id(&[0xCD; 32]),
            None,
        )
        .await;
    assert_eq!(mint2_resp.leaf_indices.len(), 1);

    shutdown_cluster(&nodes2);
}

/// Verify Phase-2/3 hash-only proposal omission AND HTTP 404 cache-miss fallback!
#[tokio::test]
async fn distributed_bft_hash_only_phases_and_cache_miss_fallback() {
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let tmp = tempfile::tempdir().unwrap();
    let db_paths = make_db_paths(tmp.path(), "", 4);
    let (nodes, _, _, _) = spawn_four_server_cluster(rpc, &db_paths).await;
    let client = TestHttpClient::new();

    // 1. Real distributed HTTP mint-quote commit exercises compact Phase-2/3 `proposal: None`.
    let mq_resp = client
        .post_raw(
            &format!("{}/v1/mint/quote/xsl", nodes[1].public_url),
            &MintQuoteRequest {
                amount_grains: 75_000,
                claim_pubkey: test_claim_keypair().0,
            },
        )
        .await;
    assert_eq!(mq_resp.status(), reqwest::StatusCode::OK);
    let mq: MintQuote = mq_resp.json().await.unwrap();
    assert_eq!(mq.amount_grains, 75_000);
    assert!(mq.guardian_sigs.len() >= 3);

    let log_entries = nodes[0].engine.bft_log_from(1, 10).unwrap();
    assert_eq!(log_entries.len(), 1);
    let serialized = serde_json::to_vec(&log_entries[0]).unwrap();
    assert!(
        serialized.len() < 80_000,
        "compact base64 BftLogEntry for 3-of-4 MintQuote should be well under 80 KB, got {}",
        serialized.len()
    );

    // 2. Hash-only PreCommitRequest for an UNKNOWN proposal hash MUST return HTTP 404 when authenticated!
    let miss_req = PreCommitRequest {
        proposal: None,
        prepare_qc: PrepareQc {
            federation_id: nodes[0].engine.federation_id(),
            epoch_seq: 999,
            view: 0,
            proposal_hash: [0xEE; 32],
            action_digest: [0xDD; 32],
            votes: Vec::new(),
        },
    };
    let miss_resp = post_peer_authed(
        &client,
        &nodes[0],
        &nodes[2],
        "/internal/v1/bft/pre-commit",
        &miss_req,
    )
    .await;
    assert_eq!(
        miss_resp.status(),
        reqwest::StatusCode::NOT_FOUND,
        "cache miss on hash-only PreCommitRequest must return 404 to trigger leader resend"
    );

    shutdown_cluster(&nodes);
}

/// End-to-end test of ALL four issue #10 mainnet pilot fixes over live distributed HTTP servers:
/// 1. `assemble-federation` with `--standard-confirmations 24`, `--max-total-deposits`, and
///    `policy_fingerprint` verification (catching mismatched policies with identical `federation_id`),
///    plus `/v1/info` advertising `max_total_deposits_grains` and `standard_confirmations = 24`.
/// 2. Distributed operator governance (`sign` -> `combine` -> `submit`) executing `ForceRotateTree`
///    and `EnterMigrating` over live `/internal/v1/bft/forward` while all 4 daemons hold live
///    `federation.redb` locks.
/// 3. Strictly read-only distributed `export-refill` (while `serve` is running!) leaving
///    `next_batch_seq` untouched across all 4 guardians, followed by offline `sign-refill` with
///    `cold_master_seed_once_hex` -> `combine-refill` -> `broadcast-refill` landing in Hot Pool!
#[tokio::test]
async fn mainnet_pilot_governance_policy_cap_and_cold_refill_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);

    // Pre-bind 4 public + 4 peer TCP listeners so peer_urls in init-guardian match live ports.
    let mut pub_listeners = Vec::new();
    let mut peer_listeners = Vec::new();
    let mut pub_urls = Vec::new();
    let mut peer_urls = Vec::new();
    for _ in 0..4 {
        let pl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let paddr = pl.local_addr().unwrap();
        pub_urls.push(format!("http://{paddr}"));
        pub_listeners.push(pl);

        let bl = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let baddr = bl.local_addr().unwrap();
        peer_urls.push(format!("http://{baddr}"));
        peer_listeners.push(bl);
    }

    // 1. Run `init_guardian_dir` on 4 independent server directories, saving each Cold hex seed!
    let mut dirs = Vec::new();
    let mut bundle_paths = Vec::new();
    let mut cold_seeds_hex = Vec::new();
    for i in 0..4usize {
        let gid = (i + 1) as u8;
        let gdir = tmp.path().join(format!("g{gid}"));
        let pub_out = tmp.path().join(format!("guardian-public-{gid}.json"));
        let init_out = init_guardian_dir(
            &gdir,
            &pub_out,
            InitGuardianParams {
                network: Network::Devnet,
                guardian_id: gid,
                name: format!("pilot-g{gid}"),
                api_url: pub_urls[i].clone(),
                peer_url: peer_urls[i].clone(),
                cold_hd_count: 16,
                hot_hd_count: 16,
                force: false,
            },
        )
        .unwrap();
        cold_seeds_hex.push(init_out.cold_master_seed_once_hex);
        dirs.push(gdir);
        bundle_paths.push(pub_out);
    }

    // 2. Verify mismatched `standard_confirmations` produces SAME federation_id, DIFFERENT policy_fingerprint!
    let mismatch_out = assemble_federation_dir(
        &dirs[0],
        &bundle_paths,
        AssembleFederationParams {
            network: Network::Devnet,
            threshold: 3,
            hot_pool_cap_grains: 500_000,
            hot_hourly_rate_limit_grains: 500_000,
            hot_daily_rate_limit_grains: 2_000_000,
            standard_confirmations: Some(6),
            max_total_deposits_grains: Some(1_000_000),
            enable_sha256_htlc: true,
            force: true,
        },
    )
    .unwrap();

    // Re-assemble all 4 servers with identical custom pilot policy: 24 confs + 1_000_000 deposit cap!
    let mut assembled = Vec::new();
    for gdir in &dirs {
        let out = assemble_federation_dir(
            gdir,
            &bundle_paths,
            AssembleFederationParams {
                network: Network::Devnet,
                threshold: 3,
                hot_pool_cap_grains: 500_000,
                hot_hourly_rate_limit_grains: 500_000,
                hot_daily_rate_limit_grains: 2_000_000,
                standard_confirmations: Some(24),
                max_total_deposits_grains: Some(1_000_000),
                enable_sha256_htlc: true,
                force: true,
            },
        )
        .unwrap();
        assert_eq!(out.federation_id, mismatch_out.federation_id);
        assert_ne!(
            out.policy_fingerprint, mismatch_out.policy_fingerprint,
            "different standard_confirmations MUST change policy_fingerprint"
        );
        assembled.push(out);
    }
    for out in &assembled[1..] {
        assert_eq!(out.federation_id, assembled[0].federation_id);
        assert_eq!(out.policy_fingerprint, assembled[0].policy_fingerprint);
    }

    // 3. Boot all 4 live guardian daemons (holding live `federation.redb` locks on all 4 dirs!).
    let mut engines = Vec::new();
    let mut drivers = Vec::new();
    let mut shutdowns = Vec::new();
    for gdir in &dirs {
        let loaded = load_federation_auto(gdir, rpc.clone(), Some(Network::Devnet), None).unwrap();
        assert!(loaded.distributed);
        let engine = Arc::new(loaded.engine);
        let driver = Arc::new(
            DistributedBftDriver::new(Arc::clone(&engine), loaded.peer_urls, None).unwrap(),
        );
        let state = ApiState::new(
            Arc::clone(&engine),
            ApiConfig {
                rate_limit: RateLimitConfig::permissive(),
                ..ApiConfig::default()
            },
        )
        .with_bft_driver(Arc::clone(&driver));
        let (tx, rx) = watch::channel(false);
        let pub_router = build_router(state);
        let peer_router = build_peer_router(Arc::clone(&driver));
        let pl = pub_listeners.remove(0);
        let bl = peer_listeners.remove(0);
        let rx1 = rx.clone();
        tokio::spawn(async move {
            let _ = serve_listener(pl, pub_router, rx1).await;
        });
        tokio::spawn(async move {
            let _ = serve_listener(bl, peer_router, rx).await;
        });
        engines.push(engine);
        drivers.push(driver);
        shutdowns.push(tx);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 4. Verify `/v1/info` advertises `standard_confirmations = 24` and `max_total_deposits_grains = Some(1_000_000)`.
    let client = TestHttpClient::new();
    let info_resp = client.get_raw(&format!("{}/v1/info", pub_urls[0])).await;
    assert_eq!(info_resp.status(), reqwest::StatusCode::OK);
    let info: FederationInfo = info_resp.json().await.unwrap();
    assert_eq!(info.l1_policy.standard_confirmations, 24);
    assert_eq!(info.limits.max_total_deposits_grains, Some(1_000_000));
    // The wire format carries the committed BFT epoch_seq as a plain number, even at 0.
    assert!(info.bft_epoch_seq.is_some());

    // Also verify deposit cap enforced live over HTTP (600k succeeds, second 500k rejected!).
    let q1 = client
        .post_raw(
            &format!("{}/v1/mint/quote/xsl", pub_urls[1]),
            &MintQuoteRequest {
                amount_grains: 600_000,
                claim_pubkey: test_claim_keypair().0,
            },
        )
        .await;
    assert_eq!(q1.status(), reqwest::StatusCode::OK);
    let q2 = client
        .post_raw(
            &format!("{}/v1/mint/quote/xsl", pub_urls[2]),
            &MintQuoteRequest {
                amount_grains: 500_000,
                claim_pubkey: test_claim_keypair().0,
            },
        )
        .await;
    assert_eq!(q2.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    let q2_body = q2.text().await.unwrap();
    assert!(
        q2_body.contains("max_total_deposits_grains"),
        "expected deposit cap detail in 503 body, got: {q2_body}"
    );

    // 5. Distributed Governance ceremony (sign -> combine -> submit) while all 4 daemons hold redb locks!
    //    (a) ForceRotateTree (tree 0 -> tree 1)
    let rot_sig_1 =
        sign_governance_action_dir(&dirs[0], GovernanceActionSpec::ForceRotateTree, 42, 1_000)
            .unwrap();
    let rot_sig_2 =
        sign_governance_action_dir(&dirs[1], GovernanceActionSpec::ForceRotateTree, 42, 1_000)
            .unwrap();
    let rot_sig_3 =
        sign_governance_action_dir(&dirs[2], GovernanceActionSpec::ForceRotateTree, 42, 1_000)
            .unwrap();
    // < M (only 2 sigs) MUST fail combine!
    assert!(
        combine_governance_bundles_dir(&dirs[0], &[rot_sig_1.clone(), rot_sig_2.clone()]).is_err()
    );
    let rot_combined = combine_governance_bundles_dir(
        &dirs[3], // even non-signing guardian can combine with only federation.json!
        &[rot_sig_1, rot_sig_2, rot_sig_3],
    )
    .unwrap();
    assert_eq!(rot_combined.cert.sigs.len(), 3);

    // Submit via Guardian 4 (which may not even be the current leader — tests leader forwarding too!).
    let rot_outcome = submit_governance_bundle_dir(&dirs[3], rot_combined.clone(), None)
        .await
        .unwrap();
    assert_eq!(
        rot_outcome,
        BftActionOutcome::TreeRotated {
            new_active_tree_id: Some(1)
        }
    );
    for d in &drivers {
        let _ = d.sync_from_peers().await;
    }
    for (idx, eng) in engines.iter().enumerate() {
        assert_eq!(
            eng.info().unwrap().trees.active_tree_id,
            1,
            "guardian {idx} must observe rotated active_tree_id == 1"
        );
    }
    // Replaying the same GovernanceBundle MUST be rejected!
    assert!(submit_governance_bundle_dir(&dirs[3], rot_combined, None)
        .await
        .is_err());

    //    (b) EnterMigrating via governance ceremony
    let target_fed = [0x99; 32];
    let deadline = 1_900_000_000u64;
    let mig_spec = GovernanceActionSpec::EnterMigrating {
        target_fed_id: target_fed,
        deadline_unix: deadline,
    };
    let mig_sigs: Vec<_> = (0..3)
        .map(|i| sign_governance_action_dir(&dirs[i], mig_spec.clone(), 43, 1_000).unwrap())
        .collect();
    let mig_combined = combine_governance_bundles_dir(&dirs[0], &mig_sigs).unwrap();
    let mig_outcome = submit_governance_bundle_dir(&dirs[1], mig_combined, None)
        .await
        .unwrap();
    assert_eq!(mig_outcome, BftActionOutcome::Applied);
    for d in &drivers {
        let _ = d.sync_from_peers().await;
    }
    for eng in &engines {
        let st = eng.info().unwrap();
        assert_eq!(st.status, FederationStatus::Migrating);
        assert_eq!(st.migration_target_fed_id, Some(target_fed));
        assert_eq!(st.migration_deadline_unix, Some(deadline));
    }

    // 6. Distributed Cold Refill: read-only export while daemons hold redb locks -> offline sign
    //    using `cold_master_seed_once_hex` -> combine -> finalize & broadcast!
    // Fund Cold Reserve index 0 AND index 3 (multi-index Cold inputs!) on L1 RPC.
    let cold_addr_0 = assembled[0].cold_vault_address.clone();
    let cold_addr_3 = engines[0]
        .reserves_snapshot()
        .unwrap()
        .cold_addresses
        .iter()
        .find(|a| a.derivation_index == 3)
        .unwrap()
        .address
        .clone();
    fund_address_on_rpc(&rpc, &cold_addr_0, Network::Devnet, 400_000, 10);
    fund_address_on_rpc(&rpc, &cold_addr_3, Network::Devnet, 400_000, 11);

    // Export read-only from Guardian 1's data_dir WHILE all 4 daemons hold live `redb` locks!
    let export =
        export_distributed_cold_refill_dir(&dirs[0], &rpc, Some(Network::Devnet), 600_000).unwrap();
    assert_eq!(export.refill_amount_grains, 600_000);
    assert_eq!(export.target_hot_address, assembled[0].hot_pool_address);
    assert_eq!(export.input_derivation_indices, vec![0, 3]);

    // Verify `next_batch_seq` was NOT mutated on ANY guardian (still 1 everywhere!).
    for eng in &engines {
        assert!(eng.bft_replica_state().unwrap().current_epoch_seq > 0);
        // `/v1/info` exposes the committed epoch_seq so operators can pick a short
        // `--max-epoch-seq` without stopping `serve`.
        assert_eq!(
            eng.info().unwrap().bft_epoch_seq,
            Some(eng.bft_replica_state().unwrap().current_epoch_seq)
        );
        // Check via info/solvency that redb is untouched and next_batch_seq stayed 1.
        let batch_opt = eng.build_melt_batch_proposal_action().unwrap();
        assert!(batch_opt.is_none());
    }
    // Over HTTP, once rounds have committed, each guardian reports a non-zero epoch_seq that is
    // at least what its engine had committed a moment earlier.
    for (eng, url) in engines.iter().zip(&pub_urls) {
        let committed = eng.bft_replica_state().unwrap().current_epoch_seq;
        let raw_info: serde_json::Value = TestHttpClient::new()
            .get_raw(&format!("{url}/v1/info"))
            .await
            .json()
            .await
            .unwrap();
        let wire_seq = raw_info["bft_epoch_seq"]
            .as_u64()
            .expect("/v1/info must carry bft_epoch_seq as a number");
        assert!(wire_seq > 0 && wire_seq >= committed);
    }

    // Wrong cold seed MUST fail offline signing!
    let export_json = serde_json::to_string_pretty(&export).unwrap();
    let fed_json_path = dirs[0].join(FEDERATION_CONFIG_FILE);
    let real_fed_id = engines[0].federation_id();
    fn check(path: &std::path::Path, max_fee_grains: Option<u64>) -> RefillCheck<'_> {
        RefillCheck {
            federation_json_path: path,
            expected_federation_id: None,
            max_fee_grains,
        }
    }
    assert!(sign_refill_offline(
        &export_json,
        &hex::encode([0xFF; 64]),
        &check(&fed_json_path, None),
        DEFAULT_COLD_SIGN_MAX_SCAN_INDEX,
    )
    .is_err());

    // The signer MUST refuse refills that pay anyone but this federation, before touching the
    // cold seed: a tampered export redirecting the Hot Pool output to an outside address, an
    // inflated fee, a refill that never pays the Hot Pool, and an edited federation.json.
    let attacker_addr = format_address_bech32m(
        Network::Devnet,
        ADDR_VERSION_MULTISIG_SQISIGN_L1,
        &[0xAB; 32],
    );
    let (_, attacker_hash) = parse_bech32m_for_network(&attacker_addr, Network::Devnet).unwrap();
    let (hot_ver, hot_hash) =
        parse_bech32m_for_network(&export.target_hot_address, Network::Devnet).unwrap();
    let tamper = |f: &dyn Fn(&mut PartialTx)| -> String {
        let mut ptx = export.partial_tx.clone();
        f(&mut ptx);
        ptx.outputs.sort();
        serde_json::to_string(&ptx).unwrap()
    };
    let redirected = tamper(&|ptx| {
        for o in ptx.outputs.iter_mut() {
            if o.addr_version == hot_ver && o.addr_hash == hot_hash {
                o.addr_hash = attacker_hash;
            }
        }
    });
    let err = sign_refill_offline(
        &redirected,
        &cold_seeds_hex[0],
        &check(&fed_json_path, None),
        DEFAULT_COLD_SIGN_MAX_SCAN_INDEX,
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains(&attacker_addr), "unexpected error: {err}");
    let extra_output = tamper(&|ptx| {
        let hot = ptx
            .outputs
            .iter_mut()
            .find(|o| o.addr_hash == hot_hash)
            .unwrap();
        hot.amount -= 10_000;
        ptx.outputs.push(Output::new(
            ADDR_VERSION_MULTISIG_SQISIGN_L1,
            attacker_hash,
            10_000,
        ));
    });
    assert!(inspect_refill_input(&extra_output, &check(&fed_json_path, None)).is_err());
    let burned = tamper(&|ptx| {
        let hot = ptx
            .outputs
            .iter_mut()
            .find(|o| o.addr_hash == hot_hash)
            .unwrap();
        hot.amount -= 100_000;
    });
    let err = inspect_refill_input(&burned, &check(&fed_json_path, Some(50_000)))
        .unwrap_err()
        .to_string();
    assert!(err.contains("exceeds the limit"), "unexpected error: {err}");
    assert!(inspect_refill_input(&burned, &check(&fed_json_path, Some(1_000_000))).is_ok());
    let no_hot = tamper(&|ptx| ptx.outputs.retain(|o| o.addr_hash != hot_hash));
    // A descriptor that no input spends (here the Hot Payout Pool's) must be refused, so it can
    // never send the signer into the slow fallback derivation scan.
    let hot_desc = MultisigDescriptor::new(
        engines[0].config().threshold,
        engines[0]
            .config()
            .guardians
            .iter()
            .map(|g| g.hot_master_pk)
            .collect(),
    )
    .unwrap();
    assert_eq!(hot_desc.addr_hash().unwrap(), hot_hash);
    let extra_descriptor = tamper(&|ptx| ptx.multisig_descriptors.push(hot_desc.clone()));
    let err = inspect_refill_input(&extra_descriptor, &check(&fed_json_path, None))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("none of its inputs spend"),
        "unexpected error: {err}"
    );
    assert!(inspect_refill_input(&no_hot, &check(&fed_json_path, Some(u64::MAX))).is_err());

    // An edited federation.json whose guardian hot master key points elsewhere changes the
    // federation id the operator is shown, so the redirect cannot hide behind the real id.
    let ok = inspect_refill_input(&export_json, &check(&fed_json_path, None)).unwrap();
    assert_eq!(ok.federation_id, hex::encode(engines[0].federation_id()));
    assert_eq!(ok.inputs.len(), 2);
    // The default fee limit is built into the binary, never read from federation.json.
    assert_eq!(ok.max_fee_grains, DEFAULT_MAX_REFILL_FEE_GRAINS);
    let mut raised: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&fed_json_path).unwrap()).unwrap();
    raised["hot_signer_policy"]["max_rbf_fee_grains"] = serde_json::json!(u64::MAX);
    let raised_path = dirs[0].join("federation-raised-fee.json");
    std::fs::write(&raised_path, serde_json::to_string(&raised).unwrap()).unwrap();
    assert!(inspect_refill_input(&burned, &check(&raised_path, Some(50_000))).is_err());
    assert_eq!(
        inspect_refill_input(&export_json, &check(&raised_path, None))
            .unwrap()
            .max_fee_grains,
        DEFAULT_MAX_REFILL_FEE_GRAINS
    );
    assert!(ok.outputs.iter().any(
        |o| o.role == RefillOutputRole::HotPayoutPool && o.address == export.target_hot_address
    ));
    let mut edited: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&fed_json_path).unwrap()).unwrap();
    let guardians = edited["guardians"].as_array_mut().unwrap();
    guardians[0]["hot_master_pk"] = guardians[0]["cold_master_pk"].clone();
    let edited_path = dirs[0].join("federation-edited.json");
    std::fs::write(&edited_path, serde_json::to_string(&edited).unwrap()).unwrap();
    let edited_result = inspect_refill_input(&export_json, &check(&edited_path, None));
    assert!(
        !edited_result
            .as_ref()
            .is_ok_and(|ins| ins.federation_id == ok.federation_id),
        "an edited federation.json must not reproduce the real federation id"
    );
    // A cold key batch without one key per guardian is refused.
    let mut short_batch: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&fed_json_path).unwrap()).unwrap();
    short_batch["cold_pubkey_batches"]["0"]
        .as_array_mut()
        .unwrap()
        .pop();
    let short_batch_path = dirs[0].join("federation-short-batch.json");
    std::fs::write(
        &short_batch_path,
        serde_json::to_string(&short_batch).unwrap(),
    )
    .unwrap();
    let err = inspect_refill_input(&export_json, &check(&short_batch_path, None))
        .unwrap_err()
        .to_string();
    assert!(err.contains("one per guardian"), "unexpected error: {err}");

    // With the federation id pinned (as `sign-refill --yes` requires), the edited file is a hard
    // refusal rather than something an operator has to spot, and the real file still passes.
    let pinned = |path| RefillCheck {
        expected_federation_id: Some(real_fed_id),
        ..check(path, None)
    };
    let err = inspect_refill_input(&export_json, &pinned(&edited_path))
        .unwrap_err()
        .to_string();
    assert!(err.contains("not the expected"), "unexpected error: {err}");
    assert!(sign_refill_offline(
        &export_json,
        &cold_seeds_hex[0],
        &pinned(&edited_path),
        DEFAULT_COLD_SIGN_MAX_SCAN_INDEX,
    )
    .is_err());
    assert!(inspect_refill_input(&export_json, &pinned(&fed_json_path)).is_ok());

    // Guardians 1, 2 and 3 each sign offline, checking the refill against federation.json.
    let s1 = sign_refill_offline(
        &export_json,
        &cold_seeds_hex[0],
        &check(&fed_json_path, None),
        DEFAULT_COLD_SIGN_MAX_SCAN_INDEX,
    )
    .unwrap();
    assert_eq!(s1.added_signatures, 2); // 2 distinct Cold addresses (idx 0 and idx 3)
    assert!(!s1.ready_to_finalize);

    let s2 = sign_refill_offline(
        &export_json,
        &cold_seeds_hex[1],
        &check(&fed_json_path, None),
        DEFAULT_COLD_SIGN_MAX_SCAN_INDEX,
    )
    .unwrap();
    assert_eq!(s2.added_signatures, 2);

    let s3 = sign_refill_offline(
        &export_json,
        &cold_seeds_hex[2],
        &check(&fed_json_path, None),
        DEFAULT_COLD_SIGN_MAX_SCAN_INDEX,
    )
    .unwrap();
    assert_eq!(s3.added_signatures, 2);

    // Combine only 2 partial files -> not ready to finalize -> broadcast MUST fail!
    let s1_json = serde_json::to_string(&s1.partial_tx).unwrap();
    let s2_json = serde_json::to_string(&s2.partial_tx).unwrap();
    let s3_json = serde_json::to_string(&s3.partial_tx).unwrap();
    let partial_2 = combine_refill_offline(&[s1_json.clone(), s2_json.clone()]).unwrap();
    assert!(!partial_2.ready_to_finalize);
    assert!(finalize_and_broadcast_refill(
        &serde_json::to_string(&partial_2.partial_tx).unwrap(),
        &check(&fed_json_path, None),
        Some(&rpc)
    )
    .is_err());

    // Combine all 3 partial files -> ready_to_finalize == true -> finalize & broadcast to L1!
    let combined = combine_refill_offline(&[s1_json, s2_json, s3_json]).unwrap();
    assert!(combined.ready_to_finalize);
    assert_eq!(combined.merged_signatures, 6);
    let combined_json = serde_json::to_string(&combined.partial_tx).unwrap();

    // broadcast-refill re-checks destinations against federation.json too.
    assert!(finalize_and_broadcast_refill(
        &combined_json,
        &check(&dirs[0].join("missing-federation.json"), None),
        Some(&rpc)
    )
    .is_err());
    let bcast =
        finalize_and_broadcast_refill(&combined_json, &check(&fed_json_path, None), Some(&rpc))
            .unwrap();
    assert!(bcast.broadcast);
    assert_eq!(bcast.txid, combined.txid);
    assert!(bcast.raw_tx_bytes > 0);
    assert_eq!(
        rpc.mempool().unwrap().txs.len(),
        1,
        "finalized Cold -> Hot refill tx must be submitted to L1 RPC mempool"
    );
    rpc.mine_mempool_block();
    let (_, hot_ah) =
        parse_bech32m_for_network(&assembled[0].hot_pool_address, Network::Devnet).unwrap();
    let hot_utxos = rpc.utxos(&[hot_ah]).unwrap();
    assert_eq!(
        hot_utxos.iter().map(|u| u.utxo.output.amount).sum::<u64>(),
        600_000,
        "mined Cold -> Hot refill must credit exactly 600,000 grains to Hot Payout Pool"
    );

    for tx in shutdowns {
        let _ = tx.send(true);
    }
}

#[tokio::test]
async fn distributed_l1_sync_dispatches_immediate_and_due_batched_melts() {
    let dir = tempfile::tempdir().unwrap();
    let db_paths = make_db_paths(dir.path(), "", 4);
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let (nodes, _bundles, _secrets, _peer_url_map) =
        spawn_four_server_cluster_with_initial_ts(rpc.clone(), &db_paths, 0).await;
    let client = TestHttpClient::new();
    let fed_id = nodes[0].engine.federation_id();

    // Bootstrap genesis consensus clock.
    let leader_idx = current_leader_idx(&nodes).await;
    let boot_tick = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader_with_melts(DEFAULT_CLOCK_MAX_LAG_SECS, Some(120))
        .await;
    assert!(boot_tick.clock_advanced_to.is_some_and(|ts| ts > 0));

    // Fund and confirm a 400k-grain deposit into the Hot Payout Pool.
    let mq = client
        .create_mint_quote(&nodes[0].public_url, 400_000)
        .await;
    fund_address_on_rpc(&rpc, &mq.address, Network::Devnet, 400_000, 2);
    for n in &nodes {
        let _ = n.engine.sync_vault_utxos_from_l1();
    }
    let leader_idx = current_leader_idx(&nodes).await;
    let dep_tick = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader_with_melts(DEFAULT_CLOCK_MAX_LAG_SECS, Some(120))
        .await;
    assert_eq!(dep_tick.deposits_confirmed, 1);

    // Mint 400k eCash note.
    let secret0: Hash32 = [0xA1; 32];
    let note_id0 = compute_note_id(&secret0);
    let mint_resp = client
        .mint_single_note(&nodes[1].public_url, &mq.quote_id, 400_000, note_id0, None)
        .await;
    let cm0 = compute_commitment(&fed_id, 0, 400_000, &BEARER_LOCK_HASH, &note_id0).unwrap();
    let nf0 = compute_nullifier(&fed_id, 0, &cm0, &secret0);

    // 1. Submit a BATCHED melt (100k payout + 5k fee + 295k change).
    let rx_hash1: Hash32 = [0x61; 32];
    let rx_addr1 = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash1);
    let batched_quote = client
        .create_melt_quote(&nodes[2].public_url, rx_addr1, 100_000)
        .await;
    let secret_chg1: Hash32 = [0xA2; 32];
    let note_id_chg1 = compute_note_id(&secret_chg1);
    let cm_chg1 =
        compute_commitment(&fed_id, 0, 295_000, &BEARER_LOCK_HASH, &note_id_chg1).unwrap();
    let batched_req = build_test_melt_request(
        fed_id,
        "req_batched_dispatch_1",
        &batched_quote.quote_id,
        rx_hash1,
        100_000,
        5_000,
        mint_resp.new_root,
        nf0,
        Some(cm_chg1),
    );
    let batched_resp: MeltResponse = client
        .post_json(
            &format!("{}/v1/melt/xsl", nodes[3].public_url),
            &batched_req,
        )
        .await;
    assert_eq!(batched_resp.state, MeltState::Pending);

    // While age < melt_batch_interval_secs (120s), the leader MUST NOT prematurely propose it.
    let leader_idx = current_leader_idx(&nodes).await;
    assert!(!nodes[leader_idx].engine.has_due_melt_work(120).unwrap());
    let early_tick = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader_with_melts(DEFAULT_CLOCK_MAX_LAG_SECS, Some(120))
        .await;
    assert_eq!(early_tick.melts_proposed, 0);

    // Advance wall clock by 2s and tick clock so `epoch_timestamp - created_epoch_ts >= 2`.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let leader_idx = current_leader_idx(&nodes).await;
    let _ = nodes[leader_idx]
        .driver
        .tick_distributed_clock()
        .await
        .unwrap();

    // Once age >= melt_batch_interval_secs (2s), the CURRENT leader dispatches it directly inside
    // `tick_distributed_l1_sync_leader_with_melts` without relying on a separate timer race!
    let leader_idx = current_leader_idx(&nodes).await;
    assert!(nodes[leader_idx].engine.has_due_melt_work(2).unwrap());
    let prop_tick = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader_with_melts(DEFAULT_CLOCK_MAX_LAG_SECS, Some(2))
        .await;
    assert_eq!(prop_tick.melts_proposed, 1);
    assert!(
        prop_tick.clock_advanced_to.is_none(),
        "due batched melt must not be starved by idle AdvanceClock"
    );

    // Next leader broadcasts the proposed batch, then confirms after mining.
    let leader_idx = current_leader_idx(&nodes).await;
    let bcast_tick = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader_with_melts(DEFAULT_CLOCK_MAX_LAG_SECS, Some(120))
        .await;
    assert_eq!(bcast_tick.melts_broadcast, 1);

    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(2);
    for n in &nodes {
        let _ = n.engine.sync_vault_utxos_from_l1();
    }

    let leader_idx = current_leader_idx(&nodes).await;
    let conf_tick = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader_with_melts(DEFAULT_CLOCK_MAX_LAG_SECS, Some(120))
        .await;
    assert_eq!(conf_tick.melts_confirmed, 1);

    let q_batched = client
        .get_melt_quote(&nodes[0].public_url, &batched_quote.quote_id)
        .await;
    assert_eq!(q_batched.state, MeltState::Confirmed);
    let root_after_batched = nodes[0].engine.merkle_root(0).unwrap().anchor_root;

    // 2. Submit an IMMEDIATE melt (100k payout + 5k fee + 190k change) and verify the VERY NEXT
    //    leader `l1_sync` tick proposes it immediately even with a huge 3600s batch interval
    //    (proving idle `AdvanceClock` no longer rotates leadership away before Immediate melts run).
    let rx_hash2: Hash32 = [0x62; 32];
    let rx_addr2 = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash2);
    let imm_quote: MeltQuote = client
        .post_json(
            &format!("{}/v1/melt/quote/xsl", nodes[1].public_url),
            &scruple_cash_core::MeltQuoteRequest {
                address: rx_addr2,
                amount_grains: 100_000,
                speed: scruple_cash_core::MeltSpeed::Immediate,
            },
        )
        .await;
    let nf_chg1 = compute_nullifier(&fed_id, 0, &cm_chg1, &secret_chg1);
    let imm_fee = imm_quote.fee_reserve_grains;
    let imm_change_amt = 295_000 - 100_000 - imm_fee;
    let cm_chg2 = compute_commitment(
        &fed_id,
        0,
        imm_change_amt,
        &BEARER_LOCK_HASH,
        &compute_note_id(&[0xA3; 32]),
    )
    .unwrap();
    let imm_req = build_test_melt_request(
        fed_id,
        "req_imm_dispatch_2",
        &imm_quote.quote_id,
        rx_hash2,
        100_000,
        imm_fee,
        root_after_batched,
        nf_chg1,
        Some(cm_chg2),
    );
    let imm_resp: MeltResponse = client
        .post_json(&format!("{}/v1/melt/xsl", nodes[2].public_url), &imm_req)
        .await;
    assert_eq!(imm_resp.state, MeltState::Pending);

    let leader_idx = current_leader_idx(&nodes).await;
    assert!(nodes[leader_idx].engine.has_due_melt_work(3600).unwrap());
    let imm_prop = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader_with_melts(DEFAULT_CLOCK_MAX_LAG_SECS, Some(3600))
        .await;
    assert_eq!(imm_prop.melts_proposed, 1);
    assert!(
        imm_prop.clock_advanced_to.is_none(),
        "immediate melt must be proposed before idle AdvanceClock"
    );

    // 3. Anti-zombie recovery solely through `tick_distributed_l1_sync_leader_with_melts`:
    //    Broadcast the Immediate batch, evict it from L1 mempool, advance past `melt_timeout_secs`,
    //    verify timeout -> `Invalidating`, evict the sweep tx to simulate a transient broadcast
    //    failure with no other melts queued, verify `has_due_melt_work` re-triggers sweep
    //    submission and then clears once on L1, and confirm `RefundMeltBatch`.
    let leader_idx = current_leader_idx(&nodes).await;
    let imm_bcast = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader_with_melts(DEFAULT_CLOCK_MAX_LAG_SECS, Some(3600))
        .await;
    assert_eq!(imm_bcast.melts_broadcast, 1);

    let active_batches = nodes[0].engine.list_active_melt_batches().unwrap();
    assert_eq!(active_batches.len(), 1);
    assert!(rpc.evict_from_mempool(&active_batches[0].l1_txid));

    let future_ts = nodes[0].engine.info().unwrap().epoch_timestamp + 90_000;
    for node in &nodes {
        node.engine
            .set_consensus_timestamp_for_test(future_ts)
            .unwrap();
    }

    let leader_idx = current_leader_idx(&nodes).await;
    assert!(
        nodes[leader_idx].engine.has_due_melt_work(3600).unwrap(),
        "timed-out Broadcast batch must trigger has_due_melt_work"
    );
    let _ = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader_with_melts(DEFAULT_CLOCK_MAX_LAG_SECS, Some(3600))
        .await;

    for n in &nodes {
        let _ = n.driver.sync_from_peers().await;
    }
    let inv_batches = nodes[0].engine.list_active_melt_batches().unwrap();
    assert_eq!(inv_batches.len(), 1);
    assert_eq!(
        inv_batches[0].state,
        scruple_mint_fed::MeltBatchState::Invalidating
    );
    let inv_txid = inv_batches[0]
        .invalidation_txid
        .expect("Invalidating batch must record invalidation_txid");
    assert!(
        rpc.get_tx(&inv_txid).unwrap().is_some(),
        "anti-zombie sweep tx must be submitted to L1 mempool"
    );
    // Once the sweep tx is already on L1, `has_due_melt_work` must NOT spin on it.
    let leader_idx = current_leader_idx(&nodes).await;
    assert!(
        !nodes[leader_idx].engine.has_due_melt_work(3600).unwrap(),
        "already-broadcast Invalidating sweep must not keep triggering tick_distributed_melts"
    );

    // Simulate a missed/dropped sweep submission: evict sweep tx from L1 with ZERO other melts queued.
    assert!(rpc.evict_from_mempool(&inv_txid));
    assert!(rpc.get_tx(&inv_txid).unwrap().is_none());
    let leader_idx = current_leader_idx(&nodes).await;
    assert!(
        nodes[leader_idx].engine.has_due_melt_work(3600).unwrap(),
        "Invalidating batch whose sweep tx is missing from L1 must trigger has_due_melt_work"
    );
    let _ = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader_with_melts(DEFAULT_CLOCK_MAX_LAG_SECS, Some(3600))
        .await;
    assert!(
        rpc.get_tx(&inv_txid).unwrap().is_some(),
        "leader l1_sync pass must re-submit missing Invalidating anti-zombie sweep tx"
    );

    // Mine the sweep tx and verify `RefundMeltBatch` commits through `l1_sync`.
    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(2);
    for n in &nodes {
        let _ = n.engine.sync_vault_utxos_from_l1();
    }
    let leader_idx = current_leader_idx(&nodes).await;
    let _ = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader_with_melts(DEFAULT_CLOCK_MAX_LAG_SECS, Some(3600))
        .await;
    for n in &nodes {
        let _ = n.driver.sync_from_peers().await;
    }
    let q_imm_after = client
        .get_melt_quote(&nodes[0].public_url, &imm_quote.quote_id)
        .await;
    assert_eq!(q_imm_after.state, MeltState::Refunded);

    shutdown_cluster(&nodes);
}

/// Regression tests for pentest round 4 findings 1 & 3:
/// - ALL 12 `/internal/v1/bft/*` endpoints (every GET and POST) reject unauthenticated requests
///   with `401 Unauthorized` — including captured legitimate historical `/prepare`, `/pre-commit`,
///   `/commit`, and `/view-change` payloads;
/// - Replaying an identical authenticated POST (`x-bft-*` nonce reuse) returns `401`;
/// - Swapping the JSON body under valid `x-bft-*` headers returns `401` (BLAKE3 body binding);
/// - Replaying a valid authenticated POST signed for guardian A to guardian B returns `401`
///   (`target_guardian_id` binding closes cross-peer `/forward` replays for quote creation);
/// - Timestamps outside `±60s` return `401`;
/// - Repeated unauthenticated / forged peer requests trip the peer-port auth-failure rate limiter
///   (`429 Too Many Requests` + `Retry-After`) before running ML-DSA-65 verification.
#[tokio::test]
async fn pentest_round4_peer_auth_replay_cross_peer_and_rate_limit() {
    let dir = tempfile::tempdir().unwrap();
    let db_paths = make_db_paths(dir.path(), "pt4_", 4);
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let (nodes, _, _, _) = spawn_four_server_cluster(rpc, &db_paths).await;
    let client = TestHttpClient::new();
    let fed_id = nodes[0].engine.federation_id();

    // Commit a real epoch so we have an authentic historical BftProposal + PrepareQc + PreCommitQc + CommitQc.
    let mq = client.create_mint_quote(&nodes[0].public_url, 50_000).await;
    assert_eq!(mq.amount_grains, 50_000);
    for n in &nodes {
        let _ = n.driver.sync_from_peers().await;
    }
    let log_entry = nodes[0]
        .engine
        .bft_log_from(1, 1)
        .unwrap()
        .pop()
        .expect("committed epoch 1");
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let historical_proposal = log_entry.proposal.clone();
    let historical_pre_commit = PreCommitRequest {
        proposal: Some(log_entry.proposal.clone()),
        prepare_qc: log_entry.prepare_qc.clone(),
    };
    let historical_commit = CommitRequest {
        proposal: Some(log_entry.proposal.clone()),
        prepare_qc: log_entry.prepare_qc.clone(),
        pre_commit_qc: log_entry.pre_commit_qc.clone(),
    };
    let historical_commit_qc = FinalizeCommitQcRequest {
        federation_id: fed_id,
        epoch_seq: log_entry.epoch_seq,
        commit_qc: log_entry.commit_qc.clone(),
    };
    let historical_vc = nodes[1].engine.build_view_change(1).unwrap();
    let mut valid_fwd = ForwardActionRequest {
        federation_id: fed_id,
        from_guardian_id: nodes[1].guardian_id,
        min_view: 0,
        timestamp_unix: now_ts,
        nonce: [0x42; 16],
        view_change_msgs: Vec::new(),
        action: log_entry.proposal.action.clone(),
        sig: Vec::new(),
    };
    valid_fwd.sig = nodes[1]
        .engine
        .quorum()
        .sign_local_digest(&valid_fwd.digest())
        .unwrap()
        .signature;

    // 1. ALL 4 GET routes without x-bft-* headers -> 401.
    for path in [
        "/internal/v1/bft/log?from_seq=1&limit=10",
        "/internal/v1/bft/deposit-obs",
        "/internal/v1/bft/fast-reorg-observations",
        "/internal/v1/bft/clock-sample?epoch_seq=1",
    ] {
        assert_eq!(
            client
                .get_raw(&format!("{}{path}", nodes[0].peer_url))
                .await
                .status(),
            401,
            "unauthenticated GET {path} must return 401"
        );
    }

    // 2. ALL 8 POST routes without x-bft-* headers -> 401 (including authentic historical epoch payloads!).
    let post_probes: Vec<(&str, Vec<u8>)> = vec![
        (
            "/internal/v1/bft/prepare",
            serde_json::to_vec(&historical_proposal).unwrap(),
        ),
        (
            "/internal/v1/bft/pre-commit",
            serde_json::to_vec(&historical_pre_commit).unwrap(),
        ),
        (
            "/internal/v1/bft/commit",
            serde_json::to_vec(&historical_commit).unwrap(),
        ),
        (
            "/internal/v1/bft/commit-qc",
            serde_json::to_vec(&historical_commit_qc).unwrap(),
        ),
        (
            "/internal/v1/bft/view-change",
            serde_json::to_vec(&historical_vc).unwrap(),
        ),
        (
            "/internal/v1/bft/forward",
            serde_json::to_vec(&valid_fwd).unwrap(),
        ),
        (
            "/internal/v1/bft/tx-obs",
            serde_json::to_vec(&TxObsRequest {
                federation_id: fed_id,
                from_guardian_id: 2,
                timestamp_unix: now_ts,
                nonce: [0x11; 16],
                txids: vec![[0xAA; 32]],
                sig: vec![0x00; 64],
            })
            .unwrap(),
        ),
        (
            "/internal/v1/bft/melt-sig",
            serde_json::to_vec(&MeltSigRequest {
                federation_id: fed_id,
                from_guardian_id: 2,
                timestamp_unix: now_ts,
                nonce: [0x22; 16],
                batch_id: "batch_none".into(),
                is_anti_zombie: false,
                sig: vec![0x00; 64],
            })
            .unwrap(),
        ),
    ];
    for (path, body) in &post_probes {
        let resp = client
            .inner
            .post(format!("{}{path}", nodes[0].peer_url))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            401,
            "unauthenticated POST {path} must return 401"
        );
    }

    // 3. Replaying an authenticated /pre-commit POST with the same x-bft-* headers -> 401.
    let pc_path = "/internal/v1/bft/pre-commit";
    let pc_body = serde_json::to_vec(&historical_pre_commit).unwrap();
    let pc_headers = nodes[1]
        .driver
        .build_peer_auth_headers(nodes[0].guardian_id, "POST", pc_path, &pc_body)
        .await
        .unwrap();
    assert_eq!(
        client
            .inner
            .post(format!("{}{pc_path}", nodes[0].peer_url))
            .headers(pc_headers.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(pc_body.clone())
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .inner
            .post(format!("{}{pc_path}", nodes[0].peer_url))
            .headers(pc_headers)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(pc_body)
            .send()
            .await
            .unwrap()
            .status(),
        401,
        "replayed authenticated POST /pre-commit MUST be rejected with 401"
    );

    // 4. Body substitution under valid x-bft-* headers -> 401 (BLAKE3 body binding).
    let commit_path = "/internal/v1/bft/commit";
    let commit_body = serde_json::to_vec(&historical_commit).unwrap();
    let commit_headers = nodes[1]
        .driver
        .build_peer_auth_headers(nodes[0].guardian_id, "POST", commit_path, &commit_body)
        .await
        .unwrap();
    let mut tampered_body = commit_body.clone();
    tampered_body.push(b' ');
    assert_eq!(
        client
            .inner
            .post(format!("{}{commit_path}", nodes[0].peer_url))
            .headers(commit_headers)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(tampered_body)
            .send()
            .await
            .unwrap()
            .status(),
        401,
        "body tampering under valid x-bft-* headers MUST be rejected with 401"
    );

    // 5. Cross-peer replay: headers signed for nodes[0] replayed to nodes[2] -> 401!
    let fwd_path = "/internal/v1/bft/forward";
    let fwd_body = serde_json::to_vec(&valid_fwd).unwrap();
    let fwd_headers_for_g1 = nodes[1]
        .driver
        .build_peer_auth_headers(nodes[0].guardian_id, "POST", fwd_path, &fwd_body)
        .await
        .unwrap();
    assert_eq!(
        client
            .inner
            .post(format!("{}{fwd_path}", nodes[2].peer_url))
            .headers(fwd_headers_for_g1)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(fwd_body)
            .send()
            .await
            .unwrap()
            .status(),
        401,
        "cross-peer replay of valid /forward headers to another guardian MUST return 401"
    );

    // 6. Stale timestamp (> ±60s) -> 401.
    let stale_ts = now_ts.saturating_sub(PEER_REPLAY_WINDOW_SECS + 30);
    let stale_nonce = [0x99u8; 16];
    let stale_pq = "/internal/v1/bft/clock-sample?epoch_seq=1";
    let stale_digest = peer_auth_header_digest(
        &fed_id,
        nodes[1].guardian_id,
        nodes[0].guardian_id,
        stale_ts,
        &stale_nonce,
        "GET",
        stale_pq,
        &peer_body_hash(&[]),
    );
    let stale_sig = nodes[1]
        .engine
        .quorum()
        .sign_local_digest(&stale_digest)
        .unwrap()
        .signature;
    let mut stale_headers = reqwest::header::HeaderMap::new();
    stale_headers.insert(
        HEADER_BFT_GUARDIAN_ID,
        u16::from(nodes[1].guardian_id).into(),
    );
    stale_headers.insert(HEADER_BFT_TIMESTAMP, stale_ts.into());
    stale_headers.insert(HEADER_BFT_NONCE, hex::encode(stale_nonce).parse().unwrap());
    stale_headers.insert(HEADER_BFT_SIG, hex::encode(stale_sig).parse().unwrap());
    assert_eq!(
        client
            .inner
            .get(format!("{}{stale_pq}", nodes[0].peer_url))
            .headers(stale_headers)
            .send()
            .await
            .unwrap()
            .status(),
        401,
        "stale x-bft-timestamp outside ±60s MUST be rejected with 401"
    );

    // 7. Peer-port auth-failure rate limiter trips 429 + Retry-After after configured failure burst.
    let strict_rl = Arc::new(IpRateLimiter::new(RateLimitConfig {
        peer_auth_failure: BucketPolicy {
            burst: 3.0,
            refill_per_sec: 0.05,
        },
        ..RateLimitConfig::default()
    }));
    let rl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rl_addr = rl_listener.local_addr().unwrap();
    let (rl_tx, rl_rx) = watch::channel(false);
    let rl_router = build_peer_router_with_rate_limit(Arc::clone(&nodes[0].driver), strict_rl);
    tokio::spawn(async move {
        let _ = serve_listener(rl_listener, rl_router, rl_rx).await;
    });
    let rl_url = format!("http://{rl_addr}/internal/v1/bft/prepare");
    for _ in 0..3 {
        assert_eq!(
            client
                .post_raw(&rl_url, &historical_proposal)
                .await
                .status(),
            401
        );
    }
    let throttled = client.post_raw(&rl_url, &historical_proposal).await;
    assert_eq!(
        throttled.status(),
        429,
        "4th consecutive unauthenticated peer request MUST hit 429 Too Many Requests"
    );
    assert!(
        throttled
            .headers()
            .contains_key(reqwest::header::RETRY_AFTER),
        "429 peer rate-limit response must include Retry-After header"
    );
    let _ = rl_tx.send(true);

    shutdown_cluster(&nodes);
}

#[tokio::test]
async fn pentest_r4_c03_h05_peer_sender_binding_and_clock_sample_bounds() {
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let tmp = tempfile::tempdir().unwrap();
    let db_paths = make_db_paths(tmp.path(), "", 4);
    let (nodes, _, _, _) = spawn_four_server_cluster(rpc, &db_paths).await;
    let client = TestHttpClient::new();

    // Advance one epoch so we have a live committed epoch_seq >= 1.
    let leader_idx = current_leader_idx(&nodes).await;
    let _ = nodes[leader_idx].driver.tick_distributed_clock().await;
    for n in &nodes {
        let _ = n.driver.sync_from_peers().await;
    }
    let cur_seq = nodes[0]
        .engine
        .bft_replica_state()
        .unwrap()
        .current_epoch_seq;
    let next_seq = cur_seq + 1;

    // --- H-05: /internal/v1/bft/clock-sample rejects far-future epoch_seq pre-signing ---
    let get_clock_sample = |query: &str| {
        let client = &client;
        let sender = &nodes[1];
        let target = &nodes[0];
        let pq = format!("/internal/v1/bft/clock-sample{query}");
        async move {
            let headers = sender
                .driver
                .build_peer_auth_headers(target.guardian_id, "GET", &pq, &[])
                .await
                .unwrap();
            client
                .inner
                .get(format!("{}{pq}", target.peer_url))
                .headers(headers)
                .send()
                .await
                .unwrap()
                .status()
        }
    };
    assert_eq!(
        get_clock_sample("?epoch_seq=999999").await,
        400,
        "H-05: far-future clock-sample epoch_seq MUST be rejected with 400"
    );
    assert_eq!(
        get_clock_sample(&format!("?epoch_seq={}", next_seq + 1)).await,
        400,
        "H-05: next_seq + 1 clock-sample MUST be rejected with 400"
    );
    assert_eq!(
        get_clock_sample("?epoch_seq=0").await,
        200,
        "H-05: epoch_seq=0 liveness probe MUST remain allowed"
    );
    assert_eq!(
        get_clock_sample(&format!("?epoch_seq={next_seq}")).await,
        200,
        "H-05: epoch_seq=next_seq MUST succeed"
    );

    // --- C-03: /prepare, /pre-commit, /commit, /view-change MUST bind AuthenticatedPeer to payload sender ---
    let prop_leader_idx = current_leader_idx(&nodes).await;
    let spoof_sender_idx = (prop_leader_idx + 1) % 4;
    let target_idx = (prop_leader_idx + 2) % 4;
    let ts = nodes[prop_leader_idx]
        .engine
        .info()
        .unwrap()
        .epoch_timestamp;
    let proposal_from_leader = nodes[prop_leader_idx]
        .engine
        .build_proposal(
            0,
            ts,
            BftAction::RotateTree {
                force: false,
                gov_cert: None,
            },
        )
        .unwrap();
    // `spoof_sender_idx` authenticates x-bft-* headers, but payload claims proposer_id == leader!
    assert_eq!(
        post_peer_authed(
            &client,
            &nodes[spoof_sender_idx],
            &nodes[target_idx],
            "/internal/v1/bft/prepare",
            &proposal_from_leader,
        )
        .await
        .status(),
        401,
        "C-03: /prepare with AuthenticatedPeer != proposal.proposer_id MUST return 401"
    );

    let (a_digest, p_hash) = proposal_from_leader.digests();
    let precommit_req = PreCommitRequest {
        proposal: Some(proposal_from_leader.clone()),
        prepare_qc: PrepareQc {
            federation_id: nodes[prop_leader_idx].engine.federation_id(),
            epoch_seq: proposal_from_leader.epoch_seq,
            view: 0,
            proposal_hash: p_hash,
            action_digest: a_digest,
            votes: Vec::new(),
        },
    };
    assert_eq!(
        post_peer_authed(
            &client,
            &nodes[spoof_sender_idx],
            &nodes[target_idx],
            "/internal/v1/bft/pre-commit",
            &precommit_req,
        )
        .await
        .status(),
        401,
        "C-03: /pre-commit with AuthenticatedPeer != proposal.proposer_id MUST return 401"
    );

    let commit_req = CommitRequest {
        proposal: Some(proposal_from_leader.clone()),
        prepare_qc: precommit_req.prepare_qc.clone(),
        pre_commit_qc: PreCommitQc {
            federation_id: nodes[prop_leader_idx].engine.federation_id(),
            epoch_seq: proposal_from_leader.epoch_seq,
            view: 0,
            proposal_hash: p_hash,
            action_digest: a_digest,
            votes: Vec::new(),
        },
    };
    assert_eq!(
        post_peer_authed(
            &client,
            &nodes[spoof_sender_idx],
            &nodes[target_idx],
            "/internal/v1/bft/commit",
            &commit_req,
        )
        .await
        .status(),
        401,
        "C-03: /commit with AuthenticatedPeer != proposal.proposer_id MUST return 401"
    );

    let vc_from_leader = nodes[prop_leader_idx].engine.build_view_change(1).unwrap();
    assert_eq!(
        post_peer_authed(
            &client,
            &nodes[spoof_sender_idx],
            &nodes[target_idx],
            "/internal/v1/bft/view-change",
            &vc_from_leader,
        )
        .await
        .status(),
        401,
        "C-03: /view-change with AuthenticatedPeer != msg.sender_id MUST return 401"
    );

    shutdown_cluster(&nodes);
}

#[tokio::test]
async fn pentest_r4_review_unauth_spoofed_guardian_id_cannot_dos_honest_peer() {
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let tmp = tempfile::tempdir().unwrap();
    let db_paths = make_db_paths(tmp.path(), "", 4);
    let (nodes, _, _, _) = spawn_four_server_cluster(rpc, &db_paths).await;

    // Bind a dedicated peer router on nodes[0] with tight per-guardian/per-IP limits:
    // burst = 3 for both `peer_request` and `peer_auth_failure`.
    let strict_rl = Arc::new(IpRateLimiter::new(RateLimitConfig {
        peer_request: BucketPolicy {
            burst: 3.0,
            refill_per_sec: 0.001,
        },
        peer_auth_failure: BucketPolicy {
            burst: 3.0,
            refill_per_sec: 0.001,
        },
        ..RateLimitConfig::default()
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    let router = build_peer_router_with_rate_limit(Arc::clone(&nodes[0].driver), strict_rl);
    tokio::spawn(async move {
        let _ = serve_listener(listener, router, rx).await;
    });

    let victim_gid = nodes[1].guardian_id;
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let pq = "/internal/v1/bft/clock-sample?epoch_seq=0";

    // 1. Unauthenticated attacker on 127.0.0.2 blasts 6 malformed-signature requests claiming
    //    `x-bft-guardian-id: <victim_gid>`, exhausting 127.0.0.2's IP buckets.
    let attacker_client = reqwest::Client::builder()
        .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2)))
        .build()
        .unwrap();
    let bogus_sig_hex = hex::encode([0xAAu8; 3309]);
    for i in 0u8..6 {
        let mut nonce = [0u8; 16];
        nonce[0] = i + 1;
        let mut hdrs = reqwest::header::HeaderMap::new();
        hdrs.insert(HEADER_BFT_GUARDIAN_ID, u16::from(victim_gid).into());
        hdrs.insert(HEADER_BFT_TIMESTAMP, now_ts.into());
        hdrs.insert(HEADER_BFT_NONCE, hex::encode(nonce).parse().unwrap());
        hdrs.insert(HEADER_BFT_SIG, bogus_sig_hex.parse().unwrap());
        let resp = attacker_client
            .get(format!("http://{addr}{pq}"))
            .headers(hdrs)
            .send()
            .await
            .unwrap();
        assert!(
            resp.status() == 401 || resp.status() == 429,
            "spoofed request must be rejected with 401 or 429, got {}",
            resp.status()
        );
    }

    // 2. Honest `nodes[1]` (from 127.0.0.1) sends 3 genuinely signed requests -> ALL 3 MUST
    //    succeed with 200 OK (proving unauthenticated spoofing did NOT drain victim_gid's bucket!).
    let honest_client = reqwest::Client::builder()
        .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)))
        .build()
        .unwrap();
    for attempt in 0..3 {
        let headers = nodes[1]
            .driver
            .build_peer_auth_headers(nodes[0].guardian_id, "GET", pq, &[])
            .await
            .unwrap();
        let resp = honest_client
            .get(format!("http://{addr}{pq}"))
            .headers(headers)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            200,
            "Review #3: honest guardian request #{attempt} must NOT be DoSed by spoofed x-bft-guardian-id flood"
        );
    }

    // 3. Compromised key rotating to a fresh IP (127.0.0.3) STILL hits 429 on its 4th authenticated
    //    request because post-auth per-guardian rate limiting IS enforced!
    let rotated_client = reqwest::Client::builder()
        .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 3)))
        .build()
        .unwrap();
    let headers = nodes[1]
        .driver
        .build_peer_auth_headers(nodes[0].guardian_id, "GET", pq, &[])
        .await
        .unwrap();
    let throttled = rotated_client
        .get(format!("http://{addr}{pq}"))
        .headers(headers)
        .send()
        .await
        .unwrap();
    assert_eq!(
        throttled.status(),
        429,
        "post-auth per-guardian rate limit must still throttle a compromised key rotating source IPs"
    );

    let _ = tx.send(true);
    shutdown_cluster(&nodes);
}

#[tokio::test]
async fn distributed_bft_sha256_htlc_rolling_upgrade_claim_and_refund() {
    use scruple_mint_fed::SwapMeltStatement;

    let (rx_pk, rx_sk) = generate_keypair_from_seed([0xA1; 32]);
    let (rf_pk, rf_sk) = generate_keypair_from_seed([0xA2; 32]);
    let preimage = [0x7Bu8; 32];
    let payment_hash = compute_htlc_sha256_digest(&preimage);
    let wall_now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let initial_ts = wall_now.saturating_sub(30);
    let locktime = wall_now.saturating_sub(10);
    let lock = HtlcSha256Lock {
        htlc_digest: payment_hash,
        receiver_pk: rx_pk,
        locktime,
        refund_pk: rf_pk,
    };
    let lock_hash = lock.lock_hash();

    async fn mint_locked_note(
        nodes: &[LiveGuardianNode],
        rpc: &MockScrupleL1Rpc,
        client: &TestHttpClient,
        lock_hash: Hash32,
        amount: u64,
        secret: Hash32,
    ) -> (Hash32, Hash32) {
        let public_url = &nodes[0].public_url;
        let fed_id = nodes[0].engine.federation_id();
        let mq = client.create_mint_quote(public_url, amount).await;
        fund_address_on_rpc(rpc, &mq.address, Network::Devnet, amount, 3);
        assert_eq!(drive_deposits_as_leader(nodes).await.quotes_confirmed, 1);

        let note_id = compute_note_id(&secret);
        let mut req = MintRequest {
            quote_id: mq.quote_id.clone(),
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount,
                lock_hash,
                note_id,
                recovery_hint: None,
            }],
            claim_sig: None,
        };
        common::sign_test_mint_request(&fed_id, amount, &mut req, &test_claim_keypair().1);
        let mint_resp: MintResponse = client
            .post_json(&format!("{public_url}/v1/mint/xsl"), &req)
            .await;
        let cm = compute_commitment(&fed_id, 0, amount, &lock_hash, &note_id).unwrap();
        let nf = compute_nullifier(&fed_id, 0, &cm, &secret);
        (nf, mint_resp.new_root)
    }

    let build_sha256_swap =
        |fed_id: Hash32,
         req_id: &str,
         anchor_root: Hash32,
         nf: Hash32,
         out_amount: u64,
         out_secret: Hash32,
         witness_builder: &dyn Fn(&Hash32) -> LockWitness| {
            let cm_out = compute_commitment(
                &fed_id,
                0,
                out_amount,
                &BEARER_LOCK_HASH,
                &compute_note_id(&out_secret),
            )
            .unwrap();
            let bd = compute_swap_bind_digest(req_id, &[]);
            let sd = compute_spend_digest(&fed_id, 0, 0, &[nf], &[cm_out], 0, 1, &bd).unwrap();
            let stmt = SwapMeltStatement {
                federation_id: fed_id,
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root,
                nullifiers: vec![nf],
                out_commitments: vec![cm_out],
                in_lock_hashes: vec![lock_hash],
                melt_amount: 0,
                fee: 1,
                bind_digest: bd,
            };
            SwapRequest {
                request_id: req_id.into(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root,
                nullifiers: vec![nf],
                out_commitments: vec![cm_out],
                in_lock_hashes: vec![lock_hash],
                fee: 1,
                bind_digest: bd,
                stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                lock_witnesses: vec![LockAuthorization {
                    input_index: 0,
                    descriptor: LockDescriptor::HtlcSha256(lock.clone()),
                    witness: witness_builder(&sd),
                }],
                recovery_hints: vec![],
            }
        };

    // --- Part 1: Default safe rolling-upgrade cluster (`enable_sha256_htlc = false` by default) ---
    let tmp_dis = tempfile::tempdir().unwrap();
    let db_dis = make_db_paths(tmp_dis.path(), "sha256_dis", 4);
    let rpc_dis = MockScrupleL1Rpc::new(Network::Devnet);
    let (nodes_dis, _, _, _) =
        spawn_four_server_cluster_with_opts(rpc_dis.clone(), &db_dis, initial_ts, true, |cfg| {
            cfg.fees.swap_fee_grains = 1;
            cfg.fees.min_melt_fee_reserve_grains = 5_000;
            assert!(!cfg.enable_sha256_htlc);
        })
        .await;
    let client = TestHttpClient::new();
    for node in &nodes_dis {
        let info: FederationInfo = client
            .get_json(&format!("{}/v1/info", node.public_url))
            .await;
        assert_eq!(info.supported_lock_tags, vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC]);
        assert!(!info.supports_lock_tag(LOCK_TAG_HTLC_SHA256));
    }

    let fed_id_dis = nodes_dis[0].engine.federation_id();
    let (nf_dis, root_dis) =
        mint_locked_note(&nodes_dis, &rpc_dis, &client, lock_hash, 50_000, [0xB1; 32]).await;
    let seq_before = nodes_dis[0]
        .engine
        .bft_replica_state()
        .unwrap()
        .current_epoch_seq;
    let swap_dis = build_sha256_swap(
        fed_id_dis,
        "bft_sha256_disabled",
        root_dis,
        nf_dis,
        49_999,
        [0xB2; 32],
        &|sd| {
            LockWitness::HtlcSha256(HtlcWitness::Claim {
                preimage,
                sig: sign_message(&rx_sk, sd).unwrap(),
            })
        },
    );
    let resp_dis = client
        .post_raw(&format!("{}/v1/swap", nodes_dis[0].public_url), &swap_dis)
        .await;
    let status = resp_dis.status().as_u16();
    let body = resp_dis.text().await.unwrap();
    assert_eq!(status, 400, "disabled 0x03 swap must return 400: {body}");
    assert!(body.contains("1004") && body.contains("0x03"), "{body}");
    // Confirm zero BFT epochs were committed on rejection!
    for node in &nodes_dis {
        assert_eq!(
            node.engine.bft_replica_state().unwrap().current_epoch_seq,
            seq_before
        );
    }
    shutdown_cluster(&nodes_dis);

    // --- Part 2: Enabled 4-node distributed BFT cluster (`enable_sha256_htlc = true` opt-in) ---
    let tmp_en = tempfile::tempdir().unwrap();
    let db_en = make_db_paths(tmp_en.path(), "sha256_en", 4);
    let rpc_en = MockScrupleL1Rpc::new(Network::Devnet);
    let (nodes, _, _, _) =
        spawn_four_server_cluster_with_opts(rpc_en.clone(), &db_en, initial_ts, true, |cfg| {
            cfg.fees.swap_fee_grains = 1;
            cfg.fees.min_melt_fee_reserve_grains = 5_000;
            cfg.enable_sha256_htlc = true;
        })
        .await;
    for node in &nodes {
        let info: FederationInfo = client
            .get_json(&format!("{}/v1/info", node.public_url))
            .await;
        assert_eq!(
            info.supported_lock_tags,
            vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256]
        );
        assert!(info.supports_lock_tag(LOCK_TAG_HTLC_SHA256));
    }

    let fed_id = nodes[0].engine.federation_id();
    // 2a. Claim 0x03 note before locktime across 4-guardian BFT cluster.
    let (nf_claim, root_claim) =
        mint_locked_note(&nodes, &rpc_en, &client, lock_hash, 60_000, [0xC1; 32]).await;

    // Before claim: all 4 guardians report UNSPENT and omit `preimages` from JSON.
    for node in &nodes {
        let raw = client
            .post_raw(
                &format!("{}/v1/checkstate", node.public_url),
                &CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![nf_claim],
                },
            )
            .await;
        assert_eq!(raw.status().as_u16(), 200);
        let text = raw.text().await.unwrap();
        assert!(
            !text.contains("preimages"),
            "unspent response must omit preimages: {text}"
        );
        let cs: CheckStateResponse = serde_json::from_str(&text).unwrap();
        assert_eq!(cs.states, vec![NullifierState::Unspent]);
        assert!(cs.preimages.is_empty());
    }

    // Attempting to claim the 0x03 HTLC directly via `/v1/melt/xsl` MUST be rejected (HTTP 400 / 1004)!
    {
        let payout_addr =
            format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x99; 32]);
        let mq: scruple_cash_core::MeltQuote = client
            .post_json(
                &format!("{}/v1/melt/quote/xsl", nodes[0].public_url),
                &scruple_cash_core::MeltQuoteRequest {
                    address: payout_addr.clone(),
                    amount_grains: 20_000,
                    speed: scruple_cash_core::MeltSpeed::Batched,
                },
            )
            .await;
        let melt_amount = mq.amount_grains + mq.fee_reserve_grains;
        let cm_chg = compute_commitment(
            &fed_id,
            0,
            60_000 - melt_amount,
            &BEARER_LOCK_HASH,
            &compute_note_id(&[0xCD; 32]),
        )
        .unwrap();
        let bd = scruple_cash_core::compute_melt_bind_digest(
            "bft_htlc_melt_rejected",
            &mq.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &[0x99; 32],
            mq.amount_grains,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let sd = compute_spend_digest(&fed_id, 0, 0, &[nf_claim], &[cm_chg], melt_amount, 0, &bd)
            .unwrap();
        let stmt = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: root_claim,
            nullifiers: vec![nf_claim],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![lock_hash],
            melt_amount,
            fee: 0,
            bind_digest: bd,
        };
        let melt_req = scruple_cash_core::MeltRequest {
            request_id: "bft_htlc_melt_rejected".into(),
            quote_id: mq.quote_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: root_claim,
            nullifiers: vec![nf_claim],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![lock_hash],
            fee: 0,
            bind_digest: bd,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![LockAuthorization {
                input_index: 0,
                descriptor: LockDescriptor::HtlcSha256(lock.clone()),
                witness: LockWitness::HtlcSha256(HtlcWitness::Claim {
                    preimage,
                    sig: sign_message(&rx_sk, &sd).unwrap(),
                }),
            }],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        };
        let melt_resp = client
            .post_raw(&format!("{}/v1/melt/xsl", nodes[1].public_url), &melt_req)
            .await;
        let melt_status = melt_resp.status().as_u16();
        let melt_body = melt_resp.text().await.unwrap();
        assert_eq!(
            melt_status, 400,
            "HTLC claim on melt must fail 400: {melt_body}"
        );
        assert!(melt_body.contains("1004"), "{melt_body}");
    }

    let swap_claim = build_sha256_swap(
        fed_id,
        "bft_sha256_claim",
        root_claim,
        nf_claim,
        59_999,
        [0xC2; 32],
        &|sd| {
            LockWitness::HtlcSha256(HtlcWitness::Claim {
                preimage,
                sig: sign_message(&rx_sk, sd).unwrap(),
            })
        },
    );
    let claim_resp: SwapResponse = client
        .post_json(&format!("{}/v1/swap", nodes[1].public_url), &swap_claim)
        .await;
    assert_eq!(claim_resp.leaf_indices.len(), 1);
    assert!(claim_resp.guardian_sigs.len() >= 3);

    // Sync followers briefly and verify ALL 4 BFT guardians disclose the exact claim preimage!
    for node in &nodes {
        let _ = node.driver.sync_from_peers().await;
    }
    for (idx, node) in nodes.iter().enumerate() {
        let cs: CheckStateResponse = client
            .post_json(
                &format!("{}/v1/checkstate", node.public_url),
                &CheckStateRequest {
                    tree_id: 0,
                    nullifiers: vec![[0xEE; 32], nf_claim],
                },
            )
            .await;
        assert_eq!(
            cs.states,
            vec![NullifierState::Unspent, NullifierState::Spent],
            "guardian {idx} must mark claimed 0x03 note SPENT"
        );
        assert_eq!(
            cs.preimages,
            vec![None, Some(preimage)],
            "guardian {idx} must disclose exact 0x03 claim preimage"
        );
    }

    // 2b. Refund 0x03 note: rejected before locktime, succeeds across all 4 guardians after AdvanceClock!
    let (nf_refund, root_refund) =
        mint_locked_note(&nodes, &rpc_en, &client, lock_hash, 45_000, [0xC3; 32]).await;
    let swap_refund = build_sha256_swap(
        fed_id,
        "bft_sha256_refund",
        root_refund,
        nf_refund,
        44_999,
        [0xC4; 32],
        &|sd| {
            LockWitness::HtlcSha256(HtlcWitness::Refund {
                sig: sign_message(&rf_sk, sd).unwrap(),
            })
        },
    );
    let early_resp = client
        .post_raw(&format!("{}/v1/swap", nodes[2].public_url), &swap_refund)
        .await;
    let early_status = early_resp.status().as_u16();
    assert_eq!(early_status, 400);

    // Advance BFT consensus clock to wall_now >= locktime.
    let leader_idx = current_leader_idx(&nodes).await;
    let clock_tick = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader(0)
        .await;
    assert!(
        clock_tick.clock_advanced_to.unwrap_or(0) >= locktime,
        "expected BFT clock to reach locktime {locktime}, got {clock_tick:?}"
    );

    // Late claim at/after locktime rejected!
    let late_claim = build_sha256_swap(
        fed_id,
        "bft_sha256_late_claim",
        root_refund,
        nf_refund,
        44_999,
        [0xC5; 32],
        &|sd| {
            LockWitness::HtlcSha256(HtlcWitness::Claim {
                preimage,
                sig: sign_message(&rx_sk, sd).unwrap(),
            })
        },
    );
    let late_resp = client
        .post_raw(&format!("{}/v1/swap", nodes[0].public_url), &late_claim)
        .await;
    let late_status = late_resp.status().as_u16();
    assert_eq!(late_status, 400);

    // Refund succeeds across all 4 guardians!
    let refund_resp: SwapResponse = client
        .post_json(&format!("{}/v1/swap", nodes[2].public_url), &swap_refund)
        .await;
    assert_eq!(refund_resp.leaf_indices.len(), 1);
    assert!(refund_resp.guardian_sigs.len() >= 3);

    // Verify all 4 nodes converged on identical active Merkle root.
    let expected_root = refund_resp.new_root;
    for node in &nodes {
        assert_eq!(
            node.engine.merkle_root(0).unwrap().anchor_root,
            expected_root
        );
    }

    shutdown_cluster(&nodes);
}
