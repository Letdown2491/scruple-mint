use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use tokio::net::TcpListener;
use tokio::sync::watch;

use scruple_cash_core::{
    compute_commitment, compute_melt_bind_digest_with_refund, compute_note_id, compute_nullifier,
    compute_swap_bind_digest, format_address_bech32m, parse_bech32m_for_network, CheckStateRequest,
    CheckStateResponse, Hash32, MeltQuote, MeltQuoteRequest, MeltRequest, MeltResponse, MeltSpeed,
    MeltState, MerkleRootResponse, MintOutputSpec, MintQuote, MintQuoteRequest, MintQuoteState,
    MintRequest, MintResponse, Network, NullifierState, SwapRequest, SwapResponse,
    ADDR_VERSION_SQISIGN_L1, BEARER_LOCK_HASH,
};
use scruple_mint_api::{
    assemble_federation_dir, build_peer_router, build_router, init_guardian_dir,
    load_federation_auto, serve_listener, ApiConfig, ApiState, AssembleFederationParams,
    DistributedBftDriver, DistributedDepositReport, DistributedMeltReport, ForwardActionRequest,
    InitGuardianParams, MeltSigRequest, PolicyOverrides, RateLimitConfig, TxObsRequest,
    ViewChangeResponse, DEFAULT_CLOCK_MAX_LAG_SECS, LOCAL_GUARDIAN_KEY_FILE,
};
use scruple_mint_fed::{
    build_single_guardian_setup, generate_local_guardian_keys_from_seeds, BftAction, BftLogEntry,
    BftProposal, CommitQc, DepositObservation, FedStorage, FederationConfig, FederationEngine,
    GovernanceActionKind, GovernanceCert, GuardianPublicBundle, LocalGuardianSecretFile,
    MockScrupleL1Rpc, Output, PreCommitQc, PrepareQc, ScrupleL1Rpc, SwapMeltStatement,
    TestDigestStarkVerifier, VaultTier,
};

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

struct LiveGuardianNode {
    guardian_id: u8,
    public_url: String,
    peer_url: String,
    db_path: PathBuf,
    engine: Arc<FederationEngine<MockScrupleL1Rpc, TestDigestStarkVerifier>>,
    driver: Arc<DistributedBftDriver<MockScrupleL1Rpc, TestDigestStarkVerifier>>,
    shutdown_tx: watch::Sender<bool>,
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
    spawn_four_server_cluster_with_initial_ts(rpc, db_paths, 1_800_000_000).await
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

    // Seed Hot Pool UTXO on L1 using the canonical Hot address 0 derived by guardian 1.
    {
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
        cfg.fees.swap_fee_grains = 1;
        cfg.fees.min_melt_fee_reserve_grains = 5_000;

        let storage = FedStorage::open(&db_paths[idx]).unwrap();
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
        engine.sync_vault_utxos_from_l1().unwrap();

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

        // Mount public routes ONLY on public listener, and `/internal/v1/bft/*` ONLY on dedicated peer listener!
        let public_router = build_router(state);
        let peer_router = build_peer_router(Arc::clone(&driver));

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let pub_l = public_listeners.remove(0);
        let peer_l = peer_listeners.remove(0);
        let rx1 = shutdown_rx.clone();
        let rx2 = shutdown_rx;
        tokio::spawn(async move {
            let _ = serve_listener(pub_l, public_router, rx1).await;
        });
        tokio::spawn(async move {
            let _ = serve_listener(peer_l, peer_router, rx2).await;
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

#[test]
fn distributed_ceremony_init_guardian_assemble_and_load_auto() {
    let root = tempfile::tempdir().unwrap();
    let mut dirs = Vec::new();
    let mut bundle_paths = Vec::new();

    // 1. Run `init_guardian_dir` independently for 4 separate servers.
    for gid in 1u8..=4 {
        let gdir = root.path().join(format!("g{gid}"));
        let pub_out = root.path().join(format!("g{gid}.pub.json"));
        let out = init_guardian_dir(
            &gdir,
            &pub_out,
            InitGuardianParams {
                network: Network::Testnet,
                guardian_id: gid,
                name: format!("guardian-{gid}"),
                api_url: format!("https://g{gid}.example.com"),
                peer_url: format!("http://10.10.0.{gid}:4338"),
                cold_hd_count: 16,
                hot_hd_count: 16,
                force: false,
            },
        )
        .unwrap();
        assert_eq!(out.guardian_id, gid);
        assert_eq!(out.cold_master_seed_once_hex.len(), 128);

        // Cold seed MUST NEVER appear anywhere in `local_guardian_key.json` or the public bundle!
        let key_text = std::fs::read_to_string(gdir.join(LOCAL_GUARDIAN_KEY_FILE)).unwrap();
        assert!(!key_text.contains(&out.cold_master_seed_once_hex));
        let pub_text = std::fs::read_to_string(&pub_out).unwrap();
        assert!(!pub_text.contains(&out.cold_master_seed_once_hex));

        // Refuses overwrite without `--force`.
        assert!(init_guardian_dir(
            &gdir,
            &pub_out,
            InitGuardianParams {
                network: Network::Testnet,
                guardian_id: gid,
                name: format!("guardian-{gid}"),
                api_url: format!("https://g{gid}.example.com"),
                peer_url: format!("http://10.10.0.{gid}:4338"),
                cold_hd_count: 16,
                hot_hd_count: 16,
                force: false,
            },
        )
        .is_err());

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

    // 4. `load_federation_auto` detects distributed single-key mode on every server AND
    //    H6: `PolicyOverrides::default()` (omitted CLI flags on `serve`) preserves custom limits!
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
        // Deterministic genesis timestamp `0` across all independently assembled servers.
        assert_eq!(loaded.engine.info().unwrap().epoch_timestamp, 0);
        // H6: Custom policy values from `federation.json` MUST be preserved when overrides are `None`.
        assert_eq!(
            loaded.engine.config().hot_signer_policy.hot_pool_cap_grains,
            123_456_789_000
        );
        assert_eq!(
            loaded
                .engine
                .config()
                .hot_signer_policy
                .hot_hourly_rate_limit_grains,
            9_876_543_210
        );
        assert_eq!(
            loaded
                .engine
                .config()
                .hot_signer_policy
                .hot_daily_rate_limit_grains,
            45_678_901_234
        );
    }
}

#[tokio::test]
async fn four_server_distributed_http_bft_full_lifecycle_failover_and_catchup() {
    let dir = tempfile::tempdir().unwrap();
    let db_paths: Vec<PathBuf> = (1..=4)
        .map(|i| dir.path().join(format!("g{i}.redb")))
        .collect();
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);

    let (mut nodes, bundles, secrets, peer_url_map) =
        spawn_four_server_cluster(rpc.clone(), &db_paths).await;
    let client = reqwest::Client::new();
    let fed_id = nodes[0].engine.federation_id();

    // 0. Verify peer routes are isolated onto `--peer-bind` (NOT exposed on public port!)
    //    AND forged/unauthenticated peer requests are rejected!
    let pub_peer_check = client
        .get(format!("{}/internal/v1/bft/log", nodes[0].public_url))
        .send()
        .await
        .unwrap();
    assert_eq!(pub_peer_check.status(), 404);

    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let forged_fwd = client
        .post(format!("{}/internal/v1/bft/forward", nodes[0].peer_url))
        .json(&ForwardActionRequest {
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
        })
        .send()
        .await
        .unwrap();
    assert!(!forged_fwd.status().is_success());

    let forged_tx_obs = client
        .post(format!("{}/internal/v1/bft/tx-obs", nodes[0].peer_url))
        .json(&TxObsRequest {
            federation_id: fed_id,
            from_guardian_id: 2,
            timestamp_unix: now_ts,
            nonce: [0x22; 16],
            txids: vec![[0x11; 32]],
            sig: vec![0xAD; 64],
        })
        .send()
        .await
        .unwrap();
    assert!(!forged_tx_obs.status().is_success());

    let forged_melt_sig = client
        .post(format!("{}/internal/v1/bft/melt-sig", nodes[0].peer_url))
        .json(&MeltSigRequest {
            federation_id: fed_id,
            from_guardian_id: 2,
            timestamp_unix: now_ts,
            nonce: [0x33; 16],
            batch_id: "batch_fake".into(),
            is_anti_zombie: false,
            sig: vec![0xBE; 64],
        })
        .send()
        .await
        .unwrap();
    assert!(!forged_melt_sig.status().is_success());

    // 1. Client posts `CreateMintQuote` to a FOLLOWER (not expected leader for seq=1, view=0)!
    let seq1_leader = nodes[0].engine.expected_leader(1, 0);
    let follower_idx = nodes
        .iter()
        .position(|n| n.guardian_id != seq1_leader)
        .unwrap();
    let quote: MintQuote = client
        .post(format!(
            "{}/v1/mint/quote/xsl",
            nodes[follower_idx].public_url
        ))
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

    // 2. Credit L1 deposit, mine 2 blocks (Devnet standard_confirmations=2), and run distributed deposit consensus!
    let (_ver, dep_hash) = parse_bech32m_for_network(&quote.address, Network::Devnet).unwrap();
    rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 200_000)]);
    rpc.mine_empty_blocks(3);

    let dep_rep = drive_deposits_as_leader(&nodes).await;
    assert_eq!(dep_rep.quotes_confirmed, 1);

    let paid_quote: MintQuote = client
        .get(format!(
            "{}/v1/mint/quote/xsl/{}",
            nodes[0].public_url, quote.quote_id
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(paid_quote.state, MintQuoteState::Paid);

    // 3. Mint via public HTTP on guardian 3 -> returns MintResponse with >= 3 ML-DSA-65 sigs!
    let secret0: Hash32 = [0xA1; 32];
    let note_id0 = compute_note_id(&secret0);
    let mint_resp: MintResponse = client
        .post(format!("{}/v1/mint/xsl", nodes[2].public_url))
        .json(&MintRequest {
            quote_id: quote.quote_id.clone(),
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 200_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: note_id0,
                recovery_hint: None,
            }],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mint_resp.leaf_indices, vec![0]);
    assert!(mint_resp.guardian_sigs.len() >= 3);

    // 4. Swap via public HTTP on guardian 4 -> returns SwapResponse with >= 3 ML-DSA-65 sigs!
    let cm0 = compute_commitment(&fed_id, 0, 200_000, &BEARER_LOCK_HASH, &note_id0).unwrap();
    let nf0 = compute_nullifier(&fed_id, 0, &cm0, &secret0);
    let secret1: Hash32 = [0xB2; 32];
    let note_id1 = compute_note_id(&secret1);
    let cm1 = compute_commitment(&fed_id, 0, 199_999, &BEARER_LOCK_HASH, &note_id1).unwrap();
    let swap_bind = compute_swap_bind_digest("req_dist_swap_1", &[]);
    let swap_proof = TestDigestStarkVerifier::make_test_proof(&SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf0],
        out_commitments: vec![cm1],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 0,
        fee: 1,
        bind_digest: swap_bind,
    });
    let swap_resp: SwapResponse = client
        .post(format!("{}/v1/swap", nodes[3].public_url))
        .json(&SwapRequest {
            request_id: "req_dist_swap_1".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf0],
            out_commitments: vec![cm1],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 1,
            bind_digest: swap_bind,
            stark_proof_b64: BASE64_STD.encode(swap_proof),
            lock_witnesses: vec![],
            recovery_hints: vec![],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(swap_resp.leaf_indices, vec![1]);
    assert!(swap_resp.guardian_sigs.len() >= 3);

    // 5. Melt via public HTTP + distributed SQIsign 3-of-4 partial signature assembly + L1 confirm!
    let rx_hash: Hash32 = [0x77; 32];
    let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let melt_quote: MeltQuote = client
        .post(format!("{}/v1/melt/quote/xsl", nodes[1].public_url))
        .json(&MeltQuoteRequest {
            address: rx_addr,
            amount_grains: 100_000,
            speed: MeltSpeed::Batched,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let nf1 = compute_nullifier(&fed_id, 0, &cm1, &secret1);
    let secret_chg: Hash32 = [0xC3; 32];
    let cm_chg = compute_commitment(
        &fed_id,
        0,
        94_999,
        &BEARER_LOCK_HASH,
        &compute_note_id(&secret_chg),
    )
    .unwrap();
    let melt_bind = compute_melt_bind_digest_with_refund(
        "req_dist_melt_1",
        &melt_quote.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        100_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
        None,
    );
    let melt_proof = TestDigestStarkVerifier::make_test_proof(&SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: swap_resp.new_root,
        nullifiers: vec![nf1],
        out_commitments: vec![cm_chg],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 105_000,
        fee: 0,
        bind_digest: melt_bind,
    });
    let melt_resp: MeltResponse = client
        .post(format!("{}/v1/melt/xsl", nodes[0].public_url))
        .json(&MeltRequest {
            request_id: "req_dist_melt_1".into(),
            quote_id: melt_quote.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: swap_resp.new_root,
            nullifiers: vec![nf1],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: melt_bind,
            stark_proof_b64: BASE64_STD.encode(melt_proof),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(melt_resp.state, MeltState::Pending);

    // Propose melt batch + collect 3-of-4 single-key SQIsign partial sigs + assemble + broadcast!
    let melt_rep = drive_melts_as_leader(&nodes).await;
    assert_eq!(melt_rep.batches_proposed, 1);
    assert_eq!(melt_rep.batches_broadcast, 1);

    // Mine the broadcast L1 melt tx to Devnet standard confirmations (2 blocks) and confirm!
    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(2);
    let confirmed_batches = drive_l1_confirmations_as_leader(&nodes).await;
    assert_eq!(confirmed_batches, 1);

    // Verify L1 recipient received exact 100,000 grains AND all 4 servers converged bit-for-bit!
    let l1_utxos = rpc.utxos(&[rx_hash]).unwrap();
    assert_eq!(l1_utxos.len(), 1);
    assert_eq!(l1_utxos[0].utxo.output.amount, 100_000);

    let root0: MerkleRootResponse = client
        .get(format!("{}/v1/merkle/root/0", nodes[0].public_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(root0.leaf_count, 3);
    assert!(root0.guardian_sigs.len() >= 3);

    for node in &nodes {
        let mr: MerkleRootResponse = client
            .get(format!("{}/v1/merkle/root/0", node.public_url))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(mr.anchor_root, root0.anchor_root);
        assert_eq!(mr.leaf_count, 3);
        assert!(mr.guardian_sigs.len() >= 3);

        let mq: MeltQuote = client
            .get(format!(
                "{}/v1/melt/quote/xsl/{}",
                node.public_url, melt_quote.quote_id
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(mq.state, MeltState::Confirmed);
        assert_eq!(mq.change_leaf_indices, vec![2]);

        let cs: CheckStateResponse = client
            .post(format!("{}/v1/checkstate", node.public_url))
            .json(&CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf0, nf1],
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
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

    // Shut down the expected leader for `cur_seq + 1`!
    let killed_db = nodes[kill_idx].db_path.clone();
    let _ = nodes[kill_idx].shutdown_tx.send(true);
    // Drop the dead node's Arc handles so redb file lock is released cleanly before restart.
    let dead_node = nodes.remove(kill_idx);
    drop(dead_node);
    // Give Axum listener a brief moment to close its socket cleanly.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Client sends 2 write requests to surviving servers -> automatic view-change elects online leader!
    let failover_q1: MintQuote = client
        .post(format!("{}/v1/mint/quote/xsl", nodes[0].public_url))
        .json(&MintQuoteRequest {
            amount_grains: 45_000,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(failover_q1.amount_grains, 45_000);

    let failover_q2: MintQuote = client
        .post(format!("{}/v1/mint/quote/xsl", nodes[1].public_url))
        .json(&MintQuoteRequest {
            amount_grains: 55_000,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(failover_q2.amount_grains, 55_000);

    let target_replica = nodes[0].engine.bft_replica_state().unwrap();
    assert_eq!(target_replica.current_epoch_seq, cur_seq + 2);

    // Restart the previously offline guardian from its persisted `redb` file & catch up via `/internal/v1/bft/log`!
    let secret_idx = (next_leader_gid - 1) as usize;
    let (descriptors, quorum, vault_keys) =
        build_single_guardian_setup(Network::Devnet, 3, &bundles, &secrets[secret_idx]).unwrap();
    let mut cfg =
        FederationConfig::default_for_network(Network::Devnet, 3, descriptors, 1_800_000_000);
    cfg.fees.swap_fee_grains = 1;
    cfg.fees.min_melt_fee_reserve_grains = 5_000;
    let restarted_storage = FedStorage::open(&killed_db).unwrap();
    let restarted_engine = Arc::new(
        FederationEngine::new(
            cfg,
            quorum,
            vault_keys,
            restarted_storage,
            rpc.clone(),
            TestDigestStarkVerifier,
        )
        .unwrap(),
    );
    let restarted_driver = DistributedBftDriver::new(
        Arc::clone(&restarted_engine),
        peer_url_map,
        Some(Duration::from_millis(800)),
    )
    .unwrap();

    assert_eq!(
        restarted_engine
            .bft_replica_state()
            .unwrap()
            .current_epoch_seq,
        cur_seq
    );
    let replayed = restarted_driver.sync_from_peers().await.unwrap();
    assert_eq!(replayed, 2);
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

    for node in &nodes {
        let _ = node.shutdown_tx.send(true);
    }
}

#[tokio::test]
async fn distributed_bft_audit_hardening_c2_c3_c4_h2_h3_m4() {
    let dir = tempfile::tempdir().unwrap();
    let db_paths: Vec<PathBuf> = (1..=4)
        .map(|i| dir.path().join(format!("audit_g{i}.redb")))
        .collect();
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let (nodes, bundles, secrets, peer_url_map) =
        spawn_four_server_cluster(rpc.clone(), &db_paths).await;
    let client = reqwest::Client::new();
    let fed_id = nodes[0].engine.federation_id();

    // --- 1. C4: Unauthenticated GET peer routes MUST return 401 Unauthorized, and replayed nonces MUST be rejected! ---
    for path in [
        "/internal/v1/bft/log?from_seq=1&limit=10",
        "/internal/v1/bft/deposit-obs",
        "/internal/v1/bft/clock-sample?epoch_seq=1",
    ] {
        let resp = client
            .get(format!("{}{path}", nodes[0].peer_url))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            401,
            "unauthenticated GET {path} must return 401"
        );
    }

    // Valid signed GET header succeeds ONCE, and exact replay returns 401!
    let sample_pq = "/internal/v1/bft/clock-sample?epoch_seq=1";
    let auth_headers = nodes[1]
        .driver
        .build_peer_auth_headers(sample_pq)
        .await
        .unwrap();
    let ok_get = client
        .get(format!("{}{sample_pq}", nodes[0].peer_url))
        .headers(auth_headers.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(ok_get.status(), 200);
    let replay_get = client
        .get(format!("{}{sample_pq}", nodes[0].peer_url))
        .headers(auth_headers)
        .send()
        .await
        .unwrap();
    assert_eq!(
        replay_get.status(),
        401,
        "replayed GET peer auth nonce MUST be rejected with 401"
    );

    // Valid signed POST TxObsRequest succeeds ONCE, and exact replay returns 401!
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
    let ok_post = client
        .post(format!("{}/internal/v1/bft/tx-obs", nodes[0].peer_url))
        .json(&tx_req)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_post.status(), 200);
    let replay_post = client
        .post(format!("{}/internal/v1/bft/tx-obs", nodes[0].peer_url))
        .json(&tx_req)
        .send()
        .await
        .unwrap();
    assert_eq!(
        replay_post.status(),
        401,
        "replayed POST TxObsRequest nonce MUST be rejected with 401"
    );

    // --- 2. C2: Single-peer view-change bomb (`u64::MAX`) rejected, and 1 peer cannot bump view while leader is live! ---
    let bomb_vc = nodes[1].engine.build_view_change(u64::MAX).unwrap();
    let bomb_resp = client
        .post(format!("{}/internal/v1/bft/view-change", nodes[0].peer_url))
        .json(&bomb_vc)
        .send()
        .await
        .unwrap();
    assert!(
        !bomb_resp.status().is_success(),
        "unbounded u64::MAX view-change bomb MUST be rejected"
    );

    let single_vc = nodes[1].engine.build_view_change(1).unwrap();
    let single_resp: ViewChangeResponse = client
        .post(format!("{}/internal/v1/bft/view-change", nodes[0].peer_url))
        .json(&single_vc)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        single_resp.current_view, 0,
        "1 single peer MUST NOT advance view while leader is alive and quorum < M"
    );
    assert!(!single_resp.accepted);

    // --- 3. C3: Distributed Melt Anti-Zombie Timeout Recovery (`ProposeAntiZombieSweep` -> 3-of-4 sweep -> `RefundMeltBatch`) ---
    let mq: MintQuote = client
        .post(format!("{}/v1/mint/quote/xsl", nodes[0].public_url))
        .json(&MintQuoteRequest {
            amount_grains: 120_000,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (_v, dep_hash) = parse_bech32m_for_network(&mq.address, Network::Devnet).unwrap();
    rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 120_000)]);
    rpc.mine_empty_blocks(3);
    assert_eq!(drive_deposits_as_leader(&nodes).await.quotes_confirmed, 1);

    let secret0: Hash32 = [0xD1; 32];
    let note_id0 = compute_note_id(&secret0);
    let mint_resp: MintResponse = client
        .post(format!("{}/v1/mint/xsl", nodes[0].public_url))
        .json(&MintRequest {
            quote_id: mq.quote_id.clone(),
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 120_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: note_id0,
                recovery_hint: None,
            }],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let rx_hash: Hash32 = [0x88; 32];
    let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let melt_q: MeltQuote = client
        .post(format!("{}/v1/melt/quote/xsl", nodes[0].public_url))
        .json(&MeltQuoteRequest {
            address: rx_addr,
            amount_grains: 60_000,
            speed: MeltSpeed::Batched,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let cm0 = compute_commitment(&fed_id, 0, 120_000, &BEARER_LOCK_HASH, &note_id0).unwrap();
    let nf0 = compute_nullifier(&fed_id, 0, &cm0, &secret0);
    let cm_chg = compute_commitment(
        &fed_id,
        0,
        55_000,
        &BEARER_LOCK_HASH,
        &compute_note_id(&[0xD2; 32]),
    )
    .unwrap();
    let bind = compute_melt_bind_digest_with_refund(
        "req_az_melt",
        &melt_q.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        60_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
        None,
    );
    let mproof = TestDigestStarkVerifier::make_test_proof(&SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf0],
        out_commitments: vec![cm_chg],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 65_000,
        fee: 0,
        bind_digest: bind,
    });
    let _mresp: MeltResponse = client
        .post(format!("{}/v1/melt/xsl", nodes[0].public_url))
        .json(&MeltRequest {
            request_id: "req_az_melt".into(),
            quote_id: melt_q.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf0],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bind,
            stark_proof_b64: BASE64_STD.encode(mproof),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Propose & broadcast melt batch -> then verify H2 (Byzantine forged-log peer fallback) on
    // pure BFT-committed epochs BEFORE advancing consensus clock out-of-band for C3 timeout test!
    let rep1 = drive_melts_as_leader(&nodes).await;
    assert_eq!(rep1.batches_proposed, 1);
    assert_eq!(rep1.batches_broadcast, 1);

    // --- 4. H2: Byzantine peer returning 100 forged log entries MUST NOT break `sync_from_peers()`! ---
    let bad_log_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let bad_log_url = format!("http://{}", bad_log_listener.local_addr().unwrap());
    let (bad_tx, bad_rx) = watch::channel(false);
    let forged_entries: Vec<BftLogEntry> = (1..=100u64)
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
        .collect();
    let forged_arc = Arc::new(forged_entries);
    let bad_router = Router::new().route(
        "/internal/v1/bft/log",
        get(move || {
            let data = Arc::clone(&forged_arc);
            async move { Json((*data).clone()) }
        }),
    );
    tokio::spawn(async move {
        let _ = serve_listener(bad_log_listener, bad_router, bad_rx).await;
    });

    // Create a fresh lagging guardian-4 replica pointed at [forged peer (100 entries), honest g1, honest g2].
    let fresh_db = dir.path().join("lagging_g4.redb");
    let (desc4, q4, vk4) =
        build_single_guardian_setup(Network::Devnet, 3, &bundles, &secrets[3]).unwrap();
    let mut cfg4 = FederationConfig::default_for_network(Network::Devnet, 3, desc4, 1_800_000_000);
    cfg4.fees.swap_fee_grains = 1;
    cfg4.fees.min_melt_fee_reserve_grains = 5_000;
    let lag_engine = Arc::new(
        FederationEngine::new(
            cfg4,
            q4,
            vk4,
            FedStorage::open(&fresh_db).unwrap(),
            rpc.clone(),
            TestDigestStarkVerifier,
        )
        .unwrap(),
    );
    let mut mixed_peers = peer_url_map.clone();
    mixed_peers.insert(3, bad_log_url); // Replace peer 3 with Byzantine forged-log server!
    let lag_driver = DistributedBftDriver::new(
        Arc::clone(&lag_engine),
        mixed_peers,
        Some(Duration::from_secs(2)),
    )
    .unwrap();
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

    // `tick_distributed_melts` detects timeout -> ProposeAntiZombieSweep -> 3-of-4 partial SQIsign sweep -> submit!
    let rep_az = drive_melts_as_leader(&nodes).await;
    assert_eq!(rep_az.batches_invalidating, 1);
    assert_eq!(rep_az.batches_refunded, 0);

    // Mine anti-zombie sweep tx to Devnet standard confirmations (2 blocks) -> RefundMeltBatch!
    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(2);
    let rep_ref = drive_melts_as_leader(&nodes).await;
    assert_eq!(rep_ref.batches_refunded, 1);

    for node in &nodes {
        let mq_done = node.engine.get_melt_quote(&melt_q.quote_id).unwrap();
        assert_eq!(mq_done.state, MeltState::Refunded);
    }

    // --- 5. H3: Byzantine peer returning validly signed `confirmations = 0` DepositObservation MUST NOT block deposits! ---
    let mq_h3: MintQuote = client
        .post(format!("{}/v1/mint/quote/xsl", nodes[0].public_url))
        .json(&MintQuoteRequest {
            amount_grains: 75_000,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (_v, dep_h3) = parse_bech32m_for_network(&mq_h3.address, Network::Devnet).unwrap();
    let (dep_txid_h3, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_h3, 75_000)]);
    rpc.mine_empty_blocks(3);

    // Pick the expected leader for the next epoch as the honest driver, and replace a non-leader
    // peer with our Byzantine `confirmations = 0` peer so the 3 honest nodes form a 3-of-4 quorum!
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

    // Build a validly ML-DSA-65 signed DepositObservation from `h3_byz_gid` claiming `confirmations = 0`!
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

    let byz_dep_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let byz_dep_url = format!("http://{}", byz_dep_listener.local_addr().unwrap());
    let (byz_dep_tx, byz_dep_rx) = watch::channel(false);
    let byz_obs_vec = Arc::new(vec![zero_conf_obs]);
    let byz_dep_router = Router::new().route(
        "/internal/v1/bft/deposit-obs",
        get(move || {
            let v = Arc::clone(&byz_obs_vec);
            async move { Json((*v).clone()) }
        }),
    );
    tokio::spawn(async move {
        let _ = serve_listener(byz_dep_listener, byz_dep_router, byz_dep_rx).await;
    });

    // Driver using `h3_leader_idx` with `h3_byz_gid` pointed at the `confirmations = 0` Byzantine peer.
    let mut h3_peers = peer_url_map.clone();
    h3_peers.insert(h3_byz_gid, byz_dep_url);
    let h3_driver = DistributedBftDriver::new(
        Arc::clone(&nodes[h3_leader_idx].engine),
        h3_peers,
        Some(Duration::from_secs(2)),
    )
    .unwrap();
    let h3_rep = h3_driver.tick_distributed_deposits().await.unwrap();
    assert_eq!(
        h3_rep.quotes_confirmed, 1,
        "H3: Byzantine peer's validly signed confirmations=0 observation MUST be filtered out before grouping"
    );
    let _ = byz_dep_tx.send(true);
    // Catch up the node that was bypassed during H3 so all 4 nodes are at the exact same epoch_seq before M4.
    let _ = nodes[h3_byz_idx].driver.sync_from_peers().await.unwrap();

    // --- 6. M4: Blackholed peer (accepts TCP, sleeps forever) MUST NOT stall 3-of-4 quorum! ---
    let blackhole_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let blackhole_url = format!("http://{}", blackhole_listener.local_addr().unwrap());
    let blackhole_task = tokio::spawn(async move {
        while let Ok((_sock, _)) = blackhole_listener.accept().await {
            tokio::spawn(async move {
                // Hold connection open silently without replying.
                tokio::time::sleep(Duration::from_secs(30)).await;
                let _ = _sock;
            });
        }
    });

    // Pick a node that IS the expected leader for the next epoch so it fans out directly to the blackhole peer!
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
    // Give a long 8-second HTTP timeout; M4 early-break MUST complete well under 2 seconds!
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

    for node in &nodes {
        let _ = node.shutdown_tx.send(true);
    }
}

#[tokio::test]
async fn wave2_c3_c7_h4_h5_m1_distributed_http_regressions() {
    use axum::routing::post;
    use scruple_cash_core::compute_mint_quote_attestation_digest;
    use scruple_mint_api::FinalizeCommitQcRequest;
    use scruple_mint_fed::MeltPartialSig;

    let dir = tempfile::tempdir().unwrap();
    let db_paths: Vec<PathBuf> = (1..=4)
        .map(|i| dir.path().join(format!("w2_g{i}.redb")))
        .collect();
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let (nodes, _bundles, _secrets, peer_url_map) =
        spawn_four_server_cluster(rpc.clone(), &db_paths).await;
    let client = reqwest::Client::new();
    let fed_id = nodes[0].engine.federation_id();

    // --- 1. C7-driver: Distributed `POST /v1/mint/quote/xsl` immediately returns >= M valid guardian_sigs! ---
    let seq1_leader = nodes[0].engine.expected_leader(1, 0);
    let follower_idx = nodes
        .iter()
        .position(|n| n.guardian_id != seq1_leader)
        .unwrap();
    let mq: MintQuote = client
        .post(format!(
            "{}/v1/mint/quote/xsl",
            nodes[follower_idx].public_url
        ))
        .json(&MintQuoteRequest {
            amount_grains: 120_000,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        mq.guardian_sigs.len() >= 3,
        "C7: distributed POST /v1/mint/quote/xsl MUST immediately return >= M guardian_sigs, got {}",
        mq.guardian_sigs.len()
    );
    let mq_digest = compute_mint_quote_attestation_digest(
        &fed_id,
        &mq.quote_id,
        &mq.address,
        mq.amount_grains,
        mq.expiry_unix,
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

    // 2a. Validly peer-signed ForwardActionRequest for EnterMigrating WITHOUT valid GovernanceCert -> REJECTED!
    let unauth_mig = sign_forward(
        1,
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
    );
    let mig_resp = client
        .post(format!("{}/internal/v1/bft/forward", nodes[0].peer_url))
        .json(&unauth_mig)
        .send()
        .await
        .unwrap();
    assert!(
        !mig_resp.status().is_success(),
        "C3: forwarding EnterMigrating without valid GovernanceCert MUST be rejected"
    );

    // 2b. Validly peer-signed ForwardActionRequest for ResetCircuitBreaker WITHOUT valid GovernanceCert -> REJECTED!
    let unauth_rcb = sign_forward(
        1,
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
    );
    let rcb_resp = client
        .post(format!("{}/internal/v1/bft/forward", nodes[0].peer_url))
        .json(&unauth_rcb)
        .send()
        .await
        .unwrap();
    assert!(
        !rcb_resp.status().is_success(),
        "C3: forwarding ResetCircuitBreaker without valid GovernanceCert MUST be rejected"
    );

    // 2c. Validly peer-signed ForwardActionRequest for internal leader-only ConfirmDeposit -> REJECTED!
    let internal_dep = sign_forward(
        1,
        0x73,
        BftAction::ConfirmDeposit {
            quote_id: mq.quote_id.clone(),
            l1_txid: [0x55; 32],
            confirmed_grains: 120_000,
            confirmations: 6,
            credited_outpoints: vec![([0x55; 32], 0)],
            observations: vec![],
        },
    );
    let dep_fwd_resp = client
        .post(format!("{}/internal/v1/bft/forward", nodes[0].peer_url))
        .json(&internal_dep)
        .send()
        .await
        .unwrap();
    assert!(
        !dep_fwd_resp.status().is_success(),
        "C3: forwarding internal leader-only ConfirmDeposit MUST be rejected on /forward"
    );

    // --- 3. M1C: Unauthenticated `POST /internal/v1/bft/commit-qc` MUST return 401 Unauthorized! ---
    let unauth_cqc = client
        .post(format!("{}/internal/v1/bft/commit-qc", nodes[0].peer_url))
        .json(&FinalizeCommitQcRequest {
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
        })
        .send()
        .await
        .unwrap();
    assert_eq!(
        unauth_cqc.status(),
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
        .post(format!("{}/v1/melt/xsl", nodes[0].public_url))
        .json(&MeltRequest {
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
        })
        .send()
        .await
        .unwrap();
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
    //            in `collect_partial_sigs` before `abort_all()`, allowing the honest 3-of-4 quorum to succeed!
    let (_v, dep_hash) = parse_bech32m_for_network(&mq.address, Network::Devnet).unwrap();
    rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 120_000)]);
    rpc.mine_empty_blocks(3);
    assert_eq!(drive_deposits_as_leader(&nodes).await.quotes_confirmed, 1);

    let secret0: Hash32 = [0xE1; 32];
    let note_id0 = compute_note_id(&secret0);
    let mint_resp: MintResponse = client
        .post(format!("{}/v1/mint/xsl", nodes[0].public_url))
        .json(&MintRequest {
            quote_id: mq.quote_id.clone(),
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 120_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: note_id0,
                recovery_hint: None,
            }],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let rx_hash: Hash32 = [0x66; 32];
    let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let melt_q: MeltQuote = client
        .post(format!("{}/v1/melt/quote/xsl", nodes[0].public_url))
        .json(&MeltQuoteRequest {
            address: rx_addr,
            amount_grains: 60_000,
            speed: MeltSpeed::Batched,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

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
    let bind = compute_melt_bind_digest_with_refund(
        "req_h4_melt",
        &melt_q.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        60_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
        None,
    );
    let mproof = TestDigestStarkVerifier::make_test_proof(&SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf0],
        out_commitments: vec![cm_chg],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 65_000,
        fee: 0,
        bind_digest: bind,
    });
    let _mresp: MeltResponse = client
        .post(format!("{}/v1/melt/xsl", nodes[0].public_url))
        .json(&MeltRequest {
            request_id: "req_h4_melt".into(),
            quote_id: melt_q.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf0],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bind,
            stark_proof_b64: BASE64_STD.encode(mproof),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // First propose the melt batch on the current leader (Phase A).
    let prop_leader_idx = current_leader_idx(&nodes).await;
    let rep_prop = nodes[prop_leader_idx]
        .driver
        .tick_distributed_melts()
        .await
        .unwrap();
    assert_eq!(rep_prop.batches_proposed, 1);

    // Sync all nodes so the Phase B leader sees the `Broadcasting` batch.
    let b_leader_idx = current_leader_idx(&nodes).await;
    let active_batches = nodes[b_leader_idx]
        .engine
        .list_active_melt_batches()
        .unwrap();
    assert_eq!(active_batches.len(), 1);
    let batch_id = active_batches[0].batch_id.clone();
    let batch_txid = active_batches[0].l1_txid;

    // Spin up a FAST (< 1ms) Byzantine peer replacing 1 non-leader guardian on `/internal/v1/bft/melt-sig`
    // that returns a validly ML-DSA-65-signed `MeltPartialSig` with EMPTY `sigs: vec![]`!
    let byz_idx = nodes
        .iter()
        .position(|n| n.guardian_id != nodes[b_leader_idx].guardian_id)
        .unwrap();
    let byz_gid = nodes[byz_idx].guardian_id;
    let mut bad_partial = MeltPartialSig {
        federation_id: fed_id,
        batch_id: batch_id.clone(),
        l1_txid: batch_txid,
        guardian_id: byz_gid,
        sigs: vec![], // EMPTY SQIsign sigs!
        mldsa_sig: Vec::new(),
    };
    bad_partial.mldsa_sig = nodes[byz_idx]
        .engine
        .quorum()
        .sign_local_digest(&bad_partial.digest())
        .unwrap()
        .signature;
    let bad_partial_arc = Arc::new(bad_partial);

    let byz_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let byz_url = format!("http://{}", byz_listener.local_addr().unwrap());
    let (byz_tx, byz_rx) = watch::channel(false);
    // Proxy all OTHER peer routes to the real `byz_idx`? No, the 3 honest nodes form a 3-of-4
    // quorum without `byz_idx`, so the Byzantine peer only needs to serve fast poisoned `/melt-sig`!
    let byz_router = Router::new().route(
        "/internal/v1/bft/melt-sig",
        post(move || {
            let p = Arc::clone(&bad_partial_arc);
            async move { Json((*p).clone()) }
        }),
    );
    tokio::spawn(async move {
        let _ = serve_listener(byz_listener, byz_router, byz_rx).await;
    });

    let mut h4_peers = peer_url_map.clone();
    h4_peers.insert(byz_gid, byz_url);
    let h4_driver = DistributedBftDriver::new(
        Arc::clone(&nodes[b_leader_idx].engine),
        h4_peers,
        Some(Duration::from_secs(2)),
    )
    .unwrap();
    let h4_rep = h4_driver.tick_distributed_melts().await.unwrap();
    assert_eq!(
        h4_rep.batches_broadcast, 1,
        "H4: fast Byzantine empty-SQIsign MeltPartialSig MUST be rejected before abort_all() so honest 3-of-4 quorum broadcasts!"
    );
    let _ = byz_tx.send(true);

    for node in &nodes {
        let _ = node.shutdown_tx.send(true);
    }
}

#[tokio::test]
async fn distributed_fast_conf_reorg_http_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let db_paths: Vec<PathBuf> = (1..=4)
        .map(|i| tmp.path().join(format!("fast_reorg_g{i}.redb")))
        .collect();
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);

    // Build a 4-server HTTP cluster with `fast_confirmations = Some(2)` (< `standard_confirmations = 6`).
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
    let mut nodes = Vec::with_capacity(4);
    for idx in 0..4usize {
        let gid = (idx + 1) as u8;
        let (descriptors, quorum, vault_keys) =
            build_single_guardian_setup(network, 3, &bundles, &secrets[idx]).unwrap();
        let mut cfg = FederationConfig::default_for_network(network, 3, descriptors, 1_800_000_000);
        cfg.l1_policy.fast_confirmations = Some(2);
        cfg.l1_policy.standard_confirmations = 6;
        cfg.l1_policy.fast_mint_max_grains = 100_000;
        let storage = FedStorage::open(&db_paths[idx]).unwrap();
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
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let pub_router = build_router(state);
        let peer_router = build_peer_router(Arc::clone(&driver));
        let pub_l = public_listeners.remove(0);
        let peer_l = peer_listeners.remove(0);
        let rx1 = shutdown_rx.clone();
        tokio::spawn(async move {
            let _ = serve_listener(pub_l, pub_router, rx1).await;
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

    let client = reqwest::Client::new();
    let fast_confs = nodes[0]
        .engine
        .config()
        .l1_policy
        .fast_confirmations
        .expect("fast confirmations enabled");
    assert!(fast_confs < nodes[0].engine.config().l1_policy.standard_confirmations);

    // 1. Unauthenticated GET /internal/v1/bft/fast-reorg-observations MUST return 401.
    let unauth = client
        .get(format!(
            "{}/internal/v1/bft/fast-reorg-observations",
            nodes[0].peer_url
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // 2. Create fast-confirmed mint quote, pay with `fast_confs` confirmations, and mint eCash.
    let fast_amt = 40_000u64.min(nodes[0].engine.config().l1_policy.fast_mint_max_grains);
    let mq: MintQuote = client
        .post(format!("{}/v1/mint/quote/xsl", nodes[1].public_url))
        .json(&MintQuoteRequest {
            amount_grains: fast_amt,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (_, dep_hash) = parse_bech32m_for_network(&mq.address, Network::Devnet).unwrap();
    rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, fast_amt)]);
    if fast_confs > 1 {
        rpc.mine_empty_blocks(fast_confs - 1);
    }

    let rep = drive_deposits_as_leader(&nodes).await;
    assert_eq!(rep.quotes_confirmed, 1);

    let note_id = compute_note_id(&[0x7A; 32]);
    let mint_resp: MintResponse = client
        .post(format!("{}/v1/mint/xsl", nodes[2].public_url))
        .json(&MintRequest {
            quote_id: mq.quote_id.clone(),
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: fast_amt,
                lock_hash: BEARER_LOCK_HASH,
                note_id,
                recovery_hint: None,
            }],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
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

    for node in &nodes {
        let _ = node.shutdown_tx.send(true);
    }
}

#[tokio::test]
async fn distributed_l1_sync_leader_does_not_starve_confirmations_or_deposits_behind_clock() {
    // 1. Spawn a 4-guardian cluster starting at deterministic genesis (`epoch_timestamp == 0`).
    let dir = tempfile::tempdir().unwrap();
    let db_paths: Vec<PathBuf> = (1..=4)
        .map(|i| dir.path().join(format!("g{i}.redb")))
        .collect();
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let (nodes, _bundles, _secrets, _peer_url_map) =
        spawn_four_server_cluster_with_initial_ts(rpc.clone(), &db_paths, 0).await;
    let client = reqwest::Client::new();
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

    // Wait 2s so wall clock is strictly ahead of `epoch_timestamp` (`0 < lag < 30s`), reproducing
    // the exact production condition where unconditional `AdvanceClock`-first ordering would
    // commit a clock epoch and rotate BFT leadership on every single tick, starving deposits and
    // melt confirmations indefinitely.
    tokio::time::sleep(Duration::from_secs(2)).await;

    // Create & pay a mint quote on L1 with standard confirmations.
    let mq: MintQuote = client
        .post(format!("{}/v1/mint/quote/xsl", nodes[0].public_url))
        .json(&MintQuoteRequest {
            amount_grains: 200_000,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (_, dep_hash) = parse_bech32m_for_network(&mq.address, Network::Devnet).unwrap();
    rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 200_000)]);
    rpc.mine_empty_blocks(2);

    // Single leader sync pass MUST confirm the deposit immediately instead of spending its turn
    // on AdvanceClock!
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
    let mint_resp: MintResponse = client
        .post(format!("{}/v1/mint/xsl", nodes[1].public_url))
        .json(&MintRequest {
            quote_id: mq.quote_id.clone(),
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 200_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: note_id0,
                recovery_hint: None,
            }],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let rx_hash: Hash32 = [0x55; 32];
    let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let melt_quote: MeltQuote = client
        .post(format!("{}/v1/melt/quote/xsl", nodes[2].public_url))
        .json(&MeltQuoteRequest {
            address: rx_addr,
            amount_grains: 100_000,
            speed: MeltSpeed::Batched,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let cm0 = compute_commitment(&fed_id, 0, 200_000, &BEARER_LOCK_HASH, &note_id0).unwrap();
    let nf0 = compute_nullifier(&fed_id, 0, &cm0, &secret0);
    let secret_chg: Hash32 = [0xE2; 32];
    let cm_chg = compute_commitment(
        &fed_id,
        0,
        95_000,
        &BEARER_LOCK_HASH,
        &compute_note_id(&secret_chg),
    )
    .unwrap();
    let melt_bind = compute_melt_bind_digest_with_refund(
        "req_starve_melt_1",
        &melt_quote.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        100_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
        None,
    );
    let melt_proof = TestDigestStarkVerifier::make_test_proof(&SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf0],
        out_commitments: vec![cm_chg],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 105_000,
        fee: 0,
        bind_digest: melt_bind,
    });
    let melt_resp: MeltResponse = client
        .post(format!("{}/v1/melt/xsl", nodes[3].public_url))
        .json(&MeltRequest {
            request_id: "req_starve_melt_1".into(),
            quote_id: melt_quote.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf0],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: melt_bind,
            stark_proof_b64: BASE64_STD.encode(melt_proof),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(melt_resp.state, MeltState::Pending);

    // Propose the melt batch once (enters `Broadcasting` and rotates BFT leadership).
    let leader_idx = current_leader_idx(&nodes).await;
    let prop_rep = nodes[leader_idx]
        .driver
        .tick_distributed_melts()
        .await
        .unwrap();
    assert_eq!(prop_rep.batches_proposed, 1);
    assert_eq!(prop_rep.batches_broadcast, 0);

    // Next leader's L1 sync pass MUST sign, submit to L1, and MarkMeltBroadcast immediately.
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

    // Mine L1 confirmations for the broadcast melt tx.
    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(2);

    // Next leader's L1 sync pass MUST confirm the melt on that single tick!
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

    // All 4 guardians must now report the melt as CONFIRMED with >= standard confirmations.
    for n in &nodes {
        let _ = n.driver.sync_from_peers().await;
        let q: MeltQuote = client
            .get(format!(
                "{}/v1/melt/quote/xsl/{}",
                n.public_url, melt_quote.quote_id
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(q.state, MeltState::Confirmed);
        assert!(q.confirmations >= 2);
    }

    // Idle tick (no pending deposits or melts) MUST fall back to AdvanceClock as heartbeat.
    let leader_idx = current_leader_idx(&nodes).await;
    let idle_tick = nodes[leader_idx]
        .driver
        .tick_distributed_l1_sync_leader(DEFAULT_CLOCK_MAX_LAG_SECS)
        .await;
    assert!(
        idle_tick
            .clock_advanced_to
            .is_some_and(|ts| ts > bootstrapped_ts),
        "idle leader sync tick must advance consensus clock, got {idle_tick:?}"
    );

    // 2. Stale-clock interleaving: when clock lag exceeds `clock_max_lag_secs`, two consecutive
    //    leader sync passes MUST interleave BOTH a clock advance AND a pending L1 deposit
    //    confirmation so neither starves the other.
    let mq2: MintQuote = client
        .post(format!("{}/v1/mint/quote/xsl", nodes[0].public_url))
        .json(&MintQuoteRequest {
            amount_grains: 150_000,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (_, dep_hash2) = parse_bech32m_for_network(&mq2.address, Network::Devnet).unwrap();
    rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash2, 150_000)]);
    rpc.mine_empty_blocks(2);

    tokio::time::sleep(Duration::from_secs(2)).await;

    let mut saw_clock = false;
    let mut saw_deposit = false;
    for _ in 0..2 {
        let idx = current_leader_idx(&nodes).await;
        let rep = nodes[idx].driver.tick_distributed_l1_sync_leader(1).await;
        if rep.clock_advanced_to.is_some() {
            saw_clock = true;
        }
        if rep.deposits_confirmed > 0 {
            saw_deposit = true;
        }
    }
    assert!(
        saw_clock && saw_deposit,
        "stale clock must interleave with L1 work (saw_clock={saw_clock}, saw_deposit={saw_deposit})"
    );

    for node in &nodes {
        let _ = node.shutdown_tx.send(true);
    }
}

#[tokio::test]
async fn pentest_distributed_deposit_backlog_and_overpayment_crediting() {
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let tmp1 = tempfile::tempdir().unwrap();
    let db_paths1: Vec<PathBuf> = (0..4)
        .map(|i| tmp1.path().join(format!("g{i}.redb")))
        .collect();
    let (nodes, _, _, _) = spawn_four_server_cluster(rpc.clone(), &db_paths1).await;
    let client = reqwest::Client::new();

    // Bootstrap consensus clock.
    let idx0 = current_leader_idx(&nodes).await;
    let _ = nodes[idx0].driver.tick_distributed_clock().await.unwrap();

    // 1. Create a 12-quote backlog (within the test cluster's 15 Hot HD slots):
    //    fund 10 of them on L1 and leave 2 unpaid, verifying batched L1 scanning, deterministic
    //    `max_obs` bounding (`collect_local_deposit_observations_bounded`), and peer deposit-obs
    //    fan-out confirm deposits cleanly without stalling.
    let mut quotes: Vec<MintQuote> = Vec::with_capacity(12);
    for _ in 0..12 {
        let mq: MintQuote = client
            .post(format!("{}/v1/mint/quote/xsl", nodes[0].public_url))
            .json(&MintQuoteRequest {
                amount_grains: 100_000,
            })
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        quotes.push(mq);
    }
    let mut outputs = Vec::new();
    for mq in &quotes[..10] {
        let (_, addr_hash) = parse_bech32m_for_network(&mq.address, Network::Devnet).unwrap();
        outputs.push(Output::new_v2(addr_hash, 100_000));
    }
    rpc.credit_confirmed_outputs(outputs);
    rpc.mine_empty_blocks(3);

    // Verify bounded observation collection deterministically caps at `max_obs` without redb writes.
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

    // Confirm 4 deposits via distributed BFT `tick_distributed_deposits`.
    let mut total_confirmed = 0usize;
    for _ in 0..4 {
        let lidx = current_leader_idx(&nodes).await;
        let rep = nodes[lidx]
            .driver
            .tick_distributed_deposits()
            .await
            .unwrap();
        total_confirmed += rep.quotes_confirmed;
    }
    assert_eq!(
        total_confirmed, 4,
        "distributed deposit consensus must confirm 1 deposit per leader turn without stalling"
    );

    for node in &nodes {
        let _ = node.shutdown_tx.send(true);
    }

    // 2. Overpayment / additional-deposit crediting (#4) in distributed BFT mode:
    let rpc2 = MockScrupleL1Rpc::new(Network::Devnet);
    let tmp2 = tempfile::tempdir().unwrap();
    let db_paths2: Vec<PathBuf> = (0..4)
        .map(|i| tmp2.path().join(format!("g{i}.redb")))
        .collect();
    let (nodes2, _, _, _) = spawn_four_server_cluster(rpc2.clone(), &db_paths2).await;
    let l0 = current_leader_idx(&nodes2).await;
    let _ = nodes2[l0].driver.tick_distributed_clock().await.unwrap();

    let mq_ov: MintQuote = client
        .post(format!("{}/v1/mint/quote/xsl", nodes2[0].public_url))
        .json(&MintQuoteRequest {
            amount_grains: 1_000_000,
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (_, ov_hash) = parse_bech32m_for_network(&mq_ov.address, Network::Devnet).unwrap();

    // Deposit #1: 1,000,000 grains -> Paid with credited_grains == 1,000,000.
    rpc2.credit_confirmed_outputs(vec![Output::new_v2(ov_hash, 1_000_000)]);
    rpc2.mine_empty_blocks(3);
    let l1 = current_leader_idx(&nodes2).await;
    let rep1 = nodes2[l1].driver.tick_distributed_deposits().await.unwrap();
    assert_eq!(rep1.quotes_confirmed, 1);
    let q_after1: MintQuote = client
        .get(format!(
            "{}/v1/mint/quote/xsl/{}",
            nodes2[0].public_url, mq_ov.quote_id
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q_after1.state, MintQuoteState::Paid);
    assert_eq!(q_after1.credited_grains, 1_000_000);

    // Deposit #2 (while still PAID): another 1,000,000 grains -> tops up in-place to 2,000,000!
    rpc2.credit_confirmed_outputs(vec![Output::new_v2(ov_hash, 1_000_000)]);
    rpc2.mine_empty_blocks(3);
    let l2 = current_leader_idx(&nodes2).await;
    let rep2 = nodes2[l2].driver.tick_distributed_deposits().await.unwrap();
    assert_eq!(rep2.quotes_confirmed, 1);
    let q_after2: MintQuote = client
        .get(format!(
            "{}/v1/mint/quote/xsl/{}",
            nodes2[0].public_url, mq_ov.quote_id
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q_after2.state, MintQuoteState::Paid);
    assert_eq!(
        q_after2.credited_grains, 2_000_000,
        "#4: second confirmed deposit while PAID must top up credited_grains to 2,000,000"
    );

    // Mint the full 2,000,000 grains -> parent quote transitions to ISSUED.
    let mint1_resp: MintResponse = client
        .post(format!("{}/v1/mint/xsl", nodes2[1].public_url))
        .json(&MintRequest {
            quote_id: mq_ov.quote_id.clone(),
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 2_000_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: compute_note_id(&[0xAB; 32]),
                recovery_hint: None,
            }],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mint1_resp.leaf_indices.len(), 1);

    // Deposit #3 (AFTER parent quote is ISSUED!): another 1,000,000 grains -> creates deterministic
    // supplemental PAID quote with M-of-N guardian_sigs, surfaced in `additional_quote_ids`!
    rpc2.credit_confirmed_outputs(vec![Output::new_v2(ov_hash, 1_000_000)]);
    rpc2.mine_empty_blocks(3);
    let l3 = current_leader_idx(&nodes2).await;
    let rep3 = nodes2[l3].driver.tick_distributed_deposits().await.unwrap();
    assert_eq!(rep3.quotes_confirmed, 1);

    let q_after3: MintQuote = client
        .get(format!(
            "{}/v1/mint/quote/xsl/{}",
            nodes2[0].public_url, mq_ov.quote_id
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(q_after3.state, MintQuoteState::Issued);
    assert_eq!(
        q_after3.additional_quote_ids.len(),
        1,
        "#4: extra deposit after ISSUED must surface supplemental quote in additional_quote_ids"
    );
    let sup_qid = &q_after3.additional_quote_ids[0];
    let sup_q: MintQuote = client
        .get(format!(
            "{}/v1/mint/quote/xsl/{sup_qid}",
            nodes2[0].public_url
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sup_q.state, MintQuoteState::Paid);
    assert_eq!(sup_q.credited_grains, 1_000_000);
    assert!(
        sup_q.guardian_sigs.len() >= 3,
        "supplemental quote must carry >= M (3) ML-DSA-65 guardian_sigs"
    );
    nodes2[0].engine.verify_mint_quote_sigs(&sup_q).unwrap();

    // Mint the supplemental quote end-to-end -> total minted = 3,000,000, zero stranded funds!
    let mint2_resp: MintResponse = client
        .post(format!("{}/v1/mint/xsl", nodes2[2].public_url))
        .json(&MintRequest {
            quote_id: sup_qid.clone(),
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 1_000_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: compute_note_id(&[0xCD; 32]),
                recovery_hint: None,
            }],
        })
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mint2_resp.leaf_indices.len(), 1);

    for node in &nodes2 {
        let _ = node.shutdown_tx.send(true);
    }
}

/// Verify Phase-2/3 hash-only proposal omission (followers resolve cached Phase-1 proposals
/// without re-sending STARK proofs) AND verify HTTP 404 cache-miss fallback!
#[tokio::test]
async fn distributed_bft_hash_only_phases_and_cache_miss_fallback() {
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let tmp = tempfile::tempdir().unwrap();
    let db_paths: Vec<PathBuf> = (0..4)
        .map(|i| tmp.path().join(format!("g{i}.redb")))
        .collect();
    let (nodes, _, _, _) = spawn_four_server_cluster(rpc, &db_paths).await;
    let client = reqwest::Client::new();

    // 1. Run a real distributed HTTP mint-quote commit -> exercises the compact Phase-2/3
    //    `proposal: None` path end-to-end across all 4 servers!
    let mq_resp = client
        .post(format!("{}/v1/mint/quote/xsl", nodes[1].public_url))
        .json(&MintQuoteRequest {
            amount_grains: 75_000,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(mq_resp.status(), reqwest::StatusCode::OK);
    let mq: MintQuote = mq_resp.json().await.unwrap();
    assert_eq!(mq.amount_grains, 75_000);
    assert!(mq.guardian_sigs.len() >= 3);

    // Confirm the committed proposal was cached on followers and compact b64 encoding shrinks
    // peer log payloads well below legacy JSON byte-array sizes.
    let log_entries = nodes[0].engine.bft_log_from(1, 10).unwrap();
    assert_eq!(log_entries.len(), 1);
    let serialized = serde_json::to_vec(&log_entries[0]).unwrap();
    assert!(
        serialized.len() < 80_000,
        "compact base64 BftLogEntry for 3-of-4 MintQuote should be well under 80 KB, got {}",
        serialized.len()
    );

    // 2. Directly send a PreCommitRequest with `proposal: None` for an UNKNOWN proposal hash
    //    to a peer's `/internal/v1/bft/pre-commit` -> MUST return HTTP 404 so the leader knows
    //    to resend the full proposal!
    let unknown_pqc = scruple_mint_fed::PrepareQc {
        federation_id: nodes[0].engine.federation_id(),
        epoch_seq: 999,
        view: 0,
        proposal_hash: [0xEE; 32],
        action_digest: [0xDD; 32],
        votes: Vec::new(),
    };
    let miss_resp = client
        .post(format!("{}/internal/v1/bft/pre-commit", nodes[2].peer_url))
        .json(&scruple_mint_fed::PreCommitRequest {
            proposal: None,
            prepare_qc: unknown_pqc,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(
        miss_resp.status(),
        reqwest::StatusCode::NOT_FOUND,
        "cache miss on hash-only PreCommitRequest must return 404 to trigger leader resend"
    );

    for node in &nodes {
        let _ = node.shutdown_tx.send(true);
    }
}
