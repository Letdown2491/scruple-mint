mod common;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use scruple_cash_core::{
    compute_htlc_sha256_digest, compute_note_id, format_address_bech32m, CompactNote,
    CustodyConfig, CustodyMode, FederationInfo, FederationStatus, FeePolicy, GuardianDescriptor,
    HtlcSha256Lock, L1Policy, LockDescriptor, MeltSpeed, MeltState, MintLimits, MintQuoteState,
    MintResponse, MonotonicCounterTracker, Network, SwapResponse, TokenV1, TreesInfo,
    ADDR_VERSION_SQISIGN_L1, DUST_FLOOR, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256, LOCK_TAG_P2PK,
    MAX_STARK_PROOF_BYTES, SUITE_PQ_STARK_BLAKE3, TOKEN_VERSION_V1,
};
use scruple_cash_wallet::{
    cross_fed_htlc_swap, epoch_attestation_digest, verify_htlc_locktime_margin,
    verify_merkle_root_response, verify_mint_response, verify_quorum_epoch_attestation,
    verify_swap_response, HtlcPreimageStatus, PendingMintQuoteRecord, PreparedReceiveStore,
    SentTokenState, UnlockRequiredReason, Wallet, WalletError, MAX_PREPARED_RECEIVE_SECRETS,
    MIN_HTLC_LOCKTIME_MARGIN_SECS, PREPARED_RECEIVE_STATE_FILE,
};
use scruple_mint_fed::{GuardianBftKeypair, ScrupleCashZkVerifier, ScrupleL1Rpc};

use common::{
    confirm_deposit, fault_interceptor, fund_wallet, respond_json, spawn_live_federation,
    spawn_live_federation_with_cfg, spawn_single_proxy_fed, ProxyFault, ProxyOverride,
};

#[tokio::test]
async fn full_e2e_live_http_real_stark_mint_send_receive_melt_confirm_restore() {
    let fed = spawn_live_federation(Network::Devnet, 10).await;
    let fed_id = fed.engine.federation_id();

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let restore_dir = tempfile::tempdir().unwrap();

    // 1. Initialize Alice's encrypted wallet & join federation (verifies 3-of-4 ML-DSA-65 root attestation!).
    let (mut alice, alice_mnemonic) = Wallet::init(
        alice_dir.path(),
        Network::Devnet,
        Some("alice-pass".into()),
        Some(500_000),
    )
    .unwrap();
    let info = alice
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    assert_eq!(info.federation_id, fed_id);

    // 2. Mint 200,000 grains for Alice via L1 deposit + confirmation.
    fund_wallet(&fed, &mut alice, 200_000).await;
    assert_eq!(alice.balance_for_federation(&fed_id), 200_000);

    // 3. Alice sends 50,000 grains via REAL STARK `/v1/swap` -> `scashA...` bearer note + 149,999 change!
    let send_res = alice.send(&fed_id, 50_000, "espresso").await.unwrap();
    assert!(send_res.token.starts_with("scashA"));
    assert_eq!(send_res.fee_grains, 1);
    assert_eq!(send_res.change_grains, 149_999);
    assert_eq!(alice.balance_for_federation(&fed_id), 149_999);

    // Verify scashA... token checksum & compact decoding.
    let decoded = TokenV1::decode_string(&send_res.token).unwrap();
    assert_eq!(decoded.memo, "espresso");
    assert_eq!(decoded.notes.len(), 1);
    assert_eq!(decoded.notes[0].amount, 50_000);

    // 4. Bob explicitly joins the federation (C8: no silent auto-join) and receives via
    //    MANDATORY swap-on-receipt (real STARK `/v1/swap` into Bob's HD secret)!
    let (mut bob, _bob_mnemonic) =
        Wallet::init(bob_dir.path(), Network::Devnet, None, None).unwrap();
    bob.join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    let (bob_note, _rx_swap) = bob.receive(&send_res.token).await.unwrap();
    assert_eq!(bob_note.amount, 49_999); // 50,000 - 1 grain swap fee
    assert_eq!(bob.balance_for_federation(&fed_id), 49_999);
    assert!(bob_note.hd_counter.is_some());

    // Replaying the same `scashA...` token to the SAME wallet returns idempotent success
    // without changing balance, while replaying to a DIFFERENT wallet MUST fail (double-spend!).
    let (bob_replay, _) = bob.receive(&send_res.token).await.unwrap();
    assert_eq!(bob_replay.id, bob_note.id);
    assert_eq!(bob.balance_for_federation(&fed_id), 49_999);
    let charlie_dir = tempfile::tempdir().unwrap();
    let (mut charlie, _) = Wallet::init(charlie_dir.path(), Network::Devnet, None, None).unwrap();
    charlie
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    assert!(charlie.receive(&send_res.token).await.is_err());

    // 5. Alice melts 50,000 grains directly to a Scruple Devnet Bech32m L1 address (`dxsl1p...`)!
    //    (fee_reserve = 5,000 => melt_amount = 55,000 => held change = 149,999 - 55,000 = 94,999 grains)
    let l1_dest_hash = [0x77u8; 32];
    let l1_dest_addr =
        format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &l1_dest_hash);
    let melt_sub = alice
        .melt(&fed_id, &l1_dest_addr, 50_000, MeltSpeed::Batched, false)
        .await
        .unwrap();
    assert_eq!(melt_sub.response.state, MeltState::Pending);
    assert_eq!(melt_sub.change_grains, 94_999);
    // Input note is PendingMelt and held change is NOT yet spendable until L1 confirms!
    assert_eq!(alice.balance_for_federation(&fed_id), 0);

    // Broadcast batched L1 melt tx -> mine standard confirmations -> tick_l1_sync finalizes CONFIRMED!
    let batch_report = fed.engine.tick_melt_batch().unwrap();
    assert_eq!(batch_report.melts_broadcast, 1);
    fed.rpc.mine_mempool_block();
    fed.rpc.mine_empty_blocks(2);
    let sync_report = fed.engine.tick_l1_sync().unwrap();
    assert_eq!(sync_report.batches_confirmed, 1);

    // Verify L1 recipient UTXO confirmed on Scruple L1 with exact 50,000 grains!
    let l1_utxos = fed.rpc.utxos(&[l1_dest_hash]).unwrap();
    assert_eq!(l1_utxos.len(), 1);
    assert_eq!(l1_utxos[0].utxo.output.amount, 50_000);

    // Alice polls melt -> change note (94,999 grains) activated and spendable!
    let confirmed_q = alice
        .poll_melt(&fed_id, &melt_sub.quote.quote_id)
        .await
        .unwrap();
    assert_eq!(confirmed_q.state, MeltState::Confirmed);
    assert_eq!(alice.balance_for_federation(&fed_id), 94_999);

    // 6. BIP-39 Deterministic Restore into a fresh wallet directory (padded/shuffled `/v1/restore`
    //    & `/v1/checkstate`, monotonic HD counter MUST NOT reset to 0!).
    let (restored_alice, summaries) = Wallet::restore_from_mnemonic(
        restore_dir.path(),
        Network::Devnet,
        &alice_mnemonic,
        None,
        std::slice::from_ref(&fed.base_url),
        Some(32),
    )
    .await
    .unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].unspent_notes_restored, 1);
    assert_eq!(summaries[0].restored_balance_grains, 94_999);
    assert_eq!(restored_alice.balance_for_federation(&fed_id), 94_999);

    // Counter 0 = mint, counter 1 = send change, counter 2 = melt change -> max discovered = 2.
    // Next counter MUST be >= 2 + 1 + 16 = 19 (NEVER reset to 0!).
    let expected_min_counter = 2 + 1 + MonotonicCounterTracker::RESTORE_SAFETY_MARGIN;
    assert_eq!(
        restored_alice.data().counters.peek(&fed_id, 0),
        expected_min_counter
    );
}

#[tokio::test]
async fn failover_soft_cap_network_guard_and_attestation_verification() {
    let fed = spawn_live_federation(Network::Devnet, 40).await;
    let fed_id = fed.engine.federation_id();

    // 1. Network mismatch rejected on join (Testnet wallet joining Devnet federation).
    let wrong_net_dir = tempfile::tempdir().unwrap();
    let (mut testnet_wallet, _) =
        Wallet::init(wrong_net_dir.path(), Network::Testnet, None, None).unwrap();
    let net_err = testnet_wallet
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap_err();
    assert!(matches!(net_err, WalletError::NetworkMismatch { .. }));

    // 2. Multi-guardian failover: dead URL first, live URL second -> succeeds seamlessly!
    let w_dir = tempfile::tempdir().unwrap();
    let (mut wallet, _) = Wallet::init(w_dir.path(), Network::Devnet, None, Some(100_000)).unwrap();
    let failover_urls = vec!["http://127.0.0.1:1".to_string(), fed.base_url.clone()];
    let info = wallet
        .join_federation(&failover_urls, Some(100_000))
        .await
        .unwrap();
    assert_eq!(info.federation_id, fed_id);

    // 3. Soft balance cap enforcement!
    let cap_err = wallet.mint_quote(&fed_id, 150_000).await.unwrap_err();
    assert!(matches!(
        cap_err,
        WalletError::SoftBalanceCapExceeded { .. }
    ));
    let ok_quote = wallet.mint_quote(&fed_id, 50_000).await.unwrap();
    assert_eq!(ok_quote.amount_grains, 50_000);

    // 4. Melt client-side guards: cross-network address & below DUST_FLOOR rejected immediately!
    let mainnet_addr =
        format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &[0x11; 32]);
    assert!(wallet
        .melt(&fed_id, &mainnet_addr, 10_000, MeltSpeed::Batched, false)
        .await
        .is_err());
    let dev_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x11; 32]);
    assert!(wallet
        .melt(&fed_id, &dev_addr, 4_999, MeltSpeed::Batched, false)
        .await
        .is_err());

    // 5. Forged / tampered ML-DSA-65 root attestation rejected!
    let mut root = fed.engine.merkle_root(0).unwrap();
    verify_merkle_root_response(&info, &root).unwrap();
    root.anchor_root[0] ^= 0x01;
    assert!(matches!(
        verify_merkle_root_response(&info, &root),
        Err(WalletError::InvalidAttestation(_))
    ));
}

#[tokio::test]
async fn cross_federation_post_quantum_htlc_atomic_swap_live_http() {
    let fed_a = spawn_live_federation(Network::Devnet, 90).await;
    let fed_b = spawn_live_federation(Network::Devnet, 140).await;
    let fed_a_id = fed_a.engine.federation_id();
    let fed_b_id = fed_b.engine.federation_id();
    assert_ne!(fed_a_id, fed_b_id);

    let alice_dir = tempfile::tempdir().unwrap();
    let router_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();

    let (mut alice, _) = Wallet::init(alice_dir.path(), Network::Devnet, None, None).unwrap();
    let (mut router, _) = Wallet::init(router_dir.path(), Network::Devnet, None, None).unwrap();
    let (mut bob, _) = Wallet::init(bob_dir.path(), Network::Devnet, None, None).unwrap();

    alice
        .join_federation(std::slice::from_ref(&fed_a.base_url), None)
        .await
        .unwrap();
    router
        .join_federation(std::slice::from_ref(&fed_a.base_url), None)
        .await
        .unwrap();
    router
        .join_federation(std::slice::from_ref(&fed_b.base_url), None)
        .await
        .unwrap();
    bob.join_federation(std::slice::from_ref(&fed_b.base_url), None)
        .await
        .unwrap();

    // Fund Alice on Federation A (100,000 grains) and Liquidity Router on Federation B (100,000 grains).
    fund_wallet(&fed_a, &mut alice, 100_000).await;
    fund_wallet(&fed_b, &mut router, 100_000).await;

    // Execute full 100% post-quantum BLAKE3 + SQIsign + STARK cross-federation HTLC swap!
    let res = cross_fed_htlc_swap(
        &mut alice,
        &mut router,
        &mut bob,
        &fed_a_id,
        &fed_b_id,
        20_000, // Bob invoice amount on Fed B
        500,    // Routing fee on Fed A
        600,    // Fed A locktime offset (s)
        180,    // Fed B locktime offset (s)
    )
    .await
    .unwrap();

    assert_eq!(res.bob_received_grains, 19_999); // 20,000 - 1 grain Fed B swap fee
    assert_eq!(res.router_claimed_grains, 20_499); // 20,500 - 1 grain Fed A swap fee
    assert_eq!(bob.balance_for_federation(&fed_b_id), 19_999);
    assert_eq!(router.balance_for_federation(&fed_a_id), 20_499);
    assert_eq!(router.balance_for_federation(&fed_b_id), 79_999); // 100,000 - 20,000 - 1
    assert_eq!(alice.balance_for_federation(&fed_a_id), 79_499); // 100,000 - 20,500 - 1
}

#[tokio::test]
async fn wallet_refuses_to_join_or_trust_unsafe_bft_quorum_federations() {
    use std::io::{Read, Write};

    for (threshold, total) in [(3u8, 5u8), (1u8, 5u8), (2u8, 4u8), (2u8, 3u8), (4u8, 7u8)] {
        let listener = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let mut descriptors = Vec::new();
        let mut signers = Vec::new();
        for i in 0..total {
            let kp = GuardianBftKeypair::from_seed(i, &[200u8.wrapping_add(i); 32]);
            descriptors.push(GuardianDescriptor {
                guardian_id: i,
                name: format!("malicious-g{i}"),
                url: base_url.clone(),
                mldsa65_pk: kp.public_key.to_vec(),
                cold_master_pk: [i + 1; 83],
                hot_master_pk: [i + 2; 83],
            });
            signers.push(kp);
        }

        let malicious_info = FederationInfo {
            federation_id: [0xAB; 32],
            network: Network::Devnet,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            status: FederationStatus::Active,
            migration_target_fed_id: None,
            migration_deadline_unix: None,
            custody: CustodyConfig {
                mode: CustodyMode::FederatedXsl2Tiered,
                threshold,
                guardians_total: total,
                guardians: descriptors,
                cold_vault_addrs: vec![],
                hot_pool_addrs: vec![],
                hot_pool_cap_grains: 50_000_000_000,
                hot_hourly_rate_limit_grains: 5_000_000_000,
                hot_daily_rate_limit_grains: 25_000_000_000,
                hot_refill_threshold_grains: 10_000_000_000,
            },
            trees: TreesInfo {
                active_tree_id: 0,
                retired_trees: vec![],
            },
            fees: FeePolicy {
                swap_fee_grains: 1,
                min_melt_fee_reserve_grains: 5_000,
            },
            limits: MintLimits {
                min_mint_grains: DUST_FLOOR,
                max_mint_grains: 100_000_000_000,
                min_melt_grains: DUST_FLOOR,
                max_melt_grains: 50_000_000_000,
                max_stark_proof_bytes: MAX_STARK_PROOF_BYTES,
                max_total_deposits_grains: None,
            },
            l1_policy: L1Policy {
                standard_confirmations: 2,
                fast_confirmations: None,
                fast_mint_max_grains: 0,
                melt_batch_interval_secs: 120,
                melt_timeout_secs: 86_400,
                late_deposit_monitor_secs: 2_592_000,
            },
            epoch_id: 0,
            epoch_timestamp: 1_800_000_000,
            bft_epoch_seq: None,
            supported_lock_tags: vec![],
            htlc_preimage_disclosure: false,
        };

        // 1. Direct attestation verifier MUST refuse unsafe quorum even with `threshold` genuine ML-DSA-65 sigs!
        let digest = epoch_attestation_digest(
            &malicious_info.federation_id,
            0,
            1_800_000_000,
            0,
            0,
            &[0x11; 32],
        );
        let sigs: Vec<_> = signers
            .iter()
            .take(threshold as usize)
            .map(|kp| kp.sign(&digest).unwrap())
            .collect();
        let att_err = verify_quorum_epoch_attestation(
            &malicious_info,
            0,
            1_800_000_000,
            0,
            0,
            &[0x11; 32],
            &sigs,
        )
        .unwrap_err();
        assert!(
            matches!(att_err, WalletError::InvalidAttestation(_)),
            "expected InvalidAttestation for {threshold}-of-{total}, got {att_err:?}"
        );

        // 2. Serve malicious `/v1/info` over live HTTP and assert `Wallet::join_federation` refuses!
        let body = serde_json::to_string(&malicious_info).unwrap();
        let server_task = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let wdir = tempfile::tempdir().unwrap();
        let (mut wallet, _) = Wallet::init(wdir.path(), Network::Devnet, None, None).unwrap();
        let join_err = wallet
            .join_federation(std::slice::from_ref(&base_url), None)
            .await
            .unwrap_err();
        assert!(
            matches!(join_err, WalletError::InvalidFederation(_)),
            "expected InvalidFederation when joining malicious {threshold}-of-{total}, got {join_err:?}"
        );
        assert!(
            join_err.to_string().contains("unsafe BFT quorum"),
            "unexpected join error message: {join_err}"
        );
        let _ = server_task.join();
    }
}

#[tokio::test]
async fn adversarial_wal_issued_mint_path_b_refund_restore_and_checked_leaves() {
    let fed = spawn_live_federation(Network::Devnet, 99).await;
    let fed_id = fed.engine.federation_id();

    // 1. C3: Checked leaf_indices lengths reject malformed/truncated guardian responses without panicking.
    let info = fed.engine.info().unwrap();
    let bad_mint_resp = MintResponse {
        quote_id: "mq_bad".into(),
        tree_id: 0,
        leaf_indices: vec![], // shorter than expected 1!
        new_root: [0x11; 32],
        epoch_id: 1,
        epoch_timestamp: info.epoch_timestamp,
        guardian_sigs: vec![],
    };
    let mint_err = verify_mint_response(&info, &bad_mint_resp, 1).unwrap_err();
    assert!(
        matches!(mint_err, WalletError::InvalidResponse(_)),
        "expected InvalidResponse for mismatched MintResponse leaf_indices, got {mint_err:?}"
    );
    let bad_swap_resp = SwapResponse {
        request_id: "req_bad".into(),
        out_tree_id: 0,
        leaf_indices: vec![0], // shorter than expected 2!
        new_root: [0x22; 32],
        epoch_id: 1,
        epoch_timestamp: info.epoch_timestamp,
        guardian_sigs: vec![],
    };
    let swap_err = verify_swap_response(&info, &bad_swap_resp, 2, "req_bad", 0).unwrap_err();
    assert!(
        matches!(swap_err, WalletError::InvalidResponse(_)),
        "expected InvalidResponse for mismatched SwapResponse leaf_indices, got {swap_err:?}"
    );

    // 2. H3: HTLC locktime margin guard rejects expired and tight (< 300s) locktimes.
    assert!(verify_htlc_locktime_margin(
        1_800_000_000,
        1_800_000_000,
        3_600,
        MIN_HTLC_LOCKTIME_MARGIN_SECS
    )
    .is_err());
    assert!(verify_htlc_locktime_margin(
        1_800_003_800,
        1_800_000_000,
        3_600,
        MIN_HTLC_LOCKTIME_MARGIN_SECS
    )
    .is_err());
    assert!(verify_htlc_locktime_margin(
        1_800_003_900,
        1_800_000_000,
        3_600,
        MIN_HTLC_LOCKTIME_MARGIN_SECS
    )
    .is_ok());

    // 3. C4: Issued mint quote recovery via `recover_pending()` after simulated dropped HTTP response.
    let alice_dir = tempfile::tempdir().unwrap();
    let (mut alice, alice_mnemonic) = Wallet::init(
        alice_dir.path(),
        Network::Devnet,
        Some("strong-argon2-passphrase".into()),
        None,
    )
    .unwrap();
    alice
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();

    let quote = alice.mint_quote(&fed_id, 200_000).await.unwrap();
    confirm_deposit(&fed.rpc, &fed.engine, &quote.address, 200_000);

    let (minted, _mint_resp) = alice.mint(&fed_id, &quote.quote_id).await.unwrap();
    assert_eq!(minted.amount, 200_000);
    let allocated_counter = minted.hd_counter.expect("minted note has hd_counter");
    let minted_tree_id = minted.tree_id;
    let mut issued_quote = quote.clone();
    issued_quote.state = MintQuoteState::Issued;

    // Simulate process crash after server persisted MintResponse (`Issued`) but before wallet saved the note.
    alice.data_mut().notes.clear();
    alice.data_mut().pending_mint_quotes.insert(
        quote.quote_id.clone(),
        PendingMintQuoteRecord {
            fed_id,
            quote: issued_quote,
            allocated_counter: Some((minted_tree_id, allocated_counter)),
            claim_key_index: None,
        },
    );
    assert_eq!(alice.balance_for_federation(&fed_id), 0);

    let rec = alice.recover_pending().await.unwrap();
    assert_eq!(rec.recovered_mints.len(), 1);
    assert_eq!(alice.balance_for_federation(&fed_id), 200_000);
    assert!(alice.data().pending_mint_quotes.is_empty());

    // 4. C1: Send works cleanly with WAL persistence (no leftover pending_sends) + valid token.
    let send_res = alice.send(&fed_id, 30_000, "wal-send").await.unwrap();
    assert_eq!(send_res.fee_grains, 1);
    assert_eq!(send_res.change_grains, 169_999); // 200_000 - 30_000 - 1 swap fee
    assert!(alice.data().pending_sends.is_empty());
    assert_eq!(alice.balance_for_federation(&fed_id), 169_999);
    assert!(TokenV1::decode_string(&send_res.token).is_ok());

    // 5. C2: Path-B melt with `use_refund_note = true` -> timeout -> anti-zombie -> Path-B Refunded
    //    -> full 24-word BIP-39 restore recovers BOTH Path-B refund note AND change note!
    let l1_dest = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0xAB; 32]);
    let melt_res = alice
        .melt(&fed_id, &l1_dest, 50_000, MeltSpeed::Batched, true)
        .await
        .unwrap();
    assert_eq!(melt_res.quote.amount_grains, 50_000);
    assert_eq!(melt_res.quote.fee_reserve_grains, 5_000);
    assert_eq!(melt_res.change_grains, 114_999); // 169_999 - 55_000

    // Broadcast batch, then evict from mempool and exceed `melt_timeout_secs` (86_400s).
    let batch_rep = fed.engine.tick_melt_batch().unwrap();
    let batch_txid = batch_rep
        .l1_txid
        .expect("melt batch should broadcast an L1 tx");
    assert!(fed.rpc.evict_from_mempool(&batch_txid));

    let now = fed.engine.info().unwrap().epoch_timestamp;
    fed.engine
        .set_consensus_timestamp_for_test(now + 90_000)
        .unwrap();

    // First L1 sync triggers mandatory anti-zombie self-spend invalidation.
    let inv_rep = fed.engine.tick_l1_sync().unwrap();
    assert_eq!(inv_rep.batches_invalidating, 1);
    assert_eq!(inv_rep.batches_refunded, 0);

    // Mine anti-zombie tx to Devnet standard confirmations (2 blocks) -> Path-B Refunded!
    fed.rpc.mine_mempool_block();
    fed.rpc.mine_empty_blocks(1);
    let ref_rep = fed.engine.tick_l1_sync().unwrap();
    assert_eq!(ref_rep.batches_refunded, 1);

    let polled = alice
        .poll_melt(&fed_id, &melt_res.quote.quote_id)
        .await
        .unwrap();
    assert_eq!(polled.state, MeltState::Refunded);
    // Alice's live wallet has both change (114_999) + Path-B refund (55_000) = 169_999!
    assert_eq!(alice.balance_for_federation(&fed_id), 169_999);

    // Now wipe everything and restore Alice purely from her 24-word BIP-39 mnemonic!
    let restored_dir = tempfile::tempdir().unwrap();
    let (restored, summaries) = Wallet::restore_from_mnemonic(
        restored_dir.path(),
        Network::Devnet,
        &alice_mnemonic,
        None,
        std::slice::from_ref(&fed.base_url),
        Some(64),
    )
    .await
    .unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(
        summaries[0].unspent_notes_restored, 2,
        "expected both change + Path-B refund note recovered, got {:?}",
        summaries[0]
    );
    assert_eq!(
        restored.balance_for_federation(&fed_id),
        169_999,
        "BIP-39 restore MUST recover full change (114_999) + Path-B refund (55_000) via refund_recovery_hint!"
    );
}

#[tokio::test]
async fn live_http_sha256_htlc_capability_gate_claim_and_refund() {
    let preimage: [u8; 32] =
        hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .unwrap()
            .try_into()
            .unwrap();
    let payment_hash = compute_htlc_sha256_digest(&preimage);

    // 1. Default federation (`enable_sha256_htlc = false` for safe rolling upgrades) advertises
    //    [1, 2] only; wallet MUST refuse both `htlc_create_sha256_note` and direct
    //    `send_with_lock(HtlcSha256)` without spending funds or leaving pending sends behind!
    let fed_disabled = spawn_live_federation(Network::Devnet, 91).await;
    let disabled_id = fed_disabled.fed_id;

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let (mut alice, _) = Wallet::init(alice_dir.path(), Network::Devnet, None, None).unwrap();
    let (mut bob, _) = Wallet::init(bob_dir.path(), Network::Devnet, None, None).unwrap();
    let bob_pk = bob.sqisign_pubkey();

    let info_dis = alice
        .join_federation(std::slice::from_ref(&fed_disabled.base_url), None)
        .await
        .unwrap();
    assert_eq!(
        info_dis.supported_lock_tags,
        vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC]
    );
    assert!(!info_dis.supports_lock_tag(LOCK_TAG_HTLC_SHA256));
    fund_wallet(&fed_disabled, &mut alice, 100_000).await;

    let err_disabled = alice
        .htlc_create_sha256_note(
            &disabled_id,
            50_000,
            payment_hash,
            bob_pk,
            600,
            "ln-refused",
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_disabled, WalletError::Htlc(ref m) if m.contains("0x03")),
        "expected Htlc capability-gate error, got {err_disabled:?}"
    );
    let direct_lock = LockDescriptor::HtlcSha256(HtlcSha256Lock {
        htlc_digest: payment_hash,
        receiver_pk: bob_pk,
        locktime: info_dis.epoch_timestamp + 600,
        refund_pk: alice.sqisign_pubkey(),
    });
    let err_direct = alice
        .send_with_lock(&disabled_id, 50_000, "direct-0x03", Some(direct_lock))
        .await
        .unwrap_err();
    assert!(matches!(err_direct, WalletError::Htlc(_)));
    assert_eq!(alice.balance_for_federation(&disabled_id), 100_000);
    assert!(alice.data().pending_sends.is_empty());

    // 2. Opt-in federation (`enable_sha256_htlc = true`) advertises [1, 2, 3].
    let fed = spawn_live_federation_with_cfg(Network::Devnet, 92, |cfg| {
        cfg.enable_sha256_htlc = true;
    })
    .await;
    let fed_id = fed.fed_id;
    let info_en = alice
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    assert_eq!(
        info_en.supported_lock_tags,
        vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256]
    );
    assert!(info_en.supports_lock_tag(LOCK_TAG_HTLC_SHA256));
    bob.join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    fund_wallet(&fed, &mut alice, 200_000).await;

    // 3. Full 0x03 lock -> guard checks -> claim with SHA-256 preimage!
    let (send_claim, lock_claim) = alice
        .htlc_create_sha256_note(&fed_id, 60_000, payment_hash, bob_pk, 600, "ln-claim")
        .await
        .unwrap();
    assert_eq!(lock_claim.htlc_digest, payment_hash);
    assert_eq!(lock_claim.receiver_pk, bob_pk);
    assert_eq!(lock_claim.refund_pk, alice.sqisign_pubkey());
    let decoded = TokenV1::decode_string(&send_claim.token).unwrap();
    let raw_desc = decoded.notes[0].lock_desc.as_deref().unwrap();
    assert_eq!(raw_desc.len(), 207);
    assert_eq!(raw_desc[0], LOCK_TAG_HTLC_SHA256);
    assert_eq!(
        LockDescriptor::from_bytes(raw_desc).unwrap(),
        LockDescriptor::HtlcSha256(lock_claim)
    );

    // Plain receive() and wrong preimage MUST be rejected.
    assert!(matches!(
        bob.receive(&send_claim.token).await,
        Err(WalletError::Htlc(_))
    ));
    assert!(matches!(
        bob.htlc_claim(&send_claim.token, [0x00u8; 32]).await,
        Err(WalletError::Htlc(_))
    ));

    // Before Bob claims, Alice sees `Unspent` via both raw token and outbox `sent_id`.
    assert_eq!(
        alice.htlc_check_preimage(&send_claim.token).await.unwrap(),
        HtlcPreimageStatus::Unspent
    );
    assert_eq!(
        alice
            .htlc_check_sent_preimage(&send_claim.sent_id)
            .await
            .unwrap(),
        HtlcPreimageStatus::Unspent
    );

    // Valid SHA-256 preimage claim succeeds!
    let (bob_note, _) = bob.htlc_claim(&send_claim.token, preimage).await.unwrap();
    assert_eq!(bob_note.amount, 59_999);
    assert_eq!(bob.balance_for_federation(&fed_id), 59_999);

    // After Bob claims, Alice non-interactively learns & verifies the exact 32-byte preimage!
    assert_eq!(
        alice.htlc_check_preimage(&send_claim.token).await.unwrap(),
        HtlcPreimageStatus::Claimed { preimage }
    );
    assert_eq!(
        alice
            .htlc_check_sent_preimage(&send_claim.sent_id)
            .await
            .unwrap(),
        HtlcPreimageStatus::Claimed { preimage }
    );

    // Non-HTLC (bearer) tokens are rejected by `htlc_check_preimage`.
    let bearer_send = alice.send(&fed_id, 10_000, "bearer-check").await.unwrap();
    assert!(matches!(
        alice.htlc_check_preimage(&bearer_send.token).await,
        Err(WalletError::InvalidArgument(_))
    ));

    // 4. Full 0x03 lock -> outbox guard -> refund after consensus clock passes locktime!
    let (send_refund, lock_refund) = alice
        .htlc_create_sha256_note(&fed_id, 40_000, payment_hash, bob_pk, 60, "ln-refund")
        .await
        .unwrap();
    let outbox_rec = alice
        .sent_tokens(Some(&fed_id))
        .into_iter()
        .find(|s| s.token == send_refund.token)
        .expect("0x03 sent token tracked in outbox")
        .clone();
    assert!(outbox_rec.has_lock_descriptor);
    assert_eq!(outbox_rec.state, SentTokenState::Unclaimed);

    // Bearer reclaim_sent_token MUST refuse locked 0x03 token, and early refund MUST fail.
    assert!(alice.reclaim_sent_token(&outbox_rec.id).await.is_err());
    assert!(matches!(
        alice.htlc_refund(&send_refund.token).await,
        Err(WalletError::Htlc(_))
    ));

    // Advance consensus timestamp past locktime -> Bob cannot claim, Alice refunds cleanly!
    fed.engine
        .set_consensus_timestamp_for_test(lock_refund.locktime + 5)
        .unwrap();
    assert!(matches!(
        bob.htlc_claim(&send_refund.token, preimage).await,
        Err(WalletError::Htlc(_))
    ));
    let (refunded_note, _) = alice.htlc_refund(&send_refund.token).await.unwrap();
    assert_eq!(refunded_note.amount, 39_999);
    let updated_outbox = alice
        .sent_tokens(Some(&fed_id))
        .into_iter()
        .find(|s| s.id == outbox_rec.id)
        .unwrap();
    assert_eq!(updated_outbox.state, SentTokenState::ReclaimedBySelf);
    // Refunded HTLC reports SpentWithoutPreimage (no preimage disclosed on refund).
    assert_eq!(
        alice.htlc_check_preimage(&send_refund.token).await.unwrap(),
        HtlcPreimageStatus::SpentWithoutPreimage
    );
}

#[tokio::test]
async fn sip0003_subseed_isolation_concurrent_wallets_and_two_pass_restore() {
    let fed = spawn_live_federation(Network::Devnet, 95).await;
    let fed_id = fed.engine.federation_id();

    let primary_dir = tempfile::tempdir().unwrap();
    let sub1_dir = tempfile::tempdir().unwrap();
    let sub2_dir = tempfile::tempdir().unwrap();

    // 1. Primary human wallet provisions two isolated SIP-0003 sub-seed wallets (slots 1 & 2).
    let (mut primary, master_mnemonic) = Wallet::init(
        primary_dir.path(),
        Network::Devnet,
        Some("primary-pass".into()),
        Some(1_000_000),
    )
    .unwrap();
    let (idx1, sub1_token) = primary
        .provision_next_sub_seed(Some("agent-1".into()))
        .unwrap();
    let (idx2, sub2_token) = primary
        .provision_next_sub_seed(Some("device-2".into()))
        .unwrap();
    assert_eq!(idx1, 1);
    assert_eq!(idx2, 2);

    let mut sub1 = Wallet::from_sub_seed(
        sub1_dir.path(),
        Network::Devnet,
        sub1_token.as_str(),
        Some("sub1-pass".into()),
        Some(500_000),
    )
    .unwrap();
    let mut sub2 = Wallet::from_sub_seed(
        sub2_dir.path(),
        Network::Devnet,
        sub2_token.as_str(),
        None,
        Some(500_000),
    )
    .unwrap();

    // All three join the exact same federation concurrently.
    for w in [&mut primary, &mut sub1, &mut sub2] {
        w.join_federation(std::slice::from_ref(&fed.base_url), None)
            .await
            .unwrap();
    }

    // 2. Equal-amount mints starting at counter=0 across Primary, Slot 1, and Slot 2 MUST NOT
    //    collide on commitments, nullifiers, or recovery hint_tags!
    fund_wallet(&fed, &mut primary, 100_000).await;
    fund_wallet(&fed, &mut sub1, 100_000).await;
    fund_wallet(&fed, &mut sub2, 100_000).await;

    // 3. Equal-amount sends starting at send_counter=0 across all three wallets MUST NOT collide!
    //    - Primary sends 20,000 (kept unclaimed in outbox -> change 79,999).
    //    - Slot 1 sends 20,000 (kept unclaimed in outbox -> change 79,999).
    //    - Slot 2 sends 20,000 to Slot 1, which receives via mandatory swap-on-receipt (+19,999 -> 99,998).
    let primary_send = primary
        .send(&fed_id, 20_000, "primary-unclaimed")
        .await
        .unwrap();
    let sub1_send = sub1.send(&fed_id, 20_000, "sub1-unclaimed").await.unwrap();
    let sub2_send = sub2.send(&fed_id, 20_000, "sub2-to-sub1").await.unwrap();
    assert_ne!(primary_send.token, sub1_send.token);
    assert_ne!(sub1_send.token, sub2_send.token);

    let (rx_note, _) = sub1.receive(&sub2_send.token).await.unwrap();
    assert_eq!(rx_note.amount, 19_999);

    assert_eq!(primary.balance_for_federation(&fed_id), 79_999);
    assert_eq!(sub1.balance_for_federation(&fed_id), 99_998);
    assert_eq!(sub2.balance_for_federation(&fed_id), 79_999);

    // 4a. Restore Slot 1 purely from `xslsubA...` token: recovers BOTH unspent notes (99,998)
    //     AND its unclaimed outgoing sent token (20,000) via two-pass `/v1/restore`!
    let restore_sub1_token_dir = tempfile::tempdir().unwrap();
    let (mut restored_sub1_tok, sub1_tok_summaries) = Wallet::restore_from_sub_seed(
        restore_sub1_token_dir.path(),
        Network::Devnet,
        sub1_token.as_str(),
        None,
        std::slice::from_ref(&fed.base_url),
        Some(32),
    )
    .await
    .unwrap();
    assert!(restored_sub1_tok.is_sub_seed());
    assert_eq!(restored_sub1_tok.subseed_index(), Some(1));
    assert_eq!(restored_sub1_tok.mnemonic_opt(), None);
    assert_eq!(sub1_tok_summaries.len(), 1);
    assert_eq!(sub1_tok_summaries[0].restored_balance_grains, 99_998);
    assert_eq!(sub1_tok_summaries[0].unspent_notes_restored, 2);
    assert_eq!(sub1_tok_summaries[0].unclaimed_sent_tokens_restored, 1);
    assert_eq!(sub1_tok_summaries[0].unclaimed_sent_grains, 20_000);
    assert_eq!(restored_sub1_tok.balance_for_federation(&fed_id), 99_998);

    // Restored sub-seed wallet can immediately reclaim its own unclaimed outgoing sent token!
    let unclaimed_id = restored_sub1_tok
        .sent_tokens(Some(&fed_id))
        .first()
        .expect("restored unclaimed sent token")
        .id
        .clone();
    let (reclaimed, _) = restored_sub1_tok
        .reclaim_sent_token(&unclaimed_id)
        .await
        .unwrap();
    assert_eq!(reclaimed.amount, 19_999);
    assert_eq!(
        restored_sub1_tok.balance_for_federation(&fed_id),
        99_998 + 19_999
    );

    // 4b. Restore Slot 1 via SIP-0003 §3.5 targeted recovery from 24-word mnemonic + slot 1:
    //     recovers the updated balance (119,997) and NEVER persists the master 24-word mnemonic!
    let restore_sub1_mnem_dir = tempfile::tempdir().unwrap();
    let (restored_sub1_mnem, sub1_mnem_summaries) = Wallet::restore_sub_seed_from_mnemonic(
        restore_sub1_mnem_dir.path(),
        Network::Devnet,
        &master_mnemonic,
        1,
        None,
        std::slice::from_ref(&fed.base_url),
        Some(32),
    )
    .await
    .unwrap();
    assert!(restored_sub1_mnem.is_sub_seed());
    assert_eq!(restored_sub1_mnem.subseed_index(), Some(1));
    assert_eq!(restored_sub1_mnem.mnemonic_opt(), None);
    assert_eq!(
        sub1_mnem_summaries[0].restored_balance_grains,
        99_998 + 19_999
    );
    assert_eq!(sub1_mnem_summaries[0].unclaimed_sent_tokens_restored, 0);
    let restored_disk =
        std::fs::read_to_string(restore_sub1_mnem_dir.path().join("wallet.json")).unwrap();
    assert!(!restored_disk.contains(&master_mnemonic));
    assert!(!restored_disk.contains("\"mnemonic\""));

    // 4c. Restore Primary purely from 24-word mnemonic: recovers ONLY Primary's own unspent note
    //     (79,999) + Primary's own unclaimed sent token (20,000), completely disjoint from slots 1 & 2!
    let restore_primary_dir = tempfile::tempdir().unwrap();
    let (mut restored_primary, primary_summaries) = Wallet::restore_from_mnemonic(
        restore_primary_dir.path(),
        Network::Devnet,
        &master_mnemonic,
        None,
        std::slice::from_ref(&fed.base_url),
        Some(32),
    )
    .await
    .unwrap();
    assert!(!restored_primary.is_sub_seed());
    assert_eq!(primary_summaries[0].restored_balance_grains, 79_999);
    assert_eq!(primary_summaries[0].unclaimed_sent_tokens_restored, 1);
    assert_eq!(primary_summaries[0].unclaimed_sent_grains, 20_000);
    // Restored primary MUST refuse sequential sub-seed provisioning until the user confirms where
    // to start (avoiding silently colliding with live slots 1 & 2 on other devices).
    assert!(!restored_primary.is_subseed_allocation_confirmed());
    assert!(restored_primary.provision_next_sub_seed(None).is_err());
    assert_eq!(restored_primary.confirm_next_subseed_index(3).unwrap(), 3);
    assert!(restored_primary.is_subseed_allocation_confirmed());
    let (idx3, _tok3) = restored_primary
        .provision_next_sub_seed(Some("new-device".into()))
        .unwrap();
    assert_eq!(idx3, 3);
}

#[tokio::test]
async fn sip0002_prepared_receive_secrets_primary_and_subseed_full_e2e_and_invariants() {
    let fault: Arc<Mutex<Option<ProxyFault>>> = Arc::new(Mutex::new(None));
    let fed = spawn_single_proxy_fed(
        Network::Devnet,
        99,
        ScrupleCashZkVerifier,
        fault_interceptor(Arc::clone(&fault)),
    )
    .await;
    let fed_id = fed.fed_id;

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let bob_prep_dir = tempfile::tempdir().unwrap();
    let sub_dir = tempfile::tempdir().unwrap();
    let sub_prep_dir = tempfile::tempdir().unwrap();

    // 1. Alice (sender) + Bob (primary mnemonic wallet) + Bob-Sub1 (SIP-0003 sub-seed wallet).
    let (mut alice, _) =
        Wallet::init(alice_dir.path(), Network::Devnet, None, Some(2_000_000)).unwrap();
    alice
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    fund_wallet(&fed, &mut alice, 500_000).await;

    let (mut bob, bob_mnemonic) = Wallet::init(
        bob_dir.path(),
        Network::Devnet,
        Some("bob-bio".into()),
        Some(120_000),
    )
    .unwrap();
    let (_, bob_sub1_token) = bob.provision_next_sub_seed(Some("agent".into())).unwrap();
    bob.join_federation(std::slice::from_ref(&fed.base_url), Some(120_000))
        .await
        .unwrap();

    let mut sub1 = Wallet::from_sub_seed(
        sub_dir.path(),
        Network::Devnet,
        bob_sub1_token.as_str(),
        None,
        Some(500_000),
    )
    .unwrap();
    sub1.join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();

    // 2. Bound enforcement & refill without gap explosion:
    assert!(matches!(
        bob.prepare_receive_secrets(&fed_id, 0),
        Err(WalletError::InvalidArgument(_))
    ));
    assert!(matches!(
        bob.prepare_receive_secrets(&fed_id, (MAX_PREPARED_RECEIVE_SECRETS + 1) as u32),
        Err(WalletError::InvalidArgument(_))
    ));
    assert!(matches!(
        bob.prepare_receive_secrets(&[0xEE; 32], 2),
        Err(WalletError::UnknownFederation(_))
    ));

    let bundle_a = bob.prepare_receive_secrets(&fed_id, 2).unwrap();
    let bundle_b = bob.prepare_receive_secrets(&fed_id, 2).unwrap();
    assert_eq!(bundle_a.secrets.len(), 2);
    assert_eq!(
        bundle_a
            .secrets
            .iter()
            .map(|s| s.counter)
            .collect::<Vec<_>>(),
        vec![0, 1]
    );
    assert_eq!(bundle_a.secrets, bundle_b.secrets);
    // Repeated prepare MUST NOT advance `next_counter` past 2!
    assert_eq!(bob.data().counters.peek(&fed_id, 0), 2);

    // 3. Seedless bearer receive on Bob's locked PreparedReceiveStore (zero seed/mnemonic!).
    let mut bob_store = PreparedReceiveStore::open_or_create(
        bob_prep_dir.path(),
        Network::Devnet,
        Some("non-biometric-keystore".into()),
    )
    .unwrap();
    assert_eq!(bob_store.store_bundle(bundle_a.clone()).unwrap(), 2);
    assert_eq!(bob_store.available_secret_count(&fed_id, Some(0)), 2);

    // Soft-cap enforcement in PreparedReceiveStore (`150_000 - 1 > cap 120_000` rejected BEFORE burning secret!).
    let big_send = alice.send(&fed_id, 150_000, "too-big").await.unwrap();
    assert!(matches!(
        bob_store.receive(&big_send.token).await,
        Err(WalletError::SoftBalanceCapExceeded { .. })
    ));
    assert_eq!(bob_store.available_secret_count(&fed_id, Some(0)), 2);

    // 4. WAL crash / post-commit HTTP drop recovery:
    //    Proxy drops TCP AFTER federation commits `/v1/swap`; recover_pending() retries bit-for-bit
    //    idempotently without consuming Bob's 2nd prepared secret!
    let send1 = alice.send(&fed_id, 40_000, "coffee-1").await.unwrap();
    *fault.lock().unwrap() = Some(ProxyFault::DropAfterCommit("/v1/swap".into()));
    assert!(bob_store.receive(&send1.token).await.is_err());
    // Secret 0 is bound in WAL; secret 1 remains untouched!
    assert_eq!(bob_store.available_secret_count(&fed_id, Some(0)), 1);

    let rec_summary = bob_store.recover_pending().await.unwrap();
    assert!(rec_summary.errors.is_empty());
    assert_eq!(rec_summary.recovered_receipts.len(), 1);
    let receipt1 = rec_summary.recovered_receipts[0].clone();
    assert_eq!(receipt1.counter, 0);
    assert_eq!(receipt1.note.amount, 39_999);
    // Secret 1 STILL untouched (zero extra secret burned on retry)!
    assert_eq!(bob_store.available_secret_count(&fed_id, Some(0)), 1);

    // Idempotent replay of the exact same token returns the cached receipt without burning secret 1!
    let replay1 = bob_store.receive(&send1.token).await.unwrap();
    assert_eq!(replay1.id, receipt1.id);
    assert_eq!(bob_store.available_secret_count(&fed_id, Some(0)), 1);

    // Re-storing the old bundle MUST NEVER re-add already-consumed counter 0!
    assert_eq!(bob_store.store_bundle(bundle_a).unwrap(), 0);
    assert_eq!(bob_store.available_secret_count(&fed_id, Some(0)), 1);

    // 5. Verified import security checks on unlock:
    //    5a. Wrong-seed wallet (Alice) MUST reject Bob's receipt.
    assert!(matches!(
        alice.import_prepared_receive(&receipt1).await,
        Err(WalletError::InvalidArgument(_))
    ));
    //    5b. Tampered Merkle anchor root MUST be rejected (unattested root / path mismatch).
    let mut bad_path_receipt = receipt1.clone();
    bad_path_receipt.note.cached_anchor_root = Some([0xFF; 32]);
    assert!(matches!(
        bob.import_prepared_receive(&bad_path_receipt).await,
        Err(WalletError::InvalidSubtree(_))
    ));
    //    5c. Tampered secret MUST be rejected.
    let mut bad_secret_receipt = receipt1.clone();
    bad_secret_receipt.note.secret = [0xAA; 32];
    assert!(matches!(
        bob.import_prepared_receive(&bad_secret_receipt).await,
        Err(WalletError::InvalidArgument(_))
    ));
    //    5d. Forged unattested epoch fields on receipt MUST NOT poison full wallet's monotonic floor!
    let mut spoofed_epoch_receipt = receipt1.clone();
    spoofed_epoch_receipt.updated_attested_epoch_id = u64::MAX;
    spoofed_epoch_receipt.updated_attested_epoch_timestamp = u64::MAX;

    //    5e. Valid import succeeds on Bob (ignoring spoofed unattested epochs), is idempotent on
    //        repeat, and retires counter 0.
    let (imported1, inserted1) = bob
        .import_prepared_receive(&spoofed_epoch_receipt)
        .await
        .unwrap();
    assert!(inserted1);
    assert_eq!(imported1.amount, 39_999);
    assert_eq!(bob.balance_for_federation(&fed_id), 39_999);
    assert!(bob.attested_epoch_timestamp(&fed_id).unwrap() < u64::MAX);
    let (imported1_again, inserted1_again) = bob.import_prepared_receive(&receipt1).await.unwrap();
    assert!(!inserted1_again);
    assert_eq!(imported1_again.id, imported1.id);
    assert_eq!(
        bob_store
            .acknowledge_imported(std::slice::from_ref(&receipt1.id))
            .unwrap(),
        1
    );
    assert!(bob_store.pending_receipts().is_empty());

    //    5e. Refill pool back to 2: reuses counter 1 and allocates ONLY counter 2 (`peek == 3`)!
    let bundle_refill = bob.prepare_receive_secrets(&fed_id, 2).unwrap();
    assert_eq!(
        bundle_refill
            .secrets
            .iter()
            .map(|s| s.counter)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(bob.data().counters.peek(&fed_id, 0), 3);
    // Only counter 2 is new to `bob_store` (counter 1 is already present).
    assert_eq!(bob_store.store_bundle(bundle_refill).unwrap(), 1);
    assert_eq!(bob_store.available_secret_count(&fed_id, Some(0)), 2);

    // 6. Outbox `ReclaimedBySelf` reconciliation + spending the imported note:
    //    Bob sends 15,000 grains from his imported note (proves the imported note is spendable!),
    //    then receives his own unclaimed bearer token while locked -> on import, outbox transitions
    //    `Unclaimed -> ReclaimedBySelf`!
    let bob_self_send = bob.send(&fed_id, 15_000, "self-reclaim").await.unwrap();
    assert_eq!(
        bob.sent_tokens(Some(&fed_id))[0].state,
        SentTokenState::Unclaimed
    );
    let self_receipt = bob_store.receive(&bob_self_send.token).await.unwrap();
    assert_eq!(self_receipt.counter, 1);
    assert_eq!(bob_store.available_secret_count(&fed_id, Some(0)), 1);

    let (reclaimed_note, inserted_reclaim) =
        bob.import_prepared_receive(&self_receipt).await.unwrap();
    assert!(inserted_reclaim);
    assert_eq!(reclaimed_note.amount, 14_999);
    assert_eq!(
        bob.sent_tokens(Some(&fed_id))[0].state,
        SentTokenState::ReclaimedBySelf
    );
    bob_store.acknowledge_imported(&[self_receipt.id]).unwrap();

    // Consume Bob's last remaining secret (counter 2) -> next receive hits `PoolExhausted`!
    let send2 = alice.send(&fed_id, 10_000, "last-slot").await.unwrap();
    let receipt2 = bob_store.receive(&send2.token).await.unwrap();
    assert_eq!(receipt2.counter, 2);
    assert_eq!(bob_store.available_secret_count(&fed_id, Some(0)), 0);

    let send3 = alice.send(&fed_id, 5_000, "pool-empty").await.unwrap();
    assert!(matches!(
        bob_store.receive(&send3.token).await,
        Err(WalletError::UnlockRequired {
            reason: UnlockRequiredReason::PoolExhausted,
            ..
        })
    ));
    bob.import_prepared_receive(&receipt2).await.unwrap();
    bob_store.acknowledge_imported(&[receipt2.id]).unwrap();

    // 7. Standard 24-word `/v1/restore` discovers all prepared-received notes on Bob AND prunes
    //    any reserved counter <= max_discovered_counter!
    let bob_expected_balance = bob.balance_for_federation(&fed_id);
    assert!(bob_expected_balance > 0);
    let bob_restore_dir = tempfile::tempdir().unwrap();
    let (restored_bob, bob_rest_summaries) = Wallet::restore_from_mnemonic(
        bob_restore_dir.path(),
        Network::Devnet,
        &bob_mnemonic,
        None,
        std::slice::from_ref(&fed.base_url),
        Some(32),
    )
    .await
    .unwrap();
    assert_eq!(
        bob_rest_summaries[0].restored_balance_grains,
        bob_expected_balance
    );
    assert_eq!(
        restored_bob.balance_for_federation(&fed_id),
        bob_expected_balance
    );

    // 8. SIP-0003 sub-seed wallet prepared receive + live active_tree_id rotation (`TreeRotated`)!
    let sub_bundle_t0 = sub1.prepare_receive_secrets(&fed_id, 2).unwrap();
    let mut sub_store =
        PreparedReceiveStore::open_or_create(sub_prep_dir.path(), Network::Devnet, None).unwrap();
    assert_eq!(sub_store.store_bundle(sub_bundle_t0).unwrap(), 2);

    // Sub-seed wallet receives `send3` seedlessly on tree 0, imports, and restores from `xslsubA...`.
    let sub_receipt0 = sub_store.receive(&send3.token).await.unwrap();
    assert_eq!(sub_receipt0.note.tree_id, 0);
    assert_eq!(sub_receipt0.note.amount, 4_999);
    let (sub_note0, sub_ins0) = sub1.import_prepared_receive(&sub_receipt0).await.unwrap();
    assert!(sub_ins0);
    assert_eq!(sub_note0.amount, 4_999);
    sub_store.acknowledge_imported(&[sub_receipt0.id]).unwrap();
    assert_eq!(sub_store.available_secret_count(&fed_id, Some(0)), 1);

    // Rotate active tree 0 -> 1 on the live federation!
    // `sub_store` still has 1 unused secret on tree 0 -> MUST fail cleanly with `TreeRotated`
    // WITHOUT consuming that tree-0 secret!
    assert_eq!(fed.engine.maybe_rotate_active_tree(true).unwrap(), Some(1));
    let send_after_rot = alice.send(&fed_id, 6_000, "after-rot").await.unwrap();
    assert!(matches!(
        sub_store.receive(&send_after_rot.token).await,
        Err(WalletError::UnlockRequired {
            reason: UnlockRequiredReason::TreeRotated,
            ..
        })
    ));
    assert_eq!(sub_store.available_secret_count(&fed_id, Some(0)), 1);

    // Unlock sub-seed wallet, sync new active_tree_id=1, prepare for tree 1, store bundle ->
    // seedless receive now succeeds on tree 1!
    sub1.sync_federation(&fed_id).await.unwrap();
    let sub_bundle_t1 = sub1.prepare_receive_secrets(&fed_id, 2).unwrap();
    assert_eq!(sub_bundle_t1.federation.info.trees.active_tree_id, 1);
    assert_eq!(sub_store.store_bundle(sub_bundle_t1).unwrap(), 2);
    let sub_receipt1 = sub_store.receive(&send_after_rot.token).await.unwrap();
    assert_eq!(sub_receipt1.note.tree_id, 1);
    assert_eq!(sub_receipt1.note.amount, 5_999);
    sub1.import_prepared_receive(&sub_receipt1).await.unwrap();
    assert_eq!(sub1.balance_for_federation(&fed_id), 4_999 + 5_999);

    // Restoring sub-seed wallet purely from `xslsubA...` discovers BOTH tree 0 and tree 1 notes!
    let sub_restore_dir = tempfile::tempdir().unwrap();
    let (restored_sub1, sub_rest_summaries) = Wallet::restore_from_sub_seed(
        sub_restore_dir.path(),
        Network::Devnet,
        bob_sub1_token.as_str(),
        None,
        std::slice::from_ref(&fed.base_url),
        Some(32),
    )
    .await
    .unwrap();
    assert_eq!(sub_rest_summaries[0].restored_balance_grains, 4_999 + 5_999);
    assert_eq!(restored_sub1.balance_for_federation(&fed_id), 4_999 + 5_999);
}

fn recompute_receive_request_id(secret: &[u8; 32], nf0: &[u8; 32]) -> String {
    let note_id = compute_note_id(secret);
    let mut h = blake3::Hasher::new();
    h.update(b"scruple-wallet-receive-req-v1");
    h.update(nf0);
    h.update(&note_id);
    format!("rx_{}", hex::encode(&h.finalize().as_bytes()[..12]))
}

#[tokio::test]
async fn sip0002_prepared_receive_forged_nullifiers_and_spent_token_precheck_regressions() {
    let fed = spawn_live_federation(Network::Devnet, 103).await;
    let fed_id = fed.engine.federation_id();

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let bob_prep_dir = tempfile::tempdir().unwrap();

    let (mut alice, _) =
        Wallet::init(alice_dir.path(), Network::Devnet, None, Some(1_000_000)).unwrap();
    alice
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    fund_wallet(&fed, &mut alice, 200_000).await;

    let (mut bob, _) =
        Wallet::init(bob_dir.path(), Network::Devnet, None, Some(1_000_000)).unwrap();
    bob.join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    fund_wallet(&fed, &mut bob, 100_000).await;

    // Bob creates an unrelated outgoing bearer token in his outbox (`Unclaimed`, still unspent!).
    let bob_unrelated_send = bob.send(&fed_id, 30_000, "unrelated-outbox").await.unwrap();
    let unrelated_outbox = bob
        .sent_tokens(Some(&fed_id))
        .into_iter()
        .find(|s| s.id == bob_unrelated_send.sent_id)
        .expect("unrelated outbox entry");
    assert_eq!(unrelated_outbox.state, SentTokenState::Unclaimed);

    // Prepare 3 secrets for Bob's locked receiver store.
    let bundle = bob.prepare_receive_secrets(&fed_id, 3).unwrap();
    let mut bob_store =
        PreparedReceiveStore::open_or_create(bob_prep_dir.path(), Network::Devnet, None).unwrap();
    assert_eq!(bob_store.store_bundle(bundle).unwrap(), 3);

    // -----------------------------------------------------------------------
    // Regression 1: Pre-check `/v1/checkstate` rejects already-spent tokens
    // BEFORE consuming any prepared secret or writing a pre-swap WAL entry!
    // -----------------------------------------------------------------------
    let spent_send = alice.send(&fed_id, 12_000, "already-spent").await.unwrap();
    // Alice spends/reclaims it first so its nullifier is SPENT on the federation.
    alice.reclaim_sent_token(&spent_send.sent_id).await.unwrap();

    let count_before_spent = bob_store.available_secret_count(&fed_id, Some(0));
    assert_eq!(count_before_spent, 3);
    let spent_err = bob_store.receive(&spent_send.token).await.unwrap_err();
    assert!(
        matches!(
            spent_err,
            WalletError::Api {
                status: 409,
                code: 4002,
                ..
            }
        ),
        "expected 409/4002 spent error from /v1/checkstate pre-check, got: {spent_err}"
    );
    // ZERO prepared secrets burned and ZERO pending WAL entries persisted!
    assert_eq!(
        bob_store.available_secret_count(&fed_id, Some(0)),
        count_before_spent
    );
    assert!(bob_store.pending_receipts().is_empty());
    let rec = bob_store.recover_pending().await.unwrap();
    assert!(rec.recovered_receipts.is_empty());
    assert!(rec.errors.is_empty());

    // -----------------------------------------------------------------------
    // Regression 2: Tampered receipt with valid ML-DSA-65 attested note/Merkle
    // proof + forged `input_nullifiers` CANNOT mutate an unrelated `Unclaimed`
    // outbox entry to `ReclaimedBySelf`!
    // -----------------------------------------------------------------------
    let legit_send = alice.send(&fed_id, 20_000, "legit-payment").await.unwrap();
    let legit_receipt = bob_store.receive(&legit_send.token).await.unwrap();
    assert_eq!(bob_store.available_secret_count(&fed_id, Some(0)), 2);

    // 2a. Empty `input_nullifiers` MUST be rejected upfront.
    let mut empty_nf_receipt = legit_receipt.clone();
    empty_nf_receipt.input_nullifiers.clear();
    assert!(matches!(
        bob.import_prepared_receive(&empty_nf_receipt).await,
        Err(WalletError::InvalidArgument(_))
    ));

    // 2b. Naively tampered `input_nullifiers` (without matching request_id) MUST fail
    //     `verify_swap_response` against the re-derived `expected_request_id`!
    let mut mismatched_req_receipt = legit_receipt.clone();
    mismatched_req_receipt.in_tree_id = unrelated_outbox.tree_id;
    mismatched_req_receipt.input_nullifiers = vec![unrelated_outbox.nullifier];
    assert!(matches!(
        bob.import_prepared_receive(&mismatched_req_receipt).await,
        Err(WalletError::InvalidResponse(_))
    ));

    // 2c. Compromised store with access to `note.secret`: keeps the valid ML-DSA-65 attested
    //     SwapResponse + valid Merkle path, swaps `input_nullifiers` to Bob's unrelated
    //     `Unclaimed` outbox nullifier, AND recomputes `swap_response.request_id` to match!
    let mut forged_receipt = legit_receipt.clone();
    forged_receipt.in_tree_id = unrelated_outbox.tree_id;
    forged_receipt.input_nullifiers = vec![unrelated_outbox.nullifier];
    forged_receipt.swap_response.request_id =
        recompute_receive_request_id(&forged_receipt.note.secret, &unrelated_outbox.nullifier);

    let (imported_note, inserted) = bob.import_prepared_receive(&forged_receipt).await.unwrap();
    assert!(inserted);
    assert_eq!(imported_note.amount, 19_999);

    // CRITICAL: Bob's unrelated `Unclaimed` outbox token MUST remain `Unclaimed`!
    let outbox_after = bob
        .sent_tokens(Some(&fed_id))
        .into_iter()
        .find(|s| s.id == unrelated_outbox.id)
        .expect("unrelated outbox still present");
    assert_eq!(
        outbox_after.state,
        SentTokenState::Unclaimed,
        "forged receipt input_nullifiers MUST NOT transition an unspent outbox token to ReclaimedBySelf"
    );

    // 2d. Offline guard: even if guardians are unreachable when importing a forged receipt
    //     matching an `Unclaimed` outbox token, the ML-DSA-65-verified note still imports
    //     (no DoS) AND the outbox entry STILL remains `Unclaimed`!
    let legit_send2 = alice.send(&fed_id, 15_000, "offline-forged").await.unwrap();
    let legit_receipt2 = bob_store.receive(&legit_send2.token).await.unwrap();
    let mut offline_forged = legit_receipt2.clone();
    offline_forged.in_tree_id = unrelated_outbox.tree_id;
    offline_forged.input_nullifiers = vec![unrelated_outbox.nullifier];
    offline_forged.swap_response.request_id =
        recompute_receive_request_id(&offline_forged.note.secret, &unrelated_outbox.nullifier);

    let fed_hex = hex::encode(fed_id);
    let saved_urls = bob.data().federations[&fed_hex].guardian_urls.clone();
    bob.data_mut()
        .federations
        .get_mut(&fed_hex)
        .unwrap()
        .guardian_urls = vec!["http://127.0.0.1:9".into()];

    let (offline_note, offline_ins) = bob.import_prepared_receive(&offline_forged).await.unwrap();
    assert!(offline_ins);
    assert_eq!(offline_note.amount, 14_999);
    let outbox_after_offline = bob
        .sent_tokens(Some(&fed_id))
        .into_iter()
        .find(|s| s.id == unrelated_outbox.id)
        .unwrap();
    assert_eq!(outbox_after_offline.state, SentTokenState::Unclaimed);

    // Restore live guardian URLs and verify Bob can STILL actually reclaim his unrelated
    // `Unclaimed` outbox token (proving `completed_receives` was NOT poisoned either!).
    bob.data_mut()
        .federations
        .get_mut(&fed_hex)
        .unwrap()
        .guardian_urls = saved_urls;
    let (reclaimed, _) = bob.reclaim_sent_token(&unrelated_outbox.id).await.unwrap();
    assert_eq!(reclaimed.amount, 29_999);
    let outbox_final = bob
        .sent_tokens(Some(&fed_id))
        .into_iter()
        .find(|s| s.id == unrelated_outbox.id)
        .unwrap();
    assert_eq!(outbox_final.state, SentTokenState::ReclaimedBySelf);
}

#[tokio::test]
async fn sip0002_prepared_receive_dead_wal_recovery_and_abandon_pending_e2e() {
    #[derive(Clone, Debug)]
    enum SwapFault {
        DropBeforeUpstream,
        DropAfterCommit,
        EvictedCache409,
    }

    let swap_fault: Arc<Mutex<Option<SwapFault>>> = Arc::new(Mutex::new(None));
    let ic_fault = Arc::clone(&swap_fault);
    let interceptor: common::InterceptFn = Arc::new(move |method, path, _req_body, _resp_body| {
        if path != "/v1/swap" {
            return None;
        }
        let mut g = ic_fault.lock().unwrap();
        match (method, g.as_ref()) {
            ("PRE:POST", Some(SwapFault::DropBeforeUpstream)) => {
                g.take();
                Some(ProxyOverride::DropConnection)
            }
            ("PRE:POST", Some(SwapFault::EvictedCache409)) => {
                g.take();
                respond_json(409, r#"{"code":4002,"detail":"nullifier already spent"}"#)
            }
            ("POST", Some(SwapFault::DropAfterCommit)) => {
                g.take();
                Some(ProxyOverride::DropConnection)
            }
            _ => None,
        }
    });

    let fed =
        spawn_single_proxy_fed(Network::Devnet, 107, ScrupleCashZkVerifier, interceptor).await;
    let fed_id = fed.fed_id;
    let fed_hex = hex::encode(fed_id);

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let bob_prep_dir = tempfile::tempdir().unwrap();
    let charlie_dir = tempfile::tempdir().unwrap();

    let (mut alice, _) =
        Wallet::init(alice_dir.path(), Network::Devnet, None, Some(2_000_000)).unwrap();
    alice
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    fund_wallet(&fed, &mut alice, 400_000).await;

    let (mut bob, _) =
        Wallet::init(bob_dir.path(), Network::Devnet, None, Some(2_000_000)).unwrap();
    bob.join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();

    let (mut charlie, _) =
        Wallet::init(charlie_dir.path(), Network::Devnet, None, Some(2_000_000)).unwrap();
    charlie
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    fund_wallet(&fed, &mut charlie, 60_000).await;

    // Prepare 6 secrets (counters 0..6) for Bob's seedless store (plaintext for JSON assertions).
    let bundle = bob.prepare_receive_secrets(&fed_id, 6).unwrap();
    let mut bob_store =
        PreparedReceiveStore::open_or_create(bob_prep_dir.path(), Network::Devnet, None).unwrap();
    assert_eq!(bob_store.store_bundle(bundle.clone()).unwrap(), 6);
    assert!(bob_store.pending_receive_keys().is_empty());

    // -----------------------------------------------------------------------
    // 1. Dead-WAL cleanup in `recover_pending()`:
    //    Simulate TWO pre-swap WAL checkpoints (counter 0 & counter 1).
    //    Alice reclaims token 0 while token 1 stays live -> `recover_pending()`
    //    MUST clear dead WAL 0 cleanly (retaining counter 0 in `consumed_counters`),
    //    NOT error, AND continue recovering live WAL 1!
    // -----------------------------------------------------------------------
    let send_dead = alice.send(&fed_id, 20_000, "spent-by-other").await.unwrap();
    *swap_fault.lock().unwrap() = Some(SwapFault::DropBeforeUpstream);
    assert!(bob_store.receive(&send_dead.token).await.is_err());
    let keys_after_dead = bob_store.pending_receive_keys();
    assert_eq!(keys_after_dead.len(), 1);
    let dead_key = keys_after_dead[0].clone();
    assert_eq!(bob_store.available_secret_count(&fed_id, Some(0)), 5);

    let send_live = alice.send(&fed_id, 15_000, "still-live").await.unwrap();
    *swap_fault.lock().unwrap() = Some(SwapFault::DropBeforeUpstream);
    assert!(bob_store.receive(&send_live.token).await.is_err());
    assert_eq!(bob_store.pending_receive_keys().len(), 2);
    assert_eq!(bob_store.available_secret_count(&fed_id, Some(0)), 4);

    // Another party (Alice) reclaims/spends `send_dead` before Bob retries!
    alice.reclaim_sent_token(&send_dead.sent_id).await.unwrap();

    let rec1 = bob_store.recover_pending().await.unwrap();
    assert!(
        rec1.errors.is_empty(),
        "expected dead WAL cleanup + live recovery with zero errors, got: {:?}",
        rec1.errors
    );
    assert_eq!(rec1.abandoned_keys, vec![dead_key.clone()]);
    assert_eq!(rec1.recovered_receipts.len(), 1);
    assert_eq!(rec1.recovered_receipts[0].counter, 1);
    assert_eq!(rec1.recovered_receipts[0].note.amount, 14_999);
    assert!(bob_store.pending_receive_keys().is_empty());
    // Counter 0 MUST stay permanently consumed and NEVER be re-added!
    assert_eq!(bob_store.available_secret_count(&fed_id, Some(0)), 4);
    assert_eq!(bob_store.store_bundle(bundle.clone()).unwrap(), 0);
    assert_eq!(bob_store.available_secret_count(&fed_id, Some(0)), 4);

    let (live_imported, live_ins) = bob
        .import_prepared_receive(&rec1.recovered_receipts[0])
        .await
        .unwrap();
    assert!(live_ins);
    assert_eq!(live_imported.amount, 14_999);
    bob_store
        .acknowledge_imported(&[rec1.recovered_receipts[0].id.clone()])
        .unwrap();

    // -----------------------------------------------------------------------
    // 2. Committed output + evicted server idempotency cache (`409`) recovery
    //    via padded `/v1/restore` + 1,024-leaf subtree sync (even after tree
    //    `leaf_count` advances past `leaf_index + 1`!), AND `abandon_pending`
    //    refusing to abandon a committed WAL when `force = false`!
    // -----------------------------------------------------------------------
    let send_committed = alice
        .send(&fed_id, 25_000, "committed-evicted")
        .await
        .unwrap();
    *swap_fault.lock().unwrap() = Some(SwapFault::DropAfterCommit);
    assert!(bob_store.receive(&send_committed.token).await.is_err());
    let committed_keys = bob_store.pending_receive_keys();
    assert_eq!(committed_keys.len(), 1);
    let committed_key = committed_keys[0].clone();

    // Advance the federation's Merkle tree with another swap so `leaf_count > leaf_index + 1`.
    let _advance = alice.send(&fed_id, 6_000, "advance-root").await.unwrap();

    // `abandon_pending(..., force = false)` MUST refuse because our output committed on-chain!
    assert!(matches!(
        bob_store.abandon_pending(&committed_key, false).await,
        Err(WalletError::InvalidArgument(_))
    ));
    assert_eq!(
        bob_store.pending_receive_keys(),
        vec![committed_key.clone()]
    );

    // Simulate server idempotency cache eviction (`409 / 4002` on retry) -> `recover_pending()`
    // MUST discover our output note via `/v1/restore`, verify its Merkle path via subtree sync,
    // complete the receipt cleanly, and allow verified import into `bob`!
    *swap_fault.lock().unwrap() = Some(SwapFault::EvictedCache409);
    let rec2 = bob_store.recover_pending().await.unwrap();
    assert!(
        rec2.errors.is_empty(),
        "expected /v1/restore recovery on evicted 409, got errors: {:?}",
        rec2.errors
    );
    assert!(rec2.abandoned_keys.is_empty());
    assert_eq!(rec2.recovered_receipts.len(), 1);
    let restored_receipt = rec2.recovered_receipts[0].clone();
    assert_eq!(restored_receipt.counter, 2);
    assert_eq!(restored_receipt.note.amount, 24_999);
    assert!(bob_store.pending_receive_keys().is_empty());
    assert!(
        restored_receipt
            .attested_root
            .as_ref()
            .expect("attested_root present")
            .leaf_count
            > restored_receipt.note.leaf_index + 1
    );

    let (evicted_imported, evicted_ins) = bob
        .import_prepared_receive(&restored_receipt)
        .await
        .unwrap();
    assert!(evicted_ins);
    assert_eq!(evicted_imported.amount, 24_999);
    bob_store
        .acknowledge_imported(&[restored_receipt.id])
        .unwrap();

    // -----------------------------------------------------------------------
    // 3. Explicit `abandon_pending(key, force)` guards:
    //    3a. Unspent entry refused when `force = false`, removed when `force = true`
    //    3b. In-flight `Pending` (melt-locked) entry refused when `force = false`
    //        and preserved by `recover_pending()`
    //    3c. Spent-by-other entry accepted when `force = false`
    // -----------------------------------------------------------------------
    // 3a. Unspent entry (counter 3):
    let send_unspent = alice.send(&fed_id, 18_000, "unspent-wal").await.unwrap();
    *swap_fault.lock().unwrap() = Some(SwapFault::DropBeforeUpstream);
    assert!(bob_store.receive(&send_unspent.token).await.is_err());
    let unspent_key = bob_store.pending_receive_keys().pop().unwrap();

    assert!(matches!(
        bob_store.abandon_pending(&unspent_key, false).await,
        Err(WalletError::InvalidArgument(_))
    ));
    assert_eq!(bob_store.pending_receive_keys(), vec![unspent_key.clone()]);

    assert!(bob_store.abandon_pending(&unspent_key, true).await.unwrap());
    assert!(bob_store.pending_receive_keys().is_empty());
    assert!(!bob_store.abandon_pending(&unspent_key, true).await.unwrap());
    assert_eq!(bob_store.store_bundle(bundle.clone()).unwrap(), 0);

    // 3b. In-flight `Pending` entry (counter 4):
    //     Export Charlie's funded bearer note as a `scashA...` token, checkpoint Bob's WAL
    //     before upstream, then have Charlie melt that note so its nullifier becomes `PENDING`!
    let charlie_note = charlie.data().notes[0].clone();
    let charlie_tok = TokenV1 {
        version: TOKEN_VERSION_V1,
        suite_id: SUITE_PQ_STARK_BLAKE3,
        fed_id,
        gateway_url: fed.base_url.clone(),
        memo: "will-be-pending".into(),
        notes: vec![CompactNote {
            tree_id: charlie_note.tree_id,
            leaf_index: charlie_note.leaf_index,
            amount: charlie_note.amount,
            secret: charlie_note.secret,
            lock_desc: None,
        }],
    }
    .encode_string()
    .unwrap();
    *swap_fault.lock().unwrap() = Some(SwapFault::DropBeforeUpstream);
    assert!(bob_store.receive(&charlie_tok).await.is_err());
    let pending_key = bob_store.pending_receive_keys().pop().unwrap();

    let l1_dest = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x88; 32]);
    let melt_sub = charlie
        .melt(&fed_id, &l1_dest, 20_000, MeltSpeed::Batched, false)
        .await
        .unwrap();
    assert_eq!(melt_sub.response.state, MeltState::Pending);

    // `abandon_pending(..., false)` MUST refuse while input nullifier is `PENDING`!
    assert!(matches!(
        bob_store.abandon_pending(&pending_key, false).await,
        Err(WalletError::InvalidArgument(_))
    ));
    assert_eq!(bob_store.pending_receive_keys(), vec![pending_key.clone()]);

    // `recover_pending()` MUST also preserve a `PENDING` WAL entry (never drop it as dead)!
    let rec_pending = bob_store.recover_pending().await.unwrap();
    assert!(rec_pending.recovered_receipts.is_empty());
    assert!(rec_pending.abandoned_keys.is_empty());
    assert_eq!(rec_pending.errors.len(), 1);
    assert_eq!(bob_store.pending_receive_keys(), vec![pending_key.clone()]);

    // Force-abandoning the `PENDING` entry succeeds and keeps counter 4 consumed!
    assert!(bob_store.abandon_pending(&pending_key, true).await.unwrap());
    assert!(bob_store.pending_receive_keys().is_empty());

    // 3c. Spent-by-other entry (counter 5) succeeds with `abandon_pending(..., force = false)`!
    let send_other = alice
        .send(&fed_id, 12_000, "spent-for-abandon")
        .await
        .unwrap();
    *swap_fault.lock().unwrap() = Some(SwapFault::DropBeforeUpstream);
    assert!(bob_store.receive(&send_other.token).await.is_err());
    let spent_other_key = bob_store.pending_receive_keys().pop().unwrap();

    alice.reclaim_sent_token(&send_other.sent_id).await.unwrap();
    assert!(bob_store
        .abandon_pending(&spent_other_key, false)
        .await
        .unwrap());
    assert!(bob_store.pending_receive_keys().is_empty());
    assert!(!bob_store
        .abandon_pending(&spent_other_key, false)
        .await
        .unwrap());

    // Final persistence invariant check: ALL 6 counters [0, 1, 2, 3, 4, 5] stay permanently in
    // `consumed_counters`, `available_secrets` and `pending_receives` are empty, and re-storing
    // the original bundle adds 0 secrets!
    assert_eq!(bob_store.available_secret_count(&fed_id, Some(0)), 0);
    assert_eq!(bob_store.store_bundle(bundle).unwrap(), 0);
    let persisted: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(bob_prep_dir.path().join(PREPARED_RECEIVE_STATE_FILE)).unwrap(),
    )
    .unwrap();
    let rkey = format!("{fed_hex}:0");
    assert_eq!(
        persisted["data"]["consumed_counters"][&rkey],
        serde_json::json!([0, 1, 2, 3, 4, 5])
    );
    assert!(persisted["data"]["pending_receives"]
        .as_object()
        .unwrap()
        .is_empty());
    assert!(persisted["data"]["available_secrets"]
        .as_array()
        .unwrap()
        .is_empty());
}
