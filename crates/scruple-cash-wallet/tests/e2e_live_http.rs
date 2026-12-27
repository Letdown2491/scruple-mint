mod common;

use std::net::SocketAddr;

use scruple_cash_core::{
    compute_htlc_sha256_digest, format_address_bech32m, CustodyConfig, CustodyMode, FederationInfo,
    FederationStatus, FeePolicy, GuardianDescriptor, HtlcSha256Lock, L1Policy, LockDescriptor,
    MeltSpeed, MeltState, MintLimits, MintQuoteState, MintResponse, MonotonicCounterTracker,
    Network, SwapResponse, TokenV1, TreesInfo, ADDR_VERSION_SQISIGN_L1, DUST_FLOOR, LOCK_TAG_HTLC,
    LOCK_TAG_HTLC_SHA256, LOCK_TAG_P2PK, MAX_STARK_PROOF_BYTES, SUITE_PQ_STARK_BLAKE3,
};
use scruple_cash_wallet::{
    cross_fed_htlc_swap, epoch_attestation_digest, verify_htlc_locktime_margin,
    verify_merkle_root_response, verify_mint_response, verify_quorum_epoch_attestation,
    verify_swap_response, HtlcPreimageStatus, PendingMintQuoteRecord, SentTokenState, Wallet,
    WalletError, MIN_HTLC_LOCKTIME_MARGIN_SECS,
};
use scruple_mint_fed::{GuardianBftKeypair, ScrupleL1Rpc};

use common::{confirm_deposit, fund_wallet, spawn_live_federation, spawn_live_federation_with_cfg};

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
