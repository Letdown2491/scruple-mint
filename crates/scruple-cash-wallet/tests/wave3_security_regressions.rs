//! Wave 3 pre-mainnet wallet security regression tests covering:
//! - C7: MintQuote v2 multisig address check, ML-DSA-65 quorum `guardian_sigs`, & `>= M` guardian cross-check
//! - C8: Disabled silent auto-join, rejected HTLC in plain `receive()`, and all 5 preimage-reveal gates
//! - C9: Attested quorum `epoch_timestamp` (ignoring spoofed `/v1/info`), anti-stale-root replay,
//!   and rejection of `locktime_offset_secs == 0`
//! - H6: `MeltQuote` field & fee-reserve validation + quorum-verified `/v1/info` swap fees
//! - H7: Strict Path-A/Path-B `poll_melt()` invariants, quorum terminal state agreement, & WAL rollback
//! - H8: `verify_swap_response` `request_id`/`out_tree_id` binding + unconditional subtree verification
//!   on exact-amount (`change == 0`) `send()` BEFORE marking inputs `Spent`
//! - H9: Quorum-verified `/v1/checkstate` (single lying guardian cannot wipe local notes) & unioned
//!   `/v1/restore` across `>= (N - M + 1)` guardians

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::{
    build_engine_3of4, confirm_deposit, fund_wallet, honest_interceptor, respond_json,
    spawn_multi_proxy_fed, spawn_single_proxy_fed, InterceptFn,
};
use scruple_cash_core::{
    compute_htlc_digest, compute_mint_quote_attestation_digest,
    compute_mint_quote_attestation_digest_for, compute_note_id, format_address_bech32m,
    generate_keypair_from_seed, CheckStateResponse, CompactNote, FederationInfo, GuardianSignature,
    Hash32, MeltQuote, MeltSpeed, MeltState, MintOutputSpec, MintQuote, MintQuoteState,
    MintRequest, Network, NullifierState, RestoreResponse, SwapResponse, TokenV1,
    ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1, BEARER_LOCK_HASH,
};
use scruple_cash_wallet::{
    cross_fed_htlc_swap, epoch_attestation_digest, verify_mint_quote_sigs,
    verify_quorum_epoch_attestation, verify_swap_response, HtlcPreimageStatus, PendingMeltRecord,
    Wallet, WalletError, WalletNoteState,
};
use scruple_mint_fed::{GuardianBftKeypair, ScrupleCashZkVerifier};

// ---------------------------------------------------------------------------
// C7: MintQuote v2 multisig address validation, ML-DSA-65 guardian_sigs,
//     & >= M guardian cross-check
// ---------------------------------------------------------------------------

#[tokio::test]
async fn c7_mint_quote_rejects_v1_address_and_quorum_disagreement() {
    #[derive(Clone, Copy)]
    enum C7Mode {
        Passthrough,
        SpoofV1Address,
        SpoofV2TamperedUnsigned,
        SpoofV2SignedDisagreeOnQuorum,
        StripPeerGetSigs,
    }
    let mode = Arc::new(Mutex::new(C7Mode::Passthrough));

    // Spin up 4 distinct proxy ports pointing at 1 backing engine.
    // Proxy 0 is Byzantine (controlled by `mode`), Proxies 1..3 are honest (except StripPeerGetSigs).
    // Shared test signers/fed_id populated once engine boots, so SpoofV2SignedDisagreeOnQuorum
    // can produce a validly-signed alternative quote to specifically exercise the >= M GET cross-check.
    type SpoofCtx = Arc<Mutex<Option<(Hash32, Vec<GuardianBftKeypair>)>>>;
    let spoof_ctx: SpoofCtx = Arc::new(Mutex::new(None));

    let mode_g0 = Arc::clone(&mode);
    let spoof_ctx_g0 = Arc::clone(&spoof_ctx);
    let g0_ic: InterceptFn = Arc::new(move |method, path, _req_body, resp_body| {
        if method == "POST" && path == "/v1/mint/quote/xsl" {
            let m = *mode_g0.lock().unwrap();
            if let Ok(mut q) = serde_json::from_slice::<MintQuote>(resp_body) {
                match m {
                    C7Mode::Passthrough | C7Mode::StripPeerGetSigs => return None,
                    C7Mode::SpoofV1Address => {
                        q.address = format_address_bech32m(
                            Network::Devnet,
                            ADDR_VERSION_SQISIGN_L1,
                            &[0xEE; 32],
                        );
                        return respond_json(200, &serde_json::to_string(&q).unwrap());
                    }
                    C7Mode::SpoofV2TamperedUnsigned => {
                        q.address = format_address_bech32m(
                            Network::Devnet,
                            ADDR_VERSION_MULTISIG_SQISIGN_L1,
                            &[0xDD; 32],
                        );
                        return respond_json(200, &serde_json::to_string(&q).unwrap());
                    }
                    C7Mode::SpoofV2SignedDisagreeOnQuorum => {
                        q.address = format_address_bech32m(
                            Network::Devnet,
                            ADDR_VERSION_MULTISIG_SQISIGN_L1,
                            &[0xCC; 32],
                        );
                        let guard = spoof_ctx_g0.lock().unwrap();
                        if let Some((fid, ref keys)) = *guard {
                            let digest = compute_mint_quote_attestation_digest_for(
                                &fid,
                                &q.quote_id,
                                &q.address,
                                q.amount_grains,
                                q.expiry_unix,
                                q.claim_pubkey.as_ref(),
                            );
                            q.guardian_sigs = keys
                                .iter()
                                .take(3)
                                .map(|k| k.sign(&digest).unwrap())
                                .collect();
                        }
                        return respond_json(200, &serde_json::to_string(&q).unwrap());
                    }
                }
            }
        }
        None
    });

    let mode_peers = Arc::clone(&mode);
    let peer_ic: InterceptFn = Arc::new(move |method, path, _req_body, resp_body| {
        if method == "GET"
            && path.starts_with("/v1/mint/quote/xsl/")
            && matches!(*mode_peers.lock().unwrap(), C7Mode::StripPeerGetSigs)
        {
            if let Ok(mut q) = serde_json::from_slice::<MintQuote>(resp_body) {
                q.guardian_sigs.clear();
                return respond_json(200, &serde_json::to_string(&q).unwrap());
            }
        }
        None
    });

    let fed = spawn_multi_proxy_fed(
        Network::Devnet,
        11,
        [g0_ic, Arc::clone(&peer_ic), Arc::clone(&peer_ic), peer_ic],
    )
    .await;
    let fed_id = fed.fed_id;
    *spoof_ctx.lock().unwrap() = Some((fed_id, fed.signers.clone()));

    let dir = tempfile::tempdir().unwrap();
    let (mut wallet, _) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
    wallet.join_federation(&fed.urls, None).await.unwrap();

    // 1. Spoofed v1 single-sig address MUST be rejected in FederatedXsl2Tiered mode!
    *mode.lock().unwrap() = C7Mode::SpoofV1Address;
    let err_v1 = wallet.mint_quote(&fed_id, 50_000).await.unwrap_err();
    assert!(
        matches!(err_v1, WalletError::InvalidResponse(_)),
        "expected InvalidResponse for v1 address in federated mode, got {err_v1:?}"
    );
    assert!(wallet.data().pending_mint_quotes.is_empty());

    // 2. Tampered v2 address without matching ML-DSA-65 quorum sigs -> rejected with InvalidAttestation!
    *mode.lock().unwrap() = C7Mode::SpoofV2TamperedUnsigned;
    let err_tampered = wallet.mint_quote(&fed_id, 50_000).await.unwrap_err();
    assert!(
        matches!(err_tampered, WalletError::InvalidAttestation(_)),
        "expected InvalidAttestation when tampered MintQuote address breaks ML-DSA-65 sigs, got {err_tampered:?}"
    );
    assert!(wallet.data().pending_mint_quotes.is_empty());

    // 3. Even with valid sigs on POST, disagreement with honest guardians 1..3 on GET -> rejected!
    *mode.lock().unwrap() = C7Mode::SpoofV2SignedDisagreeOnQuorum;
    let err_disagree = wallet.mint_quote(&fed_id, 50_000).await.unwrap_err();
    assert!(
        matches!(err_disagree, WalletError::InvalidResponse(_)),
        "expected InvalidResponse when < M guardians agree on MintQuote address, got {err_disagree:?}"
    );
    assert!(wallet.data().pending_mint_quotes.is_empty());

    // 4. Cross-checked GET responses with stripped guardian_sigs do NOT count toward quorum!
    *mode.lock().unwrap() = C7Mode::StripPeerGetSigs;
    let err_peer_sigs = wallet.mint_quote(&fed_id, 50_000).await.unwrap_err();
    assert!(
        matches!(err_peer_sigs, WalletError::InvalidResponse(_)),
        "expected InvalidResponse when peer GET responses lack valid guardian_sigs, got {err_peer_sigs:?}"
    );
    assert!(wallet.data().pending_mint_quotes.is_empty());

    // 5. Honest quorum agreement with valid ML-DSA-65 signatures succeeds!
    *mode.lock().unwrap() = C7Mode::Passthrough;
    let ok_q = wallet.mint_quote(&fed_id, 50_000).await.unwrap();
    assert_eq!(ok_q.amount_grains, 50_000);
    assert!(ok_q.guardian_sigs.len() >= 3);
}

#[tokio::test]
async fn c7_mint_quote_rejects_missing_forged_and_subthreshold_guardian_sigs() {
    #[derive(Clone, Copy)]
    enum SigTamper {
        None,
        Missing,
        SubThreshold,
        DuplicatePadding,
        ForgedSigByte,
        TamperedExpiry,
        StripOnPollGet,
    }
    let tamper = Arc::new(Mutex::new(SigTamper::None));
    let tamper_ic = Arc::clone(&tamper);

    let ic: InterceptFn = Arc::new(move |method, path, _req_body, resp_body| {
        let mode = *tamper_ic.lock().unwrap();
        if method == "POST" && path == "/v1/mint/quote/xsl" {
            if let Ok(mut q) = serde_json::from_slice::<MintQuote>(resp_body) {
                match mode {
                    SigTamper::None | SigTamper::StripOnPollGet => return None,
                    SigTamper::Missing => {
                        q.guardian_sigs.clear();
                    }
                    SigTamper::SubThreshold => {
                        q.guardian_sigs.truncate(2);
                    }
                    SigTamper::DuplicatePadding => {
                        // 3 entries total, but only 2 distinct guardians (duplicate guardian_id)
                        let dup = q.guardian_sigs[0].clone();
                        q.guardian_sigs.truncate(2);
                        q.guardian_sigs.push(dup);
                    }
                    SigTamper::ForgedSigByte => {
                        // Corrupt a byte in all but 2 sigs so valid_signers == 2 < 3
                        for gs in q.guardian_sigs.iter_mut().skip(2) {
                            if let Some(b) = gs.signature.first_mut() {
                                *b ^= 0xFF;
                            }
                        }
                    }
                    SigTamper::TamperedExpiry => {
                        q.expiry_unix = q.expiry_unix.saturating_add(1);
                    }
                }
                return respond_json(200, &serde_json::to_string(&q).unwrap());
            }
        }
        if method == "GET"
            && path.starts_with("/v1/mint/quote/xsl/")
            && matches!(mode, SigTamper::StripOnPollGet)
        {
            if let Ok(mut q) = serde_json::from_slice::<MintQuote>(resp_body) {
                q.guardian_sigs.clear();
                return respond_json(200, &serde_json::to_string(&q).unwrap());
            }
        }
        None
    });

    // Single hijacked/eclipsed proxy URL in front of a 3-of-4 federation:
    // even with 0 peer cross-checks possible, ML-DSA-65 verification MUST reject every tamper!
    let fed = spawn_single_proxy_fed(Network::Devnet, 71, ScrupleCashZkVerifier, ic).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut wallet, _) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
    wallet
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();

    for (label, mode) in [
        ("missing guardian_sigs", SigTamper::Missing),
        ("sub-threshold (< M) guardian_sigs", SigTamper::SubThreshold),
        ("duplicate guardian_id padding", SigTamper::DuplicatePadding),
        ("forged ML-DSA-65 signature byte", SigTamper::ForgedSigByte),
        ("tampered expiry_unix", SigTamper::TamperedExpiry),
    ] {
        *tamper.lock().unwrap() = mode;
        let err = wallet.mint_quote(&fed.fed_id, 50_000).await.unwrap_err();
        assert!(
            matches!(err, WalletError::InvalidAttestation(_)),
            "expected InvalidAttestation for {label}, got {err:?}"
        );
        assert!(
            wallet.data().pending_mint_quotes.is_empty(),
            "rejected quote ({label}) must NOT be persisted"
        );
    }

    // Valid quorum signatures succeed on POST.
    *tamper.lock().unwrap() = SigTamper::None;
    let ok_q = wallet.mint_quote(&fed.fed_id, 50_000).await.unwrap();
    assert!(ok_q.guardian_sigs.len() >= 3);

    // Stripped guardian_sigs on GET /v1/mint/quote/xsl/{id} via poll_mint_quote MUST be rejected!
    *tamper.lock().unwrap() = SigTamper::StripOnPollGet;
    let err_poll = wallet
        .poll_mint_quote(&fed.fed_id, &ok_q.quote_id)
        .await
        .unwrap_err();
    assert!(
        matches!(err_poll, WalletError::InvalidAttestation(_)),
        "expected InvalidAttestation on poll_mint_quote with missing sigs, got {err_poll:?}"
    );
}

// ---------------------------------------------------------------------------
// C8: Unknown federation rejected without auto-join, HTLC rejected in plain
//     receive(), and underpaid/wrong-pk/expired/multi-note HTLC rejected
//     WITHOUT posting preimage to `/v1/swap`!
// ---------------------------------------------------------------------------

#[tokio::test]
async fn c8_blocks_auto_join_plain_receive_htlc_and_preimage_leak_on_underpaid_htlc() {
    let swap_posts = Arc::new(AtomicUsize::new(0));
    let swap_posts_ic = Arc::clone(&swap_posts);
    let spy_ic: InterceptFn = Arc::new(move |method, path, _body, _resp| {
        if method == "PRE:POST" && path == "/v1/swap" {
            swap_posts_ic.fetch_add(1, Ordering::SeqCst);
        }
        None
    });

    let fed = spawn_single_proxy_fed(Network::Devnet, 21, ScrupleCashZkVerifier, spy_ic).await;

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let unjoined_dir = tempfile::tempdir().unwrap();

    let (mut alice, _) = Wallet::init(alice_dir.path(), Network::Devnet, None, None).unwrap();
    let (mut bob, _) = Wallet::init(bob_dir.path(), Network::Devnet, None, None).unwrap();
    let (mut unjoined, _) = Wallet::init(unjoined_dir.path(), Network::Devnet, None, None).unwrap();

    alice
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    bob.join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();

    fund_wallet(&fed, &mut alice, 300_000).await;

    // 1. Unknown federation MUST be rejected without silent auto-join!
    let bearer_send = alice
        .send(&fed.fed_id, 10_000, "no-auto-join")
        .await
        .unwrap();
    let err_unknown = unjoined.receive(&bearer_send.token).await.unwrap_err();
    assert!(
        matches!(err_unknown, WalletError::UnknownFederation(_)),
        "expected UnknownFederation without auto-join, got {err_unknown:?}"
    );
    assert!(
        unjoined.data().federations.is_empty(),
        "wallet MUST NOT silently auto-join federation from untrusted token.gateway_url"
    );

    // 2. Bob creates a 100,000-grain HTLC invoice bound to `fed.fed_id`.
    let (_inv, preimage) = bob
        .htlc_create_invoice_for_federation(&fed.fed_id, 100_000)
        .unwrap();
    let htlc_digest = compute_htlc_digest(&preimage);
    let bob_pk = bob.sqisign_pubkey();

    // Alice creates an UNDERPAID 10,000-grain HTLC note locked to Bob's invoice digest!
    let (underpaid_send, _lock) = alice
        .htlc_create_note(&fed.fed_id, 10_000, htlc_digest, bob_pk, 600, "underpaid")
        .await
        .unwrap();

    // Reset `/v1/swap` counter before testing Bob's gates!
    swap_posts.store(0, Ordering::SeqCst);

    // 2a. Plain `receive()` MUST reject HTLC-locked notes WITHOUT calling `/v1/swap`!
    let plain_err = bob.receive(&underpaid_send.token).await.unwrap_err();
    assert!(
        matches!(plain_err, WalletError::Htlc(_)),
        "expected Htlc error in plain receive(), got {plain_err:?}"
    );
    assert_eq!(
        swap_posts.load(Ordering::SeqCst),
        0,
        "plain receive() MUST NOT POST preimage to /v1/swap"
    );

    // 2b. `htlc_claim()` on underpaid 10,000 < 100,000 invoice MUST reject WITHOUT calling `/v1/swap`!
    let underpaid_err = bob
        .htlc_claim(&underpaid_send.token, preimage)
        .await
        .unwrap_err();
    assert!(
        matches!(underpaid_err, WalletError::Htlc(_)),
        "expected Htlc rejection on underpaid HTLC, got {underpaid_err:?}"
    );
    assert_eq!(
        swap_posts.load(Ordering::SeqCst),
        0,
        "underpaid HTLC MUST NOT leak preimage via POST /v1/swap"
    );

    // 2c. Bundling underpaid HTLC with a second decoy note (`notes.len() == 2`) MUST reject without `/v1/swap`!
    let mut bundled = TokenV1::decode_string(&underpaid_send.token).unwrap();
    let decoy = CompactNote {
        tree_id: 0,
        leaf_index: 99,
        amount: 95_000,
        secret: [0x55; 32],
        lock_desc: None,
    };
    bundled.notes.push(decoy);
    let bundled_str = bundled.encode_string().unwrap();
    let bundle_err = bob.htlc_claim(&bundled_str, preimage).await.unwrap_err();
    assert!(matches!(bundle_err, WalletError::Htlc(_)));
    assert_eq!(
        swap_posts.load(Ordering::SeqCst),
        0,
        "bundled multi-note HTLC MUST NOT leak preimage via POST /v1/swap"
    );

    // 2d. Wrong `receiver_pk` MUST reject without `/v1/swap`!
    let (wrong_pk_send, _) = alice
        .htlc_create_note(
            &fed.fed_id,
            100_000,
            htlc_digest,
            alice.sqisign_pubkey(),
            600,
            "wrong-pk",
        )
        .await
        .unwrap();
    swap_posts.store(0, Ordering::SeqCst);
    let wrong_pk_err = bob
        .htlc_claim(&wrong_pk_send.token, preimage)
        .await
        .unwrap_err();
    assert!(matches!(wrong_pk_err, WalletError::Htlc(_)));
    assert_eq!(swap_posts.load(Ordering::SeqCst), 0);

    // 2e. Full-amount valid HTLC note succeeds via `htlc_claim()`!
    let (full_send, _) = alice
        .htlc_create_note(&fed.fed_id, 100_000, htlc_digest, bob_pk, 600, "full-htlc")
        .await
        .unwrap();
    let (claimed_note, _) = bob.htlc_claim(&full_send.token, preimage).await.unwrap();
    assert_eq!(claimed_note.amount, 99_999);

    // 2f. Re-claiming an ALREADY SPENT HTLC note is blocked by `/v1/checkstate` BEFORE `/v1/swap`!
    swap_posts.store(0, Ordering::SeqCst);
    let spent_err = bob
        .htlc_claim(&full_send.token, preimage)
        .await
        .unwrap_err();
    assert!(matches!(spent_err, WalletError::Htlc(_)));
    assert_eq!(
        swap_posts.load(Ordering::SeqCst),
        0,
        "already-spent HTLC MUST NOT re-post preimage to /v1/swap"
    );
}

// ---------------------------------------------------------------------------
// C9: Spoofed `info.epoch_timestamp` ignored in favor of attested root
//     timestamp & `locktime_offset_secs == 0` rejected
// ---------------------------------------------------------------------------

#[tokio::test]
async fn c9_ignores_spoofed_info_epoch_timestamp_and_rejects_zero_locktime() {
    let spoof_ts = Arc::new(Mutex::new(Some(u64::MAX - 10)));
    let spoof_ic_ts = Arc::clone(&spoof_ts);
    let ic: InterceptFn = Arc::new(move |method, path, _req, resp| {
        if method == "GET" && path == "/v1/info" {
            if let Some(fake_ts) = *spoof_ic_ts.lock().unwrap() {
                if let Ok(mut info) = serde_json::from_slice::<FederationInfo>(resp) {
                    info.epoch_timestamp = fake_ts;
                    return respond_json(200, &serde_json::to_string(&info).unwrap());
                }
            }
        }
        None
    });

    let fed = spawn_single_proxy_fed(Network::Devnet, 31, ScrupleCashZkVerifier, ic).await;
    let genuine_ts = fed.engine.info().unwrap().epoch_timestamp;
    assert_eq!(genuine_ts, 1_800_000_000);

    let alice_dir = tempfile::tempdir().unwrap();
    let (mut alice, _) = Wallet::init(alice_dir.path(), Network::Devnet, None, None).unwrap();
    let joined = alice
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    // Spoofed `u64::MAX - 10` in `/v1/info` MUST be ignored in favor of ML-DSA-65 attested root timestamp!
    assert_eq!(joined.epoch_timestamp, genuine_ts);
    assert_eq!(
        alice.attested_epoch_timestamp(&fed.fed_id).unwrap(),
        genuine_ts
    );

    // Also test spoofed backward timestamp `1` in `/v1/info`!
    *spoof_ts.lock().unwrap() = Some(1);
    let synced = alice.sync_federation(&fed.fed_id).await.unwrap();
    assert_eq!(synced.epoch_timestamp, genuine_ts);

    fund_wallet(&fed, &mut alice, 100_000).await;

    // `locktime_offset_secs == 0` MUST be rejected to prevent accidental permanent lockup!
    let zero_err = alice
        .htlc_create_note(
            &fed.fed_id,
            20_000,
            [0x42; 32],
            alice.sqisign_pubkey(),
            0,
            "zero-locktime",
        )
        .await
        .unwrap_err();
    assert!(
        matches!(zero_err, WalletError::InvalidArgument(_)),
        "expected InvalidArgument for locktime_offset_secs == 0, got {zero_err:?}"
    );

    // Valid `htlc_create_note` with offset 600 MUST derive locktime strictly from attested timestamp!
    let (_send, lock) = alice
        .htlc_create_note(
            &fed.fed_id,
            20_000,
            [0x42; 32],
            alice.sqisign_pubkey(),
            600,
            "attested-ts",
        )
        .await
        .unwrap();
    assert_eq!(lock.locktime, genuine_ts + 600);

    // Monotonic anti-stale-root replay check: artificially advance persisted epoch_timestamp and
    // verify `sync_federation` rejects an older attested root!
    alice
        .data_mut()
        .federations
        .get_mut(&hex::encode(fed.fed_id))
        .unwrap()
        .last_attested_epoch_timestamp = genuine_ts + 50_000;
    let stale_err = alice.sync_federation(&fed.fed_id).await.unwrap_err();
    assert!(
        matches!(stale_err, WalletError::InvalidAttestation(_)),
        "expected InvalidAttestation on stale-root replay regression, got {stale_err:?}"
    );
}

// ---------------------------------------------------------------------------
// H6: Mismatched `MeltQuote` fields (`amount_grains`, `address`, `fee_reserve`)
//     and absurd `swap_fee_grains` spikes rejected
// ---------------------------------------------------------------------------

#[tokio::test]
async fn h6_rejects_mismatched_melt_quote_fields_and_fee_spikes() {
    #[derive(Clone, Copy)]
    enum H6Mode {
        Normal,
        TamperAmount,
        TamperAddress,
        InflateFeeReserve,
        InflateSwapFee,
    }
    let mode = Arc::new(Mutex::new(H6Mode::Normal));
    let mode_ic = Arc::clone(&mode);

    let ic: InterceptFn = Arc::new(move |method, path, _req, resp| {
        let m = *mode_ic.lock().unwrap();
        if method == "POST" && path == "/v1/melt/quote/xsl" {
            if let Ok(mut q) = serde_json::from_slice::<MeltQuote>(resp) {
                match m {
                    H6Mode::TamperAmount => {
                        q.amount_grains += 25_000;
                        return respond_json(200, &serde_json::to_string(&q).unwrap());
                    }
                    H6Mode::TamperAddress => {
                        q.address = format_address_bech32m(
                            Network::Devnet,
                            ADDR_VERSION_SQISIGN_L1,
                            &[0xFA; 32],
                        );
                        return respond_json(200, &serde_json::to_string(&q).unwrap());
                    }
                    H6Mode::InflateFeeReserve => {
                        q.fee_reserve_grains = 250_000;
                        return respond_json(200, &serde_json::to_string(&q).unwrap());
                    }
                    _ => {}
                }
            }
        }
        if method == "GET" && path == "/v1/info" && matches!(m, H6Mode::InflateSwapFee) {
            if let Ok(mut info) = serde_json::from_slice::<FederationInfo>(resp) {
                info.fees.swap_fee_grains = 150_000;
                return respond_json(200, &serde_json::to_string(&info).unwrap());
            }
        }
        None
    });

    let fed = spawn_single_proxy_fed(Network::Devnet, 41, ScrupleCashZkVerifier, ic).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, _) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
    alice
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    fund_wallet(&fed, &mut alice, 200_000).await;

    let dest = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x12; 32]);

    for bad_mode in [
        H6Mode::TamperAmount,
        H6Mode::TamperAddress,
        H6Mode::InflateFeeReserve,
    ] {
        *mode.lock().unwrap() = bad_mode;
        let err = alice
            .melt(&fed.fed_id, &dest, 50_000, MeltSpeed::Batched, false)
            .await
            .unwrap_err();
        assert!(
            matches!(err, WalletError::InvalidResponse(_)),
            "expected InvalidResponse for tampered MeltQuote, got {err:?}"
        );
        assert!(alice.data().pending_melts.is_empty());
        assert_eq!(alice.balance_for_federation(&fed.fed_id), 200_000);
    }

    // Swap fee spike above safety ceiling MUST be rejected before spending!
    *mode.lock().unwrap() = H6Mode::InflateSwapFee;
    let fee_err = alice
        .send(&fed.fed_id, 10_000, "fee-spike")
        .await
        .unwrap_err();
    assert!(
        matches!(fee_err, WalletError::InvalidResponse(_)),
        "expected InvalidResponse for absurd swap_fee_grains spike, got {fee_err:?}"
    );
    assert_eq!(alice.balance_for_federation(&fed.fed_id), 200_000);
}

// ---------------------------------------------------------------------------
// H7: Path-A fake Refunded with refund_leaf_index: Some(0) rejected,
//     Path-B mismatched change_leaf_indices.len() rejected, & WAL rollback
// ---------------------------------------------------------------------------

#[tokio::test]
async fn h7_poll_melt_rejects_malformed_path_a_b_refunds_and_rolls_back_404_pending_melt() {
    #[derive(Clone, Copy)]
    enum H7Mode {
        Normal,
        FakePathARefundWithLeaf,
        FakePathBRefundMissingChange,
        Return404MeltQuote,
    }
    let mode = Arc::new(Mutex::new(H7Mode::Normal));
    let mode_ic = Arc::clone(&mode);

    let ic: InterceptFn = Arc::new(move |method, path, _req, resp| {
        let m = *mode_ic.lock().unwrap();
        if method == "GET" && path.starts_with("/v1/melt/quote/xsl/") {
            match m {
                H7Mode::Normal => return None,
                H7Mode::FakePathARefundWithLeaf => {
                    if let Ok(mut q) = serde_json::from_slice::<MeltQuote>(resp) {
                        q.state = MeltState::Refunded;
                        q.refund_leaf_index = Some(0);
                        q.change_leaf_indices = vec![];
                        return respond_json(200, &serde_json::to_string(&q).unwrap());
                    }
                }
                H7Mode::FakePathBRefundMissingChange => {
                    if let Ok(mut q) = serde_json::from_slice::<MeltQuote>(resp) {
                        q.state = MeltState::Refunded;
                        q.refund_leaf_index = Some(0);
                        q.change_leaf_indices = vec![]; // missing expected change leaf!
                        return respond_json(200, &serde_json::to_string(&q).unwrap());
                    }
                }
                H7Mode::Return404MeltQuote => {
                    return respond_json(404, r#"{"code":404,"detail":"melt quote not found"}"#);
                }
            }
        }
        None
    });

    let fed = spawn_single_proxy_fed(Network::Devnet, 51, ScrupleCashZkVerifier, ic).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, _) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
    alice
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    fund_wallet(&fed, &mut alice, 200_000).await;

    let dest = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x33; 32]);

    // 1. Path-A melt (use_refund_note = false) with change: fake Refunded with `refund_leaf_index: Some(0)`
    //    MUST be rejected and MUST NEVER mark inputs `Spent`!
    let melt_a = alice
        .melt(&fed.fed_id, &dest, 50_000, MeltSpeed::Batched, false)
        .await
        .unwrap();
    *mode.lock().unwrap() = H7Mode::FakePathARefundWithLeaf;
    let err_a = alice
        .poll_melt(&fed.fed_id, &melt_a.quote.quote_id)
        .await
        .unwrap_err();
    assert!(
        matches!(err_a, WalletError::InvalidResponse(_)),
        "expected InvalidResponse for Path-A Refunded with refund_leaf_index: Some(0), got {err_a:?}"
    );
    // Input note MUST still be PendingMelt (NEVER marked Spent!)
    assert!(alice
        .data()
        .notes
        .iter()
        .any(|n| matches!(n.state, WalletNoteState::PendingMelt { .. })));
    assert!(!alice
        .data()
        .notes
        .iter()
        .any(|n| n.state == WalletNoteState::Spent));

    // 2. Path-B melt (use_refund_note = true) with 1 change note: mismatched `change_leaf_indices.len() == 0`
    //    MUST be rejected and MUST NEVER mark inputs `Spent`!
    *mode.lock().unwrap() = H7Mode::Normal;
    fund_wallet(&fed, &mut alice, 150_000).await;
    let melt_b = alice
        .melt(&fed.fed_id, &dest, 50_000, MeltSpeed::Batched, true)
        .await
        .unwrap();
    *mode.lock().unwrap() = H7Mode::FakePathBRefundMissingChange;
    let err_b = alice
        .poll_melt(&fed.fed_id, &melt_b.quote.quote_id)
        .await
        .unwrap_err();
    assert!(
        matches!(err_b, WalletError::InvalidResponse(_)),
        "expected InvalidResponse for Path-B mismatched change_leaf_indices.len(), got {err_b:?}"
    );
    assert!(
        alice
            .data()
            .notes
            .iter()
            .filter(|n| n.state == WalletNoteState::Spent)
            .count()
            == 0,
        "mismatched Path-B Refunded MUST NOT mark any input note Spent"
    );

    // 3. WAL rollback: an unsubmitted PendingMelt whose quote returns 404 while its input note is
    //    UNSPENT on `/v1/checkstate` MUST roll back cleanly in `recover_pending()`!
    *mode.lock().unwrap() = H7Mode::Normal;
    fund_wallet(&fed, &mut alice, 80_000).await;
    let note_c = alice
        .unspent_notes(&fed.fed_id)
        .into_iter()
        .find(|n| n.amount == 80_000)
        .unwrap();
    let nf_c = note_c.nullifier().unwrap();
    let fake_qid = "mlq_nonexistent_wal_rollback".to_string();
    for n in &mut alice.data_mut().notes {
        if n.id == note_c.id {
            n.state = WalletNoteState::PendingMelt {
                quote_id: fake_qid.clone(),
            };
        }
    }
    alice.data_mut().pending_melts.insert(
        fake_qid.clone(),
        PendingMeltRecord {
            quote_id: fake_qid.clone(),
            request_id: "req_wal_rollback".into(),
            fed_id: fed.fed_id,
            in_tree_id: note_c.tree_id,
            out_tree_id: note_c.tree_id,
            target_address: dest.clone(),
            amount_grains: 75_000,
            fee_reserve_grains: 5_000,
            input_note_ids: vec![note_c.id.clone()],
            input_nullifiers: vec![nf_c],
            pending_change_notes: vec![],
            pending_refund_note: None,
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            out_commitments: vec![],
            bind_digest: [0u8; 32],
            recovery_hints: vec![],
            submitted: false,
            state: MeltState::Unpaid,
            l1_txid: None,
        },
    );
    alice.save().unwrap();
    assert_eq!(alice.balance_for_federation(&fed.fed_id), 0);

    *mode.lock().unwrap() = H7Mode::Return404MeltQuote;
    let rec = alice.recover_pending().await.unwrap();
    assert!(
        rec.recovered_melts.contains(&fake_qid),
        "expected rolled-back melt in recovered_melts, got {rec:?}"
    );
    assert!(!alice.data().pending_melts.contains_key(&fake_qid));
    assert_eq!(
        alice.balance_for_federation(&fed.fed_id),
        80_000,
        "WAL rollback MUST restore input note to Unspent"
    );
}

// ---------------------------------------------------------------------------
// H8: `verify_swap_response` binds `request_id` & `out_tree_id`, and exact-amount
//     (`change == 0`) `send()` verifies recipient leaf via subtree BEFORE marking
//     inputs `Spent` or deleting `PendingSendRecord`!
// ---------------------------------------------------------------------------

#[tokio::test]
async fn h8_verify_swap_response_and_exact_send_rejects_replayed_epoch_attestation() {
    let replayed_swap: Arc<Mutex<Option<SwapResponse>>> = Arc::new(Mutex::new(None));
    let replayed_ic = Arc::clone(&replayed_swap);

    let ic: InterceptFn = Arc::new(move |method, path, req_body, _resp| {
        if method == "PRE:POST" && path == "/v1/swap" {
            if let Some(mut forged) = replayed_ic.lock().unwrap().clone() {
                // Match caller's request_id so it passes `verify_swap_response` and MUST be caught
                // by unconditional recipient subtree verification!
                if let Ok(req_val) = serde_json::from_slice::<serde_json::Value>(req_body) {
                    if let Some(rid) = req_val.get("request_id").and_then(|v| v.as_str()) {
                        forged.request_id = rid.to_string();
                    }
                }
                return respond_json(200, &serde_json::to_string(&forged).unwrap());
            }
        }
        None
    });

    let fed = spawn_single_proxy_fed(Network::Devnet, 61, ScrupleCashZkVerifier, ic).await;
    let info = fed.engine.info().unwrap();

    // 1. Direct unit test: `verify_swap_response` rejects wrong `request_id` and wrong `out_tree_id`.
    let root0 = fed.engine.merkle_root(0).unwrap();
    let sample_resp = SwapResponse {
        request_id: "req_real".into(),
        out_tree_id: 0,
        leaf_indices: vec![0],
        new_root: root0.anchor_root,
        epoch_id: root0.epoch_id,
        epoch_timestamp: root0.epoch_timestamp,
        guardian_sigs: root0.guardian_sigs.clone(),
    };
    assert!(matches!(
        verify_swap_response(&info, &sample_resp, 1, "req_other", 0),
        Err(WalletError::InvalidResponse(_))
    ));
    assert!(matches!(
        verify_swap_response(&info, &sample_resp, 1, "req_real", 1),
        Err(WalletError::InvalidResponse(_))
    ));

    // 2. Live HTTP exact-amount `send()` (`change_grains == 0`):
    //    Mint a 50,000-grain note -> leaf_count == 1 (leaf 0 = Alice's note, genuine ML-DSA-65 root).
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, _) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
    alice
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    fund_wallet(&fed, &mut alice, 50_000).await;

    // Capture the genuine historical ML-DSA-65 attested root at leaf_count == 1 (leaf 0 is NOT recip_cm!).
    let hist_root = fed.engine.merkle_root(0).unwrap();
    assert_eq!(hist_root.leaf_count, 1);
    *replayed_swap.lock().unwrap() = Some(SwapResponse {
        request_id: String::new(), // patched dynamically by interceptor
        out_tree_id: 0,
        leaf_indices: vec![0], // leaf_count == 0 + 1 == 1 matches genuine `hist_root`!
        new_root: hist_root.anchor_root,
        epoch_id: hist_root.epoch_id,
        epoch_timestamp: hist_root.epoch_timestamp,
        guardian_sigs: hist_root.guardian_sigs,
    });

    // Exact-amount send: 49,999 + 1 swap_fee == 50,000 -> `change_grains == 0`!
    let err = alice
        .send(&fed.fed_id, 49_999, "exact-amount-h8")
        .await
        .unwrap_err();
    assert!(
        matches!(err, WalletError::InvalidSubtree(_)),
        "exact-amount send() MUST verify recipient leaf via subtree and reject replayed attestation, got {err:?}"
    );
    // Input note MUST NOT be marked Spent, and WAL PendingSendRecord MUST remain intact!
    assert_eq!(alice.data().pending_sends.len(), 1);
    assert!(alice
        .data()
        .notes
        .iter()
        .all(|n| n.state != WalletNoteState::Spent));

    // Disable replay attack -> `recover_pending()` cleanly completes the real swap and delivers valid token!
    *replayed_swap.lock().unwrap() = None;
    let rec = alice.recover_pending().await.unwrap();
    assert_eq!(rec.recovered_sends.len(), 1);
    assert!(alice.data().pending_sends.is_empty());
}

// ---------------------------------------------------------------------------
// H9: Single lying guardian returning `Spent` does NOT wipe local notes in
//     `sync_note_states`, and lying guardian returning empty `/v1/restore`
//     does NOT drop restored notes!
// ---------------------------------------------------------------------------

#[tokio::test]
async fn h9_single_lying_guardian_cannot_wipe_notes_or_hide_restore_hints() {
    // Guardian 0 is Byzantine: lies `SPENT` on every `/v1/checkstate`, returns empty `hints: []`
    // on `/v1/restore`, and returns absurd `swap_fee_grains = 999_999` on `/v1/info`!
    let liar_ic: InterceptFn = Arc::new(|method, path, _req, resp| {
        if method == "POST" && path == "/v1/checkstate" {
            if let Ok(mut cs) = serde_json::from_slice::<CheckStateResponse>(resp) {
                cs.states.fill(NullifierState::Spent);
                return respond_json(200, &serde_json::to_string(&cs).unwrap());
            }
        }
        if method == "POST" && path == "/v1/restore" {
            let empty = RestoreResponse { hints: vec![] };
            return respond_json(200, &serde_json::to_string(&empty).unwrap());
        }
        if method == "GET" && path == "/v1/info" {
            if let Ok(mut info) = serde_json::from_slice::<FederationInfo>(resp) {
                info.fees.swap_fee_grains = 999_999;
                return respond_json(200, &serde_json::to_string(&info).unwrap());
            }
        }
        None
    });

    let fed = spawn_multi_proxy_fed(
        Network::Devnet,
        71,
        [
            liar_ic,
            honest_interceptor(),
            honest_interceptor(),
            honest_interceptor(),
        ],
    )
    .await;
    let fed_id = fed.fed_id;

    let alice_dir = tempfile::tempdir().unwrap();
    let (mut alice, alice_mnemonic) =
        Wallet::init(alice_dir.path(), Network::Devnet, None, None).unwrap();
    // Join with lying guardian 0 FIRST! Quorum `/v1/info` MUST adopt honest `swap_fee_grains = 1`!
    let joined = alice.join_federation(&fed.urls, None).await.unwrap();
    assert_eq!(joined.fees.swap_fee_grains, 1);

    // Mint 100,000 grains for Alice.
    fund_wallet(&fed, &mut alice, 100_000).await;
    assert_eq!(alice.balance_for_federation(&fed_id), 100_000);

    // H9: `sync_note_states` MUST NOT mark Alice's note Spent despite lying Guardian 0 at index 0!
    let marked = alice.sync_note_states(&fed_id).await.unwrap();
    assert_eq!(marked, 0);
    assert_eq!(alice.balance_for_federation(&fed_id), 100_000);

    // H9: `restore_from_mnemonic` starting from lying Guardian 0 MUST union hints across
    // `>= N - M + 1` guardians and require quorum `Spent` before skipping -> restores full 100,000!
    let restore_dir = tempfile::tempdir().unwrap();
    let (restored, summaries) = Wallet::restore_from_mnemonic(
        restore_dir.path(),
        Network::Devnet,
        &alice_mnemonic,
        None,
        std::slice::from_ref(&fed.urls[0]),
        Some(16),
    )
    .await
    .unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].unspent_notes_restored, 1);
    assert_eq!(summaries[0].restored_balance_grains, 100_000);
    assert_eq!(restored.balance_for_federation(&fed_id), 100_000);
}

// ---------------------------------------------------------------------------
// PR #1 Review #4: `poll_mint_quote` survives lagging, 404, or Byzantine
//                  guardians and prefers the most progressed valid state.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pr1_review_4_poll_mint_quote_survives_lagging_and_byzantine_guardians() {
    #[derive(Clone, Copy)]
    enum PollFault {
        Honest,
        NotFound404,
        StripSigs,
        LaggingUnpaid,
        WrongQuoteId,
    }

    let g0_fault = Arc::new(Mutex::new(PollFault::Honest));
    let g1_fault = Arc::new(Mutex::new(PollFault::Honest));
    let g2_fault = Arc::new(Mutex::new(PollFault::Honest));
    let g3_fault = Arc::new(Mutex::new(PollFault::Honest));

    let make_ic = |fault: Arc<Mutex<PollFault>>| -> InterceptFn {
        Arc::new(move |method, path, _req, resp| {
            if method == "GET" && path.starts_with("/v1/mint/quote/xsl/") {
                match *fault.lock().unwrap() {
                    PollFault::Honest => return None,
                    PollFault::NotFound404 => {
                        return respond_json(
                            404,
                            r#"{"code":404,"detail":"quote not yet replicated"}"#,
                        );
                    }
                    PollFault::StripSigs => {
                        if let Ok(mut q) = serde_json::from_slice::<MintQuote>(resp) {
                            q.guardian_sigs.clear();
                            return respond_json(200, &serde_json::to_string(&q).unwrap());
                        }
                    }
                    PollFault::LaggingUnpaid => {
                        if let Ok(mut q) = serde_json::from_slice::<MintQuote>(resp) {
                            q.state = MintQuoteState::Unpaid;
                            q.confirmations = 0;
                            q.credited_grains = 0;
                            q.l1_txid = None;
                            return respond_json(200, &serde_json::to_string(&q).unwrap());
                        }
                    }
                    PollFault::WrongQuoteId => {
                        if let Ok(mut q) = serde_json::from_slice::<MintQuote>(resp) {
                            q.quote_id = "mq_wrong_id".to_string();
                            return respond_json(200, &serde_json::to_string(&q).unwrap());
                        }
                    }
                }
            }
            None
        })
    };

    let fed = spawn_multi_proxy_fed(
        Network::Devnet,
        81,
        [
            make_ic(Arc::clone(&g0_fault)),
            make_ic(Arc::clone(&g1_fault)),
            make_ic(Arc::clone(&g2_fault)),
            make_ic(Arc::clone(&g3_fault)),
        ],
    )
    .await;
    let fed_id = fed.fed_id;

    let dir = tempfile::tempdir().unwrap();
    let (mut wallet, _) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
    wallet.join_federation(&fed.urls, None).await.unwrap();

    // Create quote and fund L1 deposit so backing engine transitions quote to `Paid`.
    let q = wallet.mint_quote(&fed_id, 75_000).await.unwrap();
    confirm_deposit(&fed.rpc, &fed.engine, &q.address, 75_000);

    // Case 1: g0 returns 404, g1 strips guardian_sigs, g2 returns wrong quote_id, g3 is honest Paid.
    *g0_fault.lock().unwrap() = PollFault::NotFound404;
    *g1_fault.lock().unwrap() = PollFault::StripSigs;
    *g2_fault.lock().unwrap() = PollFault::WrongQuoteId;
    *g3_fault.lock().unwrap() = PollFault::Honest;
    let polled = wallet.poll_mint_quote(&fed_id, &q.quote_id).await.unwrap();
    assert_eq!(polled.state, MintQuoteState::Paid);
    assert_eq!(polled.credited_grains, 75_000);

    // Case 2: g0 returns lagging valid-signed Unpaid, g1 returns 404, g2 strips sigs, g3 is Paid.
    // `poll_mint_quote` MUST prefer Paid over lagging Unpaid!
    *g0_fault.lock().unwrap() = PollFault::LaggingUnpaid;
    *g1_fault.lock().unwrap() = PollFault::NotFound404;
    *g2_fault.lock().unwrap() = PollFault::StripSigs;
    *g3_fault.lock().unwrap() = PollFault::Honest;
    let polled_lag = wallet.poll_mint_quote(&fed_id, &q.quote_id).await.unwrap();
    assert_eq!(polled_lag.state, MintQuoteState::Paid);

    // Case 3: When ALL guardians fail attestation, `poll_mint_quote` MUST still fail cleanly.
    *g0_fault.lock().unwrap() = PollFault::StripSigs;
    *g1_fault.lock().unwrap() = PollFault::StripSigs;
    *g2_fault.lock().unwrap() = PollFault::StripSigs;
    *g3_fault.lock().unwrap() = PollFault::StripSigs;
    let err_all = wallet
        .poll_mint_quote(&fed_id, &q.quote_id)
        .await
        .unwrap_err();
    assert!(
        matches!(err_all, WalletError::InvalidAttestation(_)),
        "expected InvalidAttestation when all guardians strip sigs, got {err_all:?}"
    );

    // Case 4: `Wallet::mint` succeeds even while g0 is lagging Unpaid, g1 returns 404, and g2 strips sigs.
    *g0_fault.lock().unwrap() = PollFault::LaggingUnpaid;
    *g1_fault.lock().unwrap() = PollFault::NotFound404;
    *g2_fault.lock().unwrap() = PollFault::StripSigs;
    *g3_fault.lock().unwrap() = PollFault::Honest;
    let (note, _resp) = wallet.mint(&fed_id, &q.quote_id).await.unwrap();
    assert_eq!(note.amount, 75_000);
    assert_eq!(wallet.balance_for_federation(&fed_id), 75_000);
}

// ---------------------------------------------------------------------------
// PR #1 Review #5: Cap client-side signature vectors against CPU DoS.
// ---------------------------------------------------------------------------

#[test]
fn pr1_review_5_rejects_oversized_signature_vectors() {
    let fix = build_engine_3of4(Network::Devnet, 91, ScrupleCashZkVerifier, &[], &[]);
    let info = fix.engine.info().unwrap();
    let signers = &fix.signers;
    assert_eq!(info.custody.guardians_total, 4);

    // 1. `verify_quorum_epoch_attestation`: 4 valid sigs pass; 5 sigs (> guardians_total) fail immediately.
    let anchor_root = [0x42u8; 32];
    let epoch_digest =
        epoch_attestation_digest(&info.federation_id, 1, 1_800_000_100, 0, 1, &anchor_root);
    let mut epoch_sigs: Vec<GuardianSignature> = signers
        .iter()
        .map(|s| s.sign(&epoch_digest).unwrap())
        .collect();
    verify_quorum_epoch_attestation(&info, 1, 1_800_000_100, 0, 1, &anchor_root, &epoch_sigs)
        .expect("exact guardians_total (4) valid sigs must succeed");

    // Adding even 1 extra entry (len == 5 > guardians_total == 4) must be rejected.
    epoch_sigs.push(GuardianSignature {
        guardian_id: 99,
        signature: vec![0xAA; 64],
    });
    let err_epoch =
        verify_quorum_epoch_attestation(&info, 1, 1_800_000_100, 0, 1, &anchor_root, &epoch_sigs)
            .unwrap_err();
    assert!(
        matches!(err_epoch, WalletError::InvalidAttestation(_)),
        "expected InvalidAttestation for oversized epoch sigs (5 > 4), got {err_epoch:?}"
    );

    // Large bogus vector (DoS payload) must also be rejected immediately.
    let dos_sigs: Vec<GuardianSignature> = (0..512)
        .map(|i| GuardianSignature {
            guardian_id: (i % 4) as u8,
            signature: vec![0u8; 3309],
        })
        .collect();
    let err_epoch_dos =
        verify_quorum_epoch_attestation(&info, 1, 1_800_000_100, 0, 1, &anchor_root, &dos_sigs)
            .unwrap_err();
    assert!(matches!(err_epoch_dos, WalletError::InvalidAttestation(_)));

    // 2. `verify_mint_quote_sigs`: 4 valid sigs pass; 5 sigs (> guardians_total) fail immediately.
    let addr = format_address_bech32m(
        Network::Devnet,
        ADDR_VERSION_MULTISIG_SQISIGN_L1,
        &[0x55; 32],
    );
    let mq_digest = compute_mint_quote_attestation_digest(
        &info.federation_id,
        "mq_test_oversized",
        &addr,
        100_000,
        1_800_003_600,
    );
    let valid_mq_sigs: Vec<GuardianSignature> = signers
        .iter()
        .map(|s| s.sign(&mq_digest).unwrap())
        .collect();
    let mut quote = MintQuote {
        quote_id: "mq_test_oversized".to_string(),
        address: addr,
        amount_grains: 100_000,
        credited_grains: 0,
        confirmations: 0,
        required_confirmations: 3,
        state: MintQuoteState::Unpaid,
        expiry_unix: 1_800_003_600,
        monitor_until_unix: 1_800_010_000,
        l1_txid: None,
        claim_pubkey: None,
        guardian_sigs: valid_mq_sigs,
        additional_quote_ids: Vec::new(),
    };
    verify_mint_quote_sigs(&info, &quote)
        .expect("exact guardians_total (4) valid mint quote sigs must succeed");

    quote.guardian_sigs.push(GuardianSignature {
        guardian_id: 99,
        signature: vec![0xBB; 64],
    });
    let err_mq = verify_mint_quote_sigs(&info, &quote).unwrap_err();
    assert!(
        matches!(err_mq, WalletError::InvalidAttestation(_)),
        "expected InvalidAttestation for oversized mint quote sigs (5 > 4), got {err_mq:?}"
    );

    quote.guardian_sigs = dos_sigs;
    let err_mq_dos = verify_mint_quote_sigs(&info, &quote).unwrap_err();
    assert!(matches!(err_mq_dos, WalletError::InvalidAttestation(_)));
}

// ---------------------------------------------------------------------------
// PR #1 Review #13: WAN-friendly retry backoff in `mint_quote` cross-check.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pr1_review_13_mint_quote_crosscheck_recovers_after_delayed_peer_replication() {
    // Simulate WAN replication lag: peers 1, 2, 3 return 404 on their first 2 GET attempts
    // (exceeding the old single 50ms retry) and succeed on the 3rd attempt.
    let make_lagging_peer = || -> InterceptFn {
        let gets = Arc::new(AtomicUsize::new(0));
        Arc::new(move |method, path, _req, _resp| {
            if method == "PRE:GET" && path.starts_with("/v1/mint/quote/xsl/") {
                let n = gets.fetch_add(1, Ordering::SeqCst);
                if n < 2 {
                    return respond_json(
                        404,
                        r#"{"code":404,"detail":"CommitQc not yet persisted on peer"}"#,
                    );
                }
            }
            None
        })
    };

    let fed = spawn_multi_proxy_fed(
        Network::Devnet,
        101,
        [
            honest_interceptor(),
            make_lagging_peer(),
            make_lagging_peer(),
            make_lagging_peer(),
        ],
    )
    .await;

    let dir = tempfile::tempdir().unwrap();
    let (mut wallet, _) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
    wallet.join_federation(&fed.urls, None).await.unwrap();

    let q = wallet
        .mint_quote(&fed.fed_id, 50_000)
        .await
        .expect("mint_quote cross-check must succeed on 3rd attempt with WAN retry backoff");
    assert_eq!(q.amount_grains, 50_000);
}

// ---------------------------------------------------------------------------
// PR #16 Adversarial Review Regressions:
// 1. Fast Byzantine /v1/info guardian_id swap + active_tree_id in retired_trees
// 2. Corrupt subtree cache poisoning + non-canonical bucket_height=0 fallback
// 3. HTTP redirect refusal (Policy::none)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pr16_fast_byzantine_guardian_id_swap_and_active_in_retired_trees_blocked() {
    #[derive(Clone, Copy)]
    enum AttackMode {
        Off,
        SwapGuardianIds,
        InjectActiveAsRetired,
    }
    let mode = Arc::new(Mutex::new(AttackMode::Off));
    let mode_g0 = Arc::clone(&mode);

    let g0_ic: InterceptFn = Arc::new(move |method, path, _req, resp| {
        if method == "GET" && path == "/v1/info" {
            let m = *mode_g0.lock().unwrap();
            if let Ok(mut info) = serde_json::from_slice::<FederationInfo>(resp) {
                match m {
                    AttackMode::Off => return None,
                    AttackMode::SwapGuardianIds => {
                        let id0 = info.custody.guardians[0].guardian_id;
                        let id1 = info.custody.guardians[1].guardian_id;
                        info.custody.guardians[0].guardian_id = id1;
                        info.custody.guardians[1].guardian_id = id0;
                        return respond_json(200, &serde_json::to_string(&info).unwrap());
                    }
                    AttackMode::InjectActiveAsRetired => {
                        info.trees
                            .retired_trees
                            .push(scruple_cash_core::RetiredTreeInfo {
                                tree_id: info.trees.active_tree_id,
                                final_root: [0xAA; 32],
                                leaf_count: 1,
                                retired_at_epoch: 1,
                                sunset_unix: 2_000_000_000,
                            });
                        return respond_json(200, &serde_json::to_string(&info).unwrap());
                    }
                }
            }
        }
        None
    });

    let fed = spawn_multi_proxy_fed(
        Network::Devnet,
        116,
        [
            g0_ic,
            honest_interceptor(),
            honest_interceptor(),
            honest_interceptor(),
        ],
    )
    .await;
    let fed_id = fed.fed_id;

    let dir = tempfile::tempdir().unwrap();
    let (mut wallet, _) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
    let initial = wallet.join_federation(&fed.urls, None).await.unwrap();
    let honest_id_pks: Vec<(u8, Vec<u8>)> = initial
        .custody
        .guardians
        .iter()
        .map(|g| (g.guardian_id, g.mldsa65_pk.clone()))
        .collect();

    // Attack 1: Byzantine G0 swaps guardian_ids while 3 honest peers remain honest.
    // Speculative sync must NOT adopt G0's poisoned info or brick subsequent syncs!
    *mode.lock().unwrap() = AttackMode::SwapGuardianIds;
    for _ in 0..3 {
        let synced = wallet
            .sync_federation(&fed_id)
            .await
            .expect("honest quorum must defeat fast Byzantine guardian_id swap");
        let got_id_pks: Vec<(u8, Vec<u8>)> = synced
            .custody
            .guardians
            .iter()
            .map(|g| (g.guardian_id, g.mldsa65_pk.clone()))
            .collect();
        assert_eq!(got_id_pks, honest_id_pks);
    }

    // Attack 2: Byzantine G0 injects active_tree_id into retired_trees.
    *mode.lock().unwrap() = AttackMode::InjectActiveAsRetired;
    let synced2 = wallet
        .sync_federation(&fed_id)
        .await
        .expect("honest quorum must reject active_tree_id in retired_trees");
    assert!(!synced2
        .trees
        .retired_trees
        .iter()
        .any(|t| t.tree_id == synced2.trees.active_tree_id));
}

#[tokio::test]
async fn pr16_corrupt_subtree_does_not_poison_cache_and_bucket_height_zero_falls_back() {
    #[derive(Clone, Copy)]
    enum SubtreeAttack {
        Off,
        CorruptLeaves,
        ShrinkToSingleLeafBucket,
    }
    let mode = Arc::new(Mutex::new(SubtreeAttack::Off));
    let mode_g0 = Arc::clone(&mode);
    let corrupt_hits = Arc::new(AtomicUsize::new(0));
    let corrupt_hits_g0 = Arc::clone(&corrupt_hits);
    let shrink_hits = Arc::new(AtomicUsize::new(0));
    let shrink_hits_g0 = Arc::clone(&shrink_hits);

    let g0_ic: InterceptFn = Arc::new(move |method, path, _req, resp| {
        if method == "GET" && path.starts_with("/v1/merkle/subtree/") {
            let m = *mode_g0.lock().unwrap();
            if let Ok(mut sub) =
                serde_json::from_slice::<scruple_cash_core::MerkleSubtreeResponse>(resp)
            {
                match m {
                    SubtreeAttack::Off => return None,
                    SubtreeAttack::CorruptLeaves => {
                        corrupt_hits_g0.fetch_add(1, Ordering::SeqCst);
                        // Keep honest anchor_root + guardian_sigs, corrupt every leaf so
                        // extraction fails; cache MUST NOT be poisoned by this unverified response!
                        for leaf in &mut sub.leaves {
                            leaf[0] ^= 0xFF;
                        }
                        return respond_json(200, &serde_json::to_string(&sub).unwrap());
                    }
                    SubtreeAttack::ShrinkToSingleLeafBucket => {
                        // Return a cryptographically valid bucket_height = 0 subtree for the
                        // recipient leaf (the highest populated leaf in the 2-output swap)
                        // so `recip_subtree` verifies for recipient_leaf while failing for
                        // change_leaf (recip_leaf - 1) — same-bucket change reuse MUST detect
                        // non-canonical bucket_height and fall back cleanly instead of wedging!
                        let target_leaf = sub
                            .leaves
                            .iter()
                            .rposition(|l| *l != [0u8; 32])
                            .unwrap_or(0);
                        if sub.leaves.len() > target_leaf && sub.bucket_height > 0 {
                            shrink_hits_g0.fetch_add(1, Ordering::SeqCst);
                            let mut level = sub.leaves.clone();
                            let mut siblings = Vec::new();
                            let mut idx = target_leaf;
                            for _ in 0..sub.bucket_height {
                                siblings.push(level[idx ^ 1]);
                                let half = level.len() / 2;
                                for i in 0..half {
                                    level[i] = scruple_cash_core::merkle_node_hash(
                                        &level[2 * i],
                                        &level[2 * i + 1],
                                    );
                                }
                                level.truncate(half);
                                idx >>= 1;
                            }
                            siblings.extend_from_slice(&sub.upper_siblings);
                            sub.bucket_height = 0;
                            sub.bucket_index = target_leaf as u32;
                            sub.leaves = vec![sub.leaves[target_leaf]];
                            sub.upper_siblings = siblings;
                            return respond_json(200, &serde_json::to_string(&sub).unwrap());
                        }
                    }
                }
            }
        }
        None
    });

    let fed = spawn_multi_proxy_fed(
        Network::Devnet,
        117,
        [
            g0_ic,
            honest_interceptor(),
            honest_interceptor(),
            honest_interceptor(),
        ],
    )
    .await;
    let fed_id = fed.fed_id;

    let dir = tempfile::tempdir().unwrap();
    let (mut wallet, _) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
    wallet.join_federation(&fed.urls, None).await.unwrap();
    fund_wallet(&fed, &mut wallet, 50_000).await;

    // 1. Corrupt subtree on G0 must not poison rec.cached_subtrees; failover to honest G1..G3 succeeds.
    *mode.lock().unwrap() = SubtreeAttack::CorruptLeaves;
    let res1 = wallet
        .send(&fed_id, 10_000, "corrupt-subtree-failover")
        .await
        .expect("failover must recover from Byzantine corrupt subtree without cache poisoning");
    assert_eq!(res1.amount_grains, 10_000);
    assert!(res1.change_grains > 0);
    assert!(
        corrupt_hits.load(Ordering::SeqCst) >= 1,
        "test must actually exercise G0's corrupt subtree response"
    );

    // 2. Non-canonical bucket_height=0 subtree on G0 must not wedge same-bucket change verification.
    *mode.lock().unwrap() = SubtreeAttack::ShrinkToSingleLeafBucket;
    let res2 = wallet
        .send(&fed_id, 10_000, "bucket-height-fallback")
        .await
        .expect("same-bucket change check must fall back when bucket_height != 10");
    assert_eq!(res2.amount_grains, 10_000);
    assert!(res2.change_grains > 0);
    assert!(
        shrink_hits.load(Ordering::SeqCst) >= 1,
        "test must actually exercise G0's bucket_height=0 response"
    );
}

#[tokio::test]
async fn pr16_http_client_refuses_redirects() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_srv = Arc::clone(&target_hits);

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = target_listener.accept().await {
            target_hits_srv.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await;
        }
    });

    let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redir_addr = redir_listener.local_addr().unwrap();
    let redir_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = redir_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{target_addr}/v1/info\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = s.write_all(resp.as_bytes()).await;
        }
    });

    let client =
        scruple_cash_wallet::FederationClient::new(vec![format!("http://{redir_addr}")]).unwrap();
    let err = client
        .info_at(0)
        .await
        .expect_err("307 redirect must be rejected, not followed");
    assert!(
        matches!(err, WalletError::Api { status: 307, .. }),
        "expected HTTP 307 API error, got {err:?}"
    );
    assert_eq!(
        target_hits.load(Ordering::SeqCst),
        0,
        "redirect target must NEVER be contacted"
    );

    redir_task.abort();
    target_task.abort();
}

// ---------------------------------------------------------------------------
// GHSA-95wp-qp58-cmvp: Owner-bound mint quotes + SQIsign claim auth end-to-end
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ghsa_95wp_attacker_wallet_cannot_steal_victim_paid_quote_and_tampered_claim_pk_rejected() {
    let swap_claim_pk = Arc::new(Mutex::new(false));
    let swap_flag = Arc::clone(&swap_claim_pk);
    let (evil_pk, _evil_sk) = generate_keypair_from_seed([0xD1u8; 32]);

    let g0_ic: InterceptFn = Arc::new(move |method, path, _req_body, resp_body| {
        if method == "POST" && path == "/v1/mint/quote/xsl" && *swap_flag.lock().unwrap() {
            if let Ok(mut q) = serde_json::from_slice::<MintQuote>(resp_body) {
                q.claim_pubkey = Some(evil_pk);
                return respond_json(200, &serde_json::to_string(&q).unwrap());
            }
        }
        None
    });

    let fed = spawn_multi_proxy_fed(
        Network::Devnet,
        95,
        [
            g0_ic,
            honest_interceptor(),
            honest_interceptor(),
            honest_interceptor(),
        ],
    )
    .await;
    let fed_id = fed.engine.federation_id();

    let victim_dir = tempfile::tempdir().unwrap();
    let (mut victim, _) = Wallet::init(victim_dir.path(), Network::Devnet, None, None).unwrap();
    victim.join_federation(&fed.urls, None).await.unwrap();

    let attacker_dir = tempfile::tempdir().unwrap();
    let (mut attacker, _) = Wallet::init(attacker_dir.path(), Network::Devnet, None, None).unwrap();
    attacker.join_federation(&fed.urls, None).await.unwrap();

    // 1. Malicious guardian tampering with `claim_pubkey` in MintQuote response is rejected BEFORE deposit.
    *swap_claim_pk.lock().unwrap() = true;
    let tamper_err = victim.mint_quote(&fed_id, 50_000).await.unwrap_err();
    assert!(
        matches!(tamper_err, WalletError::InvalidResponse(_)),
        "expected InvalidResponse when guardian substitutes claim_pubkey, got {tamper_err:?}"
    );
    *swap_claim_pk.lock().unwrap() = false;

    // 2. Victim creates an honest quote and pays it on L1 -> PAID.
    let quote = victim.mint_quote(&fed_id, 50_000).await.unwrap();
    assert!(quote.claim_pubkey.is_some());
    confirm_deposit(&fed.rpc, &fed.engine, &quote.address, 50_000);

    // 3. Separate attacker wallet CANNOT steal the PAID quote via Wallet::mint().
    let steal_err = attacker.mint(&fed_id, &quote.quote_id).await.unwrap_err();
    assert!(
        matches!(steal_err, WalletError::InvalidArgument(_)),
        "attacker wallet must fail to claim victim's quote, got {steal_err:?}"
    );

    // 4. Raw unauthenticated HTTP POST /v1/mint/xsl from attacker also returns 401 Unauthorized.
    let raw_http = reqwest::Client::new();
    let unauth_resp = raw_http
        .post(format!("{}/v1/mint/xsl", fed.urls[0]))
        .json(&MintRequest {
            quote_id: quote.quote_id.clone(),
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount: 50_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: compute_note_id(&[0xAA; 32]),
                recovery_hint: None,
            }],
            claim_sig: None,
        })
        .send()
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), 401);

    // 5. Legitimate victim wallet mints the PAID quote cleanly.
    let (note, _resp) = victim.mint(&fed_id, &quote.quote_id).await.unwrap();
    assert_eq!(note.amount, 50_000);

    // 6. Top-up L1 deposit to the same address creates a supplemental quote inheriting victim's claim_pubkey:
    //    attacker STILL cannot claim it, while victim claims it via `mint(&fed_id, &quote.quote_id)`.
    confirm_deposit(&fed.rpc, &fed.engine, &quote.address, 25_000);
    let polled_parent = victim
        .poll_mint_quote(&fed_id, &quote.quote_id)
        .await
        .unwrap();
    assert_eq!(polled_parent.additional_quote_ids.len(), 1);
    let sup_id = polled_parent.additional_quote_ids[0].clone();

    assert!(attacker.mint(&fed_id, &sup_id).await.is_err());
    let (sup_note, _sup_resp) = victim.mint(&fed_id, &sup_id).await.unwrap();
    assert_eq!(sup_note.amount, 25_000);
}

// ---------------------------------------------------------------------------
// Issue #35: HTLC preimage disclosure across Byzantine & mixed-upgrade guardians
// ---------------------------------------------------------------------------

#[tokio::test]
async fn htlc_preimage_disclosure_ignores_byzantine_preimages_and_accepts_single_honest_guardian() {
    #[derive(Clone, Copy)]
    enum GuardianMode {
        Honest,
        BogusPreimage,
        StripPreimages,
        Pruned,
    }

    let modes = Arc::new(Mutex::new([
        GuardianMode::BogusPreimage,
        GuardianMode::Honest,
        GuardianMode::Honest,
        GuardianMode::Honest,
    ]));

    let make_ic = |idx: usize| -> InterceptFn {
        let modes = Arc::clone(&modes);
        Arc::new(move |method, path, _req, resp| {
            if method == "POST" && path == "/v1/checkstate" {
                let mode = modes.lock().unwrap()[idx];
                match mode {
                    GuardianMode::Honest => return None,
                    GuardianMode::BogusPreimage => {
                        if let Ok(mut cs) = serde_json::from_slice::<CheckStateResponse>(resp) {
                            cs.preimages = cs
                                .states
                                .iter()
                                .map(|st| (*st == NullifierState::Spent).then_some([0xEEu8; 32]))
                                .collect();
                            return respond_json(200, &serde_json::to_string(&cs).unwrap());
                        }
                    }
                    GuardianMode::StripPreimages => {
                        if let Ok(mut cs) = serde_json::from_slice::<CheckStateResponse>(resp) {
                            cs.preimages.clear();
                            return respond_json(200, &serde_json::to_string(&cs).unwrap());
                        }
                    }
                    GuardianMode::Pruned => {
                        if let Ok(mut cs) = serde_json::from_slice::<CheckStateResponse>(resp) {
                            cs.states.fill(NullifierState::Pruned);
                            cs.preimages.clear();
                            return respond_json(200, &serde_json::to_string(&cs).unwrap());
                        }
                    }
                }
            }
            None
        })
    };

    let fed = spawn_multi_proxy_fed(
        Network::Devnet,
        96,
        [make_ic(0), make_ic(1), make_ic(2), make_ic(3)],
    )
    .await;
    let fed_id = fed.fed_id;

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let (mut alice, _) = Wallet::init(alice_dir.path(), Network::Devnet, None, None).unwrap();
    let (mut bob, _) = Wallet::init(bob_dir.path(), Network::Devnet, None, None).unwrap();
    alice.join_federation(&fed.urls, None).await.unwrap();
    bob.join_federation(&fed.urls, None).await.unwrap();
    fund_wallet(&fed, &mut alice, 100_000).await;

    let preimage = [0x5Au8; 32];
    let digest = compute_htlc_digest(&preimage);
    let (send_res, _) = alice
        .htlc_create_note(
            &fed_id,
            50_000,
            digest,
            bob.sqisign_pubkey(),
            600,
            "htlc-02",
        )
        .await
        .unwrap();

    // Before claim: honest quorum reports Unspent.
    assert_eq!(
        alice.htlc_check_preimage(&send_res.token).await.unwrap(),
        HtlcPreimageStatus::Unspent
    );

    // Bob claims the HTLC note.
    let _ = bob.htlc_claim(&send_res.token, preimage).await.unwrap();

    // Case 1: Guardian 0 returns a bogus preimage (`[0xEE; 32]`); wallet rejects it and returns
    // the verified real preimage from the honest guardians!
    assert_eq!(
        alice.htlc_check_preimage(&send_res.token).await.unwrap(),
        HtlcPreimageStatus::Claimed { preimage }
    );

    // Case 2 (rolling upgrade): 3 guardians strip `preimages` (simulating older mints returning
    // SPENT only), while just 1 honest upgraded guardian discloses the real preimage -> wallet
    // STILL recovers and verifies `Claimed { preimage }`!
    *modes.lock().unwrap() = [
        GuardianMode::StripPreimages,
        GuardianMode::StripPreimages,
        GuardianMode::StripPreimages,
        GuardianMode::Honest,
    ];
    assert_eq!(
        alice.htlc_check_preimage(&send_res.token).await.unwrap(),
        HtlcPreimageStatus::Claimed { preimage }
    );

    // Case 3: All 4 guardians strip `preimages` (all-legacy federation) -> SpentWithoutPreimage.
    *modes.lock().unwrap() = [GuardianMode::StripPreimages; 4];
    assert_eq!(
        alice.htlc_check_preimage(&send_res.token).await.unwrap(),
        HtlcPreimageStatus::SpentWithoutPreimage
    );

    // Case 4: All 4 guardians return bogus preimages -> wallet NEVER accepts unverified preimage!
    *modes.lock().unwrap() = [GuardianMode::BogusPreimage; 4];
    assert!(matches!(
        alice.htlc_check_preimage(&send_res.token).await,
        Err(WalletError::InvalidResponse(_))
    ));

    // Case 5 (multi-guardian Pruned reachability): when >= M guardians report Pruned, status MUST
    // be `HtlcPreimageStatus::Pruned` (not `SpentWithoutPreimage`)!
    *modes.lock().unwrap() = [GuardianMode::Pruned; 4];
    assert_eq!(
        alice.htlc_check_preimage(&send_res.token).await.unwrap(),
        HtlcPreimageStatus::Pruned
    );
    *modes.lock().unwrap() = [
        GuardianMode::Pruned,
        GuardianMode::Pruned,
        GuardianMode::Pruned,
        GuardianMode::StripPreimages,
    ];
    assert_eq!(
        alice.htlc_check_preimage(&send_res.token).await.unwrap(),
        HtlcPreimageStatus::Pruned
    );

    // Case 6 (mixed Spent + Pruned without threshold on either alone): falls back to SpentWithoutPreimage.
    *modes.lock().unwrap() = [
        GuardianMode::Pruned,
        GuardianMode::Pruned,
        GuardianMode::StripPreimages,
        GuardianMode::StripPreimages,
    ];
    assert_eq!(
        alice.htlc_check_preimage(&send_res.token).await.unwrap(),
        HtlcPreimageStatus::SpentWithoutPreimage
    );
}

#[tokio::test]
async fn cross_fed_htlc_swap_refuses_pre_upgrade_federation_b_before_locking_any_funds() {
    // Federation A is upgraded (advertises `htlc_preimage_disclosure: true`).
    let fed_a = spawn_single_proxy_fed(
        Network::Devnet,
        97,
        ScrupleCashZkVerifier,
        honest_interceptor(),
    )
    .await;
    // Federation B simulates a pre-upgrade federation whose `/v1/info` omits
    // `htlc_preimage_disclosure` (deserializes as `false`).
    let strip_disclosure: InterceptFn = Arc::new(|method, path, _req, resp| {
        if method == "GET" && path == "/v1/info" {
            if let Ok(mut info) = serde_json::from_slice::<FederationInfo>(resp) {
                info.htlc_preimage_disclosure = false;
                return respond_json(200, &serde_json::to_string(&info).unwrap());
            }
        }
        None
    });
    let fed_b = spawn_multi_proxy_fed(
        Network::Devnet,
        98,
        [
            strip_disclosure.clone(),
            strip_disclosure.clone(),
            strip_disclosure,
            honest_interceptor(), // Even 1 upgraded guardian (< M=3) must NOT enable the swap!
        ],
    )
    .await;

    let alice_dir = tempfile::tempdir().unwrap();
    let router_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let (mut alice, _) = Wallet::init(alice_dir.path(), Network::Devnet, None, None).unwrap();
    let (mut router, _) = Wallet::init(router_dir.path(), Network::Devnet, None, None).unwrap();
    let (mut bob, _) = Wallet::init(bob_dir.path(), Network::Devnet, None, None).unwrap();

    alice.join_federation(&fed_a.urls, None).await.unwrap();
    router.join_federation(&fed_a.urls, None).await.unwrap();
    let b_info = router.join_federation(&fed_b.urls, None).await.unwrap();
    assert!(!b_info.htlc_preimage_disclosure);
    bob.join_federation(&fed_b.urls, None).await.unwrap();

    fund_wallet(&fed_a, &mut alice, 100_000).await;
    fund_wallet(&fed_b, &mut router, 100_000).await;

    let err = cross_fed_htlc_swap(
        &mut alice,
        &mut router,
        &mut bob,
        &fed_a.fed_id,
        &fed_b.fed_id,
        25_000,
        1_000,
        900,
        300,
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, WalletError::Htlc(ref msg) if msg.contains("preimage disclosure")),
        "expected preimage-disclosure capability gate error, got {err:?}"
    );

    // Zero funds locked on either federation!
    assert_eq!(alice.balance_for_federation(&fed_a.fed_id), 100_000);
    assert_eq!(router.balance_for_federation(&fed_b.fed_id), 100_000);
    assert_eq!(bob.balance_for_federation(&fed_b.fed_id), 0);
    assert!(alice.data().sent_tokens.is_empty());
    assert!(router.data().sent_tokens.is_empty());
}
