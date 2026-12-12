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

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use scruple_cash_core::{
    compute_htlc_digest, compute_mint_quote_attestation_digest, derive_multisig_pubkey,
    format_address_bech32m, parse_bech32m_for_network, CheckStateResponse, CompactNote,
    FederationInfo, GuardianDescriptor, GuardianSignature, Hash32, MeltQuote, MeltSpeed, MeltState,
    MintQuote, MintQuoteState, Network, NullifierState, RestoreResponse, SwapResponse, TokenV1,
    ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1,
};
use scruple_cash_wallet::{
    epoch_attestation_digest, verify_mint_quote_sigs, verify_quorum_epoch_attestation,
    verify_swap_response, PendingMeltRecord, Wallet, WalletError, WalletNoteState,
};
use scruple_mint_api::{build_router, serve_listener, ApiConfig, ApiState, RateLimitConfig};
use scruple_mint_fed::{
    FedStorage, FederationConfig, FederationEngine, GuardianBftKeypair, GuardianQuorum,
    MockScrupleL1Rpc, Output, ScrupleCashZkVerifier, VaultKeyManager, VaultTier,
    COLD_VAULT_ACCOUNT, HOT_POOL_ACCOUNT,
};

// ---------------------------------------------------------------------------
// Configurable HTTP interceptor proxy for adversarial guardian simulation
// ---------------------------------------------------------------------------

type InterceptFn = Arc<dyn Fn(&str, &str, &[u8], &[u8]) -> Option<Vec<u8>> + Send + Sync>;

async fn spawn_http_proxy(
    upstream: SocketAddr,
    interceptor: InterceptFn,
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
                    let ic = Arc::clone(&interceptor);
                    tokio::spawn(async move {
                        let _ = handle_intercept_conn(client, upstream, ic).await;
                    });
                }
            }
        }
    });

    (format!("http://{proxy_addr}"), tx)
}

async fn handle_intercept_conn(
    mut client: TcpStream,
    upstream_addr: SocketAddr,
    interceptor: InterceptFn,
) -> std::io::Result<()> {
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
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();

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

    // Allow interceptor to short-circuit BEFORE forwarding to upstream (passing empty upstream_body)
    // OR inspect/mutate upstream response! Here we check a pre-hook marker: if interceptor returns
    // Some(raw_http_response) when upstream_body is empty (handled by caller convention or
    // forwarding first). For simplicity, we forward to upstream unless path matches a special
    // short-circuit, OR we always let the interceptor inspect upstream body!
    // Wait: for H8 (withholding `/v1/swap`), we want to intercept BEFORE forwarding!
    if let Some(direct_http) = interceptor(&format!("PRE:{method}"), &path, &body, &[]) {
        client.write_all(&direct_http).await?;
        client.flush().await?;
        return Ok(());
    }

    let mut up = TcpStream::connect(upstream_addr).await?;
    up.write_all(rebuilt_headers.as_bytes()).await?;
    up.write_all(&body).await?;
    up.flush().await?;

    let mut resp_buf = Vec::with_capacity(4096);
    up.read_to_end(&mut resp_buf).await?;

    if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
        let resp_hdr = String::from_utf8_lossy(&resp_buf[..pos]).to_string();
        let resp_body = &resp_buf[pos + 4..];

        if let Some(override_http) = interceptor(&method, &path, &body, resp_body) {
            client.write_all(&override_http).await?;
            client.flush().await?;
            return Ok(());
        }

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

fn http_json(status: u16, body: &str) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        404 => "Not Found",
        _ => "Error",
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

struct TestFed {
    engine: Arc<FederationEngine<MockScrupleL1Rpc, ScrupleCashZkVerifier>>,
    rpc: MockScrupleL1Rpc,
    fed_id: Hash32,
    shutdown_tx: watch::Sender<bool>,
}

async fn spawn_single_proxy_fed(
    network: Network,
    seed_salt: u8,
    interceptor: InterceptFn,
) -> (TestFed, String, watch::Sender<bool>) {
    let up_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let upstream_addr = up_listener.local_addr().unwrap();
    let (proxy_url, proxy_tx) = spawn_http_proxy(upstream_addr, interceptor).await;

    let mut cold_seeds = Vec::new();
    let mut hot_seeds = Vec::new();
    let mut descriptors = Vec::new();
    let mut signers = Vec::new();
    for i in 0u8..4 {
        let bft = GuardianBftKeypair::from_seed(i, &[seed_salt.wrapping_add(i + 1); 32]);
        let cold_seed = [seed_salt.wrapping_add(i + 30); 64];
        let hot_seed = [seed_salt.wrapping_add(i + 60); 64];
        descriptors.push(GuardianDescriptor {
            guardian_id: i,
            name: format!("g{i}"),
            url: proxy_url.clone(),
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
            ScrupleCashZkVerifier,
        )
        .unwrap(),
    );
    engine.tick_l1_sync().unwrap();
    let fed_id = engine.federation_id();

    let state = ApiState::new(
        Arc::clone(&engine),
        ApiConfig {
            rate_limit: RateLimitConfig::permissive(),
            ..ApiConfig::default()
        },
    );
    let router = build_router(state);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_listener(up_listener, router, shutdown_rx).await;
    });

    (
        TestFed {
            engine,
            rpc,
            fed_id,
            shutdown_tx,
        },
        proxy_url,
        proxy_tx,
    )
}

async fn fund_wallet(fed: &TestFed, wallet: &mut Wallet, amount_grains: u64) {
    let q = wallet.mint_quote(&fed.fed_id, amount_grains).await.unwrap();
    let (_v, h) = parse_bech32m_for_network(&q.address, fed.engine.network()).unwrap();
    fed.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(h, amount_grains)]);
    fed.rpc.mine_empty_blocks(3);
    fed.engine.tick_l1_sync().unwrap();
    wallet.mint(&fed.fed_id, &q.quote_id).await.unwrap();
}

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
    let up_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let upstream_addr = up_listener.local_addr().unwrap();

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
                        return Some(http_json(200, &serde_json::to_string(&q).unwrap()));
                    }
                    C7Mode::SpoofV2TamperedUnsigned => {
                        q.address = format_address_bech32m(
                            Network::Devnet,
                            ADDR_VERSION_MULTISIG_SQISIGN_L1,
                            &[0xDD; 32],
                        );
                        return Some(http_json(200, &serde_json::to_string(&q).unwrap()));
                    }
                    C7Mode::SpoofV2SignedDisagreeOnQuorum => {
                        q.address = format_address_bech32m(
                            Network::Devnet,
                            ADDR_VERSION_MULTISIG_SQISIGN_L1,
                            &[0xCC; 32],
                        );
                        let guard = spoof_ctx_g0.lock().unwrap();
                        if let Some((fid, ref keys)) = *guard {
                            let digest = compute_mint_quote_attestation_digest(
                                &fid,
                                &q.quote_id,
                                &q.address,
                                q.amount_grains,
                                q.expiry_unix,
                            );
                            q.guardian_sigs = keys
                                .iter()
                                .take(3)
                                .map(|k| k.sign(&digest).unwrap())
                                .collect();
                        }
                        return Some(http_json(200, &serde_json::to_string(&q).unwrap()));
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
                return Some(http_json(200, &serde_json::to_string(&q).unwrap()));
            }
        }
        None
    });

    let (u0, tx0) = spawn_http_proxy(upstream_addr, g0_ic).await;
    let (u1, tx1) = spawn_http_proxy(upstream_addr, Arc::clone(&peer_ic)).await;
    let (u2, tx2) = spawn_http_proxy(upstream_addr, Arc::clone(&peer_ic)).await;
    let (u3, tx3) = spawn_http_proxy(upstream_addr, peer_ic).await;
    let urls = vec![u0, u1, u2, u3];

    // Boot backing engine with those 4 distinct guardian URLs.
    let mut cold_seeds = Vec::new();
    let mut hot_seeds = Vec::new();
    let mut descriptors = Vec::new();
    let mut signers = Vec::new();
    let mut signers_for_spoof = Vec::new();
    for i in 0u8..4 {
        let seed = [11u8.wrapping_add(i + 1); 32];
        let bft = GuardianBftKeypair::from_seed(i, &seed);
        signers_for_spoof.push(GuardianBftKeypair::from_seed(i, &seed));
        let cold_seed = [11u8.wrapping_add(i + 30); 64];
        let hot_seed = [11u8.wrapping_add(i + 60); 64];
        descriptors.push(GuardianDescriptor {
            guardian_id: i,
            name: format!("g{i}"),
            url: urls[i as usize].clone(),
            mldsa65_pk: bft.public_key.to_vec(),
            cold_master_pk: derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0),
            hot_master_pk: derive_multisig_pubkey(&hot_seed, HOT_POOL_ACCOUNT, 0),
        });
        signers.push(bft);
        cold_seeds.push(cold_seed);
        hot_seeds.push(hot_seed);
    }
    let quorum = GuardianQuorum::new(3, &descriptors, signers).unwrap();
    let vault_keys =
        VaultKeyManager::from_seeds_for_setup(Network::Devnet, 3, &cold_seeds, hot_seeds, 16)
            .unwrap();
    let cfg = FederationConfig::default_for_network(Network::Devnet, 3, descriptors, 1_800_000_000);
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let engine = Arc::new(
        FederationEngine::new(
            cfg,
            quorum,
            vault_keys,
            FedStorage::in_memory().unwrap(),
            rpc,
            ScrupleCashZkVerifier,
        )
        .unwrap(),
    );
    let fed_id = engine.federation_id();
    *spoof_ctx.lock().unwrap() = Some((fed_id, signers_for_spoof));

    let state = ApiState::new(
        Arc::clone(&engine),
        ApiConfig {
            rate_limit: RateLimitConfig::permissive(),
            ..ApiConfig::default()
        },
    );
    let (fed_tx, fed_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_listener(up_listener, build_router(state), fed_rx).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let (mut wallet, _) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
    wallet.join_federation(&urls, None).await.unwrap();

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

    let _ = tx0.send(true);
    let _ = tx1.send(true);
    let _ = tx2.send(true);
    let _ = tx3.send(true);
    let _ = fed_tx.send(true);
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
                return Some(http_json(200, &serde_json::to_string(&q).unwrap()));
            }
        }
        if method == "GET"
            && path.starts_with("/v1/mint/quote/xsl/")
            && matches!(mode, SigTamper::StripOnPollGet)
        {
            if let Ok(mut q) = serde_json::from_slice::<MintQuote>(resp_body) {
                q.guardian_sigs.clear();
                return Some(http_json(200, &serde_json::to_string(&q).unwrap()));
            }
        }
        None
    });

    // Single hijacked/eclipsed proxy URL in front of a 3-of-4 federation:
    // even with 0 peer cross-checks possible, ML-DSA-65 verification MUST reject every tamper!
    let (fed, proxy_url, proxy_tx) = spawn_single_proxy_fed(Network::Devnet, 71, ic).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut wallet, _) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
    wallet
        .join_federation(std::slice::from_ref(&proxy_url), None)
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

    let _ = proxy_tx.send(true);
    let _ = fed.shutdown_tx.send(true);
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

    let (fed, proxy_url, proxy_tx) = spawn_single_proxy_fed(Network::Devnet, 21, spy_ic).await;

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let unjoined_dir = tempfile::tempdir().unwrap();

    let (mut alice, _) = Wallet::init(alice_dir.path(), Network::Devnet, None, None).unwrap();
    let (mut bob, _) = Wallet::init(bob_dir.path(), Network::Devnet, None, None).unwrap();
    let (mut unjoined, _) = Wallet::init(unjoined_dir.path(), Network::Devnet, None, None).unwrap();

    alice
        .join_federation(std::slice::from_ref(&proxy_url), None)
        .await
        .unwrap();
    bob.join_federation(std::slice::from_ref(&proxy_url), None)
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

    let _ = proxy_tx.send(true);
    let _ = fed.shutdown_tx.send(true);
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
                    return Some(http_json(200, &serde_json::to_string(&info).unwrap()));
                }
            }
        }
        None
    });

    let (fed, proxy_url, proxy_tx) = spawn_single_proxy_fed(Network::Devnet, 31, ic).await;
    let genuine_ts = fed.engine.info().unwrap().epoch_timestamp;
    assert_eq!(genuine_ts, 1_800_000_000);

    let alice_dir = tempfile::tempdir().unwrap();
    let (mut alice, _) = Wallet::init(alice_dir.path(), Network::Devnet, None, None).unwrap();
    let joined = alice
        .join_federation(std::slice::from_ref(&proxy_url), None)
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

    let _ = proxy_tx.send(true);
    let _ = fed.shutdown_tx.send(true);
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
                        return Some(http_json(200, &serde_json::to_string(&q).unwrap()));
                    }
                    H6Mode::TamperAddress => {
                        q.address = format_address_bech32m(
                            Network::Devnet,
                            ADDR_VERSION_SQISIGN_L1,
                            &[0xFA; 32],
                        );
                        return Some(http_json(200, &serde_json::to_string(&q).unwrap()));
                    }
                    H6Mode::InflateFeeReserve => {
                        q.fee_reserve_grains = 250_000;
                        return Some(http_json(200, &serde_json::to_string(&q).unwrap()));
                    }
                    _ => {}
                }
            }
        }
        if method == "GET" && path == "/v1/info" && matches!(m, H6Mode::InflateSwapFee) {
            if let Ok(mut info) = serde_json::from_slice::<FederationInfo>(resp) {
                info.fees.swap_fee_grains = 150_000;
                return Some(http_json(200, &serde_json::to_string(&info).unwrap()));
            }
        }
        None
    });

    let (fed, proxy_url, proxy_tx) = spawn_single_proxy_fed(Network::Devnet, 41, ic).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, _) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
    alice
        .join_federation(std::slice::from_ref(&proxy_url), None)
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

    let _ = proxy_tx.send(true);
    let _ = fed.shutdown_tx.send(true);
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
                        return Some(http_json(200, &serde_json::to_string(&q).unwrap()));
                    }
                }
                H7Mode::FakePathBRefundMissingChange => {
                    if let Ok(mut q) = serde_json::from_slice::<MeltQuote>(resp) {
                        q.state = MeltState::Refunded;
                        q.refund_leaf_index = Some(0);
                        q.change_leaf_indices = vec![]; // missing expected change leaf!
                        return Some(http_json(200, &serde_json::to_string(&q).unwrap()));
                    }
                }
                H7Mode::Return404MeltQuote => {
                    return Some(http_json(
                        404,
                        r#"{"code":404,"detail":"melt quote not found"}"#,
                    ));
                }
            }
        }
        None
    });

    let (fed, proxy_url, proxy_tx) = spawn_single_proxy_fed(Network::Devnet, 51, ic).await;
    let dir = tempfile::tempdir().unwrap();
    let (mut alice, _) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
    alice
        .join_federation(std::slice::from_ref(&proxy_url), None)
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

    let _ = proxy_tx.send(true);
    let _ = fed.shutdown_tx.send(true);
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
                return Some(http_json(200, &serde_json::to_string(&forged).unwrap()));
            }
        }
        None
    });

    let (fed, proxy_url, proxy_tx) = spawn_single_proxy_fed(Network::Devnet, 61, ic).await;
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
        .join_federation(std::slice::from_ref(&proxy_url), None)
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

    let _ = proxy_tx.send(true);
    let _ = fed.shutdown_tx.send(true);
}

// ---------------------------------------------------------------------------
// H9: Single lying guardian returning `Spent` does NOT wipe local notes in
//     `sync_note_states`, and lying guardian returning empty `/v1/restore`
//     does NOT drop restored notes!
// ---------------------------------------------------------------------------

#[tokio::test]
async fn h9_single_lying_guardian_cannot_wipe_notes_or_hide_restore_hints() {
    let up_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let upstream_addr = up_listener.local_addr().unwrap();

    // Guardian 0 is Byzantine: lies `SPENT` on every `/v1/checkstate`, returns empty `hints: []`
    // on `/v1/restore`, and returns absurd `swap_fee_grains = 999_999` on `/v1/info`!
    let liar_ic: InterceptFn = Arc::new(|method, path, _req, resp| {
        if method == "POST" && path == "/v1/checkstate" {
            if let Ok(mut cs) = serde_json::from_slice::<CheckStateResponse>(resp) {
                cs.states.fill(NullifierState::Spent);
                return Some(http_json(200, &serde_json::to_string(&cs).unwrap()));
            }
        }
        if method == "POST" && path == "/v1/restore" {
            let empty = RestoreResponse { hints: vec![] };
            return Some(http_json(200, &serde_json::to_string(&empty).unwrap()));
        }
        if method == "GET" && path == "/v1/info" {
            if let Ok(mut info) = serde_json::from_slice::<FederationInfo>(resp) {
                info.fees.swap_fee_grains = 999_999;
                return Some(http_json(200, &serde_json::to_string(&info).unwrap()));
            }
        }
        None
    });
    let honest_ic: InterceptFn = Arc::new(|_, _, _, _| None);

    let (u0, tx0) = spawn_http_proxy(upstream_addr, liar_ic).await;
    let (u1, tx1) = spawn_http_proxy(upstream_addr, Arc::clone(&honest_ic)).await;
    let (u2, tx2) = spawn_http_proxy(upstream_addr, Arc::clone(&honest_ic)).await;
    let (u3, tx3) = spawn_http_proxy(upstream_addr, honest_ic).await;
    let urls = vec![u0, u1, u2, u3];

    // Boot backing 3-of-4 engine with these 4 guardian URLs.
    let mut cold_seeds = Vec::new();
    let mut hot_seeds = Vec::new();
    let mut descriptors = Vec::new();
    let mut signers = Vec::new();
    for i in 0u8..4 {
        let bft = GuardianBftKeypair::from_seed(i, &[71u8.wrapping_add(i + 1); 32]);
        let cold_seed = [71u8.wrapping_add(i + 30); 64];
        let hot_seed = [71u8.wrapping_add(i + 60); 64];
        descriptors.push(GuardianDescriptor {
            guardian_id: i,
            name: format!("g{i}"),
            url: urls[i as usize].clone(),
            mldsa65_pk: bft.public_key.to_vec(),
            cold_master_pk: derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0),
            hot_master_pk: derive_multisig_pubkey(&hot_seed, HOT_POOL_ACCOUNT, 0),
        });
        signers.push(bft);
        cold_seeds.push(cold_seed);
        hot_seeds.push(hot_seed);
    }
    let quorum = GuardianQuorum::new(3, &descriptors, signers).unwrap();
    let vault_keys =
        VaultKeyManager::from_seeds_for_setup(Network::Devnet, 3, &cold_seeds, hot_seeds, 16)
            .unwrap();
    let mut cfg =
        FederationConfig::default_for_network(Network::Devnet, 3, descriptors, 1_800_000_000);
    cfg.fees.swap_fee_grains = 1;
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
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
    let fed_id = engine.federation_id();
    let state = ApiState::new(
        Arc::clone(&engine),
        ApiConfig {
            rate_limit: RateLimitConfig::permissive(),
            ..ApiConfig::default()
        },
    );
    let (fed_tx, fed_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_listener(up_listener, build_router(state), fed_rx).await;
    });

    let alice_dir = tempfile::tempdir().unwrap();
    let (mut alice, alice_mnemonic) =
        Wallet::init(alice_dir.path(), Network::Devnet, None, None).unwrap();
    // Join with lying guardian 0 FIRST! Quorum `/v1/info` MUST adopt honest `swap_fee_grains = 1`!
    let joined = alice.join_federation(&urls, None).await.unwrap();
    assert_eq!(joined.fees.swap_fee_grains, 1);

    // Mint 100,000 grains for Alice.
    let q = alice.mint_quote(&fed_id, 100_000).await.unwrap();
    let (_v, h) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
    rpc.credit_confirmed_outputs(vec![Output::new_v2(h, 100_000)]);
    rpc.mine_empty_blocks(3);
    engine.tick_l1_sync().unwrap();
    alice.mint(&fed_id, &q.quote_id).await.unwrap();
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
        std::slice::from_ref(&urls[0]),
        Some(16),
    )
    .await
    .unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].unspent_notes_restored, 1);
    assert_eq!(summaries[0].restored_balance_grains, 100_000);
    assert_eq!(restored.balance_for_federation(&fed_id), 100_000);

    let _ = tx0.send(true);
    let _ = tx1.send(true);
    let _ = tx2.send(true);
    let _ = tx3.send(true);
    let _ = fed_tx.send(true);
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
                        return Some(http_json(
                            404,
                            r#"{"code":404,"detail":"quote not yet replicated"}"#,
                        ));
                    }
                    PollFault::StripSigs => {
                        if let Ok(mut q) = serde_json::from_slice::<MintQuote>(resp) {
                            q.guardian_sigs.clear();
                            return Some(http_json(200, &serde_json::to_string(&q).unwrap()));
                        }
                    }
                    PollFault::LaggingUnpaid => {
                        if let Ok(mut q) = serde_json::from_slice::<MintQuote>(resp) {
                            q.state = MintQuoteState::Unpaid;
                            q.confirmations = 0;
                            q.credited_grains = 0;
                            q.l1_txid = None;
                            return Some(http_json(200, &serde_json::to_string(&q).unwrap()));
                        }
                    }
                    PollFault::WrongQuoteId => {
                        if let Ok(mut q) = serde_json::from_slice::<MintQuote>(resp) {
                            q.quote_id = "mq_wrong_id".to_string();
                            return Some(http_json(200, &serde_json::to_string(&q).unwrap()));
                        }
                    }
                }
            }
            None
        })
    };

    let up_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let upstream_addr = up_listener.local_addr().unwrap();

    let (u0, tx0) = spawn_http_proxy(upstream_addr, make_ic(Arc::clone(&g0_fault))).await;
    let (u1, tx1) = spawn_http_proxy(upstream_addr, make_ic(Arc::clone(&g1_fault))).await;
    let (u2, tx2) = spawn_http_proxy(upstream_addr, make_ic(Arc::clone(&g2_fault))).await;
    let (u3, tx3) = spawn_http_proxy(upstream_addr, make_ic(Arc::clone(&g3_fault))).await;
    let urls = vec![u0, u1, u2, u3];

    let mut cold_seeds = Vec::new();
    let mut hot_seeds = Vec::new();
    let mut descriptors = Vec::new();
    let mut signers = Vec::new();
    for i in 0u8..4 {
        let bft = GuardianBftKeypair::from_seed(i, &[81u8.wrapping_add(i + 1); 32]);
        let cold_seed = [81u8.wrapping_add(i + 30); 64];
        let hot_seed = [81u8.wrapping_add(i + 60); 64];
        descriptors.push(GuardianDescriptor {
            guardian_id: i,
            name: format!("g{i}"),
            url: urls[i as usize].clone(),
            mldsa65_pk: bft.public_key.to_vec(),
            cold_master_pk: derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0),
            hot_master_pk: derive_multisig_pubkey(&hot_seed, HOT_POOL_ACCOUNT, 0),
        });
        signers.push(bft);
        cold_seeds.push(cold_seed);
        hot_seeds.push(hot_seed);
    }
    let quorum = GuardianQuorum::new(3, &descriptors, signers).unwrap();
    let vault_keys =
        VaultKeyManager::from_seeds_for_setup(Network::Devnet, 3, &cold_seeds, hot_seeds, 16)
            .unwrap();
    let cfg = FederationConfig::default_for_network(Network::Devnet, 3, descriptors, 1_800_000_000);
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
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
    let fed_id = engine.federation_id();
    let state = ApiState::new(
        Arc::clone(&engine),
        ApiConfig {
            rate_limit: RateLimitConfig::permissive(),
            ..ApiConfig::default()
        },
    );
    let (fed_tx, fed_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_listener(up_listener, build_router(state), fed_rx).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let (mut wallet, _) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
    wallet.join_federation(&urls, None).await.unwrap();

    // Create quote and fund L1 deposit so backing engine transitions quote to `Paid`.
    let q = wallet.mint_quote(&fed_id, 75_000).await.unwrap();
    let (_v, h) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
    rpc.credit_confirmed_outputs(vec![Output::new_v2(h, 75_000)]);
    rpc.mine_empty_blocks(3);
    engine.tick_l1_sync().unwrap();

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

    let _ = tx0.send(true);
    let _ = tx1.send(true);
    let _ = tx2.send(true);
    let _ = tx3.send(true);
    let _ = fed_tx.send(true);
}

// ---------------------------------------------------------------------------
// PR #1 Review #5: Cap client-side signature vectors against CPU DoS.
// ---------------------------------------------------------------------------

#[test]
fn pr1_review_5_rejects_oversized_signature_vectors() {
    let mut cold_seeds = Vec::new();
    let mut hot_seeds = Vec::new();
    let mut descriptors = Vec::new();
    let mut signers = Vec::new();
    for i in 0u8..4 {
        let bft = GuardianBftKeypair::from_seed(i, &[91u8.wrapping_add(i + 1); 32]);
        let cold_seed = [91u8.wrapping_add(i + 30); 64];
        let hot_seed = [91u8.wrapping_add(i + 60); 64];
        descriptors.push(GuardianDescriptor {
            guardian_id: i,
            name: format!("g{i}"),
            url: format!("http://127.0.0.1:{}", 18000 + i as u16),
            mldsa65_pk: bft.public_key.to_vec(),
            cold_master_pk: derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0),
            hot_master_pk: derive_multisig_pubkey(&hot_seed, HOT_POOL_ACCOUNT, 0),
        });
        signers.push(bft);
        cold_seeds.push(cold_seed);
        hot_seeds.push(hot_seed);
    }
    let quorum = GuardianQuorum::new(3, &descriptors, signers.clone()).unwrap();
    let vault_keys =
        VaultKeyManager::from_seeds_for_setup(Network::Devnet, 3, &cold_seeds, hot_seeds, 16)
            .unwrap();
    let cfg = FederationConfig::default_for_network(Network::Devnet, 3, descriptors, 1_800_000_000);
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let engine = FederationEngine::new(
        cfg,
        quorum,
        vault_keys,
        FedStorage::in_memory().unwrap(),
        rpc,
        ScrupleCashZkVerifier,
    )
    .unwrap();
    let info = engine.info().unwrap();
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
    let up_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let upstream_addr = up_listener.local_addr().unwrap();

    // Simulate WAN replication lag: peers 1, 2, 3 return 404 on their first 2 GET attempts
    // (exceeding the old single 50ms retry) and succeed on the 3rd attempt.
    let make_lagging_peer = || -> InterceptFn {
        let gets = Arc::new(AtomicUsize::new(0));
        Arc::new(move |method, path, _req, _resp| {
            if method == "PRE:GET" && path.starts_with("/v1/mint/quote/xsl/") {
                let n = gets.fetch_add(1, Ordering::SeqCst);
                if n < 2 {
                    return Some(http_json(
                        404,
                        r#"{"code":404,"detail":"CommitQc not yet persisted on peer"}"#,
                    ));
                }
            }
            None
        })
    };

    let honest_ic: InterceptFn = Arc::new(|_, _, _, _| None);
    let (u0, tx0) = spawn_http_proxy(upstream_addr, honest_ic).await;
    let (u1, tx1) = spawn_http_proxy(upstream_addr, make_lagging_peer()).await;
    let (u2, tx2) = spawn_http_proxy(upstream_addr, make_lagging_peer()).await;
    let (u3, tx3) = spawn_http_proxy(upstream_addr, make_lagging_peer()).await;
    let urls = vec![u0, u1, u2, u3];

    let mut cold_seeds = Vec::new();
    let mut hot_seeds = Vec::new();
    let mut descriptors = Vec::new();
    let mut signers = Vec::new();
    for i in 0u8..4 {
        let bft = GuardianBftKeypair::from_seed(i, &[101u8.wrapping_add(i + 1); 32]);
        let cold_seed = [101u8.wrapping_add(i + 30); 64];
        let hot_seed = [101u8.wrapping_add(i + 60); 64];
        descriptors.push(GuardianDescriptor {
            guardian_id: i,
            name: format!("g{i}"),
            url: urls[i as usize].clone(),
            mldsa65_pk: bft.public_key.to_vec(),
            cold_master_pk: derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0),
            hot_master_pk: derive_multisig_pubkey(&hot_seed, HOT_POOL_ACCOUNT, 0),
        });
        signers.push(bft);
        cold_seeds.push(cold_seed);
        hot_seeds.push(hot_seed);
    }
    let quorum = GuardianQuorum::new(3, &descriptors, signers).unwrap();
    let vault_keys =
        VaultKeyManager::from_seeds_for_setup(Network::Devnet, 3, &cold_seeds, hot_seeds, 16)
            .unwrap();
    let cfg = FederationConfig::default_for_network(Network::Devnet, 3, descriptors, 1_800_000_000);
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let engine = Arc::new(
        FederationEngine::new(
            cfg,
            quorum,
            vault_keys,
            FedStorage::in_memory().unwrap(),
            rpc,
            ScrupleCashZkVerifier,
        )
        .unwrap(),
    );
    let fed_id = engine.federation_id();
    let state = ApiState::new(
        Arc::clone(&engine),
        ApiConfig {
            rate_limit: RateLimitConfig::permissive(),
            ..ApiConfig::default()
        },
    );
    let (fed_tx, fed_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_listener(up_listener, build_router(state), fed_rx).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let (mut wallet, _) = Wallet::init(dir.path(), Network::Devnet, None, None).unwrap();
    wallet.join_federation(&urls, None).await.unwrap();

    let q = wallet
        .mint_quote(&fed_id, 50_000)
        .await
        .expect("mint_quote cross-check must succeed on 3rd attempt with WAN retry backoff");
    assert_eq!(q.amount_grains, 50_000);

    let _ = tx0.send(true);
    let _ = tx1.send(true);
    let _ = tx2.send(true);
    let _ = tx3.send(true);
    let _ = fed_tx.send(true);
}
