#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use scruple_cash_core::{
    compute_melt_bind_digest, compute_swap_bind_digest, derive_multisig_pubkey,
    parse_bech32m_for_network, CustodyMode, GuardianDescriptor, Hash32, LockAuthorization,
    MeltRequest, MintQuoteState, Network, SwapRequest, ADDR_VERSION_SQISIGN_L1, BEARER_LOCK_HASH,
};
use scruple_cash_wallet::Wallet;
use scruple_mint_api::{build_router, serve_listener, ApiConfig, ApiState, RateLimitConfig};
use scruple_mint_fed::{
    FedStorage, FederationConfig, FederationEngine, GuardianBftKeypair, GuardianQuorum,
    MockScrupleL1Rpc, Output, ScrupleCashZkVerifier, StarkVerifier, SwapMeltStatement,
    TestDigestStarkVerifier, VaultKeyManager, VaultTier, COLD_VAULT_ACCOUNT, HOT_POOL_ACCOUNT,
};

// ---------------------------------------------------------------------------
// Unified intercepting HTTP/1.1 reverse proxy
// ---------------------------------------------------------------------------

pub enum ProxyOverride {
    Respond(Vec<u8>),
    DropConnection,
}

/// Interceptor callback receiving `(method_or_pre_method, path, req_body, resp_body)`.
///
/// Invoked first BEFORE upstream forwarding with `method = "PRE:<METHOD>"` and empty `resp_body`,
/// then AFTER upstream responds with `method = "<METHOD>"` and the upstream response body.
pub type InterceptFn = Arc<dyn Fn(&str, &str, &[u8], &[u8]) -> Option<ProxyOverride> + Send + Sync>;

pub fn http_json(status: u16, body: &str) -> Vec<u8> {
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

pub fn respond_json(status: u16, body: &str) -> Option<ProxyOverride> {
    Some(ProxyOverride::Respond(http_json(status, body)))
}

pub fn honest_interceptor() -> InterceptFn {
    Arc::new(|_, _, _, _| None)
}

#[derive(Clone, Debug)]
pub enum ProxyFault {
    /// Forward request to upstream, wait for upstream commit + full response,
    /// then drop the client TCP stream without forwarding the response (one-shot).
    DropAfterCommit(String),
    /// Forward request to upstream, then rewrite `"leaf_indices":[...]` to `"leaf_indices":[]`
    /// in the JSON body before replying to the client (one-shot).
    MutateEmptyLeafIndices(String),
}

pub fn fault_interceptor(fault: Arc<Mutex<Option<ProxyFault>>>) -> InterceptFn {
    Arc::new(move |method, path, _req_body, resp_body| {
        if method.starts_with("PRE:") {
            return None;
        }
        let active = {
            let mut g = fault.lock().unwrap();
            match g.as_ref() {
                Some(ProxyFault::DropAfterCommit(p)) if p == path => g.take(),
                Some(ProxyFault::MutateEmptyLeafIndices(p)) if p == path => g.take(),
                _ => None,
            }
        };
        match active {
            Some(ProxyFault::DropAfterCommit(_)) => Some(ProxyOverride::DropConnection),
            Some(ProxyFault::MutateEmptyLeafIndices(_)) => {
                let body_str = String::from_utf8_lossy(resp_body);
                let mutated = if let Some(start) = body_str.find("\"leaf_indices\":[") {
                    let after = &body_str[start + "\"leaf_indices\":[".len()..];
                    if let Some(end) = after.find(']') {
                        format!(
                            "{}\"leaf_indices\":[]{}",
                            &body_str[..start],
                            &after[end + 1..]
                        )
                    } else {
                        body_str.into_owned()
                    }
                } else {
                    body_str.into_owned()
                };
                respond_json(200, &mutated)
            }
            None => None,
        }
    })
}

pub async fn spawn_http_proxy(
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

    match interceptor(&format!("PRE:{method}"), &path, &body, &[]) {
        Some(ProxyOverride::Respond(direct_http)) => {
            client.write_all(&direct_http).await?;
            client.flush().await?;
            return Ok(());
        }
        Some(ProxyOverride::DropConnection) => return Ok(()),
        None => {}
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

        match interceptor(&method, &path, &body, resp_body) {
            Some(ProxyOverride::Respond(override_http)) => {
                client.write_all(&override_http).await?;
                client.flush().await?;
                return Ok(());
            }
            Some(ProxyOverride::DropConnection) => return Ok(()),
            None => {}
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

// ---------------------------------------------------------------------------
// Shared FederationEngine & live HTTP federation test fixtures
// ---------------------------------------------------------------------------

pub struct EngineFixture<V: StarkVerifier = ScrupleCashZkVerifier> {
    pub engine: Arc<FederationEngine<MockScrupleL1Rpc, V>>,
    pub rpc: MockScrupleL1Rpc,
    pub fed_id: Hash32,
    pub signers: Vec<GuardianBftKeypair>,
}

pub fn build_engine_3of4<V: StarkVerifier>(
    network: Network,
    seed_salt: u8,
    verifier: V,
    urls: &[String],
    hot_seed_utxos: &[u64],
) -> EngineFixture<V> {
    build_engine_3of4_with_cfg(network, seed_salt, verifier, urls, hot_seed_utxos, |_| {})
}

pub fn build_engine_3of4_with_cfg<V: StarkVerifier>(
    network: Network,
    seed_salt: u8,
    verifier: V,
    urls: &[String],
    hot_seed_utxos: &[u64],
    customize_cfg: impl FnOnce(&mut FederationConfig),
) -> EngineFixture<V> {
    let mut cold_seeds = Vec::with_capacity(4);
    let mut hot_seeds = Vec::with_capacity(4);
    let mut descriptors = Vec::with_capacity(4);
    let mut signers = Vec::with_capacity(4);

    for i in 0u8..4 {
        let bft = GuardianBftKeypair::from_seed(i, &[seed_salt.wrapping_add(i + 1); 32]);
        let cold_seed = [seed_salt.wrapping_add(i + 30); 64];
        let hot_seed = [seed_salt.wrapping_add(i + 60); 64];
        let url = if urls.len() == 4 {
            urls[i as usize].clone()
        } else if let Some(first) = urls.first() {
            first.clone()
        } else {
            format!("http://127.0.0.1:0/g{i}")
        };
        descriptors.push(GuardianDescriptor {
            guardian_id: i,
            name: format!("g{i}"),
            url,
            mldsa65_pk: bft.public_key.to_vec(),
            cold_master_pk: derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0),
            hot_master_pk: derive_multisig_pubkey(&hot_seed, HOT_POOL_ACCOUNT, 0),
        });
        signers.push(bft);
        cold_seeds.push(cold_seed);
        hot_seeds.push(hot_seed);
    }

    let quorum = GuardianQuorum::new(3, &descriptors, signers.clone()).unwrap();
    let mut vault_keys =
        VaultKeyManager::from_seeds_for_setup(network, 3, &cold_seeds, hot_seeds, 16).unwrap();
    let hot0 = vault_keys
        .derive_address(VaultTier::HotPayoutPool, 0)
        .unwrap();

    let mut cfg = FederationConfig::default_for_network(network, 3, descriptors, 1_800_000_000);
    cfg.fees.swap_fee_grains = 1;
    cfg.fees.min_melt_fee_reserve_grains = 5_000;
    customize_cfg(&mut cfg);

    let rpc = MockScrupleL1Rpc::new(network);
    for &amt in hot_seed_utxos {
        rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0.addr_hash, amt)]);
    }
    if !hot_seed_utxos.is_empty() {
        rpc.mine_empty_blocks(3);
    }

    let engine = Arc::new(
        FederationEngine::new(
            cfg,
            quorum,
            vault_keys,
            FedStorage::in_memory().unwrap(),
            rpc.clone(),
            verifier,
        )
        .unwrap(),
    );
    if !hot_seed_utxos.is_empty() {
        engine.tick_l1_sync().unwrap();
    }
    let fed_id = engine.federation_id();

    EngineFixture {
        engine,
        rpc,
        fed_id,
        signers,
    }
}

pub fn build_engine_1of1(
    network: Network,
    seed_salt: u8,
    hot_seed_utxos: &[u64],
) -> EngineFixture<ScrupleCashZkVerifier> {
    let cold_seed = [seed_salt.wrapping_add(0x10); 64];
    let hot_seed = [seed_salt.wrapping_add(0x20); 64];
    let kp0 = GuardianBftKeypair::from_seed(0, &[seed_salt; 32]);
    let mut cfg = FederationConfig::default_for_network(
        network,
        1,
        vec![GuardianDescriptor {
            guardian_id: 0,
            name: "g0".into(),
            url: "http://127.0.0.1".into(),
            mldsa65_pk: kp0.public_key.to_vec(),
            cold_master_pk: derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0),
            hot_master_pk: derive_multisig_pubkey(&hot_seed, HOT_POOL_ACCOUNT, 0),
        }],
        1_800_000_000,
    );
    cfg.custody_mode = CustodyMode::SingleNodeDev;
    cfg.fees.swap_fee_grains = 1;
    cfg.fees.min_melt_fee_reserve_grains = 5_000;

    let quorum = GuardianQuorum::new(1, &cfg.guardians, vec![kp0.clone()]).unwrap();
    let mut vault_keys =
        VaultKeyManager::from_seeds_for_setup(network, 1, &[cold_seed], vec![hot_seed], 8).unwrap();
    let rpc = MockScrupleL1Rpc::new(network);
    if !hot_seed_utxos.is_empty() {
        let hot0 = vault_keys
            .derive_address(VaultTier::HotPayoutPool, 0)
            .unwrap();
        for &amt in hot_seed_utxos {
            rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0.addr_hash, amt)]);
        }
        rpc.mine_empty_blocks(3);
    }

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
    if !hot_seed_utxos.is_empty() {
        engine.tick_l1_sync().unwrap();
    }
    let fed_id = engine.federation_id();

    EngineFixture {
        engine,
        rpc,
        fed_id,
        signers: vec![kp0],
    }
}

pub struct LiveFederation<V: StarkVerifier = ScrupleCashZkVerifier> {
    pub base_url: String,
    pub urls: Vec<String>,
    pub engine: Arc<FederationEngine<MockScrupleL1Rpc, V>>,
    pub rpc: MockScrupleL1Rpc,
    pub fed_id: Hash32,
    pub signers: Vec<GuardianBftKeypair>,
    shutdown_txs: Vec<watch::Sender<bool>>,
}

impl<V: StarkVerifier> Drop for LiveFederation<V> {
    fn drop(&mut self) {
        for tx in &self.shutdown_txs {
            let _ = tx.send(true);
        }
    }
}

fn spawn_api_server<V: StarkVerifier + Default + 'static>(
    listener: TcpListener,
    engine: Arc<FederationEngine<MockScrupleL1Rpc, V>>,
) -> watch::Sender<bool> {
    let state = ApiState::new(
        engine,
        ApiConfig {
            rate_limit: RateLimitConfig::permissive(),
            ..ApiConfig::default()
        },
    );
    let router = build_router(state);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_listener(listener, router, shutdown_rx).await;
    });
    shutdown_tx
}

pub async fn spawn_live_federation(network: Network, seed_salt: u8) -> LiveFederation {
    spawn_live_federation_with_cfg(network, seed_salt, |_| {}).await
}

pub async fn spawn_live_federation_with_cfg(
    network: Network,
    seed_salt: u8,
    customize_cfg: impl FnOnce(&mut FederationConfig),
) -> LiveFederation {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let fix = build_engine_3of4_with_cfg(
        network,
        seed_salt,
        ScrupleCashZkVerifier,
        std::slice::from_ref(&base_url),
        &[5_000_000],
        customize_cfg,
    );
    let shutdown_tx = spawn_api_server(listener, Arc::clone(&fix.engine));
    LiveFederation {
        urls: vec![base_url.clone()],
        base_url,
        engine: fix.engine,
        rpc: fix.rpc,
        fed_id: fix.fed_id,
        signers: fix.signers,
        shutdown_txs: vec![shutdown_tx],
    }
}

pub async fn spawn_live_federation_1of1(
    network: Network,
    seed_salt: u8,
    hot_seed_utxos: &[u64],
) -> LiveFederation {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let fix = build_engine_1of1(network, seed_salt, hot_seed_utxos);
    let shutdown_tx = spawn_api_server(listener, Arc::clone(&fix.engine));
    LiveFederation {
        urls: vec![base_url.clone()],
        base_url,
        engine: fix.engine,
        rpc: fix.rpc,
        fed_id: fix.fed_id,
        signers: fix.signers,
        shutdown_txs: vec![shutdown_tx],
    }
}

pub async fn spawn_single_proxy_fed<V: StarkVerifier + Default + 'static>(
    network: Network,
    seed_salt: u8,
    verifier: V,
    interceptor: InterceptFn,
) -> LiveFederation<V> {
    let up_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let upstream_addr = up_listener.local_addr().unwrap();
    let (proxy_url, proxy_tx) = spawn_http_proxy(upstream_addr, interceptor).await;

    let fix = build_engine_3of4(
        network,
        seed_salt,
        verifier,
        std::slice::from_ref(&proxy_url),
        &[5_000_000],
    );
    let fed_tx = spawn_api_server(up_listener, Arc::clone(&fix.engine));
    LiveFederation {
        urls: vec![proxy_url.clone()],
        base_url: proxy_url,
        engine: fix.engine,
        rpc: fix.rpc,
        fed_id: fix.fed_id,
        signers: fix.signers,
        shutdown_txs: vec![proxy_tx, fed_tx],
    }
}

pub async fn spawn_multi_proxy_fed(
    network: Network,
    seed_salt: u8,
    interceptors: [InterceptFn; 4],
) -> LiveFederation {
    let up_listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let upstream_addr = up_listener.local_addr().unwrap();

    let mut urls = Vec::with_capacity(4);
    let mut shutdown_txs = Vec::with_capacity(5);
    for ic in interceptors {
        let (u, tx) = spawn_http_proxy(upstream_addr, ic).await;
        urls.push(u);
        shutdown_txs.push(tx);
    }

    let fix = build_engine_3of4(network, seed_salt, ScrupleCashZkVerifier, &urls, &[]);
    shutdown_txs.push(spawn_api_server(up_listener, Arc::clone(&fix.engine)));

    LiveFederation {
        base_url: urls[0].clone(),
        urls,
        engine: fix.engine,
        rpc: fix.rpc,
        fed_id: fix.fed_id,
        signers: fix.signers,
        shutdown_txs,
    }
}

// ---------------------------------------------------------------------------
// Wallet deposit/funding & TestDigestStarkVerifier request builders
// ---------------------------------------------------------------------------

pub fn confirm_deposit<V: StarkVerifier>(
    rpc: &MockScrupleL1Rpc,
    engine: &FederationEngine<MockScrupleL1Rpc, V>,
    address: &str,
    amount_grains: u64,
) {
    let (_ver, dep_hash) = parse_bech32m_for_network(address, engine.network()).unwrap();
    rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, amount_grains)]);
    rpc.mine_empty_blocks(3);
    engine.tick_l1_sync().unwrap();
}

pub async fn fund_wallet<V: StarkVerifier>(
    fed: &LiveFederation<V>,
    wallet: &mut Wallet,
    amount_grains: u64,
) {
    let quote = wallet.mint_quote(&fed.fed_id, amount_grains).await.unwrap();
    assert_eq!(quote.state, MintQuoteState::Unpaid);
    confirm_deposit(&fed.rpc, &fed.engine, &quote.address, amount_grains);
    let (note, _resp) = wallet.mint(&fed.fed_id, &quote.quote_id).await.unwrap();
    assert_eq!(note.amount, amount_grains);
}

#[allow(clippy::too_many_arguments)]
pub fn make_test_swap_req(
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

#[allow(clippy::too_many_arguments)]
pub fn make_test_melt_req(
    fix: &EngineFixture<TestDigestStarkVerifier>,
    request_id: &str,
    quote_id: &str,
    dest_hash: &Hash32,
    payout_amount: u64,
    melt_amount: u64,
    nullifiers: Vec<Hash32>,
    out_commitments: Vec<Hash32>,
) -> MeltRequest {
    let anchor_root = fix.engine.merkle_root(0).unwrap().anchor_root;
    let in_lock_hashes = vec![BEARER_LOCK_HASH; nullifiers.len()];
    let bind_digest = compute_melt_bind_digest(
        request_id,
        quote_id,
        ADDR_VERSION_SQISIGN_L1,
        dest_hash,
        payout_amount,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let stmt = SwapMeltStatement {
        federation_id: fix.fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root,
        nullifiers: nullifiers.clone(),
        out_commitments: out_commitments.clone(),
        in_lock_hashes: in_lock_hashes.clone(),
        melt_amount,
        fee: 0,
        bind_digest,
    };
    let proof = TestDigestStarkVerifier::make_test_proof(&stmt);
    MeltRequest {
        request_id: request_id.to_string(),
        quote_id: quote_id.to_string(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root,
        nullifiers,
        out_commitments,
        in_lock_hashes,
        fee: 0,
        bind_digest,
        stark_proof_b64: BASE64_STD.encode(proof),
        lock_witnesses: Vec::new(),
        refund_note_id: None,
        refund_lock_hash: None,
        refund_recovery_hint: None,
        recovery_hints: Vec::new(),
    }
}
