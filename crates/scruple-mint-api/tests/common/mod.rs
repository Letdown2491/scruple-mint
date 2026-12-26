#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use axum::Router;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::watch;

use scruple_cash_core::{
    compute_melt_bind_digest_with_refund, compute_mint_claim_digest, compute_swap_bind_digest,
    generate_keypair_from_seed, parse_bech32m_for_network, sign_message, FederationInfo, Hash32,
    MeltQuote, MeltQuoteRequest, MeltRequest, MeltSpeed, MintOutputSpec, MintQuote,
    MintQuoteRequest, MintRequest, MintResponse, Network, RecoveryHint, SwapRequest,
    ADDR_VERSION_SQISIGN_L1, BEARER_LOCK_HASH, PK_LEN,
};
use scruple_mint_api::serve_listener;
use scruple_mint_fed::{MockScrupleL1Rpc, Output, SwapMeltStatement, TestDigestStarkVerifier};

pub fn test_claim_keypair() -> &'static ([u8; PK_LEN], Vec<u8>) {
    static KP: OnceLock<([u8; PK_LEN], Vec<u8>)> = OnceLock::new();
    KP.get_or_init(|| {
        let (pk, sk) = generate_keypair_from_seed([0x5Au8; 32]);
        (pk, sk.to_vec())
    })
}

pub fn sign_test_mint_request(
    fed_id: &Hash32,
    credited_grains: u64,
    req: &mut MintRequest,
    sk: &[u8],
) {
    let digest = compute_mint_claim_digest(
        fed_id,
        &req.quote_id,
        req.tree_id,
        credited_grains,
        &req.outputs,
    );
    req.claim_sig = Some(sign_message(sk, &digest).unwrap());
}

pub struct TestHttpClient {
    pub inner: reqwest::Client,
}

impl Default for TestHttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl TestHttpClient {
    pub fn new() -> Self {
        Self {
            inner: reqwest::Client::new(),
        }
    }

    pub async fn get_raw(&self, url: &str) -> reqwest::Response {
        self.inner.get(url).send().await.unwrap()
    }

    pub async fn get_json<T: DeserializeOwned>(&self, url: &str) -> T {
        self.get_raw(url).await.json().await.unwrap()
    }

    pub async fn post_raw<B: Serialize + ?Sized>(&self, url: &str, body: &B) -> reqwest::Response {
        self.inner.post(url).json(body).send().await.unwrap()
    }

    pub async fn post_json<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        url: &str,
        body: &B,
    ) -> T {
        self.post_raw(url, body).await.json().await.unwrap()
    }

    pub async fn create_mint_quote(&self, base_url: &str, amount_grains: u64) -> MintQuote {
        self.post_json(
            &format!("{base_url}/v1/mint/quote/xsl"),
            &MintQuoteRequest {
                amount_grains,
                claim_pubkey: test_claim_keypair().0,
            },
        )
        .await
    }

    pub async fn get_mint_quote(&self, base_url: &str, quote_id: &str) -> MintQuote {
        self.get_json(&format!("{base_url}/v1/mint/quote/xsl/{quote_id}"))
            .await
    }

    pub async fn create_melt_quote(
        &self,
        base_url: &str,
        address: String,
        amount_grains: u64,
    ) -> MeltQuote {
        self.post_json(
            &format!("{base_url}/v1/melt/quote/xsl"),
            &MeltQuoteRequest {
                address,
                amount_grains,
                speed: MeltSpeed::Batched,
            },
        )
        .await
    }

    pub async fn get_melt_quote(&self, base_url: &str, quote_id: &str) -> MeltQuote {
        self.get_json(&format!("{base_url}/v1/melt/quote/xsl/{quote_id}"))
            .await
    }

    pub async fn mint_single_note(
        &self,
        base_url: &str,
        quote_id: &str,
        amount: u64,
        note_id: Hash32,
        recovery_hint: Option<RecoveryHint>,
    ) -> MintResponse {
        let info: FederationInfo = self.get_json(&format!("{base_url}/v1/info")).await;
        let mut req = MintRequest {
            quote_id: quote_id.to_string(),
            tree_id: 0,
            outputs: vec![MintOutputSpec {
                amount,
                lock_hash: BEARER_LOCK_HASH,
                note_id,
                recovery_hint,
            }],
            claim_sig: None,
        };
        sign_test_mint_request(
            &info.federation_id,
            amount,
            &mut req,
            &test_claim_keypair().1,
        );
        self.post_json(&format!("{base_url}/v1/mint/xsl"), &req)
            .await
    }
}

pub fn fund_address_on_rpc(
    rpc: &MockScrupleL1Rpc,
    address: &str,
    network: Network,
    amount_grains: u64,
    extra_blocks: u64,
) -> (Hash32, u64) {
    let (_ver, hash) = parse_bech32m_for_network(address, network).unwrap();
    let res = rpc.credit_confirmed_outputs(vec![Output::new_v2(hash, amount_grains)]);
    if extra_blocks > 0 {
        rpc.mine_empty_blocks(extra_blocks);
    }
    res
}

pub fn build_test_swap_request(
    fed_id: Hash32,
    request_id: &str,
    anchor_root: Hash32,
    nullifier: Hash32,
    out_commitment: Hash32,
    fee: u64,
) -> SwapRequest {
    let bind_digest = compute_swap_bind_digest(request_id, &[]);
    let proof = TestDigestStarkVerifier::make_test_proof(&SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root,
        nullifiers: vec![nullifier],
        out_commitments: vec![out_commitment],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 0,
        fee,
        bind_digest,
    });
    SwapRequest {
        request_id: request_id.to_string(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root,
        nullifiers: vec![nullifier],
        out_commitments: vec![out_commitment],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        fee,
        bind_digest,
        stark_proof_b64: BASE64_STD.encode(proof),
        lock_witnesses: vec![],
        recovery_hints: vec![],
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_test_melt_request(
    fed_id: Hash32,
    request_id: &str,
    quote_id: &str,
    rx_hash: Hash32,
    amount_grains: u64,
    fee_reserve_grains: u64,
    anchor_root: Hash32,
    nullifier: Hash32,
    change_commitment: Option<Hash32>,
) -> MeltRequest {
    let bind_digest = compute_melt_bind_digest_with_refund(
        request_id,
        quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        amount_grains,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
        None,
    );
    let out_commitments: Vec<Hash32> = change_commitment.into_iter().collect();
    let proof = TestDigestStarkVerifier::make_test_proof(&SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root,
        nullifiers: vec![nullifier],
        out_commitments: out_commitments.clone(),
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: amount_grains + fee_reserve_grains,
        fee: 0,
        bind_digest,
    });
    MeltRequest {
        request_id: request_id.to_string(),
        quote_id: quote_id.to_string(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root,
        nullifiers: vec![nullifier],
        out_commitments,
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        fee: 0,
        bind_digest,
        stark_proof_b64: BASE64_STD.encode(proof),
        lock_witnesses: vec![],
        refund_note_id: None,
        refund_lock_hash: None,
        refund_recovery_hint: None,
        recovery_hints: vec![],
    }
}

pub async fn spawn_mock_router(router: Router) -> (String, watch::Sender<bool>) {
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_listener(listener, router, rx).await;
    });
    (url, tx)
}

pub fn make_db_paths(dir: &Path, prefix: &str, count: usize) -> Vec<PathBuf> {
    (1..=count)
        .map(|i| dir.join(format!("{prefix}g{i}.redb")))
        .collect()
}

/// Record some minted eCash in the federation database in `data_dir`, as if it had been in use.
pub fn mark_federation_used(data_dir: &Path) {
    let storage = scruple_mint_fed::FedStorage::open(data_dir.join("federation.redb")).unwrap();
    let mut state = storage.load_fed_state().unwrap().expect("federation state");
    state.total_minted_grains = 1_000;
    let wtx = storage.begin_write().unwrap();
    scruple_mint_fed::FedStorage::write_fed_state(&wtx, &state).unwrap();
    wtx.commit().unwrap();
}
