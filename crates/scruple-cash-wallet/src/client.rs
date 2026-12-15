//! Multi-guardian failover HTTP/JSON client for SIP-0002 guardian gateways.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use reqwest::Client;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use scruple_cash_core::{
    CheckStateRequest, CheckStateResponse, FederationInfo, MeltQuote, MeltQuoteRequest,
    MeltRequest, MeltResponse, MerklePathResponse, MerkleRootResponse, MerkleSubtreeResponse,
    MintQuote, MintQuoteRequest, MintRequest, MintResponse, RestoreRequest, RestoreResponse,
    SwapRequest, SwapResponse,
};

use crate::error::{WalletError, WalletResult};

#[derive(Debug, Deserialize)]
struct GatewayErrorBody {
    code: u32,
    detail: String,
}

/// Multi-guardian HTTP client supporting automatic failover across all `N` guardian URLs
/// and targeted guardian routing for split-guardian privacy queries (§8.5).
#[derive(Debug)]
pub struct FederationClient {
    http: Client,
    /// Unpooled client (`pool_max_idle_per_host(0)`) used for §8.5 privacy-sensitive queries
    /// (`/v1/checkstate`, `/v1/restore`, `/v1/merkle/subtree`) so they never reuse persistent
    /// TCP/TLS sockets with L1-linked `mint`/`melt`/`swap` requests.
    privacy_http: Client,
    urls: Vec<String>,
    cursor: AtomicUsize,
}

impl Clone for FederationClient {
    fn clone(&self) -> Self {
        Self {
            http: self.http.clone(),
            privacy_http: self.privacy_http.clone(),
            urls: self.urls.clone(),
            cursor: AtomicUsize::new(self.cursor.load(Ordering::Relaxed)),
        }
    }
}

/// Build a configured `reqwest::Client` tuned for multi-guardian HTTP keep-alive reuse.
///
/// Disables HTTP redirects (`Policy::none()`) to prevent SSRF, quorum vote redirect spoofing,
/// and HTLC preimage / POST-body exfiltration, and bounds idle pool lifetime to 30s (below
/// typical 60s–65s reverse-proxy timeouts).
pub(crate) fn build_http_client() -> WalletResult<Client> {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .pool_idle_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(8)
        .tcp_keepalive(Duration::from_secs(30))
        .tcp_nodelay(true)
        .build()
        .map_err(|e| WalletError::Transport(format!("failed to build HTTP client: {e}")))
}

/// Build a non-pooled `reqwest::Client` (no idle keep-alive reuse, no redirects) for SIP-0002
/// §8.5 privacy-sensitive read queries (`/v1/checkstate`, `/v1/restore`, `/v1/merkle/subtree`).
pub(crate) fn build_privacy_http_client() -> WalletResult<Client> {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .pool_max_idle_per_host(0)
        .tcp_nodelay(true)
        .build()
        .map_err(|e| WalletError::Transport(format!("failed to build privacy HTTP client: {e}")))
}

impl FederationClient {
    pub fn new(urls: Vec<String>) -> WalletResult<Self> {
        Self::with_http_clients(build_http_client()?, build_privacy_http_client()?, urls)
    }

    pub(crate) fn with_http_clients(
        http: Client,
        privacy_http: Client,
        urls: Vec<String>,
    ) -> WalletResult<Self> {
        let cleaned: Vec<String> = urls
            .into_iter()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
            .collect();
        if cleaned.is_empty() {
            return Err(WalletError::InvalidArgument(
                "at least one guardian URL is required".into(),
            ));
        }
        Ok(Self {
            http,
            privacy_http,
            urls: cleaned,
            cursor: AtomicUsize::new(0),
        })
    }

    pub fn urls(&self) -> &[String] {
        &self.urls
    }

    fn ordered_indices(&self, preferred: Option<usize>) -> Vec<usize> {
        let n = self.urls.len();
        let start = preferred.unwrap_or_else(|| self.cursor.fetch_add(1, Ordering::Relaxed)) % n;
        (0..n).map(|offset| (start + offset) % n).collect()
    }

    async fn send_with_failover_client<T: DeserializeOwned>(
        &self,
        client: &Client,
        path: &str,
        preferred_guardian: Option<usize>,
        build: impl Fn(&Client, &str) -> reqwest::RequestBuilder,
    ) -> WalletResult<(T, usize)> {
        let mut last_err = None;
        for idx in self.ordered_indices(preferred_guardian) {
            let url = format!("{}{path}", self.urls[idx]);
            match build(client, &url).send().await {
                Ok(resp) => match decode_response(resp).await {
                    Ok(val) => return Ok((val, idx)),
                    Err(err) if is_failover_error(&err) => {
                        last_err = Some(format!("{url}: {err}"));
                    }
                    Err(err) => return Err(err),
                },
                Err(e) => {
                    last_err = Some(format!("{url}: {e}"));
                }
            }
        }
        Err(WalletError::Transport(
            last_err.unwrap_or_else(|| "no guardian URLs available".into()),
        ))
    }

    async fn send_with_failover<T: DeserializeOwned>(
        &self,
        path: &str,
        preferred_guardian: Option<usize>,
        build: impl Fn(&Client, &str) -> reqwest::RequestBuilder,
    ) -> WalletResult<(T, usize)> {
        self.send_with_failover_client(&self.http, path, preferred_guardian, build)
            .await
    }

    async fn send_at_client<T: DeserializeOwned>(
        &self,
        client: &Client,
        path: &str,
        guardian_idx: usize,
        build: impl Fn(&Client, &str) -> reqwest::RequestBuilder,
    ) -> WalletResult<T> {
        let base = self.urls.get(guardian_idx).ok_or_else(|| {
            WalletError::InvalidArgument(format!("guardian index {guardian_idx} out of range"))
        })?;
        let url = format!("{base}{path}");
        let resp = build(client, &url)
            .send()
            .await
            .map_err(|e| WalletError::Transport(format!("{url}: {e}")))?;
        decode_response(resp).await
    }

    async fn send_at<T: DeserializeOwned>(
        &self,
        path: &str,
        guardian_idx: usize,
        build: impl Fn(&Client, &str) -> reqwest::RequestBuilder,
    ) -> WalletResult<T> {
        self.send_at_client(&self.http, path, guardian_idx, build)
            .await
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        preferred_guardian: Option<usize>,
    ) -> WalletResult<T> {
        let (val, _) = self
            .send_with_failover(path, preferred_guardian, |http, url| http.get(url))
            .await?;
        Ok(val)
    }

    async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        body: &Req,
        preferred_guardian: Option<usize>,
    ) -> WalletResult<Resp> {
        let (val, _) = self
            .post_json_with_guardian(path, body, preferred_guardian)
            .await?;
        Ok(val)
    }

    async fn post_json_with_guardian<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        body: &Req,
        preferred_guardian: Option<usize>,
    ) -> WalletResult<(Resp, usize)> {
        self.send_with_failover(path, preferred_guardian, |http, url| {
            http.post(url).json(body)
        })
        .await
    }

    async fn get_json_at<T: DeserializeOwned>(
        &self,
        path: &str,
        guardian_idx: usize,
    ) -> WalletResult<T> {
        self.send_at(path, guardian_idx, |http, url| http.get(url))
            .await
    }

    pub async fn info(&self) -> WalletResult<FederationInfo> {
        self.get_json("/v1/info", None).await
    }

    pub async fn info_at(&self, guardian_idx: usize) -> WalletResult<FederationInfo> {
        self.get_json_at("/v1/info", guardian_idx).await
    }

    pub async fn merkle_root(&self, tree_id: u32) -> WalletResult<MerkleRootResponse> {
        self.merkle_root_preferring(tree_id, None).await
    }

    pub async fn merkle_root_preferring(
        &self,
        tree_id: u32,
        preferred_guardian: Option<usize>,
    ) -> WalletResult<MerkleRootResponse> {
        self.get_json(&format!("/v1/merkle/root/{tree_id}"), preferred_guardian)
            .await
    }

    pub async fn merkle_root_at(
        &self,
        tree_id: u32,
        guardian_idx: usize,
    ) -> WalletResult<MerkleRootResponse> {
        self.get_json_at(&format!("/v1/merkle/root/{tree_id}"), guardian_idx)
            .await
    }

    pub async fn merkle_subtree(
        &self,
        tree_id: u32,
        bucket_index: u32,
    ) -> WalletResult<MerkleSubtreeResponse> {
        self.merkle_subtree_preferring(tree_id, bucket_index, None)
            .await
    }

    pub async fn merkle_subtree_preferring(
        &self,
        tree_id: u32,
        bucket_index: u32,
        preferred_guardian: Option<usize>,
    ) -> WalletResult<MerkleSubtreeResponse> {
        let (val, _) = self
            .send_with_failover_client(
                &self.privacy_http,
                &format!("/v1/merkle/subtree/{tree_id}/{bucket_index}"),
                preferred_guardian,
                |http, url| http.get(url),
            )
            .await?;
        Ok(val)
    }

    pub async fn merkle_path(
        &self,
        tree_id: u32,
        leaf_index: u32,
        preferred_guardian: Option<usize>,
    ) -> WalletResult<MerklePathResponse> {
        self.get_json(
            &format!("/v1/merkle/path/{tree_id}/{leaf_index}"),
            preferred_guardian,
        )
        .await
    }

    pub async fn create_mint_quote(&self, req: &MintQuoteRequest) -> WalletResult<MintQuote> {
        self.post_json("/v1/mint/quote/xsl", req, None).await
    }

    pub async fn get_mint_quote(&self, quote_id: &str) -> WalletResult<MintQuote> {
        self.get_json(&format!("/v1/mint/quote/xsl/{quote_id}"), None)
            .await
    }

    pub async fn get_mint_quote_at(
        &self,
        quote_id: &str,
        guardian_idx: usize,
    ) -> WalletResult<MintQuote> {
        self.get_json_at(&format!("/v1/mint/quote/xsl/{quote_id}"), guardian_idx)
            .await
    }

    pub async fn mint(&self, req: &MintRequest) -> WalletResult<MintResponse> {
        self.post_json("/v1/mint/xsl", req, None).await
    }

    pub async fn mint_with_guardian(
        &self,
        req: &MintRequest,
    ) -> WalletResult<(MintResponse, usize)> {
        self.post_json_with_guardian("/v1/mint/xsl", req, None)
            .await
    }

    pub async fn swap(&self, req: &SwapRequest) -> WalletResult<SwapResponse> {
        self.post_json("/v1/swap", req, None).await
    }

    pub async fn swap_with_guardian(
        &self,
        req: &SwapRequest,
    ) -> WalletResult<(SwapResponse, usize)> {
        self.post_json_with_guardian("/v1/swap", req, None).await
    }

    pub async fn create_melt_quote(&self, req: &MeltQuoteRequest) -> WalletResult<MeltQuote> {
        self.post_json("/v1/melt/quote/xsl", req, None).await
    }

    pub async fn get_melt_quote(&self, quote_id: &str) -> WalletResult<MeltQuote> {
        self.get_json(&format!("/v1/melt/quote/xsl/{quote_id}"), None)
            .await
    }

    pub async fn get_melt_quote_at(
        &self,
        quote_id: &str,
        guardian_idx: usize,
    ) -> WalletResult<MeltQuote> {
        self.get_json_at(&format!("/v1/melt/quote/xsl/{quote_id}"), guardian_idx)
            .await
    }

    pub async fn melt(&self, req: &MeltRequest) -> WalletResult<MeltResponse> {
        self.post_json("/v1/melt/xsl", req, None).await
    }

    pub async fn check_state(
        &self,
        req: &CheckStateRequest,
        preferred_guardian: Option<usize>,
    ) -> WalletResult<CheckStateResponse> {
        let (val, _) = self
            .send_with_failover_client(
                &self.privacy_http,
                "/v1/checkstate",
                preferred_guardian,
                |http, url| http.post(url).json(req),
            )
            .await?;
        Ok(val)
    }

    pub async fn check_state_at(
        &self,
        req: &CheckStateRequest,
        guardian_idx: usize,
    ) -> WalletResult<CheckStateResponse> {
        self.send_at_client(
            &self.privacy_http,
            "/v1/checkstate",
            guardian_idx,
            |http, url| http.post(url).json(req),
        )
        .await
    }

    pub async fn restore(
        &self,
        req: &RestoreRequest,
        preferred_guardian: Option<usize>,
    ) -> WalletResult<RestoreResponse> {
        let (val, _) = self
            .send_with_failover_client(
                &self.privacy_http,
                "/v1/restore",
                preferred_guardian,
                |http, url| http.post(url).json(req),
            )
            .await?;
        Ok(val)
    }

    pub async fn restore_at(
        &self,
        req: &RestoreRequest,
        guardian_idx: usize,
    ) -> WalletResult<RestoreResponse> {
        self.send_at_client(
            &self.privacy_http,
            "/v1/restore",
            guardian_idx,
            |http, url| http.post(url).json(req),
        )
        .await
    }
}

fn is_failover_error(err: &WalletError) -> bool {
    match err {
        WalletError::Transport(_) => true,
        WalletError::Api { status, .. } => *status >= 500 || *status == 429,
        _ => false,
    }
}

async fn decode_response<T: DeserializeOwned>(resp: reqwest::Response) -> WalletResult<T> {
    let status = resp.status();
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| WalletError::Transport(format!("failed reading response body: {e}")))?;
    if status.is_success() {
        serde_json::from_slice(&bytes)
            .map_err(|e| WalletError::Transport(format!("failed decoding JSON response: {e}")))
    } else if let Ok(err_body) = serde_json::from_slice::<GatewayErrorBody>(&bytes) {
        Err(WalletError::Api {
            status: status.as_u16(),
            code: err_body.code,
            detail: err_body.detail,
        })
    } else {
        let detail = String::from_utf8_lossy(&bytes).into_owned();
        Err(WalletError::Api {
            status: status.as_u16(),
            code: u32::from(status.as_u16()),
            detail,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn federation_client_builds_with_rustls_tls_and_accepts_https_and_loopback_urls() {
        let client = FederationClient::new(vec![
            "https://mint.testnet.scruple.money/".into(),
            "http://127.0.0.1:3338".into(),
        ])
        .expect("reqwest client with rustls-tls-webpki-roots should build cleanly");
        assert_eq!(
            client.urls(),
            &[
                "https://mint.testnet.scruple.money".to_string(),
                "http://127.0.0.1:3338".to_string(),
            ]
        );
        assert!(FederationClient::new(vec![]).is_err());
    }
}
