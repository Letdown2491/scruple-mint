//! Pure-Rust Scruple L1 JSON-RPC client (`HttpScrupleL1Rpc`) matching `/home/barry/Projects/scruple/src/rpc.rs`
//! bit-for-bit, plus a full in-memory `MockScrupleL1Rpc` simulator supporting deposits, block mining,
//! mempool eviction, L1 reorgs, FSS-RBF `bump_tx`, and `dsproofs` double-spend injection.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use scruple_cash_core::{blake3_domain, Hash32, Network, DUST_FLOOR, MAX_STANDARD_TX_OUTPUTS};

use crate::error::{FedError, FedResult};
use crate::l1_tx::{rbf_shrink_sighash, OutPoint, Output, Transaction, TxBump, Utxo};

#[derive(Debug, Serialize)]
struct RpcRequest<'a> {
    method: &'a str,
    params: &'a serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize)]
struct RpcResponse {
    ok: bool,
    #[serde(default)]
    result: Option<serde_json::Value>,
    #[serde(default)]
    error: Option<String>,
}

/// Response of Scruple L1 `info` RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainInfo {
    pub height: u64,
    pub header_height: u64,
    pub tip_hash: String,
    pub genesis_hash: String,
    pub mempool_len: usize,
    pub mempool_bytes: usize,
    pub utxo_count: usize,
    #[serde(default)]
    pub pruned_below_height: u64,
    #[serde(default)]
    pub next_target_bits: String,
    #[serde(default)]
    pub peers: Vec<String>,
    #[serde(default)]
    pub connected_peers: usize,
    #[serde(default)]
    pub ban_count: usize,
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub coinbase_maturity: u64,
    #[serde(default)]
    pub block_reward: u64,
    #[serde(default)]
    pub dust_floor: u64,
    #[serde(default)]
    pub txindex: bool,
    #[serde(default)]
    pub clock_skew_warnings: u64,
    #[serde(default)]
    pub dsproof_count: usize,
}

/// Entry returned by Scruple L1 `utxos` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendableUtxo {
    pub outpoint: OutPoint,
    pub utxo: Utxo,
    pub mature: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryOutput {
    pub out_index: u32,
    pub addr_hash: String,
    pub amount: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryInput {
    pub outpoint: OutPoint,
    pub addr_hash: String,
    pub amount: u64,
}

/// Entry returned by Scruple L1 `address_history` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressHistoryEntry {
    pub txid: String,
    pub direction: String,
    pub amount: i64,
    pub fee: u64,
    pub block_height: Option<u64>,
    pub timestamp: Option<u64>,
    pub confirmations: u64,
    pub coinbase: bool,
    pub wallet_outputs: Vec<HistoryOutput>,
    pub wallet_inputs: Vec<HistoryInput>,
    pub external_outputs: Vec<HistoryOutput>,
    pub raw_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MempoolTxEntry {
    pub txid: String,
    pub fee: u64,
    pub bytes: usize,
    pub fee_per_byte: f64,
    pub inputs: usize,
    pub outputs: usize,
}

/// Response of Scruple L1 `mempool` RPC.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MempoolInfo {
    pub count: usize,
    pub bytes: usize,
    pub txs: Vec<MempoolTxEntry>,
}

/// Decoded transaction info returned by Scruple L1 `get_tx` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxInfo {
    pub txid: String,
    pub wtxid: String,
    /// `"mempool"` or `"confirmed"`.
    pub status: String,
    pub confirmations: u64,
    pub block_height: Option<u64>,
    pub block_hash: Option<String>,
    pub tx_index: Option<u32>,
    pub timestamp: Option<u64>,
    pub is_coinbase: bool,
    pub bytes: usize,
    pub fee: Option<u64>,
    #[serde(default)]
    pub double_spend_detected: bool,
    pub raw_hex: String,
}

/// Entry returned by Scruple L1 `dsproofs` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsProofEntry {
    pub outpoint: String,
    pub original_txid: String,
    pub conflicting_txid: String,
}

/// Response of Scruple L1 `submit_tx` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitTxResult {
    pub txid: String,
    pub fee: u64,
    pub bytes: usize,
    #[serde(default)]
    pub fast_fluff: bool,
}

/// Response of Scruple L1 `bump_tx` RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BumpTxResult {
    pub txid: String,
    pub fee: u64,
    pub bytes: usize,
    pub replaced_txids: Vec<String>,
}

/// Abstract Scruple L1 full-node JSON-RPC interface used by `FederationEngine`.
pub trait ScrupleL1Rpc: Send + Sync {
    fn info(&self) -> FedResult<ChainInfo>;
    fn utxos(&self, addr_hashes: &[Hash32]) -> FedResult<Vec<SpendableUtxo>>;
    fn address_history(
        &self,
        addr_hashes: &[Hash32],
        include_mempool: bool,
        limit: usize,
        offset: usize,
    ) -> FedResult<Vec<AddressHistoryEntry>>;
    fn mempool(&self) -> FedResult<MempoolInfo>;
    fn get_tx(&self, txid: &Hash32) -> FedResult<Option<TxInfo>>;
    fn dsproofs(&self) -> FedResult<Vec<DsProofEntry>>;
    fn submit_tx(&self, tx: &Transaction, fast_fluff: bool) -> FedResult<SubmitTxResult>;
    fn bump_tx(&self, bump: &TxBump) -> FedResult<BumpTxResult>;
}

/// Source of the `X-Scruple-Cookie` header sent to Scruple L1 JSON-RPC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcCookieSource {
    /// No cookie authentication header.
    None,
    /// Static inline cookie token.
    Inline(String),
    /// Path to an L1 `.cookie` file that is automatically reloaded on HTTP 401.
    File(PathBuf),
}

impl RpcCookieSource {
    /// Interpret a CLI/env cookie argument as either a cookie file path or an inline raw token.
    ///
    /// Treated as a file path when the path already exists on disk OR looks like a filesystem
    /// path (contains a path separator, starts with `.`, or ends with `.cookie`), so starting
    /// `scruple-mint` before the L1 node writes `.cookie` still hot-loads it once created instead
    /// of permanently sending the path string as an auth token.
    pub fn parse(raw: Option<&str>) -> Self {
        let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Self::None;
        };
        let path = Path::new(val);
        let looks_like_path = path.is_file()
            || val.contains('/')
            || val.contains('\\')
            || val.starts_with('.')
            || val.ends_with(".cookie");
        if looks_like_path {
            Self::File(path.to_path_buf())
        } else {
            Self::Inline(val.to_string())
        }
    }

    fn read_file(path: &Path) -> Option<String> {
        fs::read_to_string(path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }
}

/// Pure-Rust std-only HTTP/1.1 JSON-RPC client matching `scruple/src/rpc.rs`.
#[derive(Debug, Clone)]
pub struct HttpScrupleL1Rpc {
    rpc_addr: String,
    cookie_source: RpcCookieSource,
    cached_cookie: Arc<RwLock<Option<String>>>,
    timeout: Duration,
}

impl HttpScrupleL1Rpc {
    pub fn new(rpc_addr: impl Into<String>, cookie: Option<String>) -> Self {
        let source = match cookie.and_then(|c| {
            let trimmed = c.trim().to_string();
            (!trimmed.is_empty()).then_some(trimmed)
        }) {
            Some(c) => RpcCookieSource::Inline(c),
            None => RpcCookieSource::None,
        };
        Self::with_cookie_source(rpc_addr, source)
    }

    /// Create an L1 RPC client with an explicit [`RpcCookieSource`] (supporting live `.cookie`
    /// file hot-reloading after L1 node restarts).
    pub fn with_cookie_source(rpc_addr: impl Into<String>, cookie_source: RpcCookieSource) -> Self {
        let initial = match &cookie_source {
            RpcCookieSource::None => None,
            RpcCookieSource::Inline(c) => {
                let trimmed = c.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_string())
            }
            RpcCookieSource::File(path) => RpcCookieSource::read_file(path),
        };
        Self {
            rpc_addr: rpc_addr.into(),
            cookie_source,
            cached_cookie: Arc::new(RwLock::new(initial)),
            timeout: Duration::from_secs(30),
        }
    }

    /// Create an L1 RPC client backed by a `.cookie` file path that reloads automatically on 401.
    pub fn from_cookie_file(rpc_addr: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        Self::with_cookie_source(rpc_addr, RpcCookieSource::File(path.into()))
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn resolve_cookie(&self) -> Option<String> {
        if let Some(c) = self
            .cached_cookie
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return Some(c);
        }
        if let RpcCookieSource::File(path) = &self.cookie_source {
            if let Some(fresh) = RpcCookieSource::read_file(path) {
                *self
                    .cached_cookie
                    .write()
                    .unwrap_or_else(|e| e.into_inner()) = Some(fresh.clone());
                return Some(fresh);
            }
        }
        None
    }

    /// Re-read the cookie file from disk after an HTTP 401 response.
    ///
    /// Returns `Some(new_cookie)` only when backed by a cookie file and the on-disk token differs
    /// from `sent_cookie`, preventing redundant retry loops when credentials are genuinely invalid.
    fn reload_cookie_file(&self, sent_cookie: Option<&str>) -> Option<String> {
        let RpcCookieSource::File(path) = &self.cookie_source else {
            return None;
        };
        let fresh = RpcCookieSource::read_file(path)?;
        *self
            .cached_cookie
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(fresh.clone());
        if sent_cookie == Some(fresh.as_str()) {
            None
        } else {
            Some(fresh)
        }
    }

    fn call(&self, method: &str, params: serde_json::Value) -> FedResult<serde_json::Value> {
        let cookie = self.resolve_cookie();
        match self.call_once(method, &params, cookie.as_deref()) {
            Ok(val) => Ok(val),
            Err((Some(401), first_err)) => {
                if let Some(reloaded) = self.reload_cookie_file(cookie.as_deref()) {
                    self.call_once(method, &params, Some(reloaded.as_str()))
                        .map_err(|(_, err)| err)
                } else {
                    Err(first_err)
                }
            }
            Err((_, err)) => Err(err),
        }
    }

    fn call_typed<T: DeserializeOwned>(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> FedResult<T> {
        let val = self.call(method, params)?;
        serde_json::from_value(val).map_err(|e| FedError::Rpc(format!("decode {method}: {e}")))
    }

    fn call_once(
        &self,
        method: &str,
        params: &serde_json::Value,
        cookie: Option<&str>,
    ) -> Result<serde_json::Value, (Option<u16>, FedError)> {
        let addr = self
            .rpc_addr
            .strip_prefix("http://")
            .unwrap_or(&self.rpc_addr)
            .trim_end_matches('/');

        let mut stream = if let Ok(mut addrs) = addr.to_socket_addrs() {
            let sock = addrs.next().ok_or_else(|| {
                (
                    None,
                    FedError::Rpc(format!("failed to resolve RPC address {addr}")),
                )
            })?;
            TcpStream::connect_timeout(&sock, Duration::from_secs(5)).map_err(|e| {
                (
                    None,
                    FedError::Rpc(format!("connect to {addr} failed: {e}")),
                )
            })?
        } else {
            TcpStream::connect(addr).map_err(|e| {
                (
                    None,
                    FedError::Rpc(format!("connect to {addr} failed: {e}")),
                )
            })?
        };

        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| (None, FedError::Rpc(e.to_string())))?;
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .map_err(|e| (None, FedError::Rpc(e.to_string())))?;

        let body = serde_json::to_vec(&RpcRequest { method, params })
            .map_err(|e| (None, FedError::Rpc(e.to_string())))?;
        let mut req_buf = Vec::with_capacity(192 + body.len());
        let _ = write!(
            req_buf,
            "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n"
        );
        if let Some(c) = cookie {
            let _ = write!(req_buf, "X-Scruple-Cookie: {}\r\n", c.trim());
        }
        let _ = write!(
            req_buf,
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        req_buf.extend_from_slice(&body);
        stream
            .write_all(&req_buf)
            .and_then(|()| stream.flush())
            .map_err(|e| (None, FedError::Rpc(e.to_string())))?;

        let mut raw_bytes = Vec::new();
        stream
            .read_to_end(&mut raw_bytes)
            .map_err(|e| (None, FedError::Rpc(e.to_string())))?;
        let header_end = raw_bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| (None, FedError::Rpc("malformed HTTP response".into())))?;
        let headers = std::str::from_utf8(&raw_bytes[..header_end])
            .map_err(|e| (None, FedError::Rpc(format!("non-UTF8 HTTP headers: {e}"))))?;
        let raw_body = &raw_bytes[header_end + 4..];

        let status_line = headers.lines().next().unwrap_or("");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                (
                    None,
                    FedError::Rpc(format!("malformed HTTP status line: {status_line:?}")),
                )
            })?;

        let is_chunked = headers.lines().skip(1).any(|line| {
            line.split_once(':')
                .map(|(k, v)| {
                    k.trim().eq_ignore_ascii_case("transfer-encoding")
                        && v.to_ascii_lowercase().contains("chunked")
                })
                .unwrap_or(false)
        });

        let decoded_body: Cow<'_, [u8]> = if is_chunked {
            Cow::Owned(decode_chunked_body(raw_body).map_err(|e| (Some(status_code), e))?)
        } else {
            Cow::Borrowed(raw_body)
        };

        if !(200..=299).contains(&status_code) {
            let preview = String::from_utf8_lossy(&decoded_body);
            let trimmed = preview.trim();
            let snippet = trimmed
                .char_indices()
                .nth(256)
                .map(|(idx, _)| &trimmed[..idx])
                .unwrap_or(trimmed);
            return Err((
                Some(status_code),
                FedError::Rpc(format!("HTTP {status_code} ({status_line}): {snippet}")),
            ));
        }

        let resp: RpcResponse = serde_json::from_slice(&decoded_body).map_err(|e| {
            (
                Some(status_code),
                FedError::Rpc(format!("bad RPC JSON ({status_line}): {e}")),
            )
        })?;
        if resp.ok {
            Ok(resp.result.unwrap_or(serde_json::Value::Null))
        } else {
            Err((
                Some(status_code),
                FedError::Rpc(
                    resp.error
                        .unwrap_or_else(|| format!("RPC error ({status_line})")),
                ),
            ))
        }
    }
}

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` body (RFC 9112 §7.1).
fn decode_chunked_body(mut input: &[u8]) -> FedResult<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| FedError::Rpc("truncated chunked transfer-encoding size line".into()))?;
        let size_line = std::str::from_utf8(&input[..crlf])
            .map_err(|e| FedError::Rpc(format!("invalid chunk size line: {e}")))?;
        // Strip optional chunk extensions (`;...`).
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_size, 16)
            .map_err(|e| FedError::Rpc(format!("invalid chunk size {hex_size:?}: {e}")))?;
        input = &input[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        if input.len() < chunk_len + 2 {
            return Err(FedError::Rpc(
                "truncated chunked transfer-encoding body".into(),
            ));
        }
        out.extend_from_slice(&input[..chunk_len]);
        if &input[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(FedError::Rpc("missing CRLF after HTTP chunk".into()));
        }
        input = &input[chunk_len + 2..];
    }
    Ok(out)
}

impl ScrupleL1Rpc for HttpScrupleL1Rpc {
    fn info(&self) -> FedResult<ChainInfo> {
        self.call_typed("info", serde_json::json!({}))
    }

    fn utxos(&self, addr_hashes: &[Hash32]) -> FedResult<Vec<SpendableUtxo>> {
        if addr_hashes.is_empty() {
            return Ok(Vec::new());
        }
        let hexes: Vec<String> = addr_hashes.iter().map(hex::encode).collect();
        self.call_typed("utxos", serde_json::json!({ "addr_hashes": hexes }))
    }

    fn address_history(
        &self,
        addr_hashes: &[Hash32],
        include_mempool: bool,
        limit: usize,
        offset: usize,
    ) -> FedResult<Vec<AddressHistoryEntry>> {
        if addr_hashes.is_empty() {
            return Ok(Vec::new());
        }
        let hexes: Vec<String> = addr_hashes.iter().map(hex::encode).collect();
        self.call_typed(
            "address_history",
            serde_json::json!({
                "addr_hashes": hexes,
                "include_mempool": include_mempool,
                "limit": limit,
                "offset": offset,
            }),
        )
    }

    fn mempool(&self) -> FedResult<MempoolInfo> {
        self.call_typed("mempool", serde_json::json!({}))
    }

    fn get_tx(&self, txid: &Hash32) -> FedResult<Option<TxInfo>> {
        match self.call_typed("get_tx", serde_json::json!({ "txid": hex::encode(txid) })) {
            Ok(info) => Ok(Some(info)),
            Err(FedError::Rpc(msg))
                if msg.contains("not found") || msg.contains("transaction not found") =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    fn dsproofs(&self) -> FedResult<Vec<DsProofEntry>> {
        self.call_typed("dsproofs", serde_json::json!({}))
    }

    fn submit_tx(&self, tx: &Transaction, fast_fluff: bool) -> FedResult<SubmitTxResult> {
        self.call_typed(
            "submit_tx",
            serde_json::json!({
                "tx_hex": hex::encode(tx.to_bytes()),
                "fast_fluff": fast_fluff,
            }),
        )
    }

    fn bump_tx(&self, bump: &TxBump) -> FedResult<BumpTxResult> {
        self.call_typed(
            "bump_tx",
            serde_json::json!({
                "bump_hex": hex::encode(bump.to_bytes()),
            }),
        )
    }
}

// ---------------------------------------------------------------------------
// Deterministic in-memory MockScrupleL1Rpc for unit/reorg/RBF/double-spend tests
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct MockBlock {
    height: u64,
    hash: Hash32,
    timestamp: u64,
    txs: Vec<MockConfirmedTx>,
}

#[derive(Debug, Clone)]
struct MockConfirmedTx {
    tx: Transaction,
    tx_index: u32,
    fee: u64,
    spent_utxos: Vec<(OutPoint, Utxo)>,
}

#[derive(Debug, Clone)]
struct MockMempoolEntry {
    tx: Transaction,
    fee: u64,
    spent_utxos: Vec<(OutPoint, Utxo)>,
}

#[derive(Debug, Clone)]
struct MockChainState {
    network: Network,
    blocks: Vec<MockBlock>,
    utxos: BTreeMap<OutPoint, Utxo>,
    mempool: BTreeMap<Hash32, MockMempoolEntry>,
    dsproofs: Vec<DsProofEntry>,
    next_timestamp: u64,
    verify_signatures: bool,
}

impl MockChainState {
    fn new(network: Network) -> Self {
        let genesis = MockBlock {
            height: 0,
            hash: blake3_domain(b"mock-genesis", network.as_str().as_bytes()),
            timestamp: 1_800_000_000,
            txs: Vec::new(),
        };
        Self {
            network,
            blocks: vec![genesis],
            utxos: BTreeMap::new(),
            mempool: BTreeMap::new(),
            dsproofs: Vec::new(),
            next_timestamp: 1_800_000_300,
            verify_signatures: true,
        }
    }

    fn height(&self) -> u64 {
        self.blocks.last().map(|b| b.height).unwrap_or(0)
    }

    fn tip_hash(&self) -> Hash32 {
        self.blocks.last().map(|b| b.hash).unwrap_or([0u8; 32])
    }

    fn validate_tx_against_utxos(
        &self,
        tx: &Transaction,
    ) -> FedResult<(u64, Vec<(OutPoint, Utxo)>)> {
        if tx.is_coinbase() {
            return Err(FedError::Rpc("cannot submit coinbase tx".into()));
        }
        if tx.inputs.is_empty() || tx.outputs.is_empty() {
            return Err(FedError::Rpc("tx must have inputs and outputs".into()));
        }
        if tx.outputs.len() > MAX_STANDARD_TX_OUTPUTS {
            return Err(FedError::Rpc("exceeds MAX_STANDARD_TX_OUTPUTS".into()));
        }
        for w in tx.inputs.windows(2) {
            if w[0] >= w[1] {
                return Err(FedError::Rpc("inputs not strictly sorted".into()));
            }
        }
        for w in tx.outputs.windows(2) {
            if w[0] > w[1] {
                return Err(FedError::Rpc("outputs not canonically sorted".into()));
            }
        }
        let mut total_out = 0u64;
        for o in &tx.outputs {
            if o.amount < DUST_FLOOR {
                return Err(FedError::Rpc(format!(
                    "output amount {} below DUST_FLOOR {DUST_FLOOR}",
                    o.amount
                )));
            }
            total_out = total_out
                .checked_add(o.amount)
                .ok_or_else(|| FedError::Rpc("output sum overflow".into()))?;
        }

        let mut total_in = 0u64;
        let mut spent = Vec::with_capacity(tx.inputs.len());
        let mut required_addrs: BTreeSet<(u8, Hash32)> = BTreeSet::new();
        for op in &tx.inputs {
            let u = self
                .utxos
                .get(op)
                .ok_or_else(|| FedError::Rpc(format!("missing UTXO {op:?}")))?
                .clone();
            total_in = total_in
                .checked_add(u.output.amount)
                .ok_or_else(|| FedError::Rpc("input sum overflow".into()))?;
            required_addrs.insert((u.output.addr_version, u.output.addr_hash));
            spent.push((*op, u));
        }
        if total_in < total_out {
            return Err(FedError::Rpc(format!(
                "insufficient input value ({total_in} < {total_out})"
            )));
        }

        let sh = tx.sighash_iter(spent.iter().map(|(_, u)| u))?;
        let mut auth_addrs = Vec::with_capacity(tx.auth.len());
        for a in &tx.auth {
            a.validate_structure()?;
            if self.verify_signatures {
                a.verify_signatures(&sh)?;
            }
            auth_addrs.push((a.addr_version(), a.addr_hash()));
        }
        for w in auth_addrs.windows(2) {
            if w[0] >= w[1] {
                return Err(FedError::Rpc("auth entries not strictly sorted".into()));
            }
        }
        let expected: Vec<(u8, Hash32)> = required_addrs.into_iter().collect();
        if auth_addrs != expected {
            return Err(FedError::Rpc("auth entries mismatch spent inputs".into()));
        }
        Ok((total_in - total_out, spent))
    }

    fn insert_tx_utxos(
        utxos: &mut BTreeMap<OutPoint, Utxo>,
        height: u64,
        tx_index: u32,
        tx: &Transaction,
        txid: Hash32,
        is_coinbase: bool,
    ) {
        for (out_idx, out) in tx.outputs.iter().enumerate() {
            utxos.insert(
                OutPoint {
                    height,
                    tx_index,
                    out_index: out_idx as u32,
                },
                Utxo {
                    txid,
                    output: out.clone(),
                    is_coinbase,
                },
            );
        }
    }

    fn push_mock_block(&mut self, txs: Vec<MockConfirmedTx>, is_reorg: bool) -> u64 {
        let h = self.height() + 1;
        let ts = self.next_timestamp;
        self.next_timestamp += 300;
        let hash = if is_reorg {
            let mut seed = [0u8; 16];
            seed[..8].copy_from_slice(&h.to_le_bytes());
            seed[8..].copy_from_slice(&ts.to_le_bytes());
            blake3_domain(b"mock-reorg-block", &seed)
        } else {
            blake3_domain(b"mock-block", &h.to_le_bytes())
        };
        self.blocks.push(MockBlock {
            height: h,
            hash,
            timestamp: ts,
            txs,
        });
        h
    }

    fn rebuild_utxos_from_blocks(&mut self) {
        self.utxos.clear();
        for blk in &self.blocks {
            for ctx in &blk.txs {
                for (op, _) in &ctx.spent_utxos {
                    self.utxos.remove(op);
                }
                Self::insert_tx_utxos(
                    &mut self.utxos,
                    blk.height,
                    ctx.tx_index,
                    &ctx.tx,
                    ctx.tx.txid(),
                    ctx.tx.is_coinbase(),
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_history_entry(
    addr_set: &BTreeSet<Hash32>,
    txid: Hash32,
    tx: &Transaction,
    fee: u64,
    spent_utxos: &[(OutPoint, Utxo)],
    block_height: Option<u64>,
    timestamp: Option<u64>,
    confirmations: u64,
    coinbase: bool,
) -> Option<AddressHistoryEntry> {
    let mut wallet_outputs = Vec::new();
    let mut external_outputs = Vec::new();
    let mut net: i64 = 0;
    for (idx, out) in tx.outputs.iter().enumerate() {
        let ho = HistoryOutput {
            out_index: idx as u32,
            addr_hash: hex::encode(out.addr_hash),
            amount: out.amount,
        };
        if addr_set.contains(&out.addr_hash) {
            net += out.amount as i64;
            wallet_outputs.push(ho);
        } else {
            external_outputs.push(ho);
        }
    }
    let mut wallet_inputs = Vec::new();
    for (op, u) in spent_utxos {
        if addr_set.contains(&u.output.addr_hash) {
            net -= u.output.amount as i64;
            wallet_inputs.push(HistoryInput {
                outpoint: *op,
                addr_hash: hex::encode(u.output.addr_hash),
                amount: u.output.amount,
            });
        }
    }
    if wallet_outputs.is_empty() && wallet_inputs.is_empty() {
        return None;
    }
    Some(AddressHistoryEntry {
        txid: hex::encode(txid),
        direction: if net >= 0 {
            "receive".into()
        } else {
            "send".into()
        },
        amount: net,
        fee,
        block_height,
        timestamp,
        confirmations,
        coinbase,
        wallet_outputs,
        wallet_inputs,
        external_outputs,
        raw_hex: hex::encode(tx.to_bytes()),
    })
}

/// Thread-safe in-memory Scruple L1 node simulator for deterministic testing.
#[derive(Debug, Clone)]
pub struct MockScrupleL1Rpc {
    state: Arc<Mutex<MockChainState>>,
}

impl MockScrupleL1Rpc {
    pub fn new(network: Network) -> Self {
        Self {
            state: Arc::new(Mutex::new(MockChainState::new(network))),
        }
    }

    /// Mine `count` empty blocks (advancing confirmations for already-mined transactions).
    pub fn mine_empty_blocks(&self, count: u64) {
        let mut st = self.state.lock().unwrap();
        for _ in 0..count {
            st.push_mock_block(Vec::new(), false);
        }
    }

    /// Mine all currently valid mempool transactions into a new block and return its height.
    pub fn mine_mempool_block(&self) -> u64 {
        let mut st = self.state.lock().unwrap();
        let h = st.height() + 1;
        let entries: Vec<MockMempoolEntry> = st.mempool.values().cloned().collect();
        let mut confirmed = Vec::new();
        let mut tx_index = 1u32;
        for entry in entries {
            // Skip if an input was already spent by an earlier tx in the same block.
            if entry.tx.inputs.iter().any(|op| !st.utxos.contains_key(op)) {
                continue;
            }
            for op in &entry.tx.inputs {
                st.utxos.remove(op);
            }
            let txid = entry.tx.txid();
            MockChainState::insert_tx_utxos(&mut st.utxos, h, tx_index, &entry.tx, txid, false);
            confirmed.push(MockConfirmedTx {
                tx: entry.tx,
                tx_index,
                fee: entry.fee,
                spent_utxos: entry.spent_utxos,
            });
            tx_index += 1;
        }
        for c in &confirmed {
            st.mempool.remove(&c.tx.txid());
        }
        st.push_mock_block(confirmed, false)
    }

    /// Inject a confirmed funding/deposit transaction paying `outputs` and return `(txid, height)`.
    ///
    /// Uses a non-coinbase dummy input (matching `inject_mempool_deposit`) so `get_tx().is_coinbase`
    /// agrees with `insert_tx_utxos(..., is_coinbase = false)`.
    pub fn credit_confirmed_outputs(&self, outputs: Vec<Output>) -> (Hash32, u64) {
        let mut st = self.state.lock().unwrap();
        let h = st.height() + 1;
        let mut sorted = outputs;
        sorted.sort();
        let fake_input = OutPoint {
            height: 0,
            tx_index: 888_888,
            out_index: h as u32,
        };
        let tx = Transaction {
            coinbase_height: None,
            inputs: vec![fake_input],
            outputs: sorted,
            auth: Vec::new(),
        };
        let txid = tx.txid();
        MockChainState::insert_tx_utxos(&mut st.utxos, h, 0, &tx, txid, false);
        st.push_mock_block(
            vec![MockConfirmedTx {
                tx,
                tx_index: 0,
                fee: 0,
                spent_utxos: Vec::new(),
            }],
            false,
        );
        (txid, h)
    }

    /// Inject a confirmed coinbase transaction paying `outputs` and return `(txid, height)`.
    ///
    /// Used in tests verifying coinbase maturity enforcement (`is_coinbase = true`).
    pub fn credit_coinbase_outputs(&self, outputs: Vec<Output>) -> (Hash32, u64) {
        let mut st = self.state.lock().unwrap();
        let h = st.height() + 1;
        let mut sorted = outputs;
        sorted.sort();
        let tx = Transaction {
            coinbase_height: Some(h),
            inputs: Vec::new(),
            outputs: sorted,
            auth: Vec::new(),
        };
        let txid = tx.txid();
        MockChainState::insert_tx_utxos(&mut st.utxos, h, 0, &tx, txid, true);
        st.push_mock_block(
            vec![MockConfirmedTx {
                tx,
                tx_index: 0,
                fee: 0,
                spent_utxos: Vec::new(),
            }],
            false,
        );
        (txid, h)
    }

    /// Inject an unconfirmed (mempool) deposit transaction paying `outputs` and return its `txid`.
    pub fn inject_mempool_deposit(&self, outputs: Vec<Output>, nonce: u64) -> Hash32 {
        let mut st = self.state.lock().unwrap();
        let mut sorted = outputs;
        sorted.sort();
        let fake_input = OutPoint {
            height: 0,
            tx_index: 999_999,
            out_index: nonce as u32,
        };
        let tx = Transaction {
            coinbase_height: None,
            inputs: vec![fake_input],
            outputs: sorted,
            auth: Vec::new(),
        };
        let txid = tx.txid();
        st.mempool.insert(
            txid,
            MockMempoolEntry {
                tx,
                fee: 100,
                spent_utxos: Vec::new(),
            },
        );
        txid
    }

    /// Evict a transaction from the mempool (simulates mempool drop / congestion eviction).
    pub fn evict_from_mempool(&self, txid: &Hash32) -> bool {
        let mut st = self.state.lock().unwrap();
        st.mempool.remove(txid).is_some()
    }

    /// Simulate an L1 reorg rolling back `depth` tip blocks and optionally mining `replacement_empty_blocks`.
    pub fn simulate_reorg(&self, depth: usize, replacement_empty_blocks: u64) {
        let mut st = self.state.lock().unwrap();
        let keep = st.blocks.len().saturating_sub(depth).max(1);
        st.blocks.truncate(keep);
        st.rebuild_utxos_from_blocks();
        for _ in 0..replacement_empty_blocks {
            st.push_mock_block(Vec::new(), true);
        }
    }

    /// Inject a double-spend fraud proof for `original_txid`.
    pub fn inject_dsproof(
        &self,
        outpoint: &str,
        original_txid: &Hash32,
        conflicting_txid: &Hash32,
    ) {
        let mut st = self.state.lock().unwrap();
        st.dsproofs.push(DsProofEntry {
            outpoint: outpoint.to_string(),
            original_txid: hex::encode(original_txid),
            conflicting_txid: hex::encode(conflicting_txid),
        });
    }

    /// Clear all double-spend fraud proofs.
    pub fn clear_dsproofs(&self) {
        self.state.lock().unwrap().dsproofs.clear();
    }
}

impl ScrupleL1Rpc for MockScrupleL1Rpc {
    fn info(&self) -> FedResult<ChainInfo> {
        let st = self.state.lock().unwrap();
        let mempool_bytes: usize = st.mempool.values().map(|e| e.tx.to_bytes().len()).sum();
        Ok(ChainInfo {
            height: st.height(),
            header_height: st.height(),
            tip_hash: hex::encode(st.tip_hash()),
            genesis_hash: hex::encode(st.blocks[0].hash),
            mempool_len: st.mempool.len(),
            mempool_bytes,
            utxo_count: st.utxos.len(),
            pruned_below_height: 0,
            next_target_bits: "0x207fffff".into(),
            peers: Vec::new(),
            connected_peers: 0,
            ban_count: 0,
            network: st.network.as_str().to_string(),
            coinbase_maturity: st.network.params().coinbase_maturity,
            block_reward: 50_000_000_000,
            dust_floor: DUST_FLOOR,
            txindex: true,
            clock_skew_warnings: 0,
            dsproof_count: st.dsproofs.len(),
        })
    }

    fn utxos(&self, addr_hashes: &[Hash32]) -> FedResult<Vec<SpendableUtxo>> {
        let st = self.state.lock().unwrap();
        let set: BTreeSet<Hash32> = addr_hashes.iter().copied().collect();
        let next_h = st.height() + 1;
        let maturity = st.network.params().coinbase_maturity;
        let list = st
            .utxos
            .iter()
            .filter(|(_, u)| set.contains(&u.output.addr_hash))
            .map(|(op, u)| SpendableUtxo {
                outpoint: *op,
                utxo: u.clone(),
                mature: !u.is_coinbase || next_h >= op.height.saturating_add(maturity),
            })
            .collect();
        Ok(list)
    }

    fn address_history(
        &self,
        addr_hashes: &[Hash32],
        include_mempool: bool,
        limit: usize,
        offset: usize,
    ) -> FedResult<Vec<AddressHistoryEntry>> {
        let st = self.state.lock().unwrap();
        let set: BTreeSet<Hash32> = addr_hashes.iter().copied().collect();
        let tip_height = st.height();
        let mut entries = Vec::new();

        if include_mempool {
            for (&txid, e) in &st.mempool {
                if let Some(entry) = build_history_entry(
                    &set,
                    txid,
                    &e.tx,
                    e.fee,
                    &e.spent_utxos,
                    None,
                    None,
                    0,
                    false,
                ) {
                    entries.push(entry);
                }
            }
        }

        for blk in st.blocks.iter().rev() {
            let confs = tip_height.saturating_sub(blk.height) + 1;
            for ctx in &blk.txs {
                if let Some(entry) = build_history_entry(
                    &set,
                    ctx.tx.txid(),
                    &ctx.tx,
                    ctx.fee,
                    &ctx.spent_utxos,
                    Some(blk.height),
                    Some(blk.timestamp),
                    confs,
                    ctx.tx.is_coinbase(),
                ) {
                    entries.push(entry);
                }
            }
        }

        Ok(entries.into_iter().skip(offset).take(limit).collect())
    }

    fn mempool(&self) -> FedResult<MempoolInfo> {
        let st = self.state.lock().unwrap();
        let mut total_bytes = 0usize;
        let txs = st
            .mempool
            .iter()
            .map(|(txid, e)| {
                let bytes = e.tx.to_bytes().len();
                total_bytes += bytes;
                MempoolTxEntry {
                    txid: hex::encode(txid),
                    fee: e.fee,
                    bytes,
                    fee_per_byte: (e.fee as f64) / (bytes.max(1) as f64),
                    inputs: e.tx.inputs.len(),
                    outputs: e.tx.outputs.len(),
                }
            })
            .collect();
        Ok(MempoolInfo {
            count: st.mempool.len(),
            bytes: total_bytes,
            txs,
        })
    }

    fn get_tx(&self, txid: &Hash32) -> FedResult<Option<TxInfo>> {
        let st = self.state.lock().unwrap();
        let txid_hex = hex::encode(txid);
        if let Some(e) = st.mempool.get(txid) {
            let raw = e.tx.to_bytes();
            let ds = st.dsproofs.iter().any(|d| d.original_txid == txid_hex);
            return Ok(Some(TxInfo {
                txid: txid_hex,
                wtxid: hex::encode(e.tx.wtxid()),
                status: "mempool".into(),
                confirmations: 0,
                block_height: None,
                block_hash: None,
                tx_index: None,
                timestamp: None,
                is_coinbase: false,
                bytes: raw.len(),
                fee: Some(e.fee),
                double_spend_detected: ds,
                raw_hex: hex::encode(raw),
            }));
        }

        let tip_height = st.height();
        for blk in st.blocks.iter().rev() {
            for ctx in &blk.txs {
                if &ctx.tx.txid() == txid {
                    let raw = ctx.tx.to_bytes();
                    return Ok(Some(TxInfo {
                        txid: txid_hex,
                        wtxid: hex::encode(ctx.tx.wtxid()),
                        status: "confirmed".into(),
                        confirmations: tip_height.saturating_sub(blk.height) + 1,
                        block_height: Some(blk.height),
                        block_hash: Some(hex::encode(blk.hash)),
                        tx_index: Some(ctx.tx_index),
                        timestamp: Some(blk.timestamp),
                        is_coinbase: ctx.tx.is_coinbase(),
                        bytes: raw.len(),
                        fee: Some(ctx.fee),
                        double_spend_detected: false,
                        raw_hex: hex::encode(raw),
                    }));
                }
            }
        }
        Ok(None)
    }

    fn dsproofs(&self) -> FedResult<Vec<DsProofEntry>> {
        Ok(self.state.lock().unwrap().dsproofs.clone())
    }

    fn submit_tx(&self, tx: &Transaction, fast_fluff: bool) -> FedResult<SubmitTxResult> {
        let mut st = self.state.lock().unwrap();
        let txid = tx.txid();
        if let Some(existing) = st.mempool.get(&txid) {
            return Ok(SubmitTxResult {
                txid: hex::encode(txid),
                fee: existing.fee,
                bytes: existing.tx.to_bytes().len(),
                fast_fluff,
            });
        }
        let (fee, spent_utxos) = st.validate_tx_against_utxos(tx)?;
        // Reject conflicting mempool double-spend (must use bump_tx for RBF).
        let input_set: BTreeSet<OutPoint> = tx.inputs.iter().copied().collect();
        for (other_id, other) in &st.mempool {
            if other.tx.inputs.iter().any(|op| input_set.contains(op)) {
                return Err(FedError::Rpc(format!(
                    "conflicting mempool spend against {}",
                    hex::encode(other_id)
                )));
            }
        }
        let bytes = tx.to_bytes().len();
        st.mempool.insert(
            txid,
            MockMempoolEntry {
                tx: tx.clone(),
                fee,
                spent_utxos,
            },
        );
        Ok(SubmitTxResult {
            txid: hex::encode(txid),
            fee,
            bytes,
            fast_fluff,
        })
    }

    fn bump_tx(&self, bump: &TxBump) -> FedResult<BumpTxResult> {
        let mut st = self.state.lock().unwrap();
        let (new_fee, spent_utxos) = st.validate_tx_against_utxos(&bump.tx)?;
        let new_txid = bump.tx.txid();
        let input_set: BTreeSet<OutPoint> = bump.tx.inputs.iter().copied().collect();

        let conflicts: Vec<(Hash32, MockMempoolEntry)> = st
            .mempool
            .iter()
            .filter(|(_, e)| e.tx.inputs.iter().any(|op| input_set.contains(op)))
            .map(|(k, v)| (*k, v.clone()))
            .collect();
        if conflicts.is_empty() {
            return Err(FedError::Rpc(
                "bump_tx did not conflict with any mempool transaction".into(),
            ));
        }

        let mut total_old_fee = 0u64;
        for (old_id, old_entry) in &conflicts {
            total_old_fee = total_old_fee.saturating_add(old_entry.fee);
            // Verify every reduced/removed output in old_tx is authorized by a valid RbfShrinkProof.
            for old_out in &old_entry.tx.outputs {
                let new_sum: u64 = bump
                    .tx
                    .outputs
                    .iter()
                    .filter(|o| {
                        o.addr_version == old_out.addr_version && o.addr_hash == old_out.addr_hash
                    })
                    .map(|o| o.amount)
                    .sum();
                let old_sum: u64 = old_entry
                    .tx
                    .outputs
                    .iter()
                    .filter(|o| {
                        o.addr_version == old_out.addr_version && o.addr_hash == old_out.addr_hash
                    })
                    .map(|o| o.amount)
                    .sum();
                if new_sum < old_sum {
                    let msg = rbf_shrink_sighash(old_id, &new_txid);
                    let authorized = bump.shrink_proofs.iter().any(|p| {
                        p.old_txid == *old_id
                            && p.auth.addr_version() == old_out.addr_version
                            && p.auth.addr_hash() == old_out.addr_hash
                            && (!st.verify_signatures || p.auth.verify_signatures(&msg).is_ok())
                    });
                    if !authorized {
                        return Err(FedError::Rpc(
                            "FSS-RBF output shrink missing valid RbfShrinkProof".into(),
                        ));
                    }
                }
            }
        }
        if new_fee <= total_old_fee {
            return Err(FedError::Rpc(format!(
                "RBF fee {new_fee} must strictly exceed replaced fee {total_old_fee}"
            )));
        }

        let mut replaced_txids = Vec::with_capacity(conflicts.len());
        for (old_id, _) in conflicts {
            st.mempool.remove(&old_id);
            replaced_txids.push(hex::encode(old_id));
        }
        let bytes = bump.tx.to_bytes().len();
        st.mempool.insert(
            new_txid,
            MockMempoolEntry {
                tx: bump.tx.clone(),
                fee: new_fee,
                spent_utxos,
            },
        );
        Ok(BumpTxResult {
            txid: hex::encode(new_txid),
            fee: new_fee,
            bytes,
            replaced_txids,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn http_rpc_decodes_chunked_responses_and_rejects_non_2xx() {
        // 1. Chunked 200 OK JSON response with chunk extension.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let resp = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: application/json\r\n",
                "Transfer-Encoding: chunked\r\n",
                "Connection: close\r\n\r\n",
                "b;ext=1\r\n",
                "{\"ok\":true,\r\n",
                "16\r\n",
                "\"result\":{\"count\":0,\"b\r\n",
                "12\r\n",
                "ytes\":0,\"txs\":[]}}\r\n",
                "0\r\n\r\n"
            );
            stream.write_all(resp.as_bytes()).unwrap();
        });
        let client = HttpScrupleL1Rpc::new(addr.to_string(), None);
        let mp = client.mempool().unwrap();
        assert_eq!(mp.count, 0);
        assert_eq!(mp.bytes, 0);
        server.join().unwrap();

        // 2. Non-2xx status code (HTTP 401 Unauthorized) returns clean FedError::Rpc.
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let server2 = thread::spawn(move || {
            let (mut stream, _) = listener2.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\n\r\nunauthorized";
            stream.write_all(resp.as_bytes()).unwrap();
        });
        let client2 = HttpScrupleL1Rpc::new(addr2.to_string(), None);
        let err = client2.mempool().unwrap_err();
        match err {
            FedError::Rpc(msg) => {
                assert!(msg.contains("401"), "expected 401 in error: {msg}");
                assert!(msg.contains("unauthorized"), "expected body preview: {msg}");
            }
            other => panic!("expected FedError::Rpc, got {other:?}"),
        }
        server2.join().unwrap();
    }

    #[test]
    fn rpc_cookie_source_parse_distinguishes_paths_and_tokens() {
        assert_eq!(RpcCookieSource::parse(None), RpcCookieSource::None);
        assert_eq!(RpcCookieSource::parse(Some("")), RpcCookieSource::None);
        assert_eq!(RpcCookieSource::parse(Some("   ")), RpcCookieSource::None);

        // Paths that do not yet exist must still resolve as File so startup order never caches
        // the literal filesystem path as an auth header.
        assert_eq!(
            RpcCookieSource::parse(Some("/var/lib/scruple/testnet/.cookie")),
            RpcCookieSource::File(PathBuf::from("/var/lib/scruple/testnet/.cookie"))
        );
        assert_eq!(
            RpcCookieSource::parse(Some(".cookie")),
            RpcCookieSource::File(PathBuf::from(".cookie"))
        );
        assert_eq!(
            RpcCookieSource::parse(Some("node.cookie")),
            RpcCookieSource::File(PathBuf::from("node.cookie"))
        );

        // Raw tokens without path markers stay inline.
        assert_eq!(
            RpcCookieSource::parse(Some("deadbeef0123456789")),
            RpcCookieSource::Inline("deadbeef0123456789".to_string())
        );
        assert_eq!(
            RpcCookieSource::parse(Some("__cookie__:secret123")),
            RpcCookieSource::Inline("__cookie__:secret123".to_string())
        );
    }

    fn read_http_cookie_header(stream: &mut TcpStream) -> Option<String> {
        let mut buf = [0u8; 4096];
        let n = stream.read(&mut buf).unwrap_or(0);
        let req = String::from_utf8_lossy(&buf[..n]);
        for line in req.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("x-scruple-cookie") {
                    return Some(v.trim().to_string());
                }
            }
        }
        None
    }

    #[test]
    fn http_rpc_reloads_cookie_file_on_401_and_recovers() {
        let tmp_dir =
            std::env::temp_dir().join(format!("scruple-rpc-cookie-reload-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir);
        let cookie_path = tmp_dir.join(".cookie");
        fs::write(&cookie_path, "cookie-v1\n").unwrap();

        let expected_cookie = Arc::new(Mutex::new("cookie-v1".to_string()));
        let expected_srv = Arc::clone(&expected_cookie);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        // Expect 4 requests:
        // 1. Initial call with cookie-v1 -> 200 OK
        // 2. After L1 restart rotates cookie to cookie-v2: stale cookie-v1 -> 401
        // 3. Automatic retry after reloading cookie-v2 from disk -> 200 OK
        // 4. Subsequent call via cloned client uses cached cookie-v2 directly -> 200 OK
        let server = thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let got = read_http_cookie_header(&mut stream);
                seen.push(got.clone());
                let want = expected_srv.lock().unwrap().clone();
                if got.as_deref() == Some(want.as_str()) {
                    let body = "{\"ok\":true,\"result\":{\"count\":0,\"bytes\":0,\"txs\":[]}}";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                } else {
                    let body = "missing or invalid RPC cookie";
                    let resp = format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                }
            }
            seen
        });

        let client = HttpScrupleL1Rpc::from_cookie_file(addr.to_string(), &cookie_path);
        let cloned = client.clone();

        // 1. Succeeds with initial cookie-v1.
        assert_eq!(client.mempool().unwrap().count, 0);

        // Simulate L1 node restart regenerating `.cookie`.
        *expected_cookie.lock().unwrap() = "cookie-v2".to_string();
        fs::write(&cookie_path, "cookie-v2\n").unwrap();

        // 2+3. First attempt gets 401 with cookie-v1, reloads cookie-v2, retries once and succeeds.
        assert_eq!(client.mempool().unwrap().count, 0);

        // 4. Cloned client shares the refreshed cached cookie and succeeds on the first try.
        assert_eq!(cloned.mempool().unwrap().count, 0);

        let seen = server.join().unwrap();
        assert_eq!(
            seen,
            vec![
                Some("cookie-v1".to_string()),
                Some("cookie-v1".to_string()),
                Some("cookie-v2".to_string()),
                Some("cookie-v2".to_string()),
            ]
        );
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn http_rpc_loads_cookie_file_created_after_startup_and_avoids_401_loop() {
        let tmp_dir =
            std::env::temp_dir().join(format!("scruple-rpc-cookie-late-{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir);
        let cookie_path = tmp_dir.join(".cookie");
        let _ = fs::remove_file(&cookie_path);

        // Construct client BEFORE `.cookie` exists on disk.
        let source = RpcCookieSource::parse(Some(cookie_path.to_str().unwrap()));
        assert_eq!(source, RpcCookieSource::File(cookie_path.clone()));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = HttpScrupleL1Rpc::with_cookie_source(addr.to_string(), source);

        // L1 node now writes `.cookie` after mint startup.
        fs::write(&cookie_path, "boot-cookie\n").unwrap();

        let server = thread::spawn(move || {
            // Request 1: expects boot-cookie -> 200 OK
            {
                let (mut s1, _) = listener.accept().unwrap();
                let got1 = read_http_cookie_header(&mut s1);
                assert_eq!(got1.as_deref(), Some("boot-cookie"));
                let body = "{\"ok\":true,\"result\":{\"count\":0,\"bytes\":0,\"txs\":[]}}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                s1.write_all(resp.as_bytes()).unwrap();
            }

            // Request 2: reject boot-cookie with 401 while file is unchanged -> client must NOT retry
            {
                let (mut s2, _) = listener.accept().unwrap();
                let got2 = read_http_cookie_header(&mut s2);
                assert_eq!(got2.as_deref(), Some("boot-cookie"));
                let resp2 =
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\nConnection: close\r\n\r\nunauthorized";
                s2.write_all(resp2.as_bytes()).unwrap();
            }
        });

        assert_eq!(client.mempool().unwrap().count, 0);
        let err = client.mempool().unwrap_err();
        assert!(matches!(err, FedError::Rpc(ref m) if m.contains("401")));
        server.join().unwrap();
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
