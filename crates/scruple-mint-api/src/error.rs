//! Structured HTTP/JSON error responses (`{ "code": u32, "detail": String }`) and
//! JSON extractor wrapper for `scruple-mint-api`.

use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, FromRequestParts, Path, Request};
use axum::http::header::RETRY_AFTER;
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use scruple_mint_fed::FedError;

/// Canonical JSON error payload returned by all `scruple-mint-api` endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: u32,
    pub detail: String,
}

/// Stable numeric error codes for SIP-0002 HTTP/JSON gateway responses.
pub mod codes {
    pub const INVALID_REQUEST: u32 = 1000;
    pub const STARK_VERIFICATION_FAILED: u32 = 1001;
    pub const PROOF_TOO_LARGE: u32 = 1002;
    pub const BODY_TOO_LARGE: u32 = 1003;
    pub const LOCK_VERIFICATION_FAILED: u32 = 1004;
    pub const QUOTE_EXPIRED: u32 = 1005;
    pub const INVALID_ANCHOR_ROOT: u32 = 1006;
    pub const MINT_AUTH_FAILED: u32 = 1007;

    pub const PAYMENT_REQUIRED: u32 = 2001;

    pub const NOT_FOUND: u32 = 3001;

    pub const CONFLICT: u32 = 4001;
    pub const NULLIFIER_ALREADY_SPENT: u32 = 4002;
    pub const NULLIFIER_PENDING: u32 = 4003;
    pub const TREE_PRUNED: u32 = 4010;

    pub const RATE_LIMITED: u32 = 4290;

    pub const INTERNAL_ERROR: u32 = 5000;
    pub const SERVICE_UNAVAILABLE: u32 = 5001;
    pub const FEDERATION_MIGRATING: u32 = 5002;
    pub const INSUFFICIENT_HOT_LIQUIDITY: u32 = 5003;
    pub const CIRCUIT_BREAKER_TRIPPED: u32 = 5004;
}

/// Gateway HTTP error pairing an HTTP status code with a structured `{ code, detail }` body.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: u32,
    pub detail: String,
    pub retry_after: Option<u64>,
}

impl ApiError {
    pub fn new(status: StatusCode, code: u32, detail: impl Into<String>) -> Self {
        Self {
            status,
            code,
            detail: detail.into(),
            retry_after: None,
        }
    }

    pub fn with_retry_after(mut self, secs: u64) -> Self {
        self.retry_after = Some(secs.max(1));
        self
    }

    pub fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, codes::INVALID_REQUEST, detail)
    }

    pub fn bad_request(code: u32, detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, code, detail)
    }

    pub fn payment_required(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::PAYMENT_REQUIRED,
            codes::PAYMENT_REQUIRED,
            detail,
        )
    }

    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, codes::NOT_FOUND, detail)
    }

    pub fn method_not_allowed(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::METHOD_NOT_ALLOWED,
            codes::INVALID_REQUEST,
            detail,
        )
    }

    pub fn conflict(code: u32, detail: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, code, detail)
    }

    pub fn rate_limited(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, codes::RATE_LIMITED, detail)
    }

    pub fn payload_too_large(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::PAYLOAD_TOO_LARGE, codes::BODY_TOO_LARGE, detail)
    }

    pub fn internal(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            codes::INTERNAL_ERROR,
            detail,
        )
    }
}

impl From<FedError> for ApiError {
    fn from(err: FedError) -> Self {
        let detail = err.to_string();
        match err {
            FedError::InvalidRequest(_) | FedError::Core(_) | FedError::MultisigQr(_) => {
                Self::bad_request(codes::INVALID_REQUEST, detail)
            }
            FedError::StarkVerificationFailed(_) => {
                Self::bad_request(codes::STARK_VERIFICATION_FAILED, detail)
            }
            FedError::LockVerificationFailed(_) => {
                Self::bad_request(codes::LOCK_VERIFICATION_FAILED, detail)
            }
            FedError::MintAuthFailed(_) => {
                Self::new(StatusCode::UNAUTHORIZED, codes::MINT_AUTH_FAILED, detail)
            }
            FedError::InvalidAnchorRoot(_) => Self::bad_request(codes::INVALID_ANCHOR_ROOT, detail),
            FedError::QuoteExpired => Self::bad_request(codes::QUOTE_EXPIRED, detail),
            FedError::QuoteNotPaid(_) => Self::payment_required(detail),
            FedError::NotFound(_) => Self::not_found(detail),
            FedError::Conflict(_) => Self::conflict(codes::CONFLICT, detail),
            FedError::NullifierAlreadySpent => {
                Self::conflict(codes::NULLIFIER_ALREADY_SPENT, detail)
            }
            FedError::NullifierPending => Self::conflict(codes::NULLIFIER_PENDING, detail),
            FedError::PrunedTree(_) => Self::new(StatusCode::GONE, codes::TREE_PRUNED, detail),
            FedError::FederationMigrating => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                codes::FEDERATION_MIGRATING,
                detail,
            ),
            FedError::InsufficientHotLiquidity { .. } => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                codes::INSUFFICIENT_HOT_LIQUIDITY,
                detail,
            ),
            FedError::CircuitBreakerTripped(_) => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                codes::CIRCUIT_BREAKER_TRIPPED,
                detail,
            ),
            FedError::PolicyViolation(ref msg)
                if msg.contains("active unpaid") && msg.contains("cap reached") =>
            {
                Self::rate_limited(detail).with_retry_after(60)
            }
            FedError::PolicyViolation(_) => Self::new(
                StatusCode::SERVICE_UNAVAILABLE,
                codes::SERVICE_UNAVAILABLE,
                detail,
            ),
            FedError::Storage(_) | FedError::Rpc(_) | FedError::Quorum(_) => Self::internal(detail),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = ErrorBody {
            code: self.code,
            detail: self.detail,
        };
        let mut resp = (self.status, Json(body)).into_response();
        if let Some(secs) = self.retry_after {
            resp.headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from(secs));
        }
        resp
    }
}

/// JSON request body extractor that formats all deserialization and body-limit rejections
/// into our canonical `{ "code": u32, "detail": String }` JSON error envelope.
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(val)) => Ok(Self(val)),
            Err(rej) => {
                let err = match rej {
                    JsonRejection::BytesRejection(ref b) => {
                        let msg = b.body_text();
                        if msg.to_ascii_lowercase().contains("length limit")
                            || b.status() == StatusCode::PAYLOAD_TOO_LARGE
                        {
                            ApiError::payload_too_large(msg)
                        } else {
                            ApiError::bad_request(codes::INVALID_REQUEST, msg)
                        }
                    }
                    other => ApiError::bad_request(codes::INVALID_REQUEST, other.body_text()),
                };
                Err(err)
            }
        }
    }
}

/// Run a fallible blocking engine/crypto closure off the Tokio async runtime and map both join
/// errors and `FedError` into `ApiError`.
pub(crate) async fn spawn_blocking_api<T, F>(f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, FedError> + Send + 'static,
{
    spawn_blocking_join(f).await?.map_err(ApiError::from)
}

/// Run an arbitrary blocking closure off the Tokio async runtime, mapping only join failures into
/// `ApiError::internal`.
pub(crate) async fn spawn_blocking_join<T, F>(f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ApiError::internal(format!("worker join error: {e}")))
}

/// Path parameter extractor that formats deserialization rejections (e.g. non-numeric `tree_id`)
/// into our canonical `{ "code": u32, "detail": String }` JSON error envelope.
pub struct ApiPath<T>(pub T);

impl<S, T> FromRequestParts<S> for ApiPath<T>
where
    T: DeserializeOwned + Send,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Path::<T>::from_request_parts(parts, state).await {
            Ok(Path(val)) => Ok(Self(val)),
            Err(rej) => Err(ApiError::bad_request(
                codes::INVALID_REQUEST,
                rej.body_text(),
            )),
        }
    }
}
