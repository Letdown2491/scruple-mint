//! Per-IP token-bucket rate limiter protecting unauthenticated quote, swap, melt,
//! checkstate, and restore endpoints per SIP-0002 §8.6.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Rate limit class for endpoint-specific token buckets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateLimitClass {
    /// Quote creation endpoints (`POST /v1/mint/quote/xsl`, `POST /v1/melt/quote/xsl`).
    Quote,
    /// Note issuance endpoint (`POST /v1/mint/xsl`), isolated from quote creation spam.
    Mint,
    SwapOrMelt,
    RestoreOrCheck,
    /// Unauthenticated GET discovery, reserves, Merkle, and quote-lookup endpoints.
    Read,
    /// Authenticated peer-to-peer `/internal/v1/bft/*` traffic ceiling per direct IP.
    PeerRequest,
    /// Strict per-IP penalty bucket consumed only on `/internal/v1/bft/*` auth/replay failures.
    PeerAuthFailure,
}

/// Token-bucket parameters for a single endpoint class.
#[derive(Debug, Clone, Copy)]
pub struct BucketPolicy {
    /// Maximum burst tokens per IP.
    pub burst: f64,
    /// Sustained tokens refilled per second per IP.
    pub refill_per_sec: f64,
}

/// Aggregate per-IP rate limiting configuration for `scruple-mint-api`.
#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    pub quote: BucketPolicy,
    pub mint: BucketPolicy,
    pub swap_or_melt: BucketPolicy,
    pub restore_or_check: BucketPolicy,
    pub read: BucketPolicy,
    pub peer_request: BucketPolicy,
    pub peer_auth_failure: BucketPolicy,
    /// Maximum concurrent active unpaid mint quotes allowed per IP (`0` disables per-IP cap).
    pub max_active_unpaid_mint_quotes_per_ip: usize,
    /// Maximum concurrent active unpaid melt quotes allowed per IP (`0` disables per-IP cap).
    pub max_active_unpaid_melt_quotes_per_ip: usize,
    /// Maximum tracked `(ip, class)` buckets before pruning idle entries.
    pub max_tracked_entries: usize,
    /// Evict entries idle for longer than this duration during cleanup.
    pub idle_ttl: Duration,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            // Strict per-IP quote creation policy (5 burst, 6/min sustained) so a single IP
            // cannot rapidly exhaust the global active-unpaid quote cap or HD address pool (#1).
            quote: BucketPolicy {
                burst: 5.0,
                refill_per_sec: 0.1,
            },
            mint: BucketPolicy {
                burst: 20.0,
                refill_per_sec: 5.0,
            },
            swap_or_melt: BucketPolicy {
                burst: 15.0,
                refill_per_sec: 5.0,
            },
            restore_or_check: BucketPolicy {
                burst: 30.0,
                refill_per_sec: 10.0,
            },
            read: BucketPolicy {
                burst: 60.0,
                refill_per_sec: 20.0,
            },
            // Generous per-IP ceiling for legitimate guardian-to-guardian BFT meshes (including
            // multi-guardian localhost test clusters) while still bounding accidental storms.
            peer_request: BucketPolicy {
                burst: 600.0,
                refill_per_sec: 300.0,
            },
            // Strict per-IP failure budget consumed only when peer header auth or replay checks
            // fail, capping unauthenticated LAN signature-verification floods to 2/sec sustained.
            peer_auth_failure: BucketPolicy {
                burst: 25.0,
                refill_per_sec: 2.0,
            },
            max_active_unpaid_mint_quotes_per_ip: 8,
            max_active_unpaid_melt_quotes_per_ip: 16,
            max_tracked_entries: 16_384,
            idle_ttl: Duration::from_secs(300),
        }
    }
}

impl RateLimitConfig {
    /// Generous configuration convenient for automated integration tests that still want
    /// the rate limiter middleware active without tripping on bursts.
    pub fn permissive() -> Self {
        let p = BucketPolicy {
            burst: 1_000.0,
            refill_per_sec: 1_000.0,
        };
        Self {
            quote: p,
            mint: p,
            swap_or_melt: p,
            restore_or_check: p,
            read: p,
            peer_request: p,
            peer_auth_failure: p,
            max_active_unpaid_mint_quotes_per_ip: 0,
            max_active_unpaid_melt_quotes_per_ip: 0,
            ..Self::default()
        }
    }

    pub fn policy_for(&self, class: RateLimitClass) -> BucketPolicy {
        match class {
            RateLimitClass::Quote => self.quote,
            RateLimitClass::Mint => self.mint,
            RateLimitClass::SwapOrMelt => self.swap_or_melt,
            RateLimitClass::RestoreOrCheck => self.restore_or_check,
            RateLimitClass::Read => self.read,
            RateLimitClass::PeerRequest => self.peer_request,
            RateLimitClass::PeerAuthFailure => self.peer_auth_failure,
        }
    }
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

#[derive(Debug, Clone)]
struct IpTrackedQuotes {
    quote_ids: Vec<String>,
    in_flight: usize,
    last_touched: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QuoteKind {
    Mint,
    Melt,
}

/// RAII reservation guard for an atomic per-IP unpaid quote-cap slot.
///
/// Holding this guard accounts for an in-flight quote creation without holding any mutex across
/// `.await`. Calling [`Self::commit`] converts the reservation into a tracked `quote_id`; dropping
/// it without committing (on error or request cancellation) releases the slot automatically.
#[derive(Debug)]
pub struct QuoteCapReservation {
    limiter: Arc<IpRateLimiter>,
    ip: IpAddr,
    kind: QuoteKind,
    active: bool,
}

impl QuoteCapReservation {
    /// Convert this in-flight reservation into a recorded `quote_id`.
    pub fn commit(mut self, quote_id: String) {
        if !self.active {
            return;
        }
        self.active = false;
        let now = Instant::now();
        let mut map = self.limiter.quote_table(self.kind).lock().unwrap();
        let entry = map.entry(self.ip).or_insert_with(|| IpTrackedQuotes {
            quote_ids: Vec::new(),
            in_flight: 0,
            last_touched: now,
        });
        entry.in_flight = entry.in_flight.saturating_sub(1);
        entry.last_touched = now;
        if !entry.quote_ids.contains(&quote_id) {
            entry.quote_ids.push(quote_id);
        }
    }
}

impl Drop for QuoteCapReservation {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let mut map = self.limiter.quote_table(self.kind).lock().unwrap();
        if let Some(entry) = map.get_mut(&self.ip) {
            entry.in_flight = entry.in_flight.saturating_sub(1);
            if entry.quote_ids.is_empty() && entry.in_flight == 0 {
                map.remove(&self.ip);
            }
        }
    }
}

/// Thread-safe per-IP & per-guardian token-bucket rate limiter & active unpaid quote quota enforcer.
#[derive(Debug)]
pub struct IpRateLimiter {
    config: RateLimitConfig,
    buckets: Mutex<HashMap<(IpAddr, RateLimitClass), TokenBucket>>,
    guardian_buckets: Mutex<HashMap<(u8, RateLimitClass), TokenBucket>>,
    mint_quotes_by_ip: Mutex<HashMap<IpAddr, IpTrackedQuotes>>,
    melt_quotes_by_ip: Mutex<HashMap<IpAddr, IpTrackedQuotes>>,
}

impl IpRateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            buckets: Mutex::new(HashMap::new()),
            guardian_buckets: Mutex::new(HashMap::new()),
            mint_quotes_by_ip: Mutex::new(HashMap::new()),
            melt_quotes_by_ip: Mutex::new(HashMap::new()),
        }
    }

    /// Atomically prune settled quotes, verify `active_unpaid + in_flight < cap`, and reserve one
    /// in-flight mint quote slot for `ip` (closes concurrent TOCTOU bypasses).
    pub fn reserve_mint_quote_slot(
        self: &Arc<Self>,
        ip: IpAddr,
        is_still_unpaid: impl Fn(&str) -> bool,
    ) -> Result<Option<QuoteCapReservation>, usize> {
        self.reserve_quote_slot_inner(
            QuoteKind::Mint,
            ip,
            self.config.max_active_unpaid_mint_quotes_per_ip,
            is_still_unpaid,
        )
    }

    /// Atomically prune settled quotes, verify `active_unpaid + in_flight < cap`, and reserve one
    /// in-flight melt quote slot for `ip` (closes concurrent TOCTOU bypasses).
    pub fn reserve_melt_quote_slot(
        self: &Arc<Self>,
        ip: IpAddr,
        is_still_unpaid: impl Fn(&str) -> bool,
    ) -> Result<Option<QuoteCapReservation>, usize> {
        self.reserve_quote_slot_inner(
            QuoteKind::Melt,
            ip,
            self.config.max_active_unpaid_melt_quotes_per_ip,
            is_still_unpaid,
        )
    }

    fn quote_table(&self, kind: QuoteKind) -> &Mutex<HashMap<IpAddr, IpTrackedQuotes>> {
        match kind {
            QuoteKind::Mint => &self.mint_quotes_by_ip,
            QuoteKind::Melt => &self.melt_quotes_by_ip,
        }
    }

    fn reserve_quote_slot_inner(
        self: &Arc<Self>,
        kind: QuoteKind,
        ip: IpAddr,
        cap: usize,
        is_still_unpaid: impl Fn(&str) -> bool,
    ) -> Result<Option<QuoteCapReservation>, usize> {
        if cap == 0 {
            return Ok(None);
        }
        let now = Instant::now();
        let mut map = self.quote_table(kind).lock().unwrap();
        if let Some(entry) = map.get_mut(&ip) {
            entry.quote_ids.retain(|qid| is_still_unpaid(qid));
            if entry.quote_ids.len().saturating_add(entry.in_flight) >= cap {
                return Err(cap);
            }
            entry.in_flight = entry.in_flight.saturating_add(1);
            entry.last_touched = now;
        } else {
            if map.len() >= self.config.max_tracked_entries {
                if let Some(oldest_ip) = map
                    .iter()
                    .filter(|(_, v)| v.in_flight == 0)
                    .min_by_key(|(_, v)| v.last_touched)
                    .map(|(k, _)| *k)
                {
                    map.remove(&oldest_ip);
                }
            }
            map.insert(
                ip,
                IpTrackedQuotes {
                    quote_ids: Vec::new(),
                    in_flight: 1,
                    last_touched: now,
                },
            );
        }
        Ok(Some(QuoteCapReservation {
            limiter: Arc::clone(self),
            ip,
            kind,
            active: true,
        }))
    }

    /// Check whether at least 1 token is currently available for `(guardian_id, class)` WITHOUT
    /// consuming a token (per-guardian companion to `check_available`, C-03 / H-02).
    pub fn check_available_guardian(
        &self,
        guardian_id: u8,
        class: RateLimitClass,
    ) -> Result<(), u64> {
        self.check_available_guardian_at(guardian_id, class, Instant::now())
    }

    fn check_available_guardian_at(
        &self,
        guardian_id: u8,
        class: RateLimitClass,
        now: Instant,
    ) -> Result<(), u64> {
        let policy = self.config.policy_for(class);
        if policy.burst <= 0.0 {
            return Err(1);
        }
        let mut map = self.guardian_buckets.lock().unwrap();
        let Some(entry) = map.get_mut(&(guardian_id, class)) else {
            return Ok(());
        };
        let elapsed = now
            .saturating_duration_since(entry.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            entry.tokens = (entry.tokens + elapsed * policy.refill_per_sec).min(policy.burst);
            entry.last_refill = now;
        }
        if entry.tokens >= 1.0 {
            Ok(())
        } else {
            let deficit = 1.0 - entry.tokens;
            let retry_secs = if policy.refill_per_sec > 0.0 {
                (deficit / policy.refill_per_sec).ceil().max(1.0) as u64
            } else {
                60
            };
            Err(retry_secs)
        }
    }

    /// Attempt to consume 1 token for `(guardian_id, class)` so a single guardian key flooding
    /// from multiple source IPs cannot bypass per-IP peer rate limits (C-03 / H-02).
    pub fn check_and_consume_guardian(
        &self,
        guardian_id: u8,
        class: RateLimitClass,
    ) -> Result<(), u64> {
        self.check_and_consume_guardian_at(guardian_id, class, Instant::now())
    }

    fn check_and_consume_guardian_at(
        &self,
        guardian_id: u8,
        class: RateLimitClass,
        now: Instant,
    ) -> Result<(), u64> {
        let policy = self.config.policy_for(class);
        if policy.burst <= 0.0 {
            return Err(1);
        }
        let mut map = self.guardian_buckets.lock().unwrap();
        let entry = map
            .entry((guardian_id, class))
            .or_insert_with(|| TokenBucket {
                tokens: policy.burst,
                last_refill: now,
            });
        let elapsed = now
            .saturating_duration_since(entry.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            entry.tokens = (entry.tokens + elapsed * policy.refill_per_sec).min(policy.burst);
            entry.last_refill = now;
        }
        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            Ok(())
        } else {
            let deficit = 1.0 - entry.tokens;
            let retry_secs = if policy.refill_per_sec > 0.0 {
                (deficit / policy.refill_per_sec).ceil().max(1.0) as u64
            } else {
                60
            };
            Err(retry_secs)
        }
    }

    /// Check whether at least 1 token is currently available for `(ip, class)` WITHOUT consuming a
    /// token (used to gate expensive ML-DSA-65 verification once an IP has exhausted its
    /// `PeerAuthFailure` budget, while never penalizing honest requests).
    pub fn check_available(&self, ip: IpAddr, class: RateLimitClass) -> Result<(), u64> {
        self.check_available_at(ip, class, Instant::now())
    }

    fn check_available_at(
        &self,
        ip: IpAddr,
        class: RateLimitClass,
        now: Instant,
    ) -> Result<(), u64> {
        let policy = self.config.policy_for(class);
        if policy.burst <= 0.0 {
            return Err(1);
        }
        let mut map = self.buckets.lock().unwrap();
        let Some(entry) = map.get_mut(&(ip, class)) else {
            return Ok(());
        };
        let elapsed = now
            .saturating_duration_since(entry.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            entry.tokens = (entry.tokens + elapsed * policy.refill_per_sec).min(policy.burst);
            entry.last_refill = now;
        }
        if entry.tokens >= 1.0 {
            Ok(())
        } else {
            let deficit = 1.0 - entry.tokens;
            let retry_secs = if policy.refill_per_sec > 0.0 {
                (deficit / policy.refill_per_sec).ceil().max(1.0) as u64
            } else {
                60
            };
            Err(retry_secs)
        }
    }

    /// Attempt to consume 1 token for `(ip, class)`. Returns `Ok(())` if permitted, or
    /// `Err(retry_after_secs)` if the bucket is exhausted.
    pub fn check_and_consume(&self, ip: IpAddr, class: RateLimitClass) -> Result<(), u64> {
        self.check_and_consume_at(ip, class, Instant::now())
    }

    fn check_and_consume_at(
        &self,
        ip: IpAddr,
        class: RateLimitClass,
        now: Instant,
    ) -> Result<(), u64> {
        let policy = self.config.policy_for(class);
        if policy.burst <= 0.0 {
            return Err(1);
        }

        let mut map = self.buckets.lock().unwrap();
        let key = (ip, class);
        if !map.contains_key(&key) && map.len() >= self.config.max_tracked_entries {
            let ttl = self.config.idle_ttl;
            map.retain(|_, b| now.saturating_duration_since(b.last_refill) < ttl);
            // M1: Enforce hard cap even under an active IP flood by evicting the oldest/LRU entry.
            while map.len() >= self.config.max_tracked_entries {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, b)| b.last_refill)
                    .map(|(k, _)| *k)
                {
                    map.remove(&oldest_key);
                } else {
                    break;
                }
            }
        }

        let entry = map.entry(key).or_insert_with(|| TokenBucket {
            tokens: policy.burst,
            last_refill: now,
        });

        let elapsed = now
            .saturating_duration_since(entry.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            entry.tokens = (entry.tokens + elapsed * policy.refill_per_sec).min(policy.burst);
            entry.last_refill = now;
        }

        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            Ok(())
        } else {
            let deficit = 1.0 - entry.tokens;
            let retry_secs = if policy.refill_per_sec > 0.0 {
                (deficit / policy.refill_per_sec).ceil().max(1.0) as u64
            } else {
                60
            };
            Err(retry_secs)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn token_bucket_enforces_burst_refill_and_ip_isolation() {
        let cfg = RateLimitConfig {
            swap_or_melt: BucketPolicy {
                burst: 2.0,
                refill_per_sec: 1.0,
            },
            ..RateLimitConfig::default()
        };
        let limiter = IpRateLimiter::new(cfg);
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let t0 = Instant::now();

        assert!(limiter
            .check_and_consume_at(ip1, RateLimitClass::SwapOrMelt, t0)
            .is_ok());
        assert!(limiter
            .check_and_consume_at(ip1, RateLimitClass::SwapOrMelt, t0)
            .is_ok());
        // Third immediate request rejected.
        assert!(limiter
            .check_and_consume_at(ip1, RateLimitClass::SwapOrMelt, t0)
            .is_err());
        // Distinct IP still has its own full bucket.
        assert!(limiter
            .check_and_consume_at(ip2, RateLimitClass::SwapOrMelt, t0)
            .is_ok());
        // Distinct endpoint class for ip1 has its own bucket.
        assert!(limiter
            .check_and_consume_at(ip1, RateLimitClass::Quote, t0)
            .is_ok());
        // After 1 second, 1 token has refilled.
        assert!(limiter
            .check_and_consume_at(ip1, RateLimitClass::SwapOrMelt, t0 + Duration::from_secs(1))
            .is_ok());
    }

    #[test]
    fn rate_limiter_enforces_hard_max_tracked_entries_under_active_ip_flood() {
        let cfg = RateLimitConfig {
            max_tracked_entries: 4,
            idle_ttl: Duration::from_secs(3_600),
            ..RateLimitConfig::default()
        };
        let limiter = IpRateLimiter::new(cfg);
        let t0 = Instant::now();
        for i in 1u8..=20 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, i));
            let _ = limiter.check_and_consume_at(
                ip,
                RateLimitClass::Quote,
                t0 + Duration::from_millis(u64::from(i)),
            );
            assert!(limiter.buckets.lock().unwrap().len() <= 4);
        }
        assert_eq!(limiter.buckets.lock().unwrap().len(), 4);
    }

    #[test]
    fn atomic_quote_cap_reservation_blocks_concurrent_toctou_and_releases_on_drop() {
        let cfg = RateLimitConfig {
            max_active_unpaid_mint_quotes_per_ip: 3,
            max_active_unpaid_melt_quotes_per_ip: 2,
            ..RateLimitConfig::default()
        };
        let limiter = Arc::new(IpRateLimiter::new(cfg));
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));

        // 2 committed quotes + 1 in-flight reservation fill the 3/3 mint cap atomically.
        let g1 = limiter
            .reserve_mint_quote_slot(ip, |_| true)
            .unwrap()
            .unwrap();
        g1.commit("mq_1".into());
        let g2 = limiter
            .reserve_mint_quote_slot(ip, |_| true)
            .unwrap()
            .unwrap();
        g2.commit("mq_2".into());
        let g3 = limiter
            .reserve_mint_quote_slot(ip, |_| true)
            .unwrap()
            .unwrap();

        // While g3 is still in-flight, a concurrent 4th attempt MUST be rejected (3/3).
        assert_eq!(
            limiter.reserve_mint_quote_slot(ip, |_| true).unwrap_err(),
            3
        );

        // Dropping g3 without commit (simulated BFT error/timeout) frees the slot immediately.
        drop(g3);
        let g3_retry = limiter
            .reserve_mint_quote_slot(ip, |_| true)
            .unwrap()
            .unwrap();
        g3_retry.commit("mq_3".into());
        assert_eq!(
            limiter.reserve_mint_quote_slot(ip, |_| true).unwrap_err(),
            3
        );

        // Same atomic enforcement for melt quote cap (2/2).
        let m1 = limiter
            .reserve_melt_quote_slot(ip, |_| true)
            .unwrap()
            .unwrap();
        let m2 = limiter
            .reserve_melt_quote_slot(ip, |_| true)
            .unwrap()
            .unwrap();
        assert_eq!(
            limiter.reserve_melt_quote_slot(ip, |_| true).unwrap_err(),
            2
        );
        drop(m1);
        let m3 = limiter
            .reserve_melt_quote_slot(ip, |_| true)
            .unwrap()
            .unwrap();
        m2.commit("melt_2".into());
        m3.commit("melt_3".into());
        assert_eq!(
            limiter.reserve_melt_quote_slot(ip, |_| true).unwrap_err(),
            2
        );
    }
}
