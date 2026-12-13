//! Background `tokio` tasks running periodic `FederationEngine::tick_l1_sync` and
//! `FederationEngine::tick_melt_batch` on configurable intervals with graceful shutdown.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;
use tokio::task::JoinHandle;

use scruple_mint_fed::{
    FederationEngine, ScrupleL1Rpc, StarkVerifier, DEFAULT_BFT_LOG_MIN_KEEP_EPOCHS,
    DEFAULT_BFT_LOG_RETENTION_SECS, DEFAULT_STORAGE_PRUNE_BATCH_LIMIT,
    DEFAULT_SWAP_IDEMPOTENCY_RETENTION_SECS,
};

use crate::bft_driver::{DistributedBftDriver, DEFAULT_CLOCK_MAX_LAG_SECS};

/// Default interval between bounded background `redb` retention pruning passes (5 minutes).
pub const DEFAULT_STORAGE_PRUNE_INTERVAL: Duration = Duration::from_secs(300);

/// Intervals & storage retention settings governing background L1 sync, melt batching, and
/// bounded `redb` maintenance pruning (`EPOCHS_TABLE`, `BFT_LOG_TABLE`, `SWAP_IDEMPOTENCY_TABLE`).
#[derive(Debug, Clone, Copy)]
pub struct BackgroundTaskConfig {
    pub l1_sync_interval: Duration,
    pub melt_batch_interval: Duration,
    /// Interval between bounded `prune_storage_maintenance` passes.
    pub storage_prune_interval: Duration,
    /// Rolling retention window (seconds) for `BFT_LOG_TABLE` (`0` disables pruning).
    pub bft_log_retention_secs: u64,
    /// Minimum most-recent `BFT_LOG_TABLE` epochs always kept regardless of age.
    pub bft_log_min_keep_epochs: u64,
    /// Retention window (seconds) for `SWAP_IDEMPOTENCY_TABLE` (`0` disables pruning).
    pub swap_idempotency_retention_secs: u64,
}

impl Default for BackgroundTaskConfig {
    fn default() -> Self {
        Self {
            l1_sync_interval: Duration::from_secs(10),
            melt_batch_interval: Duration::from_secs(120),
            storage_prune_interval: DEFAULT_STORAGE_PRUNE_INTERVAL,
            bft_log_retention_secs: DEFAULT_BFT_LOG_RETENTION_SECS,
            bft_log_min_keep_epochs: DEFAULT_BFT_LOG_MIN_KEEP_EPOCHS,
            swap_idempotency_retention_secs: DEFAULT_SWAP_IDEMPOTENCY_RETENTION_SECS,
        }
    }
}

/// Join handles for the running background L1 sync and melt batch loops.
pub struct BackgroundTaskHandles {
    pub l1_sync: JoinHandle<()>,
    pub melt_batch: JoinHandle<()>,
}

impl BackgroundTaskHandles {
    /// Wait for both background tasks to exit cleanly after signalling shutdown.
    pub async fn join(self) {
        let _ = self.l1_sync.await;
        let _ = self.melt_batch.await;
    }

    /// Abort both background tasks immediately.
    pub fn abort(self) {
        self.l1_sync.abort();
        self.melt_batch.abort();
    }
}

/// Spawn periodic `tick_l1_sync` (preceded by clamped BFT consensus clock advancement) and
/// `tick_melt_batch` background `tokio` tasks.
///
/// Blocking engine/RPC/storage work runs inside `tokio::task::spawn_blocking` so HTTP
/// request handling on the async runtime is never blocked.
pub fn spawn_background_tasks<R, V>(
    engine: Arc<FederationEngine<R, V>>,
    config: BackgroundTaskConfig,
    shutdown: watch::Receiver<bool>,
) -> BackgroundTaskHandles
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let sync_engine = Arc::clone(&engine);
    let mut sync_shutdown = shutdown.clone();
    let sync_interval = config.l1_sync_interval.max(Duration::from_millis(50));

    let l1_sync = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(sync_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_prune = Instant::now();
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let eng = Arc::clone(&sync_engine);
                    let run_prune = last_prune.elapsed() >= config.storage_prune_interval;
                    let res = tokio::task::spawn_blocking(move || {
                        let now_unix = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        if now_unix > 0 {
                            let threshold = usize::from(eng.quorum().threshold).max(1);
                            let votes = vec![now_unix; threshold];
                            if let Err(e) = eng.advance_consensus_clock(&votes) {
                                eprintln!(
                                    "[scruple-mint] background advance_consensus_clock error: {e}"
                                );
                            }
                        }
                        let report = eng.tick_l1_sync()?;
                        if run_prune {
                            if let Err(e) = eng.prune_storage_maintenance(
                                config.bft_log_retention_secs,
                                config.bft_log_min_keep_epochs,
                                config.swap_idempotency_retention_secs,
                                DEFAULT_STORAGE_PRUNE_BATCH_LIMIT,
                            ) {
                                eprintln!("[scruple-mint] background storage prune error: {e}");
                            }
                        }
                        Ok::<_, scruple_mint_fed::FedError>(report)
                    })
                    .await;
                    if run_prune {
                        last_prune = Instant::now();
                    }
                    match res {
                        Ok(Ok(_report)) => {}
                        Ok(Err(e)) => {
                            eprintln!("[scruple-mint] background tick_l1_sync error: {e}");
                        }
                        Err(e) => {
                            eprintln!("[scruple-mint] background tick_l1_sync join error: {e}");
                        }
                    }
                }
                changed = sync_shutdown.changed() => {
                    if changed.is_err() || *sync_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let melt_engine = engine;
    let mut melt_shutdown = shutdown;
    let melt_interval = config.melt_batch_interval.max(Duration::from_millis(50));

    let melt_batch = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(melt_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let eng = Arc::clone(&melt_engine);
                    let res = tokio::task::spawn_blocking(move || eng.tick_melt_batch()).await;
                    match res {
                        Ok(Ok(_report)) => {}
                        Ok(Err(e)) => {
                            eprintln!("[scruple-mint] background tick_melt_batch error: {e}");
                        }
                        Err(e) => {
                            eprintln!("[scruple-mint] background tick_melt_batch join error: {e}");
                        }
                    }
                }
                changed = melt_shutdown.changed() => {
                    if changed.is_err() || *melt_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    BackgroundTaskHandles {
        l1_sync,
        melt_batch,
    }
}

/// Spawn periodic background tasks for a v0.2 distributed single-key guardian:
/// - `l1_sync`: runs `sync_from_peers()` on every guardian, refreshes local vault UTXOs, and on
///   the current expected leader drives starvation-free L1 sync (`tick_distributed_l1_sync_leader`:
///   L1 melt confirmations/refunds, deposit observation consensus, `Broadcasting` melt submission,
///   and bounded-staleness / idle-heartbeat `AdvanceClock`);
/// - `melt_batch`: runs `sync_from_peers()` and on the current expected leader drives distributed
///   melt batch proposal, single-key SQIsign partial signature collection/assembly/broadcast, and
///   confirmation (`tick_distributed_melts`).
pub fn spawn_distributed_background_tasks<R, V>(
    driver: Arc<DistributedBftDriver<R, V>>,
    config: BackgroundTaskConfig,
    shutdown: watch::Receiver<bool>,
) -> BackgroundTaskHandles
where
    R: ScrupleL1Rpc + 'static,
    V: StarkVerifier + 'static,
{
    let sync_driver = Arc::clone(&driver);
    let mut sync_shutdown = shutdown.clone();
    let sync_interval = config.l1_sync_interval.max(Duration::from_millis(50));

    let l1_sync = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(sync_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_prune = Instant::now();
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if let Err(e) = sync_driver.sync_from_peers().await {
                        eprintln!("[scruple-mint] distributed sync_from_peers error: {e}");
                    }
                    // Always keep local vault UTXO view refreshed for /v1/reserves and leader handoff.
                    let eng = Arc::clone(sync_driver.engine());
                    let _ = tokio::task::spawn_blocking(move || eng.sync_vault_utxos_from_l1()).await;

                    if last_prune.elapsed() >= config.storage_prune_interval {
                        last_prune = Instant::now();
                        let eng_prune = Arc::clone(sync_driver.engine());
                        let _ = tokio::task::spawn_blocking(move || {
                            if let Err(e) = eng_prune.prune_storage_maintenance(
                                config.bft_log_retention_secs,
                                config.bft_log_min_keep_epochs,
                                config.swap_idempotency_retention_secs,
                                DEFAULT_STORAGE_PRUNE_BATCH_LIMIT,
                            ) {
                                eprintln!("[scruple-mint] distributed storage prune error: {e}");
                            }
                        })
                        .await;
                    }

                    if sync_driver.is_current_leader().await {
                        let _ = sync_driver
                            .tick_distributed_l1_sync_leader(DEFAULT_CLOCK_MAX_LAG_SECS)
                            .await;
                        // Dispatch Immediate melts on the fast l1_sync cadence instead of waiting
                        // for the full `melt_batch_interval` (e.g. 120s).
                        if sync_driver.is_current_leader().await {
                            let eng_imm = Arc::clone(sync_driver.engine());
                            let has_imm = tokio::task::spawn_blocking(move || {
                                eng_imm.has_pending_immediate_melt()
                            })
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .unwrap_or(false);
                            if has_imm {
                                if let Err(e) = sync_driver.tick_distributed_melts().await {
                                    eprintln!(
                                        "[scruple-mint] distributed immediate melt batch error: {e}"
                                    );
                                }
                            }
                        }
                    } else if let Err(e) = sync_driver.check_leader_watchdog().await {
                        eprintln!("[scruple-mint] distributed leader watchdog error: {e}");
                    }
                }
                changed = sync_shutdown.changed() => {
                    if changed.is_err() || *sync_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let melt_driver = driver;
    let mut melt_shutdown = shutdown;
    let melt_interval = config.melt_batch_interval.max(Duration::from_millis(50));

    let melt_batch = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(melt_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let _ = melt_driver.sync_from_peers().await;
                    if melt_driver.is_current_leader().await {
                        if let Err(e) = melt_driver.tick_distributed_melts().await {
                            eprintln!("[scruple-mint] distributed melt batch error: {e}");
                        }
                    }
                }
                changed = melt_shutdown.changed() => {
                    if changed.is_err() || *melt_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    BackgroundTaskHandles {
        l1_sync,
        melt_batch,
    }
}
