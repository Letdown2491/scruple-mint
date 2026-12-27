//! Minimal, self-contained HTML home page for `scruple-mint` (`GET /`).
//!
//! Presents a live proof-of-reserves view of the federation's funded Cold Reserve and
//! Hot Payout Pool `xsl2:` vaults with direct links to addresses, transactions, and blocks
//! on `explorer.scruple.money`, alongside all public metadata from `GET /v1/info`.

use std::borrow::Cow;
use std::fmt::Write as _;

use scruple_cash_core::{
    CustodyMode, FederationInfo, FederationStatus, Network, GRAINS_PER_SCRUPLE, MAX_TREE_LEAVES,
    SUITE_PQ_LATTICE_BLINDSIG, SUITE_PQ_STARK_BLAKE3, SUITE_PQ_STARK_POSEIDON2, SYMBOL, TICKER,
    TREE_ROTATION_THRESHOLD_LEAVES,
};
use scruple_mint_fed::{VaultAddressSummary, VaultReserveUtxo, VaultReservesSnapshot};

/// Default Scruple L1 block explorer base URL used for address, tx, and block links.
pub const DEFAULT_EXPLORER_BASE_URL: &str = "https://explorer.scruple.money";

/// Render the complete mint home page HTML document.
pub fn render_home_page(
    info: &FederationInfo,
    reserves: &VaultReservesSnapshot,
    explorer_base_url: &str,
) -> String {
    let explorer = normalize_explorer_base(explorer_base_url);
    let fed_id_hex = hex::encode(info.federation_id);
    let active_root_hex = hex::encode(reserves.active_tree_root);

    let s = &reserves.solvency;
    let total_reserves: u128 =
        u128::from(s.confirmed_cold_utxos_grains) + u128::from(s.confirmed_hot_utxos_grains);
    let liabilities: u128 = u128::from(s.total_minted_grains)
        .saturating_sub(u128::from(s.total_confirmed_melted_grains))
        .saturating_sub(u128::from(s.total_swap_fees_grains));
    let surplus: u128 = total_reserves.saturating_sub(liabilities);

    let cold_share_pct = (u128::from(s.confirmed_cold_utxos_grains) * 1000)
        .checked_div(total_reserves)
        .map_or(0.0, |v| v as f64 / 10.0);
    let hot_share_pct = (u128::from(s.confirmed_hot_utxos_grains) * 1000)
        .checked_div(total_reserves)
        .map_or(0.0, |v| v as f64 / 10.0);
    let hot_cap_pct = if info.custody.hot_pool_cap_grains > 0 {
        ((s.confirmed_hot_utxos_grains as f64 / info.custody.hot_pool_cap_grains as f64) * 100.0)
            .min(100.0)
    } else {
        0.0
    };

    let (net_label, net_class) = match info.network {
        Network::Mainnet => ("mainnet", "pill-mainnet"),
        Network::Testnet => ("testnet", "pill-testnet"),
        Network::Devnet => ("devnet", "pill-devnet"),
    };
    let (status_label, status_class) = match info.status {
        FederationStatus::Active => ("ACTIVE", "pill-ok"),
        FederationStatus::Migrating => ("MIGRATING", "pill-warn"),
    };

    let (solvency_badge_class, solvency_badge_text) = if s.circuit_breaker_tripped {
        ("pill-err", "Circuit Breaker Tripped".to_string())
    } else if !s.is_solvent {
        (
            "pill-err",
            format!("Deficit · {}", format_xsl_u128(s.deficit_grains)),
        )
    } else if total_reserves == 0 && liabilities == 0 {
        ("pill-ok", "Solvent · Ready".to_string())
    } else if surplus > 0 {
        (
            "pill-ok",
            format!("Solvent · +{} surplus", format_xsl_u128(surplus)),
        )
    } else {
        ("pill-ok", "Solvent · 100% Backed".to_string())
    };

    let suite_label = match info.suite_id {
        SUITE_PQ_STARK_BLAKE3 => "0x01 · PQ-STARK-BLAKE3".to_string(),
        SUITE_PQ_STARK_POSEIDON2 => "0x02 · PQ-STARK-POSEIDON2".to_string(),
        SUITE_PQ_LATTICE_BLINDSIG => "0x03 · PQ-LATTICE-BLINDSIG".to_string(),
        other => format!("0x{other:02x}"),
    };

    let custody_mode_label = match info.custody.mode {
        CustodyMode::FederatedXsl2Tiered => "Federated xsl2: Tiered (Hot / Cold)",
        CustodyMode::SingleNodeDev => "Single-Node Dev (1-of-1)",
    };

    let quorum_label = format!(
        "{}-of-{}",
        info.custody.threshold, info.custody.guardians_total
    );
    let bft_tag = if info.custody.mode == CustodyMode::FederatedXsl2Tiered {
        r#" <span class="micro-pill">3M &gt; 2N BFT</span>"#
    } else {
        ""
    };

    let tree_pct =
        ((reserves.active_tree_leaf_count as f64 / MAX_TREE_LEAVES as f64) * 100.0).min(100.0);

    let mut html = String::with_capacity(24 * 1024);

    let _ = write!(
        html,
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta name="theme-color" content="#0d0f18" />
<meta name="color-scheme" content="dark" />
<title>Scruple Mint · {net_label} ({quorum_label})</title>
<style>
{CSS}
</style>
</head>
<body>
<div class="shell">
  <header class="topbar">
    <div class="brand-group">
      <a class="brand" href="/">
        <span class="brand-mark" aria-hidden="true">
          <svg viewBox="0 0 24 24" width="20" height="20" fill="none">
            <path d="M12 2.5L20.5 7.4V17.1L12 22L3.5 17.1V7.4L12 2.5Z" stroke="currentColor" stroke-width="1.6"/>
            <path d="M12 2.5V12.2M12 12.2L20.5 7.4M12 12.2L3.5 7.4" stroke="currentColor" stroke-width="1.4" opacity="0.65"/>
          </svg>
        </span>
        <span class="brand-name">scruple</span>
        <span class="brand-sub">mint</span>
      </a>
      <span class="pill {net_class}">{net_label}</span>
      <span class="pill {status_class}">{status_label}</span>
    </div>
    <nav class="top-links" aria-label="Mint endpoints">
      <a href="/v1/info">/v1/info</a>
      <a href="/v1/reserves">/v1/reserves</a>
      <a href="/health">/health</a>
      <a href="{explorer_esc}" target="_blank" rel="noopener noreferrer">Explorer {EXT_ICON}</a>
    </nav>
  </header>

  <main>
"##,
        CSS = PAGE_CSS,
        net_label = html_escape_cow(net_label),
        quorum_label = html_escape_cow(&quorum_label),
        net_class = net_class,
        status_class = status_class,
        status_label = status_label,
        explorer_esc = html_escape_cow(&explorer),
        EXT_ICON = EXT_ARROW_SVG,
    );

    // Optional alerts (circuit breaker or migration)
    if s.circuit_breaker_tripped {
        let reason = s
            .circuit_breaker_reason
            .as_deref()
            .unwrap_or("Hot signer halted by policy circuit breaker");
        let _ = write!(
            html,
            r#"    <div class="alert alert-err" role="alert">
      <strong>Hot Signer Circuit Breaker Tripped</strong>
      <span>{reason}</span>
    </div>
"#,
            reason = html_escape_cow(reason)
        );
    }
    if info.status == FederationStatus::Migrating {
        let target = info
            .migration_target_fed_id
            .map(hex::encode)
            .unwrap_or_else(|| "unspecified".to_string());
        let deadline = info
            .migration_deadline_unix
            .map(format_unix_utc)
            .unwrap_or_else(|| "unspecified".to_string());
        let _ = write!(
            html,
            r#"    <div class="alert alert-warn" role="status">
      <strong>Federation Migrating</strong>
      <span>Target: <code class="mono">{target}</code> · Deadline: {deadline}</span>
    </div>
"#,
            target = html_escape_cow(&short_text(&target, 12, 8)),
            deadline = html_escape_cow(&deadline),
        );
    }

    // Proof of Reserves Hero & KPI grid
    let _ = write!(
        html,
        r#"    <section class="section">
      <div class="section-head">
        <div>
          <p class="eyebrow">SIP-0002 Post-Quantum Federated eCash</p>
          <h1>Proof of Reserves</h1>
        </div>
        <span class="pill {solvency_badge_class}">{solvency_badge_text}</span>
      </div>

      <div class="kpi-grid">
        <div class="kpi">
          <div class="kpi-label">Total Confirmed Reserves</div>
          <div class="kpi-val mono">{total_xsl}</div>
          <div class="kpi-sub mono">{total_grains} grains · {total_utxos} UTXO{total_utxos_s}</div>
        </div>
        <div class="kpi kpi-cold">
          <div class="kpi-label">Cold Reserve <span class="tier-dot dot-cold"></span></div>
          <div class="kpi-val mono">{cold_xsl}</div>
          <div class="kpi-sub mono">{cold_pct:.1}% of reserves · {cold_utxos} UTXO{cold_utxos_s}</div>
        </div>
        <div class="kpi kpi-hot">
          <div class="kpi-label">Hot Payout Pool <span class="tier-dot dot-hot"></span></div>
          <div class="kpi-val mono">{hot_xsl}</div>
          <div class="kpi-sub mono">{hot_pct:.1}% of reserves · {hot_utxos} UTXO{hot_utxos_s}</div>
          <div class="bar-track" title="Hot Pool Cap Utilization: {hot_cap_pct:.1}%">
            <div class="bar-fill bar-hot" style="width: {hot_cap_pct:.1}%"></div>
          </div>
        </div>
        <div class="kpi">
          <div class="kpi-label">eCash Liabilities</div>
          <div class="kpi-val mono">{liab_xsl}</div>
          <div class="kpi-sub mono">{liab_sub}</div>
        </div>
      </div>

      <div class="equation-bar">
        <div class="eq-formula">
          <span class="eq-term"><span class="muted">Cold</span> <strong class="mono">{cold_xsl}</strong></span>
          <span class="eq-op">+</span>
          <span class="eq-term"><span class="muted">Hot</span> <strong class="mono">{hot_xsl}</strong></span>
          <span class="eq-op">{cmp_op}</span>
          <span class="eq-term"><span class="muted">Liabilities</span> <strong class="mono">{liab_xsl}</strong></span>
        </div>
        <div class="eq-meta mono">
          <span>Minted: {minted_xsl}</span>
          <span>Melted: {melted_xsl}</span>
          <span>Swap Fees: {swap_fees_xsl}</span>
          <span>Fee Reserve: {fee_reserve_xsl}</span>
        </div>
      </div>
    </section>
"#,
        solvency_badge_class = solvency_badge_class,
        solvency_badge_text = html_escape_cow(&solvency_badge_text),
        total_xsl = format_xsl_u128(total_reserves),
        total_grains = format_u128_commas(total_reserves),
        total_utxos = reserves.cold_utxos.len() + reserves.hot_utxos.len(),
        total_utxos_s = plural(reserves.cold_utxos.len() + reserves.hot_utxos.len()),
        cold_xsl = format_xsl(s.confirmed_cold_utxos_grains),
        cold_pct = cold_share_pct,
        cold_utxos = reserves.cold_utxos.len(),
        cold_utxos_s = plural(reserves.cold_utxos.len()),
        hot_xsl = format_xsl(s.confirmed_hot_utxos_grains),
        hot_pct = hot_share_pct,
        hot_utxos = reserves.hot_utxos.len(),
        hot_utxos_s = plural(reserves.hot_utxos.len()),
        hot_cap_pct = hot_cap_pct,
        liab_xsl = format_xsl_u128(liabilities),
        liab_sub = if s.is_solvent {
            format!("{} grains · 0 deficit", format_u128_commas(liabilities))
        } else {
            format!("deficit: {}", format_xsl_u128(s.deficit_grains))
        },
        cmp_op = if s.is_solvent { "≥" } else { "&lt;" },
        minted_xsl = format_xsl(s.total_minted_grains),
        melted_xsl = format_xsl(s.total_confirmed_melted_grains),
        swap_fees_xsl = format_xsl(s.total_swap_fees_grains),
        fee_reserve_xsl = format_xsl(s.fee_reserve_grains),
    );

    // Cold Reserve Vault Card
    render_vault_section(
        &mut html,
        VaultSectionArgs {
            tier_class: "vault-cold",
            title: "Cold Reserve Vault",
            subtitle: &format!(
                "Tier 1 · Air-gapped {quorum_label} SQIsign xsl2: multisig · offline keys"
            ),
            total_grains: s.confirmed_cold_utxos_grains,
            addresses: &reserves.cold_addresses,
            utxos: &reserves.cold_utxos,
            explorer: &explorer,
            hot_policy_strip: None,
        },
    );

    // Hot Payout Pool Card
    let hot_policy_html = format!(
        r#"      <div class="policy-strip mono">
        <span><em class="muted">Cap</em> {cap}</span>
        <span><em class="muted">Refill Threshold</em> {refill}</span>
        <span><em class="muted">1h Outflow</em> {h_used} / {h_lim}</span>
        <span><em class="muted">24h Outflow</em> {d_used} / {d_lim}</span>
      </div>
"#,
        cap = format_xsl(info.custody.hot_pool_cap_grains),
        refill = format_xsl(info.custody.hot_refill_threshold_grains),
        h_used = format_xsl(reserves.hot_hourly_outflow_grains),
        h_lim = format_xsl(info.custody.hot_hourly_rate_limit_grains),
        d_used = format_xsl(reserves.hot_daily_outflow_grains),
        d_lim = format_xsl(info.custody.hot_daily_rate_limit_grains),
    );
    render_vault_section(
        &mut html,
        VaultSectionArgs {
            tier_class: "vault-hot",
            title: "Hot Payout Pool",
            subtitle: &format!(
                "Tier 2 · Capped & rate-limited {quorum_label} xsl2: melt liquidity"
            ),
            total_grains: s.confirmed_hot_utxos_grains,
            addresses: &reserves.hot_addresses,
            utxos: &reserves.hot_utxos,
            explorer: &explorer,
            hot_policy_strip: Some(&hot_policy_html),
        },
    );

    // Federation & Protocol Info (/v1/info)
    let fast_conf_text = if s.fast_confirmations_paused {
        "Paused (reorg safeguard)".to_string()
    } else {
        match info.l1_policy.fast_confirmations {
            Some(c) if c > 0 => format!(
                "{c} block{} (≤ {})",
                plural(c as usize),
                format_xsl(info.l1_policy.fast_mint_max_grains)
            ),
            _ => "Disabled".to_string(),
        }
    };

    let _ = write!(
        html,
        r#"    <section class="section">
      <div class="section-head">
        <div>
          <p class="eyebrow">Public Parameters</p>
          <h2>Federation Info</h2>
        </div>
        <a class="text-link mono" href="/v1/info">View raw JSON &rarr;</a>
      </div>

      <div class="card">
        <div class="id-row">
          <span class="kv-k">Federation ID</span>
          <div class="id-val">
            <code class="mono break-all">{fed_id_hex}</code>
            <button type="button" class="copy-btn" data-copy="{fed_id_hex}" title="Copy Federation ID">Copy</button>
          </div>
        </div>

        <div class="info-grid">
          <div class="info-col">
            <h3>Custody &amp; Consensus</h3>
            <dl class="kv">
              <div class="kv-row"><dt>Custody Mode</dt><dd>{custody_mode_label}</dd></div>
              <div class="kv-row"><dt>Quorum</dt><dd class="mono">{quorum_label}{bft_tag}</dd></div>
              <div class="kv-row"><dt>Proof Suite</dt><dd class="mono">{suite_label}</dd></div>
              <div class="kv-row"><dt>Epoch</dt><dd class="mono">#{epoch_id}</dd></div>
              <div class="kv-row"><dt>Epoch Time</dt><dd class="mono">{epoch_utc}</dd></div>
            </dl>
          </div>

          <div class="info-col">
            <h3>Fees &amp; Limits</h3>
            <dl class="kv">
              <div class="kv-row"><dt>Swap Fee</dt><dd class="mono">{swap_fee}</dd></div>
              <div class="kv-row"><dt>Min Melt Fee Reserve</dt><dd class="mono">{melt_fee}</dd></div>
              <div class="kv-row"><dt>Mint Range</dt><dd class="mono">{min_mint} – {max_mint}</dd></div>
              <div class="kv-row"><dt>Melt Range</dt><dd class="mono">{min_melt} – {max_melt}</dd></div>
              <div class="kv-row"><dt>Max STARK Proof</dt><dd class="mono">{max_proof}</dd></div>
            </dl>
          </div>
        </div>

        <div class="divider"></div>

        <div class="info-grid">
          <div class="info-col">
            <h3>L1 Settlement Policy</h3>
            <dl class="kv">
              <div class="kv-row"><dt>Standard Confirmations</dt><dd class="mono">{std_confs} block{std_confs_s}</dd></div>
              <div class="kv-row"><dt>Fast Confirmations</dt><dd class="mono">{fast_conf_text}</dd></div>
              <div class="kv-row"><dt>Melt Batch Interval</dt><dd class="mono">{melt_batch_int}</dd></div>
              <div class="kv-row"><dt>Melt Timeout</dt><dd class="mono">{melt_timeout}</dd></div>
              <div class="kv-row"><dt>Late Deposit Monitor</dt><dd class="mono">{late_deposit}</dd></div>
            </dl>
          </div>

          <div class="info-col">
            <h3>Commitment Merkle Tree</h3>
            <dl class="kv">
              <div class="kv-row"><dt>Active Tree</dt><dd class="mono">#{active_tree_id}</dd></div>
              <div class="kv-row"><dt>Committed Notes</dt><dd class="mono">{leaf_count} / {max_leaves} ({tree_pct:.4}%)</dd></div>
              <div class="kv-row"><dt>Rotation Trigger</dt><dd class="mono">{rot_leaves} leaves (75%)</dd></div>
              <div class="kv-row">
                <dt>Anchor Root</dt>
                <dd class="mono root-cell">
                  <span title="{active_root_hex}">{active_root_short}</span>
                  <button type="button" class="copy-btn copy-sm" data-copy="{active_root_hex}" title="Copy Anchor Root">Copy</button>
                </dd>
              </div>
              <div class="kv-row"><dt>Retired Trees</dt><dd class="mono">{retired_count}</dd></div>
            </dl>
          </div>
        </div>
      </div>
"#,
        fed_id_hex = fed_id_hex,
        custody_mode_label = custody_mode_label,
        quorum_label = html_escape_cow(&quorum_label),
        bft_tag = bft_tag,
        suite_label = html_escape_cow(&suite_label),
        epoch_id = info.epoch_id,
        epoch_utc = format_unix_utc(info.epoch_timestamp),
        swap_fee = format_grains_verbose(info.fees.swap_fee_grains),
        melt_fee = format_grains_verbose(info.fees.min_melt_fee_reserve_grains),
        min_mint = format_xsl(info.limits.min_mint_grains),
        max_mint = format_xsl(info.limits.max_mint_grains),
        min_melt = format_xsl(info.limits.min_melt_grains),
        max_melt = format_xsl(info.limits.max_melt_grains),
        max_proof = format_bytes(info.limits.max_stark_proof_bytes),
        std_confs = info.l1_policy.standard_confirmations,
        std_confs_s = plural(info.l1_policy.standard_confirmations as usize),
        fast_conf_text = html_escape_cow(&fast_conf_text),
        melt_batch_int = format_duration(info.l1_policy.melt_batch_interval_secs),
        melt_timeout = format_duration(info.l1_policy.melt_timeout_secs),
        late_deposit = format_duration(info.l1_policy.late_deposit_monitor_secs),
        active_tree_id = info.trees.active_tree_id,
        leaf_count = format_u128_commas(u128::from(reserves.active_tree_leaf_count)),
        max_leaves = format_u128_commas(u128::from(MAX_TREE_LEAVES)),
        tree_pct = tree_pct,
        rot_leaves = format_u128_commas(u128::from(TREE_ROTATION_THRESHOLD_LEAVES)),
        active_root_hex = active_root_hex,
        active_root_short = short_text(&active_root_hex, 12, 10),
        retired_count = info.trees.retired_trees.len(),
    );

    // Retired trees table (only if present)
    if !info.trees.retired_trees.is_empty() {
        html.push_str(
            r#"      <div class="card card-tight">
        <div class="subcard-head">
          <h3>Retired Merkle Trees</h3>
          <span class="muted mono">Spendable until sunset</span>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Tree</th>
                <th>Leaves</th>
                <th>Final Root</th>
                <th>Retired Epoch</th>
                <th class="num">Sunset (UTC)</th>
              </tr>
            </thead>
            <tbody>
"#,
        );
        for rt in &info.trees.retired_trees {
            let root_hex = hex::encode(rt.final_root);
            let _ = write!(
                html,
                r#"              <tr>
                <td class="mono">#{tree_id}</td>
                <td class="mono">{leaves}</td>
                <td class="mono"><span title="{root_hex}">{root_short}</span></td>
                <td class="mono">#{epoch}</td>
                <td class="mono num">{sunset}</td>
              </tr>
"#,
                tree_id = rt.tree_id,
                leaves = format_u128_commas(u128::from(rt.leaf_count)),
                root_hex = root_hex,
                root_short = short_text(&root_hex, 10, 8),
                epoch = rt.retired_at_epoch,
                sunset = format_unix_utc(rt.sunset_unix),
            );
        }
        html.push_str("            </tbody>\n          </table>\n        </div>\n      </div>\n");
    }

    // Guardians table
    let _ = write!(
        html,
        r#"      <div class="card card-tight">
        <div class="subcard-head">
          <h3>Guardians</h3>
          <span class="muted mono">{threshold} of {total} required</span>
        </div>
        <div class="table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Name</th>
                <th>Endpoint</th>
                <th>ML-DSA-65 Key</th>
                <th>Cold Master PK</th>
                <th>Hot Master PK</th>
              </tr>
            </thead>
            <tbody>
"#,
        threshold = info.custody.threshold,
        total = info.custody.guardians_total,
    );

    for g in &info.custody.guardians {
        let mldsa_hex = hex::encode(&g.mldsa65_pk);
        let cold_pk_hex = hex::encode(g.cold_master_pk);
        let hot_pk_hex = hex::encode(g.hot_master_pk);
        let url_esc = html_escape_cow(&g.url);
        let url_cell = if is_safe_http_url(&g.url) {
            format!(
                r#"<a class="link mono" href="{url_esc}" target="_blank" rel="noopener noreferrer">{url_esc}</a>"#
            )
        } else {
            format!(r#"<span class="mono">{url_esc}</span>"#)
        };
        let _ = write!(
            html,
            r#"              <tr>
                <td class="mono">#{gid}</td>
                <td>{name}</td>
                <td>{url_cell}</td>
                <td class="mono muted" title="{mldsa_hex}">{mldsa_short}</td>
                <td class="mono muted" title="{cold_pk_hex}">{cold_short}</td>
                <td class="mono muted" title="{hot_pk_hex}">{hot_short}</td>
              </tr>
"#,
            gid = g.guardian_id,
            name = html_escape_cow(&g.name),
            url_cell = url_cell,
            mldsa_hex = mldsa_hex,
            mldsa_short = short_text(&mldsa_hex, 8, 6),
            cold_pk_hex = cold_pk_hex,
            cold_short = short_text(&cold_pk_hex, 8, 6),
            hot_pk_hex = hot_pk_hex,
            hot_short = short_text(&hot_pk_hex, 8, 6),
        );
    }

    html.push_str(
        r#"            </tbody>
          </table>
        </div>
      </div>
    </section>
  </main>

  <footer class="footer">
    <span>Scruple eCash Mint · SIP-0002 · BLAKE3 + FRI STARK + SQIsign + ML-DSA-65</span>
    <span class="footer-links">
      <a href="/v1/info">/v1/info</a>
      <a href="/v1/reserves">/v1/reserves</a>
      <a href="/health">/health</a>
"#,
    );
    let _ = write!(
        html,
        r#"      <a href="{explorer_esc}" target="_blank" rel="noopener noreferrer">explorer.scruple.money</a>
    </span>
  </footer>
</div>
<script>
document.addEventListener('click',function(e){{
  var b=e.target.closest('.copy-btn');
  if(!b)return;
  var t=b.getAttribute('data-copy');
  if(!t||!navigator.clipboard)return;
  navigator.clipboard.writeText(t).then(function(){{
    var prev=b.textContent;
    b.textContent='Copied';
    b.classList.add('copied');
    setTimeout(function(){{b.textContent=prev;b.classList.remove('copied');}},1200);
  }}).catch(function(){{}});
}});
</script>
</body>
</html>
"#,
        explorer_esc = html_escape_cow(&explorer),
    );

    html
}

struct VaultSectionArgs<'a> {
    tier_class: &'a str,
    title: &'a str,
    subtitle: &'a str,
    total_grains: u64,
    addresses: &'a [VaultAddressSummary],
    utxos: &'a [VaultReserveUtxo],
    explorer: &'a str,
    hot_policy_strip: Option<&'a str>,
}

fn render_vault_section(html: &mut String, args: VaultSectionArgs<'_>) {
    // Always display funded addresses + primary (#0) address so the page stays crisp even if
    // hundreds of unfunded deposit quotes were derived historically.
    let mut visible_addrs: Vec<&VaultAddressSummary> = args
        .addresses
        .iter()
        .filter(|a| a.balance_grains > 0 || a.derivation_index == 0)
        .collect();
    visible_addrs.sort_by(|a, b| {
        b.balance_grains
            .cmp(&a.balance_grains)
            .then_with(|| a.derivation_index.cmp(&b.derivation_index))
    });
    let hidden_empty_addrs = args.addresses.len().saturating_sub(visible_addrs.len());

    let _ = write!(
        html,
        r#"    <section class="section">
      <div class="card vault-card {tier_class}">
        <div class="vault-head">
          <div>
            <h2>{title}</h2>
            <p class="muted">{subtitle}</p>
          </div>
          <div class="vault-total">
            <div class="vault-bal mono">{bal_xsl}</div>
            <div class="muted mono small">{utxo_count} confirmed UTXO{utxo_s}</div>
          </div>
        </div>
"#,
        tier_class = args.tier_class,
        title = html_escape_cow(args.title),
        subtitle = html_escape_cow(args.subtitle),
        bal_xsl = format_xsl(args.total_grains),
        utxo_count = args.utxos.len(),
        utxo_s = plural(args.utxos.len()),
    );

    if let Some(strip) = args.hot_policy_strip {
        html.push_str(strip);
    }

    // Addresses block
    html.push_str(
        r#"        <div class="subblock">
          <div class="subblock-label">Vault Addresses</div>
"#,
    );
    if visible_addrs.is_empty() {
        html.push_str(
            r#"          <div class="empty-row muted">No derived vault addresses registered yet.</div>
"#,
        );
    } else {
        html.push_str("          <div class=\"addr-list\">\n");
        let explorer_esc = html_escape_cow(args.explorer);
        for addr in &visible_addrs {
            let addr_esc = html_escape_cow(&addr.address);
            let role_tag = if addr.derivation_index == 0 {
                format!("#{} · Primary", addr.derivation_index)
            } else {
                format!("#{}", addr.derivation_index)
            };
            let funded_class = if addr.balance_grains > 0 {
                "addr-funded"
            } else {
                "addr-empty"
            };
            let _ = write!(
                html,
                r#"            <div class="addr-row {funded_class}">
              <div class="addr-main">
                <span class="idx-tag mono">{role_tag}</span>
                <a class="link mono break-all" href="{explorer_esc}/address/{addr_esc}" target="_blank" rel="noopener noreferrer">{addr_esc} {EXT_ICON}</a>
                <button type="button" class="copy-btn copy-sm" data-copy="{addr_esc}" title="Copy address">Copy</button>
              </div>
              <div class="addr-bal mono">
                <strong>{bal}</strong>
                <span class="muted small">{uc} UTXO{us}</span>
              </div>
            </div>
"#,
                funded_class = funded_class,
                role_tag = role_tag,
                explorer_esc = explorer_esc,
                addr_esc = addr_esc,
                EXT_ICON = EXT_ARROW_SVG,
                bal = format_xsl(addr.balance_grains),
                uc = addr.utxo_count,
                us = plural(addr.utxo_count),
            );
        }
        html.push_str("          </div>\n");
        if hidden_empty_addrs > 0 {
            let _ = writeln!(
                html,
                r#"          <div class="footnote muted mono">+ {hidden_empty_addrs} additional tracked address{es} with 0 {TICKER}</div>"#,
                es = if hidden_empty_addrs == 1 { "" } else { "es" },
                TICKER = TICKER,
            );
        }
    }
    html.push_str("        </div>\n");

    // Confirmed UTXO Proof Table
    html.push_str(
        r#"        <div class="subblock">
          <div class="subblock-label">On-Chain Proof · Confirmed UTXOs</div>
"#,
    );
    if args.utxos.is_empty() {
        html.push_str(
            r#"          <div class="empty-row muted">No confirmed UTXOs synced for this vault yet.</div>
"#,
        );
    } else {
        html.push_str(
            r#"          <div class="table-wrap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Transaction : Out</th>
                  <th>Block</th>
                  <th>Address</th>
                  <th class="num">Amount</th>
                  <th class="num">Status</th>
                </tr>
              </thead>
              <tbody>
"#,
        );
        let explorer_esc = html_escape_cow(args.explorer);
        for u in args.utxos {
            let txid_hex = hex::encode(u.txid);
            let addr_full = html_escape_cow(&u.address);
            let (st_class, st_label) = if u.reserved {
                ("pill-warn", "Reserved")
            } else if !u.mature {
                ("pill-muted", "Immature")
            } else {
                ("pill-ok", "Confirmed")
            };
            let _ = write!(
                html,
                r#"                <tr>
                  <td class="mono">
                    <a class="link" href="{explorer_esc}/tx/{txid_hex}" target="_blank" rel="noopener noreferrer" title="{txid_hex}">{tx_short}:{out_idx} {EXT_ICON}</a>
                  </td>
                  <td class="mono">
                    <a class="link" href="{explorer_esc}/block/{raw_height}" target="_blank" rel="noopener noreferrer">#{height}</a>
                  </td>
                  <td class="mono">
                    <a class="link muted-link" href="{explorer_esc}/address/{addr_full}" target="_blank" rel="noopener noreferrer" title="{addr_full}">#{deriv} · {addr_short}</a>
                  </td>
                  <td class="mono num"><strong>{amt}</strong></td>
                  <td class="num"><span class="pill pill-sm {st_class}">{st_label}</span></td>
                </tr>
"#,
                explorer_esc = explorer_esc,
                txid_hex = txid_hex,
                tx_short = short_text(&txid_hex, 10, 8),
                out_idx = u.out_index,
                EXT_ICON = EXT_ARROW_SVG,
                raw_height = u.height,
                height = format_u128_commas(u128::from(u.height)),
                addr_full = addr_full,
                deriv = u.derivation_index,
                addr_short = html_escape_cow(&short_text(&u.address, 12, 8)),
                amt = format_xsl(u.amount_grains),
                st_class = st_class,
                st_label = st_label,
            );
        }
        html.push_str("              </tbody>\n            </table>\n          </div>\n");
    }
    html.push_str("        </div>\n      </div>\n    </section>\n");
}

/// Normalize an explorer base URL, falling back to `DEFAULT_EXPLORER_BASE_URL` if invalid.
pub fn normalize_explorer_base(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if is_safe_http_url(trimmed) {
        trimmed.to_string()
    } else {
        DEFAULT_EXPLORER_BASE_URL.to_string()
    }
}

pub fn explorer_address_url(base: &str, address: &str) -> String {
    format!("{}/address/{}", normalize_explorer_base(base), address)
}

pub fn explorer_tx_url(base: &str, txid_hex: &str) -> String {
    format!("{}/tx/{}", normalize_explorer_base(base), txid_hex)
}

pub fn explorer_block_url(base: &str, height: u64) -> String {
    format!("{}/block/{}", normalize_explorer_base(base), height)
}

fn is_safe_http_url(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://")
}

/// Format grains as a clean human-readable Scruple amount with symbol (`℈ 500 XSL`, `℈ 0.00005 XSL`).
pub fn format_xsl(grains: u64) -> String {
    format_xsl_u128(u128::from(grains))
}

/// Format `u128` grains cleanly without floating-point precision loss.
pub fn format_xsl_u128(grains: u128) -> String {
    let unit = u128::from(GRAINS_PER_SCRUPLE);
    let whole = grains / unit;
    let frac = grains % unit;
    let whole_str = format_u128_commas(whole);
    if frac == 0 {
        format!("{SYMBOL} {whole_str} {TICKER}")
    } else {
        let frac_padded = format!("{frac:08}");
        let frac_trimmed = frac_padded.trim_end_matches('0');
        format!("{SYMBOL} {whole_str}.{frac_trimmed} {TICKER}")
    }
}

fn format_grains_verbose(grains: u64) -> String {
    if grains < 100_000 {
        format!(
            "{} ({} grain{})",
            format_xsl(grains),
            format_u128_commas(u128::from(grains)),
            plural(grains as usize)
        )
    } else {
        format_xsl(grains)
    }
}

fn format_u128_commas(n: u128) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

fn format_bytes(bytes: usize) -> String {
    if bytes.is_multiple_of(1024) && bytes >= 1024 {
        format!("{} KiB", bytes / 1024)
    } else {
        format!("{} B", format_u128_commas(bytes as u128))
    }
}

fn format_duration(secs: u64) -> String {
    if secs == 0 {
        return "0s".to_string();
    }
    if secs.is_multiple_of(86_400) {
        let d = secs / 86_400;
        format!("{d} day{}", plural(d as usize))
    } else if secs.is_multiple_of(3_600) {
        let h = secs / 3_600;
        format!("{h} hr{}", plural(h as usize))
    } else if secs.is_multiple_of(60) {
        let m = secs / 60;
        format!("{m} min{}", plural(m as usize))
    } else {
        format!("{secs}s")
    }
}

/// Convert Unix timestamp (seconds) to `YYYY-MM-DD HH:MM:SS UTC` using Howard Hinnant's
/// civil-from-days algorithm (zero external crate dependencies).
pub fn format_unix_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02} UTC")
}

fn short_text(s: &str, head: usize, tail: usize) -> String {
    if s.is_ascii() {
        if s.len() <= head + tail + 1 {
            return s.to_string();
        }
        let mut out = String::with_capacity(head + tail + 3);
        out.push_str(&s[..head]);
        out.push('…');
        out.push_str(&s[s.len() - tail..]);
        return out;
    }
    let char_count = s.chars().count();
    if char_count <= head + tail + 1 {
        return s.to_string();
    }
    let head_end = s.char_indices().nth(head).map_or(s.len(), |(idx, _)| idx);
    let tail_start = s
        .char_indices()
        .nth(char_count - tail)
        .map_or(s.len(), |(idx, _)| idx);
    let mut out = String::with_capacity(head_end + (s.len() - tail_start) + 3);
    out.push_str(&s[..head_end]);
    out.push('…');
    out.push_str(&s[tail_start..]);
    out
}

fn plural(n: usize) -> &'static str {
    if n == 1 {
        ""
    } else {
        "s"
    }
}

fn html_escape_cow(input: &str) -> Cow<'_, str> {
    if !input
        .bytes()
        .any(|b| matches!(b, b'&' | b'<' | b'>' | b'"' | b'\''))
    {
        return Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    Cow::Owned(out)
}

/// Escape untrusted text for safe insertion into HTML body and quoted attributes.
pub fn html_escape(input: &str) -> String {
    html_escape_cow(input).into_owned()
}

const EXT_ARROW_SVG: &str = r#"<svg class="ext-ic" viewBox="0 0 12 12" width="11" height="11" fill="none" aria-hidden="true"><path d="M4 2.5h5.5V8M9.5 2.5L2.5 9.5" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/></svg>"#;

const PAGE_CSS: &str = r#"
:root {
  color-scheme: dark;
  --bg: #0d0f18;
  --surface: #141726;
  --surface-2: #191d30;
  --line: #232840;
  --line-2: #313857;
  --ink: #f3f5fc;
  --ink-2: #d2d7e8;
  --muted: #8b94b2;
  --dim: #5e6785;
  --accent: #00ddff;
  --cold: #38bdf8;
  --hot: #ff9f00;
  --ok: #3ddc84;
  --warn: #ffaa2b;
  --err: #ff5a67;
  --sans: "Inter Variable", "Inter", ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
  --mono: "JetBrains Mono Variable", "JetBrains Mono", ui-monospace, "SFMono-Regular", Menlo, monospace;
  --radius: 10px;
}

* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: radial-gradient(1200px 600px at 50% -180px, rgba(0, 221, 255, 0.06), transparent 65%), var(--bg);
  color: var(--ink);
  font-family: var(--sans);
  font-size: 14px;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}

.shell {
  max-width: 980px;
  margin: 0 auto;
  padding: 0 clamp(16px, 3vw, 28px) 48px;
}

.mono {
  font-family: var(--mono);
  font-variant-numeric: tabular-nums;
}
.muted { color: var(--muted); }
.small { font-size: 12px; }
.break-all { word-break: break-all; }

/* Header */
.topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
  padding: 20px 0 18px;
  border-bottom: 1px solid var(--line);
}
.brand-group {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}
.brand {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  color: var(--ink);
  text-decoration: none;
  margin-right: 4px;
}
.brand-mark {
  display: inline-flex;
  color: var(--accent);
}
.brand-name {
  font-size: 17px;
  font-weight: 650;
  letter-spacing: -0.02em;
}
.brand-sub {
  font-size: 17px;
  font-weight: 400;
  color: var(--muted);
  letter-spacing: -0.01em;
}
.top-links {
  display: flex;
  align-items: center;
  gap: 16px;
  flex-wrap: wrap;
}
.top-links a {
  color: var(--muted);
  text-decoration: none;
  font-size: 13px;
  font-family: var(--mono);
  display: inline-flex;
  align-items: center;
  gap: 4px;
  transition: color 0.15s ease;
}
.top-links a:hover { color: var(--accent); }

/* Pills */
.pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 9px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  border: 1px solid var(--line-2);
  background: var(--surface-2);
  color: var(--ink-2);
  white-space: nowrap;
}
.pill-sm { padding: 2px 7px; font-size: 10.5px; }
.pill-ok {
  color: var(--ok);
  border-color: rgba(61, 220, 132, 0.3);
  background: rgba(61, 220, 132, 0.08);
}
.pill-warn {
  color: var(--warn);
  border-color: rgba(255, 170, 43, 0.32);
  background: rgba(255, 170, 43, 0.09);
}
.pill-err {
  color: var(--err);
  border-color: rgba(255, 90, 103, 0.35);
  background: rgba(255, 90, 103, 0.1);
}
.pill-muted {
  color: var(--muted);
  border-color: var(--line-2);
  background: rgba(139, 148, 178, 0.08);
}
.pill-mainnet {
  color: var(--accent);
  border-color: rgba(0, 221, 255, 0.3);
  background: rgba(0, 221, 255, 0.08);
}
.pill-testnet {
  color: #a78bfa;
  border-color: rgba(167, 139, 250, 0.32);
  background: rgba(167, 139, 250, 0.09);
}
.pill-devnet {
  color: var(--warn);
  border-color: rgba(255, 170, 43, 0.3);
  background: rgba(255, 170, 43, 0.08);
}
.micro-pill {
  display: inline-block;
  margin-left: 6px;
  padding: 1px 6px;
  border-radius: 4px;
  font-size: 10.5px;
  color: var(--ok);
  border: 1px solid rgba(61, 220, 132, 0.25);
  background: rgba(61, 220, 132, 0.07);
}

/* Alerts */
.alert {
  margin-top: 20px;
  padding: 12px 16px;
  border-radius: var(--radius);
  display: flex;
  flex-wrap: wrap;
  gap: 8px 14px;
  align-items: baseline;
  font-size: 13px;
}
.alert-err {
  background: rgba(255, 90, 103, 0.1);
  border: 1px solid rgba(255, 90, 103, 0.35);
  color: #ffd0d4;
}
.alert-warn {
  background: rgba(255, 170, 43, 0.09);
  border: 1px solid rgba(255, 170, 43, 0.32);
  color: #ffe3b3;
}

/* Sections */
.section { margin-top: 32px; }
.section-head {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  margin-bottom: 16px;
}
.eyebrow {
  margin: 0 0 4px;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--muted);
}
h1 {
  margin: 0;
  font-size: 24px;
  font-weight: 650;
  letter-spacing: -0.025em;
}
h2 {
  margin: 0;
  font-size: 18px;
  font-weight: 620;
  letter-spacing: -0.015em;
}
h3 {
  margin: 0 0 12px;
  font-size: 12px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.07em;
  color: var(--muted);
}

/* KPI Grid */
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}
.kpi {
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.kpi-cold { border-top: 2px solid rgba(56, 189, 248, 0.65); }
.kpi-hot  { border-top: 2px solid rgba(255, 159, 0, 0.65); }
.kpi-label {
  display: flex;
  align-items: center;
  justify-content: space-between;
  font-size: 12px;
  color: var(--muted);
}
.kpi-val {
  font-size: 18px;
  font-weight: 620;
  color: var(--ink);
  letter-spacing: -0.02em;
}
.kpi-sub {
  font-size: 11.5px;
  color: var(--dim);
}
.tier-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  display: inline-block;
}
.dot-cold { background: var(--cold); }
.dot-hot  { background: var(--hot); }

.bar-track {
  margin-top: 4px;
  height: 4px;
  background: var(--surface-2);
  border-radius: 99px;
  overflow: hidden;
}
.bar-fill { height: 100%; border-radius: 99px; }
.bar-hot { background: var(--hot); }

/* Conservation equation strip */
.equation-bar {
  margin-top: 12px;
  padding: 12px 16px;
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px 18px;
}
.eq-formula {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  font-size: 13px;
}
.eq-op { color: var(--accent); font-weight: 650; }
.eq-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 14px;
  font-size: 11.5px;
  color: var(--muted);
}

/* Cards */
.card {
  background: var(--surface);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  padding: 20px;
}
.card + .card { margin-top: 14px; }
.card-tight { padding: 18px 20px; }

.vault-cold { border-left: 3px solid var(--cold); }
.vault-hot  { border-left: 3px solid var(--hot); }

.vault-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  flex-wrap: wrap;
}
.vault-head p { margin: 4px 0 0; font-size: 13px; }
.vault-total { text-align: right; }
.vault-bal {
  font-size: 20px;
  font-weight: 650;
  letter-spacing: -0.02em;
}

.policy-strip {
  margin-top: 14px;
  padding: 10px 12px;
  background: var(--surface-2);
  border: 1px solid var(--line);
  border-radius: 7px;
  display: flex;
  flex-wrap: wrap;
  gap: 6px 18px;
  font-size: 12px;
}
.policy-strip em { font-style: normal; margin-right: 4px; }

.subblock { margin-top: 18px; }
.subblock-label {
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.07em;
  color: var(--muted);
  margin-bottom: 10px;
}

/* Addresses */
.addr-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.addr-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  padding: 10px 12px;
  border-radius: 7px;
  background: var(--surface-2);
  border: 1px solid var(--line);
}
.addr-empty { opacity: 0.78; }
.addr-main {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
  min-width: 0;
  flex: 1;
}
.idx-tag {
  font-size: 11px;
  color: var(--muted);
  padding: 2px 6px;
  border-radius: 4px;
  background: var(--surface);
  border: 1px solid var(--line);
  white-space: nowrap;
}
.addr-bal {
  display: flex;
  align-items: baseline;
  gap: 8px;
  white-space: nowrap;
}
.footnote { margin-top: 8px; font-size: 11.5px; }
.empty-row {
  padding: 12px;
  border-radius: 7px;
  background: var(--surface-2);
  border: 1px dashed var(--line-2);
  font-size: 13px;
}

/* Links & Buttons */
.link {
  color: var(--accent);
  text-decoration: none;
  display: inline-flex;
  align-items: center;
  gap: 4px;
}
.link:hover { text-decoration: underline; }
.muted-link { color: var(--ink-2); }
.muted-link:hover { color: var(--accent); }
.text-link {
  color: var(--accent);
  text-decoration: none;
  font-size: 12.5px;
}
.text-link:hover { text-decoration: underline; }
.ext-ic { flex-shrink: 0; opacity: 0.8; }

.copy-btn {
  appearance: none;
  background: var(--surface);
  color: var(--muted);
  border: 1px solid var(--line-2);
  border-radius: 5px;
  padding: 3px 8px;
  font-size: 11px;
  font-family: var(--mono);
  cursor: pointer;
  transition: border-color 0.15s ease, color 0.15s ease;
}
.copy-btn:hover { color: var(--ink); border-color: var(--accent); }
.copy-btn.copied { color: var(--ok); border-color: var(--ok); }
.copy-sm { padding: 2px 6px; font-size: 10.5px; }

/* Tables */
.table-wrap { overflow-x: auto; }
.data-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12.5px;
}
.data-table th {
  text-align: left;
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--dim);
  padding: 8px 10px 8px 0;
  border-bottom: 1px solid var(--line);
  white-space: nowrap;
}
.data-table td {
  padding: 9px 10px 9px 0;
  border-bottom: 1px solid rgba(35, 40, 64, 0.65);
  vertical-align: middle;
  white-space: nowrap;
}
.data-table tbody tr:last-child td { border-bottom: none; }
.data-table th.num, .data-table td.num { text-align: right; padding-right: 0; }

/* Info Card */
.id-row {
  display: flex;
  flex-direction: column;
  gap: 6px;
  padding-bottom: 16px;
  margin-bottom: 18px;
  border-bottom: 1px solid var(--line);
}
.kv-k {
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.07em;
  color: var(--muted);
}
.id-val {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  padding: 9px 12px;
  border-radius: 7px;
  background: var(--surface-2);
  border: 1px solid var(--line);
  font-size: 12.5px;
  color: var(--ink-2);
}
.info-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 24px 32px;
}
.divider {
  height: 1px;
  background: var(--line);
  margin: 18px 0;
}
.kv { margin: 0; }
.kv-row {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 12px;
  padding: 6px 0;
  border-bottom: 1px solid rgba(35, 40, 64, 0.5);
  font-size: 13px;
}
.kv-row:last-child { border-bottom: none; }
.kv-row dt { color: var(--muted); }
.kv-row dd { margin: 0; text-align: right; color: var(--ink-2); }
.root-cell { display: inline-flex; align-items: center; gap: 6px; }

.subcard-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 10px;
}
.subcard-head h3 { margin: 0; }

/* Footer */
.footer {
  margin-top: 40px;
  padding-top: 18px;
  border-top: 1px solid var(--line);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  font-size: 12px;
  color: var(--dim);
}
.footer-links {
  display: flex;
  gap: 14px;
  flex-wrap: wrap;
  font-family: var(--mono);
}
.footer-links a {
  color: var(--muted);
  text-decoration: none;
}
.footer-links a:hover { color: var(--accent); }

@media (max-width: 820px) {
  .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .info-grid { grid-template-columns: 1fr; }
  .vault-total { text-align: left; }
}
@media (max-width: 480px) {
  .kpi-grid { grid-template-columns: 1fr; }
  .kv-row { flex-direction: column; gap: 2px; }
  .kv-row dd { text-align: left; }
}
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use scruple_cash_core::{
        CustodyConfig, FeePolicy, GuardianDescriptor, L1Policy, MintLimits, TreesInfo, DUST_FLOOR,
        MAX_STARK_PROOF_BYTES, PK_LEN,
    };
    use scruple_mint_fed::{SolvencySnapshot, VaultTier};

    #[test]
    fn format_xsl_is_exact_and_clean() {
        assert_eq!(format_xsl(0), "℈ 0 XSL");
        assert_eq!(format_xsl(1), "℈ 0.00000001 XSL");
        assert_eq!(format_xsl(5_000), "℈ 0.00005 XSL");
        assert_eq!(format_xsl(100_000_000), "℈ 1 XSL");
        assert_eq!(format_xsl(50_000_000_000), "℈ 500 XSL");
        assert_eq!(format_xsl(123_456_789_000), "℈ 1,234.56789 XSL");
    }

    #[test]
    fn format_unix_utc_matches_known_epochs() {
        assert_eq!(format_unix_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_unix_utc(1_700_000_000), "2023-11-14 22:13:20 UTC");
        assert_eq!(format_unix_utc(1_800_000_000), "2027-01-15 08:00:00 UTC");
    }

    #[test]
    fn html_escape_prevents_xss() {
        assert_eq!(
            html_escape(r#"<script>alert("x&'y")</script>"#),
            "&lt;script&gt;alert(&quot;x&amp;&#39;y&quot;)&lt;/script&gt;"
        );
    }

    #[test]
    fn explorer_urls_normalize_and_reject_unsafe_schemes() {
        assert_eq!(
            explorer_tx_url("https://explorer.scruple.money/", "abcd"),
            "https://explorer.scruple.money/tx/abcd"
        );
        assert_eq!(
            explorer_address_url("javascript:alert(1)", "xsl1zabc"),
            "https://explorer.scruple.money/address/xsl1zabc"
        );
        assert_eq!(
            explorer_block_url("https://explorer.scruple.money", 1647),
            "https://explorer.scruple.money/block/1647"
        );
    }

    #[test]
    fn render_home_page_includes_funded_wallets_proof_links_and_info() {
        let info = FederationInfo {
            federation_id: [0xab; 32],
            network: Network::Mainnet,
            suite_id: SUITE_PQ_STARK_BLAKE3,
            status: FederationStatus::Active,
            migration_target_fed_id: None,
            migration_deadline_unix: None,
            custody: CustodyConfig {
                mode: CustodyMode::FederatedXsl2Tiered,
                threshold: 3,
                guardians_total: 4,
                guardians: vec![GuardianDescriptor {
                    guardian_id: 0,
                    name: "g0 <trusted>".into(),
                    url: "https://g0.scruple.money".into(),
                    mldsa65_pk: vec![0x11; 32],
                    cold_master_pk: [0x22; PK_LEN],
                    hot_master_pk: [0x33; PK_LEN],
                }],
                cold_vault_addrs: vec!["xsl1zcoldaddr0".into()],
                hot_pool_addrs: vec!["xsl1zhotaddr0".into()],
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
                standard_confirmations: 6,
                fast_confirmations: Some(2),
                fast_mint_max_grains: 100_000_000,
                melt_batch_interval_secs: 120,
                melt_timeout_secs: 86_400,
                late_deposit_monitor_secs: 2_592_000,
            },
            epoch_id: 42,
            epoch_timestamp: 1_800_000_000,
            bft_epoch_seq: None,
            supported_lock_tags: vec![],
            htlc_preimage_disclosure: false,
        };

        let reserves = VaultReservesSnapshot {
            solvency: SolvencySnapshot {
                confirmed_cold_utxos_grains: 90_000_000_000,
                confirmed_hot_utxos_grains: 10_000_000_000,
                total_minted_grains: 95_000_000_000,
                total_confirmed_melted_grains: 5_000_000_000,
                total_swap_fees_grains: 100,
                fee_reserve_grains: 50_000,
                is_solvent: true,
                deficit_grains: 0,
                circuit_breaker_tripped: false,
                circuit_breaker_reason: None,
                fast_confirmations_paused: false,
            },
            active_tree_id: 0,
            active_tree_leaf_count: 123,
            active_tree_root: [0xcd; 32],
            cold_addresses: vec![VaultAddressSummary {
                tier: VaultTier::ColdReserve,
                derivation_index: 0,
                address: "xsl1zcoldaddr0".into(),
                balance_grains: 90_000_000_000,
                utxo_count: 1,
            }],
            hot_addresses: vec![VaultAddressSummary {
                tier: VaultTier::HotPayoutPool,
                derivation_index: 0,
                address: "xsl1zhotaddr0".into(),
                balance_grains: 10_000_000_000,
                utxo_count: 1,
            }],
            cold_utxos: vec![VaultReserveUtxo {
                tier: VaultTier::ColdReserve,
                derivation_index: 0,
                address: "xsl1zcoldaddr0".into(),
                txid: [0x55; 32],
                height: 1647,
                tx_index: 1,
                out_index: 0,
                amount_grains: 90_000_000_000,
                mature: true,
                reserved: false,
            }],
            hot_utxos: vec![VaultReserveUtxo {
                tier: VaultTier::HotPayoutPool,
                derivation_index: 0,
                address: "xsl1zhotaddr0".into(),
                txid: [0x66; 32],
                height: 1648,
                tx_index: 2,
                out_index: 1,
                amount_grains: 10_000_000_000,
                mature: true,
                reserved: false,
            }],
            hot_hourly_outflow_grains: 500_000_000,
            hot_daily_outflow_grains: 1_500_000_000,
        };

        let html = render_home_page(&info, &reserves, DEFAULT_EXPLORER_BASE_URL);
        assert!(html.contains("https://explorer.scruple.money/address/xsl1zcoldaddr0"));
        assert!(html.contains("https://explorer.scruple.money/address/xsl1zhotaddr0"));
        assert!(html.contains(&format!(
            "https://explorer.scruple.money/tx/{}",
            hex::encode([0x55; 32])
        )));
        assert!(html.contains(&format!(
            "https://explorer.scruple.money/tx/{}",
            hex::encode([0x66; 32])
        )));
        assert!(html.contains("https://explorer.scruple.money/block/1647"));
        assert!(html.contains("https://explorer.scruple.money/block/1648"));
        assert!(html.contains("℈ 1,000 XSL"));
        assert!(html.contains("℈ 900 XSL"));
        assert!(html.contains("℈ 100 XSL"));
        assert!(html.contains("g0 &lt;trusted&gt;"));
        assert!(html.contains(&hex::encode([0xab; 32])));
        assert!(html.contains("3-of-4"));
    }
}
