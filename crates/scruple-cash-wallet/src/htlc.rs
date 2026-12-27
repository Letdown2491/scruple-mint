//! Post-quantum cross-federation atomic HTLC swap orchestration (BLAKE3 + SQIsign Level 1)
//! per SIP-0002 §7.1: Alice (Fed A) -> Liquidity Router (Fed A & Fed B) -> Bob (Fed B).

use serde::{Deserialize, Serialize};

use scruple_cash_core::{
    compute_commitment, compute_htlc_digest, compute_note_id, Hash32, LockDescriptor,
    NullifierState, TokenV1,
};

use crate::error::{WalletError, WalletResult};
use crate::wallet::{HtlcInvoice, HtlcPreimageStatus, Wallet};

/// Minimum required locktime safety margin (seconds) between Federation A's incoming HTLC expiry
/// and Federation B's outgoing HTLC expiry so Router always has ample time to claim leg A after
/// Bob reveals the preimage on leg B.
pub const MIN_HTLC_LOCKTIME_MARGIN_SECS: u64 = 300;

/// Outcome of a trustless post-quantum cross-federation HTLC swap across two federations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossFedHtlcSwapResult {
    pub fed_a_id: String,
    pub fed_b_id: String,
    pub htlc_digest_hex: String,
    pub preimage_hex: String,
    pub alice_to_router_token: String,
    pub router_to_bob_token: String,
    pub bob_received_grains: u64,
    pub router_claimed_grains: u64,
}

/// Verify that an incoming Federation A HTLC lock's absolute `locktime` satisfies the strict
/// safety margin above Federation A's current BFT `epoch_timestamp` AND above Federation B's
/// outgoing HTLC timeout (`alice_locktime >= fed_a_epoch_ts + max(min_margin, fed_b_locktime_secs + min_margin)`).
pub fn verify_htlc_locktime_margin(
    alice_locktime: u64,
    fed_a_epoch_timestamp: u64,
    fed_b_locktime_secs: u64,
    min_locktime_margin_secs: u64,
) -> WalletResult<()> {
    let required_offset = fed_b_locktime_secs
        .saturating_add(min_locktime_margin_secs)
        .max(min_locktime_margin_secs);
    let min_alice_locktime = fed_a_epoch_timestamp.saturating_add(required_offset);
    if alice_locktime < min_alice_locktime {
        return Err(WalletError::Htlc(format!(
            "Fed A HTLC locktime {alice_locktime} is too tight/expired relative to Fed A epoch_timestamp {fed_a_epoch_timestamp} and Fed B timeout {fed_b_locktime_secs}s (require >= {min_alice_locktime}, safety margin {min_locktime_margin_secs}s)"
        )));
    }
    Ok(())
}

/// Execute a complete 100% post-quantum cross-federation atomic HTLC swap (SIP-0002 §7.1):
///
/// 1. Bob generates a fresh random 32-byte preimage `P` and invoice `(htlc_digest, bob_pk)`.
/// 2. Alice locks `amount_grains + routing_fee_grains` on **Federation A** to `(htlc_digest, router_pk, locktime_a, alice_pk)`.
/// 3. Router fetches Federation A's `/v1/info` (`epoch_timestamp`), verifies Alice's HTLC note
///    (`checkstate == UNSPENT`, lock descriptor matches `htlc_digest` and `router_pk`, AND strict
///    locktime margin `alice_locktime >= fed_a_epoch_ts + fed_b_locktime_secs + 300s`), then locks
///    `amount_grains` on **Federation B** to `(htlc_digest, bob_pk, locktime_b, router_pk)`.
/// 4. Bob claims Federation B's HTLC note via STARK `/v1/swap` by revealing `P` + SQIsign signature.
/// 5. Router learns `P` and claims Alice's Federation A HTLC note via STARK `/v1/swap` + SQIsign signature.
#[allow(clippy::too_many_arguments)]
pub async fn cross_fed_htlc_swap(
    alice: &mut Wallet,
    router: &mut Wallet,
    bob: &mut Wallet,
    fed_a_id: &Hash32,
    fed_b_id: &Hash32,
    amount_grains: u64,
    routing_fee_grains: u64,
    fed_a_locktime_secs: u64,
    fed_b_locktime_secs: u64,
) -> WalletResult<CrossFedHtlcSwapResult> {
    if fed_a_id == fed_b_id {
        return Err(WalletError::InvalidArgument(
            "cross-federation HTLC swap requires two distinct federations".into(),
        ));
    }
    if fed_a_locktime_secs < fed_b_locktime_secs.saturating_add(MIN_HTLC_LOCKTIME_MARGIN_SECS) {
        return Err(WalletError::Htlc(format!(
            "Fed A locktime ({fed_a_locktime_secs}s) must exceed Fed B locktime ({fed_b_locktime_secs}s) by at least {MIN_HTLC_LOCKTIME_MARGIN_SECS}s"
        )));
    }

    // 0. Gate BEFORE locking any funds: verify Federation B advertises quorum-verified HTLC
    //    preimage disclosure (`htlc_preimage_disclosure == true` on `/v1/info`) so the router
    //    cannot lock leg B on a pre-upgrade federation and lose funds after Bob claims!
    let fed_b_info = router.sync_federation(fed_b_id).await?;
    if !fed_b_info.htlc_preimage_disclosure {
        return Err(WalletError::Htlc(format!(
            "Federation B ({}) does not advertise HTLC preimage disclosure on /v1/info; refusing cross-federation swap before locking funds",
            hex::encode(fed_b_id)
        )));
    }

    // 1. Bob creates invoice `(htlc_digest, bob_pk)` bound to Federation B and keeps preimage secret.
    let (invoice, preimage): (HtlcInvoice, Hash32) =
        bob.htlc_create_invoice_for_federation(fed_b_id, amount_grains)?;
    let htlc_digest = compute_htlc_digest(&preimage);
    let bob_pk = bob.sqisign_pubkey();
    let router_pk = router.sqisign_pubkey();

    // 2. Alice swaps on Federation A into an HTLC note locked to Router.
    let alice_lock_amount = amount_grains
        .checked_add(routing_fee_grains)
        .ok_or_else(|| WalletError::InvalidArgument("HTLC lock amount overflow".into()))?;
    let (alice_send, alice_htlc_lock) = alice
        .htlc_create_note(
            fed_a_id,
            alice_lock_amount,
            htlc_digest,
            router_pk,
            fed_a_locktime_secs,
            "cross-fed HTLC leg A",
        )
        .await?;

    // 3. Router independently fetches Fed A's ML-DSA-65 attested `epoch_timestamp` and verifies
    //    Alice's HTLC token (checksum, lock terms, strict locktime safety margin, Merkle subtree
    //    inclusion, and quorum-verified `/v1/checkstate == UNSPENT`) BEFORE locking funds on Fed B!
    let _fed_a_info = router.sync_federation(fed_a_id).await?;
    let fed_a_attested_ts = router.attested_epoch_timestamp(fed_a_id)?;
    let decoded_a = TokenV1::decode_string(&alice_send.token)?;
    if decoded_a.fed_id != *fed_a_id || decoded_a.notes.len() != 1 {
        return Err(WalletError::Htlc(
            "invalid Alice HTLC token federation or note count".into(),
        ));
    }
    let cn_a = &decoded_a.notes[0];
    if cn_a.amount < alice_lock_amount {
        return Err(WalletError::Htlc(
            "Alice HTLC note amount below agreed lock amount".into(),
        ));
    }
    let lock_desc_a = LockDescriptor::from_bytes(
        cn_a.lock_desc
            .as_deref()
            .ok_or_else(|| WalletError::Htlc("Alice HTLC token missing lock_desc".into()))?,
    )?;
    let decoded_htlc_lock = match &lock_desc_a {
        LockDescriptor::Htlc(h) if h.htlc_digest == htlc_digest && h.receiver_pk == router_pk => h,
        _ => {
            return Err(WalletError::Htlc(
                "Alice HTLC lock_desc does not match expected htlc_digest/router_pk".into(),
            ));
        }
    };
    // C9 / H3: Strictly enforce absolute locktime margin against Fed A's ML-DSA-65 attested `epoch_timestamp`!
    verify_htlc_locktime_margin(
        decoded_htlc_lock.locktime,
        fed_a_attested_ts,
        fed_b_locktime_secs,
        MIN_HTLC_LOCKTIME_MARGIN_SECS,
    )?;

    let cm_a = compute_commitment(
        fed_a_id,
        cn_a.tree_id,
        cn_a.amount,
        &alice_htlc_lock.lock_hash(),
        &compute_note_id(&cn_a.secret),
    )?;
    let _ = router
        .fetch_verified_path_via_subtree(fed_a_id, cn_a.tree_id, cn_a.leaf_index, &cm_a)
        .await?;
    let nf_a = scruple_cash_core::compute_nullifier(fed_a_id, cn_a.tree_id, &cm_a, &cn_a.secret);
    let states_a = router
        .checkstate_private(fed_a_id, cn_a.tree_id, &[nf_a])
        .await?;
    if states_a.first().copied() != Some(NullifierState::Unspent) {
        return Err(WalletError::Htlc(
            "Alice HTLC note is not UNSPENT on Federation A".into(),
        ));
    }

    // Router creates matching shorter-locktime HTLC note on Federation B locked to Bob.
    let (router_send, _router_htlc_lock) = router
        .htlc_create_note(
            fed_b_id,
            amount_grains,
            htlc_digest,
            bob_pk,
            fed_b_locktime_secs,
            "cross-fed HTLC leg B",
        )
        .await?;

    // 4. Bob claims Federation B HTLC note by revealing `preimage` + SQIsign signature.
    let (bob_note, _bob_swap) = bob.htlc_claim(&router_send.token, preimage).await?;

    // 5. Router learns `preimage` non-interactively from Federation B's `/v1/checkstate` preimage
    //    disclosure (verifying `BLAKE3("scruple-ecash-htlc-v1" || P) == htlc_digest`), and claims
    //    Alice's Federation A HTLC note without relying on Bob to share `P` out-of-band.
    let learned_preimage = match router.htlc_check_preimage(&router_send.token).await? {
        HtlcPreimageStatus::Claimed { preimage: p } => p,
        other => {
            return Err(WalletError::Htlc(format!(
                "expected Federation B HTLC note to disclose claim preimage, got {other:?}"
            )));
        }
    };
    let (router_note, _router_swap) = router
        .htlc_claim(&alice_send.token, learned_preimage)
        .await?;

    Ok(CrossFedHtlcSwapResult {
        fed_a_id: hex::encode(fed_a_id),
        fed_b_id: hex::encode(fed_b_id),
        htlc_digest_hex: invoice.htlc_digest_hex,
        preimage_hex: hex::encode(learned_preimage),
        alice_to_router_token: alice_send.token,
        router_to_bob_token: router_send.token,
        bob_received_grains: bob_note.amount,
        router_claimed_grains: router_note.amount,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn htlc_locktime_margin_rejects_expired_and_tight_locktimes() {
        let now = 1_800_000_000;
        // Expired locktime rejected.
        assert!(
            verify_htlc_locktime_margin(now - 10, now, 180, MIN_HTLC_LOCKTIME_MARGIN_SECS).is_err()
        );
        // Tight margin (now + 400 < now + 180 + 300 = now + 480) rejected.
        assert!(
            verify_htlc_locktime_margin(now + 400, now, 180, MIN_HTLC_LOCKTIME_MARGIN_SECS)
                .is_err()
        );
        // Exact boundary (now + 480) accepted.
        assert!(
            verify_htlc_locktime_margin(now + 480, now, 180, MIN_HTLC_LOCKTIME_MARGIN_SECS).is_ok()
        );
        // Comfortable margin (now + 600) accepted.
        assert!(
            verify_htlc_locktime_margin(now + 600, now, 180, MIN_HTLC_LOCKTIME_MARGIN_SECS).is_ok()
        );
    }
}
