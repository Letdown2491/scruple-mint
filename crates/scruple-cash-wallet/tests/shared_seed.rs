//! Two wallets on the same 24 words must not reuse each other's note secrets.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use common::{
    fund_wallet, respond_json, spawn_live_federation, spawn_single_proxy_fed, LiveFederation,
};
use scruple_cash_core::Network;
use scruple_cash_wallet::Wallet;
use scruple_mint_fed::ScrupleCashZkVerifier;

async fn join_new(fed: &LiveFederation) -> (tempfile::TempDir, Wallet, String) {
    let dir = tempfile::tempdir().unwrap();
    let (mut wallet, words) =
        Wallet::init(dir.path(), Network::Devnet, None, Some(10_000_000)).unwrap();
    wallet
        .join_federation(std::slice::from_ref(&fed.base_url), None)
        .await
        .unwrap();
    (dir, wallet, words)
}

async fn restore(fed: &LiveFederation, words: &str) -> (tempfile::TempDir, Wallet, u64) {
    let dir = tempfile::tempdir().unwrap();
    let (wallet, summaries) = Wallet::restore_from_mnemonic(
        dir.path(),
        Network::Devnet,
        words,
        None,
        std::slice::from_ref(&fed.base_url),
        Some(32),
    )
    .await
    .unwrap();
    (dir, wallet, summaries[0].restored_balance_grains)
}

#[tokio::test]
async fn two_new_wallets_on_the_same_words_keep_all_their_money() {
    let fed = spawn_live_federation(Network::Devnet, 71).await;
    let fed_id = fed.engine.federation_id();
    let (_payer_dir, mut payer, _) = join_new(&fed).await;
    fund_wallet(&fed, &mut payer, 200_000).await;
    let (_phone_dir, mut phone, words) = join_new(&fed).await;
    let (_desktop_dir, mut desktop, _) = restore(&fed, &words).await;

    // Equal amounts at the same counter used to give two notes with one nullifier.
    let to_phone = payer.send(&fed_id, 10_000, "").await.unwrap().token;
    let to_desktop = payer.send(&fed_id, 10_000, "").await.unwrap().token;
    let (phone_note, _) = phone.receive(&to_phone).await.unwrap();
    let (desktop_note, _) = desktop.receive(&to_desktop).await.unwrap();
    assert_eq!(phone_note.hd_counter, Some(0));
    assert_eq!(desktop_note.hd_counter, Some(1));
    assert_ne!(
        phone_note.nullifier().unwrap(),
        desktop_note.nullifier().unwrap()
    );

    let (_third_dir, _third, restored) = restore(&fed, &words).await;
    assert_eq!(restored, 2 * 9_999);

    // Both notes can be spent, and the change skips the counters the other wallet used.
    phone.send(&fed_id, 5_000, "").await.unwrap();
    desktop.send(&fed_id, 5_000, "").await.unwrap();
    let (_fourth_dir, _fourth, restored) = restore(&fed, &words).await;
    assert_eq!(restored, 2 * (9_999 - 5_001));
}

#[tokio::test]
async fn restore_counts_a_note_made_by_both_wallets_only_once() {
    let mint_is_down = Arc::new(AtomicBool::new(false));
    let down = Arc::clone(&mint_is_down);
    let fed = spawn_single_proxy_fed(
        Network::Devnet,
        72,
        ScrupleCashZkVerifier,
        Arc::new(move |method, path, _, _| {
            (method == "PRE:POST" && path == "/v1/swap" && down.load(Ordering::SeqCst))
                .then(|| respond_json(503, "{}"))
                .flatten()
        }),
    )
    .await;
    let fed_id = fed.fed_id;
    let (_payer_dir, mut payer, _) = join_new(&fed).await;
    fund_wallet(&fed, &mut payer, 200_000).await;
    let (_phone_dir, mut phone, words) = join_new(&fed).await;
    let (_desktop_dir, mut desktop, _) = restore(&fed, &words).await;
    let to_phone = payer.send(&fed_id, 10_000, "").await.unwrap().token;
    let to_desktop = payer.send(&fed_id, 10_000, "").await.unwrap().token;

    // The phone reserves counter 0 but can't reach the mint, so the desktop can't see it's taken.
    mint_is_down.store(true, Ordering::SeqCst);
    assert!(phone.receive(&to_phone).await.is_err());
    mint_is_down.store(false, Ordering::SeqCst);
    let (desktop_note, _) = desktop.receive(&to_desktop).await.unwrap();
    let (phone_note, _) = phone.receive(&to_phone).await.unwrap();
    assert_eq!(
        phone_note.nullifier().unwrap(),
        desktop_note.nullifier().unwrap()
    );
    assert_ne!(phone_note.leaf_index, desktop_note.leaf_index);

    // Only one of the two can be spent. Counting both would make a later send fail for good.
    let (_third_dir, mut third, restored) = restore(&fed, &words).await;
    assert_eq!(restored, 9_999);
    assert_eq!(third.balance_for_federation(&fed_id), 9_999);
    third.send(&fed_id, 5_000, "").await.unwrap();
}
