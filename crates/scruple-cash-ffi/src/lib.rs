//! `scruple-cash-ffi` — UniFFI bindings for SIP-0002 Scruple eCash multi-federation wallets
//! targeting Kotlin (Android & JVM).

pub mod error;
pub mod types;
pub mod wallet;

uniffi::setup_scaffolding!();

pub use error::{FfiResult, FfiWalletError};
pub use types::*;
pub use wallet::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn create_open_and_offline_helpers_work() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dir_str = dir.path().to_string_lossy().to_string();

        assert!(!wallet_exists(dir_str.clone()));

        let created = create_wallet(
            dir_str.clone(),
            FfiNetwork::Devnet,
            Some("test-passphrase".into()),
            Some(500_000_000),
        )
        .await
        .expect("create_wallet");

        assert!(wallet_exists(dir_str.clone()));
        assert!(validate_mnemonic(created.mnemonic.clone()));
        assert_eq!(created.wallet.network(), FfiNetwork::Devnet);
        assert_eq!(created.wallet.sqisign_pubkey_hex().len(), 166);

        let snap = created.wallet.snapshot().await;
        assert_eq!(snap.total_unspent_grains, 0);
        assert!(snap.federations.is_empty());

        drop(created);

        // Wrong passphrase must fail with Crypto error
        let bad = open_wallet(
            dir_str.clone(),
            FfiNetwork::Devnet,
            Some("wrong-passphrase".into()),
        )
        .await;
        assert!(matches!(bad, Err(FfiWalletError::Crypto { .. })));

        // Wrong network must fail with NetworkMismatch error
        let mismatch = open_wallet(
            dir_str.clone(),
            FfiNetwork::Mainnet,
            Some("test-passphrase".into()),
        )
        .await;
        assert!(matches!(
            mismatch,
            Err(FfiWalletError::NetworkMismatch { .. })
        ));

        // Re-opening with right passphrase & network succeeds
        let reopened = open_wallet(dir_str, FfiNetwork::Devnet, Some("test-passphrase".into()))
            .await
            .expect("open_wallet");
        assert_eq!(reopened.network(), FfiNetwork::Devnet);

        // Offline HTLC digest helpers (BLAKE3 0x02 and SHA-256 0x03)
        let preimage_hex = "11".repeat(32);
        let digest = compute_htlc_digest_hex(preimage_hex.clone()).expect("htlc digest");
        assert_eq!(digest.len(), 64);

        let sha_zeros = compute_htlc_sha256_digest_hex("00".repeat(32)).expect("sha256 digest");
        assert_eq!(
            sha_zeros,
            "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"
        );
        let sha_digest = compute_htlc_sha256_digest_hex(preimage_hex).expect("sha256 digest");
        assert_eq!(sha_digest.len(), 64);
        assert_ne!(sha_digest, digest);

        // Offline token inspection for SHA-256 HTLC (tag 0x03) returns FfiTokenLockInfo::HtlcSha256
        let lock = scruple_cash_core::HtlcSha256Lock {
            htlc_digest: hex::decode(&sha_zeros).unwrap().try_into().unwrap(),
            receiver_pk: [0x22u8; scruple_cash_core::PK_LEN],
            locktime: 1_800_000_600,
            refund_pk: [0x33u8; scruple_cash_core::PK_LEN],
        };
        let tok = scruple_cash_core::TokenV1 {
            version: scruple_cash_core::TOKEN_VERSION_V1,
            suite_id: scruple_cash_core::SUITE_PQ_STARK_BLAKE3,
            fed_id: [0x44u8; 32],
            gateway_url: "https://mint.example.com".into(),
            memo: "ln-htlc".into(),
            notes: vec![scruple_cash_core::CompactNote {
                tree_id: 0,
                leaf_index: 1,
                amount: 25_000,
                secret: [0x55u8; 32],
                lock_desc: Some(scruple_cash_core::LockDescriptor::HtlcSha256(lock).to_bytes()),
            }],
        };
        let inspected = inspect_token(tok.encode_string().unwrap()).expect("inspect 0x03 token");
        assert_eq!(inspected.notes.len(), 1);
        assert_eq!(
            inspected.notes[0].lock,
            FfiTokenLockInfo::HtlcSha256 {
                htlc_digest_hex: sha_zeros,
                receiver_pk_hex: "22".repeat(scruple_cash_core::PK_LEN),
                locktime: 1_800_000_600,
                refund_pk_hex: "33".repeat(scruple_cash_core::PK_LEN),
            }
        );

        // Offline token inspection rejects garbage
        assert!(inspect_token("not-a-token".into()).is_err());
    }

    #[tokio::test]
    async fn a_wallet_can_only_be_open_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wallet_dir = dir.path().join("wallet").to_string_lossy().to_string();
        let open = || open_wallet(wallet_dir.clone(), FfiNetwork::Devnet, None);

        // Opening a wallet that isn't there leaves nothing behind.
        assert!(matches!(open().await, Err(FfiWalletError::Storage { .. })));
        let bad_words = wallet_from_mnemonic(
            wallet_dir.clone(),
            FfiNetwork::Devnet,
            "not a mnemonic".into(),
            None,
            None,
        );
        assert!(bad_words.await.is_err());
        assert!(!std::path::Path::new(&wallet_dir).exists());

        let first = create_wallet(wallet_dir.clone(), FfiNetwork::Devnet, None, None)
            .await
            .expect("create_wallet");
        let words = first.mnemonic.clone();
        let (opened, imported, restored) = tokio::join!(
            open(),
            wallet_from_mnemonic(
                wallet_dir.clone(),
                FfiNetwork::Devnet,
                words.clone(),
                None,
                None
            ),
            restore_wallet(
                wallet_dir.clone(),
                FfiNetwork::Devnet,
                words,
                None,
                vec![],
                None
            ),
        );
        assert!(matches!(opened, Err(FfiWalletError::WalletInUse { .. })));
        assert!(matches!(imported, Err(FfiWalletError::WalletInUse { .. })));
        assert!(matches!(restored, Err(FfiWalletError::WalletInUse { .. })));

        // Creating a wallet over one that is open fails the same way.
        let created_again = create_wallet(wallet_dir.clone(), FfiNetwork::Devnet, None, None).await;
        assert!(matches!(
            created_again,
            Err(FfiWalletError::WalletInUse { .. })
        ));

        // A closed copy stays locked while a running call still holds it, and opening waits.
        let running_call = std::sync::Arc::clone(&first.wallet);
        drop(first);
        let (second, ()) = tokio::join!(open(), async {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            drop(running_call);
        });
        let second = second.expect("open after close");
        assert_eq!(second.network(), FfiNetwork::Devnet);
        drop(second);

        // A restore that fails at the network keeps the wallet it saved, and releases the lock.
        let words = generate_mnemonic().expect("mnemonic");
        let restore_dir = dir.path().join("restored").to_string_lossy().to_string();
        let failed = restore_wallet(
            restore_dir.clone(),
            FfiNetwork::Devnet,
            words,
            None,
            vec!["http://127.0.0.1:9".into()],
            None,
        )
        .await;
        assert!(failed.is_err());
        let reopened = open_wallet(restore_dir, FfiNetwork::Devnet, None)
            .await
            .expect("open after failed restore");
        assert_eq!(reopened.network(), FfiNetwork::Devnet);
    }

    #[tokio::test]
    async fn sip_0003_sub_seed_ffi_helpers_lifecycle_and_guards() {
        let phrase = format!("{}art", "abandon ".repeat(23));
        const VECTOR_B_SLOT_1: &str = "xslsubAAQEAAADdpX_NsIenK_CIWQ_HLRGyCgtodNE-VFvfCY84YGHNXLWcRfBX9mbMQwZggJTZOcRZyI6kpfeihbg7KWuUha0QA87XVQ";

        // 1. Offline derivation matches SIP-0003 Vector B and rejects index 0.
        assert!(derive_sub_seed_token_from_mnemonic(phrase.clone(), 0).is_err());
        let token1 = derive_sub_seed_token_from_mnemonic(phrase.clone(), 1).expect("derive slot 1");
        assert_eq!(token1, VECTOR_B_SLOT_1);
        assert!(validate_sub_seed_token(token1.clone()));
        assert!(!validate_sub_seed_token(format!(" {token1}")));
        assert!(!validate_sub_seed_token(format!("{token1}\n")));
        assert!(!validate_sub_seed_token(phrase.clone()));

        let info = inspect_sub_seed_token(token1.clone()).expect("inspect slot 1");
        assert_eq!(info.version, 1);
        assert_eq!(info.subseed_index, 1);
        let inspect_err = inspect_sub_seed_token(format!("{token1}x")).unwrap_err();
        assert!(!inspect_err.to_string().contains(&token1));

        // 2. Primary wallet provisioning, confirmation guard, & metadata tracking.
        let dir = tempfile::tempdir().expect("tempdir");
        // Newly created wallet starts confirmed and can provision immediately.
        let fresh_dir = dir.path().join("fresh").to_string_lossy().to_string();
        let fresh = create_wallet(fresh_dir, FfiNetwork::Devnet, None, None)
            .await
            .expect("fresh primary");
        assert!(fresh.wallet.is_subseed_allocation_confirmed().await);
        let fresh_prov = fresh
            .wallet
            .provision_next_sub_seed(Some("fresh-slot".into()))
            .await
            .expect("fresh provision");
        assert_eq!(fresh_prov.subseed_index, 1);
        drop(fresh);

        // Wallet imported from existing words starts unconfirmed and blocks sequential provisioning.
        let primary_dir = dir.path().join("primary").to_string_lossy().to_string();
        let primary = wallet_from_mnemonic(
            primary_dir.clone(),
            FfiNetwork::Devnet,
            phrase.clone(),
            Some("pass".into()),
            None,
        )
        .await
        .expect("primary wallet");
        assert!(!primary.is_sub_seed());
        assert_eq!(primary.subseed_index(), None);
        assert_eq!(primary.mnemonic().await.expect("primary mnemonic"), phrase);
        assert_eq!(primary.mnemonic_opt().await, Some(phrase.clone()));
        assert!(!primary.is_subseed_allocation_confirmed().await);
        assert!(matches!(
            primary
                .provision_next_sub_seed(Some("blocked".into()))
                .await,
            Err(FfiWalletError::InvalidArgument { .. })
        ));
        assert!(primary.confirm_next_subseed_index(0).await.is_err());

        assert!(primary.derive_sub_seed_token(0).await.is_err());
        // Explicit derivation of slot 1 persists slot 1 and advances next_subseed_index to 2.
        assert_eq!(
            primary.derive_sub_seed_token(1).await.expect("derive 1"),
            VECTOR_B_SLOT_1
        );
        // Confirming with min_next_index=1 keeps next_subseed_index monotonic at 2.
        assert_eq!(
            primary
                .confirm_next_subseed_index(1)
                .await
                .expect("confirm next index"),
            2
        );
        assert!(primary.is_subseed_allocation_confirmed().await);

        let prov2 = primary
            .provision_next_sub_seed(Some("agent-2".into()))
            .await
            .expect("provision 2");
        assert_eq!(prov2.subseed_index, 2);
        assert_ne!(token1, prov2.token);
        assert_eq!(prov2.label, "agent-2");
        assert!(!format!("{prov2:?}").contains(&prov2.token));
        assert_eq!(primary.provisioned_subseeds().await.len(), 2);

        // Monotonic transitions: Active -> Retired -> Compromised; reactivations & downgrades fail.
        let retired = primary
            .set_sub_seed_status(2, FfiSubSeedSlotStatus::Retired, None)
            .await
            .expect("retire slot 2");
        assert_eq!(retired.status, FfiSubSeedSlotStatus::Retired);
        assert!(matches!(
            primary
                .set_sub_seed_status(2, FfiSubSeedSlotStatus::Active, None)
                .await,
            Err(FfiWalletError::InvalidArgument { .. })
        ));
        assert!(matches!(
            primary.derive_sub_seed_token(2).await,
            Err(FfiWalletError::InvalidArgument { .. })
        ));
        let comp = primary
            .set_sub_seed_status(2, FfiSubSeedSlotStatus::Compromised, Some("lost".into()))
            .await
            .expect("compromise slot 2");
        assert_eq!(comp.status, FfiSubSeedSlotStatus::Compromised);
        assert!(matches!(
            primary
                .set_sub_seed_status(2, FfiSubSeedSlotStatus::Retired, None)
                .await,
            Err(FfiWalletError::InvalidArgument { .. })
        ));
        assert!(matches!(
            primary
                .set_sub_seed_status(2, FfiSubSeedSlotStatus::Active, None)
                .await,
            Err(FfiWalletError::InvalidArgument { .. })
        ));
        assert!(matches!(
            primary.derive_sub_seed_token(2).await,
            Err(FfiWalletError::InvalidArgument { .. })
        ));

        let primary_pk = primary.sqisign_pubkey_hex();
        let primary_snap = primary.snapshot().await;
        assert!(!primary_snap.is_sub_seed);
        assert_eq!(primary_snap.subseed_index, None);

        // 3. Invalid sub-seed token leaves no directory behind.
        let invalid_dir = dir.path().join("invalid").to_string_lossy().to_string();
        assert!(wallet_from_sub_seed(
            invalid_dir.clone(),
            FfiNetwork::Devnet,
            phrase.clone(),
            None,
            None
        )
        .await
        .is_err());
        assert!(!std::path::Path::new(&invalid_dir).exists());

        // 4. Sub-seed wallet lifecycle: isolated pubkey, no mnemonic, refuses nested derivation.
        let sub_dir = dir.path().join("sub1").to_string_lossy().to_string();
        let sub = wallet_from_sub_seed(
            sub_dir.clone(),
            FfiNetwork::Devnet,
            token1.clone(),
            Some("sub-pass".into()),
            Some(500_000),
        )
        .await
        .expect("sub wallet");
        assert!(sub.is_sub_seed());
        assert_eq!(sub.subseed_index(), Some(1));
        assert!(!sub.is_subseed_allocation_confirmed().await);
        assert!(matches!(
            sub.confirm_next_subseed_index(1).await,
            Err(FfiWalletError::InvalidArgument { .. })
        ));
        assert_ne!(sub.sqisign_pubkey_hex(), primary_pk);
        assert_eq!(sub.mnemonic_opt().await, None);
        assert!(matches!(
            sub.mnemonic().await,
            Err(FfiWalletError::InvalidArgument { .. })
        ));
        assert!(matches!(
            sub.derive_sub_seed_token(1).await,
            Err(FfiWalletError::InvalidArgument { .. })
        ));
        assert!(matches!(
            sub.provision_next_sub_seed(None).await,
            Err(FfiWalletError::InvalidArgument { .. })
        ));
        let sub_snap = sub.snapshot().await;
        assert!(sub_snap.is_sub_seed);
        assert_eq!(sub_snap.subseed_index, Some(1));

        // Reopen preserves identity.
        let sub_pk = sub.sqisign_pubkey_hex();
        drop(sub);
        let reopened = open_wallet(sub_dir, FfiNetwork::Devnet, Some("sub-pass".into()))
            .await
            .expect("reopen sub wallet");
        assert!(reopened.is_sub_seed());
        assert_eq!(reopened.subseed_index(), Some(1));
        assert_eq!(reopened.sqisign_pubkey_hex(), sub_pk);
    }
}
