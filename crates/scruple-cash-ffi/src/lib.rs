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

        // Offline HTLC digest helper
        let preimage_hex = "11".repeat(32);
        let digest = compute_htlc_digest_hex(preimage_hex).expect("htlc digest");
        assert_eq!(digest.len(), 64);

        // Offline token inspection rejects garbage
        assert!(inspect_token("not-a-token".into()).is_err());
    }
}
