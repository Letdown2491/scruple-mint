//! `scruple-cash-ffi` — UniFFI bindings for SIP-0002 Scruple eCash multi-federation wallets
//! targeting Kotlin (Android & JVM).

pub mod error;
pub mod types;
pub mod wallet;

uniffi::setup_scaffolding!();

pub use error::{FfiResult, FfiUnlockRequiredReason, FfiWalletError};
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

    #[tokio::test]
    async fn sip_0002_prepared_receive_ffi_lifecycle_and_guards() {
        assert_eq!(max_prepared_receive_secrets(), 32);

        let dir = tempfile::tempdir().expect("tempdir");
        let prep_dir = dir.path().join("prepared").to_string_lossy().to_string();
        let receiver = open_prepared_receiver(
            prep_dir.clone(),
            FfiNetwork::Devnet,
            Some("prep-pass".into()),
        )
        .await
        .expect("open_prepared_receiver");
        assert_eq!(receiver.network(), FfiNetwork::Devnet);

        // Exclusive lock prevents second concurrent receiver in same dir.
        let busy = open_prepared_receiver(
            prep_dir.clone(),
            FfiNetwork::Devnet,
            Some("prep-pass".into()),
        )
        .await;
        assert!(matches!(busy, Err(FfiWalletError::WalletInUse { .. })));

        // P2PK locked token rejected with UnlockRequired(LockedToken) without network.
        let p2pk_tok = scruple_cash_core::TokenV1 {
            version: scruple_cash_core::TOKEN_VERSION_V1,
            suite_id: scruple_cash_core::SUITE_PQ_STARK_BLAKE3,
            fed_id: [0x44u8; 32],
            gateway_url: "https://mint.example.com".into(),
            memo: String::new(),
            notes: vec![scruple_cash_core::CompactNote {
                tree_id: 0,
                leaf_index: 0,
                amount: 10_000,
                secret: [0x55u8; 32],
                lock_desc: Some(
                    scruple_cash_core::LockDescriptor::P2pk(scruple_cash_core::P2pkLock {
                        receiver_pk: [0x11u8; scruple_cash_core::PK_LEN],
                        locktime: 0,
                        refund_pk: [0u8; scruple_cash_core::PK_LEN],
                    })
                    .to_bytes(),
                ),
            }],
        }
        .encode_string()
        .unwrap();
        let locked_err = receiver.receive(p2pk_tok).await.unwrap_err();
        assert!(matches!(
            locked_err,
            FfiWalletError::UnlockRequired {
                reason: FfiUnlockRequiredReason::LockedToken,
                ..
            }
        ));

        // Unknown federation bearer token rejected offline (C8).
        let bearer_tok = scruple_cash_core::TokenV1 {
            version: scruple_cash_core::TOKEN_VERSION_V1,
            suite_id: scruple_cash_core::SUITE_PQ_STARK_BLAKE3,
            fed_id: [0x77u8; 32],
            gateway_url: "http://127.0.0.1:9".into(),
            memo: String::new(),
            notes: vec![scruple_cash_core::CompactNote {
                tree_id: 0,
                leaf_index: 0,
                amount: 10_000,
                secret: [0x55u8; 32],
                lock_desc: None,
            }],
        }
        .encode_string()
        .unwrap();
        assert!(matches!(
            receiver.receive(bearer_tok).await,
            Err(FfiWalletError::UnknownFederation { .. })
        ));
        assert!(receiver.pending_receipts().await.unwrap().is_empty());

        // Wallet prepare_receive_secrets rejects 0, > 32, and unknown federation.
        let wallet_dir = dir.path().join("wallet").to_string_lossy().to_string();
        let created = create_wallet(wallet_dir, FfiNetwork::Devnet, None, None)
            .await
            .expect("create_wallet");
        let unknown_fed = "11".repeat(32);
        assert!(matches!(
            created
                .wallet
                .prepare_receive_secrets(unknown_fed.clone(), 0)
                .await,
            Err(FfiWalletError::InvalidArgument { .. })
        ));
        assert!(matches!(
            created
                .wallet
                .prepare_receive_secrets(unknown_fed.clone(), 33)
                .await,
            Err(FfiWalletError::InvalidArgument { .. })
        ));
        assert!(matches!(
            created.wallet.prepare_receive_secrets(unknown_fed, 4).await,
            Err(FfiWalletError::UnknownFederation { .. })
        ));

        // Redacted Debug on FfiPreparedReceiveBundle & FfiPreparedReceiveReceipt.
        let sample_bundle = FfiPreparedReceiveBundle {
            federation_id: "aa".repeat(32),
            tree_id: 0,
            secret_count: 1,
            bundle_json: "{\"secret\":\"super-secret-value\"}".into(),
        };
        assert!(!format!("{sample_bundle:?}").contains("super-secret-value"));
        assert!(format!("{sample_bundle:?}").contains("<redacted>"));
    }

    #[tokio::test]
    async fn ffi_prepared_receive_live_http_prepare_receive_import_e2e() {
        use scruple_cash_core::{
            derive_multisig_pubkey, parse_bech32m_for_network, CustodyMode, GuardianDescriptor,
            Network,
        };
        use scruple_mint_api::{
            build_router, serve_listener, ApiConfig, ApiState, RateLimitConfig,
        };
        use scruple_mint_fed::{
            FedStorage, FederationConfig, FederationEngine, GuardianBftKeypair, GuardianQuorum,
            MockScrupleL1Rpc, Output, ScrupleCashZkVerifier, VaultKeyManager, COLD_VAULT_ACCOUNT,
            HOT_POOL_ACCOUNT,
        };
        use std::net::SocketAddr;
        use std::sync::Arc;

        let rpc = MockScrupleL1Rpc::new(Network::Devnet);
        let cold_seed = [0x61u8; 64];
        let hot_seed = [0x71u8; 64];
        let signer = GuardianBftKeypair::from_seed(0, &[0x81u8; 32]);
        let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let guardian = GuardianDescriptor {
            guardian_id: 0,
            name: "g0".into(),
            url: base_url.clone(),
            mldsa65_pk: signer.public_key.to_vec(),
            cold_master_pk: derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0),
            hot_master_pk: derive_multisig_pubkey(&hot_seed, HOT_POOL_ACCOUNT, 0),
        };
        let mut cfg = FederationConfig::default_for_network(
            Network::Devnet,
            1,
            vec![guardian],
            1_800_000_000,
        );
        cfg.custody_mode = CustodyMode::SingleNodeDev;
        cfg.fees.swap_fee_grains = 1;
        cfg.fees.min_melt_fee_reserve_grains = 5_000;

        let quorum = GuardianQuorum::new(1, &cfg.guardians, vec![signer]).unwrap();
        let vault = VaultKeyManager::from_seeds_for_setup(
            Network::Devnet,
            1,
            &[cold_seed],
            vec![hot_seed],
            8,
        )
        .unwrap();
        let engine = Arc::new(
            FederationEngine::new(
                cfg,
                quorum,
                vault,
                FedStorage::in_memory().unwrap(),
                rpc.clone(),
                ScrupleCashZkVerifier,
            )
            .unwrap(),
        );
        let fed_id_hex = hex::encode(engine.federation_id());

        let api_state = ApiState::new(
            Arc::clone(&engine),
            ApiConfig {
                rate_limit: RateLimitConfig::permissive(),
                ..ApiConfig::default()
            },
        );
        let router = build_router(api_state);
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            let _ = serve_listener(listener, router, shutdown_rx).await;
        });

        let root = tempfile::tempdir().unwrap();
        let alice_dir = root.path().join("alice").to_string_lossy().to_string();
        let bob_dir = root.path().join("bob").to_string_lossy().to_string();
        let bob_prep_dir = root.path().join("bob_prep").to_string_lossy().to_string();

        let alice = create_wallet(alice_dir, FfiNetwork::Devnet, None, None)
            .await
            .unwrap()
            .wallet;
        alice
            .join_federation(vec![base_url.clone()], None)
            .await
            .unwrap();
        let q = alice.mint_quote(fed_id_hex.clone(), 100_000).await.unwrap();
        let (_, addr_hash) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
        rpc.credit_confirmed_outputs(vec![Output::new_v2(addr_hash, 100_000)]);
        rpc.mine_empty_blocks(8);
        engine.tick_l1_sync().unwrap();
        alice.mint(fed_id_hex.clone(), q.quote_id).await.unwrap();
        let sent = alice
            .send(fed_id_hex.clone(), 25_000, "ffi-prep".into())
            .await
            .unwrap();

        let bob = create_wallet(bob_dir, FfiNetwork::Devnet, None, None)
            .await
            .unwrap()
            .wallet;
        bob.join_federation(vec![base_url], None).await.unwrap();
        let bundle = bob
            .prepare_receive_secrets(fed_id_hex.clone(), 2)
            .await
            .unwrap();
        assert_eq!(bundle.secret_count, 2);

        let receiver = open_prepared_receiver(bob_prep_dir, FfiNetwork::Devnet, None)
            .await
            .unwrap();
        assert_eq!(receiver.store_bundle(bundle.bundle_json).await.unwrap(), 2);
        assert_eq!(
            receiver
                .available_secret_count(fed_id_hex.clone(), None)
                .await
                .unwrap(),
            2
        );

        let receipt = receiver.receive(sent.token).await.unwrap();
        assert_eq!(receipt.note.amount_grains, 24_999);
        assert_eq!(receipt.counter, 0);
        assert_eq!(
            receiver
                .available_secret_count(fed_id_hex.clone(), None)
                .await
                .unwrap(),
            1
        );
        assert_eq!(receiver.pending_receipts().await.unwrap().len(), 1);
        let recovered = receiver.recover_pending().await.unwrap();
        assert!(recovered.recovered_receipts.is_empty());
        assert!(recovered.errors.is_empty());

        let imported = bob
            .import_prepared_receive(receipt.receipt_json.clone())
            .await
            .unwrap();
        assert!(imported.inserted);
        assert_eq!(imported.note.amount_grains, 24_999);
        let reimported = bob
            .import_prepared_receives(vec![receipt.receipt_json])
            .await
            .unwrap();
        assert_eq!(reimported.len(), 1);
        assert!(!reimported[0].inserted);
        assert_eq!(
            bob.balance_for_federation(fed_id_hex).await.unwrap(),
            24_999
        );
        assert_eq!(
            receiver
                .acknowledge_imported(vec![receipt.id])
                .await
                .unwrap(),
            1
        );
        assert!(receiver.pending_receipts().await.unwrap().is_empty());

        let _ = shutdown_tx.send(true);
    }
}
