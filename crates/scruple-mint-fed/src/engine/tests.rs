use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use scruple_cash_core::{
    compute_commitment, compute_htlc_digest, compute_htlc_sha256_digest, compute_melt_bind_digest,
    compute_melt_bind_digest_with_refund, compute_mint_claim_digest, compute_note_id,
    compute_spend_digest, compute_swap_bind_digest, decrypt_recovery_hint, derive_multisig_keypair,
    derive_multisig_pubkey, encrypt_recovery_hint, format_address_bech32m,
    generate_keypair_from_seed, parse_bech32m_for_network, sign_message, verify_merkle_path,
    HtlcLock, HtlcSha256Lock, HtlcWitness, LockAuthorization, LockDescriptor, LockWitness,
    MeltQuoteRequest, MeltRequest, MintOutputSpec, MintQuoteRequest, MintRequest, MintResponse,
    Note, NullifierState, SwapRequest, SwapResponse, ADDR_VERSION_SQISIGN_L1, BEARER_LOCK_HASH,
    LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256, LOCK_TAG_P2PK, PK_LEN, TREE_DEPTH,
};

use super::l1_sync::split_deposit_amount;
use super::*;
use crate::bft::{GuardianBftKeypair, SwapMeltStatement, TestDigestStarkVerifier};
use crate::distributed::{
    BftAction, BftActionOutcome, BftLogEntry, CommitQc, CommitVote, DepositObservation,
    FastConfReorgObservation, GovernanceActionKind, GovernanceCert, PreCommitQc, PreCommitVote,
    PrepareQc, PrepareVote, TxConfirmObservation, ViewChangeMsg,
};
use crate::l1_tx::{Output, PartialInput, PartialTx, Transaction, Utxo};
use crate::rpc_client::MockScrupleL1Rpc;
use crate::storage::StoredSwapIdempotency;
use crate::vault::COLD_VAULT_ACCOUNT;

struct TestFedFixture<V: StarkVerifier> {
    engine: FederationEngine<MockScrupleL1Rpc, V>,
    rpc: MockScrupleL1Rpc,
    cold_seeds: Vec<[u8; 64]>,
}

fn build_fixture<V: StarkVerifier>(
    network: Network,
    threshold: u8,
    n: u8,
    storage: FedStorage,
    verifier: V,
    customize: impl FnOnce(&mut FederationConfig),
) -> TestFedFixture<V> {
    let mut bft_signers = Vec::new();
    let mut descs = Vec::new();
    let mut cold_seeds = Vec::new();
    let mut hot_seeds = Vec::new();

    for i in 0..n {
        let bft_kp = GuardianBftKeypair::from_seed(i, &[i + 10; 32]);
        let cold_seed = [i + 50; 64];
        let hot_seed = [i + 100; 64];
        let cold_pk0 = derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0);
        let hot_pk0 = derive_multisig_pubkey(&hot_seed, crate::vault::HOT_POOL_ACCOUNT, 0);
        descs.push(GuardianDescriptor {
            guardian_id: i,
            name: format!("g{i}"),
            url: format!("https://g{i}.{}.scruple.test", network.as_str()),
            mldsa65_pk: bft_kp.public_key.to_vec(),
            cold_master_pk: cold_pk0,
            hot_master_pk: hot_pk0,
        });
        bft_signers.push(bft_kp);
        cold_seeds.push(cold_seed);
        hot_seeds.push(hot_seed);
    }

    let mut cfg =
        FederationConfig::default_for_network(network, threshold, descs.clone(), 1_800_000_000);
    customize(&mut cfg);
    let quorum = GuardianQuorum::new(threshold, &descs, bft_signers).unwrap();
    let vault_keys =
        VaultKeyManager::from_seeds_for_setup(network, threshold, &cold_seeds, hot_seeds, 4)
            .unwrap();
    let rpc = MockScrupleL1Rpc::new(network);
    let engine =
        FederationEngine::new(cfg, quorum, vault_keys, storage, rpc.clone(), verifier).unwrap();
    TestFedFixture {
        engine,
        rpc,
        cold_seeds,
    }
}

fn test_claim_kp() -> &'static ([u8; PK_LEN], Vec<u8>) {
    static KP: OnceLock<([u8; PK_LEN], Vec<u8>)> = OnceLock::new();
    KP.get_or_init(|| {
        let (pk, sk) = generate_keypair_from_seed([0x5Cu8; 32]);
        (pk, sk.to_vec())
    })
}

fn test_mq_req(amount_grains: u64) -> MintQuoteRequest {
    MintQuoteRequest {
        amount_grains,
        claim_pubkey: test_claim_kp().0,
    }
}

fn signed_mint_req(
    fed_id: &Hash32,
    quote_id: String,
    tree_id: u32,
    credited_grains: u64,
    outputs: Vec<MintOutputSpec>,
) -> MintRequest {
    let digest = compute_mint_claim_digest(fed_id, &quote_id, tree_id, credited_grains, &outputs);
    let sig = sign_message(&test_claim_kp().1, &digest).unwrap();
    MintRequest {
        quote_id,
        tree_id,
        outputs,
        claim_sig: Some(sig),
    }
}

fn fund_and_mint_note<V: StarkVerifier>(
    fx: &TestFedFixture<V>,
    amount: u64,
    secret: Hash32,
    lock_hash: Hash32,
    with_hint: bool,
) -> (Note, u32, MintResponse) {
    let q = fx.engine.create_mint_quote(test_mq_req(amount)).unwrap();
    let (ver, hash) = parse_bech32m_for_network(&q.address, fx.engine.network()).unwrap();
    fx.rpc
        .credit_confirmed_outputs(vec![Output::new(ver, hash, amount)]);
    let confs = fx.engine.info().unwrap().l1_policy.standard_confirmations;
    fx.rpc.mine_empty_blocks(confs);
    fx.engine.tick_l1_sync().unwrap();

    let tree_id = fx.engine.info().unwrap().trees.active_tree_id;
    let note = Note::new(
        fx.engine.federation_id(),
        tree_id,
        amount,
        lock_hash,
        secret,
    )
    .unwrap();
    let hint = if with_hint {
        Some(encrypt_recovery_hint(&secret, amount, &lock_hash).unwrap())
    } else {
        None
    };
    let resp = fx
        .engine
        .mint(signed_mint_req(
            &fx.engine.federation_id(),
            q.quote_id,
            tree_id,
            amount,
            vec![MintOutputSpec {
                amount,
                lock_hash,
                note_id: note.note_id(),
                recovery_hint: hint,
            }],
        ))
        .unwrap();
    (note, resp.leaf_indices[0], resp)
}

#[test]
fn full_mint_swap_restore_idempotency_cross_tree_and_sunset_pruning() {
    let fx = build_fixture(
        Network::Testnet,
        3,
        4,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |_| {},
    );
    let info = fx.engine.info().unwrap();
    assert_eq!(info.network, Network::Testnet);
    assert_eq!(info.custody.threshold, 3);
    assert_eq!(info.custody.guardians_total, 4);
    assert!(info.custody.cold_vault_addrs[0].starts_with("txsl1z"));
    assert!(info.custody.hot_pool_addrs[0].starts_with("txsl1z"));

    // 1. Mint note with recovery hint & verify ML-DSA-65 attestation + subtree sync + restore.
    let secret1 = [0x11u8; 32];
    let (note1, idx1, mint_resp) =
        fund_and_mint_note(&fx, 100_000, secret1, BEARER_LOCK_HASH, true);
    assert_eq!(idx1, 0);
    assert_eq!(mint_resp.guardian_sigs.len(), 3);

    // Verify ML-DSA-65 quorum attestation on merkle_root & merkle_path & 1,024-leaf subtree.
    let root_resp = fx.engine.merkle_root(0).unwrap();
    let att = EpochAttestation {
        federation_id: fx.engine.federation_id(),
        epoch_id: root_resp.epoch_id,
        epoch_timestamp: root_resp.epoch_timestamp,
        tree_id: 0,
        leaf_count: root_resp.leaf_count,
        anchor_root: root_resp.anchor_root,
    };
    fx.engine
        .quorum()
        .verify_epoch_attestation(&att, &root_resp.guardian_sigs)
        .unwrap();

    let path_resp = fx.engine.merkle_path(0, idx1).unwrap();
    let path_arr: [Hash32; TREE_DEPTH] = path_resp.siblings.try_into().unwrap();
    assert!(verify_merkle_path(
        &note1.commitment().unwrap(),
        idx1,
        &path_arr,
        &root_resp.anchor_root
    ));

    let sub = fx.engine.merkle_subtree(0, 0).unwrap();
    assert_eq!(sub.leaves.len(), 1024);
    assert_eq!(sub.upper_siblings.len(), TREE_DEPTH - 10);

    // Mint idempotency: identical retry returns cached response; conflicting outputs -> 409.
    let hint1 = encrypt_recovery_hint(&secret1, 100_000, &BEARER_LOCK_HASH).unwrap();
    let mint_retry = fx
        .engine
        .mint(signed_mint_req(
            &fx.engine.federation_id(),
            mint_resp.quote_id.clone(),
            0,
            100_000,
            vec![MintOutputSpec {
                amount: 100_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: note1.note_id(),
                recovery_hint: Some(hint1.clone()),
            }],
        ))
        .unwrap();
    assert_eq!(mint_retry, mint_resp);

    let mint_conflict = fx.engine.mint(signed_mint_req(
        &fx.engine.federation_id(),
        mint_resp.quote_id,
        0,
        100_000,
        vec![MintOutputSpec {
            amount: 100_000,
            lock_hash: BEARER_LOCK_HASH,
            note_id: [0xEEu8; 32],
            recovery_hint: None,
        }],
    ));
    assert!(matches!(mint_conflict, Err(FedError::Conflict(_))));

    // Restore recovery hint.
    let restored = fx
        .engine
        .restore(RestoreRequest {
            hint_tags: vec![hint1.tag, [0x99u8; 16]],
        })
        .unwrap();
    assert_eq!(restored.hints.len(), 1);
    let dec_pt = decrypt_recovery_hint(&secret1, &restored.hints[0].ciphertext).unwrap();
    assert_eq!(dec_pt.amount, 100_000);

    // 2. Rotate tree 0 -> RETIRED, open tree 1 -> ACTIVE, then execute a cross-tree swap!
    assert_eq!(fx.engine.maybe_rotate_active_tree(true).unwrap(), Some(1));
    assert_eq!(fx.engine.info().unwrap().trees.active_tree_id, 1);
    assert_eq!(fx.engine.info().unwrap().trees.retired_trees.len(), 1);

    let secret2 = [0x22u8; 32];
    let note2 = Note::new_bearer(fx.engine.federation_id(), 1, 99_999, secret2).unwrap();
    let hint2 = encrypt_recovery_hint(&secret2, 99_999, &BEARER_LOCK_HASH).unwrap();
    let nf1 = note1.nullifier().unwrap();
    let cm2 = note2.commitment().unwrap();
    let bind_digest = compute_swap_bind_digest("req_swap_cross_1", std::slice::from_ref(&hint2));
    let stmt = SwapMeltStatement {
        federation_id: fx.engine.federation_id(),
        in_tree_id: 0,
        out_tree_id: 1,
        anchor_root: root_resp.anchor_root,
        nullifiers: vec![nf1],
        out_commitments: vec![cm2],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 0,
        fee: 1,
        bind_digest,
    };
    let proof_b64 = BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt));

    // Tampered bind_digest must fail.
    let mut bad_req = SwapRequest {
        request_id: "req_swap_cross_1".into(),
        in_tree_id: 0,
        out_tree_id: 1,
        anchor_root: root_resp.anchor_root,
        nullifiers: vec![nf1],
        out_commitments: vec![cm2],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        fee: 1,
        bind_digest: [0xFF; 32],
        stark_proof_b64: proof_b64.clone(),
        lock_witnesses: vec![],
        recovery_hints: vec![hint2.clone()],
    };
    assert!(fx.engine.swap(bad_req.clone()).is_err());

    // Valid cross-tree swap succeeds!
    bad_req.bind_digest = bind_digest;
    let swap_resp = fx.engine.swap(bad_req.clone()).unwrap();
    assert_eq!(swap_resp.out_tree_id, 1);
    assert_eq!(swap_resp.leaf_indices, vec![0]);

    // Idempotent retry by request_id AND by nullifiers[0] returns exact cached SwapResponse!
    let swap_retry = fx.engine.swap(bad_req.clone()).unwrap();
    assert_eq!(swap_retry, swap_resp);

    // Conflicting retry with same nullifier[0] -> 409 Conflict.
    let mut conflict_req = bad_req;
    conflict_req.out_commitments = vec![[0x77; 32]];
    assert!(matches!(
        fx.engine.swap(conflict_req),
        Err(FedError::Conflict(_))
    ));

    // Check nullifier state in tree 0 -> SPENT.
    let cs = fx
        .engine
        .check_state(CheckStateRequest {
            tree_id: 0,
            nullifiers: vec![nf1, [0xAA; 32]],
        })
        .unwrap();
    assert_eq!(
        cs.states,
        vec![NullifierState::Spent, NullifierState::Unspent]
    );

    // 3. Sunset pruning of retired tree 0!
    assert!(fx.engine.prune_sunset_tree(0).is_err()); // Before sunset -> rejected!
    let sunset = fx.engine.info().unwrap().trees.retired_trees[0].sunset_unix;
    fx.engine.set_consensus_timestamp_for_test(sunset).unwrap();
    let snap = fx.engine.prune_sunset_tree(0).unwrap();
    assert_eq!(snap.tree_id, 0);
    assert_eq!(snap.pruned_spent_nullifiers, 1);
    assert_eq!(snap.pruned_recovery_hints, 1);
    assert!(matches!(
        fx.engine.merkle_root(0),
        Err(FedError::PrunedTree(0))
    ));
    let cs_pruned = fx
        .engine
        .check_state(CheckStateRequest {
            tree_id: 0,
            nullifiers: vec![nf1],
        })
        .unwrap();
    assert_eq!(cs_pruned.states, vec![NullifierState::Pruned]);
}

#[test]
fn late_deposit_automatically_reopens_expired_quote_within_30_days() {
    let fx = build_fixture(
        Network::Testnet,
        3,
        4,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |_| {},
    );
    let q = fx.engine.create_mint_quote(test_mq_req(250_000)).unwrap();
    // Advance past expiry_unix -> EXPIRED.
    fx.engine
        .set_consensus_timestamp_for_test(q.expiry_unix + 60)
        .unwrap();
    let rep1 = fx.engine.tick_l1_sync().unwrap();
    assert_eq!(rep1.deposits_expired, 1);
    assert_eq!(
        fx.engine.get_mint_quote(&q.quote_id).unwrap().state,
        MintQuoteState::Expired
    );

    // 15 days later (still within 30-day monitor_until_unix!), L1 payment arrives & confirms!
    fx.engine
        .set_consensus_timestamp_for_test(q.expiry_unix + 15 * 86_400)
        .unwrap();
    let (ver, hash) = parse_bech32m_for_network(&q.address, Network::Testnet).unwrap();
    fx.rpc
        .credit_confirmed_outputs(vec![Output::new(ver, hash, 240_000)]);
    fx.rpc.mine_empty_blocks(6);
    let rep2 = fx.engine.tick_l1_sync().unwrap();
    assert_eq!(rep2.late_deposits_reopened, 1);

    let updated = fx.engine.get_mint_quote(&q.quote_id).unwrap();
    assert_eq!(updated.state, MintQuoteState::Paid);
    assert_eq!(updated.credited_grains, 240_000);

    // User can now mint the credited late deposit with zero fund loss!
    let resp = fx
        .engine
        .mint(signed_mint_req(
            &fx.engine.federation_id(),
            q.quote_id,
            0,
            240_000,
            vec![MintOutputSpec {
                amount: 240_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: compute_note_id(&[0x44; 32]),
                recovery_hint: None,
            }],
        ))
        .unwrap();
    assert_eq!(resp.leaf_indices, vec![0]);
}

#[test]
fn confirmation_gated_melt_reorg_retry_rbf_bump_and_confirm() {
    let fx = build_fixture(
        Network::Testnet,
        3,
        4,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            cfg.rbf_retry_interval_secs = 300;
            cfg.rbf_fee_step_grains = 2_000;
        },
    );

    // Deposit 500_000 grains (routes into Hot Pool since Hot Pool < cap) & mint note.
    let secret_in = [0x31u8; 32];
    let (note_in, _idx, mint_resp) =
        fund_and_mint_note(&fx, 500_000, secret_in, BEARER_LOCK_HASH, false);
    let nf_in = note_in.nullifier().unwrap();

    // Cross-network melt address (Mainnet xsl1p... on Testnet) MUST be rejected!
    let mainnet_addr =
        format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &[0x88; 32]);
    assert!(fx
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: mainnet_addr,
            amount_grains: 100_000,
            speed: MeltSpeed::Batched,
        })
        .is_err());

    // Valid Testnet melt quote for 100_000 grains + 5_000 fee_reserve = 105_000 melt_amount.
    let rx_hash = [0x88u8; 32];
    let rx_addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let mq = fx
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: rx_addr,
            amount_grains: 100_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();

    let secret_change = [0x32u8; 32];
    let change_note =
        Note::new_bearer(fx.engine.federation_id(), 0, 395_000, secret_change).unwrap();
    let cm_change = change_note.commitment().unwrap();
    let bind_digest = compute_melt_bind_digest(
        "req_melt_1",
        &mq.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        mq.amount_grains,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let stmt = SwapMeltStatement {
        federation_id: fx.engine.federation_id(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf_in],
        out_commitments: vec![cm_change],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: mq.amount_grains + mq.fee_reserve_grains,
        fee: 0,
        bind_digest,
    };
    let proof_b64 = BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt));
    let melt_req = MeltRequest {
        request_id: "req_melt_1".into(),
        quote_id: mq.quote_id.clone(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf_in],
        out_commitments: vec![cm_change],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        fee: 0,
        bind_digest,
        stark_proof_b64: proof_b64,
        lock_witnesses: vec![],
        refund_note_id: None,
        refund_lock_hash: None,
        refund_recovery_hint: None,
        recovery_hints: vec![],
    };

    // 1. Submit melt -> PENDING, nullifier strictly PENDING, change NOT appended yet!
    let mresp = fx.engine.melt(melt_req.clone()).unwrap();
    assert_eq!(mresp.state, MeltState::Pending);
    assert_eq!(
        fx.engine
            .check_state(CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf_in],
            })
            .unwrap()
            .states,
        vec![NullifierState::Pending]
    );
    assert_eq!(fx.engine.merkle_root(0).unwrap().leaf_count, 1);

    // 2. tick_melt_batch broadcasts TxAuth::Multisig -> BROADCAST, nullifier STILL PENDING!
    let brep = fx.engine.tick_melt_batch().unwrap();
    assert_eq!(brep.melts_broadcast, 1);
    let orig_txid = brep.l1_txid.unwrap();
    assert_eq!(
        fx.engine.get_melt_quote(&mq.quote_id).unwrap().state,
        MeltState::Broadcast
    );
    assert_eq!(
        fx.engine
            .check_state(CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf_in],
            })
            .unwrap()
            .states,
        vec![NullifierState::Pending]
    );

    // 3. Mine 3 blocks (< 6 standard confs): nullifier STILL PENDING!
    fx.rpc.mine_mempool_block();
    fx.rpc.mine_empty_blocks(2);
    fx.engine.tick_l1_sync().unwrap();
    assert_eq!(
        fx.engine
            .get_melt_quote(&mq.quote_id)
            .unwrap()
            .confirmations,
        3
    );
    assert_eq!(
        fx.engine
            .check_state(CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf_in],
            })
            .unwrap()
            .states,
        vec![NullifierState::Pending]
    );

    // 4. L1 reorg rolls back those 3 blocks! tick_l1_sync deterministically re-broadcasts tx!
    fx.rpc.simulate_reorg(3, 1);
    let reorg_rep = fx.engine.tick_l1_sync().unwrap();
    assert_eq!(reorg_rep.batches_retried, 1);
    assert!(fx.rpc.get_tx(&orig_txid).unwrap().is_some());

    // 5. Stall in mempool past rbf_retry_interval_secs -> FSS-RBF bump_tx replaces tx!
    let cur_ts = fx.engine.info().unwrap().epoch_timestamp;
    fx.engine
        .set_consensus_timestamp_for_test(cur_ts + 400)
        .unwrap();
    let rbf_rep = fx.engine.tick_l1_sync().unwrap();
    assert_eq!(rbf_rep.batches_rbf_bumped, 1);
    let bumped_txid = fx
        .engine
        .get_melt_quote(&mq.quote_id)
        .unwrap()
        .l1_txid
        .unwrap();
    assert_ne!(bumped_txid, orig_txid);

    // 6. Mine bumped tx + 5 more blocks (6 confirmations) -> CONFIRMED + SPENT + change appended!
    fx.rpc.mine_mempool_block();
    fx.rpc.mine_empty_blocks(5);
    let conf_rep = fx.engine.tick_l1_sync().unwrap();
    assert_eq!(conf_rep.batches_confirmed, 1);

    let final_q = fx.engine.get_melt_quote(&mq.quote_id).unwrap();
    assert_eq!(final_q.state, MeltState::Confirmed);
    assert_eq!(final_q.confirmations, 6);
    assert_eq!(final_q.change_leaf_indices, vec![1]);
    assert_eq!(fx.engine.merkle_root(0).unwrap().leaf_count, 2);
    assert_eq!(
        fx.engine
            .check_state(CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf_in],
            })
            .unwrap()
            .states,
        vec![NullifierState::Spent]
    );

    // Idempotent retry of melt() returns live CONFIRMED state + change_leaf_indices!
    let retry_resp = fx.engine.melt(melt_req).unwrap();
    assert_eq!(retry_resp.state, MeltState::Confirmed);
    assert_eq!(retry_resp.change_leaf_indices, vec![1]);
}

#[test]
fn timed_out_melt_anti_zombie_sweep_and_zero_change_refund_both_paths() {
    let fx = build_fixture(
        Network::Devnet,
        1,
        1,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            cfg.l1_policy.melt_timeout_secs = 600;
        },
    );
    // Seed a small operator L1 fee-reserve UTXO in the Hot Pool (no eCash liabilities minted)
    // so anti-zombie sweep miner fees are absorbed by federation equity, keeping user reserves 100% backed.
    let hot0_addr = fx.engine.info().unwrap().custody.hot_pool_addrs[0].clone();
    let (hot0_ver, hot0_hash) = parse_bech32m_for_network(&hot0_addr, Network::Devnet).unwrap();
    fx.rpc
        .credit_confirmed_outputs(vec![Output::new(hot0_ver, hot0_hash, 50_000)]);
    fx.rpc.mine_empty_blocks(2);
    fx.engine.tick_l1_sync().unwrap();

    // --- Path A: Clean Un-spend with change == 0 (k_out == 0) ---
    let secret_a = [0xA1u8; 32];
    let (note_a, _, mint_a) = fund_and_mint_note(&fx, 105_000, secret_a, BEARER_LOCK_HASH, false);
    let nf_a = note_a.nullifier().unwrap();

    let rx_hash = [0x91u8; 32];
    let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let mq_a = fx
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: rx_addr.clone(),
            amount_grains: 100_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let bd_a = compute_melt_bind_digest(
        "req_zero_change_a",
        &mq_a.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        100_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let stmt_a = SwapMeltStatement {
        federation_id: fx.engine.federation_id(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_a.new_root,
        nullifiers: vec![nf_a],
        out_commitments: vec![], // change == 0!
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 105_000,
        fee: 0,
        bind_digest: bd_a,
    };
    fx.engine
        .melt(MeltRequest {
            request_id: "req_zero_change_a".into(),
            quote_id: mq_a.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_a.new_root,
            nullifiers: vec![nf_a],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bd_a,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt_a)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .unwrap();

    let brep_a = fx.engine.tick_melt_batch().unwrap();
    let txid_a = brep_a.l1_txid.unwrap();
    // Evict melt tx from mempool & exceed melt_timeout_secs!
    assert!(fx.rpc.evict_from_mempool(&txid_a));
    let now = fx.engine.info().unwrap().epoch_timestamp;
    fx.engine
        .set_consensus_timestamp_for_test(now + 700)
        .unwrap();

    // First sync triggers mandatory anti-zombie self-spend (NOT refunded yet!).
    let inv_rep = fx.engine.tick_l1_sync().unwrap();
    assert_eq!(inv_rep.batches_invalidating, 1);
    assert_eq!(inv_rep.batches_refunded, 0);
    assert_eq!(
        fx.engine.get_melt_quote(&mq_a.quote_id).unwrap().state,
        MeltState::Broadcast
    );

    // Mine anti-zombie self-spend to standard_confirmations (Devnet = 2 blocks) -> REFUNDED!
    fx.rpc.mine_mempool_block();
    fx.rpc.mine_empty_blocks(1);
    let ref_rep = fx.engine.tick_l1_sync().unwrap();
    assert_eq!(ref_rep.batches_refunded, 1);
    assert_eq!(
        fx.engine.get_melt_quote(&mq_a.quote_id).unwrap().state,
        MeltState::Refunded
    );
    // Nullifier cleanly released back to UNSPENT!
    assert_eq!(
        fx.engine
            .check_state(CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf_a],
            })
            .unwrap()
            .states,
        vec![NullifierState::Unspent]
    );

    // --- Path B: BFT Refund-Note Mint with change == 0 and committed refund_note_id ---
    let secret_b = [0xB2u8; 32];
    let refund_secret = [0xB3u8; 32];
    let refund_note_id = compute_note_id(&refund_secret);
    let (note_b, _, mint_b) = fund_and_mint_note(&fx, 105_000, secret_b, BEARER_LOCK_HASH, false);
    let nf_b = note_b.nullifier().unwrap();
    let mq_b = fx
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: rx_addr,
            amount_grains: 100_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let refund_hint_b = encrypt_recovery_hint(&refund_secret, 105_000, &BEARER_LOCK_HASH).unwrap();
    let bd_b = compute_melt_bind_digest_with_refund(
        "req_zero_change_b",
        &mq_b.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        100_000,
        &refund_note_id,
        &BEARER_LOCK_HASH,
        &[],
        Some(&refund_hint_b),
    );
    let stmt_b = SwapMeltStatement {
        federation_id: fx.engine.federation_id(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_b.new_root,
        nullifiers: vec![nf_b],
        out_commitments: vec![],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 105_000,
        fee: 0,
        bind_digest: bd_b,
    };
    fx.engine
        .melt(MeltRequest {
            request_id: "req_zero_change_b".into(),
            quote_id: mq_b.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_b.new_root,
            nullifiers: vec![nf_b],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bd_b,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt_b)),
            lock_witnesses: vec![],
            refund_note_id: Some(refund_note_id),
            refund_lock_hash: Some(BEARER_LOCK_HASH),
            refund_recovery_hint: Some(refund_hint_b.clone()),
            recovery_hints: vec![],
        })
        .unwrap();

    let brep_b = fx.engine.tick_melt_batch().unwrap();
    assert!(fx.rpc.evict_from_mempool(&brep_b.l1_txid.unwrap()));
    let now2 = fx.engine.info().unwrap().epoch_timestamp;
    fx.engine
        .set_consensus_timestamp_for_test(now2 + 700)
        .unwrap();
    fx.engine.tick_l1_sync().unwrap();
    fx.rpc.mine_mempool_block();
    fx.rpc.mine_empty_blocks(1);
    fx.engine.tick_l1_sync().unwrap();

    let q_b = fx.engine.get_melt_quote(&mq_b.quote_id).unwrap();
    assert_eq!(q_b.state, MeltState::Refunded);
    let refund_leaf_idx = q_b.refund_leaf_index.expect("Path B mints refund note");
    assert_eq!(
        fx.engine
            .check_state(CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf_b],
            })
            .unwrap()
            .states,
        vec![NullifierState::Spent]
    );
    // Verify minted refund note authenticates cleanly in the Merkle tree!
    let expected_refund_cm = compute_commitment(
        &fx.engine.federation_id(),
        0,
        105_000,
        &BEARER_LOCK_HASH,
        &refund_note_id,
    )
    .unwrap();
    let path = fx.engine.merkle_path(0, refund_leaf_idx).unwrap();
    let arr: [Hash32; TREE_DEPTH] = path.siblings.try_into().unwrap();
    assert!(verify_merkle_path(
        &expected_refund_cm,
        refund_leaf_idx,
        &arr,
        &path.anchor_root
    ));
    // C2: verify Path B refund note's recovery hint was persisted in RECOVERY_HINTS_TABLE
    // keyed to `(0, refund_leaf_idx)` and is recoverable via `/v1/restore`!
    let restored = fx
        .engine
        .restore(RestoreRequest {
            hint_tags: vec![refund_hint_b.tag],
        })
        .unwrap();
    assert_eq!(restored.hints.len(), 1);
    assert_eq!(restored.hints[0].tree_id, 0);
    assert_eq!(restored.hints[0].leaf_index, refund_leaf_idx);
    let dec = decrypt_recovery_hint(&refund_secret, &restored.hints[0].ciphertext).unwrap();
    assert_eq!(dec.amount, 105_000);
    assert_eq!(dec.lock_hash, BEARER_LOCK_HASH);
}

#[test]
fn direct_to_cold_deposit_routing_awaiting_refill_and_airgap_qr_refill() {
    let fx = build_fixture(
        Network::Mainnet,
        3,
        4,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            // Set hot_pool_cap_grains low so a 1_000_000 deposit routes DIRECTLY to Cold Vault!
            cfg.hot_signer_policy.hot_pool_cap_grains = 200_000;
        },
    );
    // Seed a small operator L1 fee-reserve UTXO in the Cold Vault (no eCash liabilities minted)
    // so Cold -> Hot refill miner fees are covered by federation equity without creating a reserve deficit.
    let cold0_addr = fx.engine.info().unwrap().custody.cold_vault_addrs[0].clone();
    let (cold0_ver, cold0_hash) = parse_bech32m_for_network(&cold0_addr, Network::Mainnet).unwrap();
    fx.rpc
        .credit_confirmed_outputs(vec![Output::new(cold0_ver, cold0_hash, 20_000)]);
    fx.rpc.mine_empty_blocks(6);
    fx.engine.tick_l1_sync().unwrap();

    let secret = [0xC1u8; 32];
    let (note, _, mint_resp) = fund_and_mint_note(&fx, 1_000_000, secret, BEARER_LOCK_HASH, false);
    let solv = fx.engine.solvency_snapshot().unwrap();
    assert_eq!(solv.confirmed_cold_utxos_grains, 1_020_000);
    assert_eq!(solv.confirmed_hot_utxos_grains, 0);
    assert!(solv.is_solvent);

    // User requests melt of 100_000 grains while Hot Pool is empty -> AWAITING_REFILL!
    let rx_hash = [0x77; 32];
    let rx_addr = format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let mq = fx
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: rx_addr,
            amount_grains: 100_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let nf = note.nullifier().unwrap();
    let cm_chg = Note::new_bearer(fx.engine.federation_id(), 0, 895_000, [0xC2; 32])
        .unwrap()
        .commitment()
        .unwrap();
    let bd = compute_melt_bind_digest(
        "req_refill_melt",
        &mq.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        100_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let stmt = SwapMeltStatement {
        federation_id: fx.engine.federation_id(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf],
        out_commitments: vec![cm_chg],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 105_000,
        fee: 0,
        bind_digest: bd,
    };
    let mresp = fx
        .engine
        .melt(MeltRequest {
            request_id: "req_refill_melt".into(),
            quote_id: mq.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bd,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .unwrap();
    assert_eq!(mresp.state, MeltState::AwaitingRefill);

    // Air-gapped Cold -> Hot refill via xslms1:p: QR workflow!
    let refill = fx.engine.export_cold_refill(180_000).unwrap();
    assert!(refill.xslms_qr.starts_with("xslms1:p:"));
    let (net, mut ptx) = PartialTx::from_xslms_qr(&refill.xslms_qr).unwrap();
    assert_eq!(net, Network::Mainnet);

    // Offline guardians (3-of-4) cosign spent Cold Vault indices with Cold seeds.
    for seed in fx.cold_seeds.iter().take(3) {
        for idx in [0u32, 1u32] {
            let (pk, sk) = derive_multisig_keypair(seed, COLD_VAULT_ACCOUNT, idx);
            ptx.add_partial_sig(&pk, &sk).unwrap();
        }
    }
    let refill_tx = ptx.finalize().unwrap();
    fx.rpc.submit_tx(&refill_tx, false).unwrap();
    fx.rpc.mine_mempool_block();
    fx.rpc.mine_empty_blocks(5);
    fx.engine.tick_l1_sync().unwrap();

    // Now tick_melt_batch broadcasts the previously AWAITING_REFILL melt!
    let brep = fx.engine.tick_melt_batch().unwrap();
    assert_eq!(brep.melts_broadcast, 1);
    assert_eq!(
        fx.engine.get_melt_quote(&mq.quote_id).unwrap().state,
        MeltState::Broadcast
    );
}

#[test]
fn htlc_locktime_evaluated_strictly_against_bft_consensus_clock_and_persists_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("fed.redb");

    let fx = build_fixture(
        Network::Testnet,
        3,
        4,
        FedStorage::open(&db_path).unwrap(),
        TestDigestStarkVerifier,
        |_| {},
    );
    let (rx_pk, _rx_sk) = generate_keypair_from_seed([0xD1; 32]);
    let (rf_pk, rf_sk) = generate_keypair_from_seed([0xD2; 32]);
    let locktime = 1_800_000_500u64;
    let htlc = HtlcLock {
        htlc_digest: compute_htlc_digest(&[0x55; 32]),
        receiver_pk: rx_pk,
        locktime,
        refund_pk: rf_pk,
    };
    let lock_hash = htlc.lock_hash();

    let (note, _, mint_resp) = fund_and_mint_note(&fx, 50_000, [0xD3; 32], lock_hash, false);
    let nf = note.nullifier().unwrap();
    let cm_out = Note::new_bearer(fx.engine.federation_id(), 0, 49_999, [0xD4; 32])
        .unwrap()
        .commitment()
        .unwrap();
    let bd = compute_swap_bind_digest("req_htlc_refund", &[]);
    let spend_digest = compute_spend_digest(
        &fx.engine.federation_id(),
        0,
        0,
        &[nf],
        &[cm_out],
        0,
        1,
        &bd,
    )
    .unwrap();
    let rf_sig = sign_message(&rf_sk, &spend_digest).unwrap();
    let stmt = SwapMeltStatement {
        federation_id: fx.engine.federation_id(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf],
        out_commitments: vec![cm_out],
        in_lock_hashes: vec![lock_hash],
        melt_amount: 0,
        fee: 1,
        bind_digest: bd,
    };
    let req = SwapRequest {
        request_id: "req_htlc_refund".into(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf],
        out_commitments: vec![cm_out],
        in_lock_hashes: vec![lock_hash],
        fee: 1,
        bind_digest: bd,
        stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
        lock_witnesses: vec![LockAuthorization {
            input_index: 0,
            descriptor: LockDescriptor::Htlc(htlc),
            witness: LockWitness::Htlc(HtlcWitness::Refund { sig: rf_sig }),
        }],
        recovery_hints: vec![],
    };

    // Before consensus clock reaches locktime -> rejected!
    assert!(matches!(
        fx.engine.swap(req.clone()),
        Err(FedError::LockVerificationFailed(_))
    ));

    // Advance BFT consensus clock across two epochs (clamped +300s max per epoch despite Byzantine outlier!).
    let ts1 = fx
        .engine
        .advance_consensus_clock(&[1_800_000_250, 1_800_000_260, 1_800_000_270, 9_999_999_999])
        .unwrap();
    assert_eq!(ts1, 1_800_000_270);
    let ts2 = fx
        .engine
        .advance_consensus_clock(&[1_800_000_500, 1_800_000_505, 1_800_000_510])
        .unwrap();
    assert_eq!(ts2, 1_800_000_505);

    // Now HTLC refund succeeds!
    let resp = fx.engine.swap(req).unwrap();
    assert_eq!(resp.leaf_indices, vec![1]);

    // Re-open on-disk redb database to verify 100% ACID durability across restart!
    let fed_id_before = fx.engine.federation_id();
    drop(fx);
    let fx_reopened = build_fixture(
        Network::Testnet,
        3,
        4,
        FedStorage::open(&db_path).unwrap(),
        TestDigestStarkVerifier,
        |_| {},
    );
    assert_eq!(fx_reopened.engine.federation_id(), fed_id_before);
    assert_eq!(fx_reopened.engine.merkle_root(0).unwrap().leaf_count, 2);
    assert_eq!(
        fx_reopened
            .engine
            .check_state(CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf],
            })
            .unwrap()
            .states,
        vec![NullifierState::Spent]
    );
}

#[test]
fn dsproof_pauses_fast_confirmations_and_real_scruple_cash_zk_stark_swap() {
    let fx = build_fixture(
        Network::Devnet,
        1,
        1,
        FedStorage::in_memory().unwrap(),
        ScrupleCashZkVerifier,
        |cfg| {
            cfg.l1_policy.fast_confirmations = Some(1);
            cfg.l1_policy.fast_mint_max_grains = 100_000;
        },
    );

    // 1. Double-spend fraud proof on mempool deposit pauses fast_confirmations.
    let q_ds = fx.engine.create_mint_quote(test_mq_req(50_000)).unwrap();
    let (ver, hash) = parse_bech32m_for_network(&q_ds.address, Network::Devnet).unwrap();
    let mp_txid = fx
        .rpc
        .inject_mempool_deposit(vec![Output::new(ver, hash, 50_000)], 1);
    fx.rpc.inject_dsproof("0:999999:1", &mp_txid, &[0xFF; 32]);
    let ds_rep = fx.engine.tick_l1_sync().unwrap();
    assert_eq!(ds_rep.deposits_double_spend_detected, 1);
    assert_eq!(
        fx.engine.get_mint_quote(&q_ds.quote_id).unwrap().state,
        MintQuoteState::DoubleSpendDetected
    );
    assert_eq!(fx.engine.info().unwrap().l1_policy.fast_confirmations, None);
    fx.rpc.clear_dsproofs();

    // 2. End-to-end swap verified by the REAL Winterfell FRI STARK verifier (`ScrupleCashZkVerifier`)!
    let secret_in = [0xE1u8; 32];
    let (note_in, leaf_idx, mint_resp) =
        fund_and_mint_note(&fx, 80_000, secret_in, BEARER_LOCK_HASH, false);
    let path_resp = fx.engine.merkle_path(0, leaf_idx).unwrap();
    let merkle_path: [Hash32; TREE_DEPTH] = path_resp.siblings.try_into().unwrap();

    let secret_out = [0xE2u8; 32];
    let note_out = Note::new_bearer(fx.engine.federation_id(), 0, 79_999, secret_out).unwrap();
    let nf_in = note_in.nullifier().unwrap();
    let cm_out = note_out.commitment().unwrap();
    let bd = compute_swap_bind_digest("req_real_stark_swap", &[]);

    let zk_pub = scruple_cash_zk::SwapMeltPublicInputs {
        federation_id: fx.engine.federation_id(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf_in],
        out_commitments: vec![cm_out],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 0,
        fee: 1,
        bind_digest: bd,
    };
    let zk_wit = scruple_cash_zk::SwapMeltWitness {
        inputs: vec![scruple_cash_zk::InputNoteWitness {
            secret: secret_in,
            amount: 80_000,
            leaf_index: leaf_idx,
            merkle_path,
        }],
        outputs: vec![scruple_cash_zk::OutputNoteWitness {
            out_note_id: note_out.note_id(),
            out_amount: 79_999,
            out_lock_hash: BEARER_LOCK_HASH,
        }],
    };
    let real_proof = scruple_cash_zk::prove_swap_melt(&zk_pub, &zk_wit).unwrap();
    let proof_b64 = BASE64_STD.encode(real_proof.as_bytes());

    let swap_resp = fx
        .engine
        .swap(SwapRequest {
            request_id: "req_real_stark_swap".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf_in],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 1,
            bind_digest: bd,
            stark_proof_b64: proof_b64,
            lock_witnesses: vec![],
            recovery_hints: vec![],
        })
        .unwrap();
    assert_eq!(swap_resp.leaf_indices, vec![1]);
}

#[test]
fn path_a_refunded_note_can_be_remelted_while_old_request_id_stays_idempotent() {
    let fx = build_fixture(
        Network::Devnet,
        1,
        1,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            cfg.l1_policy.melt_timeout_secs = 600;
        },
    );
    // Seed equity buffer for anti-zombie sweep miner fee.
    let hot0_addr = fx.engine.info().unwrap().custody.hot_pool_addrs[0].clone();
    let (hot0_ver, hot0_hash) = parse_bech32m_for_network(&hot0_addr, Network::Devnet).unwrap();
    fx.rpc
        .credit_confirmed_outputs(vec![Output::new(hot0_ver, hot0_hash, 50_000)]);
    fx.rpc.mine_empty_blocks(2);
    fx.engine.tick_l1_sync().unwrap();

    let (note, _, mint_resp) =
        fund_and_mint_note(&fx, 105_000, [0xF1; 32], BEARER_LOCK_HASH, false);
    let nf = note.nullifier().unwrap();
    let rx_hash = [0x92u8; 32];
    let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);

    // First melt times out and recovers via Path A (clean un-spend).
    let mq1 = fx
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: rx_addr.clone(),
            amount_grains: 100_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let bd1 = compute_melt_bind_digest(
        "req_remelt_old",
        &mq1.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        100_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let stmt1 = SwapMeltStatement {
        federation_id: fx.engine.federation_id(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf],
        out_commitments: vec![],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 105_000,
        fee: 0,
        bind_digest: bd1,
    };
    let req1 = MeltRequest {
        request_id: "req_remelt_old".into(),
        quote_id: mq1.quote_id.clone(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf],
        out_commitments: vec![],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        fee: 0,
        bind_digest: bd1,
        stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt1)),
        lock_witnesses: vec![],
        refund_note_id: None,
        refund_lock_hash: None,
        refund_recovery_hint: None,
        recovery_hints: vec![],
    };
    fx.engine.melt(req1.clone()).unwrap();
    let brep1 = fx.engine.tick_melt_batch().unwrap();
    assert!(fx.rpc.evict_from_mempool(&brep1.l1_txid.unwrap()));
    let now = fx.engine.info().unwrap().epoch_timestamp;
    fx.engine
        .set_consensus_timestamp_for_test(now + 700)
        .unwrap();
    fx.engine.tick_l1_sync().unwrap();
    fx.rpc.mine_mempool_block();
    fx.rpc.mine_empty_blocks(1);
    fx.engine.tick_l1_sync().unwrap();
    assert_eq!(
        fx.engine.get_melt_quote(&mq1.quote_id).unwrap().state,
        MeltState::Refunded
    );

    // Retrying the OLD request_id still returns idempotent Refunded!
    assert_eq!(fx.engine.melt(req1).unwrap().state, MeltState::Refunded);

    // Re-melting the SAME recovered note under a brand-new quote_id + request_id succeeds!
    let mq2 = fx
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: rx_addr,
            amount_grains: 100_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let bd2 = compute_melt_bind_digest(
        "req_remelt_new",
        &mq2.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        100_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let stmt2 = SwapMeltStatement {
        federation_id: fx.engine.federation_id(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf],
        out_commitments: vec![],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 105_000,
        fee: 0,
        bind_digest: bd2,
    };
    let resp2 = fx
        .engine
        .melt(MeltRequest {
            request_id: "req_remelt_new".into(),
            quote_id: mq2.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bd2,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt2)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .unwrap();
    assert_eq!(resp2.state, MeltState::Pending);

    fx.engine.tick_melt_batch().unwrap();
    fx.rpc.mine_mempool_block();
    fx.rpc.mine_empty_blocks(1);
    fx.engine.tick_l1_sync().unwrap();
    assert_eq!(
        fx.engine.get_melt_quote(&mq2.quote_id).unwrap().state,
        MeltState::Confirmed
    );
}

#[test]
fn tree_rotation_deferred_while_inflight_melt_targets_active_tree() {
    let fx = build_fixture(
        Network::Devnet,
        1,
        1,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            // Trigger automatic age-based rotation after 1 epoch!
            cfg.max_tree_age_epochs = Some(1);
        },
    );

    let (note, _, mint_resp) =
        fund_and_mint_note(&fx, 200_000, [0xF2; 32], BEARER_LOCK_HASH, false);
    // After the mint (epoch 1), max_tree_age_epochs=1 already rotated active_tree_id to 1.
    // Mint one more note in tree 1, wait — let's test explicitly with a fresh tree:
    assert_eq!(fx.engine.info().unwrap().trees.active_tree_id, 1);

    let (note1, _, mint1) = fund_and_mint_note(&fx, 200_000, [0xF3; 32], BEARER_LOCK_HASH, false);
    // Tree 1 rotated to tree 2 on mint; test starting an in-flight melt on active_tree_id = 2!
    let _ = (note, mint_resp);
    let active_id = fx.engine.info().unwrap().trees.active_tree_id;
    assert_eq!(active_id, 2);

    let rx_hash = [0x93u8; 32];
    let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let mq = fx
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: rx_addr,
            amount_grains: 100_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let nf1 = note1.nullifier().unwrap();
    let chg_note =
        Note::new_bearer(fx.engine.federation_id(), active_id, 95_000, [0xF4; 32]).unwrap();
    let cm_chg = chg_note.commitment().unwrap();
    let bd = compute_melt_bind_digest(
        "req_rot_defer",
        &mq.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        100_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let stmt = SwapMeltStatement {
        federation_id: fx.engine.federation_id(),
        in_tree_id: 1,
        out_tree_id: active_id,
        anchor_root: mint1.new_root,
        nullifiers: vec![nf1],
        out_commitments: vec![cm_chg],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 105_000,
        fee: 0,
        bind_digest: bd,
    };
    fx.engine
        .melt(MeltRequest {
            request_id: "req_rot_defer".into(),
            quote_id: mq.quote_id.clone(),
            in_tree_id: 1,
            out_tree_id: active_id,
            anchor_root: mint1.new_root,
            nullifiers: vec![nf1],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bd,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .unwrap();

    // While melt is in-flight targeting `active_id`, automatic rotation returns Ok(None)
    // and forced rotation returns Err(Conflict) so change commitment is never stranded!
    assert_eq!(fx.engine.maybe_rotate_active_tree(false).unwrap(), None);
    assert!(matches!(
        fx.engine.maybe_rotate_active_tree(true),
        Err(FedError::Conflict(_))
    ));
    assert_eq!(fx.engine.info().unwrap().trees.active_tree_id, active_id);

    // Confirm the melt: change commitment appends into exact `out_tree_id == active_id`,
    // and deferred age-based rotation now triggers cleanly to `active_id + 1`!
    fx.engine.tick_melt_batch().unwrap();
    fx.rpc.mine_mempool_block();
    fx.rpc.mine_empty_blocks(1);
    fx.engine.tick_l1_sync().unwrap();

    let confirmed = fx.engine.get_melt_quote(&mq.quote_id).unwrap();
    assert_eq!(confirmed.state, MeltState::Confirmed);
    assert_eq!(confirmed.change_leaf_indices, vec![0]);

    // Verify change note authenticates in exact `active_id` (now RETIRED with frozen final_root)!
    let path = fx.engine.merkle_path(active_id, 0).unwrap();
    let arr: [Hash32; TREE_DEPTH] = path.siblings.try_into().unwrap();
    assert!(verify_merkle_path(&cm_chg, 0, &arr, &path.anchor_root));
    assert_eq!(
        fx.engine.info().unwrap().trees.active_tree_id,
        active_id + 1
    );
}

#[test]
fn invalidating_batch_finalizes_confirmed_if_original_tx_wins_l1_race() {
    let fx = build_fixture(
        Network::Devnet,
        1,
        1,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            cfg.l1_policy.melt_timeout_secs = 600;
        },
    );
    let (note, _, mint_resp) =
        fund_and_mint_note(&fx, 105_000, [0xF5; 32], BEARER_LOCK_HASH, false);
    let nf = note.nullifier().unwrap();
    let rx_hash = [0x94u8; 32];
    let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let mq = fx
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: rx_addr,
            amount_grains: 100_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let bd = compute_melt_bind_digest(
        "req_inv_race",
        &mq.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        100_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let stmt = SwapMeltStatement {
        federation_id: fx.engine.federation_id(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf],
        out_commitments: vec![],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 105_000,
        fee: 0,
        bind_digest: bd,
    };
    fx.engine
        .melt(MeltRequest {
            request_id: "req_inv_race".into(),
            quote_id: mq.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bd,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .unwrap();

    // Broadcast original melt tx; leave it in mempool and advance clock past melt_timeout_secs!
    fx.engine.tick_melt_batch().unwrap();
    let now = fx.engine.info().unwrap().epoch_timestamp;
    fx.engine
        .set_consensus_timestamp_for_test(now + 700)
        .unwrap();

    // Sync sees timeout while original tx is in mempool -> transitions batch to Invalidating!
    let rep1 = fx.engine.tick_l1_sync().unwrap();
    assert_eq!(rep1.batches_invalidating, 1);

    // Now miners mine the ORIGINAL melt tx from mempool and reach standard_confirmations (2)!
    fx.rpc.mine_mempool_block();
    fx.rpc.mine_empty_blocks(1);

    // Sync detects original tx won the race -> finalizes CONFIRMED (NOT stuck forever)!
    let rep2 = fx.engine.tick_l1_sync().unwrap();
    assert_eq!(rep2.batches_confirmed, 1);
    assert_eq!(rep2.batches_refunded, 0);
    assert_eq!(
        fx.engine.get_melt_quote(&mq.quote_id).unwrap().state,
        MeltState::Confirmed
    );
    assert_eq!(
        fx.engine
            .check_state(CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf],
            })
            .unwrap()
            .states,
        vec![NullifierState::Spent]
    );
}

#[test]
fn federation_engine_rejects_unsafe_quorums_and_custody_mode_mismatches() {
    let make_guardian_descs = |n: u8| -> Vec<GuardianDescriptor> {
        (0..n)
            .map(|i| {
                let kp = GuardianBftKeypair::from_seed(i, &[i + 30; 32]);
                GuardianDescriptor {
                    guardian_id: i,
                    name: format!("g{i}"),
                    url: format!("https://g{i}.devnet.scruple.test"),
                    mldsa65_pk: kp.public_key.to_vec(),
                    cold_master_pk: [i + 40; scruple_cash_core::PK_LEN],
                    hot_master_pk: [i + 60; scruple_cash_core::PK_LEN],
                }
            })
            .collect()
    };

    // 1. Unsafe quorums (2-of-3, 2-of-4, 3-of-5, 4-of-7, 1-of-5) fail config validation & engine init.
    for (m, n) in [(2u8, 3u8), (2, 4), (3, 5), (4, 7), (1, 5)] {
        let descs = make_guardian_descs(n);
        let cfg = FederationConfig::default_for_network(Network::Testnet, m, descs, 1_800_000_000);
        assert!(
            cfg.validate().is_err(),
            "expected FederationConfig::validate to reject unsafe {m}-of-{n}"
        );
    }

    // 2. Mode mismatches fail FederationEngine::new:
    //    - SingleNodeDev with N = 4 (3-of-4) rejected.
    {
        let mut bft_signers = Vec::new();
        let mut descs = Vec::new();
        let mut cold_seeds = Vec::new();
        let mut hot_seeds = Vec::new();
        for i in 0u8..4 {
            let kp = GuardianBftKeypair::from_seed(i, &[i + 10; 32]);
            let cs = [i + 50; 64];
            let hs = [i + 100; 64];
            descs.push(GuardianDescriptor {
                guardian_id: i,
                name: format!("g{i}"),
                url: format!("https://g{i}.test"),
                mldsa65_pk: kp.public_key.to_vec(),
                cold_master_pk: derive_multisig_pubkey(&cs, COLD_VAULT_ACCOUNT, 0),
                hot_master_pk: derive_multisig_pubkey(&hs, crate::vault::HOT_POOL_ACCOUNT, 0),
            });
            bft_signers.push(kp);
            cold_seeds.push(cs);
            hot_seeds.push(hs);
        }
        let mut cfg = FederationConfig::default_for_network(
            Network::Testnet,
            3,
            descs.clone(),
            1_800_000_000,
        );
        cfg.custody_mode = CustodyMode::SingleNodeDev;
        let quorum = GuardianQuorum::new(3, &descs, bft_signers).unwrap();
        let vault =
            VaultKeyManager::from_seeds_for_setup(Network::Testnet, 3, &cold_seeds, hot_seeds, 1)
                .unwrap();
        let res = FederationEngine::new(
            cfg,
            quorum,
            vault,
            FedStorage::in_memory().unwrap(),
            MockScrupleL1Rpc::new(Network::Testnet),
            TestDigestStarkVerifier,
        );
        assert!(res.is_err(), "SingleNodeDev with 3-of-4 must be rejected");
    }

    //    - FederatedXsl2Tiered with N = 1 (1-of-1) rejected.
    {
        let kp = GuardianBftKeypair::from_seed(0, &[10; 32]);
        let cs = [50u8; 64];
        let hs = [100u8; 64];
        let descs = vec![GuardianDescriptor {
            guardian_id: 0,
            name: "g0".into(),
            url: "https://g0.test".into(),
            mldsa65_pk: kp.public_key.to_vec(),
            cold_master_pk: derive_multisig_pubkey(&cs, COLD_VAULT_ACCOUNT, 0),
            hot_master_pk: derive_multisig_pubkey(&hs, crate::vault::HOT_POOL_ACCOUNT, 0),
        }];
        let mut cfg =
            FederationConfig::default_for_network(Network::Devnet, 1, descs.clone(), 1_800_000_000);
        cfg.custody_mode = CustodyMode::FederatedXsl2Tiered;
        let quorum = GuardianQuorum::new(1, &descs, vec![kp]).unwrap();
        let vault =
            VaultKeyManager::from_seeds_for_setup(Network::Devnet, 1, &[cs], vec![hs], 1).unwrap();
        let res = FederationEngine::new(
            cfg,
            quorum,
            vault,
            FedStorage::in_memory().unwrap(),
            MockScrupleL1Rpc::new(Network::Devnet),
            TestDigestStarkVerifier,
        );
        assert!(
            res.is_err(),
            "FederatedXsl2Tiered with 1-of-1 must be rejected"
        );
    }

    // 3. Safe quorums (1-of-1 SingleNodeDev, 3-of-4, 4-of-5, 5-of-7 FederatedXsl2Tiered) succeed!
    for (m, n, expected_mode) in [
        (1u8, 1u8, CustodyMode::SingleNodeDev),
        (3, 4, CustodyMode::FederatedXsl2Tiered),
        (4, 5, CustodyMode::FederatedXsl2Tiered),
        (5, 7, CustodyMode::FederatedXsl2Tiered),
    ] {
        let fx = build_fixture(
            Network::Testnet,
            m,
            n,
            FedStorage::in_memory().unwrap(),
            TestDigestStarkVerifier,
            |_| {},
        );
        let info = fx.engine.info().unwrap();
        assert_eq!(info.custody.mode, expected_mode);
        assert_eq!(info.custody.threshold, m);
        assert_eq!(info.custody.guardians_total, n);
    }
}

#[test]
fn deposit_quote_persists_intermediate_confirmations_before_paid() {
    let fx = build_fixture(
        Network::Testnet,
        3,
        4,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |_| {},
    );
    let q = fx.engine.create_mint_quote(test_mq_req(50_000)).unwrap();
    assert_eq!(q.state, MintQuoteState::Unpaid);
    assert_eq!(q.confirmations, 0);
    assert_eq!(q.required_confirmations, 6);

    let (ver, hash) = parse_bech32m_for_network(&q.address, Network::Testnet).unwrap();

    // 0 confirmations in mempool -> SEEN_MEMPOOL with confirmations == 0.
    let mp_txid = fx
        .rpc
        .inject_mempool_deposit(vec![Output::new(ver, hash, 50_000)], 7);
    fx.engine.tick_l1_sync().unwrap();
    let q0 = fx.engine.get_mint_quote(&q.quote_id).unwrap();
    assert_eq!(q0.state, MintQuoteState::SeenMempool);
    assert_eq!(q0.confirmations, 0);
    assert_eq!(q0.l1_txid, Some(mp_txid));

    // Confirmed in block (1 confirmation) -> SEEN_MEMPOOL with confirmations == 1.
    let (conf_txid, _) = fx
        .rpc
        .credit_confirmed_outputs(vec![Output::new(ver, hash, 50_000)]);
    fx.engine.tick_l1_sync().unwrap();
    let q1 = fx.engine.get_mint_quote(&q.quote_id).unwrap();
    assert_eq!(q1.state, MintQuoteState::SeenMempool);
    assert_eq!(q1.confirmations, 1);
    assert_eq!(q1.l1_txid, Some(conf_txid));

    // 2 more blocks (3 confirmations) -> SEEN_MEMPOOL with confirmations == 3.
    fx.rpc.mine_empty_blocks(2);
    fx.engine.tick_l1_sync().unwrap();
    let q3 = fx.engine.get_mint_quote(&q.quote_id).unwrap();
    assert_eq!(q3.state, MintQuoteState::SeenMempool);
    assert_eq!(q3.confirmations, 3);
    assert_eq!(q3.l1_txid, Some(conf_txid));

    // 3 more blocks (6 confirmations) -> PAID with confirmations == 6 and credited_grains == 50_000.
    fx.rpc.mine_empty_blocks(3);
    fx.engine.tick_l1_sync().unwrap();
    let q6 = fx.engine.get_mint_quote(&q.quote_id).unwrap();
    assert_eq!(q6.state, MintQuoteState::Paid);
    assert_eq!(q6.confirmations, 6);
    assert_eq!(q6.credited_grains, 50_000);
    assert_eq!(q6.l1_txid, Some(conf_txid));
}

#[test]
fn wal_crash_after_broadcast_and_restart_reconciliation() {
    use std::sync::atomic::{AtomicU8, Ordering};
    use std::sync::Arc;

    // Fault-injecting RPC wrapper around `MockScrupleL1Rpc`:
    // mode 0 = normal
    // mode 1 = submit tx to mock node THEN return RPC error (simulating crash after broadcast!)
    // mode 2 = fail BEFORE submitting to mock node (simulating crash before tx reached node!)
    #[derive(Clone)]
    struct FaultRpc {
        inner: MockScrupleL1Rpc,
        submit_mode: Arc<AtomicU8>,
    }
    impl ScrupleL1Rpc for FaultRpc {
        fn info(&self) -> FedResult<crate::rpc_client::ChainInfo> {
            self.inner.info()
        }
        fn utxos(&self, h: &[Hash32]) -> FedResult<Vec<crate::rpc_client::SpendableUtxo>> {
            self.inner.utxos(h)
        }
        fn address_history(
            &self,
            h: &[Hash32],
            m: bool,
            l: usize,
            o: usize,
        ) -> FedResult<Vec<crate::rpc_client::AddressHistoryEntry>> {
            self.inner.address_history(h, m, l, o)
        }
        fn mempool(&self) -> FedResult<crate::rpc_client::MempoolInfo> {
            self.inner.mempool()
        }
        fn get_tx(&self, txid: &Hash32) -> FedResult<Option<crate::rpc_client::TxInfo>> {
            self.inner.get_tx(txid)
        }
        fn dsproofs(&self) -> FedResult<Vec<crate::rpc_client::DsProofEntry>> {
            self.inner.dsproofs()
        }
        fn submit_tx(
            &self,
            tx: &Transaction,
            fast_fluff: bool,
        ) -> FedResult<crate::rpc_client::SubmitTxResult> {
            match self.submit_mode.load(Ordering::SeqCst) {
                1 => {
                    let _ = self.inner.submit_tx(tx, fast_fluff)?;
                    Err(FedError::Rpc("simulated crash after L1 submit_tx".into()))
                }
                2 => Err(FedError::Rpc(
                    "simulated network drop before submit_tx".into(),
                )),
                _ => self.inner.submit_tx(tx, fast_fluff),
            }
        }
        fn bump_tx(
            &self,
            bump: &crate::l1_tx::TxBump,
        ) -> FedResult<crate::rpc_client::BumpTxResult> {
            self.inner.bump_tx(bump)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("wal.redb");
    let mock_rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let mode = Arc::new(AtomicU8::new(0));
    let fault_rpc = FaultRpc {
        inner: mock_rpc.clone(),
        submit_mode: mode.clone(),
    };

    let open_engine = |rpc: FaultRpc| {
        let bft_kp = GuardianBftKeypair::from_seed(0, &[10u8; 32]);
        let cold_seed = [50u8; 64];
        let hot_seed = [100u8; 64];
        let descs = vec![GuardianDescriptor {
            guardian_id: 0,
            name: "g0".into(),
            url: "https://g0.devnet.scruple.test".into(),
            mldsa65_pk: bft_kp.public_key.to_vec(),
            cold_master_pk: derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0),
            hot_master_pk: derive_multisig_pubkey(&hot_seed, crate::vault::HOT_POOL_ACCOUNT, 0),
        }];
        let cfg =
            FederationConfig::default_for_network(Network::Devnet, 1, descs.clone(), 1_800_000_000);
        let quorum = GuardianQuorum::new(1, &descs, vec![bft_kp]).unwrap();
        let vault_keys = VaultKeyManager::from_seeds_for_setup(
            Network::Devnet,
            1,
            &[cold_seed],
            vec![hot_seed],
            4,
        )
        .unwrap();
        FederationEngine::new(
            cfg,
            quorum,
            vault_keys,
            FedStorage::open(&db_path).unwrap(),
            rpc,
            TestDigestStarkVerifier,
        )
        .unwrap()
    };

    let engine = open_engine(fault_rpc.clone());
    let q = engine.create_mint_quote(test_mq_req(200_000)).unwrap();
    let (ver, hash) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
    mock_rpc.credit_confirmed_outputs(vec![Output::new(ver, hash, 200_000)]);
    mock_rpc.mine_empty_blocks(2);
    engine.tick_l1_sync().unwrap();

    let note = Note::new_bearer(engine.federation_id(), 0, 200_000, [0x71; 32]).unwrap();
    let mint_resp = engine
        .mint(signed_mint_req(
            &engine.federation_id(),
            q.quote_id,
            0,
            200_000,
            vec![MintOutputSpec {
                amount: 200_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: note.note_id(),
                recovery_hint: None,
            }],
        ))
        .unwrap();

    let rx_hash = [0x95; 32];
    let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let mq = engine
        .create_melt_quote(MeltQuoteRequest {
            address: rx_addr,
            amount_grains: 100_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let nf = note.nullifier().unwrap();
    let cm_chg = Note::new_bearer(engine.federation_id(), 0, 95_000, [0x72; 32])
        .unwrap()
        .commitment()
        .unwrap();
    let bd = compute_melt_bind_digest_with_refund(
        "req_wal_1",
        &mq.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        100_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
        None,
    );
    let stmt = SwapMeltStatement {
        federation_id: engine.federation_id(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf],
        out_commitments: vec![cm_chg],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 105_000,
        fee: 0,
        bind_digest: bd,
    };
    engine
        .melt(MeltRequest {
            request_id: "req_wal_1".into(),
            quote_id: mq.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bd,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .unwrap();

    // Simulate crash AFTER L1 node accepted `submit_tx`!
    mode.store(1, Ordering::SeqCst);
    assert!(engine.tick_melt_batch().is_err());

    // Drop engine (simulating crash) and restart from on-disk redb WAL!
    drop(engine);
    mode.store(0, Ordering::SeqCst);
    let engine2 = open_engine(fault_rpc);
    // Verify batch was durably persisted BEFORE submit_tx with l1_txid recorded!
    let batches = engine2.storage.list_melt_batches().unwrap();
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].state, MeltBatchState::Broadcasting);

    // First tick_l1_sync discovers the tx in mempool and promotes Broadcasting -> Broadcast!
    engine2.tick_l1_sync().unwrap();
    let batches2 = engine2.storage.list_melt_batches().unwrap();
    assert_eq!(batches2[0].state, MeltBatchState::Broadcast);

    // Mine 2 blocks (Devnet standard_confirmations) -> cleanly CONFIRMED without stranding!
    mock_rpc.mine_mempool_block();
    mock_rpc.mine_empty_blocks(1);
    let rep = engine2.tick_l1_sync().unwrap();
    assert_eq!(rep.batches_confirmed, 1);
    assert_eq!(
        engine2.get_melt_quote(&mq.quote_id).unwrap().state,
        MeltState::Confirmed
    );
}

#[test]
fn cold_refill_reserves_utxos_auto_prunes_sunset_and_resets_fast_confs() {
    let fx = build_fixture(
        Network::Devnet,
        1,
        1,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            cfg.hot_signer_policy.hot_pool_cap_grains = 100_000;
            cfg.l1_policy.fast_confirmations = Some(1);
            cfg.l1_policy.fast_mint_max_grains = 100_000;
        },
    );

    // Verify FederationConfig::validate rejects max_mint_grains >= 2^62.
    let mut bad_cfg = fx.engine.config.clone();
    bad_cfg.limits.max_mint_grains = MAX_NOTE_AMOUNT_EXCLUSIVE;
    assert!(bad_cfg.validate().is_err());

    // H8: dsproof pauses fast_confirmations, and reset_fast_confirmations_pause re-enables it!
    let q_ds = fx.engine.create_mint_quote(test_mq_req(50_000)).unwrap();
    let (ver, hash) = parse_bech32m_for_network(&q_ds.address, Network::Devnet).unwrap();
    let mp_txid = fx
        .rpc
        .inject_mempool_deposit(vec![Output::new(ver, hash, 50_000)], 99);
    fx.rpc.inject_dsproof("0:999999:99", &mp_txid, &[0xEE; 32]);
    fx.engine.tick_l1_sync().unwrap();
    assert_eq!(fx.engine.info().unwrap().l1_policy.fast_confirmations, None);
    fx.rpc.clear_dsproofs();
    fx.engine.reset_fast_confirmations_pause().unwrap();
    assert_eq!(
        fx.engine.info().unwrap().l1_policy.fast_confirmations,
        Some(1)
    );

    // H7: Fund Cold Reserve with 1 UTXO (500_000), export refill -> reserves Cold UTXO so
    // a duplicate export_cold_refill cannot collide on the same Cold UTXO!
    let cold0_addr = fx.engine.info().unwrap().custody.cold_vault_addrs[0].clone();
    let (cold_ver, cold_hash) = parse_bech32m_for_network(&cold0_addr, Network::Devnet).unwrap();
    fx.rpc
        .credit_confirmed_outputs(vec![Output::new(cold_ver, cold_hash, 500_000)]);
    fx.rpc.mine_empty_blocks(2);
    fx.engine.tick_l1_sync().unwrap();

    let export1 = fx.engine.export_cold_refill(100_000).unwrap();
    // Second immediate export must fail because the only Cold UTXO is reserved by export1!
    assert!(fx.engine.export_cold_refill(100_000).is_err());

    // Sign & broadcast export1, mine it -> tick_l1_sync marks transfer Confirmed & frees change!
    let (_, mut ptx) = PartialTx::from_xslms_qr(&export1.xslms_qr).unwrap();
    let (pk, sk) = derive_multisig_keypair(&fx.cold_seeds[0], COLD_VAULT_ACCOUNT, 0);
    ptx.add_partial_sig(&pk, &sk).unwrap();
    let tx = ptx.finalize().unwrap();
    fx.rpc.submit_tx(&tx, false).unwrap();
    fx.rpc.mine_mempool_block();
    fx.rpc.mine_empty_blocks(1);
    let sync_rep = fx.engine.tick_l1_sync().unwrap();
    assert_eq!(sync_rep.vault_transfers_confirmed, 1);

    // H8: Automatic sunset tree pruning inside tick_l1_sync!
    assert_eq!(fx.engine.maybe_rotate_active_tree(true).unwrap(), Some(1));
    let sunset = fx.engine.info().unwrap().trees.retired_trees[0].sunset_unix;
    fx.engine.set_consensus_timestamp_for_test(sunset).unwrap();
    let prune_rep = fx.engine.tick_l1_sync().unwrap();
    assert_eq!(prune_rep.trees_auto_pruned, 1);
    assert!(matches!(
        fx.engine.merkle_root(0),
        Err(FedError::PrunedTree(0))
    ));
}

#[test]
fn multipayment_deposit_m5_liquidity_gap_m11_rbf_dust_and_cached_swap() {
    let fx = build_fixture(
        Network::Devnet,
        1,
        1,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            cfg.rbf_retry_interval_secs = 100;
            cfg.rbf_fee_step_grains = 2_000;
        },
    );

    // 1. Double-paying a single deposit quote sums BOTH confirmed L1 outputs!
    let q = fx.engine.create_mint_quote(test_mq_req(50_000)).unwrap();
    let (ver, hash) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
    fx.rpc
        .credit_confirmed_outputs(vec![Output::new(ver, hash, 30_000)]);
    fx.rpc
        .credit_confirmed_outputs(vec![Output::new(ver, hash, 25_000)]);
    fx.rpc.mine_empty_blocks(2);
    fx.engine.tick_l1_sync().unwrap();
    let paid_q = fx.engine.get_mint_quote(&q.quote_id).unwrap();
    assert_eq!(paid_q.state, MintQuoteState::Paid);
    assert_eq!(paid_q.credited_grains, 55_000);

    let secret1 = [0x81; 32];
    let note1 = Note::new_bearer(fx.engine.federation_id(), 0, 55_000, secret1).unwrap();
    let mint_resp = fx
        .engine
        .mint(signed_mint_req(
            &fx.engine.federation_id(),
            q.quote_id,
            0,
            55_000,
            vec![MintOutputSpec {
                amount: 55_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: note1.note_id(),
                recovery_hint: None,
            }],
        ))
        .unwrap();

    // 2. Fast idempotency helper `cached_swap_response` skips STARK verification on retry!
    let note2 = Note::new_bearer(fx.engine.federation_id(), 0, 54_999, [0x82; 32]).unwrap();
    let nf1 = note1.nullifier().unwrap();
    let cm2 = note2.commitment().unwrap();
    let bd_swap = compute_swap_bind_digest("req_cached_swap", &[]);
    let stmt_swap = SwapMeltStatement {
        federation_id: fx.engine.federation_id(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf1],
        out_commitments: vec![cm2],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 0,
        fee: 1,
        bind_digest: bd_swap,
    };
    let swap_req = SwapRequest {
        request_id: "req_cached_swap".into(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf1],
        out_commitments: vec![cm2],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        fee: 1,
        bind_digest: bd_swap,
        stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt_swap)),
        lock_witnesses: vec![],
        recovery_hints: vec![],
    };
    assert_eq!(fx.engine.cached_swap_response(&swap_req).unwrap(), None);
    let swap_resp = fx.engine.swap(swap_req.clone()).unwrap();
    assert_eq!(
        fx.engine.cached_swap_response(&swap_req).unwrap(),
        Some(swap_resp.clone())
    );
    let mut bad_retry = swap_req;
    bad_retry.out_commitments = vec![[0xAA; 32]];
    assert!(matches!(
        fx.engine.cached_swap_response(&bad_retry),
        Err(FedError::Conflict(_))
    ));

    // 3. M11: Melt leaving small change (~6_500 grains) -> RBF bump shrinks change below
    //    DUST_FLOOR -> dust change dropped, change_amount_grains == 0, change_out_index == None,
    //    and subsequent sync ticks stop attempting RBF cleanly!
    let rx_hash = [0x96; 32];
    let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let mq = fx
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: rx_addr,
            amount_grains: 47_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let nf2 = note2.nullifier().unwrap();
    let cm_chg = Note::new_bearer(fx.engine.federation_id(), 0, 2_999, [0x83; 32])
        .unwrap()
        .commitment()
        .unwrap();
    let bd_melt = compute_melt_bind_digest_with_refund(
        "req_m11_melt",
        &mq.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        47_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
        None,
    );
    let stmt_melt = SwapMeltStatement {
        federation_id: fx.engine.federation_id(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: swap_resp.new_root,
        nullifiers: vec![nf2],
        out_commitments: vec![cm_chg],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 52_000,
        fee: 0,
        bind_digest: bd_melt,
    };
    fx.engine
        .melt(MeltRequest {
            request_id: "req_m11_melt".into(),
            quote_id: mq.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: swap_resp.new_root,
            nullifiers: vec![nf2],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bd_melt,
            stark_proof_b64: BASE64_STD
                .encode(TestDigestStarkVerifier::make_test_proof(&stmt_melt)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .unwrap();

    fx.engine.tick_melt_batch().unwrap();
    let batches = fx.engine.storage.list_melt_batches().unwrap();
    assert!(batches[0].change_out_index.is_some());
    assert!(batches[0].change_amount_grains >= DUST_FLOOR);

    // Advance time to trigger RBF bump(s) until dust change is dropped -> change_out_index == None.
    let mut ts = fx.engine.info().unwrap().epoch_timestamp;
    for _ in 0..3 {
        ts += 150;
        fx.engine.set_consensus_timestamp_for_test(ts).unwrap();
        fx.engine.tick_l1_sync().unwrap();
    }
    let batches_after = fx.engine.storage.list_melt_batches().unwrap();
    assert_eq!(batches_after[0].change_amount_grains, 0);
    assert_eq!(batches_after[0].change_out_index, None);

    // Next sync tick does NOT attempt another RBF bump (cleanly stops).
    ts += 150;
    fx.engine.set_consensus_timestamp_for_test(ts).unwrap();
    let rep_stop = fx.engine.tick_l1_sync().unwrap();
    assert_eq!(rep_stop.batches_rbf_bumped, 0);

    // 4. M5: Exact fee-gap liquidity test — Hot Pool has `payout + min_tx_fee` (50_500)
    //    but < `payout + actual_multisig_fee` (~50_750) -> transitions cleanly to AwaitingRefill!
    let fx_m5 = build_fixture(
        Network::Testnet,
        3,
        4,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            cfg.hot_signer_policy.min_tx_fee_grains = 500;
            cfg.hot_signer_policy.fee_rate_grains_per_byte = 2;
        },
    );
    // Fund Hot Pool with 55_700 grains (3-of-4 multisig tx fee is ~2_000 > min_tx_fee 500).
    let (note_m5, _, mint_m5) =
        fund_and_mint_note(&fx_m5, 55_700, [0x84; 32], BEARER_LOCK_HASH, false);
    let rx_t_addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let mq_m5 = fx_m5
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: rx_t_addr,
            amount_grains: 55_000, // 55_000 + 500 <= 55_700, but 55_000 + ~1900 > 55_700!
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    // Wait: melt_amount is 55_000 + 5_000 = 60_000, so fund 5_000 in Cold so note covers 60_000
    // while Hot Pool holds only 55_700!
    let _ = (note_m5, mint_m5, mq_m5);

    let fx_m5b = build_fixture(
        Network::Testnet,
        3,
        4,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            cfg.hot_signer_policy.hot_pool_cap_grains = 55_700;
            cfg.hot_signer_policy.min_tx_fee_grains = 500;
            cfg.hot_signer_policy.fee_rate_grains_per_byte = 2;
        },
    );
    // Deposit 1: 55_700 -> Hot Pool (at cap); Deposit 2: 50_000 -> Cold Vault.
    let (n_hot, _, _) = fund_and_mint_note(&fx_m5b, 55_700, [0x85; 32], BEARER_LOCK_HASH, false);
    let (n_cold, _, mint_c) =
        fund_and_mint_note(&fx_m5b, 50_000, [0x86; 32], BEARER_LOCK_HASH, false);
    let rx_t_addr2 = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let mq_m5b = fx_m5b
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: rx_t_addr2,
            amount_grains: 55_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let nf_h = n_hot.nullifier().unwrap();
    let nf_c = n_cold.nullifier().unwrap();
    let cm_c = Note::new_bearer(fx_m5b.engine.federation_id(), 0, 45_700, [0x87; 32])
        .unwrap()
        .commitment()
        .unwrap();
    let bd_m5 = compute_melt_bind_digest_with_refund(
        "req_m5_gap",
        &mq_m5b.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        55_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
        None,
    );
    let stmt_m5 = SwapMeltStatement {
        federation_id: fx_m5b.engine.federation_id(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_c.new_root,
        nullifiers: vec![nf_h, nf_c],
        out_commitments: vec![cm_c],
        in_lock_hashes: vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
        melt_amount: 60_000,
        fee: 0,
        bind_digest: bd_m5,
    };
    fx_m5b
        .engine
        .melt(MeltRequest {
            request_id: "req_m5_gap".into(),
            quote_id: mq_m5b.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_c.new_root,
            nullifiers: vec![nf_h, nf_c],
            out_commitments: vec![cm_c],
            in_lock_hashes: vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bd_m5,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt_m5)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .unwrap();
    // tick_melt_batch must NOT error InsufficientHotLiquidity — cleanly transitions AwaitingRefill!
    let m5_rep = fx_m5b.engine.tick_melt_batch().unwrap();
    assert_eq!(m5_rep.melts_awaiting_refill, 1);
    assert_eq!(
        fx_m5b
            .engine
            .get_melt_quote(&mq_m5b.quote_id)
            .unwrap()
            .state,
        MeltState::AwaitingRefill
    );
}

// -----------------------------------------------------------------------
// v0.2 Distributed Multi-Server 2-Phase BFT Tests
// -----------------------------------------------------------------------

fn build_distributed_cluster<V: StarkVerifier + Clone>(
    network: Network,
    threshold: u8,
    n: u8,
    rpc: MockScrupleL1Rpc,
    verifier: V,
    storage_paths: Option<Vec<std::path::PathBuf>>,
) -> Vec<FederationEngine<MockScrupleL1Rpc, V>> {
    build_distributed_cluster_with_cfg(network, threshold, n, rpc, verifier, storage_paths, |cfg| {
        cfg.hot_signer_policy.hot_pool_cap_grains = 10_000_000;
        cfg.hot_signer_policy.hot_hourly_rate_limit_grains = 10_000_000;
        cfg.hot_signer_policy.hot_daily_rate_limit_grains = 50_000_000;
    })
}

fn build_distributed_cluster_with_cfg<V: StarkVerifier + Clone>(
    network: Network,
    threshold: u8,
    n: u8,
    rpc: MockScrupleL1Rpc,
    verifier: V,
    storage_paths: Option<Vec<std::path::PathBuf>>,
    mut customize: impl FnMut(&mut FederationConfig),
) -> Vec<FederationEngine<MockScrupleL1Rpc, V>> {
    use crate::vault::{build_single_guardian_setup, generate_local_guardian_keys_from_seeds};

    let mut secrets = Vec::with_capacity(n as usize);
    let mut bundles = Vec::with_capacity(n as usize);
    for i in 0..n {
        let gid = i + 1;
        let (_cold, secret, bundle) = generate_local_guardian_keys_from_seeds(
            gid,
            format!("guardian-{gid}"),
            format!("https://g{gid}.scruple.local"),
            format!("https://g{gid}-p2p.scruple.local"),
            8,
            16,
            [0x40u8.wrapping_add(gid); 64],
            [0x80u8.wrapping_add(gid); 64],
            [0x10u8.wrapping_add(gid); 32],
        )
        .unwrap();
        secrets.push(secret);
        bundles.push(bundle);
    }

    let mut engines = Vec::with_capacity(n as usize);
    for (idx, secret) in secrets.into_iter().enumerate() {
        let (descriptors, quorum, vault_keys) =
            build_single_guardian_setup(network, threshold, &bundles, &secret).unwrap();
        assert!(quorum.is_distributed_single_key());
        assert_eq!(quorum.local_guardian_id(), Some((idx + 1) as u8));
        assert!(vault_keys.is_single_guardian_mode());
        assert_eq!(vault_keys.local_guardian_id(), Some((idx + 1) as u8));

        let mut cfg =
            FederationConfig::default_for_network(network, threshold, descriptors, 1_750_000_000);
        customize(&mut cfg);

        let store = match &storage_paths {
            Some(paths) => FedStorage::open(&paths[idx]).unwrap(),
            None => FedStorage::in_memory().unwrap(),
        };
        engines.push(
            FederationEngine::new(
                cfg,
                quorum,
                vault_keys,
                store,
                rpc.clone(),
                verifier.clone(),
            )
            .unwrap(),
        );
    }
    engines
}

fn run_bft_round<V: StarkVerifier>(
    nodes: &[FederationEngine<MockScrupleL1Rpc, V>],
    online_indices: &[usize],
    view: u64,
    epoch_ts: u64,
    action: BftAction,
) -> (BftActionOutcome, CommitQc) {
    let next_seq = nodes[online_indices[0]]
        .bft_replica_state()
        .unwrap()
        .current_epoch_seq
        + 1;
    let leader_gid = nodes[online_indices[0]].expected_leader(next_seq, view);
    let leader_idx = online_indices
        .iter()
        .copied()
        .find(|&i| nodes[i].quorum().local_guardian_id() == Some(leader_gid))
        .expect("expected leader must be among online_indices for this view");

    let proposal = nodes[leader_idx]
        .build_proposal(view, epoch_ts, action)
        .unwrap();
    let (action_digest, prop_hash) = proposal.digests();

    // Phase 1: Prepare
    let mut prepare_votes = Vec::new();
    for &idx in online_indices {
        prepare_votes.push(nodes[idx].handle_prepare(&proposal).unwrap());
    }
    let prepare_qc = PrepareQc {
        federation_id: proposal.federation_id,
        epoch_seq: proposal.epoch_seq,
        view: proposal.view,
        proposal_hash: prop_hash,
        action_digest,
        votes: prepare_votes,
    };

    // Phase 2: PreCommit (C1 mandatory follower lock)
    let mut pre_commit_votes = Vec::new();
    for &idx in online_indices {
        pre_commit_votes.push(
            nodes[idx]
                .handle_pre_commit(&proposal, &prepare_qc)
                .unwrap(),
        );
    }
    let pre_commit_qc = PreCommitQc {
        federation_id: proposal.federation_id,
        epoch_seq: proposal.epoch_seq,
        view: proposal.view,
        proposal_hash: prop_hash,
        action_digest,
        votes: pre_commit_votes,
    };

    // Phase 3: Commit (carrying verified PreCommitQc)
    let mut commit_votes = Vec::new();
    let mut leader_outcome = None;
    for &idx in online_indices {
        let (cv, outcome) = nodes[idx]
            .handle_commit(&proposal, &prepare_qc, &pre_commit_qc)
            .unwrap();
        if idx == leader_idx {
            leader_outcome = Some(outcome);
        }
        commit_votes.push(cv);
    }
    let first_cv = &commit_votes[0];
    let commit_qc = CommitQc {
        federation_id: first_cv.federation_id,
        epoch_seq: first_cv.epoch_seq,
        view: first_cv.view,
        proposal_hash: first_cv.proposal_hash,
        result_epoch_id: first_cv.result_epoch_id,
        result_tree_id: first_cv.result_tree_id,
        result_leaf_count: first_cv.result_leaf_count,
        result_anchor_root: first_cv.result_anchor_root,
        epoch_timestamp: first_cv.epoch_timestamp,
        votes: commit_votes,
    };

    // Finalize CommitQc on all online replicas
    for &idx in online_indices {
        nodes[idx]
            .handle_finalize_commit_qc(proposal.epoch_seq, &commit_qc)
            .unwrap();
    }
    let att_sigs = commit_qc
        .verify_and_extract_attestation_sigs(
            nodes[leader_idx].quorum(),
            &proposal.federation_id,
            proposal.epoch_seq,
            &prop_hash,
            &commit_qc.result_anchor_root,
        )
        .unwrap();
    let mut outcome = leader_outcome.unwrap();
    outcome.set_guardian_sigs(att_sigs);
    (outcome, commit_qc)
}

fn dist_leader_and_follower<V: StarkVerifier>(
    nodes: &[FederationEngine<MockScrupleL1Rpc, V>],
    view: u64,
) -> (usize, usize) {
    let seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
    let lgid = nodes[0].expected_leader(seq, view);
    let lidx = (0..nodes.len())
        .find(|&i| nodes[i].quorum().local_guardian_id() == Some(lgid))
        .unwrap();
    (lidx, (lidx + 1) % nodes.len())
}

fn dist_create_mint_quote<V: StarkVerifier>(
    nodes: &[FederationEngine<MockScrupleL1Rpc, V>],
    online: &[usize],
    view: u64,
    ts: u64,
    amount_grains: u64,
) -> MintQuote {
    let act = nodes[online[0]]
        .build_create_mint_quote_action(&test_mq_req(amount_grains))
        .unwrap();
    match run_bft_round(nodes, online, view, ts, act).0 {
        BftActionOutcome::MintQuote(q) => q,
        other => panic!("expected MintQuote, got {other:?}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn dist_fund_and_confirm_deposit<V: StarkVerifier>(
    nodes: &[FederationEngine<MockScrupleL1Rpc, V>],
    online: &[usize],
    rpc: &MockScrupleL1Rpc,
    view: u64,
    ts: u64,
    quote: &MintQuote,
    amount_grains: u64,
    sync_utxos: bool,
) -> Hash32 {
    let net = nodes[online[0]].network();
    let (_, addr_hash) = parse_bech32m_for_network(&quote.address, net).unwrap();
    let (dep_txid, _) =
        rpc.credit_confirmed_outputs(vec![Output::new_v2(addr_hash, amount_grains)]);
    let std_confs = nodes[online[0]].config().l1_policy.standard_confirmations;
    rpc.mine_empty_blocks(std_confs);
    let quorum_n = nodes[online[0]].quorum().threshold as usize;
    let dep_obs: Vec<DepositObservation> = online
        .iter()
        .take(quorum_n)
        .map(|&i| {
            if sync_utxos {
                nodes[i].sync_vault_utxos_from_l1().unwrap();
            }
            nodes[i]
                .collect_local_deposit_observations()
                .unwrap()
                .into_iter()
                .find(|o| o.quote_id == quote.quote_id)
                .unwrap()
        })
        .collect();
    run_bft_round(
        nodes,
        online,
        view,
        ts,
        BftAction::ConfirmDeposit {
            quote_id: quote.quote_id.clone(),
            l1_txid: dep_txid,
            confirmed_grains: amount_grains,
            confirmations: dep_obs[0].confirmations,
            credited_outpoints: dep_obs[0].credited_outpoints.clone(),
            observations: dep_obs,
        },
    );
    dep_txid
}

fn dist_mint_single_bearer<V: StarkVerifier>(
    nodes: &[FederationEngine<MockScrupleL1Rpc, V>],
    online: &[usize],
    view: u64,
    ts: u64,
    quote_id: &str,
    amount: u64,
    secret: Hash32,
) -> (Note, MintRequest, MintResponse) {
    let fed_id = nodes[online[0]].federation_id();
    let note = Note::new_bearer(fed_id, 0, amount, secret).unwrap();
    let req = signed_mint_req(
        &fed_id,
        quote_id.to_string(),
        0,
        amount,
        vec![MintOutputSpec {
            amount,
            lock_hash: BEARER_LOCK_HASH,
            note_id: note.note_id(),
            recovery_hint: None,
        }],
    );
    let resp = match run_bft_round(
        nodes,
        online,
        view,
        ts,
        BftAction::Mint { req: req.clone() },
    )
    .0
    {
        BftActionOutcome::MintResponse(r) => r,
        other => panic!("expected MintResponse, got {other:?}"),
    };
    (note, req, resp)
}

fn dist_fund_and_mint_bearer<V: StarkVerifier>(
    nodes: &[FederationEngine<MockScrupleL1Rpc, V>],
    online: &[usize],
    rpc: &MockScrupleL1Rpc,
    ts: u64,
    amount: u64,
    secret: Hash32,
    sync_utxos: bool,
) -> (MintQuote, Hash32, Note, MintRequest, MintResponse) {
    let quote = dist_create_mint_quote(nodes, online, 0, ts, amount);
    let dep_txid =
        dist_fund_and_confirm_deposit(nodes, online, rpc, 0, ts, &quote, amount, sync_utxos);
    let (note, req, resp) =
        dist_mint_single_bearer(nodes, online, 0, ts, &quote.quote_id, amount, secret);
    (quote, dep_txid, note, req, resp)
}

#[allow(clippy::too_many_arguments)]
fn dist_create_and_submit_melt<V: StarkVerifier>(
    nodes: &[FederationEngine<MockScrupleL1Rpc, V>],
    online: &[usize],
    ts: u64,
    note_in: &Note,
    anchor_root: Hash32,
    req_id: &str,
    rx_hash: Hash32,
    payout_grains: u64,
    change_secret: Hash32,
) -> scruple_cash_core::MeltQuote {
    let net = nodes[online[0]].network();
    let fed_id = nodes[online[0]].federation_id();
    let rx_addr = format_address_bech32m(net, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let mlq_act = nodes[online[0]]
        .build_create_melt_quote_action(MeltQuoteRequest {
            address: rx_addr,
            amount_grains: payout_grains,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let melt_quote = match run_bft_round(nodes, online, 0, ts, mlq_act).0 {
        BftActionOutcome::MeltQuote(q) => q,
        other => panic!("expected MeltQuote, got {other:?}"),
    };
    let melt_amount = payout_grains + melt_quote.fee_reserve_grains;
    let nf_in = note_in.nullifier().unwrap();
    let cm_chg = Note::new_bearer(fed_id, 0, note_in.amount - melt_amount, change_secret)
        .unwrap()
        .commitment()
        .unwrap();
    let bd = compute_melt_bind_digest_with_refund(
        req_id,
        &melt_quote.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        payout_grains,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
        None,
    );
    let stmt = SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root,
        nullifiers: vec![nf_in],
        out_commitments: vec![cm_chg],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount,
        fee: 0,
        bind_digest: bd,
    };
    run_bft_round(
        nodes,
        online,
        0,
        ts,
        BftAction::Melt {
            req: MeltRequest {
                request_id: req_id.into(),
                quote_id: melt_quote.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root,
                nullifiers: vec![nf_in],
                out_commitments: vec![cm_chg],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: bd,
                stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            },
        },
    );
    melt_quote
}

#[test]
fn distributed_bft_four_node_full_lifecycle_real_stark_and_partial_sqisign() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes = build_distributed_cluster(
        Network::Testnet,
        3,
        4,
        rpc.clone(),
        ScrupleCashZkVerifier,
        None,
    );
    let all = [0usize, 1, 2, 3];
    let fed_id = nodes[0].federation_id();
    let ts = nodes[0].info().unwrap().epoch_timestamp;

    // 1. CreateMintQuote via BFT
    let mq_action = nodes[0]
        .build_create_mint_quote_action(&test_mq_req(120_000))
        .unwrap();
    let (out_mq, _) = run_bft_round(&nodes, &all, 0, ts, mq_action);
    let quote = match out_mq {
        BftActionOutcome::MintQuote(q) => q,
        other => panic!("expected MintQuote, got {other:?}"),
    };

    // Fund L1 deposit and mine 6 blocks so all 4 guardians independently observe >= standard_confirmations.
    let (_, addr_hash) = parse_bech32m_for_network(&quote.address, Network::Testnet).unwrap();
    let (dep_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(addr_hash, 120_000)]);
    rpc.mine_empty_blocks(6);

    let obs0 = nodes[0].collect_local_deposit_observations().unwrap();
    let obs1 = nodes[1].collect_local_deposit_observations().unwrap();
    let obs2 = nodes[2].collect_local_deposit_observations().unwrap();
    assert_eq!(obs0.len(), 1);
    assert_eq!(obs0[0].l1_txid, dep_txid);

    // Security check: < M (only 2) deposit observations MUST be rejected during handle_prepare!
    let bad_confirm = BftAction::ConfirmDeposit {
        quote_id: quote.quote_id.clone(),
        l1_txid: dep_txid,
        confirmed_grains: 120_000,
        confirmations: obs0[0].confirmations,
        credited_outpoints: obs0[0].credited_outpoints.clone(),
        observations: vec![obs0[0].clone(), obs1[0].clone()],
    };
    let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
    let bad_leader_gid = nodes[0].expected_leader(next_seq, 0);
    let bad_leader = all
        .iter()
        .copied()
        .find(|&i| nodes[i].quorum().local_guardian_id() == Some(bad_leader_gid))
        .unwrap();
    let bad_prop = nodes[bad_leader]
        .build_proposal(0, ts, bad_confirm)
        .unwrap();
    assert!(matches!(
        nodes[(bad_leader + 1) % 4].handle_prepare(&bad_prop),
        Err(FedError::Quorum(_))
    ));

    // 2. ConfirmDeposit with M=3 distinct signed guardian observations
    let (out_conf, _) = run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::ConfirmDeposit {
            quote_id: quote.quote_id.clone(),
            l1_txid: dep_txid,
            confirmed_grains: 120_000,
            confirmations: obs0[0].confirmations,
            credited_outpoints: obs0[0].credited_outpoints.clone(),
            observations: vec![obs0[0].clone(), obs1[0].clone(), obs2[0].clone()],
        },
    );
    match out_conf {
        BftActionOutcome::MintQuote(q) => assert_eq!(q.state, MintQuoteState::Paid),
        other => panic!("expected MintQuote Paid, got {other:?}"),
    }

    // 3. Mint note (120_000 grains) via BFT
    let secret_in = [0xA1u8; 32];
    let note_in = Note::new_bearer(fed_id, 0, 120_000, secret_in).unwrap();
    let (out_mint, _) = run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::Mint {
            req: signed_mint_req(
                &fed_id,
                quote.quote_id.clone(),
                0,
                120_000,
                vec![MintOutputSpec {
                    amount: 120_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: note_in.note_id(),
                    recovery_hint: None,
                }],
            ),
        },
    );
    let mint_resp = match out_mint {
        BftActionOutcome::MintResponse(r) => r,
        other => panic!("expected MintResponse, got {other:?}"),
    };
    assert_eq!(mint_resp.leaf_indices, vec![0]);
    assert!(mint_resp.guardian_sigs.len() >= 3);

    // Verify all 4 guardians serve verified M-of-N merkle_root(0)!
    for node in &nodes {
        let mr = node.merkle_root(0).unwrap();
        assert_eq!(mr.anchor_root, mint_resp.new_root);
        assert_eq!(mr.leaf_count, 1);
        assert!(mr.guardian_sigs.len() >= 3);
        let att = EpochAttestation {
            federation_id: fed_id,
            epoch_id: mr.epoch_id,
            epoch_timestamp: mr.epoch_timestamp,
            tree_id: 0,
            leaf_count: mr.leaf_count,
            anchor_root: mr.anchor_root,
        };
        node.quorum()
            .verify_epoch_attestation(&att, &mr.guardian_sigs)
            .unwrap();
    }

    // 4. Swap via BFT with REAL Winterfell FRI STARK proof!
    let path0 = nodes[0].merkle_path(0, 0).unwrap();
    let merkle_path0: [Hash32; TREE_DEPTH] = path0.siblings.try_into().unwrap();
    let secret_swapped = [0xA2u8; 32];
    let note_swapped = Note::new_bearer(fed_id, 0, 119_999, secret_swapped).unwrap();
    let nf_in = note_in.nullifier().unwrap();
    let cm_swapped = note_swapped.commitment().unwrap();
    let swap_bd = compute_swap_bind_digest("req_dist_swap_1", &[]);
    let swap_zk_pub = scruple_cash_zk::SwapMeltPublicInputs {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf_in],
        out_commitments: vec![cm_swapped],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 0,
        fee: 1,
        bind_digest: swap_bd,
    };
    let swap_zk_wit = scruple_cash_zk::SwapMeltWitness {
        inputs: vec![scruple_cash_zk::InputNoteWitness {
            secret: secret_in,
            amount: 120_000,
            leaf_index: 0,
            merkle_path: merkle_path0,
        }],
        outputs: vec![scruple_cash_zk::OutputNoteWitness {
            out_note_id: note_swapped.note_id(),
            out_amount: 119_999,
            out_lock_hash: BEARER_LOCK_HASH,
        }],
    };
    let swap_proof = scruple_cash_zk::prove_swap_melt(&swap_zk_pub, &swap_zk_wit).unwrap();
    let (out_swap, _) = run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::Swap {
            req: SwapRequest {
                request_id: "req_dist_swap_1".into(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![nf_in],
                out_commitments: vec![cm_swapped],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 1,
                bind_digest: swap_bd,
                stark_proof_b64: BASE64_STD.encode(swap_proof.as_bytes()),
                lock_witnesses: vec![],
                recovery_hints: vec![],
            },
        },
    );
    let swap_resp = match out_swap {
        BftActionOutcome::SwapResponse(r) => r,
        other => panic!("expected SwapResponse, got {other:?}"),
    };
    assert_eq!(swap_resp.leaf_indices, vec![1]);

    // 5. CreateMeltQuote + Melt (50_000 payout + 5_000 fee_reserve + 64_999 change) with REAL STARK!
    let rx_hash = [0x99u8; 32];
    let rx_addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);
    let melt_q_action = nodes[0]
        .build_create_melt_quote_action(MeltQuoteRequest {
            address: rx_addr,
            amount_grains: 50_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let (out_mlq, _) = run_bft_round(&nodes, &all, 0, ts, melt_q_action);
    let melt_quote = match out_mlq {
        BftActionOutcome::MeltQuote(q) => q,
        other => panic!("expected MeltQuote, got {other:?}"),
    };

    let path1 = nodes[0].merkle_path(0, 1).unwrap();
    let merkle_path1: [Hash32; TREE_DEPTH] = path1.siblings.try_into().unwrap();
    let secret_chg = [0xA3u8; 32];
    let note_chg = Note::new_bearer(fed_id, 0, 64_999, secret_chg).unwrap();
    let nf_swapped = note_swapped.nullifier().unwrap();
    let cm_chg = note_chg.commitment().unwrap();
    let melt_bd = compute_melt_bind_digest_with_refund(
        "req_dist_melt_1",
        &melt_quote.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        50_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
        None,
    );
    let melt_zk_pub = scruple_cash_zk::SwapMeltPublicInputs {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: swap_resp.new_root,
        nullifiers: vec![nf_swapped],
        out_commitments: vec![cm_chg],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 55_000,
        fee: 0,
        bind_digest: melt_bd,
    };
    let melt_zk_wit = scruple_cash_zk::SwapMeltWitness {
        inputs: vec![scruple_cash_zk::InputNoteWitness {
            secret: secret_swapped,
            amount: 119_999,
            leaf_index: 1,
            merkle_path: merkle_path1,
        }],
        outputs: vec![scruple_cash_zk::OutputNoteWitness {
            out_note_id: note_chg.note_id(),
            out_amount: 64_999,
            out_lock_hash: BEARER_LOCK_HASH,
        }],
    };
    let melt_proof = scruple_cash_zk::prove_swap_melt(&melt_zk_pub, &melt_zk_wit).unwrap();
    let (out_melt, _) = run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::Melt {
            req: MeltRequest {
                request_id: "req_dist_melt_1".into(),
                quote_id: melt_quote.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: swap_resp.new_root,
                nullifiers: vec![nf_swapped],
                out_commitments: vec![cm_chg],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest: melt_bd,
                stark_proof_b64: BASE64_STD.encode(melt_proof.as_bytes()),
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            },
        },
    );
    match out_melt {
        BftActionOutcome::MeltResponse(r) => assert_eq!(r.state, MeltState::Pending),
        other => panic!("expected MeltResponse Pending, got {other:?}"),
    }

    // Nullifier MUST be Pending (NOT Spent) and change leaf NOT yet appended!
    for node in &nodes {
        let cs = node
            .check_state(CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf_in, nf_swapped],
            })
            .unwrap();
        assert_eq!(
            cs.states,
            vec![NullifierState::Spent, NullifierState::Pending]
        );
        assert_eq!(node.merkle_root(0).unwrap().leaf_count, 2);
    }

    // 6. ProposeMeltBatch -> 3 single-key guardians produce partial SQIsign sigs -> assemble & broadcast!
    for node in &nodes {
        node.sync_vault_utxos_from_l1().unwrap();
    }
    let batch_action = nodes[0]
        .build_melt_batch_proposal_action()
        .unwrap()
        .expect("queued melt must produce ProposeMeltBatch");
    let (out_batch, _) = run_bft_round(&nodes, &all, 0, ts, batch_action);
    let (batch_id, l1_txid) = match out_batch {
        BftActionOutcome::MeltBatchProposed { batch_id, l1_txid } => (batch_id, l1_txid),
        other => panic!("expected MeltBatchProposed, got {other:?}"),
    };

    let psig0 = nodes[0].sign_local_melt_batch(&batch_id).unwrap();
    let psig1 = nodes[1].sign_local_melt_batch(&batch_id).unwrap();
    let psig2 = nodes[2].sign_local_melt_batch(&batch_id).unwrap();

    // < M (2) partial sigs MUST fail assembly!
    assert!(matches!(
        nodes[0].verify_and_assemble_melt_batch(&batch_id, &[psig0.clone(), psig1.clone()]),
        Err(FedError::Quorum(_))
    ));

    // M=3 partial sigs assemble a canonical L1 Transaction accepted by Scruple L1 RPC!
    let (assembled_txid, raw_tx_bytes) = nodes[0]
        .verify_and_assemble_melt_batch(&batch_id, &[psig0, psig1, psig2])
        .unwrap();
    assert_eq!(assembled_txid, l1_txid);
    let signed_tx = Transaction::from_bytes(&raw_tx_bytes).unwrap();
    rpc.submit_tx(&signed_tx, false).unwrap();

    // 7. MarkMeltBroadcast -> mine mempool block + 6 empty blocks -> ConfirmMeltBatch with M=3 TxConfirmObservations!
    run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::MarkMeltBroadcast {
            batch_id: batch_id.clone(),
            l1_txid,
        },
    );
    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(6);

    let tx_obs0 = nodes[0].collect_local_tx_observations(&[l1_txid]).unwrap();
    let tx_obs1 = nodes[1].collect_local_tx_observations(&[l1_txid]).unwrap();
    let tx_obs2 = nodes[2].collect_local_tx_observations(&[l1_txid]).unwrap();
    assert!(tx_obs0[0].confirmed && tx_obs0[0].confirmations >= 6);

    run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::ConfirmMeltBatch {
            batch_id: batch_id.clone(),
            confirmations: tx_obs0[0].confirmations,
            observations: vec![tx_obs0[0].clone(), tx_obs1[0].clone(), tx_obs2[0].clone()],
        },
    );

    // Verify ALL 4 guardians converged bit-for-bit with full M-of-N attestations!
    let root0 = nodes[0].merkle_root(0).unwrap();
    assert_eq!(root0.leaf_count, 3);
    assert!(root0.guardian_sigs.len() >= 3);
    let replica0 = nodes[0].bft_replica_state().unwrap();
    for node in &nodes {
        let mr = node.merkle_root(0).unwrap();
        assert_eq!(mr.anchor_root, root0.anchor_root);
        assert_eq!(mr.leaf_count, 3);
        assert_eq!(mr.epoch_id, root0.epoch_id);
        assert!(mr.guardian_sigs.len() >= 3);
        assert_eq!(
            node.bft_replica_state().unwrap().last_epoch_hash,
            replica0.last_epoch_hash
        );
        let mq_final = node.get_melt_quote(&melt_quote.quote_id).unwrap();
        assert_eq!(mq_final.state, MeltState::Confirmed);
        assert_eq!(mq_final.change_leaf_indices, vec![2]);
        assert!(mq_final.guardian_sigs.len() >= 3);
        let cs = node
            .check_state(CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf_in, nf_swapped],
            })
            .unwrap();
        assert_eq!(
            cs.states,
            vec![NullifierState::Spent, NullifierState::Spent]
        );
    }
}

#[test]
fn distributed_bft_byzantine_equivocation_rejected_across_restart() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let base_dir = std::env::temp_dir().join(format!(
        "scruple_bft_equiv_{}_{}",
        std::process::id(),
        1_750_000_001u64
    ));
    let _ = std::fs::remove_dir_all(&base_dir);
    std::fs::create_dir_all(&base_dir).unwrap();
    let paths: Vec<std::path::PathBuf> = (1..=4)
        .map(|i| base_dir.join(format!("g{i}.redb")))
        .collect();

    let nodes = build_distributed_cluster(
        Network::Testnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        Some(paths.clone()),
    );
    let ts = nodes[0].info().unwrap().epoch_timestamp;
    let leader_gid = nodes[0].expected_leader(1, 0);
    let leader_idx = (0..4)
        .find(|&i| nodes[i].quorum().local_guardian_id() == Some(leader_gid))
        .unwrap();
    let victim_idx = (leader_idx + 1) % 4;
    let other_idx = (leader_idx + 2) % 4;

    // Byzantine leader crafts TWO conflicting proposals at identical (epoch_seq=1, view=0)!
    let act_a = nodes[leader_idx]
        .build_create_mint_quote_action(&test_mq_req(50_000))
        .unwrap();
    let act_b = nodes[leader_idx]
        .build_create_mint_quote_action(&test_mq_req(99_000))
        .unwrap();
    let prop_a = nodes[leader_idx].build_proposal(0, ts, act_a).unwrap();
    let prop_b = nodes[leader_idx]
        .build_proposal(0, ts, act_b.clone())
        .unwrap();
    assert_ne!(prop_a.digest(), prop_b.digest());

    // Honest replicas vote Prepare on prop_a (persisting BFT_LOCK_TABLE lock to redb!).
    let v_leader = nodes[leader_idx].handle_prepare(&prop_a).unwrap();
    let v_victim = nodes[victim_idx].handle_prepare(&prop_a).unwrap();
    let v_other = nodes[other_idx].handle_prepare(&prop_a).unwrap();

    // Victim MUST immediately reject conflicting prop_b at same (epoch_seq=1, view=0)!
    assert!(matches!(
        nodes[victim_idx].handle_prepare(&prop_b),
        Err(FedError::Quorum(_))
    ));
    // Idempotent retry of prop_a still succeeds.
    assert_eq!(
        nodes[victim_idx]
            .handle_prepare(&prop_a)
            .unwrap()
            .proposal_hash,
        prop_a.digest()
    );

    // Lock victim on PrepareQc(prop_a, view=0) before simulating crash & disk restart!
    let pqc_a = PrepareQc {
        federation_id: prop_a.federation_id,
        epoch_seq: 1,
        view: 0,
        proposal_hash: prop_a.digest(),
        action_digest: prop_a.action_digest(),
        votes: vec![v_leader, v_victim, v_other],
    };
    nodes[victim_idx]
        .lock_on_prepare_qc(&prop_a, &pqc_a)
        .unwrap();

    // Simulate crash + restart of ALL 4 nodes from persisted `redb` files!
    drop(nodes);
    let restarted = build_distributed_cluster(
        Network::Testnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        Some(paths),
    );

    // After restart, victim STILL strictly rejects prop_b at view 0!
    assert!(matches!(
        restarted[victim_idx].handle_prepare(&prop_b),
        Err(FedError::Quorum(_))
    ));

    // AND even if a Byzantine view-1 leader proposes conflicting act_b at view=1,
    // PrepareLock safety forces victim to REJECT it!
    let v1_leader_gid = restarted[0].expected_leader(1, 1);
    let v1_leader_idx = (0..4)
        .find(|&i| restarted[i].quorum().local_guardian_id() == Some(v1_leader_gid))
        .unwrap();
    let prop_b_v1 = restarted[v1_leader_idx]
        .build_proposal(1, ts, act_b)
        .unwrap();
    assert!(matches!(
        restarted[victim_idx].handle_prepare(&prop_b_v1),
        Err(FedError::Quorum(_))
    ));

    let _ = std::fs::remove_dir_all(&base_dir);
}

#[test]
fn distributed_bft_offline_guardian_catchup_replay() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes = build_distributed_cluster(
        Network::Testnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    // Guardian 1 (index 0) is OFFLINE; Guardians 2, 3, 4 (indices 1, 2, 3) form a 3-of-4 quorum!
    let online = [1usize, 2, 3];
    let fed_id = nodes[1].federation_id();
    let mut ts = nodes[1].info().unwrap().epoch_timestamp;

    // Helper picking a view whose expected_leader is online (so offline g1 never blocks tests).
    let pick_online_view = |next_seq: u64| -> u64 {
        for v in 0..4u64 {
            let lgid = nodes[1].expected_leader(next_seq, v);
            if online
                .iter()
                .any(|&i| nodes[i].quorum().local_guardian_id() == Some(lgid))
            {
                return v;
            }
        }
        unreachable!()
    };

    // Epoch 1-3: CreateMintQuote -> ConfirmDeposit -> Mint
    let quote = dist_create_mint_quote(&nodes, &online, pick_online_view(1), ts, 90_000);
    let _ = dist_fund_and_confirm_deposit(
        &nodes,
        &online,
        &rpc,
        pick_online_view(2),
        ts,
        &quote,
        90_000,
        false,
    );
    let (note_in, _, mint_resp) = dist_mint_single_bearer(
        &nodes,
        &online,
        pick_online_view(3),
        ts,
        &quote.quote_id,
        90_000,
        [0xC1u8; 32],
    );

    // Epoch 4: AdvanceClock (+60s signed by 3 online guardians)
    ts += 60;
    let clock_samples: Vec<(u8, u64, Vec<u8>)> = online
        .iter()
        .map(|&i| nodes[i].sign_local_clock_sample(ts).unwrap())
        .collect();
    run_bft_round(
        &nodes,
        &online,
        pick_online_view(4),
        ts,
        BftAction::AdvanceClock {
            epoch_timestamp: ts,
            samples: clock_samples,
        },
    );

    // Epoch 5: Swap
    let nf_in = note_in.nullifier().unwrap();
    let note_out = Note::new_bearer(fed_id, 0, 89_999, [0xC2u8; 32]).unwrap();
    let cm_out = note_out.commitment().unwrap();
    let bd = compute_swap_bind_digest("req_catchup_swap", &[]);
    let stmt = SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf_in],
        out_commitments: vec![cm_out],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 0,
        fee: 1,
        bind_digest: bd,
    };
    run_bft_round(
        &nodes,
        &online,
        pick_online_view(5),
        ts,
        BftAction::Swap {
            req: SwapRequest {
                request_id: "req_catchup_swap".into(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![nf_in],
                out_commitments: vec![cm_out],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 1,
                bind_digest: bd,
                stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                lock_witnesses: vec![],
                recovery_hints: vec![],
            },
        },
    );

    // Guardian #1 is still at epoch 0 while Guardians #2-#4 are at epoch 5!
    assert_eq!(nodes[0].bft_replica_state().unwrap().current_epoch_seq, 0);
    let log = nodes[1].bft_log_from(1, 10).unwrap();
    assert_eq!(log.len(), 5);

    // Out-of-order replay (skipping epoch 1) MUST be rejected!
    assert!(matches!(
        nodes[0].replay_committed_entry(&log[1]),
        Err(FedError::Quorum(_))
    ));

    // Replay all 5 committed BFT log entries in order!
    for entry in &log {
        nodes[0].replay_committed_entry(entry).unwrap();
    }
    // Replaying an already-applied entry is cleanly idempotent!
    nodes[0].replay_committed_entry(&log[4]).unwrap();

    // Assert Guardian #1 converged bit-for-bit with Guardian #2!
    let r0 = nodes[0].bft_replica_state().unwrap();
    let r1 = nodes[1].bft_replica_state().unwrap();
    assert_eq!(r0.current_epoch_seq, 5);
    assert_eq!(r0.last_epoch_hash, r1.last_epoch_hash);
    assert_eq!(nodes[0].info().unwrap().epoch_timestamp, ts);

    let mr0 = nodes[0].merkle_root(0).unwrap();
    let mr1 = nodes[1].merkle_root(0).unwrap();
    assert_eq!(mr0.anchor_root, mr1.anchor_root);
    assert_eq!(mr0.leaf_count, 2);
    assert_eq!(mr0.epoch_id, mr1.epoch_id);
    assert!(mr0.guardian_sigs.len() >= 3);
    let cs0 = nodes[0]
        .check_state(CheckStateRequest {
            tree_id: 0,
            nullifiers: vec![nf_in],
        })
        .unwrap();
    assert_eq!(cs0.states, vec![NullifierState::Spent]);
}

#[test]
fn audit_c1_byzantine_refund_unrelated_txid_rejected_and_anti_zombie_sweep_succeeds() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes = build_distributed_cluster(
        Network::Testnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    let all = [0usize, 1, 2, 3];
    let ts = nodes[0].info().unwrap().epoch_timestamp;

    // 1. Fund 120_000 -> Mint -> Melt 50_000 -> ProposeMeltBatch -> MarkMeltBroadcast.
    let (_quote, dep_txid, note_in, _, mint_resp) =
        dist_fund_and_mint_bearer(&nodes, &all, &rpc, ts, 120_000, [0xD1u8; 32], false);
    let nf_in = note_in.nullifier().unwrap();
    let melt_quote = dist_create_and_submit_melt(
        &nodes,
        &all,
        ts,
        &note_in,
        mint_resp.new_root,
        "req_c1_melt",
        [0xD9u8; 32],
        50_000,
        [0xD2u8; 32],
    );
    for n in &nodes {
        n.sync_vault_utxos_from_l1().unwrap();
    }
    let batch_act = nodes[0]
        .build_melt_batch_proposal_action()
        .unwrap()
        .unwrap();
    let (batch_id, l1_txid) = match run_bft_round(&nodes, &all, 0, ts, batch_act).0 {
        BftActionOutcome::MeltBatchProposed { batch_id, l1_txid } => (batch_id, l1_txid),
        other => panic!("expected MeltBatchProposed, got {other:?}"),
    };
    assert_eq!(nodes[0].list_active_melt_batches().unwrap().len(), 1);
    let ps_m0 = nodes[0].sign_local_melt_batch(&batch_id).unwrap();
    let ps_m1 = nodes[1].sign_local_melt_batch(&batch_id).unwrap();
    let ps_m2 = nodes[2].sign_local_melt_batch(&batch_id).unwrap();
    let (assembled_txid, raw_melt_tx) = nodes[0]
        .verify_and_assemble_melt_batch(&batch_id, &[ps_m0, ps_m1, ps_m2])
        .unwrap();
    assert_eq!(assembled_txid, l1_txid);
    let melt_tx = Transaction::from_bytes(&raw_melt_tx).unwrap();
    rpc.submit_tx(&melt_tx, true).unwrap();
    run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::MarkMeltBroadcast {
            batch_id: batch_id.clone(),
            l1_txid,
        },
    );
    // Simulate mempool eviction so the batch never confirms and must undergo anti-zombie recovery.
    assert!(rpc.evict_from_mempool(&l1_txid));

    // C1 ATTACK 1: Byzantine leader replays valid confirmed TxConfirmObservations of an UNRELATED
    // L1 tx (`dep_txid`) into `RefundMeltBatch` while batch is still `Broadcast`!
    let unrelated_obs: Vec<TxConfirmObservation> = [0, 1, 2]
        .iter()
        .map(|&i| nodes[i].collect_local_tx_observations(&[dep_txid]).unwrap()[0].clone())
        .collect();
    let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
    let leader_gid = nodes[0].expected_leader(next_seq, 0);
    let leader_idx = all
        .iter()
        .copied()
        .find(|&i| nodes[i].quorum().local_guardian_id() == Some(leader_gid))
        .unwrap();
    let forged_refund = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::RefundMeltBatch {
                batch_id: batch_id.clone(),
                invalidation_txid: dep_txid,
                observations: unrelated_obs.clone(),
            },
        )
        .unwrap();
    assert!(matches!(
        nodes[(leader_idx + 1) % 4].handle_prepare(&forged_refund),
        Err(FedError::PolicyViolation(_))
    ));

    // C1/C3 LEGITIMATE ANTI-ZOMBIE RECOVERY:
    // Advance consensus clock past `melt_timeout_secs` and collect >= M unconfirmed obs for `l1_txid` (C3C).
    let az_ts = ts + nodes[0].config().l1_policy.melt_timeout_secs + 60;
    for n in &nodes {
        n.set_consensus_timestamp_for_test(az_ts).unwrap();
    }
    let unconf_obs: Vec<TxConfirmObservation> = [0, 1, 2]
        .iter()
        .map(|&i| nodes[i].collect_local_tx_observations(&[l1_txid]).unwrap()[0].clone())
        .collect();
    // 1. ProposeAntiZombieSweep spending batch.spent_inputs[0] back to Hot Pool.
    let az_act = nodes[0]
        .build_anti_zombie_proposal_action(&batch_id, unconf_obs)
        .unwrap()
        .expect("must build anti-zombie sweep");
    let inv_txid = match run_bft_round(&nodes, &all, 0, az_ts, az_act).0 {
        BftActionOutcome::AntiZombieSweepProposed {
            invalidation_txid, ..
        } => invalidation_txid,
        other => panic!("expected AntiZombieSweepProposed, got {other:?}"),
    };

    // C1 ATTACK 2: Even now that batch is `Invalidating`, passing WRONG `invalidation_txid`
    // (`dep_txid`) MUST still be rejected!
    let next_seq2 = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
    let l2_gid = nodes[0].expected_leader(next_seq2, 0);
    let l2_idx = all
        .iter()
        .copied()
        .find(|&i| nodes[i].quorum().local_guardian_id() == Some(l2_gid))
        .unwrap();
    let wrong_inv_prop = nodes[l2_idx]
        .build_proposal(
            0,
            az_ts,
            BftAction::RefundMeltBatch {
                batch_id: batch_id.clone(),
                invalidation_txid: dep_txid,
                observations: unrelated_obs,
            },
        )
        .unwrap();
    assert!(matches!(
        nodes[(l2_idx + 1) % 4].handle_prepare(&wrong_inv_prop),
        Err(FedError::PolicyViolation(_))
    ));

    // 2. 3 single-key guardians partial-sign the anti-zombie sweep, assemble, broadcast, confirm!
    let ps0 = nodes[0].sign_local_anti_zombie_sweep(&batch_id).unwrap();
    let ps1 = nodes[1].sign_local_anti_zombie_sweep(&batch_id).unwrap();
    let ps2 = nodes[2].sign_local_anti_zombie_sweep(&batch_id).unwrap();
    let (assembled_inv_txid, raw_inv_tx) = nodes[0]
        .verify_and_assemble_anti_zombie_sweep(&batch_id, &[ps0, ps1, ps2])
        .unwrap();
    assert_eq!(assembled_inv_txid, inv_txid);
    let inv_tx = Transaction::from_bytes(&raw_inv_tx).unwrap();
    rpc.submit_tx(&inv_tx, true).unwrap();
    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(6);

    let inv_obs: Vec<TxConfirmObservation> = [0, 1, 2]
        .iter()
        .map(|&i| nodes[i].collect_local_tx_observations(&[inv_txid]).unwrap()[0].clone())
        .collect();
    run_bft_round(
        &nodes,
        &all,
        0,
        az_ts,
        BftAction::RefundMeltBatch {
            batch_id: batch_id.clone(),
            invalidation_txid: inv_txid,
            observations: inv_obs,
        },
    );

    // Verify Path A refund succeeded cleanly across all 4 guardians!
    for n in &nodes {
        assert_eq!(n.list_active_melt_batches().unwrap().len(), 0);
        assert_eq!(
            n.get_melt_quote(&melt_quote.quote_id).unwrap().state,
            MeltState::Refunded
        );
        let cs = n
            .check_state(CheckStateRequest {
                tree_id: 0,
                nullifiers: vec![nf_in],
            })
            .unwrap();
        assert_eq!(cs.states, vec![NullifierState::Unspent]);
    }
}

#[test]
fn audit_c2_prepare_lock_unlocks_same_action_higher_view_and_rejects_conflict() {
    use crate::distributed::verify_view_change_quorum;

    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes =
        build_distributed_cluster(Network::Testnet, 3, 4, rpc, TestDigestStarkVerifier, None);
    let all = [0usize, 1, 2, 3];
    let fed_id = nodes[0].federation_id();
    let ts = nodes[0].info().unwrap().epoch_timestamp;

    // View 0 leader proposes act_a -> collects PrepareQc(view=0) -> replicas lock on it!
    let v0_gid = nodes[0].expected_leader(1, 0);
    let v0_idx = all
        .iter()
        .copied()
        .find(|&i| nodes[i].quorum().local_guardian_id() == Some(v0_gid))
        .unwrap();
    let act_a = nodes[v0_idx]
        .build_create_mint_quote_action(&test_mq_req(50_000))
        .unwrap();
    let act_b = nodes[v0_idx]
        .build_create_mint_quote_action(&test_mq_req(77_000))
        .unwrap();
    let prop_a_v0 = nodes[v0_idx].build_proposal(0, ts, act_a.clone()).unwrap();
    let (ad_a, env_a_v0) = prop_a_v0.digests();

    let votes: Vec<PrepareVote> = [0, 1, 2]
        .iter()
        .map(|&i| nodes[i].handle_prepare(&prop_a_v0).unwrap())
        .collect();
    let pqc_a = PrepareQc {
        federation_id: fed_id,
        epoch_seq: 1,
        view: 0,
        proposal_hash: env_a_v0,
        action_digest: ad_a,
        votes,
    };
    for &i in &[0usize, 1, 2] {
        nodes[i].lock_on_prepare_qc(&prop_a_v0, &pqc_a).unwrap();
    }

    // Verify ViewChangeMsg quorum rules (bounded view jump + >= M msgs + extracts high_qc).
    let vc_msgs: Vec<ViewChangeMsg> = [0, 1, 2]
        .iter()
        .map(|&i| nodes[i].build_view_change(1).unwrap())
        .collect();
    // Bounded view-jump check rejects u64::MAX / > 16 view bombs!
    assert!(matches!(
        verify_view_change_quorum(nodes[0].quorum(), &fed_id, 1, 0, 100, &vc_msgs),
        Err(FedError::Quorum(_))
    ));
    // Insufficient (< M) view-change messages rejected!
    assert!(matches!(
        verify_view_change_quorum(nodes[0].quorum(), &fed_id, 1, 0, 1, &vc_msgs[..2]),
        Err(FedError::Quorum(_))
    ));
    let high_qc = verify_view_change_quorum(nodes[0].quorum(), &fed_id, 1, 0, 1, &vc_msgs)
        .unwrap()
        .expect("must extract locked high_qc from view-change quorum");
    assert_eq!(high_qc.action_digest, ad_a);
    assert_eq!(high_qc.prepare_qc.view, 0);
    assert_eq!(high_qc.proposal.as_ref().map(|p| &p.action), Some(&act_a));

    // View 1 leader:
    let v1_gid = nodes[0].expected_leader(1, 1);
    let v1_idx = all
        .iter()
        .copied()
        .find(|&i| nodes[i].quorum().local_guardian_id() == Some(v1_gid))
        .unwrap();

    // 1. Conflicting action `act_b` at view=1 MUST be rejected by locked replicas!
    let prop_b_v1 = nodes[v1_idx].build_proposal(1, ts, act_b).unwrap();
    assert!(matches!(
        nodes[0].handle_prepare(&prop_b_v1),
        Err(FedError::Quorum(_))
    ));

    // 2. Re-proposing the EXACT SAME `act_a` at view=1 (with `high_qc`) MUST succeed without
    //    deadlocking because `action_digest` is independent of `view` and `proposer_id`!
    let prop_a_v1 = nodes[v1_idx]
        .build_proposal_with_high_qc(1, ts, act_a, Some(high_qc.prepare_qc))
        .unwrap();
    assert_eq!(prop_a_v1.action_digest(), ad_a);
    assert_ne!(prop_a_v1.envelope_digest(), env_a_v0);

    let v1_votes: Vec<PrepareVote> = all
        .iter()
        .map(|&i| nodes[i].handle_prepare(&prop_a_v1).unwrap())
        .collect();
    let pqc_v1 = PrepareQc {
        federation_id: fed_id,
        epoch_seq: 1,
        view: 1,
        proposal_hash: prop_a_v1.envelope_digest(),
        action_digest: ad_a,
        votes: v1_votes,
    };
    let v1_pc_votes: Vec<PreCommitVote> = all
        .iter()
        .map(|&i| nodes[i].handle_pre_commit(&prop_a_v1, &pqc_v1).unwrap())
        .collect();
    let pcqc_v1 = PreCommitQc {
        federation_id: fed_id,
        epoch_seq: 1,
        view: 1,
        proposal_hash: prop_a_v1.envelope_digest(),
        action_digest: ad_a,
        votes: v1_pc_votes,
    };
    for &i in &all {
        let (_cv, outcome) = nodes[i]
            .handle_commit(&prop_a_v1, &pqc_v1, &pcqc_v1)
            .unwrap();
        assert!(matches!(outcome, BftActionOutcome::MintQuote(_)));
    }
}

#[test]
fn audit_c4_clock_sample_cross_epoch_replay_rejected() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes =
        build_distributed_cluster(Network::Testnet, 3, 4, rpc, TestDigestStarkVerifier, None);
    let all = [0usize, 1, 2, 3];
    let ts0 = nodes[0].info().unwrap().epoch_timestamp;
    let ts1 = ts0 + 60;

    // Collect 3 clock samples signed for epoch_seq = 1 -> commit succeeds!
    let samples_e1: Vec<(u8, u64, Vec<u8>)> = [0, 1, 2]
        .iter()
        .map(|&i| nodes[i].sign_local_clock_sample(ts1).unwrap())
        .collect();
    run_bft_round(
        &nodes,
        &all,
        0,
        ts1,
        BftAction::AdvanceClock {
            epoch_timestamp: ts1,
            samples: samples_e1.clone(),
        },
    );
    assert_eq!(nodes[0].info().unwrap().epoch_timestamp, ts1);

    // Attempt to replay the SAME `samples_e1` at epoch_seq = 2 -> MUST be rejected!
    let l2_gid = nodes[0].expected_leader(2, 0);
    let l2_idx = all
        .iter()
        .copied()
        .find(|&i| nodes[i].quorum().local_guardian_id() == Some(l2_gid))
        .unwrap();
    let replay_prop = nodes[l2_idx]
        .build_proposal(
            0,
            ts1,
            BftAction::AdvanceClock {
                epoch_timestamp: ts1,
                samples: samples_e1,
            },
        )
        .unwrap();
    assert!(matches!(
        nodes[(l2_idx + 1) % 4].handle_prepare(&replay_prop),
        Err(FedError::Quorum(_))
    ));
}

#[test]
fn audit_h1_byzantine_melt_batch_excessive_fee_and_duplicate_inputs_rejected() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes = build_distributed_cluster(
        Network::Testnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    let all = [0usize, 1, 2, 3];
    let ts = nodes[0].info().unwrap().epoch_timestamp;

    // Fund 120_000 -> Mint -> Melt 50_000.
    let (_quote, _, note_in, _, mint_resp) =
        dist_fund_and_mint_bearer(&nodes, &all, &rpc, ts, 120_000, [0xE5u8; 32], false);
    let melt_quote = dist_create_and_submit_melt(
        &nodes,
        &all,
        ts,
        &note_in,
        mint_resp.new_root,
        "req_h1_melt",
        [0xEEu8; 32],
        50_000,
        [0xE6u8; 32],
    );
    for n in &nodes {
        n.sync_vault_utxos_from_l1().unwrap();
    }
    let legit = nodes[0]
        .build_melt_batch_proposal_action()
        .unwrap()
        .unwrap();
    let (legit_inputs, legit_outputs) = match legit {
        BftAction::ProposeMeltBatch {
            inputs, outputs, ..
        } => (inputs, outputs),
        other => panic!("expected ProposeMeltBatch, got {other:?}"),
    };

    let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
    let leader_gid = nodes[0].expected_leader(next_seq, 0);
    let leader_idx = all
        .iter()
        .copied()
        .find(|&i| nodes[i].quorum().local_guardian_id() == Some(leader_gid))
        .unwrap();

    // H1 ATTACK 1: Omit Hot Pool change and burn 70_000 grains as miner fee!
    let burn_outputs = vec![legit_outputs[0].clone()]; // only 50_000 payout, no change!
    let burn_tx = Transaction {
        inputs: vec![legit_inputs[0].outpoint],
        outputs: burn_outputs.clone(),
        auth: Vec::new(),
        coinbase_height: None,
    };
    let burn_prop = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::ProposeMeltBatch {
                batch_id: "mb_evil_burn".into(),
                melt_quote_ids: vec![melt_quote.quote_id.clone()],
                inputs: legit_inputs.clone(),
                outputs: burn_outputs,
                fee_grains: 70_000,
                change_amount_grains: 0,
                change_out_index: None,
                unsigned_tx_bytes: burn_tx.to_bytes(),
                l1_txid: burn_tx.txid(),
            },
        )
        .unwrap();
    assert!(matches!(
        nodes[(leader_idx + 1) % 4].handle_prepare(&burn_prop),
        Err(FedError::PolicyViolation(_))
    ));

    // H1 ATTACK 2: Duplicate input OutPoint!
    let dup_inputs = vec![legit_inputs[0].clone(), legit_inputs[0].clone()];
    let dup_change_out = Output::new_v2(legit_outputs[1].addr_hash, 185_000);
    let dup_outputs = vec![legit_outputs[0].clone(), dup_change_out];
    let dup_tx = Transaction {
        inputs: dup_inputs.iter().map(|i| i.outpoint).collect(),
        outputs: dup_outputs.clone(),
        auth: Vec::new(),
        coinbase_height: None,
    };
    let dup_prop = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::ProposeMeltBatch {
                batch_id: "mb_evil_dup".into(),
                melt_quote_ids: vec![melt_quote.quote_id],
                inputs: dup_inputs,
                outputs: dup_outputs,
                fee_grains: 5_000,
                change_amount_grains: 185_000,
                change_out_index: Some(1),
                unsigned_tx_bytes: dup_tx.to_bytes(),
                l1_txid: dup_tx.txid(),
            },
        )
        .unwrap();
    assert!(matches!(
        nodes[(leader_idx + 1) % 4].handle_prepare(&dup_prop),
        Err(FedError::PolicyViolation(_))
    ));
}

#[test]
fn audit_h4_idempotent_retry_preserves_original_epoch_sigs_and_m5_budget_and_h6_curves() {
    use crate::vault::{generate_local_guardian_keys_from_seeds, transpose_pubkey_batches};

    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes = build_distributed_cluster(
        Network::Testnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    let all = [0usize, 1, 2, 3];
    let fed_id = nodes[0].federation_id();
    let ts = nodes[0].info().unwrap().epoch_timestamp;

    // 1. Fund -> Mint -> Swap.
    let (_quote, _, note_in, mint_req, mint_resp) =
        dist_fund_and_mint_bearer(&nodes, &all, &rpc, ts, 80_000, [0xF1u8; 32], false);
    assert_eq!(
        nodes[0].cached_mint_response(&mint_req).unwrap(),
        Some(mint_resp.clone())
    );

    let nf_in = note_in.nullifier().unwrap();
    let note_out = Note::new_bearer(fed_id, 0, 79_999, [0xF2u8; 32]).unwrap();
    let cm_out = note_out.commitment().unwrap();
    let bd = compute_swap_bind_digest("req_h4_swap", &[]);
    let stmt = SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf_in],
        out_commitments: vec![cm_out],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 0,
        fee: 1,
        bind_digest: bd,
    };
    let swap_req = SwapRequest {
        request_id: "req_h4_swap".into(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf_in],
        out_commitments: vec![cm_out],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        fee: 1,
        bind_digest: bd,
        stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
        lock_witnesses: vec![],
        recovery_hints: vec![],
    };
    let (swap_out, swap_qc) = run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::Swap {
            req: swap_req.clone(),
        },
    );
    let orig_swap_resp = match swap_out {
        BftActionOutcome::SwapResponse(r) => r,
        other => panic!("expected SwapResponse, got {other:?}"),
    };
    let swap_epoch_seq = swap_qc.epoch_seq;

    // H4 CHECK 1: Re-submitting `BftAction::Swap` at a NEW epoch MUST NOT overwrite
    // `cached_swap_response.guardian_sigs` with signatures for the newer epoch_id!
    run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::Swap {
            req: swap_req.clone(),
        },
    );
    let cached_after = nodes[0]
        .cached_swap_response(&swap_req)
        .unwrap()
        .expect("cached swap must remain present");
    assert_eq!(cached_after.epoch_id, orig_swap_resp.epoch_id);
    let att_orig = EpochAttestation {
        federation_id: fed_id,
        epoch_id: cached_after.epoch_id,
        epoch_timestamp: cached_after.epoch_timestamp,
        tree_id: cached_after.out_tree_id,
        leaf_count: 2,
        anchor_root: cached_after.new_root,
    };
    nodes[0]
        .quorum()
        .verify_epoch_attestation(&att_orig, &cached_after.guardian_sigs)
        .expect("cached swap guardian_sigs must STILL verify against original epoch_id!");

    // H4 CHECK 2: Idempotent `handle_commit` retry at the ALREADY-committed `swap_epoch_seq`
    // MUST return the typed `BftActionOutcome::SwapResponse`, NOT `BftActionOutcome::Applied`!
    let swap_log_entry = nodes[0].bft_log_from(swap_epoch_seq, 1).unwrap().remove(0);
    let (_cv, retry_outcome) = nodes[0]
        .handle_commit(
            &swap_log_entry.proposal,
            &swap_log_entry.prepare_qc,
            &swap_log_entry.pre_commit_qc,
        )
        .unwrap();
    assert!(
        matches!(retry_outcome, BftActionOutcome::SwapResponse(r) if r.epoch_id == orig_swap_resp.epoch_id),
        "handle_commit idempotent retry must return typed SwapResponse"
    );

    // M5 CHECK: Byte-budgeted `bft_log_from_budget` caps response byte size & paginates cleanly!
    let full_log = nodes[0].bft_log_from(1, 100).unwrap();
    assert_eq!(full_log.len(), 5);
    let first_entry_bytes = serde_json::to_vec(&full_log[0]).unwrap().len();
    // Set budget just big enough for 1 entry (< 2 entries) -> must return 1 entry per page!
    let page1 = nodes[0]
        .bft_log_from_budget(1, 100, first_entry_bytes + 32)
        .unwrap();
    assert_eq!(page1.len(), 1);
    assert_eq!(page1[0].epoch_seq, 1);
    // Even with a tiny 1-byte budget, always returns >= 1 entry so sync never stalls!
    let min_page = nodes[0].bft_log_from_budget(2, 100, 1).unwrap();
    assert_eq!(min_page.len(), 1);
    assert_eq!(min_page[0].epoch_seq, 2);

    // H6 CHECK: `transpose_pubkey_batches` curve-validates EVERY pre-derived index (not just 0)!
    let mut bundles = Vec::new();
    for gid in 1..=4u8 {
        let (_, _, b) = generate_local_guardian_keys_from_seeds(
            gid,
            format!("g{gid}"),
            format!("https://g{gid}.test"),
            format!("https://g{gid}-p2p.test"),
            4,
            4,
            [gid + 0x20; 64],
            [gid + 0x60; 64],
            [gid + 0xA0; 32],
        )
        .unwrap();
        bundles.push(b);
    }
    // Valid bundles pass:
    assert!(transpose_pubkey_batches(&bundles).is_ok());
    // Corrupt ONLY index 2 of guardian 3's hot_pubkey_batch (both trivial zero curve and
    // non-curve bytes) -> MUST be rejected!
    bundles[2].hot_pubkey_batch[2] = [0u8; scruple_cash_core::PK_LEN];
    assert!(matches!(
        transpose_pubkey_batches(&bundles),
        Err(FedError::InvalidRequest(_))
    ));
    bundles[2].hot_pubkey_batch[2] = [0xFFu8; scruple_cash_core::PK_LEN];
    assert!(matches!(
        transpose_pubkey_batches(&bundles),
        Err(FedError::InvalidRequest(_))
    ));
}

#[test]
fn distributed_bft_mint_quote_tracks_intermediate_confirmations_before_paid() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes = build_distributed_cluster(
        Network::Testnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    let all = [0usize, 1, 2, 3];
    let ts = nodes[0].info().unwrap().epoch_timestamp;

    // 1. Create a 1_000_000 grain Testnet mint quote (requires 6 confirmations).
    let mq_act = nodes[0]
        .build_create_mint_quote_action(&test_mq_req(1_000_000))
        .unwrap();
    let quote = match run_bft_round(&nodes, &all, 0, ts, mq_act).0 {
        BftActionOutcome::MintQuote(q) => q,
        other => panic!("expected MintQuote, got {other:?}"),
    };
    assert_eq!(quote.state, MintQuoteState::Unpaid);
    assert_eq!(quote.confirmations, 0);
    assert_eq!(quote.required_confirmations, 6);

    let (_, addr_hash) = parse_bech32m_for_network(&quote.address, Network::Testnet).unwrap();

    // 2. Deposit enters mempool (0 confs): `collect_local_deposit_observations` marks SeenMempool
    //    with `l1_txid` populated (without emitting a premature DepositObservation or setting Paid).
    let mem_txid = rpc.inject_mempool_deposit(vec![Output::new_v2(addr_hash, 1_000_000)], 1);
    for n in &nodes {
        let obs = n.collect_local_deposit_observations().unwrap();
        assert!(obs.is_empty(), "0-conf deposit must not emit ready obs");
        let q = n.get_mint_quote(&quote.quote_id).unwrap();
        assert_eq!(q.state, MintQuoteState::SeenMempool);
        assert_eq!(q.confirmations, 0);
        assert_eq!(q.l1_txid, Some(mem_txid));
        assert_eq!(q.credited_grains, 0);
    }

    // 3. Deposit mines into block (1/6 confirmations), then 3 more blocks (4/6 confirmations):
    //    `sync_vault_utxos_from_l1` (which runs on EVERY guardian every 10s) immediately updates
    //    `confirmations` to 1/6 and then 4/6 on ALL 4 guardians while keeping `state = SeenMempool`
    //    and `credited_grains = 0` until BFT `ConfirmDeposit` commits at 6/6!
    let (dep_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(addr_hash, 1_000_000)]);
    for n in &nodes {
        n.sync_vault_utxos_from_l1().unwrap();
        let q = n.get_mint_quote(&quote.quote_id).unwrap();
        assert_eq!(q.state, MintQuoteState::SeenMempool);
        assert_eq!(q.confirmations, 1);
        assert_eq!(q.required_confirmations, 6);
        assert_eq!(q.l1_txid, Some(dep_txid));
        assert_eq!(q.credited_grains, 0);
    }

    rpc.mine_empty_blocks(3); // now 4/6 confirmations (exact user report!)
    for n in &nodes {
        n.sync_vault_utxos_from_l1().unwrap();
        let q = n.get_mint_quote(&quote.quote_id).unwrap();
        assert_eq!(q.state, MintQuoteState::SeenMempool);
        assert_eq!(q.confirmations, 4);
        assert_eq!(q.required_confirmations, 6);
        assert_eq!(q.l1_txid, Some(dep_txid));
        assert_eq!(q.credited_grains, 0);
        assert!(n.collect_local_deposit_observations().unwrap().is_empty());
    }

    // 4. Mine 2 more blocks (6/6 confirmations): guardians emit signed DepositObservations,
    //    BFT commits `ConfirmDeposit`, and subsequent `sync_vault_utxos_from_l1` preserves `Paid`!
    rpc.mine_empty_blocks(2);
    let obs: Vec<DepositObservation> = [0, 1, 2]
        .iter()
        .map(|&i| nodes[i].collect_local_deposit_observations().unwrap()[0].clone())
        .collect();
    assert_eq!(obs[0].confirmations, 6);
    assert_eq!(obs[0].confirmed_grains, 1_000_000);

    run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::ConfirmDeposit {
            quote_id: quote.quote_id.clone(),
            l1_txid: dep_txid,
            confirmed_grains: 1_000_000,
            confirmations: 6,
            credited_outpoints: obs[0].credited_outpoints.clone(),
            observations: obs,
        },
    );
    for n in &nodes {
        n.sync_vault_utxos_from_l1().unwrap();
        let q = n.get_mint_quote(&quote.quote_id).unwrap();
        assert_eq!(q.state, MintQuoteState::Paid);
        assert_eq!(q.confirmations, 6);
        assert_eq!(q.credited_grains, 1_000_000);
        assert_eq!(q.l1_txid, Some(dep_txid));
    }
}

// -----------------------------------------------------------------------
// Pre-Mainnet Audit Wave 1 Regression Tests (C2, C4, C5, C6, C7, H1, H2, H3, H6)
// -----------------------------------------------------------------------

#[test]
fn wave1_c2_c7_h1_vault_isolation_mint_quote_quorum_sigs_and_cold_hd_exhaustion() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes = build_distributed_cluster(
        Network::Testnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    let all = [0usize, 1, 2, 3];
    let ts = nodes[0].info().unwrap().epoch_timestamp;

    // 1. C7 (Distributed): CreateMintQuote collects & persists >= M valid ML-DSA-65 sigs!
    let q1_out = dist_create_mint_quote(&nodes, &all, 0, ts, 500_000);
    for n in &nodes {
        let persisted = n.get_mint_quote(&q1_out.quote_id).unwrap();
        assert!(
            persisted.guardian_sigs.len() >= 3,
            "C7: distributed CreateMintQuote must persist >= M MintQuote attestation sigs"
        );
        n.verify_mint_quote_sigs(&persisted)
            .expect("C7: persisted MintQuote guardian_sigs must verify");
    }

    // 2. C2 (Attack 2A): Byzantine leader reusing `deposit_index = 1` (or `0`, or jumping to `5`)
    //    MUST be rejected during `handle_prepare`!
    let (leader_idx, follower_idx) = dist_leader_and_follower(&nodes, 0);
    for bad_idx in [0u32, 1u32, 5u32] {
        let bad_addr = {
            let mut g = nodes[leader_idx].inner.lock().unwrap();
            g.vault_keys
                .derive_address(VaultTier::HotPayoutPool, bad_idx)
                .unwrap()
                .address
        };
        let evil_prop = nodes[leader_idx]
            .build_proposal(
                0,
                ts,
                BftAction::CreateMintQuote {
                    quote_id: format!("mq_evil_{bad_idx}"),
                    deposit_index: bad_idx,
                    amount_grains: 500_000,
                    created_unix: ts,
                    expiry_unix: ts + 3_600,
                    monitor_until_unix: ts + 3_600 + 86_400,
                    is_hot_address: true,
                    address: bad_addr,
                    claim_pubkey: Some(test_claim_kp().0),
                },
            )
            .unwrap();
        assert!(
            matches!(
                nodes[follower_idx].handle_prepare(&evil_prop),
                Err(FedError::PolicyViolation(_))
            ),
            "C2: bad deposit_index={bad_idx} must be rejected"
        );
    }

    // 3. C2 (Attack 2B): Routing melt batch change or anti-zombie sweep to deposit quote address
    //    (Hot index 1 instead of reserved index 0) MUST be rejected!
    let (_, q1_hash) = parse_bech32m_for_network(&q1_out.address, Network::Testnet).unwrap();
    let _ = dist_fund_and_confirm_deposit(&nodes, &all, &rpc, 0, ts, &q1_out, 500_000, false);
    let (n_in, _, mint_resp) =
        dist_mint_single_bearer(&nodes, &all, 0, ts, &q1_out.quote_id, 500_000, [0xA1; 32]);
    let rx_hash = [0x99u8; 32];
    let melt_q = dist_create_and_submit_melt(
        &nodes,
        &all,
        ts,
        &n_in,
        mint_resp.new_root,
        "req_c2_melt",
        rx_hash,
        100_000,
        [0xA2; 32],
    );
    for n in &nodes {
        n.sync_vault_utxos_from_l1().unwrap();
    }
    let legit = nodes[0]
        .build_melt_batch_proposal_action()
        .unwrap()
        .unwrap();
    let (legit_inputs, legit_fee, legit_chg) = match legit {
        BftAction::ProposeMeltBatch {
            inputs,
            fee_grains,
            change_amount_grains,
            ..
        } => (inputs, fee_grains, change_amount_grains),
        other => panic!("expected ProposeMeltBatch, got {other:?}"),
    };
    // Route change to deposit quote 1's address (`q1_hash`, index 1) instead of Hot index 0!
    let mut hijack_outputs = vec![
        Output::new(ADDR_VERSION_SQISIGN_L1, rx_hash, 100_000),
        Output::new_v2(q1_hash, legit_chg),
    ];
    hijack_outputs.sort();
    let chg_idx = hijack_outputs
        .iter()
        .position(|o| o.addr_hash == q1_hash)
        .unwrap() as u32;
    let hijack_tx = Transaction {
        inputs: legit_inputs.iter().map(|i| i.outpoint).collect(),
        outputs: hijack_outputs.clone(),
        auth: Vec::new(),
        coinbase_height: None,
    };
    let seq2 = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
    let l2_gid = nodes[0].expected_leader(seq2, 0);
    let l2_idx = all
        .iter()
        .copied()
        .find(|&i| nodes[i].quorum().local_guardian_id() == Some(l2_gid))
        .unwrap();
    let hijack_prop = nodes[l2_idx]
        .build_proposal(
            0,
            ts,
            BftAction::ProposeMeltBatch {
                batch_id: "mb_hijack".into(),
                melt_quote_ids: vec![melt_q.quote_id],
                inputs: legit_inputs,
                outputs: hijack_outputs,
                fee_grains: legit_fee,
                change_amount_grains: legit_chg,
                change_out_index: Some(chg_idx),
                unsigned_tx_bytes: hijack_tx.to_bytes(),
                l1_txid: hijack_tx.txid(),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[(l2_idx + 1) % 4].handle_prepare(&hijack_prop),
            Err(FedError::PolicyViolation(_))
        ),
        "C2: change output directed to deposit quote address (index 1) must be rejected"
    );

    // 4. H1 + C7 (Single-host): Cold HD exhaustion refuses silent Hot spill, active unpaid cap
    //    enforces limit, single-host MintQuote carries >= M sigs, AND Hot index 0 stays usable!
    let fx_h1 = build_fixture(
        Network::Testnet,
        3,
        4,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            cfg.hot_signer_policy.hot_pool_cap_grains = 100_000;
            cfg.max_active_unpaid_mint_quotes = 10;
        },
    );
    // Fixture pre-derives 4 cold slots (0, 1, 2, 3) -> indices 1, 2, 3 are valid Cold deposit slots.
    for _ in 0..3 {
        let q = fx_h1
            .engine
            .create_mint_quote(test_mq_req(200_000)) // > hot_pool_cap_grains -> ColdReserve
            .unwrap();
        assert!(q.guardian_sigs.len() >= 3);
        fx_h1.engine.verify_mint_quote_sigs(&q).unwrap();
    }
    // 4th Cold quote MUST fail with PolicyViolation (503) instead of spilling into Hot Pool!
    let err_cold = fx_h1
        .engine
        .create_mint_quote(test_mq_req(200_000))
        .unwrap_err();
    assert!(matches!(err_cold, FedError::PolicyViolation(_)));
    assert_eq!(err_cold.http_status_hint(), 503);

    // Exhaust Hot deposit slots up to active unpaid cap (3 Cold + 7 Hot = 10 active unpaid).
    for _ in 0..7 {
        let _ = fx_h1.engine.create_mint_quote(test_mq_req(50_000)).unwrap();
    }
    // 11th unpaid quote hits max_active_unpaid_mint_quotes cap!
    let err_cap = fx_h1
        .engine
        .create_mint_quote(test_mq_req(50_000))
        .unwrap_err();
    assert!(matches!(err_cap, FedError::PolicyViolation(_)));
}

#[test]
fn wave1_c4_canonical_sorting_distributed_melt_batch_and_multi_input_anti_zombie_sweep() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes = build_distributed_cluster(
        Network::Testnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    let all = [0usize, 1, 2, 3];
    let fed_id = nodes[0].federation_id();
    let ts = nodes[0].info().unwrap().epoch_timestamp;

    // 1. Fund Hot Pool with a small UTXO FIRST (lower OutPoint height=1), then a larger UTXO
    //    (height=2) so we can test BOTH 2 unsorted melts AND a multi-input anti-zombie sweep
    //    where the extra UTXO has a LOWER OutPoint than the batch's first input!
    let mq1 = dist_create_mint_quote(&nodes, &all, 0, ts, 200_000);
    let _ = dist_fund_and_confirm_deposit(&nodes, &all, &rpc, 0, ts, &mq1, 200_000, false);
    let n1 = Note::new_bearer(fed_id, 0, 100_000, [0xC1; 32]).unwrap();
    let n2 = Note::new_bearer(fed_id, 0, 100_000, [0xC2; 32]).unwrap();
    let mint_resp = match run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::Mint {
            req: signed_mint_req(
                &fed_id,
                mq1.quote_id,
                0,
                200_000,
                vec![
                    MintOutputSpec {
                        amount: 100_000,
                        lock_hash: BEARER_LOCK_HASH,
                        note_id: n1.note_id(),
                        recovery_hint: None,
                    },
                    MintOutputSpec {
                        amount: 100_000,
                        lock_hash: BEARER_LOCK_HASH,
                        note_id: n2.note_id(),
                        recovery_hint: None,
                    },
                ],
            ),
        },
    )
    .0
    {
        BftActionOutcome::MintResponse(r) => r,
        other => panic!("{other:?}"),
    };

    // 2. Create 2 melts in deliberately REVERSE addr_hash order: [0xFF; 32] then [0x01; 32]!
    let rx_hi = [0xFFu8; 32];
    let rx_lo = [0x01u8; 32];
    let melt_q1 = match run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        nodes[0]
            .build_create_melt_quote_action(MeltQuoteRequest {
                address: format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &rx_hi),
                amount_grains: 30_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap(),
    )
    .0
    {
        BftActionOutcome::MeltQuote(q) => q,
        other => panic!("{other:?}"),
    };
    let melt_q2 = match run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        nodes[0]
            .build_create_melt_quote_action(MeltQuoteRequest {
                address: format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &rx_lo),
                amount_grains: 40_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap(),
    )
    .0
    {
        BftActionOutcome::MeltQuote(q) => q,
        other => panic!("{other:?}"),
    };

    for (idx, (note, mq, rx, seed)) in [(n1, melt_q1, rx_hi, 0xD1u8), (n2, melt_q2, rx_lo, 0xD2u8)]
        .into_iter()
        .enumerate()
    {
        let chg_amt = 100_000 - (mq.amount_grains + mq.fee_reserve_grains);
        let cm_chg = Note::new_bearer(fed_id, 0, chg_amt, [seed; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let req_id = format!("req_c4_{idx}");
        let bd = compute_melt_bind_digest_with_refund(
            &req_id,
            &mq.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &rx,
            mq.amount_grains,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
            None,
        );
        let stmt = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![note.nullifier().unwrap()],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: mq.amount_grains + mq.fee_reserve_grains,
            fee: 0,
            bind_digest: bd,
        };
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::Melt {
                req: MeltRequest {
                    request_id: req_id,
                    quote_id: mq.quote_id,
                    in_tree_id: 0,
                    out_tree_id: 0,
                    anchor_root: mint_resp.new_root,
                    nullifiers: vec![note.nullifier().unwrap()],
                    out_commitments: vec![cm_chg],
                    in_lock_hashes: vec![BEARER_LOCK_HASH],
                    fee: 0,
                    bind_digest: bd,
                    stark_proof_b64: BASE64_STD
                        .encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                    lock_witnesses: vec![],
                    refund_note_id: None,
                    refund_lock_hash: None,
                    refund_recovery_hint: None,
                    recovery_hints: vec![],
                },
            },
        );
    }

    for n in &nodes {
        n.sync_vault_utxos_from_l1().unwrap();
    }
    let batch_act = nodes[0]
        .build_melt_batch_proposal_action()
        .unwrap()
        .expect("batch proposal must succeed");
    let batch_id = match run_bft_round(&nodes, &all, 0, ts, batch_act).0 {
        BftActionOutcome::MeltBatchProposed { batch_id, .. } => batch_id,
        other => panic!("{other:?}"),
    };
    let p0 = nodes[0].sign_local_melt_batch(&batch_id).unwrap();
    let p1 = nodes[1].sign_local_melt_batch(&batch_id).unwrap();
    let p2 = nodes[2].sign_local_melt_batch(&batch_id).unwrap();
    let (_, raw_tx) = nodes[0]
        .verify_and_assemble_melt_batch(&batch_id, &[p0, p1, p2])
        .unwrap();
    let signed_tx = Transaction::from_bytes(&raw_tx).unwrap();
    assert!(signed_tx.inputs.windows(2).all(|w| w[0] < w[1]));
    assert!(signed_tx.outputs.windows(2).all(|w| w[0] <= w[1]));
    // Must pass Scruple L1 canonical tx validation cleanly!
    rpc.submit_tx(&signed_tx, false)
        .expect("C4: canonically sorted 2-melt distributed batch must pass submit_tx");

    // 3. C4 multi-input anti-zombie sweep: craft a tiny first input at a HIGHER height than an
    //    extra Hot Pool UTXO so canonical input sort places the extra UTXO at index 0!
    let hot0_hash = {
        let mut g = nodes[0].inner.lock().unwrap();
        g.vault_keys
            .derive_address(VaultTier::HotPayoutPool, 0)
            .unwrap()
            .addr_hash
    };
    // Credit extra UTXO at lower height, then tiny UTXO at higher height.
    let (extra_txid, extra_h) =
        rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0_hash, 50_000)]);
    let (tiny_txid, tiny_h) = rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0_hash, 1_000)]);
    assert!(extra_h < tiny_h);
    rpc.mine_empty_blocks(2);
    for n in &nodes {
        n.sync_vault_utxos_from_l1().unwrap();
    }
    let extra_op = OutPoint {
        height: extra_h,
        tx_index: 0,
        out_index: 0,
    };
    let tiny_op = OutPoint {
        height: tiny_h,
        tx_index: 0,
        out_index: 0,
    };
    let tiny_inp = PartialInput {
        outpoint: tiny_op,
        utxo: Utxo {
            txid: tiny_txid,
            output: Output::new_v2(hot0_hash, 1_000),
            is_coinbase: false,
        },
    };
    let _ = extra_txid;
    // Inject a Broadcasting batch whose spent_inputs[0] is tiny_inp (1_000 grains < sweep fee + dust).
    let fake_batch_id = "mb_tiny_az".to_string();
    let fake_batch = StoredMeltBatch {
        batch_id: fake_batch_id.clone(),
        quote_ids: vec![],
        state: MeltBatchState::Broadcast,
        l1_txid: [0x55; 32],
        raw_tx_bytes: vec![],
        spent_inputs: vec![tiny_inp],
        input_derivation_indices: vec![0],
        input_descriptors: vec![],
        change_descriptor: {
            let mut g = nodes[0].inner.lock().unwrap();
            g.vault_keys
                .derive_address(VaultTier::HotPayoutPool, 0)
                .unwrap()
                .descriptor
        },
        change_derivation_index: 0,
        change_amount_grains: 0,
        change_out_index: None,
        fee_grains: 500,
        rbf_count: 0,
        broadcast_epoch_ts: ts,
        last_retry_epoch_ts: ts,
        pending_rbf_txid: None,
        pending_rbf_raw_tx_bytes: None,
        pending_rbf_fee_grains: None,
        pending_rbf_change_amount_grains: None,
        pending_rbf_change_out_index: None,
        invalidation_txid: None,
        invalidation_raw_tx_bytes: None,
        invalidation_reserved_outpoints: vec![],
    };
    for n in &nodes {
        let wtx = n.storage.begin_write().unwrap();
        FedStorage::write_melt_batch_in_wtx(&wtx, &fake_batch).unwrap();
        wtx.commit().unwrap();
    }

    let az_ts = ts + nodes[0].config().l1_policy.melt_timeout_secs + 60;
    for n in &nodes {
        n.set_consensus_timestamp_for_test(az_ts).unwrap();
    }
    let unconf_obs: Vec<TxConfirmObservation> = [0, 1, 2]
        .iter()
        .map(|&i| {
            nodes[i]
                .collect_local_tx_observations(&[fake_batch.l1_txid])
                .unwrap()[0]
                .clone()
        })
        .collect();
    let az_act = nodes[0]
        .build_anti_zombie_proposal_action(&fake_batch_id, unconf_obs)
        .unwrap()
        .expect("multi-input anti-zombie proposal must succeed");
    run_bft_round(&nodes, &all, 0, az_ts, az_act);
    // Verify extra_op (at sorted position 0, NOT tiny_op!) was properly reserved in invalidation_reserved_outpoints!
    let stored_az = nodes[0]
        .storage
        .load_melt_batch(&fake_batch_id)
        .unwrap()
        .unwrap();
    assert_eq!(stored_az.invalidation_reserved_outpoints, vec![extra_op]);

    let az0 = nodes[0]
        .sign_local_anti_zombie_sweep(&fake_batch_id)
        .unwrap();
    let az1 = nodes[1]
        .sign_local_anti_zombie_sweep(&fake_batch_id)
        .unwrap();
    let az2 = nodes[2]
        .sign_local_anti_zombie_sweep(&fake_batch_id)
        .unwrap();
    let (_, az_raw) = nodes[0]
        .verify_and_assemble_anti_zombie_sweep(&fake_batch_id, &[az0, az1, az2])
        .unwrap();
    let az_tx = Transaction::from_bytes(&az_raw).unwrap();
    assert_eq!(az_tx.inputs, vec![extra_op, tiny_op]);
    rpc.submit_tx(&az_tx, true)
        .expect("C4: sorted multi-input anti-zombie sweep must pass submit_tx");
}

#[test]
fn wave1_c5_h2_h3_h6_reorg_reservation_inflight_conservation_fast_cap_and_exact_swap_fee() {
    let fx = build_fixture(
        Network::Testnet,
        3,
        4,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            cfg.l1_policy.fast_confirmations = Some(1);
            cfg.l1_policy.fast_mint_max_grains = 10_000;
            cfg.l1_policy.standard_confirmations = 6;
            cfg.fees.swap_fee_grains = 1;
            cfg.hot_signer_policy.hot_pool_cap_grains = 50_000_000;
        },
    );
    let fed_id = fx.engine.federation_id();

    // 1. H3: Small quote (5_000 <= fast_mint_max_grains) overpaid with 500_000 (> 10_000) MUST
    //    NOT credit at 1 confirmation — must wait for standard_confirmations (6)!
    let small_q = fx.engine.create_mint_quote(test_mq_req(5_000)).unwrap();
    assert_eq!(small_q.required_confirmations, 1);
    let (_, small_hash) = parse_bech32m_for_network(&small_q.address, Network::Testnet).unwrap();
    let (_overpay_txid, _) = fx
        .rpc
        .credit_confirmed_outputs(vec![Output::new_v2(small_hash, 500_000)]);
    fx.engine.tick_l1_sync().unwrap();
    let after_1 = fx.engine.get_mint_quote(&small_q.quote_id).unwrap();
    assert_eq!(
        after_1.state,
        MintQuoteState::SeenMempool,
        "H3: overpaid small quote must NOT become Paid at 1 conf"
    );
    assert_eq!(after_1.credited_grains, 0);

    fx.rpc.mine_empty_blocks(5); // now 6 confs >= std_confs
    fx.engine.tick_l1_sync().unwrap();
    let after_6 = fx.engine.get_mint_quote(&small_q.quote_id).unwrap();
    assert_eq!(after_6.state, MintQuoteState::Paid);
    assert_eq!(after_6.credited_grains, 500_000);

    // Mint two 250_000-grain notes from the 500_000-grain deposit.
    let n1 = Note::new_bearer(fed_id, 0, 250_000, [0xB1; 32]).unwrap();
    let n2 = Note::new_bearer(fed_id, 0, 250_000, [0xB2; 32]).unwrap();
    let mint_resp = fx
        .engine
        .mint(signed_mint_req(
            &fed_id,
            small_q.quote_id,
            0,
            500_000,
            vec![
                MintOutputSpec {
                    amount: 250_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: n1.note_id(),
                    recovery_hint: None,
                },
                MintOutputSpec {
                    amount: 250_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: n2.note_id(),
                    recovery_hint: None,
                },
            ],
        ))
        .unwrap();

    // 2. H6: Exact swap fee check — overpaid swap fee (100 != 1) MUST be rejected!
    let n_out = Note::new_bearer(fed_id, 0, 249_900, [0xB3; 32]).unwrap();
    let bd_swap = compute_swap_bind_digest("req_h6_overfee", &[]);
    let stmt_swap = SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![n1.nullifier().unwrap()],
        out_commitments: vec![n_out.commitment().unwrap()],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 0,
        fee: 100,
        bind_digest: bd_swap,
    };
    let err_h6 = fx
        .engine
        .swap(SwapRequest {
            request_id: "req_h6_overfee".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![n1.nullifier().unwrap()],
            out_commitments: vec![n_out.commitment().unwrap()],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 100,
            bind_digest: bd_swap,
            stark_proof_b64: BASE64_STD
                .encode(TestDigestStarkVerifier::make_test_proof(&stmt_swap)),
            lock_witnesses: vec![],
            recovery_hints: vec![],
        })
        .unwrap_err();
    assert!(
        matches!(err_h6, FedError::InvalidRequest(_)),
        "H6: overpaid swap fee must be rejected"
    );

    // 3. H2 + C5: Submit melt 1 (100_000 payout), broadcast batch mb_1, mine to 1/6 confs,
    //    sync UTXOs (mb_1's 500_000 input leaves VAULT_UTXOS_TABLE, Hot change ~398_000 enters).
    //    Submit melt 2 (50_000 payout) while mb_1 is at 1/6 confs -> MUST NOT trip circuit breaker!
    let rx_addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &[0x44; 32]);
    let mq1 = fx
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: rx_addr.clone(),
            amount_grains: 100_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let cm_c1 = Note::new_bearer(fed_id, 0, 145_000, [0xB4; 32])
        .unwrap()
        .commitment()
        .unwrap();
    let bd1 = compute_melt_bind_digest_with_refund(
        "req_h2_m1",
        &mq1.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &[0x44; 32],
        100_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
        None,
    );
    let stmt1 = SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![n1.nullifier().unwrap()],
        out_commitments: vec![cm_c1],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 105_000,
        fee: 0,
        bind_digest: bd1,
    };
    fx.engine
        .melt(MeltRequest {
            request_id: "req_h2_m1".into(),
            quote_id: mq1.quote_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![n1.nullifier().unwrap()],
            out_commitments: vec![cm_c1],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bd1,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt1)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .unwrap();
    let rep1 = fx.engine.tick_melt_batch().unwrap();
    let mb1_id = rep1.batch_id.expect("mb1 broadcast");
    let mb1_input_op = fx
        .engine
        .storage
        .load_melt_batch(&mb1_id)
        .unwrap()
        .unwrap()
        .spent_inputs[0]
        .outpoint;

    // Mine mb1 into 1 block (< 6 std_confs) and sync UTXOs (mb1_input_op is removed from VAULT_UTXOS_TABLE).
    fx.rpc.mine_mempool_block();
    fx.engine.tick_l1_sync().unwrap();
    assert!(
        !fx.engine
            .storage
            .list_vault_utxos()
            .unwrap()
            .iter()
            .any(|u| u.outpoint == mb1_input_op),
        "spent input should be gone while mb1 is mined at 1 conf"
    );
    // C5 test: 1-block reorg orphans mb1's block -> mb1_input_op reappears in rpc.utxos(),
    // and BOTH sync_vault_utxos_from_l1() and tick_l1_sync() MUST preserve reserved_by_batch = Some(mb1_id)!
    fx.rpc.simulate_reorg(1, 1);
    fx.engine.sync_vault_utxos_from_l1().unwrap();
    let reorg_utxo = fx
        .engine
        .storage
        .list_vault_utxos()
        .unwrap()
        .into_iter()
        .find(|u| u.outpoint == mb1_input_op)
        .expect("C5: orphaned input must reappear in VAULT_UTXOS_TABLE");
    assert_eq!(
        reorg_utxo.reserved_by_batch.as_deref(),
        Some(mb1_id.as_str()),
        "C5: sync_vault_utxos_from_l1 MUST preserve active batch reservation across reorg"
    );

    // Re-broadcast & mine mb1 to 1/6 confs again (via tick_l1_sync retry + 1 mempool block) to verify H2!
    fx.engine.tick_l1_sync().unwrap();
    fx.rpc.mine_mempool_block();
    fx.engine.tick_l1_sync().unwrap();
    let solv = fx.engine.solvency_snapshot().unwrap();
    assert!(
        solv.is_solvent,
        "H2: federation must remain solvent while mb1 is confirming at 1/6 confs"
    );

    // Now submit 2nd melt while mb1 is STILL at 1/6 confs -> must succeed without tripping circuit breaker!
    let mq2 = fx
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: rx_addr,
            amount_grains: 50_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let cm_c2 = Note::new_bearer(fed_id, 0, 195_000, [0xB5; 32])
        .unwrap()
        .commitment()
        .unwrap();
    let bd2 = compute_melt_bind_digest_with_refund(
        "req_h2_m2",
        &mq2.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &[0x44; 32],
        50_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
        None,
    );
    let stmt2 = SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![n2.nullifier().unwrap()],
        out_commitments: vec![cm_c2],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 55_000,
        fee: 0,
        bind_digest: bd2,
    };
    fx.engine
        .melt(MeltRequest {
            request_id: "req_h2_m2".into(),
            quote_id: mq2.quote_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![n2.nullifier().unwrap()],
            out_commitments: vec![cm_c2],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: bd2,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt2)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .unwrap();
    let rep2 = fx
        .engine
        .tick_melt_batch()
        .expect("H2: 2nd melt while 1st batch is at 1/6 confs must NOT trip circuit breaker");
    assert!(rep2.batch_id.is_some());
    assert!(
        !fx.engine
            .solvency_snapshot()
            .unwrap()
            .circuit_breaker_tripped
    );
}

#[test]
fn wave1_c6_single_host_swap_and_melt_reject_sunset_pruned_tree_under_lock() {
    use std::sync::{Arc, OnceLock};

    type EngineRef = Arc<OnceLock<Arc<FederationEngine<MockScrupleL1Rpc, PruneRacingVerifier>>>>;

    #[derive(Clone)]
    struct PruneRacingVerifier {
        engine_slot: EngineRef,
        trigger_prune: Arc<std::sync::atomic::AtomicBool>,
    }

    impl StarkVerifier for PruneRacingVerifier {
        fn verify_swap_melt(
            &self,
            statement: &SwapMeltStatement,
            proof_bytes: &[u8],
        ) -> FedResult<()> {
            TestDigestStarkVerifier.verify_swap_melt(statement, proof_bytes)?;
            if self
                .trigger_prune
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                if let Some(eng) = self.engine_slot.get() {
                    // Simulate concurrent `tick_l1_sync()` pruning sunset Tree 0 while
                    // `swap()` / `melt()` is off-lock in STARK verification!
                    let rep = eng.tick_l1_sync().unwrap();
                    assert_eq!(rep.trees_auto_pruned, 1);
                }
            }
            Ok(())
        }
    }

    let engine_slot: EngineRef = Arc::new(OnceLock::new());
    let trigger_prune = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let verifier = PruneRacingVerifier {
        engine_slot: Arc::clone(&engine_slot),
        trigger_prune: Arc::clone(&trigger_prune),
    };
    let fx = build_fixture(
        Network::Devnet,
        3,
        4,
        FedStorage::in_memory().unwrap(),
        verifier,
        |cfg| {
            cfg.tree_sunset_secs = 10;
        },
    );
    let engine = Arc::new(fx.engine);
    engine_slot.set(Arc::clone(&engine)).ok().unwrap();
    let fed_id = engine.federation_id();

    // Mint 2 notes on Tree 0, spend note_spent via swap so its nullifier is in SPENT_NULLIFIERS_TABLE.
    let q = engine.create_mint_quote(test_mq_req(200_000)).unwrap();
    let (_, qh) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
    fx.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(qh, 200_000)]);
    fx.rpc.mine_empty_blocks(2);
    engine.tick_l1_sync().unwrap();
    let n_dust = Note::new_bearer(fed_id, 0, 10_000, [0x71; 32]).unwrap();
    let n_spent = Note::new_bearer(fed_id, 0, 190_000, [0x72; 32]).unwrap();
    let mint_resp = engine
        .mint(signed_mint_req(
            &fed_id,
            q.quote_id,
            0,
            200_000,
            vec![
                MintOutputSpec {
                    amount: 10_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: n_dust.note_id(),
                    recovery_hint: None,
                },
                MintOutputSpec {
                    amount: 190_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: n_spent.note_id(),
                    recovery_hint: None,
                },
            ],
        ))
        .unwrap();

    // Spend n_spent legitimately on Tree 0 first.
    let n_legit_out = Note::new_bearer(fed_id, 0, 189_999, [0x73; 32]).unwrap();
    let bd_legit = compute_swap_bind_digest("req_c6_legit", &[]);
    let stmt_legit = SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![n_spent.nullifier().unwrap()],
        out_commitments: vec![n_legit_out.commitment().unwrap()],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 0,
        fee: 1,
        bind_digest: bd_legit,
    };
    let swap_resp = engine
        .swap(SwapRequest {
            request_id: "req_c6_legit".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_resp.new_root,
            nullifiers: vec![n_spent.nullifier().unwrap()],
            out_commitments: vec![n_legit_out.commitment().unwrap()],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 1,
            bind_digest: bd_legit,
            stark_proof_b64: BASE64_STD
                .encode(TestDigestStarkVerifier::make_test_proof(&stmt_legit)),
            lock_witnesses: vec![],
            recovery_hints: vec![],
        })
        .unwrap();

    // Force-rotate Tree 0 -> Retired (Tree 1 is now Active) and advance past sunset_unix!
    assert_eq!(engine.maybe_rotate_active_tree(true).unwrap(), Some(1));
    let ts_now = engine.info().unwrap().epoch_timestamp;
    engine
        .set_consensus_timestamp_for_test(ts_now + 20)
        .unwrap();

    // Arm the TOCTOU prune race: during off-lock STARK verification, Tree 0 gets auto-pruned
    // and its SPENT_NULLIFIERS_TABLE partition is wiped. The attacker tries to double-spend
    // `[n_dust, n_spent]` into active Tree 1!
    trigger_prune.store(true, std::sync::atomic::Ordering::SeqCst);
    let n_steal = Note::new_bearer(fed_id, 1, 199_999, [0x74; 32]).unwrap();
    let bd_attack = compute_swap_bind_digest("req_c6_toctou", &[]);
    let stmt_attack = SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 1,
        anchor_root: swap_resp.new_root,
        nullifiers: vec![n_dust.nullifier().unwrap(), n_spent.nullifier().unwrap()],
        out_commitments: vec![n_steal.commitment().unwrap()],
        in_lock_hashes: vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
        melt_amount: 0,
        fee: 1,
        bind_digest: bd_attack,
    };
    let res = engine.swap(SwapRequest {
        request_id: "req_c6_toctou".into(),
        in_tree_id: 0,
        out_tree_id: 1,
        anchor_root: swap_resp.new_root,
        nullifiers: vec![n_dust.nullifier().unwrap(), n_spent.nullifier().unwrap()],
        out_commitments: vec![n_steal.commitment().unwrap()],
        in_lock_hashes: vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
        fee: 1,
        bind_digest: bd_attack,
        stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt_attack)),
        lock_witnesses: vec![],
        recovery_hints: vec![],
    });
    assert!(
        matches!(res, Err(FedError::PrunedTree(0))),
        "C6: single-host swap racing against sunset prune MUST fail with PrunedTree(0), got {res:?}"
    );

    // Also verify single-host `melt()` racing against sunset prune rejects with PrunedTree(0)!
    let engine_slot2: EngineRef = Arc::new(OnceLock::new());
    let trigger_prune2 = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let verifier2 = PruneRacingVerifier {
        engine_slot: Arc::clone(&engine_slot2),
        trigger_prune: Arc::clone(&trigger_prune2),
    };
    let fx2 = build_fixture(
        Network::Devnet,
        3,
        4,
        FedStorage::in_memory().unwrap(),
        verifier2,
        |cfg| {
            cfg.tree_sunset_secs = 10;
        },
    );
    let engine2 = Arc::new(fx2.engine);
    engine_slot2.set(Arc::clone(&engine2)).ok().unwrap();
    let fed2 = engine2.federation_id();
    let q2 = engine2.create_mint_quote(test_mq_req(200_000)).unwrap();
    let (_, qh2) = parse_bech32m_for_network(&q2.address, Network::Devnet).unwrap();
    fx2.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(qh2, 200_000)]);
    fx2.rpc.mine_empty_blocks(2);
    engine2.tick_l1_sync().unwrap();
    let nm = Note::new_bearer(fed2, 0, 200_000, [0x75; 32]).unwrap();
    let mr2 = engine2
        .mint(signed_mint_req(
            &fed2,
            q2.quote_id,
            0,
            200_000,
            vec![MintOutputSpec {
                amount: 200_000,
                lock_hash: BEARER_LOCK_HASH,
                note_id: nm.note_id(),
                recovery_hint: None,
            }],
        ))
        .unwrap();
    assert_eq!(engine2.maybe_rotate_active_tree(true).unwrap(), Some(1));
    let ts2 = engine2.info().unwrap().epoch_timestamp;
    engine2.set_consensus_timestamp_for_test(ts2 + 20).unwrap();
    let rx_m = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x33; 32]);
    let mq_m = engine2
        .create_melt_quote(MeltQuoteRequest {
            address: rx_m,
            amount_grains: 50_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let cm_mchg = Note::new_bearer(fed2, 1, 145_000, [0x76; 32])
        .unwrap()
        .commitment()
        .unwrap();
    let bd_m = compute_melt_bind_digest_with_refund(
        "req_c6_melt_race",
        &mq_m.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &[0x33; 32],
        50_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
        None,
    );
    let stmt_m = SwapMeltStatement {
        federation_id: fed2,
        in_tree_id: 0,
        out_tree_id: 1,
        anchor_root: mr2.new_root,
        nullifiers: vec![nm.nullifier().unwrap()],
        out_commitments: vec![cm_mchg],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 55_000,
        fee: 0,
        bind_digest: bd_m,
    };
    trigger_prune2.store(true, std::sync::atomic::Ordering::SeqCst);
    let melt_res = engine2.melt(MeltRequest {
        request_id: "req_c6_melt_race".into(),
        quote_id: mq_m.quote_id,
        in_tree_id: 0,
        out_tree_id: 1,
        anchor_root: mr2.new_root,
        nullifiers: vec![nm.nullifier().unwrap()],
        out_commitments: vec![cm_mchg],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        fee: 0,
        bind_digest: bd_m,
        stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt_m)),
        lock_witnesses: vec![],
        refund_note_id: None,
        refund_lock_hash: None,
        refund_recovery_hint: None,
        recovery_hints: vec![],
    });
    assert!(
        matches!(melt_res, Err(FedError::PrunedTree(0))),
        "C6: single-host melt racing against sunset prune MUST fail with PrunedTree(0), got {melt_res:?}"
    );
}

#[test]
fn wave2_c1_precommit_follower_lock_and_bound_high_qc_action_digest() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes =
        build_distributed_cluster(Network::Testnet, 3, 4, rpc, TestDigestStarkVerifier, None);
    let fed_id = nodes[0].federation_id();
    let ts = nodes[0].info().unwrap().epoch_timestamp;

    let v0_gid = nodes[0].expected_leader(1, 0);
    let v0_idx = (0..4)
        .find(|&i| nodes[i].quorum().local_guardian_id() == Some(v0_gid))
        .unwrap();
    let follower_idx = (v0_idx + 1) % 4;
    let third_idx = (v0_idx + 2) % 4;

    let act_a = nodes[v0_idx]
        .build_create_mint_quote_action(&test_mq_req(42_000))
        .unwrap();
    let act_b = nodes[v0_idx]
        .build_create_mint_quote_action(&test_mq_req(99_000))
        .unwrap();
    let prop_a = nodes[v0_idx].build_proposal(0, ts, act_a).unwrap();
    let (ad_a, env_a) = prop_a.digests();

    // Phase 1: Prepare -> valid PrepareQc(prop_a)
    let pv0 = nodes[v0_idx].handle_prepare(&prop_a).unwrap();
    let pv1 = nodes[follower_idx].handle_prepare(&prop_a).unwrap();
    let pv2 = nodes[third_idx].handle_prepare(&prop_a).unwrap();
    let pqc_a = PrepareQc {
        federation_id: fed_id,
        epoch_seq: 1,
        view: 0,
        proposal_hash: env_a,
        action_digest: ad_a,
        votes: vec![pv0.clone(), pv1.clone(), pv2.clone()],
    };

    // C1 CHECK 1: Leader attempting handle_commit with empty/missing PreCommitQc MUST fail
    // without mutating `redb` or advancing `current_epoch_seq`!
    let empty_pcqc = PreCommitQc {
        federation_id: fed_id,
        epoch_seq: 1,
        view: 0,
        proposal_hash: env_a,
        action_digest: ad_a,
        votes: vec![],
    };
    assert!(matches!(
        nodes[follower_idx].handle_commit(&prop_a, &pqc_a, &empty_pcqc),
        Err(FedError::Quorum(_))
    ));
    assert_eq!(
        nodes[follower_idx]
            .bft_replica_state()
            .unwrap()
            .current_epoch_seq,
        0,
        "C1: failed handle_commit without PreCommitQc must not advance epoch_seq"
    );

    // C1 CHECK 2: Disguising Phase-1 PrepareVote signatures as Phase-2 PreCommitVotes MUST fail
    // (distinct domain tag `DOMAIN_BFT_PRECOMMIT`)!
    let forged_pcqc = PreCommitQc {
        federation_id: fed_id,
        epoch_seq: 1,
        view: 0,
        proposal_hash: env_a,
        action_digest: ad_a,
        votes: vec![pv0.clone(), pv1.clone(), pv2.clone()]
            .into_iter()
            .map(|v| PreCommitVote {
                federation_id: v.federation_id,
                epoch_seq: v.epoch_seq,
                view: v.view,
                proposal_hash: v.proposal_hash,
                action_digest: v.action_digest,
                voter_id: v.voter_id,
                sig: v.sig,
            })
            .collect(),
    };
    assert!(matches!(
        nodes[follower_idx].handle_commit(&prop_a, &pqc_a, &forged_pcqc),
        Err(FedError::Quorum(_))
    ));

    // M1C CHECK: Oversized PrepareQc.votes (> N) MUST be rejected!
    let mut oversized_pqc = pqc_a.clone();
    oversized_pqc.votes.push(pv0.clone());
    oversized_pqc.votes.push(pv1.clone());
    assert!(matches!(
        nodes[follower_idx].handle_pre_commit(&prop_a, &oversized_pqc),
        Err(FedError::Quorum(_))
    ));

    // C1 CHECK 3: Tampering `PrepareQc.action_digest` MUST break `PrepareQc::verify()`!
    let mut tampered_pqc = pqc_a.clone();
    tampered_pqc.action_digest[0] ^= 0xFF;
    assert!(matches!(
        tampered_pqc.verify(
            nodes[0].quorum(),
            &fed_id,
            1,
            0,
            &env_a,
            &tampered_pqc.action_digest
        ),
        Err(FedError::Quorum(_))
    ));

    // C1 CHECK 4: Follower calls `handle_pre_commit` -> durably locks `locked_action_digest`
    // in `redb` -> rejects conflicting proposal `prop_b_v1` at `view + 1` (both bare AND
    // carrying mismatched `high_qc = Some(pqc_a)`)!
    let _pcv1 = nodes[follower_idx]
        .handle_pre_commit(&prop_a, &pqc_a)
        .unwrap();
    let locked_state = nodes[follower_idx].bft_replica_state().unwrap();
    assert_eq!(locked_state.locked_action_digest, Some(ad_a));
    assert_eq!(locked_state.locked_view, 0);

    let v1_gid = nodes[0].expected_leader(1, 1);
    let v1_idx = (0..4)
        .find(|&i| nodes[i].quorum().local_guardian_id() == Some(v1_gid))
        .unwrap();
    let prop_b_v1 = nodes[v1_idx].build_proposal(1, ts, act_b.clone()).unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_b_v1),
            Err(FedError::Quorum(_))
        ),
        "C1: follower locked via PreCommit MUST reject conflicting proposal at view+1"
    );
    // Even attaching a genuine `high_qc` (`pqc_a`) with mismatched `action_digest` MUST fail!
    let prop_b_with_wrong_hqc = nodes[v1_idx]
        .build_proposal_with_high_qc(1, ts, act_b, Some(pqc_a))
        .unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_b_with_wrong_hqc),
            Err(FedError::Quorum(_))
        ),
        "C1: proposal carrying high_qc with mismatched action_digest MUST be rejected"
    );
}

#[test]
fn wave2_c3_governance_certs_fabricated_utxo_and_anti_zombie_guards() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes = build_distributed_cluster(
        Network::Testnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    let all = [0usize, 1, 2, 3];
    let fed_id = nodes[0].federation_id();
    let ts = nodes[0].info().unwrap().epoch_timestamp;

    // Helper: find current leader & follower for next epoch
    let leader_and_follower = |n: &[FederationEngine<
        MockScrupleL1Rpc,
        TestDigestStarkVerifier,
    >]| { dist_leader_and_follower(n, 0) };

    // --- C3A/3B: Governance actions require valid >= M GovernanceCert ---
    let (lidx, fidx) = leader_and_follower(&nodes);
    let target_fed = [0x44; 32];
    let deadline = ts + 10_000;

    // 1. Empty / < M GovernanceCert on EnterMigrating & ResetCircuitBreaker MUST fail!
    let empty_mig_cert = GovernanceCert {
        federation_id: fed_id,
        action_kind: GovernanceActionKind::EnterMigrating,
        payload_hash: GovernanceCert::payload_hash_enter_migrating(&target_fed, deadline),
        nonce: 1,
        max_epoch_seq: 100,
        sigs: vec![],
    };
    let bad_mig = nodes[lidx]
        .build_proposal(
            0,
            ts,
            BftAction::EnterMigrating {
                target_fed_id: target_fed,
                deadline_unix: deadline,
                gov_cert: empty_mig_cert,
            },
        )
        .unwrap();
    assert!(matches!(
        nodes[fidx].handle_prepare(&bad_mig),
        Err(FedError::Quorum(_))
    ));

    let bad_rcb_cert = GovernanceCert::sign_with_quorums(
        fed_id,
        GovernanceActionKind::ResetCircuitBreaker,
        GovernanceCert::payload_hash_reset_circuit_breaker(),
        2,
        100,
        &[nodes[0].quorum(), nodes[1].quorum()], // only 2 < 3!
    )
    .unwrap();
    let bad_rcb = nodes[lidx]
        .build_proposal(
            0,
            ts,
            BftAction::ResetCircuitBreaker {
                gov_cert: bad_rcb_cert,
            },
        )
        .unwrap();
    assert!(matches!(
        nodes[fidx].handle_prepare(&bad_rcb),
        Err(FedError::Quorum(_))
    ));

    // Force RotateTree without GovernanceCert MUST fail!
    let bad_rot = nodes[lidx]
        .build_proposal(
            0,
            ts,
            BftAction::RotateTree {
                force: true,
                gov_cert: None,
            },
        )
        .unwrap();
    assert!(matches!(
        nodes[fidx].handle_prepare(&bad_rot),
        Err(FedError::PolicyViolation(_))
    ));

    // Valid 3-of-4 GovernanceCert for ResetCircuitBreaker MUST succeed!
    let valid_rcb_cert = GovernanceCert::sign_with_quorums(
        fed_id,
        GovernanceActionKind::ResetCircuitBreaker,
        GovernanceCert::payload_hash_reset_circuit_breaker(),
        3,
        100,
        &[nodes[0].quorum(), nodes[1].quorum(), nodes[2].quorum()],
    )
    .unwrap();
    run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::ResetCircuitBreaker {
            gov_cert: valid_rcb_cert,
        },
    );

    // --- Setup a real queued melt for C3D (fabricated UTXO) and C3C (anti-zombie guards) ---
    let (_mq, _, note, _, mint_resp) =
        dist_fund_and_mint_bearer(&nodes, &all, &rpc, ts, 200_000, [0xC3; 32], true);
    let rx_hash = [0x91; 32];
    let mlq = dist_create_and_submit_melt(
        &nodes,
        &all,
        ts,
        &note,
        mint_resp.new_root,
        "req_c3_melt",
        rx_hash,
        50_000,
        [0xC4; 32],
    );
    for n in &nodes {
        n.sync_vault_utxos_from_l1().unwrap();
    }

    // --- C3D: Fabricated / nonexistent OutPoint in ProposeMeltBatch MUST be rejected! ---
    let hot0_hash = {
        let mut g = nodes[0].inner.lock().unwrap();
        g.vault_keys
            .derive_address(VaultTier::HotPayoutPool, 0)
            .unwrap()
            .addr_hash
    };
    let fake_op = OutPoint {
        height: 999_999,
        tx_index: 7,
        out_index: 0,
    };
    let fake_input = PartialInput {
        outpoint: fake_op,
        utxo: Utxo {
            txid: [0xFE; 32],
            output: Output::new_v2(hot0_hash, 100_000),
            is_coinbase: false,
        },
    };
    let est_fee =
        crate::vault::estimate_multisig_tx_fee(1, 2, 3, 4, &nodes[0].config().hot_signer_policy)
            .max(nodes[0].config().hot_signer_policy.min_tx_fee_grains);
    let change_amt = 100_000 - 50_000 - est_fee;
    let mut fake_outs = vec![
        Output::new_v1(rx_hash, 50_000),
        Output::new_v2(hot0_hash, change_amt),
    ];
    fake_outs.sort();
    let chg_idx = fake_outs
        .iter()
        .position(|o| o.addr_hash == hot0_hash && o.amount == change_amt)
        .unwrap() as u32;
    let fake_tx = Transaction {
        inputs: vec![fake_op],
        outputs: fake_outs.clone(),
        auth: vec![],
        coinbase_height: None,
    };
    let (lidx2, fidx2) = leader_and_follower(&nodes);
    let fabricated_prop = nodes[lidx2]
        .build_proposal(
            0,
            ts,
            BftAction::ProposeMeltBatch {
                batch_id: "mb_fabricated_utxo".into(),
                melt_quote_ids: vec![mlq.quote_id.clone()],
                inputs: vec![fake_input],
                outputs: fake_outs,
                fee_grains: est_fee,
                change_amount_grains: change_amt,
                change_out_index: Some(chg_idx),
                unsigned_tx_bytes: fake_tx.to_bytes(),
                l1_txid: fake_tx.txid(),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[fidx2].handle_prepare(&fabricated_prop),
            Err(FedError::PolicyViolation(_))
        ),
        "C3D: ProposeMeltBatch with fabricated OutPoint MUST be rejected!"
    );

    // Now propose a LEGITIMATE melt batch, then test C3C anti-zombie guards!
    let real_batch_act = nodes[0]
        .build_melt_batch_proposal_action()
        .unwrap()
        .expect("must build real melt batch");
    let (batch_id, batch_txid) = match run_bft_round(&nodes, &all, 0, ts, real_batch_act).0 {
        BftActionOutcome::MeltBatchProposed { batch_id, l1_txid } => (batch_id, l1_txid),
        other => panic!("expected MeltBatchProposed, got {other:?}"),
    };
    let unconf_obs: Vec<TxConfirmObservation> = [0, 1, 2]
        .iter()
        .map(|&i| {
            nodes[i]
                .collect_local_tx_observations(&[batch_txid])
                .unwrap()[0]
                .clone()
        })
        .collect();

    // C3C CHECK 1: ProposeAntiZombieSweep BEFORE `melt_timeout_secs` (at `ts`) MUST be rejected!
    let early_az_act = nodes[0]
        .build_anti_zombie_proposal_action(&batch_id, unconf_obs.clone())
        .unwrap()
        .unwrap();
    let (lidx3, fidx3) = leader_and_follower(&nodes);
    let early_az_prop = nodes[lidx3]
        .build_proposal(0, ts, early_az_act.clone())
        .unwrap();
    assert!(
        matches!(
            nodes[fidx3].handle_prepare(&early_az_prop),
            Err(FedError::PolicyViolation(_))
        ),
        "C3C: ProposeAntiZombieSweep before melt_timeout_secs MUST be rejected!"
    );

    // C3C CHECK 2: After timeout, missing unconfirmed quorum (< M obs) MUST be rejected!
    let expired_ts = ts + nodes[0].config().l1_policy.melt_timeout_secs + 60;
    for n in &nodes {
        n.set_consensus_timestamp_for_test(expired_ts).unwrap();
    }
    let no_obs_az = nodes[0]
        .build_anti_zombie_proposal_action(&batch_id, vec![unconf_obs[0].clone()])
        .unwrap()
        .unwrap();
    let no_obs_prop = nodes[lidx3]
        .build_proposal(0, expired_ts, no_obs_az)
        .unwrap();
    assert!(
        matches!(
            nodes[fidx3].handle_prepare(&no_obs_prop),
            Err(FedError::Quorum(_))
        ),
        "C3C: ProposeAntiZombieSweep with < M unconfirmed observations MUST be rejected!"
    );

    // C3C CHECK 3: Extra inputs when first_inp ALREADY covers single_input_est_fee + DUST_FLOOR MUST be rejected!
    let (extra_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0_hash, 50_000)]);
    rpc.mine_empty_blocks(6);
    let _ = extra_txid;
    for n in &nodes {
        n.sync_vault_utxos_from_l1().unwrap();
    }
    let extra_rec = nodes[0]
        .storage
        .list_vault_utxos()
        .unwrap()
        .into_iter()
        .find(|u| u.tier == VaultTier::HotPayoutPool && u.reserved_by_batch.is_none())
        .unwrap();
    if let BftAction::ProposeAntiZombieSweep {
        batch_id: bid,
        mut inputs,
        fee_grains: _,
        unconfirmed_observations,
        ..
    } = early_az_act
    {
        inputs.push(PartialInput {
            outpoint: extra_rec.outpoint,
            utxo: extra_rec.utxo,
        });
        inputs.sort_by_key(|i| i.outpoint);
        let total_in: u64 = inputs.iter().map(|i| i.utxo.output.amount).sum();
        let two_fee = crate::vault::estimate_multisig_tx_fee(
            2,
            1,
            3,
            4,
            &nodes[0].config().hot_signer_policy,
        )
        .max(nodes[0].config().hot_signer_policy.min_tx_fee_grains);
        let outs = vec![Output::new_v2(hot0_hash, total_in - two_fee)];
        let tx2 = Transaction {
            inputs: inputs.iter().map(|i| i.outpoint).collect(),
            outputs: outs.clone(),
            auth: vec![],
            coinbase_height: None,
        };
        let bloated_az = BftAction::ProposeAntiZombieSweep {
            batch_id: bid,
            invalidation_txid: tx2.txid(),
            inputs,
            outputs: outs,
            fee_grains: two_fee,
            unsigned_tx_bytes: tx2.to_bytes(),
            unconfirmed_observations,
        };
        let bloated_prop = nodes[lidx3]
            .build_proposal(0, expired_ts, bloated_az)
            .unwrap();
        assert!(
            matches!(
                nodes[fidx3].handle_prepare(&bloated_prop),
                Err(FedError::PolicyViolation(_))
            ),
            "C3C: unnecessary extra inputs in ProposeAntiZombieSweep MUST be rejected!"
        );
    } else {
        panic!("expected ProposeAntiZombieSweep");
    }
}

#[test]
fn pr1_review_fast_conf_reorg_distributed_accounting() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes = build_distributed_cluster_with_cfg(
        Network::Testnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
        |cfg| {
            cfg.l1_policy.fast_confirmations = Some(2);
            cfg.l1_policy.standard_confirmations = 6;
            cfg.l1_policy.fast_mint_max_grains = 100_000;
        },
    );
    let all = [0usize, 1, 2, 3];
    let fed_id = nodes[0].federation_id();
    let ts = nodes[0].info().unwrap().epoch_timestamp;
    let fast_confs = nodes[0]
        .config()
        .l1_policy
        .fast_confirmations
        .expect("fast confirmations enabled for test");
    assert!(fast_confs < nodes[0].config().l1_policy.standard_confirmations);

    // Seed deterministic fee_reserve_grains = 100_000 on all 4 replicas so we can verify
    // exact deduction after fast-conf reorg.
    for n in &nodes {
        let mut st = n.load_state().unwrap();
        st.fee_reserve_grains = 100_000;
        let wtx = n.storage.begin_write().unwrap();
        FedStorage::write_fed_state(&wtx, &st).unwrap();
        wtx.commit().unwrap();
    }

    // 1. Create a small mint quote eligible for fast confirmations.
    let fast_amt = 40_000u64.min(nodes[0].config().l1_policy.fast_mint_max_grains);
    let mq_act = nodes[0]
        .build_create_mint_quote_action(&test_mq_req(fast_amt))
        .unwrap();
    let mq = match run_bft_round(&nodes, &all, 0, ts, mq_act).0 {
        BftActionOutcome::MintQuote(q) => q,
        other => panic!("expected MintQuote, got {other:?}"),
    };
    let (_, dep_hash) = parse_bech32m_for_network(&mq.address, Network::Testnet).unwrap();

    // 2. Fund deposit with exactly `fast_confs` confirmations (< standard_confirmations).
    let (dep_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, fast_amt)]);
    if fast_confs > 1 {
        rpc.mine_empty_blocks(fast_confs - 1);
    }
    let dep_obs: Vec<DepositObservation> = [0, 1, 2]
        .iter()
        .map(|&i| {
            nodes[i]
                .collect_local_deposit_observations()
                .unwrap()
                .into_iter()
                .find(|o| o.quote_id == mq.quote_id)
                .expect("guardian must observe fast-confirmed deposit")
        })
        .collect();
    run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::ConfirmDeposit {
            quote_id: mq.quote_id.clone(),
            l1_txid: dep_txid,
            confirmed_grains: fast_amt,
            confirmations: fast_confs,
            credited_outpoints: dep_obs[0].credited_outpoints.clone(),
            observations: dep_obs,
        },
    );
    assert!(
        nodes[0]
            .storage
            .load_deposit(&mq.quote_id)
            .unwrap()
            .unwrap()
            .used_fast_confirmations
    );

    // 3. Mint eCash so quote transitions to `Issued`.
    let note = Note::new_bearer(fed_id, 0, fast_amt, [0x51; 32]).unwrap();
    run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::Mint {
            req: signed_mint_req(
                &fed_id,
                mq.quote_id.clone(),
                0,
                fast_amt,
                vec![MintOutputSpec {
                    amount: fast_amt,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: note.note_id(),
                    recovery_hint: None,
                }],
            ),
        },
    );

    // Before reorg: no fast-reorg observations emitted.
    assert!(nodes[0]
        .collect_local_fast_reorg_observations()
        .unwrap()
        .is_empty());

    // 4. Simulate L1 reorg orphaning the fast-confirmed deposit transaction!
    rpc.simulate_reorg((fast_confs as usize) + 1, fast_confs + 2);
    let reorg_obs: Vec<FastConfReorgObservation> = [0, 1, 2]
        .iter()
        .map(|&i| {
            let obs = nodes[i].collect_local_fast_reorg_observations().unwrap();
            assert_eq!(obs.len(), 1);
            assert_eq!(obs[0].quote_id, mq.quote_id);
            assert_eq!(obs[0].missing_l1_txid, dep_txid);
            assert_eq!(obs[0].amount_grains, fast_amt);
            obs[0].clone()
        })
        .collect();

    // 5. Commit `BftAction::RecordFastConfReorg` across the 4-node cluster.
    run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::RecordFastConfReorg {
            quote_id: mq.quote_id.clone(),
            observations: reorg_obs.clone(),
        },
    );

    for n in &nodes {
        assert!(
            n.is_fast_confirmations_paused().unwrap(),
            "#1: fast_confirmations_paused must be true after RecordFastConfReorg"
        );
        let stored = n.storage.load_deposit(&mq.quote_id).unwrap().unwrap();
        assert!(
            stored.fast_reorg_absorbed,
            "#1: fast_reorg_absorbed must be true"
        );
        let st = n.load_state().unwrap();
        assert_eq!(
            st.fee_reserve_grains,
            100_000 - fast_amt,
            "#1: fee_reserve_grains must be deducted by reorg loss"
        );
        assert!(n
            .collect_local_fast_reorg_observations()
            .unwrap()
            .is_empty());
    }

    // 6. Second RecordFastConfReorg on the same already-absorbed quote MUST be rejected.
    let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
    let lgid = nodes[0].expected_leader(next_seq, 0);
    let lidx = (0..4)
        .find(|&i| nodes[i].quorum().local_guardian_id() == Some(lgid))
        .unwrap();
    let fidx = (lidx + 1) % 4;
    let dup_prop = nodes[lidx]
        .build_proposal(
            0,
            ts,
            BftAction::RecordFastConfReorg {
                quote_id: mq.quote_id.clone(),
                observations: reorg_obs,
            },
        )
        .unwrap();
    assert!(matches!(
        nodes[fidx].handle_prepare(&dup_prop),
        Err(FedError::Conflict(_))
    ));
}

#[test]
fn pr1_review_active_utxo_reservations_in_builders_and_anti_zombie() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes = build_distributed_cluster(
        Network::Testnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    let all = [0usize, 1, 2, 3];
    let fed_id = nodes[0].federation_id();
    let ts = nodes[0].info().unwrap().epoch_timestamp;

    // Seed 2 Hot Pool UTXOs: one large (`u_reserved`) and one tiny (`u_tiny < single_input_est_fee + DUST_FLOOR`).
    let hot0 = {
        let mut g = nodes[0].inner.lock().unwrap();
        g.vault_keys
            .derive_address(VaultTier::HotPayoutPool, 0)
            .unwrap()
    };
    let (tx_res, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0.addr_hash, 500_000)]);
    let (tx_tiny, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(hot0.addr_hash, 1_500)]);
    rpc.mine_empty_blocks(6);
    for n in &nodes {
        n.sync_vault_utxos_from_l1().unwrap();
    }
    let all_utxos = nodes[0].storage.list_vault_utxos().unwrap();
    let u_reserved = all_utxos
        .iter()
        .find(|u| u.utxo.txid == tx_res)
        .unwrap()
        .clone();
    let u_tiny = all_utxos
        .iter()
        .find(|u| u.utxo.txid == tx_tiny)
        .unwrap()
        .clone();

    // Persist an active `Broadcast` melt batch (`mb_active`) spending `u_reserved`, while
    // leaving `u_reserved.reserved_by_batch == None` in `VAULT_UTXOS_TABLE` (simulating a
    // post-reorg reservation drop in `VAULT_UTXOS_TABLE`).
    let active_batch = StoredMeltBatch {
        batch_id: "mb_active_res".into(),
        quote_ids: vec!["mlq_dummy_active".into()],
        state: MeltBatchState::Broadcast,
        l1_txid: [0xA1; 32],
        raw_tx_bytes: Vec::new(),
        spent_inputs: vec![PartialInput {
            outpoint: u_reserved.outpoint,
            utxo: u_reserved.utxo.clone(),
        }],
        input_derivation_indices: vec![0],
        input_descriptors: vec![hot0.descriptor.clone()],
        change_descriptor: hot0.descriptor.clone(),
        change_derivation_index: 0,
        change_amount_grains: 0,
        change_out_index: None,
        fee_grains: 5_000,
        rbf_count: 0,
        broadcast_epoch_ts: ts,
        last_retry_epoch_ts: ts,
        pending_rbf_txid: None,
        pending_rbf_raw_tx_bytes: None,
        pending_rbf_fee_grains: None,
        pending_rbf_change_amount_grains: None,
        pending_rbf_change_out_index: None,
        invalidation_txid: None,
        invalidation_raw_tx_bytes: None,
        invalidation_reserved_outpoints: Vec::new(),
    };
    // Persist a second timed-out `Broadcast` batch (`mb_tiny`) spending `u_tiny` (which alone
    // cannot cover `single_input_est_fee + DUST_FLOOR`, so anti-zombie needs an extra input).
    let tiny_batch = StoredMeltBatch {
        batch_id: "mb_tiny_az".into(),
        quote_ids: vec!["mlq_dummy_tiny".into()],
        state: MeltBatchState::Broadcast,
        l1_txid: [0xA2; 32],
        raw_tx_bytes: Vec::new(),
        spent_inputs: vec![PartialInput {
            outpoint: u_tiny.outpoint,
            utxo: u_tiny.utxo.clone(),
        }],
        input_derivation_indices: vec![0],
        input_descriptors: vec![hot0.descriptor.clone()],
        change_descriptor: hot0.descriptor.clone(),
        change_derivation_index: 0,
        change_amount_grains: 0,
        change_out_index: None,
        fee_grains: 5_000,
        rbf_count: 0,
        broadcast_epoch_ts: ts,
        last_retry_epoch_ts: ts,
        pending_rbf_txid: None,
        pending_rbf_raw_tx_bytes: None,
        pending_rbf_fee_grains: None,
        pending_rbf_change_amount_grains: None,
        pending_rbf_change_out_index: None,
        invalidation_txid: None,
        invalidation_raw_tx_bytes: None,
        invalidation_reserved_outpoints: Vec::new(),
    };
    // Queue a pending melt requiring 50_000 grains (could only be funded if `u_reserved` were reused).
    let queued_melt = StoredMeltRecord {
        quote_id: "mlq_queued_c5".into(),
        request_id: Some("req_queued_c5".into()),
        recipient_address: format_address_bech32m(
            Network::Testnet,
            ADDR_VERSION_SQISIGN_L1,
            &[0x33; 32],
        ),
        recipient_addr_version: ADDR_VERSION_SQISIGN_L1,
        recipient_addr_hash: [0x33; 32],
        payout_amount_grains: 50_000,
        fee_reserve_grains: 5_000,
        speed: MeltSpeed::Batched,
        state: MeltState::Pending,
        created_epoch_ts: ts,
        expiry_unix: ts + 3_600,
        in_tree_id: Some(0),
        out_tree_id: Some(0),
        nullifiers: vec![[0x77; 32]],
        pending_out_commitments: Vec::new(),
        pending_hints: Vec::new(),
        fee_grains: 0,
        bind_digest: [0x88; 32],
        refund_note_id: None,
        refund_lock_hash: None,
        refund_recovery_hint: None,
        batch_id: None,
        l1_txid: None,
        confirmations: 0,
        required_confirmations: 6,
        rbf_count: 0,
        change_leaf_indices: Vec::new(),
        refund_leaf_index: None,
        claimed_htlc_preimages: Vec::new(),
        last_epoch_id: 0,
        last_epoch_timestamp: ts,
        guardian_sigs: Vec::new(),
    };
    for n in &nodes {
        let wtx = n.storage.begin_write().unwrap();
        FedStorage::write_melt_batch_in_wtx(&wtx, &active_batch).unwrap();
        FedStorage::write_melt_batch_in_wtx(&wtx, &tiny_batch).unwrap();
        FedStorage::write_melt_in_wtx(&wtx, &queued_melt).unwrap();
        wtx.commit().unwrap();
    }
    // Confirm `reserved_by_batch` is indeed `None` on `u_reserved` in `VAULT_UTXOS_TABLE`.
    assert!(nodes[0]
        .storage
        .list_vault_utxos()
        .unwrap()
        .iter()
        .find(|u| u.outpoint == u_reserved.outpoint)
        .unwrap()
        .reserved_by_batch
        .is_none());

    // #2: `build_melt_batch_proposal_action` MUST skip `u_reserved` via `active_utxo_reservations()`.
    assert!(
        nodes[0]
            .build_melt_batch_proposal_action()
            .unwrap()
            .is_none(),
        "#2: build_melt_batch_proposal_action must not select outpoint reserved in active melt batch"
    );

    // #3A: `build_anti_zombie_proposal_action` MUST skip `u_reserved` as an extra input.
    let expired_ts = ts + nodes[0].config().l1_policy.melt_timeout_secs + 60;
    for n in &nodes {
        n.set_consensus_timestamp_for_test(expired_ts).unwrap();
    }
    let unconf_obs: Vec<TxConfirmObservation> = [0, 1, 2]
        .iter()
        .map(|&i| {
            nodes[i]
                .collect_local_tx_observations(&[[0xA2; 32]])
                .unwrap()[0]
                .clone()
        })
        .collect();
    assert!(
        nodes[0]
            .build_anti_zombie_proposal_action("mb_tiny_az", unconf_obs.clone())
            .unwrap()
            .is_none(),
        "#3: build_anti_zombie_proposal_action must not select outpoint reserved in active melt batch"
    );

    // #3B: `validate_bft_action(ProposeAntiZombieSweep)` MUST reject a forged proposal pulling `u_reserved`.
    let mut forged_inputs = vec![
        PartialInput {
            outpoint: u_tiny.outpoint,
            utxo: u_tiny.utxo.clone(),
        },
        PartialInput {
            outpoint: u_reserved.outpoint,
            utxo: u_reserved.utxo.clone(),
        },
    ];
    forged_inputs.sort_by_key(|i| i.outpoint);
    let total_in: u64 = forged_inputs.iter().map(|i| i.utxo.output.amount).sum();
    let est_fee =
        crate::vault::estimate_multisig_tx_fee(2, 1, 3, 4, &nodes[0].config().hot_signer_policy)
            .max(nodes[0].config().hot_signer_policy.min_tx_fee_grains);
    let outs = vec![Output::new_v2(hot0.addr_hash, total_in - est_fee)];
    let sweep_tx = Transaction {
        inputs: forged_inputs.iter().map(|i| i.outpoint).collect(),
        outputs: outs.clone(),
        auth: Vec::new(),
        coinbase_height: None,
    };
    let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
    let lgid = nodes[0].expected_leader(next_seq, 0);
    let lidx = (0..4)
        .find(|&i| nodes[i].quorum().local_guardian_id() == Some(lgid))
        .unwrap();
    let fidx = (lidx + 1) % 4;
    let forged_prop = nodes[lidx]
        .build_proposal(
            0,
            expired_ts,
            BftAction::ProposeAntiZombieSweep {
                batch_id: "mb_tiny_az".into(),
                invalidation_txid: sweep_tx.txid(),
                inputs: forged_inputs,
                outputs: outs,
                fee_grains: est_fee,
                unsigned_tx_bytes: sweep_tx.to_bytes(),
                unconfirmed_observations: unconf_obs,
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[fidx].handle_prepare(&forged_prop),
            Err(FedError::PolicyViolation(_))
        ),
        "#3: validate_bft_action(ProposeAntiZombieSweep) must reject extra input in active_utxo_reservations()"
    );

    // #3C: `sign_local_anti_zombie_sweep` MUST also reject signing if `batch` is in `Invalidating`
    // state referencing `u_reserved` (which is reserved by `mb_active_res`).
    let mut inv_batch = tiny_batch;
    inv_batch.state = MeltBatchState::Invalidating;
    inv_batch.invalidation_txid = Some(sweep_tx.txid());
    inv_batch.invalidation_raw_tx_bytes = Some(sweep_tx.to_bytes());
    inv_batch.invalidation_reserved_outpoints = vec![u_reserved.outpoint];
    let wtx = nodes[0].storage.begin_write().unwrap();
    FedStorage::write_melt_batch_in_wtx(&wtx, &inv_batch).unwrap();
    wtx.commit().unwrap();
    assert!(
        matches!(
            nodes[0].sign_local_anti_zombie_sweep("mb_tiny_az"),
            Err(FedError::PolicyViolation(_))
        ),
        "#3: sign_local_anti_zombie_sweep must reject extra input reserved by another active batch"
    );
    let _ = (all, fed_id);
}

#[test]
fn pr1_review_gov_cert_replay_tier_guard_ttl_and_quote_sig_cap() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes =
        build_distributed_cluster(Network::Testnet, 3, 4, rpc, TestDigestStarkVerifier, None);
    let all = [0usize, 1, 2, 3];
    let fed_id = nodes[0].federation_id();
    let ts = nodes[0].info().unwrap().epoch_timestamp;

    let leader_and_follower = |n: &[FederationEngine<
        MockScrupleL1Rpc,
        TestDigestStarkVerifier,
    >]| { dist_leader_and_follower(n, 0) };

    // --- #9: GovernanceCert replay protection across epochs <= max_epoch_seq ---
    let rot_cert = GovernanceCert::sign_with_quorums(
        fed_id,
        GovernanceActionKind::ForceRotateTree,
        GovernanceCert::payload_hash_force_rotate_tree(),
        777,
        100,
        &[nodes[0].quorum(), nodes[1].quorum(), nodes[2].quorum()],
    )
    .unwrap();
    run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::RotateTree {
            force: true,
            gov_cert: Some(rot_cert.clone()),
        },
    );
    assert_eq!(nodes[0].info().unwrap().trees.active_tree_id, 1);

    // Replaying the exact same committed GovernanceCert on the next epoch (<= 100) MUST fail!
    let (lidx, fidx) = leader_and_follower(&nodes);
    let replay_rot = nodes[lidx]
        .build_proposal(
            0,
            ts,
            BftAction::RotateTree {
                force: true,
                gov_cert: Some(rot_cert),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[fidx].handle_prepare(&replay_rot),
            Err(FedError::InvalidRequest(_))
        ),
        "#9: replaying a committed ForceRotateTree GovernanceCert MUST be rejected"
    );

    let rfc_cert = GovernanceCert::sign_with_quorums(
        fed_id,
        GovernanceActionKind::ResetFastConfs,
        GovernanceCert::payload_hash_reset_fast_confs(),
        888,
        100,
        &[nodes[0].quorum(), nodes[1].quorum(), nodes[2].quorum()],
    )
    .unwrap();
    run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::ResetFastConfs {
            gov_cert: rfc_cert.clone(),
        },
    );
    let (lidx2, fidx2) = leader_and_follower(&nodes);
    let replay_rfc = nodes[lidx2]
        .build_proposal(0, ts, BftAction::ResetFastConfs { gov_cert: rfc_cert })
        .unwrap();
    assert!(
        matches!(
            nodes[fidx2].handle_prepare(&replay_rfc),
            Err(FedError::InvalidRequest(_))
        ),
        "#9: replaying a committed ResetFastConfs GovernanceCert MUST be rejected"
    );
    // Fresh nonce succeeds.
    let fresh_rfc_cert = GovernanceCert::sign_with_quorums(
        fed_id,
        GovernanceActionKind::ResetFastConfs,
        GovernanceCert::payload_hash_reset_fast_confs(),
        889,
        100,
        &[nodes[0].quorum(), nodes[1].quorum(), nodes[2].quorum()],
    )
    .unwrap();
    run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::ResetFastConfs {
            gov_cert: fresh_rfc_cert,
        },
    );

    // --- #10: Deterministic Hot Pool cap guard in CreateMintQuote ---
    let hot1_addr = {
        let mut g = nodes[0].inner.lock().unwrap();
        g.vault_keys
            .derive_address(VaultTier::HotPayoutPool, 1)
            .unwrap()
            .address
    };
    let over_cap_amt = nodes[0].config().hot_signer_policy.hot_pool_cap_grains + 1;
    assert!(over_cap_amt <= nodes[0].config().limits.max_mint_grains);
    let (lidx3, fidx3) = leader_and_follower(&nodes);
    let over_cap_prop = nodes[lidx3]
        .build_proposal(
            0,
            ts,
            BftAction::CreateMintQuote {
                quote_id: "mq_over_hot_cap".into(),
                deposit_index: 1,
                amount_grains: over_cap_amt,
                created_unix: ts,
                expiry_unix: ts + nodes[0].config().mint_quote_ttl_secs,
                monitor_until_unix: ts
                    + nodes[0].config().mint_quote_ttl_secs
                    + nodes[0].config().l1_policy.late_deposit_monitor_secs,
                is_hot_address: true,
                address: hot1_addr.clone(),
                claim_pubkey: Some(test_claim_kp().0),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[fidx3].handle_prepare(&over_cap_prop),
            Err(FedError::PolicyViolation(_))
        ),
        "#10: CreateMintQuote with is_hot_address=true and amount > hot_pool_cap_grains MUST be rejected"
    );

    // --- #11: Deterministic quote TTL & monitor window bounds ---
    let mint_bad_expiry = nodes[lidx3]
        .build_proposal(
            0,
            ts,
            BftAction::CreateMintQuote {
                quote_id: "mq_inf_expiry".into(),
                deposit_index: 1,
                amount_grains: 50_000,
                created_unix: ts,
                expiry_unix: u64::MAX,
                monitor_until_unix: u64::MAX,
                is_hot_address: true,
                address: hot1_addr.clone(),
                claim_pubkey: Some(test_claim_kp().0),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[fidx3].handle_prepare(&mint_bad_expiry),
            Err(FedError::PolicyViolation(_))
        ),
        "#11: CreateMintQuote with expiry_unix = u64::MAX MUST be rejected"
    );

    let mint_bad_monitor = nodes[lidx3]
        .build_proposal(
            0,
            ts,
            BftAction::CreateMintQuote {
                quote_id: "mq_inf_monitor".into(),
                deposit_index: 1,
                amount_grains: 50_000,
                created_unix: ts,
                expiry_unix: ts + nodes[0].config().mint_quote_ttl_secs,
                monitor_until_unix: u64::MAX,
                is_hot_address: true,
                address: hot1_addr.clone(),
                claim_pubkey: Some(test_claim_kp().0),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[fidx3].handle_prepare(&mint_bad_monitor),
            Err(FedError::PolicyViolation(_))
        ),
        "#11: CreateMintQuote with monitor_until_unix = u64::MAX MUST be rejected"
    );

    let mint_bad_created = nodes[lidx3]
        .build_proposal(
            0,
            ts,
            BftAction::CreateMintQuote {
                quote_id: "mq_bad_created".into(),
                deposit_index: 1,
                amount_grains: 50_000,
                created_unix: ts + 1,
                expiry_unix: ts + 1 + nodes[0].config().mint_quote_ttl_secs,
                monitor_until_unix: ts + 1 + nodes[0].config().mint_quote_ttl_secs,
                is_hot_address: true,
                address: hot1_addr,
                claim_pubkey: Some(test_claim_kp().0),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[fidx3].handle_prepare(&mint_bad_created),
            Err(FedError::InvalidRequest(_))
        ),
        "#11: CreateMintQuote with created_unix != state.epoch_timestamp MUST be rejected"
    );

    let rx_addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &[0x21; 32]);
    let melt_bad_expiry = nodes[lidx3]
        .build_proposal(
            0,
            ts,
            BftAction::CreateMeltQuote {
                quote_id: "mlq_inf_expiry".into(),
                req: MeltQuoteRequest {
                    address: rx_addr.clone(),
                    amount_grains: 50_000,
                    speed: MeltSpeed::Batched,
                },
                fee_reserve_grains: nodes[0].config().fees.min_melt_fee_reserve_grains,
                created_unix: ts,
                expiry_unix: u64::MAX,
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[fidx3].handle_prepare(&melt_bad_expiry),
            Err(FedError::PolicyViolation(_))
        ),
        "#11: CreateMeltQuote with expiry_unix = u64::MAX MUST be rejected"
    );

    let melt_bad_created = nodes[lidx3]
        .build_proposal(
            0,
            ts,
            BftAction::CreateMeltQuote {
                quote_id: "mlq_bad_created".into(),
                req: MeltQuoteRequest {
                    address: rx_addr,
                    amount_grains: 50_000,
                    speed: MeltSpeed::Batched,
                },
                fee_reserve_grains: nodes[0].config().fees.min_melt_fee_reserve_grains,
                created_unix: ts - 1,
                expiry_unix: ts - 1 + nodes[0].config().melt_quote_ttl_secs,
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[fidx3].handle_prepare(&melt_bad_created),
            Err(FedError::InvalidRequest(_))
        ),
        "#11: CreateMeltQuote with created_unix != state.epoch_timestamp MUST be rejected"
    );

    // --- #5: Server-side verify_mint_quote_sigs vector cap ---
    let mq_act = nodes[0]
        .build_create_mint_quote_action(&test_mq_req(50_000))
        .unwrap();
    let (created_mq, _commit_qc) = match run_bft_round(&nodes, &all, 0, ts, mq_act) {
        (BftActionOutcome::MintQuote(q), cqc) => (q, cqc),
        other => panic!("expected MintQuote, got {other:?}"),
    };
    let mut valid_mq = nodes[0].get_mint_quote(&created_mq.quote_id).unwrap();
    nodes[0].verify_mint_quote_sigs(&valid_mq).unwrap();
    let extra = valid_mq.guardian_sigs[0].clone();
    while valid_mq.guardian_sigs.len() <= nodes[0].quorum().guardians.len() {
        valid_mq.guardian_sigs.push(extra.clone());
    }
    assert!(
        matches!(
            nodes[0].verify_mint_quote_sigs(&valid_mq),
            Err(FedError::Quorum(_))
        ),
        "#5: verify_mint_quote_sigs must reject guardian_sigs.len() > guardians.len()"
    );
}

#[test]
fn storage_compaction_b64_compat_and_bounded_retention_pruning() {
    // 1. Verify b64_bytes / b64_opt_bytes compact encoding AND backwards-compatible
    //    deserialization of legacy JSON `[u8]` byte arrays!
    let fake_sig = vec![0xABu8; crate::MLDSA65_SIG_LEN];
    let pv = PrepareVote {
        federation_id: [1u8; 32],
        epoch_seq: 7,
        view: 0,
        proposal_hash: [2u8; 32],
        action_digest: [3u8; 32],
        voter_id: 1,
        sig: fake_sig.clone(),
    };
    let compact_json = serde_json::to_vec(&pv).unwrap();
    assert!(
        compact_json.len() < 5_000,
        "base64-encoded ML-DSA-65 PrepareVote should be ~4.6 KB (not ~12 KB), got {}",
        compact_json.len()
    );
    let decoded: PrepareVote = serde_json::from_slice(&compact_json).unwrap();
    assert_eq!(decoded, pv);

    // Legacy JSON array `[u8]` must still deserialize seamlessly.
    let legacy_json = serde_json::json!({
        "federation_id": pv.federation_id,
        "epoch_seq": pv.epoch_seq,
        "view": pv.view,
        "proposal_hash": pv.proposal_hash,
        "action_digest": pv.action_digest,
        "voter_id": pv.voter_id,
        "sig": fake_sig,
    });
    let decoded_legacy: PrepareVote = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(decoded_legacy, pv);

    // 2. Verify EPOCHS_TABLE auto-pruning, SWAP_IDEMPOTENCY_TABLE pointer deduplication & TTL
    //    pruning, BFT_LOG_TABLE rolling retention pruning, and on-disk redb compaction!
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("prune_test.redb");
    let _rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let nodes = build_distributed_cluster(
        Network::Devnet,
        3,
        4,
        _rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    let all = [0usize, 1, 2, 3];
    let mut ts = nodes[0].info().unwrap().epoch_timestamp;

    // Run 80 distributed BFT epochs (past EPOCHS_TABLE_KEEP_TAIL = 64) including a mint,
    // swaps, and a tree rotation so we verify BOTH active & retired tree headers survive!
    let (_mq, _, note0, _, mint_resp) =
        dist_fund_and_mint_bearer(&nodes, &all, &_rpc, ts, 500_000, [0x11u8; 32], false);
    let nf0 = note0.nullifier().unwrap();

    // Perform a swap at timestamp `ts`, verify deduplicated idempotency lookup by BOTH
    // request_id AND (in_tree_id, nf0)!
    let swap_fee = nodes[0].config().fees.swap_fee_grains;
    let secret1 = [0x22u8; 32];
    let note_id1 = compute_note_id(&secret1);
    let cm1 = compute_commitment(
        &nodes[0].federation_id(),
        0,
        500_000 - swap_fee,
        &BEARER_LOCK_HASH,
        &note_id1,
    )
    .unwrap();
    let bind1 = compute_swap_bind_digest("swap_prune_1", &[]);
    let stmt1 = SwapMeltStatement {
        federation_id: nodes[0].federation_id(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf0],
        out_commitments: vec![cm1],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 0,
        fee: swap_fee,
        bind_digest: bind1,
    };
    let swap_req1 = SwapRequest {
        request_id: "swap_prune_1".into(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf0],
        out_commitments: vec![cm1],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        fee: swap_fee,
        bind_digest: bind1,
        stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt1)),
        lock_witnesses: Vec::new(),
        recovery_hints: Vec::new(),
    };
    let (swap_resp1, _) = match run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::Swap {
            req: swap_req1.clone(),
        },
    ) {
        (BftActionOutcome::SwapResponse(r), cqc) => (r, cqc),
        other => panic!("expected SwapResponse, got {other:?}"),
    };
    // Lookup by request_id AND by nullifier pointer both succeed and match!
    let by_req = nodes[0]
        .cached_swap_response(&swap_req1)
        .unwrap()
        .expect("swap idempotency lookup by request_id must hit");
    assert_eq!(by_req, swap_resp1);
    let mut alt_req = swap_req1.clone();
    alt_req.request_id = "different_req_id".into();
    let by_nf_ptr = nodes[0]
        .cached_swap_response(&alt_req)
        .unwrap()
        .expect("secondary nf pointer must resolve cached SwapResponse");
    assert_eq!(by_nf_ptr, swap_resp1);
    let mut same_req_mutated = swap_req1.clone();
    same_req_mutated.out_commitments[0][0] ^= 0xFF;
    assert!(
        matches!(
            nodes[0].cached_swap_response(&same_req_mutated),
            Err(FedError::Conflict(_))
        ),
        "reusing the same request_id with altered parameters must return 4001 Conflict"
    );
    alt_req.out_commitments[0][0] ^= 0xFF;
    assert!(
        matches!(
            nodes[0].cached_swap_response(&alt_req),
            Err(FedError::NullifierAlreadySpent)
        ),
        "secondary nf pointer mismatch under a different request_id must return 4002 NullifierAlreadySpent"
    );

    // Save the earliest log entry before advancing 75+ epochs & advancing clock past retention.
    let earliest_log_entry = nodes[0].bft_log_from(1, 1).unwrap().remove(0);

    // Force-rotate tree 0 -> RETIRED (tree 1 -> ACTIVE), then run 75 clock ticks advancing
    // time by +15 days (> 7-day BFT log retention & > 14-day swap idempotency retention).
    let rot_cert = GovernanceCert::sign_with_quorums(
        nodes[0].federation_id(),
        GovernanceActionKind::ForceRotateTree,
        GovernanceCert::payload_hash_force_rotate_tree(),
        999,
        nodes[0].bft_replica_state().unwrap().current_epoch_seq + 10,
        &[nodes[0].quorum(), nodes[1].quorum(), nodes[2].quorum()],
    )
    .unwrap();
    run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::RotateTree {
            force: true,
            gov_cert: Some(rot_cert),
        },
    );

    for _ in 0..75 {
        // Advance clock by 300s each tick (`DEFAULT_MAX_CLOCK_STEP_SECS`) -> +22,500s total.
        ts += 300;
        let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
        let samples: Vec<(u8, u64, Vec<u8>)> = all
            .iter()
            .map(|&i| {
                nodes[i]
                    .sign_local_clock_sample_for_epoch(next_seq, ts)
                    .unwrap()
            })
            .collect();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::AdvanceClock {
                epoch_timestamp: ts,
                samples,
            },
        );
    }

    // EPOCHS_TABLE was auto-pruned on every commit: rows stay bounded near EPOCHS_TABLE_KEEP_TAIL!
    let (epoch_rows, log_rows_before, idem_rows_before) = nodes[0].storage_table_counts().unwrap();
    assert!(
        epoch_rows <= (EPOCHS_TABLE_KEEP_TAIL as usize) + 4,
        "EPOCHS_TABLE should stay bounded by EPOCHS_TABLE_KEEP_TAIL, got {epoch_rows}"
    );
    assert!(log_rows_before >= 78);
    assert!(idem_rows_before >= 2);

    // Retired tree 0 AND active tree 1 MUST both still serve full M-of-N attested roots!
    let root0 = nodes[0].merkle_root(0).unwrap();
    assert!(
        root0.guardian_sigs.len() >= 3,
        "retired tree 0 must preserve its finalized M-of-N quorum epoch header"
    );
    let root1 = nodes[0].merkle_root(1).unwrap();
    assert!(
        root1.guardian_sigs.len() >= 3,
        "active tree 1 must serve its finalized M-of-N quorum epoch header"
    );

    // Run bounded retention maintenance pruning with min_keep_epochs = 10, 10,000s BFT log
    // retention, and 15,000s swap idempotency retention (clock advanced +22,500s).
    let report = nodes[0]
        .prune_storage_maintenance(10_000, 10, 15_000, 500)
        .unwrap();
    assert!(
        report.bft_log_pruned > 0,
        "old BFT_LOG_TABLE entries past retention cutoff must be pruned"
    );
    assert_eq!(
        report.swap_idempotency_pruned, 1,
        "expired SWAP_IDEMPOTENCY_TABLE entry past retention cutoff must be pruned"
    );

    let (_ep2, log_rows_after, idem_rows_after) = nodes[0].storage_table_counts().unwrap();
    assert!(log_rows_after < log_rows_before && log_rows_after >= 10);
    assert_eq!(
        idem_rows_after, 0,
        "both req: and nf: pointer rows must be removed"
    );

    // Querying pruned from_seq = 1 must cleanly return empty (not a gapped sequence), and
    // earliest_bft_log_seq() must advance past 1.
    assert!(
        nodes[0].earliest_bft_log_seq().unwrap().unwrap_or(0) > 1,
        "earliest_bft_log_seq must advance after pruning old BFT_LOG_TABLE entries"
    );
    assert!(
        nodes[0].bft_log_from(1, 10).unwrap().is_empty(),
        "pruned from_seq=1 must return empty so lagging peers fall back cleanly"
    );
    // Replaying an already-committed & pruned historical BftLogEntry must be idempotently Ok(()).
    nodes[0]
        .replay_committed_entry(&earliest_log_entry)
        .expect("replaying an already-committed pruned entry must succeed idempotently");

    // Verify on-disk FedStorage::compact() succeeds cleanly.
    let mut disk_store = FedStorage::open(&db_path).unwrap();
    let _ = disk_store.compact().unwrap();
}

#[test]
fn legacy_swap_idempotency_and_bounded_epoch_prune_compat() {
    use crate::storage::{EPOCHS_TABLE, MERKLE_TREE_META_TABLE, SWAP_IDEMPOTENCY_TABLE};

    let store = FedStorage::in_memory().unwrap();

    // 1. Pre-upgrade `StoredSwapIdempotency` rows serialize `SwapResponse.new_root` via
    //    `hex32` (64-char hex string) and `guardian_sigs` via legacy `GuardianSignature`
    //    hex objects. Both `req:` and legacy full-row `nf:` entries MUST decode cleanly
    //    through `load_swap_idempotency` AND `load_swap_idempotency_in_wtx`.
    let legacy_entry = StoredSwapIdempotency {
        request_hash: [0x12u8; 32],
        response: SwapResponse {
            request_id: "legacy-swap-1".into(),
            out_tree_id: 0,
            leaf_indices: vec![4, 5],
            new_root: [0x07u8; 32],
            epoch_id: 42,
            epoch_timestamp: 1_700_000_042,
            guardian_sigs: vec![
                GuardianSignature {
                    guardian_id: 0,
                    signature: vec![0xAA; 64],
                },
                GuardianSignature {
                    guardian_id: 1,
                    signature: vec![0xBB; 64],
                },
            ],
        },
    };
    let legacy_json = serde_json::to_vec(&legacy_entry).unwrap();
    let legacy_json_str = std::str::from_utf8(&legacy_json).unwrap();
    assert!(
        legacy_json_str.contains(&hex::encode([0x07u8; 32])),
        "legacy SwapResponse must encode new_root as hex32"
    );
    assert!(
        legacy_json_str.contains("\"guardian_id\""),
        "legacy SwapResponse must encode guardian_sigs in legacy GuardianSignature shape"
    );

    let nf0_req = [0x33u8; 32];
    let nf0_full = [0x44u8; 32];
    {
        let wtx = store.begin_write().unwrap();
        {
            let mut tbl = wtx.open_table(SWAP_IDEMPOTENCY_TABLE).unwrap();
            tbl.insert(
                FedStorage::swap_req_key("legacy-swap-1").as_str(),
                legacy_json.as_slice(),
            )
            .unwrap();
            // Legacy pre-PR#4 DBs stored the full row under `nf:<tree>:<nf0>` as well.
            tbl.insert(
                FedStorage::swap_nf_key(0, &nf0_full).as_str(),
                legacy_json.as_slice(),
            )
            .unwrap();
        }
        wtx.commit().unwrap();
    }

    // Read back via `load_swap_idempotency` (both `req:` and legacy full `nf:` paths).
    let decoded_req = store
        .load_swap_idempotency("legacy-swap-1", 0, &nf0_req)
        .unwrap()
        .expect("legacy req: swap idempotency row must decode");
    assert_eq!(decoded_req.request_hash, legacy_entry.request_hash);
    assert_eq!(decoded_req.response, legacy_entry.response);

    let decoded_nf = store
        .load_swap_idempotency("different-req-id", 0, &nf0_full)
        .unwrap()
        .expect("legacy full nf: swap idempotency row must decode");
    assert_eq!(decoded_nf.request_hash, legacy_entry.request_hash);
    assert_eq!(decoded_nf.response, legacy_entry.response);

    // Read back inside a write txn via `load_swap_idempotency_in_wtx`.
    {
        let wtx = store.begin_write().unwrap();
        let decoded_wtx =
            FedStorage::load_swap_idempotency_in_wtx(&wtx, "legacy-swap-1", 0, &nf0_req)
                .unwrap()
                .expect("legacy req: swap row must decode in wtx");
        assert_eq!(decoded_wtx.response, legacy_entry.response);
        let decoded_wtx_nf =
            FedStorage::load_swap_idempotency_in_wtx(&wtx, "other-req", 0, &nf0_full)
                .unwrap()
                .expect("legacy full nf: swap row must decode in wtx");
        assert_eq!(decoded_wtx_nf.response, legacy_entry.response);
    }

    // 2. Pre-upgrade `StoredEpochHeader` rows with legacy hex `GuardianSignature` objects
    //    must decode cleanly, AND bounded `prune_superseded_epochs_in_wtx(..., max_delete)`
    //    must delete at most `max_delete` rows per call while preserving `keep_tail` + the
    //    best quorum header for every live tree across successive passes.
    {
        let wtx = store.begin_write().unwrap();
        {
            let mut tree_tbl = wtx.open_table(MERKLE_TREE_META_TABLE).unwrap();
            let t0 = StoredTreeMeta {
                tree_id: 0,
                state: TreeState::Retired,
                leaf_count: 10,
                current_root: [0x10u8; 32],
                final_root: Some([0x10u8; 32]),
                created_at_epoch: 1,
                retired_at_epoch: Some(5),
                sunset_unix: Some(2_000_000_000),
                rolling_roots: std::collections::VecDeque::from([[0x10u8; 32]]),
            };
            let t1 = StoredTreeMeta {
                tree_id: 1,
                state: TreeState::Active,
                leaf_count: 5,
                current_root: [0x20u8; 32],
                final_root: None,
                created_at_epoch: 6,
                retired_at_epoch: None,
                sunset_unix: None,
                rolling_roots: std::collections::VecDeque::from([[0x20u8; 32]]),
            };
            tree_tbl
                .insert(0u32, serde_json::to_vec(&t0).unwrap().as_slice())
                .unwrap();
            tree_tbl
                .insert(1u32, serde_json::to_vec(&t1).unwrap().as_slice())
                .unwrap();

            let mut ep_tbl = wtx.open_table(EPOCHS_TABLE).unwrap();
            // Legacy JSON shape for epoch 4 (retired tree 0, quorum=2 sigs).
            let legacy_epoch_json = serde_json::json!({
                "epoch_id": 4u64,
                "epoch_timestamp": 1_700_000_004u64,
                "active_tree_id": 0u32,
                "tree_id": 0u32,
                "leaf_count": 10u32,
                "anchor_root": vec![0x10u8; 32],
                "guardian_sigs": [
                    { "guardian_id": 0, "signature": hex::encode([0x55u8; 32]) },
                    { "guardian_id": 1, "signature": hex::encode([0x66u8; 32]) }
                ]
            });
            let legacy_epoch_bytes = serde_json::to_vec(&legacy_epoch_json).unwrap();
            ep_tbl.insert(4u64, legacy_epoch_bytes.as_slice()).unwrap();

            let quorum_sigs = vec![
                GuardianSignature {
                    guardian_id: 0,
                    signature: vec![0x77; 32],
                },
                GuardianSignature {
                    guardian_id: 1,
                    signature: vec![0x88; 32],
                },
            ];
            // Epochs 1..=3 (old tree 0), epoch 5 (non-quorum tree 0), epochs 6..=15 (tree 1).
            for eid in [1u64, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15] {
                let (tid, sigs) = if eid <= 3 {
                    (0, quorum_sigs.clone())
                } else if eid == 5 {
                    (0, Vec::new()) // non-quorum header above epoch 4
                } else {
                    (1, quorum_sigs.clone())
                };
                let hdr = StoredEpochHeader {
                    epoch_id: eid,
                    epoch_timestamp: 1_700_000_000 + eid,
                    active_tree_id: tid,
                    tree_id: tid,
                    leaf_count: eid as u32,
                    anchor_root: [eid as u8; 32],
                    guardian_sigs: sigs,
                };
                ep_tbl
                    .insert(eid, serde_json::to_vec(&hdr).unwrap().as_slice())
                    .unwrap();
            }
        }
        wtx.commit().unwrap();
    }

    // Verify legacy epoch 4 decodes cleanly.
    let ep4 = store
        .load_epoch(4)
        .unwrap()
        .expect("legacy StoredEpochHeader must decode");
    assert_eq!(ep4.guardian_sigs.len(), 2);
    assert_eq!(ep4.guardian_sigs[0].signature, vec![0x55u8; 32]);

    // Bounded pruning with keep_tail=2 (keeps 13, 14, 15) and max_delete=2 per pass.
    // Total rows = 15; expected final rows = 4 (tail 13, 14, 15 + retired tree 0 quorum epoch 4).
    let mut total_deleted = 0usize;
    let mut passes = 0usize;
    loop {
        let wtx = store.begin_write().unwrap();
        let deleted = FedStorage::prune_superseded_epochs_in_wtx(&wtx, 15, 2, 2, 2).unwrap();
        wtx.commit().unwrap();
        assert!(
            deleted <= 2,
            "bounded epoch prune must never delete more than max_delete=2 rows per pass, got {deleted}"
        );
        total_deleted += deleted;
        passes += 1;
        if deleted == 0 || passes > 20 {
            break;
        }
    }
    assert!(
        passes >= 4,
        "should drain incrementally across multiple bounded passes"
    );
    assert_eq!(
        total_deleted, 11,
        "15 - 4 kept rows = 11 superseded rows pruned"
    );
    assert_eq!(store.epoch_count().unwrap(), 4);
    assert!(
        store.load_epoch(4).unwrap().is_some(),
        "retired tree 0's highest quorum epoch (4) MUST survive bounded pruning"
    );
    assert!(
        store.load_epoch(5).unwrap().is_none(),
        "non-quorum epoch 5 for tree 0 should be pruned once quorum epoch 4 is preserved"
    );
    for eid in [13u64, 14, 15] {
        assert!(
            store.load_epoch(eid).unwrap().is_some(),
            "keep_tail epoch {eid} must survive"
        );
    }
}

#[test]
fn pentest_round2_distributed_expiry_and_oversized_deposit_auto_split() {
    // 1. Unit tests for `split_deposit_amount`: exact, uneven, and even-distribution balancing
    //    whenever a valid `[min, max]` partition exists.
    assert_eq!(split_deposit_amount(5_000, 1_000, 10_000), vec![5_000]);
    assert_eq!(split_deposit_amount(10_000, 1_000, 10_000), vec![10_000]);
    assert_eq!(
        split_deposit_amount(25_000, 1_000, 10_000),
        vec![10_000, 10_000, 5_000]
    );
    // 20,500 with min=1,000, max=10,000 -> even distribution across 3 chunks (no <min remainder!)
    let balanced = split_deposit_amount(20_500, 1_000, 10_000);
    assert_eq!(balanced.iter().sum::<u64>(), 20_500);
    assert!(balanced.iter().all(|&c| (1_000..=10_000).contains(&c)));
    assert_eq!(balanced, vec![6_834, 6_833, 6_833]);
    // Tight bounds edge case: 15,500 with min=5,000, max=6,000 -> [5,167, 5,167, 5,166]
    let tight = split_deposit_amount(15_500, 5_000, 6_000);
    assert_eq!(tight.iter().sum::<u64>(), 15_500);
    assert!(tight.iter().all(|&c| (5_000..=6_000).contains(&c)));
    assert_eq!(tight, vec![5_167, 5_167, 5_166]);

    // 2. Build a 4-guardian distributed cluster (default max_mint_grains = 100B grains).
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let nodes = build_distributed_cluster(
        Network::Devnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    let max_mint = nodes[0].config().limits.max_mint_grains;
    let all = [0usize, 1, 2, 3];
    let quorum3 = [0usize, 1, 2]; // Node 3 lags so we can verify `replay_committed_entry`!
    let mut ts = nodes[0].info().unwrap().epoch_timestamp;

    // --- Fix #1: AdvanceClock deterministically expires unpaid mint & melt quotes ---
    let mq_exp_act = nodes[0]
        .build_create_mint_quote_action(&test_mq_req(50_000))
        .unwrap();
    let (mq_exp, _) = match run_bft_round(&nodes, &all, 0, ts, mq_exp_act) {
        (BftActionOutcome::MintQuote(q), cqc) => (q, cqc),
        other => panic!("expected MintQuote, got {other:?}"),
    };
    let dest = format_address_bech32m(
        Network::Devnet,
        scruple_cash_core::ADDR_VERSION_SQISIGN_L1,
        &[0x77; 32],
    );
    let melt_exp_act = nodes[0]
        .build_create_melt_quote_action(MeltQuoteRequest {
            address: dest,
            amount_grains: 10_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let (melt_exp, _) = match run_bft_round(&nodes, &all, 0, ts, melt_exp_act) {
        (BftActionOutcome::MeltQuote(q), cqc) => (q, cqc),
        other => panic!("expected MeltQuote, got {other:?}"),
    };

    // Advance consensus clock past both quote expiries in valid <= 300s steps.
    let target_ts = mq_exp.expiry_unix.max(melt_exp.expiry_unix) + 10;
    while ts <= target_ts {
        ts += DEFAULT_MAX_CLOCK_STEP_SECS;
        let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
        let samples: Vec<(u8, u64, Vec<u8>)> = quorum3
            .iter()
            .map(|&i| {
                nodes[i]
                    .sign_local_clock_sample_for_epoch(next_seq, ts)
                    .unwrap()
            })
            .collect();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::AdvanceClock {
                epoch_timestamp: ts,
                samples,
            },
        );
    }
    for &i in &all {
        let q = nodes[i].get_mint_quote(&mq_exp.quote_id).unwrap();
        assert_eq!(
            q.state,
            MintQuoteState::Expired,
            "guardian {i} must transition unpaid mint quote to Expired on AdvanceClock"
        );
        let m = nodes[i].get_melt_quote(&melt_exp.quote_id).unwrap();
        assert_eq!(
            m.state,
            MeltState::Expired,
            "guardian {i} must transition unpaid melt quote to Expired on AdvanceClock"
        );
    }

    // --- Fix #7: Oversized deposit (> max_mint_grains) auto-splits across primary + supplementals ---
    // Commit on quorum3 ([0, 1, 2]) while node 3 lags, then catch up node 3 via replay!
    let mq_big_act = nodes[0]
        .build_create_mint_quote_action(&test_mq_req(500_000))
        .unwrap();
    let (mq_big, _) = match run_bft_round(&nodes, &quorum3, 0, ts, mq_big_act) {
        (BftActionOutcome::MintQuote(q), cqc) => (q, cqc),
        other => panic!("expected MintQuote, got {other:?}"),
    };
    let (_, big_hash) = parse_bech32m_for_network(&mq_big.address, Network::Devnet).unwrap();
    let big_deposit = max_mint * 2 + (max_mint / 2);
    let expected_rem = max_mint / 2;
    rpc.credit_confirmed_outputs(vec![Output::new_v2(big_hash, big_deposit)]);
    rpc.mine_empty_blocks(3);
    let big_obs: Vec<DepositObservation> = quorum3
        .iter()
        .flat_map(|&i| nodes[i].collect_local_deposit_observations().unwrap())
        .filter(|o| o.quote_id == mq_big.quote_id)
        .collect();
    assert_eq!(
        big_obs.len(),
        3,
        "all 3 guardians must observe oversized deposit > max_mint_grains"
    );
    assert_eq!(big_obs[0].confirmed_grains, big_deposit);
    let big_txid = big_obs[0].l1_txid;
    let big_ops = big_obs[0].credited_outpoints.clone();
    run_bft_round(
        &nodes,
        &quorum3,
        0,
        ts,
        BftAction::ConfirmDeposit {
            quote_id: mq_big.quote_id.clone(),
            l1_txid: big_txid,
            confirmed_grains: big_deposit,
            confirmations: 3,
            credited_outpoints: big_ops,
            observations: big_obs,
        },
    );

    // Catch up lagging node 3 via `replay_committed_entry`!
    let cur3 = nodes[3].bft_replica_state().unwrap().current_epoch_seq;
    let missed = nodes[0].bft_log_from(cur3 + 1, 32).unwrap();
    assert!(!missed.is_empty());
    for entry in &missed {
        nodes[3]
            .replay_committed_entry(entry)
            .expect("lagging node 3 must replay auto-split ConfirmDeposit cleanly");
    }

    // Verify ALL 4 nodes agree on primary (max_mint) + 2 supplemental quotes (max_mint, max_mint/2),
    // each carrying valid >= M (3) ML-DSA-65 guardian_sigs!
    let mut expected_total = 0u64;
    let p0 = nodes[0].get_mint_quote(&mq_big.quote_id).unwrap();
    assert_eq!(p0.state, MintQuoteState::Paid);
    assert_eq!(p0.credited_grains, max_mint);
    assert_eq!(p0.additional_quote_ids.len(), 2);
    expected_total += p0.credited_grains;

    for &i in &all {
        let pi = nodes[i].get_mint_quote(&mq_big.quote_id).unwrap();
        assert_eq!(pi.credited_grains, max_mint);
        assert_eq!(pi.additional_quote_ids, p0.additional_quote_ids);
        nodes[i].verify_mint_quote_sigs(&pi).unwrap();
        for (idx, sup_id) in pi.additional_quote_ids.iter().enumerate() {
            let sq = nodes[i].get_mint_quote(sup_id).unwrap();
            assert_eq!(sq.state, MintQuoteState::Paid);
            let exp_amt = if idx == 0 { max_mint } else { expected_rem };
            assert_eq!(sq.credited_grains, exp_amt);
            assert_eq!(sq.amount_grains, exp_amt);
            assert!(
                sq.guardian_sigs.len() >= 3,
                "node {i} supplemental quote {sup_id} must carry >= 3 guardian_sigs"
            );
            nodes[i].verify_mint_quote_sigs(&sq).unwrap();
            if i == 0 {
                expected_total += sq.credited_grains;
            }
        }
    }
    assert_eq!(
        expected_total, big_deposit,
        "every single grain of oversized deposit must be credited"
    );

    // Verify secondary expiry indexes track active unpaid counts accurately across transitions.
    for &i in &all {
        assert_eq!(
            nodes[i].storage.count_active_unpaid_deposits(ts).unwrap(),
            0
        );
        assert_eq!(nodes[i].storage.count_active_unpaid_melts(ts).unwrap(), 0);
    }

    // Verify deposits exceeding `max_confirmable_deposit_grains()` are rejected with explicit bounds.
    let over_cap = nodes[0].max_confirmable_deposit_grains() + 1;
    let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
    let leader_gid = nodes[0].expected_leader(next_seq, 0);
    let leader_node = nodes
        .iter()
        .find(|n| n.quorum.local_guardian_id() == Some(leader_gid))
        .unwrap();
    let over_prop = leader_node
        .build_proposal(
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: mq_big.quote_id.clone(),
                l1_txid: [0xEE; 32],
                confirmed_grains: over_cap,
                confirmations: 3,
                credited_outpoints: vec![([0xEE; 32], 0)],
                observations: vec![],
            },
        )
        .unwrap();
    let over_err = leader_node.handle_prepare(&over_prop).unwrap_err();
    assert!(
        over_err
            .to_string()
            .contains("outside allowed auto-split bounds"),
        "expected explicit auto-split bounds error, got {over_err}"
    );
}

#[test]
fn deposit_cap_enforced_across_bft_and_allows_late_overpayments() {
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let nodes = build_distributed_cluster_with_cfg(
        Network::Devnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
        |cfg| {
            cfg.limits.max_mint_grains = 100_000;
            cfg.limits.max_total_deposits_grains = Some(200_000);
            cfg.hot_signer_policy.hot_pool_cap_grains = 500_000;
            cfg.mint_quote_ttl_secs = 200;
        },
    );
    let ts = nodes[0].load_state().unwrap().epoch_timestamp;
    let all = [0, 1, 2, 3];

    // 1. Quote 1 (100k) and Quote 2 (100k) succeed -> open unpaid = 200k == cap.
    let act1 = nodes[0]
        .build_create_mint_quote_action(&test_mq_req(100_000))
        .unwrap();
    let (out1, _) = run_bft_round(&nodes, &all, 0, ts, act1);
    let mq1 = match out1 {
        BftActionOutcome::MintQuote(q) => q,
        other => panic!("expected MintQuote, got {other:?}"),
    };

    let act2 = nodes[0]
        .build_create_mint_quote_action(&test_mq_req(100_000))
        .unwrap();
    let (out2, _) = run_bft_round(&nodes, &all, 0, ts, act2);
    let mq2 = match out2 {
        BftActionOutcome::MintQuote(q) => q,
        other => panic!("expected MintQuote, got {other:?}"),
    };

    // 2. Quote 3 (even 5k = DUST_FLOOR) MUST be rejected because 200k + 5k > 200k.
    let err3 = nodes[0]
        .build_create_mint_quote_action(&test_mq_req(5_000))
        .unwrap_err();
    assert!(
        err3.to_string().contains("max_total_deposits_grains"),
        "expected deposit cap error, got: {err3}"
    );

    // 3. Even a faulty leader bypassing build_create_mint_quote_action MUST be rejected by followers!
    let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
    let leader_gid = nodes[0].expected_leader(next_seq, 0);
    let leader_idx = nodes
        .iter()
        .position(|n| n.quorum.local_guardian_id() == Some(leader_gid))
        .unwrap();
    let next_hot_idx = nodes[leader_idx].load_state().unwrap().next_hot_index;
    let next_hot_addr = {
        let mut g = nodes[leader_idx].inner.lock().unwrap();
        g.vault_keys
            .derive_address(VaultTier::HotPayoutPool, next_hot_idx)
            .unwrap()
            .address
    };
    let bypass_prop = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::CreateMintQuote {
                quote_id: "mq_bypass_cap".into(),
                deposit_index: next_hot_idx,
                amount_grains: 5_000,
                created_unix: ts,
                expiry_unix: ts + 200,
                monitor_until_unix: ts + 200 + DEFAULT_LATE_DEPOSIT_MONITOR_SECS,
                is_hot_address: true,
                address: next_hot_addr,
                claim_pubkey: Some(test_claim_kp().0),
            },
        )
        .unwrap();
    for &i in &all {
        let ferr = nodes[i].handle_prepare(&bypass_prop).unwrap_err();
        assert!(
            ferr.to_string().contains("max_total_deposits_grains"),
            "guardian {i} must reject cap-bypassing CreateMintQuote, got: {ferr}"
        );
    }

    // 4. Confirm Quote 1 (Paid, unissued = 100k) + Quote 2 (open unpaid = 100k) => still at 200k cap.
    let (mq1_ver, mq1_ah) = parse_bech32m_for_network(&mq1.address, Network::Devnet).unwrap();
    let (txid1, _) = rpc.credit_confirmed_outputs(vec![Output::new(mq1_ver, mq1_ah, 100_000)]);
    rpc.mine_empty_blocks(5);
    let mut obs1 = Vec::new();
    for &i in &[0, 1, 2] {
        obs1.extend(nodes[i].collect_local_deposit_observations().unwrap());
    }
    let _ = run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::ConfirmDeposit {
            quote_id: mq1.quote_id.clone(),
            l1_txid: txid1,
            confirmed_grains: 100_000,
            confirmations: 6,
            credited_outpoints: vec![(txid1, 0)],
            observations: obs1,
        },
    );
    assert!(nodes[0]
        .build_create_mint_quote_action(&test_mq_req(5_000))
        .is_err());

    // 5. Issue eCash for Quote 1 (outstanding eCash = 100k + open unpaid = 100k) => still at 200k cap.
    let mint_req = signed_mint_req(
        &nodes[0].federation_id(),
        mq1.quote_id.clone(),
        0,
        100_000,
        vec![MintOutputSpec {
            amount: 100_000,
            lock_hash: BEARER_LOCK_HASH,
            note_id: compute_note_id(&[0x55; 32]),
            recovery_hint: None,
        }],
    );
    let _ = run_bft_round(&nodes, &all, 0, ts, BftAction::Mint { req: mint_req });
    assert!(nodes[0]
        .build_create_mint_quote_action(&test_mq_req(5_000))
        .is_err());

    // 6. Expire Quote 2 via AdvanceClock -> total drops from 200k to 100k -> Quote 3 (100k) now succeeds!
    let ts_after_exp = mq2.expiry_unix + 10;
    let clock_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
    let samples: Vec<(u8, u64, Vec<u8>)> = [0, 1, 2]
        .iter()
        .map(|&i| {
            nodes[i]
                .sign_local_clock_sample_for_epoch(clock_seq, ts_after_exp)
                .unwrap()
        })
        .collect();
    let _ = run_bft_round(
        &nodes,
        &all,
        0,
        ts_after_exp,
        BftAction::AdvanceClock {
            epoch_timestamp: ts_after_exp,
            samples,
        },
    );
    let act3 = nodes[0]
        .build_create_mint_quote_action(&test_mq_req(100_000))
        .unwrap();
    let (out3, _) = run_bft_round(&nodes, &all, 0, ts_after_exp, act3);
    let mq3 = match out3 {
        BftActionOutcome::MintQuote(q) => q,
        other => panic!("expected MintQuote, got {other:?}"),
    };

    // 7. Soft limit: a late payment on expired Quote 2 (50k) pushing total to 250k > 200k
    //    MUST STILL be credited so arrived L1 coins are never stranded!
    let (mq2_ver, mq2_ah) = parse_bech32m_for_network(&mq2.address, Network::Devnet).unwrap();
    let (txid2, _) = rpc.credit_confirmed_outputs(vec![Output::new(mq2_ver, mq2_ah, 50_000)]);
    rpc.mine_empty_blocks(5);
    let mut obs2 = Vec::new();
    for &i in &[0, 1, 2] {
        obs2.extend(
            nodes[i]
                .collect_local_deposit_observations()
                .unwrap()
                .into_iter()
                .filter(|o| o.quote_id == mq2.quote_id),
        );
    }
    let _ = run_bft_round(
        &nodes,
        &all,
        0,
        ts_after_exp,
        BftAction::ConfirmDeposit {
            quote_id: mq2.quote_id.clone(),
            l1_txid: txid2,
            confirmed_grains: 50_000,
            confirmations: 6,
            credited_outpoints: vec![(txid2, 0)],
            observations: obs2,
        },
    );
    let reopened = nodes[0].get_mint_quote(&mq2.quote_id).unwrap();
    assert_eq!(reopened.state, MintQuoteState::Paid);
    assert_eq!(reopened.credited_grains, 50_000);
    assert_eq!(
        nodes[0].get_mint_quote(&mq3.quote_id).unwrap().state,
        MintQuoteState::Unpaid
    );
}

#[test]
fn policy_fingerprint_tracks_policy_changes_without_changing_federation_id() {
    let rpc = MockScrupleL1Rpc::new(Network::Mainnet);
    let base_nodes = build_distributed_cluster_with_cfg(
        Network::Mainnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
        |_| {},
    );
    let base_fed_id = base_nodes[0].federation_id();
    let base_fp = base_nodes[0].policy_fingerprint();

    // Changing standard_confirmations (6 -> 24) keeps federation_id identical, changes policy_fingerprint.
    let conf_nodes = build_distributed_cluster_with_cfg(
        Network::Mainnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
        |cfg| {
            cfg.l1_policy.standard_confirmations = 24;
        },
    );
    assert_eq!(conf_nodes[0].federation_id(), base_fed_id);
    assert_ne!(conf_nodes[0].policy_fingerprint(), base_fp);

    // Adding max_total_deposits_grains keeps federation_id identical, changes policy_fingerprint.
    let cap_nodes = build_distributed_cluster_with_cfg(
        Network::Mainnet,
        3,
        4,
        rpc,
        TestDigestStarkVerifier,
        None,
        |cfg| {
            cfg.limits.max_total_deposits_grains = Some(50_000_000_000);
        },
    );
    assert_eq!(cap_nodes[0].federation_id(), base_fed_id);
    assert_ne!(cap_nodes[0].policy_fingerprint(), base_fp);
    assert_ne!(
        cap_nodes[0].policy_fingerprint(),
        conf_nodes[0].policy_fingerprint()
    );
}

#[test]
fn propose_melt_batch_advances_next_batch_seq_past_committed_seq() {
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let nodes = build_distributed_cluster(
        Network::Devnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    let ts = nodes[0].load_state().unwrap().epoch_timestamp;
    let all = [0, 1, 2, 3];

    // Fund Hot Pool via normal deposit + mint so we have a spendable Hot UTXO + eCash note.
    let mq_act = nodes[0]
        .build_create_mint_quote_action(&test_mq_req(500_000))
        .unwrap();
    let (mq_out, _) = run_bft_round(&nodes, &all, 0, ts, mq_act);
    let mq = match mq_out {
        BftActionOutcome::MintQuote(q) => q,
        other => panic!("expected MintQuote, got {other:?}"),
    };
    let (mq_ver, mq_ah) = parse_bech32m_for_network(&mq.address, Network::Devnet).unwrap();
    let (dep_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new(mq_ver, mq_ah, 500_000)]);
    rpc.mine_empty_blocks(5);
    let mut obs = Vec::new();
    for &i in &[0, 1, 2] {
        obs.extend(nodes[i].collect_local_deposit_observations().unwrap());
    }
    let _ = run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::ConfirmDeposit {
            quote_id: mq.quote_id.clone(),
            l1_txid: dep_txid,
            confirmed_grains: 500_000,
            confirmations: 6,
            credited_outpoints: vec![(dep_txid, 0)],
            observations: obs,
        },
    );
    let secret = [0x77; 32];
    let note = Note::new(
        nodes[0].federation_id(),
        0,
        500_000,
        BEARER_LOCK_HASH,
        secret,
    )
    .unwrap();
    let (mint_out, _) = run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::Mint {
            req: signed_mint_req(
                &nodes[0].federation_id(),
                mq.quote_id.clone(),
                0,
                500_000,
                vec![MintOutputSpec {
                    amount: 500_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: note.note_id(),
                    recovery_hint: None,
                }],
            ),
        },
    );
    let mint_resp = match mint_out {
        BftActionOutcome::MintResponse(m) => m,
        other => panic!("expected MintResponse, got {other:?}"),
    };

    // Sync local vault UTXOs across all 4 guardians.
    for n in &nodes {
        n.sync_vault_utxos_from_l1().unwrap();
    }

    // Create a melt quote + submit melt.
    let dest_addr = format_address_bech32m(Network::Devnet, 1, &[0x44; 32]);
    let (dest_ver, dest_ah) = parse_bech32m_for_network(&dest_addr, Network::Devnet).unwrap();
    let mq_melt_act = nodes[0]
        .build_create_melt_quote_action(MeltQuoteRequest {
            address: dest_addr.clone(),
            amount_grains: 100_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let (melt_q_out, _) = run_bft_round(&nodes, &all, 0, ts, mq_melt_act);
    let melt_q = match melt_q_out {
        BftActionOutcome::MeltQuote(q) => q,
        other => panic!("expected MeltQuote, got {other:?}"),
    };
    let nf = note.nullifier().unwrap();
    let change_cm = compute_commitment(
        &nodes[0].federation_id(),
        0,
        500_000 - (100_000 + melt_q.fee_reserve_grains),
        &BEARER_LOCK_HASH,
        &compute_note_id(&[0x78; 32]),
    )
    .unwrap();
    let melt_req_id = "req_melt_seq_test".to_string();
    let bind_digest = compute_melt_bind_digest_with_refund(
        &melt_req_id,
        &melt_q.quote_id,
        dest_ver,
        &dest_ah,
        100_000,
        &[0u8; 32],
        &[0u8; 32],
        &[],
        None,
    );
    let stmt = SwapMeltStatement {
        federation_id: nodes[0].federation_id(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf],
        out_commitments: vec![change_cm],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 100_000 + melt_q.fee_reserve_grains,
        fee: 0,
        bind_digest,
    };
    let proof_b64 = BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt));
    let _ = run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::Melt {
            req: MeltRequest {
                request_id: melt_req_id,
                quote_id: melt_q.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![nf],
                out_commitments: vec![change_cm],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest,
                stark_proof_b64: proof_b64,
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            },
        },
    );

    // Simulate a guardian whose local `next_batch_seq` was bumped ahead (6 vs 1 on others):
    {
        let mut st = nodes[0].load_state().unwrap();
        st.next_batch_seq = 6;
        let wtx = nodes[0].storage.begin_write().unwrap();
        FedStorage::write_fed_state(&wtx, &st).unwrap();
        wtx.commit().unwrap();
    }
    let batch_act = nodes[0]
        .build_melt_batch_proposal_action()
        .unwrap()
        .unwrap();
    match &batch_act {
        BftAction::ProposeMeltBatch { batch_id, .. } => {
            assert_eq!(batch_id, "mb_0000000000000006");
        }
        other => panic!("expected ProposeMeltBatch, got {other:?}"),
    }
    let _ = run_bft_round(&nodes, &all, 0, ts, batch_act);

    // Defense-in-depth: ALL 4 guardians MUST now have `next_batch_seq == 7`, preventing any
    // duplicate `mb_0000000000000006` stall when another guardian leads next!
    for (idx, n) in nodes.iter().enumerate() {
        assert_eq!(
            n.load_state().unwrap().next_batch_seq,
            7,
            "guardian {idx} must advance next_batch_seq past committed mb_0000000000000006"
        );
    }
}

#[test]
fn propose_melt_batch_rejects_far_ahead_or_non_canonical_batch_id() {
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let nodes = build_distributed_cluster(
        Network::Devnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    let ts = nodes[0].load_state().unwrap().epoch_timestamp;
    let all = [0, 1, 2, 3];

    // Fund Hot Pool via normal deposit + mint so we have a spendable Hot UTXO + eCash note.
    let mq_act = nodes[0]
        .build_create_mint_quote_action(&test_mq_req(500_000))
        .unwrap();
    let (mq_out, _) = run_bft_round(&nodes, &all, 0, ts, mq_act);
    let mq = match mq_out {
        BftActionOutcome::MintQuote(q) => q,
        other => panic!("expected MintQuote, got {other:?}"),
    };
    let (mq_ver, mq_ah) = parse_bech32m_for_network(&mq.address, Network::Devnet).unwrap();
    let (dep_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new(mq_ver, mq_ah, 500_000)]);
    rpc.mine_empty_blocks(5);
    let mut obs = Vec::new();
    for &i in &[0, 1, 2] {
        obs.extend(nodes[i].collect_local_deposit_observations().unwrap());
    }
    let _ = run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::ConfirmDeposit {
            quote_id: mq.quote_id.clone(),
            l1_txid: dep_txid,
            confirmed_grains: 500_000,
            confirmations: 6,
            credited_outpoints: vec![(dep_txid, 0)],
            observations: obs,
        },
    );
    let secret = [0x77; 32];
    let note = Note::new(
        nodes[0].federation_id(),
        0,
        500_000,
        BEARER_LOCK_HASH,
        secret,
    )
    .unwrap();
    let (mint_out, _) = run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::Mint {
            req: signed_mint_req(
                &nodes[0].federation_id(),
                mq.quote_id.clone(),
                0,
                500_000,
                vec![MintOutputSpec {
                    amount: 500_000,
                    lock_hash: BEARER_LOCK_HASH,
                    note_id: note.note_id(),
                    recovery_hint: None,
                }],
            ),
        },
    );
    let mint_resp = match mint_out {
        BftActionOutcome::MintResponse(m) => m,
        other => panic!("expected MintResponse, got {other:?}"),
    };

    // Sync local vault UTXOs across all 4 guardians.
    for n in &nodes {
        n.sync_vault_utxos_from_l1().unwrap();
    }

    // Create a melt quote + submit melt.
    let dest_addr = format_address_bech32m(Network::Devnet, 1, &[0x44; 32]);
    let (dest_ver, dest_ah) = parse_bech32m_for_network(&dest_addr, Network::Devnet).unwrap();
    let mq_melt_act = nodes[0]
        .build_create_melt_quote_action(MeltQuoteRequest {
            address: dest_addr.clone(),
            amount_grains: 100_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let (melt_q_out, _) = run_bft_round(&nodes, &all, 0, ts, mq_melt_act);
    let melt_q = match melt_q_out {
        BftActionOutcome::MeltQuote(q) => q,
        other => panic!("expected MeltQuote, got {other:?}"),
    };
    let nf = note.nullifier().unwrap();
    let change_cm = compute_commitment(
        &nodes[0].federation_id(),
        0,
        500_000 - (100_000 + melt_q.fee_reserve_grains),
        &BEARER_LOCK_HASH,
        &compute_note_id(&[0x78; 32]),
    )
    .unwrap();
    let melt_req_id = "req_melt_seq_test".to_string();
    let bind_digest = compute_melt_bind_digest_with_refund(
        &melt_req_id,
        &melt_q.quote_id,
        dest_ver,
        &dest_ah,
        100_000,
        &[0u8; 32],
        &[0u8; 32],
        &[],
        None,
    );
    let stmt = SwapMeltStatement {
        federation_id: nodes[0].federation_id(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf],
        out_commitments: vec![change_cm],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: 100_000 + melt_q.fee_reserve_grains,
        fee: 0,
        bind_digest,
    };
    let proof_b64 = BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt));
    let _ = run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::Melt {
            req: MeltRequest {
                request_id: melt_req_id,
                quote_id: melt_q.quote_id.clone(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: mint_resp.new_root,
                nullifiers: vec![nf],
                out_commitments: vec![change_cm],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                fee: 0,
                bind_digest,
                stark_proof_b64: proof_b64,
                lock_witnesses: vec![],
                refund_note_id: None,
                refund_lock_hash: None,
                refund_recovery_hint: None,
                recovery_hints: vec![],
            },
        },
    );

    // A faulty leader proposes an otherwise valid batch whose id would pin every guardian's
    // `next_batch_seq` at u64::MAX, or a non-canonical id. Followers MUST reject both.
    let honest = nodes[0]
        .build_melt_batch_proposal_action()
        .unwrap()
        .unwrap();
    let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
    let leader_gid = nodes[0].expected_leader(next_seq, 0);
    let leader = all
        .iter()
        .copied()
        .find(|&i| nodes[i].quorum().local_guardian_id() == Some(leader_gid))
        .unwrap();
    let far_ahead = format!("mb_{:016x}", 1 + MAX_MELT_BATCH_SEQ_SKEW + 1);
    for bad_id in [
        "mb_ffffffffffffffff".to_string(),
        far_ahead,
        "mb_000000000000000A".to_string(),
        "mb_1".to_string(),
        "batch-1".to_string(),
    ] {
        let mut bad = honest.clone();
        if let BftAction::ProposeMeltBatch { batch_id, .. } = &mut bad {
            *batch_id = bad_id.clone();
        }
        let bad_prop = nodes[leader].build_proposal(0, ts, bad).unwrap();
        for &i in &all {
            if i == leader {
                continue;
            }
            assert!(
                matches!(
                    nodes[i].handle_prepare(&bad_prop),
                    Err(FedError::InvalidRequest(_))
                ),
                "guardian {i} must reject melt batch id {bad_id}"
            );
        }
    }

    // The furthest allowed jump still commits on every guardian.
    let mut edge = honest.clone();
    if let BftAction::ProposeMeltBatch { batch_id, .. } = &mut edge {
        *batch_id = format!("mb_{:016x}", 1 + MAX_MELT_BATCH_SEQ_SKEW);
    }
    let _ = run_bft_round(&nodes, &all, 0, ts, edge);
    for (idx, n) in nodes.iter().enumerate() {
        assert_eq!(
            n.load_state().unwrap().next_batch_seq,
            2 + MAX_MELT_BATCH_SEQ_SKEW,
            "guardian {idx} must advance past the committed in-bound batch id"
        );
    }
}

#[test]
fn parse_melt_batch_seq_accepts_only_canonical_ids() {
    assert_eq!(parse_melt_batch_seq("mb_0000000000000001"), Some(1));
    assert_eq!(parse_melt_batch_seq("mb_00000000000000ff"), Some(255));
    assert_eq!(parse_melt_batch_seq("mb_ffffffffffffffff"), Some(u64::MAX));
    assert_eq!(parse_melt_batch_seq("mb_00000000000000FF"), None);
    assert_eq!(parse_melt_batch_seq("mb_1"), None);
    assert_eq!(parse_melt_batch_seq("mb_+000000000000001"), None);
    assert_eq!(parse_melt_batch_seq("mb_00000000000000001"), None);
    assert_eq!(parse_melt_batch_seq("vt_refill_0000000000000001"), None);
    assert_eq!(parse_melt_batch_seq(""), None);
}

#[test]
fn ghsa_95wp_bft_followers_reject_unauth_mint_and_legacy_replay_still_works() {
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let nodes = build_distributed_cluster(
        Network::Devnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    let all = [0usize, 1, 2, 3];
    let fed_id = nodes[0].federation_id();
    let ts = nodes[0].load_state().unwrap().epoch_timestamp;

    // 1. Malicious leader proposing CreateMintQuote with claim_pubkey = None MUST be rejected by followers!
    let (lidx, fidx) = dist_leader_and_follower(&nodes, 0);
    let hot1_addr = {
        let mut g = nodes[lidx].inner.lock().unwrap();
        g.vault_keys
            .derive_address(VaultTier::HotPayoutPool, 1)
            .unwrap()
            .address
    };
    let no_pk_prop = nodes[lidx]
        .build_proposal(
            0,
            ts,
            BftAction::CreateMintQuote {
                quote_id: "mq_no_pk_attack".into(),
                deposit_index: 1,
                amount_grains: 50_000,
                created_unix: ts,
                expiry_unix: ts + nodes[0].config().mint_quote_ttl_secs,
                monitor_until_unix: ts
                    + nodes[0].config().mint_quote_ttl_secs
                    + nodes[0].config().l1_policy.late_deposit_monitor_secs,
                is_hot_address: true,
                address: hot1_addr.clone(),
                claim_pubkey: None,
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[fidx].handle_prepare(&no_pk_prop),
            Err(FedError::InvalidRequest(_))
        ),
        "BFT follower MUST reject live CreateMintQuote with claim_pubkey=None"
    );

    // 2. Create legitimate owner-bound quote and fund it -> PAID.
    let quote = dist_create_mint_quote(&nodes, &all, 0, ts, 60_000);
    assert_eq!(quote.claim_pubkey, Some(test_claim_kp().0));
    let _ = dist_fund_and_confirm_deposit(&nodes, &all, &rpc, 0, ts, &quote, 60_000, false);

    // 3. Malicious leader proposing BftAction::Mint with missing/forged/tampered claim_sig MUST be rejected by followers!
    let (lidx2, fidx2) = dist_leader_and_follower(&nodes, 0);
    let attacker_out = MintOutputSpec {
        amount: 60_000,
        lock_hash: BEARER_LOCK_HASH,
        note_id: compute_note_id(&[0xEE; 32]),
        recovery_hint: None,
    };
    let unsigned_mint = MintRequest {
        quote_id: quote.quote_id.clone(),
        tree_id: 0,
        outputs: vec![attacker_out.clone()],
        claim_sig: None,
    };
    let prop_unsigned = nodes[lidx2]
        .build_proposal(0, ts, BftAction::Mint { req: unsigned_mint })
        .unwrap();
    assert!(
        matches!(
            nodes[fidx2].handle_prepare(&prop_unsigned),
            Err(FedError::MintAuthFailed(_))
        ),
        "BFT follower MUST reject leader-proposed Mint with missing claim_sig"
    );

    let (_evil_pk, evil_sk) = generate_keypair_from_seed([0xFA; 32]);
    let forged_digest = compute_mint_claim_digest(
        &fed_id,
        &quote.quote_id,
        0,
        60_000,
        std::slice::from_ref(&attacker_out),
    );
    let forged_mint = MintRequest {
        quote_id: quote.quote_id.clone(),
        tree_id: 0,
        outputs: vec![attacker_out.clone()],
        claim_sig: Some(sign_message(&evil_sk, &forged_digest).unwrap()),
    };
    let prop_forged = nodes[lidx2]
        .build_proposal(0, ts, BftAction::Mint { req: forged_mint })
        .unwrap();
    assert!(
        matches!(
            nodes[fidx2].handle_prepare(&prop_forged),
            Err(FedError::MintAuthFailed(_))
        ),
        "BFT follower MUST reject leader-proposed Mint with forged claim_sig"
    );

    // 4. Legitimate owner's signed Mint commits cleanly across all 4 guardians.
    let (_note, owner_req, mint_resp) =
        dist_mint_single_bearer(&nodes, &all, 0, ts, &quote.quote_id, 60_000, [0x42; 32]);
    assert_eq!(mint_resp.leaf_indices, vec![0]);

    // 5. Cached idempotent retry with fresh signature returns cached response; unauthenticated returns MintAuthFailed;
    //    valid owner with altered outputs returns Conflict.
    let fresh_retry = signed_mint_req(
        &fed_id,
        quote.quote_id.clone(),
        0,
        60_000,
        owner_req.outputs.clone(),
    );
    assert_eq!(
        nodes[0].cached_mint_response(&fresh_retry).unwrap(),
        Some(mint_resp)
    );
    let mut unauth_retry = owner_req.clone();
    unauth_retry.claim_sig = None;
    assert!(matches!(
        nodes[0].cached_mint_response(&unauth_retry),
        Err(FedError::MintAuthFailed(_))
    ));
    let altered_retry = signed_mint_req(
        &fed_id,
        quote.quote_id.clone(),
        0,
        60_000,
        vec![attacker_out],
    );
    assert!(matches!(
        nodes[0].cached_mint_response(&altered_retry),
        Err(FedError::Conflict(_))
    ));

    // 6. Legacy pre-patch quote (claim_pubkey == None) fails closed on live mint (`MintAuthFailed`)!
    let legacy_quote = StoredDepositQuote {
        quote_id: "mq_0000000000000099".into(),
        tier: VaultTier::HotPayoutPool,
        derivation_index: 99,
        address: hot1_addr,
        addr_hash: [0x99; 32],
        requested_amount_grains: 10_000,
        credited_grains: 10_000,
        confirmations: 6,
        required_confirmations: 6,
        state: MintQuoteState::Paid,
        created_unix: ts,
        expiry_unix: ts + 3_600,
        monitor_until_unix: ts + 86_400,
        l1_txid: Some([0x77; 32]),
        used_fast_confirmations: false,
        fast_reorg_absorbed: false,
        issued_request_hash: None,
        issued_response: None,
        claim_pubkey: None,
        guardian_sigs: Vec::new(),
        credited_l1_txids: vec![[0x77; 32]],
        additional_quote_ids: Vec::new(),
    };
    let wtx = nodes[0].storage.begin_write().unwrap();
    FedStorage::write_deposit_in_wtx(&wtx, &legacy_quote).unwrap();
    wtx.commit().unwrap();
    let legacy_req = MintRequest {
        quote_id: legacy_quote.quote_id.clone(),
        tree_id: 0,
        outputs: vec![MintOutputSpec {
            amount: 10_000,
            lock_hash: BEARER_LOCK_HASH,
            note_id: compute_note_id(&[0x33; 32]),
            recovery_hint: None,
        }],
        claim_sig: None,
    };
    assert!(
        matches!(
            nodes[0].pre_validate_mint(&legacy_req),
            Err(FedError::MintAuthFailed(_))
        ),
        "legacy quote with claim_pubkey=None MUST fail closed on live mint"
    );
    // Historical BFT replay (`allow_legacy_replay = true`) still validates cleanly for pre-patch epochs.
    let st0 = nodes[0].load_state().unwrap();
    assert!(nodes[0]
        .validate_mint_request(
            &st0,
            &legacy_req,
            super::ecash::hash_mint_request(&legacy_req),
            true
        )
        .is_ok());

    // Legacy ALREADY-ISSUED quote (`claim_pubkey = None`, `state = Issued`):
    // exact matching `issued_request_hash` returns the cached MintResponse, while a probe with
    // altered outputs fails closed with MintAuthFailed (401) rather than leaking Conflict.
    let legacy_req_hash = super::ecash::hash_mint_request(&legacy_req);
    let cached_legacy_resp = MintResponse {
        quote_id: legacy_quote.quote_id.clone(),
        tree_id: 0,
        leaf_indices: vec![99],
        new_root: [0xAB; 32],
        epoch_id: 1,
        epoch_timestamp: ts,
        guardian_sigs: Vec::new(),
    };
    let mut legacy_issued = legacy_quote;
    legacy_issued.state = MintQuoteState::Issued;
    legacy_issued.issued_request_hash = Some(legacy_req_hash);
    legacy_issued.issued_response = Some(cached_legacy_resp.clone());
    let wtx = nodes[0].storage.begin_write().unwrap();
    FedStorage::write_deposit_in_wtx(&wtx, &legacy_issued).unwrap();
    wtx.commit().unwrap();

    assert_eq!(
        nodes[0].cached_mint_response(&legacy_req).unwrap(),
        Some(cached_legacy_resp),
        "exact-hash retry of an already-ISSUED legacy quote must recover cached MintResponse"
    );
    let mut probe_legacy = legacy_req;
    probe_legacy.outputs[0].note_id = compute_note_id(&[0x44; 32]);
    assert!(
        matches!(
            nodes[0].cached_mint_response(&probe_legacy),
            Err(FedError::MintAuthFailed(_))
        ),
        "altered-output probe of an already-ISSUED legacy quote must return MintAuthFailed"
    );
}

#[test]
fn pentest_r4_c01_forged_confirm_deposit_rejected_against_local_l1() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes = build_distributed_cluster(
        Network::Testnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    let all = [0usize, 1, 2, 3];
    let ts = nodes[0].info().unwrap().epoch_timestamp;
    let fed_id = nodes[0].federation_id();

    let (claim_pk, _claim_sk) = test_claim_kp();
    let create_act = nodes[0]
        .build_create_mint_quote_action(&MintQuoteRequest {
            amount_grains: 100_000,
            claim_pubkey: *claim_pk,
        })
        .unwrap();
    let quote = match run_bft_round(&nodes, &all, 0, ts, create_act).0 {
        BftActionOutcome::MintQuote(q) => q,
        other => panic!("expected MintQuote, got {other:?}"),
    };
    let (_, dep_hash) = parse_bech32m_for_network(&quote.address, Network::Testnet).unwrap();

    let sign_obs = |l1_txid: Hash32,
                    confirmed_grains: u64,
                    confirmations: u64,
                    credited_outpoints: Vec<(Hash32, u32)>|
     -> Vec<DepositObservation> {
        [0usize, 1, 2]
            .iter()
            .map(|&i| {
                let mut obs = DepositObservation {
                    federation_id: fed_id,
                    quote_id: quote.quote_id.clone(),
                    l1_txid,
                    confirmed_grains,
                    confirmations,
                    credited_outpoints: credited_outpoints.clone(),
                    guardian_id: nodes[i].quorum().local_guardian_id().unwrap(),
                    sig: Vec::new(),
                };
                obs.sig = nodes[i]
                    .quorum()
                    .sign_local_digest(&obs.digest())
                    .unwrap()
                    .signature;
                obs
            })
            .collect()
    };

    let next_leader_and_follower = |nodes: &[FederationEngine<_, _>]| -> (usize, usize) {
        let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
        let leader_gid = nodes[0].expected_leader(next_seq, 0);
        let leader_idx = all
            .iter()
            .copied()
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(leader_gid))
            .unwrap();
        (leader_idx, (leader_idx + 1) % 4)
    };

    // Attack 1: 3-of-4 signed DepositObservation quorum for a completely fabricated L1 txid.
    let fake_txid = [0xFA; 32];
    let (leader_idx, follower_idx) = next_leader_and_follower(&nodes);
    let prop_fake = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: quote.quote_id.clone(),
                l1_txid: fake_txid,
                confirmed_grains: 100_000,
                confirmations: 10,
                credited_outpoints: vec![(fake_txid, 0)],
                observations: sign_obs(fake_txid, 100_000, 10, vec![(fake_txid, 0)]),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_fake),
            Err(FedError::PolicyViolation(_))
        ),
        "C-01: forged ConfirmDeposit with nonexistent L1 txid MUST fail local L1 verification"
    );

    // Attack 2: Existing confirmed L1 tx paying a WRONG address.
    let (wrong_addr_txid, _) =
        rpc.credit_confirmed_outputs(vec![Output::new_v2([0xEE; 32], 100_000)]);
    rpc.mine_empty_blocks(6);
    let prop_wrong_addr = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: quote.quote_id.clone(),
                l1_txid: wrong_addr_txid,
                confirmed_grains: 100_000,
                confirmations: 7,
                credited_outpoints: vec![(wrong_addr_txid, 0)],
                observations: sign_obs(wrong_addr_txid, 100_000, 7, vec![(wrong_addr_txid, 0)]),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_wrong_addr),
            Err(FedError::PolicyViolation(_))
        ),
        "C-01: ConfirmDeposit referencing output to wrong address MUST be rejected"
    );

    // Attack 3: Immature coinbase deposit (< 6 confs on testnet).
    let (cb_txid, _) = rpc.credit_coinbase_outputs(vec![Output::new_v2(dep_hash, 100_000)]);
    rpc.mine_empty_blocks(1); // 2 confs < 6 maturity
    let prop_immature_cb = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: quote.quote_id.clone(),
                l1_txid: cb_txid,
                confirmed_grains: 100_000,
                confirmations: 2,
                credited_outpoints: vec![(cb_txid, 0)],
                observations: sign_obs(cb_txid, 100_000, 2, vec![(cb_txid, 0)]),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_immature_cb),
            Err(FedError::PolicyViolation(_))
        ),
        "C-01: immature coinbase ConfirmDeposit MUST be rejected"
    );

    // Real confirmed non-coinbase deposit of 100_000 grains to `dep_hash`.
    let (real_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 100_000)]);
    rpc.mine_empty_blocks(6);

    // Attack 4: Inflated `confirmed_grains` (500_000 instead of actual 100_000).
    let prop_inflated = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: quote.quote_id.clone(),
                l1_txid: real_txid,
                confirmed_grains: 500_000,
                confirmations: 7,
                credited_outpoints: vec![(real_txid, 0)],
                observations: sign_obs(real_txid, 500_000, 7, vec![(real_txid, 0)]),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_inflated),
            Err(FedError::PolicyViolation(_))
        ),
        "C-01: inflated confirmed_grains MUST fail local L1 sum check"
    );

    // Attack 5a: Fabricated `confirmations = u64::MAX` exceeding observations -> Quorum error.
    let prop_max_confs = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: quote.quote_id.clone(),
                l1_txid: real_txid,
                confirmed_grains: 100_000,
                confirmations: u64::MAX,
                credited_outpoints: vec![(real_txid, 0)],
                observations: sign_obs(real_txid, 100_000, 7, vec![(real_txid, 0)]),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_max_confs),
            Err(FedError::Quorum(_))
        ),
        "C-01: confirmations=u64::MAX above observation confirmations MUST fail quorum check"
    );

    // Attack 5b: Even if 3 colluding guardians sign `confirmations = u64::MAX`, local L1 check rejects!
    let prop_colluding_max = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: quote.quote_id.clone(),
                l1_txid: real_txid,
                confirmed_grains: 100_000,
                confirmations: u64::MAX,
                credited_outpoints: vec![(real_txid, 0)],
                observations: sign_obs(real_txid, 100_000, u64::MAX, vec![(real_txid, 0)]),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_colluding_max),
            Err(FedError::PolicyViolation(_))
        ),
        "C-01: colluding confirmations=u64::MAX MUST fail local L1 confirmation check"
    );

    // Attack 6: `l1_txid` missing from `credited_outpoints`.
    let prop_missing_txid = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::ConfirmDeposit {
                quote_id: quote.quote_id.clone(),
                l1_txid: wrong_addr_txid,
                confirmed_grains: 100_000,
                confirmations: 7,
                credited_outpoints: vec![(real_txid, 0)],
                observations: sign_obs(wrong_addr_txid, 100_000, 7, vec![(real_txid, 0)]),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_missing_txid),
            Err(FedError::InvalidRequest(_))
        ),
        "C-01: ConfirmDeposit l1_txid must appear in credited_outpoints"
    );

    // Legitimate ConfirmDeposit succeeds across all 4 guardians!
    let valid_obs = sign_obs(real_txid, 100_000, 7, vec![(real_txid, 0)]);
    run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::ConfirmDeposit {
            quote_id: quote.quote_id.clone(),
            l1_txid: real_txid,
            confirmed_grains: 100_000,
            confirmations: 7,
            credited_outpoints: vec![(real_txid, 0)],
            observations: valid_obs,
        },
    );
    for n in &nodes {
        let q = n.get_mint_quote(&quote.quote_id).unwrap();
        assert_eq!(q.state, MintQuoteState::Paid);
        assert_eq!(q.credited_grains, 100_000);
    }
}

#[test]
fn pentest_r4_c02_forged_melt_batch_lifecycle_actions_rejected_against_local_l1() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes = build_distributed_cluster(
        Network::Testnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    let all = [0usize, 1, 2, 3];
    let ts = nodes[0].info().unwrap().epoch_timestamp;
    let fed_id = nodes[0].federation_id();

    let (_quote, dep_txid, note_in, _, mint_resp) =
        dist_fund_and_mint_bearer(&nodes, &all, &rpc, ts, 120_000, [0xE1u8; 32], false);
    let _melt_quote = dist_create_and_submit_melt(
        &nodes,
        &all,
        ts,
        &note_in,
        mint_resp.new_root,
        "req_c02_melt",
        [0xE9u8; 32],
        50_000,
        [0xE2u8; 32],
    );
    for n in &nodes {
        n.sync_vault_utxos_from_l1().unwrap();
    }
    let batch_act = nodes[0]
        .build_melt_batch_proposal_action()
        .unwrap()
        .unwrap();
    let (batch_id, l1_txid) = match run_bft_round(&nodes, &all, 0, ts, batch_act).0 {
        BftActionOutcome::MeltBatchProposed { batch_id, l1_txid } => (batch_id, l1_txid),
        other => panic!("expected MeltBatchProposed, got {other:?}"),
    };

    let next_leader_and_follower = |nodes: &[FederationEngine<_, _>]| -> (usize, usize) {
        let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
        let leader_gid = nodes[0].expected_leader(next_seq, 0);
        let leader_idx = all
            .iter()
            .copied()
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(leader_gid))
            .unwrap();
        (leader_idx, (leader_idx + 1) % 4)
    };
    let sign_tx_obs =
        |txid: Hash32, confirmed: bool, confirmations: u64| -> Vec<TxConfirmObservation> {
            [0usize, 1, 2]
                .iter()
                .map(|&i| {
                    let mut obs = TxConfirmObservation {
                        federation_id: fed_id,
                        l1_txid: txid,
                        confirmed,
                        confirmations,
                        block_height: if confirmed { Some(10) } else { None },
                        guardian_id: nodes[i].quorum().local_guardian_id().unwrap(),
                        sig: Vec::new(),
                    };
                    obs.sig = nodes[i]
                        .quorum()
                        .sign_local_digest(&obs.digest())
                        .unwrap()
                        .signature;
                    obs
                })
                .collect()
        };

    // Attack 1: MarkMeltBroadcast BEFORE the melt batch tx exists in local L1 mempool or chain.
    let (leader_idx, follower_idx) = next_leader_and_follower(&nodes);
    let prop_unbroadcast = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::MarkMeltBroadcast {
                batch_id: batch_id.clone(),
                l1_txid,
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_unbroadcast),
            Err(FedError::PolicyViolation(_))
        ),
        "C-02: MarkMeltBroadcast without L1 mempool/chain presence MUST be rejected"
    );

    // Now legitimately partial-sign, assemble, and submit the melt batch tx to L1 mempool.
    let ps0 = nodes[0].sign_local_melt_batch(&batch_id).unwrap();
    let ps1 = nodes[1].sign_local_melt_batch(&batch_id).unwrap();
    let ps2 = nodes[2].sign_local_melt_batch(&batch_id).unwrap();
    let (assembled_txid, raw_tx) = nodes[0]
        .verify_and_assemble_melt_batch(&batch_id, &[ps0, ps1, ps2])
        .unwrap();
    assert_eq!(assembled_txid, l1_txid);
    rpc.submit_tx(&Transaction::from_bytes(&raw_tx).unwrap(), true)
        .unwrap();

    run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::MarkMeltBroadcast {
            batch_id: batch_id.clone(),
            l1_txid,
        },
    );

    // Attack 2: ConfirmMeltBatch while tx is STILL in mempool (0 confirmations), even with 3 forged obs.
    let (leader_idx, follower_idx) = next_leader_and_follower(&nodes);
    let prop_mempool_confirm = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::ConfirmMeltBatch {
                batch_id: batch_id.clone(),
                confirmations: 10,
                observations: sign_tx_obs(l1_txid, true, 10),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_mempool_confirm),
            Err(FedError::PolicyViolation(_))
        ),
        "C-02: ConfirmMeltBatch for unconfirmed mempool tx MUST be rejected"
    );

    // Attack 3: ConfirmMeltBatch substituting observations of an unrelated confirmed txid (`dep_txid`).
    let prop_unrelated = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::ConfirmMeltBatch {
                batch_id: batch_id.clone(),
                confirmations: 7,
                observations: sign_tx_obs(dep_txid, true, 7),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_unrelated),
            Err(FedError::Quorum(_)) | Err(FedError::PolicyViolation(_))
        ),
        "C-02: ConfirmMeltBatch with unrelated confirmed txid MUST be rejected"
    );

    // Mine the genuine melt batch tx to 7 confirmations.
    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(6);

    // Attack 4a: ConfirmMeltBatch with `confirmations = u64::MAX` above honest observations -> Quorum error.
    let prop_max_confs = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::ConfirmMeltBatch {
                batch_id: batch_id.clone(),
                confirmations: u64::MAX,
                observations: sign_tx_obs(l1_txid, true, 7),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_max_confs),
            Err(FedError::Quorum(_))
        ),
        "C-02: ConfirmMeltBatch with confirmations=u64::MAX above observations MUST fail quorum check"
    );

    // Attack 4b: Even if 3 colluding guardians sign `confirmations = u64::MAX`, local L1 check rejects!
    let prop_colluding_max = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::ConfirmMeltBatch {
                batch_id: batch_id.clone(),
                confirmations: u64::MAX,
                observations: sign_tx_obs(l1_txid, true, u64::MAX),
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_colluding_max),
            Err(FedError::PolicyViolation(_))
        ),
        "C-02: colluding ConfirmMeltBatch confirmations=u64::MAX MUST fail local L1 check"
    );

    // Attack 5: ProposeAntiZombieSweep when the original melt batch IS already confirmed on L1!
    let az_ts = ts + nodes[0].config().l1_policy.melt_timeout_secs + 60;
    for n in &nodes {
        n.set_consensus_timestamp_for_test(az_ts).unwrap();
    }
    let forged_unconf_obs = sign_tx_obs(l1_txid, false, 0);
    let az_act = nodes[0]
        .build_anti_zombie_proposal_action(&batch_id, forged_unconf_obs)
        .unwrap()
        .expect("builder constructs anti-zombie sweep action");
    let prop_fake_az = nodes[leader_idx].build_proposal(0, az_ts, az_act).unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_fake_az),
            Err(FedError::PolicyViolation(_))
        ),
        "C-02: ProposeAntiZombieSweep on an already-confirmed melt batch MUST be rejected"
    );

    // Genuine ConfirmMeltBatch succeeds cleanly!
    let real_obs: Vec<TxConfirmObservation> = [0, 1, 2]
        .iter()
        .map(|&i| nodes[i].collect_local_tx_observations(&[l1_txid]).unwrap()[0].clone())
        .collect();
    run_bft_round(
        &nodes,
        &all,
        0,
        az_ts,
        BftAction::ConfirmMeltBatch {
            batch_id: batch_id.clone(),
            confirmations: 7,
            observations: real_obs,
        },
    );
    for n in &nodes {
        assert_eq!(n.list_active_melt_batches().unwrap().len(), 0);
    }
}

#[test]
fn pentest_r4_h04_h05_m02_m03_consensus_and_policy_regressions() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes = build_distributed_cluster(
        Network::Testnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    let all = [0usize, 1, 2, 3];
    let ts = nodes[0].info().unwrap().epoch_timestamp;
    let fed_id = nodes[0].federation_id();

    let next_leader_and_follower = |nodes: &[FederationEngine<_, _>]| -> (usize, usize) {
        let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
        let leader_gid = nodes[0].expected_leader(next_seq, 0);
        let leader_idx = all
            .iter()
            .copied()
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(leader_gid))
            .unwrap();
        (leader_idx, (leader_idx + 1) % 4)
    };

    // --- M-03: CreateMeltQuote must enforce exact fee_reserve, exact expiry_unix, canonical quote_id ---
    let rx_addr = format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &[0x51u8; 32]);
    let base_act = nodes[0]
        .build_create_melt_quote_action(MeltQuoteRequest {
            address: rx_addr.clone(),
            amount_grains: 50_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let (canon_qid, canon_reserve, canon_created, canon_expiry) = match &base_act {
        BftAction::CreateMeltQuote {
            quote_id,
            fee_reserve_grains,
            created_unix,
            expiry_unix,
            ..
        } => (
            quote_id.clone(),
            *fee_reserve_grains,
            *created_unix,
            *expiry_unix,
        ),
        other => panic!("expected CreateMeltQuote, got {other:?}"),
    };
    let (leader_idx, follower_idx) = next_leader_and_follower(&nodes);

    // M-03a: Inflated fee_reserve_grains (14_000_000_000) -> rejected!
    let prop_inflated_fee = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::CreateMeltQuote {
                req: MeltQuoteRequest {
                    address: rx_addr.clone(),
                    amount_grains: 50_000,
                    speed: MeltSpeed::Batched,
                },
                quote_id: canon_qid.clone(),
                fee_reserve_grains: 14_000_000_000,
                created_unix: canon_created,
                expiry_unix: canon_expiry,
            },
        )
        .unwrap();
    assert!(matches!(
        nodes[follower_idx].handle_prepare(&prop_inflated_fee),
        Err(FedError::InvalidRequest(_))
    ));

    // M-03b: Non-exact expiry_unix -> rejected!
    let prop_bad_expiry = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::CreateMeltQuote {
                req: MeltQuoteRequest {
                    address: rx_addr.clone(),
                    amount_grains: 50_000,
                    speed: MeltSpeed::Batched,
                },
                quote_id: canon_qid.clone(),
                fee_reserve_grains: canon_reserve,
                created_unix: canon_created,
                expiry_unix: ts + 60,
            },
        )
        .unwrap();
    assert!(matches!(
        nodes[follower_idx].handle_prepare(&prop_bad_expiry),
        Err(FedError::InvalidRequest(_))
    ));

    // M-03c: Non-canonical quote_id -> rejected!
    let prop_bad_qid = nodes[leader_idx]
        .build_proposal(
            0,
            ts,
            BftAction::CreateMeltQuote {
                req: MeltQuoteRequest {
                    address: rx_addr.clone(),
                    amount_grains: 50_000,
                    speed: MeltSpeed::Batched,
                },
                quote_id: "mlq_deadbeefdeadbeef".into(),
                fee_reserve_grains: canon_reserve,
                created_unix: canon_created,
                expiry_unix: canon_expiry,
            },
        )
        .unwrap();
    assert!(matches!(
        nodes[follower_idx].handle_prepare(&prop_bad_qid),
        Err(FedError::InvalidRequest(_))
    ));

    // --- M-02: Per-recipient-address unpaid melt quote cap (16) blocks single-address exhaustion ---
    for _ in 0..DEFAULT_MAX_ACTIVE_UNPAID_MELT_QUOTES_PER_ADDR {
        let act = nodes[0]
            .build_create_melt_quote_action(MeltQuoteRequest {
                address: rx_addr.clone(),
                amount_grains: 50_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        run_bft_round(&nodes, &all, 0, ts, act);
    }
    let cap_err = nodes[0]
        .build_create_melt_quote_action(MeltQuoteRequest {
            address: rx_addr.clone(),
            amount_grains: 50_000,
            speed: MeltSpeed::Batched,
        })
        .expect_err("17th unpaid melt quote for same address MUST hit per-address cap");
    assert!(matches!(cap_err, FedError::PolicyViolation(_)));

    // Different recipient address MUST still be accepted!
    let other_addr =
        format_address_bech32m(Network::Testnet, ADDR_VERSION_SQISIGN_L1, &[0x52u8; 32]);
    let other_act = nodes[0]
        .build_create_melt_quote_action(MeltQuoteRequest {
            address: other_addr,
            amount_grains: 50_000,
            speed: MeltSpeed::Batched,
        })
        .expect("different recipient address must not be blocked by per-address cap");
    run_bft_round(&nodes, &all, 0, ts, other_act);

    // --- H-05: AdvanceClock bounded by local wall clock + max_clock_step_secs & strict forward ---
    let wall_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let max_step = nodes[0].config().max_clock_step_secs;
    let cur_ts = wall_now + 100;
    for n in &nodes {
        n.set_consensus_timestamp_for_test(cur_ts).unwrap();
    }
    let (leader_idx, follower_idx) = next_leader_and_follower(&nodes);

    // H-05a: Advancing beyond `wall_now + max_clock_step_secs` -> rejected with PolicyViolation!
    let too_far = wall_now + max_step + 10;
    let samples_far: Vec<(u8, u64, Vec<u8>)> = [0, 1, 2]
        .iter()
        .map(|&i| nodes[i].sign_local_clock_sample(too_far).unwrap())
        .collect();
    let prop_far = nodes[leader_idx]
        .build_proposal(
            0,
            too_far,
            BftAction::AdvanceClock {
                epoch_timestamp: too_far,
                samples: samples_far,
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_far),
            Err(FedError::PolicyViolation(_))
        ),
        "H-05: AdvanceClock past wall_now + max_clock_step_secs MUST be rejected"
    );

    // H-05b: Zero-advance (`epoch_timestamp == cur_ts`) -> rejected with InvalidRequest!
    let samples_same: Vec<(u8, u64, Vec<u8>)> = [0, 1, 2]
        .iter()
        .map(|&i| nodes[i].sign_local_clock_sample(cur_ts).unwrap())
        .collect();
    let prop_same = nodes[leader_idx]
        .build_proposal(
            0,
            cur_ts,
            BftAction::AdvanceClock {
                epoch_timestamp: cur_ts,
                samples: samples_same,
            },
        )
        .unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_same),
            Err(FedError::InvalidRequest(_))
        ),
        "H-05: AdvanceClock with non-strictly-increasing timestamp MUST be rejected"
    );

    // --- H-04: Replay MUST enforce canonical batch_id, sequence skew, and deterministic hot-signer policy ---
    let (_mq, _dep_txid, note_in, _, mint_resp) =
        dist_fund_and_mint_bearer(&nodes, &all, &rpc, cur_ts, 120_000, [0xF1u8; 32], false);
    let _melt_q = dist_create_and_submit_melt(
        &nodes,
        &all,
        cur_ts,
        &note_in,
        mint_resp.new_root,
        "req_h04_melt",
        [0xF9u8; 32],
        50_000,
        [0xF2u8; 32],
    );
    for n in &nodes {
        n.sync_vault_utxos_from_l1().unwrap();
    }
    let valid_batch_act = nodes[0]
        .build_melt_batch_proposal_action()
        .unwrap()
        .unwrap();

    // Helper: forge a quorum-signed BftLogEntry (3-of-4 PrepareQc/PreCommitQc/CommitQc) for replay validation testing.
    let make_forged_log_entry = |action: BftAction| -> BftLogEntry {
        let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
        let leader_gid = nodes[0].expected_leader(next_seq, 0);
        let leader_idx = all
            .iter()
            .copied()
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(leader_gid))
            .unwrap();
        let proposal = nodes[leader_idx].build_proposal(0, cur_ts, action).unwrap();
        let (a_digest, p_hash) = proposal.digests();
        let st = nodes[0].load_state().unwrap();
        let result_epoch_id = st.epoch_id + 1;
        let root_resp = nodes[0].merkle_root(st.active_tree_id).unwrap();
        let prepare_votes = [0usize, 1, 2]
            .iter()
            .map(|&i| {
                let mut v = PrepareVote {
                    federation_id: fed_id,
                    epoch_seq: next_seq,
                    view: 0,
                    proposal_hash: p_hash,
                    action_digest: a_digest,
                    voter_id: nodes[i].quorum().local_guardian_id().unwrap(),
                    sig: Vec::new(),
                };
                v.sig = nodes[i]
                    .quorum()
                    .sign_local_digest(&v.digest())
                    .unwrap()
                    .signature;
                v
            })
            .collect();
        let precommit_votes = [0usize, 1, 2]
            .iter()
            .map(|&i| {
                let mut v = PreCommitVote {
                    federation_id: fed_id,
                    epoch_seq: next_seq,
                    view: 0,
                    proposal_hash: p_hash,
                    action_digest: a_digest,
                    voter_id: nodes[i].quorum().local_guardian_id().unwrap(),
                    sig: Vec::new(),
                };
                v.sig = nodes[i]
                    .quorum()
                    .sign_local_digest(&v.digest())
                    .unwrap()
                    .signature;
                v
            })
            .collect();
        let commit_votes = [0usize, 1, 2]
            .iter()
            .map(|&i| {
                let mut v = CommitVote {
                    federation_id: fed_id,
                    epoch_seq: next_seq,
                    view: 0,
                    proposal_hash: p_hash,
                    result_epoch_id,
                    result_tree_id: st.active_tree_id,
                    result_leaf_count: root_resp.leaf_count,
                    result_anchor_root: root_resp.anchor_root,
                    epoch_timestamp: cur_ts,
                    voter_id: nodes[i].quorum().local_guardian_id().unwrap(),
                    commit_sig: Vec::new(),
                    attestation_sig: Vec::new(),
                    mint_quote_sig: None,
                    extra_mint_quote_sigs: Vec::new(),
                };
                v.commit_sig = nodes[i]
                    .quorum()
                    .sign_local_digest(&v.commit_digest())
                    .unwrap()
                    .signature;
                v.attestation_sig = nodes[i]
                    .quorum()
                    .sign_local_digest(&v.attestation().digest())
                    .unwrap()
                    .signature;
                v
            })
            .collect();
        BftLogEntry {
            epoch_seq: next_seq,
            proposal,
            prepare_qc: PrepareQc {
                federation_id: fed_id,
                epoch_seq: next_seq,
                view: 0,
                proposal_hash: p_hash,
                action_digest: a_digest,
                votes: prepare_votes,
            },
            pre_commit_qc: PreCommitQc {
                federation_id: fed_id,
                epoch_seq: next_seq,
                view: 0,
                proposal_hash: p_hash,
                action_digest: a_digest,
                votes: precommit_votes,
            },
            commit_qc: CommitQc {
                federation_id: fed_id,
                epoch_seq: next_seq,
                view: 0,
                proposal_hash: p_hash,
                result_epoch_id,
                result_tree_id: st.active_tree_id,
                result_leaf_count: root_resp.leaf_count,
                result_anchor_root: root_resp.anchor_root,
                epoch_timestamp: cur_ts,
                votes: commit_votes,
            },
            result_epoch_id,
            result_anchor_root: root_resp.anchor_root,
        }
    };

    // H-04a: Non-canonical batch_id ("mb_evil_batch_0001") MUST be rejected on replay!
    let mut non_canon_act = valid_batch_act.clone();
    if let BftAction::ProposeMeltBatch { batch_id, .. } = &mut non_canon_act {
        *batch_id = "mb_evil_batch_0001".into();
    }
    let entry_non_canon = make_forged_log_entry(non_canon_act);
    assert!(
        matches!(
            nodes[3].replay_committed_entry(&entry_non_canon),
            Err(FedError::InvalidRequest(_))
        ),
        "H-04: replay_committed_entry MUST reject non-canonical batch_id"
    );

    // H-04b: Sequence skew (> MAX_MELT_BATCH_SEQ_SKEW) MUST be rejected on replay!
    let mut skew_act = valid_batch_act.clone();
    if let BftAction::ProposeMeltBatch { batch_id, .. } = &mut skew_act {
        *batch_id = format!("mb_{:016x}", 1 + MAX_MELT_BATCH_SEQ_SKEW + 10);
    }
    let entry_skew = make_forged_log_entry(skew_act);
    assert!(
        matches!(
            nodes[3].replay_committed_entry(&entry_skew),
            Err(FedError::InvalidRequest(_))
        ),
        "H-04: replay_committed_entry MUST enforce MAX_MELT_BATCH_SEQ_SKEW"
    );

    // H-04c: Tripped hot-signer circuit breaker MUST be enforced on replay!
    {
        let mut g = nodes[3].inner.lock().unwrap();
        g.hot_signer.trip("test tripped before replay");
    }
    let entry_valid = make_forged_log_entry(valid_batch_act);
    assert!(
        matches!(
            nodes[3].replay_committed_entry(&entry_valid),
            Err(FedError::CircuitBreakerTripped(_))
        ),
        "H-04: replay_committed_entry MUST enforce deterministic hot-signer circuit breaker"
    );
}

#[test]
fn pentest_r4_review_replay_l1_conf_depth_and_clock_regressions() {
    let rpc = MockScrupleL1Rpc::new(Network::Testnet);
    let nodes = build_distributed_cluster(
        Network::Testnet,
        3,
        4,
        rpc.clone(),
        TestDigestStarkVerifier,
        None,
    );
    let all = [0usize, 1, 2, 3];
    let ts = nodes[0].info().unwrap().epoch_timestamp;
    let fed_id = nodes[0].federation_id();

    let next_leader_and_follower = |nodes: &[FederationEngine<_, _>]| -> (usize, usize) {
        let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
        let leader_gid = nodes[0].expected_leader(next_seq, 0);
        let leader_idx = all
            .iter()
            .copied()
            .find(|&i| nodes[i].quorum().local_guardian_id() == Some(leader_gid))
            .unwrap();
        (leader_idx, (leader_idx + 1) % 4)
    };

    let make_forged_log_entry =
        |nodes: &[FederationEngine<_, _>], epoch_ts: u64, action: BftAction| -> BftLogEntry {
            let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
            let leader_gid = nodes[0].expected_leader(next_seq, 0);
            let leader_idx = all
                .iter()
                .copied()
                .find(|&i| nodes[i].quorum().local_guardian_id() == Some(leader_gid))
                .unwrap();
            let proposal = nodes[leader_idx]
                .build_proposal(0, epoch_ts, action)
                .unwrap();
            let (a_digest, p_hash) = proposal.digests();
            let st = nodes[0].load_state().unwrap();
            let result_epoch_id = st.epoch_id + 1;
            let root_resp = nodes[0].merkle_root(st.active_tree_id).unwrap();
            let prepare_votes = [0usize, 1, 2]
                .iter()
                .map(|&i| {
                    let mut v = PrepareVote {
                        federation_id: fed_id,
                        epoch_seq: next_seq,
                        view: 0,
                        proposal_hash: p_hash,
                        action_digest: a_digest,
                        voter_id: nodes[i].quorum().local_guardian_id().unwrap(),
                        sig: Vec::new(),
                    };
                    v.sig = nodes[i]
                        .quorum()
                        .sign_local_digest(&v.digest())
                        .unwrap()
                        .signature;
                    v
                })
                .collect();
            let precommit_votes = [0usize, 1, 2]
                .iter()
                .map(|&i| {
                    let mut v = PreCommitVote {
                        federation_id: fed_id,
                        epoch_seq: next_seq,
                        view: 0,
                        proposal_hash: p_hash,
                        action_digest: a_digest,
                        voter_id: nodes[i].quorum().local_guardian_id().unwrap(),
                        sig: Vec::new(),
                    };
                    v.sig = nodes[i]
                        .quorum()
                        .sign_local_digest(&v.digest())
                        .unwrap()
                        .signature;
                    v
                })
                .collect();
            let commit_votes = [0usize, 1, 2]
                .iter()
                .map(|&i| {
                    let mut v = CommitVote {
                        federation_id: fed_id,
                        epoch_seq: next_seq,
                        view: 0,
                        proposal_hash: p_hash,
                        result_epoch_id,
                        result_tree_id: st.active_tree_id,
                        result_leaf_count: root_resp.leaf_count,
                        result_anchor_root: root_resp.anchor_root,
                        epoch_timestamp: epoch_ts,
                        voter_id: nodes[i].quorum().local_guardian_id().unwrap(),
                        commit_sig: Vec::new(),
                        attestation_sig: Vec::new(),
                        mint_quote_sig: None,
                        extra_mint_quote_sigs: Vec::new(),
                    };
                    v.commit_sig = nodes[i]
                        .quorum()
                        .sign_local_digest(&v.commit_digest())
                        .unwrap()
                        .signature;
                    v.attestation_sig = nodes[i]
                        .quorum()
                        .sign_local_digest(&v.attestation().digest())
                        .unwrap()
                        .signature;
                    v
                })
                .collect();
            BftLogEntry {
                epoch_seq: next_seq,
                proposal,
                prepare_qc: PrepareQc {
                    federation_id: fed_id,
                    epoch_seq: next_seq,
                    view: 0,
                    proposal_hash: p_hash,
                    action_digest: a_digest,
                    votes: prepare_votes,
                },
                pre_commit_qc: PreCommitQc {
                    federation_id: fed_id,
                    epoch_seq: next_seq,
                    view: 0,
                    proposal_hash: p_hash,
                    action_digest: a_digest,
                    votes: precommit_votes,
                },
                commit_qc: CommitQc {
                    federation_id: fed_id,
                    epoch_seq: next_seq,
                    view: 0,
                    proposal_hash: p_hash,
                    result_epoch_id,
                    result_tree_id: st.active_tree_id,
                    result_leaf_count: root_resp.leaf_count,
                    result_anchor_root: root_resp.anchor_root,
                    epoch_timestamp: epoch_ts,
                    votes: commit_votes,
                },
                result_epoch_id,
                result_anchor_root: root_resp.anchor_root,
            }
        };

    // Mine 10 empty blocks first so `chain_height + 1 >= 11`, ensuring inflated confirmation
    // claims like `confirmations = 6` or `10` are strictly below `chain_height + 1`!
    rpc.mine_empty_blocks(10);

    // --- Review #1 & #2 (C-01): Replay L1 verification, empty outpoints, and conf-depth equality ---
    let (claim_pk, _) = test_claim_kp();
    let create_act = nodes[0]
        .build_create_mint_quote_action(&MintQuoteRequest {
            amount_grains: 50_000, // eligible for fast_confirmations (2 confs on testnet)
            claim_pubkey: *claim_pk,
        })
        .unwrap();
    let quote = match run_bft_round(&nodes, &all, 0, ts, create_act).0 {
        BftActionOutcome::MintQuote(q) => q,
        other => panic!("expected MintQuote, got {other:?}"),
    };
    let (_, dep_hash) = parse_bech32m_for_network(&quote.address, Network::Testnet).unwrap();

    let sign_dep_obs = |l1_txid: Hash32,
                        confirmed_grains: u64,
                        confirmations: u64,
                        credited_outpoints: Vec<(Hash32, u32)>|
     -> Vec<DepositObservation> {
        [0usize, 1, 2]
            .iter()
            .map(|&i| {
                let mut obs = DepositObservation {
                    federation_id: fed_id,
                    quote_id: quote.quote_id.clone(),
                    l1_txid,
                    confirmed_grains,
                    confirmations,
                    credited_outpoints: credited_outpoints.clone(),
                    guardian_id: nodes[i].quorum().local_guardian_id().unwrap(),
                    sig: Vec::new(),
                };
                obs.sig = nodes[i]
                    .quorum()
                    .sign_local_digest(&obs.digest())
                    .unwrap()
                    .signature;
                obs
            })
            .collect()
    };

    // 1a. Replayed ConfirmDeposit with empty credited_outpoints MUST be rejected.
    let fake_txid = [0x9A; 32];
    let entry_empty_ops = make_forged_log_entry(
        &nodes,
        ts,
        BftAction::ConfirmDeposit {
            quote_id: quote.quote_id.clone(),
            l1_txid: fake_txid,
            confirmed_grains: 50_000,
            confirmations: 6,
            credited_outpoints: Vec::new(),
            observations: sign_dep_obs(fake_txid, 50_000, 6, Vec::new()),
        },
    );
    assert!(
        matches!(
            nodes[3].replay_committed_entry(&entry_empty_ops),
            Err(FedError::InvalidRequest(_))
        ),
        "Review #1: replay_committed_entry MUST reject ConfirmDeposit with empty credited_outpoints"
    );

    // 1b. Replayed ConfirmDeposit with nonexistent L1 txid MUST be rejected.
    let entry_fake_dep = make_forged_log_entry(
        &nodes,
        ts,
        BftAction::ConfirmDeposit {
            quote_id: quote.quote_id.clone(),
            l1_txid: fake_txid,
            confirmed_grains: 50_000,
            confirmations: 6,
            credited_outpoints: vec![(fake_txid, 0)],
            observations: sign_dep_obs(fake_txid, 50_000, 6, vec![(fake_txid, 0)]),
        },
    );
    assert!(
        matches!(
            nodes[3].replay_committed_entry(&entry_fake_dep),
            Err(FedError::PolicyViolation(_))
        ),
        "Review #1: replay_committed_entry MUST reject forged ConfirmDeposit missing from local L1"
    );

    // 2a. Real deposit at fast-conf depth (2 confs) with 3 colluding guardians claiming 6 confs
    //     (<= chain_height + 1) to clear `used_fast_confirmations` -> rejected on BOTH live & replay!
    let (fast_txid, _) = rpc.credit_confirmed_outputs(vec![Output::new_v2(dep_hash, 50_000)]);
    rpc.mine_empty_blocks(1); // exactly 2 confs (< 6 standard_confirmations)
    let inflated_dep_act = BftAction::ConfirmDeposit {
        quote_id: quote.quote_id.clone(),
        l1_txid: fast_txid,
        confirmed_grains: 50_000,
        confirmations: 6,
        credited_outpoints: vec![(fast_txid, 0)],
        observations: sign_dep_obs(fast_txid, 50_000, 6, vec![(fast_txid, 0)]),
    };
    let (leader_idx, follower_idx) = next_leader_and_follower(&nodes);
    let prop_inflated_dep = nodes[leader_idx]
        .build_proposal(0, ts, inflated_dep_act.clone())
        .unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_inflated_dep),
            Err(FedError::PolicyViolation(_))
        ),
        "Review #2: live ConfirmDeposit claiming 6 confs for a 2-conf tx MUST be rejected"
    );
    let entry_inflated_dep = make_forged_log_entry(&nodes, ts, inflated_dep_act);
    assert!(
        matches!(
            nodes[3].replay_committed_entry(&entry_inflated_dep),
            Err(FedError::PolicyViolation(_))
        ),
        "Review #2: replayed ConfirmDeposit claiming 6 confs for a 2-conf tx MUST be rejected"
    );

    // --- Review #1 & #2 (C-02): Replay L1 checks & conf-depth equality on melt batch lifecycle ---
    let (_mq2, _dep2, note_in, _, mint_resp) =
        dist_fund_and_mint_bearer(&nodes, &all, &rpc, ts, 120_000, [0x71u8; 32], false);
    let _melt_q = dist_create_and_submit_melt(
        &nodes,
        &all,
        ts,
        &note_in,
        mint_resp.new_root,
        "req_rev_melt",
        [0x79u8; 32],
        50_000,
        [0x72u8; 32],
    );
    for n in &nodes {
        n.sync_vault_utxos_from_l1().unwrap();
    }
    let batch_act = nodes[0]
        .build_melt_batch_proposal_action()
        .unwrap()
        .unwrap();
    let (batch_id, l1_txid) = match run_bft_round(&nodes, &all, 0, ts, batch_act).0 {
        BftActionOutcome::MeltBatchProposed { batch_id, l1_txid } => (batch_id, l1_txid),
        other => panic!("expected MeltBatchProposed, got {other:?}"),
    };
    let ps0 = nodes[0].sign_local_melt_batch(&batch_id).unwrap();
    let ps1 = nodes[1].sign_local_melt_batch(&batch_id).unwrap();
    let ps2 = nodes[2].sign_local_melt_batch(&batch_id).unwrap();
    let (_, raw_tx) = nodes[0]
        .verify_and_assemble_melt_batch(&batch_id, &[ps0, ps1, ps2])
        .unwrap();
    rpc.submit_tx(&Transaction::from_bytes(&raw_tx).unwrap(), true)
        .unwrap();
    run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::MarkMeltBroadcast {
            batch_id: batch_id.clone(),
            l1_txid,
        },
    );

    let sign_tx_obs =
        |txid: Hash32, confirmed: bool, confirmations: u64| -> Vec<TxConfirmObservation> {
            [0usize, 1, 2]
                .iter()
                .map(|&i| {
                    let mut obs = TxConfirmObservation {
                        federation_id: fed_id,
                        l1_txid: txid,
                        confirmed,
                        confirmations,
                        block_height: if confirmed { Some(12) } else { None },
                        guardian_id: nodes[i].quorum().local_guardian_id().unwrap(),
                        sig: Vec::new(),
                    };
                    obs.sig = nodes[i]
                        .quorum()
                        .sign_local_digest(&obs.digest())
                        .unwrap()
                        .signature;
                    obs
                })
                .collect()
        };

    // 1c. Replayed ConfirmMeltBatch while tx is still in mempool MUST be rejected.
    let entry_mempool_confirm = make_forged_log_entry(
        &nodes,
        ts,
        BftAction::ConfirmMeltBatch {
            batch_id: batch_id.clone(),
            confirmations: 6,
            observations: sign_tx_obs(l1_txid, true, 6),
        },
    );
    assert!(
        matches!(
            nodes[3].replay_committed_entry(&entry_mempool_confirm),
            Err(FedError::PolicyViolation(_))
        ),
        "Review #1: replay_committed_entry MUST reject ConfirmMeltBatch for unconfirmed mempool tx"
    );

    // Mine the melt batch to exactly 6 confirmations (chain height > 15).
    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(5);

    // 2b. Colluding guardians claim confirmations=10 (<= chain_height + 1) for a 6-conf melt batch
    //     -> rejected on BOTH live handle_prepare AND replay_committed_entry!
    let inflated_melt_act = BftAction::ConfirmMeltBatch {
        batch_id: batch_id.clone(),
        confirmations: 10,
        observations: sign_tx_obs(l1_txid, true, 10),
    };
    let (leader_idx, follower_idx) = next_leader_and_follower(&nodes);
    let prop_inflated_melt = nodes[leader_idx]
        .build_proposal(0, ts, inflated_melt_act.clone())
        .unwrap();
    assert!(
        matches!(
            nodes[follower_idx].handle_prepare(&prop_inflated_melt),
            Err(FedError::PolicyViolation(_))
        ),
        "Review #2: live ConfirmMeltBatch claiming 10 confs for a 6-conf tx MUST be rejected"
    );
    let entry_inflated_melt = make_forged_log_entry(&nodes, ts, inflated_melt_act);
    assert!(
        matches!(
            nodes[3].replay_committed_entry(&entry_inflated_melt),
            Err(FedError::PolicyViolation(_))
        ),
        "Review #2: replayed ConfirmMeltBatch claiming 10 confs for a 6-conf tx MUST be rejected"
    );

    // 1d. Replayed ProposeAntiZombieSweep when original melt tx IS confirmed MUST be rejected.
    let az_ts = ts + nodes[0].config().l1_policy.melt_timeout_secs + 60;
    for n in &nodes {
        n.set_consensus_timestamp_for_test(az_ts).unwrap();
    }
    let az_act = nodes[0]
        .build_anti_zombie_proposal_action(&batch_id, sign_tx_obs(l1_txid, false, 0))
        .unwrap()
        .expect("builder constructs anti-zombie sweep");
    let entry_fake_az = make_forged_log_entry(&nodes, az_ts, az_act);
    assert!(
        matches!(
            nodes[3].replay_committed_entry(&entry_fake_az),
            Err(FedError::PolicyViolation(_))
        ),
        "Review #1: replay_committed_entry MUST reject ProposeAntiZombieSweep for confirmed melt tx"
    );

    // 1e. Replayed RefundMeltBatch with a nonexistent invalidation txid MUST be rejected.
    //     First legitimately evict a second melt batch and commit ProposeAntiZombieSweep so the
    //     batch enters `Invalidating`, then attempt to replay RefundMeltBatch without L1 tx!
    let (_mq3, _dep3, note_in3, _, mint_resp3) =
        dist_fund_and_mint_bearer(&nodes, &all, &rpc, az_ts, 120_000, [0x75u8; 32], false);
    let _melt_q3 = dist_create_and_submit_melt(
        &nodes,
        &all,
        az_ts,
        &note_in3,
        mint_resp3.new_root,
        "req_rev_refund_melt",
        [0x7Au8; 32],
        50_000,
        [0x76u8; 32],
    );
    for n in &nodes {
        n.sync_vault_utxos_from_l1().unwrap();
    }
    let batch_act3 = nodes[0]
        .build_melt_batch_proposal_action()
        .unwrap()
        .unwrap();
    let (batch_id3, l1_txid3) = match run_bft_round(&nodes, &all, 0, az_ts, batch_act3).0 {
        BftActionOutcome::MeltBatchProposed { batch_id, l1_txid } => (batch_id, l1_txid),
        other => panic!("expected MeltBatchProposed, got {other:?}"),
    };
    let ps3_0 = nodes[0].sign_local_melt_batch(&batch_id3).unwrap();
    let ps3_1 = nodes[1].sign_local_melt_batch(&batch_id3).unwrap();
    let ps3_2 = nodes[2].sign_local_melt_batch(&batch_id3).unwrap();
    let (_, raw_tx3) = nodes[0]
        .verify_and_assemble_melt_batch(&batch_id3, &[ps3_0, ps3_1, ps3_2])
        .unwrap();
    rpc.submit_tx(&Transaction::from_bytes(&raw_tx3).unwrap(), true)
        .unwrap();
    run_bft_round(
        &nodes,
        &all,
        0,
        az_ts,
        BftAction::MarkMeltBroadcast {
            batch_id: batch_id3.clone(),
            l1_txid: l1_txid3,
        },
    );
    assert!(rpc.evict_from_mempool(&l1_txid3));
    let az_ts3 = az_ts + nodes[0].config().l1_policy.melt_timeout_secs + 60;
    for n in &nodes {
        n.set_consensus_timestamp_for_test(az_ts3).unwrap();
    }
    let unconf_obs3: Vec<TxConfirmObservation> = [0, 1, 2]
        .iter()
        .map(|&i| nodes[i].collect_local_tx_observations(&[l1_txid3]).unwrap()[0].clone())
        .collect();
    let az_act3 = nodes[0]
        .build_anti_zombie_proposal_action(&batch_id3, unconf_obs3)
        .unwrap()
        .expect("must build anti-zombie sweep for evicted batch");
    let inv_txid3 = match run_bft_round(&nodes, &all, 0, az_ts3, az_act3).0 {
        BftActionOutcome::AntiZombieSweepProposed {
            invalidation_txid, ..
        } => invalidation_txid,
        other => panic!("expected AntiZombieSweepProposed, got {other:?}"),
    };
    // Do NOT submit/mine `inv_txid3` on L1 — forge 3 colluding confirmed observations and replay!
    let entry_fake_refund = make_forged_log_entry(
        &nodes,
        az_ts3,
        BftAction::RefundMeltBatch {
            batch_id: batch_id3,
            invalidation_txid: inv_txid3,
            observations: sign_tx_obs(inv_txid3, true, 6),
        },
    );
    assert!(
        matches!(
            nodes[3].replay_committed_entry(&entry_fake_refund),
            Err(FedError::PolicyViolation(_))
        ),
        "Review #1: replay_committed_entry MUST reject RefundMeltBatch when invalidation tx is not confirmed on local L1"
    );

    // --- Review #4 (H-05): Replayed AdvanceClock MUST enforce monotonicity & wall-clock cap ---
    let wall_now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let max_step = nodes[0].config().max_clock_step_secs;
    let cur_ts = wall_now + 100;
    for n in &nodes {
        n.set_consensus_timestamp_for_test(cur_ts).unwrap();
    }

    // 4a. Replay AdvanceClock jumping past `wall_now + max_clock_step_secs` -> PolicyViolation.
    let too_far = wall_now + max_step + 10;
    let samples_far: Vec<(u8, u64, Vec<u8>)> = [0, 1, 2]
        .iter()
        .map(|&i| nodes[i].sign_local_clock_sample(too_far).unwrap())
        .collect();
    let entry_clock_far = make_forged_log_entry(
        &nodes,
        too_far,
        BftAction::AdvanceClock {
            epoch_timestamp: too_far,
            samples: samples_far,
        },
    );
    assert!(
        matches!(
            nodes[3].replay_committed_entry(&entry_clock_far),
            Err(FedError::PolicyViolation(_))
        ),
        "Review #4: replay_committed_entry MUST reject AdvanceClock past wall_now + max_clock_step_secs"
    );

    // 4b. Replay AdvanceClock with non-strictly-advancing timestamp -> InvalidRequest.
    let samples_same: Vec<(u8, u64, Vec<u8>)> = [0, 1, 2]
        .iter()
        .map(|&i| nodes[i].sign_local_clock_sample(cur_ts).unwrap())
        .collect();
    let entry_clock_same = make_forged_log_entry(
        &nodes,
        cur_ts,
        BftAction::AdvanceClock {
            epoch_timestamp: cur_ts,
            samples: samples_same,
        },
    );
    assert!(
        matches!(
            nodes[3].replay_committed_entry(&entry_clock_same),
            Err(FedError::InvalidRequest(_))
        ),
        "Review #4: replay_committed_entry MUST reject non-advancing AdvanceClock"
    );

    // 4c. Replay AdvanceClock from `epoch_timestamp == 0` jumping far into the future -> PolicyViolation.
    for n in &nodes {
        let mut g = n.inner.lock().unwrap();
        let mut st = n.load_state().unwrap();
        st.epoch_timestamp = 0;
        g.clock.epoch_timestamp = 0;
        let wtx = n.storage.begin_write().unwrap();
        FedStorage::write_fed_state(&wtx, &st).unwrap();
        wtx.commit().unwrap();
    }
    let far_future = wall_now + 86_400 * 30;
    let samples_zero_jump: Vec<(u8, u64, Vec<u8>)> = [0, 1, 2]
        .iter()
        .map(|&i| nodes[i].sign_local_clock_sample(far_future).unwrap())
        .collect();
    let entry_zero_jump = make_forged_log_entry(
        &nodes,
        far_future,
        BftAction::AdvanceClock {
            epoch_timestamp: far_future,
            samples: samples_zero_jump,
        },
    );
    assert!(
        matches!(
            nodes[3].replay_committed_entry(&entry_zero_jump),
            Err(FedError::PolicyViolation(_))
        ),
        "Review #4: replay_committed_entry from epoch_timestamp=0 MUST still enforce wall-clock bound"
    );
}

#[test]
fn mainnet_fragmented_hot_pool_coin_selection_relay_fee_and_bft_guards() {
    use crate::vault::{
        distinct_partial_input_addr_count, exact_signed_multisig_tx_bytes,
        min_relay_fee_for_tx_bytes,
    };

    // Helper: derive Hot Pool address hash at `index` on `node`.
    let hot_hash =
        |node: &FederationEngine<MockScrupleL1Rpc, TestDigestStarkVerifier>, idx: u32| -> Hash32 {
            let mut g = node.inner.lock().unwrap();
            g.vault_keys
                .derive_address(VaultTier::HotPayoutPool, idx)
                .unwrap()
                .addr_hash
        };

    // =========================================================================
    // 1. Exact Mainnet 4-of-5 Regression:
    //    4 oldest tiny UTXOs [1_530_000, 5_000, 5_000, 5_000] followed by a 100_000_000 UTXO
    //    on distinct Hot Pool addresses, with `min_melt_fee_reserve_grains = 5_000`.
    //    Previously FIFO selection grabbed all 5 UTXOs (5,733 B) and clamped the fee to 5,000,
    //    causing Scruple L1 to reject Phase B forever until the 24h timeout.
    // =========================================================================
    let rpc1 = MockScrupleL1Rpc::new(Network::Mainnet);
    let nodes1 = build_distributed_cluster_with_cfg(
        Network::Mainnet,
        4,
        5,
        rpc1.clone(),
        TestDigestStarkVerifier,
        None,
        |cfg| {
            cfg.fees.min_melt_fee_reserve_grains = 5_000;
            cfg.l1_policy.standard_confirmations = 1;
            cfg.hot_signer_policy.hot_pool_cap_grains = 25_000_000_000;
            cfg.hot_signer_policy.hot_hourly_rate_limit_grains = 1_000_000_000;
            cfg.hot_signer_policy.hot_daily_rate_limit_grains = 2_500_000_000;
            cfg.hot_signer_policy.fee_rate_grains_per_byte = 2;
            cfg.hot_signer_policy.min_tx_fee_grains = 500;
        },
    );
    let all5 = [0usize, 1, 2, 3, 4];
    let ts1 = nodes1[0].info().unwrap().epoch_timestamp;

    // Seed the exact 4 oldest tiny UTXOs on distinct Hot Pool addresses (indices 10..=13) plus
    // a 1 XSL UTXO on index 14 (avoiding index 1 which the deposit quote below will use).
    let tiny_amounts = [1_530_000u64, 5_000, 5_000, 5_000];
    for (i, amt) in tiny_amounts.iter().enumerate() {
        let h = hot_hash(&nodes1[0], 10 + i as u32);
        rpc1.credit_confirmed_outputs(vec![Output::new_v2(h, *amt)]);
    }
    let big_h = hot_hash(&nodes1[0], 14);
    rpc1.credit_confirmed_outputs(vec![Output::new_v2(big_h, 100_000_000)]);

    // Mint a 100,000,000-grain note on hot_idx=1 so the Hot Pool has 4 older tiny UTXOs
    // [1_530_000, 5_000, 5_000, 5_000] followed by large 1 XSL UTXOs.
    let (_q1, _d1, note_big, _, mint_big) =
        dist_fund_and_mint_bearer(&nodes1, &all5, &rpc1, ts1, 100_000_000, [0x41; 32], false);
    for n in &nodes1 {
        n.sync_vault_utxos_from_l1().unwrap();
    }

    // Withdraw 2,000,000 grains (exceeds sum of the 4 oldest tiny UTXOs = 1,545,000).
    let rx_hash = [0x91u8; 32];
    let melt_q1 = dist_create_and_submit_melt(
        &nodes1,
        &all5,
        ts1,
        &note_big,
        mint_big.new_root,
        "req_mainnet_best_fit",
        rx_hash,
        2_000_000,
        [0x42; 32],
    );
    let act1 = nodes1[0]
        .build_melt_batch_proposal_action()
        .unwrap()
        .expect("must propose melt batch");
    let (batch_id1, inputs1, fee1) = match &act1 {
        BftAction::ProposeMeltBatch {
            batch_id,
            inputs,
            fee_grains,
            ..
        } => (batch_id.clone(), inputs.clone(), *fee_grains),
        other => panic!("expected ProposeMeltBatch, got {other:?}"),
    };
    assert_eq!(
        inputs1.len(),
        1,
        "best-fit coin selection must pick 1 large UTXO instead of 4 older tiny UTXOs + 1 large UTXO"
    );
    assert_eq!(inputs1[0].utxo.output.amount, 100_000_000);
    assert!(fee1 < 5_000);

    run_bft_round(&nodes1, &all5, 0, ts1, act1);
    let partials1: Vec<_> = [0, 1, 2, 3]
        .iter()
        .map(|&i| nodes1[i].sign_local_melt_batch(&batch_id1).unwrap())
        .collect();
    let (txid1, raw1) = nodes1[0]
        .verify_and_assemble_melt_batch(&batch_id1, &partials1)
        .unwrap();
    let signed_tx1 = Transaction::from_bytes(&raw1).unwrap();
    assert_eq!(signed_tx1.auth.len(), 1);
    // MockScrupleL1Rpc enforces real 1 grain/B minimum relay fee.
    let sub1 = rpc1.submit_tx(&signed_tx1, true).unwrap();
    assert!(sub1.fee >= sub1.bytes as u64);
    rpc1.mine_mempool_block();
    let conf_obs1: Vec<TxConfirmObservation> = [0, 1, 2, 3]
        .iter()
        .map(|&i| nodes1[i].collect_local_tx_observations(&[txid1]).unwrap()[0].clone())
        .collect();
    run_bft_round(
        &nodes1,
        &all5,
        0,
        ts1,
        BftAction::ConfirmMeltBatch {
            batch_id: batch_id1,
            confirmations: 1,
            observations: conf_obs1,
        },
    );
    assert_eq!(
        nodes1[0].get_melt_quote(&melt_q1.quote_id).unwrap().state,
        MeltState::Confirmed
    );

    // =========================================================================
    // 2. Tier 1b Same-Address Deduplicated Auth Group:
    //    3 UTXOs on hot_idx=0 (40_000 each = 120_000, 1 auth entry) alongside 5 UTXOs on
    //    distinct addresses (25_000 each). Melting 90_000 must pick hot_idx=0's 3 UTXOs (1 auth).
    // =========================================================================
    let rpc2 = MockScrupleL1Rpc::new(Network::Mainnet);
    let nodes2 = build_distributed_cluster_with_cfg(
        Network::Mainnet,
        4,
        5,
        rpc2.clone(),
        TestDigestStarkVerifier,
        None,
        |cfg| {
            cfg.fees.min_melt_fee_reserve_grains = 5_000;
            cfg.l1_policy.standard_confirmations = 1;
            cfg.hot_signer_policy.fee_rate_grains_per_byte = 2;
            cfg.hot_signer_policy.min_tx_fee_grains = 500;
        },
    );
    let ts2 = nodes2[0].info().unwrap().epoch_timestamp;
    let hot0_h2 = hot_hash(&nodes2[0], 0);
    // Fund 5 distinct addresses with 25_000 each (older outpoints).
    for idx in 10u32..15 {
        let h = hot_hash(&nodes2[0], idx);
        rpc2.credit_confirmed_outputs(vec![Output::new_v2(h, 25_000)]);
    }
    // Fund hot_idx=0 with 3 UTXOs of 40_000 each (newer outpoints, single deduplicated auth).
    for _ in 0..3 {
        rpc2.credit_confirmed_outputs(vec![Output::new_v2(hot0_h2, 40_000)]);
    }
    // Deposit 55,000 each on hot_idx=1 and hot_idx=2, merge via swap into a 109,999 note, and
    // melt 90,000 (no single UTXO covers it, so Tier 1b must select hot_idx=0's 3-UTXO group).
    let (_qa, _da, note_a, _, _ra) =
        dist_fund_and_mint_bearer(&nodes2, &all5, &rpc2, ts2, 55_000, [0x51; 32], false);
    let (_qb, _db, note_b, _, rb) =
        dist_fund_and_mint_bearer(&nodes2, &all5, &rpc2, ts2, 55_000, [0x52; 32], false);
    let fed_id2 = nodes2[0].federation_id();
    let merged_note = Note::new_bearer(fed_id2, 0, 109_999, [0x53; 32]).unwrap();
    let swap_cm = merged_note.commitment().unwrap();
    let swap_nfs = vec![note_a.nullifier().unwrap(), note_b.nullifier().unwrap()];
    let swap_bd = compute_swap_bind_digest("req_merge_t1b", &[]);
    let swap_stmt = SwapMeltStatement {
        federation_id: fed_id2,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: rb.new_root,
        nullifiers: swap_nfs.clone(),
        out_commitments: vec![swap_cm],
        in_lock_hashes: vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
        melt_amount: 0,
        fee: 1,
        bind_digest: swap_bd,
    };
    let swap_resp = match run_bft_round(
        &nodes2,
        &all5,
        0,
        ts2,
        BftAction::Swap {
            req: SwapRequest {
                request_id: "req_merge_t1b".into(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: rb.new_root,
                nullifiers: swap_nfs,
                out_commitments: vec![swap_cm],
                in_lock_hashes: vec![BEARER_LOCK_HASH, BEARER_LOCK_HASH],
                fee: 1,
                bind_digest: swap_bd,
                stark_proof_b64: BASE64_STD
                    .encode(TestDigestStarkVerifier::make_test_proof(&swap_stmt)),
                lock_witnesses: vec![],
                recovery_hints: vec![],
            },
        },
    )
    .0
    {
        BftActionOutcome::SwapResponse(r) => r,
        other => panic!("expected SwapResponse, got {other:?}"),
    };
    for n in &nodes2 {
        n.sync_vault_utxos_from_l1().unwrap();
    }
    let _melt_q2 = dist_create_and_submit_melt(
        &nodes2,
        &all5,
        ts2,
        &merged_note,
        swap_resp.new_root,
        "req_melt_t1b",
        rx_hash,
        90_000,
        [0x54; 32],
    );
    let act2 = nodes2[0]
        .build_melt_batch_proposal_action()
        .unwrap()
        .expect("must build Tier 1b single-address-group melt batch");
    let (batch_id2, inputs2, fee2) = match &act2 {
        BftAction::ProposeMeltBatch {
            batch_id,
            inputs,
            fee_grains,
            ..
        } => (batch_id.clone(), inputs.clone(), *fee_grains),
        other => panic!("expected ProposeMeltBatch, got {other:?}"),
    };
    assert_eq!(
        distinct_partial_input_addr_count(&inputs2),
        1,
        "Tier 1b must select the single hot_idx=0 address group (1 deduplicated auth entry)"
    );
    assert_eq!(inputs2.len(), 3);
    assert!(inputs2.iter().all(|i| i.utxo.output.addr_hash == hot0_h2));
    assert!(fee2 < 3_000);
    run_bft_round(&nodes2, &all5, 0, ts2, act2);
    let partials2: Vec<_> = [0, 1, 2, 3]
        .iter()
        .map(|&i| nodes2[i].sign_local_melt_batch(&batch_id2).unwrap())
        .collect();
    let (_, raw2) = nodes2[0]
        .verify_and_assemble_melt_batch(&batch_id2, &partials2)
        .unwrap();
    let signed_tx2 = Transaction::from_bytes(&raw2).unwrap();
    assert_eq!(signed_tx2.auth.len(), 1);
    rpc2.submit_tx(&signed_tx2, true).unwrap();

    // =========================================================================
    // 3. Fragmented-Only Hot Pool (Tier 2, 6 distinct addresses > 6,800 B, fee_reserve = 5,000):
    //    Verifies BOTH distributed BFT AND single-host pay >= exact signed bytes (1 grain/B),
    //    pass L1 submit_tx, confirm cleanly, and enforce live BFT rejection + legacy replay!
    // =========================================================================
    let rpc3 = MockScrupleL1Rpc::new(Network::Mainnet);
    let nodes3 = build_distributed_cluster_with_cfg(
        Network::Mainnet,
        4,
        5,
        rpc3.clone(),
        TestDigestStarkVerifier,
        None,
        |cfg| {
            cfg.fees.min_melt_fee_reserve_grains = 5_000;
            cfg.l1_policy.standard_confirmations = 1;
            cfg.hot_signer_policy.fee_rate_grains_per_byte = 2;
            cfg.hot_signer_policy.min_tx_fee_grains = 500;
        },
    );
    let ts3 = nodes3[0].info().unwrap().epoch_timestamp;
    let fed_id3 = nodes3[0].federation_id();

    // Create 6 fragmented 30,000-grain deposits on 6 distinct Hot Pool addresses (indices 1..=6)
    // plus one extra 10,000-grain surplus Hot UTXO on index 10 so post-confirmation vault stays
    // strictly solvent even after subsidizing ~1,800 grains above the 5,000-grain fee reserve.
    let mut notes3 = Vec::new();
    let mut last_root3 = [0u8; 32];
    for i in 0..6u8 {
        let (_q, _d, note, _, mresp) =
            dist_fund_and_mint_bearer(&nodes3, &all5, &rpc3, ts3, 30_000, [0x60 + i; 32], false);
        notes3.push(note);
        last_root3 = mresp.new_root;
    }
    // Consolidate 6 × 30,000 eCash notes into 1 × 179,998 note via two swaps (4-in -> 1, 3-in -> 1).
    let mid_note = Note::new_bearer(fed_id3, 0, 119_999, [0x6A; 32]).unwrap();
    let mid_cm = mid_note.commitment().unwrap();
    let nfs_a: Vec<Hash32> = notes3[0..4]
        .iter()
        .map(|n| n.nullifier().unwrap())
        .collect();
    let bd_a = compute_swap_bind_digest("req_frag_s1", &[]);
    let stmt_a = SwapMeltStatement {
        federation_id: fed_id3,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: last_root3,
        nullifiers: nfs_a.clone(),
        out_commitments: vec![mid_cm],
        in_lock_hashes: vec![BEARER_LOCK_HASH; 4],
        melt_amount: 0,
        fee: 1,
        bind_digest: bd_a,
    };
    let root_a = match run_bft_round(
        &nodes3,
        &all5,
        0,
        ts3,
        BftAction::Swap {
            req: SwapRequest {
                request_id: "req_frag_s1".into(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: last_root3,
                nullifiers: nfs_a,
                out_commitments: vec![mid_cm],
                in_lock_hashes: vec![BEARER_LOCK_HASH; 4],
                fee: 1,
                bind_digest: bd_a,
                stark_proof_b64: BASE64_STD
                    .encode(TestDigestStarkVerifier::make_test_proof(&stmt_a)),
                lock_witnesses: vec![],
                recovery_hints: vec![],
            },
        },
    )
    .0
    {
        BftActionOutcome::SwapResponse(r) => r.new_root,
        other => panic!("expected SwapResponse, got {other:?}"),
    };
    let full_note = Note::new_bearer(fed_id3, 0, 179_998, [0x6B; 32]).unwrap();
    let full_cm = full_note.commitment().unwrap();
    let nfs_b = vec![
        mid_note.nullifier().unwrap(),
        notes3[4].nullifier().unwrap(),
        notes3[5].nullifier().unwrap(),
    ];
    let bd_b = compute_swap_bind_digest("req_frag_s2", &[]);
    let stmt_b = SwapMeltStatement {
        federation_id: fed_id3,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: root_a,
        nullifiers: nfs_b.clone(),
        out_commitments: vec![full_cm],
        in_lock_hashes: vec![BEARER_LOCK_HASH; 3],
        melt_amount: 0,
        fee: 1,
        bind_digest: bd_b,
    };
    let root_b = match run_bft_round(
        &nodes3,
        &all5,
        0,
        ts3,
        BftAction::Swap {
            req: SwapRequest {
                request_id: "req_frag_s2".into(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root: root_a,
                nullifiers: nfs_b,
                out_commitments: vec![full_cm],
                in_lock_hashes: vec![BEARER_LOCK_HASH; 3],
                fee: 1,
                bind_digest: bd_b,
                stark_proof_b64: BASE64_STD
                    .encode(TestDigestStarkVerifier::make_test_proof(&stmt_b)),
                lock_witnesses: vec![],
                recovery_hints: vec![],
            },
        },
    )
    .0
    {
        BftActionOutcome::SwapResponse(r) => r.new_root,
        other => panic!("expected SwapResponse, got {other:?}"),
    };

    // Add a small surplus UTXO (10,000 grains) on hot_idx=10 so vault > liabilities, and sync.
    // Every spendable UTXO is <= 30,000 grains, so a 150,000-grain melt MUST pull all 6 × 30,000
    // UTXOs across 6 distinct addresses (~6,870 B > 5,000 B)!
    rpc3.credit_confirmed_outputs(vec![Output::new_v2(hot_hash(&nodes3[0], 10), 10_000)]);
    for n in &nodes3 {
        n.sync_vault_utxos_from_l1().unwrap();
    }

    let melt_q3 = dist_create_and_submit_melt(
        &nodes3,
        &all5,
        ts3,
        &full_note,
        root_b,
        "req_frag_melt",
        rx_hash,
        150_000,
        [0x6C; 32],
    );

    // 3a. Live BFT proposal with legacy clamped `fee_grains = 5_000` (< 6,860 B minimum relay fee)
    //     MUST be rejected by `handle_prepare`, preventing an unbroadcastable batch from stalling
    //     the federation!
    let legit_act3 = nodes3[0]
        .build_melt_batch_proposal_action()
        .unwrap()
        .expect("must build 6-input fragmented melt batch");
    let (legit_bid3, legit_qids3, legit_inputs3, legit_fee3, legit_chg3, legit_unsigned_bytes3) =
        match &legit_act3 {
            BftAction::ProposeMeltBatch {
                batch_id,
                melt_quote_ids,
                inputs,
                fee_grains,
                change_amount_grains,
                unsigned_tx_bytes,
                ..
            } => (
                batch_id.clone(),
                melt_quote_ids.clone(),
                inputs.clone(),
                *fee_grains,
                *change_amount_grains,
                unsigned_tx_bytes.clone(),
            ),
            other => panic!("expected ProposeMeltBatch, got {other:?}"),
        };
    let legit_unsigned3 = Transaction::from_bytes(&legit_unsigned_bytes3).unwrap();
    let legit_exact_bytes3 = exact_signed_multisig_tx_bytes(
        &legit_unsigned3,
        distinct_partial_input_addr_count(&legit_inputs3),
        4,
        5,
    );
    assert_eq!(legit_inputs3.len(), 6);
    assert!(
        legit_exact_bytes3 > 6_800,
        "6-distinct-address 4-of-5 tx must exceed 6,800 B, got {legit_exact_bytes3}"
    );
    assert!(
        legit_fee3 >= min_relay_fee_for_tx_bytes(legit_exact_bytes3),
        "proposed fee ({legit_fee3}) must satisfy >= {legit_exact_bytes3} B minimum relay fee"
    );
    assert!(legit_chg3 >= DUST_FLOOR);

    // Craft the broken pre-fix proposal (`fee_grains = 5_000 < ~6,870 B`) on the same 6 inputs.
    let hot0_h3 = hot_hash(&nodes3[0], 0);
    let total_in3: u64 = legit_inputs3.iter().map(|i| i.utxo.output.amount).sum();
    let bad_fee = 5_000u64;
    let bad_chg = total_in3 - 150_000 - bad_fee;
    let mut bad_outs = vec![
        Output::new_v1(rx_hash, 150_000),
        Output::new_v2(hot0_h3, bad_chg),
    ];
    bad_outs.sort();
    let bad_chg_idx = bad_outs
        .iter()
        .position(|o| o.addr_hash == hot0_h3 && o.amount == bad_chg)
        .unwrap() as u32;
    let bad_tx = Transaction {
        coinbase_height: None,
        inputs: legit_inputs3.iter().map(|i| i.outpoint).collect(),
        outputs: bad_outs.clone(),
        auth: Vec::new(),
    };
    let underfee_action = BftAction::ProposeMeltBatch {
        batch_id: legit_bid3.clone(),
        melt_quote_ids: legit_qids3.clone(),
        inputs: legit_inputs3.clone(),
        outputs: bad_outs,
        fee_grains: bad_fee,
        change_amount_grains: bad_chg,
        change_out_index: Some(bad_chg_idx),
        unsigned_tx_bytes: bad_tx.to_bytes(),
        l1_txid: bad_tx.txid(),
    };
    let next_seq3 = nodes3[0].bft_replica_state().unwrap().current_epoch_seq + 1;
    let leader_gid3 = nodes3[0].expected_leader(next_seq3, 0);
    let leader_idx3 = all5
        .iter()
        .copied()
        .find(|&i| nodes3[i].quorum().local_guardian_id() == Some(leader_gid3))
        .unwrap();
    let follower_idx3 = (leader_idx3 + 1) % 5;
    let underfee_prop = nodes3[leader_idx3]
        .build_proposal(0, ts3, underfee_action.clone())
        .unwrap();
    assert!(
        matches!(
            nodes3[follower_idx3].handle_prepare(&underfee_prop),
            Err(FedError::PolicyViolation(_))
        ),
        "live ProposeMeltBatch with fee_grains (5,000) < L1 minimum relay fee MUST be rejected"
    );

    // 3b. Run the legitimate 6-input fragmented batch through 4-of-5 BFT, partial signing,
    //     assembly, L1 submission (1 grain/B), and confirmation!
    run_bft_round(&nodes3, &all5, 0, ts3, legit_act3);
    let partials3: Vec<_> = [0, 1, 2, 3]
        .iter()
        .map(|&i| nodes3[i].sign_local_melt_batch(&legit_bid3).unwrap())
        .collect();
    let (txid3, raw3) = nodes3[0]
        .verify_and_assemble_melt_batch(&legit_bid3, &partials3)
        .unwrap();
    let signed_tx3 = Transaction::from_bytes(&raw3).unwrap();
    assert_eq!(signed_tx3.auth.len(), 6);
    assert_eq!(signed_tx3.to_bytes().len(), legit_exact_bytes3);
    let sub3 = rpc3.submit_tx(&signed_tx3, true).unwrap();
    assert!(sub3.fee >= sub3.bytes as u64);
    rpc3.mine_mempool_block();
    let conf_obs3: Vec<TxConfirmObservation> = [0, 1, 2, 3]
        .iter()
        .map(|&i| nodes3[i].collect_local_tx_observations(&[txid3]).unwrap()[0].clone())
        .collect();
    run_bft_round(
        &nodes3,
        &all5,
        0,
        ts3,
        BftAction::ConfirmMeltBatch {
            batch_id: legit_bid3,
            confirmations: 1,
            observations: conf_obs3,
        },
    );
    assert_eq!(
        nodes3[0].get_melt_quote(&melt_q3.quote_id).unwrap().state,
        MeltState::Confirmed
    );

    // 3c. Verify historical replay (`is_replay == true`) accepts a pre-upgrade committed under-fee
    //     `ProposeMeltBatch`, AND verify legitimate dust-change drop when `min_relay_fee > fee_reserve`!
    let rpc4 = MockScrupleL1Rpc::new(Network::Mainnet);
    let nodes4 = build_distributed_cluster_with_cfg(
        Network::Mainnet,
        4,
        5,
        rpc4.clone(),
        TestDigestStarkVerifier,
        None,
        |cfg| {
            cfg.fees.min_melt_fee_reserve_grains = 5_000;
            cfg.l1_policy.standard_confirmations = 1;
            cfg.hot_signer_policy.fee_rate_grains_per_byte = 2;
            cfg.hot_signer_policy.min_tx_fee_grains = 500;
        },
    );
    let ts4 = nodes4[0].info().unwrap().epoch_timestamp;
    let (_q4, _d4, note4, _, mresp4) =
        dist_fund_and_mint_bearer(&nodes4, &all5, &rpc4, ts4, 180_000, [0x71; 32], false);
    // Fund 5 distinct small UTXOs (32_000 each -> total 160_000) on indices 10..=14.
    let mut frag_ops4 = Vec::new();
    for idx in 10u32..15 {
        let h = hot_hash(&nodes4[0], idx);
        rpc4.credit_confirmed_outputs(vec![Output::new_v2(h, 32_000)]);
        frag_ops4.push(h);
    }
    for n in &nodes4 {
        n.sync_vault_utxos_from_l1().unwrap();
    }
    let melt_q4 = dist_create_and_submit_melt(
        &nodes4,
        &all5,
        ts4,
        &note4,
        mresp4.new_root,
        "req_replay_underfee",
        rx_hash,
        150_000,
        [0x72; 32],
    );
    let mut five_inputs4: Vec<PartialInput> = nodes4[0]
        .storage
        .list_vault_utxos()
        .unwrap()
        .into_iter()
        .filter(|u| frag_ops4.contains(&u.utxo.output.addr_hash))
        .map(|u| PartialInput {
            outpoint: u.outpoint,
            utxo: u.utxo,
        })
        .collect();
    five_inputs4.sort_by_key(|i| i.outpoint);
    assert_eq!(five_inputs4.len(), 5);

    // First verify dust-change drop with 5 inputs (`total_in = 160_000`, `payout = 150_000`,
    // `min_relay_fee ≈ 5_690`, remaining `4_310 < DUST_FLOOR = 5_000` -> `change = 0`, `fee = 10_000`):
    // MUST be accepted by live `handle_prepare`!
    let dust_drop_outs = vec![Output::new_v1(rx_hash, 150_000)];
    let dust_drop_tx = Transaction {
        coinbase_height: None,
        inputs: five_inputs4.iter().map(|i| i.outpoint).collect(),
        outputs: dust_drop_outs.clone(),
        auth: Vec::new(),
    };
    let dust_drop_act = BftAction::ProposeMeltBatch {
        batch_id: "mb_0000000000000000".into(),
        melt_quote_ids: vec![melt_q4.quote_id.clone()],
        inputs: five_inputs4.clone(),
        outputs: dust_drop_outs,
        fee_grains: 10_000,
        change_amount_grains: 0,
        change_out_index: None,
        unsigned_tx_bytes: dust_drop_tx.to_bytes(),
        l1_txid: dust_drop_tx.txid(),
    };
    let next_seq4 = nodes4[0].bft_replica_state().unwrap().current_epoch_seq + 1;
    let l4_gid = nodes4[0].expected_leader(next_seq4, 0);
    let l4_idx = all5
        .iter()
        .copied()
        .find(|&i| nodes4[i].quorum().local_guardian_id() == Some(l4_gid))
        .unwrap();
    let f4_idx = (l4_idx + 1) % 5;
    let dust_drop_prop = nodes4[l4_idx]
        .build_proposal(0, ts4, dust_drop_act)
        .unwrap();
    nodes4[f4_idx].handle_prepare(&dust_drop_prop).expect(
        "legitimate dust-change drop when min_relay_fee > total_fee_reserve must be accepted",
    );

    // Now test historical replay of a pre-upgrade committed under-fee proposal (`fee = 5_000`,
    // `change = 5_000`, `signed_bytes = ~5_733 B`) on guardian `nodes4[4]` (which has not locked
    // anything for `next_seq4`).
    let hot0_h4 = hot_hash(&nodes4[0], 0);
    let mut legacy_outs = vec![
        Output::new_v1(rx_hash, 150_000),
        Output::new_v2(hot0_h4, 5_000),
    ];
    legacy_outs.sort();
    let legacy_chg_idx = legacy_outs
        .iter()
        .position(|o| o.addr_hash == hot0_h4 && o.amount == 5_000)
        .unwrap() as u32;
    let legacy_tx = Transaction {
        coinbase_height: None,
        inputs: five_inputs4.iter().map(|i| i.outpoint).collect(),
        outputs: legacy_outs.clone(),
        auth: Vec::new(),
    };
    let legacy_act = BftAction::ProposeMeltBatch {
        batch_id: "mb_0000000000000000".into(),
        melt_quote_ids: vec![melt_q4.quote_id],
        inputs: five_inputs4,
        outputs: legacy_outs,
        fee_grains: 5_000,
        change_amount_grains: 5_000,
        change_out_index: Some(legacy_chg_idx),
        unsigned_tx_bytes: legacy_tx.to_bytes(),
        l1_txid: legacy_tx.txid(),
    };
    let legacy_prop = nodes4[l4_idx].build_proposal(0, ts4, legacy_act).unwrap();
    let (a_digest, p_hash) = legacy_prop.digests();
    let fed_id4 = nodes4[0].federation_id();
    let st4 = nodes4[0].load_state().unwrap();
    let root4 = nodes4[0].merkle_root(st4.active_tree_id).unwrap();
    let result_epoch_id4 = st4.epoch_id + 1;
    let mk_prep = |i: usize| {
        let mut v = PrepareVote {
            federation_id: fed_id4,
            epoch_seq: next_seq4,
            view: 0,
            proposal_hash: p_hash,
            action_digest: a_digest,
            voter_id: nodes4[i].quorum().local_guardian_id().unwrap(),
            sig: Vec::new(),
        };
        v.sig = nodes4[i]
            .quorum()
            .sign_local_digest(&v.digest())
            .unwrap()
            .signature;
        v
    };
    let mk_pre = |i: usize| {
        let mut v = PreCommitVote {
            federation_id: fed_id4,
            epoch_seq: next_seq4,
            view: 0,
            proposal_hash: p_hash,
            action_digest: a_digest,
            voter_id: nodes4[i].quorum().local_guardian_id().unwrap(),
            sig: Vec::new(),
        };
        v.sig = nodes4[i]
            .quorum()
            .sign_local_digest(&v.digest())
            .unwrap()
            .signature;
        v
    };
    let mk_com = |i: usize| {
        let mut v = CommitVote {
            federation_id: fed_id4,
            epoch_seq: next_seq4,
            view: 0,
            proposal_hash: p_hash,
            result_epoch_id: result_epoch_id4,
            result_tree_id: st4.active_tree_id,
            result_leaf_count: root4.leaf_count,
            result_anchor_root: root4.anchor_root,
            epoch_timestamp: ts4,
            voter_id: nodes4[i].quorum().local_guardian_id().unwrap(),
            commit_sig: Vec::new(),
            attestation_sig: Vec::new(),
            mint_quote_sig: None,
            extra_mint_quote_sigs: Vec::new(),
        };
        v.commit_sig = nodes4[i]
            .quorum()
            .sign_local_digest(&v.commit_digest())
            .unwrap()
            .signature;
        v.attestation_sig = nodes4[i]
            .quorum()
            .sign_local_digest(&v.attestation().digest())
            .unwrap()
            .signature;
        v
    };
    let replay_entry = BftLogEntry {
        epoch_seq: next_seq4,
        proposal: legacy_prop,
        prepare_qc: PrepareQc {
            federation_id: fed_id4,
            epoch_seq: next_seq4,
            view: 0,
            proposal_hash: p_hash,
            action_digest: a_digest,
            votes: [0, 1, 2, 3].into_iter().map(mk_prep).collect(),
        },
        pre_commit_qc: PreCommitQc {
            federation_id: fed_id4,
            epoch_seq: next_seq4,
            view: 0,
            proposal_hash: p_hash,
            action_digest: a_digest,
            votes: [0, 1, 2, 3].into_iter().map(mk_pre).collect(),
        },
        commit_qc: CommitQc {
            federation_id: fed_id4,
            epoch_seq: next_seq4,
            view: 0,
            proposal_hash: p_hash,
            result_epoch_id: result_epoch_id4,
            result_tree_id: st4.active_tree_id,
            result_leaf_count: root4.leaf_count,
            result_anchor_root: root4.anchor_root,
            epoch_timestamp: ts4,
            votes: [0, 1, 2, 3].into_iter().map(mk_com).collect(),
        },
        result_epoch_id: result_epoch_id4,
        result_anchor_root: root4.anchor_root,
    };
    let replay_target = (0..5)
        .find(|&i| i != l4_idx && i != f4_idx)
        .expect("unused guardian for replay");
    nodes4[replay_target]
        .replay_committed_entry(&replay_entry)
        .expect("historical catch-up replay of pre-upgrade under-fee melt batch must succeed");

    // =========================================================================
    // 4. Single-Host 4-of-5 Fragmented Hot Pool Regression (`tick_melt_batch`):
    //    6 distinct 30,000-grain Hot UTXOs + 10,000-grain surplus; melt 150,000 grains
    //    with fee_reserve = 5,000 -> must broadcast with fee >= exact signed bytes!
    // =========================================================================
    let fx_sh = build_fixture(
        Network::Mainnet,
        4,
        5,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            cfg.fees.min_melt_fee_reserve_grains = 5_000;
            cfg.l1_policy.standard_confirmations = 1;
            cfg.hot_signer_policy.hot_pool_cap_grains = 25_000_000_000;
            cfg.hot_signer_policy.fee_rate_grains_per_byte = 2;
            cfg.hot_signer_policy.min_tx_fee_grains = 500;
        },
    );
    let fed_sh = fx_sh.engine.federation_id();
    let mut sh_notes = Vec::new();
    let mut sh_root = [0u8; 32];
    for i in 0..6u8 {
        let q = fx_sh.engine.create_mint_quote(test_mq_req(30_000)).unwrap();
        let (_, addr_hash) = parse_bech32m_for_network(&q.address, Network::Mainnet).unwrap();
        fx_sh
            .rpc
            .credit_confirmed_outputs(vec![Output::new_v2(addr_hash, 30_000)]);
        fx_sh.engine.tick_l1_sync().unwrap();
        let note = Note::new_bearer(fed_sh, 0, 30_000, [0x80 + i; 32]).unwrap();
        let mresp = fx_sh
            .engine
            .mint(signed_mint_req(
                &fed_sh,
                q.quote_id,
                0,
                30_000,
                vec![MintOutputSpec {
                    amount: note.amount,
                    lock_hash: note.lock_hash,
                    note_id: note.note_id(),
                    recovery_hint: None,
                }],
            ))
            .unwrap();
        sh_notes.push(note);
        sh_root = mresp.new_root;
    }
    // Consolidate 6 eCash notes -> 1 note of 179,998 grains.
    let sh_mid = Note::new_bearer(fed_sh, 0, 119_999, [0x8A; 32]).unwrap();
    let sh_mid_cm = sh_mid.commitment().unwrap();
    let sh_nfs1: Vec<Hash32> = sh_notes[0..4]
        .iter()
        .map(|n| n.nullifier().unwrap())
        .collect();
    let sh_bd1 = compute_swap_bind_digest("sh_s1", &[]);
    let sh_stmt1 = SwapMeltStatement {
        federation_id: fed_sh,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: sh_root,
        nullifiers: sh_nfs1.clone(),
        out_commitments: vec![sh_mid_cm],
        in_lock_hashes: vec![BEARER_LOCK_HASH; 4],
        melt_amount: 0,
        fee: 1,
        bind_digest: sh_bd1,
    };
    let sh_root1 = fx_sh
        .engine
        .swap(SwapRequest {
            request_id: "sh_s1".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: sh_root,
            nullifiers: sh_nfs1,
            out_commitments: vec![sh_mid_cm],
            in_lock_hashes: vec![BEARER_LOCK_HASH; 4],
            fee: 1,
            bind_digest: sh_bd1,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&sh_stmt1)),
            lock_witnesses: vec![],
            recovery_hints: vec![],
        })
        .unwrap()
        .new_root;
    let sh_full = Note::new_bearer(fed_sh, 0, 179_998, [0x8B; 32]).unwrap();
    let sh_full_cm = sh_full.commitment().unwrap();
    let sh_nfs2 = vec![
        sh_mid.nullifier().unwrap(),
        sh_notes[4].nullifier().unwrap(),
        sh_notes[5].nullifier().unwrap(),
    ];
    let sh_bd2 = compute_swap_bind_digest("sh_s2", &[]);
    let sh_stmt2 = SwapMeltStatement {
        federation_id: fed_sh,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: sh_root1,
        nullifiers: sh_nfs2.clone(),
        out_commitments: vec![sh_full_cm],
        in_lock_hashes: vec![BEARER_LOCK_HASH; 3],
        melt_amount: 0,
        fee: 1,
        bind_digest: sh_bd2,
    };
    let sh_root2 = fx_sh
        .engine
        .swap(SwapRequest {
            request_id: "sh_s2".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: sh_root1,
            nullifiers: sh_nfs2,
            out_commitments: vec![sh_full_cm],
            in_lock_hashes: vec![BEARER_LOCK_HASH; 3],
            fee: 1,
            bind_digest: sh_bd2,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&sh_stmt2)),
            lock_witnesses: vec![],
            recovery_hints: vec![],
        })
        .unwrap()
        .new_root;

    let sh_hot0 = {
        let mut g = fx_sh.engine.inner.lock().unwrap();
        g.vault_keys
            .derive_address(VaultTier::HotPayoutPool, 0)
            .unwrap()
            .addr_hash
    };
    fx_sh
        .rpc
        .credit_confirmed_outputs(vec![Output::new_v2(sh_hot0, 10_000)]);
    fx_sh.engine.tick_l1_sync().unwrap();

    let sh_mq = fx_sh
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: format_address_bech32m(Network::Mainnet, ADDR_VERSION_SQISIGN_L1, &rx_hash),
            amount_grains: 150_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    assert_eq!(sh_mq.fee_reserve_grains, 5_000);
    let sh_melt_amt = 150_000 + sh_mq.fee_reserve_grains;
    let sh_chg_cm = Note::new_bearer(fed_sh, 0, sh_full.amount - sh_melt_amt, [0x8C; 32])
        .unwrap()
        .commitment()
        .unwrap();
    let sh_nf = sh_full.nullifier().unwrap();
    let sh_mbd = compute_melt_bind_digest_with_refund(
        "sh_melt_frag",
        &sh_mq.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &rx_hash,
        150_000,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
        None,
    );
    let sh_mstmt = SwapMeltStatement {
        federation_id: fed_sh,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: sh_root2,
        nullifiers: vec![sh_nf],
        out_commitments: vec![sh_chg_cm],
        in_lock_hashes: vec![BEARER_LOCK_HASH],
        melt_amount: sh_melt_amt,
        fee: 0,
        bind_digest: sh_mbd,
    };
    fx_sh
        .engine
        .melt(MeltRequest {
            request_id: "sh_melt_frag".into(),
            quote_id: sh_mq.quote_id.clone(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: sh_root2,
            nullifiers: vec![sh_nf],
            out_commitments: vec![sh_chg_cm],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 0,
            bind_digest: sh_mbd,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&sh_mstmt)),
            lock_witnesses: vec![],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        })
        .unwrap();

    // tick_melt_batch builds, signs, and broadcasts via MockScrupleL1Rpc (which enforces 1 grain/B!).
    let sh_rep = fx_sh.engine.tick_melt_batch().unwrap();
    assert_eq!(sh_rep.melts_broadcast, 1);
    assert!(
        sh_rep.fee_grains > 6_800,
        "single-host fragmented 6-input 4-of-5 melt must pay >= 1 grain/B (> 6,800), got {}",
        sh_rep.fee_grains
    );
    fx_sh.rpc.mine_mempool_block();
    fx_sh.engine.tick_l1_sync().unwrap();
    assert_eq!(
        fx_sh.engine.get_melt_quote(&sh_mq.quote_id).unwrap().state,
        MeltState::Confirmed
    );
}

#[test]
fn restart_syncs_hot_signer_policy_preserving_outflow_log_and_circuit_breaker() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("fed.redb");
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);

    let open_engine = |policy: HotSignerPolicy| {
        let bft_kp = GuardianBftKeypair::from_seed(0, &[10u8; 32]);
        let cold_seed = [50u8; 64];
        let hot_seed = [100u8; 64];
        let descs = vec![GuardianDescriptor {
            guardian_id: 0,
            name: "g0".into(),
            url: "https://g0.devnet.scruple.test".into(),
            mldsa65_pk: bft_kp.public_key.to_vec(),
            cold_master_pk: derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0),
            hot_master_pk: derive_multisig_pubkey(&hot_seed, crate::vault::HOT_POOL_ACCOUNT, 0),
        }];
        let mut cfg =
            FederationConfig::default_for_network(Network::Devnet, 1, descs.clone(), 1_800_000_000);
        cfg.l1_policy.standard_confirmations = 1;
        cfg.hot_signer_policy = policy;
        let quorum = GuardianQuorum::new(1, &descs, vec![bft_kp]).unwrap();
        let vault_keys = VaultKeyManager::from_seeds_for_setup(
            Network::Devnet,
            1,
            &[cold_seed],
            vec![hot_seed],
            4,
        )
        .unwrap();
        FederationEngine::new(
            cfg,
            quorum,
            vault_keys,
            FedStorage::open(&db_path).unwrap(),
            rpc.clone(),
            TestDigestStarkVerifier,
        )
        .unwrap()
    };

    let initial_policy = HotSignerPolicy {
        hot_pool_cap_grains: 10_000_000,
        hot_refill_threshold_grains: 1_000_000,
        hot_hourly_rate_limit_grains: 100_000,
        hot_daily_rate_limit_grains: 200_000,
        fee_rate_grains_per_byte: 2,
        min_tx_fee_grains: 500,
        max_rbf_fee_grains: 500_000,
    };

    let rx_hash = [0x95u8; 32];
    let rx_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &rx_hash);

    let queue_single_melt =
        |engine: &FederationEngine<MockScrupleL1Rpc, TestDigestStarkVerifier>,
         note: &Note,
         anchor_root: Hash32,
         req_id: &str,
         payout_grains: u64,
         change_secret: Hash32|
         -> String {
            let fed_id = engine.federation_id();
            let mq = engine
                .create_melt_quote(MeltQuoteRequest {
                    address: rx_addr.clone(),
                    amount_grains: payout_grains,
                    speed: MeltSpeed::Batched,
                })
                .unwrap();
            let melt_amt = payout_grains + mq.fee_reserve_grains;
            let chg_cm = Note::new_bearer(fed_id, 0, note.amount - melt_amt, change_secret)
                .unwrap()
                .commitment()
                .unwrap();
            let nf = note.nullifier().unwrap();
            let mbd = compute_melt_bind_digest_with_refund(
                req_id,
                &mq.quote_id,
                ADDR_VERSION_SQISIGN_L1,
                &rx_hash,
                payout_grains,
                &[0u8; 32],
                &BEARER_LOCK_HASH,
                &[],
                None,
            );
            let stmt = SwapMeltStatement {
                federation_id: fed_id,
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root,
                nullifiers: vec![nf],
                out_commitments: vec![chg_cm],
                in_lock_hashes: vec![BEARER_LOCK_HASH],
                melt_amount: melt_amt,
                fee: 0,
                bind_digest: mbd,
            };
            let _mresp = engine
                .melt(MeltRequest {
                    request_id: req_id.into(),
                    quote_id: mq.quote_id.clone(),
                    in_tree_id: 0,
                    out_tree_id: 0,
                    anchor_root,
                    nullifiers: vec![nf],
                    out_commitments: vec![chg_cm],
                    in_lock_hashes: vec![BEARER_LOCK_HASH],
                    fee: 0,
                    bind_digest: mbd,
                    stark_proof_b64: BASE64_STD
                        .encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                    lock_witnesses: vec![],
                    refund_note_id: None,
                    refund_lock_hash: None,
                    refund_recovery_hint: None,
                    recovery_hints: vec![],
                })
                .unwrap();
            mq.quote_id
        };

    // 1. Initial boot: fund Hot Pool with 300_000 grains (3 x 100_000 notes) and confirm a
    //    60_000-grain melt batch to populate persisted `outflow_log`.
    let (note2, note3, root_after_mints) = {
        let engine = open_engine(initial_policy.clone());
        let fed_id = engine.federation_id();
        let q = engine.create_mint_quote(test_mq_req(300_000)).unwrap();
        let (ver, hash) = parse_bech32m_for_network(&q.address, Network::Devnet).unwrap();
        rpc.credit_confirmed_outputs(vec![Output::new(ver, hash, 300_000)]);
        rpc.mine_empty_blocks(1);
        engine.tick_l1_sync().unwrap();

        let n1 = Note::new_bearer(fed_id, 0, 100_000, [0xA1; 32]).unwrap();
        let n2 = Note::new_bearer(fed_id, 0, 100_000, [0xA2; 32]).unwrap();
        let n3 = Note::new_bearer(fed_id, 0, 100_000, [0xA3; 32]).unwrap();
        let mint_resp = engine
            .mint(signed_mint_req(
                &fed_id,
                q.quote_id,
                0,
                300_000,
                vec![
                    MintOutputSpec {
                        amount: n1.amount,
                        lock_hash: BEARER_LOCK_HASH,
                        note_id: n1.note_id(),
                        recovery_hint: None,
                    },
                    MintOutputSpec {
                        amount: n2.amount,
                        lock_hash: BEARER_LOCK_HASH,
                        note_id: n2.note_id(),
                        recovery_hint: None,
                    },
                    MintOutputSpec {
                        amount: n3.amount,
                        lock_hash: BEARER_LOCK_HASH,
                        note_id: n3.note_id(),
                        recovery_hint: None,
                    },
                ],
            ))
            .unwrap();

        let mq1 = queue_single_melt(&engine, &n1, mint_resp.new_root, "m1", 60_000, [0xB1; 32]);
        let rep1 = engine.tick_melt_batch().unwrap();
        assert_eq!(rep1.melts_broadcast, 1);
        rpc.mine_mempool_block();
        engine.tick_l1_sync().unwrap();
        assert_eq!(
            engine.get_melt_quote(&mq1).unwrap().state,
            MeltState::Confirmed
        );

        let snap = engine.reserves_snapshot().unwrap();
        assert_eq!(snap.hot_hourly_outflow_grains, 60_000);
        assert_eq!(snap.hot_daily_outflow_grains, 60_000);
        (n2, n3, mint_resp.new_root)
    };

    let make_approved = |payout: u64| {
        vec![crate::vault::ApprovedMeltPayout {
            quote_id: "probe".into(),
            recipient_addr_version: ADDR_VERSION_SQISIGN_L1,
            recipient_addr_hash: rx_hash,
            payout_amount_grains: payout,
            fee_reserve_grains: 5_000,
            bind_digest: [0x11; 32],
            nullifiers_locked: true,
        }]
    };

    // 2. Restart with UNCHANGED policy: zero write tx, identical policy & preserved outflow_log.
    {
        let engine = open_engine(initial_policy.clone());
        assert_eq!(
            engine.storage_write_revision(),
            0,
            "restarting with unchanged HotSignerPolicy must not issue an unnecessary write tx"
        );
        let ts = engine.info().unwrap().epoch_timestamp;
        let g = engine.inner.lock().unwrap();
        assert_eq!(g.hot_signer.policy, initial_policy);
        assert_eq!(g.hot_signer.outflow_log, vec![(ts, 60_000)]);
        assert!(g.hot_signer.circuit_breaker_reason.is_none());
        // 60_000 + 50_000 = 110_000 > 100_000 must still fail under unchanged policy.
        assert!(matches!(
            g.hot_signer
                .check_melt_batch_deterministic_policy(ts, &make_approved(50_000), true),
            Err(FedError::PolicyViolation(_))
        ));
    }

    // 3. Restart with UPDATED policy (all 7 fields changed, hourly 100_000 -> 150_000,
    //    daily 200_000 -> 300_000): synced in memory AND on disk while preserving outflow_log.
    let updated_policy = HotSignerPolicy {
        hot_pool_cap_grains: 20_000_000,
        hot_refill_threshold_grains: 2_000_000,
        hot_hourly_rate_limit_grains: 150_000,
        hot_daily_rate_limit_grains: 300_000,
        fee_rate_grains_per_byte: 4,
        min_tx_fee_grains: 1_000,
        max_rbf_fee_grains: 900_000,
    };
    {
        let engine = open_engine(updated_policy.clone());
        assert_eq!(
            engine.storage_write_revision(),
            1,
            "policy change on restart must persist the synced IsolatedHotSigner immediately"
        );
        let ts = engine.info().unwrap().epoch_timestamp;
        {
            let g = engine.inner.lock().unwrap();
            assert_eq!(g.hot_signer.policy, updated_policy);
            assert_eq!(g.hot_signer.outflow_log, vec![(ts, 60_000)]);
            // Preserved outflow_log check: 100_000 alone <= 150_000, but 60_000 + 100_000 = 160_000 > 150_000!
            assert!(matches!(
                g.hot_signer.check_melt_batch_deterministic_policy(
                    ts,
                    &make_approved(100_000),
                    true
                ),
                Err(FedError::PolicyViolation(_))
            ));
        }
        let persisted = engine.storage.load_hot_signer().unwrap().unwrap();
        assert_eq!(persisted.policy, updated_policy);
        assert_eq!(persisted.outflow_log, vec![(ts, 60_000)]);

        // A real 60_000-grain melt (60_000 + 60_000 = 120_000 > old 100_000, <= new 150_000)
        // MUST now succeed and broadcast!
        let mq2 = queue_single_melt(&engine, &note2, root_after_mints, "m2", 60_000, [0xB2; 32]);
        let rep2 = engine.tick_melt_batch().unwrap();
        assert_eq!(rep2.melts_broadcast, 1);
        rpc.mine_mempool_block();
        engine.tick_l1_sync().unwrap();
        assert_eq!(
            engine.get_melt_quote(&mq2).unwrap().state,
            MeltState::Confirmed
        );

        let snap = engine.reserves_snapshot().unwrap();
        assert_eq!(snap.hot_hourly_outflow_grains, 120_000);
        assert_eq!(snap.hot_daily_outflow_grains, 120_000);

        // Trip the circuit breaker before the next restart to prove it is never wiped on policy sync.
        {
            let mut g = engine.inner.lock().unwrap();
            let _ = engine
                .trip_and_persist_hot_signer(&mut g, "persisted trip reason".into())
                .unwrap();
        }
    }

    // 4. Restart with LOWERED policy (hourly 150_000 -> 110_000) while circuit breaker is tripped:
    //    policy updates, circuit_breaker_reason & outflow_log remain intact!
    let lowered_policy = HotSignerPolicy {
        hot_hourly_rate_limit_grains: 110_000,
        hot_daily_rate_limit_grains: 250_000,
        ..updated_policy
    };
    {
        let engine = open_engine(lowered_policy.clone());
        let ts = engine.info().unwrap().epoch_timestamp;

        let solv = engine.solvency_snapshot().unwrap();
        assert!(solv.circuit_breaker_tripped);
        assert_eq!(
            solv.circuit_breaker_reason.as_deref(),
            Some("persisted trip reason")
        );
        let snap = engine.reserves_snapshot().unwrap();
        assert_eq!(snap.hot_hourly_outflow_grains, 120_000);
        assert_eq!(snap.hot_daily_outflow_grains, 120_000);

        let persisted = engine.storage.load_hot_signer().unwrap().unwrap();
        assert_eq!(persisted.policy, lowered_policy);
        assert_eq!(
            persisted.circuit_breaker_reason.as_deref(),
            Some("persisted trip reason")
        );
        assert_eq!(persisted.outflow_log, vec![(ts, 60_000), (ts, 60_000)]);

        // Queued melt while tripped MUST fail with CircuitBreakerTripped (not overwritten!).
        let root_now = engine.merkle_root(0).unwrap().anchor_root;
        let _ = queue_single_melt(&engine, &note3, root_now, "m3", 10_000, [0xB3; 32]);
        let err = engine.tick_melt_batch().unwrap_err();
        assert!(
            matches!(err, FedError::CircuitBreakerTripped(ref r) if r == "persisted trip reason"),
            "expected preserved CircuitBreakerTripped, got {err:?}"
        );

        // After operator resets the circuit breaker, the newly lowered 110_000 hourly limit
        // MUST reject 120_000 + 10_000 = 130_000 > 110_000!
        engine.reset_circuit_breaker().unwrap();
        let g = engine.inner.lock().unwrap();
        assert!(matches!(
            g.hot_signer
                .check_melt_batch_deterministic_policy(ts, &make_approved(10_000), true),
            Err(FedError::PolicyViolation(_))
        ));
    }
}

#[test]
fn distributed_bft_restart_policy_sync_converges_live_and_replay() {
    use crate::vault::{build_single_guardian_setup, generate_local_guardian_keys_from_seeds};

    let dir = tempfile::tempdir().unwrap();
    let db_paths: Vec<std::path::PathBuf> = (0..4)
        .map(|i| dir.path().join(format!("guardian_{i}.redb")))
        .collect();
    let rpc = MockScrupleL1Rpc::new(Network::Devnet);
    let all = [0usize, 1, 2, 3];
    let quorum3 = [0usize, 1, 2]; // Node 3 lags on batch #2 to test replay_committed_entry!

    // Generate guardian keys once and reuse them across restart (just like federation.json +
    // guardian-secret.json in production).
    let mut secrets = Vec::with_capacity(4);
    let mut bundles = Vec::with_capacity(4);
    for i in 0..4u8 {
        let gid = i + 1;
        let (_cold, secret, bundle) = generate_local_guardian_keys_from_seeds(
            gid,
            format!("guardian-{gid}"),
            format!("https://g{gid}.scruple.local"),
            format!("https://g{gid}-p2p.scruple.local"),
            2,
            4,
            [0x40u8.wrapping_add(gid); 64],
            [0x80u8.wrapping_add(gid); 64],
            [0x10u8.wrapping_add(gid); 32],
        )
        .unwrap();
        secrets.push(secret);
        bundles.push(bundle);
    }

    let open_cluster = |hourly_limit: u64, daily_limit: u64| {
        secrets
            .iter()
            .enumerate()
            .map(|(idx, secret)| {
                let (descriptors, quorum, vault_keys) =
                    build_single_guardian_setup(Network::Devnet, 3, &bundles, secret).unwrap();
                let mut cfg = FederationConfig::default_for_network(
                    Network::Devnet,
                    3,
                    descriptors,
                    1_750_000_000,
                );
                cfg.l1_policy.standard_confirmations = 1;
                cfg.hot_signer_policy.hot_pool_cap_grains = 10_000_000;
                cfg.hot_signer_policy.hot_hourly_rate_limit_grains = hourly_limit;
                cfg.hot_signer_policy.hot_daily_rate_limit_grains = daily_limit;
                FederationEngine::new(
                    cfg,
                    quorum,
                    vault_keys,
                    FedStorage::open(&db_paths[idx]).unwrap(),
                    rpc.clone(),
                    TestDigestStarkVerifier,
                )
                .unwrap()
            })
            .collect::<Vec<_>>()
    };

    let rx_hash = [0x99u8; 32];

    // 1. Boot cluster with initial 100_000/hr, 200_000/day limits; fund 3 notes of 100_000 grains
    //    each and commit + confirm batch #1 (60_000 grains) across all 4 guardians.
    let (note2, note3, ts, fed_id_before, fp_before) = {
        let nodes = open_cluster(100_000, 200_000);
        let ts = nodes[0].info().unwrap().epoch_timestamp;
        let fed_id_before = nodes[0].federation_id();
        let fp_before = nodes[0].policy_fingerprint();

        let (_, _, note1, _, mint1) =
            dist_fund_and_mint_bearer(&nodes, &all, &rpc, ts, 100_000, [0xC1; 32], true);
        let (_, _, note2, _, _) =
            dist_fund_and_mint_bearer(&nodes, &all, &rpc, ts, 100_000, [0xC2; 32], true);
        let (_, _, note3, _, _) =
            dist_fund_and_mint_bearer(&nodes, &all, &rpc, ts, 100_000, [0xC3; 32], true);

        let mq1 = dist_create_and_submit_melt(
            &nodes,
            &all,
            ts,
            &note1,
            mint1.new_root,
            "dist_pol_m1",
            rx_hash,
            60_000,
            [0xD1; 32],
        );
        let act1 = nodes[0]
            .build_melt_batch_proposal_action()
            .unwrap()
            .expect("must build melt batch #1");
        let batch_id1 = match &act1 {
            BftAction::ProposeMeltBatch { batch_id, .. } => batch_id.clone(),
            other => panic!("expected ProposeMeltBatch, got {other:?}"),
        };
        run_bft_round(&nodes, &all, 0, ts, act1);

        let partials1: Vec<_> = quorum3
            .iter()
            .map(|&i| nodes[i].sign_local_melt_batch(&batch_id1).unwrap())
            .collect();
        let (txid1, raw1) = nodes[0]
            .verify_and_assemble_melt_batch(&batch_id1, &partials1)
            .unwrap();
        rpc.submit_tx(&Transaction::from_bytes(&raw1).unwrap(), true)
            .unwrap();
        rpc.mine_mempool_block();
        let obs1: Vec<TxConfirmObservation> = quorum3
            .iter()
            .map(|&i| nodes[i].collect_local_tx_observations(&[txid1]).unwrap()[0].clone())
            .collect();
        run_bft_round(
            &nodes,
            &all,
            0,
            ts,
            BftAction::ConfirmMeltBatch {
                batch_id: batch_id1,
                confirmations: 1,
                observations: obs1,
            },
        );
        assert_eq!(
            nodes[0].get_melt_quote(&mq1.quote_id).unwrap().state,
            MeltState::Confirmed
        );
        for &i in &all {
            assert_eq!(
                nodes[i]
                    .reserves_snapshot()
                    .unwrap()
                    .hot_hourly_outflow_grains,
                60_000
            );
        }
        (note2, note3, ts, fed_id_before, fp_before)
    };

    // 2. Restart ALL 4 guardians on the SAME persisted `redb` files with raised 150_000/hr,
    //    300_000/day limits!
    let nodes = open_cluster(150_000, 300_000);
    for &i in &all {
        nodes[i].sync_vault_utxos_from_l1().unwrap();
        assert_eq!(nodes[i].federation_id(), fed_id_before);
        assert_ne!(nodes[i].policy_fingerprint(), fp_before);
        assert_eq!(
            nodes[i]
                .info()
                .unwrap()
                .custody
                .hot_hourly_rate_limit_grains,
            150_000
        );
        assert_eq!(
            nodes[i]
                .storage
                .load_hot_signer()
                .unwrap()
                .unwrap()
                .policy
                .hot_hourly_rate_limit_grains,
            150_000
        );
        assert_eq!(
            nodes[i]
                .reserves_snapshot()
                .unwrap()
                .hot_hourly_outflow_grains,
            60_000,
            "guardian {i} must preserve pre-restart outflow_log"
        );
    }

    // 3. Queue melt #2 for 60_000 grains (cumulative 120_000 > old 100_000, <= new 150_000) across
    //    all 4 nodes, then commit ProposeMeltBatch on quorum [0, 1, 2] while node 3 lags.
    let root2 = nodes[0].merkle_root(0).unwrap().anchor_root;
    let _mq2 = dist_create_and_submit_melt(
        &nodes,
        &all,
        ts,
        &note2,
        root2,
        "dist_pol_m2",
        rx_hash,
        60_000,
        [0xD2; 32],
    );
    let act2 = nodes[0]
        .build_melt_batch_proposal_action()
        .unwrap()
        .expect("must build melt batch #2");
    let batch_id2 = match &act2 {
        BftAction::ProposeMeltBatch { batch_id, .. } => batch_id.clone(),
        other => panic!("expected ProposeMeltBatch, got {other:?}"),
    };
    run_bft_round(&nodes, &quorum3, 0, ts, act2);

    // Partial signing on restarted nodes 0..=2 MUST succeed without tripping circuit breaker!
    let partials2: Vec<_> = quorum3
        .iter()
        .map(|&i| nodes[i].sign_local_melt_batch(&batch_id2).unwrap())
        .collect();
    let (txid2, raw2) = nodes[0]
        .verify_and_assemble_melt_batch(&batch_id2, &partials2)
        .unwrap();
    rpc.submit_tx(&Transaction::from_bytes(&raw2).unwrap(), true)
        .unwrap();
    rpc.mine_mempool_block();

    // Catch up lagging restarted node 3 via `replay_committed_entry` -> MUST accept batch #2
    // under the synced 150_000/hr policy and converge to exact same state and outflow total!
    let seq3 = nodes[3].bft_replica_state().unwrap().current_epoch_seq;
    let missed = nodes[0].bft_log_from(seq3 + 1, 16).unwrap();
    assert_eq!(missed.len(), 1);
    nodes[3]
        .replay_committed_entry(&missed[0])
        .expect("restarted lagging guardian must replay ProposeMeltBatch under synced policy");

    let obs2: Vec<TxConfirmObservation> = quorum3
        .iter()
        .map(|&i| nodes[i].collect_local_tx_observations(&[txid2]).unwrap()[0].clone())
        .collect();
    run_bft_round(
        &nodes,
        &all,
        0,
        ts,
        BftAction::ConfirmMeltBatch {
            batch_id: batch_id2,
            confirmations: 1,
            observations: obs2,
        },
    );
    for &i in &all {
        assert!(
            !nodes[i]
                .solvency_snapshot()
                .unwrap()
                .circuit_breaker_tripped
        );
        assert_eq!(
            nodes[i]
                .reserves_snapshot()
                .unwrap()
                .hot_hourly_outflow_grains,
            120_000,
            "guardian {i} must preserve cumulative 60_000 (pre-restart) + 60_000 (post-restart)"
        );
    }

    // 4. Queue melt #3 for 40_000 grains (alone <= 150_000, but cumulative 120_000 + 40_000 =
    //    160_000 > new 150_000) -> live BFT `handle_prepare` MUST reject with PolicyViolation!
    for &i in &all {
        nodes[i].sync_vault_utxos_from_l1().unwrap();
    }
    let root3 = nodes[0].merkle_root(0).unwrap().anchor_root;
    let _mq3 = dist_create_and_submit_melt(
        &nodes,
        &all,
        ts,
        &note3,
        root3,
        "dist_pol_m3",
        rx_hash,
        40_000,
        [0xD3; 32],
    );
    let act3 = nodes[0]
        .build_melt_batch_proposal_action()
        .unwrap()
        .expect("must build melt batch #3 candidate");
    let next_seq = nodes[0].bft_replica_state().unwrap().current_epoch_seq + 1;
    let leader_gid = nodes[0].expected_leader(next_seq, 0);
    let leader_idx = all
        .iter()
        .copied()
        .find(|&i| nodes[i].quorum().local_guardian_id() == Some(leader_gid))
        .unwrap();
    let prop3 = nodes[leader_idx].build_proposal(0, ts, act3).unwrap();
    let err = nodes[leader_idx].handle_prepare(&prop3).unwrap_err();
    assert!(
        matches!(err, FedError::PolicyViolation(ref msg) if msg.contains("hourly outflow rate limit")),
        "expected hourly rate-limit rejection proving pre-restart outflow_log was preserved, got {err:?}"
    );
}

#[test]
fn htlc_sha256_info_advertisement_rolling_upgrade_toggle_claim_and_refund() {
    let fx_disabled = build_fixture(
        Network::Testnet,
        3,
        4,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            // Safe rolling-upgrade default: `enable_sha256_htlc` defaults to `false`.
            assert!(!cfg.enable_sha256_htlc);
        },
    );
    let fx_enabled = build_fixture(
        Network::Testnet,
        3,
        4,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            cfg.enable_sha256_htlc = true;
        },
    );

    // 1. `/v1/info` advertises [1, 2] by default (safe rolling upgrade) and [1, 2, 3] when enabled;
    //    `federation_id` stays identical while `policy_fingerprint` reflects the toggle.
    let info_enabled = fx_enabled.engine.info().unwrap();
    let info_disabled = fx_disabled.engine.info().unwrap();
    assert_eq!(
        info_enabled.supported_lock_tags,
        vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256]
    );
    assert!(info_enabled.supports_lock_tag(LOCK_TAG_HTLC_SHA256));
    assert_eq!(
        info_disabled.supported_lock_tags,
        vec![LOCK_TAG_P2PK, LOCK_TAG_HTLC]
    );
    assert!(!info_disabled.supports_lock_tag(LOCK_TAG_HTLC_SHA256));
    assert_eq!(
        fx_enabled.engine.federation_id(),
        fx_disabled.engine.federation_id()
    );
    assert_ne!(
        fx_enabled.engine.policy_fingerprint(),
        fx_disabled.engine.policy_fingerprint()
    );

    let (rx_pk, rx_sk) = generate_keypair_from_seed([0xE1; 32]);
    let (rf_pk, rf_sk) = generate_keypair_from_seed([0xE2; 32]);
    let preimage = [0x42u8; 32];
    let payment_hash = compute_htlc_sha256_digest(&preimage);
    let locktime = 1_800_000_500u64;
    let lock = HtlcSha256Lock {
        htlc_digest: payment_hash,
        receiver_pk: rx_pk,
        locktime,
        refund_pk: rf_pk,
    };
    let lock_hash = lock.lock_hash();

    let build_locked_swap =
        |fx: &TestFedFixture<TestDigestStarkVerifier>,
         req_id: &str,
         note: &Note,
         anchor_root: Hash32,
         out_secret: Hash32,
         witness_builder: &dyn Fn(&Hash32) -> LockWitness| {
            let nf = note.nullifier().unwrap();
            let cm_out =
                Note::new_bearer(fx.engine.federation_id(), 0, note.amount - 1, out_secret)
                    .unwrap()
                    .commitment()
                    .unwrap();
            let bd = compute_swap_bind_digest(req_id, &[]);
            let sd = compute_spend_digest(
                &fx.engine.federation_id(),
                0,
                0,
                &[nf],
                &[cm_out],
                0,
                1,
                &bd,
            )
            .unwrap();
            let stmt = SwapMeltStatement {
                federation_id: fx.engine.federation_id(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root,
                nullifiers: vec![nf],
                out_commitments: vec![cm_out],
                in_lock_hashes: vec![lock_hash],
                melt_amount: 0,
                fee: 1,
                bind_digest: bd,
            };
            SwapRequest {
                request_id: req_id.into(),
                in_tree_id: 0,
                out_tree_id: 0,
                anchor_root,
                nullifiers: vec![nf],
                out_commitments: vec![cm_out],
                in_lock_hashes: vec![lock_hash],
                fee: 1,
                bind_digest: bd,
                stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
                lock_witnesses: vec![LockAuthorization {
                    input_index: 0,
                    descriptor: LockDescriptor::HtlcSha256(lock.clone()),
                    witness: witness_builder(&sd),
                }],
                recovery_hints: vec![],
            }
        };

    // 2. When `enable_sha256_htlc == false`, both `pre_validate_swap` and `swap` reject 0x03!
    let (note_dis, _, mint_dis) =
        fund_and_mint_note(&fx_disabled, 50_000, [0xE3; 32], lock_hash, false);
    let req_dis = build_locked_swap(
        &fx_disabled,
        "req_sha256_disabled",
        &note_dis,
        mint_dis.new_root,
        [0xE4; 32],
        &|sd| {
            LockWitness::HtlcSha256(HtlcWitness::Claim {
                preimage,
                sig: sign_message(&rx_sk, sd).unwrap(),
            })
        },
    );
    assert!(matches!(
        fx_disabled.engine.pre_validate_swap(&req_dis),
        Err(FedError::LockVerificationFailed(_))
    ));
    assert!(matches!(
        fx_disabled.engine.swap(req_dis),
        Err(FedError::LockVerificationFailed(_))
    ));

    // 3. When `enable_sha256_htlc == true`:
    //    a) Claim before locktime: wrong preimage fails, valid SHA-256 preimage succeeds!
    let (note_claim, _, mint_claim) =
        fund_and_mint_note(&fx_enabled, 50_000, [0xE5; 32], lock_hash, false);
    let req_bad_pre = build_locked_swap(
        &fx_enabled,
        "req_sha256_bad_pre",
        &note_claim,
        mint_claim.new_root,
        [0xE6; 32],
        &|sd| {
            LockWitness::HtlcSha256(HtlcWitness::Claim {
                preimage: [0x99u8; 32],
                sig: sign_message(&rx_sk, sd).unwrap(),
            })
        },
    );
    assert!(matches!(
        fx_enabled.engine.swap(req_bad_pre),
        Err(FedError::LockVerificationFailed(_))
    ));
    let req_good_claim = build_locked_swap(
        &fx_enabled,
        "req_sha256_good_claim",
        &note_claim,
        mint_claim.new_root,
        [0xE7; 32],
        &|sd| {
            LockWitness::HtlcSha256(HtlcWitness::Claim {
                preimage,
                sig: sign_message(&rx_sk, sd).unwrap(),
            })
        },
    );
    let claim_resp = fx_enabled.engine.swap(req_good_claim).unwrap();
    assert_eq!(claim_resp.leaf_indices.len(), 1);

    //    b) Refund path: rejected before locktime; after consensus clock advances past locktime,
    //       claim is rejected and refund succeeds!
    let (note_refund, _, mint_refund) =
        fund_and_mint_note(&fx_enabled, 40_000, [0xE8; 32], lock_hash, false);
    let req_refund = build_locked_swap(
        &fx_enabled,
        "req_sha256_refund",
        &note_refund,
        mint_refund.new_root,
        [0xE9; 32],
        &|sd| {
            LockWitness::HtlcSha256(HtlcWitness::Refund {
                sig: sign_message(&rf_sk, sd).unwrap(),
            })
        },
    );
    assert!(matches!(
        fx_enabled.engine.swap(req_refund.clone()),
        Err(FedError::LockVerificationFailed(_))
    ));

    fx_enabled
        .engine
        .advance_consensus_clock(&[1_800_000_260, 1_800_000_270, 1_800_000_280])
        .unwrap();
    fx_enabled
        .engine
        .advance_consensus_clock(&[1_800_000_500, 1_800_000_505, 1_800_000_510])
        .unwrap();

    // Claim at/after locktime is rejected!
    let req_late_claim = build_locked_swap(
        &fx_enabled,
        "req_sha256_late_claim",
        &note_refund,
        mint_refund.new_root,
        [0xEA; 32],
        &|sd| {
            LockWitness::HtlcSha256(HtlcWitness::Claim {
                preimage,
                sig: sign_message(&rx_sk, sd).unwrap(),
            })
        },
    );
    assert!(matches!(
        fx_enabled.engine.swap(req_late_claim),
        Err(FedError::LockVerificationFailed(_))
    ));

    // Refund at/after locktime succeeds!
    let refund_resp = fx_enabled.engine.swap(req_refund).unwrap();
    assert_eq!(refund_resp.leaf_indices.len(), 1);
}

#[test]
fn htlc_preimage_disclosure_swap_refund_bearer_guard_pruning_and_melt_restriction() {
    let fx = build_fixture(
        Network::Devnet,
        3,
        4,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            cfg.enable_sha256_htlc = true;
            cfg.tree_sunset_secs = 10;
        },
    );
    let fed_id = fx.engine.federation_id();
    let ts_start = fx.engine.info().unwrap().epoch_timestamp;

    let (rx_pk, rx_sk) = generate_keypair_from_seed([0xD1; 32]);
    let (rf_pk, rf_sk) = generate_keypair_from_seed([0xD2; 32]);
    let preimage_02 = [0x22u8; 32];
    let preimage_03 = [0x33u8; 32];
    let locktime = ts_start + 200;

    let lock_02 = HtlcLock {
        htlc_digest: compute_htlc_digest(&preimage_02),
        receiver_pk: rx_pk,
        locktime,
        refund_pk: rf_pk,
    };
    let lock_03 = HtlcSha256Lock {
        htlc_digest: compute_htlc_sha256_digest(&preimage_03),
        receiver_pk: rx_pk,
        locktime,
        refund_pk: rf_pk,
    };

    let (note_bearer, _, mint_bearer) =
        fund_and_mint_note(&fx, 40_000, [0xD3; 32], BEARER_LOCK_HASH, false);
    let (note_02, _, mint_02) =
        fund_and_mint_note(&fx, 40_000, [0xD4; 32], lock_02.lock_hash(), false);
    let (note_03, _, mint_03) =
        fund_and_mint_note(&fx, 40_000, [0xD5; 32], lock_03.lock_hash(), false);
    let (note_refund, _, mint_refund) =
        fund_and_mint_note(&fx, 40_000, [0xD6; 32], lock_02.lock_hash(), false);
    let (note_unspent, _, _) =
        fund_and_mint_note(&fx, 40_000, [0xD7; 32], lock_02.lock_hash(), false);
    let (note_melt_claim, _, mint_melt_claim) =
        fund_and_mint_note(&fx, 50_000, [0xD8; 32], lock_03.lock_hash(), false);
    let (note_melt_refund, _, mint_melt_refund) =
        fund_and_mint_note(&fx, 50_000, [0xD9; 32], lock_02.lock_hash(), false);

    let nf_bearer = note_bearer.nullifier().unwrap();
    let nf_02 = note_02.nullifier().unwrap();
    let nf_03 = note_03.nullifier().unwrap();
    let nf_refund = note_refund.nullifier().unwrap();
    let nf_unspent = note_unspent.nullifier().unwrap();

    // 1. Before any spend: checkstate returns UNSPENT and omits `preimages`.
    let cs_before = fx
        .engine
        .check_state(CheckStateRequest {
            tree_id: 0,
            nullifiers: vec![nf_bearer, nf_02, nf_03, nf_refund, nf_unspent],
        })
        .unwrap();
    assert_eq!(cs_before.states, vec![NullifierState::Unspent; 5]);
    assert!(cs_before.preimages.is_empty());
    assert!(!serde_json::to_string(&cs_before)
        .unwrap()
        .contains("preimages"));

    // 2. Bearer spend with an attached spurious HTLC Claim witness on input 0 MUST NOT record a
    //    bogus preimage in HTLC_PREIMAGES_TABLE!
    {
        let cm_out = Note::new_bearer(fed_id, 0, 39_999, [0xE0; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd = compute_swap_bind_digest("req_bearer_spurious", &[]);
        let stmt = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_bearer.new_root,
            nullifiers: vec![nf_bearer],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            melt_amount: 0,
            fee: 1,
            bind_digest: bd,
        };
        let req = SwapRequest {
            request_id: "req_bearer_spurious".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_bearer.new_root,
            nullifiers: vec![nf_bearer],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![BEARER_LOCK_HASH],
            fee: 1,
            bind_digest: bd,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![LockAuthorization {
                input_index: 0,
                descriptor: LockDescriptor::Htlc(lock_02.clone()),
                witness: LockWitness::Htlc(HtlcWitness::Claim {
                    preimage: [0xEE; 32],
                    sig: [0x00; scruple_cash_core::SIG_LEN],
                }),
            }],
            recovery_hints: vec![],
        };
        fx.engine.swap(req).unwrap();
    }

    // 3. Claim 0x02 HTLC via swap, also appending a duplicate bogus `input_index: 0` entry after
    //    the valid witness: only the verified preimage_02 must be stored!
    {
        let cm_out = Note::new_bearer(fed_id, 0, 39_999, [0xE1; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd = compute_swap_bind_digest("req_claim_02", &[]);
        let sd = compute_spend_digest(&fed_id, 0, 0, &[nf_02], &[cm_out], 0, 1, &bd).unwrap();
        let stmt = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_02.new_root,
            nullifiers: vec![nf_02],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![lock_02.lock_hash()],
            melt_amount: 0,
            fee: 1,
            bind_digest: bd,
        };
        let req = SwapRequest {
            request_id: "req_claim_02".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_02.new_root,
            nullifiers: vec![nf_02],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![lock_02.lock_hash()],
            fee: 1,
            bind_digest: bd,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![
                LockAuthorization {
                    input_index: 0,
                    descriptor: LockDescriptor::Htlc(lock_02.clone()),
                    witness: LockWitness::Htlc(HtlcWitness::Claim {
                        preimage: preimage_02,
                        sig: sign_message(&rx_sk, &sd).unwrap(),
                    }),
                },
                LockAuthorization {
                    input_index: 0,
                    descriptor: LockDescriptor::Htlc(lock_02.clone()),
                    witness: LockWitness::Htlc(HtlcWitness::Claim {
                        preimage: [0xFF; 32],
                        sig: [0x00; scruple_cash_core::SIG_LEN],
                    }),
                },
            ],
            recovery_hints: vec![],
        };
        fx.engine.swap(req).unwrap();
    }

    // 4. Claim 0x03 SHA-256 HTLC via swap.
    {
        let cm_out = Note::new_bearer(fed_id, 0, 39_999, [0xE2; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd = compute_swap_bind_digest("req_claim_03", &[]);
        let sd = compute_spend_digest(&fed_id, 0, 0, &[nf_03], &[cm_out], 0, 1, &bd).unwrap();
        let stmt = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_03.new_root,
            nullifiers: vec![nf_03],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![lock_03.lock_hash()],
            melt_amount: 0,
            fee: 1,
            bind_digest: bd,
        };
        let req = SwapRequest {
            request_id: "req_claim_03".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_03.new_root,
            nullifiers: vec![nf_03],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![lock_03.lock_hash()],
            fee: 1,
            bind_digest: bd,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![LockAuthorization {
                input_index: 0,
                descriptor: LockDescriptor::HtlcSha256(lock_03.clone()),
                witness: LockWitness::HtlcSha256(HtlcWitness::Claim {
                    preimage: preimage_03,
                    sig: sign_message(&rx_sk, &sd).unwrap(),
                }),
            }],
            recovery_hints: vec![],
        };
        fx.engine.swap(req).unwrap();
    }

    // 5. Live `/v1/melt/xsl` MUST reject HTLC `Claim` witnesses (`pre_validate_melt` & `melt`)!
    {
        let payout_addr =
            format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x99; 32]);
        let mq = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: payout_addr.clone(),
                amount_grains: 20_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let melt_amount = mq.amount_grains + mq.fee_reserve_grains;
        let nf = note_melt_claim.nullifier().unwrap();
        let cm_chg = Note::new_bearer(fed_id, 0, note_melt_claim.amount - melt_amount, [0xE3; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd = compute_melt_bind_digest(
            "req_melt_htlc_claim",
            &mq.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &[0x99; 32],
            mq.amount_grains,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let sd =
            compute_spend_digest(&fed_id, 0, 0, &[nf], &[cm_chg], melt_amount, 0, &bd).unwrap();
        let stmt = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_melt_claim.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![lock_03.lock_hash()],
            melt_amount,
            fee: 0,
            bind_digest: bd,
        };
        let melt_req = MeltRequest {
            request_id: "req_melt_htlc_claim".into(),
            quote_id: mq.quote_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_melt_claim.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![lock_03.lock_hash()],
            fee: 0,
            bind_digest: bd,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![LockAuthorization {
                input_index: 0,
                descriptor: LockDescriptor::HtlcSha256(lock_03.clone()),
                witness: LockWitness::HtlcSha256(HtlcWitness::Claim {
                    preimage: preimage_03,
                    sig: sign_message(&rx_sk, &sd).unwrap(),
                }),
            }],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        };
        assert!(matches!(
            fx.engine.pre_validate_melt(&melt_req),
            Err(FedError::LockVerificationFailed(_))
        ));
        assert!(matches!(
            fx.engine.melt(melt_req),
            Err(FedError::LockVerificationFailed(_))
        ));
    }

    // 6. Advance clock past locktime: refund via swap (stores NO preimage) and refund via melt (allowed!).
    fx.engine
        .set_consensus_timestamp_for_test(locktime + 10)
        .unwrap();
    {
        let cm_out = Note::new_bearer(fed_id, 0, 39_999, [0xE4; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd = compute_swap_bind_digest("req_refund_02", &[]);
        let sd = compute_spend_digest(&fed_id, 0, 0, &[nf_refund], &[cm_out], 0, 1, &bd).unwrap();
        let stmt = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_refund.new_root,
            nullifiers: vec![nf_refund],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![lock_02.lock_hash()],
            melt_amount: 0,
            fee: 1,
            bind_digest: bd,
        };
        let req = SwapRequest {
            request_id: "req_refund_02".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_refund.new_root,
            nullifiers: vec![nf_refund],
            out_commitments: vec![cm_out],
            in_lock_hashes: vec![lock_02.lock_hash()],
            fee: 1,
            bind_digest: bd,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![LockAuthorization {
                input_index: 0,
                descriptor: LockDescriptor::Htlc(lock_02.clone()),
                witness: LockWitness::Htlc(HtlcWitness::Refund {
                    sig: sign_message(&rf_sk, &sd).unwrap(),
                }),
            }],
            recovery_hints: vec![],
        };
        fx.engine.swap(req).unwrap();
    }

    // Refund witness on `/v1/melt/xsl` IS permitted after locktime!
    {
        let payout_addr =
            format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x98; 32]);
        let mq = fx
            .engine
            .create_melt_quote(MeltQuoteRequest {
                address: payout_addr.clone(),
                amount_grains: 20_000,
                speed: MeltSpeed::Batched,
            })
            .unwrap();
        let melt_amount = mq.amount_grains + mq.fee_reserve_grains;
        let nf = note_melt_refund.nullifier().unwrap();
        let cm_chg = Note::new_bearer(fed_id, 0, note_melt_refund.amount - melt_amount, [0xE5; 32])
            .unwrap()
            .commitment()
            .unwrap();
        let bd = compute_melt_bind_digest(
            "req_melt_htlc_refund",
            &mq.quote_id,
            ADDR_VERSION_SQISIGN_L1,
            &[0x98; 32],
            mq.amount_grains,
            &[0u8; 32],
            &BEARER_LOCK_HASH,
            &[],
        );
        let sd =
            compute_spend_digest(&fed_id, 0, 0, &[nf], &[cm_chg], melt_amount, 0, &bd).unwrap();
        let stmt = SwapMeltStatement {
            federation_id: fed_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_melt_refund.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![lock_02.lock_hash()],
            melt_amount,
            fee: 0,
            bind_digest: bd,
        };
        let melt_req = MeltRequest {
            request_id: "req_melt_htlc_refund".into(),
            quote_id: mq.quote_id,
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: mint_melt_refund.new_root,
            nullifiers: vec![nf],
            out_commitments: vec![cm_chg],
            in_lock_hashes: vec![lock_02.lock_hash()],
            fee: 0,
            bind_digest: bd,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
            lock_witnesses: vec![LockAuthorization {
                input_index: 0,
                descriptor: LockDescriptor::Htlc(lock_02.clone()),
                witness: LockWitness::Htlc(HtlcWitness::Refund {
                    sig: sign_message(&rf_sk, &sd).unwrap(),
                }),
            }],
            refund_note_id: None,
            refund_lock_hash: None,
            refund_recovery_hint: None,
            recovery_hints: vec![],
        };
        let mresp = fx.engine.melt(melt_req).unwrap();
        assert!(matches!(
            mresp.state,
            MeltState::Pending | MeltState::AwaitingRefill
        ));
    }

    // 7. Mixed checkstate query verifies exact index alignment:
    //    [bearer(SPENT/None), 0x02(SPENT/Some(p02)), 0x03(SPENT/Some(p03)), refund(SPENT/None), unspent(UNSPENT/None)].
    let cs_mixed = fx
        .engine
        .check_state(CheckStateRequest {
            tree_id: 0,
            nullifiers: vec![nf_bearer, nf_02, nf_03, nf_refund, nf_unspent],
        })
        .unwrap();
    assert_eq!(
        cs_mixed.states,
        vec![
            NullifierState::Spent,
            NullifierState::Spent,
            NullifierState::Spent,
            NullifierState::Spent,
            NullifierState::Unspent,
        ]
    );
    assert_eq!(
        cs_mixed.preimages,
        vec![None, Some(preimage_02), Some(preimage_03), None, None]
    );

    // Bearer-only and refund-only checkstate omits `preimages` completely from JSON!
    let cs_no_pre = fx
        .engine
        .check_state(CheckStateRequest {
            tree_id: 0,
            nullifiers: vec![nf_bearer, nf_refund, nf_unspent],
        })
        .unwrap();
    assert!(cs_no_pre.preimages.is_empty());
    assert!(!serde_json::to_string(&cs_no_pre)
        .unwrap()
        .contains("preimages"));

    // 8. Sunset tree pruning removes HTLC_PREIMAGES_TABLE entries alongside SPENT_NULLIFIERS_TABLE!
    //    (First clear the pending refund melt on Tree 0 by testing pruning on a clean tree fixture.)
    let fx_prune = build_fixture(
        Network::Devnet,
        3,
        4,
        FedStorage::in_memory().unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            cfg.enable_sha256_htlc = true;
            cfg.tree_sunset_secs = 10;
        },
    );
    let fed_p = fx_prune.engine.federation_id();
    let (n_p, _, m_p) =
        fund_and_mint_note(&fx_prune, 30_000, [0xF1; 32], lock_03.lock_hash(), false);
    let nf_p = n_p.nullifier().unwrap();
    let cm_p = Note::new_bearer(fed_p, 0, 29_999, [0xF2; 32])
        .unwrap()
        .commitment()
        .unwrap();
    let bd_p = compute_swap_bind_digest("req_prune_claim", &[]);
    let sd_p = compute_spend_digest(&fed_p, 0, 0, &[nf_p], &[cm_p], 0, 1, &bd_p).unwrap();
    let stmt_p = SwapMeltStatement {
        federation_id: fed_p,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: m_p.new_root,
        nullifiers: vec![nf_p],
        out_commitments: vec![cm_p],
        in_lock_hashes: vec![lock_03.lock_hash()],
        melt_amount: 0,
        fee: 1,
        bind_digest: bd_p,
    };
    fx_prune
        .engine
        .swap(SwapRequest {
            request_id: "req_prune_claim".into(),
            in_tree_id: 0,
            out_tree_id: 0,
            anchor_root: m_p.new_root,
            nullifiers: vec![nf_p],
            out_commitments: vec![cm_p],
            in_lock_hashes: vec![lock_03.lock_hash()],
            fee: 1,
            bind_digest: bd_p,
            stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt_p)),
            lock_witnesses: vec![LockAuthorization {
                input_index: 0,
                descriptor: LockDescriptor::HtlcSha256(lock_03),
                witness: LockWitness::HtlcSha256(HtlcWitness::Claim {
                    preimage: preimage_03,
                    sig: sign_message(&rx_sk, &sd_p).unwrap(),
                }),
            }],
            recovery_hints: vec![],
        })
        .unwrap();
    assert_eq!(
        fx_prune
            .engine
            .storage
            .htlc_preimage_count_for_tree(0)
            .unwrap(),
        1
    );
    assert_eq!(
        fx_prune.engine.maybe_rotate_active_tree(true).unwrap(),
        Some(1)
    );
    let ts_now = fx_prune.engine.info().unwrap().epoch_timestamp;
    fx_prune
        .engine
        .set_consensus_timestamp_for_test(ts_now + 20)
        .unwrap();
    let _snap = fx_prune.engine.prune_sunset_tree(0).unwrap();
    assert_eq!(
        fx_prune
            .engine
            .storage
            .htlc_preimage_count_for_tree(0)
            .unwrap(),
        0,
        "pruning sunset tree 0 must wipe HTLC_PREIMAGES_TABLE partition"
    );
    let cs_pruned = fx_prune
        .engine
        .check_state(CheckStateRequest {
            tree_id: 0,
            nullifiers: vec![nf_p],
        })
        .unwrap();
    assert_eq!(cs_pruned.states, vec![NullifierState::Pruned]);
    assert!(cs_pruned.preimages.is_empty());
}

#[test]
fn in_place_upgrade_backfills_pre_upgrade_pending_htlc_claim_melt_and_allows_idempotent_retry() {
    use crate::distributed::BftProposal;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("fed-upgrade.redb");

    let fx = build_fixture(
        Network::Devnet,
        3,
        4,
        FedStorage::open(&db_path).unwrap(),
        TestDigestStarkVerifier,
        |cfg| {
            cfg.enable_sha256_htlc = true;
        },
    );
    let fed_id = fx.engine.federation_id();

    let (rx_pk, rx_sk) = generate_keypair_from_seed([0xB1; 32]);
    let (rf_pk, _) = generate_keypair_from_seed([0xB2; 32]);
    let preimage = [0x6Cu8; 32];
    let lock = HtlcSha256Lock {
        htlc_digest: compute_htlc_sha256_digest(&preimage),
        receiver_pk: rx_pk,
        locktime: 1_800_000_600,
        refund_pk: rf_pk,
    };

    // Fund Hot Pool + mint an 0x03 HTLC note.
    let hot_addr = fx.engine.info().unwrap().custody.hot_pool_addrs[0].clone();
    let (_, hot_h) = parse_bech32m_for_network(&hot_addr, Network::Devnet).unwrap();
    fx.rpc
        .credit_confirmed_outputs(vec![Output::new_v2(hot_h, 200_000)]);
    fx.rpc.mine_empty_blocks(2);
    fx.engine.sync_vault_utxos_from_l1().unwrap();

    let (note, _, mint_resp) = fund_and_mint_note(&fx, 50_000, [0xB3; 32], lock.lock_hash(), false);

    // Build a valid HTLC-claim MeltRequest and commit it via `apply_melt_in_wtx` + `BFT_LOG_TABLE`
    // as a pre-upgrade binary would have done, then clear `claimed_htlc_preimages` on disk!
    let payout_addr = format_address_bech32m(Network::Devnet, ADDR_VERSION_SQISIGN_L1, &[0x97; 32]);
    let mq = fx
        .engine
        .create_melt_quote(MeltQuoteRequest {
            address: payout_addr,
            amount_grains: 20_000,
            speed: MeltSpeed::Batched,
        })
        .unwrap();
    let melt_amount = mq.amount_grains + mq.fee_reserve_grains;
    let nf = note.nullifier().unwrap();
    let cm_chg = Note::new_bearer(fed_id, 0, note.amount - melt_amount, [0xB4; 32])
        .unwrap()
        .commitment()
        .unwrap();
    let bd = compute_melt_bind_digest(
        "req_pre_upgrade_htlc_melt",
        &mq.quote_id,
        ADDR_VERSION_SQISIGN_L1,
        &[0x97; 32],
        mq.amount_grains,
        &[0u8; 32],
        &BEARER_LOCK_HASH,
        &[],
    );
    let sd = compute_spend_digest(&fed_id, 0, 0, &[nf], &[cm_chg], melt_amount, 0, &bd).unwrap();
    let stmt = SwapMeltStatement {
        federation_id: fed_id,
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf],
        out_commitments: vec![cm_chg],
        in_lock_hashes: vec![lock.lock_hash()],
        melt_amount,
        fee: 0,
        bind_digest: bd,
    };
    let melt_req = MeltRequest {
        request_id: "req_pre_upgrade_htlc_melt".into(),
        quote_id: mq.quote_id.clone(),
        in_tree_id: 0,
        out_tree_id: 0,
        anchor_root: mint_resp.new_root,
        nullifiers: vec![nf],
        out_commitments: vec![cm_chg],
        in_lock_hashes: vec![lock.lock_hash()],
        fee: 0,
        bind_digest: bd,
        stark_proof_b64: BASE64_STD.encode(TestDigestStarkVerifier::make_test_proof(&stmt)),
        lock_witnesses: vec![LockAuthorization {
            input_index: 0,
            descriptor: LockDescriptor::HtlcSha256(lock),
            witness: LockWitness::HtlcSha256(HtlcWitness::Claim {
                preimage,
                sig: sign_message(&rx_sk, &sd).unwrap(),
            }),
        }],
        refund_note_id: None,
        refund_lock_hash: None,
        refund_recovery_hint: None,
        recovery_hints: vec![],
    };

    {
        let mut state = fx.engine.load_state().unwrap();
        let wtx = fx.engine.storage.begin_write().unwrap();
        let (_mresp, _, _, _) = fx
            .engine
            .apply_melt_in_wtx(
                &wtx,
                &mut state,
                &melt_req,
                super::ecash::hash_melt_request(&melt_req),
                MeltState::Pending,
                None,
            )
            .unwrap();
        // Simulate pre-PR StoredMeltRecord serialized without `claimed_htlc_preimages`!
        let mut rec = FedStorage::load_melt_in_wtx(&wtx, &mq.quote_id)
            .unwrap()
            .unwrap();
        rec.claimed_htlc_preimages.clear();
        FedStorage::write_melt_in_wtx(&wtx, &rec).unwrap();

        // Persist the committed BftLogEntry in BFT_LOG_TABLE as a pre-upgrade cluster would have.
        let mut replica = FedStorage::load_bft_replica_state_in_wtx(&wtx)
            .unwrap()
            .unwrap();
        let next_seq = replica.current_epoch_seq + 1;
        let entry = BftLogEntry {
            epoch_seq: next_seq,
            proposal: BftProposal {
                federation_id: fed_id,
                epoch_seq: next_seq,
                view: 0,
                prev_epoch_hash: replica.last_epoch_hash,
                proposer_id: 0,
                epoch_timestamp: state.epoch_timestamp,
                action: BftAction::Melt {
                    req: melt_req.clone(),
                },
                high_qc: None,
                proposer_sig: vec![],
            },
            prepare_qc: PrepareQc {
                federation_id: fed_id,
                epoch_seq: next_seq,
                view: 0,
                proposal_hash: [0x11; 32],
                action_digest: [0x22; 32],
                votes: vec![],
            },
            pre_commit_qc: PreCommitQc {
                federation_id: fed_id,
                epoch_seq: next_seq,
                view: 0,
                proposal_hash: [0x11; 32],
                action_digest: [0x22; 32],
                votes: vec![],
            },
            commit_qc: CommitQc {
                federation_id: fed_id,
                epoch_seq: next_seq,
                view: 0,
                proposal_hash: [0x11; 32],
                result_epoch_id: state.epoch_id,
                result_tree_id: 0,
                result_leaf_count: 1,
                result_anchor_root: mint_resp.new_root,
                epoch_timestamp: state.epoch_timestamp,
                votes: vec![],
            },
            result_epoch_id: state.epoch_id,
            result_anchor_root: mint_resp.new_root,
        };
        replica.current_epoch_seq = next_seq;
        FedStorage::write_bft_log_entry_in_wtx(&wtx, &entry).unwrap();
        FedStorage::write_bft_replica_state_in_wtx(&wtx, &replica).unwrap();
        FedStorage::write_fed_state(&wtx, &state).unwrap();
        wtx.commit().unwrap();
    }
    let rpc = fx.rpc.clone();
    drop(fx);

    // Reopen FederationEngine on the same DB with the same deterministic config & L1 RPC
    // (simulating an in-place binary upgrade + restart!).
    let mut bft_signers = Vec::new();
    let mut descs = Vec::new();
    let mut cold_seeds = Vec::new();
    let mut hot_seeds = Vec::new();
    for i in 0u8..4 {
        let bft_kp = GuardianBftKeypair::from_seed(i, &[i + 10; 32]);
        let cold_seed = [i + 50; 64];
        let hot_seed = [i + 100; 64];
        descs.push(GuardianDescriptor {
            guardian_id: i,
            name: format!("g{i}"),
            url: format!("https://g{i}.{}.scruple.test", Network::Devnet.as_str()),
            mldsa65_pk: bft_kp.public_key.to_vec(),
            cold_master_pk: derive_multisig_pubkey(&cold_seed, COLD_VAULT_ACCOUNT, 0),
            hot_master_pk: derive_multisig_pubkey(&hot_seed, crate::vault::HOT_POOL_ACCOUNT, 0),
        });
        bft_signers.push(bft_kp);
        cold_seeds.push(cold_seed);
        hot_seeds.push(hot_seed);
    }
    let mut cfg =
        FederationConfig::default_for_network(Network::Devnet, 3, descs.clone(), 1_800_000_000);
    cfg.enable_sha256_htlc = true;
    let quorum = GuardianQuorum::new(3, &descs, bft_signers).unwrap();
    let vault_keys =
        VaultKeyManager::from_seeds_for_setup(Network::Devnet, 3, &cold_seeds, hot_seeds, 4)
            .unwrap();
    let reopened = FederationEngine::new(
        cfg,
        quorum,
        vault_keys,
        FedStorage::open(&db_path).unwrap(),
        rpc.clone(),
        TestDigestStarkVerifier,
    )
    .unwrap();

    // 1. Startup backfill MUST have recovered `(nf, preimage)` onto the pending StoredMeltRecord!
    let backfilled = reopened.storage.load_melt(&mq.quote_id).unwrap().unwrap();
    assert_eq!(backfilled.claimed_htlc_preimages, vec![(nf, preimage)]);

    // 2. Idempotent retries of the pre-upgrade HTLC-claim melt MUST succeed across ALL paths
    //    (pre_validate_melt, melt, and verify_action_stark_off_lock)!
    let pv = reopened.pre_validate_melt(&melt_req).unwrap();
    assert_eq!(pv.quote_id, mq.quote_id);
    let cached_resp = reopened.melt(melt_req.clone()).unwrap();
    assert_eq!(cached_resp.state, MeltState::Pending);
    reopened
        .verify_action_stark_off_lock(
            &BftAction::Melt {
                req: melt_req.clone(),
            },
            false,
        )
        .unwrap();

    // 3. While still PENDING, checkstate MUST NOT leak the preimage.
    let cs_pending = reopened
        .check_state(CheckStateRequest {
            tree_id: 0,
            nullifiers: vec![nf],
        })
        .unwrap();
    assert_eq!(cs_pending.states, vec![NullifierState::Pending]);
    assert!(cs_pending.preimages.is_empty());

    // 4. Once the melt batch confirms on L1, checkstate transitions to SPENT and discloses `preimage`!
    let brep = reopened.tick_melt_batch().unwrap();
    assert_eq!(brep.melts_broadcast, 1);
    rpc.mine_mempool_block();
    rpc.mine_empty_blocks(5);
    reopened.tick_l1_sync().unwrap();

    let cs_confirmed = reopened
        .check_state(CheckStateRequest {
            tree_id: 0,
            nullifiers: vec![nf],
        })
        .unwrap();
    assert_eq!(cs_confirmed.states, vec![NullifierState::Spent]);
    assert_eq!(cs_confirmed.preimages, vec![Some(preimage)]);
}
