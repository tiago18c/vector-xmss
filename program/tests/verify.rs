//! XMSS: every advance moves the account past the leaf that signed it, and
//! no leaf signs twice.

use mollusk_svm::{
    program::keyed_account_for_system_program,
    result::{types::TransactionProgramResult, Check},
    Mollusk,
};
use solana_account::Account;
use solana_address::Address;
use solana_program_error::ProgramError;
use solana_xmss::{self as xmss, hazmat};
use vector_signer::{
    create_withdraw_instruction, execute, find_vector_pda, signed_hash, Options, VectorAccount,
    VectorSigner, ID as PROGRAM_ID,
};
use vector_testing::{
    account_len, build_vector_account, expected_advanced_data, load_vector, process_transaction,
    unsigned, Key, NONCE,
};
use vector_xmss::{identity as xmss_identity, signer, XmssError, ID as XMSS};

/// Vector and this verifier, as built.
fn mollusk() -> Mollusk {
    let mut mollusk = Mollusk::new(&XMSS, "../target/deploy/vector_xmss_program");
    load_vector(&mut mollusk);
    mollusk
}

/// Fills with a fixed stream: these keys are for tests only.
fn fill(
    state: &mut u64,
) -> impl FnMut(&mut [u8]) -> Result<(), solana_winternitz::SigningError> + '_ {
    move |bytes| {
        for byte in bytes {
            *state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *byte = (*state >> 56) as u8;
        }
        Ok(())
    }
}

/// The scenarios every scheme shares, with the first leaf of a key.
fn with_key(run: impl FnOnce(Key)) {
    let mut state = 11;
    let key = hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let public = key.verifying_key().to_bytes();
    run(Key {
        name: "xmss",
        signer: signer(&public, &xmss_identity(&public, 1), |digest| {
            Ok(key.sign_at(0, digest, fill(&mut state))?.to_bytes())
        }),
        mollusk,
    });
}

#[test]
fn initialize() {
    with_key(|key| key.initialize());
}

#[test]
fn advance_empty() {
    with_key(|key| key.advance_empty());
}

#[test]
fn advance_round_trips_spl_mint_authority() {
    with_key(|key| key.round_trip_spl());
}

#[test]
fn close_via_advance() {
    with_key(|key| key.close_via_advance());
}

#[test]
fn withdraw_via_advance() {
    with_key(|key| key.withdraw_via_advance());
}

#[test]
fn refusals() {
    with_key(|key| key.refusals());
}

/// Where the key starts in the account: after the header.
const KEY: usize = VectorAccount::HEADER_LEN;

/// Rent for an XMSS account.
fn rent() -> u64 {
    mollusk()
        .sysvars
        .rent
        .minimum_balance(account_len(&[0; xmss::PUBLIC_KEY_LEN + 4]))
}

#[test]
fn initialize_checks_pda() {
    let mollusk = mollusk();
    let public_key = core::array::from_fn(|i| i as u8);
    let identity = xmss_identity(&public_key, 0);
    let (system, system_account) = keyed_account_for_system_program();
    let payer = Address::new_unique();
    let (vector, bump) = find_vector_pda(&XMSS, &identity);
    // Shared with sdk/ts/test/xmss.test.ts.
    assert_eq!(
        vector.to_string(),
        "883jMS5sKNgL3VLLYUuDPAPph8WJ9KJiJdjzHM3eSyUw"
    );
    assert_eq!(bump, 255);
    let receiver = Address::new_from_array([9; 32]);
    let withdraw = create_withdraw_instruction(&vector, &receiver, 1234);
    let next = xmss_identity(&[7; 41], 0);
    assert_eq!(
        unsigned(&XMSS, &identity, &next, NONCE, &[withdraw]).message,
        [
            133, 165, 152, 227, 12, 49, 164, 159, 73, 125, 176, 36, 219, 150, 38, 150, 16, 208,
            111, 92, 173, 37, 28, 236, 59, 83, 78, 104, 41, 37, 237, 80
        ],
    );
    let accounts = [
        (payer, Account::new(1_000_000_000, 0, &system)),
        (vector, Account::default()),
        (system, system_account),
        (
            XMSS,
            mollusk_svm::program::create_program_account_loader_v3(&XMSS),
        ),
    ];
    let initialize = signer(&public_key, &next, |_| Err("no key".into()))
        .initialize(&payer)
        .remove(0);
    let result = mollusk.process_and_validate_instruction(
        &initialize,
        &accounts,
        &[
            Check::success(),
            Check::account(&vector)
                .owner(&PROGRAM_ID)
                .space(account_len(&identity))
                .build(),
        ],
    );
    let stored = &result
        .resulting_accounts
        .iter()
        .find(|(key, _)| *key == vector)
        .unwrap()
        .1
        .data;
    assert_eq!(
        Address::create_program_address(&[b"vector", &stored[32..64], &[bump]], &PROGRAM_ID),
        Ok(vector)
    );
    assert_eq!(&stored[64..96], XMSS.as_ref());
    let (_, system_bump) = vector_signer::find_system_pda(&vector);
    let key_len = identity.len() as u8;
    assert_eq!(
        stored[104..112],
        [bump, system_bump, key_len, 0, 0, 0, 0, 0]
    );
    assert_eq!(&stored[KEY..], &identity);

    let mut wrong_pda = initialize;
    let other = Address::new_unique();
    wrong_pda.accounts[1].pubkey = other;
    let mut wrong_accounts = accounts;
    wrong_accounts[1].0 = other;
    mollusk.process_and_validate_instruction(
        &wrong_pda,
        &wrong_accounts,
        &[Check::err(ProgramError::InvalidSeeds)],
    );
}

#[test]
fn advance_rejects_replay_wrong_key_and_malformed_signatures() {
    let directory = tempfile::tempdir().unwrap();
    let mut signer = xmss::SigningKey::create(directory.path().join("signer.key")).unwrap();
    let public_key = signer.verifying_key().to_bytes();
    let identity = xmss_identity(&public_key, 0);
    let mollusk = mollusk();
    let (vector, _) = find_vector_pda(&XMSS, &identity);
    let account = build_vector_account(NONCE, &XMSS, &identity, rent(), &identity);
    // The same key next keeps it: leaf 0 signs, so leaf 1 is the lowest
    // that may sign next.
    let next = xmss_identity(&public_key, signer.next_leaf() + 1);
    let prepared = unsigned(&XMSS, &identity, &next, NONCE, &[]);
    let message = prepared.message;
    let signature = signer.sign(&signed_hash(&message)).unwrap();
    let advance = prepared.clone().finish(&[signature.as_bytes()]).unwrap();
    let expected =
        expected_advanced_data(message, &XMSS, &identity, &xmss_identity(&public_key, 1));
    let result = process_transaction(
        &mollusk,
        &advance,
        &[(vector, account.clone())],
        &[
            Check::success(),
            Check::account(&vector).data(&expected).build(),
        ],
    );
    println!("xmss advance: {} CUs", result.compute_units_consumed);

    // Its leaf has signed, so the same signature cannot land again.
    let mut advanced = account.clone();
    advanced.data = expected.clone();
    process_transaction(
        &mollusk,
        &advance,
        &[(vector, advanced)],
        &[
            Check::err(XmssError::LeafUsed.into()),
            Check::account(&vector).data(&expected).build(),
        ],
    );

    // The nonce, the key, and the leaf counter's high byte.
    for (offset, error) in [
        (0, ProgramError::MissingRequiredSignature),
        (KEY, ProgramError::MissingRequiredSignature),
        (account.data.len() - 1, XmssError::LeafUsed.into()),
    ] {
        let mut changed = account.clone();
        changed.data[offset] ^= 1;
        process_transaction(
            &mollusk,
            &advance,
            &[(vector, changed.clone())],
            &[
                Check::err(error),
                Check::account(&vector).data(&changed.data).build(),
            ],
        );
    }

    let mut tampered = signature.to_bytes();
    tampered[xmss::SIGNATURE_LEN - 1] ^= 1;
    let mut out_of_range = signature.to_bytes();
    out_of_range[..4].copy_from_slice(&xmss::LEAVES.to_be_bytes());
    for (bytes, error) in [
        (tampered.as_slice(), ProgramError::MissingRequiredSignature),
        (
            out_of_range.as_slice(),
            ProgramError::MissingRequiredSignature,
        ),
        (
            &signature.as_bytes()[..xmss::SIGNATURE_LEN - 1],
            ProgramError::InvalidInstructionData,
        ),
    ] {
        let invalid = prepared.clone().finish(&[bytes]).unwrap();
        process_transaction(
            &mollusk,
            &invalid,
            &[(vector, account.clone())],
            &[
                Check::err(error),
                Check::account(&vector).data(&account.data).build(),
            ],
        );
    }
}

#[test]
fn advance_binds_and_authorizes_withdrawal() {
    let directory = tempfile::tempdir().unwrap();
    let mut signer = xmss::SigningKey::create(directory.path().join("signer.key")).unwrap();
    let public_key = signer.verifying_key().to_bytes();
    let identity = xmss_identity(&public_key, 0);
    // Abandoned authorizations spend leaves even when no transaction lands.
    signer.sign(&[0; 32]).unwrap();

    let mollusk = mollusk();
    let (vector, _) = find_vector_pda(&XMSS, &identity);
    let rent = rent();
    let account = build_vector_account(NONCE, &XMSS, &identity, rent + 5_000_000, &identity);
    let receiver = Address::new_unique();
    let accounts = [
        (vector, account.clone()),
        (receiver, Account::new(1_000_000, 0, &Address::default())),
    ];
    let withdraw = create_withdraw_instruction(&vector, &receiver, 3_000_000);
    // The advance names the leaf after the one that signs it.
    let next = xmss_identity(&public_key, signer.next_leaf() + 1);
    let prepared = unsigned(&XMSS, &identity, &next, NONCE, &[withdraw]);
    let message = prepared.message;
    let signature = signer.sign(&signed_hash(&message)).unwrap();
    assert_eq!(signature.leaf(), 1);
    let advance = prepared.clone().finish(&[signature.as_bytes()]).unwrap();

    // The signature must bind the downstream action, not just the nonce.
    // The passthrough's data ends with the lamports, a u64 LE.
    let mut changed = advance.clone();
    let amount = changed[2].data.len() - 8;
    changed[2].data[amount..].copy_from_slice(&4_000_000u64.to_le_bytes());
    process_transaction(
        &mollusk,
        &changed,
        &accounts,
        &[
            Check::err(ProgramError::MissingRequiredSignature),
            Check::account(&vector).data(&account.data).build(),
        ],
    );

    // Leaf 0 was abandoned and leaf 1 signed: a signer may skip leaves.
    let expected =
        expected_advanced_data(message, &XMSS, &identity, &xmss_identity(&public_key, 2));
    process_transaction(
        &mollusk,
        &advance,
        &accounts,
        &[
            Check::success(),
            Check::account(&vector).data(&expected).build(),
            Check::account(&vector).lamports(rent + 2_000_000).build(),
            Check::account(&receiver).lamports(4_000_000).build(),
        ],
    );
}

/// Signs `leaf` of `key` over the advance of `account` (at `nonce`) naming
/// `next` as what it holds after, and runs it. Returns the result, the
/// account afterwards and the new nonce.
fn advance_at(
    key: &hazmat::SecretKey,
    state: &mut u64,
    identity: &[u8],
    leaf: u32,
    account: &Account,
    nonce: &[u8; 32],
    next: (&[u8; 41], u32),
) -> (TransactionProgramResult, Account, [u8; 32]) {
    let next = xmss_identity(next.0, next.1);
    let prepared = unsigned(&XMSS, identity, &next, *nonce, &[]);
    let message = prepared.message;
    let signature = key
        .sign_at(leaf, &signed_hash(&message), fill(state))
        .unwrap();
    let advance = prepared.clone().finish(&[signature.as_bytes()]).unwrap();
    // The account is named by the first key, whichever key it holds now.
    let (vector, _) = find_vector_pda(&XMSS, identity);
    let result = process_transaction(&mollusk(), &advance, &[(vector, account.clone())], &[]);
    let after = result.resulting_accounts[0].1.clone();
    (result.program_result, after, message)
}

const LEAF_USED: TransactionProgramResult =
    TransactionProgramResult::Failure(0, ProgramError::Custom(XmssError::LeafUsed as u32));

/// Known limitation: the verifier only checks that another key starts at
/// leaf 0, so A -> B -> A is accepted and A's leaf counter starts again at
/// 0. A's used leaves can sign a second time; the signer must never rotate
/// back to a key it has used.
#[test]
fn rotating_back_to_an_old_key_reopens_its_leaves_and_the_signer_must_prevent_it() {
    let mut state = 3;
    let a = hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let b = hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let a_key = a.verifying_key().to_bytes();
    let b_key = b.verifying_key().to_bytes();
    let identity = xmss_identity(&a_key, 0);
    let rent = rent();
    let account = build_vector_account(NONCE, &XMSS, &identity, rent, &identity);
    let mut advance = |key, leaf, account: &Account, nonce, next| {
        advance_at(key, &mut state, &identity, leaf, account, nonce, next)
    };

    // A signs leaf 0, naming B.
    let (result, account, nonce) = advance(&a, 0, &account, &NONCE, (&b_key, 0));
    assert_eq!(result, TransactionProgramResult::Success);
    // B signs leaf 0, naming A again: accepted.
    let (result, account, nonce) = advance(&b, 0, &account, &nonce, (&a_key, 0));
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(account.data[KEY..], xmss_identity(&a_key, 0));
    // Leaf 0 of A signs again: it is open once more.
    let (result, account, nonce) = advance(&a, 0, &account, &nonce, (&a_key, 1));
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(account.data[KEY..], xmss_identity(&a_key, 1));
    // Only now is leaf 0 used up again.
    let (result, after, _) = advance(&a, 0, &account, &nonce, (&a_key, 1));
    assert_eq!(result, LEAF_USED);
    assert_eq!(after, account);
}

#[test]
fn skipped_leaves_may_sign_but_never_a_lower_one() {
    let mut state = 4;
    let key = hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let key_bytes = key.verifying_key().to_bytes();
    let identity = xmss_identity(&key_bytes, 0);
    let rent = rent();
    let account = build_vector_account(NONCE, &XMSS, &identity, rent, &identity);
    let mut advance = |leaf, account: &Account, nonce| {
        let next = (&key_bytes, leaf + 1);
        advance_at(&key, &mut state, &identity, leaf, account, nonce, next)
    };

    // Leaf 5 first, with the counter at 0.
    let (result, account, nonce) = advance(5, &account, &NONCE);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(account.data[KEY..], xmss_identity(&key_bytes, 6));
    // Leaf 3 was skipped and is gone for good.
    let (result, after, _) = advance(3, &account, &nonce);
    assert_eq!(result, LEAF_USED);
    assert_eq!(after, account);
    // Leaf 6 is the lowest open leaf.
    let (result, account, _) = advance(6, &account, &nonce);
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(account.data[KEY..], xmss_identity(&key_bytes, 7));
}

#[test]
fn tampered_signature_fields_are_rejected_and_leave_the_account_unchanged() {
    let directory = tempfile::tempdir().unwrap();
    let mut signer = xmss::SigningKey::create(directory.path().join("signer.key")).unwrap();
    let public_key = signer.verifying_key().to_bytes();
    let identity = xmss_identity(&public_key, 0);
    let mollusk = mollusk();
    let (vector, _) = find_vector_pda(&XMSS, &identity);
    let rent = rent();
    // Leaf 0 is abandoned, so the counter is 1 and the signature is leaf 1.
    signer.sign(&[0; 32]).unwrap();
    let stored = xmss_identity(&public_key, 1);
    let account = build_vector_account(NONCE, &XMSS, &identity, rent, &stored);
    let next = xmss_identity(&public_key, 2);
    let prepared = unsigned(&XMSS, &identity, &next, NONCE, &[]);
    let message = prepared.message;
    let signature = signer.sign(&signed_hash(&message)).unwrap().to_bytes();
    assert_eq!(signature[..4], 1u32.to_be_bytes());

    // The leaf is a big-endian u32 first, then the 21-byte salt, then the
    // chains, then the authentication path.
    for (offset, error) in [
        // Leaf 1 -> 0: below the counter.
        (3, XmssError::LeafUsed.into()),
        // Leaf 1 -> 3: above the counter, but not the leaf that signed.
        (3 + 0x100, ProgramError::MissingRequiredSignature),
        // Leaf 1 -> 2^24 + 1 and 257: out of the tree.
        (0, ProgramError::MissingRequiredSignature),
        (2, ProgramError::MissingRequiredSignature),
        // The salt.
        (4, ProgramError::MissingRequiredSignature),
        (24, ProgramError::MissingRequiredSignature),
        // The first and the last byte of the authentication path.
        (
            xmss::SIGNATURE_LEN - 8 * 23,
            ProgramError::MissingRequiredSignature,
        ),
        (
            xmss::SIGNATURE_LEN - 1,
            ProgramError::MissingRequiredSignature,
        ),
    ] {
        let mut tampered = signature;
        match offset {
            // Leaf 1 -> 3 by changing its low byte.
            0x103 => tampered[3] ^= 2,
            _ => tampered[offset] ^= 1,
        }
        let advance = prepared.clone().finish(&[tampered]).unwrap();
        process_transaction(
            &mollusk,
            &advance,
            &[(vector, account.clone())],
            &[
                Check::err(error),
                Check::account(&vector).data(&account.data).build(),
            ],
        );
    }
}

/// A `next_key` or signature of the wrong length is refused: the next key
/// is as long as the identity, so a byte more or less of either leaves a
/// signature of the wrong length.
#[test]
fn wrong_length_next_key_or_signature_is_invalid_instruction_data() {
    let directory = tempfile::tempdir().unwrap();
    let mut signer = xmss::SigningKey::create(directory.path().join("signer.key")).unwrap();
    let public_key = signer.verifying_key().to_bytes();
    let identity = xmss_identity(&public_key, 0);
    let mollusk = mollusk();
    let (vector, _) = find_vector_pda(&XMSS, &identity);
    let account = build_vector_account(NONCE, &XMSS, &identity, rent(), &identity);
    let next = xmss_identity(&public_key, 1);
    let prepared = unsigned(&XMSS, &identity, &next, NONCE, &[]);
    let message = prepared.message;
    let signature = signer.sign(&signed_hash(&message)).unwrap();
    let advance = prepared.clone().finish(&[signature.as_bytes()]).unwrap();
    // A `Verify` is `[1, next_key, signature]`.
    let key_end = 1 + next.len();
    for edit in 0..4 {
        let mut invalid = advance[0].clone();
        match edit {
            0 => drop(invalid.data.remove(key_end - 1)),
            1 => invalid.data.insert(key_end, 0),
            2 => drop(invalid.data.pop()),
            _ => invalid.data.push(0),
        }
        process_transaction(
            &mollusk,
            [&invalid, &advance[1]],
            &[(vector, account.clone())],
            &[
                Check::err(ProgramError::InvalidInstructionData),
                Check::account(&vector).data(&account.data).build(),
            ],
        );
    }
}

/// Without a next identity the leaf counter would not move, and the leaf
/// would sign again: the verifier refuses a `Verify` that carries none,
/// though the signature over that message is the key's.
#[test]
fn a_verify_without_a_next_key_is_refused() {
    let mut state = 9;
    let key = hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let identity = xmss_identity(&key.verifying_key().to_bytes(), 0);
    let (vector, _) = find_vector_pda(&XMSS, &identity);
    let account = build_vector_account(NONCE, &XMSS, &identity, rent(), &identity);
    let prepared = unsigned(&XMSS, &identity, &[], NONCE, &[]);
    let message = prepared.message;
    let signature = key
        .sign_at(0, &signed_hash(&message), fill(&mut state))
        .unwrap();
    let advance = prepared.clone().finish(&[signature.as_bytes()]).unwrap();
    assert_eq!(advance[0].data[0], 0);
    process_transaction(
        &mollusk(),
        &advance,
        &[(vector, account.clone())],
        &[
            Check::err(ProgramError::InvalidInstructionData),
            Check::account(&vector).data(&account.data).build(),
        ],
    );
}

/// `Initialize` stores a key as given. One of another length gets an
/// account, which its verifier cannot read: it never signs.
#[test]
fn an_account_of_a_key_of_another_length_never_signs() {
    for length in [44, 46] {
        let identity = vec![0; length];
        let (vector, _) = find_vector_pda(&XMSS, &identity);
        let account = build_vector_account(NONCE, &XMSS, &identity, rent(), &identity);
        let advance = unsigned(&XMSS, &identity, &vec![0; length], NONCE, &[])
            .finish(&[[0; xmss::SIGNATURE_LEN]])
            .unwrap();
        process_transaction(
            &mollusk(),
            &advance,
            &[(vector, account.clone())],
            &[
                Check::err(ProgramError::InvalidAccountData),
                Check::account(&vector).data(&account.data).build(),
            ],
        );
    }
}

#[test]
fn a_leaf_signs_once_and_the_last_leaf_must_rotate() {
    let mut state = 2;
    let key = xmss::hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let next = xmss::hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let key_bytes = key.verifying_key().to_bytes();
    let next_bytes = next.verifying_key().to_bytes();
    let identity = xmss_identity(&key_bytes, 0);
    let (vector, _) = find_vector_pda(&XMSS, &identity);
    let mollusk = mollusk();
    let rent = mollusk.sysvars.rent.minimum_balance(account_len(&identity));
    // The account, with `key` at `next_leaf`.
    let account = |next_leaf| {
        let stored = xmss_identity(&key_bytes, next_leaf);
        [(
            vector,
            build_vector_account(NONCE, &XMSS, &identity, rent, &stored),
        )]
    };
    // The account at `next_leaf`; `leaf` signs, naming `next` as what it
    // holds after.
    let mut send = |next_leaf, leaf, next: [u8; 45]| {
        let prepared = unsigned(&XMSS, &identity, &next, NONCE, &[]);
        let message = prepared.message;
        let signature = key
            .sign_at(leaf, &signed_hash(&message), fill(&mut state))
            .unwrap();
        let advance = prepared.clone().finish(&[signature.as_bytes()]).unwrap();
        let result = process_transaction(&mollusk, &advance, &account(next_leaf), &[]);
        (
            result.program_result,
            result.resulting_accounts[0].1.data.clone(),
            message,
        )
    };
    let refused = |error: ProgramError| TransactionProgramResult::Failure(0, error);

    // A leaf below the counter has signed already, whatever the nonce says.
    let (result, data, _) = send(5, 4, xmss_identity(&key_bytes, 5));
    assert_eq!(result, refused(XmssError::LeafUsed.into()));
    assert_eq!(data, account(5)[0].1.data);
    // Keeping the key moves the counter past the leaf, and nowhere else.
    for next_leaf in [5, 7] {
        let (result, ..) = send(5, 5, xmss_identity(&key_bytes, next_leaf));
        assert_eq!(result, refused(ProgramError::InvalidInstructionData));
    }
    let (result, data, message) = send(5, 5, xmss_identity(&key_bytes, 6));
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(
        data,
        expected_advanced_data(message, &XMSS, &identity, &xmss_identity(&key_bytes, 6))
    );

    // After the last leaf the key cannot sign again: it must be replaced.
    let last = xmss::LEAVES - 1;
    let (result, ..) = send(last, last, xmss_identity(&key_bytes, last + 1));
    assert_eq!(result, refused(XmssError::TreeExhausted.into()));
    // Another key starts at its leaf 0.
    let (result, ..) = send(last, last, xmss_identity(&next_bytes, 1));
    assert_eq!(result, refused(ProgramError::InvalidInstructionData));
    let (result, data, message) = send(last, last, xmss_identity(&next_bytes, 0));
    assert_eq!(result, TransactionProgramResult::Success);
    assert_eq!(
        data,
        expected_advanced_data(message, &XMSS, &identity, &xmss_identity(&next_bytes, 0))
    );
}

/// What a client runs: the SDK's signer, through `execute`. The second leaf
/// signs at the nonce the first leaves, before the first has landed.
#[test]
fn the_sdk_signers_spend_one_after_the_other() {
    let mollusk = mollusk();
    let mut state = 7;
    let key = hazmat::SecretKey::generate(fill(&mut state)).unwrap();
    let public = key.verifying_key().to_bytes();
    let mut randomness = [1, 2];
    let [one, two] = &mut randomness;
    let mut first = signer(&public, &xmss_identity(&public, 1), |digest| {
        Ok(key.sign_at(0, digest, fill(one))?.to_bytes())
    });
    let mut second = signer(&public, &xmss_identity(&public, 2), |digest| {
        Ok(key.sign_at(1, digest, fill(two))?.to_bytes())
    });
    let vector = first.address();
    let (receiver, payer) = (Address::new_unique(), Address::new_unique());
    let withdraw = [create_withdraw_instruction(&vector, &receiver, 1_000_000)];
    let run = |signer: &mut VectorSigner, nonce| {
        execute(
            &mut [signer.at(nonce)],
            &payer,
            &withdraw,
            &Options::default(),
        )
        .unwrap()
    };
    let one = run(&mut first, NONCE);
    let two = run(&mut second, one.next_nonce);

    let account = build_vector_account(
        NONCE,
        &XMSS,
        &xmss_identity(&public, 0),
        rent() + 5_000_000,
        &xmss_identity(&public, 0),
    );
    let mut accounts = vec![
        (vector, account),
        (receiver, Account::new(1_000_000, 0, &Address::default())),
    ];
    for (executed, holds) in [
        (one, &xmss_identity(&public, 1)),
        (two, &xmss_identity(&public, 2)),
    ] {
        let expected = expected_advanced_data(
            executed.next_nonce,
            &XMSS,
            &xmss_identity(&public, 0),
            holds,
        );
        accounts = process_transaction(
            &mollusk,
            &executed.instructions,
            &accounts,
            &[
                Check::success(),
                Check::account(&vector).data(&expected).build(),
            ],
        )
        .resulting_accounts;
    }
    assert_eq!(accounts[1].1.lamports, 3_000_000);
}
