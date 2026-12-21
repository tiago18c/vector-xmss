//! XMSS: every advance moves the lowest leaf that may sign past the leaf
//! that signed, no leaf signs twice, and a copied `Verify` uses up no leaf.

use mollusk_svm::{
    result::{types::TransactionProgramResult, Check},
    Mollusk,
};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use solana_xmss::{self as xmss, hazmat};
use vector_signer::{
    create_withdraw_instruction, execute, find_vector_pda, signed_hash, Account as Vector,
    SignError, VectorAccount,
};
use vector_testing::{
    account_len, build_vector_account, load_vector, outer_signer, process_transaction, unsigned,
    unsigned_updates, with_state_len, Scheme, NEVER_EXPIRES, NONCE,
};
use vector_xmss::{
    identity, parse_identity, Leaf, Xmss, XmssError, ID as XMSS, PUBLIC_KEY_LEN, SIGNATURE_LEN,
    STATE_LEN,
};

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

/// A key, from the stream at `seed`.
fn key(seed: &mut u64) -> (hazmat::SecretKey, [u8; PUBLIC_KEY_LEN]) {
    let key = hazmat::SecretKey::generate(fill(seed)).unwrap();
    let public = key.verifying_key().to_bytes();
    (key, public)
}

/// The data of an account created with `identity` that holds `stored`, with
/// `next_nonce`.
fn data(next_nonce: [u8; 32], identity: &[u8], stored: &[u8]) -> Vec<u8> {
    let account = build_vector_account(next_nonce, &XMSS, identity, 0, stored);
    with_state_len(account, STATE_LEN).data
}

/// The vector account of `key`, at `nonce`, with `extra` above its rent,
/// whose lowest leaf that may sign is `lowest`.
fn accounts(
    key: &[u8; PUBLIC_KEY_LEN],
    nonce: [u8; 32],
    lowest: u32,
    extra: u64,
) -> Vec<(Address, Account)> {
    let first = identity(key, 0);
    let rent = mollusk().sysvars.rent.minimum_balance(account_len(&first));
    let account = build_vector_account(nonce, &XMSS, &first, rent + extra, &identity(key, lowest));
    let account = with_state_len(account, STATE_LEN);
    vec![(find_vector_pda(&XMSS, &first).0, account)]
}

/// The advance of the account of `public`, at `nonce`, running
/// `instructions`, that `leaf` of `key` signs, and its digest.
fn advance(
    (key, public): (&hazmat::SecretKey, &[u8; PUBLIC_KEY_LEN]),
    seed: &mut u64,
    leaf: u32,
    nonce: [u8; 32],
    instructions: &[Instruction],
) -> (Vec<Instruction>, [u8; 32]) {
    let prepared = prepared(public, leaf, nonce, instructions);
    let digest = prepared.digest;
    let signature = key
        .sign_at(leaf, &signed_hash(&digest), fill(seed))
        .unwrap();
    (prepared.finish(&[signature.as_bytes()]).unwrap(), digest)
}

/// The transaction of the account of `public` at `nonce` that `leaf` is to
/// sign: its update is the leaf after it.
fn prepared(
    public: &[u8; PUBLIC_KEY_LEN],
    leaf: u32,
    nonce: [u8; 32],
    instructions: &[Instruction],
) -> vector_signer::Prepared {
    unsigned(
        &XMSS,
        &identity(public, 0),
        SIGNATURE_LEN,
        &(leaf + 1).to_le_bytes(),
        nonce,
        instructions,
    )
}

const LEAF_USED: TransactionProgramResult =
    TransactionProgramResult::Failure(0, ProgramError::Custom(XmssError::LeafUsed as u32));

/// The identity of the vector account in `accounts`.
fn stored(accounts: &[(Address, Account)]) -> &[u8] {
    VectorAccount::identity(&accounts[0].1.data).unwrap()
}

/// The scenarios every scheme shares, with the first leaf of a key.
fn scheme() -> Scheme<'static, Xmss, impl FnMut(&[u8]) -> Result<Vec<u8>, SignError>> {
    let mut seed = 11;
    let (key, public) = key(&mut seed);
    Scheme {
        name: "xmss",
        key: Xmss::new(public),
        update: Leaf(0),
        sign: move |message: &[u8]| {
            let message = message.try_into().unwrap();
            Ok(key
                .sign_at(0, message, fill(&mut seed))?
                .to_bytes()
                .to_vec())
        },
        mollusk,
    }
}

#[test]
fn initialize() {
    scheme().initialize();
}

#[test]
fn advance_empty() {
    scheme().advance_empty();
}

/// A client generated from `idl.json` builds the `Verify` the SDK builds.
#[test]
fn the_idl_is_the_verify_the_sdk_builds() {
    scheme().verify_is_the_idls(include_str!("../../idl.json"));
}

#[test]
fn advance_round_trips_spl_mint_authority() {
    scheme().round_trip_spl();
}

#[test]
fn close_via_advance() {
    scheme().close_via_advance();
}

#[test]
fn withdraw_via_advance() {
    scheme().withdraw_via_advance();
}

#[test]
fn refusals() {
    scheme().refusals();
}

/// Someone copies the owner's signature from a transaction on its way and
/// sends its `Verify` alone first, to use up the leaf the owner signs with:
/// it writes nothing, and the owner's transaction lands after it. Then that
/// leaf never signs again.
#[test]
fn a_copied_verify_uses_up_no_leaf() {
    let mollusk = mollusk();
    let mut seed = 3;
    let (key, public) = key(&mut seed);
    let accounts = self::accounts(&public, NONCE, 0, 0);
    let (owners, digest) = advance((&key, &public), &mut seed, 0, NONCE, &[]);

    let result = process_transaction(&mollusk, &owners[..1], &accounts, &[]);
    assert_eq!(result.resulting_accounts, accounts);
    let accounts =
        process_transaction(&mollusk, &owners, &accounts, &[Check::success()]).resulting_accounts;
    assert_eq!(stored(&accounts), identity(&public, 1));

    let (again, _) = advance((&key, &public), &mut seed, 0, digest, &[]);
    assert_eq!(
        process_transaction(&mollusk, &again, &accounts, &[]).program_result,
        LEAF_USED
    );
}

/// A leaf may be skipped, but never signs after a higher one has.
#[test]
fn skipped_leaves_may_sign_but_never_a_lower_one() {
    let mollusk = mollusk();
    let mut seed = 4;
    let (key, public) = key(&mut seed);
    let mut accounts = self::accounts(&public, NONCE, 0, 0);
    let (five, nonce) = advance((&key, &public), &mut seed, 5, NONCE, &[]);
    accounts =
        process_transaction(&mollusk, &five, &accounts, &[Check::success()]).resulting_accounts;
    // Leaf 3 was skipped and is gone for good.
    let (three, _) = advance((&key, &public), &mut seed, 3, nonce, &[]);
    let result = process_transaction(&mollusk, &three, &accounts, &[]);
    assert_eq!(result.program_result, LEAF_USED);
    assert_eq!(result.resulting_accounts, accounts);
    // Leaf 6 is the lowest open leaf.
    let (six, _) = advance((&key, &public), &mut seed, 6, nonce, &[]);
    let result = process_transaction(&mollusk, &six, &accounts, &[Check::success()]);
    assert_eq!(
        parse_identity(stored(&result.resulting_accounts)),
        Some((public, 7))
    );
}

/// After the tree's last leaf, the key never signs again.
#[test]
fn after_the_last_leaf_nothing_signs() {
    let mollusk = mollusk();
    let mut seed = 2;
    let (key, public) = key(&mut seed);
    let last = xmss::LEAVES - 1;
    let accounts = self::accounts(&public, NONCE, last, 0);
    let (transaction, nonce) = advance((&key, &public), &mut seed, last, NONCE, &[]);
    let accounts = process_transaction(&mollusk, &transaction, &accounts, &[Check::success()])
        .resulting_accounts;
    assert_eq!(stored(&accounts), identity(&public, xmss::LEAVES));
    let (again, _) = advance((&key, &public), &mut seed, last, nonce, &[]);
    assert_eq!(
        process_transaction(&mollusk, &again, &accounts, &[]).program_result,
        LEAF_USED
    );

    // The SDK refuses a leaf past the tree's before anything signs.
    let approval = Vector::new(Xmss::new(public))
        .at(nonce, Leaf(xmss::LEAVES))
        .sign_with(|_| unreachable!());
    let Err(refused) = execute(&mut [approval], &outer_signer(), &[], &NEVER_EXPIRES) else {
        panic!("a leaf past the tree's signs");
    };
    assert!(
        refused.to_string().contains("not one that can sign"),
        "{refused}"
    );
}

#[test]
fn tampered_signature_fields_are_rejected_and_leave_the_accounts_unchanged() {
    let directory = tempfile::tempdir().unwrap();
    let mut signer = xmss::SigningKey::create(directory.path().join("signer.key")).unwrap();
    let public = signer.verifying_key().to_bytes();
    let mollusk = mollusk();
    // Leaf 0 is abandoned, so leaf 1 is the lowest and signs.
    signer.sign(&[0; 32]).unwrap();
    let accounts = self::accounts(&public, NONCE, 1, 0);
    let prepared = prepared(&public, 1, NONCE, &[]);
    let signature = signer
        .sign(&signed_hash(&prepared.digest))
        .unwrap()
        .to_bytes();
    assert_eq!(signature[..4], 1u32.to_be_bytes());

    // The leaf is a big-endian u32 first, then the 21-byte salt, then the
    // chains, then the authentication path.
    for (offset, error) in [
        // Leaf 1 -> 0: below the lowest.
        (3, XmssError::LeafUsed.into()),
        // Leaf 1 -> 3: above the lowest, but not the leaf that signed.
        (0x103, ProgramError::MissingRequiredSignature),
        // Leaf 1 -> 2^24 + 1 and 257: out of the tree.
        (0, ProgramError::MissingRequiredSignature),
        (2, ProgramError::MissingRequiredSignature),
        // The salt.
        (4, ProgramError::MissingRequiredSignature),
        (24, ProgramError::MissingRequiredSignature),
        // The first and the last byte of the authentication path.
        (
            SIGNATURE_LEN - 8 * 23,
            ProgramError::MissingRequiredSignature,
        ),
        (SIGNATURE_LEN - 1, ProgramError::MissingRequiredSignature),
    ] {
        let mut tampered = signature;
        match offset {
            // Leaf 1 -> 3 by changing its low byte.
            0x103 => tampered[3] ^= 2,
            _ => tampered[offset] ^= 1,
        }
        let advance = prepared.clone().finish(&[tampered]).unwrap();
        let result = process_transaction(&mollusk, &advance, &accounts, &[Check::err(error)]);
        assert_eq!(result.resulting_accounts, accounts);
    }
}

/// A signature of another key is refused, and so is an update that is not
/// the leaf after the one that signed, and data not as long as a `Verify`'s.
#[test]
fn verify_refuses_another_key_another_next_or_length() {
    let mollusk = mollusk();
    let mut seed = 5;
    let (key, public) = key(&mut seed);
    let (other, other_public) = self::key(&mut seed);
    let accounts = self::accounts(&public, NONCE, 0, 0);
    let run = |transaction: &[Instruction]| {
        process_transaction(&mollusk, transaction, &accounts, &[]).program_result
    };
    let refused = |error| TransactionProgramResult::Failure(0, error);

    let (mut another_key, _) = advance((&other, &other_public), &mut seed, 0, NONCE, &[]);
    another_key[0].accounts[0].pubkey = accounts[0].0;
    another_key[1].accounts[0].pubkey = accounts[0].0;
    assert_eq!(
        run(&another_key),
        refused(ProgramError::MissingRequiredSignature)
    );

    // Leaf 0 signs a transaction whose next leaf is 6.
    let prepared = prepared(&public, 5, NONCE, &[]);
    let signature = key
        .sign_at(0, &signed_hash(&prepared.digest), fill(&mut seed))
        .unwrap();
    assert_eq!(
        run(&prepared.finish(&[signature.as_bytes()]).unwrap()),
        refused(ProgramError::InvalidArgument)
    );

    let (transaction, _) = advance((&key, &public), &mut seed, 0, NONCE, &[]);
    for edit in 0..2 {
        let mut invalid = transaction.clone();
        match edit {
            0 => drop(invalid[0].data.pop()),
            _ => invalid[0].data.push(0),
        }
        assert_eq!(run(&invalid), refused(ProgramError::InvalidInstructionData));
    }
    assert_eq!(run(&transaction), TransactionProgramResult::Success);
}

/// The signature binds the withdrawal: to someone else, it is refused.
#[test]
fn signature_binds_withdrawal() {
    let mollusk = mollusk();
    let mut seed = 9;
    let (key, public) = key(&mut seed);
    let mut accounts = self::accounts(&public, NONCE, 0, 5_000_000);
    let vector = accounts[0].0;
    let (receiver, other) = (Address::new_unique(), Address::new_unique());
    accounts.push((receiver, Account::new(1_000_000, 0, &Address::default())));
    accounts.push((other, Account::new(1_000_000, 0, &Address::default())));
    let withdraw = create_withdraw_instruction(&vector, &receiver, 5_000_000);
    let (transaction, _) = advance((&key, &public), &mut seed, 0, NONCE, &[withdraw]);
    let mut changed = transaction.clone();
    for meta in &mut changed[2].accounts {
        if meta.pubkey == receiver {
            meta.pubkey = other;
        }
    }
    assert_eq!(
        process_transaction(&mollusk, &changed, &accounts, &[]).program_result,
        TransactionProgramResult::Failure(1, ProgramError::MissingRequiredSignature)
    );
    let result = process_transaction(&mollusk, &transaction, &accounts, &[Check::success()]);
    println!(
        "xmss advance + withdraw: {} CUs",
        result.compute_units_consumed
    );
}

/// What a client runs: the SDK's signer, through `execute`. The second leaf
/// signs at the nonce the first leaves, before the first has landed.
#[test]
fn the_sdk_signers_spend_one_after_the_other() {
    let mollusk = mollusk();
    let mut seed = 7;
    let (key, public) = key(&mut seed);
    let mut randomness = [1, 2];
    let [r1, r2] = &mut randomness;
    let account = Vector::new(Xmss::new(public));
    let mut signs = [(0, r1), (1, r2)].map(|(leaf, random)| {
        let key = &key;
        (leaf, move |message: &[u8]| {
            Ok(key
                .sign_at(leaf, message.try_into().unwrap(), fill(random))?
                .to_bytes()
                .to_vec())
        })
    });
    let vector = account.address();
    let (receiver, payer) = (Address::new_unique(), outer_signer());
    let withdraw = [create_withdraw_instruction(&vector, &receiver, 1_000_000)];
    let mut nonce = NONCE;
    let mut runs = vec![];
    for (leaf, sign) in &mut signs {
        let run = execute(
            &mut [account.at(nonce, Leaf(*leaf)).sign_with(sign)],
            &payer,
            &withdraw,
            &NEVER_EXPIRES,
        )
        .unwrap();
        nonce = run.digest;
        runs.push(run);
    }

    let mut accounts = self::accounts(&public, NONCE, 0, 5_000_000);
    accounts.push((receiver, Account::new(1_000_000, 0, &Address::default())));
    for (run, lowest) in runs.into_iter().zip(1..) {
        let expected = data(
            run.digest,
            &identity(&public, 0),
            &identity(&public, lowest),
        );
        accounts = process_transaction(
            &mollusk,
            &run.instructions,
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

/// A signature at another leaf than the approval names is refused as it
/// comes, before anything else signs: its verifier would refuse it.
#[test]
fn a_signature_at_another_leaf_is_refused_as_it_comes() {
    let mut seed = 3;
    let (key, public) = key(&mut seed);
    let approval = Vector::new(Xmss::new(public)).at(NONCE, Leaf(7));
    let signing = approval.sign_with(|message| {
        let digest: &[u8; 32] = message.try_into()?;
        Ok(key.sign_at(8, digest, fill(&mut seed))?.as_bytes().to_vec())
    });
    let Err(refused) = execute(&mut [signing], &outer_signer(), &[], &NEVER_EXPIRES) else {
        panic!("a signature at leaf 8 went in for leaf 7");
    };
    assert!(refused.to_string().contains("another leaf"), "{refused}");
}

/// `fixtures/sdk.json`: what the TypeScript package builds for the same key,
/// byte for byte. `VECTOR_WRITE_FIXTURES=1` writes it anew.
#[test]
fn the_typescript_sdk_builds_what_this_one_does() {
    vector_testing::sdk_fixture(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/sdk.json"),
        |public| Xmss::new(public.try_into().unwrap()),
        Leaf(0),
        r#"{ "leaf": 0 }"#,
        || {
            let mut seed = 11;
            let (key, public) = key(&mut seed);
            let sign = move |message: &[u8]| {
                let message = message.try_into().unwrap();
                Ok(key
                    .sign_at(0, message, fill(&mut seed))?
                    .to_bytes()
                    .to_vec())
            };
            (public.to_vec(), Box::new(sign))
        },
    );
}

/// A `Verify` may carry the next leaf in more than one update: the verifier
/// checks the state they make. Leaf 5 signs, so the lowest leaf must become 6,
/// however the updates write it.
#[test]
fn the_next_leaf_may_come_in_pieces() {
    let mollusk = mollusk();
    let mut seed = 5;
    let (key, public) = key(&mut seed);
    let accounts = self::accounts(&public, NONCE, 0, 0);
    let run = |updates: &[(u16, Vec<u8>)]| {
        let prepared = unsigned_updates(
            &XMSS,
            &identity(&public, 0),
            SIGNATURE_LEN,
            STATE_LEN,
            updates,
            NONCE,
            &[],
        );
        let signature = key
            .sign_at(5, &signed_hash(&prepared.digest), fill(&mut 9))
            .unwrap();
        let transaction = prepared.finish(&[signature.as_bytes()]).unwrap();
        process_transaction(&mollusk, &transaction, &accounts, &[])
    };

    // 6, as its low byte and then its three high ones.
    let result = run(&[(0, vec![6]), (1, vec![0, 0, 0])]);
    assert_eq!(result.program_result, TransactionProgramResult::Success);
    assert_eq!(stored(&result.resulting_accounts)[..4], 6u32.to_le_bytes());

    // Only its high bytes, which leave the leaf at 0, or nothing at all.
    let refused = TransactionProgramResult::Failure(0, ProgramError::InvalidArgument);
    assert_eq!(run(&[(1, vec![0, 0, 0])]).program_result, refused);
    assert_eq!(run(&[]).program_result, refused);
}

/// The verifier reads updates within its scheme's state, 4 bytes, whatever a
/// key signs: one across its end or past it is refused before `Advance`, and
/// the account stays.
#[test]
fn verify_refuses_updates_past_the_state() {
    let mollusk = mollusk();
    let mut seed = 5;
    let (key, public) = key(&mut seed);
    let accounts = self::accounts(&public, NONCE, 0, 0);
    for updates in [
        vec![(3, vec![0, 0])],
        vec![(4, vec![0])],
        vec![(0, vec![6, 0, 0, 0, 0])],
        vec![(0, vec![6]), (u16::MAX, vec![])],
    ] {
        // Signed as a key with a larger state would sign it.
        let prepared = unsigned_updates(
            &XMSS,
            &identity(&public, 0),
            SIGNATURE_LEN,
            u16::MAX,
            &updates,
            NONCE,
            &[],
        );
        let signature = key
            .sign_at(5, &signed_hash(&prepared.digest), fill(&mut 9))
            .unwrap();
        let transaction = prepared.finish(&[signature.as_bytes()]).unwrap();
        let result = process_transaction(&mollusk, &transaction, &accounts, &[]);
        assert_eq!(
            result.program_result,
            TransactionProgramResult::Failure(0, ProgramError::InvalidInstructionData),
            "{updates:?}"
        );
        assert_eq!(result.resulting_accounts, accounts, "{updates:?}");
    }
}
