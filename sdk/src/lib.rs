//! The SDK of the XMSS verifier for Vector accounts.
//!
//! A key signs once per leaf of its tree, so every advance moves the lowest
//! leaf that may sign. The identity is the SHA-256 of the key and that leaf.
//! A signature is over the SHA-256 of `"vector:" || digest`.
#![cfg_attr(not(feature = "client"), no_std)]

use pinocchio::error::ProgramError;
use solana_address::declare_id;
#[cfg(feature = "client")]
use {
    solana_nostd_sha256::hashv,
    vector_signer::{signed_hash, SignError, VectorSigner},
};

#[cfg(feature = "idl")]
codama::codama_program!(name = "vector-xmss");
declare_id!("GhbFsGz7iUPY6zNfYFsJbhvwF2gNns5Un8PNv2KRGwav");

/// Length of a public key.
pub const PUBLIC_KEY_LEN: usize = 41;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 1_037;

/// The program's own errors, as `ProgramError::Custom(code)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "idl", derive(codama::CodamaErrors))]
#[repr(u32)]
pub enum XmssError {
    /// The signature's leaf has signed before.
    #[cfg_attr(
        feature = "idl",
        codama(error("The signature's leaf has signed before"))
    )]
    LeafUsed,
}

impl From<XmssError> for ProgramError {
    fn from(error: XmssError) -> Self {
        ProgramError::Custom(error as u32)
    }
}

/// The identity of `public_key` when `leaf` is the lowest that may sign:
/// `SHA-256(public_key || leaf)`. An account is created with leaf zero.
#[cfg(feature = "client")]
pub fn identity(public_key: &[u8; PUBLIC_KEY_LEN], leaf: u32) -> [u8; 32] {
    hashv(&[public_key, &leaf.to_le_bytes()])
}

/// The signer of the account of `public_key`, whose lowest leaf that may
/// sign is `lowest`, for everything in `vector-signer`. `sign` signs at
/// `leaf`, no lower: the digest covers the identity of the leaf after it.
///
/// `sign` signs the 32-byte digest it is given. Use a signer that records each
/// leaf as used before it returns, such as `solana_xmss`'s `SigningKey`. The
/// signature spends its leaf even if the transaction never lands: send the
/// same one again, or sign at a higher leaf, and never sign another message
/// with that leaf. Sign the last leaf only for Vector's `Migrate` to another
/// key: after it, the key never signs again.
#[cfg(feature = "client")]
pub fn signer<'a>(
    public_key: &[u8; PUBLIC_KEY_LEN],
    lowest: u32,
    leaf: u32,
    mut sign: impl FnMut(&[u8; 32]) -> Result<[u8; SIGNATURE_LEN], SignError> + 'a,
) -> VectorSigner<'a> {
    let key = *public_key;
    VectorSigner::new(
        ID,
        &identity(public_key, 0),
        PUBLIC_KEY_LEN + 4 + SIGNATURE_LEN,
        move |digest| {
            let signature = sign(&signed_hash(digest))?;
            Ok([&key[..], &lowest.to_le_bytes(), &signature[..]].concat())
        },
    )
    .with_next(identity(public_key, leaf + 1))
}

/// Check that the key the identity commits to signed `digest` at a leaf no
/// lower than the one it commits to. Vector's `Advance`, right after it,
/// checks that the digest is the transaction, and stores `next` as the
/// identity.
#[allow(dead_code)]
#[cfg_attr(
    feature = "idl",
    derive(codama::CodamaInstruction),
    codama(account(
        name = "vector",
        docs = "The vector account, which stores the identity"
    )),
    codama(account(
        name = "digest",
        docs = "The digest, as an address: no account is there",
        display(skip = always)
    )),
    codama(display(
        intent = "Verify XMSS signature",
        interpolated_intent = "Verify XMSS signature by vector ${accounts.vector}"
    ))
)]
struct Verify {
    /// The key the identity commits to.
    key: [u8; 41],
    /// The lowest leaf that may sign, u32 LE, which the identity commits to.
    lowest: [u8; 4],
    signature: [u8; 1037],
}
const _: () = assert!(size_of::<Verify>() == PUBLIC_KEY_LEN + 4 + SIGNATURE_LEN);
