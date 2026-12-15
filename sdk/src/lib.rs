//! The SDK of the XMSS verifier for Vector accounts.
//!
//! A key signs once per leaf of its tree. The identity is the key and the
//! lowest leaf that may sign next, and every advance carries the one after
//! it: see [`identity`]. A signature is over the SHA-256 of
//! `"vector:" || message`.
#![cfg_attr(not(feature = "client"), no_std)]

use pinocchio::error::ProgramError;
use solana_address::declare_id;
#[cfg(feature = "client")]
use vector_signer::{signed_hash, SignError, VectorSigner};

#[cfg(feature = "idl")]
codama::codama_program!(name = "vector-xmss");
declare_id!("8g1iFffdk1rijdWT6dCTbnAdzB3FSc3bzeLAiUKcTrEp");

/// Length of a public key.
pub const PUBLIC_KEY_LEN: usize = 41;

/// Length of the identity: the key, then the lowest leaf that may sign next.
pub const IDENTITY_LEN: usize = PUBLIC_KEY_LEN + 4;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 1_037;

/// What an account stores: `public_key`, and `next_leaf`, the lowest leaf of
/// it that may sign next. An advance signed with leaf `n` carries the same
/// key with `n + 1`, or another key with 0. An account is created with its
/// first key at leaf 0.
pub fn identity(public_key: &[u8; PUBLIC_KEY_LEN], next_leaf: u32) -> [u8; IDENTITY_LEN] {
    let mut identity = [0; IDENTITY_LEN];
    identity[..PUBLIC_KEY_LEN].copy_from_slice(public_key);
    identity[PUBLIC_KEY_LEN..].copy_from_slice(&next_leaf.to_le_bytes());
    identity
}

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
    /// The tree's last leaf signed, and the key was not replaced.
    #[cfg_attr(
        feature = "idl",
        codama(error("The tree's last leaf signed, and the key was not replaced"))
    )]
    TreeExhausted,
}

impl From<XmssError> for ProgramError {
    fn from(error: XmssError) -> Self {
        ProgramError::Custom(error as u32)
    }
}

/// The signer of the account whose first public key was `first_key`, for
/// everything in `vector-signer`. `next` is the [`identity`] of what signs
/// after this: the same key with the leaf after the one `sign` uses, or
/// another key with 0.
///
/// `sign` signs the 32-byte digest it is given. Use a signer that records each
/// leaf as used before it returns, such as `solana_xmss`'s `SigningKey`,
/// brought up to the account's leaf first. The signature spends its leaf even
/// if the transaction never lands: send the same one again, and never sign
/// another message with that leaf.
#[cfg(feature = "client")]
pub fn signer<'a>(
    first_key: &[u8; PUBLIC_KEY_LEN],
    next: &[u8; IDENTITY_LEN],
    mut sign: impl FnMut(&[u8; 32]) -> Result<[u8; SIGNATURE_LEN], SignError> + 'a,
) -> VectorSigner<'a> {
    VectorSigner::new(ID, &identity(first_key, 0), move |message| {
        Ok(sign(&signed_hash(message))?.to_vec())
    })
    .with_next_key(next)
}

/// The instruction, as the IDL has it: `vector_signer::execute` builds it.
#[allow(dead_code)]
#[cfg_attr(feature = "idl", derive(codama::CodamaInstructions))]
#[repr(u8)]
enum Instruction {
    /// Check that the account's key signed `message`. Vector's `Advance`, later
    /// in the transaction, checks that the message is that transaction.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "vector", docs = "The vector account, which stores the key")),
        codama(account(
            name = "message",
            docs = "The message, as an address: no account is there",
            display(skip = always)
        )),
        codama(display(
            intent = "Verify XMSS signature",
            interpolated_intent = "Verify XMSS signature by vector ${accounts.vector}"
        ))
    )]
    Verify {
        /// What signs after this, which the account stores.
        #[cfg_attr(feature = "idl", codama(display(skip = always)))]
        next_key: [u8; 45],
        #[cfg_attr(feature = "idl", codama(display(skip = always)))]
        signature: [u8; 1037],
    } = 1,
}
const _: () = assert!(size_of::<Instruction>() == 1 + IDENTITY_LEN + SIGNATURE_LEN);
