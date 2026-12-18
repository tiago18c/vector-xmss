//! The SDK of the XMSS verifier for Vector accounts.
//!
//! A key signs once per leaf of its tree, so every advance moves the lowest
//! leaf that may sign. The identity is that leaf, its state, then the key,
//! and the next state is the next leaf. A signature is over the SHA-256 of
//! `"vector:" || digest`.
#![cfg_attr(not(feature = "client"), no_std)]

use pinocchio::error::ProgramError;
use solana_address::declare_id;
#[cfg(feature = "client")]
use {
    solana_address::Address,
    vector_signer::{signed_hash, SignError},
};

#[cfg(feature = "idl")]
codama::codama_program!(name = "vector-xmss");
declare_id!("GhbFsGz7iUPY6zNfYFsJbhvwF2gNns5Un8PNv2KRGwav");

/// Length of a public key.
pub const PUBLIC_KEY_LEN: usize = 41;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 1_037;

/// The length of the state: the leaf at the start of the identity.
pub const STATE_LEN: u16 = 4;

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
    LeafUsed = 0x100,
}

impl From<XmssError> for ProgramError {
    fn from(error: XmssError) -> Self {
        ProgramError::Custom(error as u32)
    }
}

/// The identity of `public_key` when `leaf` is the lowest that may sign:
/// `leaf (u32 LE) || public_key`. An account is created with leaf zero.
pub fn identity(public_key: &[u8; PUBLIC_KEY_LEN], leaf: u32) -> [u8; 4 + PUBLIC_KEY_LEN] {
    let mut identity = [0; 4 + PUBLIC_KEY_LEN];
    identity[..4].copy_from_slice(&leaf.to_le_bytes());
    identity[4..].copy_from_slice(public_key);
    identity
}

/// The key and the lowest leaf that may sign of an account's identity
/// (`VectorAccount::identity`): the inverse of [`identity`].
pub fn parse_identity(identity: &[u8]) -> Option<([u8; PUBLIC_KEY_LEN], u32)> {
    let (leaf, public_key) = identity.split_first_chunk::<4>()?;
    Some((public_key.try_into().ok()?, u32::from_le_bytes(*leaf)))
}

/// An XMSS public key, for everything in `vector-signer`. Each signature
/// names its leaf, no lower than the account's lowest:
/// `account.at(nonce, Leaf(leaf))`. The update moves the lowest to the leaf
/// after it.
///
/// Its private key signs the 32-byte message at that leaf. Use a signer that
/// records each leaf as used before it returns, such as `solana_xmss`'s
/// `SigningKey`. The signature spends its leaf even if the transaction never
/// lands: send the same one again, or sign at a higher leaf, and never sign
/// another message with that leaf. Sign the last leaf only for Vector's
/// `Migrate` to another key: after it, the key never signs again.
#[cfg(feature = "client")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xmss {
    public_key: [u8; PUBLIC_KEY_LEN],
}

#[cfg(feature = "client")]
impl Xmss {
    /// The key of `public_key`.
    pub fn new(public_key: [u8; PUBLIC_KEY_LEN]) -> Self {
        Self { public_key }
    }
}

/// The leaf that signs.
#[cfg(feature = "client")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leaf(pub u32);

#[cfg(feature = "client")]
impl vector_signer::Key for Xmss {
    type Update = Leaf;

    fn verifier(&self) -> Address {
        ID
    }

    fn identity(&self) -> Vec<u8> {
        identity(&self.public_key, 0).to_vec()
    }

    fn state_len(&self) -> u16 {
        STATE_LEN
    }

    /// A leaf past the tree's is not one: none signs.
    fn update(&self, leaf: &Leaf) -> Result<Vec<u8>, vector_signer::SignError> {
        if leaf.0 >= solana_xmss::LEAVES {
            return Err(format!("leaf {} is not one that can sign", leaf.0).into());
        }
        Ok((leaf.0 + 1).to_le_bytes().to_vec())
    }

    fn signature_len(&self) -> usize {
        SIGNATURE_LEN
    }

    fn message(&self, digest: &[u8; 32]) -> Vec<u8> {
        signed_hash(digest).to_vec()
    }

    /// One at the leaf before the update's: its verifier refuses another.
    fn encode(&self, update: &[u8], signature: Vec<u8>) -> Result<Vec<u8>, SignError> {
        let leaf = solana_xmss::Signature::ref_from_bytes(&signature)
            .map_err(|_| "not an XMSS signature")?
            .leaf();
        if update != (leaf + 1).to_le_bytes() {
            return Err("the signature is at another leaf than the approval names".into());
        }
        Ok(signature)
    }
}

/// Check that the key in the identity signed `digest` at a leaf no lower
/// than the identity's, and that `next_leaf` is the one after it. Vector's
/// `Advance`, right after it, checks that the digest is the transaction, and
/// stores `next_leaf` at the start of the identity.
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
    /// The number of updates: 1.
    update_count: u8,
    /// Where the update starts in the state: 0.
    #[cfg_attr(feature = "idl", codama(type = number(u16)))]
    offset: [u8; 2],
    /// The update's length: 4, the whole state.
    #[cfg_attr(feature = "idl", codama(type = number(u16)))]
    length: [u8; 2],
    /// The leaf after the signature's.
    #[cfg_attr(feature = "idl", codama(type = number(u32)))]
    next_leaf: [u8; 4],
    signature: [u8; 1037],
}
const _: () = assert!(size_of::<Verify>() == 1 + 2 + 2 + STATE_LEN as usize + SIGNATURE_LEN);
