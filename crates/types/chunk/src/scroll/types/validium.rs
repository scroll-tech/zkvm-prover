//! The validium rewrite rules: which L1 messages carry an encrypted deposit, and how the block
//! holds them. l2geth (`core/validium/decrypt.go`) applies the same rules, and both run the same
//! test vectors.
#![allow(non_snake_case)]

use super::{finalizeDepositERC20Call, finalizeDepositERC20EncryptedCall, relayMessageCall};
use alloy_primitives::{Address, Bytes, U256, address, uint};
use alloy_sol_types::SolCall;
use sbv_primitives::types::consensus::TxL1Message;

pub use ecies::SecretKey;

/// The L2 alias of the L1 messenger. Only the messenger can queue a message with this sender.
/// Compiled in, never read from the witness. l2geth holds the same constant.
pub const MESSENGER_ALIAS: Address = address!("0x7885BcBd5CeCEf1336b5300fb5186A12DDD8c478");

/// Ciphertext layout: 0x04 ‖ X ‖ Y ‖ nonce(16) ‖ tag(16) ‖ encrypted address(20).
const CIPHERTEXT_LENGTH: usize = 1 + 32 + 32 + 16 + 16 + 20;

/// The secp256k1 field prime.
const FIELD_PRIME: U256 =
    uint!(0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f_U256);

/// Why a message stays unchanged, in rule order. l2geth reports the same codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    NotMessenger,
    NotRelay,
    NotEncrypted,
    BadCiphertext,
    DecryptFailed,
}

impl Reason {
    pub fn code(self) -> &'static str {
        match self {
            Reason::NotMessenger => "NOT_MESSENGER",
            Reason::NotRelay => "NOT_RELAY",
            Reason::NotEncrypted => "NOT_ENCRYPTED",
            Reason::BadCiphertext => "BAD_CIPHERTEXT",
            Reason::DecryptFailed => "DECRYPT_FAILED",
        }
    }
}

/// The result of the rewrite rules for one L1 message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rewrite {
    /// The block must hold this message: the original with the plaintext recipient.
    Rewritten(TxL1Message),
    /// The block must hold the message as queued, byte for byte.
    Unchanged(Reason),
}

/// Applies the rewrite rules to an L1 message under one key.
pub fn rewrite(tx: &TxL1Message, secret_key: &SecretKey) -> Rewrite {
    match rewrite_data(tx, secret_key) {
        Ok(input) => Rewrite::Rewritten(TxL1Message {
            input,
            ..tx.clone()
        }),
        Err(reason) => Rewrite::Unchanged(reason),
    }
}

fn rewrite_data(tx: &TxL1Message, secret_key: &SecretKey) -> Result<Bytes, Reason> {
    // Rule 1.
    if tx.sender != MESSENGER_ALIAS {
        return Err(Reason::NotMessenger);
    }

    // Rule 2. The messenger always encodes relayMessage canonically.
    let mut relay =
        relayMessageCall::abi_decode(tx.input.as_ref()).map_err(|_| Reason::NotRelay)?;

    // Rule 3. The inner call must also encode back to the same bytes.
    let deposit = finalizeDepositERC20EncryptedCall::abi_decode(relay.message.as_ref())
        .map_err(|_| Reason::NotEncrypted)?;
    if deposit.abi_encode() != relay.message.as_ref() {
        return Err(Reason::NotEncrypted);
    }

    // Rule 4.
    if !well_formed_ciphertext(deposit.to.as_ref()) {
        return Err(Reason::BadCiphertext);
    }

    // Rule 5. Rule 4 fixed the length, so the plaintext is always 20 bytes.
    let plaintext = secret_key
        .try_decrypt(deposit.to.as_ref())
        .map_err(|_| Reason::DecryptFailed)?;
    let to = Address::try_from(plaintext.as_slice()).map_err(|_| Reason::DecryptFailed)?;

    let finalizeDepositERC20EncryptedCall {
        token,
        l2Token,
        from,
        amount,
        l2Data,
        ..
    } = deposit;
    relay.message = Bytes::from(
        finalizeDepositERC20Call {
            token,
            l2Token,
            from,
            to,
            amount,
            l2Data,
        }
        .abi_encode(),
    );
    Ok(Bytes::from(relay.abi_encode()))
}

/// Checks rule 4 itself, so that no library decides how to read the point.
fn well_formed_ciphertext(c: &[u8]) -> bool {
    if c.len() != CIPHERTEXT_LENGTH || c[0] != 0x04 {
        return false;
    }
    let x = U256::from_be_slice(&c[1..33]);
    let y = U256::from_be_slice(&c[33..65]);
    if x >= FIELD_PRIME || y >= FIELD_PRIME {
        return false;
    }
    // y² = x³ + 7 (mod p)
    let lhs = y.mul_mod(y, FIELD_PRIME);
    let rhs = x
        .mul_mod(x, FIELD_PRIME)
        .mul_mod(x, FIELD_PRIME)
        .add_mod(U256::from(7), FIELD_PRIME);
    lhs == rhs
}
