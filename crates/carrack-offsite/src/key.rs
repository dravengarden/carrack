//! Text form of an offsite encryption key.

use sha2::{Digest as _, Sha256};
use std::fmt;
use thiserror::Error;
use zeroize::Zeroizing;

const PREFIX: &str = "carrack-key-";
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const CHECKSUM_DOMAIN: &[u8] = b"carrack-offsite-key/v1";
const CHECKSUM_BYTES: usize = 4;
const KEY_BYTES: usize = 32;
/// 36 bytes are 288 bits, so 58 characters with two zero padding bits.
const BODY_CHARS: usize = 58;

/// Why a key text was rejected. Never contains key material.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum KeyTextError {
    /// The text is not `carrack-key-<number>-<characters>`.
    #[error("not a carrack key: expected carrack-key-<number>-<58 characters>")]
    Format,
    /// The checksum does not match, so a character was lost or changed.
    #[error("the key has a typing or copying error: its checksum does not match")]
    Checksum,
}

/// A numbered 32-byte key that can be written down and typed again.
pub struct KeyText {
    number: u32,
    bytes: Zeroizing<[u8; KEY_BYTES]>,
}

impl fmt::Debug for KeyText {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyText")
            .field("number", &self.number)
            .finish_non_exhaustive()
    }
}

fn checksum(number: u32, bytes: &[u8; KEY_BYTES]) -> [u8; CHECKSUM_BYTES] {
    let mut hash = Sha256::new();
    hash.update(CHECKSUM_DOMAIN);
    hash.update(number.to_be_bytes());
    hash.update(bytes);
    let digest = hash.finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

impl KeyText {
    /// Numbers a key. Returns `None` for number zero.
    #[must_use]
    pub fn new(number: u32, bytes: Zeroizing<[u8; KEY_BYTES]>) -> Option<Self> {
        (number > 0).then_some(Self { number, bytes })
    }

    /// Key number, starting at 1.
    #[must_use]
    pub const fn number(&self) -> u32 {
        self.number
    }

    /// Raw key bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8; KEY_BYTES] {
        &self.bytes
    }

    /// Writes the key as `carrack-key-<number>-<characters>`.
    #[must_use]
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut data = Zeroizing::new([0_u8; KEY_BYTES + CHECKSUM_BYTES]);
        data[..KEY_BYTES].copy_from_slice(self.bytes.as_slice());
        data[KEY_BYTES..].copy_from_slice(&checksum(self.number, &self.bytes));
        let mut text = Zeroizing::new(String::with_capacity(PREFIX.len() + 11 + BODY_CHARS));
        text.push_str(PREFIX);
        text.push_str(&self.number.to_string());
        text.push('-');
        for index in 0..BODY_CHARS {
            let mut value = 0_usize;
            for bit in index * 5..index * 5 + 5 {
                let set = data
                    .get(bit / 8)
                    .is_some_and(|byte| byte >> (7 - bit % 8) & 1 == 1);
                value = value << 1 | usize::from(set);
            }
            text.push(char::from(ALPHABET[value]));
        }
        text
    }

    /// Parses a key text. Surrounding whitespace and letter case are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`KeyTextError`] if the format or the checksum is wrong.
    pub fn parse(text: &str) -> Result<Self, KeyTextError> {
        let text = Zeroizing::new(text.trim().to_ascii_lowercase());
        let (number, body) = text
            .strip_prefix(PREFIX)
            .and_then(|rest| rest.split_once('-'))
            .ok_or(KeyTextError::Format)?;
        if number.is_empty()
            || number.starts_with('0')
            || !number.bytes().all(|byte| byte.is_ascii_digit())
            || body.len() != BODY_CHARS
        {
            return Err(KeyTextError::Format);
        }
        let number = number.parse::<u32>().map_err(|_| KeyTextError::Format)?;
        let mut data = Zeroizing::new([0_u8; KEY_BYTES + CHECKSUM_BYTES]);
        for (index, character) in body.bytes().enumerate() {
            let value = ALPHABET
                .iter()
                .position(|candidate| *candidate == character)
                .ok_or(KeyTextError::Format)?;
            for offset in 0..5 {
                if value >> (4 - offset) & 1 == 0 {
                    continue;
                }
                let bit = index * 5 + offset;
                *data.get_mut(bit / 8).ok_or(KeyTextError::Checksum)? |= 1 << (7 - bit % 8);
            }
        }
        let mut bytes = Zeroizing::new([0_u8; KEY_BYTES]);
        bytes.copy_from_slice(&data[..KEY_BYTES]);
        if checksum(number, &bytes) != data[KEY_BYTES..] {
            return Err(KeyTextError::Checksum);
        }
        Ok(Self { number, bytes })
    }
}

#[cfg(test)]
mod tests {
    use super::{KeyText, KeyTextError};
    use zeroize::Zeroizing;

    fn sample(number: u32) -> KeyText {
        let mut bytes = [0_u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::try_from(index * 7 + 3).expect("small");
        }
        KeyText::new(number, Zeroizing::new(bytes)).expect("numbered")
    }

    #[test]
    fn key_text_is_stable_and_round_trips() {
        let key = sample(12);
        let text = key.to_text();
        assert_eq!(
            text.as_str(),
            "carrack-key-12-amfbcga7eywtio2cjfifoxtfnrzxvamir6lj3jflwk44br6o2xomfnqacy"
        );
        let parsed = KeyText::parse(&format!("  {}\n", text.to_uppercase())).expect("parse");
        assert_eq!(parsed.number(), 12);
        assert_eq!(parsed.bytes(), key.bytes());
        assert!(!format!("{parsed:?}").contains("bytes"));
    }

    #[test]
    fn every_single_character_change_is_detected() {
        let text = sample(1).to_text();
        let start = "carrack-key-1-".len();
        for index in start..text.len() {
            let mut changed = text.as_bytes().to_vec();
            changed[index] = if changed[index] == b'a' { b'b' } else { b'a' };
            let changed = String::from_utf8(changed).expect("ascii");
            assert_eq!(
                KeyText::parse(&changed).err(),
                Some(KeyTextError::Checksum),
                "character {index}"
            );
        }
        let renumbered = text.replacen("key-1-", "key-2-", 1);
        assert_eq!(
            KeyText::parse(&renumbered).err(),
            Some(KeyTextError::Checksum)
        );
    }

    #[test]
    fn malformed_text_is_rejected() {
        let text = sample(1).to_text();
        for bad in [
            "",
            "carrack-key-1",
            "carrack-key-0-aaaa",
            &text[..text.len() - 1],
            &text.replacen("key-1-", "key-01-", 1),
            &text.replacen("carrack", "other", 1),
        ] {
            assert_eq!(KeyText::parse(bad).err(), Some(KeyTextError::Format));
        }
    }
}
