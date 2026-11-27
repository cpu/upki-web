use core::fmt;

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use serde::{Deserialize, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::Error;

/// The largest integer a JavaScript number holds exactly.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// A point in time in milliseconds since the Unix epoch, the unit SCTs and filter coverage use.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Ord, PartialEq, PartialOrd)]
#[serde(transparent)]
pub(crate) struct Ms(pub(crate) u64);

impl Ms {
    /// The signed distance from `earlier` to `self`, in milliseconds.
    pub(crate) fn since(self, earlier: Self) -> i64 {
        let distance = i128::from(self.0) - i128::from(earlier.0);
        distance.clamp(i64::MIN.into(), i64::MAX.into()) as i64
    }
}

impl Serialize for Ms {
    /// Coverage bounds can be any `u64`, and the page holds numbers as doubles. Clamp to what
    /// a double represents exactly rather than let the page round silently.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(self.0.min(MAX_SAFE_INTEGER))
    }
}

/// A 32-byte identifier, written as hex: a CT log ID, an issuer SPKI hash, or a file digest.
#[derive(Clone, Copy, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub(crate) struct Id32(#[serde(with = "hex::serde")] pub(crate) [u8; 32]);

impl Id32 {
    pub(crate) fn sha256(data: &[u8]) -> Self {
        Self(Sha256::digest(data).into())
    }

    pub(crate) fn from_base64(encoded: &str) -> Result<Self, Error> {
        let bytes = BASE64_STANDARD
            .decode(encoded)
            .map_err(|e| format!("invalid base64 identifier {encoded:?}: {e}"))?;
        match <[u8; 32]>::try_from(bytes) {
            Ok(id) => Ok(Self(id)),
            Err(bytes) => Err(format!(
                "identifier {encoded:?} is {} bytes, expected 32",
                bytes.len()
            )
            .into()),
        }
    }
}

impl fmt::Debug for Id32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn since_is_signed() {
        assert_eq!(Ms(10).since(Ms(4)), 6);
        assert_eq!(Ms(4).since(Ms(10)), -6);
        assert_eq!(Ms(u64::MAX).since(Ms(0)), i64::MAX);
        assert_eq!(Ms(0).since(Ms(u64::MAX)), i64::MIN);
    }

    #[test]
    fn out_of_range_timestamps_are_clamped() {
        assert_eq!(serde_json::to_string(&Ms(1234)).unwrap(), "1234");
        assert_eq!(
            serde_json::to_string(&Ms(u64::MAX)).unwrap(),
            "9007199254740991"
        );
    }

    #[test]
    fn ids_round_trip_as_hex() {
        let id = Id32([0xab; 32]);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{}\"", "ab".repeat(32)));
        assert_eq!(serde_json::from_str::<Id32>(&json).unwrap(), id);
        assert!(serde_json::from_str::<Id32>("\"abcd\"").is_err());
    }

    #[test]
    fn ids_decode_from_base64() {
        let encoded = BASE64_STANDARD.encode([7u8; 32]);
        assert_eq!(Id32::from_base64(&encoded).unwrap(), Id32([7; 32]));
        assert!(Id32::from_base64("AAAA").is_err());
        assert!(Id32::from_base64("not base64").is_err());
    }
}
