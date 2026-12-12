//! The `manifest.json` a mirror publishes alongside its filter files.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::types::{Id32, Ms};

/// The longest filename the upki-revocation cache layout allows.
const MAX_FILENAME_LEN: usize = 32;

/// The files a mirror offers, in the order clients fetch them: a full filter followed by the
/// deltas built on top of it, oldest first.
#[derive(Debug, Deserialize)]
pub(crate) struct Manifest {
    /// In seconds since the Unix epoch.
    generated_at: u64,
    pub(crate) files: Vec<ManifestFile>,
}

#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct ManifestFile {
    pub(crate) filename: String,
    pub(crate) size: u64,
    /// SHA-256 of the file's contents.
    pub(crate) hash: Id32,
}

/// Whether a file stands alone or refines the files before it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FileKind {
    Full,
    Delta,
}

impl Manifest {
    pub(crate) fn parse(json: &[u8]) -> Result<Self, Error> {
        let manifest = serde_json::from_slice::<Self>(json)
            .map_err(|e| format!("manifest.json is not a upki manifest: {e}"))?;
        let mut seen = BTreeSet::new();
        for file in &manifest.files {
            validate_filename(&file.filename)?;
            if !seen.insert(&file.filename) {
                return Err(
                    format!("manifest.json lists {:?} more than once", file.filename).into(),
                );
            }
        }
        Ok(manifest)
    }

    pub(crate) fn generated_at(&self) -> Ms {
        Ms(self.generated_at.saturating_mul(1000))
    }

    /// The entry for `filename`, and its position among the entries.
    pub(crate) fn file(&self, filename: &str) -> Option<(usize, &ManifestFile)> {
        self.files
            .iter()
            .enumerate()
            .find(|(_, file)| file.filename == filename)
    }
}

impl ManifestFile {
    /// Nothing in the manifest states a file's kind, and mirrors name deltas `*.delta`, so the
    /// name is all there is to go on.
    pub(crate) fn kind(&self) -> FileKind {
        match self.filename.ends_with(".delta") {
            true => FileKind::Delta,
            false => FileKind::Full,
        }
    }
}

/// Applies the filename rules of the upki-revocation cache layout. The page fetches a file by
/// joining its name onto the mirror's URL, so a name must not be able to point anywhere else.
fn validate_filename(name: &str) -> Result<(), Error> {
    let allowed = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_');
    let valid = (1..=MAX_FILENAME_LEN).contains(&name.len())
        && name.bytes().all(allowed)
        && !matches!(name, "." | "..");
    match valid {
        true => Ok(()),
        false => Err(format!(
            "manifest.json names a file {name:?}, which is not a valid filter filename"
        )
        .into()),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use serde_json::json;

    use super::*;

    /// A manifest listing `files`, each `(filename, size)`, with all-zero hashes.
    pub(crate) fn manifest(generated_at: u64, files: &[(&str, u64)]) -> Manifest {
        let files = files
            .iter()
            .map(|(filename, size)| json!({"filename": filename, "size": size, "hash": "00".repeat(32)}))
            .collect::<Vec<_>>();
        let json = json!({"generated_at": generated_at, "files": files});
        Manifest::parse(json.to_string().as_bytes()).unwrap()
    }

    #[test]
    fn parses_a_mirror_manifest() {
        let json = format!(
            r#"{{"generated_at": 1795784136, "comment": "rustls/upki run 1", "files": [
                {{"filename": "20261017-1-default.filter", "size": 5968015, "hash": "{0}"}},
                {{"filename": "20261018-0-default.filter.delta", "size": 203205, "hash": "{0}"}}
            ]}}"#,
            "5a".repeat(32)
        );
        let manifest = Manifest::parse(json.as_bytes()).unwrap();
        assert_eq!(manifest.generated_at(), Ms(1_795_784_136_000));
        assert_eq!(manifest.files[0].kind(), FileKind::Full);
        assert_eq!(manifest.files[1].kind(), FileKind::Delta);
        assert_eq!(manifest.files[1].hash, Id32([0x5a; 32]));
        assert_eq!(
            manifest.file("20261018-0-default.filter.delta").unwrap().0,
            1
        );
        assert!(manifest.file("missing.filter").is_none());
    }

    #[test]
    fn rejects_filenames_that_could_escape_the_mirror() {
        for name in [
            "",
            ".",
            "..",
            "../manifest.json",
            "a/b.filter",
            "https:evil",
            "a b.filter",
            "caf\u{e9}.filter",
            "123456789012345678901234567890123",
        ] {
            let json = json!({
                "generated_at": 1,
                "files": [{"filename": name, "size": 1, "hash": "00".repeat(32)}],
            });
            assert!(
                Manifest::parse(json.to_string().as_bytes()).is_err(),
                "{name:?} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_duplicate_filenames() {
        let file = json!({"filename": "a.filter", "size": 1, "hash": "00".repeat(32)});
        let json = json!({"generated_at": 1, "files": [file, file]});
        assert!(Manifest::parse(json.to_string().as_bytes()).is_err());
    }

    #[test]
    fn rejects_malformed_hashes() {
        let json =
            r#"{"generated_at": 1, "files": [{"filename": "a", "size": 1, "hash": "abcd"}]}"#;
        assert!(Manifest::parse(json.as_bytes()).is_err());
    }
}
