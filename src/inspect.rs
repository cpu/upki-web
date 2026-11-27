//! A close look at one filter file, once the page has downloaded all of it.

use std::collections::BTreeMap;

use clubcard_crlite::CRLiteClubcard;
use serde::Serialize;

use crate::Error;
use crate::head::{COVERAGE_ENTRY_LEN, ISSUER_ENTRY_LEN, VERSION, encoded_serials};
use crate::issuers::IssuerNames;
use crate::manifest::ManifestFile;
use crate::types::Id32;

/// What a filter file contains and how its bytes are spent.
#[derive(Debug, Serialize)]
pub(crate) struct Inspection {
    version: u8,
    size: usize,
    sha256: Id32,
    /// Whether the digest and size match the manifest's.
    hash_ok: bool,
    size_ok: bool,
    /// The file's top-level sections in file order. Their sizes sum to `size`.
    sections: [Section; 5],
    logs: usize,
    issuers: usize,
    /// The number of 64-bit words in each column of the approximate filter. Columns shorten
    /// from left to right because fewer and fewer issuers need them.
    approximate_columns: Vec<usize>,
    exact_words: usize,
    /// Serials stored verbatim because the filter could not encode them.
    exceptions: usize,
    /// How many issuers use each approximate filter rank, as `[rank, issuers]`.
    ranks: Vec<(usize, usize)>,
    /// Every issuer in the filter, largest first.
    issuer_blocks: Vec<IssuerBlock>,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct Section {
    name: &'static str,
    bytes: usize,
}

/// The filter's parameters for one issuer.
#[derive(Debug, Serialize)]
struct IssuerBlock {
    /// SHA-256 of the issuer's `SubjectPublicKeyInfo`.
    issuer: Id32,
    /// The subject of the issuer's certificate, where that is known.
    subject: Option<String>,
    /// How many columns of the approximate filter this issuer reads.
    rank: usize,
    /// Whether the filter encodes this issuer's serials that are *not* revoked.
    inverted: bool,
    exceptions: usize,
    /// Filter bits attributable to this issuer.
    bits: usize,
    /// An estimate of how many of the issuer's serials the filter encodes.
    encoded_serials: u64,
}

pub(crate) fn inspect(
    bytes: &[u8],
    expected: Option<&ManifestFile>,
    names: Option<&IssuerNames>,
) -> Result<Inspection, Error> {
    let clubcard = CRLiteClubcard::from_bytes(bytes)
        .map_err(|e| format!("not a readable clubcard filter: {e}"))?;
    let filter = clubcard.as_ref();
    let sha256 = Id32::sha256(bytes);

    let logs = clubcard.universe().iter().count();
    let exception_bytes = filter
        .index
        .values()
        .flat_map(|entry| &entry.exceptions)
        .map(|serial| 1 + serial.len())
        .sum::<usize>();
    let column_bytes = filter
        .approx_filter
        .iter()
        .map(|column| 4 + 8 * column.len())
        .sum::<usize>();
    let sections = [
        ("header", 2),
        ("coverage", 2 + COVERAGE_ENTRY_LEN * logs),
        (
            "issuer index",
            4 + ISSUER_ENTRY_LEN * filter.index.len() + exception_bytes,
        ),
        ("approximate filter", 1 + column_bytes),
        ("exact filter", 4 + 8 * filter.exact_filter.len()),
    ]
    .map(|(name, bytes)| Section { name, bytes });

    let mut issuer_blocks = filter
        .index
        .iter()
        .map(|(issuer, entry)| {
            let issuer = Id32(
                issuer
                    .as_slice()
                    .try_into()
                    .map_err(|_| "the filter has an issuer ID that is not 32 bytes")?,
            );
            Ok(IssuerBlock {
                issuer,
                subject: names
                    .and_then(|names| names.subject(&issuer))
                    .map(str::to_string),
                rank: entry.approx_filter_rank,
                inverted: entry.inverted,
                exceptions: entry.exceptions.len(),
                bits: entry.approx_filter_m * entry.approx_filter_rank + entry.exact_filter_m,
                encoded_serials: encoded_serials(entry.approx_filter_m),
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    issuer_blocks.sort_by(|a, b| b.bits.cmp(&a.bits).then(a.issuer.cmp(&b.issuer)));

    let mut ranks = BTreeMap::<usize, usize>::new();
    for block in &issuer_blocks {
        *ranks.entry(block.rank).or_default() += 1;
    }

    Ok(Inspection {
        version: VERSION,
        size: bytes.len(),
        sha256,
        hash_ok: expected.is_none_or(|file| file.hash == sha256),
        size_ok: expected.is_none_or(|file| usize::try_from(file.size) == Ok(bytes.len())),
        sections,
        logs,
        issuers: issuer_blocks.len(),
        approximate_columns: filter.approx_filter.iter().map(Vec::len).collect(),
        exact_words: filter.exact_filter.len(),
        exceptions: issuer_blocks.iter().map(|block| block.exceptions).sum(),
        ranks: ranks.into_iter().collect(),
        issuer_blocks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::tests::{ISSUER, filter};
    use crate::manifest::tests::manifest;

    #[test]
    fn describes_a_real_filter() {
        let revoked = (0..50).collect::<Vec<u8>>();
        let bytes = filter(&revoked, 1000);
        let inspection = inspect(&bytes, None, None).unwrap();

        assert_eq!(inspection.version, 4);
        assert_eq!(inspection.size, bytes.len());
        assert!(inspection.hash_ok && inspection.size_ok);
        assert_eq!(inspection.logs, 1);
        assert_eq!(inspection.issuers, 1);

        // The sections account for every byte of the file.
        let accounted = inspection
            .sections
            .iter()
            .map(|section| section.bytes)
            .sum::<usize>();
        assert_eq!(accounted, bytes.len());
        assert_eq!(
            inspection.sections[..2],
            [
                Section {
                    name: "header",
                    bytes: 2
                },
                Section {
                    name: "coverage",
                    bytes: 50
                }
            ]
        );

        let block = &inspection.issuer_blocks[0];
        assert_eq!(block.issuer, ISSUER);
        assert_eq!(block.encoded_serials, 50);
        assert!(!block.inverted);
        // 50 of 256 revoked: about one in four, so two approximate filter columns.
        assert_eq!(block.rank, 2);
        assert_eq!(inspection.approximate_columns.len(), 2);
        assert_eq!(inspection.ranks, [(2, 1)]);
        // 51 rows in each of those columns, and the exact filter's rows besides.
        assert!(block.bits > 51 * 2);
    }

    #[test]
    fn compares_the_file_with_its_manifest_entry() {
        let bytes = filter(&[1], 1000);
        let digest = hex::encode(Id32::sha256(&bytes).0);
        let entry = |size: usize, hash: &str| {
            let json = format!(
                r#"{{"generated_at": 0, "files": [{{"filename": "a.filter", "size": {size}, "hash": "{hash}"}}]}}"#
            );
            crate::manifest::Manifest::parse(json.as_bytes())
                .unwrap()
                .files
                .remove(0)
        };

        let matching = inspect(&bytes, Some(&entry(bytes.len(), &digest)), None).unwrap();
        assert!(matching.hash_ok && matching.size_ok);

        let wrong_size = inspect(&bytes, Some(&entry(bytes.len() + 1, &digest)), None).unwrap();
        assert!(wrong_size.hash_ok && !wrong_size.size_ok);

        // The helper manifest uses an all-zero hash.
        let other = manifest(0, &[("a.filter", bytes.len() as u64)]);
        let wrong_hash = inspect(&bytes, Some(&other.files[0]), None).unwrap();
        assert!(!wrong_hash.hash_ok && wrong_hash.size_ok);
    }

    #[test]
    fn rejects_files_that_are_not_filters() {
        assert!(inspect(b"", None, None).is_err());
        assert!(inspect(b"not a filter", None, None).is_err());
    }
}
