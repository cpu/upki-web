//! The leading sections of a clubcard v4 filter file.
//!
//! A filter file opens with its coverage table (see
//! <https://c2sp.org/upki-revocation#filter-file-format>), so its first few kilobytes say which
//! CT logs and SCT timestamps it covers. The page reads that much of every file, which lets it
//! draw a whole mirror's coverage without downloading the filters.
//!
//! The per-issuer index comes next: some tens of kilobytes naming every issuer the filter has
//! data for. The page reads that far only into a file someone opens.

use crate::Error;
use crate::types::{Id32, Ms};

/// The only filter file version this page understands.
pub(crate) const VERSION: u8 = 4;

/// `version`, `reserved0`, and the coverage entry count.
const FIXED_LEN: usize = 1 + 1 + 2;
/// A log ID and its inclusive timestamp interval.
pub(crate) const COVERAGE_ENTRY_LEN: usize = 32 + 8 + 8;
/// The issuer count that opens the per-issuer index, right after the coverage table.
const ISSUER_COUNT_LEN: usize = 4;
/// The fixed part of an entry in the per-issuer index: the issuer's SPKI hash, the six block
/// parameters, and the exception count. The exceptions follow, each a length byte and a serial.
pub(crate) const ISSUER_ENTRY_LEN: usize = 32 + (4 + 1 + 4 + 4 + 4 + 1) + 2;

/// What a filter file says about itself before any filter data.
#[derive(Debug)]
pub(crate) struct Head {
    /// Sorted by log ID, with no log appearing twice.
    pub(crate) coverage: Vec<Coverage>,
    pub(crate) issuer_count: u32,
}

/// The SCT timestamps a filter covers for one CT log. Both bounds are inclusive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Coverage {
    pub(crate) log_id: Id32,
    pub(crate) low: Ms,
    pub(crate) high: Ms,
}

impl Coverage {
    pub(crate) fn contains(&self, timestamp: Ms) -> bool {
        (self.low..=self.high).contains(&timestamp)
    }
}

/// Why the first bytes of a filter file could not be read.
#[derive(Debug)]
pub(crate) enum HeadError {
    /// The bytes stop too soon. Fetch at least `needed` of them and try again.
    Short { needed: usize },
    /// The bytes are not the start of a filter file this page can read.
    Invalid(Error),
}

impl From<HeadError> for Error {
    /// For when the bytes on offer are all there are, so that asking for more is no use.
    fn from(error: HeadError) -> Self {
        match error {
            HeadError::Short { needed } => {
                format!("the file is truncated: its leading sections take {needed} bytes").into()
            }
            HeadError::Invalid(error) => error,
        }
    }
}

impl Head {
    pub(crate) fn parse(prefix: &[u8]) -> Result<Self, HeadError> {
        let Some((&[version, reserved, count_hi, count_lo], rest)) = prefix.split_first_chunk()
        else {
            return Err(HeadError::Short { needed: FIXED_LEN });
        };
        if version != VERSION {
            return Err(HeadError::Invalid(
                format!(
                    "the file is in clubcard format version {version}, and only version {VERSION} can be read"
                )
                .into(),
            ));
        }
        if reserved != 0 {
            return Err(HeadError::Invalid(
                "the reserved byte after the filter version is not zero".into(),
            ));
        }

        let coverage_len =
            usize::from(u16::from_be_bytes([count_hi, count_lo])) * COVERAGE_ENTRY_LEN;
        let short = HeadError::Short {
            needed: FIXED_LEN + coverage_len + ISSUER_COUNT_LEN,
        };
        let Some((entries, rest)) = rest.split_at_checked(coverage_len) else {
            return Err(short);
        };
        let Some((&issuer_count, _)) = rest.split_first_chunk() else {
            return Err(short);
        };

        let mut coverage = entries
            .as_chunks::<COVERAGE_ENTRY_LEN>()
            .0
            .iter()
            .map(|entry| {
                let (log_id, bounds) = entry.split_at(32);
                let (low, high) = bounds.split_at(8);
                let ms = |bound: &[u8]| Ms(u64::from_be_bytes(bound.try_into().expect("8 bytes")));
                Coverage {
                    log_id: Id32(log_id.try_into().expect("32 bytes")),
                    low: ms(low),
                    high: ms(high),
                }
            })
            .collect::<Vec<_>>();
        coverage.sort_by_key(|entry| entry.log_id);
        if let Some(pair) = coverage
            .windows(2)
            .find(|pair| pair[0].log_id == pair[1].log_id)
        {
            return Err(HeadError::Invalid(
                format!(
                    "CT log {:?} appears twice in the coverage table",
                    pair[0].log_id
                )
                .into(),
            ));
        }

        Ok(Self {
            coverage,
            issuer_count: u32::from_be_bytes(issuer_count),
        })
    }

    /// The filter's coverage of `log_id`, if it covers that log at all.
    pub(crate) fn coverage_of(&self, log_id: &Id32) -> Option<&Coverage> {
        let index = self
            .coverage
            .binary_search_by_key(log_id, |entry| entry.log_id)
            .ok()?;
        Some(&self.coverage[index])
    }

    /// The newest SCT timestamp the filter covers in any log.
    ///
    /// A filter covers each log up to the moment it was built, less that log's merge delay, so
    /// this approximates when the filter was built.
    pub(crate) fn watermark(&self) -> Option<Ms> {
        self.coverage.iter().map(|entry| entry.high).max()
    }

    /// Where the entries of the per-issuer index begin in the file.
    fn index_start(&self) -> usize {
        FIXED_LEN + self.coverage.len() * COVERAGE_ENTRY_LEN + ISSUER_COUNT_LEN
    }

    /// Where the per-issuer index ends in the file, unless some issuer has exceptions. Those
    /// are rare, and each one puts the end a little later.
    pub(crate) fn index_end(&self) -> usize {
        (self.issuer_count as usize)
            .saturating_mul(ISSUER_ENTRY_LEN)
            .saturating_add(self.index_start())
    }
}

/// What a filter file's per-issuer index says, short of the filters it points into.
#[derive(Debug, Default)]
pub(crate) struct IssuerIndex {
    /// The SPKI hashes of the issuers the filter has data for, sorted.
    pub(crate) issuers: Vec<Id32>,
    /// An estimate of how many serials the filter encodes across all issuers.
    pub(crate) encoded_serials: u64,
    /// Issuers for which the filter encodes the serials that are *not* revoked, and how many
    /// of `encoded_serials` are theirs.
    pub(crate) inverted_issuers: usize,
    pub(crate) inverted_serials: u64,
}

impl IssuerIndex {
    pub(crate) fn parse(prefix: &[u8]) -> Result<Self, HeadError> {
        let head = Head::parse(prefix)?;
        let count = head.issuer_count as usize;
        let mut offset = head.index_start();
        let mut index = Self::default();
        for position in 0..count {
            // Whatever this entry turns out to need, each entry after it needs its fixed part.
            let short = |needed: usize| HeadError::Short {
                needed: (count - position - 1)
                    .saturating_mul(ISSUER_ENTRY_LEN)
                    .saturating_add(needed),
            };
            let end = offset + ISSUER_ENTRY_LEN;
            let entry = prefix.get(offset..end).ok_or_else(|| short(end))?;
            let (issuer, parameters) = entry.split_at(32);
            let (&approx_rows, rest) = parameters.split_first_chunk().expect("4 bytes");
            let (rest, &exceptions) = rest.split_last_chunk().expect("2 bytes");
            let inverted = rest.last().is_some_and(|&inverted| inverted != 0);

            let serials = encoded_serials(u32::from_be_bytes(approx_rows) as usize);
            index
                .issuers
                .push(Id32(issuer.try_into().expect("32 bytes")));
            index.encoded_serials += serials;
            if inverted {
                index.inverted_issuers += 1;
                index.inverted_serials += serials;
            }

            offset = end;
            for _ in 0..u16::from_be_bytes(exceptions) {
                let len = prefix.get(offset).ok_or_else(|| short(offset + 1))?;
                offset += 1 + usize::from(*len);
                if offset > prefix.len() {
                    return Err(short(offset));
                }
            }
        }

        index.issuers.sort();
        if let Some(pair) = index.issuers.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(HeadError::Invalid(
                format!("issuer {:?} appears twice in the per-issuer index", pair[0]).into(),
            ));
        }
        Ok(index)
    }
}

/// Estimates how many serials an issuer's block encodes from its approximate filter size.
///
/// The filter builder gives a block `floor(1.02 * n)` approximate filter rows for the `n`
/// serials it encodes. No two counts get the same number of rows, so the rows give `n` back
/// exactly, for as long as the builder keeps that 2% of slack. The format does not promise
/// it will, and a file says nothing else about `n`, which is why this is called an estimate.
/// A block whose every serial is in the encoded set is stored with no rows, and counts as
/// none.
pub(crate) fn encoded_serials(approx_rows: usize) -> u64 {
    (approx_rows as u64 * 100).div_ceil(102)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Encodes the head of a filter file covering `logs`, each `(log ID byte, low, high)`.
    pub(crate) fn encode(logs: &[(u8, u64, u64)], issuer_count: u32) -> Vec<u8> {
        let mut out = vec![VERSION, 0];
        out.extend(u16::try_from(logs.len()).unwrap().to_be_bytes());
        for &(log, low, high) in logs {
            out.extend([log; 32]);
            out.extend(low.to_be_bytes());
            out.extend(high.to_be_bytes());
        }
        out.extend(issuer_count.to_be_bytes());
        out
    }

    /// Encodes one entry of the per-issuer index: an issuer with `approx_rows` rows in the
    /// approximate filter, which it either reads inverted or does not, and some exceptions.
    pub(crate) fn encode_issuer(
        issuer: u8,
        approx_rows: u32,
        inverted: bool,
        exceptions: &[&[u8]],
    ) -> Vec<u8> {
        let mut out = vec![issuer; 32];
        out.extend(approx_rows.to_be_bytes());
        out.extend([0; 13]);
        out.push(u8::from(inverted));
        out.extend(u16::try_from(exceptions.len()).unwrap().to_be_bytes());
        for serial in exceptions {
            out.push(u8::try_from(serial.len()).unwrap());
            out.extend(*serial);
        }
        out
    }

    /// The front of a file covering one log, with issuers 9, 2 and 5 in that order. Issuer 9
    /// encodes 100 serials. Issuer 2 encodes 50 inverted, and has two exceptions, one of them
    /// empty. Issuer 5 encodes nothing.
    fn three_issuers() -> Vec<u8> {
        let mut bytes = encode(&[(1, 0, 10)], 3);
        bytes.extend(encode_issuer(9, 102, false, &[]));
        bytes.extend(encode_issuer(2, 51, true, &[&[0xab, 0xcd, 0xef], &[]]));
        bytes.extend(encode_issuer(5, 0, false, &[]));
        bytes
    }

    #[test]
    fn reads_the_per_issuer_index() {
        let mut bytes = three_issuers();
        let head = Head::parse(&bytes).unwrap();
        // Two exceptions add a length byte each and three serial bytes between them.
        assert_eq!(head.index_end() + 5, bytes.len());

        bytes.extend([0xff; 100]);
        let index = IssuerIndex::parse(&bytes).unwrap();
        assert_eq!(index.issuers, [Id32([2; 32]), Id32([5; 32]), Id32([9; 32])]);
        assert_eq!(index.encoded_serials, 150);
        assert_eq!((index.inverted_issuers, index.inverted_serials), (1, 50));

        let empty = IssuerIndex::parse(&encode(&[(1, 0, 10)], 0)).unwrap();
        assert_eq!((empty.issuers.len(), empty.encoded_serials), (0, 0));
    }

    #[test]
    fn reads_the_index_of_a_real_filter() {
        use crate::check::tests::{ISSUER, filter};
        let revoked = (0..50).collect::<Vec<u8>>();
        let index = IssuerIndex::parse(&filter(&revoked, 1000)).unwrap();
        assert_eq!(index.issuers, [ISSUER]);
        assert_eq!((index.encoded_serials, index.inverted_issuers), (50, 0));
    }

    #[test]
    fn a_short_index_asks_for_more_without_overshooting() {
        let bytes = three_issuers();
        for len in 0..bytes.len() {
            match IssuerIndex::parse(&bytes[..len]) {
                Err(HeadError::Short { needed }) => {
                    assert!(
                        len < needed && needed <= bytes.len(),
                        "{len} bytes: {needed}"
                    )
                }
                other => panic!("prefix of {len} bytes: {other:?}"),
            }
        }
    }

    #[test]
    fn rejects_duplicate_issuers() {
        let mut bytes = encode(&[], 2);
        bytes.extend(encode_issuer(4, 0, false, &[]));
        bytes.extend(encode_issuer(4, 0, false, &[]));
        assert!(matches!(
            IssuerIndex::parse(&bytes),
            Err(HeadError::Invalid(_))
        ));
    }

    #[test]
    fn parses_coverage_and_issuer_count() {
        let bytes = encode(&[(9, 5, 50), (2, 0, 70)], 1234);
        let head = Head::parse(&bytes).unwrap();
        assert_eq!(head.issuer_count, 1234);
        assert_eq!(
            head.coverage,
            [
                Coverage {
                    log_id: Id32([2; 32]),
                    low: Ms(0),
                    high: Ms(70)
                },
                Coverage {
                    log_id: Id32([9; 32]),
                    low: Ms(5),
                    high: Ms(50)
                },
            ]
        );
        assert_eq!(head.watermark(), Some(Ms(70)));
        assert!(head.coverage_of(&Id32([9; 32])).unwrap().contains(Ms(50)));
        assert!(!head.coverage_of(&Id32([9; 32])).unwrap().contains(Ms(51)));
        assert!(head.coverage_of(&Id32([3; 32])).is_none());
    }

    #[test]
    fn trailing_filter_data_is_ignored() {
        let mut bytes = encode(&[(1, 0, 10)], 7);
        bytes.extend([0xff; 100]);
        assert_eq!(Head::parse(&bytes).unwrap().issuer_count, 7);
    }

    #[test]
    fn short_prefixes_say_how_much_is_needed() {
        let bytes = encode(&[(1, 0, 10), (2, 0, 10)], 7);
        for len in 0..bytes.len() {
            match Head::parse(&bytes[..len]) {
                Err(HeadError::Short { needed }) if len < FIXED_LEN => {
                    assert_eq!(needed, FIXED_LEN)
                }
                Err(HeadError::Short { needed }) => assert_eq!(needed, bytes.len()),
                other => panic!("prefix of {len} bytes: {other:?}"),
            }
        }
    }

    #[test]
    fn an_empty_coverage_table_is_valid() {
        let head = Head::parse(&encode(&[], 0)).unwrap();
        assert!(head.coverage.is_empty());
        assert_eq!(head.watermark(), None);
    }

    #[test]
    fn rejects_other_versions_and_reserved_bytes() {
        let mut bytes = encode(&[(1, 0, 10)], 7);
        bytes[0] = 3;
        assert!(matches!(Head::parse(&bytes), Err(HeadError::Invalid(_))));
        bytes[0] = VERSION;
        bytes[1] = 1;
        assert!(matches!(Head::parse(&bytes), Err(HeadError::Invalid(_))));
    }

    #[test]
    fn rejects_duplicate_logs() {
        let bytes = encode(&[(1, 0, 10), (1, 0, 20)], 7);
        assert!(matches!(Head::parse(&bytes), Err(HeadError::Invalid(_))));
    }

    #[test]
    fn estimates_encoded_serials_from_row_counts() {
        for serials in [0u64, 1, 2, 49, 50, 51, 99, 100, 1000, 123_456] {
            let rows = (serials * 102 / 100) as usize;
            assert_eq!(encoded_serials(rows), serials, "{serials} serials");
        }
    }
}
