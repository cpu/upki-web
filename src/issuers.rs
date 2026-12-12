//! Names for the issuers that filter files identify only by a hash.
//!
//! A filter file knows an issuer as the SHA-256 of its `SubjectPublicKeyInfo`, and nothing in
//! a mirror says who that is. The `upki-web-extra` tool works the names out from CA
//! certificates and writes them as the [`IssuerNames`] document defined here, which a site
//! may serve beside the page's scripts. Without it the page shows bare hashes.

use std::collections::{BTreeMap, BTreeSet};

use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::Error;
use crate::error::pem_error;
use crate::head::IssuerIndex;
use crate::types::Id32;

/// Who the issuers in a mirror's filter files are, as far as is known. This is the JSON
/// document itself, so writing it and reading it share one definition.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct IssuerNames {
    /// When the document was built, in seconds since the Unix epoch.
    pub(crate) generated_at: u64,
    /// Where the certificates behind it came from.
    pub(crate) source: String,
    /// By the SHA-256 of each issuer's `SubjectPublicKeyInfo`.
    issuers: BTreeMap<Id32, IssuerName>,
}

/// A map rather than a bare string, so that more can be said later without breaking readers.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct IssuerName {
    /// The subject of the issuer's certificate. A key certified more than once, as a
    /// cross-signed one is, takes its newest certificate's.
    subject: String,
}

impl IssuerNames {
    /// Names every issuer with a certificate in `pem`, a bundle of PEM-encoded CA certificates.
    ///
    /// Also returns how many certificates could not be parsed and were left out: one odd
    /// certificate among thousands is no reason to name nobody.
    pub fn from_pem(pem: &[u8], source: &str, generated_at: u64) -> Result<(Self, usize), Error> {
        let mut found = Vec::new();
        let mut skipped = 0;
        for der in CertificateDer::pem_slice_iter(pem) {
            let der =
                der.map_err(|e| format!("could not read the PEM input: {}", pem_error(&e)))?;
            match X509Certificate::from_der(&der) {
                Ok((_, certificate)) => found.push((
                    certificate.validity().not_before.timestamp(),
                    Id32::sha256(certificate.public_key().raw),
                    certificate.subject().to_string(),
                )),
                Err(_) => skipped += 1,
            }
        }
        if found.is_empty() {
            return Err("no certificates could be read from the input".into());
        }

        Ok((Self::from_subjects(found, source, generated_at), skipped))
    }

    pub(crate) fn from_subjects(
        subjects: impl IntoIterator<Item = (i64, Id32, String)>,
        source: &str,
        generated_at: u64,
    ) -> Self {
        let mut found: Vec<_> = subjects.into_iter().collect();
        // Oldest first, so that a key's newest certificate is the one whose subject sticks.
        found.sort();
        let mut issuers = BTreeMap::new();
        for (_, id, subject) in found {
            issuers.insert(id, IssuerName { subject });
        }
        Self {
            generated_at,
            source: source.to_string(),
            issuers,
        }
    }

    /// Fill gaps using a previous output or the broader CCADB report.
    pub fn fill_missing(&mut self, other: Self) {
        for (id, name) in other.issuers {
            self.issuers.entry(id).or_insert(name);
        }
    }

    /// Whether two outputs describe the same keys, names and source.
    pub fn same_names(&self, other: &Self) -> bool {
        self.issuers == other.issuers && self.source == other.source
    }

    pub fn parse(json: &[u8]) -> Result<Self, Error> {
        serde_json::from_slice(json).map_err(|e| format!("not a list of issuer names: {e}").into())
    }

    /// The document as JSON, the same for the same names every time.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("strings and integers always encode")
    }

    /// Drops the names of issuers outside `wanted`, leaving a document no larger than the
    /// mirror it describes has use for.
    pub fn retain(&mut self, wanted: &IssuerSet) {
        self.issuers.retain(|id, _| wanted.0.contains(id));
    }

    /// How many of the issuers in `wanted` the document has no name for.
    pub fn unnamed(&self, wanted: &IssuerSet) -> usize {
        wanted
            .0
            .iter()
            .filter(|id| !self.issuers.contains_key(id))
            .count()
    }

    pub fn len(&self) -> usize {
        self.issuers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.issuers.is_empty()
    }

    pub(crate) fn subject(&self, id: &Id32) -> Option<&str> {
        self.issuers.get(id).map(|name| name.subject.as_str())
    }

    /// The issuers whose certificates are in the name of `subject`. Nearly every name is one
    /// issuer's own, but a CA can give a new key the name of an old one.
    pub(crate) fn named(&self, subject: &str) -> Vec<Id32> {
        let named = self
            .issuers
            .iter()
            .filter(|(_, name)| name.subject == subject);
        named.map(|(id, _)| *id).collect()
    }
}

/// The issuers that a mirror's filter files have data for.
#[derive(Debug, Default)]
pub struct IssuerSet(BTreeSet<Id32>);

impl IssuerSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds the issuers of one filter file. `file` may be the whole file or as much of its
    /// front as holds its per-issuer index.
    pub fn add_file(&mut self, file: &[u8]) -> Result<(), Error> {
        self.0.extend(IssuerIndex::parse(file)?.issuers);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::tests::{CHAIN, ISSUER, filter};
    use crate::head::tests::{encode, encode_issuer};

    /// Names for the two certificates of [`CHAIN`], a leaf and the CA that issued it.
    fn names() -> IssuerNames {
        IssuerNames::from_pem(CHAIN, "a test", 1_795_000_000)
            .unwrap()
            .0
    }

    /// The key hash and subject of the CA in [`CHAIN`].
    fn ca() -> (Id32, String) {
        let ders = CertificateDer::pem_slice_iter(CHAIN)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let (_, ca) = X509Certificate::from_der(&ders[1]).unwrap();
        (Id32::sha256(ca.public_key().raw), ca.subject().to_string())
    }

    #[test]
    fn names_issuers_by_the_hash_of_their_key() {
        let (names, skipped) = IssuerNames::from_pem(CHAIN, "a test", 1_795_000_000).unwrap();
        assert_eq!((names.len(), skipped), (2, 0));
        assert_eq!(
            (names.generated_at, names.source.as_str()),
            (1_795_000_000, "a test")
        );

        let (id, subject) = ca();
        assert!(subject.contains("CN="));
        assert_eq!(names.subject(&id), Some(subject.as_str()));
        assert_eq!(names.subject(&Id32([0; 32])), None);

        // And the other way about, which is how a certificate finds its issuer's key.
        assert_eq!(names.named(&subject), [id]);
        assert_eq!(names.named("CN=Nobody"), []);
    }

    #[test]
    fn survives_a_trip_through_json() {
        let names = names();
        let json = names.to_json();
        assert_eq!(IssuerNames::parse(json.as_bytes()).unwrap(), names);

        // The document is keyed by hex, like every other ID the page handles.
        let (id, subject) = ca();
        let document = serde_json::from_str::<serde_json::Value>(&json).unwrap();
        assert_eq!(document["issuers"][format!("{id:?}")]["subject"], subject);
        assert_eq!(document["generated_at"], 1_795_000_000);
    }

    #[test]
    fn names_can_be_cut_down_to_the_issuers_a_mirror_has() {
        // One file with an issuer nobody has named, and one with the CA from the chain.
        let (id, _) = ca();
        let mut named = encode(&[(1, 0, 10)], 1);
        named.extend([id.0.as_slice(), &[0; 20]].concat());
        let mut wanted = IssuerSet::new();
        wanted.add_file(&filter(&[7], 1000)).unwrap();
        assert_eq!(wanted.len(), 1);
        wanted.add_file(&named).unwrap();
        assert_eq!(wanted.len(), 2);

        let mut names = names();
        assert_eq!((names.len(), names.unnamed(&wanted)), (2, 1));
        names.retain(&wanted);
        assert_eq!((names.len(), names.unnamed(&wanted)), (1, 1));
        assert!(names.subject(&id).is_some());
        assert_eq!(names.subject(&ISSUER), None);
    }

    #[test]
    fn a_file_whose_index_cannot_be_read_adds_no_issuers() {
        let mut wanted = IssuerSet::new();
        let mut bytes = encode(&[(1, 0, 10)], 2);
        bytes.extend(encode_issuer(4, 0, false, &[]));
        assert!(
            wanted
                .add_file(&bytes)
                .unwrap_err()
                .to_string()
                .contains("truncated")
        );
        let mut other_version = filter(&[7], 1000);
        other_version[0] = 3;
        assert!(
            wanted
                .add_file(&other_version)
                .unwrap_err()
                .to_string()
                .contains("version 3")
        );
        assert!(wanted.is_empty());
    }

    #[test]
    fn a_certificate_that_cannot_be_parsed_is_left_out() {
        let mut pem = CHAIN.to_vec();
        pem.extend(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        let (names, skipped) = IssuerNames::from_pem(&pem, "a test", 0).unwrap();
        assert_eq!((names.len(), skipped), (2, 1));
    }

    #[test]
    fn rejects_input_that_names_nobody() {
        assert!(IssuerNames::from_pem(b"", "a test", 0).is_err());
        assert!(IssuerNames::from_pem(b"hello", "a test", 0).is_err());
        assert!(IssuerNames::parse(b"[]").is_err());
        assert!(
            IssuerNames::parse(
                br#"{"generated_at": 1, "source": "", "issuers": {"zz": {"subject": "x"}}}"#
            )
            .is_err()
        );
    }
}
