//! The optional certificate catalog built from the mirror's intermediate PEM bundles.

use std::collections::BTreeMap;
use std::{fs, path::Path};

use base64::{Engine, prelude::BASE64_STANDARD};
use rustls_pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::error::pem_error;
use crate::manifest::Manifest;
use crate::types::Id32;
use crate::{Error, IssuerNames};

/// One record per certificate, even when several certificates share a public key.
#[derive(Debug, Deserialize, Serialize)]
pub(crate) struct Intermediate {
    pub(crate) subject: String,
    issuer: String,
    not_before: i64,
    not_after: i64,
    pub(crate) spki_sha256: Id32,
}

/// The PEM bundle hashes identify the snapshot independently of manifest order or sync time.
/// The public keys are stored once so a leaf's signer can be identified entirely in-browser.
#[derive(Debug, Default, Deserialize, Serialize)]
pub struct IntermediateCatalog {
    bundles: BTreeMap<String, Id32>,
    pub(crate) certificates: BTreeMap<Id32, Intermediate>,
    pub(crate) keys: BTreeMap<Id32, String>,
}

impl IntermediateCatalog {
    /// Read only published bundles and check them against a single manifest before publishing.
    pub fn read(dir: &Path) -> Result<Self, Error> {
        let read = |name: &str| {
            let path = dir.join(name);
            fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))
        };
        let manifest = Manifest::parse(&read("manifest.json")?)?;
        let mut catalog = Self::default();
        for file in manifest.files {
            let bucket = bucket_number(&file.filename)?;
            let pem = read(&file.filename)?;
            if pem.len() as u64 != file.size || Id32::sha256(&pem) != file.hash {
                return Err(format!("{} does not match its manifest entry", file.filename).into());
            }
            for der in CertificateDer::pem_slice_iter(&pem) {
                let der = der.map_err(|e| format!("{}: {}", file.filename, pem_error(&e)))?;
                let fingerprint = Id32::sha256(&der);
                if fingerprint.0[0] != bucket {
                    return Err(
                        format!("certificate {fingerprint:?} is in the wrong bundle").into(),
                    );
                }
                let (rest, cert) = X509Certificate::from_der(&der).map_err(|e| {
                    format!("{} contains an invalid certificate: {e}", file.filename)
                })?;
                if !rest.is_empty() {
                    return Err(format!("trailing data after certificate {fingerprint:?}").into());
                }
                let spki = cert.public_key().raw;
                let key = Id32::sha256(spki);
                catalog
                    .keys
                    .entry(key)
                    .or_insert_with(|| BASE64_STANDARD.encode(spki));
                catalog.certificates.insert(
                    fingerprint,
                    Intermediate {
                        subject: cert.subject().to_string(),
                        issuer: cert.issuer().to_string(),
                        not_before: cert.validity().not_before.timestamp(),
                        not_after: cert.validity().not_after.timestamp(),
                        spki_sha256: key,
                    },
                );
            }
            catalog.bundles.insert(file.filename, file.hash);
        }
        Ok(catalog)
    }

    pub(crate) fn parse(bytes: &[u8], manifest: &Manifest) -> Result<Self, Error> {
        let catalog: Self = serde_json::from_slice(bytes)
            .map_err(|e| format!("invalid intermediate catalog: {e}"))?;
        if catalog.bundles.len() != manifest.files.len()
            || !manifest
                .files
                .iter()
                .all(|f| catalog.bundles.get(&f.filename) == Some(&f.hash))
        {
            return Err("the intermediate catalog is for a different set of PEM bundles".into());
        }
        Ok(catalog)
    }

    pub fn issuer_names(&self, source: &str, generated_at: u64) -> IssuerNames {
        IssuerNames::from_subjects(
            self.certificates
                .values()
                .map(|c| (c.not_before, c.spki_sha256, c.subject.clone())),
            source,
            generated_at,
        )
    }
}

fn bucket_number(filename: &str) -> Result<u8, Error> {
    let prefix = filename.strip_suffix(".pem").unwrap_or("");
    if prefix.len() == 2
        && prefix
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return Ok(u8::from_str_radix(prefix, 16).expect("two hex digits"));
    }
    Err(format!("invalid intermediate bundle name {filename:?}").into())
}

pub(crate) fn manifest(bytes: &[u8]) -> Result<Manifest, Error> {
    let mut manifest = Manifest::parse(bytes)?;
    for entry in &manifest.files {
        bucket_number(&entry.filename)?;
    }
    manifest.files.sort_by(|a, b| a.filename.cmp(&b.filename));
    Ok(manifest)
}
