//! A one-off revocation check, following the procedure in
//! <https://c2sp.org/upki-revocation#revocation-check-procedure>.
//!
//! The page drives the check a step at a time, so it can show what it is consulting and each
//! file's answer as it arrives:
//!
//! 1. [`Chain::parse`] extracts the check's inputs from a certificate and its issuer. All a
//!    check needs of the issuer is the hash of its key, so where its certificate is not
//!    supplied, the issuer of that name in the mirror's issuer names will do.
//! 2. [`plan`] selects the filter files whose coverage reaches one of the certificate's SCTs.
//!    The spec does this with `index.bin`. Mirrors do not publish one, so the plan reads the
//!    same answer from the coverage tables at the head of each filter file.
//! 3. [`query`] asks one filter file, and [`aggregate`] combines the per-file answers.

use std::collections::BTreeSet;

use clubcard_crlite::{CRLiteClubcard, CRLiteKey, CRLiteStatus, IssuerSpkiHash, LogId, Timestamp};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use webpki::EndEntityCert;
use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::Error;
use crate::error::pem_error;
use crate::head::Head;
use crate::issuers::IssuerNames;
use crate::manifest::Manifest;
use crate::types::{Id32, Ms};

/// The certificates someone asked about, and the revocation check inputs drawn from them.
#[derive(Debug, Serialize)]
pub(crate) struct Chain {
    /// Every certificate supplied, in order. The first is the one being checked.
    certificates: Vec<CertificateSummary>,
    /// Which of `certificates` issued the first, where one did.
    issuer_index: Option<usize>,
    /// The issuer the first certificate is checked under where none of `certificates` issued
    /// it: the one of that name in the mirror's issuer names.
    named_issuer: Option<NamedIssuer>,
    pub(crate) input: Option<CheckInput>,
    /// Why no check is possible, when `input` is absent: a clause that can stand as a
    /// sentence.
    input_error: Option<String>,
}

/// Enough about a certificate for a person to recognize it.
#[derive(Debug, Serialize)]
struct CertificateSummary {
    subject: String,
    issuer: String,
    #[serde(with = "hex::serde")]
    serial: Vec<u8>,
    not_before_ms: Ms,
    not_after_ms: Ms,
    dns_names: Vec<String>,
    sha256: Id32,
    spki_sha256: Id32,
    /// Whether its basic constraints make it a CA certificate.
    ca: bool,
    /// Where its CA publishes the CRL that would list it, in the certificate's own words: the
    /// URLs among its CRL distribution points. A check here never fetches them.
    crl_urls: Vec<String>,
}

/// An issuer known by its name and key, without its certificate.
#[derive(Debug, Eq, PartialEq, Serialize)]
struct NamedIssuer {
    subject: String,
    spki_sha256: Id32,
}

/// Where the issuer's key for a check came from.
enum Issuer {
    /// One of the certificates supplied, by its position.
    Supplied(usize),
    Named(NamedIssuer),
}

/// What a revocation check needs to know about a certificate.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct CheckInput {
    /// The content bytes of the certificate's serial number, including any leading zero.
    #[serde(with = "hex::serde")]
    pub(crate) serial: Vec<u8>,
    /// SHA-256 of the issuing certificate's `SubjectPublicKeyInfo`.
    pub(crate) issuer_spki_hash: Id32,
    /// The certificate's embedded SCTs, in certificate order.
    pub(crate) scts: Vec<Sct>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Sct {
    pub(crate) log_id: Id32,
    pub(crate) timestamp_ms: Ms,
}

impl Chain {
    /// Reads a PEM bundle holding an end-entity certificate and, as a rule, its issuer. With
    /// no issuer among the certificates, the one of that name in `names` stands in, if the
    /// mirror publishes names and that name is one issuer's alone.
    ///
    /// The certificates are described even when no check input can be drawn from them, so the
    /// page can show what it was given alongside the reason it cannot proceed.
    pub(crate) fn parse(pem: &[u8], names: Option<&IssuerNames>) -> Result<Self, Error> {
        let ders = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("could not read the PEM input: {}", pem_error(&e)))?;
        if ders.is_empty() {
            return Err(
                "no certificates found: paste PEM text containing CERTIFICATE blocks".into(),
            );
        }

        let certificates = ders
            .iter()
            .zip(1..)
            .map(|(der, number)| {
                CertificateSummary::read(der)
                    .map_err(|e| format!("certificate {number} could not be parsed: {e}"))
            })
            .collect::<Result<_, _>>()?;

        let (issuer, input, input_error) = match check_input(&ders, names) {
            // upki would go on to call such a certificate not covered. Here the reason is
            // known, so it is given.
            Ok((issuer, input)) if input.scts.is_empty() => {
                (Some(issuer), None, Some(NO_SCTS.to_string()))
            }
            Ok((issuer, input)) => (Some(issuer), Some(input), None),
            Err(error) => (None, None, Some(error.to_string())),
        };
        let (issuer_index, named_issuer) = match issuer {
            Some(Issuer::Supplied(index)) => (Some(index), None),
            Some(Issuer::Named(issuer)) => (None, Some(issuer)),
            None => (None, None),
        };
        Ok(Self {
            certificates,
            issuer_index,
            named_issuer,
            input,
            input_error,
        })
    }
}

impl CertificateSummary {
    fn read(der: &CertificateDer<'_>) -> Result<Self, Error> {
        let (_, cert) = X509Certificate::from_der(der).map_err(|e| format!("invalid DER: {e}"))?;
        let dns_names = cert
            .subject_alternative_name()
            .ok()
            .flatten()
            .into_iter()
            .flat_map(|names| &names.value.general_names)
            .filter_map(|name| match name {
                GeneralName::DNSName(name) => Some(name.to_string()),
                _ => None,
            })
            .collect();
        let crl_urls = cert
            .iter_extensions()
            .filter_map(|extension| match extension.parsed_extension() {
                ParsedExtension::CRLDistributionPoints(points) => Some(&points.points),
                _ => None,
            })
            .flatten()
            .filter_map(|point| match &point.distribution_point {
                Some(DistributionPointName::FullName(names)) => Some(names),
                _ => None,
            })
            .flatten()
            .filter_map(|name| match name {
                GeneralName::URI(uri) => Some(uri.to_string()),
                _ => None,
            })
            .collect();
        let ms = |seconds: i64| Ms(u64::try_from(seconds).unwrap_or(0).saturating_mul(1000));
        Ok(Self {
            subject: cert.subject().to_string(),
            issuer: cert.issuer().to_string(),
            serial: cert.raw_serial().to_vec(),
            not_before_ms: ms(cert.validity().not_before.timestamp()),
            not_after_ms: ms(cert.validity().not_after.timestamp()),
            dns_names,
            sha256: Id32::sha256(der),
            spki_sha256: Id32::sha256(cert.public_key().raw),
            ca: cert.is_ca(),
            crl_urls,
        })
    }
}

const NO_SCTS: &str = "the first certificate has no embedded SCTs, which are what match a \
    certificate to clubcard files. One that was never logged to CT, like those of a private \
    CA, is reported by upki as not covered";

/// Extracts the check inputs the way upki does, with the same certificate parser: the first
/// certificate is the end entity, and its issuer is the first other one whose subject matches.
/// Returns where the issuer's key was found along with the inputs.
///
/// As in upki, this validates nothing: no path is built and no signature is checked. It trusts
/// that the caller already knows the chain is one worth asking about. Unlike upki, it first
/// turns away a certificate that no check could say anything about, with the reason, and it
/// will take the issuer's key from the mirror's issuer names where no certificate gives it.
fn check_input(
    ders: &[CertificateDer<'_>],
    names: Option<&IssuerNames>,
) -> Result<(Issuer, CheckInput), Error> {
    if let Some(reason) = unsuitable(ders) {
        return Err(reason.into());
    }
    let end_entity = EndEntityCert::try_from(&ders[0]).map_err(|e| {
        format!("the first certificate is not a usable end-entity certificate: {e}")
    })?;

    let mut issuer = None;
    for (index, der) in ders.iter().enumerate().skip(1) {
        let anchor = webpki::anchor_from_trusted_cert(der).map_err(|e| {
            format!(
                "certificate {} is not a usable issuer certificate: {e}",
                index + 1
            )
        })?;
        if anchor.subject.as_ref() == end_entity.issuer() {
            let key = Id32::sha256(webpki::spki_for_anchor(&anchor).as_ref());
            issuer = Some((Issuer::Supplied(index), key));
            break;
        }
    }
    let (issuer, issuer_spki_hash) = match issuer {
        Some(found) => found,
        None => {
            let named = named_issuer(&ders[0], ders.len() - 1, names)?;
            let key = named.spki_sha256;
            (Issuer::Named(named), key)
        }
    };

    let scts = end_entity
        .sct_log_timestamps()
        .map_err(|e| format!("the SCT list is malformed: {e}"))?
        .filter_map(|sct| match sct {
            Ok(sct) => Some(Ok(Sct {
                log_id: Id32(sct.log_id),
                timestamp_ms: Ms(sct.timestamp_ms),
            })),
            // An SCT in a version this code does not know says nothing usable, and nothing
            // about the SCTs around it.
            Err(webpki::sct::Error::UnsupportedSctVersion) => None,
            Err(e) => Some(Err(format!("an embedded SCT is malformed: {e}"))),
        })
        .collect::<Result<_, _>>()?;

    let input = CheckInput {
        serial: end_entity.serial().to_vec(),
        issuer_spki_hash,
        scts,
    };
    Ok((issuer, input))
}

/// Finds the issuer of `first` by name in the mirror's issuer names, for when none of the
/// `others` supplied with it is its issuer. A name that is not exactly one issuer's settles
/// nothing, and the reason given says what would.
///
/// The match is as naive as it sounds, and best effort. The names are those of the issuers a
/// mirror has data for, so a name that is one of theirs alone may still be shared with a key
/// the mirror does not cover: 10 of one mirror's 1,067 names were, going by CCADB on
/// 2026-11-28. A certificate from such a key is checked under the wrong one, and with no
/// signature verified nothing here can tell. The page says how the issuer was found.
fn named_issuer(
    first: &CertificateDer<'_>,
    others: usize,
    names: Option<&IssuerNames>,
) -> Result<NamedIssuer, Error> {
    let wanted = X509Certificate::from_der(first)
        .map(|(_, first)| first.issuer().to_string())
        .unwrap_or_default();
    let keys = names.map(|names| names.named(&wanted));
    if let Some([key]) = keys.as_deref() {
        return Ok(NamedIssuer {
            subject: wanted,
            spki_sha256: *key,
        });
    }

    let missing = match others {
        0 => "the issuer of the first certificate is missing",
        _ => "none of the other certificates is the issuer of the first",
    };
    Err(match keys.as_deref() {
        // A mirror that publishes no names has nowhere to look.
        None if others == 0 => format!("{missing}: add the certificate of {wanted} after it"),
        None => format!("{missing}, {wanted}"),
        Some([]) => format!(
            "{missing}, and this mirror's issuer names have none called {wanted}: add its \
             certificate"
        ),
        // A CA can give a new key the name of an old one, and then a name cannot say which.
        Some(keys) => format!(
            "{missing}, and this mirror's issuer names have {} called {wanted}, each with a key \
             of its own: add the certificate of the one that issued it",
            keys.len()
        ),
    }
    .into())
}

/// Why the first certificate is one that no check could say anything about, if it is.
///
/// upki finds a self-issued certificate to be its own issuer, and takes a CA certificate for
/// an end entity. Either way it would report the certificate as not covered.
fn unsuitable(ders: &[CertificateDer<'_>]) -> Option<String> {
    let parse = |der| Some(X509Certificate::from_der(der).ok()?.1);
    let first = parse(&ders[0])?;
    let issued = (1..ders.len()).find(|index| {
        parse(&ders[*index])
            .is_some_and(|other| other.issuer().as_raw() == first.subject().as_raw())
    });
    Some(match issued {
        Some(index) if first.is_ca() => format!(
            "the certificates are in the wrong order: the first is a CA certificate, and \
             certificate {} names it as its issuer. Put the certificate to check first and its \
             issuer after it",
            index + 1
        ),
        _ if first.subject().as_raw() == first.issuer().as_raw() => {
            "the first certificate is self-issued, so it has no issuer to be checked under: \
             revocation data is kept per issuing CA"
                .into()
        }
        _ if first.is_ca() => "the first certificate is a CA certificate, and revocation data \
                               covers end-entity certificates only"
            .into(),
        _ => return None,
    })
}

/// Which files a check must consult, decided before any of them is downloaded.
#[derive(Debug, Serialize)]
pub(crate) struct Plan {
    /// One entry per SCT, in certificate order.
    scts: Vec<SctPlan>,
    /// The covering files as manifest indices, oldest first: the order the spec suggests
    /// querying them in.
    files: Vec<usize>,
    total_bytes: u64,
    /// How many files' coverage could not be consulted because their heads are not loaded.
    files_unknown: usize,
}

#[derive(Debug, Serialize)]
struct SctPlan {
    #[serde(flatten)]
    sct: Sct,
    /// Manifest indices of the files covering this SCT.
    files: Vec<usize>,
    /// Why no file covers this SCT, when none does.
    miss: Option<Miss>,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
enum Miss {
    /// No file covers the SCT's log at all.
    LogNotCovered,
    /// The SCT is newer than the newest coverage of its log.
    TooNew { high_ms: Ms },
    /// The SCT is older than the coverage of its log begins.
    TooOld { low_ms: Ms },
}

/// Locates the filters that cover a certificate, without downloading any of them.
pub(crate) fn plan<'a>(
    input: &CheckInput,
    manifest: &Manifest,
    head_of: impl Fn(&str) -> Option<&'a Head>,
) -> Plan {
    let heads = manifest
        .files
        .iter()
        .map(|file| head_of(&file.filename))
        .collect::<Vec<_>>();

    let mut covering = BTreeSet::<usize>::new();
    let scts = input
        .scts
        .iter()
        .map(|sct| {
            // What each file says about this SCT's log, for the files that cover the log.
            let coverage = heads
                .iter()
                .enumerate()
                .filter_map(|(index, head)| Some((index, (*head)?.coverage_of(&sct.log_id)?)))
                .collect::<Vec<_>>();
            let files = coverage
                .iter()
                .filter(|(_, coverage)| coverage.contains(sct.timestamp_ms))
                .map(|(index, _)| *index)
                .collect::<Vec<_>>();
            covering.extend(&files);
            let miss = match coverage.last() {
                _ if !files.is_empty() => None,
                None => Some(Miss::LogNotCovered),
                Some((_, newest)) if sct.timestamp_ms > newest.high => Some(Miss::TooNew {
                    high_ms: newest.high,
                }),
                Some((_, newest)) => Some(Miss::TooOld { low_ms: newest.low }),
            };
            SctPlan {
                sct: *sct,
                files,
                miss,
            }
        })
        .collect();

    Plan {
        scts,
        total_bytes: covering
            .iter()
            .map(|index| manifest.files[*index].size)
            .sum(),
        files: covering.into_iter().collect(),
        files_unknown: heads.iter().filter(|head| head.is_none()).count(),
    }
}

/// One filter's answer about one certificate.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Status {
    Revoked,
    NotRevoked,
    /// The filter covers the certificate's SCTs but was built without its issuer.
    NotEnrolled,
    NotCovered,
}

/// Asks one covering filter about a certificate, given the whole file.
pub(crate) fn query(filter: &[u8], input: &CheckInput) -> Result<Status, Error> {
    let clubcard = CRLiteClubcard::from_bytes(filter)
        .map_err(|e| format!("not a readable clubcard filter: {e}"))?;

    let issuer = IssuerSpkiHash(input.issuer_spki_hash.0);
    let key = CRLiteKey::new(&issuer, &input.serial);
    let timestamps = input
        .scts
        .iter()
        .map(|sct| (LogId(sct.log_id.0), Timestamp(sct.timestamp_ms.0)));
    Ok(match clubcard.contains(&key, timestamps) {
        CRLiteStatus::Revoked => Status::Revoked,
        CRLiteStatus::Good => Status::NotRevoked,
        CRLiteStatus::NotEnrolled => Status::NotEnrolled,
        CRLiteStatus::NotCovered => Status::NotCovered,
    })
}

/// The overall result of a check.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Verdict {
    Revoked,
    NotRevoked,
    NotEnrolled,
    NotCovered,
    /// Every file selected as covering the certificate disowned it, so the plan and the files
    /// contradict each other. This is an error, not a statement about the certificate.
    Inconsistent,
}

/// Combines the answers of every covering filter.
///
/// A revocation in any filter is final. Otherwise one filter vouching for the certificate is
/// enough, and a filter with nothing to say never masks one that has.
pub(crate) fn aggregate(answers: &[Status]) -> Verdict {
    let any = |status| answers.contains(&status);
    if any(Status::Revoked) {
        Verdict::Revoked
    } else if any(Status::NotRevoked) {
        Verdict::NotRevoked
    } else if any(Status::NotEnrolled) {
        Verdict::NotEnrolled
    } else if answers.is_empty() {
        Verdict::NotCovered
    } else {
        Verdict::Inconsistent
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use clubcard::builder::{ApproximateRibbon, ClubcardBuilder, ExactRibbon};
    use clubcard_crlite::builder::CRLiteBuilderItem;
    use clubcard_crlite::{CRLiteCoverage, CRLiteQuery, Encoding};
    use serde_json::json;

    use super::*;
    use crate::head::tests::encode;
    use crate::manifest::tests::manifest;

    /// A certificate and its issuer as a website served them. Only what they contain matters
    /// here, not whether they have since expired or been revoked.
    pub(crate) const CHAIN: &[u8] = include_bytes!("../tests/data/example-com.pem");

    pub(crate) const ISSUER: Id32 = Id32([0xaa; 32]);
    pub(crate) const LOG: Id32 = Id32([1; 32]);

    /// A real filter file in which `ISSUER` has 256 single-byte serials, of which `revoked`
    /// are revoked, covering `LOG` from 0 to `high`.
    pub(crate) fn filter(revoked: &[u8], high: u64) -> Vec<u8> {
        let issuer = IssuerSpkiHash(ISSUER.0);
        let item = |serial: u8| match revoked.contains(&serial) {
            true => CRLiteBuilderItem::revoked(issuer, vec![serial]),
            false => CRLiteBuilderItem::not_revoked(issuer, vec![serial]),
        };

        let mut builder = ClubcardBuilder::new();
        let mut approx = builder.new_approx_builder(&issuer.0);
        for serial in revoked {
            approx.insert(item(*serial));
        }
        approx.set_universe_size(256);
        builder.collect_approx_ribbons(vec![ApproximateRibbon::from(approx)]);

        let mut exact = builder.new_exact_builder(&issuer.0);
        for serial in 0..=u8::MAX {
            exact.insert(item(serial));
        }
        builder.collect_exact_ribbons(vec![ExactRibbon::from(exact)]);

        let logs = json!([{
            "LogID": base64::Engine::encode(&base64::prelude::BASE64_STANDARD, LOG.0),
            "MinTimestamp": 0,
            "MaxTimestamp": high,
            "MMD": 0,
            "MinEntry": 0,
        }]);
        let coverage = CRLiteCoverage::from_mozilla_ct_logs_json(logs.to_string().as_bytes());
        CRLiteClubcard::from(builder.build::<CRLiteQuery<'_>>(coverage, ()))
            .to_bytes(Encoding::V4)
            .unwrap()
    }

    fn input(serial: u8, scts: &[(Id32, u64)]) -> CheckInput {
        CheckInput {
            serial: vec![serial],
            issuer_spki_hash: ISSUER,
            scts: scts
                .iter()
                .map(|(log_id, timestamp)| Sct {
                    log_id: *log_id,
                    timestamp_ms: Ms(*timestamp),
                })
                .collect(),
        }
    }

    #[test]
    fn reads_check_inputs_from_a_chain() {
        let chain = Chain::parse(CHAIN, None).unwrap();
        assert_eq!(chain.input_error, None);
        assert_eq!(chain.issuer_index, Some(1));
        assert_eq!(chain.certificates.len(), 2);

        let (leaf, issuer) = (&chain.certificates[0], &chain.certificates[1]);
        assert_eq!(leaf.issuer, issuer.subject);
        assert!(!leaf.dns_names.is_empty());
        assert!(leaf.not_before_ms < leaf.not_after_ms);

        let input = chain.input.unwrap();
        assert_eq!(input.serial, leaf.serial);
        assert_eq!(input.issuer_spki_hash, issuer.spki_sha256);
        assert!(!input.scts.is_empty());
        for sct in &input.scts {
            // A certificate is logged around the time its validity begins.
            assert!(sct.timestamp_ms.since(leaf.not_before_ms).abs() < 86_400_000);
        }
    }

    #[test]
    fn says_where_a_certificates_crl_is_published() {
        let chain = Chain::parse(CHAIN, None).unwrap();
        let urls = |index: usize| chain.certificates[index].crl_urls.as_slice();
        assert_eq!(
            urls(0),
            ["http://c.cf-i.ssl.com/ae801ed1c55bb579d79208b0d772acfb8cc3a208.crl"]
        );
        // The issuer's is where its own issuer would list it, which is another list.
        assert_eq!(urls(1), ["http://crls.ssl.com/SSL.com-TLS-T-ECC-R2.crl"]);

        // Not every certificate names one.
        let private = include_bytes!("../tests/data/private-chain.pem");
        let private = Chain::parse(private, None).unwrap();
        assert!(private.certificates[0].crl_urls.is_empty());
    }

    #[test]
    fn the_issuer_is_found_wherever_it_sits_in_the_bundle() {
        // The leaf once more, between itself and its issuer, stands in for an unrelated
        // certificate.
        let text = core::str::from_utf8(CHAIN).unwrap();
        let (leaf, issuer) = text.split_at(text.find("-----END CERTIFICATE-----").unwrap() + 25);
        let bundle = [leaf, "\n", leaf, issuer].concat();

        let chain = Chain::parse(bundle.as_bytes(), None).unwrap();
        assert_eq!(chain.certificates.len(), 3);
        assert_eq!(chain.issuer_index, Some(2));
        assert_eq!(
            chain.input.unwrap().issuer_spki_hash,
            chain.certificates[2].spki_sha256
        );
    }

    #[test]
    fn a_lone_certificate_is_described_but_cannot_be_checked() {
        let text = core::str::from_utf8(CHAIN).unwrap();
        let end = text.find("-----END CERTIFICATE-----").unwrap() + 25;
        let chain = Chain::parse(&text.as_bytes()[..end], None).unwrap();
        assert_eq!(chain.certificates.len(), 1);
        assert!(chain.input.is_none());
        assert!(chain.input_error.unwrap().contains("missing"));
    }

    /// The two certificates of [`CHAIN`], each as PEM text.
    fn leaf_and_issuer() -> (&'static str, &'static str) {
        let text = core::str::from_utf8(CHAIN).unwrap();
        text.split_at(text.find("-----END CERTIFICATE-----").unwrap() + 25)
    }

    /// Why `pem` cannot be checked, having been read without trouble.
    fn refusal(pem: &str) -> (Chain, String) {
        let chain = Chain::parse(pem.as_bytes(), None).unwrap();
        assert!(chain.input.is_none());
        let reason = chain.input_error.clone().unwrap();
        (chain, reason)
    }

    #[test]
    fn a_self_issued_certificate_has_no_issuer_to_check_it_under() {
        let (chain, reason) = refusal(include_str!("../tests/data/self-issued.pem"));
        assert!(reason.contains("self-issued"), "{reason}");
        assert!(!chain.certificates[0].ca);
    }

    #[test]
    fn a_ca_certificate_is_not_one_to_check() {
        let (_, issuer) = leaf_and_issuer();
        let (chain, reason) = refusal(issuer);
        assert!(reason.contains("is a CA certificate"), "{reason}");
        assert!(chain.certificates[0].ca);
    }

    #[test]
    fn a_bundle_with_the_issuer_first_is_said_to_be_out_of_order() {
        let (leaf, issuer) = leaf_and_issuer();
        let (_, reason) = refusal(&[issuer, "\n", leaf].concat());
        assert!(reason.contains("wrong order"), "{reason}");
        assert!(reason.contains("certificate 2"), "{reason}");
    }

    #[test]
    fn a_certificate_that_was_never_logged_cannot_be_checked() {
        // A leaf from a private CA, and that CA. The issuer is found all the same.
        let (chain, reason) = refusal(include_str!("../tests/data/private-chain.pem"));
        assert!(reason.contains("no embedded SCTs"), "{reason}");
        assert_eq!(chain.issuer_index, Some(1));
    }

    #[test]
    fn a_missing_issuer_is_named() {
        let (leaf, _) = leaf_and_issuer();
        let wanted = &Chain::parse(CHAIN, None).unwrap().certificates[1].subject;
        // Beside a certificate that is nothing to do with it.
        let stranger = include_str!("../tests/data/self-issued.pem");
        for bundle in [leaf.to_string(), [leaf, "\n", stranger].concat()] {
            let (_, reason) = refusal(&bundle);
            assert!(reason.contains(wanted.as_str()), "{reason}");
        }
    }

    /// A mirror's issuer names in which each of `keys` goes by the name of the CA in [`CHAIN`].
    fn names_for(keys: &[Id32]) -> IssuerNames {
        let subject = &Chain::parse(CHAIN, None).unwrap().certificates[1].subject;
        let issuers = keys
            .iter()
            .map(|key| (format!("{key:?}"), json!({"subject": subject})));
        let issuers = serde_json::Map::from_iter(issuers);
        let names = json!({"generated_at": 0, "source": "a test", "issuers": issuers});
        IssuerNames::parse(names.to_string().as_bytes()).unwrap()
    }

    #[test]
    fn a_certificate_alone_is_checked_under_the_issuer_the_mirror_names() {
        let (leaf, _) = leaf_and_issuer();
        let whole = Chain::parse(CHAIN, None).unwrap();
        let issuer = &whole.certificates[1];

        // The mirror's names lead to the same inputs as the issuer's certificate does.
        let names = names_for(&[issuer.spki_sha256]);
        let alone = Chain::parse(leaf.as_bytes(), Some(&names)).unwrap();
        assert_eq!(alone.input, whole.input);
        assert_eq!(alone.input_error, None);
        assert_eq!(alone.issuer_index, None);
        let named = alone.named_issuer.unwrap();
        assert_eq!(named.subject, issuer.subject);
        assert_eq!(named.spki_sha256, issuer.spki_sha256);

        // A certificate that is supplied is what a check goes by, whatever the names say.
        let misnamed = names_for(&[Id32([9; 32])]);
        let supplied = Chain::parse(CHAIN, Some(&misnamed)).unwrap();
        assert_eq!(supplied.input, whole.input);
        assert_eq!(supplied.issuer_index, Some(1));
        assert_eq!(supplied.named_issuer, None);
    }

    #[test]
    fn a_name_settles_the_issuer_only_when_it_is_one_issuers_alone() {
        let (leaf, _) = leaf_and_issuer();
        let wanted = &Chain::parse(CHAIN, None).unwrap().certificates[1].subject;
        let refusal = |pem: &str, names: &IssuerNames| {
            let chain = Chain::parse(pem.as_bytes(), Some(names)).unwrap();
            assert!(chain.input.is_none() && chain.named_issuer.is_none());
            chain.input_error.unwrap()
        };

        // Names for nobody the certificate has to do with.
        let stranger = include_str!("../tests/data/self-issued.pem");
        let (others, _) = IssuerNames::from_pem(stranger.as_bytes(), "a test", 0).unwrap();
        for bundle in [leaf.to_string(), [leaf, "\n", stranger].concat()] {
            let reason = refusal(&bundle, &others);
            assert!(reason.contains("have none called"), "{reason}");
            assert!(reason.contains(wanted.as_str()), "{reason}");
        }

        // Two keys under the one name: the certificate does not say which signed it.
        let twice = names_for(&[Id32([8; 32]), Id32([9; 32])]);
        let reason = refusal(leaf, &twice);
        assert!(reason.contains("have 2 called"), "{reason}");

        // What no check could speak to is turned away before any issuer is looked for.
        let reason = refusal(stranger, &others);
        assert!(reason.contains("self-issued"), "{reason}");
    }

    #[test]
    fn says_in_words_where_pem_text_is_cut_short() {
        let (leaf, _) = leaf_and_issuer();
        let cut = &leaf[..leaf.len() - 40];
        let error = Chain::parse(cut.as_bytes(), None).unwrap_err().to_string();
        assert!(
            error.contains("no -----END CERTIFICATE----- line"),
            "{error}"
        );
    }

    #[test]
    fn rejects_input_without_certificates() {
        assert!(Chain::parse(b"", None).is_err());
        assert!(Chain::parse(b"hello", None).is_err());
        assert!(
            Chain::parse(
                b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                None
            )
            .is_err()
        );
    }

    #[test]
    fn check_inputs_survive_a_trip_through_the_page() {
        let input = Chain::parse(CHAIN, None).unwrap().input.unwrap();
        let json = serde_json::to_string(&input).unwrap();
        assert_eq!(serde_json::from_str::<CheckInput>(&json).unwrap(), input);
    }

    #[test]
    fn plans_every_file_whose_coverage_reaches_an_sct() {
        let other = Id32([2; 32]);
        let files = [("a.filter", 1000), ("b.delta", 100), ("c.delta", 10)];
        let manifest = manifest(0, &files);
        let heads = BTreeMap::from([
            (
                "a.filter",
                Head::parse(&encode(&[(1, 50, 100)], 1)).unwrap(),
            ),
            (
                "b.delta",
                Head::parse(&encode(&[(1, 50, 200), (2, 0, 200)], 1)).unwrap(),
            ),
            (
                "c.delta",
                Head::parse(&encode(&[(1, 50, 300), (2, 0, 300)], 1)).unwrap(),
            ),
        ]);
        let planned = |scts: &[(Id32, u64)]| {
            let plan = plan(&input(0, scts), &manifest, |name| heads.get(name));
            serde_json::to_value(plan).unwrap()
        };

        // Old enough for every file to cover it.
        let all = planned(&[(LOG, 100)]);
        assert_eq!(all["files"], json!([0, 1, 2]));
        assert_eq!(all["total_bytes"], 1110);
        assert_eq!(all["scts"][0]["files"], json!([0, 1, 2]));
        assert_eq!(all["scts"][0]["miss"], json!(null));
        assert_eq!(all["scts"][0]["timestamp_ms"], 100);

        // Newer than the full filter: only the deltas built since.
        let recent = planned(&[(LOG, 101)]);
        assert_eq!(recent["files"], json!([1, 2]));
        assert_eq!(recent["total_bytes"], 110);

        // Files covering different SCTs are merged, in manifest order.
        let merged = planned(&[(other, 250), (LOG, 150)]);
        assert_eq!(merged["files"], json!([1, 2]));
        assert_eq!(merged["scts"][0]["files"], json!([2]));
        assert_eq!(merged["scts"][1]["files"], json!([1, 2]));

        let missed = planned(&[(LOG, 301), (LOG, 49), (Id32([3; 32]), 100)]);
        assert_eq!(missed["files"], json!([]));
        assert_eq!(missed["total_bytes"], 0);
        assert_eq!(
            missed["scts"][0]["miss"],
            json!({"reason": "too_new", "high_ms": 300})
        );
        assert_eq!(
            missed["scts"][1]["miss"],
            json!({"reason": "too_old", "low_ms": 50})
        );
        assert_eq!(
            missed["scts"][2]["miss"],
            json!({"reason": "log_not_covered"})
        );

        assert!(planned(&[])["files"].as_array().unwrap().is_empty());
    }

    #[test]
    fn plans_note_files_whose_coverage_is_unknown() {
        let manifest = manifest(0, &[("a.filter", 1000), ("b.delta", 100)]);
        let head = Head::parse(&encode(&[(1, 0, 100)], 1)).unwrap();
        let plan = plan(&input(0, &[(LOG, 10)]), &manifest, |name| {
            (name == "b.delta").then_some(&head)
        });
        assert_eq!(plan.files, [1]);
        assert_eq!(plan.files_unknown, 1);
    }

    #[test]
    fn queries_a_real_filter() {
        let bytes = filter(&[7, 9], 1000);
        let status = |serial, scts: &[(Id32, u64)]| query(&bytes, &input(serial, scts)).unwrap();

        assert_eq!(status(7, &[(LOG, 500)]), Status::Revoked);
        assert_eq!(status(9, &[(LOG, 1000)]), Status::Revoked);
        assert_eq!(status(8, &[(LOG, 0)]), Status::NotRevoked);
        assert_eq!(status(7, &[(LOG, 1001)]), Status::NotCovered);
        assert_eq!(status(7, &[]), Status::NotCovered);
        // One covered SCT is enough, wherever it sits in the list.
        assert_eq!(
            status(7, &[(Id32([5; 32]), 500), (LOG, 500)]),
            Status::Revoked
        );

        let mut stranger = input(7, &[(LOG, 500)]);
        stranger.issuer_spki_hash = Id32([0xbb; 32]);
        assert_eq!(query(&bytes, &stranger).unwrap(), Status::NotEnrolled);
    }

    #[test]
    fn rejects_files_that_are_not_filters() {
        let probe = input(7, &[(LOG, 500)]);
        assert!(query(b"", &probe).is_err());
        assert!(query(b"<html>404</html>", &probe).is_err());
        let bytes = filter(&[7], 1000);
        assert!(query(&bytes[..bytes.len() - 1], &probe).is_err());
    }

    #[test]
    fn aggregates_per_the_check_procedure() {
        use Status::*;
        assert_eq!(aggregate(&[]), Verdict::NotCovered);
        assert_eq!(aggregate(&[NotRevoked, NotRevoked]), Verdict::NotRevoked);
        // A revocation anywhere wins, whatever the other filters say.
        assert_eq!(
            aggregate(&[NotRevoked, NotEnrolled, Revoked, NotCovered]),
            Verdict::Revoked
        );
        // An inconclusive filter does not mask a conclusive one.
        assert_eq!(
            aggregate(&[NotEnrolled, NotCovered, NotRevoked]),
            Verdict::NotRevoked
        );
        assert_eq!(aggregate(&[NotEnrolled, NotEnrolled]), Verdict::NotEnrolled);
        assert_eq!(aggregate(&[NotCovered, NotEnrolled]), Verdict::NotEnrolled);
        assert_eq!(aggregate(&[NotCovered, NotCovered]), Verdict::Inconsistent);
    }
}
