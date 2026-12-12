//! Fetches the optional extra data the upki-web landing page can use.
//!
//! The landing page works from a mirror's manifest and filter files alone, but filter files
//! identify CT logs and issuers only by hashes. This tool fetches the data that names them,
//! and certificates to try the page's check with, and writes it all where the page looks: the
//! `extra` directory beside the page's scripts.
//!
//! It is meant to run from a timer, apart from whatever maintains the mirror. It reads the
//! mirror's files and writes none of them, and a site that never runs it loses only the names
//! and the examples.

use std::error::Error;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use std::{fs, io};

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use clap::Parser;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use serde::Deserialize;
use serde_json::{Value, json};
use upki_web::{IntermediateCatalog, IssuerNames, IssuerSet, Session};
use ureq::Agent;

/// Google's list of every CT log it knows, which the page reads as it comes. The page knows
/// both output files by the names given here: see `site/upki-web/mirror.js`.
const LOG_LIST_URL: &str = "https://www.gstatic.com/ct/log_list/v3/all_logs_list.json";
const LOG_LIST_FILE: &str = "ct-log-list.json";

/// CCADB's report of every CA certificate disclosed to it, as PEM. It comes a decade of
/// `notBefore` dates at a time, from the 1990s on, and adds up to about 21 MB.
///
/// The smaller report of intermediates in Mozilla's root program would not do: it leaves out
/// about one in twelve of the issuers that filter files cover.
const CERTIFICATES_URL: &str =
    "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificatePEMsCSVFormat?NotBeforeDecade=";
const FIRST_DECADE: u64 = 1990;
/// Where a person can find those reports, which is what the page links to.
const CERTIFICATES_SOURCE: &str = "https://www.ccadb.org/resources";
const ISSUERS_FILE: &str = "issuers.json";

/// The most of a response that will be read. The largest today is about 10 MB.
const RESPONSE_LIMIT: u64 = 128 << 20;

/// Certificates to try the page's check with: one that the mirror lists as revoked, and one
/// that it covers and does not. The page knows each file by the name given here, and offers
/// an example only where its file exists.
const EXAMPLES: &[Example] = &[
    Example {
        file: "example-revoked.pem",
        verdict: "revoked",
        sites: &[
            "revoked.x1.test-certs.letsencrypt.org",
            "revoked.x2.test-certs.letsencrypt.org",
            // Also from Let's Encrypt, but valid for 90 days where its own sites' are for a week.
            "revoked.badssl.com",
            "revoked-rsa-dv.ssl.com",
            "revoked.r6.roots.globalsign.com",
            "revoked.gtsr1.demosite.pki.goog",
        ],
    },
    Example {
        file: "example-not-revoked.pem",
        verdict: "not_revoked",
        sites: &[
            "valid.x1.test-certs.letsencrypt.org",
            "valid.x2.test-certs.letsencrypt.org",
            "test-dv-rsa.ssl.com",
            "valid.r6.roots.globalsign.com",
            "good.gtsr1.demosite.pki.goog",
        ],
    },
];

/// How long a website has to answer before the next is tried.
const SITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Fetches the optional extra data the upki-web landing page can use: CT log names, issuer
/// names, and certificates to try its check with. Run it from a timer to keep them current.
#[derive(Debug, Parser)]
#[command(version)]
struct Options {
    /// The mirror directory: the one holding manifest.json and the filter files. It is only
    /// read, to learn which issuers need names and what its files say of a certificate.
    mirror_dir: PathBuf,

    /// Where to write the data: the directory the site serves as `extra`, beside the landing
    /// page's scripts. It is created if need be.
    out_dir: PathBuf,

    /// Intermediate PEM mirror. Defaults to an intermediates directory beside the revocation mirror, if present.
    #[arg(long)]
    intermediates_dir: Option<PathBuf>,

    /// Timeout in seconds for each HTTP request.
    #[arg(long, default_value_t = 120)]
    http_timeout_secs: u64,
}

/// Where everything is fetched from.
struct Sources {
    log_list: String,
    /// What a decade is added to the end of, to name one of CCADB's reports.
    certificates: String,
    examples: &'static [Example],
    served: Served,
}

/// Asks a website for the certificate it serves and its issuer's, as PEM: see [`served_chain`].
type Served = Box<dyn Fn(&str) -> Result<String, Box<dyn Error>>>;

impl Default for Sources {
    fn default() -> Self {
        Self {
            log_list: LOG_LIST_URL.to_string(),
            certificates: CERTIFICATES_URL.to_string(),
            examples: EXAMPLES,
            served: Box::new(served_chain),
        }
    }
}

fn main() -> ExitCode {
    match run(&Options::parse(), &Sources::default()) {
        true => ExitCode::SUCCESS,
        false => ExitCode::FAILURE,
    }
}

/// Brings every file up to date, and says whether all of them now are.
fn run(options: &Options, sources: &Sources) -> bool {
    let agent = Agent::new_with_config(
        Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(options.http_timeout_secs)))
            .user_agent(concat!(
                env!("CARGO_PKG_NAME"),
                "/",
                env!("CARGO_PKG_VERSION")
            ))
            .build(),
    );

    // The files are independent, so a source that is down today costs only its own file,
    // which stays as the last run left it. The mirror is read once, for those that go by it.
    let mut mirror = Mirror::open(&options.mirror_dir).map_err(|error| error.to_string());
    let sibling = options.mirror_dir.with_file_name("intermediates");
    let intermediates = options
        .intermediates_dir
        .as_ref()
        .or_else(|| sibling.join("manifest.json").is_file().then_some(&sibling))
        .map(|dir| IntermediateCatalog::read(dir));
    let catalog = intermediates
        .as_ref()
        .and_then(|result| result.as_ref().ok());
    let issuers_path = options.out_dir.join(ISSUERS_FILE);
    let mut updates = vec![
        (LOG_LIST_FILE, log_list(&agent, &sources.log_list)),
        (
            ISSUERS_FILE,
            opened(&mut mirror).and_then(|mirror| {
                issuers(
                    &agent,
                    &sources.certificates,
                    &mirror.issuers,
                    &issuers_path,
                    catalog,
                )
            }),
        ),
    ];
    if let Some(result) = &intermediates {
        updates.push((
            "intermediates.json",
            match result {
                Ok(catalog) => serde_json::to_vec(catalog)
                    .map(|json| Update::Replace(json, "indexed intermediate certificates".into()))
                    .map_err(Into::into),
                Err(error) => Err(error.to_string().into()),
            },
        ));
    }
    for example in sources.examples {
        let current = options.out_dir.join(example.file);
        let update =
            opened(&mut mirror).map(|mirror| example.find(&sources.served, mirror, &current));
        updates.push((example.file, update));
    }

    let mut ok = true;
    for (file, update) in updates {
        let path = options.out_dir.join(file);
        let outcome = match update {
            Ok(update) => update.apply(&path),
            Err(error) => Err(format!("not updated: {error}").into()),
        };
        match outcome {
            Ok(summary) => println!("{}: {summary}", path.display()),
            Err(error) => {
                eprintln!("{}: {error}", path.display());
                ok = false;
            }
        }
    }
    ok
}

/// The mirror, or why it could not be read, for each file that goes by it.
fn opened(mirror: &mut Result<Mirror, String>) -> Result<&mut Mirror, Box<dyn Error>> {
    mirror.as_mut().map_err(|error| error.as_str().into())
}

/// What to do about one of the files, with a few words on what it holds, or on why there is
/// nothing for it to hold.
enum Update {
    Replace(Vec<u8>, String),
    Partial(Vec<u8>, String),
    Keep(String),
    Remove(String),
}

impl Update {
    /// Carries the update out, and describes the file as it now stands. A file there is
    /// nothing to put in is a run that fell short.
    fn apply(self, path: &Path) -> Result<String, Box<dyn Error>> {
        match self {
            Self::Replace(contents, summary) => {
                match replace(path, &contents).map_err(|e| format!("not updated: {e}"))? {
                    true => Ok(summary),
                    false => Ok(format!("unchanged, {summary}")),
                }
            }
            Self::Partial(contents, reason) => {
                replace(path, &contents)?;
                Err(reason.into())
            }
            Self::Keep(summary) => Ok(format!("unchanged, {summary}")),
            Self::Remove(reason) => match fs::remove_file(path) {
                Ok(()) => Err(format!("removed: {reason}").into()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    Err(format!("not written: {reason}").into())
                }
                Err(error) => Err(format!("could not be removed ({error}): {reason}").into()),
            },
        }
    }
}

/// Google's CT log list, exactly as served, once the page's own parser has accepted it.
fn log_list(agent: &Agent, url: &str) -> Result<Update, Box<dyn Error>> {
    let list = fetch(agent, url)?;
    let summary = Session::new().call("set_log_list", "{}", &list)?;
    let summary = serde_json::from_str::<LogListSummary>(&summary)?;
    let version = summary.version.as_deref().unwrap_or("unknown");
    let summary = format!("version {version} with {} logs", summary.logs);
    Ok(Update::Replace(list, summary))
}

/// What the page's parser reports about a CT log list.
#[derive(Deserialize)]
struct LogListSummary {
    version: Option<String>,
    logs: usize,
}

/// Names for the issuers in the mirror's filter files, and for no others.
///
/// CCADB knows several thousand CA keys and a mirror's files cover about a thousand of them,
/// so the names are cut down to those. That also says when there is nothing to fetch: a name
/// does not change, so once every issuer in the files has one the reports are left alone,
/// which is most runs.
fn issuers(
    agent: &Agent,
    reports: &str,
    wanted: &IssuerSet,
    current: &Path,
    catalog: Option<&IntermediateCatalog>,
) -> Result<Update, Box<dyn Error>> {
    let known = fs::read(current)
        .ok()
        .and_then(|json| IssuerNames::parse(&json).ok());
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs();
    let mut local = catalog.map(|catalog| catalog.issuer_names("the preload and CCADB", now));
    if let Some(names) = &mut local {
        if let Some(known) = &known {
            names.fill_missing(known.clone());
        }
        names.retain(wanted);
    }
    if let Some(names) = local
        .as_ref()
        .or(known.as_ref())
        .filter(|n| n.unnamed(wanted) == 0)
    {
        let summary = format!("all {} issuer keys named", wanted.len());
        return if known
            .as_ref()
            .is_some_and(|previous| names.same_names(previous))
        {
            Ok(Update::Keep(summary))
        } else {
            Ok(Update::Replace(names.to_json().into_bytes(), summary))
        };
    }
    let (mut names, skipped) = match report_names(agent, reports, now) {
        Ok(names) => names,
        Err(error) => {
            // CCADB may be unavailable on the very first run. Publish the names we already
            // have, including cached names for enrolled keys, and report the failed refresh.
            if let Some(names) = local
                && !names.is_empty()
                && !known
                    .as_ref()
                    .is_some_and(|previous| names.same_names(previous))
            {
                return Ok(Update::Partial(
                    names.to_json().into_bytes(),
                    format!(
                        "published {} of {} issuer names. CCADB refresh failed: {error}",
                        names.len(),
                        wanted.len()
                    ),
                ));
            }
            return Err(error);
        }
    };
    let found = names.len();
    if let Some(mut local) = local {
        local.fill_missing(names);
        names = local;
    }
    names.retain(wanted);
    let mut summary = format!(
        "{} of the mirror's {} issuers named, from {found} that CCADB knows",
        names.len(),
        wanted.len()
    );
    if skipped > 0 {
        summary.push_str(&format!(", {skipped} certificates could not be parsed"));
    }
    Ok(Update::Replace(names.to_json().into_bytes(), summary))
}

fn report_names(
    agent: &Agent,
    reports: &str,
    now: u64,
) -> Result<(IssuerNames, usize), Box<dyn Error>> {
    // Near enough for choosing decades: the report for one not yet begun is merely empty.
    let year = 1970 + now / (365 * 24 * 60 * 60);
    let mut pem = String::new();
    for decade in (FIRST_DECADE..=year).step_by(10) {
        let report = fetch(agent, &format!("{reports}{decade}"))?;
        for row in csv::Reader::from_reader(report.as_slice()).deserialize::<Certificate>() {
            let row = row.map_err(|e| format!("cannot read CCADB's report for {decade}: {e}"))?;
            pem.push_str(&row.pem);
            pem.push('\n');
        }
    }

    Ok(IssuerNames::from_pem(
        pem.as_bytes(),
        CERTIFICATES_SOURCE,
        now,
    )?)
}

/// The one column of CCADB's report this tool reads.
#[derive(Deserialize)]
struct Certificate {
    #[serde(rename = "X.509 Certificate (PEM)")]
    pem: String,
}

/// One kind of example certificate.
#[derive(Clone, Copy)]
struct Example {
    file: &'static str,
    /// What the page's check must make of a certificate for it to serve, as the core names
    /// its verdicts.
    verdict: &'static str,
    /// Websites that CAs keep for testing how clients treat their certificates, most preferred
    /// first.
    sites: &'static [&'static str],
}

impl Example {
    /// Looks for a certificate that the mirror answers for as this example wants.
    ///
    /// These sites replace their certificates every few days, and a new one comes out as "not
    /// covered" until the mirror's files catch up with it. So each is put through the page's
    /// own check before it is offered, and where no site has one that will do, the last run's
    /// stays for as long as it still does. Failing that there is to be no file: the page would
    /// offer it as something the mirror no longer says it is.
    fn find(&self, served: &Served, mirror: &mut Mirror, current: &Path) -> Update {
        for host in self.sites {
            let suitable = served(host).and_then(|pem| {
                mirror.check(&pem)?.suits(self)?;
                Ok(pem)
            });
            match suitable {
                Ok(pem) => {
                    let summary = format!("the certificate that {host} serves");
                    return Update::Replace(pem.into_bytes(), summary);
                }
                Err(error) => eprintln!("{}: not from {host}: {error}", current.display()),
            }
        }

        let kept = fs::read_to_string(current).is_ok_and(|pem| {
            mirror
                .check(&pem)
                .is_ok_and(|checked| checked.suits(self).is_ok())
        });
        match kept {
            true => Update::Keep("kept from an earlier run, as no site has one today".into()),
            false => Update::Remove(format!(
                "none of the {} sites tried serves a certificate that the mirror answers {:?} for",
                self.sites.len(),
                self.verdict.replace('_', " ")
            )),
        }
    }
}

/// A mirror's files, read as the page reads them.
struct Mirror {
    dir: PathBuf,
    /// The page's core, given the manifest and the head of every file: all that it plans a
    /// check from.
    core: Session,
    /// The manifest's filenames in manifest order, which is how a check's plan refers to them.
    files: Vec<String>,
    /// The issuers that the files have data for.
    issuers: IssuerSet,
}

impl Mirror {
    fn open(dir: &Path) -> Result<Self, Box<dyn Error>> {
        let mut mirror = Self {
            dir: dir.to_path_buf(),
            core: Session::new(),
            files: Vec::new(),
            issuers: IssuerSet::new(),
        };
        let manifest = mirror.read("manifest.json")?;
        // The page's parser vouches for the filenames, which are about to become paths.
        mirror.core.call("load_manifest", "{}", &manifest)?;
        for file in serde_json::from_slice::<Manifest>(&manifest)?.files {
            let bytes = mirror.read(&file.filename)?;
            mirror
                .issuers
                .add_file(&bytes)
                .map_err(|e| format!("cannot tell which issuers {} covers: {e}", file.filename))?;
            let head = json!({"filename": file.filename, "complete": true});
            mirror
                .core
                .call("add_head", &head.to_string(), &bytes)
                .map_err(|e| format!("cannot tell which logs {} covers: {e}", file.filename))?;
            mirror.files.push(file.filename);
        }
        Ok(mirror)
    }

    fn read(&self, name: &str) -> Result<Vec<u8>, Box<dyn Error>> {
        let path = self.dir.join(name);
        Ok(fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?)
    }

    /// Puts a certificate and its issuer through the page's own check: the same operations of
    /// the same core, in the order the page calls them.
    fn check(&mut self, pem: &str) -> Result<Checked, Box<dyn Error>> {
        let parsed = self.core.call("parse_chain", "{}", pem.as_bytes())?;
        let Parsed { chain, plan } = serde_json::from_str(&parsed)?;
        let (Some(input), Some(plan)) = (chain.input, plan) else {
            let reason = chain.input_error.unwrap_or_default();
            return Err(format!("it cannot be checked: {reason}").into());
        };

        let mut statuses = Vec::new();
        for index in plan.files {
            let filename = &self.files[index];
            let bytes = self.read(filename)?;
            let query = json!({"filename": filename, "input": input});
            let answer = self.core.call("query_filter", &query.to_string(), &bytes)?;
            let Answer { status } = serde_json::from_str(&answer)?;
            // A revocation in any file is final, as on the page.
            let revoked = status == "revoked";
            statuses.push(status);
            if revoked {
                break;
            }
        }
        let verdict = json!({"statuses": statuses}).to_string();
        let verdict = self.core.call("aggregate", &verdict, &[])?;
        let Verdict { verdict } = serde_json::from_str(&verdict)?;
        let misses = plan.scts.into_iter().filter_map(|sct| sct.miss);
        Ok(Checked {
            verdict,
            misses: misses.map(|miss| miss.reason).collect(),
        })
    }
}

/// What the page's check makes of a certificate.
struct Checked {
    verdict: String,
    /// Why each SCT that no file covers is not covered.
    misses: Vec<String>,
}

impl Checked {
    /// Whether this is the verdict `example` is an example of, and why not if it is not.
    fn suits(&self, example: &Example) -> Result<(), Box<dyn Error>> {
        if self.verdict == example.verdict {
            return Ok(());
        }
        let answer = format!(
            "the mirror answers {:?} for it",
            self.verdict.replace('_', " ")
        );
        let missed = |reason: &str| self.misses.iter().any(|miss| miss == reason);
        Err(match self.verdict.as_str() {
            "not_covered" if missed("too_new") => {
                format!("{answer}: it is newer than the mirror's coverage")
            }
            "not_covered" if missed("log_not_covered") => {
                format!("{answer}: the mirror does not cover its logs")
            }
            _ => answer,
        }
        .into())
    }
}

/// As much of a mirror's `manifest.json` as says which files to read.
#[derive(Deserialize)]
struct Manifest {
    files: Vec<ManifestFile>,
}

#[derive(Deserialize)]
struct ManifestFile {
    filename: String,
}

/// As much of what the core says of a chain as a check goes by.
#[derive(Deserialize)]
struct Parsed {
    chain: Chain,
    plan: Option<Plan>,
}

#[derive(Deserialize)]
struct Chain {
    /// The check inputs, which go back to the core as they came.
    input: Option<Value>,
    input_error: Option<String>,
}

#[derive(Deserialize)]
struct Plan {
    files: Vec<usize>,
    scts: Vec<PlannedSct>,
}

#[derive(Deserialize)]
struct PlannedSct {
    miss: Option<Miss>,
}

#[derive(Deserialize)]
struct Miss {
    reason: String,
}

#[derive(Deserialize)]
struct Answer {
    status: String,
}

#[derive(Deserialize)]
struct Verdict {
    verdict: String,
}

/// Asks a website for its certificate, as any TLS client would, and returns it with the
/// certificate the site sent after it, both as PEM. By convention the second is its issuer's,
/// and the check says so where it is not.
///
/// The site's certificate is verified in the usual way, which does not look at revocation: a
/// site that serves a revoked certificate on purpose must still show the certificate is its
/// own.
fn served_chain(host: &str) -> Result<String, Box<dyn Error>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = webpki_roots::TLS_SERVER_ROOTS.to_vec();
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(RootCertStore { roots })
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string())?;
    let mut tls = ClientConnection::new(Arc::new(config), name)?;

    let mut tcp = connect(host)?;
    while tls.is_handshaking() {
        tls.complete_io(&mut tcp)
            .map_err(|e| format!("the TLS handshake failed: {e}"))?;
    }
    let sent = tls.peer_certificates().unwrap_or_default();
    let chain = sent.iter().take(2).map(|der| pem(der)).collect();
    // Nothing more is wanted of the site, and it is no matter if it does not hear so.
    tls.send_close_notify();
    let _ = tls.complete_io(&mut tcp);
    Ok(chain)
}

/// Connects to a website's HTTPS port, at the first of its addresses to answer.
fn connect(host: &str) -> Result<TcpStream, Box<dyn Error>> {
    let addresses = (host, 443)
        .to_socket_addrs()
        .map_err(|e| format!("cannot look up its address: {e}"))?;
    let mut failure = "it has no address".to_string();
    for address in addresses {
        match TcpStream::connect_timeout(&address, SITE_TIMEOUT) {
            Ok(tcp) => {
                tcp.set_read_timeout(Some(SITE_TIMEOUT))?;
                tcp.set_write_timeout(Some(SITE_TIMEOUT))?;
                return Ok(tcp);
            }
            Err(error) => failure = error.to_string(),
        }
    }
    Err(format!("cannot connect: {failure}").into())
}

/// A certificate as PEM text.
fn pem(der: &[u8]) -> String {
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in BASE64_STANDARD.encode(der).as_bytes().chunks(64) {
        pem.extend(line.iter().map(|byte| char::from(*byte)));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

fn fetch(agent: &Agent, url: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut response = agent
        .get(url)
        .call()
        .map_err(|e| format!("cannot fetch {url}: {e}"))?;
    let body = response
        .body_mut()
        .with_config()
        .limit(RESPONSE_LIMIT)
        .read_to_vec()
        .map_err(|e| format!("cannot read the response from {url}: {e}"))?;
    Ok(body)
}

/// Puts `contents` at `path`, unless they are there already. Says whether it wrote anything.
///
/// The file appears whole or not at all, so the page never reads half of one, and a file that
/// has not changed keeps its modification time for HTTP caches to go by.
fn replace(path: &Path, contents: &[u8]) -> Result<bool, Box<dyn Error>> {
    if fs::read(path).is_ok_and(|existing| existing == contents) {
        return Ok(false);
    }
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut partial = path.as_os_str().to_owned();
    partial.push(format!(".{}.partial", std::process::id()));
    fs::write(&partial, contents)?;
    fs::rename(&partial, path)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use super::*;

    /// The chain the page's own tests use: a leaf and the CA that issued it.
    const CHAIN: &str = include_str!("../../tests/data/example-com.pem");
    const LOG_LIST: &str =
        r#"{"version": "1.2", "log_list_timestamp": "2026-01-01T00:00:00Z", "operators": []}"#;

    #[test]
    fn names_the_mirrors_issuers_and_fetches_no_more_once_it_has() {
        let dir = scratch("names");
        let [named, _] = chain_keys();
        mirror(&dir.join("mirror"), &[named]);
        let source = serve(Some(LOG_LIST));
        let options = options(&dir);

        assert!(run(&options, &source.sources));
        let list = options.out_dir.join(LOG_LIST_FILE);
        assert_eq!(fs::read_to_string(&list).unwrap(), LOG_LIST);
        // CCADB's report names both keys of the chain. Only the mirror's is kept.
        let names = IssuerNames::parse(&fs::read(options.out_dir.join(ISSUERS_FILE)).unwrap());
        let names = names.unwrap();
        assert_eq!(names.len(), 1);
        let covered = Mirror::open(&options.mirror_dir).unwrap().issuers;
        assert_eq!(names.unnamed(&covered), 0);

        // With every issuer named, a second run asks CCADB for nothing and rewrites nothing.
        let (reports, written) = (source.reports(), modified(&list));
        assert!(reports > 0);
        assert!(run(&options, &source.sources));
        assert_eq!(source.reports(), reports);
        assert_eq!(modified(&list), written);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn catalogs_verified_bundles_and_names_local_keys_without_a_ccadb_report() {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        use sha2::{Digest, Sha256};

        let dir = scratch("preload");
        let options = options(&dir);
        let preload = dir.join("intermediates");
        fs::create_dir(&preload).unwrap();
        let der = CertificateDer::pem_slice_iter(CHAIN.as_bytes())
            .nth(1)
            .unwrap()
            .unwrap();
        let fingerprint = hex_digest(&der);
        let filename = format!("{}.pem", &fingerprint[..2]);
        let pem = pem(&der);
        let entry =
            json!({"filename": filename, "size": pem.len(), "hash": hex_digest(pem.as_bytes())});
        fs::write(
            preload.join("manifest.json"),
            json!({"generated_at": 1, "files": [entry]}).to_string(),
        )
        .unwrap();
        fs::write(preload.join(&filename), &pem).unwrap();
        let names = IssuerNames::from_pem(pem.as_bytes(), "", 0)
            .unwrap()
            .0
            .to_json();
        let names: Value = serde_json::from_str(&names).unwrap();
        let key = names["issuers"].as_object().unwrap().keys().next().unwrap();
        mirror(&options.mirror_dir, &[unhex(key).try_into().unwrap()]);
        let source = serve(Some(LOG_LIST));
        assert!(run(&options, &source.sources));
        assert_eq!(source.reports(), 0);
        let path = options.out_dir.join("intermediates.json");
        let written = fs::read(&path).unwrap();
        let catalog: Value = serde_json::from_slice(&written).unwrap();
        assert_eq!(catalog["certificates"][&fingerprint]["spki_sha256"], *key);
        assert!(catalog["keys"][key].is_string());
        // A first run with one local and one unknown issuer publishes the local name even
        // if the broader report is unavailable.
        let names_path = options.out_dir.join(ISSUERS_FILE);
        fs::remove_file(&names_path).unwrap();
        mirror(
            &options.mirror_dir,
            &[unhex(key).try_into().unwrap(), [42; 32]],
        );
        let mut unavailable = serve(Some(LOG_LIST));
        unavailable.sources.certificates = format!("{}/missing/", unavailable.sources.log_list);
        assert!(!run(&options, &unavailable.sources));
        let names: Value = serde_json::from_slice(&fs::read(&names_path).unwrap()).unwrap();
        assert!(names["issuers"][key]["subject"].is_string());
        fs::write(preload.join(filename), "").unwrap();
        assert!(!run(&options, &source.sources));
        assert_eq!(fs::read(path).unwrap(), written);
        fs::remove_dir_all(dir).unwrap();

        fn hex_digest(bytes: &[u8]) -> String {
            format!("{:x}", Sha256::digest(bytes))
        }
    }

    #[test]
    fn a_source_that_is_down_costs_only_its_own_file() {
        let dir = scratch("down");
        let [named, other] = chain_keys();
        mirror(&dir.join("mirror"), &[named, other]);
        let options = options(&dir);
        let list = options.out_dir.join(LOG_LIST_FILE);
        fs::create_dir_all(&options.out_dir).unwrap();
        fs::write(&list, "the last run's").unwrap();

        // No log list to be had: the run fails, the old list stays, and the names are written.
        assert!(!run(&options, &serve(None).sources));
        assert_eq!(fs::read_to_string(&list).unwrap(), "the last run's");
        let names = fs::read(options.out_dir.join(ISSUERS_FILE)).unwrap();
        assert_eq!(IssuerNames::parse(&names).unwrap().len(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn keeps_a_log_list_the_page_could_not_read_out() {
        let dir = scratch("unreadable");
        mirror(&dir.join("mirror"), &[chain_keys()[0]]);
        let options = options(&dir);

        assert!(!run(&options, &serve(Some("not a log list")).sources));
        assert!(!options.out_dir.join(LOG_LIST_FILE).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    const REVOKED: Example = Example {
        file: "revoked.pem",
        verdict: "revoked",
        sites: &["down.example", "up.example"],
    };
    const NOT_REVOKED: Example = Example {
        file: "not-revoked.pem",
        verdict: "not_revoked",
        sites: &["up.example"],
    };

    /// One website that serves [`CHAIN`], and none other that answers.
    fn up_example(host: &str) -> Result<String, Box<dyn Error>> {
        match host {
            "up.example" => Ok(CHAIN.to_string()),
            _ => Err("no answer".into()),
        }
    }

    #[test]
    fn a_certificate_is_an_example_of_what_the_mirror_says_of_it() {
        let dir = scratch("examples");
        let options = options(&dir);
        let sources = Sources {
            examples: &[REVOKED, NOT_REVOKED],
            served: Box::new(up_example),
            ..serve(Some(LOG_LIST)).sources
        };
        let [revoked, not_revoked] = [REVOKED, NOT_REVOKED].map(|e| options.out_dir.join(e.file));

        // The mirror lists the certificate as revoked, so that is all it is an example of.
        // The run falls short by the other example.
        covering_mirror(&options.mirror_dir, true);
        assert!(!run(&options, &sources));
        assert_eq!(fs::read_to_string(&revoked).unwrap(), CHAIN);
        assert!(!not_revoked.exists());

        // Once the mirror says otherwise, the page is not left offering what it was.
        covering_mirror(&options.mirror_dir, false);
        assert!(!run(&options, &sources));
        assert!(!revoked.exists());
        assert_eq!(fs::read_to_string(&not_revoked).unwrap(), CHAIN);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_example_stays_while_no_site_has_another_and_the_mirror_still_agrees() {
        let dir = scratch("kept");
        let options = options(&dir);
        covering_mirror(&options.mirror_dir, true);
        let example = options.out_dir.join(REVOKED.file);
        let source = serve(Some(LOG_LIST)).sources;
        let sources = |served: Served| Sources {
            log_list: source.log_list.clone(),
            certificates: source.certificates.clone(),
            examples: &[REVOKED],
            served,
        };

        assert!(run(&options, &sources(Box::new(up_example))));
        let written = modified(&example);

        // With every site down the run still succeeds, on the example it has.
        let down = || sources(Box::new(|_| Err("no answer".into())));
        assert!(run(&options, &down()));
        assert_eq!(fs::read_to_string(&example).unwrap(), CHAIN);
        assert_eq!(modified(&example), written);

        // Not once the mirror stops calling it revoked, though.
        covering_mirror(&options.mirror_dir, false);
        assert!(!run(&options, &down()));
        assert!(!example.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn writes_pem_that_reads_back_as_the_certificate() {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject;

        let read = |pem: &str| {
            CertificateDer::pem_slice_iter(pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        let certificates = read(CHAIN);
        assert_eq!(certificates.len(), 2);
        let written = certificates.iter().map(|der| pem(der)).collect::<String>();
        assert_eq!(read(&written), certificates);
        assert!(written.lines().all(|line| line.len() <= 64));
    }

    /// An empty directory for one test.
    fn scratch(test: &str) -> PathBuf {
        let name = format!("upki-web-extra-{}-{test}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn options(dir: &Path) -> Options {
        Options {
            mirror_dir: dir.join("mirror"),
            out_dir: dir.join("extra"),
            intermediates_dir: None,
            http_timeout_secs: 10,
        }
    }

    fn modified(path: &Path) -> SystemTime {
        fs::metadata(path).unwrap().modified().unwrap()
    }

    /// The key hashes of the two certificates in [`CHAIN`].
    fn chain_keys() -> [[u8; 32]; 2] {
        let (names, _) = IssuerNames::from_pem(CHAIN.as_bytes(), "", 0).unwrap();
        let names = serde_json::from_str::<Value>(&names.to_json()).unwrap();
        let keys = names["issuers"].as_object().unwrap().keys();
        let keys = keys.map(|hex| unhex(hex).try_into().unwrap());
        keys.collect::<Vec<_>>().try_into().unwrap()
    }

    /// The bytes that the core wrote as hex.
    fn unhex(hex: &str) -> Vec<u8> {
        let byte = |at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
        (0..hex.len()).step_by(2).map(byte).collect()
    }

    /// Writes a mirror of one real filter file that covers the first certificate of [`CHAIN`],
    /// and lists it as revoked or does not.
    fn covering_mirror(dir: &Path, revoked: bool) {
        use clubcard::builder::{ApproximateRibbon, ClubcardBuilder, ExactRibbon};
        use clubcard_crlite::builder::CRLiteBuilderItem;
        use clubcard_crlite::{
            CRLiteClubcard, CRLiteCoverage, CRLiteQuery, Encoding, IssuerSpkiHash,
        };
        use sha2::{Digest, Sha256};

        // What a check of the chain goes by: its issuer's key, its serial and its SCTs.
        let parsed = Session::new().call("parse_chain", "{}", CHAIN.as_bytes());
        let input = &serde_json::from_str::<Value>(&parsed.unwrap()).unwrap()["chain"]["input"];
        let bytes = |hex: &Value| unhex(hex.as_str().unwrap());
        let issuer = IssuerSpkiHash(bytes(&input["issuer_spki_hash"]).try_into().unwrap());
        let leaf = bytes(&input["serial"]);

        // The issuer's certificates: the leaf, and a few more with one revoked among them, as
        // a filter must have something to list.
        let serials = (0..8).map(|serial| vec![serial]).chain([leaf.clone()]);
        let serials = serials.collect::<Vec<_>>();
        let listed = |serial: &Vec<u8>| *serial == [7] || (revoked && *serial == leaf);
        let item = |serial: &Vec<u8>| match listed(serial) {
            true => CRLiteBuilderItem::revoked(issuer, serial.clone()),
            false => CRLiteBuilderItem::not_revoked(issuer, serial.clone()),
        };

        let mut builder = ClubcardBuilder::new();
        let mut approx = builder.new_approx_builder(&issuer.0);
        for serial in serials.iter().filter(|serial| listed(serial)) {
            approx.insert(item(serial));
        }
        approx.set_universe_size(serials.len());
        builder.collect_approx_ribbons(vec![ApproximateRibbon::from(approx)]);
        let mut exact = builder.new_exact_builder(&issuer.0);
        for serial in &serials {
            exact.insert(item(serial));
        }
        builder.collect_exact_ribbons(vec![ExactRibbon::from(exact)]);

        // Each of the leaf's logs is covered as far as its SCT, and no further.
        let logs = input["scts"].as_array().unwrap().iter().map(|sct| {
            json!({
                "LogID": BASE64_STANDARD.encode(bytes(&sct["log_id"])),
                "MinTimestamp": 0,
                "MaxTimestamp": sct["timestamp_ms"],
                "MMD": 0,
                "MinEntry": 0,
            })
        });
        let logs = Value::from_iter(logs).to_string();
        let coverage = CRLiteCoverage::from_mozilla_ct_logs_json(logs.as_bytes());
        let filter = CRLiteClubcard::from(builder.build::<CRLiteQuery<'_>>(coverage, ()))
            .to_bytes(Encoding::V4)
            .unwrap();

        let hash = Sha256::digest(&filter);
        let hash = hash.iter().map(|byte| format!("{byte:02x}"));
        let manifest = json!({
            "generated_at": 0,
            "files": [{"filename": "a.filter", "size": filter.len(), "hash": hash.collect::<String>()}],
        });
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("a.filter"), filter).unwrap();
        fs::write(dir.join("manifest.json"), manifest.to_string()).unwrap();
    }

    /// Writes a mirror of one filter file with data for `issuers`. Only the front of the file
    /// is there, which is all this tool reads of one.
    fn mirror(dir: &Path, issuers: &[[u8; 32]]) {
        // A version 4 head with an empty coverage table, then the per-issuer index.
        let mut filter = vec![4, 0, 0, 0];
        filter.extend(u32::try_from(issuers.len()).unwrap().to_be_bytes());
        for issuer in issuers {
            filter.extend(issuer);
            // The parameters of the issuer's filters, and a count of no exceptions.
            filter.extend([0; 4 + 1 + 4 + 4 + 4 + 1 + 2]);
        }
        let manifest = serde_json::json!({
            "generated_at": 0,
            "files": [{"filename": "a.filter", "size": filter.len(), "hash": "00".repeat(32)}],
        });
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("a.filter"), filter).unwrap();
        fs::write(dir.join("manifest.json"), manifest.to_string()).unwrap();
    }

    /// Somewhere to fetch from that is not the internet.
    struct Source {
        sources: Sources,
        reports: Arc<AtomicUsize>,
    }

    impl Source {
        /// How many of CCADB's reports have been asked for.
        fn reports(&self) -> usize {
            self.reports.load(Ordering::SeqCst)
        }
    }

    /// Serves `log_list`, or no log list at all, and a report of the certificates in [`CHAIN`]
    /// for every decade.
    fn serve(log_list: Option<&'static str>) -> Source {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let reports = Arc::new(AtomicUsize::new(0));
        let served = reports.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
                let request = lines.next().unwrap().unwrap();
                // Read the request out before answering, or closing would reset the connection.
                lines.find(|line| line.as_ref().is_ok_and(|line| line.is_empty()));
                let body = match request.split(' ').nth(1).unwrap() {
                    "/log-list" => log_list.map(|list| list.as_bytes().to_vec()),
                    path if path.starts_with("/reports?decade=") => {
                        served.fetch_add(1, Ordering::SeqCst);
                        Some(report())
                    }
                    _ => None,
                };
                let (status, body) = match body {
                    Some(body) => ("200 OK", body),
                    None => ("404 Not Found", Vec::new()),
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(head.as_bytes()).unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        Source {
            sources: Sources {
                log_list: format!("{base}/log-list"),
                certificates: format!("{base}/reports?decade="),
                // Examples are for the tests that are about them.
                examples: &[],
                served: Box::new(|host| Err(format!("{host} is not for a test to reach").into())),
            },
            reports,
        }
    }

    /// The certificates of [`CHAIN`] as CCADB reports them: a row each, PEM in one column.
    fn report() -> Vec<u8> {
        let mut report = csv::Writer::from_writer(Vec::new());
        report
            .write_record(["CA Owner", "X.509 Certificate (PEM)"])
            .unwrap();
        for certificate in CHAIN.split_inclusive("-----END CERTIFICATE-----") {
            if certificate.contains("BEGIN CERTIFICATE") {
                report
                    .write_record(["Example", certificate.trim()])
                    .unwrap();
            }
        }
        report.into_inner().unwrap()
    }
}
