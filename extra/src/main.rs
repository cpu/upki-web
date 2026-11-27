//! Fetches the optional extra data the upki-web landing page can use.
//!
//! The landing page works from a mirror's manifest and filter files alone, but filter files
//! identify CT logs and issuers only by hashes. This tool fetches the data that names them
//! and writes it where the page looks: the `extra` directory beside the page's scripts.
//!
//! It is meant to run from a timer, apart from whatever maintains the mirror. It reads the
//! mirror's files and writes none of them, and a site that never runs it loses only the names.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use clap::Parser;
use serde::Deserialize;
use upki_web::{IssuerNames, IssuerSet, Session};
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

/// Fetches the optional extra data the upki-web landing page can use: CT log names and issuer
/// names. Run it from a timer to keep them current.
#[derive(Debug, Parser)]
#[command(version)]
struct Options {
    /// The mirror directory: the one holding manifest.json and the filter files. It is only
    /// read, to learn which issuers need names.
    mirror_dir: PathBuf,

    /// Where to write the data: the directory the site serves as `extra`, beside the landing
    /// page's scripts. It is created if need be.
    out_dir: PathBuf,

    /// Timeout in seconds for each HTTP request.
    #[arg(long, default_value_t = 120)]
    http_timeout_secs: u64,
}

/// Where the two documents are fetched from.
struct Sources {
    log_list: String,
    /// What a decade is added to the end of, to name one of CCADB's reports.
    certificates: String,
}

impl Default for Sources {
    fn default() -> Self {
        Self {
            log_list: LOG_LIST_URL.to_string(),
            certificates: CERTIFICATES_URL.to_string(),
        }
    }
}

fn main() -> ExitCode {
    match run(&Options::parse(), &Sources::default()) {
        true => ExitCode::SUCCESS,
        false => ExitCode::FAILURE,
    }
}

/// Brings both files up to date, and says whether both now are.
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

    // The two files are independent, so a source that is down today costs only its own file,
    // which stays as the last run left it.
    let issuers_path = options.out_dir.join(ISSUERS_FILE);
    let updates = [
        (LOG_LIST_FILE, log_list(&agent, &sources.log_list)),
        (
            ISSUERS_FILE,
            issuers(
                &agent,
                &sources.certificates,
                &options.mirror_dir,
                &issuers_path,
            ),
        ),
    ];
    let mut ok = true;
    for (file, update) in updates {
        let path = options.out_dir.join(file);
        match update.and_then(|update| update.apply(&path)) {
            Ok(summary) => println!("{}: {summary}", path.display()),
            Err(error) => {
                eprintln!("{}: not updated: {error}", path.display());
                ok = false;
            }
        }
    }
    ok
}

/// What to do about one of the files, with a few words on what it holds.
enum Update {
    Replace(Vec<u8>, String),
    Keep(String),
}

impl Update {
    /// Carries the update out, and describes the file as it now stands.
    fn apply(self, path: &Path) -> Result<String, Box<dyn Error>> {
        match self {
            Self::Replace(contents, summary) if replace(path, &contents)? => Ok(summary),
            Self::Replace(_, summary) | Self::Keep(summary) => Ok(format!("unchanged, {summary}")),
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
    mirror: &Path,
    current: &Path,
) -> Result<Update, Box<dyn Error>> {
    let wanted = mirror_issuers(mirror)?;
    let known = fs::read(current)
        .ok()
        .and_then(|json| IssuerNames::parse(&json).ok());
    if let Some(known) = known.filter(|known| known.unnamed(&wanted) == 0) {
        return Ok(Update::Keep(format!(
            "the mirror's {} issuers are among the {} named",
            wanted.len(),
            known.len()
        )));
    }

    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs();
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

    let (mut names, skipped) = IssuerNames::from_pem(pem.as_bytes(), CERTIFICATES_SOURCE, now)?;
    let found = names.len();
    names.retain(&wanted);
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

/// The one column of CCADB's report this tool reads.
#[derive(Deserialize)]
struct Certificate {
    #[serde(rename = "X.509 Certificate (PEM)")]
    pem: String,
}

/// The issuers that the filter files listed in a mirror's manifest have data for.
fn mirror_issuers(mirror: &Path) -> Result<IssuerSet, Box<dyn Error>> {
    let read = |name: &str| {
        let path = mirror.join(name);
        fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))
    };

    let manifest = read("manifest.json")?;
    // The page's parser vouches for the filenames, which are about to become paths.
    Session::new().call("load_manifest", "{}", &manifest)?;
    let manifest = serde_json::from_slice::<Manifest>(&manifest)?;

    let mut issuers = IssuerSet::new();
    for file in manifest.files {
        issuers
            .add_file(&read(&file.filename)?)
            .map_err(|e| format!("cannot tell which issuers {} covers: {e}", file.filename))?;
    }
    Ok(issuers)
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
    partial.push(".partial");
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
        assert_eq!(
            names.unnamed(&mirror_issuers(&options.mirror_dir).unwrap()),
            0
        );

        // With every issuer named, a second run asks CCADB for nothing and rewrites nothing.
        let (reports, written) = (source.reports(), modified(&list));
        assert!(reports > 0);
        assert!(run(&options, &source.sources));
        assert_eq!(source.reports(), reports);
        assert_eq!(modified(&list), written);
        fs::remove_dir_all(dir).unwrap();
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
            http_timeout_secs: 10,
        }
    }

    fn modified(path: &Path) -> SystemTime {
        fs::metadata(path).unwrap().modified().unwrap()
    }

    /// The key hashes of the two certificates in [`CHAIN`].
    fn chain_keys() -> [[u8; 32]; 2] {
        let (names, _) = IssuerNames::from_pem(CHAIN.as_bytes(), "", 0).unwrap();
        let names = serde_json::from_str::<serde_json::Value>(&names.to_json()).unwrap();
        let keys = names["issuers"].as_object().unwrap().keys();
        let keys = keys.map(|hex| {
            core::array::from_fn(|byte| u8::from_str_radix(&hex[2 * byte..][..2], 16).unwrap())
        });
        keys.collect::<Vec<_>>().try_into().unwrap()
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
