//! The page's view of one mirror, and the operations it can ask of it.

use std::collections::BTreeMap;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::Error;
use crate::check::{self, Chain, CheckInput, Status};
use crate::head::{Head, HeadError, IssuerIndex};
use crate::inspect;
use crate::intermediates::{self, IntermediateCatalog};
use crate::issuers::IssuerNames;
use crate::logs::LogList;
use crate::manifest::{Manifest, ManifestFile};
use crate::overview;
use crate::types::{Id32, Ms};

/// Everything the page has loaded about a mirror so far.
///
/// A session starts empty and fills in as the page fetches: the manifest, then the head of
/// each filter file, then whatever else can be had. Every operation works with what has
/// arrived, so the page can render as it goes.
#[derive(Default)]
pub struct Session {
    manifest: Option<Manifest>,
    /// By filename, as are the two maps after it.
    heads: BTreeMap<String, Head>,
    head_errors: BTreeMap<String, String>,
    indexes: BTreeMap<String, IssuerIndex>,
    log_list: Option<LogList>,
    issuer_names: Option<IssuerNames>,
    intermediate_manifest: Option<Manifest>,
    catalog: Option<IntermediateCatalog>,
}

impl Session {
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs the operation named `op`, returning a JSON document.
    ///
    /// `params` is a JSON object of named arguments, and `blob` carries the one binary
    /// argument an operation may take. The operations are:
    ///
    /// | `op` | `params` | `blob` | result |
    /// | --- | --- | --- | --- |
    /// | `load_manifest` | | `manifest.json` | `{files}` |
    /// | `add_head` | `filename`, `complete` | the first bytes of that file | `{loaded: true}` or `{loaded: false, needed}` |
    /// | `add_issuers` | `filename`, `complete` | the first bytes of that file | `{loaded: true, issuers, encoded_serials, ...}` or `{loaded: false, needed}` |
    /// | `load_intermediate_manifest` | | the intermediate manifest | `{generated_at_ms, sync_interval_ms, files}` |
    /// | `set_intermediate_catalog` | | the optional catalog | `{certificates, keys}` |
    /// | `inspect_bundle` | `filename` | a complete PEM bundle | certificate records by fingerprint |
    /// | `issuer_enrolled` | `filename`, `issuer` | | `{enrolled}` for a previously read index |
    /// | `issuer_changes` | `filename` | | `{previous, added, removed}` |
    /// | `set_log_list` | | Google's v3 CT log list | `{version, timestamp_ms, logs}` |
    /// | `set_issuer_names` | | an [`IssuerNames`] document | `{issuers, generated_at_ms, source}` |
    /// | `overview` | `now_ms` | | the mirror overview |
    /// | `inspect_file` | `filename` | the whole file | the file's inspection |
    /// | `parse_chain` | | PEM certificates | `{chain, plan}` |
    /// | `query_filter` | `filename`, `input` | the whole file | `{status}` |
    /// | `aggregate` | `statuses` | | `{verdict}` |
    /// | `version` | | | the version of upki-web this core was built from |
    pub fn call(&mut self, op: &str, params: &str, blob: &[u8]) -> Result<String, Error> {
        let result = match op {
            "load_intermediate_manifest" => {
                let manifest = intermediates::manifest(blob)?;
                let result = json!({
                    "generated_at_ms": manifest.generated_at(),
                    "sync_interval_ms": overview::DEFAULT_SYNC_INTERVAL_MS,
                    "files": manifest.files,
                });
                self.intermediate_manifest = Some(manifest);
                self.catalog = None;
                result
            }
            "set_intermediate_catalog" => {
                let manifest = self
                    .intermediate_manifest
                    .as_ref()
                    .ok_or("no intermediate manifest has been loaded")?;
                let catalog = IntermediateCatalog::parse(blob, manifest)?;
                let result =
                    json!({"certificates": catalog.certificates, "keys": catalog.keys.len()});
                self.catalog = Some(catalog);
                result
            }
            "inspect_bundle" => {
                let Filename { filename } = parse(params)?;
                let (_, file) = self
                    .intermediate_manifest
                    .as_ref()
                    .and_then(|m| m.file(&filename))
                    .ok_or_else(|| format!("{filename:?} is not in the intermediate manifest"))?;
                let mut bundle = IntermediateCatalog::default();
                bundle.add_bundle(file, blob)?;
                json!(bundle.certificates)
            }
            "issuer_enrolled" => {
                let Enrollment { filename, issuer } = parse(params)?;
                let index = self
                    .indexes
                    .get(&filename)
                    .ok_or("the clubcard issuer index has not been read")?;
                json!({"enrolled": index.issuers.binary_search(&issuer).is_ok()})
            }
            "load_manifest" => self.load_manifest(blob)?,
            "add_head" => self.add_head(parse(params)?, blob)?,
            "add_issuers" => self.add_issuers(parse(params)?, blob)?,
            "issuer_changes" => self.issuer_changes(parse(params)?)?,
            "set_log_list" => self.set_log_list(blob)?,
            "set_issuer_names" => self.set_issuer_names(blob)?,
            "overview" => self.overview(parse(params)?)?,
            "inspect_file" => self.inspect_file(parse(params)?, blob)?,
            "parse_chain" => self.parse_chain(blob)?,
            "query_filter" => self.query_filter(parse(params)?, blob)?,
            "aggregate" => aggregate(parse(params)?),
            "version" => json!(env!("CARGO_PKG_VERSION")),
            _ => return Err(format!("unknown operation {op:?}").into()),
        };
        Ok(result.to_string())
    }

    /// Starts over with a new manifest, keeping the log list and issuer names, which do not
    /// come from it.
    fn load_manifest(&mut self, json: &[u8]) -> Result<Value, Error> {
        let manifest = Manifest::parse(json)?;
        let files = manifest.files.len();
        *self = Self {
            manifest: Some(manifest),
            log_list: self.log_list.take(),
            issuer_names: self.issuer_names.take(),
            intermediate_manifest: self.intermediate_manifest.take(),
            catalog: self.catalog.take(),
            ..Self::default()
        };
        Ok(json!({"files": files}))
    }

    fn add_head(&mut self, params: Prefix, prefix: &[u8]) -> Result<Value, Error> {
        let filename = self.file(&params.filename)?.1.filename.clone();
        match Head::parse(prefix) {
            Ok(head) => {
                self.head_errors.remove(&filename);
                self.heads.insert(filename, head);
                Ok(json!({"loaded": true}))
            }
            Err(HeadError::Short { needed }) if !params.complete => {
                Ok(json!({"loaded": false, "needed": needed}))
            }
            // Kept as well as returned, so that the overview can say which file it was.
            Err(error) => {
                let error = Error::from(error);
                self.heads.remove(&filename);
                self.head_errors.insert(filename, error.to_string());
                Err(error)
            }
        }
    }

    fn add_issuers(&mut self, params: Prefix, prefix: &[u8]) -> Result<Value, Error> {
        let filename = self.file(&params.filename)?.1.filename.clone();
        match IssuerIndex::parse(prefix) {
            Ok(index) => {
                let summary = json!({
                    "loaded": true,
                    "issuers": index.issuers.len(),
                    "encoded_serials": index.encoded_serials,
                    "inverted_issuers": index.inverted_issuers,
                    "inverted_serials": index.inverted_serials,
                });
                self.indexes.insert(filename, index);
                Ok(summary)
            }
            Err(HeadError::Short { needed }) if !params.complete => {
                // The file's head, read earlier, says how long the index is. Asking for that
                // much at once saves the page from finding out a request at a time.
                let index_end = self.heads.get(&filename).map_or(0, Head::index_end);
                Ok(json!({"loaded": false, "needed": needed.max(index_end)}))
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Compares the issuers a file has data for with those of the file before it in the
    /// manifest. Both files' issuers must have been read with `add_issuers`.
    fn issuer_changes(&self, params: Filename) -> Result<Value, Error> {
        let manifest = self.manifest()?;
        let (index, file) = self.file(&params.filename)?;
        let Some(previous) = index.checked_sub(1).map(|index| &manifest.files[index]) else {
            return Err(format!("no file comes before {}", file.filename).into());
        };
        let issuers = |file: &ManifestFile| match self.indexes.get(&file.filename) {
            Some(index) => Ok(index.issuers.as_slice()),
            None => Err(Error::from(format!(
                "the per-issuer index of {} has not been read",
                file.filename
            ))),
        };
        let (these, those) = (issuers(file)?, issuers(previous)?);

        // Each issuer goes out with its name, where the site supplied one.
        let names = self.issuer_names.as_ref();
        let only_in = |list: &[Id32], other: &[Id32]| {
            list.iter()
                .filter(|issuer| other.binary_search(issuer).is_err())
                .map(|issuer| {
                    let subject = names.and_then(|names| names.subject(issuer));
                    json!({"issuer": issuer, "subject": subject})
                })
                .collect::<Vec<_>>()
        };
        Ok(json!({
            "previous": previous.filename,
            "added": only_in(these, those),
            "removed": only_in(those, these),
        }))
    }

    fn set_log_list(&mut self, json: &[u8]) -> Result<Value, Error> {
        let list = self.log_list.insert(LogList::parse(json)?);
        Ok(json!(list.summary()))
    }

    fn set_issuer_names(&mut self, json: &[u8]) -> Result<Value, Error> {
        let names = self.issuer_names.insert(IssuerNames::parse(json)?);
        Ok(json!({
            "issuers": names.len(),
            "generated_at_ms": Ms(names.generated_at.saturating_mul(1000)),
            "source": names.source,
        }))
    }

    fn overview(&self, params: Now) -> Result<Value, Error> {
        Ok(json!(overview::build(
            self.manifest()?,
            &self.heads,
            &self.head_errors,
            self.log_list.as_ref(),
            params.now_ms,
        )))
    }

    fn inspect_file(&self, params: Filename, bytes: &[u8]) -> Result<Value, Error> {
        // A file the manifest does not list can still be inspected, with nothing to compare.
        let expected = self.file(&params.filename).ok().map(|(_, file)| file);
        let names = self.issuer_names.as_ref();
        Ok(json!(inspect::inspect(bytes, expected, names)?))
    }

    fn parse_chain(&self, pem: &[u8]) -> Result<Value, Error> {
        let chain = Chain::parse(pem, self.catalog.as_ref())?;
        let plan = chain
            .input
            .as_ref()
            .zip(self.manifest.as_ref())
            .map(|(input, manifest)| check::plan(input, manifest, |name| self.heads.get(name)));
        Ok(json!({"chain": chain, "plan": plan}))
    }

    fn query_filter(&self, params: QueryFilter, bytes: &[u8]) -> Result<Value, Error> {
        // A file that does not match the manifest is not the file the plan selected, and its
        // answer would mean nothing.
        let (_, file) = self.file(&params.filename)?;
        if file.hash != Id32::sha256(bytes) {
            return Err(format!(
                "{} does not match the SHA-256 in the manifest",
                params.filename
            )
            .into());
        }
        Ok(json!({"status": check::query(bytes, &params.input)?}))
    }

    fn manifest(&self) -> Result<&Manifest, Error> {
        self.manifest
            .as_ref()
            .ok_or_else(|| "no manifest has been loaded".into())
    }

    /// The manifest's entry for `filename`, and its position among the entries.
    fn file(&self, filename: &str) -> Result<(usize, &ManifestFile), Error> {
        self.manifest()?
            .file(filename)
            .ok_or_else(|| format!("{filename:?} is not in the manifest").into())
    }
}

fn aggregate(params: Aggregate) -> Value {
    json!({"verdict": check::aggregate(&params.statuses)})
}

fn parse<T: DeserializeOwned>(params: &str) -> Result<T, Error> {
    serde_json::from_str(params).map_err(|e| format!("invalid parameters: {e}").into())
}

/// The front of a file, as much as the page has fetched.
#[derive(Deserialize)]
struct Prefix {
    filename: String,
    /// Whether the blob is the entire file, so that asking for more bytes is pointless.
    complete: bool,
}

#[derive(Deserialize)]
struct Now {
    now_ms: Ms,
}

#[derive(Deserialize)]
struct Filename {
    filename: String,
}

#[derive(Deserialize)]
struct Enrollment {
    filename: String,
    issuer: Id32,
}

#[derive(Deserialize)]
struct QueryFilter {
    filename: String,
    input: CheckInput,
}

#[derive(Deserialize)]
struct Aggregate {
    statuses: Vec<Status>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::tests::{CHAIN, ISSUER, LOG, filter};
    use crate::head::tests::{encode, encode_issuer};
    use crate::logs::tests::log_list;

    /// A session over a two-file mirror of real filters: serial 7 is revoked in the full
    /// filter, which covers `LOG` up to 1000, and serial 9 in the delta, which covers it up to
    /// 2000.
    fn session() -> (Session, [Vec<u8>; 2]) {
        let files = [filter(&[7], 1000), filter(&[9], 2000)];
        (session_over(&files), files)
    }

    /// A session whose manifest lists `files` as a full filter and a delta on it.
    fn session_over(files: &[Vec<u8>; 2]) -> Session {
        let entry = |name: &str, bytes: &[u8]| json!({"filename": name, "size": bytes.len(), "hash": Id32::sha256(bytes)});
        let manifest = json!({
            "generated_at": 3,
            "files": [entry("a.filter", &files[0]), entry("b.filter.delta", &files[1])],
        });

        let mut session = Session::new();
        let loaded = call(
            &mut session,
            "load_manifest",
            json!({}),
            manifest.to_string().as_bytes(),
        );
        assert_eq!(loaded, json!({"files": 2}));
        session
    }

    fn call(session: &mut Session, op: &str, params: Value, blob: &[u8]) -> Value {
        try_call(session, op, params, blob).unwrap()
    }

    fn try_call(
        session: &mut Session,
        op: &str,
        params: Value,
        blob: &[u8],
    ) -> Result<Value, String> {
        match session.call(op, &params.to_string(), blob) {
            Ok(json) => Ok(serde_json::from_str(&json).unwrap()),
            Err(error) => Err(error.to_string()),
        }
    }

    fn add_heads(session: &mut Session, files: &[Vec<u8>; 2]) {
        for (name, bytes) in ["a.filter", "b.filter.delta"].iter().zip(files) {
            let params = json!({"filename": name, "complete": false});
            assert_eq!(
                call(session, "add_head", params, &bytes[..64]),
                json!({"loaded": true})
            );
        }
    }

    #[test]
    fn heads_load_from_a_prefix_or_ask_for_more() {
        let (mut session, files) = session();
        let params = |complete| json!({"filename": "a.filter", "complete": complete});

        // Coverage of one log needs 4 + 48 + 4 bytes.
        let short = call(&mut session, "add_head", params(false), &files[0][..20]);
        assert_eq!(short, json!({"loaded": false, "needed": 56}));
        let exact = call(&mut session, "add_head", params(false), &files[0][..56]);
        assert_eq!(exact, json!({"loaded": true}));

        // When the bytes on offer are the whole file, running short is an error, and the
        // overview says which file it happened to.
        let truncated = try_call(&mut session, "add_head", params(true), &files[0][..20]);
        assert!(truncated.unwrap_err().contains("truncated"));
        let overview = call(&mut session, "overview", json!({"now_ms": 5000}), &[]);
        assert_eq!(overview["files"][0]["head"], Value::Null);
        assert!(overview["files"][0]["head_error"].is_string());

        let unlisted = json!({"filename": "c.filter", "complete": false});
        assert!(try_call(&mut session, "add_head", unlisted, &files[0]).is_err());
    }

    #[test]
    fn issuer_changes_compare_a_file_with_the_one_before_it() {
        // Only the front of each file is read, so the filters themselves can be left out.
        let front = |issuers: &[u8]| {
            let mut bytes = encode(&[(1, 0, 10)], issuers.len() as u32);
            bytes.extend(
                issuers
                    .iter()
                    .flat_map(|id| encode_issuer(*id, 102, *id == 5, &[])),
            );
            bytes
        };
        let files = [front(&[3, 1, 2]), front(&[5, 2, 3, 4])];
        let mut session = session_over(&files);
        let params = |name: &str, complete: bool| json!({"filename": name, "complete": complete});

        // With nothing to go on, the core asks for the few bytes that say how long the head
        // is. Once it has read the file's head, it asks for the whole index at once.
        let blind = call(&mut session, "add_issuers", params("a.filter", false), &[]);
        assert_eq!(blind, json!({"loaded": false, "needed": 4}));
        call(
            &mut session,
            "add_head",
            params("a.filter", false),
            &files[0][..60],
        );
        let informed = call(&mut session, "add_issuers", params("a.filter", false), &[]);
        assert_eq!(informed, json!({"loaded": false, "needed": files[0].len()}));
        let truncated = try_call(
            &mut session,
            "add_issuers",
            params("a.filter", true),
            &files[0][..99],
        );
        assert!(truncated.unwrap_err().contains("truncated"));

        let changes = |session: &mut Session, name: &str| {
            try_call(session, "issuer_changes", json!({"filename": name}), &[])
        };
        let loaded = call(
            &mut session,
            "add_issuers",
            params("a.filter", false),
            &files[0],
        );
        assert_eq!(
            loaded,
            json!({"loaded": true, "issuers": 3, "encoded_serials": 300, "inverted_issuers": 0, "inverted_serials": 0})
        );
        assert!(
            changes(&mut session, "b.filter.delta")
                .unwrap_err()
                .contains("has not been read")
        );
        let loaded = call(
            &mut session,
            "add_issuers",
            params("b.filter.delta", true),
            &files[1],
        );
        assert_eq!(loaded["encoded_serials"], 400);
        assert_eq!(loaded["inverted_issuers"], 1);
        assert_eq!(loaded["inverted_serials"], 100);

        assert_eq!(
            changes(&mut session, "b.filter.delta").unwrap(),
            json!({
                "previous": "a.filter",
                "added": [{"issuer": Id32([4; 32]), "subject": null}, {"issuer": Id32([5; 32]), "subject": null}],
                "removed": [{"issuer": Id32([1; 32]), "subject": null}],
            })
        );

        // Once the mirror's issuer names are loaded, the issuers they cover come out named.
        let names = json!({
            "generated_at": 7,
            "source": "a test",
            "issuers": {hex::encode([4; 32]): {"subject": "CN=Four"}},
        });
        let loaded = call(
            &mut session,
            "set_issuer_names",
            json!({}),
            names.to_string().as_bytes(),
        );
        assert_eq!(
            loaded,
            json!({"issuers": 1, "generated_at_ms": 7000, "source": "a test"})
        );
        let named = changes(&mut session, "b.filter.delta").unwrap();
        assert_eq!(
            named["added"][0],
            json!({"issuer": Id32([4; 32]), "subject": "CN=Four"})
        );
        assert_eq!(named["added"][1]["subject"], Value::Null);
        assert!(
            changes(&mut session, "a.filter")
                .unwrap_err()
                .contains("no file comes before")
        );
        assert!(
            changes(&mut session, "c.filter")
                .unwrap_err()
                .contains("not in the manifest")
        );
    }

    #[test]
    fn the_core_knows_its_version() {
        let version = call(&mut Session::new(), "version", json!({}), &[]);
        assert_eq!(version, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn the_overview_fills_in_as_data_arrives() {
        let (mut session, files) = session();
        let overview =
            |session: &mut Session| call(session, "overview", json!({"now_ms": 5000}), &[]);

        let bare = overview(&mut session);
        assert_eq!(bare["manifest"]["files"], 2);
        assert_eq!(bare["manifest"]["age_ms"], 2000);
        assert_eq!(bare["freshness"]["status"], "synced");
        assert_eq!(bare["freshness"]["watermark_ms"], Value::Null);
        assert_eq!(bare["log_list"], Value::Null);

        add_heads(&mut session, &files);
        let covered = overview(&mut session);
        assert_eq!(covered["freshness"]["watermark_ms"], 2000);
        assert_eq!(covered["logs"][0]["id"], json!(LOG));
        assert_eq!(covered["logs"][0]["name"], Value::Null);
        assert_eq!(
            covered["logs"][0]["segments"],
            json!([[0, 0, 1000], [1, 1000, 2000]])
        );

        let loaded = call(&mut session, "set_log_list", json!({}), &log_list());
        assert_eq!(loaded["logs"], 4);
        let named = overview(&mut session);
        assert_eq!(named["logs"][0]["name"], "Example Oak2027");
        assert_eq!(named["log_list"]["version"], "98.7");

        // Reloading the manifest forgets the heads but keeps the log list.
        let manifest = json!({"generated_at": 4, "files": []}).to_string();
        call(
            &mut session,
            "load_manifest",
            json!({}),
            manifest.as_bytes(),
        );
        let reloaded = overview(&mut session);
        assert_eq!(reloaded["manifest"]["files"], 0);
        assert!(reloaded["logs"].as_array().unwrap().is_empty());
        assert_eq!(reloaded["log_list"]["version"], "98.7");
    }

    #[test]
    fn a_check_runs_from_plan_to_verdict() {
        let (mut session, files) = session();
        add_heads(&mut session, &files);
        let input = |serial: u8, timestamp: u64| {
            json!({
                "serial": hex::encode([serial]),
                "issuer_spki_hash": ISSUER,
                "scts": [{"log_id": LOG, "timestamp_ms": timestamp}],
            })
        };
        let mut query = |name: &str, bytes: &[u8], serial, timestamp| {
            let params = json!({"filename": name, "input": input(serial, timestamp)});
            call(&mut session, "query_filter", params, bytes)["status"].clone()
        };

        // Serial 9 was revoked after the full filter was built: only the delta knows.
        assert_eq!(query("a.filter", &files[0], 9, 500), "not_revoked");
        assert_eq!(query("b.filter.delta", &files[1], 9, 500), "revoked");
        assert_eq!(query("a.filter", &files[0], 9, 1500), "not_covered");

        let verdict = |session: &mut Session, statuses: Value| {
            call(session, "aggregate", json!({"statuses": statuses}), &[])["verdict"].clone()
        };
        assert_eq!(
            verdict(&mut session, json!(["not_revoked", "revoked"])),
            "revoked"
        );
        assert_eq!(verdict(&mut session, json!([])), "not_covered");
    }

    #[test]
    fn a_file_that_does_not_match_the_manifest_is_not_queried() {
        let (mut session, files) = session();
        let input = json!({"serial": "07", "issuer_spki_hash": ISSUER, "scts": []});
        let swapped = json!({"filename": "a.filter", "input": input});
        let error = try_call(&mut session, "query_filter", swapped.clone(), &files[1]).unwrap_err();
        assert!(error.contains("does not match the SHA-256"));

        let mut unlisted = swapped;
        unlisted["filename"] = json!("z.filter");
        assert!(try_call(&mut session, "query_filter", unlisted, &files[0]).is_err());
    }

    #[test]
    fn a_chain_is_parsed_and_planned_against_the_mirror() {
        let (mut session, files) = session();
        add_heads(&mut session, &files);
        let parsed = call(&mut session, "parse_chain", json!({}), CHAIN);

        assert_eq!(parsed["chain"]["certificates"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["chain"]["issuer_index"], 1);
        // The fixture certificate's SCTs come from real logs, which this toy mirror lacks.
        let scts = parsed["plan"]["scts"].as_array().unwrap();
        assert!(!scts.is_empty());
        for sct in scts {
            assert_eq!(sct["miss"], json!({"reason": "log_not_covered"}));
        }
        assert_eq!(parsed["plan"]["files"], json!([]));

        // Without a manifest there is a chain to show but nothing to plan against.
        let unplanned = call(&mut Session::new(), "parse_chain", json!({}), CHAIN);
        assert!(unplanned["chain"]["input"].is_object());
        assert_eq!(unplanned["plan"], Value::Null);
    }

    #[test]
    fn display_names_alone_do_not_identify_a_signing_key() {
        let (mut session, _) = session();
        let whole = call(&mut session, "parse_chain", json!({}), CHAIN);
        let issuer = &whole["chain"]["certificates"][1];
        let key = issuer["spki_sha256"].as_str().unwrap();
        let names = json!({"generated_at": 7, "source": "a test", "issuers": {key: {"subject": issuer["subject"]}}});
        call(
            &mut session,
            "set_issuer_names",
            json!({}),
            names.to_string().as_bytes(),
        );
        let text = core::str::from_utf8(CHAIN).unwrap();
        let leaf = &CHAIN[..text.find("-----END CERTIFICATE-----").unwrap() + 25];
        let alone = call(&mut session, "parse_chain", json!({}), leaf);
        assert!(alone["chain"]["input"].is_null());
        assert!(alone["plan"].is_null());
    }

    #[test]
    fn inspecting_a_file_compares_it_with_the_manifest() {
        let (mut session, files) = session();
        let inspect = |session: &mut Session, name: &str, bytes: &[u8]| {
            call(session, "inspect_file", json!({"filename": name}), bytes)
        };
        let matching = inspect(&mut session, "a.filter", &files[0]);
        assert_eq!(matching["hash_ok"], true);
        assert_eq!(matching["issuers"], 1);
        assert_eq!(matching["issuer_blocks"][0]["encoded_serials"], 1);

        let swapped = inspect(&mut session, "a.filter", &files[1]);
        assert_eq!(swapped["hash_ok"], false);

        // Issuers are named only when the mirror says who they are.
        assert_eq!(matching["issuer_blocks"][0]["issuer"], json!(ISSUER));
        assert_eq!(matching["issuer_blocks"][0]["subject"], Value::Null);
        let names = json!({
            "generated_at": 7,
            "source": "a test",
            "issuers": {hex::encode(ISSUER.0): {"subject": "CN=Test CA"}},
        });
        call(
            &mut session,
            "set_issuer_names",
            json!({}),
            names.to_string().as_bytes(),
        );
        let named = inspect(&mut session, "a.filter", &files[0]);
        assert_eq!(named["issuer_blocks"][0]["subject"], "CN=Test CA");
    }

    #[test]
    fn catalog_requires_matching_bundle_contents_but_allows_a_new_sync_time() {
        let mut session = Session::new();
        let hash = "ab".repeat(32);
        let entry = json!({"filename": "01.pem", "size": 1, "hash": hash});
        let catalog =
            json!({"bundles": {"01.pem": hash}, "keys": {}, "certificates": {}}).to_string();
        for time in [100, 200] {
            let manifest = json!({"generated_at": time, "files": [entry]}).to_string();
            call(
                &mut session,
                "load_intermediate_manifest",
                json!({}),
                manifest.as_bytes(),
            );
            call(
                &mut session,
                "set_intermediate_catalog",
                json!({}),
                catalog.as_bytes(),
            );
        }
        let mut changed = entry;
        changed["hash"] = json!("bc".repeat(32));
        let manifest = json!({"generated_at": 200, "files": [changed]}).to_string();
        call(
            &mut session,
            "load_intermediate_manifest",
            json!({}),
            manifest.as_bytes(),
        );
        assert!(session.catalog.is_none());
        assert!(
            try_call(
                &mut session,
                "set_intermediate_catalog",
                json!({}),
                catalog.as_bytes()
            )
            .is_err()
        );
        assert!(
            try_call(
                &mut session,
                "inspect_bundle",
                json!({"filename": "01.pem"}),
                b"?"
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_unknown_operations_and_bad_parameters() {
        let mut session = Session::new();
        assert!(session.call("launch", "{}", &[]).is_err());
        assert!(session.call("overview", "{}", &[]).is_err());
        assert!(session.call("overview", "not json", &[]).is_err());
        let error = session
            .call("overview", r#"{"now_ms": 1}"#, &[])
            .unwrap_err();
        assert_eq!(error.to_string(), "no manifest has been loaded");
        assert!(session.call("set_log_list", "{}", b"{}").is_err());
        assert!(session.call("set_issuer_names", "{}", b"{}").is_err());
    }
}
