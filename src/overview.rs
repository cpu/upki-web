//! The state of a whole mirror, derived from its manifest and the head of each filter file.
//!
//! Filters do not tile time. Every file covers each CT log from a fixed lower bound up to the
//! moment that file was built, so a newer file's coverage contains an older one's. What a file
//! adds is the stretch between the previous file's upper bound and its own. The overview is
//! organized around that: how far each log's coverage has advanced, file by file.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::head::{Coverage, Head};
use crate::logs::{LogInfo, LogList, LogListSummary};
use crate::manifest::{FileKind, Manifest};
use crate::types::{Id32, Ms};

const HOUR: i64 = 3_600_000;

/// How far beyond its merge delay a log's coverage may trail the newest file and still count
/// as current.
const STALL_SLACK: i64 = 12 * HOUR;
/// The merge delay assumed for a log the log list does not describe: the longest CT policy
/// allows.
const DEFAULT_MMD: i64 = 24 * HOUR;
/// The interval used to judge a manifest when publication cadence cannot be measured.
pub(crate) const DEFAULT_SYNC_INTERVAL_MS: i64 = 12 * HOUR;
/// How many of the newest files may leave a trailing log's coverage where it was before the
/// log counts as stalled rather than lagging.
const STALL_FILES: usize = 3;

#[derive(Debug, Serialize)]
pub(crate) struct Overview {
    /// The time the overview was computed for, echoed from the caller.
    now_ms: Ms,
    manifest: ManifestSummary,
    freshness: Freshness,
    /// One row per manifest file, in manifest order.
    files: Vec<FileRow>,
    /// One row per CT log any file covers, ordered by log ID.
    logs: Vec<LogRow>,
    /// The CT log list the logs' names and states come from, once one is loaded.
    log_list: Option<LogListSummary>,
}

#[derive(Debug, Serialize)]
struct ManifestSummary {
    generated_at_ms: Ms,
    age_ms: i64,
    files: usize,
    total_bytes: u64,
    heads_loaded: usize,
}

#[derive(Debug, Serialize)]
struct Freshness {
    status: SyncStatus,
    /// Whether the newest coverage is older than the files' own cadence accounts for. In a
    /// mirror that has just synced, that is its source's doing: nothing newer was published.
    source_quiet: bool,
    /// The newest SCT timestamp any file covers. Certificates issued after it are not covered.
    watermark_ms: Option<Ms>,
    watermark_age_ms: Option<i64>,
    /// The first file's watermark, which is as far as the full filter reaches.
    base_watermark_ms: Option<Ms>,
    /// The typical advance in watermark from one file to the next.
    median_step_ms: Option<i64>,
}

/// How lately the mirror synced with its source.
///
/// A mirror writes its manifest once it has copied every file its source lists, so the
/// manifest's age is how long ago the two were known to agree. Whether they still do cannot
/// be told from the mirror alone. What can be told is whether the source has had time to
/// publish again since.
#[derive(Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum SyncStatus {
    /// The manifest is no older than the usual gap between files.
    Synced,
    /// It is older than that, so the source has probably published a file this mirror lacks.
    Lapsed,
}

#[derive(Debug, Serialize)]
struct FileRow {
    index: usize,
    filename: String,
    kind: FileKind,
    size: u64,
    hash: Id32,
    /// Present once the file's head has been read.
    head: Option<FileHead>,
    /// Why the file's head could not be read.
    head_error: Option<String>,
}

#[derive(Debug, Serialize)]
struct FileHead {
    logs: usize,
    issuers: u32,
    watermark_ms: Option<Ms>,
    /// How far the watermark advanced from the previous file.
    step_ms: Option<i64>,
    /// Whether that advance is long enough to suggest a filter build went missing.
    step_gap: bool,
    /// Logs this file covers that the previous file did not, and the reverse.
    logs_added: Vec<Id32>,
    logs_removed: Vec<Id32>,
    issuers_delta: Option<i64>,
    /// See [`Head::index_end`].
    index_end: usize,
}

#[derive(Debug, Serialize)]
struct LogRow {
    id: Id32,
    #[serde(flatten)]
    info: LogInfo,
    /// The bounds of the newest coverage of this log.
    low_ms: Ms,
    high_ms: Ms,
    /// Whether files disagree about the lower bound.
    low_varies: bool,
    /// Whether some file covers less of the log than an earlier file did.
    regressed: bool,
    /// How many files cover the log, and the first of them.
    files: usize,
    first_file: usize,
    /// The last file to extend this log's coverage.
    last_advanced_file: usize,
    /// How far this log's coverage trails the newest file's watermark.
    behind_ms: i64,
    /// How far it is expected to trail: the log's merge delay.
    expected_behind_ms: i64,
    status: LogStatus,
    /// The stretch of time each file added, as `[file, from, to]`. The first is the whole
    /// coverage of the first file to include the log, and each later one starts where the
    /// one before it ended. Files that added nothing are absent.
    segments: Vec<Segment>,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
struct Segment(usize, Ms, Ms);

#[derive(Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum LogStatus {
    /// Coverage reaches as far as the log's merge delay allows.
    Current,
    /// Coverage trails well behind the newest file, but recent files still extend it.
    Lagging,
    /// Coverage trails well behind, and recent files have not extended it.
    Stalled,
    /// As for stalled, but the CT log list has the log as read-only, retired or rejected, so
    /// no further coverage is expected.
    Ended,
    /// The newest file does not cover the log at all.
    Dropped,
}

pub(crate) fn build(
    manifest: &Manifest,
    heads: &BTreeMap<String, Head>,
    head_errors: &BTreeMap<String, String>,
    log_list: Option<&LogList>,
    now: Ms,
) -> Overview {
    // Each file's head in manifest order, where it has been read.
    let chain = manifest
        .files
        .iter()
        .map(|file| heads.get(&file.filename))
        .collect::<Vec<_>>();
    let watermarks = chain
        .iter()
        .map(|head| head.and_then(Head::watermark))
        .collect::<Vec<_>>();
    let median_step = median_step(&watermarks);
    let newest = chain
        .iter()
        .enumerate()
        .rev()
        .find_map(|(index, head)| Some((index, (*head)?)));
    let watermark = newest.and_then(|(_, head)| head.watermark());

    Overview {
        now_ms: now,
        manifest: ManifestSummary {
            generated_at_ms: manifest.generated_at(),
            age_ms: now.since(manifest.generated_at()),
            files: manifest.files.len(),
            total_bytes: manifest.files.iter().map(|file| file.size).sum(),
            heads_loaded: chain.iter().flatten().count(),
        },
        freshness: freshness(manifest, watermark, &watermarks, median_step, now),
        files: file_rows(manifest, &chain, head_errors, median_step),
        logs: log_rows(&chain, newest, log_list),
        log_list: log_list.map(LogList::summary),
    }
}

/// The median advance in watermark between neighbouring files, ignoring files that did not
/// advance it.
fn median_step(watermarks: &[Option<Ms>]) -> Option<i64> {
    let known = watermarks.iter().flatten().collect::<Vec<_>>();
    let mut steps = known
        .windows(2)
        .map(|pair| pair[1].since(*pair[0]))
        .filter(|step| *step > 0)
        .collect::<Vec<_>>();
    steps.sort_unstable();
    steps.get(steps.len() / 2).copied()
}

fn freshness(
    manifest: &Manifest,
    watermark: Option<Ms>,
    watermarks: &[Option<Ms>],
    median_step: Option<i64>,
    now: Ms,
) -> Freshness {
    let age = watermark.map(|watermark| now.since(watermark));
    let step = median_step.unwrap_or(DEFAULT_SYNC_INTERVAL_MS);
    Freshness {
        status: if now.since(manifest.generated_at()) <= step {
            SyncStatus::Synced
        } else {
            SyncStatus::Lapsed
        },
        // A file is published some hours after its coverage ends, and the next one a step
        // after that, so the newest coverage of a mirror in step with its source is up to a
        // step and those hours old. Two steps allow for both: Mozilla's files have each come
        // out within eight hours of their coverage, and twelve hours apart.
        source_quiet: age.is_some_and(|age| age > 2 * step),
        watermark_ms: watermark,
        watermark_age_ms: age,
        base_watermark_ms: watermarks.iter().flatten().next().copied(),
        median_step_ms: median_step,
    }
}

fn file_rows(
    manifest: &Manifest,
    chain: &[Option<&Head>],
    head_errors: &BTreeMap<String, String>,
    median_step: Option<i64>,
) -> Vec<FileRow> {
    let log_ids = |head: &Head| {
        head.coverage
            .iter()
            .map(|entry| entry.log_id)
            .collect::<BTreeSet<_>>()
    };

    // The last file before the current one whose head has been read.
    let mut previous = None::<&Head>;
    let mut rows = Vec::with_capacity(manifest.files.len());
    for (index, (file, head)) in manifest.files.iter().zip(chain).enumerate() {
        let head_row = head.map(|head| {
            let step = head
                .watermark()
                .zip(previous.and_then(Head::watermark))
                .map(|(this, before)| this.since(before));
            let these = log_ids(head);
            let (logs_added, logs_removed) = match previous.map(log_ids) {
                Some(those) => (
                    these.difference(&those).copied().collect(),
                    those.difference(&these).copied().collect(),
                ),
                None => Default::default(),
            };
            FileHead {
                logs: head.coverage.len(),
                issuers: head.issuer_count,
                watermark_ms: head.watermark(),
                step_ms: step,
                step_gap: step
                    .zip(median_step)
                    .is_some_and(|(step, median)| 4 * step > 7 * median),
                logs_added,
                logs_removed,
                issuers_delta: previous.map(|previous| {
                    i64::from(head.issuer_count) - i64::from(previous.issuer_count)
                }),
                index_end: head.index_end(),
            }
        });
        previous = head.or(previous);
        rows.push(FileRow {
            index,
            filename: file.filename.clone(),
            kind: file.kind(),
            size: file.size,
            hash: file.hash,
            head: head_row,
            head_error: head_errors.get(&file.filename).cloned(),
        });
    }
    rows
}

fn log_rows(
    chain: &[Option<&Head>],
    newest: Option<(usize, &Head)>,
    log_list: Option<&LogList>,
) -> Vec<LogRow> {
    let Some((newest_index, newest_head)) = newest else {
        return Vec::new();
    };
    let watermark = newest_head.watermark();

    // Each log's coverage in every file that covers it, in manifest order.
    let mut by_log = BTreeMap::<Id32, Vec<(usize, Coverage)>>::new();
    for (index, head) in chain.iter().enumerate() {
        for entry in head.iter().flat_map(|head| &head.coverage) {
            by_log
                .entry(entry.log_id)
                .or_default()
                .push((index, *entry));
        }
    }

    by_log
        .into_iter()
        .map(|(id, entries)| {
            let (first_file, _) = entries[0];
            let (last_file, last) = entries[entries.len() - 1];

            let mut segments = Vec::new();
            let mut reached = None::<Ms>;
            let mut regressed = false;
            for (file, entry) in &entries {
                match reached {
                    None => segments.push(Segment(*file, entry.low, entry.high)),
                    Some(before) if entry.high > before => {
                        segments.push(Segment(*file, before, entry.high))
                    }
                    Some(before) => regressed |= entry.high < before,
                }
                reached = reached.max(Some(entry.high));
            }
            let last_advanced_file = segments.last().map_or(first_file, |segment| segment.0);

            let info = log_list
                .and_then(|list| list.info(&id))
                .cloned()
                .unwrap_or_default();
            let behind = watermark.map_or(0, |watermark| watermark.since(last.high));
            let expected_behind = match info.mmd_s {
                Some(mmd) => i64::try_from(mmd.saturating_mul(1000)).unwrap_or(i64::MAX),
                None => DEFAULT_MMD,
            };
            let status = if last_file != newest_index {
                LogStatus::Dropped
            } else if behind <= expected_behind.saturating_add(STALL_SLACK) {
                LogStatus::Current
            } else if last_advanced_file + STALL_FILES > newest_index {
                LogStatus::Lagging
            } else if matches!(
                info.state.as_deref(),
                Some("readonly" | "retired" | "rejected")
            ) {
                LogStatus::Ended
            } else {
                LogStatus::Stalled
            };

            LogRow {
                id,
                info,
                low_ms: last.low,
                high_ms: last.high,
                low_varies: entries.iter().any(|(_, entry)| entry.low != last.low),
                regressed,
                files: entries.len(),
                first_file,
                last_advanced_file,
                behind_ms: behind,
                expected_behind_ms: expected_behind,
                status,
                segments,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::head::tests::encode;
    use crate::logs::tests::{id, log_list};
    use crate::manifest::tests::manifest;

    const H: u64 = 3_600_000;

    /// A mirror with a full filter and three deltas, built 12 hours apart.
    ///
    /// Log 1 has a 24 hour merge delay and so trails by a day. Log 2 is tiled and tracks the
    /// newest file. Log 3 stopped advancing after the full filter. Log 6 joins at the second
    /// delta. Log 7 is covered only by the full filter. The log list knows logs 1 to 3.
    fn mirror() -> (Manifest, BTreeMap<String, Head>) {
        let files = [
            ("a.filter", 1000),
            ("b.filter.delta", 100),
            ("c.filter.delta", 110),
            ("d.filter.delta", 120),
        ];
        let heads = [
            encode(
                &[
                    (1, 0, 76 * H),
                    (2, 0, 100 * H),
                    (3, 5 * H, 40 * H),
                    (7, 0, 9 * H),
                ],
                50,
            ),
            encode(&[(1, 0, 88 * H), (2, 0, 112 * H), (3, 5 * H, 40 * H)], 48),
            encode(
                &[
                    (1, 0, 100 * H),
                    (2, 0, 124 * H),
                    (3, 5 * H, 40 * H),
                    (6, 0, 124 * H),
                ],
                49,
            ),
            encode(
                &[
                    (1, 0, 112 * H),
                    (2, 0, 136 * H),
                    (3, 5 * H, 40 * H),
                    (6, 0, 136 * H),
                ],
                49,
            ),
        ];
        let heads = files
            .iter()
            .zip(heads)
            .map(|((name, _), bytes)| (name.to_string(), Head::parse(&bytes).unwrap()))
            .collect();
        (manifest(140 * 3600, &files), heads)
    }

    fn overview(now: u64) -> Value {
        let (manifest, heads) = mirror();
        let list = LogList::parse(&log_list()).unwrap();
        let overview = build(&manifest, &heads, &BTreeMap::new(), Some(&list), Ms(now));
        serde_json::to_value(overview).unwrap()
    }

    fn log(overview: &Value, byte: u8) -> &Value {
        let id = serde_json::to_value(id(byte)).unwrap();
        overview["logs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|log| log["id"] == id)
            .unwrap()
    }

    #[test]
    fn summarizes_the_manifest() {
        let overview = overview(141 * H);
        assert_eq!(
            overview["manifest"],
            json!({
                "generated_at_ms": 140 * H,
                "age_ms": H,
                "files": 4,
                "total_bytes": 1330,
                "heads_loaded": 4,
            })
        );
    }

    #[test]
    fn a_mirror_is_synced_until_its_source_has_had_time_to_publish_again() {
        // The manifest was written at 140 hours, and files are 12 hours apart.
        let fresh = overview(141 * H);
        assert_eq!(
            fresh["freshness"],
            json!({
                "status": "synced",
                "source_quiet": false,
                "watermark_ms": 136 * H,
                "watermark_age_ms": 5 * H,
                "base_watermark_ms": 100 * H,
                "median_step_ms": 12 * H,
            })
        );
        assert_eq!(overview((140 + 12) * H)["freshness"]["status"], "synced");
        assert_eq!(overview((140 + 13) * H)["freshness"]["status"], "lapsed");
    }

    #[test]
    fn a_source_is_quiet_once_its_newest_coverage_is_older_than_its_cadence_accounts_for() {
        let quiet = |now| overview(now)["freshness"]["source_quiet"].clone();
        assert_eq!(quiet((136 + 24) * H), false);
        assert_eq!(quiet((136 + 25) * H), true);
    }

    #[test]
    fn files_report_what_each_one_added() {
        let overview = overview(141 * H);
        let files = overview["files"].as_array().unwrap();
        assert_eq!(files.len(), 4);

        assert_eq!(files[0]["filename"], "a.filter");
        assert_eq!(files[0]["kind"], "full");
        assert_eq!(
            files[0]["head"],
            json!({
                "logs": 4,
                "issuers": 50,
                "watermark_ms": 100 * H,
                "step_ms": null,
                "step_gap": false,
                "logs_added": [],
                "logs_removed": [],
                "issuers_delta": null,
                // 4 bytes, 4 logs, the issuer count, and 50 issuers.
                "index_end": 4 + 4 * 48 + 4 + 50 * 52,
            })
        );

        assert_eq!(files[1]["kind"], "delta");
        assert_eq!(files[1]["head"]["step_ms"], 12 * H);
        assert_eq!(files[1]["head"]["logs_removed"], json!([id(7)]));
        assert_eq!(files[1]["head"]["issuers_delta"], -2);

        assert_eq!(files[2]["head"]["logs_added"], json!([id(6)]));
        assert_eq!(files[3]["head"]["logs_added"], json!([]));
    }

    #[test]
    fn logs_report_how_coverage_advanced() {
        let overview = overview(141 * H);
        assert_eq!(overview["logs"].as_array().unwrap().len(), 5);

        let tiled = log(&overview, 2);
        assert_eq!(tiled["listed"], true);
        assert_eq!(tiled["name"], "Example Tile2027");
        assert_eq!(tiled["status"], "current");
        assert_eq!(tiled["behind_ms"], 0);
        assert_eq!(tiled["expected_behind_ms"], 60_000);
        assert_eq!(
            tiled["segments"],
            json!([
                [0, 0, 100 * H],
                [1, 100 * H, 112 * H],
                [2, 112 * H, 124 * H],
                [3, 124 * H, 136 * H]
            ])
        );
        assert_eq!(tiled["files"], 4);
        assert_eq!(tiled["last_advanced_file"], 3);

        // A log with a day's merge delay trails by a day without being stalled.
        let rfc6962 = log(&overview, 1);
        assert_eq!(rfc6962["status"], "current");
        assert_eq!(rfc6962["behind_ms"], 24 * H);
        assert_eq!(rfc6962["expected_behind_ms"], 24 * H);
        assert_eq!(rfc6962["high_ms"], 112 * H);

        // The list has log 3 as retired, so its coverage standing still is no surprise.
        let ended = log(&overview, 3);
        assert_eq!(ended["status"], "ended");
        assert_eq!(ended["state"], "retired");
        assert_eq!(ended["low_ms"], 5 * H);
        assert_eq!(ended["segments"], json!([[0, 5 * H, 40 * H]]));
        assert_eq!(ended["last_advanced_file"], 0);
        assert_eq!(ended["files"], 4);

        // The log list does not mention log 6, so nothing but its coverage is known.
        let joined = log(&overview, 6);
        assert_eq!(joined["listed"], false);
        assert_eq!(joined["name"], Value::Null);
        assert_eq!(joined["first_file"], 2);
        assert_eq!(
            joined["segments"],
            json!([[2, 0, 124 * H], [3, 124 * H, 136 * H]])
        );
        assert_eq!(joined["status"], "current");

        let dropped = log(&overview, 7);
        assert_eq!(dropped["status"], "dropped");
        assert_eq!(dropped["files"], 1);

        assert_eq!(overview["log_list"]["version"], "98.7");
    }

    #[test]
    fn logs_are_described_by_coverage_alone_without_a_list() {
        let (manifest, heads) = mirror();
        let overview = build(&manifest, &heads, &BTreeMap::new(), None, Ms(141 * H));
        assert!(overview.log_list.is_none());
        // Without a list nothing says log 1 has a day's merge delay, so the default applies.
        let log = overview.logs.iter().find(|log| log.id == id(1)).unwrap();
        assert!(!log.info.listed);
        assert_eq!(log.expected_behind_ms, DEFAULT_MMD);
        assert_eq!(log.status, LogStatus::Current);
    }

    #[test]
    fn missing_heads_leave_gaps_rather_than_guesses() {
        let (manifest, mut heads) = mirror();
        heads.remove("b.filter.delta");
        heads.remove("d.filter.delta");
        let errors = BTreeMap::from([("d.filter.delta".to_string(), "truncated".to_string())]);
        let overview = build(&manifest, &heads, &errors, None, Ms(141 * H));
        let overview = serde_json::to_value(overview).unwrap();

        assert_eq!(overview["manifest"]["heads_loaded"], 2);
        assert_eq!(overview["files"][1]["head"], Value::Null);
        assert_eq!(overview["files"][1]["head_error"], Value::Null);
        assert_eq!(overview["files"][3]["head_error"], "truncated");
        // The step is measured from the last file whose head is known.
        assert_eq!(overview["files"][2]["head"]["step_ms"], 24 * H);
        assert_eq!(overview["freshness"]["watermark_ms"], 124 * H);
        assert_eq!(log(&overview, 2)["status"], "current");
    }

    #[test]
    fn an_unread_mirror_is_known_only_by_its_manifest() {
        let (manifest, _) = mirror();
        let overview = |now| build(&manifest, &BTreeMap::new(), &BTreeMap::new(), None, Ms(now));
        // With no files read there is no cadence to go by, and the usual one is assumed.
        assert_eq!(
            overview((140 + 13) * H).freshness.status,
            SyncStatus::Lapsed
        );
        let overview = overview(141 * H);
        assert_eq!(overview.freshness.status, SyncStatus::Synced);
        assert!(!overview.freshness.source_quiet);
        assert_eq!(overview.freshness.watermark_ms, None);
        assert!(overview.logs.is_empty());
        assert_eq!(overview.files.len(), 4);
    }

    #[test]
    fn a_log_that_trails_but_still_advances_is_lagging() {
        let files = [
            ("a.filter", 10),
            ("b.delta", 10),
            ("c.delta", 10),
            ("d.delta", 10),
            ("e.delta", 10),
        ];
        // Log 1 sets the pace. Log 2 is weeks behind and gains an hour per file. Log 3 is as
        // far behind and last moved in the second file.
        let heads = files
            .iter()
            .zip(0u64..)
            .map(|((name, _), n)| {
                let coverage = [
                    (1, 0, (1000 + 12 * n) * H),
                    (2, 0, (100 + n) * H),
                    (3, 0, (100 + n.min(1)) * H),
                ];
                let head = Head::parse(&encode(&coverage, 1)).unwrap();
                (name.to_string(), head)
            })
            .collect();
        let overview = build(
            &manifest(0, &files),
            &heads,
            &BTreeMap::new(),
            None,
            Ms(1050 * H),
        );
        let status = |byte| {
            let log = overview.logs.iter().find(|log| log.id == id(byte)).unwrap();
            (&log.status, log.last_advanced_file)
        };
        assert_eq!(status(1), (&LogStatus::Current, 4));
        assert_eq!(status(2), (&LogStatus::Lagging, 4));
        assert_eq!(status(3), (&LogStatus::Stalled, 1));
    }

    #[test]
    fn long_steps_and_regressions_are_flagged() {
        let files = [
            ("a.filter", 10),
            ("b.delta", 10),
            ("c.delta", 10),
            ("d.delta", 10),
            ("e.delta", 10),
        ];
        let highs = [100, 112, 124, 160, 150];
        let heads = files
            .iter()
            .zip(highs)
            .map(|((name, _), high)| {
                let head = Head::parse(&encode(&[(1, 0, high * H)], 1)).unwrap();
                (name.to_string(), head)
            })
            .collect();
        let overview = build(
            &manifest(0, &files),
            &heads,
            &BTreeMap::new(),
            None,
            Ms(160 * H),
        );
        let gaps = overview
            .files
            .iter()
            .map(|file| file.head.as_ref().unwrap().step_gap)
            .collect::<Vec<_>>();
        assert_eq!(gaps, [false, false, false, true, false]);
        assert!(overview.logs[0].regressed);
        assert_eq!(overview.logs[0].last_advanced_file, 3);
        assert_eq!(overview.logs[0].high_ms, Ms(150 * H));
    }
}
