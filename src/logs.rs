//! What the CT log list says about the logs a mirror covers.
//!
//! Filters identify CT logs only by ID. Google's v3 log list turns an ID into a name and an
//! operator, and carries the state, merge delay and temporal interval that Chrome's CT policy
//! assigns the log.

use std::collections::BTreeMap;

use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::Error;
use crate::types::{Id32, Ms};

/// A CT log list in Google's v3 format: `log_list.json` or `all_logs_list.json`.
pub(crate) struct LogList {
    version: Option<String>,
    timestamp: Option<Ms>,
    logs: BTreeMap<Id32, LogInfo>,
}

impl LogList {
    pub(crate) fn parse(json: &[u8]) -> Result<Self, Error> {
        let raw = serde_json::from_slice::<raw::LogList>(json)
            .map_err(|e| format!("not a v3 CT log list: {e}"))?;

        let mut logs = BTreeMap::new();
        for operator in raw.operators {
            let by_kind = [
                (LogKind::Rfc6962, operator.logs),
                (LogKind::Tiled, operator.tiled_logs),
            ];
            for (kind, entries) in by_kind {
                for log in entries {
                    let id = Id32::from_base64(&log.log_id)?;
                    logs.insert(id, LogInfo::listed(log, &operator.name, kind));
                }
            }
        }

        Ok(Self {
            version: raw.version,
            timestamp: raw.log_list_timestamp.as_deref().and_then(parse_rfc3339),
            logs,
        })
    }

    /// What the list says about one log, if it mentions it.
    pub(crate) fn info(&self, id: &Id32) -> Option<&LogInfo> {
        self.logs.get(id)
    }

    pub(crate) fn summary(&self) -> LogListSummary {
        LogListSummary {
            version: self.version.clone(),
            timestamp_ms: self.timestamp,
            logs: self.logs.len(),
        }
    }
}

/// What is known about one CT log. The default describes a log the list does not mention.
#[derive(Clone, Debug, Default, Serialize)]
pub(crate) struct LogInfo {
    pub(crate) listed: bool,
    pub(crate) name: Option<String>,
    pub(crate) operator: Option<String>,
    pub(crate) kind: Option<LogKind>,
    /// The log's state under Chrome's CT policy: `usable`, `qualified`, `readonly`, ...
    pub(crate) state: Option<String>,
    pub(crate) state_since_ms: Option<Ms>,
    /// Maximum merge delay, in seconds.
    pub(crate) mmd_s: Option<u64>,
    /// The certificate expiry dates the log accepts.
    pub(crate) temporal: Option<Interval>,
    pub(crate) url: Option<String>,
}

impl LogInfo {
    fn listed(log: raw::Log, operator: &str, kind: LogKind) -> Self {
        let (state, since) = log.state.into_iter().next().unzip();
        Self {
            listed: true,
            name: log.description,
            operator: Some(operator.to_string()),
            kind: Some(kind),
            state,
            state_since_ms: since.and_then(|since: raw::State| parse_rfc3339(&since.timestamp?)),
            mmd_s: log.mmd,
            temporal: log.temporal_interval.and_then(|interval| {
                Some(Interval {
                    start_ms: parse_rfc3339(&interval.start_inclusive)?,
                    end_ms: parse_rfc3339(&interval.end_exclusive)?,
                })
            }),
            // The page links to this, so it must be a web address and nothing else a URL can be.
            url: log
                .url
                .or(log.monitoring_url)
                .filter(|url| url.starts_with("https://") || url.starts_with("http://")),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LogKind {
    Rfc6962,
    /// A static-ct-api log.
    Tiled,
}

/// A half-open span of time.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub(crate) struct Interval {
    pub(crate) start_ms: Ms,
    pub(crate) end_ms: Ms,
}

/// Which log list is loaded and how current it is.
#[derive(Debug, Serialize)]
pub(crate) struct LogListSummary {
    version: Option<String>,
    timestamp_ms: Option<Ms>,
    logs: usize,
}

/// Parses the timestamps the log list uses, such as `2027-01-01T00:00:00Z`.
fn parse_rfc3339(text: &str) -> Option<Ms> {
    let time = OffsetDateTime::parse(text, &Rfc3339).ok()?;
    u64::try_from(time.unix_timestamp_nanos() / 1_000_000)
        .ok()
        .map(Ms)
}

/// The JSON shape of the log list, reduced to the fields this page reads.
mod raw {
    use std::collections::BTreeMap;

    use serde::Deserialize;

    #[derive(Deserialize)]
    pub(super) struct LogList {
        pub(super) version: Option<String>,
        pub(super) log_list_timestamp: Option<String>,
        pub(super) operators: Vec<Operator>,
    }

    #[derive(Deserialize)]
    pub(super) struct Operator {
        pub(super) name: String,
        #[serde(default)]
        pub(super) logs: Vec<Log>,
        #[serde(default)]
        pub(super) tiled_logs: Vec<Log>,
    }

    #[derive(Deserialize)]
    pub(super) struct Log {
        pub(super) log_id: String,
        pub(super) description: Option<String>,
        pub(super) mmd: Option<u64>,
        /// The base URL of an RFC 6962 log.
        pub(super) url: Option<String>,
        /// Where a tiled log's tiles are read from.
        pub(super) monitoring_url: Option<String>,
        /// A single-entry map from the state's name to its details.
        #[serde(default)]
        pub(super) state: BTreeMap<String, State>,
        pub(super) temporal_interval: Option<TemporalInterval>,
    }

    #[derive(Deserialize)]
    pub(super) struct State {
        pub(super) timestamp: Option<String>,
    }

    #[derive(Deserialize)]
    pub(super) struct TemporalInterval {
        pub(super) start_inclusive: String,
        pub(super) end_exclusive: String,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use base64::Engine;
    use base64::prelude::BASE64_STANDARD;
    use serde_json::json;

    use super::*;

    pub(crate) fn id(byte: u8) -> Id32 {
        Id32([byte; 32])
    }

    fn b64(byte: u8) -> String {
        BASE64_STANDARD.encode([byte; 32])
    }

    /// A log list with one RFC 6962 log (ID byte 1, usable), one tiled log (2, qualified), one
    /// retired log (3), and one log with nothing but an ID (4).
    pub(crate) fn log_list() -> Vec<u8> {
        json!({
            "version": "98.7",
            "log_list_timestamp": "2026-11-26T13:43:35Z",
            "operators": [
                {
                    "name": "Example Operator",
                    "email": ["ct@example.com"],
                    "logs": [{
                        "description": "Example Oak2027",
                        "log_id": b64(1),
                        "key": "AAAA",
                        "url": "https://oak.example/2027/",
                        "mmd": 86400,
                        "state": {"usable": {"timestamp": "2025-06-01T00:00:00Z"}},
                        "temporal_interval": {
                            "start_inclusive": "2027-01-01T00:00:00Z",
                            "end_exclusive": "2028-01-01T00:00:00Z"
                        }
                    }, {
                        "description": "Example Oak2025",
                        "log_id": b64(3),
                        "mmd": 86400,
                        "url": "https://oak.example/2025/",
                        "state": {"retired": {"timestamp": "2026-01-01T00:00:00Z"}}
                    }],
                    "tiled_logs": [{
                        "description": "Example Tile2027",
                        "log_id": b64(2),
                        "submission_url": "https://tile.example/submit/",
                        "monitoring_url": "https://tile.example/monitor/",
                        "mmd": 60,
                        "state": {"qualified": {"timestamp": "2026-02-03T04:05:06Z"}}
                    }]
                },
                {"name": "Test Operator", "email": [], "logs": [{"log_id": b64(4)}], "tiled_logs": []}
            ]
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn describes_listed_logs() {
        let list = LogList::parse(&log_list()).unwrap();

        let oak = list.info(&id(1)).unwrap();
        assert!(oak.listed);
        assert_eq!(oak.name.as_deref(), Some("Example Oak2027"));
        assert_eq!(oak.operator.as_deref(), Some("Example Operator"));
        assert_eq!(oak.kind, Some(LogKind::Rfc6962));
        assert_eq!(oak.state.as_deref(), Some("usable"));
        assert_eq!(oak.state_since_ms, Some(Ms(1_748_736_000_000)));
        assert_eq!(oak.mmd_s, Some(86400));
        assert_eq!(
            oak.temporal,
            Some(Interval {
                start_ms: Ms(1_798_761_600_000),
                end_ms: Ms(1_830_297_600_000)
            })
        );
        assert_eq!(oak.url.as_deref(), Some("https://oak.example/2027/"));

        let tile = list.info(&id(2)).unwrap();
        assert_eq!(tile.kind, Some(LogKind::Tiled));
        assert_eq!(tile.url.as_deref(), Some("https://tile.example/monitor/"));
        assert_eq!(tile.temporal, None);

        let bare = list.info(&id(4)).unwrap();
        assert!(bare.listed);
        assert_eq!(bare.operator.as_deref(), Some("Test Operator"));
        assert_eq!((&bare.name, &bare.state, bare.mmd_s), (&None, &None, None));

        assert!(list.info(&id(9)).is_none());
        assert!(!LogInfo::default().listed);
    }

    #[test]
    fn keeps_only_web_addresses_as_log_urls() {
        let with_url = |url: &str| {
            let list = json!({"operators": [{
                "name": "Example Operator",
                "logs": [{"log_id": b64(1), "url": url}],
            }]});
            let list = LogList::parse(list.to_string().as_bytes()).unwrap();
            list.info(&id(1)).unwrap().url.clone()
        };
        assert_eq!(
            with_url("https://log.example/").as_deref(),
            Some("https://log.example/")
        );
        assert_eq!(
            with_url("http://log.example/").as_deref(),
            Some("http://log.example/")
        );
        for other in [
            "javascript:alert(1)",
            "data:text/html,x",
            " https://x",
            "//log.example/",
            "",
        ] {
            assert_eq!(with_url(other), None, "{other:?}");
        }
    }

    #[test]
    fn summarizes_the_list() {
        let list = LogList::parse(&log_list()).unwrap();
        assert_eq!(
            serde_json::to_value(list.summary()).unwrap(),
            json!({
                "version": "98.7",
                "timestamp_ms": 1_795_700_615_000u64,
                "logs": 4
            })
        );
    }

    #[test]
    fn rejects_other_documents() {
        assert!(LogList::parse(b"[]").is_err());
        assert!(LogList::parse(b"{}").is_err());
        assert!(LogList::parse(br#"{"data": [{"logID": "AAAA"}]}"#).is_err());
        let short_id = br#"{"operators": [{"name": "x", "logs": [{"log_id": "AAAA"}]}]}"#;
        assert!(LogList::parse(short_id).is_err());
    }

    #[test]
    fn parses_rfc3339_timestamps() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(Ms(0)));
        assert_eq!(
            parse_rfc3339("2026-11-26T13:43:35Z"),
            Some(Ms(1_795_700_615_000))
        );
        assert_eq!(
            parse_rfc3339("2026-11-26T14:43:35+01:00"),
            Some(Ms(1_795_700_615_000))
        );
        assert_eq!(
            parse_rfc3339("2024-02-29T23:59:59.5Z"),
            Some(Ms(1_709_251_199_500))
        );
        assert_eq!(
            parse_rfc3339("2000-03-01T00:00:00.123456Z"),
            Some(Ms(951_868_800_123))
        );
        for invalid in [
            "",
            "2026-11-26",
            "2026-11-26T13:43:35",
            "2026-13-01T00:00:00Z",
            "2026-11-26T24:00:00Z",
            "1969-12-31T23:59:59Z",
            "soon",
        ] {
            assert_eq!(parse_rfc3339(invalid), None, "{invalid:?}");
        }
    }
}
