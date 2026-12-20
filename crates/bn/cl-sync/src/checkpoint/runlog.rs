//! The anchor-fetch run log: one JSON object per line, appended to `<out>/run.log`. A run that finds
//! [`MAX_RUN_LOG_BYTES`] in it starts a new file, and the full one becomes `run.log.1`, the only older one.
//!
//! Every line has `ts` (UTC, RFC 3339) and `event`. A run starts with a `start` line and names
//! both providers in `provider` lines (`role` `a`/`b`, `name`, `operator`, `url`) before any
//! request; then come the candidate root, each check's result, and `anchor` or `abort`.
//! [`verify`] rejects a run (the lines after the last `start`) that does not name both
//! providers, so an anchor never comes without a record of where it came from. An earlier run can have
//! a cut line, as its process was killed.
//!
//! `anchor-fetch --check` writes no file: its log ([`RunLog::in_memory`]) keeps the lines in
//! memory for [`RunLog::verify`] and echoes them to stderr.

use crate::checkpoint::fetch::AnchorError;
use crate::checkpoint::outdir::Dir;
use rustix::fs::OFlags;
use serde_json::{Map, Value};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// The provider roles a run must name.
const ROLES: [&str; 2] = ["a", "b"];
/// The fields every provider line must carry, non-empty.
const PROVIDER_FIELDS: [&str; 3] = ["name", "operator", "url"];

/// The size from which a run starts a new file \[est\]. A run that ends early has about 2 kB.
pub const MAX_RUN_LOG_BYTES: u64 = 1 << 20;

/// The [`RunLog::path`] of an in-memory log, for messages.
pub const IN_MEMORY: &str = "(in-memory run log)";

/// An open run log.
#[derive(Debug)]
pub struct RunLog {
    sink: Sink,
    path: PathBuf,
    echo: bool,
}

/// Where the lines go besides stderr.
#[derive(Debug)]
enum Sink {
    /// Appended to a file, in which this run starts at the byte `start`.
    File { file: File, start: u64 },
    /// Kept in memory (`anchor-fetch --check`, which writes no file).
    Memory(String),
}

impl RunLog {
    /// Opens `name` in `dir` for appending (`O_APPEND | O_CREAT | O_NOFOLLOW`, created with
    /// mode 0600): a symlink, a non-regular file, another user's file, or one writable by
    /// group or other is refused with [`AnchorError::UnsafePath`]. With `echo`, every line is
    /// also written to stderr. The caller holds the lock of `dir`.
    pub fn open_in(dir: &Dir, name: &str, echo: bool) -> Result<Self, AnchorError> {
        let path = dir.join(name);
        let failed = |source| AnchorError::Io {
            context: format!("open {}", path.display()),
            source,
        };
        let open = || dir.open_private_file(name, OFlags::RDWR | OFlags::APPEND);
        let mut file = open()?;
        let mut start = file.metadata().map_err(failed)?.len();
        if start >= MAX_RUN_LOG_BYTES {
            dir.rename(name, &format!("{name}.1")).map_err(failed)?;
            (file, start) = (open()?, 0);
        }
        if let Some(end) = start.checked_sub(1) {
            let mut last = [0];
            file.read_exact_at(&mut last, end).map_err(failed)?;
            if last != *b"\n" {
                // Ends the line that a killed run cut.
                file.write_all(b"\n").map_err(failed)?;
                start += 1;
            }
        }
        let sink = Sink::File { file, start };
        Ok(Self { sink, path, echo })
    }

    /// A run log that writes no file: its lines are kept in memory for [`RunLog::verify`]
    /// and, with `echo`, written to stderr.
    pub fn in_memory(echo: bool) -> Self {
        Self {
            sink: Sink::Memory(String::new()),
            path: PathBuf::from(IN_MEMORY),
            echo,
        }
    }

    /// The lines of an in-memory log (empty for a file-backed one).
    pub fn text(&self) -> &str {
        match &self.sink {
            Sink::Memory(text) => text,
            Sink::File { .. } => "",
        }
    }

    /// The path the log was opened at, for messages.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// [`verify`] on the lines of this run, read back through the open descriptor.
    pub fn verify(&self) -> Result<(), AnchorError> {
        let (mut file, start) = match &self.sink {
            Sink::Memory(text) => return Ok(verify(text)?),
            Sink::File { file, start } => (file, *start),
        };
        let mut text = String::new();
        file.seek(SeekFrom::Start(start))
            .and_then(|_| file.read_to_string(&mut text))
            .map_err(|source| AnchorError::Io {
                context: format!("read {}", self.path.display()),
                source,
            })?;
        Ok(verify(&text)?)
    }

    /// Appends one `event` line with `fields` (a JSON object; anything else is logged under
    /// `value`), and flushes it.
    pub fn event(&mut self, event: &str, fields: Value) -> io::Result<()> {
        let mut line = Map::new();
        line.insert("ts".into(), Value::String(rfc3339_utc(SystemTime::now())));
        line.insert("event".into(), Value::String(event.into()));
        match fields {
            Value::Object(map) => line.extend(map),
            Value::Null => {}
            other => {
                line.insert("value".into(), other);
            }
        }
        let mut text = Value::Object(line).to_string();
        text.push('\n');
        match &mut self.sink {
            Sink::File { file, .. } => {
                file.write_all(text.as_bytes())?;
                file.flush()?;
            }
            Sink::Memory(lines) => lines.push_str(&text),
        }
        if self.echo {
            eprint!("{text}");
        }
        Ok(())
    }
}

/// Why a run log fails [`verify`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RunLogError {
    /// The log has no `start` line.
    #[error("no run in the log (no start line)")]
    NoRun,
    /// A line of the last run is not a JSON object with an `event`.
    #[error("line {line} is not a run-log JSON object")]
    BadLine {
        /// 1-based line number.
        line: usize,
    },
    /// The last run names no provider in this role.
    #[error("the last run names no provider {role}")]
    MissingProvider {
        /// `a` or `b`.
        role: &'static str,
    },
    /// The last run names the provider in this role twice.
    #[error("the last run names provider {role} twice")]
    DuplicateProvider {
        /// `a` or `b`.
        role: &'static str,
    },
    /// A provider line lacks a field, or has it empty.
    #[error("provider {role} has no {field}")]
    MissingField {
        /// `a` or `b`.
        role: &'static str,
        /// `name`, `operator` or `url`.
        field: &'static str,
    },
}

/// Checks that the last run in `text` names both providers with their name, operator and URL.
pub fn verify(text: &str) -> Result<(), RunLogError> {
    verify_bytes(text.as_bytes())
}

/// [`verify`] on bytes: a killed run can cut a line in the middle of a character.
fn verify_bytes(log: &[u8]) -> Result<(), RunLogError> {
    // The lines of the last run, or its first bad one.
    let mut run: Result<Vec<Value>, RunLogError> = Err(RunLogError::NoRun);
    for (i, raw) in log.split(|b| *b == b'\n').enumerate() {
        if raw.trim_ascii().is_empty() {
            continue;
        }
        let line = serde_json::from_slice::<Value>(raw).ok();
        let line = line.filter(|l| l["event"].is_string());
        let starts = line.as_ref().is_some_and(|l| l["event"] == "start");
        run = match (run, line) {
            (_, Some(line)) if starts => Ok(vec![line]),
            (Ok(mut lines), Some(line)) => {
                lines.push(line);
                Ok(lines)
            }
            (Ok(_), None) => Err(RunLogError::BadLine { line: i + 1 }),
            (Err(e), _) => Err(e),
        };
    }
    let run = run?;
    for role in ROLES {
        let mut named = run
            .iter()
            .filter(|l| l["event"] == "provider" && l["role"] == role);
        let line = named.next().ok_or(RunLogError::MissingProvider { role })?;
        if named.next().is_some() {
            return Err(RunLogError::DuplicateProvider { role });
        }
        for field in PROVIDER_FIELDS {
            match line.get(field).and_then(Value::as_str) {
                Some(v) if !v.trim().is_empty() => {}
                _ => return Err(RunLogError::MissingField { role, field }),
            }
        }
    }
    Ok(())
}

/// [`verify`] on the file at `path`.
pub fn verify_file(path: &Path) -> Result<(), AnchorError> {
    let log = std::fs::read(path).map_err(|source| AnchorError::Io {
        context: format!("read {}", path.display()),
        source,
    })?;
    Ok(verify_bytes(&log)?)
}

/// `t` as `YYYY-MM-DDTHH:MM:SSZ` (UTC, whole seconds; times before 1970 print as the epoch).
pub fn rfc3339_utc(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian date (H. Hinnant's `civil_from_days`).
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    fn provider_line(role: &str, name: &str, operator: &str, url: &str) -> String {
        serde_json::json!({
            "ts": "2026-10-18T00:00:00Z", "event": "provider", "role": role,
            "name": name, "operator": operator, "url": url,
        })
        .to_string()
    }

    fn start() -> String {
        serde_json::json!({"ts": "2026-10-18T00:00:00Z", "event": "start"}).to_string()
    }

    fn good_run() -> String {
        [
            start(),
            provider_line("a", "alpha", "Op A", "https://a.example"),
            provider_line("b", "beta", "Op B", "https://b.example"),
        ]
        .join("\n")
    }

    #[test]
    fn accepts_a_run_that_names_both_providers() {
        assert_eq!(verify(&good_run()), Ok(()));
    }

    #[test]
    fn rejects_a_run_without_provider_lines() {
        let text = [start(), r#"{"event":"candidate"}"#.into()].join("\n");
        assert_eq!(
            verify(&text),
            Err(RunLogError::MissingProvider { role: "a" })
        );
        let only_a = [
            start(),
            provider_line("a", "alpha", "Op A", "https://a.example"),
        ]
        .join("\n");
        assert_eq!(
            verify(&only_a),
            Err(RunLogError::MissingProvider { role: "b" })
        );
    }

    #[test]
    fn rejects_empty_or_missing_provider_fields() {
        let text = [
            start(),
            provider_line("a", "alpha", "Op A", "https://a.example"),
            provider_line("b", "beta", "", "https://b.example"),
        ]
        .join("\n");
        assert_eq!(
            verify(&text),
            Err(RunLogError::MissingField {
                role: "b",
                field: "operator"
            })
        );
        let no_url = [
            start(),
            provider_line("a", "alpha", "Op A", "https://a.example"),
            r#"{"event":"provider","role":"b","name":"beta","operator":"Op B"}"#.into(),
        ]
        .join("\n");
        assert_eq!(
            verify(&no_url),
            Err(RunLogError::MissingField {
                role: "b",
                field: "url"
            })
        );
    }

    #[test]
    fn checks_only_the_last_run() {
        let text = [good_run(), start()].join("\n");
        assert_eq!(
            verify(&text),
            Err(RunLogError::MissingProvider { role: "a" })
        );
        let text = [start(), good_run()].join("\n");
        assert_eq!(verify(&text), Ok(()));
    }

    #[test]
    fn rejects_a_log_without_a_run_or_with_bad_lines() {
        assert_eq!(verify(""), Err(RunLogError::NoRun));
        let text = [good_run(), "not json".into()].join("\n");
        assert_eq!(verify(&text), Err(RunLogError::BadLine { line: 4 }));
    }

    #[test]
    fn rejects_duplicate_provider_roles() {
        let text = [
            good_run(),
            provider_line("a", "x", "X", "https://x.example"),
        ]
        .join("\n");
        assert_eq!(
            verify(&text),
            Err(RunLogError::DuplicateProvider { role: "a" })
        );
    }

    #[test]
    fn formats_utc_timestamps() {
        assert_eq!(rfc3339_utc(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        let t = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert_eq!(rfc3339_utc(t), "2023-11-14T22:13:20Z");
        let leap = UNIX_EPOCH + Duration::from_secs(951_782_400); // 2000-02-29
        assert_eq!(rfc3339_utc(leap), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn writes_lines_the_verifier_accepts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("run.log");
        let mut log =
            RunLog::open_in(&Dir::open_out(dir.path()).unwrap(), "run.log", false).unwrap();
        log.event("start", serde_json::json!({})).unwrap();
        for (role, name) in [("a", "alpha"), ("b", "beta")] {
            log.event(
                "provider",
                serde_json::json!({"role": role, "name": name, "operator": name, "url": "u"}),
            )
            .unwrap();
        }
        assert!(log.verify().is_ok());
        assert_eq!(log.path(), path);
        drop(log);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 3);
        assert_eq!(verify(&text), Ok(()));
        assert!(verify_file(&path).is_ok());
        let first: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(first["event"], "start");
        assert!(first["ts"].as_str().unwrap().ends_with('Z'));
    }

    fn opened(dir: &Path) -> RunLog {
        RunLog::open_in(&Dir::open_out(dir).unwrap(), "run.log", false).unwrap()
    }

    fn record(log: &mut RunLog) {
        log.event("start", serde_json::json!({})).unwrap();
        for role in ROLES {
            let fields =
                serde_json::json!({"role": role, "name": role, "operator": role, "url": "u"});
            log.event("provider", fields).unwrap();
        }
    }

    /// A killed run can cut its last line. That is no fault of the next one, which reads its own lines.
    #[test]
    fn a_run_is_judged_by_its_own_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("run.log");
        record(&mut opened(dir.path()));
        let mut cut = File::options().append(true).open(&path).unwrap();
        cut.write_all(b"{\"event\":\"caf\xc3").unwrap();
        let mut log = opened(dir.path());
        let none = log.verify();
        assert!(
            matches!(none, Err(AnchorError::RunLog(RunLogError::NoRun))),
            "{none:?}"
        );
        record(&mut log);
        log.verify().unwrap();
        verify_file(&path).unwrap();
        let lines = std::fs::read(&path).unwrap();
        assert_eq!(lines.split(|b| *b == b'\n').count(), 3 + 1 + 3 + 1);
        // The line number counts from the start of this run.
        cut.write_all(b"not json\n").unwrap();
        let bad = log.verify();
        assert!(
            matches!(
                bad,
                Err(AnchorError::RunLog(RunLogError::BadLine { line: 4 }))
            ),
            "{bad:?}"
        );
    }

    /// A full log is kept once, and the next full one replaces it.
    #[test]
    fn a_full_log_starts_a_new_file() {
        let dir = tempfile::tempdir().unwrap();
        let (path, older) = (dir.path().join("run.log"), dir.path().join("run.log.1"));
        let len = |path: &Path| std::fs::metadata(path).map(|m| m.len()).ok();
        drop(opened(dir.path()));
        for (grown, kept) in [
            (MAX_RUN_LOG_BYTES - 2, None),
            (MAX_RUN_LOG_BYTES, Some(MAX_RUN_LOG_BYTES)),
            (MAX_RUN_LOG_BYTES + 1, Some(MAX_RUN_LOG_BYTES + 1)),
        ] {
            let file = File::options().write(true).open(&path).unwrap();
            file.set_len(grown).unwrap();
            drop(opened(dir.path()));
            assert_eq!(len(&older), kept, "{grown}");
            assert_eq!(len(&path) == Some(0), kept.is_some(), "{grown}");
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[test]
    fn an_in_memory_log_writes_no_file_and_still_verifies() {
        let mut log = RunLog::in_memory(false);
        log.event("start", serde_json::json!({"mode": "check"}))
            .unwrap();
        assert!(matches!(
            log.verify(),
            Err(AnchorError::RunLog(RunLogError::MissingProvider {
                role: "a"
            }))
        ));
        for (role, name) in [("a", "alpha"), ("b", "beta")] {
            log.event(
                "provider",
                serde_json::json!({"role": role, "name": name, "operator": name, "url": "u"}),
            )
            .unwrap();
        }
        assert!(log.verify().is_ok());
        assert_eq!(log.text().lines().count(), 3);
        assert_eq!(verify(log.text()), Ok(()));
        assert_eq!(log.path(), Path::new(IN_MEMORY));
    }

    #[test]
    fn verify_file_reports_a_missing_log() {
        assert!(verify_file(Path::new("/nonexistent/run.log")).is_err());
    }
}
