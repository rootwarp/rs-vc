//! Durable record of the keys that completed a doppelganger window (#628).
//!
//! `.rvc.doppelganger_windows` in the keystore directory names the keys whose
//! forward window completed in this installation. Boot skips the window of a
//! key only when this file is valid and names the key, and the slashing
//! database also has a recent attestation of it. Thus the source of a key does
//! not matter: a hand-copied keystore, a secret-provider key and a gRPC remote
//! key are not in the file until this installation watched them for a full
//! window.
//!
//! The liveness loop writes the file again in each epoch, so the file also
//! says in which epoch the process last held its keys. The whole file is not
//! valid, and each key runs a full window, when one of these is true:
//!
//! - It is missing, cannot be read, or does not parse.
//! - Its last epoch is more than [`DEFAULT_MONITORING_EPOCHS`] before the boot
//!   epoch, or after it. The slashing history alone cannot show this downtime,
//!   because an interchange import adds recent history of another client.
//! - It has the id of another slashing database, or another genesis validators
//!   root. A copied keystore directory then does not bring the record with it.
//!
//! One key leaves the file when it is deleted or admitted again, and when a
//! boot does not load it. A boot with detection off removes the file.
//!
//! The file names only keys that rvc has the right to sign for: the validators
//! row says `enabled = true` ([`save_completed`]). An operator disable, a
//! slashing disable, a disable by a DELETE that then failed, a doppelganger
//! hold and a missing row take a key out at the next save. A beacon node
//! outage, a refused sign and `--disable-attesting` do not: rvc can sign
//! again, or still signs other duties, with no new decision of the operator.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

use doppelganger::marker_file::{self, MarkerFile};
use doppelganger::{ForwardWindowMachine, WindowRecord, DEFAULT_MONITORING_EPOCHS};
use eth_types::{Epoch, Root};
use observability::logging::TruncatedPubkey;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};
use validator_store::ValidatorStore;

use crate::detection_marker::{atomic_write, sync_dir};

/// File name in the keystore directory.
pub const WINDOW_RECORD_FILENAME: &str = ".rvc.doppelganger_windows";

const VERSION: u32 = 1;

/// About 160,000 keys. A larger file is not valid.
const MAX_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u32,
    /// The last epoch in which the process had the right to sign for the keys.
    epoch: Epoch,
    genesis_validators_root: String,
    slashing_db_id: String,
    /// Lowercase hex without `0x`.
    pubkeys: BTreeSet<String>,
}

/// What the file holds, as far as this process knows.
struct Contents {
    epoch: Epoch,
    pubkeys: BTreeSet<String>,
    /// The file can differ from `epoch` and `pubkeys`: it was not valid at
    /// boot, or a write, a removal or the sync of the directory failed. The
    /// next save or removal writes it again.
    unknown: bool,
    /// The last save failed and its warning is in the log.
    save_failed: bool,
}

/// Save the completed windows of `machine`, without the keys that `store` does
/// not enable. This can write and fsync a file.
pub(crate) fn save_completed(
    machine: &ForwardWindowMachine,
    store: &ValidatorStore,
    current_epoch: Epoch,
) {
    machine.save_completed_windows(current_epoch, &|pubkey_hex| {
        let mut pubkey = [0u8; 48];
        hex::decode_to_slice(pubkey_hex, &mut pubkey).is_ok() && store.is_signing_enabled(&pubkey)
    });
}

/// The [`WindowRecord`] of one keystore directory.
pub struct WindowRecordFile {
    keystore_dir: PathBuf,
    genesis_validators_root: String,
    slashing_db_id: String,
    contents: Mutex<Contents>,
}

impl WindowRecordFile {
    /// Read the record of `keystore_dir`. A record that is not valid at
    /// `current_epoch` names no key, and the reason is logged.
    pub fn open(
        keystore_dir: &Path,
        genesis_validators_root: &Root,
        slashing_db_id: String,
        current_epoch: Epoch,
    ) -> Self {
        let record = Self {
            keystore_dir: keystore_dir.to_path_buf(),
            genesis_validators_root: hex::encode(genesis_validators_root),
            slashing_db_id,
            contents: Mutex::new(Contents {
                epoch: current_epoch,
                pubkeys: BTreeSet::new(),
                unknown: true,
                save_failed: false,
            }),
        };
        let path = record.path();
        let read = record.read_valid(current_epoch);
        // The last process can have changed the file and then failed to sync
        // the directory. After a power loss, the old file could come back.
        let unknown = match sync_existing_dir(keystore_dir) {
            Ok(()) => false,
            Err(err) => {
                warn!(
                    path = %path.display(),
                    error = %err,
                    "cannot sync the directory of the record of completed doppelganger windows; \
                     each key runs a full window"
                );
                true
            }
        };
        match read {
            Ok(Some(document)) => {
                *record.contents.lock() = Contents {
                    epoch: document.epoch,
                    pubkeys: document.pubkeys,
                    unknown,
                    save_failed: false,
                };
            }
            Ok(None) => {
                record.contents.lock().unknown = unknown;
                info!(
                    path = %path.display(),
                    "no record of completed doppelganger windows; each key runs a full window"
                );
            }
            Err(reason) => warn!(
                path = %path.display(),
                reason,
                "the record of completed doppelganger windows is not valid; \
                 each key runs a full window"
            ),
        }
        record
    }

    fn path(&self) -> PathBuf {
        self.keystore_dir.join(WINDOW_RECORD_FILENAME)
    }

    /// `Ok(None)` when there is no file. `Err` gives the reason why the file
    /// is not valid.
    fn read_valid(&self, current_epoch: Epoch) -> Result<Option<Document>, String> {
        let bytes = match marker_file::read_capped_file(&self.path(), MAX_BYTES) {
            MarkerFile::Absent => return Ok(None),
            MarkerFile::Bytes(bytes) => bytes,
            MarkerFile::Unreadable(err) => return Err(format!("it cannot be read: {err}")),
        };
        let document: Document =
            serde_json::from_slice(&bytes).map_err(|err| format!("it does not parse: {err}"))?;
        if document.version != VERSION {
            return Err(format!("version {} is not {VERSION}", document.version));
        }
        if document.genesis_validators_root != self.genesis_validators_root {
            return Err("it is for another chain".into());
        }
        if document.slashing_db_id != self.slashing_db_id {
            return Err("it is for another slashing database".into());
        }
        let last = document.epoch;
        if last > current_epoch || current_epoch - last > DEFAULT_MONITORING_EPOCHS {
            return Err(format!(
                "its last epoch {last} is not in the {DEFAULT_MONITORING_EPOCHS} epochs before \
                 the current epoch {current_epoch}"
            ));
        }
        Ok(Some(document))
    }

    /// Replace the file. The caller holds the `contents` lock.
    fn write(&self, epoch: Epoch, pubkeys: &BTreeSet<String>) -> io::Result<()> {
        let body = serde_json::to_vec(&Document {
            version: VERSION,
            epoch,
            genesis_validators_root: self.genesis_validators_root.clone(),
            slashing_db_id: self.slashing_db_id.clone(),
            pubkeys: pubkeys.clone(),
        })?;
        atomic_write(&self.keystore_dir, WINDOW_RECORD_FILENAME, &body)
    }
}

impl WindowRecord for WindowRecordFile {
    fn is_complete(&self, pubkey_hex: &str) -> bool {
        let contents = self.contents.lock();
        !contents.unknown && contents.pubkeys.contains(pubkey_hex)
    }

    fn save(&self, current_epoch: Epoch, completed: &dyn Fn() -> Vec<String>) {
        let mut contents = self.contents.lock();
        let pubkeys: BTreeSet<String> = completed().into_iter().collect();
        let same_keys = pubkeys == contents.pubkeys;
        // With no key in the file, its epoch has no effect.
        if !contents.unknown && same_keys && (contents.epoch == current_epoch || pubkeys.is_empty())
        {
            return;
        }
        match self.write(current_epoch, &pubkeys) {
            Ok(()) => {
                *contents =
                    Contents { epoch: current_epoch, pubkeys, unknown: false, save_failed: false };
            }
            Err(err) => {
                // The loop tries again in each slot. Log one warning until a
                // save succeeds.
                if !contents.save_failed {
                    warn!(
                        path = %self.path().display(),
                        error = %err,
                        "cannot save the record of completed doppelganger windows; \
                         a restart can give each key a full window"
                    );
                }
                contents.unknown = true;
                contents.save_failed = true;
            }
        }
    }

    /// When the file cannot be written again without the key, remove the file.
    /// Each key then runs a full window at the next boot.
    fn forget(&self, pubkey_hex: &str) -> bool {
        let mut contents = self.contents.lock();
        let named = contents.pubkeys.remove(pubkey_hex);
        if !named && !contents.unknown {
            return true;
        }
        let Err(write_err) = self.write(contents.epoch, &contents.pubkeys) else {
            contents.unknown = false;
            return true;
        };
        match discard(&self.keystore_dir) {
            Ok(()) => {
                contents.pubkeys.clear();
                contents.unknown = false;
                warn!(
                    path = %self.path().display(),
                    error = %write_err,
                    "cannot write the record of completed doppelganger windows; removed it"
                );
                true
            }
            Err(remove_err) => {
                contents.unknown = true;
                error!(
                    pubkey = %TruncatedPubkey::new(pubkey_hex),
                    path = %self.path().display(),
                    error = %write_err,
                    remove_error = %remove_err,
                    "cannot remove the key from the record of completed doppelganger windows; \
                     remove the file before you load this key again"
                );
                false
            }
        }
    }
}

/// Remove the record. `Ok` only when the removal is durable: a missing file can
/// be an earlier removal that was not synced, so the directory is synced also
/// then.
pub fn discard(keystore_dir: &Path) -> io::Result<()> {
    let path = keystore_dir.join(WINDOW_RECORD_FILENAME);
    let is_missing = |err: &io::Error| err.kind() == io::ErrorKind::NotFound;
    match std::fs::remove_file(&path) {
        Ok(()) => sync_existing_dir(keystore_dir),
        // A read-only file system refuses the removal also for a missing file.
        Err(err)
            if is_missing(&err)
                || std::fs::symlink_metadata(&path).is_err_and(|e| is_missing(&e)) =>
        {
            sync_existing_dir(keystore_dir)
        }
        Err(err) => Err(err),
    }
}

/// Sync the entries of `dir`. A missing directory has none.
fn sync_existing_dir(dir: &Path) -> io::Result<()> {
    match sync_dir(dir) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GVR: Root = [0x11; 32];
    const DB_ID: &str = "00112233445566778899aabbccddeeff";

    fn open_at(dir: &Path, epoch: Epoch) -> WindowRecordFile {
        WindowRecordFile::open(dir, &GVR, DB_ID.into(), epoch)
    }

    fn hexes(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| name.repeat(48)).collect()
    }

    /// Save `names` at epoch 100 in a new directory.
    fn saved_at_100(names: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        open_at(dir.path(), 100).save(100, &|| hexes(names));
        dir
    }

    fn file(dir: &Path) -> PathBuf {
        dir.join(WINDOW_RECORD_FILENAME)
    }

    #[test]
    fn a_saved_key_is_complete_after_a_restart_and_another_key_is_not() {
        let dir = saved_at_100(&["aa"]);
        let record = open_at(dir.path(), 101);
        assert!(record.is_complete(&"aa".repeat(48)));
        assert!(!record.is_complete(&"bb".repeat(48)));
    }

    #[test]
    fn a_missing_record_names_no_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(!open_at(dir.path(), 100).is_complete(&"aa".repeat(48)));
        assert!(!file(dir.path()).exists(), "an open must not create the file");
    }

    /// The limit is the recency limit of the history rule: two epochs. An
    /// epoch after the boot epoch is not a downtime this process can measure.
    #[test]
    fn a_record_is_valid_for_the_monitoring_epochs_after_its_last_epoch() {
        let dir = saved_at_100(&["aa"]);
        let complete_at = |epoch| open_at(dir.path(), epoch).is_complete(&"aa".repeat(48));
        assert!(complete_at(100));
        assert!(complete_at(102));
        assert!(!complete_at(103));
        assert!(!complete_at(99));
    }

    #[test]
    fn a_damaged_record_names_no_key() {
        let dir = saved_at_100(&["aa"]);
        let good = std::fs::read_to_string(file(dir.path())).expect("record");
        let damaged = [
            ("empty", String::new()),
            ("truncated", good[..good.len() - 1].to_string()),
            ("another version", good.replace("\"version\":1", "\"version\":2")),
            ("an unknown field", good.replace("\"version\":1", "\"version\":1,\"x\":0")),
        ];
        for (name, body) in damaged {
            assert_ne!(body, good, "{name}: the fixture must change the file");
            std::fs::write(file(dir.path()), body).expect("write");
            assert!(!open_at(dir.path(), 100).is_complete(&"aa".repeat(48)), "{name}");
        }
        std::fs::write(file(dir.path()), &good).expect("write");
        assert!(open_at(dir.path(), 100).is_complete(&"aa".repeat(48)), "control");
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_record_names_no_key() {
        let dir = saved_at_100(&["aa"]);
        let real = dir.path().join("real");
        std::fs::rename(file(dir.path()), &real).expect("rename");
        std::os::unix::fs::symlink(&real, file(dir.path())).expect("symlink");
        assert!(!open_at(dir.path(), 100).is_complete(&"aa".repeat(48)), "a symlink");

        std::fs::remove_file(file(dir.path())).expect("unlink");
        std::fs::create_dir(file(dir.path())).expect("mkdir");
        assert!(!open_at(dir.path(), 100).is_complete(&"aa".repeat(48)), "a directory");
    }

    /// A copied keystore directory brings the file to a host that has another
    /// slashing database.
    #[test]
    fn a_record_of_another_database_or_chain_names_no_key() {
        let dir = saved_at_100(&["aa"]);
        let other_db = WindowRecordFile::open(dir.path(), &GVR, "ff".repeat(16), 100);
        assert!(!other_db.is_complete(&"aa".repeat(48)));
        let other_chain = WindowRecordFile::open(dir.path(), &[0x22; 32], DB_ID.into(), 100);
        assert!(!other_chain.is_complete(&"aa".repeat(48)));
    }

    /// The save of the running process replaces the file: a key that this boot
    /// did not load leaves it, and the last epoch moves, also with no change of
    /// the keys.
    #[test]
    fn a_save_replaces_the_keys_and_moves_the_epoch() {
        let dir = saved_at_100(&["aa", "bb"]);
        let running = open_at(dir.path(), 101);
        running.save(101, &|| hexes(&["bb"]));
        running.save(102, &|| hexes(&["bb"]));
        let record = open_at(dir.path(), 104);
        assert!(!record.is_complete(&"aa".repeat(48)));
        assert!(record.is_complete(&"bb".repeat(48)));
    }

    /// With no change in the epoch or the keys, a save writes nothing. With no
    /// key, a new epoch writes nothing either.
    #[test]
    fn a_save_without_a_change_writes_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let record = open_at(dir.path(), 100);
        record.save(100, &Vec::new);
        record.save(101, &Vec::new);
        assert!(!file(dir.path()).exists());
        record.save(101, &|| hexes(&["aa"]));
        std::fs::remove_file(file(dir.path())).expect("the first key must write the file");
        record.save(101, &|| hexes(&["aa"]));
        assert!(!file(dir.path()).exists());
        record.save(102, &|| hexes(&["aa"]));
        assert!(file(dir.path()).exists(), "a new epoch must write the file");
    }

    /// A record that was not valid at boot is replaced, also when no key has
    /// completed a window.
    #[test]
    fn a_save_replaces_a_record_that_was_not_valid() {
        let dir = saved_at_100(&["aa"]);
        open_at(dir.path(), 200).save(200, &Vec::new);
        assert!(!open_at(dir.path(), 100).is_complete(&"aa".repeat(48)));
    }

    #[test]
    fn a_forgotten_key_leaves_the_file_at_once_and_the_others_stay() {
        let dir = saved_at_100(&["aa", "bb"]);
        open_at(dir.path(), 101).forget(&"aa".repeat(48));
        let record = open_at(dir.path(), 101);
        assert!(!record.is_complete(&"aa".repeat(48)));
        assert!(record.is_complete(&"bb".repeat(48)));
        assert!(
            !open_at(dir.path(), 103).is_complete(&"bb".repeat(48)),
            "a removal must not move the last epoch"
        );
    }

    /// The rewrite without the key fails on its file fsync. The old file still
    /// names the key, so the removal of the whole file is the safe result.
    #[test]
    fn a_forget_that_cannot_write_removes_the_file() {
        let dir = saved_at_100(&["aa", "bb"]);
        let record = open_at(dir.path(), 101);
        let _fault = crate::detection_marker::arm_fsync_failures(1);
        record.forget(&"aa".repeat(48));
        assert!(!file(dir.path()).exists());
        record.save(101, &|| hexes(&["bb"]));
        assert!(open_at(dir.path(), 101).is_complete(&"bb".repeat(48)), "the next save repairs it");
    }

    /// The rewrite fails, and an operator already deleted the file. The key is
    /// out of the record, so the removal is a success and the next save works.
    #[test]
    fn a_missing_record_counts_as_a_successful_removal() {
        let dir = saved_at_100(&["aa", "bb"]);
        let record = open_at(dir.path(), 101);
        std::fs::remove_file(file(dir.path())).expect("unlink");
        discard(dir.path()).expect("a missing record is already removed");

        let _fault = crate::detection_marker::arm_fsync_failures(1);
        assert!(record.forget(&"aa".repeat(48)), "the removal must count as a success");
        assert!(!file(dir.path()).exists());
    }

    /// The old file cannot be replaced or removed, so it still names the key.
    #[test]
    fn a_record_that_cannot_be_removed_reports_the_failure() {
        let dir = saved_at_100(&["aa"]);
        let record = open_at(dir.path(), 101);
        let path = file(dir.path());
        std::fs::remove_file(&path).expect("unlink");
        std::fs::create_dir(&path).expect("a directory stays in the place of the file");
        assert!(!record.forget(&"aa".repeat(48)));
        std::fs::remove_dir(&path).expect("rmdir");
        assert!(record.forget(&"aa".repeat(48)), "the next removal tries again");
    }

    /// The file is removed, and then the fsync of the directory fails. After a
    /// power loss the old file could come back, so this is not a removal. The
    /// next removal finds no file, and it must still sync the directory.
    #[cfg(unix)]
    #[test]
    fn a_removal_counts_only_after_the_directory_is_synced() {
        use crate::detection_marker::{arm_fsync_failure_for, arm_fsync_failures};

        let key = "aa".repeat(48);
        let dir = saved_at_100(&["aa"]);
        let record = open_at(dir.path(), 101);
        // The first fsync of each removal is that of the new file. It fails, so
        // no removal can succeed with a write.
        let forget = |record: &WindowRecordFile| {
            let _no_write = arm_fsync_failures(1);
            record.forget(&key)
        };

        let no_sync = arm_fsync_failure_for(dir.path(), 0);
        assert!(!forget(&record), "the unlink is not durable");
        assert!(!file(dir.path()).exists(), "fixture: the unlink itself succeeded");
        assert!(!forget(&record), "a missing file does not prove a durable removal");
        assert!(discard(dir.path()).is_err(), "also not for a run without detection");
        let restarted = open_at(dir.path(), 101);
        assert!(!forget(&restarted), "a restart must not lose the open removal");

        drop(no_sync);
        assert!(forget(&record), "the sync succeeded");
        assert!(forget(&restarted));
        assert!(forget(&open_at(dir.path(), 101)), "the start synced the directory");
    }

    /// The save replaces the file, and then the fsync of the directory fails.
    /// The file names a key that the process does not know it wrote. A DELETE
    /// of that key must still take it out.
    #[cfg(unix)]
    #[test]
    fn a_forget_after_a_half_done_save_rewrites_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let record = open_at(dir.path(), 100);
        let fault = crate::detection_marker::arm_fsync_failure_for(dir.path(), 0);
        record.save(100, &|| hexes(&["aa"]));
        drop(fault);
        assert!(
            open_at(dir.path(), 100).is_complete(&"aa".repeat(48)),
            "fixture: the failed save left the key in the file"
        );
        record.forget(&"aa".repeat(48));
        assert!(!open_at(dir.path(), 100).is_complete(&"aa".repeat(48)));
    }

    /// One warning for each change of state: not one in each slot, and not zero
    /// when the file was not valid at the boot.
    #[tracing_test::traced_test]
    #[test]
    fn a_failed_save_logs_one_warning_until_a_save_succeeds() {
        let count = |expected: usize| {
            logs_assert(move |lines: &[&str]| {
                let found = lines.iter().filter(|line| line.contains("cannot save the record"));
                match found.count() {
                    count if count == expected => Ok(()),
                    count => Err(format!("{count} warnings, not {expected}")),
                }
            });
        };
        let fail = |record: &WindowRecordFile, epoch| {
            let _fault = crate::detection_marker::arm_fsync_failures(1);
            record.save(epoch, &|| hexes(&["aa"]));
        };
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(file(dir.path()), "damaged").expect("write");
        let record = open_at(dir.path(), 100);
        fail(&record, 100);
        count(1);
        fail(&record, 101);
        count(1);
        record.save(101, &|| hexes(&["aa"]));
        fail(&record, 102);
        count(2);
    }
}
