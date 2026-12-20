//! The C4 durable file set: what cl-chain needs to restart, as plain files under
//! `<datadir>/durable/`, outside MDBX. The env can be lost or replaced and this set still names
//! the restart base; no MDBX table holds any of it.
//!
//! # Layout (format version 1; #106 installs anchors in it unchanged)
//!
//! ```text
//! <datadir>/durable/
//!   VERSION              "1\n"
//!   CURRENT              "anchor-<root>\n" or "finalized-<root>\n": the restart base
//!   anchor-<root>/       the operator's anchor (install_anchor); <root> is the anchor's root.
//!                        Kept beside finalized-* until a new anchor replaces it
//!   finalized-<root>/    the latest finalized block and its state (advance_finality)
//!     block.ssz          the block, SSZ (opaque here, never decoded)
//!     state.ssz          its post-state, SSZ
//!     envelope.ssz       optional: its Gloas payload envelope, SSZ
//!     anchor             the operator anchor checkpoint: root (32) ‖ epoch (u64 BE). In finalized-*
//!                        then the root (32) of the base before it
//!     old-log            empty, only in a new anchor-*: import.log is still of the chain before it
//!   import.log           one frame per imported block, plus a later payload-verdict frame (see import_log)
//! ```
//!
//! `<root>` is exactly the 64 lowercase hex characters of the 32-byte block root, always
//! formatted from the root's bytes. CURRENT names exactly one base dir. `anchor` is carried into
//! every `finalized-*` dir, so the ancestry check against the operator anchor (#192) survives
//! finality advances. Each restart does that check ([`super::fc_restore`]). A finalized base also names
//! the base before it, so the check walks only between these two: the start on the older base, or the
//! finality of fork choice above it, is the check of the rest.
//!
//! # How long a base is kept
//!
//! The chain core advances the base when finality moves, after the block and the head stamp that names
//! it finalized are in MDBX. So a restart never finds a base that MDBX does not have. The new dir has no
//! `envelope.ssz`: `import.log` has the verdict on that payload, and MDBX the envelope.
//!
//! Another thread writes the base, one at a time, and the imports go on. If finality moves meanwhile,
//! only the newest block waits. A write that fails is tried again after a pause. A stop ends a write
//! before CURRENT names the new base, and waits for one after it.
//!
//! - `finalized-<root>/` is kept until the next advance.
//! - `anchor-<root>/` is kept as long as the datadir has this anchor. A fork-choice snapshot from
//!   before the first finality builds on the state of the anchor, which no MDBX table has. Only
//!   [`FileSet::install_anchor`] of another anchor removes it. Do not remove it by hand.
//! - `import.log` loses the frames of the other branches before the write of a base. After it, it loses
//!   the frames at or below the slot of the base, but not those of the base. A crash between the two
//!   leaves a longer log, which the next advance cuts. A new anchor takes all frames out, because they
//!   are of the old chain.
//!
//! # Writes
//!
//! - Every file, VERSION and CURRENT included: `<name>.tmp` written and fsync'd, renamed onto
//!   `<name>`, `durable/` fsync'd. A crash leaves the old content or the new, never a mix.
//! - A base dir: built as `.tmp-<name>/` (each file written and fsync'd, the dir fsync'd),
//!   renamed into place, `durable/` fsync'd.
//! - A base change ([`FileSet::install_anchor`], [`FileSet::advance_finality`]): the new dir,
//!   then CURRENT swapped, then every base dir the new base does not keep deleted. A base keeps
//!   itself and `anchor-<root>/` of the anchor it carries. So a finality advance deletes only the
//!   previous `finalized-*` dir, never the anchor dir: the anchor's block, state and envelope
//!   stay for the ancestry check (#192). A new anchor is a new trust root: installing it deletes
//!   the previous anchor dir and every `finalized-*` dir. A crash at any step leaves CURRENT
//!   naming one complete base: the old one until CURRENT is renamed, the new one from then on.
//! - A new anchor does not start with the imports of the old chain. If there is a log, the new dir has
//!   the mark `old-log`. The mark says nothing until CURRENT names the dir, so the old base keeps its
//!   whole log until then. After it, `import.log` is replaced with an empty one and the mark goes, both
//!   before the first append. An open that finds the mark in the current base does the same. So a crash
//!   leaves the old base with its log, or the new base with an empty one. The old frames are not read, so
//!   a corrupt log is no obstacle. The mark comes and goes with its dir: it cannot be of another base.
//! - The anchor that the current base carries is not installed again ([`Error::AnchorIsInstalled`],
//!   [`Error::BaseIsCurrent`]). To write its dir a second time, the only good one must go first.
//! - [`FileSet::record_import`]: one frame appended and fsync'd. Until `durable/` has been
//!   fsync'd with `import.log` in it since the open, the append fsyncs `durable/` too, so the
//!   log's entry is durable before the import is acknowledged. A failed append is cut back
//!   off (truncate, fsync) before the error returns, so the next append follows the last good
//!   frame. If that cut fails too, the set takes no more writes ([`Error::Poisoned`]) until it
//!   is reopened, and the reopen cuts the torn tail.
//!
//! # Modes and symlinks
//!
//! `durable/` and each base dir are 0700, and each file is 0600. An older build wrote them with the
//! umask. If one of them lets in the group or others, the open takes those bits away and logs a warning.
//! If cl-chain does not own it, or the change fails, the open logs a warning and goes on.
//!
//! Neither `durable/` nor a file or a directory of the set in it can be a symlink: the open fails, and
//! the target is not read or changed. A symlink that comes after the open is not followed either. The path
//! of the datadir can lead through symlinks.
//!
//! # A corrupt log
//!
//! A bad frame with more after it is [`Error::CorruptImportLog`], and [`FileSet::open`] fails before it
//! gives a set. So in node mode the start ends, and no `BootstrapStream` can come to
//! [`FileSet::install_anchor`]. Node mode installs an anchor only where there is none, too. The operator
//! starts with a new data directory from a checkpoint. `install_anchor` itself takes a log that became
//! corrupt after the open.
//!
//! # Open
//!
//! [`FileSet::open`] opens `durable/` and holds it open. It checks VERSION: missing on a missing or
//! empty `durable/` (crash leftovers aside) it is created, after an fsync of the datadir and of the
//! directory that holds the datadir, which can be new too (if that last one fails, a warning); missing
//! otherwise is [`Error::MissingVersion`]; newer is [`Error::NewerVersion`]; anything but `1\n` is
//! [`Error::UnknownVersion`]. It then resolves CURRENT: the text must parse as a base name whose
//! re-formatted bytes are equal to it (so no `..`, `/`, NUL, uppercase, wrong length or extra bytes),
//! naming a real directory (not a symlink) in `durable/`; else [`Error::BadCurrent`] or
//! [`Error::BaseNotDir`], with nothing deleted. The base is read next ([`Error::BadBase`], nothing
//! deleted), and then the modes are checked, which finds each symlink. CURRENT is fsync'd again, and an
//! install that stopped after CURRENT is completed (`old-log`). Only then are a crash's leftovers
//! removed: `*.tmp`, `.tmp-*` and base dirs the base does not keep (any other anchor dir, any stale
//! `finalized-*` dir); nothing else is touched. Last, `import.log` is loaded, a torn or bad last frame
//! cut with a warning, and if it exists `durable/` is fsync'd before any append: a crash between the
//! log's creation and the fsync of its entry is repaired here.

use std::{
    fmt,
    fs::{self, File},
    io::{self, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

use rustix::fs::{FileType, Mode, OFlags};

use super::atomic::{is_leftover, AtomicDir, Content, Hooks};
#[cfg(feature = "test-hooks")]
pub use super::atomic::{AppendFault, Step};
#[cfg(not(feature = "test-hooks"))]
use super::atomic::{AppendFault, Step};
use super::base::BaseName;
pub use super::base::{Base, BaseFiles, BaseKind, Checkpoint};
use super::dir::{optional, Dir, DIR_MODE, FILE_MODE};
use super::import_log;
pub use super::import_log::{ElStatus, ImportRecord, PayloadStatus};

/// The file set format this build reads and writes, in VERSION.
pub const FORMAT_VERSION: u64 = 1;

const DIR: &str = "durable";
/// The name of the datadir in [`Step::DirSynced`].
const DATADIR: &str = "datadir";
const VERSION: &str = "VERSION";
const CURRENT: &str = "CURRENT";
const IMPORT_LOG: &str = "import.log";
const BLOCK: &str = "block.ssz";
const STATE: &str = "state.ssz";
const ENVELOPE: &str = "envelope.ssz";
const ANCHOR: &str = "anchor";
/// In the dir of a new anchor: `import.log` is of the chain before it.
const OLD_LOG: &str = "old-log";
/// The checkpoint in an `anchor` file.
const ANCHOR_LEN: usize = 32 + 8;
/// The most that is read of VERSION, CURRENT or `anchor`: more than a good one has. The longest is a
/// CURRENT of 75 bytes.
const SMALL_FILE_BYTES: u64 = 128;
/// What [`Dir`] gives for a symlink, and for a file in the place of a directory.
const NOT_FOLLOWED: io::ErrorKind = io::ErrorKind::InvalidData;

/// Errors of the durable file set.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file system call failed.
    #[error("io: {0}")]
    Io(#[from] io::Error),
    /// `durable/` holds files but no VERSION.
    #[error("{} holds files but no VERSION", dir.display())]
    MissingVersion {
        /// The `durable/` dir.
        dir: PathBuf,
    },
    /// VERSION is newer than [`FORMAT_VERSION`]: a newer cl-chain wrote the set.
    #[error("durable VERSION {found} is newer than {FORMAT_VERSION}")]
    NewerVersion {
        /// The stored version.
        found: u64,
    },
    /// VERSION is not a version this build knows.
    #[error("durable VERSION {found:?} is not a known version")]
    UnknownVersion {
        /// Its bytes, escaped.
        found: String,
    },
    /// CURRENT is torn or malformed: not exactly one base name and a newline.
    #[error("CURRENT {found:?} names no base")]
    BadCurrent {
        /// Its bytes, escaped.
        found: String,
    },
    /// CURRENT names a base that is not a real directory in `durable/`.
    #[error("CURRENT names {name}, which is not a directory in durable/")]
    BaseNotDir {
        /// The base name.
        name: String,
    },
    /// The base CURRENT names lacks a file, or its `anchor` is malformed.
    #[error("base {name}: {file} is missing or malformed")]
    BadBase {
        /// The base name.
        name: String,
        /// The file.
        file: &'static str,
    },
    /// [`FileSet::advance_finality`] before any anchor is installed.
    #[error("no base is installed")]
    NoBase,
    /// The new base is the current one.
    #[error("{name} is already the current base")]
    BaseIsCurrent {
        /// The base name.
        name: String,
    },
    /// [`FileSet::install_anchor`] of the anchor that the current finalized base carries. Nothing was
    /// written.
    #[error("{name} is already the anchor of the current base")]
    AnchorIsInstalled {
        /// The name of the anchor's dir.
        name: String,
    },
    /// A bad `import.log` frame with more data after it: not a torn tail.
    #[error(
        "import.log has a bad record at byte {offset} with more after it: start with a new data \
         directory from a checkpoint"
    )]
    CorruptImportLog {
        /// Where the bad frame starts.
        offset: u64,
    },
    /// An earlier write failed and left an `import.log` that takes no append. Either an append failed,
    /// and so did the cut that takes its frame back off: the log can end in a torn frame. Or an install
    /// failed after CURRENT named the new anchor: the log can be of the old chain. The call that failed
    /// gave its own error. Each later write of this [`FileSet`] is refused with this error and changes
    /// nothing. Open the set again: the open repairs the log.
    #[error("an earlier write left import.log in disorder; reopen the durable file set")]
    Poisoned,
    /// A crash injected by [`FileSet::open_crashing`]: the operation stopped there and left the
    /// disk as it was.
    #[cfg(feature = "test-hooks")]
    #[error("injected crash at {step:?} of {name}")]
    Crashed {
        /// The step.
        step: Step,
        /// The file or dir it was writing.
        name: String,
    },
}

/// `Result` with [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// What [`FileSet::open`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Loaded {
    /// The restart base; `None` before the first [`FileSet::install_anchor`].
    pub base: Option<Base>,
    /// `import.log`'s records in append order, a torn tail cut.
    pub imports: Vec<ImportRecord>,
}

impl Loaded {
    /// Whether `root`'s import completed: `import.log` records it. A block in MDBX `blocks`
    /// with no record was never acknowledged (the process died between the commit and the
    /// append) and is ignored.
    #[must_use]
    pub fn is_imported(&self, root: &[u8; 32]) -> bool {
        self.imports.iter().any(|record| record.root == *root)
    }
}

/// The durable file set of one datadir. Its writes take `&mut self`: one writer.
pub struct FileSet {
    /// Shared with the thread of a [`BaseWrite`].
    dir: Arc<AtomicDir>,
    /// What the next [`Self::record_import`] injects (`test-hooks`); nothing without the
    /// feature.
    fault: AppendFault,
    /// [`Error::Poisoned`]: no more writes until a reopen.
    poisoned: bool,
    /// `durable/` was fsync'd with `import.log` in it since the open.
    log_synced: bool,
}

impl fmt::Debug for FileSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileSet")
            .field("dir", &self.durable().path())
            .finish_non_exhaustive()
    }
}

impl FileSet {
    /// Opens `<datadir>/durable/` (see the module docs): VERSION, CURRENT, cleanup, the base
    /// and the import log.
    ///
    /// Precondition: the datadir has no other `FileSet` that writes, in this process or in another. The
    /// temp names are fixed, and an open deletes each temp file that it finds, so two writers destroy
    /// the files of each other. No lock file enforces it. Node mode opens the store env of the datadir
    /// first, and the writer guard of that env keeps a second cl-chain out.
    pub fn open(datadir: &Path) -> Result<(Self, Loaded)> {
        Self::open_with(datadir, Hooks::default())
    }

    /// [`Self::open`] with a crash injected wherever `crash_at` returns true, also during the
    /// open: the operation returns [`Error::Crashed`] and leaves the disk as it is.
    #[cfg(feature = "test-hooks")]
    pub fn open_crashing(
        datadir: &Path,
        crash_at: impl Fn(Step, &str) -> bool + Send + Sync + 'static,
    ) -> Result<(Self, Loaded)> {
        Self::open_with(datadir, Hooks::crashing(crash_at))
    }

    fn open_with(datadir: &Path, hooks: Hooks) -> Result<(Self, Loaded)> {
        fs::create_dir_all(datadir)?;
        let parent = Dir::open_path(datadir)?;
        let durable = match optional(parent.dir(DIR))? {
            Some(durable) => durable,
            None => parent.create_dir(DIR)?,
        };
        let mut set = Self {
            dir: Arc::new(AtomicDir::new(durable, hooks)),
            fault: AppendFault::default(),
            poisoned: false,
            log_synced: false,
        };
        set.check_version(&parent)?;
        let base = set.current()?.map(|name| set.read_base(name)).transpose()?;
        let keep: Vec<BaseName> = base
            .iter()
            .flat_map(|base| kept(BaseName::of(base), base.anchor))
            .collect();
        tighten_all(set.durable(), &keep)?;
        if let Some(base) = &base {
            sync_current(&set.dir)?;
            if base.kind == BaseKind::Anchor {
                set.drop_old_log(BaseName::of(base))?;
            }
        }
        clean(&set.dir, &keep)?;
        let imports = set.load_log()?;
        Ok((set, Loaded { base, imports }))
    }

    /// `durable/`.
    fn durable(&self) -> &Dir {
        &self.dir.dir
    }

    /// Makes `anchor` the restart base: writes `anchor-<root>/` with `files`, swaps CURRENT to
    /// it, then deletes the previous base. A new anchor is a new trust root, so the previous
    /// anchor dir and every `finalized-*` dir go, and so does each record of `import.log`.
    ///
    /// An error before CURRENT names the anchor leaves the old base and its log, and this set goes on. If
    /// one comes after it and the old log is not gone, the set is [`Error::Poisoned`].
    ///
    /// The anchor that the current base carries is refused: [`Error::BaseIsCurrent`] if it is that
    /// base, else [`Error::AnchorIsInstalled`].
    pub fn install_anchor(&mut self, anchor: Checkpoint, files: &BaseFiles<'_>) -> Result<()> {
        self.writable()?;
        let old = self.current()?;
        let new = BaseName {
            kind: BaseKind::Anchor,
            root: anchor.root,
        };
        if let Some(base) = old.filter(|base| base.kind == BaseKind::Finalized) {
            if self.read_anchor(base)?.0.root == anchor.root {
                return Err(Error::AnchorIsInstalled {
                    name: new.to_string(),
                });
            }
        }
        let (block, state) = (bytes(files.block), bytes(files.state));
        let contents: [Content<'_>; 2] = [&block, &state];
        let old_log = self.has_log()?;
        write_base(
            &self.dir,
            old,
            new,
            anchor,
            contents,
            files.envelope,
            old_log,
        )?;
        let swapped = make_current(&self.dir, new).and_then(|()| self.drop_old_log(new));
        if swapped.is_err() && old_log {
            // Not if CURRENT is still the old one: the log is its own.
            self.poisoned = self.current().map_or(true, |base| base == Some(new));
        }
        swapped?;
        clean(&self.dir, &kept(new, anchor))
    }

    /// Whether `import.log` has any bytes. A directory in its place is an error: no log can replace it.
    fn has_log(&self) -> Result<bool> {
        let Some(stat) = self.durable().stat(IMPORT_LOG)? else {
            return Ok(false);
        };
        let kind = FileType::from_raw_mode(stat.st_mode);
        if kind.is_dir() {
            let kind = io::ErrorKind::IsADirectory;
            return Err(io::Error::new(kind, "import.log is a directory").into());
        }
        Ok(!kind.is_file() || stat.st_size != 0)
    }

    /// Replaces `import.log` with an empty one, without a read of it, if the dir of `new` has the mark
    /// [`OLD_LOG`], and then removes the mark. CURRENT must name `new` durably. An append before the mark
    /// is gone would be lost at the next open.
    fn drop_old_log(&mut self, new: BaseName) -> Result<()> {
        let dir = self.durable().dir(new.to_string())?;
        if dir.stat(OLD_LOG)?.is_none() {
            return Ok(());
        }
        self.replace_log(&[])?;
        dir.remove(OLD_LOG)?;
        Ok(dir.sync()?)
    }

    /// Makes the finalized block `root` the restart base: writes `finalized-<root>/` with
    /// `files` and the current base's anchor, swaps CURRENT to it, then deletes the previous
    /// `finalized-*` dir. `anchor-<root>/` of the carried anchor is kept.
    pub fn advance_finality(&mut self, root: [u8; 32], files: &BaseFiles<'_>) -> Result<()> {
        let (block, state) = (bytes(files.block), bytes(files.state));
        self.begin_finality(root)?
            .run(&block, &state, files.envelope)
    }

    /// [`Self::advance_finality`] for another thread. Until it ends, this set can append to `import.log`
    /// and nothing else.
    pub(crate) fn begin_finality(&self, root: [u8; 32]) -> Result<BaseWrite> {
        self.writable()?;
        let old = self.current()?.ok_or(Error::NoBase)?;
        Ok(BaseWrite {
            dir: Arc::clone(&self.dir),
            old,
            new: BaseName {
                kind: BaseKind::Finalized,
                root,
            },
            anchor: self.read_anchor(old)?.0,
        })
    }

    /// Rewrites `import.log` atomically with only the frames that `keep` takes, in their order. It reads
    /// the old log frame by frame.
    pub(crate) fn compact_log(&mut self, keep: impl Fn(&ImportRecord) -> bool) -> Result<()> {
        self.writable()?;
        let Some(log) = optional(self.durable().open(IMPORT_LOG, OFlags::RDONLY))? else {
            return Ok(());
        };
        let mut log = BufReader::new(log);
        let (mut kept, mut offset) = (Vec::new(), 0);
        let mut frame = [0; import_log::FRAME_LEN];
        loop {
            match log.read_exact(&mut frame) {
                Ok(()) => {}
                // A failed append is cut back off, so this is the end and not a torn frame.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            }
            let record = import_log::record_at(&frame).ok_or(Error::CorruptImportLog { offset })?;
            if keep(&record) {
                kept.extend_from_slice(&frame);
            }
            offset += import_log::FRAME_LEN as u64;
        }
        if kept.len() as u64 == offset {
            return Ok(());
        }
        self.replace_log(&kept)
    }

    fn replace_log(&mut self, frames: &[u8]) -> Result<()> {
        // If the last fsync fails, the next append does it.
        self.log_synced = false;
        self.dir.write_file(IMPORT_LOG, frames)?;
        self.log_synced = true;
        Ok(())
    }

    /// Appends `record` to `import.log` and fsyncs it.
    ///
    /// Contract: call it after the block's `blocks` transaction has committed and before the
    /// import is acknowledged. A crash before it leaves a block with no record, which loading
    /// ignores ([`Loaded::is_imported`]); once it returns, both are durable.
    ///
    /// On an I/O error the import is not acknowledged and the frame is cut back off: the file
    /// is truncated to its length before the append and fsync'd, so a partial frame never sits
    /// before a later good one. If that fails too, the set is poisoned: this call gives the I/O
    /// error, and every later write is [`Error::Poisoned`] until [`Self::open`], whose load cuts the
    /// torn tail.
    pub fn record_import(&mut self, record: &ImportRecord) -> Result<()> {
        self.writable()?;
        let fault = std::mem::take(&mut self.fault);
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::APPEND;
        let mut file = self.durable().open(IMPORT_LOG, flags)?;
        let len = file.metadata()?.len();
        let appended = self.append(&mut file, record, fault);
        // Only an I/O error: an injected crash is the process dying, and nothing runs after it.
        if let Err(Error::Io(_)) = appended {
            if fault.truncate(&file, len).is_err() {
                self.poisoned = true;
            }
        }
        appended
    }

    /// Makes the next [`Self::record_import`] fail as `fault` says, once.
    #[cfg(feature = "test-hooks")]
    pub fn fail_next_append(&mut self, fault: AppendFault) {
        self.fault = fault;
    }

    /// Writes `record`'s frame at the end of `file` and fsyncs it, and `durable/` too if it
    /// was not fsync'd with the log in it since the open.
    fn append(&mut self, file: &mut File, record: &ImportRecord, fault: AppendFault) -> Result<()> {
        fault.write(file, &import_log::frame(record))?;
        self.dir.at(Step::Written, IMPORT_LOG)?;
        fault.sync(file)?;
        if !self.log_synced {
            self.sync_log_entry()?;
        }
        Ok(())
    }

    /// fsyncs `durable/`, so `import.log`'s entry in it is durable.
    fn sync_log_entry(&mut self) -> Result<()> {
        self.durable().sync()?;
        self.log_synced = true;
        self.dir.at(Step::DirSynced, DIR)
    }

    /// Whether a restart can find the base `root`: CURRENT names it, or CURRENT does not read.
    pub(crate) fn may_name(&self, root: [u8; 32]) -> bool {
        self.current()
            .map_or(true, |base| base.is_some_and(|base| base.root == root))
    }

    /// [`Error::Poisoned`] after a write that left the log in disorder.
    fn writable(&self) -> Result<()> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        Ok(())
    }

    /// Checks VERSION, or writes it in a new `durable/`, which is in `datadir`.
    fn check_version(&self, datadir: &Dir) -> Result<()> {
        let durable = self.durable();
        if let Some(bytes) = read_small(durable, VERSION)? {
            return parse_version(&bytes);
        }
        if durable.names()?.iter().any(|name| !is_leftover(name)) {
            return Err(Error::MissingVersion {
                dir: durable.path().to_path_buf(),
            });
        }
        // Also if `durable/` was there: a crash can have come before these. Once there is a VERSION,
        // both entries are durable.
        datadir.sync()?;
        sync_parent(datadir.path());
        self.dir.at(Step::DirSynced, DATADIR)?;
        self.dir
            .write_file(VERSION, format!("{FORMAT_VERSION}\n").as_bytes())
    }

    /// The base CURRENT names, or `None` before the first anchor.
    pub(crate) fn current_base(&self) -> Result<Option<Base>> {
        current_base_in(self.durable())
    }

    /// A reader of the same files. It opens no second writer.
    pub(crate) fn reads(&self) -> FileReads {
        FileReads {
            dir: Arc::clone(&self.dir),
        }
    }

    /// The root of the base CURRENT names and the operator anchor that it carries, without the block
    /// and the state. `None` before the first anchor.
    pub(crate) fn base_root(&self) -> Result<Option<([u8; 32], Checkpoint)>> {
        self.current()?
            .map(|name| Ok((name.root, self.read_anchor(name)?.0)))
            .transpose()
    }

    /// The operator anchor that the base CURRENT names carries, and the base before that base.
    pub(crate) fn current_anchor(&self) -> Result<Option<(Checkpoint, [u8; 32])>> {
        let name = self.current()?;
        name.map(|name| self.read_anchor(name)).transpose()
    }

    /// The SSZ of the state in `anchor-<root>/`, which is kept beside a finalized base.
    pub(crate) fn anchor_state(&self, root: [u8; 32]) -> Result<Option<Vec<u8>>> {
        anchor_state_in(self.durable(), root)
    }

    /// `import.log` in append order. A torn tail is cut, as on open.
    pub(crate) fn read_imports(&mut self) -> Result<Vec<ImportRecord>> {
        self.load_log()
    }

    /// The base CURRENT names, `None` without a CURRENT.
    fn current(&self) -> Result<Option<BaseName>> {
        current_in(self.durable())
    }

    /// The operator anchor that `name` carries, and the base before `name`.
    fn read_anchor(&self, name: BaseName) -> Result<(Checkpoint, [u8; 32])> {
        read_anchor_in(&self.durable().dir(name.to_string())?, name)
    }

    fn read_base(&self, name: BaseName) -> Result<Base> {
        read_base_in(self.durable(), name)
    }

    fn load_log(&mut self) -> Result<Vec<ImportRecord>> {
        let Some(file) = optional(self.durable().open(IMPORT_LOG, OFlags::RDWR))? else {
            return Ok(Vec::new());
        };
        let log = import_log::load(BufReader::new(&file))?;
        if log.dropped > 0 {
            tracing::warn!(
                offset = log.good,
                bytes = log.dropped,
                "import.log: the last frame is torn or bad and is cut off"
            );
            file.set_len(log.good)?;
            file.sync_all()?;
        }
        self.sync_log_entry()?;
        Ok(log.records)
    }
}

/// One finality advance, which can run beside the appends to `import.log`
/// ([`FileSet::begin_finality`]).
pub(crate) struct BaseWrite {
    dir: Arc<AtomicDir>,
    old: BaseName,
    new: BaseName,
    anchor: Checkpoint,
}

impl BaseWrite {
    /// Writes the base and swaps CURRENT. `block` and `state` write their SSZ.
    pub(crate) fn run(
        self,
        block: Content<'_>,
        state: Content<'_>,
        envelope: Option<&[u8]>,
    ) -> Result<()> {
        let (old, new, anchor) = (Some(self.old), self.new, self.anchor);
        let contents = [block, state];
        write_base(&self.dir, old, new, anchor, contents, envelope, false)?;
        make_current(&self.dir, new)?;
        clean(&self.dir, &kept(new, anchor))
    }
}

/// Reads of `durable/` that another thread can hold while the core keeps the writer.
#[derive(Clone)]
pub(crate) struct FileReads {
    dir: Arc<AtomicDir>,
}

impl FileReads {
    /// The base CURRENT names, or `None` before the first anchor.
    pub(crate) fn current_base(&self) -> Result<Option<Base>> {
        current_base_in(&self.dir.dir)
    }

    /// The SSZ of the state in `anchor-<root>/`.
    pub(crate) fn anchor_state(&self, root: [u8; 32]) -> Result<Option<Vec<u8>>> {
        anchor_state_in(&self.dir.dir, root)
    }
}

/// The base CURRENT names in `dir`, or `None` before the first anchor.
fn current_base_in(dir: &Dir) -> Result<Option<Base>> {
    current_in(dir)?
        .map(|name| read_base_in(dir, name))
        .transpose()
}

/// The base CURRENT names, `None` without a CURRENT.
fn current_in(dir: &Dir) -> Result<Option<BaseName>> {
    let Some(bytes) = read_small(dir, CURRENT)? else {
        return Ok(None);
    };
    let name = bytes
        .strip_suffix(b"\n")
        .and_then(|text| std::str::from_utf8(text).ok())
        .and_then(BaseName::parse)
        .ok_or_else(|| Error::BadCurrent {
            found: bytes.escape_ascii().to_string(),
        })?;
    match dir.dir(name.to_string()) {
        Ok(_) => Ok(Some(name)),
        Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | NOT_FOLLOWED) => {
            Err(Error::BaseNotDir {
                name: name.to_string(),
            })
        }
        Err(e) => Err(e.into()),
    }
}

fn read_base_in(dir: &Dir, name: BaseName) -> Result<Base> {
    let dir = dir.dir(name.to_string())?;
    let required = |file| read_optional(&dir, file)?.ok_or_else(|| bad_base(name, file));
    let (anchor, before) = read_anchor_in(&dir, name)?;
    Ok(Base {
        kind: name.kind,
        root: name.root,
        anchor,
        before,
        block: required(BLOCK)?,
        state: required(STATE)?,
        envelope: read_optional(&dir, ENVELOPE)?,
    })
}

/// The SSZ of the state in `anchor-<root>/`.
fn anchor_state_in(dir: &Dir, root: [u8; 32]) -> Result<Option<Vec<u8>>> {
    let name = BaseName {
        kind: BaseKind::Anchor,
        root,
    };
    match optional(dir.dir(name.to_string()))? {
        Some(dir) => read_optional(&dir, STATE),
        None => Ok(None),
    }
}

/// [`FileSet::read_anchor`] in `dir`, which is the open dir of `name`.
fn read_anchor_in(dir: &Dir, name: BaseName) -> Result<(Checkpoint, [u8; 32])> {
    let bytes = read_small(dir, ANCHOR)?;
    let parsed = bytes.as_deref().and_then(|bytes| match name.kind {
        BaseKind::Anchor => {
            let anchor = Checkpoint::decode(bytes)?;
            (anchor.root == name.root).then_some((anchor, name.root))
        }
        BaseKind::Finalized => {
            let (anchor, before) = bytes.split_at_checked(ANCHOR_LEN)?;
            let before: [u8; 32] = before.try_into().ok()?;
            (before != name.root).then_some((Checkpoint::decode(anchor)?, before))
        }
    });
    parsed.ok_or_else(|| bad_base(name, ANCHOR))
}

/// Writes the dir of `new`, which CURRENT does not name yet, with the mark [`OLD_LOG`] if `old_log`.
fn write_base(
    dir: &AtomicDir,
    old: Option<BaseName>,
    new: BaseName,
    anchor: Checkpoint,
    [block, state]: [Content<'_>; 2],
    envelope: Option<&[u8]>,
    old_log: bool,
) -> Result<()> {
    let name = new.to_string();
    if old == Some(new) {
        sync_current(dir)?;
        return Err(Error::BaseIsCurrent { name });
    }
    let mut encoded = anchor.encode().to_vec();
    if let (BaseKind::Finalized, Some(old)) = (new.kind, old) {
        encoded.extend_from_slice(&old.root);
    }
    let encoded = bytes(&encoded);
    let (envelope, mark) = (envelope.map(bytes), bytes(&[]));
    let mut contents: Vec<(&'static str, Content<'_>)> = vec![(BLOCK, block), (STATE, state)];
    if let Some(envelope) = &envelope {
        contents.push((ENVELOPE, envelope));
    }
    contents.push((ANCHOR, &encoded));
    if old_log {
        contents.push((OLD_LOG, &mark));
    }
    dir.write_dir(&name, &contents)
}

/// Swaps CURRENT to `new`, which is on disk.
fn make_current(dir: &AtomicDir, new: BaseName) -> Result<()> {
    let name = new.to_string();
    dir.write_file(CURRENT, format!("{name}\n").as_bytes())?;
    dir.at(Step::Swapped, &name)
}

/// The [`Content`] of a file that is in memory.
fn bytes(bytes: &[u8]) -> impl Fn(&mut dyn Write) -> io::Result<()> + '_ {
    move |out| out.write_all(bytes)
}

/// fsyncs `durable/` again. The fsync after the rename of CURRENT can have failed, and the caller
/// is about to commit to MDBX what needs that CURRENT.
fn sync_current(dir: &AtomicDir) -> Result<()> {
    dir.dir.sync()?;
    dir.at(Step::DirSynced, CURRENT)
}

/// Removes temp files and dirs, and base dirs not in `keep`: a crash's leftovers, or the
/// bases a base change replaced.
fn clean(dir: &AtomicDir, keep: &[BaseName]) -> Result<()> {
    let mut removed = false;
    for name in dir.dir.names()? {
        let stale = name
            .to_str()
            .and_then(BaseName::parse)
            .is_some_and(|base| !keep.contains(&base));
        if stale || is_leftover(&name) {
            dir.dir.remove(&name)?;
            removed = true;
        }
    }
    if removed {
        dir.dir.sync()?;
    }
    Ok(())
}

fn parse_version(bytes: &[u8]) -> Result<()> {
    let found = bytes
        .strip_suffix(b"\n")
        .and_then(|text| std::str::from_utf8(text).ok())
        .and_then(|text| text.parse::<u64>().ok().filter(|v| v.to_string() == text));
    match found {
        Some(FORMAT_VERSION) => Ok(()),
        Some(found) if found > FORMAT_VERSION => Err(Error::NewerVersion { found }),
        _ => Err(Error::UnknownVersion {
            found: bytes.escape_ascii().to_string(),
        }),
    }
}

/// The base dirs `base` keeps: itself and `anchor-<root>/` of the operator anchor it carries
/// (for an anchor base, the same dir twice).
fn kept(base: BaseName, anchor: Checkpoint) -> [BaseName; 2] {
    let anchor = BaseName {
        kind: BaseKind::Anchor,
        root: anchor.root,
    };
    [base, anchor]
}

fn bad_base(name: BaseName, file: &'static str) -> Error {
    Error::BadBase {
        name: name.to_string(),
        file,
    }
}

/// fsyncs the directory that holds `datadir`. It can belong to another user who does not let cl-chain
/// open it, so a failure is only a warning.
fn sync_parent(datadir: &Path) {
    let parent = match datadir.parent() {
        None => return,
        Some(parent) if parent.as_os_str().is_empty() => Path::new("."),
        Some(parent) => parent,
    };
    if let Err(error) = Dir::open_path(parent).and_then(|dir| dir.sync()) {
        tracing::warn!(
            %error,
            path = %parent.display(),
            "no fsync of the directory of the datadir: a power loss can lose a new datadir"
        );
    }
}

/// Takes the bits that let in the group or others off `durable/`, the base dirs in `keep` and the files
/// of the set. If it cannot, that is a warning and the open goes on. Only a symlink fails the open.
fn tighten_all(durable: &Dir, keep: &[BaseName]) -> Result<()> {
    tighten_dir(durable, &[VERSION, CURRENT, IMPORT_LOG])?;
    for base in keep {
        let name = base.to_string();
        if let Some(dir) = opened(durable.dir(&name), &durable.path().join(&name))? {
            tighten_dir(&dir, &[BLOCK, STATE, ENVELOPE, ANCHOR])?;
        }
    }
    Ok(())
}

fn tighten_dir(dir: &Dir, files: &[&str]) -> Result<()> {
    tighten(dir.file(), dir.path(), DIR_MODE);
    for name in files {
        let path = dir.path().join(name);
        if let Some(file) = opened(dir.open(name, OFlags::RDONLY), &path)? {
            tighten(&file, &path, FILE_MODE);
        }
    }
    Ok(())
}

/// What was opened at `path` to check its mode. `None` if it is not there, or with a warning if it does
/// not open.
fn opened<T>(opened: io::Result<T>, path: &Path) -> Result<Option<T>> {
    match optional(opened) {
        Err(e) if e.kind() == NOT_FOLLOWED => Err(e.into()),
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "the mode is not checked");
            Ok(None)
        }
        Ok(opened) => Ok(opened),
    }
}

/// Takes the bits of the group and others that are not in `most` off `file`, which is at `path`.
fn tighten(file: &File, path: &Path, most: Mode) {
    let path = path.display();
    let tightened = || -> io::Result<()> {
        let stat = rustix::fs::fstat(file)?;
        let mode = Mode::from_raw_mode(stat.st_mode);
        let open = mode & (Mode::RWXG | Mode::RWXO) & !most;
        if open.is_empty() {
            return Ok(());
        }
        let shown = format!("{:04o}", mode.as_raw_mode());
        if stat.st_uid != rustix::process::geteuid().as_raw() {
            let why = format!("mode {shown}, and its owner is UID {}", stat.st_uid);
            return Err(io::Error::other(why));
        }
        rustix::fs::fchmod(file, mode & !open)?;
        tracing::warn!(%path, mode = %shown, "the mode let in other users: tightened");
        Ok(())
    };
    if let Err(error) = tightened() {
        tracing::warn!(%path, %error, "other users can have access: the mode stays");
    }
}

/// The file `name` in `dir`, whose good content is shorter than [`SMALL_FILE_BYTES`]. A longer one comes
/// cut there, which no parser takes. `None` if it is not there.
fn read_small(dir: &Dir, name: &str) -> Result<Option<Vec<u8>>> {
    let Some(file) = optional(dir.open(name, OFlags::RDONLY))? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(SMALL_FILE_BYTES).read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

/// The whole file `name` in `dir`, `None` if it is not there.
fn read_optional(dir: &Dir, name: &str) -> Result<Option<Vec<u8>>> {
    let Some(mut file) = optional(dir.open(name, OFlags::RDONLY))? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{symlink, PermissionsExt as _};

    use super::*;

    /// A base dir that becomes a symlink while the set is open: no read and no write follows it, and a
    /// new anchor removes the link only. The target keeps its files and their modes.
    #[test]
    fn a_base_dir_that_becomes_a_symlink_is_not_followed() {
        let anchor = |root| Checkpoint { root, epoch: 1 };
        let (a, b, f) = ([0xa; 32], [0xb; 32], [0xf; 32]);
        let files = BaseFiles {
            block: b"block",
            state: b"state",
            envelope: None,
        };
        let temp = tempfile::tempdir().unwrap();
        let (mut set, _) = FileSet::open(temp.path()).unwrap();
        set.install_anchor(anchor(a), &files).unwrap();
        set.advance_finality(f, &files).unwrap();
        assert_eq!(set.anchor_state(a).unwrap().unwrap(), b"state");

        let names = [(BaseKind::Anchor, a), (BaseKind::Finalized, f)]
            .map(|(kind, root)| BaseName { kind, root }.to_string());
        let wide = fs::Permissions::from_mode(0o644);
        for name in &names {
            let (dir, target) = (temp.path().join(DIR).join(name), temp.path().join(name));
            fs::rename(&dir, &target).unwrap();
            fs::set_permissions(target.join(STATE), wide.clone()).unwrap();
            symlink(&target, &dir).unwrap();
        }
        let err = set.anchor_state(a).unwrap_err();
        assert!(
            matches!(&err, Error::Io(e) if e.kind() == NOT_FOLLOWED),
            "{err:?}"
        );
        let not_dir = |e| matches!(e, Error::BaseNotDir { .. });
        assert!(not_dir(set.current_base().unwrap_err()));
        assert!(not_dir(set.base_root().unwrap_err()));
        assert!(not_dir(set.current_anchor().unwrap_err()));
        assert!(not_dir(set.advance_finality(b, &files).unwrap_err()));
        assert!(not_dir(set.install_anchor(anchor(b), &files).unwrap_err()));

        // The current base is a directory again, so the anchor installs.
        let current = temp.path().join(DIR).join(&names[1]);
        fs::remove_file(&current).unwrap();
        fs::rename(temp.path().join(&names[1]), &current).unwrap();
        set.install_anchor(anchor(b), &files).unwrap();
        let link = temp.path().join(DIR).join(&names[0]);
        assert!(fs::symlink_metadata(link).is_err(), "the link is gone");
        let state = temp.path().join(&names[0]).join(STATE);
        assert_eq!(fs::read(&state).unwrap(), b"state");
        let mode = fs::metadata(&state).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
    }
}
