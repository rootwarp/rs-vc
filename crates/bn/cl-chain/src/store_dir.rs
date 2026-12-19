//! The directory of the column store: opened for one user ([`open_store_dir`]), held to one node ID
//! ([`NODE_ID_FILE`]) and stamped from its anchor ([`stamp_from_anchor`]).

use crate::canon::Root;
use cl_chain_columns::ColumnWriter;
use consensus_types::primitives::U256;
use consensus_types::{EthSpec, ForkSchedule};
use std::path::{Path, PathBuf};
use store_schema::{blocks, stamp::Stamp, txn::RwTxn};

/// The file in the store's directory that holds the node ID the store's custody follows: written
/// on the store's first open (mode 0600), compared on every open after it.
pub const NODE_ID_FILE: &str = "node-id";

/// Opens the column store's directory at `path`, mode 0700, for the user `uid`: created if it
/// is not there, used again if it is (a restart). Its parent and every directory above it must
/// be closed to other users ([`ipc::uds::open_closed_dir`]: owned by `uid` or root, not group
/// or world writable unless sticky). An existing `path` must be a directory, not a symlink,
/// owned by `uid`, that the group and others cannot write.
///
/// # Errors
///
/// The path is relative or names no directory, its parent is not closed, or `path` is not
/// such a directory.
pub fn open_store_dir(path: &Path, uid: u32) -> Result<(), String> {
    open_own_dir("column store", path, 0o700, uid)
}

/// [`open_store_dir`] for the directory `what`, which gets `mode` whatever the umask is if it is not
/// there yet. An existing one keeps its mode.
pub(crate) fn open_own_dir(what: &str, path: &Path, mode: u32, uid: u32) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let shown = path.display();
    if !path.is_absolute() {
        return Err(format!("{what} {shown} must be an absolute path"));
    }
    let (Some(parent), Some(_)) = (path.parent(), path.file_name()) else {
        return Err(format!("{what} {shown} names no directory"));
    };
    ipc::uds::open_closed_dir(parent, uid).map_err(|e| format!("{what} parent {e}"))?;
    let failed = |e: std::io::Error| format!("{what} {shown}: {e}");
    match std::fs::DirBuilder::new().mode(mode).create(path) {
        Ok(()) => {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .map_err(failed)?;
            tracing::info!(path = %shown, "{what} created");
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(failed(e)),
    }
    let meta = std::fs::symlink_metadata(path).map_err(failed)?;
    let mode = meta.mode() & 0o7777;
    if !meta.is_dir() || meta.uid() != uid || mode & 0o022 != 0 {
        return Err(format!(
            "{what} {shown} must be a directory owned by UID {uid} that only it can \
             write (found: {}, owner UID {}, mode {mode:04o})",
            if meta.is_dir() {
                "a directory"
            } else {
                "not a directory"
            },
            meta.uid()
        ));
    }
    Ok(())
}

/// The block that a new store is stamped with: a finalized block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    /// The finalized checkpoint's root.
    pub root: Root,
    /// The SSZ of its signed block, as its source serves it.
    pub ssz: Vec<u8>,
}

/// The store's stamp ([`ColumnWriter::stamp_first`]): the one stored, or else the first, from
/// `anchor`, before the first write of a new store. The anchor's block is stored, decoded by the
/// fork of its slot under `schedule` (its root must be the anchor's), and named the stamp's head
/// and finalized block, at event 1.
///
/// # Errors
///
/// [`OpenError::NoAnchor`] for a new store and no anchor; [`OpenError::Failed`] if the
/// anchor's block or the store failed. Nothing is written then.
pub fn stamp_from_anchor<E: EthSpec>(
    writer: &ColumnWriter,
    schedule: &ForkSchedule,
    anchor: Option<&Anchor>,
) -> Result<Stamp, OpenError> {
    writer.stamp_first(|txn| anchor_stamp::<E>(txn, schedule, anchor))
}

fn anchor_stamp<E: EthSpec>(
    txn: &RwTxn<'_>,
    schedule: &ForkSchedule,
    anchor: Option<&Anchor>,
) -> Result<Stamp, OpenError> {
    let anchor = anchor.ok_or(OpenError::NoAnchor)?;
    let (slot, root) = blocks::put::<E>(txn, schedule, &anchor.ssz)
        .map_err(|e| format!("the anchor block: {e}"))?;
    if root != anchor.root {
        return Err(format!(
            "the anchor block's root is 0x{}, not the finalized root 0x{}",
            hex::encode(root),
            hex::encode(anchor.root)
        )
        .into());
    }
    Ok(Stamp {
        head_seq: 1,
        head_root: root,
        head_slot: slot,
        finalized_root: root,
        finalized_slot: slot,
    })
}

/// Why the column store did not open.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// The store holds the custody of another node ID: its columns are another key's.
    #[error(
        "the column store {} is of node ID {stored}, not {configured}: the custody columns \
         follow the node ID, so clear the store (remove the directory) to start with this one, \
         or set node_id back",
        dir.display()
    )]
    NodeIdChanged {
        /// The store's directory.
        dir: PathBuf,
        /// The node ID the store was opened with first.
        stored: String,
        /// The node ID given now.
        configured: String,
    },
    /// The store holds a custody record but no node-ID marker (a store of an older build): its
    /// columns follow a node ID that nobody recorded.
    #[error(
        "the column store {} has a custody record but no {NODE_ID_FILE} (a store of an older \
         build): its custody columns follow a node ID that nobody recorded, so clear the store \
         (remove the directory) to start with node ID {configured}",
        dir.display()
    )]
    NodeIdUnknown {
        /// The store's directory.
        dir: PathBuf,
        /// The node ID given now.
        configured: String,
    },
    /// The store is new, and there is no [`Anchor`] to stamp it with: in probe mode the
    /// reference did not give its finalized block. A restart may get it.
    #[error("the column store is new and has no anchor to stamp it with: the reference's finalized block")]
    NoAnchor,
    /// Any other failure.
    #[error("{0}")]
    Failed(String),
}

impl From<String> for OpenError {
    fn from(why: String) -> Self {
        Self::Failed(why)
    }
}

impl From<cl_chain_columns::Error> for OpenError {
    fn from(e: cl_chain_columns::Error) -> Self {
        Self::Failed(format!("column store: {e}"))
    }
}

impl From<OpenError> for String {
    fn from(e: OpenError) -> Self {
        e.to_string()
    }
}

/// `0x` and the 64 hex digits of `node_id`.
fn node_id_text(node_id: U256) -> String {
    format!("0x{}", hex::encode(node_id.to_be_bytes::<32>()))
}

/// Holds the store in `dir` to `node_id`: the first open writes it to [`NODE_ID_FILE`] (a
/// temporary file, synced, renamed, then the directory synced; mode 0600); every later open
/// reads it back (a regular file, the one looked at and not a symlink, at most 128 bytes) and
/// refuses another node ID. A store with a custody record (`has_custody`) but no marker is of an
/// older build and is refused too: nothing says whose custody it holds.
pub(crate) fn claim_node_id(dir: &Path, node_id: U256, has_custody: bool) -> Result<(), OpenError> {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::OpenOptionsExt as _;
    let path = dir.join(NODE_ID_FILE);
    let want = node_id_text(node_id);
    let failed = |why: String| OpenError::Failed(format!("{}: {why}", path.display()));
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if !meta.file_type().is_file() => Err(failed("not a regular file".into())),
        Ok(seen) => {
            use std::os::unix::fs::MetadataExt as _;
            let file = std::fs::File::open(&path).map_err(|e| failed(e.to_string()))?;
            // The file opened is the regular file looked at, not one put in its place since.
            let opened = file.metadata().map_err(|e| failed(e.to_string()))?;
            if (opened.dev(), opened.ino()) != (seen.dev(), seen.ino()) {
                return Err(failed("replaced while it was opened".into()));
            }
            let mut text = String::new();
            file.take(128)
                .read_to_string(&mut text)
                .map_err(|e| failed(e.to_string()))?;
            let stored = text.trim();
            let parsed = stored
                .strip_prefix("0x")
                .and_then(|h| hex::decode(h).ok())
                .filter(|b| b.len() == 32);
            if parsed.is_none() {
                return Err(failed("not a node ID".into()));
            }
            if stored != want {
                return Err(OpenError::NodeIdChanged {
                    dir: dir.to_owned(),
                    stored: stored.to_owned(),
                    configured: want,
                });
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && has_custody => {
            Err(OpenError::NodeIdUnknown {
                dir: dir.to_owned(),
                configured: want,
            })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let tmp = dir.join(format!("{NODE_ID_FILE}.tmp"));
            let _ = std::fs::remove_file(&tmp);
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|e| failed(e.to_string()))?;
            // The rename is durable only once the directory is synced too.
            file.write_all(format!("{want}\n").as_bytes())
                .and_then(|()| file.sync_all())
                .and_then(|()| std::fs::rename(&tmp, &path))
                .and_then(|()| std::fs::File::open(dir)?.sync_all())
                .map_err(|e| failed(e.to_string()))?;
            tracing::info!(node_id = %want, store = %dir.display(), "the column store is this node ID's");
            Ok(())
        }
        Err(e) => Err(failed(e.to_string())),
    }
}

#[cfg(test)]
pub(crate) mod testkit {
    #![allow(clippy::unwrap_used)]

    /// A temp directory with no symlink on its path and no ancestor that other users can write,
    /// as the store's parent check needs.
    pub(crate) fn closed_tempdir() -> tempfile::TempDir {
        tempfile::Builder::new()
            .tempdir_in(svc_runtime::owned::testkit::config_root())
            .unwrap()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::testkit::closed_tempdir;
    use super::*;

    #[test]
    fn the_store_dir_is_created_once_and_opened_again() {
        use std::os::unix::fs::PermissionsExt;
        let uid = ipc::uds::Ownership::current().uid;
        let dir = closed_tempdir();
        let store = dir.path().join("columns");
        open_store_dir(&store, uid).unwrap();
        let mode = std::fs::metadata(&store).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o700);
        // A restart: the same directory again.
        open_store_dir(&store, uid).unwrap();
        // Another user's store, or one that others can write: refused.
        assert!(open_store_dir(&store, uid + 1).is_err());
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o770)).unwrap();
        let err = open_store_dir(&store, uid).unwrap_err();
        assert!(err.contains("mode 0770"), "{err}");
        // A symlink in its place, a file, a relative path, and a parent others can write.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&store, &link).unwrap();
        assert!(open_store_dir(&link, uid)
            .unwrap_err()
            .contains("not a directory"));
        let file = dir.path().join("file");
        std::fs::write(&file, b"").unwrap();
        assert!(open_store_dir(&file, uid).is_err());
        assert!(open_store_dir(Path::new("columns"), uid)
            .unwrap_err()
            .contains("absolute"));
        let open = dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = open_store_dir(&open.join("columns"), uid).unwrap_err();
        assert!(err.contains("column store parent"), "{err}");
    }

    /// The store keeps the node ID of its first open ([`NODE_ID_FILE`], mode 0600). Opened again
    /// with the same one it goes on; with another one it is refused, with a message that tells the
    /// operator to clear the store.
    #[test]
    fn a_store_keeps_the_node_id_of_its_first_open() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let open =
            |node: u64, has_custody| claim_node_id(dir.path(), U256::from(node), has_custody);
        open(7, false).unwrap();
        let marker = dir.path().join(NODE_ID_FILE);
        let mode = std::fs::metadata(&marker).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            std::fs::read_to_string(&marker).unwrap().trim(),
            format!("0x{}07", "00".repeat(31))
        );
        open(7, true).unwrap();
        match open(9, true) {
            Err(e @ OpenError::NodeIdChanged { .. }) => {
                let text = e.to_string();
                assert!(text.contains("clear the store"), "{text}");
                assert!(text.contains(&format!("0x{}07", "00".repeat(31))), "{text}");
            }
            other => panic!("refused, got {other:?}"),
        }
        // A marker that is not a node ID: refused, never overwritten.
        std::fs::write(&marker, "nonsense").unwrap();
        assert!(matches!(open(7, true), Err(OpenError::Failed(_))));
        // A symlink in its place: refused.
        std::fs::remove_file(&marker).unwrap();
        std::os::unix::fs::symlink("/etc/hosts", &marker).unwrap();
        assert!(matches!(open(7, true), Err(OpenError::Failed(_))));
    }

    /// A store of an older build has a custody record but no node-ID marker: its custody follows a
    /// node ID nobody recorded, so it is refused (with the message to clear the store), never
    /// taken as this node ID's.
    #[test]
    fn a_store_without_its_node_id_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        match claim_node_id(dir.path(), U256::from(7u64), true) {
            Err(e @ OpenError::NodeIdUnknown { .. }) => {
                assert!(e.to_string().contains("clear the store"), "{e}");
            }
            other => panic!("refused, got {other:?}"),
        }
        assert!(!dir.path().join(NODE_ID_FILE).exists(), "nothing written");
    }
}
