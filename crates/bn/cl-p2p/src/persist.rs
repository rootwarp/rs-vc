//! A small file that a crash cannot tear: [`AtomicFile`].
//!
//! A write goes to a temporary file beside the target, which is fsync'd and then renamed onto
//! the target, and the directory is fsync'd. A crash at any point leaves the old content or the
//! new one, never a mix.

use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

/// One file of a directory that only this process writes.
#[derive(Debug, Clone)]
pub struct AtomicFile {
    path: PathBuf,
    tmp: PathBuf,
}

impl AtomicFile {
    /// The file `name` in `dir`.
    #[must_use]
    pub fn new(dir: &Path, name: &str) -> Self {
        Self {
            path: dir.join(name),
            tmp: dir.join(format!("{name}.tmp")),
        }
    }

    /// Where the file is.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The content, or `None` if the file was never written.
    ///
    /// # Errors
    ///
    /// The file is there and cannot be read, or is longer than `max` bytes.
    pub fn read(&self, max: u64) -> io::Result<Option<Vec<u8>>> {
        let file = match File::open(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            file => file?,
        };
        let mut bytes = Vec::new();
        file.take(max + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > max {
            let why = format!("more than {max} bytes");
            return Err(io::Error::new(io::ErrorKind::InvalidData, why));
        }
        Ok(Some(bytes))
    }

    /// Renames the file to `<name>.bad` if there is none: the first one stays. Whether it did.
    pub(crate) fn set_aside(&self) -> io::Result<bool> {
        let mut bad = self.path.clone().into_os_string();
        bad.push(".bad");
        let first = !Path::new(&bad).try_exists()?;
        if first {
            fs::rename(&self.path, &bad)?;
        }
        Ok(first)
    }

    /// Replaces the content with `bytes`, durably.
    ///
    /// # Errors
    ///
    /// A step failed. The content is the old one, or `bytes` if only the last fsync failed.
    pub fn write(&self, bytes: &[u8]) -> io::Result<()> {
        let mut file = File::create(&self.tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&self.tmp, &self.path)?;
        let dir = self.path.parent().unwrap_or(Path::new("."));
        File::open(dir)?.sync_all()
    }
}
