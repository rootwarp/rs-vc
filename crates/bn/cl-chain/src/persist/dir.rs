//! A directory that is held open. Each name is looked up in the open directory (`openat`) and never
//! through a symlink (`O_NOFOLLOW`), so a symlink below it cannot lead a read, a write, a removal or a
//! mode change to another place. Not if it comes after the open of the directory, either.

use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io,
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
};

use rustix::{
    fs::{AtFlags, FileType, Mode, OFlags, Stat},
    io::Errno,
};

/// The mode of each directory of the set: only the user of cl-chain, as for `pubkeys.bin`.
pub(super) const DIR_MODE: Mode = Mode::RWXU;
/// The mode of each file of the set.
pub(super) const FILE_MODE: Mode = Mode::RUSR.union(Mode::WUSR);

/// An open directory. A name is one path component.
pub(super) struct Dir {
    file: File,
    /// For messages only.
    path: PathBuf,
}

impl Dir {
    /// Opens the directory `path`, which can lead through symlinks: the operator names the datadir.
    pub(super) fn open_path(path: &Path) -> io::Result<Self> {
        Ok(Self {
            file: File::open(path)?,
            path: path.to_path_buf(),
        })
    }

    /// Its path when it was opened.
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// Its descriptor.
    pub(super) fn file(&self) -> &File {
        &self.file
    }

    /// Opens `name`. A new file gets [`FILE_MODE`], from which the umask can take bits. A symlink is
    /// [`io::ErrorKind::InvalidData`].
    pub(super) fn open(&self, name: impl AsRef<OsStr>, flags: OFlags) -> io::Result<File> {
        let name = name.as_ref();
        let flags = flags | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let refused = |why: &str| {
            let path = self.path.join(name);
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} {why}", path.display()),
            )
        };
        match rustix::fs::openat(&self.file, name, flags, FILE_MODE) {
            Ok(fd) => Ok(File::from(fd)),
            Err(Errno::LOOP) => Err(refused("is a symlink")),
            // Linux gives this for a symlink too if the open asks for a directory.
            Err(Errno::NOTDIR) => Err(refused("is a symlink or not a directory")),
            Err(e) => Err(e.into()),
        }
    }

    /// Opens the directory `name`. A symlink and a file are [`io::ErrorKind::InvalidData`].
    pub(super) fn dir(&self, name: impl AsRef<OsStr>) -> io::Result<Self> {
        let name = name.as_ref();
        Ok(Self {
            file: self.open(name, OFlags::RDONLY | OFlags::DIRECTORY)?,
            path: self.path.join(name),
        })
    }

    /// Creates the directory `name` with [`DIR_MODE`], from which the umask can take bits, and opens it.
    pub(super) fn create_dir(&self, name: &str) -> io::Result<Self> {
        rustix::fs::mkdirat(&self.file, name, DIR_MODE)?;
        self.dir(name)
    }

    /// What `name` is, `None` if it is not there.
    pub(super) fn stat(&self, name: impl AsRef<OsStr>) -> io::Result<Option<Stat>> {
        match rustix::fs::statat(&self.file, name.as_ref(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => Ok(Some(stat)),
            Err(Errno::NOENT) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// The names in it, without `.` and `..`.
    pub(super) fn names(&self) -> io::Result<Vec<OsString>> {
        let mut names = Vec::new();
        for entry in rustix::fs::Dir::read_from(&self.file)? {
            let entry = entry?;
            let name = entry.file_name().to_bytes();
            if name != b"." && name != b".." {
                names.push(OsStr::from_bytes(name).to_owned());
            }
        }
        Ok(names)
    }

    /// Renames `from` to `to`.
    pub(super) fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        rustix::fs::renameat(&self.file, from, &self.file, to)?;
        Ok(())
    }

    /// Removes `name` if it is there, a directory with all that is in it. Of a symlink only the link
    /// goes.
    pub(super) fn remove(&self, name: impl AsRef<OsStr>) -> io::Result<()> {
        let name = name.as_ref();
        let Some(stat) = self.stat(name)? else {
            return Ok(());
        };
        let mut flags = AtFlags::empty();
        if FileType::from_raw_mode(stat.st_mode).is_dir() {
            let dir = self.dir(name)?;
            for entry in dir.names()? {
                dir.remove(entry)?;
            }
            flags = AtFlags::REMOVEDIR;
        }
        rustix::fs::unlinkat(&self.file, name, flags)?;
        Ok(())
    }

    /// fsyncs it, so the entries created, renamed or removed in it are durable.
    pub(super) fn sync(&self) -> io::Result<()> {
        self.file.sync_all()
    }
}

/// `None` for what is not there.
pub(super) fn optional<T>(opened: io::Result<T>) -> io::Result<Option<T>> {
    match opened {
        Ok(opened) => Ok(Some(opened)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
