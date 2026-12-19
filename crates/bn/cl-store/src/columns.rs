//! The column env as cl-store holds it: opened read-only, and reopened by [`crate::recover`] when
//! it cannot be read, as the store env is.

use std::{
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use cl_chain_columns::{ColumnReader, Error};

use crate::{
    ranges::{self, FinalizedColumn, RangeError},
    reader::{Deadline, ReadError},
    recover::{laid_out, Handle},
};

/// The column env cl-chain's column writer writes, opened with `MDBX_RDONLY`. It has no write
/// method.
pub struct Columns {
    reader: ColumnReader,
    /// The env must be opened again ([`Handle::is_broken`]).
    broken: AtomicBool,
}

impl Columns {
    /// Opens the env at `path` read-only.
    ///
    /// # Errors
    ///
    /// The env does not open, or has a layout this build does not read.
    pub fn open(path: &Path) -> cl_chain_columns::Result<Self> {
        Ok(Self {
            reader: ColumnReader::open(path)?,
            broken: AtomicBool::new(false),
        })
    }

    /// The finalized columns of a slot range, up to `upto`, from one read transaction
    /// (`ranges::columns`).
    pub(crate) fn range(
        &self,
        start: u64,
        count: u64,
        indices: &[u64],
        upto: u64,
        deadline: &Deadline,
    ) -> Result<Vec<FinalizedColumn>, ReadError> {
        let snap = self.reader.snapshot();
        snap.map_err(RangeError::from)
            .and_then(|snap| ranges::columns(&snap, start, count, indices, upto, deadline))
            .map_err(|err| self.refused(err))
    }

    /// The answer to `err`. One that only a new open can fix marks the reader broken.
    fn refused(&self, err: RangeError) -> ReadError {
        use libmdbx::Error::{Panic, WannaRecovery};
        if let RangeError::Env(Error::Mdbx(WannaRecovery | Panic)) = err {
            self.retire();
            return ReadError::Unavailable;
        }
        err.into()
    }
}

impl Handle for Columns {
    const ENV: &'static str = "column env";
    const ATTEMPTS: &'static str = "store_columns_reopen_attempts";
    type Error = Error;

    fn open_env(path: &Path) -> cl_chain_columns::Result<Self> {
        let env = Self::open(path)?;
        laid_out(&env.reader.read_txn()?)?;
        Ok(env)
    }

    fn retire(&self) {
        self.broken.store(true, Ordering::Relaxed);
    }

    fn is_broken(&self) -> bool {
        self.broken.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        recover::{
            tests::{wait, Manual},
            Recovering, REPLACED_CHECK,
        },
        testkit::deadline,
    };
    use cl_chain_columns::testing::Seeded;

    const ROOT: [u8; 32] = [7; 32];

    fn write(path: &Path, ssz: &[u8]) {
        let writer = Seeded::open(path).unwrap();
        writer.custody(&[1]).unwrap();
        writer.store(3, &ROOT, &[1], ssz).unwrap();
        writer.finalize(3, &[ROOT], 0).unwrap();
    }

    /// An env put in the place of the open one (a resync, an operator's `rm`) is found within
    /// [`REPLACED_CHECK`], or at the next read after a hint. Reads are then `Unavailable` until
    /// the new one opens, and never served from the old one again. A removed env is found too.
    #[test]
    fn a_replaced_env_is_found_and_reopened() {
        let _serial = crate::testkit::serial();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("columns");
        let clock = Manual::new();
        let env = Recovering::<Columns>::at(path.clone(), clock.clock());
        let read = || {
            let served = env.read(|c| c.range(3, 1, &[1], 3, &deadline()));
            served.map(|served| served[0].ssz[0])
        };
        let replace = |ssz: &[u8]| {
            std::fs::remove_dir_all(&path).unwrap();
            write(&path, ssz);
        };
        write(&path, b"a");
        assert_eq!(read(), Ok(b'a'));
        replace(b"b");
        assert_eq!(read(), Ok(b'a'), "not looked at on every read");
        clock.advance(REPLACED_CHECK);
        assert_eq!(read(), Err(ReadError::Unavailable));
        clock.advance(wait(&env, &clock));
        assert_eq!(read(), Ok(b'b'));
        replace(b"c");
        env.hint();
        assert_eq!(read(), Ok(b'c'), "a hint looks, and opens, at once");
        std::fs::remove_dir_all(&path).unwrap();
        clock.advance(REPLACED_CHECK);
        assert_eq!(read(), Err(ReadError::Unavailable));
    }

    /// A column env that is not there is `Unavailable`, and opening it creates nothing. Once
    /// cl-chain has written it, the next read past the backoff opens it. A read transaction
    /// that fails with `MDBX_WANNA_RECOVERY` or `MDBX_PANIC` is `Unavailable` too, and takes
    /// the handle out, so the env opens again; one that fails because the env is busy is
    /// `Overloaded` and does not.
    #[test]
    fn the_column_env_is_opened_when_it_appears_and_after_a_break() {
        let _serial = crate::testkit::serial();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("columns");
        let clock = Manual::new();
        let env = Recovering::<Columns>::at(path.clone(), clock.clock());
        let read = |env: &Recovering<Columns>| env.read(|c| c.range(3, 1, &[1], 3, &deadline()));
        assert_eq!(read(&env), Err(ReadError::Unavailable));
        assert!(!path.exists(), "a reader creates no env");

        // Created, its tables not committed yet.
        store_schema::env::test_unwritten(&path).unwrap();
        clock.advance(wait(&env, &clock));
        assert_eq!(read(&env), Err(ReadError::Unavailable), "half-written");
        write(&path, b"x");
        assert_eq!(read(&env), Err(ReadError::Unavailable), "before the delay");
        clock.advance(wait(&env, &clock));
        let served = read(&env).expect("the env opens once it is there");
        assert_eq!((served.len(), served[0].ssz.as_slice()), (1, &b"x"[..]));
        assert_eq!(env.reopen_attempts(), 3);

        let busy = |c: &Columns| Err::<(), _>(c.refused(Error::Mdbx(libmdbx::Error::Busy).into()));
        assert_eq!(env.read(busy), Err(ReadError::Overloaded));
        assert!(env.is_open(), "a busy env keeps its handle");

        for (n, broken) in [libmdbx::Error::WannaRecovery, libmdbx::Error::Panic]
            .into_iter()
            .enumerate()
        {
            let refused = env.read(|c| Err::<(), _>(c.refused(Error::Mdbx(broken).into())));
            assert_eq!(refused, Err(ReadError::Unavailable));
            assert!(!env.is_open(), "break {n}");
            assert_eq!(read(&env), Err(ReadError::Unavailable));
            clock.advance(wait(&env, &clock));
            assert_eq!(read(&env).map(|served| served.len()), Ok(1));
            assert_eq!(env.reopen_attempts(), 4 + n as u64);
        }
    }
}
