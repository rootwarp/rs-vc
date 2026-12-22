//! `cl-node launch --foreground`: the eight services as children of cl-node, for containers
//! without systemd. It does for each child what its unit asks of systemd, as far as a container
//! needs it:
//!
//! - **Order and readiness.** The children start in [`Service::START_ORDER`], each only after
//!   the one before sent `READY=1` to its own `NOTIFY_SOCKET` (a datagram socket in a 0700
//!   directory of its own) within the ready timeout. Only a datagram whose `SCM_CREDENTIALS` name
//!   the child's own pid counts, which is the units' `NotifyAccess=main`.
//! - **The check of the node.** After `READY=1` of cl-api, the last of the eight, cl-node calls its
//!   `GetHealth` until cl-api reports cl-chain and its events as connected. An error that cannot pass,
//!   or no such answer within the ready timeout, fails the launch. rvc and rvc-signer start after it.
//! - **Config.** Each child gets the arguments of its unit ([`Config::args`]). The files that the
//!   services read must be in the config directory. Before anything starts, each one goes through
//!   the loader of its service, as the user of that service. If a service would refuse its file, the
//!   launch is refused, and the message names each such file.
//! - **Environment.** Cleared: a child sees `PATH` (systemd's default), `NOTIFY_SOCKET`,
//!   `RUNTIME_DIRECTORY` (`<runtime-dir>/cl-<svc>`, 0750) and, only for a credential owner
//!   ([`Service::credentials`]), `CREDENTIALS_DIRECTORY`: a 0700 directory holding copies (0400)
//!   of its own credentials only, removed when cl-node exits. A source that is not a regular file, that
//!   others can read, or that the group can write refuses the launch. Its working directory is `/`, its
//!   umask 0077 (the units' `UMask=`): what a child shares sets its modes itself, as the store
//!   env's writer does (store-schema's env layout: 0750, 0640, 0660). Nothing makes cl-chain's store
//!   directory here as its unit does: as root, the operator makes it once (README, "cl-store reads").
//! - **Users.** As root, each child drops to its unit's user, group and supplementary groups (looked
//!   up by name) before exec; a missing name, or one that is root, refuses the launch before
//!   anything starts. Never as root: a failed drop fails the spawn. As any other user, the
//!   children run as that user, and the start logs a warning: nothing separates them then.
//! - **Stopping.** Each child leads its own process group. Once one exits (before or after
//!   READY=1), misses its deadline, or cl-node gets SIGTERM or SIGINT, the running ones are
//!   stopped in reverse start order: SIGTERM to the group, SIGKILL after the grace. Whatever a
//!   child that exited leaves in its group is SIGKILLed before the child is reaped (its pid still
//!   pins the group id). So no process of these groups outlives a cl-node that stops by itself. If
//!   cl-node is SIGKILLed, the kernel kills its children, but not what they started: only a cgroup or a
//!   PID namespace, such as the container, ends that. Exit 0 after a signal, 1 otherwise.
//! - **Orphans.** A process whose parent ended comes to cl-node (PID 1 of a container, and a child
//!   subreaper anywhere else), which reaps it once it ends.
//! - **The runtime directory.** cl-node holds a lock on it, so a second launch there is refused. As
//!   root, only root may be able to change it or a directory above it.
//!
//! With rvc and rvc-signer ([`Config::vc_services`]) these come last, with what their units ask
//! for: no `NOTIFY_SOCKET`, ready when their health check passes, and for rvc a longer grace,
//! so that its doppelganger marker is on disk before any SIGKILL. Nothing is ever restarted:
//! when rvc exits 12 (a doppelganger), cl-node stops the rest and exits 12 too, for whatever
//! supervises it.
//!
//! It holds no state: everything it creates but the runtime directories goes with it.

// libc NSS lookups and the signal calls between fork and exec are the production
// unsafe in this module. This file is on the reviewed allow-list.
#![allow(unsafe_code)]

use std::collections::BTreeSet;
use std::ffi::{c_char, c_int, CString};
use std::fs;
use std::io::{self, IoSliceMut, Read as _, Write as _};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Duration;

use network_config::network_dir::NetworkDir;
use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketAddrUnix, SocketFlags, SocketType};
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};
use rustix::process::{kill_process_group, waitid, Gid, Pid, Signal, Uid, WaitId, WaitIdOptions};
use svc_runtime::owned::read_root_owned;
use tokio::io::Interest;
use tokio::signal::unix::{signal, SignalKind};
use tokio::time::{sleep_until, Instant};

use crate::cli::Launch;
use crate::get_health::connected;
use crate::log::say;
use crate::ready::ready;
use crate::units::{
    is_service_id, Config, Dirs, Health, Service, CONFIG_DIR, DOPPELGANGER_EXIT, NETWORK_DIR,
    RVC_STOP_TIMEOUT_SECS, TRUSTED_SETUP,
};

/// The `PATH` of every child: systemd's default for system services.
pub const CHILD_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Where cl-node keeps the children's sockets and credential copies, under the runtime dir.
const PRIVATE: &str = ".cl-node";

/// The user, group and supplementary groups a child runs as when cl-node is root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
}

/// Each service's identity from its unit (`User=`, `Group=`, `SupplementaryGroups=`), in start
/// order, through `user` and `group` (name → id). Refuses, naming every one, a name that does
/// not resolve or resolves to root.
pub fn identities(
    user: impl Fn(&str) -> Option<u32>,
    group: impl Fn(&str) -> Option<u32>,
) -> Result<Vec<Identity>, String> {
    resolve(&Service::START_ORDER, user, group)
}

/// [`identities`], for `services`.
fn resolve(
    services: &[Service],
    user: impl Fn(&str) -> Option<u32>,
    group: impl Fn(&str) -> Option<u32>,
) -> Result<Vec<Identity>, String> {
    let mut refused = BTreeSet::new();
    let mut need = |id: Option<u32>, kind: &str, name: &str| match id {
        Some(id) if is_service_id(id) => id,
        found => {
            let is = match found {
                Some(0) => " is root",
                Some(_) => " is -1, nobody's id",
                None => "",
            };
            refused.insert(format!("{kind} {name}{is}"));
            0
        }
    };
    let ids: Vec<Identity> = services
        .iter()
        .map(|svc| Identity {
            uid: need(user(&svc.user()), "user", &svc.user()),
            gid: need(group(&svc.user()), "group", &svc.user()),
            groups: svc
                .groups()
                .iter()
                .map(|g| need(group(g), "group", g))
                .collect(),
        })
        .collect();
    if refused.is_empty() {
        return Ok(ids);
    }
    let refused: Vec<String> = refused.into_iter().collect();
    Err(format!(
        "as root every service runs as its unit's user, but: {} (create them, or run as \
         another user for a test)",
        refused.join(", ")
    ))
}

/// `getpwnam_r` or `getgrnam_r` of `name`, through NSS like systemd's `User=`.
fn nss_id<T>(
    name: &str,
    // SAFETY: `get` is `getpwnam_r` or `getgrnam_r`. `nss_id` passes only pointers it owns.
    get: unsafe extern "C" fn(*const c_char, *mut T, *mut c_char, usize, *mut *mut T) -> c_int,
    id: fn(&T) -> u32,
) -> Option<u32> {
    let name = CString::new(name).ok()?;
    let mut size = 16 * 1024;
    loop {
        let mut buf = vec![0 as c_char; size];
        let mut entry = MaybeUninit::<T>::uninit();
        let mut found = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the call and `buf` is `size` long; the entry is read
        // only when the call returned it.
        let rc = unsafe {
            get(
                name.as_ptr(),
                entry.as_mut_ptr(),
                buf.as_mut_ptr(),
                size,
                &mut found,
            )
        };
        if rc == libc::ERANGE && size < 1 << 20 {
            size *= 4;
            continue;
        }
        // SAFETY: a non-null `found` is `entry`, filled in.
        return (rc == 0 && !found.is_null()).then(|| id(unsafe { entry.assume_init_ref() }));
    }
}

/// The UID of the user `name`, through NSS.
pub fn user_id(name: &str) -> Option<u32> {
    nss_id(name, libc::getpwnam_r, |p: &libc::passwd| p.pw_uid)
}

/// Gives this thread, and no other one, the credentials of `id`.
fn assume(id: &Identity) -> rustix::io::Result<()> {
    let groups: Vec<Gid> = id.groups.iter().map(|g| Gid::from_raw(*g)).collect();
    let (uid, gid) = (Uid::from_raw(id.uid), Gid::from_raw(id.gid));
    rustix::thread::set_thread_groups(&groups)?;
    rustix::thread::set_thread_res_gid(gid, gid, gid)?;
    rustix::thread::set_thread_res_uid(uid, uid, uid)
}

/// Reads what `svc` reads from `dir` at its start, with the loader that `svc` has. `owner` may own the
/// files next to root.
fn read_config(svc: Service, dir: &Path, owner: u32) -> Result<(), Vec<String>> {
    match svc {
        Service::Verify => {
            let setup = dir.join(TRUSTED_SETUP);
            // Its loader follows a symlink: the digest of the file is pinned.
            let opened = match fs::metadata(&setup) {
                Ok(meta) if !meta.is_file() => Err(io::Error::other("not a regular file")),
                Ok(_) => fs::File::open(&setup).map(drop),
                Err(e) => Err(e),
            };
            let setup = opened.map_err(|e| format!("{}: {e}", setup.display()));
            let network = NetworkDir::read(&dir.join(NETWORK_DIR)).map_err(|e| e.to_string());
            let faults = [setup.err(), network.err()];
            let faults: Vec<String> = faults.into_iter().flatten().collect();
            if faults.is_empty() {
                Ok(())
            } else {
                Err(faults)
            }
        }
        Service::RvcSigner | Service::Rvc => Ok(()),
        _ => {
            let path = dir.join(format!("{}.toml", svc.binary()));
            let euid = rustix::process::geteuid().as_raw();
            let text = read_root_owned(&path, euid, owner);
            text.map(drop)
                .map_err(|e| vec![format!("{}: {e}", path.display())])
        }
    }
}

/// [`read_config`] as `id`, in a thread of its own, or as cl-node without one.
fn read_config_as(
    svc: Service,
    dir: &Path,
    owner: u32,
    id: Option<&Identity>,
) -> Result<(), Vec<String>> {
    let read = || {
        if let Some(id) = id {
            assume(id).map_err(|e| vec![format!("run as {}: {e}", svc.user())])?;
        }
        read_config(svc, dir, owner)
    };
    std::thread::scope(|scope| scope.spawn(read).join())
        .unwrap_or_else(|_| Err(vec![format!("the check of {} panicked", svc.binary())]))
}

/// Refuses a config directory `dir` that a service of the eight would refuse, and names each file.
/// `ids` are what they run as, if cl-node is root.
fn check_config(dir: &Path, ids: Option<&[Identity]>) -> Result<(), String> {
    // The services accept files of root only, and read [`CONFIG_DIR`] only. Another directory is for
    // tests, which can be without root.
    let owner = if dir == Path::new(CONFIG_DIR) {
        0
    } else {
        rustix::process::geteuid().as_raw()
    };
    let services = Service::START_ORDER.iter().enumerate();
    let faults: Vec<String> = services
        .filter_map(|(i, svc)| read_config_as(*svc, dir, owner, ids.map(|ids| &ids[i])).err())
        .flatten()
        .collect();
    if faults.is_empty() {
        return Ok(());
    }
    Err(format!(
        "nothing was started, because the services cannot read these config files: {}",
        faults.join("; ")
    ))
}

/// The UID that cl-chain gets from `ids`, which are in start order.
fn chain_uid(ids: &[Identity]) -> Option<u32> {
    let mut ids = Service::START_ORDER.iter().zip(ids);
    ids.find(|(svc, _)| **svc == Service::Chain)
        .map(|(_, id)| id.uid)
}

/// What one child gets, made before any child starts.
struct Prepared {
    svc: Service,
    identity: Option<Identity>,
    notify: UnixDatagram,
    notify_path: PathBuf,
    runtime: PathBuf,
    credentials: Option<PathBuf>,
}

/// `<runtime-dir>/.cl-node`: the children's sockets and credential copies, gone with cl-node.
struct PrivateDir(PathBuf);

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn io_err<E: std::fmt::Display>(what: impl std::fmt::Display) -> impl FnOnce(E) -> String {
    move |e| format!("{what}: {e}")
}

/// Opens the directory `name` in `dir`; a symlink there is refused (ELOOP), never followed.
fn open_dir(dir: impl AsFd, name: impl rustix::path::Arg) -> rustix::io::Result<OwnedFd> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    rustix::fs::openat(dir, name, flags, Mode::empty())
}

/// Makes the directory `name` in `dir` with `mode` exactly (not through the umask), still
/// cl-node's: [`give`] hands it over.
fn make_dir(
    dir: impl AsFd,
    name: impl rustix::path::Arg + Copy,
    mode: u32,
) -> rustix::io::Result<OwnedFd> {
    rustix::fs::mkdirat(&dir, name, Mode::RWXU)?;
    let made = open_dir(&dir, name)?;
    rustix::fs::fchmod(&made, Mode::from_raw_mode(mode))?;
    Ok(made)
}

/// Hands what `fd` holds (with a `name`: that entry of directory `fd`, not through a symlink) to
/// `owner`; with none (cl-node is not root), cl-node keeps it. Never by path.
fn give(fd: impl AsFd, name: Option<&str>, owner: Option<&Identity>) -> rustix::io::Result<()> {
    let Some(id) = owner else { return Ok(()) };
    let (uid, gid) = (Some(Uid::from_raw(id.uid)), Some(Gid::from_raw(id.gid)));
    match name {
        Some(name) => rustix::fs::chownat(fd, name, uid, gid, AtFlags::SYMLINK_NOFOLLOW),
        None => rustix::fs::fchown(fd, uid, gid),
    }
}

/// One credential of one service, read.
struct Secret {
    svc: Service,
    name: &'static str,
    bytes: Vec<u8>,
}

/// The largest credential: systemd's limit for one, too.
const MAX_CREDENTIAL_BYTES: u64 = 1 << 20;

/// Reads the credential `name` in `dir`, the open `credentials_dir`: a regular file, not through a symlink,
/// that others cannot read and the group cannot write, and that is root's if cl-node is root.
fn read_credential(dir: &OwnedFd, credentials_dir: &Path, name: &str) -> Result<Vec<u8>, String> {
    use std::os::unix::fs::MetadataExt as _;
    let path = credentials_dir.join(name);
    let refused = |why: String| format!("credential {}: {why}", path.display());
    // NONBLOCK: a FIFO must not block the start.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match rustix::fs::openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => fs::File::from(fd),
        Err(Errno::LOOP) => return Err(refused("a symlink, not a regular file".to_owned())),
        Err(e) => return Err(refused(e.to_string())),
    };
    let meta = file.metadata().map_err(|e| refused(e.to_string()))?;
    if !meta.is_file() {
        return Err(refused("not a regular file".to_owned()));
    }
    if rustix::process::geteuid().is_root() && meta.uid() != 0 {
        return Err(refused(format!("owned by uid {}, not by root", meta.uid())));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o027 != 0 {
        return Err(refused(format!(
            "mode {mode:04o} gives access to others, or lets the group write it: use 0600"
        )));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CREDENTIAL_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| refused(e.to_string()))?;
    if bytes.len() as u64 > MAX_CREDENTIAL_BYTES {
        return Err(refused(format!("over {MAX_CREDENTIAL_BYTES} bytes")));
    }
    Ok(bytes)
}

/// Every credential of `launch`, before anything is made. Only root and cl-node's user may be able to
/// change their directory or one above it, and no symlink may be on its path.
fn read_credentials(launch: &Launch) -> Result<Vec<Secret>, String> {
    let path = &launch.credentials_dir;
    let euid = rustix::process::geteuid().as_raw();
    let dir = ipc::uds::open_closed_dir(path, euid).map_err(io_err("the credentials directory"))?;
    let mut secrets = Vec::new();
    for svc in launch.config.services() {
        for &name in launch.config.credentials(svc) {
            let bytes = read_credential(&dir, path, name)?;
            secrets.push(Secret { svc, name, bytes });
        }
    }
    Ok(secrets)
}

/// Opens the runtime directory `dir` and locks it for as long as the descriptor is open: another launch
/// there would take the private directory away. If it is missing, it and each missing one above it are
/// made with 0755: the services must reach it. Only root and cl-node's user may be able to change it or
/// a directory above it, and no symlink may be on its path. The services ask for the same.
fn open_runtime_dir(dir: &Path) -> Result<OwnedFd, String> {
    let euid = rustix::process::geteuid().as_raw();
    let fd =
        ipc::uds::make_closed_dir(dir, euid, 0o755).map_err(io_err("the runtime directory"))?;
    match rustix::fs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(fd),
        Err(Errno::WOULDBLOCK) => Err(format!(
            "{}: another cl-node launch uses this runtime directory",
            dir.display()
        )),
        Err(e) => Err(format!("{}: lock: {e}", dir.display())),
    }
}

/// A datagram socket at `path`, 0600 from its start: Linux gives the file the mode of the socket.
fn bind_notify(path: &Path) -> rustix::io::Result<UnixDatagram> {
    let flags = SocketFlags::CLOEXEC | SocketFlags::NONBLOCK;
    let socket = rustix::net::socket_with(AddressFamily::UNIX, SocketType::DGRAM, flags, None)?;
    rustix::fs::fchmod(&socket, Mode::from_raw_mode(0o600))?;
    rustix::net::bind(&socket, &SocketAddrUnix::new(path)?)?;
    rustix::net::sockopt::set_socket_passcred(&socket, true)?;
    Ok(socket.into())
}

/// Makes the services' runtime directories in `runtime_fd` (that of `launch`) and each child's private
/// directory, with its part of `secrets`.
/// A private directory is cl-node's while it is filled and goes to its service only once
/// complete, innermost first, through held descriptors: no process of the service can swap in a
/// link for cl-node (root) to chmod or chown through.
fn prepare(
    launch: &Launch,
    runtime_fd: &OwnedFd,
    private: &Path,
    secrets: &[Secret],
    ids: Option<Vec<Identity>>,
) -> Result<Vec<Prepared>, String> {
    let runtime_dir = &launch.runtime_dir;
    // A directory a killed launch left behind holds only what this one replaces.
    if private.exists() {
        fs::remove_dir_all(private).map_err(io_err(private.display()))?;
    }
    let private_fd = make_dir(runtime_fd, PRIVATE, 0o711).map_err(io_err(private.display()))?;
    let mut out = Vec::new();
    for (i, svc) in launch.config.services().into_iter().enumerate() {
        let identity = ids.as_ref().map(|ids| ids[i].clone());
        let owner = identity.as_ref();
        // Made and handed over if missing, else kept as it is, but never a symlink.
        let runtime = runtime_dir.join(svc.binary());
        match make_dir(runtime_fd, &svc.binary(), 0o750) {
            Ok(dir) => give(&dir, None, owner),
            Err(Errno::EXIST) => open_dir(runtime_fd, svc.binary()).map(drop),
            Err(e) => Err(e),
        }
        .map_err(io_err(runtime.display()))?;
        let own_path = private.join(svc.short());
        let own = make_dir(&private_fd, svc.short(), 0o700).map_err(io_err(own_path.display()))?;
        let notify_path = own_path.join("notify");
        let notify = bind_notify(&notify_path).map_err(io_err(notify_path.display()))?;
        give(&own, Some("notify"), owner).map_err(io_err(notify_path.display()))?;
        let mut credentials = None;
        let mut mine = secrets.iter().filter(|s| s.svc == svc).peekable();
        if mine.peek().is_some() {
            let path = own_path.join("credentials");
            let dir = make_dir(&own, "credentials", 0o700).map_err(io_err(path.display()))?;
            let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW;
            for Secret { name, bytes, .. } in mine {
                let copy = path.join(name);
                let file = rustix::fs::openat(&dir, *name, flags | OFlags::CLOEXEC, Mode::RUSR)
                    .map_err(io_err(copy.display()))?;
                let mut file = fs::File::from(file);
                file.write_all(bytes).map_err(io_err(copy.display()))?;
                rustix::fs::fchmod(&file, Mode::RUSR)
                    .and_then(|()| give(&file, None, owner))
                    .map_err(io_err(copy.display()))?;
            }
            give(&dir, None, owner).map_err(io_err(path.display()))?;
            credentials = Some(path);
        }
        // Last: the service gets its directory only now that it holds everything.
        give(&own, None, owner).map_err(io_err(own_path.display()))?;
        out.push(Prepared {
            svc,
            identity,
            notify,
            notify_path,
            runtime,
            credentials,
        });
    }
    Ok(out)
}

fn spawn(p: &Prepared, launch: &Launch) -> io::Result<Child> {
    let config: &Config = &launch.config;
    let mut cmd = Command::new(config.bin_dir().join(p.svc.binary()));
    cmd.env_clear()
        .env("PATH", CHILD_PATH)
        .env("RUNTIME_DIRECTORY", &p.runtime)
        .current_dir("/")
        .stdin(Stdio::null())
        .process_group(0);
    let utf8 = |dir: &Path| match dir.to_str() {
        Some(dir) => Ok(dir.to_owned()),
        None => Err(io::Error::other(format!("{} is not UTF-8", dir.display()))),
    };
    let credentials = p.credentials.as_deref().map(utf8).transpose()?;
    cmd.args(config.args(
        p.svc,
        &Dirs {
            config: &utf8(&launch.config_dir)?,
            runtime: &utf8(&launch.runtime_dir)?,
            state: &utf8(&launch.state_dir)?,
            credentials: &credentials.unwrap_or_default(),
        },
    ));
    if !p.svc.is_vc() {
        cmd.env("NOTIFY_SOCKET", &p.notify_path);
    }
    if let Some(dir) = &p.credentials {
        cmd.env("CREDENTIALS_DIRECTORY", dir);
    }
    let id = p.identity.as_ref();
    let ids = id.map(|id| (Uid::from_raw(id.uid), Gid::from_raw(id.gid)));
    let groups: Vec<Gid> = id.map_or(Vec::new(), |id| {
        id.groups.iter().map(|g| Gid::from_raw(*g)).collect()
    });
    let parent = rustix::process::getpid();
    // SAFETY: runs in the forked child before exec and only makes raw syscalls (no allocation,
    // no lock). Groups first, then the gid, then the uid: once the uid is not root the others
    // cannot change. A failure fails the spawn, so no child runs as root. The parent-death
    // signal comes after, as a credential change clears it: a child dies with cl-node (with the
    // thread that forked it, which the current-thread runtime keeps the main thread).
    unsafe {
        cmd.pre_exec(move || {
            default_signals();
            if let Some((uid, gid)) = ids {
                rustix::thread::set_thread_groups(&groups)?;
                rustix::thread::set_thread_res_gid(gid, gid, gid)?;
                rustix::thread::set_thread_res_uid(uid, uid, uid)?;
            }
            rustix::process::set_parent_process_death_signal(Some(Signal::KILL))?;
            match rustix::process::getppid() {
                Some(ppid) if ppid == parent => Ok(()),
                // cl-node exited. An error with an errno: no allocation is safe here.
                _ => Err(io::Error::from_raw_os_error(libc::ESRCH)),
            }
        });
    }
    cmd.spawn()
}

/// Empties this thread's signal mask: whatever started cl-node may have blocked SIGTERM.
fn unblock_signals() {
    // SAFETY: sigemptyset and pthread_sigmask on a zeroed, valid set.
    unsafe {
        let mut empty: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut empty);
        libc::pthread_sigmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
    }
}

/// A service's signals as systemd leaves them: none blocked, every disposition the default but
/// SIGPIPE's, ignored (`IgnoreSIGPIPE=yes`). Only signal syscalls: safe between fork and exec.
fn default_signals() {
    // SAFETY: sigaction on a zeroed, valid struct; SIGKILL, SIGSTOP and libc's own signals
    // refuse, and keep what they have.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        for sig in 1..=64 {
            let pipe = sig == libc::SIGPIPE;
            action.sa_sigaction = if pipe { libc::SIG_IGN } else { libc::SIG_DFL };
            libc::sigaction(sig, &action, std::ptr::null_mut());
        }
    }
    unblock_signals();
}

/// The pid of an ended child that nobody has reaped, which stays unreaped.
fn ended_child() -> Option<Pid> {
    // SAFETY: waitid fills a zeroed siginfo_t on this stack. With WEXITED and no error, si_pid is the
    // pid of a child, or still 0 if none has ended.
    let pid = unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
        if libc::waitid(libc::P_ALL, 0, &mut info, flags) != 0 {
            return None;
        }
        info.si_pid()
    };
    Pid::from_raw(pid)
}

/// Reads every queued datagram; `Ok(true)` once one from `pid` has the line `READY=1`.
/// `WouldBlock` when the queue is empty without one.
fn ready_from(socket: &tokio::net::UnixDatagram, pid: Pid) -> io::Result<bool> {
    loop {
        let mut buf = [0u8; 4096];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let mut iov = [IoSliceMut::new(&mut buf)];
        let msg = rustix::net::recvmsg(socket, &mut iov, &mut control, RecvFlags::DONTWAIT)?;
        let sender = control.drain().find_map(|m| match m {
            RecvAncillaryMessage::ScmCredentials(cred) => Some(cred.pid),
            _ => None,
        });
        let ready = buf[..msg.bytes]
            .split(|b| *b == b'\n')
            .any(|l| l == b"READY=1");
        if ready && sender == Some(pid) {
            return Ok(true);
        }
    }
}

struct Running {
    svc: Service,
    child: Child,
    status: Option<ExitStatus>,
}

/// What a wait is for.
enum Gate<'a> {
    /// READY=1 on the socket from this pid.
    Notify(&'a tokio::net::UnixDatagram, Pid),
    Health(&'a Health),
    /// `GetHealth` of the cl-api on this socket, whose server runs as this UID.
    Node(&'a Path, u32),
}

/// Why the launch failed, and cl-node's exit status for it.
#[derive(Debug)]
pub struct Failure {
    pub message: String,
    pub code: u8,
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self { message, code: 1 }
    }
}

/// What ended a wait.
enum Event {
    Signal,
    Ready,
    Exited(String),
    Timeout,
}

struct Supervisor {
    term: tokio::signal::unix::Signal,
    int: tokio::signal::unix::Signal,
    chld: tokio::signal::unix::Signal,
    running: Vec<Running>,
}

impl Supervisor {
    /// Reaps every child that exited, after SIGKILLing what it left in its process group.
    /// Describes the first one.
    fn reap(&mut self) -> Option<String> {
        let mut first = None;
        let peek = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        for r in self.running.iter_mut().filter(|r| r.status.is_none()) {
            let pid = Pid::from_child(&r.child);
            if let Ok(Some(_)) = waitid(WaitId::Pid(pid), peek) {
                // Unreaped, its pid still names the group: no other group can have that id.
                let _ = kill_process_group(pid, Signal::KILL);
                let Ok(status) = r.child.wait() else { continue };
                r.status = Some(status);
                first.get_or_insert(format!("{} exited ({status})", r.svc.binary()));
            }
        }
        self.reap_orphans();
        first
    }

    /// Reaps the ended processes that came to cl-node when their parent ended. A child of cl-node that
    /// ended just now stays for the next [`Self::reap`], which its SIGCHLD starts.
    fn reap_orphans(&self) {
        while let Some(pid) = ended_child() {
            let running = |r: &Running| r.status.is_none() && Pid::from_child(&r.child) == pid;
            let end = WaitIdOptions::EXITED | WaitIdOptions::NOHANG;
            if self.running.iter().any(running) || waitid(WaitId::Pid(pid), end).is_err() {
                return;
            }
        }
    }

    /// Waits for a signal, a child's exit, `gate`, or `deadline`.
    async fn next(
        &mut self,
        gate: Option<Gate<'_>>,
        deadline: Option<Instant>,
    ) -> Result<Event, String> {
        // One future for the whole wait: a SIGCHLD in between does not start it again.
        let passed = async {
            match gate {
                Some(Gate::Notify(socket, pid)) => loop {
                    socket.readable().await.map_err(io_err("notify socket"))?;
                    match socket.try_io(Interest::READABLE, || ready_from(socket, pid)) {
                        Ok(_) => return Ok(()),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => return Err(format!("notify socket: {e}")),
                    }
                },
                Some(Gate::Health(health)) => ready(health).await,
                Some(Gate::Node(socket, uid)) => return connected(socket, uid).await.map(drop),
                None => std::future::pending().await,
            }
            Ok(())
        };
        tokio::pin!(passed);
        let far = Instant::now() + Duration::from_secs(1 << 30);
        loop {
            if let Some(exited) = self.reap() {
                return Ok(Event::Exited(exited));
            }
            tokio::select! {
                _ = self.term.recv() => return Ok(Event::Signal),
                _ = self.int.recv() => return Ok(Event::Signal),
                _ = self.chld.recv() => {}
                r = &mut passed => return r.map(|()| Event::Ready),
                _ = sleep_until(deadline.unwrap_or(far)) => return Ok(Event::Timeout),
            }
        }
    }

    /// Stops the running children in reverse start order: SIGTERM to the group, SIGKILL after
    /// `grace` (rvc: at least its unit's `TimeoutStopSec=`), and reaps each.
    async fn stop(&mut self, grace: Duration) {
        for i in (0..self.running.len()).rev() {
            self.reap();
            let r = &self.running[i];
            if let Some(status) = r.status {
                say(format_args!(
                    "{} exit {}",
                    r.svc.binary(),
                    child_exit_code(status)
                ));
                continue;
            }
            let (name, pid) = (r.svc.binary(), Pid::from_child(&r.child));
            let least = if r.svc == Service::Rvc {
                RVC_STOP_TIMEOUT_SECS
            } else {
                0
            };
            let grace = grace.max(Duration::from_secs(least));
            say(format_args!("stopping {name}"));
            let _ = kill_process_group(pid, Signal::TERM);
            let mut deadline = Some(Instant::now() + grace);
            while self.running[i].status.is_none() {
                let until =
                    deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(1 << 30));
                tokio::select! {
                    _ = self.chld.recv() => {}
                    _ = sleep_until(until), if deadline.is_some() => {
                        say(format_args!("{name} did not stop within {grace:?}: SIGKILL"));
                        let _ = kill_process_group(pid, Signal::KILL);
                        deadline = None;
                    }
                }
                self.reap();
            }
            if let Some(status) = self.running[i].status {
                say(format_args!("{name} exit {}", child_exit_code(status)));
            }
        }
    }
}

/// The exit code of a child, or 1 when a signal ended it.
fn child_exit_code(status: ExitStatus) -> i32 {
    status.code().unwrap_or(1)
}

/// Starts the children in order, then waits; stops them all in reverse at the end.
async fn supervise(prepared: Vec<Prepared>, launch: &Launch) -> Result<(), Failure> {
    let sig = |kind| signal(kind).map_err(io_err("signal handler"));
    let mut sup = Supervisor {
        term: sig(SignalKind::terminate())?,
        int: sig(SignalKind::interrupt())?,
        chld: sig(SignalKind::child())?,
        running: Vec::new(),
    };
    let mut outcome = Ok(());
    let mut stopped = false;
    for p in &prepared {
        let name = p.svc.binary();
        // A failure here stops the ones already started, like any other.
        let started = p.notify.try_clone().and_then(|socket| {
            let notify = tokio::net::UnixDatagram::from_std(socket)?;
            Ok((notify, spawn(p, launch)?))
        });
        let (notify, child) = match started {
            Ok(started) => started,
            Err(e) => {
                outcome = Err(format!("cannot start {name}: {e}"));
                break;
            }
        };
        let pid = Pid::from_child(&child);
        say(format_args!("started {name} (pid {})", child.id()));
        sup.running.push(Running {
            svc: p.svc,
            child,
            status: None,
        });
        let health = launch.config.health(p.svc);
        let (gate, limit, missed) = match &health {
            Some(health) => (
                Gate::Health(health),
                Duration::from_secs(launch.config.vc_ready_secs),
                format!("did not pass http://{}{}", health.http, health.path),
            ),
            None => (
                Gate::Notify(&notify, pid),
                launch.ready_timeout,
                "sent no READY=1".to_owned(),
            ),
        };
        let socket = p.runtime.join(format!("{name}.sock"));
        let mut waits = vec![(gate, limit, missed, format!("{name} is ready"))];
        if p.svc == Service::Api {
            let uid = rustix::process::geteuid().as_raw();
            let uid = p.identity.as_ref().map_or(uid, |id| id.uid);
            waits.push((
                Gate::Node(&socket, uid),
                launch.ready_timeout,
                "reported no connection to cl-chain and its events".to_owned(),
                format!("{name} is connected to cl-chain"),
            ));
        }
        for (gate, limit, missed, passed) in waits {
            match sup.next(Some(gate), Some(Instant::now() + limit)).await {
                Ok(Event::Ready) => say(format_args!("{passed}")),
                Ok(Event::Signal) => stopped = true,
                Ok(Event::Exited(e)) => outcome = Err(e),
                Ok(Event::Timeout) => {
                    outcome = Err(format!("{name} {missed} within {limit:?}"));
                }
                Err(e) => outcome = Err(e),
            }
            if stopped || outcome.is_err() {
                break;
            }
        }
        if stopped || outcome.is_err() {
            break;
        }
    }
    if !stopped && outcome.is_ok() {
        let all = launch.config.described().replacen("the", "all", 1);
        say(format_args!("{all} are ready"));
        outcome = match sup.next(None, None).await {
            Ok(Event::Exited(e)) => Err(e),
            Err(e) => Err(e),
            Ok(_) => Ok(()),
        };
    }
    if let Err(e) = &outcome {
        say(format_args!("{e}; stopping the others"));
    }
    sup.stop(launch.stop_grace).await;
    // Whatever ended the launch, and whenever rvc exited: a restart cannot help.
    let detected = |r: &Running| {
        r.svc == Service::Rvc && r.status.and_then(|s| s.code()) == Some(DOPPELGANGER_EXIT)
    };
    if sup.running.iter().any(detected) {
        return Err(Failure {
            message: format!(
                "rvc exited {DOPPELGANGER_EXIT}: it detected a doppelganger. Do not restart: \
                 see \"rvc doppelganger clear-detection\" in docs/running-guide.md"
            ),
            code: DOPPELGANGER_EXIT as u8,
        });
    }
    Ok(outcome?)
}

/// Launches the services and supervises them until one exits or a signal stops them all.
/// `Ok` after SIGTERM or SIGINT; `Err` names what failed.
pub fn run(launch: &Launch) -> Result<(), Failure> {
    let euid = rustix::process::geteuid();
    let ids = if euid.is_root() {
        let group = |n: &str| nss_id(n, libc::getgrnam_r, |g: &libc::group| g.gr_gid);
        let mut ids = identities(user_id, group)?;
        ids.extend(resolve(&launch.config.vc_services(), user_id, group)?);
        Some(ids)
    } else {
        say(format_args!(
            "WARNING: not started as root, so every service runs as uid {}: each can read the \
             secrets and the state of the others, and their UID checks separate nothing",
            euid.as_raw()
        ));
        None
    };
    // The one that cl-chain gets below, and not a second lookup.
    let uid = match &ids {
        Some(ids) => chain_uid(ids).ok_or_else(|| "no UID for cl-chain".to_owned())?,
        None => euid.as_raw(),
    };
    let config = launch.config.clone().with_chain_uid(uid);
    let launch = &Launch {
        config: config.map_err(|e| e.to_string())?,
        ..launch.clone()
    };
    check_config(&launch.config_dir, ids.as_deref())?;
    unblock_signals();
    // The units' UMask=: the children inherit it; cl-node sets its own modes explicitly, and so
    // does the store env's writer (cl-chain, through store-schema) for that env.
    rustix::process::umask(Mode::from_raw_mode(0o077));
    say(format_args!(
        "launching {} (network {})",
        launch.config.described(),
        launch.config.network()
    ));
    rustix::process::set_child_subreaper(Some(rustix::process::getpid()))
        .map_err(io_err("PR_SET_CHILD_SUBREAPER"))?;
    let secrets = read_credentials(launch)?;
    // Locked until cl-node exits, and before `private`, whose end deletes the directory.
    let runtime_fd = open_runtime_dir(&launch.runtime_dir)?;
    let private = PrivateDir(launch.runtime_dir.join(PRIVATE));
    let prepared = prepare(launch, &runtime_fd, &private.0, &secrets, ids)?;
    drop(secrets);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(io_err("tokio runtime"))?;
    runtime.block_on(supervise(prepared, launch))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::units::{Config, STORE_GROUP};
    use std::os::unix::fs::{symlink, FileTypeExt, MetadataExt, PermissionsExt};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    fn lookup<'a>(table: &'a [(&'a str, u32)]) -> impl Fn(&str) -> Option<u32> + 'a {
        |name| table.iter().find(|(n, _)| *n == name).map(|(_, id)| *id)
    }

    /// Every unit user and group, ids 1000 + start position, and then the store group.
    fn all() -> Vec<(String, u32)> {
        Service::START_ORDER
            .iter()
            .zip(1000..)
            .map(|(s, id)| (s.user(), id))
            .chain([(STORE_GROUP.to_owned(), 1008)])
            .collect()
    }

    fn table(names: &[(String, u32)]) -> Vec<(&str, u32)> {
        names.iter().map(|(n, id)| (n.as_str(), *id)).collect()
    }

    #[test]
    fn a_child_exit_code_is_zero_only_on_success() {
        let ok = std::process::Command::new("true").status().unwrap();
        let bad = std::process::Command::new("false").status().unwrap();
        assert_eq!(child_exit_code(ok), 0);
        assert_ne!(child_exit_code(bad), 0);
    }

    #[test]
    fn identities_follow_the_units() {
        let names = all();
        let t = table(&names);
        let ids = identities(lookup(&t), lookup(&t)).unwrap();
        assert_eq!(ids.len(), 8);
        // cl-chain (third): its own ids, and the groups of its store, cl-engine, cl-p2p and cl-verify.
        assert_eq!(
            ids[2],
            Identity {
                uid: 1002,
                gid: 1002,
                groups: vec![1008, 1001, 1005, 1000],
            }
        );
        // cl-store: the groups of cl-chain's socket and store.
        assert_eq!(ids[3].groups, [1002, 1008]);
        // cl-verify calls no one, and serves the UID that cl-chain gets.
        assert_eq!(ids[0].groups, Vec::<u32>::new());
        assert_eq!(chain_uid(&ids), Some(1002));
    }

    #[test]
    fn identities_refuse_missing_names_and_root() {
        // kat_exempt: refuses a root uid for a unit user, not a signing root or hash_tree_root
        let names = all();
        let mut users = table(&names);
        users.retain(|(n, _)| *n != "ethswarm-verify" && *n != "ethswarm-api");
        let groups = table(&names);
        let err = identities(lookup(&users), lookup(&groups)).unwrap_err();
        assert!(err.contains("user ethswarm-verify"), "{err}");
        assert!(err.contains("user ethswarm-api"), "{err}");

        let mut groups = table(&names);
        groups.retain(|(n, _)| *n != "ethswarm-p2p");
        let err = identities(lookup(&table(&names)), lookup(&groups)).unwrap_err();
        assert!(err.contains("group ethswarm-p2p"), "{err}");

        for (who, uid_zero, id, why) in [
            ("ethswarm-store", true, 0, "root"),
            ("ethswarm-chain", false, 0, "root"),
            ("ethswarm-chain", true, u32::MAX, "-1"),
        ] {
            let mut zeroed = table(&names);
            for entry in zeroed.iter_mut().filter(|(n, _)| *n == who) {
                entry.1 = id;
            }
            let (users, groups) = if uid_zero {
                (zeroed, table(&names))
            } else {
                (table(&names), zeroed)
            };
            let err = identities(lookup(&users), lookup(&groups)).unwrap_err();
            assert!(err.contains(&format!("{who} is {why}")), "{err}");
        }
    }

    /// A launch to stage in a temp dir a service's user can traverse, a victim file there (what
    /// cl-node must never chmod or chown for a service) and `decoy/jwt`, a symlink to it.
    fn staging() -> (tempfile::TempDir, Launch, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::set_permissions(root, fs::Permissions::from_mode(0o755)).unwrap();
        let creds = root.join("creds");
        fs::create_dir(&creds).unwrap();
        // Whatever the umask is: a directory that the group can write is refused.
        fs::set_permissions(&creds, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(creds.join("jwt"), "test-jwt").unwrap();
        fs::write(creds.join("nodekey"), "test-nodekey").unwrap();
        for name in ["jwt", "nodekey"] {
            fs::set_permissions(creds.join(name), fs::Permissions::from_mode(0o600)).unwrap();
        }
        let victim = root.join("victim");
        fs::write(&victim, "victim").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();
        fs::create_dir(root.join("decoy")).unwrap();
        symlink(&victim, root.join("decoy/jwt")).unwrap();
        let launch = Launch {
            config: Config::default(),
            config_dir: root.join("etc"),
            credentials_dir: creds,
            runtime_dir: root.join("run"),
            state_dir: root.join("state"),
            ready_timeout: Duration::from_secs(1),
            stop_grace: Duration::from_secs(1),
        };
        (dir, launch, victim)
    }

    /// What `run` does before the first start.
    fn stage(
        launch: &Launch,
        private: &PrivateDir,
        ids: Option<Vec<Identity>>,
    ) -> Result<Vec<Prepared>, String> {
        stage_secrets(launch, private, ids, read_credentials(launch)?)
    }

    /// [`stage`], with `secrets`.
    fn stage_secrets(
        launch: &Launch,
        private: &PrivateDir,
        ids: Option<Vec<Identity>>,
        secrets: Vec<Secret>,
    ) -> Result<Vec<Prepared>, String> {
        let runtime_fd = open_runtime_dir(&launch.runtime_dir)?;
        prepare(launch, &runtime_fd, &private.0, &secrets, ids)
    }

    /// `0644 uid:gid`.
    fn owned(mode: u32, uid: u32, gid: u32) -> String {
        format!("{mode:04o} {uid}:{gid}")
    }

    /// Mode, owner and group of `path` itself, as [`owned`].
    fn stat(path: &Path) -> String {
        let m = fs::symlink_metadata(path).unwrap();
        owned(m.mode() & 0o7777, m.uid(), m.gid())
    }

    /// Stages `launch` while a thread running as `attacker` (uid and gid; `None`: as the test
    /// runs) swaps cl-engine's credentials directory for a symlink to `decoy` (next to
    /// `victim`) once the copy is in it, as any process of cl-engine's user could in a
    /// directory it owns. (A rename over the copy itself would wait for root's write, which
    /// holds the copy's inode lock.) `None` if the swap did not land, else whether it landed while `prepare` ran.
    fn stage_under_attack(
        launch: &Launch,
        ids: Option<Vec<Identity>>,
        victim: &Path,
        attacker: Option<(u32, u32)>,
    ) -> Option<bool> {
        let stop = Arc::new(AtomicBool::new(false));
        let own = launch.runtime_dir.join(PRIVATE).join("engine");
        let (stopped, decoy) = (stop.clone(), victim.with_file_name("decoy"));
        let racer = std::thread::spawn(move || {
            if let Some((uid, gid)) = attacker {
                // This thread only (the raw syscalls, not libc's process-wide setresuid).
                let gid = Gid::from_raw(gid);
                rustix::thread::set_thread_groups(&[]).unwrap();
                rustix::thread::set_thread_res_gid(gid, gid, gid).unwrap();
                let uid = Uid::from_raw(uid);
                rustix::thread::set_thread_res_uid(uid, uid, uid).unwrap();
            }
            let (creds, moved) = (own.join("credentials"), own.join("moved"));
            // The last try starts after `prepare` is done: the directory is then the attacker's.
            let mut last = false;
            while !last {
                last = stopped.load(Ordering::Relaxed);
                if fs::symlink_metadata(creds.join("jwt")).is_ok_and(|m| m.is_file())
                    && fs::rename(&creds, &moved).is_ok()
                {
                    return symlink(&decoy, &creds).is_ok().then_some(!last);
                }
            }
            None
        });
        let private = PrivateDir(launch.runtime_dir.join(PRIVATE));
        // 32 MiB: writing the copy holds open the window between its creation and the hand-over.
        let mut secrets = read_credentials(launch).unwrap();
        for secret in secrets.iter_mut().filter(|s| s.name == "jwt") {
            secret.bytes.resize(32 << 20, b'j');
        }
        let staged = stage_secrets(launch, &private, ids, secrets).map(|p| p.len());
        stop.store(true, Ordering::Relaxed);
        let swapped = racer.join().unwrap();
        assert_eq!(staged, Ok(8));
        swapped
    }

    #[test]
    fn staging_never_chmods_through_a_swapped_symlink() {
        // Not root: everything is the test user's, so the swap lands (the copy's directory is
        // the user's own); cl-node's chmod must still reach only the copy it made.
        for attempt in 1..=5 {
            let (_dir, launch, victim) = staging();
            let before = stat(&victim);
            let swapped = stage_under_attack(&launch, None, &victim, None);
            assert_eq!(
                stat(&victim),
                before,
                "attempt {attempt}: the victim changed"
            );
            assert_eq!(fs::read_to_string(&victim).unwrap(), "victim");
            if swapped == Some(true) {
                return;
            }
        }
        panic!("the swap never landed in 5 attempts: nothing was tested");
    }

    /// Whether a root test can run: as root, or (ETHSWARM_ROOT_TESTS=1, CI) a failure.
    fn as_root(test: &str) -> bool {
        let required = std::env::var("ETHSWARM_ROOT_TESTS").is_ok_and(|v| v == "1");
        let root = rustix::process::geteuid().is_root();
        assert!(
            root || !required,
            "{test}: needs root with ETHSWARM_ROOT_TESTS=1"
        );
        if !root {
            eprintln!("{test}: skipped (not root)");
        }
        root
    }

    /// Throwaway ids, one per service in start order (none needs to exist to own a file).
    fn throwaway_ids() -> Vec<Identity> {
        (0..8)
            .map(|i| Identity {
                uid: 61_000 + i,
                gid: 61_000 + i,
                groups: vec![],
            })
            .collect()
    }

    /// As root each config is read as the user of its service: what only root can read is refused, and
    /// cl-node itself stays root.
    #[test]
    fn root_reads_each_config_as_its_service() {
        if !as_root("root_reads_each_config_as_its_service") {
            return;
        }
        let ids = throwaway_ids();
        let dir = tempfile::Builder::new().tempdir_in("/tmp").unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.path().join("cl-engine.toml");
        fs::write(&path, "").unwrap();
        for (mode, group, reads) in [
            (0o644, 0, true),
            (0o640, ids[1].gid, true),
            (0o640, 0, false),
            (0o600, 0, false),
            (0o664, 0, false),
        ] {
            std::os::unix::fs::chown(&path, Some(0), Some(group)).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let read = read_config_as(Service::Engine, dir.path(), 0, Some(&ids[1]));
            assert_eq!(read.is_ok(), reads, "{mode:o} {group}: {read:?}");
        }
        assert!(rustix::process::geteuid().is_root());
    }

    #[test]
    fn root_staging_hands_over_each_private_directory() {
        if !as_root("root_staging_hands_over_each_private_directory") {
            return;
        }
        let ids = throwaway_ids();
        let (_dir, launch, _) = staging();
        let private = PrivateDir(launch.runtime_dir.join(PRIVATE));
        let prepared = stage(&launch, &private, Some(ids.clone())).unwrap();
        assert_eq!(stat(&launch.runtime_dir), owned(0o755, 0, 0));
        assert_eq!(stat(&private.0), owned(0o711, 0, 0));
        for (p, id) in prepared.iter().zip(&ids) {
            let (svc, own) = (p.svc, private.0.join(p.svc.short()));
            assert_eq!(stat(&p.runtime), owned(0o750, id.uid, id.gid), "{svc:?}");
            assert_eq!(stat(&own), owned(0o700, id.uid, id.gid), "{svc:?}");
            assert_eq!(
                stat(&p.notify_path),
                owned(0o600, id.uid, id.gid),
                "{svc:?}"
            );
            let socket = fs::symlink_metadata(&p.notify_path).unwrap();
            assert!(socket.file_type().is_socket(), "{svc:?}");
            let names = svc.credentials();
            assert_eq!(p.credentials.is_some(), !names.is_empty(), "{svc:?}");
            let Some(dir) = &p.credentials else { continue };
            assert_eq!(stat(dir), owned(0o700, id.uid, id.gid), "{svc:?}");
            for name in names {
                let copy = dir.join(name);
                assert_eq!(stat(&copy), owned(0o400, id.uid, id.gid), "{svc:?} {name}");
                let want = fs::read(launch.credentials_dir.join(name)).unwrap();
                assert!(fs::read(&copy).unwrap() == want, "{svc:?} {name}");
            }
        }
    }

    #[test]
    fn root_staging_never_follows_a_service_symlink() {
        if !as_root("root_staging_never_follows_a_service_symlink") {
            return;
        }
        let ids = throwaway_ids();
        assert_eq!(Service::START_ORDER[1], Service::Engine);
        let engine = (ids[1].uid, ids[1].gid);
        // cl-engine's user, racing: with its private directory its own while root fills it,
        // root's chmod and chown of the copy follow the swapped-in link to the victim.
        for attempt in 1..=3 {
            let (_dir, launch, victim) = staging();
            let before = stat(&victim);
            assert_eq!(before, owned(0o644, 0, 0));
            let swapped = stage_under_attack(&launch, Some(ids.clone()), &victim, Some(engine));
            assert!(
                swapped.is_some(),
                "attempt {attempt}: the swap did not occur, so this tested nothing"
            );
            assert_eq!(
                stat(&victim),
                before,
                "attempt {attempt}: root chmodded or chowned the victim through cl-engine's link"
            );
            assert_eq!(fs::read_to_string(&victim).unwrap(), "victim");
        }
    }

    #[test]
    fn staging_refuses_a_symlinked_runtime_directory() {
        // A link where a service's runtime directory goes (a directory a service could have
        // left there, say): refused, and the directory it names is left as it was.
        let (dir, launch, _) = staging();
        let elsewhere = dir.path().join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o755)).unwrap();
        fs::create_dir(&launch.runtime_dir).unwrap();
        fs::set_permissions(&launch.runtime_dir, fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&elsewhere, launch.runtime_dir.join("cl-chain")).unwrap();
        let before = stat(&elsewhere);
        let private = PrivateDir(launch.runtime_dir.join(PRIVATE));
        let err = stage(&launch, &private, None).map(|p| p.len()).unwrap_err();
        assert!(err.contains("cl-chain"), "{err}");
        assert_eq!(stat(&elsewhere), before);
    }

    #[test]
    fn staging_makes_the_notify_sockets_for_their_owner_only() {
        let (_dir, launch, _) = staging();
        let private = PrivateDir(launch.runtime_dir.join(PRIVATE));
        for p in stage(&launch, &private, None).unwrap() {
            let mode = fs::symlink_metadata(&p.notify_path).unwrap().mode();
            assert_eq!(mode & 0o7777, 0o600, "{:?}", p.svc);
        }
    }

    #[test]
    fn a_credential_source_that_others_can_use_is_refused() {
        let (dir, launch, _) = staging();
        let jwt = launch.credentials_dir.join("jwt");
        let refused = || read_credentials(&launch).map(|s| s.len()).unwrap_err();
        for mode in [0o604, 0o644, 0o620, 0o601] {
            fs::set_permissions(&jwt, fs::Permissions::from_mode(mode)).unwrap();
            let err = refused();
            assert!(err.contains(&format!("jwt: mode {mode:04o}")), "{err}");
        }
        for mode in [0o400, 0o440, 0o640] {
            fs::set_permissions(&jwt, fs::Permissions::from_mode(mode)).unwrap();
            assert!(read_credentials(&launch).is_ok(), "{mode:04o}");
        }
        fs::rename(&jwt, dir.path().join("elsewhere")).unwrap();
        symlink(dir.path().join("elsewhere"), &jwt).unwrap();
        assert!(refused().contains("jwt: a symlink"), "{}", refused());
        fs::remove_file(&jwt).unwrap();
        fs::create_dir(&jwt).unwrap();
        fs::set_permissions(&jwt, fs::Permissions::from_mode(0o700)).unwrap();
        let err = refused();
        assert!(err.contains("jwt: not a regular file"), "{err}");
    }

    #[test]
    fn a_credential_source_has_a_size_limit_and_a_closed_directory() {
        let (dir, mut launch, _) = staging();
        let creds = launch.credentials_dir.clone();
        let jwt = fs::OpenOptions::new()
            .write(true)
            .open(creds.join("jwt"))
            .unwrap();
        jwt.set_len(MAX_CREDENTIAL_BYTES).unwrap();
        assert!(read_credentials(&launch).is_ok());
        jwt.set_len(MAX_CREDENTIAL_BYTES + 1).unwrap();
        let err = read_credentials(&launch).map(|s| s.len()).unwrap_err();
        assert!(err.contains("jwt: over 1048576 bytes"), "{err}");
        jwt.set_len(8).unwrap();

        fs::set_permissions(&creds, fs::Permissions::from_mode(0o775)).unwrap();
        let err = read_credentials(&launch).map(|s| s.len()).unwrap_err();
        assert!(err.contains("the credentials directory"), "{err}");
        fs::set_permissions(&creds, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(read_credentials(&launch).is_ok());
        launch.credentials_dir = dir.path().join("link");
        symlink(&creds, &launch.credentials_dir).unwrap();
        let err = read_credentials(&launch).map(|s| s.len()).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
    }

    #[test]
    fn root_refuses_a_credential_source_of_another_user() {
        if !as_root("root_refuses_a_credential_source_of_another_user") {
            return;
        }
        let (_dir, launch, _) = staging();
        assert!(read_credentials(&launch).is_ok());
        let own = |path: &Path, uid| std::os::unix::fs::chown(path, Some(uid), None).unwrap();
        let jwt = launch.credentials_dir.join("jwt");
        own(&jwt, 61_001);
        let err = read_credentials(&launch).map(|s| s.len()).unwrap_err();
        assert!(err.contains("jwt: owned by uid 61001"), "{err}");
        own(&jwt, 0);
        own(&launch.credentials_dir, 61_001);
        let err = read_credentials(&launch).map(|s| s.len()).unwrap_err();
        assert!(err.contains("the credentials directory"), "{err}");
    }

    #[test]
    fn a_runtime_directory_is_made_open_and_locked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a/b/run");
        let held = open_runtime_dir(&path).unwrap();
        for made in ["a", "a/b", "a/b/run"] {
            let mode = fs::metadata(dir.path().join(made)).unwrap().mode();
            assert_eq!(mode & 0o7777, 0o755, "{made}");
        }
        let err = open_runtime_dir(&path).unwrap_err();
        assert!(err.contains("another cl-node launch"), "{err}");
        drop(held);
        open_runtime_dir(&path).unwrap();

        // Root too would make nothing behind a symlink.
        symlink(dir.path().join("a"), dir.path().join("link")).unwrap();
        let err = open_runtime_dir(&dir.path().join("link/new")).unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert!(!dir.path().join("a/new").exists());
    }

    #[test]
    fn root_refuses_a_runtime_directory_that_a_service_can_change() {
        if !as_root("root_refuses_a_runtime_directory_that_a_service_can_change") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let path = dir.path().join("run");
        drop(open_runtime_dir(&path).unwrap());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(open_runtime_dir(&path).is_err(), "group-writable");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::chown(&path, Some(61_000), Some(61_000)).unwrap();
        assert!(open_runtime_dir(&path).is_err(), "a service's own");
        assert!(open_runtime_dir(&path.join("new")).is_err(), "in it");
        assert!(!path.join("new").exists(), "made in a service's directory");
    }
}
