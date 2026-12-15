//! Release probe. `release.yml` builds it and rejects a host path in the binary.
//! `file!()` keeps this crate's path. `bytes::Bytes::slice` keeps a dependency
//! panic path. `--remap-path-prefix` rewrites both. Dropping the flag leaves
//! a path the strings check rejects.

fn main() {
    let here = file!();
    println!("repro-stamp {here}");
    if std::env::args().any(|arg| arg == "--panic") {
        let buf = bytes::Bytes::from_static(b"repro");
        let start = buf.len().saturating_add(1);
        let _ = buf.slice(start..);
    }
}
