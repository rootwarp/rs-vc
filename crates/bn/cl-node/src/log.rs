//! The log lines of cl-node on stderr, which the services that `launch` starts write to as well.

use std::fmt::Arguments;
use std::io::{self, Write};

/// Logs `cl-node: ` and `line` with one write, so that the output of a service never lands inside the
/// line: `eprintln!` writes each part of its format on its own. An error of stderr is ignored.
pub fn say(line: Arguments<'_>) {
    let _ = say_to(&mut io::stderr().lock(), line);
}

fn say_to(out: &mut impl Write, line: Arguments<'_>) -> io::Result<()> {
    out.write_all(format!("cl-node: {line}\n").as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each write that reaches it.
    #[derive(Default)]
    struct Writes(Vec<Vec<u8>>);

    impl Write for Writes {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.push(bytes.to_vec());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_line_is_one_write() {
        let mut out = Writes::default();
        let (name, pid) = ("cl-api", 7);
        say_to(&mut out, format_args!("started {name} (pid {pid})")).unwrap();
        assert_eq!(out.0, [b"cl-node: started cl-api (pid 7)\n"]);
    }
}
