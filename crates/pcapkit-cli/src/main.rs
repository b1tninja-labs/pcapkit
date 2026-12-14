//! `pcapkit`: inspect, list and convert pcap and pcapng capture files.

mod args;
mod report;

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use args::Command;

/// The largest input file read, 1 GiB. The whole file is held in memory.
const MAX_INPUT_LEN: u64 = 1 << 30;

const USAGE: &str = "\
Usage:
  pcapkit info <file>
  pcapkit list <file> [--udp-port N]... [--tcp-port N]...
  pcapkit convert [--force] <in> <out>
  pcapkit --help
  pcapkit --version

info     summarise a capture file
list     print one line per packet; with ports, only UDP or TCP packets to or from them
convert  write a pcap file as pcapng, or a pcapng file as pcap; --force replaces <out>

Exit status: 0 success, 1 the file could not be read, converted or written, 2 bad usage.
";

/// Why the program stops with a failure.
#[derive(Debug)]
enum Failure {
    /// The command line is wrong.
    Usage(String),
    /// The work failed.
    Run(String),
    /// Standard output could not be written.
    Output(io::Error),
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self::Output(error)
    }
}

fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let mut out = io::BufWriter::new(io::stdout().lock());
    let result = run(&arguments, &mut out).and_then(|()| Ok(out.flush()?));
    // Flush what was listed before an error, so that the message comes after it.
    let _ = out.flush();
    let (message, status) = match result {
        Ok(()) => return ExitCode::SUCCESS,
        // The reader of a pipe has had enough, as with `| head`.
        Err(Failure::Output(error)) if error.kind() == io::ErrorKind::BrokenPipe => {
            return ExitCode::SUCCESS;
        }
        Err(Failure::Output(error)) => (format!("cannot write output: {error}"), 1),
        Err(Failure::Run(message)) => (message, 1),
        Err(Failure::Usage(message)) => (format!("{message}\n\n{USAGE}"), 2),
    };
    // There is nowhere left to report a failure to write this.
    let _ = writeln!(io::stderr(), "pcapkit: {message}");
    ExitCode::from(status)
}

fn run(arguments: &[OsString], out: &mut impl Write) -> Result<(), Failure> {
    match args::parse(arguments).map_err(Failure::Usage)? {
        Command::Help => out.write_all(USAGE.as_bytes())?,
        Command::Version => writeln!(out, "pcapkit {}", env!("CARGO_PKG_VERSION"))?,
        Command::Info(file) => report::info(&load(&file)?, out)?,
        Command::List(file, ports) => report::list(&load(&file)?, &ports, out)?,
        Command::Convert {
            input,
            output,
            force,
        } => convert(&input, &output, force, out)?,
    }
    Ok(())
}

/// Reads a whole file of at most [`MAX_INPUT_LEN`] octets.
fn load(path: &Path) -> Result<Vec<u8>, Failure> {
    let failed = |error: io::Error| Failure::Run(format!("{}: {error}", path.display()));
    let file = File::open(path).map_err(failed)?;
    match read_capped(file, MAX_INPUT_LEN).map_err(failed)? {
        Some(bytes) => Ok(bytes),
        None => Err(Failure::Run(format!(
            "{}: larger than {MAX_INPUT_LEN} bytes",
            path.display()
        ))),
    }
}

/// All of `source`, or `None` when it holds more than `limit` octets. The size a file system reports is not trusted.
fn read_capped(source: impl Read, limit: u64) -> io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    source
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    Ok((bytes.len() as u64 <= limit).then_some(bytes))
}

fn convert(input: &Path, output: &Path, force: bool, out: &mut impl Write) -> Result<(), Failure> {
    let bytes = load(input)?;
    // The whole result is made before the output is touched, so a bad input leaves no file behind.
    let converted = pcapkit::flow::convert(&bytes)
        .map_err(|error| Failure::Run(format!("{}: {error}", input.display())))?;
    let failed = |error: io::Error| Failure::Run(format!("{}: {error}", output.display()));
    let mut options = OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    let mut file = options.open(output).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            Failure::Run(format!(
                "{}: already exists (use --force to replace it)",
                output.display()
            ))
        } else {
            failed(error)
        }
    })?;
    file.write_all(&converted.bytes).map_err(failed)?;
    writeln!(
        out,
        "wrote {} packets as {} to {}",
        converted.packets,
        converted.format,
        output.display()
    )?;
    report::losses(converted.losses, out)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::read_capped;

    #[test]
    fn input_above_the_cap_is_refused() {
        assert_eq!(
            read_capped(&b"abc"[..], 3).unwrap().as_deref(),
            Some(&b"abc"[..])
        );
        assert_eq!(read_capped(&b"abcd"[..], 3).unwrap(), None);
        // An endless source stops at the cap.
        assert_eq!(read_capped(std::io::repeat(0), 1000).unwrap(), None);
    }
}
