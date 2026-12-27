//! `pcapkit`: inspect, list and convert pcap and pcapng capture files.

mod args;
mod identity;
mod report;

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use args::Command;
use pcapkit::flow::Converted;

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

impl Failure {
    /// Names the file a failure to read belongs to, so that a script over many files can tell which one.
    fn in_file(self, path: &Path) -> Self {
        match self {
            Self::Run(message) => Self::Run(format!("{}: {message}", path.display())),
            other => other,
        }
    }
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
        Command::Info(file) => report::info(&load(&file)?, out).map_err(|e| e.in_file(&file))?,
        Command::List(file, ports) => {
            report::list(&load(&file)?, &ports, out).map_err(|e| e.in_file(&file))?;
        }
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
    // The length is a hint only: `read_capped` still stops at the cap whatever the file system says.
    let length = file.metadata().map_or(0, |m| m.len());
    match read_capped(file, MAX_INPUT_LEN, length).map_err(failed)? {
        Some(bytes) => Ok(bytes),
        None => Err(Failure::Run(format!(
            "{}: larger than {MAX_INPUT_LEN} bytes",
            path.display()
        ))),
    }
}

/// All of `source`, or `None` when it holds more than `limit` octets. The size a file system reports is not trusted:
/// `length` only sizes the first reservation.
fn read_capped(source: impl Read, limit: u64, length: u64) -> io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::new();
    // Failing to reserve is not an error: the read then grows the vector as it did before.
    let _ = bytes.try_reserve_exact(initial_capacity(length, limit));
    source
        .take(limit.saturating_add(1))
        .read_to_end(&mut bytes)?;
    Ok((bytes.len() as u64 <= limit).then_some(bytes))
}

/// How much to reserve before reading a file `len` octets long. The read goes one octet past `limit` to notice a
/// larger file, so room for that octet is included and the vector never grows while a file at the limit is read.
fn initial_capacity(len: u64, limit: u64) -> usize {
    // The `usize` is only too small on a target that could not hold the file anyway.
    usize::try_from(len.min(limit).saturating_add(1)).unwrap_or(0)
}

fn convert(input: &Path, output: &Path, force: bool, out: &mut impl Write) -> Result<(), Failure> {
    let same = || {
        Failure::Run(format!(
            "{}: input and output are the same file",
            output.display()
        ))
    };
    let failed = |error: io::Error| Failure::Run(format!("{}: {error}", output.display()));
    let mut stream = None;
    if !identity::is_pipe(output) && !identity::is_pipe(input) {
        if same_path(input, output)
            || identity::replaces_input(input, output, force).map_err(failed)?
        {
            return Err(same());
        }
        // Said here, in words, because the operating systems word this failure differently or not at all.
        if output.is_dir() {
            return Err(Failure::Run(format!(
                "{}: is a directory",
                output.display()
            )));
        }
        if force {
            stream = identity::standard_stream(output);
        }
        if stream.as_ref().is_some_and(|s| s.writes_into(input)) {
            return Err(same());
        }
    }
    let bytes = load(input)?;
    // The whole result is made before the output is touched, so a bad input leaves no file behind.
    let converted = pcapkit::flow::convert(&bytes)
        .map_err(|error| Failure::Run(format!("{}: {error}", input.display())))?;
    let write = |file: &mut File| file.write_all(&converted.bytes);
    match &mut stream {
        Some(stream) => write_in_place(&mut stream.file, write, &DISK),
        None => write_output(output, force, write),
    }
    .map_err(|error| {
        if !force && error.kind() == io::ErrorKind::AlreadyExists {
            Failure::Run(format!(
                "{}: already exists (use --force to replace it)",
                output.display()
            ))
        } else {
            failed(error)
        }
    })?;
    // Nothing is said where the capture itself went.
    match &stream {
        Some(s) if s.is_stdout && s.is_stderr => Ok(()),
        Some(s) if s.is_stdout => say(&converted, output, &mut io::stderr()),
        _ => say(&converted, output, out),
    }
}

/// What was converted and what the output format could not hold.
fn say(converted: &Converted, output: &Path, out: &mut impl Write) -> Result<(), Failure> {
    writeln!(
        out,
        "wrote {} packets as {} to {}",
        converted.packets,
        converted.format,
        output.display()
    )?;
    report::losses(converted.losses, out)
}

/// The calls on the file system that a test makes fail.
struct Disk {
    sync: fn(&File) -> io::Result<()>,
    link: fn(&Path, &Path) -> io::Result<()>,
}

const DISK: Disk = Disk {
    sync: File::sync_all,
    link: |from, to| fs::hard_link(from, to),
};

/// Writes into an open file or device. A regular file is then synced, because an error of a delayed write is reported
/// by that and is lost by closing the file. A device or a pipe cannot be synced.
fn write_in_place(
    file: &mut File,
    write: impl Fn(&mut File) -> io::Result<()>,
    disk: &Disk,
) -> io::Result<()> {
    write(file)?;
    // NUL on Windows does not even say what it is.
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Ok(());
    }
    match (disk.sync)(file) {
        // A file system that cannot sync has nothing to report.
        Err(error) if error.kind() != io::ErrorKind::Unsupported => Err(error),
        _ => Ok(()),
    }
}

/// Creates `path`, or replaces it when `force` is set, with what `write` puts into the file. When `write` fails,
/// a new output is removed and an old one keeps its contents.
fn write_output(
    path: &Path,
    force: bool,
    write: impl Fn(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    write_output_on(path, force, write, &DISK)
}

fn write_output_on(
    path: &Path,
    force: bool,
    write: impl Fn(&mut File) -> io::Result<()>,
    disk: &Disk,
) -> io::Result<()> {
    // Writing into a pipe destroys nothing, and it can only be opened, and only once.
    if identity::is_pipe(path) {
        return write(&mut OpenOptions::new().write(true).open(path)?);
    }
    if !force {
        return write_new(path, write, disk);
    }
    // Replace what a symbolic link points at, not the link.
    let target = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    // Opening it first also keeps a file that may not be written from being replaced.
    let old = match OpenOptions::new().write(true).open(&target) {
        Ok(mut file) => match file.metadata() {
            Ok(old) if old.is_file() => Some(old),
            // A device or a pipe cannot be replaced by renaming over it.
            _ => return write(&mut file),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    // Written beside the target and renamed over it, so that the target is never truncated.
    let (mut file, temporary) = create_temporary(&target)?;
    let written = match &old {
        Some(old) => file.set_permissions(old.permissions()),
        None => Ok(()),
    }
    .and_then(|()| write_in_place(&mut file, write, disk));
    drop(file);
    if let Err(error) = written {
        // The write error is the one to report.
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    fs::rename(&temporary, &target).inspect_err(|_| {
        // The rename error is the one to report.
        let _ = fs::remove_file(&temporary);
    })
}

/// Creates a new empty file in the directory of `target`. A leftover of an earlier run with the same process id is
/// not overwritten or trusted: the next name is tried.
fn create_temporary(target: &Path) -> io::Result<(File, PathBuf)> {
    let mut attempt = 0u32;
    loop {
        // Not made from the target's name, which may already be as long as a name can be.
        let temporary =
            target.with_file_name(format!(".pcapkit-{}.{attempt}.tmp", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
        {
            Ok(file) => return Ok((file, temporary)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists && attempt < 100 => {
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Creates a file that must not exist yet. It is written beside `path` and then hard linked to it, which never
/// replaces a file, so that a process that is killed leaves no part of a file at `path`. Where that cannot be done,
/// as on a file system without hard links, `path` is written directly and removed again if `write` fails.
fn write_new(
    path: &Path,
    write: impl Fn(&mut File) -> io::Result<()>,
    disk: &Disk,
) -> io::Result<()> {
    // An existing path, also a device, is left to the direct way below.
    if fs::symlink_metadata(path).is_err() {
        if let Ok((mut file, temporary)) = create_temporary(path) {
            let written = write_in_place(&mut file, &write, disk);
            drop(file);
            let linked = written.map(|()| (disk.link)(&temporary, path));
            // Linked or not, this name is no longer wanted.
            let _ = fs::remove_file(&temporary);
            if linked?.is_ok() {
                return Ok(());
            }
        }
    }
    // Fails if the path exists, also if it has appeared since it was looked for.
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    let written = write_in_place(&mut file, &write, disk);
    drop(file);
    written.inspect_err(|_| {
        // The write error is the one to report.
        let _ = fs::remove_file(path);
    })
}

/// Whether both paths lead to one existing file by their canonical form, which follows symbolic links.
fn same_path(a: &Path, b: &Path) -> bool {
    matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(a), Ok(b)) if a == b)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};

    use super::{DISK, Disk, initial_capacity, read_capped, write_output, write_output_on};

    /// A fresh directory for one test.
    fn scratch(name: &str) -> std::path::PathBuf {
        let directory = std::env::temp_dir().join(format!("pcapkit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        directory
    }

    fn entries(directory: &std::path::Path) -> usize {
        std::fs::read_dir(directory).unwrap().count()
    }

    /// A process killed while it writes leaves what is there while it writes.
    #[test]
    fn a_new_output_appears_only_when_it_is_whole() {
        let directory = scratch("whole");
        let output = directory.join("out");
        write_output(&output, false, |file| {
            file.write_all(b"half")?;
            assert!(!output.exists(), "a partial output can be seen");
            file.write_all(b" and half")
        })
        .unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"half and half");
        assert_eq!(entries(&directory), 1, "a temporary was left");
        // An output that has appeared meanwhile is not replaced.
        let late = directory.join("late");
        let error = write_output(&late, false, |file| {
            if !late.exists() {
                std::fs::write(&late, b"another's")?;
            }
            file.write_all(b"ours")
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&late).unwrap(), b"another's");
        assert_eq!(entries(&directory), 2);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn without_hard_links_a_new_output_is_written_directly() {
        let directory = scratch("nolink");
        let output = directory.join("out");
        let disk = Disk {
            link: |_, _| Err(io::Error::from(io::ErrorKind::Unsupported)),
            ..DISK
        };
        write_output_on(&output, false, |file| file.write_all(b"new"), &disk).unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"new");
        assert_eq!(entries(&directory), 1);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_failed_sync_is_reported_and_replaces_nothing() {
        let directory = scratch("sync");
        let output = directory.join("out");
        let disk = Disk {
            sync: |_| Err(io::Error::other("delayed write failed")),
            ..DISK
        };
        for force in [false, true] {
            let error =
                write_output_on(&output, force, |file| file.write_all(b"new"), &disk).unwrap_err();
            assert_eq!(error.to_string(), "delayed write failed");
            assert_eq!(entries(&directory), 0, "force {force}");
        }
        std::fs::write(&output, b"precious").unwrap();
        assert!(write_output_on(&output, true, |file| file.write_all(b"new"), &disk).is_err());
        assert_eq!(std::fs::read(&output).unwrap(), b"precious");
        assert_eq!(entries(&directory), 1);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn the_reservation_follows_the_file_length_up_to_the_cap() {
        assert_eq!(initial_capacity(0, 100), 1);
        assert_eq!(initial_capacity(40, 100), 41);
        assert_eq!(initial_capacity(100, 100), 101);
        // A file larger than the cap, or a length that does not fit, reserves no more than the cap needs.
        assert_eq!(initial_capacity(5_000, 100), 101);
        assert_eq!(initial_capacity(u64::MAX, 100), 101);
    }

    #[test]
    fn a_read_at_the_cap_does_not_grow_the_vector() {
        let data = vec![7u8; 1000];
        let bytes = read_capped(&data[..], 1000, 1000).unwrap().unwrap();
        assert_eq!(bytes, data);
        assert_eq!(bytes.capacity(), 1001, "the buffer grew while reading");
    }

    #[test]
    fn a_stale_temporary_does_not_make_force_fail() {
        let directory = std::env::temp_dir().join(format!("pcapkit-stale-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let output = directory.join("out");
        std::fs::write(&output, b"old").unwrap();
        let stale = directory.join(format!(".pcapkit-{}.0.tmp", std::process::id()));
        std::fs::write(&stale, b"leftover").unwrap();
        write_output(&output, true, |file| file.write_all(b"new")).unwrap();
        assert_eq!(std::fs::read(&output).unwrap(), b"new");
        assert_eq!(std::fs::read(&stale).unwrap(), b"leftover");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_failed_write_leaves_the_output_as_it_was() {
        let directory = std::env::temp_dir().join(format!("pcapkit-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let output = directory.join("out");
        let fail = |file: &mut std::fs::File| {
            file.write_all(b"half")?;
            Err(io::Error::other("disk full"))
        };
        assert!(write_output(&output, false, fail).is_err());
        assert!(!output.exists(), "a partial output was left");
        std::fs::write(&output, b"precious").unwrap();
        assert!(write_output(&output, true, fail).is_err());
        assert_eq!(std::fs::read(&output).unwrap(), b"precious");
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn input_above_the_cap_is_refused() {
        assert_eq!(
            read_capped(&b"abc"[..], 3, 3).unwrap().as_deref(),
            Some(&b"abc"[..])
        );
        assert_eq!(read_capped(&b"abcd"[..], 3, 4).unwrap(), None);
        // An endless source stops at the cap.
        assert_eq!(read_capped(std::io::repeat(0), 1000, 0).unwrap(), None);
    }
}
