//! Whether two names lead to one file, and whether a name is one that must not be probed or replaced.

use std::fs::File;
use std::io;
use std::path::Path;

/// Whether `path` names a Windows pipe. Asking the file system anything about one connects to it, and that uses up
/// the connection the data was to go over.
pub fn is_pipe(path: &Path) -> bool {
    if !cfg!(windows) {
        return false;
    }
    let name = path.to_string_lossy().replace('/', "\\");
    name.strip_prefix(r"\\")
        .and_then(|rest| rest.split('\\').nth(1))
        .is_some_and(|share| share.eq_ignore_ascii_case("pipe"))
}

/// Whether replacing `output` would replace `input`, where comparing their canonical paths does not tell: a bind
/// mount. Two hard links are not one file here, because replacing one of them leaves the other as it was.
#[cfg(unix)]
pub fn replaces_input(input: &Path, output: &Path, _force: bool) -> io::Result<bool> {
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    let id = |path: &Path| fs::metadata(path).map(|m| (m.dev(), m.ino()));
    let (Ok(a), Ok(b)) = (fs::metadata(input), fs::metadata(output)) else {
        return Ok(false);
    };
    if !a.is_file() || (a.dev(), a.ino()) != (b.dev(), b.ino()) {
        return Ok(false);
    }
    // A file with one name can only have been reached twice by that name.
    if a.nlink() <= 1 {
        return Ok(true);
    }
    // Of several names, the same one is the same name in the same directory.
    let (input, output) = (fs::canonicalize(input)?, fs::canonicalize(output)?);
    Ok(input.file_name() == output.file_name()
        && match (input.parent(), output.parent()) {
            (Some(a), Some(b)) => id(a)? == id(b)?,
            _ => false,
        })
}

/// Whether replacing `output` would replace `input`, where comparing their canonical paths does not tell: a share
/// such as `\\localhost\C$\...` for a local file. `std` gives no file identity here, but Windows does not let a file
/// be opened for deletion, by any of its names on any path, while a handle that does not share deletion is open on
/// it. Another hard link is not affected. Only an existing output that `force` would replace is asked about.
#[cfg(windows)]
pub fn replaces_input(input: &Path, output: &Path, force: bool) -> io::Result<bool> {
    use std::fs::{self, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;

    const DELETE: u32 = 0x0001_0000;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_WRITE: u32 = 2;
    const ERROR_SHARING_VIOLATION: i32 = 32;

    let is_file = |path: &Path| fs::metadata(path).is_ok_and(|m| m.is_file());
    if !force || !is_file(output) || !is_file(input) {
        return Ok(false);
    }
    let open_to_delete = || OpenOptions::new().access_mode(DELETE).open(output);
    // The rename over the output needs this much. Failing already, it says nothing about the input.
    drop(open_to_delete()?);
    // Writing is shared, so that a capture another process is still writing can be converted.
    let _held = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(input)
        .map_err(|error| {
            if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
                io::Error::other(
                    "cannot tell whether this is the input, which another program holds open to rename or delete; \
                     write to a new file instead",
                )
            } else {
                error
            }
        })?;
    match open_to_delete() {
        Ok(_) => Ok(false),
        Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => Ok(true),
        Err(error) => Err(error),
    }
}

#[cfg(not(any(unix, windows)))]
pub fn replaces_input(_input: &Path, _output: &Path, _force: bool) -> io::Result<bool> {
    Ok(false)
}

/// An output that is what standard output or standard error already leads to, as with `/dev/stdout`. It is written
/// through that handle: renaming a new file over a redirection target would drop what was appended to before.
pub struct StandardStream {
    pub file: File,
    /// Whether standard output, or standard error, leads to the output, so that nothing else may be printed there.
    pub is_stdout: bool,
    pub is_stderr: bool,
}

/// The standard stream `output` leads to, if it does. A character device such as a terminal or `/dev/null` is
/// written like any other.
#[cfg(unix)]
pub fn standard_stream(output: &Path) -> Option<StandardStream> {
    use std::os::fd::{AsFd, BorrowedFd};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let target = std::fs::metadata(output).ok()?;
    if target.file_type().is_char_device() {
        return None;
    }
    let leads_there = |fd: BorrowedFd<'_>| {
        let file = File::from(fd.try_clone_to_owned().ok()?);
        let found = file.metadata().ok()?;
        ((found.dev(), found.ino()) == (target.dev(), target.ino())).then_some(file)
    };
    let stdout = leads_there(io::stdout().as_fd());
    let stderr = leads_there(io::stderr().as_fd());
    let (is_stdout, is_stderr) = (stdout.is_some(), stderr.is_some());
    Some(StandardStream {
        file: stdout.or(stderr)?,
        is_stdout,
        is_stderr,
    })
}

#[cfg(not(unix))]
pub fn standard_stream(_output: &Path) -> Option<StandardStream> {
    None
}

impl StandardStream {
    /// Whether writing to the stream would write into the file at `input`, by any of its names.
    #[cfg_attr(not(unix), allow(clippy::unused_self))]
    pub fn writes_into(&self, input: &Path) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            matches!((self.file.metadata(), std::fs::metadata(input)),
                (Ok(a), Ok(b)) if a.is_file() && (a.dev(), a.ino()) == (b.dev(), b.ino()))
        }
        #[cfg(not(unix))]
        {
            let _ = input;
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::{is_pipe, replaces_input};

    #[test]
    fn pipe_names_are_known_without_asking() {
        for name in [
            r"\\.\pipe\a",
            r"\\?\PIPE\a",
            r"\\server\pipe\a",
            "//./pipe/a",
        ] {
            assert_eq!(is_pipe(Path::new(name)), cfg!(windows), "{name}");
        }
        for name in [r"\\server\share\pipe\a", r"pipe\a", r"C:\pipe\a", "/pipe/a"] {
            assert!(!is_pipe(Path::new(name)), "{name}");
        }
    }

    /// Asked directly, without the comparison of canonical paths in front of it.
    #[test]
    #[cfg(any(unix, windows))]
    fn a_file_is_itself_and_a_hard_link_or_a_copy_is_not() {
        let directory =
            std::env::temp_dir().join(format!("pcapkit-identity-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let [file, link, copy] = ["file", "link", "copy"].map(|name| directory.join(name));
        fs::write(&file, b"octets").unwrap();
        fs::write(&copy, b"octets").unwrap();
        assert!(replaces_input(&file, &file, true).unwrap());
        assert!(!replaces_input(&file, &copy, true).unwrap());
        fs::hard_link(&file, &link).unwrap();
        assert!(!replaces_input(&file, &link, true).unwrap());
        assert!(replaces_input(&file, &file, true).unwrap());
        fs::remove_dir_all(&directory).unwrap();
    }
}
