//! A log file `bootroot-agent` rotates itself.
//!
//! A daemon whose standard output and error its supervisor holds open
//! (launchd does, for the daemon's whole lifetime) cannot have its log
//! rotated from outside: the renamed file keeps being written to. So
//! with `--log-file` the agent writes its own file and rotates it by
//! size, keeping a fixed number of old files beside it.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use anyhow::Context as _;
use tracing_subscriber::fmt::MakeWriter;

/// The size past which the file is rotated before the next event:
/// 10 MiB.
const MAX_BYTES: u64 = 10 * 1024 * 1024;
/// How many rotated files, `<path>.1` to `<path>.<n>`, are kept.
const KEPT_ROTATIONS: u32 = 5;
/// The mode of a log file the agent creates.
const CREATED_MODE: u32 = 0o640;
/// How many times opening retries when the file appears or disappears
/// between the exclusive create and the plain open.
const OPEN_ATTEMPTS: usize = 3;

/// Renames its first argument to its second; `fs::rename` outside tests.
type Rename = Box<dyn FnMut(&Path, &Path) -> io::Result<()> + Send>;
/// Where a rotation failure is reported; standard error outside tests.
type Diagnostics = Box<dyn io::Write + Send>;

/// A log file opened for append and rotated by size, writing each
/// event whole.
pub(super) struct RotatingFile {
    path: PathBuf,
    max_bytes: u64,
    state: Mutex<State>,
}

struct State {
    /// The file events are written to. After a failed rotation this may
    /// be a file that has already been renamed away from `path`.
    file: File,
    /// The step a failed rotation stopped at, where the next attempt
    /// resumes; `None` when no rotation is under way.
    pending: Option<Step>,
    /// Whether the current run of failed rotations has been reported.
    failure_reported: bool,
    rename: Rename,
    diagnostics: Diagnostics,
}

impl RotatingFile {
    /// Opens `path` for append, creating it with mode `0640` when it does
    /// not exist and leaving an existing file's mode and owner alone.
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        Self::open_with(
            path,
            MAX_BYTES,
            Box::new(|from, to| fs::rename(from, to)),
            Box::new(io::stderr()),
        )
    }

    fn open_with(
        path: &Path,
        max_bytes: u64,
        rename: Rename,
        diagnostics: Diagnostics,
    ) -> io::Result<Self> {
        let file = open_log_file(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            max_bytes,
            state: Mutex::new(State {
                file,
                pending: None,
                failure_reported: false,
                rename,
                diagnostics,
            }),
        })
    }

    /// Writes one complete event, rotating first when the open file is
    /// already past the limit, so that no event is split across files.
    fn write_event(&self, event: &[u8]) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state
            .file
            .metadata()
            .is_ok_and(|metadata| metadata.len() > self.max_bytes)
        {
            self.rotate(&mut state);
        }
        // A log line that cannot be written has nowhere else to be
        // reported: standard error is what the supervisor keeps for
        // output from before logging was set up.
        let _ = state.file.write_all(event);
    }

    /// Rotates the files, or reports why it could not and keeps the open
    /// file; the next event past the limit tries again.
    fn rotate(&self, state: &mut State) {
        match self.shift(state) {
            Ok(file) => {
                state.file = file;
                state.pending = None;
                state.failure_reported = false;
            }
            Err(err) => {
                if !state.failure_reported {
                    state.failure_reported = true;
                    // Nothing else is left to report a failed report to.
                    let _ = writeln!(
                        state.diagnostics,
                        "bootroot-agent: cannot rotate log file {}: {err:#}; \
                         still logging to the open file",
                        self.path.display()
                    );
                }
            }
        }
    }

    /// Deletes `<path>.5`, moves each `<path>.<n>` up by one and `<path>`
    /// to `<path>.1`, and opens a new `<path>`. A file that does not exist
    /// is skipped; the first step that fails stops the rotation, and the
    /// next attempt resumes at that step rather than starting over.
    ///
    /// Starting over would repeat the steps that already succeeded: each
    /// retry would delete another rotated file, and once `<path>` had been
    /// moved to `<path>.1` without a new `<path>` opening, the file still
    /// being written to would be shifted up and finally deleted, leaving
    /// every later event in a file nobody can read.
    fn shift(&self, state: &mut State) -> anyhow::Result<File> {
        let mut step = state.pending.take().unwrap_or(Step::DeleteOldest);
        loop {
            let done = match step {
                Step::DeleteOldest => {
                    let oldest = self.rotated(KEPT_ROTATIONS);
                    match fs::remove_file(&oldest) {
                        Ok(()) => Ok(()),
                        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                        Err(err) => {
                            Err(err).with_context(|| format!("deleting {}", oldest.display()))
                        }
                    }
                }
                Step::ShiftRotated(n) => {
                    rename_if_present(&mut state.rename, &self.rotated(n), &self.rotated(n + 1))
                }
                Step::MoveLive => {
                    rename_if_present(&mut state.rename, &self.path, &self.rotated(1))
                }
                Step::OpenNew => {
                    return open_log_file(&self.path)
                        .with_context(|| format!("opening {}", self.path.display()))
                        .inspect_err(|_| state.pending = Some(Step::OpenNew));
                }
            };
            if let Err(err) = done {
                state.pending = Some(step);
                return Err(err);
            }
            step = step.next();
        }
    }

    /// Returns `<path>.<n>`.
    fn rotated(&self, n: u32) -> PathBuf {
        let mut name = OsString::from(self.path.as_os_str());
        name.push(format!(".{n}"));
        PathBuf::from(name)
    }
}

/// One step of a rotation, in the order they run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// Deletes `<path>.5`.
    DeleteOldest,
    /// Renames `<path>.<n>` to `<path>.<n + 1>`, for `n` from 4 down to 1.
    ShiftRotated(u32),
    /// Renames `<path>` to `<path>.1`.
    MoveLive,
    /// Opens a new `<path>`.
    OpenNew,
}

impl Step {
    /// Returns the step after this one; [`Step::OpenNew`] is the last.
    fn next(self) -> Self {
        match self {
            Self::DeleteOldest => Self::ShiftRotated(KEPT_ROTATIONS - 1),
            Self::ShiftRotated(n) if n > 1 => Self::ShiftRotated(n - 1),
            Self::ShiftRotated(_) => Self::MoveLive,
            Self::MoveLive | Self::OpenNew => Self::OpenNew,
        }
    }
}

/// Renames `from` to `to`, doing nothing when `from` does not exist.
fn rename_if_present(rename: &mut Rename, from: &Path, to: &Path) -> anyhow::Result<()> {
    match rename(from, to) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => {
            Err(err).with_context(|| format!("renaming {} to {}", from.display(), to.display()))
        }
    }
}

/// Opens `path` for append. A file this call creates gets mode `0640`
/// whatever the umask; an existing one is opened as it is.
fn open_log_file(path: &Path) -> io::Result<File> {
    let mut last_err = None;
    for _ in 0..OPEN_ATTEMPTS {
        match OpenOptions::new()
            .append(true)
            .create_new(true)
            .mode(CREATED_MODE)
            .open(path)
        {
            Ok(file) => {
                // `open` applies the umask to the mode it is given.
                file.set_permissions(Permissions::from_mode(CREATED_MODE))?;
                return Ok(file);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
        match OpenOptions::new().append(true).open(path) {
            Ok(file) => return Ok(file),
            // Removed since the create found it, or a dangling symlink.
            Err(err) if err.kind() == io::ErrorKind::NotFound => last_err = Some(err),
            Err(err) => return Err(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::from(io::ErrorKind::NotFound)))
}

impl<'a> MakeWriter<'a> for RotatingFile {
    type Writer = FileEvent<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        FileEvent {
            target: self,
            event: Vec::new(),
        }
    }
}

/// One event, buffered whole and written to the file when dropped.
///
/// The `fmt` layer makes one writer per event and drops it once the
/// event is written, so the drop is where the event is complete.
pub(super) struct FileEvent<'a> {
    target: &'a RotatingFile,
    event: Vec<u8>,
}

impl io::Write for FileEvent<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.event.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for FileEvent<'_> {
    fn drop(&mut self) {
        if !self.event.is_empty() {
            self.target.write_event(&self.event);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    /// A limit small enough to cross with a few short events.
    const SMALL_LIMIT: u64 = 16;

    /// A diagnostics sink the test can read back.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Captured {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    impl io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn real_rename() -> Rename {
        Box::new(|from, to| fs::rename(from, to))
    }

    fn open_small(path: &Path) -> (RotatingFile, Captured) {
        let captured = Captured::default();
        let file =
            RotatingFile::open_with(path, SMALL_LIMIT, real_rename(), Box::new(captured.clone()))
                .unwrap();
        (file, captured)
    }

    /// Writes `event` through the `MakeWriter` path the `fmt` layer
    /// takes, in two pieces.
    fn emit(file: &RotatingFile, event: &str) {
        let (head, tail) = event.split_at(event.len() / 2);
        let mut writer = file.make_writer();
        writer.write_all(head.as_bytes()).unwrap();
        writer.write_all(tail.as_bytes()).unwrap();
    }

    fn read(path: &Path) -> String {
        fs::read_to_string(path).unwrap()
    }

    fn rotated(path: &Path, n: u32) -> PathBuf {
        let mut name = OsString::from(path.as_os_str());
        name.push(format!(".{n}"));
        PathBuf::from(name)
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort_unstable();
        names
    }

    #[test]
    fn the_limit_is_ten_mebibytes() {
        assert_eq!(MAX_BYTES, 10_485_760);
    }

    #[test]
    fn a_created_file_gets_0640_and_is_appended_to_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.log");
        {
            let file = RotatingFile::open(&path).unwrap();
            emit(&file, "first\n");
        }
        assert_eq!(mode(&path), 0o640);
        {
            let file = RotatingFile::open(&path).unwrap();
            emit(&file, "second\n");
        }
        assert_eq!(read(&path), "first\nsecond\n");
        assert_eq!(mode(&path), 0o640);
    }

    #[test]
    fn an_existing_file_keeps_its_mode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.log");
        fs::write(&path, "earlier\n").unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        let file = RotatingFile::open(&path).unwrap();
        emit(&file, "later\n");
        assert_eq!(mode(&path), 0o600);
        assert_eq!(read(&path), "earlier\nlater\n");
    }

    #[test]
    fn an_unopenable_path_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing").join("agent.log");
        let err = RotatingFile::open(&path).err().expect("missing parent");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn rotation_waits_until_the_file_exceeds_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.log");
        let (file, _) = open_small(&path);
        // Exactly at the limit: not past it, so no rotation yet.
        emit(&file, "0123456789abcdef");
        emit(&file, "x\n");
        assert!(!rotated(&path, 1).exists());
        assert_eq!(read(&path), "0123456789abcdefx\n");
        // Now past it: the next event goes to a new file.
        emit(&file, "next\n");
        assert_eq!(read(&rotated(&path, 1)), "0123456789abcdefx\n");
        assert_eq!(read(&path), "next\n");
        assert_eq!(mode(&path), 0o640);
    }

    #[test]
    fn the_real_limit_rotates_only_past_ten_mebibytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.log");
        File::create(&path).unwrap().set_len(MAX_BYTES).unwrap();
        let file = RotatingFile::open(&path).unwrap();
        emit(&file, "crosses\n");
        assert!(!rotated(&path, 1).exists());
        emit(&file, "after\n");
        assert_eq!(read(&path), "after\n");
        assert_eq!(
            fs::metadata(rotated(&path, 1)).unwrap().len(),
            MAX_BYTES + 8
        );
    }

    #[test]
    fn an_oversized_file_is_rotated_before_the_first_event() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.log");
        fs::write(&path, "an old file already past the limit\n").unwrap();
        let (file, _) = open_small(&path);
        emit(&file, "first\n");
        assert_eq!(
            read(&rotated(&path, 1)),
            "an old file already past the limit\n"
        );
        assert_eq!(read(&path), "first\n");
    }

    #[test]
    fn rotation_shifts_each_file_up_and_deletes_the_sixth() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.log");
        for n in 1..=5 {
            fs::write(rotated(&path, n), format!("was {n}\n")).unwrap();
        }
        fs::write(&path, "the live file, past the limit\n").unwrap();
        let (file, _) = open_small(&path);
        emit(&file, "new\n");
        assert_eq!(read(&path), "new\n");
        assert_eq!(read(&rotated(&path, 1)), "the live file, past the limit\n");
        for n in 2..=5 {
            assert_eq!(read(&rotated(&path, n)), format!("was {}\n", n - 1));
        }
        assert!(!rotated(&path, 6).exists());
        assert_eq!(
            entries(dir.path()),
            [
                "agent.log",
                "agent.log.1",
                "agent.log.2",
                "agent.log.3",
                "agent.log.4",
                "agent.log.5"
            ]
        );
    }

    #[test]
    fn many_rotations_keep_exactly_six_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.log");
        let (file, captured) = open_small(&path);
        for n in 0..20 {
            emit(&file, &format!("event number {n:02} past the limit\n"));
        }
        assert_eq!(entries(dir.path()).len(), 6, "{:?}", entries(dir.path()));
        assert_eq!(read(&path), "event number 19 past the limit\n");
        for n in 1..=5 {
            assert_eq!(
                read(&rotated(&path, n)),
                format!("event number {:02} past the limit\n", 19 - n)
            );
            assert_eq!(mode(&rotated(&path, n)), 0o640);
        }
        assert!(captured.text().is_empty(), "{}", captured.text());
    }

    #[test]
    fn missing_intermediate_files_are_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.log");
        fs::write(rotated(&path, 2), "was 2\n").unwrap();
        fs::write(&path, "the live file, past the limit\n").unwrap();
        let (file, captured) = open_small(&path);
        emit(&file, "new\n");
        assert_eq!(read(&path), "new\n");
        assert_eq!(read(&rotated(&path, 1)), "the live file, past the limit\n");
        assert!(!rotated(&path, 2).exists());
        assert_eq!(read(&rotated(&path, 3)), "was 2\n");
        assert!(captured.text().is_empty(), "{}", captured.text());
    }

    #[test]
    fn an_event_is_never_split_across_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.log");
        let (file, _) = open_small(&path);
        let long = "an event much longer than the whole limit, in one piece\n";
        emit(&file, long);
        emit(&file, long);
        assert_eq!(read(&rotated(&path, 1)), long);
        assert_eq!(read(&path), long);
    }

    #[test]
    fn a_failed_rename_keeps_logging_reports_once_and_retries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.log");
        fs::write(&path, "the live file, past the limit\n").unwrap();
        // Moving the live file to `<path>.1` fails twice, then works.
        let rename: Rename = {
            let live = path.clone();
            let mut failures_left = 2_u32;
            Box::new(move |from, to| {
                if from == live && failures_left > 0 {
                    failures_left -= 1;
                    return Err(io::Error::from(io::ErrorKind::PermissionDenied));
                }
                fs::rename(from, to)
            })
        };
        let captured = Captured::default();
        let file = RotatingFile::open_with(&path, SMALL_LIMIT, rename, Box::new(captured.clone()))
            .unwrap();

        emit(&file, "one\n");
        emit(&file, "two\n");
        assert_eq!(
            read(&path),
            "the live file, past the limit\none\ntwo\n",
            "both events reach the file that is still open"
        );
        assert!(!rotated(&path, 1).exists());
        let report = captured.text();
        assert_eq!(report.lines().count(), 1, "reported once: {report}");
        assert!(report.contains("cannot rotate log file"), "{report}");
        assert!(report.contains("renaming"), "{report}");
        assert!(report.contains(&path.display().to_string()), "{report}");

        // The next event past the limit retries, and now succeeds.
        emit(&file, "three\n");
        assert_eq!(
            read(&rotated(&path, 1)),
            "the live file, past the limit\none\ntwo\n"
        );
        assert_eq!(read(&path), "three\n");
        assert_eq!(captured.text().lines().count(), 1);
    }

    /// Writes `was <n>` to each of `<path>.1` to `<path>.5`.
    fn seed_rotated(path: &Path) {
        for n in 1..=5 {
            fs::write(rotated(path, n), format!("was {n}\n")).unwrap();
        }
    }

    #[test]
    fn a_failed_open_keeps_the_moved_file_and_only_retries_the_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.log");
        seed_rotated(&path);
        fs::write(&path, "the live file, past the limit\n").unwrap();
        // The first time the live file is moved to `<path>.1`, a
        // directory takes its name, so opening a new `<path>` fails until
        // the directory is removed.
        let rename: Rename = {
            let live = path.clone();
            let mut block_once = true;
            Box::new(move |from, to| {
                fs::rename(from, to)?;
                if from == live && block_once {
                    block_once = false;
                    fs::create_dir(&live)?;
                }
                Ok(())
            })
        };
        let captured = Captured::default();
        let file = RotatingFile::open_with(&path, SMALL_LIMIT, rename, Box::new(captured.clone()))
            .unwrap();

        for event in ["one\n", "two\n", "three\n"] {
            emit(&file, event);
        }
        assert_eq!(
            read(&rotated(&path, 1)),
            "the live file, past the limit\none\ntwo\nthree\n",
            "the open file keeps its name and every event"
        );
        for n in 2..=5 {
            assert_eq!(read(&rotated(&path, n)), format!("was {}\n", n - 1));
        }
        assert!(!rotated(&path, 6).exists());
        let report = captured.text();
        assert_eq!(report.lines().count(), 1, "reported once: {report}");
        assert!(report.contains("opening"), "{report}");

        // Once the name is free, the next event opens the new file and
        // nothing is shifted again.
        fs::remove_dir(&path).unwrap();
        emit(&file, "four\n");
        assert_eq!(read(&path), "four\n");
        assert_eq!(mode(&path), 0o640);
        assert_eq!(
            read(&rotated(&path, 1)),
            "the live file, past the limit\none\ntwo\nthree\n"
        );
        for n in 2..=5 {
            assert_eq!(read(&rotated(&path, n)), format!("was {}\n", n - 1));
        }
        assert_eq!(captured.text().lines().count(), 1);

        // Rotation then runs from the start again.
        emit(&file, "five, past the limit\n");
        emit(&file, "six\n");
        assert_eq!(read(&path), "six\n");
        assert_eq!(read(&rotated(&path, 1)), "four\nfive, past the limit\n");
        assert_eq!(
            read(&rotated(&path, 2)),
            "the live file, past the limit\none\ntwo\nthree\n"
        );
        for n in 3..=5 {
            assert_eq!(read(&rotated(&path, n)), format!("was {}\n", n - 2));
        }
    }

    #[test]
    fn a_failed_shift_resumes_without_deleting_another_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.log");
        seed_rotated(&path);
        fs::write(&path, "the live file, past the limit\n").unwrap();
        // Moving `<path>.2` to `<path>.3` fails twice, then works.
        let rename: Rename = {
            let second = rotated(&path, 2);
            let mut failures_left = 2_u32;
            Box::new(move |from, to| {
                if from == second && failures_left > 0 {
                    failures_left -= 1;
                    return Err(io::Error::from(io::ErrorKind::PermissionDenied));
                }
                fs::rename(from, to)
            })
        };
        let captured = Captured::default();
        let file = RotatingFile::open_with(&path, SMALL_LIMIT, rename, Box::new(captured.clone()))
            .unwrap();

        emit(&file, "one\n");
        emit(&file, "two\n");
        assert_eq!(read(&path), "the live file, past the limit\none\ntwo\n");
        emit(&file, "three\n");
        assert_eq!(read(&path), "three\n");
        assert_eq!(
            read(&rotated(&path, 1)),
            "the live file, past the limit\none\ntwo\n"
        );
        // Only what was `<path>.5` is gone: the retries deleted nothing.
        for n in 2..=5 {
            assert_eq!(read(&rotated(&path, n)), format!("was {}\n", n - 1));
        }
        assert_eq!(entries(dir.path()).len(), 6, "{:?}", entries(dir.path()));
        assert_eq!(captured.text().lines().count(), 1, "{}", captured.text());
    }

    #[test]
    fn an_undeletable_sixth_file_keeps_logging_to_the_open_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.log");
        // A non-empty directory where `<path>.5` would be: removing it
        // as a file fails for any user, root included.
        let blocker = rotated(&path, 5);
        fs::create_dir(&blocker).unwrap();
        fs::write(blocker.join("keep"), "").unwrap();
        fs::write(&path, "the live file, past the limit\n").unwrap();
        let (file, captured) = open_small(&path);

        emit(&file, "one\n");
        emit(&file, "two\n");
        assert_eq!(read(&path), "the live file, past the limit\none\ntwo\n");
        let report = captured.text();
        assert_eq!(report.lines().count(), 1, "reported once: {report}");
        assert!(report.contains("deleting"), "{report}");
    }
}
