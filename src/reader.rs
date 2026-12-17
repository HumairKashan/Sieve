//! Line sources: a file, stdin, or a file followed like `tail -f`.
//!
//! Lines are decoded lossily: auth logs can contain attacker-chosen bytes
//! (e.g. usernames), and one invalid UTF-8 byte must not stop monitoring.

use anyhow::{Context, Result};
use std::fs::{File, Metadata};
use std::io::{self, BufRead, BufReader};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

pub type LineIter = Box<dyn Iterator<Item = Result<String>>>;

const POLL_INTERVAL: Duration = Duration::from_millis(250);

pub enum Source {
    Stdin,
    File(PathBuf),
    Follow(PathBuf),
}

pub fn open(source: Source) -> Result<LineIter> {
    Ok(match source {
        Source::Stdin => Box::new(Lines::new(BufReader::new(io::stdin()))),
        Source::File(path) => {
            let f = File::open(&path).with_context(|| format!("cannot open {}", path.display()))?;
            Box::new(Lines::new(BufReader::new(f)))
        }
        Source::Follow(path) => Box::new(FollowReader::new(path)?),
    })
}

/// Strip the line terminator and decode, replacing invalid UTF-8.
fn decode(mut buf: Vec<u8>) -> String {
    if buf.last() == Some(&b'\n') {
        buf.pop();
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
    }
    match String::from_utf8(buf) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

/// Like `BufRead::lines`, but tolerant of invalid UTF-8.
pub struct Lines<R> {
    reader: R,
}

impl<R: BufRead> Lines<R> {
    pub fn new(reader: R) -> Self {
        Self { reader }
    }
}

impl<R: BufRead> Iterator for Lines<R> {
    type Item = Result<String>;

    fn next(&mut self) -> Option<Self::Item> {
        let mut buf = Vec::new();
        match self.reader.read_until(b'\n', &mut buf) {
            Ok(0) => None,
            Ok(_) => Some(Ok(decode(buf))),
            Err(e) => Some(Err(e.into())),
        }
    }
}

/// Reads a file from the start, then keeps waiting for new lines.
///
/// Handles truncation (`copytruncate`) and rotation (file replaced) by
/// reopening from the beginning. A partial last line is held until its
/// newline arrives.
struct FollowReader {
    path: PathBuf,
    reader: BufReader<File>,
    id: FileId,
    pos: u64,
    pending: Vec<u8>,
}

impl FollowReader {
    fn new(path: PathBuf) -> Result<Self> {
        let f = File::open(&path).with_context(|| format!("cannot open {}", path.display()))?;
        let id = FileId::of(&f.metadata()?);
        Ok(Self {
            path,
            reader: BufReader::new(f),
            id,
            pos: 0,
            pending: Vec::new(),
        })
    }

    /// Reopen if the file at `path` is no longer the one we're reading,
    /// or has shrunk below what we've read.
    fn check_rotation(&mut self) {
        let Ok(meta) = std::fs::metadata(&self.path) else {
            return; // Mid-rotation: the new file isn't there yet.
        };
        let replaced = FileId::of(&meta) != self.id;
        if replaced || meta.len() < self.pos {
            // On failure, keep the old handle and try again on the next poll.
            let _ = self.reopen();
        }
    }

    fn reopen(&mut self) -> io::Result<()> {
        let f = File::open(&self.path)?;
        self.id = FileId::of(&f.metadata()?);
        self.reader = BufReader::new(f);
        self.pos = 0;
        self.pending.clear();
        Ok(())
    }
}

impl Iterator for FollowReader {
    type Item = Result<String>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.reader.read_until(b'\n', &mut self.pending) {
                Ok(0) => {
                    thread::sleep(POLL_INTERVAL);
                    self.check_rotation();
                }
                Ok(n) => {
                    self.pos += n as u64;
                    if self.pending.last() == Some(&b'\n') {
                        return Some(Ok(decode(std::mem::take(&mut self.pending))));
                    }
                    // Partial line: wait for the rest.
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Some(Err(e.into())),
            }
        }
    }
}

/// Identity of an open file, to notice when the path points at a new one.
#[derive(PartialEq, Eq, Clone, Copy)]
struct FileId(u64, u64);

impl FileId {
    #[cfg(unix)]
    fn of(m: &Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        FileId(m.dev(), m.ino())
    }

    /// Without inode numbers on stable std, fall back to creation time.
    #[cfg(not(unix))]
    fn of(m: &Metadata) -> Self {
        let created = m
            .created()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos() as u64);
        FileId(created, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_utf8_does_not_stop_reading() {
        let data: &[u8] = b"first\nbad \xff\xfe user\r\nlast";
        let lines: Vec<String> = Lines::new(data).map(Result::unwrap).collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "first");
        assert!(lines[1].starts_with("bad ") && lines[1].ends_with(" user"));
        assert_eq!(lines[2], "last");
    }
}
