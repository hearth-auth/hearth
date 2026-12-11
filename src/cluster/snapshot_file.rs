use std::fmt;
use std::future::Future;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncRead, AsyncSeek, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;
use tracing::warn;

use crate::cluster::snapshot_stream::{self, Summary};
use crate::storage::{Fs, SealedFiles, SealedReader, SealedWriter, SEALED_CHUNK_LEN};

pub(crate) const MAX_IO: usize = 4 * 1024 * 1024;

enum Mode {
    Write(SealedWriter),
    Read(SealedReader),
    Verified(Summary),
    Reset,
    Closed,
}

struct Inner {
    mode: Mode,
    files: SealedFiles,
    path: PathBuf,
    just_reset: bool,
    buf: Vec<u8>,
    buf_pos: usize,
}

enum State {
    Idle(Option<Box<Inner>>),
    Busy(JoinHandle<(Box<Inner>, io::Result<()>)>),
}

pub struct SnapshotFile {
    files: SealedFiles,
    path: PathBuf,
    state: State,
    seek: Option<SeekFrom>,
    reading: bool,
    discard_on_drop: bool,
}

impl Drop for SnapshotFile {
    fn drop(&mut self) {
        if self.discard_on_drop {
            remove_file_off_runtime(self.files.fs(), self.path.clone());
        }
    }
}

pub(crate) fn remove_file_off_runtime(fs: &Arc<dyn Fs>, path: PathBuf) {
    let remove = {
        let fs = Arc::clone(fs);
        move || match fs.remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => warn!(path = %path.display(), error = %e, "could not remove a snapshot file"),
        }
    };
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => drop(runtime.spawn_blocking(remove)),
        Err(_) => remove(),
    }
}

impl fmt::Debug for SnapshotFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SnapshotFile")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl SnapshotFile {
    pub(crate) fn create(files: &SealedFiles, path: &Path) -> io::Result<Self> {
        let writer = files.create(path).map_err(io::Error::other)?;
        let mut file = Self::new(files, path, Mode::Write(writer));
        file.discard_on_drop = true;
        Ok(file)
    }

    pub(crate) fn open(files: &SealedFiles, path: &Path) -> io::Result<Self> {
        let reader = files.open(path).map_err(io::Error::other)?;
        Ok(Self::new(files, path, Mode::Read(reader)))
    }

    fn new(files: &SealedFiles, path: &Path, mode: Mode) -> Self {
        Self {
            files: files.clone(),
            path: path.to_path_buf(),
            state: State::Idle(Some(Box::new(Inner {
                mode,
                files: files.clone(),
                path: path.to_path_buf(),
                just_reset: false,
                buf: Vec::new(),
                buf_pos: 0,
            }))),
            seek: None,
            reading: false,
            discard_on_drop: false,
        }
    }

    pub(crate) fn take_received(mut self) -> io::Result<(PathBuf, Summary)> {
        let State::Idle(Some(inner)) = &mut self.state else {
            return Err(not_received());
        };
        let Mode::Verified(summary) = std::mem::replace(&mut inner.mode, Mode::Closed) else {
            return Err(not_received());
        };
        self.discard_on_drop = false;
        Ok((self.path.clone(), summary))
    }

    #[cfg(test)]
    pub(crate) fn verified(&self) -> Option<&Summary> {
        match &self.state {
            State::Idle(Some(inner)) => match &inner.mode {
                Mode::Verified(summary) => Some(summary),
                _ => None,
            },
            _ => None,
        }
    }
}

fn poll_idle(state: &mut State, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    if let State::Busy(handle) = state {
        let (inner, result) = ready!(Pin::new(handle).poll(cx)).map_err(io::Error::other)?;
        *state = State::Idle(Some(inner));
        return Poll::Ready(result);
    }
    Poll::Ready(Ok(()))
}

fn not_received() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "snapshot file is not a received snapshot checked at shutdown",
    )
}

fn busy() -> io::Error {
    io::Error::other("snapshot file is busy")
}

fn idle(state: &mut State) -> io::Result<&mut Inner> {
    match state {
        State::Idle(Some(inner)) => Ok(inner),
        _ => Err(busy()),
    }
}

fn spawn<F>(state: &mut State, op: F) -> io::Result<()>
where
    F: FnOnce(&mut Inner) -> io::Result<()> + Send + 'static,
{
    let State::Idle(slot) = state else {
        return Err(busy());
    };
    let mut inner = slot.take().ok_or_else(busy)?;
    *state = State::Busy(tokio::task::spawn_blocking(move || {
        let result = op(&mut inner);
        (inner, result)
    }));
    Ok(())
}

fn reset(inner: &mut Inner) {
    inner.mode = Mode::Reset;
    inner.buf.clear();
    match inner.files.fs().remove_file(&inner.path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => warn!(
            path = %inner.path.display(),
            error = %e,
            "could not remove a failed snapshot transfer"
        ),
    }
}

fn restart(inner: &mut Inner) -> io::Result<()> {
    let writer = inner.files.create(&inner.path).map_err(io::Error::other)?;
    inner.mode = Mode::Write(writer);
    Ok(())
}

fn send_again() -> io::Error {
    io::Error::other("an earlier snapshot write failed; the transfer restarts at offset 0")
}

fn wrong_mode(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, what)
}

fn read_ahead(inner: &mut Inner, want: usize) -> io::Result<()> {
    inner.buf.clear();
    inner.buf.resize(want, 0);
    inner.buf_pos = 0;
    let Mode::Read(reader) = &mut inner.mode else {
        return Err(wrong_mode("snapshot file is not open for reading"));
    };
    let mut filled = 0;
    while filled < want {
        match reader.read(&mut inner.buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                inner.buf.clear();
                return Err(e);
            }
        }
    }
    inner.buf.truncate(filled);
    Ok(())
}

fn finish_and_verify(inner: &mut Inner, files: &SealedFiles) -> io::Result<()> {
    let Mode::Write(writer) = std::mem::replace(&mut inner.mode, Mode::Closed) else {
        return Err(wrong_mode("snapshot file is not open for writing"));
    };
    let path = writer.finish()?;
    let reader = files.open(&path).map_err(io::Error::other)?;
    let summary = snapshot_stream::verify(io::BufReader::with_capacity(SEALED_CHUNK_LEN, reader))?;
    inner.mode = Mode::Verified(summary);
    Ok(())
}

impl AsyncRead for SnapshotFile {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = ready!(poll_idle(&mut this.state, cx));
        let reading = std::mem::take(&mut this.reading);
        result?;
        let inner = idle(&mut this.state)?;
        if inner.buf_pos < inner.buf.len() {
            let take = out.remaining().min(inner.buf.len() - inner.buf_pos);
            out.put_slice(&inner.buf[inner.buf_pos..inner.buf_pos + take]);
            inner.buf_pos += take;
            return Poll::Ready(Ok(()));
        }
        if reading || out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !matches!(inner.mode, Mode::Read(_)) {
            return Poll::Ready(Err(wrong_mode("snapshot file is not open for reading")));
        }
        let want = out.remaining().min(MAX_IO);
        spawn(&mut this.state, move |inner| read_ahead(inner, want))?;
        this.reading = true;
        Pin::new(this).poll_read(cx, out)
    }
}

impl AsyncWrite for SnapshotFile {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(poll_idle(&mut this.state, cx))?;
        let inner = idle(&mut this.state)?;
        match inner.mode {
            Mode::Write(_) => {}
            Mode::Reset => return Poll::Ready(Err(send_again())),
            _ => return Poll::Ready(Err(wrong_mode("snapshot file is not open for writing"))),
        }
        let take = data.len().min(MAX_IO);
        inner.buf.clear();
        inner.buf.extend_from_slice(&data[..take]);
        spawn(&mut this.state, |inner| {
            let Mode::Write(writer) = &mut inner.mode else {
                return Err(wrong_mode("snapshot file is not open for writing"));
            };
            let result = writer.write_all(&inner.buf);
            inner.buf.clear();
            if result.is_err() {
                reset(inner);
                inner.just_reset = true;
            }
            result
        })?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_idle(&mut self.get_mut().state, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(poll_idle(&mut this.state, cx))?;
        match idle(&mut this.state)?.mode {
            Mode::Write(_) => {}
            Mode::Read(_) | Mode::Verified(_) => return Poll::Ready(Ok(())),
            Mode::Reset => return Poll::Ready(Err(send_again())),
            Mode::Closed => return Poll::Ready(Err(wrong_mode("snapshot file is closed"))),
        }
        let files = this.files.clone();
        spawn(&mut this.state, move |inner| {
            finish_and_verify(inner, &files)
        })?;
        Pin::new(this).poll_shutdown(cx)
    }
}

impl AsyncSeek for SnapshotFile {
    fn start_seek(self: Pin<&mut Self>, pos: SeekFrom) -> io::Result<()> {
        let this = self.get_mut();
        if this.seek.is_some() {
            return Err(io::Error::other(
                "a snapshot file seek is already in progress",
            ));
        }
        this.seek = Some(pos);
        Ok(())
    }

    fn poll_complete(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<u64>> {
        let this = self.get_mut();
        let pending = ready!(poll_idle(&mut this.state, cx));
        let seek = this.seek.take();
        let inner = idle(&mut this.state)?;
        let just_reset = std::mem::take(&mut inner.just_reset);
        if let Err(e) = pending {
            if !just_reset {
                return Poll::Ready(Err(e));
            }
        }
        let target = match &mut inner.mode {
            Mode::Read(reader) => {
                let ahead = (inner.buf.len() - inner.buf_pos) as u64;
                let logical = reader.stream_position()? - ahead;
                let target = match seek {
                    None => return Poll::Ready(Ok(logical)),
                    Some(SeekFrom::Current(d)) => {
                        SeekFrom::Start(logical.checked_add_signed(d).ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidInput, "seek before the start")
                        })?)
                    }
                    Some(other) => other,
                };
                inner.buf.clear();
                inner.buf_pos = 0;
                this.reading = false;
                return Poll::Ready(reader.seek(target));
            }
            Mode::Write(writer) => {
                let here = writer.position();
                match seek {
                    None | Some(SeekFrom::Current(0) | SeekFrom::End(0)) => {
                        return Poll::Ready(Ok(here))
                    }
                    Some(SeekFrom::Start(p)) if p == here => return Poll::Ready(Ok(here)),
                    Some(SeekFrom::Start(p)) => p,
                    Some(_) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "a received snapshot seeks only to an offset from its start",
                        )))
                    }
                }
            }
            Mode::Reset => match seek {
                None => return Poll::Ready(Ok(0)),
                Some(SeekFrom::Start(0)) => 0,
                Some(_) => return Poll::Ready(Err(send_again())),
            },
            Mode::Verified(_) | Mode::Closed => {
                return Poll::Ready(Err(wrong_mode("snapshot file is closed")))
            }
        };
        spawn(&mut this.state, move |inner| match &mut inner.mode {
            Mode::Write(writer) => {
                let result = writer.seek_to(target);
                if result.is_err() {
                    reset(inner);
                }
                result
            }
            Mode::Reset => restart(inner),
            _ => Err(wrong_mode("snapshot file is not open for writing")),
        })?;
        Pin::new(this).poll_complete(cx)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::cluster::snapshot_stream::{Record, StreamReader, StreamWriter};
    use crate::cluster::test_fs::{eventually, TestFs};
    use crate::core::RealmId;
    use crate::storage::Fs;
    use openraft::{CommittedLeaderId, LogId, SnapshotMeta, StoredMembership};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

    fn files_in(dir: &Path) -> SealedFiles {
        SealedFiles::for_tests(dir)
    }

    fn meta(index: u64) -> snapshot_stream::Meta {
        SnapshotMeta {
            last_log_id: Some(LogId::new(CommittedLeaderId::new(2, 1), index)),
            last_membership: StoredMembership::default(),
            snapshot_id: format!("s-{index}"),
        }
    }

    fn stream(rows: u32) -> Vec<u8> {
        let mut w = StreamWriter::new(Vec::new(), &meta(9)).unwrap();
        w.begin_realm(&RealmId::new(uuid::Uuid::from_u128(5)))
            .unwrap();
        let mut x = 0x9E37_79B9_7F4A_7C15_u64;
        for i in 0..rows {
            let value: Vec<u8> = (0..5_000)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x.to_le_bytes()[0]
                })
                .collect();
            w.row(format!("key-{i:06}").as_bytes(), &value).unwrap();
        }
        w.finish().unwrap()
    }

    async fn receive(file: &mut SnapshotFile, bytes: &[u8], chunk: usize) {
        let mut offset = 0u64;
        for part in bytes.chunks(chunk) {
            let at = file.stream_position().await.unwrap();
            if at != offset {
                file.seek(SeekFrom::Start(offset)).await.unwrap();
            }
            file.write_all(part).await.unwrap();
            offset += part.len() as u64;
        }
    }

    async fn receive_chunk(
        file: &mut SnapshotFile,
        next: &mut u64,
        at: u64,
        data: &[u8],
    ) -> io::Result<()> {
        if at != *next {
            file.seek(SeekFrom::Start(at)).await?;
            *next = at;
        }
        file.write_all(data).await?;
        *next += data.len() as u64;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_transfer_that_ran_out_of_space_can_be_sent_again_from_the_start() {
        let dir = tempfile::tempdir().unwrap();
        let fs = TestFs::new();
        let files = SealedFiles::for_tests_with(dir.path(), Arc::clone(&fs) as Arc<dyn Fs>);
        let bytes = stream(1_000);
        let chunk = 1 << 20;
        assert!(bytes.len() > 4 * chunk);
        let path = dir.path().join("recv.part");
        let mut file = SnapshotFile::create(&files, &path).unwrap();

        fs.set_space(2 * chunk as u64);
        let mut next = 0u64;
        let mut failed_at = None;
        for (i, part) in bytes.chunks(chunk).enumerate() {
            if receive_chunk(&mut file, &mut next, (i * chunk) as u64, part)
                .await
                .is_err()
            {
                failed_at = Some(i);
                break;
            }
        }
        assert!(failed_at.is_some(), "the disk filled up mid-transfer");
        assert!(
            eventually(|| std::fs::metadata(&path).map_or(true, |m| m.len() == 0)).await,
            "the failed attempt's bytes are released"
        );

        fs.set_space(u64::MAX);
        for (i, part) in bytes.chunks(chunk).enumerate() {
            receive_chunk(&mut file, &mut next, (i * chunk) as u64, part)
                .await
                .unwrap();
        }
        file.shutdown().await.unwrap();
        assert_eq!(file.verified().unwrap().rows, 1_000);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_seek_to_the_start_after_a_failed_write_starts_over() {
        let dir = tempfile::tempdir().unwrap();
        let fs = TestFs::new();
        let files = SealedFiles::for_tests_with(dir.path(), Arc::clone(&fs) as Arc<dyn Fs>);
        let bytes = stream(400);
        let path = dir.path().join("recv.part");
        let mut file = SnapshotFile::create(&files, &path).unwrap();
        fs.set_space(100_000);
        file.write_all(&bytes[..1 << 20]).await.unwrap();
        assert!(eventually(|| fs.refused_writes() > 0).await);
        fs.set_space(u64::MAX);
        assert_eq!(file.seek(SeekFrom::Start(0)).await.unwrap(), 0);
        file.write_all(&bytes).await.unwrap();
        file.shutdown().await.unwrap();
        assert_eq!(file.verified().unwrap().rows, 400);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_dropped_received_file_is_removed_off_the_runtime_thread() {
        let dir = tempfile::tempdir().unwrap();
        let fs = TestFs::new();
        let files = SealedFiles::for_tests_with(dir.path(), Arc::clone(&fs) as Arc<dyn Fs>);
        let path = dir.path().join("recv.part");
        let mut file = SnapshotFile::create(&files, &path).unwrap();
        file.write_all(&stream(3)).await.unwrap();
        file.flush().await.unwrap();
        drop(file);
        assert!(eventually(|| !path.exists()).await, "the file is removed");
        let removers = fs.removers_of(&path);
        let me = std::thread::current().id();
        assert_ne!(removers.len(), 0, "the file was removed through the fs");
        assert!(
            removers.iter().all(|t| *t != me),
            "removed on the runtime thread"
        );
    }

    #[test]
    fn max_io_is_the_transfer_chunk() {
        assert_eq!(MAX_IO as u64, crate::cluster::wire::SNAPSHOT_CHUNK_BYTES);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_received_file_is_checked_and_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let files = files_in(dir.path());
        let bytes = stream(600);
        assert!(bytes.len() > 2 << 20, "the stream crosses transfer chunks");
        let path = dir.path().join("recv.part");
        let mut file = SnapshotFile::create(&files, &path).unwrap();
        receive(&mut file, &bytes, 1 << 20).await;
        assert!(file.verified().is_none(), "not checked before shutdown");
        file.shutdown().await.unwrap();
        let summary = file.verified().expect("checked at shutdown");
        assert_eq!(summary.meta, meta(9));
        assert_eq!(summary.rows, 600);

        let mut sent = SnapshotFile::open(&files, &path).unwrap();
        let end = sent.seek(SeekFrom::End(0)).await.unwrap();
        assert_eq!(end, bytes.len() as u64);
        let mut got = Vec::new();
        let mut offset = 0u64;
        while offset < end {
            sent.seek(SeekFrom::Start(offset)).await.unwrap();
            let mut buf = Vec::with_capacity(1 << 20);
            while buf.capacity() > buf.len() {
                if sent.read_buf(&mut buf).await.unwrap() == 0 {
                    break;
                }
            }
            offset += buf.len() as u64;
            got.extend(buf);
        }
        assert_eq!(got, bytes);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_resent_chunk_after_a_seek_back_is_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let files = files_in(dir.path());
        let bytes = stream(1_000);
        let path = dir.path().join("recv.part");
        let mut file = SnapshotFile::create(&files, &path).unwrap();
        let half = bytes.len() / 2;
        file.write_all(&bytes[..half]).await.unwrap();
        let back = (half / 3) as u64;
        file.seek(SeekFrom::Start(back)).await.unwrap();
        file.write_all(&bytes[half / 3..]).await.unwrap();
        file.shutdown().await.unwrap();
        assert_eq!(file.verified().unwrap().rows, 1_000);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_bad_transfer_fails_at_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let files = files_in(dir.path());
        let mut bytes = stream(200);
        let at = bytes.len() / 2;
        bytes[at] ^= 0x10;
        let path = dir.path().join("recv.part");
        let mut file = SnapshotFile::create(&files, &path).unwrap();
        receive(&mut file, &bytes, 64 * 1024).await;
        assert!(
            file.shutdown().await.is_err(),
            "a corrupt stream is refused"
        );
        assert!(file.verified().is_none());

        let mut cut = SnapshotFile::create(&files, &path).unwrap();
        let good = stream(200);
        cut.write_all(&good[..good.len() - 10]).await.unwrap();
        assert!(cut.shutdown().await.is_err(), "a cut stream is refused");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_received_file_is_removed_unless_taken() {
        let dir = tempfile::tempdir().unwrap();
        let files = files_in(dir.path());
        let dropped = dir.path().join("dropped.part");
        let mut file = SnapshotFile::create(&files, &dropped).unwrap();
        file.write_all(&stream(3)).await.unwrap();
        drop(file);
        assert!(
            eventually(|| !dropped.exists()).await,
            "an abandoned transfer leaves no file"
        );

        let taken = dir.path().join("taken.part");
        let mut file = SnapshotFile::create(&files, &taken).unwrap();
        file.write_all(&stream(3)).await.unwrap();
        file.shutdown().await.unwrap();
        let (path, summary) = file.take_received().unwrap();
        assert_eq!((path.as_path(), summary.rows), (taken.as_path(), 3));
        assert!(taken.exists(), "a taken file stays");

        let unchecked = SnapshotFile::create(&files, &dir.path().join("u.part")).unwrap();
        let err = unchecked.take_received().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_seek_past_the_written_end_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let files = files_in(dir.path());
        let mut file = SnapshotFile::create(&files, &dir.path().join("p")).unwrap();
        file.write_all(b"abc").await.unwrap();
        let err = file.seek(SeekFrom::Start(100)).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(file.shutdown().await.is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_received_file_holds_no_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let files = files_in(dir.path());
        let path = dir.path().join("recv.part");
        let mut file = SnapshotFile::create(&files, &path).unwrap();
        let bytes = stream(50);
        file.write_all(&bytes).await.unwrap();
        file.shutdown().await.unwrap();
        let raw = std::fs::read(&path).unwrap();
        assert!(
            !raw.windows(8).any(|w| w == b"HRSNAP01"),
            "stream magic is sealed"
        );
        assert!(
            !raw.windows(10).any(|w| w == b"key-000001"),
            "keys are sealed"
        );

        let reader = files.open(&path).unwrap();
        let mut r = StreamReader::new(reader).unwrap();
        assert!(matches!(r.next_record().unwrap(), Some(Record::Realm(_))));
    }
}
