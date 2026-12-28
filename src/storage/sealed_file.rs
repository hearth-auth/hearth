use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

use crate::storage::encryption::{
    self, EncryptionHeader, KekId, KeyEncryptionKey, ENCRYPTION_HEADER_SIZE, NONCE_SIZE, TAG_SIZE,
};
use crate::storage::fs::{Fs, FsFile};
use crate::storage::key_registry::KeyRegistry;
use crate::storage::StorageError;

pub const CHUNK_LEN: usize = 64 * 1024;

pub const RAFT_SNAPSHOT_DIR: &str = "raft-snapshots";

const MAGIC: &[u8; 8] = b"HSEALF01";
const HEADER_LEN: usize = MAGIC.len() + ENCRYPTION_HEADER_SIZE;
const CHUNK_OVERHEAD: usize = NONCE_SIZE + TAG_SIZE;
const FULL_CHUNK: u64 = (CHUNK_LEN + CHUNK_OVERHEAD) as u64;
const AAD_LEN: usize = HEADER_LEN + 8 + 1;

#[derive(Clone)]
pub struct SealedFiles {
    fs: Arc<dyn Fs>,
    key_registry: Arc<KeyRegistry>,
}

impl SealedFiles {
    pub(crate) fn new(fs: Arc<dyn Fs>, key_registry: Arc<KeyRegistry>) -> Self {
        Self { fs, key_registry }
    }

    #[cfg(test)]
    pub(crate) fn for_tests(dir: &Path) -> Self {
        Self::for_tests_with(dir, Arc::new(crate::storage::fs::RealFs))
    }

    #[cfg(test)]
    pub(crate) fn for_tests_with(dir: &Path, fs: Arc<dyn Fs>) -> Self {
        let mut registry = KeyRegistry::load_with_fs(dir, Arc::clone(&fs), true).unwrap();
        registry.write_what_the_load_found().unwrap();
        Self::new(fs, Arc::new(registry))
    }

    #[must_use]
    pub fn fs(&self) -> &Arc<dyn Fs> {
        &self.fs
    }

    pub(crate) fn new_data_key(
        &self,
    ) -> Result<([u8; ENCRYPTION_HEADER_SIZE], LessSafeKey), StorageError> {
        let (kek_id, kek) = self.key_registry.kek_for_new_files()?;
        let dek = encryption::generate_dek()?;
        let wrapped = encryption::wrap_dek(&dek, &kek, kek_id)?;
        Ok((wrapped.to_bytes(), aead_key(dek.as_bytes())?))
    }

    pub(crate) fn data_key(
        &self,
        wrapped: &[u8; ENCRYPTION_HEADER_SIZE],
    ) -> Result<LessSafeKey, StorageError> {
        let wrapped = EncryptionHeader::from_bytes(wrapped);
        let kek = self.kek_of(&wrapped)?;
        let dek = encryption::unwrap_dek(&wrapped, &kek)?;
        Ok(aead_key(dek.as_bytes())?)
    }

    pub(crate) fn wrapped_by_the_new_key(
        &self,
        wrapped: &[u8; ENCRYPTION_HEADER_SIZE],
    ) -> Result<Option<[u8; ENCRYPTION_HEADER_SIZE]>, StorageError> {
        let header = EncryptionHeader::from_bytes(wrapped);
        let (newest_id, newest) = self.key_registry.kek_for_new_files()?;
        if header.kek_id == newest_id {
            return Ok(None);
        }
        let kek = self.kek_of(&header)?;
        let moved = encryption::rewrap_header(&header, &kek, &newest, newest_id)?;
        Ok(Some(moved.to_bytes()))
    }

    pub(crate) fn raft_log_is_under_the_new_key(&self) {
        self.key_registry.raft_log_needs_no_old_kek();
    }

    pub(crate) fn is_under_an_old_key(&self, path: &Path) -> Result<bool, StorageError> {
        let (newest, _) = self.key_registry.kek_for_new_files()?;
        Ok(self.kek_id_of(path)?.is_some_and(|kek_id| kek_id != newest))
    }

    pub(crate) fn raft_files_and_their_keks(
        &self,
        data_dir: &Path,
    ) -> Result<Vec<(KekId, PathBuf)>, StorageError> {
        let log = data_dir.join("raft.db");
        let log_keks = self.key_registry.old_keks_for_the_raft_log();
        let mut found: Vec<_> = log_keks.into_iter().map(|id| (id, log.clone())).collect();
        let snapshots = data_dir.join(RAFT_SNAPSHOT_DIR);
        if snapshots.try_exists()? {
            for path in self.fs.read_dir(&snapshots)? {
                if let Some(kek_id) = self.kek_id_of(&path)? {
                    found.push((kek_id, path));
                }
            }
        }
        Ok(found)
    }

    fn kek_id_of(&self, path: &Path) -> Result<Option<KekId>, StorageError> {
        let head = match self.fs.read_prefix(path, HEADER_LEN) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            head => head?,
        };
        let sealed = head.strip_prefix(MAGIC.as_slice());
        let wrapped = sealed.and_then(|header| header.first_chunk());
        Ok(wrapped.map(|wrapped| EncryptionHeader::from_bytes(wrapped).kek_id))
    }

    fn kek_of(&self, wrapped: &EncryptionHeader) -> Result<KeyEncryptionKey, StorageError> {
        let kek = self.key_registry.kek_of(&wrapped.kek_id);
        kek.ok_or_else(|| StorageError::Crypto {
            reason: "the KEK of a sealed file is not registered".to_string(),
        })
    }

    pub fn create(&self, path: &Path) -> Result<SealedWriter, StorageError> {
        let (wrapped, key) = self.new_data_key()?;
        let header = file_header(&wrapped);
        let mut file = self.fs.create(path)?;
        file.write_all(&header)?;
        Ok(SealedWriter {
            fs: Arc::clone(&self.fs),
            path: path.to_path_buf(),
            file,
            key,
            header,
            index: 0,
            buf: Zeroizing::new(Vec::with_capacity(CHUNK_LEN + CHUNK_OVERHEAD)),
        })
    }

    pub fn open(&self, path: &Path) -> Result<SealedReader, StorageError> {
        let mut file = self.fs.open_read(path)?;
        let mut header = [0u8; HEADER_LEN];
        read_exact(&mut *file, &mut header).map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => corrupted("sealed file is shorter than its header"),
            _ => StorageError::Io(e),
        })?;
        if &header[..MAGIC.len()] != MAGIC {
            return Err(corrupted("not a sealed file (bad magic)"));
        }
        let mut key_header = [0u8; ENCRYPTION_HEADER_SIZE];
        key_header.copy_from_slice(&header[MAGIC.len()..]);
        let key = self.data_key(&key_header)?;

        let file_len = file.seek(SeekFrom::End(0))?;
        let body = file_len
            .checked_sub(HEADER_LEN as u64)
            .ok_or_else(|| corrupted("sealed file is shorter than its header"))?;
        if body < CHUNK_OVERHEAD as u64 {
            return Err(corrupted("sealed file has no last chunk"));
        }
        let chunks = body.div_ceil(FULL_CHUNK);
        let last_chunk = body - (chunks - 1) * FULL_CHUNK;
        if last_chunk < CHUNK_OVERHEAD as u64 {
            return Err(corrupted("sealed file ends inside a chunk"));
        }
        let len = (chunks - 1) * CHUNK_LEN as u64 + (last_chunk - CHUNK_OVERHEAD as u64);
        Ok(SealedReader {
            file,
            key,
            header,
            chunks,
            last_chunk,
            len,
            pos: 0,
            cached: None,
        })
    }
}

pub struct SealedWriter {
    fs: Arc<dyn Fs>,
    path: PathBuf,
    file: Box<dyn FsFile>,
    key: LessSafeKey,
    header: [u8; HEADER_LEN],
    index: u64,
    buf: Zeroizing<Vec<u8>>,
}

impl SealedWriter {
    #[must_use]
    pub fn position(&self) -> u64 {
        self.index * CHUNK_LEN as u64 + self.buf.len() as u64
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn seek_to(&mut self, pos: u64) -> io::Result<()> {
        let end = self.position();
        if pos == end {
            return Ok(());
        }
        if pos > end {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a sealed file cannot seek past the bytes written",
            ));
        }
        let chunk = pos / CHUNK_LEN as u64;
        let within = usize::try_from(pos % CHUNK_LEN as u64)
            .map_err(|_| io::Error::other("chunk offset does not fit in usize"))?;
        if chunk == self.index {
            self.buf.truncate(within);
            return Ok(());
        }
        let start = chunk_start(chunk);
        let mut sealed = Zeroizing::new(vec![
            0u8;
            usize::try_from(FULL_CHUNK)
                .map_err(io::Error::other)?
        ]);
        {
            let mut reader = self.fs.open_read(&self.path)?;
            reader.seek(SeekFrom::Start(start))?;
            read_exact(&mut *reader, &mut sealed)?;
        }
        let plain = open_chunk(&self.key, &self.header, chunk, false, &mut sealed)?;
        self.buf.clear();
        self.buf.extend_from_slice(&plain[..within]);
        self.file.set_len(start)?;
        self.file.seek(SeekFrom::Start(start))?;
        self.index = chunk;
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<PathBuf> {
        self.seal(true)?;
        self.file.sync_all()?;
        Ok(self.path)
    }

    fn seal(&mut self, last: bool) -> io::Result<()> {
        let mut nonce = [0u8; NONCE_SIZE];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| io::Error::other("nonce generation failed"))?;
        let aad = chunk_aad(&self.header, self.index, last);
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&aad[..]),
                &mut *self.buf,
            )
            .map_err(|_| io::Error::other("chunk encryption failed"))?;
        self.file.write_all(&nonce)?;
        self.file.write_all(&self.buf)?;
        self.buf.clear();
        self.index = self
            .index
            .checked_add(1)
            .ok_or_else(|| io::Error::other("sealed file has too many chunks"))?;
        Ok(())
    }
}

impl Write for SealedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut rest = data;
        while !rest.is_empty() {
            if self.buf.len() == CHUNK_LEN {
                self.seal(false)?;
            }
            let take = rest.len().min(CHUNK_LEN - self.buf.len());
            self.buf.extend_from_slice(&rest[..take]);
            rest = &rest[take..];
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub struct SealedReader {
    file: Box<dyn FsFile>,
    key: LessSafeKey,
    header: [u8; HEADER_LEN],
    chunks: u64,
    last_chunk: u64,
    len: u64,
    pos: u64,
    cached: Option<(u64, Zeroizing<Vec<u8>>)>,
}

impl SealedReader {
    #[must_use]
    pub fn len(&self) -> u64 {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn load(&mut self, index: u64) -> io::Result<&[u8]> {
        if self.cached.as_ref().is_none_or(|(i, _)| *i != index) {
            let last = index + 1 == self.chunks;
            let on_disk = if last { self.last_chunk } else { FULL_CHUNK };
            let mut sealed = Zeroizing::new(vec![
                0u8;
                usize::try_from(on_disk)
                    .map_err(io::Error::other)?
            ]);
            self.file.seek(SeekFrom::Start(chunk_start(index)))?;
            read_exact(&mut *self.file, &mut sealed)?;
            let plain = open_chunk(&self.key, &self.header, index, last, &mut sealed)?.to_vec();
            self.cached = Some((index, Zeroizing::new(plain)));
        }
        Ok(self.cached.as_ref().map_or(&[][..], |(_, p)| p.as_slice()))
    }
}

impl Read for SealedReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.pos >= self.len {
            if self.pos >= self.len && !out.is_empty() {
                self.load(self.chunks - 1)?;
            }
            return Ok(0);
        }
        let mut written = 0;
        while written < out.len() && self.pos < self.len {
            let index = self.pos / CHUNK_LEN as u64;
            let within = usize::try_from(self.pos % CHUNK_LEN as u64).map_err(io::Error::other)?;
            let chunk = self.load(index)?;
            let take = (chunk.len() - within).min(out.len() - written);
            out[written..written + take].copy_from_slice(&chunk[within..within + take]);
            written += take;
            self.pos += take as u64;
        }
        Ok(written)
    }
}

impl Seek for SealedReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let target = match pos {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::End(d) => self.len.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = target
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before the start"))?;
        Ok(self.pos)
    }
}

fn corrupted(reason: &str) -> StorageError {
    StorageError::DeserializationFailed {
        reason: reason.to_string(),
    }
}

fn file_header(wrapped: &[u8; ENCRYPTION_HEADER_SIZE]) -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[..MAGIC.len()].copy_from_slice(MAGIC);
    header[MAGIC.len()..].copy_from_slice(wrapped);
    header
}

fn aead_key(dek: &[u8; 32]) -> io::Result<LessSafeKey> {
    let unbound = UnboundKey::new(&AES_256_GCM, dek)
        .map_err(|_| io::Error::other("sealed file key initialisation failed"))?;
    Ok(LessSafeKey::new(unbound))
}

fn chunk_start(index: u64) -> u64 {
    HEADER_LEN as u64 + index * FULL_CHUNK
}

fn chunk_aad(header: &[u8; HEADER_LEN], index: u64, last: bool) -> [u8; AAD_LEN] {
    let mut aad = [0u8; AAD_LEN];
    aad[..HEADER_LEN].copy_from_slice(header);
    aad[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&index.to_be_bytes());
    aad[AAD_LEN - 1] = u8::from(last);
    aad
}

fn open_chunk<'a>(
    key: &LessSafeKey,
    header: &[u8; HEADER_LEN],
    index: u64,
    last: bool,
    sealed: &'a mut [u8],
) -> io::Result<&'a [u8]> {
    if sealed.len() < CHUNK_OVERHEAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sealed chunk is too short",
        ));
    }
    let (nonce, body) = sealed.split_at_mut(NONCE_SIZE);
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    nonce_bytes.copy_from_slice(nonce);
    let aad = chunk_aad(header, index, last);
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&aad[..]),
            body,
        )
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "sealed chunk failed its authentication check",
            )
        })?;
    Ok(plain)
}

fn read_exact(file: &mut dyn FsFile, buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "sealed file ends early",
                ))
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files_in(dir: &Path) -> SealedFiles {
        SealedFiles::for_tests(dir)
    }

    fn pattern(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| u8::try_from((i * 7 + i / 251) % 256).unwrap())
            .collect()
    }

    fn write_file(files: &SealedFiles, path: &Path, data: &[u8], piece: usize) {
        let mut w = files.create(path).unwrap();
        for part in data.chunks(piece.max(1)) {
            w.write_all(part).unwrap();
        }
        if data.is_empty() {
            w.write_all(&[]).unwrap();
        }
        w.finish().unwrap();
    }

    fn read_all(files: &SealedFiles, path: &Path) -> io::Result<Vec<u8>> {
        let mut r = files.open(path).map_err(io::Error::other)?;
        let mut out = Vec::new();
        r.read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn round_trips_every_length_class() {
        let dir = tempfile::tempdir().unwrap();
        let files = files_in(dir.path());
        for len in [
            0,
            1,
            CHUNK_LEN - 1,
            CHUNK_LEN,
            CHUNK_LEN + 1,
            3 * CHUNK_LEN,
            3 * CHUNK_LEN + 17,
        ] {
            let path = dir.path().join(format!("f-{len}"));
            let data = pattern(len);
            write_file(&files, &path, &data, 10_000);
            let reader = files.open(&path).unwrap();
            assert_eq!(reader.len(), len as u64, "length of a {len}-byte file");
            assert_eq!(reader.is_empty(), len == 0, "{len}-byte file");
            assert_eq!(read_all(&files, &path).unwrap(), data, "{len}-byte file");
        }
    }

    #[test]
    fn a_seek_reads_from_any_offset() {
        let dir = tempfile::tempdir().unwrap();
        let files = files_in(dir.path());
        let path = dir.path().join("f");
        let data = pattern(5 * CHUNK_LEN + 123);
        write_file(&files, &path, &data, 4096);
        let mut r = files.open(&path).unwrap();
        assert_eq!(r.seek(SeekFrom::End(0)).unwrap(), data.len() as u64);
        for start in [
            0,
            1,
            CHUNK_LEN - 3,
            CHUNK_LEN,
            2 * CHUNK_LEN + 999,
            data.len() - 5,
        ] {
            r.seek(SeekFrom::Start(start as u64)).unwrap();
            let mut got = vec![0u8; (CHUNK_LEN + 10).min(data.len() - start)];
            r.read_exact(&mut got).unwrap();
            assert_eq!(got, data[start..start + got.len()], "read at {start}");
        }
        r.seek(SeekFrom::Start(data.len() as u64 + 10)).unwrap();
        let mut one = [0u8; 1];
        assert_eq!(r.read(&mut one).unwrap(), 0, "a read past the end is empty");
    }

    #[test]
    fn a_backward_seek_while_writing_replaces_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let files = files_in(dir.path());
        let path = dir.path().join("f");
        let data = pattern(4 * CHUNK_LEN + 50);
        let mut w = files.create(&path).unwrap();
        w.write_all(&data).unwrap();
        for back in [CHUNK_LEN + 77, 4 * CHUNK_LEN + 10, 2 * CHUNK_LEN] {
            w.seek_to(back as u64).unwrap();
            assert_eq!(w.position(), back as u64);
            w.write_all(&data[back..]).unwrap();
        }
        let ahead = w.position() + 1;
        let err = w.seek_to(ahead).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        w.finish().unwrap();
        assert_eq!(read_all(&files, &path).unwrap(), data);
    }

    #[test]
    fn the_file_holds_no_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let files = files_in(dir.path());
        let path = dir.path().join("f");
        let marker = b"plaintext-marker-6c1f";
        let data: Vec<u8> = marker.iter().copied().cycle().take(3 * CHUNK_LEN).collect();
        write_file(&files, &path, &data, 1000);
        let raw = std::fs::read(&path).unwrap();
        assert!(
            !raw.windows(marker.len()).any(|w| w == marker),
            "a sealed file must not hold its plaintext"
        );
    }

    fn three_chunks(files: &SealedFiles, path: &Path) -> (Vec<u8>, Vec<u8>) {
        let data = pattern(2 * CHUNK_LEN + 100);
        write_file(files, path, &data, 50_000);
        (data, std::fs::read(path).unwrap())
    }

    fn assert_refused(files: &SealedFiles, path: &Path, what: &str) {
        let result = read_all(files, path);
        assert!(result.is_err(), "{what} must be refused, got {result:?}");
    }

    #[test]
    fn a_changed_byte_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let files = files_in(dir.path());
        let path = dir.path().join("f");
        let (_, raw) = three_chunks(&files, &path);
        for at in [HEADER_LEN + 3, HEADER_LEN + 20, raw.len() - 1] {
            let mut bad = raw.clone();
            bad[at] ^= 0x01;
            std::fs::write(&path, &bad).unwrap();
            assert_refused(&files, &path, &format!("a flipped byte at {at}"));
        }

        write_file(&files, &path, &[], 1);
        let mut empty = std::fs::read(&path).unwrap();
        *empty.last_mut().unwrap() ^= 0x01;
        std::fs::write(&path, &empty).unwrap();
        assert_refused(&files, &path, "a flipped byte of a file without data");
    }

    #[test]
    fn a_dropped_swapped_or_appended_chunk_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let files = files_in(dir.path());
        let path = dir.path().join("f");
        let (_, raw) = three_chunks(&files, &path);
        let full = usize::try_from(FULL_CHUNK).unwrap();
        let (head, body) = raw.split_at(HEADER_LEN);
        let c0 = &body[..full];
        let c1 = &body[full..2 * full];
        let c2 = &body[2 * full..];
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("chunk 1 dropped", [head, c0, c2].concat()),
            ("chunks 0 and 1 swapped", [head, c1, c0, c2].concat()),
            ("cut after a full chunk", [head, c0, c1].concat()),
            ("a chunk appended", [head, c0, c1, c2, c2].concat()),
            ("cut inside a chunk", [head, c0, &c1[..100]].concat()),
            ("no chunk", head.to_vec()),
        ];
        for (what, bytes) in cases {
            std::fs::write(&path, &bytes).unwrap();
            assert_refused(&files, &path, what);
        }
    }

    #[test]
    fn a_file_without_finish_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let files = files_in(dir.path());
        let path = dir.path().join("f");
        let mut w = files.create(&path).unwrap();
        w.write_all(&pattern(2 * CHUNK_LEN + 5)).unwrap();
        drop(w);
        assert_refused(&files, &path, "a file never finished");
    }

    #[test]
    fn a_file_from_another_node_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let files = files_in(dir.path());
        let path = dir.path().join("f");
        write_file(&files, &path, &pattern(1000), 1000);
        let theirs = files_in(other.path());
        assert!(
            theirs.open(&path).is_err(),
            "another node's KEK must not open this file"
        );
    }

    #[test]
    fn a_chunk_from_another_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let files = files_in(dir.path());
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        let (_, raw_a) = three_chunks(&files, &a);
        let (_, raw_b) = three_chunks(&files, &b);
        let full = usize::try_from(FULL_CHUNK).unwrap();
        let mut mixed = raw_a.clone();
        mixed[HEADER_LEN..HEADER_LEN + full].copy_from_slice(&raw_b[HEADER_LEN..HEADER_LEN + full]);
        std::fs::write(&a, &mixed).unwrap();
        assert_refused(&files, &a, "a chunk taken from another file");
    }

    #[test]
    fn a_file_that_is_not_sealed_is_refused_at_open() {
        let dir = tempfile::tempdir().unwrap();
        let files = files_in(dir.path());
        let path = dir.path().join("f");
        std::fs::write(&path, vec![0u8; 500]).unwrap();
        assert!(matches!(
            files.open(&path),
            Err(StorageError::DeserializationFailed { .. })
        ));
        std::fs::write(&path, b"HSEALF01").unwrap();
        assert!(matches!(
            files.open(&path),
            Err(StorageError::DeserializationFailed { .. })
        ));
    }

    #[test]
    fn a_sealed_file_keeps_its_layout() {
        let dir = tempfile::tempdir().unwrap();
        let files = files_in(dir.path());
        let path = dir.path().join("f");
        let (data, raw) = three_chunks(&files, &path);
        let wrapped = raw[8..].first_chunk().unwrap();
        let key = files.data_key(wrapped).unwrap();
        let header_len = 8 + ENCRYPTION_HEADER_SIZE;
        let on_disk = 12 + 65_536 + 16;
        assert_eq!(raw.len(), header_len + 2 * on_disk + 12 + 100 + 16);

        let second = &raw[header_len + on_disk..header_len + 2 * on_disk];
        let mut aad = raw[..header_len].to_vec();
        aad.extend_from_slice(&1u64.to_be_bytes());
        aad.push(0);
        let mut body = second[12..].to_vec();
        let plain = key
            .open_in_place(
                Nonce::try_assume_unique_for_key(&second[..12]).unwrap(),
                Aad::from(aad),
                &mut body,
            )
            .expect("files that older versions wrote must stay readable");
        assert_eq!(plain, &data[65_536..2 * 65_536]);
    }

    struct Answers(std::collections::VecDeque<io::Result<u8>>);

    impl FsFile for Answers {
        fn write_all(&mut self, _: &[u8]) -> io::Result<()> {
            unreachable!("only read")
        }
        fn read_to_end(&mut self, _: &mut Vec<u8>) -> io::Result<usize> {
            unreachable!("only read")
        }
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let answer = self.0.pop_front().expect("no read after an error");
            buf[0] = answer?;
            Ok(1)
        }
        fn sync_all(&self) -> io::Result<()> {
            unreachable!("only read")
        }
        fn seek(&mut self, _: SeekFrom) -> io::Result<u64> {
            unreachable!("only read")
        }
        fn set_len(&self, _: u64) -> io::Result<()> {
            unreachable!("only read")
        }
    }

    #[test]
    fn a_read_goes_on_after_a_signal_and_stops_at_an_error() {
        let failure = |kind: io::ErrorKind| Err(io::Error::from(kind));
        let mut file = Answers(
            [
                Ok(1),
                failure(io::ErrorKind::Interrupted),
                Ok(2),
                Ok(3),
                failure(io::ErrorKind::PermissionDenied),
            ]
            .into(),
        );
        let mut buf = [0u8; 2];
        read_exact(&mut file, &mut buf).expect("a signal is no error");
        assert_eq!(buf, [1, 2]);
        let err = read_exact(&mut file, &mut buf).expect_err("the disk answers with an error");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn a_file_is_under_an_old_key_only_when_its_header_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let fs = crate::cluster::test_fs::TestFs::new();
        let files = SealedFiles::for_tests_with(dir.path(), fs.clone());
        let path = dir.path().join("f");
        let is_old = || files.is_under_an_old_key(&path);
        assert!(!is_old().expect("no file"), "a missing file has no key");
        write_file(&files, &path, b"data", 4);
        assert!(!is_old().expect("read"), "a new file has the new key");
        let mut raw = std::fs::read(&path).unwrap();
        let key_id_at = MAGIC.len();
        let theirs = files_in(tempfile::tempdir().unwrap().path());
        let (other, _) = theirs.new_data_key().unwrap();
        raw[key_id_at..HEADER_LEN].copy_from_slice(&other);
        std::fs::write(&path, &raw).unwrap();
        assert!(is_old().expect("read"), "the header names another key");
        fs.break_path(&path);
        is_old().expect_err("a file that cannot be read is not a missing file");
    }
}
