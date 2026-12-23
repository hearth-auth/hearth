use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsynced {
    Lost,
    DeletionsKept,
}

pub(crate) type FileId = usize;

pub(crate) struct DurableDisk {
    unsynced: Unsynced,
    contents: Vec<Vec<u8>>,
    names: HashMap<PathBuf, FileId>,
    durable_names: HashMap<PathBuf, FileId>,
}

impl DurableDisk {
    pub(crate) fn new(unsynced: Unsynced) -> Self {
        Self {
            unsynced,
            contents: Vec::new(),
            names: HashMap::new(),
            durable_names: HashMap::new(),
        }
    }

    pub(crate) fn open(&mut self, path: &Path) -> FileId {
        if let Some(id) = self.names.get(path) {
            return *id;
        }
        self.contents.push(Vec::new());
        let id = self.contents.len() - 1;
        self.names.insert(path.to_path_buf(), id);
        id
    }

    pub(crate) fn sync_file(&mut self, id: FileId) -> io::Result<()> {
        if let Some((path, _)) = self.names.iter().find(|(_, named)| **named == id) {
            self.contents[id] = std::fs::read(path)?;
        }
        Ok(())
    }

    pub(crate) fn set_len(&mut self, id: FileId, len: u64) {
        if self.unsynced == Unsynced::DeletionsKept {
            self.contents[id].truncate(usize::try_from(len).unwrap_or(usize::MAX));
        }
    }

    pub(crate) fn remove(&mut self, path: &Path) {
        self.names.remove(path);
        if self.unsynced == Unsynced::DeletionsKept {
            self.durable_names.remove(path);
        }
    }

    pub(crate) fn rename(&mut self, from: &Path, to: &Path) {
        if let Some(id) = self.names.remove(from) {
            self.names.insert(to.to_path_buf(), id);
        }
    }

    pub(crate) fn sync_dir(&mut self, dir: &Path) -> io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            if path.is_file() && !self.names.contains_key(&path) {
                let id = self.open(&path);
                self.sync_file(id)?;
            }
        }
        let inside = |path: &Path| path.parent() == Some(dir);
        self.durable_names.retain(|path, _| !inside(path));
        let live = self.names.iter().filter(|(path, _)| inside(path));
        self.durable_names
            .extend(live.map(|(path, id)| (path.clone(), *id)));
        Ok(())
    }

    pub(crate) fn write_to(&self, dir: &Path) -> io::Result<()> {
        for (path, id) in &self.durable_names {
            let name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?;
            std::fs::write(dir.join(name), &self.contents[*id])?;
        }
        Ok(())
    }
}
