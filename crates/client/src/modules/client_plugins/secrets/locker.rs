use std::path::PathBuf;

use super::hidden::Hidden;
use super::table::Secrets;
use crate::modules::client_plugins::disk::Disk;

pub struct Locker {
    pub table: Secrets,
    path: PathBuf,
    disk: Disk,
    has_file: bool,
}

impl Locker {
    pub fn new(table: Secrets, path: PathBuf, disk: Disk, has_file: bool) -> Self {
        Self { table, path, disk, has_file }
    }

    fn store(&mut self) {
        let sealed = self.table.sealed();
        if sealed.is_none() && !std::mem::replace(&mut self.has_file, false) {
            return;
        }
        self.has_file = sealed.is_some();
        self.disk.write(self.path.clone(), sealed);
    }

    pub fn keep(&mut self, name: &str, value: Hidden) {
        self.table.keep(name, value);
        self.store();
    }

    pub fn forget(&mut self, name: &str) -> bool {
        let was_kept = self.table.forget(name);
        if was_kept {
            self.store();
        }
        was_kept
    }

    pub fn sealed(&self) -> Option<Vec<u8>> {
        self.table.sealed()
    }
}
