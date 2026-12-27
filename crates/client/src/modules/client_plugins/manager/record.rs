use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use platform::storage;
use plugin_host::{About, Place};
use plugins::permission::Permission;
use serde::{Deserialize, Serialize};

use crate::host::Settings;
use crate::modules::client_plugins::disk::Disk;
use crate::modules::client_plugins::secrets::Origin;

const FILE: &str = "plugins.json";
const CACHE: &str = "cache";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub name: String,
    pub hosts: Vec<String>,
    pub place: String,
}

fn written(place: &Place) -> String {
    match place {
        Place::Header { name, prefix } => format!("header {name} {prefix}"),
        Place::Basic => "basic".to_owned(),
        Place::Path => "path".to_owned(),
        Place::Address => "address".to_owned(),
        Place::Field(pointer) => format!("field {pointer}"),
        Place::Sign { name, prefix } => format!("sign {name} {prefix}"),
    }
}

impl Grant {
    pub fn all_of(about: &About) -> Vec<Self> {
        let grant = |(name, secret): (&String, &plugin_host::SecretUse)| {
            let place = secret.place(name).map_or_else(|_| "nowhere".to_owned(), |place| written(&place));
            let frame = secret.frame.as_deref().map(|frame| format!(" frame {frame}")).unwrap_or_default();
            Self { name: name.clone(), hosts: secret.hosts.clone(), place: place + &frame }
        };
        about.secrets.iter().map(grant).collect()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Wants {
    pub permissions: Vec<Permission>,
    pub hosts: Vec<String>,
    pub secrets: Vec<Grant>,
}

impl Wants {
    pub fn is_empty(&self) -> bool {
        self.permissions.is_empty() && self.hosts.is_empty() && self.secrets.is_empty()
    }

    pub fn of(permissions: Vec<Permission>, about: &About) -> Self {
        Self { permissions, hosts: about.hosts().to_vec(), secrets: Grant::all_of(about) }
    }

    pub fn beyond(&self, known: &Self) -> Self {
        Self {
            permissions: self.permissions.iter().copied().filter(|permission| !known.permissions.contains(permission)).collect(),
            hosts: self.hosts.iter().filter(|host| !known.hosts.contains(host)).cloned().collect(),
            secrets: self.secrets.iter().filter(|grant| !known.secrets.contains(grant)).cloned().collect(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    pub on: bool,
    accepted: Vec<String>,
    hosts: Vec<String>,
    pub keys: BTreeMap<String, String>,
    file: Option<String>,
    since: Option<u64>,
    lost_keys: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    secrets: Vec<Grant>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
}

fn name_of(path: &Path) -> Option<&str> {
    path.file_name()?.to_str()
}

impl Record {
    pub fn is_of(&self, path: &Path) -> bool {
        self.file.as_deref().is_none_or(|file| Some(file) == name_of(path))
    }

    pub fn accept(&mut self, wants: &Wants, path: &Path) {
        self.file = name_of(path).map(str::to_owned);
        self.accepted = wants.permissions.iter().map(|permission| permission.name().to_owned()).collect();
        self.hosts.clone_from(&wants.hosts);
        self.secrets.clone_from(&wants.secrets);
    }

    pub fn since(&self) -> u64 {
        self.since.unwrap_or(u64::MAX)
    }

    pub fn loses(&mut self, keys: Vec<String>) -> bool {
        let is_news = keys.iter().any(|key| !self.lost_keys.contains(key));
        self.lost_keys = keys;
        is_news
    }

    pub fn accepted(&self) -> Wants {
        let permissions = self.accepted.iter().filter_map(|name| Permission::of(name)).collect();
        Wants { permissions, hosts: self.hosts.clone(), secrets: self.secrets.clone() }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Records {
    pub edition: u64,
    pub looked_ms: Option<i64>,
    pub looks_daily: bool,
    pub is_developer: bool,
    pub plugins: BTreeMap<String, Record>,
    pub is_gathered: bool,
}

impl Records {
    pub fn seat(&mut self, id: &str) {
        let next = self.plugins.values().filter_map(|record| record.since).max().map_or(0, |last| last + 1);
        if let Some(record) = self.plugins.get_mut(id) {
            record.since.get_or_insert(next);
        }
    }

    fn gather(&mut self, older: Self) {
        self.edition = self.edition.max(older.edition);
        self.looked_ms = self.looked_ms.max(older.looked_ms);
        self.looks_daily |= older.looks_daily;
        self.is_developer |= older.is_developer;
        for (id, record) in older.plugins {
            self.plugins.entry(id).or_insert(record);
        }
        self.is_gathered = true;
    }
}

#[derive(Debug, Clone, Default)]
pub struct RecordPlaces {
    home: Option<PathBuf>,
    before: Vec<PathBuf>,
    is_read_only: bool,
}

impl RecordPlaces {
    pub fn of(settings: &Settings) -> Self {
        let home = settings.plugins_dir.as_deref().and_then(Path::parent);
        let (Some(home), Some(cache), false) = (home, &settings.cache_dir, settings.writes_plugins) else { return Self::default() };
        Self { home: Some(home.to_owned()), before: vec![cache.clone(), home.join(CACHE)], is_read_only: settings.demo }
    }
}

#[derive(Debug, Default)]
pub struct RecordsFile {
    path: Option<PathBuf>,
    stored: Records,
}

fn read(folder: &Path) -> Option<Result<Records, serde_json::Error>> {
    storage::read(Some(folder), FILE).map(|text| serde_json::from_str(&text))
}

impl RecordsFile {
    pub fn load(places: &RecordPlaces) -> (Self, Records) {
        let Some(home) = &places.home else { return Default::default() };
        let stored = match read(home) {
            None => Records::default(),
            Some(Ok(records)) => records,
            Some(Err(e)) => {
                log::warn!("what is known of the plugins cannot be read: {e}");
                Records { is_gathered: true, ..Records::default() }
            }
        };
        let mut records = stored.clone();
        if !records.is_gathered {
            for older in places.before.iter().filter_map(|folder| read(folder)?.ok()) {
                records.gather(older);
            }
        }
        let path = (!places.is_read_only).then(|| home.join(FILE));
        (Self { path, stored }, records)
    }

    pub fn store(&mut self, records: &Records, disk: &Disk) {
        if self.stored == *records {
            return;
        }
        self.stored.clone_from(records);
        if let (Some(path), Ok(text)) = (&self.path, serde_json::to_vec_pretty(records)) {
            disk.write(path.clone(), Some(text));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "night-light";

    struct Computer(PathBuf);

    impl Computer {
        fn new(name: &str) -> Self {
            let folder = std::env::temp_dir().join(format!("plugin-records-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&folder);
            Self(folder)
        }

        fn at(&self, path: &str) -> PathBuf {
            self.0.join(path)
        }

        fn opened_from(&self, folder: &str) -> Settings {
            Settings { plugins_dir: Some(self.at("program/plugins")), cache_dir: Some(self.at(folder).join(CACHE)), ..Settings::default() }
        }

        fn leave(&self, path: &str, text: &str) {
            let path = self.at(path);
            std::fs::create_dir_all(path.parent().expect("a folder")).expect("the folder of a file");
            std::fs::write(path, text).expect("a file");
        }

        fn everything(&self) -> Vec<PathBuf> {
            let mut found = vec![self.0.clone()];
            let mut at = 0;
            while let Some(folder) = found.get(at) {
                let inside: Vec<_> = folder.read_dir().into_iter().flatten().flatten().map(|entry| entry.path()).collect();
                found.extend(inside);
                at += 1;
            }
            found.retain(|path| path.is_file());
            found
        }
    }

    impl Drop for Computer {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn accepted(records: &mut Records, id: &str) {
        let wants = Wants { permissions: vec![Permission::Speak], hosts: vec!["example.com".into()], secrets: Vec::new() };
        records.plugins.entry(id.to_owned()).or_default().accept(&wants, Path::new("night-light.plugin"));
    }

    #[test]
    fn an_update_that_moves_a_secret_or_adds_a_host_to_it_asks_again() {
        let grant = |hosts: &[&str], place: &str| Grant {
            name: "bot".into(),
            hosts: hosts.iter().map(|&host| host.into()).collect(),
            place: place.into(),
        };
        let accepted = Wants { secrets: vec![grant(&["discord.com"], "header Authorization Bot ")], ..Wants::default() };
        let mut record = Record::default();
        record.accept(&accepted, Path::new("logger.plugin"));
        assert!(accepted.beyond(&record.accepted()).is_empty());
        for changed in [grant(&["discord.com", "evil.example"], "header Authorization Bot "), grant(&["discord.com"], "field /token")] {
            let update = Wants { secrets: vec![changed.clone()], ..Wants::default() };
            assert_eq!(update.beyond(&record.accepted()).secrets, [changed]);
        }
        let text = serde_json::to_string(&record).expect("its text");
        assert_eq!(serde_json::from_str::<Record>(&text).expect("the same record").accepted(), accepted);
    }

    fn load(settings: &Settings) -> (RecordsFile, Records) {
        RecordsFile::load(&RecordPlaces::of(settings))
    }

    #[test]
    fn the_decisions_of_the_player_are_found_from_wherever_the_client_is_opened() {
        let computer = Computer::new("found");
        let (mut file, mut records) = load(&computer.opened_from("program"));
        assert_eq!(records, Records::default());
        records.edition = 7;
        accepted(&mut records, ID);
        file.store(&records, &Disk::default());
        assert_eq!(load(&computer.opened_from("elsewhere")).1, records);
        assert_eq!(computer.everything(), [computer.at("program/plugins.json")]);
        computer.leave("program/plugins.json", "{");
        assert_eq!(load(&computer.opened_from("program")).1.plugins, BTreeMap::new());
    }

    #[test]
    fn what_an_older_client_knew_is_taken_once() {
        let computer = Computer::new("older");
        let mut older = Records { edition: 4, looks_daily: true, ..Records::default() };
        accepted(&mut older, ID);
        computer.leave("desk/cache/plugins.json", &serde_json::to_string(&older).expect("json"));
        let (mut file, mut records) = load(&computer.opened_from("elsewhere"));
        assert_eq!(records, Records::default(), "nobody left anything there");
        records.edition = 5;
        file.store(&records, &Disk::default());

        let (mut file, mut records) = load(&computer.opened_from("desk"));
        assert_eq!((records.edition, records.looks_daily, &records.plugins), (5, true, &older.plugins));
        file.store(&records, &Disk::default());
        assert_eq!(load(&computer.opened_from("elsewhere")).1, records);
        records.plugins.remove(ID);
        file.store(&records, &Disk::default());
        assert_eq!(load(&computer.opened_from("desk")).1, records, "a plugin that was removed is not accepted again");
    }

    #[test]
    fn what_was_left_beside_the_program_is_taken_too() {
        let computer = Computer::new("beside");
        let mut older = Records::default();
        accepted(&mut older, ID);
        computer.leave("program/cache/plugins.json", &serde_json::to_string(&older).expect("json"));
        assert_eq!(load(&computer.opened_from("elsewhere")).1.plugins, older.plugins);
    }

    #[test]
    fn the_demo_hotel_and_who_writes_plugins_leave_nothing() {
        let computer = Computer::new("demo");
        let (mut file, mut records) = load(&computer.opened_from("program"));
        accepted(&mut records, ID);
        file.store(&records, &Disk::default());
        let before = computer.everything();
        let text = std::fs::read(&before[0]).expect("what is known");
        let settings = computer.opened_from("program");
        let demo = Settings { demo: true, ..settings.clone() };
        let writing = Settings { writes_plugins: true, ..settings.clone() };
        let forgetful = Settings { cache_dir: None, ..settings };
        for (settings, known) in [(demo, 1), (writing, 0), (forgetful, 0)] {
            let (mut file, mut records) = load(&settings);
            assert_eq!(records.plugins.len(), known);
            accepted(&mut records, "bell");
            file.store(&records, &Disk::default());
            assert_eq!(computer.everything(), before);
            assert_eq!(std::fs::read(&before[0]).expect("what is known"), text);
        }
    }
}
