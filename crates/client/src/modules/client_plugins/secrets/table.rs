use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use super::hidden::Hidden;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Shop,
    File,
    Folder,
}

#[derive(Serialize, Deserialize)]
struct Written {
    origin: Origin,
    values: BTreeMap<String, String>,
}

impl Drop for Written {
    fn drop(&mut self) {
        self.values.values_mut().for_each(Zeroize::zeroize);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opened {
    Kept,
    Unreadable,
    OfAnotherOrigin,
}

#[derive(Debug)]
pub struct Secrets {
    origin: Origin,
    values: BTreeMap<String, Hidden>,
    wrong: BTreeSet<String>,
}

impl Secrets {
    pub fn empty(origin: Origin) -> Self {
        Self { origin, values: BTreeMap::new(), wrong: BTreeSet::new() }
    }

    pub fn open(sealed: Option<&[u8]>, origin: Origin) -> (Self, Opened) {
        let Some(sealed) = sealed else { return (Self::empty(origin), Opened::Kept) };
        let opened = platform::vault::open(sealed);
        let written = opened.as_deref().and_then(|bytes| serde_json::from_slice::<Written>(bytes).ok());
        if let Some(mut bytes) = opened {
            bytes.zeroize();
        }
        match written {
            None => (Self::empty(origin), Opened::Unreadable),
            Some(written) if written.origin != origin => (Self::empty(origin), Opened::OfAnotherOrigin),
            Some(mut written) => {
                let values = std::mem::take(&mut written.values).into_iter().map(|(name, value)| (name, Hidden::new(value))).collect();
                (Self { origin, values, wrong: BTreeSet::new() }, Opened::Kept)
            }
        }
    }

    pub fn sealed(&self) -> Option<Vec<u8>> {
        if self.values.is_empty() {
            return None;
        }
        let values = self.values.iter().map(|(name, value)| (name.clone(), value.expose().to_owned())).collect();
        let written = Written { origin: self.origin, values };
        let mut plain = serde_json::to_vec(&written).ok()?;
        let sealed = platform::vault::seal(&plain);
        plain.zeroize();
        sealed
    }

    pub fn is_set(&self, name: &str) -> bool {
        self.values.contains_key(name) && !self.wrong.contains(name)
    }

    pub fn is_wrong(&self, name: &str) -> bool {
        self.wrong.contains(name)
    }

    pub fn value(&self, name: &str) -> Option<&Hidden> {
        self.values.get(name).filter(|_| !self.wrong.contains(name))
    }

    pub fn keep(&mut self, name: &str, value: Hidden) {
        self.wrong.remove(name);
        self.values.insert(name.to_owned(), value);
    }

    pub fn forget(&mut self, name: &str) -> bool {
        self.wrong.remove(name);
        self.values.remove(name).is_some()
    }

    pub fn mark_wrong(&mut self, name: &str) -> bool {
        self.values.contains_key(name) && self.wrong.insert(name.to_owned())
    }

    pub fn keep_only(&mut self, declared: impl Fn(&str) -> bool) {
        self.values.retain(|name, _| declared(name));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_kept_sealed_and_only_for_the_same_origin() {
        let mut secrets = Secrets::empty(Origin::Shop);
        assert_eq!(secrets.sealed(), None);
        secrets.keep("bot", Hidden::new("MTA.abc".into()));
        let sealed = secrets.sealed().expect("something to keep");
        if platform::vault::IS_PROTECTED {
            assert!(!sealed.windows(3).any(|part| part == b"MTA"));
        }
        let (again, opened) = Secrets::open(Some(&sealed), Origin::Shop);
        assert_eq!((opened, again.value("bot").map(Hidden::expose)), (Opened::Kept, Some("MTA.abc")));
        let (stranger, opened) = Secrets::open(Some(&sealed), Origin::File);
        assert_eq!((opened, stranger.is_set("bot")), (Opened::OfAnotherOrigin, false));
        let (broken, opened) = Secrets::open(Some(b"not sealed"), Origin::Shop);
        assert_eq!((opened, broken.is_set("bot")), (Opened::Unreadable, false));
    }

    #[test]
    fn a_wrong_secret_is_not_used_until_it_is_written_again() {
        let mut secrets = Secrets::empty(Origin::Folder);
        assert!(!secrets.mark_wrong("bot"));
        secrets.keep("bot", Hidden::new("x".into()));
        assert!(secrets.mark_wrong("bot") && !secrets.mark_wrong("bot"));
        assert!(!secrets.is_set("bot") && secrets.is_wrong("bot") && secrets.value("bot").is_none());
        secrets.keep("bot", Hidden::new("y".into()));
        assert!(secrets.is_set("bot"));
        secrets.keep_only(|name| name != "bot");
        assert!(!secrets.is_set("bot") && !secrets.forget("bot"));
    }
}
