use plugins::hosts::host_of;
use plugins::requests::{is_forbidden_header, is_header_name, is_header_value};
use serde::{Deserialize, Serialize};

use crate::about::{About, AboutError, Shape, Texts, check_count, check_texts, is_page};
use crate::reason::{is_name, link_in};

const MOST_SECRETS: usize = 8;
const LONGEST_SECRET_NAME: usize = 60;
const LONGEST_POINTER: usize = 200;
const LONGEST_PREFIX: usize = 40;
const LONGEST_HELP: usize = 200;
const DEFAULT_LONGEST: usize = 512;
const MOST_LONGEST: usize = 4_096;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecretShape {
    #[default]
    Token,
    Text,
    Address,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    Header { name: String, prefix: String },
    Basic,
    Path,
    Address,
    Field(String),
    Sign { name: String, prefix: String },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretUse {
    pub name: Texts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub basic: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub path: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub address: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shape: Option<SecretShape>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub longest: Option<usize>,
}

fn is_pointer(pointer: &str) -> bool {
    let escapes_well = pointer.split('~').skip(1).all(|after| after.starts_with(['0', '1']));
    pointer.starts_with('/') && pointer.len() <= LONGEST_POINTER && escapes_well && pointer.bytes().all(|b| b.is_ascii_graphic())
}

fn is_token(value: &str) -> bool {
    value.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
}

impl SecretUse {
    fn wrong(name: &str, why: impl Into<String>) -> AboutError {
        AboutError::SecretPlace { name: name.to_owned(), why: why.into() }
    }

    pub fn place(&self, name: &str) -> Result<Place, AboutError> {
        let prefix = || self.prefix.clone().unwrap_or_default();
        let mut places = Vec::new();
        if let Some(header) = &self.header {
            places.push(Place::Header { name: header.clone(), prefix: prefix() });
        }
        if self.basic {
            places.push(Place::Basic);
        }
        if self.path {
            places.push(Place::Path);
        }
        if self.address {
            places.push(Place::Address);
        }
        if let Some(field) = &self.field {
            places.push(Place::Field(field.clone()));
        }
        if let Some(sign) = &self.sign {
            places.push(Place::Sign { name: sign.clone(), prefix: prefix() });
        }
        match places.len() {
            0 => Err(Self::wrong(name, "has to say where it goes: header, basic, path, address, field or sign")),
            1 => Ok(places.remove(0)),
            _ => Err(Self::wrong(name, "says more than one place where it goes")),
        }
    }

    pub fn shape(&self) -> SecretShape {
        if self.address { SecretShape::Address } else { self.shape.unwrap_or_default() }
    }

    pub fn longest(&self) -> usize {
        self.longest.unwrap_or(DEFAULT_LONGEST)
    }

    pub fn fits(&self, value: &str) -> bool {
        let is_ascii_line = value.bytes().all(|b| (b' '..=b'~').contains(&b));
        let has_room = !value.is_empty() && value.chars().count() <= self.longest();
        let is_shaped = match self.shape() {
            SecretShape::Token => is_token(value),
            SecretShape::Text => is_ascii_line && !value.starts_with(' ') && !value.ends_with(' '),
            SecretShape::Address => host_of(value).is_ok_and(|host| self.hosts.iter().any(|allowed| allowed == host)),
        };
        let is_basic = !self.basic || value.split_once(':').is_some_and(|(user, _)| !user.is_empty());
        has_room && is_shaped && is_basic
    }

    pub fn goes_to(&self, host: &str) -> bool {
        self.hosts.iter().any(|allowed| allowed == host)
    }

    fn check(&self, name: &str, web: &[String]) -> Result<(), AboutError> {
        if !is_name(name) {
            return Err(AboutError::Secret(name.escape_debug().to_string()));
        }
        check_texts("name of a secret", &self.name, LONGEST_SECRET_NAME, Shape::Line)?;
        if self.name.is_empty() {
            return Err(AboutError::Empty("name of a secret"));
        }
        if let Some(link) = self.name.values().find_map(|text| link_in(text)) {
            return Err(AboutError::Link(link.to_owned()));
        }
        match &self.help {
            Some(help) if help.len() > LONGEST_HELP || !is_page(help) => return Err(AboutError::Page(help.clone())),
            _ => {}
        }
        if self.hosts.is_empty() {
            return Err(Self::wrong(name, "has no hosts: write the hosts of web where it may go"));
        }
        if let Some(host) = self.hosts.iter().find(|host| !web.contains(host)) {
            return Err(AboutError::SecretHost(name.to_owned(), host.clone()));
        }
        match self.place(name)? {
            Place::Header { name: header, .. } | Place::Sign { name: header, .. } => {
                if !is_header_name(&header) || is_forbidden_header(&header) {
                    return Err(Self::wrong(name, format!("cannot go in the header {header}")));
                }
            }
            Place::Field(pointer) if !is_pointer(&pointer) => {
                return Err(Self::wrong(name, format!("goes in the field {pointer:?}, which is not a JSON pointer such as /auth/key")));
            }
            _ => {}
        }
        if let Some(frame) = self.frame.as_ref().filter(|frame| !is_pointer(frame)) {
            return Err(Self::wrong(name, format!("goes in the frame field {frame:?}, which is not a JSON pointer such as /d/token")));
        }
        let prefix = self.prefix.as_deref().unwrap_or_default();
        if prefix.len() > LONGEST_PREFIX || !is_header_value(prefix) {
            return Err(Self::wrong(name, format!("has a prefix longer than {LONGEST_PREFIX} letters or that cannot go in a header")));
        }
        if self.prefix.is_some() && self.header.is_none() && self.sign.is_none() {
            return Err(Self::wrong(name, "has a prefix, and only header and sign have one"));
        }
        if !(1..=MOST_LONGEST).contains(&self.longest()) {
            return Err(Self::wrong(name, format!("can be at most {MOST_LONGEST} letters long")));
        }
        if self.address && self.shape.is_some_and(|shape| shape != SecretShape::Address) {
            return Err(Self::wrong(name, "is an address, and its shape can only be address"));
        }
        Ok(())
    }
}

impl About {
    pub(crate) fn check_secrets(&self) -> Result<(), AboutError> {
        check_count("secrets", self.secrets.len(), MOST_SECRETS)?;
        self.secrets.iter().try_for_each(|(name, secret)| secret.check(name, self.hosts()))
    }

    pub fn secret(&self, name: &str) -> Option<&SecretUse> {
        self.secrets.get(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reason::Reason;

    fn texts(text: &str) -> Texts {
        [("en".to_owned(), text.to_owned())].into()
    }

    fn bot() -> SecretUse {
        SecretUse {
            name: texts("Bot token"),
            hosts: vec!["api.example.com".into()],
            header: Some("Authorization".into()),
            prefix: Some("Bot ".into()),
            ..SecretUse::default()
        }
    }

    fn with(secret: SecretUse) -> About {
        let web = Reason { why: Texts::new(), hosts: vec!["api.example.com".into(), "hooks.example.com".into()] };
        About {
            id: "logger".into(),
            version: "1.0.0".into(),
            name: texts("Logger"),
            permissions: [("web".to_owned(), web)].into(),
            secrets: [("bot".to_owned(), secret)].into(),
            ..About::default()
        }
    }

    #[test]
    fn a_secret_says_once_where_it_goes() {
        assert_eq!(with(bot()).check(), Ok(()));
        assert_eq!(bot().place("bot"), Ok(Place::Header { name: "Authorization".into(), prefix: "Bot ".into() }));
        let hook = SecretUse { header: None, prefix: None, address: true, hosts: vec!["hooks.example.com".into()], ..bot() };
        assert_eq!((with(hook.clone()).check(), hook.place("bot"), hook.shape()), (Ok(()), Ok(Place::Address), SecretShape::Address));
        let nowhere = SecretUse { header: None, prefix: None, ..bot() };
        let twice = SecretUse { basic: true, ..bot() };
        for wrong in [nowhere, twice] {
            assert!(matches!(with(wrong).check(), Err(AboutError::SecretPlace { .. })));
        }
    }

    #[test]
    fn a_secret_goes_only_to_hosts_of_the_web_and_never_where_it_could_travel_elsewhere() {
        let elsewhere = SecretUse { hosts: vec!["other.example".into()], ..bot() };
        assert_eq!(with(elsewhere).check(), Err(AboutError::SecretHost("bot".into(), "other.example".into())));
        let empty = SecretUse { hosts: Vec::new(), ..bot() };
        assert!(matches!(with(empty).check(), Err(AboutError::SecretPlace { .. })));
        for header in ["Host", "Cookie", "Proxy-Authorization", "X-Forwarded-Host", "Content-Length", "a b"] {
            let wrong = SecretUse { header: Some(header.into()), ..bot() };
            assert!(matches!(with(wrong).check(), Err(AboutError::SecretPlace { .. })), "{header}");
        }
        let field = SecretUse { header: None, prefix: None, field: Some("auth/key".into()), ..bot() };
        assert!(matches!(with(field).check(), Err(AboutError::SecretPlace { .. })));
        let fine = SecretUse { header: None, prefix: None, field: Some("/auth/a~1b".into()), frame: Some("/d/token".into()), ..bot() };
        assert_eq!(with(fine).check(), Ok(()));
    }

    #[test]
    fn a_secret_has_a_plain_name_and_says_what_it_is_without_links() {
        let mut about = with(bot());
        about.secrets = [("Bot".to_owned(), bot())].into();
        assert_eq!(about.check(), Err(AboutError::Secret("Bot".into())));
        let linked = SecretUse { name: texts("Token from example.com"), ..bot() };
        assert!(matches!(with(linked).check(), Err(AboutError::Link(_))));
        let unnamed = SecretUse { name: Texts::new(), ..bot() };
        assert_eq!(with(unnamed).check(), Err(AboutError::Empty("name of a secret")));
        let many = (0..=MOST_SECRETS).map(|n| (format!("s{n}"), bot())).collect();
        assert!(matches!(About { secrets: many, ..with(bot()) }.check(), Err(AboutError::TooMany { what: "secrets", .. })));
    }

    #[test]
    fn what_the_player_writes_has_to_fit_its_shape() {
        assert!(bot().fits("MTA.abc-DEF_123") && !bot().fits("has space") && !bot().fits(""));
        assert!(!SecretUse { longest: Some(3), ..bot() }.fits("abcd"));
        let text = SecretUse { shape: Some(SecretShape::Text), ..bot() };
        assert!(text.fits("pass word!") && !text.fits("tab\there") && !text.fits("ñ"));
        let hook = SecretUse { address: true, header: None, prefix: None, hosts: vec!["hooks.example.com".into()], ..bot() };
        assert!(
            hook.fits("https://hooks.example.com/api/1/abc")
                && !hook.fits("https://evil.example/x")
                && !hook.fits("http://hooks.example.com")
        );
        let basic = SecretUse { basic: true, header: None, prefix: None, shape: Some(SecretShape::Text), ..bot() };
        assert!(basic.fits("pip:secret") && !basic.fits(":secret") && !basic.fits("pip"));
    }

    #[test]
    fn a_description_of_an_older_client_reads_without_secrets() {
        let about: About = serde_json::from_str(r#"{"id":"a","version":"1","name":{"en":"A"}}"#).expect("a description");
        assert!(about.secrets.is_empty());
        let written = serde_json::to_string(&with(bot())).expect("its text");
        let read: About = serde_json::from_str(&written).expect("the same description");
        assert_eq!(read, with(bot()));
    }
}
