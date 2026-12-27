use super::Client;
use super::language::file;
use super::world::World;
use crate::api::{Call, Request, WebCall};
use crate::events::{Answer, SecretChanged, WebPage, WebReply};
use crate::hosts;
use crate::program::Program;
use crate::requests;

const PLUGIN: &str = "[package.metadata.plugin";
const SECRETS: &str = "[package.metadata.plugin.secrets.";
const HOSTS: &str = "hosts";

fn hosts_in(section: &str) -> Option<Vec<String>> {
    let is_alone = |before: &str| !before.ends_with(|letter: char| letter.is_alphanumeric() || matches!(letter, '_' | '-' | '"'));
    let written = section.match_indices(HOSTS).filter(|(at, _)| is_alone(&section[..*at]));
    let mut values =
        written.filter_map(|(at, _)| section[at + HOSTS.len()..].trim_start().strip_prefix('=')?.trim_start().strip_prefix('['));
    let list = values.next()?.split(']').next()?;
    Some(list.split('"').skip(1).step_by(2).map(str::to_owned).collect())
}

fn sections(manifest: &str) -> Vec<String> {
    let lines: Vec<&str> = manifest.lines().filter(|line| !line.trim_start().starts_with('#')).collect();
    let text = lines.join("\n");
    text.split("\n[").map(|section| format!("[{section}")).filter(|section| section.starts_with(PLUGIN)).collect()
}

fn declared(manifest: &str) -> Option<Vec<String>> {
    let own = sections(manifest);
    if own.is_empty() {
        return None;
    }
    Some(own.iter().filter(|section| !section.starts_with(SECRETS)).find_map(|section| hosts_in(section)).unwrap_or_default())
}

struct Declared {
    hosts: Vec<String>,
    is_address: bool,
}

fn secret(manifest: &str, name: &str) -> Option<Declared> {
    let head = format!("{SECRETS}{name}]");
    let section = sections(manifest).into_iter().find(|section| section.starts_with(&head))?;
    let is_address = section.lines().any(|line| line.split('=').map(str::trim).collect::<Vec<_>>() == ["address", "true"]);
    Some(Declared { hosts: hosts_in(&section).unwrap_or_default(), is_address })
}

fn request_refusal(request: &Request, manifest: &str) -> Option<String> {
    let hosts = declared(manifest)?;
    if let Some(why) = requests::refusal(request).or_else(|| requests::host_refusal(request, &hosts)) {
        return Some(why);
    }
    let name = request.secret.as_deref()?;
    let Some(secret) = secret(manifest, name) else {
        return Some(format!("write [package.metadata.plugin.secrets.{name}] in Cargo.toml, with its name, its hosts and where it goes"));
    };
    if request.address.is_empty() {
        return (!secret.is_address).then(|| format!("{name} is not an address: write address = true in its section, or give the request one"));
    }
    if secret.is_address {
        return Some(format!("{name} is an address: send it with Request::post_to_secret(\"{name}\") and the others"));
    }
    let host = hosts::host_of(&request.address).ok()?;
    (!secret.hosts.iter().any(|allowed| allowed == host)).then(|| format!("the secret {name} does not go to {host}: add \"{host}\" to its hosts"))
}

impl World {
    /// Why the plugin cannot ask for the page of this call, if it asks for one.
    pub fn page_refusal(&self, call: &Call) -> Option<String> {
        let manifest = || std::fs::read_to_string(file("Cargo.toml")).ok();
        match call {
            Call::Web(WebCall::Ask { address } | WebCall::SendJson { address, .. }) => {
                let hosts = declared(&manifest()?)?;
                hosts::refusal(address, &hosts).map(|why| format!("the plugin cannot ask for {address}: {why}"))
            }
            Call::Web(WebCall::Request { request }) => {
                let address = requests::told_address(request);
                request_refusal(request, &manifest()?).map(|why| format!("the plugin cannot send its request to {address}: {why}"))
            }
            _ => None,
        }
    }
}

impl<P: Program> Client<P> {
    /// A page the plugin asked for answers this: `client.page_answers("https://example.com/prices", "[1, 2]")`.
    #[track_caller]
    pub fn page_answers(&mut self, address: &str, text: &str) {
        self.answer_page(address, Answer::Fine(text.as_bytes().to_vec()));
    }

    /// A page the plugin asked for says no, with a number: 404 when it does not exist.
    #[track_caller]
    pub fn page_refuses(&mut self, address: &str, number: u16) {
        self.answer_page(address, Answer::Refused(number));
    }

    /// A page the plugin asked for never answers, as when there is no internet.
    #[track_caller]
    pub fn page_fails(&mut self, address: &str) {
        self.answer_page(address, Answer::Failed("there is no internet".to_owned()));
    }

    /// A request the plugin sent with `Web.request` answers this: `client.page_replies("https://example.com/a", reply)`. Its address
    /// is `secret:<name>` when it went to the address a secret keeps.
    #[track_caller]
    pub fn page_replies(&mut self, address: &str, reply: WebReply) {
        let mut world = self.world();
        let at = world.replies.iter().position(|(asked, _)| asked == address);
        let waiting: Vec<&str> = world.replies.iter().map(|(asked, _)| asked.as_str()).collect();
        let asked = if waiting.is_empty() { "nothing".to_owned() } else { waiting.join(", ") };
        let tag = at.map(|at| world.replies.remove(at).1);
        drop(world);
        assert!(tag.is_some(), "the plugin has not sent a request to {address}. It waits for {asked}");
        self.happens(WebReply { address: address.to_owned(), tag: tag.unwrap_or_default(), ..reply });
    }

    /// A request the plugin sent answers with a number and a text of JSON: `client.page_replies_json(address, 429, "{}")`.
    #[track_caller]
    pub fn page_replies_json(&mut self, address: &str, status: u16, json: &str) {
        let headers = vec![("content-type".to_owned(), "application/json".to_owned())];
        self.page_replies(address, WebReply { status, body: json.as_bytes().to_vec(), headers, ..WebReply::default() });
    }

    /// The player has written this secret of the plugin. A test never needs its value.
    pub fn has_secret(&mut self, name: &str) {
        let mut world = self.world();
        if !world.secrets.iter().any(|known| known == name) {
            world.secrets.push(name.to_owned());
        }
        drop(world);
        self.happens(SecretChanged { name: name.to_owned(), is_set: true });
    }

    /// The page of a secret refused it as wrong, and the client stopped using it.
    pub fn secret_is_wrong(&mut self, name: &str) {
        self.world().secrets.retain(|known| known != name);
        self.happens(SecretChanged { name: name.to_owned(), is_set: false });
    }

    #[track_caller]
    fn answer_page(&mut self, address: &str, answer: Answer) {
        let mut world = self.world();
        let at = world.pages.iter().position(|asked| asked == address);
        let asked = if world.pages.is_empty() { "nothing".to_owned() } else { world.pages.join(", ") };
        let _ = at.map(|at| world.pages.remove(at));
        drop(world);
        assert!(at.is_some(), "the plugin has not asked for {address}. It waits for {asked}");
        self.happens(WebPage { address: address.to_owned(), answer });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hosts_are_read_from_the_manifest() {
        let manifest = |more: &str| format!("[package]\nname = \"x\"\n\n{PLUGIN}]\nicon = \"a.png\"\n{more}\n\n[lib]\nhosts = [\"no\"]\n");
        let expected = || Some(vec!["a.com".to_owned(), "b.com".to_owned()]);
        for written in [
            "permissions = { chat = true, web = { hosts = [\"a.com\", \"b.com\"] } }",
            "\n[package.metadata.plugin.permissions]\nweb = { en = \"The prices\", hosts = [\n  \"a.com\",\n  \"b.com\",\n] }",
            "\n[package.metadata.plugin.permissions.web]\n# hosts = [\"old.com\"]\nhosts=[\"a.com\",\"b.com\"]",
        ] {
            assert_eq!(declared(&manifest(written)), expected(), "{written}");
        }
        assert_eq!(declared(&manifest("permissions = [\"chat\"]\ndescription = { en = \"Two hosts\" }")), Some(Vec::new()));
        assert_eq!(declared("[package]\nname = \"x\""), None);
    }

    #[test]
    fn a_secret_goes_only_to_its_hosts_and_where_it_says() {
        let manifest = "[package]\nname = \"x\"\n\n[package.metadata.plugin.secrets.bot]\nhosts = [\"api.a.com\"]\nheader = \"Authorization\"\n\n\
            [package.metadata.plugin.permissions]\nweb = { hosts = [\"api.a.com\", \"b.com\"] }\n\n\
            [package.metadata.plugin.secrets.log]\nhosts = [\"b.com\"]\naddress = true\n";
        assert_eq!(declared(manifest), Some(vec!["api.a.com".to_owned(), "b.com".to_owned()]));
        assert_eq!(request_refusal(&Request::get("https://api.a.com/me").secret("bot"), manifest), None);
        assert_eq!(request_refusal(&Request::post_to_secret("log").json(&1), manifest), None);
        let refused = |request: Request, part: &str| {
            let why = request_refusal(&request, manifest);
            assert!(why.as_deref().is_some_and(|why| why.contains(part)), "{why:?}");
        };
        refused(Request::get("https://b.com/me").secret("bot"), "does not go to b.com");
        refused(Request::get("https://api.a.com/me").secret("other"), "secrets.other");
        refused(Request::post_to_secret("bot"), "is not an address");
        refused(Request::post("https://b.com").secret("log"), "post_to_secret");
        refused(Request::get("https://c.com"), "add \"c.com\"");
    }
}
