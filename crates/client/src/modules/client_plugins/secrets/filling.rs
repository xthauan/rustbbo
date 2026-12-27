use platform::http::Call;
use plugin_host::{About, Place};
use plugins::api::{Body, Request};
use plugins::hosts::{SCHEME, host_of};
use plugins::requests::{self, SECRET_IN_PATH, escaped};
use serde_json::{Map, Value};

use super::hidden::Hidden;
use super::signing::{base64, hex, hmac_sha256};
use super::table::Secrets;
use crate::modules::client_plugins::kept::outgoing;

const AUTHORIZATION: &str = "Authorization";
const BASIC: &str = "Basic ";

pub struct Filled {
    pub call: Call,
    pub host: String,
    pub hidden: Vec<String>,
}

fn unescaped(part: &str) -> String {
    part.replace("~1", "/").replace("~0", "~")
}

fn set_field(json: &str, pointer: &str, value: &str) -> Result<String, String> {
    let mut whole: Value =
        serde_json::from_str(json).map_err(|_| "the body is not JSON, and the secret goes in one of its fields".to_owned())?;
    let mut at = &mut whole;
    for part in pointer.split('/').skip(1).map(unescaped) {
        if !at.is_object() {
            return Err(format!("the body has no object where the field {pointer} goes"));
        }
        let Some(object) = at.as_object_mut() else { return Err(format!("the body has no object where the field {pointer} goes")) };
        at = object.entry(part).or_insert_with(|| Value::Object(Map::new()));
    }
    *at = Value::String(value.to_owned());
    serde_json::to_string(&whole).map_err(|e| e.to_string())
}

fn in_the_path(address: &str) -> bool {
    let rest = address.strip_prefix(SCHEME).unwrap_or_default();
    let path = rest.split(['?', '#']).next().unwrap_or_default();
    let host_ends = path.find('/').unwrap_or(path.len());
    address.matches(SECRET_IN_PATH).count() == 1 && path[host_ends..].contains(SECRET_IN_PATH)
}

fn put_header(call: &mut Call, name: &str, value: String) {
    call.headers.retain(|(known, _)| !known.eq_ignore_ascii_case(name));
    call.headers.push((name.to_owned(), value));
}

pub fn fill(request: &Request, about: &About, secrets: &Secrets) -> Result<Filled, String> {
    if let Some(why) = requests::refusal(request).or_else(|| requests::host_refusal(request, about.hosts())) {
        return Err(why);
    }
    let Some(name) = &request.secret else {
        let host = host_of(&request.address)?.to_owned();
        return Ok(Filled { call: outgoing::call(request, &request.address), host, hidden: Vec::new() });
    };
    let Some(secret) = about.secret(name) else {
        return Err(format!("write [package.metadata.plugin.secrets.{name}] in Cargo.toml, with its name, its hosts and where it goes"));
    };
    let place = secret.place(name).map_err(|e| e.to_string())?;
    let value: &Hidden =
        secrets.value(name).ok_or_else(|| format!("the player has not written the secret {name}: ask for it with Secrets.ask"))?;
    let value = value.expose();
    let address = match place {
        Place::Address if !request.address.is_empty() => return Err(format!("{name} is an address: send it with Request::post_to_secret")),
        Place::Address => value,
        _ if request.address.is_empty() => return Err(format!("{name} is not an address: give the request one")),
        _ => request.address.as_str(),
    };
    let host = host_of(address).map_err(|_| format!("the address kept in {name} cannot be asked for"))?.to_owned();
    if !secret.goes_to(&host) {
        return Err(format!("the secret {name} does not go to {host}"));
    }
    let has_hole = request.address.contains(SECRET_IN_PATH);
    if has_hole != (place == Place::Path) {
        return Err(format!("{SECRET_IN_PATH} goes once in the path of the address, and only for a secret with path = true"));
    }
    let mut hidden = vec![value.to_owned()];
    let mut call = match place {
        Place::Path => {
            if !in_the_path(&request.address) {
                return Err(format!("{SECRET_IN_PATH} goes once in the path of the address, not in its host or its query"));
            }
            let written = escaped(value);
            hidden.push(written.clone());
            outgoing::call(request, &request.address.replace(SECRET_IN_PATH, &written))
        }
        _ => outgoing::call(request, address),
    };
    match &place {
        Place::Header { name, prefix } => put_header(&mut call, name, format!("{prefix}{value}")),
        Place::Basic => {
            let written = base64(value.as_bytes());
            hidden.push(written.clone());
            put_header(&mut call, AUTHORIZATION, format!("{BASIC}{written}"));
        }
        Place::Field(pointer) => {
            let Some(Body::Json(json)) = &request.body else {
                return Err(format!("the secret {name} goes in the JSON it sends: add .json(…)"));
            };
            call.body = set_field(json, pointer, value)?.into_bytes();
        }
        Place::Sign { name, prefix } => {
            let signature = hex(&hmac_sha256(value.as_bytes(), &call.body));
            put_header(&mut call, name, format!("{prefix}{signature}"));
        }
        Place::Path | Place::Address => {}
    }
    if place == Place::Address {
        hidden.push(address.to_owned());
    }
    Ok(Filled { call, host, hidden })
}

#[cfg(test)]
mod tests {
    use plugin_host::{Reason, SecretUse, Texts};

    use super::*;
    use crate::modules::client_plugins::secrets::table::Origin;

    const API: &str = "api.example.com";
    const HOOKS: &str = "hooks.example.com";

    fn secret(change: impl FnOnce(&mut SecretUse)) -> SecretUse {
        let mut secret = SecretUse { name: [("en".into(), "Key".into())].into(), hosts: vec![API.into()], ..SecretUse::default() };
        change(&mut secret);
        secret
    }

    fn about(secrets: Vec<(&str, SecretUse)>) -> About {
        let web = Reason { why: Texts::new(), hosts: vec![API.into(), HOOKS.into()] };
        let secrets = secrets.into_iter().map(|(name, secret)| (name.to_owned(), secret)).collect();
        About { id: "logger".into(), permissions: [("web".into(), web)].into(), secrets, ..About::default() }
    }

    fn kept(values: &[(&str, &str)]) -> Secrets {
        let mut secrets = Secrets::empty(Origin::Shop);
        for (name, value) in values {
            secrets.keep(name, Hidden::new((*value).to_owned()));
        }
        secrets
    }

    fn header<'a>(call: &'a Call, name: &str) -> Option<&'a str> {
        call.headers.iter().find(|(known, _)| known == name).map(|(_, value)| value.as_str())
    }

    #[test]
    fn a_header_secret_goes_in_its_header_with_its_prefix() {
        let about = about(vec![("bot", secret(|s| (s.header, s.prefix) = (Some(AUTHORIZATION.into()), Some("Bot ".into()))))]);
        let request = Request::get("https://api.example.com/me").secret("bot");
        let filled = fill(&request, &about, &kept(&[("bot", "MTA.abc")])).expect("a request");
        assert_eq!((header(&filled.call, AUTHORIZATION), filled.host.as_str()), (Some("Bot MTA.abc"), API));
        assert!(fill(&request, &about, &kept(&[])).is_err_and(|why| why.contains("Secrets.ask")));
        let other = Request::get("https://hooks.example.com/me").secret("bot");
        assert!(fill(&other, &about, &kept(&[("bot", "x")])).is_err_and(|why| why.contains("does not go to hooks.example.com")));
        let undeclared = Request::get("https://api.example.com/me").secret("key");
        assert!(fill(&undeclared, &about, &kept(&[("key", "x")])).is_err_and(|why| why.contains("secrets.key")));
    }

    #[test]
    fn an_address_secret_is_the_address_and_is_never_told() {
        let about = about(vec![("log", secret(|s| (s.address, s.hosts) = (true, vec![HOOKS.into()])))]);
        let hook = "https://hooks.example.com/api/1/abc";
        let filled =
            fill(&Request::post_to_secret("log").query("wait", "true").json(&1), &about, &kept(&[("log", hook)])).expect("a request");
        assert_eq!(filled.call.url, format!("{hook}?wait=true"));
        assert!(filled.hidden.iter().any(|hidden| hidden == hook));
        let elsewhere = kept(&[("log", "https://api.example.com/x")]);
        assert!(fill(&Request::post_to_secret("log"), &about, &elsewhere).is_err());
        assert!(fill(&Request::post("https://hooks.example.com/x").secret("log"), &about, &kept(&[("log", hook)])).is_err());
    }

    #[test]
    fn a_path_secret_takes_the_place_of_its_hole_only_in_the_path() {
        let about = about(vec![("bot", secret(|s| s.path = true))]);
        let fine = Request::post("https://api.example.com/bot{secret}/send").secret("bot");
        assert_eq!(fill(&fine, &about, &kept(&[("bot", "12:ab")])).expect("a request").call.url, "https://api.example.com/bot12%3Aab/send");
        for address in ["https://api.example.com/a?k={secret}", "https://api.example.com/{secret}/{secret}", "https://api.example.com/a"] {
            assert!(fill(&Request::get(address).secret("bot"), &about, &kept(&[("bot", "x")])).is_err(), "{address}");
        }
        let header = self::about(vec![("bot", secret(|s| s.header = Some("X-Key".into())))]);
        assert!(fill(&Request::get("https://api.example.com/{secret}").secret("bot"), &header, &kept(&[("bot", "x")])).is_err());
    }

    #[test]
    fn basic_field_and_signature_secrets_go_where_they_say() {
        let about = about(vec![
            ("login", secret(|s| s.basic = true)),
            ("key", secret(|s| s.field = Some("/auth/key".into()))),
            ("signing", secret(|s| (s.sign, s.prefix) = (Some("X-Signature".into()), Some("sha256=".into())))),
        ]);
        let secrets = kept(&[("login", "pip:pw"), ("key", "k1"), ("signing", "Jefe")]);
        let basic = fill(&Request::get("https://api.example.com/").secret("login"), &about, &secrets).expect("a request");
        assert_eq!(header(&basic.call, AUTHORIZATION), Some("Basic cGlwOnB3"));
        let sent = Request::post("https://api.example.com/").json(&serde_json::json!({ "auth": { "key": "mine" }, "a": 1 })).secret("key");
        let field = fill(&sent, &about, &secrets).expect("a request");
        assert_eq!(String::from_utf8_lossy(&field.call.body), r#"{"a":1,"auth":{"key":"k1"}}"#);
        assert!(fill(&Request::post("https://api.example.com/").text("x").secret("key"), &about, &secrets).is_err());
        let signed =
            fill(&Request::post("https://api.example.com/").text("what do ya want for nothing?").secret("signing"), &about, &secrets);
        let expected = "sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
        assert_eq!(header(&signed.expect("a request").call, "X-Signature"), Some(expected));
    }

    #[test]
    fn a_plugin_cannot_write_the_header_of_its_secret_itself() {
        let about = about(vec![("ua", secret(|s| s.header = Some("User-Agent".into())))]);
        let request = Request::get("https://api.example.com/").header("User-Agent", "mine").secret("ua");
        let filled = fill(&request, &about, &kept(&[("ua", "kept")])).expect("a request");
        assert_eq!(filled.call.headers.iter().filter(|(name, _)| name == "User-Agent").count(), 1);
        assert_eq!(header(&filled.call, "User-Agent"), Some("kept"));
    }
}
