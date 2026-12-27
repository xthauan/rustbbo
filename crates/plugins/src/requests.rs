//! What a whole request of a plugin may carry, the same in the client and in the pretend one of the tests.

use crate::api::{Method, Request};
use crate::hosts;

/// The text a path secret takes the place of.
pub const SECRET_IN_PATH: &str = "{secret}";
/// How the address of a reply reads when the request went to the address a secret keeps.
pub const SECRET_ADDRESS: &str = "secret:";
/// The bytes of the largest body a plugin sends.
pub const LARGEST_BODY: usize = 256 << 10;
/// The most headers of its own a request has.
pub const MOST_HEADERS: usize = 16;
/// The most names of the query a request has.
pub const MOST_QUERY: usize = 32;
/// The letters of the longest tag.
pub const LONGEST_TAG: usize = 200;
/// The letters of the longest header a plugin writes.
pub const LONGEST_HEADER: usize = 512;

const OWN_HEADERS: [&str; 5] = ["accept", "user-agent", "if-none-match", "if-modified-since", "x-audit-log-reason"];
const READABLE: [&str; 5] = ["content-type", "retry-after", "etag", "last-modified", "location"];
const READABLE_FAMILY: &str = "x-ratelimit-";
const FORBIDDEN: [&str; 17] = [
    "host",
    "cookie",
    "cookie2",
    "origin",
    "referer",
    "content-length",
    "content-type",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "expect",
    "via",
    "date",
    "accept-encoding",
];
const FORBIDDEN_FAMILIES: [&str; 4] = ["proxy-", "x-forwarded-", "sec-", "access-control-"];

/// Whether a name can be the name of a header.
pub fn is_header_name(name: &str) -> bool {
    let is_token = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    !name.is_empty() && name.len() <= 64 && name.bytes().all(is_token)
}

/// Whether a value can be the value of a header.
pub fn is_header_value(value: &str) -> bool {
    value.len() <= LONGEST_HEADER && value.bytes().all(|b| b == b'\t' || (b' '..=b'~').contains(&b))
}

/// Whether a secret can never go in this header, because it changes where or how the request travels.
pub fn is_forbidden_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    FORBIDDEN.contains(&name.as_str()) || FORBIDDEN_FAMILIES.iter().any(|family| name.starts_with(family))
}

/// Whether a plugin may write this header itself.
pub fn is_own_header(name: &str) -> bool {
    OWN_HEADERS.iter().any(|own| own.eq_ignore_ascii_case(name))
}

/// Whether a plugin may read this header of a reply.
pub fn is_readable_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    READABLE.contains(&name.as_str()) || name.starts_with(READABLE_FAMILY)
}

/// A text written so that it can go after `?` in an address.
pub fn escaped(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            escaped.push(char::from(byte));
        } else {
            escaped.push_str(&format!("%{byte:02X}"));
        }
    }
    escaped
}

/// The address with the query of the request after it.
pub fn with_query(address: &str, query: &[(String, String)]) -> String {
    let mut whole = address.to_owned();
    for (at, (name, value)) in query.iter().enumerate() {
        let joint = if at == 0 && !address.contains('?') { '?' } else { '&' };
        whole.push(joint);
        whole.push_str(&escaped(name));
        whole.push('=');
        whole.push_str(&escaped(value));
    }
    whole
}

/// How the address of the reply to a request reads.
pub fn told_address(request: &Request) -> String {
    match &request.secret {
        Some(secret) if request.address.is_empty() => format!("{SECRET_ADDRESS}{secret}"),
        _ => request.address.clone(),
    }
}

/// Why a request cannot leave, before any secret is looked at.
pub fn refusal(request: &Request) -> Option<String> {
    if request.tag.chars().count() > LONGEST_TAG {
        return Some(format!("its tag has more than {LONGEST_TAG} letters"));
    }
    if request.body.is_some() && !request.method.sends_a_body() {
        let method = match request.method {
            Method::Get => "Request::get",
            _ => "Request::delete",
        };
        return Some(format!("{method} sends nothing: use Request::post, put or patch to send a body"));
    }
    let size = match &request.body {
        Some(crate::api::Body::Json(text) | crate::api::Body::Text(text)) => text.len(),
        None => 0,
    };
    if size > LARGEST_BODY {
        return Some(format!("it sends more than {} KB", LARGEST_BODY >> 10));
    }
    if request.headers.len() > MOST_HEADERS || request.query.len() > MOST_QUERY {
        return Some(format!("it has more than {MOST_HEADERS} headers or {MOST_QUERY} names in the query"));
    }
    if let Some((name, _)) = request.headers.iter().find(|(name, _)| !is_own_header(name)) {
        return Some(format!(
            "a plugin cannot write the header {name}: only Accept, User-Agent, If-None-Match, If-Modified-Since and X-Audit-Log-Reason"
        ));
    }
    if let Some((name, _)) = request.headers.iter().find(|(_, value)| !is_header_value(value)) {
        return Some(format!("the header {name} is longer than {LONGEST_HEADER} letters or has a letter that cannot go in a header"));
    }
    if request.address.contains(SECRET_IN_PATH) && request.secret.is_none() {
        return Some(format!("the address has {SECRET_IN_PATH}: name the secret with .secret(\"…\")"));
    }
    if request.address.is_empty() {
        return request.secret.is_none().then(|| "the request has no address".to_owned());
    }
    hosts::host_of(&request.address).err()
}

/// Why a plugin that declares these hosts cannot send this request to its own address.
pub fn host_refusal(request: &Request, hosts: &[String]) -> Option<String> {
    (!request.address.is_empty()).then(|| hosts::refusal(&request.address, hosts)).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_query_is_escaped_and_joined() {
        let query = [("q".to_owned(), "a b&c".to_owned()), ("n".to_owned(), "ñ".to_owned())];
        assert_eq!(with_query("https://example.com/s", &query), "https://example.com/s?q=a%20b%26c&n=%C3%B1");
        assert_eq!(with_query("https://example.com/s?x=1", &query[..1]), "https://example.com/s?x=1&q=a%20b%26c");
    }

    #[test]
    fn only_some_headers_are_written_and_read() {
        assert!(is_own_header("User-Agent") && is_own_header("accept") && !is_own_header("Authorization"));
        assert!(is_readable_header("Retry-After") && is_readable_header("X-RateLimit-Reset-After") && !is_readable_header("set-cookie"));
        for name in ["Host", "cookie", "Proxy-Authorization", "X-Forwarded-For", "Sec-Fetch-Site", "Content-Length", "Connection"] {
            assert!(is_forbidden_header(name), "{name}");
        }
        assert!(!is_forbidden_header("Authorization") && !is_forbidden_header("X-Api-Key"));
        assert!(is_header_name("X-Api-Key") && !is_header_name("X Api") && !is_header_name("a:b") && !is_header_name(""));
        assert!(is_header_value("Bot abc.def") && !is_header_value("a\r\nHost: x"));
    }

    #[test]
    fn a_request_is_refused_before_it_leaves_with_what_to_change() {
        let fine = Request::post("https://example.com/a").json(&[1, 2]).header("Accept", "application/json").tag("first");
        assert_eq!(refusal(&fine), None);
        assert!(refusal(&Request::get("https://example.com").text("x")).is_some_and(|why| why.contains("sends nothing")));
        assert!(
            refusal(&Request::get("https://example.com").header("Authorization", "x")).is_some_and(|why| why.contains("Authorization"))
        );
        assert!(refusal(&Request::get("https://example.com").header("Accept", "a\nb")).is_some());
        assert!(refusal(&Request::get("https://example.com/bot{secret}/x")).is_some_and(|why| why.contains(".secret")));
        assert!(refusal(&Request::get("http://example.com")).is_some());
        assert!(refusal(&Request::post("https://example.com").text("a".repeat(LARGEST_BODY + 1))).is_some());
        assert_eq!(refusal(&Request::post_to_secret("log").json(&"hi")), None);
        assert_eq!(told_address(&Request::post_to_secret("log")), "secret:log");
        assert_eq!(told_address(&fine), "https://example.com/a");
        assert_eq!(host_refusal(&Request::post_to_secret("log"), &[]), None);
        assert!(host_refusal(&fine, &[]).is_some());
    }
}
