# The web and the clipboard

## Reading a page

First say in `Cargo.toml` which hosts you use, in the [permission](limits.md#permissions) `web`. The player sees them before
turning the plugin on:

```toml
[package.metadata.plugin.permissions]
web = { hosts = ["example.com"], en = "To read the prices" }
```

If you had written the others as a list, move them to this section: `permissions = ["chat"]` is `chat = true` here.

Then ask. The answer arrives later, in the event `web_page`:

```rust
#[plugin]
struct Prices {
    #[skip]
    prices: Vec<i32>,
}

#[events]
impl Events for Prices {
    fn web_page(&mut self, page: &WebPage) {
        match &page.answer {
            Answer::Fine(_) => self.prices = page.json().unwrap_or_default(),
            Answer::Refused(number) => Chat.notice(format!("The page says {number}")),
            Answer::Failed(why) => Chat.notice(why),
        }
    }
}

#[actions]
impl Prices {
    /// Gets the prices again.
    #[command("prices")]
    fn ask(&mut self) {
        Web.ask("https://example.com/prices.json");
    }
}
```

`page.text()` gives it as text, and `page.json()` as data. `page.address` says which one it is, when you ask for several.

For data with names, use a struct of yours with [`#[saved]`](settings.md#settings):

```rust
#[saved]
struct Price {
    name: String,
    credits: i32,
}

#[plugin]
struct Shopkeeper;

#[events]
impl Events for Shopkeeper {
    fn web_page(&mut self, page: &WebPage) {
        for price in page.json::<Vec<Price>>().unwrap_or_default() {
            Chat.notice(format!("{}: {}", price.name, price.credits));
        }
    }
}
```

A field that the page does not send has its first value.

In a test you say what the page answers:

```rust
#[plugin]
struct Weather {
    #[skip]
    degrees: Option<i32>,
}

#[events]
impl Events for Weather {
    fn web_page(&mut self, page: &WebPage) {
        self.degrees = page.json();
    }
}

#[actions]
impl Weather {
    /// Asks how warm it is.
    #[command("weather")]
    fn ask(&mut self) {
        Web.ask("https://example.com/degrees");
    }
}

#[cfg(test)]
mod tests {
    use plugins::testing::Client;

    use super::*;

    #[test]
    fn it_knows_how_warm_it_is() {
        let mut client = Client::with(Weather::default());
        client.command("weather");
        client.page_answers("https://example.com/degrees", "21");
        assert_eq!(client.plugin().degrees, Some(21));
    }
}
```

## Sending something

```rust
Web.send("https://example.com/votes", &("throne", 5));
```

It is sent as JSON, the way of writing data as text that most pages understand. What the page answers arrives in `web_page` too.

## A whole request

`Web.request` sends any method, with a query, headers and a body, and hears the whole answer, also when the page says no:

```rust
Web.request(&Request::patch("https://example.com/notes/7").query("draft", "true").json(&("Hi", 3)).tag("note 7"));
```

The answer arrives in `web_reply`, with its number, its body and the headers you may read: `content-type`, `retry-after`,
`x-ratelimit-…`, `etag`, `last-modified` and `location`. `reply.tag` tells answers apart:

```rust
#[plugin]
struct Notes;

#[events]
impl Events for Notes {
    fn web_reply(&mut self, reply: &WebReply) {
        if reply.is_fine() {
            Chat.notice(format!("{} saved", reply.tag));
        } else if let Some(wait) = reply.header("Retry-After") {
            Chat.notice(format!("The page asks to wait {wait} seconds"));
        } else {
            Chat.notice(reply.failure.clone().unwrap_or_else(|| reply.text()));
        }
    }
}
```

`status` is 0 when nothing answered, and `failure` says why. A plugin may write only the headers `Accept`, `User-Agent`,
`If-None-Match`, `If-Modified-Since` and `X-Audit-Log-Reason`; the body says its own `Content-Type`.

## Secrets

A token, a key, a password or a private address is a secret. The player writes it in the client, and the plugin never reads it:
it names it, and the client puts it in the one place `Cargo.toml` says, only for the hosts it says.

```toml
[package.metadata.plugin.permissions]
web = { hosts = ["discord.com"], en = "To post the log" }

[package.metadata.plugin.secrets.bot]
name = { en = "Discord bot token", es = "Token del bot de Discord" }
hosts = ["discord.com"]
header = "Authorization"
prefix = "Bot "

[package.metadata.plugin.secrets.log]
name = { en = "Address of the webhook" }
hosts = ["discord.com"]
address = true
```

Each secret says exactly one place:

| Key | The secret becomes |
|---|---|
| `header = "…"`, with an optional `prefix` | that header. Never one that changes where the request goes, such as `Host`, `Cookie` or `Proxy-…` |
| `basic = true` | `Authorization: Basic …`: the player writes `user:password` |
| `path = true` | the `{secret}` of the path of the address |
| `address = true` | the whole address, such as a webhook. Send to it with `Request::post_to_secret("log")` |
| `field = "/json/pointer"` | that field of the JSON the request sends |
| `sign = "…"`, with an optional `prefix` | that header, with the HMAC-SHA256 of the body in hex. The secret itself never leaves the computer |

`hosts` are some of the hosts of `web`. `shape` says what may be written: `token` (the usual one: letters, numbers, `.`, `-` and `_`),
`text` or `address`; `longest` is 512 unless you say. `help` is a page where the player gets it.

Then use it by its name:

```rust
if Secrets.is_set("bot") {
    Web.request(&Request::get("https://discord.com/api/v10/users/@me").secret("bot"));
} else {
    Secrets.ask("bot");
}
Web.request(&Request::post_to_secret("log").json(&("content", "Hello")));
```

`Secrets.ask` opens the field of the client, with your icon, the name of the secret and its hosts. `secret_changed` says when the
player writes it, clears it, or when its page refused it as wrong: after 10 answers 401 or 403 in a minute the client stops using it
until the player writes it again. The player also sees each secret, and writes or clears it, in the page of your plugin.

- Before installing, the player reads in red each secret, its name and its hosts. An update that adds a secret, a host or another
  place asks again.
- It is kept beside the plugin, sealed for the user of the computer, and removed with it. A copy of the plugin from another
  place, such as a file in place of the one of the list, starts without them.
- No plugin can use the secret of another, nor run the command of a plugin with secrets unless it declares the same ones.
- When a page answers 429, or says it has no requests left, the client holds every request with that secret until the time the
  page said, for all the plugins together, and answers them 429 at once.

In a test, say that the player wrote it with `client.has_secret("bot")`: a test never needs its value. A request to a host the
secret does not go to, or with a secret `Cargo.toml` does not declare, fails on its line. `client.page_replies(address, reply)`
and `client.page_replies_json(address, 429, "{}")` answer it; the address of a request to a secret address is `secret:log`.

## What is allowed

- Only `https`, and only the hosts you wrote. `example.com` does not include `www.example.com`: write both. When one is
  missing, `cargo plugin check` says which one to add, and so does the terminal when the plugin asks for it.
- Not the computer of the player, nor what is at home with it: `localhost`, `127.0.0.1` or `192.168.1.1` never answer, although
  you write them in `hosts`. To talk with a program of yours, put it on a page of the internet.
- Four pages at the same time. An answer can have 2 MB, and what you send 256 KB.
- The page knows nothing about the player unless you tell it. Say in your description what you send and why.

`Web.open("https://…")` opens a page in the browser of the player, who is asked first. It needs no host, and it takes `http://` too.

## The clipboard

```rust
Clipboard.write(&user.look.figure);
```

Reading it only works right after a click in a window of yours. At any other time there is nothing:

```rust
if ui.button("Paste a look").clicked()
    && let Some(figure) = Clipboard.read()
{
    Me.wear(&Look::new(&figure, Gender::Male));
}
```
