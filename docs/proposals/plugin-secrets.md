# Proposal: secrets and full web requests for plugins

Status: draft, nothing implemented yet. Written as the brief for the session that implements it.

## Why

A plugin can only call `Web.ask(address)` (GET) and `Web.send(address, &json)` (POST), and it hears back `WebPage` with
`Answer::Fine(body)`, `Refused(status)` or `Failed(why)`. That is enough for public pages, but not for anything that needs
something private:

- no request headers, so no `Authorization: Bot …`, `Bearer …` or `X-Api-Key`;
- only GET and POST, so no PATCH, PUT or DELETE;
- the body of an error is dropped (`Refused(u16)`), so a plugin cannot read why it failed or when to try again;
- no response headers, so no `Retry-After` or `X-RateLimit-*`;
- a private address, such as a Discord webhook, has to be kept in the plugin's own settings, where the plugin, its exported
  settings and the developer window can all read it;
- no WebSocket, so nothing can be received in real time.

This is for every plugin and every service, not one. Standing rule 24 asks for that, and the examples below are only examples:

| Service | What is private | Where it goes |
|---|---|---|
| Discord bot | token | header `Authorization: Bot …`, and inside the gateway's `IDENTIFY` frame |
| Discord webhook | the whole address | the address |
| Telegram bot | token | the path: `/bot<token>/sendMessage` |
| Slack, GitHub, an AI provider | token or key | header `Authorization: Bearer …` |
| An API with a key in its body | key | one field of the JSON |
| An API with a user and a password | both | header `Authorization: Basic …` |
| An API that checks signed requests | signing key | a header with the HMAC of the body |

The first plugin to use it is **Message Logger** (`rustbbo-plugins/plugins/message-logger`, not committed), which today keeps a
Discord webhook address in its settings and would add a Discord bot mode, like its native predecessor THLogger
(`GRoomLogger/THLogger/discord.go`).

## Goals

1. A plugin can make a full HTTPS request and hear the whole answer: status, body, and the response headers that are safe.
2. A plugin can use a **secret** the player types into the client. The client puts it into the request at the one place the
   manifest says. The plugin's program never sees it, and it only ever goes to the hosts the manifest names for it.
3. A secret is any private value, not only a token: a key, a password, a private address, a signing key.
4. The player sees, before installing, each secret, what it is, and where it goes. An update that adds a secret, a host or a new
   place for one asks again, as a new permission does now.
5. The client paces every request by host and by secret, so plugins never get a token or the player's IP blocked, also when two
   plugins use the same token.
6. Old plugins keep working and old clients refuse new plugins cleanly (`crates/plugins/tests/format`).
7. Phase 2: WebSocket connections, with secrets too.

Non-goals: OAuth flows, letting a plugin read a secret or choose where it goes, plugins in the browser build (they do not run
there yet, `docs/migration/blueprint.md`).

## How it works today (the code to change)

| Piece | File | What it does now |
|---|---|---|
| Call | `crates/plugins/src/api/web.rs` | `WebHost::{ask, send_json, open}` through `#[plugin_macros::calls(Web)]` |
| Answer | `crates/plugins/src/events/web.rs` | `WebPage { address, answer: Answer }`, `Answer::{Fine(Vec<u8>), Refused(u16), Failed(String)}` |
| Host check | `crates/plugins/src/hosts.rs` | `host_of` (https only, no user or port, ASCII, length), `refusal(address, hosts)` exact host match |
| Client side | `crates/client/src/modules/client_plugins/desk/web.rs` | `Desk` implements `WebHost`, passes to `kept.errands` |
| Requests | `crates/client/src/modules/client_plugins/kept/errands.rs` | 4 at once, 2 MB answer, 256 KB body, spawns `Stranger::ask` |
| HTTP | `crates/platform/src/native/http.rs` | `Stranger`: `https_only`, `max_redirects(0)`, empty user agent, 15 s, `PublicResolver` refuses private and loopback addresses |
| Manifest | `crates/plugin_host/src/about.rs`, `reason.rs` | `About.permissions: BTreeMap<String, Reason>`, `Reason { why, hosts }`, `About::hosts()` |
| Consent | `crates/client/src/modules/client_plugins/manager/pages/mod.rs` (`asks`), `manager/record.rs` (`Wants`, `Record`) | lists permissions and hosts, marks what is new; `Record` keeps what was accepted |
| Check | `crates/cargo_plugin/src/{declared,check,project}.rs` | compares `Cargo.toml` with what the code uses |
| Needs | `crates/plugins/src/needs.rs` (generated) | which permission each call needs |
| Pretend client | `crates/plugins/src/testing/{pages,world}.rs` | `page_answers`, `page_refuses`, `page_fails`, hosts read from `Cargo.toml` |
| Wire format | `crates/plugins/tests/format/{main.rs,published.txt}` | append-only; a new call or event goes at the end and raises `ADDITIONS` |
| Files of a plugin | `crates/client/src/modules/client_plugins/store.rs` | `<id>.settings.json`, `<id>.windows.json`, `<id>.data/`; `delete` removes them |

`Record.keys` already exists and means keyboard shortcuts, so this feature is called **secrets** in code.

## Design

### The rule everything follows

The plugin names a secret; the **manifest** says what it is, which hosts it may go to and the one place it goes. The client
fills that place right before the request leaves, inside the task that sends it. The plugin cannot read it, cannot put it
anywhere else and cannot send it to another host. There are no placeholders the plugin writes itself.

### 1. The manifest

```toml
[package.metadata.plugin.permissions]
web = { hosts = ["discord.com", "gateway.discord.gg"], en = "To post the log and read your replies" }

[package.metadata.plugin.secrets.bot]
name = { en = "Discord bot token", es = "Token del bot de Discord", pt = "Token do bot do Discord" }
hosts = ["discord.com", "gateway.discord.gg"]
header = "Authorization"
prefix = "Bot "
frame = "/d/token"

[package.metadata.plugin.secrets.log]
name = { en = "Address of the Discord webhook" }
hosts = ["discord.com"]
address = true
```

- The table name (`bot`, `log`) is how the code names it: lower case, digits and `_`, at most 40 letters, the rule of
  permission names (`reason.rs::is_name`). At most 8 secrets.
- `name`: what the player reads, by language, 60 letters, no links (`reason.rs::link_in`). Optional `help`: a page where the player
  gets it, opened with the usual question of `Web.open`.
- `hosts`: a subset of the hosts of `web`.
- **The place**, exactly one of:

| Key | The secret becomes | Notes |
|---|---|---|
| `header = "…"`, optional `prefix` | that header | refused for the headers a browser forbids and those that change the connection: `Host`, `Cookie`, `Origin`, `Referer`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Proxy-*`, `X-Forwarded-*` |
| `basic = true` | `Authorization: Basic base64(user:password)` | the player types the user and the password |
| `path = true` | one path segment where the address has `{secret}` | refused in the host and in the query |
| `address = true` | the whole address | the player pastes an `https://` address; its host must be one of `hosts` |
| `field = "/json/pointer"` | that field of the JSON body | the client sets it, overwriting what the plugin wrote there |
| `sign = "…"`, optional `prefix` | that header, with the hex HMAC-SHA256 of the body | the secret never leaves the computer |

- `frame = "/json/pointer"` may come with any of them: in phase 2 the client also sets that field of a JSON text frame the plugin
  sends on a socket to one of `hosts`, when the plugin marks the frame with the secret.
- `shape`: what can be typed, checked as the player types: `token` (default: letters, digits, `.`, `-`, `_`), `text` (any visible
  letter), `address` (implied by `address = true`). `longest` defaults to 512.
- Parsed into `About.secrets: BTreeMap<String, SecretUse>` in `plugin_host::about` and checked in `About::check`, as `Reason` is.

### 2. The API of the plugin

```rust
Web.request(&Request::post("https://discord.com/api/v10/channels/123/messages").secret("bot").json(&message));
Web.request(&Request::get("https://discord.com/api/v10/users/@me/guilds").secret("bot"));
Web.request(&Request::post_to_secret("log").json(&message));
Web.request(&Request::post("https://api.telegram.org/bot{secret}/sendMessage").secret("telegram").json(&text));
```

- `Request`, a builder in `crates/plugins/src/api/web.rs`: `get`, `post`, `put`, `patch`, `delete` and their `_to_secret(name)`
  forms for `address` secrets; `.json(&value)`, `.text(text)`; `.query(name, value)` that escapes for the plugin; `.header(name,
  value)` for the safe ones (`Accept`, `Content-Type` limited to JSON and text, `User-Agent`, `If-None-Match`,
  `If-Modified-Since`, `X-Audit-Log-Reason`); `.secret(name)`; `.tag(text)` to tell answers apart. Discord wants bots to send
  `User-Agent: DiscordBot (<url>, <version>)`.
- New call `WebHost::request(&mut self, request: &Request)`, `#[needs(Web)]`, travelling as `WebCall::Request`, **appended** after
  `Open`.
- New event `web_reply(&mut self, reply: &WebReply)`:

```rust
pub struct WebReply {
    pub address: String,
    pub tag: String,
    pub status: u16,
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
    pub failure: Option<String>,
}
```

  with `text()`, `json()`, `is_fine()` and `header(name)`. `status` is 0 with `failure` when nothing answered. For an `address`
  secret, `address` reads `secret:log` instead of the real one. Response headers are only `content-type`, `retry-after`,
  `x-ratelimit-*`, `etag`, `last-modified` and `location`. `WebPage` stays as it is for the old calls.
- New area `Secrets` (`crates/plugins/src/api/secrets.rs`): `Secrets.is_set(name) -> bool`, `Secrets.ask(name)` opens the client's
  field for it, `Secrets.forget(name)`. Event `secret_changed` with `name` and `is_set`. **No call returns the value.**

### 3. Where the secret lives

- The player types it in a field the **client** draws, never in a window of the plugin: in the page of the plugin in the window of
  the plugins, and in the small dialog `Secrets.ask` opens. It is a password field (`Kind::Input { is_secret: true }` already exists
  in `window/board`) that can be pasted, shown while held, and cleared, and says at once when it does not fit its `shape`.
- It belongs to the plugin: saved beside it as `<id>.secrets` and removed with it by `store::delete`, so a plugin stays
  self-contained (standing rule 24). Encrypted for the user of the computer:
  - Windows: DPAPI `CryptProtectData` / `CryptUnprotectData` with `CRYPTPROTECT_UI_FORBIDDEN`. `windows-sys` is already a
    dependency of `crates/platform`; it needs the feature `Win32_Security_Cryptography`.
  - macOS: the Keychain, one item per plugin and secret.
  - Linux: the Secret Service when there is one, otherwise a file with mode `0600` and a warning in the page of the plugin.
  - All behind `platform::vault::{save, load, forget}` in a new `crates/platform/src/native/vault.rs`.
- `self.settings()`, `use_settings`, `Storage`, the developer window, the diary, the log and the `trouble` messages never include
  it. In memory it is held in a type without `Debug` or `Display` that wipes itself when dropped.

### 4. Sending

`kept/errands.rs` checks a request before it leaves:

1. `hosts::refusal(address, web_hosts)` as today; for `address` secrets, the host of the stored address.
2. The secret is declared, set and accepted by the player, and the host is one of its `hosts`.
3. Method in the set, headers in the safe set, body within 256 KB, `{secret}` only in the path and only for `path = true`.
4. The place is filled **inside the task**, right before `Stranger` sends it.

`Stranger` gains `request(method, url, headers, body, largest) -> Result<Reply, RequestError>` and keeps everything it has:
`https_only`, `max_redirects(0)` (a redirect would carry the secret elsewhere), `PublicResolver`, 15 s. The user agent stays empty
unless the request sets one. A non-2xx answer returns its body and safe headers too, within the same 2 MB.

### 5. Pacing, for every plugin together

One `Pacer` in `client_plugins` (beside `Errands`) is shared by all plugins:

- It keys its buckets by **host and a keyed hash of the secret** (section 6). Two plugins with the same token share its limits
  without knowing about each other, and the token itself is never a key anywhere. `sha2` is already in the workspace.
- After a 429 it holds the bucket until `Retry-After`, or `X-RateLimit-Reset-After` when the host sends it; it reads
  `X-RateLimit-Remaining` to slow down before the limit. Requests held there get `status` 429 at once, without leaving the computer.
- After 10 answers of 401 or 403 in a minute with a secret, it marks the secret wrong: keyed requests stop, the player sees it in the
  page of the plugin, and the plugin hears `secret_changed` with `is_set: false`. Discord, like most APIs, blocks an IP for a
  while after 10,000 invalid requests in 10 minutes.
- Each plugin keeps the 4 requests at once it has now, and at most 64 waiting in the pacer; the pacer takes them in turns between
  plugins, so one busy plugin cannot starve the others.

### 6. Isolation between plugins

A secret is owned by one plugin. No other plugin can read it, use it, make its owner use it, or inherit it.

- **No reading.** Each plugin is its own WebAssembly instance with its own memory; the host never copies a secret into any of them.
  `Storage` already cannot see the files of another plugin, and `<id>.secrets` is not one of the plugin's files anyway.
- **No using.** The name in `.secret("bot")` is resolved by the host **in the calling plugin's own table**, found by the id of the
  instance that made the call, never by a name or id the call carries. Plugin B asking for `"bot"` gets its own `bot` or nothing.
- **No using it through its owner.** A plugin can run another plugin's command (`Chat.run(":…")`). `reach.rs` already refuses a
  command that would do what the caller has no permission for; it is extended so that a command whose plugin declares secrets
  counts as needing them, and a plugin without the same secret declared cannot trigger it. Keys and the player's own typing still
  run it.
- **No inheriting.** Secrets are bound to the plugin's id **and its origin**: the signed list of the shop, a `.plugin` file dropped
  on the client, or a folder in developer mode. Updating from the same origin keeps them. A package with the same id from another
  origin (a stranger's file replacing a shop plugin, or `cargo plugin dev` with the id of an installed one) starts with no secrets,
  and the player is told why. Changing the hosts or the place of a secret asks again (section 7).
- **No learning from the pacer.** Buckets are keyed by an HMAC of the secret with a random key made when the client starts and
  kept only in memory, so nothing that could help guess a secret is ever stored. Buckets without a secret are kept per plugin, so
  one plugin cannot watch another's traffic. Only plugins holding the very same secret share a bucket, and they already have it.
- **Paused alone.** A plugin that fails or is paused takes nothing else down (standing rule 24); its requests in the pacer are
  dropped with it.

What it does not cover: another program running as the same Windows, macOS or Linux user can ask the system to decrypt what
DPAPI, the Keychain or the Secret Service keep for that user. Plugins cannot, because they never touch files or the system.

### 7. Consent and review

- `manager/pages/mod.rs::asks` adds one line per secret: "Uses your *Discord bot token*, only with discord.com", with the mood
  `Danger`, the same red as `automation`.
- `Wants` gains `secrets` (name, hosts and place) and `beyond` compares them, so an update that adds a secret, a host or another
  place asks again. `Record` keeps the accepted ones.
- `cargo plugin check` (`cargo_plugin/src/declared.rs`) reads `secrets`, refuses hosts outside `web`, forbidden headers, more than one
  place, `{secret}` outside the path, and compares the names with the `.secret("…")` and `_to_secret("…")` of the code, as it does for
  permissions.
- The page of the plugin in the shop lists the secrets, as it lists the hosts.

### 8. The pretend client

In `crates/plugins/src/testing`:

- `client.has_secret("bot")`, `client.secret_is_wrong("bot")`.
- `client.page_replies(address, WebReply { … })` and `page_replies_json(address, status, json)`.
- `client.did(|| Web.request(&request))` as today.
- A request that sends a secret to a host outside its `hosts`, or uses one the manifest does not declare, fails the test on its
  line, as `page_refusal` does now.
- A test never needs the value of a secret.

### 9. Compatibility

- `WebCall::Request`, `EventKind::WebReply`, `EventKind::SecretChanged`, the `Secrets` area and their types go **at the end** of their
  lists, then `ADDITIONS` is raised and `UPDATE=1 cargo test -p plugins --test format` rewrites `published.txt`.
- An old plugin never sees the new events; a new plugin in an old client fails with "this client is older than the plugin"
  (`plugin_host/src/machine.rs`).
- `needs.rs` and `docs/plugins/reference/*` are regenerated with `cargo test -p plugins --test reference -- --ignored`.

## Phase 2: WebSocket

Only after phase 1 is in and used.

- The host goes in `web` like any other; the scheme is `wss://`.
- `Socket.open(address)` returns a number; `Socket.send(number, text)`, `Socket.send_with_secret(number, text, name)`,
  `Socket.close(number)`; events `socket_opened`, `socket_message { number, text }`, `socket_closed { number, why }`. Text frames only,
  64 KB each, 2 sockets per plugin, 100 frames a second, all through the same pacer.
- `send_with_secret` needs the secret to have `frame`: the client parses the text as JSON, sets that field, and sends it. That is how
  Discord's gateway gets the token in `IDENTIFY` while the plugin never has it.
- `crates/platform/src/native/socket.rs` already runs `tokio-tungstenite` for the game; plugin sockets use the same pattern in their own
  task, with the `PublicResolver` rule.
- Heartbeats are a plugin timer.

## What Message Logger does with it

In `rustbbo-plugins/plugins/message-logger`. Today it posts through webhooks to one channel or a forum and keeps a local history with
search (31 tests, `cargo plugin check` clean). With phase 1:

- Its webhook address moves out of its settings into an `address` secret.
- A third mode, **Discord bot**, set up from its existing wizard (`src/guide.rs`):
  1. Open `https://discord.com/developers/applications`, New Application, Bot, Reset Token, turn on *Message Content Intent*.
  2. `Secrets.ask("bot")`: the player pastes the token into the client's field.
  3. `GET /api/v10/oauth2/applications/@me` gives the application id; the plugin opens the invite
     `https://discord.com/oauth2/authorize?client_id=<id>&scope=bot&permissions=536964176`
     (View Channels, Send Messages, Manage Channels, Embed Links, Read Message History, Manage Messages, Add Reactions,
     Manage Webhooks).
  4. `GET /users/@me/guilds`: the player picks the server in a menu, no ids to copy.
  5. It creates the category and the logs channel (`POST /guilds/{guild}/channels`, `type` 4 then 0), or reuses the ones with its names.
- Per person: a channel `me-other-hotel` (lower case, `[a-z0-9-]`, 100 letters) in the category, topic `target:<name>`, found again from
  `GET /guilds/{guild}/channels` at start, as THLogger did. Each channel gets a webhook made by the bot (`POST /channels/{id}/webhooks`),
  so lines show the avatar's name and face as author.
- Discord to the hotel, phase 1, by polling `GET /channels/{id}/messages?after=<last>&limit=50`: every 2 s for channels with activity in
  the last 10 minutes, every 30 s for the logs channel, never for idle ones, slower when the pacer says so. Typing in a person's channel
  whispers them; in the logs channel it speaks, `:shout` shouts, `:w name text` whispers; the message gets a ✅ and is deleted, as
  THLogger did. Whispering from a web answer is in the name of the player, so it needs `speak` and `automation`.
- Phase 2 replaces polling with the gateway and makes slash commands such as `/whisper` possible.

## Order of work

1. `platform`: `Stranger::request` returning `Reply`, with unit tests like the existing ones.
2. `plugins`: `Request`, `WebHost::request`, `WebReply`, `Secrets`, `SecretChanged`; format test and reference regenerated.
3. `plugin_host`: `SecretUse` and its places in `About`, checks and tests.
4. `cargo_plugin`: reading and comparing `secrets`.
5. `platform::vault`, DPAPI first, then macOS and Linux.
6. `client_plugins`: errands with secrets resolved per calling instance, the `Pacer`, secrets bound to id and origin, the `reach.rs`
   rule for commands, the field in the plugin page, the `Secrets.ask` dialog, consent lines, `Wants` and `Record`, `store::delete`.
   Each isolation rule of section 6 gets its own test.
7. Pretend client and docs: `docs/plugins/web.md` (a section "Secrets"), `docs/plugins/limits.md`, the reference.
8. Message Logger on top, in `rustbbo-plugins`.

Each step is its own commit with `cargo test --workspace` and `cargo clippy --workspace` clean (`CLAUDE.md`, Checks).

## Threats and answers

| Threat | Answer |
|---|---|
| The plugin reads the secret | No call returns it; it is filled in after the request leaves the program |
| The plugin sends it to its own server | It only goes to the secret's `hosts`, a subset of `web`, read by the player and by review |
| The plugin puts it in a message body to post it publicly | The place is fixed by the manifest; there are no placeholders the plugin writes; `field` and `frame` overwrite one declared field |
| A redirect carries it elsewhere | `max_redirects(0)` stays |
| A host on the player's network | `PublicResolver` stays |
| It ends up in a log or a crash report | A type without `Debug`/`Display`, never in diary or troubles, wiped on drop; `address` secrets appear as `secret:<name>` |
| Another program reads the file | Encrypted for the user with DPAPI, the Keychain or the Secret Service |
| A plugin hammers an API and the IP is blocked | The shared pacer: holds after 429, stops after repeated 401/403, turns between plugins |
| An update quietly adds a secret or a host | `Wants::beyond` includes secrets and asks again |
| Another plugin reads or uses the secret | Resolved in the caller's own table by the id of its instance; never in its memory or files |
| Another plugin makes the owner use it, through a command | `reach.rs` counts the owner's secrets as needed by whoever runs the command |
| A package with the same id takes over the secrets | Bound to id and origin; another origin starts empty and the player is told |
| A plugin learns about another's secret from the pacer | Buckets keyed by an HMAC with a key kept only in memory; buckets without a secret are per plugin |

## Open questions for the maintainer

- New dependencies: `hmac` (for `sign`), `security-framework` (macOS), `secret-service` (Linux), maybe `zeroize`. Standing rule: few
  dependencies.
- Whether secrets also need a permission name, so the existing permission list shows them.
- Whether the developer mode should show that a secret is set (never its value).

## For the next session

- Work in `rustbbo-client`. Read `CLAUDE.md` first: rules 1 (no comments), 2, 7, 16 (ask whether to use agents before a large
  batch), 21, 22 and 24 apply directly.
- The plugin is in `rustbbo-plugins/plugins/message-logger`, not committed. `cargo plugin dev --client <path to rustbbo.exe>` in its
  folder opens it in the demo room.
- Shell on this PC: native programs lose their console output in some sessions; run them through `cmd /c "… > %TEMP%\out.txt 2>&1"`
  and read the file. Cargo is in `C:\Users\Simple\.cargo\bin`.
- Start with step 1, one commit per step.
