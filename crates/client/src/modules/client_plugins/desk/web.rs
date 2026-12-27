use plugin_host::is_link;
use plugins::api::{Request, SecretsHost, WebHost};
use plugins::events::WebReply;
use plugins::requests::told_address;

use super::super::kept::Sending;
use super::super::secrets::{self, Filled, Hidden};
use super::{Desk, Wish, short};

const LONGEST_TOLD: usize = 200;

impl Desk<'_, '_> {
    fn ask_page(&mut self, address: &str, sent: Option<&str>) {
        let about = &self.package.about;
        if let Err(why) = self.kept.errands.ask(address, sent, about.hosts()) {
            let address = short(address, LONGEST_TOLD);
            self.kept.diary.trouble(&about.id, &format!("it cannot ask for {address}: {why}"), self.ctx.time());
        }
    }

    fn send(&mut self, request: &Request, told: WebReply) -> Result<(), String> {
        let about = &self.package.about;
        let filled = secrets::fill(request, about, &self.kept.locker.table);
        let Filled { call, host, hidden } = match filled {
            Ok(filled) => filled,
            Err(why) => {
                self.kept.errands.refuse(told, &why);
                return Err(why);
            }
        };
        let value = request.secret.as_deref().and_then(|name| self.kept.locker.table.value(name)).map(Hidden::expose);
        let key = self.kept.pacer.borrow().key(&host, &about.id, value);
        let wait = self.kept.pacer.borrow().wait(&key, self.ctx.time());
        if let Some(wait) = wait {
            self.kept.errands.hold(told, wait);
            return Ok(());
        }
        self.kept.errands.send(Sending { call, told, hidden, key, secret: request.secret.clone() })
    }

    fn is_declared(&self, name: &str) -> bool {
        self.package.about.secret(name).is_some()
    }
}

impl WebHost for Desk<'_, '_> {
    fn ask(&mut self, address: &str) {
        self.ask_page(address, None);
    }

    fn send_json(&mut self, address: &str, json: &str) {
        self.ask_page(address, Some(json));
    }

    fn open(&mut self, address: &str) {
        if is_link(address) && self.kept.allowance.may_interrupt(self.ctx.time()) {
            self.wishes.push(Wish::Visit { address: address.to_owned() });
        }
    }

    fn request(&mut self, request: &Request) {
        let told = WebReply { address: told_address(request), tag: request.tag.clone(), ..WebReply::default() };
        if let Err(why) = self.send(request, told.clone()) {
            let address = short(&told.address, LONGEST_TOLD);
            self.kept.diary.trouble(&self.package.about.id, &format!("it cannot send its request to {address}: {why}"), self.ctx.time());
        }
    }
}

impl SecretsHost for Desk<'_, '_> {
    fn is_set(&mut self, name: &str) -> bool {
        self.is_declared(name) && self.kept.locker.table.is_set(name)
    }

    fn ask(&mut self, name: &str) {
        if !self.is_declared(name) {
            let why = format!("it asks for the secret {name}, and Cargo.toml does not say what it is");
            return self.kept.diary.trouble(&self.package.about.id, &why, self.ctx.time());
        }
        if self.kept.allowance.may_interrupt(self.ctx.time()) {
            self.wishes.push(Wish::AskSecret { name: name.to_owned() });
        }
    }

    fn forget(&mut self, name: &str) {
        if self.kept.locker.forget(name) {
            self.wishes.push(Wish::SecretForgotten { name: name.to_owned() });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use framework::Bus;
    use plugin_host::{About, Package, Reason, SecretUse, Texts};
    use plugins::phrases::Phrases;

    use super::*;
    use crate::engine::Engine;
    use crate::host::{Client, Ctx};
    use crate::modules::client_plugins::kept::{Allowance, Automation, Crowd, Errands, Kept, Loans, Storage};
    use crate::modules::client_plugins::reach::Reach;
    use crate::modules::client_plugins::scenery::Decor;
    use crate::modules::client_plugins::secrets::{Locker, Origin, Pacer, Secrets};

    const HOST: &str = "api.example.com";

    fn package(id: &str) -> Package {
        let web = Reason { why: Texts::new(), hosts: vec![HOST.into()] };
        let bot = SecretUse {
            name: [("en".into(), "Bot token".into())].into(),
            hosts: vec![HOST.into()],
            header: Some("Authorization".into()),
            ..SecretUse::default()
        };
        let about =
            About { id: id.into(), permissions: [("web".into(), web)].into(), secrets: [("bot".into(), bot)].into(), ..About::default() };
        Package::empty(about)
    }

    fn kept(id: &str, token: Option<&str>, pacer: &Rc<RefCell<Pacer>>) -> Kept {
        let mut table = Secrets::empty(Origin::Shop);
        if let Some(token) = token {
            table.keep("bot", Hidden::new(token.into()));
        }
        let folder = std::env::temp_dir().join(format!("isolation-{id}-{}", std::process::id()));
        Kept {
            allowance: Allowance::default(),
            errands: Errands::default(),
            crowd: Crowd::default(),
            storage: Storage::new(folder.join("data"), Default::default(), Default::default()),
            decor: Decor::default(),
            loans: Loans::default(),
            blocked: Default::default(),
            records: Rc::default(),
            diary: Default::default(),
            is_clicked: false,
            rhythm: None,
            automation: Automation::of(plugins::ADDITIONS),
            reach: Reach::default(),
            commands: Default::default(),
            locker: Locker::new(table, folder.join("secrets"), Default::default(), false),
            pacer: Rc::clone(pacer),
        }
    }

    fn ask(kept: &mut Kept, package: &Package, ask: impl FnOnce(&mut Desk)) {
        let mut engine = Engine::new(Default::default(), |_| {});
        let mut bus = Bus::<Client>::default();
        let mut ctx = Ctx { state: &mut engine.state, bus: &mut bus, module: "test" };
        let phrases = Phrases::default();
        ask(&mut Desk::new(&mut ctx, package, &phrases, kept));
    }

    #[test]
    fn a_plugin_names_only_its_own_secrets() {
        let pacer = Rc::new(RefCell::new(Pacer::default()));
        let (keeper, thief) = (package("keeper"), package("thief"));
        let (mut kept_by_keeper, mut kept_by_thief) = (kept("keeper", Some("MTA.token"), &pacer), kept("thief", None, &pacer));
        let request = Request::get(format!("https://{HOST}/users/@me")).secret("bot").tag("mine?");
        ask(&mut kept_by_thief, &thief, |desk| {
            assert!(!desk.is_set("bot"));
            desk.request(&request);
        });
        let replies = kept_by_thief.errands.replies();
        let refused = replies[0].reply.failure.as_deref().unwrap_or_default();
        assert!(refused.contains("has not written the secret bot") && !refused.contains("MTA"), "{refused}");
        ask(&mut kept_by_keeper, &keeper, |desk| assert!(desk.is_set("bot")));
        assert!(kept_by_thief.locker.table.value("bot").is_none(), "the keeper's token never reaches the thief");
    }

    #[test]
    fn a_page_that_asks_to_wait_is_not_asked_again_by_any_plugin_with_the_same_token() {
        let pacer = Rc::new(RefCell::new(Pacer::default()));
        let package = package("logger");
        let mut kept = kept("logger", Some("t"), &pacer);
        let key = pacer.borrow().key(HOST, "other-plugin", Some("t"));
        let waited = WebReply { status: 429, headers: vec![("retry-after".into(), "30".into())], ..WebReply::default() };
        pacer.borrow_mut().heard(&key, &waited, 0.0);
        ask(&mut kept, &package, |desk| desk.request(&Request::get(format!("https://{HOST}/a")).secret("bot")));
        let replies = kept.errands.replies();
        let held = &replies[0].reply;
        assert_eq!((held.status, held.failure.as_deref(), replies[0].key.is_none()), (429, None, true));
        assert!(held.header("retry-after").is_some_and(|wait| wait.parse::<f64>().is_ok_and(|wait| wait > 0.0)));
    }
}
