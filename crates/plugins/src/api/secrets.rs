/// The secrets of the plugin: tokens, keys, passwords and private addresses that the player writes in the client. The plugin
/// never reads them: it names them in `Request::secret`, and the client puts them where `Cargo.toml` says.
#[plugin_macros::calls(Secrets)]
pub trait SecretsHost {
    /// Whether the player has written this secret, and it was not refused by its page as wrong.
    #[needs(Web)]
    fn is_set(&mut self, name: &str) -> bool;

    /// Opens the field of the client where the player writes this secret. The event `secret_changed` says when it is ready.
    #[needs(Web)]
    fn ask(&mut self, name: &str);

    /// Forgets the secret, as if it was never written.
    #[needs(Web)]
    fn forget(&mut self, name: &str);
}
