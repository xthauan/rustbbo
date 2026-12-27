use zeroize::Zeroize;

pub struct Hidden(String);

impl Hidden {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Clone for Hidden {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl PartialEq for Hidden {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl std::fmt::Debug for Hidden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hidden(…)")
    }
}

impl Drop for Hidden {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hidden_value_never_shows_itself() {
        let hidden = Hidden::new("Bot MTA.x".into());
        assert_eq!((format!("{hidden:?}"), hidden.expose()), ("Hidden(…)".to_owned(), "Bot MTA.x"));
    }
}
