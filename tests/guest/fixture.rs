use std::collections::BTreeMap;

use crate::json::{Parser, quote};

pub fn quoted(text: &str) -> String {
    let mut out = String::new();
    quote(&mut out, text);
    out
}

pub fn string(raw: &str) -> String {
    let mut p = Parser::new(raw);
    let text = p.string().unwrap();
    p.end().unwrap();
    text
}

pub fn array(raw: &str) -> Vec<&str> {
    let mut p = Parser::new(raw);
    let mut items = Vec::new();
    p.array(|p| {
        items.push(p.raw()?);
        Ok(())
    })
    .unwrap();
    p.end().unwrap();
    items
}

/// Compare signed fields independently of the order of object keys on the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event(BTreeMap<String, String>);

impl Event {
    pub fn parse(raw: &str) -> Self {
        let mut p = Parser::new(raw);
        let mut fields = BTreeMap::new();
        p.object(|key, p| {
            assert!(fields.insert(key, p.raw()?.to_owned()).is_none());
            Ok(())
        })
        .unwrap();
        p.end().unwrap();
        Self(fields)
    }

    // Field values are JSON fragments, suitable for embedding in filters.
    pub fn field(&self, key: &str) -> &str {
        &self.0[key]
    }

    pub fn set(&mut self, key: &str, raw: String) {
        *self.0.get_mut(key).unwrap() = raw;
    }

    pub fn encode(&self) -> String {
        let fields: Vec<_> = self
            .0
            .iter()
            .map(|(key, v)| format!("{}:{v}", quoted(key)))
            .collect();
        format!("{{{}}}", fields.join(","))
    }

    pub fn id_filter(&self) -> String {
        format!(r#"{{"ids":[{}]}}"#, self.field("id"))
    }
}

// Generated and verified with rust-nostr 0.44.8 before dropping the test dependencies.
pub fn event(name: &str) -> Event {
    include_str!("data/events.tsv")
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .find(|(key, _)| *key == name)
        .map(|(_, raw)| Event::parse(raw))
        .unwrap_or_else(|| panic!("missing signed event fixture: {name}"))
}
