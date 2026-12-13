use secp256k1::{
    Keypair, Secp256k1,
    hashes::{Hash, sha256},
};
use std::collections::BTreeMap;
use std::sync::LazyLock;

use crate::json::{Parser, quote};

pub fn quoted(text: &str) -> String {
    let mut out = String::new();
    quote(&mut out, text);
    out
}

pub fn string(raw: &str) -> String {
    let mut p = Parser::new(raw);
    let text = p.string().unwrap().into_owned();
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

/// Signed fields as JSON fragments, kept in wire order. Equality ignores key order.
#[derive(Clone, Debug)]
pub struct Event(Vec<(String, String)>);

impl PartialEq for Event {
    fn eq(&self, other: &Self) -> bool {
        self.sorted() == other.sorted()
    }
}

impl Eq for Event {}

impl Event {
    pub fn parse(raw: &str) -> Self {
        let mut p = Parser::new(raw);
        let mut fields = Vec::new();
        p.object(|key, p| {
            fields.push((key.into_owned(), p.raw()?.to_owned()));
            Ok(())
        })
        .unwrap();
        p.end().unwrap();
        let event = Self(fields);
        assert_eq!(
            event.sorted().len(),
            event.0.len(),
            "duplicate key in {raw}"
        );
        event
    }

    fn sorted(&self) -> BTreeMap<&str, &str> {
        self.0
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect()
    }

    // Field values are JSON fragments, suitable for embedding in filters.
    pub fn field(&self, key: &str) -> &str {
        &self.0.iter().find(|(k, _)| k == key).unwrap().1
    }

    pub fn set(&mut self, key: &str, raw: String) {
        self.0.iter_mut().find(|(k, _)| k == key).unwrap().1 = raw;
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
// Each line holds an event in NIP-01 field order, exactly as the relay serializes it.
pub fn raw(name: &str) -> &'static str {
    include_str!("data/events.tsv")
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .find(|(key, _)| *key == name)
        .map(|(_, raw)| raw)
        .unwrap_or_else(|| panic!("missing signed event fixture: {name}"))
}

pub fn event(name: &str) -> Event {
    Event::parse(raw(name))
}

/// Signs a fixture with a deterministic test key, independently of the relay.
pub fn signed(kind: u16, created_at: i64, content: &str) -> Event {
    static SECP: LazyLock<Secp256k1<secp256k1::All>> = LazyLock::new(Secp256k1::new);
    static KEY: LazyLock<Keypair> =
        LazyLock::new(|| Keypair::from_seckey_byte_array(&SECP, [1; 32]).unwrap());
    let (pubkey, _) = KEY.x_only_public_key();
    let content = quoted(content);
    let canonical = format!("[0,\"{pubkey}\",{created_at},{kind},[],{content}]");
    let id = sha256::Hash::hash(canonical.as_bytes());
    let sig = SECP.sign_schnorr_no_aux_rand(id.as_ref(), &KEY);
    Event::parse(&format!(
        r#"{{"id":"{id}","pubkey":"{pubkey}","created_at":{created_at},"kind":{kind},"tags":[],"content":{content},"sig":"{sig}"}}"#
    ))
}
