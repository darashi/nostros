use std::collections::BTreeMap;
use std::fmt;

use crate::crypto::{sha256, unhex, verify};
use crate::json::{Parser, quote};

pub fn quoted(text: &str) -> String {
    let mut out = String::new();
    quote(&mut out, text);
    out
}

pub fn string(raw: &str) -> String {
    let mut p = Parser::new(raw);
    let text = p.owned_string().unwrap();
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

/// Signs an event with secret key 1 and nonce 1. The public key and the nonce point are then
/// both the generator, so the signature is its x coordinate and 1 + e mod n. That is insecure
/// but valid BIP-340, and it lets tests make events of any size without a signing library.
pub fn signed(kind: u16, created_at: i64, content: &str) -> Event {
    const GENERATOR_X: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const ORDER: (u128, u128) = (
        0xfffffffffffffffffffffffffffffffe,
        0xbaaedce6af48a03bbfd25e8cd0364141,
    );
    let content = quoted(content);
    let canonical = format!("[0,\"{GENERATOR_X}\",{created_at},{kind},[],{content}]");
    let id = sha256(canonical.as_bytes());
    let tag = sha256(b"BIP0340/challenge");
    let x: [u8; 32] = unhex(GENERATOR_X).unwrap();
    let e = sha256(&[&tag[..], &tag, &x, &x, &id].concat());
    let high = u128::from_be_bytes(e[..16].try_into().unwrap());
    let low = u128::from_be_bytes(e[16..].try_into().unwrap());
    let (low, carry) = low.overflowing_add(1);
    let (high, overflow) = high.overflowing_add(u128::from(carry));
    let (high, low) = if overflow || (high, low) >= ORDER {
        let (low, borrow) = low.overflowing_sub(ORDER.1);
        (high.wrapping_sub(ORDER.0 + u128::from(borrow)), low)
    } else {
        (high, low)
    };
    let s = [high.to_be_bytes(), low.to_be_bytes()].concat();
    let sig: [u8; 64] = [&x[..], &s].concat().try_into().unwrap();
    verify(&x, &id, &sig).unwrap();
    let raw = format!(
        r#"{{"id":"{}","pubkey":"{GENERATOR_X}","created_at":{created_at},"kind":{kind},"tags":[],"content":{content},"sig":"{}"}}"#,
        Hex(&id),
        Hex(&sig)
    );
    Event::parse(&raw)
}

struct Hex<'a, const N: usize>(&'a [u8; N]);

impl<const N: usize> fmt::Display for Hex<'_, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let pairs = self
            .0
            .map(|b| [DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 15)]]);
        f.write_str(str::from_utf8(pairs.as_flattened()).expect("hex digits are ASCII"))
    }
}
