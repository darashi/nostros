use alloc::{string::String, vec::Vec};
use core::{fmt::Write, str::FromStr};

pub(crate) type Result<T> = core::result::Result<T, &'static str>;

pub(crate) fn quote(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0'..='\u{1f}' => write!(out, "\\u{:04x}", c as u32).unwrap(),
            _ => out.push(c),
        }
    }
    out.push('"');
}

pub(crate) struct Parser<'a> {
    rest: &'a str,
}

impl<'a> Parser<'a> {
    pub(crate) fn new(input: &'a str) -> Self {
        Self { rest: input }
    }

    pub(crate) fn peek(&mut self) -> Option<u8> {
        self.rest = self.rest.trim_start_matches([' ', '\n', '\r', '\t']);
        self.rest.as_bytes().first().copied()
    }

    pub(crate) fn end(&mut self) -> Result<()> {
        if self.peek().is_some() {
            return Err("trailing characters");
        }
        Ok(())
    }

    fn take(&mut self, token: &str) -> bool {
        if let Some(rest) = self.rest.strip_prefix(token) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, token: &str) -> Result<()> {
        self.peek();
        if !self.take(token) {
            return Err("unexpected JSON token");
        }
        Ok(())
    }

    fn hex4(&mut self) -> Result<u32> {
        let digits = self.rest.get(..4).ok_or("invalid Unicode escape")?;
        if !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("invalid Unicode escape");
        }
        self.rest = &self.rest[4..];
        Ok(u32::from_str_radix(digits, 16).unwrap())
    }

    fn escape(&mut self) -> Result<char> {
        let c = self.rest.chars().next().ok_or("incomplete string escape")?;
        self.rest = &self.rest[c.len_utf8()..];
        Ok(match c {
            '"' | '\\' | '/' => c,
            'b' => '\u{8}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'u' => {
                let mut scalar = self.hex4()?;
                if (0xd800..=0xdbff).contains(&scalar) {
                    if !self.take("\\u") {
                        return Err("missing low surrogate");
                    }
                    let low = self.hex4()?;
                    if !(0xdc00..=0xdfff).contains(&low) {
                        return Err("invalid low surrogate");
                    }
                    scalar = 0x10000 + ((scalar - 0xd800) << 10) + low - 0xdc00;
                }
                char::from_u32(scalar).ok_or("invalid Unicode scalar")?
            }
            _ => return Err("invalid string escape"),
        })
    }

    // A skipped string is validated without constructing its decoded representation.
    fn scan_string(&mut self, mut out: Option<&mut String>) -> Result<()> {
        self.expect("\"")?;
        loop {
            let offset = self
                .rest
                .bytes()
                .position(|b| b < 0x20 || matches!(b, b'"' | b'\\'))
                .ok_or("unterminated string")?;
            if let Some(out) = &mut out {
                out.push_str(&self.rest[..offset]);
            }
            self.rest = &self.rest[offset..];
            if self.take("\"") {
                return Ok(());
            }
            if !self.take("\\") {
                return Err("unescaped control character");
            }
            if out.is_none() && self.take("u") {
                // JSON syntax allows unpaired UTF-16 code units in escaped strings.
                // Only a field decoded as Rust text needs a valid Unicode scalar.
                self.hex4()?;
            } else {
                let c = self.escape()?;
                if let Some(out) = &mut out {
                    out.push(c);
                }
            }
        }
    }

    pub(crate) fn string(&mut self) -> Result<String> {
        let mut out = String::new();
        self.scan_string(Some(&mut out))?;
        Ok(out)
    }

    fn digits(&mut self) -> Result<()> {
        let rest = self.rest.trim_start_matches(|c: char| c.is_ascii_digit());
        if rest.len() == self.rest.len() {
            return Err("expected digits");
        }
        self.rest = rest;
        Ok(())
    }

    fn number(&mut self) -> Result<&'a str> {
        self.peek();
        let start = self.rest;
        self.take("-");
        if !self.take("0") {
            self.digits()?;
        }
        if self.take(".") {
            self.digits()?;
        }
        if self.take("e") || self.take("E") {
            if !self.take("-") {
                self.take("+");
            }
            self.digits()?;
        }
        Ok(&start[..start.len() - self.rest.len()])
    }

    pub(crate) fn integer<T: FromStr>(&mut self) -> Result<T> {
        let number = self.number()?;
        if number == "-0" {
            return Err("expected an integer in range");
        }
        number.parse().map_err(|_| "expected an integer in range")
    }

    fn sequence(&mut self, end: &str, mut item: impl FnMut(&mut Self) -> Result<()>) -> Result<()> {
        self.peek();
        if self.take(end) {
            return Ok(());
        }
        loop {
            item(self)?;
            self.peek();
            if self.take(end) {
                return Ok(());
            }
            self.expect(",")?;
        }
    }

    pub(crate) fn array(&mut self, item: impl FnMut(&mut Self) -> Result<()>) -> Result<()> {
        self.expect("[")?;
        self.sequence("]", item)
    }

    pub(crate) fn object(
        &mut self,
        mut field: impl FnMut(String, &mut Self) -> Result<()>,
    ) -> Result<()> {
        self.expect("{")?;
        self.sequence("}", |p| {
            let key = p.string()?;
            p.expect(":")?;
            field(key, p)
        })
    }

    // Only nesting consumes scratch space. Iterating avoids using a guest stack
    // frame for each level in arbitrary metadata or unsigned extension fields.
    pub(crate) fn raw(&mut self) -> Result<&'a str> {
        self.peek();
        let start = self.rest;
        let mut ends = Vec::new();
        loop {
            match self.peek() {
                Some(b'[' | b'{') => {
                    let end = if self.take("[") {
                        "]"
                    } else {
                        self.expect("{")?;
                        "}"
                    };
                    self.peek();
                    if !self.take(end) {
                        ends.push(end == "}");
                        if end == "}" {
                            self.scan_string(None)?;
                            self.expect(":")?;
                        }
                        continue;
                    }
                }
                Some(b'"') => self.scan_string(None)?,
                Some(b'-' | b'0'..=b'9') => {
                    self.number()?;
                }
                _ if self.take("true") || self.take("false") || self.take("null") => (),
                _ => return Err("invalid JSON value"),
            }
            loop {
                let Some(&object) = ends.last() else {
                    return Ok(&start[..start.len() - self.rest.len()]);
                };
                self.peek();
                if self.take(if object { "}" } else { "]" }) {
                    ends.pop();
                    continue;
                }
                self.expect(",")?;
                if object {
                    self.scan_string(None)?;
                    self.expect(":")?;
                }
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_roundtrip() {
        let input = r#""\ud83d\ude80\/\b\f\n\r\t\u0001\\\"日本語""#;
        let decoded = Parser::new(input).string().unwrap();
        assert_eq!(decoded, "🚀/\u{8}\u{c}\n\r\t\x01\\\"日本語");
        let mut encoded = String::new();
        quote(&mut encoded, &decoded);
        assert_eq!(encoded, r#""🚀/\b\f\n\r\t\u0001\\\"日本語""#);
    }

    #[test]
    fn validates_complete_raw_values() {
        for text in [
            "[0,]",
            "[,0]",
            "{",
            "{\"a\"}",
            "{\"x\":[],}",
            "01",
            "1.",
            "1e+",
            "[1] true",
            "\"line\n\"",
            "\u{a0}null",
            "[ true false ]",
            "[{]",
        ] {
            let mut p = Parser::new(text);
            assert!(p.raw().and_then(|_| p.end()).is_err(), "{text}");
        }
        for text in [r#""\ud800""#, r#""\udc00""#, r#""\ud800\u0041""#] {
            assert_eq!(Parser::new(text).raw().unwrap(), text);
            assert!(Parser::new(text).string().is_err());
        }
        let nested = format!(
            "{}{{\"a\":[null, false, -2.0E+3]}}{}",
            "[".repeat(5000),
            "]".repeat(5000)
        );
        assert_eq!(Parser::new(&nested).raw().unwrap(), nested);
    }
}
