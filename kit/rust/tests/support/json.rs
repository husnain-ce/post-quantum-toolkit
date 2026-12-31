// SPDX-License-Identifier: Apache-2.0 OR MIT

//! A small JSON reader for the test files of this repository. It stops the test
//! at anything it does not expect. It is not for data from elsewhere.

use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(i64),
    Text(String),
    List(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    pub fn parse(text: &str) -> Self {
        let mut reader = Reader { text, at: 0 };
        let value = reader.value();
        assert_eq!(reader.peek(), None, "more than one JSON value");
        value
    }

    /// The field of an object, or nothing if it is absent or null.
    pub fn get(&self, name: &str) -> Option<&Self> {
        let Self::Object(fields) = self else {
            panic!("{name}: not an object: {self:?}");
        };
        fields.get(name).filter(|value| **value != Self::Null)
    }

    pub fn field(&self, name: &str) -> &Self {
        self.get(name).unwrap_or_else(|| panic!("no field {name}"))
    }

    pub fn text(&self) -> &str {
        match self {
            Self::Text(text) => text,
            other => panic!("not a text: {other:?}"),
        }
    }

    pub fn number(&self) -> i64 {
        match self {
            Self::Number(number) => *number,
            other => panic!("not a number: {other:?}"),
        }
    }

    pub fn is_true(&self) -> bool {
        match self {
            Self::Bool(value) => *value,
            other => panic!("not true or false: {other:?}"),
        }
    }

    pub fn list(&self) -> &[Self] {
        match self {
            Self::List(list) => list,
            other => panic!("not a list: {other:?}"),
        }
    }

    pub fn object(&self) -> &BTreeMap<String, Self> {
        match self {
            Self::Object(fields) => fields,
            other => panic!("not an object: {other:?}"),
        }
    }
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
}

impl Reader<'_> {
    /// The next character that is not a space.
    fn peek(&mut self) -> Option<char> {
        let rest = &self.text[self.at..];
        let trimmed = rest.trim_start_matches([' ', '\n', '\r', '\t']);
        self.at += rest.len() - trimmed.len();
        trimmed.chars().next()
    }

    fn take(&mut self, token: &str) -> bool {
        self.peek();
        let found = self.text[self.at..].starts_with(token);
        if found {
            self.at += token.len();
        }
        found
    }

    fn expect(&mut self, token: &str) {
        assert!(self.take(token), "no {token} at byte {}", self.at);
    }

    fn value(&mut self) -> Json {
        match self.peek().expect("the JSON ends early") {
            '{' => self.object(),
            '[' => self.list(),
            '"' => Json::Text(self.string()),
            _ if self.take("null") => Json::Null,
            _ if self.take("true") => Json::Bool(true),
            _ if self.take("false") => Json::Bool(false),
            _ => self.number(),
        }
    }

    fn object(&mut self) -> Json {
        self.expect("{");
        let mut fields = BTreeMap::new();
        if self.take("}") {
            return Json::Object(fields);
        }
        loop {
            self.peek();
            let name = self.string();
            self.expect(":");
            let value = self.value();
            assert!(fields.insert(name, value).is_none(), "a field twice");
            if self.take("}") {
                return Json::Object(fields);
            }
            self.expect(",");
        }
    }

    fn list(&mut self) -> Json {
        self.expect("[");
        let mut items = Vec::new();
        if self.take("]") {
            return Json::List(items);
        }
        loop {
            items.push(self.value());
            if self.take("]") {
                return Json::List(items);
            }
            self.expect(",");
        }
    }

    fn number(&mut self) -> Json {
        let rest = &self.text[self.at..];
        let end = rest
            .find(|c: char| !matches!(c, '0'..='9' | '-' | '+' | '.' | 'e' | 'E'))
            .unwrap_or(rest.len());
        let number = rest[..end].parse().expect("not a whole number");
        self.at += end;
        Json::Number(number)
    }

    fn string(&mut self) -> String {
        self.expect("\"");
        let mut out = String::new();
        loop {
            let rest = &self.text[self.at..];
            let end = rest.find(['"', '\\']).expect("a string without an end");
            out.push_str(&rest[..end]);
            self.at += end + 1;
            if rest[end..].starts_with('"') {
                return out;
            }
            let escape = rest[end + 1..].chars().next().expect("half an escape");
            self.at += escape.len_utf8();
            match escape {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'b' => out.push('\u{8}'),
                'f' => out.push('\u{c}'),
                '"' | '\\' | '/' => out.push(escape),
                'u' => out.push(self.unicode()),
                other => panic!("an unknown escape {other}"),
            }
        }
    }

    fn unicode(&mut self) -> char {
        let first = self.unit();
        if !(0xd800..0xdc00).contains(&first) {
            return char::from_u32(first).expect("half a pair");
        }
        assert!(self.text[self.at..].starts_with("\\u"), "half a pair");
        self.at += 2;
        let second = self.unit().checked_sub(0xdc00).expect("half a pair");
        char::from_u32(0x10000 + ((first - 0xd800) << 10) + second).expect("half a pair")
    }

    fn unit(&mut self) -> u32 {
        let digits = &self.text[self.at..self.at + 4];
        self.at += 4;
        u32::from_str_radix(digits, 16).expect("four hex digits")
    }
}
