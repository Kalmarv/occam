//! Small MSVC demangler for RTTI type-descriptor names (`.?AVFoo@ns@@` -> `ns::Foo`).
//!
//! Covers qualified names, templates with type and integer arguments, back-references, basic
//! types, pointers/references and anonymous namespaces. Anything else returns `None` and callers
//! keep the mangled name.

/// Demangle a TypeDescriptor name such as `.?AVFoo@@` or `.?AU?$Pair@HM@std@@`.
pub fn demangle_type_descriptor(mangled: &str) -> Option<String> {
    let rest = mangled.strip_prefix(".?A")?;
    let mut p = Parser::new(rest.as_bytes());
    let s = p.class_type()?;
    (p.i == p.s.len()).then_some(s)
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    names: Vec<String>,
    types: Vec<String>,
}

impl<'a> Parser<'a> {
    fn new(s: &'a [u8]) -> Self {
        Self {
            s,
            i: 0,
            names: Vec::new(),
            types: Vec::new(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn eat(&mut self, b: u8) -> bool {
        if self.peek() == Some(b) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn eat_str(&mut self, t: &str) -> bool {
        if self.s[self.i..].starts_with(t.as_bytes()) {
            self.i += t.len();
            true
        } else {
            false
        }
    }

    /// `V`/`U`/`T`/`W4` + qualified name.
    fn class_type(&mut self) -> Option<String> {
        match self.peek()? {
            b'V' | b'U' | b'T' => {
                self.i += 1;
                self.qualified_name()
            }
            b'W' => {
                self.i += 1;
                self.i += 1; // enum underlying-type code
                self.qualified_name()
            }
            _ => None,
        }
    }

    /// Fragments innermost-first, terminated by `@`.
    fn qualified_name(&mut self) -> Option<String> {
        let mut parts = Vec::new();
        loop {
            if self.eat(b'@') {
                break;
            }
            parts.push(self.fragment()?);
            if parts.len() > 64 {
                return None;
            }
        }
        parts.reverse();
        Some(parts.join("::"))
    }

    fn fragment(&mut self) -> Option<String> {
        let c = self.peek()?;
        if c.is_ascii_digit() {
            self.i += 1;
            return self.names.get((c - b'0') as usize).cloned();
        }
        if self.eat_str("?$") {
            let t = self.template()?;
            self.remember_name(&t);
            return Some(t);
        }
        if self.eat_str("?A0x") {
            self.simple()?;
            return Some("`anonymous namespace'".to_string());
        }
        if self.eat(b'?') {
            // Numbered nested scope `?1??name@...` or other specials: keep raw text up to '@'.
            let s = self.simple()?;
            return Some(format!("`{s}'"));
        }
        let s = self.simple()?;
        self.remember_name(&s);
        Some(s)
    }

    fn remember_name(&mut self, s: &str) {
        if self.names.len() < 10 && !self.names.iter().any(|n| n == s) {
            self.names.push(s.to_string());
        }
    }

    fn simple(&mut self) -> Option<String> {
        let start = self.i;
        while self.peek()? != b'@' {
            self.i += 1;
        }
        let s = std::str::from_utf8(&self.s[start..self.i])
            .ok()?
            .to_string();
        self.i += 1;
        Some(s)
    }

    /// After `?$`: `name@` then arguments up to `@`. Templates have their own back-reference tables.
    fn template(&mut self) -> Option<String> {
        let outer_names = std::mem::take(&mut self.names);
        let outer_types = std::mem::take(&mut self.types);
        let result = (|| {
            let name = self.simple()?;
            self.names.push(name.clone());
            let mut args = Vec::new();
            loop {
                if self.eat(b'@') {
                    break;
                }
                args.push(self.template_arg()?);
                if args.len() > 64 {
                    return None;
                }
            }
            let mut out = format!("{name}<{}", args.join(","));
            if out.ends_with('>') {
                out.push(' ');
            }
            out.push('>');
            Some(out)
        })();
        self.names = outer_names;
        self.types = outer_types;
        result
    }

    fn template_arg(&mut self) -> Option<String> {
        if self.eat_str("$0") {
            return Some(self.number()?.to_string());
        }
        if self.eat_str("$$V") || self.eat_str("$$Z") {
            return Some(String::new());
        }
        if self.eat_str("$1") {
            // Address of a symbol: keep the mangled symbol.
            let start = self.i;
            let mut depth = 0i32;
            while let Some(c) = self.peek() {
                if c == b'@' {
                    depth += 1;
                    if depth >= 2 && self.s.get(self.i + 1) != Some(&b'@') {
                        self.i += 1;
                        break;
                    }
                } else {
                    depth = 0;
                }
                self.i += 1;
            }
            return Some(format!(
                "&{}",
                String::from_utf8_lossy(&self.s[start..self.i])
            ));
        }
        self.ty()
    }

    /// MSVC encoded number: `0`-`9` = 1..10, hex digits `A`-`P` terminated by `@`, `?` = negative.
    fn number(&mut self) -> Option<i64> {
        let neg = self.eat(b'?');
        let c = self.peek()?;
        let v = if c.is_ascii_digit() {
            self.i += 1;
            (c - b'0') as i64 + 1
        } else {
            let mut v: i64 = 0;
            loop {
                let c = self.peek()?;
                self.i += 1;
                if c == b'@' {
                    break;
                }
                if !(b'A'..=b'P').contains(&c) {
                    return None;
                }
                v = v.checked_mul(16)? + (c - b'A') as i64;
            }
            v
        };
        Some(if neg { -v } else { v })
    }

    fn ty(&mut self) -> Option<String> {
        let c = self.peek()?;
        if c.is_ascii_digit() {
            self.i += 1;
            return self.types.get((c - b'0') as usize).cloned();
        }
        let start = self.i;
        let basic = match c {
            b'C' => Some("signed char"),
            b'D' => Some("char"),
            b'E' => Some("unsigned char"),
            b'F' => Some("short"),
            b'G' => Some("unsigned short"),
            b'H' => Some("int"),
            b'I' => Some("unsigned int"),
            b'J' => Some("long"),
            b'K' => Some("unsigned long"),
            b'M' => Some("float"),
            b'N' => Some("double"),
            b'O' => Some("long double"),
            b'X' => Some("void"),
            _ => None,
        };
        if let Some(b) = basic {
            self.i += 1;
            return Some(b.to_string());
        }
        let out = if self.eat(b'_') {
            let c = self.peek()?;
            self.i += 1;
            match c {
                b'J' => "__int64",
                b'K' => "unsigned __int64",
                b'N' => "bool",
                b'W' => "wchar_t",
                b'S' => "char16_t",
                b'U' => "char32_t",
                b'Q' => "char8_t",
                _ => return None,
            }
            .to_string()
        } else {
            match c {
                b'V' | b'U' | b'T' | b'W' => self.class_type()?,
                b'P' | b'Q' | b'R' | b'S' | b'A' | b'B' => {
                    self.i += 1;
                    let sym = if matches!(c, b'A' | b'B') { "&" } else { "*" };
                    self.pointee(sym)?
                }
                b'$' if self.s[self.i..].starts_with(b"$$Q") => {
                    self.i += 3;
                    self.pointee("&&")?
                }
                _ => return None,
            }
        };
        if self.i - start > 1 && self.types.len() < 10 && !self.types.iter().any(|t| *t == out) {
            self.types.push(out.clone());
        }
        Some(out)
    }

    fn pointee(&mut self, sym: &str) -> Option<String> {
        self.eat(b'E'); // __ptr64
        let cv = match self.peek()? {
            b'A' => "",
            b'B' => " const",
            b'C' => " volatile",
            b'D' => " const volatile",
            _ => return None,
        };
        self.i += 1;
        let inner = self.ty()?;
        Some(format!("{inner}{cv} {sym}"))
    }
}

#[cfg(test)]
mod tests {
    use super::demangle_type_descriptor as d;

    #[test]
    fn type_descriptors() {
        assert_eq!(d(".?AVtype_info@@").as_deref(), Some("type_info"));
        assert_eq!(d(".?AVbad_alloc@std@@").as_deref(), Some("std::bad_alloc"));
        assert_eq!(d(".?AUFoo@Bar@Baz@@").as_deref(), Some("Baz::Bar::Foo"));
        assert_eq!(
            d(".?AV?$basic_ostream@DU?$char_traits@D@std@@@std@@").as_deref(),
            Some("std::basic_ostream<char,std::char_traits<char> >")
        );
        assert_eq!(d(".?AV?$Array@H$0BA@@@").as_deref(), Some("Array<int,16>"));
        assert_eq!(
            d(".?AVImpl@?A0x1234abcd@ns@@").as_deref(),
            Some("ns::`anonymous namespace'::Impl")
        );
        assert_eq!(
            d(".?AV?$Holder@PEAVWidget@@@@").as_deref(),
            Some("Holder<Widget *>")
        );
        assert_eq!(d(".?AVbroken"), None);
    }
}
