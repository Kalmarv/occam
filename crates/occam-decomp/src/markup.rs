//! Render the decompiler's packed C markup (`EmitMarkup`) back into plain C text.

use crate::ids::{ATTRIB_CONTENT, ATTRIB_INDENT, ELEM_BREAK};
use crate::packed::Elem;

/// Concatenate token text; `<break indent=N>` becomes a newline plus N spaces. A constant or
/// `DAT_` token whose address `preview` knows (a string literal) gets `/* "..." */` after it.
pub fn render_c(doc: &Elem, preview: &dyn Fn(u64) -> Option<String>) -> String {
    let mut out = String::new();
    walk(doc, preview, &mut out);
    // Trim trailing spaces per line and leading blank lines.
    let mut lines: Vec<&str> = out.lines().map(str::trim_end).collect();
    while lines.first().is_some_and(|l| l.is_empty()) {
        lines.remove(0);
    }
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    let mut s = lines.join("\n");
    s.push('\n');
    s
}

fn walk(el: &Elem, preview: &dyn Fn(u64) -> Option<String>, out: &mut String) {
    if el.id == ELEM_BREAK {
        out.push('\n');
        let n = el.int(ATTRIB_INDENT).unwrap_or(0).clamp(0, 200) as usize;
        out.extend(std::iter::repeat_n(' ', n));
        return;
    }
    if let Some(text) = el.string(ATTRIB_CONTENT) {
        out.push_str(text);
        if let Some(s) = token_address(text).and_then(preview) {
            out.push_str(" /* ");
            out.push_str(&s);
            out.push_str(" */");
        }
    }
    for c in &el.children {
        walk(c, preview, out);
    }
}

/// The address a token names: a hex constant (`0x146780da7`) or a default data label
/// (`DAT_146780da7`).
fn token_address(text: &str) -> Option<u64> {
    let hex = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("DAT_"))?;
    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::token_address;

    #[test]
    fn token_addresses() {
        assert_eq!(token_address("0x146780da7"), Some(0x1_4678_0da7));
        assert_eq!(token_address("DAT_146780da7"), Some(0x1_4678_0da7));
        assert_eq!(token_address("0x"), None);
        assert_eq!(token_address("FUN_146780da7"), None);
        assert_eq!(token_address("0x12u"), None);
    }
}
