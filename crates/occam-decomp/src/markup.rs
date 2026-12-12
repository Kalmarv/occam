//! Render the decompiler's packed C markup (`EmitMarkup`) back into plain C text.

use crate::ids::{ATTRIB_CONTENT, ATTRIB_INDENT, ELEM_BREAK};
use crate::packed::Elem;

/// Concatenate token text; `<break indent=N>` becomes a newline plus N spaces.
pub fn render_c(doc: &Elem) -> String {
    let mut out = String::new();
    walk(doc, &mut out);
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

fn walk(el: &Elem, out: &mut String) {
    if el.id == ELEM_BREAK {
        out.push('\n');
        let n = el.int(ATTRIB_INDENT).unwrap_or(0).clamp(0, 200) as usize;
        out.extend(std::iter::repeat_n(' ', n));
        return;
    }
    if let Some(text) = el.string(ATTRIB_CONTENT) {
        out.push_str(text);
    }
    for c in &el.children {
        walk(c, out);
    }
}
