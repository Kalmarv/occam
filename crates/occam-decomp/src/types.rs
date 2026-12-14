//! Minimal C type model for agent-written signatures and structs, plus its decompiler encoding.

use std::collections::HashSet;
use std::sync::Arc;

use anyhow::{Result, bail};

use crate::ids::*;
use crate::packed::Encoder;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Meta {
    Unknown,
    Int,
    Uint,
    Bool,
    Float,
    Code,
}

impl Meta {
    fn as_str(self) -> &'static str {
        match self {
            Meta::Unknown => "unknown",
            Meta::Int => "int",
            Meta::Uint => "uint",
            Meta::Bool => "bool",
            Meta::Float => "float",
            Meta::Code => "code",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Field {
    pub offset: u32,
    pub name: String,
    pub ty: CType,
}

#[derive(Clone, Debug)]
pub struct StructDef {
    pub name: String,
    pub size: u32,
    pub fields: Vec<Field>,
}

#[derive(Clone, Debug)]
pub enum CType {
    Void,
    Base {
        name: String,
        size: u32,
        meta: Meta,
        is_char: bool,
    },
    Ptr(Box<CType>),
    Array(Box<CType>, u32),
    Struct(Arc<StructDef>),
}

/// Core types registered with the decompiler (`<coretypes>`); names mirror Ghidra's builtins.
pub const CORE_TYPES: &[(&str, u32, Meta, bool)] = &[
    ("undefined", 1, Meta::Unknown, false),
    ("undefined2", 2, Meta::Unknown, false),
    ("undefined4", 4, Meta::Unknown, false),
    ("undefined8", 8, Meta::Unknown, false),
    ("bool", 1, Meta::Bool, false),
    ("char", 1, Meta::Int, true),
    ("uchar", 1, Meta::Uint, false),
    ("short", 2, Meta::Int, false),
    ("ushort", 2, Meta::Uint, false),
    ("int", 4, Meta::Int, false),
    ("uint", 4, Meta::Uint, false),
    ("longlong", 8, Meta::Int, false),
    ("ulonglong", 8, Meta::Uint, false),
    ("float", 4, Meta::Float, false),
    ("double", 8, Meta::Float, false),
    ("float10", 10, Meta::Float, false),
    ("code", 1, Meta::Code, false),
];

/// The `<coretypes>` XML document sent with `registerProgram`.
pub fn coretypes_xml() -> String {
    let mut s = String::from("<coretypes>\n<void/>\n");
    for (name, size, meta, is_char) in CORE_TYPES {
        s.push_str(&format!(
            "<type name=\"{name}\" size=\"{size}\" metatype=\"{}\"{}/>\n",
            meta.as_str(),
            if *is_char { " char=\"true\"" } else { "" }
        ));
    }
    s.push_str("<type name=\"wchar_t\" size=\"2\" metatype=\"int\" utf=\"true\"/>\n");
    s.push_str("</coretypes>\n");
    s
}

impl CType {
    pub fn base(name: &str) -> Option<CType> {
        let canon = match name {
            "void" => return Some(CType::Void),
            "i8" => ("char", 1, Meta::Int, false),
            "u8" => ("uchar", 1, Meta::Uint, false),
            "i16" => ("short", 2, Meta::Int, false),
            "u16" => ("ushort", 2, Meta::Uint, false),
            "i32" => ("int", 4, Meta::Int, false),
            "u32" => ("uint", 4, Meta::Uint, false),
            "i64" | "__int64" => ("longlong", 8, Meta::Int, false),
            "u64" => ("ulonglong", 8, Meta::Uint, false),
            "f32" => ("float", 4, Meta::Float, false),
            "f64" => ("double", 8, Meta::Float, false),
            "int8_t" | "signed char" | "sbyte" => ("char", 1, Meta::Int, false),
            "uint8_t" | "unsigned char" | "byte" | "BYTE" | "uchar" => {
                ("uchar", 1, Meta::Uint, false)
            }
            "char" => ("char", 1, Meta::Int, true),
            "bool" | "_Bool" => ("bool", 1, Meta::Bool, false),
            "int16_t" | "short" | "signed short" => ("short", 2, Meta::Int, false),
            "uint16_t" | "unsigned short" | "ushort" | "WORD" => ("ushort", 2, Meta::Uint, false),
            "wchar_t" | "wchar16" | "char16_t" => {
                return Some(CType::Base {
                    name: "wchar_t".into(),
                    size: 2,
                    meta: Meta::Int,
                    is_char: false,
                });
            }
            "int32_t" | "int" | "signed int" | "long" | "BOOL" | "INT" => {
                ("int", 4, Meta::Int, false)
            }
            "uint32_t" | "unsigned" | "unsigned int" | "unsigned long" | "uint" | "DWORD"
            | "UINT" => ("uint", 4, Meta::Uint, false),
            "int64_t" | "long long" | "longlong" | "ptrdiff_t" | "intptr_t" | "ssize_t"
            | "INT64" => ("longlong", 8, Meta::Int, false),
            "uint64_t" | "unsigned long long" | "ulonglong" | "size_t" | "uintptr_t" | "QWORD"
            | "UINT64" => ("ulonglong", 8, Meta::Uint, false),
            "float" => ("float", 4, Meta::Float, false),
            "double" => ("double", 8, Meta::Float, false),
            "undefined" | "undefined1" => ("undefined", 1, Meta::Unknown, false),
            "undefined2" => ("undefined2", 2, Meta::Unknown, false),
            "undefined4" => ("undefined4", 4, Meta::Unknown, false),
            "undefined8" => ("undefined8", 8, Meta::Unknown, false),
            _ => return None,
        };
        Some(CType::Base {
            name: canon.0.into(),
            size: canon.1,
            meta: canon.2,
            is_char: canon.3,
        })
    }

    pub fn size(&self) -> u32 {
        match self {
            CType::Void => 1,
            CType::Base { size, .. } => *size,
            CType::Ptr(_) => 8,
            CType::Array(t, n) => t.size() * n,
            CType::Struct(s) => s.size,
        }
    }

    pub fn is_float(&self) -> bool {
        matches!(
            self,
            CType::Base {
                meta: Meta::Float,
                ..
            }
        )
    }

    pub fn display(&self) -> String {
        match self {
            CType::Void => "void".into(),
            CType::Base { name, .. } => name.clone(),
            CType::Ptr(t) => format!("{} *", t.display()),
            CType::Array(t, n) => format!("{}[{n}]", t.display()),
            CType::Struct(s) => s.name.clone(),
        }
    }

    /// Encode as a decompiler `<type>`; structs already defined in this message become `<typeref>`.
    pub fn encode(&self, e: &mut Encoder, defined: &mut HashSet<String>) {
        match self {
            CType::Void => {
                e.open(ELEM_VOID).close(ELEM_VOID);
            }
            CType::Base {
                name,
                size,
                meta,
                is_char,
            } => {
                e.open(ELEM_TYPE)
                    .str(ATTRIB_NAME, name)
                    .sint(ATTRIB_SIZE, *size as i64)
                    .str(ATTRIB_METATYPE, meta.as_str());
                if *is_char {
                    e.bool(ATTRIB_CHAR, true);
                }
                if name == "wchar_t" {
                    e.bool(ATTRIB_UTF, true);
                }
                e.close(ELEM_TYPE);
            }
            CType::Ptr(t) => {
                e.open(ELEM_TYPE)
                    .str(ATTRIB_NAME, "")
                    .sint(ATTRIB_SIZE, 8)
                    .str(ATTRIB_METATYPE, "ptr");
                // `void *` is spelled as a pointer to `undefined` like Ghidra does.
                match t.as_ref() {
                    CType::Void => CType::base("undefined").unwrap().encode(e, defined),
                    inner => inner.encode(e, defined),
                }
                e.close(ELEM_TYPE);
            }
            CType::Array(t, n) => {
                e.open(ELEM_TYPE)
                    .str(ATTRIB_NAME, "")
                    .sint(ATTRIB_SIZE, self.size() as i64)
                    .str(ATTRIB_METATYPE, "array")
                    .sint(ATTRIB_ARRAYSIZE, *n as i64);
                t.encode(e, defined);
                e.close(ELEM_TYPE);
            }
            CType::Struct(s) => {
                let id = struct_id(&s.name);
                if !defined.insert(s.name.clone()) {
                    e.open(ELEM_TYPEREF)
                        .str(ATTRIB_NAME, &s.name)
                        .uint(ATTRIB_ID, id)
                        .close(ELEM_TYPEREF);
                    return;
                }
                e.open(ELEM_TYPE)
                    .str(ATTRIB_NAME, &s.name)
                    .uint(ATTRIB_ID, id)
                    .sint(ATTRIB_SIZE, s.size.max(1) as i64)
                    .str(ATTRIB_METATYPE, "struct");
                for f in &s.fields {
                    e.open(ELEM_FIELD)
                        .str(ATTRIB_NAME, &f.name)
                        .sint(ATTRIB_OFFSET, f.offset as i64);
                    f.ty.encode(e, defined);
                    e.close(ELEM_FIELD);
                }
                e.close(ELEM_TYPE);
            }
        }
    }
}

/// Stable, non-zero type id for a named struct (top bit clear, outside Ghidra's internal id range).
pub fn struct_id(name: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in name.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    (h >> 8) | 1
}

#[derive(Clone, Debug)]
pub struct Param {
    pub name: String,
    pub ty: CType,
}

#[derive(Clone, Debug)]
pub struct Prototype {
    pub ret: CType,
    pub params: Vec<Param>,
    pub varargs: bool,
    pub noreturn: bool,
}

/// Parse a C declaration like `int __fastcall Foo(Player *this, float dt)`.
///
/// `resolve` maps a type name (e.g. a `user_structs` name) to its definition. Unknown names
/// that are only used behind a pointer become opaque structs; by value they are an error.
pub fn parse_signature(
    sig: &str,
    resolve: &dyn Fn(&str) -> Option<CType>,
) -> Result<(Option<String>, Prototype)> {
    let mut noreturn = false;
    let mut cleaned = sig.trim().trim_end_matches(';').to_string();
    for kw in [
        "[[noreturn]]",
        "__declspec(noreturn)",
        "_Noreturn",
        "__noreturn",
        "noreturn",
    ] {
        if cleaned.contains(kw) {
            noreturn = true;
            cleaned = cleaned.replace(kw, " ");
        }
    }
    let sig = cleaned.trim();
    let open = sig
        .find('(')
        .ok_or_else(|| anyhow::anyhow!("signature needs a parameter list: {sig}"))?;
    let close = sig
        .rfind(')')
        .ok_or_else(|| anyhow::anyhow!("unbalanced parentheses in signature: {sig}"))?;
    let head = sig[..open].trim();
    let args = sig[open + 1..close].trim();
    // Head: return type followed by an optional calling convention and name.
    let head_tokens: Vec<&str> = tokenize(head);
    let mut name = None;
    let mut ret_tokens = head_tokens.clone();
    if let Some(last) = head_tokens.last()
        && !last.ends_with('*')
        && head_tokens.len() > 1
        && !is_type_word(last)
    {
        name = Some(last.to_string());
        ret_tokens.pop();
    }
    ret_tokens.retain(|t| !is_callconv(t));
    let ret = parse_type(&ret_tokens.join(" "), resolve)?;
    let mut params = Vec::new();
    let mut varargs = false;
    if !(args.is_empty() || args == "void") {
        for (i, a) in split_args(args).into_iter().enumerate() {
            let a = a.trim();
            if a == "..." {
                varargs = true;
                continue;
            }
            let toks = tokenize(a);
            let (ty_toks, pname) = match toks.last() {
                Some(l) if toks.len() > 1 && !l.ends_with('*') && !is_type_word(l) => {
                    (&toks[..toks.len() - 1], l.to_string())
                }
                _ => (&toks[..], format!("param_{}", i + 1)),
            };
            let ty = parse_type(&ty_toks.join(" "), resolve)?;
            if matches!(ty, CType::Void) {
                bail!("parameter {pname} cannot be void");
            }
            params.push(Param { name: pname, ty });
        }
    }
    Ok((
        name,
        Prototype {
            ret,
            params,
            varargs,
            noreturn,
        },
    ))
}

fn split_args(s: &str) -> Vec<String> {
    s.split(',').map(str::to_string).collect()
}

fn tokenize(s: &str) -> Vec<&str> {
    // Keep `*` attached to the preceding token so `Foo *p` and `Foo* p` read the same.
    let mut out: Vec<&str> = Vec::new();
    let mut start = None;
    for (i, c) in s.char_indices() {
        if c.is_whitespace() {
            if let Some(st) = start.take() {
                out.push(&s[st..i]);
            }
        } else if c == '*' {
            if let Some(st) = start.take() {
                out.push(&s[st..i]);
            }
            out.push(&s[i..i + 1]);
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(st) = start {
        out.push(&s[st..]);
    }
    // Merge standalone '*' tokens into the previous token.
    let mut merged: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < out.len() {
        if out[i] == "*" && !merged.is_empty() {
            let prev = merged.pop().unwrap();
            let base = prev.as_ptr() as usize - s.as_ptr() as usize;
            let mut end = out[i].as_ptr() as usize - s.as_ptr() as usize + 1;
            while i + 1 < out.len() && out[i + 1] == "*" {
                i += 1;
                end = out[i].as_ptr() as usize - s.as_ptr() as usize + 1;
            }
            merged.push(&s[base..end]);
        } else {
            merged.push(out[i]);
        }
        i += 1;
    }
    merged
}

fn is_callconv(t: &str) -> bool {
    matches!(
        t,
        "__fastcall"
            | "__thiscall"
            | "__cdecl"
            | "__stdcall"
            | "__vectorcall"
            | "WINAPI"
            | "static"
            | "virtual"
            | "inline"
    )
}

fn is_type_word(t: &str) -> bool {
    matches!(
        t,
        "int"
            | "char"
            | "short"
            | "long"
            | "unsigned"
            | "signed"
            | "float"
            | "double"
            | "void"
            | "bool"
            | "const"
    )
}

/// Parse a field or variable type: `float`, `Player *`, `char[16]`, `u32`.
pub fn parse_type_decl(s: &str, resolve: &dyn Fn(&str) -> Option<CType>) -> Result<CType> {
    let s = s.trim();
    if let Some((base, n)) = s.strip_suffix(']').and_then(|t| t.rsplit_once('[')) {
        let n = n.trim();
        let n = match n.strip_prefix("0x") {
            Some(h) => u32::from_str_radix(h, 16)?,
            None => n.parse::<u32>()?,
        };
        return Ok(CType::Array(Box::new(parse_type_decl(base, resolve)?), n));
    }
    parse_type(s, resolve)
}

fn parse_type(s: &str, resolve: &dyn Fn(&str) -> Option<CType>) -> Result<CType> {
    let s = s.trim();
    let stars = s
        .chars()
        .rev()
        .take_while(|c| *c == '*' || c.is_whitespace())
        .filter(|c| *c == '*')
        .count();
    let base = s.trim_end_matches(|c: char| c == '*' || c.is_whitespace());
    let base = base
        .split_whitespace()
        .filter(|w| !matches!(*w, "const" | "volatile" | "struct" | "class" | "enum"))
        .collect::<Vec<_>>()
        .join(" ");
    if base.is_empty() {
        bail!("missing type in '{s}'");
    }
    let mut ty = match CType::base(&base) {
        Some(t) => t,
        None => match resolve(&base) {
            Some(t) => t,
            None if stars > 0 => CType::Struct(Arc::new(StructDef {
                name: base.clone(),
                size: 0,
                fields: Vec::new(),
            })),
            None => bail!("unknown type '{base}' (define it with `occam bin struct add`)"),
        },
    };
    for _ in 0..stars {
        ty = CType::Ptr(Box::new(ty));
    }
    Ok(ty)
}

/// Win64 storage for a parameter at `index`: (register name, or None for stack) and stack offset.
pub fn win64_param_storage(index: usize, ty: &CType) -> ParamStorage {
    const INT: [&str; 4] = ["RCX", "RDX", "R8", "R9"];
    const FLT: [&str; 4] = ["XMM0_Qa", "XMM1_Qa", "XMM2_Qa", "XMM3_Qa"];
    const FLT4: [&str; 4] = ["XMM0_Da", "XMM1_Da", "XMM2_Da", "XMM3_Da"];
    if index < 4 {
        if ty.is_float() {
            let r = if ty.size() == 4 {
                FLT4[index]
            } else {
                FLT[index]
            };
            return ParamStorage::Register(r);
        }
        if ty.size() <= 8 {
            return ParamStorage::Register(INT[index]);
        }
        // Larger aggregates are passed by hidden reference; keep the register slot.
        return ParamStorage::Register(INT[index]);
    }
    ParamStorage::Stack(0x28 + 8 * (index as i64 - 4))
}

#[derive(Clone, Copy, Debug)]
pub enum ParamStorage {
    Register(&'static str),
    Stack(i64),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_signature_with_struct_pointer() {
        let player = CType::Struct(Arc::new(StructDef {
            name: "Player".into(),
            size: 0x20,
            fields: vec![],
        }));
        let resolve = |n: &str| (n == "Player").then(|| player.clone());
        let (name, p) = parse_signature(
            "float __fastcall Player::Tick(Player* self, float dt, const char *msg)",
            &resolve,
        )
        .unwrap();
        assert_eq!(name.as_deref(), Some("Player::Tick"));
        assert!(p.ret.is_float());
        assert_eq!(p.params.len(), 3);
        assert_eq!(p.params[0].name, "self");
        assert!(
            matches!(&p.params[0].ty, CType::Ptr(t) if matches!(t.as_ref(), CType::Struct(s) if s.name == "Player"))
        );
        assert_eq!(p.params[2].ty.display(), "char *");
        let (_, v) = parse_signature("void f(void)", &resolve).unwrap();
        assert!(v.params.is_empty());
        assert!(parse_signature("Unknown f(int)", &resolve).is_err());
    }
}
