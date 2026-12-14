//! Typed reads of static data: `--schema "id:u32,name:ptr,cb:ptr"` or a user struct (`@Name`),
//! with pointers resolved to strings, functions, vtables and RTTI-typed objects.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::db::BinDb;

#[derive(Clone, Debug, PartialEq)]
pub enum FieldKind {
    Int {
        size: u32,
        signed: bool,
    },
    Float {
        size: u32,
    },
    /// Pointer-sized absolute address.
    Ptr,
    /// 32-bit image-relative address.
    Rva,
    /// Inline fixed-size string.
    Chars(u32),
    Bytes(u32),
}

impl FieldKind {
    fn size(&self, ptr: u32) -> u32 {
        match self {
            FieldKind::Int { size, .. } | FieldKind::Float { size } => *size,
            FieldKind::Ptr => ptr,
            FieldKind::Rva => 4,
            FieldKind::Chars(n) | FieldKind::Bytes(n) => *n,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SchemaField {
    pub name: String,
    pub offset: u32,
    pub kind: FieldKind,
    pub ty: String,
}

#[derive(Clone, Debug)]
pub struct Schema {
    pub fields: Vec<SchemaField>,
    pub size: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DataField {
    pub name: String,
    pub offset: u32,
    #[serde(rename = "type")]
    pub ty: String,
    pub value: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desc: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DataRecord {
    pub index: u32,
    pub rva: u32,
    pub va: u64,
    pub fields: Vec<DataField>,
}

/// Map a type name (`u32`, `float`, `Player *`, `char[16]`) to a field kind.
pub fn kind_of(ty: &str) -> Result<FieldKind> {
    let t = ty.trim();
    if t.ends_with('*') || t == "ptr" || t == "void*" || t == "pointer" {
        return Ok(FieldKind::Ptr);
    }
    if let Some((base, n)) = t.strip_suffix(']').and_then(|s| s.split_once('[')) {
        let n = crate::parse_hex_or_dec_u64(n)? as u32;
        return Ok(match base.trim() {
            "char" | "cstr" | "str" => FieldKind::Chars(n),
            "u8" | "byte" | "bytes" | "uint8_t" | "pad" | "undefined" | "uchar" => {
                FieldKind::Bytes(n)
            }
            other => {
                let k = kind_of(other)?;
                FieldKind::Bytes(k.size(8) * n)
            }
        });
    }
    Ok(match t {
        "u8" | "uint8_t" | "uchar" | "byte" | "BYTE" | "unsigned char" | "bool" | "undefined1" => {
            FieldKind::Int {
                size: 1,
                signed: false,
            }
        }
        "i8" | "int8_t" | "char" | "signed char" => FieldKind::Int {
            size: 1,
            signed: true,
        },
        "u16" | "uint16_t" | "ushort" | "word" | "WORD" | "unsigned short" | "wchar_t"
        | "undefined2" => FieldKind::Int {
            size: 2,
            signed: false,
        },
        "i16" | "int16_t" | "short" => FieldKind::Int {
            size: 2,
            signed: true,
        },
        "u32" | "uint32_t" | "uint" | "dword" | "DWORD" | "unsigned int" | "unsigned"
        | "undefined4" => FieldKind::Int {
            size: 4,
            signed: false,
        },
        "i32" | "int32_t" | "int" | "long" | "BOOL" => FieldKind::Int {
            size: 4,
            signed: true,
        },
        "u64" | "uint64_t" | "ulonglong" | "qword" | "QWORD" | "size_t" | "unsigned long long"
        | "undefined8" | "uintptr_t" => FieldKind::Int {
            size: 8,
            signed: false,
        },
        "i64" | "int64_t" | "longlong" | "long long" | "__int64" | "intptr_t" | "ptrdiff_t" => {
            FieldKind::Int {
                size: 8,
                signed: true,
            }
        }
        "f32" | "float" => FieldKind::Float { size: 4 },
        "f64" | "double" => FieldKind::Float { size: 8 },
        "rva" | "rva32" | "ibo32" => FieldKind::Rva,
        other => bail!(
            "unknown field type '{other}' (u8..u64, i8..i64, f32, f64, ptr, rva, char[N], bytes[N], T *)"
        ),
    })
}

impl BinDb {
    /// `name:type,...` (offsets follow sequentially, `@0x10` pins one: `hp:f32@0x10`), or
    /// `@StructName` for a user struct.
    pub fn parse_schema(&self, spec: &str) -> Result<Schema> {
        let ptr = if self.pe.is_64 { 8 } else { 4 };
        if let Some(name) = spec.trim().strip_prefix('@') {
            let Some(s) = self.struct_get(name)? else {
                bail!("no user struct named '{name}'")
            };
            let mut fields = Vec::new();
            for f in &s.fields {
                let kind = kind_of(&f.field_type).unwrap_or_else(|_| {
                    // Unknown/opaque types become raw bytes up to the next field.
                    FieldKind::Bytes(4)
                });
                fields.push(SchemaField {
                    name: f.field_name.clone(),
                    offset: f.offset,
                    kind,
                    ty: f.field_type.clone(),
                });
            }
            let end = fields
                .iter()
                .map(|f| f.offset + f.kind.size(ptr))
                .max()
                .unwrap_or(0);
            return Ok(Schema {
                size: s.size.unwrap_or(end).max(end),
                fields,
            });
        }
        let mut fields = Vec::new();
        let mut at = 0u32;
        for (i, part) in spec
            .split([',', ';'])
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .enumerate()
        {
            let (decl, pinned) = match part.rsplit_once('@') {
                Some((d, o)) => (d, Some(crate::parse_hex_or_dec_u64(o)? as u32)),
                None => (part, None),
            };
            let (name, ty) = match decl.split_once(':') {
                Some((n, t)) => (n.trim().to_string(), t.trim()),
                None => (format!("f{i}"), decl.trim()),
            };
            let kind = kind_of(ty)?;
            if let Some(o) = pinned {
                at = o;
            }
            let size = kind.size(ptr);
            fields.push(SchemaField {
                name,
                offset: at,
                kind,
                ty: ty.to_string(),
            });
            at += size;
        }
        if fields.is_empty() {
            bail!("empty schema");
        }
        Ok(Schema { fields, size: at })
    }

    /// Read `count` records of `schema` starting at `rva` (`stride` defaults to the schema size).
    /// Fails when `rva` has no file bytes (`.bss`, outside the image); stops at the first later
    /// record without any.
    pub fn read_data(
        &self,
        rva: u32,
        schema: &Schema,
        count: u32,
        stride: Option<u32>,
    ) -> Result<Vec<DataRecord>> {
        if let Some(why) = self.pe.unbacked_reason(rva) {
            bail!("{why}");
        }
        let ptr = if self.pe.is_64 { 8 } else { 4 };
        let stride = stride.unwrap_or(schema.size).max(1);
        let mut out = Vec::new();
        for i in 0..count {
            let base = rva + i * stride;
            if self.pe.slice_at_rva(base, 1).is_none() {
                break;
            }
            let mut fields = Vec::new();
            for f in &schema.fields {
                let at = base + f.offset;
                let size = f.kind.size(ptr) as usize;
                let Some(b) = self.pe.slice_at_rva(at, size).filter(|b| b.len() == size) else {
                    fields.push(DataField {
                        name: f.name.clone(),
                        offset: f.offset,
                        ty: f.ty.clone(),
                        value: Value::Null,
                        desc: Some("unmapped".into()),
                    });
                    continue;
                };
                let le = |b: &[u8]| -> u64 {
                    let mut buf = [0u8; 8];
                    buf[..b.len()].copy_from_slice(b);
                    u64::from_le_bytes(buf)
                };
                let (value, desc) = match &f.kind {
                    FieldKind::Int { size, signed } => {
                        let raw = le(b);
                        let v = if *signed {
                            let shift = 64 - size * 8;
                            json!(((raw << shift) as i64) >> shift)
                        } else {
                            json!(raw)
                        };
                        (v, None)
                    }
                    FieldKind::Float { size: 4 } => {
                        (json!(f32::from_le_bytes(b.try_into().unwrap())), None)
                    }
                    FieldKind::Float { .. } => {
                        (json!(f64::from_le_bytes(b.try_into().unwrap())), None)
                    }
                    FieldKind::Ptr => {
                        let v = le(b);
                        (json!(format!("0x{v:x}")), self.describe_pointer(v))
                    }
                    FieldKind::Rva => {
                        let v = le(b) as u32;
                        (
                            json!(format!("0x{v:x}")),
                            if v == 0 { None } else { self.describe_rva(v) },
                        )
                    }
                    FieldKind::Chars(_) => {
                        let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
                        (json!(String::from_utf8_lossy(&b[..n])), None)
                    }
                    FieldKind::Bytes(_) => {
                        let hex: Vec<String> = b.iter().map(|x| format!("{x:02x}")).collect();
                        (json!(hex.join(" ")), None)
                    }
                };
                fields.push(DataField {
                    name: f.name.clone(),
                    offset: f.offset,
                    ty: f.ty.clone(),
                    value,
                    desc,
                });
            }
            out.push(DataRecord {
                index: i,
                rva: base,
                va: self.va(base),
                fields,
            });
        }
        Ok(out)
    }

    /// What an absolute pointer value refers to.
    pub fn describe_pointer(&self, v: u64) -> Option<String> {
        if v == 0 {
            return Some("null".into());
        }
        self.describe_rva(self.pe.ptr_to_rva(v)?)
    }

    /// Import, function, vtable, string, RTTI-typed object or nearest label for an RVA.
    pub fn describe_rva(&self, rva: u32) -> Option<String> {
        if let Some(imp) = self.pe.iat_by_rva.get(&rva) {
            return Some(format!("import {imp}"));
        }
        if self.pe.section_for_rva(rva).is_none() {
            return None;
        }
        if let Some(f) = self.function_at(rva) {
            let _ = f;
            return Some(format!("fn {}", self.func_label(rva)));
        }
        if let Ok(Some(vt)) = self.vtable_at(rva, false) {
            return Some(format!("vtable {}", vt.name));
        }
        if let Some(s) = self.string_at(rva) {
            return Some(s);
        }
        // An object whose first pointer is a vtable.
        if !self.pe.is_exec_rva(rva) {
            if let Some(vp) = self.pe.read_u64(rva).and_then(|v| self.pe.ptr_to_rva(v)) {
                if let Ok(Some(vt)) = self.vtable_at(vp, false) {
                    let class = vt
                        .name
                        .split("::vftable")
                        .next()
                        .unwrap_or(&vt.name)
                        .to_string();
                    return Some(format!("&{} ({class} object)", self.label(rva)));
                }
            }
        }
        Some(self.label(rva))
    }

    /// A quoted string literal at `rva` from the index, or read directly.
    pub fn string_at(&self, rva: u32) -> Option<String> {
        self.indexed_string_at(rva, 120)
            .or_else(|| self.pe.read_string_at_rva(rva, 120))
    }

    /// The indexed string starting exactly at `rva`, quoted as a C literal (`L"..."` for
    /// UTF-16) and cut to `max_chars`.
    pub fn indexed_string_at(&self, rva: u32, max_chars: usize) -> Option<String> {
        let (enc, text): (String, String) = self
            .conn
            .prepare_cached("SELECT enc, text FROM strings WHERE rva=?1")
            .ok()?
            .query_row([rva], |r| Ok((r.get(0)?, r.get(1)?)))
            .ok()?;
        let mut t: String = text.chars().take(max_chars).collect();
        let cut = t.len() < text.len();
        t = t
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
            .replace('\t', "\\t");
        let prefix = if enc == "utf16" { "L" } else { "" };
        Some(format!("{prefix}\"{t}\"{}", if cut { "..." } else { "" }))
    }
}

#[cfg(test)]
mod tests {
    use super::{FieldKind, kind_of};

    #[test]
    fn kinds() {
        assert_eq!(
            kind_of("u32").unwrap(),
            FieldKind::Int {
                size: 4,
                signed: false
            }
        );
        assert_eq!(kind_of("Player *").unwrap(), FieldKind::Ptr);
        assert_eq!(kind_of("char[16]").unwrap(), FieldKind::Chars(16));
        assert_eq!(kind_of("float[3]").unwrap(), FieldKind::Bytes(12));
        assert!(kind_of("mystery").is_err());
    }
}
