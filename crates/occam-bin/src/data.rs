//! Typed record reads: `--schema "id:u32,name:ptr,cb:ptr"` or a user struct (`@Name`).
//!
//! The decoder reads from any [`ByteSource`]: a PE image addressed by RVA (pointers resolved
//! to strings, functions, vtables and RTTI-typed objects) or a [`RawFile`] of plain bytes
//! addressed by file offset (asset tables, archives, databases). Records are read in sequence
//! (`count` records `stride` apart, or back to back when the schema has variable-length
//! fields) or found by a magic byte pattern ([`scan_records`]).

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::db::BinDb;
use crate::scan::AobPattern;

/// Longest string one field reads (inline, offset, relative or length-prefixed).
pub const MAX_STR: usize = 1 << 20;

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
    /// Inline fixed-size string (`char[N]`, `cstr[N]`), cut at the first NUL.
    Chars(u32),
    /// Inline NUL-terminated string; the field ends after the NUL.
    CStr,
    /// A `size`-byte unsigned offset (from the start of the file plus `str_base`) to a
    /// NUL-terminated string.
    OffCStr {
        size: u32,
    },
    /// A `size`-byte signed offset from the field itself to a NUL-terminated string.
    RelCStr {
        size: u32,
    },
    /// A `size`-byte length, then that many bytes of text.
    LenStr {
        size: u32,
    },
    /// Raw bytes shown as hex.
    Bytes(u32),
    /// Bytes stepped over and not shown (`skip[N]`, `pad[N]`).
    Skip(u32),
}

impl FieldKind {
    /// Bytes the field takes; for variable-length kinds, the least (the NUL or length prefix).
    fn size(&self, ptr: u32) -> u32 {
        match self {
            FieldKind::Int { size, .. }
            | FieldKind::Float { size }
            | FieldKind::OffCStr { size }
            | FieldKind::RelCStr { size }
            | FieldKind::LenStr { size } => *size,
            FieldKind::Ptr => ptr,
            FieldKind::Rva => 4,
            FieldKind::CStr => 1,
            FieldKind::Chars(n) | FieldKind::Bytes(n) | FieldKind::Skip(n) => *n,
        }
    }

    fn variable(&self) -> bool {
        matches!(self, FieldKind::CStr | FieldKind::LenStr { .. })
    }
}

/// How an integer field is shown.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Display {
    #[default]
    Dec,
    /// `0x..`, masked to the field width.
    Hex,
    /// `0b..`, zero-padded to the field width.
    Bin,
}

#[derive(Clone, Debug)]
pub struct SchemaField {
    pub name: String,
    /// Offset from the record start fixed by `@off` (user struct fields always are).
    pub pin: Option<u32>,
    pub kind: FieldKind,
    pub ty: String,
    pub big_endian: bool,
    pub display: Display,
    /// Bitfield: `(lowest bit, width)` within the integer.
    pub bits: Option<(u32, u32)>,
    /// A bitfield sharing the previous field's integer: read at its offset, no advance.
    pub same_unit: bool,
}

#[derive(Clone, Debug)]
pub struct Schema {
    pub fields: Vec<SchemaField>,
    /// Bytes one record takes; with variable-length fields, the least it can take.
    pub size: u32,
    /// Has variable-length fields (`cstr`, `lenstrN`): each record's size is read from it.
    pub variable: bool,
    /// Pointer width the schema was laid out with.
    pub ptr_size: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DataField {
    pub name: String,
    /// From the record start.
    pub offset: u64,
    #[serde(rename = "type")]
    pub ty: String,
    pub value: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub desc: Option<String>,
    /// `value` is decoded text (shown quoted).
    #[serde(skip)]
    pub text: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DataRecord {
    pub index: u32,
    /// File offset (raw files).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rva: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub va: Option<u64>,
    /// Bytes the record took (up to the end of its last field, at least the schema size).
    pub size: u64,
    /// Where the `--scan-magic` pattern matched (scans only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub magic_at: Option<u64>,
    pub fields: Vec<DataField>,
}

/// Bytes records are read from, by address (an RVA for PE images, a file offset for raw files).
pub trait ByteSource {
    /// Up to `max` contiguous bytes at `at`; `None` when `at` has none.
    fn at(&self, at: u64, max: usize) -> Option<&[u8]>;
    /// Up to `max` bytes at file offset `off` (for `off_cstr`).
    fn file(&self, off: u64, max: usize) -> Option<&[u8]>;
    /// Contiguous byte runs in address order, for magic scans: `(start address, bytes)`.
    fn regions(&self) -> Vec<(u64, &[u8])>;
    /// Sets a record's position fields for address `at`.
    fn place(&self, rec: &mut DataRecord, at: u64);
    /// What a pointer-sized value points to.
    fn describe_ptr(&self, _v: u64) -> Option<String> {
        None
    }
    /// What a 32-bit image-relative address refers to.
    fn describe_rva(&self, _v: u32) -> Option<String> {
        None
    }
}

/// A file read as plain bytes at file offsets (no PE parsing).
pub struct RawFile {
    pub data: Vec<u8>,
}

impl RawFile {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let data = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        Ok(Self { data })
    }

    /// Why `off` has no bytes (`None` when it has).
    pub fn unbacked_reason(&self, off: u64) -> Option<String> {
        (off >= self.data.len() as u64).then(|| {
            format!(
                "0x{off:x} is past the end of the file (size 0x{:x})",
                self.data.len()
            )
        })
    }
}

fn slice_from(data: &[u8], off: u64, max: usize) -> Option<&[u8]> {
    let off = usize::try_from(off).ok()?;
    if off >= data.len() {
        return None;
    }
    Some(&data[off..off.saturating_add(max).min(data.len())])
}

impl ByteSource for RawFile {
    fn at(&self, at: u64, max: usize) -> Option<&[u8]> {
        slice_from(&self.data, at, max)
    }
    fn file(&self, off: u64, max: usize) -> Option<&[u8]> {
        slice_from(&self.data, off, max)
    }
    fn regions(&self) -> Vec<(u64, &[u8])> {
        vec![(0, &self.data[..])]
    }
    fn place(&self, rec: &mut DataRecord, at: u64) {
        rec.offset = Some(at);
    }
}

/// A PE image addressed by RVA, with pointers described from the index.
struct PeSource<'a>(&'a BinDb);

impl ByteSource for PeSource<'_> {
    fn at(&self, at: u64, max: usize) -> Option<&[u8]> {
        self.0.pe.slice_at_rva(u32::try_from(at).ok()?, max)
    }
    fn file(&self, off: u64, max: usize) -> Option<&[u8]> {
        slice_from(&self.0.pe.data, off, max)
    }
    fn regions(&self) -> Vec<(u64, &[u8])> {
        let mut r: Vec<(u64, &[u8])> = self
            .0
            .pe
            .sections
            .iter()
            .map(|s| (s.virtual_address as u64, self.0.pe.section_bytes(s)))
            .filter(|(_, b)| !b.is_empty())
            .collect();
        r.sort_by_key(|(a, _)| *a);
        r
    }
    fn place(&self, rec: &mut DataRecord, at: u64) {
        let rva = at as u32;
        rec.rva = Some(rva);
        rec.va = Some(self.0.va(rva));
    }
    fn describe_ptr(&self, v: u64) -> Option<String> {
        self.0.describe_pointer(v)
    }
    fn describe_rva(&self, v: u32) -> Option<String> {
        if v == 0 { None } else { self.0.describe_rva(v) }
    }
}

const TYPES_HELP: &str = "u8..u64, i8..i64, f32, f64 (suffix `be` for big-endian), ptr, rva, \
    char[N]/cstr[N], cstr, off_cstr[32|64], rel_cstr[32|64], lenstr8/16/32, bytes[N], skip[N], \
    pad[N], T[N], T *";

fn int(size: u32, signed: bool) -> FieldKind {
    FieldKind::Int { size, signed }
}

/// Map a type name (`u32`, `float`, `Player *`, `char[16]`, `cstr`, `lenstr16`) to a field
/// kind; see [`parse_type`] for big-endian (`u32be`) types.
pub fn kind_of(ty: &str) -> Result<FieldKind> {
    let t = ty.trim();
    if t.ends_with('*') || t == "ptr" || t == "void*" || t == "pointer" {
        return Ok(FieldKind::Ptr);
    }
    if let Some((base, n)) = t.strip_suffix(']').and_then(|s| s.split_once('[')) {
        let n = crate::parse_hex_or_dec_u64(n)? as u32;
        return Ok(match base.trim() {
            "char" | "cstr" | "str" => FieldKind::Chars(n),
            "u8" | "byte" | "bytes" | "uint8_t" | "undefined" | "uchar" => FieldKind::Bytes(n),
            "skip" | "pad" => FieldKind::Skip(n),
            other => {
                let k = kind_of(other)?;
                if k.variable() {
                    bail!("'{t}': arrays of variable-length '{other}' are not supported");
                }
                FieldKind::Bytes(k.size(8) * n)
            }
        });
    }
    Ok(match t {
        "u8" | "uint8_t" | "uchar" | "byte" | "BYTE" | "unsigned char" | "bool" | "undefined1" => {
            int(1, false)
        }
        "i8" | "int8_t" | "char" | "signed char" => int(1, true),
        "u16" | "uint16_t" | "ushort" | "word" | "WORD" | "unsigned short" | "wchar_t"
        | "undefined2" => int(2, false),
        "i16" | "int16_t" | "short" => int(2, true),
        "u32" | "uint32_t" | "uint" | "dword" | "DWORD" | "unsigned int" | "unsigned"
        | "undefined4" => int(4, false),
        "i32" | "int32_t" | "int" | "long" | "BOOL" => int(4, true),
        "u64" | "uint64_t" | "ulonglong" | "qword" | "QWORD" | "size_t" | "unsigned long long"
        | "undefined8" | "uintptr_t" => int(8, false),
        "i64" | "int64_t" | "longlong" | "long long" | "__int64" | "intptr_t" | "ptrdiff_t" => {
            int(8, true)
        }
        "f32" | "float" => FieldKind::Float { size: 4 },
        "f64" | "double" => FieldKind::Float { size: 8 },
        "rva" | "rva32" | "ibo32" => FieldKind::Rva,
        "cstr" => FieldKind::CStr,
        "off_cstr" | "off_cstr32" => FieldKind::OffCStr { size: 4 },
        "off_cstr64" => FieldKind::OffCStr { size: 8 },
        "rel_cstr" | "rel_cstr32" => FieldKind::RelCStr { size: 4 },
        "rel_cstr64" => FieldKind::RelCStr { size: 8 },
        "lenstr8" => FieldKind::LenStr { size: 1 },
        "lenstr16" => FieldKind::LenStr { size: 2 },
        "lenstr32" => FieldKind::LenStr { size: 4 },
        other => bail!("unknown field type '{other}' ({TYPES_HELP})"),
    })
}

/// A type with an optional `be`/`le` byte-order suffix (`u32be`, `f32le`, `lenstr16be`):
/// the kind and whether it is big-endian.
pub fn parse_type(ty: &str) -> Result<(FieldKind, bool)> {
    let t = ty.trim();
    for (suffix, be) in [("be", true), ("le", false)] {
        if let Some(base) = t.strip_suffix(suffix)
            && let Ok(k) = kind_of(base)
            && matches!(
                k,
                FieldKind::Int { .. }
                    | FieldKind::Float { .. }
                    | FieldKind::OffCStr { .. }
                    | FieldKind::RelCStr { .. }
                    | FieldKind::LenStr { .. }
            )
        {
            return Ok((k, be));
        }
    }
    Ok((kind_of(t)?, false))
}

/// A `:modifier` after a type: `hex`, `bin`, or a bitfield width.
enum Modifier {
    Display(Display),
    Bits(u32),
}

fn modifier(s: &str) -> Option<Modifier> {
    match s.trim() {
        "hex" => Some(Modifier::Display(Display::Hex)),
        "bin" => Some(Modifier::Display(Display::Bin)),
        d if !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()) => {
            d.parse().ok().map(Modifier::Bits)
        }
        _ => None,
    }
}

/// Splits trailing `:modifier`s off `decl` (`flags:u32:hex` -> `flags:u32`, [hex]).
fn split_modifiers(decl: &str) -> (&str, Vec<Modifier>) {
    let mut rest = decl;
    let mut mods = Vec::new();
    while let Some((head, tail)) = rest.rsplit_once(':')
        && let Some(m) = modifier(tail)
    {
        mods.push(m);
        rest = head;
    }
    mods.reverse();
    (rest, mods)
}

/// `name:type[:hex|:bin|:BITS][@off],...`: offsets follow sequentially, `@0x10` pins one
/// (`hp:f32@0x10`), `flags:u32:hex` shows an integer in hex, and consecutive `name:u32:3`
/// fields pack C-style bitfields into one `u32`. `ptr_size` is the width of `ptr`.
pub fn parse_schema(spec: &str, ptr_size: u32) -> Result<Schema> {
    let mut fields: Vec<SchemaField> = Vec::new();
    let mut at = 0u32;
    let mut end = 0u32;
    // The open bitfield unit: (integer size, bits used).
    let mut unit: Option<(u32, u32)> = None;
    for (i, part) in spec
        .split([',', ';'])
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .enumerate()
    {
        // Modifiers go before or after `@off`: `f:u32:hex@8` or `f:u32@8:hex`.
        let (part_rest, mut mods) = split_modifiers(part);
        let (decl, pinned) = match part_rest.rsplit_once('@') {
            Some((d, o)) => (d, Some(crate::parse_hex_or_dec_u64(o)? as u32)),
            None => (part_rest, None),
        };
        let (decl, inner) = split_modifiers(decl);
        mods.splice(0..0, inner);
        let (name, ty) = match decl.split_once(':') {
            Some((n, t)) => (n.trim().to_string(), t.trim()),
            None => (format!("f{i}"), decl.trim()),
        };
        let (kind, big_endian) = parse_type(ty).with_context(|| format!("field '{part}'"))?;
        let mut display = Display::Dec;
        let mut width = None;
        for m in mods {
            match m {
                Modifier::Display(d) => display = d,
                Modifier::Bits(w) => width = Some(w),
            }
        }
        let int_size = match kind {
            FieldKind::Int { size, .. } => Some(size),
            _ => None,
        };
        if display != Display::Dec && int_size.is_none() {
            bail!("field '{part}': hex/bin display applies to integer types only");
        }
        let mut bits = None;
        let mut same_unit = false;
        if let Some(w) = width {
            let Some(size) = int_size else {
                bail!("field '{part}': bitfields need an integer type");
            };
            if w == 0 || w > size * 8 {
                bail!(
                    "field '{part}': bitfield width {w} must be 1..={}",
                    size * 8
                );
            }
            match unit {
                Some((s, used)) if s == size && used + w <= s * 8 && pinned.is_none() => {
                    bits = Some((used, w));
                    same_unit = true;
                    unit = Some((s, used + w));
                }
                _ => {
                    bits = Some((0, w));
                    unit = Some((size, w));
                }
            }
        } else {
            unit = None;
        }
        if let Some(o) = pinned {
            at = o;
        }
        let size = kind.size(ptr_size);
        if !same_unit {
            at = at
                .checked_add(size)
                .with_context(|| format!("field '{part}': record larger than 4 GiB"))?;
        }
        end = end.max(at);
        let skip = matches!(kind, FieldKind::Skip(_));
        fields.push(SchemaField {
            name: if skip { String::new() } else { name },
            pin: pinned,
            kind,
            ty: ty.to_string(),
            big_endian,
            display,
            bits,
            same_unit,
        });
    }
    if fields.is_empty() {
        bail!("empty schema");
    }
    let variable = fields.iter().any(|f| f.kind.variable());
    Ok(Schema {
        fields,
        size: end,
        variable,
        ptr_size,
    })
}

/// How records are read beyond the schema.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReadOptions {
    /// Added to every `off_cstr` offset (a string table's file offset).
    pub str_base: u64,
}

fn uint(b: &[u8], be: bool) -> u64 {
    let mut buf = [0u8; 8];
    if be {
        buf[8 - b.len()..].copy_from_slice(b);
        u64::from_be_bytes(buf)
    } else {
        buf[..b.len()].copy_from_slice(b);
        u64::from_le_bytes(buf)
    }
}

fn sign_extend(raw: u64, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((raw << shift) as i64) >> shift
}

fn show_int(raw: u64, bits: u32, signed: bool, display: Display) -> Value {
    let raw = if bits >= 64 {
        raw
    } else {
        raw & ((1u64 << bits) - 1)
    };
    match display {
        Display::Hex => json!(format!("0x{raw:x}")),
        Display::Bin => json!(format!("0b{raw:0w$b}", w = bits as usize)),
        Display::Dec if signed => json!(sign_extend(raw, bits)),
        Display::Dec => json!(raw),
    }
}

/// A NUL-terminated string at the start of `b`: its text and whether a NUL ended it.
fn cstr(b: &[u8]) -> (String, bool) {
    match b.iter().position(|&c| c == 0) {
        Some(n) => (String::from_utf8_lossy(&b[..n]).into_owned(), true),
        None => (String::from_utf8_lossy(b).into_owned(), false),
    }
}

/// A string read through an offset: its value and a description of where it is.
fn string_at(b: Option<&[u8]>, at: u64) -> (Value, Option<String>) {
    match b {
        Some(b) => {
            let (s, ended) = cstr(b);
            let tail = if ended { "" } else { ", unterminated" };
            (json!(s), Some(format!("@0x{at:x}{tail}")))
        }
        None => (Value::Null, Some(format!("@0x{at:x} has no bytes"))),
    }
}

struct Decoded {
    value: Value,
    desc: Option<String>,
    text: bool,
    /// Bytes the field took.
    len: u64,
}

fn decode_field(
    src: &dyn ByteSource,
    f: &SchemaField,
    at: u64,
    ptr: u32,
    opts: &ReadOptions,
) -> Decoded {
    let size = f.kind.size(ptr) as usize;
    let unmapped = |len: u64| Decoded {
        value: Value::Null,
        desc: Some("unmapped".into()),
        text: false,
        len,
    };
    let done = |value, desc| Decoded {
        value,
        desc,
        text: false,
        len: size as u64,
    };
    if let FieldKind::Skip(n) = f.kind {
        return done(Value::Null, None).with_len(n as u64);
    }
    if let FieldKind::CStr = f.kind {
        let Some(b) = src.at(at, MAX_STR) else {
            return unmapped(1);
        };
        let (s, ended) = cstr(b);
        let len = if ended {
            b.iter().position(|&c| c == 0).unwrap_or(0) as u64 + 1
        } else {
            b.len() as u64
        };
        return Decoded {
            value: json!(s),
            desc: (!ended).then(|| "unterminated".into()),
            text: true,
            len,
        };
    }
    let Some(b) = src.at(at, size).filter(|b| b.len() == size) else {
        return unmapped(size as u64);
    };
    let be = f.big_endian;
    match &f.kind {
        FieldKind::Int { size, signed } => {
            let raw = uint(b, be);
            let v = match f.bits {
                Some((lo, w)) => show_int(raw >> lo, w, *signed, f.display),
                None => show_int(raw, size * 8, *signed, f.display),
            };
            done(v, None)
        }
        FieldKind::Float { size: 4 } => done(json!(f32::from_bits(uint(b, be) as u32)), None),
        FieldKind::Float { .. } => done(json!(f64::from_bits(uint(b, be))), None),
        FieldKind::Ptr => {
            let v = uint(b, false);
            done(json!(format!("0x{v:x}")), src.describe_ptr(v))
        }
        FieldKind::Rva => {
            let v = uint(b, false) as u32;
            done(json!(format!("0x{v:x}")), src.describe_rva(v))
        }
        FieldKind::Chars(_) => Decoded {
            text: true,
            ..done(json!(cstr(b).0), None)
        },
        FieldKind::Bytes(_) => {
            let hex: Vec<String> = b.iter().map(|x| format!("{x:02x}")).collect();
            done(json!(hex.join(" ")), None)
        }
        FieldKind::OffCStr { .. } => {
            let target = opts.str_base.checked_add(uint(b, be));
            let (value, desc) = match target {
                Some(t) => string_at(src.file(t, MAX_STR), t),
                None => (Value::Null, Some("offset overflows".into())),
            };
            Decoded {
                text: value.is_string(),
                ..done(value, desc)
            }
        }
        FieldKind::RelCStr { size } => {
            let rel = sign_extend(uint(b, be), size * 8);
            let target = at.checked_add_signed(rel);
            let (value, desc) = match target {
                Some(t) => string_at(src.at(t, MAX_STR), t),
                None => (Value::Null, Some(format!("{rel:+} points before 0"))),
            };
            Decoded {
                text: value.is_string(),
                ..done(value, desc)
            }
        }
        FieldKind::LenStr { .. } => {
            let n = uint(b, be);
            let want = usize::try_from(n).unwrap_or(usize::MAX).min(MAX_STR);
            let body = src.at(at + size as u64, want).unwrap_or(&[]);
            let desc = (body.len() as u64) < n;
            let read = body.len();
            Decoded {
                value: json!(String::from_utf8_lossy(body)),
                desc: desc.then(|| format!("length {n}, only {read} bytes read")),
                text: true,
                len: (size as u64).saturating_add(n),
            }
        }
        FieldKind::CStr | FieldKind::Skip(_) => unreachable!("handled above"),
    }
}

impl Decoded {
    fn with_len(mut self, len: u64) -> Self {
        self.len = len;
        self
    }
}

/// One record of `schema` at `base` (fields without bytes read as `null`, "unmapped").
pub fn decode_record(
    src: &dyn ByteSource,
    schema: &Schema,
    base: u64,
    index: u32,
    opts: &ReadOptions,
) -> DataRecord {
    let mut fields = Vec::new();
    let (mut cur, mut last, mut end) = (0u64, 0u64, 0u64);
    for f in &schema.fields {
        let rel = if f.same_unit {
            last
        } else {
            f.pin.map_or(cur, u64::from)
        };
        last = rel;
        let d = decode_field(src, f, base.saturating_add(rel), schema.ptr_size, opts);
        if !f.same_unit {
            cur = rel.saturating_add(d.len);
            end = end.max(cur);
        }
        if !matches!(f.kind, FieldKind::Skip(_)) {
            fields.push(DataField {
                name: f.name.clone(),
                offset: rel,
                ty: f.ty.clone(),
                value: d.value,
                desc: d.desc,
                text: d.text,
            });
        }
    }
    let mut rec = DataRecord {
        index,
        offset: None,
        rva: None,
        va: None,
        size: end.max(schema.size as u64),
        magic_at: None,
        fields,
    };
    src.place(&mut rec, base);
    rec
}

/// Up to `count` records from `start`, each `stride` bytes after the last (default: the
/// record's own size, so variable-length records follow back to back). Stops at the first
/// record start without bytes.
pub fn read_records(
    src: &dyn ByteSource,
    schema: &Schema,
    start: u64,
    count: u32,
    stride: Option<u64>,
    opts: &ReadOptions,
) -> Vec<DataRecord> {
    let mut out = Vec::new();
    let mut base = start;
    for i in 0..count {
        if src.at(base, 1).is_none() {
            break;
        }
        let rec = decode_record(src, schema, base, i, opts);
        let step = stride.unwrap_or(rec.size).max(1);
        out.push(rec);
        match base.checked_add(step) {
            Some(b) => base = b,
            None => break,
        }
    }
    out
}

/// Non-overlapping matches of `pat` in `hay`, as offsets into it.
fn matches(hay: &[u8], pat: &AobPattern) -> impl Iterator<Item = usize> {
    let n = pat.bytes.len();
    let mut pos = 0usize;
    std::iter::from_fn(move || {
        while pos + n <= hay.len() {
            let p = pos;
            if pat
                .bytes
                .iter()
                .zip(&hay[p..p + n])
                .all(|(want, &got)| want.is_none_or(|w| w == got))
            {
                pos = p + n;
                return Some(p);
            }
            pos += 1;
        }
        None
    })
}

/// Records found by a magic pattern: one at every non-overlapping match of `pat` at or after
/// `from`, starting `delta` bytes from the match. Returns the first `cap` records and the
/// number of matches in all. A record whose start falls before address 0 is skipped (and
/// still counted).
pub fn scan_records(
    src: &dyn ByteSource,
    schema: &Schema,
    pat: &AobPattern,
    from: u64,
    delta: i64,
    cap: usize,
    opts: &ReadOptions,
) -> (Vec<DataRecord>, usize) {
    let mut out = Vec::new();
    let mut total = 0usize;
    for (start, bytes) in src.regions() {
        let end = start + bytes.len() as u64;
        if end <= from {
            continue;
        }
        let skip = from.saturating_sub(start) as usize;
        for m in matches(&bytes[skip..], pat) {
            let at = start + (skip + m) as u64;
            total += 1;
            if out.len() >= cap {
                continue;
            }
            let Some(base) = at.checked_add_signed(delta) else {
                continue;
            };
            let mut rec = decode_record(src, schema, base, (total - 1) as u32, opts);
            rec.magic_at = Some(at);
            out.push(rec);
        }
    }
    (out, total)
}

impl BinDb {
    /// An inline schema ([`parse_schema`]), or `@StructName` for a user struct.
    pub fn parse_schema(&self, spec: &str) -> Result<Schema> {
        let ptr = if self.pe.is_64 { 8 } else { 4 };
        let Some(name) = spec.trim().strip_prefix('@') else {
            return parse_schema(spec, ptr);
        };
        let Some(s) = self.struct_get(name)? else {
            bail!("no user struct named '{name}'")
        };
        let mut fields = Vec::new();
        for f in &s.fields {
            // Unknown/opaque types become 4 raw bytes.
            let (kind, big_endian) =
                parse_type(&f.field_type).unwrap_or((FieldKind::Bytes(4), false));
            fields.push(SchemaField {
                name: f.field_name.clone(),
                pin: Some(f.offset),
                kind,
                ty: f.field_type.clone(),
                big_endian,
                display: Display::Dec,
                bits: None,
                same_unit: false,
            });
        }
        let end = fields
            .iter()
            .map(|f| f.pin.unwrap_or(0) + f.kind.size(ptr))
            .max()
            .unwrap_or(0);
        let variable = fields.iter().any(|f| f.kind.variable());
        Ok(Schema {
            size: s.size.unwrap_or(end).max(end),
            fields,
            variable,
            ptr_size: ptr,
        })
    }

    /// Read `count` records of `schema` starting at `rva` (see [`read_records`]). Fails when
    /// `rva` has no file bytes (`.bss`, outside the image); stops at the first later record
    /// without any.
    pub fn read_data(
        &self,
        rva: u32,
        schema: &Schema,
        count: u32,
        stride: Option<u64>,
        opts: &ReadOptions,
    ) -> Result<Vec<DataRecord>> {
        if let Some(why) = self.pe.unbacked_reason(rva) {
            bail!("{why}");
        }
        Ok(read_records(
            &PeSource(self),
            schema,
            rva as u64,
            count,
            stride,
            opts,
        ))
    }

    /// Records at matches of `pat` in the image's section bytes (see [`scan_records`]).
    pub fn scan_data(
        &self,
        schema: &Schema,
        pat: &AobPattern,
        from: u32,
        delta: i64,
        cap: usize,
        opts: &ReadOptions,
    ) -> (Vec<DataRecord>, usize) {
        scan_records(&PeSource(self), schema, pat, from as u64, delta, cap, opts)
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
        self.pe.section_for_rva(rva)?;
        if self.function_at(rva).is_some() {
            return Some(format!("fn {}", self.func_label(rva)));
        }
        if let Ok(Some(vt)) = self.vtable_at(rva, false) {
            return Some(format!("vtable {}", vt.name));
        }
        if let Some(s) = self.string_at(rva) {
            return Some(s);
        }
        // An object whose first pointer is a vtable.
        if !self.pe.is_exec_rva(rva)
            && let Some(vp) = self.pe.read_u64(rva).and_then(|v| self.pe.ptr_to_rva(v))
            && let Ok(Some(vt)) = self.vtable_at(vp, false)
        {
            let class = vt
                .name
                .split("::vftable")
                .next()
                .unwrap_or(&vt.name)
                .to_string();
            return Some(format!("&{} ({class} object)", self.label(rva)));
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

/// Whether `data` starts like a PE image (`MZ` header pointing at a `PE\0\0` signature).
pub fn looks_like_pe(data: &[u8]) -> bool {
    if data.len() < 0x40 || &data[..2] != b"MZ" {
        return false;
    }
    let lfanew = u32::from_le_bytes(data[0x3c..0x40].try_into().unwrap()) as usize;
    data.get(lfanew..lfanew.saturating_add(4)) == Some(b"PE\0\0")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(data: Vec<u8>) -> RawFile {
        RawFile { data }
    }

    fn vals(r: &DataRecord) -> Vec<Value> {
        r.fields.iter().map(|f| f.value.clone()).collect()
    }

    const NO: ReadOptions = ReadOptions { str_base: 0 };

    #[test]
    fn kinds() {
        assert_eq!(kind_of("u32").unwrap(), int(4, false));
        assert_eq!(kind_of("Player *").unwrap(), FieldKind::Ptr);
        assert_eq!(kind_of("char[16]").unwrap(), FieldKind::Chars(16));
        assert_eq!(kind_of("cstr[8]").unwrap(), FieldKind::Chars(8));
        assert_eq!(kind_of("float[3]").unwrap(), FieldKind::Bytes(12));
        assert_eq!(kind_of("pad[3]").unwrap(), FieldKind::Skip(3));
        assert_eq!(kind_of("lenstr16").unwrap(), FieldKind::LenStr { size: 2 });
        assert_eq!(parse_type("u32be").unwrap(), (int(4, false), true));
        assert_eq!(
            parse_type("off_cstr64").unwrap(),
            (FieldKind::OffCStr { size: 8 }, false)
        );
        assert!(kind_of("mystery").is_err());
        assert!(kind_of("cstr[2]x").is_err());
        assert!(kind_of("lenstr8[2]").is_err());
    }

    #[test]
    fn fixed_records_with_stride() {
        // Three 6-byte records {u16 id, i32 v} padded to 8 bytes.
        let mut d = Vec::new();
        for (id, v) in [(1u16, -1i32), (2, 7), (3, 0x1000)] {
            d.extend(id.to_le_bytes());
            d.extend(v.to_le_bytes());
            d.extend([0xee, 0xee]);
        }
        let f = raw(d);
        let s = parse_schema("id:u16,v:i32", 8).unwrap();
        assert_eq!((s.size, s.variable), (6, false));
        let recs = read_records(&f, &s, 0, 10, Some(8), &NO);
        assert_eq!(recs.len(), 3);
        assert_eq!(vals(&recs[0]), vec![json!(1), json!(-1)]);
        assert_eq!(recs[2].offset, Some(16));
        assert_eq!(vals(&recs[2]), vec![json!(3), json!(0x1000)]);
        // Pinned offsets and skips.
        let s = parse_schema("skip[2],v:u32@2:hex,tag:u8@7", 8).unwrap();
        let r = decode_record(&f, &s, 8, 0, &NO);
        assert_eq!(vals(&r), vec![json!("0x7"), json!(0xee)]);
        assert_eq!(r.fields[1].offset, 7);
        assert_eq!(r.size, 8);
    }

    #[test]
    fn endianness_display_and_bitfields() {
        let f = raw(vec![0x12, 0x34, 0xa5, 0x00, 0x00, 0x80, 0x3f]);
        let s = parse_schema("a:u16be:hex,lo:u8:4,hi:u8:4:bin,x:u8:bin,g:f32be@3", 8).unwrap();
        // The two nibbles share one byte.
        assert_eq!(s.size, 7);
        let r = decode_record(&f, &s, 0, 0, &NO);
        assert_eq!(
            vals(&r),
            vec![
                json!("0x1234"),
                json!(5),
                json!("0b1010"),
                json!("0b00000000"),
                json!(f32::from_be_bytes([0x00, 0x00, 0x80, 0x3f]))
            ]
        );
        let s = parse_schema("n:i8:3,m:i8:5", 8).unwrap();
        let r = decode_record(&raw(vec![0b1111_1111]), &s, 0, 0, &NO);
        assert_eq!(vals(&r), vec![json!(-1), json!(-1)]);
        // Unnamed fields keep their modifiers.
        let s = parse_schema("u32:hex", 8).unwrap();
        assert_eq!(s.fields[0].display, Display::Hex);
        assert!(parse_schema("x:f32:hex", 8).is_err());
        assert!(parse_schema("x:u8:9", 8).is_err());
        assert!(parse_schema("x:cstr:3", 8).is_err());
    }

    #[test]
    fn strings_inline_length_prefixed_and_by_offset() {
        // [0] cstr "ab\0", lenstr16 "xyz", off_cstr -> 16, rel_cstr -> 16, u8 tail
        let mut d = b"ab\0".to_vec();
        d.extend(3u16.to_le_bytes());
        d.extend(b"xyz");
        d.extend(16u32.to_le_bytes()); // at 8
        d.push(0x99); // at 12
        d.extend([0, 0, 0]);
        d.extend(b"hello\0"); // at 16
        let f = raw(d);
        let s = parse_schema("a:cstr,b:lenstr16,c:off_cstr,t:u8", 8).unwrap();
        assert!(s.variable);
        let r = decode_record(&f, &s, 0, 0, &NO);
        assert_eq!(
            vals(&r),
            vec![json!("ab"), json!("xyz"), json!("hello"), json!(0x99)]
        );
        assert_eq!(r.fields[3].offset, 12);
        assert_eq!(r.size, 13);
        assert!(r.fields[0].text && r.fields[2].text);
        // off_cstr from a string-table base.
        let s = parse_schema("c:off_cstr@8", 8).unwrap();
        let r = decode_record(&f, &s, 0, 0, &ReadOptions { str_base: 2 });
        assert_eq!(vals(&r), vec![json!("llo")]);
        // rel_cstr: 8 bytes ahead of the field at 8.
        let mut d = vec![0u8; 8];
        d.extend(8i32.to_le_bytes());
        d.extend((-12i32).to_le_bytes());
        d.extend(b"tail\0");
        let s = parse_schema("p:rel_cstr@8,q:rel_cstr", 8).unwrap();
        let r = decode_record(&raw(d), &s, 0, 0, &NO);
        assert_eq!(vals(&r)[0], json!("tail"));
        assert_eq!(r.fields[0].desc.as_deref(), Some("@0x10"));
        // -12 from 12 is 0: an empty string.
        assert_eq!(vals(&r)[1], json!(""));
    }

    #[test]
    fn variable_records_follow_back_to_back() {
        let mut d = Vec::new();
        for (id, name) in [(1u8, "one"), (2, "three"), (3, "")] {
            d.push(id);
            d.extend(name.as_bytes());
            d.push(0);
        }
        let s = parse_schema("id:u8,name:cstr", 8).unwrap();
        let recs = read_records(&raw(d), &s, 0, 100, None, &NO);
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[1].offset, Some(5));
        assert_eq!(vals(&recs[1]), vec![json!(2), json!("three")]);
        assert_eq!(vals(&recs[2]), vec![json!(3), json!("")]);
    }

    #[test]
    fn bounds_are_safe() {
        // A lenstr32 claiming 4 GiB, an unterminated cstr, an offset past the end, a field
        // past the end.
        let mut d = u32::MAX.to_le_bytes().to_vec();
        d.extend(b"ab");
        let f = raw(d.clone());
        let s = parse_schema("s:lenstr32", 8).unwrap();
        let r = decode_record(&f, &s, 0, 0, &NO);
        assert_eq!(vals(&r), vec![json!("ab")]);
        assert!(r.fields[0].desc.as_deref().unwrap().contains("only 2"));
        // The next record would start past the end: one record.
        assert_eq!(read_records(&f, &s, 0, 5, None, &NO).len(), 1);
        let r = decode_record(&f, &parse_schema("s:cstr", 8).unwrap(), 4, 0, &NO);
        assert_eq!(vals(&r), vec![json!("ab")]);
        assert_eq!(r.fields[0].desc.as_deref(), Some("unterminated"));
        let r = decode_record(&f, &parse_schema("o:off_cstr,z:u64", 8).unwrap(), 0, 0, &NO);
        assert_eq!(vals(&r), vec![Value::Null, Value::Null]);
        assert!(r.fields[0].desc.as_deref().unwrap().contains("no bytes"));
        assert_eq!(r.fields[1].desc.as_deref(), Some("unmapped"));
        let r = decode_record(
            &f,
            &parse_schema("o:rel_cstr", 8).unwrap(),
            0,
            0,
            &ReadOptions::default(),
        );
        assert!(r.fields[0].value.is_null());
        // Off the end entirely, and huge starts.
        assert!(read_records(&f, &s, 100, 5, None, &NO).is_empty());
        assert!(read_records(&f, &s, u64::MAX, 5, Some(u64::MAX), &NO).is_empty());
        let r = decode_record(
            &f,
            &parse_schema("a:u32,b:u32@0xfffffff0", 8).unwrap(),
            3,
            0,
            &NO,
        );
        assert_eq!(vals(&r), vec![Value::Null, Value::Null]);
        assert!(read_records(&raw(Vec::new()), &s, 0, 5, None, &NO).is_empty());
    }

    #[test]
    fn magic_scans_decode_each_match() {
        // Junk, then records "RC" u8 len, bytes, with a u16 tag 2 bytes before each magic.
        let mut d = vec![0x00, 0x11];
        let mut at = Vec::new();
        for (tag, name) in [(7u16, "a"), (8, "bcd"), (9, "ef")] {
            d.extend(tag.to_le_bytes());
            at.push(d.len());
            d.extend(b"RC");
            d.push(name.len() as u8);
            d.extend(name.as_bytes());
            d.push(0x5a);
        }
        let f = raw(d);
        let pat = AobPattern::parse("52 43").unwrap();
        let s = parse_schema("tag:u16,magic:bytes[2],name:lenstr8", 8).unwrap();
        let (recs, total) = scan_records(&f, &s, &pat, 0, -2, usize::MAX, &NO);
        assert_eq!(total, 3);
        assert_eq!(recs[1].magic_at, Some(at[1] as u64));
        assert_eq!(recs[1].offset, Some(at[1] as u64 - 2));
        assert_eq!(vals(&recs[1]), vec![json!(8), json!("52 43"), json!("bcd")]);
        assert_eq!(vals(&recs[2])[2], json!("ef"));
        // Capped: every match counted, two decoded.
        let (recs, total) = scan_records(&f, &s, &pat, 0, -2, 2, &NO);
        assert_eq!((recs.len(), total), (2, 3));
        // From an offset past the first record; wildcards.
        let pat = AobPattern::parse("52 ?? 02").unwrap();
        let (recs, total) = scan_records(&f, &s, &pat, at[0] as u64 + 1, -2, 10, &NO);
        assert_eq!((recs.len(), total), (1, 1));
        assert_eq!(recs[0].index, 0);
        assert_eq!(vals(&recs[0])[2], json!("ef"));
        // A record that would start before 0 is skipped, still counted.
        let (recs, total) =
            scan_records(&f, &s, &AobPattern::parse("00 11").unwrap(), 0, -1, 10, &NO);
        assert_eq!((recs.len(), total), (0, 1));
    }

    #[test]
    fn pe_detection() {
        let mut d = vec![0u8; 0x80];
        d[..2].copy_from_slice(b"MZ");
        assert!(!looks_like_pe(&d));
        d[0x3c] = 0x40;
        d[0x40..0x44].copy_from_slice(b"PE\0\0");
        assert!(looks_like_pe(&d));
        assert!(!looks_like_pe(b"MZ"));
        assert!(!looks_like_pe(&[0u8; 0x100]));
    }
}
