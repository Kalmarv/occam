//! Ghidra's packed binary marshaling format (`marshal.cc` `PackedEncode` / `PackedDecode`).
//!
//! Used both for `.sla` files and for the `decompile.exe` stdio protocol. The decoder builds a
//! small element tree; the encoder streams records straight into a byte buffer.

use anyhow::{Result, bail};

const HEADER_MASK: u8 = 0xc0;
const ELEMENT_START: u8 = 0x40;
const ELEMENT_END: u8 = 0x80;
const ATTRIBUTE: u8 = 0xc0;
const HEADEREXTEND_MASK: u8 = 0x20;
const ELEMENTID_MASK: u8 = 0x1f;
const RAWDATA_MASK: u8 = 0x7f;
const RAWDATA_MARKER: u8 = 0x80;
const TYPECODE_SHIFT: u8 = 4;
const LENGTHCODE_MASK: u8 = 0xf;

pub const TYPE_BOOLEAN: u8 = 1;
pub const TYPE_SIGNED_POS: u8 = 2;
pub const TYPE_SIGNED_NEG: u8 = 3;
pub const TYPE_UNSIGNED: u8 = 4;
pub const TYPE_SPACE: u8 = 5;
pub const TYPE_SPECIALSPACE: u8 = 6;
pub const TYPE_STRING: u8 = 7;

pub const SPECIAL_STACK: u8 = 0;
pub const SPECIAL_JOIN: u8 = 1;
pub const SPECIAL_FSPEC: u8 = 2;
pub const SPECIAL_IOP: u8 = 3;
pub const SPECIAL_SPACEBASE: u8 = 4;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Bool(bool),
    Int(i64),
    UInt(u64),
    Space(u64),
    Special(u8),
    Str(String),
}

#[derive(Clone, Debug, Default)]
pub struct Elem {
    pub id: u32,
    pub attrs: Vec<(u32, Value)>,
    pub children: Vec<Elem>,
}

impl Elem {
    pub fn attr(&self, id: u32) -> Option<&Value> {
        self.attrs.iter().find(|(a, _)| *a == id).map(|(_, v)| v)
    }

    pub fn int(&self, id: u32) -> Option<i64> {
        match self.attr(id)? {
            Value::Int(v) => Some(*v),
            Value::UInt(v) => Some(*v as i64),
            Value::Bool(b) => Some(*b as i64),
            Value::Space(v) => Some(*v as i64),
            _ => None,
        }
    }

    pub fn uint(&self, id: u32) -> Option<u64> {
        self.int(id).map(|v| v as u64)
    }

    pub fn req_int(&self, id: u32) -> Result<i64> {
        self.int(id)
            .ok_or_else(|| anyhow::anyhow!("element {} missing integer attribute {}", self.id, id))
    }

    pub fn req_uint(&self, id: u32) -> Result<u64> {
        self.req_int(id).map(|v| v as u64)
    }

    pub fn boolean(&self, id: u32) -> Option<bool> {
        match self.attr(id)? {
            Value::Bool(b) => Some(*b),
            Value::Str(s) => Some(s == "true"),
            Value::Int(v) => Some(*v != 0),
            Value::UInt(v) => Some(*v != 0),
            _ => None,
        }
    }

    pub fn string(&self, id: u32) -> Option<&str> {
        match self.attr(id)? {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn space(&self, id: u32) -> Option<u64> {
        match self.attr(id)? {
            Value::Space(s) => Some(*s),
            _ => None,
        }
    }

    pub fn child(&self, id: u32) -> Option<&Elem> {
        self.children.iter().find(|c| c.id == id)
    }

    /// Depth-first search for the first descendant (or self) with the given id.
    pub fn find(&self, id: u32) -> Option<&Elem> {
        if self.id == id {
            return Some(self);
        }
        self.children.iter().find_map(|c| c.find(id))
    }
}

/// Decode a packed byte stream into its top-level elements.
pub fn decode(bytes: &[u8]) -> Result<Vec<Elem>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < bytes.len() {
        let h = bytes[pos];
        if h & HEADER_MASK != ELEMENT_START {
            break;
        }
        out.push(decode_elem(bytes, &mut pos)?);
    }
    Ok(out)
}

fn read_id(bytes: &[u8], pos: &mut usize) -> Result<u32> {
    let h = *bytes
        .get(*pos)
        .ok_or_else(|| anyhow::anyhow!("truncated packed stream"))?;
    *pos += 1;
    let mut id = (h & ELEMENTID_MASK) as u32;
    if h & HEADEREXTEND_MASK != 0 {
        let b = *bytes
            .get(*pos)
            .ok_or_else(|| anyhow::anyhow!("truncated packed id"))?;
        *pos += 1;
        id = (id << 7) | (b & RAWDATA_MASK) as u32;
    }
    Ok(id)
}

fn read_raw(bytes: &[u8], pos: &mut usize, len: usize) -> Result<u64> {
    if *pos + len > bytes.len() {
        bail!("truncated packed integer");
    }
    let mut res = 0u64;
    for i in 0..len {
        res = (res << 7) | (bytes[*pos + i] & RAWDATA_MASK) as u64;
    }
    *pos += len;
    Ok(res)
}

fn decode_elem(bytes: &[u8], pos: &mut usize) -> Result<Elem> {
    let id = read_id(bytes, pos)?;
    let mut el = Elem {
        id,
        ..Default::default()
    };
    loop {
        let Some(&h) = bytes.get(*pos) else {
            bail!("unterminated element {id}");
        };
        match h & HEADER_MASK {
            ATTRIBUTE => {
                let aid = read_id(bytes, pos)?;
                let tb = *bytes
                    .get(*pos)
                    .ok_or_else(|| anyhow::anyhow!("truncated attribute"))?;
                *pos += 1;
                let len = (tb & LENGTHCODE_MASK) as usize;
                let v = match tb >> TYPECODE_SHIFT {
                    TYPE_BOOLEAN => Value::Bool(len != 0),
                    TYPE_SIGNED_POS => Value::Int(read_raw(bytes, pos, len)? as i64),
                    TYPE_SIGNED_NEG => {
                        Value::Int((read_raw(bytes, pos, len)? as i64).wrapping_neg())
                    }
                    TYPE_UNSIGNED => Value::UInt(read_raw(bytes, pos, len)?),
                    TYPE_SPACE => Value::Space(read_raw(bytes, pos, len)?),
                    TYPE_SPECIALSPACE => Value::Special(len as u8),
                    TYPE_STRING => {
                        let slen = read_raw(bytes, pos, len)? as usize;
                        if *pos + slen > bytes.len() {
                            bail!("truncated packed string");
                        }
                        let s = String::from_utf8_lossy(&bytes[*pos..*pos + slen]).into_owned();
                        *pos += slen;
                        Value::Str(s)
                    }
                    t => bail!("unknown packed attribute type {t}"),
                };
                el.attrs.push((aid, v));
            }
            ELEMENT_START => el.children.push(decode_elem(bytes, pos)?),
            ELEMENT_END => {
                let cid = read_id(bytes, pos)?;
                if cid != id {
                    bail!("mismatched close element {cid} for {id}");
                }
                return Ok(el);
            }
            _ => bail!("corrupt packed stream at byte {}", *pos),
        }
    }
}

/// Streaming packed encoder.
#[derive(Default)]
pub struct Encoder {
    pub buf: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Self::default()
    }

    fn header(&mut self, kind: u8, id: u32) {
        if id > 0x1f {
            self.buf.push(kind | HEADEREXTEND_MASK | ((id >> 7) as u8));
            self.buf.push(((id & 0x7f) as u8) | RAWDATA_MARKER);
        } else {
            self.buf.push(kind | id as u8);
        }
    }

    fn integer(&mut self, type_byte: u8, val: u64) {
        let len = if val == 0 {
            0
        } else {
            (64 - val.leading_zeros()).div_ceil(7)
        };
        self.buf.push(type_byte | len as u8);
        for i in (0..len).rev() {
            self.buf
                .push(((val >> (7 * i)) as u8 & RAWDATA_MASK) | RAWDATA_MARKER);
        }
    }

    pub fn open(&mut self, id: u32) -> &mut Self {
        self.header(ELEMENT_START, id);
        self
    }

    pub fn close(&mut self, id: u32) -> &mut Self {
        self.header(ELEMENT_END, id);
        self
    }

    pub fn bool(&mut self, id: u32, v: bool) -> &mut Self {
        self.header(ATTRIBUTE, id);
        self.buf.push((TYPE_BOOLEAN << TYPECODE_SHIFT) | v as u8);
        self
    }

    pub fn sint(&mut self, id: u32, v: i64) -> &mut Self {
        self.header(ATTRIBUTE, id);
        if v < 0 {
            self.integer(TYPE_SIGNED_NEG << TYPECODE_SHIFT, v.unsigned_abs());
        } else {
            self.integer(TYPE_SIGNED_POS << TYPECODE_SHIFT, v as u64);
        }
        self
    }

    pub fn uint(&mut self, id: u32, v: u64) -> &mut Self {
        self.header(ATTRIBUTE, id);
        self.integer(TYPE_UNSIGNED << TYPECODE_SHIFT, v);
        self
    }

    pub fn str(&mut self, id: u32, v: &str) -> &mut Self {
        self.header(ATTRIBUTE, id);
        // The stdio protocol frames strings with NUL bursts; embedded NULs would desync it.
        let clean: Vec<u8> = v.bytes().filter(|&b| b != 0).collect();
        self.integer(TYPE_STRING << TYPECODE_SHIFT, clean.len() as u64);
        self.buf.extend_from_slice(&clean);
        self
    }

    pub fn space(&mut self, id: u32, index: u64) -> &mut Self {
        self.header(ATTRIBUTE, id);
        self.integer(TYPE_SPACE << TYPECODE_SHIFT, index);
        self
    }

    pub fn special_space(&mut self, id: u32, code: u8) -> &mut Self {
        self.header(ATTRIBUTE, id);
        self.buf.push((TYPE_SPECIALSPACE << TYPECODE_SHIFT) | code);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_value_kinds() {
        let mut e = Encoder::new();
        e.open(5)
            .bool(3, true)
            .sint(9, -1234567)
            .sint(10, 0)
            .uint(16, u64::MAX)
            .uint(17, 0x7f)
            .str(12, "hello")
            .space(20, 3)
            .special_space(21, SPECIAL_JOIN);
        e.open(300).uint(150, 1).close(300);
        e.close(5);
        let els = decode(&e.buf).unwrap();
        assert_eq!(els.len(), 1);
        let el = &els[0];
        assert_eq!(el.id, 5);
        assert_eq!(el.boolean(3), Some(true));
        assert_eq!(el.int(9), Some(-1234567));
        assert_eq!(el.int(10), Some(0));
        assert_eq!(el.uint(16), Some(u64::MAX));
        assert_eq!(el.uint(17), Some(0x7f));
        assert_eq!(el.string(12), Some("hello"));
        assert_eq!(el.space(20), Some(3));
        assert_eq!(el.attr(21), Some(&Value::Special(SPECIAL_JOIN)));
        assert_eq!(el.children[0].id, 300);
        assert_eq!(el.children[0].uint(150), Some(1));
        assert!(
            !e.buf.contains(&0),
            "packed output must never contain NUL bytes"
        );
    }
}
