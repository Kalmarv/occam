//! Loader for Ghidra's compiled SLEIGH specification (`.sla`, format version 4).
//!
//! Ports the decode half of `sleighbase.cc`, `slghsymbol.cc`, `slghpattern.cc`,
//! `slghpatexpress.cc` and `semantics.cc` into plain Rust data. Execution lives in
//! [`crate::sleigh`].

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::packed::{self, Elem};

/// `.sla` element ids (`slaformat.cc`, `FORMAT_SCOPE`).
#[allow(dead_code)]
mod e {
    pub const CONST_REAL: u32 = 1;
    pub const VARNODE_TPL: u32 = 2;
    pub const CONST_SPACEID: u32 = 3;
    pub const CONST_HANDLE: u32 = 4;
    pub const OP_TPL: u32 = 5;
    pub const MASK_WORD: u32 = 6;
    pub const PAT_BLOCK: u32 = 7;
    pub const PRINT: u32 = 8;
    pub const PAIR: u32 = 9;
    pub const CONTEXT_PAT: u32 = 10;
    pub const NULL: u32 = 11;
    pub const OPERAND_EXP: u32 = 12;
    pub const OPERAND_SYM: u32 = 13;
    pub const OPERAND_SYM_HEAD: u32 = 14;
    pub const OPER: u32 = 15;
    pub const DECISION: u32 = 16;
    pub const OPPRINT: u32 = 17;
    pub const INSTRUCT_PAT: u32 = 18;
    pub const COMBINE_PAT: u32 = 19;
    pub const CONSTRUCTOR: u32 = 20;
    pub const CONSTRUCT_TPL: u32 = 21;
    pub const SCOPE: u32 = 22;
    pub const VARNODE_SYM: u32 = 23;
    pub const VARNODE_SYM_HEAD: u32 = 24;
    pub const USEROP: u32 = 25;
    pub const USEROP_HEAD: u32 = 26;
    pub const TOKENFIELD: u32 = 27;
    pub const VAR: u32 = 28;
    pub const CONTEXTFIELD: u32 = 29;
    pub const HANDLE_TPL: u32 = 30;
    pub const CONST_RELATIVE: u32 = 31;
    pub const CONTEXT_OP: u32 = 32;
    pub const SLEIGH: u32 = 33;
    pub const SPACES: u32 = 34;
    pub const SOURCEFILES: u32 = 35;
    pub const SOURCEFILE: u32 = 36;
    pub const SPACE: u32 = 37;
    pub const SYMBOL_TABLE: u32 = 38;
    pub const VALUE_SYM: u32 = 39;
    pub const VALUE_SYM_HEAD: u32 = 40;
    pub const CONTEXT_SYM: u32 = 41;
    pub const CONTEXT_SYM_HEAD: u32 = 42;
    pub const END_SYM: u32 = 43;
    pub const END_SYM_HEAD: u32 = 44;
    pub const SPACE_OTHER: u32 = 45;
    pub const SPACE_UNIQUE: u32 = 46;
    pub const AND_EXP: u32 = 47;
    pub const DIV_EXP: u32 = 48;
    pub const LSHIFT_EXP: u32 = 49;
    pub const MINUS_EXP: u32 = 50;
    pub const MULT_EXP: u32 = 51;
    pub const NOT_EXP: u32 = 52;
    pub const OR_EXP: u32 = 53;
    pub const PLUS_EXP: u32 = 54;
    pub const RSHIFT_EXP: u32 = 55;
    pub const SUB_EXP: u32 = 56;
    pub const XOR_EXP: u32 = 57;
    pub const INTB: u32 = 58;
    pub const END_EXP: u32 = 59;
    pub const NEXT2_EXP: u32 = 60;
    pub const START_EXP: u32 = 61;
    pub const EPSILON_SYM: u32 = 62;
    pub const EPSILON_SYM_HEAD: u32 = 63;
    pub const NAME_SYM: u32 = 64;
    pub const NAME_SYM_HEAD: u32 = 65;
    pub const NAMETAB: u32 = 66;
    pub const NEXT2_SYM: u32 = 67;
    pub const NEXT2_SYM_HEAD: u32 = 68;
    pub const START_SYM: u32 = 69;
    pub const START_SYM_HEAD: u32 = 70;
    pub const SUBTABLE_SYM: u32 = 71;
    pub const SUBTABLE_SYM_HEAD: u32 = 72;
    pub const VALUEMAP_SYM: u32 = 73;
    pub const VALUEMAP_SYM_HEAD: u32 = 74;
    pub const VALUETAB: u32 = 75;
    pub const VARLIST_SYM: u32 = 76;
    pub const VARLIST_SYM_HEAD: u32 = 77;
    pub const OR_PAT: u32 = 78;
    pub const COMMIT: u32 = 79;
    pub const CONST_START: u32 = 80;
    pub const CONST_NEXT: u32 = 81;
    pub const CONST_NEXT2: u32 = 82;
    pub const CONST_CURSPACE: u32 = 83;
    pub const CONST_CURSPACE_SIZE: u32 = 84;
    pub const CONST_FLOWREF: u32 = 85;
    pub const CONST_FLOWREF_SIZE: u32 = 86;
    pub const CONST_FLOWDEST: u32 = 87;
    pub const CONST_FLOWDEST_SIZE: u32 = 88;
}

/// `.sla` attribute ids (`slaformat.cc`, `FORMAT_SCOPE`).
#[allow(dead_code)]
mod a {
    pub const VAL: u32 = 2;
    pub const ID: u32 = 3;
    pub const SPACE: u32 = 4;
    pub const S: u32 = 5;
    pub const OFF: u32 = 6;
    pub const CODE: u32 = 7;
    pub const MASK: u32 = 8;
    pub const INDEX: u32 = 9;
    pub const NONZERO: u32 = 10;
    pub const NAME: u32 = 12;
    pub const SCOPE: u32 = 13;
    pub const STARTBIT: u32 = 14;
    pub const SIZE: u32 = 15;
    pub const TABLE: u32 = 16;
    pub const CT: u32 = 17;
    pub const MINLEN: u32 = 18;
    pub const BASE: u32 = 19;
    pub const NUMBER: u32 = 20;
    pub const CONTEXT: u32 = 21;
    pub const PARENT: u32 = 22;
    pub const SUBSYM: u32 = 23;
    pub const LENGTH: u32 = 26;
    pub const FIRST: u32 = 27;
    pub const PLUS: u32 = 28;
    pub const SHIFT: u32 = 29;
    pub const ENDBIT: u32 = 30;
    pub const SIGNBIT: u32 = 31;
    pub const ENDBYTE: u32 = 32;
    pub const STARTBYTE: u32 = 33;
    pub const VERSION: u32 = 34;
    pub const BIGENDIAN: u32 = 35;
    pub const ALIGN: u32 = 36;
    pub const UNIQBASE: u32 = 37;
    pub const MAXDELAY: u32 = 38;
    pub const UNIQMASK: u32 = 39;
    pub const NUMSECTIONS: u32 = 40;
    pub const DEFAULTSPACE: u32 = 41;
    pub const DELAY: u32 = 42;
    pub const WORDSIZE: u32 = 43;
    pub const PHYSICAL: u32 = 44;
    pub const SCOPESIZE: u32 = 45;
    pub const SYMBOLSIZE: u32 = 46;
    pub const VARNODE: u32 = 47;
    pub const LOW: u32 = 48;
    pub const HIGH: u32 = 49;
    pub const FLOW: u32 = 50;
    pub const I: u32 = 52;
    pub const NUMCT: u32 = 53;
    pub const SECTION: u32 = 54;
    pub const LABELS: u32 = 55;
}

pub const FORMAT_VERSION: u8 = 4;

/// Opcode numbers (`opcodes.hh`) with the SLEIGH template directives aliased onto them.
pub mod opc {
    pub const COPY: u32 = 1;
    pub const LOAD: u32 = 2;
    pub const STORE: u32 = 3;
    pub const INT_ADD: u32 = 19;
    pub const BUILD: u32 = 60;
    pub const DELAY_SLOT: u32 = 61;
    pub const MACROBUILD: u32 = 64;
    pub const LABELBUILD: u32 = 65;
    pub const CROSSBUILD: u32 = 66;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpaceKind {
    Constant,
    Processor,
    Unique,
    Other,
}

#[derive(Clone, Debug)]
pub struct Space {
    pub name: String,
    pub index: u32,
    pub kind: SpaceKind,
    pub size: u32,
    pub wordsize: u32,
    pub big_endian: bool,
    pub delay: i32,
    pub physical: bool,
}

impl Space {
    pub fn highest(&self) -> u64 {
        let m = calc_mask(self.size);
        m.wrapping_mul(self.wordsize as u64)
            .wrapping_add(self.wordsize as u64 - 1)
    }

    pub fn wrap(&self, off: u64) -> u64 {
        let hi = self.highest();
        if off <= hi || hi == u64::MAX {
            return off;
        }
        off % (hi + 1)
    }
}

pub fn calc_mask(size: u32) -> u64 {
    match size {
        0 => 0,
        s if s >= 8 => u64::MAX,
        s => (1u64 << (8 * s)) - 1,
    }
}

#[derive(Clone, Debug)]
pub enum Expr {
    Token {
        bigendian: bool,
        signbit: bool,
        bitstart: i32,
        bitend: i32,
        bytestart: i32,
        byteend: i32,
        shift: i32,
    },
    Context {
        signbit: bool,
        startbit: i32,
        endbit: i32,
        startbyte: i32,
        endbyte: i32,
        shift: i32,
    },
    Const(i64),
    Operand {
        index: usize,
        table: u32,
        ct: usize,
    },
    Start,
    End,
    Next2,
    Bin(BinOp, Box<Expr>, Box<Expr>),
    Minus(Box<Expr>),
    Not(Box<Expr>),
}

#[derive(Clone, Copy, Debug)]
pub enum BinOp {
    Plus,
    Sub,
    Mult,
    Lshift,
    Rshift,
    And,
    Or,
    Xor,
    Div,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConstKind {
    Real,
    Handle,
    Start,
    Next,
    Next2,
    CurSpace,
    CurSpaceSize,
    SpaceId,
    Relative,
    FlowRef,
    FlowRefSize,
    FlowDest,
    FlowDestSize,
}

pub const V_SPACE: u8 = 0;
pub const V_OFFSET: u8 = 1;
pub const V_SIZE: u8 = 2;
pub const V_OFFSET_PLUS: u8 = 3;

#[derive(Clone, Copy, Debug)]
pub struct ConstTpl {
    pub kind: ConstKind,
    pub real: u64,
    pub handle: usize,
    pub select: u8,
    pub space: u32,
}

impl Default for ConstTpl {
    fn default() -> Self {
        Self {
            kind: ConstKind::Real,
            real: 0,
            handle: 0,
            select: V_SPACE,
            space: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct VarnodeTpl {
    pub space: ConstTpl,
    pub offset: ConstTpl,
    pub size: ConstTpl,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct HandleTpl {
    pub space: ConstTpl,
    pub size: ConstTpl,
    pub ptrspace: ConstTpl,
    pub ptroffset: ConstTpl,
    pub ptrsize: ConstTpl,
    pub temp_space: ConstTpl,
    pub temp_offset: ConstTpl,
}

#[derive(Clone, Debug)]
pub struct OpTpl {
    pub opc: u32,
    pub out: Option<VarnodeTpl>,
    pub ins: Vec<VarnodeTpl>,
}

#[derive(Clone, Debug, Default)]
pub struct ConstructTpl {
    pub delayslot: i32,
    pub numlabels: u32,
    pub result: Option<HandleTpl>,
    pub ops: Vec<OpTpl>,
}

#[derive(Clone, Debug)]
pub enum ContextChange {
    Op {
        num: usize,
        shift: u32,
        mask: u32,
        expr: Expr,
    },
    Commit {
        sym: u32,
        num: usize,
        mask: u32,
        flow: bool,
    },
}

#[derive(Clone, Debug)]
pub struct Constructor {
    pub parent: u32,
    pub minlen: i32,
    pub operands: Vec<u32>,
    pub context: Vec<ContextChange>,
    pub templ: Option<ConstructTpl>,
    pub named: Vec<Option<ConstructTpl>>,
    pub line: i64,
}

#[derive(Clone, Debug, Default)]
pub struct PatternBlock {
    pub offset: i32,
    pub nonzero: i32,
    pub mask: Vec<u32>,
    pub val: Vec<u32>,
}

#[derive(Clone, Debug)]
pub enum Disjoint {
    Instr(PatternBlock),
    Context(PatternBlock),
    Combine {
        context: PatternBlock,
        instr: PatternBlock,
    },
}

#[derive(Clone, Debug, Default)]
pub struct DecisionNode {
    pub context: bool,
    pub startbit: i32,
    pub bitsize: i32,
    pub list: Vec<(Disjoint, usize)>,
    pub children: Vec<DecisionNode>,
}

#[derive(Clone, Debug)]
pub enum SymKind {
    Unset,
    UserOp {
        index: i64,
    },
    Epsilon,
    Value(Expr),
    ValueMap(Expr, Vec<i64>),
    Name(Expr, Vec<Option<String>>),
    Varnode {
        space: u32,
        offset: u64,
        size: u32,
    },
    Context {
        expr: Expr,
        varnode: u32,
        low: i32,
        high: i32,
        flow: bool,
    },
    VarList(Expr, Vec<Option<u32>>),
    Operand(Box<OperandSym>),
    Start,
    End,
    Next2,
    Subtable {
        ctors: Vec<usize>,
        decision: DecisionNode,
    },
}

#[derive(Clone, Debug)]
pub struct OperandSym {
    pub hand: usize,
    pub reloffset: i32,
    pub offsetbase: i32,
    pub minlen: i32,
    pub triple: Option<u32>,
    pub defexp: Option<Expr>,
}

#[derive(Clone, Debug)]
pub struct Symbol {
    pub name: String,
    pub kind: SymKind,
}

/// Context variable (`ContextBitRange`): word index, shift and mask in 32-bit context words.
#[derive(Clone, Copy, Debug)]
pub struct ContextVar {
    pub word: usize,
    pub shift: u32,
    pub mask: u32,
}

impl ContextVar {
    fn new(sbit: i32, ebit: i32) -> Self {
        let word = (sbit / 32) as usize;
        let startbit = sbit as u32 - word as u32 * 32;
        let endbit = ebit as u32 - word as u32 * 32;
        let shift = 32 - endbit - 1;
        let mask = u32::MAX >> (startbit + shift);
        Self { word, shift, mask }
    }

    pub fn set(&self, words: &mut [u32], val: u32) {
        let mut w = words[self.word];
        w &= !(self.mask << self.shift);
        w |= (val & self.mask) << self.shift;
        words[self.word] = w;
    }
}

/// A fully decoded `.sla` specification.
pub struct Sla {
    /// SHA-256 of the `.sla` file, lowercase hex.
    pub sha256: String,
    pub big_endian: bool,
    pub alignment: u32,
    pub uniqbase: u64,
    pub uniqmask: u64,
    pub spaces: Vec<Space>,
    pub default_space: u32,
    pub symbols: Vec<Symbol>,
    pub ctors: Vec<Constructor>,
    pub root: u32,
    pub context_vars: HashMap<String, ContextVar>,
    pub context_words: usize,
    /// Register name -> (space, offset, size)
    pub registers: HashMap<String, (u32, u64, u32)>,
    /// User-defined op names by index.
    pub userops: Vec<String>,
}

impl Sla {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
        Self::parse(&raw).with_context(|| format!("decode {}", path.display()))
    }

    pub fn parse(raw: &[u8]) -> Result<Self> {
        use sha2::Digest;
        let mut sla = Self::decode(raw)?;
        sla.sha256 = sha2::Sha256::digest(raw)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok(sla)
    }

    fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < 4 || &raw[..3] != b"sla" {
            bail!("not a .sla file");
        }
        if raw[3] != FORMAT_VERSION {
            bail!(".sla format version {} (expected {FORMAT_VERSION})", raw[3]);
        }
        let mut data = Vec::with_capacity(raw.len() * 12);
        flate2::read::ZlibDecoder::new(&raw[4..])
            .read_to_end(&mut data)
            .context("inflate .sla")?;
        let tops = packed::decode(&data)?;
        let root = tops
            .into_iter()
            .find(|e| e.id == e::SLEIGH)
            .ok_or_else(|| anyhow::anyhow!("missing <sleigh> element"))?;
        Builder::default().build(&root)
    }

    pub fn space_by_name(&self, name: &str) -> Option<&Space> {
        self.spaces.iter().find(|s| s.name == name)
    }

    pub fn unique_space(&self) -> u32 {
        self.spaces
            .iter()
            .find(|s| s.kind == SpaceKind::Unique)
            .map(|s| s.index)
            .unwrap_or(0)
    }
}

#[derive(Default)]
struct Builder {
    symbols: Vec<Symbol>,
    ctors: Vec<Constructor>,
}

fn int(el: &Elem, id: u32) -> Result<i64> {
    el.req_int(id)
}

impl Builder {
    fn build(mut self, root: &Elem) -> Result<Sla> {
        let version = root.int(a::VERSION).unwrap_or(0);
        if version != FORMAT_VERSION as i64 {
            bail!(".sla has wrong format version {version}");
        }
        let big_endian = root.boolean(a::BIGENDIAN).unwrap_or(false);
        let alignment = root.int(a::ALIGN).unwrap_or(1) as u32;
        let uniqbase = root.uint(a::UNIQBASE).unwrap_or(0);
        let uniqmask = root.uint(a::UNIQMASK).unwrap_or(0);

        let spaces_el = root
            .child(e::SPACES)
            .ok_or_else(|| anyhow::anyhow!("missing <spaces>"))?;
        let mut spaces = vec![Space {
            name: "const".into(),
            index: 0,
            kind: SpaceKind::Constant,
            size: 8,
            wordsize: 1,
            big_endian,
            delay: 0,
            physical: false,
        }];
        for s in &spaces_el.children {
            let kind = match s.id {
                e::SPACE_UNIQUE => SpaceKind::Unique,
                e::SPACE_OTHER => SpaceKind::Other,
                _ => SpaceKind::Processor,
            };
            let index = int(s, a::INDEX)? as u32;
            let name = s.string(a::NAME).unwrap_or("").to_string();
            let size = s.int(a::SIZE).unwrap_or(match kind {
                SpaceKind::Unique => 4,
                _ => 8,
            }) as u32;
            let sp = Space {
                name: match kind {
                    SpaceKind::Unique => "unique".into(),
                    SpaceKind::Other => "OTHER".into(),
                    _ => name,
                },
                index,
                kind,
                size,
                wordsize: s.int(a::WORDSIZE).unwrap_or(1) as u32,
                big_endian: s.boolean(a::BIGENDIAN).unwrap_or(big_endian),
                delay: s.int(a::DELAY).unwrap_or(0) as i32,
                physical: s.boolean(a::PHYSICAL).unwrap_or(false),
            };
            while spaces.len() <= index as usize {
                spaces.push(Space {
                    name: String::new(),
                    index: spaces.len() as u32,
                    kind: SpaceKind::Other,
                    size: 0,
                    wordsize: 1,
                    big_endian,
                    delay: 0,
                    physical: false,
                });
            }
            spaces[index as usize] = sp;
        }
        let defname = spaces_el.string(a::DEFAULTSPACE).unwrap_or("ram");
        let default_space = spaces
            .iter()
            .find(|s| s.name == defname)
            .map(|s| s.index)
            .ok_or_else(|| anyhow::anyhow!("bad default space {defname}"))?;

        let symtab = root
            .child(e::SYMBOL_TABLE)
            .ok_or_else(|| anyhow::anyhow!("missing <symbol_table>"))?;
        let nsyms = int(symtab, a::SYMBOLSIZE)? as usize;
        self.symbols = vec![
            Symbol {
                name: String::new(),
                kind: SymKind::Unset
            };
            nsyms
        ];
        let mut body_els = Vec::new();
        for ch in &symtab.children {
            match ch.id {
                e::SCOPE => {}
                e::USEROP_HEAD
                | e::EPSILON_SYM_HEAD
                | e::VALUE_SYM_HEAD
                | e::VALUEMAP_SYM_HEAD
                | e::NAME_SYM_HEAD
                | e::VARNODE_SYM_HEAD
                | e::CONTEXT_SYM_HEAD
                | e::VARLIST_SYM_HEAD
                | e::OPERAND_SYM_HEAD
                | e::START_SYM_HEAD
                | e::END_SYM_HEAD
                | e::NEXT2_SYM_HEAD
                | e::SUBTABLE_SYM_HEAD => {
                    let id = int(ch, a::ID)? as usize;
                    if id >= nsyms {
                        bail!("symbol id {id} out of range");
                    }
                    self.symbols[id].name = ch.string(a::NAME).unwrap_or("").to_string();
                }
                _ => body_els.push(ch),
            }
        }
        for b in body_els {
            let id = int(b, a::ID)? as usize;
            let kind = self.decode_symbol(b)?;
            self.symbols
                .get_mut(id)
                .ok_or_else(|| anyhow::anyhow!("symbol body id {id} out of range"))?
                .kind = kind;
        }

        let root_sym =
            self.symbols
                .iter()
                .position(|s| s.name == "instruction" && matches!(s.kind, SymKind::Subtable { .. }))
                .ok_or_else(|| anyhow::anyhow!("no 'instruction' subtable"))? as u32;

        let mut context_vars = HashMap::new();
        let mut context_words = 0usize;
        let mut registers = HashMap::new();
        let mut userops: Vec<(i64, String)> = Vec::new();
        for s in &self.symbols {
            match &s.kind {
                SymKind::Context { low, high, .. } => {
                    let v = ContextVar::new(*low, *high);
                    context_words = context_words.max(v.word + 1);
                    context_vars.insert(s.name.clone(), v);
                }
                SymKind::Varnode {
                    space,
                    offset,
                    size,
                } => {
                    registers.insert(s.name.clone(), (*space, *offset, *size));
                }
                SymKind::UserOp { index } => userops.push((*index, s.name.clone())),
                _ => {}
            }
        }
        userops.sort();
        let userops = userops.into_iter().map(|(_, n)| n).collect();

        Ok(Sla {
            sha256: String::new(),
            big_endian,
            alignment,
            uniqbase,
            uniqmask,
            spaces,
            default_space,
            symbols: self.symbols,
            ctors: self.ctors,
            root: root_sym,
            context_vars,
            context_words: context_words.max(1),
            registers,
            userops,
        })
    }

    fn decode_symbol(&mut self, el: &Elem) -> Result<SymKind> {
        Ok(match el.id {
            e::USEROP => SymKind::UserOp {
                index: int(el, a::INDEX)?,
            },
            e::EPSILON_SYM => SymKind::Epsilon,
            e::VALUE_SYM => SymKind::Value(expr(first_child(el)?)?),
            e::VALUEMAP_SYM => {
                let x = expr(first_child(el)?)?;
                let tab = el.children[1..]
                    .iter()
                    .map(|c| c.int(a::VAL).unwrap_or(0xBADBEEF))
                    .collect();
                SymKind::ValueMap(x, tab)
            }
            e::NAME_SYM => {
                let x = expr(first_child(el)?)?;
                let tab = el.children[1..]
                    .iter()
                    .map(|c| {
                        c.string(a::NAME)
                            .filter(|n| *n != "_" && *n != "\t")
                            .map(str::to_string)
                    })
                    .collect();
                SymKind::Name(x, tab)
            }
            e::VARNODE_SYM => SymKind::Varnode {
                space: el
                    .space(a::SPACE)
                    .ok_or_else(|| anyhow::anyhow!("varnode_sym without space"))?
                    as u32,
                offset: el.req_uint(a::OFF)?,
                size: int(el, a::SIZE)? as u32,
            },
            e::CONTEXT_SYM => SymKind::Context {
                expr: expr(first_child(el)?)?,
                varnode: el.uint(a::VARNODE).unwrap_or(0) as u32,
                low: int(el, a::LOW)? as i32,
                high: int(el, a::HIGH)? as i32,
                flow: el.boolean(a::FLOW).unwrap_or(false),
            },
            e::VARLIST_SYM => {
                let x = expr(first_child(el)?)?;
                let tab = el.children[1..]
                    .iter()
                    .map(|c| {
                        if c.id == e::VAR {
                            c.uint(a::ID).map(|v| v as u32)
                        } else {
                            None
                        }
                    })
                    .collect();
                SymKind::VarList(x, tab)
            }
            e::OPERAND_SYM => {
                let mut kids = el.children.iter();
                let _local = kids.next();
                let defexp = kids.next().map(expr).transpose()?;
                SymKind::Operand(Box::new(OperandSym {
                    hand: el.int(a::INDEX).unwrap_or(0) as usize,
                    reloffset: el.int(a::OFF).unwrap_or(0) as i32,
                    offsetbase: el.int(a::BASE).unwrap_or(-1) as i32,
                    minlen: el.int(a::MINLEN).unwrap_or(0) as i32,
                    triple: el.uint(a::SUBSYM).map(|v| v as u32),
                    defexp,
                }))
            }
            e::START_SYM => SymKind::Start,
            e::END_SYM => SymKind::End,
            e::NEXT2_SYM => SymKind::Next2,
            e::SUBTABLE_SYM => {
                let mut ctors = Vec::new();
                let mut decision = DecisionNode::default();
                for c in &el.children {
                    match c.id {
                        e::CONSTRUCTOR => {
                            let ct = constructor(c)?;
                            ctors.push(self.ctors.len());
                            self.ctors.push(ct);
                        }
                        e::DECISION => decision = decision_node(c, &ctors)?,
                        _ => {}
                    }
                }
                SymKind::Subtable { ctors, decision }
            }
            other => bail!("unknown symbol element {other}"),
        })
    }
}

fn first_child(el: &Elem) -> Result<&Elem> {
    el.children
        .first()
        .ok_or_else(|| anyhow::anyhow!("element {} has no children", el.id))
}

fn expr(el: &Elem) -> Result<Expr> {
    let bin = |op: BinOp| -> Result<Expr> {
        if el.children.len() != 2 {
            bail!("binary expression needs two operands");
        }
        Ok(Expr::Bin(
            op,
            Box::new(expr(&el.children[0])?),
            Box::new(expr(&el.children[1])?),
        ))
    };
    Ok(match el.id {
        e::TOKENFIELD => Expr::Token {
            bigendian: el.boolean(a::BIGENDIAN).unwrap_or(false),
            signbit: el.boolean(a::SIGNBIT).unwrap_or(false),
            bitstart: int(el, a::STARTBIT)? as i32,
            bitend: int(el, a::ENDBIT)? as i32,
            bytestart: int(el, a::STARTBYTE)? as i32,
            byteend: int(el, a::ENDBYTE)? as i32,
            shift: int(el, a::SHIFT)? as i32,
        },
        e::CONTEXTFIELD => Expr::Context {
            signbit: el.boolean(a::SIGNBIT).unwrap_or(false),
            startbit: int(el, a::STARTBIT)? as i32,
            endbit: int(el, a::ENDBIT)? as i32,
            startbyte: int(el, a::STARTBYTE)? as i32,
            endbyte: int(el, a::ENDBYTE)? as i32,
            shift: int(el, a::SHIFT)? as i32,
        },
        e::INTB => Expr::Const(int(el, a::VAL)?),
        e::OPERAND_EXP => Expr::Operand {
            index: int(el, a::INDEX)? as usize,
            table: el.req_uint(a::TABLE)? as u32,
            ct: el.req_uint(a::CT)? as usize,
        },
        e::START_EXP => Expr::Start,
        e::END_EXP => Expr::End,
        e::NEXT2_EXP => Expr::Next2,
        e::PLUS_EXP => bin(BinOp::Plus)?,
        e::SUB_EXP => bin(BinOp::Sub)?,
        e::MULT_EXP => bin(BinOp::Mult)?,
        e::LSHIFT_EXP => bin(BinOp::Lshift)?,
        e::RSHIFT_EXP => bin(BinOp::Rshift)?,
        e::AND_EXP => bin(BinOp::And)?,
        e::OR_EXP => bin(BinOp::Or)?,
        e::XOR_EXP => bin(BinOp::Xor)?,
        e::DIV_EXP => bin(BinOp::Div)?,
        e::MINUS_EXP => Expr::Minus(Box::new(expr(first_child(el)?)?)),
        e::NOT_EXP => Expr::Not(Box::new(expr(first_child(el)?)?)),
        other => bail!("invalid pattern expression element {other}"),
    })
}

fn constructor(el: &Elem) -> Result<Constructor> {
    let mut ct = Constructor {
        parent: el.uint(a::PARENT).unwrap_or(0) as u32,
        minlen: int(el, a::LENGTH)? as i32,
        operands: Vec::new(),
        context: Vec::new(),
        templ: None,
        named: Vec::new(),
        line: el.int(24).unwrap_or(0),
    };
    for c in &el.children {
        match c.id {
            e::OPER => ct.operands.push(c.req_uint(a::ID)? as u32),
            e::PRINT | e::OPPRINT => {}
            e::CONTEXT_OP => ct.context.push(ContextChange::Op {
                num: int(c, a::I)? as usize,
                shift: int(c, a::SHIFT)? as u32,
                mask: c.req_uint(a::MASK)? as u32,
                expr: expr(first_child(c)?)?,
            }),
            e::COMMIT => ct.context.push(ContextChange::Commit {
                sym: c.req_uint(a::ID)? as u32,
                num: int(c, a::NUMBER)? as usize,
                mask: c.req_uint(a::MASK)? as u32,
                flow: c.boolean(a::FLOW).unwrap_or(false),
            }),
            e::CONSTRUCT_TPL => {
                let (sec, tpl) = construct_tpl(c)?;
                if sec < 0 {
                    ct.templ = Some(tpl);
                } else {
                    let sec = sec as usize;
                    if ct.named.len() <= sec {
                        ct.named.resize(sec + 1, None);
                    }
                    ct.named[sec] = Some(tpl);
                }
            }
            _ => {}
        }
    }
    Ok(ct)
}

fn const_tpl(el: &Elem) -> Result<ConstTpl> {
    let mut c = ConstTpl::default();
    match el.id {
        e::CONST_REAL => c.real = el.req_uint(a::VAL)?,
        e::CONST_HANDLE => {
            c.kind = ConstKind::Handle;
            c.handle = int(el, a::VAL)? as usize;
            c.select = int(el, a::S)? as u8;
            if c.select > V_OFFSET_PLUS {
                bail!("bad handle selector");
            }
            if c.select == V_OFFSET_PLUS {
                c.real = el.req_uint(a::PLUS)?;
            }
        }
        e::CONST_START => c.kind = ConstKind::Start,
        e::CONST_NEXT => c.kind = ConstKind::Next,
        e::CONST_NEXT2 => c.kind = ConstKind::Next2,
        e::CONST_CURSPACE => c.kind = ConstKind::CurSpace,
        e::CONST_CURSPACE_SIZE => c.kind = ConstKind::CurSpaceSize,
        e::CONST_SPACEID => {
            c.kind = ConstKind::SpaceId;
            c.space = el
                .space(a::SPACE)
                .ok_or_else(|| anyhow::anyhow!("const_spaceid without space"))?
                as u32;
        }
        e::CONST_RELATIVE => {
            c.kind = ConstKind::Relative;
            c.real = el.req_uint(a::VAL)?;
        }
        e::CONST_FLOWREF => c.kind = ConstKind::FlowRef,
        e::CONST_FLOWREF_SIZE => c.kind = ConstKind::FlowRefSize,
        e::CONST_FLOWDEST => c.kind = ConstKind::FlowDest,
        e::CONST_FLOWDEST_SIZE => c.kind = ConstKind::FlowDestSize,
        other => bail!("bad constant template element {other}"),
    }
    Ok(c)
}

fn varnode_tpl(el: &Elem) -> Result<VarnodeTpl> {
    if el.id != e::VARNODE_TPL || el.children.len() != 3 {
        bail!("bad varnode_tpl");
    }
    Ok(VarnodeTpl {
        space: const_tpl(&el.children[0])?,
        offset: const_tpl(&el.children[1])?,
        size: const_tpl(&el.children[2])?,
    })
}

fn construct_tpl(el: &Elem) -> Result<(i64, ConstructTpl)> {
    let section = el.int(a::SECTION).unwrap_or(-1);
    let mut tpl = ConstructTpl {
        delayslot: el.int(a::DELAY).unwrap_or(0) as i32,
        numlabels: el.int(a::LABELS).unwrap_or(0) as u32,
        result: None,
        ops: Vec::new(),
    };
    let mut kids = el.children.iter();
    if let Some(first) = kids.next() {
        if first.id == e::HANDLE_TPL {
            if first.children.len() != 7 {
                bail!("bad handle_tpl");
            }
            let k = &first.children;
            tpl.result = Some(HandleTpl {
                space: const_tpl(&k[0])?,
                size: const_tpl(&k[1])?,
                ptrspace: const_tpl(&k[2])?,
                ptroffset: const_tpl(&k[3])?,
                ptrsize: const_tpl(&k[4])?,
                temp_space: const_tpl(&k[5])?,
                temp_offset: const_tpl(&k[6])?,
            });
        } else if first.id != e::NULL {
            bail!("construct_tpl must start with handle_tpl or null");
        }
    }
    for op in kids {
        if op.id != e::OP_TPL {
            bail!("expected op_tpl");
        }
        let opc = int(op, a::CODE)? as u32;
        let mut it = op.children.iter();
        let out_el = it
            .next()
            .ok_or_else(|| anyhow::anyhow!("op_tpl without output"))?;
        let out = if out_el.id == e::NULL {
            None
        } else {
            Some(varnode_tpl(out_el)?)
        };
        let ins = it.map(varnode_tpl).collect::<Result<Vec<_>>>()?;
        tpl.ops.push(OpTpl { opc, out, ins });
    }
    Ok((section, tpl))
}

fn pattern_block(el: &Elem) -> Result<PatternBlock> {
    if el.id != e::PAT_BLOCK {
        bail!("expected pat_block");
    }
    let mut pb = PatternBlock {
        offset: int(el, a::OFF)? as i32,
        nonzero: int(el, a::NONZERO)? as i32,
        mask: Vec::new(),
        val: Vec::new(),
    };
    for w in &el.children {
        pb.mask.push(w.req_uint(a::MASK)? as u32);
        pb.val.push(w.req_uint(a::VAL)? as u32);
    }
    normalize(&mut pb);
    Ok(pb)
}

/// Port of `PatternBlock::normalize`.
fn normalize(pb: &mut PatternBlock) {
    if pb.nonzero <= 0 {
        pb.offset = 0;
        pb.mask.clear();
        pb.val.clear();
        return;
    }
    let lead = pb.mask.iter().take_while(|&&m| m == 0).count();
    pb.mask.drain(..lead);
    pb.val.drain(..lead);
    pb.offset += 4 * lead as i32;
    if !pb.mask.is_empty() {
        let mut suboff = 0;
        let mut tmp = pb.mask[0];
        while tmp != 0 {
            suboff += 1;
            tmp >>= 8;
        }
        let suboff = 4 - suboff;
        if suboff != 0 {
            pb.offset += suboff;
            let n = pb.mask.len();
            for v in [&mut pb.mask, &mut pb.val] {
                for i in 0..n - 1 {
                    v[i] = (v[i] << (suboff * 8)) | (v[i + 1] >> ((4 - suboff) * 8));
                }
                v[n - 1] <<= suboff * 8;
            }
        }
        let last_nz = pb
            .mask
            .iter()
            .rposition(|&m| m != 0)
            .map(|i| i + 1)
            .unwrap_or(0);
        pb.mask.truncate(last_nz);
        pb.val.truncate(last_nz);
    }
    if pb.mask.is_empty() {
        pb.offset = 0;
        pb.nonzero = 0;
        return;
    }
    let mut nz = pb.mask.len() as i32 * 4;
    let mut tmp = *pb.mask.last().unwrap();
    while tmp & 0xff == 0 {
        nz -= 1;
        tmp >>= 8;
    }
    pb.nonzero = nz;
}

fn disjoint(el: &Elem) -> Result<Disjoint> {
    Ok(match el.id {
        e::INSTRUCT_PAT => Disjoint::Instr(pattern_block(first_child(el)?)?),
        e::CONTEXT_PAT => Disjoint::Context(pattern_block(first_child(el)?)?),
        e::COMBINE_PAT => {
            if el.children.len() != 2 {
                bail!("combine_pat needs two children");
            }
            Disjoint::Combine {
                context: pattern_block(first_child(&el.children[0])?)?,
                instr: pattern_block(first_child(&el.children[1])?)?,
            }
        }
        other => bail!("unknown disjoint pattern {other}"),
    })
}

fn decision_node(el: &Elem, ctors: &[usize]) -> Result<DecisionNode> {
    let mut n = DecisionNode {
        context: el.boolean(a::CONTEXT).unwrap_or(false),
        startbit: int(el, a::STARTBIT)? as i32,
        bitsize: int(el, a::SIZE)? as i32,
        list: Vec::new(),
        children: Vec::new(),
    };
    for c in &el.children {
        match c.id {
            e::PAIR => {
                let id = int(c, a::ID)? as usize;
                let g = *ctors
                    .get(id)
                    .ok_or_else(|| anyhow::anyhow!("invalid constructor id {id}"))?;
                n.list.push((disjoint(first_child(c)?)?, g));
            }
            e::DECISION => n.children.push(decision_node(c, ctors)?),
            _ => {}
        }
    }
    Ok(n)
}
