//! Parser for NVIDIA SASS text listings: `cuobjdump -sass`, `nvdisasm` (with or without
//! `-hex`), and raw-binary `nvdisasm -b SM120` output.
//!
//! Scheduling control comes from the second 64-bit word of each 128-bit instruction when the
//! listing prints encodings, and otherwise from the `&req={..} &wr=.. &rd=.. ?transN` /
//! `?WAITN_END_GROUP` annotations that CUDA 12.8+ tools print.

use serde::Serialize;
use std::collections::BTreeMap;

/// Per-instruction scheduling control (Volta+ 128-bit encoding, high word bits 41..61).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Control {
    /// Fixed stall cycles before the next instruction issues.
    pub stall: u8,
    /// The yield bit (`?transN` in annotated listings).
    #[serde(rename = "yield")]
    pub yield_flag: bool,
    /// Scoreboard this instruction sets when its result is written (`&wr=`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub write_sb: Option<u8>,
    /// Scoreboard this instruction sets until its sources are read (`&rd=`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_sb: Option<u8>,
    /// Scoreboards this instruction waits on before issuing (`&req={..}`), bit N = SB N.
    pub wait_mask: u8,
}

impl Control {
    /// Decodes the high 64-bit word of a 128-bit SM70+ instruction.
    pub fn from_high_word(hi: u64) -> Self {
        let c = hi >> 41;
        let sb = |v: u64| (v != 7).then_some(v as u8);
        Self {
            stall: (c & 0xf) as u8,
            yield_flag: (c >> 4) & 1 == 1,
            write_sb: sb((c >> 5) & 7),
            read_sb: sb((c >> 8) & 7),
            wait_mask: ((c >> 11) & 0x3f) as u8,
        }
    }

    /// Parses annotation tokens such as `&req={1,4}`, `&wr=0x2`, `&rd=0x0`, `?trans4`,
    /// `?WAIT13_END_GROUP`. Returns `None` when no token was recognised.
    pub fn from_annotations(tokens: &str) -> Option<Self> {
        let mut c = Self::default();
        let mut seen = false;
        for tok in tokens.split_whitespace() {
            if let Some(list) = tok.strip_prefix("&req={").and_then(|r| r.strip_suffix('}')) {
                for n in list.split(',').filter_map(|s| s.trim().parse::<u8>().ok()) {
                    if n < 6 {
                        c.wait_mask |= 1 << n;
                    }
                }
                seen = true;
            } else if let Some(v) = tok.strip_prefix("&wr=") {
                c.write_sb = parse_u64(v).map(|v| v as u8);
                seen = true;
            } else if let Some(v) = tok.strip_prefix("&rd=") {
                c.read_sb = parse_u64(v).map(|v| v as u8);
                seen = true;
            } else if let Some(v) = tok.strip_prefix("?trans") {
                c.stall = v.parse().unwrap_or(0);
                c.yield_flag = true;
                seen = true;
            } else if let Some(v) = tok
                .strip_prefix("?WAIT")
                .and_then(|r| r.strip_suffix("_END_GROUP"))
            {
                c.stall = v.parse().unwrap_or(0);
                c.yield_flag = false;
                seen = true;
            }
        }
        seen.then_some(c)
    }

    pub fn waits_on(&self, sb: u8) -> bool {
        self.wait_mask & (1 << sb) != 0
    }
}

/// One SASS instruction.
#[derive(Clone, Debug, Serialize)]
pub struct Inst {
    pub offset: u32,
    /// 1-based line in the listing.
    pub line: usize,
    /// Guard predicate without `@` (`P0`, `!P1`, `UP0`), when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pred: Option<String>,
    /// Full mnemonic with modifiers (`LDG.E.128`).
    pub opcode: String,
    pub operands: Vec<String>,
    /// Resolved branch / call / reconvergence target offset.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<u32>,
    /// Named call target (`__cuda_sm20_rem_u16`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control: Option<Control>,
}

impl Inst {
    /// Mnemonic before the first `.` (`LDG` for `LDG.E.128`).
    pub fn base(&self) -> &str {
        self.opcode.split('.').next().unwrap_or("")
    }

    /// Modifiers after the base mnemonic.
    pub fn mods(&self) -> impl Iterator<Item = &str> {
        self.opcode.split('.').skip(1)
    }

    pub fn has_mod(&self, m: &str) -> bool {
        self.mods().any(|x| x == m)
    }

    pub fn is(&self, base: &str) -> bool {
        self.base() == base
    }

    /// The instruction as text, without scheduling annotations.
    pub fn text(&self) -> String {
        let mut s = String::new();
        if let Some(p) = &self.pred {
            s.push('@');
            s.push_str(p);
            s.push(' ');
        }
        s.push_str(&self.opcode);
        if !self.operands.is_empty() {
            s.push(' ');
            s.push_str(&self.operands.join(", "));
        }
        s
    }

    pub fn op(&self, i: usize) -> Option<&str> {
        self.operands.get(i).map(String::as_str)
    }

    /// Register named by operand `i` (modifiers such as `-`, `|..|`, `.reuse`, `.64` removed).
    pub fn reg(&self, i: usize) -> Option<Reg> {
        self.op(i).and_then(Reg::parse)
    }

    /// Registers read inside any operand (including address expressions), excluding the
    /// destination operand 0 when `skip_dest` is set.
    pub fn regs_read(&self, skip_dest: bool) -> Vec<Reg> {
        let start = usize::from(skip_dest && self.writes_operand0());
        let mut out = Vec::new();
        for op in self.operands.iter().skip(start) {
            for tok in op.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
                if let Some(r) = Reg::parse(tok) {
                    out.push(r);
                }
            }
        }
        out
    }

    /// True when operand 0 is a destination (not a store, branch, barrier, or reduction).
    pub fn writes_operand0(&self) -> bool {
        !matches!(
            self.base(),
            "ST" | "STG"
                | "STS"
                | "STL"
                | "STSM"
                | "RED"
                | "REDG"
                | "BRA"
                | "BRX"
                | "JMP"
                | "JMX"
                | "CALL"
                | "RET"
                | "EXIT"
                | "BSSY"
                | "BSYNC"
                | "BREAK"
                | "BAR"
                | "BPT"
                | "DEPBAR"
                | "LDGDEPBAR"
                | "WARPSYNC"
                | "NOP"
                | "MEMBAR"
                | "LDGSTS"
                | "CCTL"
                | "ERRBAR"
                | "FENCE"
        ) && self.reg(0).is_some()
    }

    /// Destination register (operand 0), when the instruction writes one.
    pub fn dest(&self) -> Option<Reg> {
        if self.writes_operand0() {
            self.reg(0)
        } else {
            None
        }
    }

    /// Unpredicated (or `@PT`) instruction.
    pub fn always(&self) -> bool {
        matches!(self.pred.as_deref(), None | Some("PT"))
    }
}

/// A register named in an operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reg {
    R(u16),
    Rz,
    Ur(u16),
    Urz,
    P(u8),
    Up(u8),
    Pt,
}

impl Reg {
    pub fn parse(op: &str) -> Option<Self> {
        let s = op.trim().trim_start_matches(['-', '!', '|', '~', '(']);
        let s = s.split(['.', '|', ']', '+', ' ', ')']).next().unwrap_or("");
        match s {
            "RZ" => return Some(Self::Rz),
            "URZ" => return Some(Self::Urz),
            "PT" => return Some(Self::Pt),
            "UPT" => return Some(Self::Pt),
            _ => {}
        }
        let num = |p: &str| -> Option<u16> {
            let d = s.strip_prefix(p)?;
            (!d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
                .then(|| d.parse().ok())
                .flatten()
        };
        if let Some(n) = num("UR") {
            Some(Self::Ur(n))
        } else if let Some(n) = num("UP") {
            Some(Self::Up(n as u8))
        } else if let Some(n) = num("R") {
            Some(Self::R(n))
        } else {
            num("P").map(|n| Self::P(n as u8))
        }
    }

    pub fn is_r(&self) -> bool {
        matches!(self, Self::R(_))
    }

    pub fn is_ur(&self) -> bool {
        matches!(self, Self::Ur(_))
    }
}

impl std::fmt::Display for Reg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::R(n) => write!(f, "R{n}"),
            Self::Rz => f.write_str("RZ"),
            Self::Ur(n) => write!(f, "UR{n}"),
            Self::Urz => f.write_str("URZ"),
            Self::P(n) => write!(f, "P{n}"),
            Self::Up(n) => write!(f, "UP{n}"),
            Self::Pt => f.write_str("PT"),
        }
    }
}

/// One SASS function (`Function : name` block or `.text.name` section).
#[derive(Clone, Debug, Serialize)]
pub struct SassFunction {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    pub instructions: Vec<Inst>,
}

impl SassFunction {
    pub fn has_control(&self) -> bool {
        self.instructions.iter().any(|i| i.control.is_some())
    }
}

/// A parsed listing.
#[derive(Clone, Debug, Default, Serialize)]
pub struct SassListing {
    pub functions: Vec<SassFunction>,
}

impl SassListing {
    pub fn instruction_count(&self) -> usize {
        self.functions.iter().map(|f| f.instructions.len()).sum()
    }
}

fn parse_u64(s: &str) -> Option<u64> {
    let s = s.trim();
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// `/*0a50*/` → 0xa50.
fn offset_prefix(line: &str) -> Option<(u32, &str)> {
    let rest = line.strip_prefix("/*")?;
    let end = rest.find("*/")?;
    let hex = rest[..end].trim();
    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some((u32::from_str_radix(hex, 16).ok()?, &rest[end + 2..]))
}

/// A line that is only `/* 0x0123456789abcdef */`.
fn encoding_only(line: &str) -> Option<u64> {
    let inner = line.strip_prefix("/*")?.strip_suffix("*/")?.trim();
    let h = inner.strip_prefix("0x")?;
    (h.len() == 16).then(|| u64::from_str_radix(h, 16).ok())?
}

/// Splits operands at top-level commas (not inside `[]`, `{}`, `()` or backticks).
fn split_operands(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut tick = false;
    let mut cur = String::new();
    for c in s.chars() {
        match c {
            '`' => tick = !tick,
            '[' | '{' | '(' => depth += 1,
            ']' | '}' | ')' => depth -= 1,
            ',' if depth == 0 && !tick => {
                out.push(cur.trim().to_string());
                cur.clear();
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn arch_from_line(line: &str) -> Option<String> {
    let norm = |s: &str| {
        let s = s
            .trim()
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_');
        s.to_ascii_lowercase()
    };
    if let Some(r) = line.strip_prefix("arch =") {
        return Some(norm(r));
    }
    if let Some(r) = line.strip_prefix(".target") {
        return Some(norm(r.split(',').next().unwrap_or(r)));
    }
    if let Some(r) = line.strip_prefix("code for ") {
        return Some(norm(r));
    }
    if line.starts_with(".headerflags")
        && let Some(i) = line.find("EF_CUDA_SM")
    {
        let digits: String = line[i + 10..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        return Some(format!("sm_{}", digits.to_ascii_lowercase()));
    }
    None
}

struct Pending {
    inst: Inst,
    /// Branch label to resolve once every label offset is known.
    label: Option<String>,
    has_low_word: bool,
}

struct Builder {
    funcs: Vec<SassFunction>,
    labels: BTreeMap<String, u32>,
    pending_labels: Vec<String>,
    insts: Vec<Pending>,
    name: Option<String>,
    /// Latest architecture line seen anywhere.
    arch: Option<String>,
    /// Architecture of the function being built.
    fn_arch: Option<String>,
    active: bool,
}

impl Builder {
    fn flush(&mut self) {
        if self.insts.is_empty() {
            self.labels.clear();
            self.pending_labels.clear();
            return;
        }
        let labels = std::mem::take(&mut self.labels);
        // Annotated listings print nothing for an all-zero control field (`NOP;`).
        let annotated = self.insts.iter().any(|p| p.inst.control.is_some());
        let instructions: Vec<Inst> = std::mem::take(&mut self.insts)
            .into_iter()
            .map(|mut p| {
                if let Some(l) = p.label
                    && p.inst.target.is_none()
                {
                    match labels.get(&l) {
                        Some(&t) => p.inst.target = Some(t),
                        None if p.inst.is("CALL") => p.inst.target_name = Some(l),
                        None => {}
                    }
                }
                if annotated && p.inst.control.is_none() {
                    p.inst.control = Some(Control::default());
                }
                p.inst
            })
            .collect();
        self.funcs.push(SassFunction {
            name: self
                .name
                .clone()
                .unwrap_or_else(|| "<anonymous>".to_string()),
            arch: self.fn_arch.clone(),
            instructions,
        });
        self.pending_labels.clear();
    }

    fn start(&mut self, name: String) {
        self.flush();
        self.name = Some(name);
        self.fn_arch = self.arch.clone();
        self.active = true;
    }
}

/// Parses a SASS listing. Unknown lines are ignored, so mixed `cuobjdump` output (ELF
/// headers, PTX, `.nv.info` sections) is accepted.
pub fn parse_sass(text: &str) -> SassListing {
    let mut b = Builder {
        funcs: Vec::new(),
        labels: BTreeMap::new(),
        pending_labels: Vec::new(),
        insts: Vec::new(),
        name: None,
        arch: None,
        fn_arch: None,
        active: true,
    };
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix("Function :") {
            b.start(name.trim().to_string());
            continue;
        }
        if let Some(rest) = line.strip_prefix(".section") {
            let sec = rest.trim().split(',').next().unwrap_or("").trim();
            if let Some(name) = sec.strip_prefix(".text.") {
                b.start(name.to_string());
            } else {
                b.flush();
                b.active = false;
            }
            continue;
        }
        if let Some(a) = arch_from_line(line) {
            // `.headerflags` follows `Function :` in cuobjdump; keep the more specific
            // `sm_120a` when an earlier `.target` line named it.
            let keep = |cur: &Option<String>| {
                cur.as_deref()
                    .is_some_and(|c| c.starts_with(&a) && c.len() > a.len())
            };
            if !keep(&b.arch) {
                b.arch = Some(a.clone());
            }
            // Header lines between `Function :` and its first instruction describe it.
            if b.insts.is_empty() && !keep(&b.fn_arch) {
                b.fn_arch = Some(a);
            }
            continue;
        }
        if let Some(hi) = encoding_only(line) {
            if let Some(p) = b.insts.last_mut()
                && p.has_low_word
                && p.inst.line + 1 == idx + 1
            {
                p.inst.control = Some(Control::from_high_word(hi));
                p.has_low_word = false;
            }
            continue;
        }
        if let Some(l) = line.strip_suffix(':')
            && !l.contains(char::is_whitespace)
            && l.starts_with(['.', '$', '_'])
        {
            b.pending_labels.push(l.to_string());
            continue;
        }
        let Some((offset, rest)) = offset_prefix(line) else {
            continue;
        };
        let rest = rest.trim();
        if !b.active || rest.is_empty() || rest.starts_with('.') {
            continue;
        }
        for l in b.pending_labels.drain(..) {
            b.labels.insert(l, offset);
        }
        // Split off the trailing `/* 0x.. */` low encoding word.
        let (body, low) = match rest.rfind("/*") {
            Some(i) => (rest[..i].trim(), encoding_only(rest[i..].trim())),
            None => (rest, None),
        };
        let body = body.trim_end().trim_end_matches(';').trim_end();
        // Separate scheduling annotations (`&req=`, `&wr=`, `?trans`).
        let ann_at = body
            .match_indices([' ', '\t'])
            .map(|(i, _)| i)
            .find(|&i| body[i..].trim_start().starts_with(['&', '?']));
        let (asm, ann) = match ann_at {
            Some(i) => (body[..i].trim(), body[i..].trim()),
            None => (body, ""),
        };
        let asm = asm.trim_end_matches(';').trim();
        let (pred, asm) = match asm.strip_prefix('@') {
            Some(r) => {
                let (p, rest) = r.split_once(char::is_whitespace).unwrap_or((r, ""));
                (Some(p.to_string()), rest.trim())
            }
            None => (None, asm),
        };
        if asm.is_empty() {
            continue;
        }
        let (opcode, ops) = asm.split_once(char::is_whitespace).unwrap_or((asm, ""));
        let operands = split_operands(ops.trim());
        let mut inst = Inst {
            offset,
            line: idx + 1,
            pred,
            opcode: opcode.to_string(),
            operands,
            target: None,
            target_name: None,
            control: Control::from_annotations(ann),
        };
        let mut label = None;
        if matches!(
            inst.base(),
            "BRA" | "JMP" | "CALL" | "BSSY" | "BREAK" | "SSY" | "PBK"
        ) && let Some(last) = inst.operands.last()
        {
            let t = last.trim();
            if let Some(l) = t.strip_prefix("`(").and_then(|s| s.strip_suffix(')')) {
                label = Some(l.to_string());
            } else if let Some(v) = t
                .rsplit(char::is_whitespace)
                .next()
                .filter(|s| s.starts_with("0x"))
                .and_then(parse_u64)
            {
                inst.target = Some(v as u32);
            } else if inst.is("CALL") && !t.is_empty() {
                inst.target_name = Some(t.to_string());
            }
        }
        b.insts.push(Pending {
            inst,
            label,
            has_low_word: low.is_some(),
        });
    }
    b.flush();
    SassListing { functions: b.funcs }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_control_word_like_annotations() {
        // LDG.E R2, desc[UR4][R2.64] &req={1} &wr=0x4 ?trans1
        let c = Control::from_high_word(0x002f22000c1e1900);
        assert_eq!(c.write_sb, Some(4));
        assert_eq!(c.read_sb, None);
        assert_eq!(c.wait_mask, 0b10);
        assert_eq!(c.stall, 1);
        assert!(c.yield_flag);
        assert_eq!(
            Control::from_annotations("&req={1} &wr=0x4 ?trans1"),
            Some(c)
        );
        // ISETP ... &req={2} ?WAIT13_END_GROUP
        let c = Control::from_high_word(0x004fda000bf06270);
        assert_eq!((c.stall, c.yield_flag, c.wait_mask), (13, false, 0b100));
        assert_eq!(
            Control::from_annotations("&req={2} ?WAIT13_END_GROUP"),
            Some(c)
        );
        assert_eq!(Control::from_annotations(""), None);
    }

    #[test]
    fn splits_operands_and_registers() {
        assert_eq!(
            split_operands("desc[UR4][R2.64+0x10], R5"),
            vec!["desc[UR4][R2.64+0x10]", "R5"]
        );
        assert_eq!(
            split_operands("PT, R3, R2, 0x10, 0x1f"),
            vec!["PT", "R3", "R2", "0x10", "0x1f"]
        );
        assert_eq!(Reg::parse("R10.reuse"), Some(Reg::R(10)));
        assert_eq!(Reg::parse("-|R2|"), Some(Reg::R(2)));
        assert_eq!(Reg::parse("UR4"), Some(Reg::Ur(4)));
        assert_eq!(Reg::parse("!P0"), Some(Reg::P(0)));
        assert_eq!(Reg::parse("0x10"), None);
        assert_eq!(Reg::parse("RET"), None);
    }

    #[test]
    fn parses_cuobjdump_13_and_nvdisasm_labels() {
        let cuobj = "\
\t\tFunction : k
\t.headerflags\t@\"EF_CUDA_SM120 EF_CUDA_VIRTUAL_SM(EF_CUDA_SM120)\"
        /*0000*/                   LDC R1, c[0x0][0x37c] ;             /* 0x0000df00ff017b82 */
                                                                       /* 0x000fe20000000800 */
        /*0070*/               @P0 EXIT ;                              /* 0x000000000000094d */
                                                                       /* 0x000fea0003800000 */
        /*0080*/                   BRA 0x80;                           /* 0xfffffffc00fc7947 */
                                                                       /* 0x000fc0000383ffff */
";
        let l = parse_sass(cuobj);
        assert_eq!(l.functions.len(), 1);
        let f = &l.functions[0];
        assert_eq!(f.name, "k");
        assert_eq!(f.arch.as_deref(), Some("sm_120"));
        assert_eq!(f.instructions[1].pred.as_deref(), Some("P0"));
        assert_eq!(f.instructions[1].opcode, "EXIT");
        assert_eq!(f.instructions[2].target, Some(0x80));
        assert!(f.instructions.iter().all(|i| i.control.is_some()));

        let nvd = "\
\t.target\tsm_120a
\t.section\t.nv.info.k,\"\",@\"SHT_CUDA_INFO\"
        /*0004*/ \t.word\tindex@(k)
\t.section\t.text.k,\"ax\",@progbits
k:
.text.k:
        /*0000*/                   BSSY.RECONVERGENT B0, `(.L_x_0)       ?trans1;
        /*0010*/              @!P0 BRA `(.L_x_1)       &req={0}          ?trans5;
        /*0020*/                   CALL.REL.NOINC `($k$__cuda_sm20_rem_u16) ;
.L_x_1:
        /*0030*/                   NOP;
.L_x_0:
        /*0040*/                   BSYNC.RECONVERGENT B0 ;
";
        let l = parse_sass(nvd);
        assert_eq!(l.functions.len(), 1);
        let f = &l.functions[0];
        assert_eq!(f.arch.as_deref(), Some("sm_120a"));
        assert_eq!(f.instructions.len(), 5);
        assert_eq!(f.instructions[0].target, Some(0x40));
        assert_eq!(f.instructions[1].target, Some(0x30));
        assert_eq!(f.instructions[1].pred.as_deref(), Some("!P0"));
        assert_eq!(
            f.instructions[2].target_name.as_deref(),
            Some("$k$__cuda_sm20_rem_u16")
        );
        assert_eq!(f.instructions[1].control.unwrap().wait_mask, 1);
    }
}
