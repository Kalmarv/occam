//! `struct-access` and `struct-layout` soundness on a crafted PE.
//!
//! The reports promise that a `complete` walk lists every access through the tracked pointer,
//! and that every place the pointer leaves the walk is an escape. Each function here hands
//! the pointer in RCX on in one specific way; the report is sound when the access it leads to
//! is listed, or the report is not `complete`.
//!
//! The functions are assembled with iced-x86 and wrapped in a minimal PE32+ image (headers,
//! `.text`, `.data`, one unwind record, `.pdata`) built in this file, so the test needs no
//! compiler, linker or Windows.
//!
//! Cases that are unsound today carry a `gap` with the reason. The list is a ratchet: an
//! unlisted case that is unsound fails the test, and so does a listed case that is now sound
//! (delete its `gap` with the fix).

use std::path::PathBuf;

use iced_x86::code_asm::*;
use iced_x86::{Code, IcedError, Instruction, MemoryOperand, Register};
use occam_bin::{BinDb, LayoutOptions, LayoutRoot, OpenOptions, StructAccessOptions};

const IMAGE_BASE: u64 = 0x1_4000_0000;
const TEXT_RVA: u32 = 0x1000;
/// Each function gets one slot; the rest of the slot is `int3`.
const SLOT: u32 = 0x40;
const DATA_RVA: u32 = 0x4000;
const RDATA_RVA: u32 = 0x5000;
const PDATA_RVA: u32 = 0x6000;

// Helpers other functions call, in the first slots.
const WRITES_8: u64 = IMAGE_BASE + TEXT_RVA as u64;
const RETURNS_THIS: u64 = WRITES_8 + SLOT as u64;
const WRITES_STACK_ARG: u64 = RETURNS_THIS + SLOT as u64;
const HELPERS: u32 = 3;

/// The global pointer variable, and some other data.
const GLOBAL: u64 = IMAGE_BASE + DATA_RVA as u64;
const TABLE: u64 = GLOBAL + 0x100;

type Build = fn(&mut CodeAssembler) -> Result<(), IcedError>;

enum Expect {
    /// The access must be listed and the report complete (these work today).
    Listed(&'static str, &'static str),
    /// The access must be listed, or the report must not be complete.
    ListedOrEscape(&'static str, &'static str),
    /// The pointer leaves the walk: the report must not be complete.
    Escape,
}

struct Case {
    name: &'static str,
    build: Build,
    expect: Expect,
    /// Why the report is unsound today.
    gap: Option<&'static str>,
}

fn rip(code: Code, reg: Register, target: u64) -> Instruction {
    Instruction::with2(
        code,
        reg,
        MemoryOperand::with_base_displ(Register::RIP, target as i64),
    )
    .unwrap()
}

fn helpers() -> [Build; HELPERS as usize] {
    [
        // WRITES_8
        |a| {
            a.mov(dword_ptr(rcx + 8), 1)?;
            a.ret()
        },
        // RETURNS_THIS
        |a| {
            a.mov(rax, rcx)?;
            a.ret()
        },
        // WRITES_STACK_ARG: the fifth argument.
        |a| {
            a.mov(rax, qword_ptr(rsp + 0x28))?;
            a.mov(dword_ptr(rax + 0x40), 1)?;
            a.ret()
        },
    ]
}

const KILLED: &str =
    "a write to the register other than a full overwrite drops the pointer without an escape";

fn cases() -> Vec<Case> {
    use Expect::*;
    let case = |name, build: Build, expect, gap| Case {
        name,
        build,
        expect,
        gap,
    };
    vec![
        // What works today, so it keeps working.
        case(
            "load through the pointer",
            |a| {
                a.mov(eax, dword_ptr(rcx + 8))?;
                a.ret()
            },
            Listed("+0x8", "load"),
            None,
        ),
        case(
            "register copy",
            |a| {
                a.mov(rax, rcx)?;
                a.mov(edx, dword_ptr(rax + 0xc))?;
                a.ret()
            },
            Listed("+0xc", "load"),
            None,
        ),
        case(
            "lea of a field, then a store through it",
            |a| {
                a.lea(rax, qword_ptr(rcx + 0x10))?;
                a.mov(dword_ptr(rax + 4), 1)?;
                a.ret()
            },
            Listed("+0x14", "store"),
            None,
        ),
        case(
            "spill and reload with RSP unchanged",
            |a| {
                a.mov(qword_ptr(rsp + 0x10), rcx)?;
                a.mov(rax, qword_ptr(rsp + 0x10))?;
                a.mov(eax, dword_ptr(rax + 4))?;
                a.ret()
            },
            Listed("+0x4", "load"),
            None,
        ),
        case(
            "loaded pointer field",
            |a| {
                a.mov(rax, qword_ptr(rcx + 0x40))?;
                a.mov(edx, dword_ptr(rax + 0x10))?;
                a.ret()
            },
            Listed("[+0x40]+0x10", "load"),
            None,
        ),
        case(
            "direct call followed",
            |a| {
                a.sub(rsp, 0x28)?;
                a.call(WRITES_8)?;
                a.add(rsp, 0x28)?;
                a.ret()
            },
            Listed("+0x8", "store"),
            None,
        ),
        case(
            "pointer stored to memory",
            |a| {
                a.mov(qword_ptr(rdx), rcx)?;
                a.ret()
            },
            Escape,
            None,
        ),
        case(
            "indexed access",
            |a| {
                a.mov(eax, dword_ptr(rcx + rdx * 4 + 8))?;
                a.ret()
            },
            Escape,
            None,
        ),
        case(
            "indirect call",
            |a| {
                a.sub(rsp, 0x28)?;
                a.call(qword_ptr(rdx))?;
                a.add(rsp, 0x28)?;
                a.ret()
            },
            Escape,
            None,
        ),
        case(
            "thunk (a lone jmp) is followed",
            |a| a.jmp(WRITES_8),
            Listed("+0x8", "store"),
            None,
        ),
        case(
            "tail jump",
            |a| {
                a.mov(eax, dword_ptr(rcx + 4))?;
                a.jmp(WRITES_8)
            },
            Escape,
            None,
        ),
        case(
            "tail jump through memory",
            |a| a.jmp(qword_ptr(rdx + 0x18)),
            Escape,
            None,
        ),
        // Unsound today.
        case(
            "add rcx, 0x10; then a load",
            |a| {
                a.add(rcx, 0x10)?;
                a.mov(eax, dword_ptr(rcx + 4))?;
                a.ret()
            },
            ListedOrEscape("+0x14", "load"),
            Some(KILLED),
        ),
        case(
            "add rcx, 0x20; then a call that stores",
            |a| {
                a.sub(rsp, 0x28)?;
                a.add(rcx, 0x20)?;
                a.call(WRITES_8)?;
                a.add(rsp, 0x28)?;
                a.ret()
            },
            ListedOrEscape("+0x28", "store"),
            Some(KILLED),
        ),
        case(
            "xchg rcx, rdx; then a load",
            |a| {
                a.xchg(rcx, rdx)?;
                a.mov(eax, dword_ptr(rdx + 0x24))?;
                a.ret()
            },
            ListedOrEscape("+0x24", "load"),
            Some(KILLED),
        ),
        case(
            "cmovne rax, rcx; then a store",
            |a| {
                a.test(edx, edx)?;
                a.cmovne(rax, rcx)?;
                a.mov(dword_ptr(rax + 8), 1)?;
                a.ret()
            },
            ListedOrEscape("+0x8", "store"),
            Some("a conditional move is not a copy"),
        ),
        case(
            "movq xmm0, rcx; movq rax, xmm0; then a store",
            |a| {
                a.movq(xmm0, rcx)?;
                a.movq(rax, xmm0)?;
                a.mov(dword_ptr(rax + 0x44), 1)?;
                a.ret()
            },
            ListedOrEscape("+0x44", "store"),
            Some("a copy through a vector register is not followed"),
        ),
        case(
            "home-space spill before sub rsp, reload after",
            |a| {
                a.mov(qword_ptr(rsp + 8), rcx)?;
                a.sub(rsp, 0x28)?;
                a.mov(rax, qword_ptr(rsp + 0x30))?;
                a.mov(edx, dword_ptr(rax + 0x18))?;
                a.add(rsp, 0x28)?;
                a.ret()
            },
            ListedOrEscape("+0x18", "load"),
            Some("spill slots are keyed by the RSP displacement, which changes when RSP does"),
        ),
        case(
            "mov rdi, rcx; rep stosb",
            |a| {
                a.push(rdi)?;
                a.mov(rdi, rcx)?;
                a.xor(eax, eax)?;
                a.mov(ecx, 0x40)?;
                a.rep().stosb()?;
                a.pop(rdi)?;
                a.ret()
            },
            ListedOrEscape("+0x0", "store"),
            Some("string instructions address memory through RDI/RSI implicitly and are not seen"),
        ),
        case(
            "stosq stores the pointer",
            |a| {
                a.mov(rax, rcx)?;
                a.mov(rdi, rdx)?;
                a.stosq()?;
                a.ret()
            },
            Escape,
            Some("string instructions address memory through RDI/RSI implicitly and are not seen"),
        ),
        case(
            "a walked callee returns the pointer; the caller stores through rax",
            |a| {
                a.sub(rsp, 0x28)?;
                a.call(RETURNS_THIS)?;
                a.mov(dword_ptr(rax + 0x30), 7)?;
                a.add(rsp, 0x28)?;
                a.ret()
            },
            ListedOrEscape("+0x30", "store"),
            Some("a pointer in RAX at a walked callee's return is not carried back to the caller"),
        ),
        case(
            "two aliases meet at a join",
            |a| {
                let mut join = a.create_label();
                a.test(edx, edx)?;
                a.lea(rax, qword_ptr(rcx + 0x10))?;
                a.jz(join)?;
                a.lea(rax, qword_ptr(rcx + 0x20))?;
                a.set_label(&mut join)?;
                a.mov(dword_ptr(rax), 1)?;
                a.ret()
            },
            ListedOrEscape("+0x20", "store"),
            Some(
                "a block keeps the first alias that reaches it for a register and drops the others",
            ),
        ),
        case(
            "conditional tail jump",
            |a| {
                a.test(edx, edx)?;
                a.jne(WRITES_8)?;
                a.ret()
            },
            Escape,
            Some("only unconditional jumps out of the function are tail jumps"),
        ),
        case(
            "rex jmp rax in the middle of a function",
            |a| {
                let mut out = a.create_label();
                a.test(edx, edx)?;
                a.jz(out)?;
                a.mov(rax, qword_ptr(r8))?;
                a.db(&[0x48])?;
                a.jmp(rax)?;
                a.set_label(&mut out)?;
                a.ret()
            },
            Escape,
            Some("`jmp reg` is a switch unless it is the function's last instruction"),
        ),
        case(
            "mov [rbp+0x18], rcx with RBP as a general register",
            |a| {
                a.mov(qword_ptr(rbp + 0x18), rcx)?;
                a.ret()
            },
            Escape,
            Some("every [rbp+d] store is taken for a stack spill"),
        ),
        case(
            "pointer passed as the fifth (stack) argument",
            |a| {
                a.sub(rsp, 0x38)?;
                a.mov(qword_ptr(rsp + 0x20), rcx)?;
                a.xor(ecx, ecx)?;
                a.call(WRITES_STACK_ARG)?;
                a.add(rsp, 0x38)?;
                a.ret()
            },
            ListedOrEscape("+0x40", "store"),
            Some("documented: stack arguments are not followed, but the report is still complete"),
        ),
        case(
            "switch whose second case is entered by fall-through and by the jump",
            |a| {
                let mut done = a.create_label();
                a.cmp(edx, 1)?;
                a.ja(done)?;
                a.add_instruction(rip(Code::Lea_r64_m, Register::R10, TABLE))?;
                a.movsxd(rax, dword_ptr(r10 + rdx * 4))?;
                a.add(rax, r10)?;
                a.jmp(rax)?;
                // case 0 kills RCX and falls into case 1, which the jump also reaches.
                a.xor(ecx, ecx)?;
                a.mov(eax, dword_ptr(rcx + 0x50))?;
                a.ret()?;
                a.set_label(&mut done)?;
                a.ret()
            },
            ListedOrEscape("+0x50", "load"),
            Some("a switch reaches block leaders only; a case entered by fall-through is not one"),
        ),
    ]
}

/// Readers of the global pointer for `struct-layout --global`.
fn global_readers() -> [Build; 2] {
    [
        // mov rax, [g]; load +0x64
        |a| {
            a.add_instruction(rip(Code::Mov_r64_rm64, Register::RAX, GLOBAL))?;
            a.mov(ecx, dword_ptr(rax + 0x64))?;
            a.ret()
        },
        // cmovne rax, [g]; load +0x60
        |a| {
            a.xor(eax, eax)?;
            a.test(edx, edx)?;
            a.add_instruction(rip(Code::Cmovne_r64_rm64, Register::RAX, GLOBAL))?;
            a.mov(ecx, dword_ptr(rax + 0x60))?;
            a.ret()
        },
    ]
}

const GLOBAL_CMOV_GAP: Option<&str> =
    Some("only `mov r64, [rip+G]` loads the global; other reads of it start no walk");

/// A PE32+ image holding `funcs` in `.text` slots, each with a `.pdata` entry.
fn build_pe(funcs: &[Build]) -> Vec<u8> {
    let mut text = vec![0xccu8; funcs.len() * SLOT as usize];
    let mut pdata = Vec::new();
    for (i, build) in funcs.iter().enumerate() {
        let rva = TEXT_RVA + i as u32 * SLOT;
        let mut a = CodeAssembler::new(64).unwrap();
        build(&mut a).unwrap();
        let code = a.assemble(IMAGE_BASE + rva as u64).unwrap();
        assert!(
            code.len() <= SLOT as usize,
            "function {i} does not fit its slot"
        );
        let at = i * SLOT as usize;
        text[at..at + code.len()].copy_from_slice(&code);
        for x in [rva, rva + code.len() as u32, RDATA_RVA] {
            pdata.extend(x.to_le_bytes());
        }
    }
    assert!(TEXT_RVA as usize + text.len() <= DATA_RVA as usize);
    // UNWIND_INFO: version 1, no prolog, no codes.
    let rdata = vec![1u8, 0, 0, 0];
    let data = vec![0u8; 0x200];

    const FILE_ALIGN: usize = 0x200;
    const HEADERS: usize = 0x400;
    let pad = |mut v: Vec<u8>| {
        v.resize(v.len().div_ceil(FILE_ALIGN) * FILE_ALIGN, 0);
        v
    };
    let sections: [(&[u8; 8], u32, Vec<u8>, u32); 4] = [
        (b".text\0\0\0", TEXT_RVA, pad(text), 0x6000_0020),
        (b".data\0\0\0", DATA_RVA, pad(data), 0xc000_0040),
        (b".rdata\0\0", RDATA_RVA, pad(rdata), 0x4000_0040),
        (b".pdata\0\0", PDATA_RVA, pad(pdata.clone()), 0x4000_0040),
    ];
    let mut img = vec![0u8; 0x80];
    img[..2].copy_from_slice(b"MZ");
    img[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    img.extend(b"PE\0\0");
    let u16le = |img: &mut Vec<u8>, x: u16| img.extend(x.to_le_bytes());
    let u32le = |img: &mut Vec<u8>, x: u32| img.extend(x.to_le_bytes());
    let u64le = |img: &mut Vec<u8>, x: u64| img.extend(x.to_le_bytes());
    // COFF header: AMD64, executable, large address aware.
    u16le(&mut img, 0x8664);
    u16le(&mut img, sections.len() as u16);
    for _ in 0..3 {
        u32le(&mut img, 0);
    }
    u16le(&mut img, 0xf0);
    u16le(&mut img, 0x22);
    // Optional header (PE32+).
    u16le(&mut img, 0x20b);
    img.extend([14, 0]);
    u32le(&mut img, sections[0].2.len() as u32);
    u32le(&mut img, sections[1].2.len() as u32);
    u32le(&mut img, 0);
    u32le(&mut img, TEXT_RVA);
    u32le(&mut img, TEXT_RVA);
    u64le(&mut img, IMAGE_BASE);
    u32le(&mut img, 0x1000);
    u32le(&mut img, FILE_ALIGN as u32);
    for x in [6u16, 0, 0, 0, 6, 0] {
        u16le(&mut img, x);
    }
    u32le(&mut img, 0);
    u32le(&mut img, PDATA_RVA + 0x1000);
    u32le(&mut img, HEADERS as u32);
    u32le(&mut img, 0);
    u16le(&mut img, 3);
    u16le(&mut img, 0x8160);
    for x in [0x10_0000u64, 0x1000, 0x10_0000, 0x1000] {
        u64le(&mut img, x);
    }
    u32le(&mut img, 0);
    u32le(&mut img, 16);
    for dir in 0..16 {
        // Directory 3 is the exception table.
        let (rva, size) = if dir == 3 {
            (PDATA_RVA, pdata.len() as u32)
        } else {
            (0, 0)
        };
        u32le(&mut img, rva);
        u32le(&mut img, size);
    }
    let mut offset = HEADERS as u32;
    for (name, rva, raw, flags) in &sections {
        img.extend(*name);
        u32le(&mut img, (raw.len() as u32).max(0x1000));
        u32le(&mut img, *rva);
        u32le(&mut img, raw.len() as u32);
        u32le(&mut img, offset);
        for _ in 0..3 {
            u32le(&mut img, 0);
        }
        u32le(&mut img, *flags);
        offset += raw.len() as u32;
    }
    img.resize(HEADERS, 0);
    for (_, _, raw, _) in &sections {
        img.extend(raw);
    }
    img
}

fn open(funcs: &[Build], name: &str) -> BinDb {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("occam-bin-escapes")
        .join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let exe = dir.join("fixture.exe");
    std::fs::write(&exe, build_pe(funcs)).unwrap();
    BinDb::open(
        &exe,
        &OpenOptions {
            db: Some(dir.join("db")),
            ..Default::default()
        },
    )
    .expect("the fixture is a loadable PE")
}

/// The ratchet: `problem` is why the report is unsound (if it is), `gap` why that is known.
fn verdict(report: &mut Vec<String>, name: &str, problem: Option<String>, gap: Option<&str>) {
    match (problem, gap) {
        (Some(p), None) => report.push(format!("UNSOUND  {name}: {p}")),
        (None, Some(why)) => report.push(format!(
            "FIXED  {name} is now sound: remove its gap ({why})"
        )),
        _ => {}
    }
}

#[test]
fn a_complete_report_lists_every_access() {
    let all = cases();
    let mut funcs: Vec<Build> = helpers().to_vec();
    funcs.extend(all.iter().map(|c| c.build));
    let db = open(&funcs, "access");
    let mut report = Vec::new();
    for (i, c) in all.iter().enumerate() {
        let rva = TEXT_RVA + (HELPERS + i as u32) * SLOT;
        let r = db
            .struct_access(rva, &StructAccessOptions::default())
            .unwrap();
        let listed = |field: &str, access: &str| {
            r.fields
                .iter()
                .any(|f| f.field == field && f.access.iter().any(|a| a == access))
        };
        let seen: Vec<String> = r
            .fields
            .iter()
            .map(|f| format!("{} {:?}", f.field, f.access))
            .collect();
        let escapes: Vec<&str> = r.escapes.iter().map(|e| e.kind.as_str()).collect();
        let state = format!(
            "complete={}, fields {seen:?}, escapes {escapes:?}",
            r.complete
        );
        let problem = match &c.expect {
            Expect::Listed(f, a) if listed(f, a) && r.complete => None,
            Expect::Listed(f, a) => {
                Some(format!("expected a complete report with {f} {a}; {state}"))
            }
            Expect::ListedOrEscape(f, a) if listed(f, a) || !r.complete => None,
            Expect::ListedOrEscape(f, a) => Some(format!(
                "{f} {a} is missing from a complete report; {state}"
            )),
            Expect::Escape if !r.complete => None,
            Expect::Escape => Some(format!("the pointer leaves the walk unreported; {state}")),
        };
        verdict(&mut report, c.name, problem, c.gap);
    }
    assert!(
        report.is_empty(),
        "{} problems:\n{}",
        report.len(),
        report.join("\n")
    );
}

#[test]
fn a_complete_global_layout_lists_every_reader() {
    let db = open(&global_readers(), "global");
    let l = db
        .struct_layout(&LayoutRoot::Global(DATA_RVA), &LayoutOptions::default())
        .unwrap();
    let loaded = |field: &str| {
        l.fields
            .iter()
            .any(|f| f.field == field && !f.loads.is_empty())
    };
    assert!(
        loaded("+0x64"),
        "the `mov rax, [g]` reader's field is missing: {:?}",
        l.fields.iter().map(|f| &f.field).collect::<Vec<_>>()
    );
    let mut report = Vec::new();
    let problem = (!loaded("+0x60") && l.complete).then(|| {
        "the `cmovne rax, [g]` reader's +0x60 load is missing from a complete layout".to_string()
    });
    verdict(
        &mut report,
        "global read by cmovne",
        problem,
        GLOBAL_CMOV_GAP,
    );
    assert!(report.is_empty(), "{}", report.join("\n"));
}
