//! `sym` and `scan` naming on a stripped PE (no PDB, no exports): an address inside a `.pdata`
//! function is `FUN_<va>` at its start and `FUN_<va>+0x<off>` inside, a chained unwind chunk
//! counts as its root function, and an address outside every function stays unknown.
//!
//! The image (headers, `.text`, `.rdata` unwind records, `.pdata`) is built in this file; one
//! variant exports function A, to check that the export does not swallow function B.

use std::path::PathBuf;

use occam_bin::{AobPattern, PeBinary, SymbolIndex, SymbolSource, scan_aob};

const IMAGE_BASE: u64 = 0x1_4000_0000;
const TEXT_RVA: u32 = 0x1000;
const RDATA_RVA: u32 = 0x2000;
const PDATA_RVA: u32 = 0x3000;

/// Function A: `[0x1000, 0x1020)`.
const FN_A: u32 = 0x1000;
/// Function B: `[0x1040, 0x1060)`, plus the chained chunk `[0x1080, 0x1090)`.
const FN_B: u32 = 0x1040;
const CHUNK: u32 = 0x1080;
/// `[0x1060, 0x1080)` belongs to no function.
const GAP: u32 = 0x1060;

const MARK_A: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];
const MARK_B: [u8; 4] = [0x13, 0x37, 0xc0, 0xde];
const MARK_GAP: [u8; 4] = [0xfe, 0xed, 0xfa, 0xce];
const MARK_CHUNK: [u8; 4] = [0xba, 0xdc, 0x0f, 0xfe];

/// Export directory in `.rdata`, naming function A `named_a`.
const EXPORTS: u32 = RDATA_RVA + 0x40;

fn pe() -> PeBinary {
    image(false)
}

fn image(export_a: bool) -> PeBinary {
    let mut text = vec![0xccu8; 0x200];
    let at = |rva: u32| (rva - TEXT_RVA) as usize;
    text[at(FN_A)..at(FN_A) + 4].copy_from_slice(&MARK_A);
    text[at(FN_B + 0x13)..at(FN_B + 0x13) + 4].copy_from_slice(&MARK_B);
    text[at(GAP + 4)..at(GAP + 4) + 4].copy_from_slice(&MARK_GAP);
    text[at(CHUNK + 4)..at(CHUNK + 4) + 4].copy_from_slice(&MARK_CHUNK);

    // UNWIND_INFO at +0: version 1, no codes. At +0x10: UNW_FLAG_CHAININFO, then B's entry.
    let mut rdata = vec![0u8; 0x100];
    rdata[0] = 1;
    rdata[0x10] = 1 | (0x4 << 3);
    for (i, x) in [FN_B, FN_B + 0x20, RDATA_RVA].iter().enumerate() {
        rdata[0x14 + i * 4..0x18 + i * 4].copy_from_slice(&x.to_le_bytes());
    }
    if export_a {
        // IMAGE_EXPORT_DIRECTORY, then the function, name and ordinal arrays and the names.
        let fields = [
            0,
            0,
            0,
            EXPORTS + 0x50,
            1,
            1,
            1,
            EXPORTS + 0x30,
            EXPORTS + 0x34,
            EXPORTS + 0x38,
        ];
        let mut dir = Vec::new();
        for x in fields {
            dir.extend(x.to_le_bytes());
        }
        dir.resize(0x30, 0);
        dir.extend(FN_A.to_le_bytes());
        dir.extend((EXPORTS + 0x40).to_le_bytes());
        dir.extend(0u16.to_le_bytes());
        dir.resize(0x40, 0);
        dir.extend(b"named_a\0");
        dir.resize(0x50, 0);
        dir.extend(b"stripped.exe\0");
        let at = (EXPORTS - RDATA_RVA) as usize;
        rdata[at..at + dir.len()].copy_from_slice(&dir);
    }
    let mut pdata = Vec::new();
    for x in [
        FN_A,
        FN_A + 0x20,
        RDATA_RVA,
        FN_B,
        FN_B + 0x20,
        RDATA_RVA,
        CHUNK,
        CHUNK + 0x10,
        RDATA_RVA + 0x10,
    ] {
        pdata.extend(x.to_le_bytes());
    }
    let exports = export_a.then_some((EXPORTS, 0x60));
    let data = build_image(&text, &rdata, &pdata, exports);
    PeBinary::parse(PathBuf::from("stripped.exe"), data).expect("the fixture is a loadable PE")
}

/// A PE32+ image with `.text`, `.rdata` and `.pdata` (directory 3), and `exports`
/// (directory 0) when given.
fn build_image(text: &[u8], rdata: &[u8], pdata: &[u8], exports: Option<(u32, u32)>) -> Vec<u8> {
    const FILE_ALIGN: usize = 0x200;
    const HEADERS: usize = 0x400;
    let pad = |s: &[u8]| {
        let mut v = s.to_vec();
        v.resize(v.len().div_ceil(FILE_ALIGN) * FILE_ALIGN, 0);
        v
    };
    let sections: [(&[u8; 8], u32, Vec<u8>, u32); 3] = [
        (b".text\0\0\0", TEXT_RVA, pad(text), 0x6000_0020),
        (b".rdata\0\0", RDATA_RVA, pad(rdata), 0x4000_0040),
        (b".pdata\0\0", PDATA_RVA, pad(pdata), 0x4000_0040),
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
    u32le(&mut img, 0);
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
        let (rva, size) = match dir {
            0 => exports.unwrap_or_default(),
            3 => (PDATA_RVA, pdata.len() as u32),
            _ => (0, 0),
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

fn syms(pe: &PeBinary) -> SymbolIndex {
    let syms = SymbolIndex::load(pe, None).unwrap();
    assert!(syms.pdb_path.is_none() && syms.symbol_count() == 0);
    syms
}

#[test]
fn function_start_is_fun_va() {
    let pe = pe();
    let r = syms(&pe).resolve_rva(FN_A, true).unwrap();
    assert_eq!(r.symbol, "FUN_140001000");
    assert_eq!(r.name, "FUN_140001000");
    assert_eq!(
        (r.symbol_rva, r.offset, r.function_rva),
        (FN_A, 0, Some(FN_A))
    );
    assert_eq!(r.source, SymbolSource::Pdata);
}

#[test]
fn interior_address_is_fun_va_plus_offset() {
    let pe = pe();
    let syms = syms(&pe);
    let r = syms.resolve_rva(FN_B + 0x13, false).unwrap();
    assert_eq!(r.symbol, "FUN_140001040+0x13");
    assert_eq!(
        (r.symbol_rva, r.offset, r.function_rva),
        (FN_B, 0x13, Some(FN_B))
    );

    let json = serde_json::to_value(&r).unwrap();
    assert_eq!(json["symbol"], "FUN_140001040+0x13");
    assert_eq!(json["symbol_rva"], FN_B);
    assert_eq!(json["offset"], 0x13);
    assert_eq!(json["function_rva"], FN_B);
    assert_eq!(json["source"], "pdata");

    // The last byte of a function is still inside it.
    let last = syms.resolve_rva(FN_A + 0x1f, false).unwrap();
    assert_eq!(last.symbol, "FUN_140001000+0x1f");
}

#[test]
fn chained_chunk_counts_as_its_root_function() {
    let pe = pe();
    let r = syms(&pe).resolve_rva(CHUNK + 4, false).unwrap();
    assert_eq!(r.symbol, "FUN_140001040+0x44");
    assert_eq!(r.function_rva, Some(FN_B));
}

#[test]
fn outside_every_function_is_unknown() {
    let pe = pe();
    let syms = syms(&pe);
    for rva in [FN_A + 0x20, GAP + 4, CHUNK + 0x10, RDATA_RVA, 0x10] {
        assert!(syms.resolve_rva(rva, false).is_none(), "0x{rva:x}");
    }
    let batch = syms.resolve_rvas_batch(&[FN_A, GAP], false);
    assert!(batch[0].1.is_some() && batch[1].1.is_none());
}

#[test]
fn scan_names_the_containing_function() {
    let pe = pe();
    let syms = syms(&pe);
    let hit = |mark: [u8; 4]| {
        let pat: String = mark.iter().map(|b| format!("{b:02X} ")).collect();
        let (hits, total) = scan_aob(&pe, Some(&syms), &AobPattern::parse(&pat).unwrap(), None, 4);
        assert_eq!((hits.len(), total), (1, 1), "{pat}");
        hits.into_iter().next().unwrap()
    };

    let a = hit(MARK_A);
    assert_eq!(a.symbol.as_deref(), Some("FUN_140001000"));
    assert_eq!((a.function_rva, a.offset), (Some(FN_A), Some(0)));

    let b = hit(MARK_B);
    assert_eq!((b.rva, b.section.as_str()), (FN_B + 0x13, ".text"));
    assert_eq!(b.symbol.as_deref(), Some("FUN_140001040+0x13"));
    assert_eq!(
        (b.function_rva, b.symbol_rva, b.offset),
        (Some(FN_B), Some(FN_B), Some(0x13))
    );
    let json = serde_json::to_value(&b).unwrap();
    assert_eq!(json["symbol"], "FUN_140001040+0x13");
    assert_eq!(json["function_rva"], FN_B);
    assert_eq!(json["offset"], 0x13);

    let chunk = hit(MARK_CHUNK);
    assert_eq!(chunk.symbol.as_deref(), Some("FUN_140001040+0x44"));

    let gap = hit(MARK_GAP);
    assert_eq!(gap.symbol, None);
    assert_eq!(gap.function_rva, None);
    assert!(serde_json::to_value(&gap).unwrap().get("symbol").is_none());
}

#[test]
fn an_export_names_only_its_own_function() {
    let pe = image(true);
    let syms = SymbolIndex::load(&pe, None).unwrap();
    assert_eq!(syms.symbol_count(), 1, "the export is read");

    let a = syms.resolve_rva(FN_A + 4, false).unwrap();
    assert_eq!(a.symbol, "named_a+0x4");
    assert_eq!(
        (a.source, a.function_rva),
        (SymbolSource::PeExport, Some(FN_A))
    );

    // Function B starts after the export and has no name of its own.
    let b = syms.resolve_rva(FN_B + 0x13, false).unwrap();
    assert_eq!(b.symbol, "FUN_140001040+0x13");
    assert_eq!(b.source, SymbolSource::Pdata);
}
