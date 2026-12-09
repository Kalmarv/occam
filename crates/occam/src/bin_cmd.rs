//! `occam bin` CLI subcommands (`sym`, `disasm`, `pe`, `scan`).

use std::io::Write;
use std::path::PathBuf;

use anyhow::{Result, bail};
use clap::Subcommand;
use occam_bin::{AobPattern, DisasmOptions, PeBinary, SymbolIndex, disassemble, parse_hex_or_dec_u64, scan_aob};

#[derive(Subcommand)]
pub enum BinCommand {
    /// Resolve one or more RVAs/VAs to `fn+off` + `file:line` (PDB with PE export fallback), or search symbols by `--find`.
    Sym {
        /// Path to PE binary (`.exe`/`.dll`) or standalone `.pdb`.
        binary: PathBuf,
        /// Explicit PDB path (auto-discovers adjacent/CodeView PDB if omitted).
        #[arg(long)]
        pdb: Option<PathBuf>,
        /// Search symbols by substring instead of resolving RVAs.
        #[arg(long)]
        find: Option<String>,
        /// Maximum results for `--find`.
        #[arg(long, default_value_t = 30)]
        limit: usize,
        /// Skip PDB line-table lookup for faster batch symbolization.
        #[arg(long)]
        no_lines: bool,
        /// Emit structured JSON.
        #[arg(long)]
        json: bool,
        /// One or more RVAs or VAs (hex like `0x1234` or decimal).
        addrs: Vec<String>,
    },
    /// `.pdata`-bounded x64/x86 disassembly with symbol, IAT import, and string literal annotations.
    Disasm {
        /// Path to PE binary (`.exe`/`.dll`).
        binary: PathBuf,
        /// Start RVA/VA (hex) OR symbol name substring (resolves first matching symbol).
        target: String,
        /// Explicit PDB path.
        #[arg(long)]
        pdb: Option<PathBuf>,
        /// Override max bytes to disassemble instead of using `.pdata` function bounds.
        #[arg(long)]
        len: Option<usize>,
        /// Maximum instructions to decode.
        #[arg(long, default_value_t = 256)]
        max_insns: usize,
        /// Emit structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect PE headers, sections, CodeView PDB GUID, `.pdata` count, exports, and imports.
    Pe {
        /// Path to PE binary (`.exe`/`.dll`).
        binary: PathBuf,
        /// Include full export list.
        #[arg(long)]
        exports: bool,
        /// Include full import list.
        #[arg(long)]
        imports: bool,
        /// Filter exports/imports by substring.
        #[arg(long)]
        filter: Option<String>,
        /// Emit structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Fast AOB byte-pattern scan (`"48 8B 05 ?? ?? ?? ?? 48 85 C0"`) with section and symbol attribution.
    Scan {
        /// Path to PE binary (`.exe`/`.dll`).
        binary: PathBuf,
        /// Byte pattern with `??` / `?` wildcards.
        pattern: String,
        /// Restrict scan to a single section name (e.g. `.text`).
        #[arg(long)]
        section: Option<String>,
        /// Explicit PDB path for symbol attribution.
        #[arg(long)]
        pdb: Option<PathBuf>,
        /// Maximum matches to report.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Emit structured JSON.
        #[arg(long)]
        json: bool,
    },
}

pub fn run(cmd: BinCommand, out: &mut impl Write) -> Result<()> {
    match cmd {
        BinCommand::Sym {
            binary,
            pdb,
            find,
            limit,
            no_lines,
            json,
            addrs,
        } => {
            let is_pdb_only = binary
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("pdb"));
            let (pe_opt, syms) = if is_pdb_only {
                (None, SymbolIndex::load_pdb_only(&binary)?)
            } else {
                let pe = PeBinary::load(&binary)?;
                let syms = SymbolIndex::load(&pe, pdb.as_deref())?;
                (Some(pe), syms)
            };

            if let Some(query) = find {
                let matches = syms.find_by_name(&query, limit);
                if json {
                    writeln!(out, "{}", serde_json::to_string_pretty(&matches)?)?;
                } else {
                    writeln!(
                        out,
                        "SYMBOLS matching '{}' ({} shown, {} total indexed):",
                        query,
                        matches.len(),
                        syms.symbol_count()
                    )?;
                    for m in matches {
                        writeln!(out, "  0x{:08x}  {:?}  {}", m.rva, m.source, m.name)?;
                    }
                }
                return Ok(());
            }

            if addrs.is_empty() {
                bail!("provide one or more RVAs/VAs or --find <substring>");
            }

            let mut rvas = Vec::with_capacity(addrs.len());
            for a in &addrs {
                let raw = parse_hex_or_dec_u64(a)?;
                let rva = if let Some(ref pe) = pe_opt {
                    pe.normalize_to_rva(raw)?
                } else {
                    raw as u32
                };
                rvas.push(rva);
            }
            let resolved = syms.resolve_rvas_batch(&rvas, !no_lines);
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&resolved)?)?;
            } else {
                for (rva, sym_opt) in resolved {
                    match sym_opt {
                        Some(s) => {
                            let loc = match (&s.file, s.line) {
                                (Some(f), Some(l)) => format!(" ({f}:{l})"),
                                _ => String::new(),
                            };
                            writeln!(out, "0x{rva:08x} -> {}+0x{:x}{loc}", s.name, s.offset)?;
                        }
                        None => writeln!(out, "0x{rva:08x} -> <unknown>")?,
                    }
                }
            }
        }
        BinCommand::Disasm {
            binary,
            target,
            pdb,
            len,
            max_insns,
            json,
        } => {
            let pe = PeBinary::load(&binary)?;
            let syms = SymbolIndex::load(&pe, pdb.as_deref())?;
            let start_rva = match parse_hex_or_dec_u64(&target) {
                Ok(raw) => pe.normalize_to_rva(raw)?,
                Err(_) => {
                    let found = syms.find_by_name(&target, 5);
                    let Some(first) = found.first() else {
                        bail!("target '{target}' is neither a hex RVA/VA nor a matching symbol");
                    };
                    first.rva
                }
            };
            let res = disassemble(
                &pe,
                &syms,
                start_rva,
                &DisasmOptions {
                    max_bytes: len,
                    max_instructions: max_insns,
                },
            )?;
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&res)?)?;
            } else {
                writeln!(
                    out,
                    "DISASM {} | 0x{:08x}..0x{:08x} (pdata={}) | {}",
                    res.path,
                    res.start_rva,
                    res.end_rva,
                    res.bounded_by_pdata,
                    res.symbol.as_deref().unwrap_or("<unknown>")
                )?;
                for ins in &res.instructions {
                    match &ins.annotation {
                        Some(note) => writeln!(
                            out,
                            "  0x{:08x}  {:<26}  {:<36} ; {}",
                            ins.rva, ins.bytes, ins.text, note
                        )?,
                        None => writeln!(out, "  0x{:08x}  {:<26}  {}", ins.rva, ins.bytes, ins.text)?,
                    }
                }
            }
        }
        BinCommand::Pe {
            binary,
            exports,
            imports,
            filter,
            json,
        } => {
            let pe = PeBinary::load(&binary)?;
            let mut sum = pe.summary(exports || imports || filter.is_some());
            if let Some(ref flt) = filter {
                let q = flt.to_ascii_lowercase();
                sum.exports
                    .retain(|e| e.name.to_ascii_lowercase().contains(&q));
                sum.imports.retain(|i| {
                    i.name.to_ascii_lowercase().contains(&q)
                        || i.dll.to_ascii_lowercase().contains(&q)
                });
            }
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&sum)?)?;
            } else {
                writeln!(
                    out,
                    "PE {} | {} | base=0x{:x} size=0x{:x} entry=0x{:x} pdata={} exports={} imports={}",
                    sum.path,
                    sum.machine,
                    sum.image_base,
                    sum.size_of_image,
                    sum.entry_rva,
                    sum.pdata_count,
                    sum.export_count,
                    sum.import_count
                )?;
                if let Some(ref p) = sum.pdb {
                    writeln!(out, "PDB: guid={} age={} path={}", p.guid, p.age, p.path)?;
                }
                writeln!(out, "\nSECTIONS:")?;
                for s in &sum.sections {
                    writeln!(
                        out,
                        "  {:<10} va=0x{:08x} vsz=0x{:08x} raw=0x{:08x} rsz=0x{:08x} {}",
                        s.name, s.virtual_address, s.virtual_size, s.raw_offset, s.raw_size, s.flags
                    )?;
                }
                if exports || filter.is_some() {
                    writeln!(out, "\nEXPORTS ({}):", sum.exports.len())?;
                    for e in sum.exports.iter().take(200) {
                        writeln!(out, "  0x{:08x}  {}", e.rva, e.name)?;
                    }
                }
                if imports || filter.is_some() {
                    writeln!(out, "\nIMPORTS ({}):", sum.imports.len())?;
                    for i in sum.imports.iter().take(200) {
                        writeln!(out, "  0x{:08x}  {}!{}", i.iat_rva, i.dll, i.name)?;
                    }
                }
            }
        }
        BinCommand::Scan {
            binary,
            pattern,
            section,
            pdb,
            limit,
            json,
        } => {
            let pe = PeBinary::load(&binary)?;
            let syms = SymbolIndex::load(&pe, pdb.as_deref()).ok();
            let pat = AobPattern::parse(&pattern)?;
            let hits = scan_aob(&pe, syms.as_ref(), &pat, section.as_deref(), limit);
            if json {
                writeln!(out, "{}", serde_json::to_string_pretty(&hits)?)?;
            } else {
                writeln!(
                    out,
                    "SCAN {} | pattern='{}' | hits={}",
                    pe.path.display(),
                    pat.raw,
                    hits.len()
                )?;
                for h in &hits {
                    let sym = h.symbol.as_deref().unwrap_or("<unknown>");
                    writeln!(
                        out,
                        "  rva=0x{:08x} file=0x{:08x} sec={:<8} {}",
                        h.rva, h.file_offset, h.section, sym
                    )?;
                }
            }
        }
    }
    Ok(())
}
