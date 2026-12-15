//! Native `decompile.exe` stdio protocol client (`DecompileProcess.java` / `ghidra_process.cc`).
//!
//! The client registers one x86-64 Windows program, keeps the process warm, and answers the
//! decompiler's callback queries (`getPcode`, `getBytes`, `getMappedSymbols`, ...) from a
//! [`Program`] plus the pure-Rust SLEIGH [`Lifter`].

use std::collections::HashSet;
use std::io::{BufReader, BufWriter, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use anyhow::{Context, Result, bail};

use crate::ghidra::GhidraInstall;
use crate::ids::*;
use crate::markup::render_c;
use crate::packed::{self, Elem, Encoder, SPECIAL_STACK};
use crate::program::{FuncInfo, Mapped, Program};
use crate::sla::{Sla, SpaceKind};
use crate::sleigh::Lifter;
use crate::types::{CType, ParamStorage, coretypes_xml, win64_param_storage};

const PROCESSOR: &str = "x86";
const SLA: &str = "x86-64.sla";
const PSPEC: &str = "x86-64.pspec";
const CSPEC: &str = "x86-64-win.cspec";

/// Output of one `decompileAt`.
#[derive(Clone, Debug, serde::Serialize)]
pub struct Decompiled {
    pub entry: u64,
    pub name: String,
    pub c: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Inferences used to supplement the native decompiler.
    pub evidence: Vec<String>,
    pub ms: f64,
}

pub struct Decompiler {
    child: Child,
    input: BufWriter<ChildStdin>,
    output: BufReader<ChildStdout>,
    archid: String,
    lifter: Lifter,
    ram: u32,
    register: u32,
    unique: u32,
    /// Entry of the function currently being decompiled.
    current: u64,
    /// Lock the output of the function being decompiled to its callers' return width.
    lock_return: bool,
    /// Give the function being decompiled its switch tables from the index.
    jump_overrides: bool,
    evidence: Vec<String>,
    warnings: Vec<String>,
}

fn context_defaults(pspec: &str) -> Vec<(String, u32)> {
    // `<context_set space="ram"> <set name="addrsize" val="2"/> ...` (tracked_set is separate).
    let mut out = Vec::new();
    let Some(start) = pspec.find("<context_set") else {
        return out;
    };
    let end = pspec[start..]
        .find("</context_set>")
        .map(|e| start + e)
        .unwrap_or(pspec.len());
    for chunk in pspec[start..end].split("<set ").skip(1) {
        let attr = |k: &str| {
            let pat = format!("{k}=\"");
            chunk.find(&pat).and_then(|i| {
                let rest = &chunk[i + pat.len()..];
                rest.find('"').map(|j| rest[..j].to_string())
            })
        };
        if let (Some(n), Some(v)) = (attr("name"), attr("val"))
            && let Ok(v) = v.parse::<u32>()
        {
            out.push((n, v));
        }
    }
    out
}

fn tspec_xml(sla: &Sla) -> String {
    let mut s = format!(
        "<sleigh bigendian=\"{}\" uniqbase=\"0x{:x}\">\n<spaces defaultspace=\"{}\">\n",
        sla.big_endian, sla.uniqbase, sla.spaces[sla.default_space as usize].name
    );
    for sp in sla.spaces.iter().skip(1) {
        match sp.kind {
            SpaceKind::Unique => s.push_str(&format!(
                "<space_unique name=\"unique\" index=\"{}\" size=\"{}\" bigendian=\"{}\" delay=\"0\" physical=\"true\"/>\n",
                sp.index, sp.size, sp.big_endian
            )),
            SpaceKind::Other => s.push_str(&format!(
                "<space_other name=\"OTHER\" index=\"{}\" size=\"{}\" bigendian=\"{}\" delay=\"0\" physical=\"true\"/>\n",
                sp.index, sp.size, sp.big_endian
            )),
            _ => s.push_str(&format!(
                "<space name=\"{}\" index=\"{}\" size=\"{}\" bigendian=\"{}\" delay=\"{}\" physical=\"{}\" wordsize=\"{}\"/>\n",
                sp.name, sp.index, sp.size, sp.big_endian, sp.delay, sp.physical, sp.wordsize
            )),
        }
    }
    s.push_str("</spaces>\n</sleigh>\n");
    s
}

/// The x86-64 SLEIGH lifter from a Ghidra install's `.sla` and `.pspec` (no JVM).
pub fn x86_64_lifter(ghidra: &GhidraInstall) -> Result<Lifter> {
    let langs = ghidra.languages_dir(PROCESSOR);
    let sla = Sla::load(&langs.join(SLA))?;
    let pspec = std::fs::read_to_string(langs.join(PSPEC))
        .with_context(|| format!("read {}", langs.join(PSPEC).display()))?;
    Ok(Lifter::new(sla, &context_defaults(&pspec)))
}

impl Decompiler {
    /// Start `decompile.exe` and register an x86-64 Windows program.
    pub fn start(ghidra: &GhidraInstall) -> Result<Self> {
        let langs = ghidra.languages_dir(PROCESSOR);
        let pspec = std::fs::read_to_string(langs.join(PSPEC))
            .with_context(|| format!("read {}", langs.join(PSPEC).display()))?;
        let cspec = std::fs::read_to_string(langs.join(CSPEC))
            .with_context(|| format!("read {}", langs.join(CSPEC).display()))?;
        let lifter = x86_64_lifter(ghidra)?;
        let tspec = tspec_xml(&lifter.sla);
        let ram = lifter.sla.default_space;
        let register = lifter
            .sla
            .space_by_name("register")
            .map(|s| s.index)
            .ok_or_else(|| anyhow::anyhow!("x86-64.sla has no register space"))?;
        let unique = lifter.sla.unique_space();

        let mut child = Command::new(&ghidra.decompiler)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("spawn {}", ghidra.decompiler.display()))?;
        let input = BufWriter::with_capacity(1 << 16, child.stdin.take().unwrap());
        let output = BufReader::with_capacity(1 << 16, child.stdout.take().unwrap());
        let mut d = Self {
            child,
            input,
            output,
            archid: String::new(),
            lifter,
            ram,
            register,
            unique,
            current: 0,
            lock_return: false,
            jump_overrides: false,
            evidence: Vec::new(),
            warnings: Vec::new(),
        };
        let none = NoProgram;
        let resp = d.command(
            "registerProgram",
            &[
                pspec.as_bytes(),
                cspec.as_bytes(),
                tspec.as_bytes(),
                coretypes_xml().as_bytes(),
            ],
            false,
            &none,
        )?;
        if let Some(err) = resp.error {
            bail!("decompiler rejected program registration: {err}");
        }
        d.archid = String::from_utf8_lossy(&resp.body).trim().to_string();

        let mut opts = Encoder::new();
        opts.open(ELEM_OPTIONSLIST);
        for (el, val) in [
            (ELEM_READONLY, "on"),
            (ELEM_NULLPRINTING, "on"),
            (ELEM_CONVENTIONPRINTING, "off"),
            (ELEM_MAXLINEWIDTH, "120"),
            (ELEM_INTEGERFORMAT, "best"),
            (ELEM_ANALYZEFORLOOPS, "on"),
        ] {
            opts.open(el).str(ATTRIB_CONTENT, val).close(el);
        }
        opts.close(ELEM_OPTIONSLIST);
        let resp = d.command("setOptions", &[&opts.buf], true, &none)?;
        if resp.body != b"t" {
            bail!(
                "decompiler did not accept options: {}",
                resp.error
                    .unwrap_or_else(|| String::from_utf8_lossy(&resp.body).into_owned())
            );
        }
        let resp = d.command("setAction", &[b"", b"notree"], true, &none)?;
        if resp.body != b"t" {
            bail!("decompiler rejected setAction notree");
        }
        Ok(d)
    }

    pub fn lifter(&self) -> &Lifter {
        &self.lifter
    }

    /// Decompile the function at `entry`. A `void` result whose callers read `rax` after the
    /// call (a value passed through from a callee, which the decompiler does not count as a
    /// return) is decompiled again with that return width locked.
    pub fn decompile(&mut self, program: &dyn Program, entry: u64) -> Result<Decompiled> {
        let t0 = std::time::Instant::now();
        let mut d = self.decompile_once(program, entry)?;
        let void =
            d.c.lines()
                .map(str::trim_start)
                .find(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with("/*"))
                .is_some_and(|l| l.starts_with("void "));
        let retry_return = void
            && program
                .function_at(entry)
                .is_some_and(|f| f.returns.is_some());
        let tables = if d.c.contains("Could not recover jumptable")
            || d.c.contains("UNRECOVERED_JUMPTABLE")
        {
            program.jump_tables(entry)
        } else {
            Vec::new()
        };
        if retry_return || !tables.is_empty() {
            self.lock_return = retry_return;
            self.jump_overrides = !tables.is_empty();
            let again = self.decompile_once(program, entry);
            self.lock_return = false;
            self.jump_overrides = false;
            match again {
                Ok(mut r) if r.error.is_none() && !r.c.trim().is_empty() => {
                    for warning in d.warnings {
                        if !r.warnings.contains(&warning) {
                            r.warnings.push(warning);
                        }
                    }
                    d = r;
                }
                Ok(r) => {
                    d.warnings.extend(r.warnings);
                    d.warnings.push(format!(
                        "decompiler retry failed: {}",
                        r.error.unwrap_or_else(|| "empty response".into())
                    ));
                }
                Err(e) => d.warnings.push(format!("decompiler retry failed: {e:#}")),
            }
            for (jmp, targets) in tables {
                let bound = if program.switch_targets(jmp).is_some() {
                    "bounded"
                } else {
                    "estimated length, cases may be incomplete"
                };
                d.warnings.push(format!("native switch recovery failed at 0x{jmp:x}, retried with indexed targets ({bound})"));
                let entries = targets
                    .iter()
                    .map(|t| format!("0x{t:x}"))
                    .collect::<Vec<_>>();
                d.evidence.push(format!(
                    "switch 0x{jmp:x} indexed destinations [{}]",
                    entries.join(", ")
                ));
            }
        }
        let removed = d.c.matches("Removing unreachable block").count();
        if removed > 0 {
            d.warnings.push(format!("Ghidra removed {removed} block(s). Check the listed addresses against disassembly before relying on this output."));
        }
        d.ms = t0.elapsed().as_secs_f64() * 1000.0;
        Ok(d)
    }

    fn decompile_once(&mut self, program: &dyn Program, entry: u64) -> Result<Decompiled> {
        let t0 = std::time::Instant::now();
        self.current = entry;
        self.warnings.clear();
        self.evidence.clear();
        let name = program
            .function_at(entry)
            .map(|f| f.name)
            .unwrap_or_else(|| format!("FUN_{entry:08x}"));
        let mut addr = Encoder::new();
        addr.open(ELEM_ADDR)
            .space(ATTRIB_SPACE, self.ram as u64)
            .uint(ATTRIB_OFFSET, entry)
            .close(ELEM_ADDR);
        let resp = self.command("decompileAt", &[&addr.buf], true, program)?;
        // Flush per-function caches so later annotation changes are seen by the next call.
        let _ = self.command("flushNative", &[], true, program);
        let mut c = String::new();
        if !resp.body.is_empty() {
            let doc = packed::decode(&resp.body)?;
            if let Some(d) = doc.first() {
                c = render_c(d, &|va| program.string_preview(va));
            }
        }
        Ok(Decompiled {
            entry,
            name,
            c,
            error: resp.error.filter(|e| !e.is_empty()),
            warnings: std::mem::take(&mut self.warnings),
            evidence: std::mem::take(&mut self.evidence),
            ms: t0.elapsed().as_secs_f64() * 1000.0,
        })
    }

    // ---- framing ----

    fn burst(&mut self, code: u8) -> Result<()> {
        self.input.write_all(&[0, 0, 1, code])?;
        Ok(())
    }

    fn string(&mut self, bytes: &[u8]) -> Result<()> {
        self.burst(14)?;
        self.input.write_all(bytes)?;
        self.burst(15)
    }

    fn byte(&mut self) -> Result<Option<u8>> {
        let mut b = [0u8; 1];
        match self.output.read(&mut b)? {
            0 => Ok(None),
            _ => Ok(Some(b[0])),
        }
    }

    /// `readToBurst`: skip to the next `00 00 01 xx` marker and return `xx`.
    fn read_to_burst(&mut self) -> Result<u8> {
        loop {
            let mut cur;
            loop {
                cur = self.byte()?;
                match cur {
                    Some(b) if b > 0 => continue,
                    _ => break,
                }
            }
            if cur.is_none() {
                break;
            }
            loop {
                cur = self.byte()?;
                if cur != Some(0) {
                    break;
                }
            }
            match cur {
                Some(1) => match self.byte()? {
                    Some(t) => return Ok(t),
                    None => break,
                },
                None => break,
                _ => {}
            }
        }
        bail!("decompiler process died")
    }

    /// Read raw bytes up to the next burst marker; returns (bytes, marker type).
    fn read_to_buffer(&mut self) -> Result<(Vec<u8>, u8)> {
        let mut out = Vec::new();
        loop {
            let b = self
                .byte()?
                .ok_or_else(|| anyhow::anyhow!("decompiler process died"))?;
            if b != 0 {
                out.push(b);
                continue;
            }
            let mut cur;
            loop {
                cur = self.byte()?;
                if cur != Some(0) {
                    break;
                }
            }
            match cur {
                Some(1) => match self.byte()? {
                    Some(t) if t > 0 => return Ok((out, t)),
                    _ => bail!("decompiler process died"),
                },
                None => bail!("decompiler process died"),
                Some(other) => out.push(other),
            }
        }
    }

    fn read_query_param(&mut self) -> Result<Vec<u8>> {
        let t = self.read_to_burst()?;
        if t != 14 {
            bail!("decompiler alignment error (expected query string, got {t})");
        }
        let (buf, t) = self.read_to_buffer()?;
        if t != 15 {
            bail!("decompiler alignment error (expected string end, got {t})");
        }
        Ok(buf)
    }

    fn command(
        &mut self,
        cmd: &str,
        params: &[&[u8]],
        with_arch: bool,
        program: &dyn Program,
    ) -> Result<Response> {
        self.burst(2)?;
        self.string(cmd.as_bytes())?;
        if with_arch {
            let id = self.archid.clone();
            self.string(id.as_bytes())?;
        }
        for p in params {
            self.string(p)?;
        }
        self.burst(3)?;
        self.input.flush()?;
        self.read_response(program)
    }

    fn read_response(&mut self, program: &dyn Program) -> Result<Response> {
        let mut t;
        loop {
            t = self.read_to_burst()?;
            if t & 1 == 0 {
                break;
            }
        }
        if t == 10 {
            let (kind, msg) = self.read_exception()?;
            bail!("decompiler exception ({kind}): {msg}");
        }
        if t != 6 {
            bail!("decompiler alignment error (expected response start, got {t})");
        }
        let mut resp = Response::default();
        // 0 = no open stream, 1 = main result, 2 = error message (Java `currentResponse`).
        let mut target = 0u8;
        let mut err = Vec::new();
        t = self.read_to_burst()?;
        while t != 7 {
            match t {
                4 => {
                    let q = self.read_query_param()?;
                    let reply = match packed::decode(&q) {
                        Ok(els) if !els.is_empty() => {
                            let r = self.answer(&els[0], program);
                            if std::env::var_os("OCCAM_DECOMP_TRACE").is_some() {
                                eprintln!(
                                    "query {:?} -> {:?}",
                                    els[0],
                                    r.as_ref().map(|b| b.len())
                                );
                            }
                            r
                        }
                        Ok(_) => Err(anyhow::anyhow!("empty query")),
                        Err(e) => Err(e),
                    };
                    match reply {
                        Ok(bytes) => self.input.write_all(&bytes)?,
                        Err(e) => {
                            self.burst(10)?;
                            self.string(b"java.lang.Exception")?;
                            self.string(format!("{e:#}").as_bytes())?;
                            self.burst(11)?;
                        }
                    }
                    self.input.flush()?;
                    let end = self.read_to_burst()?;
                    if end != 5 {
                        bail!("decompiler alignment error (expected query end, got {end})");
                    }
                }
                10 => {
                    let (kind, msg) = self.read_exception()?;
                    bail!("decompiler exception ({kind}): {msg}");
                }
                14 => {
                    if target != 0 {
                        bail!("nested decompiler output");
                    }
                    target = 1;
                }
                15 => target = 0,
                16 => {
                    if target == 1 {
                        resp.body.clear();
                    }
                    err.clear();
                    target = 2;
                }
                17 => {
                    target = 0;
                    if !err.is_empty() {
                        resp.error = Some(String::from_utf8_lossy(&err).into_owned());
                    }
                }
                18 => {
                    let (buf, end) = self.read_to_buffer()?;
                    if end != 19 {
                        bail!("decompiler alignment error (expected warning end, got {end})");
                    }
                    self.warnings
                        .push(String::from_utf8_lossy(&buf).into_owned());
                }
                other => bail!("decompiler alignment error (unexpected marker {other})"),
            }
            if target == 0 {
                t = self.read_to_burst()?;
            } else {
                let (buf, next) = self.read_to_buffer()?;
                if target == 1 {
                    resp.body.extend_from_slice(&buf);
                } else {
                    err.extend_from_slice(&buf);
                }
                t = next;
            }
        }
        Ok(resp)
    }

    fn read_exception(&mut self) -> Result<(String, String)> {
        let kind = String::from_utf8_lossy(&self.read_query_param()?).into_owned();
        let msg = String::from_utf8_lossy(&self.read_query_param()?).into_owned();
        let _ = self.read_to_burst();
        Ok((kind, msg))
    }

    // ---- callbacks ----

    fn reply_packed(e: Encoder) -> Vec<u8> {
        let mut out = vec![0, 0, 1, 8];
        if !e.buf.is_empty() {
            out.extend_from_slice(&[0, 0, 1, 14]);
            out.extend_from_slice(&e.buf);
            out.extend_from_slice(&[0, 0, 1, 15]);
        }
        out.extend_from_slice(&[0, 0, 1, 9]);
        out
    }

    fn reply_string(s: &str) -> Vec<u8> {
        let mut out = vec![0, 0, 1, 8, 0, 0, 1, 14];
        out.extend(s.bytes().filter(|&b| b != 0));
        out.extend_from_slice(&[0, 0, 1, 15, 0, 0, 1, 9]);
        out
    }

    fn addr_of(el: &Elem) -> Option<u64> {
        el.child(ELEM_ADDR)
            .and_then(|a| a.uint(ATTRIB_OFFSET))
            .or_else(|| el.uint(ATTRIB_OFFSET))
    }

    fn answer(&mut self, q: &Elem, program: &dyn Program) -> Result<Vec<u8>> {
        match q.id {
            ELEM_COMMAND_GETBYTES => {
                let a = q.child(ELEM_ADDR).unwrap_or(q);
                let va = a.req_uint(ATTRIB_OFFSET)?;
                let size = a.req_int(ATTRIB_SIZE)? as usize;
                let space = a.space(ATTRIB_SPACE).unwrap_or(self.ram as u64);
                let mut buf = vec![0u8; size];
                let n = if space == self.ram as u64 {
                    program.read(va, &mut buf)
                } else {
                    0
                };
                let mut out = vec![0, 0, 1, 8];
                if n == size && size > 0 {
                    out.extend_from_slice(&[0, 0, 1, 12]);
                    for b in buf {
                        out.push((b >> 4) + b'A');
                        out.push((b & 0xf) + b'A');
                    }
                    out.extend_from_slice(&[0, 0, 1, 13]);
                }
                out.extend_from_slice(&[0, 0, 1, 9]);
                Ok(out)
            }
            ELEM_COMMAND_GETPCODE => {
                let va =
                    Self::addr_of(q).ok_or_else(|| anyhow::anyhow!("getPcode without address"))?;
                let mut buf = [0u8; 16];
                let n = program.read(va, &mut buf);
                if n == 0 {
                    return Ok(Self::reply_packed(Encoder::new()));
                }
                let lifted = match self.lifter.lift(va, &buf[..n]) {
                    Ok(l) => l,
                    Err(e) => {
                        self.warnings.push(format!("0x{va:x}: {e:#}"));
                        return Ok(Self::reply_packed(Encoder::new()));
                    }
                };
                let mut e = Encoder::new();
                e.open(ELEM_INST).sint(ATTRIB_OFFSET, lifted.length as i64);
                e.open(ELEM_ADDR)
                    .space(ATTRIB_SPACE, self.ram as u64)
                    .uint(ATTRIB_OFFSET, va)
                    .close(ELEM_ADDR);
                for op in &lifted.ops {
                    e.open(ELEM_OP)
                        .sint(ATTRIB_CODE, op.opc as i64)
                        .sint(ATTRIB_SIZE, op.ins.len() as i64);
                    match &op.out {
                        None => {
                            e.open(ELEM_VOID).close(ELEM_VOID);
                        }
                        Some(v) => {
                            e.open(ELEM_ADDR)
                                .space(ATTRIB_SPACE, v.space as u64)
                                .uint(ATTRIB_OFFSET, v.offset)
                                .sint(ATTRIB_SIZE, v.size as i64)
                                .close(ELEM_ADDR);
                        }
                    }
                    for (i, v) in op.ins.iter().enumerate() {
                        if i == 0 && (op.opc == 2 || op.opc == 3) {
                            e.open(ELEM_SPACEID)
                                .space(ATTRIB_NAME, v.offset)
                                .close(ELEM_SPACEID);
                        } else {
                            e.open(ELEM_ADDR)
                                .space(ATTRIB_SPACE, v.space as u64)
                                .uint(ATTRIB_OFFSET, v.offset)
                                .sint(ATTRIB_SIZE, v.size as i64)
                                .close(ELEM_ADDR);
                        }
                    }
                    e.close(ELEM_OP);
                }
                e.close(ELEM_INST);
                Ok(Self::reply_packed(e))
            }
            ELEM_COMMAND_GETMAPPEDSYMBOLS => {
                let va = Self::addr_of(q)
                    .ok_or_else(|| anyhow::anyhow!("getMappedSymbols without address"))?;
                let space = q.child(ELEM_ADDR).and_then(|a| a.space(ATTRIB_SPACE));
                if let Some(s) = space.filter(|&s| s != self.ram as u64) {
                    // Registers and other spaces are never global symbols: a one-byte hole (like Ghidra).
                    let mut e = Encoder::new();
                    e.open(ELEM_HOLE)
                        .space(ATTRIB_SPACE, s)
                        .uint(ATTRIB_FIRST, va)
                        .uint(ATTRIB_LAST, va)
                        .close(ELEM_HOLE);
                    return Ok(Self::reply_packed(e));
                }
                let mut mapped = program.mapped(va);
                // `decompileAt` needs a function starting at its address; where the index has
                // none (code it never reached), decompile from there anyway.
                if va == self.current && !matches!(&mapped, Mapped::Function(f) if f.entry == va) {
                    let name = match &mapped {
                        Mapped::Data(d) => d.name.clone(),
                        _ => format!("FUN_{va:08x}"),
                    };
                    mapped = Mapped::Function(FuncInfo {
                        entry: va,
                        size: 1,
                        name,
                        prototype: None,
                        noreturn: false,
                        returns: None,
                        args: None,
                        stack_probe: false,
                    });
                }
                if let Mapped::Function(f) = &mapped {
                    if f.stack_probe {
                        self.evidence.push(format!(
                            "{} treated as a stack probe preserving RAX and argument registers",
                            f.name
                        ));
                    } else if f.entry != self.current
                        && let Some(n) = f.args
                    {
                        let widths = &n.widths[..n.count as usize];
                        let extra = if n.open {
                            ", additional arguments possible"
                        } else {
                            ""
                        };
                        self.evidence.push(format!(
                            "{} inferred register widths in bytes {widths:?}{extra}",
                            f.name
                        ));
                    }
                }
                let e = self.encode_mapped(&mapped, va, program);
                Ok(Self::reply_packed(e))
            }
            ELEM_COMMAND_GETEXTERNALREF => {
                let va = Self::addr_of(q)
                    .ok_or_else(|| anyhow::anyhow!("getExternalRef without address"))?;
                let mut e = Encoder::new();
                if let Mapped::Import {
                    name,
                    noreturn,
                    returns,
                    ..
                } = program.mapped(va)
                {
                    // A full <function> (like Ghidra's own reply): a <functionshell> decodes
                    // without a display name, so the call would print as `func_0x<slot>`.
                    e.open(ELEM_DOC).uint(ATTRIB_ID, 0);
                    e.open(ELEM_MAPSYM);
                    let f = FuncInfo {
                        entry: va,
                        size: 1,
                        name,
                        prototype: None,
                        noreturn,
                        returns,
                        args: None,
                        stack_probe: false,
                    };
                    self.encode_function(&mut e, &f, program);
                    self.encode_entry(&mut e, va, 1);
                    e.close(ELEM_MAPSYM);
                    e.close(ELEM_DOC);
                }
                Ok(Self::reply_packed(e))
            }
            ELEM_COMMAND_GETCOMMENTS => {
                let va = Self::addr_of(q).unwrap_or(self.current);
                let mut e = Encoder::new();
                e.open(ELEM_COMMENTDB);
                for (at, text, header) in program.comments(va) {
                    e.open(ELEM_COMMENT)
                        .str(ATTRIB_TYPE, if header { "header" } else { "user2" });
                    for a in [va, at] {
                        e.open(ELEM_ADDR)
                            .space(ATTRIB_SPACE, self.ram as u64)
                            .uint(ATTRIB_OFFSET, a)
                            .close(ELEM_ADDR);
                    }
                    e.open(ELEM_TEXT)
                        .str(ATTRIB_CONTENT, &text)
                        .close(ELEM_TEXT);
                    e.close(ELEM_COMMENT);
                }
                e.close(ELEM_COMMENTDB);
                Ok(Self::reply_packed(e))
            }
            ELEM_COMMAND_GETREGISTER => {
                let name = q.string(ATTRIB_NAME).unwrap_or("");
                let Some(&(space, offset, size)) = self.lifter.sla.registers.get(name) else {
                    bail!("No Register Defined: {name}");
                };
                let mut e = Encoder::new();
                e.open(ELEM_ADDR)
                    .space(ATTRIB_SPACE, space as u64)
                    .uint(ATTRIB_OFFSET, offset)
                    .sint(ATTRIB_SIZE, size as i64)
                    .close(ELEM_ADDR);
                Ok(Self::reply_packed(e))
            }
            ELEM_COMMAND_GETREGISTERNAME => {
                let a = q.child(ELEM_ADDR).unwrap_or(q);
                let space = a.space(ATTRIB_SPACE).unwrap_or(0) as u32;
                let off = a.uint(ATTRIB_OFFSET).unwrap_or(0);
                let size = a.int(ATTRIB_SIZE).unwrap_or(0) as u32;
                Ok(Self::reply_string(&self.register_name(space, off, size)))
            }
            ELEM_COMMAND_GETTRACKEDREGISTERS => {
                let va = Self::addr_of(q).unwrap_or(0);
                let mut e = Encoder::new();
                e.open(ELEM_TRACKED_POINTSET)
                    .space(ATTRIB_SPACE, self.ram as u64)
                    .uint(ATTRIB_OFFSET, va);
                if let Some(&(space, offset, size)) = self.lifter.sla.registers.get("DF") {
                    e.open(ELEM_SET)
                        .space(ATTRIB_SPACE, space as u64)
                        .uint(ATTRIB_OFFSET, offset)
                        .sint(ATTRIB_SIZE, size as i64)
                        .uint(ATTRIB_VAL, 0)
                        .close(ELEM_SET);
                }
                e.close(ELEM_TRACKED_POINTSET);
                Ok(Self::reply_packed(e))
            }
            ELEM_COMMAND_GETUSEROPNAME => {
                let idx = q.int(ATTRIB_INDEX).unwrap_or(-1);
                let name = usize::try_from(idx)
                    .ok()
                    .and_then(|i| self.lifter.sla.userops.get(i))
                    .cloned()
                    .unwrap_or_default();
                Ok(Self::reply_string(&name))
            }
            ELEM_COMMAND_GETCODELABEL => {
                let va = Self::addr_of(q).unwrap_or(0);
                let name = match program.mapped(va) {
                    Mapped::Function(f) if f.entry == va => f.name,
                    Mapped::Data(d) if d.addr == va => d.name,
                    _ => String::new(),
                };
                Ok(Self::reply_string(&name))
            }
            ELEM_COMMAND_ISNAMEUSED => Ok(Self::reply_string("f")),
            ELEM_COMMAND_GETNAMESPACEPATH => {
                let mut e = Encoder::new();
                e.open(ELEM_PARENT);
                e.open(ELEM_VAL)
                    .uint(ATTRIB_ID, 0)
                    .str(ATTRIB_CONTENT, "")
                    .close(ELEM_VAL);
                e.close(ELEM_PARENT);
                Ok(Self::reply_packed(e))
            }
            ELEM_COMMAND_GETDATATYPE => {
                let name = q.string(ATTRIB_NAME).unwrap_or("");
                let mut e = Encoder::new();
                if let Some(t) = program.type_named(name) {
                    t.encode(&mut e, &mut HashSet::new());
                }
                Ok(Self::reply_packed(e))
            }
            ELEM_COMMAND_GETSTRINGDATA => {
                let va = Self::addr_of(q).unwrap_or(0);
                let max = q.int(ATTRIB_MAXSIZE).unwrap_or(256).clamp(1, 4096) as usize;
                let ty = q.string(ATTRIB_TYPE).unwrap_or("char");
                let mut buf = vec![0u8; max * 2 + 2];
                let n = program.read(va, &mut buf);
                buf.truncate(n);
                let wide = ty.contains("wchar") || ty == "short" || ty == "ushort";
                let s = if wide {
                    let units: Vec<u16> = buf
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .take_while(|&u| u != 0)
                        .collect();
                    String::from_utf16(&units).ok()
                } else {
                    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                    std::str::from_utf8(&buf[..end]).ok().map(str::to_string)
                };
                let mut out = vec![0, 0, 1, 8];
                if let Some(s) = s {
                    let truncated = s.chars().count() > max;
                    let s: String = s.chars().take(max).collect();
                    let bytes = s.as_bytes();
                    let sz = bytes.len() + 1;
                    out.extend_from_slice(&[0, 0, 1, 12]);
                    out.push(((sz & 0x3f) + 0x20) as u8);
                    out.push((((sz >> 6) & 0x3f) + 0x20) as u8);
                    out.push(truncated as u8);
                    for &b in bytes {
                        out.push((b >> 4) + b'A');
                        out.push((b & 0xf) + b'A');
                    }
                    out.extend_from_slice(b"AA");
                    out.extend_from_slice(&[0, 0, 1, 13]);
                }
                out.extend_from_slice(&[0, 0, 1, 9]);
                Ok(out)
            }
            ELEM_COMMAND_GETCALLFIXUP
            | ELEM_COMMAND_GETCALLOTHERFIXUP
            | ELEM_COMMAND_GETCALLMECH
            | ELEM_COMMAND_GETPCODEEXECUTABLE
            | ELEM_COMMAND_GETCPOOLREF => Ok(Self::reply_packed(Encoder::new())),
            other => bail!("unsupported decompiler query {other}"),
        }
    }

    fn register_name(&self, space: u32, off: u64, size: u32) -> String {
        let mut best: Option<(&String, u32)> = None;
        for (name, &(s, o, sz)) in &self.lifter.sla.registers {
            if s != space || o != off {
                continue;
            }
            if sz == size {
                return name.clone();
            }
            if size == 0 && best.is_none_or(|(_, b)| sz > b) {
                best = Some((name, sz));
            }
        }
        best.map(|(n, _)| n.clone()).unwrap_or_default()
    }

    fn encode_entry(&self, e: &mut Encoder, va: u64, size: u64) {
        e.open(ELEM_ADDR)
            .space(ATTRIB_SPACE, self.ram as u64)
            .uint(ATTRIB_OFFSET, va)
            .sint(ATTRIB_SIZE, size.max(1) as i64)
            .close(ELEM_ADDR);
        e.open(ELEM_RANGELIST).close(ELEM_RANGELIST);
    }

    fn encode_hole(&self, e: &mut Encoder, first: u64, last: u64, readonly: bool) {
        e.open(ELEM_HOLE);
        if readonly {
            e.bool(ATTRIB_READONLY, true);
        }
        e.space(ATTRIB_SPACE, self.ram as u64)
            .uint(ATTRIB_FIRST, first)
            .uint(ATTRIB_LAST, last.max(first))
            .close(ELEM_HOLE);
    }

    fn encode_mapped(&self, m: &Mapped, va: u64, program: &dyn Program) -> Encoder {
        let mut e = Encoder::new();
        match m {
            Mapped::Function(f) => {
                if f.entry > va {
                    self.encode_hole(&mut e, va, f.entry - 1, true);
                } else if va - f.entry >= 8 {
                    // Like Ghidra: an off-cut reference deep into a body is a constant hole.
                    self.encode_hole(&mut e, va, f.entry + f.size.max(1) - 1, true);
                } else {
                    e.open(ELEM_DOC).uint(ATTRIB_ID, 0);
                    e.open(ELEM_MAPSYM);
                    self.encode_function(&mut e, f, program);
                    self.encode_entry(&mut e, f.entry, f.size.clamp(1, 8));
                    e.close(ELEM_MAPSYM);
                    e.close(ELEM_DOC);
                }
            }
            Mapped::Import { slot, name, .. } => {
                e.open(ELEM_DOC).uint(ATTRIB_ID, 0);
                e.open(ELEM_MAPSYM);
                e.open(ELEM_EXTERNREFSYMBOL).str(ATTRIB_NAME, name);
                e.open(ELEM_ADDR)
                    .space(ATTRIB_SPACE, self.ram as u64)
                    .uint(ATTRIB_OFFSET, *slot)
                    .close(ELEM_ADDR);
                e.close(ELEM_EXTERNREFSYMBOL);
                self.encode_entry(&mut e, *slot, 8);
                e.close(ELEM_MAPSYM);
                e.close(ELEM_DOC);
            }
            Mapped::Data(d) => {
                e.open(ELEM_DOC).uint(ATTRIB_ID, 0);
                e.open(ELEM_MAPSYM);
                match &d.ty {
                    Some(ty) => {
                        e.open(ELEM_SYMBOL)
                            .str(ATTRIB_NAME, &d.name)
                            .uint(ATTRIB_ID, symbol_id(d.addr))
                            .bool(ATTRIB_TYPELOCK, true)
                            .bool(ATTRIB_NAMELOCK, true)
                            .sint(ATTRIB_CAT, -1);
                        ty.encode(&mut e, &mut HashSet::new());
                        e.close(ELEM_SYMBOL);
                        self.encode_entry(&mut e, d.addr, ty.size() as u64);
                    }
                    None => {
                        e.open(ELEM_LABELSYM)
                            .str(ATTRIB_NAME, &d.name)
                            .uint(ATTRIB_ID, symbol_id(d.addr))
                            .bool(ATTRIB_NAMELOCK, true)
                            .sint(ATTRIB_CAT, -1)
                            .close(ELEM_LABELSYM);
                        self.encode_entry(&mut e, d.addr, 1);
                    }
                }
                e.close(ELEM_MAPSYM);
                e.close(ELEM_DOC);
            }
            Mapped::Hole {
                first,
                last,
                readonly,
            } => self.encode_hole(&mut e, *first, *last, *readonly),
        }
        e
    }

    fn reg(&self, name: &str) -> Option<(u32, u64, u32)> {
        self.lifter.sla.registers.get(name).copied()
    }

    /// A `<localdb>` holding `params` as locked parameter symbols in Win64 order.
    fn encode_params(&self, e: &mut Encoder, f: &FuncInfo, params: &[(String, CType)]) {
        let mut defined = HashSet::new();
        e.open(ELEM_LOCALDB)
            .bool(ATTRIB_LOCK, false)
            .special_space(ATTRIB_MAIN, SPECIAL_STACK);
        e.open(ELEM_SCOPE)
            .str(ATTRIB_NAME, &f.name)
            .uint(ATTRIB_ID, symbol_id(f.entry));
        e.open(ELEM_PARENT).uint(ATTRIB_ID, 0).close(ELEM_PARENT);
        e.open(ELEM_RANGELIST).close(ELEM_RANGELIST);
        e.open(ELEM_SYMBOLLIST);
        for (i, (name, ty)) in params.iter().enumerate() {
            e.open(ELEM_MAPSYM);
            e.open(ELEM_SYMBOL)
                .str(ATTRIB_NAME, name)
                .bool(ATTRIB_TYPELOCK, true)
                .bool(ATTRIB_NAMELOCK, true)
                .sint(ATTRIB_CAT, 0)
                .uint(ATTRIB_INDEX, i as u64);
            ty.encode(e, &mut defined);
            e.close(ELEM_SYMBOL);
            let size = ty.size().min(8) as i64;
            match win64_param_storage(i, ty) {
                ParamStorage::Register(r) => {
                    let (s, o, sz) = self.reg(r).unwrap_or((self.register, 0, 8));
                    e.open(ELEM_ADDR)
                        .space(ATTRIB_SPACE, s as u64)
                        .uint(ATTRIB_OFFSET, o)
                        .sint(ATTRIB_SIZE, size.min(sz as i64))
                        .close(ELEM_ADDR);
                }
                ParamStorage::Stack(off) => {
                    e.open(ELEM_ADDR)
                        .special_space(ATTRIB_SPACE, SPECIAL_STACK)
                        .uint(ATTRIB_OFFSET, off as u64)
                        .sint(ATTRIB_SIZE, size)
                        .close(ELEM_ADDR);
                }
            }
            e.open(ELEM_RANGELIST).close(ELEM_RANGELIST);
            e.close(ELEM_MAPSYM);
        }
        e.close(ELEM_SYMBOLLIST);
        e.close(ELEM_SCOPE);
        e.close(ELEM_LOCALDB);
    }

    /// The index's switch tables as overrides: `<jumptablelist>` of `<jumptable>` with the
    /// jump's address and a `<basicoverride>` listing every case target.
    fn encode_jump_tables(&self, e: &mut Encoder, program: &dyn Program, entry: u64) {
        let tables = program.jump_tables(entry);
        if tables.is_empty() {
            return;
        }
        e.open(ELEM_JUMPTABLELIST);
        for (jmp, targets) in tables {
            e.open(ELEM_JUMPTABLE);
            e.open(ELEM_ADDR)
                .space(ATTRIB_SPACE, self.ram as u64)
                .uint(ATTRIB_OFFSET, jmp)
                .close(ELEM_ADDR);
            e.open(ELEM_BASICOVERRIDE);
            for t in targets {
                e.open(ELEM_DEST)
                    .space(ATTRIB_SPACE, self.ram as u64)
                    .uint(ATTRIB_OFFSET, t)
                    .close(ELEM_DEST);
            }
            e.close(ELEM_BASICOVERRIDE);
            e.close(ELEM_JUMPTABLE);
        }
        e.close(ELEM_JUMPTABLELIST);
    }

    fn encode_function(&self, e: &mut Encoder, f: &FuncInfo, program: &dyn Program) {
        e.open(ELEM_FUNCTION)
            .str(ATTRIB_NAME, &f.name)
            .uint(ATTRIB_ID, symbol_id(f.entry))
            .sint(ATTRIB_SIZE, f.size.clamp(1, 8) as i64);
        e.open(ELEM_ADDR)
            .space(ATTRIB_SPACE, self.ram as u64)
            .uint(ATTRIB_OFFSET, f.entry)
            .close(ELEM_ADDR);
        // Only on `decompile`'s second pass: otherwise the decompiler's own (typed) return
        // recovery wins.
        let returns = f
            .returns
            .filter(|_| self.lock_return && !f.noreturn && f.entry == self.current);
        // A caller needs a lower bound on the callee's inputs. Let Ghidra infer
        // types and storage of the current function's locals from its own body.
        let args = f.args.filter(|_| f.entry != self.current);
        if let Some(proto) = &f.prototype {
            let mut defined = HashSet::new();
            let params: Vec<(String, CType)> = proto
                .params
                .iter()
                .map(|p| (p.name.clone(), p.ty.clone()))
                .collect();
            self.encode_params(e, f, &params);

            e.open(ELEM_PROTOTYPE)
                .str(ATTRIB_MODEL, "__fastcall")
                .sint(ATTRIB_EXTRAPOP, 8)
                .bool(ATTRIB_MODELLOCK, true);
            if proto.params.is_empty() {
                e.bool(ATTRIB_VOIDLOCK, true);
            }
            if proto.varargs {
                e.bool(ATTRIB_DOTDOTDOT, true);
            }
            if proto.noreturn || f.noreturn {
                e.bool(ATTRIB_NORETURN, true);
            }
            e.open(ELEM_RETURNSYM).bool(ATTRIB_TYPELOCK, true);
            match &proto.ret {
                CType::Void => {
                    e.open(ELEM_ADDR).close(ELEM_ADDR);
                }
                t => {
                    let r = if t.is_float() {
                        if t.size() == 4 { "XMM0_Da" } else { "XMM0_Qa" }
                    } else {
                        "RAX"
                    };
                    let (s, o, sz) = self.reg(r).unwrap_or((self.register, 0, 8));
                    e.open(ELEM_ADDR)
                        .space(ATTRIB_SPACE, s as u64)
                        .uint(ATTRIB_OFFSET, o)
                        .sint(ATTRIB_SIZE, (t.size() as i64).min(sz as i64))
                        .close(ELEM_ADDR);
                }
            }
            proto.ret.encode(e, &mut defined);
            e.close(ELEM_RETURNSYM);
            e.close(ELEM_PROTOTYPE);
        } else if f.stack_probe {
            // No arguments, no result, and `rax`, `rcx`, `rdx`, `r8`, `r9` kept.
            e.open(ELEM_PROTOTYPE)
                .str(ATTRIB_MODEL, "__fastcall")
                .sint(ATTRIB_EXTRAPOP, 8)
                .bool(ATTRIB_VOIDLOCK, true);
            e.open(ELEM_RETURNSYM).bool(ATTRIB_TYPELOCK, true);
            e.open(ELEM_ADDR).close(ELEM_ADDR);
            CType::Void.encode(e, &mut HashSet::new());
            e.close(ELEM_RETURNSYM);
            e.open(ELEM_UNAFFECTED);
            for r in ["RAX", "RCX", "RDX", "R8", "R9"] {
                if let Some((s, o, sz)) = self.reg(r) {
                    e.open(ELEM_ADDR)
                        .space(ATTRIB_SPACE, s as u64)
                        .uint(ATTRIB_OFFSET, o)
                        .sint(ATTRIB_SIZE, sz as i64)
                        .close(ELEM_ADDR);
                }
            }
            e.close(ELEM_UNAFFECTED);
            e.close(ELEM_PROTOTYPE);
        } else if f.noreturn || returns.is_some() || args.is_some() {
            if let Some(n) = args {
                let params: Vec<_> = n.widths[..n.count as usize]
                    .iter()
                    .enumerate()
                    .map(|(i, width)| {
                        (
                            format!("param_{}", i + 1),
                            CType::base(&format!("undefined{width}")).unwrap(),
                        )
                    })
                    .collect();
                self.encode_params(e, f, &params);
            }
            e.open(ELEM_PROTOTYPE)
                .str(ATTRIB_MODEL, "__fastcall")
                .sint(ATTRIB_EXTRAPOP, 8);
            if args.is_some_and(|n| n.open) {
                e.bool(ATTRIB_DOTDOTDOT, true);
            }
            if args.is_some_and(|n| n.count == 0) {
                e.bool(ATTRIB_VOIDLOCK, true);
            }
            if f.noreturn {
                e.bool(ATTRIB_NORETURN, true);
            }
            match returns {
                // Only the output is locked (`undefinedN` in `rax`); parameters stay inferred.
                Some(n) => {
                    let n = [1, 2, 4, 8].into_iter().find(|&w| w >= n).unwrap_or(8);
                    let ty = CType::base(&format!("undefined{n}")).unwrap_or(CType::Void);
                    let (s, o, _) = self.reg("RAX").unwrap_or((self.register, 0, 8));
                    e.open(ELEM_RETURNSYM).bool(ATTRIB_TYPELOCK, true);
                    e.open(ELEM_ADDR)
                        .space(ATTRIB_SPACE, s as u64)
                        .uint(ATTRIB_OFFSET, o)
                        .sint(ATTRIB_SIZE, n as i64)
                        .close(ELEM_ADDR);
                    ty.encode(e, &mut HashSet::new());
                    e.close(ELEM_RETURNSYM);
                }
                // Unlocked return: the decompiler still requires the element.
                None => {
                    e.open(ELEM_RETURNSYM);
                    e.open(ELEM_ADDR).close(ELEM_ADDR);
                    CType::Void.encode(e, &mut HashSet::new());
                    e.close(ELEM_RETURNSYM);
                }
            }
            e.close(ELEM_PROTOTYPE);
        }
        if f.entry == self.current {
            let tails = program.tail_calls(f.entry);
            if !tails.is_empty() {
                e.open(ELEM_OVERRIDE);
                for va in tails {
                    e.open(ELEM_FLOW).str(ATTRIB_TYPE, "callreturn");
                    e.open(ELEM_ADDR)
                        .space(ATTRIB_SPACE, self.ram as u64)
                        .uint(ATTRIB_OFFSET, va)
                        .close(ELEM_ADDR);
                    e.close(ELEM_FLOW);
                }
                e.close(ELEM_OVERRIDE);
            }
        }
        if self.jump_overrides && f.entry == self.current {
            self.encode_jump_tables(e, program, f.entry);
        }
        e.close(ELEM_FUNCTION);
        let _ = self.unique;
    }
}

impl Drop for Decompiler {
    fn drop(&mut self) {
        // Closing stdin makes decompile.exe exit on its own; only kill our own child if it lingers.
        let _ = self.input.flush();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Default)]
struct Response {
    body: Vec<u8>,
    error: Option<String>,
}

fn symbol_id(va: u64) -> u64 {
    0x4000_0000_0000_0000 | va
}

struct NoProgram;

impl Program for NoProgram {
    fn read(&self, _va: u64, _buf: &mut [u8]) -> usize {
        0
    }
    fn mapped(&self, va: u64) -> Mapped {
        Mapped::Hole {
            first: va,
            last: va,
            readonly: false,
        }
    }
    fn function_at(&self, _va: u64) -> Option<FuncInfo> {
        None
    }
    fn comments(&self, _entry: u64) -> Vec<(u64, String, bool)> {
        Vec::new()
    }
    fn type_named(&self, _name: &str) -> Option<CType> {
        None
    }
}
