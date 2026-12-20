//! Fast AOB (Array of Bytes) wildcard scanner with section and function/symbol attribution.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::pe::PeBinary;
use crate::sym::SymbolIndex;

#[derive(Clone, Debug)]
pub struct AobPattern {
    pub raw: String,
    pub bytes: Vec<Option<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanHit {
    pub file_offset: usize,
    pub rva: u32,
    pub va: u64,
    pub section: String,
    /// Start of the `.pdata` function containing the hit (chained chunks folded into their root).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function_rva: Option<u32>,
    /// `name+0x<offset>`, `FUN_<va>+0x<offset>` when only `.pdata` knows the function.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// Where `symbol` starts; the hit is `offset` bytes past it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol_rva: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
}

impl AobPattern {
    /// Parse patterns like `"48 8B 05 ?? ?? ?? ?? 48 85 C0"` or `"488B05????????"`.
    pub fn parse(pattern: &str) -> Result<Self> {
        let trimmed = pattern.trim();
        if trimmed.is_empty() {
            bail!("empty AOB pattern");
        }
        let mut bytes = Vec::new();
        if trimmed.contains(char::is_whitespace) {
            for tok in trimmed.split_whitespace() {
                if tok == "?" || tok == "??" || tok == "*" || tok == "**" {
                    bytes.push(None);
                } else {
                    let b = u8::from_str_radix(tok, 16).map_err(|_| {
                        anyhow::anyhow!("invalid hex byte token '{tok}' in AOB pattern")
                    })?;
                    bytes.push(Some(b));
                }
            }
        } else {
            let chars: Vec<char> = trimmed.chars().collect();
            if !chars.len().is_multiple_of(2) {
                bail!("unspaced AOB pattern must have an even number of characters");
            }
            for pair in chars.as_chunks::<2>().0.iter() {
                if (pair[0] == '?' && pair[1] == '?') || (pair[0] == '*' && pair[1] == '*') {
                    bytes.push(None);
                } else {
                    let s: String = pair.iter().collect();
                    let b = u8::from_str_radix(&s, 16)
                        .map_err(|_| anyhow::anyhow!("invalid hex byte '{s}' in AOB pattern"))?;
                    bytes.push(Some(b));
                }
            }
        }
        if bytes.iter().all(|b| b.is_none()) {
            bail!("AOB pattern must contain at least one non-wildcard byte");
        }
        Ok(Self {
            raw: trimmed.to_string(),
            bytes,
        })
    }
}

/// Every match of `pattern` in file order: the first `limit` as hits (with symbols), and the
/// number of matches in all.
pub fn scan_aob(
    pe: &PeBinary,
    syms: Option<&SymbolIndex>,
    pattern: &AobPattern,
    section_filter: Option<&str>,
    limit: usize,
) -> (Vec<ScanHit>, usize) {
    let mut hits = Vec::new();
    let mut total = 0usize;
    let pat_len = pattern.bytes.len();
    if pat_len == 0 {
        return (hits, total);
    }

    // Pick first concrete byte as anchor for fast skipping.
    let (anchor_idx, anchor_byte) = pattern
        .bytes
        .iter()
        .enumerate()
        .find_map(|(i, b)| b.map(|v| (i, v)))
        .expect("AobPattern guarantees at least one concrete byte");

    for sec in &pe.sections {
        if let Some(filter) = section_filter
            && !sec.name.eq_ignore_ascii_case(filter)
        {
            continue;
        }
        let start = sec.raw_offset as usize;
        let end = start
            .saturating_add(sec.raw_size as usize)
            .min(pe.data.len());
        if end.saturating_sub(start) < pat_len {
            continue;
        }
        let hay = &pe.data[start..end];
        let max_pos = hay.len() - pat_len;
        let mut pos = 0usize;
        while pos <= max_pos {
            // Fast scan for anchor byte.
            let search_slice = &hay[pos + anchor_idx..=max_pos + anchor_idx];
            let Some(rel) = search_slice.iter().position(|&b| b == anchor_byte) else {
                break;
            };
            let cand = pos + rel;
            let matched = pattern
                .bytes
                .iter()
                .enumerate()
                .all(|(i, want)| want.is_none_or(|b| hay[cand + i] == b));
            if matched && hits.len() < limit {
                let file_offset = start + cand;
                let rva = sec.virtual_address.saturating_add(cand as u32);
                let va = pe.image_base.saturating_add(rva as u64);
                let res = syms.and_then(|s| s.resolve_rva(rva, false));
                hits.push(ScanHit {
                    file_offset,
                    rva,
                    va,
                    section: sec.name.clone(),
                    function_rva: res.as_ref().and_then(|r| r.function_rva),
                    symbol_rva: res.as_ref().map(|r| r.symbol_rva),
                    offset: res.as_ref().map(|r| r.offset),
                    symbol: res.map(|r| r.symbol),
                });
            }
            total += usize::from(matched);
            pos = cand + 1;
        }
    }

    (hits, total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aob_parses_spaced_and_unspaced_wildcards() {
        let a = AobPattern::parse("48 8B 05 ?? ?? ?? ?? 48 85 C0").unwrap();
        assert_eq!(a.bytes.len(), 10);
        assert_eq!(a.bytes[0], Some(0x48));
        assert_eq!(a.bytes[3], None);
        assert_eq!(a.bytes[9], Some(0xC0));

        let b = AobPattern::parse("488B05????????4885C0").unwrap();
        assert_eq!(a.bytes, b.bytes);
    }

    #[test]
    fn self_pe_parses_and_scans() {
        let exe = std::env::current_exe().unwrap();
        let pe = PeBinary::load(&exe).unwrap();
        assert!(pe.is_64);
        assert!(!pe.sections.is_empty());
        assert!(!pe.pdata.is_empty());

        let syms = SymbolIndex::load(&pe, None).unwrap();
        let entry = pe.entry_rva;

        // Scan for the exact first 8 bytes of entry point.
        let slice = pe.slice_at_rva(entry, 8).unwrap();
        let pat_str: String = slice.iter().map(|b| format!("{b:02X} ")).collect();
        let pat = AobPattern::parse(&pat_str).unwrap();
        let (hits, total) = scan_aob(&pe, Some(&syms), &pat, None, 16);
        assert!(hits.iter().any(|h| h.rva == entry));
        assert!(total >= hits.len());
        // A limit below the total still counts every match.
        let (none, all) = scan_aob(&pe, Some(&syms), &pat, None, 0);
        assert_eq!((none.len(), all), (0, total));
    }
}
