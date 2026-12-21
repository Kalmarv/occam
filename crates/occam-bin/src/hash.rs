//! Hashed names (`occam bin hash`): hash names with standard string hashes (Jenkins
//! one-at-a-time, FNV-1/FNV-1a, Murmur3, CRC-32), optionally case-folded first, and find each
//! value in the binary at once: as an immediate in code (the index's `consts`, as `const` finds
//! it), as bytes anywhere in the data sections (tables, RIP-relative constants), and as a column
//! of a table of records (`--table`). Every indexed string can be hashed too, listing the ones
//! whose hash the binary holds.

use std::collections::HashMap;
use std::str::FromStr;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::db::BinDb;

/// A string hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HashAlgo {
    /// Jenkins one-at-a-time, 32-bit.
    Joaat,
    Fnv1_32,
    Fnv1a32,
    Fnv1_64,
    Fnv1a64,
    /// MurmurHash3 x86 32-bit.
    Murmur3_32,
    /// CRC-32 (IEEE 802.3, reflected, as zlib computes it).
    Crc32,
}

impl HashAlgo {
    pub const NAMES: [&'static str; 7] = [
        "joaat",
        "fnv1-32",
        "fnv1a-32",
        "fnv1-64",
        "fnv1a-64",
        "murmur3-32",
        "crc32",
    ];
    const ALL: [HashAlgo; 7] = [
        Self::Joaat,
        Self::Fnv1_32,
        Self::Fnv1a32,
        Self::Fnv1_64,
        Self::Fnv1a64,
        Self::Murmur3_32,
        Self::Crc32,
    ];

    pub fn name(self) -> &'static str {
        Self::NAMES[Self::ALL.iter().position(|&a| a == self).unwrap()]
    }

    /// Bytes in a hash value: 4 or 8.
    pub fn width(self) -> u8 {
        match self {
            Self::Fnv1_64 | Self::Fnv1a64 => 8,
            _ => 4,
        }
    }

    /// The hash of `data`. `seed` replaces the starting state: one-at-a-time's and FNV's
    /// initial hash (FNV's offset basis), Murmur3's seed, CRC-32's initial register (before
    /// the final inversion; default `0xffffffff`).
    pub fn hash(self, data: &[u8], seed: Option<u64>) -> u64 {
        match self {
            Self::Joaat => {
                let mut h = seed.unwrap_or(0) as u32;
                for &b in data {
                    h = h.wrapping_add(b as u32);
                    h = h.wrapping_add(h << 10);
                    h ^= h >> 6;
                }
                h = h.wrapping_add(h << 3);
                h ^= h >> 11;
                h = h.wrapping_add(h << 15);
                h as u64
            }
            Self::Fnv1_32 | Self::Fnv1a32 => {
                let mut h = seed.unwrap_or(0x811c_9dc5) as u32;
                for &b in data {
                    if self == Self::Fnv1a32 {
                        h ^= b as u32;
                        h = h.wrapping_mul(0x0100_0193);
                    } else {
                        h = h.wrapping_mul(0x0100_0193);
                        h ^= b as u32;
                    }
                }
                h as u64
            }
            Self::Fnv1_64 | Self::Fnv1a64 => {
                let mut h = seed.unwrap_or(0xcbf2_9ce4_8422_2325);
                for &b in data {
                    if self == Self::Fnv1a64 {
                        h ^= b as u64;
                        h = h.wrapping_mul(0x0000_0100_0000_01b3);
                    } else {
                        h = h.wrapping_mul(0x0000_0100_0000_01b3);
                        h ^= b as u64;
                    }
                }
                h
            }
            Self::Murmur3_32 => murmur3_32(data, seed.unwrap_or(0) as u32) as u64,
            Self::Crc32 => {
                let mut c = seed.map_or(0xffff_ffff, |s| s as u32);
                for &b in data {
                    c ^= b as u32;
                    for _ in 0..8 {
                        c = if c & 1 != 0 {
                            (c >> 1) ^ 0xedb8_8320
                        } else {
                            c >> 1
                        };
                    }
                }
                (!c) as u64
            }
        }
    }
}

impl FromStr for HashAlgo {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match Self::NAMES.iter().position(|n| n.eq_ignore_ascii_case(s)) {
            Some(i) => Ok(Self::ALL[i]),
            None => bail!("unknown hash '{s}' (one of {})", Self::NAMES.join(", ")),
        }
    }
}

fn murmur3_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h = seed;
    let (blocks, tail) = data.as_chunks::<4>();
    for b in blocks {
        let mut k = u32::from_le_bytes(*b);
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    if !tail.is_empty() {
        let mut k = 0u32;
        for (i, &b) in tail.iter().enumerate() {
            k |= (b as u32) << (8 * i);
        }
        h ^= k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^ (h >> 16)
}

/// Case folding applied to a name before it is hashed (ASCII letters only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fold {
    #[default]
    None,
    Lower,
    Upper,
}

impl Fold {
    pub fn apply(self, s: &str) -> String {
        match self {
            Self::None => s.to_string(),
            Self::Lower => s.to_ascii_lowercase(),
            Self::Upper => s.to_ascii_uppercase(),
        }
    }
}

/// A table of records holding a hash column: `count` records `stride` bytes apart from `rva`,
/// the hash `field` bytes into each.
#[derive(Clone, Copy, Debug)]
pub struct HashTable {
    pub rva: u32,
    pub stride: u32,
    pub field: u32,
    /// Records to read; `None`: up to the end of the section's file bytes.
    pub count: Option<u32>,
}

#[derive(Clone, Debug, Default)]
pub struct HashOptions {
    pub algos: Vec<HashAlgo>,
    pub fold: Fold,
    pub seed: Option<u64>,
    /// Names to hash.
    pub names: Vec<String>,
    /// Also hash every indexed string, keeping those found.
    pub strings: bool,
    pub table: Option<HashTable>,
    /// Look for data hits at every byte, not just at offsets aligned to the hash width.
    pub unaligned: bool,
    /// List only the names found somewhere.
    pub found_only: bool,
    /// Names listed (all are counted); also caps `unmatched` table rows.
    pub limit: usize,
}

/// An immediate in code equal to a hash.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HashCodeHit {
    pub rva: u32,
    pub va: u64,
    /// The function holding the instruction, absent outside every function.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub func_rva: Option<u32>,
    /// The site as `function+0xoff`.
    pub at: String,
    /// Bytes of the immediate.
    pub width: u8,
}

/// A hash's bytes in a data section.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HashDataHit {
    pub rva: u32,
    pub va: u64,
    pub section: String,
    /// The bytes start at a multiple of the hash width.
    pub aligned: bool,
    /// What is there: a symbol or `DAT_x`, or `DAT_x+0x10` inside a named global.
    pub label: String,
}

/// A `--table` record whose hash column holds a hash.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HashRow {
    pub index: u32,
    /// The record's start.
    pub rva: u32,
    pub va: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HashValue {
    pub algo: String,
    /// Hex.
    pub value: String,
    pub code: Vec<HashCodeHit>,
    pub data: Vec<HashDataHit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rows: Vec<HashRow>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HashName {
    /// The name as given (or the string's text).
    pub name: String,
    /// What was hashed, after folding, when it differs from `name`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hashed: Option<String>,
    /// `--strings`: where the string is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub string_rva: Option<u32>,
    pub hashes: Vec<HashValue>,
    /// Hits over every hash: code, data and rows.
    pub hits: usize,
}

/// A `--table` record whose hash column matches no name.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HashUnmatched {
    pub index: u32,
    pub rva: u32,
    /// Hex.
    pub value: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HashTableReport {
    pub rva: u32,
    pub va: u64,
    pub stride: u32,
    pub field: u32,
    /// Records read (fewer than asked when the file's bytes end).
    pub rows: u32,
    /// Records whose hash column matched a name, by any of the hashes.
    pub matched: u32,
    /// The others, in order, up to the limit; `unmatched_total` counts them all.
    pub unmatched: Vec<HashUnmatched>,
    pub unmatched_total: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HashReport {
    pub algos: Vec<String>,
    pub fold: Fold,
    /// Hex, when given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    /// Names hashed: given ones plus, with `--strings`, every indexed string.
    pub hashed: usize,
    /// Names with a hit.
    pub found: usize,
    /// Names listable before the limit: every given name (only those found with
    /// `found_only`) and the strings found.
    pub total: usize,
    pub names: Vec<HashName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table: Option<HashTableReport>,
}

/// Where each `(width, value)` is wanted: `(name, hash)` indexes.
type Wanted = HashMap<(u8, u64), Vec<(usize, usize)>>;

/// A fast "maybe" over 2^20 buckets of the wanted values, so a byte scan touches the map only
/// rarely.
struct Bloom(Vec<u64>);

impl Bloom {
    fn key(v: u64) -> usize {
        ((v ^ (v >> 32)) as u32).wrapping_mul(0x9e37_79b1) as usize >> 12
    }
    fn new<'a>(vals: impl Iterator<Item = &'a u64>) -> Self {
        let mut b = vec![0u64; (1 << 20) / 64];
        for &v in vals {
            let k = Self::key(v);
            b[k / 64] |= 1 << (k % 64);
        }
        Self(b)
    }
    fn maybe(&self, v: u64) -> bool {
        let k = Self::key(v);
        self.0[k / 64] & (1 << (k % 64)) != 0
    }
}

impl BinDb {
    /// Hash each name with each of `opts.algos` and find the values in code, data and the
    /// table. Names are listed in the order given, then the strings found in address order.
    pub fn hash_lookup(&self, opts: &HashOptions) -> Result<HashReport> {
        if opts.algos.is_empty() {
            bail!("no hash given");
        }
        let _snapshot = self.read_snapshot()?;
        // Inputs: given names, then indexed strings.
        let mut inputs: Vec<(String, Option<u32>)> =
            opts.names.iter().map(|n| (n.clone(), None)).collect();
        let given = inputs.len();
        if opts.strings {
            let mut st = self
                .conn
                .prepare("SELECT rva, text FROM strings ORDER BY rva")?;
            for row in st.query_map([], |r| Ok((r.get::<_, u32>(0)?, r.get::<_, String>(1)?)))? {
                let (rva, text) = row?;
                inputs.push((text, Some(rva)));
            }
        }
        let hashed = inputs.len();
        let mut names: Vec<HashName> = Vec::with_capacity(inputs.len());
        let mut wanted: Wanted = HashMap::new();
        for (i, (name, string_rva)) in inputs.into_iter().enumerate() {
            let folded = opts.fold.apply(&name);
            let hashes = opts
                .algos
                .iter()
                .enumerate()
                .map(|(k, &a)| {
                    let v = a.hash(folded.as_bytes(), opts.seed);
                    wanted.entry((a.width(), v)).or_default().push((i, k));
                    HashValue {
                        algo: a.name().into(),
                        value: format!("0x{v:x}"),
                        code: Vec::new(),
                        data: Vec::new(),
                        rows: Vec::new(),
                    }
                })
                .collect();
            names.push(HashName {
                hashed: (folded != name).then_some(folded),
                name,
                string_rva,
                hashes,
                hits: 0,
            });
        }
        self.hash_code_hits(&wanted, &mut names)?;
        self.hash_data_hits(&wanted, opts.unaligned, &mut names);
        let table = match opts.table {
            Some(t) => Some(self.hash_table_rows(t, &wanted, &mut names, opts.limit)?),
            None => None,
        };
        for n in &mut names {
            n.hits = n
                .hashes
                .iter()
                .map(|h| h.code.len() + h.data.len() + h.rows.len())
                .sum();
        }
        let found = names.iter().filter(|n| n.hits > 0).count();
        let listed: Vec<HashName> = names
            .into_iter()
            .enumerate()
            .filter(|(i, n)| n.hits > 0 || (*i < given && !opts.found_only))
            .map(|(_, n)| n)
            .collect();
        let total = listed.len();
        Ok(HashReport {
            algos: opts.algos.iter().map(|a| a.name().into()).collect(),
            fold: opts.fold,
            seed: opts.seed.map(|s| format!("0x{s:x}")),
            hashed,
            found,
            total,
            names: listed.into_iter().take(opts.limit).collect(),
            table,
        })
    }

    /// Immediates equal to a wanted value (a 32-bit one also sign-extended, as encoded in a
    /// 64-bit operation).
    fn hash_code_hits(&self, wanted: &Wanted, names: &mut [HashName]) -> Result<()> {
        let mut st = self.conn.prepare_cached(
            "SELECT rva, func_rva, width FROM consts WHERE value=?1 ORDER BY rva",
        )?;
        for (&(width, v), owners) in wanted {
            let mut forms = vec![v as i64];
            if width == 4 && v as u32 as i32 as i64 != v as i64 {
                forms.push(v as u32 as i32 as i64);
            }
            for form in forms {
                for row in st.query_map([form], |r| {
                    Ok((
                        r.get::<_, u32>(0)?,
                        r.get::<_, Option<u32>>(1)?,
                        r.get::<_, u8>(2)?,
                    ))
                })? {
                    let (rva, func, w) = row?;
                    // A 32-bit hash is no 8- or 16-bit immediate.
                    if w < width.min(4) {
                        continue;
                    }
                    let hit = HashCodeHit {
                        rva,
                        va: self.va(rva),
                        func_rva: func,
                        at: match func {
                            Some(f) => self.site_label(f, rva),
                            None => self.label(rva),
                        },
                        width: w,
                    };
                    for &(i, k) in owners {
                        names[i].hashes[k].code.push(hit.clone());
                    }
                }
            }
        }
        for n in names.iter_mut() {
            for h in &mut n.hashes {
                h.code.sort_by_key(|c| c.rva);
                h.code.dedup_by_key(|c| c.rva);
            }
        }
        Ok(())
    }

    /// Wanted values' little-endian bytes in the sections that aren't code, at offsets aligned
    /// to their width (every offset with `unaligned`).
    fn hash_data_hits(&self, wanted: &Wanted, unaligned: bool, names: &mut [HashName]) {
        for width in [4u8, 8] {
            let vals: Vec<&u64> = wanted
                .keys()
                .filter(|k| k.0 == width)
                .map(|k| &k.1)
                .collect();
            if vals.is_empty() {
                continue;
            }
            let bloom = Bloom::new(vals.into_iter());
            let w = width as usize;
            for sec in &self.pe.sections {
                if sec.characteristics & 0x2000_0000 != 0 {
                    continue;
                }
                let span = sec.virtual_size.max(sec.raw_size) as usize;
                let Some(bytes) = self.pe.slice_at_rva(sec.virtual_address, span) else {
                    continue;
                };
                let step = if unaligned { 1 } else { w };
                let first = if unaligned {
                    0
                } else {
                    (w - sec.virtual_address as usize % w) % w
                };
                let mut off = first;
                while off + w <= bytes.len() {
                    let v = if w == 4 {
                        u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as u64
                    } else {
                        u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
                    };
                    if bloom.maybe(v)
                        && let Some(owners) = wanted.get(&(width, v))
                    {
                        let rva = sec.virtual_address + off as u32;
                        let hit = HashDataHit {
                            rva,
                            va: self.va(rva),
                            section: sec.name.clone(),
                            aligned: (rva as usize).is_multiple_of(w),
                            label: self.label(rva),
                        };
                        for &(i, k) in owners {
                            names[i].hashes[k].data.push(hit.clone());
                        }
                    }
                    off += step;
                }
            }
        }
    }

    fn hash_table_rows(
        &self,
        t: HashTable,
        wanted: &Wanted,
        names: &mut [HashName],
        limit: usize,
    ) -> Result<HashTableReport> {
        if t.stride == 0 {
            bail!("--stride must not be 0");
        }
        let widths: Vec<u8> = {
            let mut w: Vec<u8> = wanted.keys().map(|k| k.0).collect();
            w.sort_unstable();
            w.dedup();
            w
        };
        let widest = *widths.last().unwrap_or(&4) as u32;
        if t.field + widest > t.stride {
            bail!(
                "--field 0x{:x} plus a {widest}-byte hash runs past --stride 0x{:x}",
                t.field,
                t.stride
            );
        }
        let Some(bytes) = self.pe.slice_at_rva(t.rva, usize::MAX) else {
            bail!(
                "{}",
                self.pe
                    .unbacked_reason(t.rva)
                    .unwrap_or_else(|| format!("no bytes at 0x{:x}", t.rva))
            );
        };
        // Records whose hash column lies wholly in the file's bytes.
        let (len, need) = (bytes.len() as u64, t.field as u64 + widest as u64);
        let fit = if len < need {
            0
        } else {
            ((len - need) / t.stride as u64 + 1).min(u32::MAX as u64) as u32
        };
        let rows = t.count.map_or(fit, |c| c.min(fit));
        let (mut matched, mut unmatched, mut unmatched_total) = (0u32, Vec::new(), 0u32);
        for index in 0..rows {
            let at = index as usize * t.stride as usize + t.field as usize;
            let mut hit = false;
            let mut first = None;
            for &w in &widths {
                let v = if w == 4 {
                    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as u64
                } else {
                    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
                };
                first.get_or_insert(v);
                if let Some(owners) = wanted.get(&(w, v)) {
                    hit = true;
                    let rva = t.rva + index * t.stride;
                    for &(i, k) in owners {
                        names[i].hashes[k].rows.push(HashRow {
                            index,
                            rva,
                            va: self.va(rva),
                        });
                    }
                }
            }
            if hit {
                matched += 1;
            } else {
                unmatched_total += 1;
                if unmatched.len() < limit {
                    unmatched.push(HashUnmatched {
                        index,
                        rva: t.rva + index * t.stride,
                        value: format!("0x{:x}", first.unwrap_or(0)),
                    });
                }
            }
        }
        Ok(HashTableReport {
            rva: t.rva,
            va: self.va(t.rva),
            stride: t.stride,
            field: t.field,
            rows,
            matched,
            unmatched,
            unmatched_total,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Fold, HashAlgo};

    fn h(a: &str, s: &str) -> u64 {
        a.parse::<HashAlgo>().unwrap().hash(s.as_bytes(), None)
    }

    #[test]
    fn known_values() {
        let fox = "The quick brown fox jumps over the lazy dog";
        assert_eq!(h("joaat", ""), 0);
        assert_eq!(h("joaat", "a"), 0xca2e_9442);
        assert_eq!(h("joaat", fox), 0x519e_91f5);
        assert_eq!(h("fnv1-32", ""), 0x811c_9dc5);
        assert_eq!(h("fnv1-32", "a"), 0x050c_5d7e);
        assert_eq!(h("fnv1a-32", "a"), 0xe40c_292c);
        assert_eq!(h("fnv1-64", "a"), 0xaf63_bd4c_8601_b7be);
        assert_eq!(h("fnv1a-64", "a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(h("murmur3-32", ""), 0);
        assert_eq!(h("murmur3-32", "test"), 0xba6b_d213);
        assert_eq!(
            HashAlgo::Murmur3_32.hash(b"", Some(1)),
            0x514e_28b7,
            "seeded"
        );
        assert_eq!(
            HashAlgo::Murmur3_32.hash(fox.as_bytes(), Some(0x9747_b28c)),
            0x2fa8_26cd
        );
        assert_eq!(h("crc32", "123456789"), 0xcbf4_3926);
        assert_eq!(h("crc32", fox), 0x414f_a339);
        assert_eq!(h("CRC32", "a"), h("crc32", "a"));
        assert!("md5".parse::<HashAlgo>().is_err());
    }

    #[test]
    fn folding_is_ascii_only() {
        assert_eq!(Fold::Lower.apply("Player_PED"), "player_ped");
        assert_eq!(Fold::Upper.apply("äb"), "äB");
        assert_eq!(Fold::None.apply("Ab"), "Ab");
    }

    #[test]
    fn names_round_trip() {
        for n in HashAlgo::NAMES {
            assert_eq!(n.parse::<HashAlgo>().unwrap().name(), n);
        }
    }
}
