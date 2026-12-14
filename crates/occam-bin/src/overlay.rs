//! The user knowledge overlay: names, signatures, comments and struct layouts that survive
//! re-indexing and feed `disasm`, `xrefs`, `graph` and `decompile`.

use anyhow::{Result, bail};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use crate::db::BinDb;

#[derive(Clone, Debug, Default)]
pub struct Annotation {
    pub name: Option<String>,
    pub signature: Option<String>,
    pub comment: Option<String>,
    pub provenance: Option<String>,
    pub confidence: Option<f64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StructField {
    pub offset: u32,
    pub field_type: String,
    pub field_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserStruct {
    pub name: String,
    pub size: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    pub fields: Vec<StructField>,
}

/// `OFFSET:TYPE:NAME[:COMMENT]`, e.g. `0x10:float:health` or `0x18:Player *:owner`.
pub fn parse_field_spec(spec: &str) -> Result<StructField> {
    let mut it = spec.splitn(4, ':');
    let (Some(off), Some(ty), Some(name)) = (it.next(), it.next(), it.next()) else {
        bail!("field '{spec}' must be OFFSET:TYPE:NAME[:COMMENT]");
    };
    let offset = crate::parse_hex_or_dec_u64(off)? as u32;
    let (ty, name) = (ty.trim(), name.trim());
    if ty.is_empty() || name.is_empty() {
        bail!("field '{spec}' needs a type and a name");
    }
    Ok(StructField {
        offset,
        field_type: ty.to_string(),
        field_name: name.to_string(),
        comment: it
            .next()
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty()),
    })
}

fn now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // ISO-8601 UTC without pulling in a date crate.
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days as i64);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

impl BinDb {
    /// Upsert an annotation; fields left `None` keep their previous value.
    pub fn annotate(&self, rva: u32, a: &Annotation) -> Result<()> {
        self.conn.execute(
            "INSERT INTO user_symbols(rva, name, signature, comment, provenance, confidence, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(rva) DO UPDATE SET
               name=coalesce(excluded.name, name),
               signature=coalesce(excluded.signature, signature),
               comment=coalesce(excluded.comment, comment),
               provenance=coalesce(excluded.provenance, provenance),
               confidence=coalesce(excluded.confidence, confidence),
               updated_at=excluded.updated_at",
            params![rva, a.name, a.signature, a.comment, a.provenance, a.confidence, now()],
        )?;
        Ok(())
    }

    /// Declare (`on`) or withdraw a role for the function at `rva`; whether anything changed.
    pub fn set_role(&self, rva: u32, role: &str, on: bool) -> Result<bool> {
        Ok(if on {
            self.conn.execute(
                "INSERT OR IGNORE INTO user_roles(rva, role, updated_at) VALUES (?1, ?2, ?3)",
                params![rva, role, now()],
            )?
        } else {
            self.conn.execute(
                "DELETE FROM user_roles WHERE rva=?1 AND role=?2",
                params![rva, role],
            )?
        } > 0)
    }

    /// The functions declared with `role`.
    pub fn with_role(&self, role: &str) -> Result<Vec<u32>> {
        let mut st = self
            .conn
            .prepare_cached("SELECT rva FROM user_roles WHERE role=?1 ORDER BY rva")?;
        Ok(st
            .query_map([role], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// The roles declared for the function at `rva`.
    pub fn roles_at(&self, rva: u32) -> Result<Vec<String>> {
        let mut st = self
            .conn
            .prepare_cached("SELECT role FROM user_roles WHERE rva=?1 ORDER BY role")?;
        Ok(st
            .query_map([rva], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn remove_annotation(&self, rva: u32) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM user_symbols WHERE rva=?1", [rva])?
            > 0)
    }

    /// Create or replace a struct with exactly these fields.
    pub fn struct_add(
        &self,
        name: &str,
        size: Option<u32>,
        comment: Option<&str>,
        provenance: Option<&str>,
        fields: &[StructField],
    ) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM user_struct_fields WHERE struct_name=?1",
            [name],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO user_structs(name, size, comment, provenance, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![name, size, comment, provenance, now()],
        )?;
        for f in fields {
            tx.execute(
                "INSERT OR REPLACE INTO user_struct_fields VALUES (?1, ?2, ?3, ?4, ?5)",
                params![name, f.offset, f.field_type, f.field_name, f.comment],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Update size/comment and upsert or remove fields of an existing struct.
    pub fn struct_update(
        &self,
        name: &str,
        size: Option<u32>,
        comment: Option<&str>,
        provenance: Option<&str>,
        set: &[StructField],
        remove: &[u32],
    ) -> Result<()> {
        if self.struct_get(name)?.is_none() {
            bail!("no user struct named '{name}' (create it with `struct add`)");
        }
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "UPDATE user_structs SET size=coalesce(?2, size), comment=coalesce(?3, comment), provenance=coalesce(?4, provenance), updated_at=?5 WHERE name=?1",
            params![name, size, comment, provenance, now()],
        )?;
        for off in remove {
            tx.execute(
                "DELETE FROM user_struct_fields WHERE struct_name=?1 AND offset=?2",
                params![name, off],
            )?;
        }
        for f in set {
            tx.execute(
                "INSERT OR REPLACE INTO user_struct_fields VALUES (?1, ?2, ?3, ?4, ?5)",
                params![name, f.offset, f.field_type, f.field_name, f.comment],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn struct_remove(&self, name: &str) -> Result<bool> {
        self.conn.execute(
            "DELETE FROM user_struct_fields WHERE struct_name=?1",
            [name],
        )?;
        Ok(self
            .conn
            .execute("DELETE FROM user_structs WHERE name=?1", [name])?
            > 0)
    }

    pub fn struct_get(&self, name: &str) -> Result<Option<UserStruct>> {
        // name, size, comment, provenance, updated_at
        type Head = (
            String,
            Option<u32>,
            Option<String>,
            Option<String>,
            Option<String>,
        );
        let head: Option<Head> = self
            .conn
            .prepare_cached("SELECT name, size, comment, provenance, updated_at FROM user_structs WHERE name=?1")?
            .query_row([name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
            .optional()?;
        let Some((name, size, comment, provenance, updated_at)) = head else {
            return Ok(None);
        };
        let fields = self
            .conn
            .prepare_cached("SELECT offset, field_type, field_name, comment FROM user_struct_fields WHERE struct_name=?1 ORDER BY offset")?
            .query_map([&name], |r| Ok(StructField { offset: r.get(0)?, field_type: r.get(1)?, field_name: r.get(2)?, comment: r.get(3)? }))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Some(UserStruct {
            name,
            size,
            comment,
            provenance,
            updated_at,
            fields,
        }))
    }

    pub fn struct_list(&self) -> Result<Vec<UserStruct>> {
        let names: Vec<String> = self
            .conn
            .prepare("SELECT name FROM user_structs ORDER BY name")?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let mut out = Vec::new();
        for n in names {
            if let Some(s) = self.struct_get(&n)? {
                out.push(s);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn civil_dates() {
        assert_eq!(super::civil_from_days(0), (1970, 1, 1));
        assert_eq!(super::civil_from_days(20_434), (2025, 12, 12));
    }
}
