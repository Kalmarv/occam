use anyhow::Result;
use rusqlite::Connection;
use std::path::Path;

pub struct Store {
    pub db: Connection,
}
/// Emit the identity selected by the backend while the replay device is live.
pub fn report_replay_device(
    name: &std::ffi::CStr,
    vendor: u32,
    device: u32,
    driver: u32,
    api: u32,
) {
    eprintln!(
        "{}",
        serde_json::json!({"replay_gpu":name.to_string_lossy(),"vendor_id":vendor,"device_id":device,"driver_version":driver,"api_version":api})
    );
}
#[derive(Debug, Clone)]
pub struct Allocation {
    pub id: u64,
    pub size: u64,
    pub memory_type: u32,
    pub property_flags: u32,
}
#[derive(Debug, Clone)]
pub struct Bind {
    pub offset: u64,
    pub size: u64,
    pub allocation: u64,
    pub memory_offset: u64,
}
#[derive(Debug, Clone)]
pub struct Buffer {
    pub id: u64,
    pub address: u64,
    pub size: u64,
    pub sparse: bool,
    pub binds: Vec<Bind>,
}
#[derive(Debug, Clone)]
pub struct Access {
    pub buffer: u64,
    pub offset: u64,
    pub size: u64,
    pub before: Option<Vec<u8>>,
    pub after: Option<Vec<u8>>,
    pub read: bool,
    pub write: bool,
}
#[derive(Debug, Clone)]
pub struct Relocation {
    pub push_offset: u32,
    pub buffer: u64,
    pub offset: u64,
}
#[derive(Debug, Clone)]
pub struct Dispatch {
    pub label: String,
    pub frame: u64,
    pub submission: u64,
    pub command: u64,
    pub entry: String,
    pub spirv: Vec<u32>,
    pub push: Vec<u8>,
    pub groups: [u32; 3],
    pub allocations: Vec<Allocation>,
    pub buffers: Vec<Buffer>,
    pub accesses: Vec<Access>,
    pub relocations: Vec<Relocation>,
    pub complete_accesses: bool,
    pub gaps: Vec<String>,
}
use anyhow::{Context, ensure};
use rusqlite::{OpenFlags, OptionalExtension, Row, params};
use std::{fs::OpenOptions, time::Duration};

const APPLICATION_ID: i64 = 1397182037;

fn save_blob(db: &Connection, bytes: &[u8]) -> Result<String> {
    let key = blake3::hash(bytes).to_hex().to_string();
    db.execute(
        "INSERT OR IGNORE INTO blobs VALUES(?1,?2)",
        params![key, bytes],
    )?;
    Ok(key)
}

fn rows<T>(
    db: &Connection,
    sql: &str,
    id: i64,
    mut map: impl FnMut(&Row) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    let mut stmt = db.prepare(sql)?;
    let found = stmt.query_map([id], |row| map(row))?;
    Ok(found.collect::<rusqlite::Result<Vec<_>>>()?)
}

impl Store {
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        OpenOptions::new().write(true).create_new(true).open(path)?;
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.execute_batch("PRAGMA foreign_keys=ON; BEGIN IMMEDIATE")?;
        db.execute_batch(include_str!("schema.sql"))?;
        db.execute_batch(include_str!("native.sql"))?;
        db.execute_batch("COMMIT")?;
        Ok(Self { db })
    }
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::existing(path.as_ref(), OpenFlags::SQLITE_OPEN_READ_WRITE)
    }
    pub fn read(path: impl AsRef<Path>) -> Result<Self> {
        Self::existing(path.as_ref(), OpenFlags::SQLITE_OPEN_READ_ONLY)
    }
    fn existing(path: &Path, flags: OpenFlags) -> Result<Self> {
        let db = Connection::open_with_flags(path, flags)?;
        db.busy_timeout(Duration::from_secs(10))?;
        let app: i64 = db.query_row("PRAGMA application_id", [], |r| r.get(0))?;
        let version: i64 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        ensure!(
            app == APPLICATION_ID && (version == 1 || version == 2),
            "unrecognized Occam database or schema version"
        );
        db.execute_batch("PRAGMA foreign_keys=ON")?;
        Ok(Self { db })
    }
    pub fn blob(&self, bytes: &[u8]) -> Result<String> {
        save_blob(&self.db, bytes)
    }
    pub fn get_blob(&self, key: &str) -> Result<Vec<u8>> {
        let bytes: Vec<u8> = self
            .db
            .query_row("SELECT bytes FROM blobs WHERE hash=?", [key], |r| r.get(0))
            .with_context(|| format!("missing blob {key}"))?;
        ensure!(
            blake3::hash(&bytes).to_hex().as_str() == key,
            "corrupt blob {key}"
        );
        Ok(bytes)
    }
    pub fn event(&self, kind: &str, object: u64, payload: &serde_json::Value) -> Result<i64> {
        self.event_at(kind, object, payload, occam_timeline::qpc_now())
    }
    pub fn event_at(
        &self,
        kind: &str,
        object: u64,
        payload: &serde_json::Value,
        ts_qpc: i64,
    ) -> Result<i64> {
        self.db.execute(
            "INSERT INTO events(kind,object,payload,ts_qpc) VALUES(?,?,?,?)",
            params![kind, object as i64, payload.to_string(), ts_qpc],
        )?;
        Ok(self.db.last_insert_rowid())
    }
    pub fn dispatch_contract(&self, id: i64) -> Result<serde_json::Value> {
        let key: String = self
            .db
            .query_row(
                "SELECT manifest_hash FROM dispatch_contracts WHERE dispatch=?",
                [id],
                |r| r.get(0),
            )
            .context("missing dispatch access contract")?;
        Ok(serde_json::from_slice(&self.get_blob(&key)?)?)
    }
    /// A successfully returned unwrapped function pointer can be invoked without
    /// leaving a command in the journal. Treat that blind spot conservatively.
    pub fn require_observed_calls(&self, through_sequence: u64) -> Result<()> {
        let end = i64::try_from(through_sequence)?;
        let (rows, distinct): (i64, i64) = self.db.query_row(
            "SELECT count(*),count(DISTINCT json_extract(payload,'$.sequence')) FROM events
             WHERE json_extract(payload,'$.sequence') BETWEEN 1 AND ?",
            [end],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        ensure!(
            end > 0 && rows == end && distinct == end,
            "incomplete or ambiguous capture sequence through {end}"
        );
        let first: Option<(i64, String)> = self
            .db
            .query_row(
                "SELECT id,coalesce(payload->>'$.api',kind) FROM events
             WHERE (payload->>'$.sequence'<=? OR payload->>'$.sequence' IS NULL)
             AND (payload->>'$.journal_degraded'=1 OR kind IN ('unsupported_host','unsupported_queue')
              OR (kind='gap' AND payload->>'$.phase'='proc_lookup'
               AND coalesce(payload->>'$.api','') NOT GLOB 'vkGetPhysicalDevice*'
               AND coalesce(payload->>'$.api','') NOT GLOB 'vkEnumeratePhysicalDevice*'
               AND coalesce(payload->>'$.api','') NOT IN
                ('vkGetDeviceImageSubresourceLayout','vkGetGeneratedCommandsMemoryRequirementsEXT',
                 'vkGetImageSubresourceLayout2','vkGetRenderingAreaGranularity')))
             ORDER BY id LIMIT 1",
                [i64::try_from(through_sequence)?],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((id, api)) = first {
            anyhow::bail!("incomplete Vulkan coverage at event {id}: {api}");
        }
        Ok(())
    }

    pub fn require_dispatch_journal(&self, id: i64, capture: &Dispatch) -> Result<()> {
        if !capture.label.starts_with("native-layer/") {
            return Ok(());
        }
        self.require_observed_calls(capture.submission)?;
        let submit = i64::try_from(capture.submission)?;
        let command = i64::try_from(capture.command)?;
        let count:i64=self.db.query_row(
            "SELECT count(*) FROM events proof
             JOIN native_submissions s ON s.sequence=?2 AND s.result=0
             JOIN executed_commands x ON x.submit_id=s.submit_id AND x.batch=s.batch
              AND x.record_sequence=?3 AND x.kind='vkCmdDispatch'
             WHERE proof.kind='compute_capture' AND proof.payload->>'$.dispatch'=?1
              AND proof.payload->>'$.command_sequence'=x.record_sequence
              AND proof.payload->>'$.submit_sequence'=s.sequence
              AND proof.payload->>'$.queue'=s.queue AND proof.object=x.command_buffer
              AND proof.payload->>'$.generation'=x.generation
              AND NOT EXISTS(SELECT 1 FROM executed_commands bad
                WHERE bad.submit_id=x.submit_id AND (bad.kind IS NULL OR bad.kind='vkCmdUnsupported'))",
            params![id,submit,command],|r|r.get(0))?;
        ensure!(
            count == 1,
            "missing or ambiguous native dispatch execution, completion, or command coverage"
        );
        self.check_dispatch_state(capture, submit, command)?;
        Ok(())
    }
    fn check_dispatch_state(&self, capture: &Dispatch, submit: i64, command: i64) -> Result<()> {
        let (submit_id, batch, path, groups): (i64, i64, String, String) = self.db.query_row(
            "SELECT x.submit_id,x.batch,x.path,x.payload->'$.groups'
             FROM executed_commands x JOIN events s ON x.submit_id=s.id
             WHERE s.payload->>'$.sequence'=? AND x.record_sequence=? AND x.kind='vkCmdDispatch'",
            [submit, command],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        ensure!(
            serde_json::from_str::<[u32; 3]>(&groups)? == capture.groups,
            "dispatch groups differ from submitted command"
        );
        let parent = path
            .rsplit_once('/')
            .context("missing command occurrence path")?
            .0;
        let (hash, entry, layout): (String, String, String) = self
            .db
            .query_row(
                "SELECT b.hash,b.entry,p.payload->'$.layout' FROM native_shader_binds b
             LEFT JOIN events p ON p.id=b.pipeline_id
             WHERE b.submit_id=?1 AND b.batch=?2 AND substr(b.path,1,length(b.path)-9)=?3
             AND b.bind_point=1 AND b.record_sequence<?4 ORDER BY b.record_sequence DESC LIMIT 1",
                params![submit_id, batch, parent, command],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .context("missing compute pipeline in submitted recording")?;
        let code: Vec<u8> = capture.spirv.iter().flat_map(|w| w.to_le_bytes()).collect();
        ensure!(
            self.get_blob(&hash)? == code && entry == capture.entry,
            "dispatch shader or entry differs from bound pipeline"
        );
        let mut push = vec![None; capture.push.len()];
        let mut stmt=self.db.prepare("SELECT payload->>'$.offset',payload->>'$.size',payload->>'$.bytes',payload->'$.layout'
             FROM executed_commands WHERE submit_id=?1 AND batch=?2 AND substr(path,1,length(path)-9)=?3
             AND kind='vkCmdPushConstants' AND (payload->>'$.stages' & 32)!=0 AND record_sequence<?4 ORDER BY record_sequence")?;
        let mut rows = stmt.query(params![submit_id, batch, parent, command])?;
        while let Some(row) = rows.next()? {
            let offset = usize::try_from(row.get::<_, i64>(0)?)?;
            let size = usize::try_from(row.get::<_, i64>(1)?)?;
            let bytes = self.get_blob(&row.get::<_, String>(2)?)?;
            ensure!(
                row.get::<_, String>(3)? == layout && bytes.len() == size,
                "incompatible recorded push constants"
            );
            let end = offset
                .checked_add(size)
                .context("invalid recorded push range")?;
            let dst = push
                .get_mut(offset..end)
                .context("push update exceeds recorded block")?;
            for (slot, value) in dst.iter_mut().zip(bytes) {
                *slot = Some(value);
            }
        }
        ensure!(
            push.into_iter().eq(capture.push.iter().copied().map(Some)),
            "dispatch push bytes differ from submitted commands"
        );
        Ok(())
    }
    pub fn record_dispatch_with_contract(
        &mut self,
        d: &Dispatch,
        contract: &serde_json::Value,
    ) -> Result<i64> {
        self.insert_dispatch(d, Some(contract))
    }
    pub fn record_dispatch(&mut self, d: &Dispatch) -> Result<i64> {
        self.insert_dispatch(d, None)
    }
    fn insert_dispatch(
        &mut self,
        d: &Dispatch,
        contract: Option<&serde_json::Value>,
    ) -> Result<i64> {
        let tx = self.db.transaction()?;
        let code: Vec<u8> = d.spirv.iter().flat_map(|w| w.to_le_bytes()).collect();
        let shader = save_blob(&tx, &code)?;
        let push = save_blob(&tx, &d.push)?;
        tx.execute(
            "INSERT INTO dispatches VALUES(NULL,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                d.label,
                i64::try_from(d.frame)?,
                i64::try_from(d.submission)?,
                i64::try_from(d.command)?,
                d.entry,
                shader,
                push,
                d.groups[0],
                d.groups[1],
                d.groups[2],
                d.complete_accesses
            ],
        )?;
        let id = tx.last_insert_rowid();
        if let Some(contract) = contract {
            let key = save_blob(&tx, &serde_json::to_vec(contract)?)?;
            tx.execute(
                "INSERT INTO dispatch_contracts VALUES(?,?)",
                params![id, key],
            )?;
        }
        for a in &d.allocations {
            tx.execute(
                "INSERT INTO allocations VALUES(?,?,?,?,?)",
                params![
                    id,
                    a.id as i64,
                    i64::try_from(a.size)?,
                    a.memory_type,
                    a.property_flags
                ],
            )?;
        }
        for b in &d.buffers {
            tx.execute(
                "INSERT INTO buffers VALUES(?,?,?,?,?)",
                params![
                    id,
                    b.id as i64,
                    b.address as i64,
                    i64::try_from(b.size)?,
                    b.sparse
                ],
            )?;
            for m in &b.binds {
                tx.execute(
                    "INSERT INTO bindings VALUES(?,?,?,?,?,?)",
                    params![
                        id,
                        b.id as i64,
                        i64::try_from(m.offset)?,
                        i64::try_from(m.size)?,
                        m.allocation as i64,
                        i64::try_from(m.memory_offset)?
                    ],
                )?;
            }
        }
        for (i, a) in d.accesses.iter().enumerate() {
            let before = a.before.as_deref().map(|b| save_blob(&tx, b)).transpose()?;
            let after = a.after.as_deref().map(|b| save_blob(&tx, b)).transpose()?;
            tx.execute(
                "INSERT INTO accesses VALUES(?,?,?,?,?,?,?,?,?)",
                params![
                    id,
                    i as i64,
                    a.buffer as i64,
                    i64::try_from(a.offset)?,
                    i64::try_from(a.size)?,
                    a.read,
                    a.write,
                    before,
                    after
                ],
            )?;
        }
        for r in &d.relocations {
            tx.execute(
                "INSERT INTO relocations VALUES(?,?,?,?)",
                params![id, r.push_offset, r.buffer as i64, i64::try_from(r.offset)?],
            )?;
        }
        for gap in &d.gaps {
            tx.execute("INSERT INTO gaps VALUES(?,?)", params![id, gap])?;
        }
        tx.commit()?;
        Ok(id)
    }
    pub fn dispatch(&self, id: i64) -> Result<Dispatch> {
        let (label,frame,submission,command,entry,shader,push,groups,complete_accesses)=self.db.query_row(
            "SELECT label,frame,submission,command,entry,shader,push,groups_x,groups_y,groups_z,complete_accesses FROM dispatches WHERE id=?",[id],
            |r|Ok((r.get(0)?,r.get::<_,i64>(1)? as u64,r.get::<_,i64>(2)? as u64,r.get::<_,i64>(3)? as u64,r.get(4)?,r.get::<_,String>(5)?,r.get::<_,String>(6)?,[r.get(7)?,r.get(8)?,r.get(9)?],r.get(10)?))).optional()?.context("unknown dispatch")?;
        let shader = self.get_blob(&shader)?;
        ensure!(shader.len() % 4 == 0, "truncated SPIR-V");
        let spirv = shader
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect();
        let allocations = rows(
            &self.db,
            "SELECT id,size,memory_type,property_flags FROM allocations WHERE dispatch=? ORDER BY id",
            id,
            |r| {
                Ok(Allocation {
                    id: r.get::<_, i64>(0)? as u64,
                    size: r.get::<_, i64>(1)? as u64,
                    memory_type: r.get(2)?,
                    property_flags: r.get(3)?,
                })
            },
        )?;
        let mut buffers = rows(
            &self.db,
            "SELECT id,address,size,sparse FROM buffers WHERE dispatch=? ORDER BY id",
            id,
            |r| {
                Ok(Buffer {
                    id: r.get::<_, i64>(0)? as u64,
                    address: r.get::<_, i64>(1)? as u64,
                    size: r.get::<_, i64>(2)? as u64,
                    sparse: r.get(3)?,
                    binds: vec![],
                })
            },
        )?;
        for b in &mut buffers {
            let mut stmt=self.db.prepare_cached("SELECT offset,size,allocation,memory_offset FROM bindings WHERE dispatch=? AND buffer=? ORDER BY offset")?;
            b.binds = stmt
                .query_map(params![id, b.id as i64], |r| {
                    Ok(Bind {
                        offset: r.get::<_, i64>(0)? as u64,
                        size: r.get::<_, i64>(1)? as u64,
                        allocation: r.get::<_, i64>(2)? as u64,
                        memory_offset: r.get::<_, i64>(3)? as u64,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
        }
        let mut accesses = Vec::new();
        for (mut a, before, after) in rows(
            &self.db,
            "SELECT buffer,offset,size,read,write,before_hash,after_hash FROM accesses WHERE dispatch=? ORDER BY ordinal",
            id,
            |r| {
                Ok((
                    Access {
                        buffer: r.get::<_, i64>(0)? as u64,
                        offset: r.get::<_, i64>(1)? as u64,
                        size: r.get::<_, i64>(2)? as u64,
                        read: r.get(3)?,
                        write: r.get(4)?,
                        before: None,
                        after: None,
                    },
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            },
        )? {
            a.before = before.map(|k| self.get_blob(&k)).transpose()?;
            a.after = after.map(|k| self.get_blob(&k)).transpose()?;
            accesses.push(a);
        }
        let relocations = rows(
            &self.db,
            "SELECT push_offset,buffer,offset FROM relocations WHERE dispatch=? ORDER BY push_offset",
            id,
            |r| {
                Ok(Relocation {
                    push_offset: r.get(0)?,
                    buffer: r.get::<_, i64>(1)? as u64,
                    offset: r.get::<_, i64>(2)? as u64,
                })
            },
        )?;
        let gaps = rows(
            &self.db,
            "SELECT reason FROM gaps WHERE dispatch=?",
            id,
            |r| r.get(0),
        )?;
        Ok(Dispatch {
            label,
            frame,
            submission,
            command,
            entry,
            spirv,
            push: self.get_blob(&push)?,
            groups,
            complete_accesses,
            allocations,
            buffers,
            accesses,
            relocations,
            gaps,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn events_table_records_raw_qpc_timestamps() {
        let dir = std::env::temp_dir().join(format!("occam_vk_store_qpc_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("vk.sqlite");
        let _ = std::fs::remove_file(&path);
        let store = Store::create(&path).expect("create store");
        let id = store
            .event("vkQueueSubmit", 0x1234, &json!({"sequence": 1}))
            .expect("insert event");
        let ts_qpc: i64 = store
            .db
            .query_row("SELECT ts_qpc FROM events WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .expect("select ts_qpc");
        assert!(
            ts_qpc > 0,
            "expected positive raw QPC timestamp, got {ts_qpc}"
        );
        drop(store);
        let _reopened = Store::read(&path).expect("reopen v2 store");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
