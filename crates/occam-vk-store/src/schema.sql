PRAGMA application_id=1397182037;
PRAGMA user_version=2;
CREATE TABLE blobs(hash TEXT PRIMARY KEY, bytes BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE events(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, object INTEGER NOT NULL, payload TEXT NOT NULL CHECK(json_valid(payload)), ts_qpc INTEGER NOT NULL DEFAULT 0);
CREATE INDEX events_object ON events(object,id);
CREATE INDEX events_ts_qpc ON events(ts_qpc);
CREATE TABLE dispatches(id INTEGER PRIMARY KEY, label TEXT NOT NULL, frame INTEGER NOT NULL, submission INTEGER NOT NULL, command INTEGER NOT NULL, entry TEXT NOT NULL, shader TEXT NOT NULL REFERENCES blobs, push TEXT NOT NULL REFERENCES blobs, groups_x INTEGER NOT NULL, groups_y INTEGER NOT NULL, groups_z INTEGER NOT NULL, complete_accesses INTEGER NOT NULL);
CREATE TABLE allocations(dispatch INTEGER NOT NULL REFERENCES dispatches,id INTEGER NOT NULL,size INTEGER NOT NULL CHECK(size>0),memory_type INTEGER NOT NULL, property_flags INTEGER NOT NULL, PRIMARY KEY(dispatch,id));
CREATE TABLE buffers(dispatch INTEGER NOT NULL REFERENCES dispatches,id INTEGER NOT NULL,address INTEGER NOT NULL,size INTEGER NOT NULL CHECK(size>0),sparse INTEGER NOT NULL,PRIMARY KEY(dispatch,id));
CREATE TABLE bindings(dispatch INTEGER NOT NULL,buffer INTEGER NOT NULL,offset INTEGER NOT NULL,size INTEGER NOT NULL CHECK(size>0),allocation INTEGER NOT NULL,memory_offset INTEGER NOT NULL,PRIMARY KEY(dispatch,buffer,offset),FOREIGN KEY(dispatch,buffer) REFERENCES buffers,FOREIGN KEY(dispatch,allocation) REFERENCES allocations);
CREATE TABLE accesses(dispatch INTEGER NOT NULL, ordinal INTEGER NOT NULL, buffer INTEGER NOT NULL, offset INTEGER NOT NULL,size INTEGER NOT NULL CHECK(size>0),read INTEGER NOT NULL,write INTEGER NOT NULL,before_hash TEXT REFERENCES blobs,after_hash TEXT REFERENCES blobs,PRIMARY KEY(dispatch,ordinal),FOREIGN KEY(dispatch,buffer) REFERENCES buffers);
CREATE TABLE relocations(dispatch INTEGER NOT NULL, push_offset INTEGER NOT NULL, buffer INTEGER NOT NULL,offset INTEGER NOT NULL,PRIMARY KEY(dispatch,push_offset),FOREIGN KEY(dispatch,buffer) REFERENCES buffers);
CREATE TABLE gaps(dispatch INTEGER NOT NULL REFERENCES dispatches,reason TEXT NOT NULL);
CREATE VIEW checkpoints AS SELECT dispatch,ordinal,buffer,offset,size,after_hash FROM accesses WHERE write;

-- Translate captured access ranges to physical allocation spans. Two logical
-- buffers can name the same physical bytes. Holes contribute no rows.
CREATE VIEW access_spans AS
SELECT a.dispatch,a.ordinal,a.buffer,a.read,a.write,a.before_hash,a.after_hash,
       m.allocation,
       max(a.offset,m.offset) AS buffer_offset,
       m.memory_offset + max(a.offset,m.offset) - m.offset AS allocation_offset,
       max(a.offset,m.offset) - a.offset AS blob_offset,
       min(a.offset+a.size,m.offset+m.size)-max(a.offset,m.offset) AS size
FROM accesses a JOIN bindings m ON a.dispatch=m.dispatch AND a.buffer=m.buffer
WHERE a.offset<m.offset+m.size AND m.offset<a.offset+a.size;
CREATE VIEW shader_uses AS
SELECT d.shader AS hash, d.id AS dispatch, d.entry, d.frame, d.submission, d.command
FROM dispatches d;
CREATE TABLE dispatch_contracts(dispatch INTEGER PRIMARY KEY REFERENCES dispatches, manifest_hash TEXT NOT NULL REFERENCES blobs);

-- The recording sequence is stable across later re-recordings of the same
-- command buffer. A submit of a generation is a new execution each time.
CREATE INDEX events_sequence ON events(json_extract(payload,'$.sequence'));
CREATE VIEW native_submissions AS
SELECT e.id AS submit_id, e.object AS queue, e.kind, e.payload->>'$.sequence' AS sequence,
       e.payload->>'$.fence' AS fence, e.payload->>'$.result' AS result,
       batch.key AS batch, batch.value AS batch_json
FROM events e,json_each(e.payload,'$.batches') batch
WHERE e.kind IN ('vkQueueSubmit','vkQueueSubmit2');
CREATE VIEW queue_dependencies AS
SELECT s.submit_id,s.batch,s.queue,'wait' AS direction,
       sem.value->>'$.semaphore' AS semaphore,sem.value->>'$.value' AS timeline_value,
       sem.value->>'$.stage_mask' AS stage_mask
FROM native_submissions s,json_each(s.batch_json,'$.wait') sem
UNION ALL
SELECT s.submit_id,s.batch,s.queue,'signal',sem.value->>'$.semaphore',sem.value->>'$.value',sem.value->>'$.stage_mask'
FROM native_submissions s,json_each(s.batch_json,'$.signal') sem;
CREATE VIEW executed_commands AS
WITH RECURSIVE executed(submit_id,batch,queue,path,depth,command_buffer,generation,record_sequence) AS (
 SELECT s.submit_id,s.batch,s.queue,printf('%08x/%08x',cb.key,instruction.key),0,
        cb.value->>'$.command_buffer',cb.value->>'$.generation',instruction.value
 FROM native_submissions s,json_each(s.batch_json,'$.commands') cb,json_each(cb.value,'$.events') instruction
 WHERE s.result=0
 UNION ALL
 SELECT x.submit_id,x.batch,x.queue,x.path||printf('/%08x/%08x',cb.key,instruction.key),x.depth+1,
        cb.value->>'$.command_buffer',cb.value->>'$.generation',instruction.value
 FROM executed x JOIN events e ON json_extract(e.payload,'$.sequence')=x.record_sequence
 JOIN json_each(e.payload,'$.secondary') cb JOIN json_each(cb.value,'$.events') instruction
 WHERE e.kind='vkCmdExecuteCommands' AND x.depth<31
)
SELECT x.*,e.id AS record_id,e.kind,e.payload
FROM executed x LEFT JOIN events e ON json_extract(e.payload,'$.sequence')=x.record_sequence;
CREATE VIEW native_draws AS
SELECT * FROM executed_commands WHERE kind GLOB 'vkCmdDraw*';
