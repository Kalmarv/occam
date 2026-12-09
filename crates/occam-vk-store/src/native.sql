-- Keep JSON handle tokens as decimal text. SQLite JSON numbers above 2^63-1
-- otherwise become doubles. printf('%llu', ...) restores the stored u64 bits.
CREATE VIEW native_lifetimes AS
WITH kinds(create_api,destroy_api,kind) AS (VALUES
 ('vkAllocateMemory','vkFreeMemory','memory'),
 ('vkCreateBuffer','vkDestroyBuffer','buffer'),
 ('vkCreateImage','vkDestroyImage','image'),
 ('vkCreateImageView','vkDestroyImageView','image_view'),
 ('vkCreateShaderModule','vkDestroyShaderModule','shader_module'),
 ('vkCreateShadersEXT','vkDestroyShaderEXT','shader_object'),
 ('vkCreateGraphicsPipelines','vkDestroyPipeline','pipeline'),
 ('vkCreateComputePipelines','vkDestroyPipeline','pipeline'),
 ('vkCreatePipelineLayout','vkDestroyPipelineLayout','pipeline_layout'))
SELECT e.id AS object_id,k.kind,e.payload->'$.device' AS device,
       printf('%llu',e.object) AS handle,e.payload->>'$.sequence' AS created,
       (SELECT min(d.payload->>'$.sequence') FROM events d
        WHERE d.kind=k.destroy_api AND d.object=e.object AND d.payload->'$.device'=e.payload->'$.device'
        AND d.payload->>'$.sequence'>e.payload->>'$.sequence') AS destroyed,e.payload
FROM events e JOIN kinds k ON e.kind=k.create_api;

CREATE VIEW native_buffer_addresses AS
SELECT b.object_id AS buffer_id,b.device,b.handle,b.created,b.destroyed,
       b.payload->>'$.size' AS size,e.payload->'$.address' AS address,
       e.payload->>'$.sequence' AS observed
FROM events e JOIN native_lifetimes b ON b.kind='buffer'
 AND b.handle=e.payload->'$.buffer' AND b.device=printf('%llu',e.object)
 AND b.created<=e.payload->>'$.sequence'
 AND (b.destroyed IS NULL OR e.payload->>'$.sequence'<b.destroyed)
WHERE e.kind='vkGetBufferDeviceAddress';

-- API-order history. Each sparse bind replaces only its covered interval.
-- A zero memory handle explicitly unbinds that interval.
CREATE VIEW native_bind_history AS
WITH updates AS (
 SELECT e.id AS event_id,e.payload->>'$.sequence' AS sequence,
        e.payload->'$.device' AS device,printf('%llu',e.object) AS buffer,
        0 AS batch,0 AS resource,0 AS ordinal,0 AS start,NULL AS size,
        e.payload->'$.memory' AS memory,e.payload->>'$.offset' AS memory_offset
 FROM events e WHERE e.kind='vkBindBufferMemory' AND e.payload->>'$.result'=0
 UNION ALL
 SELECT e.id,e.payload->>'$.sequence',e.payload->'$.device',buf.value->'$.buffer',
        batch.key,buf.key,x.key,x.value->>'$.offset',x.value->>'$.size',
        x.value->'$.memory',x.value->>'$.memory_offset'
 FROM events e,json_each(e.payload,'$.batches') batch,
      json_each(batch.value,'$.buffers') buf,json_each(buf.value,'$.binds') x
 WHERE e.kind='vkQueueBindSparse' AND e.payload->>'$.result'=0)
SELECT u.*,b.object_id AS buffer_id,coalesce(u.size,b.payload->>'$.size') AS span,
       m.object_id AS allocation_id,m.payload->>'$.memory_type' AS memory_type
FROM updates u JOIN native_lifetimes b ON b.device=u.device AND b.handle=u.buffer
 AND b.kind='buffer' AND b.created<=u.sequence AND (b.destroyed IS NULL OR u.sequence<b.destroyed)
LEFT JOIN native_lifetimes m ON m.kind='memory' AND m.device=u.device AND m.handle=u.memory
 AND m.created<=u.sequence AND (m.destroyed IS NULL OR u.sequence<m.destroyed);

-- Resolve module generations at pipeline creation. An application may destroy
-- its VkShaderModule immediately after creating a pipeline.
CREATE VIEW native_pipeline_stages AS
WITH stages AS (
 SELECT p.id AS pipeline_id,p.payload->'$.device' AS device,
        p.payload->>'$.sequence' AS created,32 AS stage,p.payload->'$.shader' AS module,
        p.payload->>'$.entry' AS entry
 FROM events p WHERE p.kind='vkCreateComputePipelines'
 UNION ALL
 SELECT p.id,p.payload->'$.device',p.payload->>'$.sequence',
        s.value->>'$.stage',s.value->'$.module',s.value->>'$.entry'
 FROM events p,json_each(p.payload,'$.stages') s WHERE p.kind='vkCreateGraphicsPipelines')
SELECT s.*,m.object_id AS shader_id,m.payload->>'$.spirv' AS hash FROM stages s
LEFT JOIN native_lifetimes m ON m.kind='shader_module' AND m.device=s.device AND m.handle=s.module
 AND m.created<=s.created AND (m.destroyed IS NULL OR s.created<m.destroyed);

-- Binding commands in a particular submitted recording. Keeping the commands
-- visible preserves explicit unbinds and per-stage shader object updates.
CREATE VIEW native_shader_binds AS
WITH binds AS (
 SELECT x.submit_id,x.batch,x.path,x.command_buffer,x.generation,x.record_sequence,
        s.payload->'$.device' AS device,x.kind,x.payload
 FROM executed_commands x JOIN events s ON s.id=x.submit_id
 WHERE x.kind IN ('vkCmdBindPipeline','vkCmdBindShadersEXT'))
SELECT b.submit_id,b.batch,b.path,b.command_buffer,b.generation,b.record_sequence,b.kind,
       b.payload->>'$.bind_point' AS bind_point,p.object_id AS pipeline_id,
       st.stage,st.shader_id,st.entry,st.hash
FROM binds b LEFT JOIN native_lifetimes p ON p.kind='pipeline' AND p.device=b.device
 AND p.handle=b.payload->'$.pipeline' AND p.created<=b.record_sequence
 AND (p.destroyed IS NULL OR b.record_sequence<p.destroyed)
LEFT JOIN native_pipeline_stages st ON st.pipeline_id=p.object_id WHERE b.kind='vkCmdBindPipeline'
UNION ALL
SELECT b.submit_id,b.batch,b.path,b.command_buffer,b.generation,b.record_sequence,b.kind,
       CASE WHEN s.value=32 THEN 1 ELSE 0 END,NULL,s.value,sh.object_id,
       sh.payload->>'$.entry',sh.payload->>'$.code'
FROM binds b,json_each(b.payload,'$.stages') s
LEFT JOIN native_lifetimes sh ON sh.kind='shader_object' AND sh.device=b.device
 AND sh.handle=json_extract(b.payload,'$.shaders')->s.key AND sh.created<=b.record_sequence
 AND (sh.destroyed IS NULL OR b.record_sequence<sh.destroyed)
WHERE b.kind='vkCmdBindShadersEXT';
