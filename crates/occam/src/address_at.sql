WITH latest AS (
 SELECT * FROM native_bind_history
 WHERE buffer_id=?1 AND sequence<=?2 AND start<=?3 AND ?3-start<span
 ORDER BY sequence DESC,batch DESC,resource DESC,ordinal DESC LIMIT 1)
SELECT b.object_id AS buffer_id,b.device,b.handle AS buffer,?2 AS sequence,?3 AS buffer_offset,
       u.sequence AS last_bind,u.memory AS memory_handle,a.object_id AS allocation_id,
       CASE WHEN u.memory IS NULL OR u.memory='0' THEN 'unbound'
            WHEN a.object_id IS NULL THEN 'unknown allocation'
            WHEN a.destroyed<=?2 THEN 'freed' ELSE 'bound' END AS binding,
       CASE WHEN u.memory<>'0' THEN u.memory_offset+?3-u.start END AS memory_offset,u.memory_type,
       a.payload->'$.extensions.imported_host.host_pointer' AS imported_host_base
FROM native_lifetimes b LEFT JOIN latest u ON 1
LEFT JOIN native_lifetimes a ON a.object_id=u.allocation_id
WHERE b.object_id=?1;
