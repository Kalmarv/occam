CREATE VIEW IF NOT EXISTS descriptor_resources AS
SELECT e.id AS capture,
       json_extract(d.value,'$.set') AS set_index,
       json_extract(d.value,'$.binding') AS binding,
       json_extract(d.value,'$.gpu_written') AS gpu_written,
       json_extract(d.value,'$.raw') AS raw_hash,
       json_extract(d.value,'$.oracle') AS oracle_hash,
       json_extract(d.value,'$.allocation') AS descriptor_allocation,
       json_extract(d.value,'$.allocation_offset') + json_extract(d.value,'$.byte_offset') AS descriptor_memory_offset,
       json_extract(d.value,'$.resource.StorageBuffer.offset') AS buffer_offset,
       json_extract(d.value,'$.resource.StorageBuffer.range') AS buffer_range,
       coalesce(json_extract(b.value,'$.object'),json_extract(i.value,'$.object'),json_extract(s.value,'$.object')) AS resource_object,
       coalesce(json_extract(b.value,'$.allocation'),json_extract(i.value,'$.allocation')) AS resource_allocation,
       coalesce(json_extract(b.value,'$.allocation_offset'),json_extract(i.value,'$.allocation_offset')) AS resource_memory_offset,
       json_extract(i.value,'$.view') AS image_view,
       json_extract(i.value,'$.mip') AS mip,
       json_extract(i.value,'$.layer') AS layer,
       json_extract(i.value,'$.format') AS format,
       coalesce(json_extract(b.value,'$.before'),json_extract(i.value,'$.bytes')) AS contents_hash,
       json_extract(b.value,'$.after') AS checkpoint_hash
FROM events e, json_each(e.payload,'$.descriptors') d
LEFT JOIN json_each(e.payload,'$.buffers') b ON b.key=json_extract(d.value,'$.resource.StorageBuffer.buffer')
LEFT JOIN json_each(e.payload,'$.images') i ON i.key=json_extract(d.value,'$.resource.SampledImage.image')
LEFT JOIN json_each(e.payload,'$.samplers') s ON s.key=json_extract(d.value,'$.resource.Sampler.sampler')
WHERE e.kind='descriptor-consumer-v1';
