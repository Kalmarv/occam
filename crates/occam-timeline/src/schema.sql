PRAGMA application_id = 1329812556; -- 'OCTL'
PRAGMA user_version = 1;

CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE producers (
    name TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK(status IN ('active', 'skipped', 'partial', 'error')),
    detail TEXT NOT NULL DEFAULT '',
    event_count INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

-- 1. Time-bounded intervals (GPU busy windows, CPU waits, submits, passes, process lifetime)
CREATE TABLE slices (
    id INTEGER PRIMARY KEY,
    producer TEXT NOT NULL,
    category TEXT NOT NULL,
    name TEXT NOT NULL,
    pid INTEGER,
    tid INTEGER,
    track TEXT,
    ts_qpc INTEGER NOT NULL,
    dur_qpc INTEGER NOT NULL CHECK(dur_qpc >= 0),
    args TEXT CHECK(args IS NULL OR json_valid(args))
);
CREATE INDEX slices_ts ON slices(ts_qpc);
CREATE INDEX slices_producer_ts ON slices(producer, ts_qpc);
CREATE INDEX slices_cat_name_ts ON slices(category, name, ts_qpc);
CREATE INDEX slices_pid_ts ON slices(pid, ts_qpc);

-- 2. Point-in-time events (CPU samples, submits, presents, page faults, TDR/device lost)
CREATE TABLE instants (
    id INTEGER PRIMARY KEY,
    producer TEXT NOT NULL,
    category TEXT NOT NULL,
    name TEXT NOT NULL,
    pid INTEGER,
    tid INTEGER,
    ts_qpc INTEGER NOT NULL,
    args TEXT CHECK(args IS NULL OR json_valid(args))
);
CREATE INDEX instants_ts ON instants(ts_qpc);
CREATE INDEX instants_producer_ts ON instants(producer, ts_qpc);
CREATE INDEX instants_cat_name_ts ON instants(category, name, ts_qpc);
CREATE INDEX instants_pid_ts ON instants(pid, ts_qpc);

-- 3. Numeric time-series samples (CUPTI PMU metrics, NVML clocks/power/PCIe, OS process counters)
CREATE TABLE counters (
    id INTEGER PRIMARY KEY,
    producer TEXT NOT NULL,
    name TEXT NOT NULL,
    pid INTEGER,
    tid INTEGER,
    ts_qpc INTEGER NOT NULL,
    value REAL NOT NULL,
    unit TEXT,
    args TEXT CHECK(args IS NULL OR json_valid(args))
);
CREATE INDEX counters_ts ON counters(ts_qpc);
CREATE INDEX counters_name_ts ON counters(name, ts_qpc);
CREATE INDEX counters_producer_name_ts ON counters(producer, name, ts_qpc);

-- 4. Causal links across threads, queues, and CPU/GPU boundaries
CREATE TABLE flows (
    id INTEGER PRIMARY KEY,
    producer TEXT NOT NULL,
    category TEXT NOT NULL,
    name TEXT NOT NULL,
    flow_key TEXT NOT NULL,
    phase TEXT NOT NULL CHECK(phase IN ('start', 'step', 'end')),
    pid INTEGER,
    tid INTEGER,
    ts_qpc INTEGER NOT NULL,
    ref_table TEXT CHECK(ref_table IS NULL OR ref_table IN ('slices', 'instants', 'counters')),
    ref_id INTEGER,
    args TEXT CHECK(args IS NULL OR json_valid(args))
);
CREATE INDEX flows_key_ts ON flows(flow_key, ts_qpc);
CREATE INDEX flows_ts ON flows(ts_qpc);
CREATE INDEX flows_producer_ts ON flows(producer, ts_qpc);

-- Clock metadata helper view (single row)
CREATE VIEW clock_info AS
SELECT
    CAST(COALESCE((SELECT value FROM meta WHERE key = 'qpc_freq_hz'), '10000000') AS INTEGER) AS qpc_freq_hz,
    CAST(COALESCE((SELECT value FROM meta WHERE key = 'start_qpc'), '0') AS INTEGER) AS start_qpc,
    CAST(COALESCE((SELECT value FROM meta WHERE key = 'end_qpc'), '0') AS INTEGER) AS end_qpc,
    ROUND(
        (CAST(COALESCE((SELECT value FROM meta WHERE key = 'end_qpc'), '0') AS REAL)
         - CAST(COALESCE((SELECT value FROM meta WHERE key = 'start_qpc'), '0') AS REAL))
        * 1000.0
        / CAST(COALESCE((SELECT value FROM meta WHERE key = 'qpc_freq_hz'), '10000000') AS REAL),
        3
    ) AS duration_ms;

-- Relative-millisecond views preserving raw QPC timestamps
CREATE VIEW slices_ms AS
SELECT
    s.id,
    s.producer,
    s.category,
    s.name,
    s.pid,
    s.tid,
    s.track,
    s.ts_qpc,
    s.dur_qpc,
    ROUND((s.ts_qpc - c.start_qpc) * 1000.0 / c.qpc_freq_hz, 3) AS t_ms,
    ROUND(s.dur_qpc * 1000.0 / c.qpc_freq_hz, 3) AS dur_ms,
    s.args
FROM slices s
CROSS JOIN clock_info c;

CREATE VIEW instants_ms AS
SELECT
    i.id,
    i.producer,
    i.category,
    i.name,
    i.pid,
    i.tid,
    i.ts_qpc,
    ROUND((i.ts_qpc - c.start_qpc) * 1000.0 / c.qpc_freq_hz, 3) AS t_ms,
    i.args
FROM instants i
CROSS JOIN clock_info c;

CREATE VIEW counters_ms AS
SELECT
    k.id,
    k.producer,
    k.name,
    k.pid,
    k.tid,
    k.ts_qpc,
    ROUND((k.ts_qpc - c.start_qpc) * 1000.0 / c.qpc_freq_hz, 3) AS t_ms,
    k.value,
    k.unit,
    k.args
FROM counters k
CROSS JOIN clock_info c;

CREATE VIEW flows_ms AS
SELECT
    f.id,
    f.producer,
    f.category,
    f.name,
    f.flow_key,
    f.phase,
    f.pid,
    f.tid,
    f.ts_qpc,
    ROUND((f.ts_qpc - c.start_qpc) * 1000.0 / c.qpc_freq_hz, 3) AS t_ms,
    f.ref_table,
    f.ref_id,
    f.args
FROM flows f
CROSS JOIN clock_info c;

-- Unified cross-producer view across all four shapes
CREATE VIEW timeline_events AS
SELECT
    'slice' AS shape,
    id,
    producer,
    category,
    name,
    pid,
    tid,
    ts_qpc,
    t_ms,
    dur_ms,
    NULL AS value,
    NULL AS unit,
    args
FROM slices_ms
UNION ALL
SELECT
    'instant' AS shape,
    id,
    producer,
    category,
    name,
    pid,
    tid,
    ts_qpc,
    t_ms,
    NULL AS dur_ms,
    NULL AS value,
    NULL AS unit,
    args
FROM instants_ms
UNION ALL
SELECT
    'counter' AS shape,
    id,
    producer,
    'counter' AS category,
    name,
    pid,
    tid,
    ts_qpc,
    t_ms,
    NULL AS dur_ms,
    value,
    unit,
    args
FROM counters_ms
UNION ALL
SELECT
    'flow' AS shape,
    id,
    producer,
    category,
    name || ':' || phase AS name,
    pid,
    tid,
    ts_qpc,
    t_ms,
    NULL AS dur_ms,
    NULL AS value,
    flow_key AS unit,
    args
FROM flows_ms;

-- Correlated CPU Vulkan submit -> kernel DxgKrnl GPU execution join view
CREATE VIEW vk_submit_gpu_exec AS
SELECT
    f_start.flow_key,
    CAST(json_extract(s_cpu.args, '$.submit_id') AS INTEGER) AS submit_id,
    s_cpu.id AS submit_slice_id,
    s_cpu.pid,
    s_cpu.tid,
    s_cpu.name AS vk_api,
    CAST(json_extract(s_cpu.args, '$.op_count') AS INTEGER) AS op_count,
    s_cpu.t_ms AS submit_t_ms,
    s_cpu.dur_ms AS submit_cpu_ms,
    s_gpu.id AS gpu_slice_id,
    s_gpu.track AS gpu_track,
    s_gpu.t_ms AS gpu_t_ms,
    s_gpu.dur_ms AS gpu_dur_ms,
    ROUND((s_gpu.ts_qpc - s_cpu.ts_qpc) * 1000.0 / (SELECT qpc_freq_hz FROM clock_info), 3) AS submit_to_gpu_ms,
    s_gpu.args AS gpu_args
FROM flows f_start
JOIN flows f_end
  ON f_end.flow_key = f_start.flow_key
 AND f_start.phase = 'start'
 AND f_end.phase = 'end'
 AND f_start.ref_table = 'slices'
 AND f_end.ref_table = 'slices'
JOIN slices_ms s_cpu ON s_cpu.id = f_start.ref_id
JOIN slices_ms s_gpu ON s_gpu.id = f_end.ref_id;
