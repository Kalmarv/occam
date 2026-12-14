use occam_vk_store::{Access, Allocation, Bind, Buffer, Dispatch, Relocation};

fn capture() -> Dispatch {
    Dispatch {
        label: "validation fixture".into(),
        frame: 0,
        submission: 0,
        command: 0,
        entry: "main".into(),
        // Minimal instruction stream for metadata validation, never submitted.
        spirv: vec![
            0x07230203,
            0x00010500,
            0,
            2,
            0,
            (5 << 16) | 15,
            5,
            1,
            0x6e69616d,
            0,
            (6 << 16) | 16,
            1,
            17,
            1,
            1,
            1,
        ],
        push: 0x10000u64.to_le_bytes().to_vec(),
        groups: [1, 1, 1],
        allocations: vec![Allocation {
            id: 1,
            size: 16,
            memory_type: 0,
            property_flags: 0,
        }],
        buffers: vec![Buffer {
            id: 1,
            address: 0x10000,
            size: 16,
            sparse: true,
            binds: vec![
                Bind {
                    offset: 0,
                    size: 8,
                    allocation: 1,
                    memory_offset: 0,
                },
                Bind {
                    offset: 8,
                    size: 8,
                    allocation: 1,
                    memory_offset: 8,
                },
            ],
        }],
        accesses: vec![Access {
            buffer: 1,
            offset: 0,
            size: 16,
            before: Some(vec![0; 16]),
            after: Some(vec![0; 16]),
            read: true,
            write: true,
        }],
        relocations: vec![Relocation {
            push_offset: 0,
            buffer: 1,
            offset: 0,
        }],
        complete_accesses: true,
        gaps: vec![],
    }
}

#[test]
fn adjacent_bindings_cover_access() {
    occam_vk_replay::validate(&capture()).unwrap();
}

#[test]
fn rejects_holes_and_capture_gaps() {
    let mut c = capture();
    c.buffers[0].binds.pop();
    assert!(
        occam_vk_replay::validate(&c)
            .unwrap_err()
            .to_string()
            .contains("unbound")
    );
    let mut c = capture();
    c.gaps.push("unknown descriptor".into());
    assert!(occam_vk_replay::validate(&c).is_err());
    let mut c = capture();
    c.complete_accesses = false;
    assert!(occam_vk_replay::validate(&c).is_err());
}

#[test]
fn rejects_bad_relocations() {
    let mut c = capture();
    c.push[0] = 1;
    assert!(occam_vk_replay::validate(&c).is_err());
    let mut c = capture();
    c.relocations.push(c.relocations[0].clone());
    assert!(occam_vk_replay::validate(&c).is_err());
    let mut c = capture();
    c.push.extend_from_slice(&0x10008u64.to_le_bytes());
    assert!(
        occam_vk_replay::validate(&c)
            .unwrap_err()
            .to_string()
            .contains("unrecorded")
    );
}

#[test]
fn rejects_missing_or_ambiguous_snapshots() {
    let mut c = capture();
    c.accesses[0].before = None;
    assert!(occam_vk_replay::validate(&c).is_err());
    let mut c = capture();
    c.accesses[0].after.as_mut().unwrap().pop();
    assert!(occam_vk_replay::validate(&c).is_err());
    let mut c = capture();
    c.accesses.push(c.accesses[0].clone());
    assert!(occam_vk_replay::validate(&c).is_err());
    let mut c = capture();
    c.accesses[0].write = false;
    c.accesses[0].after.as_mut().unwrap()[0] = 1;
    assert!(occam_vk_replay::validate(&c).is_err());
}

#[test]
fn rejects_aliases_overflows_and_unsupported_features() {
    let mut c = capture();
    c.buffers[0].binds[1].memory_offset = 0;
    assert!(occam_vk_replay::validate(&c).is_err());
    let mut c = capture();
    c.buffers[0].size = u64::MAX;
    assert!(occam_vk_replay::validate(&c).is_err());
    let mut c = capture();
    c.spirv.extend([(2 << 16) | 17, 10]);
    assert!(occam_vk_replay::validate(&c).is_err());
    let mut c = capture();
    c.spirv.push(0);
    assert!(occam_vk_replay::validate(&c).is_err());
}

#[test]
fn requires_writable_checkpoint() {
    let mut d = capture();
    d.accesses[0].write = false;
    assert!(
        occam_vk_replay::validate(&d)
            .unwrap_err()
            .to_string()
            .contains("writable output")
    );
}

#[test]
fn reviewed_contract_rejects_omitted_slots_and_unknown_pointer_shaders() -> anyhow::Result<()> {
    let store = occam_vk_store::Store::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/copy-xor.sqlite"),
    )?;
    let d = store.dispatch(1)?;
    let manifest: serde_json::Value = serde_json::from_str(include_str!("../copy-xor.json"))?;
    occam_vk_replay::validate_contract(&d, &manifest)?;
    let mut omitted = d.clone();
    omitted.accesses.pop();
    assert!(occam_vk_replay::validate_contract(&omitted, &manifest).is_err());
    let mut omitted = d.clone();
    omitted.relocations.pop();
    assert!(occam_vk_replay::validate_contract(&omitted, &manifest).is_err());
    let mut altered = d.clone();
    altered.groups[0] += 1;
    assert!(occam_vk_replay::validate_contract(&altered, &manifest).is_err());
    let mut altered = d.clone();
    altered.accesses[1].size -= 4;
    assert!(occam_vk_replay::validate_contract(&altered, &manifest).is_err());
    let mut unknown = d.clone();
    unknown.spirv[2] ^= 1;
    assert!(occam_vk_replay::validate_contract(&unknown, &manifest).is_err());
    let mut unknown = manifest.clone();
    unknown["count_scale"] = serde_json::json!(8);
    assert!(occam_vk_replay::validate_contract(&d, &unknown).is_err());
    Ok(())
}

#[test]
#[ignore = "requires real capture at OCCAM_REPLAY_DB and a reserved Vulkan GPU slot"]
fn real_capture_and_deliberate_output_mismatch() -> anyhow::Result<()> {
    let path = std::env::var("OCCAM_REPLAY_DB")?;
    let store = occam_vk_store::Store::read(&path)?;
    let ids = store
        .db
        .prepare("SELECT id FROM dispatches ORDER BY id")?
        .query_map([], |r| r.get::<_, i64>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    assert!(!ids.is_empty());
    for id in &ids {
        occam_vk_replay::verify(std::path::Path::new(&path), *id)?;
        println!("dispatch {id}: byte-exact PASS");
    }
    let mut d = store.dispatch(ids[0])?;
    let original = d.clone();
    let id = ids[0];
    let negative = std::env::temp_dir().join(format!(
        "occam-vk-replay-negative-{}-{}.sqlite",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    std::fs::copy(&path, &negative)?;
    let edited = occam_vk_store::Store::open(&negative)?;
    let write = d.accesses.iter().position(|a| a.write).unwrap();
    let ordinal = i64::try_from(write)?;
    let expected = d.accesses[write].after.as_mut().unwrap();
    expected[0] ^= 1;
    let key = edited.blob(expected)?;
    edited.db.execute(
        "UPDATE accesses SET after_hash=? WHERE dispatch=? AND ordinal=?",
        rusqlite::params![key, id, ordinal],
    )?;
    let exported = occam_vk_replay::replay(&negative, id)?;
    occam_vk_replay::compare(&original, &exported)?;
    let error = occam_vk_replay::verify(&negative, id).unwrap_err();
    assert!(format!("{error:#}").contains("output mismatch"));
    edited
        .db
        .execute("UPDATE accesses SET after_hash=NULL WHERE dispatch=?", [id])?;
    assert_eq!(exported, occam_vk_replay::replay(&negative, id)?);
    assert!(occam_vk_replay::verify(&negative, id).is_err());
    let mut input = original.accesses[0].before.clone().unwrap();
    input[0] ^= 1;
    let key = edited.blob(&input)?;
    edited.db.execute(
        "UPDATE accesses SET before_hash=? WHERE dispatch=? AND ordinal=0",
        rusqlite::params![key, id],
    )?;
    let changed = occam_vk_replay::replay(&negative, id)?;
    assert_eq!(changed[write].bytes[0], exported[write].bytes[0] ^ 1);
    assert_eq!(changed[write].bytes[1..], exported[write].bytes[1..]);
    drop(edited);
    std::fs::remove_file(negative)?;
    Ok(())
}
