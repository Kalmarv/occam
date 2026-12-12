//! Pure-CPU binary SPIR-V parser and opcode census.
//!
//! Extracts header metadata, entry points, execution models, capabilities,
//! extensions, descriptor set/binding layout hints, push-constant hints,
//! register/stack/LMEM/SMEM risk counters, and a full opcode histogram.

use anyhow::{bail, ensure, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

pub const SPIRV_MAGIC: u32 = 0x0723_0203;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryPointInfo {
    pub execution_model: u32,
    pub stage: String,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DescriptorBindingHint {
    pub set: u32,
    pub binding: u32,
    pub storage_class: u32,
    pub kind: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PressureIndicators {
    pub function_calls: u32,
    pub loops: u32,
    pub selections: u32,
    pub branches: u32,
    pub phis: u32,
    pub atomics: u32,
    pub image_ops: u32,
    pub barriers: u32,
    pub bda_ops: u32,
    pub function_vars: u32,
    pub private_vars: u32,
    pub workgroup_vars: u32,
    pub push_constant_vars: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpcodeCount {
    pub opcode: u16,
    pub name: String,
    pub count: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SpirvCensus {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// SHA-256 of the module bytes.
    pub sha256: String,
    pub size_bytes: usize,
    pub word_count: usize,
    pub instruction_count: u32,
    pub version_major: u8,
    pub version_minor: u8,
    pub generator: u32,
    pub bound: u32,
    pub entry_points: Vec<EntryPointInfo>,
    pub capabilities: Vec<String>,
    pub extensions: Vec<String>,
    pub descriptor_bindings: Vec<DescriptorBindingHint>,
    pub indicators: PressureIndicators,
    pub opcodes: Vec<OpcodeCount>,
}

pub fn bytes_to_words(bytes: &[u8]) -> Result<Vec<u32>> {
    ensure!(
        bytes.len() >= 20 && bytes.len().is_multiple_of(4),
        "invalid SPIR-V byte length {} (must be >= 20 and multiple of 4)",
        bytes.len()
    );
    let mut words = Vec::with_capacity(bytes.len() / 4);
    for chunk in bytes.chunks_exact(4) {
        words.push(u32::from_le_bytes(chunk.try_into().unwrap()));
    }
    if words[0] != SPIRV_MAGIC {
        if words[0].swap_bytes() == SPIRV_MAGIC {
            for w in &mut words {
                *w = w.swap_bytes();
            }
        } else {
            bail!(
                "invalid SPIR-V magic 0x{:08x} (expected 0x{:08x})",
                words[0],
                SPIRV_MAGIC
            );
        }
    }
    Ok(words)
}

pub fn analyze_bytes(bytes: &[u8], path: Option<String>) -> Result<SpirvCensus> {
    let words = bytes_to_words(bytes)?;
    analyze_words(&words, sha256_hex(bytes), bytes.len(), path)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn analyze_words(
    words: &[u32],
    sha256_hex: String,
    size_bytes: usize,
    path: Option<String>,
) -> Result<SpirvCensus> {
    ensure!(words.len() >= 5, "SPIR-V too short");
    ensure!(words[0] == SPIRV_MAGIC, "invalid SPIR-V magic");

    let version = words[1];
    let version_major = ((version >> 16) & 0xff) as u8;
    let version_minor = ((version >> 8) & 0xff) as u8;
    let generator = words[2];
    let bound = words[3];

    let mut entry_points = Vec::new();
    let mut capabilities = Vec::new();
    let mut extensions = Vec::new();
    let mut indicators = PressureIndicators::default();
    let mut opcode_counts: BTreeMap<u16, u32> = BTreeMap::new();

    // Track decorations & OpVariable storage classes to reconstruct descriptor layout hints.
    let mut sets: HashMap<u32, u32> = HashMap::new();
    let mut bindings: HashMap<u32, u32> = HashMap::new();
    let mut var_storage: HashMap<u32, u32> = HashMap::new();
    let mut var_type: HashMap<u32, u32> = HashMap::new();
    let mut ptr_pointee: HashMap<u32, u32> = HashMap::new();
    let mut type_kind: HashMap<u32, &'static str> = HashMap::new();

    let mut idx = 5usize;
    let mut instruction_count = 0u32;

    while idx < words.len() {
        let header = words[idx];
        let word_count = (header >> 16) as usize;
        let opcode = (header & 0xffff) as u16;
        ensure!(
            word_count >= 1 && idx + word_count <= words.len(),
            "truncated SPIR-V instruction at word {idx} (wc={word_count}, len={})",
            words.len()
        );
        let inst = &words[idx..idx + word_count];
        idx += word_count;
        instruction_count += 1;
        *opcode_counts.entry(opcode).or_default() += 1;

        match opcode {
            // OpExtension
            10 if inst.len() >= 2 => {
                extensions.push(decode_spirv_string(&inst[1..]));
            }
            // OpEntryPoint
            15 if inst.len() >= 4 => {
                let model = inst[1];
                let name = decode_spirv_string(&inst[3..]);
                entry_points.push(EntryPointInfo {
                    execution_model: model,
                    stage: execution_model_name(model).to_string(),
                    name,
                });
            }
            // OpCapability
            17 if inst.len() >= 2 => {
                capabilities.push(capability_name(inst[1]));
            }
            // OpTypeImage / OpTypeSampler / OpTypeSampledImage / OpTypeStruct / OpTypeRuntimeArray / OpTypeArray
            25 if inst.len() >= 2 => {
                type_kind.insert(inst[1], "image");
            }
            26 if inst.len() >= 2 => {
                type_kind.insert(inst[1], "sampler");
            }
            27 if inst.len() >= 2 => {
                type_kind.insert(inst[1], "sampled_image");
            }
            28 | 29 if inst.len() >= 3 => {
                if let Some(&inner) = type_kind.get(&inst[2]) {
                    type_kind.insert(inst[1], inner);
                }
            }
            30 if inst.len() >= 2 => {
                type_kind.insert(inst[1], "struct");
            }
            // OpTypePointer: [hdr, result_id, storage_class, pointee_type]
            32 if inst.len() >= 4 => {
                ptr_pointee.insert(inst[1], inst[3]);
                if inst[2] == 5349 {
                    // PhysicalStorageBuffer
                    indicators.bda_ops += 1;
                }
            }
            // OpFunctionCall
            57 => indicators.function_calls += 1,
            // OpVariable: [hdr, result_type, result_id, storage_class, ...]
            59 if inst.len() >= 4 => {
                let sc = inst[3];
                var_storage.insert(inst[2], sc);
                var_type.insert(inst[2], inst[1]);
                match sc {
                    4 => indicators.workgroup_vars += 1,      // Workgroup
                    6 => indicators.private_vars += 1,        // Private
                    7 => indicators.function_vars += 1,       // Function
                    9 => indicators.push_constant_vars += 1,  // PushConstant
                    5349 => indicators.bda_ops += 1,          // PhysicalStorageBuffer
                    _ => {}
                }
            }
            // OpDecorate: [hdr, target, decoration, literal...]
            71 if inst.len() >= 4 => match inst[2] {
                33 => {
                    bindings.insert(inst[1], inst[3]);
                }
                34 => {
                    sets.insert(inst[1], inst[3]);
                }
                _ => {}
            },
            // Image ops (OpSampledImage .. OpImageQueryLevels / OpImageRead / OpImageWrite / OpImageTexelPointer)
            86..=107 => indicators.image_ops += 1,
            // OpConvertUToPtr / OpConvertPtrToU
            117 | 120 => indicators.bda_ops += 1,
            // Barriers (OpControlBarrier, OpMemoryBarrier)
            224 | 225 => indicators.barriers += 1,
            // Atomics (OpAtomicLoad .. OpAtomicXor, plus float atomics)
            227..=244 | 6035..=6037 => indicators.atomics += 1,
            // Control flow
            245 => indicators.phis += 1,
            246 => indicators.loops += 1,
            247 => indicators.selections += 1,
            249..=251 => indicators.branches += 1,
            _ => {}
        }
    }

    let mut descriptor_bindings = Vec::new();
    for (&var_id, &binding) in &bindings {
        let set = sets.get(&var_id).copied().unwrap_or(0);
        let sc = var_storage.get(&var_id).copied().unwrap_or(0);
        let pointee = var_type
            .get(&var_id)
            .and_then(|t| ptr_pointee.get(t))
            .and_then(|pt| type_kind.get(pt))
            .copied();
        let kind = match (sc, pointee) {
            (0, Some("sampler")) => "sampler",
            (0, Some("sampled_image")) => "combined_image_sampler",
            (0, Some("image")) => "sampled_or_storage_image",
            (2, _) => "uniform_buffer",
            (12, _) => "storage_buffer",
            _ => "storage_buffer",
        };
        descriptor_bindings.push(DescriptorBindingHint {
            set,
            binding,
            storage_class: sc,
            kind: kind.to_string(),
        });
    }
    descriptor_bindings.sort_by_key(|d| (d.set, d.binding));

    let mut opcodes: Vec<OpcodeCount> = opcode_counts
        .into_iter()
        .map(|(opcode, count)| OpcodeCount {
            opcode,
            name: opcode_name(opcode),
            count,
        })
        .collect();
    opcodes.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.opcode.cmp(&b.opcode)));

    Ok(SpirvCensus {
        path,
        sha256: sha256_hex,
        size_bytes,
        word_count: words.len(),
        instruction_count,
        version_major,
        version_minor,
        generator,
        bound,
        entry_points,
        capabilities,
        extensions,
        descriptor_bindings,
        indicators,
        opcodes,
    })
}

pub fn format_census_text(c: &SpirvCensus, top_opcodes: usize) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let label = c.path.as_deref().unwrap_or("<memory>");
    let stages: Vec<String> = c
        .entry_points
        .iter()
        .map(|e| format!("{}:{}", e.stage, e.name))
        .collect();
    let _ = writeln!(
        out,
        "SPV CENSUS | {} | sha256={}.. | SPIR-V {}.{} | {}B ({} words, {} insts)",
        label,
        &c.sha256[..c.sha256.len().min(12)],
        c.version_major,
        c.version_minor,
        c.size_bytes,
        c.word_count,
        c.instruction_count
    );
    let _ = writeln!(
        out,
        "  entries=[{}] caps={} exts={} bindings={}",
        stages.join(", "),
        c.capabilities.len(),
        c.extensions.len(),
        c.descriptor_bindings.len()
    );
    let ind = &c.indicators;
    let _ = writeln!(
        out,
        "  pressure: calls={} loops={} sel={} br={} phi={} atomics={} img={} barriers={} bda={} fn_vars={} priv_vars={} smem_vars={}",
        ind.function_calls,
        ind.loops,
        ind.selections,
        ind.branches,
        ind.phis,
        ind.atomics,
        ind.image_ops,
        ind.barriers,
        ind.bda_ops,
        ind.function_vars,
        ind.private_vars,
        ind.workgroup_vars
    );
    let top: Vec<String> = c
        .opcodes
        .iter()
        .take(top_opcodes)
        .map(|o| format!("{}={}", o.name, o.count))
        .collect();
    let _ = writeln!(out, "  top opcodes: {}", top.join(", "));
    out
}

fn decode_spirv_string(words: &[u32]) -> String {
    let mut bytes = Vec::new();
    for &w in words {
        for b in w.to_le_bytes() {
            if b == 0 {
                return String::from_utf8_lossy(&bytes).into_owned();
            }
            bytes.push(b);
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

pub fn execution_model_name(model: u32) -> &'static str {
    match model {
        0 => "vertex",
        1 => "tess_control",
        2 => "tess_eval",
        3 => "geometry",
        4 => "fragment",
        5 => "compute",
        6 => "kernel",
        5267 => "task_nv",
        5268 => "mesh_nv",
        5313 => "raygen",
        5314 => "intersection",
        5315 => "any_hit",
        5316 => "closest_hit",
        5317 => "miss",
        5318 => "callable",
        5364 => "task_ext",
        5365 => "mesh_ext",
        _ => "unknown",
    }
}

fn capability_name(cap: u32) -> String {
    match cap {
        0 => "Matrix",
        1 => "Shader",
        2 => "Geometry",
        3 => "Tessellation",
        4 => "Addresses",
        5 => "Linkage",
        6 => "Kernel",
        9 => "Float16",
        10 => "Float64",
        11 => "Int64",
        12 => "Int64Atomics",
        13 => "ImageBasic",
        22 => "Int16",
        23 => "TessellationPointSize",
        24 => "GeometryPointSize",
        25 => "ImageGatherExtended",
        27 => "StorageImageMultisample",
        28 => "UniformBufferArrayDynamicIndexing",
        29 => "SampledImageArrayDynamicIndexing",
        30 => "StorageBufferArrayDynamicIndexing",
        31 => "StorageImageArrayDynamicIndexing",
        32 => "ClipDistance",
        33 => "CullDistance",
        34 => "ImageCubeArray",
        35 => "SampleRateShading",
        39 => "Int8",
        40 => "InputAttachment",
        41 => "SparseResidency",
        42 => "MinLod",
        43 => "Sampled1D",
        44 => "Image1D",
        45 => "SampledCubeArray",
        46 => "SampledBuffer",
        47 => "ImageBuffer",
        48 => "ImageMSArray",
        49 => "StorageImageExtendedFormats",
        50 => "ImageQuery",
        51 => "DerivativeControl",
        52 => "InterpolationFunction",
        53 => "TransformFeedback",
        55 => "StorageImageReadWithoutFormat",
        56 => "StorageImageWriteWithoutFormat",
        57 => "MultiViewport",
        61 => "GroupNonUniform",
        62 => "GroupNonUniformVote",
        63 => "GroupNonUniformArithmetic",
        64 => "GroupNonUniformBallot",
        65 => "GroupNonUniformShuffle",
        66 => "GroupNonUniformShuffleRelative",
        67 => "GroupNonUniformClustered",
        68 => "GroupNonUniformQuad",
        4423 => "DemoteToHelperInvocation",
        4433 => "StorageBuffer16BitAccess",
        4434 => "UniformAndStorageBuffer16BitAccess",
        4439 => "StorageBuffer8BitAccess",
        4440 => "UniformAndStorageBuffer8BitAccess",
        4447 => "ShaderViewportIndexLayerEXT",
        5283 => "MeshShadingEXT",
        5301 => "ShaderNonUniform",
        5302 => "RuntimeDescriptorArray",
        5309 => "VulkanMemoryModel",
        5310 => "VulkanMemoryModelDeviceScope",
        5347 => "PhysicalStorageBufferAddresses",
        _ => return format!("Capability({cap})"),
    }
    .to_string()
}

pub fn opcode_name(op: u16) -> String {
    match op {
        0 => "OpNop",
        1 => "OpUndef",
        2 => "OpSourceContinued",
        3 => "OpSource",
        4 => "OpSourceExtension",
        5 => "OpName",
        6 => "OpMemberName",
        7 => "OpString",
        8 => "OpLine",
        10 => "OpExtension",
        11 => "OpExtInstImport",
        12 => "OpExtInst",
        14 => "OpMemoryModel",
        15 => "OpEntryPoint",
        16 => "OpExecutionMode",
        17 => "OpCapability",
        19 => "OpTypeVoid",
        20 => "OpTypeBool",
        21 => "OpTypeInt",
        22 => "OpTypeFloat",
        23 => "OpTypeVector",
        24 => "OpTypeMatrix",
        25 => "OpTypeImage",
        26 => "OpTypeSampler",
        27 => "OpTypeSampledImage",
        28 => "OpTypeArray",
        29 => "OpTypeRuntimeArray",
        30 => "OpTypeStruct",
        32 => "OpTypePointer",
        33 => "OpTypeFunction",
        39 => "OpTypeForwardPointer",
        41 => "OpConstantTrue",
        42 => "OpConstantFalse",
        43 => "OpConstant",
        44 => "OpConstantComposite",
        46 => "OpConstantNull",
        48 => "OpSpecConstantTrue",
        49 => "OpSpecConstantFalse",
        50 => "OpSpecConstant",
        51 => "OpSpecConstantComposite",
        52 => "OpSpecConstantOp",
        54 => "OpFunction",
        55 => "OpFunctionParameter",
        56 => "OpFunctionEnd",
        57 => "OpFunctionCall",
        59 => "OpVariable",
        60 => "OpImageTexelPointer",
        61 => "OpLoad",
        62 => "OpStore",
        63 => "OpCopyMemory",
        65 => "OpAccessChain",
        66 => "OpInBoundsAccessChain",
        67 => "OpPtrAccessChain",
        70 => "OpArrayLength",
        71 => "OpDecorate",
        72 => "OpMemberDecorate",
        79 => "OpVectorShuffle",
        80 => "OpCompositeConstruct",
        81 => "OpCompositeExtract",
        82 => "OpCompositeInsert",
        83 => "OpCopyObject",
        86 => "OpSampledImage",
        87 => "OpImageSampleImplicitLod",
        88 => "OpImageSampleExplicitLod",
        89 => "OpImageSampleDrefImplicitLod",
        90 => "OpImageSampleDrefExplicitLod",
        95 => "OpImageFetch",
        96 => "OpImageGather",
        97 => "OpImageDrefGather",
        98 => "OpImageRead",
        99 => "OpImageWrite",
        100 => "OpImage",
        103 => "OpImageQuerySizeLod",
        104 => "OpImageQuerySize",
        105 => "OpImageQueryLod",
        106 => "OpImageQueryLevels",
        107 => "OpImageQuerySamples",
        109 => "OpConvertFToU",
        110 => "OpConvertFToS",
        111 => "OpConvertSToF",
        112 => "OpConvertUToF",
        113 => "OpUConvert",
        114 => "OpSConvert",
        115 => "OpFConvert",
        117 => "OpConvertPtrToU",
        120 => "OpConvertUToPtr",
        124 => "OpBitcast",
        126 => "OpSNegate",
        127 => "OpFNegate",
        128 => "OpIAdd",
        129 => "OpFAdd",
        130 => "OpISub",
        131 => "OpFSub",
        132 => "OpIMul",
        133 => "OpFMul",
        134 => "OpUDiv",
        135 => "OpSDiv",
        136 => "OpFDiv",
        137 => "OpUMod",
        142 => "OpVectorTimesScalar",
        148 => "OpDot",
        164 => "OpLogicalEqual",
        165 => "OpLogicalNotEqual",
        166 => "OpLogicalOr",
        167 => "OpLogicalAnd",
        168 => "OpLogicalNot",
        169 => "OpSelect",
        170 => "OpIEqual",
        171 => "OpINotEqual",
        172 => "OpUGreaterThan",
        173 => "OpSGreaterThan",
        174 => "OpUGreaterThanEqual",
        175 => "OpSGreaterThanEqual",
        176 => "OpULessThan",
        177 => "OpSLessThan",
        178 => "OpULessThanEqual",
        179 => "OpSLessThanEqual",
        180 => "OpFOrdEqual",
        182 => "OpFOrdNotEqual",
        184 => "OpFOrdLessThan",
        186 => "OpFOrdGreaterThan",
        188 => "OpFOrdLessThanEqual",
        190 => "OpFOrdGreaterThanEqual",
        194 => "OpShiftRightLogical",
        195 => "OpShiftRightArithmetic",
        196 => "OpShiftLeftLogical",
        197 => "OpBitwiseOr",
        198 => "OpBitwiseXor",
        199 => "OpBitwiseAnd",
        200 => "OpNot",
        201 => "OpBitFieldInsert",
        202 => "OpBitFieldSExtract",
        203 => "OpBitFieldUExtract",
        204 => "OpBitReverse",
        205 => "OpBitCount",
        207 => "OpDPdx",
        208 => "OpDPdy",
        209 => "OpFwidth",
        224 => "OpControlBarrier",
        225 => "OpMemoryBarrier",
        227 => "OpAtomicLoad",
        228 => "OpAtomicStore",
        229 => "OpAtomicExchange",
        230 => "OpAtomicCompareExchange",
        234 => "OpAtomicIAdd",
        235 => "OpAtomicISub",
        236 => "OpAtomicSMin",
        237 => "OpAtomicUMin",
        238 => "OpAtomicSMax",
        239 => "OpAtomicUMax",
        240 => "OpAtomicAnd",
        241 => "OpAtomicOr",
        242 => "OpAtomicXor",
        245 => "OpPhi",
        246 => "OpLoopMerge",
        247 => "OpSelectionMerge",
        248 => "OpLabel",
        249 => "OpBranch",
        250 => "OpBranchConditional",
        251 => "OpSwitch",
        252 => "OpKill",
        253 => "OpReturn",
        254 => "OpReturnValue",
        255 => "OpUnreachable",
        332 => "OpCopyLogical",
        335 => "OpGroupNonUniformBallot",
        339 => "OpGroupNonUniformBroadcastFirst",
        345 => "OpGroupNonUniformShuffle",
        4416 => "OpTerminateInvocation",
        5294 => "OpEmitMeshTasksEXT",
        5295 => "OpSetMeshOutputsEXT",
        _ => return format!("Op#{op}"),
    }
    .to_string()
}
