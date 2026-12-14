//! Pure-Rust SPIR-V 1.3 compute shader generator for the 4 synthetic GPU hardware proofs:
//! - `alu`: FP32 FMA compute-bound kernel
//! - `gddr7` / `pcie`: coalesced 128-bit (`uvec4`) streaming read kernel (run on VRAM or host DDR5)
//! - `lmem`: dynamically-indexed 256-element `Function`-array kernel forcing Local Memory spills

/// Encodes a SPIR-V instruction word `(word_count << 16) | opcode` followed by operands.
struct SpvBuilder {
    next_id: u32,
    cap_ext: Vec<u32>,
    entry_exec: Vec<u32>,
    decorations: Vec<u32>,
    types_consts: Vec<u32>,
    body: Vec<u32>,
}

// Selected SPIR-V 1.3 opcodes
const OP_CAPABILITY: u16 = 17;
const OP_MEMORY_MODEL: u16 = 14;
const OP_ENTRY_POINT: u16 = 15;
const OP_EXECUTION_MODE: u16 = 16;
const OP_DECORATE: u16 = 71;
const OP_MEMBER_DECORATE: u16 = 72;
const OP_TYPE_VOID: u16 = 19;
const OP_TYPE_BOOL: u16 = 20;
const OP_TYPE_INT: u16 = 21;
const OP_TYPE_FLOAT: u16 = 22;
const OP_TYPE_VECTOR: u16 = 23;
const OP_TYPE_ARRAY: u16 = 28;
const OP_TYPE_RUNTIME_ARRAY: u16 = 29;
const OP_TYPE_STRUCT: u16 = 30;
const OP_TYPE_POINTER: u16 = 32;
const OP_TYPE_FUNCTION: u16 = 33;
const OP_CONSTANT: u16 = 43;
const OP_VARIABLE: u16 = 59;
const OP_FUNCTION: u16 = 54;
const OP_FUNCTION_END: u16 = 56;
const OP_LABEL: u16 = 248;
const OP_BRANCH: u16 = 249;
const OP_BRANCH_CONDITIONAL: u16 = 250;
const OP_LOOP_MERGE: u16 = 246;
const OP_RETURN: u16 = 253;
const OP_LOAD: u16 = 61;
const OP_STORE: u16 = 62;
const OP_ACCESS_CHAIN: u16 = 65;
const OP_COMPOSITE_EXTRACT: u16 = 81;
const OP_CONVERT_U_TO_F: u16 = 112;
const OP_BITCAST: u16 = 124;
const OP_I_ADD: u16 = 128;
const OP_F_ADD: u16 = 129;
const OP_I_MUL: u16 = 132;
const OP_F_MUL: u16 = 133;
const OP_SHIFT_LEFT_LOGICAL: u16 = 196;
const OP_BITWISE_XOR: u16 = 198;
const OP_BITWISE_AND: u16 = 199;
const OP_U_LESS_THAN: u16 = 176;

// Storage classes
const SC_INPUT: u32 = 1;
const SC_FUNCTION: u32 = 7;
const SC_PUSH_CONSTANT: u32 = 9;
const SC_STORAGE_BUFFER: u32 = 12;

// Decorations
const DEC_BLOCK: u32 = 2;
const DEC_ARRAY_STRIDE: u32 = 6;
const DEC_BUILTIN: u32 = 11;
const DEC_BINDING: u32 = 33;
const DEC_DESCRIPTOR_SET: u32 = 34;
const DEC_OFFSET: u32 = 35;

const BUILTIN_GLOBAL_INVOCATION_ID: u32 = 28;
const EXEC_MODEL_GL_COMPUTE: u32 = 5;
const EXEC_MODE_LOCAL_SIZE: u32 = 17;

impl SpvBuilder {
    fn new() -> Self {
        let mut b = Self {
            next_id: 1,
            cap_ext: Vec::new(),
            entry_exec: Vec::new(),
            decorations: Vec::new(),
            types_consts: Vec::new(),
            body: Vec::new(),
        };
        // OpCapability Shader (1)
        emit(&mut b.cap_ext, OP_CAPABILITY, &[1]);
        // OpMemoryModel Logical (0) GLSL450 (1)
        emit(&mut b.cap_ext, OP_MEMORY_MODEL, &[0, 1]);
        b
    }

    fn id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn decorate(&mut self, target: u32, dec: u32, extra: &[u32]) {
        let mut ops = vec![target, dec];
        ops.extend_from_slice(extra);
        emit(&mut self.decorations, OP_DECORATE, &ops);
    }

    fn member_decorate(&mut self, target: u32, member: u32, dec: u32, extra: &[u32]) {
        let mut ops = vec![target, member, dec];
        ops.extend_from_slice(extra);
        emit(&mut self.decorations, OP_MEMBER_DECORATE, &ops);
    }

    fn entry_point(&mut self, func_id: u32, name: &str, interfaces: &[u32]) {
        let mut ops = vec![EXEC_MODEL_GL_COMPUTE, func_id];
        ops.extend(encode_str(name));
        ops.extend_from_slice(interfaces);
        emit(&mut self.entry_exec, OP_ENTRY_POINT, &ops);
    }

    fn local_size(&mut self, func_id: u32, x: u32, y: u32, z: u32) {
        emit(
            &mut self.entry_exec,
            OP_EXECUTION_MODE,
            &[func_id, EXEC_MODE_LOCAL_SIZE, x, y, z],
        );
    }

    fn finish(self) -> Vec<u32> {
        let mut words = Vec::with_capacity(
            5 + self.cap_ext.len()
                + self.entry_exec.len()
                + self.decorations.len()
                + self.types_consts.len()
                + self.body.len(),
        );
        words.push(0x0723_0203); // Magic
        words.push(0x0001_0300); // SPIR-V 1.3
        words.push(0); // Generator
        words.push(self.next_id); // Bound
        words.push(0); // Schema
        words.extend(self.cap_ext);
        words.extend(self.entry_exec);
        words.extend(self.decorations);
        words.extend(self.types_consts);
        words.extend(self.body);
        words
    }
}

fn emit(out: &mut Vec<u32>, opcode: u16, operands: &[u32]) {
    let wc = (operands.len() + 1) as u32;
    out.push((wc << 16) | opcode as u32);
    out.extend_from_slice(operands);
}

fn encode_str(s: &str) -> Vec<u32> {
    let mut bytes = s.as_bytes().to_vec();
    bytes.push(0);
    while !bytes.len().is_multiple_of(4) {
        bytes.push(0);
    }
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

/// PushConstant struct shared by all 4 synthetic shaders: `{ iters: u32, mask: u32, stride: u32, seed: u32 }`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SynthPushConstants {
    pub iters: u32,
    pub mask: u32,
    pub stride: u32,
    pub seed: u32,
}

struct CommonIds {
    t_void: u32,
    t_bool: u32,
    t_u32: u32,
    t_fn_void: u32,
    t_ptr_in_u32: u32,
    t_ptr_pc_u32: u32,
    t_ptr_sb_u32: u32,
    t_ptr_fn_u32: u32,
    c_u32_0: u32,
    c_u32_1: u32,
    c_u32_2: u32,
    c_u32_3: u32,
    v_gid: u32,
    v_pc: u32,
    v_out: u32,
    fn_main: u32,
}

fn emit_common(b: &mut SpvBuilder, out_binding: u32, local_x: u32) -> CommonIds {
    let t_void = b.id();
    emit(&mut b.types_consts, OP_TYPE_VOID, &[t_void]);
    let t_bool = b.id();
    emit(&mut b.types_consts, OP_TYPE_BOOL, &[t_bool]);
    let t_u32 = b.id();
    emit(&mut b.types_consts, OP_TYPE_INT, &[t_u32, 32, 0]);
    let t_uvec3 = b.id();
    emit(&mut b.types_consts, OP_TYPE_VECTOR, &[t_uvec3, t_u32, 3]);
    let t_fn_void = b.id();
    emit(&mut b.types_consts, OP_TYPE_FUNCTION, &[t_fn_void, t_void]);

    let t_ptr_in_uvec3 = b.id();
    emit(
        &mut b.types_consts,
        OP_TYPE_POINTER,
        &[t_ptr_in_uvec3, SC_INPUT, t_uvec3],
    );
    let t_ptr_in_u32 = b.id();
    emit(
        &mut b.types_consts,
        OP_TYPE_POINTER,
        &[t_ptr_in_u32, SC_INPUT, t_u32],
    );
    let t_ptr_pc_u32 = b.id();
    emit(
        &mut b.types_consts,
        OP_TYPE_POINTER,
        &[t_ptr_pc_u32, SC_PUSH_CONSTANT, t_u32],
    );
    let t_ptr_sb_u32 = b.id();
    emit(
        &mut b.types_consts,
        OP_TYPE_POINTER,
        &[t_ptr_sb_u32, SC_STORAGE_BUFFER, t_u32],
    );
    let t_ptr_fn_u32 = b.id();
    emit(
        &mut b.types_consts,
        OP_TYPE_POINTER,
        &[t_ptr_fn_u32, SC_FUNCTION, t_u32],
    );

    let c_u32_0 = b.id();
    emit(&mut b.types_consts, OP_CONSTANT, &[t_u32, c_u32_0, 0]);
    let c_u32_1 = b.id();
    emit(&mut b.types_consts, OP_CONSTANT, &[t_u32, c_u32_1, 1]);
    let c_u32_2 = b.id();
    emit(&mut b.types_consts, OP_CONSTANT, &[t_u32, c_u32_2, 2]);
    let c_u32_3 = b.id();
    emit(&mut b.types_consts, OP_CONSTANT, &[t_u32, c_u32_3, 3]);

    // BuiltIn GlobalInvocationId
    let v_gid = b.id();
    emit(
        &mut b.types_consts,
        OP_VARIABLE,
        &[t_ptr_in_uvec3, v_gid, SC_INPUT],
    );
    b.decorate(v_gid, DEC_BUILTIN, &[BUILTIN_GLOBAL_INVOCATION_ID]);

    // PushConstant struct { u32 iters, mask, stride, seed }
    let t_pc_struct = b.id();
    emit(
        &mut b.types_consts,
        OP_TYPE_STRUCT,
        &[t_pc_struct, t_u32, t_u32, t_u32, t_u32],
    );
    b.decorate(t_pc_struct, DEC_BLOCK, &[]);
    b.member_decorate(t_pc_struct, 0, DEC_OFFSET, &[0]);
    b.member_decorate(t_pc_struct, 1, DEC_OFFSET, &[4]);
    b.member_decorate(t_pc_struct, 2, DEC_OFFSET, &[8]);
    b.member_decorate(t_pc_struct, 3, DEC_OFFSET, &[12]);
    let t_ptr_pc = b.id();
    emit(
        &mut b.types_consts,
        OP_TYPE_POINTER,
        &[t_ptr_pc, SC_PUSH_CONSTANT, t_pc_struct],
    );
    let v_pc = b.id();
    emit(
        &mut b.types_consts,
        OP_VARIABLE,
        &[t_ptr_pc, v_pc, SC_PUSH_CONSTANT],
    );

    // Output u32[] StorageBuffer at (set=0, binding=out_binding)
    let t_rt_u32 = b.id();
    emit(
        &mut b.types_consts,
        OP_TYPE_RUNTIME_ARRAY,
        &[t_rt_u32, t_u32],
    );
    b.decorate(t_rt_u32, DEC_ARRAY_STRIDE, &[4]);
    let t_out_struct = b.id();
    emit(
        &mut b.types_consts,
        OP_TYPE_STRUCT,
        &[t_out_struct, t_rt_u32],
    );
    b.decorate(t_out_struct, DEC_BLOCK, &[]);
    b.member_decorate(t_out_struct, 0, DEC_OFFSET, &[0]);
    let t_ptr_out = b.id();
    emit(
        &mut b.types_consts,
        OP_TYPE_POINTER,
        &[t_ptr_out, SC_STORAGE_BUFFER, t_out_struct],
    );
    let v_out = b.id();
    emit(
        &mut b.types_consts,
        OP_VARIABLE,
        &[t_ptr_out, v_out, SC_STORAGE_BUFFER],
    );
    b.decorate(v_out, DEC_DESCRIPTOR_SET, &[0]);
    b.decorate(v_out, DEC_BINDING, &[out_binding]);

    let fn_main = b.id();
    b.entry_point(fn_main, "main", &[v_gid]);
    b.local_size(fn_main, local_x, 1, 1);

    CommonIds {
        t_void,
        t_bool,
        t_u32,
        t_fn_void,
        t_ptr_in_u32,
        t_ptr_pc_u32,
        t_ptr_sb_u32,
        t_ptr_fn_u32,
        c_u32_0,
        c_u32_1,
        c_u32_2,
        c_u32_3,
        v_gid,
        v_pc,
        v_out,
        fn_main,
    }
}

fn load_u32_field(b: &mut SpvBuilder, c: &CommonIds, base: u32, ptr_ty: u32, idx: u32) -> u32 {
    let p = b.id();
    emit(&mut b.body, OP_ACCESS_CHAIN, &[ptr_ty, p, base, idx]);
    let v = b.id();
    emit(&mut b.body, OP_LOAD, &[c.t_u32, v, p]);
    v
}

/// Kernel 1: ALU / FP32 FMA compute-bound kernel (set=0, binding=0 is output `u32[]`).
pub fn build_alu_spv() -> Vec<u32> {
    let mut b = SpvBuilder::new();
    let c = emit_common(&mut b, 0, 256);

    let t_f32 = b.id();
    emit(&mut b.types_consts, OP_TYPE_FLOAT, &[t_f32, 32]);
    let t_ptr_fn_f32 = b.id();
    emit(
        &mut b.types_consts,
        OP_TYPE_POINTER,
        &[t_ptr_fn_f32, SC_FUNCTION, t_f32],
    );

    let cf = |b: &mut SpvBuilder, v: f32| -> u32 {
        let id = b.id();
        emit(&mut b.types_consts, OP_CONSTANT, &[t_f32, id, v.to_bits()]);
        id
    };
    let c_mul1 = cf(&mut b, 1.000_000_1);
    let c_add1 = cf(&mut b, 0.371_923);
    let c_mul2 = cf(&mut b, 0.999_999_7);
    let c_add2 = cf(&mut b, 0.618_034);
    let c_mul3 = cf(&mut b, 1.000_000_4);
    let c_add3 = cf(&mut b, 0.271_828);
    let c_mul4 = cf(&mut b, 0.999_999_3);
    let c_add4 = cf(&mut b, 0.141_593);

    emit(
        &mut b.body,
        OP_FUNCTION,
        &[c.t_void, c.fn_main, 0, c.t_fn_void],
    );
    let lbl_entry = b.id();
    emit(&mut b.body, OP_LABEL, &[lbl_entry]);

    // Function-scope locals MUST come right after entry label
    let v_i = b.id();
    emit(
        &mut b.body,
        OP_VARIABLE,
        &[c.t_ptr_fn_u32, v_i, SC_FUNCTION],
    );
    let v_a = b.id();
    emit(&mut b.body, OP_VARIABLE, &[t_ptr_fn_f32, v_a, SC_FUNCTION]);
    let v_b = b.id();
    emit(&mut b.body, OP_VARIABLE, &[t_ptr_fn_f32, v_b, SC_FUNCTION]);
    let v_c = b.id();
    emit(&mut b.body, OP_VARIABLE, &[t_ptr_fn_f32, v_c, SC_FUNCTION]);
    let v_d = b.id();
    emit(&mut b.body, OP_VARIABLE, &[t_ptr_fn_f32, v_d, SC_FUNCTION]);

    let gid = load_u32_field(&mut b, &c, c.v_gid, c.t_ptr_in_u32, c.c_u32_0);
    let iters = load_u32_field(&mut b, &c, c.v_pc, c.t_ptr_pc_u32, c.c_u32_0);
    let mask = load_u32_field(&mut b, &c, c.v_pc, c.t_ptr_pc_u32, c.c_u32_1);
    let seed = load_u32_field(&mut b, &c, c.v_pc, c.t_ptr_pc_u32, c.c_u32_3);

    let init_u = b.id();
    emit(&mut b.body, OP_BITWISE_XOR, &[c.t_u32, init_u, gid, seed]);
    let init_f = b.id();
    emit(&mut b.body, OP_CONVERT_U_TO_F, &[t_f32, init_f, init_u]);
    let init_b = b.id();
    emit(&mut b.body, OP_F_ADD, &[t_f32, init_b, init_f, c_add1]);
    let init_c = b.id();
    emit(&mut b.body, OP_F_ADD, &[t_f32, init_c, init_b, c_add2]);
    let init_d = b.id();
    emit(&mut b.body, OP_F_ADD, &[t_f32, init_d, init_c, c_add3]);

    emit(&mut b.body, OP_STORE, &[v_i, c.c_u32_0]);
    emit(&mut b.body, OP_STORE, &[v_a, init_f]);
    emit(&mut b.body, OP_STORE, &[v_b, init_b]);
    emit(&mut b.body, OP_STORE, &[v_c, init_c]);
    emit(&mut b.body, OP_STORE, &[v_d, init_d]);

    let lbl_head = b.id();
    let lbl_body = b.id();
    let lbl_cont = b.id();
    let lbl_merge = b.id();
    emit(&mut b.body, OP_BRANCH, &[lbl_head]);

    emit(&mut b.body, OP_LABEL, &[lbl_head]);
    let cur_i = b.id();
    emit(&mut b.body, OP_LOAD, &[c.t_u32, cur_i, v_i]);
    let cond = b.id();
    emit(&mut b.body, OP_U_LESS_THAN, &[c.t_bool, cond, cur_i, iters]);
    emit(&mut b.body, OP_LOOP_MERGE, &[lbl_merge, lbl_cont, 0]);
    emit(
        &mut b.body,
        OP_BRANCH_CONDITIONAL,
        &[cond, lbl_body, lbl_merge],
    );

    emit(&mut b.body, OP_LABEL, &[lbl_body]);
    let mut a = b.id();
    emit(&mut b.body, OP_LOAD, &[t_f32, a, v_a]);
    let mut bv = b.id();
    emit(&mut b.body, OP_LOAD, &[t_f32, bv, v_b]);
    let mut cv = b.id();
    emit(&mut b.body, OP_LOAD, &[t_f32, cv, v_c]);
    let mut dv = b.id();
    emit(&mut b.body, OP_LOAD, &[t_f32, dv, v_d]);

    // 4 unrolled rounds x 4 independent FMA chains = 32 FP32 ops per iteration!
    for _ in 0..4 {
        let m1 = b.id();
        emit(&mut b.body, OP_F_MUL, &[t_f32, m1, a, c_mul1]);
        let a2 = b.id();
        emit(&mut b.body, OP_F_ADD, &[t_f32, a2, m1, c_add1]);
        a = a2;

        let m2 = b.id();
        emit(&mut b.body, OP_F_MUL, &[t_f32, m2, bv, c_mul2]);
        let b2 = b.id();
        emit(&mut b.body, OP_F_ADD, &[t_f32, b2, m2, c_add2]);
        bv = b2;

        let m3 = b.id();
        emit(&mut b.body, OP_F_MUL, &[t_f32, m3, cv, c_mul3]);
        let c2 = b.id();
        emit(&mut b.body, OP_F_ADD, &[t_f32, c2, m3, c_add3]);
        cv = c2;

        let m4 = b.id();
        emit(&mut b.body, OP_F_MUL, &[t_f32, m4, dv, c_mul4]);
        let d2 = b.id();
        emit(&mut b.body, OP_F_ADD, &[t_f32, d2, m4, c_add4]);
        dv = d2;
    }

    emit(&mut b.body, OP_STORE, &[v_a, a]);
    emit(&mut b.body, OP_STORE, &[v_b, bv]);
    emit(&mut b.body, OP_STORE, &[v_c, cv]);
    emit(&mut b.body, OP_STORE, &[v_d, dv]);
    emit(&mut b.body, OP_BRANCH, &[lbl_cont]);

    emit(&mut b.body, OP_LABEL, &[lbl_cont]);
    let next_i = b.id();
    emit(&mut b.body, OP_I_ADD, &[c.t_u32, next_i, cur_i, c.c_u32_1]);
    emit(&mut b.body, OP_STORE, &[v_i, next_i]);
    emit(&mut b.body, OP_BRANCH, &[lbl_head]);

    emit(&mut b.body, OP_LABEL, &[lbl_merge]);
    let fa = b.id();
    emit(&mut b.body, OP_LOAD, &[t_f32, fa, v_a]);
    let fb = b.id();
    emit(&mut b.body, OP_LOAD, &[t_f32, fb, v_b]);
    let fc = b.id();
    emit(&mut b.body, OP_LOAD, &[t_f32, fc, v_c]);
    let fd = b.id();
    emit(&mut b.body, OP_LOAD, &[t_f32, fd, v_d]);
    let s1 = b.id();
    emit(&mut b.body, OP_F_ADD, &[t_f32, s1, fa, fb]);
    let s2 = b.id();
    emit(&mut b.body, OP_F_ADD, &[t_f32, s2, fc, fd]);
    let s3 = b.id();
    emit(&mut b.body, OP_F_ADD, &[t_f32, s3, s1, s2]);
    let out_u = b.id();
    emit(&mut b.body, OP_BITCAST, &[c.t_u32, out_u, s3]);
    let out_idx = b.id();
    emit(&mut b.body, OP_BITWISE_AND, &[c.t_u32, out_idx, gid, mask]);
    let out_ptr = b.id();
    emit(
        &mut b.body,
        OP_ACCESS_CHAIN,
        &[c.t_ptr_sb_u32, out_ptr, c.v_out, c.c_u32_0, out_idx],
    );
    emit(&mut b.body, OP_STORE, &[out_ptr, out_u]);
    emit(&mut b.body, OP_RETURN, &[]);
    emit(&mut b.body, OP_FUNCTION_END, &[]);
    b.finish()
}

/// 2 & 3. Coalesced 128-bit (`uvec4`) streaming memory kernel.
/// - Binding 0: input `uvec4[]` StorageBuffer (either `DEVICE_LOCAL` VRAM for GDDR7 proof, or `VK_EXT_external_memory_host` DDR5 for PCIe proof)
/// - Binding 1: output `u32[]` sink StorageBuffer (written once after loop)
pub fn build_stream_uvec4_spv() -> Vec<u32> {
    let mut b = SpvBuilder::new();
    let c = emit_common(&mut b, 1, 256);

    let t_uvec4 = b.id();
    emit(&mut b.types_consts, OP_TYPE_VECTOR, &[t_uvec4, c.t_u32, 4]);
    let t_rt_uvec4 = b.id();
    emit(
        &mut b.types_consts,
        OP_TYPE_RUNTIME_ARRAY,
        &[t_rt_uvec4, t_uvec4],
    );
    b.decorate(t_rt_uvec4, DEC_ARRAY_STRIDE, &[16]);
    let t_in_struct = b.id();
    emit(
        &mut b.types_consts,
        OP_TYPE_STRUCT,
        &[t_in_struct, t_rt_uvec4],
    );
    b.decorate(t_in_struct, DEC_BLOCK, &[]);
    b.member_decorate(t_in_struct, 0, DEC_OFFSET, &[0]);
    let t_ptr_in_sb = b.id();
    emit(
        &mut b.types_consts,
        OP_TYPE_POINTER,
        &[t_ptr_in_sb, SC_STORAGE_BUFFER, t_in_struct],
    );
    let t_ptr_sb_uvec4 = b.id();
    emit(
        &mut b.types_consts,
        OP_TYPE_POINTER,
        &[t_ptr_sb_uvec4, SC_STORAGE_BUFFER, t_uvec4],
    );
    let v_in = b.id();
    emit(
        &mut b.types_consts,
        OP_VARIABLE,
        &[t_ptr_in_sb, v_in, SC_STORAGE_BUFFER],
    );
    b.decorate(v_in, DEC_DESCRIPTOR_SET, &[0]);
    b.decorate(v_in, DEC_BINDING, &[0]);

    let c_sink_mask = b.id();
    emit(
        &mut b.types_consts,
        OP_CONSTANT,
        &[c.t_u32, c_sink_mask, 1023],
    );

    emit(
        &mut b.body,
        OP_FUNCTION,
        &[c.t_void, c.fn_main, 0, c.t_fn_void],
    );
    let lbl_entry = b.id();
    emit(&mut b.body, OP_LABEL, &[lbl_entry]);

    let v_i = b.id();
    emit(
        &mut b.body,
        OP_VARIABLE,
        &[c.t_ptr_fn_u32, v_i, SC_FUNCTION],
    );
    let v_idx = b.id();
    emit(
        &mut b.body,
        OP_VARIABLE,
        &[c.t_ptr_fn_u32, v_idx, SC_FUNCTION],
    );
    let v_acc = b.id();
    emit(
        &mut b.body,
        OP_VARIABLE,
        &[c.t_ptr_fn_u32, v_acc, SC_FUNCTION],
    );

    let gid = load_u32_field(&mut b, &c, c.v_gid, c.t_ptr_in_u32, c.c_u32_0);
    let iters = load_u32_field(&mut b, &c, c.v_pc, c.t_ptr_pc_u32, c.c_u32_0);
    let mask = load_u32_field(&mut b, &c, c.v_pc, c.t_ptr_pc_u32, c.c_u32_1);
    let stride = load_u32_field(&mut b, &c, c.v_pc, c.t_ptr_pc_u32, c.c_u32_2);
    let seed = load_u32_field(&mut b, &c, c.v_pc, c.t_ptr_pc_u32, c.c_u32_3);

    let start_idx_raw = b.id();
    emit(&mut b.body, OP_I_ADD, &[c.t_u32, start_idx_raw, gid, seed]);
    let start_idx = b.id();
    emit(
        &mut b.body,
        OP_BITWISE_AND,
        &[c.t_u32, start_idx, start_idx_raw, mask],
    );

    emit(&mut b.body, OP_STORE, &[v_i, c.c_u32_0]);
    emit(&mut b.body, OP_STORE, &[v_idx, start_idx]);
    emit(&mut b.body, OP_STORE, &[v_acc, c.c_u32_0]);

    let lbl_head = b.id();
    let lbl_body = b.id();
    let lbl_cont = b.id();
    let lbl_merge = b.id();
    emit(&mut b.body, OP_BRANCH, &[lbl_head]);

    emit(&mut b.body, OP_LABEL, &[lbl_head]);
    let cur_i = b.id();
    emit(&mut b.body, OP_LOAD, &[c.t_u32, cur_i, v_i]);
    let cond = b.id();
    emit(&mut b.body, OP_U_LESS_THAN, &[c.t_bool, cond, cur_i, iters]);
    emit(&mut b.body, OP_LOOP_MERGE, &[lbl_merge, lbl_cont, 0]);
    emit(
        &mut b.body,
        OP_BRANCH_CONDITIONAL,
        &[cond, lbl_body, lbl_merge],
    );

    emit(&mut b.body, OP_LABEL, &[lbl_body]);
    let mut idx = b.id();
    emit(&mut b.body, OP_LOAD, &[c.t_u32, idx, v_idx]);
    let mut acc = b.id();
    emit(&mut b.body, OP_LOAD, &[c.t_u32, acc, v_acc]);

    // 4x unrolled coalesced uvec4 loads per loop iteration (64 bytes/thread = 2048 bytes/warp)
    for _ in 0..4 {
        let ptr = b.id();
        emit(
            &mut b.body,
            OP_ACCESS_CHAIN,
            &[t_ptr_sb_uvec4, ptr, v_in, c.c_u32_0, idx],
        );
        let vec = b.id();
        emit(&mut b.body, OP_LOAD, &[t_uvec4, vec, ptr]);
        let x0 = b.id();
        emit(&mut b.body, OP_COMPOSITE_EXTRACT, &[c.t_u32, x0, vec, 0]);
        let x1 = b.id();
        emit(&mut b.body, OP_COMPOSITE_EXTRACT, &[c.t_u32, x1, vec, 1]);
        let x2 = b.id();
        emit(&mut b.body, OP_COMPOSITE_EXTRACT, &[c.t_u32, x2, vec, 2]);
        let x3 = b.id();
        emit(&mut b.body, OP_COMPOSITE_EXTRACT, &[c.t_u32, x3, vec, 3]);
        let t0 = b.id();
        emit(&mut b.body, OP_BITWISE_XOR, &[c.t_u32, t0, x0, x1]);
        let t1 = b.id();
        emit(&mut b.body, OP_BITWISE_XOR, &[c.t_u32, t1, x2, x3]);
        let t2 = b.id();
        emit(&mut b.body, OP_BITWISE_XOR, &[c.t_u32, t2, t0, t1]);
        let next_acc = b.id();
        emit(&mut b.body, OP_BITWISE_XOR, &[c.t_u32, next_acc, acc, t2]);
        acc = next_acc;

        let idx_add = b.id();
        emit(&mut b.body, OP_I_ADD, &[c.t_u32, idx_add, idx, stride]);
        let next_idx = b.id();
        emit(
            &mut b.body,
            OP_BITWISE_AND,
            &[c.t_u32, next_idx, idx_add, mask],
        );
        idx = next_idx;
    }

    emit(&mut b.body, OP_STORE, &[v_idx, idx]);
    emit(&mut b.body, OP_STORE, &[v_acc, acc]);
    emit(&mut b.body, OP_BRANCH, &[lbl_cont]);

    emit(&mut b.body, OP_LABEL, &[lbl_cont]);
    let next_i = b.id();
    emit(&mut b.body, OP_I_ADD, &[c.t_u32, next_i, cur_i, c.c_u32_1]);
    emit(&mut b.body, OP_STORE, &[v_i, next_i]);
    emit(&mut b.body, OP_BRANCH, &[lbl_head]);

    emit(&mut b.body, OP_LABEL, &[lbl_merge]);
    let final_acc = b.id();
    emit(&mut b.body, OP_LOAD, &[c.t_u32, final_acc, v_acc]);
    let sink_idx = b.id();
    emit(
        &mut b.body,
        OP_BITWISE_AND,
        &[c.t_u32, sink_idx, gid, c_sink_mask],
    );
    let out_ptr = b.id();
    emit(
        &mut b.body,
        OP_ACCESS_CHAIN,
        &[c.t_ptr_sb_u32, out_ptr, c.v_out, c.c_u32_0, sink_idx],
    );
    emit(&mut b.body, OP_STORE, &[out_ptr, final_acc]);
    emit(&mut b.body, OP_RETURN, &[]);
    emit(&mut b.body, OP_FUNCTION_END, &[]);
    b.finish()
}

/// Kernel 4: heavy `Private`/`Function`-array LMEM spill kernel (set=0, binding=0 is output `u32[]`).
/// Declares a dynamically-indexed `[u32; 512]` (2048 bytes/thread) array in `Function` storage
/// so the GPU compiler MUST spill it to Local Memory (LMEM), driving heavy L1/L2 local-memory
/// loads/stores and `lg_throttle`/`long_scoreboard` stalls.
pub fn build_lmem_spill_spv() -> Vec<u32> {
    let mut b = SpvBuilder::new();
    let c = emit_common(&mut b, 0, 256);

    const ARR_LEN: u32 = 512;
    let c_arr_len = b.id();
    emit(
        &mut b.types_consts,
        OP_CONSTANT,
        &[c.t_u32, c_arr_len, ARR_LEN],
    );
    let c_arr_mask = b.id();
    emit(
        &mut b.types_consts,
        OP_CONSTANT,
        &[c.t_u32, c_arr_mask, ARR_LEN - 1],
    );
    let c_hash_mul = b.id();
    emit(
        &mut b.types_consts,
        OP_CONSTANT,
        &[c.t_u32, c_hash_mul, 2654435761],
    );

    let t_arr = b.id();
    emit(
        &mut b.types_consts,
        OP_TYPE_ARRAY,
        &[t_arr, c.t_u32, c_arr_len],
    );
    let t_ptr_fn_arr = b.id();
    emit(
        &mut b.types_consts,
        OP_TYPE_POINTER,
        &[t_ptr_fn_arr, SC_FUNCTION, t_arr],
    );

    emit(
        &mut b.body,
        OP_FUNCTION,
        &[c.t_void, c.fn_main, 0, c.t_fn_void],
    );
    let lbl_entry = b.id();
    emit(&mut b.body, OP_LABEL, &[lbl_entry]);

    // Function variables
    let v_arr = b.id();
    emit(
        &mut b.body,
        OP_VARIABLE,
        &[t_ptr_fn_arr, v_arr, SC_FUNCTION],
    );
    let v_j = b.id();
    emit(
        &mut b.body,
        OP_VARIABLE,
        &[c.t_ptr_fn_u32, v_j, SC_FUNCTION],
    );
    let v_k = b.id();
    emit(
        &mut b.body,
        OP_VARIABLE,
        &[c.t_ptr_fn_u32, v_k, SC_FUNCTION],
    );
    let v_acc = b.id();
    emit(
        &mut b.body,
        OP_VARIABLE,
        &[c.t_ptr_fn_u32, v_acc, SC_FUNCTION],
    );

    let gid = load_u32_field(&mut b, &c, c.v_gid, c.t_ptr_in_u32, c.c_u32_0);
    let iters = load_u32_field(&mut b, &c, c.v_pc, c.t_ptr_pc_u32, c.c_u32_0);
    let mask = load_u32_field(&mut b, &c, c.v_pc, c.t_ptr_pc_u32, c.c_u32_1);
    let stride = load_u32_field(&mut b, &c, c.v_pc, c.t_ptr_pc_u32, c.c_u32_2);
    let seed = load_u32_field(&mut b, &c, c.v_pc, c.t_ptr_pc_u32, c.c_u32_3);

    // Loop 1: initialize arr[0..512] with runtime values
    emit(&mut b.body, OP_STORE, &[v_j, c.c_u32_0]);
    let init_acc = b.id();
    emit(&mut b.body, OP_BITWISE_XOR, &[c.t_u32, init_acc, gid, seed]);
    emit(&mut b.body, OP_STORE, &[v_acc, init_acc]);

    let l1_head = b.id();
    let l1_body = b.id();
    let l1_cont = b.id();
    let l1_merge = b.id();
    emit(&mut b.body, OP_BRANCH, &[l1_head]);

    emit(&mut b.body, OP_LABEL, &[l1_head]);
    let cur_j = b.id();
    emit(&mut b.body, OP_LOAD, &[c.t_u32, cur_j, v_j]);
    let c1 = b.id();
    emit(
        &mut b.body,
        OP_U_LESS_THAN,
        &[c.t_bool, c1, cur_j, c_arr_len],
    );
    emit(&mut b.body, OP_LOOP_MERGE, &[l1_merge, l1_cont, 0]);
    emit(&mut b.body, OP_BRANCH_CONDITIONAL, &[c1, l1_body, l1_merge]);

    emit(&mut b.body, OP_LABEL, &[l1_body]);
    let hm = b.id();
    emit(&mut b.body, OP_I_MUL, &[c.t_u32, hm, cur_j, c_hash_mul]);
    let val = b.id();
    emit(&mut b.body, OP_BITWISE_XOR, &[c.t_u32, val, hm, init_acc]);
    let p_el = b.id();
    emit(
        &mut b.body,
        OP_ACCESS_CHAIN,
        &[c.t_ptr_fn_u32, p_el, v_arr, cur_j],
    );
    emit(&mut b.body, OP_STORE, &[p_el, val]);
    emit(&mut b.body, OP_BRANCH, &[l1_cont]);

    emit(&mut b.body, OP_LABEL, &[l1_cont]);
    let next_j = b.id();
    emit(&mut b.body, OP_I_ADD, &[c.t_u32, next_j, cur_j, c.c_u32_1]);
    emit(&mut b.body, OP_STORE, &[v_j, next_j]);
    emit(&mut b.body, OP_BRANCH, &[l1_head]);

    // Loop 2: dynamic data-dependent LMEM reads & writes
    emit(&mut b.body, OP_LABEL, &[l1_merge]);
    emit(&mut b.body, OP_STORE, &[v_k, c.c_u32_0]);

    let l2_head = b.id();
    let l2_body = b.id();
    let l2_cont = b.id();
    let l2_merge = b.id();
    emit(&mut b.body, OP_BRANCH, &[l2_head]);

    emit(&mut b.body, OP_LABEL, &[l2_head]);
    let cur_k = b.id();
    emit(&mut b.body, OP_LOAD, &[c.t_u32, cur_k, v_k]);
    let c2 = b.id();
    emit(&mut b.body, OP_U_LESS_THAN, &[c.t_bool, c2, cur_k, iters]);
    emit(&mut b.body, OP_LOOP_MERGE, &[l2_merge, l2_cont, 0]);
    emit(&mut b.body, OP_BRANCH_CONDITIONAL, &[c2, l2_body, l2_merge]);

    emit(&mut b.body, OP_LABEL, &[l2_body]);
    let mut acc = b.id();
    emit(&mut b.body, OP_LOAD, &[c.t_u32, acc, v_acc]);

    // 4 dynamic indexed LMEM read-modify-write steps per iteration
    for step in 0..4u32 {
        let k_shift = b.id();
        emit(
            &mut b.body,
            OP_SHIFT_LEFT_LOGICAL,
            &[c.t_u32, k_shift, cur_k, c.c_u32_2],
        );
        let raw1 = b.id();
        emit(&mut b.body, OP_BITWISE_XOR, &[c.t_u32, raw1, acc, k_shift]);
        let idx1 = b.id();
        emit(
            &mut b.body,
            OP_BITWISE_AND,
            &[c.t_u32, idx1, raw1, c_arr_mask],
        );

        let raw2 = b.id();
        emit(&mut b.body, OP_I_ADD, &[c.t_u32, raw2, idx1, stride]);
        let idx2 = b.id();
        emit(
            &mut b.body,
            OP_BITWISE_AND,
            &[c.t_u32, idx2, raw2, c_arr_mask],
        );

        let p1 = b.id();
        emit(
            &mut b.body,
            OP_ACCESS_CHAIN,
            &[c.t_ptr_fn_u32, p1, v_arr, idx1],
        );
        let v1 = b.id();
        emit(&mut b.body, OP_LOAD, &[c.t_u32, v1, p1]);

        let p2 = b.id();
        emit(
            &mut b.body,
            OP_ACCESS_CHAIN,
            &[c.t_ptr_fn_u32, p2, v_arr, idx2],
        );
        let v2 = b.id();
        emit(&mut b.body, OP_LOAD, &[c.t_u32, v2, p2]);

        let sum = b.id();
        emit(&mut b.body, OP_I_ADD, &[c.t_u32, sum, v1, v2]);
        let mixed = b.id();
        let mix_in = if step % 2 == 0 { cur_k } else { seed };
        emit(&mut b.body, OP_BITWISE_XOR, &[c.t_u32, mixed, sum, mix_in]);
        emit(&mut b.body, OP_STORE, &[p1, mixed]);

        let next_acc = b.id();
        emit(
            &mut b.body,
            OP_BITWISE_XOR,
            &[c.t_u32, next_acc, acc, mixed],
        );
        acc = next_acc;
    }

    emit(&mut b.body, OP_STORE, &[v_acc, acc]);
    emit(&mut b.body, OP_BRANCH, &[l2_cont]);

    emit(&mut b.body, OP_LABEL, &[l2_cont]);
    let next_k = b.id();
    emit(&mut b.body, OP_I_ADD, &[c.t_u32, next_k, cur_k, c.c_u32_1]);
    emit(&mut b.body, OP_STORE, &[v_k, next_k]);
    emit(&mut b.body, OP_BRANCH, &[l2_head]);

    emit(&mut b.body, OP_LABEL, &[l2_merge]);
    let final_acc = b.id();
    emit(&mut b.body, OP_LOAD, &[c.t_u32, final_acc, v_acc]);
    let out_idx = b.id();
    emit(&mut b.body, OP_BITWISE_AND, &[c.t_u32, out_idx, gid, mask]);
    let out_ptr = b.id();
    emit(
        &mut b.body,
        OP_ACCESS_CHAIN,
        &[c.t_ptr_sb_u32, out_ptr, c.v_out, c.c_u32_0, out_idx],
    );
    emit(&mut b.body, OP_STORE, &[out_ptr, final_acc]);
    emit(&mut b.body, OP_RETURN, &[]);
    emit(&mut b.body, OP_FUNCTION_END, &[]);
    b.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verify_spv_structure(words: &[u32]) {
        assert!(words.len() > 10);
        assert_eq!(words[0], 0x0723_0203);
        assert_eq!(words[1], 0x0001_0300);
        let bound = words[3];
        assert!(bound > 10);
        let mut idx = 5;
        while idx < words.len() {
            let wc = (words[idx] >> 16) as usize;
            assert!(wc >= 1, "zero word count at word {idx}");
            assert!(
                idx + wc <= words.len(),
                "truncated instruction at word {idx}"
            );
            idx += wc;
        }
        assert_eq!(idx, words.len());
    }

    #[test]
    fn all_synthetic_spirv_modules_are_well_formed() {
        verify_spv_structure(&build_alu_spv());
        verify_spv_structure(&build_stream_uvec4_spv());
        verify_spv_structure(&build_lmem_spill_spv());
    }
}
