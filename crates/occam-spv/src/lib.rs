//! `occam-spv`: SPIR-V opcode census, `VK_KHR_pipeline_executable_properties`
//! (Register / Stack / LMEM / SMEM / SASS + compile ms), `VK_EXT_memory_budget`
//! per-shader VRAM-jump scanning, and the SM120 SASS pattern audit ([`sass`]).

pub mod census;
pub mod gpu;
pub mod sass;

#[cfg(test)]
mod tests {
    use super::census::*;

    const SAMPLE_COMPUTE_SPV: &[u32] = &[
        0x07230203, 0x00010600, 0x000d000b, 0x00000022, 0x00000000, 0x00020011, 0x00000001,
        0x00020011, 0x0000000b, 0x00020011, 0x000014e3, 0x0006000b, 0x00000001, 0x4c534c47,
        0x6474732e, 0x3035342e, 0x00000000, 0x0003000e, 0x000014e4, 0x00000001, 0x0006000f,
        0x00000005, 0x00000004, 0x6e69616d, 0x00000000, 0x0000000f, 0x00060010, 0x00000004,
        0x00000011, 0x00000001, 0x00000001, 0x00000001, 0x00040047, 0x00000008, 0x00000006,
        0x00000004, 0x00030047, 0x00000009, 0x00000002, 0x00050048, 0x00000009, 0x00000000,
        0x00000023, 0x00000000, 0x00030047, 0x0000000d, 0x00000002, 0x00050048, 0x0000000d,
        0x00000000, 0x00000023, 0x00000000, 0x00050048, 0x0000000d, 0x00000001, 0x00000023,
        0x00000008, 0x00050048, 0x0000000d, 0x00000002, 0x00000023, 0x0000000c, 0x00020013,
        0x00000002, 0x00030021, 0x00000003, 0x00000002, 0x00030027, 0x00000006, 0x000014e5,
        0x00040015, 0x00000007, 0x00000020, 0x00000000, 0x0003001d, 0x00000008, 0x00000007,
        0x0003001e, 0x00000009, 0x00000008, 0x00040020, 0x00000006, 0x000014e5, 0x00000009,
        0x00040015, 0x0000000c, 0x00000040, 0x00000000, 0x0005001e, 0x0000000d, 0x0000000c,
        0x00000007, 0x00000007, 0x00040020, 0x0000000e, 0x00000009, 0x0000000d, 0x0004003b,
        0x0000000e, 0x0000000f, 0x00000009, 0x00040015, 0x00000010, 0x00000020, 0x00000001,
        0x0004002b, 0x00000010, 0x00000011, 0x00000000, 0x00040020, 0x00000012, 0x00000009,
        0x0000000c, 0x0004002b, 0x00000010, 0x00000017, 0x00000002, 0x00040020, 0x00000018,
        0x00000009, 0x00000007, 0x0004002b, 0x00000010, 0x0000001b, 0x00000001, 0x0004002b,
        0x00000007, 0x0000001e, 0x12345678, 0x00040020, 0x00000020, 0x000014e5, 0x00000007,
        0x00050036, 0x00000002, 0x00000004, 0x00000000, 0x00000003, 0x000200f8, 0x00000005,
        0x00050041, 0x00000012, 0x00000013, 0x0000000f, 0x00000011, 0x0004003d, 0x0000000c,
        0x00000014, 0x00000013, 0x00040078, 0x00000006, 0x00000015, 0x00000014, 0x00050041,
        0x00000018, 0x00000019, 0x0000000f, 0x00000017, 0x0004003d, 0x00000007, 0x0000001a,
        0x00000019, 0x00050041, 0x00000018, 0x0000001c, 0x0000000f, 0x0000001b, 0x0004003d,
        0x00000007, 0x0000001d, 0x0000001c, 0x000500c6, 0x00000007, 0x0000001f, 0x0000001d,
        0x0000001e, 0x00060041, 0x00000020, 0x00000021, 0x00000015, 0x00000011, 0x0000001a,
        0x0005003e, 0x00000021, 0x0000001f, 0x00000002, 0x00000004, 0x000100fd, 0x00010038,
    ];

    #[test]
    fn census_parses_bda_compute_spirv_accurately() {
        let bytes: Vec<u8> = SAMPLE_COMPUTE_SPV
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let c = analyze_bytes(&bytes, Some("bda_write.spv".into())).unwrap();
        assert_eq!(c.version_major, 1);
        assert_eq!(c.version_minor, 6);
        assert_eq!(c.entry_points.len(), 1);
        assert_eq!(c.entry_points[0].stage, "compute");
        assert_eq!(c.entry_points[0].name, "main");
        assert!(
            c.capabilities
                .contains(&"PhysicalStorageBufferAddresses".to_string())
        );
        assert!(c.indicators.bda_ops >= 3);
        assert_eq!(c.indicators.push_constant_vars, 1);
        assert!(c.opcodes.iter().any(|o| o.name == "OpConvertUToPtr"));
        assert!(c.opcodes.iter().any(|o| o.name == "OpStore"));
        let txt = format_census_text(&c, 8);
        assert!(txt.contains("compute:main"));
        assert!(txt.contains("bda="));
    }
}
