//! Explicit, hash-bound access declaration for normal Vulkan-layer capture.
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayerManifest {
    pub version: u32,
    pub label: String,
    pub consumer_shader: String,
    pub consumer_entry: String,
    pub slots: Vec<Slot>,
    pub writer: WriterManifest,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Slot {
    pub set: u32,
    pub binding: u32,
    pub descriptor_type: i32,
    pub gpu_written: bool,
    pub read: bool,
    pub write: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriterManifest {
    pub shader: String,
    pub entry: String,
    pub input_address_push_offset: usize,
    pub output_address_push_offset: usize,
    pub input_size: u64,
    pub patches: Vec<super::WriterPatch>,
}
