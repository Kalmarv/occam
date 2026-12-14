//! Requested logical-device features, never physical capability inference.
use super::*;
fn core(f: &vk::PhysicalDeviceFeatures) -> Value {
    let mut v = json!({});
    v["robust_buffer_access"] = json!(f.robust_buffer_access != 0);
    v["full_draw_index_uint32"] = json!(f.full_draw_index_uint32 != 0);
    v["image_cube_array"] = json!(f.image_cube_array != 0);
    v["independent_blend"] = json!(f.independent_blend != 0);
    v["geometry_shader"] = json!(f.geometry_shader != 0);
    v["tessellation_shader"] = json!(f.tessellation_shader != 0);
    v["sample_rate_shading"] = json!(f.sample_rate_shading != 0);
    v["dual_src_blend"] = json!(f.dual_src_blend != 0);
    v["logic_op"] = json!(f.logic_op != 0);
    v["multi_draw_indirect"] = json!(f.multi_draw_indirect != 0);
    v["draw_indirect_first_instance"] = json!(f.draw_indirect_first_instance != 0);
    v["depth_clamp"] = json!(f.depth_clamp != 0);
    v["depth_bias_clamp"] = json!(f.depth_bias_clamp != 0);
    v["fill_mode_non_solid"] = json!(f.fill_mode_non_solid != 0);
    v["depth_bounds"] = json!(f.depth_bounds != 0);
    v["wide_lines"] = json!(f.wide_lines != 0);
    v["large_points"] = json!(f.large_points != 0);
    v["alpha_to_one"] = json!(f.alpha_to_one != 0);
    v["multi_viewport"] = json!(f.multi_viewport != 0);
    v["sampler_anisotropy"] = json!(f.sampler_anisotropy != 0);
    v["texture_compression_etc2"] = json!(f.texture_compression_etc2 != 0);
    v["texture_compression_astc_ldr"] = json!(f.texture_compression_astc_ldr != 0);
    v["texture_compression_bc"] = json!(f.texture_compression_bc != 0);
    v["occlusion_query_precise"] = json!(f.occlusion_query_precise != 0);
    v["pipeline_statistics_query"] = json!(f.pipeline_statistics_query != 0);
    v["vertex_pipeline_stores_and_atomics"] = json!(f.vertex_pipeline_stores_and_atomics != 0);
    v["fragment_stores_and_atomics"] = json!(f.fragment_stores_and_atomics != 0);
    v["shader_tessellation_and_geometry_point_size"] =
        json!(f.shader_tessellation_and_geometry_point_size != 0);
    v["shader_image_gather_extended"] = json!(f.shader_image_gather_extended != 0);
    v["shader_storage_image_extended_formats"] =
        json!(f.shader_storage_image_extended_formats != 0);
    v["shader_storage_image_multisample"] = json!(f.shader_storage_image_multisample != 0);
    v["shader_storage_image_read_without_format"] =
        json!(f.shader_storage_image_read_without_format != 0);
    v["shader_storage_image_write_without_format"] =
        json!(f.shader_storage_image_write_without_format != 0);
    v["shader_uniform_buffer_array_dynamic_indexing"] =
        json!(f.shader_uniform_buffer_array_dynamic_indexing != 0);
    v["shader_sampled_image_array_dynamic_indexing"] =
        json!(f.shader_sampled_image_array_dynamic_indexing != 0);
    v["shader_storage_buffer_array_dynamic_indexing"] =
        json!(f.shader_storage_buffer_array_dynamic_indexing != 0);
    v["shader_storage_image_array_dynamic_indexing"] =
        json!(f.shader_storage_image_array_dynamic_indexing != 0);
    v["shader_clip_distance"] = json!(f.shader_clip_distance != 0);
    v["shader_cull_distance"] = json!(f.shader_cull_distance != 0);
    v["shader_float64"] = json!(f.shader_float64 != 0);
    v["shader_int64"] = json!(f.shader_int64 != 0);
    v["shader_int16"] = json!(f.shader_int16 != 0);
    v["shader_resource_residency"] = json!(f.shader_resource_residency != 0);
    v["shader_resource_min_lod"] = json!(f.shader_resource_min_lod != 0);
    v["sparse_binding"] = json!(f.sparse_binding != 0);
    v["sparse_residency_buffer"] = json!(f.sparse_residency_buffer != 0);
    v["sparse_residency_image2_d"] = json!(f.sparse_residency_image2_d != 0);
    v["sparse_residency_image3_d"] = json!(f.sparse_residency_image3_d != 0);
    v["sparse_residency2_samples"] = json!(f.sparse_residency2_samples != 0);
    v["sparse_residency4_samples"] = json!(f.sparse_residency4_samples != 0);
    v["sparse_residency8_samples"] = json!(f.sparse_residency8_samples != 0);
    v["sparse_residency16_samples"] = json!(f.sparse_residency16_samples != 0);
    v["sparse_residency_aliased"] = json!(f.sparse_residency_aliased != 0);
    v["variable_multisample_rate"] = json!(f.variable_multisample_rate != 0);
    v["inherited_queries"] = json!(f.inherited_queries != 0);
    v
}
pub(super) unsafe fn requested(info: &vk::DeviceCreateInfo<'_>) -> Value {
    let mut features = if info.p_enabled_features.is_null() {
        core(&vk::PhysicalDeviceFeatures::default())
    } else {
        core(&*info.p_enabled_features)
    };
    let mut core_source = if info.p_enabled_features.is_null() {
        "default_disabled"
    } else {
        "pEnabledFeatures"
    };
    let mut structs = Vec::<Value>::new();
    let mut unknown = Vec::<i32>::new();
    let mut seen = std::collections::HashSet::new();
    let mut next = info.p_next;
    while !next.is_null() && seen.len() < 128 {
        if !seen.insert(next as usize) {
            break;
        }
        let base = &*next.cast::<vk::BaseInStructure<'_>>();
        match base.s_type {
            vk::StructureType::PHYSICAL_DEVICE_FEATURES_2 => {
                let f = &*next.cast::<vk::PhysicalDeviceFeatures2<'_>>();
                features = core(&f.features);
                core_source = "VkPhysicalDeviceFeatures2";
            }
            st if st == vk::PhysicalDeviceVulkan11Features::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceVulkan11Features<'_>>();
                let mut v = json!({});
                v["storage_buffer16_bit_access"] = json!(f.storage_buffer16_bit_access != 0);
                v["uniform_and_storage_buffer16_bit_access"] =
                    json!(f.uniform_and_storage_buffer16_bit_access != 0);
                v["storage_push_constant16"] = json!(f.storage_push_constant16 != 0);
                v["storage_input_output16"] = json!(f.storage_input_output16 != 0);
                v["multiview"] = json!(f.multiview != 0);
                v["multiview_geometry_shader"] = json!(f.multiview_geometry_shader != 0);
                v["multiview_tessellation_shader"] = json!(f.multiview_tessellation_shader != 0);
                v["variable_pointers_storage_buffer"] =
                    json!(f.variable_pointers_storage_buffer != 0);
                v["variable_pointers"] = json!(f.variable_pointers != 0);
                v["protected_memory"] = json!(f.protected_memory != 0);
                v["sampler_ycbcr_conversion"] = json!(f.sampler_ycbcr_conversion != 0);
                v["shader_draw_parameters"] = json!(f.shader_draw_parameters != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceVulkan11Features","features":v}));
            }
            st if st == vk::PhysicalDeviceVulkan12Features::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceVulkan12Features<'_>>();
                let mut v = json!({});
                v["sampler_mirror_clamp_to_edge"] = json!(f.sampler_mirror_clamp_to_edge != 0);
                v["draw_indirect_count"] = json!(f.draw_indirect_count != 0);
                v["storage_buffer8_bit_access"] = json!(f.storage_buffer8_bit_access != 0);
                v["uniform_and_storage_buffer8_bit_access"] =
                    json!(f.uniform_and_storage_buffer8_bit_access != 0);
                v["storage_push_constant8"] = json!(f.storage_push_constant8 != 0);
                v["shader_buffer_int64_atomics"] = json!(f.shader_buffer_int64_atomics != 0);
                v["shader_shared_int64_atomics"] = json!(f.shader_shared_int64_atomics != 0);
                v["shader_float16"] = json!(f.shader_float16 != 0);
                v["shader_int8"] = json!(f.shader_int8 != 0);
                v["descriptor_indexing"] = json!(f.descriptor_indexing != 0);
                v["shader_input_attachment_array_dynamic_indexing"] =
                    json!(f.shader_input_attachment_array_dynamic_indexing != 0);
                v["shader_uniform_texel_buffer_array_dynamic_indexing"] =
                    json!(f.shader_uniform_texel_buffer_array_dynamic_indexing != 0);
                v["shader_storage_texel_buffer_array_dynamic_indexing"] =
                    json!(f.shader_storage_texel_buffer_array_dynamic_indexing != 0);
                v["shader_uniform_buffer_array_non_uniform_indexing"] =
                    json!(f.shader_uniform_buffer_array_non_uniform_indexing != 0);
                v["shader_sampled_image_array_non_uniform_indexing"] =
                    json!(f.shader_sampled_image_array_non_uniform_indexing != 0);
                v["shader_storage_buffer_array_non_uniform_indexing"] =
                    json!(f.shader_storage_buffer_array_non_uniform_indexing != 0);
                v["shader_storage_image_array_non_uniform_indexing"] =
                    json!(f.shader_storage_image_array_non_uniform_indexing != 0);
                v["shader_input_attachment_array_non_uniform_indexing"] =
                    json!(f.shader_input_attachment_array_non_uniform_indexing != 0);
                v["shader_uniform_texel_buffer_array_non_uniform_indexing"] =
                    json!(f.shader_uniform_texel_buffer_array_non_uniform_indexing != 0);
                v["shader_storage_texel_buffer_array_non_uniform_indexing"] =
                    json!(f.shader_storage_texel_buffer_array_non_uniform_indexing != 0);
                v["descriptor_binding_uniform_buffer_update_after_bind"] =
                    json!(f.descriptor_binding_uniform_buffer_update_after_bind != 0);
                v["descriptor_binding_sampled_image_update_after_bind"] =
                    json!(f.descriptor_binding_sampled_image_update_after_bind != 0);
                v["descriptor_binding_storage_image_update_after_bind"] =
                    json!(f.descriptor_binding_storage_image_update_after_bind != 0);
                v["descriptor_binding_storage_buffer_update_after_bind"] =
                    json!(f.descriptor_binding_storage_buffer_update_after_bind != 0);
                v["descriptor_binding_uniform_texel_buffer_update_after_bind"] =
                    json!(f.descriptor_binding_uniform_texel_buffer_update_after_bind != 0);
                v["descriptor_binding_storage_texel_buffer_update_after_bind"] =
                    json!(f.descriptor_binding_storage_texel_buffer_update_after_bind != 0);
                v["descriptor_binding_update_unused_while_pending"] =
                    json!(f.descriptor_binding_update_unused_while_pending != 0);
                v["descriptor_binding_partially_bound"] =
                    json!(f.descriptor_binding_partially_bound != 0);
                v["descriptor_binding_variable_descriptor_count"] =
                    json!(f.descriptor_binding_variable_descriptor_count != 0);
                v["runtime_descriptor_array"] = json!(f.runtime_descriptor_array != 0);
                v["sampler_filter_minmax"] = json!(f.sampler_filter_minmax != 0);
                v["scalar_block_layout"] = json!(f.scalar_block_layout != 0);
                v["imageless_framebuffer"] = json!(f.imageless_framebuffer != 0);
                v["uniform_buffer_standard_layout"] = json!(f.uniform_buffer_standard_layout != 0);
                v["shader_subgroup_extended_types"] = json!(f.shader_subgroup_extended_types != 0);
                v["separate_depth_stencil_layouts"] = json!(f.separate_depth_stencil_layouts != 0);
                v["host_query_reset"] = json!(f.host_query_reset != 0);
                v["timeline_semaphore"] = json!(f.timeline_semaphore != 0);
                v["buffer_device_address"] = json!(f.buffer_device_address != 0);
                v["buffer_device_address_capture_replay"] =
                    json!(f.buffer_device_address_capture_replay != 0);
                v["buffer_device_address_multi_device"] =
                    json!(f.buffer_device_address_multi_device != 0);
                v["vulkan_memory_model"] = json!(f.vulkan_memory_model != 0);
                v["vulkan_memory_model_device_scope"] =
                    json!(f.vulkan_memory_model_device_scope != 0);
                v["vulkan_memory_model_availability_visibility_chains"] =
                    json!(f.vulkan_memory_model_availability_visibility_chains != 0);
                v["shader_output_viewport_index"] = json!(f.shader_output_viewport_index != 0);
                v["shader_output_layer"] = json!(f.shader_output_layer != 0);
                v["subgroup_broadcast_dynamic_id"] = json!(f.subgroup_broadcast_dynamic_id != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceVulkan12Features","features":v}));
            }
            st if st == vk::PhysicalDeviceVulkan13Features::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceVulkan13Features<'_>>();
                let mut v = json!({});
                v["robust_image_access"] = json!(f.robust_image_access != 0);
                v["inline_uniform_block"] = json!(f.inline_uniform_block != 0);
                v["descriptor_binding_inline_uniform_block_update_after_bind"] =
                    json!(f.descriptor_binding_inline_uniform_block_update_after_bind != 0);
                v["pipeline_creation_cache_control"] =
                    json!(f.pipeline_creation_cache_control != 0);
                v["private_data"] = json!(f.private_data != 0);
                v["shader_demote_to_helper_invocation"] =
                    json!(f.shader_demote_to_helper_invocation != 0);
                v["shader_terminate_invocation"] = json!(f.shader_terminate_invocation != 0);
                v["subgroup_size_control"] = json!(f.subgroup_size_control != 0);
                v["compute_full_subgroups"] = json!(f.compute_full_subgroups != 0);
                v["synchronization2"] = json!(f.synchronization2 != 0);
                v["texture_compression_astc_hdr"] = json!(f.texture_compression_astc_hdr != 0);
                v["shader_zero_initialize_workgroup_memory"] =
                    json!(f.shader_zero_initialize_workgroup_memory != 0);
                v["dynamic_rendering"] = json!(f.dynamic_rendering != 0);
                v["shader_integer_dot_product"] = json!(f.shader_integer_dot_product != 0);
                v["maintenance4"] = json!(f.maintenance4 != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceVulkan13Features","features":v}));
            }
            st if st == vk::PhysicalDeviceShaderObjectFeaturesEXT::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceShaderObjectFeaturesEXT<'_>>();
                let mut v = json!({});
                v["shader_object"] = json!(f.shader_object != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceShaderObjectFeaturesEXT","features":v}));
            }
            st if st == vk::PhysicalDeviceDescriptorBufferFeaturesEXT::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceDescriptorBufferFeaturesEXT<'_>>();
                let mut v = json!({});
                v["descriptor_buffer"] = json!(f.descriptor_buffer != 0);
                v["descriptor_buffer_capture_replay"] =
                    json!(f.descriptor_buffer_capture_replay != 0);
                v["descriptor_buffer_image_layout_ignored"] =
                    json!(f.descriptor_buffer_image_layout_ignored != 0);
                v["descriptor_buffer_push_descriptors"] =
                    json!(f.descriptor_buffer_push_descriptors != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceDescriptorBufferFeaturesEXT","features":v}));
            }
            st if st == vk::PhysicalDeviceDynamicRenderingFeatures::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceDynamicRenderingFeatures<'_>>();
                let mut v = json!({});
                v["dynamic_rendering"] = json!(f.dynamic_rendering != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceDynamicRenderingFeatures","features":v}));
            }
            st if st == vk::PhysicalDeviceSynchronization2Features::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceSynchronization2Features<'_>>();
                let mut v = json!({});
                v["synchronization2"] = json!(f.synchronization2 != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceSynchronization2Features","features":v}));
            }
            st if st == vk::PhysicalDeviceBufferDeviceAddressFeatures::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceBufferDeviceAddressFeatures<'_>>();
                let mut v = json!({});
                v["buffer_device_address"] = json!(f.buffer_device_address != 0);
                v["buffer_device_address_capture_replay"] =
                    json!(f.buffer_device_address_capture_replay != 0);
                v["buffer_device_address_multi_device"] =
                    json!(f.buffer_device_address_multi_device != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceBufferDeviceAddressFeatures","features":v}));
            }
            st if st == vk::PhysicalDeviceTimelineSemaphoreFeatures::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceTimelineSemaphoreFeatures<'_>>();
                let mut v = json!({});
                v["timeline_semaphore"] = json!(f.timeline_semaphore != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceTimelineSemaphoreFeatures","features":v}));
            }
            st if st == vk::PhysicalDeviceDescriptorIndexingFeatures::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceDescriptorIndexingFeatures<'_>>();
                let mut v = json!({});
                v["shader_input_attachment_array_dynamic_indexing"] =
                    json!(f.shader_input_attachment_array_dynamic_indexing != 0);
                v["shader_uniform_texel_buffer_array_dynamic_indexing"] =
                    json!(f.shader_uniform_texel_buffer_array_dynamic_indexing != 0);
                v["shader_storage_texel_buffer_array_dynamic_indexing"] =
                    json!(f.shader_storage_texel_buffer_array_dynamic_indexing != 0);
                v["shader_uniform_buffer_array_non_uniform_indexing"] =
                    json!(f.shader_uniform_buffer_array_non_uniform_indexing != 0);
                v["shader_sampled_image_array_non_uniform_indexing"] =
                    json!(f.shader_sampled_image_array_non_uniform_indexing != 0);
                v["shader_storage_buffer_array_non_uniform_indexing"] =
                    json!(f.shader_storage_buffer_array_non_uniform_indexing != 0);
                v["shader_storage_image_array_non_uniform_indexing"] =
                    json!(f.shader_storage_image_array_non_uniform_indexing != 0);
                v["shader_input_attachment_array_non_uniform_indexing"] =
                    json!(f.shader_input_attachment_array_non_uniform_indexing != 0);
                v["shader_uniform_texel_buffer_array_non_uniform_indexing"] =
                    json!(f.shader_uniform_texel_buffer_array_non_uniform_indexing != 0);
                v["shader_storage_texel_buffer_array_non_uniform_indexing"] =
                    json!(f.shader_storage_texel_buffer_array_non_uniform_indexing != 0);
                v["descriptor_binding_uniform_buffer_update_after_bind"] =
                    json!(f.descriptor_binding_uniform_buffer_update_after_bind != 0);
                v["descriptor_binding_sampled_image_update_after_bind"] =
                    json!(f.descriptor_binding_sampled_image_update_after_bind != 0);
                v["descriptor_binding_storage_image_update_after_bind"] =
                    json!(f.descriptor_binding_storage_image_update_after_bind != 0);
                v["descriptor_binding_storage_buffer_update_after_bind"] =
                    json!(f.descriptor_binding_storage_buffer_update_after_bind != 0);
                v["descriptor_binding_uniform_texel_buffer_update_after_bind"] =
                    json!(f.descriptor_binding_uniform_texel_buffer_update_after_bind != 0);
                v["descriptor_binding_storage_texel_buffer_update_after_bind"] =
                    json!(f.descriptor_binding_storage_texel_buffer_update_after_bind != 0);
                v["descriptor_binding_update_unused_while_pending"] =
                    json!(f.descriptor_binding_update_unused_while_pending != 0);
                v["descriptor_binding_partially_bound"] =
                    json!(f.descriptor_binding_partially_bound != 0);
                v["descriptor_binding_variable_descriptor_count"] =
                    json!(f.descriptor_binding_variable_descriptor_count != 0);
                v["runtime_descriptor_array"] = json!(f.runtime_descriptor_array != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceDescriptorIndexingFeatures","features":v}));
            }
            st if st == vk::PhysicalDeviceScalarBlockLayoutFeatures::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceScalarBlockLayoutFeatures<'_>>();
                let mut v = json!({});
                v["scalar_block_layout"] = json!(f.scalar_block_layout != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceScalarBlockLayoutFeatures","features":v}));
            }
            st if st == vk::PhysicalDeviceHostQueryResetFeatures::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceHostQueryResetFeatures<'_>>();
                let mut v = json!({});
                v["host_query_reset"] = json!(f.host_query_reset != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceHostQueryResetFeatures","features":v}));
            }
            st if st == vk::PhysicalDevice8BitStorageFeatures::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDevice8BitStorageFeatures<'_>>();
                let mut v = json!({});
                v["storage_buffer8_bit_access"] = json!(f.storage_buffer8_bit_access != 0);
                v["uniform_and_storage_buffer8_bit_access"] =
                    json!(f.uniform_and_storage_buffer8_bit_access != 0);
                v["storage_push_constant8"] = json!(f.storage_push_constant8 != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDevice8BitStorageFeatures","features":v}));
            }
            st if st == vk::PhysicalDevice16BitStorageFeatures::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDevice16BitStorageFeatures<'_>>();
                let mut v = json!({});
                v["storage_buffer16_bit_access"] = json!(f.storage_buffer16_bit_access != 0);
                v["uniform_and_storage_buffer16_bit_access"] =
                    json!(f.uniform_and_storage_buffer16_bit_access != 0);
                v["storage_push_constant16"] = json!(f.storage_push_constant16 != 0);
                v["storage_input_output16"] = json!(f.storage_input_output16 != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDevice16BitStorageFeatures","features":v}));
            }
            st if st == vk::PhysicalDeviceShaderFloat16Int8Features::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceShaderFloat16Int8Features<'_>>();
                let mut v = json!({});
                v["shader_float16"] = json!(f.shader_float16 != 0);
                v["shader_int8"] = json!(f.shader_int8 != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceShaderFloat16Int8Features","features":v}));
            }
            st if st == vk::PhysicalDeviceUniformBufferStandardLayoutFeatures::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceUniformBufferStandardLayoutFeatures<'_>>();
                let mut v = json!({});
                v["uniform_buffer_standard_layout"] = json!(f.uniform_buffer_standard_layout != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceUniformBufferStandardLayoutFeatures","features":v}));
            }
            st if st == vk::PhysicalDeviceSeparateDepthStencilLayoutsFeatures::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceSeparateDepthStencilLayoutsFeatures<'_>>();
                let mut v = json!({});
                v["separate_depth_stencil_layouts"] = json!(f.separate_depth_stencil_layouts != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceSeparateDepthStencilLayoutsFeatures","features":v}));
            }
            st if st == vk::PhysicalDeviceExtendedDynamicStateFeaturesEXT::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceExtendedDynamicStateFeaturesEXT<'_>>();
                let mut v = json!({});
                v["extended_dynamic_state"] = json!(f.extended_dynamic_state != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceExtendedDynamicStateFeaturesEXT","features":v}));
            }
            st if st == vk::PhysicalDeviceExtendedDynamicState2FeaturesEXT::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceExtendedDynamicState2FeaturesEXT<'_>>();
                let mut v = json!({});
                v["extended_dynamic_state2"] = json!(f.extended_dynamic_state2 != 0);
                v["extended_dynamic_state2_logic_op"] =
                    json!(f.extended_dynamic_state2_logic_op != 0);
                v["extended_dynamic_state2_patch_control_points"] =
                    json!(f.extended_dynamic_state2_patch_control_points != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceExtendedDynamicState2FeaturesEXT","features":v}));
            }
            st if st == vk::PhysicalDeviceExtendedDynamicState3FeaturesEXT::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceExtendedDynamicState3FeaturesEXT<'_>>();
                let mut v = json!({});
                v["extended_dynamic_state3_tessellation_domain_origin"] =
                    json!(f.extended_dynamic_state3_tessellation_domain_origin != 0);
                v["extended_dynamic_state3_depth_clamp_enable"] =
                    json!(f.extended_dynamic_state3_depth_clamp_enable != 0);
                v["extended_dynamic_state3_polygon_mode"] =
                    json!(f.extended_dynamic_state3_polygon_mode != 0);
                v["extended_dynamic_state3_rasterization_samples"] =
                    json!(f.extended_dynamic_state3_rasterization_samples != 0);
                v["extended_dynamic_state3_sample_mask"] =
                    json!(f.extended_dynamic_state3_sample_mask != 0);
                v["extended_dynamic_state3_alpha_to_coverage_enable"] =
                    json!(f.extended_dynamic_state3_alpha_to_coverage_enable != 0);
                v["extended_dynamic_state3_alpha_to_one_enable"] =
                    json!(f.extended_dynamic_state3_alpha_to_one_enable != 0);
                v["extended_dynamic_state3_logic_op_enable"] =
                    json!(f.extended_dynamic_state3_logic_op_enable != 0);
                v["extended_dynamic_state3_color_blend_enable"] =
                    json!(f.extended_dynamic_state3_color_blend_enable != 0);
                v["extended_dynamic_state3_color_blend_equation"] =
                    json!(f.extended_dynamic_state3_color_blend_equation != 0);
                v["extended_dynamic_state3_color_write_mask"] =
                    json!(f.extended_dynamic_state3_color_write_mask != 0);
                v["extended_dynamic_state3_rasterization_stream"] =
                    json!(f.extended_dynamic_state3_rasterization_stream != 0);
                v["extended_dynamic_state3_conservative_rasterization_mode"] =
                    json!(f.extended_dynamic_state3_conservative_rasterization_mode != 0);
                v["extended_dynamic_state3_extra_primitive_overestimation_size"] =
                    json!(f.extended_dynamic_state3_extra_primitive_overestimation_size != 0);
                v["extended_dynamic_state3_depth_clip_enable"] =
                    json!(f.extended_dynamic_state3_depth_clip_enable != 0);
                v["extended_dynamic_state3_sample_locations_enable"] =
                    json!(f.extended_dynamic_state3_sample_locations_enable != 0);
                v["extended_dynamic_state3_color_blend_advanced"] =
                    json!(f.extended_dynamic_state3_color_blend_advanced != 0);
                v["extended_dynamic_state3_provoking_vertex_mode"] =
                    json!(f.extended_dynamic_state3_provoking_vertex_mode != 0);
                v["extended_dynamic_state3_line_rasterization_mode"] =
                    json!(f.extended_dynamic_state3_line_rasterization_mode != 0);
                v["extended_dynamic_state3_line_stipple_enable"] =
                    json!(f.extended_dynamic_state3_line_stipple_enable != 0);
                v["extended_dynamic_state3_depth_clip_negative_one_to_one"] =
                    json!(f.extended_dynamic_state3_depth_clip_negative_one_to_one != 0);
                v["extended_dynamic_state3_viewport_w_scaling_enable"] =
                    json!(f.extended_dynamic_state3_viewport_w_scaling_enable != 0);
                v["extended_dynamic_state3_viewport_swizzle"] =
                    json!(f.extended_dynamic_state3_viewport_swizzle != 0);
                v["extended_dynamic_state3_coverage_to_color_enable"] =
                    json!(f.extended_dynamic_state3_coverage_to_color_enable != 0);
                v["extended_dynamic_state3_coverage_to_color_location"] =
                    json!(f.extended_dynamic_state3_coverage_to_color_location != 0);
                v["extended_dynamic_state3_coverage_modulation_mode"] =
                    json!(f.extended_dynamic_state3_coverage_modulation_mode != 0);
                v["extended_dynamic_state3_coverage_modulation_table_enable"] =
                    json!(f.extended_dynamic_state3_coverage_modulation_table_enable != 0);
                v["extended_dynamic_state3_coverage_modulation_table"] =
                    json!(f.extended_dynamic_state3_coverage_modulation_table != 0);
                v["extended_dynamic_state3_coverage_reduction_mode"] =
                    json!(f.extended_dynamic_state3_coverage_reduction_mode != 0);
                v["extended_dynamic_state3_representative_fragment_test_enable"] =
                    json!(f.extended_dynamic_state3_representative_fragment_test_enable != 0);
                v["extended_dynamic_state3_shading_rate_image_enable"] =
                    json!(f.extended_dynamic_state3_shading_rate_image_enable != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceExtendedDynamicState3FeaturesEXT","features":v}));
            }
            st if st == vk::PhysicalDeviceVertexInputDynamicStateFeaturesEXT::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceVertexInputDynamicStateFeaturesEXT<'_>>();
                let mut v = json!({});
                v["vertex_input_dynamic_state"] = json!(f.vertex_input_dynamic_state != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceVertexInputDynamicStateFeaturesEXT","features":v}));
            }
            st if st == vk::PhysicalDeviceMeshShaderFeaturesEXT::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceMeshShaderFeaturesEXT<'_>>();
                let mut v = json!({});
                v["task_shader"] = json!(f.task_shader != 0);
                v["mesh_shader"] = json!(f.mesh_shader != 0);
                v["multiview_mesh_shader"] = json!(f.multiview_mesh_shader != 0);
                v["primitive_fragment_shading_rate_mesh_shader"] =
                    json!(f.primitive_fragment_shading_rate_mesh_shader != 0);
                v["mesh_shader_queries"] = json!(f.mesh_shader_queries != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceMeshShaderFeaturesEXT","features":v}));
            }
            st if st == vk::PhysicalDeviceAccelerationStructureFeaturesKHR::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceAccelerationStructureFeaturesKHR<'_>>();
                let mut v = json!({});
                v["acceleration_structure"] = json!(f.acceleration_structure != 0);
                v["acceleration_structure_capture_replay"] =
                    json!(f.acceleration_structure_capture_replay != 0);
                v["acceleration_structure_indirect_build"] =
                    json!(f.acceleration_structure_indirect_build != 0);
                v["acceleration_structure_host_commands"] =
                    json!(f.acceleration_structure_host_commands != 0);
                v["descriptor_binding_acceleration_structure_update_after_bind"] =
                    json!(f.descriptor_binding_acceleration_structure_update_after_bind != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceAccelerationStructureFeaturesKHR","features":v}));
            }
            st if st == vk::PhysicalDeviceRayQueryFeaturesKHR::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceRayQueryFeaturesKHR<'_>>();
                let mut v = json!({});
                v["ray_query"] = json!(f.ray_query != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceRayQueryFeaturesKHR","features":v}));
            }
            st if st == vk::PhysicalDeviceGraphicsPipelineLibraryFeaturesEXT::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceGraphicsPipelineLibraryFeaturesEXT<'_>>();
                let mut v = json!({});
                v["graphics_pipeline_library"] = json!(f.graphics_pipeline_library != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceGraphicsPipelineLibraryFeaturesEXT","features":v}));
            }
            st if st == vk::PhysicalDeviceMaintenance5FeaturesKHR::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceMaintenance5FeaturesKHR<'_>>();
                let mut v = json!({});
                v["maintenance5"] = json!(f.maintenance5 != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceMaintenance5FeaturesKHR","features":v}));
            }
            st if st == vk::PhysicalDeviceMemoryPriorityFeaturesEXT::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceMemoryPriorityFeaturesEXT<'_>>();
                let mut v = json!({});
                v["memory_priority"] = json!(f.memory_priority != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceMemoryPriorityFeaturesEXT","features":v}));
            }
            st if st
                == vk::PhysicalDevicePageableDeviceLocalMemoryFeaturesEXT::default().s_type =>
            {
                let f = &*next.cast::<vk::PhysicalDevicePageableDeviceLocalMemoryFeaturesEXT<'_>>();
                let mut v = json!({});
                v["pageable_device_local_memory"] = json!(f.pageable_device_local_memory != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDevicePageableDeviceLocalMemoryFeaturesEXT","features":v}));
            }
            st if st == vk::PhysicalDeviceConditionalRenderingFeaturesEXT::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceConditionalRenderingFeaturesEXT<'_>>();
                let mut v = json!({});
                v["conditional_rendering"] = json!(f.conditional_rendering != 0);
                v["inherited_conditional_rendering"] =
                    json!(f.inherited_conditional_rendering != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceConditionalRenderingFeaturesEXT","features":v}));
            }
            st if st == vk::PhysicalDeviceCustomBorderColorFeaturesEXT::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceCustomBorderColorFeaturesEXT<'_>>();
                let mut v = json!({});
                v["custom_border_colors"] = json!(f.custom_border_colors != 0);
                v["custom_border_color_without_format"] =
                    json!(f.custom_border_color_without_format != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceCustomBorderColorFeaturesEXT","features":v}));
            }
            st if st == vk::PhysicalDeviceFaultFeaturesEXT::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceFaultFeaturesEXT<'_>>();
                let mut v = json!({});
                v["device_fault"] = json!(f.device_fault != 0);
                v["device_fault_vendor_binary"] = json!(f.device_fault_vendor_binary != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceFaultFeaturesEXT","features":v}));
            }
            st if st == vk::PhysicalDeviceRobustness2FeaturesEXT::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceRobustness2FeaturesEXT<'_>>();
                let mut v = json!({});
                v["robust_buffer_access2"] = json!(f.robust_buffer_access2 != 0);
                v["robust_image_access2"] = json!(f.robust_image_access2 != 0);
                v["null_descriptor"] = json!(f.null_descriptor != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceRobustness2FeaturesEXT","features":v}));
            }
            st if st == vk::PhysicalDeviceImageRobustnessFeatures::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceImageRobustnessFeatures<'_>>();
                let mut v = json!({});
                v["robust_image_access"] = json!(f.robust_image_access != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceImageRobustnessFeatures","features":v}));
            }
            st if st == vk::PhysicalDeviceVulkanMemoryModelFeatures::default().s_type => {
                let f = &*next.cast::<vk::PhysicalDeviceVulkanMemoryModelFeatures<'_>>();
                let mut v = json!({});
                v["vulkan_memory_model"] = json!(f.vulkan_memory_model != 0);
                v["vulkan_memory_model_device_scope"] =
                    json!(f.vulkan_memory_model_device_scope != 0);
                v["vulkan_memory_model_availability_visibility_chains"] =
                    json!(f.vulkan_memory_model_availability_visibility_chains != 0);
                structs.push(json!({"s_type":st.as_raw(),"name":"VkPhysicalDeviceVulkanMemoryModelFeatures","features":v}));
            }
            st if st.as_raw() == 48 => {} // Vulkan loader's private device-link chain; not a feature request.
            _ => unknown.push(base.s_type.as_raw()),
        }
        next = base.p_next.cast();
    }
    json!({"core":features,"core_source":core_source,"extensions":slice(info.pp_enabled_extension_names,info.enabled_extension_count).iter().map(|p|text(*p)).collect::<Vec<_>>(),"structs":structs,"unsupported_feature_structs":unknown,"chain_truncated_or_cycle":!next.is_null(),"flags":info.flags.as_raw()})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_core_fields_are_exact_requested_booleans() {
        let enabled = vk::PhysicalDeviceFeatures::default()
            .shader_int64(true)
            .geometry_shader(true);
        let info = vk::DeviceCreateInfo::default().enabled_features(&enabled);
        let value = unsafe { requested(&info) };
        assert_eq!(value["core_source"], "pEnabledFeatures");
        assert_eq!(value["core"]["shader_int64"], true);
        assert_eq!(value["core"]["geometry_shader"], true);
        assert_eq!(value["core"]["robust_buffer_access"], false);
        assert_eq!(value["core"]["wide_lines"], false);
    }
    #[test]
    fn features2_and_extensions_preserve_enabled_and_disabled_bits() {
        let mut core2 = vk::PhysicalDeviceFeatures2::default()
            .features(vk::PhysicalDeviceFeatures::default().shader_int64(true));
        let mut vulkan12 =
            vk::PhysicalDeviceVulkan12Features::default().buffer_device_address(true);
        let mut shader = vk::PhysicalDeviceShaderObjectFeaturesEXT::default().shader_object(true);
        let extensions = [c"VK_EXT_shader_object".as_ptr()];
        let info = vk::DeviceCreateInfo::default()
            .enabled_extension_names(&extensions)
            .push_next(&mut core2)
            .push_next(&mut vulkan12)
            .push_next(&mut shader);
        let value = unsafe { requested(&info) };
        assert_eq!(value["core_source"], "VkPhysicalDeviceFeatures2");
        assert_eq!(value["core"]["shader_int64"], true);
        assert_eq!(value["core"]["sample_rate_shading"], false);
        assert_eq!(value["extensions"], json!(["VK_EXT_shader_object"]));
        let structs = value["structs"].as_array().unwrap();
        let v12 = structs
            .iter()
            .find(|v| v["name"] == "VkPhysicalDeviceVulkan12Features")
            .unwrap();
        assert_eq!(v12["features"]["buffer_device_address"], true);
        assert_eq!(
            v12["features"]["buffer_device_address_capture_replay"],
            false
        );
        assert_eq!(value["unsupported_feature_structs"], json!([]));
    }
    #[test]
    fn missing_features_disable_every_core_bit_and_unknown_chain_is_explicit() {
        let unknown = vk::BaseInStructure {
            s_type: vk::StructureType::from_raw(123456789),
            p_next: std::ptr::null(),
            ..Default::default()
        };
        let info = vk::DeviceCreateInfo {
            p_next: (&unknown as *const vk::BaseInStructure<'_>).cast(),
            ..Default::default()
        };
        let value = unsafe { requested(&info) };
        assert!(
            value["core"]
                .as_object()
                .unwrap()
                .values()
                .all(|v| v == false)
        );
        assert_eq!(value["unsupported_feature_structs"], json!([123456789]));
    }
}
