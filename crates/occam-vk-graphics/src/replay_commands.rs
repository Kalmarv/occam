/// Lower one captured graphics command into an existing native command buffer.
/// # Safety
/// Caller owns recording state, rendering scope, object lifetimes and synchronization.
pub unsafe fn replay_command(gpu:&mut Gpu,store:&Store,cmd:vk::CommandBuffer,id:i64,kind:&str,v:&Value)->Result<()> {
    gpu.states.entry(cmd.as_raw()).or_default().observe(store,id,kind,v)?;
    match kind {
        "vkCmdBindPipeline"=>{ensure!(i(v,"bind_point")?==vk::PipelineBindPoint::GRAPHICS.as_raw(),"non-graphics pipeline");let p=gpu.pipeline(store,u(v,"pipeline")?,id)?;gpu.device.cmd_bind_pipeline(cmd,vk::PipelineBindPoint::GRAPHICS,p);}
        "vkCmdBindShadersEXT"=>gpu.bind_shaders(store,cmd,id,v)?,
        "vkCmdPushConstants"=>{let l=gpu.layout(store,u(v,"layout")?,id)?;let bytes=store.get_blob(s(v,"bytes")?)?;ensure!(bytes.len()==n(v,"size")? as usize,"push size mismatch");gpu.device.cmd_push_constants(cmd,l,vk::ShaderStageFlags::from_raw(n(v,"stages")?),n(v,"offset")?,&bytes);}
        "vkCmdDraw"=>gpu.device.cmd_draw(cmd,n(v,"vertices")?,n(v,"instances")?,n(v,"first_vertex")?,n(v,"first_instance")?),
        "vkCmdSetViewport"|"vkCmdSetViewportWithCount"=>{let values=a(v,"values")?.iter().map(viewport).collect::<Result<Vec<_>>>()?;if kind=="vkCmdSetViewport"{gpu.device.cmd_set_viewport(cmd,n(v,"first")?,&values)}else{gpu.device.cmd_set_viewport_with_count(cmd,&values)}}
        "vkCmdSetScissor"|"vkCmdSetScissorWithCount"=>{let values=a(v,"values")?.iter().map(rect).collect::<Result<Vec<_>>>()?;if kind=="vkCmdSetScissor"{gpu.device.cmd_set_scissor(cmd,n(v,"first")?,&values)}else{gpu.device.cmd_set_scissor_with_count(cmd,&values)}}
        "vkCmdSetCullMode"=>gpu.device.cmd_set_cull_mode(cmd,vk::CullModeFlags::from_raw(n(v,"value")?)),
        "vkCmdSetFrontFace"=>gpu.device.cmd_set_front_face(cmd,vk::FrontFace::from_raw(i(v,"value")?)),
        "vkCmdSetPrimitiveTopology"=>gpu.device.cmd_set_primitive_topology(cmd,vk::PrimitiveTopology::from_raw(i(v,"value")?)),
        "vkCmdSetDepthTestEnable"=>gpu.device.cmd_set_depth_test_enable(cmd,n(v,"value")?!=0),
        "vkCmdSetDepthWriteEnable"=>gpu.device.cmd_set_depth_write_enable(cmd,n(v,"value")?!=0),
        "vkCmdSetDepthCompareOp"=>gpu.device.cmd_set_depth_compare_op(cmd,vk::CompareOp::from_raw(i(v,"value")?)),
        "vkCmdSetDepthBiasEnable"=>gpu.device.cmd_set_depth_bias_enable(cmd,n(v,"value")?!=0),
        "vkCmdSetDepthBias"=>gpu.device.cmd_set_depth_bias(cmd,f(v,"constant")?,f(v,"clamp")?,f(v,"slope")?),
        "vkCmdSetLineWidth"=>gpu.device.cmd_set_line_width(cmd,f(v,"value")?),
        "vkCmdSetBlendConstants"=>{let values:[f32;4]=floats(&v["values"])?.try_into().map_err(|_|anyhow::anyhow!("blend constants length"))?;gpu.device.cmd_set_blend_constants(cmd,&values);}
        "vkCmdSetStencilReference"=>gpu.device.cmd_set_stencil_reference(cmd,vk::StencilFaceFlags::from_raw(n(v,"faces")?),n(v,"reference")?),
        "vkCmdSetRasterizerDiscardEnable"=>gpu.device.cmd_set_rasterizer_discard_enable(cmd,n(v,"value")?!=0),
        "vkCmdSetStencilTestEnable"=>gpu.device.cmd_set_stencil_test_enable(cmd,n(v,"value")?!=0),
        "vkCmdSetPrimitiveRestartEnable"=>gpu.device.cmd_set_primitive_restart_enable(cmd,n(v,"value")?!=0),
        "vkCmdSetPolygonModeEXT"=>gpu.objects.cmd_set_polygon_mode(cmd,vk::PolygonMode::from_raw(i(v,"value")?)),
        "vkCmdSetRasterizationSamplesEXT"=>gpu.objects.cmd_set_rasterization_samples(cmd,vk::SampleCountFlags::from_raw(n(v,"value")?)),
        "vkCmdSetSampleMaskEXT"=>gpu.objects.cmd_set_sample_mask(cmd,vk::SampleCountFlags::from_raw(n(v,"samples")?),&numbers(&v["mask"])?),
        "vkCmdSetAlphaToCoverageEnableEXT"=>gpu.objects.cmd_set_alpha_to_coverage_enable(cmd,n(v,"value")?!=0),
        "vkCmdSetDepthClampEnableEXT"=>gpu.objects.cmd_set_depth_clamp_enable(cmd,n(v,"value")?!=0),
        "vkCmdSetColorBlendEnableEXT"=>gpu.objects.cmd_set_color_blend_enable(cmd,n(v,"first")?,&numbers(&v["values"])?),
        "vkCmdSetColorWriteMaskEXT"=>gpu.objects.cmd_set_color_write_mask(cmd,n(v,"first")?,&numbers(&v["values"])?.into_iter().map(vk::ColorComponentFlags::from_raw).collect::<Vec<_>>()),
        "vkCmdSetColorBlendEquationEXT"=>{let values=a(v,"values")?.iter().map(|v|{let x=numbers(v)?;ensure!(x.len()==6,"blend equation length");Ok(vk::ColorBlendEquationEXT{src_color_blend_factor:vk::BlendFactor::from_raw(x[0] as i32),dst_color_blend_factor:vk::BlendFactor::from_raw(x[1] as i32),color_blend_op:vk::BlendOp::from_raw(x[2] as i32),src_alpha_blend_factor:vk::BlendFactor::from_raw(x[3] as i32),dst_alpha_blend_factor:vk::BlendFactor::from_raw(x[4] as i32),alpha_blend_op:vk::BlendOp::from_raw(x[5] as i32)})}).collect::<Result<Vec<_>>>()?;gpu.objects.cmd_set_color_blend_equation(cmd,n(v,"first")?,&values);}
        "vkCmdSetVertexInputEXT"=>{ensure!(a(v,"bindings")?.is_empty() && a(v,"attributes")?.is_empty(),"vertex buffer dependency replay unavailable");let bindings=a(v,"bindings")?.iter().map(|v|{let x=numbers(v)?;ensure!(x.len()==4,"binding length");Ok(vk::VertexInputBindingDescription2EXT::default().binding(x[0]).stride(x[1]).input_rate(vk::VertexInputRate::from_raw(x[2] as i32)).divisor(x[3]))}).collect::<Result<Vec<_>>>()?;let attrs=a(v,"attributes")?.iter().map(|v|{let x=numbers(v)?;ensure!(x.len()==4,"attribute length");Ok(vk::VertexInputAttributeDescription2EXT::default().location(x[0]).binding(x[1]).format(vk::Format::from_raw(x[2] as i32)).offset(x[3]))}).collect::<Result<Vec<_>>>()?;gpu.objects.cmd_set_vertex_input(cmd,&bindings,&attrs);}
        _=>bail!("unsupported graphics command {kind}; resource closure/replay semantics unavailable"),
    }
    Ok(())
}

