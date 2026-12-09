fn stencil_state(v:&Value)->Result<vk::StencilOpState>{Ok(vk::StencilOpState{
    fail_op:vk::StencilOp::from_raw(i(v,"fail")?),pass_op:vk::StencilOp::from_raw(i(v,"pass")?),depth_fail_op:vk::StencilOp::from_raw(i(v,"depth_fail")?),compare_op:vk::CompareOp::from_raw(i(v,"compare")?),compare_mask:n(v,"compare_mask")?,write_mask:n(v,"write_mask")?,reference:n(v,"reference")?})}
impl Gpu {
    unsafe fn pipeline(&mut self,store:&Store,id:u64,before:i64)->Result<vk::Pipeline> {
        
        let (created,v)=event(store,"vkCreateGraphicsPipelines",id,before)?;
        if let Some(p)=self.pipelines.get(&(id,created)){return Ok(*p)}
        ensure!(u(&v,"render_pass")?==0 && u(&v,"base_pipeline")?==0 && n(&v,"flags")?==0,"legacy renderpass/derivative/pipeline flags unsupported");
        ensure!(v["tessellation"].is_null(),"tessellation unsupported");
        let layout=self.layout(store,u(&v,"layout")?,created)?;
        let records=a(&v,"stages")?;
        let names=records.iter().map(|s0|Ok(CString::new(s(s0,"entry")?)?)).collect::<Result<Vec<_>>>()?;
        let mut stages=Vec::new();
        for (record,name) in records.iter().zip(&names) {
            ensure!(record["specialization"].is_null(),"pipeline specialization unsupported");
            ensure!(n(record,"flags")?==0,"shader stage flags unsupported");
            let stage=vk::ShaderStageFlags::from_raw(n(record,"stage")?);
            ensure!(stage==vk::ShaderStageFlags::VERTEX || stage==vk::ShaderStageFlags::FRAGMENT,"unsupported shader stage");
            stages.push(vk::PipelineShaderStageCreateInfo::default().stage(stage).module(self.module(store,u(record,"module")?,created)?).name(name));
        }
        let vertex=&v["vertex"];
        ensure!(n(vertex,"flags")?==0,"vertex flags unsupported");
        let bindings=a(vertex,"bindings")?.iter().map(|v|{let x=numbers(v)?;ensure!(x.len()==3,"vertex binding shape");Ok(vk::VertexInputBindingDescription{binding:x[0],stride:x[1],input_rate:vk::VertexInputRate::from_raw(x[2] as i32)})}).collect::<Result<Vec<_>>>()?;
        let attrs=a(vertex,"attributes")?.iter().map(|v|{let x=numbers(v)?;ensure!(x.len()==4,"vertex attribute shape");Ok(vk::VertexInputAttributeDescription{location:x[0],binding:x[1],format:vk::Format::from_raw(x[2] as i32),offset:x[3]})}).collect::<Result<Vec<_>>>()?;
        ensure!(bindings.is_empty() && attrs.is_empty(),"vertex buffer dependency replay unavailable");
        let vi=vk::PipelineVertexInputStateCreateInfo::default().vertex_binding_descriptions(&bindings).vertex_attribute_descriptions(&attrs);
        let x=&v["assembly"];ensure!(n(x,"flags")?==0,"assembly flags unsupported");
        let ia=vk::PipelineInputAssemblyStateCreateInfo::default().topology(vk::PrimitiveTopology::from_raw(i(x,"topology")?)).primitive_restart_enable(n(x,"restart")?!=0);
        let x=&v["viewports"];ensure!(n(x,"flags")?==0,"viewport flags unsupported");
        ensure!(n(x,"viewport_count")?<=1 && n(x,"scissor_count")?<=1,"multiViewport feature unsupported");
        let viewports=a(x,"viewports")?.iter().map(viewport).collect::<Result<Vec<_>>>()?;
        let scissors=a(x,"scissors")?.iter().map(rect).collect::<Result<Vec<_>>>()?;
        let mut vp=vk::PipelineViewportStateCreateInfo::default().viewport_count(n(x,"viewport_count")?).scissor_count(n(x,"scissor_count")?);
        if !viewports.is_empty(){vp=vp.viewports(&viewports)}if !scissors.is_empty(){vp=vp.scissors(&scissors)}
        let x=&v["raster"];ensure!(n(x,"flags")?==0,"raster flags unsupported");
        ensure!(n(x,"depth_clamp")?==0 && i(x,"polygon_mode")?==vk::PolygonMode::FILL.as_raw() && f(x,"line_width")?==1.0 && f(x,"depth_bias_clamp")?==0.0,"pipeline requires unsupported optional raster feature");
        let rs=vk::PipelineRasterizationStateCreateInfo::default().depth_clamp_enable(n(x,"depth_clamp")?!=0).rasterizer_discard_enable(n(x,"discard")?!=0)
            .polygon_mode(vk::PolygonMode::from_raw(i(x,"polygon_mode")?)).cull_mode(vk::CullModeFlags::from_raw(n(x,"cull")?)).front_face(vk::FrontFace::from_raw(i(x,"front")?))
            .depth_bias_enable(n(x,"depth_bias")?!=0).depth_bias_constant_factor(f(x,"depth_bias_constant")?).depth_bias_clamp(f(x,"depth_bias_clamp")?).depth_bias_slope_factor(f(x,"depth_bias_slope")?).line_width(f(x,"line_width")?);
        let x=&v["multisample"];ensure!(n(x,"flags")?==0,"multisample flags unsupported");
        ensure!(n(x,"sample_shading")?==0 && n(x,"alpha_to_one")?==0 && n(x,"samples")?==1,"optional multisample features unsupported");
        let mask=numbers(&x["sample_mask"])?;
        let mut ms=vk::PipelineMultisampleStateCreateInfo::default().rasterization_samples(vk::SampleCountFlags::from_raw(n(x,"samples")?)).sample_shading_enable(n(x,"sample_shading")?!=0).min_sample_shading(f(x,"min_sample_shading")?).alpha_to_coverage_enable(n(x,"alpha_to_coverage")?!=0).alpha_to_one_enable(n(x,"alpha_to_one")?!=0);
        if !mask.is_empty(){ms=ms.sample_mask(&mask)}
        let x=&v["depth"];ensure!(n(x,"flags")?==0,"depth flags unsupported");
        ensure!(n(x,"bounds_test")?==0,"depth bounds feature unsupported");
        let ds=vk::PipelineDepthStencilStateCreateInfo::default().depth_test_enable(n(x,"test")?!=0).depth_write_enable(n(x,"write")?!=0).depth_compare_op(vk::CompareOp::from_raw(i(x,"compare")?))
            .depth_bounds_test_enable(n(x,"bounds_test")?!=0).stencil_test_enable(n(x,"stencil_test")?!=0).front(stencil_state(&x["front"])?).back(stencil_state(&x["back"])?).min_depth_bounds(f(x,"min_bounds")?).max_depth_bounds(f(x,"max_bounds")?);
        let x=&v["blend"];ensure!(n(x,"flags")?==0,"blend flags unsupported");
        ensure!(n(x,"logic_enable")?==0 && a(x,"attachments")?.len()<=1,"logicOp/independent blend unsupported");
        let attachments=a(x,"attachments")?.iter().map(|v|Ok(vk::PipelineColorBlendAttachmentState::default().blend_enable(n(v,"enable")?!=0)
            .src_color_blend_factor(vk::BlendFactor::from_raw(i(v,"src_color")?)).dst_color_blend_factor(vk::BlendFactor::from_raw(i(v,"dst_color")?)).color_blend_op(vk::BlendOp::from_raw(i(v,"color_op")?))
            .src_alpha_blend_factor(vk::BlendFactor::from_raw(i(v,"src_alpha")?)).dst_alpha_blend_factor(vk::BlendFactor::from_raw(i(v,"dst_alpha")?)).alpha_blend_op(vk::BlendOp::from_raw(i(v,"alpha_op")?)).color_write_mask(vk::ColorComponentFlags::from_raw(n(v,"mask")?)))).collect::<Result<Vec<_>>>()?;
        ensure!(attachments.iter().all(|a|[a.src_color_blend_factor,a.dst_color_blend_factor,a.src_alpha_blend_factor,a.dst_alpha_blend_factor].iter().all(|f|!(15..=18).contains(&f.as_raw()))),"dualSrcBlend feature unsupported");
        let constants: [f32;4]=floats(&x["constants"])?.try_into().map_err(|_|anyhow::anyhow!("blend constants length"))?;
        let cb=vk::PipelineColorBlendStateCreateInfo::default().logic_op_enable(n(x,"logic_enable")?!=0).logic_op(vk::LogicOp::from_raw(i(x,"logic_op")?)).blend_constants(constants).attachments(&attachments);
        let dynamic=numbers(&v["dynamic"])?.into_iter().map(|s|vk::DynamicState::from_raw(s as i32)).collect::<Vec<_>>();
        let dy=vk::PipelineDynamicStateCreateInfo::default().dynamic_states(&dynamic);
        let x=&v["rendering"];
        let formats=numbers(&x["colors"])?.into_iter().map(|s|vk::Format::from_raw(s as i32)).collect::<Vec<_>>();
        let mut render=vk::PipelineRenderingCreateInfo::default().view_mask(n(x,"view_mask")?).color_attachment_formats(&formats).depth_attachment_format(vk::Format::from_raw(i(x,"depth")?)).stencil_attachment_format(vk::Format::from_raw(i(x,"stencil")?));
        let info=vk::GraphicsPipelineCreateInfo::default().stages(&stages).vertex_input_state(&vi).input_assembly_state(&ia).viewport_state(&vp).rasterization_state(&rs).multisample_state(&ms).depth_stencil_state(&ds).color_blend_state(&cb).dynamic_state(&dy).layout(layout).push_next(&mut render);
        let result=self.device.create_graphics_pipelines(vk::PipelineCache::null(),&[info],None);
        let pipeline=match result{Ok(p)=>p[0],Err((partial,e))=>{for p in partial{self.device.destroy_pipeline(p,None)}return Err(e.into())}};
        self.pipelines.insert((id,created),pipeline);Ok(pipeline)
    }

    unsafe fn bind_shaders(&mut self,store:&Store,cmd:vk::CommandBuffer,before:i64,v:&Value)->Result<()> {
        let stages=numbers(&v["stages"])?.into_iter().map(vk::ShaderStageFlags::from_raw).collect::<Vec<_>>();
        let ids=a(v,"shaders")?.iter().map(|v|v.as_u64().context("shader id")).collect::<Result<Vec<_>>>()?;
        ensure!(stages.len()==ids.len(),"shader stage/object count mismatch");
        let records=ids.iter().filter(|id|**id!=0).map(|id|event(store,"vkCreateShadersEXT",*id,before).map(|(_,v)|v)).collect::<Result<Vec<_>>>()?;
        let mut code=Vec::new();let mut names=Vec::new();let mut pushes=Vec::new();
        for r in &records {
            ensure!(i(r,"code_type")?==vk::ShaderCodeTypeEXT::SPIRV.as_raw(),"shader binary is device-dependent; SPIR-V required");
            ensure!(a(r,"set_layouts")?.is_empty(),"shader object descriptor closure missing");
            let bytes=store.get_blob(s(r,"code")?)?;ensure!(bytes.len()%4==0,"shader SPIR-V alignment");
            code.push(bytes.chunks_exact(4).map(|v|u32::from_le_bytes(v.try_into().unwrap())).collect::<Vec<_>>());
            validate_spirv(code.last().unwrap())?;
            names.push(CString::new(s(r,"entry")?)?);
            pushes.push(a(r,"push_ranges")?.iter().map(|v|Ok(vk::PushConstantRange{stage_flags:vk::ShaderStageFlags::from_raw(n(v,"stages")?),offset:n(v,"offset")?,size:n(v,"size")?})).collect::<Result<Vec<_>>>()?);
        }
        let mut infos=Vec::new();
        for (j,r) in records.iter().enumerate(){
            let bytes=std::slice::from_raw_parts(code[j].as_ptr().cast::<u8>(),code[j].len()*4);
            infos.push(vk::ShaderCreateInfoEXT::default().flags(vk::ShaderCreateFlagsEXT::from_raw(n(r,"flags")?)).stage(vk::ShaderStageFlags::from_raw(n(r,"stage")?)).next_stage(vk::ShaderStageFlags::from_raw(n(r,"next_stage")?)).code_type(vk::ShaderCodeTypeEXT::SPIRV).code(bytes).name(&names[j]).push_constant_ranges(&pushes[j]));
        }
        let shaders=match self.objects.create_shaders(&infos,None){Ok(s)=>s,Err((partial,e))=>{for s in partial{self.objects.destroy_shader(s,None)}return Err(e.into())}};
        self.shaders.extend(&shaders);
        let mut it=shaders.into_iter();let bound=ids.iter().map(|id|if *id==0{vk::ShaderEXT::null()}else{it.next().unwrap()}).collect::<Vec<_>>();
        let active:Vec<_>=stages.into_iter().zip(bound).filter(|(s,_)|*s==vk::ShaderStageFlags::VERTEX || *s==vk::ShaderStageFlags::FRAGMENT).collect();
        let (stages,bound):(Vec<_>,Vec<_>)=active.into_iter().unzip();
        self.objects.cmd_bind_shaders(cmd,&stages,&bound);Ok(())
    }
}




