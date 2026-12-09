use std::collections::HashSet;
#[derive(Default)]
struct ReplayState { bound:bool, required:HashSet<&'static str>, dynamic:HashSet<String>, push_ranges:Vec<(u32,u32,u32)>, pushed:HashSet<(u32,u32)> }
fn dynamic_command(state:vk::DynamicState)->Result<&'static str> {
    Ok(match state {
        vk::DynamicState::VIEWPORT=>"vkCmdSetViewport",vk::DynamicState::SCISSOR=>"vkCmdSetScissor",
        vk::DynamicState::CULL_MODE=>"vkCmdSetCullMode",vk::DynamicState::FRONT_FACE=>"vkCmdSetFrontFace",
        vk::DynamicState::PRIMITIVE_TOPOLOGY=>"vkCmdSetPrimitiveTopology",vk::DynamicState::DEPTH_TEST_ENABLE=>"vkCmdSetDepthTestEnable",
        vk::DynamicState::DEPTH_WRITE_ENABLE=>"vkCmdSetDepthWriteEnable",vk::DynamicState::DEPTH_COMPARE_OP=>"vkCmdSetDepthCompareOp",
        vk::DynamicState::DEPTH_BIAS_ENABLE=>"vkCmdSetDepthBiasEnable",vk::DynamicState::DEPTH_BIAS=>"vkCmdSetDepthBias",
        vk::DynamicState::BLEND_CONSTANTS=>"vkCmdSetBlendConstants",vk::DynamicState::STENCIL_REFERENCE=>"vkCmdSetStencilReference",
        vk::DynamicState::LINE_WIDTH=>"vkCmdSetLineWidth",_=>bail!("unsupported required pipeline dynamic state {state:?}"),
    })
}
fn push_ranges(v:&Value)->Result<Vec<(u32,u32,u32)>> {a(v,"push_ranges")?.iter().map(|r|Ok((n(r,"stages")?,n(r,"offset")?,n(r,"size")?))).collect()}
impl ReplayState {
    fn observe(&mut self,store:&Store,id:i64,kind:&str,v:&Value)->Result<()> {
        match kind {
            "vkCmdSetViewport"|"vkCmdSetScissor"=>ensure!(u(v,"first")?==0 && a(v,"values")?.len()==1,"one viewport/scissor required"),
            "vkCmdSetViewportWithCount"|"vkCmdSetScissorWithCount"=>ensure!(a(v,"values")?.len()==1,"one viewport/scissor required"),
            "vkCmdSetDepthClampEnableEXT"=>ensure!(n(v,"value")?==0,"depthClamp feature unsupported"),
            "vkCmdSetPolygonModeEXT"=>ensure!(i(v,"value")?==vk::PolygonMode::FILL.as_raw(),"nonfill feature unsupported"),
            "vkCmdSetLineWidth"=>ensure!(f(v,"value")?==1.0,"wideLines feature unsupported"),
            "vkCmdSetDepthBias"=>ensure!(f(v,"clamp")?==0.0,"depthBiasClamp feature unsupported"),
            "vkCmdSetStencilTestEnable"=>ensure!(n(v,"value")?==0,"shader-object stencil dynamic dependencies unsupported"),
            "vkCmdSetColorBlendEnableEXT"=>ensure!(numbers(&v["values"])?.iter().all(|v|*v==0),"shader-object blend dependencies unsupported"),
            "vkCmdBindPipeline"=>{
                self.dynamic.clear();
                let (created,p)=event(store,"vkCreateGraphicsPipelines",u(v,"pipeline")?,id)?;
                self.required=numbers(&p["dynamic"])?.into_iter().map(|n|dynamic_command(vk::DynamicState::from_raw(n as i32))).collect::<Result<_>>()?;
                let (_,layout)=event(store,"vkCreatePipelineLayout",u(&p,"layout")?,created)?;
                self.push_ranges=push_ranges(&layout)?;self.pushed.clear();self.bound=true;
            }
            "vkCmdBindShadersEXT"=>{
                self.dynamic.clear();
                self.required=["vkCmdSetViewportWithCount","vkCmdSetScissorWithCount","vkCmdSetRasterizerDiscardEnable","vkCmdSetCullMode","vkCmdSetFrontFace","vkCmdSetDepthTestEnable","vkCmdSetDepthWriteEnable","vkCmdSetDepthCompareOp","vkCmdSetDepthBiasEnable","vkCmdSetDepthBias","vkCmdSetStencilTestEnable","vkCmdSetPrimitiveTopology","vkCmdSetPrimitiveRestartEnable","vkCmdSetVertexInputEXT","vkCmdSetPolygonModeEXT","vkCmdSetRasterizationSamplesEXT","vkCmdSetSampleMaskEXT","vkCmdSetAlphaToCoverageEnableEXT","vkCmdSetDepthClampEnableEXT","vkCmdSetColorBlendEnableEXT","vkCmdSetColorBlendEquationEXT","vkCmdSetColorWriteMaskEXT"].into_iter().collect();
                let stages=numbers(&v["stages"])?;
                let ids=a(v,"shaders")?;ensure!(stages.len()==ids.len(),"shader binding count mismatch");
                self.push_ranges.clear();self.pushed.clear();self.bound=false;
                let mut vertex=false;let mut fragment=false;
                for (stage,object) in stages.iter().zip(ids) {
                    let object=object.as_u64().context("shader object")?;if object==0{continue;}
                    ensure!(*stage==vk::ShaderStageFlags::VERTEX.as_raw() || *stage==vk::ShaderStageFlags::FRAGMENT.as_raw(),"unsupported shader stage");
                    let (_,record)=event(store,"vkCreateShadersEXT",object,id)?;
                    ensure!(n(&record,"stage")?==*stage,"shader stage does not match object");
                    self.push_ranges.extend(push_ranges(&record)?);
                    vertex|=*stage==vk::ShaderStageFlags::VERTEX.as_raw();fragment|=*stage==vk::ShaderStageFlags::FRAGMENT.as_raw();
                }
                ensure!(vertex && fragment,"vertex and fragment shader objects required");self.bound=true;
            }
            "vkCmdPushConstants"=>{
                let stages=n(v,"stages")?;let offset=n(v,"offset")?;let end=offset.checked_add(n(v,"size")?).context("push range overflow")?;
                ensure!(end<=256,"push constants above supported 256-byte range");
                for bit in 0..32 {if stages&(1<<bit)!=0 {for byte in offset..end {self.pushed.insert((1<<bit,byte));}}}
            }
            "vkCmdDraw"=>{
                ensure!(self.bound,"draw has no captured graphics pipeline/shader binding");
                for name in &self.required {ensure!(self.dynamic.contains(*name),"draw lacks captured dynamic state {name}");}
                for &(stages,offset,size) in &self.push_ranges {
                    let end=offset.checked_add(size).context("push range overflow")?;ensure!(end<=256,"oversized push range");
                    for bit in 0..32 {if stages&(1<<bit)!=0 {for byte in offset..end {ensure!(self.pushed.contains(&(1<<bit,byte)),"draw lacks captured push byte {byte} for stage {}",1<<bit);}}}
                }
            }
            _=>{}
        }
        if kind.starts_with("vkCmdSet") {self.dynamic.insert(kind.into());}
        Ok(())
    }
}

/// Validate absence of shader resource dependencies this backend cannot reconstruct.
/// xcl declares PhysicalStorageBufferAddresses even for shaders without pointer types;
/// declaration alone is allowed, but actual physical pointers/conversions are rejected.
fn validate_spirv(words:&[u32])->Result<()> {
    ensure!(words.len()>=5 && words[0]==0x07230203,"invalid SPIR-V header");
    let mut offset=5;
    while offset<words.len() {
        let word=words[offset];let count=(word>>16) as usize;let op=word&0xffff;
        ensure!(count>0 && offset.checked_add(count).is_some_and(|end|end<=words.len()),"invalid SPIR-V instruction length");
        let inst=&words[offset..offset+count];
        if op==17 {ensure!(count==2 && [1,11,5347].contains(&inst[1]),"unsupported shader capability");}
        ensure!(op!=4417 && op!=4418,"untyped pointer resource closure unsupported");
        if op==32 || op==39 {ensure!(count>=3,"invalid pointer type");ensure!(inst[2]!=5349,"BDA relocation not implemented (physical pointer type)");}
        ensure!(op!=117 && op!=120,"BDA relocation not implemented (pointer/address conversion)");
        if op==59 {ensure!(count>=4,"invalid variable");ensure!(![0,2,10,11,12,5349].contains(&inst[3]),"shader descriptor/storage resource closure unavailable");}
        offset+=count;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn module(instructions:&[u32])->Vec<u32>{let mut m=vec![0x07230203,0x00010600,0,16,0];m.extend(instructions);m}
    #[test]
    fn unused_physical_address_capability_is_not_a_resource_access(){
        assert!(validate_spirv(&module(&[(2<<16)|17,5347])).is_ok());
        assert!(validate_spirv(&module(&[(4<<16)|32,1,5349,2])).is_err());
        assert!(validate_spirv(&module(&[(3<<16)|39,1,5349])).is_err());
        assert!(validate_spirv(&module(&[(4<<16)|120,1,2,3])).is_err());
    }
    #[test]
    fn storage_and_untyped_resources_fail_closed(){
        for storage in [0,2,10,11,12,5349]{assert!(validate_spirv(&module(&[(4<<16)|59,1,2,storage])).is_err());}
        for op in [4417,4418]{assert!(validate_spirv(&module(&[(3<<16)|op,1,12])).is_err());}
    }
    #[test]
    fn malformed_instruction_cannot_skip_resource_scan(){
        assert!(validate_spirv(&module(&[0])).is_err());
        assert!(validate_spirv(&module(&[(8<<16)|17,1])).is_err());
    }
}



