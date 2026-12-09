//! Native mixed-frame workload using the production xcl Vulkan runtime APIs.
use xcl_vk_runtime::{ash::vk, VkContext, GraphicsDesc, DynamicGraphicsPipeline, ImageAlloc, ImageDesc, Swapchain, Window, spv};
fn main(){run().unwrap();}
fn run()->Result<(),String>{
    let ctx=VkContext::new(&xcl_config::XclVkConfig::default())?;
    let window=Window::new("Signum mixed native frame",320,240)?;
    let mut swapchain=Swapchain::new(&ctx,&window,xcl_config::PresentMode::Mailbox)?;
    let size=vk::Extent2D{width:160,height:120};let formats=[vk::Format::R8G8B8A8_UNORM];
    let color=ImageAlloc::new(&ctx,ImageDesc::d2(formats[0],160,120,vk::ImageUsageFlags::COLOR_ATTACHMENT|vk::ImageUsageFlags::TRANSFER_SRC))?;
    let depth=ImageAlloc::new(&ctx,ImageDesc::d2(vk::Format::D32_SFLOAT,160,120,vk::ImageUsageFlags::DEPTH_STENCIL_ATTACHMENT|vk::ImageUsageFlags::TRANSFER_SRC))?;
    let (vs,fs)=triangle_shaders();
    let mut desc=GraphicsDesc::new(&vs,&fs,&formats);desc.depth_format=vk::Format::D32_SFLOAT;desc.push_size=96;desc.push_stages=vk::ShaderStageFlags::VERTEX;
    let pipeline=DynamicGraphicsPipeline::new(&ctx,&desc,None)?;
    let d=&ctx.device;
    unsafe {
        let pool=d.create_command_pool(&vk::CommandPoolCreateInfo::default().queue_family_index(ctx.gfx_queue.family),None).map_err(|e|format!("pool {e:?}"))?;
        let commands=d.allocate_command_buffers(&vk::CommandBufferAllocateInfo::default().command_pool(pool).level(vk::CommandBufferLevel::PRIMARY).command_buffer_count(3)).map_err(|e|format!("commands {e:?}"))?;
        // All three distinct generations are recorded before the first presentation.
        for (frame,&cmd) in commands.iter().enumerate(){
            d.begin_command_buffer(cmd,&vk::CommandBufferBeginInfo::default()).map_err(|e|format!("begin {e:?}"))?;
            color.transition(cmd,if frame==0 {vk::ImageLayout::UNDEFINED}else{vk::ImageLayout::TRANSFER_SRC_OPTIMAL},vk::ImageLayout::COLOR_ATTACHMENT_OPTIMAL);
            depth.transition(cmd,if frame==0 {vk::ImageLayout::UNDEFINED}else{vk::ImageLayout::DEPTH_ATTACHMENT_OPTIMAL},vk::ImageLayout::DEPTH_ATTACHMENT_OPTIMAL);
            let colors=[vk::RenderingAttachmentInfo::default().image_view(color.attachment_view).image_layout(vk::ImageLayout::COLOR_ATTACHMENT_OPTIMAL).load_op(if frame==0 {vk::AttachmentLoadOp::CLEAR}else{vk::AttachmentLoadOp::LOAD}).store_op(vk::AttachmentStoreOp::STORE).clear_value(vk::ClearValue{color:vk::ClearColorValue{float32:[0.0,0.0,0.0,1.0]}})];
            let depth_attachment=vk::RenderingAttachmentInfo::default().image_view(depth.attachment_view).image_layout(vk::ImageLayout::DEPTH_ATTACHMENT_OPTIMAL).load_op(if frame==0 {vk::AttachmentLoadOp::CLEAR}else{vk::AttachmentLoadOp::LOAD}).store_op(vk::AttachmentStoreOp::STORE).clear_value(vk::ClearValue{depth_stencil:vk::ClearDepthStencilValue{depth:1.0,stencil:0}});
            d.cmd_begin_rendering(cmd,&vk::RenderingInfo::default().render_area(vk::Rect2D{offset:vk::Offset2D::default(),extent:size}).layer_count(1).color_attachments(&colors).depth_attachment(&depth_attachment));
            pipeline.bind(cmd,size);
            d.cmd_set_depth_test_enable(cmd,true);d.cmd_set_depth_write_enable(cmd,true);d.cmd_set_depth_compare_op(cmd,vk::CompareOp::LESS_OR_EQUAL);
            let z=0.72-frame as f32*0.21;
            let draws:[[[f32;4];6];2]=[
                [[-0.85,-0.72,z,1.0],[0.73,-0.55,z-0.12,1.0],[-0.15,0.86,z+0.08,1.0],
                 [0.13+frame as f32*0.07,0.29,0.83,1.0],[0.77,0.18+frame as f32*0.05,0.34,1.0],[0.42,0.91,0.16+frame as f32*0.06,1.0]],
                [[-0.47,-0.31,z-0.24,1.0],[0.92,0.14,z+0.21,1.0],[0.31,0.93,z-0.11,1.0],
                 [0.62,0.09,0.37,1.0],[0.24,0.68,0.95,1.0],[0.88,0.53,0.21,1.0]],
            ];
            for values in draws {
                let push:Vec<u8>=values.iter().flatten().flat_map(|f|f.to_le_bytes()).collect();
                d.cmd_push_constants(cmd,pipeline.layout,vk::ShaderStageFlags::VERTEX,0,&push);
                d.cmd_draw(cmd,3,1,0,0);
            }
            d.cmd_end_rendering(cmd);
            color.transition(cmd,vk::ImageLayout::COLOR_ATTACHMENT_OPTIMAL,vk::ImageLayout::TRANSFER_SRC_OPTIMAL);
            d.end_command_buffer(cmd).map_err(|e|format!("end {e:?}"))?;
        }
        for (frame,&cmd) in commands.iter().enumerate(){
            {let queue=ctx.gfx_queue.lock();d.queue_submit(*queue,&[vk::SubmitInfo::default().command_buffers(&[cmd])],vk::Fence::null()).map_err(|e|format!("draw submit {e:?}"))?;d.queue_wait_idle(*queue).map_err(|e|format!("draw wait {e:?}"))?;}
            if !swapchain.present_image(&window,color.image,vk::ImageLayout::TRANSFER_SRC_OPTIMAL,size)?{return Err(format!("frame {frame} not presented"))}
            println!("native mixed frame {frame} presented");
        }
        d.device_wait_idle().map_err(|e|format!("idle {e:?}"))?;d.destroy_command_pool(pool,None);
    }
    Ok(())
}

// Use the runtime's native SPIR-V builder, with smooth color interpolation.
fn triangle_shaders()->(Vec<u32>,Vec<u32>){
    use spv::{SpvBuilder,Stage,BuiltIn};
    let mut b=SpvBuilder::new(Stage::Vertex);
    let f=b.t_f32();let v4=b.t_vec(f,4);let u=b.t_u32();
    let pc=b.push_constants(&[v4;6]);let pos=b.output(v4,None);let color=b.output_flat(v4,0);
    let vid=b.builtin(BuiltIn::VertexIndex);let vid=b.bitcast(u,vid);
    let one=b.c_u32(1);let two=b.c_u32(2);let is1=b.eq(vid,one);let is2=b.eq(vid,two);
    for (start,out) in [(0,pos),(3,color)] {
        let a=b.load_member(pc,start);let c=b.load_member(pc,start+1);let d=b.load_member(pc,start+2);
        let ac=b.select(is1,c,a);let value=b.select(is2,d,ac);b.store(out,value);
    }
    let vs=smooth(b.finish());
    let mut b=SpvBuilder::new(Stage::Fragment);let f=b.t_f32();let v4=b.t_vec(f,4);
    let input=b.input_flat(v4,0);let output=b.output(v4,Some(0));let value=b.load(v4,input);b.store(output,value);
    (vs,smooth(b.finish()))
}
fn smooth(words:Vec<u32>)->Vec<u32>{
    let mut out=words[..5].to_vec();let mut at=5;
    while at<words.len(){let count=(words[at]>>16) as usize;let opcode=words[at]&65535;
        if !(opcode==71 && count==3 && words[at+2]==14){out.extend_from_slice(&words[at..at+count]);}at+=count;
    }
    out
}
