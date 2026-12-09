fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args_os().collect();
    anyhow::ensure!(
        args.len() == 3,
        "usage: inspect <capture.sqlite> <event-id>"
    );
    let store = occam_vk_store::Store::read(std::path::Path::new(&args[1]))?;
    let capture = occam_vk_descriptors::load(&store, args[2].to_str().unwrap().parse()?)?;
    println!(
        "consumer shader={} writer shader={:?}",
        capture.shader,
        capture.writer.as_ref().map(|w| &w.shader)
    );
    for (index, descriptor) in capture.descriptors.iter().enumerate() {
        let decoded = occam_vk_descriptors::proven_storage_encoding(&store, &capture, index)?;
        println!(
            "set {} binding {} raw={} GPU-written={} proven-address-range={decoded:?}",
            descriptor.set, descriptor.binding, descriptor.raw, descriptor.gpu_written
        );
    }
    Ok(())
}
