fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args_os().collect();
    anyhow::ensure!(args.len() == 3, "usage: verify <capture.sqlite> <event-id>");
    occam_vk_descriptors::verify(
        std::path::Path::new(&args[1]),
        args[2].to_str().unwrap().parse()?,
    )?;
    println!("descriptor consumer GPU checkpoint matches");
    Ok(())
}
