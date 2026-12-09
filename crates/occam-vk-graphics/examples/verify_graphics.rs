fn main() -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    anyhow::ensure!(
        args.len() == 3,
        "usage: verify DB GRAPHICS_CHECKPOINT_EVENT_ID"
    );
    occam_vk_graphics::replay(std::path::Path::new(&args[1]), args[2].parse()?)?;
    println!("graphics checkpoint {} matches", args[2]);
    Ok(())
}
