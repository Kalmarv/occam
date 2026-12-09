fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let path = args.next().expect("database path");
    let ids = args
        .map(|s| s.parse::<i64>())
        .collect::<Result<Vec<_>, _>>()?;
    for id in ids {
        occam_vk_replay::verify(std::path::Path::new(&path), id)?;
        println!("dispatch {id}: byte-exact PASS");
    }
    Ok(())
}
