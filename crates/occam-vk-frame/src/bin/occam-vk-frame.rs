use anyhow::{Context, Result};
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    anyhow::ensure!(
        args.len() == 2 || args.len() == 3,
        "usage: signum-frame <capture.sqlite> <present.capture event id> [export.raw]"
    );
    if args[0] == "--list" {
        let db = occam_vk_store::Store::read(std::path::Path::new(&args[1]))?;
        let mut stmt = db
            .db
            .prepare("SELECT id FROM events WHERE kind='present.capture' ORDER BY id")?;
        for id in stmt.query_map([], |r| r.get::<_, i64>(0))? {
            println!("{}", id?);
        }
        return Ok(());
    }
    let id = args[1].to_str().context("event id encoding")?.parse()?;
    let path = std::path::Path::new(&args[0]);
    if args.len() == 3 {
        occam_vk_frame::export(path, id, std::path::Path::new(&args[2]))?;
        println!("exported replayed frame {id}");
    } else {
        occam_vk_frame::verify(path, id)?;
        println!("verified complete supported mixed frame {id}");
    }
    Ok(())
}
