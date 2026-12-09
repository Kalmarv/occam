//! Emit `OCCAM_DX` version metadata (gracefully handling crates.io library packaging without Cargo.lock)
//! and configure MSVC delay-loading of Direct3D DLLs so `runtime.rs` controls which runtime is loaded.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        for dll in ["d3d11.dll", "dxgi.dll", "d3d12.dll"] {
            println!("cargo:rustc-link-arg=/DELAYLOAD:{dll}");
        }
        println!("cargo:rustc-link-arg=delayimp.lib");
        println!("cargo:rustc-link-arg=/IGNORE:4199");
    }

    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let lock = [
        manifest.join("Cargo.lock"),
        manifest.join("../Cargo.lock"),
        manifest.join("../../Cargo.lock"),
    ]
    .into_iter()
    .find(|path| path.is_file());

    let lock_text = lock.and_then(|lock_path| {
        println!("cargo:rerun-if-changed={}", lock_path.display());
        std::fs::read_to_string(&lock_path).ok()
    });
    let pkg_ver = |pkg: &str| {
        lock_text
            .as_deref()
            .and_then(|text| {
                text.split("[[package]]").find_map(|entry| {
                    if entry.lines().any(|l| l == format!("name = \"{pkg}\"")) {
                        entry
                            .lines()
                            .find_map(|l| l.strip_prefix("version = \""))
                            .map(|v| format!("{pkg} {}", v.trim_end_matches('"')))
                    } else {
                        None
                    }
                })
            })
            .unwrap_or_else(|| pkg.to_string())
    };

    println!("cargo:rustc-env=OCCAM_DX={}", pkg_ver("dxil-reader"));
    println!("cargo:rustc-env=OCCAM_IRIDIA={}", pkg_ver("iridia-dxil"));
}
