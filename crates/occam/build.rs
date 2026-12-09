//! Ensure `occam.exe` has an 8 MiB stack (for deep clap command trees in debug builds) and
//! delay-loads Direct3D DLLs so `occam-d3d-cli`'s runtime loader picks the real system DLLs
//! even if D3D shim DLLs live in the same folder.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins=/STACK:8388608");
        for dll in ["d3d11.dll", "dxgi.dll", "d3d12.dll"] {
            println!("cargo:rustc-link-arg-bins=/DELAYLOAD:{dll}");
        }
        println!("cargo:rustc-link-arg-bins=delayimp.lib");
        println!("cargo:rustc-link-arg-bins=/IGNORE:4199");
    }
}
