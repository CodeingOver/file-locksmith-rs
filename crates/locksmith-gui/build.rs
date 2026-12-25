use std::env;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/app.ico");
    println!("cargo:rerun-if-changed=assets/app.manifest");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    // When cross-checking from Linux with windows-gnu without mingw windres installed,
    // skip resource compilation cleanly so `cargo check` / `clippy` work anywhere.
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "gnu" && !cfg!(windows) && !has_windres() {
        return;
    }

    let mut res = winresource::WindowsResource::new();
    res.set_icon("assets/app.ico");
    res.set_manifest_file("assets/app.manifest");
    res.set("ProductName", "File Locksmith (Rust)");
    res.set(
        "FileDescription",
        "Find and end processes locking files or folders",
    );
    res.set("OriginalFilename", "file-locksmith.exe");

    if let Err(err) = res.compile() {
        panic!("Failed to compile Windows resources: {err}");
    }
}

fn has_windres() -> bool {
    Command::new("x86_64-w64-mingw32-windres")
        .arg("--version")
        .output()
        .is_ok()
        || Command::new("windres").arg("--version").output().is_ok()
}
