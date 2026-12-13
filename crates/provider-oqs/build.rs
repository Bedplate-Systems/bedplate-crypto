fn main() {
    #[cfg(feature = "experimental-oqs")]
    {
        println!("cargo:rerun-if-env-changed=OQS_DIR");
        println!("cargo:rerun-if-changed=src/bridge.c");
        let root = std::path::PathBuf::from(
            std::env::var_os("OQS_DIR")
                .expect("set OQS_DIR to a patched static liboqs installation"),
        );
        let libdir = root.join("lib");
        let windows = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows");
        let archive = if windows { "oqs.lib" } else { "liboqs.a" };
        println!("cargo:rerun-if-changed={}", libdir.join(archive).display());
        println!(
            "cargo:rerun-if-changed={}",
            root.join("include").join("oqs").display()
        );
        cc::Build::new()
            .file("src/bridge.c")
            .include(root.join("include"))
            .compile("bp_oqs_bridge");
        println!("cargo:rustc-link-search=native={}", libdir.display());
        println!("cargo:rustc-link-lib=static=oqs");
        if windows {
            println!("cargo:rustc-link-lib=bcrypt");
        }
    }
}
