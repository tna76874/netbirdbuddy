fn main() {
    // the target triple, for the self-update asset name
    println!(
        "cargo:rustc-env=NBB_TARGET={}",
        std::env::var("TARGET").unwrap_or_default()
    );
    println!("cargo:rerun-if-changed=build.rs");
}
