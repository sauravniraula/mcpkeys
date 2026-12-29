use std::{env, path::Path, process::Command};

fn main() {
    tauri_build::build();
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        build_biometric_helper();
    }
}

/// CryptoKit's Secure Enclave API is only available from Swift.
fn build_biometric_helper() {
    const SOURCE: &str = "src/biometric.swift";
    println!("cargo:rerun-if-changed={SOURCE}");

    let out_dir = env::var("OUT_DIR").unwrap();
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").unwrap().as_str() {
        "aarch64" => "arm64".to_string(),
        other => other.to_string(),
    };
    let sdk = xcrun(&["--show-sdk-path"]);
    let swiftc = xcrun(&["--find", "swiftc"]);
    let status = Command::new(&swiftc)
        .args(["-emit-library", "-static", "-parse-as-library", "-O"])
        .args(["-module-name", "KsBiometric", "-sdk", &sdk])
        .args(["-target", &format!("{arch}-apple-macosx11.0")])
        .args(["-o", &format!("{out_dir}/libks_biometric.a"), SOURCE])
        .status()
        .expect("failed to run swiftc");
    assert!(status.success(), "failed to compile {SOURCE}");

    let toolchain = Path::new(&swiftc).ancestors().nth(2).unwrap();
    println!("cargo:rustc-link-search=native={out_dir}");
    println!("cargo:rustc-link-search=native={sdk}/usr/lib/swift");
    println!(
        "cargo:rustc-link-search=native={}/lib/swift/macosx",
        toolchain.display()
    );
    println!("cargo:rustc-link-lib=static=ks_biometric");
}

fn xcrun(args: &[&str]) -> String {
    let output = Command::new("xcrun")
        .args(["--sdk", "macosx"])
        .args(args)
        .output()
        .expect("xcrun not found; install the Xcode command line tools");
    assert!(
        output.status.success(),
        "xcrun failed; install the Xcode command line tools with `xcode-select --install`"
    );
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}
