//! 从一个真相源生成 C 头文件：`include/obscuravm.h`。
//!
//! 头文件是**契约**，不是手写文档——手写必然与实现漂移。

use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let header = manifest.join("../../include/obscuravm.h");

    println!("cargo:rerun-if-changed=src/lib.rs");
    println!("cargo:rerun-if-changed=cbindgen.toml");

    cbindgen::Builder::new()
        .with_crate(&manifest)
        .with_config(cbindgen::Config::from_file(manifest.join("cbindgen.toml")).unwrap())
        .generate()
        .expect("cbindgen failed")
        .write_to_file(header);
}
