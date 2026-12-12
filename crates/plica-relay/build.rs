fn main() {
    println!("cargo:rerun-if-changed=src/fs_space.c");
    cc::Build::new()
        .file("src/fs_space.c")
        .warnings(false)
        .compile("plica_fs_space");
}
