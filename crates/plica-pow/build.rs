fn main() {
    let vendor_dir = "vendor/hashwx";
    let sources = [
        "src/compiler.c",
        "src/compiler_a64.c",
        "src/compiler_wasm.c",
        "src/compiler_x86.c",
        "src/context.c",
        "src/hashwx.c",
        "src/program.c",
        "src/program_exec.c",
        "src/siphash_rng.c",
        "src/virtual_memory.c",
    ];

    let mut build = cc::Build::new();
    build
        .include(format!("{vendor_dir}/include"))
        .define("HASHWX_STATIC", None)
        .std("c11")
        .opt_level(3)
        .warnings(false);

    for src in &sources {
        let path = format!("{vendor_dir}/{src}");
        println!("cargo:rerun-if-changed={path}");
        build.file(path);
    }
    let headers = [
        "include/hashwx.h",
        "src/compiler.h",
        "src/context.h",
        "src/instruction.h",
        "src/platform.h",
        "src/program.h",
        "src/siphash_rng.h",
        "src/test_utils.h",
        "src/virtual_memory.h",
    ];
    for hdr in &headers {
        println!("cargo:rerun-if-changed={vendor_dir}/{hdr}");
    }
    println!("cargo:rerun-if-changed=src/jit_probe.c");
    build.file("src/jit_probe.c");

    build.compile("hashwx");
}
