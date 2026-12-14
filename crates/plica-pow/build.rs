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

    // On static aarch64-unknown-linux-musl (`+crt-static`), rustc invokes `cc -nodefaultlibs`,
    // omitting `libgcc.a` which supplies `__clear_cache` used by `compiler_a64.c`'s
    // `__builtin___clear_cache` for ARM64 JIT I-cache invalidation.
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("musl")
    {
        let compiler = build.get_compiler();
        if let Ok(output) = compiler
            .to_command()
            .arg("-print-libgcc-file-name")
            .output()
            && output.status.success()
        {
            let path_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let path = std::path::Path::new(&path_str);
            if let (Some(dir), Some(fname)) =
                (path.parent(), path.file_name().and_then(|s| s.to_str()))
                && let Some(lib) = fname.strip_prefix("lib").and_then(|s| s.strip_suffix(".a"))
            {
                println!("cargo:rustc-link-search=native={}", dir.display());
                println!("cargo:rustc-link-lib=static={lib}");
            }
        }
    }
}
