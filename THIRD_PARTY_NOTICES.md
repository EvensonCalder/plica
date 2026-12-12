# Third-Party Notices

This repository includes and links third-party components under their respective open-source licenses.

## HashWX (LGPL-3.0-only)

- **Component**: `tevador/hashwx` v1.0.0 (`74b567a31276a4c5d7cb232a5b7639467f49f961`)
- **Upstream**: https://github.com/tevador/hashwx
- **Vendored path**: `crates/plica-pow/vendor/hashwx/`
- **License**: GNU Lesser General Public License v3.0 only (`LGPL-3.0-only`), full text at `crates/plica-pow/vendor/hashwx/LICENSE`.

Release archives include the LGPL text in `HASHWX-LICENSE` and the accompanying GPLv3 text in `HASHWX-GPL-3.0.txt`. The source tree includes the latter in `crates/plica-pow/GPL-3.0.txt`. To relink, download the matching source archive from the same GitHub release, replace the vendored HashWX sources with a compatible version and run `cargo build --workspace --release --locked`.

### LGPL-3.0 §4 Notice & Relinking

`plica-pow` compiles the vendored C implementation of HashWX via `crates/plica-pow/build.rs` and links it statically into `plica`, `plica-relay`, and `capsa`.

If you distribute prebuilt binaries of `plica`, `plica-relay`, or `capsa` (Combined Works under LGPL-3.0 §4), you must:
1. Give prominent notice that HashWX is used and covered by the LGPL-3.0-only license, accompanied by copies of the GNU GPLv3 and GNU LGPLv3 licenses.
2. Provide the corresponding source code of `plica` / `plica-relay` / `capsa` (which is open source under MIT OR Apache-2.0) or relinkable object files / build instructions sufficient to replace `crates/plica-pow/vendor/hashwx/` with a modified compatible version of HashWX and rebuild via `cargo build --workspace --release`.
