# Third-Party Licenses

## Direct Rust Dependencies (`rust/dxf-gate/Cargo.toml` / `Cargo.lock`)
No GPL or LGPL crates appear in direct dependencies. Exact locked versions from `Cargo.lock`:

| Crate | Exact Locked Version(s) | License |
| :--- | :--- | :--- |
| `chrono` | `0.4.45` | MIT OR Apache-2.0 |
| `clap` | `4.6.10` | MIT OR Apache-2.0 |
| `encoding_rs` | `0.8.44` | (Apache-2.0 OR MIT) AND BSD-3-Clause |
| `serde_json` | `1.0.154` | MIT OR Apache-2.0 |
| `sha2` | `0.10.9` | MIT OR Apache-2.0 |
| `windows-sys` | `0.59.0` | MIT OR Apache-2.0 (Windows target only) |

## Transitive Licenses Worth Noting
- `unicode-ident 1.0.27`: `(MIT OR Apache-2.0) AND Unicode-3.0`
- `memchr 2.8.3`: `Unlicense OR MIT`

## Locked Transitive Crate Inventory (`Cargo.lock`, 83 external packages)
All locked external crates in `Cargo.lock` (run `cargo-deny check licenses` or `cargo-license` to audit transitive SPDX metadata independently):

- `android_system_properties 0.1.7`
- `anstream 1.0.1`
- `anstyle 1.0.15`
- `anstyle-parse 1.0.1`
- `anstyle-query 1.1.6`
- `anstyle-wincon 3.0.12`
- `autocfg 1.5.1`
- `block-buffer 0.10.4`
- `bumpalo 3.20.4`
- `cc 1.12.0`
- `cfg-if 1.0.5`
- `chrono 0.4.45`
- `clap 4.6.10`
- `clap_builder 4.6.10`
- `clap_derive 4.6.9`
- `clap_lex 1.1.2`
- `colorchoice 1.0.6`
- `core-foundation-sys 0.8.7`
- `core_detect 1.0.0`
- `cpufeatures 0.2.17`
- `crypto-common 0.1.7`
- `digest 0.10.7`
- `encoding_rs 0.8.44`
- `find-msvc-tools 0.1.16`
- `futures-core 0.3.34`
- `futures-task 0.3.34`
- `futures-util 0.3.34`
- `generic-array 0.14.7`
- `heck 0.5.0`
- `iana-time-zone 0.1.65`
- `iana-time-zone-haiku 0.1.2`
- `is_terminal_polyfill 1.70.2`
- `itoa 1.0.19`
- `js-sys 0.3.107`
- `libc 0.2.191`
- `log 0.4.35`
- `memchr 2.8.3`
- `multiversion_no_op 1.0.0`
- `num-traits 0.2.19`
- `once_cell_polyfill 1.70.2`
- `pin-project-lite 0.2.19`
- `proc-macro2 1.0.107`
- `quote 1.0.47`
- `rustversion 1.0.23`
- `scopeguard 1.2.0`
- `serde 1.0.229`
- `serde_core 1.0.229`
- `serde_derive 1.0.229`
- `serde_json 1.0.154`
- `sha2 0.10.9`
- `shlex 2.0.1`
- `simdutf8 0.1.5`
- `slab 0.4.12`
- `strsim 0.11.1`
- `syn 2.0.119`
- `syn 3.0.10`
- `typenum 1.20.1`
- `unicode-ident 1.0.27`
- `utf8parse 0.2.2`
- `version_check 0.9.5`
- `wasm-bindgen 0.2.130`
- `wasm-bindgen-macro 0.2.130`
- `wasm-bindgen-macro-support 0.2.130`
- `wasm-bindgen-shared 0.2.130`
- `windows-core 0.62.2`
- `windows-implement 0.60.2`
- `windows-interface 0.59.3`
- `windows-link 0.101.0`
- `windows-link 0.2.1`
- `windows-result 0.4.1`
- `windows-strings 0.5.1`
- `windows-sys 0.101.0`
- `windows-sys 0.59.0`
- `windows-targets 0.52.6`
- `windows_aarch64_gnullvm 0.52.6`
- `windows_aarch64_msvc 0.52.6`
- `windows_i686_gnu 0.52.6`
- `windows_i686_gnullvm 0.52.6`
- `windows_i686_msvc 0.52.6`
- `windows_x86_64_gnu 0.52.6`
- `windows_x86_64_gnullvm 0.52.6`
- `windows_x86_64_msvc 0.52.6`
- `zmij 1.0.23`

## Derived Upstream Material
Gate 3 adapter contracts are derived from the following upstream project.

```text
- Repository: https://github.com/BaratiLab/mechanical-engineering-skills
- Pinned Commit: 119b1a946e2ea43784f5d045057b59757a1a7dd1
- License: MIT License

Copyright (c) 2026 Amir Barati Farimani

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Python Reference Implementation (`python/`)
- Uses **Python 3.11+ standard library only** (zero third-party PyPI dependencies).
