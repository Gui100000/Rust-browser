# Third-Party Licenses

<!--
  AUTO-GENERATED FILE — DO NOT EDIT MANUALLY.
  Regenerate with: python3 scripts/generate_third_party_licenses.py
  Verify freshness: python3 scripts/generate_third_party_licenses.py --check
-->

This file lists all third-party Rust crates resolved in `Cargo.lock` across all workspace features for **Rust-browser** (`Gui100000/Rust-browser`).

- **Project License:** MIT ([`LICENSE`](./LICENSE))
- **License & Supply-Chain Policy:** Enforced via [`deny.toml`](./deny.toml) and [`docs/adr/0003-pure-rust-policy-and-exception-registry.md`](./docs/adr/0003-pure-rust-policy-and-exception-registry.md)
- **Total Third-Party Crates:** `312`
- **Generator Script:** [`scripts/generate_third_party_licenses.py`](./scripts/generate_third_party_licenses.py) (deterministic `cargo metadata --format-version 1 --all-features --locked`)

---

## MPL-2.0 Source-Availability Notices (Isolated Exceptions)

Global workspace licensing is strictly permissive (`MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, `Unlicense`). Weak copyleft `MPL-2.0` is **never** globally allowed; it is isolated in [`deny.toml`](./deny.toml) `[licenses.exceptions]` to specific optional or planned components:

| Crate | Status in `Cargo.lock` | Isolation Boundary | Upstream Source Availability (MPL-2.0 §3.2) |
| --- | --- | --- | --- |
| `adblock` | Present (`0.13.7`) | Optional `web-engine/adblock` Cargo feature (disabled by default) | [https://github.com/brave/adblock-rust/](https://github.com/brave/adblock-rust/) |
| `symphonia` | Planned / Not in `Cargo.lock` | Planned Phase 6 audio decoding (`media-describer`, not yet in `Cargo.lock`) | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-core` | Planned / Not in `Cargo.lock` | Planned Phase 6 audio decoding (`media-describer`, not yet in `Cargo.lock`) | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-metadata` | Planned / Not in `Cargo.lock` | Planned Phase 6 audio decoding (`media-describer`, not yet in `Cargo.lock`) | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-utils-xiph` | Planned / Not in `Cargo.lock` | Planned Phase 6 audio decoding (`media-describer`, not yet in `Cargo.lock`) | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |

> **MPL-2.0 Compliance Notice:** Any binary distribution compiled with `--features adblock` (or future Phase 6 `symphonia*` crates) must preserve the `MPL-2.0` license notice and provide access to the corresponding Covered Software source code (unmodified upstream crates are available from crates.io and the upstream repositories linked above; any modifications to MPL-2.0 files must be made available under MPL-2.0). Multi-licensed crates that include `MPL-2.0` alongside permissive alternatives (such as `htmlescape`, licensed `Apache-2.0 / MIT / MPL-2.0`) are consumed under their permissive `MIT` or `Apache-2.0` license terms.

---

## License Distribution Summary

| SPDX License Expression | Crate Count |
| --- | ---: |
| `MIT OR Apache-2.0` | 152 |
| `MIT` | 52 |
| `Apache-2.0 OR MIT` | 31 |
| `Unicode-3.0` | 18 |
| `MIT/Apache-2.0` | 15 |
| `Unlicense OR MIT` | 12 |
| `Apache-2.0` | 3 |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 3 |
| `BSD-3-Clause` | 3 |
| `Zlib` | 3 |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 2 |
| `BSD-3-Clause OR MIT OR Apache-2.0` | 2 |
| `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | 2 |
| `Unlicense/MIT` | 2 |
| `Zlib OR Apache-2.0 OR MIT` | 2 |
| `(Apache-2.0 OR MIT) AND BSD-3-Clause` | 1 |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 1 |
| `0BSD OR MIT OR Apache-2.0` | 1 |
| `Apache-2.0 / MIT` | 1 |
| `Apache-2.0 / MIT / MPL-2.0` | 1 |
| `Apache-2.0 OR BSL-1.0` | 1 |
| `BSD-3-Clause/MIT` | 1 |
| `MIT OR Zlib OR Apache-2.0` | 1 |
| `MPL-2.0` | 1 |
| `zlib-acknowledgement OR MIT` | 1 |

---

## Complete Third-Party Crate Inventory

| Crate | Version | License | Source / Repository |
| --- | --- | --- | --- |
| `accesskit` | `0.25.2` | `MIT OR Apache-2.0` | [https://github.com/AccessKit/accesskit](https://github.com/AccessKit/accesskit) |
| `adblock` | `0.13.7` | `MPL-2.0` | [https://github.com/brave/adblock-rust/](https://github.com/brave/adblock-rust/) |
| `addr` | `0.15.6` | `MIT/Apache-2.0` | [https://github.com/addr-rs/addr](https://github.com/addr-rs/addr) |
| `adler2` | `2.0.1` | `0BSD OR MIT OR Apache-2.0` | [https://github.com/oyvindln/adler2](https://github.com/oyvindln/adler2) |
| `aead` | `0.6.1` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/traits](https://github.com/RustCrypto/traits) |
| `aes` | `0.9.4` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/block-ciphers](https://github.com/RustCrypto/block-ciphers) |
| `aho-corasick` | `1.1.5` | `Unlicense OR MIT` | [https://github.com/BurntSushi/aho-corasick](https://github.com/BurntSushi/aho-corasick) |
| `aligned-vec` | `0.6.4` | `MIT` | [https://github.com/sarah-ek/aligned-vec/](https://github.com/sarah-ek/aligned-vec/) |
| `alloc-no-stdlib` | `3.0.0` | `BSD-3-Clause` | [https://github.com/dropbox/rust-alloc-no-stdlib](https://github.com/dropbox/rust-alloc-no-stdlib) |
| `alloc-stdlib` | `0.3.0` | `BSD-3-Clause` | [https://github.com/dropbox/rust-alloc-no-stdlib](https://github.com/dropbox/rust-alloc-no-stdlib) |
| `allocator-api2` | `0.2.22` | `MIT OR Apache-2.0` | [https://github.com/zakarumych/allocator-api2](https://github.com/zakarumych/allocator-api2) |
| `arc-swap` | `1.9.5` | `MIT OR Apache-2.0` | [https://github.com/vorner/arc-swap](https://github.com/vorner/arc-swap) |
| `argon2` | `0.6.0` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/password-hashes](https://github.com/RustCrypto/password-hashes) |
| `arrayvec` | `0.7.9` | `MIT OR Apache-2.0` | [https://github.com/bluss/arrayvec](https://github.com/bluss/arrayvec) |
| `async-channel` | `2.5.0` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/async-channel](https://github.com/smol-rs/async-channel) |
| `async-trait` | `0.1.92` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/async-trait](https://github.com/dtolnay/async-trait) |
| `autocfg` | `1.5.1` | `Apache-2.0 OR MIT` | [https://github.com/cuviper/autocfg](https://github.com/cuviper/autocfg) |
| `base64` | `0.23.1` | `MIT OR Apache-2.0` | [https://github.com/marshallpierce/rust-base64](https://github.com/marshallpierce/rust-base64) |
| `base64ct` | `1.8.3` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/formats](https://github.com/RustCrypto/formats) |
| `bitflags` | `2.13.2` | `MIT OR Apache-2.0` | [https://github.com/bitflags/bitflags](https://github.com/bitflags/bitflags) |
| `bitpacking` | `0.9.3` | `MIT` | [https://github.com/quickwit-oss/bitpacking](https://github.com/quickwit-oss/bitpacking) |
| `blake2` | `0.11.0` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/hashes](https://github.com/RustCrypto/hashes) |
| `block-buffer` | `0.12.2` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `boa_ast` | `0.22.0` | `Unlicense OR MIT` | [https://github.com/boa-dev/boa](https://github.com/boa-dev/boa) |
| `boa_engine` | `0.22.0` | `Unlicense OR MIT` | [https://github.com/boa-dev/boa](https://github.com/boa-dev/boa) |
| `boa_gc` | `0.22.0` | `Unlicense OR MIT` | [https://github.com/boa-dev/boa](https://github.com/boa-dev/boa) |
| `boa_interner` | `0.22.0` | `Unlicense OR MIT` | [https://github.com/boa-dev/boa](https://github.com/boa-dev/boa) |
| `boa_macros` | `0.22.0` | `Unlicense OR MIT` | [https://github.com/boa-dev/boa](https://github.com/boa-dev/boa) |
| `boa_parser` | `0.22.0` | `Unlicense OR MIT` | [https://github.com/boa-dev/boa](https://github.com/boa-dev/boa) |
| `boa_string` | `0.22.0` | `Unlicense OR MIT` | [https://github.com/boa-dev/boa](https://github.com/boa-dev/boa) |
| `bon` | `3.10.3` | `MIT OR Apache-2.0` | [https://github.com/elastio/bon](https://github.com/elastio/bon) |
| `bon-macros` | `3.10.3` | `MIT OR Apache-2.0` | [https://github.com/elastio/bon](https://github.com/elastio/bon) |
| `brotli-decompressor` | `6.4.2` | `BSD-3-Clause/MIT` | [https://github.com/dropbox/rust-brotli-decompressor](https://github.com/dropbox/rust-brotli-decompressor) |
| `bumpalo` | `3.20.4` | `MIT OR Apache-2.0` | [https://github.com/fitzgen/bumpalo](https://github.com/fitzgen/bumpalo) |
| `bytemuck` | `1.25.2` | `Zlib OR Apache-2.0 OR MIT` | [https://github.com/Lokathor/bytemuck](https://github.com/Lokathor/bytemuck) |
| `bytemuck_derive` | `1.12.1` | `Zlib OR Apache-2.0 OR MIT` | [https://github.com/Lokathor/bytemuck](https://github.com/Lokathor/bytemuck) |
| `byteorder` | `1.5.1` | `Unlicense OR MIT` | [https://github.com/BurntSushi/byteorder](https://github.com/BurntSushi/byteorder) |
| `census` | `0.4.2` | `MIT` | [https://github.com/quickwit-inc/census](https://github.com/quickwit-inc/census) |
| `cfg-if` | `1.0.5` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/cfg-if](https://github.com/rust-lang/cfg-if) |
| `chacha20` | `0.10.2` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/stream-ciphers](https://github.com/RustCrypto/stream-ciphers) |
| `chacha20poly1305` | `0.11.0` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/AEADs](https://github.com/RustCrypto/AEADs) |
| `cipher` | `0.5.2` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/traits](https://github.com/RustCrypto/traits) |
| `cmov` | `0.5.4` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `concurrent-queue` | `2.5.0` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/concurrent-queue](https://github.com/smol-rs/concurrent-queue) |
| `const-oid` | `0.10.3` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/formats](https://github.com/RustCrypto/formats) |
| `core_detect` | `1.0.0` | `MIT/Apache-2.0` | [https://github.com/thomcc/core_detect](https://github.com/thomcc/core_detect) |
| `cow-utils` | `0.1.3` | `MIT` | [https://github.com/RReverser/cow-utils-rs](https://github.com/RReverser/cow-utils-rs) |
| `cpubits` | `0.1.1` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `cpufeatures` | `0.3.2` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `crc32fast` | `1.5.6` | `MIT OR Apache-2.0` | [https://github.com/srijs/rust-crc32fast](https://github.com/srijs/rust-crc32fast) |
| `crossbeam-channel` | `0.5.17` | `MIT OR Apache-2.0` | [https://github.com/crossbeam-rs/crossbeam](https://github.com/crossbeam-rs/crossbeam) |
| `crossbeam-deque` | `0.8.8` | `MIT OR Apache-2.0` | [https://github.com/crossbeam-rs/crossbeam](https://github.com/crossbeam-rs/crossbeam) |
| `crossbeam-epoch` | `0.9.21` | `MIT OR Apache-2.0` | [https://github.com/crossbeam-rs/crossbeam](https://github.com/crossbeam-rs/crossbeam) |
| `crossbeam-utils` | `0.8.23` | `MIT OR Apache-2.0` | [https://github.com/crossbeam-rs/crossbeam](https://github.com/crossbeam-rs/crossbeam) |
| `crunchy` | `0.2.4` | `MIT` | [https://github.com/eira-fransham/crunchy](https://github.com/eira-fransham/crunchy) |
| `crypto-common` | `0.2.2` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/traits](https://github.com/RustCrypto/traits) |
| `ctutils` | `0.4.9` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `darling` | `0.24.1` | `MIT` | [https://github.com/TedDriggs/darling](https://github.com/TedDriggs/darling) |
| `darling_core` | `0.24.1` | `MIT` | [https://github.com/TedDriggs/darling](https://github.com/TedDriggs/darling) |
| `darling_macro` | `0.24.1` | `MIT` | [https://github.com/TedDriggs/darling](https://github.com/TedDriggs/darling) |
| `dashmap` | `6.2.1` | `MIT` | [https://github.com/xacrimon/dashmap](https://github.com/xacrimon/dashmap) |
| `datasketches` | `0.5.0` | `Apache-2.0` | [https://github.com/apache/datasketches-rust](https://github.com/apache/datasketches-rust) |
| `deranged` | `0.5.9` | `MIT OR Apache-2.0` | [https://github.com/jhpratt/deranged](https://github.com/jhpratt/deranged) |
| `digest` | `0.11.3` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/traits](https://github.com/RustCrypto/traits) |
| `displaydoc` | `0.2.7` | `MIT OR Apache-2.0` | [https://github.com/yaahc/displaydoc](https://github.com/yaahc/displaydoc) |
| `downcast-rs` | `2.0.2` | `MIT OR Apache-2.0` | [https://github.com/marcianx/downcast-rs](https://github.com/marcianx/downcast-rs) |
| `dynify` | `0.1.2` | `MIT OR Apache-2.0` | [https://github.com/loichyan/dynify](https://github.com/loichyan/dynify) |
| `dynify-macros` | `0.1.2` | `MIT OR Apache-2.0` | [https://github.com/loichyan/dynify](https://github.com/loichyan/dynify) |
| `either` | `1.19.0` | `MIT OR Apache-2.0` | [https://github.com/rayon-rs/either](https://github.com/rayon-rs/either) |
| `encoding_rs` | `0.8.44` | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | [https://github.com/hsivonen/encoding_rs](https://github.com/hsivonen/encoding_rs) |
| `equator` | `0.4.2` | `MIT` | [https://github.com/sarah-ek/equator/](https://github.com/sarah-ek/equator/) |
| `equator-macro` | `0.4.2` | `MIT` | [https://github.com/sarah-ek/equator/](https://github.com/sarah-ek/equator/) |
| `equivalent` | `1.0.3` | `Apache-2.0 OR MIT` | [https://github.com/indexmap-rs/equivalent](https://github.com/indexmap-rs/equivalent) |
| `erased-serde` | `0.4.11` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/erased-serde](https://github.com/dtolnay/erased-serde) |
| `event-listener` | `5.4.2` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/event-listener](https://github.com/smol-rs/event-listener) |
| `event-listener-strategy` | `0.5.4` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/event-listener-strategy](https://github.com/smol-rs/event-listener-strategy) |
| `fast-float2` | `0.2.4` | `MIT OR Apache-2.0` | [https://github.com/Alexhuszagh/fast-float-rust](https://github.com/Alexhuszagh/fast-float-rust) |
| `fastdivide` | `0.4.2` | `zlib-acknowledgement OR MIT` | [https://github.com/fulmicoton/fastdivide](https://github.com/fulmicoton/fastdivide) |
| `fastrand` | `2.5.0` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/fastrand](https://github.com/smol-rs/fastrand) |
| `fixedbitset` | `0.5.9` | `MIT OR Apache-2.0` | [https://github.com/petgraph/fixedbitset](https://github.com/petgraph/fixedbitset) |
| `flatbuffers` | `25.12.19` | `Apache-2.0` | [https://github.com/google/flatbuffers](https://github.com/google/flatbuffers) |
| `fnv` | `1.0.7` | `Apache-2.0 / MIT` | [https://github.com/servo/rust-fnv](https://github.com/servo/rust-fnv) |
| `foldhash` | `0.1.5` | `Zlib` | [https://github.com/orlp/foldhash](https://github.com/orlp/foldhash) |
| `foldhash` | `0.2.0` | `Zlib` | [https://github.com/orlp/foldhash](https://github.com/orlp/foldhash) |
| `frostem` | `1.20260821.8` | `BSD-3-Clause` | [https://github.com/Xuanwo/frostem](https://github.com/Xuanwo/frostem) |
| `futures-concurrency` | `7.7.1` | `MIT OR Apache-2.0` | [https://github.com/yoshuawuyts/futures-concurrency](https://github.com/yoshuawuyts/futures-concurrency) |
| `futures-core` | `0.3.34` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/futures-rs](https://github.com/rust-lang/futures-rs) |
| `futures-io` | `0.3.34` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/futures-rs](https://github.com/rust-lang/futures-rs) |
| `futures-lite` | `2.7.0` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/futures-lite](https://github.com/smol-rs/futures-lite) |
| `futures-macro` | `0.3.34` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/futures-rs](https://github.com/rust-lang/futures-rs) |
| `futures-task` | `0.3.34` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/futures-rs](https://github.com/rust-lang/futures-rs) |
| `futures-util` | `0.3.34` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/futures-rs](https://github.com/rust-lang/futures-rs) |
| `getrandom` | `0.3.4` | `MIT OR Apache-2.0` | [https://github.com/rust-random/getrandom](https://github.com/rust-random/getrandom) |
| `getrandom` | `0.4.4` | `MIT OR Apache-2.0` | [https://github.com/rust-random/getrandom](https://github.com/rust-random/getrandom) |
| `hashbrown` | `0.14.5` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/hashbrown](https://github.com/rust-lang/hashbrown) |
| `hashbrown` | `0.15.5` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/hashbrown](https://github.com/rust-lang/hashbrown) |
| `hashbrown` | `0.17.2` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/hashbrown](https://github.com/rust-lang/hashbrown) |
| `heck` | `0.5.0` | `MIT OR Apache-2.0` | [https://github.com/withoutboats/heck](https://github.com/withoutboats/heck) |
| `hermit-abi` | `0.5.3` | `MIT OR Apache-2.0` | [https://github.com/hermit-os/hermit-rs](https://github.com/hermit-os/hermit-rs) |
| `html5ever` | `0.40.1` | `MIT OR Apache-2.0` | [https://github.com/servo/html5ever](https://github.com/servo/html5ever) |
| `htmlescape` | `0.3.1` | `Apache-2.0 / MIT / MPL-2.0` | [https://github.com/veddan/rust-htmlescape](https://github.com/veddan/rust-htmlescape) |
| `hybrid-array` | `0.4.16` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/hybrid-array](https://github.com/RustCrypto/hybrid-array) |
| `icu_collections` | `2.3.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_locale_core` | `2.4.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_normalizer` | `2.3.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_normalizer_data` | `2.3.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_properties` | `2.3.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_properties_data` | `2.3.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_provider` | `2.4.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `ident_case` | `1.0.1` | `MIT/Apache-2.0` | [https://github.com/TedDriggs/ident_case](https://github.com/TedDriggs/ident_case) |
| `idna` | `1.1.0` | `MIT OR Apache-2.0` | [https://github.com/servo/rust-url/](https://github.com/servo/rust-url/) |
| `idna_adapter` | `1.2.2` | `Apache-2.0 OR MIT` | [https://github.com/hsivonen/idna_adapter](https://github.com/hsivonen/idna_adapter) |
| `indexmap` | `2.15.0` | `Apache-2.0 OR MIT` | [https://github.com/indexmap-rs/indexmap](https://github.com/indexmap-rs/indexmap) |
| `inout` | `0.2.6` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `intrusive-collections` | `0.10.3` | `MIT OR Apache-2.0` | [https://github.com/Amanieu/intrusive-rs](https://github.com/Amanieu/intrusive-rs) |
| `inventory` | `0.3.25` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/inventory](https://github.com/dtolnay/inventory) |
| `itertools` | `0.14.0` | `MIT OR Apache-2.0` | [https://github.com/rust-itertools/itertools](https://github.com/rust-itertools/itertools) |
| `itertools` | `0.15.0` | `MIT OR Apache-2.0` | [https://github.com/rust-itertools/itertools](https://github.com/rust-itertools/itertools) |
| `itoa` | `1.0.19` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/itoa](https://github.com/dtolnay/itoa) |
| `js-sys` | `0.3.107` | `MIT OR Apache-2.0` | [https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/js-sys](https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/js-sys) |
| `levenshtein_automata` | `0.2.1` | `MIT` | [https://github.com/tantivy-search/levenshtein-automata](https://github.com/tantivy-search/levenshtein-automata) |
| `libc` | `0.2.191` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/libc](https://github.com/rust-lang/libc) |
| `libm` | `0.2.16` | `MIT` | [https://github.com/rust-lang/compiler-builtins](https://github.com/rust-lang/compiler-builtins) |
| `litemap` | `0.8.3` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `lock_api` | `0.4.14` | `MIT OR Apache-2.0` | [https://github.com/Amanieu/parking_lot](https://github.com/Amanieu/parking_lot) |
| `log` | `0.4.35` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/log](https://github.com/rust-lang/log) |
| `lru` | `0.18.5` | `MIT` | [https://github.com/jeromefroe/lru-rs.git](https://github.com/jeromefroe/lru-rs.git) |
| `lz4_flex` | `0.14.2` | `MIT` | [https://github.com/pseitz/lz4_flex](https://github.com/pseitz/lz4_flex) |
| `markup5ever` | `0.40.0` | `MIT OR Apache-2.0` | [https://github.com/servo/html5ever](https://github.com/servo/html5ever) |
| `md-5` | `0.11.0` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/hashes](https://github.com/RustCrypto/hashes) |
| `measure_time` | `0.9.0` | `MIT` | [https://github.com/PSeitz/rust_measure_time](https://github.com/PSeitz/rust_measure_time) |
| `memchr` | `2.8.4` | `Unlicense OR MIT` | [https://github.com/BurntSushi/memchr](https://github.com/BurntSushi/memchr) |
| `minimal-lexical` | `0.2.1` | `MIT/Apache-2.0` | [https://github.com/Alexhuszagh/minimal-lexical](https://github.com/Alexhuszagh/minimal-lexical) |
| `miniz_oxide` | `0.9.1` | `MIT OR Zlib OR Apache-2.0` | [https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide](https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide) |
| `multiversion_no_op` | `1.0.0` | `Apache-2.0 OR MIT` | [https://github.com/hsivonen/multiversion_no_op](https://github.com/hsivonen/multiversion_no_op) |
| `murmurhash32` | `0.4.0` | `MIT` | [https://github.com/quickwit-inc/murmurhash32](https://github.com/quickwit-inc/murmurhash32) |
| `new_debug_unreachable` | `1.0.6` | `MIT` | [https://github.com/mbrubeck/rust-debug-unreachable](https://github.com/mbrubeck/rust-debug-unreachable) |
| `nom` | `7.1.3` | `MIT` | [https://github.com/Geal/nom](https://github.com/Geal/nom) |
| `num-bigint` | `0.5.1` | `MIT OR Apache-2.0` | [https://github.com/rust-num/num-bigint](https://github.com/rust-num/num-bigint) |
| `num-conv` | `0.2.2` | `MIT OR Apache-2.0` | [https://github.com/jhpratt/num-conv](https://github.com/jhpratt/num-conv) |
| `num-integer` | `0.1.47` | `MIT OR Apache-2.0` | [https://github.com/rust-num/num-integer](https://github.com/rust-num/num-integer) |
| `num-traits` | `0.2.19` | `MIT OR Apache-2.0` | [https://github.com/rust-num/num-traits](https://github.com/rust-num/num-traits) |
| `num_cpus` | `1.17.0` | `MIT OR Apache-2.0` | [https://github.com/seanmonstar/num_cpus](https://github.com/seanmonstar/num_cpus) |
| `num_enum` | `0.7.6` | `BSD-3-Clause OR MIT OR Apache-2.0` | [https://github.com/illicitonion/num_enum](https://github.com/illicitonion/num_enum) |
| `num_enum_derive` | `0.7.6` | `BSD-3-Clause OR MIT OR Apache-2.0` | [https://github.com/illicitonion/num_enum](https://github.com/illicitonion/num_enum) |
| `num_threads` | `0.1.8` | `MIT OR Apache-2.0` | [https://github.com/jhpratt/num_threads](https://github.com/jhpratt/num_threads) |
| `ocrs` | `0.14.0` | `MIT OR Apache-2.0` | [https://github.com/robertknight/ocrs](https://github.com/robertknight/ocrs) |
| `once_cell` | `1.21.4` | `MIT OR Apache-2.0` | [https://github.com/matklad/once_cell](https://github.com/matklad/once_cell) |
| `oneshot` | `0.1.13` | `MIT OR Apache-2.0` | [https://github.com/faern/oneshot](https://github.com/faern/oneshot) |
| `oneshot` | `0.2.1` | `MIT OR Apache-2.0` | [https://github.com/faern/oneshot](https://github.com/faern/oneshot) |
| `ordered-float` | `5.5.1` | `MIT` | [https://github.com/reem/rust-ordered-float](https://github.com/reem/rust-ordered-float) |
| `ownedbytes` | `0.9.0` | `MIT` | [https://github.com/quickwit-oss/tantivy](https://github.com/quickwit-oss/tantivy) |
| `parking` | `2.2.1` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/parking](https://github.com/smol-rs/parking) |
| `parking_lot` | `0.12.5` | `MIT OR Apache-2.0` | [https://github.com/Amanieu/parking_lot](https://github.com/Amanieu/parking_lot) |
| `parking_lot_core` | `0.9.12` | `MIT OR Apache-2.0` | [https://github.com/Amanieu/parking_lot](https://github.com/Amanieu/parking_lot) |
| `password-hash` | `0.6.1` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/traits](https://github.com/RustCrypto/traits) |
| `pastey` | `0.2.3` | `MIT OR Apache-2.0` | [https://github.com/as1100k/pastey](https://github.com/as1100k/pastey) |
| `percent-encoding` | `2.3.2` | `MIT OR Apache-2.0` | [https://github.com/servo/rust-url/](https://github.com/servo/rust-url/) |
| `phc` | `0.6.1` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/formats](https://github.com/RustCrypto/formats) |
| `phf` | `0.14.0` | `MIT` | [https://github.com/rust-phf/rust-phf](https://github.com/rust-phf/rust-phf) |
| `phf_codegen` | `0.14.0` | `MIT` | [https://github.com/rust-phf/rust-phf](https://github.com/rust-phf/rust-phf) |
| `phf_generator` | `0.14.0` | `MIT` | [https://github.com/rust-phf/rust-phf](https://github.com/rust-phf/rust-phf) |
| `phf_macros` | `0.14.0` | `MIT` | [https://github.com/rust-phf/rust-phf](https://github.com/rust-phf/rust-phf) |
| `phf_shared` | `0.14.0` | `MIT` | [https://github.com/rust-phf/rust-phf](https://github.com/rust-phf/rust-phf) |
| `pin-project` | `1.2.0` | `Apache-2.0 OR MIT` | [https://github.com/taiki-e/pin-project](https://github.com/taiki-e/pin-project) |
| `pin-project-internal` | `1.2.0` | `Apache-2.0 OR MIT` | [https://github.com/taiki-e/pin-project](https://github.com/taiki-e/pin-project) |
| `pin-project-lite` | `0.2.19` | `Apache-2.0 OR MIT` | [https://github.com/taiki-e/pin-project-lite](https://github.com/taiki-e/pin-project-lite) |
| `poly1305` | `0.9.1` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/universal-hashes](https://github.com/RustCrypto/universal-hashes) |
| `portable-atomic` | `1.15.0` | `Apache-2.0 OR MIT` | [https://github.com/taiki-e/portable-atomic](https://github.com/taiki-e/portable-atomic) |
| `potential_utf` | `0.1.6` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `powerfmt` | `0.2.1` | `MIT OR Apache-2.0` | [https://github.com/jhpratt/powerfmt](https://github.com/jhpratt/powerfmt) |
| `ppv-lite86` | `0.2.21` | `MIT OR Apache-2.0` | [https://github.com/cryptocorrosion/cryptocorrosion](https://github.com/cryptocorrosion/cryptocorrosion) |
| `precomputed-hash` | `0.1.1` | `MIT` | [https://github.com/emilio/precomputed-hash](https://github.com/emilio/precomputed-hash) |
| `prettyplease` | `0.3.0` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/prettyplease](https://github.com/dtolnay/prettyplease) |
| `proc-macro-crate` | `3.5.0` | `MIT OR Apache-2.0` | [https://github.com/bkchr/proc-macro-crate](https://github.com/bkchr/proc-macro-crate) |
| `proc-macro2` | `1.0.107` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/proc-macro2](https://github.com/dtolnay/proc-macro2) |
| `psl` | `2.1.277` | `MIT/Apache-2.0` | [https://github.com/addr-rs/psl](https://github.com/addr-rs/psl) |
| `psl-types` | `2.0.11` | `MIT/Apache-2.0` | [https://github.com/addr-rs/psl-types](https://github.com/addr-rs/psl-types) |
| `quote` | `1.0.47` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/quote](https://github.com/dtolnay/quote) |
| `r-efi` | `5.3.0` | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | [https://github.com/r-efi/r-efi](https://github.com/r-efi/r-efi) |
| `r-efi` | `7.2.0` | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | [https://github.com/r-efi/r-efi](https://github.com/r-efi/r-efi) |
| `rand` | `0.10.5` | `MIT OR Apache-2.0` | [https://github.com/rust-random/rand](https://github.com/rust-random/rand) |
| `rand` | `0.9.5` | `MIT OR Apache-2.0` | [https://github.com/rust-random/rand](https://github.com/rust-random/rand) |
| `rand_chacha` | `0.9.0` | `MIT OR Apache-2.0` | [https://github.com/rust-random/rand](https://github.com/rust-random/rand) |
| `rand_core` | `0.10.1` | `MIT OR Apache-2.0` | [https://github.com/rust-random/rand_core](https://github.com/rust-random/rand_core) |
| `rand_core` | `0.9.5` | `MIT OR Apache-2.0` | [https://github.com/rust-random/rand](https://github.com/rust-random/rand) |
| `rayon` | `1.12.0` | `MIT OR Apache-2.0` | [https://github.com/rayon-rs/rayon](https://github.com/rayon-rs/rayon) |
| `rayon-core` | `1.13.0` | `MIT OR Apache-2.0` | [https://github.com/rayon-rs/rayon](https://github.com/rayon-rs/rayon) |
| `redox_syscall` | `0.5.18` | `MIT` | [https://gitlab.redox-os.org/redox-os/syscall](https://gitlab.redox-os.org/redox-os/syscall) |
| `regex` | `1.13.2` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/regex](https://github.com/rust-lang/regex) |
| `regex-automata` | `0.4.19` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/regex](https://github.com/rust-lang/regex) |
| `regex-syntax` | `0.8.12` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/regex](https://github.com/rust-lang/regex) |
| `regress` | `0.12.0` | `MIT OR Apache-2.0` | [https://github.com/ridiculousfish/regress](https://github.com/ridiculousfish/regress) |
| `rten` | `0.28.0` | `MIT OR Apache-2.0` | [https://github.com/robertknight/rten](https://github.com/robertknight/rten) |
| `rten-base` | `0.28.0` | `MIT OR Apache-2.0` | [https://github.com/robertknight/rten](https://github.com/robertknight/rten) |
| `rten-gemm` | `0.28.0` | `MIT OR Apache-2.0` | [https://github.com/robertknight/rten](https://github.com/robertknight/rten) |
| `rten-imageproc` | `0.28.0` | `MIT OR Apache-2.0` | [https://github.com/robertknight/rten](https://github.com/robertknight/rten) |
| `rten-model-file` | `0.28.0` | `MIT OR Apache-2.0` | [https://github.com/robertknight/rten](https://github.com/robertknight/rten) |
| `rten-parallel` | `0.28.0` | `MIT OR Apache-2.0` | [https://github.com/robertknight/rten](https://github.com/robertknight/rten) |
| `rten-sequence` | `0.28.0` | `MIT OR Apache-2.0` | [https://github.com/robertknight/rten](https://github.com/robertknight/rten) |
| `rten-shape-inference` | `0.28.0` | `MIT OR Apache-2.0` | [https://github.com/robertknight/rten](https://github.com/robertknight/rten) |
| `rten-simd` | `0.28.0` | `MIT OR Apache-2.0` | [https://github.com/robertknight/rten](https://github.com/robertknight/rten) |
| `rten-tensor` | `0.28.0` | `MIT OR Apache-2.0` | [https://github.com/robertknight/rten](https://github.com/robertknight/rten) |
| `rten-vecmath` | `0.28.0` | `MIT OR Apache-2.0` | [https://github.com/robertknight/rten](https://github.com/robertknight/rten) |
| `rustc-hash` | `2.1.4` | `Apache-2.0 OR MIT` | [https://github.com/rust-lang/rustc-hash](https://github.com/rust-lang/rustc-hash) |
| `rustc_version` | `0.4.1` | `MIT OR Apache-2.0` | [https://github.com/djc/rustc-version-rs](https://github.com/djc/rustc-version-rs) |
| `rustversion` | `1.0.23` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/rustversion](https://github.com/dtolnay/rustversion) |
| `ryu-js` | `1.0.4` | `Apache-2.0 OR BSL-1.0` | [https://github.com/boa-dev/ryu-js](https://github.com/boa-dev/ryu-js) |
| `scopeguard` | `1.2.0` | `MIT OR Apache-2.0` | [https://github.com/bluss/scopeguard](https://github.com/bluss/scopeguard) |
| `seahash` | `4.1.0` | `MIT` | [https://gitlab.redox-os.org/redox-os/seahash](https://gitlab.redox-os.org/redox-os/seahash) |
| `semver` | `1.0.28` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/semver](https://github.com/dtolnay/semver) |
| `serde` | `1.0.230` | `MIT OR Apache-2.0` | [https://github.com/serde-rs/serde](https://github.com/serde-rs/serde) |
| `serde-tuple-vec-map` | `1.0.1` | `MIT` | [https://github.com/daboross/serde-tuple-vec-map/](https://github.com/daboross/serde-tuple-vec-map/) |
| `serde_core` | `1.0.230` | `MIT OR Apache-2.0` | [https://github.com/serde-rs/serde](https://github.com/serde-rs/serde) |
| `serde_derive` | `1.0.230` | `MIT OR Apache-2.0` | [https://github.com/serde-rs/serde](https://github.com/serde-rs/serde) |
| `serde_json` | `1.0.157` | `MIT OR Apache-2.0` | [https://github.com/serde-rs/json](https://github.com/serde-rs/json) |
| `serde_spanned` | `1.1.3` | `MIT OR Apache-2.0` | [https://github.com/toml-rs/toml](https://github.com/toml-rs/toml) |
| `sha2` | `0.11.3` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/hashes](https://github.com/RustCrypto/hashes) |
| `simdutf8` | `0.1.5` | `MIT OR Apache-2.0` | [https://github.com/rusticstuff/simdutf8](https://github.com/rusticstuff/simdutf8) |
| `siphasher` | `1.0.5` | `MIT OR Apache-2.0` | [https://github.com/jedisct1/rust-siphash](https://github.com/jedisct1/rust-siphash) |
| `sketches-ddsketch` | `0.4.2` | `Apache-2.0` | [https://github.com/mheffner/rust-sketches-ddsketch](https://github.com/mheffner/rust-sketches-ddsketch) |
| `slab` | `0.4.12` | `MIT` | [https://github.com/tokio-rs/slab](https://github.com/tokio-rs/slab) |
| `slotmap` | `1.1.1` | `Zlib` | [https://github.com/orlp/slotmap](https://github.com/orlp/slotmap) |
| `small_btree` | `0.1.0` | `Unlicense OR MIT` | [https://github.com/boa-dev/boa](https://github.com/boa-dev/boa) |
| `smallvec` | `1.16.6` | `MIT OR Apache-2.0` | [https://github.com/smallvec/smallvec](https://github.com/smallvec/smallvec) |
| `spin` | `0.9.9` | `MIT` | [https://github.com/mvdnes/spin-rs.git](https://github.com/mvdnes/spin-rs.git) |
| `stable_deref_trait` | `1.2.1` | `MIT OR Apache-2.0` | [https://github.com/storyyeller/stable_deref_trait](https://github.com/storyyeller/stable_deref_trait) |
| `static_assertions` | `1.1.0` | `MIT OR Apache-2.0` | [https://github.com/nvzqz/static-assertions-rs](https://github.com/nvzqz/static-assertions-rs) |
| `string-interner` | `0.19.0` | `MIT/Apache-2.0` | [https://github.com/robbepop/string-interner](https://github.com/robbepop/string-interner) |
| `string_cache` | `0.11.0` | `MIT OR Apache-2.0` | [https://github.com/servo/string-cache](https://github.com/servo/string-cache) |
| `string_cache_codegen` | `0.11.2` | `MIT OR Apache-2.0` | [https://github.com/servo/string-cache](https://github.com/servo/string-cache) |
| `strsim` | `0.11.1` | `MIT` | [https://github.com/rapidfuzz/strsim-rs](https://github.com/rapidfuzz/strsim-rs) |
| `strum` | `0.28.0` | `MIT` | [https://github.com/Peternator7/strum](https://github.com/Peternator7/strum) |
| `strum_macros` | `0.28.0` | `MIT` | [https://github.com/Peternator7/strum](https://github.com/Peternator7/strum) |
| `syn` | `2.0.119` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/syn](https://github.com/dtolnay/syn) |
| `syn` | `3.0.10` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/syn](https://github.com/dtolnay/syn) |
| `synstructure` | `0.14.0` | `MIT` | [https://github.com/mystor/synstructure](https://github.com/mystor/synstructure) |
| `taffy` | `0.16.1` | `MIT` | [https://github.com/DioxusLabs/taffy](https://github.com/DioxusLabs/taffy) |
| `tag_ptr` | `0.1.0` | `Unlicense OR MIT` | [https://github.com/boa-dev/boa](https://github.com/boa-dev/boa) |
| `tantivy` | `0.27.0` | `MIT` | [https://github.com/quickwit-oss/tantivy](https://github.com/quickwit-oss/tantivy) |
| `tantivy-bitpacker` | `0.27.0` | `MIT` | [https://github.com/quickwit-oss/tantivy](https://github.com/quickwit-oss/tantivy) |
| `tantivy-columnar` | `0.27.0` | `MIT` | [https://github.com/quickwit-oss/tantivy](https://github.com/quickwit-oss/tantivy) |
| `tantivy-common` | `0.27.0` | `MIT` | [https://github.com/quickwit-oss/tantivy](https://github.com/quickwit-oss/tantivy) |
| `tantivy-fst` | `0.5.0` | `Unlicense/MIT` | [https://github.com/quickwit-inc/fst](https://github.com/quickwit-inc/fst) |
| `tantivy-query-grammar` | `0.27.0` | `MIT` | [https://github.com/quickwit-oss/tantivy](https://github.com/quickwit-oss/tantivy) |
| `tantivy-sstable` | `0.27.0` | `MIT` | [https://github.com/quickwit-oss/tantivy](https://github.com/quickwit-oss/tantivy) |
| `tantivy-stacker` | `0.27.0` | `MIT` | [https://github.com/quickwit-oss/tantivy](https://github.com/quickwit-oss/tantivy) |
| `tantivy-tokenizer-api` | `0.7.0` | `MIT` | [https://github.com/quickwit-oss/tantivy](https://github.com/quickwit-oss/tantivy) |
| `tap` | `1.0.1` | `MIT` | [https://github.com/myrrlyn/tap](https://github.com/myrrlyn/tap) |
| `tendril` | `0.5.1` | `MIT OR Apache-2.0` | [https://github.com/servo/html5ever](https://github.com/servo/html5ever) |
| `thin-vec` | `0.2.21` | `MIT OR Apache-2.0` | [https://github.com/mozilla/thin-vec](https://github.com/mozilla/thin-vec) |
| `thiserror` | `1.0.69` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/thiserror](https://github.com/dtolnay/thiserror) |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/thiserror](https://github.com/dtolnay/thiserror) |
| `thiserror-impl` | `1.0.69` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/thiserror](https://github.com/dtolnay/thiserror) |
| `thiserror-impl` | `2.0.21` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/thiserror](https://github.com/dtolnay/thiserror) |
| `time` | `0.3.55` | `MIT OR Apache-2.0` | [https://github.com/time-rs/time](https://github.com/time-rs/time) |
| `time-core` | `0.1.9` | `MIT OR Apache-2.0` | [https://github.com/time-rs/time](https://github.com/time-rs/time) |
| `time-macros` | `0.2.32` | `MIT OR Apache-2.0` | [https://github.com/time-rs/time](https://github.com/time-rs/time) |
| `tinystr` | `0.8.5` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `toml` | `1.2.3+spec-1.1.0` | `MIT OR Apache-2.0` | [https://github.com/toml-rs/toml](https://github.com/toml-rs/toml) |
| `toml_datetime` | `1.1.3+spec-1.1.0` | `MIT OR Apache-2.0` | [https://github.com/toml-rs/toml](https://github.com/toml-rs/toml) |
| `toml_edit` | `0.25.21+spec-1.1.0` | `MIT OR Apache-2.0` | [https://github.com/toml-rs/toml](https://github.com/toml-rs/toml) |
| `toml_parser` | `1.1.7+spec-1.1.0` | `MIT OR Apache-2.0` | [https://github.com/toml-rs/toml](https://github.com/toml-rs/toml) |
| `toml_writer` | `1.2.0+spec-1.1.0` | `MIT OR Apache-2.0` | [https://github.com/toml-rs/toml](https://github.com/toml-rs/toml) |
| `typeid` | `1.0.3` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/typeid](https://github.com/dtolnay/typeid) |
| `typenum` | `1.20.1` | `MIT OR Apache-2.0` | [https://github.com/paholg/typenum](https://github.com/paholg/typenum) |
| `typetag` | `0.2.23` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/typetag](https://github.com/dtolnay/typetag) |
| `typetag-impl` | `0.2.23` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/typetag](https://github.com/dtolnay/typetag) |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | [https://github.com/dtolnay/unicode-ident](https://github.com/dtolnay/unicode-ident) |
| `universal-hash` | `0.6.1` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/traits](https://github.com/RustCrypto/traits) |
| `unwrap-infallible` | `1.0.0` | `MIT OR Apache-2.0` | [https://github.com/mzabaluev/unwrap-infallible](https://github.com/mzabaluev/unwrap-infallible) |
| `utf16_iter` | `1.1.0` | `Apache-2.0 OR MIT` | [https://github.com/hsivonen/utf16_iter](https://github.com/hsivonen/utf16_iter) |
| `utf8-ranges` | `1.0.5` | `Unlicense/MIT` | [https://github.com/BurntSushi/utf8-ranges](https://github.com/BurntSushi/utf8-ranges) |
| `utf8_iter` | `1.1.0` | `Apache-2.0 OR MIT` | [https://github.com/hsivonen/utf8_iter](https://github.com/hsivonen/utf8_iter) |
| `utf_types` | `1.0.0` | `Apache-2.0 OR MIT` | [https://github.com/hsivonen/utf_types](https://github.com/hsivonen/utf_types) |
| `uuid` | `1.29.3` | `Apache-2.0 OR MIT` | [https://github.com/uuid-rs/uuid](https://github.com/uuid-rs/uuid) |
| `version_check` | `0.9.5` | `MIT/Apache-2.0` | [https://github.com/SergioBenitez/version_check](https://github.com/SergioBenitez/version_check) |
| `wasip2` | `1.0.4+wasi-0.2.12` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | [https://github.com/bytecodealliance/wasi-rs](https://github.com/bytecodealliance/wasi-rs) |
| `wasm-bindgen` | `0.2.130` | `MIT OR Apache-2.0` | [https://github.com/wasm-bindgen/wasm-bindgen](https://github.com/wasm-bindgen/wasm-bindgen) |
| `wasm-bindgen-macro` | `0.2.130` | `MIT OR Apache-2.0` | [https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/macro](https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/macro) |
| `wasm-bindgen-macro-support` | `0.2.130` | `MIT OR Apache-2.0` | [https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/macro-support](https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/macro-support) |
| `wasm-bindgen-shared` | `0.2.130` | `MIT OR Apache-2.0` | [https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/shared](https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/shared) |
| `wasmi` | `2.0.6` | `MIT/Apache-2.0` | [https://github.com/wasmi-labs/wasmi](https://github.com/wasmi-labs/wasmi) |
| `wasmi_collections` | `2.0.6` | `MIT/Apache-2.0` | [https://github.com/wasmi-labs/wasmi](https://github.com/wasmi-labs/wasmi) |
| `wasmi_core` | `2.0.6` | `MIT/Apache-2.0` | [https://github.com/wasmi-labs/wasmi](https://github.com/wasmi-labs/wasmi) |
| `wasmi_ir` | `2.0.6` | `MIT/Apache-2.0` | [https://github.com/wasmi-labs/wasmi](https://github.com/wasmi-labs/wasmi) |
| `wasmparser` | `0.228.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | [https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmparser](https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmparser) |
| `web_atoms` | `0.3.0` | `MIT OR Apache-2.0` | [https://github.com/servo/html5ever](https://github.com/servo/html5ever) |
| `winapi` | `0.3.9` | `MIT/Apache-2.0` | [https://github.com/retep998/winapi-rs](https://github.com/retep998/winapi-rs) |
| `winapi-i686-pc-windows-gnu` | `0.4.0` | `MIT/Apache-2.0` | [https://github.com/retep998/winapi-rs](https://github.com/retep998/winapi-rs) |
| `winapi-x86_64-pc-windows-gnu` | `0.4.0` | `MIT/Apache-2.0` | [https://github.com/retep998/winapi-rs](https://github.com/retep998/winapi-rs) |
| `windows-link` | `0.2.1` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `winnow` | `1.0.5` | `MIT` | [https://github.com/winnow-rs/winnow](https://github.com/winnow-rs/winnow) |
| `wit-bindgen` | `0.57.1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | [https://github.com/bytecodealliance/wit-bindgen](https://github.com/bytecodealliance/wit-bindgen) |
| `write16` | `1.0.0` | `Apache-2.0 OR MIT` | [https://github.com/hsivonen/write16](https://github.com/hsivonen/write16) |
| `writeable` | `0.6.4` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `yoke` | `0.8.4` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `yoke-derive` | `0.8.4` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `yolow64` | `0.5.2` | `MIT` | [https://github.com/YOLOW92/yolow64](https://github.com/YOLOW92/yolow64) |
| `yolowdoc` | `0.2.1` | `MIT` | [https://github.com/YOLOW92/yolowdoc](https://github.com/YOLOW92/yolowdoc) |
| `yolowpdf` | `0.3.0` | `MIT` | [https://github.com/YOLOW92/yolowpdf](https://github.com/YOLOW92/yolowpdf) |
| `yolowpdf-stat` | `0.1.0` | `MIT` | [https://github.com/YOLOW92/yolowpdf](https://github.com/YOLOW92/yolowpdf) |
| `zerocopy` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | [https://github.com/google/zerocopy](https://github.com/google/zerocopy) |
| `zerocopy-derive` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | [https://github.com/google/zerocopy](https://github.com/google/zerocopy) |
| `zerofrom` | `0.1.8` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `zerofrom-derive` | `0.1.8` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `zeroize` | `1.9.2` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `zeroize_derive` | `1.5.0` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `zerotrie` | `0.2.5` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `zerovec` | `0.11.9` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `zerovec-derive` | `0.11.7` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `zmij` | `1.0.23` | `MIT` | [https://github.com/dtolnay/zmij](https://github.com/dtolnay/zmij) |
