# Third-Party Licenses

<!--
  AUTO-GENERATED FILE — DO NOT EDIT MANUALLY.
  Regenerate with: cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- generate-licenses
  Verify freshness: cargo run --quiet --manifest-path tools/repo-tool/Cargo.toml -- generate-licenses --check
-->

This file lists all active third-party Rust crates resolved across `deny.toml` targets (`[graph].targets`) and all workspace features for **Rust-browser** (`Gui100000/Rust-browser`).

- **Project License:** MIT ([`LICENSE`](./LICENSE))
- **License & Supply-Chain Policy:** Enforced via [`deny.toml`](./deny.toml) and [`docs/adr/0003-pure-rust-policy-and-exception-registry.md`](./docs/adr/0003-pure-rust-policy-and-exception-registry.md)
- **Total Third-Party Crates:** `732`
- **Generator Tool:** [`tools/repo-tool`](./tools/repo-tool/Cargo.toml) (deterministic `cargo metadata --format-version 1 --all-features --locked` filtered to active crates via `cargo tree` across `deny.toml` targets)

---

## MPL-2.0 Source-Availability Notices (Isolated Exceptions)

Global workspace licensing is strictly permissive (`MIT`, `Apache-2.0`, `Unicode-3.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Zlib`, `CC0-1.0`, `Unlicense`). Weak copyleft `MPL-2.0` is **never** globally allowed; it is isolated in [`deny.toml`](./deny.toml) `[licenses.exceptions]` to specific optional or planned components:

| Crate | Status in `Cargo.lock` | Isolation Boundary | Upstream Source Availability (MPL-2.0 §3.2) |
| --- | --- | --- | --- |
| `adblock` | Present (`0.13.11`) | Optional `web-engine/adblock` Cargo feature (disabled by default) | [https://github.com/brave/adblock-rust/](https://github.com/brave/adblock-rust/) |
| `cssparser` | Present (`0.38.0`) | Isolated per `deny.toml` `[licenses.exceptions]` | [https://github.com/servo/rust-cssparser](https://github.com/servo/rust-cssparser) |
| `dtoa-short` | Present (`0.3.5`) | Isolated per `deny.toml` `[licenses.exceptions]` | [https://github.com/upsuper/dtoa-short](https://github.com/upsuper/dtoa-short) |
| `symphonia` | Present (`0.6.1`) | Isolated per `deny.toml` `[licenses.exceptions]` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-bundle-flac` | Present (`0.6.1`) | Isolated per `deny.toml` `[licenses.exceptions]` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-bundle-mp3` | Present (`0.6.1`) | Isolated per `deny.toml` `[licenses.exceptions]` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-codec-aac` | Present (`0.6.1`) | Isolated per `deny.toml` `[licenses.exceptions]` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-codec-adpcm` | Present (`0.6.1`) | Isolated per `deny.toml` `[licenses.exceptions]` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-codec-alac` | Present (`0.6.1`) | Isolated per `deny.toml` `[licenses.exceptions]` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-codec-pcm` | Present (`0.6.1`) | Isolated per `deny.toml` `[licenses.exceptions]` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-codec-vorbis` | Present (`0.6.1`) | Isolated per `deny.toml` `[licenses.exceptions]` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-common` | Present (`0.6.1`) | Isolated per `deny.toml` `[licenses.exceptions]` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-core` | Present (`0.6.1`) | Isolated per `deny.toml` `[licenses.exceptions]` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-format-isomp4` | Present (`0.6.1`) | Isolated per `deny.toml` `[licenses.exceptions]` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-format-mkv` | Present (`0.6.1`) | Isolated per `deny.toml` `[licenses.exceptions]` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-format-ogg` | Present (`0.6.1`) | Isolated per `deny.toml` `[licenses.exceptions]` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-format-riff` | Present (`0.6.1`) | Isolated per `deny.toml` `[licenses.exceptions]` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-metadata` | Present (`0.6.1`) | Isolated per `deny.toml` `[licenses.exceptions]` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |

> **MPL-2.0 Compliance Notice:** Any binary distribution compiled with `--features adblock` (or future Phase 6 `symphonia*` crates) must preserve the `MPL-2.0` license notice and provide access to the corresponding Covered Software source code (unmodified upstream crates are available from crates.io and the upstream repositories linked above; any modifications to MPL-2.0 files must be made available under MPL-2.0). Multi-licensed crates that include `MPL-2.0` alongside permissive alternatives (such as `htmlescape`, licensed `Apache-2.0 / MIT / MPL-2.0`) are consumed under their permissive `MIT` or `Apache-2.0` license terms.

---

## License Distribution Summary

| SPDX License Expression | Crate Count |
| --- | ---: |
| `MIT OR Apache-2.0` | 316 |
| `MIT` | 144 |
| `Apache-2.0 OR MIT` | 93 |
| `MIT/Apache-2.0` | 30 |
| `Apache-2.0` | 26 |
| `Unicode-3.0` | 25 |
| `MPL-2.0` | 18 |
| `Unlicense OR MIT` | 15 |
| `Zlib OR Apache-2.0 OR MIT` | 8 |
| `BSD-3-Clause` | 7 |
| `MIT OR Apache-2.0 OR Zlib` | 6 |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 5 |
| `Unlicense/MIT` | 4 |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 3 |
| `ISC` | 3 |
| `Zlib` | 3 |
| `Apache-2.0 OR BSL-1.0` | 2 |
| `Apache-2.0 OR MIT OR Zlib` | 2 |
| `Apache-2.0/MIT` | 2 |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 2 |
| `BSD-3-Clause OR Apache-2.0` | 2 |
| `BSD-3-Clause OR MIT OR Apache-2.0` | 2 |
| `MIT OR Zlib OR Apache-2.0` | 2 |
| `(Apache-2.0 OR MIT) AND BSD-3-Clause` | 1 |
| `(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0` | 1 |
| `0BSD OR MIT OR Apache-2.0` | 1 |
| `Apache-2.0 / MIT` | 1 |
| `Apache-2.0 / MIT / MPL-2.0` | 1 |
| `Apache-2.0 AND MIT` | 1 |
| `Apache-2.0 OR GPL-2.0-only` | 1 |
| `Apache-2.0 OR ISC OR MIT` | 1 |
| `BSD-3-Clause/MIT` | 1 |
| `CC0-1.0 OR MIT-0 OR Apache-2.0` | 1 |
| `CDLA-Permissive-2.0` | 1 |
| `zlib-acknowledgement OR MIT` | 1 |

---

## Complete Third-Party Crate Inventory

| Crate | Version | License | Source / Repository |
| --- | --- | --- | --- |
| `accesskit` | `0.25.2` | `MIT OR Apache-2.0` | [https://github.com/AccessKit/accesskit](https://github.com/AccessKit/accesskit) |
| `accesskit_atspi_common` | `0.21.2` | `MIT OR Apache-2.0` | [https://github.com/AccessKit/accesskit](https://github.com/AccessKit/accesskit) |
| `accesskit_consumer` | `0.39.3` | `MIT OR Apache-2.0` | [https://github.com/AccessKit/accesskit](https://github.com/AccessKit/accesskit) |
| `accesskit_macos` | `0.27.3` | `MIT OR Apache-2.0` | [https://github.com/AccessKit/accesskit](https://github.com/AccessKit/accesskit) |
| `accesskit_unix` | `0.24.2` | `MIT OR Apache-2.0` | [https://github.com/AccessKit/accesskit](https://github.com/AccessKit/accesskit) |
| `accesskit_windows` | `0.35.3` | `MIT OR Apache-2.0` | [https://github.com/AccessKit/accesskit](https://github.com/AccessKit/accesskit) |
| `accesskit_winit` | `0.34.3` | `Apache-2.0` | [https://github.com/AccessKit/accesskit](https://github.com/AccessKit/accesskit) |
| `adblock` | `0.13.11` | `MPL-2.0` | [https://github.com/brave/adblock-rust/](https://github.com/brave/adblock-rust/) |
| `addr` | `0.15.6` | `MIT/Apache-2.0` | [https://github.com/addr-rs/addr](https://github.com/addr-rs/addr) |
| `adler2` | `2.0.1` | `0BSD OR MIT OR Apache-2.0` | [https://github.com/oyvindln/adler2](https://github.com/oyvindln/adler2) |
| `aead` | `0.6.1` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/traits](https://github.com/RustCrypto/traits) |
| `aes` | `0.9.4` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/block-ciphers](https://github.com/RustCrypto/block-ciphers) |
| `aes-gcm` | `0.11.1` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/AEADs](https://github.com/RustCrypto/AEADs) |
| `ahash` | `0.8.17` | `MIT OR Apache-2.0` | [https://github.com/tkaitchuck/ahash](https://github.com/tkaitchuck/ahash) |
| `aho-corasick` | `1.1.5` | `Unlicense OR MIT` | [https://github.com/BurntSushi/aho-corasick](https://github.com/BurntSushi/aho-corasick) |
| `aligned-vec` | `0.6.4` | `MIT` | [https://github.com/sarah-ek/aligned-vec/](https://github.com/sarah-ek/aligned-vec/) |
| `alloc-no-stdlib` | `3.0.0` | `BSD-3-Clause` | [https://github.com/dropbox/rust-alloc-no-stdlib](https://github.com/dropbox/rust-alloc-no-stdlib) |
| `alloc-stdlib` | `0.3.0` | `BSD-3-Clause` | [https://github.com/dropbox/rust-alloc-no-stdlib](https://github.com/dropbox/rust-alloc-no-stdlib) |
| `allocator-api2` | `0.2.22` | `MIT OR Apache-2.0` | [https://github.com/zakarumych/allocator-api2](https://github.com/zakarumych/allocator-api2) |
| `ammonia` | `4.2.7` | `MIT OR Apache-2.0` | [https://github.com/rust-ammonia/ammonia](https://github.com/rust-ammonia/ammonia) |
| `android_system_properties` | `0.1.7` | `MIT OR Apache-2.0` | [https://github.com/nical/android_system_properties](https://github.com/nical/android_system_properties) |
| `anyrender` | `0.15.1` | `MIT OR Apache-2.0` | [https://github.com/dioxuslabs/anyrender](https://github.com/dioxuslabs/anyrender) |
| `anyrender_vello` | `0.16.1` | `MIT OR Apache-2.0` | [https://github.com/dioxuslabs/anyrender](https://github.com/dioxuslabs/anyrender) |
| `anyrender_vello_cpu` | `0.19.0` | `MIT OR Apache-2.0` | [https://github.com/dioxuslabs/anyrender](https://github.com/dioxuslabs/anyrender) |
| `apple-native-keyring-store` | `1.0.3` | `MIT OR Apache-2.0` | [https://github.com/open-source-cooperative/apple-native-keyring-store.git](https://github.com/open-source-cooperative/apple-native-keyring-store.git) |
| `arc-swap` | `1.9.5` | `MIT OR Apache-2.0` | [https://github.com/vorner/arc-swap](https://github.com/vorner/arc-swap) |
| `argon2` | `0.6.0` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/password-hashes](https://github.com/RustCrypto/password-hashes) |
| `arrayvec` | `0.7.9` | `MIT OR Apache-2.0` | [https://github.com/bluss/arrayvec](https://github.com/bluss/arrayvec) |
| `as-raw-xcb-connection` | `1.0.1` | `MIT OR Apache-2.0` | [https://github.com/psychon/as-raw-xcb-connection](https://github.com/psychon/as-raw-xcb-connection) |
| `ash` | `0.38.0+1.3.281` | `MIT OR Apache-2.0` | [https://github.com/ash-rs/ash](https://github.com/ash-rs/ash) |
| `ashpd` | `0.14.3` | `MIT` | [https://github.com/bilelmoussaoui/ashpd](https://github.com/bilelmoussaoui/ashpd) |
| `async-broadcast` | `0.7.2` | `MIT OR Apache-2.0` | [https://github.com/smol-rs/async-broadcast](https://github.com/smol-rs/async-broadcast) |
| `async-channel` | `2.5.0` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/async-channel](https://github.com/smol-rs/async-channel) |
| `async-executor` | `1.14.1` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/async-executor](https://github.com/smol-rs/async-executor) |
| `async-fs` | `2.3.0` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/async-fs](https://github.com/smol-rs/async-fs) |
| `async-io` | `2.6.0` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/async-io](https://github.com/smol-rs/async-io) |
| `async-lock` | `3.5.0` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/async-lock](https://github.com/smol-rs/async-lock) |
| `async-process` | `2.6.0` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/async-process](https://github.com/smol-rs/async-process) |
| `async-recursion` | `1.2.0` | `MIT OR Apache-2.0` | [https://github.com/dcchut/async-recursion](https://github.com/dcchut/async-recursion) |
| `async-signal` | `0.2.15` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/async-signal](https://github.com/smol-rs/async-signal) |
| `async-task` | `4.8.0` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/async-task](https://github.com/smol-rs/async-task) |
| `async-trait` | `0.1.92` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/async-trait](https://github.com/dtolnay/async-trait) |
| `atomic-waker` | `1.1.2` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/atomic-waker](https://github.com/smol-rs/atomic-waker) |
| `atspi` | `0.29.0` | `Apache-2.0 OR MIT` | [https://github.com/odilia-app/atspi](https://github.com/odilia-app/atspi) |
| `atspi-common` | `0.13.0` | `Apache-2.0 OR MIT` | [https://github.com/odilia-app/atspi](https://github.com/odilia-app/atspi) |
| `atspi-proxies` | `0.13.0` | `Apache-2.0 OR MIT` | [https://github.com/odilia-app/atspi](https://github.com/odilia-app/atspi) |
| `autocfg` | `1.5.2` | `Apache-2.0 OR MIT` | [https://github.com/cuviper/autocfg](https://github.com/cuviper/autocfg) |
| `base16ct` | `1.0.0` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/formats](https://github.com/RustCrypto/formats) |
| `base64` | `0.13.1` | `MIT/Apache-2.0` | [https://github.com/marshallpierce/rust-base64](https://github.com/marshallpierce/rust-base64) |
| `base64` | `0.23.1` | `MIT OR Apache-2.0` | [https://github.com/marshallpierce/rust-base64](https://github.com/marshallpierce/rust-base64) |
| `base64ct` | `1.8.3` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/formats](https://github.com/RustCrypto/formats) |
| `bit-set` | `0.10.0` | `Apache-2.0 OR MIT` | [https://github.com/contain-rs/bit-set](https://github.com/contain-rs/bit-set) |
| `bit-set` | `0.8.0` | `Apache-2.0 OR MIT` | [https://github.com/contain-rs/bit-set](https://github.com/contain-rs/bit-set) |
| `bit-vec` | `0.8.0` | `Apache-2.0 OR MIT` | [https://github.com/contain-rs/bit-vec](https://github.com/contain-rs/bit-vec) |
| `bit-vec` | `0.9.1` | `Apache-2.0 OR MIT` | [https://github.com/contain-rs/bit-vec](https://github.com/contain-rs/bit-vec) |
| `bitflags` | `1.3.2` | `MIT/Apache-2.0` | [https://github.com/bitflags/bitflags](https://github.com/bitflags/bitflags) |
| `bitflags` | `2.13.2` | `MIT OR Apache-2.0` | [https://github.com/bitflags/bitflags](https://github.com/bitflags/bitflags) |
| `bitpacking` | `0.9.3` | `MIT` | [https://github.com/quickwit-oss/bitpacking](https://github.com/quickwit-oss/bitpacking) |
| `blake2` | `0.11.0` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/hashes](https://github.com/RustCrypto/hashes) |
| `block-buffer` | `0.12.2` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `block-padding` | `0.4.2` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `block2` | `0.5.1` | `MIT` | [https://github.com/madsmtm/objc2](https://github.com/madsmtm/objc2) |
| `block2` | `0.6.2` | `MIT` | [https://github.com/madsmtm/objc2](https://github.com/madsmtm/objc2) |
| `blocking` | `1.7.0` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/blocking](https://github.com/smol-rs/blocking) |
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
| `bytemuck` | `1.25.2` | `Zlib OR Apache-2.0 OR MIT` | [https://github.com/Lokathor/bytemuck](https://github.com/Lokathor/bytemuck) |
| `bytemuck_derive` | `1.12.1` | `Zlib OR Apache-2.0 OR MIT` | [https://github.com/Lokathor/bytemuck](https://github.com/Lokathor/bytemuck) |
| `byteorder` | `1.5.1` | `Unlicense OR MIT` | [https://github.com/BurntSushi/byteorder](https://github.com/BurntSushi/byteorder) |
| `byteorder-lite` | `0.1.0` | `Unlicense OR MIT` | [https://github.com/image-rs/byteorder-lite](https://github.com/image-rs/byteorder-lite) |
| `bytes` | `1.12.2` | `MIT` | [https://github.com/tokio-rs/bytes](https://github.com/tokio-rs/bytes) |
| `calendrical_calculations` | `0.2.4` | `Apache-2.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `calloop` | `0.13.0` | `MIT` | [https://github.com/Smithay/calloop](https://github.com/Smithay/calloop) |
| `candle-core` | `0.11.1` | `MIT OR Apache-2.0` | [https://github.com/huggingface/candle](https://github.com/huggingface/candle) |
| `castaway` | `0.2.4` | `MIT` | [https://github.com/sagebind/castaway](https://github.com/sagebind/castaway) |
| `cbc` | `0.2.1` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/block-modes](https://github.com/RustCrypto/block-modes) |
| `census` | `0.4.2` | `MIT` | [https://github.com/quickwit-inc/census](https://github.com/quickwit-inc/census) |
| `cfg-if` | `1.0.5` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/cfg-if](https://github.com/rust-lang/cfg-if) |
| `cfg_aliases` | `0.2.2` | `MIT` | [https://github.com/katharostech/cfg_aliases](https://github.com/katharostech/cfg_aliases) |
| `chacha20` | `0.10.2` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/stream-ciphers](https://github.com/RustCrypto/stream-ciphers) |
| `chacha20poly1305` | `0.11.0` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/AEADs](https://github.com/RustCrypto/AEADs) |
| `ciborium` | `0.2.2` | `Apache-2.0` | [https://github.com/enarx/ciborium](https://github.com/enarx/ciborium) |
| `ciborium-io` | `0.2.2` | `Apache-2.0` | [https://github.com/enarx/ciborium](https://github.com/enarx/ciborium) |
| `ciborium-ll` | `0.2.2` | `Apache-2.0` | [https://github.com/enarx/ciborium](https://github.com/enarx/ciborium) |
| `cipher` | `0.5.2` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/traits](https://github.com/RustCrypto/traits) |
| `cmov` | `0.5.4` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `codespan-reporting` | `0.13.1` | `Apache-2.0` | [https://github.com/brendanzab/codespan](https://github.com/brendanzab/codespan) |
| `color` | `0.3.3` | `Apache-2.0 OR MIT` | [https://github.com/linebender/color](https://github.com/linebender/color) |
| `color_quant` | `1.1.0` | `MIT` | [https://github.com/image-rs/color_quant.git](https://github.com/image-rs/color_quant.git) |
| `compact_str` | `0.9.1` | `MIT` | [https://github.com/ParkMyCar/compact_str](https://github.com/ParkMyCar/compact_str) |
| `concurrent-queue` | `2.5.0` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/concurrent-queue](https://github.com/smol-rs/concurrent-queue) |
| `const-oid` | `0.10.3` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/formats](https://github.com/RustCrypto/formats) |
| `constant_time_eq` | `0.6.2` | `CC0-1.0 OR MIT-0 OR Apache-2.0` | [https://codeberg.org/cesarb/constant_time_eq](https://codeberg.org/cesarb/constant_time_eq) |
| `cookie` | `0.18.4` | `MIT OR Apache-2.0` | [https://github.com/SergioBenitez/cookie-rs](https://github.com/SergioBenitez/cookie-rs) |
| `cookie_store` | `0.22.1` | `MIT OR Apache-2.0` | [https://github.com/pfernie/cookie_store](https://github.com/pfernie/cookie_store) |
| `core-foundation` | `0.10.1` | `MIT OR Apache-2.0` | [https://github.com/servo/core-foundation-rs](https://github.com/servo/core-foundation-rs) |
| `core-foundation` | `0.9.4` | `MIT OR Apache-2.0` | [https://github.com/servo/core-foundation-rs](https://github.com/servo/core-foundation-rs) |
| `core-foundation-sys` | `0.8.7` | `MIT OR Apache-2.0` | [https://github.com/servo/core-foundation-rs](https://github.com/servo/core-foundation-rs) |
| `core-graphics` | `0.23.2` | `MIT OR Apache-2.0` | [https://github.com/servo/core-foundation-rs](https://github.com/servo/core-foundation-rs) |
| `core-graphics-types` | `0.1.3` | `MIT OR Apache-2.0` | [https://github.com/servo/core-foundation-rs](https://github.com/servo/core-foundation-rs) |
| `core_detect` | `1.0.0` | `MIT/Apache-2.0` | [https://github.com/thomcc/core_detect](https://github.com/thomcc/core_detect) |
| `core_maths` | `0.1.1` | `MIT` | [https://github.com/robertbastian/core_maths](https://github.com/robertbastian/core_maths) |
| `coset` | `0.4.2` | `Apache-2.0` | [https://github.com/google/coset](https://github.com/google/coset) |
| `cow-utils` | `0.1.3` | `MIT` | [https://github.com/RReverser/cow-utils-rs](https://github.com/RReverser/cow-utils-rs) |
| `cpubits` | `0.1.1` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `cpufeatures` | `0.3.2` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `crc32fast` | `1.5.6` | `MIT OR Apache-2.0` | [https://github.com/srijs/rust-crc32fast](https://github.com/srijs/rust-crc32fast) |
| `crossbeam-channel` | `0.5.17` | `MIT OR Apache-2.0` | [https://github.com/crossbeam-rs/crossbeam](https://github.com/crossbeam-rs/crossbeam) |
| `crossbeam-deque` | `0.8.8` | `MIT OR Apache-2.0` | [https://github.com/crossbeam-rs/crossbeam](https://github.com/crossbeam-rs/crossbeam) |
| `crossbeam-epoch` | `0.9.21` | `MIT OR Apache-2.0` | [https://github.com/crossbeam-rs/crossbeam](https://github.com/crossbeam-rs/crossbeam) |
| `crossbeam-utils` | `0.8.23` | `MIT OR Apache-2.0` | [https://github.com/crossbeam-rs/crossbeam](https://github.com/crossbeam-rs/crossbeam) |
| `crunchy` | `0.2.4` | `MIT` | [https://github.com/eira-fransham/crunchy](https://github.com/eira-fransham/crunchy) |
| `crypto-bigint` | `0.7.12` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/crypto-bigint](https://github.com/RustCrypto/crypto-bigint) |
| `crypto-common` | `0.2.2` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/traits](https://github.com/RustCrypto/traits) |
| `crypto-primes` | `0.7.2` | `Apache-2.0 OR MIT` | [https://github.com/entropyxyz/crypto-primes](https://github.com/entropyxyz/crypto-primes) |
| `cssparser` | `0.38.0` | `MPL-2.0` | [https://github.com/servo/rust-cssparser](https://github.com/servo/rust-cssparser) |
| `csv` | `1.4.0` | `Unlicense/MIT` | [https://github.com/BurntSushi/rust-csv](https://github.com/BurntSushi/rust-csv) |
| `csv-core` | `0.1.13` | `Unlicense/MIT` | [https://github.com/BurntSushi/rust-csv](https://github.com/BurntSushi/rust-csv) |
| `ctr` | `0.10.1` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/block-modes](https://github.com/RustCrypto/block-modes) |
| `ctutils` | `0.4.9` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `cursor-icon` | `1.2.0` | `MIT OR Apache-2.0 OR Zlib` | [https://github.com/rust-windowing/cursor-icon](https://github.com/rust-windowing/cursor-icon) |
| `curve25519-dalek` | `5.1.0` | `BSD-3-Clause` | [https://github.com/dalek-cryptography/curve25519-dalek/tree/main/curve25519-dalek](https://github.com/dalek-cryptography/curve25519-dalek/tree/main/curve25519-dalek) |
| `curve25519-dalek-derive` | `0.1.1` | `MIT/Apache-2.0` | [https://github.com/dalek-cryptography/curve25519-dalek](https://github.com/dalek-cryptography/curve25519-dalek) |
| `daachorse` | `3.0.3` | `MIT OR Apache-2.0` | [https://github.com/daac-tools/daachorse](https://github.com/daac-tools/daachorse) |
| `darling` | `0.20.11` | `MIT` | [https://github.com/TedDriggs/darling](https://github.com/TedDriggs/darling) |
| `darling` | `0.24.1` | `MIT` | [https://github.com/TedDriggs/darling](https://github.com/TedDriggs/darling) |
| `darling_core` | `0.20.11` | `MIT` | [https://github.com/TedDriggs/darling](https://github.com/TedDriggs/darling) |
| `darling_core` | `0.24.1` | `MIT` | [https://github.com/TedDriggs/darling](https://github.com/TedDriggs/darling) |
| `darling_macro` | `0.20.11` | `MIT` | [https://github.com/TedDriggs/darling](https://github.com/TedDriggs/darling) |
| `darling_macro` | `0.24.1` | `MIT` | [https://github.com/TedDriggs/darling](https://github.com/TedDriggs/darling) |
| `dary_heap` | `0.3.9` | `MIT OR Apache-2.0` | [https://github.com/hanmertens/dary_heap](https://github.com/hanmertens/dary_heap) |
| `dashmap` | `6.2.1` | `MIT` | [https://github.com/xacrimon/dashmap](https://github.com/xacrimon/dashmap) |
| `data-encoding` | `2.11.1` | `MIT` | [https://github.com/ia0/data-encoding](https://github.com/ia0/data-encoding) |
| `datasketches` | `0.5.0` | `Apache-2.0` | [https://github.com/apache/datasketches-rust](https://github.com/apache/datasketches-rust) |
| `debug_timer` | `0.1.3` | `MIT OR Apache-2.0` | [https://github.com/dioxuslabs/blitz](https://github.com/dioxuslabs/blitz) |
| `der` | `0.8.3` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/formats](https://github.com/RustCrypto/formats) |
| `deranged` | `0.5.9` | `MIT OR Apache-2.0` | [https://github.com/jhpratt/deranged](https://github.com/jhpratt/deranged) |
| `derive_builder` | `0.20.2` | `MIT OR Apache-2.0` | [https://github.com/colin-kiegel/rust-derive-builder](https://github.com/colin-kiegel/rust-derive-builder) |
| `derive_builder_core` | `0.20.2` | `MIT OR Apache-2.0` | [https://github.com/colin-kiegel/rust-derive-builder](https://github.com/colin-kiegel/rust-derive-builder) |
| `derive_builder_macro` | `0.20.2` | `MIT OR Apache-2.0` | [https://github.com/colin-kiegel/rust-derive-builder](https://github.com/colin-kiegel/rust-derive-builder) |
| `digest` | `0.11.3` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/traits](https://github.com/RustCrypto/traits) |
| `dispatch` | `0.2.0` | `MIT` | [http://github.com/SSheldon/rust-dispatch](http://github.com/SSheldon/rust-dispatch) |
| `displaydoc` | `0.2.7` | `MIT OR Apache-2.0` | [https://github.com/yaahc/displaydoc](https://github.com/yaahc/displaydoc) |
| `dlib` | `0.5.3` | `MIT` | [https://github.com/elinorbgr/dlib](https://github.com/elinorbgr/dlib) |
| `document-features` | `0.2.12` | `MIT OR Apache-2.0` | [https://github.com/slint-ui/document-features](https://github.com/slint-ui/document-features) |
| `downcast-rs` | `2.0.2` | `MIT OR Apache-2.0` | [https://github.com/marcianx/downcast-rs](https://github.com/marcianx/downcast-rs) |
| `dpi` | `0.1.2` | `Apache-2.0 AND MIT` | [https://github.com/rust-windowing/winit](https://github.com/rust-windowing/winit) |
| `dtoa` | `1.0.11` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/dtoa](https://github.com/dtolnay/dtoa) |
| `dtoa-short` | `0.3.5` | `MPL-2.0` | [https://github.com/upsuper/dtoa-short](https://github.com/upsuper/dtoa-short) |
| `dyn-clone` | `1.0.20` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/dyn-clone](https://github.com/dtolnay/dyn-clone) |
| `dyn-stack` | `0.13.2` | `MIT` | [https://codeberg.org/sarah-quinones/dyn-stack](https://codeberg.org/sarah-quinones/dyn-stack) |
| `dyn-stack-macros` | `0.1.3` | `MIT` | [https://github.com/kitegi/dynstack/](https://github.com/kitegi/dynstack/) |
| `dynify` | `0.1.2` | `MIT OR Apache-2.0` | [https://github.com/loichyan/dynify](https://github.com/loichyan/dynify) |
| `dynify-macros` | `0.1.2` | `MIT OR Apache-2.0` | [https://github.com/loichyan/dynify](https://github.com/loichyan/dynify) |
| `ecdsa` | `0.17.1` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/signatures](https://github.com/RustCrypto/signatures) |
| `ecolor` | `0.38.1` | `MIT OR Apache-2.0` | [https://github.com/emilk/egui](https://github.com/emilk/egui) |
| `ed25519` | `3.0.0` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/signatures](https://github.com/RustCrypto/signatures) |
| `ed25519-dalek` | `3.0.0` | `BSD-3-Clause` | [https://github.com/dalek-cryptography/curve25519-dalek/tree/main/ed25519-dalek](https://github.com/dalek-cryptography/curve25519-dalek/tree/main/ed25519-dalek) |
| `egui` | `0.38.1` | `MIT OR Apache-2.0` | [https://github.com/emilk/egui](https://github.com/emilk/egui) |
| `egui-wgpu` | `0.38.1` | `MIT OR Apache-2.0` | [https://github.com/emilk/egui/tree/main/crates/egui-wgpu](https://github.com/emilk/egui/tree/main/crates/egui-wgpu) |
| `egui-winit` | `0.38.1` | `MIT OR Apache-2.0` | [https://github.com/emilk/egui/tree/main/crates/egui-winit](https://github.com/emilk/egui/tree/main/crates/egui-winit) |
| `either` | `1.19.0` | `MIT OR Apache-2.0` | [https://github.com/rayon-rs/either](https://github.com/rayon-rs/either) |
| `elliptic-curve` | `0.14.3` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/traits](https://github.com/RustCrypto/traits) |
| `emath` | `0.38.1` | `MIT OR Apache-2.0` | [https://github.com/emilk/egui/tree/main/crates/emath](https://github.com/emilk/egui/tree/main/crates/emath) |
| `encoding_rs` | `0.8.44` | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | [https://github.com/hsivonen/encoding_rs](https://github.com/hsivonen/encoding_rs) |
| `endi` | `1.1.1` | `MIT` | [https://github.com/zeenix/endi](https://github.com/zeenix/endi) |
| `enum-as-inner` | `0.6.1` | `MIT/Apache-2.0` | [https://github.com/bluejekyll/enum-as-inner](https://github.com/bluejekyll/enum-as-inner) |
| `enumflags2` | `0.7.12` | `MIT OR Apache-2.0` | [https://github.com/meithecatte/enumflags2](https://github.com/meithecatte/enumflags2) |
| `enumflags2_derive` | `0.7.12` | `MIT OR Apache-2.0` | [https://github.com/meithecatte/enumflags2](https://github.com/meithecatte/enumflags2) |
| `epaint` | `0.38.1` | `MIT OR Apache-2.0` | [https://github.com/emilk/egui/tree/main/crates/epaint](https://github.com/emilk/egui/tree/main/crates/epaint) |
| `epaint_default_fonts` | `0.38.1` | `(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0` | [https://github.com/emilk/egui/tree/main/crates/epaint_default_fonts](https://github.com/emilk/egui/tree/main/crates/epaint_default_fonts) |
| `equator` | `0.4.2` | `MIT` | [https://github.com/sarah-ek/equator/](https://github.com/sarah-ek/equator/) |
| `equator-macro` | `0.4.2` | `MIT` | [https://github.com/sarah-ek/equator/](https://github.com/sarah-ek/equator/) |
| `equivalent` | `1.0.3` | `Apache-2.0 OR MIT` | [https://github.com/indexmap-rs/equivalent](https://github.com/indexmap-rs/equivalent) |
| `erased-serde` | `0.4.11` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/erased-serde](https://github.com/dtolnay/erased-serde) |
| `errno` | `0.3.15` | `MIT OR Apache-2.0` | [https://github.com/lambda-fairy/rust-errno](https://github.com/lambda-fairy/rust-errno) |
| `esaxx-rs` | `0.1.10` | `Apache-2.0` | [https://github.com/Narsil/esaxx-rs](https://github.com/Narsil/esaxx-rs) |
| `euclid` | `0.22.14` | `MIT OR Apache-2.0` | [https://github.com/servo/euclid](https://github.com/servo/euclid) |
| `event-listener` | `5.4.2` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/event-listener](https://github.com/smol-rs/event-listener) |
| `event-listener-strategy` | `0.5.4` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/event-listener-strategy](https://github.com/smol-rs/event-listener-strategy) |
| `extended` | `0.1.0` | `MIT` | [https://github.com/depp/extended-rs](https://github.com/depp/extended-rs) |
| `fancy-regex` | `0.17.0` | `MIT` | [https://github.com/fancy-regex/fancy-regex](https://github.com/fancy-regex/fancy-regex) |
| `fast-float2` | `0.2.4` | `MIT OR Apache-2.0` | [https://github.com/Alexhuszagh/fast-float-rust](https://github.com/Alexhuszagh/fast-float-rust) |
| `fast_image_resize` | `6.2.0` | `MIT OR Apache-2.0` | [https://github.com/cykooz/fast_image_resize](https://github.com/cykooz/fast_image_resize) |
| `fastdivide` | `0.4.2` | `zlib-acknowledgement OR MIT` | [https://github.com/fulmicoton/fastdivide](https://github.com/fulmicoton/fastdivide) |
| `fastrand` | `2.5.0` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/fastrand](https://github.com/smol-rs/fastrand) |
| `fdeflate` | `0.3.7` | `MIT OR Apache-2.0` | [https://github.com/image-rs/fdeflate](https://github.com/image-rs/fdeflate) |
| `fearless_simd` | `1.3.0` | `Apache-2.0 OR MIT` | [https://github.com/linebender/fearless_simd](https://github.com/linebender/fearless_simd) |
| `fearless_simd_macros` | `0.1.0` | `Apache-2.0 OR MIT` | [https://github.com/linebender/fearless_simd](https://github.com/linebender/fearless_simd) |
| `ff` | `0.14.0` | `MIT/Apache-2.0` | [https://github.com/zkcrypto/ff](https://github.com/zkcrypto/ff) |
| `fixedbitset` | `0.5.9` | `MIT OR Apache-2.0` | [https://github.com/petgraph/fixedbitset](https://github.com/petgraph/fixedbitset) |
| `flatbuffers` | `25.12.19` | `Apache-2.0` | [https://github.com/google/flatbuffers](https://github.com/google/flatbuffers) |
| `flate2` | `1.1.11` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/flate2-rs](https://github.com/rust-lang/flate2-rs) |
| `float16` | `0.1.7` | `MIT OR Apache-2.0` | [https://github.com/Alexhuszagh/float16](https://github.com/Alexhuszagh/float16) |
| `float8` | `0.7.0` | `MIT` | [https://github.com/EricLBuehler/float8](https://github.com/EricLBuehler/float8) |
| `fnv` | `1.0.7` | `Apache-2.0 / MIT` | [https://github.com/servo/rust-fnv](https://github.com/servo/rust-fnv) |
| `foldhash` | `0.1.5` | `Zlib` | [https://github.com/orlp/foldhash](https://github.com/orlp/foldhash) |
| `foldhash` | `0.2.0` | `Zlib` | [https://github.com/orlp/foldhash](https://github.com/orlp/foldhash) |
| `font-types` | `0.12.7` | `MIT OR Apache-2.0` | [https://github.com/googlefonts/fontations](https://github.com/googlefonts/fontations) |
| `fontique` | `0.13.0` | `Apache-2.0 OR MIT` | [https://github.com/linebender/parley](https://github.com/linebender/parley) |
| `foreign-types` | `0.5.0` | `MIT/Apache-2.0` | [https://github.com/sfackler/foreign-types](https://github.com/sfackler/foreign-types) |
| `foreign-types-macros` | `0.2.4` | `MIT/Apache-2.0` | [https://github.com/sfackler/foreign-types](https://github.com/sfackler/foreign-types) |
| `foreign-types-shared` | `0.3.1` | `MIT/Apache-2.0` | [https://github.com/sfackler/foreign-types](https://github.com/sfackler/foreign-types) |
| `form_urlencoded` | `1.2.3` | `MIT OR Apache-2.0` | [https://github.com/servo/rust-url](https://github.com/servo/rust-url) |
| `frostem` | `1.20260821.8` | `BSD-3-Clause` | [https://github.com/Xuanwo/frostem](https://github.com/Xuanwo/frostem) |
| `futures` | `0.3.34` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/futures-rs](https://github.com/rust-lang/futures-rs) |
| `futures-channel` | `0.3.34` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/futures-rs](https://github.com/rust-lang/futures-rs) |
| `futures-concurrency` | `7.7.1` | `MIT OR Apache-2.0` | [https://github.com/yoshuawuyts/futures-concurrency](https://github.com/yoshuawuyts/futures-concurrency) |
| `futures-core` | `0.3.34` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/futures-rs](https://github.com/rust-lang/futures-rs) |
| `futures-executor` | `0.3.34` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/futures-rs](https://github.com/rust-lang/futures-rs) |
| `futures-intrusive` | `0.5.0` | `MIT OR Apache-2.0` | [https://github.com/Matthias247/futures-intrusive](https://github.com/Matthias247/futures-intrusive) |
| `futures-io` | `0.3.34` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/futures-rs](https://github.com/rust-lang/futures-rs) |
| `futures-lite` | `2.7.0` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/futures-lite](https://github.com/smol-rs/futures-lite) |
| `futures-macro` | `0.3.34` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/futures-rs](https://github.com/rust-lang/futures-rs) |
| `futures-sink` | `0.3.34` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/futures-rs](https://github.com/rust-lang/futures-rs) |
| `futures-task` | `0.3.34` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/futures-rs](https://github.com/rust-lang/futures-rs) |
| `futures-util` | `0.3.34` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/futures-rs](https://github.com/rust-lang/futures-rs) |
| `gemm` | `0.19.0` | `MIT` | [https://github.com/sarah-ek/gemm/](https://github.com/sarah-ek/gemm/) |
| `gemm-c32` | `0.19.0` | `MIT` | [https://github.com/sarah-ek/gemm/](https://github.com/sarah-ek/gemm/) |
| `gemm-c64` | `0.19.0` | `MIT` | [https://github.com/sarah-ek/gemm/](https://github.com/sarah-ek/gemm/) |
| `gemm-common` | `0.19.0` | `MIT` | [https://github.com/sarah-ek/gemm/](https://github.com/sarah-ek/gemm/) |
| `gemm-f16` | `0.19.0` | `MIT` | [https://github.com/sarah-ek/gemm/](https://github.com/sarah-ek/gemm/) |
| `gemm-f32` | `0.19.0` | `MIT` | [https://github.com/sarah-ek/gemm/](https://github.com/sarah-ek/gemm/) |
| `gemm-f64` | `0.19.0` | `MIT` | [https://github.com/sarah-ek/gemm/](https://github.com/sarah-ek/gemm/) |
| `gethostname` | `1.1.0` | `Apache-2.0` | [https://codeberg.org/swsnr/gethostname.rs.git](https://codeberg.org/swsnr/gethostname.rs.git) |
| `getrandom` | `0.3.4` | `MIT OR Apache-2.0` | [https://github.com/rust-random/getrandom](https://github.com/rust-random/getrandom) |
| `getrandom` | `0.4.4` | `MIT OR Apache-2.0` | [https://github.com/rust-random/getrandom](https://github.com/rust-random/getrandom) |
| `ghash` | `0.6.0` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/universal-hashes](https://github.com/RustCrypto/universal-hashes) |
| `gif` | `0.14.2` | `MIT OR Apache-2.0` | [https://github.com/image-rs/image-gif](https://github.com/image-rs/image-gif) |
| `gl_generator` | `0.14.0` | `Apache-2.0` | [https://github.com/brendanzab/gl-rs/](https://github.com/brendanzab/gl-rs/) |
| `glifo` | `0.5.0` | `Apache-2.0 OR MIT` | [https://github.com/linebender/vello](https://github.com/linebender/vello) |
| `glow` | `0.17.0` | `MIT OR Apache-2.0 OR Zlib` | [https://github.com/grovesNL/glow](https://github.com/grovesNL/glow) |
| `glutin_wgl_sys` | `0.6.1` | `Apache-2.0` | [https://github.com/rust-windowing/glutin](https://github.com/rust-windowing/glutin) |
| `gpu-allocator` | `0.28.0` | `MIT OR Apache-2.0` | [https://github.com/Traverse-Research/gpu-allocator](https://github.com/Traverse-Research/gpu-allocator) |
| `group` | `0.14.0` | `MIT/Apache-2.0` | [https://github.com/zkcrypto/group](https://github.com/zkcrypto/group) |
| `guillotiere` | `0.7.0` | `MIT/Apache-2.0` | [https://github.com/nical/guillotiere](https://github.com/nical/guillotiere) |
| `h2` | `0.4.21` | `MIT` | [https://github.com/hyperium/h2](https://github.com/hyperium/h2) |
| `half` | `2.7.1` | `MIT OR Apache-2.0` | [https://github.com/VoidStarKat/half-rs](https://github.com/VoidStarKat/half-rs) |
| `harfrust` | `0.15.0` | `MIT` | [https://github.com/harfbuzz/harfrust](https://github.com/harfbuzz/harfrust) |
| `hashbrown` | `0.14.5` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/hashbrown](https://github.com/rust-lang/hashbrown) |
| `hashbrown` | `0.15.5` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/hashbrown](https://github.com/rust-lang/hashbrown) |
| `hashbrown` | `0.16.1` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/hashbrown](https://github.com/rust-lang/hashbrown) |
| `hashbrown` | `0.17.2` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/hashbrown](https://github.com/rust-lang/hashbrown) |
| `heck` | `0.5.0` | `MIT OR Apache-2.0` | [https://github.com/withoutboats/heck](https://github.com/withoutboats/heck) |
| `hex` | `0.4.3` | `MIT OR Apache-2.0` | [https://github.com/KokaKiwi/rust-hex](https://github.com/KokaKiwi/rust-hex) |
| `hkdf` | `0.13.0` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/KDFs/](https://github.com/RustCrypto/KDFs/) |
| `hmac` | `0.13.0` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/MACs](https://github.com/RustCrypto/MACs) |
| `hound` | `3.5.1` | `Apache-2.0` | [https://github.com/ruuda/hound](https://github.com/ruuda/hound) |
| `html5ever` | `0.40.1` | `MIT OR Apache-2.0` | [https://github.com/servo/html5ever](https://github.com/servo/html5ever) |
| `htmlescape` | `0.3.1` | `Apache-2.0 / MIT / MPL-2.0` | [https://github.com/veddan/rust-htmlescape](https://github.com/veddan/rust-htmlescape) |
| `http` | `1.6.0` | `MIT OR Apache-2.0` | [https://github.com/hyperium/http](https://github.com/hyperium/http) |
| `http-body` | `1.1.0` | `MIT` | [https://github.com/hyperium/http-body](https://github.com/hyperium/http-body) |
| `http-body-util` | `0.1.5` | `MIT` | [https://github.com/hyperium/http-body](https://github.com/hyperium/http-body) |
| `httparse` | `1.10.1` | `MIT OR Apache-2.0` | [https://github.com/seanmonstar/httparse](https://github.com/seanmonstar/httparse) |
| `hybrid-array` | `0.4.16` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/hybrid-array](https://github.com/RustCrypto/hybrid-array) |
| `hyper` | `1.13.1` | `MIT` | [https://github.com/hyperium/hyper](https://github.com/hyperium/hyper) |
| `icu_calendar` | `2.3.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_calendar_data` | `2.3.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_collections` | `2.3.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_locale_core` | `2.4.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_locale_fallback` | `2.3.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_locale_fallback_data` | `2.3.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_normalizer` | `2.3.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_normalizer_data` | `2.3.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_properties` | `2.3.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_properties_data` | `2.3.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_provider` | `2.4.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_segmenter` | `2.3.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `icu_segmenter_data` | `2.3.0` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `ident_case` | `1.0.1` | `MIT/Apache-2.0` | [https://github.com/TedDriggs/ident_case](https://github.com/TedDriggs/ident_case) |
| `idna` | `1.1.0` | `MIT OR Apache-2.0` | [https://github.com/servo/rust-url/](https://github.com/servo/rust-url/) |
| `idna_adapter` | `1.2.2` | `Apache-2.0 OR MIT` | [https://github.com/hsivonen/idna_adapter](https://github.com/hsivonen/idna_adapter) |
| `image` | `0.25.10` | `MIT OR Apache-2.0` | [https://github.com/image-rs/image](https://github.com/image-rs/image) |
| `image-webp` | `0.2.5` | `MIT OR Apache-2.0` | [https://github.com/image-rs/image-webp](https://github.com/image-rs/image-webp) |
| `image_filters_types` | `0.1.0` | `MIT OR Apache-2.0` | [https://github.com/dioxuslabs/anyrender](https://github.com/dioxuslabs/anyrender) |
| `indexmap` | `2.15.0` | `Apache-2.0 OR MIT` | [https://github.com/indexmap-rs/indexmap](https://github.com/indexmap-rs/indexmap) |
| `inout` | `0.2.6` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `intrusive-collections` | `0.10.3` | `MIT OR Apache-2.0` | [https://github.com/Amanieu/intrusive-rs](https://github.com/Amanieu/intrusive-rs) |
| `inventory` | `0.3.25` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/inventory](https://github.com/dtolnay/inventory) |
| `itertools` | `0.14.0` | `MIT OR Apache-2.0` | [https://github.com/rust-itertools/itertools](https://github.com/rust-itertools/itertools) |
| `itertools` | `0.15.0` | `MIT OR Apache-2.0` | [https://github.com/rust-itertools/itertools](https://github.com/rust-itertools/itertools) |
| `itoa` | `1.0.19` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/itoa](https://github.com/dtolnay/itoa) |
| `ixdtf` | `0.6.7` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `jiff` | `1.1.1` | `Unlicense OR MIT` | [https://github.com/BurntSushi/jiff](https://github.com/BurntSushi/jiff) |
| `jiff-core` | `1.1.1` | `Unlicense OR MIT` | [https://github.com/BurntSushi/jiff](https://github.com/BurntSushi/jiff) |
| `jni-sys` | `0.3.1` | `MIT OR Apache-2.0` | [https://github.com/jni-rs/jni-sys](https://github.com/jni-rs/jni-sys) |
| `jni-sys` | `0.4.1` | `MIT OR Apache-2.0` | [https://github.com/jni-rs/jni-sys](https://github.com/jni-rs/jni-sys) |
| `jni-sys-macros` | `0.4.1` | `MIT OR Apache-2.0` | [https://github.com/jni-rs/jni-sys](https://github.com/jni-rs/jni-sys) |
| `keccak` | `0.2.4` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/sponges](https://github.com/RustCrypto/sponges) |
| `kem` | `0.3.0` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/traits](https://github.com/RustCrypto/traits) |
| `keyring` | `4.2.0` | `MIT OR Apache-2.0` | [https://github.com/open-source-cooperative/keyring-rs](https://github.com/open-source-cooperative/keyring-rs) |
| `keyring-core` | `1.1.0` | `MIT OR Apache-2.0` | [https://github.com/open-source-cooperative/keyring-core.git](https://github.com/open-source-cooperative/keyring-core.git) |
| `khronos-egl` | `6.0.0` | `MIT/Apache-2.0` | [https://github.com/timothee-haudebourg/khronos-egl](https://github.com/timothee-haudebourg/khronos-egl) |
| `khronos_api` | `3.1.0` | `Apache-2.0` | [https://github.com/brendanzab/gl-rs/](https://github.com/brendanzab/gl-rs/) |
| `kurbo` | `0.13.1` | `Apache-2.0 OR MIT` | [https://github.com/linebender/kurbo](https://github.com/linebender/kurbo) |
| `lazy_static` | `1.5.1` | `MIT OR Apache-2.0` | [https://github.com/rust-lang-nursery/lazy-static.rs](https://github.com/rust-lang-nursery/lazy-static.rs) |
| `levenshtein_automata` | `0.2.1` | `MIT` | [https://github.com/tantivy-search/levenshtein-automata](https://github.com/tantivy-search/levenshtein-automata) |
| `libc` | `0.2.191` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/libc](https://github.com/rust-lang/libc) |
| `libloading` | `0.8.9` | `ISC` | [https://github.com/nagisa/rust_libloading/](https://github.com/nagisa/rust_libloading/) |
| `libm` | `0.2.16` | `MIT` | [https://github.com/rust-lang/compiler-builtins](https://github.com/rust-lang/compiler-builtins) |
| `linebender_resource_handle` | `0.1.1` | `Apache-2.0 OR MIT` | [https://github.com/linebender/raw_resource_handle](https://github.com/linebender/raw_resource_handle) |
| `linux-raw-sys` | `0.12.1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | [https://github.com/sunfishcode/linux-raw-sys](https://github.com/sunfishcode/linux-raw-sys) |
| `linux-raw-sys` | `0.4.15` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | [https://github.com/sunfishcode/linux-raw-sys](https://github.com/sunfishcode/linux-raw-sys) |
| `litemap` | `0.8.3` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `litrs` | `1.1.0` | `MIT OR Apache-2.0` | [https://github.com/LukasKalbertodt/litrs](https://github.com/LukasKalbertodt/litrs) |
| `lock_api` | `0.4.14` | `MIT OR Apache-2.0` | [https://github.com/Amanieu/parking_lot](https://github.com/Amanieu/parking_lot) |
| `log` | `0.4.35` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/log](https://github.com/rust-lang/log) |
| `lru` | `0.18.5` | `MIT` | [https://github.com/jeromefroe/lru-rs.git](https://github.com/jeromefroe/lru-rs.git) |
| `lz4_flex` | `0.14.2` | `MIT` | [https://github.com/pseitz/lz4_flex](https://github.com/pseitz/lz4_flex) |
| `macro_rules_attribute` | `0.2.3` | `Apache-2.0 OR MIT OR Zlib` | [https://github.com/danielhenrymantilla/macro_rules_attribute-rs](https://github.com/danielhenrymantilla/macro_rules_attribute-rs) |
| `macro_rules_attribute-proc_macro` | `0.2.3` | `Apache-2.0 OR MIT OR Zlib` | [https://github.com/danielhenrymantilla/macro_rules_attribute-rs](https://github.com/danielhenrymantilla/macro_rules_attribute-rs) |
| `maplit` | `1.0.2` | `MIT/Apache-2.0` | [https://github.com/bluss/maplit](https://github.com/bluss/maplit) |
| `markup5ever` | `0.40.0` | `MIT OR Apache-2.0` | [https://github.com/servo/html5ever](https://github.com/servo/html5ever) |
| `md-5` | `0.11.0` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/hashes](https://github.com/RustCrypto/hashes) |
| `measure_time` | `0.9.0` | `MIT` | [https://github.com/PSeitz/rust_measure_time](https://github.com/PSeitz/rust_measure_time) |
| `memchr` | `2.8.4` | `Unlicense OR MIT` | [https://github.com/BurntSushi/memchr](https://github.com/BurntSushi/memchr) |
| `memmap2` | `0.9.12` | `MIT OR Apache-2.0` | [https://github.com/RazrFalcon/memmap2-rs](https://github.com/RazrFalcon/memmap2-rs) |
| `minimal-lexical` | `0.2.1` | `MIT/Apache-2.0` | [https://github.com/Alexhuszagh/minimal-lexical](https://github.com/Alexhuszagh/minimal-lexical) |
| `miniz_oxide` | `0.8.9` | `MIT OR Zlib OR Apache-2.0` | [https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide](https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide) |
| `miniz_oxide` | `0.9.1` | `MIT OR Zlib OR Apache-2.0` | [https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide](https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide) |
| `mio` | `1.2.6` | `MIT` | [https://github.com/tokio-rs/mio](https://github.com/tokio-rs/mio) |
| `ml-dsa` | `0.1.3` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/signatures](https://github.com/RustCrypto/signatures) |
| `ml-kem` | `0.3.8` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/KEMs](https://github.com/RustCrypto/KEMs) |
| `module-lattice` | `0.2.7` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/KEMs](https://github.com/RustCrypto/KEMs) |
| `monostate` | `0.1.18` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/monostate](https://github.com/dtolnay/monostate) |
| `monostate-impl` | `0.1.18` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/monostate](https://github.com/dtolnay/monostate) |
| `moxcms` | `0.8.2` | `BSD-3-Clause OR Apache-2.0` | [https://github.com/awxkee/moxcms.git](https://github.com/awxkee/moxcms.git) |
| `multiversion_no_op` | `1.0.0` | `Apache-2.0 OR MIT` | [https://github.com/hsivonen/multiversion_no_op](https://github.com/hsivonen/multiversion_no_op) |
| `murmurhash32` | `0.4.0` | `MIT` | [https://github.com/quickwit-inc/murmurhash32](https://github.com/quickwit-inc/murmurhash32) |
| `muskitty-css-parser` | `0.3.1` | `Apache-2.0` | [https://github.com/muskitty-dev/muskitty-css-parser](https://github.com/muskitty-dev/muskitty-css-parser) |
| `muskitty-css-tokenizer` | `0.2.1` | `Apache-2.0` | [https://github.com/muskitty-dev/muskitty-css-tokenizer](https://github.com/muskitty-dev/muskitty-css-tokenizer) |
| `naga` | `30.0.2` | `MIT OR Apache-2.0` | [https://github.com/gfx-rs/wgpu](https://github.com/gfx-rs/wgpu) |
| `naga-types` | `30.0.2` | `MIT OR Apache-2.0` | [https://github.com/gfx-rs/wgpu](https://github.com/gfx-rs/wgpu) |
| `ndk-sys` | `0.6.0+11769913` | `MIT OR Apache-2.0` | [https://github.com/rust-mobile/ndk](https://github.com/rust-mobile/ndk) |
| `new_debug_unreachable` | `1.0.6` | `MIT` | [https://github.com/mbrubeck/rust-debug-unreachable](https://github.com/mbrubeck/rust-debug-unreachable) |
| `nix` | `0.32.0` | `MIT` | [https://github.com/nix-rust/nix](https://github.com/nix-rust/nix) |
| `nohash-hasher` | `0.2.0` | `Apache-2.0 OR MIT` | [https://github.com/paritytech/nohash-hasher](https://github.com/paritytech/nohash-hasher) |
| `nom` | `7.1.3` | `MIT` | [https://github.com/Geal/nom](https://github.com/Geal/nom) |
| `num` | `0.4.3` | `MIT OR Apache-2.0` | [https://github.com/rust-num/num](https://github.com/rust-num/num) |
| `num-bigint` | `0.4.8` | `MIT OR Apache-2.0` | [https://github.com/rust-num/num-bigint](https://github.com/rust-num/num-bigint) |
| `num-bigint` | `0.5.1` | `MIT OR Apache-2.0` | [https://github.com/rust-num/num-bigint](https://github.com/rust-num/num-bigint) |
| `num-bigint-dig` | `0.9.1` | `MIT/Apache-2.0` | [https://github.com/dignifiedquire/num-bigint](https://github.com/dignifiedquire/num-bigint) |
| `num-complex` | `0.4.6` | `MIT OR Apache-2.0` | [https://github.com/rust-num/num-complex](https://github.com/rust-num/num-complex) |
| `num-conv` | `0.2.2` | `MIT OR Apache-2.0` | [https://github.com/jhpratt/num-conv](https://github.com/jhpratt/num-conv) |
| `num-integer` | `0.1.47` | `MIT OR Apache-2.0` | [https://github.com/rust-num/num-integer](https://github.com/rust-num/num-integer) |
| `num-iter` | `0.1.46` | `MIT OR Apache-2.0` | [https://github.com/rust-num/num-iter](https://github.com/rust-num/num-iter) |
| `num-rational` | `0.4.2` | `MIT OR Apache-2.0` | [https://github.com/rust-num/num-rational](https://github.com/rust-num/num-rational) |
| `num-traits` | `0.2.19` | `MIT OR Apache-2.0` | [https://github.com/rust-num/num-traits](https://github.com/rust-num/num-traits) |
| `num_cpus` | `1.17.0` | `MIT OR Apache-2.0` | [https://github.com/seanmonstar/num_cpus](https://github.com/seanmonstar/num_cpus) |
| `num_enum` | `0.7.6` | `BSD-3-Clause OR MIT OR Apache-2.0` | [https://github.com/illicitonion/num_enum](https://github.com/illicitonion/num_enum) |
| `num_enum_derive` | `0.7.6` | `BSD-3-Clause OR MIT OR Apache-2.0` | [https://github.com/illicitonion/num_enum](https://github.com/illicitonion/num_enum) |
| `num_threads` | `0.1.8` | `MIT OR Apache-2.0` | [https://github.com/jhpratt/num_threads](https://github.com/jhpratt/num_threads) |
| `objc-sys` | `0.3.5` | `MIT` | [https://github.com/madsmtm/objc2](https://github.com/madsmtm/objc2) |
| `objc2` | `0.5.3` | `MIT` | [https://github.com/madsmtm/objc2](https://github.com/madsmtm/objc2) |
| `objc2` | `0.6.5` | `MIT` | [https://github.com/madsmtm/objc2](https://github.com/madsmtm/objc2) |
| `objc2-app-kit` | `0.2.2` | `MIT` | [https://github.com/madsmtm/objc2](https://github.com/madsmtm/objc2) |
| `objc2-app-kit` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | [https://github.com/madsmtm/objc2](https://github.com/madsmtm/objc2) |
| `objc2-core-foundation` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | [https://github.com/madsmtm/objc2](https://github.com/madsmtm/objc2) |
| `objc2-core-graphics` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | [https://github.com/madsmtm/objc2](https://github.com/madsmtm/objc2) |
| `objc2-encode` | `4.1.0` | `MIT` | [https://github.com/madsmtm/objc2](https://github.com/madsmtm/objc2) |
| `objc2-foundation` | `0.2.2` | `MIT` | [https://github.com/madsmtm/objc2](https://github.com/madsmtm/objc2) |
| `objc2-foundation` | `0.3.2` | `MIT` | [https://github.com/madsmtm/objc2](https://github.com/madsmtm/objc2) |
| `objc2-metal` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | [https://github.com/madsmtm/objc2](https://github.com/madsmtm/objc2) |
| `objc2-quartz-core` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | [https://github.com/madsmtm/objc2](https://github.com/madsmtm/objc2) |
| `ocrs` | `0.14.0` | `MIT OR Apache-2.0` | [https://github.com/robertknight/ocrs](https://github.com/robertknight/ocrs) |
| `once_cell` | `1.21.4` | `MIT OR Apache-2.0` | [https://github.com/matklad/once_cell](https://github.com/matklad/once_cell) |
| `oneshot` | `0.1.13` | `MIT OR Apache-2.0` | [https://github.com/faern/oneshot](https://github.com/faern/oneshot) |
| `oneshot` | `0.2.1` | `MIT OR Apache-2.0` | [https://github.com/faern/oneshot](https://github.com/faern/oneshot) |
| `oo7` | `0.7.3` | `MIT` | [https://github.com/linux-credentials/oo7](https://github.com/linux-credentials/oo7) |
| `ordered-float` | `5.5.1` | `MIT` | [https://github.com/reem/rust-ordered-float](https://github.com/reem/rust-ordered-float) |
| `ordered-stream` | `0.2.0` | `MIT OR Apache-2.0` | [https://github.com/danieldg/ordered-stream](https://github.com/danieldg/ordered-stream) |
| `ownedbytes` | `0.9.0` | `MIT` | [https://github.com/quickwit-oss/tantivy](https://github.com/quickwit-oss/tantivy) |
| `p256` | `0.14.0` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/elliptic-curves](https://github.com/RustCrypto/elliptic-curves) |
| `p384` | `0.14.0` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/elliptic-curves](https://github.com/RustCrypto/elliptic-curves) |
| `p521` | `0.14.1` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/elliptic-curves](https://github.com/RustCrypto/elliptic-curves) |
| `parking` | `2.2.1` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/parking](https://github.com/smol-rs/parking) |
| `parking_lot` | `0.12.5` | `MIT OR Apache-2.0` | [https://github.com/Amanieu/parking_lot](https://github.com/Amanieu/parking_lot) |
| `parking_lot_core` | `0.9.12` | `MIT OR Apache-2.0` | [https://github.com/Amanieu/parking_lot](https://github.com/Amanieu/parking_lot) |
| `parlance` | `0.1.2` | `Apache-2.0 OR MIT` | [https://github.com/linebender/parley](https://github.com/linebender/parley) |
| `parley` | `0.13.0` | `Apache-2.0 OR MIT` | [https://github.com/linebender/parley](https://github.com/linebender/parley) |
| `parley_data` | `0.13.0` | `Apache-2.0 OR MIT` | [https://github.com/linebender/parley](https://github.com/linebender/parley) |
| `parley_emoji` | `0.13.0` | `MIT` | [https://github.com/linebender/parley](https://github.com/linebender/parley) |
| `parley_engine` | `0.13.0` | `Apache-2.0 OR MIT` | [https://github.com/linebender/parley](https://github.com/linebender/parley) |
| `passkey` | `0.6.0` | `MIT OR Apache-2.0` | [https://github.com/1Password/passkey-rs](https://github.com/1Password/passkey-rs) |
| `passkey-authenticator` | `0.6.1` | `MIT OR Apache-2.0` | [https://github.com/1Password/passkey-rs](https://github.com/1Password/passkey-rs) |
| `passkey-client` | `0.6.1` | `MIT OR Apache-2.0` | [https://github.com/1Password/passkey-rs](https://github.com/1Password/passkey-rs) |
| `passkey-crypto` | `0.1.2` | `MIT OR Apache-2.0` | [https://github.com/1Password/passkey-rs](https://github.com/1Password/passkey-rs) |
| `passkey-transports` | `0.2.0` | `MIT OR Apache-2.0` | [https://github.com/1Password/passkey-rs](https://github.com/1Password/passkey-rs) |
| `passkey-types` | `0.6.1` | `MIT OR Apache-2.0` | [https://github.com/1Password/passkey-rs](https://github.com/1Password/passkey-rs) |
| `paste` | `1.0.15` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/paste](https://github.com/dtolnay/paste) |
| `pastey` | `0.2.3` | `MIT OR Apache-2.0` | [https://github.com/as1100k/pastey](https://github.com/as1100k/pastey) |
| `pbkdf2` | `0.13.0` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/password-hashes](https://github.com/RustCrypto/password-hashes) |
| `pem-rfc7468` | `1.0.0` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/formats](https://github.com/RustCrypto/formats) |
| `peniko` | `0.6.1` | `Apache-2.0 OR MIT` | [https://github.com/linebender/peniko](https://github.com/linebender/peniko) |
| `percent-encoding` | `2.3.2` | `MIT OR Apache-2.0` | [https://github.com/servo/rust-url/](https://github.com/servo/rust-url/) |
| `phf` | `0.14.0` | `MIT` | [https://github.com/rust-phf/rust-phf](https://github.com/rust-phf/rust-phf) |
| `phf_codegen` | `0.14.0` | `MIT` | [https://github.com/rust-phf/rust-phf](https://github.com/rust-phf/rust-phf) |
| `phf_generator` | `0.14.0` | `MIT` | [https://github.com/rust-phf/rust-phf](https://github.com/rust-phf/rust-phf) |
| `phf_macros` | `0.14.0` | `MIT` | [https://github.com/rust-phf/rust-phf](https://github.com/rust-phf/rust-phf) |
| `phf_shared` | `0.14.0` | `MIT` | [https://github.com/rust-phf/rust-phf](https://github.com/rust-phf/rust-phf) |
| `pin-project` | `1.2.0` | `Apache-2.0 OR MIT` | [https://github.com/taiki-e/pin-project](https://github.com/taiki-e/pin-project) |
| `pin-project-internal` | `1.2.0` | `Apache-2.0 OR MIT` | [https://github.com/taiki-e/pin-project](https://github.com/taiki-e/pin-project) |
| `pin-project-lite` | `0.2.19` | `Apache-2.0 OR MIT` | [https://github.com/taiki-e/pin-project-lite](https://github.com/taiki-e/pin-project-lite) |
| `piper` | `0.2.5` | `MIT OR Apache-2.0` | [https://github.com/smol-rs/piper](https://github.com/smol-rs/piper) |
| `pkcs1` | `0.8.0` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/formats](https://github.com/RustCrypto/formats) |
| `pkcs8` | `0.11.0` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/formats](https://github.com/RustCrypto/formats) |
| `pkg-config` | `0.3.34` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/pkg-config-rs](https://github.com/rust-lang/pkg-config-rs) |
| `png` | `0.18.1` | `MIT OR Apache-2.0` | [https://github.com/image-rs/image-png](https://github.com/image-rs/image-png) |
| `polling` | `3.12.0` | `Apache-2.0 OR MIT` | [https://github.com/smol-rs/polling](https://github.com/smol-rs/polling) |
| `pollster` | `1.0.3` | `MIT OR Apache-2.0` | [https://github.com/zesterer/pollster](https://github.com/zesterer/pollster) |
| `poly1305` | `0.9.1` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/universal-hashes](https://github.com/RustCrypto/universal-hashes) |
| `polycool` | `0.4.0` | `MIT OR Apache-2.0` | [https://github.com/linebender/kurbo](https://github.com/linebender/kurbo) |
| `polyval` | `0.7.3` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/universal-hashes](https://github.com/RustCrypto/universal-hashes) |
| `portable-atomic` | `1.15.0` | `Apache-2.0 OR MIT` | [https://github.com/taiki-e/portable-atomic](https://github.com/taiki-e/portable-atomic) |
| `potential_utf` | `0.1.6` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `powerfmt` | `0.2.1` | `MIT OR Apache-2.0` | [https://github.com/jhpratt/powerfmt](https://github.com/jhpratt/powerfmt) |
| `ppv-lite86` | `0.2.21` | `MIT OR Apache-2.0` | [https://github.com/cryptocorrosion/cryptocorrosion](https://github.com/cryptocorrosion/cryptocorrosion) |
| `precomputed-hash` | `0.1.1` | `MIT` | [https://github.com/emilio/precomputed-hash](https://github.com/emilio/precomputed-hash) |
| `presser` | `0.3.1` | `MIT OR Apache-2.0` | [https://github.com/EmbarkStudios/presser](https://github.com/EmbarkStudios/presser) |
| `prettyplease` | `0.3.0` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/prettyplease](https://github.com/dtolnay/prettyplease) |
| `primefield` | `0.14.0` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/elliptic-curves](https://github.com/RustCrypto/elliptic-curves) |
| `primeorder` | `0.14.0` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/elliptic-curves](https://github.com/RustCrypto/elliptic-curves) |
| `proc-macro-crate` | `3.5.0` | `MIT OR Apache-2.0` | [https://github.com/bkchr/proc-macro-crate](https://github.com/bkchr/proc-macro-crate) |
| `proc-macro2` | `1.0.107` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/proc-macro2](https://github.com/dtolnay/proc-macro2) |
| `profiling` | `1.0.18` | `MIT OR Apache-2.0` | [https://github.com/aclysma/profiling](https://github.com/aclysma/profiling) |
| `psl` | `2.1.282` | `MIT/Apache-2.0` | [https://github.com/addr-rs/psl](https://github.com/addr-rs/psl) |
| `psl-types` | `2.0.11` | `MIT/Apache-2.0` | [https://github.com/addr-rs/psl-types](https://github.com/addr-rs/psl-types) |
| `public-suffix` | `0.2.0` | `MIT OR Apache-2.0` | [https://github.com/1Password/passkey-rs](https://github.com/1Password/passkey-rs) |
| `publicsuffix` | `2.3.0` | `MIT/Apache-2.0` | [https://github.com/rushmorem/publicsuffix](https://github.com/rushmorem/publicsuffix) |
| `pulldown-cmark` | `0.13.6` | `MIT` | [https://github.com/raphlinus/pulldown-cmark](https://github.com/raphlinus/pulldown-cmark) |
| `pulldown-cmark-escape` | `0.11.0` | `MIT` | [https://github.com/raphlinus/pulldown-cmark](https://github.com/raphlinus/pulldown-cmark) |
| `pulp` | `0.22.3` | `MIT` | [https://github.com/sarah-quinones/pulp/](https://github.com/sarah-quinones/pulp/) |
| `pulp-wasm-simd-flag` | `0.1.1` | `MIT` | [https://github.com/sarah-quinones/pulp/](https://github.com/sarah-quinones/pulp/) |
| `pxfm` | `0.2.2` | `BSD-3-Clause OR Apache-2.0` | [https://github.com/awxkee/pxfm](https://github.com/awxkee/pxfm) |
| `quick-error` | `2.0.1` | `MIT/Apache-2.0` | [http://github.com/tailhook/quick-error](http://github.com/tailhook/quick-error) |
| `quote` | `1.0.47` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/quote](https://github.com/dtolnay/quote) |
| `rand` | `0.10.5` | `MIT OR Apache-2.0` | [https://github.com/rust-random/rand](https://github.com/rust-random/rand) |
| `rand` | `0.9.5` | `MIT OR Apache-2.0` | [https://github.com/rust-random/rand](https://github.com/rust-random/rand) |
| `rand_chacha` | `0.9.0` | `MIT OR Apache-2.0` | [https://github.com/rust-random/rand](https://github.com/rust-random/rand) |
| `rand_core` | `0.10.1` | `MIT OR Apache-2.0` | [https://github.com/rust-random/rand_core](https://github.com/rust-random/rand_core) |
| `rand_core` | `0.9.5` | `MIT OR Apache-2.0` | [https://github.com/rust-random/rand](https://github.com/rust-random/rand) |
| `rand_distr` | `0.5.1` | `MIT OR Apache-2.0` | [https://github.com/rust-random/rand_distr](https://github.com/rust-random/rand_distr) |
| `range-alloc` | `0.1.5` | `MIT OR Apache-2.0` | [https://github.com/gfx-rs/range-alloc](https://github.com/gfx-rs/range-alloc) |
| `raw-cpuid` | `11.6.0` | `MIT` | [https://github.com/gz/rust-cpuid](https://github.com/gz/rust-cpuid) |
| `raw-window-handle` | `0.6.2` | `MIT OR Apache-2.0 OR Zlib` | [https://github.com/rust-windowing/raw-window-handle](https://github.com/rust-windowing/raw-window-handle) |
| `raw-window-metal` | `1.1.0` | `MIT OR Apache-2.0` | [https://github.com/rust-windowing/raw-window-metal](https://github.com/rust-windowing/raw-window-metal) |
| `rayon` | `1.12.0` | `MIT OR Apache-2.0` | [https://github.com/rayon-rs/rayon](https://github.com/rayon-rs/rayon) |
| `rayon-cond` | `0.4.0` | `Apache-2.0/MIT` | [https://github.com/cuviper/rayon-cond](https://github.com/cuviper/rayon-cond) |
| `rayon-core` | `1.13.0` | `MIT OR Apache-2.0` | [https://github.com/rayon-rs/rayon](https://github.com/rayon-rs/rayon) |
| `read-fonts` | `0.46.0` | `MIT OR Apache-2.0` | [https://github.com/googlefonts/fontations](https://github.com/googlefonts/fontations) |
| `reborrow` | `0.5.5` | `MIT` | [https://github.com/sarah-ek/reborrow/](https://github.com/sarah-ek/reborrow/) |
| `redb` | `5.0.1` | `MIT OR Apache-2.0` | [https://github.com/cberner/redb](https://github.com/cberner/redb) |
| `ref-cast` | `1.0.27` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/ref-cast](https://github.com/dtolnay/ref-cast) |
| `ref-cast-impl` | `1.0.27` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/ref-cast](https://github.com/dtolnay/ref-cast) |
| `regex` | `1.13.2` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/regex](https://github.com/rust-lang/regex) |
| `regex-automata` | `0.4.19` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/regex](https://github.com/rust-lang/regex) |
| `regex-lite` | `0.1.9` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/regex](https://github.com/rust-lang/regex) |
| `regex-syntax` | `0.8.12` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/regex](https://github.com/rust-lang/regex) |
| `regress` | `0.12.0` | `MIT OR Apache-2.0` | [https://github.com/ridiculousfish/regress](https://github.com/ridiculousfish/regress) |
| `renderdoc-sys` | `1.1.0` | `MIT OR Apache-2.0` | [https://github.com/ebkalderon/renderdoc-rs](https://github.com/ebkalderon/renderdoc-rs) |
| `rfc6979` | `0.6.0` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/signatures](https://github.com/RustCrypto/signatures) |
| `rmcp` | `3.16.0` | `Apache-2.0` | [https://github.com/modelcontextprotocol/rust-sdk/](https://github.com/modelcontextprotocol/rust-sdk/) |
| `rsa` | `0.10.0` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/RSA](https://github.com/RustCrypto/RSA) |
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
| `rustc-hash` | `1.1.0` | `Apache-2.0/MIT` | [https://github.com/rust-lang-nursery/rustc-hash](https://github.com/rust-lang-nursery/rustc-hash) |
| `rustc-hash` | `2.1.4` | `Apache-2.0 OR MIT` | [https://github.com/rust-lang/rustc-hash](https://github.com/rust-lang/rustc-hash) |
| `rustc_version` | `0.4.1` | `MIT OR Apache-2.0` | [https://github.com/djc/rustc-version-rs](https://github.com/djc/rustc-version-rs) |
| `rustix` | `0.38.44` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | [https://github.com/bytecodealliance/rustix](https://github.com/bytecodealliance/rustix) |
| `rustix` | `1.1.6` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | [https://github.com/bytecodealliance/rustix](https://github.com/bytecodealliance/rustix) |
| `rustls` | `0.23.49` | `Apache-2.0 OR ISC OR MIT` | [https://github.com/rustls/rustls](https://github.com/rustls/rustls) |
| `rustls-pki-types` | `1.16.0` | `MIT OR Apache-2.0` | [https://github.com/rustls/pki-types](https://github.com/rustls/pki-types) |
| `rustls-pq-rustcrypto` | `0.1.14` | `MIT OR Apache-2.0` | [https://github.com/jasonjurotich/rustls-pq-rustcrypto](https://github.com/jasonjurotich/rustls-pq-rustcrypto) |
| `rustls-webpki` | `0.103.17` | `ISC` | [https://github.com/rustls/webpki](https://github.com/rustls/webpki) |
| `rustversion` | `1.0.23` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/rustversion](https://github.com/dtolnay/rustversion) |
| `ruzstd` | `0.9.1` | `MIT` | [https://github.com/KillingSpark/zstd-rs](https://github.com/KillingSpark/zstd-rs) |
| `ryu` | `1.0.23` | `Apache-2.0 OR BSL-1.0` | [https://github.com/dtolnay/ryu](https://github.com/dtolnay/ryu) |
| `ryu-js` | `1.0.4` | `Apache-2.0 OR BSL-1.0` | [https://github.com/boa-dev/ryu-js](https://github.com/boa-dev/ryu-js) |
| `safetensors` | `0.8.0` | `Apache-2.0` | [https://github.com/huggingface/safetensors](https://github.com/huggingface/safetensors) |
| `schemars` | `1.2.3` | `MIT` | [https://github.com/GREsau/schemars](https://github.com/GREsau/schemars) |
| `schemars_derive` | `1.2.3` | `MIT` | [https://github.com/GREsau/schemars](https://github.com/GREsau/schemars) |
| `scopeguard` | `1.2.0` | `MIT OR Apache-2.0` | [https://github.com/bluss/scopeguard](https://github.com/bluss/scopeguard) |
| `seahash` | `4.1.0` | `MIT` | [https://gitlab.redox-os.org/redox-os/seahash](https://gitlab.redox-os.org/redox-os/seahash) |
| `sec1` | `0.8.1` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/formats](https://github.com/RustCrypto/formats) |
| `security-framework` | `3.7.0` | `MIT OR Apache-2.0` | [https://github.com/kornelski/rust-security-framework](https://github.com/kornelski/rust-security-framework) |
| `security-framework-sys` | `2.17.0` | `MIT OR Apache-2.0` | [https://github.com/kornelski/rust-security-framework](https://github.com/kornelski/rust-security-framework) |
| `self_cell` | `1.3.0` | `Apache-2.0 OR GPL-2.0-only` | [https://github.com/Voultapher/self_cell](https://github.com/Voultapher/self_cell) |
| `semver` | `1.0.28` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/semver](https://github.com/dtolnay/semver) |
| `seq-macro` | `0.3.6` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/seq-macro](https://github.com/dtolnay/seq-macro) |
| `serde` | `1.0.230` | `MIT OR Apache-2.0` | [https://github.com/serde-rs/serde](https://github.com/serde-rs/serde) |
| `serde-tuple-vec-map` | `1.0.1` | `MIT` | [https://github.com/daboross/serde-tuple-vec-map/](https://github.com/daboross/serde-tuple-vec-map/) |
| `serde_bytes` | `0.11.19` | `MIT OR Apache-2.0` | [https://github.com/serde-rs/bytes](https://github.com/serde-rs/bytes) |
| `serde_core` | `1.0.230` | `MIT OR Apache-2.0` | [https://github.com/serde-rs/serde](https://github.com/serde-rs/serde) |
| `serde_derive` | `1.0.230` | `MIT OR Apache-2.0` | [https://github.com/serde-rs/serde](https://github.com/serde-rs/serde) |
| `serde_derive_internals` | `0.30.0` | `MIT OR Apache-2.0` | [https://github.com/serde-rs/serde](https://github.com/serde-rs/serde) |
| `serde_json` | `1.0.157` | `MIT OR Apache-2.0` | [https://github.com/serde-rs/json](https://github.com/serde-rs/json) |
| `serde_repr` | `0.1.21` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/serde-repr](https://github.com/dtolnay/serde-repr) |
| `serde_spanned` | `1.1.3` | `MIT OR Apache-2.0` | [https://github.com/toml-rs/toml](https://github.com/toml-rs/toml) |
| `sha1` | `0.11.0` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/hashes](https://github.com/RustCrypto/hashes) |
| `sha2` | `0.11.3` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/hashes](https://github.com/RustCrypto/hashes) |
| `sha3` | `0.12.0` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/hashes](https://github.com/RustCrypto/hashes) |
| `shake` | `0.1.0` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/XOFs](https://github.com/RustCrypto/XOFs) |
| `signal-hook-registry` | `1.4.9` | `MIT OR Apache-2.0` | [https://github.com/vorner/signal-hook](https://github.com/vorner/signal-hook) |
| `signature` | `3.0.0` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/traits](https://github.com/RustCrypto/traits) |
| `simd-adler32` | `0.3.10` | `MIT` | [https://github.com/mcountryman/simd-adler32](https://github.com/mcountryman/simd-adler32) |
| `simdutf8` | `0.1.5` | `MIT OR Apache-2.0` | [https://github.com/rusticstuff/simdutf8](https://github.com/rusticstuff/simdutf8) |
| `siphasher` | `1.0.5` | `MIT OR Apache-2.0` | [https://github.com/jedisct1/rust-siphash](https://github.com/jedisct1/rust-siphash) |
| `sketches-ddsketch` | `0.4.2` | `Apache-2.0` | [https://github.com/mheffner/rust-sketches-ddsketch](https://github.com/mheffner/rust-sketches-ddsketch) |
| `skrifa` | `0.49.0` | `MIT OR Apache-2.0` | [https://github.com/googlefonts/fontations](https://github.com/googlefonts/fontations) |
| `slab` | `0.4.12` | `MIT` | [https://github.com/tokio-rs/slab](https://github.com/tokio-rs/slab) |
| `slotmap` | `1.1.1` | `Zlib` | [https://github.com/orlp/slotmap](https://github.com/orlp/slotmap) |
| `small_btree` | `0.1.0` | `Unlicense OR MIT` | [https://github.com/boa-dev/boa](https://github.com/boa-dev/boa) |
| `smallvec` | `1.16.6` | `MIT OR Apache-2.0` | [https://github.com/smallvec/smallvec](https://github.com/smallvec/smallvec) |
| `smol_str` | `0.2.2` | `MIT OR Apache-2.0` | [https://github.com/rust-analyzer/smol_str](https://github.com/rust-analyzer/smol_str) |
| `socket2` | `0.6.7` | `MIT OR Apache-2.0` | [https://github.com/rust-lang/socket2](https://github.com/rust-lang/socket2) |
| `spin` | `0.9.9` | `MIT` | [https://github.com/mvdnes/spin-rs.git](https://github.com/mvdnes/spin-rs.git) |
| `spirv` | `0.4.0+sdk-1.4.341.0` | `Apache-2.0` | [https://github.com/gfx-rs/rspirv](https://github.com/gfx-rs/rspirv) |
| `spki` | `0.8.1` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/formats](https://github.com/RustCrypto/formats) |
| `spm_precompiled` | `0.1.4` | `Apache-2.0` | [https://github.com/huggingface/spm_precompiled](https://github.com/huggingface/spm_precompiled) |
| `sponge-cursor` | `0.1.0` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `sqlparser` | `0.64.0` | `Apache-2.0` | [https://github.com/apache/datafusion-sqlparser-rs](https://github.com/apache/datafusion-sqlparser-rs) |
| `sse-stream` | `0.2.6` | `MIT OR Apache-2.0` | [https://github.com/4t145/sse-stream/](https://github.com/4t145/sse-stream/) |
| `stable_deref_trait` | `1.2.1` | `MIT OR Apache-2.0` | [https://github.com/storyyeller/stable_deref_trait](https://github.com/storyyeller/stable_deref_trait) |
| `static_assertions` | `1.1.0` | `MIT OR Apache-2.0` | [https://github.com/nvzqz/static-assertions-rs](https://github.com/nvzqz/static-assertions-rs) |
| `string_cache` | `0.11.0` | `MIT OR Apache-2.0` | [https://github.com/servo/string-cache](https://github.com/servo/string-cache) |
| `string_cache_codegen` | `0.11.2` | `MIT OR Apache-2.0` | [https://github.com/servo/string-cache](https://github.com/servo/string-cache) |
| `strsim` | `0.11.1` | `MIT` | [https://github.com/rapidfuzz/strsim-rs](https://github.com/rapidfuzz/strsim-rs) |
| `strum` | `0.27.2` | `MIT` | [https://github.com/Peternator7/strum](https://github.com/Peternator7/strum) |
| `strum` | `0.28.0` | `MIT` | [https://github.com/Peternator7/strum](https://github.com/Peternator7/strum) |
| `strum_macros` | `0.27.2` | `MIT` | [https://github.com/Peternator7/strum](https://github.com/Peternator7/strum) |
| `strum_macros` | `0.28.0` | `MIT` | [https://github.com/Peternator7/strum](https://github.com/Peternator7/strum) |
| `subtle` | `2.6.1` | `BSD-3-Clause` | [https://github.com/dalek-cryptography/subtle](https://github.com/dalek-cryptography/subtle) |
| `svg_fmt` | `0.4.5` | `MIT/Apache-2.0` | [https://github.com/nical/rust_debug](https://github.com/nical/rust_debug) |
| `symphonia` | `0.6.1` | `MPL-2.0` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-bundle-flac` | `0.6.1` | `MPL-2.0` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-bundle-mp3` | `0.6.1` | `MPL-2.0` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-codec-aac` | `0.6.1` | `MPL-2.0` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-codec-adpcm` | `0.6.1` | `MPL-2.0` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-codec-alac` | `0.6.1` | `MPL-2.0` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-codec-pcm` | `0.6.1` | `MPL-2.0` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-codec-vorbis` | `0.6.1` | `MPL-2.0` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-common` | `0.6.1` | `MPL-2.0` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-core` | `0.6.1` | `MPL-2.0` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-format-isomp4` | `0.6.1` | `MPL-2.0` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-format-mkv` | `0.6.1` | `MPL-2.0` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-format-ogg` | `0.6.1` | `MPL-2.0` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-format-riff` | `0.6.1` | `MPL-2.0` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `symphonia-metadata` | `0.6.1` | `MPL-2.0` | [https://github.com/pdeljanov/Symphonia](https://github.com/pdeljanov/Symphonia) |
| `syn` | `2.0.119` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/syn](https://github.com/dtolnay/syn) |
| `syn` | `3.0.10` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/syn](https://github.com/dtolnay/syn) |
| `synstructure` | `0.14.0` | `MIT` | [https://github.com/mystor/synstructure](https://github.com/mystor/synstructure) |
| `sysctl` | `0.6.0` | `MIT` | [https://github.com/johalun/sysctl-rs](https://github.com/johalun/sysctl-rs) |
| `taffy` | `0.17.0` | `MIT` | [https://github.com/DioxusLabs/taffy](https://github.com/DioxusLabs/taffy) |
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
| `tempfile` | `3.27.0` | `MIT OR Apache-2.0` | [https://github.com/Stebalien/tempfile](https://github.com/Stebalien/tempfile) |
| `temporal_rs` | `0.2.6` | `MIT OR Apache-2.0` | [https://github.com/boa-dev/temporal](https://github.com/boa-dev/temporal) |
| `tendril` | `0.5.1` | `MIT OR Apache-2.0` | [https://github.com/servo/html5ever](https://github.com/servo/html5ever) |
| `thin-vec` | `0.2.21` | `MIT OR Apache-2.0` | [https://github.com/mozilla/thin-vec](https://github.com/mozilla/thin-vec) |
| `thiserror` | `1.0.69` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/thiserror](https://github.com/dtolnay/thiserror) |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/thiserror](https://github.com/dtolnay/thiserror) |
| `thiserror-impl` | `1.0.69` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/thiserror](https://github.com/dtolnay/thiserror) |
| `thiserror-impl` | `2.0.21` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/thiserror](https://github.com/dtolnay/thiserror) |
| `time` | `0.3.55` | `MIT OR Apache-2.0` | [https://github.com/time-rs/time](https://github.com/time-rs/time) |
| `time-core` | `0.1.9` | `MIT OR Apache-2.0` | [https://github.com/time-rs/time](https://github.com/time-rs/time) |
| `time-macros` | `0.2.32` | `MIT OR Apache-2.0` | [https://github.com/time-rs/time](https://github.com/time-rs/time) |
| `timezone_provider` | `0.2.6` | `MIT OR Apache-2.0` | [https://github.com/boa-dev/temporal](https://github.com/boa-dev/temporal) |
| `tinystr` | `0.8.5` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `tinyvec` | `1.13.3` | `Zlib OR Apache-2.0 OR MIT` | [https://github.com/Lokathor/tinyvec](https://github.com/Lokathor/tinyvec) |
| `tokenizers` | `0.23.2` | `Apache-2.0` | [https://github.com/huggingface/tokenizers](https://github.com/huggingface/tokenizers) |
| `tokio` | `1.55.0` | `MIT` | [https://github.com/tokio-rs/tokio](https://github.com/tokio-rs/tokio) |
| `tokio-macros` | `2.7.2` | `MIT` | [https://github.com/tokio-rs/tokio](https://github.com/tokio-rs/tokio) |
| `tokio-rustls` | `0.26.6` | `MIT OR Apache-2.0` | [https://github.com/rustls/tokio-rustls](https://github.com/rustls/tokio-rustls) |
| `tokio-stream` | `0.1.19` | `MIT` | [https://github.com/tokio-rs/tokio](https://github.com/tokio-rs/tokio) |
| `tokio-util` | `0.7.20` | `MIT` | [https://github.com/tokio-rs/tokio](https://github.com/tokio-rs/tokio) |
| `toml` | `1.2.3+spec-1.1.0` | `MIT OR Apache-2.0` | [https://github.com/toml-rs/toml](https://github.com/toml-rs/toml) |
| `toml_datetime` | `1.1.3+spec-1.1.0` | `MIT OR Apache-2.0` | [https://github.com/toml-rs/toml](https://github.com/toml-rs/toml) |
| `toml_edit` | `0.25.21+spec-1.1.0` | `MIT OR Apache-2.0` | [https://github.com/toml-rs/toml](https://github.com/toml-rs/toml) |
| `toml_parser` | `1.1.7+spec-1.1.0` | `MIT OR Apache-2.0` | [https://github.com/toml-rs/toml](https://github.com/toml-rs/toml) |
| `toml_writer` | `1.2.0+spec-1.1.0` | `MIT OR Apache-2.0` | [https://github.com/toml-rs/toml](https://github.com/toml-rs/toml) |
| `tower-service` | `0.3.3` | `MIT` | [https://github.com/tower-rs/tower](https://github.com/tower-rs/tower) |
| `tracing` | `0.1.45` | `MIT` | [https://github.com/tokio-rs/tracing](https://github.com/tokio-rs/tracing) |
| `tracing-attributes` | `0.1.32` | `MIT` | [https://github.com/tokio-rs/tracing](https://github.com/tokio-rs/tracing) |
| `tracing-core` | `0.1.37` | `MIT` | [https://github.com/tokio-rs/tracing](https://github.com/tokio-rs/tracing) |
| `try-lock` | `0.2.5` | `MIT` | [https://github.com/seanmonstar/try-lock](https://github.com/seanmonstar/try-lock) |
| `tungstenite` | `0.30.0` | `MIT OR Apache-2.0` | [https://github.com/snapview/tungstenite-rs](https://github.com/snapview/tungstenite-rs) |
| `twox-hash` | `2.1.5` | `MIT` | [https://github.com/shepmaster/twox-hash](https://github.com/shepmaster/twox-hash) |
| `type-map` | `0.5.1` | `MIT/Apache-2.0` | [https://github.com/kardeiz/type-map](https://github.com/kardeiz/type-map) |
| `typed-path` | `0.13.0` | `MIT OR Apache-2.0` | [https://github.com/chipsenkbeil/typed-path](https://github.com/chipsenkbeil/typed-path) |
| `typeid` | `1.0.3` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/typeid](https://github.com/dtolnay/typeid) |
| `typenum` | `1.20.1` | `MIT OR Apache-2.0` | [https://github.com/paholg/typenum](https://github.com/paholg/typenum) |
| `typetag` | `0.2.23` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/typetag](https://github.com/dtolnay/typetag) |
| `typetag-impl` | `0.2.23` | `MIT OR Apache-2.0` | [https://github.com/dtolnay/typetag](https://github.com/dtolnay/typetag) |
| `unicase` | `2.10.0` | `MIT OR Apache-2.0` | [https://github.com/seanmonstar/unicase](https://github.com/seanmonstar/unicase) |
| `unicode-general-category` | `1.1.0` | `Apache-2.0` | [https://github.com/yeslogic/unicode-general-category](https://github.com/yeslogic/unicode-general-category) |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | [https://github.com/dtolnay/unicode-ident](https://github.com/dtolnay/unicode-ident) |
| `unicode-normalization` | `0.1.26` | `(MIT OR Apache-2.0) AND Unicode-3.0` | [https://github.com/unicode-rs/unicode-normalization](https://github.com/unicode-rs/unicode-normalization) |
| `unicode-normalization-alignments` | `0.1.12` | `MIT/Apache-2.0` | [https://github.com/n1t0/unicode-normalization](https://github.com/n1t0/unicode-normalization) |
| `unicode-properties` | `0.1.5` | `(MIT OR Apache-2.0) AND Unicode-3.0` | [https://github.com/unicode-rs/unicode-properties](https://github.com/unicode-rs/unicode-properties) |
| `unicode-segmentation` | `1.14.0` | `MIT OR Apache-2.0` | [https://github.com/unicode-rs/unicode-segmentation](https://github.com/unicode-rs/unicode-segmentation) |
| `unicode-width` | `0.2.3` | `MIT OR Apache-2.0` | [https://github.com/unicode-rs/unicode-width](https://github.com/unicode-rs/unicode-width) |
| `unicode_categories` | `0.1.1` | `MIT OR Apache-2.0` | [https://github.com/swgillespie/unicode-categories](https://github.com/swgillespie/unicode-categories) |
| `universal-hash` | `0.6.1` | `MIT OR Apache-2.0` | [https://github.com/RustCrypto/traits](https://github.com/RustCrypto/traits) |
| `untrusted` | `0.9.0` | `ISC` | [https://github.com/briansmith/untrusted](https://github.com/briansmith/untrusted) |
| `unwrap-infallible` | `1.0.0` | `MIT OR Apache-2.0` | [https://github.com/mzabaluev/unwrap-infallible](https://github.com/mzabaluev/unwrap-infallible) |
| `url` | `2.5.9` | `MIT OR Apache-2.0` | [https://github.com/servo/rust-url](https://github.com/servo/rust-url) |
| `utf16_iter` | `1.1.0` | `Apache-2.0 OR MIT` | [https://github.com/hsivonen/utf16_iter](https://github.com/hsivonen/utf16_iter) |
| `utf8-ranges` | `1.0.5` | `Unlicense/MIT` | [https://github.com/BurntSushi/utf8-ranges](https://github.com/BurntSushi/utf8-ranges) |
| `utf8_iter` | `1.1.0` | `Apache-2.0 OR MIT` | [https://github.com/hsivonen/utf8_iter](https://github.com/hsivonen/utf8_iter) |
| `utf_types` | `1.0.0` | `Apache-2.0 OR MIT` | [https://github.com/hsivonen/utf_types](https://github.com/hsivonen/utf_types) |
| `uuid` | `1.29.3` | `Apache-2.0 OR MIT` | [https://github.com/uuid-rs/uuid](https://github.com/uuid-rs/uuid) |
| `vello` | `0.12.0` | `Apache-2.0 OR MIT` | [https://github.com/linebender/vello](https://github.com/linebender/vello) |
| `vello_common` | `0.4.0` | `Apache-2.0 OR MIT` | [https://github.com/linebender/vello](https://github.com/linebender/vello) |
| `vello_cpu` | `0.4.0` | `Apache-2.0 OR MIT` | [https://github.com/linebender/vello](https://github.com/linebender/vello) |
| `vello_encoding` | `0.12.0` | `Apache-2.0 OR MIT` | [https://github.com/linebender/vello](https://github.com/linebender/vello) |
| `vello_shaders` | `0.12.0` | `Apache-2.0 OR MIT` | [https://github.com/linebender/vello](https://github.com/linebender/vello) |
| `version_check` | `0.9.5` | `MIT/Apache-2.0` | [https://github.com/SergioBenitez/version_check](https://github.com/SergioBenitez/version_check) |
| `want` | `0.3.2` | `MIT` | [https://github.com/seanmonstar/want](https://github.com/seanmonstar/want) |
| `wasmi` | `2.0.6` | `MIT/Apache-2.0` | [https://github.com/wasmi-labs/wasmi](https://github.com/wasmi-labs/wasmi) |
| `wasmi_collections` | `2.0.6` | `MIT/Apache-2.0` | [https://github.com/wasmi-labs/wasmi](https://github.com/wasmi-labs/wasmi) |
| `wasmi_core` | `2.0.6` | `MIT/Apache-2.0` | [https://github.com/wasmi-labs/wasmi](https://github.com/wasmi-labs/wasmi) |
| `wasmi_ir` | `2.0.6` | `MIT/Apache-2.0` | [https://github.com/wasmi-labs/wasmi](https://github.com/wasmi-labs/wasmi) |
| `wasmparser` | `0.228.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | [https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmparser](https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmparser) |
| `wayland-sys` | `0.31.11` | `MIT` | [https://github.com/smithay/wayland-rs](https://github.com/smithay/wayland-rs) |
| `web-time` | `1.1.0` | `MIT OR Apache-2.0` | [https://github.com/daxpedda/web-time](https://github.com/daxpedda/web-time) |
| `web_atoms` | `0.3.0` | `MIT OR Apache-2.0` | [https://github.com/servo/html5ever](https://github.com/servo/html5ever) |
| `webpki-roots` | `1.0.12` | `CDLA-Permissive-2.0` | [https://github.com/rustls/webpki-roots](https://github.com/rustls/webpki-roots) |
| `weezl` | `0.1.12` | `MIT OR Apache-2.0` | [https://github.com/image-rs/weezl](https://github.com/image-rs/weezl) |
| `wgpu` | `30.0.2` | `MIT OR Apache-2.0` | [https://github.com/gfx-rs/wgpu](https://github.com/gfx-rs/wgpu) |
| `wgpu-core` | `30.0.2` | `MIT OR Apache-2.0` | [https://github.com/gfx-rs/wgpu](https://github.com/gfx-rs/wgpu) |
| `wgpu-core-deps-apple` | `30.0.2` | `MIT OR Apache-2.0` | [https://github.com/gfx-rs/wgpu](https://github.com/gfx-rs/wgpu) |
| `wgpu-core-deps-windows-linux-android` | `30.0.2` | `MIT OR Apache-2.0` | [https://github.com/gfx-rs/wgpu](https://github.com/gfx-rs/wgpu) |
| `wgpu-hal` | `30.0.2` | `MIT OR Apache-2.0` | [https://github.com/gfx-rs/wgpu](https://github.com/gfx-rs/wgpu) |
| `wgpu-naga-bridge` | `30.0.2` | `MIT OR Apache-2.0` | [https://github.com/gfx-rs/wgpu](https://github.com/gfx-rs/wgpu) |
| `wgpu-types` | `30.0.2` | `MIT OR Apache-2.0` | [https://github.com/gfx-rs/wgpu](https://github.com/gfx-rs/wgpu) |
| `wgpu_context` | `0.11.0` | `MIT OR Apache-2.0` | [https://github.com/dioxuslabs/anyrender](https://github.com/dioxuslabs/anyrender) |
| `whatlang` | `0.18.0` | `MIT` | [https://github.com/greyblake/whatlang-rs](https://github.com/greyblake/whatlang-rs) |
| `winapi` | `0.3.9` | `MIT/Apache-2.0` | [https://github.com/retep998/winapi-rs](https://github.com/retep998/winapi-rs) |
| `windows` | `0.62.2` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `windows-collections` | `0.3.2` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `windows-core` | `0.62.2` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `windows-future` | `0.3.2` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `windows-implement` | `0.60.2` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `windows-interface` | `0.59.3` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `windows-link` | `0.101.0` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `windows-link` | `0.2.1` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `windows-native-keyring-store` | `1.1.0` | `MIT OR Apache-2.0` | [https://github.com/open-source-cooperative/windows-native-keyring-store.git](https://github.com/open-source-cooperative/windows-native-keyring-store.git) |
| `windows-numerics` | `0.3.1` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `windows-result` | `0.4.1` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `windows-strings` | `0.5.1` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `windows-sys` | `0.101.0` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `windows-sys` | `0.52.0` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `windows-sys` | `0.61.2` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `windows-targets` | `0.52.6` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `windows-threading` | `0.2.1` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `windows_aarch64_msvc` | `0.52.6` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `windows_x86_64_msvc` | `0.52.6` | `MIT OR Apache-2.0` | [https://github.com/microsoft/windows-rs](https://github.com/microsoft/windows-rs) |
| `winit` | `0.30.13` | `Apache-2.0` | [https://github.com/rust-windowing/winit](https://github.com/rust-windowing/winit) |
| `winnow` | `1.0.5` | `MIT` | [https://github.com/winnow-rs/winnow](https://github.com/winnow-rs/winnow) |
| `wnaf` | `0.14.1` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/elliptic-curves](https://github.com/RustCrypto/elliptic-curves) |
| `write16` | `1.0.0` | `Apache-2.0 OR MIT` | [https://github.com/hsivonen/write16](https://github.com/hsivonen/write16) |
| `writeable` | `0.6.4` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `x11-dl` | `2.21.0` | `MIT` | [https://github.com/AltF02/x11-rs.git](https://github.com/AltF02/x11-rs.git) |
| `x11rb` | `0.13.2` | `MIT OR Apache-2.0` | [https://github.com/psychon/x11rb](https://github.com/psychon/x11rb) |
| `x11rb-protocol` | `0.13.2` | `MIT OR Apache-2.0` | [https://github.com/psychon/x11rb](https://github.com/psychon/x11rb) |
| `x25519-dalek` | `3.0.0` | `BSD-3-Clause` | [https://github.com/dalek-cryptography/curve25519-dalek/tree/main/x25519-dalek](https://github.com/dalek-cryptography/curve25519-dalek/tree/main/x25519-dalek) |
| `xkbcommon-dl` | `0.4.2` | `MIT` | [https://github.com/rust-windowing/xkbcommon-dl](https://github.com/rust-windowing/xkbcommon-dl) |
| `xkeysym` | `0.2.1` | `MIT OR Apache-2.0 OR Zlib` | [https://github.com/notgull/xkeysym](https://github.com/notgull/xkeysym) |
| `xml-rs` | `0.8.29` | `MIT` | [https://github.com/kornelski/xml-rs](https://github.com/kornelski/xml-rs) |
| `xsum` | `0.1.6` | `MIT` | [https://github.com/Gumichocopengin8/xsum.rs](https://github.com/Gumichocopengin8/xsum.rs) |
| `yoke` | `0.8.4` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `yoke-derive` | `0.8.4` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `yolow64` | `0.5.2` | `MIT` | [https://github.com/YOLOW92/yolow64](https://github.com/YOLOW92/yolow64) |
| `yolowdoc` | `0.2.1` | `MIT` | [https://github.com/YOLOW92/yolowdoc](https://github.com/YOLOW92/yolowdoc) |
| `yolowpdf` | `0.3.0` | `MIT` | [https://github.com/YOLOW92/yolowpdf](https://github.com/YOLOW92/yolowpdf) |
| `yolowpdf-stat` | `0.1.0` | `MIT` | [https://github.com/YOLOW92/yolowpdf](https://github.com/YOLOW92/yolowpdf) |
| `zbus` | `5.19.0` | `MIT` | [https://github.com/z-galaxy/zbus/](https://github.com/z-galaxy/zbus/) |
| `zbus` | `6.6.0` | `MIT` | [https://github.com/z-galaxy/zbus/](https://github.com/z-galaxy/zbus/) |
| `zbus-lockstep` | `0.5.2` | `MIT` | [https://github.com/luukvanderduim/zbus-lockstep](https://github.com/luukvanderduim/zbus-lockstep) |
| `zbus-lockstep-macros` | `0.5.2` | `MIT` | [https://github.com/luukvanderduim/zbus-lockstep](https://github.com/luukvanderduim/zbus-lockstep) |
| `zbus_macros` | `5.19.0` | `MIT` | [https://github.com/z-galaxy/zbus/](https://github.com/z-galaxy/zbus/) |
| `zbus_macros` | `6.6.0` | `MIT` | [https://github.com/z-galaxy/zbus/](https://github.com/z-galaxy/zbus/) |
| `zbus_names` | `4.3.5` | `MIT` | [https://github.com/z-galaxy/zbus/](https://github.com/z-galaxy/zbus/) |
| `zbus_utils` | `6.2.0` | `MIT` | [https://github.com/z-galaxy/zbus/](https://github.com/z-galaxy/zbus/) |
| `zbus_xml` | `5.2.1` | `MIT` | [https://github.com/z-galaxy/zbus/](https://github.com/z-galaxy/zbus/) |
| `zcheapstr` | `1.4.0` | `MIT` | [https://github.com/z-galaxy/zcheapstr/](https://github.com/z-galaxy/zcheapstr/) |
| `zerocopy` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | [https://github.com/google/zerocopy](https://github.com/google/zerocopy) |
| `zerocopy-derive` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | [https://github.com/google/zerocopy](https://github.com/google/zerocopy) |
| `zerofrom` | `0.1.8` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `zerofrom-derive` | `0.1.8` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `zeroize` | `1.9.2` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `zeroize_derive` | `1.5.0` | `Apache-2.0 OR MIT` | [https://github.com/RustCrypto/utils](https://github.com/RustCrypto/utils) |
| `zerotrie` | `0.2.5` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `zerovec` | `0.11.9` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `zerovec-derive` | `0.11.7` | `Unicode-3.0` | [https://github.com/unicode-org/icu4x](https://github.com/unicode-org/icu4x) |
| `zgvariant` | `2.0.0` | `MIT` | [https://github.com/z-galaxy/zgvariant/](https://github.com/z-galaxy/zgvariant/) |
| `zgvariant_derive` | `2.0.0` | `MIT` | [https://github.com/z-galaxy/zgvariant/](https://github.com/z-galaxy/zgvariant/) |
| `zip` | `9.10.0` | `MIT` | [https://github.com/zip-rs/zip2](https://github.com/zip-rs/zip2) |
| `zmij` | `1.0.23` | `MIT` | [https://github.com/dtolnay/zmij](https://github.com/dtolnay/zmij) |
| `zocket` | `0.2.1` | `MIT` | [https://github.com/z-galaxy/zocket](https://github.com/z-galaxy/zocket) |
| `zruntime` | `0.2.5` | `MIT` | [https://github.com/z-galaxy/zruntime](https://github.com/z-galaxy/zruntime) |
| `zune-core` | `0.5.4` | `MIT OR Apache-2.0 OR Zlib` | [https://github.com/etemesi254/zune-image](https://github.com/etemesi254/zune-image) |
| `zune-jpeg` | `0.5.15` | `MIT OR Apache-2.0 OR Zlib` | [https://github.com/etemesi254/zune-image/tree/dev/crates/zune-jpeg](https://github.com/etemesi254/zune-image/tree/dev/crates/zune-jpeg) |
| `zvariant` | `5.15.1` | `MIT` | [https://github.com/z-galaxy/zbus/](https://github.com/z-galaxy/zbus/) |
| `zvariant_derive` | `5.15.1` | `MIT` | [https://github.com/z-galaxy/zbus/](https://github.com/z-galaxy/zbus/) |
| `zvariant_utils` | `4.2.0` | `MIT` | [https://github.com/z-galaxy/zbus/](https://github.com/z-galaxy/zbus/) |
