# SigmaOS-localsend

Local file-transfer protocol implementation for SigmaOS — discovery
beacons, file announcements, chunked transfer planning, and integrity
verification. Library-first; the shipped binary is currently a version
stub.

- **Category:** Networking / Apps
- **Language:** Rust

## Protocol model (lib.rs)

- `Beacon` — discovery beacon with `encode()`/`decode()` wire format
- `fnv1a(data)` — checksum used for transfer integrity
- `FileInfo`, `Sender` — announcement + `share()`, `file_list()`,
  `file_info()`, `begin_transfer(id, chunk_size) -> TransferPlan`,
  `read_chunk(id, index, len)`
- `TransferPlan` / `Receiver` — receiver-side reassembly;
  `push_chunk()`, `complete()`, `finish()` verifies checksum
- `safe_file_name()` — sanitises announced filenames before writing
- `DeviceType`, `TransferError` — peer typing + fail-fast errors

## CLI status

The `main.rs` binary currently only prints `SigmaOS v0.1.0` — a real
CLI (discover/send/receive) is a documented next step; use the library
directly for now.

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

Part of the SigmaOS multi-repository component ecosystem.

## What's next

- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS-network](https://github.com/AaryanSinghChauhan09/SigmaOS-network) — network stack
- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector & registry
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — bootable images + installers
