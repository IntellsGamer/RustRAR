# Vendored sevenz-rust 0.6.1

Upstream: https://github.com/dyz1990/sevenz-rust (Apache-2.0, see
LICENSE). Vendored via `[patch.crates-io]` in the top-level
Cargo.toml, same pattern as `vendor/unrar_sys`, because the
upstream writer emits 7z headers libarchive rejects:

- `src/writer/unpack_info.rs`: SubStreamsInfo always carried a CRC
  section claiming "all defined" with zero digests for
  single-substream folders. libarchive reads a digest there,
  desyncs, and reports "Damaged/Malformed 7-Zip archive" for every
  RustRAR-written `.7z` (7-Zip tolerates it). Now only the sections
  a reader needs are emitted; substream digests only for folders
  with more than one substream.
- `src/writer/pack_info.rs`: a zero packed-stream CRC wrote the
  defined-bitset but none of the digests after it, desyncing the
  rest of the header.
- `src/writer.rs`: the anti-item bitset was inverted, marking
  non-anti empty-stream entries (directories) as anti-items.

Everything else is unmodified upstream 0.6.1 source. The vendored
Cargo.toml drops examples/dev-dependencies and points lzma-rust at
crates.io instead of the upstream workspace path.
