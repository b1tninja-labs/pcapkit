# Crate layout

A Cargo workspace. The root `Cargo.toml` holds shared package metadata and the lint table; each
member lives in `crates/<name>/` and inherits both with `workspace = true`. Add a crate by adding a
directory under `crates/`.

- Library code lives under `src/`; keep `lib.rs` to module declarations and re-exports.
- Integration tests live in `tests/` and use only the public API. Unit tests sit beside the code in
  `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.

## Modules

`crates/pcapkit/src/`:

- `pcap/`: classic pcap, read (whole and chunked) and write.
- `pcapng/`: pcapng blocks and options, read (whole and chunked) and write.
- `limits.rs`: every cap on what a file or packet may claim, with its default and reason; the other modules re-export theirs.
- `link.rs`: Ethernet frames and VLAN tags.
- `net/`: IPv4, IPv6 and its extension headers, UDP, TCP, checksums, the layered view from the IP header, and the fragment overlap tracker.
- `flow.rs`: one decoded packet per captured packet of either format, the port filter and format conversion.
- `types.rs`: `Timestamp` and `LinkType`.

`crates/pcapkit-cli/src/` is the `pcapkit` command: the only code that opens files.
