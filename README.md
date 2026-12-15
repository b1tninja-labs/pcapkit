# pcapkit

Read, write, convert and decode packet capture files (classic pcap and pcapng) in Rust. No third-party
dependencies, no `unsafe`, no live capture.

The parsers work on byte slices and do no I/O of their own, so a capture from somewhere else can be handled as the
untrusted input it is: errors and flags instead of panics, and fixed caps on anything a length field could inflate.

## What it does

- **pcap**: read (strict or lenient), incremental feeding, write; both byte orders, microsecond and nanosecond times.
- **pcapng**: sections, interfaces, enhanced and simple packet blocks, options; read, incremental feeding, write.
  Other block types are passed through as raw bytes.
- **Decode**: Ethernet II with VLAN tags, IPv4, IPv6 with extension headers, UDP, TCP headers and options, and
  checksum verification.
- **Flow view**: one item per packet with time, addresses, ports and payload, a port filter, and pcap/pcapng
  conversion that reports what it could not carry over.

## Use

### Command line

The `pcapkit-cli` package provides a `pcapkit` binary:

    pcapkit info <file>
    pcapkit list <file> [--udp-port N]... [--tcp-port N]...
    pcapkit convert [--force] <in> <out>

It reads files of up to 1 GiB. Exit status is 0 on success, 1 on failure and 2 on bad usage.

### Library

```rust
use pcapkit::flow::{self, PortFilter};

pub fn dhcp_packets(file: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
    let mut ports = PortFilter::default();
    ports.udp.insert(67);
    for packet in flow::packets(file)? {
        let packet = packet?;
        if ports.matches(&packet) {
            println!("{:?} {:?}", packet.time, packet.payload);
        }
    }
    Ok(())
}
```

## Limits

- No TCP or IP fragment reassembly. Fragments are reported as fragments; overlapping ones and exact repeats are flagged
  separately.
- No ETL parsing. On Windows, convert a `pktmon` capture to pcapng with `pktmon` itself. No real `pktmon` capture has
  been read by this library's tests.
- Link types other than Ethernet are reported as unsupported.
- No IEEE 802.3 or 802.1Q text was available. The Ethernet and VLAN layouts come from IETF restatements and IANA;
  `docs/sources.md` lists them.
- pcap and pcapng follow IETF Internet-Drafts, which are still work in progress.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
