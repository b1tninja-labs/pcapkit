# Changelog

## 0.1.0 (unreleased)

First release.

### Added

- Classic pcap reader (strict and lenient), incremental stream reader and writer.
- pcapng reader, incremental feeder and writer, with configurable limits.
- Ethernet II and VLAN decoding; IPv4, IPv6, UDP and TCP decoders; checksum verification.
- Flow view over either format, port filtering and pcap/pcapng conversion.
- `pcapkit` command-line tool (`info`, `list`, `convert`), in the `pcapkit-cli` package.
- `pcapng::WriteError::Poisoned`: a writer whose sink failed refuses further writes.
