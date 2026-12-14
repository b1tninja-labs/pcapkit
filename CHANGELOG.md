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
- `decode::layers`: one call from captured bytes and link type to link, VLAN tags, network, transport and payload,
  with anomalies including bad checksums.
- Frame check sequence reporting from the pcap header, pcapng `if_fcslen` and `epb_flags`, kept apart from the payload.
- IPv4 and IPv6 header encoders.
- Transport checksums verified past a routing header of type 0, 2, 3 or 4, and with an IPv6 Home Address option.
- Overlapping IPv4 and IPv6 fragments are flagged, with bounded state.
- Lenient pcapng reading returns what a packet block holds when its captured length runs past it.
- The obsolete pcapng Packet Block is read as a packet.
- Conversion to pcap reports interfaces without packets and drop counts; `pcapkit` warns of dropped interfaces and of
  sections whose version it does not read.
- `pcapkit::limits`: every cap in one place.
