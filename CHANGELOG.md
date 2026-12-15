# Changelog

## 0.1.1 (2026-12-14)

### Added

- `Flags::DUPLICATE_FRAGMENT` and `limits::MAX_DIGESTS_PER_DATAGRAM`.

### Changed

- `OverlapTracker` flags an exact repeat of a fragment as `DUPLICATE_FRAGMENT` instead of `OVERLAPPING_FRAGMENT`. A
  repeat of a fragment cut short by the capture is still flagged as an overlap.

### Fixed

- `INCOMPLETE_HEADER_CHAIN` is raised for a cut ICMPv6, ESP, encapsulated IP or post-authentication-header chain, not
  only TCP and UDP, and `ip6::parse` now reports cut TCP options.
- A SNAP header is no longer read beyond the 802.3 length field.
- The payload of an IPv6 packet whose extension chain cannot be walked ends at the Payload Length.
- A UDP Length beyond the IP payload is flagged `BAD_LENGTH` even when the capture is cut short.
- The IPv6 Home Address destination option is no longer flagged as unrecognised.

## 0.1.0 (2026-12-13)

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
