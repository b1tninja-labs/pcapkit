# Changelog

## Unreleased

### Added

- `net::icmp4` and `net::icmp6`: `ICMPv4` (RFC 792, RFC 1191, RFC 4884) and `ICMPv6` (RFC 4443, RFC 4884) messages:
  type, code, checksum, echo, Destination Unreachable, Time Exceeded, Packet Too Big, Parameter Problem and the quoted
  original datagram as bytes. Other types, Neighbor Discovery (RFC 4861) and its options among them, are kept raw.
- `net::Quoted`, `net::protocol::ICMP`, `Flags::ORIGINAL_LENGTH_OVERRUN`, `flow::Packet::icmp4` and
  `flow::Packet::icmp6`.
- `pcapkit::build`: Ethernet, VLAN, IPv4, IPv6 and its extension headers, UDP, TCP, ICMPv4, ICMPv6 and raw payload composed layer by
  layer into bytes, every length, type number and checksum automatic and overridable, and `pcap_file` and
  `pcapng_file` to keep the frames. Nothing is sent.

### Changed

- **Breaking:** `net::Transport` has the new variants `Icmp4` and `Icmp6`, and `net::Layer` the new variants `Icmp4`
  and `Icmp6`, so an exhaustive `match` on either no longer compiles. The next release is 0.4.0.
- An ICMP message is now decoded: `net::Layered::transport` holds it, `payload` (there, in `decode::Layers` and in
  `flow::Packet`) is what follows the ICMP header (echo data, quoted datagram without its extensions, or the rest of a
  type that is not decoded) instead of the whole message, and a message shorter than its header is a `net_error`.
- `decode::layers` and `net::decode_verifying` verify the ICMP checksum, so a packet with a wrong one now has
  `BAD_CHECKSUM`.
- `flow::Protocol` keeps `Ip(1)` and `Ip(58)` for ICMP, now shown as `ICMP` and `ICMPv6` instead of `IP-1` and `IP-58`,
  and gives that number also to ICMP behind authentication headers (before, `Ip(51)`).
- `net::Layered::ports`, and so `flow::PortFilter`, gives nothing for ICMP, as before: the ports of a quoted datagram
  are not those of the packet.
- `pcapkit list` prints the type and code of an ICMP message, and the identifier and sequence number of an echo.

### Fixed

- A TCP segment with only the AE bit of Accurate ECN (RFC 9768) set among the four bits before the control bits no
  longer gets `net::Flags::RESERVED_BITS`. `net::tcp::Segment::reserved` still holds all four.
- A TCP SACK-permitted option that does not have length 2, or a SACK option whose data is not a multiple of eight
  octets, now gets `net::Flags::OPTION_BAD_SIZE`.
- An IPv4 Internet Timestamp option shorter than four octets, too short for its pointer and overflow/flag octets
  (RFC 791 3.1), now sets `OPTION_BAD_SIZE`, as a route option without its pointer does.

## 0.3.1 (2026-12-27)

### Changed

- Converting pcapng to pcap (`flow::convert`) no longer keeps an entry for every interface of every section: the
  memory of its first pass, apart from the output, is now bounded by `limits::MAX_INTERFACES` instead of growing with
  the file (before, it was linear, up to about twice the input). The result is unchanged.
- `pcapkit convert` without `--force` writes a new output under a temporary name and hard links it into place, so that
  a killed process leaves no partial output. On a file system without hard links it is written directly, as before. A
  killed process can leave a `.pcapkit-*.tmp` file.
- `pcapkit convert` syncs a regular output file before putting it in place, and fails when that fails.
- `pcapkit convert --force` onto an existing file, on Windows, fails while another program holds the input open with the
  right to delete or rename it, because it cannot then tell whether the output is the input.

### Fixed

- `net::Layered::ports` (and so the flow view and `PortFilter`) no longer gives ports for a UDP or TCP header that is
  short in a whole frame whose IPv4 Total Length is zero; with the length stated it gave none. A capture that cut such a
  header still gives them. `net::decode` alone cannot know of the cut, and gives none.
- `pcapkit convert --force` no longer replaces its own input when the two are named differently: through a share such
  as `\\localhost\C$` on Windows, or through a bind mount on Unix. Two hard links are still two files.
- `pcapkit convert --force` to `/dev/stdout` or `/dev/stderr` writes into the stream: a redirection target is no longer
  replaced, losing what it held, and the summary no longer follows the capture in the same stream.
- `pcapkit convert` can write to a Windows named pipe, which failed with "All pipe instances are busy".

## 0.3.0 (2026-12-25)

### Added

- `pcapng::Block::UntimedPacket` and `pcapng::UntimedPacket`: what a lenient reader yields for an Enhanced or obsolete
  Packet Block whose time after `if_tsoffset` is before 1970 or past `Timestamp`
  (draft-ietf-opsawg-pcapng-06, 4.2, 4.3).
- `net::Layered::ports`, the UDP or TCP ports, also of a header the capture cut.

### Changed

- `Resolution::ticks` (and so `pcapng::Writer::ticks`), with units of a nanosecond or longer, gives a time that some
  count reads as that count, instead of always cutting to the unit before it. With `if_tsresol` 2^-10 to 2^-29 the result
  is one higher than before where that count's instant is not a
  whole number of nanoseconds; otherwise the result is unchanged.
- The layered decoder (`net::decode`, `decode::layers`) and the flow view decode UDP and TCP behind IPv4 and IPv6
  authentication headers (RFC 4302), over at most `limits::MAX_EXT_HEADERS` of them; such a packet is now
  `flow::Protocol::Udp` or `Tcp`, not `Ip(51)`. An authentication header of an impossible length is flagged
  `BAD_LENGTH`. `ip4::parse` and `ip6::parse` are unchanged.
- An unfragmented IPv4 packet with a Total Length of zero, as captured ahead of TCP segmentation offload, now has a
  network and a transport layer in the layered decoder and the flow view, read to the end of the frame and flagged
  `BAD_LENGTH` (and `TRUNCATED` when the capture cut it), where it had `net::Error::BadLength` and no addresses.
  `ip4::parse` still refuses it.

### Fixed

- A lenient `pcapng::Reader`, `Feeder` or `flow::packets_lenient` no longer ends at a packet whose time is before 1970
  or past `Timestamp`: the packet is read without a time (`flow::Anomalies::bad_timestamp` in the flow view) and reading
  goes on. A strict reader and `flow::convert` still stop with `ErrorKind::TimestampRange`.
- A timestamp of a power-of-two resolution from 2^-10 to 2^-29, read and written again with `Writer::ticks`, no longer
  comes out one unit low. Units finer than a nanosecond (2^-30, 10^-10 and finer) can still come back lower, because a
  `Timestamp` holds nanoseconds; the time read from them is the same.
- A UDP or TCP header that the capture cut after its first four octets no longer loses its ports: the flow view's
  endpoints hold them, so `PortFilter` matches the packet. `Packet::tcp` and `Packet::udp` are still `None` and the
  packet is still flagged truncated.
- The `tcp_follow` example and the helper in `docs/capturing.md` no longer call a stream complete when the capture cut
  into the TCP header of a segment of it.
- The `tcp_follow` example no longer prints `complete` when octets are missing: a segment that arrived ahead of a
  hole and was skipped, with the hole filled later, is now reported as a gap, and a payload the snapshot length cut off
  entirely marks the stream as cut. The helper in `docs/capturing.md` reports the second case too.
- `tcp_follow --out` refuses a file that exists instead of overwriting it, which could destroy the input capture.
- `pcapkit convert --force` no longer fails when the name of the file it replaces is too long to take a suffix: the
  temporary file written beside it is now named `.pcapkit-<process id>.<attempt>.tmp`.

### Documented

- `pcapng::OptionAnomalies`: a lenient reader still fails on an `if_tsresol` or `if_tsoffset` of the wrong length or
  given twice, because the timestamps of the interface cannot be read without them.
- `docs/interop.md`: a comparison with `tshark`, `capinfos` and `editcap` over generated captures, and the verdict
  on each disagreement. It found no defect; no code changed.

## 0.2.0 (2026-12-19)

### Added

- Examples `dhcp_extract`, `tcp_follow` and `convert` under `crates/pcapkit/examples/`, run by `tests/examples.rs`
  over generated captures; `cargo build --examples` is added to the gates and to CI.
- `tests/scaling.rs`: checks that flow iteration, `decode::layers`, `OverlapTracker` (many datagrams, many fragments
  per datagram) and conversion stay linear, from the state and output sizes for N and 8N seeded packets, and, as
  ignored tests (`cargo test --release --test scaling -- --ignored`), from wall time.
- Conversion carries the frame check sequence length both ways: a pcap header's FCS len becomes `if_fcslen` (in bits),
  and a pcapng `if_fcslen` or the FCS bits of `epb_flags` becomes the pcap header's FCS len and P bit when one length
  holds for every packet. `Losses::fcs_length` is now set only when it cannot be carried: lengths that differ between
  packets or interfaces, an odd number of octets, more than 15 words, or an unreadable `if_fcslen`.
  `pcap::Header::with_fcs_len_words`.
- `Hash` for `flow::Format`, `flow::Direction`, `net::IpVersion`, `net::Layer`, `net::csum::Verdict` and `pcapng::Endian`;
  `Default` and `Hash` for `net::tcp::Control`; `PartialEq` and `Eq` for `pcapng::PacketRecord`.

- `pcapng::OptionAnomalies` and `option_anomalies()` on `SectionHeader`, `InterfaceDescription`, `EnhancedPacket` and
  `ObsoletePacket`: options of a length their table does not allow, options given twice that may appear once, and a
  repeated `opt_endofopt`, each counted with the first offending code (draft-ietf-opsawg-pcapng-06, 3.5 and the option
  tables of 4.1, 4.2, 4.3 and Appendix A). A lenient reader never fails on them.

### Changed

- `net::overlap::Scope::vlans` is now `[ScopeTag; MAX_VLAN_DEPTH]`, the whole ordered tag stack (tag protocol
  identifier and VLAN id of each tag), not VLAN ids alone. A service tag and a customer tag with the same id, or the
  same tags in another order or depth, are different scopes, so identical fragments on them are no longer flagged
  `DUPLICATE_FRAGMENT` or `OVERLAPPING_FRAGMENT` against each other. New `net::overlap::ScopeTag`.
- `Anomalies::time_backwards` of the flow view is judged per interface (of a pcapng section): a packet is backwards
  only against the previous packet on its own interface, so interleaved interfaces with unsynchronised clocks are not
  flagged.
- The flow view reports `BAD_LENGTH` rather than `TRUNCATED` for an IPv4 Total Length or IPv6 Payload Length beyond
  the data of a frame whose captured length equals its original length, as `decode::layers` does.
- A strict `pcapng::Reader` or `Feeder` (the default) now stops with `ErrorKind::BadOption` at the first such anomaly
  in a section header, interface description or packet block, in file order; a repeated `opt_endofopt` is
  `BadOption { code: 0, length: 0 }`. Before, only `if_tsresol` and `if_tsoffset` were checked and files with, for
  example, a two-octet `if_fcslen` were read. `Reader::lenient` and `Feeder::strictness(false)` read them as before.
- `pcapkit convert` reports interfaces without packets that were not carried over on standard output, as
  `not carried over: N interfaces without packets`, like every other loss; it was a warning on standard error.

- `pcapng::Writer` refuses an `epb_hash` or `epb_verdict` option shorter than its algorithm or verdict type needs
  (draft-ietf-opsawg-pcapng-06, 4.3, 3.5) and an `epb_flags` word with the reserved bits 12 to 15 set (4.3.1).
- A zero UDP checksum is judged from the header alone. Over IPv4 it means none was generated and is no longer reported
  as `CHECKSUM_UNVERIFIABLE` for a fragmented, cut or over-long datagram; over IPv6 it is always `BAD_CHECKSUM`
  (RFC 8200 8.1), including when a routing header or Home Address option made the checksum unverifiable before.
- `TRUNCATED` is no longer set on a first fragment because its UDP Length exceeds the fragment; it means the capture
  was cut.
- `decode::layers` reports `BAD_LENGTH` rather than `TRUNCATED` when an IPv4 Total Length or IPv6 Payload Length
  exceeds the data of a frame that was captured whole. The flow view makes the same distinction.

- `pcapkit info` and `pcapkit list` name the file in a read failure, and `info` prints an `incomplete:` line on
  standard output when the file stopped reading before its end, so a saved report no longer looks whole.

### Documented

- `ROADMAP.md`: the TCP concatenation helper of `docs/capturing.md` is 34 lines of code, not the 20 the `hv.extract.tcp`
  row said; the rows `link.vlan`, `link.unsupported`, `flow.iter`, `hv.extract.udp` and `hv.extract.tcp` now cite the audit
  tests in `crates/pcapkit/tests/flow_audit.rs`, and say that 9100 is not a tag (the IANA "Ethertypes" registry has no
  record for it) and that a later fragment has no ports and never matches a port filter.

### Fixed

- `pcapkit` reserves the size of the input file before reading it, so a file near the 1 GiB cap no longer needs
  about half as much memory again while it grows the buffer.
- Converting a pcapng file no longer keeps one list entry per packet to count `epb_flags` frame check sequence
  lengths; the output is unchanged.
- `pcapkit list --udp-port` and `--tcp-port` given a value that is not text say "not a port number" rather than
  "needs a port number".
- `pcapkit convert` says "is a directory" when the output is one, on every platform, with and without `--force`.
- `pcapkit convert --force` no longer fails when an earlier run left a `<out>.<pid>.tmp` file behind; it picks
  another temporary name and leaves the leftover alone.
- `pcapkit info` writes what it has printed before it warns of an unsupported section, so the two keep their order
  on a terminal or a shared log.

- `flow::convert` gives a pcapng file with no packets the timestamp resolution of its first interface, as it already
  gave it the link type and snapshot length. A nanosecond pcap with no packets came back from pcapng as a microsecond file.
- `net::tcp::Segment::header_len` and `options`, `net::ip6::ExtHeader::options` and `net::ip4::Packet::fragment_span`
  no longer panic, or overflow, on a value built by hand from the public fields; they answer with a length of zero or no options.
- Audit of the network decoders against the primary texts. A second Destination Options header on one side of a
  routing header sets `EXT_ORDER` (RFC 8200 4.1). A zero IPv6 Payload Length before a hop-by-hop header with no
  well-formed Jumbo Payload option is `Error::BadLength`, not `UnsupportedJumbogram`, and a Jumbo Payload option beside
  a non-zero Payload Length sets `BAD_LENGTH` (RFC 2675 3). An IPv4 Security, Stream Identifier or route option of
  the wrong length sets `OPTION_BAD_SIZE` (RFC 791 3.1, erratum 716).

### Tests

- `tests/roundtrip_props.rs`: a seeded generator of valid pcap (both byte orders and resolutions, snapshot lengths,
  link types, FCS bits) and pcapng (several sections of either byte order, several interfaces including late ones, binary
  and decimal `if_tsresol`, `if_tsoffset`, packet options, Simple Packet and unknown blocks) checks, over 300 and 400
  captures, that the readers and writers agree with the model, that conversion in both directions keeps packet octets,
  original lengths and timestamps, that `Losses` cover what an independent reading shows to be gone, that conversion is
  byte-identical across runs, and that every prefix of every capture reads as a prefix, within the input and under the
  smallest caps the file fits in, or fails.
- Eight tests close gaps found by breaking the reader and writer code on purpose.
- Thirty-three tests close gaps found by breaking the network, transport, overlap, link and flow code on purpose (180 mutations, 39 survived, 37 now fail a test and 2 are equivalent); most are in `tests/net_boundaries.rs`.
- The README example is compiled and run, and checked against the README text (`tests/readme_example.rs`); `tests/public_values.rs`
  covers values built by hand.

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
