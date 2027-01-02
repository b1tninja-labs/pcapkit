//! `ICMPv4` (RFC 792, RFC 1191 4, RFC 4884) and `ICMPv6` (RFC 4443, RFC 4884) through `net::decode`.

mod net_common;

use net_common::{DST4, DST6, SRC4, checksum, ext, frag, ip4, ip4_with, ip6, routing, seal6, udp};
use pcapkit::decode::{Captured, layers};
use pcapkit::flow::{self, PortFilter, Protocol};
use pcapkit::net::{
    self, Error, Flags, IpVersion, Layer, Layered, Quoted, Transport, icmp4, icmp6,
};
use pcapkit::pcap::{ByteOrder, Header, Resolution, Writer, linktype};
use pcapkit::{LinkType, Timestamp};

/// An `ICMPv4` message with its checksum filled in.
fn v4(message_type: u8, code: u8, rest: &[u8]) -> Vec<u8> {
    let mut m = vec![message_type, code, 0, 0];
    m.extend_from_slice(rest);
    let sum = checksum(&m);
    m[2..4].copy_from_slice(&sum.to_be_bytes());
    m
}

/// An `ICMPv6` message, sealed for the addresses of [`ip6`].
fn v6(message_type: u8, code: u8, rest: &[u8]) -> Vec<u8> {
    let mut m = vec![message_type, code, 0, 0];
    m.extend_from_slice(rest);
    seal6(58, m, 2)
}

fn one4(layered: &Layered<'_>) -> (u8, u8, Flags) {
    match layered.transport {
        Some(Transport::Icmp4(m)) => (m.message_type, m.code, m.flags),
        other => panic!("not ICMPv4: {other:?}"),
    }
}

fn body4<'a>(layered: &Layered<'a>) -> icmp4::Body<'a> {
    match layered.transport {
        Some(Transport::Icmp4(m)) => m.body,
        other => panic!("not ICMPv4: {other:?}"),
    }
}

fn body6<'a>(layered: &Layered<'a>) -> icmp6::Body<'a> {
    match layered.transport {
        Some(Transport::Icmp6(m)) => m.body,
        other => panic!("not ICMPv6: {other:?}"),
    }
}

fn verified(packet: &[u8]) -> Layered<'_> {
    net::decode_verifying(packet, None)
}

#[test]
fn echo_of_both_versions() {
    let rest = [0x12, 0x34, 0, 7, b'p', b'i', b'n', b'g', b'!'];
    for kind in [icmp4::ECHO, icmp4::ECHO_REPLY] {
        let packet = ip4(1, &v4(kind, 0, &rest));
        let got = verified(&packet);
        assert_eq!(one4(&got), (kind, 0, Flags::EMPTY));
        assert_eq!(
            body4(&got),
            icmp4::Body::Echo {
                identifier: 0x1234,
                sequence: 7,
                data: b"ping!"
            }
        );
        assert_eq!(got.payload, b"ping!");
        assert_eq!(got.flags, Flags::EMPTY);
        assert_eq!(got.ports(), None);
    }
    for kind in [icmp6::ECHO_REQUEST, icmp6::ECHO_REPLY] {
        let packet = ip6(58, &v6(kind, 0, &rest));
        let got = verified(&packet);
        assert_eq!(
            body6(&got),
            icmp6::Body::Echo {
                identifier: 0x1234,
                sequence: 7,
                data: b"ping!"
            }
        );
        assert_eq!(got.payload, b"ping!");
        assert_eq!(got.flags, Flags::EMPTY);
        assert_eq!(got.ports(), None);
        let Some(Transport::Icmp6(m)) = got.transport else {
            panic!("not ICMPv6");
        };
        assert!(!m.is_error());
        assert_eq!(m.raw, &packet[40..]);
    }
}

#[test]
fn checksums_are_verified_with_and_without_the_pseudo_header() {
    let mut four = ip4(1, &v4(8, 0, &[0, 1, 0, 1, 5]));
    *four.last_mut().unwrap() ^= 1;
    assert_eq!(verified(&four).flags, Flags::BAD_CHECKSUM);
    assert_eq!(net::decode(&four, None).flags, Flags::EMPTY);

    // The same octets with an address changed: only ICMPv6 covers it.
    let mut six = ip6(58, &v6(128, 0, &[0, 1, 0, 1]));
    assert_eq!(verified(&six).flags, Flags::EMPTY);
    six[39] ^= 1;
    assert_eq!(verified(&six).flags, Flags::BAD_CHECKSUM);
    let mut four = ip4(1, &v4(8, 0, &[0, 1, 0, 1]));
    assert_eq!(&four[12..20], [SRC4, DST4].concat());
    four[15] ^= 1;
    four[10..12].fill(0);
    let sum = checksum(&four[..20]);
    four[10..12].copy_from_slice(&sum.to_be_bytes());
    assert_eq!(verified(&four).flags, Flags::EMPTY);

    // A checksum over the ICMPv6 message alone, as ICMPv4 computes it, is bad.
    let unsealed = ip6(58, &v4(128, 0, &[0, 1, 0, 1]));
    assert_eq!(verified(&unsealed).flags, Flags::BAD_CHECKSUM);
    assert_eq!(DST6[15], 2);
}

#[test]
fn a_source_route_does_not_excuse_an_icmpv4_checksum() {
    // Loose source route with one address still to visit (RFC 791 3.1).
    let route = [131, 7, 4, 192, 0, 2, 9, 0];
    let mut message = v4(8, 0, &[0, 1, 0, 1]);
    message[7] ^= 1;
    let packet = ip4_with(1, 0x4000, &route, &message);
    assert_eq!(verified(&packet).flags, Flags::BAD_CHECKSUM);
}

#[test]
fn an_unknown_final_destination_leaves_icmpv6_unverifiable() {
    let mut payload = routing(58, 1);
    payload.extend(v6(128, 0, &[0, 1, 0, 1]));
    let packet = ip6(43, &payload);
    let got = verified(&packet);
    assert!(matches!(got.transport, Some(Transport::Icmp6(_))));
    assert_eq!(got.flags, Flags::CHECKSUM_UNVERIFIABLE);
}

#[test]
fn icmpv6_checksum_length_leaves_out_extension_headers() {
    let mut payload = ext(58, &[]);
    payload.extend(v6(128, 0, &[0, 1, 0, 1]));
    let packet = ip6(60, &payload);
    let got = verified(&packet);
    assert!(matches!(got.transport, Some(Transport::Icmp6(_))));
    assert_eq!(got.flags, Flags::EMPTY);
}

/// The first 28 octets of a UDP datagram of 40 octets, as a router of RFC 792 quotes it.
fn quote4() -> Vec<u8> {
    ip4(17, &udp(&[7; 32]))[..28].to_vec()
}

fn errors4(message_type: u8, code: u8, word: [u8; 4], rest: &[u8]) -> Vec<u8> {
    ip4(1, &v4(message_type, code, &[&word[..], rest].concat()))
}

#[test]
fn destination_unreachable_and_the_next_hop_mtu() {
    let quote = quote4();
    let packet = errors4(3, 4, [0, 0, 0x05, 0xDC], &quote);
    let got = verified(&packet);
    assert_eq!(got.flags, Flags::EMPTY);
    assert_eq!(
        body4(&got),
        icmp4::Body::DestinationUnreachable {
            next_hop_mtu: Some(1500),
            quoted: Quoted {
                datagram: &quote,
                extensions: &[],
                length: 0
            }
        }
    );
    assert_eq!(got.payload, quote);

    // Any other code has no MTU there, and the octets are unused (RFC 792).
    let packet = errors4(3, 3, [0, 0, 0x05, 0xDC], &quote);
    let got = verified(&packet);
    assert_eq!(got.flags, Flags::RESERVED_BITS);
    assert!(matches!(
        body4(&got),
        icmp4::Body::DestinationUnreachable {
            next_hop_mtu: None,
            ..
        }
    ));
    // The fifth octet is unused for every code.
    let packet = errors4(3, 4, [1, 0, 0, 68], &quote);
    assert_eq!(verified(&packet).flags, Flags::RESERVED_BITS);
}

#[test]
fn time_exceeded_and_parameter_problem_of_icmpv4() {
    let quote = quote4();
    let packet = errors4(11, 1, [0; 4], &quote);
    let got = verified(&packet);
    assert_eq!(one4(&got), (11, 1, Flags::EMPTY));
    assert!(matches!(
        body4(&got),
        icmp4::Body::TimeExceeded(q) if q.datagram == quote
    ));
    for word in [[1, 0, 0, 0], [0, 0, 1, 0], [0, 0, 0, 1]] {
        let packet = errors4(11, 0, word, &quote);
        assert_eq!(verified(&packet).flags, Flags::RESERVED_BITS, "{word:?}");
    }

    let packet = errors4(12, 0, [20, 0, 0, 0], &quote);
    let got = verified(&packet);
    assert_eq!(got.flags, Flags::EMPTY);
    assert!(matches!(
        body4(&got),
        icmp4::Body::ParameterProblem { pointer: 20, quoted } if quoted.datagram == quote
    ));
    let packet = errors4(12, 0, [20, 0, 0, 1], &quote);
    assert_eq!(verified(&packet).flags, Flags::RESERVED_BITS);
}

#[test]
fn the_length_attribute_sets_the_extensions_apart() {
    // Words of four octets in ICMPv4 (RFC 4884 4).
    let rest = [&[0x45; 128][..], b"extension!!!"].concat();
    for (message_type, word) in [(3, [0, 32, 0, 0]), (11, [0, 32, 0, 0]), (12, [0, 32, 0, 0])] {
        let packet = errors4(message_type, 0, word, &rest);
        let got = verified(&packet);
        assert_eq!(got.flags, Flags::EMPTY);
        assert_eq!(got.payload, &rest[..128]);
        let (icmp4::Body::TimeExceeded(quoted)
        | icmp4::Body::DestinationUnreachable { quoted, .. }
        | icmp4::Body::ParameterProblem { quoted, .. }) = body4(&got)
        else {
            panic!("not an error message");
        };
        assert_eq!(quoted.extensions, b"extension!!!");
        assert_eq!(quoted.length, 32);
    }
    // Words of eight octets in ICMPv6.
    for message_type in [1, 3] {
        let packet = ip6(
            58,
            &v6(message_type, 0, &[&[16, 0, 0, 0][..], &rest].concat()),
        );
        let got = verified(&packet);
        assert_eq!(got.flags, Flags::EMPTY);
        assert_eq!(got.payload, &rest[..128]);
        let (icmp6::Body::TimeExceeded(quoted) | icmp6::Body::DestinationUnreachable(quoted)) =
            body6(&got)
        else {
            panic!("not an error message");
        };
        assert_eq!(quoted.extensions, b"extension!!!");
    }
}

#[test]
fn a_length_attribute_beyond_the_message_is_flagged_unless_the_message_is_cut() {
    let packet = errors4(11, 0, [0, 255, 0, 0], &quote4());
    let got = verified(&packet);
    assert_eq!(got.flags, Flags::ORIGINAL_LENGTH_OVERRUN);
    assert_eq!(got.payload, quote4());
    assert_eq!(one4(&got).2, Flags::ORIGINAL_LENGTH_OVERRUN);

    let packet = ip6(58, &v6(3, 0, &[&[255, 0, 0, 0][..], &[9; 16]].concat()));
    assert_eq!(verified(&packet).flags, Flags::ORIGINAL_LENGTH_OVERRUN);

    // Cut short, the length may well be right.
    let whole = errors4(11, 0, [0, 7, 0, 0], &quote4());
    assert_eq!(verified(&whole).flags, Flags::EMPTY);
    let got = verified(&whole[..whole.len() - 4]);
    assert_eq!(got.flags, Flags::TRUNCATED | Flags::CHECKSUM_UNVERIFIABLE);
    assert_eq!(one4(&got).2, Flags::EMPTY);
}

#[test]
fn packet_too_big_and_parameter_problem_of_icmpv6() {
    let invoking = ip6(17, &udp(b"big"));
    let packet = ip6(
        58,
        &v6(2, 0, &[&1280u32.to_be_bytes()[..], &invoking].concat()),
    );
    let got = verified(&packet);
    assert_eq!(got.flags, Flags::EMPTY);
    assert!(matches!(
        body6(&got),
        icmp6::Body::PacketTooBig { mtu: 1280, quoted } if quoted.datagram == invoking
    ));
    assert_eq!(got.payload, invoking);

    let pointer = 0x0001_0028u32;
    let packet = ip6(
        58,
        &v6(4, 1, &[&pointer.to_be_bytes()[..], &invoking].concat()),
    );
    let got = verified(&packet);
    assert_eq!(got.flags, Flags::EMPTY);
    assert!(matches!(
        body6(&got),
        icmp6::Body::ParameterProblem { pointer: p, quoted } if p == pointer && quoted.datagram == invoking
    ));
    let Some(Transport::Icmp6(m)) = got.transport else {
        panic!("not ICMPv6");
    };
    assert!(m.is_error());

    for message_type in [1, 3] {
        let packet = ip6(58, &v6(message_type, 0, &[0, 0, 0, 1]));
        assert_eq!(verified(&packet).flags, Flags::RESERVED_BITS);
    }
}

#[test]
fn the_quoted_datagram_reads_as_a_packet_cut_short() {
    let packet = errors4(3, 3, [0; 4], &quote4());
    let got = verified(&packet);
    let inner = net::decode(got.payload, Some(IpVersion::V4));
    assert!(inner.flags.contains(Flags::TRUNCATED));
    assert_eq!(inner.ports(), Some((68, 67)));
    // The message itself has none, whatever it quotes.
    assert_eq!(got.ports(), None);
}

#[test]
fn other_types_are_left_raw() {
    // Redirect, source quench, timestamp and an unassigned type.
    for message_type in [5, 4, 13, 200] {
        let packet = ip4(1, &v4(message_type, 1, &[1, 2, 3, 4, 5]));
        let got = verified(&packet);
        assert_eq!(got.flags, Flags::EMPTY);
        assert_eq!(body4(&got), icmp4::Body::Other(&[1, 2, 3, 4, 5]));
    }
    // Neighbor Solicitation: its options are not decoded.
    let packet = ip6(58, &v6(135, 0, &[0; 20]));
    assert_eq!(body6(&verified(&packet)), icmp6::Body::Other(&[0; 20]));
    // The header alone is enough for a type that is not decoded.
    assert!(icmp4::parse(&[10, 0, 0, 0]).is_ok());
    assert!(icmp6::parse(&[133, 0, 0, 0]).is_ok());
}

#[test]
fn a_message_shorter_than_its_header_is_an_error() {
    for (bytes, need) in [(&[8, 0, 0][..], 4), (&[8, 0, 0, 0, 0, 1, 0], 8)] {
        assert_eq!(
            icmp4::parse(bytes),
            Err(Error::Truncated {
                layer: Layer::Icmp4,
                need,
                have: bytes.len()
            })
        );
    }
    for message_type in [0, 3, 8, 11, 12] {
        assert!(icmp4::parse(&[message_type, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(icmp4::parse(&[message_type, 0, 0, 0, 0, 0, 0, 0]).is_ok());
    }
    for message_type in [1, 2, 3, 4, 128, 129] {
        assert!(icmp6::parse(&[message_type, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(icmp6::parse(&[message_type, 0, 0, 0, 0, 0, 0, 0]).is_ok());
    }
    assert!(matches!(
        icmp6::parse(&[1, 0]),
        Err(Error::Truncated {
            layer: Layer::Icmp6,
            need: 4,
            have: 2
        })
    ));
    let packet = ip4(1, &[8, 0]);
    let got = net::decode(&packet, None);
    assert_eq!(got.transport, None);
    assert!(matches!(got.error, Some(Error::Truncated { .. })));
    assert_eq!(got.payload, [8, 0]);
}

#[test]
fn icmp_is_decoded_only_over_its_own_ip_version() {
    for packet in [ip4(58, &v6(128, 0, &[0; 4])), ip6(1, &v4(8, 0, &[0; 4]))] {
        let got = verified(&packet);
        assert_eq!(got.transport, None);
        assert_eq!(got.error, None);
        assert_eq!(got.payload.len(), 8);
    }
}

#[test]
fn only_a_first_fragment_is_decoded_and_its_checksum_is_unverifiable() {
    let message = v4(8, 0, &[0; 12]);
    let got_first = ip4_with(1, 0x2000, &[], &message);
    let got = verified(&got_first);
    assert!(matches!(got.transport, Some(Transport::Icmp4(_))));
    assert!(
        got.flags
            .contains(Flags::INCOMPLETE | Flags::CHECKSUM_UNVERIFIABLE)
    );
    assert!(!got.flags.contains(Flags::BAD_CHECKSUM));
    let later = ip4_with(1, 2, &[], &message);
    assert_eq!(verified(&later).transport, None);

    let mut payload = frag(58, 0, true);
    payload.extend(v6(1, 0, &[&[200, 0, 0, 0][..], &[0; 8]].concat()));
    let packet = ip6(44, &payload);
    let got = verified(&packet);
    assert!(matches!(got.transport, Some(Transport::Icmp6(_))));
    // The length attribute reaches into later fragments.
    assert!(!got.flags.contains(Flags::ORIGINAL_LENGTH_OVERRUN));
    assert!(got.flags.contains(Flags::CHECKSUM_UNVERIFIABLE));
}

/// A pcap file of Ethernet frames, one for each IP packet.
fn capture(packets: &[Vec<u8>]) -> Vec<u8> {
    let header = Header::new(
        ByteOrder::Little,
        Resolution::Micros,
        65_535,
        linktype::ETHERNET,
    )
    .unwrap();
    let mut writer = Writer::new(Vec::new(), header).unwrap();
    for packet in packets {
        let kind: [u8; 2] = if packet[0] >> 4 == 4 {
            [8, 0]
        } else {
            [0x86, 0xDD]
        };
        let data = [&[2; 12][..], &kind, packet].concat();
        let len = u32::try_from(data.len()).unwrap();
        writer
            .write_record(Timestamp::new(1, 0).unwrap(), len, &data)
            .unwrap();
    }
    writer.into_inner()
}

#[test]
fn the_flow_view_names_icmp_and_no_port_filter_takes_it() {
    // An authentication header of 12 octets (RFC 4302 2) ahead of the message.
    let ah = [
        &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1][..],
        &v4(8, 0, &[0; 4]),
    ]
    .concat();
    let file = capture(&[
        errors4(3, 3, [0; 4], &quote4()),
        ip6(58, &v6(128, 0, &[0, 1, 0, 2, b'x'])),
        ip4(51, &ah),
        ip4(2, &[0; 8]),
    ]);
    let packets: Vec<_> = flow::packets(&file).unwrap().map(Result::unwrap).collect();
    let names: Vec<_> = packets.iter().map(|p| p.protocol.to_string()).collect();
    assert_eq!(names, ["ICMP", "ICMPv6", "ICMP", "IP-2"]);
    assert_eq!(packets[0].protocol, Protocol::Ip(1));
    assert_eq!(packets[1].protocol, Protocol::Ip(58));

    assert_eq!(packets[0].icmp4().unwrap().message_type, 3);
    assert_eq!(packets[0].icmp6(), None);
    assert_eq!(packets[0].udp(), None);
    assert_eq!(packets[1].icmp6().unwrap().message_type, 128);
    assert_eq!(packets[1].icmp4(), None);
    assert_eq!(packets[1].tcp(), None);
    assert_eq!(packets[1].payload, b"x");
    assert_eq!(packets[2].icmp4().unwrap().message_type, 8);

    // The quoted datagram is from port 68 to port 67, and is not what was captured.
    let mut filter = PortFilter::default();
    filter.udp.extend([67, 68]);
    filter.tcp.extend([67, 68]);
    for packet in &packets {
        assert!(!filter.matches(packet), "{}", packet.index);
        assert_eq!(packet.source.unwrap().port, None);
    }

    // The layered view verifies the checksum; the flow view does not.
    let view = layers(Captured::new(LinkType(1), packets[1].data));
    assert!(view.anomalies.is_empty(), "{:?}", view.anomalies);
    assert!(matches!(view.transport(), Some(Transport::Icmp6(_))));
}
