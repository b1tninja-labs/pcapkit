//! `pcapkit::build`: what is built decodes to the same fields with checksums that verify, and each override gives the
//! anomaly it is for.

use pcapkit::build::{
    Auth, Builder, DestinationOptions, Error, Ethernet, FragmentHeader, HopByHop, Icmp4, Icmp6,
    Ipv4, Ipv6, Layer, Routing, Tcp, Tlv, Udp, Vlan, pcap_file, pcapng_file,
};
use pcapkit::decode::{Captured, Layers, layers};
use pcapkit::flow;
use pcapkit::link::{self, MacAddr, TagKind};
use pcapkit::net::tcp::{Control, TcpOption};
use pcapkit::net::{self, Flags, Network, Transport};
use pcapkit::pcap::linktype;
use pcapkit::{LinkType, Timestamp};

const SRC_MAC: MacAddr = MacAddr([2, 0, 0, 0, 0, 1]);
const DST_MAC: MacAddr = MacAddr([2, 0, 0, 0, 0, 2]);

const A4: [u8; 4] = [10, 0, 0, 1];
const B4: [u8; 4] = [10, 0, 0, 2];

fn a6(last: u8) -> [u8; 16] {
    let mut address = [0; 16];
    address[0] = 0x20;
    address[1] = 0x01;
    address[15] = last;
    address
}

fn eth() -> Builder {
    Builder::new().push(Ethernet::new(SRC_MAC, DST_MAC))
}

fn udp4(udp: Udp) -> Builder {
    eth().push(Ipv4::new(A4, B4)).push(udp).payload(b"hello")
}

fn decode(frame: &[u8]) -> Layers<'_> {
    layers(Captured::new(LinkType(1), frame))
}

/// The flags of a built frame, after checking that nothing else went wrong.
fn flags(builder: &Builder) -> Flags {
    let frame = builder.build().unwrap();
    let view = decode(&frame);
    assert_eq!(view.anomalies.link_error, None);
    assert_eq!(view.anomalies.net_error, None);
    view.anomalies.flags
}

#[test]
fn a_udp_frame_is_these_octets() {
    let frame = eth()
        .push(Ipv4::new(A4, B4))
        .push(Udp::new(68, 67))
        .payload(b"hi!")
        .build()
        .unwrap();
    // Worked out by hand, the checksums with a separate ones' complement sum.
    let expected: &[u8] = &[
        2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00, // Ethernet
        0x45, 0, 0, 31, 0, 0, 0, 0, 64, 17, 0x66, 0xcc, 10, 0, 0, 1, 10, 0, 0, 2, // IPv4
        0, 68, 0, 67, 0, 11, 0x61, 0xe5, // UDP
        b'h', b'i', b'!',
    ];
    assert_eq!(frame, expected);
}

#[test]
fn stacked_tags_ipv4_options_and_udp_round_trip() {
    let mut inner = Vlan::new(42);
    inner.priority = 5;
    inner.drop_eligible = true;
    let ip = Ipv4 {
        tos: 0x2e,
        identification: 0xbeef,
        dont_fragment: true,
        ttl: 3,
        ..Ipv4::new(A4, B4)
    }
    .option(7, &[4, 0, 0, 0, 0]);
    let frame = eth()
        .push(Vlan::service(7))
        .push(inner)
        .push(ip)
        .push(Udp::new(1000, 2000))
        .payload(b"odd")
        .build()
        .unwrap();
    let view = decode(&frame);
    assert!(view.anomalies.is_empty(), "{:?}", view.anomalies);
    let tags = view.vlans();
    assert_eq!(
        (tags[0].kind, tags[0].vid, tags[0].priority),
        (TagKind::Service, 7, 0)
    );
    assert_eq!(
        (tags[1].kind, tags[1].vid, tags[1].priority),
        (TagKind::Customer, 42, 5)
    );
    assert!(tags[1].drop_eligible);
    let Some(Network::V4(packet)) = view.network() else {
        panic!("no IPv4");
    };
    let h = packet.header;
    assert_eq!((h.src, h.dst, h.tos, h.ttl), (A4, B4, 0x2e, 3));
    assert_eq!((h.identification, h.dont_fragment), (0xbeef, true));
    assert_eq!(h.protocol, 17);
    assert_eq!(h.raw.len(), 28);
    let option = h.options().next().unwrap();
    assert_eq!((option.kind, option.data), (7, &[4, 0, 0, 0, 0][..]));
    let Some(Transport::Udp(udp)) = view.transport() else {
        panic!("no UDP");
    };
    assert_eq!((udp.src_port, udp.dst_port, udp.length), (1000, 2000, 11));
    assert_ne!(udp.checksum, 0);
    assert_eq!(view.payload, b"odd");
}

#[test]
fn tcp_with_options_round_trips_over_both_versions() {
    let tcp = Tcp {
        sequence: 0x0102_0304,
        acknowledgment: 0x0506_0708,
        control: Control(Control::SYN | Control::ACK),
        window: 4096,
        urgent: 9,
        ..Tcp::new(40_000, 443)
    }
    .mss(1460)
    .window_scale(7)
    .timestamps(11, 22);
    let v4 = eth()
        .push(Ipv4::new(A4, B4))
        .push(tcp.clone())
        .payload(b"x");
    let v6 = eth().push(Ipv6::new(a6(1), a6(2))).push(tcp).payload(b"x");
    for builder in [v4, v6] {
        let frame = builder.build().unwrap();
        let view = decode(&frame);
        assert!(view.anomalies.is_empty(), "{:?}", view.anomalies);
        let Some(Transport::Tcp(segment)) = view.transport() else {
            panic!("no TCP");
        };
        assert_eq!((segment.src_port, segment.dst_port), (40_000, 443));
        assert_eq!(segment.sequence, 0x0102_0304);
        assert_eq!(segment.acknowledgment, 0x0506_0708);
        assert_eq!(segment.control.0, Control::SYN | Control::ACK);
        assert_eq!((segment.window, segment.urgent), (4096, 9));
        assert_eq!(
            segment.options().collect::<Vec<_>>(),
            [
                TcpOption::MaximumSegmentSize(1460),
                TcpOption::WindowScale(7),
                TcpOption::Timestamps {
                    value: 11,
                    echo_reply: 22
                }
            ]
        );
        assert_eq!(view.payload, b"x");
    }
}

#[test]
fn ipv6_extension_headers_round_trip() {
    let ip = Ipv6 {
        traffic_class: 0xa5,
        flow_label: 0x12345,
        hop_limit: 9,
        ..Ipv6::new(a6(1), a6(2))
    };
    let frame = eth()
        .push(ip)
        .push(HopByHop::new().option(5, [0, 0]))
        .push(FragmentHeader::new(77, 0, false))
        .push(DestinationOptions::new().option(0x1e, [1, 2, 3, 4, 5, 6, 7]))
        .push(Udp::new(1, 2))
        .payload(b"six")
        .build()
        .unwrap();
    let view = decode(&frame);
    assert!(view.anomalies.is_empty(), "{:?}", view.anomalies);
    let Some(Network::V6(packet)) = view.network() else {
        panic!("no IPv6");
    };
    let h = packet.header;
    assert_eq!(
        (h.traffic_class, h.flow_label, h.hop_limit),
        (0xa5, 0x12345, 9)
    );
    assert_eq!((h.src, h.dst, h.next_header), (a6(1), a6(2), 0));
    let headers: Vec<_> = packet.extension_headers().collect();
    let kinds: Vec<u8> = headers.iter().map(|h| h.kind).collect();
    assert_eq!(kinds, [0, 44, 60]);
    // Two octets, a four octet option and PadN to eight; then a nine octet option to sixteen.
    assert_eq!(headers[0].data, [44, 0, 5, 2, 0, 0, 1, 0]);
    assert_eq!(headers[2].data.len(), 16);
    let option = headers[2].options().find(|o| o.kind == 0x1e).unwrap();
    assert_eq!(option.data, [1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(packet.fragment.map(|f| f.id), Some(77));
    assert_eq!(packet.upper_protocol, 17);
    assert_eq!(view.payload, b"six");
}

#[test]
fn padding_of_one_octet_is_pad1() {
    let frame = Builder::new()
        .push(Ipv6::new(a6(1), a6(2)))
        .push(DestinationOptions::new().option(0x1e, [9, 9, 9]))
        .build()
        .unwrap();
    // Next header 59: nothing follows.
    assert_eq!(frame[6], 60);
    assert_eq!(frame[40..], [59, 0, 0x1e, 3, 9, 9, 9, 0]);
}

/// The checksum of a packet with a routing header is over the final destination, which the decoder finds again.
#[test]
fn checksums_use_the_final_destination_and_the_home_address() {
    // Type 0: the last address of the list (RFC 8200 8.1).
    let mut data = vec![0; 4];
    data.extend(a6(9));
    let routed = eth()
        .push(Ipv6::new(a6(1), a6(2)))
        .push(Routing::new(0, 1, data))
        .push(Udp::new(1, 2))
        .payload(b"routed");
    assert_eq!(flags(&routed), Flags::EMPTY);
    // Type 4: Segment List[0].
    let mut data = vec![0, 0, 0, 0];
    data.extend(a6(9));
    let segment_routed = eth()
        .push(Ipv6::new(a6(1), a6(2)))
        .push(Routing::new(4, 1, data))
        .push(Tcp::new(1, 2));
    assert_eq!(flags(&segment_routed), Flags::EMPTY);
    let home = eth()
        .push(Ipv6::new(a6(1), a6(2)))
        .push(DestinationOptions::new().option(0xc9, a6(8)))
        .push(Udp::new(1, 2));
    assert_eq!(flags(&home), Flags::EMPTY);
}

#[test]
fn authentication_headers_are_stepped_over_in_both_versions() {
    let auth = Auth::new(1, 2, [0xaa; 12]);
    let v4 = eth().push(Ipv4::new(A4, B4)).push(auth.clone());
    let v6 = eth().push(Ipv6::new(a6(1), a6(2))).push(auth);
    for builder in [v4, v6] {
        let frame = builder.push(Udp::new(5, 6)).payload(b"ah").build().unwrap();
        let view = decode(&frame);
        assert!(view.anomalies.is_empty(), "{:?}", view.anomalies);
        assert!(matches!(view.transport(), Some(Transport::Udp(u)) if u.dst_port == 6));
        assert_eq!(view.payload, b"ah");
    }
}

/// Each IP layer gives its addresses to the transport headers inside it, the nearest one first.
#[test]
fn the_nearest_ip_layer_gives_the_pseudo_header() {
    let outer = Ipv4::new([192, 0, 2, 1], [192, 0, 2, 2]);
    let frame = Builder::new()
        .push(outer)
        .push(Ipv4::new(A4, B4))
        .push(Udp::new(1, 2))
        .build()
        .unwrap();
    assert_eq!(frame[9], 4);
    let inner = net::decode_verifying(&frame[20..], None);
    assert_eq!(inner.flags, Flags::EMPTY);
    assert!(inner.transport.is_some());
}

#[test]
fn a_computed_udp_checksum_of_zero_is_sent_as_all_ones() {
    let build = |payload: [u8; 2]| {
        Builder::new()
            .push(Ipv4::new(A4, B4))
            .push(Udp::new(1, 2))
            .payload(payload)
            .build()
            .unwrap()
    };
    let checksum = |frame: &[u8]| [frame[26], frame[27]];
    // Adding the checksum of the zero payload to the payload makes the sum all ones, its complement zero.
    let first = checksum(&build([0, 0]));
    let frame = build(first);
    assert_eq!(checksum(&frame), [0xff, 0xff]);
    assert_eq!(net::decode_verifying(&frame, None).flags, Flags::EMPTY);
}

#[test]
fn wrong_checksums_are_flagged() {
    let mut udp = Udp::new(1, 2);
    udp.checksum = Some(0x1234);
    assert_eq!(flags(&udp4(udp.clone())), Flags::BAD_CHECKSUM);

    let mut tcp = Tcp::new(1, 2);
    tcp.checksum = Some(0x1234);
    let builder = eth().push(Ipv4::new(A4, B4)).push(tcp);
    assert_eq!(flags(&builder), Flags::BAD_CHECKSUM);

    let mut ip = Ipv4::new(A4, B4);
    ip.checksum = Some(0x1234);
    let builder = eth().push(ip).push(Udp::new(1, 2));
    assert_eq!(flags(&builder), Flags::BAD_CHECKSUM);
    assert_eq!(builder.build().unwrap()[24..26], [0x12, 0x34]);

    // No checksum is allowed over IPv4 and not over IPv6.
    udp.checksum = Some(0);
    assert_eq!(flags(&udp4(udp.clone())), Flags::EMPTY);
    let builder = eth().push(Ipv6::new(a6(1), a6(2))).push(udp);
    assert_eq!(flags(&builder), Flags::BAD_CHECKSUM);
}

#[test]
fn wrong_lengths_are_flagged() {
    let unverifiable = Flags::BAD_LENGTH | Flags::CHECKSUM_UNVERIFIABLE;
    let mut ip = Ipv4::new(A4, B4);
    ip.total_length = Some(200);
    let builder = eth().push(ip).push(Udp::new(1, 2));
    assert_eq!(flags(&builder), unverifiable);

    let mut v6 = Ipv6::new(a6(1), a6(2));
    v6.payload_length = Some(200);
    let builder = eth().push(v6).push(Udp::new(1, 2));
    assert_eq!(flags(&builder), unverifiable);

    let mut udp = Udp::new(1, 2);
    udp.length = Some(100);
    assert_eq!(flags(&udp4(udp)), unverifiable);

    // A UDP Length short of the data leaves a surplus area, and the checksum covers what the length states.
    let mut udp = Udp::new(1, 2);
    udp.length = Some(10);
    let builder = udp4(udp);
    assert_eq!(flags(&builder), Flags::EMPTY);
    let frame = builder.build().unwrap();
    let Some(Transport::Udp(found)) = decode(&frame).transport() else {
        panic!("no UDP");
    };
    assert_eq!((found.payload, found.trailer), (&b"he"[..], &b"llo"[..]));
}

#[test]
fn a_total_length_or_udp_length_below_the_header_stops_the_decoder() {
    let mut ip = Ipv4::new(A4, B4);
    ip.total_length = Some(12);
    let frame = with(eth().push(ip), Udp::new(1, 2));
    assert!(matches!(
        decode(&frame).anomalies.net_error,
        Some(net::Error::BadLength { value: 12, .. })
    ));
    // The checksum is over the header as written, so the length is the only thing wrong.
    assert!(pcapkit::net::csum::verify(&frame[14..34]));

    let mut udp = Udp::new(1, 2);
    udp.length = Some(3);
    let frame = udp4(udp).build().unwrap();
    assert!(matches!(
        decode(&frame).anomalies.net_error,
        Some(net::Error::BadLength { value: 3, .. })
    ));
}

/// The frame with `layer` inside those of `builder`.
fn with(builder: Builder, layer: impl Into<Layer>) -> Vec<u8> {
    builder.push(layer).build().unwrap()
}

#[test]
fn wrong_header_lengths_stop_the_decoder() {
    let mut ip = Ipv4::new(A4, B4);
    ip.ihl = Some(4);
    let frame = with(eth().push(ip), Udp::new(1, 2));
    assert!(matches!(
        decode(&frame).anomalies.net_error,
        Some(net::Error::BadHeaderLength { value: 16, .. })
    ));

    let mut tcp = Tcp::new(1, 2);
    tcp.data_offset = Some(3);
    let frame = with(eth().push(Ipv4::new(A4, B4)), tcp);
    assert!(matches!(
        decode(&frame).anomalies.net_error,
        Some(net::Error::BadHeaderLength { value: 12, .. })
    ));

    let mut options = HopByHop::new();
    options.length = Some(4);
    let frame = with(eth().push(Ipv6::new(a6(1), a6(2))), options);
    assert!(matches!(
        decode(&frame).anomalies.net_error,
        Some(net::Error::Truncated { need: 40, .. })
    ));
}

#[test]
fn wrong_option_lengths_are_flagged() {
    let mut option = Tlv::new(0x1e, [1, 2]);
    option.length = Some(40);
    let mut options = DestinationOptions::new();
    options.options.push(option);
    let builder = eth().push(Ipv6::new(a6(1), a6(2))).push(options);
    assert_eq!(flags(&builder), Flags::OPTION_OVERRUN);

    let mut tcp = Tcp::new(1, 2);
    tcp.options = vec![2, 1, 0, 0];
    let builder = eth().push(Ipv4::new(A4, B4)).push(tcp);
    assert_eq!(flags(&builder), Flags::OPTION_LENGTH_TOO_SMALL);
}

#[test]
fn wrong_types_hide_the_next_layer() {
    let mut header = Ethernet::new(SRC_MAC, DST_MAC);
    header.ether_type = Some(0x9000);
    let builder = Builder::new().push(header).push(Ipv4::new(A4, B4));
    let frame = with(builder, Udp::new(1, 2));
    let view = decode(&frame);
    assert!(view.network().is_none());
    let Some(link::Link::Ethernet(found)) = view.link else {
        panic!("no frame");
    };
    assert_eq!(
        found.protocol,
        link::Protocol::Unsupported(link::Unsupported::EtherType(0x9000))
    );

    let mut tag = Vlan::new(1);
    tag.ether_type = Some(0x86dd);
    let frame = with(eth().push(tag).push(Ipv4::new(A4, B4)), Udp::new(1, 2));
    assert!(matches!(
        decode(&frame).anomalies.net_error,
        Some(net::Error::BadVersion { found: 4 })
    ));

    let mut ip = Ipv4::new(A4, B4);
    ip.protocol = Some(253);
    let frame = with(eth().push(ip), Udp::new(1, 2));
    let view = decode(&frame);
    assert!(view.transport().is_none());
    // The checksum was still computed, for UDP.
    assert_ne!(frame[40..42], [0, 0]);

    let mut v6 = Ipv6::new(a6(1), a6(2));
    v6.next_header = Some(6);
    let frame = with(eth().push(v6), Udp::new(1, 2));
    assert!(decode(&frame).transport().is_none());
}

#[test]
fn fragments_and_deep_tag_stacks_can_be_made() {
    let mut ip = Ipv4::new(A4, B4);
    ip.more_fragments = true;
    let builder = eth().push(ip).push(Udp::new(1, 2)).payload([0; 8]);
    assert!(flags(&builder).contains(Flags::FRAGMENT));

    let mut builder = eth();
    for vid in 0..=5 {
        builder = builder.push(Vlan::new(vid));
    }
    let frame = builder.payload([]).build();
    assert_eq!(frame, Err(Error::UnknownEtherType { layer: 6 }));
    let mut builder = eth();
    for vid in 0..5 {
        builder = builder.push(Vlan::new(vid));
    }
    let frame = with(builder, bare_ipv4());
    assert_eq!(
        decode(&frame).anomalies.link_error,
        Some(link::Error::TooManyVlanTags)
    );
}

/// An IPv4 header that needs nothing after it.
fn bare_ipv4() -> Ipv4 {
    let mut ip = Ipv4::new(A4, B4);
    ip.protocol = Some(253);
    ip
}

#[test]
fn what_cannot_be_written_is_an_error() {
    let error = |builder: Builder| builder.build().unwrap_err();
    assert_eq!(error(eth()), Error::UnknownEtherType { layer: 0 });
    assert_eq!(
        error(eth().payload(*b"x")),
        Error::UnknownEtherType { layer: 0 }
    );
    assert_eq!(
        error(eth().push(Ipv4::new(A4, B4))),
        Error::UnknownProtocol { layer: 1 }
    );
    assert_eq!(
        error(eth().push(Ipv4::new(A4, B4)).payload(*b"x")),
        Error::UnknownProtocol { layer: 1 }
    );
    assert_eq!(
        error(eth().push(Ipv6::new(a6(1), a6(2))).payload(*b"x")),
        Error::UnknownProtocol { layer: 1 }
    );
    assert_eq!(
        error(Builder::new().push(Udp::new(1, 2))),
        Error::NoIpLayer { layer: 0 }
    );
}

#[test]
fn values_too_large_for_their_fields_are_errors() {
    let error = |builder: Builder| builder.build().unwrap_err();
    let out_of_range = |layer, field, value| Error::OutOfRange {
        layer,
        field,
        value,
    };
    assert_eq!(
        error(eth().push(Vlan::new(4096))),
        out_of_range(1, "VLAN identifier", 4096)
    );
    let mut tag = Vlan::new(1);
    tag.priority = 8;
    assert_eq!(error(eth().push(tag)), out_of_range(1, "VLAN priority", 8));
    let mut ip = bare_ipv4();
    ip.ihl = Some(16);
    assert_eq!(error(eth().push(ip)), out_of_range(1, "IHL", 16));
    let mut ip = bare_ipv4();
    ip.fragment_offset = 0x2000;
    assert!(matches!(error(eth().push(ip)), Error::Ipv4(_)));
    let mut ip = bare_ipv4();
    ip.options = vec![1; 41];
    assert_eq!(
        error(eth().push(ip)),
        Error::OptionsTooLong { layer: 1, len: 41 }
    );
    assert_eq!(
        error(
            eth()
                .push(Ipv4::new(A4, B4))
                .push(Tcp::new(1, 2).option(30, &[0; 300]))
        ),
        Error::OptionsTooLong { layer: 2, len: 302 }
    );
    let mut tcp = Tcp::new(1, 2);
    tcp.data_offset = Some(16);
    assert_eq!(
        error(Builder::new().push(Ipv4::new(A4, B4)).push(tcp)),
        out_of_range(1, "data offset", 16)
    );
    let mut tcp = Tcp::new(1, 2);
    tcp.reserved = 16;
    assert_eq!(
        error(Builder::new().push(Ipv4::new(A4, B4)).push(tcp)),
        out_of_range(1, "reserved bits", 16)
    );
    let mut v6 = Ipv6::new(a6(1), a6(2));
    v6.flow_label = 0x10_0000;
    assert!(matches!(error(Builder::new().push(v6)), Error::Ipv6(_)));
    assert_eq!(
        error(Builder::new().push(FragmentHeader::new(1, 0x2000, false))),
        out_of_range(0, "fragment offset", 0x2000)
    );
    assert_eq!(
        error(Builder::new().push(Routing::new(0, 0, [0; 3]))),
        Error::Misaligned { layer: 0, len: 7 }
    );
    assert_eq!(
        error(Builder::new().push(Auth::new(1, 1, [0; 3]))),
        Error::Misaligned { layer: 0, len: 15 }
    );
    assert_eq!(
        error(Builder::new().push(HopByHop::new().option(30, [0; 256]))),
        Error::TooLong { layer: 0, len: 256 }
    );
    assert_eq!(
        error(
            Builder::new()
                .push(Ipv4::new(A4, B4))
                .push(Udp::new(1, 2))
                .payload(vec![0; 65_528])
        ),
        Error::TooLong {
            layer: 1,
            len: 65_536
        }
    );
    assert_eq!(
        error(
            Builder::new()
                .push(Ipv4::new(A4, B4))
                .push(Udp::new(1, 2))
                .payload(vec![0; 65_508])
        ),
        Error::TooLong {
            layer: 0,
            len: 65_536
        }
    );
    assert_eq!(Builder::new().build(), Ok(Vec::new()));
}

#[test]
fn built_frames_go_into_both_capture_formats() {
    let first = udp4(Udp::new(68, 67)).build().unwrap();
    let second = udp4(Udp::new(67, 68)).build().unwrap();
    let frames = [
        (Timestamp::new(5, 1).unwrap(), &first),
        (Timestamp::new(6, 999_999_999).unwrap(), &second),
    ];
    let files = [
        pcap_file(linktype::ETHERNET, frames).unwrap(),
        pcapng_file(linktype::ETHERNET, frames).unwrap(),
    ];
    assert_eq!(files[0][..4], 0xA1B2_3C4D_u32.to_le_bytes());
    assert_eq!(files[1][..4], [0x0a, 0x0d, 0x0d, 0x0a]);
    for file in files {
        let packets: Vec<_> = flow::packets(&file)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(packets.len(), 2);
        assert_eq!(packets[0].time, Timestamp::new(5, 1));
        assert_eq!(packets[1].time, Timestamp::new(6, 999_999_999));
        assert!(packets[1].anomalies.is_empty());
        assert_eq!(packets[1].payload, b"hello");
    }
}

#[test]
fn icmp_echoes_decode_with_checksums_that_verify() {
    let v4 = eth()
        .push(Ipv4::new(A4, B4))
        .push(Icmp4::echo(0x1234, 7))
        .payload(b"ping!");
    let frame = v4.build().unwrap();
    let view = decode(&frame);
    assert!(view.anomalies.is_empty(), "{:?}", view.anomalies);
    let Some(Transport::Icmp4(message)) = view.transport() else {
        panic!("not ICMPv4");
    };
    assert_eq!((message.message_type, message.code), (8, 0));
    assert!(matches!(
        message.body,
        net::icmp4::Body::Echo {
            identifier: 0x1234,
            sequence: 7,
            data: b"ping!"
        }
    ));

    let v6 = eth()
        .push(Ipv6::new(a6(1), a6(2)))
        .push(Icmp6::echo_reply(0x1234, 7))
        .payload(b"pong!");
    let frame = v6.build().unwrap();
    let view = decode(&frame);
    assert!(view.anomalies.is_empty(), "{:?}", view.anomalies);
    let Some(Transport::Icmp6(message)) = view.transport() else {
        panic!("not ICMPv6");
    };
    assert_eq!(message.message_type, 129);

    for (mut header, given) in [(v4, 3usize), (v6, 3)] {
        match &mut header.layers[given - 1] {
            Layer::Icmp4(h) => h.checksum = Some(0x0102),
            Layer::Icmp6(h) => h.checksum = Some(0x0102),
            other => panic!("{other:?}"),
        }
        assert!(flags(&header).contains(Flags::BAD_CHECKSUM));
    }
}

#[test]
fn an_icmp_error_quotes_a_datagram_whose_checksums_are_filled_in_first() {
    let frame = eth()
        .push(Ipv4::new(B4, A4))
        .push(Icmp4::new(3, 3))
        .push(Ipv4::new(A4, B4))
        .push(Udp::new(5000, 69))
        .payload(b"odd")
        .build()
        .unwrap();
    let view = decode(&frame);
    assert!(view.anomalies.is_empty(), "{:?}", view.anomalies);
    let quoted = net::decode_verifying(view.payload, None);
    assert!(quoted.flags.is_empty(), "{:?}", quoted.flags);
    assert_eq!(quoted.ports(), Some((5000, 69)));
}

#[test]
fn only_icmpv4_needs_no_ip_layer() {
    let message = eth().push(Icmp4::echo(1, 2)).push(Layer::Payload(vec![9]));
    let mut message = message;
    if let Layer::Ethernet(header) = &mut message.layers[0] {
        header.ether_type = Some(0x88b5);
    }
    let frame = message.build().unwrap();
    assert_eq!(net::csum::sum(&frame[14..]), 0xffff);

    assert_eq!(
        Builder::new().push(Icmp6::echo(1, 2)).build(),
        Err(Error::NoIpLayer { layer: 0 })
    );
    assert_eq!(
        Builder::new()
            .push(Ipv4::new(A4, B4))
            .push(Icmp6::echo(1, 2))
            .build(),
        Err(Error::NoIpLayer { layer: 1 })
    );
}
