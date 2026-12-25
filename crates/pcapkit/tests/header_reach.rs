//! How far into a packet the decoders get: ports of a transport header the capture cut, an IPv4 Total Length of zero
//! (RFC 791 3.1 counts the header in it, so zero is never right; a sender that leaves segmentation to its adapter
//! captures such packets), and UDP and TCP behind authentication headers (RFC 4302 2).

mod flow_common;
mod net_common;

use flow_common::{CLIENT, SERVER, frame};
use net_common::{ip4, ip4_with, ip6, seal4, seal6, tcp, udp};
use pcapkit::decode::{Captured, layers};
use pcapkit::flow::{self, Packet, PortFilter, Protocol};
use pcapkit::limits::MAX_EXT_HEADERS;
use pcapkit::net::{self, Flags, IpVersion, Layer};
use pcapkit::pcap::{ByteOrder, Header, Resolution, Writer, linktype};
use pcapkit::{LinkType, Timestamp};

const ETHERNET: usize = 14;

fn ethernet(ip: &[u8]) -> Vec<u8> {
    let kind = if ip[0] >> 4 == 6 { 0x86DD } else { 0x0800 };
    frame(SERVER, CLIENT, &[], kind, ip)
}

/// A capture of one Ethernet frame of which the first `kept` octets were captured.
fn capture(data: &[u8], kept: usize) -> Vec<u8> {
    let header = Header::new(
        ByteOrder::Little,
        Resolution::Micros,
        65_535,
        linktype::ETHERNET,
    )
    .unwrap();
    let mut writer = Writer::new(Vec::new(), header).unwrap();
    let original = u32::try_from(data.len()).unwrap();
    writer
        .write_record(Timestamp::new(1, 0).unwrap(), original, &data[..kept])
        .unwrap();
    writer.into_inner()
}

fn one(file: &[u8]) -> Packet<'_> {
    flow::packets(file).unwrap().next().unwrap().unwrap()
}

fn ports(packet: &Packet<'_>) -> (Option<u16>, Option<u16>) {
    (
        packet.source.and_then(|end| end.port),
        packet.destination.and_then(|end| end.port),
    )
}

fn filter() -> PortFilter {
    let mut filter = PortFilter::default();
    filter.tcp.insert(80);
    filter.udp.insert(67);
    filter
}

/// An authentication header with a twelve octet ICV: Payload Len 4, 24 octets (RFC 4302 2.2).
fn ah(next: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![next, 4, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1];
    out.extend([0xC5; 12]);
    out.extend_from_slice(payload);
    out
}

/// The IPv4 packet with its Total Length zeroed, as a capture ahead of segmentation offload holds it.
fn zero_length(mut ip: Vec<u8>) -> Vec<u8> {
    ip[2..4].fill(0);
    ip
}

const MSS: [u8; 8] = [2, 4, 5, 0xb4, 1, 1, 4, 2];

#[test]
fn a_tcp_header_cut_in_its_options_keeps_its_ports() {
    for (ip, header) in [
        (ip4(6, &tcp(&MSS, b"data")), 20),
        (ip6(6, &tcp(&MSS, b"data")), 40),
    ] {
        let data = ethernet(&ip);
        // Every length from the ports alone to one octet short of the options' end.
        for tcp_kept in [4, 13, 20, 27] {
            let file = capture(&data, ETHERNET + header + tcp_kept);
            let packet = one(&file);
            assert_eq!(ports(&packet), (Some(1234), Some(80)), "{tcp_kept}");
            assert!(filter().matches(&packet));
            assert_eq!(packet.protocol, Protocol::Tcp);
            // Never presented as whole: no segment, and both the flag and the error say it was cut.
            assert!(packet.tcp().is_none());
            assert!(packet.anomalies.net.contains(Flags::TRUNCATED));
            assert!(matches!(
                packet.anomalies.net_error,
                Some(net::Error::Truncated {
                    layer: Layer::Tcp,
                    ..
                })
            ));
        }
        let file = capture(&data, ETHERNET + header + 3);
        assert_eq!(ports(&one(&file)), (None, None));
    }
}

#[test]
fn a_cut_udp_header_keeps_its_ports_and_an_ip_length_ending_inside_a_header_gives_none() {
    let data = ethernet(&ip4(17, &udp(b"data")));
    let file = capture(&data, ETHERNET + 20 + 6);
    assert_eq!(ports(&one(&file)), (Some(68), Some(67)));

    // The datagram is whole and simply too short for a header: nothing was cut, so nothing is read from it.
    let data = ethernet(&ip4(6, &tcp(&[], b"")[..10]));
    let file = capture(&data, data.len());
    assert_eq!(ports(&one(&file)), (None, None));
}

#[test]
fn a_total_length_of_zero_gives_addresses_and_stays_an_anomaly() {
    let data = ethernet(&zero_length(ip4(6, &tcp(&[], b"offloaded"))));
    let file = capture(&data, data.len());
    let packet = one(&file);
    assert_eq!(ports(&packet), (Some(1234), Some(80)));
    assert_eq!(packet.payload, b"offloaded");
    assert!(packet.anomalies.net.contains(Flags::BAD_LENGTH));
    assert!(!packet.anomalies.net.contains(Flags::TRUNCATED));

    let view = layers(Captured::new(LinkType(1), &data));
    assert!(view.anomalies.flags.contains(Flags::BAD_LENGTH));
    // The segment's length is a guess, so its checksum cannot be checked.
    assert!(view.anomalies.flags.contains(Flags::CHECKSUM_UNVERIFIABLE));
    assert_eq!(view.payload, b"offloaded");

    // Cut by the snapshot length, it is also truncated: the frame says so where the header cannot.
    for kept in [data.len() - 4, ETHERNET + 20 + 6] {
        let file = capture(&data, kept);
        let packet = one(&file);
        assert_eq!(ports(&packet), (Some(1234), Some(80)), "{kept}");
        assert!(packet.anomalies.net.contains(Flags::TRUNCATED));
        assert!(packet.anomalies.net.contains(Flags::BAD_LENGTH));
        let mut captured = Captured::new(LinkType(1), &data[..kept]);
        captured.original_len = u32::try_from(data.len()).unwrap();
        let view = layers(captured);
        assert!(view.ip.unwrap().flags.contains(Flags::TRUNCATED));
    }
}

#[test]
fn a_total_length_of_zero_on_a_fragment_or_another_short_one_is_still_refused() {
    let fragment = zero_length(ip4_with(17, 0x2000, &[], &udp(b"12345678")));
    let mut short = ip4(17, &udp(b"data"));
    short[2..4].copy_from_slice(&19u16.to_be_bytes());
    for ip in [fragment, short] {
        let layered = net::decode(&ip, Some(IpVersion::V4));
        assert!(layered.network.is_none());
        assert!(matches!(layered.error, Some(net::Error::BadLength { .. })));
    }
}

#[test]
fn udp_and_tcp_behind_authentication_headers_are_decoded() {
    let datagram = udp(b"behind");
    let segment = tcp(&MSS, b"behind");
    let v4 = |segment: &[u8]| seal4(17, segment.to_vec(), 6);
    let cases = [
        (Protocol::Udp, ip4(51, &ah(17, &v4(&datagram)))),
        (
            Protocol::Tcp,
            ip4(51, &ah(6, &seal4(6, segment.clone(), 16))),
        ),
        (Protocol::Udp, ip4(51, &ah(51, &ah(17, &v4(&datagram))))),
        (
            Protocol::Udp,
            ip6(51, &ah(17, &seal6(17, datagram.clone(), 6))),
        ),
        (
            Protocol::Tcp,
            ip6(51, &ah(6, &seal6(6, segment.clone(), 16))),
        ),
        // Destination options may follow the authentication header (RFC 4302 3.1.1).
        (
            Protocol::Udp,
            ip6(
                51,
                &ah(
                    60,
                    &[
                        &net_common::ext(17, &[])[..],
                        &seal6(17, datagram.clone(), 6),
                    ]
                    .concat(),
                ),
            ),
        ),
    ];
    for (protocol, ip) in cases {
        let data = ethernet(&ip);
        let file = capture(&data, data.len());
        let packet = one(&file);
        assert_eq!(packet.protocol, protocol, "{ip:02x?}");
        assert_eq!(packet.payload, b"behind");
        assert!(filter().matches(&packet));
        let view = layers(Captured::new(LinkType(1), &data));
        assert!(view.transport().is_some());
        // The IPv4 header checksum of the builders is right, and so are the transport checksums.
        assert!(view.anomalies.is_empty(), "{:?}", view.anomalies);
    }
}

#[test]
fn a_cut_transport_header_behind_an_authentication_header_keeps_its_ports() {
    let data = ethernet(&ip4(51, &ah(6, &tcp(&MSS, b""))));
    let file = capture(&data, ETHERNET + 20 + 24 + 22);
    let packet = one(&file);
    assert_eq!(packet.protocol, Protocol::Tcp);
    assert_eq!(ports(&packet), (Some(1234), Some(80)));
    assert!(packet.anomalies.net.contains(Flags::TRUNCATED));
    // Cut inside the authentication header itself, nothing behind it is known.
    let file = capture(&data, ETHERNET + 20 + 20);
    let packet = one(&file);
    assert_eq!(packet.protocol, Protocol::Ip(51));
    assert_eq!(ports(&packet), (None, None));
}

#[test]
fn a_hostile_authentication_header_is_not_walked() {
    let inner = udp(b"x");
    // Payload Len 0 is eight octets, less than the fixed fields.
    let mut short = ah(17, &inner);
    short[1] = 0;
    // Payload Len 255 is 1028 octets, more than the packet has.
    let mut long = ah(17, &inner);
    long[1] = 255;
    let mut deep = ah(17, &inner);
    for _ in 0..MAX_EXT_HEADERS {
        deep = ah(51, &deep);
    }
    for (bad_length, segment) in [(true, short), (true, long), (false, deep)] {
        let data = ethernet(&ip4(51, &segment));
        let file = capture(&data, data.len());
        let packet = one(&file);
        assert_eq!(packet.protocol, Protocol::Ip(51));
        assert_eq!(ports(&packet), (None, None));
        assert_eq!(packet.payload, &segment[..]);
        assert_eq!(packet.anomalies.net.contains(Flags::BAD_LENGTH), bad_length);
    }
    // A later fragment's data is not a header, whatever it looks like.
    let data = ethernet(&ip4_with(51, 0x0010, &[], &ah(17, &inner)));
    let file = capture(&data, data.len());
    assert_eq!(one(&file).protocol, Protocol::Ip(51));
    assert_eq!(ports(&one(&file)), (None, None));
}

#[test]
fn checksums_behind_an_authentication_header_are_judged_as_far_as_they_can_be() {
    let mut datagram = seal4(17, udp(b"sealed"), 6);
    datagram[6] ^= 0x55;
    let ip = ip4(51, &ah(17, &datagram));
    let layered = net::decode_verifying(&ip, Some(IpVersion::V4));
    assert!(layered.flags.contains(Flags::BAD_CHECKSUM));
    assert_eq!(layered.ports(), Some((68, 67)));

    // Destination options behind the header are not read and could hold a Home Address, so a mismatch proves nothing.
    let mut datagram = seal6(17, udp(b"sealed"), 6);
    datagram[6] ^= 0x55;
    let plain = ip6(51, &ah(17, &datagram));
    let layered = net::decode_verifying(&plain, Some(IpVersion::V6));
    assert!(layered.flags.contains(Flags::BAD_CHECKSUM));
    let options = [&net_common::ext(17, &[])[..], &datagram].concat();
    let hidden = ip6(51, &ah(60, &options));
    let layered = net::decode_verifying(&hidden, Some(IpVersion::V6));
    assert!(layered.flags.contains(Flags::CHECKSUM_UNVERIFIABLE));
    assert!(!layered.flags.contains(Flags::BAD_CHECKSUM));
}
