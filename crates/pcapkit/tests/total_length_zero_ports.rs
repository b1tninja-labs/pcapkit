//! A Total Length of zero is always flagged `BAD_LENGTH`, so the flag alone does not say that a short UDP or TCP
//! header was cut: `Layered::ports` must not take a whole frame's short header for a cut one.

use pcapkit::LinkType;
use pcapkit::Timestamp;
use pcapkit::decode::{Captured, layers};
use pcapkit::flow;
use pcapkit::pcap::{ByteOrder, Header, Resolution, Writer, linktype};

/// Ethernet, IPv4 with Total Length 0, then `octets` octets of a header from port 4000 to port 80.
fn frame(protocol: u8, octets: usize) -> Vec<u8> {
    let mut out = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
    out.extend([0x45, 0, 0, 0, 0, 7, 0x40, 0, 64, protocol, 0, 0]);
    out.extend([10, 0, 0, 1, 10, 0, 0, 2]);
    let mut header = vec![0x0F, 0xA0, 0, 80];
    header.resize(octets, 0x50);
    out.extend(header);
    out
}

fn ports(data: &[u8], original_len: usize) -> Option<(u16, u16)> {
    let mut captured = Captured::new(LinkType(1), data);
    captured.original_len = u32::try_from(original_len).unwrap();
    layers(captured).ip.unwrap().ports()
}

fn flow_port(data: &[u8], original_len: usize) -> Option<u16> {
    let header = Header::new(
        ByteOrder::Little,
        Resolution::Micros,
        65_535,
        linktype::ETHERNET,
    )
    .unwrap();
    let mut writer = Writer::new(Vec::new(), header).unwrap();
    let time = Timestamp::new(1, 0).unwrap();
    writer
        .write_record(time, u32::try_from(original_len).unwrap(), data)
        .unwrap();
    let file = writer.into_inner();
    let packet = flow::packets(&file).unwrap().next().unwrap().unwrap();
    packet.source.unwrap().port
}

#[test]
fn a_short_header_in_a_whole_frame_has_no_ports() {
    for (protocol, octets) in [(17, 6), (6, 10)] {
        let data = frame(protocol, octets);
        assert_eq!(ports(&data, data.len()), None, "{protocol}");
        assert_eq!(flow_port(&data, data.len()), None, "{protocol}");
    }
}

#[test]
fn a_header_the_capture_cut_keeps_its_ports() {
    for (protocol, octets) in [(17, 6), (6, 10)] {
        let data = frame(protocol, octets);
        assert_eq!(
            ports(&data, data.len() + 40),
            Some((4000, 80)),
            "{protocol}"
        );
        assert_eq!(flow_port(&data, data.len() + 40), Some(4000), "{protocol}");
    }
}
