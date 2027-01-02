//! `pcapkit list` on ICMP packets.

use std::fs;
use std::process::Command;

use pcapkit::Timestamp;
use pcapkit::pcap::{ByteOrder, Header, Resolution, Writer, linktype};

/// An Ethernet frame holding an IPv4 packet of `protocol`.
fn ip4(protocol: u8, message: &[u8]) -> Vec<u8> {
    let mut out = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00, 0x45, 0];
    out.extend(u16::try_from(20 + message.len()).unwrap().to_be_bytes());
    out.extend([0, 1, 0x40, 0, 64, protocol, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    out.extend_from_slice(message);
    out
}

/// An Ethernet frame holding an IPv6 packet carrying `ICMPv6`.
fn ip6(message: &[u8]) -> Vec<u8> {
    let mut out = vec![
        2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x86, 0xDD, 0x60, 0, 0, 0,
    ];
    out.extend(u16::try_from(message.len()).unwrap().to_be_bytes());
    out.extend([58, 64]);
    out.extend([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    out.extend([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    out.extend_from_slice(message);
    out
}

#[test]
fn list_names_the_type_code_and_echo_numbers() {
    let header = Header::new(
        ByteOrder::Little,
        Resolution::Micros,
        65_535,
        linktype::ETHERNET,
    )
    .unwrap();
    let mut writer = Writer::new(Vec::new(), header).unwrap();
    let frames = [
        ip4(1, &[8, 0, 0, 0, 0, 7, 0, 9, b'h', b'i']),
        ip4(1, &[3, 1, 0, 0, 0, 0, 0, 0, 0x45]),
        ip6(&[129, 0, 0, 0, 1, 0, 0, 2]),
        ip6(&[135, 0, 0, 0]),
    ];
    for data in frames {
        let len = u32::try_from(data.len()).unwrap();
        let time = Timestamp::new(1, 0).unwrap();
        writer.write_record(time, len, &data).unwrap();
    }
    let path = std::env::temp_dir().join(format!("pcapkit-cli-icmp-{}.pcap", std::process::id()));
    fs::write(&path, writer.into_inner()).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_pcapkit"))
        .arg("list")
        .arg(&path)
        .output()
        .unwrap();
    let _ = fs::remove_file(&path);
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8(output.stdout).unwrap();
    let ends: Vec<_> = text
        .lines()
        .map(|line| line.split_once(" if 0.0 ").unwrap().1)
        .collect();
    assert_eq!(
        ends,
        [
            "10.0.0.1 > 10.0.0.2 ICMP type 8 code 0 id 7 seq 9 len 2",
            "10.0.0.1 > 10.0.0.2 ICMP type 3 code 1 len 1",
            "fe80::1 > fe80::2 ICMPv6 type 129 code 0 id 256 seq 2 len 0",
            "fe80::1 > fe80::2 ICMPv6 type 135 code 0 len 0",
        ]
    );
}
