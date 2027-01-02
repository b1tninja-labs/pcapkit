//! Findings of the audit of the IPv4 header decoder against RFC 791 and its updates.

mod net_common;

use net_common::{ip4_with, udp};
use pcapkit::net::{self, Flags, ip4};

#[test]
fn a_timestamp_option_without_its_pointer_and_flag_octets_is_a_bad_size() {
    // RFC 791 3.1: the Option Length counts "the type, length, pointer, and overflow/flag octets", so four is the least.
    let packet = |options: &[u8]| ip4_with(17, 0x4000, options, &udp(b""));
    let flags = |options: &[u8]| ip4::parse(&packet(options)).unwrap().flags;
    // Lengths two and three, each followed by end-of-options padding.
    assert_eq!(flags(&[68, 2, 0, 0]), Flags::OPTION_BAD_SIZE);
    assert_eq!(flags(&[68, 3, 5, 0]), Flags::OPTION_BAD_SIZE);
    // No room for a timestamp yet, and room for one.
    assert_eq!(flags(&[68, 4, 5, 0]), Flags::EMPTY);
    assert_eq!(flags(&[68, 8, 5, 0, 0, 0, 0, 0]), Flags::EMPTY);

    // The option is kept raw, and the layered decoder reports the same.
    let short = packet(&[68, 3, 5, 0]);
    let header = ip4::parse(&short).unwrap().header;
    let options: Vec<_> = header.options().map(|o| (o.kind, o.data)).collect();
    assert_eq!(options, [(68, &[5][..])]);
    assert!(
        net::decode(&short, None)
            .flags
            .contains(Flags::OPTION_BAD_SIZE)
    );
}
