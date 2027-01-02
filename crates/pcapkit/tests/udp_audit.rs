//! UDP rules audited against RFC 768 and RFC 8200 8.1 that no other test pins.

mod net_common;

use net_common::{DST4, DST6, SRC4, SRC6, ip4, ip6, seal4, seal6, udp};
use pcapkit::net::{self, Flags, csum};

/// A datagram whose computed checksum is zero: its two data octets are the checksum it would have with two zeros
/// there. `sealed` is that datagram with zeros, checksum filled in.
fn computing_zero(sealed: &[u8]) -> Vec<u8> {
    udp(&sealed[6..8])
}

#[test]
fn a_computed_checksum_of_zero_is_sent_as_all_ones_and_is_a_checksum() {
    // RFC 768 (and RFC 8200 8.1 for IPv6): a computed zero is transmitted as all ones, so that the field is not
    // read as "none generated".
    let mut over4 = computing_zero(&seal4(17, udp(&[0, 0]), 6));
    let mut over6 = computing_zero(&seal6(17, udp(&[0, 0]), 6));
    // The premise: with a field of zero the sum already comes out right, so the computed checksum is zero.
    assert!(csum::verify_transport_v4(SRC4, DST4, 17, &over4));
    assert!(csum::verify_transport_v6(SRC6, DST6, 17, &over6));
    over4[6..8].copy_from_slice(&[0xff, 0xff]);
    over6[6..8].copy_from_slice(&[0xff, 0xff]);

    assert_eq!(csum::udp_v4(SRC4, DST4, &over4), csum::Verdict::Valid);
    assert_eq!(csum::udp_v6(SRC6, DST6, &over6), csum::Verdict::Valid);
    for bytes in [ip4(17, &over4), ip6(17, &over6)] {
        assert_eq!(net::decode_verifying(&bytes, None).flags, Flags::EMPTY);
    }
}
