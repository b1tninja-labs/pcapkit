//! `tcp.header` and `tcp.options` against the IANA registries: the AE bit (RFC 9768) and the sizes of the SACK
//! options (RFC 2018).

mod net_common;

use net_common::tcp;
use pcapkit::net::{self, Flags, tcp::TcpOption};

#[test]
fn the_ae_bit_is_not_a_reserved_bit() {
    for (bits, expected) in [
        (0x00, Flags::EMPTY),
        (0x01, Flags::EMPTY),
        (0x02, Flags::RESERVED_BITS),
        (0x04, Flags::RESERVED_BITS),
        (0x08, Flags::RESERVED_BITS),
        (0x03, Flags::RESERVED_BITS),
    ] {
        let mut bytes = tcp(&[], b"");
        bytes[12] |= bits;
        let segment = net::tcp::parse(&bytes).unwrap();
        assert_eq!((segment.reserved, segment.flags), (bits, expected));
        assert_eq!(segment.header_len(), 20);
    }
}

#[test]
fn the_sizes_of_the_sack_options_are_checked() {
    let flags = |options: &[u8]| net::tcp::parse(&tcp(options, b"")).unwrap().flags;
    assert_eq!(flags(&[4, 2, 0, 0]), Flags::EMPTY);
    assert_eq!(flags(&[4, 3, 0, 0]), Flags::OPTION_BAD_SIZE);
    for blocks in [1_u8, 4] {
        let mut sack = vec![5, 2 + 8 * blocks];
        sack.resize(usize::from(2 + 8 * blocks), 0);
        sack.resize(sack.len().next_multiple_of(4), 0);
        assert_eq!(flags(&sack), Flags::EMPTY, "{blocks} blocks");
    }
    assert_eq!(flags(&[5, 6, 0, 0, 0, 1, 0, 0]), Flags::OPTION_BAD_SIZE);
}

#[test]
fn a_sack_option_of_the_wrong_size_is_kept_raw_and_the_walk_goes_on() {
    let bytes = tcp(&[4, 3, 9, 2, 4, 0x05, 0xb4, 0], b"");
    let segment = net::tcp::parse(&bytes).unwrap();
    assert_eq!(segment.flags, Flags::OPTION_BAD_SIZE);
    assert_eq!(
        segment.options().collect::<Vec<_>>(),
        [
            TcpOption::Unknown {
                kind: 4,
                data: &[9]
            },
            TcpOption::MaximumSegmentSize(1460),
        ]
    );
}
