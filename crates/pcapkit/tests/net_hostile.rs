//! The `hostile.*` rows that apply to the network and transport decoders.

mod net_common;

use net_common::{ext, frag, ip4, ip4_with, ip6, routing, seal4, tcp, udp, valid_packets};
use pcapkit::net::{self, Error, Flags, FragmentSpan, Layer, Layered, ip4, ip6};

/// Decodes both ways and walks every iterator the view offers.
fn exercise(bytes: &[u8]) -> Layered<'_> {
    for hint in [None, Some(net::IpVersion::V4), Some(net::IpVersion::V6)] {
        let _ = net::decode_verifying(bytes, hint);
    }
    let view = net::decode_verifying(bytes, None);
    match view.network {
        Some(net::Network::V4(p)) => {
            assert!(p.header.options().count() <= 40);
            let _ = (p.fragment_span(), p.fragment_key());
        }
        Some(net::Network::V6(p)) => {
            assert!(p.extension_headers().count() <= ip6::MAX_EXT_HEADERS);
            for header in p.extension_headers() {
                assert!(header.options().count() <= header.data.len());
            }
            let _ = (p.fragment_span(), p.fragment_key());
        }
        _ => {}
    }
    if let Some(net::Transport::Tcp(t)) = view.transport {
        assert!(t.options().count() <= 40);
    }
    view
}

#[test]
fn hostile_truncate() {
    for packet in valid_packets() {
        let whole = exercise(&packet);
        assert_eq!(whole.error, None);
        assert!(whole.flags.is_empty(), "{:?}", whole.flags);
        for end in 0..packet.len() {
            let view = exercise(&packet[..end]);
            assert!(
                view.error.is_some() || view.flags.contains(Flags::TRUNCATED),
                "prefix {end} of {packet:02x?} looked whole"
            );
        }
    }
}

#[test]
fn hostile_mutations_never_panic() {
    for packet in valid_packets() {
        for at in 0..packet.len() {
            for value in [0, 1, 2, 3, 0x0f, 0x2c, 0x3c, 0x40, 0x7f, 0x80, 0xf0, 0xff] {
                let mut mutated = packet.clone();
                mutated[at] = value;
                exercise(&mutated);
            }
            for bit in 0..8 {
                let mut mutated = packet.clone();
                mutated[at] ^= 1 << bit;
                exercise(&mutated);
            }
        }
    }
}

#[test]
fn hostile_hdrlen_ipv4() {
    let good = ip4(17, &udp(b"abcd"));
    for ihl in 0..5u8 {
        let mut bad = good.clone();
        bad[0] = 0x40 | ihl;
        assert_eq!(
            ip4::parse(&bad),
            Err(Error::BadHeaderLength {
                layer: Layer::Ip4,
                value: usize::from(ihl) * 4
            })
        );
    }
    let mut bad = good.clone();
    bad[0] = 0x4f;
    assert!(matches!(
        ip4::parse(&bad),
        Err(Error::Truncated { need: 60, .. })
    ));
    // Total length below the header length is an error, above the bytes is truncation.
    let mut bad = good.clone();
    bad[2..4].copy_from_slice(&19u16.to_be_bytes());
    assert_eq!(
        ip4::parse(&bad),
        Err(Error::BadLength {
            layer: Layer::Ip4,
            value: 19
        })
    );
    bad[2..4].copy_from_slice(&u16::MAX.to_be_bytes());
    let packet = ip4::parse(&bad).unwrap();
    assert_eq!(packet.flags, Flags::TRUNCATED);
    assert_eq!(packet.payload, udp(b"abcd"));
}

#[test]
fn hostile_hdrlen_ipv6() {
    let mut bytes = ip6(17, &udp(b"abcd"));
    bytes[4..6].copy_from_slice(&u16::MAX.to_be_bytes());
    let view = exercise(&bytes);
    assert!(view.flags.contains(Flags::TRUNCATED));
    assert_eq!(view.payload, b"abcd");
}

#[test]
fn hostile_hdrlen_udp() {
    for length in 0..8u16 {
        let mut segment = udp(b"abcd");
        segment[4..6].copy_from_slice(&length.to_be_bytes());
        assert_eq!(
            net::udp::parse(&segment),
            Err(Error::BadLength {
                layer: Layer::Udp,
                value: usize::from(length)
            })
        );
    }
    // Longer than the complete IP payload: an invalid datagram, not a short capture.
    let mut segment = udp(b"abcd");
    segment[4..6].copy_from_slice(&200u16.to_be_bytes());
    let bytes = ip4(17, &segment);
    let view = exercise(&bytes);
    assert_eq!(view.flags, Flags::BAD_LENGTH | Flags::CHECKSUM_UNVERIFIABLE);
    assert_eq!(view.payload, b"abcd");
}

#[test]
fn hostile_hdrlen_tcp() {
    for offset in 0..5u8 {
        let mut segment = tcp(&[], b"abcd");
        segment[12] = offset << 4;
        assert_eq!(
            net::tcp::parse(&segment),
            Err(Error::BadHeaderLength {
                layer: Layer::Tcp,
                value: usize::from(offset) * 4
            })
        );
    }
    let mut segment = tcp(&[], b"abcd");
    segment[12] = 0xf0;
    assert!(matches!(
        net::tcp::parse(&segment),
        Err(Error::Truncated { need: 60, .. })
    ));
}

/// `count` hop-by-hop-free extension headers, then UDP.
fn chain_of(count: usize) -> Vec<u8> {
    let mut payload = Vec::new();
    for i in 0..count {
        let next = if i + 1 == count { 17 } else { 60 };
        payload.extend(ext(next, &[]));
    }
    payload.extend(udp(b"z"));
    ip6(60, &payload)
}

#[test]
fn hostile_ext_loop_depth_cap() {
    let at_cap = chain_of(ip6::MAX_EXT_HEADERS);
    let packet = ip6::parse(&at_cap).unwrap();
    assert_eq!(packet.extension_headers().count(), ip6::MAX_EXT_HEADERS);
    assert_eq!(packet.upper_protocol, 17);
    let above = chain_of(ip6::MAX_EXT_HEADERS + 1);
    assert_eq!(ip6::parse(&above), Err(Error::ChainTooDeep));
    assert_eq!(exercise(&above).error, Some(Error::ChainTooDeep));
    assert_eq!(ip6::parse(&chain_of(4000)), Err(Error::ChainTooDeep));
}

#[test]
fn hostile_ext_loop_shapes() {
    // Never reaches an upper layer: the last header points past the end.
    let endless = ip6(60, &ext(60, &[]));
    assert_eq!(
        ip6::parse(&endless),
        Err(Error::Truncated {
            layer: Layer::Ip6Extension,
            need: 2,
            have: 0
        })
    );
    // A length that claims more than there is.
    let mut long = ip6(60, &ext(17, &[]));
    long[41] = 255;
    assert!(matches!(
        ip6::parse(&long),
        Err(Error::Truncated { need: 2048, .. })
    ));
    // Hop-by-hop anywhere but first.
    let mut payload = ext(0, &[]);
    payload.extend(ext(17, &[]));
    assert_eq!(
        ip6::parse(&ip6(60, &payload)),
        Err(Error::HopByHopMisplaced)
    );
    // Repeated headers are accepted and flagged.
    let mut payload = routing(43, 0);
    payload.extend(routing(59, 0));
    let bytes = ip6(43, &payload);
    assert_eq!(ip6::parse(&bytes).unwrap().flags, Flags::EXT_ORDER);
    // An option running past its header stops that header's walk.
    let mut payload = ext(59, &[5, 0]);
    payload[3] = 200;
    let bytes = ip6(60, &payload);
    assert_eq!(ip6::parse(&bytes).unwrap().flags, Flags::OPTION_OVERRUN);
}

#[test]
fn hostile_fragment_ipv4() {
    let flags = |protocol, word, len| {
        let bytes = ip4_with(protocol, word, &[], &vec![0; len]);
        exercise(&bytes).flags
    };
    // RFC 1858 3 and RFC 3128 3.
    assert!(flags(6, 0x2000, 8).contains(Flags::TINY_FRAGMENT));
    assert!(flags(6, 0x2000, 16).contains(Flags::TINY_FRAGMENT));
    assert!(!flags(6, 0x2000, 24).contains(Flags::TINY_FRAGMENT));
    assert!(flags(17, 0x2000, 0).contains(Flags::TINY_FRAGMENT));
    assert!(flags(6, 1, 8).contains(Flags::TCP_FRAGMENT_OFFSET_ONE));
    assert!(!flags(17, 1, 8).contains(Flags::TCP_FRAGMENT_OFFSET_ONE));
    assert!(flags(17, 0x2000, 13).contains(Flags::MISALIGNED_FRAGMENT));
    assert!(!flags(17, 0, 13).contains(Flags::MISALIGNED_FRAGMENT));
    // Offset 0x1fff is octet 65528; with a header and 8 octets that passes 65535.
    assert!(flags(17, 0x1fff, 8).contains(Flags::FRAGMENT_OVERFLOW));
    assert!(!flags(17, 0x1ffc, 8).contains(Flags::FRAGMENT_OVERFLOW));
}

#[test]
fn hostile_fragment_tiny_first_is_not_read_past_its_bytes() {
    let segment = seal4(6, tcp(&[], b""), 16);
    let bytes = ip4_with(6, 0x2000, &[], &segment[..8]);
    let view = exercise(&bytes);
    assert!(view.transport.is_none());
    assert!(matches!(
        view.error,
        Some(Error::Truncated {
            layer: Layer::Tcp,
            have: 8,
            ..
        })
    ));
}

#[test]
fn hostile_fragment_ipv6() {
    let check = |offset, more, len: usize| {
        let mut payload = frag(17, offset, more);
        payload.resize(8 + len, 0);
        let bytes = ip6(44, &payload);
        exercise(&bytes).flags
    };
    assert!(check(1, true, 13).contains(Flags::MISALIGNED_FRAGMENT));
    assert!(!check(1, false, 13).contains(Flags::MISALIGNED_FRAGMENT));
    assert!(check(0x1fff, false, 8).contains(Flags::FRAGMENT_OVERFLOW));
    assert!(!check(0x1ffe, false, 8).contains(Flags::FRAGMENT_OVERFLOW));
    assert!(check(0, true, 0).contains(Flags::INCOMPLETE_HEADER_CHAIN));
    // Reserved bits of the fragment header.
    let mut payload = frag(59, 0, false);
    payload[1] = 1;
    assert_eq!(exercise(&ip6(44, &payload)).flags, Flags::RESERVED_BITS);
}

#[test]
fn hostile_fragment_ipv6_chain_cut_in_first_fragment() {
    // RFC 7112 5: the destination options header is promised but not in the first fragment.
    let bytes = ip6(44, &frag(60, 0, true));
    let view = exercise(&bytes);
    assert_eq!(view.error, None);
    assert!(view.flags.contains(Flags::INCOMPLETE_HEADER_CHAIN));
    assert!(view.transport.is_none() && view.payload.is_empty());
    // The same cut without fragmentation is an error.
    assert!(ip6::parse(&ip6(60, &[])).is_err());
}

#[test]
fn hostile_fragment_overlap_is_visible_in_spans() {
    let span = |word, len| {
        let bytes = ip4_with(17, word, &[], &vec![0; len]);
        ip4::parse(&bytes).unwrap().fragment_span().unwrap()
    };
    let first = span(0x2000, 16);
    assert!(first.overlaps(span(1, 16)));
    assert!(!first.overlaps(span(2, 16)));
    assert!(!first.overlaps(FragmentSpan { start: 4, len: 0 }));
    let mut payload = frag(17, 2, true);
    payload.resize(24, 0);
    let bytes = ip6(44, &payload);
    let v6 = ip6::parse(&bytes).unwrap().fragment_span().unwrap();
    assert_eq!(v6, FragmentSpan { start: 16, len: 16 });
}

#[test]
fn hostile_optloop_tcp() {
    use Flags as F;
    let run = |options: &[u8]| {
        let segment = tcp(options, b"");
        let t = net::tcp::parse(&segment).unwrap();
        (t.options().count(), t.flags)
    };
    assert_eq!(run(&[254, 0, 0, 0]), (0, F::OPTION_LENGTH_TOO_SMALL));
    assert_eq!(run(&[254, 1, 0, 0]), (0, F::OPTION_LENGTH_TOO_SMALL));
    assert_eq!(run(&[2, 0, 2, 0]), (0, F::OPTION_LENGTH_TOO_SMALL));
    assert_eq!(run(&[254, 200, 0, 0]), (0, F::OPTION_OVERRUN));
    // A kind with no room for its length.
    assert_eq!(run(&[1, 1, 1, 254]), (0, F::OPTION_OVERRUN));
    // No end option is legal; forty no-operations are walked once.
    assert_eq!(run(&[1; 40]), (0, F::EMPTY));
    // The most options that fit.
    assert_eq!(run(&[254, 2].repeat(20)), (20, F::EMPTY));
}

#[test]
fn hostile_optloop_ipv4() {
    let run = |options: &[u8]| {
        let bytes = ip4_with(17, 0x4000, options, &udp(b""));
        let packet = ip4::parse(&bytes).unwrap();
        (packet.header.options().count(), packet.flags)
    };
    assert_eq!(run(&[7, 0, 0, 0]), (0, Flags::OPTION_LENGTH_TOO_SMALL));
    assert_eq!(run(&[7, 1, 0, 0]), (0, Flags::OPTION_LENGTH_TOO_SMALL));
    assert_eq!(run(&[7, 9, 0, 0]), (0, Flags::OPTION_OVERRUN));
    assert_eq!(run(&[0, 9, 0, 0]), (0, Flags::NONZERO_PADDING));
}

/// `hostile.noio` for the decoders: no socket, file, clock or randomness API in `src/net`.
#[test]
fn hostile_noio_net() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/net");
    let mut seen = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let source = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        for api in [
            "std::fs",
            "std::net",
            "std::io",
            "std::time",
            "std::process",
            "std::env",
            "std::thread",
            "RandomState",
            "unsafe ",
        ] {
            assert!(!source.contains(api), "{api} in the decode path");
        }
        seen += 1;
    }
    assert!(seen >= 7);
}

#[test]
fn hostile_fragment_ipv6_an_atomic_header_does_not_hide_a_first_fragment() {
    let second = frag(60, 0, false);
    let whole = [&frag(44, 0, true)[..], &second].concat();
    // The destination options header the chain promises is not in this fragment (RFC 7112 5).
    let packet = ip6::parse(&ip6(44, &whole)).map(|p| (p.fragment, p.flags));
    let (fragment, flags) = packet.expect("a chain cut in a first fragment is not an error");
    assert!(fragment.is_some_and(|f| !f.is_atomic()), "{fragment:?}");
    assert!(flags.contains(Flags::FRAGMENT | Flags::INCOMPLETE_HEADER_CHAIN));
}
