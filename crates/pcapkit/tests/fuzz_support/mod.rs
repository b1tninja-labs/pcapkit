//! The paths release 0.3.0 added, for `fuzz.rs`: what every mutant is held to, and a count of how often a mutant gets
//! there, so that a corpus which stops reaching a path fails.

use std::sync::atomic::{AtomicU64, Ordering};

use pcapkit::flow::{Packet, PortFilter, Protocol};
use pcapkit::limits::MAX_EXT_HEADERS;
use pcapkit::link;
use pcapkit::net::{self, Flags, IpVersion, Layered, Network, Transport, protocol};
use pcapkit::pcapng::Resolution;
use pcapkit::{Timestamp, flow};

/// How often a path was reached.
#[derive(Default)]
pub struct Tally {
    /// Lenient pcapng reads that gave a `Block::UntimedPacket`.
    pub untimed: AtomicU64,
    /// Packets with ports and no transport header.
    pub cut_ports: AtomicU64,
    /// Packets with an IPv4 Total Length of zero and a transport header.
    pub total_length_zero: AtomicU64,
    /// Packets with a transport header behind an authentication header.
    pub behind_ah: AtomicU64,
    /// Ticks of a pcapng packet put through `Resolution::ticks` and back.
    pub ticks: AtomicU64,
}

pub fn hit(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

impl Tally {
    /// Fails unless the packet paths were each reached `floor` times; the two file paths too when `files`.
    pub fn assert_reached(&self, floor: u64, files: bool) {
        let mut paths = vec![
            ("cut ports", &self.cut_ports),
            ("IPv4 Total Length 0", &self.total_length_zero),
            ("behind an authentication header", &self.behind_ah),
        ];
        if files {
            paths.push(("untimed packets", &self.untimed));
            paths.push(("tick round trips", &self.ticks));
        }
        for (name, count) in paths {
            let count = count.load(Ordering::Relaxed);
            eprintln!("reached {name}: {count}");
            assert!(count >= floor, "{name}: reached only {count} times");
        }
    }
}

/// What follows the IP header and any authentication headers, found apart from the library (RFC 4302 2 and 3.1.1).
struct Upper<'a> {
    number: u8,
    segment: &'a [u8],
    stepped: bool,
    impossible: bool,
}

fn upper<'a>(layered: &Layered<'a>) -> Option<Upper<'a>> {
    let (number, segment, fragment, stated, v6) = match layered.network? {
        Network::V4(p) => {
            let stated = match p.header.total_length {
                0 => p.payload.len(),
                n => usize::from(n) - p.header.raw.len(),
            };
            (p.header.protocol, p.payload, p.fragment, stated, false)
        }
        Network::V6(p) => {
            let stated = usize::from(p.header.payload_length).saturating_sub(p.extensions.len());
            (p.upper_protocol, p.payload, p.fragment, stated, true)
        }
        Network::V6Header(_) => return None,
    };
    if fragment.is_some_and(|f| f.offset != 0) {
        return None;
    }
    let mut at = Upper {
        number,
        segment,
        stepped: false,
        impossible: false,
    };
    let mut left = stated;
    for _ in 0..MAX_EXT_HEADERS {
        let options = v6 && at.stepped && at.number == protocol::DESTINATION_OPTIONS;
        if at.number != protocol::AH && !options {
            break;
        }
        // With no length octet, only the smallest header can be judged.
        let length = match at.segment.get(1) {
            Some(&n) if options => (usize::from(n) + 1) * 8,
            Some(&n) => (usize::from(n) + 2) * 4,
            None if options => 8,
            None => 12,
        };
        if (!options && length < 12) || length > left {
            at.impossible = true;
            break;
        }
        if length > at.segment.len() {
            break;
        }
        at.number = at.segment[0];
        at.segment = &at.segment[length..];
        at.stepped = true;
        left -= length;
    }
    Some(at)
}

fn first_ports(segment: &[u8]) -> (u16, u16) {
    (
        u16::from_be_bytes([segment[0], segment[1]]),
        u16::from_be_bytes([segment[2], segment[3]]),
    )
}

/// The invariants of one decoded IP packet. `body` is the frame after its link header, frame check sequence apart.
pub fn check_layered(layered: &Layered<'_>, body: &[u8], tally: &Tally) {
    let found = upper(layered);

    if let Some(transport) = layered.transport {
        let found = found.as_ref().expect("a transport with no upper layer");
        let (number, raw, ports) = match transport {
            Transport::Udp(u) => (protocol::UDP, u.raw, Some((u.src_port, u.dst_port))),
            Transport::Tcp(t) => (protocol::TCP, t.raw, Some((t.src_port, t.dst_port))),
            Transport::Icmp4(m) => (protocol::ICMP, m.raw, None),
            Transport::Icmp6(m) => (protocol::ICMPV6, m.raw, None),
        };
        assert_eq!(number, found.number, "the wrong transport");
        assert_eq!(raw.as_ptr(), found.segment.as_ptr(), "read from elsewhere");
        if let Some(ports) = ports {
            assert_eq!(ports, first_ports(found.segment));
        }
        assert_eq!(layered.ports(), ports);
        if found.stepped {
            hit(&tally.behind_ah);
        }
    } else if let Some(ports) = layered.ports() {
        let found = found.as_ref().expect("ports with no upper layer");
        assert!([protocol::UDP, protocol::TCP].contains(&found.number));
        assert_eq!(ports, first_ports(found.segment), "ports from elsewhere");
        assert!(
            layered.flags.contains(Flags::TRUNCATED) || layered.flags.contains(Flags::BAD_LENGTH),
            "ports of a header that is not said to be cut"
        );
        hit(&tally.cut_ports);
    }

    if let Some(found) = &found {
        // A cut packet with four to seven octets of UDP, or four to nineteen of TCP, keeps its ports.
        let whole_header = match found.number {
            protocol::UDP => Some(8),
            protocol::TCP => Some(20),
            _ => None,
        };
        if let Some(whole) = whole_header {
            if layered.flags.contains(Flags::TRUNCATED) && (4..whole).contains(&found.segment.len())
            {
                assert_eq!(layered.ports(), Some(first_ports(found.segment)));
            }
        }
        if found.impossible && !layered.flags.contains(Flags::FRAGMENT) {
            assert!(layered.flags.contains(Flags::BAD_LENGTH), "{layered:?}");
        }
    }

    match layered.network {
        Some(Network::V4(p)) if p.header.total_length == 0 => {
            assert!(p.fragment.is_none(), "a fragment with no Total Length");
            assert!(layered.flags.contains(Flags::BAD_LENGTH));
            assert_eq!(
                p.payload.as_ptr_range().end,
                body.as_ptr_range().end,
                "not read to the end of the frame"
            );
            if layered.transport.is_some() {
                hit(&tally.total_length_zero);
            }
            // Writing the length in must change nothing but the complaint about it.
            if let Ok(length) = u16::try_from(body.len()) {
                let mut stated = body.to_vec();
                stated[2..4].copy_from_slice(&length.to_be_bytes());
                let zero = net::decode(body, Some(IpVersion::V4));
                let told = net::decode(&stated, Some(IpVersion::V4));
                assert_eq!(zero.transport, told.transport);
                assert_eq!(zero.payload, told.payload);
                assert_eq!(zero.ports(), told.ports());
                assert_eq!(zero.error, told.error);
                let mut flags = [zero.flags, told.flags];
                for flags in &mut flags {
                    flags.remove(Flags::BAD_LENGTH);
                }
                assert_eq!(flags[0], flags[1]);
            }
        }
        _ => {}
    }
}

/// The invariants of one packet of the flow view.
pub fn check_packet(packet: &Packet<'_>, tally: &Tally) {
    if packet.anomalies.bad_timestamp {
        assert_eq!(packet.time, None, "a bad time that is still given");
    }
    let Some(layered) = packet.ip else { return };
    let Some(link::Link::Ethernet(frame)) = packet.link else {
        panic!("IP with no Ethernet header");
    };
    let body = &frame.data[..frame.data.len() - packet.fcs.map_or(0, <[u8]>::len)];
    check_layered(&layered, body, tally);
    if usize::try_from(packet.original_len).is_ok_and(|len| len <= packet.data.len()) {
        assert!(
            !layered.flags.contains(Flags::TRUNCATED),
            "a whole frame cut"
        );
    }

    if let Some(found) = upper(&layered) {
        match found.number {
            protocol::UDP => assert_eq!(packet.protocol, Protocol::Udp),
            protocol::TCP => assert_eq!(packet.protocol, Protocol::Tcp),
            _ => {}
        }
    }
    let ends = [packet.source, packet.destination].map(|end| end.and_then(|e| e.port));
    let Some((source, destination)) = layered.ports() else {
        assert_eq!(ends, [None, None], "ports from nowhere");
        return;
    };
    assert_eq!(ends, [Some(source), Some(destination)]);
    let other = (0..=u16::MAX)
        .find(|&port| port != source && port != destination)
        .unwrap();
    for (port, expected) in [(source, true), (destination, true), (other, false)] {
        let mut filter = PortFilter::default();
        let mut wrong = PortFilter::default();
        if packet.protocol == Protocol::Udp {
            filter.udp.insert(port);
            wrong.tcp.insert(port);
        } else {
            filter.tcp.insert(port);
            wrong.udp.insert(port);
        }
        assert_eq!(filter.matches(packet), expected, "{port}");
        assert!(!wrong.matches(packet));
    }
}

/// A count of units read as `time`, written back.
pub fn check_ticks(resolution: Resolution, offset: i64, ticks: u64, time: Timestamp) {
    assert_eq!(resolution.timestamp(ticks, offset), Some(time));
    let back = resolution
        .ticks(time, offset)
        .expect("a time that was read");
    assert_eq!(resolution.timestamp(back, offset), Some(time));
    if resolution.units_per_second().unwrap() <= 1_000_000_000 {
        assert_eq!(back, ticks, "{resolution:?} {offset}");
    } else {
        assert!(back <= ticks, "{resolution:?} {offset}");
    }
}

/// Any time, not only one a count reads as: the count given is the last at or before it, or the first that reads as it
/// where units are finer than a nanosecond.
pub fn check_time(resolution: Resolution, offset: i64, time: Timestamp) {
    let Some(ticks) = resolution.ticks(time, offset) else {
        return;
    };
    let read = |ticks| resolution.timestamp(ticks, offset);
    let back = read(ticks).expect("a count that was given");
    assert!(back <= time, "{resolution:?} {offset} {time:?}");
    if resolution.units_per_second().unwrap() <= 1_000_000_000 {
        assert!(
            ticks
                .checked_add(1)
                .and_then(read)
                .is_none_or(|next| next > time),
            "{resolution:?} {offset} {time:?}"
        );
    } else {
        assert_eq!(back, time);
        assert!(
            ticks
                .checked_sub(1)
                .and_then(read)
                .is_none_or(|last| last < time)
        );
    }
}

/// A file with untimed packets is one that nothing strict accepts, and the flow view says which they are.
pub fn check_untimed(input: &[u8], untimed: u64) {
    if flow::detect(input) != Some(flow::Format::Pcapng) {
        return;
    }
    let Ok(packets) = flow::packets_lenient(input) else {
        return;
    };
    let bad = packets
        .filter(|p| p.as_ref().is_ok_and(|p| p.anomalies.bad_timestamp))
        .count() as u64;
    assert_eq!(bad, untimed, "the flow view and the reader disagree");
    if untimed != 0 {
        assert!(flow::convert(input).is_err(), "converted an untimed packet");
        assert!(pcapkit::pcapng::Reader::new(input).any(|block| block.is_err()));
    }
}
