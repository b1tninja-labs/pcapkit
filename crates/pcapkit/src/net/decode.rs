//! The layered view of one IP packet.

use super::{Error, Flags, Layer, be16, csum, icmp4, icmp6, ip4, ip6, protocol, tcp, udp};
use crate::limits::MAX_EXT_HEADERS;

/// The IP version a caller expects, for example from the link-layer protocol field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpVersion {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

/// The network layer that was decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network<'a> {
    /// An IPv4 packet.
    V4(ip4::Packet<'a>),
    /// An IPv6 packet.
    V6(ip6::Packet<'a>),
    /// An IPv6 packet of which only the fixed header could be decoded.
    V6Header(ip6::Header),
}

/// The transport layer that was decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport<'a> {
    /// A UDP datagram.
    Udp(udp::Datagram<'a>),
    /// A TCP segment.
    Tcp(tcp::Segment<'a>),
    /// An `ICMPv4` message, in an IPv4 packet.
    Icmp4(icmp4::Message<'a>),
    /// An `ICMPv6` message, in an IPv6 packet.
    Icmp6(icmp6::Message<'a>),
}

/// Everything decoded from one packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layered<'a> {
    /// The IP layer, unless its header could not be read.
    pub network: Option<Network<'a>>,
    /// UDP, TCP or ICMP, when the packet carries one whose header is present, directly or behind authentication
    /// headers (RFC 4302). ICMP is decoded only over its own IP version.
    pub transport: Option<Transport<'a>>,
    /// The innermost data decoded: the transport payload (for ICMP, [`icmp4::Message::payload`] or
    /// [`icmp6::Message::payload`]), else the IP payload, else the input.
    pub payload: &'a [u8],
    /// The anomalies of every layer.
    pub flags: Flags,
    /// What stopped the decoding early.
    pub error: Option<Error>,
}

impl Layered<'_> {
    /// The source and destination ports: those of [`Layered::transport`], or, when a UDP or TCP header is not all
    /// there because the capture cut the packet (or its IP length states more than a whole frame holds), its first
    /// four octets if those were captured. In that case `transport` is `None`, [`Layered::error`] says the header is
    /// truncated and [`Layered::flags`] holds [`Flags::TRUNCATED`] or [`Flags::BAD_LENGTH`]. An IP length that itself
    /// ends inside the header gives no ports. An ICMP message has no ports, whatever datagram it quotes.
    /// With an IPv4 Total Length of zero only [`Flags::TRUNCATED`] counts as a cut, which a caller of [`decode()`] has to
    /// set itself: that function does not know the frame's original length.
    #[must_use]
    pub fn ports(&self) -> Option<(u16, u16)> {
        match self.transport {
            Some(Transport::Udp(u)) => return Some((u.src_port, u.dst_port)),
            Some(Transport::Tcp(t)) => return Some((t.src_port, t.dst_port)),
            Some(Transport::Icmp4(_) | Transport::Icmp6(_)) => return None,
            None => {}
        }
        // A Total Length of zero is flagged BAD_LENGTH whatever the frame holds, so there the flag says nothing of a cut.
        let cut = self.flags.contains(Flags::TRUNCATED)
            || (self.flags.contains(Flags::BAD_LENGTH) && !lacks_total_length(self));
        let header_cut = matches!(
            self.error,
            Some(Error::Truncated {
                layer: Layer::Udp | Layer::Tcp,
                ..
            })
        );
        if !(cut && header_cut) {
            return None;
        }
        let start = upper(self)?.1.first_chunk::<4>()?;
        Some((be16(start, 0), be16(start, 2)))
    }
}

/// Whether an IPv4 header was read whose Total Length is zero, so that it cannot say the packet was cut.
pub(crate) fn lacks_total_length(layered: &Layered<'_>) -> bool {
    matches!(layered.network, Some(Network::V4(p)) if p.header.total_length == 0)
}

/// The protocol of the upper layer and its octets, behind any authentication headers. `None` for a later fragment,
/// whose data is no header, and for a packet whose IP header was not read.
pub(crate) fn upper<'a>(layered: &Layered<'a>) -> Option<(u8, &'a [u8])> {
    let (number, payload, fragment, v6) = match layered.network? {
        Network::V4(p) => (p.header.protocol, p.payload, p.fragment, false),
        Network::V6(p) => (p.upper_protocol, p.payload, p.fragment, true),
        Network::V6Header(_) => return None,
    };
    if fragment.is_some_and(|f| f.offset != 0) {
        return None;
    }
    let found = behind_ah(number, payload, payload.len(), v6);
    Some((found.number, found.segment))
}

/// Where a walk over authentication headers ended.
struct Upper<'a> {
    number: u8,
    segment: &'a [u8],
    /// The length of `segment` according to the IP header.
    stated: usize,
    /// A destination options header was stepped over behind an authentication header, unread.
    options_behind: bool,
    /// An authentication header is shorter than its fixed fields or longer than the IP payload.
    bad_length: bool,
}

/// Steps over the authentication headers at the start of `segment`, and in IPv6 the destination options headers that
/// may follow one (RFC 4302 3.1.1). Where a header cannot be stepped over, the walk ends at it. No more than
/// [`MAX_EXT_HEADERS`] headers are stepped over, so a hostile chain costs a bounded walk.
fn behind_ah(number: u8, segment: &[u8], stated: usize, v6: bool) -> Upper<'_> {
    /// The fixed fields: Next Header, Payload Len, Reserved, SPI and Sequence Number (RFC 4302 2).
    const AH_MIN_LEN: usize = 12;
    let mut at = Upper {
        number,
        segment,
        stated,
        options_behind: false,
        bad_length: false,
    };
    let mut passed_ah = false;
    for _ in 0..MAX_EXT_HEADERS {
        let options = v6 && passed_ah && at.number == protocol::DESTINATION_OPTIONS;
        if at.number != protocol::AH && !options {
            break;
        }
        let length = at.segment.get(1).map(|&n| usize::from(n));
        // Payload Len is in 32-bit words, minus two (RFC 4302 2.2); Hdr Ext Len in 64-bit words, minus one
        // (RFC 8200 4.6).
        let (need, least) = if options {
            (length.map_or(8, |n| (n + 1) * 8), 8)
        } else {
            (length.map_or(AH_MIN_LEN, |n| (n + 2) * 4), AH_MIN_LEN)
        };
        if need < least || need > at.stated {
            at.bad_length = true;
            break;
        }
        let Some((header, rest)) = at.segment.split_at_checked(need) else {
            break;
        };
        passed_ah |= !options;
        at.options_behind |= options;
        at.number = header[0];
        at.segment = rest;
        at.stated -= need;
    }
    at
}

/// Decodes an IP packet starting at its header. No checksum is verified.
///
/// UDP, TCP, `ICMPv4` (in IPv4) and `ICMPv6` (in IPv6) are decoded, also behind authentication headers (RFC 4302),
/// whose integrity check value is not verified.
///
/// An unfragmented IPv4 packet whose Total Length is zero, as captured on a sender that leaves segmentation to its
/// network adapter, is read to the end of `bytes` and flagged [`Flags::BAD_LENGTH`]; [`ip4::parse`] still refuses
/// it. Link-layer padding or an unstated frame check sequence in `bytes` is then taken for data.
///
/// Without a `hint` the version nibble chooses; with one, a different nibble is an error. This
/// never panics and never fails outright: what could be decoded is returned, and
/// [`Layered::error`] says why the rest was not.
#[must_use]
pub fn decode(bytes: &[u8], hint: Option<IpVersion>) -> Layered<'_> {
    run(bytes, hint, false)
}

/// Like [`decode`], and also verifies the IPv4 header checksum and the UDP, TCP or ICMP checksum.
///
/// A mismatch sets [`Flags::BAD_CHECKSUM`]. A transport checksum that cannot be checked (a
/// fragment, a short capture, a routing header whose final destination is not known, see
/// [`ip6::FinalDestination`], or a Home Address option that cannot be read, see
/// [`ip6::Packet::upper_layer_source`]) sets [`Flags::CHECKSUM_UNVERIFIABLE`].
///
/// An IPv4 packet with a source route still being followed is checked against the addresses of its
/// header; a mismatch there sets [`Flags::CHECKSUM_UNVERIFIABLE`], because no document read for
/// this crate says which destination its pseudo-header takes. `ICMPv4` has no pseudo-header, so a
/// mismatch there is [`Flags::BAD_CHECKSUM`] whatever the route.
#[must_use]
pub fn decode_verifying(bytes: &[u8], hint: Option<IpVersion>) -> Layered<'_> {
    run(bytes, hint, true)
}

fn run(bytes: &[u8], hint: Option<IpVersion>, verify: bool) -> Layered<'_> {
    let mut out = Layered {
        network: None,
        transport: None,
        payload: bytes,
        flags: Flags::EMPTY,
        error: None,
    };
    let nibble = bytes.first().map_or(0, |b| b >> 4);
    let version = hint.or(match nibble {
        4 => Some(IpVersion::V4),
        6 => Some(IpVersion::V6),
        _ => None,
    });
    match version {
        Some(IpVersion::V4) => v4(&mut out, bytes, verify),
        Some(IpVersion::V6) => v6(&mut out, bytes, verify),
        None => out.error = Some(Error::BadVersion { found: nibble }),
    }
    out
}

fn v4<'a>(out: &mut Layered<'a>, bytes: &'a [u8], verify: bool) {
    let packet = match ip4::parse_as(bytes, true) {
        Ok(packet) => packet,
        Err(error) => {
            out.error = Some(error);
            return;
        }
    };
    out.network = Some(Network::V4(packet));
    out.payload = packet.payload;
    out.flags = packet.flags;
    let header = packet.header;
    if verify && !header.checksum_ok() {
        out.flags.insert(Flags::BAD_CHECKSUM);
    }
    if packet.fragment.is_some_and(|f| f.offset != 0) {
        return;
    }
    // A zero Total Length states nothing: take what is there.
    let stated = usize::from(header.total_length)
        .checked_sub(header.raw.len())
        .unwrap_or(packet.payload.len());
    let found = behind_ah(header.protocol, packet.payload, stated, false);
    transport(out, &found);
    // A zero UDP checksum says none was generated (RFC 768): there is nothing to verify, cut or whole.
    if verify && !has_zero_udp_checksum(out) {
        // `ICMPv4` sums no address, so no route can make its checksum doubtful.
        let conclusive = !header.has_unfinished_source_route()
            || matches!(out.transport, Some(Transport::Icmp4(_)));
        check(out, conclusive, |transport| match transport {
            Transport::Udp(u) => {
                csum::udp_v4(header.src, header.dst, u.raw) != csum::Verdict::Invalid
            }
            Transport::Tcp(t) => {
                csum::verify_transport_v4(header.src, header.dst, protocol::TCP, t.raw)
            }
            Transport::Icmp4(m) => csum::verify(m.raw),
            // Never decoded from IPv4.
            Transport::Icmp6(_) => true,
        });
    }
}

fn v6<'a>(out: &mut Layered<'a>, bytes: &'a [u8], verify: bool) {
    let packet = match ip6::parse(bytes) {
        Ok(packet) => packet,
        Err(error) => {
            out.error = Some(error);
            if let Ok((header, rest)) = ip6::parse_header(bytes) {
                out.network = Some(Network::V6Header(header));
                // A zero length before a hop-by-hop header is a jumbogram's and bounds nothing.
                let stated = usize::from(header.payload_length);
                out.payload = if error == Error::UnsupportedJumbogram {
                    rest
                } else {
                    &rest[..stated.min(rest.len())]
                };
            }
            return;
        }
    };
    out.network = Some(Network::V6(packet));
    out.payload = packet.payload;
    out.flags = packet.flags;
    if packet.fragment.is_some_and(|f| f.offset != 0) {
        return;
    }
    let stated = usize::from(packet.header.payload_length).saturating_sub(packet.extensions.len());
    let found = behind_ah(packet.upper_protocol, packet.payload, stated, true);
    transport(out, &found);
    if verify && has_zero_udp_checksum(out) {
        // RFC 8200 8.1: a receiver discards it, so no source, destination, cut or fragment can redeem it. The
        // tunnel zero-checksum mode (RFC 6936) is not implemented.
        out.flags.insert(Flags::BAD_CHECKSUM);
    } else if verify && out.transport.is_some() {
        let Some(src) = packet.upper_layer_source() else {
            out.flags.insert(Flags::CHECKSUM_UNVERIFIABLE);
            return;
        };
        let (dst, conclusive) = match packet.final_destination() {
            ip6::FinalDestination::Address(dst) => (dst, true),
            ip6::FinalDestination::LastSegment(dst) => (dst, false),
            ip6::FinalDestination::Unknown => {
                out.flags.insert(Flags::CHECKSUM_UNVERIFIABLE);
                return;
            }
        };
        // Destination options behind an authentication header are not read, and could hold a Home Address.
        let conclusive = conclusive && !found.options_behind;
        check(out, conclusive, |transport| match transport {
            Transport::Udp(u) => csum::udp_v6(src, dst, u.raw) == csum::Verdict::Valid,
            Transport::Tcp(t) => csum::verify_transport_v6(src, dst, protocol::TCP, t.raw),
            Transport::Icmp6(m) => csum::verify_transport_v6(src, dst, protocol::ICMPV6, m.raw),
            // Never decoded from IPv6.
            Transport::Icmp4(_) => true,
        });
    }
}

fn has_zero_udp_checksum(out: &Layered<'_>) -> bool {
    matches!(&out.transport, Some(Transport::Udp(u)) if u.checksum == 0)
}

/// Decodes the transport header of a packet that is whole or a first fragment. `found.stated` is more than
/// `found.segment` holds when the capture is short.
fn transport<'a>(out: &mut Layered<'a>, found: &Upper<'a>) {
    let &Upper {
        number,
        segment,
        stated,
        ..
    } = found;
    let first_fragment = out.flags.contains(Flags::FRAGMENT);
    // A first fragment may well hold only the start of an authentication header.
    if found.bad_length && !first_fragment {
        out.flags.insert(Flags::BAD_LENGTH);
    }
    let v6 = matches!(out.network, Some(Network::V6(_)));
    // Where only part of the message is there, a length attribute beyond it says nothing.
    let partial = first_fragment || segment.len() < stated;
    let quoting = |mut flags: Flags| {
        if partial {
            flags.remove(Flags::ORIGINAL_LENGTH_OVERRUN);
        }
        flags
    };
    let parsed = match number {
        protocol::UDP => udp::parse(segment).map(|mut u| {
            // A UDP Length beyond the IP payload is wrong, and over a complete one not a short capture. A first
            // fragment holds only the start of the datagram, so there it is neither.
            if usize::from(u.length) > stated {
                if !out.flags.contains(Flags::TRUNCATED) {
                    u.flags.remove(Flags::TRUNCATED);
                }
                if !first_fragment {
                    u.flags.insert(Flags::BAD_LENGTH);
                }
            }
            (u.payload, u.flags, Transport::Udp(u))
        }),
        protocol::TCP => tcp::parse(segment).map(|t| (t.payload, t.flags, Transport::Tcp(t))),
        protocol::ICMP if !v6 => icmp4::parse(segment).map(|mut m| {
            m.flags = quoting(m.flags);
            (m.payload(), m.flags, Transport::Icmp4(m))
        }),
        protocol::ICMPV6 if v6 => icmp6::parse(segment).map(|mut m| {
            m.flags = quoting(m.flags);
            (m.payload(), m.flags, Transport::Icmp6(m))
        }),
        _ => return,
    };
    match parsed {
        Ok((payload, flags, decoded)) => {
            out.payload = payload;
            out.flags.insert(flags);
            out.transport = Some(decoded);
            if first_fragment {
                out.flags.insert(Flags::INCOMPLETE);
            }
        }
        Err(error) => out.error = Some(error),
    }
}

/// Applies a transport checksum test where the whole segment is there to be tested. `conclusive` says that the
/// pseudo-header is known, so that a mismatch proves the checksum bad.
fn check(out: &mut Layered<'_>, conclusive: bool, matches: impl FnOnce(&Transport<'_>) -> bool) {
    let Some(transport) = &out.transport else {
        return;
    };
    if out.flags.contains(Flags::FRAGMENT)
        || out.flags.contains(Flags::TRUNCATED)
        || out.flags.contains(Flags::BAD_LENGTH)
    {
        out.flags.insert(Flags::CHECKSUM_UNVERIFIABLE);
    } else if !matches(transport) {
        out.flags.insert(if conclusive {
            Flags::BAD_CHECKSUM
        } else {
            Flags::CHECKSUM_UNVERIFIABLE
        });
    }
}
