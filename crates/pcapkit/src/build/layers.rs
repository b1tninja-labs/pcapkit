//! The layers and how each writes its header.

use super::Error;
use crate::link::{self, MacAddr, TagKind, ethertype};
use crate::net::tcp::Control;
use crate::net::{csum, icmp4, icmp6, ip4, ip6, protocol, tcp, udp};

/// The protocol number of IPv4 carried inside IP, and of IPv6 (IANA "Assigned Internet Protocol Numbers").
const PROTOCOL_IPV4: u8 = 4;
const PROTOCOL_IPV6: u8 = 41;

/// Largest VLAN identifier: twelve bits.
const MAX_VID: u16 = 0x0fff;

/// One layer of a frame. A `match` needs a wildcard arm: more layers are expected.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Layer {
    /// An Ethernet II header.
    Ethernet(Ethernet),
    /// One VLAN tag.
    Vlan(Vlan),
    /// An IPv4 header.
    Ipv4(Ipv4),
    /// An IPv6 fixed header.
    Ipv6(Ipv6),
    /// An IPv6 hop-by-hop options header.
    HopByHop(HopByHop),
    /// An IPv6 destination options header.
    DestinationOptions(DestinationOptions),
    /// An IPv6 routing header.
    Routing(Routing),
    /// An IPv6 fragment header.
    FragmentHeader(FragmentHeader),
    /// An authentication header, over IPv4 or IPv6.
    Auth(Auth),
    /// A UDP header.
    Udp(Udp),
    /// A TCP header.
    Tcp(Tcp),
    /// An `ICMPv4` header.
    Icmp4(Icmp4),
    /// An `ICMPv6` header.
    Icmp6(Icmp6),
    /// Octets written as they are.
    Payload(Vec<u8>),
}

macro_rules! into_layer {
    ($($name:ident)*) => {
        $(impl From<$name> for Layer {
            fn from(layer: $name) -> Self {
                Self::$name(layer)
            }
        })*
    };
}

into_layer!(Ethernet Vlan Ipv4 Ipv6 HopByHop DestinationOptions Routing FragmentHeader Auth Udp Tcp Icmp4 Icmp6);

/// An Ethernet II header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ethernet {
    /// Source address.
    pub source: MacAddr,
    /// Destination address.
    pub destination: MacAddr,
    /// The type or length field. `None` takes it from the next layer: IPv4, IPv6 or a VLAN tag.
    pub ether_type: Option<u16>,
}

impl Ethernet {
    /// A header from `source` to `destination`.
    #[must_use]
    pub const fn new(source: MacAddr, destination: MacAddr) -> Self {
        Self {
            source,
            destination,
            ether_type: None,
        }
    }
}

/// One VLAN tag. Its kind decides the tag protocol identifier, which is written by the layer ahead of it. Stack
/// tags by adding several.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vlan {
    /// C-Tag or S-Tag.
    pub kind: TagKind,
    /// Priority, 0 to 7.
    pub priority: u8,
    /// Drop eligibility indicator.
    pub drop_eligible: bool,
    /// VLAN identifier, 0 to 4095.
    pub vid: u16,
    /// The type field after the tag. `None` takes it from the next layer.
    pub ether_type: Option<u16>,
}

impl Vlan {
    /// A C-Tag of priority zero.
    #[must_use]
    pub const fn new(vid: u16) -> Self {
        Self {
            kind: TagKind::Customer,
            priority: 0,
            drop_eligible: false,
            vid,
            ether_type: None,
        }
    }

    /// An S-Tag of priority zero.
    #[must_use]
    pub const fn service(vid: u16) -> Self {
        let mut tag = Self::new(vid);
        tag.kind = TagKind::Service;
        tag
    }
}

/// An IPv4 header (RFC 791 3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ipv4 {
    /// Source address.
    pub source: [u8; 4],
    /// Destination address.
    pub destination: [u8; 4],
    /// The type-of-service octet.
    pub tos: u8,
    /// Identification.
    pub identification: u16,
    /// The reserved flag bit.
    pub reserved_flag: bool,
    /// Don't fragment.
    pub dont_fragment: bool,
    /// More fragments follow.
    pub more_fragments: bool,
    /// Fragment offset in units of eight octets, up to 8191.
    pub fragment_offset: u16,
    /// Time to live.
    pub ttl: u8,
    /// The options area, padded with zeros to a multiple of four octets; at most forty.
    pub options: Vec<u8>,
    /// Protocol. `None` takes it from the next layer.
    pub protocol: Option<u8>,
    /// Total Length. `None` is the header and everything inside it.
    pub total_length: Option<u16>,
    /// Internet Header Length in 32-bit words, 0 to 15. `None` is that of the header written.
    pub ihl: Option<u8>,
    /// Header checksum. `None` computes it over the header written.
    pub checksum: Option<u16>,
}

impl Ipv4 {
    /// A header with a time to live of 64 and everything else zero.
    #[must_use]
    pub const fn new(source: [u8; 4], destination: [u8; 4]) -> Self {
        Self {
            source,
            destination,
            tos: 0,
            identification: 0,
            reserved_flag: false,
            dont_fragment: false,
            more_fragments: false,
            fragment_offset: 0,
            ttl: 64,
            options: Vec::new(),
            protocol: None,
            total_length: None,
            ihl: None,
            checksum: None,
        }
    }

    /// Appends an option with its type and length octets. The one-octet options and malformed ones go into
    /// [`Ipv4::options`] directly.
    #[must_use]
    pub fn option(mut self, kind: u8, data: &[u8]) -> Self {
        push_option(&mut self.options, kind, data);
        self
    }
}

/// An IPv6 fixed header (RFC 8200 3). Extension headers are layers of their own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ipv6 {
    /// Source address.
    pub source: [u8; 16],
    /// Destination address.
    pub destination: [u8; 16],
    /// Traffic class.
    pub traffic_class: u8,
    /// Flow label, 20 bits.
    pub flow_label: u32,
    /// Hop limit.
    pub hop_limit: u8,
    /// Next header. `None` takes it from the next layer; with none it is 59, no next header.
    pub next_header: Option<u8>,
    /// Payload Length. `None` is everything inside the fixed header.
    pub payload_length: Option<u16>,
}

impl Ipv6 {
    /// A header with a hop limit of 64 and everything else zero.
    #[must_use]
    pub const fn new(source: [u8; 16], destination: [u8; 16]) -> Self {
        Self {
            source,
            destination,
            traffic_class: 0,
            flow_label: 0,
            hop_limit: 64,
            next_header: None,
            payload_length: None,
        }
    }
}

/// One option of a hop-by-hop or destination options header (RFC 8200 4.2). Pad1 cannot be stated as one: the
/// padding to a multiple of eight octets is added.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tlv {
    /// Option type.
    pub kind: u8,
    /// Option data, at most 255 octets unless [`Tlv::length`] is given.
    pub data: Vec<u8>,
    /// Opt Data Len. `None` is the length of the data.
    pub length: Option<u8>,
}

impl Tlv {
    /// An option whose length is that of its data.
    #[must_use]
    pub fn new(kind: u8, data: impl Into<Vec<u8>>) -> Self {
        Self {
            kind,
            data: data.into(),
            length: None,
        }
    }
}

macro_rules! options_header {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct $name {
            /// The options. The header is padded to a multiple of eight octets with Pad1 or `PadN`.
            pub options: Vec<Tlv>,
            /// Next header. `None` takes it from the next layer.
            pub next_header: Option<u8>,
            /// Hdr Ext Len, in units of eight octets after the first. `None` is that of the header written.
            pub length: Option<u8>,
        }

        impl $name {
            /// A header with no options: padding only.
            #[must_use]
            pub fn new() -> Self {
                Self::default()
            }

            /// Appends an option.
            #[must_use]
            pub fn option(mut self, kind: u8, data: impl Into<Vec<u8>>) -> Self {
                self.options.push(Tlv::new(kind, data));
                self
            }
        }
    };
}

options_header!(
    /// A hop-by-hop options header (RFC 8200 4.3).
    HopByHop
);
options_header!(
    /// A destination options header (RFC 8200 4.6).
    DestinationOptions
);

/// A routing header (RFC 8200 4.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Routing {
    /// Routing type.
    pub routing_type: u8,
    /// Segments Left.
    pub segments_left: u8,
    /// The type-specific data after Segments Left. With the four octets ahead of it the length must be a multiple of
    /// eight.
    pub data: Vec<u8>,
    /// Next header. `None` takes it from the next layer.
    pub next_header: Option<u8>,
    /// Hdr Ext Len. `None` is that of the header written.
    pub length: Option<u8>,
}

impl Routing {
    /// A routing header.
    #[must_use]
    pub fn new(routing_type: u8, segments_left: u8, data: impl Into<Vec<u8>>) -> Self {
        Self {
            routing_type,
            segments_left,
            data: data.into(),
            next_header: None,
            length: None,
        }
    }
}

/// A fragment header (RFC 8200 4.5). Nothing is cut up: the layers inside it are this fragment's data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FragmentHeader {
    /// Identification.
    pub id: u32,
    /// Fragment offset in units of eight octets, up to 8191.
    pub offset: u16,
    /// More fragments follow.
    pub more: bool,
    /// Next header. `None` takes it from the next layer.
    pub next_header: Option<u8>,
}

impl FragmentHeader {
    /// A fragment header.
    #[must_use]
    pub const fn new(id: u32, offset: u16, more: bool) -> Self {
        Self {
            id,
            offset,
            more,
            next_header: None,
        }
    }
}

/// An authentication header (RFC 4302 2). The integrity check value is written as given, never computed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Auth {
    /// Security parameters index.
    pub spi: u32,
    /// Sequence number.
    pub sequence: u32,
    /// Integrity check value, a multiple of four octets. Over IPv6 the whole header should be a multiple of eight
    /// (RFC 4302 2.2), which is not enforced.
    pub icv: Vec<u8>,
    /// Next header. `None` takes it from the next layer.
    pub next_header: Option<u8>,
    /// Payload Len, in 32-bit words minus two. `None` is that of the header written.
    pub length: Option<u8>,
}

impl Auth {
    /// An authentication header.
    #[must_use]
    pub fn new(spi: u32, sequence: u32, icv: impl Into<Vec<u8>>) -> Self {
        Self {
            spi,
            sequence,
            icv: icv.into(),
            next_header: None,
            length: None,
        }
    }
}

/// A UDP header (RFC 768).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Udp {
    /// Source port.
    pub source_port: u16,
    /// Destination port.
    pub destination_port: u16,
    /// UDP Length. `None` is the header and everything inside it.
    pub length: Option<u16>,
    /// Checksum. `None` computes it; `Some(0)` says there is none, which is invalid over IPv6.
    pub checksum: Option<u16>,
}

impl Udp {
    /// A header between two ports.
    #[must_use]
    pub const fn new(source_port: u16, destination_port: u16) -> Self {
        Self {
            source_port,
            destination_port,
            length: None,
            checksum: None,
        }
    }
}

/// An `ICMPv4` header of eight octets (RFC 792). What follows it, such as echo data or a quoted datagram, is the layers
/// inside.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Icmp4 {
    /// Type.
    pub message_type: u8,
    /// Code.
    pub code: u8,
    /// The second word, whose meaning depends on the type: identifier and sequence number of an echo, the MTU or
    /// pointer of an error, otherwise unused.
    pub rest: [u8; 4],
    /// Checksum. `None` computes it.
    pub checksum: Option<u16>,
}

impl Icmp4 {
    /// A header with a zero second word.
    #[must_use]
    pub const fn new(message_type: u8, code: u8) -> Self {
        Self {
            message_type,
            code,
            rest: [0; 4],
            checksum: None,
        }
    }

    /// Echo.
    #[must_use]
    pub const fn echo(identifier: u16, sequence: u16) -> Self {
        let [a, b] = identifier.to_be_bytes();
        let [c, d] = sequence.to_be_bytes();
        let mut header = Self::new(icmp4::ECHO, 0);
        header.rest = [a, b, c, d];
        header
    }

    /// Echo Reply.
    #[must_use]
    pub const fn echo_reply(identifier: u16, sequence: u16) -> Self {
        let mut header = Self::echo(identifier, sequence);
        header.message_type = icmp4::ECHO_REPLY;
        header
    }
}

/// An `ICMPv6` header of eight octets (RFC 4443 2.1, 4). What follows it, such as echo data or a quoted datagram, is the layers
/// inside.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Icmp6 {
    /// Type.
    pub message_type: u8,
    /// Code.
    pub code: u8,
    /// The second word, whose meaning depends on the type: identifier and sequence number of an echo, the MTU or
    /// pointer of an error, otherwise unused.
    pub rest: [u8; 4],
    /// Checksum. `None` computes it.
    pub checksum: Option<u16>,
}

impl Icmp6 {
    /// A header with a zero second word.
    #[must_use]
    pub const fn new(message_type: u8, code: u8) -> Self {
        Self {
            message_type,
            code,
            rest: [0; 4],
            checksum: None,
        }
    }

    /// Echo Request.
    #[must_use]
    pub const fn echo(identifier: u16, sequence: u16) -> Self {
        let [a, b] = identifier.to_be_bytes();
        let [c, d] = sequence.to_be_bytes();
        let mut header = Self::new(icmp6::ECHO_REQUEST, 0);
        header.rest = [a, b, c, d];
        header
    }

    /// Echo Reply.
    #[must_use]
    pub const fn echo_reply(identifier: u16, sequence: u16) -> Self {
        let mut header = Self::echo(identifier, sequence);
        header.message_type = icmp6::ECHO_REPLY;
        header
    }
}

/// A TCP header (RFC 9293 3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tcp {
    /// Source port.
    pub source_port: u16,
    /// Destination port.
    pub destination_port: u16,
    /// Sequence number.
    pub sequence: u32,
    /// Acknowledgment number.
    pub acknowledgment: u32,
    /// The four reserved bits, 0 to 15.
    pub reserved: u8,
    /// Control bits.
    pub control: Control,
    /// Window.
    pub window: u16,
    /// Urgent pointer.
    pub urgent: u16,
    /// The options area, padded with zeros to a multiple of four octets; at most forty.
    pub options: Vec<u8>,
    /// Data Offset in 32-bit words, 0 to 15. `None` is that of the header written.
    pub data_offset: Option<u8>,
    /// Checksum. `None` computes it.
    pub checksum: Option<u16>,
}

impl Tcp {
    /// A header between two ports, with no control bit set and a window of 65535.
    #[must_use]
    pub const fn new(source_port: u16, destination_port: u16) -> Self {
        Self {
            source_port,
            destination_port,
            sequence: 0,
            acknowledgment: 0,
            reserved: 0,
            control: Control(0),
            window: u16::MAX,
            urgent: 0,
            options: Vec::new(),
            data_offset: None,
            checksum: None,
        }
    }

    /// Appends an option with its kind and length octets. The one-octet options and malformed ones go into
    /// [`Tcp::options`] directly.
    #[must_use]
    pub fn option(mut self, kind: u8, data: &[u8]) -> Self {
        push_option(&mut self.options, kind, data);
        self
    }

    /// Appends a maximum segment size option (RFC 9293 3.2).
    #[must_use]
    pub fn mss(self, size: u16) -> Self {
        self.option(2, &size.to_be_bytes())
    }

    /// Appends a window scale option (RFC 7323 2.2).
    #[must_use]
    pub fn window_scale(self, shift: u8) -> Self {
        self.option(3, &[shift])
    }

    /// Appends a timestamps option (RFC 7323 3.2).
    #[must_use]
    pub fn timestamps(self, value: u32, echo_reply: u32) -> Self {
        let mut data = [0; 8];
        data[..4].copy_from_slice(&value.to_be_bytes());
        data[4..].copy_from_slice(&echo_reply.to_be_bytes());
        self.option(8, &data)
    }
}

/// Kind, length and data, as IPv4 and TCP options are laid out. Data too long for the length octet is far past the
/// forty octets an options area holds, so `build` refuses it.
fn push_option(area: &mut Vec<u8>, kind: u8, data: &[u8]) {
    let length = u8::try_from(data.len() + 2).unwrap_or(u8::MAX);
    area.extend_from_slice(&[kind, length]);
    area.extend_from_slice(data);
}

/// The type field that announces `next`, or the error for a type that has to be given.
fn ether_type(given: Option<u16>, next: Option<&Layer>, at: usize) -> Result<u16, Error> {
    given.map_or_else(
        || match next {
            Some(Layer::Ipv4(_)) => Ok(ethertype::IPV4),
            Some(Layer::Ipv6(_)) => Ok(ethertype::IPV6),
            Some(Layer::Vlan(tag)) => Ok(match tag.kind {
                TagKind::Customer => ethertype::C_TAG,
                TagKind::Service => ethertype::S_TAG,
            }),
            _ => Err(Error::UnknownEtherType { layer: at }),
        },
        Ok,
    )
}

/// The protocol number that announces `next`. `end` is the number where nothing follows.
fn ip_protocol(
    given: Option<u8>,
    next: Option<&Layer>,
    end: Option<u8>,
    at: usize,
) -> Result<u8, Error> {
    if let Some(given) = given {
        return Ok(given);
    }
    let found = match next {
        None => end,
        Some(Layer::Ipv4(_)) => Some(PROTOCOL_IPV4),
        Some(Layer::Ipv6(_)) => Some(PROTOCOL_IPV6),
        Some(Layer::HopByHop(_)) => Some(protocol::HOP_BY_HOP),
        Some(Layer::DestinationOptions(_)) => Some(protocol::DESTINATION_OPTIONS),
        Some(Layer::Routing(_)) => Some(protocol::IPV6_ROUTE),
        Some(Layer::FragmentHeader(_)) => Some(protocol::IPV6_FRAGMENT),
        Some(Layer::Auth(_)) => Some(protocol::AH),
        Some(Layer::Udp(_)) => Some(protocol::UDP),
        Some(Layer::Tcp(_)) => Some(protocol::TCP),
        Some(Layer::Icmp4(_)) => Some(protocol::ICMP),
        Some(Layer::Icmp6(_)) => Some(protocol::ICMPV6),
        Some(Layer::Ethernet(_) | Layer::Vlan(_) | Layer::Payload(_)) => None,
    };
    found.ok_or(Error::UnknownProtocol { layer: at })
}

/// Appends the header of `layer` to `out`. `inner` is the number of octets that will follow it. A transport or ICMP
/// checksum that is not given is left zero for the caller to fill in.
pub(super) fn encode(
    layer: &Layer,
    at: usize,
    next: Option<&Layer>,
    inner: usize,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    // An extension header or the payload of one may be all there is: 59 says nothing follows.
    let extension_next = |given| ip_protocol(given, next, Some(protocol::NO_NEXT_HEADER), at);
    match layer {
        Layer::Ethernet(eth) => {
            let kind = ether_type(eth.ether_type, next, at)?;
            out.extend_from_slice(&eth.destination.0);
            out.extend_from_slice(&eth.source.0);
            out.extend_from_slice(&kind.to_be_bytes());
        }
        Layer::Vlan(tag) => {
            fits(at, "VLAN priority", tag.priority.into(), 7)?;
            fits(at, "VLAN identifier", tag.vid.into(), MAX_VID.into())?;
            let control =
                u16::from(tag.priority) << 13 | u16::from(tag.drop_eligible) << 12 | tag.vid;
            let kind = ether_type(tag.ether_type, next, at)?;
            out.reserve(link::TAG_LEN);
            out.extend_from_slice(&control.to_be_bytes());
            out.extend_from_slice(&kind.to_be_bytes());
        }
        Layer::Ipv4(ip) => ipv4(ip, at, next, inner, out)?,
        Layer::Ipv6(ip) => {
            let header = ip6::Header {
                traffic_class: ip.traffic_class,
                flow_label: ip.flow_label,
                payload_length: length16(ip.payload_length, inner, at)?,
                next_header: extension_next(ip.next_header)?,
                hop_limit: ip.hop_limit,
                src: ip.source,
                dst: ip.destination,
            };
            header.encode(out).map_err(Error::Ipv6)?;
        }
        Layer::HopByHop(h) => {
            let next_header = extension_next(h.next_header)?;
            options_header(&h.options, next_header, h.length, at, out)?;
        }
        Layer::DestinationOptions(h) => {
            let next_header = extension_next(h.next_header)?;
            options_header(&h.options, next_header, h.length, at, out)?;
        }
        Layer::Routing(h) => {
            out.extend_from_slice(&[extension_next(h.next_header)?, 0]);
            out.extend_from_slice(&[h.routing_type, h.segments_left]);
            out.extend_from_slice(&h.data);
            extension_length(h.length, at, out)?;
        }
        Layer::FragmentHeader(h) => {
            fits(at, "fragment offset", h.offset.into(), 0x1fff)?;
            let word = h.offset << 3 | u16::from(h.more);
            out.extend_from_slice(&[extension_next(h.next_header)?, 0]);
            out.extend_from_slice(&word.to_be_bytes());
            out.extend_from_slice(&h.id.to_be_bytes());
        }
        Layer::Auth(h) => {
            let len = 12 + h.icv.len();
            if len % 4 != 0 {
                return Err(Error::Misaligned { layer: at, len });
            }
            let length = match h.length {
                Some(length) => length,
                None => u8::try_from(len / 4 - 2).map_err(|_| Error::TooLong { layer: at, len })?,
            };
            let next_header = ip_protocol(h.next_header, next, Some(protocol::NO_NEXT_HEADER), at)?;
            out.extend_from_slice(&[next_header, length, 0, 0]);
            out.extend_from_slice(&h.spi.to_be_bytes());
            out.extend_from_slice(&h.sequence.to_be_bytes());
            out.extend_from_slice(&h.icv);
        }
        Layer::Udp(h) => {
            let length = length16(h.length, udp::HEADER_LEN + inner, at)?;
            out.extend_from_slice(&h.source_port.to_be_bytes());
            out.extend_from_slice(&h.destination_port.to_be_bytes());
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(&h.checksum.unwrap_or(0).to_be_bytes());
        }
        Layer::Tcp(h) => tcp_header(h, at, out)?,
        Layer::Icmp4(h) => icmp_header(h.message_type, h.code, h.checksum, h.rest, out),
        Layer::Icmp6(h) => icmp_header(h.message_type, h.code, h.checksum, h.rest, out),
        Layer::Payload(bytes) => out.extend_from_slice(bytes),
    }
    Ok(())
}

fn icmp_header(kind: u8, code: u8, checksum: Option<u16>, rest: [u8; 4], out: &mut Vec<u8>) {
    out.extend_from_slice(&[kind, code]);
    out.extend_from_slice(&checksum.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&rest);
}

fn fits(layer: usize, field: &'static str, value: u32, max: u32) -> Result<(), Error> {
    if value > max {
        return Err(Error::OutOfRange {
            layer,
            field,
            value,
        });
    }
    Ok(())
}

/// A 16-bit length field: the given value, or `actual` where it fits.
fn length16(given: Option<u16>, actual: usize, layer: usize) -> Result<u16, Error> {
    given.map_or_else(
        || u16::try_from(actual).map_err(|_| Error::TooLong { layer, len: actual }),
        Ok,
    )
}

/// The options area of a header padded to a multiple of four octets.
fn padded_options(options: &[u8], layer: usize) -> Result<Vec<u8>, Error> {
    // The same forty octets for IPv4 and TCP: sixty of header less the fixed twenty.
    if options.len() > tcp::MAX_HEADER_LEN - tcp::MIN_HEADER_LEN {
        return Err(Error::OptionsTooLong {
            layer,
            len: options.len(),
        });
    }
    let mut area = options.to_vec();
    area.resize(area.len().next_multiple_of(4), 0);
    Ok(area)
}

fn ipv4(
    ip: &Ipv4,
    at: usize,
    next: Option<&Layer>,
    inner: usize,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    let mut raw = vec![0; ip4::MIN_HEADER_LEN];
    raw.extend(padded_options(&ip.options, at)?);
    let total_length = length16(ip.total_length, raw.len() + inner, at)?;
    let ihl = ip.ihl.map_or_else(|| raw.len() / 4, usize::from);
    fits(at, "IHL", u32::try_from(ihl).unwrap_or(u32::MAX), 15)?;
    // The encoder refuses a Total Length below the header, which a malformed packet may want, so it is given a
    // sound one and the fields it will not take are written over.
    let header = ip4::Header {
        raw: &raw,
        tos: ip.tos,
        total_length: u16::try_from(raw.len()).unwrap_or(u16::MAX),
        identification: ip.identification,
        reserved_flag: ip.reserved_flag,
        dont_fragment: ip.dont_fragment,
        more_fragments: ip.more_fragments,
        fragment_offset: ip.fragment_offset,
        ttl: ip.ttl,
        protocol: ip_protocol(ip.protocol, next, None, at)?,
        checksum: 0,
        src: ip.source,
        dst: ip.destination,
    };
    let start = out.len();
    header.encode(out).map_err(Error::Ipv4)?;
    let header = &mut out[start..];
    header[0] = 0x40 | u8::try_from(ihl).unwrap_or(0x0f);
    header[2..4].copy_from_slice(&total_length.to_be_bytes());
    header[10..12].fill(0);
    let checksum = ip.checksum.unwrap_or_else(|| !csum::sum(header));
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
    Ok(())
}

/// A hop-by-hop or destination options header.
fn options_header(
    options: &[Tlv],
    next_header: u8,
    length: Option<u8>,
    at: usize,
    out: &mut Vec<u8>,
) -> Result<(), Error> {
    out.extend_from_slice(&[next_header, 0]);
    for option in options {
        let len = match option.length {
            Some(len) => len,
            None => u8::try_from(option.data.len()).map_err(|_| Error::TooLong {
                layer: at,
                len: option.data.len(),
            })?,
        };
        out.extend_from_slice(&[option.kind, len]);
        out.extend_from_slice(&option.data);
    }
    // Pad1 for one octet, PadN for more (RFC 8200 4.2).
    match out.len().next_multiple_of(8) - out.len() {
        0 => {}
        1 => out.push(0),
        pad => {
            let start = out.len();
            out.resize(start + pad, 0);
            out[start] = 1;
            out[start + 1] = u8::try_from(pad - 2).unwrap_or(0);
        }
    }
    extension_length(length, at, out)
}

/// Writes Hdr Ext Len into a finished extension header, which `out` holds alone.
fn extension_length(given: Option<u8>, at: usize, out: &mut [u8]) -> Result<(), Error> {
    let len = out.len();
    if len % 8 != 0 {
        return Err(Error::Misaligned { layer: at, len });
    }
    out[1] = match given {
        Some(length) => length,
        None => u8::try_from(len / 8 - 1).map_err(|_| Error::TooLong { layer: at, len })?,
    };
    Ok(())
}

fn tcp_header(h: &Tcp, at: usize, out: &mut Vec<u8>) -> Result<(), Error> {
    let options = padded_options(&h.options, at)?;
    let words = (tcp::MIN_HEADER_LEN + options.len()) / 4;
    let offset = h
        .data_offset
        .unwrap_or_else(|| u8::try_from(words).unwrap_or(u8::MAX));
    fits(at, "data offset", offset.into(), 15)?;
    fits(at, "reserved bits", h.reserved.into(), 15)?;
    out.extend_from_slice(&h.source_port.to_be_bytes());
    out.extend_from_slice(&h.destination_port.to_be_bytes());
    out.extend_from_slice(&h.sequence.to_be_bytes());
    out.extend_from_slice(&h.acknowledgment.to_be_bytes());
    out.extend_from_slice(&[offset << 4 | h.reserved, h.control.0]);
    out.extend_from_slice(&h.window.to_be_bytes());
    out.extend_from_slice(&h.checksum.unwrap_or(0).to_be_bytes());
    out.extend_from_slice(&h.urgent.to_be_bytes());
    out.extend(options);
    Ok(())
}
