//! The IPv6 header and its extension-header chain (RFC 8200 3 and 4), with fragment recognition.

use super::{Error, Flags, Fragment, FragmentSpan, Layer, array, be16, be32, protocol, tcp, udp};

/// Length of the fixed header.
pub const HEADER_LEN: usize = 40;

/// Most extension headers walked in one packet. RFC 8200 4.1 asks a node to accept any number, so
/// this cap is the library's own, more than twice the seven headers of the recommended order.
pub const MAX_EXT_HEADERS: usize = 16;

/// Largest payload of a reassembled datagram (RFC 8200 4.5).
pub const MAX_REASSEMBLED_LEN: u32 = 65_535;

const FRAGMENT_HEADER_LEN: usize = 8;

/// The fields of the fixed header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Traffic class.
    pub traffic_class: u8,
    /// Flow label (20 bits).
    pub flow_label: u32,
    /// Payload length as stated, extension headers included.
    pub payload_length: u16,
    /// Type of the first header after this one.
    pub next_header: u8,
    /// Hop limit.
    pub hop_limit: u8,
    /// Source address.
    pub src: [u8; 16],
    /// Destination address.
    pub dst: [u8; 16],
}

/// Decodes the fixed header alone and returns it with every octet after it.
///
/// [`parse`] can fail on the extension chain; this still gives the addresses of such a packet.
///
/// # Errors
///
/// Fails when fewer than forty octets are given or the version is not 6.
pub fn parse_header(bytes: &[u8]) -> Result<(Header, &[u8]), Error> {
    if let Some(&first) = bytes.first() {
        if first >> 4 != 6 {
            return Err(Error::BadVersion { found: first >> 4 });
        }
    }
    if bytes.len() < HEADER_LEN {
        return Err(Error::Truncated {
            layer: Layer::Ip6,
            need: HEADER_LEN,
            have: bytes.len(),
        });
    }
    let word = be32(bytes, 0);
    let header = Header {
        traffic_class: bytes[0] << 4 | bytes[1] >> 4,
        flow_label: word & 0x000f_ffff,
        payload_length: be16(bytes, 4),
        next_header: bytes[6],
        hop_limit: bytes[7],
        src: array(bytes, 8),
        dst: array(bytes, 24),
    };
    Ok((header, &bytes[HEADER_LEN..]))
}

/// One extension header of a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExtHeader<'a> {
    /// Which header this is: the next-header value that announced it.
    pub kind: u8,
    /// The next-header value it carries.
    pub next_header: u8,
    /// The whole header, its first two octets included.
    pub data: &'a [u8],
}

impl<'a> ExtHeader<'a> {
    /// The type-length-value options of a hop-by-hop or destination options header, padding
    /// excluded. Other headers have none.
    #[must_use]
    pub fn options(&self) -> Options<'a> {
        let has_options = matches!(
            self.kind,
            protocol::HOP_BY_HOP | protocol::DESTINATION_OPTIONS
        );
        Options {
            rest: if has_options { &self.data[2..] } else { &[] },
        }
    }
}

/// One option of a hop-by-hop or destination options header (RFC 8200 4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ip6Option<'a> {
    /// The option type, whose top two bits say what to do when it is unknown.
    pub kind: u8,
    /// The option data.
    pub data: &'a [u8],
}

/// Iterator over the options of one extension header.
#[derive(Clone, Debug)]
pub struct Options<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for Options<'a> {
    type Item = Ip6Option<'a>;

    fn next(&mut self) -> Option<Ip6Option<'a>> {
        next_tlv(&mut self.rest, &mut Flags::default())
    }
}

/// The next option that is not padding. Pad1 is one octet of type zero; every other option has a
/// length that counts only its data.
fn next_tlv<'a>(rest: &mut &'a [u8], flags: &mut Flags) -> Option<Ip6Option<'a>> {
    loop {
        let area: &'a [u8] = rest;
        let (&kind, tail) = area.split_first()?;
        if kind == 0 {
            *rest = tail;
            continue;
        }
        *rest = &[];
        let option = tail
            .split_first()
            .and_then(|(&len, data)| data.split_at_checked(usize::from(len)));
        let Some((data, after)) = option else {
            flags.insert(Flags::OPTION_OVERRUN);
            return None;
        };
        *rest = after;
        if kind != 1 {
            return Some(Ip6Option { kind, data });
        }
    }
}

/// Iterator over the extension headers of a parsed packet.
#[derive(Clone, Debug)]
pub struct ExtHeaders<'a> {
    kind: u8,
    rest: &'a [u8],
}

impl<'a> Iterator for ExtHeaders<'a> {
    type Item = ExtHeader<'a>;

    fn next(&mut self) -> Option<ExtHeader<'a>> {
        let len = header_len(self.kind, self.rest)?;
        let (data, rest) = self.rest.split_at_checked(len)?;
        let header = ExtHeader {
            kind: self.kind,
            next_header: data[0],
            data,
        };
        self.kind = data[0];
        self.rest = rest;
        Some(header)
    }
}

/// Whether the next-header value announces a header this walk steps over.
const fn is_extension(kind: u8) -> bool {
    matches!(
        kind,
        protocol::HOP_BY_HOP
            | protocol::IPV6_ROUTE
            | protocol::IPV6_FRAGMENT
            | protocol::DESTINATION_OPTIONS
    )
}

/// The length of the extension header of type `kind` at the start of `bytes`, or `None` when
/// `kind` is not one or its length octet is missing. The result is never below eight.
fn header_len(kind: u8, bytes: &[u8]) -> Option<usize> {
    if !is_extension(kind) {
        None
    } else if kind == protocol::IPV6_FRAGMENT {
        Some(FRAGMENT_HEADER_LEN)
    } else {
        bytes.get(1).map(|&n| (usize::from(n) + 1) * 8)
    }
}

/// A decoded IPv6 packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    /// The fixed header.
    pub header: Header,
    /// The extension headers walked, as one slice.
    pub extensions: &'a [u8],
    /// The protocol after the last walked header. For a fragment with a non-zero offset it is the
    /// fragment header's next-header value, and `payload` is fragment data.
    pub upper_protocol: u8,
    /// The octets after the walked headers, up to the payload length or the end of the input.
    pub payload: &'a [u8],
    /// The fragment header, atomic ones included.
    pub fragment: Option<Fragment>,
    /// "Segments left" of a routing header; non-zero means `header.dst` is not the final
    /// destination.
    pub segments_left: u8,
    /// Anomalies of this layer.
    pub flags: Flags,
}

impl<'a> Packet<'a> {
    /// The extension headers in order.
    #[must_use]
    pub fn extension_headers(&self) -> ExtHeaders<'a> {
        ExtHeaders {
            kind: self.header.next_header,
            rest: self.extensions,
        }
    }

    /// What identifies the datagram a fragment belongs to (RFC 8200 4.5): source, destination and
    /// identification. `None` for a packet that is not a fragment.
    #[must_use]
    pub fn fragment_key(&self) -> Option<([u8; 16], [u8; 16], u32)> {
        self.fragment
            .filter(|f| !f.is_atomic())
            .map(|f| (self.header.src, self.header.dst, f.id))
    }

    /// The octets of the fragmentable part this fragment states it carries.
    #[must_use]
    pub fn fragment_span(&self) -> Option<FragmentSpan> {
        let fragment = self.fragment.filter(|f| !f.is_atomic())?;
        let mut before = 0;
        for ext in self.extension_headers() {
            before += ext.data.len();
            if ext.kind == protocol::IPV6_FRAGMENT {
                break;
            }
        }
        let len = usize::from(self.header.payload_length).saturating_sub(before);
        Some(FragmentSpan {
            start: fragment.byte_offset(),
            len: u32::try_from(len).unwrap_or(u32::MAX),
        })
    }
}

/// What the walk has seen so far.
#[derive(Default)]
struct Walk {
    count: usize,
    last_rank: u8,
    routing: u8,
    destination: u8,
    fragment: Option<Fragment>,
    segments_left: u8,
    flags: Flags,
}

impl Walk {
    /// Flags deviations from the order RFC 8200 4.1 recommends.
    fn order(&mut self, kind: u8) {
        let (rank, repeated) = match kind {
            protocol::DESTINATION_OPTIONS => {
                self.destination = self.destination.saturating_add(1);
                let late = self.routing > 0 || self.fragment.is_some();
                (if late { 4 } else { 1 }, self.destination > 2)
            }
            protocol::IPV6_ROUTE => {
                self.routing = self.routing.saturating_add(1);
                (2, self.routing > 1)
            }
            protocol::IPV6_FRAGMENT => (3, self.fragment.is_some()),
            _ => (0, false),
        };
        if repeated || rank < self.last_rank {
            self.flags.insert(Flags::EXT_ORDER);
        }
        self.last_rank = rank;
    }

    fn options(&mut self, data: &[u8]) {
        let mut rest = &data[2..];
        while let Some(option) = next_tlv(&mut rest, &mut self.flags) {
            if option.kind >> 6 != 0 {
                self.flags.insert(Flags::UNRECOGNISED_OPTION_ACTION);
            }
        }
    }

    /// Records a fragment header. `before` is the length of the extension headers ahead of it and
    /// `stated` the payload length of the packet.
    fn fragment(&mut self, data: &[u8], before: usize, stated: usize) {
        let word = be16(data, 2);
        let fragment = Fragment {
            id: be32(data, 4),
            offset: word >> 3,
            more: word & 1 != 0,
        };
        if data[1] != 0 || word & 0b110 != 0 {
            self.flags.insert(Flags::RESERVED_BITS);
        }
        if !fragment.is_atomic() {
            self.flags.insert(Flags::FRAGMENT);
            let data_len = stated.saturating_sub(before + FRAGMENT_HEADER_LEN);
            if fragment.more && data_len % 8 != 0 {
                self.flags.insert(Flags::MISALIGNED_FRAGMENT);
            }
            let end = before + fragment.byte_offset() as usize + data_len;
            if end > MAX_REASSEMBLED_LEN as usize {
                self.flags.insert(Flags::FRAGMENT_OVERFLOW);
            }
        }
        // A later atomic header says nothing about a datagram an earlier one has already cut up.
        if !fragment.is_atomic() || self.fragment.is_none_or(Fragment::is_atomic) {
            self.fragment = Some(fragment);
        }
    }
}

/// Decodes the IPv6 packet at the start of `bytes` and walks its extension headers.
///
/// The walk ends at the first next-header value that is not a hop-by-hop, routing, fragment or
/// destination options header, or at the fragment header of a fragment with a non-zero offset.
///
/// # Errors
///
/// Fails on a bad fixed header, a jumbogram, a hop-by-hop header that is not first, more than
/// [`MAX_EXT_HEADERS`] headers, or an extension header that is cut short. A first fragment whose
/// chain is cut short is not an error: it sets [`Flags::INCOMPLETE_HEADER_CHAIN`].
pub fn parse(bytes: &[u8]) -> Result<Packet<'_>, Error> {
    let (header, after) = parse_header(bytes)?;
    let stated = usize::from(header.payload_length);
    if stated == 0 && header.next_header == protocol::HOP_BY_HOP && !after.is_empty() {
        return Err(Error::UnsupportedJumbogram);
    }
    let mut walk = Walk::default();
    if stated > after.len() {
        walk.flags.insert(Flags::TRUNCATED);
    }
    let area = &after[..stated.min(after.len())];

    let mut kind = header.next_header;
    let mut at = 0;
    let mut cut = false;
    while is_extension(kind) {
        if kind == protocol::HOP_BY_HOP && walk.count != 0 {
            return Err(Error::HopByHopMisplaced);
        }
        if walk.count == MAX_EXT_HEADERS {
            return Err(Error::ChainTooDeep);
        }
        let rest = &area[at..];
        let need = header_len(kind, rest).unwrap_or(2);
        let Some(data) = rest.get(..need) else {
            if walk.fragment.is_some_and(|f| f.more) {
                cut = true;
                break;
            }
            return Err(Error::Truncated {
                layer: Layer::Ip6Extension,
                need,
                have: rest.len(),
            });
        };
        walk.count += 1;
        walk.order(kind);
        match kind {
            protocol::IPV6_FRAGMENT => walk.fragment(data, at, stated),
            protocol::IPV6_ROUTE => walk.segments_left = data[3],
            _ => walk.options(data),
        }
        kind = data[0];
        at += need;
        if walk.fragment.is_some_and(|f| f.offset != 0) {
            break;
        }
    }

    // A first fragment has to hold the chain through the upper-layer header (RFC 7112 5).
    if walk.fragment.is_some_and(|f| f.offset == 0 && f.more) {
        let minimum = match kind {
            protocol::TCP => tcp::MIN_HEADER_LEN,
            protocol::UDP => udp::HEADER_LEN,
            _ => 0,
        };
        let data_len = stated.saturating_sub(at);
        if data_len < minimum {
            walk.flags.insert(Flags::TINY_FRAGMENT);
            walk.flags.insert(Flags::INCOMPLETE_HEADER_CHAIN);
        }
        if cut {
            walk.flags.insert(Flags::INCOMPLETE_HEADER_CHAIN);
        }
    }

    Ok(Packet {
        header,
        extensions: &area[..at],
        upper_protocol: kind,
        payload: if cut { &[] } else { &area[at..] },
        fragment: walk.fragment,
        segments_left: walk.segments_left,
        flags: walk.flags,
    })
}
