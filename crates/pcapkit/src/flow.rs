//! The flow view of a capture held in memory: one [`Packet`] per captured packet, whichever of the two file formats
//! it is in, with the link, network and transport layers decoded as far as they can be; a filter by port for
//! extracting fixtures; and conversion between the formats.
//!
//! Nothing is reassembled and nothing is sorted: packets come in file order, and a time that runs backwards is
//! flagged. The frame check sequence a file states (pcap header; pcapng `epb_flags`, else the interface's
//! `if_fcslen`) is set apart in [`Packet::fcs`], as [`crate::decode::layers`] does, so it is never read as data.
//! A fragment that overlaps or exactly repeats an earlier one seen on the same interface and VLANs is flagged by an
//! [`OverlapTracker`], whose caps and limits apply.
//!
//! ```
//! use pcapkit::flow::{self, PortFilter};
//! use pcapkit::pcap::{ByteOrder, Header, Resolution, Writer, linktype};
//!
//! let header = Header::new(ByteOrder::Little, Resolution::Micros, 65_535, linktype::ETHERNET)?;
//! let file = Writer::new(Vec::new(), header)?.into_inner();
//!
//! let mut ports = PortFilter::default();
//! ports.udp.insert(67);
//! for packet in flow::packets(&file)? {
//!     let packet = packet?;
//!     if ports.matches(&packet) {
//!         println!("{:?} {:?}", packet.time, packet.payload);
//!     }
//! }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

use crate::decode::split;
use crate::link::{self, Link, MacAddr};
use crate::net::overlap::{OverlapTracker, Scope};
use crate::net::{self, IpVersion, Layered, Network, Transport, protocol, tcp, udp};
use crate::{LinkType, Timestamp, pcap, pcapng};

/// A capture file format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// Classic pcap.
    Pcap,
    /// pcapng.
    Pcapng,
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pcap => "pcap",
            Self::Pcapng => "pcapng",
        })
    }
}

/// Tells the format from the first four octets, or `None` when they are neither.
#[must_use]
pub fn detect(input: &[u8]) -> Option<Format> {
    let first = *input.first_chunk::<4>()?;
    // The Section Header Block type reads the same in both byte orders.
    if u32::from_be_bytes(first) == pcapng::BLOCK_SECTION_HEADER {
        return Some(Format::Pcapng);
    }
    [u32::from_be_bytes(first), u32::from_le_bytes(first)]
        .iter()
        .any(|&magic| magic == pcap::MAGIC_MICROS || magic == pcap::MAGIC_NANOS)
        .then_some(Format::Pcap)
}

/// Why a capture could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input starts like neither format.
    Unrecognised,
    /// A fault in a pcap file.
    Pcap(pcap::Error),
    /// A fault in a pcapng file.
    Pcapng(pcapng::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unrecognised => f.write_str("not a pcap or pcapng file"),
            Self::Pcap(error) => error.fmt(f),
            Self::Pcapng(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

/// One end of a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Endpoint {
    /// The IP address.
    pub address: IpAddr,
    /// The UDP or TCP port, when the transport header was read.
    pub port: Option<u16>,
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.address, self.port) {
            (address, None) => address.fmt(f),
            (IpAddr::V4(address), Some(port)) => write!(f, "{address}:{port}"),
            (IpAddr::V6(address), Some(port)) => write!(f, "[{address}]:{port}"),
        }
    }
}

/// What a packet carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// UDP. The ports are absent for a later fragment or a header that could not be read.
    Udp,
    /// TCP, with the same reservation.
    Tcp,
    /// Another IP protocol number.
    Ip(u8),
    /// Not IP, or a packet whose IP header could not be read.
    Other,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Udp => f.write_str("UDP"),
            Self::Tcp => f.write_str("TCP"),
            Self::Ip(number) => write!(f, "IP-{number}"),
            Self::Other => f.write_str("other"),
        }
    }
}

/// Everything odd about one packet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent flags, not a state"
)]
pub struct Anomalies {
    /// Flags of the network and transport decoders.
    pub net: net::Flags,
    /// Why the link layer could not be read.
    pub link_error: Option<link::Error>,
    /// What stopped the network or transport decoder.
    pub net_error: Option<net::Error>,
    /// The captured length is above the original length (lenient reading).
    pub exceeds_original: bool,
    /// The captured length is above the snapshot length (lenient reading).
    pub exceeds_snaplen: bool,
    /// The file, or the packet's pcapng block, ended inside the packet (lenient reading).
    pub cut_short: bool,
    /// The record's sub-second field is a second or more, so there is no time (lenient reading of pcap).
    pub bad_timestamp: bool,
    /// The stated frame check sequence is longer than what follows the link header.
    pub fcs_overrun: bool,
    /// The time is before that of an earlier packet in the file.
    pub time_backwards: bool,
}

impl Anomalies {
    /// Whether there is nothing to report.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

impl fmt::Display for Anomalies {
    /// The anomalies, comma separated; nothing when there are none.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut separator = "";
        let mut item = |f: &mut fmt::Formatter<'_>, text: fmt::Arguments<'_>| {
            f.write_str(separator)?;
            separator = ", ";
            f.write_fmt(text)
        };
        for (set, name) in [
            (self.exceeds_original, "captured above original length"),
            (self.exceeds_snaplen, "captured above snapshot length"),
            (self.cut_short, "cut short"),
            (self.bad_timestamp, "bad timestamp"),
            (self.time_backwards, "time runs backwards"),
            (
                self.fcs_overrun,
                "frame check sequence longer than the frame",
            ),
        ] {
            if set {
                item(f, format_args!("{name}"))?;
            }
        }
        if !self.net.is_empty() {
            item(f, format_args!("{:?}", self.net))?;
        }
        if let Some(error) = self.link_error {
            item(f, format_args!("{error}"))?;
        }
        if let Some(error) = self.net_error {
            item(f, format_args!("{error}"))?;
        }
        Ok(())
    }
}

/// Which way a packet goes, seen from one machine's MAC address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// The machine sent it.
    Sent,
    /// It was addressed to the machine, or to a group (broadcast and multicast).
    Received,
    /// Neither.
    Other,
}

/// One captured packet. Every slice borrows from the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Packet<'a> {
    /// Position among the packets of the file, from 0.
    pub index: u64,
    /// Capture time, when the file gives one.
    pub time: Option<Timestamp>,
    /// The pcapng section, from 0; 0 in a pcap file.
    pub section: u64,
    /// The pcapng interface id within the section; 0 in a pcap file.
    pub interface: u32,
    /// The link type of that interface.
    pub link_type: LinkType,
    /// The length of the packet on the wire. `data` may be shorter.
    pub original_len: u32,
    /// The captured octets, frame check sequence included.
    pub data: &'a [u8],
    /// The link layer, unless it could not be read. The data of a frame keeps the frame check sequence.
    pub link: Option<Link<'a>>,
    /// The captured octets of the frame check sequence, when there are any. They are not part of `ip` or `payload`.
    pub fcs: Option<&'a [u8]>,
    /// The network and transport layers of an IP packet.
    pub ip: Option<Layered<'a>>,
    /// The sender, for an IP packet.
    pub source: Option<Endpoint>,
    /// The addressee, for an IP packet.
    pub destination: Option<Endpoint>,
    /// What the packet carries.
    pub protocol: Protocol,
    /// The innermost data reached: the UDP or TCP payload, else the IP payload, else the data of the link frame,
    /// else the captured octets; never the frame check sequence.
    pub payload: &'a [u8],
    /// Everything odd about the packet.
    pub anomalies: Anomalies,
}

impl<'a> Packet<'a> {
    /// The UDP datagram, if its header was read.
    #[must_use]
    pub fn udp(&self) -> Option<udp::Datagram<'a>> {
        match self.ip?.transport? {
            Transport::Udp(datagram) => Some(datagram),
            Transport::Tcp(_) => None,
        }
    }

    /// The TCP segment, with its sequence number and control bits, if its header was read. Segments are not
    /// reassembled.
    #[must_use]
    pub fn tcp(&self) -> Option<tcp::Segment<'a>> {
        match self.ip?.transport? {
            Transport::Tcp(segment) => Some(segment),
            Transport::Udp(_) => None,
        }
    }

    /// Which way the packet goes for the machine with address `mac`, or `None` when there is no Ethernet header.
    #[must_use]
    pub fn direction(&self, mac: MacAddr) -> Option<Direction> {
        let Some(Link::Ethernet(frame)) = self.link else {
            return None;
        };
        Some(if frame.source == mac {
            Direction::Sent
        } else if frame.destination == mac || frame.destination.0[0] & 1 != 0 {
            Direction::Received
        } else {
            Direction::Other
        })
    }
}

/// The UDP and TCP ports to keep. A packet matches when either of its ports is in the set for its transport; an
/// empty filter matches nothing. A later fragment has no ports and never matches.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortFilter {
    /// UDP ports.
    pub udp: BTreeSet<u16>,
    /// TCP ports.
    pub tcp: BTreeSet<u16>,
}

impl PortFilter {
    /// Whether no port was named.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.udp.is_empty() && self.tcp.is_empty()
    }

    /// Whether the packet has a port in the filter.
    #[must_use]
    pub fn matches(&self, packet: &Packet<'_>) -> bool {
        let set = match packet.protocol {
            Protocol::Udp => &self.udp,
            Protocol::Tcp => &self.tcp,
            Protocol::Ip(_) | Protocol::Other => return false,
        };
        [packet.source, packet.destination]
            .into_iter()
            .flatten()
            .any(|end| end.port.is_some_and(|port| set.contains(&port)))
    }
}

/// What a file says about a packet, before decoding.
struct Raw<'a> {
    time: Option<Timestamp>,
    section: u64,
    interface: u32,
    link_type: LinkType,
    original_len: u32,
    data: &'a [u8],
    /// Octets of frame check sequence at the end of the original packet, zero when none is stated.
    fcs_len: usize,
    anomalies: Anomalies,
}

#[derive(Debug)]
enum Source<'a> {
    Pcap(pcap::Reader<'a>),
    Pcapng {
        reader: pcapng::Reader<'a>,
        sections: u64,
        /// What `if_fcslen` states for each interface of the current section, by interface id. The reader caps the
        /// interfaces of a section.
        fcs_lens: Vec<Option<usize>>,
    },
}

impl<'a> Source<'a> {
    fn next_raw(&mut self) -> Option<Result<Raw<'a>, Error>> {
        match self {
            Self::Pcap(reader) => {
                let link_type = reader.header().link_type();
                let fcs_len = reader
                    .header()
                    .fcs_len_words()
                    .map_or(0, |words| usize::from(words) * 2);
                Some(match reader.next()? {
                    Ok(record) => Ok(Raw {
                        time: record.timestamp,
                        section: 0,
                        interface: 0,
                        link_type,
                        original_len: record.original_len,
                        data: record.data,
                        fcs_len,
                        anomalies: Anomalies {
                            exceeds_original: record.flags.exceeds_original,
                            exceeds_snaplen: record.flags.exceeds_snaplen,
                            cut_short: record.flags.cut_short,
                            bad_timestamp: record.flags.subsecond_out_of_range,
                            ..Anomalies::default()
                        },
                    }),
                    Err(error) => Err(Error::Pcap(error)),
                })
            }
            Self::Pcapng {
                reader,
                sections,
                fcs_lens,
            } => loop {
                let block = match reader.next_block()? {
                    Ok(block) => block,
                    Err(error) => return Some(Err(Error::Pcapng(error))),
                };
                if let pcapng::Block::SectionHeader(_) = block {
                    *sections += 1;
                    fcs_lens.clear();
                    continue;
                }
                if let pcapng::Block::InterfaceDescription(interface) = block {
                    fcs_lens.push(interface.fcs_len());
                    continue;
                }
                let Some(packet) = block.packet() else {
                    continue;
                };
                let mut anomalies = Anomalies::default();
                // The packet's own `epb_flags` overrides its interface.
                let mut fcs_len = usize::try_from(packet.interface)
                    .ok()
                    .and_then(|id| fcs_lens.get(id).copied().flatten());
                if let Some(timed) = block.timestamped() {
                    fcs_len = timed.fcs_len().or(fcs_len);
                    anomalies.exceeds_original = timed.exceeds_original;
                    anomalies.exceeds_snaplen = timed.exceeds_snaplen;
                    anomalies.cut_short = timed.cut_short;
                }
                if let pcapng::Block::SimplePacket(simple) = block {
                    anomalies.cut_short = simple.cut_short;
                }
                return Some(Ok(Raw {
                    time: packet.timestamp,
                    section: sections.saturating_sub(1),
                    interface: packet.interface,
                    link_type: packet.link_type,
                    original_len: packet.original_len,
                    data: packet.data,
                    fcs_len: fcs_len.unwrap_or(0),
                    anomalies,
                }));
            },
        }
    }
}

/// The packets of a capture. After an error it yields nothing more.
#[derive(Debug)]
pub struct Packets<'a> {
    source: Source<'a>,
    index: u64,
    latest: Option<Timestamp>,
    fragments: OverlapTracker,
}

impl Packets<'_> {
    /// The format of the file.
    #[must_use]
    pub fn format(&self) -> Format {
        match self.source {
            Source::Pcap(_) => Format::Pcap,
            Source::Pcapng { .. } => Format::Pcapng,
        }
    }
}

impl<'a> Iterator for Packets<'a> {
    type Item = Result<Packet<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        let raw = match self.source.next_raw()? {
            Ok(raw) => raw,
            Err(error) => return Some(Err(error)),
        };
        let mut packet = decode(self.index, &raw);
        self.index += 1;
        flag_overlap(&mut self.fragments, &mut packet);
        if let Some(time) = packet.time {
            packet.anomalies.time_backwards = self.latest.is_some_and(|latest| time < latest);
            self.latest = self.latest.max(Some(time));
        }
        Some(Ok(packet))
    }
}

/// Gives the packet the flags the tracker has for it, in both places the decoder's flags are kept.
fn flag_overlap(tracker: &mut OverlapTracker, packet: &mut Packet<'_>) {
    let Some(layered) = &mut packet.ip else {
        return;
    };
    let Some(network) = &layered.network else {
        return;
    };
    let mut scope = Scope {
        section: packet.section,
        interface: packet.interface,
        ..Scope::default()
    };
    if let Some(Link::Ethernet(frame)) = &packet.link {
        for (id, tag) in scope.vlans.iter_mut().zip(frame.vlans.as_slice()) {
            *id = tag.vid;
        }
    }
    let flags = tracker.observe(scope, network);
    layered.flags.insert(flags);
    packet.anomalies.net.insert(flags);
}

fn decode<'a>(index: u64, raw: &Raw<'a>) -> Packet<'a> {
    let mut anomalies = raw.anomalies;
    let link = match link::decode(raw.link_type, raw.data) {
        Ok(link) => Some(link),
        Err(error) => {
            anomalies.link_error = Some(error);
            None
        }
    };
    let split = split(link, raw.data, raw.original_len, raw.fcs_len);
    anomalies.fcs_overrun = split.overrun;
    let mut payload = split.body;
    let mut ip = None;
    if let Some(Link::Ethernet(frame)) = link {
        let version = match frame.protocol {
            link::Protocol::Ipv4 => Some(IpVersion::V4),
            link::Protocol::Ipv6 => Some(IpVersion::V6),
            link::Protocol::Unsupported(_) => None,
        };
        if let Some(version) = version {
            let layered = net::decode(split.body, Some(version));
            payload = layered.payload;
            anomalies.net = layered.flags;
            anomalies.net_error = layered.error;
            ip = Some(layered);
        }
    }
    let (source, destination, protocol) = ends(ip.as_ref());
    Packet {
        index,
        time: raw.time,
        section: raw.section,
        interface: raw.interface,
        link_type: raw.link_type,
        original_len: raw.original_len,
        data: raw.data,
        link,
        fcs: (!split.fcs.is_empty()).then_some(split.fcs),
        ip,
        source,
        destination,
        protocol,
        payload,
        anomalies,
    }
}

fn ends(ip: Option<&Layered<'_>>) -> (Option<Endpoint>, Option<Endpoint>, Protocol) {
    let Some(layered) = ip else {
        return (None, None, Protocol::Other);
    };
    let (source, destination, number): (IpAddr, IpAddr, u8) = match layered.network {
        Some(Network::V4(p)) => (p.header.src.into(), p.header.dst.into(), p.header.protocol),
        Some(Network::V6(p)) => (p.header.src.into(), p.header.dst.into(), p.upper_protocol),
        Some(Network::V6Header(h)) => (h.src.into(), h.dst.into(), h.next_header),
        None => return (None, None, Protocol::Other),
    };
    let (source_port, destination_port) = match layered.transport {
        Some(Transport::Udp(u)) => (Some(u.src_port), Some(u.dst_port)),
        Some(Transport::Tcp(t)) => (Some(t.src_port), Some(t.dst_port)),
        None => (None, None),
    };
    let protocol = match number {
        protocol::UDP => Protocol::Udp,
        protocol::TCP => Protocol::Tcp,
        other => Protocol::Ip(other),
    };
    (
        Some(Endpoint {
            address: source,
            port: source_port,
        }),
        Some(Endpoint {
            address: destination,
            port: destination_port,
        }),
        protocol,
    )
}

/// The packets of a pcap or pcapng file, read strictly.
///
/// # Errors
///
/// [`Error::Unrecognised`], or [`Error::Pcap`] for a bad pcap file header. Later faults come from the iterator.
pub fn packets(input: &[u8]) -> Result<Packets<'_>, Error> {
    reader(input, true)
}

/// Like [`packets`], but lying lengths and similar faults become [`Anomalies`] where the reader of the format can
/// go on (see [`pcap::Options::lenient`] and [`pcapng::Reader::lenient`]).
///
/// # Errors
///
/// As [`packets`].
pub fn packets_lenient(input: &[u8]) -> Result<Packets<'_>, Error> {
    reader(input, false)
}

fn reader(input: &[u8], strict: bool) -> Result<Packets<'_>, Error> {
    let source = match detect(input).ok_or(Error::Unrecognised)? {
        Format::Pcap => {
            let options = if strict {
                pcap::Options::strict()
            } else {
                pcap::Options::lenient()
            };
            Source::Pcap(pcap::Reader::with_options(input, options).map_err(Error::Pcap)?)
        }
        Format::Pcapng => Source::Pcapng {
            reader: pcapng::Reader::new(input).strictness(strict),
            sections: 0,
            fcs_lens: Vec::new(),
        },
    };
    Ok(Packets {
        source,
        index: 0,
        latest: None,
        fragments: OverlapTracker::new(),
    })
}

/// What a conversion could not carry over.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Losses {
    /// Options of pcapng blocks, comments among them, other than the timestamp resolution and offset.
    pub options: u64,
    /// pcapng blocks that are neither section, interface nor packet blocks.
    pub blocks: u64,
    /// Several pcapng interfaces became the one of a pcap file.
    pub interfaces_merged: bool,
    /// pcapng interfaces with no packets, whose descriptions are gone. When the file has no packet at all, the
    /// first interface gives the pcap header its link type and is not counted.
    pub interfaces_dropped: u64,
    /// Obsolete Packet Blocks with a drop count other than zero and "not known", which pcap cannot hold.
    pub drop_counts: u64,
    /// Timestamps in units that are not whole nanoseconds were cut to nanoseconds.
    pub timestamps_rounded: bool,
    /// The frame check sequence length a pcap header stated.
    pub fcs_length: bool,
}

/// The result of [`convert`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Converted {
    /// The format written.
    pub format: Format,
    /// The new file.
    pub bytes: Vec<u8>,
    /// How many packets it holds.
    pub packets: u64,
    /// What was left behind.
    pub losses: Losses,
}

/// Why a capture could not be converted.
#[derive(Debug)]
#[non_exhaustive]
pub enum ConvertError {
    /// The input could not be read strictly.
    Read(Error),
    /// The pcap writer refused.
    WritePcap(pcap::WriteError),
    /// The pcapng writer refused.
    WritePcapng(pcapng::WriteError),
    /// The packets are of more than one link type, which a pcap file cannot say.
    MixedLinkTypes(LinkType, LinkType),
    /// A packet has no timestamp (a Simple Packet Block), and a pcap record needs one.
    NoTimestamp,
    /// The pcapng file describes no interface, so there is no link type to write.
    NoInterface,
    /// A section of a version this crate does not read, whose packets would be dropped.
    UnsupportedSection {
        /// Major version.
        major: u16,
        /// Minor version.
        minor: u16,
    },
}

impl fmt::Display for ConvertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(error) => error.fmt(f),
            Self::WritePcap(error) => error.fmt(f),
            Self::WritePcapng(error) => error.fmt(f),
            Self::MixedLinkTypes(a, b) => write!(
                f,
                "link types {} and {} cannot share one pcap file",
                a.0, b.0
            ),
            Self::NoTimestamp => {
                f.write_str("a packet has no timestamp, which a pcap record requires")
            }
            Self::NoInterface => f.write_str("no interface is described"),
            Self::UnsupportedSection { major, minor } => {
                write!(f, "unsupported pcapng section version {major}.{minor}")
            }
        }
    }
}

impl std::error::Error for ConvertError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read(error) => Some(error),
            Self::WritePcap(error) => Some(error),
            Self::WritePcapng(error) => Some(error),
            _ => None,
        }
    }
}

impl From<Error> for ConvertError {
    fn from(error: Error) -> Self {
        Self::Read(error)
    }
}

impl From<pcap::Error> for ConvertError {
    fn from(error: pcap::Error) -> Self {
        Self::Read(Error::Pcap(error))
    }
}

impl From<pcapng::Error> for ConvertError {
    fn from(error: pcapng::Error) -> Self {
        Self::Read(Error::Pcapng(error))
    }
}

impl From<pcap::WriteError> for ConvertError {
    fn from(error: pcap::WriteError) -> Self {
        Self::WritePcap(error)
    }
}

impl From<pcapng::WriteError> for ConvertError {
    fn from(error: pcapng::WriteError) -> Self {
        Self::WritePcapng(error)
    }
}

/// Converts a pcap file to pcapng, or a pcapng file to pcap, reading strictly.
///
/// Byte order, link type, timestamps, lengths and packet octets are kept. A pcap file gets nanosecond timestamps
/// when the pcapng input needs them and microsecond timestamps otherwise. What the other format cannot hold is
/// listed in [`Converted::losses`].
///
/// A pcap file has one link type and one snapshot length. They are those of the interfaces that have packets:
/// packets of two link types are refused ([`ConvertError::MixedLinkTypes`]), and an interface with no packets,
/// whatever its link type, is left out and counted in [`Losses::interfaces_dropped`]. A file with no packets gets
/// the link type and snapshot length of the first interface described.
///
/// # Errors
///
/// [`ConvertError`]: an input that does not read cleanly, or content the other format cannot express.
pub fn convert(input: &[u8]) -> Result<Converted, ConvertError> {
    match detect(input).ok_or(Error::Unrecognised)? {
        Format::Pcap => to_pcapng(input),
        Format::Pcapng => to_pcap(input),
    }
}

fn to_pcapng(input: &[u8]) -> Result<Converted, ConvertError> {
    let records = pcap::Reader::new(input)?;
    let header = *records.header();
    let endian = match header.byte_order {
        pcap::ByteOrder::Little => pcapng::Endian::Little,
        pcap::ByteOrder::Big => pcapng::Endian::Big,
    };
    let mut writer = pcapng::Writer::new(Vec::new(), endian, &[])?;
    // `if_tsresol` 9 is nanoseconds; microseconds are the default and need no option.
    let nanoseconds = [pcapng::RawOption {
        code: pcapng::OPT_IF_TSRESOL,
        value: &[9],
    }];
    let options: &[pcapng::RawOption<'_>] = match header.resolution {
        pcap::Resolution::Nanos => &nanoseconds,
        pcap::Resolution::Micros => &[],
    };
    let interface = writer.interface(header.link_type(), header.snaplen, options)?;
    let mut packets = 0;
    for record in records {
        let record = record?;
        // A strict reader never yields a record without a time.
        let time = record.timestamp.ok_or(ConvertError::NoTimestamp)?;
        let ticks = writer.ticks(interface, time)?;
        writer.packet(&pcapng::PacketRecord {
            interface,
            ticks,
            original_len: record.original_len,
            data: record.data,
            options: &[],
        })?;
        packets += 1;
    }
    Ok(Converted {
        format: Format::Pcapng,
        bytes: writer.into_inner(),
        packets,
        losses: Losses {
            fcs_length: header.fcs_len_words().is_some(),
            ..Losses::default()
        },
    })
}

/// What one pass over a pcapng file finds out before a pcap header can be written.
#[derive(Default)]
struct Survey {
    byte_order: Option<pcapng::Endian>,
    link_type: Option<LinkType>,
    /// The first interface described, for a file with no packets.
    first_interface: Option<(LinkType, u32)>,
    snaplen: u32,
    unlimited: bool,
    nanoseconds: bool,
    used: BTreeSet<(u64, u32)>,
    /// Interfaces described, over all sections.
    described: u64,
    losses: Losses,
}

fn survey(input: &[u8]) -> Result<Survey, ConvertError> {
    let mut found = Survey::default();
    let mut sections = 0u64;
    let mut interfaces = Vec::new();
    for block in pcapng::Reader::new(input) {
        let block = block?;
        match block {
            pcapng::Block::SectionHeader(header) => {
                if !header.supported {
                    return Err(ConvertError::UnsupportedSection {
                        major: header.major,
                        minor: header.minor,
                    });
                }
                sections += 1;
                interfaces.clear();
                found.byte_order.get_or_insert(header.endian);
                found.losses.options += header.options.iter().count() as u64;
            }
            pcapng::Block::InterfaceDescription(interface) => {
                found.described += 1;
                found
                    .first_interface
                    .get_or_insert((interface.link_type, interface.snaplen));
                found.losses.options += interface
                    .options
                    .iter()
                    .filter(|o| {
                        ![pcapng::OPT_IF_TSRESOL, pcapng::OPT_IF_TSOFFSET].contains(&o.code)
                    })
                    .count() as u64;
                interfaces.push((interface.snaplen, interface.resolution));
            }
            pcapng::Block::EnhancedPacket(packet)
            | pcapng::Block::ObsoletePacket(pcapng::ObsoletePacket { packet, .. }) => {
                if let pcapng::Block::ObsoletePacket(obsolete) = block {
                    found.losses.drop_counts +=
                        u64::from(![0, u16::MAX].contains(&obsolete.drops_count));
                }
                let link_type = *found.link_type.get_or_insert(packet.link_type);
                if link_type != packet.link_type {
                    return Err(ConvertError::MixedLinkTypes(link_type, packet.link_type));
                }
                found.losses.options += packet.options.iter().count() as u64;
                found.used.insert((sections, packet.interface));
                // The reader has checked that the interface exists.
                let described = usize::try_from(packet.interface)
                    .ok()
                    .and_then(|id| interfaces.get(id));
                if let Some(&(snaplen, resolution)) = described {
                    found.snaplen = found.snaplen.max(snaplen);
                    found.unlimited |= snaplen == 0;
                    let units = resolution.units_per_second().unwrap_or(1);
                    found.nanoseconds |= units > 1_000_000;
                    found.losses.timestamps_rounded |= 1_000_000_000 % units != 0;
                }
                found.nanoseconds |= packet.timestamp.nanos % 1_000 != 0;
            }
            pcapng::Block::SimplePacket(_) => return Err(ConvertError::NoTimestamp),
            pcapng::Block::Unknown { .. } => found.losses.blocks += 1,
        }
    }
    found.losses.interfaces_merged = found.used.len() > 1;
    // With no packets, one interface is still represented: the one the header is made from.
    let represented = (found.used.len() as u64).max(u64::from(found.first_interface.is_some()));
    found.losses.interfaces_dropped = found.described - represented;
    Ok(found)
}

fn to_pcap(input: &[u8]) -> Result<Converted, ConvertError> {
    let found = survey(input)?;
    let (link_type, snaplen) = match (found.link_type, found.first_interface) {
        (Some(link_type), _) => (link_type, if found.unlimited { 0 } else { found.snaplen }),
        (None, Some(first)) => first,
        (None, None) => return Err(ConvertError::NoInterface),
    };
    // pcapng says "no limit" with 0, which a pcap writer refuses: state this crate's cap instead.
    let snaplen = if snaplen == 0 {
        pcap::MAX_RECORD_LEN
    } else {
        snaplen
    };
    let byte_order = match found.byte_order {
        Some(pcapng::Endian::Big) => pcap::ByteOrder::Big,
        _ => pcap::ByteOrder::Little,
    };
    let resolution = if found.nanoseconds {
        pcap::Resolution::Nanos
    } else {
        pcap::Resolution::Micros
    };
    let header = pcap::Header::new(byte_order, resolution, snaplen, link_type)?;
    let mut writer = pcap::Writer::new(Vec::new(), header)?;
    let mut packets = 0;
    for packet in pcapng::Reader::new(input).packets() {
        let packet = packet?;
        let time = packet.timestamp.ok_or(ConvertError::NoTimestamp)?;
        writer.write_record(time, packet.original_len, packet.data)?;
        packets += 1;
    }
    Ok(Converted {
        format: Format::Pcap,
        bytes: writer.into_inner(),
        packets,
        losses: found.losses,
    })
}
