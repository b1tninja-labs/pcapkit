//! Packet generation: a frame composed layer by layer into bytes. Nothing is sent anywhere.
//!
//! A [`Builder`] is a list of [`Layer`]s, outermost first. [`Builder::build`] writes each header and fills in what
//! follows from the other layers: the `EtherType` or tag protocol identifier, the IP protocol or next header, every
//! length and every checksum. Each of those is an `Option` field; setting it writes the value as given, which is how
//! a malformed packet is made. An automatic value always describes what is really there, so one override does not
//! drag the others with it (a UDP checksum is computed over the UDP Length that is written).
//!
//! The order of the layers is not checked: IPv4 in IPv4, a second fragment header or a UDP header straight after
//! Ethernet can all be built. What cannot be written at all is an [`Error`], never a silently cut value.
//!
//! ```
//! use pcapkit::LinkType;
//! use pcapkit::build::{Builder, Ethernet, Ipv4, Udp};
//! use pcapkit::decode::{Captured, layers};
//! use pcapkit::link::MacAddr;
//!
//! let mut udp = Udp::new(68, 67);
//! let frame = Builder::new()
//!     .push(Ethernet::new(MacAddr([2, 0, 0, 0, 0, 1]), MacAddr([0xff; 6])))
//!     .push(Ipv4::new([0; 4], [255; 4]))
//!     .push(udp.clone())
//!     .payload(b"discover")
//!     .build()?;
//! assert!(layers(Captured::new(LinkType(1), &frame)).anomalies.is_empty());
//!
//! // The same frame with a checksum that is wrong.
//! udp.checksum = Some(0x1234);
//! let bad = Builder::new()
//!     .push(Ethernet::new(MacAddr([2, 0, 0, 0, 0, 1]), MacAddr([0xff; 6])))
//!     .push(Ipv4::new([0; 4], [255; 4]))
//!     .push(udp)
//!     .payload(b"discover")
//!     .build()?;
//! assert!(!layers(Captured::new(LinkType(1), &bad)).anomalies.is_empty());
//! # Ok::<(), pcapkit::build::Error>(())
//! ```
//!
//! [`pcap_file`] and [`pcapng_file`] put built frames into a capture file.
//!
//! No padding to the Ethernet minimum and no frame check sequence is added: the frame ends where the last layer does.
//!
//! The Ethernet and tag layouts are those of [`crate::link`]; the IP, UDP, TCP and ICMP layouts those of
//! [`crate::net`].

mod capture;
mod error;
mod layers;

pub use capture::{pcap_file, pcapng_file};
pub use error::Error;
pub use layers::{
    Auth, DestinationOptions, Ethernet, FragmentHeader, HopByHop, Icmp4, Icmp6, Ipv4, Ipv6, Layer,
    Routing, Tcp, Tlv, Udp, Vlan,
};

use crate::net::{csum, ip6, protocol};

/// A frame under construction: its layers, outermost first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Builder {
    /// The layers. They can be changed in place, to vary a frame that was built once.
    pub layers: Vec<Layer>,
}

impl Builder {
    /// No layers.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a layer inside those already there.
    #[must_use]
    pub fn push(mut self, layer: impl Into<Layer>) -> Self {
        self.layers.push(layer.into());
        self
    }

    /// Adds raw octets, as [`Layer::Payload`].
    #[must_use]
    pub fn payload(self, bytes: impl Into<Vec<u8>>) -> Self {
        self.push(Layer::Payload(bytes.into()))
    }

    /// The bytes of the frame.
    ///
    /// A UDP, TCP or `ICMPv6` checksum that is not given is computed with the addresses of the nearest IP layer
    /// outside it; an `ICMPv4` checksum needs none.
    /// For IPv6 the final destination of a routing header and the address of a Home Address option are used, as
    /// [`ip6::Packet::final_destination`] and [`ip6::Packet::upper_layer_source`] read them; where they cannot be
    /// read, the addresses of the IPv6 header are. In a fragment the checksum covers only what the frame holds, so
    /// set it to that of the whole datagram when that matters.
    ///
    /// # Errors
    ///
    /// [`Error`] when a value that was not given cannot be worked out, or a value does not fit its field. The
    /// position in an error counts [`Builder::layers`] from zero.
    pub fn build(&self) -> Result<Vec<u8>, Error> {
        // Built from the inside out: `inner` is everything inside the layer at hand.
        let mut inner = Vec::new();
        let mut pending = Vec::new();
        for (at, layer) in self.layers.iter().enumerate().rev() {
            let next = self.layers.get(at + 1);
            let mut out = Vec::new();
            layers::encode(layer, at, next, inner.len(), &mut out)?;
            out.append(&mut inner);
            inner = out;
            match layer {
                Layer::Udp(udp) if udp.checksum.is_none() => pending.push(Pending {
                    at,
                    len: inner.len(),
                    protocol: protocol::UDP,
                }),
                Layer::Tcp(tcp) if tcp.checksum.is_none() => pending.push(Pending {
                    at,
                    len: inner.len(),
                    protocol: protocol::TCP,
                }),
                Layer::Icmp4(icmp) if icmp.checksum.is_none() => pending.push(Pending {
                    at,
                    len: inner.len(),
                    protocol: protocol::ICMP,
                }),
                Layer::Icmp6(icmp) if icmp.checksum.is_none() => pending.push(Pending {
                    at,
                    len: inner.len(),
                    protocol: protocol::ICMPV6,
                }),
                Layer::Ipv4(ip) => {
                    for segment in pending.drain(..) {
                        segment
                            .fill(&mut inner, Some(&Addresses::V4(ip.source, ip.destination)))?;
                    }
                }
                Layer::Ipv6(ip) if !pending.is_empty() => {
                    let addresses = v6_addresses(&inner, ip);
                    for segment in pending.drain(..) {
                        segment.fill(&mut inner, Some(&addresses))?;
                    }
                }
                _ => {}
            }
        }
        // Only a checksum without a pseudo-header can be computed with no IP layer outside it.
        for segment in pending {
            segment.fill(&mut inner, None)?;
        }
        Ok(inner)
    }
}

/// The source and destination of a pseudo-header.
enum Addresses {
    V4([u8; 4], [u8; 4]),
    V6([u8; 16], [u8; 16]),
}

fn v6_addresses(packet: &[u8], ip: &Ipv6) -> Addresses {
    let (mut source, mut destination) = (ip.source, ip.destination);
    if let Ok(parsed) = ip6::parse(packet) {
        source = parsed.upper_layer_source().unwrap_or(source);
        match parsed.final_destination() {
            ip6::FinalDestination::Address(found) | ip6::FinalDestination::LastSegment(found) => {
                destination = found;
            }
            ip6::FinalDestination::Unknown => {}
        }
    }
    Addresses::V6(source, destination)
}

/// A checksum waiting for the IP layer outside it, so that those further in are written first.
struct Pending {
    /// The layer.
    at: usize,
    /// Octets from the start of its header to the end of the frame.
    len: usize,
    protocol: u8,
}

impl Pending {
    /// Writes the checksum into `frame`, which ends in this segment.
    fn fill(&self, frame: &mut [u8], addresses: Option<&Addresses>) -> Result<(), Error> {
        let start = frame.len() - self.len;
        let segment = &mut frame[start..];
        // ICMPv4 covers the message alone (RFC 792).
        if self.protocol == protocol::ICMP {
            let checksum = !csum::sum(segment);
            segment[2..4].copy_from_slice(&checksum.to_be_bytes());
            return Ok(());
        }
        let no_ip = Error::NoIpLayer { layer: self.at };
        let addresses = addresses.ok_or(no_ip)?;
        // ICMPv6 has a pseudo-header of IPv6 only (RFC 4443 2.3).
        if self.protocol == protocol::ICMPV6 && matches!(addresses, Addresses::V4(..)) {
            return Err(no_ip);
        }
        // UDP states its own length, and that is the one in the pseudo-header and the octets it covers (RFC 768;
        // RFC 8200 8.1). A stated length shorter than the header or longer than the frame covers what there is.
        let (field, stated, covered) = if self.protocol == protocol::UDP {
            let stated = usize::from(u16::from_be_bytes([segment[4], segment[5]]));
            let covered = if (8..=segment.len()).contains(&stated) {
                stated
            } else {
                segment.len()
            };
            (6, stated, covered)
        } else if self.protocol == protocol::TCP {
            (16, segment.len(), segment.len())
        } else {
            (2, segment.len(), segment.len())
        };
        let too_long = Error::TooLong {
            layer: self.at,
            len: stated,
        };
        let mut sum_over = match *addresses {
            Addresses::V4(source, destination) => {
                let length = u16::try_from(stated).map_err(|_| too_long)?;
                csum::pseudo_header_v4(source, destination, self.protocol, length).to_vec()
            }
            Addresses::V6(source, destination) => {
                let length = u32::try_from(stated).map_err(|_| too_long)?;
                csum::pseudo_header_v6(source, destination, self.protocol, length).to_vec()
            }
        };
        sum_over.extend_from_slice(&segment[..covered]);
        let mut checksum = !csum::sum(&sum_over);
        // A computed zero is sent as all ones: zero says there is none (RFC 768; RFC 8200 8.1).
        if self.protocol == protocol::UDP && checksum == 0 {
            checksum = 0xffff;
        }
        segment[field..field + 2].copy_from_slice(&checksum.to_be_bytes());
        Ok(())
    }
}
