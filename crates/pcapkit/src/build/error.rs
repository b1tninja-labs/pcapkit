//! Why a frame could not be built.

use std::fmt;

use crate::net::{ip4, ip6};

/// Why a frame could not be built. `layer` counts [`super::Builder::layers`] from zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The type field was not given and the next layer does not imply one.
    UnknownEtherType {
        /// The Ethernet header or VLAN tag.
        layer: usize,
    },
    /// The protocol or next header was not given and the next layer does not imply one.
    UnknownProtocol {
        /// The IP or extension header.
        layer: usize,
    },
    /// A checksum was to be computed and there is no IP layer outside the transport header.
    NoIpLayer {
        /// The UDP, TCP or `ICMPv6` header.
        layer: usize,
    },
    /// More option octets than an IPv4 or TCP header holds.
    OptionsTooLong {
        /// The header.
        layer: usize,
        /// Octets of options.
        len: usize,
    },
    /// A value that does not fit its field.
    OutOfRange {
        /// The header.
        layer: usize,
        /// The field.
        field: &'static str,
        /// The value.
        value: u32,
    },
    /// A header whose length is not the multiple its length field counts in.
    Misaligned {
        /// The header.
        layer: usize,
        /// Its length in octets.
        len: usize,
    },
    /// A length that was not given does not fit its field.
    TooLong {
        /// The header.
        layer: usize,
        /// The length in octets.
        len: usize,
    },
    /// The IPv4 header encoder refused.
    Ipv4(ip4::EncodeError),
    /// The IPv6 header encoder refused.
    Ipv6(ip6::EncodeError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::UnknownEtherType { layer } => {
                write!(f, "layer {layer}: the EtherType has to be given")
            }
            Self::UnknownProtocol { layer } => {
                write!(f, "layer {layer}: the protocol number has to be given")
            }
            Self::NoIpLayer { layer } => {
                write!(f, "layer {layer}: a checksum needs an IP layer outside it")
            }
            Self::OptionsTooLong { layer, len } => {
                write!(f, "layer {layer}: {len} octets of options are more than 40")
            }
            Self::OutOfRange {
                layer,
                field,
                value,
            } => write!(f, "layer {layer}: {field} {value} is out of range"),
            Self::Misaligned { layer, len } => {
                write!(f, "layer {layer}: header of {len} octets is misaligned")
            }
            Self::TooLong { layer, len } => {
                write!(f, "layer {layer}: length {len} does not fit its field")
            }
            Self::Ipv4(error) => error.fmt(f),
            Self::Ipv6(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Ipv4(error) => Some(error),
            Self::Ipv6(error) => Some(error),
            _ => None,
        }
    }
}
