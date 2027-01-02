//! `ICMPv4` messages (RFC 792).
//!
//! Every message starts with a type, a code and a checksum; the checksum is the Internet checksum of the whole
//! message, with no pseudo-header (see [`super::csum::verify`]). Echo, Destination Unreachable, Time Exceeded and
//! Parameter Problem are decoded, with the Next-Hop MTU of RFC 1191 4 and the length attribute and extension
//! structure boundary of RFC 4884. Every other type, the deprecated ones among them (RFC 6633, RFC 6918), is kept
//! raw. The quoted original datagram is bytes: [`super::decode()`] reads it as a packet cut short.

use super::{Error, Flags, Layer, Quoted, be16, quoted};

/// Echo Reply.
pub const ECHO_REPLY: u8 = 0;
/// Destination Unreachable.
pub const DESTINATION_UNREACHABLE: u8 = 3;
/// Echo (request).
pub const ECHO: u8 = 8;
/// Time Exceeded.
pub const TIME_EXCEEDED: u8 = 11;
/// Parameter Problem.
pub const PARAMETER_PROBLEM: u8 = 12;

/// The Destination Unreachable code "fragmentation needed and DF set", whose second word holds the Next-Hop MTU.
pub const FRAGMENTATION_NEEDED: u8 = 4;

/// Type, code and checksum.
const HEADER_LEN: usize = 4;
/// The header and the second word every decoded type has.
const LONG_HEADER_LEN: usize = 8;

/// The fields of a message, by its type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body<'a> {
    /// Echo or Echo Reply: [`Message::message_type`] says which.
    Echo {
        /// Identifier.
        identifier: u16,
        /// Sequence number.
        sequence: u16,
        /// The data to be returned.
        data: &'a [u8],
    },
    /// Destination Unreachable.
    DestinationUnreachable {
        /// The Next-Hop MTU, for the code [`FRAGMENTATION_NEEDED`] only. A router older than RFC 1191 leaves it zero.
        next_hop_mtu: Option<u16>,
        /// The original datagram.
        quoted: Quoted<'a>,
    },
    /// Time Exceeded.
    TimeExceeded(Quoted<'a>),
    /// Parameter Problem.
    ParameterProblem {
        /// The octet of the original datagram where the error was found, meaningful for code 0.
        pointer: u8,
        /// The original datagram.
        quoted: Quoted<'a>,
    },
    /// Any other type: everything after the checksum, not interpreted.
    Other(&'a [u8]),
}

/// A decoded message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message<'a> {
    /// The type field.
    pub message_type: u8,
    /// The code field.
    pub code: u8,
    /// The checksum field.
    pub checksum: u16,
    /// The fields of the type.
    pub body: Body<'a>,
    /// The whole message, which the checksum covers.
    pub raw: &'a [u8],
    /// [`Flags::RESERVED_BITS`] for an unused field that is not zero, and [`Flags::ORIGINAL_LENGTH_OVERRUN`].
    pub flags: Flags,
}

impl<'a> Message<'a> {
    /// The data behind the header: the echo data, the quoted original datagram (without its extensions), or the
    /// raw rest of a type that is not decoded.
    #[must_use]
    pub fn payload(&self) -> &'a [u8] {
        match self.body {
            Body::Echo { data, .. } => data,
            Body::DestinationUnreachable { quoted, .. }
            | Body::ParameterProblem { quoted, .. }
            | Body::TimeExceeded(quoted) => quoted.datagram,
            Body::Other(rest) => rest,
        }
    }
}

/// Decodes a message that starts at `bytes` and runs to its end: `ICMPv4` states no length of its own.
///
/// # Errors
///
/// [`Error::Truncated`] when `bytes` end inside the header: four octets, or eight for a type that is decoded.
pub fn parse(bytes: &[u8]) -> Result<Message<'_>, Error> {
    let truncated = |need| Error::Truncated {
        layer: Layer::Icmp4,
        need,
        have: bytes.len(),
    };
    let Some(&[message_type, code, high, low]) = bytes.first_chunk::<HEADER_LEN>() else {
        return Err(truncated(HEADER_LEN));
    };
    let decoded = matches!(
        message_type,
        ECHO_REPLY | DESTINATION_UNREACHABLE | ECHO | TIME_EXCEEDED | PARAMETER_PROBLEM
    );
    if decoded && bytes.len() < LONG_HEADER_LEN {
        return Err(truncated(LONG_HEADER_LEN));
    }
    let mut flags = Flags::EMPTY;
    let mut reserved = |unused: &[u8]| {
        if unused.iter().any(|&b| b != 0) {
            flags.insert(Flags::RESERVED_BITS);
        }
    };
    let body = match message_type {
        ECHO_REPLY | ECHO => Body::Echo {
            identifier: be16(bytes, 4),
            sequence: be16(bytes, 6),
            data: &bytes[LONG_HEADER_LEN..],
        },
        // RFC 4884 4 takes the sixth octet, in words of four, as the length of the original datagram.
        DESTINATION_UNREACHABLE => {
            let mtu = code == FRAGMENTATION_NEEDED;
            reserved(&bytes[4..5]);
            if !mtu {
                reserved(&bytes[6..8]);
            }
            Body::DestinationUnreachable {
                next_hop_mtu: mtu.then(|| be16(bytes, 6)),
                quoted: quoted(&bytes[LONG_HEADER_LEN..], bytes[5], 4, &mut flags),
            }
        }
        TIME_EXCEEDED => {
            reserved(&bytes[4..5]);
            reserved(&bytes[6..8]);
            Body::TimeExceeded(quoted(&bytes[LONG_HEADER_LEN..], bytes[5], 4, &mut flags))
        }
        PARAMETER_PROBLEM => {
            reserved(&bytes[6..8]);
            Body::ParameterProblem {
                pointer: bytes[4],
                quoted: quoted(&bytes[LONG_HEADER_LEN..], bytes[5], 4, &mut flags),
            }
        }
        _ => Body::Other(&bytes[HEADER_LEN..]),
    };
    Ok(Message {
        message_type,
        code,
        checksum: u16::from_be_bytes([high, low]),
        body,
        raw: bytes,
        flags,
    })
}
