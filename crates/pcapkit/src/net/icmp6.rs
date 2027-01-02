//! `ICMPv6` messages (RFC 4443).
//!
//! Every message starts with a type, a code and a checksum; the checksum covers the message behind the IPv6
//! pseudo-header with next header 58 (RFC 4443 2.3; see [`super::csum::verify_transport_v6`]). Echo, Destination
//! Unreachable, Packet Too Big, Time Exceeded and Parameter Problem are decoded, with the length attribute and
//! extension structure boundary of RFC 4884. Every other type is kept raw: in particular the options of Neighbor
//! Discovery (RFC 4861) and the multicast listener messages are not decoded. The quoted invoking packet is bytes:
//! [`super::decode()`] reads it as a packet cut short.

use super::{Error, Flags, Layer, Quoted, be16, be32, quoted};

/// Destination Unreachable.
pub const DESTINATION_UNREACHABLE: u8 = 1;
/// Packet Too Big.
pub const PACKET_TOO_BIG: u8 = 2;
/// Time Exceeded.
pub const TIME_EXCEEDED: u8 = 3;
/// Parameter Problem.
pub const PARAMETER_PROBLEM: u8 = 4;
/// Echo Request.
pub const ECHO_REQUEST: u8 = 128;
/// Echo Reply.
pub const ECHO_REPLY: u8 = 129;

/// Type, code and checksum.
const HEADER_LEN: usize = 4;
/// The header and the second word every decoded type has.
const LONG_HEADER_LEN: usize = 8;

/// The fields of a message, by its type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Body<'a> {
    /// Echo Request or Echo Reply: [`Message::message_type`] says which.
    Echo {
        /// Identifier.
        identifier: u16,
        /// Sequence number.
        sequence: u16,
        /// The data to be returned.
        data: &'a [u8],
    },
    /// Destination Unreachable.
    DestinationUnreachable(Quoted<'a>),
    /// Packet Too Big. It has no length attribute, so the whole rest is the invoking packet.
    PacketTooBig {
        /// The MTU of the next-hop link.
        mtu: u32,
        /// The invoking packet.
        quoted: Quoted<'a>,
    },
    /// Time Exceeded.
    TimeExceeded(Quoted<'a>),
    /// Parameter Problem. It has no length attribute, so the whole rest is the invoking packet.
    ParameterProblem {
        /// The octet offset in the invoking packet where the error was found. It may be beyond the quoted octets.
        pointer: u32,
        /// The invoking packet.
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
    /// The data behind the header: the echo data, the quoted invoking packet (without its extensions), or the raw
    /// rest of a type that is not decoded.
    #[must_use]
    pub fn payload(&self) -> &'a [u8] {
        match self.body {
            Body::Echo { data, .. } => data,
            Body::DestinationUnreachable(quoted)
            | Body::TimeExceeded(quoted)
            | Body::PacketTooBig { quoted, .. }
            | Body::ParameterProblem { quoted, .. } => quoted.datagram,
            Body::Other(rest) => rest,
        }
    }

    /// Whether the type is that of an error message: its high-order bit is zero (RFC 4443 2.1).
    #[must_use]
    pub const fn is_error(&self) -> bool {
        self.message_type < 128
    }
}

/// Decodes a message that starts at `bytes` and runs to its end: `ICMPv6` states no length of its own.
///
/// # Errors
///
/// [`Error::Truncated`] when `bytes` end inside the header: four octets, or eight for a type that is decoded.
pub fn parse(bytes: &[u8]) -> Result<Message<'_>, Error> {
    let truncated = |need| Error::Truncated {
        layer: Layer::Icmp6,
        need,
        have: bytes.len(),
    };
    let Some(&[message_type, code, high, low]) = bytes.first_chunk::<HEADER_LEN>() else {
        return Err(truncated(HEADER_LEN));
    };
    let decoded = matches!(
        message_type,
        DESTINATION_UNREACHABLE
            | PACKET_TOO_BIG
            | TIME_EXCEEDED
            | PARAMETER_PROBLEM
            | ECHO_REQUEST
            | ECHO_REPLY
    );
    if decoded && bytes.len() < LONG_HEADER_LEN {
        return Err(truncated(LONG_HEADER_LEN));
    }
    let mut flags = Flags::EMPTY;
    // RFC 4884 4 takes the fifth octet, in words of eight, as the length of the invoking packet.
    let lengthed = |flags: &mut Flags| {
        if bytes[5..8].iter().any(|&b| b != 0) {
            flags.insert(Flags::RESERVED_BITS);
        }
        quoted(&bytes[LONG_HEADER_LEN..], bytes[4], 8, flags)
    };
    let whole = || Quoted {
        datagram: &bytes[LONG_HEADER_LEN..],
        extensions: &[],
        length: 0,
    };
    let body = match message_type {
        ECHO_REQUEST | ECHO_REPLY => Body::Echo {
            identifier: be16(bytes, 4),
            sequence: be16(bytes, 6),
            data: &bytes[LONG_HEADER_LEN..],
        },
        DESTINATION_UNREACHABLE => Body::DestinationUnreachable(lengthed(&mut flags)),
        TIME_EXCEEDED => Body::TimeExceeded(lengthed(&mut flags)),
        PACKET_TOO_BIG => Body::PacketTooBig {
            mtu: be32(bytes, 4),
            quoted: whole(),
        },
        PARAMETER_PROBLEM => Body::ParameterProblem {
            pointer: be32(bytes, 4),
            quoted: whole(),
        },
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
