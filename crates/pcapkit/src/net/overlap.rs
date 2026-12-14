//! Overlap flagging across fragments (RFC 5722 4, RFC 8200 4.5): the only state the decoders' callers
//! need, bounded and without a clock. Nothing is reassembled, no payload is kept and nothing is discarded.
//!
//! A fragment is flagged [`Flags::OVERLAPPING_FRAGMENT`] when it shares at least one octet with an earlier
//! fragment of the same datagram. The earlier one has already been reported and is not revisited. An exact
//! repeat counts: without the bytes it cannot be told from a rewrite, so a packet captured twice is flagged
//! too.
//!
//! State is forgotten when a datagram's fragments cover it without a gap from octet zero to the end its last
//! fragment states, so a later datagram reusing the identification starts afresh. A datagram that never
//! completes stays until it is the least recently seen of [`MAX_TRACKED_DATAGRAMS`] and another arrives;
//! until then a reused identification (IPv4 has 16 bits) can be flagged against it.
//!
//! What the caps lose is reported: [`Flags::FRAGMENT_STATE_DROPPED`] is set on the fragment that made the
//! tracker forget an unfinished datagram, or whose own octets it could not record. After it, a fragment
//! without [`Flags::OVERLAPPING_FRAGMENT`] may still overlap one that was forgotten.

use std::collections::BTreeMap;

use super::{Flags, FragmentSpan, Network};
use crate::link::MAX_VLAN_DEPTH;

/// Most unfinished datagrams remembered at once. The key is chosen by the sender, so without a cap a capture
/// of first fragments grows the state with its length; this many is far above what a lab link has in flight.
pub const MAX_TRACKED_DATAGRAMS: usize = 1024;

/// Most separate runs of octets remembered for one datagram. Touching runs are joined, so fragments in order
/// or in reverse order need one; a sender leaving a gap after every fragment could otherwise make about four
/// thousand. With [`MAX_TRACKED_DATAGRAMS`] this bounds the runs to 256 KiB.
pub const MAX_RANGES_PER_DATAGRAM: usize = 32;

/// Where a packet was seen. Fragments are only compared within one scope, because a router's two sides
/// captured in one file would otherwise look like repeats.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Scope {
    /// The capture section.
    pub section: u64,
    /// The capture interface.
    pub interface: u32,
    /// VLAN identifiers, outermost first, zero where there is no tag.
    pub vlans: [u16; MAX_VLAN_DEPTH],
}

/// What identifies a datagram, from [`super::ip4::Packet::fragment_key`] and
/// [`super::ip6::Packet::fragment_key`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    V4([u8; 4], [u8; 4], u8, u16),
    V6([u8; 16], [u8; 16], u32),
}

#[derive(Debug, Default)]
struct Datagram {
    /// Its place in `OverlapTracker::by_age`.
    seen: u64,
    /// `(start, end)` octets, sorted, neither overlapping nor touching.
    ranges: Vec<(u32, u32)>,
    /// Where the last fragment ends, once one has been recorded.
    end: Option<u32>,
}

impl Datagram {
    fn add(&mut self, span: FragmentSpan, last: bool) -> Flags {
        let (start, end) = (span.start, span.start.saturating_add(span.len));
        let from = self.ranges.partition_point(|r| r.1 < start);
        let to = self.ranges.partition_point(|r| r.0 <= end);
        let mut flags = Flags::EMPTY;
        if self.ranges[from..to]
            .iter()
            .any(|r| r.0 < end && start < r.1)
        {
            flags.insert(Flags::OVERLAPPING_FRAGMENT);
        }
        if from < to {
            let joined = (
                start.min(self.ranges[from].0),
                end.max(self.ranges[to - 1].1),
            );
            self.ranges.splice(from..to, [joined]);
        } else if self.ranges.len() < MAX_RANGES_PER_DATAGRAM {
            self.ranges.insert(from, (start, end));
        } else {
            flags.insert(Flags::FRAGMENT_STATE_DROPPED);
            return flags;
        }
        if last {
            self.end.get_or_insert(end);
        }
        flags
    }

    fn is_complete(&self) -> bool {
        matches!((self.ranges.as_slice(), self.end), (&[(0, to)], Some(end)) if to == end)
    }
}

/// Remembers which octets of each unfinished datagram have been seen. See the [module](self) documentation.
#[derive(Debug, Default)]
pub struct OverlapTracker {
    datagrams: BTreeMap<(Scope, Key), Datagram>,
    /// The same datagrams, least recently seen first.
    by_age: BTreeMap<u64, (Scope, Key)>,
    fragments: u64,
}

impl OverlapTracker {
    /// An empty tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of unfinished datagrams remembered, at most [`MAX_TRACKED_DATAGRAMS`].
    #[must_use]
    pub fn tracked(&self) -> usize {
        self.datagrams.len()
    }

    /// Records one decoded packet and returns the flags it earns: [`Flags::OVERLAPPING_FRAGMENT`],
    /// [`Flags::FRAGMENT_STATE_DROPPED`], both or neither. A packet that is not a fragment, an IPv6 atomic
    /// fragment (RFC 6946 4) and a fragment without data change nothing.
    ///
    /// Call it once per packet, in capture order. The octets are those the headers state, so a capture cut
    /// short by its snapshot length is still compared in full.
    pub fn observe(&mut self, scope: Scope, network: &Network<'_>) -> Flags {
        let fragment = match network {
            Network::V4(p) => p
                .fragment_key()
                .map(|(src, dst, protocol, id)| Key::V4(src, dst, protocol, id))
                .zip(p.fragment_span())
                .zip(p.fragment),
            Network::V6(p) => p
                .fragment_key()
                .map(|(src, dst, id)| Key::V6(src, dst, id))
                .zip(p.fragment_span())
                .zip(p.fragment),
            Network::V6Header(_) => None,
        };
        match fragment {
            Some(((key, span), fragment)) if span.len != 0 => {
                self.add((scope, key), span, !fragment.more)
            }
            _ => Flags::EMPTY,
        }
    }

    fn add(&mut self, key: (Scope, Key), span: FragmentSpan, last: bool) -> Flags {
        let mut flags = Flags::EMPTY;
        let mut datagram = if let Some(known) = self.datagrams.remove(&key) {
            self.by_age.remove(&known.seen);
            known
        } else {
            if self.datagrams.len() >= MAX_TRACKED_DATAGRAMS {
                if let Some((_, oldest)) = self.by_age.pop_first() {
                    self.datagrams.remove(&oldest);
                    flags.insert(Flags::FRAGMENT_STATE_DROPPED);
                }
            }
            Datagram::default()
        };
        flags.insert(datagram.add(span, last));
        if !datagram.is_complete() {
            self.fragments += 1;
            datagram.seen = self.fragments;
            self.by_age.insert(datagram.seen, key);
            self.datagrams.insert(key, datagram);
        }
        flags
    }
}
