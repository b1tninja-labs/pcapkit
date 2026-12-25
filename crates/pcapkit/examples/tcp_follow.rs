//! Joins the in-order payloads of one direction of a TCP flow, reports the holes it met, and optionally writes the
//! bytes out. This is the helper of `docs/capturing.md` with the holes listed.
//!
//!     cargo run -p pcapkit --example tcp_follow -- boot.pcapng 10.0.0.2:50000 10.0.0.1:80 [--out body.bin]
//!
//! The first address is the sender whose bytes are joined. No reassembly beyond that: bytes stop at the first hole
//! that is not filled later. The logic is in [`follow`]; `tests/examples.rs` runs it over a generated capture.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::process::ExitCode;

use pcapkit::flow::{self, Endpoint, Packet, Protocol};
use pcapkit::net::{Flags, tcp::Control};

/// Sequence numbers wrap: a difference below this counts as "not before".
const HALF: u32 = 1 << 31;
/// The most holes remembered, so that a hostile capture cannot grow the list without bound.
const MAX_GAPS: usize = 64;

/// Octets not in the stream: `missing` octets starting at sequence number `sequence`, never captured, or captured
/// ahead of a hole and not held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gap {
    /// The first octet missing.
    pub sequence: u32,
    /// How many octets.
    pub missing: u32,
}

/// What `follow` found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Stream {
    /// The bytes, in order up to the first hole that stayed open.
    pub bytes: Vec<u8>,
    /// Holes that were still open at the end of the capture, in the order they were met.
    pub gaps: Vec<Gap>,
    /// Segments with data that were joined or partly joined.
    pub segments: u64,
    /// A segment was cut by the capture's snapshot length, in its data or its TCP header, or was an IP fragment, so
    /// octets are missing.
    pub cut: bool,
}

/// Whether the capture cut into the TCP header of a packet that is, or without its ports may be, of this direction.
fn header_cut(packet: &Packet<'_>, from: Endpoint, to: Endpoint) -> bool {
    let may_be = |seen: Option<Endpoint>, wanted: Endpoint| {
        seen.is_some_and(|end| {
            end.address == wanted.address && (end.port.is_none() || end.port == wanted.port)
        })
    };
    packet.protocol == Protocol::Tcp
        && packet.anomalies.net.contains(Flags::TRUNCATED)
        && may_be(packet.source, from)
        && may_be(packet.destination, to)
}

/// The bytes `from` sent `to`.
pub(crate) fn follow(file: &[u8], from: Endpoint, to: Endpoint) -> Result<Stream, flow::Error> {
    let mut stream = Stream::default();
    let mut state: Option<(u32, u32)> = None; // (next to take, furthest end seen)
    let mut gaps: Vec<Gap> = Vec::new();
    for packet in flow::packets(file)? {
        let packet = packet?;
        let Some(tcp) = packet.tcp() else {
            stream.cut |= header_cut(&packet, from, to);
            continue;
        };
        if (packet.source, packet.destination) != (Some(from), Some(to)) {
            continue;
        }
        let syn = u32::from(tcp.control.has(Control::SYN));
        let first = tcp.sequence.wrapping_add(syn);
        let (next, reach) = state.get_or_insert((first, first));
        // Before the payload is looked at: a cut can take all of it.
        stream.cut |= packet.anomalies.net.contains(Flags::TRUNCATED)
            || packet.anomalies.net.contains(Flags::FRAGMENT);
        if tcp.payload.is_empty() {
            continue;
        }
        let end = first.wrapping_add(u32::try_from(tcp.payload.len()).unwrap_or(HALF));
        if end.wrapping_sub(*reach) < HALF {
            *reach = end;
        }
        let behind = next.wrapping_sub(first); // Octets already taken; huge when the segment is ahead.
        if let Some(new) = tcp.payload.get(behind as usize..) {
            stream.bytes.extend_from_slice(new);
            stream.segments += 1;
            *next = end;
        } else if first.wrapping_sub(*next) < HALF
            && gaps.len() < MAX_GAPS
            && !gaps.iter().any(|g| g.sequence == *next)
        {
            gaps.push(Gap {
                sequence: *next,
                missing: first.wrapping_sub(*next),
            });
        }
    }
    if let Some((next, reach)) = state {
        // A hole the stream later passed was filled by a late segment.
        gaps.retain(|g| !(1..HALF).contains(&next.wrapping_sub(g.sequence)));
        // The segments skipped behind such a hole are still not in the stream.
        if next != reach && !gaps.iter().any(|g| g.sequence == next) {
            gaps.push(Gap {
                sequence: next,
                missing: reach.wrapping_sub(next),
            });
        }
    }
    stream.gaps = gaps;
    Ok(stream)
}

/// The text the program prints.
pub(crate) fn render(stream: &Stream) -> String {
    let mut out = format!(
        "{} bytes from {} segments\n",
        stream.bytes.len(),
        stream.segments
    );
    for gap in &stream.gaps {
        let _ = writeln!(
            out,
            "gap: {} octets missing at sequence {}",
            gap.missing, gap.sequence
        );
    }
    if stream.cut {
        out += "some segment was cut short or fragmented: octets are missing\n";
    }
    if stream.gaps.is_empty() && !stream.cut {
        out += "complete\n";
    }
    out
}

fn endpoint(text: &str) -> Result<Endpoint, String> {
    let address: SocketAddr = text
        .parse()
        .map_err(|_| format!("not an address:port: {text}"))?;
    Ok(Endpoint {
        address: address.ip(),
        port: Some(address.port()),
    })
}

/// The whole program apart from printing: the arguments after the program name, to the text or a message.
pub(crate) fn run(args: &[String]) -> Result<String, String> {
    const USAGE: &str = "usage: tcp_follow <capture> <from ip:port> <to ip:port> [--out FILE]";
    let (mut positional, mut out) = (Vec::new(), None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--out" {
            out = Some(args.next().ok_or(USAGE)?);
        } else {
            positional.push(arg);
        }
    }
    let [path, from, to] = positional[..] else {
        return Err(USAGE.into());
    };
    let (from, to) = (endpoint(from)?, endpoint(to)?);
    let file = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let stream = follow(&file, from, to).map_err(|e| format!("{path}: {e}"))?;
    if let Some(out) = out {
        // `create_new` refuses a file that exists, the input capture among them.
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(out)
            .and_then(|mut sink| std::io::Write::write_all(&mut sink, &stream.bytes))
            .map_err(|e| format!("{out}: {e}"))?;
    }
    Ok(render(&stream))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
