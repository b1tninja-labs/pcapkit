//! Writes a capture of frames composed layer by layer: a DHCP-shaped UDP broadcast, a TCP SYN over IPv6 behind a
//! VLAN tag, and a copy of the first with a wrong checksum.
//!
//!     cargo run -p pcapkit --example generate -- out.pcapng
//!
//! Nothing is sent; an existing output file is never overwritten.

use std::io::Write as _;
use std::process::ExitCode;

use pcapkit::Timestamp;
use pcapkit::build::{self, Builder, Ethernet, Ipv4, Ipv6, Tcp, Udp, Vlan};
use pcapkit::link::MacAddr;
use pcapkit::net::tcp::Control;
use pcapkit::pcap::linktype;

const CLIENT: MacAddr = MacAddr([2, 0, 0, 0, 0, 1]);
const SERVER: MacAddr = MacAddr([2, 0, 0, 0, 0, 2]);

/// The three frames.
pub(crate) fn frames() -> Result<Vec<Vec<u8>>, build::Error> {
    let mut discover = Builder::new()
        .push(Ethernet::new(CLIENT, MacAddr([0xff; 6])))
        .push(Ipv4::new([0; 4], [255; 4]))
        .push(Udp::new(68, 67))
        .payload(b"discover");
    let first = discover.build()?;

    let mut source = [0; 16];
    source[..2].copy_from_slice(&[0xfe, 0x80]);
    let mut destination = source;
    source[15] = 1;
    destination[15] = 2;
    let mut tcp = Tcp::new(50_000, 80).mss(1440);
    tcp.control = Control(Control::SYN);
    let syn = Builder::new()
        .push(Ethernet::new(CLIENT, SERVER))
        .push(Vlan::new(100))
        .push(Ipv6::new(source, destination))
        .push(tcp)
        .build()?;

    // The layers of a builder can be changed and built again.
    let mut wrong = Udp::new(68, 67);
    wrong.checksum = Some(0xdead);
    discover.layers[2] = wrong.into();
    Ok(vec![first, syn, discover.build()?])
}

/// A pcapng file of [`frames`], a second apart.
pub(crate) fn capture() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let timed = (1..)
        .zip(frames()?)
        .filter_map(|(secs, frame)| Some((Timestamp::new(secs, 0)?, frame)));
    Ok(build::pcapng_file(linktype::ETHERNET, timed)?)
}

fn run(path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let file = capture()?;
    // `create_new` refuses a file that exists.
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?
        .write_all(&file)?;
    Ok(())
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(path), None) = (args.next(), args.next()) else {
        eprintln!("usage: generate <out.pcapng>");
        return ExitCode::from(2);
    };
    match run(&path) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{path}: {error}");
            ExitCode::FAILURE
        }
    }
}
