//! `hostile.fuzz`: a deterministic mutation corpus run through every reader, the chunked feeders, the flow
//! iterator, the layered decoders and the converter. Fixed seed, no third-party crates.
//!
//! Every offset of every fixture gets each bit flipped, each length-like value written over it in both byte orders,
//! and the file cut there; then random stacks of mutations follow. Nothing may panic, the chunked readers must
//! agree with the whole-input readers, and a conversion that succeeds must hold the packets of its input.

use std::fmt::Write as _;

use pcapkit::flow::{self, Packet, PortFilter};
use pcapkit::link::{self, MacAddr};
use pcapkit::net::{self, IpVersion, Network, Transport};
use pcapkit::pcap;
use pcapkit::pcapng;
use pcapkit::{LinkType, Timestamp};

const SEED: u64 = 0x7063_6170_6B69_7421;
/// Random mutants per fixture, after the exhaustive pass.
const RANDOM_ROUNDS: usize = 3_000;

/// `SplitMix64`.
struct Prng(u64);

impl Prng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % bound.max(1) as u64).unwrap()
    }
}

fn ipv4(protocol: u8, fragment: u16, options: &[u8], payload: &[u8]) -> Vec<u8> {
    let header = 20 + options.len();
    let mut out = vec![0x40 | u8::try_from(header / 4).unwrap(), 0];
    out.extend(u16::try_from(header + payload.len()).unwrap().to_be_bytes());
    out.extend([0, 7]);
    out.extend(fragment.to_be_bytes());
    out.extend([64, protocol, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
    out.extend_from_slice(options);
    out.extend_from_slice(payload);
    out
}

fn ipv6(next: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x60, 0, 0, 0];
    out.extend(u16::try_from(payload.len()).unwrap().to_be_bytes());
    out.extend([next, 64]);
    out.extend([0x11; 16]);
    out.extend([0x22; 16]);
    out.extend_from_slice(payload);
    out
}

fn udp() -> Vec<u8> {
    vec![0, 68, 0, 67, 0, 12, 0x12, 0x34, b'b', b'o', b'o', b't']
}

fn tcp() -> Vec<u8> {
    let mut out = vec![0x0F, 0xA0, 0, 80, 0, 0, 0, 1, 0, 0, 0, 2];
    out.extend([0x90, 0x02, 0xFF, 0xFF, 0, 0, 0, 0]);
    out.extend([2, 4, 5, 0xB4, 1, 3, 3, 7, 8, 10, 0, 0, 0, 1, 0, 0]);
    out.extend(b"GET");
    out
}

fn ethernet(tags: &[u16], kind: u16, data: &[u8]) -> Vec<u8> {
    let mut out = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
    for &tag in tags {
        out.extend(tag.to_be_bytes());
        out.extend([0x20, 0x05]);
    }
    out.extend(kind.to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn frames() -> Vec<Vec<u8>> {
    // Hop-by-hop, routing, destination options and fragment headers, then UDP.
    let chain = [
        &[43, 0, 1, 2, 0, 0, 5, 0][..],
        &[60, 0, 0, 1, 0, 0, 0, 0],
        &[44, 0, 0xC2, 4, 0, 0, 0, 0],
        &[17, 0, 0, 1, 0, 0, 0, 9],
        &udp(),
    ]
    .concat();
    vec![
        ethernet(
            &[],
            0x0800,
            &ipv4(17, 0x4000, &[7, 7, 4, 0, 0, 0, 0, 0], &udp()),
        ),
        ethernet(&[0x88A8, 0x8100], 0x0800, &ipv4(6, 0, &[], &tcp())),
        ethernet(&[], 0x86DD, &ipv6(0, &chain)),
        ethernet(&[0x8100], 0x86DD, &ipv6(6, &tcp())),
        ethernet(&[], 0x0800, &ipv4(17, 0x2000, &[], &udp())),
        ethernet(
            &[],
            0x002E,
            &[0xAA, 0xAA, 3, 0, 0, 0, 8, 0, 1, 2, 3, 4, 5, 6],
        ),
    ]
}

fn pcap_fixture(order: pcap::ByteOrder, resolution: pcap::Resolution) -> Vec<u8> {
    let header = pcap::Header::new(order, resolution, 65_535, pcap::linktype::ETHERNET).unwrap();
    let mut writer = pcap::Writer::new(Vec::new(), header).unwrap();
    for (secs, frame) in (7u64..).zip(frames()) {
        let time = Timestamp::new(secs, 5_000).unwrap();
        let len = u32::try_from(frame.len()).unwrap();
        writer
            .write_record(time, len + u32::from(secs % 2 == 1), &frame)
            .unwrap();
    }
    writer.into_inner()
}

fn block(endian: pcapng::Endian, kind: u32, body: &[u8]) -> Vec<u8> {
    let length = endian.u32_bytes(u32::try_from(body.len() + 12).unwrap());
    [&endian.u32_bytes(kind)[..], &length, body, &length].concat()
}

/// Two sections, one per byte order, with every block kind the reader decodes and some it does not.
fn pcapng_fixture(first: pcapng::Endian, second: pcapng::Endian, resolution: u8) -> Vec<u8> {
    let comment = pcapng::RawOption {
        code: pcapng::OPT_COMMENT,
        value: b"hi",
    };
    let mut writer = pcapng::Writer::new(Vec::new(), first, &[comment]).unwrap();
    let offset = first.u64_bytes(3);
    let options = [
        pcapng::RawOption {
            code: pcapng::OPT_IF_TSRESOL,
            value: &[resolution],
        },
        pcapng::RawOption {
            code: pcapng::OPT_IF_TSOFFSET,
            value: &offset,
        },
    ];
    let id = writer.interface(LinkType(1), 0, &options).unwrap();
    for (ticks, frame) in (1_000_000u64..).zip(frames()) {
        writer
            .packet(&pcapng::PacketRecord {
                interface: id,
                ticks,
                original_len: u32::try_from(frame.len()).unwrap(),
                data: &frame,
                options: &[comment],
            })
            .unwrap();
    }
    let mut file = writer.into_inner();
    file.extend(block(first, 5, &[0; 8]));

    let mut writer = pcapng::Writer::new(Vec::new(), second, &[]).unwrap();
    writer.interface(LinkType(1), 64, &[]).unwrap();
    file.extend(writer.into_inner());
    let frame = &frames()[0];
    let mut body = second
        .u32_bytes(u32::try_from(frame.len()).unwrap())
        .to_vec();
    body.extend_from_slice(frame);
    body.resize(body.len().next_multiple_of(4), 0);
    file.extend(block(second, pcapng::BLOCK_SIMPLE_PACKET, &body));
    file
}

/// One section of enhanced packets whose section length is stated, so that the converter gets to the end.
fn pcapng_simple() -> Vec<u8> {
    let mut writer = pcapng::Writer::new(Vec::new(), pcapng::Endian::Little, &[]).unwrap();
    let id = writer.interface(LinkType(1), 0, &[]).unwrap();
    for frame in frames() {
        writer
            .packet(&pcapng::PacketRecord {
                interface: id,
                ticks: 9,
                original_len: u32::try_from(frame.len()).unwrap(),
                data: &frame,
                options: &[],
            })
            .unwrap();
    }
    let mut file = writer.into_inner();
    let after = u64::try_from(file.len() - 28).unwrap();
    file[16..24].copy_from_slice(&after.to_le_bytes());
    file
}

fn fixtures() -> Vec<Vec<u8>> {
    use pcap::ByteOrder::{Big, Little};
    use pcap::Resolution::{Micros, Nanos};
    use pcapng::Endian;
    vec![
        pcap_fixture(Little, Micros),
        pcap_fixture(Big, Nanos),
        pcapng_fixture(Endian::Little, Endian::Big, 9),
        pcapng_fixture(Endian::Big, Endian::Little, 0x94),
        pcapng_simple(),
    ]
}

/// Pieces of 1 to 16 octets, now and then a large one.
fn chunks<'a>(mut input: &'a [u8], random: &mut Prng) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let bound = if random.below(8) == 0 { 512 } else { 16 };
        let (head, tail) = input.split_at((1 + random.below(bound)).min(input.len()));
        out.push(head);
        input = tail;
    }
    out
}

fn pcap_agreement(input: &[u8], options: pcap::Options, random: &mut Prng) {
    let mut whole = Vec::new();
    match pcap::Reader::with_options(input, options) {
        Ok(reader) => whole.extend(reader.map(|r| format!("{r:?}"))),
        Err(error) => whole.push(format!("{:?}", Err::<pcap::Record<'_>, _>(error))),
    }

    let mut stream = pcap::StreamReader::new(options);
    let mut pieces = Vec::new();
    let mut drain = |stream: &mut pcap::StreamReader| {
        loop {
            match stream.next_record() {
                Ok(Some(record)) => pieces.push(format!("{:?}", Ok::<_, pcap::Error>(record))),
                Ok(None) => return true,
                Err(error) => {
                    pieces.push(format!("{:?}", Err::<pcap::Record<'_>, _>(error)));
                    return false;
                }
            }
        }
    };
    let mut alive = true;
    for chunk in chunks(input, random) {
        stream.push(chunk);
        alive = drain(&mut stream);
        let _ = stream.needed();
        if !alive {
            break;
        }
    }
    if alive {
        stream.finish();
        drain(&mut stream);
    }
    assert_eq!(pieces, whole, "pcap chunked and whole reading differ");
}

fn pcapng_agreement(input: &[u8], strict: bool, random: &mut Prng) {
    let mut whole = String::new();
    let mut failed = None;
    for block in pcapng::Reader::new(input).strictness(strict) {
        match block {
            Ok(block) => writeln!(whole, "{block:?}").unwrap(),
            Err(error) => failed = Some(error),
        }
    }

    let mut feeder = pcapng::Feeder::new().strictness(strict);
    let mut pieces = String::new();
    let mut fed = None;
    'push: for chunk in chunks(input, random) {
        feeder.push(chunk);
        loop {
            match feeder.next_block() {
                Ok(Some(block)) => writeln!(pieces, "{block:?}").unwrap(),
                Ok(None) => break,
                Err(error) => {
                    fed = Some(error);
                    break 'push;
                }
            }
        }
    }
    let fed = fed.or(feeder.finish().err());
    assert_eq!(pieces, whole, "pcapng chunked and whole blocks differ");
    assert_eq!(fed, failed, "pcapng chunked and whole errors differ");
}

/// Calls everything a decoded packet offers.
fn inspect(packet: &Packet<'_>) {
    let _ = packet.anomalies.to_string();
    let _ = packet.direction(MacAddr([2, 0, 0, 0, 0, 1]));
    let _ = packet.udp();
    for end in [packet.source, packet.destination].into_iter().flatten() {
        let _ = end.to_string();
    }
    let mut ports = PortFilter::default();
    ports.udp.insert(67);
    ports.tcp.insert(80);
    let _ = ports.matches(packet);
    let Some(layered) = packet.ip else {
        return;
    };
    match layered.network {
        Some(Network::V4(p)) => {
            let _ = p.header.options().count();
            let _ = (p.fragment_key(), p.fragment_span(), p.header.checksum_ok());
        }
        Some(Network::V6(p)) => {
            for extension in p.extension_headers() {
                let _ = extension.options().count();
            }
            let _ = (p.fragment_key(), p.fragment_span());
        }
        Some(Network::V6Header(_)) | None => {}
    }
    if let Some(Transport::Tcp(segment)) = layered.transport {
        let _ = (segment.header_len(), segment.options().count());
    }
}

fn decoders(input: &[u8]) {
    let _ = link::ethernet(input);
    for hint in [None, Some(IpVersion::V4), Some(IpVersion::V6)] {
        let _ = net::decode(input, hint);
        let _ = net::decode_verifying(input, hint);
    }
}

type Seen<'a> = (Option<Timestamp>, LinkType, u32, &'a [u8]);

fn seen(input: &[u8]) -> Vec<Seen<'_>> {
    flow::packets(input)
        .unwrap()
        .map(|p| {
            let p = p.expect("a converted file reads strictly");
            (p.time, p.link_type, p.original_len, p.data)
        })
        .collect()
}

fn conversion(input: &[u8]) {
    let Ok(converted) = flow::convert(input) else {
        return;
    };
    let before = seen(input);
    let after = seen(&converted.bytes);
    assert_eq!(converted.packets, before.len() as u64);
    assert_eq!(after, before, "conversion changed the packets");
}

fn exercise(input: &[u8], random: &mut Prng) {
    for packets in [flow::packets(input), flow::packets_lenient(input)] {
        let Ok(packets) = packets else { continue };
        for packet in packets.flatten() {
            inspect(&packet);
            decoders(packet.data);
            // Start a decoder somewhere it was not meant to start.
            let at = random.below(packet.data.len() + 1);
            decoders(&packet.data[at..]);
        }
    }
    pcap_agreement(input, pcap::Options::strict(), random);
    pcap_agreement(input, pcap::Options::lenient(), random);
    pcapng_agreement(input, true, random);
    pcapng_agreement(input, false, random);
    conversion(input);
}

const VALUES: [u32; 20] = [
    0,
    1,
    2,
    3,
    4,
    5,
    8,
    12,
    16,
    20,
    28,
    40,
    0x7F,
    0xFF,
    0xFFFF,
    0x00FF_FFFF,
    0x0100_0000,
    0x7FFF_FFFF,
    0xFFFF_FFF0,
    0xFFFF_FFFF,
];

fn overwrite(bytes: &mut [u8], at: usize, value: &[u8]) {
    for (to, from) in bytes.iter_mut().skip(at).zip(value) {
        *to = *from;
    }
}

fn mutate(seed: &[u8], other: &[u8], random: &mut Prng) -> Vec<u8> {
    let mut out = seed.to_vec();
    for _ in 0..=random.below(5) {
        let at = random.below(out.len());
        let value = VALUES[random.below(VALUES.len())];
        match random.below(8) {
            0 if !out.is_empty() => out[at] ^= 1 << random.below(8),
            1 if !out.is_empty() => out[at] = random.next().to_le_bytes()[0],
            2 if random.below(2) == 0 => overwrite(&mut out, at & !3, &value.to_le_bytes()),
            2 => overwrite(&mut out, at & !3, &value.to_be_bytes()),
            3 => overwrite(&mut out, at, &value.to_be_bytes()[2..]),
            4 => out.truncate(at),
            5 => {
                let end = (at + 1 + random.below(64)).min(out.len());
                out.drain(at.min(end)..end);
            }
            6 => {
                let from = random.below(other.len());
                let end = (from + 1 + random.below(128)).min(other.len());
                out.splice(at..at, other[from..end].iter().copied());
            }
            _ => {
                let end = (at + 4 + random.below(64)).min(out.len());
                let piece = out[at.min(end)..end].to_vec();
                out.splice(at..at, piece);
            }
        }
    }
    out
}

#[test]
fn the_fixtures_are_valid() {
    for (index, fixture) in fixtures().iter().enumerate() {
        let packets: Result<Vec<_>, _> = flow::packets(fixture).unwrap().collect();
        assert!(packets.unwrap().len() >= 6, "fixture {index}");
    }
    for index in [0, 1, 4] {
        assert!(flow::convert(&fixtures()[index]).is_ok(), "fixture {index}");
    }
}

#[test]
fn every_offset_mutated() {
    let mut random = Prng(SEED);
    for fixture in fixtures() {
        for at in 0..fixture.len() {
            exercise(&fixture[..at], &mut random);
            let mut mutant = fixture.clone();
            mutant[at] ^= 1 << (at % 8);
            exercise(&mutant, &mut random);
            // Two of the values at each offset, in turn, so that the pass stays short.
            for pick in [at, at + 7] {
                let value = VALUES[pick % VALUES.len()];
                for bytes in [value.to_le_bytes(), value.to_be_bytes()] {
                    let mut mutant = fixture.clone();
                    overwrite(&mut mutant, at, &bytes);
                    exercise(&mutant, &mut random);
                }
            }
        }
    }
}

#[test]
fn random_mutants() {
    let mut random = Prng(!SEED);
    let fixtures = fixtures();
    for fixture in &fixtures {
        for _ in 0..RANDOM_ROUNDS {
            let other = &fixtures[random.below(fixtures.len())];
            exercise(&mutate(fixture, other, &mut random), &mut random);
        }
    }
}
