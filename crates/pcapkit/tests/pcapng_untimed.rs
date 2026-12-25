//! A time that cannot be held, before 1970 or past `Timestamp` once `if_tsoffset` is added (4.2, 4.3), and the
//! round trip of power-of-two ticks (4.2), on hand-built bytes.

#[path = "pcapng_common.rs"]
mod common;

use common::*;
use pcapkit::pcapng::{Resolution, Writer};
use pcapkit::{Timestamp, flow};

/// `if_tsoffset` of `offset` seconds.
fn seconds(e: Endian, offset: i64) -> Vec<u8> {
    opt(e, 14, &u64b(e, u64::from_ne_bytes(offset.to_ne_bytes())))
}

fn at(secs: u64, nanos: u32) -> Timestamp {
    Timestamp::new(secs, nanos).unwrap()
}

/// An interface two seconds behind the epoch, a packet a second before it and one three seconds after it: once as
/// Enhanced Packet Blocks and once as obsolete Packet Blocks.
fn before_the_epoch(e: Endian, obsolete: bool) -> Vec<u8> {
    let packet = |ticks: u64, data: &[u8; 4]| {
        if obsolete {
            // Interface 0 and a drop count of 3 share the first word.
            let mut body = epb_body(e, 0, ticks, 4, 4, data);
            body[..4].copy_from_slice(&[u16b(e, 0), u16b(e, 3)].concat());
            block(e, 2, &body)
        } else {
            epb(e, 0, ticks, data, &[])
        }
    };
    [
        shb(e),
        idb(e, 1, 0, &seconds(e, -2)),
        packet(1_000_000, b"old!"),
        packet(5_000_000, b"new!"),
    ]
    .concat()
}

#[test]
fn a_lenient_reader_goes_on_past_a_time_before_the_epoch() {
    for e in BOTH {
        for obsolete in [false, true] {
            let file = before_the_epoch(e, obsolete);
            let found: Vec<_> = Reader::lenient(&file)
                .packets()
                .map(|p| p.map(|p| (p.data, p.timestamp)))
                .collect();
            assert_eq!(
                found,
                [Ok((&b"old!"[..], None)), Ok((&b"new!"[..], Some(at(3, 0))))]
            );
        }
    }
}

#[test]
fn a_strict_reader_still_stops_at_a_time_before_the_epoch() {
    for e in BOTH {
        for obsolete in [false, true] {
            let file = before_the_epoch(e, obsolete);
            assert_eq!(
                error(&file).kind,
                ErrorKind::TimestampRange { interface: 0 }
            );
        }
    }
}

#[test]
fn a_lenient_reader_goes_on_past_a_time_beyond_the_range() {
    let e = Endian::Little;
    let options = [opt(e, 9, &[0]), seconds(e, i64::MAX)].concat();
    let file = [
        shb(e),
        idb(e, 1, 0, &options),
        epb(e, 0, u64::MAX, b"late", &[]),
        epb(e, 0, 1, b"then", &[]),
    ]
    .concat();
    let found: Vec<_> = Reader::lenient(&file)
        .packets()
        .map(|p| p.map(|p| p.timestamp.map(|t| t.secs)))
        .collect();
    assert_eq!(found, [Ok(None), Ok(Some(1 << 63))]);
}

#[test]
fn a_lenient_feeder_goes_on_too() {
    let file = before_the_epoch(Endian::Big, false);
    let mut feeder = Feeder::new().strictness(false);
    feeder.push(&file);
    let mut times = Vec::new();
    while let Some(block) = feeder.next_block().unwrap() {
        times.extend(block.packet().map(|p| p.timestamp));
    }
    feeder.finish().unwrap();
    assert_eq!(times, [None, Some(at(3, 0))]);
}

#[test]
fn the_flow_view_marks_the_packet_and_reads_on() {
    for obsolete in [false, true] {
        let file = before_the_epoch(Endian::Little, obsolete);
        let found: Vec<_> = flow::packets_lenient(&file)
            .unwrap()
            .map(|p| p.map(|p| (p.time, p.anomalies.bad_timestamp)))
            .collect();
        assert_eq!(found, [Ok((None, true)), Ok((Some(at(3, 0)), false))]);
    }
}

/// The ticks that `Writer::ticks` gives back for the time the reader makes of `ticks`.
fn again(resolution: u8, ticks: u64) -> (Timestamp, u64) {
    let resolution = Resolution(resolution);
    let time = resolution.timestamp(ticks, 0).unwrap();
    (time, resolution.ticks(time, 0).unwrap())
}

#[test]
fn ticks_read_from_a_resolution_coarser_than_a_nanosecond_are_written_back_unchanged() {
    // Every power of two and ten whose unit is a nanosecond or longer, at both ends of a second.
    for resolution in (0x80..=0x9D).chain(0..=9) {
        let per_second = Resolution(resolution).units_per_second().unwrap();
        for part in (0..per_second.min(2048)).chain(per_second.saturating_sub(2048)..per_second) {
            let ticks = 7 * per_second + part;
            assert_eq!(again(resolution, ticks).1, ticks, "{resolution:#04x}");
        }
    }
}

#[test]
fn the_writer_gives_back_the_ticks_of_a_binary_resolution() {
    let mut writer = Writer::new(Vec::new(), Endian::Little, &[]).unwrap();
    let options = [pcapkit::pcapng::RawOption {
        code: 9,
        value: &[0x8A],
    }];
    let id = writer.interface(pcapkit::LinkType(1), 0, &options).unwrap();
    let time = Resolution(0x8A).timestamp(1, 0).unwrap();
    assert_eq!(time, at(0, 976_562));
    assert_eq!(writer.ticks(id, time).unwrap(), 1);
}

#[test]
fn a_time_no_tick_reads_as_is_still_cut_to_the_one_before_it() {
    let r = Resolution(0x8A); // 1/1024 s: tick 1 reads as 976_562 ns, tick 2 as 1_953_125 ns.
    for (nanos, ticks) in [
        (0, 0),
        (1, 0),
        (976_561, 0),
        (976_562, 1),
        (976_563, 1),
        (1_953_124, 1),
        (1_953_125, 2),
        (999_999_999, 1023),
    ] {
        assert_eq!(r.ticks(at(3, nanos), 0), Some(3 * 1024 + ticks), "{nanos}");
    }
}

#[test]
fn finer_than_a_nanosecond_the_time_survives_and_the_tick_may_not() {
    for resolution in [0x9E, 0xA8, 0xBF, 10, 19] {
        let per_second = Resolution(resolution).units_per_second().unwrap();
        for ticks in [0, 1, 2, 3, per_second - 1, per_second + 12_345] {
            let (time, back) = again(resolution, ticks);
            assert!(back <= ticks, "{resolution:#04x} {ticks}");
            assert_eq!(again(resolution, back).0, time, "{resolution:#04x} {ticks}");
        }
    }
}
