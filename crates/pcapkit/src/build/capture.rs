//! Built frames as a capture file, through the writers of [`crate::pcap`] and [`crate::pcapng`].

use crate::pcap::{self, ByteOrder, Header, MAX_RECORD_LEN, Resolution};
use crate::pcapng::{self, Endian, ErrorKind, OPT_IF_TSRESOL, PacketRecord, RawOption};
use crate::{LinkType, Timestamp};

/// A little-endian pcap file with nanosecond times, holding `frames` whole.
///
/// `link_type` says what the frames start with: [`pcap::linktype::ETHERNET`] for those that start with
/// [`super::Ethernet`].
///
/// # Errors
///
/// As [`pcap::Writer::new`] and [`pcap::Writer::write_record`].
pub fn pcap_file<F: AsRef<[u8]>>(
    link_type: LinkType,
    frames: impl IntoIterator<Item = (Timestamp, F)>,
) -> Result<Vec<u8>, pcap::WriteError> {
    let header = Header::new(
        ByteOrder::Little,
        Resolution::Nanos,
        MAX_RECORD_LEN,
        link_type,
    )?;
    let mut writer = pcap::Writer::new(Vec::new(), header)?;
    for (time, frame) in frames {
        let data = frame.as_ref();
        let original = u32::try_from(data.len()).unwrap_or(u32::MAX);
        writer.write_record(time, original, data)?;
    }
    Ok(writer.into_inner())
}

/// A little-endian pcapng file of one section and one interface with nanosecond times and no snapshot length,
/// holding `frames` whole.
///
/// # Errors
///
/// As [`pcapng::Writer::interface`], [`pcapng::Writer::ticks`] and [`pcapng::Writer::packet`].
pub fn pcapng_file<F: AsRef<[u8]>>(
    link_type: LinkType,
    frames: impl IntoIterator<Item = (Timestamp, F)>,
) -> Result<Vec<u8>, pcapng::WriteError> {
    let mut writer = pcapng::Writer::new(Vec::new(), Endian::Little, &[])?;
    let nanos = RawOption {
        code: OPT_IF_TSRESOL,
        value: &[9],
    };
    let interface = writer.interface(link_type, 0, &[nanos])?;
    for (time, frame) in frames {
        let data = frame.as_ref();
        let original_len = u32::try_from(data.len()).map_err(|_| {
            pcapng::WriteError::Invalid(ErrorKind::BlockTooLong {
                length: u32::MAX,
                cap: crate::limits::MAX_BLOCK_LEN,
            })
        })?;
        let ticks = writer.ticks(interface, time)?;
        writer.packet(&PacketRecord {
            interface,
            ticks,
            original_len,
            data,
            options: &[],
        })?;
    }
    Ok(writer.into_inner())
}
