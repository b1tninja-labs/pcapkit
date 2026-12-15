//! What a stated length, or an address the packet does not show, means for the decoded view.

use pcapkit::link::{Protocol, Unsupported, ethernet};

fn frame(type_or_length: u16, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
    bytes.extend(type_or_length.to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

#[test]
fn a_snap_header_is_not_read_out_of_the_padding() {
    // RFC 9542 3: the field is the length of the frame data; RFC 1042: LLC and SNAP are eight octets.
    let mut data = vec![0xAA, 0xAA, 0x03];
    data.resize(46, 0);
    let bytes = frame(3, &data);
    assert_eq!(
        ethernet(&bytes).unwrap().protocol,
        Protocol::Unsupported(Unsupported::Llc)
    );
    let bytes = frame(8, &data);
    assert_eq!(
        ethernet(&bytes).unwrap().protocol,
        Protocol::Unsupported(Unsupported::Snap {
            oui: [0; 3],
            protocol: 0
        })
    );
}
