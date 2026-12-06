//! Types shared by the capture-file readers and the decoders.

/// A capture timestamp: seconds and nanoseconds since the epoch the source format defines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    /// Whole seconds.
    pub secs: u64,
    /// Nanoseconds within the second, always below 1_000_000_000.
    pub nanos: u32,
}

impl Timestamp {
    /// Builds a timestamp, or `None` when `nanos` is not below one second.
    #[must_use]
    pub const fn new(secs: u64, nanos: u32) -> Option<Self> {
        if nanos < 1_000_000_000 {
            Some(Self { secs, nanos })
        } else {
            None
        }
    }
}

/// A link-layer header type number as registered for capture files. Unknown numbers are kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LinkType(pub u32);
