//! Transport-neutral compressed audio. The Server never decodes or re-encodes Opus.
//! Sequence/timestamp are Ycall wire fields, independent of an RTP/WebRTC runtime.
use std::time::Duration;
pub const TRACKS: usize = 20;
pub const MAX_PACKET_AGE: Duration = Duration::from_millis(160);
#[derive(Clone)]
pub(crate) struct OpusPacket {
    pub sequence_number: u16,
    pub timestamp: u32,
    pub payload: bytes::Bytes,
}
