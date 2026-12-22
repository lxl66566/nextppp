//! Mux wire protocol (v2): every post-handshake nextppp message carries one
//! mux frame, so many logical streams share a single tunnel connection.
//!
//! ```text
//! message = [kind u8][stream_id varint][payload...]
//!
//! OPEN   c->s  payload = ProxyAddr encoding   open a new stream
//! REPLY  s->c  payload = [status u8]          open verdict (STATUS_*)
//! DATA   both  payload = stream bytes (non-empty)
//! EOF    both  half-close: forwards a TCP write-side shutdown
//! CLOSE  both  abortive teardown: forwards a TCP reset or closes a datagram flow
//! WINDOW both  payload = varint credit increment (see [`INITIAL_WINDOW`])
//! PING   both  tunnel keepalive request, stream id 0, empty payload
//! PONG   both  tunnel keepalive reply, stream id 0, empty payload
//! OPEN_DATAGRAM c->s payload = ProxyAddr encoding  open a UDP flow to the target
//! DATA_DATAGRAM both payload = one UDP datagram (<= [`MAX_DATAGRAM_PAYLOAD`])
//! ```
//!
//! Per-stream flow control: each endpoint starts every TCP stream with
//! [`INITIAL_WINDOW`] bytes of receive credit in both directions, spends
//! credit as DATA is queued, and sends WINDOW increments as its pump
//! consumes bytes out of the inbound mailbox. OPEN/REPLY payloads stay
//! unchanged because the initial window is a shared constant. Datagram
//! flows share the stream id space and the fair outbound scheduler but do
//! not use credit windows: UDP is lossy, so datagrams are queued in a
//! bounded per-stream FIFO and dropped when it is full instead of parking
//! the sender. A datagram never spans frames; payloads above
//! [`MAX_DATAGRAM_PAYLOAD`] are dropped.
//!
//! One datagram flow maps to one destination: `OPEN_DATAGRAM` carries the
//! target address and the peer binds a connected socket for source
//! filtering, so `DATA_DATAGRAM` frames need no per-datagram address header.
//! `EOF` and `WINDOW` apply to TCP streams only; `CLOSE` tears down either
//! mode.
//!
//! Only the client opens streams, so a single per-tunnel counter suffices
//! for stream ids (no odd/even split). `EOF`/`CLOSE` exist because the
//! nextppp framing itself has no in-band stream-level close: a tunnel-wide
//! TCP FIN would kill every stream at once.
//!
//! Stream id [`CONTROL_STREAM`] (0) is reserved for the tunnel-level
//! `PING`/`PONG` frames; real stream ids start at 1. Both ends ship from
//! one binary, so there is no cross-version negotiation: a peer that
//! cannot decode a frame kind tears the tunnel down (`MuxError`), which is
//! the only safe response without a skippable length prefix.
//!
//! HEAD-OF-LINE NOTE: streams on one tunnel share its TCP congestion and
//! loss fate; the client pool spreads streams over several tunnels to
//! bound the blast radius (see `docs/extreme-network-optimization.md` B8).

use thiserror::Error;

/// Stream identifier within one tunnel (varint-encoded on the wire).
pub type StreamId = u32;

/// Maximum encoded size of a frame header: kind byte + 5 varint bytes.
pub const HEADER_MAX: usize = 1 + 5;

/// Stream id reserved for tunnel-level control frames (`PING`/`PONG`).
/// Real streams are allocated from 1 upwards.
pub const CONTROL_STREAM: StreamId = 0;

/// Maximum UDP payload bytes carried by one `DATA_DATAGRAM` frame. Larger
/// datagrams are dropped, never fragmented across frames.
pub const MAX_DATAGRAM_PAYLOAD: usize = 32 * 1024;

const _: () = assert!(MAX_DATAGRAM_PAYLOAD + HEADER_MAX <= nextppp_core::PPP_BUFFER_SIZE);

/// Initial per-stream receive credit (bytes), identical in both directions
/// and implied at OPEN/REPLY time. Must stay below the inbound mailbox
/// abort budget (`tunnel::STREAM_QUEUE_MAX`) so a peer that honours the
/// advertised window never trips the hostile-peer abort.
pub const INITIAL_WINDOW: u32 = 256 * 1024;

/// Maximum bytes a compliant peer may hold as unspent credit: WINDOW
/// increments only replace consumed credit, so the credit can never climb
/// back above the initial window.
pub const MAX_STREAM_CREDIT: u32 = INITIAL_WINDOW;

/// Mux frame kind; the first byte of every frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    /// Client -> server: open a stream to the encoded target.
    Open,
    /// Server -> client: stream-open verdict (`STATUS_OK`/`STATUS_REFUSED`).
    Reply,
    /// Stream payload (both directions).
    Data,
    /// Half-close (both directions).
    Eof,
    /// Abortive teardown (both directions).
    Close,
    /// Tunnel keepalive request (stream id [`CONTROL_STREAM`], no payload).
    Ping,
    /// Tunnel keepalive reply (stream id [`CONTROL_STREAM`], no payload).
    Pong,
    /// Stream receive-credit increment (both directions, varint payload).
    Window,
    /// Client -> server: open a UDP flow to the encoded target.
    OpenDatagram,
    /// UDP datagram payload (both directions, one datagram per frame).
    DataDatagram,
}

/// Transport mode of one mux stream; selects the OPEN/DATA frame kinds and
/// flow-control behaviour (credit windows for TCP, bounded drop for UDP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamMode {
    /// TCP byte stream (`Open`/`Data`/`Eof`/`Window`).
    Tcp,
    /// UDP datagram flow (`OpenDatagram`/`DataDatagram`).
    Datagram,
}

impl StreamMode {
    /// Frame kind opening a stream of this mode.
    #[must_use]
    pub const fn open_kind(self) -> FrameKind {
        match self {
            Self::Tcp => FrameKind::Open,
            Self::Datagram => FrameKind::OpenDatagram,
        }
    }
}

impl FrameKind {
    const CLOSE: u8 = 0x04;
    const DATA: u8 = 0x02;
    const DATA_DATAGRAM: u8 = 0x09;
    const EOF: u8 = 0x03;
    const OPEN: u8 = 0x00;
    const OPEN_DATAGRAM: u8 = 0x08;
    const PING: u8 = 0x05;
    const PONG: u8 = 0x06;
    const REPLY: u8 = 0x01;
    const WINDOW: u8 = 0x07;

    fn from_u8(v: u8) -> Option<Self> {
        match v {
            Self::OPEN => Some(Self::Open),
            Self::REPLY => Some(Self::Reply),
            Self::DATA => Some(Self::Data),
            Self::EOF => Some(Self::Eof),
            Self::CLOSE => Some(Self::Close),
            Self::PING => Some(Self::Ping),
            Self::PONG => Some(Self::Pong),
            Self::WINDOW => Some(Self::Window),
            Self::OPEN_DATAGRAM => Some(Self::OpenDatagram),
            Self::DATA_DATAGRAM => Some(Self::DataDatagram),
            _ => None,
        }
    }

    /// Wire byte of this kind.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Open => Self::OPEN,
            Self::Reply => Self::REPLY,
            Self::Data => Self::DATA,
            Self::Eof => Self::EOF,
            Self::Close => Self::CLOSE,
            Self::Ping => Self::PING,
            Self::Pong => Self::PONG,
            Self::Window => Self::WINDOW,
            Self::OpenDatagram => Self::OPEN_DATAGRAM,
            Self::DataDatagram => Self::DATA_DATAGRAM,
        }
    }
}

/// Errors while parsing a mux frame header.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MuxError {
    /// Empty message (frames carry at least kind + stream id).
    #[error("empty mux frame")]
    Empty,
    /// Varint stream id runs past the message end.
    #[error("truncated stream id")]
    TruncatedStreamId,
    /// Unknown frame kind byte.
    #[error("unknown mux frame kind {0:#04x}")]
    UnknownKind(u8),
    /// WINDOW payload is not a single positive varint within the credit
    /// ceiling.
    #[error("malformed window credit")]
    MalformedWindow,
}

/// An encoded frame header (kind + varint stream id), stack-allocated for
/// direct use as the `prefix` of `Session::encrypt_into_prefixed`.
pub struct FrameHeader {
    buf: [u8; HEADER_MAX],
    len: usize,
}

impl FrameHeader {
    /// Encodes `kind` and `stream` into a ready-to-use header.
    #[must_use]
    pub fn new(kind: FrameKind, stream: StreamId) -> Self {
        let mut hdr = Self {
            buf: [0u8; HEADER_MAX],
            len: 0,
        };
        hdr.buf[0] = kind.as_u8();
        hdr.len = 1 + encode_varint(stream, &mut hdr.buf[1..]);
        hdr
    }

    /// The encoded header bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Parses the frame header off `msg`, returning kind, stream id and the
/// remaining payload.
///
/// # Errors
///
/// See [`MuxError`].
pub fn parse_frame(msg: &[u8]) -> Result<(FrameKind, StreamId, &[u8]), MuxError> {
    let (&kind, rest) = msg.split_first().ok_or(MuxError::Empty)?;
    let kind = FrameKind::from_u8(kind).ok_or(MuxError::UnknownKind(kind))?;
    let (stream, n) = decode_varint(rest).ok_or(MuxError::TruncatedStreamId)?;
    Ok((kind, stream, &rest[n..]))
}

/// Encodes a WINDOW payload: the credit increment as a single varint.
#[must_use]
pub fn encode_window(credit: u32) -> Vec<u8> {
    let mut payload = Vec::with_capacity(5);
    let mut buf = [0u8; 5];
    let n = encode_varint(credit, &mut buf);
    payload.extend_from_slice(&buf[..n]);
    payload
}

/// Decodes a WINDOW payload: exactly one positive varint no larger than
/// [`MAX_STREAM_CREDIT`]. Anything else is a protocol error.
///
/// # Errors
///
/// [`MuxError::MalformedWindow`] for truncated, trailing, zero or
/// over-ceiling credit.
pub fn decode_window(payload: &[u8]) -> Result<u32, MuxError> {
    let (credit, n) = decode_varint(payload).ok_or(MuxError::MalformedWindow)?;
    if n != payload.len() || credit == 0 || credit > MAX_STREAM_CREDIT {
        return Err(MuxError::MalformedWindow);
    }
    Ok(credit)
}

/// LEB128 varint: 7 bits per byte, MSB set on all but the last. Returns the
/// number of bytes written (1-5 for u32). `out` must hold at least 5 bytes.
pub fn encode_varint(mut v: u32, out: &mut [u8]) -> usize {
    let mut n = 0;
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out[n] = b;
        n += 1;
        if v == 0 {
            return n;
        }
    }
}

/// Inverse of [`encode_varint`]: the value and its encoded length, or
/// `None` on truncation/overflow (more than 5 bytes or bits past u32).
#[must_use]
pub fn decode_varint(buf: &[u8]) -> Option<(u32, usize)> {
    let mut v = 0u32;
    for (i, &b) in buf.iter().enumerate().take(5) {
        let bits = u32::from(b & 0x7f);
        // The 5th byte may carry at most 4 payload bits (32 = 4*7 + 4).
        if i == 4 && bits > 0x0f {
            return None;
        }
        v |= bits << (7 * i);
        if b & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

/// REPLY payload statuses (identical to protocol v1's `STATUS_*`).
pub use crate::proto::{STATUS_OK as REPLY_OK, STATUS_REFUSED as REPLY_REFUSED};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_boundaries() {
        for v in [
            0,
            1,
            127,
            128,
            300,
            16_383,
            16_384,
            2_097_151,
            2_097_152,
            268_435_455,
            268_435_456,
            u32::MAX,
        ] {
            let mut buf = [0u8; 5];
            let n = encode_varint(v, &mut buf);
            assert_eq!(decode_varint(&buf[..n]), Some((v, n)), "v={v}");
        }
    }

    #[test]
    fn varint_encoding_matches_leb128() {
        let mut buf = [0u8; 5];
        assert_eq!(encode_varint(0, &mut buf), 1);
        assert_eq!(buf[0], 0x00);
        let n = encode_varint(300, &mut buf);
        assert_eq!(&buf[..n], &[0xac, 0x02]);
        let n = encode_varint(u32::MAX, &mut buf);
        assert_eq!(&buf[..n], &[0xff, 0xff, 0xff, 0xff, 0x0f]);
    }

    #[test]
    fn varint_rejects_truncation_and_overflow() {
        assert_eq!(decode_varint(&[]), None);
        assert_eq!(decode_varint(&[0x80]), None);
        assert_eq!(decode_varint(&[0x80, 0x80, 0x80, 0x80, 0x80]), None);
        // 5th byte with more than 4 payload bits overflows u32.
        assert_eq!(decode_varint(&[0xff, 0xff, 0xff, 0xff, 0x1f]), None);
        assert_eq!(
            decode_varint(&[0xff, 0xff, 0xff, 0xff, 0x0f]),
            Some((u32::MAX, 5))
        );
    }

    #[test]
    fn frame_header_roundtrip() {
        for (kind, stream) in [
            (FrameKind::Open, 1),
            (FrameKind::Reply, 127),
            (FrameKind::Data, 128),
            (FrameKind::Eof, 70_000),
            (FrameKind::Close, u32::MAX),
            (FrameKind::Ping, CONTROL_STREAM),
            (FrameKind::Pong, CONTROL_STREAM),
            (FrameKind::Window, 1),
            (FrameKind::Window, 128),
            (FrameKind::Ping, 9),
            (FrameKind::OpenDatagram, 1),
            (FrameKind::DataDatagram, 70_000),
            (FrameKind::DataDatagram, u32::MAX),
        ] {
            let hdr = FrameHeader::new(kind, stream);
            let mut msg = hdr.as_slice().to_vec();
            msg.extend_from_slice(b"payload");
            let (k, s, payload) = parse_frame(&msg).unwrap();
            assert_eq!((k, s, payload), (kind, stream, &b"payload"[..]));
        }
    }

    #[test]
    fn control_frames_roundtrip_with_reserved_stream() {
        assert_eq!(CONTROL_STREAM, 0);
        for kind in [FrameKind::Ping, FrameKind::Pong] {
            let hdr = FrameHeader::new(kind, CONTROL_STREAM);
            let msg = hdr.as_slice().to_vec();
            assert_eq!(msg, vec![kind.as_u8(), 0x00]);
            assert_eq!(parse_frame(&msg), Ok((kind, CONTROL_STREAM, &[][..])));
        }
    }

    #[test]
    fn parse_rejects_malformed_frames() {
        assert_eq!(parse_frame(&[]), Err(MuxError::Empty));
        assert_eq!(parse_frame(&[0x02]), Err(MuxError::TruncatedStreamId));
        assert_eq!(parse_frame(&[0x02, 0x80]), Err(MuxError::TruncatedStreamId));
        assert_eq!(parse_frame(&[0x7f, 0x01]), Err(MuxError::UnknownKind(0x7f)));
    }

    #[test]
    fn window_credit_roundtrip_and_malformed() {
        for credit in [1, 127, 128, 4096, INITIAL_WINDOW] {
            let payload = encode_window(credit);
            assert_eq!(decode_window(&payload), Ok(credit), "credit={credit}");
        }
        // Empty, truncated, trailing byte, zero and over-ceiling credit are
        // all protocol errors.
        assert_eq!(decode_window(&[]), Err(MuxError::MalformedWindow));
        assert_eq!(decode_window(&[0x80]), Err(MuxError::MalformedWindow));
        let mut trailing = encode_window(1024);
        trailing.push(0);
        assert_eq!(decode_window(&trailing), Err(MuxError::MalformedWindow));
        assert_eq!(
            decode_window(&encode_window(0)),
            Err(MuxError::MalformedWindow)
        );
        assert_eq!(
            decode_window(&encode_window(MAX_STREAM_CREDIT + 1)),
            Err(MuxError::MalformedWindow)
        );
    }

    #[test]
    fn stream_mode_selects_distinct_open_kinds() {
        assert_eq!(StreamMode::Tcp.open_kind(), FrameKind::Open);
        assert_eq!(StreamMode::Datagram.open_kind(), FrameKind::OpenDatagram);
        assert_eq!(
            FrameHeader::new(FrameKind::OpenDatagram, 1).as_slice()[0],
            0x08
        );
        assert_eq!(
            FrameHeader::new(FrameKind::DataDatagram, 1).as_slice()[0],
            0x09
        );
        // A datagram payload at the cap still fits one frame with its
        // worst-case header.
        const {
            assert!(MAX_DATAGRAM_PAYLOAD + HEADER_MAX <= nextppp_core::PPP_BUFFER_SIZE);
        }
    }

    #[test]
    fn reply_status_constants_stable() {
        // The REPLY payload carries the same status bytes as protocol v1.
        assert_eq!(REPLY_OK, 0x00);
        assert_eq!(REPLY_REFUSED, 0x01);
    }
}
