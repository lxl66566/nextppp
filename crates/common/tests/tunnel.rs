//! Async tunnel drivers over real loopback sockets: writer batching,
//! incremental frame reassembly and clean-EOF propagation.

// Test fixtures use mirrored c_/s_ names and small index casts.
#![allow(
    clippy::similar_names,
    clippy::cast_possible_truncation,
    clippy::items_after_statements
)]

use std::{
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

use nextppp_common::{
    mux::{CONTROL_STREAM, FrameKind, encode_varint},
    tunnel::{
        BufferPool, FrameError, FrameReader, IDLE_TIMEOUT, OutFrame, PING_INTERVAL, TxWire,
        run_writer,
    },
};
use nextppp_core::{Error, ObfuscationKey, SessionRole, SessionRx, SessionTx, Transmission};
use tokio::sync::mpsc;

/// Handshakes a loopback pair and returns both ends as split async
/// halves over tokio streams.
fn tunnel_pair() -> (
    (SessionTx, SessionRx, tokio::net::TcpStream),
    (SessionTx, SessionRx, tokio::net::TcpStream),
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut t = Transmission::new(stream, ObfuscationKey::default());
        t.handshake_server(1, true).unwrap();
        t
    });
    let mut client = Transmission::new(
        std::net::TcpStream::connect(addr).unwrap(),
        ObfuscationKey::default(),
    );
    client.handshake_client(SessionRole::MuxTunnel).unwrap();
    let server = server.join().unwrap();

    let to_async = |t: Transmission<std::net::TcpStream>| {
        let (session, io) = t.into_session();
        io.set_nonblocking(true).unwrap();
        let sock = tokio::net::TcpStream::from_std(io).unwrap();
        let (tx, rx) = session.split();
        (tx, rx, sock)
    };
    (to_async(client), to_async(server))
}

#[tokio::test]
async fn writer_reader_roundtrip_mixed_sizes() {
    let ((c_txs, _, c_sock), (_, s_rxs, s_sock)) = tunnel_pair();
    let (c_rd, c_wr) = c_sock.into_split();
    let (s_rd, _sw) = s_sock.into_split();
    drop(c_rd);

    let (out_tx, out_rx) = mpsc::channel::<OutFrame>(256);
    let writer = tokio::spawn(run_writer(
        TxWire::Session(Box::new(c_txs)),
        c_wr,
        out_rx,
        BufferPool::default(),
    ));
    let mut reader = FrameReader::new(s_rxs, s_rd, BufferPool::default());

    let payloads: Vec<Vec<u8>> = vec![
        b"one".to_vec(),
        vec![0x55; 16 * 1024],
        b"three".to_vec(),
        vec![0xaa; 60_000],
    ];
    for (i, p) in (1u32..).zip(payloads.iter()) {
        out_tx
            .send(OutFrame::new(FrameKind::Data, i, p.clone()))
            .await
            .unwrap();
    }
    for (i, p) in payloads.iter().enumerate() {
        let frame = reader.next().await.unwrap().expect("frame");
        assert_eq!(
            (frame.kind, frame.stream, &frame.payload[..]),
            (FrameKind::Data, i as u32 + 1, &p[..])
        );
    }

    // Dropping every sender ends the writer, which shuts the write half
    // down: the reader observes a clean tunnel EOF (Ok(None)).
    drop(out_tx);
    writer.await.unwrap();
    assert_eq!(reader.next().await.unwrap(), None);
}

#[tokio::test]
async fn backlog_is_batched_but_order_preserved() {
    let ((c_txs, _, c_sock), (_, s_rxs, s_sock)) = tunnel_pair();
    let (_cr, c_wr) = c_sock.into_split();
    let (s_rd, _sw) = s_sock.into_split();

    // Fill the channel faster than the writer drains: exercises the
    // try_recv batching path without depending on timing.
    const N: u32 = 500;

    let (out_tx, out_rx) = mpsc::channel::<OutFrame>(4096);
    tokio::spawn(run_writer(
        TxWire::Session(Box::new(c_txs)),
        c_wr,
        out_rx,
        BufferPool::default(),
    ));
    let mut reader = FrameReader::new(s_rxs, s_rd, BufferPool::default());

    for i in 0..N {
        out_tx
            .send(OutFrame::new(
                FrameKind::Data,
                i,
                format!("frame-{i}").into_bytes(),
            ))
            .await
            .unwrap();
    }
    for i in 0..N {
        let frame = reader.next().await.unwrap().expect("frame");
        assert_eq!(frame.kind, FrameKind::Data);
        assert_eq!(frame.stream, i);
        assert_eq!(frame.payload, format!("frame-{i}").as_bytes());
    }
}

#[tokio::test]
async fn bidirectional_simultaneous() {
    let ((c_txs, c_rxs, c_sock), (s_txs, s_rxs, s_sock)) = tunnel_pair();
    let (c_rd, c_wr) = c_sock.into_split();
    let (s_rd, s_wr) = s_sock.into_split();

    let (c_tx, c_rx) = mpsc::channel::<OutFrame>(256);
    let (s_tx, s_rx) = mpsc::channel::<OutFrame>(256);
    tokio::spawn(run_writer(
        TxWire::Session(Box::new(c_txs)),
        c_wr,
        c_rx,
        BufferPool::default(),
    ));
    tokio::spawn(run_writer(
        TxWire::Session(Box::new(s_txs)),
        s_wr,
        s_rx,
        BufferPool::default(),
    ));
    let mut client_reader = FrameReader::new(c_rxs, c_rd, BufferPool::default());
    let mut server_reader = FrameReader::new(s_rxs, s_rd, BufferPool::default());

    let up = tokio::spawn(async move {
        for i in 0..100u32 {
            c_tx.send(OutFrame::new(FrameKind::Data, 1, vec![b'u'; 1024]))
                .await
                .unwrap();
            let _ = i;
        }
        for _ in 0..100u32 {
            server_reader.next().await.unwrap().expect("up frame");
        }
    });
    let down = tokio::spawn(async move {
        for _ in 0..100u32 {
            s_tx.send(OutFrame::new(FrameKind::Data, 1, vec![b'd'; 1024]))
                .await
                .unwrap();
        }
        for _ in 0..100u32 {
            client_reader.next().await.unwrap().expect("down frame");
        }
    });
    up.await.unwrap();
    down.await.unwrap();
}

// ---------------------------------------------------------------------------
// Prefix framing (bonded carriers): mux messages with a varint length
// prefix over an already decrypted byte stream.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn prefix_framing_roundtrip_and_clean_eof() {
    let (a, b) = tokio::io::duplex(4096);
    let (a_r, a_w) = tokio::io::split(a);
    let (b_r, _b_w) = tokio::io::split(b);
    drop(a_r);

    let (out_tx, out_rx) = mpsc::channel::<OutFrame>(256);
    let writer = tokio::spawn(run_writer(
        TxWire::Prefix,
        a_w,
        out_rx,
        BufferPool::default(),
    ));
    let mut reader = FrameReader::prefix(b_r, BufferPool::default());

    let payloads: Vec<Vec<u8>> = vec![
        b"one".to_vec(),
        vec![0x55; 16 * 1024],
        b"three".to_vec(),
        vec![0xaa; 60_000],
    ];
    for (i, p) in (1u32..).zip(payloads.iter()) {
        out_tx
            .send(OutFrame::new(FrameKind::Data, i, p.clone()))
            .await
            .unwrap();
    }
    for (i, p) in payloads.iter().enumerate() {
        let frame = reader.next().await.unwrap().expect("frame");
        assert_eq!(
            (frame.kind, frame.stream, &frame.payload[..]),
            (FrameKind::Data, i as u32 + 1, &p[..])
        );
    }

    drop(out_tx);
    writer.await.unwrap();
    assert_eq!(reader.next().await.unwrap(), None);
}

#[tokio::test]
async fn prefix_rejects_malformed_lengths() {
    use tokio::io::AsyncWriteExt;

    async fn first_error(bytes: &[u8]) -> Error {
        let (a, b) = tokio::io::duplex(64);
        let (_a_r, mut a_w) = tokio::io::split(a);
        let (b_r, _b_w) = tokio::io::split(b);
        let mut reader = FrameReader::prefix(b_r, BufferPool::default());
        a_w.write_all(bytes).await.unwrap();
        match reader.next().await.unwrap_err() {
            FrameError::Wire(e) => e,
            FrameError::Mux(e) => panic!("unexpected mux error: {e}"),
            FrameError::IdleTimeout => panic!("unexpected idle timeout"),
        }
    }

    // Zero-length message.
    assert!(matches!(first_error(&[0x00]).await, Error::ZeroLength));
    // Varint that can never decode into u32.
    assert!(matches!(
        first_error(&[0xff, 0xff, 0xff, 0xff, 0x1f]).await,
        Error::InvalidFrame
    ));
    // Length beyond the frame cap.
    let mut oversize = [0u8; 5];
    let n = encode_varint(200_000, &mut oversize);
    assert!(matches!(
        first_error(&oversize[..n]).await,
        Error::FrameTooLarge { .. }
    ));
}

// ---------------------------------------------------------------------------
// Tunnel heartbeat: PING/PONG keepalive and idle silence timeout
// ---------------------------------------------------------------------------

#[tokio::test]
async fn writer_emits_ping_only_while_outbound_idle() {
    let ((c_txs, _, c_sock), (_, s_rxs, s_sock)) = tunnel_pair();
    let (_cr, c_wr) = c_sock.into_split();
    let (s_rd, _sw) = s_sock.into_split();
    let (out_tx, out_rx) = mpsc::channel::<OutFrame>(16);
    let _writer = tokio::spawn(run_writer(
        TxWire::Session(Box::new(c_txs)),
        c_wr,
        out_rx,
        BufferPool::default(),
    ));
    let mut reader = FrameReader::new(s_rxs, s_rd, BufferPool::default());

    // DATA spaced 2/3 of PING_INTERVAL apart resets the writer's idle
    // timer: the reader sees the DATA frames without an interleaved PING.
    for i in 0..2u8 {
        tokio::time::sleep(PING_INTERVAL * 2 / 3).await;
        out_tx
            .send(OutFrame::new(FrameKind::Data, 7, vec![i]))
            .await
            .unwrap();
        let frame = reader.next().await.unwrap().expect("data frame");
        assert_eq!(
            (frame.kind, frame.stream, frame.payload),
            (FrameKind::Data, 7, vec![i])
        );
    }
    // Idle past the interval: the writer emits the tunnel PING itself on
    // the reserved control stream.
    let frame = reader.next().await.unwrap().expect("ping frame");
    assert_eq!(
        (frame.kind, frame.stream, frame.payload),
        (FrameKind::Ping, CONTROL_STREAM, Vec::new())
    );
}

#[tokio::test]
async fn reader_times_out_on_silent_peer() {
    let ((_, c_rxs, c_sock), (_, _, s_sock)) = tunnel_pair();
    let (c_rd, _c_wr) = c_sock.into_split();
    // Hold both halves open without writing anything: a blackholed peer.
    let (_s_rd, _s_wr) = s_sock.into_split();
    let started = std::time::Instant::now();
    let mut reader = FrameReader::new(c_rxs, c_rd, BufferPool::default());

    let err = reader.next().await.unwrap_err();
    assert!(matches!(err, FrameError::IdleTimeout), "got {err:?}");
    assert!(err.is_routine(), "idle timeout is a routine teardown");
    let elapsed = started.elapsed();
    assert!(elapsed >= IDLE_TIMEOUT, "timed out early: {elapsed:?}");
    assert!(
        elapsed < IDLE_TIMEOUT + Duration::from_secs(2),
        "idle timeout took too long: {elapsed:?}"
    );
}

/// Answers tunnel PINGs with PONGs (the demux-side keepalive response).
async fn answer_pings(
    mut reader: FrameReader<tokio::net::tcp::OwnedReadHalf>,
    out: mpsc::Sender<OutFrame>,
    pings: Arc<AtomicUsize>,
) {
    loop {
        match reader.next().await {
            Ok(Some(frame)) => {
                if frame.kind == FrameKind::Ping {
                    pings.fetch_add(1, Ordering::Relaxed);
                    if out
                        .send(OutFrame::bare(FrameKind::Pong, CONTROL_STREAM))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            },
            Ok(None) => return,
            Err(e) => panic!("idle tunnel reader failed: {e}"),
        }
    }
}

#[tokio::test]
async fn heartbeat_keeps_idle_tunnel_alive() {
    let ((c_txs, c_rxs, c_sock), (s_txs, s_rxs, s_sock)) = tunnel_pair();
    let (c_rd, c_wr) = c_sock.into_split();
    let (s_rd, s_wr) = s_sock.into_split();
    let (c_out_tx, c_out_rx) = mpsc::channel(16);
    let (s_out_tx, s_out_rx) = mpsc::channel(16);
    tokio::spawn(run_writer(
        TxWire::Session(Box::new(c_txs)),
        c_wr,
        c_out_rx,
        BufferPool::default(),
    ));
    tokio::spawn(run_writer(
        TxWire::Session(Box::new(s_txs)),
        s_wr,
        s_out_rx,
        BufferPool::default(),
    ));
    let pings = Arc::new(AtomicUsize::new(0));
    let client = tokio::spawn(answer_pings(
        FrameReader::new(c_rxs, c_rd, BufferPool::default()),
        c_out_tx,
        Arc::clone(&pings),
    ));
    let server = tokio::spawn(answer_pings(
        FrameReader::new(s_rxs, s_rd, BufferPool::default()),
        s_out_tx,
        Arc::clone(&pings),
    ));

    // An idle tunnel must outlive the silence timeout on PING/PONG alone.
    tokio::time::sleep(IDLE_TIMEOUT + Duration::from_secs(2)).await;
    assert!(!client.is_finished(), "client side died on an idle tunnel");
    assert!(!server.is_finished(), "server side died on an idle tunnel");
    assert!(
        pings.load(Ordering::Relaxed) >= 4,
        "expected repeated keepalive pings, saw {}",
        pings.load(Ordering::Relaxed)
    );
    client.abort();
    server.abort();
}
