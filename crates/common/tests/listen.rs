//! Listener construction tests: burst-sized backlog and, on Linux,
//! `TCP_DEFER_ACCEPT` semantics (accept wakes on first data, not on SYN).

#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
#[cfg(target_os = "linux")]
use std::{
    io::ErrorKind,
    time::{Duration, Instant},
};
use std::{
    io::Write,
    net::{SocketAddr, TcpStream},
};

use nextppp_common::listen::{bind_listen, bind_listen_with};

fn bind_loopback() -> (std::net::TcpListener, SocketAddr) {
    let listener = bind_listen("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

/// A congestion algorithm this kernel provides, if any.
fn available_congestion() -> Option<nextppp_common::config::CongestionControl> {
    #[cfg(target_os = "linux")]
    {
        use nextppp_common::config::CongestionControl;
        let available =
            std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
                .unwrap_or_default();
        let names: Vec<&str> = available.split_whitespace().collect();
        if names.contains(&"bbr") {
            Some(CongestionControl::Bbr)
        } else if names.contains(&"cubic") {
            Some(CongestionControl::Cubic)
        } else {
            None
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[test]
fn listener_serves_connections() {
    let (listener, addr) = bind_loopback();
    let mut client = TcpStream::connect(addr).unwrap();
    client.write_all(b"x").unwrap();
    let (accepted, _) = listener.accept().unwrap();
    drop(accepted);
}

/// Listener tuning lands before `listen(2)`: buffer sizes on the listener
/// (inherited by accepted sockets) and, on Linux, the congestion algorithm.
#[test]
fn bind_listen_with_applies_socket_config() {
    use std::num::NonZeroU32;

    use nextppp_common::config::SocketConfig;

    let request = 64 * 1024;
    let cfg = SocketConfig {
        send_buffer: Some(NonZeroU32::new(request).unwrap()),
        recv_buffer: Some(NonZeroU32::new(request).unwrap()),
        congestion: available_congestion(),
    };
    let listener = bind_listen_with("127.0.0.1:0".parse().unwrap(), &cfg).unwrap();
    let sock = socket2::SockRef::from(&listener);
    assert!(sock.send_buffer_size().unwrap() >= request as usize);
    assert!(sock.recv_buffer_size().unwrap() >= request as usize);
}

/// `TCP_DEFER_ACCEPT` must be set with the documented 30s cap.
#[cfg(target_os = "linux")]
#[test]
fn defer_accept_option_is_set() {
    let (listener, _) = bind_loopback();
    let mut value: libc::c_int = 0;
    let mut len = libc::socklen_t::try_from(size_of_val(&value)).unwrap();
    // SAFETY: `value`/`len` are valid out-pointers for an int-sized option.
    #[allow(unsafe_code)]
    let rc = unsafe {
        libc::getsockopt(
            listener.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_DEFER_ACCEPT,
            (&raw mut value).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    assert_eq!(rc, 0, "getsockopt: {}", std::io::Error::last_os_error());
    // The kernel stores the value as a retransmit count and converts back
    // on read, rounding up: 30s reads back as 31. Assert "set", not the
    // exact echo.
    assert!(value >= 30, "TCP_DEFER_ACCEPT must be set, got {value}");
}

/// A scanner that completes the handshake but never sends data must not
/// wake `accept()`; a peer that speaks must be accepted immediately.
#[cfg(target_os = "linux")]
#[test]
fn defer_accept_hides_silent_peers() {
    let (listener, addr) = bind_loopback();
    listener.set_nonblocking(true).unwrap();

    let mut silent = TcpStream::connect(addr).unwrap();
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        match listener.accept() {
            Err(e) if e.kind() == ErrorKind::WouldBlock => {},
            Ok(_) => panic!("silent peer must not be accepted"),
            Err(e) => panic!("accept: {e}"),
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    silent.write_all(b"hello").unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match listener.accept() {
            Ok(_) => break,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "speaking peer never accepted");
                std::thread::sleep(Duration::from_millis(10));
            },
            Err(e) => panic!("accept: {e}"),
        }
    }
}
