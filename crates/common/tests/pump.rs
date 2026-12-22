//! Regression tests for socket-level helpers over real loopback sockets.

#[cfg(target_os = "linux")]
use std::time::Duration;
use std::{
    net::{TcpListener, TcpStream},
    num::NonZeroU32,
};

use nextppp_common::{
    config::{CongestionControl, SocketConfig},
    pump,
};

/// Dead-peer detection must actually land on the socket: a silently-dead
/// peer (NAT timeout, blackholed path) would otherwise pin a read task
/// forever, since the data plane clears all socket timeouts.
#[test]
fn keepalive_is_applied() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    pump::keepalive(&stream);
    let sock = socket2::SockRef::from(&stream);
    assert!(sock.keepalive().unwrap(), "SO_KEEPALIVE must be on");
    #[cfg(target_os = "linux")]
    {
        assert_eq!(sock.tcp_keepalive_time().unwrap(), Duration::from_secs(60));
        assert_eq!(
            sock.tcp_keepalive_interval().unwrap(),
            Duration::from_secs(15)
        );
        assert_eq!(sock.tcp_keepalive_retries().unwrap(), 3);
    }
}

/// Configured `SO_SNDBUF`/`SO_RCVBUF` must land on the socket. The kernel
/// may double or clamp the value, so assert "at least the requested size".
#[test]
fn socket_buffer_options_are_applied() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let request = 64 * 1024;
    let cfg = SocketConfig {
        send_buffer: Some(NonZeroU32::new(request).unwrap()),
        recv_buffer: Some(NonZeroU32::new(request).unwrap()),
        ..SocketConfig::default()
    };
    pump::apply_socket_options(&stream, &cfg).unwrap();
    let sock = socket2::SockRef::from(&stream);
    assert!(sock.send_buffer_size().unwrap() >= request as usize);
    assert!(sock.recv_buffer_size().unwrap() >= request as usize);
}

/// On Linux the configured congestion algorithm must become the socket's
/// active algorithm; skipped when the kernel exposes neither candidate.
#[cfg(target_os = "linux")]
#[test]
fn congestion_control_is_applied() {
    use std::os::unix::io::AsRawFd;

    let available = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .unwrap_or_default();
    let names: Vec<&str> = available.split_whitespace().collect();
    let cc = if names.contains(&"bbr") {
        CongestionControl::Bbr
    } else if names.contains(&"cubic") {
        CongestionControl::Cubic
    } else {
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let cfg = SocketConfig {
        congestion: Some(cc),
        ..SocketConfig::default()
    };
    pump::apply_socket_options(&stream, &cfg).unwrap();

    let mut buf = [0u8; 16];
    let mut len = libc::socklen_t::try_from(buf.len()).unwrap();
    // SAFETY: `buf`/`len` are valid out-pointers sized for `TCP_CA_NAME_MAX`.
    #[allow(unsafe_code)]
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    assert_eq!(rc, 0, "getsockopt: {}", std::io::Error::last_os_error());
    let actual = std::str::from_utf8(&buf[..len as usize])
        .unwrap()
        .trim_end_matches('\0');
    assert_eq!(actual, cc.kernel_name());
}
