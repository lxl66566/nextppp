//! Shared building blocks for the nextppp proxy server and client:
//! configuration loading (jsonc), the mux application layer tunneled above
//! the nextppp transmission, and the async tunnel drivers of the
//! event-driven connection model.
//!
//! Routing/splitting is deliberately out of scope: the client is a plain
//! SOCKS5-to-tunnel forwarder meant to be chained behind sing-box & co.

pub mod addr;
pub mod config;
pub mod dns;
pub mod endpoint;
pub mod flow;
pub mod fmt;
pub mod link;
pub mod listen;
pub mod mux;
pub mod proto;
pub mod pump;
pub mod shutdown;
pub mod tunnel;

pub use addr::{Host, ProxyAddr};
pub use config::{
    BondClientSection, ClientConfig, ConfigError, CongestionControl, ObfuscationConfig,
    ServerConfig, SocketConfig,
};
pub use endpoint::Endpoint;
pub use fmt::{fmt_bytes, fmt_duration};
pub use proto::{STATUS_OK, STATUS_REFUSED};
