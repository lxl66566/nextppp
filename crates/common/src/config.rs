//! jsonc configuration loading for the server and client binaries.
//!
//! All fields have safe defaults mirroring openppp2's `AppConfiguration`,
//! except the deployment secrets (`protocol_key`/`transport_key`), which
//! every real deployment must change.

use std::{collections::HashSet, fs, num::NonZeroU32, path::Path};

use nextppp_core::{Method, ObfuscationKey};
use serde::Deserialize;
use spdlog::prelude::*;
use thiserror::Error;

use crate::endpoint::{Endpoint, parse_endpoint_spec};

/// Errors while loading or validating a configuration file.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Filesystem failure.
    #[error("read {path}: {source}")]
    Io {
        /// The offending path.
        path: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// jsonc syntax or serde failure.
    #[error("parse {path}: {source}")]
    Parse {
        /// The offending path.
        path: String,
        /// Underlying json5 error.
        source: json5::Error,
    },
    /// Semantic validation failure.
    #[error("validate {path}: {message}")]
    Validate {
        /// The offending path.
        path: String,
        /// Validation message.
        message: String,
    },
}

fn validate(path: &str, message: String) -> ConfigError {
    ConfigError::Validate {
        path: path.to_owned(),
        message,
    }
}

/// Obfuscation/cipher parameters, the wire-compatible subset of
/// [`ObfuscationKey`]. Method names use openppp2 spelling
/// (`aes-128-cfb`, `aes-256-cfb`, `aes-128-ctr`, `aes-256-ctr`,
/// `chacha20-ietf`).
// Mirrors ObfuscationKey's four data-plane switches (see core).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ObfuscationConfig {
    /// Global obfuscation key.
    pub kf: u32,
    /// NOP prelude lower exponent.
    pub kl: u8,
    /// NOP prelude upper exponent.
    pub kh: u8,
    /// Handshake packet padding amount.
    pub kx: u32,
    /// Protocol cipher name (frame header).
    pub protocol: String,
    /// Protocol cipher password. Falls back to the shared `password`,
    /// then the built-in placeholder.
    pub protocol_key: Option<String>,
    /// Transport cipher name (payload).
    pub transport: String,
    /// Transport cipher password. Falls back to the shared `password`,
    /// then the built-in placeholder.
    pub transport_key: Option<String>,
    /// Legacy masked-XOR payload switch (data plane only; always on
    /// pre-handshake). Off by default.
    pub masked: bool,
    /// Keep the printable base94 shell after the handshake.
    pub plaintext: bool,
    /// Legacy payload delta-encoding switch (data plane only; always on
    /// pre-handshake). Off by default.
    pub delta_encode: bool,
    /// Legacy payload shuffle switch (data plane only; always on
    /// pre-handshake). Off by default.
    pub shuffle_data: bool,
}

impl Default for ObfuscationConfig {
    fn default() -> Self {
        let k = ObfuscationKey::default();
        Self {
            kf: k.kf,
            kl: k.kl,
            kh: k.kh,
            kx: k.kx,
            protocol: k.protocol.name().to_owned(),
            protocol_key: None,
            transport: k.transport.name().to_owned(),
            transport_key: None,
            masked: k.masked,
            plaintext: k.plaintext,
            delta_encode: k.delta_encode,
            shuffle_data: k.shuffle_data,
        }
    }
}

/// Built-in placeholder password; every real deployment must override it.
const PLACEHOLDER_PASSWORD: &str = "nextppp";

impl ObfuscationConfig {
    fn method(name: &str) -> Result<Method, String> {
        Method::from_name(name).ok_or_else(|| {
            format!(
                "unknown cipher method {name:?} (supported: aes-128-cfb, aes-256-cfb, \
                 aes-128-ctr, aes-256-ctr, chacha20-ietf)"
            )
        })
    }

    fn resolve_password(
        key: Option<&str>,
        shared: Option<&str>,
        field: &str,
    ) -> Result<String, String> {
        match key.or(shared) {
            Some(p) if !p.is_empty() => Ok(p.to_owned()),
            // An explicitly set but empty string is almost certainly a mistake.
            Some(_) => Err(format!("empty password for {field}")),
            None => Ok(String::from(PLACEHOLDER_PASSWORD)),
        }
    }

    /// Validates and converts into the core [`ObfuscationKey`].
    /// `shared_password` (the top-level `password` field) backs any cipher
    /// key left unset; sharing one password across layers is safe because
    /// the core KDF domain-separates cipher roles.
    ///
    /// # Errors
    ///
    /// Unknown cipher method name, empty password or out-of-range NOP
    /// exponents.
    pub fn to_key(&self, shared_password: Option<&str>) -> Result<ObfuscationKey, String> {
        let key = ObfuscationKey {
            kf: self.kf,
            kl: self.kl,
            kh: self.kh,
            kx: self.kx,
            protocol_key: Self::resolve_password(
                self.protocol_key.as_deref(),
                shared_password,
                "protocol_key",
            )?,
            protocol: Self::method(&self.protocol)?,
            transport_key: Self::resolve_password(
                self.transport_key.as_deref(),
                shared_password,
                "transport_key",
            )?,
            transport: Self::method(&self.transport)?,
            masked: self.masked,
            plaintext: self.plaintext,
            delta_encode: self.delta_encode,
            shuffle_data: self.shuffle_data,
        };
        // Centralized in the core so hand-constructed keys get the same
        // guarantees as config-loaded ones.
        key.validate().map_err(|e| e.to_string())?;
        Ok(key)
    }

    /// Emits a startup warning when the deployment still runs on the
    /// built-in placeholder password (trivially bypassable by anyone).
    pub fn warn_placeholder(key: &ObfuscationKey) {
        if key.protocol_key == PLACEHOLDER_PASSWORD && key.transport_key == PLACEHOLDER_PASSWORD {
            warn!(
                "obfuscation passwords are left at the built-in placeholder; set `password` (or \
                 `protocol_key`/`transport_key`) per deployment"
            );
        }
    }
}

/// TCP congestion-control algorithm selectable for Linux tunnel sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CongestionControl {
    /// CUBIC (the usual Linux default).
    Cubic,
    /// BBR; needs the kernel module and works best with the `fq` qdisc
    /// providing pacing.
    Bbr,
}

impl CongestionControl {
    /// Kernel name passed to `TCP_CONGESTION`.
    #[must_use]
    pub const fn kernel_name(self) -> &'static str {
        match self {
            Self::Cubic => "cubic",
            Self::Bbr => "bbr",
        }
    }
}

/// Tunnel socket tuning (`socket` section), applied independently at each
/// endpoint; these values are local and never enter the protocol canary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SocketConfig {
    /// Explicit `SO_SNDBUF` in bytes; `null` keeps kernel autotuning.
    /// Setting this disables the kernel's send-buffer autotuning.
    pub send_buffer: Option<NonZeroU32>,
    /// Explicit `SO_RCVBUF` in bytes; `null` keeps kernel autotuning.
    /// Applied before connect/listen where possible so the TCP window scale
    /// matches the requested size.
    pub recv_buffer: Option<NonZeroU32>,
    /// Congestion algorithm for Linux tunnel sockets; `null` keeps the
    /// system default. Ignored on other platforms; an unavailable
    /// algorithm fails connection setup.
    pub congestion: Option<CongestionControl>,
}

/// Server configuration (`nextppp-server.jsonc`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Listen address, e.g. `"0.0.0.0:6666"`. Serves both session roles on
    /// one port: plain mux tunnels and bond links (aggregated-tunnel
    /// members), distinguished in the handshake.
    pub listen: String,
    /// Accept bond-link sessions. `false` answers them as refused at the
    /// handshake. Links are authenticated sessions like plain tunnels, so
    /// the default accepts both roles; refuse only to forbid the link
    /// fan-out pattern (N parallel connections per client) on this
    /// deployment.
    #[serde(default = "default_true")]
    pub bond_enabled: bool,
    /// Shared tunnel password; backs any obfuscation cipher key left unset.
    /// Prefer this over writing `protocol_key`/`transport_key` twice —
    /// sharing is safe (the core KDF separates the two cipher roles).
    #[serde(default)]
    pub password: Option<String>,
    /// Outbound (server -> target) connect timeout in seconds.
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout: u64,
    /// Handshake timeout in seconds (anti slow-loris).
    #[serde(default = "default_handshake_timeout")]
    pub handshake_timeout: u64,
    /// Maximum concurrently active sessions; connections beyond it are
    /// dropped at accept time. `null` (the default) means unlimited.
    #[serde(default)]
    pub max_connections: Option<u64>,
    /// Maximum concurrent in-progress handshakes, capped separately from
    /// `max_connections`: probe floods would otherwise occupy the session
    /// budget for the full `handshake_timeout` each and squeeze out real
    /// users. Over the cap the connection is dropped at accept time, so a
    /// probe costs one table slot instead of one task + 15s. `null`
    /// disables the cap (not recommended on a hostile network).
    #[serde(default = "default_max_handshakes")]
    pub max_handshakes: Option<u64>,
    /// Maximum mux streams per tunnel connection. Bounds the memory a
    /// single client can pin on this server; excess OPENs are answered
    /// with CLOSE. `null` disables the cap.
    #[serde(default = "default_max_streams_per_conn")]
    pub max_streams_per_conn: Option<u64>,
    /// Tunnel socket tuning applied to accepted tunnel connections.
    #[serde(default)]
    pub socket: SocketConfig,
    /// Obfuscation parameters, shared with clients.
    #[serde(default)]
    pub obfuscation: ObfuscationConfig,
}

/// Client configuration (`nextppp-client.jsonc`).
///
/// Intentionally minimal: the client is a plain SOCKS5-to-tunnel forwarder;
/// all routing (direct/block/geosite/...) belongs to the front-end proxy
/// (e.g. sing-box) that points its socks outbound at `listen`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// Local SOCKS5 inbound listen address (latency path: plain tunnels).
    pub listen: String,
    /// Optional second SOCKS5 inbound served by bonded (multi-link
    /// aggregated) tunnels — the bandwidth path. Links dial the server's
    /// regular `listen` address and identify themselves in the handshake.
    /// Route bulk traffic here and interactive traffic to `listen`;
    /// aggregation trades a little per-message scheduling variance for
    /// multiplied throughput and link-loss resilience, which is the wrong
    /// tradeoff for interactive streams.
    #[serde(default)]
    pub bond: Option<BondClientSection>,
    /// Shared tunnel password; backs any obfuscation cipher key left unset.
    /// Must match the server.
    #[serde(default)]
    pub password: Option<String>,
    /// Maximum concurrently active inbound connections; beyond it new ones
    /// are dropped. `null` (the default) means unlimited.
    #[serde(default)]
    pub max_connections: Option<u64>,
    /// Tunnel socket tuning applied to outbound tunnel connections.
    #[serde(default)]
    pub socket: SocketConfig,
    /// Remote server section.
    pub server: ServerSection,
}

/// Client bond section: the bandwidth inbound and its link pool.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BondClientSection {
    /// Local SOCKS5 inbound served by bonded tunnels.
    pub listen: String,
    /// Nextppp link sessions per bonded tunnel. Each link is a full
    /// nextppp connection striped by the aggregator; 1 degenerates to a
    /// single-link channel.
    pub links: u32,
    /// Bonded tunnels kept hot by the pool.
    pub pool_size: u32,
    /// Streams a bonded tunnel may carry before another is preferred.
    pub max_streams: u32,
}

impl Default for BondClientSection {
    fn default() -> Self {
        Self {
            listen: String::new(),
            links: 3,
            pool_size: 1,
            max_streams: 64,
        }
    }
}

/// Remote server section of the client configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    /// Single server endpoint (`host:port` or inclusive `host:start-end`
    /// port range); serves both plain tunnels and bond links. Mutually
    /// exclusive with `endpoints`.
    #[serde(default)]
    pub address: String,
    /// Explicit endpoint list; each entry is `host:port` or inclusive
    /// `host:start-end`. Mutually exclusive with `address`. Duplicates
    /// (including overlaps from port ranges) are rejected.
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// Connect + handshake timeout in seconds.
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout: u64,
    /// Extra connect attempts after the first one fails with a routine
    /// transport error (RST/timeout). 80% RST links nearly double their
    /// success rate per retry (`1-(1-p)^n`); the tradeoff is a more visible
    /// connect-attempt cadence to a censor, so this is opt-in. Each attempt
    /// rotates to another endpoint when one is available.
    #[serde(default = "default_connect_retries")]
    pub connect_retries: u32,
    /// Mux tunnel pool. Streams from many SOCKS CONNECTs share a few
    /// long-lived tunnels, cutting the per-connect cost to ~0 RTT.
    #[serde(default)]
    pub mux: MuxSection,
    /// Obfuscation parameters, must match the server.
    #[serde(default)]
    pub obfuscation: ObfuscationConfig,
}

impl ServerSection {
    /// Parses and validates the configured remote endpoint set.
    ///
    /// # Errors
    ///
    /// Missing or conflicting `address`/`endpoints`, malformed entries or
    /// duplicates (including overlaps from port ranges).
    pub fn resolve_endpoints(&self) -> Result<Vec<Endpoint>, String> {
        let specs: Vec<&str> = match (self.address.is_empty(), self.endpoints.is_empty()) {
            (true, true) => {
                return Err(String::from(
                    "server.address or server.endpoints must be set",
                ));
            },
            (false, false) => {
                return Err(String::from(
                    "set either server.address or server.endpoints, not both",
                ));
            },
            (false, true) => vec![self.address.as_str()],
            (true, false) => self.endpoints.iter().map(String::as_str).collect(),
        };
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for spec in specs {
            let parsed =
                parse_endpoint_spec(spec).map_err(|e| format!("server endpoint {spec:?}: {e}"))?;
            for endpoint in parsed {
                if !seen.insert(endpoint.clone()) {
                    return Err(format!("duplicate server endpoint {endpoint}"));
                }
                out.push(endpoint);
            }
        }
        Ok(out)
    }
}

/// Mux tunnel pool section of the client configuration.
///
/// The tradeoff (see `docs/extreme-network-optimization.md` B8): pooling
/// removes the per-CONNECT handshake and scales to connection bursts, but
/// streams on one tunnel share its TCP loss/congestion fate (head-of-line).
/// `pool_size` tunnels with least-loaded assignment bound the blast radius.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MuxSection {
    /// Master switch. `false` dials a dedicated tunnel per SOCKS CONNECT
    /// (full loss isolation, at one tunnel + handshake per connect).
    pub enabled: bool,
    /// Long-lived tunnels kept hot; new streams pick the least-loaded one.
    /// `0` behaves like `enabled: false`.
    pub pool_size: u32,
    /// Streams a tunnel may carry before the pool prefers another one;
    /// with every tunnel at the cap the pool is saturated and new streams
    /// ride dedicated overflow tunnels.
    pub max_streams: u32,
}

impl Default for MuxSection {
    fn default() -> Self {
        Self {
            enabled: true,
            pool_size: 4,
            max_streams: 64,
        }
    }
}

impl MuxSection {
    /// Effective pool size; `0` means dedicated tunnel per connect.
    #[must_use]
    pub fn effective_pool_size(&self) -> u32 {
        if self.enabled {
            self.pool_size
        } else {
            0
        }
    }
}

fn default_connect_timeout() -> u64 {
    10
}

fn default_true() -> bool {
    true
}

fn default_connect_retries() -> u32 {
    1
}

fn default_handshake_timeout() -> u64 {
    15
}

// The serde default fn must return the field's type; Some(256) is the
// intended default, not an optional computation.
#[allow(clippy::unnecessary_wraps)]
fn default_max_handshakes() -> Option<u64> {
    Some(256)
}

#[allow(clippy::unnecessary_wraps)]
fn default_max_streams_per_conn() -> Option<u64> {
    Some(1024)
}

/// Loads and validates a jsonc configuration file.
///
/// # Errors
///
/// See [`ConfigError`].
pub fn load_jsonc<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, ConfigError> {
    let path_str = path.display().to_string();
    let text = fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path_str.clone(),
        source,
    })?;
    let cfg: T = json5::from_str(&text).map_err(|source| ConfigError::Parse {
        path: path_str.clone(),
        source,
    })?;
    Ok(cfg)
}

impl ClientConfig {
    /// Loads, parses and validates a client configuration file.
    ///
    /// # Errors
    ///
    /// See [`ConfigError`].
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let path_str = path.display().to_string();
        let cfg: Self = load_jsonc(path)?;
        cfg.server
            .obfuscation
            .to_key(cfg.password.as_deref())
            .map_err(|e| validate(&path_str, e))?;
        if let Some(bond) = &cfg.bond
            && bond.links == 0
        {
            return Err(validate(&path_str, String::from("bond.links must be >= 1")));
        }
        cfg.server
            .resolve_endpoints()
            .map_err(|e| validate(&path_str, e))?;
        Ok(cfg)
    }
}

impl ServerConfig {
    /// Loads, parses and validates a server configuration file.
    ///
    /// # Errors
    ///
    /// See [`ConfigError`].
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let path_str = path.display().to_string();
        let cfg: Self = load_jsonc(path)?;
        cfg.obfuscation
            .to_key(cfg.password.as_deref())
            .map_err(|e| validate(&path_str, e))?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obfuscation_defaults_match_core() {
        assert_eq!(
            ObfuscationConfig::default().to_key(None).unwrap(),
            ObfuscationKey::default()
        );
    }

    #[test]
    fn obfuscation_partial_override() {
        let text = r#"{
            // only secrets change for a real deployment
            "protocol_key": "sekrit",
        }"#;
        let cfg: ObfuscationConfig = json5::from_str(text).unwrap();
        assert_eq!(cfg.protocol_key.as_deref(), Some("sekrit"));
        assert_eq!(cfg.kf, ObfuscationKey::default().kf);
        let key = cfg.to_key(None).unwrap();
        assert_eq!(key.protocol_key, "sekrit");
        // Unset transport key falls back to the placeholder.
        assert_eq!(key.transport_key, "nextppp");
        assert_eq!(key.transport, Method::Aes256Ctr);
    }

    #[test]
    fn shared_password_backs_unset_keys() {
        let cfg: ObfuscationConfig = json5::from_str("{}").unwrap();
        let key = cfg.to_key(Some("shared")).unwrap();
        assert_eq!(key.protocol_key, "shared");
        assert_eq!(key.transport_key, "shared");
        // Explicit per-layer keys win over the shared password.
        let cfg: ObfuscationConfig =
            json5::from_str(r#"{ "protocol_key": "one", "transport_key": "two" }"#).unwrap();
        let key = cfg.to_key(Some("shared")).unwrap();
        assert_eq!(key.protocol_key, "one");
        assert_eq!(key.transport_key, "two");
    }

    #[test]
    fn empty_password_rejected() {
        let cfg: ObfuscationConfig = json5::from_str(r#"{ "protocol_key": "" }"#).unwrap();
        let err = cfg.to_key(Some("shared")).unwrap_err();
        assert!(err.contains("empty password"));
    }

    #[test]
    fn unknown_method_rejected() {
        let cfg = ObfuscationConfig {
            transport: String::from("rc4-md5"),
            ..ObfuscationConfig::default()
        };
        assert!(cfg.to_key(None).unwrap_err().contains("unknown cipher"));
    }

    #[test]
    fn nop_exponent_overflow_rejected() {
        // kl feeds `1 << kl` in the core handshake; >= 32 would overflow.
        let cfg = ObfuscationConfig {
            kl: 32,
            ..ObfuscationConfig::default()
        };
        assert!(cfg.to_key(None).unwrap_err().contains("kl/kh"));
        let cfg = ObfuscationConfig {
            kh: 21,
            ..ObfuscationConfig::default()
        };
        assert!(cfg.to_key(None).unwrap_err().contains("kl/kh"));
    }

    #[test]
    fn client_config_parses_with_comments_and_defaults() {
        let text = r#"{
            // local socks5 inbound
            "listen": "127.0.0.1:1080",
            "password": "sekrit",
            "server": { "address": "example.com:6666" },
        }"#;
        let cfg: ClientConfig = json5::from_str(text).unwrap();
        assert_eq!(cfg.listen, "127.0.0.1:1080");
        assert_eq!(cfg.server.address, "example.com:6666");
        assert_eq!(cfg.server.connect_timeout, 10);
        assert_eq!(cfg.password.as_deref(), Some("sekrit"));
        let key = cfg
            .server
            .obfuscation
            .to_key(cfg.password.as_deref())
            .unwrap();
        assert_eq!(key.protocol_key, "sekrit");
        assert_eq!(key.transport_key, "sekrit");
    }

    #[test]
    fn socket_config_parses_and_defaults() {
        let cfg: SocketConfig = json5::from_str("{}").unwrap();
        assert_eq!(cfg, SocketConfig::default());
        assert!(cfg.send_buffer.is_none() && cfg.recv_buffer.is_none());
        assert!(cfg.congestion.is_none());

        let cfg: SocketConfig = json5::from_str(
            r#"{"send_buffer": 65536, "recv_buffer": 131072, "congestion": "bbr"}"#,
        )
        .unwrap();
        assert_eq!(cfg.send_buffer.unwrap().get(), 65_536);
        assert_eq!(cfg.recv_buffer.unwrap().get(), 131_072);
        assert_eq!(cfg.congestion, Some(CongestionControl::Bbr));

        let cfg: SocketConfig = json5::from_str(r#"{"congestion": "cubic"}"#).unwrap();
        assert_eq!(cfg.congestion, Some(CongestionControl::Cubic));

        // Zero sizes and unknown algorithms are rejected at parse time.
        assert!(json5::from_str::<SocketConfig>(r#"{"send_buffer": 0}"#).is_err());
        assert!(json5::from_str::<SocketConfig>(r#"{"congestion": "reno"}"#).is_err());
    }

    #[test]
    fn unknown_fields_rejected() {
        let text = r#"{ "listen": "x", "server": {"address": "y"}, "rulesss": [] }"#;
        let res: Result<ClientConfig, _> = json5::from_str(text);
        assert!(res.is_err());
    }

    #[test]
    fn server_address_range_resolves_to_endpoints() {
        let cfg: ClientConfig = json5::from_str(
            r#"{
                "listen": "127.0.0.1:1080",
                "server": { "address": "example.com:6666-6667" },
            }"#,
        )
        .unwrap();
        let endpoints = cfg.server.resolve_endpoints().unwrap();
        assert_eq!(
            endpoints
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec!["example.com:6666", "example.com:6667"]
        );
    }

    #[test]
    fn server_endpoints_list_expands_ranges() {
        let cfg: ClientConfig = json5::from_str(
            r#"{
                "listen": "127.0.0.1:1080",
                "server": {
                    "endpoints": ["a.example:1-2", "b.example:3"],
                },
            }"#,
        )
        .unwrap();
        let endpoints = cfg.server.resolve_endpoints().unwrap();
        assert_eq!(
            endpoints
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec!["a.example:1", "a.example:2", "b.example:3"]
        );
    }

    #[test]
    fn server_endpoint_validation() {
        let resolve = |server: &str| {
            let text = format!(r#"{{ "listen": "127.0.0.1:1080", "server": {server} }}"#);
            let cfg: ClientConfig = json5::from_str(&text).unwrap();
            cfg.server.resolve_endpoints().unwrap_err()
        };
        assert!(resolve("{}").contains("must be set"));
        assert!(resolve(r#"{"address": "a:1", "endpoints": ["b:2"]}"#).contains("not both"));
        assert!(resolve(r#"{"endpoints": ["a:1", "a:1"]}"#).contains("duplicate"));
        assert!(resolve(r#"{"endpoints": ["a:1-2", "a:2"]}"#).contains("duplicate"));
        assert!(resolve(r#"{"endpoints": ["example.com"]}"#).contains("missing port"));
        assert!(resolve(r#"{"address": "example.com:5-1"}"#).contains("exceeds"));
        assert!(resolve(r#"{"address": "example.com:0"}"#).contains("1..=65535"));
    }

    #[test]
    fn client_config_load_rejects_malformed_endpoint() {
        use std::{
            env, fs,
            sync::atomic::{AtomicU64, Ordering},
        };

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let path = env::temp_dir().join(format!(
            "nextppp-config-test-{}-{}.jsonc",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let text = r#"{
            "listen": "127.0.0.1:1080",
            "server": { "endpoints": ["example.com:7000-6000"] },
        }"#;
        fs::write(&path, text).unwrap();
        let err = ClientConfig::load(&path).unwrap_err().to_string();
        let _ = fs::remove_file(&path);
        assert!(err.contains("server endpoint"), "{err}");
        assert!(err.contains("exceeds"), "{err}");
    }
}
