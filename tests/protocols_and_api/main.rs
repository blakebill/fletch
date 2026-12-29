#[path = "../common/mod.rs"]
mod common;

use aes::cipher::{BlockDecrypt, KeyInit as AesKeyInit};
use aes::Aes128;
use aes_gcm::aead::{Aead, AeadInPlace};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, Tag};
use base64::Engine;
use bytes::{BufMut, BytesMut};
use chacha20poly1305::ChaCha20Poly1305;
use common::{
    free_port, generate_self_signed_tls, inc_nonce_le, start_tcp_echo_server, start_udp_echo_server,
};
use fletch::cli::{CliArgs, FLETCH_VERSION};
use fletch::common::{Metadata, Network, TargetAddr};
use fletch::config::parse_and_validate_yaml;
use fletch::dns::DnsResolver;
use fletch::feedback::DialFeedbackStore;
use fletch::geodata::GeoDatabase;
use fletch::hub::start_controller;
use fletch::inbound::mixed::start_mixed_listener;
use fletch::init_crypto_provider;
use fletch::log_store::LogFormat;
use fletch::proxy::group::smart_engine::{Outcome, SmartEngine, SmartNetwork, SmartOptions};
use fletch::proxy::outbound::hysteria2::{
    read_quic_varint_async, read_quic_varint_slice, write_quic_varint, SalamanderUdpSocket,
};
use fletch::proxy::outbound::vmess::vmess_kdf;
use fletch::sniffer::{sniff_http_host, sniff_tls_sni};
use fletch::tunnel::Tunnel;
use futures_util::{SinkExt, StreamExt};
use hkdf::Hkdf;
use md5::{Digest, Md5};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, EndpointConfig, ServerConfig as QuinnServerConfig};
use sha1::Sha1;
use sha2::{Sha224, Sha256};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

mod core;
mod protocols;
mod reload;
mod smart;
