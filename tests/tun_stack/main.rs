#[path = "../common/mod.rs"]
mod common;

use aes::cipher::{BlockDecrypt, KeyInit as AesKeyInit};
use aes::Aes128;
use aes_gcm::aead::Aead;
use aes_gcm::{Aes128Gcm, Nonce};
use base64::Engine;
use bytes::{BufMut, BytesMut};
use common::{
    free_port, generate_self_signed_tls, MockRxToken as TestRxToken, MockTunDevice,
    MockTxToken as TestTxToken,
};
use fletch::common::{Metadata, Network, TargetAddr};
use fletch::config::parse_and_validate_yaml;
use fletch::dns::DnsResolver;
use fletch::geodata::fgd::{assemble_fgd_v2_bytes, encode_geoip_payload, FgdGeoIpInput};
use fletch::geodata::GeoDatabase;
use fletch::inbound::tun::stack::{build_udp_ip_packet, parse_ip_packet, run_tun_stack};
#[cfg(not(windows))]
use fletch::inbound::tun::wintun_ffi::ensure_wintun_dll;
#[cfg(windows)]
use fletch::inbound::tun::wintun_ffi::install_wintun_dll_from_zip_bytes;
use fletch::inbound::tun::wintun_ffi::{
    compute_deterministic_wintun_guid, find_existing_wintun_dll, WINTUN_AMD64_SHA256,
    WINTUN_ARM64_SHA256, WINTUN_ZIP_SHA256,
};
use fletch::init_crypto_provider;
use fletch::tunnel::Tunnel;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use hkdf::Hkdf;
use ipnet::IpNet;
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use smoltcp::iface::{Config as SmolConfig, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::{
    Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState,
};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

mod basic;
mod linux_tun_pool;
mod regressions;
mod udp;
