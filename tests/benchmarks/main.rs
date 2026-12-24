#![cfg(feature = "bench")]
#[path = "../common/mod.rs"]
mod common;

use aes_gcm::aead::{Aead, AeadInPlace};
use aes_gcm::{Aes128Gcm, KeyInit, Nonce, Tag};
use base64::Engine;
use bytes::{BufMut, BytesMut};
use common::{
    build_geoip_dat, build_geosite_dat, inc_nonce_le, percentile_us, process_memory_bytes,
    MockTunDevice,
};
use fletch::common::stream::relay_bidirectional;
use fletch::common::{Metadata, Network, TargetAddr};
use fletch::config::parse_and_validate_yaml;
use fletch::dns::DnsResolver;
use fletch::geodata::fgd::{compile_fgd_bytes, FgdFile, FgdGeoIpInput, FgdGeoSiteInput};
use fletch::geodata::GeoDatabase;
use fletch::inbound::tun::stack::{
    build_udp_ip_packet, classify_tun_packet, parse_ip_packet, run_tcp_shard, run_udp_worker,
    DnsHijackMatcher, PacketPool, TunPacketRoute, TunTxSink,
};
use fletch::inbound::tun::system_tcp::{SystemTcpAction, SystemTcpHandle, SystemTcpNat};
use fletch::init_crypto_provider;
use fletch::rules::RuleEngine;
use fletch::tunnel::Tunnel;
use ipnet::IpNet;
use smoltcp::iface::{Config as SmolConfig, Interface, SocketSet};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use std::collections::HashSet;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

// ==================== 6. Quantitative Performance & Memory Benchmark Suite ====================

mod cli;
mod halo;
mod hotpaths;
