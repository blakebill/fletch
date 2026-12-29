mod frag;
mod io;
mod packet;
mod tcp;
mod udp;

pub use frag::IpFragReassembler;
#[doc(hidden)]
pub use io::VirtualIpDeviceProbe;
pub use io::{choose_tcp_buf_sizes, choose_tcp_buf_sizes_for_mtu, PacketPool, TunTxSink};
#[cfg(target_os = "linux")]
pub(super) use io::{MAX_POOLED_CAP, RX_FLUSH};
#[cfg(windows)]
pub(crate) use packet::stack_mono_ms;
pub(crate) use packet::{
    be16, ip4, ip6, is_multicast_or_broadcast, is_unroutable_tun_src, ms, parse_tcp_l4, pseudo_sum,
    put16, secs, skip_ipv6_ext_headers,
};
pub use packet::{
    build_icmp_port_unreachable_packet, build_udp_ip_packet, build_udp_ip_packets_for_mtu,
    classify_tun_packet, internet_checksum, is_ip_fragment, parse_ip_packet, DnsHijackMatcher,
    ParsedIpPacket, TunPacketRoute,
};
#[doc(hidden)]
pub use tcp::SmolShardProbe;
pub use tcp::{run_tcp_shard, run_tcp_shard_batched, run_tun_stack};
pub use udp::run_udp_worker;
