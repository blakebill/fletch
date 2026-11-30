pub mod fakeip;
pub mod resolver;

pub use fakeip::FakeIpPool;
pub use resolver::{
    bind_egress_socket_options, create_physical_udp_socket, create_std_udp_socket_for_ip,
    create_udp_socket_for_ip, dial_physical_tcp, DnsQueryRecord, DnsRecordsSnapshot, DnsResolver,
    EGRESS_IPV4_IF_INDEX, EGRESS_IPV6_IF_INDEX,
};
