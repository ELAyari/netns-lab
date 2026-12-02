//! L3/L2 packet model and the small helper types around it.

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Protocol {
    Icmp,
    Tcp,
    Udp,
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Protocol::Icmp => write!(f, "ICMP"),
            Protocol::Tcp => write!(f, "TCP"),
            Protocol::Udp => write!(f, "UDP"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub fn new(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    pub fn broadcast() -> Self {
        Self([0xff; 6])
    }
}

impl std::fmt::Display for MacAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

/// A simplified IPv4 packet. L2 addresses are rewritten at every hop by the
/// simulator, just like a real router would.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Packet {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_mac: MacAddr,
    pub dst_mac: MacAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: Protocol,
    pub ttl: u8,
}

impl Packet {
    /// Build a packet with zeroed MACs and the conventional initial TTL of 64.
    pub fn new(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, protocol: Protocol) -> Self {
        Self {
            src_ip,
            dst_ip,
            src_mac: MacAddr([0; 6]),
            dst_mac: MacAddr([0; 6]),
            src_port: 0,
            dst_port: 0,
            protocol,
            ttl: 64,
        }
    }

    pub fn with_ports(mut self, src: u16, dst: u16) -> Self {
        self.src_port = src;
        self.dst_port = dst;
        self
    }
}
