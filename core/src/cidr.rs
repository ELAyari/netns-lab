//! Minimal IPv4 CIDR arithmetic used by the simulator.
//!
//! Kept dependency-free so the core stays fast to compile and easy to audit.

use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::str::FromStr;

/// An IPv4 network in `a.b.c.d/prefix` form. The address is always normalised
/// to its network base on construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Cidr {
    pub addr: Ipv4Addr,
    pub prefix: u8,
}

impl Cidr {
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Result<Self, String> {
        if prefix > 32 {
            return Err(format!("prefix length {} is greater than 32", prefix));
        }
        Ok(Self {
            addr: mask(addr, prefix),
            prefix,
        })
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        let (addr, prefix) = s
            .split_once('/')
            .ok_or_else(|| format!("expected a.b.c.d/prefix, got '{}'", s))?;
        let addr =
            Ipv4Addr::from_str(addr).map_err(|_| format!("invalid IPv4 address '{}'", addr))?;
        let prefix = prefix
            .parse::<u8>()
            .map_err(|_| format!("invalid prefix length '{}'", prefix))?;
        Self::new(addr, prefix)
    }

    /// The contiguous network mask as a `u32` (e.g. `0xFFFFFF00` for /24).
    pub fn mask(&self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            !0u32 << (32 - self.prefix)
        }
    }

    /// The broadcast address of this network.
    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) | !self.mask())
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let m = self.mask();
        (u32::from(ip) & m) == (u32::from(self.addr) & m)
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix
    }
}

fn mask_u32(addr: u32, prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        addr & (!0u32 << (32 - prefix))
    }
}

fn mask(addr: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(mask_u32(u32::from(addr), prefix))
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_host_bits() {
        let c = Cidr::parse("10.0.0.37/24").unwrap();
        assert_eq!(c.addr, Ipv4Addr::new(10, 0, 0, 0));
        assert!(c.contains(Ipv4Addr::new(10, 0, 0, 200)));
        assert!(!c.contains(Ipv4Addr::new(10, 0, 1, 1)));
    }

    #[test]
    fn handles_prefix_extremes() {
        let zero = Cidr::parse("1.2.3.4/0").unwrap();
        assert_eq!(zero.addr, Ipv4Addr::UNSPECIFIED);
        assert!(zero.contains(Ipv4Addr::new(255, 255, 255, 255)));

        let host = Cidr::parse("192.168.1.7/32").unwrap();
        assert!(host.contains(Ipv4Addr::new(192, 168, 1, 7)));
        assert!(!host.contains(Ipv4Addr::new(192, 168, 1, 8)));
        assert_eq!(host.broadcast(), Ipv4Addr::new(192, 168, 1, 7));
    }

    #[test]
    fn rejects_invalid_input() {
        assert!(Cidr::parse("10.0.0.1/33").is_err());
        assert!(Cidr::parse("nope").is_err());
    }
}
