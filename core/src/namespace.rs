//! Network namespace state: interfaces, routes and firewall chains.

use crate::cidr::Cidr;
use crate::iptables::Iptables;
use crate::packet::MacAddr;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interface {
    pub name: String,
    pub ip: Ipv4Addr,
    pub cidr: Cidr,
    pub mac: MacAddr,
}

impl Interface {
    pub fn new(name: impl Into<String>, ip: Ipv4Addr, cidr: Cidr, mac: MacAddr) -> Self {
        Self {
            name: name.into(),
            ip,
            cidr,
            mac,
        }
    }

    pub fn is_in_subnet(&self, ip: Ipv4Addr) -> bool {
        self.cidr.contains(ip)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Route {
    /// Destination network. `/0` is the default route.
    pub dst: Cidr,
    /// Gateway IP. `None` means the destination is directly connected.
    pub via: Option<Ipv4Addr>,
    /// Egress interface name inside the owning namespace.
    pub dev: String,
}

impl Route {
    pub fn new(dst: Cidr, via: Option<Ipv4Addr>, dev: impl Into<String>) -> Self {
        Self {
            dst,
            via,
            dev: dev.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Namespace {
    pub name: String,
    pub interfaces: Vec<Interface>,
    pub routes: Vec<Route>,
    pub iptables: Iptables,
}

impl Namespace {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            interfaces: Vec::new(),
            routes: Vec::new(),
            iptables: Iptables::permissive(),
        }
    }

    pub fn add_interface(mut self, interface: Interface) -> Self {
        self.interfaces.push(interface);
        self
    }

    pub fn add_route(mut self, route: Route) -> Self {
        self.routes.push(route);
        self
    }

    pub fn with_iptables(mut self, iptables: Iptables) -> Self {
        self.iptables = iptables;
        self
    }

    pub fn interface(&self, name: &str) -> Option<&Interface> {
        self.interfaces.iter().find(|i| i.name == name)
    }

    /// True when `ip` is assigned to one of this namespace's interfaces.
    pub fn owns_ip(&self, ip: Ipv4Addr) -> bool {
        self.interfaces.iter().any(|i| i.ip == ip)
    }

    /// Longest-prefix match, mirroring a real kernel routing lookup.
    pub fn longest_prefix_route(&self, dst: Ipv4Addr) -> Option<&Route> {
        self.routes
            .iter()
            .filter(|r| r.dst.contains(dst))
            .max_by_key(|r| r.dst.prefix_len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_wins() {
        let ns = Namespace::new("r")
            .add_route(Route::new(Cidr::parse("0.0.0.0/0").unwrap(), None, "eth0"))
            .add_route(Route::new(
                Cidr::parse("10.0.0.0/8").unwrap(),
                Some(Ipv4Addr::new(192, 168, 1, 1)),
                "eth1",
            ));
        let r = ns.longest_prefix_route(Ipv4Addr::new(10, 4, 5, 6)).unwrap();
        assert_eq!(r.dev, "eth1");
        assert_eq!(r.via, Some(Ipv4Addr::new(192, 168, 1, 1)));
    }

    #[test]
    fn no_route_returns_none() {
        let ns = Namespace::new("r").add_route(Route::new(
            Cidr::parse("10.0.0.0/8").unwrap(),
            None,
            "eth0",
        ));
        assert!(ns.longest_prefix_route(Ipv4Addr::new(8, 8, 8, 8)).is_none());
    }
}
