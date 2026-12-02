//! A complete simulated network: namespaces plus the links joining them.

use crate::cidr::Cidr;
use crate::error::SimError;
use crate::iptables::{Chain, Iptables, Rule, Target};
use crate::link::{Endpoint, Link};
use crate::namespace::{Interface, Namespace, Route};
use crate::packet::{MacAddr, Protocol};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Topology {
    pub namespaces: Vec<Namespace>,
    pub links: Vec<Link>,
}

impl Default for Topology {
    fn default() -> Self {
        Self::new()
    }
}

impl Topology {
    pub fn new() -> Self {
        Self {
            namespaces: Vec::new(),
            links: Vec::new(),
        }
    }

    pub fn add_namespace(mut self, namespace: Namespace) -> Self {
        self.namespaces.push(namespace);
        self
    }

    pub fn add_link(mut self, link: Link) -> Self {
        self.links.push(link);
        self
    }

    pub fn namespace(&self, name: &str) -> Result<&Namespace, SimError> {
        self.namespaces
            .iter()
            .find(|n| n.name == name)
            .ok_or_else(|| SimError::NamespaceNotFound(name.to_string()))
    }

    pub fn interface(&self, endpoint: &Endpoint) -> Result<&Interface, SimError> {
        self.namespace(&endpoint.namespace)?
            .interface(&endpoint.interface)
            .ok_or_else(|| SimError::InterfaceNotFound {
                namespace: endpoint.namespace.clone(),
                interface: endpoint.interface.clone(),
            })
    }

    /// Simplified ARP: find the interface that owns `ip`.
    pub fn resolve_endpoint(&self, ip: Ipv4Addr) -> Option<Endpoint> {
        for ns in &self.namespaces {
            for iface in &ns.interfaces {
                if iface.ip == ip {
                    return Some(Endpoint::new(&ns.name, &iface.name));
                }
            }
        }
        None
    }

    pub fn link_for(&self, endpoint: &Endpoint) -> Option<&Link> {
        self.links.iter().find(|l| l.connects(endpoint))
    }
}

/// A ready-made three-hop topology used by the CLI demo and the web view.
///
/// ```text
/// [client] --veth--> [router] --br0--> [server]
///                               \----> [monitor]
/// ```
pub fn demo_topology() -> Topology {
    let client = Namespace::new("client")
        .add_interface(Interface::new(
            "eth0",
            Ipv4Addr::new(10, 0, 0, 2),
            Cidr::parse("10.0.0.0/24").unwrap(),
            MacAddr::new([0x02, 0, 0, 0, 0, 1]),
        ))
        .add_route(Route::new(
            Cidr::parse("0.0.0.0/0").unwrap(),
            Some(Ipv4Addr::new(10, 0, 0, 1)),
            "eth0",
        ));

    let mut router_fw = Iptables::permissive();
    router_fw.rules.push(
        Rule::new(Chain::Forward, Target::Accept)
            .for_protocol(Protocol::Icmp)
            .with_comment("allow health checks"),
    );

    let router = Namespace::new("router")
        .add_interface(Interface::new(
            "eth0",
            Ipv4Addr::new(10, 0, 0, 1),
            Cidr::parse("10.0.0.0/24").unwrap(),
            MacAddr::new([0x02, 0, 0, 0, 0, 2]),
        ))
        .add_interface(Interface::new(
            "eth1",
            Ipv4Addr::new(10, 0, 1, 1),
            Cidr::parse("10.0.1.0/24").unwrap(),
            MacAddr::new([0x02, 0, 0, 0, 0, 3]),
        ))
        .add_route(Route::new(
            Cidr::parse("10.0.0.0/24").unwrap(),
            None,
            "eth0",
        ))
        .add_route(Route::new(
            Cidr::parse("10.0.1.0/24").unwrap(),
            None,
            "eth1",
        ))
        .with_iptables(router_fw);

    let server = Namespace::new("server")
        .add_interface(Interface::new(
            "eth0",
            Ipv4Addr::new(10, 0, 1, 2),
            Cidr::parse("10.0.1.0/24").unwrap(),
            MacAddr::new([0x02, 0, 0, 0, 0, 4]),
        ))
        .add_route(Route::new(
            Cidr::parse("0.0.0.0/0").unwrap(),
            Some(Ipv4Addr::new(10, 0, 1, 1)),
            "eth0",
        ));

    let monitor = Namespace::new("monitor")
        .add_interface(Interface::new(
            "eth0",
            Ipv4Addr::new(10, 0, 1, 3),
            Cidr::parse("10.0.1.0/24").unwrap(),
            MacAddr::new([0x02, 0, 0, 0, 0, 5]),
        ))
        .add_route(Route::new(
            Cidr::parse("0.0.0.0/0").unwrap(),
            Some(Ipv4Addr::new(10, 0, 1, 1)),
            "eth0",
        ));

    Topology::new()
        .add_namespace(client)
        .add_namespace(router)
        .add_namespace(server)
        .add_namespace(monitor)
        .add_link(Link::Veth {
            name: "veth-c2r".into(),
            a: Endpoint::new("client", "eth0"),
            b: Endpoint::new("router", "eth0"),
            up: true,
        })
        .add_link(Link::Bridge {
            name: "br0".into(),
            ports: vec![
                Endpoint::new("router", "eth1"),
                Endpoint::new("server", "eth0"),
                Endpoint::new("monitor", "eth0"),
            ],
            mac_table: Vec::new(),
        })
}
