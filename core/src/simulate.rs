//! Hop-by-hop packet simulation through namespaces, links and netfilter chains.
//!
//! The tracer deliberately records *every* decision so the web UI can animate
//! a packet pausing at each netfilter hook.

use crate::error::SimError;
use crate::iptables::{Chain, Target};
use crate::link::Link;
use crate::packet::Packet;
use crate::topology::Topology;
use serde::{Deserialize, Serialize};

/// Where the packet is in its journey.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Stage {
    /// Locally generated packet entering the OUTPUT chain.
    Output,
    /// Routing table lookup and TTL decrement.
    Route,
    /// Transit packet passing through the FORWARD chain.
    Forward,
    /// Packet destined for this namespace entering the INPUT chain.
    Input,
    /// Traversal across a point-to-point veth pair.
    VethTransit,
    /// Forwarding decision inside a Linux bridge.
    BridgeForward,
    /// Packet delivered to a local socket.
    Delivered,
}

impl std::fmt::Display for Stage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Stage::Output => "OUTPUT",
            Stage::Route => "ROUTE",
            Stage::Forward => "FORWARD",
            Stage::Input => "INPUT",
            Stage::VethTransit => "VETH",
            Stage::BridgeForward => "BRIDGE",
            Stage::Delivered => "DELIVERED",
        };
        write!(f, "{}", s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Verdict {
    Pass,
    Drop,
    Reject,
    Delivered,
    Error,
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Verdict::Pass => "PASS",
            Verdict::Drop => "DROP",
            Verdict::Reject => "REJECT",
            Verdict::Delivered => "DELIVERED",
            Verdict::Error => "ERROR",
        };
        write!(f, "{}", s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hop {
    pub namespace: String,
    pub stage: Stage,
    pub detail: String,
    pub verdict: Verdict,
    /// Remaining TTL after this hop, where meaningful.
    pub ttl: u8,
}

impl Hop {
    fn new(
        namespace: &str,
        stage: Stage,
        detail: impl Into<String>,
        verdict: Verdict,
        ttl: u8,
    ) -> Self {
        Self {
            namespace: namespace.to_string(),
            stage,
            detail: detail.into(),
            verdict,
            ttl,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TraceResult {
    Complete { hops: Vec<Hop> },
    Blocked { hops: Vec<Hop>, by: String },
    Error { hops: Vec<Hop>, message: String },
}

impl TraceResult {
    pub fn hops(&self) -> &[Hop] {
        match self {
            TraceResult::Complete { hops }
            | TraceResult::Blocked { hops, .. }
            | TraceResult::Error { hops, .. } => hops,
        }
    }

    pub fn is_delivered(&self) -> bool {
        matches!(self, TraceResult::Complete { .. })
    }
}

const MAX_HOPS: usize = 64;

/// Trace a packet from `src_ns` until it is delivered, dropped or errors.
pub fn simulate(topo: &Topology, src_ns: &str, mut packet: Packet) -> TraceResult {
    let mut hops: Vec<Hop> = Vec::new();
    let mut current = src_ns.to_string();
    let mut origin = true;

    // Fill in L2 source addresses from the originating namespace.
    if let Ok(ns) = topo.namespace(&current) {
        if let Some(iface) = ns
            .interfaces
            .iter()
            .find(|i| i.ip == packet.src_ip)
            .or_else(|| ns.interfaces.first())
        {
            packet.src_ip = iface.ip;
            packet.src_mac = iface.mac;
        }
    }

    loop {
        if hops.len() >= MAX_HOPS {
            hops.push(Hop::new(
                &current,
                Stage::Route,
                "routing loop detected — trace truncated",
                Verdict::Error,
                packet.ttl,
            ));
            return TraceResult::Error {
                hops,
                message: SimError::TraceTooLong.to_string(),
            };
        }

        let ns = match topo.namespace(&current) {
            Ok(ns) => ns,
            Err(e) => {
                hops.push(Hop::new(
                    &current,
                    Stage::Route,
                    e.to_string(),
                    Verdict::Error,
                    packet.ttl,
                ));
                return TraceResult::Error {
                    hops,
                    message: e.to_string(),
                };
            }
        };

        // 1. Local delivery check (INPUT chain).
        if let Some(local_iface) = ns.interfaces.iter().find(|i| i.ip == packet.dst_ip) {
            let (target, note) =
                ns.iptables
                    .evaluate(Chain::Input, packet.src_ip, packet.dst_ip, packet.protocol);
            let verdict = match target {
                Target::Accept | Target::Reject => Verdict::Pass,
                Target::Drop => Verdict::Drop,
            };
            hops.push(Hop::new(
                &current,
                Stage::Input,
                format!("INPUT {} — {} ({})", target, note, local_iface.name),
                verdict,
                packet.ttl,
            ));
            if target == Target::Drop {
                return TraceResult::Blocked {
                    hops,
                    by: format!("{}/INPUT", current),
                };
            }
            hops.push(Hop::new(
                &current,
                Stage::Delivered,
                format!(
                    "delivered to {}/{} ({})",
                    current, local_iface.name, packet.dst_ip
                ),
                Verdict::Delivered,
                packet.ttl,
            ));
            return TraceResult::Complete { hops };
        }

        // 2. OUTPUT chain, only for the packet's first namespace.
        if origin {
            let (target, note) =
                ns.iptables
                    .evaluate(Chain::Output, packet.src_ip, packet.dst_ip, packet.protocol);
            let verdict = match target {
                Target::Accept => Verdict::Pass,
                Target::Drop => Verdict::Drop,
                Target::Reject => Verdict::Reject,
            };
            hops.push(Hop::new(
                &current,
                Stage::Output,
                format!("OUTPUT {} — {}", target, note),
                verdict,
                packet.ttl,
            ));
            if target != Target::Accept {
                return TraceResult::Blocked {
                    hops,
                    by: format!("{}/OUTPUT", current),
                };
            }
        }

        // 3. Routing decision.
        let route = match ns.longest_prefix_route(packet.dst_ip) {
            Some(route) => route.clone(),
            None => {
                let err = SimError::NoRoute {
                    namespace: current.clone(),
                    dst: packet.dst_ip,
                };
                hops.push(Hop::new(
                    &current,
                    Stage::Route,
                    err.to_string(),
                    Verdict::Error,
                    packet.ttl,
                ));
                return TraceResult::Error {
                    hops,
                    message: err.to_string(),
                };
            }
        };
        hops.push(Hop::new(
            &current,
            Stage::Route,
            format!(
                "{} via {} dev {} (longest prefix /{})",
                packet.dst_ip,
                route.via.map_or("direct".to_string(), |v| v.to_string()),
                route.dev,
                route.dst.prefix_len()
            ),
            Verdict::Pass,
            packet.ttl,
        ));

        // 4. TTL is decremented by each router.
        if packet.ttl <= 1 {
            let err = SimError::TtlExpired {
                namespace: current.clone(),
            };
            hops.push(Hop::new(
                &current,
                Stage::Route,
                err.to_string(),
                Verdict::Error,
                0,
            ));
            return TraceResult::Error {
                hops,
                message: err.to_string(),
            };
        }
        packet.ttl -= 1;

        let egress = match ns.interface(&route.dev) {
            Some(iface) => iface.clone(),
            None => {
                let err = SimError::InterfaceNotFound {
                    namespace: current.clone(),
                    interface: route.dev.clone(),
                };
                hops.push(Hop::new(
                    &current,
                    Stage::Route,
                    err.to_string(),
                    Verdict::Error,
                    packet.ttl,
                ));
                return TraceResult::Error {
                    hops,
                    message: err.to_string(),
                };
            }
        };
        let ingress = crate::link::Endpoint::new(&current, &egress.name);

        // 5. FORWARD chain for transit packets.
        if !origin {
            let (target, note) = ns.iptables.evaluate(
                Chain::Forward,
                packet.src_ip,
                packet.dst_ip,
                packet.protocol,
            );
            let verdict = match target {
                Target::Accept => Verdict::Pass,
                Target::Drop => Verdict::Drop,
                Target::Reject => Verdict::Reject,
            };
            hops.push(Hop::new(
                &current,
                Stage::Forward,
                format!("FORWARD {} — {}", target, note),
                verdict,
                packet.ttl,
            ));
            if target != Target::Accept {
                return TraceResult::Blocked {
                    hops,
                    by: format!("{}/FORWARD", current),
                };
            }
        }

        // 6. Resolve the L3 next hop to a concrete endpoint (simplified ARP).
        let next_hop_ip = route.via.unwrap_or(packet.dst_ip);
        let dst_endpoint = match topo.resolve_endpoint(next_hop_ip) {
            Some(ep) => ep,
            None => {
                let err = SimError::UnresolvedNextHop {
                    namespace: current.clone(),
                    ip: next_hop_ip,
                };
                hops.push(Hop::new(
                    &current,
                    Stage::Route,
                    err.to_string(),
                    Verdict::Error,
                    packet.ttl,
                ));
                return TraceResult::Error {
                    hops,
                    message: err.to_string(),
                };
            }
        };
        let dst_iface = match topo.interface(&dst_endpoint) {
            Ok(iface) => iface.clone(),
            Err(e) => {
                hops.push(Hop::new(
                    &current,
                    Stage::Route,
                    e.to_string(),
                    Verdict::Error,
                    packet.ttl,
                ));
                return TraceResult::Error {
                    hops,
                    message: e.to_string(),
                };
            }
        };

        // 7. Cross the link attached to the egress interface.
        let link = match topo.link_for(&ingress) {
            Some(link) => link,
            None => {
                let err = SimError::LinkDown {
                    namespace: current.clone(),
                    interface: egress.name.clone(),
                };
                hops.push(Hop::new(
                    &current,
                    Stage::Route,
                    err.to_string(),
                    Verdict::Error,
                    packet.ttl,
                ));
                return TraceResult::Error {
                    hops,
                    message: err.to_string(),
                };
            }
        };

        let next_endpoint = match link {
            Link::Veth { up: false, .. } => {
                let err = SimError::LinkDown {
                    namespace: current.clone(),
                    interface: egress.name.clone(),
                };
                hops.push(Hop::new(
                    &current,
                    Stage::VethTransit,
                    err.to_string(),
                    Verdict::Error,
                    packet.ttl,
                ));
                return TraceResult::Error {
                    hops,
                    message: err.to_string(),
                };
            }
            Link::Veth { name, .. } => {
                let peer = match link.veth_peer(&ingress) {
                    Some(peer) => peer,
                    None => {
                        let err = SimError::LinkDown {
                            namespace: current.clone(),
                            interface: egress.name.clone(),
                        };
                        hops.push(Hop::new(
                            &current,
                            Stage::VethTransit,
                            err.to_string(),
                            Verdict::Error,
                            packet.ttl,
                        ));
                        return TraceResult::Error {
                            hops,
                            message: err.to_string(),
                        };
                    }
                };
                hops.push(Hop::new(
                    &current,
                    Stage::VethTransit,
                    format!(
                        "{}: {} -> {}/{}",
                        name, egress.name, peer.namespace, peer.interface
                    ),
                    Verdict::Pass,
                    packet.ttl,
                ));
                peer
            }
            Link::Bridge {
                name,
                ports,
                mac_table,
            } => {
                // A learned entry wins; otherwise use ARP resolution; otherwise flood.
                let learned = mac_table
                    .iter()
                    .find(|(mac, _)| *mac == dst_iface.mac)
                    .map(|(_, ep)| ep.clone())
                    .filter(|ep| ports.contains(ep) && ep != &ingress);

                let chosen = learned
                    .or_else(|| {
                        if ports.contains(&dst_endpoint) && dst_endpoint != ingress {
                            Some(dst_endpoint.clone())
                        } else {
                            None
                        }
                    })
                    .or_else(|| ports.iter().find(|p| *p != &ingress).cloned());

                let target = match chosen {
                    Some(ep) => ep,
                    None => {
                        let err = SimError::LinkDown {
                            namespace: current.clone(),
                            interface: egress.name.clone(),
                        };
                        hops.push(Hop::new(
                            &current,
                            Stage::BridgeForward,
                            err.to_string(),
                            Verdict::Error,
                            packet.ttl,
                        ));
                        return TraceResult::Error {
                            hops,
                            message: err.to_string(),
                        };
                    }
                };
                hops.push(Hop::new(
                    &current,
                    Stage::BridgeForward,
                    format!(
                        "{}: learned {} on {} -> forwarding to {}/{}",
                        name, packet.src_mac, egress.name, target.namespace, target.interface
                    ),
                    Verdict::Pass,
                    packet.ttl,
                ));
                target
            }
        };

        // 8. Rewrite L2 headers and move to the next namespace.
        packet.src_mac = egress.mac;
        packet.dst_mac = dst_iface.mac;
        current = next_endpoint.namespace.clone();
        origin = false;
    }
}
