//! Layer-2 links between namespace interfaces.

use crate::packet::MacAddr;
use serde::{Deserialize, Serialize};

/// A specific interface inside a specific namespace.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Endpoint {
    pub namespace: String,
    pub interface: String,
}

impl Endpoint {
    pub fn new(namespace: impl Into<String>, interface: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            interface: interface.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Link {
    /// A point-to-point virtual ethernet pair.
    Veth {
        name: String,
        a: Endpoint,
        b: Endpoint,
        up: bool,
    },
    /// An Ethernet bridge / switch with a MAC learning table.
    Bridge {
        name: String,
        ports: Vec<Endpoint>,
        mac_table: Vec<(MacAddr, Endpoint)>,
    },
}

impl Link {
    pub fn name(&self) -> &str {
        match self {
            Link::Veth { name, .. } | Link::Bridge { name, .. } => name,
        }
    }

    /// Whether this link attaches to the given endpoint.
    pub fn connects(&self, endpoint: &Endpoint) -> bool {
        match self {
            Link::Veth { a, b, .. } => a == endpoint || b == endpoint,
            Link::Bridge { ports, .. } => ports.contains(endpoint),
        }
    }

    /// The other side of a veth pair. Empty for a bridge or when `endpoint`
    /// is not a member of this link.
    pub fn veth_peer(&self, endpoint: &Endpoint) -> Option<Endpoint> {
        match self {
            Link::Veth { a, b, .. } => {
                if a == endpoint {
                    Some(b.clone())
                } else if b == endpoint {
                    Some(a.clone())
                } else {
                    None
                }
            }
            Link::Bridge { .. } => None,
        }
    }

    /// Record a MAC address on a bridge port (simple learning cache).
    pub fn learn(&mut self, mac: MacAddr, endpoint: Endpoint) {
        if let Link::Bridge { mac_table, .. } = self {
            if let Some(existing) = mac_table.iter_mut().find(|(m, _)| *m == mac) {
                existing.1 = endpoint;
            } else {
                mac_table.push((mac, endpoint));
            }
        }
    }
}
