//! Typed, non-panicking errors for the simulator.

use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SimError {
    NamespaceNotFound(String),
    InterfaceNotFound {
        namespace: String,
        interface: String,
    },
    NoRoute {
        namespace: String,
        dst: Ipv4Addr,
    },
    TtlExpired {
        namespace: String,
    },
    LinkDown {
        namespace: String,
        interface: String,
    },
    UnresolvedNextHop {
        namespace: String,
        ip: Ipv4Addr,
    },
    InvalidConfig(String),
    TraceTooLong,
}

impl std::fmt::Display for SimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SimError::NamespaceNotFound(n) => write!(f, "namespace '{}' not found", n),
            SimError::InterfaceNotFound {
                namespace,
                interface,
            } => {
                write!(
                    f,
                    "interface '{}' not found in namespace '{}'",
                    interface, namespace
                )
            }
            SimError::NoRoute { namespace, dst } => {
                write!(f, "no route to {} in namespace '{}'", dst, namespace)
            }
            SimError::TtlExpired { namespace } => {
                write!(f, "TTL expired while routing in namespace '{}'", namespace)
            }
            SimError::LinkDown {
                namespace,
                interface,
            } => {
                write!(f, "link down on {}/{}", namespace, interface)
            }
            SimError::UnresolvedNextHop { namespace, ip } => {
                write!(
                    f,
                    "cannot resolve next hop {} from namespace '{}'",
                    ip, namespace
                )
            }
            SimError::InvalidConfig(msg) => write!(f, "invalid configuration: {}", msg),
            SimError::TraceTooLong => {
                write!(f, "packet exceeded maximum hop count (routing loop?)")
            }
        }
    }
}

impl std::error::Error for SimError {}
