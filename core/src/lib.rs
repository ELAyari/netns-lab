//! # netns-lab-core
//!
//! A pure, deterministic simulator for Linux network namespaces, `veth` pairs,
//! bridges, IPv4 routing and a small subset of iptables. It has no clock, no
//! I/O and no operating-system dependencies, so the same inputs always produce
//! the same trace.
//!
//! ```rust
//! use std::net::Ipv4Addr;
//! use netns_lab_core::{demo_topology, simulate, Packet, Protocol, TraceResult};
//!
//! let topo = demo_topology();
//! let packet = Packet::new(
//!     Ipv4Addr::new(10, 0, 0, 2),
//!     Ipv4Addr::new(10, 0, 1, 2),
//!     Protocol::Icmp,
//! );
//! let result = simulate(&topo, "client", packet);
//! assert!(result.is_delivered());
//! ```

pub mod cidr;
pub mod error;
pub mod iptables;
pub mod link;
pub mod namespace;
pub mod packet;
pub mod simulate;
pub mod topology;

pub use cidr::Cidr;
pub use error::SimError;
pub use iptables::{Chain, Iptables, Rule, Target};
pub use link::{Endpoint, Link};
pub use namespace::{Interface, Namespace, Route};
pub use packet::{MacAddr, Packet, Protocol};
pub use simulate::{simulate, Hop, Stage, TraceResult, Verdict};
pub use topology::{demo_topology, Topology};
