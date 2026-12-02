use std::error::Error;
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::str::FromStr;

use clap::{Parser, Subcommand};
use netns_lab_core::{demo_topology, simulate, Packet, Protocol, Topology, TraceResult};

#[derive(Debug, Parser)]
#[command(
    name = "netns-lab",
    version,
    about = "Simulate a packet travelling through Linux network namespaces, veth pairs, bridges and iptables"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Trace a packet through a topology (built-in demo by default)
    Trace {
        /// Namespace the packet originates from
        #[arg(long, default_value = "client")]
        from: String,
        /// Source IPv4 address
        #[arg(long, default_value = "10.0.0.2")]
        src: String,
        /// Destination IPv4 address
        #[arg(long, default_value = "10.0.1.2")]
        dst: String,
        /// Protocol: icmp, tcp or udp
        #[arg(long, default_value = "icmp")]
        proto: String,
        /// Initial TTL (default 64)
        #[arg(long)]
        ttl: Option<u8>,
        /// Load a topology from a JSON file instead of the demo
        #[arg(long)]
        config: Option<PathBuf>,
        /// Emit the full trace as JSON
        #[arg(long)]
        json: bool,
    },
    /// Print namespaces, interfaces, routes and links
    Show {
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

fn load_topology(config: Option<&PathBuf>) -> Result<Topology, Box<dyn Error>> {
    match config {
        Some(path) => {
            let text = fs::read_to_string(path)?;
            Ok(serde_json::from_str(&text)?)
        }
        None => Ok(demo_topology()),
    }
}

fn parse_protocol(value: &str) -> Result<Protocol, Box<dyn Error>> {
    match value.to_ascii_lowercase().as_str() {
        "icmp" => Ok(Protocol::Icmp),
        "tcp" => Ok(Protocol::Tcp),
        "udp" => Ok(Protocol::Udp),
        other => Err(format!("unknown protocol '{}' (expected icmp, tcp or udp)", other).into()),
    }
}

fn print_trace(result: &TraceResult, src: &str, dst: &str, protocol: Protocol) {
    println!("NetNS Lab — {} {} -> {}", protocol, src, dst);
    println!("{}", "─".repeat(72));
    for (index, hop) in result.hops().iter().enumerate() {
        println!(
            "{:>2}  {:<9} {:<13} {:<9} {:<44} ttl={}",
            index + 1,
            hop.namespace,
            hop.stage.to_string(),
            hop.verdict.to_string(),
            hop.detail,
            hop.ttl
        );
    }
    println!("{}", "─".repeat(72));
    match result {
        TraceResult::Complete { .. } => println!("RESULT: DELIVERED"),
        TraceResult::Blocked { by, .. } => println!("RESULT: BLOCKED by {}", by),
        TraceResult::Error { message, .. } => println!("RESULT: ERROR — {}", message),
    }
}

fn print_topology(topo: &Topology) {
    println!("NetNS Lab — topology");
    println!("{}", "─".repeat(72));
    for ns in &topo.namespaces {
        println!("namespace: {}", ns.name);
        for iface in &ns.interfaces {
            println!(
                "  iface  {:<8} {:<15} mac {}",
                iface.name, iface.ip, iface.mac
            );
        }
        for route in &ns.routes {
            println!(
                "  route  {:<18} via {:<15} dev {}",
                route.dst.to_string(),
                route.via.map_or("direct".to_string(), |v| v.to_string()),
                route.dev
            );
        }
        for chain in [
            netns_lab_core::Chain::Input,
            netns_lab_core::Chain::Forward,
            netns_lab_core::Chain::Output,
        ] {
            let rules: Vec<_> = ns
                .iptables
                .rules
                .iter()
                .filter(|r| r.chain == chain)
                .collect();
            if !rules.is_empty() || ns.iptables.policy(chain) != netns_lab_core::Target::Accept {
                println!("  {} policy={}", chain, ns.iptables.policy(chain));
                for rule in rules {
                    println!("    {}", rule.comment.as_deref().unwrap_or("rule"));
                }
            }
        }
    }
    println!("links:");
    for link in &topo.links {
        println!("  {}", link.name());
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {}", err);
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Trace {
            from,
            src,
            dst,
            proto,
            ttl,
            config,
            json,
        } => {
            let topo = load_topology(config.as_ref())?;
            let protocol = parse_protocol(&proto)?;
            let mut packet = Packet::new(
                Ipv4Addr::from_str(&src)?,
                Ipv4Addr::from_str(&dst)?,
                protocol,
            );
            if let Some(ttl) = ttl {
                packet.ttl = ttl;
            }
            let result = simulate(&topo, &from, packet);
            if json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                print_trace(&result, &src, &dst, protocol);
            }
            if !result.is_delivered() {
                std::process::exit(2);
            }
        }
        Commands::Show { config } => {
            let topo = load_topology(config.as_ref())?;
            print_topology(&topo);
        }
    }

    Ok(())
}
