# Adding NetNS Lab to the EngineerPortfolio

This repo is intentionally standalone. Once it is public, add a single entry to
`src/data/projects.rs` in `C:\Users\Nasri\Desktop\EngineerPorfolio`.

Place it after the `cloudcost-architect` entry (same Rust/WASM category family):

```rust
ProjectCaseStudy {
    id: "netns-lab",
    title: "NetNS Lab — Linux Network Namespace Simulator",
    subtitle: "Rust/WASM Packet Tracer for veth, Bridges & iptables",
    category: "Open-Source Tooling & Systems",
    status: "Published Crate / Live Web Demo",
    summary: "A browser-based simulator that traces an IPv4 packet through network namespaces, veth pairs, a Linux bridge, routing tables and netfilter chains. The pure Rust core is deterministic and headless-testable; the Dioxus/WASM UI animates every hop.",
    problem_statement: "Network namespaces, bridges and netfilter are normally learned on a real Linux host with ip netns and iptables, or not at all. Students and engineers lack a safe, visual way to see exactly where a packet is accepted, dropped or routed.",
    architecture_overview: "A Cargo workspace with three members: netns-lab-core, a clockless I/O-free library modelling namespaces, veth pairs, a MAC-learning bridge, longest-prefix IPv4 routing and an ordered iptables filter table; netns-lab, a clap CLI with human and JSON output; and a Dioxus 0.7 WASM shell that renders the topology and steps a packet through the returned hop trace. GitHub Actions runs fmt, clippy -D warnings, tests and a WASM check, then builds the bundle and deploys it to Cloudflare Pages.",
    technologies: &["Rust", "Dioxus 0.7", "WebAssembly", "Linux Networking", "iptables / Netfilter", "GitHub Actions", "Cloudflare Pages"],
    key_challenges: &[
        &ChallengeSolution {
            challenge: "Making netfilter and routing decisions reproducible and testable",
            solution: "Moved every decision into a pure core that returns an ordered Vec<Hop> with stage, verdict and reason, with no clock or OS dependency.",
            technical_insight: "A deterministic trace is simultaneously the CLI output, the web animation timeline and the unit-test assertion.",
        },
        &ChallengeSolution {
            challenge: "Modelling L2 rewriting across a veth pair and a bridge without a kernel",
            solution: "Resolved each L3 next hop to a concrete namespace interface, then rewrote src/dst MAC at every link crossing; the bridge uses a MAC table with ARP-derived fallback and flooding.",
            technical_insight: "A packet only needs its current namespace and next-hop endpoint to advance — the rest of the network can stay abstract.",
        },
    ],
    architectural_tradeoffs: &[
        "The simulator models a deliberately small iptables subset (filter chains with CIDR/protocol matches) rather than full nftables semantics, keeping the core readable and fast to compile.",
        "ARP is a simplified global IP-to-interface lookup instead of per-link neighbour caches, which favours deterministic traces over protocol realism.",
    ],
    repo_url: Some("https://github.com/ELAyari/netns-lab"),
    live_url: Some("https://netns-lab.nasreddine-ayari.workers.dev"),
    diagram_type: "network-namespace",
},
```

If `diagram_type: "network-namespace"` needs a renderer in your portfolio, add
a matching branch to the diagram component that renders the four demo
namespaces (`client`, `router`, `server`, `monitor`) and the `br0` bridge.

Optionally add a live iframe card in the Engineering Lab, similar to the
unkernel sandbox component:

```rust
iframe {
    src: "https://netns-lab.pages.dev",
    title: "NetNS Lab — Linux Network Namespace Simulator",
}
```
