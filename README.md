# NetNS Lab — Linux Network Namespace Simulator in Rust/WASM

> A pure-Rust simulator that traces an IPv4 packet through network namespaces,
> `veth` pairs, a Linux bridge, routing tables and iptables chains — with a
> Dioxus/WASM UI that animates every hop and a scriptable CLI.

![Rust](https://img.shields.io/badge/Language-Rust_1.99+-orange.svg?style=flat-square&logo=rust)
![Dioxus](https://img.shields.io/badge/UI-Dioxus_0.7-blue.svg?style=flat-square)
![WASM](https://img.shields.io/badge/Target-wasm32--unknown--unknown-purple.svg?style=flat-square&logo=webassembly)
![License](https://img.shields.io/badge/License-MIT-emerald.svg?style=flat-square)

---

## Why

Network namespaces, bridges and netfilter are usually learned either on a real
Linux host with `ip netns` and `iptables`, or not at all. NetNS Lab puts a
small, deterministic model of those primitives in the browser. You can watch a
packet pause at `OUTPUT`, take a routing decision, cross a `veth` pair, get
forwarded by a bridge, pass through `FORWARD`, hit `INPUT` and reach a socket —
then flip a `DROP` rule and see exactly where it dies.

The simulation core is a pure library: no clock, no I/O, no OS calls. The same
inputs always produce the same trace, which makes it CI-friendly and suitable
for embedding in a portfolio, a course or a test suite.

---

## Repository layout

```
netns-lab/
├── core/     netns-lab-core — pure simulation library + tests
├── cli/      netns-lab      — clap CLI, human or JSON output
├── web/      netns-lab-web  — Dioxus/WASM interactive view
├── examples/ topology.json  — serialisable topology example
└── .github/  CI + Cloudflare Pages deploy
```

---

## What is modelled

| Primitive | Behaviour |
|---|---|
| Network namespace | Isolated interfaces, routing table and iptables chains |
| `veth` pair | Point-to-point L2 link between two namespace interfaces |
| Linux bridge | Port membership and MAC-learning / flooding decisions |
| IPv4 routing | Longest-prefix match, connected routes, default gateway, TTL decrement |
| iptables `filter` | `INPUT` / `FORWARD` / `OUTPUT` chains, ordered rules, chain policies, ACCEPT/DROP/REJECT |
| ARP | Simplified global IP → endpoint resolution |
| Trace | Ordered list of hops with stage, verdict and human-readable detail |

---

## Quick start

### CLI

```bash
cargo run -p netns-lab -- trace
```

```text
NetNS Lab — ICMP 10.0.0.2 -> 10.0.1.2
────────────────────────────────────────────────────────────────────────
 1  client    OUTPUT        PASS      OUTPUT ACCEPT — chain policy                 ttl=64
 2  client    ROUTE         PASS      10.0.1.2 via 10.0.0.1 dev eth0 (longest prefix /0) ttl=64
 3  client    VETH          PASS      veth-c2r: eth0 -> router/eth0                ttl=63
 4  router    ROUTE         PASS      10.0.1.2 via direct dev eth1 (longest prefix /24) ttl=63
 5  router    FORWARD       PASS      FORWARD ACCEPT — rule #1 (allow health checks) ttl=62
 6  router    BRIDGE        PASS      br0: learned 02:00:00:00:00:01 on eth1 -> forwarding to server/eth0 ttl=62
 7  server    INPUT         PASS      INPUT ACCEPT — chain policy (eth0)           ttl=62
 8  server    DELIVERED     DELIVERED delivered to server/eth0 (10.0.1.2)          ttl=62
────────────────────────────────────────────────────────────────────────
RESULT: DELIVERED
```

Custom packet, custom topology and JSON output:

```bash
cargo run -p netns-lab -- trace \
  --from client \
  --src 10.0.0.2 --dst 10.0.1.2 \
  --proto tcp --ttl 16 \
  --config examples/topology.json \
  --json
```

Print the topology instead of tracing:

```bash
cargo run -p netns-lab -- show
```

Exit codes: `0` delivered, `2` blocked/error, `1` bad invocation.

### Library

```rust
use std::net::Ipv4Addr;
use netns_lab_core::{demo_topology, simulate, Packet, Protocol, TraceResult};

let topo = demo_topology();
let packet = Packet::new(
    Ipv4Addr::new(10, 0, 0, 2),
    Ipv4Addr::new(10, 0, 1, 2),
    Protocol::Icmp,
);
let result = simulate(&topo, "client", packet);
assert!(matches!(result, TraceResult::Complete { .. }));
```

### Web demo

```bash
rustup target add wasm32-unknown-unknown
cargo install dioxus-cli --locked
cd web && dx serve --platform web
```

The UI shows the topology, highlights the current hop and lets you toggle a
`DROP` rule on `router/FORWARD` to watch the same packet die mid-route.

---

## Built-in demo topology

```text
[client] 10.0.0.2
    │  veth-c2r
[router] 10.0.0.1 / 10.0.1.1
    │  br0
    ├──> [server]  10.0.1.2
    └──> [monitor] 10.0.1.3
```

`client` has a default route via `router`. `router` has connected routes for
both subnets. `server` and `monitor` sit behind `br0`. The router's `FORWARD`
chain accepts ICMP health checks — add a DROP rule to see transit blocked.

---

## Development

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

All three commands run in CI on every push and pull request.

---

## Deployment

Live demo: **https://netns-lab.nasreddine-ayari.workers.dev**

`.github/workflows/deploy-web.yml` builds the Dioxus bundle with `dx bundle`
and deploys it with `wrangler deploy` (Cloudflare Pages, now part of Workers).
Add two repository secrets:

- `CLOUDFLARE_API_TOKEN`
- `CLOUDFLARE_ACCOUNT_ID`

Manual deploy:

```bash
cd web && dx bundle --platform web --release --out-dir dist && cd ..
npx wrangler deploy
```

---

## License

MIT — see [LICENSE](LICENSE).

Author: [Nasr Eddine Ayari](https://github.com/ELAyari)
