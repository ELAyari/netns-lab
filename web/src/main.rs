use std::net::Ipv4Addr;
use std::str::FromStr;
use std::time::Duration;

use dioxus::prelude::*;
use netns_lab_core::{
    demo_topology, simulate, Chain, Cidr, Packet, Protocol, Rule, Target, Topology, TraceResult,
};

fn main() {
    dioxus::launch(App);
}

#[component]
fn App() -> Element {
    let mut topo = use_signal(demo_topology);
    let mut from = use_signal(|| "client".to_string());
    let mut src = use_signal(|| "10.0.0.2".to_string());
    let mut dst = use_signal(|| "10.0.1.2".to_string());
    let mut proto = use_signal(|| "icmp".to_string());
    let mut result = use_signal(|| Option::<TraceResult>::None);
    let mut cursor = use_signal(|| 0usize);
    let mut playing = use_signal(|| false);
    let mut block_dmz = use_signal(|| false);

    // Auto-advance the highlighted hop while "playing".
    use_future(move || async move {
        loop {
            gloo_timers::future::sleep(Duration::from_millis(750)).await;
            if !playing() {
                continue;
            }
            match result() {
                Some(trace) if cursor() + 1 < trace.hops().len() => cursor.set(cursor() + 1),
                _ => playing.set(false),
            }
        }
    });

    let run_trace = move |_| {
        let protocol = match proto().as_str() {
            "tcp" => Protocol::Tcp,
            "udp" => Protocol::Udp,
            _ => Protocol::Icmp,
        };
        let packet = Packet::new(
            Ipv4Addr::from_str(&src()).unwrap_or(Ipv4Addr::UNSPECIFIED),
            Ipv4Addr::from_str(&dst()).unwrap_or(Ipv4Addr::UNSPECIFIED),
            protocol,
        );
        let trace = simulate(&topo(), &from(), packet);
        result.set(Some(trace));
        cursor.set(0);
        playing.set(true);
    };

    let toggle_block = move |_| {
        let enabled = !block_dmz();
        block_dmz.set(enabled);
        let mut t: Topology = topo();
        if let Some(router) = t.namespaces.iter_mut().find(|n| n.name == "router") {
            router
                .iptables
                .rules
                .retain(|r| r.comment.as_deref() != Some("block dmz"));
            if enabled {
                // Insert first so it wins over the permissive ICMP health-check rule.
                router.iptables.rules.insert(
                    0,
                    Rule::new(Chain::Forward, Target::Drop)
                        .from_dst(Cidr::parse("10.0.1.0/24").unwrap())
                        .with_comment("block dmz"),
                );
            }
        }
        topo.set(t);
        result.set(None);
        cursor.set(0);
        playing.set(false);
    };

    let step = move |_| {
        playing.set(false);
        if let Some(trace) = result() {
            if cursor() + 1 < trace.hops().len() {
                cursor.set(cursor() + 1);
            }
        }
    };

    let active_ns = result()
        .as_ref()
        .and_then(|t| t.hops().get(cursor()))
        .map(|h| h.namespace.clone())
        .unwrap_or_default();

    let (px, py) = match active_ns.as_str() {
        "client" => (95i32, 155i32),
        "router" => (365, 155),
        "server" => (725, 65),
        "monitor" => (725, 245),
        _ => (-100, -100),
    };

    let nodes = [
        ("client", "10.0.0.2", 30i32, 120i32),
        ("router", "10.0.0.1", 300, 120),
        ("server", "10.0.1.2", 660, 30),
        ("monitor", "10.0.1.3", 660, 210),
    ];

    rsx! {
        div { class: "app",
            header { class: "header",
                h1 { "NETNS LAB" }
                span { class: "badge", "RUST / WASM / IPTABLES" }
            }

            main { class: "main",
                p { class: "lede",
                    "Watch an IPv4 packet cross network namespaces, a veth pair, a Linux bridge and "
                    "netfilter chains — one decision at a time."
                }

                section { class: "panel controls",
                    label { "FROM"
                        select { value: "{from}", onchange: move |e| from.set(e.value()),
                            option { value: "client", "client" }
                            option { value: "router", "router" }
                            option { value: "server", "server" }
                        }
                    }
                    label { "SRC IP"
                        input { value: "{src}", oninput: move |e| src.set(e.value()) }
                    }
                    label { "DST IP"
                        input { value: "{dst}", oninput: move |e| dst.set(e.value()) }
                    }
                    label { "PROTO"
                        select { value: "{proto}", onchange: move |e| proto.set(e.value()),
                            option { value: "icmp", "ICMP" }
                            option { value: "tcp", "TCP" }
                            option { value: "udp", "UDP" }
                        }
                    }
                    button { class: "primary", onclick: run_trace, "TRACE PACKET" }
                    button { class: "ghost", onclick: step, "NEXT HOP →" }
                    label { class: "toggle",
                        input {
                            r#type: "checkbox",
                            checked: block_dmz(),
                            onchange: toggle_block,
                        }
                        " DROP on router/FORWARD"
                    }
                }

                section { class: "panel stage",
                    svg { width: "100%", height: "300", view_box: "0 0 900 300",
                        // veth link
                        line { x1: "160", y1: "155", x2: "300", y2: "155", stroke: "#38BDF8", stroke_width: "3" }
                        text { x: "190", y: "143", fill: "#38BDF8", "veth-c2r" }
                        // bridge
                        rect { x: "470", y: "95", width: "55", height: "120", rx: "4", fill: "#162238", stroke: "#6366F1", stroke_width: "2" }
                        text { x: "478", y: "160", fill: "#A5B4FC", "br0" }
                        line { x1: "430", y1: "155", x2: "470", y2: "155", stroke: "#6366F1", stroke_width: "3" }
                        line { x1: "525", y1: "125", x2: "660", y2: "65", stroke: "#6366F1", stroke_width: "3" }
                        line { x1: "525", y1: "185", x2: "660", y2: "245", stroke: "#6366F1", stroke_width: "3" }
                        // namespace boxes
                        for (name, ip, x, y) in nodes {
                            rect {
                                x: "{x}",
                                y: "{y}",
                                width: "130",
                                height: "70",
                                rx: "5",
                                fill: if name == active_ns { "#123047" } else { "#101827" },
                                stroke: if name == active_ns { "#22D3EE" } else { "#334155" },
                                stroke_width: if name == active_ns { "3" } else { "1" },
                            }
                            text { x: "{x + 10}", y: "{y + 26}", fill: "#E8F0FC", "{name}" }
                            text { x: "{x + 10}", y: "{y + 48}", fill: "#94A3B8", "{ip}" }
                        }
                        // animated packet marker
                        if px >= 0 {
                            circle { cx: "{px}", cy: "{py}", r: "9", fill: "#22D3EE" }
                        }
                    }
                }

                section { class: "panel trace",
                    div { class: "trace-head",
                        h2 { "PACKET TRACE" }
                        match result() {
                            Some(trace) => {
                                let status = match trace {
                                    TraceResult::Complete { .. } => "DELIVERED",
                                    TraceResult::Blocked { .. } => "BLOCKED",
                                    TraceResult::Error { .. } => "ERROR",
                                };
                                rsx! { span { class: "status", "{status}" } }
                            }
                            None => rsx! { span { class: "status muted", "IDLE" } },
                        }
                    }
                    match result() {
                        Some(trace) => rsx! {
                            div { class: "hop-list",
                                for (index, hop) in trace.hops().iter().enumerate() {
                                    div { class: if index == cursor() { "hop active" } else { "hop" },
                                        span { class: "num", "{index + 1}" }
                                        span { class: "ns", "{hop.namespace}" }
                                        span { class: "stage", "{hop.stage}" }
                                        span { class: "verdict {hop.verdict.to_string().to_lowercase()}", "{hop.verdict}" }
                                        span { class: "detail", "{hop.detail}" }
                                    }
                                }
                            }
                        },
                        None => rsx! { p { class: "empty", "Press TRACE PACKET to run a simulation." } },
                    }
                }
            }
        }
    }
}
