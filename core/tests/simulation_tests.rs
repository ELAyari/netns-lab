use netns_lab_core::{
    demo_topology, simulate, Chain, Cidr, Iptables, Packet, Protocol, Rule, Target, Topology,
};

fn packet(src: &str, dst: &str, protocol: Protocol) -> Packet {
    Packet::new(src.parse().unwrap(), dst.parse().unwrap(), protocol)
}

#[test]
fn packet_is_delivered_across_veth_and_bridge() {
    let topo = demo_topology();
    let result = simulate(
        &topo,
        "client",
        packet("10.0.0.2", "10.0.1.2", Protocol::Icmp),
    );

    assert!(result.is_delivered(), "{:?}", result);
    let stages: Vec<_> = result.hops().iter().map(|h| h.stage).collect();
    assert!(stages.contains(&netns_lab_core::Stage::Output));
    assert!(stages.contains(&netns_lab_core::Stage::VethTransit));
    assert!(stages.contains(&netns_lab_core::Stage::Forward));
    assert!(stages.contains(&netns_lab_core::Stage::BridgeForward));
    assert!(stages.contains(&netns_lab_core::Stage::Input));
    assert_eq!(stages.last(), Some(&netns_lab_core::Stage::Delivered));

    let namespaces: Vec<_> = result.hops().iter().map(|h| h.namespace.as_str()).collect();
    assert!(namespaces.contains(&"client"));
    assert!(namespaces.contains(&"router"));
    assert!(namespaces.contains(&"server"));
    assert!(!namespaces.contains(&"monitor"));
}

#[test]
fn forward_drop_rule_blocks_transit() {
    let mut topo = demo_topology();
    let router = topo
        .namespaces
        .iter_mut()
        .find(|n| n.name == "router")
        .unwrap();
    router.iptables = Iptables {
        forward_policy: Target::Drop,
        ..Iptables::permissive()
    };

    let result = simulate(
        &topo,
        "client",
        packet("10.0.0.2", "10.0.1.2", Protocol::Tcp).with_ports(51_234, 443),
    );
    assert!(!result.is_delivered());
    assert!(matches!(
        result,
        netns_lab_core::TraceResult::Blocked { .. }
    ));
    let last = result.hops().last().unwrap();
    assert_eq!(last.namespace, "router");
    assert_eq!(last.stage, netns_lab_core::Stage::Forward);
}

#[test]
fn specific_drop_rule_overrides_accept_policy() {
    let mut topo = demo_topology();
    let server = topo
        .namespaces
        .iter_mut()
        .find(|n| n.name == "server")
        .unwrap();
    server.iptables.rules.push(
        Rule::new(Chain::Input, Target::Drop)
            .from_src(Cidr::parse("10.0.0.0/24").unwrap())
            .with_comment("deny client subnet"),
    );

    let result = simulate(
        &topo,
        "client",
        packet("10.0.0.2", "10.0.1.2", Protocol::Icmp),
    );
    assert!(
        matches!(&result, netns_lab_core::TraceResult::Blocked { by, .. } if by.as_str() == "server/INPUT")
    );
}

#[test]
fn missing_route_is_reported_without_panicking() {
    let mut topo = demo_topology();
    let client = topo
        .namespaces
        .iter_mut()
        .find(|n| n.name == "client")
        .unwrap();
    client.routes.clear();

    let result = simulate(
        &topo,
        "client",
        packet("10.0.0.2", "10.0.1.2", Protocol::Icmp),
    );
    assert!(matches!(result, netns_lab_core::TraceResult::Error { .. }));
    assert!(result.hops().last().unwrap().detail.contains("no route"));
}

#[test]
fn low_ttl_expires_before_delivery() {
    let topo = demo_topology();
    let mut pkt = packet("10.0.0.2", "10.0.1.2", Protocol::Icmp);
    pkt.ttl = 2;
    let result = simulate(&topo, "client", pkt);
    assert!(
        matches!(result, netns_lab_core::TraceResult::Error { message, .. } if message.contains("TTL"))
    );
}

#[test]
fn empty_topology_returns_typed_error() {
    let topo = Topology::new();
    let result = simulate(
        &topo,
        "ghost",
        packet("10.0.0.2", "10.0.1.2", Protocol::Icmp),
    );
    assert!(matches!(result, netns_lab_core::TraceResult::Error { .. }));
}

#[test]
fn trace_json_round_trips() {
    let topo = demo_topology();
    let result = simulate(
        &topo,
        "client",
        packet("10.0.0.2", "10.0.1.2", Protocol::Icmp),
    );
    let json = serde_json::to_string(&result).unwrap();
    let decoded: netns_lab_core::TraceResult = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, result);
}
