//! A deliberately small iptables `filter`-table model.
//!
//! Rules match source/destination CIDRs and protocol, then apply a target.
//! Chain policies are applied when no rule matches.

use crate::cidr::Cidr;
use crate::packet::Protocol;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Chain {
    Input,
    Forward,
    Output,
}

impl std::fmt::Display for Chain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Chain::Input => write!(f, "INPUT"),
            Chain::Forward => write!(f, "FORWARD"),
            Chain::Output => write!(f, "OUTPUT"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Target {
    Accept,
    Drop,
    Reject,
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Target::Accept => write!(f, "ACCEPT"),
            Target::Drop => write!(f, "DROP"),
            Target::Reject => write!(f, "REJECT"),
        }
    }
}

/// A single filter rule. `None` for a match field means "any".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub chain: Chain,
    pub src: Option<Cidr>,
    pub dst: Option<Cidr>,
    pub protocol: Option<Protocol>,
    pub target: Target,
    pub comment: Option<String>,
}

impl Rule {
    pub fn new(chain: Chain, target: Target) -> Self {
        Self {
            chain,
            src: None,
            dst: None,
            protocol: None,
            target,
            comment: None,
        }
    }

    pub fn from_src(mut self, cidr: Cidr) -> Self {
        self.src = Some(cidr);
        self
    }

    pub fn from_dst(mut self, cidr: Cidr) -> Self {
        self.dst = Some(cidr);
        self
    }

    pub fn for_protocol(mut self, protocol: Protocol) -> Self {
        self.protocol = Some(protocol);
        self
    }

    pub fn with_comment(mut self, comment: impl Into<String>) -> Self {
        self.comment = Some(comment.into());
        self
    }

    pub fn matches(&self, src: Ipv4Addr, dst: Ipv4Addr, protocol: Protocol) -> bool {
        self.src.is_none_or(|c| c.contains(src))
            && self.dst.is_none_or(|c| c.contains(dst))
            && self.protocol.is_none_or(|p| p == protocol)
    }
}

/// The three built-in filter chains plus the ordered user rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Iptables {
    pub input_policy: Target,
    pub forward_policy: Target,
    pub output_policy: Target,
    pub rules: Vec<Rule>,
}

impl Default for Iptables {
    fn default() -> Self {
        Self::permissive()
    }
}

impl Iptables {
    /// All chains default to ACCEPT — equivalent to an empty filter table.
    pub fn permissive() -> Self {
        Self {
            input_policy: Target::Accept,
            forward_policy: Target::Accept,
            output_policy: Target::Accept,
            rules: Vec::new(),
        }
    }

    pub fn policy(&self, chain: Chain) -> Target {
        match chain {
            Chain::Input => self.input_policy,
            Chain::Forward => self.forward_policy,
            Chain::Output => self.output_policy,
        }
    }

    /// Evaluate a chain. Returns the target and a short explanation string
    /// suitable for the trace log.
    pub fn evaluate(
        &self,
        chain: Chain,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        protocol: Protocol,
    ) -> (Target, String) {
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.chain == chain && rule.matches(src, dst, protocol) {
                let note = match &rule.comment {
                    Some(c) => format!("rule #{} ({})", index + 1, c),
                    None => format!("rule #{}", index + 1),
                };
                return (rule.target, note);
            }
        }
        (self.policy(chain), "chain policy".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_matching_rule_wins() {
        let mut fw = Iptables::permissive();
        fw.rules.push(
            Rule::new(Chain::Forward, Target::Drop)
                .from_dst(Cidr::parse("10.0.1.0/24").unwrap())
                .with_comment("block dmz"),
        );
        fw.rules.push(
            Rule::new(Chain::Forward, Target::Accept).from_dst(Cidr::parse("10.0.1.2/32").unwrap()),
        );
        let (t, note) = fw.evaluate(
            Chain::Forward,
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(10, 0, 1, 2),
            Protocol::Tcp,
        );
        assert_eq!(t, Target::Drop);
        assert!(note.contains("block dmz"));
    }

    #[test]
    fn falls_back_to_policy() {
        let fw = Iptables::permissive();
        let (t, note) = fw.evaluate(
            Chain::Input,
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(2, 2, 2, 2),
            Protocol::Icmp,
        );
        assert_eq!(t, Target::Accept);
        assert_eq!(note, "chain policy");
    }
}
