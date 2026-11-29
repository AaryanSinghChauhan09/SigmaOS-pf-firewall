#![forbid(unsafe_code)]
//! SigmaOS PF Firewall — declarative stateful packet filter and default-deny network policy engine.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned by firewall policy validation and management.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum FirewallError {
    #[error("invalid rule id: {0}")]
    InvalidRuleId(String),
    #[error("duplicate rule id: {0}")]
    DuplicateRuleId(String),
    #[error("rule not found: {0}")]
    RuleNotFound(String),
    #[error("invalid port 0 for protocol {0:?}")]
    InvalidPort(Protocol),
}

/// Network transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
}

/// Traffic direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Direction {
    Inbound,
    Outbound,
}

/// Policy verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Allow,
    Drop,
}

/// A declarative firewall rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: String,
    pub priority: u16,
    pub direction: Direction,
    pub protocol: Protocol,
    pub port: Option<u16>,
    pub action: Action,
    pub stateful: bool,
}

impl FirewallRule {
    /// Construct and validate a firewall rule.
    pub fn new(
        id: impl Into<String>,
        priority: u16,
        direction: Direction,
        protocol: Protocol,
        port: Option<u16>,
        action: Action,
        stateful: bool,
    ) -> Result<Self, FirewallError> {
        let id = id.into();
        if id.trim().is_empty() {
            return Err(FirewallError::InvalidRuleId(id));
        }
        if matches!(port, Some(0)) && matches!(protocol, Protocol::Tcp | Protocol::Udp) {
            return Err(FirewallError::InvalidPort(protocol));
        }
        Ok(Self {
            id,
            priority,
            direction,
            protocol,
            port,
            action,
            stateful,
        })
    }
}

/// Packet metadata evaluated against a [`FirewallPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Packet {
    pub direction: Direction,
    pub protocol: Protocol,
    pub port: u16,
    pub flow_key: String,
}

/// Default-deny stateful packet filter.
#[derive(Debug, Clone)]
pub struct FirewallPolicy {
    default_inbound: Action,
    default_outbound: Action,
    rules: Vec<FirewallRule>,
    active_flows: HashSet<String>,
}

impl Default for FirewallPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl FirewallPolicy {
    /// Create a default-deny inbound, allow-outbound stateful policy.
    pub fn new() -> Self {
        Self {
            default_inbound: Action::Drop,
            default_outbound: Action::Allow,
            rules: Vec::new(),
            active_flows: HashSet::new(),
        }
    }

    /// Add a validated rule, keeping rules sorted by ascending priority (lowest number = highest precedence).
    pub fn add_rule(&mut self, rule: FirewallRule) -> Result<(), FirewallError> {
        if self.rules.iter().any(|r| r.id == rule.id) {
            return Err(FirewallError::DuplicateRuleId(rule.id));
        }
        self.rules.push(rule);
        self.rules.sort_by_key(|r| r.priority);
        Ok(())
    }

    /// Remove a rule by id.
    pub fn remove_rule(&mut self, id: &str) -> Result<FirewallRule, FirewallError> {
        let pos = self
            .rules
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| FirewallError::RuleNotFound(id.to_string()))?;
        Ok(self.rules.remove(pos))
    }

    /// Evaluate a packet against active stateful flows, explicit rules, and defaults.
    pub fn evaluate(&mut self, pkt: &Packet) -> Action {
        if pkt.direction == Direction::Inbound && self.active_flows.contains(&pkt.flow_key) {
            return Action::Allow;
        }
        for rule in &self.rules {
            if rule.direction == pkt.direction
                && rule.protocol == pkt.protocol
                && rule.port.is_none_or(|p| p == pkt.port)
            {
                if rule.action == Action::Allow && rule.stateful {
                    self.active_flows.insert(pkt.flow_key.clone());
                }
                return rule.action;
            }
        }
        let default = match pkt.direction {
            Direction::Inbound => self.default_inbound,
            Direction::Outbound => self.default_outbound,
        };
        if default == Action::Allow {
            self.active_flows.insert(pkt.flow_key.clone());
        }
        default
    }

    pub fn rules(&self) -> &[FirewallRule] {
        &self.rules
    }

    /// Return the number of tracked stateful flows.
    pub fn active_flow_count(&self) -> usize {
        self.active_flows.len()
    }

    /// Flush all tracked stateful flows.
    pub fn clear_flows(&mut self) {
        self.active_flows.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_deny_inbound_allow_outbound_aaa() {
        // Arrange
        let mut policy = FirewallPolicy::new();
        let inbound = Packet {
            direction: Direction::Inbound,
            protocol: Protocol::Tcp,
            port: 22,
            flow_key: "10.0.0.5:22".into(),
        };
        let outbound = Packet {
            direction: Direction::Outbound,
            protocol: Protocol::Tcp,
            port: 443,
            flow_key: "10.0.0.5:443".into(),
        };
        // Act
        let in_verdict = policy.evaluate(&inbound);
        let out_verdict = policy.evaluate(&outbound);
        // Assert
        assert_eq!(in_verdict, Action::Drop);
        assert_eq!(out_verdict, Action::Allow);
    }

    #[test]
    fn test_stateful_return_traffic_allowed_aaa() {
        // Arrange
        let mut policy = FirewallPolicy::new();
        let out_pkt = Packet {
            direction: Direction::Outbound,
            protocol: Protocol::Tcp,
            port: 443,
            flow_key: "flow-https-1".into(),
        };
        let return_pkt = Packet {
            direction: Direction::Inbound,
            protocol: Protocol::Tcp,
            port: 443,
            flow_key: "flow-https-1".into(),
        };
        // Act
        assert_eq!(policy.evaluate(&out_pkt), Action::Allow);
        let return_verdict = policy.evaluate(&return_pkt);
        // Assert
        assert_eq!(return_verdict, Action::Allow);
    }

    #[test]
    fn test_priority_ordering_and_explicit_allow_aaa() {
        // Arrange
        let mut policy = FirewallPolicy::new();
        let drop_all = FirewallRule::new(
            "drop-tcp",
            100,
            Direction::Inbound,
            Protocol::Tcp,
            None,
            Action::Drop,
            false,
        )
        .unwrap();
        let allow_ssh = FirewallRule::new(
            "allow-ssh",
            10,
            Direction::Inbound,
            Protocol::Tcp,
            Some(22),
            Action::Allow,
            true,
        )
        .unwrap();
        policy.add_rule(drop_all).unwrap();
        policy.add_rule(allow_ssh).unwrap();
        let ssh_pkt = Packet {
            direction: Direction::Inbound,
            protocol: Protocol::Tcp,
            port: 22,
            flow_key: "ssh-1".into(),
        };
        // Act
        let verdict = policy.evaluate(&ssh_pkt);
        // Assert
        assert_eq!(verdict, Action::Allow);
        assert_eq!(policy.rules()[0].id, "allow-ssh");
    }

    #[test]
    fn test_invalid_rule_and_duplicate_rejected_aaa() {
        // Arrange
        let mut policy = FirewallPolicy::new();
        let bad_port = FirewallRule::new(
            "bad",
            1,
            Direction::Inbound,
            Protocol::Tcp,
            Some(0),
            Action::Allow,
            true,
        );
        let ok = FirewallRule::new(
            "r1",
            1,
            Direction::Inbound,
            Protocol::Udp,
            Some(53),
            Action::Allow,
            true,
        )
        .unwrap();
        policy.add_rule(ok.clone()).unwrap();
        // Act
        let dup = policy.add_rule(ok);
        // Assert
        assert!(matches!(
            bad_port,
            Err(FirewallError::InvalidPort(Protocol::Tcp))
        ));
        assert!(matches!(dup, Err(FirewallError::DuplicateRuleId(_))));
    }

    #[test]
    fn test_remove_rule_and_missing_rule_error_aaa() {
        // Arrange
        let mut policy = FirewallPolicy::new();
        let rule = FirewallRule::new(
            "allow-dns",
            10,
            Direction::Inbound,
            Protocol::Udp,
            Some(53),
            Action::Allow,
            false,
        )
        .unwrap();
        policy.add_rule(rule).unwrap();
        // Act
        let removed = policy.remove_rule("allow-dns").unwrap();
        let missing = policy.remove_rule("allow-dns");
        // Assert
        assert_eq!(removed.id, "allow-dns");
        assert!(policy.rules().is_empty());
        assert_eq!(
            missing,
            Err(FirewallError::RuleNotFound("allow-dns".into()))
        );
    }

    #[test]
    fn test_clear_flows_revokes_stateful_return_aaa() {
        // Arrange
        let mut policy = FirewallPolicy::new();
        let out_pkt = Packet {
            direction: Direction::Outbound,
            protocol: Protocol::Tcp,
            port: 443,
            flow_key: "flow-1".into(),
        };
        let in_pkt = Packet {
            direction: Direction::Inbound,
            protocol: Protocol::Tcp,
            port: 443,
            flow_key: "flow-1".into(),
        };
        policy.evaluate(&out_pkt);
        assert_eq!(policy.active_flow_count(), 1);
        // Act
        policy.clear_flows();
        // Assert
        assert_eq!(policy.active_flow_count(), 0);
        assert_eq!(policy.evaluate(&in_pkt), Action::Drop);
    }
}
