"""
network_security.py
-------------------
AWS network security controls module for RWS Group cloud network migration POC.
Covers Security Groups, NACLs, AWS Network Firewall rule groups, WAF rules,
and GuardDuty network finding simulation.
"""

from typing import Dict, List, Optional, Tuple


PROTOCOL_MAP = {
    "tcp": 6,
    "udp": 17,
    "icmp": 1,
    "all": -1,
}


def _validate_port(port: int) -> None:
    if not (0 <= port <= 65535):
        raise ValueError(f"Port {port} out of range 0–65535")


def _validate_cidr(cidr: str) -> None:
    import ipaddress
    ipaddress.ip_network(cidr, strict=False)


class SecurityGroup:
    """AWS Security Group — stateful inbound/outbound rules."""

    def __init__(self, name: str, vpc_id: str, description: str):
        self.name = name
        self.vpc_id = vpc_id
        self.description = description
        self.inbound_rules: List[Dict] = []
        self.outbound_rules: List[Dict] = []
        self.sg_id = f"sg-{abs(hash(name)) % 100000:05d}"

    def allow_inbound(self, protocol: str, from_port: int, to_port: int, source: str) -> Dict:
        _validate_port(from_port)
        _validate_port(to_port)
        rule = {
            "direction": "inbound",
            "protocol": protocol,
            "from_port": from_port,
            "to_port": to_port,
            "source": source,
        }
        self.inbound_rules.append(rule)
        return rule

    def allow_outbound(self, protocol: str, from_port: int, to_port: int, destination: str) -> Dict:
        _validate_port(from_port)
        _validate_port(to_port)
        rule = {
            "direction": "outbound",
            "protocol": protocol,
            "from_port": from_port,
            "to_port": to_port,
            "destination": destination,
        }
        self.outbound_rules.append(rule)
        return rule

    def rule_count(self) -> int:
        return len(self.inbound_rules) + len(self.outbound_rules)

    def has_unrestricted_ssh(self) -> bool:
        for rule in self.inbound_rules:
            if rule["from_port"] <= 22 <= rule["to_port"] and rule["source"] in ("0.0.0.0/0", "::/0"):
                return True
        return False

    def has_unrestricted_rdp(self) -> bool:
        for rule in self.inbound_rules:
            if rule["from_port"] <= 3389 <= rule["to_port"] and rule["source"] in ("0.0.0.0/0", "::/0"):
                return True
        return False


class NACL:
    """AWS Network ACL — stateless subnet-level traffic control."""

    def __init__(self, name: str, vpc_id: str):
        self.name = name
        self.vpc_id = vpc_id
        self.inbound_rules: List[Dict] = []
        self.outbound_rules: List[Dict] = []
        self.associated_subnets: List[str] = []

    def add_rule(
        self,
        direction: str,
        rule_number: int,
        protocol: str,
        action: str,
        cidr: str,
        from_port: int = 0,
        to_port: int = 65535,
    ) -> Dict:
        if direction not in ("inbound", "outbound"):
            raise ValueError("direction must be 'inbound' or 'outbound'")
        if action not in ("allow", "deny"):
            raise ValueError("action must be 'allow' or 'deny'")
        if not (1 <= rule_number <= 32766):
            raise ValueError("Rule number must be 1–32766")
        rule = {
            "rule_number": rule_number,
            "protocol": protocol,
            "action": action,
            "cidr": cidr,
            "from_port": from_port,
            "to_port": to_port,
        }
        if direction == "inbound":
            self.inbound_rules.append(rule)
            self.inbound_rules.sort(key=lambda r: r["rule_number"])
        else:
            self.outbound_rules.append(rule)
            self.outbound_rules.sort(key=lambda r: r["rule_number"])
        return rule

    def associate_subnet(self, subnet_id: str) -> None:
        if subnet_id not in self.associated_subnets:
            self.associated_subnets.append(subnet_id)

    def evaluate_inbound(self, cidr: str, port: int) -> str:
        """Return 'allow' or 'deny' for an inbound packet (first match wins)."""
        import ipaddress
        pkt_net = ipaddress.ip_network(cidr, strict=False)
        for rule in self.inbound_rules:
            rule_net = ipaddress.ip_network(rule["cidr"], strict=False)
            port_match = rule["from_port"] <= port <= rule["to_port"]
            if pkt_net.subnet_of(rule_net) and port_match:
                return rule["action"]
        return "deny"


class NetworkFirewallRuleGroup:
    """AWS Network Firewall stateless/stateful rule group."""

    def __init__(self, name: str, capacity: int, rule_type: str = "stateless"):
        if rule_type not in ("stateless", "stateful"):
            raise ValueError("rule_type must be 'stateless' or 'stateful'")
        if capacity < 1:
            raise ValueError("Capacity must be >= 1")
        self.name = name
        self.capacity = capacity
        self.rule_type = rule_type
        self.rules: List[Dict] = []

    def add_stateless_rule(self, priority: int, action: str, source_cidr: str, dest_cidr: str, protocol: str) -> Dict:
        if self.rule_type != "stateless":
            raise ValueError("Cannot add stateless rule to stateful group")
        if action not in ("pass", "drop", "forward_to_sfe"):
            raise ValueError(f"Invalid action: {action}")
        rule = {
            "priority": priority,
            "action": action,
            "source_cidr": source_cidr,
            "dest_cidr": dest_cidr,
            "protocol": protocol,
        }
        self.rules.append(rule)
        self.rules.sort(key=lambda r: r["priority"])
        return rule

    def add_stateful_suricata_rule(self, rule_string: str) -> Dict:
        if self.rule_type != "stateful":
            raise ValueError("Cannot add stateful rule to stateless group")
        entry = {"suricata_rule": rule_string}
        self.rules.append(entry)
        return entry

    def rule_count(self) -> int:
        return len(self.rules)

    def would_exceed_capacity(self, additional: int) -> bool:
        return (self.rule_count() + additional) > self.capacity


class WAFRuleSet:
    """AWS WAF Web ACL rule set simulation."""

    MANAGED_RULE_GROUPS = {
        "AWSManagedRulesCommonRuleSet",
        "AWSManagedRulesSQLiRuleSet",
        "AWSManagedRulesKnownBadInputsRuleSet",
        "AWSManagedRulesAmazonIpReputationList",
        "AWSManagedRulesLinuxRuleSet",
    }

    def __init__(self, name: str, scope: str = "REGIONAL"):
        if scope not in ("REGIONAL", "CLOUDFRONT"):
            raise ValueError("scope must be REGIONAL or CLOUDFRONT")
        self.name = name
        self.scope = scope
        self.rules: List[Dict] = []
        self.default_action = "allow"

    def add_managed_rule_group(self, rule_group_name: str, priority: int, override_action: str = "none") -> Dict:
        if rule_group_name not in self.MANAGED_RULE_GROUPS:
            raise ValueError(f"Unknown managed rule group: {rule_group_name}")
        rule = {
            "type": "managed",
            "name": rule_group_name,
            "priority": priority,
            "override_action": override_action,
        }
        self.rules.append(rule)
        return rule

    def add_rate_limit_rule(self, name: str, priority: int, limit: int, scope_down_cidr: Optional[str] = None) -> Dict:
        if limit < 100:
            raise ValueError("Rate limit must be >= 100 requests per 5 minutes")
        rule = {
            "type": "rate_limit",
            "name": name,
            "priority": priority,
            "limit": limit,
            "scope_down_cidr": scope_down_cidr,
        }
        self.rules.append(rule)
        return rule

    def add_ip_set_rule(self, name: str, priority: int, ip_set: List[str], action: str) -> Dict:
        if action not in ("allow", "block", "count"):
            raise ValueError(f"Invalid action: {action}")
        rule = {
            "type": "ip_set",
            "name": name,
            "priority": priority,
            "ip_set": ip_set,
            "action": action,
        }
        self.rules.append(rule)
        return rule

    def set_default_action(self, action: str) -> None:
        if action not in ("allow", "block"):
            raise ValueError("Default action must be 'allow' or 'block'")
        self.default_action = action

    def get_rules_by_type(self, rule_type: str) -> List[Dict]:
        return [r for r in self.rules if r.get("type") == rule_type]


class GuardDutyFindingSimulator:
    """Simulates GuardDuty network threat findings for testing remediation logic."""

    NETWORK_FINDING_TYPES = {
        "UnauthorizedAccess:EC2/MaliciousIPCaller.Custom",
        "Recon:EC2/PortProbeUnprotectedPort",
        "Trojan:EC2/DNSDataExfiltration",
        "Impact:EC2/PortSweep",
        "Backdoor:EC2/C&CActivity.B!DNS",
        "UnauthorizedAccess:EC2/SSHBruteForce",
    }

    def __init__(self):
        self.findings: List[Dict] = []

    def generate_finding(self, finding_type: str, severity: float, resource_id: str) -> Dict:
        if finding_type not in self.NETWORK_FINDING_TYPES:
            raise ValueError(f"Unknown finding type: {finding_type}")
        if not (0.1 <= severity <= 10.0):
            raise ValueError("Severity must be 0.1–10.0")
        finding = {
            "finding_type": finding_type,
            "severity": severity,
            "resource_id": resource_id,
            "status": "active",
        }
        self.findings.append(finding)
        return finding

    def get_high_severity(self, threshold: float = 7.0) -> List[Dict]:
        return [f for f in self.findings if f["severity"] >= threshold]

    def archive_finding(self, resource_id: str) -> int:
        count = 0
        for f in self.findings:
            if f["resource_id"] == resource_id:
                f["status"] = "archived"
                count += 1
        return count

    def active_count(self) -> int:
        return sum(1 for f in self.findings if f["status"] == "active")
