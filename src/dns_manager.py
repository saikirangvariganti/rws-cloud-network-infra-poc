"""
dns_manager.py
--------------
AWS Route 53 DNS management module for RWS Group cloud network migration POC.
Covers private/public hosted zones, split-horizon DNS, resolver endpoints,
resolver rules, and load balancing routing policies.
"""

from typing import Dict, List, Optional, Tuple


VALID_RECORD_TYPES = {"A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT", "CAA"}
VALID_ROUTING_POLICIES = {"simple", "weighted", "latency", "failover", "geolocation", "multivalue"}


class HostedZone:
    """Route 53 Hosted Zone — private or public DNS namespace."""

    def __init__(self, name: str, private: bool = False, vpc_ids: Optional[List[str]] = None):
        if private and not vpc_ids:
            raise ValueError("Private hosted zones must be associated with at least one VPC")
        if not name.endswith("."):
            name = name + "."
        self.name = name
        self.private = private
        self.vpc_ids = vpc_ids or []
        self.records: List[Dict] = []
        self.zone_id = f"Z{abs(hash(name)) % 10**12:012d}"

    def add_record(
        self,
        name: str,
        record_type: str,
        values: List[str],
        ttl: int = 300,
        routing_policy: str = "simple",
        set_identifier: Optional[str] = None,
        weight: Optional[int] = None,
        region: Optional[str] = None,
    ) -> Dict:
        if record_type not in VALID_RECORD_TYPES:
            raise ValueError(f"Invalid record type: {record_type}")
        if routing_policy not in VALID_ROUTING_POLICIES:
            raise ValueError(f"Invalid routing policy: {routing_policy}")
        if ttl < 0:
            raise ValueError("TTL must be >= 0")
        record = {
            "name": name,
            "type": record_type,
            "values": values,
            "ttl": ttl,
            "routing_policy": routing_policy,
            "set_identifier": set_identifier,
            "weight": weight,
            "region": region,
        }
        self.records.append(record)
        return record

    def get_records_by_type(self, record_type: str) -> List[Dict]:
        return [r for r in self.records if r["type"] == record_type]

    def record_count(self) -> int:
        return len(self.records)

    def associate_vpc(self, vpc_id: str) -> None:
        if not self.private:
            raise ValueError("Cannot associate VPC with public hosted zone")
        if vpc_id not in self.vpc_ids:
            self.vpc_ids.append(vpc_id)


class SplitHorizonDNS:
    """Split-horizon DNS: different answers for internal vs external clients."""

    def __init__(self, domain: str):
        self.domain = domain
        self.public_zone: Optional[HostedZone] = None
        self.private_zone: Optional[HostedZone] = None

    def configure_public_zone(self, vpc_ids: Optional[List[str]] = None) -> HostedZone:
        self.public_zone = HostedZone(self.domain, private=False)
        return self.public_zone

    def configure_private_zone(self, vpc_ids: List[str]) -> HostedZone:
        self.private_zone = HostedZone(self.domain, private=True, vpc_ids=vpc_ids)
        return self.private_zone

    def is_configured(self) -> bool:
        return self.public_zone is not None and self.private_zone is not None

    def validate_no_overlap(self) -> Tuple[bool, str]:
        """Ensure both zones exist but serve different answers for the same name."""
        if not self.is_configured():
            return False, "Split-horizon not fully configured"
        public_names = {r["name"] for r in self.public_zone.records}
        private_names = {r["name"] for r in self.private_zone.records}
        shared = public_names & private_names
        if shared:
            return True, f"Split-horizon active for: {shared}"
        return False, "No shared record names found"


class ResolverEndpoint:
    """Route 53 Resolver endpoint — inbound or outbound DNS forwarding."""

    def __init__(self, name: str, direction: str, vpc_id: str, security_group_ids: List[str]):
        if direction not in ("INBOUND", "OUTBOUND"):
            raise ValueError("direction must be INBOUND or OUTBOUND")
        if not security_group_ids:
            raise ValueError("At least one security group is required")
        self.name = name
        self.direction = direction
        self.vpc_id = vpc_id
        self.security_group_ids = security_group_ids
        self.ip_addresses: List[Dict] = []
        self.endpoint_id = f"rslvr-{direction[:2].lower()}-{abs(hash(name)) % 10**8:08d}"

    def add_ip_address(self, subnet_id: str, ip: str) -> Dict:
        entry = {"subnet_id": subnet_id, "ip": ip}
        self.ip_addresses.append(entry)
        return entry

    def is_ready(self) -> bool:
        """Endpoint needs at least 2 IPs in different subnets for HA."""
        subnets = {ip["subnet_id"] for ip in self.ip_addresses}
        return len(subnets) >= 2

    def ip_count(self) -> int:
        return len(self.ip_addresses)


class ResolverRule:
    """Route 53 Resolver forwarding rule."""

    VALID_RULE_TYPES = {"FORWARD", "SYSTEM", "RECURSIVE"}

    def __init__(self, name: str, domain_name: str, rule_type: str, resolver_endpoint_id: Optional[str] = None):
        if rule_type not in self.VALID_RULE_TYPES:
            raise ValueError(f"rule_type must be one of {self.VALID_RULE_TYPES}")
        if rule_type == "FORWARD" and not resolver_endpoint_id:
            raise ValueError("FORWARD rules require a resolver_endpoint_id")
        self.name = name
        self.domain_name = domain_name
        self.rule_type = rule_type
        self.resolver_endpoint_id = resolver_endpoint_id
        self.target_ips: List[Dict] = []
        self.rule_id = f"rslvr-rr-{abs(hash(name)) % 10**8:08d}"

    def add_target_ip(self, ip: str, port: int = 53) -> Dict:
        _validate_port(port)
        entry = {"ip": ip, "port": port}
        self.target_ips.append(entry)
        return entry

    def associate_vpc(self, vpc_id: str) -> Dict:
        return {"rule_id": self.rule_id, "vpc_id": vpc_id, "status": "COMPLETE"}


def _validate_port(port: int) -> None:
    if not (0 <= port <= 65535):
        raise ValueError(f"Port {port} out of range")


class LoadBalancerDNS:
    """Route 53 DNS-based load balancing routing policies."""

    def __init__(self, hosted_zone: HostedZone):
        self.zone = hosted_zone
        self.weighted_records: List[Dict] = []
        self.failover_pairs: Dict[str, Dict] = {}

    def add_weighted_record(self, name: str, ip: str, weight: int, set_id: str) -> Dict:
        if not (0 <= weight <= 255):
            raise ValueError("Weight must be 0–255")
        record = self.zone.add_record(
            name=name,
            record_type="A",
            values=[ip],
            ttl=60,
            routing_policy="weighted",
            set_identifier=set_id,
            weight=weight,
        )
        self.weighted_records.append(record)
        return record

    def configure_failover(self, name: str, primary_ip: str, secondary_ip: str) -> Dict:
        primary = self.zone.add_record(
            name=name,
            record_type="A",
            values=[primary_ip],
            ttl=60,
            routing_policy="failover",
            set_identifier="PRIMARY",
        )
        secondary = self.zone.add_record(
            name=name,
            record_type="A",
            values=[secondary_ip],
            ttl=60,
            routing_policy="failover",
            set_identifier="SECONDARY",
        )
        self.failover_pairs[name] = {"primary": primary, "secondary": secondary}
        return self.failover_pairs[name]

    def total_weight(self, name: str) -> int:
        return sum(
            r["weight"] for r in self.weighted_records
            if r["name"] == name and r["weight"] is not None
        )
