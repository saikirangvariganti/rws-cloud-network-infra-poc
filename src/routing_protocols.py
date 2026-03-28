"""
routing_protocols.py
--------------------
BGP/OSPF routing protocol simulation and Terraform IaC validation module
for RWS Group cloud network migration POC.
Covers BGP prefix filtering, AS path manipulation, MED/LOCAL_PREF attributes,
OSPF area design, LSA types, and Terraform module/variable conventions.
"""

from typing import Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# BGP
# ---------------------------------------------------------------------------

class BGPPrefix:
    """Represents a BGP prefix advertisement."""

    def __init__(self, prefix: str, origin_asn: int, next_hop: str):
        import ipaddress
        ipaddress.ip_network(prefix, strict=False)
        self.prefix = prefix
        self.origin_asn = origin_asn
        self.next_hop = next_hop
        self.as_path: List[int] = [origin_asn]
        self.med: int = 0
        self.local_pref: int = 100
        self.communities: List[str] = []

    def prepend_as(self, asn: int, times: int = 1) -> None:
        self.as_path = [asn] * times + self.as_path

    def set_med(self, med: int) -> None:
        if med < 0:
            raise ValueError("MED must be >= 0")
        self.med = med

    def set_local_pref(self, local_pref: int) -> None:
        if local_pref < 0:
            raise ValueError("LOCAL_PREF must be >= 0")
        self.local_pref = local_pref

    def add_community(self, community: str) -> None:
        self.communities.append(community)

    def as_path_length(self) -> int:
        return len(self.as_path)

    def is_originated_by(self, asn: int) -> bool:
        return self.origin_asn == asn


class BGPPrefixFilter:
    """BGP inbound/outbound prefix filter (permit/deny list)."""

    def __init__(self, name: str):
        self.name = name
        self.rules: List[Dict] = []

    def add_rule(self, sequence: int, action: str, prefix: str, le: Optional[int] = None, ge: Optional[int] = None) -> Dict:
        import ipaddress
        if action not in ("permit", "deny"):
            raise ValueError("action must be 'permit' or 'deny'")
        ipaddress.ip_network(prefix, strict=False)
        rule = {"seq": sequence, "action": action, "prefix": prefix, "le": le, "ge": ge}
        self.rules.append(rule)
        self.rules.sort(key=lambda r: r["seq"])
        return rule

    def evaluate(self, prefix: str) -> str:
        import ipaddress
        pkt = ipaddress.ip_network(prefix, strict=False)
        for rule in self.rules:
            filter_net = ipaddress.ip_network(rule["prefix"], strict=False)
            if pkt.subnet_of(filter_net):
                return rule["action"]
        return "deny"  # implicit deny

    def rule_count(self) -> int:
        return len(self.rules)


class BGPSession:
    """Simulates a BGP peering session."""

    VALID_STATES = {"idle", "connect", "active", "opensent", "openconfirm", "established"}

    def __init__(self, local_asn: int, peer_asn: int, peer_ip: str, local_ip: str):
        self.local_asn = local_asn
        self.peer_asn = peer_asn
        self.peer_ip = peer_ip
        self.local_ip = local_ip
        self.state = "idle"
        self.advertised_prefixes: List[BGPPrefix] = []
        self.received_prefixes: List[BGPPrefix] = []
        self.inbound_filter: Optional[BGPPrefixFilter] = None
        self.outbound_filter: Optional[BGPPrefixFilter] = None

    def set_state(self, state: str) -> None:
        if state not in self.VALID_STATES:
            raise ValueError(f"Invalid BGP state: {state}")
        self.state = state

    def is_ibgp(self) -> bool:
        return self.local_asn == self.peer_asn

    def is_ebgp(self) -> bool:
        return self.local_asn != self.peer_asn

    def advertise(self, prefix: BGPPrefix) -> bool:
        if self.outbound_filter:
            if self.outbound_filter.evaluate(prefix.prefix) == "deny":
                return False
        self.advertised_prefixes.append(prefix)
        return True

    def receive(self, prefix: BGPPrefix) -> bool:
        if self.inbound_filter:
            if self.inbound_filter.evaluate(prefix.prefix) == "deny":
                return False
        self.received_prefixes.append(prefix)
        return True

    def best_path(self, prefix_str: str) -> Optional[BGPPrefix]:
        candidates = [p for p in self.received_prefixes if p.prefix == prefix_str]
        if not candidates:
            return None
        # Best path: highest LOCAL_PREF → lowest AS path length → lowest MED
        return sorted(
            candidates,
            key=lambda p: (-p.local_pref, p.as_path_length(), p.med)
        )[0]


# ---------------------------------------------------------------------------
# OSPF
# ---------------------------------------------------------------------------

class OSPFArea:
    """OSPF area configuration."""

    VALID_AREA_TYPES = {"standard", "stub", "nssa", "totally-stubby", "totally-nssa"}

    def __init__(self, area_id: str, area_type: str = "standard"):
        if area_type not in self.VALID_AREA_TYPES:
            raise ValueError(f"Invalid OSPF area type: {area_type}")
        self.area_id = area_id
        self.area_type = area_type
        self.networks: List[str] = []
        self.routers: List[str] = []

    def add_network(self, network: str, wildcard: str) -> Dict:
        entry = {"network": network, "wildcard": wildcard}
        self.networks.append(network)
        return entry

    def add_router(self, router_id: str) -> None:
        if router_id not in self.routers:
            self.routers.append(router_id)

    def is_backbone(self) -> bool:
        return self.area_id in ("0", "0.0.0.0")

    def accepts_external_lsa(self) -> bool:
        return self.area_type in ("standard", "nssa", "totally-nssa")


class OSPFDesign:
    """OSPF multi-area design validator."""

    def __init__(self, process_id: int, router_id: str):
        if not (1 <= process_id <= 65535):
            raise ValueError("OSPF process ID must be 1–65535")
        self.process_id = process_id
        self.router_id = router_id
        self.areas: Dict[str, OSPFArea] = {}

    def add_area(self, area: OSPFArea) -> OSPFArea:
        self.areas[area.area_id] = area
        return area

    def has_backbone(self) -> bool:
        return "0" in self.areas or "0.0.0.0" in self.areas

    def area_count(self) -> int:
        return len(self.areas)

    def validate_multi_area(self) -> Tuple[bool, str]:
        if not self.has_backbone():
            return False, "Multi-area OSPF requires area 0 (backbone)"
        if self.area_count() < 2:
            return False, "Multi-area OSPF requires at least 2 areas"
        return True, "Valid multi-area OSPF design"


# ---------------------------------------------------------------------------
# Terraform IaC Validator
# ---------------------------------------------------------------------------

class TerraformModule:
    """Represents a Terraform module with variables, outputs, and resource types."""

    def __init__(self, name: str, source_path: str):
        self.name = name
        self.source_path = source_path
        self.variables: Dict[str, Dict] = {}
        self.outputs: Dict[str, Dict] = {}
        self.resources: List[Dict] = []
        self.required_providers: Dict[str, str] = {}

    def add_variable(self, name: str, var_type: str, description: str, default=None, required: bool = True) -> Dict:
        var = {
            "name": name,
            "type": var_type,
            "description": description,
            "default": default,
            "required": required,
        }
        self.variables[name] = var
        return var

    def add_output(self, name: str, value_expr: str, description: str) -> Dict:
        out = {"name": name, "value": value_expr, "description": description}
        self.outputs[name] = out
        return out

    def add_resource(self, resource_type: str, resource_name: str, config: Dict) -> Dict:
        res = {"type": resource_type, "name": resource_name, "config": config}
        self.resources.append(res)
        return res

    def set_provider(self, provider: str, version_constraint: str) -> None:
        self.required_providers[provider] = version_constraint

    def missing_descriptions(self) -> List[str]:
        return [v["name"] for v in self.variables.values() if not v.get("description")]

    def resource_types(self) -> Set[str]:
        return {r["type"] for r in self.resources}

    def has_resource(self, resource_type: str) -> bool:
        return resource_type in self.resource_types()


class TerraformNamingConvention:
    """Validates Terraform resource naming follows enterprise conventions."""

    def __init__(self, prefix: str, env: str, region_code: str):
        self.prefix = prefix
        self.env = env
        self.region_code = region_code

    def expected_name(self, resource_short: str) -> str:
        return f"{self.prefix}-{self.env}-{self.region_code}-{resource_short}"

    def validate(self, name: str) -> bool:
        return name.startswith(f"{self.prefix}-{self.env}-{self.region_code}-")

    def validate_tags(self, tags: Dict) -> Tuple[bool, List[str]]:
        required_tags = {"Environment", "Project", "ManagedBy", "CostCenter"}
        missing = required_tags - set(tags.keys())
        return len(missing) == 0, list(missing)


class TerraformStateConfig:
    """Terraform remote state backend configuration."""

    VALID_BACKENDS = {"s3", "azurerm", "gcs", "remote"}

    def __init__(self, backend: str, bucket: str, key: str, region: str, encrypt: bool = True):
        if backend not in self.VALID_BACKENDS:
            raise ValueError(f"Backend must be one of {self.VALID_BACKENDS}")
        self.backend = backend
        self.bucket = bucket
        self.key = key
        self.region = region
        self.encrypt = encrypt
        self.dynamodb_table: Optional[str] = None

    def enable_locking(self, table_name: str) -> None:
        self.dynamodb_table = table_name

    def is_locking_enabled(self) -> bool:
        return self.dynamodb_table is not None

    def to_hcl_snippet(self) -> str:
        lines = [
            f'  backend "{self.backend}" {{',
            f'    bucket  = "{self.bucket}"',
            f'    key     = "{self.key}"',
            f'    region  = "{self.region}"',
            f'    encrypt = {str(self.encrypt).lower()}',
        ]
        if self.dynamodb_table:
            lines.append(f'    dynamodb_table = "{self.dynamodb_table}"')
        lines.append("  }")
        return "\n".join(lines)
