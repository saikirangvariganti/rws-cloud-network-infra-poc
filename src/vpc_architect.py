"""
vpc_architect.py
----------------
AWS VPC architecture module for RWS Group cloud network migration POC.
Covers VPC design, subnet allocation, route tables, gateways, VPC peering,
Transit Gateway, and IPAM planning for enterprise network environments.
"""

import ipaddress
from typing import Dict, List, Optional, Tuple


class CIDRAllocator:
    """Enterprise IPAM — CIDR block allocation and validation."""

    def __init__(self, supernet: str):
        self.supernet = ipaddress.ip_network(supernet, strict=False)
        self._allocated: List[ipaddress.IPv4Network] = []

    def allocate(self, prefix_len: int) -> ipaddress.IPv4Network:
        """Allocate next available subnet of given prefix length."""
        for candidate in self.supernet.subnets(new_prefix=prefix_len):
            if not any(candidate.overlaps(a) for a in self._allocated):
                self._allocated.append(candidate)
                return candidate
        raise ValueError(f"No /{prefix_len} block available in {self.supernet}")

    def is_available(self, cidr: str) -> bool:
        net = ipaddress.ip_network(cidr, strict=False)
        if not net.subnet_of(self.supernet):
            return False
        return not any(net.overlaps(a) for a in self._allocated)

    def utilisation_pct(self) -> float:
        used = sum(n.num_addresses for n in self._allocated)
        total = self.supernet.num_addresses
        return round(used / total * 100, 2)

    def list_allocated(self) -> List[str]:
        return [str(n) for n in self._allocated]


class VPCDesign:
    """AWS VPC architecture designer."""

    VALID_TENANCIES = {"default", "dedicated"}
    MIN_PREFIX = 16
    MAX_PREFIX = 28

    def __init__(self, name: str, cidr: str, region: str, tenancy: str = "default"):
        if tenancy not in self.VALID_TENANCIES:
            raise ValueError(f"Invalid tenancy: {tenancy}")
        prefix = int(cidr.split("/")[1])
        if not (self.MIN_PREFIX <= prefix <= self.MAX_PREFIX):
            raise ValueError(f"VPC CIDR prefix must be /{self.MIN_PREFIX}–/{self.MAX_PREFIX}")
        self.name = name
        self.cidr = cidr
        self.region = region
        self.tenancy = tenancy
        self.subnets: List[Dict] = []
        self.route_tables: List[Dict] = []
        self._subnet_ids: set = set()

    def add_subnet(self, name: str, cidr: str, az: str, subnet_type: str = "private") -> Dict:
        vpc_net = ipaddress.ip_network(self.cidr, strict=False)
        sub_net = ipaddress.ip_network(cidr, strict=False)
        if not sub_net.subnet_of(vpc_net):
            raise ValueError(f"Subnet {cidr} not within VPC {self.cidr}")
        for existing in self.subnets:
            if ipaddress.ip_network(existing["cidr"]).overlaps(sub_net):
                raise ValueError(f"Subnet {cidr} overlaps with {existing['cidr']}")
        subnet_id = f"subnet-{len(self.subnets):04d}"
        self._subnet_ids.add(subnet_id)
        entry = {"id": subnet_id, "name": name, "cidr": cidr, "az": az, "type": subnet_type}
        self.subnets.append(entry)
        return entry

    def add_route_table(self, name: str, subnet_ids: List[str], routes: List[Dict]) -> Dict:
        for sid in subnet_ids:
            if sid not in self._subnet_ids:
                raise ValueError(f"Unknown subnet ID: {sid}")
        rt = {"name": name, "subnet_ids": subnet_ids, "routes": routes}
        self.route_tables.append(rt)
        return rt

    def get_subnets_by_type(self, subnet_type: str) -> List[Dict]:
        return [s for s in self.subnets if s["type"] == subnet_type]

    def summary(self) -> Dict:
        return {
            "name": self.name,
            "cidr": self.cidr,
            "region": self.region,
            "tenancy": self.tenancy,
            "subnet_count": len(self.subnets),
            "route_table_count": len(self.route_tables),
        }


class TransitGateway:
    """AWS Transit Gateway — hub-and-spoke network connectivity."""

    def __init__(self, name: str, region: str, asn: int = 64512):
        if not (64512 <= asn <= 65534):
            raise ValueError(f"Private ASN must be 64512–65534, got {asn}")
        self.name = name
        self.region = region
        self.asn = asn
        self.attachments: List[Dict] = []
        self.route_tables: Dict[str, List[Dict]] = {}

    def attach_vpc(self, vpc_name: str, vpc_id: str, subnet_ids: List[str]) -> Dict:
        attachment = {
            "type": "vpc",
            "vpc_name": vpc_name,
            "vpc_id": vpc_id,
            "subnet_ids": subnet_ids,
            "attachment_id": f"tgw-attach-vpc-{len(self.attachments):04d}",
        }
        self.attachments.append(attachment)
        return attachment

    def attach_direct_connect(self, gateway_id: str, bgp_asn: int) -> Dict:
        attachment = {
            "type": "direct_connect_gateway",
            "gateway_id": gateway_id,
            "bgp_asn": bgp_asn,
            "attachment_id": f"tgw-attach-dcgw-{len(self.attachments):04d}",
        }
        self.attachments.append(attachment)
        return attachment

    def create_route_table(self, name: str) -> str:
        self.route_tables[name] = []
        return name

    def add_route(self, table_name: str, cidr: str, attachment_id: str) -> Dict:
        if table_name not in self.route_tables:
            raise KeyError(f"Route table '{table_name}' does not exist")
        route = {"cidr": cidr, "attachment_id": attachment_id}
        self.route_tables[table_name].append(route)
        return route

    def get_attachments_by_type(self, attach_type: str) -> List[Dict]:
        return [a for a in self.attachments if a["type"] == attach_type]

    def summary(self) -> Dict:
        return {
            "name": self.name,
            "region": self.region,
            "asn": self.asn,
            "attachment_count": len(self.attachments),
            "route_table_count": len(self.route_tables),
        }


class DirectConnectSimulator:
    """Simulates AWS Direct Connect connection and BGP session management."""

    VALID_SPEEDS = [1, 10, 100]  # Gbps
    VALID_STATES = {"ordering", "pending", "available", "down", "deleted"}

    def __init__(self, name: str, location: str, bandwidth_gbps: int):
        if bandwidth_gbps not in self.VALID_SPEEDS:
            raise ValueError(f"Bandwidth must be one of {self.VALID_SPEEDS} Gbps")
        self.name = name
        self.location = location
        self.bandwidth_gbps = bandwidth_gbps
        self.state = "ordering"
        self.virtual_interfaces: List[Dict] = []

    def transition_state(self, new_state: str) -> str:
        if new_state not in self.VALID_STATES:
            raise ValueError(f"Invalid state: {new_state}")
        self.state = new_state
        return self.state

    def add_virtual_interface(
        self,
        vif_type: str,
        vlan: int,
        customer_asn: int,
        amazon_asn: int,
        customer_ip: str,
        amazon_ip: str,
    ) -> Dict:
        if vif_type not in {"private", "public", "transit"}:
            raise ValueError(f"VIF type must be private/public/transit")
        if not (1 <= vlan <= 4094):
            raise ValueError(f"VLAN must be 1–4094")
        vif = {
            "type": vif_type,
            "vlan": vlan,
            "customer_asn": customer_asn,
            "amazon_asn": amazon_asn,
            "customer_ip": customer_ip,
            "amazon_ip": amazon_ip,
            "bgp_state": "idle",
        }
        self.virtual_interfaces.append(vif)
        return vif

    def set_bgp_state(self, vlan: int, bgp_state: str) -> Optional[Dict]:
        for vif in self.virtual_interfaces:
            if vif["vlan"] == vlan:
                vif["bgp_state"] = bgp_state
                return vif
        return None

    def get_established_vifs(self) -> List[Dict]:
        return [v for v in self.virtual_interfaces if v["bgp_state"] == "established"]


class NATGatewayPlanner:
    """Plans NAT Gateway placement for private subnet egress."""

    def __init__(self, vpc: VPCDesign):
        self.vpc = vpc
        self.nat_gateways: List[Dict] = []

    def provision_nat(self, public_subnet_id: str, az: str) -> Dict:
        nat = {
            "id": f"nat-{len(self.nat_gateways):04d}",
            "subnet_id": public_subnet_id,
            "az": az,
            "eip_allocated": True,
        }
        self.nat_gateways.append(nat)
        return nat

    def get_nat_for_az(self, az: str) -> Optional[Dict]:
        for nat in self.nat_gateways:
            if nat["az"] == az:
                return nat
        return None

    def is_ha_configured(self) -> bool:
        """Returns True if at least 2 NAT gateways exist in different AZs."""
        azs = {nat["az"] for nat in self.nat_gateways}
        return len(azs) >= 2
