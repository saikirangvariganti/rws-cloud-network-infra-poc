"""
test_poc.py
-----------
90+ pytest tests for the RWS Group Senior Cloud Network Engineer POC.
Covers: VPC architecture, Transit Gateway, Direct Connect, NAT Gateway,
Security Groups, NACLs, Network Firewall, WAF, GuardDuty, Route 53 DNS,
split-horizon, resolver endpoints, BGP, OSPF, Terraform IaC modules.
"""

import sys
from pathlib import Path
import pytest

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT))

from src.vpc_architect import (
    CIDRAllocator,
    VPCDesign,
    TransitGateway,
    DirectConnectSimulator,
    NATGatewayPlanner,
)
from src.network_security import (
    SecurityGroup,
    NACL,
    NetworkFirewallRuleGroup,
    WAFRuleSet,
    GuardDutyFindingSimulator,
)
from src.dns_manager import (
    HostedZone,
    SplitHorizonDNS,
    ResolverEndpoint,
    ResolverRule,
    LoadBalancerDNS,
)
from src.routing_protocols import (
    BGPPrefix,
    BGPPrefixFilter,
    BGPSession,
    OSPFArea,
    OSPFDesign,
    TerraformModule,
    TerraformNamingConvention,
    TerraformStateConfig,
)


# ===========================================================================
# CIDRAllocator Tests
# ===========================================================================

def test_cidr_allocator_init():
    alloc = CIDRAllocator("10.0.0.0/8")
    assert str(alloc.supernet) == "10.0.0.0/8"


def test_cidr_allocator_allocate_single():
    alloc = CIDRAllocator("10.0.0.0/16")
    subnet = alloc.allocate(24)
    assert subnet.prefixlen == 24


def test_cidr_allocator_allocate_multiple_no_overlap():
    alloc = CIDRAllocator("10.0.0.0/16")
    s1 = alloc.allocate(24)
    s2 = alloc.allocate(24)
    assert not s1.overlaps(s2)


def test_cidr_allocator_utilisation():
    alloc = CIDRAllocator("10.0.0.0/24")
    alloc.allocate(25)
    assert alloc.utilisation_pct() == 50.0


def test_cidr_allocator_is_available_true():
    alloc = CIDRAllocator("10.0.0.0/16")
    assert alloc.is_available("10.0.50.0/24") is True


def test_cidr_allocator_is_available_after_allocation():
    alloc = CIDRAllocator("10.0.0.0/16")
    alloc.allocate(24)
    assert alloc.is_available("10.0.0.0/24") is False


def test_cidr_allocator_out_of_range_raises():
    alloc = CIDRAllocator("10.0.0.0/30")
    with pytest.raises(ValueError):
        alloc.allocate(24)


def test_cidr_allocator_list_allocated():
    alloc = CIDRAllocator("10.0.0.0/16")
    alloc.allocate(24)
    alloc.allocate(24)
    assert len(alloc.list_allocated()) == 2


# ===========================================================================
# VPCDesign Tests
# ===========================================================================

def test_vpc_design_init():
    vpc = VPCDesign("prod-vpc", "10.0.0.0/16", "eu-west-1")
    assert vpc.name == "prod-vpc"
    assert vpc.region == "eu-west-1"


def test_vpc_design_invalid_tenancy():
    with pytest.raises(ValueError):
        VPCDesign("x", "10.0.0.0/16", "eu-west-1", tenancy="invalid")


def test_vpc_design_invalid_prefix_too_small():
    with pytest.raises(ValueError):
        VPCDesign("x", "10.0.0.0/15", "eu-west-1")


def test_vpc_design_invalid_prefix_too_large():
    with pytest.raises(ValueError):
        VPCDesign("x", "10.0.0.0/29", "eu-west-1")


def test_vpc_add_subnet_success():
    vpc = VPCDesign("prod-vpc", "10.0.0.0/16", "eu-west-1")
    sub = vpc.add_subnet("public-1a", "10.0.1.0/24", "eu-west-1a", "public")
    assert sub["type"] == "public"
    assert sub["cidr"] == "10.0.1.0/24"


def test_vpc_add_subnet_outside_vpc_cidr_raises():
    vpc = VPCDesign("prod-vpc", "10.0.0.0/16", "eu-west-1")
    with pytest.raises(ValueError):
        vpc.add_subnet("bad", "192.168.1.0/24", "eu-west-1a")


def test_vpc_add_overlapping_subnet_raises():
    vpc = VPCDesign("prod-vpc", "10.0.0.0/16", "eu-west-1")
    vpc.add_subnet("s1", "10.0.1.0/24", "eu-west-1a")
    with pytest.raises(ValueError):
        vpc.add_subnet("s2", "10.0.1.0/25", "eu-west-1a")


def test_vpc_get_subnets_by_type():
    vpc = VPCDesign("prod-vpc", "10.0.0.0/16", "eu-west-1")
    vpc.add_subnet("pub", "10.0.1.0/24", "eu-west-1a", "public")
    vpc.add_subnet("priv", "10.0.2.0/24", "eu-west-1b", "private")
    assert len(vpc.get_subnets_by_type("public")) == 1
    assert len(vpc.get_subnets_by_type("private")) == 1


def test_vpc_summary():
    vpc = VPCDesign("prod-vpc", "10.0.0.0/16", "eu-west-1")
    summary = vpc.summary()
    assert summary["subnet_count"] == 0
    assert summary["tenancy"] == "default"


def test_vpc_add_route_table():
    vpc = VPCDesign("prod-vpc", "10.0.0.0/16", "eu-west-1")
    sub = vpc.add_subnet("pub", "10.0.1.0/24", "eu-west-1a", "public")
    rt = vpc.add_route_table("public-rt", [sub["id"]], [{"dst": "0.0.0.0/0", "target": "igw-001"}])
    assert rt["name"] == "public-rt"


def test_vpc_route_table_unknown_subnet_raises():
    vpc = VPCDesign("prod-vpc", "10.0.0.0/16", "eu-west-1")
    with pytest.raises(ValueError):
        vpc.add_route_table("rt", ["subnet-9999"], [])


# ===========================================================================
# TransitGateway Tests
# ===========================================================================

def test_tgw_init():
    tgw = TransitGateway("rws-tgw", "eu-west-1", asn=64512)
    assert tgw.asn == 64512


def test_tgw_invalid_asn():
    with pytest.raises(ValueError):
        TransitGateway("tgw", "eu-west-1", asn=65535)


def test_tgw_attach_vpc():
    tgw = TransitGateway("tgw", "eu-west-1")
    att = tgw.attach_vpc("prod-vpc", "vpc-001", ["subnet-001"])
    assert att["type"] == "vpc"


def test_tgw_attach_direct_connect():
    tgw = TransitGateway("tgw", "eu-west-1")
    att = tgw.attach_direct_connect("dxgw-001", bgp_asn=65000)
    assert att["type"] == "direct_connect_gateway"


def test_tgw_create_route_table():
    tgw = TransitGateway("tgw", "eu-west-1")
    name = tgw.create_route_table("spoke-rt")
    assert name == "spoke-rt"
    assert "spoke-rt" in tgw.route_tables


def test_tgw_add_route():
    tgw = TransitGateway("tgw", "eu-west-1")
    att = tgw.attach_vpc("vpc1", "vpc-001", ["subnet-001"])
    tgw.create_route_table("main")
    route = tgw.add_route("main", "10.1.0.0/16", att["attachment_id"])
    assert route["cidr"] == "10.1.0.0/16"


def test_tgw_add_route_missing_table_raises():
    tgw = TransitGateway("tgw", "eu-west-1")
    with pytest.raises(KeyError):
        tgw.add_route("nonexistent", "10.0.0.0/8", "att-0001")


def test_tgw_get_attachments_by_type():
    tgw = TransitGateway("tgw", "eu-west-1")
    tgw.attach_vpc("vpc1", "vpc-001", ["s1"])
    tgw.attach_vpc("vpc2", "vpc-002", ["s2"])
    tgw.attach_direct_connect("dxgw-001", 65000)
    assert len(tgw.get_attachments_by_type("vpc")) == 2
    assert len(tgw.get_attachments_by_type("direct_connect_gateway")) == 1


def test_tgw_summary():
    tgw = TransitGateway("tgw", "eu-west-1")
    s = tgw.summary()
    assert s["attachment_count"] == 0


# ===========================================================================
# DirectConnectSimulator Tests
# ===========================================================================

def test_dx_init():
    dx = DirectConnectSimulator("rws-dx", "LD4", 10)
    assert dx.bandwidth_gbps == 10
    assert dx.state == "ordering"


def test_dx_invalid_bandwidth():
    with pytest.raises(ValueError):
        DirectConnectSimulator("dx", "LD4", 5)


def test_dx_state_transition():
    dx = DirectConnectSimulator("dx", "LD4", 1)
    dx.transition_state("available")
    assert dx.state == "available"


def test_dx_invalid_state():
    dx = DirectConnectSimulator("dx", "LD4", 1)
    with pytest.raises(ValueError):
        dx.transition_state("broken")


def test_dx_add_private_vif():
    dx = DirectConnectSimulator("dx", "LD4", 1)
    dx.transition_state("available")
    vif = dx.add_virtual_interface("private", 101, 65000, 64512, "169.254.0.1/30", "169.254.0.2/30")
    assert vif["type"] == "private"
    assert vif["bgp_state"] == "idle"


def test_dx_add_transit_vif():
    dx = DirectConnectSimulator("dx", "LD4", 10)
    dx.transition_state("available")
    vif = dx.add_virtual_interface("transit", 200, 65000, 64512, "169.254.1.1/30", "169.254.1.2/30")
    assert vif["type"] == "transit"


def test_dx_invalid_vif_type():
    dx = DirectConnectSimulator("dx", "LD4", 1)
    with pytest.raises(ValueError):
        dx.add_virtual_interface("dedicated", 101, 65000, 64512, "1.1.1.1/30", "1.1.1.2/30")


def test_dx_set_bgp_state():
    dx = DirectConnectSimulator("dx", "LD4", 1)
    dx.add_virtual_interface("private", 101, 65000, 64512, "169.254.0.1/30", "169.254.0.2/30")
    vif = dx.set_bgp_state(101, "established")
    assert vif["bgp_state"] == "established"


def test_dx_get_established_vifs():
    dx = DirectConnectSimulator("dx", "LD4", 1)
    dx.add_virtual_interface("private", 101, 65000, 64512, "169.254.0.1/30", "169.254.0.2/30")
    dx.add_virtual_interface("transit", 200, 65000, 64512, "169.254.1.1/30", "169.254.1.2/30")
    dx.set_bgp_state(101, "established")
    assert len(dx.get_established_vifs()) == 1


# ===========================================================================
# NATGatewayPlanner Tests
# ===========================================================================

def test_nat_planner_provision():
    vpc = VPCDesign("prod-vpc", "10.0.0.0/16", "eu-west-1")
    planner = NATGatewayPlanner(vpc)
    nat = planner.provision_nat("subnet-0001", "eu-west-1a")
    assert nat["eip_allocated"] is True


def test_nat_planner_get_for_az():
    vpc = VPCDesign("prod-vpc", "10.0.0.0/16", "eu-west-1")
    planner = NATGatewayPlanner(vpc)
    planner.provision_nat("subnet-0001", "eu-west-1a")
    nat = planner.get_nat_for_az("eu-west-1a")
    assert nat is not None


def test_nat_planner_ha_single_az():
    vpc = VPCDesign("prod-vpc", "10.0.0.0/16", "eu-west-1")
    planner = NATGatewayPlanner(vpc)
    planner.provision_nat("subnet-0001", "eu-west-1a")
    assert planner.is_ha_configured() is False


def test_nat_planner_ha_multi_az():
    vpc = VPCDesign("prod-vpc", "10.0.0.0/16", "eu-west-1")
    planner = NATGatewayPlanner(vpc)
    planner.provision_nat("subnet-0001", "eu-west-1a")
    planner.provision_nat("subnet-0002", "eu-west-1b")
    assert planner.is_ha_configured() is True


# ===========================================================================
# SecurityGroup Tests
# ===========================================================================

def test_sg_init():
    sg = SecurityGroup("web-sg", "vpc-001", "Web tier security group")
    assert sg.vpc_id == "vpc-001"


def test_sg_allow_inbound():
    sg = SecurityGroup("web-sg", "vpc-001", "desc")
    rule = sg.allow_inbound("tcp", 443, 443, "0.0.0.0/0")
    assert rule["from_port"] == 443


def test_sg_allow_outbound():
    sg = SecurityGroup("web-sg", "vpc-001", "desc")
    rule = sg.allow_outbound("tcp", 0, 65535, "0.0.0.0/0")
    assert rule["direction"] == "outbound"


def test_sg_rule_count():
    sg = SecurityGroup("sg", "vpc-001", "desc")
    sg.allow_inbound("tcp", 80, 80, "0.0.0.0/0")
    sg.allow_outbound("tcp", 0, 65535, "0.0.0.0/0")
    assert sg.rule_count() == 2


def test_sg_no_unrestricted_ssh():
    sg = SecurityGroup("sg", "vpc-001", "desc")
    sg.allow_inbound("tcp", 443, 443, "0.0.0.0/0")
    assert sg.has_unrestricted_ssh() is False


def test_sg_unrestricted_ssh_detected():
    sg = SecurityGroup("sg", "vpc-001", "desc")
    sg.allow_inbound("tcp", 22, 22, "0.0.0.0/0")
    assert sg.has_unrestricted_ssh() is True


def test_sg_unrestricted_rdp_detected():
    sg = SecurityGroup("sg", "vpc-001", "desc")
    sg.allow_inbound("tcp", 3389, 3389, "0.0.0.0/0")
    assert sg.has_unrestricted_rdp() is True


def test_sg_invalid_port_raises():
    sg = SecurityGroup("sg", "vpc-001", "desc")
    with pytest.raises(ValueError):
        sg.allow_inbound("tcp", -1, 80, "0.0.0.0/0")


# ===========================================================================
# NACL Tests
# ===========================================================================

def test_nacl_add_inbound_rule():
    nacl = NACL("public-nacl", "vpc-001")
    rule = nacl.add_rule("inbound", 100, "tcp", "allow", "0.0.0.0/0", 443, 443)
    assert rule["action"] == "allow"


def test_nacl_add_outbound_rule():
    nacl = NACL("public-nacl", "vpc-001")
    rule = nacl.add_rule("outbound", 100, "tcp", "allow", "0.0.0.0/0", 1024, 65535)
    assert rule["from_port"] == 1024


def test_nacl_rules_sorted_by_number():
    nacl = NACL("nacl", "vpc-001")
    nacl.add_rule("inbound", 200, "tcp", "allow", "10.0.0.0/8", 80, 80)
    nacl.add_rule("inbound", 100, "tcp", "deny", "0.0.0.0/0", 80, 80)
    assert nacl.inbound_rules[0]["rule_number"] == 100


def test_nacl_invalid_direction():
    nacl = NACL("nacl", "vpc-001")
    with pytest.raises(ValueError):
        nacl.add_rule("sideways", 100, "tcp", "allow", "0.0.0.0/0")


def test_nacl_invalid_action():
    nacl = NACL("nacl", "vpc-001")
    with pytest.raises(ValueError):
        nacl.add_rule("inbound", 100, "tcp", "forward", "0.0.0.0/0")


def test_nacl_associate_subnet():
    nacl = NACL("nacl", "vpc-001")
    nacl.associate_subnet("subnet-001")
    assert "subnet-001" in nacl.associated_subnets


def test_nacl_evaluate_inbound_allow():
    nacl = NACL("nacl", "vpc-001")
    nacl.add_rule("inbound", 100, "tcp", "allow", "0.0.0.0/0", 0, 65535)
    assert nacl.evaluate_inbound("10.0.1.0/32", 443) == "allow"


def test_nacl_evaluate_inbound_deny():
    nacl = NACL("nacl", "vpc-001")
    nacl.add_rule("inbound", 100, "tcp", "deny", "0.0.0.0/0", 22, 22)
    assert nacl.evaluate_inbound("1.2.3.4/32", 22) == "deny"


# ===========================================================================
# NetworkFirewallRuleGroup Tests
# ===========================================================================

def test_nfw_stateless_init():
    rg = NetworkFirewallRuleGroup("stateless-rg", capacity=100)
    assert rg.rule_type == "stateless"


def test_nfw_stateful_init():
    rg = NetworkFirewallRuleGroup("stateful-rg", capacity=100, rule_type="stateful")
    assert rg.rule_type == "stateful"


def test_nfw_add_stateless_rule():
    rg = NetworkFirewallRuleGroup("rg", capacity=100)
    rule = rg.add_stateless_rule(1, "pass", "10.0.0.0/8", "0.0.0.0/0", "tcp")
    assert rule["action"] == "pass"


def test_nfw_add_stateful_suricata():
    rg = NetworkFirewallRuleGroup("rg", capacity=100, rule_type="stateful")
    rule = rg.add_stateful_suricata_rule('alert http any any -> any any (msg:"test"; sid:1;)')
    assert "suricata_rule" in rule


def test_nfw_wrong_type_raises():
    rg = NetworkFirewallRuleGroup("rg", capacity=100)
    with pytest.raises(ValueError):
        rg.add_stateful_suricata_rule("rule")


def test_nfw_capacity_check():
    rg = NetworkFirewallRuleGroup("rg", capacity=2)
    rg.add_stateless_rule(1, "pass", "0.0.0.0/0", "0.0.0.0/0", "all")
    rg.add_stateless_rule(2, "drop", "0.0.0.0/0", "0.0.0.0/0", "tcp")
    assert rg.would_exceed_capacity(1) is True
    assert rg.would_exceed_capacity(0) is False


def test_nfw_invalid_capacity():
    with pytest.raises(ValueError):
        NetworkFirewallRuleGroup("rg", capacity=0)


# ===========================================================================
# WAFRuleSet Tests
# ===========================================================================

def test_waf_init():
    waf = WAFRuleSet("rws-waf")
    assert waf.scope == "REGIONAL"
    assert waf.default_action == "allow"


def test_waf_add_managed_rule():
    waf = WAFRuleSet("rws-waf")
    rule = waf.add_managed_rule_group("AWSManagedRulesCommonRuleSet", priority=1)
    assert rule["type"] == "managed"


def test_waf_invalid_managed_rule():
    waf = WAFRuleSet("rws-waf")
    with pytest.raises(ValueError):
        waf.add_managed_rule_group("FakeRuleGroup", priority=1)


def test_waf_rate_limit_rule():
    waf = WAFRuleSet("rws-waf")
    rule = waf.add_rate_limit_rule("rate-limit", priority=2, limit=2000)
    assert rule["limit"] == 2000


def test_waf_rate_limit_too_low():
    waf = WAFRuleSet("rws-waf")
    with pytest.raises(ValueError):
        waf.add_rate_limit_rule("low", priority=1, limit=50)


def test_waf_ip_set_rule():
    waf = WAFRuleSet("rws-waf")
    rule = waf.add_ip_set_rule("block-bad-ips", 3, ["1.2.3.4/32"], "block")
    assert rule["action"] == "block"


def test_waf_set_default_action():
    waf = WAFRuleSet("rws-waf")
    waf.set_default_action("block")
    assert waf.default_action == "block"


def test_waf_get_rules_by_type():
    waf = WAFRuleSet("rws-waf")
    waf.add_managed_rule_group("AWSManagedRulesSQLiRuleSet", priority=1)
    waf.add_rate_limit_rule("rl", priority=2, limit=1000)
    assert len(waf.get_rules_by_type("managed")) == 1
    assert len(waf.get_rules_by_type("rate_limit")) == 1


# ===========================================================================
# GuardDuty Tests
# ===========================================================================

def test_guardduty_generate_finding():
    gd = GuardDutyFindingSimulator()
    f = gd.generate_finding("Recon:EC2/PortProbeUnprotectedPort", 5.0, "i-001")
    assert f["status"] == "active"


def test_guardduty_invalid_type():
    gd = GuardDutyFindingSimulator()
    with pytest.raises(ValueError):
        gd.generate_finding("FakeType", 5.0, "i-001")


def test_guardduty_invalid_severity():
    gd = GuardDutyFindingSimulator()
    with pytest.raises(ValueError):
        gd.generate_finding("Recon:EC2/PortProbeUnprotectedPort", 11.0, "i-001")


def test_guardduty_high_severity():
    gd = GuardDutyFindingSimulator()
    gd.generate_finding("UnauthorizedAccess:EC2/SSHBruteForce", 8.0, "i-001")
    gd.generate_finding("Recon:EC2/PortProbeUnprotectedPort", 3.0, "i-002")
    assert len(gd.get_high_severity(7.0)) == 1


def test_guardduty_archive():
    gd = GuardDutyFindingSimulator()
    gd.generate_finding("Impact:EC2/PortSweep", 6.0, "i-001")
    count = gd.archive_finding("i-001")
    assert count == 1
    assert gd.active_count() == 0


def test_guardduty_active_count():
    gd = GuardDutyFindingSimulator()
    gd.generate_finding("Impact:EC2/PortSweep", 6.0, "i-001")
    gd.generate_finding("Impact:EC2/PortSweep", 6.0, "i-002")
    gd.archive_finding("i-001")
    assert gd.active_count() == 1


# ===========================================================================
# HostedZone Tests
# ===========================================================================

def test_hosted_zone_public_init():
    hz = HostedZone("rws.example.com", private=False)
    assert hz.private is False
    assert hz.name.endswith(".")


def test_hosted_zone_private_requires_vpc():
    with pytest.raises(ValueError):
        HostedZone("internal.rws.com", private=True)


def test_hosted_zone_private_init():
    hz = HostedZone("internal.rws.com", private=True, vpc_ids=["vpc-001"])
    assert hz.private is True


def test_hosted_zone_add_a_record():
    hz = HostedZone("rws.example.com")
    rec = hz.add_record("api", "A", ["10.0.1.100"])
    assert rec["type"] == "A"


def test_hosted_zone_invalid_record_type():
    hz = HostedZone("rws.example.com")
    with pytest.raises(ValueError):
        hz.add_record("api", "XRECORD", ["10.0.1.100"])


def test_hosted_zone_get_records_by_type():
    hz = HostedZone("rws.example.com")
    hz.add_record("api", "A", ["10.0.0.1"])
    hz.add_record("mail", "MX", ["10 mail.rws.example.com."])
    assert len(hz.get_records_by_type("A")) == 1


def test_hosted_zone_record_count():
    hz = HostedZone("rws.example.com")
    hz.add_record("a", "A", ["1.2.3.4"])
    hz.add_record("b", "A", ["5.6.7.8"])
    assert hz.record_count() == 2


def test_hosted_zone_associate_vpc_to_private():
    hz = HostedZone("internal.rws.com", private=True, vpc_ids=["vpc-001"])
    hz.associate_vpc("vpc-002")
    assert "vpc-002" in hz.vpc_ids


def test_hosted_zone_associate_vpc_to_public_raises():
    hz = HostedZone("rws.example.com", private=False)
    with pytest.raises(ValueError):
        hz.associate_vpc("vpc-001")


# ===========================================================================
# SplitHorizonDNS Tests
# ===========================================================================

def test_split_horizon_configure():
    sh = SplitHorizonDNS("rws.example.com")
    sh.configure_public_zone()
    sh.configure_private_zone(["vpc-001"])
    assert sh.is_configured() is True


def test_split_horizon_not_configured():
    sh = SplitHorizonDNS("rws.example.com")
    assert sh.is_configured() is False


def test_split_horizon_validate():
    sh = SplitHorizonDNS("rws.example.com")
    sh.configure_public_zone()
    sh.configure_private_zone(["vpc-001"])
    sh.public_zone.add_record("api", "A", ["203.0.113.1"])
    sh.private_zone.add_record("api", "A", ["10.0.0.1"])
    ok, msg = sh.validate_no_overlap()
    assert ok is True


# ===========================================================================
# ResolverEndpoint Tests
# ===========================================================================

def test_resolver_endpoint_inbound():
    ep = ResolverEndpoint("inbound-ep", "INBOUND", "vpc-001", ["sg-001"])
    assert ep.direction == "INBOUND"


def test_resolver_endpoint_outbound():
    ep = ResolverEndpoint("outbound-ep", "OUTBOUND", "vpc-001", ["sg-001"])
    assert ep.direction == "OUTBOUND"


def test_resolver_endpoint_invalid_direction():
    with pytest.raises(ValueError):
        ResolverEndpoint("ep", "BIDIRECTIONAL", "vpc-001", ["sg-001"])


def test_resolver_endpoint_requires_sg():
    with pytest.raises(ValueError):
        ResolverEndpoint("ep", "INBOUND", "vpc-001", [])


def test_resolver_endpoint_add_ip():
    ep = ResolverEndpoint("ep", "OUTBOUND", "vpc-001", ["sg-001"])
    ep.add_ip_address("subnet-001", "10.0.1.10")
    assert ep.ip_count() == 1


def test_resolver_endpoint_not_ready_single_subnet():
    ep = ResolverEndpoint("ep", "OUTBOUND", "vpc-001", ["sg-001"])
    ep.add_ip_address("subnet-001", "10.0.1.10")
    assert ep.is_ready() is False


def test_resolver_endpoint_ready_multi_subnet():
    ep = ResolverEndpoint("ep", "OUTBOUND", "vpc-001", ["sg-001"])
    ep.add_ip_address("subnet-001", "10.0.1.10")
    ep.add_ip_address("subnet-002", "10.0.2.10")
    assert ep.is_ready() is True


# ===========================================================================
# ResolverRule Tests
# ===========================================================================

def test_resolver_rule_forward():
    rule = ResolverRule("fwd-rule", "onprem.rws.com", "FORWARD", "rslvr-out-001")
    assert rule.rule_type == "FORWARD"


def test_resolver_rule_forward_requires_endpoint():
    with pytest.raises(ValueError):
        ResolverRule("fwd-rule", "onprem.rws.com", "FORWARD")


def test_resolver_rule_system():
    rule = ResolverRule("sys-rule", "amazonaws.com", "SYSTEM")
    assert rule.rule_type == "SYSTEM"


def test_resolver_rule_add_target():
    rule = ResolverRule("fwd-rule", "onprem.rws.com", "FORWARD", "rslvr-out-001")
    target = rule.add_target_ip("10.100.0.53")
    assert target["port"] == 53


def test_resolver_rule_associate():
    rule = ResolverRule("fwd-rule", "onprem.rws.com", "FORWARD", "rslvr-out-001")
    result = rule.associate_vpc("vpc-001")
    assert result["status"] == "COMPLETE"


# ===========================================================================
# BGP Tests
# ===========================================================================

def test_bgp_prefix_init():
    p = BGPPrefix("10.0.0.0/16", 65000, "169.254.0.2")
    assert p.local_pref == 100
    assert p.med == 0


def test_bgp_prefix_prepend():
    p = BGPPrefix("10.0.0.0/16", 65000, "169.254.0.2")
    p.prepend_as(65001, 2)
    assert p.as_path_length() == 3


def test_bgp_prefix_set_med():
    p = BGPPrefix("10.0.0.0/16", 65000, "169.254.0.2")
    p.set_med(200)
    assert p.med == 200


def test_bgp_prefix_invalid_med():
    p = BGPPrefix("10.0.0.0/16", 65000, "169.254.0.2")
    with pytest.raises(ValueError):
        p.set_med(-1)


def test_bgp_prefix_set_local_pref():
    p = BGPPrefix("10.0.0.0/16", 65000, "169.254.0.2")
    p.set_local_pref(200)
    assert p.local_pref == 200


def test_bgp_prefix_community():
    p = BGPPrefix("10.0.0.0/16", 65000, "169.254.0.2")
    p.add_community("65000:100")
    assert "65000:100" in p.communities


def test_bgp_filter_permit():
    f = BGPPrefixFilter("inbound")
    f.add_rule(10, "permit", "10.0.0.0/8")
    assert f.evaluate("10.1.0.0/16") == "permit"


def test_bgp_filter_deny():
    f = BGPPrefixFilter("inbound")
    f.add_rule(10, "deny", "192.168.0.0/16")
    assert f.evaluate("192.168.1.0/24") == "deny"


def test_bgp_filter_implicit_deny():
    f = BGPPrefixFilter("inbound")
    f.add_rule(10, "permit", "10.0.0.0/8")
    assert f.evaluate("172.16.0.0/12") == "deny"


def test_bgp_session_ibgp():
    sess = BGPSession(65000, 65000, "10.0.0.2", "10.0.0.1")
    assert sess.is_ibgp() is True
    assert sess.is_ebgp() is False


def test_bgp_session_ebgp():
    sess = BGPSession(64512, 65000, "169.254.0.2", "169.254.0.1")
    assert sess.is_ebgp() is True


def test_bgp_session_set_state():
    sess = BGPSession(64512, 65000, "1.1.1.1", "2.2.2.2")
    sess.set_state("established")
    assert sess.state == "established"


def test_bgp_session_invalid_state():
    sess = BGPSession(64512, 65000, "1.1.1.1", "2.2.2.2")
    with pytest.raises(ValueError):
        sess.set_state("unknown")


def test_bgp_session_advertise_filtered():
    sess = BGPSession(64512, 65000, "1.1.1.1", "2.2.2.2")
    filt = BGPPrefixFilter("out")
    filt.add_rule(10, "deny", "172.16.0.0/12")
    sess.outbound_filter = filt
    p = BGPPrefix("172.16.1.0/24", 64512, "2.2.2.2")
    result = sess.advertise(p)
    assert result is False


def test_bgp_session_best_path():
    sess = BGPSession(64512, 65000, "1.1.1.1", "2.2.2.2")
    p1 = BGPPrefix("10.0.0.0/16", 65001, "1.1.1.1")
    p1.set_local_pref(200)
    p2 = BGPPrefix("10.0.0.0/16", 65002, "2.2.2.2")
    p2.set_local_pref(100)
    sess.receive(p1)
    sess.receive(p2)
    best = sess.best_path("10.0.0.0/16")
    assert best.local_pref == 200


# ===========================================================================
# OSPF Tests
# ===========================================================================

def test_ospf_area_backbone():
    area = OSPFArea("0", "standard")
    assert area.is_backbone() is True


def test_ospf_area_non_backbone():
    area = OSPFArea("10", "standard")
    assert area.is_backbone() is False


def test_ospf_area_stub_no_external():
    area = OSPFArea("1", "stub")
    assert area.accepts_external_lsa() is False


def test_ospf_area_nssa_accepts_external():
    area = OSPFArea("2", "nssa")
    assert area.accepts_external_lsa() is True


def test_ospf_area_invalid_type():
    with pytest.raises(ValueError):
        OSPFArea("1", "unknown")


def test_ospf_design_has_backbone():
    design = OSPFDesign(1, "10.255.255.1")
    design.add_area(OSPFArea("0", "standard"))
    assert design.has_backbone() is True


def test_ospf_design_validate_multi_area():
    design = OSPFDesign(1, "10.255.255.1")
    design.add_area(OSPFArea("0", "standard"))
    design.add_area(OSPFArea("1", "stub"))
    ok, msg = design.validate_multi_area()
    assert ok is True


def test_ospf_design_missing_backbone():
    design = OSPFDesign(1, "10.255.255.1")
    design.add_area(OSPFArea("1", "standard"))
    ok, msg = design.validate_multi_area()
    assert ok is False


# ===========================================================================
# Terraform Tests
# ===========================================================================

def test_terraform_module_init():
    mod = TerraformModule("vpc-module", "modules/vpc")
    assert mod.name == "vpc-module"


def test_terraform_module_add_variable():
    mod = TerraformModule("vpc-module", "modules/vpc")
    var = mod.add_variable("vpc_cidr", "string", "VPC CIDR block")
    assert var["name"] == "vpc_cidr"


def test_terraform_module_add_output():
    mod = TerraformModule("vpc-module", "modules/vpc")
    out = mod.add_output("vpc_id", "aws_vpc.main.id", "VPC ID")
    assert "vpc_id" in mod.outputs


def test_terraform_module_add_resource():
    mod = TerraformModule("vpc-module", "modules/vpc")
    res = mod.add_resource("aws_vpc", "main", {"cidr_block": "10.0.0.0/16"})
    assert res["type"] == "aws_vpc"


def test_terraform_module_has_resource():
    mod = TerraformModule("vpc-module", "modules/vpc")
    mod.add_resource("aws_vpc", "main", {})
    assert mod.has_resource("aws_vpc") is True
    assert mod.has_resource("aws_subnet") is False


def test_terraform_module_set_provider():
    mod = TerraformModule("vpc-module", "modules/vpc")
    mod.set_provider("aws", ">= 5.0.0")
    assert mod.required_providers["aws"] == ">= 5.0.0"


def test_terraform_naming_validate_correct():
    conv = TerraformNamingConvention("rws", "prod", "euw1")
    assert conv.validate("rws-prod-euw1-vpc-main") is True


def test_terraform_naming_validate_wrong():
    conv = TerraformNamingConvention("rws", "prod", "euw1")
    assert conv.validate("vpc-main") is False


def test_terraform_naming_expected_name():
    conv = TerraformNamingConvention("rws", "prod", "euw1")
    assert conv.expected_name("tgw") == "rws-prod-euw1-tgw"


def test_terraform_naming_validate_tags_pass():
    conv = TerraformNamingConvention("rws", "prod", "euw1")
    tags = {"Environment": "prod", "Project": "rws-migration", "ManagedBy": "terraform", "CostCenter": "NET001"}
    ok, missing = conv.validate_tags(tags)
    assert ok is True
    assert missing == []


def test_terraform_naming_validate_tags_fail():
    conv = TerraformNamingConvention("rws", "prod", "euw1")
    tags = {"Environment": "prod"}
    ok, missing = conv.validate_tags(tags)
    assert ok is False
    assert len(missing) > 0


def test_terraform_state_s3_backend():
    state = TerraformStateConfig("s3", "rws-tfstate", "network/prod.tfstate", "eu-west-1")
    assert state.backend == "s3"
    assert state.encrypt is True


def test_terraform_state_invalid_backend():
    with pytest.raises(ValueError):
        TerraformStateConfig("local", "bucket", "key", "eu-west-1")


def test_terraform_state_locking():
    state = TerraformStateConfig("s3", "rws-tfstate", "network/prod.tfstate", "eu-west-1")
    state.enable_locking("rws-tfstate-locks")
    assert state.is_locking_enabled() is True


def test_terraform_state_hcl_snippet():
    state = TerraformStateConfig("s3", "rws-tfstate", "network/prod.tfstate", "eu-west-1")
    state.enable_locking("rws-locks")
    hcl = state.to_hcl_snippet()
    assert "dynamodb_table" in hcl
    assert "rws-tfstate" in hcl


# ===========================================================================
# LoadBalancerDNS Tests
# ===========================================================================

def test_lb_dns_weighted_record():
    hz = HostedZone("rws.example.com")
    lb = LoadBalancerDNS(hz)
    rec = lb.add_weighted_record("api", "10.0.0.1", 80, "primary")
    assert rec["weight"] == 80


def test_lb_dns_invalid_weight():
    hz = HostedZone("rws.example.com")
    lb = LoadBalancerDNS(hz)
    with pytest.raises(ValueError):
        lb.add_weighted_record("api", "10.0.0.1", 300, "primary")


def test_lb_dns_failover():
    hz = HostedZone("rws.example.com")
    lb = LoadBalancerDNS(hz)
    pair = lb.configure_failover("api", "10.0.0.1", "10.0.0.2")
    assert "primary" in pair
    assert "secondary" in pair


def test_lb_dns_total_weight():
    hz = HostedZone("rws.example.com")
    lb = LoadBalancerDNS(hz)
    lb.add_weighted_record("api", "10.0.0.1", 80, "p1")
    lb.add_weighted_record("api", "10.0.0.2", 20, "p2")
    assert lb.total_weight("api") == 100
