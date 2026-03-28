# RWS Cloud Network Infrastructure POC

## Project Description

This proof-of-concept demonstrates cloud network engineering capabilities aligned to the **RWS Group Senior Cloud Network Engineer** role. It covers AWS VPC architecture, Transit Gateway design, Direct Connect simulation, Route 53 DNS management, Terraform IaC validation, BGP/OSPF routing logic, network security controls, and IPAM planning — the core technical competencies required for RWS's on-premises to AWS migration programme.

## Tech Stack (from JD)

- **AWS Networking:** VPC, Subnets, Route Tables, Internet Gateway, NAT Gateway, VPC Peering, Transit Gateway
- **Direct Connect:** BGP session simulation, virtual interface configuration, connection state management
- **Route 53:** Private/public hosted zones, split-horizon DNS, resolver endpoints, DNS routing policies
- **Network Security:** Security Groups, NACLs, AWS Network Firewall, WAF rules, GuardDuty findings
- **Routing Protocols:** BGP (AS path, prefix filtering, MED/LOCAL_PREF), OSPF (area design, LSA types)
- **Terraform IaC:** Module design, variable validation, state management, resource naming conventions
- **Load Balancing:** ALB, NLB, Global Accelerator, Route 53 weighted/latency routing policies
- **IPAM:** Enterprise IP address management, CIDR allocation, supernet planning
- **Network Monitoring:** VPC Flow Logs, CloudWatch metrics, AWS Network Manager

## Setup

```bash
pip install -r requirements.txt
```

## Run Tests

```bash
pytest tests/ -v
```

## Project Structure

```
rws-cloud-network-infra-poc/
├── README.md
├── requirements.txt
├── src/
│   ├── __init__.py
│   ├── vpc_architect.py        # VPC, subnet, route table, gateway design
│   ├── network_security.py     # Security Groups, NACLs, Firewall, WAF
│   ├── dns_manager.py          # Route 53 hosted zones, resolver, split-horizon
│   └── routing_protocols.py   # BGP/OSPF logic, Transit Gateway, Direct Connect
└── tests/
    ├── __init__.py
    └── test_poc.py             # 90+ pytest test functions
```
