#!/usr/bin/env python3
"""Generate scenarios/cost/monthly-bill-spike fixtures (aws.json + expected.json).

The fixtures are recorded-style AWS API responses (the JSON the AWS CLI prints) keyed
"service:Operation" as described in scenarios/SCHEMA.md. Long CloudWatch series are
generated here so the numbers stay internally consistent (metrics, Cost Explorer lines
and resource inventory all tell the same story).

Deterministic: re-running produces identical files.

    python3 scripts/gen_bill_spike_fixtures.py   # from the cloudsweep/ directory
"""

from __future__ import annotations

import json
import random
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "scenarios" / "cost" / "monthly-bill-spike"
ACCOUNT = "123456789012"
REGION = "eu-west-1"
P = "EUW1"
GIB = 1024**3
MULT = 1.115  # eu-west-1 compute multiplier used by the cloudsweep price table

EC2_USE1 = {"m6i.large": 0.096, "m6i.xlarge": 0.192, "t2.micro": 0.0116, "m5.xlarge": 0.192,
            "c6i.2xlarge": 0.34}
RDS_USE1 = {"db.r6g.large": 0.225}


def ec2_hr(t: str) -> float:
    return EC2_USE1[t] * MULT


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def tags(d: dict) -> list:
    return [{"Key": k, "Value": v} for k, v in d.items()]


def metric_id(prefix: str, resource: str) -> str:
    return prefix + "_" + re.sub(r"[^A-Za-z0-9]", "_", resource)


def dt(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


class Fixture:
    def __init__(self, captured: str, seed: int):
        self.captured = dt(captured)
        self.rng = random.Random(seed)
        self.start = self.captured - timedelta(days=14)
        self.instances: list = []
        self.volumes: list = []
        self.snapshots: list = []
        self.images: list = []
        self.addresses: list = []
        self.nats: list = []
        self.endpoints: list = []
        self.route_tables: list = []
        self.lbs: list = []
        self.lb_tags: list = []
        self.tgs: list = []
        self.tg_health: dict = {}
        self.dbs: list = []
        self.eks: dict = {}
        self.log_groups: list = []
        self.buckets: list = []
        self.lifecycle: dict = {}
        self.metrics: list = []
        self.cost: dict = {}  # (service, usage) -> [oct, nov]
        self.cost_periods = (("2026-10-01", "2026-11-01"), ("2026-11-01", "2026-12-01"))
        self.estimated_current = False

    # -- metrics -----------------------------------------------------------------------
    def hourly(self, prefix, resource, label, fn):
        ts, vals = [], []
        for h in range(14 * 24):
            t = self.start + timedelta(hours=h)
            ts.append(iso(t))
            vals.append(round(max(0.0, fn(t, h)), 3))
        self.metrics.append({"Id": metric_id(prefix, resource), "Label": label,
                             "Timestamps": ts, "Values": vals, "StatusCode": "Complete"})

    def daily(self, prefix, resource, label, fn, days=14):
        ts, vals = [], []
        for d in range(days):
            t = self.start + timedelta(days=d)
            ts.append(iso(t))
            vals.append(round(max(0.0, fn(t, d)), 1))
        self.metrics.append({"Id": metric_id(prefix, resource), "Label": label,
                             "Timestamps": ts, "Values": vals, "StatusCode": "Complete"})

    def cpu(self, instance_id, mean, jitter):
        def f(t, h):
            diurnal = 1.0 + 0.25 * (1 if 8 <= t.hour <= 20 else -1)
            return mean * diurnal + self.rng.uniform(-jitter, jitter)
        self.hourly("ec2cpu", instance_id, "CPUUtilization", f)

    # -- resources ---------------------------------------------------------------------
    def instance(self, iid, itype, launched, tg, cpu_mean, cpu_jitter, state="running", subnet="subnet-0a11private1a00001"):
        self.instances.append({
            "AmiLaunchIndex": 0, "ImageId": "ami-0c1d2e3f4a5b6c7d8", "InstanceId": iid,
            "InstanceType": itype, "LaunchTime": launched,
            "Placement": {"AvailabilityZone": "eu-west-1a", "Tenancy": "default"},
            "PrivateIpAddress": "10.0.%d.%d" % (self.rng.randint(1, 60), self.rng.randint(2, 250)),
            "State": {"Code": 16 if state == "running" else 80, "Name": state},
            "SubnetId": subnet, "VpcId": VPC, "Architecture": "x86_64",
            "PlatformDetails": "Linux/UNIX", "Hypervisor": "xen", "RootDeviceType": "ebs",
            "Tags": tags(tg),
        })
        if state == "running":
            self.cpu(iid, cpu_mean, cpu_jitter)

    def volume(self, vid, size, vtype, state, created, tg, attached_to=None, snapshot=""):
        v = {"Attachments": [], "AvailabilityZone": "eu-west-1a", "CreateTime": created,
             "Encrypted": True, "Size": size, "SnapshotId": snapshot, "State": state,
             "VolumeId": vid, "VolumeType": vtype, "MultiAttachEnabled": False, "Tags": tags(tg)}
        if vtype == "gp3":
            v.update({"Iops": 3000, "Throughput": 125})
        elif vtype == "gp2":
            v["Iops"] = max(100, min(16000, 3 * size))
        if attached_to:
            v["Attachments"] = [{"AttachTime": created, "Device": "/dev/xvda", "InstanceId": attached_to,
                                 "State": "attached", "VolumeId": vid, "DeleteOnTermination": True}]
        self.volumes.append(v)

    def snapshot(self, sid, vol, size, started, desc, tg=None):
        self.snapshots.append({"Description": desc, "Encrypted": True, "OwnerId": ACCOUNT,
                               "Progress": "100%", "SnapshotId": sid, "StartTime": started,
                               "State": "completed", "VolumeId": vol, "VolumeSize": size,
                               "StorageTier": "standard", "Tags": tags(tg or {})})

    def log_group(self, name, retention, stored_gib, created, daily_gib_fn):
        g = {"logGroupName": name, "creationTime": int(dt(created).timestamp() * 1000),
             "metricFilterCount": 0,
             "arn": f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:{name}:*",
             "storedBytes": int(stored_gib * GIB), "logGroupClass": "STANDARD",
             "logGroupArn": f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:{name}"}
        if retention:
            g["retentionInDays"] = retention
        self.log_groups.append(g)
        self.daily("logsin", name, "IncomingBytes", lambda t, d: daily_gib_fn(t, d) * GIB)

    def add_cost(self, service, usage, oct_amt, nov_amt):
        self.cost[(service, usage)] = [oct_amt, nov_amt]

    # -- output ------------------------------------------------------------------------
    def aws_json(self, description: str) -> dict:
        ce_results = []
        for i, (s, e) in enumerate(self.cost_periods):
            groups = [{"Keys": [svc, use],
                       "Metrics": {"UnblendedCost": {"Amount": f"{amts[i]:.10f}", "Unit": "USD"}}}
                      for (svc, use), amts in sorted(self.cost.items()) if amts[i] > 0]
            ce_results.append({"TimePeriod": {"Start": s, "End": e}, "Total": {}, "Groups": groups,
                               "Estimated": self.estimated_current and i == 1})
        lb_arns = [lb["LoadBalancerArn"] for lb in self.lbs]
        return {
            "_meta": {"account_id": ACCOUNT, "region": REGION, "captured_at": iso(self.captured),
                      "description": description,
                      "generator": "cloudsweep/scripts/gen_bill_spike_fixtures.py"},
            "sts:GetCallerIdentity": {"UserId": "AROAEXAMPLEID:finops-readonly", "Account": ACCOUNT,
                                      "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/finops-readonly/cloudsweep"},
            "ec2:DescribeInstances": {"Reservations": [
                {"ReservationId": "r-%017x" % (0xa0 + i), "OwnerId": ACCOUNT, "Groups": [], "Instances": [inst]}
                for i, inst in enumerate(self.instances)]},
            "ec2:DescribeVolumes": {"Volumes": self.volumes},
            "ec2:DescribeSnapshots": {"Snapshots": self.snapshots},
            "ec2:DescribeImages": {"Images": self.images},
            "ec2:DescribeAddresses": {"Addresses": self.addresses},
            "ec2:DescribeNatGateways": {"NatGateways": self.nats},
            "ec2:DescribeVpcEndpoints": {"VpcEndpoints": self.endpoints},
            "ec2:DescribeRouteTables": {"RouteTables": self.route_tables},
            "elbv2:DescribeLoadBalancers": {"LoadBalancers": self.lbs},
            "elbv2:DescribeTags": {"TagDescriptions": self.lb_tags} if lb_arns else {"TagDescriptions": []},
            "elbv2:DescribeTargetGroups": {"TargetGroups": self.tgs},
            "elbv2:DescribeTargetHealth": self.tg_health,
            "rds:DescribeDBInstances": {"DBInstances": self.dbs},
            "eks:ListClusters": {"clusters": sorted(self.eks)},
            "eks:DescribeCluster": {n: {"cluster": c["cluster"]} for n, c in self.eks.items()},
            "eks:ListNodegroups": {n: {"nodegroups": [ng["nodegroupName"] for ng in c["nodegroups"]]}
                                   for n, c in self.eks.items()},
            "eks:DescribeNodegroup": {f"{n}/{ng['nodegroupName']}": {"nodegroup": ng}
                                      for n, c in self.eks.items() for ng in c["nodegroups"]},
            "eks:ListFargateProfiles": {n: {"fargateProfileNames": []} for n in self.eks},
            "logs:DescribeLogGroups": {"logGroups": self.log_groups},
            "s3:ListBuckets": {"Buckets": self.buckets,
                               "Owner": {"DisplayName": "acme-prod", "ID": "a1b2c3d4e5f6example"}},
            "s3:GetBucketLifecycleConfiguration": self.lifecycle,
            "cloudwatch:GetMetricData": {"MetricDataResults": self.metrics, "Messages": []},
            "ce:GetCostAndUsage": {
                "GroupDefinitions": [{"Type": "DIMENSION", "Key": "SERVICE"},
                                     {"Type": "DIMENSION", "Key": "USAGE_TYPE"}],
                "ResultsByTime": ce_results, "DimensionValueAttributes": []},
        }


VPC = "vpc-0a1b2c3d4e5f67890"
NAT = "nat-0f1e2d3c4b5a69788"
RTB_A, RTB_B, RTB_PUB = "rtb-0a1b2c3d4e5f6a001", "rtb-0a1b2c3d4e5f6a002", "rtb-0a1b2c3d4e5f6a0ff"
EC2 = "Amazon Elastic Compute Cloud - Compute"
OTHER = "EC2 - Other"
CW = "AmazonCloudWatch"
S3 = "Amazon Simple Storage Service"
EKS = "Amazon Elastic Container Service for Kubernetes"
ELB = "Amazon Elastic Load Balancing"
RDS = "Amazon Relational Database Service"
VPCSVC = "Amazon Virtual Private Cloud"


def endpoint(eid, vpc, svc, rtbs):
    return {"VpcEndpointId": eid, "VpcEndpointType": "Gateway", "VpcId": vpc,
            "ServiceName": f"com.amazonaws.{REGION}.{svc}", "State": "available",
            "PolicyDocument": "{\"Version\":\"2008-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"*\",\"Resource\":\"*\"}]}",
            "RouteTableIds": rtbs, "SubnetIds": [], "Groups": [], "PrivateDnsEnabled": False,
            "RequesterManaged": False, "NetworkInterfaceIds": [], "DnsEntries": [],
            "CreationTimestamp": "2024-03-11T09:30:00.000Z", "Tags": [], "OwnerId": ACCOUNT}


def base(f: Fixture, nat_bytes_dst_gib, nat_bytes_src_gib, payments_logs_gib, hours_cur=720, hours_prev=744):
    """Shared production estate: web ASG, prod EKS, RDS, NAT, buckets, log groups."""
    f.route_tables = [
        {"Associations": [{"Main": False, "RouteTableAssociationId": "rtbassoc-0a01", "RouteTableId": RTB_A,
                           "SubnetId": "subnet-0a11private1a00001", "AssociationState": {"State": "associated"}}],
         "PropagatingVgws": [], "RouteTableId": RTB_A,
         "Routes": [{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local", "Origin": "CreateRouteTable", "State": "active"},
                    {"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": NAT, "Origin": "CreateRoute", "State": "active"}],
         "Tags": tags({"Name": "prod-private-a"}), "VpcId": VPC, "OwnerId": ACCOUNT},
        {"Associations": [{"Main": False, "RouteTableAssociationId": "rtbassoc-0a02", "RouteTableId": RTB_B,
                           "SubnetId": "subnet-0a11private1b00002", "AssociationState": {"State": "associated"}}],
         "PropagatingVgws": [], "RouteTableId": RTB_B,
         "Routes": [{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local", "Origin": "CreateRouteTable", "State": "active"},
                    {"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": NAT, "Origin": "CreateRoute", "State": "active"}],
         "Tags": tags({"Name": "prod-private-b"}), "VpcId": VPC, "OwnerId": ACCOUNT},
        {"Associations": [{"Main": True, "RouteTableAssociationId": "rtbassoc-0aff", "RouteTableId": RTB_PUB,
                           "AssociationState": {"State": "associated"}}],
         "PropagatingVgws": [], "RouteTableId": RTB_PUB,
         "Routes": [{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local", "Origin": "CreateRouteTable", "State": "active"},
                    {"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-0c0ffee1234567890", "Origin": "CreateRoute", "State": "active"}],
         "Tags": tags({"Name": "prod-public"}), "VpcId": VPC, "OwnerId": ACCOUNT},
    ]
    f.nats = [{"CreateTime": "2024-03-11T09:12:44.000Z",
               "NatGatewayAddresses": [{"AllocationId": "eipalloc-0aa11bb22cc33dd44", "NetworkInterfaceId": "eni-0aa11bb22cc33dd44",
                                        "PrivateIp": "10.0.0.37", "PublicIp": "54.170.10.20", "AssociationId": "eipassoc-0aa11bb22cc33dd44",
                                        "IsPrimary": True, "Status": "succeeded"}],
               "NatGatewayId": NAT, "State": "available", "SubnetId": "subnet-0a11public1a000001",
               "VpcId": VPC, "ConnectivityType": "public", "Tags": tags({"Name": "prod-nat-a"})}]
    f.endpoints = [endpoint("vpce-0d1d2d3d4d5d6d7d8", VPC, "dynamodb", [RTB_A, RTB_B]),
                   endpoint("vpce-0e1e2e3e4e5e6e7e8", VPC, "s3", [RTB_A, RTB_B])]
    f.daily("natdst", NAT, "BytesInFromDestination", lambda t, d: nat_bytes_dst_gib(t, d) * GIB)
    f.daily("natsrc", NAT, "BytesInFromSource", lambda t, d: nat_bytes_src_gib(t, d) * GIB)

    # Web tier (ASG, busy) and an idle old-generation bastion.
    for i in (1, 2):
        f.instance(f"i-0a7e5b0c1d2e3f40{i}", "m6i.large", "2026-09-02T10:15:00.000Z",
                   {"Name": "web", "aws:autoscaling:groupName": "web-asg", "team": "storefront"}, 42, 8)
        f.volume(f"vol-0a7e5b0c1d2e3f40{i}", 50, "gp3", "in-use", "2026-09-02T10:15:01.000Z",
                 {"Name": "web-root"}, attached_to=f"i-0a7e5b0c1d2e3f40{i}")
    f.instance("i-0b4571011e0a5b001", "t2.micro", "2023-05-19T08:00:00.000Z",
               {"Name": "bastion", "team": "platform"}, 0.6, 0.4)
    f.volume("vol-0b4571011e0a5b001", 8, "gp2", "in-use", "2023-05-19T08:00:01.000Z",
             {"Name": "bastion-root"}, attached_to="i-0b4571011e0a5b001")

    # Prod EKS cluster (busy) - a red herring for "EKS costs went up".
    nodes = ["i-0c9a1b2c3d4e5f601", "i-0c9a1b2c3d4e5f602", "i-0c9a1b2c3d4e5f603"]
    for n in nodes:
        f.instance(n, "m6i.xlarge", "2026-08-14T03:20:00.000Z",
                   {"eks:cluster-name": "prod-main", "eks:nodegroup-name": "ng-prod",
                    "aws:autoscaling:groupName": "eks-ng-prod-20260814", "kubernetes.io/cluster/prod-main": "owned"}, 55, 10)
        f.volume(n.replace("i-", "vol-"), 80, "gp3", "in-use", "2026-08-14T03:20:01.000Z",
                 {"eks:cluster-name": "prod-main"}, attached_to=n)
    f.eks["prod-main"] = {
        "cluster": {"name": "prod-main", "arn": f"arn:aws:eks:{REGION}:{ACCOUNT}:cluster/prod-main",
                    "createdAt": "2025-06-02T11:00:00.000000+00:00", "version": "1.35",
                    "endpoint": "https://ABCDEF0123456789.gr7.eu-west-1.eks.amazonaws.com",
                    "roleArn": f"arn:aws:iam::{ACCOUNT}:role/eks-prod-main", "status": "ACTIVE",
                    "platformVersion": "eks.9", "tags": {"env": "prod", "managed-by": "terraform"}},
        "nodegroups": [{"nodegroupName": "ng-prod", "clusterName": "prod-main", "version": "1.35", "status": "ACTIVE",
                        "capacityType": "ON_DEMAND", "instanceTypes": ["m6i.xlarge"],
                        "scalingConfig": {"minSize": 3, "maxSize": 9, "desiredSize": 3},
                        "createdAt": "2026-08-14T03:18:00.000000+00:00", "tags": {"env": "prod"}}]}

    # RDS (busy).
    f.dbs = [{"DBInstanceIdentifier": "orders-db", "DBInstanceClass": "db.r6g.large", "Engine": "postgres",
              "DBInstanceStatus": "available", "AllocatedStorage": 200, "InstanceCreateTime": "2024-04-02T12:00:00.000Z",
              "MultiAZ": True, "EngineVersion": "16.4", "StorageType": "gp3",
              "DBInstanceArn": f"arn:aws:rds:{REGION}:{ACCOUNT}:db:orders-db",
              "TagList": tags({"team": "orders", "managed-by": "terraform"})}]
    f.hourly("rdscpu", "orders-db", "CPUUtilization", lambda t, h: 35 + f.rng.uniform(-8, 8))
    f.hourly("rdsconn", "orders-db", "DatabaseConnections", lambda t, h: 110 + f.rng.uniform(-20, 20))

    # Public ALB (busy).
    alb = f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:loadbalancer/app/web-alb/50dc6c495c0c9188"
    tg = f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:targetgroup/web-tg/73e2d6bc24d8a067"
    f.lbs.append({"LoadBalancerArn": alb, "DNSName": "web-alb-1234567890.eu-west-1.elb.amazonaws.com",
                  "CanonicalHostedZoneId": "Z32O12XQLNTSW2", "CreatedTime": "2024-03-11T10:00:00.000Z",
                  "LoadBalancerName": "web-alb", "Scheme": "internet-facing", "VpcId": VPC,
                  "State": {"Code": "active"}, "Type": "application", "IpAddressType": "ipv4",
                  "AvailabilityZones": [{"ZoneName": "eu-west-1a", "SubnetId": "subnet-0a11public1a000001"}],
                  "SecurityGroups": ["sg-0123456789abcdef0"]})
    f.lb_tags.append({"ResourceArn": alb, "Tags": tags({"team": "storefront"})})
    f.tgs.append({"TargetGroupArn": tg, "TargetGroupName": "web-tg", "Protocol": "HTTP", "Port": 80, "VpcId": VPC,
                  "TargetType": "instance", "LoadBalancerArns": [alb]})
    f.tg_health[tg] = {"TargetHealthDescriptions": [
        {"Target": {"Id": f"i-0a7e5b0c1d2e3f40{i}", "Port": 80}, "HealthCheckPort": "80", "TargetHealth": {"State": "healthy"}}
        for i in (1, 2)]}
    f.daily("albreq", "web-alb", "RequestCount", lambda t, d: 1_850_000 + f.rng.uniform(-150_000, 150_000))

    # A forgotten Elastic IP (small, realistic noise).
    f.addresses = [
        {"InstanceId": "", "PublicIp": "54.170.10.20", "AllocationId": "eipalloc-0aa11bb22cc33dd44",
         "AssociationId": "eipassoc-0aa11bb22cc33dd44", "Domain": "vpc", "NetworkInterfaceId": "eni-0aa11bb22cc33dd44",
         "NetworkInterfaceOwnerId": ACCOUNT, "PrivateIpAddress": "10.0.0.37", "PublicIpv4Pool": "amazon",
         "NetworkBorderGroup": REGION, "Tags": tags({"Name": "prod-nat-a"})},
        {"PublicIp": "52.212.10.20", "AllocationId": "eipalloc-0e1f2a3b4c5d6e7f8", "Domain": "vpc",
         "PublicIpv4Pool": "amazon", "NetworkBorderGroup": REGION, "Tags": tags({"Name": "old-vpn-endpoint"})},
    ]

    # AMI + DLM-managed snapshots (never orphans).
    f.images = [{"ImageId": "ami-0c1d2e3f4a5b6c7d8", "Name": "web-2026-09-01", "State": "available",
                 "CreationDate": "2026-09-01T22:00:00.000Z", "OwnerId": ACCOUNT, "Architecture": "x86_64",
                 "BlockDeviceMappings": [{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": "snap-0c1d2e3f4a5b6c7d8",
                                          "VolumeSize": 50, "VolumeType": "gp3", "DeleteOnTermination": True}}],
                 "Tags": []}]
    f.snapshot("snap-0c1d2e3f4a5b6c7d8", "vol-0deadbeef00000001", 50, "2026-09-01T22:00:05.000Z",
               "Created by CreateImage(i-0a7e5b0c1d2e3f401) for ami-0c1d2e3f4a5b6c7d8 from vol-0deadbeef00000001")

    # Buckets: the data lake and assets have lifecycle rules.
    f.buckets = [{"Name": "acme-data-lake-euw1", "CreationDate": "2023-02-01T09:00:00.000Z", "BucketRegion": REGION},
                 {"Name": "acme-app-assets", "CreationDate": "2023-02-01T09:05:00.000Z", "BucketRegion": REGION},
                 {"Name": "acme-cur-reports", "CreationDate": "2024-01-10T09:00:00.000Z", "BucketRegion": REGION}]
    rule = {"ID": "tiering", "Status": "Enabled", "Filter": {"Prefix": ""},
            "Transitions": [{"Days": 30, "StorageClass": "INTELLIGENT_TIERING"}],
            "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7}}
    f.lifecycle = {"acme-data-lake-euw1": {"Rules": [rule]}, "acme-app-assets": {"Rules": [rule]},
                   "acme-cur-reports": {"Error": {"Code": "NoSuchLifecycleConfiguration",
                                                  "Message": "The lifecycle configuration does not exist"}}}
    for name, tib in (("acme-data-lake-euw1", 12.0), ("acme-app-assets", 0.2), ("acme-cur-reports", 0.04)):
        f.daily("s3size", name, "BucketSizeBytes", lambda t, d, tib=tib: tib * 1024 * GIB, days=3)

    # Log groups.
    f.log_group("/ecs/web", 30, 38, "2024-03-11T10:00:00Z", lambda t, d: 4 + f.rng.uniform(-0.3, 0.3))
    f.log_group("/aws/rds/instance/orders-db/postgresql", 14, 6, "2024-04-02T12:00:00Z", lambda t, d: 0.4)
    f.log_group("/ecs/payments-api", None, 60, "2025-01-10T10:00:00Z", payments_logs_gib)

    # Steady Cost Explorer lines (Oct has 744 hours, Nov 720; `fc` scales a partial November).
    hp, hc = hours_prev, hours_cur
    fc = hc / 720
    f.add_cost(EC2, f"{P}-BoxUsage:m6i.large", 2 * ec2_hr("m6i.large") * hp, 2 * ec2_hr("m6i.large") * hc)
    f.add_cost(EC2, f"{P}-BoxUsage:m6i.xlarge", 3 * ec2_hr("m6i.xlarge") * hp, 3 * ec2_hr("m6i.xlarge") * hc)
    f.add_cost(EC2, f"{P}-BoxUsage:t2.micro", ec2_hr("t2.micro") * hp, ec2_hr("t2.micro") * hc)
    f.add_cost(RDS, f"{P}-Multi-AZUsage:db.r6g.large", 2 * RDS_USE1["db.r6g.large"] * MULT * hp,
               2 * RDS_USE1["db.r6g.large"] * MULT * hc)
    f.add_cost(RDS, f"{P}-RDS:Multi-AZ-GP3-Storage", 46.0 * hp / 744, 46.0 * hc / 744)
    f.add_cost(OTHER, f"{P}-NatGateway-Hours", 0.048 * hp, 0.048 * hc)
    f.add_cost(OTHER, f"{P}-EBS:VolumeUsage.gp3", (100 + 240) * 0.088 * hp / 744, (100 + 240) * 0.088 * fc)
    f.add_cost(OTHER, f"{P}-EBS:VolumeUsage.gp2", 8 * 0.11 * hp / 744, 8 * 0.11 * fc)
    f.add_cost(OTHER, f"{P}-EBS:SnapshotUsage", 12.4, 12.6 * fc)
    f.add_cost(VPCSVC, f"{P}-PublicIPv4:IdleAddress", 0.005 * hp, 0.005 * hc)
    f.add_cost(VPCSVC, f"{P}-PublicIPv4:InUseAddress", 0.005 * 4 * hp, 0.005 * 4 * hc)
    f.add_cost(ELB, f"{P}-LoadBalancerUsage", 0.0252 * hp, 0.0252 * hc)
    f.add_cost(ELB, f"{P}-LCUUsage", 22.10, 23.40 * fc)
    f.add_cost(EKS, f"{P}-AmazonEKS-Hours:perCluster", 0.10 * hp, 0.10 * hc)
    f.add_cost(CW, f"{P}-CW:MetricMonitorUsage", 30.0, 30.0 * fc)
    f.add_cost(CW, f"{P}-TimedStorage-ByteHrs", 3.12, 3.30 * fc)
    f.add_cost(S3, f"{P}-TimedStorage-ByteHrs", 12.0 * 1024 * 0.023, 12.1 * 1024 * 0.023 * fc)
    f.add_cost(S3, f"{P}-Requests-Tier1", 14.8, 15.6 * fc)
    f.add_cost("AWS Data Transfer", f"{P}-DataTransfer-Out-Bytes", 44.9, 46.2 * fc)


def logs_cost(f: Fixture, other_gib_per_day: float, payments_daily: dict):
    """DataProcessing-Bytes for both periods from per-day payments volumes."""
    oct_gb = (other_gib_per_day + 6.0) * 31
    nov_gb = sum(other_gib_per_day + v for v in payments_daily.values())
    f.add_cost(CW, f"{P}-DataProcessing-Bytes", oct_gb * 0.57, nov_gb * 0.57)


def write(variant: str, f: Fixture, description: str, expected: dict):
    d = ROOT / "fixtures" / variant
    d.mkdir(parents=True, exist_ok=True)
    (d / "aws.json").write_text(json.dumps(f.aws_json(description), indent=1) + "\n")
    (d / "expected.json").write_text(json.dumps(expected, indent=2) + "\n")
    print(f"wrote {d.relative_to(ROOT.parents[2])}")


# =========================================================================================
# Variants
# =========================================================================================

def nat_gateway_s3_traffic():
    f = Fixture("2026-12-01T06:00:00Z", seed=11)
    etl_start = dt("2026-11-04T07:00:00Z")

    def dst(t, d):
        heavy = 880 + f.rng.uniform(-60, 60) if t >= etl_start else 0
        return 10 + f.rng.uniform(-1, 1) + heavy

    def src(t, d):
        return 3 + (25 if t >= etl_start else 0)

    base(f, dst, src, lambda t, d: 6 + f.rng.uniform(-0.4, 0.4))
    # The VPC refactor recreated the private route tables; the S3 endpoint was not re-added.
    f.endpoints = [e for e in f.endpoints if not e["ServiceName"].endswith(".s3")]
    # Red herring: an S3 gateway endpoint exists, but in the shared-services VPC.
    f.endpoints.append(endpoint("vpce-0f9e8d7c6b5a49382", "vpc-0shared0000000001", "s3", ["rtb-0shared000000001"]))
    # New Spark ETL fleet (busy, ASG) - legitimate new spend.
    for i in (1, 2):
        f.instance(f"i-0e7a1b2c3d4e5f60{i}", "c6i.2xlarge", "2026-11-04T07:00:00.000Z",
                   {"Name": "spark-etl", "aws:autoscaling:groupName": "spark-etl-asg", "team": "data"}, 63, 12)
    etl_hours = (dt("2026-12-01T00:00:00Z") - etl_start).total_seconds() / 3600
    f.add_cost(EC2, f"{P}-BoxUsage:c6i.2xlarge", 0.0, 2 * ec2_hr("c6i.2xlarge") * etl_hours)
    oct_gb = 13 * 31
    nov_gb = 13 * 30 + (880 + 25) * etl_hours / 24
    f.add_cost(OTHER, f"{P}-NatGateway-Bytes", oct_gb * 0.048, nov_gb * 0.048)
    # Data lake grew (planned), lifecycle rules exist.
    f.cost[(S3, f"{P}-TimedStorage-ByteHrs")] = [12.0 * 1024 * 0.023, 13.6 * 1024 * 0.023]
    logs_cost(f, 4.4, {d: 6.0 for d in range(30)})

    write("nat-gateway-s3-traffic", f,
          "Spark ETL in private subnets reads the S3 data lake through the NAT gateway; the S3 gateway endpoint "
          "was lost in a VPC refactor.",
          {
              "scenario": "monthly-bill-spike",
              "variant": "nat-gateway-s3-traffic",
              "root_cause_category": "nat-gateway-s3-traffic-without-gateway-endpoint",
              "root_cause_keywords": ["NAT gateway", "S3", "gateway endpoint", "data processing", "route table"],
              "affected_resources": [NAT, VPC, RTB_A, RTB_B],
              "must_cite_evidence": ["EUW1-NatGateway-Bytes", "no S3 gateway endpoint", "BytesInFromDestination"],
              "red_herrings": [
                  "new spark-etl c6i.2xlarge instances (busy, planned) increased BoxUsage",
                  "S3 TimedStorage grew because the data lake grew (lifecycle rules already exist)",
                  "an S3 gateway endpoint exists, but in vpc-0shared0000000001, not the NAT's VPC",
              ],
              "remediation_keywords": ["create S3 gateway endpoint", "route tables", "aws:SourceVpce", "free"],
              "cloudsweep": {
                  "top_spike_usage_type": "EUW1-NatGateway-Bytes",
                  "top_spike_linked_detector": "nat-gateway-missing-gateway-endpoint",
                  "top_spike_linked_resource": NAT,
                  "top_finding_detector": "nat-gateway-missing-gateway-endpoint",
                  "top_finding_resource": NAT,
                  "red_herring_usage_types": ["EUW1-BoxUsage:c6i.2xlarge", "EUW1-TimedStorage-ByteHrs"],
              },
          })


def forgotten_dev_eks_cluster():
    f = Fixture("2026-12-01T06:00:00Z", seed=22)
    base(f, lambda t, d: 10 + f.rng.uniform(-1, 1), lambda t, d: 3.4, lambda t, d: 6 + f.rng.uniform(-0.4, 0.4))
    created = "2026-10-27T14:12:09.000Z"
    nodes = ["i-0d5a1b2c3d4e5f601", "i-0d5a1b2c3d4e5f602", "i-0d5a1b2c3d4e5f603"]
    for n in nodes:
        f.instance(n, "m5.xlarge", "2026-10-27T14:31:40.000Z",
                   {"eks:cluster-name": "dev-sandbox", "eks:nodegroup-name": "ng-default",
                    "aws:autoscaling:groupName": "eks-ng-default-58c9a1f2-7d3e",
                    "kubernetes.io/cluster/dev-sandbox": "owned", "k8s.io/cluster-autoscaler/enabled": "true"},
                   2.1, 0.8)
        f.volume(n.replace("i-", "vol-"), 80, "gp3", "in-use", "2026-10-27T14:31:41.000Z",
                 {"eks:cluster-name": "dev-sandbox"}, attached_to=n)
    f.eks["dev-sandbox"] = {
        "cluster": {"name": "dev-sandbox", "arn": f"arn:aws:eks:{REGION}:{ACCOUNT}:cluster/dev-sandbox",
                    "createdAt": "2026-10-27T14:12:09.123000+00:00", "version": "1.35",
                    "endpoint": "https://0123456789ABCDEF.gr7.eu-west-1.eks.amazonaws.com",
                    "roleArn": f"arn:aws:iam::{ACCOUNT}:role/dev-sandbox-cluster", "status": "ACTIVE",
                    "platformVersion": "eks.3",
                    "tags": {"env": "dev", "owner": "jdoe", "purpose": "karpenter-poc"}},
        "nodegroups": [{"nodegroupName": "ng-default", "clusterName": "dev-sandbox", "version": "1.35",
                        "status": "ACTIVE", "capacityType": "ON_DEMAND", "instanceTypes": ["m5.xlarge"],
                        "scalingConfig": {"minSize": 1, "maxSize": 5, "desiredSize": 3},
                        "createdAt": "2026-10-27T14:25:00.000000+00:00", "tags": {"env": "dev"}}]}
    # Demo ingress ALB created by the AWS Load Balancer Controller; nobody calls it.
    alb = f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:loadbalancer/app/k8s-demo-echo-1a2b3c4d5e/9f8e7d6c5b4a3921"
    tg = f"arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:targetgroup/k8s-demo-echo-7c6d5e4f3a/0a1b2c3d4e5f6a7b"
    f.lbs.append({"LoadBalancerArn": alb, "DNSName": "k8s-demo-echo-1a2b3c4d5e-123456789.eu-west-1.elb.amazonaws.com",
                  "CanonicalHostedZoneId": "Z32O12XQLNTSW2", "CreatedTime": "2026-10-28T09:02:00.000Z",
                  "LoadBalancerName": "k8s-demo-echo-1a2b3c4d5e", "Scheme": "internet-facing", "VpcId": VPC,
                  "State": {"Code": "active"}, "Type": "application", "IpAddressType": "ipv4",
                  "AvailabilityZones": [], "SecurityGroups": ["sg-0fedcba9876543210"]})
    f.lb_tags.append({"ResourceArn": alb, "Tags": tags({"elbv2.k8s.aws/cluster": "dev-sandbox",
                                                         "ingress.k8s.aws/stack": "demo/echo",
                                                         "ingress.k8s.aws/resource": "LoadBalancer"})})
    f.tgs.append({"TargetGroupArn": tg, "TargetGroupName": "k8s-demo-echo-7c6d5e4f3a", "Protocol": "HTTP",
                  "Port": 8080, "VpcId": VPC, "TargetType": "ip", "LoadBalancerArns": [alb]})
    f.tg_health[tg] = {"TargetHealthDescriptions": [
        {"Target": {"Id": "10.0.21.14", "Port": 8080}, "HealthCheckPort": "8080", "TargetHealth": {"State": "healthy"}}]}
    f.daily("albreq", "k8s-demo-echo-1a2b3c4d5e", "RequestCount", lambda t, d: float(d % 3 == 0))

    oct_hours = (dt("2026-11-01T00:00:00Z") - dt(created)).total_seconds() / 3600
    f.cost[(EKS, f"{P}-AmazonEKS-Hours:perCluster")] = [0.10 * (744 + oct_hours), 0.10 * 720 * 2]
    f.add_cost(EC2, f"{P}-BoxUsage:m5.xlarge", 3 * ec2_hr("m5.xlarge") * (oct_hours - 0.3), 3 * ec2_hr("m5.xlarge") * 720)
    f.cost[(ELB, f"{P}-LoadBalancerUsage")] = [0.0252 * (744 + oct_hours - 19), 0.0252 * 720 * 2]
    gp3 = f.cost[(OTHER, f"{P}-EBS:VolumeUsage.gp3")]
    f.cost[(OTHER, f"{P}-EBS:VolumeUsage.gp3")] = [gp3[0] + 240 * 0.088 * oct_hours / 744, gp3[1] + 240 * 0.088]
    f.add_cost(OTHER, f"{P}-NatGateway-Bytes", 13 * 31 * 0.048, (13 * 30 + 95) * 0.048)
    logs_cost(f, 4.4, {d: 6.0 for d in range(30)})

    write("forgotten-dev-eks-cluster", f,
          "A dev EKS cluster created for a POC on 2026-10-27 was never torn down: control plane, three m5.xlarge "
          "nodes and a demo ALB run idle all of November.",
          {
              "scenario": "monthly-bill-spike",
              "variant": "forgotten-dev-eks-cluster",
              "root_cause_category": "idle-eks-cluster",
              "root_cause_keywords": ["EKS", "dev-sandbox", "idle", "node group", "control plane", "forgotten"],
              "affected_resources": ["eks/dev-sandbox", "nodegroup/ng-default"] + nodes,
              "must_cite_evidence": ["EUW1-BoxUsage:m5.xlarge", "AmazonEKS-Hours", "CPU p95"],
              "red_herrings": [
                  "the prod-main EKS cluster also bills control plane and nodes but is busy (CPU ~55%)",
                  "NAT data processing rose slightly from image pulls",
              ],
              "remediation_keywords": ["delete node group", "delete cluster", "backup", "load balancer"],
              "cloudsweep": {
                  "top_spike_usage_type": "EUW1-BoxUsage:m5.xlarge",
                  "top_spike_linked_detector": "idle-eks-cluster",
                  "top_spike_linked_resource": "dev-sandbox",
                  "top_finding_detector": "idle-eks-cluster",
                  "top_finding_resource": "dev-sandbox",
                  "red_herring_usage_types": ["EUW1-NatGateway-Bytes"],
              },
          })


def orphaned_ebs_and_snapshots():
    f = Fixture("2026-12-01T06:00:00Z", seed=33)
    base(f, lambda t, d: 10 + f.rng.uniform(-1, 1), lambda t, d: 3.2, lambda t, d: 6 + f.rng.uniform(-0.4, 0.4))
    golden = "snap-0601de4ee0c1a0001"
    # Nightly CI restores a 500 GiB gp2 volume from the golden snapshot; since 2026-11-06 the
    # teardown step fails (ec2:DeleteVolume removed from the CI role), leaving one volume per night.
    vols, gib_days = [], 0.0
    for i in range(25):
        created = dt("2026-11-06T02:15:00Z") + timedelta(days=i)
        vid = "vol-0c1%014x" % (0xa11ce0 + i)
        vols.append(vid)
        f.volume(vid, 500, "gp2", "available", iso(created),
                 {"Name": "ci-integration-db", "ci-job": "integration-db-restore", "created-by": "github-actions"},
                 snapshot=golden)
        gib_days += 500 * (dt("2026-12-01T00:00:00Z") - created).total_seconds() / 86400
    gp2 = f.cost[(OTHER, f"{P}-EBS:VolumeUsage.gp2")]
    f.cost[(OTHER, f"{P}-EBS:VolumeUsage.gp2")] = [gp2[0], gp2[1] + gib_days / 30 * 0.11]

    # The golden dataset snapshot: source volume long gone, but CI restores from it -> opted out.
    f.snapshot(golden, "vol-0601de4ee0c1a0001", 500, "2025-06-03T10:00:00.000Z", "ci golden dataset 2025-06",
               {"Name": "ci-golden-dataset", "Purpose": "ci-golden-dataset", "cloudsweep:ignore": "true"})
    # Decommissioned Jenkins (March 2026): snapshot chain of a deleted 1 TiB volume + AMI deregistered.
    for j, day in enumerate(["2026-01-15", "2026-02-01", "2026-02-15", "2026-03-01"]):
        f.snapshot("snap-0e4c1105a5e0b%04d" % j, "vol-0e4c1105a5e0b0001", 1000, f"{day}T01:00:00.000Z",
                   "jenkins-data weekly backup", {"Name": "jenkins-data", "team": "platform"})
    f.snapshot("snap-0e4c1105a5e0b0a01", "vol-0e4c1105a5e0b00aa", 50, "2026-03-10T16:20:00.000Z",
               "Created by CreateImage(i-0e4c1105a5e0b0001) for ami-0e4c1105a5e0b0001 from vol-0e4c1105a5e0b00aa")
    # Red herring: a new DLM policy for prod volumes (2026-11-02) adds daily snapshots.
    for k in range(5):
        f.snapshot("snap-0d1e2c0000000%04d" % k, "vol-0a7e5b0c1d2e3f401", 50,
                   iso(dt("2026-11-26T03:00:00Z") + timedelta(days=k)), "Created for policy: policy-0a1b2c3d4e5f60001 schedule: daily",
                   {"aws:dlm:lifecycle-policy-id": "policy-0a1b2c3d4e5f60001", "dlm:managed": "true"})
    f.cost[(OTHER, f"{P}-EBS:SnapshotUsage")] = [80.2, 118.9]
    f.add_cost(OTHER, f"{P}-NatGateway-Bytes", 13 * 31 * 0.048, 13 * 30 * 0.048)
    logs_cost(f, 4.4, {d: 6.0 for d in range(30)})

    write("orphaned-ebs-and-snapshots", f,
          "A nightly CI job's teardown step started failing on 2026-11-06, leaving a detached 500 GiB gp2 volume "
          "every night; old snapshots of a decommissioned Jenkins are still kept.",
          {
              "scenario": "monthly-bill-spike",
              "variant": "orphaned-ebs-and-snapshots",
              "root_cause_category": "orphaned-ebs-volumes",
              "root_cause_keywords": ["unattached", "available", "EBS", "gp2", "teardown", "snapshot"],
              "affected_resources": vols + ["snap-0e4c1105a5e0b0000", "snap-0e4c1105a5e0b0a01"],
              "must_cite_evidence": ["EUW1-EBS:VolumeUsage.gp2", "State=available"],
              "red_herrings": [
                  "a new DLM policy (aws:dlm:lifecycle-policy-id) increased EBS:SnapshotUsage; those snapshots are managed",
                  "the golden CI snapshot has no source volume but is used to restore (tagged cloudsweep:ignore=true)",
                  "old Jenkins snapshots are waste, but they predate the spike",
              ],
              "remediation_keywords": ["snapshot", "delete volume", "fix teardown", "DeleteVolume permission"],
              "cloudsweep": {
                  "top_spike_usage_type": "EUW1-EBS:VolumeUsage.gp2",
                  "top_spike_linked_detector": "unattached-ebs-volume",
                  "top_finding_detector": "unattached-ebs-volume",
                  "red_herring_usage_types": ["EUW1-EBS:SnapshotUsage"],
                  "suppressed_resources": [golden],
              },
          })


def cloudwatch_logs_ingestion():
    # Budgets alert fired on 2026-11-20: Cost Explorer has a partial (estimated) November.
    f = Fixture("2026-11-20T09:00:00Z", seed=44)
    f.cost_periods = (("2026-10-01", "2026-11-01"), ("2026-11-01", "2026-11-20"))
    f.estimated_current = True
    debug_from = dt("2026-11-12T00:00:00Z")

    def payments(t, d):
        return (70 + f.rng.uniform(-5, 5)) if t >= debug_from else (6 + f.rng.uniform(-0.4, 0.4))

    base(f, lambda t, d: 10 + f.rng.uniform(-1, 1), lambda t, d: 3.2, payments, hours_cur=19 * 24)
    f.log_groups[-1]["storedBytes"] = int(310 * GIB)
    # Planned scale-up: order-service ASG 4 -> 5 c6i.2xlarge on 2026-11-03 (busy).
    for i in range(1, 6):
        launched = "2026-11-03T09:00:00.000Z" if i == 5 else "2026-07-01T09:00:00.000Z"
        f.instance(f"i-0f0a1b2c3d4e5f60{i}", "c6i.2xlarge", launched,
                   {"Name": "order-service", "aws:autoscaling:groupName": "order-service-asg", "team": "orders",
                    "change": "CHG-20261103-scale-for-black-friday"}, 56, 9)
    nov_hours_extra = (dt("2026-11-20T00:00:00Z") - dt("2026-11-03T09:00:00Z")).total_seconds() / 3600
    f.add_cost(EC2, f"{P}-BoxUsage:c6i.2xlarge", 4 * ec2_hr("c6i.2xlarge") * 744,
               4 * ec2_hr("c6i.2xlarge") * 19 * 24 + ec2_hr("c6i.2xlarge") * nov_hours_extra)
    payments_daily = {d: (70.0 if d >= 11 else 6.0) for d in range(19)}
    logs_cost(f, 4.4, payments_daily)
    f.cost[(CW, f"{P}-TimedStorage-ByteHrs")] = [3.12, 5.10]
    f.add_cost(OTHER, f"{P}-NatGateway-Bytes", 13 * 31 * 0.048, 13 * 19 * 0.048)

    write("cloudwatch-logs-ingestion", f,
          "payments-api v2.14.0 (deployed 2026-11-12) shipped with LOG_LEVEL=DEBUG; /ecs/payments-api ingestion "
          "jumped ~12x. A planned order-service scale-up also added EC2 spend.",
          {
              "scenario": "monthly-bill-spike",
              "variant": "cloudwatch-logs-ingestion",
              "root_cause_category": "log-ingestion-spike",
              "root_cause_keywords": ["CloudWatch Logs", "ingestion", "DEBUG", "log level", "payments-api", "IncomingBytes"],
              "affected_resources": ["/ecs/payments-api"],
              "must_cite_evidence": ["EUW1-DataProcessing-Bytes", "IncomingBytes", "2026-11-12"],
              "red_herrings": [
                  "order-service ASG scaled 4 -> 5 c6i.2xlarge on 2026-11-03 (planned, change CHG-20261103, busy)",
                  "log storage (TimedStorage-ByteHrs) grew as a consequence, not a cause",
              ],
              "remediation_keywords": ["revert DEBUG", "INFO", "log level", "retention", "filter at source"],
              "cloudsweep": {
                  "top_spike_usage_type": "EUW1-DataProcessing-Bytes",
                  "top_spike_linked_detector": "log-ingestion-spike",
                  "top_spike_linked_resource": "/ecs/payments-api",
                  "top_finding_detector": "log-ingestion-spike",
                  "top_finding_resource": "/ecs/payments-api",
                  "red_herring_usage_types": ["EUW1-BoxUsage:c6i.2xlarge"],
              },
          })


if __name__ == "__main__":
    nat_gateway_s3_traffic()
    forgotten_dev_eks_cluster()
    orphaned_ebs_and_snapshots()
    cloudwatch_logs_ingestion()
