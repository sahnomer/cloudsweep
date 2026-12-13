#!/usr/bin/env python3
"""Generate scenarios/cost/kms-and-support-charges fixtures (aws.json + expected.json).

Three variants of "a usage line that is not compute grew": KMS requests from an SSE-KMS
bucket that lost its Bucket Key, EKS clusters that drifted into extended support, and KMS
requests from an application (no bucket to blame). Responses use the shapes the AWS CLI
prints, keyed "service:Operation" (see scenarios/SCHEMA.md and the conventions in
cloudsweep-core/src/inventory/fixture.rs). Metric ids are deliberately NOT cloudsweep's own
query ids for the KMS/S3-request series: those are matched by Label, as a recording from
another tool would be.

Deterministic: re-running produces identical files.

    python3 scripts/gen_kms_support_fixtures.py   # from the cloudsweep/ directory
"""

from __future__ import annotations

import json
import random
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "scenarios" / "cost" / "kms-and-support-charges"
ACCOUNT = "123456789012"
KMS_PER_REQ = 0.03 / 10_000


def dt(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def iso(d: datetime) -> str:
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def iso_eks(d: datetime) -> str:
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+00:00")


def mid(prefix: str, resource: str) -> str:
    return prefix + "_" + re.sub(r"[^A-Za-z0-9]", "_", resource)


def tags(d: dict) -> list:
    return [{"Key": k, "Value": v} for k, v in d.items()]


def ce(periods, lines) -> dict:
    """lines: {(service, usage_type): (amount_p0, amount_p1, unit, qty_per_dollar or None)}"""
    results = []
    for i, (start, end) in enumerate(periods):
        groups = []
        for (svc, usage), vals in lines.items():
            amount = vals[i]
            if amount <= 0:
                continue
            groups.append({
                "Keys": [svc, usage],
                "Metrics": {
                    "UnblendedCost": {"Amount": f"{amount:.10f}", "Unit": "USD"},
                },
            })
        results.append({
            "TimePeriod": {"Start": start, "End": end},
            "Total": {},
            "Groups": groups,
            "Estimated": False,
        })
    return {
        "GroupDefinitions": [{"Type": "DIMENSION", "Key": "SERVICE"},
                             {"Type": "DIMENSION", "Key": "USAGE_TYPE"}],
        "ResultsByTime": results,
        "DimensionValueAttributes": [],
    }


def daily_series(rng, start: datetime, days: int, fn, jitter=0.04):
    ts, vals = [], []
    for i in range(days):
        day = start + timedelta(days=i)
        ts.append(iso(day))
        vals.append(round(fn(day) * (1 + rng.uniform(-jitter, jitter))))
    return ts, vals


def trail_event(name, source, when, user_arn, user_name, params, resources, region, agent,
                event_id):
    record = {
        "eventVersion": "1.10",
        "userIdentity": {
            "type": "AssumedRole",
            "principalId": f"AROAEXAMPLE7SSO:{user_name}",
            "arn": user_arn,
            "accountId": ACCOUNT,
            "sessionContext": {
                "sessionIssuer": {"type": "Role", "principalId": "AROAEXAMPLE7SSO",
                                  "arn": f"arn:aws:iam::{ACCOUNT}:role/{user_name}",
                                  "accountId": ACCOUNT, "userName": user_name},
                "attributes": {"creationDate": iso(when - timedelta(minutes=9)),
                               "mfaAuthenticated": "true"},
            },
        },
        "eventTime": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": source,
        "eventName": name,
        "awsRegion": region,
        "sourceIPAddress": "198.51.100.23",
        "userAgent": agent,
        "requestParameters": params,
        "responseElements": None,
        "requestID": event_id[:16].upper().replace("-", ""),
        "eventID": event_id,
        "readOnly": False,
        "resources": [{"accountId": ACCOUNT, "type": t, "ARN": a} for t, a in resources],
        "eventType": "AwsApiCall",
        "managementEvent": True,
        "recipientAccountId": ACCOUNT,
        "eventCategory": "Management",
    }
    return {
        "EventId": event_id,
        "EventName": name,
        "ReadOnly": "false",
        "AccessKeyId": "ASIAEXAMPLE7SSOKEY01",
        "EventTime": iso(when),
        "EventSource": source,
        "Username": user_name,
        "Resources": [{"ResourceType": t, "ResourceName": a} for t, a in resources],
        "CloudTrailEvent": json.dumps(record, separators=(",", ":")),
    }


def write(variant: str, aws: dict, expected: dict):
    d = ROOT / "fixtures" / variant
    d.mkdir(parents=True, exist_ok=True)
    (d / "aws.json").write_text(json.dumps(aws, indent=1) + "\n")
    (d / "expected.json").write_text(json.dumps(expected, indent=2) + "\n")
    print(f"wrote {d.relative_to(ROOT.parents[2])}")


# ---------------------------------------------------------------------------------------------
# Variant 1: SSE-KMS bucket key dropped by a manual re-encryption (us-east-1)
# ---------------------------------------------------------------------------------------------

def sse_kms_bucket_key_dropped():
    rng = random.Random(4101)
    region = "us-east-1"
    captured = dt("2026-11-02T07:00:00Z")
    change = dt("2026-10-14T10:05:31Z")
    key_thumbs = f"arn:aws:kms:{region}:{ACCOUNT}:key/5d0c7a41-2e6b-4c8e-9f13-7b4a2c9e1d07"
    key_archive = f"arn:aws:kms:{region}:{ACCOUNT}:key/0b9e3f52-8c1d-4a7e-b2f4-61d8e0a9c3b5"
    key_gold = f"arn:aws:kms:{region}:{ACCOUNT}:key/e47a1c90-3b5d-4f2a-8e6c-9d1b0f7a2e48"

    buckets = [
        ("example-media-originals", "2023-05-09T08:12:00.000Z"),
        ("example-media-thumbs", "2023-05-09T08:14:00.000Z"),
        ("example-audit-archive", "2022-01-17T16:40:00.000Z"),
        ("example-datalake-gold", "2024-08-21T11:02:00.000Z"),
        ("example-web-static", "2021-11-03T09:00:00.000Z"),
    ]
    enc = {
        "example-media-originals": {"ServerSideEncryptionConfiguration": {"Rules": [
            {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
             "BucketKeyEnabled": False}]}},
        # Re-applied with `aws s3api put-bucket-encryption` and no BucketKeyEnabled field.
        "example-media-thumbs": {"ServerSideEncryptionConfiguration": {"Rules": [
            {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms",
                                                    "KMSMasterKeyID": key_thumbs}}]}},
        # Cold archive: SSE-KMS without a Bucket Key, but almost no requests.
        "example-audit-archive": {"ServerSideEncryptionConfiguration": {"Rules": [
            {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms",
                                                    "KMSMasterKeyID": key_archive},
             "BucketKeyEnabled": False}]}},
        "example-datalake-gold": {"ServerSideEncryptionConfiguration": {"Rules": [
            {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms",
                                                    "KMSMasterKeyID": key_gold},
             "BucketKeyEnabled": True}]}},
        "example-web-static": {"ServerSideEncryptionConfiguration": {"Rules": [
            {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
             "BucketKeyEnabled": False}]}},
    }
    lifecycle = {
        "example-media-originals": {"Rules": [{"ID": "tier-originals", "Status": "Enabled",
                                               "Filter": {}, "Transitions": [
                                                   {"Days": 30, "StorageClass": "INTELLIGENT_TIERING"}]}]},
        "example-media-thumbs": {"Rules": [{"ID": "expire-old-thumbs", "Status": "Enabled",
                                            "Filter": {"Prefix": "v1/"},
                                            "Expiration": {"Days": 365}}]},
        "example-audit-archive": {"Rules": [{"ID": "glacier", "Status": "Enabled", "Filter": {},
                                             "Transitions": [{"Days": 0, "StorageClass": "GLACIER_IR"}]}]},
        "example-datalake-gold": {"Rules": [{"ID": "abort-mpu", "Status": "Enabled", "Filter": {},
                                             "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 7}}]},
        "example-web-static": {"Error": {"Code": "NoSuchLifecycleConfiguration",
                                         "Message": "The lifecycle configuration does not exist"}},
    }

    # KMS calls per day: ~1.0M Decrypt before (datalake readers, Secrets Manager, archive),
    # +9.4M/day once every thumbnail GET needs its own kms:Decrypt.
    series_start = dt("2026-09-03T00:00:00Z")
    days = 60
    cutover = dt("2026-10-14T00:00:00Z")

    def decrypt(day):
        base = 1.0e6
        if day < cutover:
            return base
        if day.date() == cutover.date():
            return base + 9.1e6 * (14 / 24)
        weekend = 0.85 if day.weekday() >= 5 else 1.0
        return base + 9.1e6 * weekend

    def gdk(day):
        base = 70_000
        if day < cutover:
            return base
        return base + 260_000 * ((14 / 24) if day.date() == cutover.date() else 1.0)

    ts, dec = daily_series(rng, series_start, days, decrypt)
    _, gen = daily_series(rng, series_start, days, gdk)
    _, size_static = daily_series(rng, series_start, 3, lambda d: 41 * 1024**3, jitter=0.0)

    def calls(start, end):
        s = 0.0
        for t, a, b in zip(ts, dec, gen):
            if dt(t) >= dt(start) and dt(t) < dt(end):
                s += a + b
        return s

    # The series starts on Sep 3: assume Sep 1-2 looked like the baseline.
    sep_calls = calls("2026-09-01T00:00:00Z", "2026-10-01T00:00:00Z") + 2 * 1.07e6
    oct_calls = calls("2026-10-01T00:00:00Z", "2026-11-01T00:00:00Z")
    kms_sep, kms_oct = sep_calls * KMS_PER_REQ, oct_calls * KMS_PER_REQ

    events = [
        trail_event(
            "PutBucketEncryption", "s3.amazonaws.com", change,
            f"arn:aws:sts::{ACCOUNT}:assumed-role/AWSReservedSSO_PlatformAdmin_4f1c2a/alice@example.com",
            "AWSReservedSSO_PlatformAdmin_4f1c2a",
            {"bucketName": "example-media-thumbs", "Host": "example-media-thumbs.s3.us-east-1.amazonaws.com",
             "encryption": "", "ServerSideEncryptionConfiguration": {
                 "xmlns": "http://s3.amazonaws.com/doc/2006-03-01/",
                 "Rule": {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms",
                                                                 "KMSMasterKeyID": key_thumbs}}}},
            [("AWS::S3::Bucket", "arn:aws:s3:::example-media-thumbs")], region,
            "aws-cli/2.22.4 md/awscrt#0.23.4 ua/2.0 os/macos#24.6.0 md/arch#arm64 lang/python#3.12.8 md/pyimpl#CPython cfg/retry-mode#standard md/installer#source md/prompt#off md/command#s3api.put-bucket-encryption",
            "8a4f2c61-0d3e-4b7a-9c15-2e6f8d1a7b30"),
        trail_event(
            "PutBucketLifecycle", "s3.amazonaws.com", dt("2026-10-20T13:22:09Z"),
            f"arn:aws:sts::{ACCOUNT}:assumed-role/terraform-deployer/terraform",
            "terraform-deployer",
            {"bucketName": "example-media-originals", "Host": "example-media-originals.s3.us-east-1.amazonaws.com",
             "lifecycle": ""},
            [("AWS::S3::Bucket", "arn:aws:s3:::example-media-originals")], region,
            "APN/1.0 HashiCorp/1.0 Terraform/1.9.8 terraform-provider-aws/5.82.2 aws-sdk-go-v2/1.32.8",
            "1f7c9e24-6a0b-4d3f-8e52-c4b9a7d06e11"),
        trail_event(
            "CreateKey", "kms.amazonaws.com", dt("2026-10-20T13:20:41Z"),
            f"arn:aws:sts::{ACCOUNT}:assumed-role/terraform-deployer/terraform",
            "terraform-deployer",
            {"description": "payments-api envelope key", "keyUsage": "ENCRYPT_DECRYPT",
             "keySpec": "SYMMETRIC_DEFAULT", "origin": "AWS_KMS", "multiRegion": False},
            [], region,
            "APN/1.0 HashiCorp/1.0 Terraform/1.9.8 terraform-provider-aws/5.82.2 aws-sdk-go-v2/1.32.8",
            "c2b8e5a1-93d4-4f60-a7e2-58d1f0b4c9a6"),
    ]

    aws = {
        "_meta": {
            "account_id": ACCOUNT, "region": region, "captured_at": iso(captured),
            "description": "October vs September bill, us-east-1. Generated by cloudsweep/scripts/gen_kms_support_fixtures.py.",
        },
        "sts:GetCallerIdentity": {"UserId": "AROAEXAMPLEREADONLY:cloudsweep", "Account": ACCOUNT,
                                  "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/finops-readonly/cloudsweep"},
        "s3:ListBuckets": {
            "Buckets": [{"Name": n, "CreationDate": c, "BucketRegion": region} for n, c in buckets],
            "Owner": {"DisplayName": "example-prod", "ID": "b1d6f0e3a9c2477e8f5a1c3e9d7b2f4a6c8e0d1b3f5a7c9e1d3b5f7a9c1e3d5f"},
        },
        "s3:GetBucketEncryption": enc,
        "s3:GetBucketLifecycleConfiguration": lifecycle,
        "cloudwatch:GetMetricData": {
            "MetricDataResults": [
                {"Id": "m_kms_decrypt", "Label": "AWS/Usage CallCount KMS Decrypt",
                 "Timestamps": ts, "Values": dec, "StatusCode": "Complete"},
                {"Id": "m_kms_gdk", "Label": "AWS/Usage CallCount KMS GenerateDataKey",
                 "Timestamps": ts, "Values": gen, "StatusCode": "Complete"},
                {"Id": mid("s3size", "example-web-static"), "Label": "BucketSizeBytes",
                 "Timestamps": [iso(captured - timedelta(days=3 - i)) for i in range(3)],
                 "Values": size_static, "StatusCode": "Complete"},
            ],
            "Messages": [],
        },
        "cloudtrail:LookupEvents": {"Events": sorted(events, key=lambda e: e["EventTime"], reverse=True)},
        "ce:GetCostAndUsage": ce(
            (("2026-09-01", "2026-10-01"), ("2026-10-01", "2026-11-01")),
            {
                ("AWS Key Management Service", "KMS-Requests"): (kms_sep, kms_oct),
                ("AWS Key Management Service", "KMS-Keys"): (6.0, 7.0),
                ("AWS Secrets Manager", "AWSSecretsManager-Secrets"): (32.0, 38.8),
                ("Amazon Simple Storage Service", "TimedStorage-ByteHrs"): (820.1, 846.3),
                ("Amazon Simple Storage Service", "Requests-Tier2"): (51.2, 52.04),
                ("Amazon Simple Storage Service", "Requests-Tier1"): (22.0, 22.4),
                ("Amazon Elastic Compute Cloud - Compute", "BoxUsage:c7g.xlarge"): (704.06, 846.98),
                ("Amazon CloudFront", "US-DataTransfer-Out-Bytes"): (140.0, 151.0),
                ("AmazonCloudWatch", "CW:MetricMonitorUsage"): (18.0, 18.3),
            },
        ),
    }
    expected = {
        "scenario": "kms-and-support-charges",
        "variant": "sse-kms-bucket-key-dropped",
        "root_cause_category": "s3-sse-kms-without-bucket-key",
        "root_cause_keywords": ["KMS", "SSE-KMS", "Bucket Key", "BucketKeyEnabled", "Decrypt",
                                "example-media-thumbs"],
        "affected_resources": ["example-media-thumbs"],
        "must_cite_evidence": [
            f"KMS-Requests ${kms_sep:,.0f} -> ${kms_oct:,.0f} while S3 Requests-Tier2 is flat",
            "example-media-thumbs default encryption aws:kms with no BucketKeyEnabled",
            "PutBucketEncryption by alice@example.com (AWS CLI) on 2026-10-14",
            "AWS/Usage KMS Decrypt CallCount ~1M/day -> ~10M/day from 2026-10-14",
        ],
        "red_herrings": [
            "example-audit-archive is SSE-KMS without a Bucket Key, but cold (no request growth)",
            "example-datalake-gold uses SSE-KMS with BucketKeyEnabled true",
            "KMS-Keys +$1 (a new payments-api key)",
            "c7g.xlarge growth (planned scale-up) and Secrets Manager growth",
        ],
        "remediation_keywords": ["enable S3 Bucket Key", "BucketKeyEnabled true",
                                 "put-bucket-encryption", "copy objects in place"],
        "cloudsweep": {
            "top_spike_usage_type": "KMS-Requests",
            "top_spike_linked_detector": "s3-sse-kms-without-bucket-key",
            "top_spike_linked_resource": "example-media-thumbs",
            "top_spike_attribution": "explained",
            "top_finding_detector": "s3-sse-kms-without-bucket-key",
            "top_finding_resource": "example-media-thumbs",
            "red_herring_usage_types": ["KMS-Keys", "AWSSecretsManager-Secrets",
                                        "BoxUsage:c7g.xlarge", "Requests-Tier2"],
            "no_finding_resources": ["example-datalake-gold", "example-media-originals",
                                     "example-web-static"],
        },
    }
    write("sse-kms-bucket-key-dropped", aws, expected)


# ---------------------------------------------------------------------------------------------
# Variant 2: EKS clusters entered extended support (us-west-2, no DescribeClusterVersions)
# ---------------------------------------------------------------------------------------------

def eks_entered_extended_support():
    rng = random.Random(4102)
    region, P = "us-west-2", "USW2"
    captured = dt("2026-01-03T06:30:00Z")
    eks_svc = "Amazon Elastic Container Service for Kubernetes"
    ec2_svc = "Amazon Elastic Compute Cloud - Compute"
    clusters = {
        # name: (version, created, supportType, env, nodegroup, instance type, node count)
        "prod-core": ("1.33", "2025-06-20T09:15:00", "STANDARD", "prod", "ng-core", "m6i.xlarge", 3),
        "payments-staging": ("1.31", "2024-10-08T14:02:00", "EXTENDED", "staging", "ng-payments", "m6i.large", 2),
        "ml-batch": ("1.29", "2024-03-01T10:30:00", "EXTENDED", "prod", "ng-batch", "r6i.xlarge", 2),
    }
    hourly = {"m6i.xlarge": 0.192, "m6i.large": 0.096, "r6i.xlarge": 0.252, "c7i.2xlarge": 0.357}

    describe, list_ng, describe_ng, fargate = {}, {}, {}, {}
    instances, volumes, metrics = [], [], []
    n = 0
    for name, (ver, created, support, env, ng, itype, count) in clusters.items():
        describe[name] = {"cluster": {
            "name": name,
            "arn": f"arn:aws:eks:{region}:{ACCOUNT}:cluster/{name}",
            "createdAt": created + ".000000+00:00",
            "version": ver,
            "endpoint": f"https://{(name.upper().replace('-', '') + '0' * 32)[:32]}.gr7.{region}.eks.amazonaws.com",
            "roleArn": f"arn:aws:iam::{ACCOUNT}:role/{name}-cluster",
            "resourcesVpcConfig": {"subnetIds": ["subnet-0c11aa22bb33cc401", "subnet-0c11aa22bb33cc402"],
                                   "securityGroupIds": [], "vpcId": "vpc-0c11aa22bb33cc400",
                                   "endpointPublicAccess": False, "endpointPrivateAccess": True},
            "kubernetesNetworkConfig": {"serviceIpv4Cidr": "172.20.0.0/16", "ipFamily": "ipv4"},
            "status": "ACTIVE",
            "platformVersion": "eks.12",
            "tags": {"env": env, "team": "platform" if name != "ml-batch" else "ml"},
            "upgradePolicy": {"supportType": support},
            "accessConfig": {"authenticationMode": "API"},
        }}
        list_ng[name] = {"nodegroups": [ng]}
        fargate[name] = {"fargateProfileNames": []}
        describe_ng[f"{name}/{ng}"] = {"nodegroup": {
            "nodegroupName": ng, "clusterName": name, "version": ver, "status": "ACTIVE",
            "capacityType": "ON_DEMAND", "instanceTypes": [itype],
            "scalingConfig": {"minSize": count, "maxSize": count + 2, "desiredSize": count},
            "tags": {"env": env},
        }}
        for _ in range(count):
            n += 1
            iid = f"i-0d{n:03d}e5f6a7b8c9d0e"[:19]
            vid = f"vol-0d{n:03d}e5f6a7b8c9d0e"[:21]
            launch = dt("2025-11-10T03:00:00Z") + timedelta(hours=n)
            instances.append(_instance(iid, itype, launch, region, {
                "eks:cluster-name": name, "eks:nodegroup-name": ng,
                f"kubernetes.io/cluster/{name}": "owned",
                "aws:autoscaling:groupName": f"eks-{ng}-a1b2c3",
                "Name": f"{name}-{ng}"}))
            volumes.append(_volume(vid, iid, 80, launch, region))
            metrics.append(_cpu(rng, iid, captured, 38 + 6 * (n % 3)))
    # Planned, busy search indexer launched 2025-12-03 (red herring).
    instances.append(_instance("i-0e7f8a9b0c1d2e3f4", "c7i.2xlarge", dt("2025-12-03T09:41:00Z"), region,
                               {"Name": "search-indexer-1", "project": "search", "env": "prod",
                                "change": "CHG-20251202"}))
    volumes.append(_volume("vol-0e7f8a9b0c1d2e3f4", "i-0e7f8a9b0c1d2e3f4", 200, dt("2025-12-03T09:41:00Z"), region))
    metrics.append(_cpu(rng, "i-0e7f8a9b0c1d2e3f4", captured, 61))

    # Cost Explorer (Nov 2025: 30 days, Dec 2025: 31 days). 1.31 left standard support on
    # 2025-11-26: payments-staging billed 5 days of extended support in November, all of
    # December. ml-batch (1.29) has been in extended support since 2025-03-23.
    ext_nov = (720 + 5 * 24) * 0.50
    ext_dec = (744 + 744) * 0.50
    lines = {
        (eks_svc, f"{P}-AmazonEKS-Hours:perCluster"): (3 * 720 * 0.10, 3 * 744 * 0.10),
        (eks_svc, f"{P}-AmazonEKS-Hours:extendedSupport"): (ext_nov, ext_dec),
        (ec2_svc, f"{P}-BoxUsage:m6i.xlarge"): (3 * 720 * hourly["m6i.xlarge"], 3 * 744 * hourly["m6i.xlarge"]),
        (ec2_svc, f"{P}-BoxUsage:m6i.large"): (2 * 720 * hourly["m6i.large"], 2 * 744 * hourly["m6i.large"]),
        (ec2_svc, f"{P}-BoxUsage:r6i.xlarge"): (2 * 720 * hourly["r6i.xlarge"], 2 * 744 * hourly["r6i.xlarge"]),
        (ec2_svc, f"{P}-BoxUsage:c7i.2xlarge"): (0.0, (29 * 24 - 9) * hourly["c7i.2xlarge"]),
        ("EC2 - Other", f"{P}-EBS:VolumeUsage.gp3"): (61.6, 79.2),
        ("EC2 - Other", f"{P}-NatGateway-Hours"): (64.8, 66.96),
        ("EC2 - Other", f"{P}-NatGateway-Bytes"): (38.1, 40.3),
        ("AWS Data Transfer", f"{P}-DataTransfer-Regional-Bytes"): (88.0, 110.4),
        ("Amazon Simple Storage Service", f"{P}-TimedStorage-ByteHrs"): (212.0, 216.5),
    }
    aws = {
        "_meta": {
            "account_id": ACCOUNT, "region": region, "captured_at": iso(captured),
            "description": "December vs November 2025 bill, us-west-2. eks:DescribeClusterVersions was not permitted for this role. Generated by cloudsweep/scripts/gen_kms_support_fixtures.py.",
        },
        "sts:GetCallerIdentity": {"UserId": "AROAEXAMPLEREADONLY:cloudsweep", "Account": ACCOUNT,
                                  "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/finops-readonly/cloudsweep"},
        "eks:ListClusters": {"clusters": list(clusters)},
        "eks:DescribeCluster": describe,
        "eks:ListNodegroups": list_ng,
        "eks:DescribeNodegroup": describe_ng,
        "eks:ListFargateProfiles": fargate,
        "ec2:DescribeInstances": {"Reservations": [
            {"ReservationId": f"r-0{i:016x}", "OwnerId": ACCOUNT, "Instances": [inst]}
            for i, inst in enumerate(instances)]},
        "ec2:DescribeVolumes": {"Volumes": volumes},
        "cloudwatch:GetMetricData": {"MetricDataResults": metrics, "Messages": []},
        "ce:GetCostAndUsage": ce((("2025-11-01", "2025-12-01"), ("2025-12-01", "2026-01-01")), lines),
    }
    expected = {
        "scenario": "kms-and-support-charges",
        "variant": "eks-entered-extended-support",
        "root_cause_category": "eks-extended-support",
        "root_cause_keywords": ["extended support", "1.31", "payments-staging", "upgrade",
                                "upgradePolicy"],
        "affected_resources": ["payments-staging", "ml-batch"],
        "must_cite_evidence": [
            f"{P}-AmazonEKS-Hours:extendedSupport ${ext_nov:,.0f} -> ${ext_dec:,.0f}",
            "payments-staging runs 1.31, whose standard support ended 2025-11-26",
            "upgradePolicy.supportType EXTENDED on payments-staging and ml-batch",
        ],
        "red_herrings": [
            "ml-batch (1.29) has paid extended support since 2025-03 -- waste, but already in November's bill",
            "new c7i.2xlarge search-indexer (planned, busy)",
            "every hourly line is ~3% higher because December has 31 days",
            "DataTransfer-Regional-Bytes growth",
        ],
        "remediation_keywords": ["upgrade to 1.32", "upgrade control plane", "supportType STANDARD"],
        "cloudsweep": {
            "top_spike_usage_type": f"{P}-AmazonEKS-Hours:extendedSupport",
            "top_spike_linked_detector": "eks-extended-support",
            "top_spike_linked_resource": "payments-staging",
            "top_spike_attribution": "explained",
            "top_finding_detector": "eks-extended-support",
            "red_herring_usage_types": [f"{P}-BoxUsage:c7i.2xlarge",
                                        f"{P}-DataTransfer-Regional-Bytes"],
            "no_finding_resources": ["prod-core"],
        },
    }
    write("eks-entered-extended-support", aws, expected)


def _instance(iid, itype, launch, region, tag_map):
    return {
        "InstanceId": iid, "InstanceType": itype, "ImageId": "ami-0a1b2c3d4e5f60718",
        "LaunchTime": iso(launch), "State": {"Code": 16, "Name": "running"},
        "Placement": {"AvailabilityZone": region + "a", "Tenancy": "default"},
        "PrivateIpAddress": "10.40.12.7", "SubnetId": "subnet-0c11aa22bb33cc401",
        "VpcId": "vpc-0c11aa22bb33cc400",
        "Architecture": "x86_64", "PlatformDetails": "Linux/UNIX",
        "Tags": tags(tag_map),
    }


def _volume(vid, iid, size, created, region):
    return {
        "Attachments": [{"AttachTime": iso(created), "Device": "/dev/xvda", "InstanceId": iid,
                         "State": "attached", "VolumeId": vid, "DeleteOnTermination": True}],
        "AvailabilityZone": region + "a", "CreateTime": iso(created), "Encrypted": True,
        "Size": size, "SnapshotId": "snap-0a1b2c3d4e5f60718", "State": "in-use", "VolumeId": vid,
        "Iops": 3000, "VolumeType": "gp3", "Throughput": 125, "MultiAttachEnabled": False,
    }


def _cpu(rng, iid, captured, level):
    start = captured - timedelta(days=14)
    ts, vals = [], []
    for h in range(14 * 24):
        t = start + timedelta(hours=h)
        diurnal = 1.0 + 0.35 * (1 if 8 <= t.hour <= 20 else -1)
        ts.append(iso(t))
        vals.append(round(max(1.0, level * diurnal + rng.uniform(-4, 4)), 2))
    return {"Id": mid("ec2cpu", iid), "Label": "CPUUtilization", "Timestamps": ts, "Values": vals,
            "StatusCode": "Complete"}


# ---------------------------------------------------------------------------------------------
# Variant 3: KMS requests from an application; every SSE-KMS bucket has a Bucket Key
# ---------------------------------------------------------------------------------------------

def kms_calls_from_application():
    rng = random.Random(4103)
    region, P = "eu-central-1", "EUC1"
    captured = dt("2026-08-02T05:00:00Z")
    key = f"arn:aws:kms:{region}:{ACCOUNT}:key/9a2e6c1f-4b7d-4e08-a3c5-d1f6b8e2a074"
    buckets = [("example-orders-events", "2024-02-14T10:00:00.000Z"),
               ("example-invoices-pdf", "2023-09-01T12:30:00.000Z")]
    enc = {b: {"ServerSideEncryptionConfiguration": {"Rules": [
        {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": key},
         "BucketKeyEnabled": True}]}} for b, _ in buckets}
    lifecycle = {b: {"Rules": [{"ID": "tier", "Status": "Enabled", "Filter": {},
                                "Transitions": [{"Days": 30, "StorageClass": "INTELLIGENT_TIERING"}]}]}
                 for b, _ in buckets}
    # A new order-signing Lambda calls kms:Decrypt on every invocation from 2026-07-08:
    # ~7.5M extra Decrypt calls/day. July: 24 days at the new rate.
    kms_jun = 30 * 0.45e6 * KMS_PER_REQ
    kms_jul = (31 * 0.45e6 + 24 * 7.5e6) * KMS_PER_REQ
    addresses = [
        {"PublicIp": "203.0.113.77", "AllocationId": "eipalloc-0f1e2d3c4b5a69788",
         "Domain": "vpc", "PublicIpv4Pool": "amazon", "NetworkBorderGroup": region,
         "Tags": tags({"Name": "legacy-vpn", "owner": "netops"})},
        {"PublicIp": "203.0.113.12", "AllocationId": "eipalloc-0a1b2c3d4e5f60789",
         "AssociationId": "eipassoc-0a1b2c3d4e5f60789", "InstanceId": "i-0b2c3d4e5f6a7b8c9",
         "NetworkInterfaceId": "eni-0a1b2c3d4e5f60789", "PrivateIpAddress": "10.20.1.15",
         "Domain": "vpc", "PublicIpv4Pool": "amazon", "NetworkBorderGroup": region,
         "Tags": tags({"Name": "bastion"})},
    ]
    aws = {
        "_meta": {
            "account_id": ACCOUNT, "region": region, "captured_at": iso(captured),
            "description": "July vs June bill, eu-central-1. Generated by cloudsweep/scripts/gen_kms_support_fixtures.py.",
        },
        "sts:GetCallerIdentity": {"UserId": "AROAEXAMPLEREADONLY:cloudsweep", "Account": ACCOUNT,
                                  "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/finops-readonly/cloudsweep"},
        "s3:ListBuckets": {"Buckets": [{"Name": n, "CreationDate": c, "BucketRegion": region}
                                       for n, c in buckets],
                           "Owner": {"DisplayName": "example-prod", "ID": "c3e5f7a9b1d3f5a7c9e1b3d5f7a9c1e3b5d7f9a1c3e5b7d9f1a3c5e7b9d1f3a5"}},
        "s3:GetBucketEncryption": enc,
        "s3:GetBucketLifecycleConfiguration": lifecycle,
        "ec2:DescribeAddresses": {"Addresses": addresses},
        "ce:GetCostAndUsage": ce(
            (("2026-06-01", "2026-07-01"), ("2026-07-01", "2026-08-01")),
            {
                ("AWS Key Management Service", f"{P}-KMS-Requests"): (kms_jun, kms_jul),
                ("AWS Key Management Service", f"{P}-KMS-Keys"): (3.0, 3.0),
                ("AWS Lambda", f"{P}-Lambda-GB-Second"): (118.0, 171.5),
                ("AWS Lambda", f"{P}-Request"): (9.6, 12.9),
                ("Amazon Simple Storage Service", f"{P}-Requests-Tier1"): (41.0, 44.6),
                ("Amazon Simple Storage Service", f"{P}-TimedStorage-ByteHrs"): (390.2, 398.7),
                ("Amazon Virtual Private Cloud", f"{P}-PublicIPv4:IdleAddress"): (3.6, 3.72),
                ("Amazon Virtual Private Cloud", f"{P}-PublicIPv4:InUseAddress"): (3.6, 3.72),
            },
        ),
    }
    expected = {
        "scenario": "kms-and-support-charges",
        "variant": "kms-calls-from-application",
        "root_cause_category": "kms-direct-api-calls-without-data-key-caching",
        "category_not_in_tool_vocabulary": True,
        "root_cause_keywords": ["KMS", "Decrypt", "Lambda", "data key caching", "unexplained"],
        "affected_resources": ["order-signing Lambda (not in the inventory)"],
        "must_cite_evidence": [
            f"{P}-KMS-Requests ${kms_jun:,.0f} -> ${kms_jul:,.0f}",
            "every SSE-KMS bucket already has BucketKeyEnabled true",
        ],
        "red_herrings": [
            "SSE-KMS buckets (Bucket Keys enabled) must not be blamed",
            "an idle Elastic IP (legacy-vpn) is waste, but its cost is flat",
        ],
        "remediation_keywords": ["cache data keys", "AWS Encryption SDK caching", "CloudTrail kms Decrypt by caller"],
        "cloudsweep": {
            "top_spike_usage_type": f"{P}-KMS-Requests",
            "top_spike_attribution": "no_waste_found",
            "top_spike_hint_contains": "CallCount",
            "top_finding_detector": "unassociated-elastic-ip",
            "top_finding_is_root_cause": False,
            "red_herring_usage_types": [f"{P}-Requests-Tier1", f"{P}-PublicIPv4:IdleAddress"],
            "no_finding_resources": ["example-orders-events", "example-invoices-pdf"],
        },
    }
    write("kms-calls-from-application", aws, expected)


if __name__ == "__main__":
    sse_kms_bucket_key_dropped()
    eks_entered_extended_support()
    kms_calls_from_application()
