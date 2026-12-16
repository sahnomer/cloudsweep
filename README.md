# cloudsweep

**Find the money your AWS account is burning, explain why the bill went up, and get a remediation
plan you can review before anything changes.**

cloudsweep is a read-only AWS FinOps CLI written in Rust. It does three things:

1. **Scans for waste.** It runs 15 detectors and ranks every finding by estimated monthly savings. Each finding comes with evidence, a confidence level and a risk level.
2. **Explains bill spikes.** It compares two Cost Explorer periods, ranks the usage types that grew, links each one to the waste findings billed on it, and says how much of the increase that waste accounts for: all of it, part of it (with the amount), or none (the waste was already in the baseline). A usage type no detector covers is reported as **unexplained**, with a hint on where to look, never as "organic growth".
3. **Writes a plan, never runs it.** `plan` produces a bash script that is dry-run by default. Destructive steps take a snapshot or AMI first. Resources owned by Terraform, CloudFormation, CDK, Pulumi, eksctl or Kubernetes controllers get their commands commented out, plus notes on what to change in code.

cloudsweep **never deletes anything**. It only calls `Describe*`, `List*` and `Get*` APIs.

## One symptom, many root causes

"The bill went up" is a single symptom with many possible causes:

- a missing S3 gateway endpoint;
- a forgotten EKS cluster;
- a CI job leaking volumes;
- someone shipping `LOG_LEVEL=DEBUG`.

Most of the month-over-month growth is often legitimate, so a useful tool has to separate the cause from the red herrings.

cloudsweep handles this with **detectors as plugins**. Each detector does three jobs:

- recognizes one root cause;
- prices it;
- tags its finding with the Cost Explorer usage families it would show up in (`CostDriver`).

The spike explainer joins those tags against the CE deltas and estimates how much of each delta the linked waste explains:

- Each finding states its monthly amount on the usage type and, when known, **when that cost started** (`cost_since`): the end of EKS standard support for the cluster's version, the CloudTrail `PutBucketEncryption` that dropped a Bucket Key, the day log ingestion jumped, or resource creation.
- The explained part is the waste billed in the current period minus the waste already billed in the baseline period, capped by the delta.
- The bill itself is evidence: waste cannot exceed what the line billed. If the waste we would place in the baseline is more than the baseline line held (beyond a 10% price-table tolerance), the difference is waste that **grew** (another cluster entered extended support, more hours, a price change) and it counts.
- Outcomes: `explained`, `partial` (with the amount), `predates` (already fully billed in the baseline), `no_waste_found` (detectors that cover the usage type found nothing), `no_detector` (unexplained; a hint table for common usage types such as KMS-Requests, NatGateway-Bytes, DataTransfer, CloudWatch Logs, EKS extendedSupport, Public IPv4, Config and GuardDuty says where to look).

```
Bill +$356 ($4,606.16 -> $4,962.60) between 2026-03-01 and 2026-04-01
 #  Delta  Usage type                            Category              Linked finding
 1  +$276  EUW1-AmazonEKS-Hours:extendedSupport  EKS extended support  eks-extended-support: data-platform
 2  +$91   EUW1-BoxUsage:m7g.xlarge              EC2 instance hours    - (no waste found)
 3  +$53   EUW1-DataTransfer-Regional-Bytes      Data transfer         - (unexplained: no detector)
  1. +$276 EUW1-AmazonEKS-Hours:extendedSupport in eu-west-1 -> EKS cluster data-platform on Kubernetes 1.32 pays
     extended support: $365.00/mo extra; new in this window: data-platform, staging-main; 1 older finding(s) were already billed
  2. +$91 EUW1-BoxUsage:m7g.xlarge in eu-west-1 (EC2 instance hours): not explained: ec2-rightsizing, old-generation-instance,
     idle-eks-cluster found no waste; organic growth, a planned change, or a cause these detectors do not check
  3. +$53 EUW1-DataTransfer-Regional-Bytes in eu-west-1 (Data transfer): unexplained: no detector covers EUW1-DataTransfer-Regional-Bytes
Where to look (drivers no finding explains):
  3. EUW1-DataTransfer-Regional-Bytes: Cross-AZ data transfer: Chatty services or replicas across AZs (Kafka, Elasticsearch,
     databases), cross-zone load balancing, NAT in another AZ. Check VPC Flow Logs by AZ pair or CUR line items by resource.
```

## Architecture

```mermaid
flowchart LR
    subgraph sources["AwsInventory trait"]
        live["LiveInventory<br/>(aws-sdk-rust, read-only,<br/>paginated, multi-region,<br/>assume-role profiles)"]
        fixture["FixtureInventory<br/>(aws.json keyed<br/>service:Operation)"]
    end
    live --> collect
    fixture --> collect
    collect["collect()<br/>regions in parallel,<br/>failures become warnings"] --> inv[("Inventory snapshot<br/>resources + CloudWatch<br/>metrics + CE costs")]

    subgraph pricing["PricingProvider trait"]
        table["PriceTable<br/>versioned JSON, dated"]
        overlay["OverlayPricing<br/>AWS Pricing API<br/>(EC2/RDS, optional)"]
    end

    inv --> engine
    pricing --> engine
    subgraph engine["Scanner"]
        registry["DetectorRegistry<br/>15 x Detector plugins"] --> iac["IaC ownership<br/>from tags"] --> ignore["ignore rules<br/>tag + config"]
    end
    engine --> report[("ScanReport")]
    inv -- "CE periods" --> spike["Spike explainer<br/>CE deltas x CostDrivers"]
    report --> spike
    spike --> report
    report --> render["table / json /<br/>markdown / csv"]
    report --> plan["plan<br/>remediation.sh (dry-run)<br/>remediation-iac.md"]
```

The workspace has three crates:

| Crate | Purpose |
|---|---|
| `cloudsweep-core` | All logic: domain model, fixture inventory, detectors, pricing, spike explainer, renderers, plan generator. It has no AWS SDK dependency and is fully testable offline. |
| `cloudsweep-aws` | `LiveInventory`: aws-sdk-rust clients that map SDK types into the core model, plus the Pricing API overlay. |
| `cloudsweep-cli` | The `cloudsweep` binary. The `live` feature (on by default) pulls in `cloudsweep-aws`. Build with `--no-default-features` for a fixture-only binary that has no SDK at all. |

Detectors run synchronously over a normalized `Inventory` snapshot. That makes them pure functions: fast, deterministic and trivial to unit test. All I/O sits behind `AwsInventory`, which uses native async traits.

## Quickstart

Build (Rust 1.94.1+):

```bash
cargo build --release
```

**Offline, against a recorded scenario.** This needs no AWS account:

```bash
./target/release/cloudsweep scan  --fixture scenarios/cost/monthly-bill-spike/fixtures/nat-gateway-s3-traffic/aws.json
./target/release/cloudsweep spike --fixture scenarios/cost/monthly-bill-spike/fixtures/cloudwatch-logs-ingestion/aws.json
./target/release/cloudsweep plan  --fixture scenarios/cost/monthly-bill-spike/fixtures/orphaned-ebs-and-snapshots/aws.json --out-dir ./plan
```

**Live, read-only:**

```bash
# one account, the profile's default region
cloudsweep scan --profile finops-readonly

# several accounts (assume-role profiles), chosen regions, markdown report
cloudsweep scan --profile prod --profile staging --regions eu-west-1,us-east-1 -f markdown -o report.md

# every enabled region, exact EC2/RDS prices from the Pricing API, no Cost Explorer calls
cloudsweep scan --profile prod --all-regions --pricing-api --no-cost-explorer

# CI gate: exit 2 if more than $500/month of waste is found
cloudsweep scan --profile prod --fail-above 500
```

**Plan from a saved report.** This avoids rescanning:

```bash
cloudsweep scan --profile prod -f json -o report.json
cloudsweep plan --report report.json --out-dir ./plan
less plan/remediation.sh plan/remediation-iac.md
bash plan/remediation.sh                      # dry run: prints every command
ONLY=1,4 DRY_RUN=0 bash plan/remediation.sh   # execute selected steps, confirming each
```

Other commands:

- `cloudsweep detectors` lists the detectors.
- `cloudsweep prices` shows the price table version and its date.

### Minimal IAM policy

cloudsweep needs only the read-only actions below. Attach this policy to the role behind your profile. For multiple accounts, use one role per account and assume-role profiles in `~/.aws/config`.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudsweepReadOnly",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "ec2:DescribeRegions",
        "ec2:DescribeInstances",
        "ec2:DescribeVolumes",
        "ec2:DescribeSnapshots",
        "ec2:DescribeImages",
        "ec2:DescribeAddresses",
        "ec2:DescribeNatGateways",
        "ec2:DescribeVpcEndpoints",
        "ec2:DescribeRouteTables",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeTags",
        "elasticloadbalancing:DescribeTargetGroups",
        "elasticloadbalancing:DescribeTargetHealth",
        "rds:DescribeDBInstances",
        "eks:ListClusters",
        "eks:DescribeCluster",
        "eks:ListNodegroups",
        "eks:DescribeNodegroup",
        "eks:ListFargateProfiles",
        "eks:DescribeClusterVersions",
        "logs:DescribeLogGroups",
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation",
        "s3:GetLifecycleConfiguration",
        "s3:GetEncryptionConfiguration",
        "cloudwatch:GetMetricData",
        "ce:GetCostAndUsage",
        "pricing:GetProducts"
      ],
      "Resource": "*"
    }
  ]
}
```

If an action is denied, that part of the scan is skipped and listed under warnings. The rest of the scan still runs. `ce:GetCostAndUsage` is only needed for the spike analysis, and `pricing:GetProducts` only for `--pricing-api`.

### What a scan costs

Most `Describe*`/`List*` calls are free. Two APIs are not:

- **Cost Explorer**: $0.01 per `GetCostAndUsage` request. A scan makes one request plus one per extra page, usually 1 to 3. `--no-cost-explorer` skips it and turns off the spike analysis.
- **CloudWatch `GetMetricData`**: about $0.01 per 1,000 metrics requested. cloudsweep batches up to 500 queries per call and only requests metrics a detector needs (CPU, connections, LB requests, NAT bytes, log `IncomingBytes`, bucket size). A 500-resource account typically costs a few cents.

## Detectors

| Id | Root cause | Key evidence | Remediation in plan |
|---|---|---|---|
| `unattached-ebs-volume` | EBS volume in `available` state | state, age, size/type | snapshot, wait, delete |
| `gp2-to-gp3` | gp2 volume that is ~20% cheaper as gp3 | size, equivalent IOPS/throughput | `modify-volume` in place |
| `orphaned-ebs-snapshot` | snapshot whose volume or AMI is gone; skips AMI-backing, AWS Backup and DLM snapshots | chain position (full vs incremental estimate) | delete (or archive) |
| `unassociated-elastic-ip` | Elastic IP not attached ($3.65/mo public IPv4) | empty association/ENI | release |
| `idle-load-balancer` | ALB/NLB with no targets or ~0 requests | targets, 14-day RequestCount / NewFlowCount | back up listeners, delete |
| `ec2-rightsizing` | idle or oversized instance; skips ASG and EKS members | CPU p95 and peak (CloudWatch `Maximum`) over 14 days | AMI then stop, or resize (Graviton target) |
| `rds-rightsizing` | DB with 0 connections, or low average **and** low peak CPU | DatabaseConnections, CPU p95 and peak | stop, or modify class |
| `old-generation-instance` | t2/m4/c4/r4 and similar previous-generation families | price of the current-generation equivalent | change type / class |
| `nat-gateway-missing-gateway-endpoint` | NAT gateway carrying heavy traffic in a VPC with no free S3/DynamoDB gateway endpoint | NAT bytes, route tables, endpoints | `create-vpc-endpoint` on the NAT route tables |
| `idle-eks-cluster` | empty or idle cluster (control plane, nodes, node volumes) | node CPU p95 and peak, age, `env` tag | back up, delete node groups, then the cluster |
| `eks-extended-support` | Kubernetes version billed at extended-support rates ($0.60/h) | `upgradePolicy.supportType`, `DescribeClusterVersions` end of standard support (or the price table's version calendar), date the surcharge started | upgrade (manual) |
| `log-ingestion-spike` | log group whose daily ingestion jumped above its own baseline | IncomingBytes baseline vs recent, jump date | find the change (manual) |
| `log-group-infinite-retention` | "Never expire" log group with large storage | storedBytes, age | `put-retention-policy` |
| `s3-no-lifecycle` | large bucket with no lifecycle rules | BucketSizeBytes, lifecycle status | lifecycle rule (Intelligent-Tiering + MPU cleanup) |
| `s3-sse-kms-without-bucket-key` | SSE-KMS bucket with `BucketKeyEnabled` false or absent: one KMS request per object GET/PUT | `GetBucketEncryption`; request volume from S3 request metrics, else the AWS/Usage KMS `CallCount` step (matched to the bucket's CloudTrail `PutBucketEncryption`), else the CE `KMS-Requests` line (low confidence), else unquantified | `put-bucket-encryption` with `BucketKeyEnabled: true` |

### Writing a detector

```rust
use cloudsweep_core::detectors::{DetectContext, Detector, DetectorRegistry};
use cloudsweep_core::finding::Finding;
use cloudsweep_core::{Config, Scanner};

#[derive(Debug)]
struct UntaggedVolumes;

impl Detector for UntaggedVolumes {
    fn id(&self) -> &'static str { "untagged-volume" }
    fn summary(&self) -> &'static str { "Volumes without an owner tag" }
    fn detect(&self, ctx: &DetectContext<'_>) -> Vec<Finding> {
        // ctx.inventory, ctx.pricing, ctx.thresholds, ctx.metric(..), ctx.age_days(..)
        Vec::new()
    }
}

let mut registry = DetectorRegistry::builtin();
registry.register(UntaggedVolumes);
let scanner = Scanner::with_registry(registry, Config::default());
```

Use `FindingBuilder` to attach evidence, costs, confidence and risk, `Action`s for the plan, and `CostDriver`s so the spike explainer can link the finding. Set `CostDriver::amount` when a finding bills on several usage types, `cost_since` when you know when the cost started, and override `Detector::covers` so the explainer can tell "found nothing" from "never looked".

### Idle means a low peak, not a low average

A database that serves a nightly batch or a few bursts an hour has an hourly *average* CPU close to
zero. An early run against a real account showed that judging by the average alone calls such
databases idle. cloudsweep therefore also requests the CloudWatch `Maximum` statistic:

- **idle** needs a low p95 *and* a peak below `cpu_idle_peak` (default 20%);
- a **smaller size** needs a peak below `cpu_oversized_peak` (default 50%);
- when no peak was measured (for example an older fixture), the finding is capped at
  *medium* confidence and its evidence says so.

## Pricing

Prices come from `crates/cloudsweep-core/data/price-table.json`, which is embedded in the binary:

- it is versioned (`2026.12`) and dated (`as_of 2026-12-01`);
- it is **approximate on purpose**;
- it covers us-east-1, us-east-2, us-west-2, eu-west-1 and eu-central-1;
- it excludes Savings Plans, RIs, EDP discounts, free tier and taxes.
- it carries an EKS version calendar (end of standard support per Kubernetes minor version), evaluated at scan time and used when `eks:DescribeClusterVersions` is not available.

Every report states which table it used. Other price sources:

- `--price-table` loads your own copy.
- `--pricing-api` overlays exact on-demand EC2/RDS prices for the types found in the inventory (`pricing:GetProducts`, which is free).
- Scanning a region the table does not cover produces a warning instead of silently wrong numbers.

## Configuration and ignore rules

You can opt out in either of two ways:

- **Per resource**, by tag: `cloudsweep:ignore=true` skips all detectors, and `cloudsweep:ignore=gp2-to-gp3,ec2-rightsizing` skips only those.
- **Centrally**, in `cloudsweep.toml` (see `cloudsweep.example.toml`). You can match resource ids or names with `*` globs, tags (glob values), detectors, accounts or regions, and tune every threshold.

Suppressed findings are counted in the report and listed in the JSON with the reason, so ignore rules stay auditable. Unknown config keys are rejected, so a typo fails loudly instead of being ignored.

## Plan safety

The plan is designed to be reviewed in a pull request:

- **Dry run by default.** `DRY_RUN=1` unless you set `DRY_RUN=0`.
- **Per-step confirmation.** `ONLY=` selects steps, and `ASSUME_YES=1` is required to skip prompts.
- **Account check.** Each step verifies `sts get-caller-identity` before running against an account.
- **Backups first.** Volumes are snapshotted (and the snapshot awaited) before deletion. Instances get an AMI before stopping. Load balancer listeners and EKS cluster definitions are saved as JSON.
- **One action per resource.** Alternative remediations are listed as comments. An x86 to Graviton move is never done as an in-place resize.
- **IaC-owned resources are not touched.** Their commands are commented out, and `remediation-iac.md` explains what to change in Terraform, CloudFormation, CDK, Pulumi, eksctl or the Kubernetes manifest.

## Scenarios covered

The fixtures live in [`scenarios/cost/monthly-bill-spike`](scenarios/cost/monthly-bill-spike/scenario.yaml) and [`scenarios/cost/kms-and-support-charges`](scenarios/cost/kms-and-support-charges/scenario.yaml) (generated by `scripts/gen_kms_support_fixtures.py`), in the shared scenario format described in [`scenarios/SCHEMA.md`](scenarios/SCHEMA.md):

- they are recorded-style AWS API responses with consistent CloudWatch series and CE lines;
- they are generated deterministically by `scripts/gen_bill_spike_fixtures.py`.

| Variant | Root cause cloudsweep must find | Red herring it must not blame |
|---|---|---|
| `nat-gateway-s3-traffic` | ETL traffic to S3 goes through the NAT because the S3 gateway endpoint was lost in a VPC refactor (+$1,160 NatGateway-Bytes) | new busy ETL instances; S3 storage growth; an S3 endpoint in another VPC |
| `forgotten-dev-eks-cluster` | idle `dev-sandbox` cluster: control plane, 3 x m5.xlarge at ~3% CPU, demo ALB | busy `prod-main` cluster |
| `orphaned-ebs-and-snapshots` | CI teardown broke and leaves a 500 GiB gp2 volume every night (25 volumes) | DLM snapshot growth; old Jenkins snapshots (waste, but they predate the spike); golden snapshot tagged `cloudsweep:ignore` |
| `cloudwatch-logs-ingestion` | `/ecs/payments-api` ingestion up ~11x after a DEBUG deploy, on a partial, estimated month compared at run rate | planned order-service scale-up (+1 c6i.2xlarge) |
| `sse-kms-bucket-key-dropped` (us-east-1) | thumbnails bucket re-encrypted with the AWS CLI without `BucketKeyEnabled`; KMS Decrypt ~1M -> ~10M/day | cold SSE-KMS archive without a Bucket Key; Bucket-Key-enabled data lake; KMS-Keys +$1 |
| `eks-entered-extended-support` (us-west-2) | `payments-staging` on 1.31 past 2025-11-26 (no `DescribeClusterVersions` permission: calendar fallback) | `ml-batch` already in extended support all of the baseline; planned c7i indexer; 31-day month |
| `kms-calls-from-application` (eu-central-1) | KMS requests from a Lambda (outside the inventory): must be reported as not explained, with a hint | Bucket-Key-enabled SSE-KMS buckets; an idle EIP |

`crates/cloudsweep-core/tests/scenarios.rs` runs the full pipeline on every variant and asserts the following against `expected.json`:

- the top spike driver and its linked detector/resource;
- the top finding;
- that red-herring usage types are not attributed;
- that ignore rules hold;
- that the generated plan is dry-run by default, parses with `bash -n`, and never deletes a volume without a snapshot.

**How much this proves.** The fixtures were written by the same author as the detectors, so passing
them is a regression test, not a measure of accuracy. On the two bill-increase cases of a separate
blind held-out set (not included in this repo) cloudsweep found neither cause: it reported the
driver as "unexplained: no detector" instead of blaming something else.

## Development

```bash
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test                      # unit, scenario and CLI end-to-end tests; no AWS access
python3 scripts/gen_bill_spike_fixtures.py   # regenerate scenario fixtures
```

Tests never call AWS: they use fixtures in real response shapes, plus SDK conversion unit tests.

## Roadmap

The following are stubbed or not yet implemented:

- **Classic Load Balancers (ELB v1)**, idle NAT gateways, ECS/Fargate, Lambda, DynamoDB, ElastiCache, OpenSearch and Redshift detectors.
- **Exact NAT traffic split.** The S3/DynamoDB share of NAT traffic is an assumption (`nat_s3_share`, default 0.5). Reading VPC Flow Logs would make it exact.
- **CUR / Athena backend** for resource-level costs, instead of usage-type-level Cost Explorer data. **LINKED_ACCOUNT grouping** for organizations: today, CE data is attributed to the scanning account.
- **Commitments.** Savings Plans and RI coverage and utilization are not modelled, and savings assume on-demand prices.
- **Memory-aware rightsizing.** This needs CloudWatch agent metrics; today only CPU is used, and that is flagged in each finding.
- **Pricing API overlay** covers EC2 and RDS only. EBS, NAT, logs and the rest still come from the table. Refreshing the table itself is manual.
- **S3 access analysis** (Storage Lens / access logs) to measure the cold share instead of assuming `s3_cold_share`.
- **Fargate profile costs** in `idle-eks-cluster`: profiles are counted but not priced.
- **Live CloudTrail.** `LookupEvents` change dates are read from fixtures (`cloudtrail:LookupEvents` or a sibling `cloudtrail.jsonl`) only; the live inventory does not call CloudTrail yet, so live scans date a Bucket Key change from the KMS `CallCount` step instead.
- **Usage-billed waste with no start date** (NAT bytes, log storage) is credited only for the growth of its share of the line (`w * delta / after`), a deliberately conservative estimate.
- **Plan execution reports** (before/after cost verification).

## License

[MIT](LICENSE)
