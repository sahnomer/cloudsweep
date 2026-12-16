//! Normalised, provider-agnostic inventory model.
//!
//! Both inventory sources (the live aws-sdk-rust implementation and the JSON fixture
//! loader) map AWS responses into these types, so detectors never see SDK types and
//! can be unit-tested with plain structs.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

/// Resource tags (`Key` -> `Value`), ordered for deterministic output.
pub type Tags = BTreeMap<String, String>;

/// EBS volume type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VolumeType {
    Gp2,
    Gp3,
    Io1,
    Io2,
    St1,
    Sc1,
    Standard,
    #[serde(other)]
    Other,
}

impl VolumeType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gp2 => "gp2",
            Self::Gp3 => "gp3",
            Self::Io1 => "io1",
            Self::Io2 => "io2",
            Self::St1 => "st1",
            Self::Sc1 => "sc1",
            Self::Standard => "standard",
            Self::Other => "other",
        }
    }
}

impl FromStr for VolumeType {
    type Err = std::convert::Infallible;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "gp2" => Self::Gp2,
            "gp3" => Self::Gp3,
            "io1" => Self::Io1,
            "io2" => Self::Io2,
            "st1" => Self::St1,
            "sc1" => Self::Sc1,
            "standard" => Self::Standard,
            _ => Self::Other,
        })
    }
}

impl fmt::Display for VolumeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Volume {
    pub account_id: String,
    pub region: String,
    pub volume_id: String,
    pub availability_zone: String,
    pub volume_type: VolumeType,
    pub size_gib: u32,
    pub iops: Option<u32>,
    pub throughput: Option<u32>,
    pub state: String,
    pub create_time: Option<DateTime<Utc>>,
    pub attached_instance_ids: Vec<String>,
    pub snapshot_id: Option<String>,
    pub tags: Tags,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub account_id: String,
    pub region: String,
    pub snapshot_id: String,
    /// Source volume. AWS reports `vol-ffffffff` for copied snapshots.
    pub volume_id: Option<String>,
    pub volume_size_gib: u32,
    pub start_time: Option<DateTime<Utc>>,
    pub description: String,
    pub state: String,
    pub storage_tier: Option<String>,
    pub tags: Tags,
}

impl Snapshot {
    /// AMI id parsed from the description EC2 writes for `CreateImage` snapshots:
    /// `Created by CreateImage(i-0abc) for ami-0123 from vol-0456`.
    pub fn created_for_ami(&self) -> Option<&str> {
        let idx = self.description.find(" for ami-")?;
        let rest = &self.description[idx + 5..];
        let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
        Some(&rest[..end])
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Image {
    pub account_id: String,
    pub region: String,
    pub image_id: String,
    pub name: Option<String>,
    pub state: String,
    pub snapshot_ids: Vec<String>,
    pub tags: Tags,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Address {
    pub account_id: String,
    pub region: String,
    pub allocation_id: Option<String>,
    pub public_ip: String,
    pub association_id: Option<String>,
    pub instance_id: Option<String>,
    pub network_interface_id: Option<String>,
    pub domain: Option<String>,
    pub tags: Tags,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Instance {
    pub account_id: String,
    pub region: String,
    pub instance_id: String,
    pub instance_type: String,
    pub state: String,
    pub launch_time: Option<DateTime<Utc>>,
    pub architecture: Option<String>,
    pub platform_details: Option<String>,
    pub vpc_id: Option<String>,
    pub tags: Tags,
}

impl Instance {
    /// EKS cluster this instance is a worker node of, if any.
    pub fn eks_cluster(&self) -> Option<&str> {
        if let Some(name) = self.tags.get("eks:cluster-name") {
            return Some(name);
        }
        self.tags
            .keys()
            .find_map(|k| k.strip_prefix("kubernetes.io/cluster/"))
    }

    /// Auto Scaling group membership.
    pub fn autoscaling_group(&self) -> Option<&str> {
        self.tags
            .get("aws:autoscaling:groupName")
            .map(String::as_str)
    }

    pub fn name(&self) -> Option<&str> {
        self.tags.get("Name").map(String::as_str)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NatGateway {
    pub account_id: String,
    pub region: String,
    pub nat_gateway_id: String,
    pub vpc_id: String,
    pub subnet_id: Option<String>,
    pub state: String,
    pub connectivity_type: Option<String>,
    pub create_time: Option<DateTime<Utc>>,
    pub tags: Tags,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VpcEndpoint {
    pub account_id: String,
    pub region: String,
    pub vpc_endpoint_id: String,
    pub vpc_id: String,
    pub service_name: String,
    /// `Gateway`, `Interface`, `GatewayLoadBalancer`, ...
    pub endpoint_type: String,
    pub state: String,
    pub route_table_ids: Vec<String>,
    pub tags: Tags,
}

impl VpcEndpoint {
    /// `com.amazonaws.eu-west-1.s3` -> `s3`.
    pub fn service_suffix(&self) -> &str {
        self.service_name.rsplit('.').next().unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Route {
    pub destination_cidr_block: Option<String>,
    pub destination_prefix_list_id: Option<String>,
    pub gateway_id: Option<String>,
    pub nat_gateway_id: Option<String>,
    pub state: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteTable {
    pub account_id: String,
    pub region: String,
    pub route_table_id: String,
    pub vpc_id: String,
    pub routes: Vec<Route>,
    pub associated_subnet_ids: Vec<String>,
    pub is_main: bool,
    pub tags: Tags,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadBalancer {
    pub account_id: String,
    pub region: String,
    pub arn: String,
    pub name: String,
    /// `application`, `network` or `gateway`.
    pub lb_type: String,
    pub scheme: Option<String>,
    pub state: String,
    pub created_time: Option<DateTime<Utc>>,
    pub vpc_id: Option<String>,
    pub dns_name: Option<String>,
    pub tags: Tags,
}

impl LoadBalancer {
    /// CloudWatch `LoadBalancer` dimension value: `app/<name>/<id>` (the ARN suffix).
    pub fn metric_dimension(&self) -> &str {
        self.arn
            .split_once(":loadbalancer/")
            .map(|(_, s)| s)
            .unwrap_or(&self.arn)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetGroup {
    pub account_id: String,
    pub region: String,
    pub arn: String,
    pub name: String,
    pub load_balancer_arns: Vec<String>,
    pub target_type: Option<String>,
    pub registered_targets: u32,
    pub healthy_targets: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DbInstance {
    pub account_id: String,
    pub region: String,
    pub db_instance_identifier: String,
    pub arn: Option<String>,
    pub class: String,
    pub engine: String,
    pub engine_version: Option<String>,
    pub multi_az: bool,
    pub status: String,
    pub allocated_storage_gib: u32,
    pub storage_type: Option<String>,
    pub create_time: Option<DateTime<Utc>>,
    pub tags: Tags,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EksNodegroup {
    pub name: String,
    pub status: String,
    pub instance_types: Vec<String>,
    pub capacity_type: Option<String>,
    pub desired_size: u32,
    pub min_size: u32,
    pub max_size: u32,
    pub tags: Tags,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EksCluster {
    pub account_id: String,
    pub region: String,
    pub name: String,
    pub arn: Option<String>,
    pub version: Option<String>,
    pub status: String,
    pub created_at: Option<DateTime<Utc>>,
    pub tags: Tags,
    pub nodegroups: Vec<EksNodegroup>,
    pub fargate_profiles: Vec<String>,
    /// `upgradePolicy.supportType` (`STANDARD` or `EXTENDED`), when reported.
    pub support_type: Option<String>,
    /// Lifecycle of the cluster's Kubernetes version from `eks:DescribeClusterVersions`.
    pub version_lifecycle: Option<EksVersionLifecycle>,
}

/// One `clusterVersions[]` entry of `eks:DescribeClusterVersions`, reduced to billing facts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EksVersionLifecycle {
    pub version: String,
    /// `STANDARD_SUPPORT`, `EXTENDED_SUPPORT`, `UNSUPPORTED`.
    pub status: Option<String>,
    pub end_of_standard_support: Option<DateTime<Utc>>,
    pub end_of_extended_support: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogGroup {
    pub account_id: String,
    pub region: String,
    pub name: String,
    pub arn: Option<String>,
    /// `None` means "Never expire".
    pub retention_in_days: Option<u32>,
    pub stored_bytes: u64,
    pub creation_time: Option<DateTime<Utc>>,
    pub log_group_class: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status", content = "rules")]
pub enum LifecycleStatus {
    Configured(usize),
    NotConfigured,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Bucket {
    pub account_id: String,
    pub region: String,
    pub name: String,
    pub creation_date: Option<DateTime<Utc>>,
    pub lifecycle: LifecycleStatus,
    /// Default encryption from `s3:GetBucketEncryption`; `None` when not collected.
    pub encryption: Option<BucketEncryption>,
}

/// The first rule of a bucket's `ServerSideEncryptionConfiguration`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketEncryption {
    /// `AES256`, `aws:kms` or `aws:kms:dsse`.
    pub sse_algorithm: String,
    pub kms_master_key_id: Option<String>,
    /// `None` when the field is absent from the response (S3 treats that as disabled).
    pub bucket_key_enabled: Option<bool>,
}

impl BucketEncryption {
    /// SSE-KMS (not DSSE-KMS, which cannot use Bucket Keys).
    pub fn is_sse_kms(&self) -> bool {
        self.sse_algorithm.eq_ignore_ascii_case("aws:kms")
    }
}

/// A management event (CloudTrail `LookupEvents` or a trail record) that changed a resource.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangeEvent {
    pub event_time: DateTime<Utc>,
    pub event_source: String,
    pub event_name: String,
    /// Resource names/ARNs the event touched (bucket name, cluster name, ...).
    pub resources: Vec<String>,
    pub username: Option<String>,
    /// `requestParameters` from the CloudTrail record, when available.
    pub request_parameters: Option<serde_json::Value>,
}

impl ChangeEvent {
    /// Whether the event touched `name` (exact name or an ARN ending in `:name` / `/name`).
    pub fn touches(&self, name: &str) -> bool {
        self.resources.iter().any(|r| {
            r == name || r.ends_with(&format!(":{name}")) || r.ends_with(&format!("/{name}"))
        })
    }
}

// ---------------------------------------------------------------------------------------------
// CloudWatch metrics
// ---------------------------------------------------------------------------------------------

/// The CloudWatch metrics cloudsweep knows how to request and interpret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricKind {
    Ec2CpuUtilization,
    /// Highest datapoint of each hour. An hourly average hides short bursts.
    Ec2CpuPeak,
    RdsCpuUtilization,
    /// Highest datapoint of each hour, like [`MetricKind::Ec2CpuPeak`].
    RdsCpuPeak,
    RdsDatabaseConnections,
    AlbRequestCount,
    NlbNewFlowCount,
    NatBytesInFromSource,
    NatBytesInFromDestination,
    LogsIncomingBytes,
    S3BucketSizeStandard,
    /// `AWS/Usage` `CallCount` for one KMS API operation (resource id = operation name).
    KmsCallCount,
    /// S3 request metrics (need a request-metrics configuration, filter `EntireBucket`).
    S3GetRequests,
    S3PutRequests,
}

impl MetricKind {
    pub fn namespace(self) -> &'static str {
        match self {
            Self::Ec2CpuUtilization | Self::Ec2CpuPeak => "AWS/EC2",
            Self::RdsCpuUtilization | Self::RdsCpuPeak | Self::RdsDatabaseConnections => "AWS/RDS",
            Self::AlbRequestCount => "AWS/ApplicationELB",
            Self::NlbNewFlowCount => "AWS/NetworkELB",
            Self::NatBytesInFromSource | Self::NatBytesInFromDestination => "AWS/NATGateway",
            Self::LogsIncomingBytes => "AWS/Logs",
            Self::S3BucketSizeStandard | Self::S3GetRequests | Self::S3PutRequests => "AWS/S3",
            Self::KmsCallCount => "AWS/Usage",
        }
    }

    pub fn metric_name(self) -> &'static str {
        match self {
            Self::Ec2CpuUtilization
            | Self::Ec2CpuPeak
            | Self::RdsCpuUtilization
            | Self::RdsCpuPeak => "CPUUtilization",
            Self::RdsDatabaseConnections => "DatabaseConnections",
            Self::AlbRequestCount => "RequestCount",
            Self::NlbNewFlowCount => "NewFlowCount",
            Self::NatBytesInFromSource => "BytesInFromSource",
            Self::NatBytesInFromDestination => "BytesInFromDestination",
            Self::LogsIncomingBytes => "IncomingBytes",
            Self::S3BucketSizeStandard => "BucketSizeBytes",
            Self::KmsCallCount => "CallCount",
            Self::S3GetRequests => "GetRequests",
            Self::S3PutRequests => "PutRequests",
        }
    }

    /// CloudWatch statistic requested.
    pub fn stat(self) -> &'static str {
        match self {
            Self::Ec2CpuUtilization | Self::RdsCpuUtilization | Self::S3BucketSizeStandard => {
                "Average"
            }
            Self::Ec2CpuPeak | Self::RdsCpuPeak | Self::RdsDatabaseConnections => "Maximum",
            _ => "Sum",
        }
    }

    /// Period in seconds. CPU is hourly so a p95 is meaningful; volume metrics are daily.
    pub fn period_secs(self) -> i32 {
        match self {
            Self::Ec2CpuUtilization
            | Self::Ec2CpuPeak
            | Self::RdsCpuUtilization
            | Self::RdsCpuPeak
            | Self::RdsDatabaseConnections => 3600,
            _ => 86_400,
        }
    }

    fn id_prefix(self) -> &'static str {
        match self {
            Self::Ec2CpuUtilization => "ec2cpu",
            Self::Ec2CpuPeak => "ec2cpupeak",
            Self::RdsCpuUtilization => "rdscpu",
            Self::RdsCpuPeak => "rdscpupeak",
            Self::RdsDatabaseConnections => "rdsconn",
            Self::AlbRequestCount => "albreq",
            Self::NlbNewFlowCount => "nlbflows",
            Self::NatBytesInFromSource => "natsrc",
            Self::NatBytesInFromDestination => "natdst",
            Self::LogsIncomingBytes => "logsin",
            Self::S3BucketSizeStandard => "s3size",
            Self::KmsCallCount => "kmscalls",
            Self::S3GetRequests => "s3get",
            Self::S3PutRequests => "s3put",
        }
    }
}

/// Deterministic `GetMetricData` query id: `<prefix>_<resource id with non-alphanumerics as _>`.
///
/// Ids must match `^[a-z][a-zA-Z0-9_]*$`; fixtures rely on this exact scheme.
pub fn metric_query_id(kind: MetricKind, resource_id: &str) -> String {
    let sanitized: String = resource_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let mut id = format!("{}_{}", kind.id_prefix(), sanitized);
    id.truncate(255);
    id
}

/// One `MetricDataQuery` (a `MetricStat` query) cloudsweep wants answered.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricQuery {
    pub id: String,
    pub kind: MetricKind,
    pub resource_id: String,
    pub dimensions: Vec<(String, String)>,
}

impl MetricQuery {
    pub fn new(kind: MetricKind, resource_id: &str, dimensions: Vec<(&str, &str)>) -> Self {
        Self {
            id: metric_query_id(kind, resource_id),
            kind,
            resource_id: resource_id.to_owned(),
            dimensions: dimensions
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
        }
    }
}

/// One `MetricDataResults` entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricSeries {
    pub id: String,
    pub label: Option<String>,
    /// Sorted ascending by timestamp.
    pub points: Vec<(DateTime<Utc>, f64)>,
}

impl MetricSeries {
    pub fn values(&self) -> Vec<f64> {
        self.points.iter().map(|(_, v)| *v).collect()
    }
}

/// Metric series keyed by account, region and query id.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MetricStore {
    series: BTreeMap<String, MetricSeries>,
}

impl MetricStore {
    fn key(account_id: &str, region: &str, id: &str) -> String {
        format!("{account_id}/{region}/{id}")
    }

    pub fn insert(&mut self, account_id: &str, region: &str, mut series: MetricSeries) {
        series.points.sort_by_key(|(ts, _)| *ts);
        self.series
            .insert(Self::key(account_id, region, &series.id), series);
    }

    pub fn get(
        &self,
        account_id: &str,
        region: &str,
        kind: MetricKind,
        resource_id: &str,
    ) -> Option<&MetricSeries> {
        self.series.get(&Self::key(
            account_id,
            region,
            &metric_query_id(kind, resource_id),
        ))
    }

    pub fn len(&self) -> usize {
        self.series.len()
    }

    pub fn is_empty(&self) -> bool {
        self.series.is_empty()
    }

    pub fn extend(&mut self, other: MetricStore) {
        self.series.extend(other.series);
    }
}

// ---------------------------------------------------------------------------------------------
// Cost Explorer
// ---------------------------------------------------------------------------------------------

/// One `Groups[]` entry of `GetCostAndUsage` grouped by `SERVICE` and `USAGE_TYPE`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CostLine {
    pub service: String,
    pub usage_type: String,
    pub amount: f64,
}

/// One `ResultsByTime[]` entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CostPeriod {
    pub start: NaiveDate,
    /// Exclusive, like Cost Explorer.
    pub end: NaiveDate,
    pub estimated: bool,
    pub lines: Vec<CostLine>,
}

impl CostPeriod {
    pub fn days(&self) -> i64 {
        (self.end - self.start).num_days().max(1)
    }

    pub fn total(&self) -> f64 {
        self.lines.iter().map(|l| l.amount).sum()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CostReport {
    pub currency: String,
    pub periods: Vec<CostPeriod>,
}

impl CostReport {
    /// Merge another account's report, matching periods by start date.
    pub fn merge(&mut self, other: CostReport) {
        if self.currency.is_empty() {
            self.currency = other.currency;
        }
        for period in other.periods {
            match self.periods.iter_mut().find(|p| p.start == period.start) {
                Some(existing) => existing.lines.extend(period.lines),
                None => self.periods.push(period),
            }
        }
        self.periods.sort_by_key(|p| p.start);
    }
}

// ---------------------------------------------------------------------------------------------
// Inventory snapshot
// ---------------------------------------------------------------------------------------------

/// Everything cloudsweep collected, across accounts and regions, at one point in time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Inventory {
    pub captured_at: DateTime<Utc>,
    pub accounts: Vec<String>,
    pub regions: Vec<String>,
    pub instances: Vec<Instance>,
    pub volumes: Vec<Volume>,
    pub snapshots: Vec<Snapshot>,
    pub images: Vec<Image>,
    pub addresses: Vec<Address>,
    pub nat_gateways: Vec<NatGateway>,
    pub vpc_endpoints: Vec<VpcEndpoint>,
    pub route_tables: Vec<RouteTable>,
    pub load_balancers: Vec<LoadBalancer>,
    pub target_groups: Vec<TargetGroup>,
    pub db_instances: Vec<DbInstance>,
    pub eks_clusters: Vec<EksCluster>,
    pub log_groups: Vec<LogGroup>,
    pub buckets: Vec<Bucket>,
    /// Recent management events (CloudTrail), used to date configuration changes.
    pub change_events: Vec<ChangeEvent>,
    pub metrics: MetricStore,
    pub costs: Option<CostReport>,
    /// Non-fatal collection problems (AccessDenied, unsupported region, ...).
    pub warnings: Vec<String>,
}

impl Inventory {
    pub fn empty(captured_at: DateTime<Utc>) -> Self {
        Self {
            captured_at,
            accounts: Vec::new(),
            regions: Vec::new(),
            instances: Vec::new(),
            volumes: Vec::new(),
            snapshots: Vec::new(),
            images: Vec::new(),
            addresses: Vec::new(),
            nat_gateways: Vec::new(),
            vpc_endpoints: Vec::new(),
            route_tables: Vec::new(),
            load_balancers: Vec::new(),
            target_groups: Vec::new(),
            db_instances: Vec::new(),
            eks_clusters: Vec::new(),
            log_groups: Vec::new(),
            buckets: Vec::new(),
            change_events: Vec::new(),
            metrics: MetricStore::default(),
            costs: None,
            warnings: Vec::new(),
        }
    }

    /// Merge another (account or region) inventory into this one.
    pub fn merge(&mut self, other: Inventory) {
        for a in other.accounts {
            if !self.accounts.contains(&a) {
                self.accounts.push(a);
            }
        }
        for r in other.regions {
            if !self.regions.contains(&r) {
                self.regions.push(r);
            }
        }
        self.instances.extend(other.instances);
        self.volumes.extend(other.volumes);
        self.snapshots.extend(other.snapshots);
        self.images.extend(other.images);
        self.addresses.extend(other.addresses);
        self.nat_gateways.extend(other.nat_gateways);
        self.vpc_endpoints.extend(other.vpc_endpoints);
        self.route_tables.extend(other.route_tables);
        self.load_balancers.extend(other.load_balancers);
        self.target_groups.extend(other.target_groups);
        self.db_instances.extend(other.db_instances);
        self.eks_clusters.extend(other.eks_clusters);
        self.log_groups.extend(other.log_groups);
        self.buckets.extend(other.buckets);
        self.change_events.extend(other.change_events);
        self.metrics.extend(other.metrics);
        match (&mut self.costs, other.costs) {
            (Some(mine), Some(theirs)) => mine.merge(theirs),
            (mine @ None, Some(theirs)) => *mine = Some(theirs),
            _ => {}
        }
        self.warnings.extend(other.warnings);
    }

    /// Total resources collected (for summaries).
    pub fn resource_count(&self) -> usize {
        self.instances.len()
            + self.volumes.len()
            + self.snapshots.len()
            + self.images.len()
            + self.addresses.len()
            + self.nat_gateways.len()
            + self.vpc_endpoints.len()
            + self.route_tables.len()
            + self.load_balancers.len()
            + self.target_groups.len()
            + self.db_instances.len()
            + self.eks_clusters.len()
            + self.log_groups.len()
            + self.buckets.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metric_ids_are_valid_cloudwatch_ids() {
        let id = metric_query_id(MetricKind::LogsIncomingBytes, "/ecs/payments-api");
        assert_eq!(id, "logsin__ecs_payments_api");
        assert!(id.chars().next().unwrap().is_ascii_lowercase());
        assert!(id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
    }

    #[test]
    fn parses_ami_from_create_image_description() {
        let snap = Snapshot {
            account_id: "123456789012".into(),
            region: "eu-west-1".into(),
            snapshot_id: "snap-1".into(),
            volume_id: Some("vol-1".into()),
            volume_size_gib: 8,
            start_time: None,
            description: "Created by CreateImage(i-0abc) for ami-0123456789abcdef0 from vol-1"
                .into(),
            state: "completed".into(),
            storage_tier: None,
            tags: Tags::new(),
        };
        assert_eq!(snap.created_for_ami(), Some("ami-0123456789abcdef0"));
    }

    #[test]
    fn lb_metric_dimension_is_arn_suffix() {
        let lb = LoadBalancer {
            account_id: String::new(),
            region: String::new(),
            arn: "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/web/50dc6c495c0c9188".into(),
            name: "web".into(),
            lb_type: "application".into(),
            scheme: None,
            state: "active".into(),
            created_time: None,
            vpc_id: None,
            dns_name: None,
            tags: Tags::new(),
        };
        assert_eq!(lb.metric_dimension(), "app/web/50dc6c495c0c9188");
    }
}
