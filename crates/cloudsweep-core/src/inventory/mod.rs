//! Inventory sources and the collector that turns them into an [`Inventory`].
//!
//! [`AwsInventory`] is the seam between cloudsweep and AWS. Every method is a read-only
//! call (or a small fan-out of read-only calls) scoped to one account and one region.
//! Implementations:
//! - `cloudsweep_aws::LiveInventory`: aws-sdk-rust, one per profile (assume-role profiles
//!   give multi-account).
//! - [`fixture::FixtureInventory`]: loads `aws.json` (real response shapes keyed
//!   `"service:Operation"`), used by tests and the scenario catalog.

pub mod fixture;
pub mod shapes;

use std::future::Future;

use chrono::{DateTime, Datelike, Duration, NaiveDate, Utc};
use futures::future::join_all;
use tracing::{debug, warn};

use crate::model::{
    Address, Bucket, ChangeEvent, CostReport, DbInstance, EksCluster, Image, Instance, Inventory,
    LoadBalancer, LogGroup, MetricKind, MetricQuery, MetricSeries, NatGateway, RouteTable,
    Snapshot, TargetGroup, Volume, VpcEndpoint,
};

/// Errors an inventory source can return. Collection treats all of them as non-fatal:
/// a missing permission produces a warning and an empty list, not an aborted scan.
#[derive(Debug, thiserror::Error)]
pub enum InventoryError {
    #[error("{operation}: access denied: {message}")]
    AccessDenied {
        operation: &'static str,
        message: String,
    },
    #[error("{operation}: {message}")]
    Api {
        operation: &'static str,
        message: String,
    },
    #[error("{operation}: invalid response: {message}")]
    Decode {
        operation: &'static str,
        message: String,
    },
}

pub type InvResult<T> = Result<T, InventoryError>;

/// Read-only access to one AWS account.
///
/// Methods return futures that are `Send` so regions can be scanned concurrently.
pub trait AwsInventory: Send + Sync {
    /// 12-digit account id this source reads from.
    fn account_id(&self) -> &str;
    /// Human label (profile name, fixture path).
    fn label(&self) -> &str;
    /// Regions to scan when the user did not pass any.
    fn default_regions(&self) -> Vec<String>;

    /// `ec2:DescribeInstances`
    fn describe_instances(
        &self,
        region: &str,
    ) -> impl Future<Output = InvResult<Vec<Instance>>> + Send;
    /// `ec2:DescribeVolumes`
    fn describe_volumes(&self, region: &str)
    -> impl Future<Output = InvResult<Vec<Volume>>> + Send;
    /// `ec2:DescribeSnapshots` (OwnerIds=self)
    fn describe_snapshots(
        &self,
        region: &str,
    ) -> impl Future<Output = InvResult<Vec<Snapshot>>> + Send;
    /// `ec2:DescribeImages` (Owners=self)
    fn describe_images(&self, region: &str) -> impl Future<Output = InvResult<Vec<Image>>> + Send;
    /// `ec2:DescribeAddresses`
    fn describe_addresses(
        &self,
        region: &str,
    ) -> impl Future<Output = InvResult<Vec<Address>>> + Send;
    /// `ec2:DescribeNatGateways`
    fn describe_nat_gateways(
        &self,
        region: &str,
    ) -> impl Future<Output = InvResult<Vec<NatGateway>>> + Send;
    /// `ec2:DescribeVpcEndpoints`
    fn describe_vpc_endpoints(
        &self,
        region: &str,
    ) -> impl Future<Output = InvResult<Vec<VpcEndpoint>>> + Send;
    /// `ec2:DescribeRouteTables`
    fn describe_route_tables(
        &self,
        region: &str,
    ) -> impl Future<Output = InvResult<Vec<RouteTable>>> + Send;
    /// `elasticloadbalancing:DescribeLoadBalancers` + `DescribeTags`
    fn describe_load_balancers(
        &self,
        region: &str,
    ) -> impl Future<Output = InvResult<Vec<LoadBalancer>>> + Send;
    /// `elasticloadbalancing:DescribeTargetGroups` + `DescribeTargetHealth`
    fn describe_target_groups(
        &self,
        region: &str,
    ) -> impl Future<Output = InvResult<Vec<TargetGroup>>> + Send;
    /// `rds:DescribeDBInstances`
    fn describe_db_instances(
        &self,
        region: &str,
    ) -> impl Future<Output = InvResult<Vec<DbInstance>>> + Send;
    /// `eks:ListClusters` + `DescribeCluster` + `ListNodegroups` + `DescribeNodegroup`
    /// + `ListFargateProfiles`
    fn describe_eks_clusters(
        &self,
        region: &str,
    ) -> impl Future<Output = InvResult<Vec<EksCluster>>> + Send;
    /// `logs:DescribeLogGroups`
    fn describe_log_groups(
        &self,
        region: &str,
    ) -> impl Future<Output = InvResult<Vec<LogGroup>>> + Send;
    /// `s3:ListBuckets` + `GetBucketLocation` + `GetBucketLifecycleConfiguration` +
    /// `GetBucketEncryption` (global).
    fn list_buckets(&self) -> impl Future<Output = InvResult<Vec<Bucket>>> + Send;
    /// Recent configuration-changing management events (`cloudtrail:LookupEvents`), used to
    /// date when a costly configuration started. Sources that cannot provide them return
    /// nothing, and detectors fall back to metric step changes or leave the date unknown.
    fn lookup_change_events(
        &self,
        _region: &str,
    ) -> impl Future<Output = InvResult<Vec<ChangeEvent>>> + Send {
        async { Ok(Vec::new()) }
    }
    /// `cloudwatch:GetMetricData`
    fn get_metric_data(
        &self,
        region: &str,
        queries: &[MetricQuery],
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> impl Future<Output = InvResult<Vec<MetricSeries>>> + Send;
    /// `ce:GetCostAndUsage`, MONTHLY, grouped by SERVICE and USAGE_TYPE.
    /// Note: Cost Explorer API requests are billed (~$0.01 each).
    fn get_cost_and_usage(
        &self,
        start: NaiveDate,
        end: NaiveDate,
    ) -> impl Future<Output = InvResult<CostReport>> + Send;
}

/// Options for one collection run.
#[derive(Debug, Clone)]
pub struct CollectOptions {
    /// Regions to scan; empty means the source's defaults.
    pub regions: Vec<String>,
    /// "Now" for metric windows and age calculations.
    pub now: DateTime<Utc>,
    /// Utilisation lookback window.
    pub lookback_days: i64,
    /// Whether to call Cost Explorer.
    pub cost_explorer: bool,
    /// Explicit Cost Explorer window; default is the last two complete months.
    pub cost_window: Option<(NaiveDate, NaiveDate)>,
}

impl CollectOptions {
    pub fn new(now: DateTime<Utc>) -> Self {
        Self {
            regions: Vec::new(),
            now,
            lookback_days: 14,
            cost_explorer: true,
            cost_window: None,
        }
    }

    /// The last two complete calendar months before `now`.
    pub fn default_cost_window(&self) -> (NaiveDate, NaiveDate) {
        let today = self.now.date_naive();
        let this_month = NaiveDate::from_ymd_opt(today.year(), today.month(), 1)
            .expect("first of month is valid");
        let start = this_month
            .checked_sub_months(chrono::Months::new(2))
            .expect("date in range");
        (start, this_month)
    }
}

/// Collect one account across regions. Partial failures become `Inventory::warnings`.
pub async fn collect<I: AwsInventory>(source: &I, opts: &CollectOptions) -> Inventory {
    let regions = if opts.regions.is_empty() {
        source.default_regions()
    } else {
        opts.regions.clone()
    };
    debug!(
        account = source.account_id(),
        ?regions,
        "collecting inventory"
    );

    let mut inventory = Inventory::empty(opts.now);
    inventory.accounts.push(source.account_id().to_owned());

    let per_region = join_all(regions.iter().map(|r| collect_region(source, r))).await;
    for region_inv in per_region {
        inventory.merge(region_inv);
    }

    match source.list_buckets().await {
        Ok(buckets) => inventory
            .buckets
            .extend(buckets.into_iter().filter(|b| regions.contains(&b.region))),
        Err(e) => record(&mut inventory.warnings, source, e),
    }

    let end = opts.now;
    let start = end - Duration::days(opts.lookback_days);
    let metric_jobs = regions.iter().map(|region| {
        let queries = plan_metric_queries(&inventory, source.account_id(), region);
        async move {
            if queries.is_empty() {
                return (region, Ok(Vec::new()));
            }
            (
                region,
                source.get_metric_data(region, &queries, start, end).await,
            )
        }
    });
    for (region, result) in join_all(metric_jobs).await {
        match result {
            Ok(series) => {
                for s in series {
                    inventory.metrics.insert(source.account_id(), region, s);
                }
            }
            Err(e) => record(&mut inventory.warnings, source, e),
        }
    }

    if opts.cost_explorer {
        let (start, end) = opts
            .cost_window
            .unwrap_or_else(|| opts.default_cost_window());
        match source.get_cost_and_usage(start, end).await {
            Ok(report) => inventory.costs = Some(report),
            Err(e) => record(&mut inventory.warnings, source, e),
        }
    }
    inventory
}

fn record<I: AwsInventory>(warnings: &mut Vec<String>, source: &I, e: InventoryError) {
    warn!(account = source.account_id(), error = %e, "inventory call failed");
    warnings.push(format!("[{}] {e}", source.account_id()));
}

async fn collect_region<I: AwsInventory>(source: &I, region: &str) -> Inventory {
    let (instances, volumes, snapshots, images, addresses, nats, endpoints, route_tables) = futures::join!(
        source.describe_instances(region),
        source.describe_volumes(region),
        source.describe_snapshots(region),
        source.describe_images(region),
        source.describe_addresses(region),
        source.describe_nat_gateways(region),
        source.describe_vpc_endpoints(region),
        source.describe_route_tables(region),
    );
    let (lbs, tgs, dbs, eks, logs, changes) = futures::join!(
        source.describe_load_balancers(region),
        source.describe_target_groups(region),
        source.describe_db_instances(region),
        source.describe_eks_clusters(region),
        source.describe_log_groups(region),
        source.lookup_change_events(region),
    );

    let mut inv = Inventory::empty(Utc::now());
    inv.regions.push(region.to_owned());
    let mut warnings = Vec::new();
    let prefix = format!("[{}/{region}]", source.account_id());
    let w = &mut warnings;
    inv.instances = take(instances, &prefix, w);
    inv.volumes = take(volumes, &prefix, w);
    inv.snapshots = take(snapshots, &prefix, w);
    inv.images = take(images, &prefix, w);
    inv.addresses = take(addresses, &prefix, w);
    inv.nat_gateways = take(nats, &prefix, w);
    inv.vpc_endpoints = take(endpoints, &prefix, w);
    inv.route_tables = take(route_tables, &prefix, w);
    inv.load_balancers = take(lbs, &prefix, w);
    inv.target_groups = take(tgs, &prefix, w);
    inv.db_instances = take(dbs, &prefix, w);
    inv.eks_clusters = take(eks, &prefix, w);
    inv.log_groups = take(logs, &prefix, w);
    inv.change_events = take(changes, &prefix, w);
    inv.warnings = warnings;
    inv
}

/// Unwrap a per-service result, turning failures into warnings.
fn take<T>(r: InvResult<Vec<T>>, prefix: &str, warnings: &mut Vec<String>) -> Vec<T> {
    r.unwrap_or_else(|e| {
        warn!(error = %e, "inventory call failed");
        warnings.push(format!("{prefix} {e}"));
        Vec::new()
    })
}

/// Decide which CloudWatch metrics to fetch for one account/region.
pub fn plan_metric_queries(inv: &Inventory, account_id: &str, region: &str) -> Vec<MetricQuery> {
    let here = |acct: &str, reg: &str| acct == account_id && reg == region;
    let mut q = Vec::new();
    for i in inv
        .instances
        .iter()
        .filter(|i| here(&i.account_id, &i.region) && i.state == "running")
    {
        for kind in [MetricKind::Ec2CpuUtilization, MetricKind::Ec2CpuPeak] {
            q.push(MetricQuery::new(
                kind,
                &i.instance_id,
                vec![("InstanceId", &i.instance_id)],
            ));
        }
    }
    for db in inv
        .db_instances
        .iter()
        .filter(|d| here(&d.account_id, &d.region) && d.status == "available")
    {
        let id = db.db_instance_identifier.as_str();
        for kind in [
            MetricKind::RdsCpuUtilization,
            MetricKind::RdsCpuPeak,
            MetricKind::RdsDatabaseConnections,
        ] {
            q.push(MetricQuery::new(
                kind,
                id,
                vec![("DBInstanceIdentifier", id)],
            ));
        }
    }
    for lb in inv
        .load_balancers
        .iter()
        .filter(|l| here(&l.account_id, &l.region))
    {
        let kind = match lb.lb_type.as_str() {
            "application" => MetricKind::AlbRequestCount,
            "network" => MetricKind::NlbNewFlowCount,
            _ => continue,
        };
        q.push(MetricQuery::new(
            kind,
            &lb.name,
            vec![("LoadBalancer", lb.metric_dimension())],
        ));
    }
    for nat in inv
        .nat_gateways
        .iter()
        .filter(|n| here(&n.account_id, &n.region) && n.state == "available")
    {
        let id = nat.nat_gateway_id.as_str();
        for kind in [
            MetricKind::NatBytesInFromSource,
            MetricKind::NatBytesInFromDestination,
        ] {
            q.push(MetricQuery::new(kind, id, vec![("NatGatewayId", id)]));
        }
    }
    for lg in inv
        .log_groups
        .iter()
        .filter(|l| here(&l.account_id, &l.region))
    {
        q.push(MetricQuery::new(
            MetricKind::LogsIncomingBytes,
            &lg.name,
            vec![("LogGroupName", &lg.name)],
        ));
    }
    for b in inv
        .buckets
        .iter()
        .filter(|b| here(&b.account_id, &b.region))
    {
        q.push(MetricQuery::new(
            MetricKind::S3BucketSizeStandard,
            &b.name,
            vec![("BucketName", &b.name), ("StorageType", "StandardStorage")],
        ));
    }
    // SSE-KMS buckets without a Bucket Key: per-bucket request volume (only present when
    // request metrics are enabled) and the account's KMS call volume in this region.
    let kms_buckets: Vec<&Bucket> = inv
        .buckets
        .iter()
        .filter(|b| here(&b.account_id, &b.region))
        .filter(|b| {
            b.encryption
                .as_ref()
                .is_some_and(|e| e.is_sse_kms() && e.bucket_key_enabled != Some(true))
        })
        .collect();
    for b in &kms_buckets {
        for kind in [MetricKind::S3GetRequests, MetricKind::S3PutRequests] {
            q.push(MetricQuery::new(
                kind,
                &b.name,
                vec![("BucketName", &b.name), ("FilterId", "EntireBucket")],
            ));
        }
    }
    if !kms_buckets.is_empty() {
        for op in KMS_S3_OPERATIONS {
            q.push(MetricQuery::new(
                MetricKind::KmsCallCount,
                op,
                vec![
                    ("Service", "KMS"),
                    ("Type", "API"),
                    ("Resource", op),
                    ("Class", "None"),
                ],
            ));
        }
    }
    q
}

/// KMS operations S3 calls for SSE-KMS objects (GET -> Decrypt, PUT -> GenerateDataKey).
pub const KMS_S3_OPERATIONS: &[&str] = &["Decrypt", "GenerateDataKey", "Encrypt"];
