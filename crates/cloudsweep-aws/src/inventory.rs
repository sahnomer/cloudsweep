//! `AwsInventory` for `LiveInventory`: read-only SDK calls with pagination.

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, Utc};
use cloudsweep_core::inventory::{AwsInventory, InvResult, InventoryError};
use cloudsweep_core::model::{
    Address, Bucket, CostLine, CostPeriod, CostReport, DbInstance, EksCluster, Image, Instance,
    LifecycleStatus, LoadBalancer, LogGroup, MetricQuery, MetricSeries, NatGateway, RouteTable,
    Snapshot, Tags, TargetGroup, Volume, VpcEndpoint,
};
use futures::stream::{self, StreamExt, TryStreamExt};

use crate::convert::{self, Loc};
use crate::{LiveInventory, sdk_err};

/// `GetMetricData` accepts at most 500 queries per request.
const MAX_METRIC_QUERIES: usize = 500;
/// `DescribeTags` (ELBv2) accepts at most 20 ARNs.
const MAX_ELB_TAG_ARNS: usize = 20;
/// Concurrent per-resource calls (EKS describe, S3 lifecycle, target health).
const FAN_OUT: usize = 8;

impl LiveInventory {
    fn loc<'a>(&'a self, region: &'a str) -> Loc<'a> {
        Loc {
            account_id: &self.account_id,
            region,
        }
    }
}

impl AwsInventory for LiveInventory {
    fn account_id(&self) -> &str {
        &self.account_id
    }

    fn label(&self) -> &str {
        &self.label
    }

    fn default_regions(&self) -> Vec<String> {
        vec![self.home_region().unwrap_or_else(|| "us-east-1".to_owned())]
    }

    async fn describe_instances(&self, region: &str) -> InvResult<Vec<Instance>> {
        const OP: &str = "ec2:DescribeInstances";
        let reservations: Vec<_> = self
            .ec2(region)
            .describe_instances()
            .into_paginator()
            .items()
            .send()
            .try_collect()
            .await
            .map_err(|e| sdk_err(OP, e))?;
        let loc = self.loc(region);
        Ok(reservations
            .iter()
            .flat_map(|r| r.instances())
            .map(|i| convert::instance(i, loc))
            .collect())
    }

    async fn describe_volumes(&self, region: &str) -> InvResult<Vec<Volume>> {
        const OP: &str = "ec2:DescribeVolumes";
        let items: Vec<_> = self
            .ec2(region)
            .describe_volumes()
            .into_paginator()
            .items()
            .send()
            .try_collect()
            .await
            .map_err(|e| sdk_err(OP, e))?;
        let loc = self.loc(region);
        Ok(items.iter().map(|v| convert::volume(v, loc)).collect())
    }

    async fn describe_snapshots(&self, region: &str) -> InvResult<Vec<Snapshot>> {
        const OP: &str = "ec2:DescribeSnapshots";
        let items: Vec<_> = self
            .ec2(region)
            .describe_snapshots()
            .owner_ids("self")
            .into_paginator()
            .items()
            .send()
            .try_collect()
            .await
            .map_err(|e| sdk_err(OP, e))?;
        let loc = self.loc(region);
        Ok(items.iter().map(|s| convert::snapshot(s, loc)).collect())
    }

    async fn describe_images(&self, region: &str) -> InvResult<Vec<Image>> {
        const OP: &str = "ec2:DescribeImages";
        let items: Vec<_> = self
            .ec2(region)
            .describe_images()
            .owners("self")
            .into_paginator()
            .items()
            .send()
            .try_collect()
            .await
            .map_err(|e| sdk_err(OP, e))?;
        let loc = self.loc(region);
        Ok(items.iter().map(|i| convert::image(i, loc)).collect())
    }

    async fn describe_addresses(&self, region: &str) -> InvResult<Vec<Address>> {
        const OP: &str = "ec2:DescribeAddresses";
        // Not paginated.
        let out = self
            .ec2(region)
            .describe_addresses()
            .send()
            .await
            .map_err(|e| sdk_err(OP, e))?;
        let loc = self.loc(region);
        Ok(out
            .addresses()
            .iter()
            .map(|a| convert::address(a, loc))
            .collect())
    }

    async fn describe_nat_gateways(&self, region: &str) -> InvResult<Vec<NatGateway>> {
        const OP: &str = "ec2:DescribeNatGateways";
        let items: Vec<_> = self
            .ec2(region)
            .describe_nat_gateways()
            .into_paginator()
            .items()
            .send()
            .try_collect()
            .await
            .map_err(|e| sdk_err(OP, e))?;
        let loc = self.loc(region);
        Ok(items.iter().map(|n| convert::nat_gateway(n, loc)).collect())
    }

    async fn describe_vpc_endpoints(&self, region: &str) -> InvResult<Vec<VpcEndpoint>> {
        const OP: &str = "ec2:DescribeVpcEndpoints";
        let items: Vec<_> = self
            .ec2(region)
            .describe_vpc_endpoints()
            .into_paginator()
            .items()
            .send()
            .try_collect()
            .await
            .map_err(|e| sdk_err(OP, e))?;
        let loc = self.loc(region);
        Ok(items
            .iter()
            .map(|e| convert::vpc_endpoint(e, loc))
            .collect())
    }

    async fn describe_route_tables(&self, region: &str) -> InvResult<Vec<RouteTable>> {
        const OP: &str = "ec2:DescribeRouteTables";
        let items: Vec<_> = self
            .ec2(region)
            .describe_route_tables()
            .into_paginator()
            .items()
            .send()
            .try_collect()
            .await
            .map_err(|e| sdk_err(OP, e))?;
        let loc = self.loc(region);
        Ok(items.iter().map(|r| convert::route_table(r, loc)).collect())
    }

    async fn describe_load_balancers(&self, region: &str) -> InvResult<Vec<LoadBalancer>> {
        const OP: &str = "elasticloadbalancing:DescribeLoadBalancers";
        const TAGS_OP: &str = "elasticloadbalancing:DescribeTags";
        let client = aws_sdk_elasticloadbalancingv2::Client::new(&self.regional(region));
        let lbs: Vec<_> = client
            .describe_load_balancers()
            .into_paginator()
            .items()
            .send()
            .try_collect()
            .await
            .map_err(|e| sdk_err(OP, e))?;
        let arns: Vec<String> = lbs
            .iter()
            .filter_map(|lb| lb.load_balancer_arn().map(str::to_owned))
            .collect();
        let mut tags: BTreeMap<String, Tags> = BTreeMap::new();
        for chunk in arns.chunks(MAX_ELB_TAG_ARNS) {
            let out = client
                .describe_tags()
                .set_resource_arns(Some(chunk.to_vec()))
                .send()
                .await
                .map_err(|e| sdk_err(TAGS_OP, e))?;
            for d in out.tag_descriptions() {
                if let Some(arn) = d.resource_arn() {
                    tags.insert(arn.to_owned(), convert::elb_tags(d.tags()));
                }
            }
        }
        let loc = self.loc(region);
        Ok(lbs
            .iter()
            .map(|lb| {
                let t = lb
                    .load_balancer_arn()
                    .and_then(|a| tags.remove(a))
                    .unwrap_or_default();
                convert::load_balancer(lb, t, loc)
            })
            .collect())
    }

    async fn describe_target_groups(&self, region: &str) -> InvResult<Vec<TargetGroup>> {
        const OP: &str = "elasticloadbalancing:DescribeTargetGroups";
        const HEALTH_OP: &str = "elasticloadbalancing:DescribeTargetHealth";
        let client = aws_sdk_elasticloadbalancingv2::Client::new(&self.regional(region));
        let tgs: Vec<_> = client
            .describe_target_groups()
            .into_paginator()
            .items()
            .send()
            .try_collect()
            .await
            .map_err(|e| sdk_err(OP, e))?;
        let client = &client;
        stream::iter(tgs)
            .map(|tg| async move {
                let arn = tg.target_group_arn().unwrap_or_default().to_owned();
                let health = client
                    .describe_target_health()
                    .target_group_arn(&arn)
                    .send()
                    .await
                    .map_err(|e| sdk_err(HEALTH_OP, e))?;
                let descs = health.target_health_descriptions();
                let healthy = descs
                    .iter()
                    .filter(|d| {
                        d.target_health()
                            .and_then(|h| h.state())
                            .is_some_and(|s| s.as_str() == "healthy")
                    })
                    .count();
                Ok(TargetGroup {
                    account_id: self.account_id.clone(),
                    region: region.to_owned(),
                    arn,
                    name: tg.target_group_name().unwrap_or_default().to_owned(),
                    load_balancer_arns: tg.load_balancer_arns().to_vec(),
                    target_type: tg.target_type().map(|t| t.as_str().to_owned()),
                    registered_targets: descs.len() as u32,
                    healthy_targets: healthy as u32,
                })
            })
            .buffer_unordered(FAN_OUT)
            .try_collect()
            .await
    }

    async fn describe_db_instances(&self, region: &str) -> InvResult<Vec<DbInstance>> {
        const OP: &str = "rds:DescribeDBInstances";
        let items: Vec<_> = aws_sdk_rds::Client::new(&self.regional(region))
            .describe_db_instances()
            .into_paginator()
            .items()
            .send()
            .try_collect()
            .await
            .map_err(|e| sdk_err(OP, e))?;
        let loc = self.loc(region);
        Ok(items.iter().map(|d| convert::db_instance(d, loc)).collect())
    }

    async fn describe_eks_clusters(&self, region: &str) -> InvResult<Vec<EksCluster>> {
        let client = aws_sdk_eks::Client::new(&self.regional(region));
        let names: Vec<String> = client
            .list_clusters()
            .into_paginator()
            .items()
            .send()
            .try_collect()
            .await
            .map_err(|e| sdk_err("eks:ListClusters", e))?;
        // Version lifecycle dates (standard/extended support end). Optional: older
        // partitions or missing permissions fall back to the price table calendar.
        let versions: Vec<_> = if names.is_empty() {
            Vec::new()
        } else {
            let res: Result<Vec<aws_sdk_eks::types::ClusterVersionInformation>, _> = client
                .describe_cluster_versions()
                .include_all(true)
                .into_paginator()
                .items()
                .send()
                .try_collect()
                .await;
            match res {
                Ok(v) => v.iter().filter_map(convert::eks_version).collect(),
                Err(e) => {
                    tracing::debug!(error = %aws_smithy_types::error::display::DisplayErrorContext(&e), "eks:DescribeClusterVersions failed");
                    Vec::new()
                }
            }
        };
        let versions = &versions;
        let client = &client;
        let loc = self.loc(region);
        stream::iter(names)
            .map(|name| async move {
                let cluster = client
                    .describe_cluster()
                    .name(&name)
                    .send()
                    .await
                    .map_err(|e| sdk_err("eks:DescribeCluster", e))?;
                let ng_names: Vec<String> = client
                    .list_nodegroups()
                    .cluster_name(&name)
                    .into_paginator()
                    .items()
                    .send()
                    .try_collect()
                    .await
                    .map_err(|e| sdk_err("eks:ListNodegroups", e))?;
                let mut nodegroups = Vec::with_capacity(ng_names.len());
                for ng in &ng_names {
                    let out = client
                        .describe_nodegroup()
                        .cluster_name(&name)
                        .nodegroup_name(ng)
                        .send()
                        .await
                        .map_err(|e| sdk_err("eks:DescribeNodegroup", e))?;
                    if let Some(n) = out.nodegroup() {
                        nodegroups.push(convert::nodegroup(n));
                    }
                }
                let fargate: Vec<String> = client
                    .list_fargate_profiles()
                    .cluster_name(&name)
                    .into_paginator()
                    .items()
                    .send()
                    .try_collect()
                    .await
                    .map_err(|e| sdk_err("eks:ListFargateProfiles", e))?;
                let c = cluster.cluster().ok_or(InventoryError::Decode {
                    operation: "eks:DescribeCluster",
                    message: format!("no cluster in response for {name}"),
                })?;
                Ok(convert::eks_cluster(c, nodegroups, fargate, versions, loc))
            })
            .buffer_unordered(FAN_OUT)
            .try_collect()
            .await
    }

    async fn describe_log_groups(&self, region: &str) -> InvResult<Vec<LogGroup>> {
        const OP: &str = "logs:DescribeLogGroups";
        let items: Vec<_> = aws_sdk_cloudwatchlogs::Client::new(&self.regional(region))
            .describe_log_groups()
            .into_paginator()
            .items()
            .send()
            .try_collect()
            .await
            .map_err(|e| sdk_err(OP, e))?;
        let loc = self.loc(region);
        Ok(items.iter().map(|g| convert::log_group(g, loc)).collect())
    }

    async fn list_buckets(&self) -> InvResult<Vec<Bucket>> {
        let home = self.home_region().unwrap_or_else(|| "us-east-1".to_owned());
        let s3 = aws_sdk_s3::Client::new(&self.regional(&home));
        let buckets: Vec<_> = s3
            .list_buckets()
            .into_paginator()
            .items()
            .send()
            .try_collect()
            .await
            .map_err(|e| sdk_err("s3:ListBuckets", e))?;
        let s3 = &s3;
        stream::iter(buckets)
            .map(|b| async move {
                let name = b.name().unwrap_or_default().to_owned();
                let region = match b.bucket_region() {
                    Some(r) => r.to_owned(),
                    None => {
                        let loc = s3
                            .get_bucket_location()
                            .bucket(&name)
                            .send()
                            .await
                            .map_err(|e| sdk_err("s3:GetBucketLocation", e))?;
                        match loc.location_constraint().map(|c| c.as_str()) {
                            None | Some("") => "us-east-1".to_owned(),
                            Some("EU") => "eu-west-1".to_owned(),
                            Some(r) => r.to_owned(),
                        }
                    }
                };
                let regional = aws_sdk_s3::Client::new(&self.regional(&region));
                let lifecycle = match regional
                    .get_bucket_lifecycle_configuration()
                    .bucket(&name)
                    .send()
                    .await
                {
                    Ok(out) => LifecycleStatus::Configured(out.rules().len()),
                    Err(e) => {
                        use aws_smithy_types::error::metadata::ProvideErrorMetadata;
                        if e.code() == Some("NoSuchLifecycleConfiguration") {
                            LifecycleStatus::NotConfigured
                        } else {
                            tracing::debug!(bucket = %name, error = %aws_smithy_types::error::display::DisplayErrorContext(&e), "lifecycle lookup failed");
                            LifecycleStatus::Unknown
                        }
                    }
                };
                let encryption = match regional.get_bucket_encryption().bucket(&name).send().await {
                    Ok(out) => convert::bucket_encryption(&out),
                    Err(e) => {
                        tracing::debug!(bucket = %name, error = %aws_smithy_types::error::display::DisplayErrorContext(&e), "encryption lookup failed");
                        None
                    }
                };
                Ok::<_, InventoryError>(Bucket {
                    account_id: self.account_id.clone(),
                    region,
                    name,
                    creation_date: convert::time(b.creation_date()),
                    lifecycle,
                    encryption,
                })
            })
            .buffer_unordered(FAN_OUT)
            .try_collect()
            .await
    }

    async fn get_metric_data(
        &self,
        region: &str,
        queries: &[MetricQuery],
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> InvResult<Vec<MetricSeries>> {
        use aws_sdk_cloudwatch::types::{Dimension, Metric, MetricDataQuery, MetricStat, ScanBy};
        const OP: &str = "cloudwatch:GetMetricData";
        let client = aws_sdk_cloudwatch::Client::new(&self.regional(region));
        let mut merged: BTreeMap<String, MetricSeries> = BTreeMap::new();
        for chunk in queries.chunks(MAX_METRIC_QUERIES) {
            let sdk_queries: Vec<MetricDataQuery> = chunk
                .iter()
                .map(|q| {
                    let dims = q
                        .dimensions
                        .iter()
                        .map(|(k, v)| Dimension::builder().name(k).value(v).build())
                        .collect();
                    MetricDataQuery::builder()
                        .id(&q.id)
                        .return_data(true)
                        .metric_stat(
                            MetricStat::builder()
                                .metric(
                                    Metric::builder()
                                        .namespace(q.kind.namespace())
                                        .metric_name(q.kind.metric_name())
                                        .set_dimensions(Some(dims))
                                        .build(),
                                )
                                .period(q.kind.period_secs())
                                .stat(q.kind.stat())
                                .build(),
                        )
                        .build()
                })
                .collect();
            let mut pages = client
                .get_metric_data()
                .set_metric_data_queries(Some(sdk_queries))
                .start_time(convert::smithy_time(start))
                .end_time(convert::smithy_time(end))
                .scan_by(ScanBy::TimestampAscending)
                .into_paginator()
                .send();
            while let Some(page) = pages.next().await {
                let page = page.map_err(|e| sdk_err(OP, e))?;
                for r in page.metric_data_results() {
                    let s = convert::metric_result(r);
                    merged
                        .entry(s.id.clone())
                        .and_modify(|m| m.points.extend(s.points.iter().copied()))
                        .or_insert(s);
                }
            }
        }
        Ok(merged.into_values().collect())
    }

    async fn get_cost_and_usage(&self, start: NaiveDate, end: NaiveDate) -> InvResult<CostReport> {
        use aws_sdk_costexplorer::types::{
            DateInterval, Dimension, DimensionValues, Expression, Granularity, GroupDefinition,
            GroupDefinitionType,
        };
        const OP: &str = "ce:GetCostAndUsage";
        // Cost Explorer is a global service served from us-east-1.
        let client = aws_sdk_costexplorer::Client::new(&self.regional("us-east-1"));
        let interval = DateInterval::builder()
            .start(start.format("%Y-%m-%d").to_string())
            .end(end.format("%Y-%m-%d").to_string())
            .build()
            .map_err(|e| InventoryError::Api {
                operation: OP,
                message: e.to_string(),
            })?;
        let group = |key: &str| {
            GroupDefinition::builder()
                .r#type(GroupDefinitionType::Dimension)
                .key(key)
                .build()
        };
        // Spike analysis is about usage, not about how the bill was paid. Credits (promotional,
        // Activate, migration) and refunds are booked against the same service/usage-type lines,
        // so without this filter an account living on credits nets every line to ~$0 and the
        // spike explainer sees nothing. Found on a real credit-funded account.
        let usage_only = Expression::builder()
            .not(
                Expression::builder()
                    .dimensions(
                        DimensionValues::builder()
                            .key(Dimension::RecordType)
                            .values("Credit")
                            .values("Refund")
                            .build(),
                    )
                    .build(),
            )
            .build();
        let mut periods: BTreeMap<NaiveDate, CostPeriod> = BTreeMap::new();
        let mut currency = String::new();
        let mut token: Option<String> = None;
        loop {
            let out = client
                .get_cost_and_usage()
                .time_period(interval.clone())
                .granularity(Granularity::Monthly)
                .filter(usage_only.clone())
                .metrics("UnblendedCost")
                .group_by(group("SERVICE"))
                .group_by(group("USAGE_TYPE"))
                .set_next_page_token(token.take())
                .send()
                .await
                .map_err(|e| sdk_err(OP, e))?;
            for r in out.results_by_time() {
                let Some(tp) = r.time_period() else { continue };
                let parse = |s: &str| {
                    NaiveDate::parse_from_str(s, "%Y-%m-%d").map_err(|e| InventoryError::Decode {
                        operation: OP,
                        message: format!("bad date {s:?}: {e}"),
                    })
                };
                let (ps, pe) = (parse(tp.start())?, parse(tp.end())?);
                let period = periods.entry(ps).or_insert_with(|| CostPeriod {
                    start: ps,
                    end: pe,
                    estimated: r.estimated(),
                    lines: Vec::new(),
                });
                for g in r.groups() {
                    let Some(m) = g.metrics().and_then(|m| m.get("UnblendedCost")) else {
                        continue;
                    };
                    if currency.is_empty() {
                        currency = m.unit().unwrap_or("USD").to_owned();
                    }
                    let keys = g.keys();
                    period.lines.push(CostLine {
                        service: keys.first().cloned().unwrap_or_default(),
                        usage_type: keys.get(1).cloned().unwrap_or_default(),
                        amount: m.amount().and_then(|a| a.parse().ok()).unwrap_or(0.0),
                    });
                }
            }
            token = out.next_page_token().map(str::to_owned);
            if token.is_none() {
                break;
            }
        }
        Ok(CostReport {
            currency: if currency.is_empty() {
                "USD".to_owned()
            } else {
                currency
            },
            periods: periods.into_values().collect(),
        })
    }
}
