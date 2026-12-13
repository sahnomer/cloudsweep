//! Offline inventory source backed by an `aws.json` fixture.
//!
//! Format (see `scenarios/SCHEMA.md`): a JSON object keyed `"service:Operation"` whose values
//! are the real API response bodies. Conventions specific to cloudsweep:
//!
//! - `_meta` (optional): `{"account_id", "region", "captured_at"}`.
//! - Per-resource operations hold a map keyed by the resource they were called for:
//!   `eks:DescribeCluster` / `eks:ListNodegroups` / `eks:ListFargateProfiles` by cluster
//!   name, `eks:DescribeNodegroup` by `"<cluster>/<nodegroup>"`,
//!   `elbv2:DescribeTargetHealth` by target group ARN, and
//!   `s3:GetBucketLifecycleConfiguration` / `s3:GetBucketLocation` by bucket name.
//! - `cloudwatch:GetMetricData` holds one response with every `MetricDataResults` entry;
//!   results are returned for the query ids the collector asks for
//!   (see [`crate::model::metric_query_id`]).
//!   When a fixture uses its own ids, a result whose `Label` names the metric and the
//!   resource (e.g. `"AWS/Usage CallCount KMS Decrypt"`) answers the query instead.
//! - `eks:DescribeClusterVersions` holds one response for the region.
//! - `s3:GetBucketEncryption` is keyed by bucket name.
//! - `cloudtrail:LookupEvents` holds one response; a sibling `cloudtrail.jsonl` (one trail
//!   record per line) is read too.
//! - A missing key means "the API returned nothing".

use std::path::Path;

use anyhow::Context as _;
use chrono::{DateTime, NaiveDate, Utc};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use super::shapes::{self, Loc};
use super::{AwsInventory, InvResult, InventoryError};
use crate::model::{
    Address, Bucket, ChangeEvent, CostReport, DbInstance, EksCluster, Image, Instance,
    LifecycleStatus, LoadBalancer, LogGroup, MetricQuery, MetricSeries, NatGateway, RouteTable,
    Snapshot, TargetGroup, Volume, VpcEndpoint,
};

#[derive(Debug, Default, Deserialize)]
struct Meta {
    account_id: Option<String>,
    region: Option<String>,
    captured_at: Option<DateTime<Utc>>,
}

/// An [`AwsInventory`] that replays recorded API responses.
#[derive(Debug, Clone)]
pub struct FixtureInventory {
    label: String,
    account_id: String,
    region: String,
    captured_at: Option<DateTime<Utc>>,
    data: Map<String, Value>,
    /// Records from a sibling `cloudtrail.jsonl`.
    trail: Vec<ChangeEvent>,
}

impl FixtureInventory {
    pub fn from_path(path: &Path) -> anyhow::Result<Self> {
        let json = std::fs::read_to_string(path)
            .with_context(|| format!("reading fixture {}", path.display()))?;
        let mut fx = Self::from_json(&path.display().to_string(), &json)?;
        if let Some(trail) = path
            .parent()
            .map(|d| d.join("cloudtrail.jsonl"))
            .filter(|p| p.exists())
        {
            let text = std::fs::read_to_string(&trail)
                .with_context(|| format!("reading {}", trail.display()))?;
            fx.trail = text
                .lines()
                .filter(|l| !l.trim().is_empty())
                .filter_map(|l| serde_json::from_str::<shapes::CloudTrailRecord>(l).ok())
                .filter_map(shapes::CloudTrailRecord::into_change)
                .collect();
        }
        Ok(fx)
    }

    pub fn from_json(label: &str, json: &str) -> anyhow::Result<Self> {
        let data: Map<String, Value> =
            serde_json::from_str(json).context("fixture must be a JSON object")?;
        let meta: Meta = data
            .get("_meta")
            .map(|m| serde_json::from_value(m.clone()))
            .transpose()
            .context("invalid _meta")?
            .unwrap_or_default();
        let account_id = meta
            .account_id
            .or_else(|| {
                data.get("sts:GetCallerIdentity")
                    .and_then(|v| v.get("Account"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| "123456789012".to_owned());
        Ok(Self {
            label: label.to_owned(),
            account_id,
            region: meta.region.unwrap_or_else(|| "us-east-1".to_owned()),
            captured_at: meta.captured_at,
            data,
            trail: Vec::new(),
        })
    }

    /// When the fixture was recorded; use it as "now" for deterministic results.
    pub fn captured_at(&self) -> Option<DateTime<Utc>> {
        self.captured_at
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    fn loc(&self) -> Loc<'_> {
        Loc {
            account_id: &self.account_id,
            region: &self.region,
        }
    }

    fn decode<T: DeserializeOwned>(operation: &'static str, v: &Value) -> InvResult<T> {
        serde_json::from_value(v.clone()).map_err(|e| InventoryError::Decode {
            operation,
            message: e.to_string(),
        })
    }

    /// Whole-operation response, or `None` if the fixture does not contain it.
    fn op<T: DeserializeOwned>(&self, operation: &'static str) -> InvResult<Option<T>> {
        self.data
            .get(operation)
            .map(|v| Self::decode(operation, v))
            .transpose()
    }

    /// Per-resource response (`{"<resource>": <response>}`).
    fn keyed<T: DeserializeOwned>(
        &self,
        operation: &'static str,
        key: &str,
    ) -> InvResult<Option<T>> {
        self.data
            .get(operation)
            .and_then(|m| m.get(key))
            .map(|v| Self::decode(operation, v))
            .transpose()
    }

    fn in_region(&self, region: &str) -> bool {
        region == self.region
    }

    /// Shared body for the simple `Describe*` operations.
    fn simple<T, R>(
        &self,
        region: &str,
        operation: &'static str,
        convert: impl FnOnce(T, Loc<'_>) -> Vec<R>,
    ) -> InvResult<Vec<R>>
    where
        T: DeserializeOwned,
    {
        if !self.in_region(region) {
            return Ok(Vec::new());
        }
        Ok(self
            .op::<T>(operation)?
            .map(|resp| convert(resp, self.loc()))
            .unwrap_or_default())
    }
}

impl AwsInventory for FixtureInventory {
    fn account_id(&self) -> &str {
        &self.account_id
    }

    fn label(&self) -> &str {
        &self.label
    }

    fn default_regions(&self) -> Vec<String> {
        vec![self.region.clone()]
    }

    async fn describe_instances(&self, region: &str) -> InvResult<Vec<Instance>> {
        self.simple(
            region,
            "ec2:DescribeInstances",
            shapes::DescribeInstancesResponse::into_model,
        )
    }

    async fn describe_volumes(&self, region: &str) -> InvResult<Vec<Volume>> {
        self.simple(
            region,
            "ec2:DescribeVolumes",
            shapes::DescribeVolumesResponse::into_model,
        )
    }

    async fn describe_snapshots(&self, region: &str) -> InvResult<Vec<Snapshot>> {
        self.simple(
            region,
            "ec2:DescribeSnapshots",
            shapes::DescribeSnapshotsResponse::into_model,
        )
    }

    async fn describe_images(&self, region: &str) -> InvResult<Vec<Image>> {
        self.simple(
            region,
            "ec2:DescribeImages",
            shapes::DescribeImagesResponse::into_model,
        )
    }

    async fn describe_addresses(&self, region: &str) -> InvResult<Vec<Address>> {
        self.simple(
            region,
            "ec2:DescribeAddresses",
            shapes::DescribeAddressesResponse::into_model,
        )
    }

    async fn describe_nat_gateways(&self, region: &str) -> InvResult<Vec<NatGateway>> {
        self.simple(
            region,
            "ec2:DescribeNatGateways",
            shapes::DescribeNatGatewaysResponse::into_model,
        )
    }

    async fn describe_vpc_endpoints(&self, region: &str) -> InvResult<Vec<VpcEndpoint>> {
        self.simple(
            region,
            "ec2:DescribeVpcEndpoints",
            shapes::DescribeVpcEndpointsResponse::into_model,
        )
    }

    async fn describe_route_tables(&self, region: &str) -> InvResult<Vec<RouteTable>> {
        self.simple(
            region,
            "ec2:DescribeRouteTables",
            shapes::DescribeRouteTablesResponse::into_model,
        )
    }

    async fn describe_load_balancers(&self, region: &str) -> InvResult<Vec<LoadBalancer>> {
        if !self.in_region(region) {
            return Ok(Vec::new());
        }
        let tags = self.op::<shapes::DescribeTagsResponse>("elbv2:DescribeTags")?;
        Ok(self
            .op::<shapes::DescribeLoadBalancersResponse>("elbv2:DescribeLoadBalancers")?
            .map(|r| r.into_model(self.loc(), tags))
            .unwrap_or_default())
    }

    async fn describe_target_groups(&self, region: &str) -> InvResult<Vec<TargetGroup>> {
        if !self.in_region(region) {
            return Ok(Vec::new());
        }
        let Some(resp) =
            self.op::<shapes::DescribeTargetGroupsResponse>("elbv2:DescribeTargetGroups")?
        else {
            return Ok(Vec::new());
        };
        resp.target_groups
            .into_iter()
            .map(|tg| {
                let (registered, healthy) = self
                    .keyed::<shapes::DescribeTargetHealthResponse>(
                        "elbv2:DescribeTargetHealth",
                        &tg.target_group_arn,
                    )?
                    .map(|h| h.counts())
                    .unwrap_or((0, 0));
                Ok(TargetGroup {
                    account_id: self.account_id.clone(),
                    region: self.region.clone(),
                    arn: tg.target_group_arn,
                    name: tg.target_group_name,
                    load_balancer_arns: tg.load_balancer_arns,
                    target_type: tg.target_type,
                    registered_targets: registered,
                    healthy_targets: healthy,
                })
            })
            .collect()
    }

    async fn describe_db_instances(&self, region: &str) -> InvResult<Vec<DbInstance>> {
        self.simple(
            region,
            "rds:DescribeDBInstances",
            shapes::DescribeDbInstancesResponse::into_model,
        )
    }

    async fn describe_eks_clusters(&self, region: &str) -> InvResult<Vec<EksCluster>> {
        if !self.in_region(region) {
            return Ok(Vec::new());
        }
        let names = self
            .op::<shapes::ListClustersResponse>("eks:ListClusters")?
            .map(|r| r.clusters)
            .unwrap_or_default();
        let versions: Vec<crate::model::EksVersionLifecycle> = self
            .op::<shapes::DescribeClusterVersionsResponse>("eks:DescribeClusterVersions")?
            .map(|r| r.cluster_versions.into_iter().map(Into::into).collect())
            .unwrap_or_default();
        let mut clusters = Vec::new();
        for name in names {
            let Some(desc) =
                self.keyed::<shapes::DescribeClusterResponse>("eks:DescribeCluster", &name)?
            else {
                continue;
            };
            let ng_names = self
                .keyed::<shapes::ListNodegroupsResponse>("eks:ListNodegroups", &name)?
                .map(|r| r.nodegroups)
                .unwrap_or_default();
            let mut nodegroups = Vec::new();
            for ng in ng_names {
                if let Some(d) = self.keyed::<shapes::DescribeNodegroupResponse>(
                    "eks:DescribeNodegroup",
                    &format!("{name}/{ng}"),
                )? {
                    nodegroups.push(d.nodegroup.into());
                }
            }
            let fargate = self
                .keyed::<shapes::ListFargateProfilesResponse>("eks:ListFargateProfiles", &name)?
                .map(|r| r.fargate_profile_names)
                .unwrap_or_default();
            clusters.push(
                desc.cluster
                    .into_model(self.loc(), nodegroups, fargate, &versions),
            );
        }
        Ok(clusters)
    }

    async fn describe_log_groups(&self, region: &str) -> InvResult<Vec<LogGroup>> {
        self.simple(
            region,
            "logs:DescribeLogGroups",
            shapes::DescribeLogGroupsResponse::into_model,
        )
    }

    async fn list_buckets(&self) -> InvResult<Vec<Bucket>> {
        let Some(resp) = self.op::<shapes::ListBucketsResponse>("s3:ListBuckets")? else {
            return Ok(Vec::new());
        };
        resp.buckets
            .into_iter()
            .map(|b| {
                let region = match b.bucket_region {
                    Some(r) => r,
                    None => self
                        .keyed::<shapes::GetBucketLocationResponse>(
                            "s3:GetBucketLocation",
                            &b.name,
                        )?
                        .map(|l| l.region())
                        .unwrap_or_else(|| self.region.clone()),
                };
                let lifecycle = self
                    .keyed::<shapes::GetBucketLifecycleResponse>(
                        "s3:GetBucketLifecycleConfiguration",
                        &b.name,
                    )?
                    .map(|l| l.status())
                    .unwrap_or(LifecycleStatus::Unknown);
                let encryption = self
                    .keyed::<shapes::GetBucketEncryptionResponse>(
                        "s3:GetBucketEncryption",
                        &b.name,
                    )?
                    .and_then(shapes::GetBucketEncryptionResponse::into_model);
                Ok(Bucket {
                    account_id: self.account_id.clone(),
                    region,
                    name: b.name,
                    creation_date: b.creation_date,
                    lifecycle,
                    encryption,
                })
            })
            .collect()
    }

    async fn get_metric_data(
        &self,
        region: &str,
        queries: &[MetricQuery],
        _start: DateTime<Utc>,
        _end: DateTime<Utc>,
    ) -> InvResult<Vec<MetricSeries>> {
        if !self.in_region(region) {
            return Ok(Vec::new());
        }
        let Some(resp) = self.op::<shapes::GetMetricDataResponse>("cloudwatch:GetMetricData")?
        else {
            return Ok(Vec::new());
        };
        let mut results: Vec<Option<shapes::MetricDataResult>> =
            resp.metric_data_results.into_iter().map(Some).collect();
        let mut out = Vec::new();
        for q in queries {
            let pos = results
                .iter()
                .position(|r| r.as_ref().is_some_and(|r| r.id == q.id))
                .or_else(|| {
                    results.iter().position(|r| {
                        r.as_ref()
                            .and_then(|r| r.label.as_deref())
                            .is_some_and(|l| label_answers(l, q))
                    })
                });
            if let Some(mut r) = pos.and_then(|p| results[p].take()) {
                r.id = q.id.clone();
                out.push(MetricSeries::from(r));
            }
        }
        Ok(out)
    }

    async fn lookup_change_events(&self, region: &str) -> InvResult<Vec<ChangeEvent>> {
        if !self.in_region(region) {
            return Ok(Vec::new());
        }
        let mut events: Vec<ChangeEvent> = self
            .op::<shapes::LookupEventsResponse>("cloudtrail:LookupEvents")?
            .map(|r| {
                r.events
                    .into_iter()
                    .filter_map(shapes::LookupEvent::into_change)
                    .collect()
            })
            .unwrap_or_default();
        for e in &self.trail {
            if !events
                .iter()
                .any(|x| x.event_time == e.event_time && x.event_name == e.event_name)
            {
                events.push(e.clone());
            }
        }
        events.sort_by_key(|e| e.event_time);
        Ok(events)
    }

    async fn get_cost_and_usage(
        &self,
        _start: NaiveDate,
        _end: NaiveDate,
    ) -> InvResult<CostReport> {
        const OP: &str = "ce:GetCostAndUsage";
        let resp = self
            .op::<shapes::GetCostAndUsageResponse>(OP)?
            .ok_or(InventoryError::Api {
                operation: OP,
                message: "not present in fixture".to_owned(),
            })?;
        resp.into_model().map_err(|message| InventoryError::Decode {
            operation: OP,
            message,
        })
    }
}

/// A descriptive `Label` (`"AWS/Usage CallCount KMS Decrypt"`, `"AWS/S3 GetRequests my-bucket
/// EntireBucket"`) answers a query when it names the metric and the resource as whole tokens.
fn label_answers(label: &str, q: &MetricQuery) -> bool {
    let tokens: Vec<&str> = label
        .split(|c: char| c.is_whitespace() || c == ',' || c == '|')
        .filter(|t| !t.is_empty())
        .collect();
    let has = |t: &str| tokens.contains(&t);
    has(q.kind.metric_name())
        && has(&q.resource_id)
        && (q.kind != crate::model::MetricKind::KmsCallCount || has("KMS"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{CollectOptions, collect};

    const FIXTURE: &str = r#"{
      "_meta": {"account_id": "123456789012", "region": "eu-west-1", "captured_at": "2026-12-01T00:00:00Z"},
      "ec2:DescribeVolumes": {"Volumes": [{
        "Attachments": [], "AvailabilityZone": "eu-west-1a", "CreateTime": "2026-10-01T10:00:00.000Z",
        "Encrypted": true, "Size": 500, "SnapshotId": "", "State": "available", "VolumeId": "vol-0aaa",
        "Iops": 1500, "VolumeType": "gp2", "MultiAttachEnabled": false,
        "Tags": [{"Key": "Name", "Value": "ci-scratch"}]}]},
      "eks:ListClusters": {"clusters": ["dev"]},
      "eks:DescribeCluster": {"dev": {"cluster": {"name": "dev", "status": "ACTIVE", "version": "1.31",
        "createdAt": 1761991200.123, "tags": {"env": "dev"}}}},
      "eks:ListNodegroups": {"dev": {"nodegroups": ["ng"]}},
      "eks:DescribeNodegroup": {"dev/ng": {"nodegroup": {"nodegroupName": "ng", "status": "ACTIVE",
        "instanceTypes": ["m5.xlarge"], "scalingConfig": {"minSize": 0, "maxSize": 3, "desiredSize": 0}}}},
      "s3:ListBuckets": {"Buckets": [{"Name": "logs-archive", "CreationDate": "2024-01-01T00:00:00Z"}]},
      "s3:GetBucketLocation": {"logs-archive": {"LocationConstraint": "eu-west-1"}},
      "s3:GetBucketLifecycleConfiguration": {"logs-archive": {"Error": {"Code": "NoSuchLifecycleConfiguration", "Message": "The lifecycle configuration does not exist"}}},
      "cloudwatch:GetMetricData": {"MetricDataResults": [
        {"Id": "s3size_logs_archive", "Label": "BucketSizeBytes", "Timestamps": ["2026-11-30T00:00:00Z"], "Values": [1.0e12], "StatusCode": "Complete"},
        {"Id": "unrequested", "Timestamps": [], "Values": [], "StatusCode": "Complete"}]}
    }"#;

    #[tokio::test]
    async fn collects_fixture() {
        let fx = FixtureInventory::from_json("test", FIXTURE).unwrap();
        let now = fx.captured_at().unwrap();
        let inv = collect(&fx, &CollectOptions::new(now)).await;

        assert_eq!(inv.volumes.len(), 1);
        assert_eq!(inv.volumes[0].volume_type, crate::model::VolumeType::Gp2);
        assert!(inv.volumes[0].snapshot_id.is_none());
        assert_eq!(inv.eks_clusters[0].nodegroups[0].desired_size, 0);
        assert!(inv.eks_clusters[0].created_at.is_some());
        assert_eq!(inv.buckets[0].lifecycle, LifecycleStatus::NotConfigured);
        assert_eq!(
            inv.metrics.len(),
            1,
            "only requested metric ids are returned"
        );
        // No ce:GetCostAndUsage in this fixture -> warning, not failure.
        assert!(inv.costs.is_none());
        assert!(
            inv.warnings
                .iter()
                .any(|w| w.contains("ce:GetCostAndUsage"))
        );
    }

    #[tokio::test]
    async fn other_regions_are_empty() {
        let fx = FixtureInventory::from_json("test", FIXTURE).unwrap();
        assert!(fx.describe_volumes("us-east-1").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn reads_sibling_cloudtrail_and_label_matched_metrics() {
        let dir = std::env::temp_dir().join(format!("cloudsweep-fx-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("aws.json"),
            r#"{"_meta": {"region": "eu-west-1", "captured_at": "2026-11-02T00:00:00Z"},
              "s3:ListBuckets": {"Buckets": [{"Name": "raw", "BucketRegion": "eu-west-1"}]},
              "s3:GetBucketEncryption": {"raw": {"ServerSideEncryptionConfiguration": {"Rules": [
                {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": "k"}}]}}},
              "cloudwatch:GetMetricData": {"MetricDataResults": [
                {"Id": "anything", "Label": "AWS/Usage CallCount KMS Decrypt",
                 "Timestamps": ["2026-11-01T00:00:00Z"], "Values": [5.0e6]}]}}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("cloudtrail.jsonl"),
            concat!(
                r#"{"eventTime":"2026-10-29T15:42:18Z","eventSource":"s3.amazonaws.com","eventName":"PutBucketEncryption","readOnly":false,"requestParameters":{"bucketName":"raw"},"userIdentity":{"sessionContext":{"sessionIssuer":{"userName":"ci"}}}}"#,
                "\n",
                r#"{"eventTime":"2026-10-29T15:43:00Z","eventSource":"s3.amazonaws.com","eventName":"GetBucketEncryption","readOnly":true}"#,
                "\n"
            ),
        )
        .unwrap();
        let fx = FixtureInventory::from_path(&dir.join("aws.json")).unwrap();
        let inv = collect(&fx, &CollectOptions::new(fx.captured_at().unwrap())).await;
        std::fs::remove_dir_all(&dir).ok();

        let enc = inv.buckets[0].encryption.as_ref().unwrap();
        assert!(enc.is_sse_kms());
        assert_eq!(enc.bucket_key_enabled, None);
        assert_eq!(inv.change_events.len(), 1, "read-only events are dropped");
        assert!(inv.change_events[0].touches("raw"));
        assert_eq!(inv.change_events[0].username.as_deref(), Some("ci"));
        let s = inv
            .metrics
            .get(
                "123456789012",
                "eu-west-1",
                crate::model::MetricKind::KmsCallCount,
                "Decrypt",
            )
            .expect("label-matched series");
        assert_eq!(s.values(), vec![5.0e6]);
    }
}
