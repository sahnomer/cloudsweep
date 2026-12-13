//! Serde mirrors of the AWS API response shapes cloudsweep reads (the JSON the AWS CLI
//! prints, e.g. `aws ec2 describe-volumes --output json`), plus conversion into the model.
//!
//! Only the fields cloudsweep uses are declared; everything else is ignored, so fixtures
//! can be pasted verbatim from real CLI output.

use std::collections::BTreeMap;

use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use serde::{Deserialize, Deserializer};

use crate::model::{self, Tags};

// ---------------------------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------------------------

/// Accepts RFC 3339 strings (CLI output) or epoch seconds (raw REST JSON, e.g. EKS).
fn flex_time<'de, D: Deserializer<'de>>(d: D) -> Result<Option<DateTime<Utc>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Str(String),
        Num(f64),
    }
    Ok(match Option::<Raw>::deserialize(d)? {
        None => None,
        Some(Raw::Str(s)) => Some(
            DateTime::parse_from_rfc3339(&s)
                .map_err(serde::de::Error::custom)?
                .with_timezone(&Utc),
        ),
        Some(Raw::Num(secs)) => Utc.timestamp_millis_opt((secs * 1000.0) as i64).single(),
    })
}

/// Epoch milliseconds (CloudWatch Logs `creationTime`).
fn epoch_millis<'de, D: Deserializer<'de>>(d: D) -> Result<Option<DateTime<Utc>>, D::Error> {
    Ok(Option::<i64>::deserialize(d)?.and_then(|ms| Utc.timestamp_millis_opt(ms).single()))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Tag {
    pub key: String,
    #[serde(default)]
    pub value: String,
}

fn tags(list: Vec<Tag>) -> Tags {
    list.into_iter().map(|t| (t.key, t.value)).collect()
}

/// Location attached to converted resources.
#[derive(Debug, Clone, Copy)]
pub struct Loc<'a> {
    pub account_id: &'a str,
    pub region: &'a str,
}

// ---------------------------------------------------------------------------------------------
// EC2
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DescribeInstancesResponse {
    #[serde(default)]
    pub reservations: Vec<Reservation>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Reservation {
    #[serde(default)]
    pub instances: Vec<Ec2Instance>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct InstanceState {
    pub name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Ec2Instance {
    pub instance_id: String,
    pub instance_type: String,
    pub state: InstanceState,
    #[serde(default, deserialize_with = "flex_time")]
    pub launch_time: Option<DateTime<Utc>>,
    pub architecture: Option<String>,
    pub platform_details: Option<String>,
    pub vpc_id: Option<String>,
    #[serde(default)]
    pub tags: Vec<Tag>,
}

impl DescribeInstancesResponse {
    pub fn into_model(self, loc: Loc<'_>) -> Vec<model::Instance> {
        self.reservations
            .into_iter()
            .flat_map(|r| r.instances)
            .map(|i| model::Instance {
                account_id: loc.account_id.to_owned(),
                region: loc.region.to_owned(),
                instance_id: i.instance_id,
                instance_type: i.instance_type,
                state: i.state.name,
                launch_time: i.launch_time,
                architecture: i.architecture,
                platform_details: i.platform_details,
                vpc_id: i.vpc_id,
                tags: tags(i.tags),
            })
            .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DescribeVolumesResponse {
    #[serde(default)]
    pub volumes: Vec<Ec2Volume>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct VolumeAttachment {
    pub instance_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Ec2Volume {
    pub volume_id: String,
    pub availability_zone: String,
    pub volume_type: String,
    pub size: u32,
    pub iops: Option<u32>,
    pub throughput: Option<u32>,
    pub state: String,
    #[serde(default, deserialize_with = "flex_time")]
    pub create_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub attachments: Vec<VolumeAttachment>,
    pub snapshot_id: Option<String>,
    #[serde(default)]
    pub tags: Vec<Tag>,
}

impl DescribeVolumesResponse {
    pub fn into_model(self, loc: Loc<'_>) -> Vec<model::Volume> {
        self.volumes
            .into_iter()
            .map(|v| model::Volume {
                account_id: loc.account_id.to_owned(),
                region: loc.region.to_owned(),
                volume_id: v.volume_id,
                availability_zone: v.availability_zone,
                volume_type: v.volume_type.parse().unwrap_or(model::VolumeType::Other),
                size_gib: v.size,
                iops: v.iops,
                throughput: v.throughput,
                state: v.state,
                create_time: v.create_time,
                attached_instance_ids: v
                    .attachments
                    .into_iter()
                    .filter_map(|a| a.instance_id)
                    .collect(),
                snapshot_id: v.snapshot_id.filter(|s| !s.is_empty()),
                tags: tags(v.tags),
            })
            .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DescribeSnapshotsResponse {
    #[serde(default)]
    pub snapshots: Vec<Ec2Snapshot>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Ec2Snapshot {
    pub snapshot_id: String,
    pub volume_id: Option<String>,
    pub volume_size: u32,
    #[serde(default, deserialize_with = "flex_time")]
    pub start_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub description: String,
    pub state: String,
    pub storage_tier: Option<String>,
    #[serde(default)]
    pub tags: Vec<Tag>,
}

impl DescribeSnapshotsResponse {
    pub fn into_model(self, loc: Loc<'_>) -> Vec<model::Snapshot> {
        self.snapshots
            .into_iter()
            .map(|s| model::Snapshot {
                account_id: loc.account_id.to_owned(),
                region: loc.region.to_owned(),
                snapshot_id: s.snapshot_id,
                volume_id: s.volume_id,
                volume_size_gib: s.volume_size,
                start_time: s.start_time,
                description: s.description,
                state: s.state,
                storage_tier: s.storage_tier,
                tags: tags(s.tags),
            })
            .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DescribeImagesResponse {
    #[serde(default)]
    pub images: Vec<Ec2Image>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct EbsBlockDevice {
    pub snapshot_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct BlockDeviceMapping {
    pub ebs: Option<EbsBlockDevice>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Ec2Image {
    pub image_id: String,
    pub name: Option<String>,
    pub state: String,
    #[serde(default)]
    pub block_device_mappings: Vec<BlockDeviceMapping>,
    #[serde(default)]
    pub tags: Vec<Tag>,
}

impl DescribeImagesResponse {
    pub fn into_model(self, loc: Loc<'_>) -> Vec<model::Image> {
        self.images
            .into_iter()
            .map(|i| model::Image {
                account_id: loc.account_id.to_owned(),
                region: loc.region.to_owned(),
                image_id: i.image_id,
                name: i.name,
                state: i.state,
                snapshot_ids: i
                    .block_device_mappings
                    .into_iter()
                    .filter_map(|m| m.ebs?.snapshot_id)
                    .collect(),
                tags: tags(i.tags),
            })
            .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DescribeAddressesResponse {
    #[serde(default)]
    pub addresses: Vec<Ec2Address>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Ec2Address {
    pub allocation_id: Option<String>,
    pub public_ip: String,
    pub association_id: Option<String>,
    pub instance_id: Option<String>,
    pub network_interface_id: Option<String>,
    pub domain: Option<String>,
    #[serde(default)]
    pub tags: Vec<Tag>,
}

impl DescribeAddressesResponse {
    pub fn into_model(self, loc: Loc<'_>) -> Vec<model::Address> {
        self.addresses
            .into_iter()
            .map(|a| model::Address {
                account_id: loc.account_id.to_owned(),
                region: loc.region.to_owned(),
                allocation_id: a.allocation_id,
                public_ip: a.public_ip,
                association_id: a.association_id,
                instance_id: a.instance_id.filter(|s| !s.is_empty()),
                network_interface_id: a.network_interface_id,
                domain: a.domain,
                tags: tags(a.tags),
            })
            .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DescribeNatGatewaysResponse {
    #[serde(default)]
    pub nat_gateways: Vec<Ec2NatGateway>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Ec2NatGateway {
    pub nat_gateway_id: String,
    pub vpc_id: String,
    pub subnet_id: Option<String>,
    pub state: String,
    pub connectivity_type: Option<String>,
    #[serde(default, deserialize_with = "flex_time")]
    pub create_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub tags: Vec<Tag>,
}

impl DescribeNatGatewaysResponse {
    pub fn into_model(self, loc: Loc<'_>) -> Vec<model::NatGateway> {
        self.nat_gateways
            .into_iter()
            .map(|n| model::NatGateway {
                account_id: loc.account_id.to_owned(),
                region: loc.region.to_owned(),
                nat_gateway_id: n.nat_gateway_id,
                vpc_id: n.vpc_id,
                subnet_id: n.subnet_id,
                state: n.state,
                connectivity_type: n.connectivity_type,
                create_time: n.create_time,
                tags: tags(n.tags),
            })
            .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DescribeVpcEndpointsResponse {
    #[serde(default)]
    pub vpc_endpoints: Vec<Ec2VpcEndpoint>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Ec2VpcEndpoint {
    pub vpc_endpoint_id: String,
    pub vpc_endpoint_type: String,
    pub vpc_id: String,
    pub service_name: String,
    pub state: String,
    #[serde(default)]
    pub route_table_ids: Vec<String>,
    #[serde(default)]
    pub tags: Vec<Tag>,
}

impl DescribeVpcEndpointsResponse {
    pub fn into_model(self, loc: Loc<'_>) -> Vec<model::VpcEndpoint> {
        self.vpc_endpoints
            .into_iter()
            .map(|e| model::VpcEndpoint {
                account_id: loc.account_id.to_owned(),
                region: loc.region.to_owned(),
                vpc_endpoint_id: e.vpc_endpoint_id,
                vpc_id: e.vpc_id,
                service_name: e.service_name,
                endpoint_type: e.vpc_endpoint_type,
                state: e.state,
                route_table_ids: e.route_table_ids,
                tags: tags(e.tags),
            })
            .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DescribeRouteTablesResponse {
    #[serde(default)]
    pub route_tables: Vec<Ec2RouteTable>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Ec2Route {
    pub destination_cidr_block: Option<String>,
    pub destination_prefix_list_id: Option<String>,
    pub gateway_id: Option<String>,
    pub nat_gateway_id: Option<String>,
    pub state: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Ec2RouteTableAssociation {
    #[serde(default)]
    pub main: bool,
    pub subnet_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Ec2RouteTable {
    pub route_table_id: String,
    pub vpc_id: String,
    #[serde(default)]
    pub routes: Vec<Ec2Route>,
    #[serde(default)]
    pub associations: Vec<Ec2RouteTableAssociation>,
    #[serde(default)]
    pub tags: Vec<Tag>,
}

impl DescribeRouteTablesResponse {
    pub fn into_model(self, loc: Loc<'_>) -> Vec<model::RouteTable> {
        self.route_tables
            .into_iter()
            .map(|rt| model::RouteTable {
                account_id: loc.account_id.to_owned(),
                region: loc.region.to_owned(),
                is_main: rt.associations.iter().any(|a| a.main),
                associated_subnet_ids: rt
                    .associations
                    .into_iter()
                    .filter_map(|a| a.subnet_id)
                    .collect(),
                route_table_id: rt.route_table_id,
                vpc_id: rt.vpc_id,
                routes: rt
                    .routes
                    .into_iter()
                    .map(|r| model::Route {
                        destination_cidr_block: r.destination_cidr_block,
                        destination_prefix_list_id: r.destination_prefix_list_id,
                        gateway_id: r.gateway_id,
                        nat_gateway_id: r.nat_gateway_id,
                        state: r.state,
                    })
                    .collect(),
                tags: tags(rt.tags),
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// ELBv2
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DescribeLoadBalancersResponse {
    #[serde(default)]
    pub load_balancers: Vec<Elbv2LoadBalancer>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct LbState {
    pub code: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Elbv2LoadBalancer {
    pub load_balancer_arn: String,
    pub load_balancer_name: String,
    #[serde(rename = "Type")]
    pub lb_type: String,
    pub scheme: Option<String>,
    pub state: Option<LbState>,
    #[serde(default, deserialize_with = "flex_time")]
    pub created_time: Option<DateTime<Utc>>,
    pub vpc_id: Option<String>,
    #[serde(rename = "DNSName")]
    pub dns_name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DescribeTagsResponse {
    #[serde(default)]
    pub tag_descriptions: Vec<TagDescription>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TagDescription {
    pub resource_arn: String,
    #[serde(default)]
    pub tags: Vec<Tag>,
}

impl DescribeLoadBalancersResponse {
    pub fn into_model(
        self,
        loc: Loc<'_>,
        tag_response: Option<DescribeTagsResponse>,
    ) -> Vec<model::LoadBalancer> {
        let mut tag_map: BTreeMap<String, Tags> = tag_response
            .map(|t| {
                t.tag_descriptions
                    .into_iter()
                    .map(|d| (d.resource_arn, tags(d.tags)))
                    .collect()
            })
            .unwrap_or_default();
        self.load_balancers
            .into_iter()
            .map(|lb| model::LoadBalancer {
                account_id: loc.account_id.to_owned(),
                region: loc.region.to_owned(),
                tags: tag_map.remove(&lb.load_balancer_arn).unwrap_or_default(),
                arn: lb.load_balancer_arn,
                name: lb.load_balancer_name,
                lb_type: lb.lb_type,
                scheme: lb.scheme,
                state: lb.state.map(|s| s.code).unwrap_or_else(|| "unknown".into()),
                created_time: lb.created_time,
                vpc_id: lb.vpc_id,
                dns_name: lb.dns_name,
            })
            .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DescribeTargetGroupsResponse {
    #[serde(default)]
    pub target_groups: Vec<Elbv2TargetGroup>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Elbv2TargetGroup {
    pub target_group_arn: String,
    pub target_group_name: String,
    #[serde(default)]
    pub load_balancer_arns: Vec<String>,
    pub target_type: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DescribeTargetHealthResponse {
    #[serde(default)]
    pub target_health_descriptions: Vec<TargetHealthDescription>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TargetHealthDescription {
    pub target_health: Option<TargetHealth>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TargetHealth {
    pub state: Option<String>,
}

impl DescribeTargetHealthResponse {
    /// `(registered, healthy)`
    pub fn counts(&self) -> (u32, u32) {
        let registered = self.target_health_descriptions.len() as u32;
        let healthy = self
            .target_health_descriptions
            .iter()
            .filter(|d| {
                d.target_health
                    .as_ref()
                    .and_then(|h| h.state.as_deref())
                    .is_some_and(|s| s == "healthy")
            })
            .count() as u32;
        (registered, healthy)
    }
}

// ---------------------------------------------------------------------------------------------
// RDS
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct DescribeDbInstancesResponse {
    #[serde(rename = "DBInstances", default)]
    pub db_instances: Vec<RdsDbInstance>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RdsDbInstance {
    #[serde(rename = "DBInstanceIdentifier")]
    pub db_instance_identifier: String,
    #[serde(rename = "DBInstanceArn")]
    pub db_instance_arn: Option<String>,
    #[serde(rename = "DBInstanceClass")]
    pub db_instance_class: String,
    pub engine: String,
    pub engine_version: Option<String>,
    #[serde(rename = "MultiAZ", default)]
    pub multi_az: bool,
    #[serde(rename = "DBInstanceStatus")]
    pub db_instance_status: String,
    #[serde(default)]
    pub allocated_storage: u32,
    pub storage_type: Option<String>,
    #[serde(default, deserialize_with = "flex_time")]
    pub instance_create_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub tag_list: Vec<Tag>,
}

impl DescribeDbInstancesResponse {
    pub fn into_model(self, loc: Loc<'_>) -> Vec<model::DbInstance> {
        self.db_instances
            .into_iter()
            .map(|d| model::DbInstance {
                account_id: loc.account_id.to_owned(),
                region: loc.region.to_owned(),
                db_instance_identifier: d.db_instance_identifier,
                arn: d.db_instance_arn,
                class: d.db_instance_class,
                engine: d.engine,
                engine_version: d.engine_version,
                multi_az: d.multi_az,
                status: d.db_instance_status,
                allocated_storage_gib: d.allocated_storage,
                storage_type: d.storage_type,
                create_time: d.instance_create_time,
                tags: tags(d.tag_list),
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// EKS (REST/JSON, camelCase)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct ListClustersResponse {
    #[serde(default)]
    pub clusters: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct DescribeClusterResponse {
    pub cluster: EksClusterShape,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EksClusterShape {
    pub name: String,
    pub arn: Option<String>,
    pub version: Option<String>,
    pub status: String,
    #[serde(default, deserialize_with = "flex_time")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub tags: Tags,
    pub upgrade_policy: Option<UpgradePolicy>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpgradePolicy {
    pub support_type: Option<String>,
}

/// `eks:DescribeClusterVersions`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DescribeClusterVersionsResponse {
    #[serde(default)]
    pub cluster_versions: Vec<ClusterVersionShape>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterVersionShape {
    pub cluster_version: String,
    pub status: Option<String>,
    pub version_status: Option<String>,
    #[serde(default, deserialize_with = "flex_time")]
    pub end_of_standard_support_date: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "flex_time")]
    pub end_of_extended_support_date: Option<DateTime<Utc>>,
}

impl From<ClusterVersionShape> for model::EksVersionLifecycle {
    fn from(v: ClusterVersionShape) -> Self {
        Self {
            version: v.cluster_version,
            status: v.version_status.or(v.status),
            end_of_standard_support: v.end_of_standard_support_date,
            end_of_extended_support: v.end_of_extended_support_date,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct ListNodegroupsResponse {
    #[serde(default)]
    pub nodegroups: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct DescribeNodegroupResponse {
    pub nodegroup: EksNodegroupShape,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScalingConfig {
    #[serde(default)]
    pub min_size: u32,
    #[serde(default)]
    pub max_size: u32,
    #[serde(default)]
    pub desired_size: u32,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EksNodegroupShape {
    pub nodegroup_name: String,
    pub status: String,
    #[serde(default)]
    pub instance_types: Vec<String>,
    pub capacity_type: Option<String>,
    pub scaling_config: Option<ScalingConfig>,
    #[serde(default)]
    pub tags: Tags,
}

impl From<EksNodegroupShape> for model::EksNodegroup {
    fn from(n: EksNodegroupShape) -> Self {
        let sc = n.scaling_config.unwrap_or(ScalingConfig {
            min_size: 0,
            max_size: 0,
            desired_size: 0,
        });
        Self {
            name: n.nodegroup_name,
            status: n.status,
            instance_types: n.instance_types,
            capacity_type: n.capacity_type,
            desired_size: sc.desired_size,
            min_size: sc.min_size,
            max_size: sc.max_size,
            tags: n.tags,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListFargateProfilesResponse {
    #[serde(default)]
    pub fargate_profile_names: Vec<String>,
}

impl EksClusterShape {
    pub fn into_model(
        self,
        loc: Loc<'_>,
        nodegroups: Vec<model::EksNodegroup>,
        fargate_profiles: Vec<String>,
        versions: &[model::EksVersionLifecycle],
    ) -> model::EksCluster {
        let version_lifecycle = self
            .version
            .as_deref()
            .and_then(|v| versions.iter().find(|l| l.version == v))
            .cloned();
        model::EksCluster {
            support_type: self.upgrade_policy.and_then(|p| p.support_type),
            version_lifecycle,
            account_id: loc.account_id.to_owned(),
            region: loc.region.to_owned(),
            name: self.name,
            arn: self.arn,
            version: self.version,
            status: self.status,
            created_at: self.created_at,
            tags: self.tags,
            nodegroups,
            fargate_profiles,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// CloudWatch Logs (camelCase)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DescribeLogGroupsResponse {
    #[serde(default)]
    pub log_groups: Vec<LogGroupShape>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogGroupShape {
    pub log_group_name: String,
    pub arn: Option<String>,
    pub retention_in_days: Option<u32>,
    #[serde(default)]
    pub stored_bytes: u64,
    #[serde(default, deserialize_with = "epoch_millis")]
    pub creation_time: Option<DateTime<Utc>>,
    pub log_group_class: Option<String>,
}

impl DescribeLogGroupsResponse {
    pub fn into_model(self, loc: Loc<'_>) -> Vec<model::LogGroup> {
        self.log_groups
            .into_iter()
            .map(|g| model::LogGroup {
                account_id: loc.account_id.to_owned(),
                region: loc.region.to_owned(),
                name: g.log_group_name,
                arn: g.arn,
                retention_in_days: g.retention_in_days,
                stored_bytes: g.stored_bytes,
                creation_time: g.creation_time,
                log_group_class: g.log_group_class,
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// S3
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ListBucketsResponse {
    #[serde(default)]
    pub buckets: Vec<S3Bucket>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct S3Bucket {
    pub name: String,
    #[serde(default, deserialize_with = "flex_time")]
    pub creation_date: Option<DateTime<Utc>>,
    /// Returned by ListBuckets since 2024; older responses need GetBucketLocation.
    pub bucket_region: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GetBucketLocationResponse {
    pub location_constraint: Option<String>,
}

impl GetBucketLocationResponse {
    /// `null` means us-east-1 and the legacy `EU` means eu-west-1.
    pub fn region(&self) -> String {
        match self.location_constraint.as_deref() {
            None | Some("") => "us-east-1".to_owned(),
            Some("EU") => "eu-west-1".to_owned(),
            Some(r) => r.to_owned(),
        }
    }
}

/// Either `{"Rules": [...]}` or an error document such as
/// `{"Error": {"Code": "NoSuchLifecycleConfiguration"}}`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GetBucketLifecycleResponse {
    #[serde(default)]
    pub rules: Option<Vec<serde_json::Value>>,
    pub error: Option<ErrorShape>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ErrorShape {
    pub code: String,
    #[serde(default)]
    pub message: String,
}

impl GetBucketLifecycleResponse {
    pub fn status(&self) -> model::LifecycleStatus {
        match (&self.rules, &self.error) {
            (Some(rules), _) if !rules.is_empty() => {
                model::LifecycleStatus::Configured(rules.len())
            }
            (_, Some(e)) if e.code == "NoSuchLifecycleConfiguration" => {
                model::LifecycleStatus::NotConfigured
            }
            (Some(_), None) => model::LifecycleStatus::NotConfigured,
            _ => model::LifecycleStatus::Unknown,
        }
    }
}

/// `s3:GetBucketEncryption`: `{"ServerSideEncryptionConfiguration": {"Rules": [...]}}` or an
/// error document (`ServerSideEncryptionConfigurationNotFoundError`).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GetBucketEncryptionResponse {
    pub server_side_encryption_configuration: Option<SseConfiguration>,
    pub error: Option<ErrorShape>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct SseConfiguration {
    #[serde(default)]
    pub rules: Vec<SseRule>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct SseRule {
    pub apply_server_side_encryption_by_default: Option<SseDefault>,
    pub bucket_key_enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct SseDefault {
    #[serde(rename = "SSEAlgorithm")]
    pub sse_algorithm: String,
    #[serde(rename = "KMSMasterKeyID")]
    pub kms_master_key_id: Option<String>,
}

impl GetBucketEncryptionResponse {
    pub fn into_model(self) -> Option<model::BucketEncryption> {
        let rule = self
            .server_side_encryption_configuration?
            .rules
            .into_iter()
            .next()?;
        let d = rule.apply_server_side_encryption_by_default?;
        Some(model::BucketEncryption {
            sse_algorithm: d.sse_algorithm,
            kms_master_key_id: d.kms_master_key_id,
            bucket_key_enabled: rule.bucket_key_enabled,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// CloudTrail
// ---------------------------------------------------------------------------------------------

/// `cloudtrail:LookupEvents`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct LookupEventsResponse {
    #[serde(default)]
    pub events: Vec<LookupEvent>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct LookupEvent {
    pub event_name: String,
    #[serde(default, deserialize_with = "flex_time")]
    pub event_time: Option<DateTime<Utc>>,
    pub event_source: Option<String>,
    pub username: Option<String>,
    #[serde(default)]
    pub resources: Vec<LookupResource>,
    /// The full record as a JSON string.
    pub cloud_trail_event: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct LookupResource {
    pub resource_name: Option<String>,
}

/// One CloudTrail record (trail file / `cloudtrail.jsonl` line), camelCase.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudTrailRecord {
    pub event_name: String,
    #[serde(default, deserialize_with = "flex_time")]
    pub event_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub event_source: String,
    pub user_identity: Option<serde_json::Value>,
    pub request_parameters: Option<serde_json::Value>,
    #[serde(default)]
    pub resources: Vec<serde_json::Value>,
    pub read_only: Option<bool>,
}

/// Request parameters that name the resource a write call changed.
const RESOURCE_PARAMS: &[&str] = &["bucketName", "name", "clusterName", "keyId", "logGroupName"];

impl CloudTrailRecord {
    /// Management write events become [`model::ChangeEvent`]s; reads and data events are dropped.
    pub fn into_change(self) -> Option<model::ChangeEvent> {
        if self.read_only == Some(true) {
            return None;
        }
        let event_time = self.event_time?;
        let mut resources: Vec<String> = self
            .resources
            .iter()
            .filter_map(|r| {
                r.get("ARN")
                    .or_else(|| r.get("arn"))
                    .and_then(|v| v.as_str())
            })
            .map(str::to_owned)
            .collect();
        if let Some(params) = &self.request_parameters {
            for k in RESOURCE_PARAMS {
                if let Some(v) = params.get(*k).and_then(|v| v.as_str()) {
                    resources.push(v.to_owned());
                }
            }
        }
        let username = self.user_identity.as_ref().and_then(|u| {
            u.pointer("/sessionContext/sessionIssuer/userName")
                .or_else(|| u.get("userName"))
                .or_else(|| u.get("arn"))
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        });
        Some(model::ChangeEvent {
            event_time,
            event_source: self.event_source,
            event_name: self.event_name,
            resources,
            username,
            request_parameters: self.request_parameters,
        })
    }
}

impl LookupEvent {
    pub fn into_change(self) -> Option<model::ChangeEvent> {
        // Prefer the embedded full record: it carries requestParameters.
        if let Some(rec) = self
            .cloud_trail_event
            .as_deref()
            .and_then(|s| serde_json::from_str::<CloudTrailRecord>(s).ok())
            && let Some(mut c) = rec.into_change()
        {
            for r in self
                .resources
                .iter()
                .filter_map(|r| r.resource_name.clone())
            {
                if !c.resources.contains(&r) {
                    c.resources.push(r);
                }
            }
            if c.username.is_none() {
                c.username = self.username;
            }
            return Some(c);
        }
        Some(model::ChangeEvent {
            event_time: self.event_time?,
            event_source: self.event_source.unwrap_or_default(),
            event_name: self.event_name,
            resources: self
                .resources
                .into_iter()
                .filter_map(|r| r.resource_name)
                .collect(),
            username: self.username,
            request_parameters: None,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// CloudWatch
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GetMetricDataResponse {
    #[serde(default)]
    pub metric_data_results: Vec<MetricDataResult>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MetricDataResult {
    pub id: String,
    pub label: Option<String>,
    #[serde(default)]
    pub timestamps: Vec<DateTime<Utc>>,
    #[serde(default)]
    pub values: Vec<f64>,
}

impl From<MetricDataResult> for model::MetricSeries {
    fn from(r: MetricDataResult) -> Self {
        let mut points: Vec<_> = r.timestamps.into_iter().zip(r.values).collect();
        points.sort_by_key(|(t, _)| *t);
        Self {
            id: r.id,
            label: r.label,
            points,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Cost Explorer
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GetCostAndUsageResponse {
    #[serde(default)]
    pub group_definitions: Vec<GroupDefinition>,
    #[serde(default)]
    pub results_by_time: Vec<ResultByTime>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GroupDefinition {
    #[serde(rename = "Type")]
    pub group_type: String,
    pub key: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DateInterval {
    pub start: NaiveDate,
    pub end: NaiveDate,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct MetricValue {
    pub amount: String,
    pub unit: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct CostGroup {
    pub keys: Vec<String>,
    pub metrics: BTreeMap<String, MetricValue>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ResultByTime {
    pub time_period: DateInterval,
    #[serde(default)]
    pub groups: Vec<CostGroup>,
    #[serde(default)]
    pub estimated: bool,
}

impl GetCostAndUsageResponse {
    /// Convert, locating the SERVICE / USAGE_TYPE positions from `GroupDefinitions`.
    pub fn into_model(self) -> Result<model::CostReport, String> {
        let pos = |key: &str, default: usize| {
            self.group_definitions
                .iter()
                .position(|g| g.key == key)
                .unwrap_or(default)
        };
        let (svc, usage) = (pos("SERVICE", 0), pos("USAGE_TYPE", 1));
        let mut currency = String::new();
        let mut periods = Vec::new();
        for r in self.results_by_time {
            let mut lines = Vec::new();
            for g in r.groups {
                let metric = g
                    .metrics
                    .get("UnblendedCost")
                    .or_else(|| g.metrics.values().next())
                    .ok_or_else(|| "cost group without metrics".to_owned())?;
                if currency.is_empty() {
                    currency = metric.unit.clone().unwrap_or_else(|| "USD".into());
                }
                let amount: f64 = metric
                    .amount
                    .parse()
                    .map_err(|e| format!("bad amount {:?}: {e}", metric.amount))?;
                lines.push(model::CostLine {
                    service: g.keys.get(svc).cloned().unwrap_or_default(),
                    usage_type: g.keys.get(usage).cloned().unwrap_or_default(),
                    amount,
                });
            }
            periods.push(model::CostPeriod {
                start: r.time_period.start,
                end: r.time_period.end,
                estimated: r.estimated,
                lines,
            });
        }
        periods.sort_by_key(|p| p.start);
        Ok(model::CostReport {
            currency: if currency.is_empty() {
                "USD".into()
            } else {
                currency
            },
            periods,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GetCallerIdentityResponse {
    pub account: String,
}
