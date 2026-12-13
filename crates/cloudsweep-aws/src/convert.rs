//! aws-sdk-rust types -> cloudsweep model.

use std::collections::HashMap;

use chrono::{DateTime, TimeZone, Utc};
use cloudsweep_core::model::{self, Tags};

/// Account/region stamped on every converted resource.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Loc<'a> {
    pub account_id: &'a str,
    pub region: &'a str,
}

impl Loc<'_> {
    fn account(&self) -> String {
        self.account_id.to_owned()
    }
    fn region(&self) -> String {
        self.region.to_owned()
    }
}

pub(crate) fn time(t: Option<&aws_smithy_types::DateTime>) -> Option<DateTime<Utc>> {
    let t = t?;
    Utc.timestamp_opt(t.secs(), t.subsec_nanos()).single()
}

pub(crate) fn smithy_time(t: DateTime<Utc>) -> aws_smithy_types::DateTime {
    aws_smithy_types::DateTime::from_secs(t.timestamp())
}

fn s(v: Option<&str>) -> String {
    v.unwrap_or_default().to_owned()
}

fn o(v: Option<&str>) -> Option<String> {
    v.map(str::to_owned)
}

fn u(v: Option<i32>) -> u32 {
    v.and_then(|x| u32::try_from(x).ok()).unwrap_or(0)
}

macro_rules! tags_fn {
    ($name:ident, $t:ty) => {
        pub(crate) fn $name(tags: &[$t]) -> Tags {
            tags.iter()
                .filter_map(|t| {
                    Some((
                        t.key()?.to_owned(),
                        t.value().unwrap_or_default().to_owned(),
                    ))
                })
                .collect()
        }
    };
}
tags_fn!(ec2_tags, aws_sdk_ec2::types::Tag);
tags_fn!(elb_tags, aws_sdk_elasticloadbalancingv2::types::Tag);
tags_fn!(rds_tags, aws_sdk_rds::types::Tag);

fn map_tags(m: Option<&HashMap<String, String>>) -> Tags {
    m.map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default()
}

pub(crate) fn instance(i: &aws_sdk_ec2::types::Instance, l: Loc<'_>) -> model::Instance {
    model::Instance {
        account_id: l.account(),
        region: l.region(),
        instance_id: s(i.instance_id()),
        instance_type: i
            .instance_type()
            .map(|t| t.as_str().to_owned())
            .unwrap_or_default(),
        state: i
            .state()
            .and_then(|s| s.name())
            .map(|n| n.as_str().to_owned())
            .unwrap_or_default(),
        launch_time: time(i.launch_time()),
        architecture: i.architecture().map(|a| a.as_str().to_owned()),
        platform_details: o(i.platform_details()),
        vpc_id: o(i.vpc_id()),
        tags: ec2_tags(i.tags()),
    }
}

pub(crate) fn volume(v: &aws_sdk_ec2::types::Volume, l: Loc<'_>) -> model::Volume {
    model::Volume {
        account_id: l.account(),
        region: l.region(),
        volume_id: s(v.volume_id()),
        availability_zone: s(v.availability_zone()),
        volume_type: v
            .volume_type()
            .and_then(|t| t.as_str().parse().ok())
            .unwrap_or(model::VolumeType::Other),
        size_gib: u(v.size()),
        iops: v.iops().and_then(|x| u32::try_from(x).ok()),
        throughput: v.throughput().and_then(|x| u32::try_from(x).ok()),
        state: v.state().map(|s| s.as_str().to_owned()).unwrap_or_default(),
        create_time: time(v.create_time()),
        attached_instance_ids: v
            .attachments()
            .iter()
            .filter_map(|a| o(a.instance_id()))
            .collect(),
        snapshot_id: o(v.snapshot_id()).filter(|s| !s.is_empty()),
        tags: ec2_tags(v.tags()),
    }
}

pub(crate) fn snapshot(sn: &aws_sdk_ec2::types::Snapshot, l: Loc<'_>) -> model::Snapshot {
    model::Snapshot {
        account_id: l.account(),
        region: l.region(),
        snapshot_id: s(sn.snapshot_id()),
        volume_id: o(sn.volume_id()),
        volume_size_gib: u(sn.volume_size()),
        start_time: time(sn.start_time()),
        description: s(sn.description()),
        state: sn
            .state()
            .map(|s| s.as_str().to_owned())
            .unwrap_or_default(),
        storage_tier: sn.storage_tier().map(|t| t.as_str().to_owned()),
        tags: ec2_tags(sn.tags()),
    }
}

pub(crate) fn image(i: &aws_sdk_ec2::types::Image, l: Loc<'_>) -> model::Image {
    model::Image {
        account_id: l.account(),
        region: l.region(),
        image_id: s(i.image_id()),
        name: o(i.name()),
        state: i.state().map(|s| s.as_str().to_owned()).unwrap_or_default(),
        snapshot_ids: i
            .block_device_mappings()
            .iter()
            .filter_map(|m| o(m.ebs()?.snapshot_id()))
            .collect(),
        tags: ec2_tags(i.tags()),
    }
}

pub(crate) fn address(a: &aws_sdk_ec2::types::Address, l: Loc<'_>) -> model::Address {
    model::Address {
        account_id: l.account(),
        region: l.region(),
        allocation_id: o(a.allocation_id()),
        public_ip: s(a.public_ip()),
        association_id: o(a.association_id()),
        instance_id: o(a.instance_id()).filter(|s| !s.is_empty()),
        network_interface_id: o(a.network_interface_id()),
        domain: a.domain().map(|d| d.as_str().to_owned()),
        tags: ec2_tags(a.tags()),
    }
}

pub(crate) fn nat_gateway(n: &aws_sdk_ec2::types::NatGateway, l: Loc<'_>) -> model::NatGateway {
    model::NatGateway {
        account_id: l.account(),
        region: l.region(),
        nat_gateway_id: s(n.nat_gateway_id()),
        vpc_id: s(n.vpc_id()),
        subnet_id: o(n.subnet_id()),
        state: n.state().map(|s| s.as_str().to_owned()).unwrap_or_default(),
        connectivity_type: n.connectivity_type().map(|c| c.as_str().to_owned()),
        create_time: time(n.create_time()),
        tags: ec2_tags(n.tags()),
    }
}

pub(crate) fn vpc_endpoint(e: &aws_sdk_ec2::types::VpcEndpoint, l: Loc<'_>) -> model::VpcEndpoint {
    model::VpcEndpoint {
        account_id: l.account(),
        region: l.region(),
        vpc_endpoint_id: s(e.vpc_endpoint_id()),
        vpc_id: s(e.vpc_id()),
        service_name: s(e.service_name()),
        endpoint_type: e
            .vpc_endpoint_type()
            .map(|t| t.as_str().to_owned())
            .unwrap_or_default(),
        state: e.state().map(|s| s.as_str().to_owned()).unwrap_or_default(),
        route_table_ids: e.route_table_ids().to_vec(),
        tags: ec2_tags(e.tags()),
    }
}

pub(crate) fn route_table(rt: &aws_sdk_ec2::types::RouteTable, l: Loc<'_>) -> model::RouteTable {
    model::RouteTable {
        account_id: l.account(),
        region: l.region(),
        route_table_id: s(rt.route_table_id()),
        vpc_id: s(rt.vpc_id()),
        routes: rt
            .routes()
            .iter()
            .map(|r| model::Route {
                destination_cidr_block: o(r.destination_cidr_block()),
                destination_prefix_list_id: o(r.destination_prefix_list_id()),
                gateway_id: o(r.gateway_id()),
                nat_gateway_id: o(r.nat_gateway_id()),
                state: r.state().map(|s| s.as_str().to_owned()),
            })
            .collect(),
        associated_subnet_ids: rt
            .associations()
            .iter()
            .filter_map(|a| o(a.subnet_id()))
            .collect(),
        is_main: rt.associations().iter().any(|a| a.main().unwrap_or(false)),
        tags: ec2_tags(rt.tags()),
    }
}

pub(crate) fn load_balancer(
    lb: &aws_sdk_elasticloadbalancingv2::types::LoadBalancer,
    tags: Tags,
    l: Loc<'_>,
) -> model::LoadBalancer {
    model::LoadBalancer {
        account_id: l.account(),
        region: l.region(),
        arn: s(lb.load_balancer_arn()),
        name: s(lb.load_balancer_name()),
        lb_type: lb
            .r#type()
            .map(|t| t.as_str().to_owned())
            .unwrap_or_default(),
        scheme: lb.scheme().map(|x| x.as_str().to_owned()),
        state: lb
            .state()
            .and_then(|st| st.code())
            .map(|c| c.as_str().to_owned())
            .unwrap_or_else(|| "unknown".to_owned()),
        created_time: time(lb.created_time()),
        vpc_id: o(lb.vpc_id()),
        dns_name: o(lb.dns_name()),
        tags,
    }
}

pub(crate) fn db_instance(d: &aws_sdk_rds::types::DbInstance, l: Loc<'_>) -> model::DbInstance {
    model::DbInstance {
        account_id: l.account(),
        region: l.region(),
        db_instance_identifier: s(d.db_instance_identifier()),
        arn: o(d.db_instance_arn()),
        class: s(d.db_instance_class()),
        engine: s(d.engine()),
        engine_version: o(d.engine_version()),
        multi_az: d.multi_az().unwrap_or(false),
        status: s(d.db_instance_status()),
        allocated_storage_gib: u(d.allocated_storage()),
        storage_type: o(d.storage_type()),
        create_time: time(d.instance_create_time()),
        tags: rds_tags(d.tag_list()),
    }
}

pub(crate) fn nodegroup(n: &aws_sdk_eks::types::Nodegroup) -> model::EksNodegroup {
    let sc = n.scaling_config();
    model::EksNodegroup {
        name: s(n.nodegroup_name()),
        status: n
            .status()
            .map(|x| x.as_str().to_owned())
            .unwrap_or_default(),
        instance_types: n.instance_types().to_vec(),
        capacity_type: n.capacity_type().map(|c| c.as_str().to_owned()),
        desired_size: u(sc.and_then(|c| c.desired_size())),
        min_size: u(sc.and_then(|c| c.min_size())),
        max_size: u(sc.and_then(|c| c.max_size())),
        tags: map_tags(n.tags()),
    }
}

pub(crate) fn eks_version(
    v: &aws_sdk_eks::types::ClusterVersionInformation,
) -> Option<model::EksVersionLifecycle> {
    Some(model::EksVersionLifecycle {
        version: v.cluster_version()?.to_owned(),
        status: v
            .version_status()
            .map(|x| x.as_str().to_owned())
            .or_else(|| v.status().map(|x| x.as_str().to_owned())),
        end_of_standard_support: time(v.end_of_standard_support_date()),
        end_of_extended_support: time(v.end_of_extended_support_date()),
    })
}

pub(crate) fn bucket_encryption(
    out: &aws_sdk_s3::operation::get_bucket_encryption::GetBucketEncryptionOutput,
) -> Option<model::BucketEncryption> {
    let rule = out
        .server_side_encryption_configuration()?
        .rules()
        .first()?;
    let d = rule.apply_server_side_encryption_by_default()?;
    Some(model::BucketEncryption {
        sse_algorithm: d.sse_algorithm().as_str().to_owned(),
        kms_master_key_id: o(d.kms_master_key_id()),
        bucket_key_enabled: rule.bucket_key_enabled(),
    })
}

pub(crate) fn eks_cluster(
    c: &aws_sdk_eks::types::Cluster,
    nodegroups: Vec<model::EksNodegroup>,
    fargate_profiles: Vec<String>,
    versions: &[model::EksVersionLifecycle],
    l: Loc<'_>,
) -> model::EksCluster {
    let version_lifecycle = c
        .version()
        .and_then(|v| versions.iter().find(|x| x.version == v))
        .cloned();
    model::EksCluster {
        support_type: c
            .upgrade_policy()
            .and_then(|p| p.support_type())
            .map(|t| t.as_str().to_owned()),
        version_lifecycle,
        account_id: l.account(),
        region: l.region(),
        name: s(c.name()),
        arn: o(c.arn()),
        version: o(c.version()),
        status: c
            .status()
            .map(|x| x.as_str().to_owned())
            .unwrap_or_default(),
        created_at: time(c.created_at()),
        tags: map_tags(c.tags()),
        nodegroups,
        fargate_profiles,
    }
}

pub(crate) fn log_group(
    g: &aws_sdk_cloudwatchlogs::types::LogGroup,
    l: Loc<'_>,
) -> model::LogGroup {
    model::LogGroup {
        account_id: l.account(),
        region: l.region(),
        name: s(g.log_group_name()),
        arn: o(g.arn()),
        retention_in_days: g.retention_in_days().and_then(|d| u32::try_from(d).ok()),
        stored_bytes: g
            .stored_bytes()
            .and_then(|b| u64::try_from(b).ok())
            .unwrap_or(0),
        creation_time: g
            .creation_time()
            .and_then(|ms| Utc.timestamp_millis_opt(ms).single()),
        log_group_class: g.log_group_class().map(|c| c.as_str().to_owned()),
    }
}

pub(crate) fn metric_result(
    r: &aws_sdk_cloudwatch::types::MetricDataResult,
) -> model::MetricSeries {
    model::MetricSeries {
        id: s(r.id()),
        label: o(r.label()),
        points: r
            .timestamps()
            .iter()
            .zip(r.values())
            .filter_map(|(t, v)| Some((time(Some(t))?, *v)))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_volume_and_tags() {
        let v = aws_sdk_ec2::types::Volume::builder()
            .volume_id("vol-1")
            .availability_zone("eu-west-1a")
            .volume_type(aws_sdk_ec2::types::VolumeType::Gp2)
            .size(100)
            .state(aws_sdk_ec2::types::VolumeState::Available)
            .create_time(aws_smithy_types::DateTime::from_secs(1_760_000_000))
            .tags(
                aws_sdk_ec2::types::Tag::builder()
                    .key("Name")
                    .value("scratch")
                    .build(),
            )
            .build();
        let m = volume(
            &v,
            Loc {
                account_id: "123456789012",
                region: "eu-west-1",
            },
        );
        assert_eq!(m.volume_type, model::VolumeType::Gp2);
        assert_eq!(m.state, "available");
        assert_eq!(m.size_gib, 100);
        assert_eq!(m.tags.get("Name").map(String::as_str), Some("scratch"));
        assert_eq!(m.create_time.unwrap().timestamp(), 1_760_000_000);
    }

    #[test]
    fn converts_metric_result() {
        let r = aws_sdk_cloudwatch::types::MetricDataResult::builder()
            .id("ec2cpu_i_1")
            .timestamps(aws_smithy_types::DateTime::from_secs(1_760_000_000))
            .values(3.5)
            .build();
        let m = metric_result(&r);
        assert_eq!(m.points.len(), 1);
        assert_eq!(m.points[0].1, 3.5);
    }
}
