//! Cost Explorer usage-type parsing.
//!
//! Usage types look like `EUW1-NatGateway-Bytes`, `BoxUsage:m5.xlarge` (us-east-1 has no
//! prefix for most usage types) or `EUC1-EBS:VolumeUsage.gp2`. We parse them into a region and
//! a [`UsageFamily`] so bill-spike lines can be linked to detector findings.

use serde::{Deserialize, Serialize};

/// Billing-region prefixes used in usage types.
const REGION_PREFIXES: &[(&str, &str)] = &[
    ("USE1", "us-east-1"),
    ("USE2", "us-east-2"),
    ("USW1", "us-west-1"),
    ("USW2", "us-west-2"),
    ("CAN1", "ca-central-1"),
    ("EUW1", "eu-west-1"),
    ("EU", "eu-west-1"),
    ("EUW2", "eu-west-2"),
    ("EUW3", "eu-west-3"),
    ("EUC1", "eu-central-1"),
    ("EUC2", "eu-central-2"),
    ("EUN1", "eu-north-1"),
    ("EUS1", "eu-south-1"),
    ("APN1", "ap-northeast-1"),
    ("APN2", "ap-northeast-2"),
    ("APN3", "ap-northeast-3"),
    ("APS1", "ap-southeast-1"),
    ("APS2", "ap-southeast-2"),
    ("APS3", "ap-south-1"),
    ("SAE1", "sa-east-1"),
    ("MES1", "me-south-1"),
    ("AFS1", "af-south-1"),
];

/// Usage-type prefix for a region (inverse of the table above). us-east-1 has none.
pub fn region_prefix(region: &str) -> Option<&'static str> {
    if region == "us-east-1" {
        return None;
    }
    REGION_PREFIXES
        .iter()
        .find(|(p, r)| *r == region && *p != "EU")
        .map(|(p, _)| *p)
}

/// The kind of spend a usage type represents, at the granularity detectors reason about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageFamily {
    Ec2Instance,
    EbsVolume,
    EbsSnapshot,
    PublicIpv4,
    NatGatewayHours,
    NatGatewayBytes,
    LoadBalancer,
    RdsInstance,
    EksControlPlane,
    /// `AmazonEKS-Hours:extendedSupport`: the surcharge for versions past standard support.
    EksExtendedSupport,
    LogsIngestion,
    LogsStorage,
    S3Storage,
    VpcEndpoint,
    DataTransfer,
    /// `KMS-Requests*`: billed per KMS API call.
    KmsRequests,
    Other,
}

impl UsageFamily {
    /// Billed for a resource merely existing (hours / GB-months of a thing), as opposed to
    /// billed by usage (bytes processed, GB ingested). For existence-billed families a cost
    /// increase is only explained by waste that appeared during the comparison window.
    pub fn is_existence_billed(self) -> bool {
        matches!(
            self,
            Self::Ec2Instance
                | Self::EbsVolume
                | Self::EbsSnapshot
                | Self::PublicIpv4
                | Self::NatGatewayHours
                | Self::LoadBalancer
                | Self::RdsInstance
                | Self::EksControlPlane
                | Self::EksExtendedSupport
                | Self::VpcEndpoint
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Ec2Instance => "EC2 instance hours",
            Self::EbsVolume => "EBS volume storage",
            Self::EbsSnapshot => "EBS snapshot storage",
            Self::PublicIpv4 => "Public IPv4 addresses",
            Self::NatGatewayHours => "NAT gateway hours",
            Self::NatGatewayBytes => "NAT gateway data processing",
            Self::LoadBalancer => "Load balancer hours/LCU",
            Self::RdsInstance => "RDS instance hours",
            Self::EksControlPlane => "EKS control plane",
            Self::EksExtendedSupport => "EKS extended support",
            Self::LogsIngestion => "CloudWatch Logs ingestion",
            Self::LogsStorage => "CloudWatch Logs storage",
            Self::S3Storage => "S3 storage",
            Self::VpcEndpoint => "VPC endpoints",
            Self::DataTransfer => "Data transfer",
            Self::KmsRequests => "KMS API requests",
            Self::Other => "Other",
        }
    }
}

/// A parsed usage type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedUsage {
    pub region: Option<String>,
    pub family: UsageFamily,
    /// Instance type / class / volume type when the usage type carries one.
    pub detail: Option<String>,
}

/// Parse a Cost Explorer `(SERVICE, USAGE_TYPE)` pair.
pub fn parse_usage_type(service: &str, usage_type: &str) -> ParsedUsage {
    let (region, rest) = split_region(usage_type);
    let (family, detail) = classify(service, rest);
    // Global services / usage types without a region prefix are us-east-1 when regional.
    let region = match (region, family) {
        (Some(r), _) => Some(r.to_owned()),
        (None, UsageFamily::Other | UsageFamily::DataTransfer) => None,
        (None, _) => Some("us-east-1".to_owned()),
    };
    ParsedUsage {
        region,
        family,
        detail,
    }
}

fn split_region(usage_type: &str) -> (Option<&'static str>, &str) {
    if let Some((prefix, rest)) = usage_type.split_once('-')
        && let Some((_, region)) = REGION_PREFIXES.iter().find(|(p, _)| *p == prefix)
    {
        return (Some(region), rest);
    }
    (None, usage_type)
}

fn after_colon(s: &str) -> Option<String> {
    s.split_once(':').map(|(_, d)| d.to_owned())
}

fn classify(service: &str, rest: &str) -> (UsageFamily, Option<String>) {
    use UsageFamily as F;
    let is_cloudwatch = service.contains("CloudWatch");
    let is_s3 = service.contains("Simple Storage Service") || service == "Amazon S3";
    if rest.starts_with("BoxUsage")
        || rest.starts_with("SpotUsage")
        || rest.starts_with("DedicatedUsage")
        || rest.starts_with("HostBoxUsage")
    {
        return (F::Ec2Instance, after_colon(rest));
    }
    if let Some(t) = rest.strip_prefix("EBS:VolumeUsage") {
        let vt = t.strip_prefix('.').unwrap_or("standard");
        return (F::EbsVolume, Some(vt.to_owned()));
    }
    if rest.starts_with("EBS:VolumeP-") || rest.starts_with("EBS:VolumeIOUsage") {
        return (F::EbsVolume, None);
    }
    if rest.starts_with("EBS:Snapshot") {
        return (F::EbsSnapshot, None);
    }
    if rest.starts_with("PublicIPv4") || rest.starts_with("ElasticIP") {
        return (F::PublicIpv4, None);
    }
    if rest.starts_with("NatGateway-Hours") {
        return (F::NatGatewayHours, None);
    }
    if rest.starts_with("NatGateway-Bytes") {
        return (F::NatGatewayBytes, None);
    }
    if rest.starts_with("LoadBalancerUsage") || rest.starts_with("LCUUsage") {
        return (F::LoadBalancer, None);
    }
    if rest.starts_with("InstanceUsage:db.") || rest.starts_with("Multi-AZUsage:db.") {
        return (F::RdsInstance, after_colon(rest));
    }
    if rest.starts_with("AmazonEKS-Hours:extendedSupport") {
        return (F::EksExtendedSupport, None);
    }
    if rest.starts_with("AmazonEKS-Hours") {
        return (F::EksControlPlane, None);
    }
    if is_cloudwatch && rest.starts_with("DataProcessing") {
        return (F::LogsIngestion, None);
    }
    if is_cloudwatch && rest.starts_with("TimedStorage") {
        return (F::LogsStorage, None);
    }
    if is_s3 && rest.starts_with("TimedStorage") {
        return (F::S3Storage, None);
    }
    if rest.starts_with("KMS-Requests") {
        return (F::KmsRequests, None);
    }
    if rest.starts_with("VpcEndpoint") {
        return (F::VpcEndpoint, None);
    }
    if rest.contains("DataTransfer") || rest.contains("-Out-Bytes") || rest.contains("-In-Bytes") {
        return (F::DataTransfer, None);
    }
    (F::Other, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nat_bytes() {
        let p = parse_usage_type("EC2 - Other", "EUW1-NatGateway-Bytes");
        assert_eq!(p.region.as_deref(), Some("eu-west-1"));
        assert_eq!(p.family, UsageFamily::NatGatewayBytes);
    }

    #[test]
    fn us_east_1_has_no_prefix() {
        let p = parse_usage_type(
            "Amazon Elastic Compute Cloud - Compute",
            "BoxUsage:m5.xlarge",
        );
        assert_eq!(p.region.as_deref(), Some("us-east-1"));
        assert_eq!(p.family, UsageFamily::Ec2Instance);
        assert_eq!(p.detail.as_deref(), Some("m5.xlarge"));
    }

    #[test]
    fn distinguishes_logs_and_s3_timed_storage() {
        let logs = parse_usage_type("AmazonCloudWatch", "EUC1-TimedStorage-ByteHrs");
        let s3 = parse_usage_type("Amazon Simple Storage Service", "EUC1-TimedStorage-ByteHrs");
        assert_eq!(logs.family, UsageFamily::LogsStorage);
        assert_eq!(s3.family, UsageFamily::S3Storage);
        assert_eq!(logs.region.as_deref(), Some("eu-central-1"));
    }

    #[test]
    fn parses_ebs_volume_type() {
        let p = parse_usage_type("EC2 - Other", "EUW1-EBS:VolumeUsage.gp2");
        assert_eq!(p.family, UsageFamily::EbsVolume);
        assert_eq!(p.detail.as_deref(), Some("gp2"));
    }

    #[test]
    fn eks_and_logs_ingestion() {
        assert_eq!(
            parse_usage_type(
                "Amazon Elastic Container Service for Kubernetes",
                "EUW1-AmazonEKS-Hours:perCluster"
            )
            .family,
            UsageFamily::EksControlPlane
        );
        assert_eq!(
            parse_usage_type("AmazonCloudWatch", "EUW1-DataProcessing-Bytes").family,
            UsageFamily::LogsIngestion
        );
    }

    #[test]
    fn eks_extended_support_and_kms_requests() {
        let eks = "Amazon Elastic Container Service for Kubernetes";
        assert_eq!(
            parse_usage_type(eks, "EUW1-AmazonEKS-Hours:extendedSupport").family,
            UsageFamily::EksExtendedSupport
        );
        assert_eq!(
            parse_usage_type(eks, "AmazonEKS-Hours:perCluster").family,
            UsageFamily::EksControlPlane
        );
        let kms = parse_usage_type("AWS Key Management Service", "EUW1-KMS-Requests");
        assert_eq!(kms.family, UsageFamily::KmsRequests);
        assert_eq!(kms.region.as_deref(), Some("eu-west-1"));
        assert_eq!(
            parse_usage_type("AWS Key Management Service", "EUW1-KMS-Keys").family,
            UsageFamily::Other
        );
    }

    #[test]
    fn region_prefix_roundtrip() {
        assert_eq!(region_prefix("eu-west-1"), Some("EUW1"));
        assert_eq!(region_prefix("us-east-1"), None);
    }
}
