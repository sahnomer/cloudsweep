//! Where to look when a bill-spike driver is not explained by any finding.
//!
//! A short, curated table of common usage types: what usually drives them and which data
//! answers the question. Shown for drivers that no detector covers, so an unknown increase
//! reads as unknown, with a next step, instead of as "organic growth".

/// One row of the hint table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsageHint {
    /// Substring of the usage type (after the region prefix) that selects this row.
    pub pattern: &'static str,
    /// Optional substring the service name must contain (disambiguates `TimedStorage`).
    pub service: Option<&'static str>,
    pub label: &'static str,
    /// Usual causes and how to confirm them.
    pub check: &'static str,
}

const fn hint(pattern: &'static str, label: &'static str, check: &'static str) -> UsageHint {
    UsageHint {
        pattern,
        service: None,
        label,
        check,
    }
}

const fn hint_for_service(
    pattern: &'static str,
    service: &'static str,
    label: &'static str,
    check: &'static str,
) -> UsageHint {
    UsageHint {
        pattern,
        service: Some(service),
        label,
        check,
    }
}

/// Ordered: the first matching row wins, so specific patterns come first.
pub const HINTS: &[UsageHint] = &[
    hint(
        "KMS-Requests",
        "KMS API requests",
        "SSE-KMS buckets without S3 Bucket Keys (one kms:Decrypt per GET), SDK clients not caching data keys, Secrets Manager/SSM parameter reads in hot loops. Check AWS/Usage CallCount (Service=KMS) per operation and CloudTrail kms Decrypt events grouped by encryptionContext.",
    ),
    hint(
        "KMS-Keys",
        "KMS customer managed keys",
        "$1/key-month plus rotated key material. Check kms:ListKeys for keys created recently (often one per bucket/table by a compliance change).",
    ),
    hint(
        "NatGateway-Bytes",
        "NAT gateway data processing",
        "S3/DynamoDB traffic without gateway endpoints, ECR/image pulls, cross-AZ traffic through one NAT. Check VPC Flow Logs by destination prefix list.",
    ),
    hint(
        "DataTransfer-Regional-Bytes",
        "Cross-AZ data transfer",
        "Chatty services or replicas across AZs (Kafka, Elasticsearch, databases), cross-zone load balancing, NAT in another AZ. Check VPC Flow Logs by AZ pair or CUR line items by resource.",
    ),
    hint(
        "DataTransfer-Out-Bytes",
        "Internet egress",
        "Public downloads from S3/EC2 without a CDN, large API responses, backups leaving AWS. Check CUR by resource id and S3 server access logs.",
    ),
    hint(
        "-Out-Bytes",
        "Inter-region / outbound transfer",
        "Cross-region replication, multi-region clients, inter-region VPC peering. Check CUR line items by resource and transfer type.",
    ),
    hint(
        "AmazonEKS-Hours:extendedSupport",
        "EKS extended support",
        "Clusters on a Kubernetes version past standard support pay $0.60/h instead of $0.10/h. Check eks:DescribeCluster version and upgradePolicy, and eks:DescribeClusterVersions end dates.",
    ),
    hint(
        "PublicIPv4",
        "Public IPv4 addresses",
        "$0.005/h per public IPv4 (in use or idle) since Feb 2024: public subnets auto-assigning IPs, idle Elastic IPs, one IP per ALB AZ. Check VPC IPAM Public IP Insights.",
    ),
    hint_for_service(
        "DataProcessing-Bytes",
        "CloudWatch",
        "CloudWatch Logs ingestion",
        "DEBUG logging left on, VPC Flow Logs or Lambda logs sent to CloudWatch, retry storms. Check AWS/Logs IncomingBytes per log group.",
    ),
    hint_for_service(
        "TimedStorage-ByteHrs",
        "CloudWatch",
        "CloudWatch Logs storage",
        "Log groups set to never expire. Check storedBytes and retentionInDays per log group.",
    ),
    hint(
        "CW:MetricMonitorUsage",
        "CloudWatch custom metrics",
        "High-cardinality custom metrics (EMF dimensions, Prometheus remote write, per-pod metrics). Check ListMetrics counts per namespace.",
    ),
    hint(
        "CW:GMD-Metrics",
        "CloudWatch GetMetricData",
        "Third-party monitoring polling CloudWatch (Datadog, Grafana) with short intervals. Check CloudTrail GetMetricData callers.",
    ),
    hint(
        "CW:Requests",
        "CloudWatch API requests",
        "Monitoring agents or dashboards polling the CloudWatch API. Check CloudTrail by user agent.",
    ),
    hint(
        "ConfigurationItemRecorded",
        "AWS Config recording",
        "Config records every change of ephemeral resources (EKS nodes, ENIs, Auto Scaling churn). Switch to periodic recording or exclude noisy resource types.",
    ),
    hint(
        "ConfigRuleEvaluations",
        "AWS Config rule evaluations",
        "Change-triggered rules re-evaluating on resource churn, conformance packs in many regions. Check Config rule evaluation counts per rule.",
    ),
    hint(
        "GuardDuty",
        "Amazon GuardDuty",
        "Protection plans that scale with usage: S3 data events, EKS/runtime monitoring, Malware Protection, VPC flow volume. Check GuardDuty usage statistics by data source.",
    ),
    hint(
        "PaidEventsRecorded",
        "CloudTrail paid events",
        "A second management-event trail or data events (S3/Lambda) enabled. Check trails and event selectors.",
    ),
    hint(
        "DataEventsRecorded",
        "CloudTrail data events",
        "S3/Lambda data events on busy buckets. Narrow the event selectors.",
    ),
    hint(
        "Requests-Tier",
        "S3 requests",
        "Small-object workloads, LIST-heavy jobs, lifecycle transitions of many small objects. Check S3 request metrics or Storage Lens per bucket.",
    ),
    hint_for_service(
        "TimedStorage",
        "Simple Storage Service",
        "S3 storage",
        "Versioning without noncurrent-version expiration, incomplete multipart uploads, no lifecycle tiering. Check Storage Lens per bucket and storage class.",
    ),
    hint(
        "EBS:SnapshotUsage",
        "EBS snapshots",
        "Backup retention growth, orphaned snapshots of deleted volumes/AMIs. Check DescribeSnapshots by age and source volume.",
    ),
    hint(
        "VpcEndpoint",
        "Interface VPC endpoints",
        "$0.01/h per endpoint per AZ plus data processed; endpoints duplicated per VPC. Check DescribeVpcEndpoints per VPC.",
    ),
    hint(
        "Lambda-GB-Second",
        "Lambda duration",
        "Timeouts, recursive invocations, oversized memory. Check Duration and Invocations per function.",
    ),
    hint(
        "DataScannedInTB",
        "Athena data scanned",
        "Queries over unpartitioned or uncompressed data. Check Athena workgroup bytes scanned per query.",
    ),
    hint(
        "ReadRequestUnits",
        "DynamoDB on-demand reads",
        "Scans instead of queries, hot loops, missing caching. Check ConsumedReadCapacityUnits per table/index.",
    ),
    hint(
        "WriteRequestUnits",
        "DynamoDB on-demand writes",
        "Write amplification from GSIs, TTL churn, retries. Check ConsumedWriteCapacityUnits per table/index.",
    ),
    hint(
        "BoxUsage",
        "EC2 instance hours",
        "New or resized instances. Check CloudTrail RunInstances/ModifyInstanceAttribute and Auto Scaling activity.",
    ),
    hint(
        "InstanceUsage:db",
        "RDS instance hours",
        "New instances, read replicas, class changes. Check CloudTrail CreateDBInstance/ModifyDBInstance.",
    ),
];

/// The hint for a usage type, if the table has one.
pub fn hint_for(service: &str, usage_type: &str) -> Option<&'static UsageHint> {
    HINTS
        .iter()
        .find(|h| usage_type.contains(h.pattern) && h.service.is_none_or(|s| service.contains(s)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_specific_rows_first() {
        assert_eq!(
            hint_for("AWS Key Management Service", "EUW1-KMS-Requests")
                .unwrap()
                .label,
            "KMS API requests"
        );
        assert_eq!(
            hint_for("AWS Data Transfer", "EUW1-DataTransfer-Regional-Bytes")
                .unwrap()
                .label,
            "Cross-AZ data transfer"
        );
        assert_eq!(
            hint_for("AmazonCloudWatch", "EUW1-TimedStorage-ByteHrs")
                .unwrap()
                .label,
            "CloudWatch Logs storage"
        );
        assert_eq!(
            hint_for("Amazon Simple Storage Service", "EUW1-TimedStorage-ByteHrs")
                .unwrap()
                .label,
            "S3 storage"
        );
        assert!(hint_for("Amazon Foo", "EUW1-Unheard-Of").is_none());
    }
}
