//! Pricing providers.
//!
//! Detectors ask a [`PricingProvider`] for unit prices by [`PriceKey`]. The default provider
//! is a versioned, on-disk [`PriceTable`] (approximate list prices, dated). An exact provider
//! backed by the AWS Pricing API lives in `cloudsweep-aws` and plugs in through
//! [`OverlayPricing`], falling back to the table for anything it did not fetch.

pub mod aws_api;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use anyhow::Context as _;
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

use crate::model::VolumeType;

/// AWS bills "monthly" resources on 730 hours.
pub const HOURS_PER_MONTH: f64 = 730.0;

const EMBEDDED_TABLE: &str = include_str!("../../data/price-table.json");

/// A unit price cloudsweep needs. Units are noted per variant.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PriceKey {
    /// $/GB-month.
    EbsStorage(VolumeType),
    /// $/provisioned IOPS-month above the 3,000 gp3 baseline.
    Gp3Iops,
    /// $/MB/s-month above the 125 MB/s gp3 baseline.
    Gp3Throughput,
    /// $/provisioned IOPS-month (io1/io2).
    ProvisionedIops,
    /// $/GB-month.
    SnapshotStorage,
    /// $/GB-month.
    SnapshotArchive,
    /// $/hour.
    PublicIpv4Hour,
    /// $/hour.
    NatGatewayHour,
    /// $/GB processed.
    NatGatewayGb,
    /// $/hour, by ELBv2 type (`application`, `network`, `gateway`, `classic`).
    LoadBalancerHour(String),
    /// $/hour.
    EksClusterHour,
    /// $/hour for clusters on a Kubernetes version in extended support.
    EksExtendedSupportHour,
    /// $/GB ingested (Standard class).
    LogsIngestionGb,
    /// $/GB ingested (Infrequent Access class).
    LogsIngestionIaGb,
    /// $/GB-month archived.
    LogsStorageGb,
    /// $/GB-month.
    S3StandardGb,
    /// $/GB-month.
    S3StandardIaGb,
    /// $ per KMS API request (symmetric).
    KmsRequest,
    /// $/hour, Linux on-demand.
    Ec2InstanceHour(String),
    /// $/hour, single-AZ (Multi-AZ is twice this).
    RdsInstanceHour(String),
}

/// Where prices come from, shown in every report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PriceSourceInfo {
    pub name: String,
    pub version: String,
    pub as_of: Option<NaiveDate>,
    pub approximate: bool,
    pub disclaimer: String,
}

/// A source of unit prices.
pub trait PricingProvider: Send + Sync + fmt::Debug {
    /// Unit price for `key` in `region`, or `None` when unknown.
    fn price(&self, region: &str, key: &PriceKey) -> Option<f64>;

    /// Provenance for reports.
    fn info(&self) -> PriceSourceInfo;

    /// Whether the provider has real (not fallback) prices for this region.
    fn covers_region(&self, region: &str) -> bool;

    /// Lowest Kubernetes minor version still in EKS standard support, if known.
    fn eks_standard_support_min_version(&self) -> Option<String> {
        None
    }

    /// End of EKS standard support for a Kubernetes minor version (`"1.32"`), if known.
    fn eks_standard_support_end(&self, _version: &str) -> Option<NaiveDate> {
        None
    }

    /// `price(key) * 730` for hourly keys.
    fn monthly(&self, region: &str, key: &PriceKey) -> Option<f64> {
        self.price(region, key).map(|p| p * HOURS_PER_MONTH)
    }

    /// Monthly cost of an EC2 instance type.
    fn ec2_monthly(&self, region: &str, instance_type: &str) -> Option<f64> {
        self.monthly(region, &PriceKey::Ec2InstanceHour(instance_type.to_owned()))
    }

    /// Monthly cost of an RDS instance class.
    fn rds_monthly(&self, region: &str, class: &str, multi_az: bool) -> Option<f64> {
        let factor = if multi_az { 2.0 } else { 1.0 };
        self.monthly(region, &PriceKey::RdsInstanceHour(class.to_owned()))
            .map(|m| m * factor)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct RegionPrices {
    compute_multiplier: f64,
    ebs_gb_month: BTreeMap<String, f64>,
    gp3_iops_month: f64,
    gp3_throughput_mbps_month: f64,
    io_iops_month: f64,
    snapshot_gb_month: f64,
    snapshot_archive_gb_month: f64,
    public_ipv4_hour: f64,
    nat_gateway_hour: f64,
    nat_gateway_gb: f64,
    alb_hour: f64,
    nlb_hour: f64,
    gwlb_hour: f64,
    clb_hour: f64,
    eks_cluster_hour: f64,
    eks_extended_support_hour: f64,
    logs_ingestion_gb: f64,
    logs_ingestion_ia_gb: f64,
    logs_storage_gb_month: f64,
    s3_standard_gb_month: f64,
    s3_standard_ia_gb_month: f64,
    #[serde(default = "default_kms_requests_10k")]
    kms_requests_10k: f64,
}

/// $0.03 per 10,000 symmetric requests in every commercial region.
fn default_kms_requests_10k() -> f64 {
    0.03
}

/// The versioned on-disk price table (`data/price-table.json`).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PriceTable {
    schema: u32,
    version: String,
    as_of: NaiveDate,
    currency: String,
    approximate: bool,
    source: String,
    disclaimer: String,
    default_region: String,
    regions: BTreeMap<String, RegionPrices>,
    ec2_hourly_us_east_1: BTreeMap<String, f64>,
    rds_hourly_us_east_1: BTreeMap<String, f64>,
    #[serde(default)]
    eks_standard_support_min_version: Option<String>,
    /// EKS version calendar: minor version -> end of standard support.
    #[serde(default)]
    eks_standard_support_end: BTreeMap<String, NaiveDate>,
}

impl PriceTable {
    /// The table compiled into the binary.
    pub fn embedded() -> Self {
        Self::from_json(EMBEDDED_TABLE).expect("embedded price table is valid")
    }

    pub fn from_json(json: &str) -> anyhow::Result<Self> {
        let table: Self = serde_json::from_str(json).context("parsing price table")?;
        anyhow::ensure!(
            table.schema == 1,
            "unsupported price table schema {}",
            table.schema
        );
        anyhow::ensure!(
            table.regions.contains_key(&table.default_region),
            "default_region {} missing from price table",
            table.default_region
        );
        Ok(table)
    }

    pub fn from_path(path: &Path) -> anyhow::Result<Self> {
        let json = std::fs::read_to_string(path)
            .with_context(|| format!("reading price table {}", path.display()))?;
        Self::from_json(&json)
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn regions(&self) -> impl Iterator<Item = &str> {
        self.regions.keys().map(String::as_str)
    }

    fn region(&self, region: &str) -> &RegionPrices {
        self.regions
            .get(region)
            .unwrap_or_else(|| &self.regions[&self.default_region])
    }
}

impl PricingProvider for PriceTable {
    fn price(&self, region: &str, key: &PriceKey) -> Option<f64> {
        let r = self.region(region);
        let v = match key {
            PriceKey::EbsStorage(t) => *r.ebs_gb_month.get(t.as_str())?,
            PriceKey::Gp3Iops => r.gp3_iops_month,
            PriceKey::Gp3Throughput => r.gp3_throughput_mbps_month,
            PriceKey::ProvisionedIops => r.io_iops_month,
            PriceKey::SnapshotStorage => r.snapshot_gb_month,
            PriceKey::SnapshotArchive => r.snapshot_archive_gb_month,
            PriceKey::PublicIpv4Hour => r.public_ipv4_hour,
            PriceKey::NatGatewayHour => r.nat_gateway_hour,
            PriceKey::NatGatewayGb => r.nat_gateway_gb,
            PriceKey::LoadBalancerHour(t) => match t.as_str() {
                "application" => r.alb_hour,
                "network" => r.nlb_hour,
                "gateway" => r.gwlb_hour,
                _ => r.clb_hour,
            },
            PriceKey::EksClusterHour => r.eks_cluster_hour,
            PriceKey::EksExtendedSupportHour => r.eks_extended_support_hour,
            PriceKey::LogsIngestionGb => r.logs_ingestion_gb,
            PriceKey::LogsIngestionIaGb => r.logs_ingestion_ia_gb,
            PriceKey::LogsStorageGb => r.logs_storage_gb_month,
            PriceKey::S3StandardGb => r.s3_standard_gb_month,
            PriceKey::S3StandardIaGb => r.s3_standard_ia_gb_month,
            PriceKey::KmsRequest => r.kms_requests_10k / 10_000.0,
            PriceKey::Ec2InstanceHour(t) => {
                self.ec2_hourly_us_east_1.get(t)? * r.compute_multiplier
            }
            PriceKey::RdsInstanceHour(c) => {
                self.rds_hourly_us_east_1.get(c)? * r.compute_multiplier
            }
        };
        Some(v)
    }

    fn info(&self) -> PriceSourceInfo {
        PriceSourceInfo {
            name: "cloudsweep price table".to_owned(),
            version: self.version.clone(),
            as_of: Some(self.as_of),
            approximate: self.approximate,
            disclaimer: format!("{} ({})", self.disclaimer, self.currency),
        }
    }

    fn covers_region(&self, region: &str) -> bool {
        self.regions.contains_key(region)
    }

    fn eks_standard_support_min_version(&self) -> Option<String> {
        self.eks_standard_support_min_version.clone()
    }

    fn eks_standard_support_end(&self, version: &str) -> Option<NaiveDate> {
        self.eks_standard_support_end.get(version).copied()
    }
}

/// Exact prices for some keys (e.g. fetched from the AWS Pricing API), falling back to a
/// base provider for everything else.
#[derive(Debug, Clone)]
pub struct OverlayPricing {
    name: String,
    base: Arc<dyn PricingProvider>,
    overrides: HashMap<(String, PriceKey), f64>,
}

impl OverlayPricing {
    pub fn new(name: impl Into<String>, base: Arc<dyn PricingProvider>) -> Self {
        Self {
            name: name.into(),
            base,
            overrides: HashMap::new(),
        }
    }

    pub fn insert(&mut self, region: &str, key: PriceKey, price: f64) {
        self.overrides.insert((region.to_owned(), key), price);
    }

    pub fn len(&self) -> usize {
        self.overrides.len()
    }

    pub fn is_empty(&self) -> bool {
        self.overrides.is_empty()
    }
}

impl PricingProvider for OverlayPricing {
    fn price(&self, region: &str, key: &PriceKey) -> Option<f64> {
        self.overrides
            .get(&(region.to_owned(), key.clone()))
            .copied()
            .or_else(|| self.base.price(region, key))
    }

    fn info(&self) -> PriceSourceInfo {
        let base = self.base.info();
        PriceSourceInfo {
            name: format!("{} (+ {} v{})", self.name, base.name, base.version),
            version: base.version,
            as_of: base.as_of,
            approximate: base.approximate,
            disclaimer: format!(
                "{} exact prices from {}; everything else: {}",
                self.overrides.len(),
                self.name,
                base.disclaimer
            ),
        }
    }

    fn covers_region(&self, region: &str) -> bool {
        self.base.covers_region(region) || self.overrides.keys().any(|(r, _)| r == region)
    }

    fn eks_standard_support_min_version(&self) -> Option<String> {
        self.base.eks_standard_support_min_version()
    }

    fn eks_standard_support_end(&self, version: &str) -> Option<NaiveDate> {
        self.base.eks_standard_support_end(version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_table_loads_and_prices() {
        let t = PriceTable::embedded();
        assert_eq!(
            t.price("us-east-1", &PriceKey::EbsStorage(VolumeType::Gp2)),
            Some(0.10)
        );
        let m5 = t.ec2_monthly("us-east-1", "m5.xlarge").unwrap();
        assert!((m5 - 0.192 * 730.0).abs() < 1e-9);
        // eu-west-1 is scaled by the compute multiplier.
        assert!(t.ec2_monthly("eu-west-1", "m5.xlarge").unwrap() > m5);
        assert_eq!(
            t.rds_monthly("us-east-1", "db.m5.large", true),
            Some(0.171 * 730.0 * 2.0)
        );
    }

    #[test]
    fn unknown_region_falls_back_to_default() {
        let t = PriceTable::embedded();
        assert!(!t.covers_region("ap-south-2"));
        assert_eq!(
            t.price("ap-south-2", &PriceKey::NatGatewayGb),
            t.price("us-east-1", &PriceKey::NatGatewayGb)
        );
    }

    #[test]
    fn unknown_instance_type_is_none() {
        assert!(
            PriceTable::embedded()
                .ec2_monthly("us-east-1", "x9.mega")
                .is_none()
        );
    }

    #[test]
    fn overlay_overrides_then_falls_back() {
        let base: Arc<dyn PricingProvider> = Arc::new(PriceTable::embedded());
        let mut o = OverlayPricing::new("AWS Pricing API", base);
        o.insert(
            "us-east-1",
            PriceKey::Ec2InstanceHour("m5.large".into()),
            0.1,
        );
        assert_eq!(
            o.price("us-east-1", &PriceKey::Ec2InstanceHour("m5.large".into())),
            Some(0.1)
        );
        assert_eq!(o.price("us-east-1", &PriceKey::NatGatewayHour), Some(0.045));
    }
}
