//! The scan pipeline: detectors -> IaC annotation -> ignore rules -> ranking -> spike.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::config::Config;
use crate::detectors::{DetectContext, DetectorRegistry};
use crate::finding::{Finding, round_cents};
use crate::iac::detect_iac;
use crate::model::Inventory;
use crate::pricing::{PriceSourceInfo, PricingProvider};
use crate::spike::{self, SpikeReport};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Suppressed {
    pub finding_id: String,
    pub title: String,
    pub monthly_savings: f64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectorSummary {
    pub detector: String,
    pub findings: usize,
    pub monthly_savings: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    pub findings: usize,
    /// Sum over resources of the best single saving per resource (findings on the same
    /// resource are alternatives, not additive).
    pub total_monthly_savings: f64,
    pub by_detector: Vec<DetectorSummary>,
    /// Findings dropped by `report.min_monthly_savings`.
    pub below_threshold: usize,
}

/// Everything a renderer or the plan writer needs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool: String,
    pub version: String,
    pub generated_at: DateTime<Utc>,
    pub accounts: Vec<String>,
    pub regions: Vec<String>,
    pub resources_scanned: usize,
    pub pricing: PriceSourceInfo,
    pub summary: Summary,
    /// Sorted by monthly savings, descending.
    pub findings: Vec<Finding>,
    pub suppressed: Vec<Suppressed>,
    pub spike: Option<SpikeReport>,
    pub warnings: Vec<String>,
}

impl ScanReport {
    /// Stable key for "the same resource" across detectors.
    pub fn resource_key(f: &Finding) -> String {
        format!(
            "{}/{}/{}",
            f.resource.account_id, f.resource.region, f.resource.id
        )
    }
}

/// Runs the registered detectors against an inventory.
#[derive(Debug)]
pub struct Scanner {
    registry: DetectorRegistry,
    config: Config,
}

impl Scanner {
    pub fn new(config: Config) -> Self {
        Self::with_registry(DetectorRegistry::builtin(), config)
    }

    pub fn with_registry(registry: DetectorRegistry, config: Config) -> Self {
        Self { registry, config }
    }

    pub fn registry(&self) -> &DetectorRegistry {
        &self.registry
    }

    pub fn scan(&self, inventory: &Inventory, pricing: &dyn PricingProvider) -> ScanReport {
        let ctx = DetectContext {
            inventory,
            pricing,
            thresholds: &self.config.thresholds,
            now: inventory.captured_at,
        };

        let mut findings = Vec::new();
        let mut suppressed = Vec::new();
        for detector in self.registry.iter() {
            if self
                .config
                .ignore
                .detectors
                .iter()
                .any(|d| d == detector.id())
            {
                debug!(detector = detector.id(), "disabled by config");
                continue;
            }
            let found = detector.detect(&ctx);
            debug!(
                detector = detector.id(),
                count = found.len(),
                "detector ran"
            );
            for mut f in found {
                f.iac = detect_iac(&f.tags);
                match self.config.ignore.suppression_reason(&f) {
                    Some(reason) => suppressed.push(Suppressed {
                        finding_id: f.id.clone(),
                        title: f.title.clone(),
                        monthly_savings: f.monthly_savings,
                        reason,
                    }),
                    None => findings.push(f),
                }
            }
        }

        let min = self.config.report.min_monthly_savings;
        let before = findings.len();
        findings.retain(|f| f.monthly_savings >= min || f.unquantified);
        let below_threshold = before - findings.len();

        findings.sort_by(|a, b| {
            b.monthly_savings
                .total_cmp(&a.monthly_savings)
                .then_with(|| a.id.cmp(&b.id))
        });

        let summary = summarize(&findings, below_threshold);
        let coverage = self.registry.coverage(&self.config.ignore.detectors);
        let spike = inventory
            .costs
            .as_ref()
            .and_then(|c| spike::explain(c, &findings, &coverage, self.config.report.spike_top_n));

        let mut warnings = inventory.warnings.clone();
        for r in &inventory.regions {
            if !pricing.covers_region(r) {
                warnings.push(format!(
                    "no prices for {r} in {}; using the default region's prices",
                    pricing.info().name
                ));
            }
        }
        // Detectors skip resources they cannot price. Say so: on a real account the skipped
        // instance was the most expensive one (r7i.2xlarge, missing from the built-in table).
        let mut unpriced: BTreeMap<String, usize> = BTreeMap::new();
        for i in inventory.instances.iter().filter(|i| i.state == "running") {
            if pricing.ec2_monthly(&i.region, &i.instance_type).is_none() {
                *unpriced.entry(i.instance_type.clone()).or_default() += 1;
            }
        }
        for d in &inventory.db_instances {
            if pricing
                .rds_monthly(&d.region, &d.class, d.multi_az)
                .is_none()
            {
                *unpriced.entry(d.class.clone()).or_default() += 1;
            }
        }
        if !unpriced.is_empty() {
            let list = unpriced
                .iter()
                .map(|(t, n)| format!("{t} x{n}"))
                .collect::<Vec<_>>()
                .join(", ");
            warnings.push(format!(
                "no price for {list} in {}: rightsizing and idle checks skipped these; \
                 rerun with --pricing-api for exact prices",
                pricing.info().name
            ));
        }

        ScanReport {
            tool: "cloudsweep".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            generated_at: inventory.captured_at,
            accounts: inventory.accounts.clone(),
            regions: inventory.regions.clone(),
            resources_scanned: inventory.resource_count(),
            pricing: pricing.info(),
            summary,
            findings,
            suppressed,
            spike,
            warnings,
        }
    }
}

fn summarize(findings: &[Finding], below_threshold: usize) -> Summary {
    let mut best: BTreeMap<String, f64> = BTreeMap::new();
    let mut by_detector: BTreeMap<&str, (usize, f64)> = BTreeMap::new();
    for f in findings {
        let e = best.entry(ScanReport::resource_key(f)).or_insert(0.0);
        *e = e.max(f.monthly_savings);
        let d = by_detector.entry(&f.detector).or_default();
        d.0 += 1;
        d.1 += f.monthly_savings;
    }
    let mut by_detector: Vec<DetectorSummary> = by_detector
        .into_iter()
        .map(|(d, (n, s))| DetectorSummary {
            detector: d.to_owned(),
            findings: n,
            monthly_savings: round_cents(s),
        })
        .collect();
    by_detector.sort_by(|a, b| b.monthly_savings.total_cmp(&a.monthly_savings));
    Summary {
        findings: findings.len(),
        total_monthly_savings: round_cents(best.values().sum()),
        by_detector,
        below_threshold,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detectors::testutil::*;
    use crate::model::VolumeType;
    use crate::pricing::PriceTable;

    fn inventory() -> Inventory {
        let mut inv = Inventory::empty(now());
        inv.regions = vec![REGION.into()];
        let mut ignored = volume("vol-ignored", VolumeType::Gp2, 100, "available", 30);
        ignored.tags = tags(&[("cloudsweep:ignore", "true")]);
        let mut tf = volume("vol-tf", VolumeType::Gp2, 200, "available", 30);
        tf.tags = tags(&[("managed-by", "terraform")]);
        inv.volumes = vec![
            ignored,
            tf,
            volume("vol-plain", VolumeType::Gp2, 50, "available", 30),
        ];
        inv
    }

    #[test]
    fn unpriced_running_instances_are_reported_not_silently_skipped() {
        let mut inv = Inventory::empty(now());
        inv.regions = vec![REGION.into()];
        let mut odd = instance("i-odd", "x9z.48xlarge");
        odd.state = "running".into();
        inv.instances = vec![odd];
        let report = Scanner::new(Config::default()).scan(&inv, &PriceTable::embedded());
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("x9z.48xlarge x1") && w.contains("--pricing-api")),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    fn applies_ignore_tags_iac_and_sorting() {
        let report = Scanner::new(Config::default()).scan(&inventory(), &PriceTable::embedded());
        let ids: Vec<_> = report
            .findings
            .iter()
            .map(|f| f.resource.id.as_str())
            .collect();
        assert_eq!(ids, vec!["vol-tf", "vol-plain"]);
        assert_eq!(report.suppressed.len(), 1);
        assert!(report.suppressed[0].reason.contains("cloudsweep:ignore"));
        assert_eq!(
            report.findings[0].iac.as_ref().map(|i| i.tool),
            Some(crate::iac::IacTool::Terraform)
        );
        assert_eq!(report.summary.total_monthly_savings, 22.0 + 5.5);
    }

    #[test]
    fn overlapping_findings_are_not_double_counted() {
        let mut inv = Inventory::empty(now());
        inv.instances = vec![instance("i-old", "m4.xlarge")];
        inv.metrics.insert(
            ACCT,
            REGION,
            hourly(
                &crate::model::metric_query_id(
                    crate::model::MetricKind::Ec2CpuUtilization,
                    "i-old",
                ),
                336,
                |_| 1.0,
            ),
        );
        let report = Scanner::new(Config::default()).scan(&inv, &PriceTable::embedded());
        assert_eq!(report.findings.len(), 2, "idle + old generation");
        assert_eq!(
            report.summary.total_monthly_savings,
            report.findings[0].monthly_savings
        );
    }

    #[test]
    fn config_disables_detectors_and_min_savings() {
        let mut cfg = Config::default();
        cfg.ignore.detectors = vec!["unattached-ebs-volume".into()];
        let report = Scanner::new(cfg).scan(&inventory(), &PriceTable::embedded());
        assert!(report.findings.is_empty());

        let mut cfg = Config::default();
        cfg.report.min_monthly_savings = 10.0;
        let report = Scanner::new(cfg).scan(&inventory(), &PriceTable::embedded());
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.summary.below_threshold, 1);
    }
}
