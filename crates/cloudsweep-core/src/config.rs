//! `cloudsweep.toml`: thresholds and ignore rules.
//!
//! ```toml
//! [ignore]
//! tag_key = "cloudsweep:ignore"        # tag value "true" ignores all detectors,
//!                                      # or a comma list of detector ids
//! resource_ids = ["vol-0keepme", "/aws/lambda/audit-*"]
//! detectors = ["s3-no-lifecycle"]
//! tags = { env = "prod-dr" }           # ignore anything tagged env=prod-dr ("*" = any value)
//!
//! [thresholds]
//! cpu_idle_p95 = 5.0
//!
//! [report]
//! min_monthly_savings = 5.0
//! ```

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Context as _;
use serde::{Deserialize, Serialize};

use crate::finding::Finding;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub ignore: IgnoreRules,
    pub thresholds: Thresholds,
    pub report: ReportConfig,
}

impl Config {
    pub fn from_path(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config {}", path.display()))?;
        Self::from_toml(&text).with_context(|| format!("parsing config {}", path.display()))
    }

    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str(text)?)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IgnoreRules {
    /// Tag that opts a resource out. Value `true` = all detectors, otherwise a comma
    /// separated list of detector ids.
    pub tag_key: String,
    /// Resource ids or names; `*` wildcards allowed.
    pub resource_ids: Vec<String>,
    /// Detector ids to disable entirely.
    pub detectors: Vec<String>,
    /// Ignore resources carrying any of these tags; values may use `*` wildcards
    /// (`"*"` matches any value).
    pub tags: BTreeMap<String, String>,
    pub accounts: Vec<String>,
    pub regions: Vec<String>,
}

impl Default for IgnoreRules {
    fn default() -> Self {
        Self {
            tag_key: "cloudsweep:ignore".to_owned(),
            resource_ids: Vec::new(),
            detectors: Vec::new(),
            tags: BTreeMap::new(),
            accounts: Vec::new(),
            regions: Vec::new(),
        }
    }
}

impl IgnoreRules {
    /// Why a finding should be suppressed, or `None` to keep it.
    pub fn suppression_reason(&self, f: &Finding) -> Option<String> {
        if self.detectors.iter().any(|d| d == &f.detector) {
            return Some(format!("detector {} disabled in config", f.detector));
        }
        if self.accounts.contains(&f.resource.account_id) {
            return Some(format!(
                "account {} ignored in config",
                f.resource.account_id
            ));
        }
        if self.regions.contains(&f.resource.region) {
            return Some(format!("region {} ignored in config", f.resource.region));
        }
        if let Some(v) = f.tags.get(&self.tag_key) {
            let v = v.trim();
            if v.eq_ignore_ascii_case("true") || v == "*" {
                return Some(format!("tag {}={v}", self.tag_key));
            }
            if v.split(',').map(str::trim).any(|d| d == f.detector) {
                return Some(format!("tag {}={v}", self.tag_key));
            }
        }
        for (k, want) in &self.tags {
            if let Some(have) = f.tags.get(k)
                && glob_match(want, have)
            {
                return Some(format!("tag {k}={have} ignored in config"));
            }
        }
        let name = f.resource.name.as_deref().unwrap_or_default();
        if let Some(pat) = self
            .resource_ids
            .iter()
            .find(|p| glob_match(p, &f.resource.id) || (!name.is_empty() && glob_match(p, name)))
        {
            return Some(format!("resource matches ignore pattern {pat:?}"));
        }
        None
    }
}

/// Minimal `*` wildcard matcher.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !text.starts_with(first) || !text.ends_with(last) || text.len() < first.len() + last.len() {
        return false;
    }
    let mut rest = &text[first.len()..text.len() - last.len()];
    for mid in &parts[1..parts.len() - 1] {
        match rest.find(mid) {
            Some(i) => rest = &rest[i + mid.len()..],
            None => return false,
        }
    }
    true
}

/// Detector tuning knobs. Defaults are deliberately conservative.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Thresholds {
    /// Utilisation lookback (days) for CloudWatch metrics.
    pub lookback_days: i64,
    /// Minimum hourly datapoints before rightsizing is attempted.
    pub min_metric_hours: usize,
    /// CPU p95 (%) at or below which an instance is idle.
    pub cpu_idle_p95: f64,
    /// An instance whose CPU ever peaked above this (%) is lightly used, not idle.
    pub cpu_idle_peak: f64,
    /// CPU p95 (%) at or below which an instance is oversized (one size down).
    pub cpu_oversized_p95: f64,
    /// CPU peak (%) above which no downsizing is suggested: one size down halves the vCPUs,
    /// so a higher peak would not fit.
    pub cpu_oversized_peak: f64,
    /// Volumes `available` for fewer days than this get medium confidence (may be in transit).
    pub unattached_volume_grace_days: i64,
    /// Snapshots younger than this are never reported as orphaned.
    pub orphan_snapshot_min_age_days: i64,
    /// Assumed billed fraction of a non-first snapshot in a chain (incremental blocks).
    pub snapshot_incremental_ratio: f64,
    /// Requests (ALB) or new flows (NLB) over the window at or below which an LB is idle.
    pub idle_lb_requests: f64,
    /// NAT gateways processing more than this many GB/month are "heavy".
    pub nat_heavy_gb_month: f64,
    /// Assumed share of NAT traffic going to S3/DynamoDB when no flow logs are available.
    pub nat_s3_share: f64,
    /// Log groups with never-expire retention and more than this stored are reported.
    pub log_min_stored_gib: f64,
    /// Retention to recommend for never-expire log groups.
    pub log_target_retention_days: u32,
    /// Recent/baseline ingestion ratio that counts as a spike.
    pub log_spike_ratio: f64,
    /// Minimum monthly ingestion cost (USD) for a log spike to be reported.
    pub log_spike_min_monthly_cost: f64,
    /// Buckets smaller than this (GiB) are not worth a lifecycle finding.
    pub s3_min_size_gib: f64,
    /// Assumed cold share of an S3 bucket without lifecycle rules.
    pub s3_cold_share: f64,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            lookback_days: 14,
            min_metric_hours: 72,
            cpu_idle_p95: 5.0,
            cpu_idle_peak: 20.0,
            cpu_oversized_p95: 30.0,
            cpu_oversized_peak: 50.0,
            unattached_volume_grace_days: 7,
            orphan_snapshot_min_age_days: 7,
            snapshot_incremental_ratio: 0.1,
            idle_lb_requests: 100.0,
            nat_heavy_gb_month: 100.0,
            nat_s3_share: 0.5,
            log_min_stored_gib: 10.0,
            log_target_retention_days: 30,
            log_spike_ratio: 3.0,
            log_spike_min_monthly_cost: 25.0,
            s3_min_size_gib: 100.0,
            s3_cold_share: 0.5,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReportConfig {
    /// Findings saving less than this per month are dropped from the report.
    pub min_monthly_savings: f64,
    /// Number of bill-spike drivers to explain.
    pub spike_top_n: usize,
}

impl Default for ReportConfig {
    fn default() -> Self {
        Self {
            min_monthly_savings: 1.0,
            spike_top_n: 5,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob() {
        assert!(glob_match("vol-*", "vol-123"));
        assert!(glob_match("/aws/lambda/*-prod", "/aws/lambda/api-prod"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("a*b*c", "aXXbYYc"));
        assert!(!glob_match("a*b*c", "aXXcYYb"));
        assert!(!glob_match("vol-1", "vol-12"));
    }

    #[test]
    fn parses_partial_config() {
        let c = Config::from_toml(
            r#"
            [ignore]
            detectors = ["s3-no-lifecycle"]
            [thresholds]
            cpu_idle_p95 = 3.0
            "#,
        )
        .unwrap();
        assert_eq!(c.ignore.detectors, vec!["s3-no-lifecycle"]);
        assert_eq!(c.ignore.tag_key, "cloudsweep:ignore");
        assert_eq!(c.thresholds.cpu_idle_p95, 3.0);
        assert_eq!(c.thresholds.lookback_days, 14);
    }

    #[test]
    fn rejects_typos() {
        assert!(Config::from_toml("[thresholds]\ncpu_idel_p95 = 3.0").is_err());
    }
}
