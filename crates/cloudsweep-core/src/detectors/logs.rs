//! CloudWatch Logs: ingestion spikes and never-expiring log groups.

use chrono::{DateTime, Utc};

use super::stats::{mean, median};
use super::{DetectContext, Detector, GIB};
use crate::finding::{
    Action, Confidence, CostDriver, Finding, FindingBuilder, ResourceKind, ResourceRef, Risk,
    fmt_usd,
};
use crate::model::{LogGroup, MetricKind};
use crate::pricing::PriceKey;
use crate::usage::UsageFamily;

fn log_ref(g: &LogGroup) -> ResourceRef {
    ResourceRef {
        kind: ResourceKind::LogGroup,
        id: g.name.clone(),
        account_id: g.account_id.clone(),
        region: g.region.clone(),
        name: None,
        created: g.creation_time,
    }
}

fn is_infrequent_access(g: &LogGroup) -> bool {
    g.log_group_class
        .as_deref()
        .is_some_and(|c| c.eq_ignore_ascii_case("INFREQUENT_ACCESS"))
}

/// A log group whose daily ingestion jumped well above its own baseline.
#[derive(Debug, Default, Clone, Copy)]
pub struct LogIngestionSpike;

impl LogIngestionSpike {
    /// `(baseline bytes/day, recent bytes/day, first spiking day)`.
    fn analyse(points: &[(DateTime<Utc>, f64)], ratio: f64) -> Option<(f64, f64, DateTime<Utc>)> {
        if points.len() < 6 {
            return None;
        }
        let values: Vec<f64> = points.iter().map(|(_, v)| *v).collect();
        let half = values.len() / 2;
        let baseline = median(&values[..half])?.max(1.0);
        let recent = mean(&values[values.len() - 3..])?;
        if recent / baseline < ratio {
            return None;
        }
        let since = points
            .iter()
            .find(|(_, v)| *v > baseline * 2.0)
            .map(|(t, _)| *t)?;
        Some((baseline, recent, since))
    }
}

impl Detector for LogIngestionSpike {
    fn id(&self) -> &'static str {
        "log-ingestion-spike"
    }

    fn covers(&self) -> &'static [UsageFamily] {
        &[UsageFamily::LogsIngestion]
    }

    fn summary(&self) -> &'static str {
        "Log groups whose daily IncomingBytes jumped far above their own baseline"
    }

    fn detect(&self, ctx: &DetectContext<'_>) -> Vec<Finding> {
        let t = ctx.thresholds;
        ctx.inventory
            .log_groups
            .iter()
            .filter_map(|g| {
                let series = ctx.metric(&g.account_id, &g.region, MetricKind::LogsIncomingBytes, &g.name)?;
                let (baseline, recent, since) = Self::analyse(&series.points, t.log_spike_ratio)?;
                let key = if is_infrequent_access(g) {
                    PriceKey::LogsIngestionIaGb
                } else {
                    PriceKey::LogsIngestionGb
                };
                let per_gb = ctx.pricing.price(&g.region, &key)?;
                let monthly_cost = recent * 30.0 / GIB * per_gb;
                if monthly_cost < t.log_spike_min_monthly_cost {
                    return None;
                }
                let excess = (recent - baseline) * 30.0 / GIB * per_gb;
                let ratio = recent / baseline;
                Some(
                    FindingBuilder::new(
                        self.id(),
                        log_ref(g),
                        format!(
                            "Log group {} ingestion jumped {ratio:.1}x on {} (~{}/mo)",
                            g.name,
                            since.format("%Y-%m-%d"),
                            fmt_usd(monthly_cost)
                        ),
                    )
                    .explanation(
                        "CloudWatch Logs bills ingestion per GB (uncompressed). A step change in \
                         IncomingBytes usually means a log level change (DEBUG left on), a chatty \
                         new dependency, or a retry storm logging every attempt.",
                    )
                    .evidence(format!(
                        "IncomingBytes baseline {:.1} GB/day, last 3 days {:.1} GB/day",
                        baseline / GIB,
                        recent / GIB
                    ))
                    .evidence(format!("Step change starting {}", since.format("%Y-%m-%d")))
                    .evidence(format!(
                        "{} log class at {}/GB ingested",
                        g.log_group_class.as_deref().unwrap_or("STANDARD"),
                        per_gb
                    ))
                    .cost(monthly_cost, excess)
                    .confidence(if ratio >= 2.0 * t.log_spike_ratio {
                        Confidence::High
                    } else {
                        Confidence::Medium
                    })
                    .risk(Risk::Low)
                    .remediation(
                        "Find what changed on that date and bring the volume back to baseline",
                        vec![Action::Manual {
                            description: format!(
                                "Check deploys/config changes around {} for {} (log level, new logger, retry loop); revert DEBUG to INFO",
                                since.format("%Y-%m-%d"),
                                g.name
                            ),
                        }],
                    )
                    .note("Filter or sample noisy templates at the source (e.g. in the log shipper) instead of paying to ingest them.")
                    .note("Logs that are rarely queried can use the Infrequent Access class at ~50% of the ingestion price.")
                    .driver(CostDriver::new(UsageFamily::LogsIngestion))
                    .cost_since(Some(since))
                    .build(),
                )
            })
            .collect()
    }
}

/// Large log groups set to never expire.
#[derive(Debug, Default, Clone, Copy)]
pub struct LogGroupInfiniteRetention;

impl Detector for LogGroupInfiniteRetention {
    fn id(&self) -> &'static str {
        "log-group-infinite-retention"
    }

    fn covers(&self) -> &'static [UsageFamily] {
        &[UsageFamily::LogsStorage]
    }

    fn summary(&self) -> &'static str {
        "Log groups with 'Never expire' retention and large storedBytes"
    }

    fn detect(&self, ctx: &DetectContext<'_>) -> Vec<Finding> {
        let t = ctx.thresholds;
        ctx.inventory
            .log_groups
            .iter()
            .filter(|g| g.retention_in_days.is_none())
            .filter_map(|g| {
                let gib = g.stored_bytes as f64 / GIB;
                if gib < t.log_min_stored_gib {
                    return None;
                }
                let cost = gib * ctx.pricing.price(&g.region, &PriceKey::LogsStorageGb)?;
                let target = t.log_target_retention_days;
                let age = ctx.age_days(g.creation_time).unwrap_or(i64::MAX);
                // Uniform-ingestion estimate of the share older than the target retention.
                let keep = if age > i64::from(target) {
                    f64::from(target) / age as f64
                } else {
                    1.0
                };
                let savings = cost * (1.0 - keep);
                let mut b = FindingBuilder::new(
                    self.id(),
                    log_ref(g),
                    format!(
                        "Log group {} keeps {gib:.0} GiB forever ({}/mo)",
                        g.name,
                        fmt_usd(cost)
                    ),
                )
                .explanation(
                    "Retention is 'Never expire', so archived log storage grows every month. \
                     Most operational logs are never read after a few weeks.",
                )
                .evidence("retentionInDays is unset (Never expire)")
                .evidence(format!("storedBytes {gib:.1} GiB"))
                .cost(cost, savings)
                .confidence(Confidence::Medium)
                .risk(Risk::Low)
                .remediation(
                    format!("Set retention to {target} days"),
                    vec![Action::PutLogRetention {
                        log_group: g.name.clone(),
                        retention_days: target,
                    }],
                )
                .note("Check compliance requirements first (PCI DSS: 1 year, SOC 2: often 1 year); export to S3 Glacier if long retention is required.")
                .driver(CostDriver::new(UsageFamily::LogsStorage));
                if age != i64::MAX {
                    b = b.evidence(format!(
                        "Created {age} days ago; ~{:.0}% of stored data is older than {target} days (uniform-ingestion estimate)",
                        (1.0 - keep) * 100.0
                    ));
                }
                Some(b.build())
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Thresholds;
    use crate::detectors::testutil::*;
    use crate::model::{Inventory, metric_query_id};
    use crate::pricing::PriceTable;

    fn group(retention: Option<u32>, stored_gib: u64) -> LogGroup {
        LogGroup {
            account_id: ACCT.into(),
            region: REGION.into(),
            name: "/ecs/payments-api".into(),
            arn: None,
            retention_in_days: retention,
            stored_bytes: stored_gib * 1024 * 1024 * 1024,
            creation_time: days_ago(300),
            log_group_class: Some("STANDARD".into()),
        }
    }

    fn run(d: &dyn Detector, inv: &Inventory) -> Vec<Finding> {
        let p = PriceTable::embedded();
        let t = Thresholds::default();
        d.detect(&DetectContext {
            inventory: inv,
            pricing: &p,
            thresholds: &t,
            now: now(),
        })
    }

    #[test]
    fn detects_step_change_in_ingestion() {
        let mut inv = Inventory::empty(now());
        inv.log_groups = vec![group(Some(30), 100)];
        let mut days = vec![5.0 * GIB; 9];
        days.extend([60.0 * GIB; 5]);
        inv.metrics.insert(
            ACCT,
            REGION,
            daily(
                &metric_query_id(MetricKind::LogsIncomingBytes, "/ecs/payments-api"),
                &days,
            ),
        );
        let f = run(&LogIngestionSpike, &inv);
        assert_eq!(f.len(), 1);
        assert!(f[0].title.contains("12.0x"), "{}", f[0].title);
        // (60 - 5) GB/day * 30 * $0.57
        assert!((f[0].monthly_savings - 55.0 * 30.0 * 0.57).abs() < 0.01);
        assert_eq!(f[0].confidence, Confidence::High);
    }

    #[test]
    fn flat_ingestion_is_not_a_spike() {
        let mut inv = Inventory::empty(now());
        inv.log_groups = vec![group(Some(30), 100)];
        inv.metrics.insert(
            ACCT,
            REGION,
            daily(
                &metric_query_id(MetricKind::LogsIncomingBytes, "/ecs/payments-api"),
                &[50.0 * GIB; 14],
            ),
        );
        assert!(run(&LogIngestionSpike, &inv).is_empty());
    }

    #[test]
    fn never_expire_retention_estimates_old_share() {
        let mut inv = Inventory::empty(now());
        inv.log_groups = vec![group(None, 1000), group(Some(14), 1000)];
        let f = run(&LogGroupInfiniteRetention, &inv);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].monthly_cost, 30.0);
        assert_eq!(f[0].monthly_savings, 27.0); // 1 - 30/300 = 90%
    }
}
