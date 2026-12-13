//! S3 buckets with no lifecycle configuration.

use super::{DetectContext, Detector, GIB};
use crate::finding::{
    Action, Confidence, CostDriver, Finding, FindingBuilder, ResourceKind, ResourceRef, Risk,
    fmt_usd,
};
use crate::model::{LifecycleStatus, MetricKind};
use crate::pricing::PriceKey;
use crate::usage::UsageFamily;

#[derive(Debug, Default, Clone, Copy)]
pub struct S3NoLifecycle;

impl Detector for S3NoLifecycle {
    fn id(&self) -> &'static str {
        "s3-no-lifecycle"
    }

    fn covers(&self) -> &'static [UsageFamily] {
        &[UsageFamily::S3Storage]
    }

    fn summary(&self) -> &'static str {
        "Large S3 buckets without lifecycle rules (no tiering, no multipart cleanup)"
    }

    fn detect(&self, ctx: &DetectContext<'_>) -> Vec<Finding> {
        let t = ctx.thresholds;
        ctx.inventory
            .buckets
            .iter()
            .filter(|b| b.lifecycle == LifecycleStatus::NotConfigured)
            .filter_map(|b| {
                let bytes = ctx
                    .metric(&b.account_id, &b.region, MetricKind::S3BucketSizeStandard, &b.name)?
                    .points
                    .last()?
                    .1;
                let gib = bytes / GIB;
                if gib < t.s3_min_size_gib {
                    return None;
                }
                let std = ctx.pricing.price(&b.region, &PriceKey::S3StandardGb)?;
                let ia = ctx.pricing.price(&b.region, &PriceKey::S3StandardIaGb)?;
                let cost = gib * std;
                let savings = gib * t.s3_cold_share * (std - ia);
                Some(
                    FindingBuilder::new(
                        self.id(),
                        ResourceRef {
                            kind: ResourceKind::S3Bucket,
                            id: b.name.clone(),
                            account_id: b.account_id.clone(),
                            region: b.region.clone(),
                            name: None,
                            created: b.creation_date,
                        },
                        format!(
                            "S3 bucket {} ({:.1} TB Standard) has no lifecycle rules",
                            b.name,
                            gib / 1024.0
                        ),
                    )
                    .explanation(
                        "Without lifecycle rules every object stays in S3 Standard forever and \
                         incomplete multipart uploads are never cleaned up.",
                    )
                    .evidence("GetBucketLifecycleConfiguration: NoSuchLifecycleConfiguration")
                    .evidence(format!(
                        "BucketSizeBytes (StandardStorage) {gib:.0} GiB, {}/mo",
                        fmt_usd(cost)
                    ))
                    .cost(cost, savings)
                    .confidence(Confidence::Low)
                    .risk(Risk::Low)
                    .remediation(
                        "Add a lifecycle rule: Intelligent-Tiering after 30 days, abort incomplete multipart uploads after 7 days",
                        vec![Action::PutBucketLifecycle {
                            bucket: b.name.clone(),
                            transition_days: 30,
                        }],
                    )
                    .note(format!(
                        "Savings assume {:.0}% of data is cold (tune `s3_cold_share`); S3 Storage Lens or Storage Class Analysis gives the real access pattern.",
                        t.s3_cold_share * 100.0
                    ))
                    .note("Objects under 128 KB are not auto-tiered; transitions cost $0.01 per 1,000 objects.")
                    .driver(CostDriver::new(UsageFamily::S3Storage))
                    .build(),
                )
            })
            .collect()
    }
}
